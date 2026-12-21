//! The store's indexer runs as a child, `ttx __indexd <data dir>`
//! (decision 30): rendering parses bytes users chose through a C/Zig
//! emulator, and a fault there must stay a fault of the indexer's. The child is uid 0 with no capabilities (bounding,
//! inheritable, and ambient sets emptied before exec, so the exec grants
//! none; with none it cannot ptrace a process that has any), no new
//! privileges, in its own mount namespace where everything is read-only
//! (and nodev, nosuid: a disk's device node would otherwise open for
//! writing) but the text log and the index and `/run` is an empty tmpfs
//! (no systemd or bus socket), in its own empty network namespace (no
//! abstract sockets) and IPC namespace, with none of the daemon's
//! descriptors, dying with the daemon. Restarted after a crash with
//! growing pauses. Not stopped: it can signal other uid-0 processes, the
//! daemon included (a compromised indexer can stop capture; a seccomp
//! filter or a PID namespace is the upgrade), and read what root's
//! permission bits allow.

use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ttx_api::{
    index_notice,
    v1::{IndexProgress, StorageStatus},
};

const FIRST_PAUSE: Duration = Duration::from_secs(10);
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// The `ttx` beside this daemon, which carries the indexer.
pub fn default_binary() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    Some(me.parent()?.join("ttx")).filter(|p| p.is_file())
}

/// Keep the indexer running on a thread of its own until `stop`.
pub fn spawn(
    binary: PathBuf,
    data: PathBuf,
    health: Arc<crate::health::Health>,
    storage: Arc<Mutex<StorageStatus>>,
    stop: &'static AtomicBool,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("ttxd-indexer".into())
        .spawn(move || {
            let mut pause = FIRST_PAUSE;
            let mut check = false;
            while !stop.load(Ordering::SeqCst) {
                let started = std::time::Instant::now();
                let result = run_once(&binary, &data, &storage, &health, check);
                notice(
                    &storage,
                    index_notice::FAILED,
                    crate::health::unix_ns() / 1_000_000,
                );
                // After damage the next one looks first, and is not hurried: only a
                // rebuild mends it, and nothing is removed meanwhile.
                check = damaged(&result);
                match result {
                    Ok(_) if check => {
                        pause = LONGEST_PAUSE;
                        health.emit("index-corrupt", 1, INDEX_CORRUPT);
                    }
                    Ok(status) => health.emit(
                        "indexer",
                        1,
                        &format!("the indexer exited ({status}): search lags until it is back"),
                    ),
                    Err(e) => health.emit(
                        "indexer",
                        1,
                        &format!("the indexer could not start ({e}): search lags"),
                    ),
                }
                // A long healthy run starts the pauses over.
                if started.elapsed() > LONGEST_PAUSE * 2 {
                    pause = FIRST_PAUSE;
                }
                std::thread::sleep(pause);
                pause = (pause * 2).min(LONGEST_PAUSE);
            }
        })?;
    Ok(())
}

/// What the daemon says of a damaged index (P98).
const INDEX_CORRUPT: &str = "the index is damaged: search is incomplete and nothing new is indexed. Check the disk, then rebuild it with `ttx store rebuild-index` (`Rebuild a damaged index` in the operator guide says what is lost)";

/// Whether the indexer ended saying its index is damaged (P98).
fn damaged(result: &std::io::Result<std::process::ExitStatus>) -> bool {
    result
        .as_ref()
        .is_ok_and(|status| status.code() == Some(index_notice::EXIT_INDEX_DAMAGED))
}

fn run_once(
    binary: &Path,
    data: &Path,
    storage: &Mutex<StorageStatus>,
    health: &crate::health::Health,
    check: bool,
) -> std::io::Result<std::process::ExitStatus> {
    let mut cmd = sandboxed(binary, data, true)?;
    if check {
        cmd.env(index_notice::CHECK_ENV, "1");
    }
    cmd.arg("__indexd")
        .arg(data)
        .env(index_notice::ENV, "1")
        .stdout(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;

    // The child is sandboxed. Never parse arbitrary lines or use its clock.
    // Drop the pipe on a read error and always reap the process.
    if let Some(mut pipe) = child.stdout.take() {
        let mut event = [0];
        while pipe.read_exact(&mut event).is_ok() {
            if event[0] == index_notice::DAMAGED {
                // A fixed text: which recordings is for the journal alone.
                health.emit(
                    "index-damaged",
                    1,
                    "the indexer set aside recordings it cannot read: they are not searchable; the journal names them",
                );
                continue;
            }
            notice(storage, event[0], crate::health::unix_ns() / 1_000_000);
        }
    }
    child.wait()
}

fn notice(storage: &Mutex<StorageStatus>, event: u8, now: u64) {
    let mut status = storage
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let progress = status.index_progress.get_or_insert_default();
    match event {
        index_notice::BEGIN => progress.started_ms = Some(now),
        index_notice::COMPLETE => {
            if let Some(start) = progress.started_ms.take() {
                *progress = IndexProgress {
                    completed_ms: Some(now),
                    duration_ms: now.checked_sub(start),
                    ..Default::default()
                };
            }
        }
        index_notice::FAILED => {
            progress.started_ms = None;
            progress.retrying = true;
        }
        _ => {}
    }
}

/// `binary` to run in the indexer's sandbox: writable only `<data>/index/`,
/// and `<data>/text/` when `text` (the search child reads it, no more).
pub fn sandboxed(binary: &Path, data: &Path, text: bool) -> std::io::Result<std::process::Command> {
    let (text_dir, index) = (data.join("text"), data.join("index"));
    std::fs::create_dir_all(&text_dir)?;
    std::fs::create_dir_all(&index)?;
    let c = |p: &Path| CString::new(p.as_os_str().as_bytes()).map_err(std::io::Error::other);
    let text_dir = if text { Some(c(&text_dir)?) } else { None };
    let index = c(&index)?;
    let mut cmd = std::process::Command::new(binary);
    cmd.env_clear().env("SQLITE_TMPDIR", data.join("index"));
    // SAFETY: only async-signal-safe calls (prctl, unshare, mount, the
    // capability and descriptor syscalls) between fork and exec, on data
    // allocated before the fork.
    unsafe {
        cmd.pre_exec(move || sandbox(text_dir.as_deref(), &index));
    }
    Ok(cmd)
}

fn check(r: libc::c_long) -> std::io::Result<()> {
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `struct mount_attr` (linux/mount.h).
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

const MOUNT_ATTR_RDONLY: u64 = 0x1;
/// Read-only is not enough: a device node opens for writing on a read-only
/// mount (a disk, root:disk 0660, is all of the filesystem).
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const AT_RECURSIVE: libc::c_uint = 0x8000;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// In the child, before exec. Any step failing fails the spawn: the
/// indexer never runs outside its sandbox.
///
/// # Safety
/// Async-signal-safe calls only.
unsafe fn sandbox(text: Option<&CStr>, index: &CStr) -> std::io::Result<()> {
    // SAFETY (whole body): system calls on valid, NUL-terminated paths and
    // properly sized structs; nothing allocates.
    unsafe {
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0).into())?;
        check(libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWIPC).into())?;
        let root = c"/";
        check(
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
            .into(),
        )?;
        // The two writable places become mounts of their own, then
        // everything is read-only, then those two are not.
        for p in text.into_iter().chain([index]) {
            check(
                libc::mount(
                    p.as_ptr(),
                    p.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
                .into(),
            )?;
        }
        let set = |path: &CStr, flags: libc::c_uint, attr: &MountAttr| {
            check(libc::syscall(
                libc::SYS_mount_setattr,
                libc::AT_FDCWD,
                path.as_ptr(),
                flags,
                std::ptr::from_ref(attr),
                std::mem::size_of::<MountAttr>(),
            ))
        };
        let rdonly = MountAttr {
            attr_set: MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        set(root, AT_RECURSIVE, &rdonly)?;
        let rw = MountAttr {
            attr_set: 0,
            attr_clr: MOUNT_ATTR_RDONLY,
            propagation: 0,
            userns_fd: 0,
        };
        if let Some(text) = text {
            set(text, 0, &rw)?;
        }
        set(index, 0, &rw)?;
        // No path to systemd's or the bus's sockets.
        check(
            libc::mount(
                c"tmpfs".as_ptr(),
                c"/run".as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"size=4k".as_ptr().cast(),
            )
            .into(),
        )?;
        // No capability survives the exec: as root, exec grants the
        // inheritable set and the file's (full) set through the bounding
        // set, so all three go.
        for cap in 0..64 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0
                && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        check(
            libc::prctl(
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
            .into(),
        )?;
        let mut header = CapHeader {
            version: CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut caps = [CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        check(libc::syscall(
            libc::SYS_capget,
            std::ptr::from_mut(&mut header),
            caps.as_mut_ptr(),
        ))?;
        for c in &mut caps {
            c.inheritable = 0;
        }
        check(libc::syscall(
            libc::SYS_capset,
            std::ptr::from_mut(&mut header),
            caps.as_ptr(),
        ))?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
        // A search child (no text to write) gets a memory ceiling too: a
        // query is the caller's to choose.
        if text.is_none() {
            let lim = libc::rlimit {
                rlim_cur: 2 << 30,
                rlim_max: 2 << 30,
            };
            check(libc::setrlimit(libc::RLIMIT_AS, &lim).into())?;
        }
        // The daemon's descriptors (maps, sockets, the store) stay behind.
        check(libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            CLOSE_RANGE_CLOEXEC,
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_indexers_own_status_says_the_index_is_damaged() {
        use std::os::unix::process::ExitStatusExt;
        let exited = |code: i32| Ok(std::process::ExitStatus::from_raw(code << 8));
        assert!(damaged(&exited(index_notice::EXIT_INDEX_DAMAGED)));
        assert!(!damaged(&exited(1)), "any other failure");
        assert!(!damaged(&exited(0)));
        let killed = Ok(std::process::ExitStatus::from_raw(
            index_notice::EXIT_INDEX_DAMAGED,
        ));
        assert!(!damaged(&killed), "a signal of that number");
        assert!(!damaged(&Err(std::io::Error::other("no start"))));
    }

    #[test]
    fn only_a_complete_sweep_clears_a_failed_recording_or_restart() {
        let storage = Mutex::new(StorageStatus::default());
        let progress = || storage.lock().unwrap().index_progress.unwrap();
        notice(&storage, index_notice::BEGIN, 100);
        notice(&storage, index_notice::COMPLETE, 120);
        assert_eq!(progress().duration_ms, Some(20));
        notice(&storage, index_notice::FAILED, 140);
        notice(&storage, index_notice::COMPLETE, 150);
        assert!(progress().retrying);
        assert_eq!(progress().completed_ms, Some(120));
        notice(&storage, index_notice::BEGIN, 170);
        notice(&storage, index_notice::FAILED, 180);
        assert_eq!(progress().started_ms, None);
        notice(&storage, index_notice::BEGIN, 200);
        notice(&storage, index_notice::COMPLETE, 230);
        assert!(!progress().retrying);
        assert_eq!(progress().completed_ms, Some(230));
    }
}
