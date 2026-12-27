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

use std::ffi::{CStr, CString, OsStr, OsString};
use std::io::Read;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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

/// The first argument of a `ttxd` that is only to enter the sandbox and become a worker.
const ENTER: &str = "__sandbox";

/// `binary` to run in the indexer's sandbox: writable only `<data>/index/`,
/// and `<data>/text/` when `text` (the search child reads it, no more).
///
/// What starts is this program again, which enters the sandbox and becomes `binary`
/// ([`enter`]). To enter it between fork and exec would copy the daemon's page tables for
/// every query, 13 ms with the mapped rings; a start with nothing in between copies none.
/// A sandbox that cannot be entered is told by the exit status, not by the spawn.
pub fn sandboxed(binary: &Path, data: &Path, text: bool) -> std::io::Result<Command> {
    let (text_dir, index) = (data.join("text"), data.join("index"));
    std::fs::create_dir_all(&text_dir)?;
    std::fs::create_dir_all(&index)?;

    // The image that runs, also where an upgrade has replaced its file.
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0("ttxd")
        .arg(ENTER)
        .arg(std::process::id().to_string())
        .arg(if text {
            text_dir.as_os_str()
        } else {
            OsStr::new("")
        })
        .arg(&index)
        .arg(binary)
        .env_clear()
        .env("SQLITE_TMPDIR", &index);
    Ok(cmd)
}

/// Where this process was started by [`sandboxed`], enter the sandbox and become the worker.
/// To be called before anything else in `main`: the process has one thread and has read
/// nothing yet. Returns only where it was started for something else.
pub fn enter() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|first| first == ENTER) {
        let (status, why) = match enter_sandbox(&mut args) {
            Ok(mut worker) => (index_notice::EXIT_NOT_RUN, worker.args(args).exec()),
            Err(e) => (index_notice::EXIT_NOT_SANDBOXED, e),
        };
        eprintln!("ttxd: could not start a sandboxed worker: {why}");
        std::process::exit(status);
    }
}

/// Enter the sandbox that [`sandboxed`]'s arguments describe, and name the worker to become.
/// What is left of `args` is the worker's own.
fn enter_sandbox(args: &mut impl Iterator<Item = OsString>) -> std::io::Result<Command> {
    let mut next = || {
        args.next()
            .ok_or_else(|| std::io::Error::other("an argument is missing"))
    };
    let daemon = next()?.to_str().and_then(|pid| pid.parse().ok());
    let daemon = daemon.ok_or_else(|| std::io::Error::other("the daemon is not named"))?;
    let text = CString::new(next()?.into_vec())?;
    let index = CString::new(next()?.into_vec())?;
    let worker = Command::new(next()?);

    let text = Some(text.as_c_str()).filter(|path| !path.is_empty());
    sandbox(daemon, text, &index)?;
    Ok(worker)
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

/// Put this process, a child of `daemon`, in the sandbox, before it becomes the worker. Any
/// step failing leaves it unstarted: the indexer never runs outside its sandbox.
fn sandbox(daemon: libc::pid_t, text: Option<&CStr>, index: &CStr) -> std::io::Result<()> {
    // SAFETY (whole body): system calls on valid, NUL-terminated paths and
    // properly sized structs.
    unsafe {
        check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0).into())?;

        // A daemon that died before this was asked sends no signal.
        if libc::getppid() != daemon {
            return Err(std::io::Error::other("the daemon is gone"));
        }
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

    /// A worker's start runs this program, which under test is the test harness: it enters
    /// the sandbox as `main` does, before the harness reads its arguments.
    #[used]
    #[unsafe(link_section = ".init_array")]
    static ENTER_BEFORE_MAIN: extern "C" fn() = enter_before_main;

    extern "C" fn enter_before_main() {
        enter();
    }

    #[test]
    fn a_worker_is_not_started_where_it_cannot_be_put_in_its_sandbox() {
        let store = tempfile::tempdir().expect("store");
        let ran = store.path().join("ran");
        let index = store.path().join("index");
        std::fs::create_dir(&index).expect("index directory");

        // Its daemon died before the worker asked to die with it: nothing would end it.
        let out = Command::new("/proc/self/exe")
            .args([ENTER, "1", ""])
            .args([&index, Path::new("/bin/touch"), &ran])
            .output()
            .expect("start");
        assert_eq!(out.status.code(), Some(index_notice::EXIT_NOT_SANDBOXED));
        assert!(String::from_utf8_lossy(&out.stderr).contains("the daemon is gone"));
        assert!(!ran.exists(), "the worker ran");
    }

    #[test]
    #[ignore = "enters the sandbox inside a disposable user namespace"]
    fn sandboxed_worker_is_a_child_of_the_daemon_with_nothing_of_its_own() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let script = r#"
            read -r _ _ _ parent _ < /proc/self/stat; echo "$parent"
            while read -r name value; do
                case $name in Cap*|NoNewPrivs:) echo "$name $value" ;; esac
            done < /proc/self/status
            : > "$0/index/made" && echo index
            (: > "$0/text/made") 2>/dev/null || echo "no text"
            echo "descriptors $(ls /proc/self/fd | wc -l)"
            echo "in run $(ls /run | wc -l)"
            env | grep -v -e ^PWD= -e ^SHLVL= -e ^_=
        "#;
        // Not closed on exec, as a library may leave one.
        // SAFETY: duplicates a descriptor this test holds for its duration.
        let left_open = unsafe { libc::dup(1) };
        let out = sandboxed(Path::new("/bin/bash"), data, false)
            .expect("command")
            .arg("-c")
            .arg(script)
            .arg(data)
            .output()
            .expect("start");
        // SAFETY: closes the duplicate made above.
        unsafe { libc::close(left_open) };
        assert!(out.status.success(), "{out:?}");
        let said = String::from_utf8(out.stdout).expect("text");
        let none = "0000000000000000";
        let expected = [
            std::process::id().to_string(),
            format!("CapInh: {none}"),
            format!("CapPrm: {none}"),
            format!("CapEff: {none}"),
            format!("CapBnd: {none}"),
            format!("CapAmb: {none}"),
            "NoNewPrivs: 1".into(),
            "index".into(),
            "no text".into(),
            // Its three, and the one `ls` reads the directory by.
            "descriptors 4".into(),
            "in run 0".into(),
            format!("SQLITE_TMPDIR={}", data.join("index").display()),
        ];
        assert_eq!(said.lines().collect::<Vec<_>>(), expected);

        let missing = data.join("missing");
        let mut worker = sandboxed(&missing, data, false).expect("command");
        let status = worker.status().expect("start");
        assert_eq!(status.code(), Some(index_notice::EXIT_NOT_RUN));
    }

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
