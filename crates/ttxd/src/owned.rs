//! Owned recordings into the daemon's store (DELIVERABLES section 9: "proxy
//! spools locally; daemon ingests spool on return"; DISCOVERY decision 22:
//! the store is root-only and laid out per uid). Every few seconds the
//! daemon mirrors live and recently closed proxies' spools into
//! `<data>/owned/<uid>/<terminal id>/`.
//!
//! Segments and their seek indexes are append-only, so mirroring is copying
//! the bytes past what the store already holds. The spool belongs to the
//! user, so nothing in it is trusted: only directories named by a terminal
//! id, only regular files (never a symlink) that the proxy's uid owns, and
//! a file that shrank or changed under its name is left alone and reported.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{Interest, unix::AsyncFd};
use tokio::sync::Semaphore;
use ttx_api::v1::CommitPrivateSegmentReply;
use ttx_id::Id;
use ttx_log::tombstone::{
    PRIVATE_CLOSED, PRIVATE_INTERRUPTED, expired_marker, is_tombstoned, no_links,
};

use crate::delete::Deleter;
use crate::grants::Proxy;
use crate::health::Health;
use crate::live;

/// The spool directory of the proxy `pid`, opened: `TTX_SPOOL`, else
/// `$XDG_STATE_HOME/ttx/owned`, else `$HOME/.local/state/ttx/owned`, from
/// its environment, resolved with `openat2(RESOLVE_IN_ROOT)` against the
/// proxy's own root, so `..` and absolute symlinks cannot climb out of a
/// container into the host.
fn spool_of(pid: u32) -> Option<File> {
    let environ = crate::program::environ(pid)?;
    let var = |name: &str| {
        environ.split(|&b| b == 0).find_map(|kv| {
            let kv = std::str::from_utf8(kv).ok()?;
            kv.strip_prefix(name)?.strip_prefix('=').map(PathBuf::from)
        })
    };
    let dir = var("TTX_SPOOL")
        .or_else(|| var("XDG_STATE_HOME").map(|d| d.join("ttx/owned")))
        .or_else(|| var("HOME").map(|d| d.join(".local/state/ttx/owned")))?;
    if !dir.is_absolute() {
        return None;
    }
    let root = fs::File::open(format!("/proc/{pid}/root")).ok()?;
    open_in_root(&root, &dir)
}

/// Open the directory `path` as seen from `root`: `..` stops at `root` and
/// absolute symlinks resolve against it (`openat2(RESOLVE_IN_ROOT)`). The kernel answers
/// EAGAIN to a path with `..` where anything on the machine was renamed or mounted just
/// then: a few more tries, and past them the next pass's.
fn open_in_root(root: &File, path: &Path) -> Option<File> {
    use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    (0..16)
        .map(|_| openat2(root, path, flags, Mode::empty(), resolve))
        .find(|opened| !matches!(opened, Err(rustix::io::Errno::AGAIN)))?
        .ok()
        .map(File::from)
}

/// Most refusals named per pass; the rest are counted.
const MAX_REFUSALS: usize = 8;
/// Most files one uid's owned recordings may hold in the store.
const MAX_FILES: u64 = 100_000;
/// What a file costs against the cap besides its blocks: an inode and a
/// directory entry are not free.
const PER_FILE: u64 = 4096;
/// Directory entries visited per spool per pass, at each level.
const MAX_ENTRIES: usize = 20_000;

/// What one pass copied, and what it refused.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mirrored {
    pub bytes: u64,
    pub refused: Vec<String>,
    /// Refusals beyond those named.
    pub more_refused: usize,
    /// A full store can accept the closed spool after space returns.
    retry: bool,
}

impl Mirrored {
    fn refuse(&mut self, why: String) {
        if self.refused.len() < MAX_REFUSALS {
            self.refused.push(why);
        } else {
            self.more_refused += 1;
        }
    }
}

/// Bring `dst` up to date with the terminal directories in `spool` that
/// belong to `uid`, copying at most `budget` bytes this pass (the rest
/// follows on later passes) and nothing once `dst` holds `cap` bytes. `lock` is held only to
/// write to the store, never while the user's own files are asked for anything: they may be on
/// a filesystem that does not answer, and deletions wait for the lock.
fn mirror(
    spool: &File,
    dst: &Path,
    uid: u32,
    (budget, cap): (u64, u64),
    lock: &Mutex<()>,
) -> io::Result<Mirrored> {
    const BLOCK: u64 = 4096;

    let mut done = Mirrored::default();
    if uid == 0 {
        done.refuse("root's spools are not taken in".into());
        return Ok(done);
    }
    let (held, files) = du(dst);
    if held >= cap || files >= MAX_FILES {
        done.refuse(format!(
            "the store holds {held} bytes in {files} files for uid {uid}, at its cap"
        ));
        return Ok(done);
    }
    let mut budget = budget.min(cap - held);
    // What the store may still take this pass, charged as it is taken: a
    // new file costs its charge and a block at least, not only its bytes.
    let mut room = cap - held;
    let mut files_left = MAX_FILES - files;
    let mut measured = Instant::now();
    // Walked by descriptor below the spool: every directory and file is
    // opened relative to its parent with O_NOFOLLOW, so nothing swapped in
    // by name after a check can lead elsewhere.
    let Ok(entries) = fs::read_dir(fd_path(spool)) else {
        return Ok(done);
    };
    // A spool full of junk costs no budget but still costs a walk.
    for entry in entries.flatten().take(MAX_ENTRIES) {
        // The canonical spelling, or the pre-UUID one a spool not yet renamed
        // (or an old writer) has, copied under its UUID text. An uppercase
        // or undashed name is another directory, never merged into it.
        let Some(terminal) = entry
            .file_name()
            .to_str()
            .and_then(|n| Id::parse_canonical(n).or_else(|| Id::from_legacy(n)))
            .map(|id| id.to_string())
        else {
            continue;
        };
        if closed_to_copies(&dst.join(&terminal)) {
            continue;
        }
        let dir = match open_at(
            spool,
            Path::new(&entry.file_name()),
            rustix::fs::OFlags::DIRECTORY,
        ) {
            Ok(dir) => dir,
            // Renamed under us (`ttx` spelling it in UUID text): the next pass finds it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                done.retry = true;
                continue;
            }
            Err(_) => {
                done.refuse(format!("{terminal}: not a directory"));
                continue;
            }
        };
        if dir.metadata().map_or(true, |m| m.uid() != uid) {
            done.refuse(format!("{terminal}: not a directory of uid {uid}"));
            continue;
        }
        let Ok(files) = fs::read_dir(fd_path(&dir)) else {
            continue;
        };
        for file in files.flatten().take(MAX_ENTRIES) {
            let fname = file.file_name();
            let Some(fname) = fname
                .to_str()
                .filter(|f| f.ends_with(".seg") || f.ends_with(".idx"))
            else {
                continue;
            };
            // While the user's files were slow, their commits may have filled the store.
            if measured.elapsed() > ALLOWANCE {
                let (held, files) = du(dst);
                room = cap.saturating_sub(held);
                budget = budget.min(room);
                files_left = MAX_FILES.saturating_sub(files);
                measured = Instant::now();
            }
            if budget == 0 || room == 0 {
                return Ok(done);
            }
            // In the store under its UUID text, the one spelling the expired
            // marker below and retention use.
            let to = dst.join(&terminal).join(
                ttx_log::migrate::uuid_name(fname)
                    .as_deref()
                    .unwrap_or(fname),
            );
            // Expired by retention: copying it again would undo that.
            if ttx_log::tombstone::expired_marker(&to).exists() {
                continue;
            }
            let new = !to.exists();
            if new && files_left == 0 {
                done.refuse(format!("uid {uid} is at its file cap"));
                return Ok(done);
            }
            let data_room = if new {
                // Leave room for the file charge and round down to whole blocks.
                room.saturating_sub(PER_FILE) / BLOCK * BLOCK
            } else {
                room
            };
            let opened = match open_at(&dir, Path::new(fname), rustix::fs::OFlags::NONBLOCK) {
                Ok(opened) => opened,
                // Renamed under us, as above: not a refusal.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    done.retry = true;
                    continue;
                }
                Err(e) => {
                    done.refuse(format!("{terminal}/{fname}: {e}"));
                    continue;
                }
            };
            match append_growth(opened, &to, uid, budget.min(data_room), lock) {
                Ok(None) => done.retry = true,
                Ok(Some(n)) => {
                    done.bytes += n;
                    budget -= n.min(budget);
                    let cost = if new && n > 0 {
                        files_left -= 1;
                        PER_FILE + n.div_ceil(BLOCK) * BLOCK
                    } else {
                        n
                    };
                    room = room.saturating_sub(cost);
                }
                Err(e) => {
                    done.retry |= matches!(
                        e.kind(),
                        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                    );
                    done.refuse(format!("{terminal}/{fname}: {e}"));
                }
            }
        }
    }
    Ok(done)
}

/// Whether a recording takes nothing from a spool: it is deleted, and nothing comes back, or it
/// belongs to a proxy that commits it itself.
fn closed_to_copies(recording: &Path) -> bool {
    is_tombstoned(recording)
        || recording.join(PRIVATE_OWNER).exists()
        || recording.join(PRIVATE_OWNER_TEMP).exists()
}

/// Copy up to `budget` of what `src` has past `to`'s length onto `to`,
/// checking the bytes `to` already holds still match `src` (an
/// append-only file that was replaced is not followed). `None` if the store's side was deleted,
/// expired or changed while `src` was read: nothing was written.
fn append_growth(
    mut src: File,
    to: &Path,
    uid: u32,
    budget: u64,
    lock: &Mutex<()>,
) -> io::Result<Option<u64>> {
    let meta = src.metadata()?;
    if !meta.is_file() || meta.uid() != uid {
        return Err(io::Error::other("not a regular file of the proxy's uid"));
    }
    let have = fs::metadata(to).map_or(0, |m| m.len());
    let len = meta.len();
    if len < have {
        return Err(io::Error::other("shrank in the spool"));
    }
    if len == have {
        return Ok(Some(0));
    }
    if budget == 0 {
        return Err(io::ErrorKind::QuotaExceeded.into());
    }
    Ahead::read(&mut src, have, (len - have).min(budget))?.append_to(to, lock)
}

/// What was read of a user's file before the store was locked: what follows the first `at`
/// bytes, and the last few of those, to know the file by.
struct Ahead {
    at: u64,

    /// How many of `bytes` are before `at`.
    known: usize,

    bytes: Vec<u8>,
}

impl Ahead {
    /// Read up to `more` bytes from `at` on.
    fn read(src: &mut File, at: u64, more: u64) -> io::Result<Ahead> {
        let known = at.min(4096);
        src.seek(SeekFrom::Start(at - known))?;
        let mut bytes = Vec::new();
        src.take(known + more).read_to_end(&mut bytes)?;
        let known = known as usize;
        if bytes.len() < known {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(Ahead { at, known, bytes })
    }

    /// Append what was read to the store's copy, unless that is no longer what it was read for.
    fn append_to(&self, to: &Path, lock: &Mutex<()>) -> io::Result<Option<u64>> {
        let _writing = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = to.parent().unwrap_or(to);
        if closed_to_copies(dir)
            || expired_marker(to).exists()
            || fs::metadata(to).map_or(0, |m| m.len()) != self.at
        {
            return Ok(None);
        }
        if !self.follows(to)? {
            return Err(io::Error::other("changed in the spool"));
        }
        fs::create_dir_all(dir)?;
        let mut dst = OpenOptions::new().create(true).append(true).open(to)?;
        dst.write_all(self.new_bytes())?;
        dst.sync_data()?;
        Ok(Some(self.new_bytes().len() as u64))
    }

    fn new_bytes(&self) -> &[u8] {
        &self.bytes[self.known..]
    }

    /// Whether the store's copy has the same bytes before `at`: a segment rewritten under its
    /// name repeats its header, so the check is just before the copy resumes.
    fn follows(&self, to: &Path) -> io::Result<bool> {
        if self.known == 0 {
            return Ok(true);
        }
        let mut held = vec![0u8; self.known];
        let mut dst = File::open(to)?;
        dst.seek(SeekFrom::Start(self.at - self.known as u64))?;
        dst.read_exact(&mut held)?;
        Ok(held == self.bytes[..self.known])
    }
}

/// Open `name` read-only, relative to `parent`, never following
/// a symlink in its last component; `extra` adds flags (O_DIRECTORY).
fn open_at(parent: &File, name: &Path, extra: rustix::fs::OFlags) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | extra;
    Ok(File::from(openat(parent, name, flags, Mode::empty())?))
}

/// The path naming an open file (`/proc/self/fd/N`): it resolves to that
/// very file, not by name again.
fn fd_path(f: &File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

/// What `dir` costs on disk (blocks plus a charge per file) and how many
/// files it holds.
fn du(dir: &Path) -> (u64, u64) {
    spool_usage(dir, |m| m.blocks().saturating_mul(512))
}

/// Inventory a UID's files using the requested per-file byte measure.
pub(crate) fn charged_size(m: &fs::Metadata) -> u64 {
    m.len().max(m.blocks().saturating_mul(512))
}

pub(crate) fn private_charge(m: &fs::Metadata) -> u64 {
    charged_size(m).saturating_add(PER_FILE)
}

/// Reserve a full commit, three new files and their allocation overhead.
pub(crate) fn needs_room(bytes: u64, files: u64) -> bool {
    bytes > CAP - BUDGET - 3 * (PER_FILE + 4096) - 8192 || files > MAX_FILES - 3
}

pub(crate) fn private_usage(dir: &Path) -> (u64, u64) {
    spool_usage(dir, charged_size)
}

fn spool_usage(dir: &Path, size: impl Fn(&fs::Metadata) -> u64) -> (u64, u64) {
    let Ok(terminals) = fs::read_dir(dir) else {
        return (0, 0);
    };
    terminals
        .flatten()
        .filter_map(|t| fs::read_dir(t.path()).ok())
        .flatten()
        .flatten()
        .filter_map(|f| f.metadata().ok())
        .fold((0, 0), |(bytes, files), m| {
            (
                bytes.saturating_add(size(&m)).saturating_add(PER_FILE),
                files + 1,
            )
        })
}

/// How often owned spools are mirrored, how much one pass copies (the rest
/// follows), and how much one uid's owned recordings may take.
const EVERY: std::time::Duration = std::time::Duration::from_secs(10);
const BUDGET: u64 = 8 << 20;
const CAP: u64 = 8 << 30;
/// Refusals logged per uid over the daemon's life.
const LOGGED_PER_UID: usize = 32;
const PENDING_SPOOLS: usize = 128;
const PENDING_PER_UID: usize = 16;

const PRIVATE_OWNER: &str = ".private-owner";
const PRIVATE_OWNER_TEMP: &str = ".private-owner.next";

/// The daemon's durable binding of a private recording to its producer.
#[derive(PartialEq, Eq)]
pub(crate) struct PrivateOwner {
    pub boot: String,
    pub proxy: Proxy,
}

/// Bounded process handles for managed recordings that can still be written.
pub(crate) struct PrivateWatches {
    active: Mutex<HashSet<(u32, Id)>>,
    finalize: Semaphore,
    deleter: Arc<Deleter>,
    health: Arc<Health>,
    boot: String,
}

impl PrivateWatches {
    /// Watch producers of recordings in this daemon's store.
    pub(crate) fn new(deleter: Arc<Deleter>, health: Arc<Health>, boot: String) -> Self {
        Self {
            active: Mutex::default(),
            finalize: Semaphore::new(1),
            deleter,
            health,
            boot,
        }
    }

    /// Restore active and interrupted bindings once when the API starts.
    pub(crate) fn restore(self: &Arc<Self>) {
        let watches = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let data = watches.deleter.data_dir();
            let root = data.join("owned");
            if !no_links(data, &root) {
                return;
            }
            for user in directories(&root) {
                let Some(uid) = user
                    .file_name()
                    .and_then(|n| n.to_str()?.parse::<u32>().ok())
                else {
                    continue;
                };
                if user != store_dir(data, uid) {
                    continue;
                }
                for dir in directories(&user) {
                    let Some(id) = dir.file_name().and_then(|n| n.to_str()?.parse::<Id>().ok())
                    else {
                        continue;
                    };
                    if dir != user.join(id.to_string())
                        || dir.join(PRIVATE_CLOSED).exists()
                        || is_tombstoned(&dir)
                    {
                        continue;
                    }
                    let Ok(Some(owner)) = private_owner(&dir) else {
                        continue;
                    };
                    if owner.boot == watches.boot
                        && let Some(fd) = open_producer(&owner.proxy)
                    {
                        if producer_exited(&fd).is_ok_and(|ended| ended) {
                            watches.interrupt(uid, id, &owner);
                        } else {
                            watches.watch(uid, id, owner, &fd);
                        }
                        continue;
                    }
                    if private_lifetime_ended(&owner, &watches.boot).is_ok_and(|ended| ended) {
                        watches.interrupt(uid, id, &owner);
                    }
                }
            }
        });
    }

    /// Watch the exact kernel process handle once per bound recording.
    pub(crate) fn watch(self: &Arc<Self>, uid: u32, id: Id, owner: PrivateOwner, pidfd: &OwnedFd) {
        const MAX: usize = 512;
        const PER_UID: usize = 64;
        let mut active = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (uid, id);
        if active.contains(&key)
            || active.len() >= MAX
            || active.iter().filter(|(who, _)| *who == uid).count() >= PER_UID
        {
            return;
        }
        let Ok(pidfd) = pidfd.try_clone() else { return };
        active.insert(key);
        drop(active);
        let slot = WatchSlot {
            watches: Arc::clone(self),
            key,
        };
        tokio::spawn(async move {
            if wait_for_exit(pidfd).await.is_err() {
                return;
            }
            let Ok(_permit) = slot.watches.finalize.acquire().await else {
                return;
            };
            let watches = Arc::clone(&slot.watches);
            let _ = tokio::task::spawn_blocking(move || watches.interrupt(uid, id, &owner)).await;
        });
    }

    /// Fence late commits before reporting an exact producer's interruption.
    fn interrupt(&self, uid: u32, id: Id, owner: &PrivateOwner) {
        let data = self.deleter.data_dir();
        let dir = store_dir(data, uid).join(id.to_string());
        let result = {
            let _mirror = self
                .deleter
                .mirror
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !no_links(data, &dir) || is_tombstoned(&dir) || dir.join(PRIVATE_CLOSED).exists() {
                return;
            }
            private_owner(&dir).and_then(|bound| {
                if bound.as_ref() != Some(owner) {
                    return Ok(false);
                }
                seal_private(&dir, PRIVATE_INTERRUPTED).map(|()| true)
            })
        };
        match result {
            Ok(true) => self.health.proxy_interrupted(),
            Ok(false) => {}
            Err(error) => eprintln!("ttxd: cannot close {}: {error}", dir.display()),
        }
    }
}

/// Release a watch slot on exit, failure, or cancellation.
struct WatchSlot {
    watches: Arc<PrivateWatches>,
    key: (u32, Id),
}

impl Drop for WatchSlot {
    fn drop(&mut self) {
        self.watches
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Open a process handle only when the stored start time still matches.
fn open_producer(proxy: &Proxy) -> Option<OwnedFd> {
    if live::start_ticks(proxy.pid) != Some(proxy.start) {
        return None;
    }
    // SAFETY: pidfd_open takes only a process id and flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, proxy.pid, 0u32) };
    let fd = i32::try_from(fd).ok().filter(|&fd| fd >= 0)?;
    // SAFETY: pidfd_open returned a fresh descriptor on success.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    (live::start_ticks(proxy.pid) == Some(proxy.start)).then_some(fd)
}

/// A ready pidfd can also report errors. Only exit events prove death.
pub(crate) fn producer_exited(pidfd: &OwnedFd) -> io::Result<bool> {
    let mut event = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: event is one initialized poll descriptor and the call cannot wait.
        if unsafe { libc::poll(&raw mut event, 1, 0) } >= 0 {
            break;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    exited(event.revents)
}

/// What a poll of a pidfd that returned `events` says of its process.
fn exited(events: libc::c_short) -> io::Result<bool> {
    if events & (libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err(io::Error::other("private producer pidfd is unavailable"));
    }
    Ok(events & (libc::POLLIN | libc::POLLHUP) != 0)
}

/// Wait for the process to exit, including an exit followed by delayed reaping.
async fn wait_for_exit(pidfd: OwnedFd) -> io::Result<()> {
    AsyncFd::with_interest(pidfd, Interest::READABLE)?
        .async_io(Interest::READABLE, |pidfd| {
            if producer_exited(pidfd)? {
                return Ok(());
            }
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        })
        .await
}

/// Check an exact lifetime during a sweep, even if a persistent watch was unavailable.
fn private_lifetime_ended(owner: &PrivateOwner, boot: &str) -> io::Result<bool> {
    if owner.boot != boot {
        return Ok(true);
    }
    if let Some(fd) = open_producer(&owner.proxy) {
        return producer_exited(&fd);
    }
    live::lifetime_ended(owner.proxy.pid, owner.proxy.start)
}

/// List real directories without following links.
fn directories(dir: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
}

/// Read the binding without interpreting any user-controlled segment contents.
pub(crate) fn private_owner(dir: &Path) -> io::Result<Option<PrivateOwner>> {
    let text = match fs::read_to_string(dir.join(PRIVATE_OWNER)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let fields: Vec<_> = text.split_whitespace().collect();
    let [boot, pid, start] = fields.as_slice() else {
        return Err(invalid("invalid private spool owner"));
    };
    let pid = pid
        .parse::<u32>()
        .ok()
        .filter(|&pid| pid != 0)
        .ok_or_else(|| invalid("invalid private spool PID"))?;
    let start = start
        .parse()
        .map_err(|_| invalid("invalid private spool process start"))?;
    Ok(Some(PrivateOwner {
        boot: (*boot).to_owned(),
        proxy: Proxy { pid, start },
    }))
}

/// Publish closure under the mirror lock once the bound producer is gone.
pub(crate) fn close_ended_private(dir: &Path, boot: &str) -> io::Result<bool> {
    let closed = dir.join(PRIVATE_CLOSED);
    if closed.is_file() {
        return Ok(false);
    }
    let Some(owner) = private_owner(dir)? else {
        return Ok(false);
    };
    if !private_lifetime_ended(&owner, boot)? {
        return Ok(false);
    }
    seal_private(dir, PRIVATE_INTERRUPTED)?;
    Ok(true)
}

/// Record the bound producer's completion or acknowledge an identical retry.
pub(crate) fn finish_private(
    data: &Path,
    uid: u32,
    id: Id,
    owner: &PrivateOwner,
) -> io::Result<()> {
    let dir = store_dir(data, uid).join(id.to_string());
    if !no_links(data, &dir) || is_tombstoned(&dir) || private_owner(&dir)?.as_ref() != Some(owner)
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    match fs::read(dir.join(PRIVATE_CLOSED)) {
        Ok(marker) if marker.is_empty() => File::open(&dir)?.sync_all(),
        Ok(_) => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => seal_private(&dir, b""),
        Err(error) => Err(error),
    }
}

/// Publish a synced closure atomically while holding the mirror lock.
fn seal_private(dir: &Path, marker: &[u8]) -> io::Result<()> {
    let pending = dir.join(".private-closed.next");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pending)?;
    file.write_all(marker)?;
    file.sync_all()?;
    fs::rename(pending, dir.join(PRIVATE_CLOSED))?;
    File::open(dir)?.sync_all()
}

/// Check a durable binding while the caller holds the owned mirror lock.
pub(crate) fn private_bound(
    data: &Path,
    uid: u32,
    recording: Id,
    owner: &PrivateOwner,
) -> io::Result<bool> {
    let dir = store_dir(data, uid).join(recording.to_string());
    if !no_links(data, &dir) || is_tombstoned(&dir) || dir.join(PRIVATE_CLOSED).exists() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    match private_owner(&dir)? {
        Some(ref existing) if existing != owner => {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
        Some(_) => Ok(true),
        None => Ok(false),
    }
}

/// A bounded prefix of one pinned anonymous file.
struct PrivateRange {
    file: File,
    len: u64,
}

/// The data and seek index of one producer-synced private segment.
pub(crate) struct PrivateSegment {
    id: Id,
    data: PrivateRange,
    index: PrivateRange,
}

impl PrivateSegment {
    /// Read the authenticated proxy's two descriptors without following peer paths.
    pub(crate) fn open(
        procfs: &File,
        uid: u32,
        proxy: Proxy,
        id: Id,
        data: (u32, u64),
        index: (u32, u64),
    ) -> io::Result<Self> {
        let process = fd_path(procfs);
        let authenticate = || {
            if crate::live::read_uid(&process.join("status")) != Some(uid)
                || crate::live::read_start_ticks(&process.join("stat")) != Some(proxy.start)
            {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(())
        };
        authenticate()?;
        let data = private_range(&process, uid, data)?;
        let index = private_range(&process, uid, index)?;
        authenticate()?;
        let a = data.file.metadata()?;
        let b = index.file.metadata()?;
        if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
            return Err(invalid(
                "the private segment and index must be separate files",
            ));
        }
        Ok(Self { id, data, index })
    }

    /// Read what the store does not have yet, at most one copy budget, before the mirror lock is
    /// taken: these are the peer's files and may be slow to answer.
    pub(crate) fn read(self, data: &Path, uid: u32, recording: Id) -> io::Result<PrivateBytes> {
        let dir = store_dir(data, uid).join(recording.to_string());
        let held = |end: &str| {
            fs::symlink_metadata(dir.join(format!("{}.{end}", self.id))).map_or(0, |m| m.len())
        };
        let (seg_have, idx_have) = (held("seg"), held("idx"));
        // Of an expired segment nothing is read: the commit answers that it is.
        let expired = expired_marker(&dir.join(format!("{}.seg", self.id))).exists();
        let budget = if expired { 0 } else { BUDGET };
        let data = self.data.read(seg_have, budget)?;
        let left = budget - data.ahead.new_bytes().len() as u64;
        let index = self.index.read(idx_have, left)?;
        Ok(PrivateBytes {
            id: self.id,
            data,
            index,
        })
    }
}

impl PrivateRange {
    fn read(mut self, have: u64, budget: u64) -> io::Result<ReadRange> {
        let at = have.min(self.len);
        let more = (self.len - at).min(budget);
        let ahead = Ahead::read(&mut self.file, at, more)?;
        if (ahead.new_bytes().len() as u64) < more {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "private spool source shrank",
            ));
        }
        Ok(ReadRange {
            len: self.len,
            ahead,
        })
    }
}

/// What was read of one of a private segment's files, whose committed prefix is `len` long.
struct ReadRange {
    len: u64,
    ahead: Ahead,
}

/// A private segment's bytes, ready to be committed.
pub(crate) struct PrivateBytes {
    id: Id,
    data: ReadRange,
    index: ReadRange,
}

/// Pin the exact file, then verify its type before reopening it for reads.
fn private_range(process: &Path, uid: u32, (fd, len): (u32, u64)) -> io::Result<PrivateRange> {
    let pinned = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(process.join("fd").join(fd.to_string()))?;
    let validate = |file: &File| -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 0 || meta.uid() != uid {
            return Err(invalid(
                "a private spool descriptor must be an unlinked regular file of the peer's UID",
            ));
        }
        if len > meta.len() {
            return Err(invalid("the private spool prefix exceeds the source"));
        }
        Ok(())
    };
    validate(&pinned)?;
    let file = File::open(fd_path(&pinned))?;
    validate(&file)?;
    Ok(PrivateRange { file, len })
}

/// Commit at most one copy budget while the caller holds the owned mirror lock.
pub(crate) fn commit_private(
    data: &Path,
    uid: u32,
    owner: &PrivateOwner,
    recording: Id,
    segment: PrivateBytes,
) -> io::Result<CommitPrivateSegmentReply> {
    let user_dir = store_dir(data, uid);
    let dir = user_dir.join(recording.to_string());
    if !no_links(data, &dir) || is_tombstoned(&dir) || dir.join(PRIVATE_CLOSED).exists() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let existing_owner = private_owner(&dir)?;
    match &existing_owner {
        Some(existing) if existing != owner => {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        None if dir.exists() && !can_claim_empty(&dir)? => {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        _ => {}
    }
    let seg_path = dir.join(format!("{}.seg", segment.id));
    let idx_path = dir.join(format!("{}.idx", segment.id));
    if expired_marker(&seg_path).exists() {
        return Ok(CommitPrivateSegmentReply {
            expired: true,
            ..Default::default()
        });
    }
    let seg_have = target_len(&seg_path)?;
    let idx_have = target_len(&idx_path)?;
    let seg_growth = segment.data.len.saturating_sub(seg_have.unwrap_or(0));
    let idx_growth = segment.index.len.saturating_sub(idx_have.unwrap_or(0));
    let new_files = u64::from(existing_owner.is_none())
        + u64::from(seg_have.is_none() && seg_growth > 0)
        + u64::from(idx_have.is_none() && idx_growth > 0);
    let (held, files) = private_usage(&user_dir);
    let overhead = new_files * (PER_FILE + 4096) + 8192;
    let budget = BUDGET.min(CAP.saturating_sub(held).saturating_sub(overhead));
    if files.saturating_add(new_files) > MAX_FILES
        || (budget == 0 && (new_files > 0 || seg_growth > 0 || idx_growth > 0))
    {
        return Err(io::Error::new(
            io::ErrorKind::QuotaExceeded,
            format!(
                "private recording quota reached ({} bytes and {} files available). Waiting for retention or space to be freed",
                CAP.saturating_sub(held),
                MAX_FILES.saturating_sub(files)
            ),
        ));
    }
    if existing_owner.is_none() {
        bind_private(&dir, owner)?;
    }

    let data_len = segment.data.len;
    let index_len = if seg_growth <= budget {
        segment.index.len
    } else {
        segment.index.len.min(idx_have.unwrap_or(0))
    };
    let (segment_bytes, copied) =
        commit_range(&segment.data.ahead, &seg_path, seg_have, data_len, budget)?;
    let (index_bytes, _) = commit_range(
        &segment.index.ahead,
        &idx_path,
        idx_have,
        index_len,
        budget - copied,
    )?;
    for ancestor in [&dir, &user_dir, &data.join("owned"), data] {
        File::open(ancestor)?.sync_all()?;
    }
    Ok(CommitPrivateSegmentReply {
        segment_bytes,
        index_bytes,
        expired: false,
    })
}

/// A crashed first bind may leave only its temporary marker.
fn can_claim_empty(dir: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() != PRIVATE_OWNER_TEMP || !entry.file_type()?.is_file() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Write the binding before copying any segment or index bytes.
fn bind_private(dir: &Path, owner: &PrivateOwner) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let pending = dir.join(PRIVATE_OWNER_TEMP);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pending)?;
    writeln!(
        file,
        "{} {} {}",
        owner.boot, owner.proxy.pid, owner.proxy.start
    )?;
    file.sync_all()?;
    fs::rename(pending, dir.join(PRIVATE_OWNER))?;
    File::open(dir)?.sync_all()
}

/// Check a destination by name before appending to it.
fn target_len(path: &Path) -> io::Result<Option<u64>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
        Ok(_) => Err(invalid("private spool destination is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Sync even a retry whose bytes were already copied by an earlier request.
fn commit_range(
    ahead: &Ahead,
    path: &Path,
    have: Option<u64>,
    limit: u64,
    budget: u64,
) -> io::Result<(u64, u64)> {
    let current = have.unwrap_or(0);
    let checked = current.min(limit);
    let wanted = limit.saturating_sub(current).min(budget);
    let bytes = usize::try_from(wanted)
        .ok()
        .and_then(|wanted| ahead.new_bytes().get(..wanted))
        .filter(|_| ahead.at == checked)
        // Expired or replaced since the peer's file was read: the peer tries again.
        .ok_or_else(|| io::Error::other("the private spool changed in the store meanwhile"))?;
    if !ahead.follows(path)? {
        return Err(invalid("private spool prefix changed"));
    }
    if have.is_none() && wanted == 0 {
        return Ok((0, 0));
    }
    let mut dst = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    dst.write_all(bytes)?;
    dst.sync_data()?;
    Ok(((current + wanted).min(limit), wanted))
}

/// Report a malformed spool or descriptor without echoing peer-supplied data.
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// A spool directory's device, inode, and owner.
type SpoolKey = (u64, u64, u32);

/// Open spool directories queued by proxies that are shutting down.
#[derive(Default)]
pub struct PendingSpools {
    queued: Mutex<BTreeMap<SpoolKey, Arc<File>>>,

    /// Users whose files a copy is still waiting for, after its pass went on.
    late: Mutex<Vec<u32>>,
}

impl PendingSpools {
    /// Take a directory descriptor from the authenticated Unix socket peer.
    pub fn queue(&self, uid: u32, pid: u32, fd: u32) -> io::Result<()> {
        // Keep the proc directory open across the UID check and descriptor
        // lookup. A reused PID cannot redirect the second lookup.
        let process = File::open(format!("/proc/{pid}"))?;
        let process_path = fd_path(&process);
        if uid == 0 || crate::live::read_uid(&process_path.join("status")) != Some(uid) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let spool = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(process_path.join("fd").join(fd.to_string()))?;
        let key = spool_key(&spool, uid)?;
        let mut pending = self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !pending.contains_key(&key)
            && (pending.len() >= PENDING_SPOOLS
                || pending.keys().filter(|(_, _, owner)| *owner == uid).count() >= PENDING_PER_UID)
        {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        pending.insert(key, Arc::new(spool));
        Ok(())
    }

    /// Keep the descriptors open without holding the registration lock while copying.
    fn snapshot(&self) -> BTreeMap<SpoolKey, Arc<File>> {
        self.queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Retire the copied registration if a proxy has not since queued more data.
    fn complete(&self, key: SpoolKey, copied: &Arc<File>) {
        let mut pending = self
            .queued
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending
            .get(&key)
            .is_some_and(|file| Arc::ptr_eq(file, copied))
        {
            pending.remove(&key);
        }
    }

    /// The users whose files a copy is waiting for. This process may be unable to end, or to
    /// start again in place, until they answer.
    pub fn late(&self) -> Vec<u32> {
        self.late
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The directory identity used to merge queued spools with the live census.
fn spool_key(spool: &File, uid: u32) -> io::Result<SpoolKey> {
    let m = spool.metadata()?;
    Ok((m.dev(), m.ino(), uid))
}

/// Mirror on a thread of its own, so a slow or hostile spool can never hold
/// up the rings. `proxies` names the live proxies; it is called with no
/// lock held by this thread.
pub fn spawn(
    data: PathBuf,
    proxies: impl Fn() -> Vec<u32> + Send + 'static,
    lock: Arc<Mutex<()>>,
    pending: Arc<PendingSpools>,
    stop: &'static std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("ttxd-owned".into())
        .spawn(move || {
            let mut passes = Passes::new(data, lock, pending, ALLOWANCE);
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(EVERY);
                passes.once(&proxies());
            }
        })?;
    Ok(())
}

/// How long a pass waits for one user's spools before it goes on to the next user's.
const ALLOWANCE: Duration = Duration::from_secs(2);
/// Most users whose spools may keep a thread waiting. Each can hold one copy budget.
const MAX_LATE: usize = 16;

/// The passes over live and queued spool directories. Each user's are copied on a thread of
/// their own, so that files which do not answer keep nobody else's waiting.
struct Passes {
    data: PathBuf,
    lock: Arc<Mutex<()>>,
    pending: Arc<PendingSpools>,
    allowance: Duration,
    pass: usize,

    /// Users whose copying an earlier pass stopped waiting for.
    late: HashMap<u32, Receiver<Vec<Mirrored>>>,

    /// What was said of each user's spools.
    logged: HashMap<u32, HashSet<String>>,
}

/// One user's spools for one pass: those of live proxies, and those queued.
#[derive(Default)]
struct Share {
    proxies: Vec<u32>,
    queued: BTreeMap<SpoolKey, Arc<File>>,
}

impl Passes {
    fn new(
        data: PathBuf,
        lock: Arc<Mutex<()>>,
        pending: Arc<PendingSpools>,
        allowance: Duration,
    ) -> Passes {
        Passes {
            data,
            lock,
            pending,
            allowance,
            pass: 0,
            late: HashMap::new(),
            logged: HashMap::new(),
        }
    }

    fn once(&mut self, proxies: &[u32]) {
        self.pass = self.pass.wrapping_add(1);
        self.collect_late();
        let mut shares: BTreeMap<u32, Share> = BTreeMap::new();
        for (key @ (_, _, uid), spool) in self.pending.snapshot() {
            shares.entry(uid).or_default().queued.insert(key, spool);
        }
        for pid in proxies {
            if let Some(uid) = crate::live::uid_of(*pid) {
                shares.entry(uid).or_default().proxies.push(*pid);
            }
        }
        let mut shares: Vec<_> = shares.into_iter().collect();
        let users = shares.len().max(1);
        // Another user goes first each pass, and another of a user's spools each time that
        // user does, so none can take every pass's budget.
        shares.rotate_left(self.pass % users);
        let turn = self.pass / users;
        let mut budget = BUDGET;
        for (uid, share) in shares {
            if budget == 0 {
                break;
            }
            if self.late.contains_key(&uid) {
                continue;
            }
            if self.late.len() >= MAX_LATE {
                self.say(uid, "not copied while other users' do not answer".into());
                continue;
            }
            match self.copy(uid, share, turn, budget) {
                Ok(done) => match self.wait(&done) {
                    Ok(done) => {
                        let copied = done.iter().map(|m| m.bytes).sum();
                        budget = budget.saturating_sub(copied);
                        self.report(uid, done);
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        self.say(uid, "slow to answer, other users' go first".into());
                        self.late.insert(uid, done);
                        self.publish_late();
                    }
                    Err(RecvTimeoutError::Disconnected) => {}
                },
                Err(e) => eprintln!("ttxd: a thread for the spools of uid {uid}: {e}"),
            }
        }
    }

    /// Hear from the users an earlier pass did not wait for.
    fn collect_late(&mut self) {
        let mut ended = Vec::new();
        self.late.retain(|&uid, done| match done.try_recv() {
            Ok(done) => {
                ended.push((uid, done));
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => false,
        });
        self.publish_late();
        for (uid, done) in ended {
            self.report(uid, done);
        }
    }

    fn publish_late(&self) {
        let mut late = self
            .pending
            .late
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *late = self.late.keys().copied().collect();
    }

    /// Wait for a user's copying, but not long for the user's files.
    fn wait(&self, done: &Receiver<Vec<Mirrored>>) -> Result<Vec<Mirrored>, RecvTimeoutError> {
        match done.recv_timeout(self.allowance) {
            Err(RecvTimeoutError::Timeout) => {
                // It may have been waiting for the store, which a retention pass can hold as
                // long: again from when that is free.
                drop(
                    self.lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                done.recv_timeout(self.allowance)
            }
            answered => answered,
        }
    }

    /// Start copying one user's spools.
    fn copy(
        &self,
        uid: u32,
        share: Share,
        turn: usize,
        budget: u64,
    ) -> io::Result<Receiver<Vec<Mirrored>>> {
        let (tell, done) = channel();
        let (data, lock) = (self.data.clone(), Arc::clone(&self.lock));
        let pending = Arc::clone(&self.pending);
        std::thread::Builder::new()
            .name("ttxd-owned-copy".into())
            .spawn(move || {
                // Nobody listens once the daemon is stopping.
                let _ = tell.send(share.copy(&data, uid, turn, budget, &lock, &pending));
            })?;
        Ok(done)
    }

    fn report(&mut self, uid: u32, done: Vec<Mirrored>) {
        for m in done {
            let more = (m.more_refused > 0).then(|| format!("and {} more refused", m.more_refused));
            for why in m.refused.into_iter().chain(more) {
                self.say(uid, why);
            }
        }
    }

    /// Say something of a user's spools: each distinct thing once, and a bounded number per uid.
    fn say(&mut self, uid: u32, what: String) {
        let seen = self.logged.entry(uid).or_default();
        if seen.len() < LOGGED_PER_UID && !seen.contains(&what) {
            eprintln!("ttxd: owned spool of uid {uid}: {what}");
            seen.insert(what);
        }
    }
}

impl Share {
    /// Copy at most `budget` bytes of these spools, a different one first each `turn`.
    fn copy(
        self,
        data: &Path,
        uid: u32,
        turn: usize,
        mut budget: u64,
        lock: &Mutex<()>,
        pending: &PendingSpools,
    ) -> Vec<Mirrored> {
        let mut spools = self.queued;
        for spool in self.proxies.into_iter().filter_map(spool_of) {
            if let Ok(key) = spool_key(&spool, uid) {
                spools.entry(key).or_insert_with(|| Arc::new(spool));
            }
        }
        let mut spools: Vec<_> = spools.into_iter().collect();
        let count = spools.len().max(1);
        spools.rotate_left(turn % count);
        let mut done = Vec::new();
        for (key, spool) in spools {
            if budget == 0 {
                break;
            }
            match mirror(&spool, &store_dir(data, uid), uid, (budget, CAP), lock) {
                Ok(m) => {
                    if m.bytes < budget && !m.retry {
                        pending.complete(key, &spool);
                    }
                    budget = budget.saturating_sub(m.bytes);
                    done.push(m);
                }
                Err(e) => eprintln!("ttxd: mirror the spool of uid {uid}: {e}"),
            }
        }
        done
    }
}

/// Where uid `uid`'s owned recordings live in the store.
pub fn store_dir(data: &Path, uid: u32) -> PathBuf {
    data.join("owned").join(uid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;

    fn me() -> u32 {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() }
    }

    /// Open a fixture spool before exercising the descriptor-based mirror.
    fn mirror(src: &Path, dst: &Path, uid: u32, budget: u64, cap: u64) -> io::Result<Mirrored> {
        super::mirror(&File::open(src)?, dst, uid, (budget, cap), &Mutex::new(()))
    }

    /// Passes over `pending` that wait for each user however long it takes.
    fn passes(data: &Path, pending: &Arc<PendingSpools>) -> Passes {
        let long = Duration::from_secs(600);
        Passes::new(data.to_owned(), Arc::default(), Arc::clone(pending), long)
    }

    #[test]
    fn only_the_bound_producer_can_finish_and_a_retry_cannot_hide_an_interruption() {
        let tmp = tempfile::tempdir().expect("store");
        let id = Id::from_u128(1);
        let crashed_id = Id::from_u128(2);
        let owner = PrivateOwner {
            boot: "earlier-boot".into(),
            proxy: Proxy { pid: 7, start: 1 },
        };
        let other = PrivateOwner {
            boot: owner.boot.clone(),
            proxy: Proxy { pid: 7, start: 2 },
        };
        let dir = store_dir(tmp.path(), me()).join(id.to_string());
        bind_private(&dir, &owner).expect("bound");
        assert!(finish_private(tmp.path(), me(), id, &other).is_err());
        assert!(!dir.join(PRIVATE_CLOSED).exists());
        for _ in 0..2 {
            finish_private(tmp.path(), me(), id, &owner).expect("authorized completion");
        }
        assert_eq!(fs::read(dir.join(PRIVATE_CLOSED)).expect("sealed"), b"");
        assert!(!close_ended_private(&dir, "current-boot").expect("already complete"));
        assert!(private_bound(tmp.path(), me(), id, &owner).is_err());

        let crashed = store_dir(tmp.path(), me()).join(crashed_id.to_string());
        bind_private(&crashed, &owner).expect("bound before crash");
        assert!(close_ended_private(&crashed, "current-boot").expect("interrupted"));
        assert!(!close_ended_private(&crashed, "current-boot").expect("already interrupted"));
        assert!(finish_private(tmp.path(), me(), crashed_id, &owner).is_err());
        assert_eq!(
            fs::read(crashed.join(PRIVATE_CLOSED)).expect("sealed"),
            PRIVATE_INTERRUPTED
        );
    }

    #[test]
    fn a_descriptor_reporting_an_error_does_not_prove_the_producer_exited() {
        // Not with a real descriptor: a process another test is starting holds a copy of a
        // pipe's other end for a moment, and the pipe then reports no error.
        for error in [libc::POLLERR, libc::POLLNVAL] {
            assert!(exited(error).is_err());
            assert!(exited(error | libc::POLLIN | libc::POLLHUP).is_err());
        }
        assert!(!exited(0).expect("still running"));
        assert!(exited(libc::POLLIN).expect("ended"));
    }

    #[test]
    fn an_unreadable_binding_is_an_error_rather_than_an_unbound_recording() {
        let tmp = tempfile::tempdir().expect("store");
        assert!(private_owner(tmp.path()).expect("absent").is_none());
        fs::write(tmp.path().join(PRIVATE_OWNER), [0xff]).expect("binding");
        assert!(private_owner(tmp.path()).is_err());
    }

    #[test]
    fn a_tombstone_or_an_unreadable_marker_refuses_completion() {
        let tmp = tempfile::tempdir().expect("store");
        let owner = PrivateOwner {
            boot: "boot".into(),
            proxy: Proxy { pid: 7, start: 1 },
        };
        let buried_id = Id::from_u128(1);
        let buried = store_dir(tmp.path(), me()).join(buried_id.to_string());
        bind_private(&buried, &owner).expect("bound");
        fs::write(buried.join(ttx_log::tombstone::TOMBSTONE), b"").expect("tombstone");
        assert!(finish_private(tmp.path(), me(), buried_id, &owner).is_err());
        assert!(!buried.join(PRIVATE_CLOSED).exists());

        let looped_id = Id::from_u128(2);
        let looped = store_dir(tmp.path(), me()).join(looped_id.to_string());
        bind_private(&looped, &owner).expect("bound");
        let marker = looped.join(PRIVATE_CLOSED);
        std::os::unix::fs::symlink(PRIVATE_CLOSED, &marker).expect("self-referencing marker");
        assert!(finish_private(tmp.path(), me(), looped_id, &owner).is_err());
        assert!(marker.is_symlink());
    }

    #[tokio::test]
    async fn a_pidfd_seals_a_recording_before_the_producer_is_reaped() {
        use std::process::{Command, Stdio};
        use std::time::Duration;

        let tmp = tempfile::tempdir().expect("store");
        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .expect("live producer");
        let pid = child.id();
        let owner = PrivateOwner {
            boot: "test-boot".into(),
            proxy: Proxy {
                pid,
                start: live::start_ticks(pid).expect("start time"),
            },
        };
        let health = Arc::new(Health::new("test".into()));
        let watches = Arc::new(PrivateWatches::new(
            Arc::new(Deleter::new(tmp.path().to_owned())),
            Arc::clone(&health),
            owner.boot.clone(),
        ));
        let id = Id::from_u128(1);
        let dir = store_dir(tmp.path(), me()).join(id.to_string());
        bind_private(&dir, &owner).expect("bound");
        let fd = open_producer(&owner.proxy).expect("pidfd");
        watches.watch(me(), id, owner, &fd);
        drop(child.stdin.take());

        let noticed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let changed = health.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if health
                    .after(0)
                    .0
                    .iter()
                    .any(|n| n.kind == "proxy-interrupted")
                {
                    break;
                }
                changed.await;
            }
        })
        .await;
        let owner = private_owner(&dir).expect("read binding").expect("bound");
        let ended_on_sweep = private_lifetime_ended(&owner, "test-boot");
        assert!(
            child
                .wait()
                .expect("reap after waiting for notice")
                .success()
        );
        noticed.expect("notice before reap");
        assert!(ended_on_sweep.expect("sweep can see the unreaped producer's exit"));
        assert_eq!(
            fs::read(dir.join(PRIVATE_CLOSED)).expect("interruption"),
            PRIVATE_INTERRUPTED
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !watches.active.lock().expect("active").is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the finished watch releases its slot");
    }

    #[test]
    fn private_commits_acknowledge_only_durable_requested_prefixes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let anon = || {
            OpenOptions::new()
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_TMPFILE)
                .open(tmp.path())
                .expect("anonymous file")
        };
        let (mut data, mut index) = (anon(), anon());
        let (recording, segment) = (Id::now(), Id::now());
        let pid = std::process::id();
        let owner = PrivateOwner {
            boot: "test-boot".into(),
            proxy: Proxy {
                pid,
                start: crate::live::start_ticks(pid).expect("process start"),
            },
        };
        data.set_len(BUDGET).expect("make a sparse segment");
        data.seek(SeekFrom::End(0)).expect("seek");
        data.write_all(b"tail").expect("segment tail");
        index.write_all(b"index").expect("index");
        let data_fd = data.as_raw_fd() as u32;
        let index_fd = index.as_raw_fd() as u32;
        let procfs = File::open(format!("/proc/{pid}")).expect("process directory");
        let open = |data_len, index_len| {
            PrivateSegment::open(
                &procfs,
                me(),
                owner.proxy,
                segment,
                (data_fd, data_len),
                (index_fd, index_len),
            )
        };
        let named = File::create(tmp.path().join("named")).expect("named file");
        for bad_fd in [data_fd, named.as_raw_fd() as u32] {
            assert!(
                PrivateSegment::open(
                    &procfs,
                    me(),
                    owner.proxy,
                    segment,
                    (data_fd, 1),
                    (bad_fd, 0)
                )
                .is_err()
            );
        }
        assert!(open(BUDGET + 5, 5).is_err());
        let stale = Proxy {
            start: owner.proxy.start + 1,
            ..owner.proxy
        };
        for (uid, proxy) in [(me() + 1, owner.proxy), (me(), stale)] {
            let refused =
                PrivateSegment::open(&procfs, uid, proxy, segment, (data_fd, 1), (index_fd, 0));
            assert_eq!(
                refused.err().map(|e| e.kind()),
                Some(io::ErrorKind::PermissionDenied)
            );
        }

        let commit = |source: PrivateSegment| {
            let bytes = source.read(tmp.path(), me(), recording)?;
            commit_private(tmp.path(), me(), &owner, recording, bytes)
        };
        let dir = store_dir(tmp.path(), me()).join(recording.to_string());
        let idx_path = dir.join(format!("{segment}.idx"));
        let first = commit(open(BUDGET + 4, 5).expect("source")).expect("partial commit");
        assert_eq!((first.segment_bytes, first.index_bytes), (BUDGET, 0));
        assert!(!idx_path.exists());

        let short = open(BUDGET + 4, 5).expect("source before shrink");
        data.set_len(BUDGET + 2).expect("shrink source");
        assert_eq!(
            commit(short).expect_err("early EOF").kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(!idx_path.exists());
        data.seek(SeekFrom::Start(BUDGET))
            .expect("seek back to tail");
        data.write_all(b"tail").expect("restore segment tail");

        let full = commit(open(BUDGET + 4, 5).expect("source")).expect("remaining commit");
        assert_eq!((full.segment_bytes, full.index_bytes), (BUDGET + 4, 5));
        let stale = commit(open(BUDGET, 0).expect("source")).expect("old watermark");
        assert_eq!((stale.segment_bytes, stale.index_bytes), (BUDGET, 0));
        assert_eq!(fs::read(&idx_path).expect("stored index"), b"index");

        let seg_path = dir.join(format!("{segment}.seg"));
        fs::remove_file(&seg_path).expect("remove retired segment");
        fs::write(expired_marker(&seg_path), b"retention").expect("retire segment");
        assert!(
            commit(open(BUDGET + 4, 5).expect("source"))
                .expect("retirement")
                .expired
        );
        assert!(!seg_path.exists());
        fs::write(dir.join(PRIVATE_CLOSED), b"").expect("close the recording");
        let late = open(BUDGET + 4, 5).expect("previously authenticated source");
        assert_eq!(
            commit(late).expect_err("closed spool stays closed").kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn an_expired_segment_is_not_copied_back() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), b"old").expect("write");
        fs::write(src.join(&t).join("a.idx"), b"i").expect("write");
        fs::write(src.join(&t).join("b.seg"), b"new").expect("write");
        fs::create_dir_all(dst.join(&t)).expect("mkdir");
        fs::write(dst.join(&t).join("a.expired"), b"retention").expect("expire");
        let m = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(m.bytes, 3);
        assert!(!dst.join(&t).join("a.seg").exists());
        assert!(!dst.join(&t).join("a.idx").exists());
        assert!(dst.join(&t).join("b.seg").exists());
    }

    #[test]
    fn a_deleted_recording_is_not_copied_back() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), b"secret").expect("write");
        fs::create_dir_all(dst.join(&t)).expect("mkdir");
        ttx_log::tombstone::bury(&dst.join(&t), "deleted\n").expect("bury");
        let m = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(m.bytes, 0);
        assert!(!dst.join(&t).join("a.seg").exists());
    }

    #[test]
    fn old_spelled_names_are_copied_under_their_uuid_text() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let id = Id::now();
        let [early, late, new, expired] = [(); 4].map(|()| Id::now());
        let (legacy, upper, t) = (
            id.to_legacy(),
            id.to_string().to_uppercase(),
            id.to_string(),
        );
        let put = |dir: &str, name: String, bytes: &[u8]| {
            fs::create_dir_all(src.join(dir)).expect("mkdir");
            fs::write(src.join(dir).join(name), bytes).expect("write");
        };
        // A spool not renamed yet (its session ended before any new `ttx` ran),
        // beside one renamed under a live old writer that then made more.
        put(&legacy, format!("{}.seg", early.to_legacy()), b"old");
        put(&legacy, format!("{}.seg", late.to_legacy()), b"late");
        put(&t, format!("{new}.seg"), b"new");
        // Retention took it in the store: its old name must not bring it back.
        put(&t, format!("{}.seg", expired.to_legacy()), b"gone");
        fs::create_dir_all(dst.join(&t)).expect("mkdir");
        fs::write(
            ttx_log::tombstone::expired_marker(&dst.join(&t).join(format!("{expired}.seg"))),
            b"",
        )
        .expect("marker");
        put(&upper, format!("{new}.seg"), b"upper");
        let m = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(
            m.bytes, 10,
            "both spellings, one recording; expired and uppercase not"
        );
        let copied = |seg: Id| fs::read(dst.join(&t).join(format!("{seg}.seg"))).ok();
        assert_eq!(copied(early).as_deref(), Some(&b"old"[..]));
        assert_eq!(copied(late).as_deref(), Some(&b"late"[..]));
        assert_eq!(copied(new).as_deref(), Some(&b"new"[..]));
        assert_eq!(copied(expired), None);
        assert!(!dst.join(&legacy).exists() && !dst.join(&upper).exists());
    }

    #[test]
    fn growth_is_appended_and_replacements_and_links_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), b"one").expect("write");
        fs::write(src.join(&t).join("notes.txt"), b"ignored").expect("write");
        fs::create_dir_all(src.join("not-an-id")).expect("mkdir");

        let first = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(first.bytes, 3);
        assert!(!dst.join(&t).join("notes.txt").exists());
        assert!(!dst.join("not-an-id").exists());

        let mut f = OpenOptions::new()
            .append(true)
            .open(src.join(&t).join("a.seg"))
            .expect("open");
        f.write_all(b" two").expect("append");
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, u64::MAX)
                .expect("again")
                .bytes,
            4
        );
        assert_eq!(
            fs::read(dst.join(&t).join("a.seg")).expect("read"),
            b"one two"
        );
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, u64::MAX)
                .expect("idle")
                .bytes,
            0
        );

        // Replaced under its name: left alone.
        fs::write(src.join(&t).join("a.seg"), b"XXX two and more").expect("rewrite");
        let refused = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("replaced");
        assert_eq!(refused.bytes, 0);
        assert!(refused.refused[0].contains("changed"), "{refused:?}");

        // A link to something else is never followed.
        std::os::unix::fs::symlink("/etc/hostname", src.join(&t).join("b.seg")).expect("link");
        let linked = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("linked");
        assert!(!dst.join(&t).join("b.seg").exists());
        assert!(
            linked.refused.iter().any(|r| r.contains("b.seg")),
            "{linked:?}"
        );
    }

    #[test]
    fn another_uids_files_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), b"x").expect("write");
        let out = mirror(
            &src,
            &tmp.path().join("store"),
            me() + 1,
            u64::MAX,
            u64::MAX,
        )
        .expect("mirror");
        assert_eq!(out.bytes, 0);
        assert_eq!(out.refused.len(), 1);
    }

    #[test]
    fn mirroring_leaves_a_private_recording_to_its_owner() {
        let temp = tempfile::tempdir().expect("tempdir");
        let spool = temp.path().join("spool");
        let id = Id::now().to_string();
        let source = spool.join(&id);
        fs::create_dir_all(&source).expect("source directory");
        fs::write(source.join("a.seg"), b"recorded").expect("segment");
        for marker in [PRIVATE_OWNER, PRIVATE_OWNER_TEMP] {
            let store = temp.path().join(marker);
            let target = store.join(&id);
            fs::create_dir_all(&target).expect("destination directory");
            fs::write(target.join(marker), b"").expect("owner marker");
            let out = mirror(&spool, &store, me(), u64::MAX, u64::MAX).expect("mirror");
            assert_eq!(out.bytes, 0, "{marker}");
            assert!(!target.join("a.seg").exists());
        }
    }

    #[test]
    fn an_append_checks_source_ownership_and_length_before_copying() {
        let temp = tempfile::tempdir().expect("tempdir");
        let source = temp.path().join("source");
        let destination = temp.path().join("destination");
        fs::write(&source, b"prefix").expect("source");
        fs::write(&destination, b"prefix").expect("destination");
        let append = |uid| {
            let source = File::open(&source).expect("source");
            append_growth(source, &destination, uid, 64, &Mutex::new(()))
        };
        assert!(append(me() + 1).is_err());
        assert_eq!(append(me()).expect("already copied"), Some(0));
        fs::write(&destination, b"prefix and tail").expect("longer destination");
        assert_eq!(append(me()).unwrap_err().to_string(), "shrank in the spool");
    }

    #[test]
    fn what_was_deleted_or_expired_while_it_was_read_is_not_written_back() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp.path().join("source");
        fs::write(&source, b"recorded").expect("source");
        let append = |to: &Path| {
            let source = File::open(&source).expect("source");
            append_growth(source, to, me(), 64, &Mutex::new(())).expect("no refusal")
        };
        for marker in [
            ttx_log::tombstone::TOMBSTONE,
            PRIVATE_OWNER,
            PRIVATE_OWNER_TEMP,
        ] {
            let recording = tmp.path().join(marker);
            fs::create_dir(&recording).expect("recording");
            fs::write(recording.join(marker), b"").expect("marker");
            assert_eq!(append(&recording.join("a.seg")), None, "{marker}");
            assert!(!recording.join("a.seg").exists(), "{marker}");
        }
        let expired = tmp.path().join("a.seg");
        fs::write(expired_marker(&expired), b"").expect("marker");
        assert_eq!(append(&expired), None);
        assert!(!expired.exists());

        let grown = tmp.path().join("b.seg");
        fs::write(&grown, b"re").expect("stored");
        let ahead = Ahead::read(&mut File::open(&source).expect("source"), 2, 64).expect("read");
        fs::write(&grown, b"reco").expect("another writer");
        let written = ahead
            .append_to(&grown, &Mutex::new(()))
            .expect("no refusal");
        assert_eq!(written, None);
        assert_eq!(fs::read(&grown).expect("stored"), b"reco");
    }

    #[test]
    fn a_private_commit_read_before_the_store_changed_writes_nothing() {
        let tmp = tempfile::tempdir().expect("store");
        let source = Source::new(tmp.path());
        let (recording, segment) = (Id::from_u128(1), Id::from_u128(2));
        source
            .commit(tmp.path(), recording, segment, (4, 4))
            .expect("first");
        let opened = PrivateSegment::open(
            &source.procfs,
            me(),
            source.proxy,
            segment,
            (source.data.as_raw_fd() as u32, 8),
            (source.index.as_raw_fd() as u32, 8),
        );
        let read = opened
            .and_then(|s| s.read(tmp.path(), me(), recording))
            .expect("read");
        let stored = store_dir(tmp.path(), me()).join(format!("{recording}/{segment}.seg"));
        fs::write(&stored, b"dd").expect("another copy");
        commit_private(tmp.path(), me(), &source.owner(), recording, read)
            .expect_err("not what was read for");
        assert_eq!(fs::read(&stored).expect("stored"), b"dd");
    }

    #[test]
    fn a_user_who_takes_too_long_is_left_to_a_later_pass() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pending = Arc::new(PendingSpools::default());
        let id = Id::from_u128(1).to_string();
        queue_spools(tmp.path(), &pending, 1, |_, dir| {
            fs::create_dir(dir.join(&id)).expect("terminal");
            fs::write(dir.join(&id).join("a.seg"), b"x").expect("segment");
        })
        .expect("queued");
        let mut passes = passes(tmp.path(), &pending);
        let copied = store_dir(tmp.path(), me()).join(&id).join("a.seg");

        // An earlier copy for this user has not ended: no second is begun beside it.
        let (tell, late) = channel();
        passes.late.insert(me(), late);
        passes.once(&[]);
        assert!(!copied.exists());
        assert_eq!(pending.late(), [me()]);
        let mut refused = Mirrored::default();
        refused.refuse("heard late".into());
        tell.send(vec![refused]).expect("still listened to");

        // Nor one while as many others as may be have not ended.
        let others: Vec<_> = (1..=MAX_LATE as u32)
            .map(|n| {
                let (tell, late) = channel();
                passes.late.insert(me() + n, late);
                tell
            })
            .collect();
        passes.once(&[]);
        assert!(passes.logged[&me()].contains("heard late"));
        assert_eq!(pending.late().len(), MAX_LATE);
        assert!(!copied.exists());

        drop(others);
        passes.once(&[]);
        assert_eq!(fs::read(copied).expect("copied"), b"x");
        assert!(pending.snapshot().is_empty());
        assert!(pending.late().is_empty());
    }

    #[test]
    fn a_live_proxys_spool_is_mirrored_from_its_root() {
        use std::process::{Command, Stdio};

        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        let id = Id::now().to_string();
        fs::create_dir_all(src.join(&id)).expect("recording");
        fs::write(src.join(&id).join("a.seg"), b"recorded").expect("segment");
        let mut proxy = Command::new("/bin/cat")
            .env("TTX_SPOOL", &src)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("proxy process");
        // Wait for userspace before reading the child's procfs entries.
        proxy
            .stdin
            .as_mut()
            .expect("proxy stdin")
            .write_all(b"x")
            .expect("send probe");
        let mut probe = [0];
        proxy
            .stdout
            .as_mut()
            .expect("proxy stdout")
            .read_exact(&mut probe)
            .expect("read probe");
        assert_eq!(probe, *b"x");
        passes(tmp.path(), &Arc::default()).once(&[proxy.id()]);
        drop(proxy.stdin.take());
        assert!(proxy.wait().expect("wait for proxy").success());
        let mirrored = store_dir(tmp.path(), me()).join(&id).join("a.seg");
        assert_eq!(fs::read(mirrored).expect("mirrored segment"), b"recorded");
    }

    #[test]
    fn a_closed_spool_is_mirrored_across_the_pass_budget() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        let id = Id::now().to_string();
        fs::create_dir_all(src.join(&id)).expect("recording");
        let segment = src.join(&id).join("a.seg");
        let mut file = File::create(&segment).expect("segment");
        file.set_len(BUDGET).expect("fill a pass");
        file.seek(SeekFrom::End(0)).expect("seek");
        file.write_all(b"tail").expect("write tail");
        drop(file);

        let pending = Arc::new(PendingSpools::default());
        let root = File::open(src).expect("spool directory");
        let fd = root.as_raw_fd() as u32;
        let pid = std::process::id();
        assert_eq!(
            pending
                .queue(me() + 1, pid, fd)
                .expect_err("other UID")
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        pending.queue(me(), pid, fd).expect("queue own spool");
        drop(root);

        let mut passes = passes(tmp.path(), &pending);
        let mirrored = store_dir(tmp.path(), me()).join(id).join("a.seg");
        passes.once(&[]);
        assert_eq!(mirrored.metadata().expect("first copy").len(), BUDGET);
        passes.once(&[]);
        let mut copy = File::open(mirrored).expect("completed copy");
        copy.seek(SeekFrom::Start(BUDGET)).expect("seek");
        let mut tail = Vec::new();
        copy.read_to_end(&mut tail).expect("read tail");
        assert_eq!(tail, b"tail");
        assert!(pending.snapshot().is_empty());
    }

    #[test]
    fn a_pass_copies_within_its_budget_and_nothing_past_the_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), vec![7u8; 1000]).expect("write");
        assert_eq!(
            mirror(&src, &dst, me(), 300, u64::MAX).expect("1").bytes,
            300
        );
        assert_eq!(
            mirror(&src, &dst, me(), 300, u64::MAX).expect("2").bytes,
            300
        );
        // The cap counts what the store already takes on disk: blocks and
        // a charge per file, so one small file costs at least a block.
        let (held, files) = du(&dst);
        assert_eq!(files, 1);
        assert!(held >= 4096 + PER_FILE, "{held}");
        assert_eq!(
            mirror(&src, &dst, me(), 300, held + 50).expect("3").bytes,
            50
        );
        let full = mirror(&src, &dst, me(), 300, held).expect("4");
        assert_eq!(full.bytes, 0);
        assert!(full.refused[0].contains("cap"));
    }

    #[test]
    fn refusals_are_bounded() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        fs::create_dir_all(&src).expect("mkdir");
        for _ in 0..20 {
            fs::write(src.join(Id::now().to_string()), b"").expect("write");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let out =
            mirror(&src, &tmp.path().join("store"), me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(out.refused.len(), MAX_REFUSALS);
        assert!(out.more_refused > 0);
    }

    #[test]
    fn many_small_files_stop_at_the_cap_within_one_pass() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        for i in 0..50 {
            fs::write(src.join(&t).join(format!("{i}.seg")), b"x").expect("write");
        }
        let two_files = 2 * (PER_FILE + 4096);
        for (cap, kept) in [(two_files, 2), (two_files - 1, 1)] {
            let dst = tmp.path().join(format!("store-{cap}"));
            let out = mirror(&src, &dst, me(), u64::MAX, cap).expect("mirror");
            assert_eq!(out.bytes, kept, "{out:?}");
            assert_eq!(out.retry, kept == 1, "{out:?}");
            if out.retry {
                let retried = mirror(&src, &dst, me(), u64::MAX, two_files).expect("retry");
                assert_eq!(retried.bytes, 1, "{retried:?}");
            }
        }
    }

    #[test]
    fn a_spool_path_cannot_climb_out_of_the_proxys_root() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("home/u/spool")).expect("mkdir");
        fs::write(root.join("home/u/spool/inside"), b"").expect("write");
        // An absolute link inside the "container" means its own /etc.
        fs::create_dir_all(root.join("etc")).expect("mkdir");
        std::os::unix::fs::symlink("/etc", root.join("home/u/link")).expect("link");
        let r = fs::File::open(&root).expect("open root");
        let names = |dir: File| {
            fs::read_dir(fd_path(&dir))
                .expect("read")
                .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
                .collect::<Vec<_>>()
        };
        let spool = open_in_root(&r, Path::new("/home/u/spool")).expect("spool");
        assert!(
            rustix::io::fcntl_getfd(&spool)
                .expect("descriptor flags")
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        assert_eq!(names(spool), vec!["inside"]);
        assert!(open_in_root(&r, Path::new("/home/u/spool/inside")).is_none());
        // `..` past the root stays at the root.
        let up = open_in_root(&r, Path::new("/../../../home/u/spool")).expect("up");
        assert_eq!(names(up), vec!["inside"]);
        // The link resolves to the root's /etc (empty), not the host's.
        let etc = open_in_root(&r, Path::new("/home/u/link")).expect("etc");
        assert!(names(etc).is_empty());
        let system_root = File::open("/").expect("system root");
        assert!(open_in_root(&system_root, &fd_path(&r)).is_none());
    }

    #[test]
    fn a_terminal_directory_swapped_for_a_link_is_not_followed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).expect("mkdir");
        fs::write(elsewhere.join("a.seg"), b"secret").expect("write");
        fs::create_dir_all(&src).expect("mkdir");
        let t = Id::now().to_string();
        std::os::unix::fs::symlink(&elsewhere, src.join(&t)).expect("link");
        let out = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(out.bytes, 0);
        assert!(!dst.join(&t).exists());
    }

    const DENIED: io::ErrorKind = io::ErrorKind::PermissionDenied;
    const QUOTA: io::ErrorKind = io::ErrorKind::QuotaExceeded;

    fn owner_of(pid: u32, start: u64, boot: &str) -> PrivateOwner {
        PrivateOwner {
            boot: boot.into(),
            proxy: Proxy { pid, start },
        }
    }

    fn watches_of(data: &Path, boot: &str) -> Arc<PrivateWatches> {
        Arc::new(PrivateWatches::new(
            Arc::new(Deleter::new(data.to_owned())),
            Arc::new(Health::new("test".into())),
            boot.into(),
        ))
    }

    /// A process that lives until its input closes.
    fn producer() -> (std::process::Child, u32, u64) {
        let child = std::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("live producer");
        let pid = child.id();
        (child, pid, live::start_ticks(pid).expect("start time"))
    }

    /// This process's unlinked data and index files, as a proxy hands them over.
    struct Source {
        data: File,
        index: File,
        procfs: File,
        proxy: Proxy,
    }

    impl Source {
        fn new(dir: &Path) -> Source {
            let anon = || {
                OpenOptions::new()
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_TMPFILE)
                    .open(dir)
                    .expect("anonymous file")
            };
            let pid = std::process::id();
            let source = Source {
                data: anon(),
                index: anon(),
                procfs: File::open(format!("/proc/{pid}")).expect("process directory"),
                proxy: Proxy {
                    pid,
                    start: live::start_ticks(pid).expect("process start"),
                },
            };
            (&source.data).write_all(&[b'd'; 32]).expect("data");
            (&source.index).write_all(&[b'i'; 32]).expect("index");
            source
        }

        fn owner(&self) -> PrivateOwner {
            owner_of(self.proxy.pid, self.proxy.start, "test-boot")
        }

        fn commit(
            &self,
            store: &Path,
            recording: Id,
            segment: Id,
            (data, index): (u64, u64),
        ) -> io::Result<(u64, u64)> {
            let opened = PrivateSegment::open(
                &self.procfs,
                me(),
                self.proxy,
                segment,
                (self.data.as_raw_fd() as u32, data),
                (self.index.as_raw_fd() as u32, index),
            )?;
            let bytes = opened.read(store, me(), recording)?;
            commit_private(store, me(), &self.owner(), recording, bytes)
                .map(|reply| (reply.segment_bytes, reply.index_bytes))
        }
    }

    #[tokio::test]
    async fn a_restart_resumes_live_watches_and_closes_ended_recordings() {
        let tmp = tempfile::tempdir().expect("store");
        let (mut child, pid, start) = producer();
        let user = store_dir(tmp.path(), me());
        let ids: Vec<Id> = (10..16).map(Id::from_u128).collect();
        let [ended, earlier, live, buried, finished, misspelled] = ids[..] else {
            unreachable!()
        };
        let uppercase = misspelled.to_string().to_uppercase();
        assert_ne!(uppercase, misspelled.to_string());
        let dir = |id: Id| user.join(id.to_string());
        bind_private(&dir(ended), &owner_of(pid, start + 1, "boot")).expect("bound");
        bind_private(&dir(earlier), &owner_of(pid, start, "earlier")).expect("bound");
        for id in [live, buried, finished] {
            bind_private(&dir(id), &owner_of(pid, start, "boot")).expect("bound");
        }
        bind_private(&user.join(uppercase), &owner_of(pid, start, "boot")).expect("bound");
        fs::write(dir(buried).join(ttx_log::tombstone::TOMBSTONE), b"").expect("tombstone");
        fs::write(dir(finished).join(PRIVATE_CLOSED), b"").expect("completion");

        let watches = watches_of(tmp.path(), "boot");
        watches.restore();
        let closed = |id| fs::read(dir(id).join(PRIVATE_CLOSED)).ok();
        let interrupted = Some(PRIVATE_INTERRUPTED.to_vec());
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let active = watches.active.lock().expect("active").clone();
                if closed(ended) == interrupted
                    && closed(earlier) == interrupted
                    && active.contains(&(me(), live))
                    && Arc::strong_count(&watches) == 1 + active.len()
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("restored");
        let active = watches.active.lock().expect("active").clone();
        assert_eq!(active, HashSet::from([(me(), live)]));
        assert_eq!(closed(live), None);
        assert_eq!(closed(buried), None);
        assert_eq!(closed(finished), Some(Vec::new()));
        drop(child.stdin.take());
        child.wait().expect("reap");
    }

    #[tokio::test]
    async fn watches_are_bounded_per_user_and_single_per_recording() {
        let tmp = tempfile::tempdir().expect("store");
        let (mut child, pid, start) = producer();
        let watches = watches_of(tmp.path(), "boot");
        let fd = open_producer(&Proxy { pid, start }).expect("pidfd");
        let watch =
            |n: u128| watches.watch(me(), Id::from_u128(n), owner_of(pid, start, "boot"), &fd);
        watch(0);
        watch(0);
        assert_eq!(Arc::strong_count(&watches), 2);
        (1..=64).for_each(watch);
        assert_eq!(watches.active.lock().expect("active").len(), 64);
        assert_eq!(Arc::strong_count(&watches), 65);
        drop(child.stdin.take());
        child.wait().expect("reap");
    }

    #[test]
    fn an_interruption_leaves_buried_and_finished_recordings_alone() {
        let tmp = tempfile::tempdir().expect("store");
        let watches = watches_of(tmp.path(), "boot");
        let owner = owner_of(7, 1, "boot");
        let dir = |n: u128| store_dir(tmp.path(), me()).join(Id::from_u128(n).to_string());
        for n in 1..=3 {
            bind_private(&dir(n), &owner).expect("bound");
        }
        fs::write(dir(1).join(ttx_log::tombstone::TOMBSTONE), b"").expect("tombstone");
        fs::write(dir(2).join(PRIVATE_CLOSED), b"").expect("completion");
        for n in 1..=3 {
            watches.interrupt(me(), Id::from_u128(n), &owner);
        }
        assert!(!dir(1).join(PRIVATE_CLOSED).exists());
        assert_eq!(fs::read(dir(2).join(PRIVATE_CLOSED)).expect("marker"), b"");
        assert_eq!(
            fs::read(dir(3).join(PRIVATE_CLOSED)).expect("marker"),
            PRIVATE_INTERRUPTED
        );
    }

    #[test]
    fn a_binding_admits_only_its_owner_while_the_recording_is_open() {
        let tmp = tempfile::tempdir().expect("store");
        let (owner, other) = (owner_of(7, 1, "boot"), owner_of(7, 2, "boot"));
        let id = Id::from_u128(1);
        let dir = store_dir(tmp.path(), me()).join(id.to_string());
        let bound = |who| private_bound(tmp.path(), me(), id, who);
        assert!(!bound(&owner).expect("unbound"));
        bind_private(&dir, &owner).expect("bound");
        assert!(bound(&owner).expect("bound"));
        assert_eq!(bound(&other).expect_err("foreign").kind(), DENIED);
        fs::write(dir.join(ttx_log::tombstone::TOMBSTONE), b"").expect("tombstone");
        assert_eq!(bound(&owner).expect_err("buried").kind(), DENIED);
    }

    #[test]
    fn private_commits_refuse_buried_foreign_and_occupied_recordings() {
        let tmp = tempfile::tempdir().expect("store");
        let source = Source::new(tmp.path());
        let segment = Id::from_u128(100);
        let dir = |n: u128| store_dir(tmp.path(), me()).join(Id::from_u128(n).to_string());
        let commit = |n: u128, lens| source.commit(tmp.path(), Id::from_u128(n), segment, lens);

        bind_private(&dir(1), &source.owner()).expect("bound");
        fs::write(dir(1).join(ttx_log::tombstone::TOMBSTONE), b"").expect("tombstone");
        assert_eq!(commit(1, (4, 4)).expect_err("buried").kind(), DENIED);

        bind_private(&dir(2), &owner_of(source.proxy.pid, 0, "test-boot")).expect("bound");
        assert_eq!(commit(2, (4, 4)).expect_err("foreign").kind(), DENIED);

        fs::create_dir_all(dir(3)).expect("recording");
        // The same bytes as the source, so only its kind can refuse it as a destination below.
        fs::write(dir(3).join("a.seg"), [b'd'; 32]).expect("segment");
        assert_eq!(commit(3, (4, 4)).expect_err("occupied").kind(), DENIED);

        fs::create_dir_all(dir(4)).expect("recording");
        fs::write(dir(4).join(PRIVATE_OWNER_TEMP), b"").expect("crashed bind");
        assert_eq!(commit(4, (4, 4)).expect("claimed"), (4, 4));

        // A second segment of the bound recording, whose destination is a link.
        let linked = dir(4).join(format!("{}.seg", Id::from_u128(101)));
        std::os::unix::fs::symlink(dir(3).join("a.seg"), &linked).expect("link");
        let refused = source.commit(tmp.path(), Id::from_u128(4), Id::from_u128(101), (4, 4));
        assert_eq!(
            refused.expect_err("link").kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(target_len(&dir(3).join("a.seg").join("below")).is_err());
        fs::remove_file(linked).expect("unlink");
        assert_eq!(
            source
                .commit(tmp.path(), Id::from_u128(4), Id::from_u128(101), (4, 4))
                .expect("second segment"),
            (4, 4)
        );

        (&source.data).seek(SeekFrom::Start(0)).expect("seek");
        (&source.data)
            .write_all(b"XXXX")
            .expect("rewrite the committed prefix");
        assert_eq!(
            commit(4, (8, 4)).expect_err("changed").kind(),
            io::ErrorKind::InvalidInput
        );
        let stored = dir(4).join(format!("{segment}.seg"));
        assert_eq!(fs::read(stored).expect("stored"), b"dddd");
    }

    #[test]
    fn a_private_commit_spends_one_budget_across_the_segment_and_its_index() {
        let tmp = tempfile::tempdir().expect("store");
        let source = Source::new(tmp.path());
        source.data.set_len(BUDGET - 2).expect("sparse segment");
        let reply = source.commit(
            tmp.path(),
            Id::from_u128(1),
            Id::from_u128(2),
            (BUDGET - 2, 5),
        );
        assert_eq!(reply.expect("commit"), (BUDGET - 2, 2));
    }

    #[test]
    fn a_private_commit_charges_new_files_and_stops_at_the_cap() {
        let tmp = tempfile::tempdir().expect("store");
        let source = Source::new(tmp.path());
        let user = store_dir(tmp.path(), me());
        fs::create_dir_all(user.join("filler")).expect("filler");
        let filler = File::create(user.join("filler/fill.seg")).expect("filler");
        // Leave exactly `room` bytes below the cap.
        let leave = |room: u64| {
            filler.set_len(0).expect("reset");
            let (held, _) = spool_usage(&user, |m| m.len().max(m.blocks().saturating_mul(512)));
            filler.set_len(CAP - held - room).expect("fill");
        };
        let file = PER_FILE + 4096;
        let segment = Id::from_u128(100);
        let commit = |n: u128, lens| source.commit(tmp.path(), Id::from_u128(n), segment, lens);

        // A binding, a segment and an index are three new files.
        leave(3 * file + 8192 + 10);
        assert_eq!(commit(1, (20, 4)).expect("partial"), (10, 0));
        // An empty segment or index is not created, so it is not charged.
        leave(2 * file + 8192 + 10);
        assert_eq!(commit(2, (0, 20)).expect("index only"), (0, 10));
        leave(2 * file + 8192 + 10);
        assert_eq!(commit(3, (20, 0)).expect("segment only"), (10, 0));
        // Growth of files the store already holds is charged by its bytes.
        leave(CAP / 2);
        assert_eq!(commit(4, (4, 4)).expect("first"), (4, 4));
        leave(8192 + 10);
        assert_eq!(commit(4, (24, 4)).expect("segment growth"), (14, 4));
        leave(8192 + 10);
        assert_eq!(commit(4, (14, 14)).expect("index growth"), (14, 14));

        // With no budget left, anything new is refused and a plain retry is not.
        leave(file + 8192);
        assert_eq!(commit(5, (0, 0)).expect_err("binding").kind(), QUOTA);
        assert!(!user.join(Id::from_u128(5).to_string()).exists());
        leave(8192);
        assert_eq!(commit(4, (24, 14)).expect_err("segment").kind(), QUOTA);
        assert_eq!(commit(4, (14, 20)).expect_err("index").kind(), QUOTA);
        assert_eq!(commit(4, (14, 14)).expect("retry"), (14, 14));
    }

    #[test]
    #[ignore = "creates 100,000 files, about five seconds: run with --ignored when the file cap changes"]
    fn a_users_file_count_is_capped_for_commits_and_mirroring() {
        let tmp = tempfile::tempdir().expect("store");
        let source = Source::new(tmp.path());
        let user = store_dir(tmp.path(), me());
        let bulk = user.join("bulk");
        fs::create_dir_all(&bulk).expect("bulk");
        for n in 0..MAX_FILES - 3 {
            File::create(bulk.join(n.to_string())).expect("file");
        }
        let commit =
            |n: u128| source.commit(tmp.path(), Id::from_u128(n), Id::from_u128(100), (1, 1));
        assert_eq!(commit(1).expect("the last three files"), (1, 1));
        assert_eq!(commit(2).expect_err("over the cap").kind(), QUOTA);

        for n in 0..4 {
            fs::remove_file(bulk.join(n.to_string())).expect("make room for four");
        }
        let spool = tmp.path().join("spool");
        let terminal = spool.join(Id::from_u128(3).to_string());
        fs::create_dir_all(&terminal).expect("terminal");
        for n in 0..5 {
            fs::write(terminal.join(format!("{n}.seg")), b"x").expect("segment");
        }
        let out = mirror(&spool, &user, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(out.bytes, 4, "{out:?}");
        assert!(out.refused[0].contains("file cap"), "{out:?}");
    }

    #[test]
    fn mirroring_charges_a_new_file_its_block_and_growth_its_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let terminal = src.join(Id::from_u128(1).to_string());
        fs::create_dir_all(&terminal).expect("mkdir");
        for name in ["a.seg", "b.seg"] {
            fs::write(terminal.join(name), b"x").expect("write");
        }
        let one_file = PER_FILE + 4096;
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, one_file)
                .expect("1")
                .bytes,
            1
        );
        let (held, _) = du(&dst);
        let short = mirror(&src, &dst, me(), u64::MAX, held + one_file - 1).expect("short");
        assert_eq!((short.bytes, short.retry), (0, true), "{short:?}");
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, held + one_file)
                .expect("2")
                .bytes,
            1
        );

        for name in ["a.seg", "b.seg"] {
            fs::write(terminal.join(name), b"xy").expect("grow");
        }
        let (held, _) = du(&dst);
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, held + 2)
                .expect("growth")
                .bytes,
            2
        );
    }

    #[test]
    fn an_empty_spool_file_takes_no_room_from_a_real_one() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let terminal = src.join(Id::from_u128(1).to_string());
        fs::create_dir_all(&terminal).expect("mkdir");
        // Listed in creation order or its reverse, an empty file precedes the real one.
        for n in 0..16 {
            if n == 8 {
                fs::write(terminal.join("real.seg"), b"x").expect("write");
            }
            fs::write(terminal.join(format!("{n}.seg")), b"").expect("write");
        }
        let out = mirror(&src, &dst, me(), u64::MAX, PER_FILE + 4096).expect("mirror");
        assert_eq!(out.bytes, 1, "{out:?}");
    }

    #[test]
    fn a_spool_entry_is_opened_close_on_exec() {
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("a.seg"), b"").expect("write");
        let parent = File::open(tmp.path()).expect("directory");
        let file = open_at(&parent, Path::new("a.seg"), rustix::fs::OFlags::empty()).expect("open");
        assert!(
            rustix::io::fcntl_getfd(&file)
                .expect("descriptor flags")
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
    }

    /// Queue `n` fresh spool directories of this user, each holding `entries(i)`.
    fn queue_spools(
        root: &Path,
        pending: &PendingSpools,
        n: usize,
        fill: impl Fn(usize, &Path),
    ) -> io::Result<()> {
        for i in 0..n {
            let dir = tempfile::tempdir_in(root)?.keep();
            fill(i, &dir);
            let spool = File::open(dir)?;
            pending.queue(me(), std::process::id(), spool.as_raw_fd() as u32)?;
        }
        Ok(())
    }

    #[test]
    fn queued_spools_are_bounded_per_user() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pending = Arc::new(PendingSpools::default());
        queue_spools(tmp.path(), &pending, PENDING_PER_UID, |_, _| ()).expect("within the bound");
        fs::create_dir(tmp.path().join("again")).expect("one more spool");
        let again = File::open(tmp.path().join("again")).expect("one more spool");
        let queue =
            |spool: &File| pending.queue(me(), std::process::id(), spool.as_raw_fd() as u32);
        assert_eq!(
            queue(&again).expect_err("past the bound").kind(),
            io::ErrorKind::WouldBlock
        );
        let (_, held) = pending.snapshot().pop_first().expect("queued");
        queue(&held).expect("a queued spool may queue again at the bound");
    }

    #[test]
    fn a_pass_serves_every_spool_and_another_goes_first_next_time() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let user = store_dir(tmp.path(), me());
        let pending = Arc::new(PendingSpools::default());
        let mut passes = passes(tmp.path(), &pending);
        passes.once(&[]);

        let small = |i: usize, dir: &Path| {
            let terminal = dir.join(Id::from_u128(i as u128).to_string());
            fs::create_dir(&terminal).expect("terminal");
            fs::write(terminal.join("a.seg"), b"x").expect("segment");
        };
        queue_spools(tmp.path(), &pending, 2, small).expect("queued");
        passes.once(&[]);
        for i in 0..2u128 {
            assert!(
                user.join(Id::from_u128(i).to_string())
                    .join("a.seg")
                    .exists()
            );
        }
        assert!(pending.snapshot().is_empty());
        assert!(passes.logged.is_empty(), "{:?}", passes.logged);

        let large = |i: usize, dir: &Path| {
            let terminal = dir.join(Id::from_u128(10 + i as u128).to_string());
            fs::create_dir(&terminal).expect("terminal");
            let segment = File::create(terminal.join("a.seg")).expect("segment");
            segment.set_len(BUDGET + 4).expect("more than a pass");
        };
        queue_spools(tmp.path(), &pending, 2, large).expect("queued");
        let copied = |i: u128| {
            let segment = user.join(Id::from_u128(10 + i).to_string()).join("a.seg");
            segment.metadata().map_or(0, |m| m.len())
        };
        passes.once(&[]);
        assert_eq!(copied(0) + copied(1), BUDGET);
        passes.once(&[]);
        assert_eq!((copied(0), copied(1)), (BUDGET, BUDGET));
    }

    #[test]
    fn each_refusal_is_logged_once_up_to_a_bound_per_user() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pending = Arc::new(PendingSpools::default());
        let mut passes = passes(tmp.path(), &pending);
        // Files named like terminals: each is refused by name.
        let junk = |count: usize| {
            move |i: usize, dir: &Path| {
                for n in 0..count {
                    let name = Id::from_u128((i * 100 + n) as u128 + (count as u128) * 10_000);
                    fs::write(dir.join(name.to_string()), b"").expect("junk");
                }
            }
        };
        queue_spools(tmp.path(), &pending, 1, junk(MAX_REFUSALS + 1)).expect("queued");
        passes.once(&[]);
        assert_eq!(passes.logged[&me()].len(), MAX_REFUSALS + 1);
        assert!(
            passes.logged[&me()].contains("and 1 more refused"),
            "{:?}",
            passes.logged
        );
        queue_spools(tmp.path(), &pending, 1, junk(MAX_REFUSALS)).expect("queued");
        passes.once(&[]);
        assert_eq!(
            passes.logged[&me()].len(),
            2 * MAX_REFUSALS + 1,
            "{:?}",
            passes.logged
        );
        queue_spools(tmp.path(), &pending, 3, junk(MAX_REFUSALS - 1)).expect("queued");
        passes.once(&[]);
        assert_eq!(passes.logged[&me()].len(), LOGGED_PER_UID);
    }

    #[test]
    fn the_mirror_thread_waits_for_its_pass_unless_the_daemon_is_stopping() {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc::{TryRecvError, channel};
        static STOPPING: AtomicBool = AtomicBool::new(true);
        static RUNNING: AtomicBool = AtomicBool::new(false);
        let tmp = tempfile::tempdir().expect("tempdir");
        let start = |stop| {
            let (pass, passes) = channel();
            let proxies = move || {
                let _ = pass.send(());
                Vec::new()
            };
            spawn(
                tmp.path().to_owned(),
                proxies,
                Arc::default(),
                Arc::default(),
                stop,
            )
            .expect("thread");
            passes
        };
        assert!(start(&STOPPING).recv().is_err());
        assert_eq!(start(&RUNNING).try_recv(), Err(TryRecvError::Empty));
    }
}
