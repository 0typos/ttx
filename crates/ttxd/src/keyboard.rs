//! Whose keyboard "typed by hand" is (decision 57). A `ttx` proxy attests that a command
//! was typed at its keyboard, and names that keyboard: itself, or a detachable session's
//! attached writer. That keyboard reads a terminal, and whatever holds that terminal's
//! outer side (its pty master) writes what the proxy reads as typed. So the daemon, as
//! root, finds every process holding that master (`/proc/<pid>/fdinfo`'s `tty-index`, in
//! the same devpts instance) and accepts only a terminal root lists in `ttxd.toml`
//! (`[attestation] terminals`, by the executable's file name, of a root-owned file in a
//! root-owned directory, on no `nosuid` or FUSE mount), or another `ttx` proxy of the
//! caller's, running the daemon's configured `ttx`, that the keyboard leads the foreground
//! of, asked where its own input comes from now, and so on outwards. Every process on the way must be in init's user and mount namespaces
//! (where a user cannot bind-mount `script` over a listed terminal, or make a private
//! devpts) and have no debugger attached. `script`, `expect` or a pty module in an
//! unlisted program holding it is refused. A listed program that runs code it is given
//! still passes: docs/operator.md has the residual.

use std::cell::Cell;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// `[attestation] terminals` when root names none: common terminal emulators, and OpenSSH's
/// and mosh's servers. Not the multiplexers: their remote control (`tmux send-keys`) types
/// as naively as `script` does, wherever one is installed, so root lists them by choice.
/// Terminator is a Python program (its executable is python's), so no entry names it.
pub const DEFAULT_TERMINALS: &[&str] = &[
    "kitty",
    "ghostty",
    "foot",
    "alacritty",
    "wezterm-gui",
    "gnome-terminal-server",
    "kgx",
    "konsole",
    "xterm",
    "ptyxis",
    "ptyxis-agent",
    "tilix",
    "urxvt",
    "urxvtd",
    "st",
    "sshd",
    "sshd-session",
    "mosh-server",
];

/// [`DEFAULT_TERMINALS`], owned.
pub fn default_terminals() -> Vec<String> {
    DEFAULT_TERMINALS.iter().map(|&t| t.to_owned()).collect()
}

/// Root's `[attestation] terminals`, read once at start.
static TERMINALS: OnceLock<Vec<String>> = OnceLock::new();

/// Take root's `[attestation] terminals` (the daemon's start, once).
pub fn set_terminals(terminals: Vec<String>) {
    let _ = TERMINALS.set(terminals);
}

/// Root's `[attestation] terminals`, or the defaults where none was set.
pub fn terminals() -> &'static [String] {
    TERMINALS.get_or_init(default_terminals)
}

/// The daemon's configured `ttx` binary, set once at start.
static TTX: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Take the daemon's configured `ttx` binary (the daemon's start, once).
pub fn set_ttx(binary: Option<PathBuf>) {
    let _ = TTX.set(binary);
}

/// The `ttx` every proxy on the way must run: the configured binary, or the one beside
/// the daemon where none was set.
pub fn ttx() -> Option<&'static Path> {
    TTX.get_or_init(crate::indexer::default_binary).as_deref()
}

/// How many terminals out from the caller's the check follows: no real nesting is this
/// deep, and a loop must end.
const DEPTH: usize = 8;

/// A process: its pid and start (clock ticks since boot).
pub type Pin = (u32, u64);

/// One step of a check that passed: the `ttx` proxy asked, the process it was asked
/// about, the keyboard it named, and what held that keyboard's terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub proxy: Pin,
    pub about: u32,
    pub pin: Pin,
    pub holders: Vec<Pin>,
}

/// A caller asked again and again (a command watch) keeps the hops of its last pass
/// here: while every proxy on the way names the same keyboard, the terminals are not
/// searched again.
pub type Passed = Mutex<Option<Vec<Hop>>>;

/// A process's executable, as the check needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exe {
    /// Its file name (what `[attestation] terminals` lists).
    pub name: String,
    /// The file and its directory are root's and written by no one else, on no `nosuid`
    /// mount (every mount a user can make: FUSE, udisks, a user namespace's) and no FUSE
    /// one: a user cannot have named a copy of `script` after a listed terminal.
    pub root_owned: bool,
    /// Device and inode, to tell a `ttx` from anything else.
    pub id: (u64, u64),
}

/// A pseudo-terminal's slave, as `stat` shows it: the device of its devpts instance, and
/// its own device number. Every instance numbers its terminals from 0 alike.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pts {
    pub dev: u64,
    pub rdev: u64,
}

impl Pts {
    /// Its number in its instance (`tty-index`), as live.rs reads one from tty_nr.
    fn index(self) -> u32 {
        (libc::major(self.rdev) - 136) * 256 + libc::minor(self.rdev)
    }
}

/// The terminal a process reads its keys from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tty {
    /// A virtual console (tty1-tty63): the kernel drives it, no process holds it.
    Console,
    Pts(Pts),
}

/// What the check reads of processes: `/proc` and the proxies' answers ([`Proc`]), or a
/// test's table.
pub trait Procs {
    /// The terminal on its stdin, if that is one, is its controlling terminal, and its
    /// process group leads that terminal's foreground.
    fn stdin_tty(&self, pid: u32) -> Option<Tty>;
    /// The device of the host's devpts instance (init's `/dev/pts`).
    fn host_devpts(&self) -> Option<u64>;
    /// Every process holding the master of `pts`, in its own devpts instance, pinned by
    /// its start as the search found it, for a check of `uid`'s.
    fn masters(&self, uid: u32, pts: Pts) -> Result<Vec<Pin>, Unsearched>;
    /// The file name of its executable, for a refusal: read without reaching its file.
    fn name(&self, pid: u32) -> Option<String>;
    fn exe(&self, pid: u32) -> Option<Exe>;
    /// A debugger is attached (or it cannot be told).
    fn traced(&self, pid: u32) -> bool;
    /// It is outside init's user or mount namespace (or it cannot be told).
    fn foreign(&self, pid: u32) -> bool;
    /// The kernel lets any process push input into its own terminal (`TIOCSTI`).
    fn legacy_tiocsti(&self) -> bool;
    fn uid(&self, pid: u32) -> Option<u32>;
    fn parent(&self, pid: u32) -> Option<u32>;
    fn start(&self, pid: u32) -> Option<u64>;
    /// The keyboard the caller's proxy says `caller` was typed at, attesting it strictly
    /// in the same answer (`ttx_api::proxy::KEYBOARD`).
    fn attested(&self, proxy: u32, caller: u32) -> Option<Pin>;
    /// Where an outer proxy's input comes from now, while `inner` leads its foreground
    /// (`ttx_api::proxy::INPUT_FROM`).
    fn input_of(&self, proxy: u32, inner: u32) -> Option<Pin>;
    /// A unix socket `client` holds is connected to one `proxy` holds, for a check of
    /// `uid`'s (asked under the same rest as [`Procs::masters`]).
    fn connected(&self, uid: u32, client: u32, proxy: u32) -> Result<bool, Unsearched>;
}

/// Why the processes were not searched for a terminal's holders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsearched {
    /// Another search runs, or this uid's last one ended too recently.
    Busy,
    /// Some process could not be searched: a holder unseen would pass.
    Missed,
}

/// The refusal for a process the check cannot vouch for, whatever the reason: one text, so
/// it does not say which condition to clear.
fn unconfirmed(pid: u32) -> String {
    format!("the keyboard could not be confirmed (pid {pid})")
}

/// The refusal for a search not made.
fn unsearched(why: Unsearched, pid: u32) -> String {
    match why {
        Unsearched::Busy => "busy searching terminals, try again".to_owned(),
        Unsearched::Missed => unconfirmed(pid),
    }
}

/// Whether `keys` is a keyboard `proxy` may name. A proxy's answer is only its own word,
/// and one patched (LD_PRELOAD, a parent writing its memory) could name any `ttx` of the
/// user's: a proxy reading a terminal of its own names itself; a detachable session's, a
/// client attached to it.
fn tied(p: &impl Procs, uid: u32, proxy: u32, keys: u32) -> Result<bool, Unsearched> {
    if p.stdin_tty(proxy).is_some() {
        Ok(keys == proxy)
    } else if keys == proxy {
        Ok(false)
    } else {
        p.connected(uid, keys, proxy)
    }
}

/// [`unconfirmed`], for another user's process: its pid is not the caller's to learn.
const UNCONFIRMED_OTHER: &str = "the keyboard could not be confirmed (another user's process)";

/// Refuse unless `proxy` (the caller's terminal's) attests strictly that `caller` was
/// typed at its keyboard, and that keyboard's terminal is held by a listed terminal,
/// through `ttx` proxies of the caller's uid alone, each running the file `ttx` (device
/// and inode: the daemon's configured binary), with no debugger attached to and no
/// namespace of its own for the caller, its shell, or anything on the way. Point in
/// time: a tracer that came and went before is not seen. The hops it passed on, for
/// [`unchanged`].
pub fn check(
    p: &impl Procs,
    terminals: &[String],
    ttx: (u64, u64),
    caller: u32,
    proxy: u32,
) -> Result<Vec<Hop>, String> {
    if p.legacy_tiocsti() {
        return Err(
            "nothing counts as typed by hand while any program may type into its terminal \
             (dev.tty.legacy_tiocsti = 1)"
                .into(),
        );
    }
    let uid = p
        .uid(caller)
        .filter(|&u| p.uid(proxy) == Some(u))
        .ok_or("your terminal's proxy is not yours, or has ended")?;
    let unsure = |pid: u32| p.traced(pid) || p.foreign(pid);
    // Before any executable is read: that walks the process's own mounts (a FUSE server's
    // in a namespace of its own could stall the walk for good).
    if unsure(proxy) {
        return Err(unconfirmed(proxy));
    }
    // A process any user can name `ttx` and run is no proxy: only the configured binary's.
    let ttx = p.exe(proxy).filter(|e| e.id == ttx).ok_or(
        "your terminal's proxy does not run the daemon's ttx (after a ttx upgrade, start a new \
         `ttx shell`)",
    )?;
    let shell = p.parent(caller).ok_or_else(|| unconfirmed(caller))?;
    if let Some(pid) = [caller, shell].into_iter().find(|&pid| unsure(pid)) {
        return Err(unconfirmed(pid));
    }
    let host = p.host_devpts();
    let mut hops = Vec::new();
    // Past the first hop, the proxy is a holder the search pinned: still that process.
    let (mut proxy, mut about, mut pinned) = (proxy, caller, None);
    for _ in 0..DEPTH {
        if unsure(proxy) {
            return Err(unconfirmed(proxy));
        }
        let began = p
            .start(proxy)
            .filter(|&s| pinned.is_none_or(|pin| pin == s))
            .ok_or_else(|| unconfirmed(proxy))?;
        // The caller's own proxy names the keyboard of the command it attests; one
        // further out, the keyboard behind the input it relays now.
        let pin = if hops.is_empty() {
            p.attested(proxy, about).ok_or(
                "your terminal's proxy does not attest that you typed this command yourself; a \
                 session that has taken input sent to it attests nothing typed in it again: \
                 type it at a `ttx shell` started outside this one",
            )?
        } else {
            p.input_of(proxy, about).ok_or_else(|| {
                format!(
                    "the ttx proxy (pid {proxy}) names no keyboard; it names none once its \
                         session has taken input sent to it: type it at a `ttx shell` started \
                         outside that one"
                )
            })?
        };
        hops.push(Hop {
            proxy: (proxy, began),
            about,
            pin,
            holders: Vec::new(),
        });
        let (keys, start) = pin;
        if !tied(p, uid, proxy, keys).map_err(|why| unsearched(why, proxy))? {
            return Err(unconfirmed(proxy));
        }
        let tty = (p.uid(keys) == Some(uid)
            && !unsure(keys)
            && p.exe(keys).is_some_and(|e| e.id == ttx.id))
        .then(|| p.stdin_tty(keys))
        .flatten();
        // What was read of `keys` was read of the process the proxy named.
        if p.start(keys) != Some(start) {
            return Err(unconfirmed(keys));
        }
        let pts = match tty {
            Some(Tty::Console) => return Ok(hops),
            // A pts of another instance numbers its terminals as the host's does.
            Some(Tty::Pts(pts)) if host == Some(pts.dev) => pts,
            _ => return Err(unconfirmed(keys)),
        };
        let holders = p.masters(uid, pts).map_err(|why| unsearched(why, keys))?;
        if holders.is_empty() {
            return Err(format!("nothing holds pts{}'s outer side", pts.index()));
        }
        let mut next = None;
        for &(holder, began) in &holders {
            let mine = p.uid(holder) == Some(uid);
            // Another user's program and pid are not the caller's to learn.
            let name = match p.name(holder) {
                _ if !mine => "another user's process".to_owned(),
                Some(name) => format!("{name} (pid {holder})"),
                None => format!("an unknown program (pid {holder})"),
            };
            let refused = || {
                if mine {
                    unconfirmed(holder)
                } else {
                    UNCONFIRMED_OTHER.to_owned()
                }
            };
            if p.traced(holder) {
                return Err(refused());
            }
            // Before its executable is read: that walks the holder's own mounts.
            if p.foreign(holder) {
                return Err(format!(
                    "not typed at a listed terminal: the terminal is held by {name} in another \
                     namespace (a sandbox or container)"
                ));
            }
            let exe = p.exe(holder);
            // What was read of `holder` was read of the process the search found.
            if p.start(holder) != Some(began) {
                return Err(refused());
            }
            match exe {
                Some(e) if e.id == ttx.id && mine => {
                    if next.is_some_and(|(n, _)| n != holder) {
                        return Err(format!("more than one ttx holds pts{}", pts.index()));
                    }
                    next = Some((holder, began));
                }
                Some(e) if e.root_owned && terminals.contains(&e.name) => {}
                Some(e) if e.name == ttx.name && mine => {
                    return Err(format!(
                        "the terminal is held by another ttx build (pid {holder}): after a ttx \
                         upgrade, start a new `ttx shell`"
                    ));
                }
                Some(e) if terminals.contains(&e.name) => {
                    return Err(format!(
                        "not typed at a listed terminal: the terminal is held by {name}, whose \
                         program file is not root's (root installs the terminals it lists)"
                    ));
                }
                _ => {
                    return Err(format!(
                        "not typed at a listed terminal: the terminal is held by {name}; root \
                         lists terminals in ttxd.toml [attestation] terminals"
                    ));
                }
            }
        }
        if let Some(hop) = hops.last_mut() {
            hop.holders = holders;
        }
        match next {
            Some((outer, began)) => (proxy, about, pinned) = (outer, keys, Some(began)),
            None => return Ok(hops),
        }
    }
    Err("the terminal is nested too deeply to follow".into())
}

/// Whether a check that passed with `hops` for `caller` at `proxy` still holds where
/// every proxy on the way, the process it was, names the same keyboard, still running
/// `ttx` (the file) and still tied to that proxy, and nothing on the way (the holders
/// found then included) is traced or in another namespace: the terminals' holders are
/// not searched again (a holder can change only with the keyboard, or by a process that
/// may already take a terminal's descriptors). The first hop's answer is the strict
/// attestation itself, asked again each time.
pub fn unchanged(p: &impl Procs, ttx: (u64, u64), hops: &[Hop], caller: u32, proxy: u32) -> bool {
    let Some(first) = hops.first() else {
        return false;
    };
    let (Some(shell), Some(uid)) = (p.parent(caller), p.uid(caller)) else {
        return false;
    };
    let unsure = |pid: u32| p.traced(pid) || p.foreign(pid);
    (first.proxy.0, first.about) == (proxy, caller)
        && !p.legacy_tiocsti()
        && [caller, shell].into_iter().all(|pid| !unsure(pid))
        && hops.iter().enumerate().all(|(n, hop)| {
            let (proxy, began) = hop.proxy;
            let now = if n == 0 {
                p.attested(proxy, hop.about)
            } else {
                p.input_of(proxy, hop.about)
            };
            now == Some(hop.pin)
                && !unsure(proxy)
                && p.start(proxy) == Some(began)
                && [hop.pin]
                    .iter()
                    .chain(&hop.holders)
                    .all(|&(pid, start)| !unsure(pid) && p.start(pid) == Some(start))
                // After the namespace check: reading an executable walks its mounts.
                && p.exe(hop.pin.0).is_some_and(|e| e.id == ttx)
                && tied(p, uid, proxy, hop.pin.0) == Ok(true)
        })
}

/// The real thing: `/proc`, read as root, and the proxies' control sockets. Make one per
/// check: it searches every process's descriptors once for each terminal it follows.
#[derive(Default)]
pub struct Proc {
    /// This check has searched before: its later terminals do not wait out its own rest.
    searched: Cell<bool>,
}

/// The processes holding a master of one `tty-index`: (pid, its start, descriptors), at
/// most [`PER_PROCESS`] + 1 descriptors each.
type Masters = Vec<(u32, u64, Vec<i32>)>;

/// Most descriptors of one master number a process is read for. One holding more is a
/// holder, unchecked: a user's thousands of copies cost the daemon no more than this.
const PER_PROCESS: usize = 4;

/// Longest a search of every process's descriptors may take: it holds the one search
/// host-wide, and a user's millions of descriptors would hold it for every other user.
/// Over it, the search is incomplete (the terminal is refused).
const SEARCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Most processes holding one master number, host-wide (each devpts instance numbers its
/// terminals from 0). More, and the search is no search: the terminal is refused.
const HOLDERS: usize = 1024;

impl Procs for Proc {
    fn stdin_tty(&self, pid: u32) -> Option<Tty> {
        let fd0 = format!("/proc/{pid}/fd/0");
        // Only a terminal's node is stat'ed: a file on a FUSE mount (a user may mount one
        // on /dev/shm) could stall the stat. A process in init's mount namespace (checked
        // first) has no terminal elsewhere, and only root makes anything under these.
        if !std::fs::read_link(&fd0).is_ok_and(|t| {
            t.to_str()
                .is_some_and(|t| t.starts_with("/dev/pts/") || t.starts_with("/dev/tty"))
        }) {
            return None;
        }
        let meta = std::fs::metadata(&fd0).ok()?;
        if !meta.file_type().is_char_device() {
            return None;
        }
        // A terminal that is not its controlling one, or whose foreground it does not lead,
        // stops nothing else reading it: the keys read there may be another's.
        if !std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| leads(&s, meta.rdev()))
        {
            return None;
        }
        match libc::major(meta.rdev()) {
            136..=143 => Some(Tty::Pts(Pts {
                dev: meta.dev(),
                rdev: meta.rdev(),
            })),
            // TTY_MAJOR: virtual consoles 1-63, which no process holds. Not tty0, nor a
            // serial line (64 up), whose input is whatever is on its other end. Before
            // Linux 6.7 any process with the console open may paste into its input
            // (TIOCLINUX TIOCL_PASTESEL).
            4 if (1..64).contains(&libc::minor(meta.rdev()))
                && std::fs::read_to_string("/proc/sys/kernel/osrelease")
                    .is_ok_and(|r| release(&r) >= Some((6, 7))) =>
            {
                Some(Tty::Console)
            }
            _ => None,
        }
    }

    fn host_devpts(&self) -> Option<u64> {
        std::fs::metadata("/proc/1/root/dev/pts")
            .ok()
            .map(|m| m.dev())
    }

    fn masters(&self, uid: u32, pts: Pts) -> Result<Vec<Pin>, Unsearched> {
        // The daemon itself holds a master only while `peer_of` (another check's) has it.
        let found = self.scan(uid, || open_masters(std::process::id(), pts.index()))?;
        // Passed over: the same number's terminal in another instance. Kept: one that
        // cannot be told, or whose descriptor holds another terminal since the scan (dup2
        // over it). Checked as a holder, either can only refuse.
        Ok(holders(&found, |pid, start, fd| {
            peer_of(pid, start, fd).is_none_or(|peer| peer.rdev != pts.rdev || peer == pts)
        }))
    }

    fn name(&self, pid: u32) -> Option<String> {
        let path = exe_path(pid)?;
        Some(path.file_name()?.to_str()?.to_owned())
    }

    fn exe(&self, pid: u32) -> Option<Exe> {
        let path = exe_path(pid)?;
        let name = path.file_name()?.to_str()?.to_owned();
        let (file, user_mount) = exe_stat(pid)?;
        let trusted = |st: &rustix::fs::Statx| {
            let wanted = (rustix::fs::StatxFlags::UID | rustix::fs::StatxFlags::MODE).bits();
            st.stx_mask & wanted == wanted && st.stx_uid == 0 && st.stx_mode & 0o022 == 0
        };
        // The directory as the process sees it, through its own root, walked only off
        // FUSE (the file's own mount is none). A FUSE mount above it answers root only
        // when mounted allow_other in init's user namespace, which fusermount allows only
        // under user_allow_other.
        let dir = || {
            let dir = format!("/proc/{pid}/root{}", path.parent()?.display());
            cached_stat(&dir).filter(trusted)
        };
        Some(Exe {
            name,
            root_owned: !user_mount && trusted(&file) && dir().is_some(),
            id: id_of(&file),
        })
    }

    fn traced(&self, pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |s| tracer(&s) != 0)
    }

    fn foreign(&self, pid: u32) -> bool {
        let ns = |pid: &str, kind: &str| {
            std::fs::metadata(format!("/proc/{pid}/ns/{kind}"))
                .ok()
                .map(|m| (m.dev(), m.ino()))
        };
        ["user", "mnt"].into_iter().any(|kind| {
            let theirs = ns(&pid.to_string(), kind);
            theirs.is_none() || theirs != ns("1", kind)
        })
    }

    fn legacy_tiocsti(&self) -> bool {
        // Absent before Linux 6.2, which this check (SO_PEERPIDFD, 6.5) does not run on.
        std::fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti")
            .map_or(true, |s| s.trim() != "0")
    }

    fn uid(&self, pid: u32) -> Option<u32> {
        crate::live::uid_of(pid)
    }

    fn parent(&self, pid: u32) -> Option<u32> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.get(stat.rfind(')')? + 2..)?
            .split_whitespace()
            .nth(1)?
            .parse()
            .ok()
    }

    fn start(&self, pid: u32) -> Option<u64> {
        crate::live::start_ticks(pid)
    }

    fn attested(&self, proxy: u32, caller: u32) -> Option<Pin> {
        crate::proxyctl::pin(proxy, ttx_api::proxy::KEYBOARD, caller)
    }

    fn input_of(&self, proxy: u32, inner: u32) -> Option<Pin> {
        crate::proxyctl::pin(proxy, ttx_api::proxy::INPUT_FROM, inner)
    }

    fn connected(&self, uid: u32, client: u32, proxy: u32) -> Result<bool, Unsearched> {
        // It reads both processes' descriptors and asks the kernel of every unix socket.
        self.scan(uid, || {
            Some(crate::sockets::Sockets::connected(client, proxy))
        })
    }
}

impl Proc {
    /// [`scan`], as this check's first search or a later one. Refused one, it has not
    /// searched: what it asks next waits out the rest as well.
    fn scan<T>(&self, uid: u32, search: impl FnOnce() -> Option<T>) -> Result<T, Unsearched> {
        let found = scan(uid, self.searched.get(), search);
        if !matches!(found, Err(Unsearched::Busy)) {
            self.searched.set(true);
        }
        found
    }
}

/// The path of the executable `pid` runs, as the kernel names it (no lookup of the file).
fn exe_path(pid: u32) -> Option<std::path::PathBuf> {
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let path = path.to_str()?;
    // A file replaced since it started (an upgrade) is still the file it runs.
    Some(path.strip_suffix(" (deleted)").unwrap_or(path).into())
}

/// The file at `path` from the kernel's cached attributes (`AT_STATX_DONT_SYNC`): no
/// request reaches a FUSE server, which could stall the daemon or answer as it likes.
fn cached_stat(path: &str) -> Option<rustix::fs::Statx> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let wanted = StatxFlags::TYPE
        | StatxFlags::MODE
        | StatxFlags::UID
        | StatxFlags::INO
        | StatxFlags::MNT_ID;
    statx(CWD, path, AtFlags::STATX_DONT_SYNC, wanted).ok()
}

fn id_of(st: &rustix::fs::Statx) -> (u64, u64) {
    (
        libc::makedev(st.stx_dev_major, st.stx_dev_minor),
        st.stx_ino,
    )
}

/// The executable `pid` runs, as [`cached_stat`] has it, and whether its mount is one a
/// user can have made ([`user_mount`], or it cannot be found in the process's mountinfo).
fn exe_stat(pid: u32) -> Option<(rustix::fs::Statx, bool)> {
    let st = cached_stat(&format!("/proc/{pid}/exe"))?;
    let known = st.stx_mask & rustix::fs::StatxFlags::MNT_ID.bits() != 0;
    let user = !known
        || std::fs::read_to_string(format!("/proc/{pid}/mountinfo"))
            .ok()
            .and_then(|m| user_mount(&m, st.stx_mnt_id))
            .unwrap_or(true);
    Some((st, user))
}

/// The device and inode of the file `pid` runs, without reaching a FUSE server.
pub fn exe_id(pid: u32) -> Option<(u64, u64)> {
    cached_stat(&format!("/proc/{pid}/exe")).map(|st| id_of(&st))
}

/// Whether mount `id` in a mountinfo may be a user's: `nosuid` (as every mount a user can
/// make is: udisks's of the user's image of root-owned files, FUSE, a user namespace's;
/// /usr never is), or FUSE (whose server could stall or answer a walk as it likes).
fn user_mount(mountinfo: &str, id: u64) -> Option<bool> {
    let line = mountinfo
        .lines()
        .find(|l| l.split(' ').next().and_then(|n| n.parse().ok()) == Some(id))?;
    let (mount, fs) = line.split_once(" - ")?;
    let nosuid = mount.split(' ').nth(5)?.split(',').any(|o| o == "nosuid");
    Some(nosuid || fs.starts_with("fuse"))
}

/// The holders among `found`: a process over [`PER_PROCESS`] descriptors unchecked, any
/// other while one of its descriptors is `kept` (asked of each in turn, until one is).
fn holders(found: &Masters, mut kept: impl FnMut(u32, u64, i32) -> bool) -> Vec<Pin> {
    found
        .iter()
        .filter(|(pid, start, fds)| {
            fds.len() > PER_PROCESS || fds.iter().any(|&fd| kept(*pid, *start, fd))
        })
        .map(|&(pid, start, _)| (pid, start))
        .collect()
}

/// Run `search` (of every process's descriptors) for a check of `uid`'s, unless another
/// search runs (one at a time, host-wide), or `uid`'s last one ended less long ago than
/// it took: any user can ask for one, at a cost of every descriptor on the host. A
/// check's later terminals (`again`) search on, and add to its rest.
fn scan<T>(uid: u32, again: bool, search: impl FnOnce() -> Option<T>) -> Result<T, Unsearched> {
    /// When each uid that searched may search again.
    static RESTING: Mutex<Vec<(u32, Instant)>> = Mutex::new(Vec::new());
    let mut resting = match RESTING.try_lock() {
        Ok(resting) => resting,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Err(Unsearched::Busy),
    };
    let began = Instant::now();
    resting.retain(|&(_, until)| until > began);
    if !again && resting.iter().any(|&(u, _)| u == uid) {
        return Err(Unsearched::Busy);
    }
    let found = search().ok_or(Unsearched::Missed);
    let (now, took) = (Instant::now(), began.elapsed());
    match resting.iter_mut().find(|(u, _)| *u == uid) {
        Some((_, until)) => *until = (*until).max(now) + took,
        None => resting.push((uid, now + took)),
    }
    found
}

/// Every open pty master of `tty-index` `index`. Only a pty master's fdinfo shows a `tty-index`;
/// only a descriptor opened through a `ptmx` is read for one. Every holder of a master
/// shares the one open file (a master cannot be opened again), so one opened under some
/// other name (a bind mount of `ptmx`) is passed over for all its holders alike, and its
/// terminal is then held by nothing seen, which is refused. Each holder is pinned by the
/// start read before its descriptors: one whose pid names another process by the time it
/// is checked is refused. None when any process but `skip` could not be searched (an LSM
/// confining the daemon): a holder unseen would let its terminal pass; over
/// [`HOLDERS`]; and past [`SEARCH_BUDGET`].
fn open_masters(skip: u32, index: u32) -> Option<Masters> {
    let until = Instant::now() + SEARCH_BUDGET;
    let mut found = Masters::new();
    for entry in std::fs::read_dir("/proc").ok()? {
        let entry = entry.ok()?;
        match entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        {
            Some(pid) if pid != skip => masters_of(pid, index, until, &mut found)?,
            _ => {}
        }
        if found.len() > HOLDERS {
            return None;
        }
    }
    Some(found)
}

/// Add `pid` to `found` with the descriptors of masters of `index` it holds, up to one
/// over [`PER_PROCESS`]. None when it cannot be read, or not before `until`; a process
/// that ends meanwhile holds nothing.
fn masters_of(pid: u32, index: u32, until: Instant, found: &mut Masters) -> Option<()> {
    let gone = |e: &std::io::Error| matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH));
    let start = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => crate::live::start_ticks_in(&stat)?,
        Err(e) if gone(&e) => return Some(()),
        Err(_) => return None,
    };
    let fds = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
        Ok(fds) => fds,
        Err(e) if gone(&e) => return Some(()),
        Err(_) => return None,
    };
    let mut held = Vec::new();
    for fd in fds {
        if held.len() > PER_PROCESS {
            break;
        }
        if Instant::now() > until {
            return None;
        }
        let fd = match fd {
            Ok(fd) => fd,
            Err(e) if gone(&e) => return Some(()),
            Err(_) => return None,
        };
        let Some(n) = fd.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        match std::fs::read_link(fd.path()) {
            Ok(t) if t.file_name() == Some("ptmx".as_ref()) => {}
            Ok(_) => continue,
            Err(e) if gone(&e) => continue,
            Err(_) => return None,
        }
        match std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{n}")) {
            Ok(info) if tty_index(&info) == Some(index) => held.push(n),
            Ok(_) => {}
            Err(e) if gone(&e) => continue,
            Err(_) => return None,
        }
    }
    if !held.is_empty() {
        found.push((pid, start, held));
    }
    Some(())
}

/// Copies of descriptors taken at once, or waiting for the closer: a copy that holds no
/// master is closed on the closer's one thread, and one whose close never returns (a
/// file on a FUSE mount whose server does not answer FUSE_FLUSH) keeps its place. One: a
/// copy is taken only while no close is outstanding, so no copy (of another user's pipe,
/// say, dup2'd over the number) is ever held open behind a close that never returns.
const CLOSING: usize = 1;
static TAKEN: AtomicUsize = AtomicUsize::new(0);

/// One of the [`CLOSING`] places, given back when dropped.
struct Slot;

impl Slot {
    fn take() -> Option<Slot> {
        // Over the limit, the place is given back at once (a take meanwhile may fail).
        let slot = Slot;
        (TAKEN.fetch_add(1, Ordering::SeqCst) < CLOSING).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        TAKEN.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The closer's queue: it closes each copy, then gives back its place (a tuple drops in
/// field order). There is room for every place, so a send never waits.
fn closer() -> Option<&'static SyncSender<(OwnedFd, Slot)>> {
    static CLOSER: OnceLock<Option<SyncSender<(OwnedFd, Slot)>>> = OnceLock::new();
    CLOSER
        .get_or_init(|| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<(OwnedFd, Slot)>(CLOSING);
            std::thread::Builder::new()
                .name("ttxd-close".into())
                .spawn(move || rx.into_iter().for_each(drop))
                .ok()?;
            Some(tx)
        })
        .as_ref()
}

/// The slave of the master `pid` (started at `start`) holds at `fd`, as `stat` shows it:
/// the daemon takes a copy of the descriptor (`pidfd_getfd`, root's) and opens its peer
/// (`TIOCGPTPEER`), which is how a master is told to be of the host's instance or
/// another. None when it cannot be done, or no place for a copy is free.
fn peer_of(pid: u32, start: u64, fd: i32) -> Option<Pts> {
    if !getfd_allowed() {
        return None;
    }
    let closer = closer()?;
    let slot = Slot::take()?;
    let owned = |fd: libc::c_long| {
        let fd = i32::try_from(fd).ok().filter(|&fd| fd >= 0)?;
        // SAFETY: a descriptor the kernel just returned, owned by nothing else.
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    // SAFETY: pidfd_open takes a process id and flags.
    let pidfd = owned(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) })?;
    // The pidfd is of the process the pid named when opened: copy nothing from one that is
    // not the process the scan found (another user's, after the pid was reused).
    if crate::live::start_ticks(pid) != Some(start) {
        return None;
    }
    // SAFETY: pidfd_getfd takes a pidfd, a descriptor number in that process, and flags;
    // the copy it returns is close-on-exec.
    let master =
        owned(unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0u32) })?;
    // The number may hold another file since the scan (dup2 over it). Closing a file on a
    // FUSE mount waits on its server (FUSE_FLUSH), so anything but a ptmx is closed on
    // the closer's thread, never on the request's.
    if !is_ptmx(&master) {
        if let Err(TrySendError::Full(left) | TrySendError::Disconnected(left)) =
            closer.try_send((master, slot))
        {
            // Never (there is room for every place): left open, its place kept, rather
            // than closed here.
            let _ = left.0.into_raw_fd();
            std::mem::forget(left.1);
        }
        return None;
    }
    // O_PATH: the slave is not opened (no driver open, nor a close that hangs it up for a
    // master polled meanwhile), and its stat is all that is wanted.
    let flags = libc::O_PATH | libc::O_CLOEXEC;
    // SAFETY: TIOCGPTPEER takes open flags and returns a new descriptor, or fails on a
    // descriptor that is no pty master.
    let peer = owned(libc::c_long::from(unsafe {
        libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, flags)
    }))?;
    let meta = std::fs::File::from(peer).metadata().ok()?;
    Some(Pts {
        dev: meta.dev(),
        rdev: meta.rdev(),
    })
}

/// Whether `fd` is a pty multiplexer (character device 5:2), from cached attributes: a
/// file on a FUSE mount is not asked of its server.
fn is_ptmx(fd: &OwnedFd) -> bool {
    use rustix::fs::{AtFlags, FileType, StatxFlags, statx};
    statx(
        fd,
        "",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::TYPE,
    )
    .is_ok_and(|st| {
        FileType::from_raw_mode(st.stx_mode.into()) == FileType::CharacterDevice
            && (st.stx_rdev_major, st.stx_rdev_minor) == (5, 2)
    })
}

/// Whether this process may call `pidfd_getfd`. A seccomp filter of a unit installed
/// before it was listed kills a process that calls it, so under a filter a child tries
/// first. Only a settled answer is kept: a fork that failed is asked again next time.
fn getfd_allowed() -> bool {
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    if let Some(&allowed) = ALLOWED.get() {
        return allowed;
    }
    let unfiltered = std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
        s.lines()
            .any(|l| l.split_whitespace().eq(["Seccomp:", "0"]))
    });
    let settled = if unfiltered {
        Some(true)
    } else {
        probe_getfd()
    };
    settled.is_some_and(|allowed| *ALLOWED.get_or_init(|| allowed))
}

/// A child's `pidfd_getfd`: Some(true) when it returned, Some(false) when the filter
/// killed it (SIGSYS), None when that could not be learnt.
fn probe_getfd() -> Option<bool> {
    // SAFETY: the child makes async-signal-safe calls only, and exits.
    unsafe {
        match libc::fork() {
            0 => {
                // A core limit of one byte writes no core (and starts no core handler):
                // a filter that kills the child is no crash of the daemon's to report.
                let one = libc::rlimit {
                    rlim_cur: 1,
                    rlim_max: 1,
                };
                libc::setrlimit(libc::RLIMIT_CORE, &raw const one);
                libc::syscall(libc::SYS_pidfd_getfd, -1, -1, 0u32);
                libc::_exit(0)
            }
            -1 => None,
            child => {
                let mut status = 0;
                if libc::waitpid(child, &raw mut status, 0) != child {
                    return None;
                }
                if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                    Some(true)
                } else {
                    (libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS)
                        .then_some(false)
                }
            }
        }
    }
}

/// Whether a `/proc/<pid>/stat` shows terminal `rdev` as the process's controlling one
/// (`tty_nr`, as the kernel encodes it) and its process group as that terminal's
/// foreground (`tpgid`).
fn leads(stat: &str, rdev: u64) -> bool {
    let rest = stat
        .rfind(')')
        .and_then(|c| stat.get(c + 2..))
        .unwrap_or("");
    let fields: Vec<&str> = rest.split_whitespace().take(6).collect();
    // [2] pgrp, [4] tty_nr (printed as a signed int), [5] tpgid
    let n = |i: usize| fields.get(i).and_then(|f| f.parse::<i32>().ok());
    let (major, minor) = (libc::major(rdev), libc::minor(rdev));
    let encoded = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    n(4).map(i32::cast_unsigned) == Some(encoded) && n(2).is_some_and(|g| g > 0) && n(5) == n(2)
}

/// A kernel release's major and minor (`6.7.1-300.fc40.x86_64`: 6, 7).
fn release(osrelease: &str) -> Option<(u32, u32)> {
    let mut parts = osrelease.trim().split(['.', '-']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// The `tty-index` an fdinfo shows for a pty master.
fn tty_index(fdinfo: &str) -> Option<u32> {
    fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("tty-index:"))?
        .trim()
        .parse()
        .ok()
}

/// `TracerPid` from a status file; unreadable counts as traced.
fn tracer(status: &str) -> u32 {
    status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const TTX: (u64, u64) = (1, 100);
    const ME: u32 = 1000;
    /// The host's devpts.
    const HOST: u64 = 30;

    /// Pts `n` of the host's devpts.
    fn pts(n: u32) -> Pts {
        Pts {
            dev: HOST,
            rdev: libc::makedev(136, n),
        }
    }

    /// One process of a [`Table`].
    struct Fake {
        uid: u32,
        exe: Exe,
        parent: u32,
        tty: Option<Tty>,
        traced: bool,
        foreign: bool,
        start: u64,
    }

    /// A process table, who holds which master, and what the proxies answer, as real
    /// ones do: the caller's proxy names the keyboard of the command it attests
    /// (`keys`), and one further out the keyboard behind its input now, while the
    /// process asked about leads its foreground (`source`).
    #[derive(Default)]
    struct Table {
        procs: HashMap<u32, Fake>,
        masters: HashMap<Pts, Vec<u32>>,
        /// Proxy: (the caller it attests, its keyboard).
        keys: HashMap<u32, (u32, u32)>,
        /// Proxy: (its foreground, the keyboard behind its input now, if any).
        sources: HashMap<u32, (u32, Option<u32>)>,
        /// Attach client: the session proxy its socket is connected to.
        attached_to: HashMap<u32, u32>,
        tiocsti: bool,
        /// Why the processes were not searched for masters, if they were not.
        unsearched: Option<Unsearched>,
        /// Why no client's tie was asked, if it was not.
        untied: Option<Unsearched>,
    }

    impl Table {
        fn add(&mut self, pid: u32, name: &str, parent: u32, tty: Option<u32>) -> &mut Self {
            let id = if name == "ttx" {
                TTX
            } else {
                (1, u64::from(pid))
            };
            let exe = Exe {
                name: name.into(),
                root_owned: name != "ttx",
                id,
            };
            let fake = Fake {
                uid: ME,
                exe,
                parent,
                tty: tty.map(|n| Tty::Pts(pts(n))),
                traced: false,
                foreign: false,
                start: u64::from(pid) * 7,
            };
            self.procs.insert(pid, fake);
            self
        }
        fn hold(&mut self, index: u32, pid: u32) -> &mut Self {
            self.masters.entry(pts(index)).or_default().push(pid);
            self
        }
        fn source(&mut self, proxy: u32, foreground: u32, from: u32) -> &mut Self {
            self.sources.insert(proxy, (foreground, Some(from)));
            self
        }
        fn with(&mut self, pid: u32, change: impl FnOnce(&mut Fake)) -> &mut Self {
            change(self.procs.get_mut(&pid).expect("a process"));
            self
        }
        /// A terminal emulator (pid 10) holding pts1, where a fixed `ttx shell` (20) runs,
        /// holding pts2, where the shell (30) ran the caller (31).
        fn kitty() -> Table {
            let mut t = Table::default();
            t.add(10, "kitty", 1, None)
                .hold(1, 10)
                .add(20, "ttx", 10, Some(1))
                .hold(2, 20)
                .add(30, "bash", 20, Some(2))
                .add(31, "ttx", 30, Some(2));
            t.keys.insert(20, (31, 20));
            t
        }
        /// kitty (10) holds pts1, where an attach client (40) runs; its detachable
        /// session's proxy (50) holds pts2, where a nested fixed proxy (20) runs, holding
        /// pts3, where the shell (30) ran the caller (31). Proxy 50 has never been asked
        /// to attest anything: it answers only where its input comes from.
        fn attached() -> Table {
            let mut t = Table::kitty();
            t.add(40, "ttx", 10, Some(1))
                .add(50, "ttx", 1, None)
                .source(50, 20, 40);
            t.attached_to.insert(40, 50);
            t.masters.clear();
            t.hold(1, 10)
                .hold(2, 50)
                .hold(3, 20)
                .with(20, |p| p.tty = Some(Tty::Pts(pts(2))))
                .with(30, |p| p.tty = Some(Tty::Pts(pts(3))))
                .with(31, |p| p.tty = Some(Tty::Pts(pts(3))));
            t
        }
        fn check(&self) -> Result<Vec<Hop>, String> {
            check(self, &default_terminals(), TTX, 31, 20)
        }
    }

    impl Procs for Table {
        fn stdin_tty(&self, pid: u32) -> Option<Tty> {
            self.procs.get(&pid)?.tty
        }
        fn host_devpts(&self) -> Option<u64> {
            Some(HOST)
        }
        fn masters(&self, _uid: u32, pts: Pts) -> Result<Vec<Pin>, Unsearched> {
            let held = self.masters.get(&pts).into_iter().flatten();
            // Found as the process the pid named when searched.
            let pins = held.map(|&pid| (pid, u64::from(pid) * 7)).collect();
            self.unsearched.map_or(Ok(pins), Err)
        }
        fn name(&self, pid: u32) -> Option<String> {
            Some(self.procs.get(&pid)?.exe.name.clone())
        }
        fn exe(&self, pid: u32) -> Option<Exe> {
            let p = self.procs.get(&pid)?;
            // Reading it walks the process's own mounts, where a FUSE server may stall it.
            assert!(
                !p.foreign,
                "the executable of {pid}, in another namespace, was read"
            );
            Some(p.exe.clone())
        }
        fn traced(&self, pid: u32) -> bool {
            self.procs.get(&pid).is_none_or(|p| p.traced)
        }
        fn foreign(&self, pid: u32) -> bool {
            self.procs.get(&pid).is_none_or(|p| p.foreign)
        }
        fn legacy_tiocsti(&self) -> bool {
            self.tiocsti
        }
        fn uid(&self, pid: u32) -> Option<u32> {
            Some(self.procs.get(&pid)?.uid)
        }
        fn parent(&self, pid: u32) -> Option<u32> {
            Some(self.procs.get(&pid)?.parent)
        }
        fn start(&self, pid: u32) -> Option<u64> {
            Some(self.procs.get(&pid)?.start)
        }
        fn attested(&self, proxy: u32, caller: u32) -> Option<Pin> {
            let (attests, from) = *self.keys.get(&proxy)?;
            (attests == caller).then_some((from, u64::from(from) * 7))
        }
        fn input_of(&self, proxy: u32, inner: u32) -> Option<Pin> {
            // A fixed proxy reads its own stdin: its input is its own.
            let (fg, from) = self
                .sources
                .get(&proxy)
                .copied()
                .unwrap_or((inner, Some(proxy)));
            (fg == inner).then_some((from?, u64::from(from?) * 7))
        }
        fn connected(&self, _uid: u32, client: u32, proxy: u32) -> Result<bool, Unsearched> {
            let tied = self.attached_to.get(&client) == Some(&proxy);
            self.untied.map_or(Ok(tied), Err)
        }
    }

    #[test]
    fn a_shell_in_a_listed_terminal_is_typed_by_hand() {
        let hops = Table::kitty().check().expect("typed");
        assert_eq!(
            hops,
            [Hop {
                proxy: (20, 140),
                about: 31,
                pin: (20, 140),
                holders: vec![(10, 70)],
            }]
        );
    }

    #[test]
    fn a_proxy_not_running_the_configured_ttx_is_refused() {
        // python copied to ~/bin/ttx runs the proxy and the caller alike: the same file,
        // but not the daemon's.
        let mut t = Table::kitty();
        t.with(20, |p| p.exe.id = (1, 99))
            .with(31, |p| p.exe.id = (1, 99));
        assert!(
            t.check()
                .unwrap_err()
                .contains("does not run the daemon's ttx")
        );
        // Nor is an outer hop's.
        let mut t = Table::attached();
        t.with(40, |p| p.exe.id = (1, 99))
            .with(50, |p| p.exe.id = (1, 99));
        assert!(t.check().is_err());
    }

    #[test]
    fn a_shell_in_script_is_refused_naming_the_holder_and_the_key() {
        let mut t = Table::kitty();
        t.with(10, |p| p.exe.name = "script".into());
        let why = t.check().unwrap_err();
        assert_eq!(
            why,
            "not typed at a listed terminal: the terminal is held by script (pid 10); root \
             lists terminals in ttxd.toml [attestation] terminals"
        );
    }

    #[test]
    fn a_command_its_proxy_does_not_attest_is_refused() {
        let mut t = Table::kitty();
        t.keys.insert(20, (99, 20));
        assert!(t.check().unwrap_err().contains("does not attest"));
        let mut t = Table::kitty();
        t.with(20, |p| p.uid = 0);
        assert!(t.check().unwrap_err().contains("not yours"));
    }

    #[test]
    fn a_copy_named_after_a_listed_terminal_is_not_one() {
        let mut t = Table::kitty();
        t.with(10, |p| p.exe.root_owned = false);
        assert!(t.check().unwrap_err().contains("held by kitty (pid 10)"));
    }

    #[test]
    fn a_listed_terminal_installed_by_a_user_is_named_as_not_roots() {
        // wezterm-gui in ~/.local/bin: listed by name, so listing it again would change nothing.
        let mut t = Table::kitty();
        t.with(10, |p| p.exe.name = "wezterm-gui".into())
            .with(10, |p| p.exe.root_owned = false);
        assert_eq!(
            t.check().unwrap_err(),
            "not typed at a listed terminal: the terminal is held by wezterm-gui (pid 10), whose \
             program file is not root's (root installs the terminals it lists)"
        );
    }

    #[test]
    fn an_attach_clients_tie_is_asked_under_the_searchs_rest() {
        // Asking whether the client's socket is connected reads both processes'
        // descriptors and the kernel's sockets: refused while the search is busy.
        let mut t = Table::attached();
        t.untied = Some(Unsearched::Busy);
        assert_eq!(
            t.check().unwrap_err(),
            "busy searching terminals, try again"
        );
        t.untied = Some(Unsearched::Missed);
        assert_eq!(t.check().unwrap_err(), unconfirmed(50));
    }

    #[test]
    fn a_search_that_missed_a_process_or_a_holder_since_replaced_is_refused() {
        let mut t = Table::kitty();
        t.unsearched = Some(Unsearched::Missed);
        assert_eq!(t.check().unwrap_err(), unconfirmed(20));
        let mut t = Table::kitty();
        t.unsearched = Some(Unsearched::Busy);
        assert_eq!(
            t.check().unwrap_err(),
            "busy searching terminals, try again"
        );
        // kitty's pid names another process (kitty's start) than the search found.
        let mut t = Table::kitty();
        t.with(10, |p| p.start = 1);
        assert_eq!(t.check().unwrap_err(), unconfirmed(10));
    }

    #[test]
    fn a_listed_name_in_another_namespace_is_not_the_listed_terminal() {
        // `unshare -Urm` and `script` bind-mounted over /usr/bin/kitty: its exe reads as
        // root's kitty, but its user and mount namespaces are its own.
        let mut t = Table::kitty();
        t.with(10, |p| p.foreign = true);
        let why = t.check().unwrap_err();
        assert!(
            why.contains("held by kitty (pid 10) in another namespace"),
            "{why}"
        );
        // Nor may the keyboard, the proxy or the caller be in one, and none's executable
        // is read (the table panics if it is).
        for pid in [20, 31] {
            let mut t = Table::kitty();
            t.with(pid, |p| p.foreign = true);
            assert_eq!(t.check().unwrap_err(), unconfirmed(pid));
        }
        // An attach client (a hop's keyboard) or the session's proxy (a holder) in one.
        let mut t = Table::attached();
        t.with(40, |p| p.foreign = true);
        assert_eq!(t.check().unwrap_err(), unconfirmed(40));
        let mut t = Table::attached();
        t.with(50, |p| p.foreign = true);
        let why = t.check().unwrap_err();
        assert!(why.contains("ttx (pid 50) in another namespace"), "{why}");
    }

    #[test]
    fn a_keyboard_on_another_devpts_instance_is_refused() {
        // A private devpts's pts1 has pts1's device number: kitty holds the host's.
        let private = Pts {
            dev: HOST + 98,
            rdev: pts(1).rdev,
        };
        let mut t = Table::kitty();
        t.with(20, |p| p.tty = Some(Tty::Pts(private)));
        assert_eq!(t.check().unwrap_err(), unconfirmed(20));
    }

    #[test]
    fn a_kernel_that_lets_any_program_type_refuses_everything() {
        let mut t = Table::kitty();
        t.tiocsti = true;
        assert!(t.check().unwrap_err().contains("legacy_tiocsti"));
    }

    #[test]
    fn every_holder_of_the_master_must_pass() {
        let mut t = Table::kitty();
        t.add(11, "python3", 1, None).hold(1, 11);
        assert!(t.check().unwrap_err().contains("held by python3 (pid 11)"));
    }

    #[test]
    fn root_may_list_another_terminal() {
        let mut t = Table::kitty();
        t.with(10, |p| p.exe.name = "code".into());
        assert!(t.check().is_err());
        assert!(check(&t, &["code".into()], TTX, 31, 20).is_ok());
    }

    #[test]
    fn a_nested_fixed_shell_is_followed_out_through_its_outer_proxy() {
        // kitty (10) holds pts1, where a fixed proxy (50) runs; it holds pts2, where a
        // nested fixed proxy (20) runs. Proxy 50 was never asked to attest anything: as a
        // fixed proxy, it names itself while 20 leads its foreground.
        let mut t = Table::attached();
        t.sources.clear();
        t.with(50, |p| p.tty = Some(Tty::Pts(pts(1))));
        t.procs.remove(&40);
        let hops = t.check().expect("typed");
        assert_eq!(hops.iter().map(|h| h.proxy.0).collect::<Vec<_>>(), [20, 50]);
        assert_eq!(hops[1].about, 20);
        // 20 is not 50's foreground (something 50 runs in the background reads pts2).
        t.source(50, 77, 50);
        assert_eq!(
            t.check().unwrap_err().split(';').next(),
            Some("the ttx proxy (pid 50) names no keyboard")
        );
    }

    #[test]
    fn an_attach_client_is_followed_out_to_the_terminal() {
        let mut t = Table::attached();
        let hops = t.check().expect("typed");
        assert_eq!(
            hops[1],
            Hop {
                proxy: (50, 350),
                about: 20,
                pin: (40, 280),
                holders: vec![(10, 70)],
            }
        );
        // The same, with the attach client in `script`.
        t.with(10, |p| p.exe.name = "script".into());
        assert!(t.check().unwrap_err().contains("held by script"));
        // A ttx of another user is no proxy of the caller's, nor named to the caller.
        t.with(10, |p| p.exe.name = "kitty".into())
            .with(50, |p| p.uid = 0);
        let why = t.check().unwrap_err();
        assert!(why.contains("held by another user's process;"), "{why}");
        assert!(!why.contains("50"), "{why}");
    }

    #[test]
    fn a_writer_that_took_the_keys_from_script_is_its_terminal() {
        // The user's attach client (40) in kitty still runs, as a viewer; another (41),
        // in `script`'s pty (pts4), took the keys and typed into the nested shell.
        let mut t = Table::attached();
        t.add(60, "script", 1, None)
            .hold(4, 60)
            .add(41, "ttx", 60, Some(4))
            .source(50, 20, 41);
        t.attached_to.insert(41, 50);
        let why = t.check().unwrap_err();
        assert!(why.contains("held by script (pid 60)"), "{why}");
        // One that has had no keyboard input since the writer changed names none.
        t.sources.insert(50, (20, None));
        assert_eq!(
            t.check().unwrap_err().split(';').next(),
            Some("the ttx proxy (pid 50) names no keyboard")
        );
    }

    #[test]
    fn a_proxy_naming_a_keyboard_not_its_own_is_refused() {
        // A patched fixed proxy (20, in a pty of its own) names the user's real proxy
        // (70) in kitty: a fixed proxy's keyboard is itself.
        let mut t = Table::kitty();
        t.add(70, "ttx", 10, Some(1));
        t.keys.insert(20, (31, 70));
        assert_eq!(t.check().unwrap_err(), unconfirmed(20));
        // A patched session proxy (50) names a ttx in kitty no socket connects to it.
        let mut t = Table::attached();
        t.add(41, "ttx", 10, Some(1)).source(50, 20, 41);
        assert_eq!(t.check().unwrap_err(), unconfirmed(50));
        // Nor may it name itself.
        t.source(50, 20, 50);
        assert_eq!(t.check().unwrap_err(), unconfirmed(50));
        // An outer fixed proxy, one hop out, is held to the same.
        let mut t = Table::attached();
        t.with(50, |p| p.tty = Some(Tty::Pts(pts(1))));
        assert_eq!(t.check().unwrap_err(), unconfirmed(50));
    }

    #[test]
    fn an_older_ttx_holding_the_terminal_is_named_as_one() {
        let mut t = Table::attached();
        t.with(50, |p| p.exe.id = (1, 99));
        let why = t.check().unwrap_err();
        assert!(why.contains("another ttx build (pid 50)"), "{why}");
    }

    #[test]
    fn a_loop_of_proxies_ends() {
        let mut t = Table::kitty();
        t.masters.clear();
        t.hold(1, 20);
        assert_eq!(
            t.check().unwrap_err(),
            "the terminal is nested too deeply to follow"
        );
    }

    #[test]
    fn a_debugger_anywhere_on_the_way_is_refused_without_saying_so() {
        for pid in [31, 30, 20, 10] {
            let mut t = Table::kitty();
            t.with(pid, |p| p.traced = true);
            assert_eq!(t.check().unwrap_err(), unconfirmed(pid), "pid {pid}");
        }
        for pid in [40, 50] {
            let mut t = Table::attached();
            t.with(pid, |p| p.traced = true);
            assert_eq!(t.check().unwrap_err(), unconfirmed(pid), "pid {pid}");
        }
        // Another user's holder, traced or replaced since the search: its pid is not told.
        let mut t = Table::kitty();
        t.with(10, |p| p.uid = 0).with(10, |p| p.traced = true);
        assert_eq!(t.check().unwrap_err(), UNCONFIRMED_OTHER);
        let mut t = Table::kitty();
        t.with(10, |p| p.uid = 0).with(10, |p| p.start = 1);
        assert_eq!(t.check().unwrap_err(), UNCONFIRMED_OTHER);
    }

    #[test]
    fn a_keyboard_that_is_not_the_named_process_or_no_terminal_is_refused() {
        let mut t = Table::kitty();
        t.keys.insert(20, (31, 10));
        assert_eq!(t.check().unwrap_err(), unconfirmed(20));
        let mut t = Table::kitty();
        t.with(20, |p| p.tty = None);
        assert_eq!(t.check().unwrap_err(), unconfirmed(20));
        // A console is the kernel's: nothing holds it.
        let mut t = Table::kitty();
        t.with(20, |p| p.tty = Some(Tty::Console));
        assert!(t.check().is_ok());
    }

    #[test]
    fn a_search_runs_one_at_a_time_and_a_uid_rests_as_long_as_its_took() {
        let (me, other) = (4_000_001, 4_000_002);
        let none = || Some(Masters::new());
        let found = scan(me, false, || {
            assert_eq!(scan(other, false, none), Err(Unsearched::Busy));
            std::thread::sleep(std::time::Duration::from_millis(50));
            Some(Masters::new())
        });
        assert_eq!(found, Ok(Masters::new()));
        assert_eq!(scan(me, false, none), Err(Unsearched::Busy));
        // Asking whether a client is connected waits out the same rest, and a check
        // refused so has not searched: its next question waits too.
        let p = Proc::default();
        let pid = std::process::id();
        assert_eq!(p.connected(me, pid, pid), Err(Unsearched::Busy));
        assert_eq!(p.connected(me, pid, pid), Err(Unsearched::Busy));
        // The same check's next terminal searches on, and rests longer.
        assert_eq!(scan(me, true, none), Ok(Masters::new()));
        assert_eq!(
            scan(other, false, || None::<Masters>),
            Err(Unsearched::Missed)
        );
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert_eq!(scan(me, false, none), Ok(Masters::new()));
    }

    #[test]
    fn a_pass_holds_again_only_while_every_proxy_names_the_same_keyboard() {
        let mut t = Table::attached();
        let hops = t.check().expect("typed");
        assert!(unchanged(&t, TTX, &hops, 31, 20));
        // Not for another caller or proxy.
        assert!(!unchanged(&t, TTX, &hops, 30, 20));
        assert!(!unchanged(&t, TTX, &hops, 31, 50));
        assert!(!unchanged(&t, TTX, &[], 31, 20));
        // A writer change in the session: the terminal must be searched again.
        t.add(41, "ttx", 10, Some(1)).source(50, 20, 41);
        assert!(!unchanged(&t, TTX, &hops, 31, 20));
        // kitty (10), the holder found then, too: a debugger attached since is seen.
        for pid in [31, 30, 20, 40, 50, 10] {
            let mut t = Table::attached();
            t.with(pid, |p| p.traced = true);
            assert!(!unchanged(&t, TTX, &hops, 31, 20), "traced {pid}");
            let mut t = Table::attached();
            t.with(pid, |p| p.foreign = true);
            assert!(!unchanged(&t, TTX, &hops, 31, 20), "foreign {pid}");
        }
        let mut t = Table::attached();
        t.keys.clear();
        assert!(!unchanged(&t, TTX, &hops, 31, 20));
        // The session's proxy is another process by that pid now.
        let mut t = Table::attached();
        t.with(50, |p| p.start = 1);
        assert!(!unchanged(&t, TTX, &hops, 31, 20));
        // The attach client disconnected, or execs another program, or its tie cannot be
        // read now.
        let mut t = Table::attached();
        t.attached_to.clear();
        assert!(!unchanged(&t, TTX, &hops, 31, 20));
        let mut t = Table::attached();
        t.with(40, |p| p.exe.id = (1, 99));
        assert!(!unchanged(&t, TTX, &hops, 31, 20));
        let mut t = Table::attached();
        t.untied = Some(Unsearched::Busy);
        assert!(!unchanged(&t, TTX, &hops, 31, 20));
    }

    #[test]
    fn a_process_with_many_copies_of_a_master_is_a_holder_unchecked() {
        let found: Masters = vec![
            (1, 7, vec![10; PER_PROCESS + 1]),
            (2, 14, vec![20, 21, 22]),
            (3, 21, vec![30]),
        ];
        let mut asked = Vec::new();
        let pins = holders(&found, |pid, _, fd| {
            asked.push((pid, fd));
            fd == 21
        });
        assert_eq!(pins, [(1, 7), (2, 14)]);
        // None of 1's is copied; 2's until one is kept.
        assert_eq!(asked, [(2, 20), (2, 21), (3, 30)]);
    }

    #[test]
    fn stat_tells_the_controlling_terminal_led_and_the_kernel_release() {
        let pts3 = libc::makedev(136, 3);
        let stat = |pgrp: i32, tty: u64, tpgid: i32| {
            let (major, minor) = (libc::major(tty), libc::minor(tty));
            let nr = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
            format!(
                "42 (a) b) S 1 {pgrp} 42 {} {tpgid} 4194304 0",
                nr.cast_signed()
            )
        };
        assert!(leads(&stat(42, pts3, 42), pts3));
        // Not its controlling terminal, or not leading its foreground.
        assert!(!leads(&stat(42, libc::makedev(136, 4), 42), pts3));
        assert!(!leads(&stat(42, pts3, 43), pts3));
        assert!(!leads(&stat(0, pts3, 0), pts3));
        let far = libc::makedev(143, 0x8_0001);
        assert!(leads(&stat(42, far, 42), far));
        assert!(!leads("42 (a) S 1 42", pts3));
        assert_eq!(release("6.6.9-arch1-1\n"), Some((6, 6)));
        assert_eq!(release("7.3.3-300.fc45.x86_64"), Some((7, 3)));
        assert!(release("6.7.0") >= Some((6, 7)));
        assert_eq!(release("x"), None);
    }

    #[test]
    fn mountinfo_tells_a_users_mount_fdinfo_and_status_are_read() {
        // udisks mounts the user's ext4 image of a root-owned `kitty` nosuid.
        let mounts = "22 1 0:21 / /proc rw,nosuid - proc proc rw\n\
                      97 30 0:52 / /home/u/mnt rw,nosuid shared:5 - fuse.sshfs h:/ rw\n\
                      98 1 0:30 /root /usr rw,relatime shared:1 - btrfs /dev/vda3 rw\n\
                      99 30 7:0 / /run/media/u/x rw,nosuid,nodev,relatime shared:6 - ext4 \
                      /dev/loop0 rw\n\
                      100 30 0:53 / /mnt/f rw,relatime shared:7 - fuse.root r:/ rw\n";
        assert_eq!(user_mount(mounts, 22), Some(true));
        assert_eq!(user_mount(mounts, 97), Some(true));
        assert_eq!(user_mount(mounts, 98), Some(false));
        assert_eq!(user_mount(mounts, 99), Some(true));
        assert_eq!(user_mount(mounts, 100), Some(true));
        assert_eq!(user_mount(mounts, 9), None);
        assert_eq!(
            tty_index("pos:\t0\nflags:\t02\nmnt_id:\t30\nino:\t5\ntty-index:\t7\n"),
            Some(7)
        );
        assert_eq!(tty_index("pos:\t0\nflags:\t02\n"), None);
        assert_eq!(tracer("Name:\tx\nTracerPid:\t0\n"), 0);
        assert_eq!(tracer("Name:\tx\nTracerPid:\t42\n"), 42);
        assert_ne!(tracer("Name:\tx\n"), 0);
    }

    #[test]
    fn this_process_is_found_holding_a_pty_it_opened_in_its_instance() {
        // SAFETY: posix_openpt opens a new master; its result is checked.
        let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(master >= 0, "open a pty");
        // SAFETY: a master just opened.
        let slave = unsafe {
            assert_eq!(libc::unlockpt(master), 0);
            libc::ioctl(master, libc::TIOCGPTPEER, libc::O_RDWR | libc::O_NOCTTY)
        };
        assert!(slave >= 0, "open its slave");
        // SAFETY: the slave just opened, kept open (by the File) for the test.
        let slave = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(slave) });
        let meta = slave.metadata().expect("stat the slave");
        let pts = Pts {
            dev: meta.dev(),
            rdev: meta.rdev(),
        };
        let me = std::process::id();
        let later = Instant::now() + SEARCH_BUDGET;
        let mut found = Masters::new();
        assert_eq!(masters_of(me, pts.index(), later, &mut found), Some(()));
        let start = crate::live::start_ticks(me).expect("own start");
        assert_eq!(found, [(me, start, vec![master])]);
        // Copies past the limit are not read.
        let copies: Vec<OwnedFd> = (0..PER_PROCESS + 3).map(|_| dup(master)).collect();
        let mut found = Masters::new();
        assert_eq!(masters_of(me, pts.index(), later, &mut found), Some(()));
        assert_eq!(found.len(), 1);
        // A search past its budget is no search.
        let past = Instant::now() - std::time::Duration::from_secs(1);
        assert_eq!(masters_of(me, pts.index(), past, &mut Masters::new()), None);
        assert_eq!(found[0].2.len(), PER_PROCESS + 1);
        drop(copies);
        // The daemon passes over itself; a search that cannot read some process's
        // descriptors (not root, and pid 1 is root's) is no search.
        let all = open_masters(me, pts.index());
        assert!(all.as_ref().is_none_or(|all| all.iter().all(|h| h.0 != me)));
        if !is_root() {
            assert!(all.is_none() || std::fs::read_dir("/proc/1/fd").is_ok());
        }
        // A slave's fdinfo has no tty-index: only a master is a holder.
        let slave_info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", slave.as_raw_fd()))
                .expect("fdinfo");
        assert_eq!(tty_index(&slave_info), None);
        // pidfd_getfd may be refused (a container's seccomp without CAP_SYS_PTRACE).
        if getfd_allowed() {
            // Opened O_PATH, the peer still stats as the slave.
            assert_eq!(peer_of(me, start, master), Some(pts));
            // Nothing is copied from a process the pid no longer names.
            assert_eq!(peer_of(me, start + 1, master), None);
            // Nor while every place for a copy is taken (closes outstanding).
            let held: Vec<Slot> = std::iter::from_fn(Slot::take).collect();
            assert_eq!(held.len(), CLOSING);
            assert_eq!(peer_of(me, start, master), None);
            drop(held);
            assert_eq!(peer_of(me, start, master), Some(pts));
        }
        assert!(is_ptmx(&dup(master)));
        // A descriptor that holds another file since the search: never used as a master,
        // and closed on the closer's thread, which gives its place back.
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let plain = std::fs::File::open(std::env::current_exe().expect("own exe")).expect("open");
        for other in [null.as_raw_fd(), plain.as_raw_fd()] {
            assert!(!is_ptmx(&dup(other)));
            assert_eq!(peer_of(me, start, other), None);
        }
        let freed = (0..500).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(2));
            TAKEN.load(Ordering::SeqCst) == 0
        });
        assert!(freed, "the closer gives places back");
        assert!(!Proc::default().traced(me));
        assert!(!Proc::default().foreign(me) || std::fs::metadata("/proc/1/ns/user").is_err());
        // SAFETY: closes the master opened above.
        unsafe { libc::close(master) };
    }

    fn is_root() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// A copy of `fd`, owned.
    fn dup(fd: i32) -> OwnedFd {
        // SAFETY: dup of a descriptor this test holds open; the result is checked.
        let copy = unsafe { libc::dup(fd) };
        assert!(copy >= 0, "dup");
        // SAFETY: just returned, owned by nothing else.
        unsafe { OwnedFd::from_raw_fd(copy) }
    }

    #[test]
    fn an_executable_is_root_owned_only_with_its_directory() {
        let exe = Proc::default().exe(std::process::id()).expect("own exe");
        assert!(exe.name.starts_with("ttxd"), "{}", exe.name);
        let path = std::env::current_exe().expect("own exe");
        let trusted = |m: std::fs::Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
        let file = std::fs::metadata(&path).expect("stat");
        assert_eq!(exe.id, (file.dev(), file.ino()));
        assert_eq!(exe_id(std::process::id()), Some(exe.id));
        let dir = std::fs::metadata(path.parent().expect("dir")).expect("stat dir");
        assert_eq!(exe.root_owned, trusted(file) && trusted(dir));
    }
}
