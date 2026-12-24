//! The proxy's control socket for the daemon (DISCOVERY, Actors: "the
//! human's authority is attested by the proxy"). An abstract unix socket
//! named `ttx-proxy-<pid>`, served only to the daemon's own process, with one
//! request per connection: a byte naming the operation and a little-endian
//! u32 argument. Most replies are one byte.
//!
//! - `a <pid>`: attest. 1 when `pid` is in the owned terminal's foreground
//!   and the terminal's most recent input came from the keyboard, so a
//!   privileged `ttx` command it runs was typed by the human; 0 otherwise
//!   (a queued line, an agent's `ttx exec --session`, a background job).
//! - `p 0` / `r 0`: the daemon untracked or re-tracked this terminal; the
//!   proxy stops or resumes its own spool and marks the change in it.
//! - `o 0`: subscribe to framed live output after a positive reply.
//! - `k 0`: input the daemon vouches for, handed to the submission queue.
//! - `w <pid>`: `s`, answered with the process whose terminal the command
//!   was typed at; `f <pid>`: where this terminal's input comes from now,
//!   while `pid` leads its foreground. Both are for the daemon to check who
//!   holds that terminal (decision 57), and closed unanswered on a no.
//! - `g 0`: the session's recording id, whether an agent owns it, and the
//!   groups it was started in, for service keys.
//! - `t <length>`: a frame with the text of a script file given to an `ssh` on this terminal,
//!   for the proxy to put in its recording.
//! - `q <flags>`: `ttx shell stop`, the one request served to others: the
//!   proxy's owner, or a root that holds CAP_KILL. Either could kill the
//!   command itself, so asking the proxy to hang it up grants nothing new;
//!   it buys a clean end of the recording and the exit status.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub use ttx_api::proxy::{
    ATTEST, ATTEST_STRICT, INPUT_FROM, KEEP_SCRIPT, KEYBOARD, PAUSE, RESUME, name,
};
use ttx_frame::v1::{self, frame::Body};

pub struct Control {
    listener: UnixListener,
    recording: Option<[u8; 16]>,
    watchers: Mutex<Vec<UnixStream>>,
    history: Mutex<Vec<UnixStream>>,
    /// Connections carrying input the daemon vouches for, until the queue takes them.
    vouched: Mutex<Vec<UnixStream>>,
    /// `ttx shell stop` requests and their flags, until the proxy takes them.
    hang_ups: Mutex<Vec<(UnixStream, u32)>>,
    /// Scripts the daemon read, until the proxy records them.
    scripts: Mutex<Vec<v1::Script>>,
    /// Why typed input is not taken now, or empty when it is.
    no_input: Mutex<&'static str>,
    finished: AtomicBool,
    /// A `ttx shell --agent`'s.
    agent: bool,
    /// The groups the session was started in, comma-separated.
    groups: String,
}

/// Root's subscriptions to a proxy are bounded independently of the daemon.
const MAX_WATCHERS: usize = 4;

/// Scripts held until the proxy records them, which is after each round of answers.
const MAX_SCRIPTS: usize = 8;

impl Control {
    pub fn open() -> std::io::Result<Control> {
        Self::open_with_recording(None)
    }

    /// Open a control socket that can identify its owned recording.
    pub fn open_with_recording(recording: Option<[u8; 16]>) -> std::io::Result<Control> {
        let addr = SocketAddr::from_abstract_name(name(std::process::id()))?;
        let listener = UnixListener::bind_addr(&addr)?;
        listener.set_nonblocking(true)?;
        Ok(Control {
            listener,
            recording,
            watchers: Mutex::default(),
            history: Mutex::default(),
            vouched: Mutex::default(),
            hang_ups: Mutex::default(),
            scripts: Mutex::default(),
            no_input: Mutex::new("this terminal takes no typed input"),
            finished: AtomicBool::default(),
            agent: false,
            groups: start_groups(),
        })
    }

    /// The session is a `ttx shell --agent`'s: said to the daemon, as a service
    /// key following a group covers such a session when it starts in it.
    #[must_use]
    pub fn for_agent(mut self) -> Self {
        self.agent = true;
        self
    }

    pub fn fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// Answer every waiting request with `answer(op, arg)`.
    pub fn serve(&self, mut answer: impl FnMut(u8, u32) -> bool) {
        self.serve_with(|op, arg| vec![u8::from(answer(op, arg))]);
    }

    /// [`Control::serve`], for answers longer than a yes or no: the bytes `answer`
    /// gives, and none (the connection closed) for an empty answer.
    pub fn serve_with(&self, mut answer: impl FnMut(u8, u32) -> Vec<u8>) {
        while let Ok((mut s, _)) = self.listener.accept() {
            let daemon = from_daemon(&s);
            if !(daemon || may_hang_up(&s))
                || s.set_nonblocking(false).is_err()
                || s.set_read_timeout(Some(Duration::from_millis(200)))
                    .is_err()
                || s.set_write_timeout(Some(Duration::from_millis(200)))
                    .is_err()
            {
                continue;
            }
            let mut req = [0u8; 5];
            if s.read_exact(&mut req).is_err() {
                continue;
            }
            if req[0] == ttx_api::proxy::HANG_UP {
                let mut hang_ups = lock(&self.hang_ups);
                if hang_ups.len() < MAX_WATCHERS {
                    hang_ups.push((s, u32::from_le_bytes([req[1], req[2], req[3], req[4]])));
                } else {
                    crate::queue::send_reply(
                        &mut s,
                        &ttx_frame::queue::Reply {
                            refused: "too many stops waiting".into(),
                            ..Default::default()
                        },
                    );
                }
                continue;
            }
            if !daemon {
                continue;
            }
            if matches!(
                req[0],
                ttx_api::proxy::RECORDING_ID | ttx_api::proxy::COMMIT_RECORDING_ID
            ) {
                if let Some(recording) = self.recording_for(req[0]) {
                    let _ = s.write_all(&recording);
                }
                continue;
            }
            if req[0] == ttx_api::proxy::SESSION_INFO {
                if let Some(recording) = self.recording_for(req[0]) {
                    let mut info = recording.to_vec();
                    info.push(u8::from(self.agent));
                    info.extend_from_slice(&(self.groups.len() as u16).to_le_bytes());
                    info.extend_from_slice(self.groups.as_bytes());
                    let _ = s.write_all(&info);
                }
                continue;
            }
            if req[0] == ttx_api::proxy::WATCH_OUTPUT {
                self.watch_output(s);
                continue;
            }
            if req[0] == ttx_api::proxy::LEASE_HISTORY {
                self.lease_history(s);
                continue;
            }
            if req[0] == ttx_api::proxy::INJECT {
                let mut vouched = self
                    .vouched
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let why = *self
                    .no_input
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // The queue bounds what waits; this only bounds what it has not taken yet.
                let why = match why {
                    "" if self.finished.load(Ordering::Relaxed) => "the terminal has ended",
                    "" if vouched.len() >= MAX_WATCHERS => "too many submissions waiting",
                    why => why,
                };
                if !why.is_empty() {
                    crate::queue::send_reply(
                        &mut s,
                        &ttx_frame::queue::Reply {
                            refused: why.into(),
                            ..Default::default()
                        },
                    );
                } else if s.set_nonblocking(true).is_ok() {
                    vouched.push(s);
                }
                continue;
            }
            let arg = u32::from_le_bytes([req[1], req[2], req[3], req[4]]);
            let mut answered = answer(req[0], arg);
            if req[0] == KEEP_SCRIPT && answered == [1] {
                answered = vec![u8::from(self.hold_script(&mut s, arg))];
            }
            let _ = s.write_all(&answered);
        }
    }

    /// Read the script the daemon sends behind its request, `len` bytes of frame.
    fn hold_script(&self, socket: &mut UnixStream, len: u32) -> bool {
        let mut scripts = lock(&self.scripts);
        let len = len as usize;
        if self.recording.is_none()
            || len > ttx_api::proxy::MAX_SCRIPT
            || scripts.len() >= MAX_SCRIPTS
        {
            return false;
        }
        let mut frame = vec![0; len];
        if socket.read_exact(&mut frame).is_ok()
            && let Ok(v1::Frame {
                body: Some(Body::Script(script)),
                ..
            }) = ttx_frame::decode(&frame)
        {
            scripts.push(script);
            return true;
        }
        false
    }

    /// The scripts taken since the last call, for the recording unless it is paused by now.
    pub fn take_scripts(&self) -> Vec<v1::Script> {
        std::mem::take(&mut *lock(&self.scripts))
    }

    /// History and observation end with the terminal. The uploader can still commit.
    fn recording_for(&self, op: u8) -> Option<[u8; 16]> {
        if op == ttx_api::proxy::COMMIT_RECORDING_ID || !self.finished.load(Ordering::Relaxed) {
            return self.recording;
        }
        None
    }

    /// Hold a socket so the daemon can observe terminal exit during an export.
    fn lease_history(&self, mut socket: UnixStream) {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.retain_mut(
            |s| matches!(s.read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        );
        if let Some(recording) = self.recording_for(ttx_api::proxy::LEASE_HISTORY)
            && history.len() < MAX_WATCHERS
            && socket.set_nonblocking(true).is_ok()
            && socket.write_all(&recording).is_ok()
        {
            history.push(socket);
        }
    }

    /// Admit a root peer to future output only, pruning disconnected peers.
    fn watch_output(&self, mut socket: UnixStream) {
        let mut watchers = self.watchers();
        watchers.retain_mut(|watcher| {
            matches!(
                watcher.read(&mut [0; 1]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock
            )
        });
        let accepted = self.recording.is_some()
            && !self.finished.load(Ordering::Relaxed)
            && watchers.len() < MAX_WATCHERS;
        if socket.set_nonblocking(true).is_ok()
            && socket.write_all(&[u8::from(accepted)]).is_ok()
            && accepted
        {
            watchers.push(socket);
        }
    }

    /// Say whether typed input is taken now: `""` when it is, else why not.
    pub fn take_input(&self, why_not: &'static str) {
        *self
            .no_input
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = why_not;
    }

    /// The daemon's connections that carry input for the queue. They were
    /// made by the daemon's own process, so what they ask needs no grant.
    pub fn take_vouched(&self) -> Vec<UnixStream> {
        std::mem::take(
            &mut *self
                .vouched
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// `ttx shell stop` requests (see [`HANG_UP`](ttx_api::proxy::HANG_UP)), each
    /// to be answered once the command has ended or outlived its wait.
    pub fn take_hang_ups(&self) -> Vec<(UnixStream, u32)> {
        std::mem::take(&mut *lock(&self.hang_ups))
    }

    /// Forward output without delaying the terminal for a slow peer.
    pub fn publish_output(&self, bytes: &[u8]) {
        let mut watchers = self.watchers();
        if watchers.is_empty() {
            return;
        }
        for data in bytes.chunks(ttx_api::proxy::LIVE_BLOCK) {
            let header = (data.len() as u32).to_le_bytes();
            let bufs = [std::io::IoSlice::new(&header), std::io::IoSlice::new(data)];
            let want = header.len() + data.len();
            watchers.retain_mut(|s| s.write_vectored(&bufs).is_ok_and(|n| n == want));
        }
    }

    /// Close watchers after the terminal's final output.
    pub fn finish_output(&self) {
        let mut watchers = self.watchers();
        self.finished.store(true, Ordering::Relaxed);
        for mut s in watchers.drain(..) {
            let _ = s.write_all(&0u32.to_le_bytes());
        }
        self.history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Access the nonblocking sockets without changing Control's thread traits.
    fn watchers(&self) -> MutexGuard<'_, Vec<UnixStream>> {
        self.watchers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The groups `ttx shell --group` passed this proxy: valid names only, at
/// most [`ttx_api::MAX_GROUPS`], comma-separated. Its registry entry says the
/// same, so `ttx shell stop @G` finds what the daemon is told.
pub fn start_groups() -> String {
    let named = std::env::var(ttx_api::proxy::GROUPS_ENV).unwrap_or_default();
    let mut groups: Vec<&str> = named
        .split(',')
        .filter(|g| ttx_api::group_name(g))
        .collect();
    groups.sort_unstable();
    groups.dedup();
    groups.truncate(ttx_api::MAX_GROUPS);
    groups.join(",")
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether the peer could kill this proxy's command itself: its owner, or
/// a root holding CAP_KILL (a contained or capability-less root cannot).
fn may_hang_up(s: &UnixStream) -> bool {
    // SAFETY: getuid cannot fail.
    let me = unsafe { libc::getuid() };
    peer(s).is_some_and(|cred| cred.uid == me || (cred.uid == 0 && can_kill(cred.pid)))
}

/// linux/capability.h: the right to signal any process.
const CAP_KILL: u32 = 5;

/// Whether `pid` holds CAP_KILL in its effective set. shortcut: read by pid
/// while its socket is open, so a reused pid would need the peer to have
/// exited and handed its socket on; SO_PEERPIDFD closes that if it matters.
fn can_kill(pid: i32) -> bool {
    std::fs::read(format!("/proc/{pid}/status")).is_ok_and(|s| holds_cap_kill(&s))
}

/// Whether a `/proc/<pid>/status` text shows CAP_KILL in the effective set.
fn holds_cap_kill(status: &[u8]) -> bool {
    ttx_api::procfs::effective_caps(status).is_some_and(|caps| caps & (1 << CAP_KILL) != 0)
}

/// Whether the peer is the daemon itself. Uid 0 alone is not: a contained
/// or capability-less root reaches this socket too, and must not stop the
/// recording, watch it, or have keys typed here. The daemon is the process
/// listening where only root can put a socket.
fn from_daemon(s: &UnixStream) -> bool {
    peer(s).is_some_and(|cred| cred.uid == 0 && Some(cred.pid) == daemon_pid())
}

/// The process listening on the daemon's socket, which only root can put
/// where that socket lives.
fn daemon_pid() -> Option<i32> {
    let daemon = UnixStream::connect(ttx_api::socket_path()).ok()?;
    Some(peer(&daemon)?.pid)
}

/// The credentials a socket's other end had when it connected or listened.
pub fn peer(s: &UnixStream) -> Option<libc::ucred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(cred)
}

/// Whether `pid` runs in the foreground group `fg` of the terminal.
pub fn in_group(pid: u32, fg: i32) -> bool {
    let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
        return false;
    };
    ttx_api::procfs::stat_parts(&stat)
        .and_then(|(_, mut fields)| fields.nth(2)?.parse::<i32>().ok())
        .is_some_and(|group| group == fg && fg > 0)
}

/// What /proc says of `pid`: its parent, its process group, and when it
/// started, in nanoseconds since boot (CLOCK_BOOTTIME).
pub fn stat_of(pid: u32) -> Option<(u32, i32, u64)> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let (_, mut fields) = ttx_api::procfs::stat_parts(&stat)?;

    // After the name, parent and process group are fields 1 and 2.
    let ppid = fields.nth(1)?.parse().ok()?;
    let pgrp = fields.next()?.parse().ok()?;
    let ticks: u64 = fields.nth(16)?.parse().ok()?;
    // SAFETY: sysconf has no preconditions.
    let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).ok()?;
    Some((ppid, pgrp, ticks.checked_mul(1_000_000_000)? / hz.max(1)))
}

/// Now, in nanoseconds since boot, the clock `stat_of` reports in.
pub fn boot_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    u64::try_from(ts.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap_or(0)
}

/// The strict attestation (`ATTEST_STRICT`): `pid` leads the terminal's
/// foreground group `fg`, its parent is the shell, and it started after
/// the last return typed at the keyboard (`typed_at`, boot ns). A command
/// an agent runs is the agent's child, not the shell's.
pub fn typed_command(pid: u32, fg: i32, shell: u32, typed_at: Option<u64>) -> bool {
    typed_command_started(pid, fg, shell, typed_at).is_some()
}

/// The start identity from the same snapshot that proved a typed command.
pub fn typed_command_started(pid: u32, fg: i32, shell: u32, typed_at: Option<u64>) -> Option<u64> {
    let typed_at = typed_at?;
    let (ppid, pgrp, started) = stat_of(pid)?;
    // Clock ticks are coarse: a start within one tick before counts.
    let tick = 10_000_000;
    // It leads its own foreground job, or it is the shell's own `$(...)`
    // (which stays in the shell's group).
    let shell_group = i64::from(shell) == i64::from(pgrp);
    ((i64::from(pid) == i64::from(pgrp) || shell_group)
        && pgrp == fg
        && ppid == shell
        && started + tick >= typed_at)
        .then_some(started)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_in_its_own_group_and_no_other() {
        let me = std::process::id();
        // SAFETY: getpgrp cannot fail.
        let group = unsafe { libc::getpgrp() };
        assert!(in_group(me, group));
        assert!(!in_group(me, group + 1));
        assert!(!in_group(me, 0));
    }

    #[test]
    fn the_owner_may_only_ask_for_a_hang_up() {
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let c = Control::open().expect("open");
        let addr = SocketAddr::from_abstract_name(name(std::process::id())).expect("addr");
        let mut s = UnixStream::connect_addr(&addr).expect("connect");
        s.write_all(&[ATTEST, 1, 0, 0, 0]).expect("write");
        let mut stop = UnixStream::connect_addr(&addr).expect("connect");
        stop.write_all(&[ttx_api::proxy::HANG_UP, 3, 0, 0, 0])
            .expect("write");
        c.serve(|_, _| true);
        let mut b = [0u8; 1];
        // Dropped unanswered: the read sees a close or a reset, no byte.
        assert!(!matches!(s.read(&mut b), Ok(1)));
        let hang_ups = c.take_hang_ups();
        assert_eq!(hang_ups.iter().map(|(_, f)| *f).collect::<Vec<_>>(), [3]);
    }

    #[test]
    fn only_an_effective_cap_kill_counts() {
        let status = |eff: &str| {
            format!("Uid:\t0\t0\t0\t0\nCapPrm:\t000001ffffffffff\nCapEff:\t{eff}\n").into_bytes()
        };
        assert!(holds_cap_kill(&status("000001ffffffffff")));
        assert!(holds_cap_kill(&status("0000000000000020")));
        assert!(!holds_cap_kill(&status("0000000000000000")));
        assert!(!holds_cap_kill(&status("00000000000000df")));
        assert!(!holds_cap_kill(b"Uid:\t0\n"));
    }

    fn watch_control(test: &str) -> Control {
        let addr =
            SocketAddr::from_abstract_name(format!("ttx-watch-{test}-{}", std::process::id()))
                .expect("address");
        Control {
            listener: UnixListener::bind_addr(&addr).expect("listen"),
            recording: Some([1; 16]),
            watchers: Mutex::default(),
            history: Mutex::default(),
            vouched: Mutex::default(),
            hang_ups: Mutex::default(),
            scripts: Mutex::default(),
            no_input: Mutex::new(""),
            finished: AtomicBool::default(),
            agent: false,
            groups: String::new(),
        }
    }

    #[test]
    fn a_script_is_held_only_whole_in_bounds_and_for_a_recording() {
        let frame = |body| ttx_frame::encode(&v1::Frame { time: None, body });
        let script = frame(Some(Body::Script(v1::Script {
            text: "echo far\n".into(),
            ..v1::Script::default()
        })));
        let give = |control: &Control, sent: &[u8], len: usize| {
            let (mut daemon, mut proxy) = UnixStream::pair().expect("socket pair");
            daemon.write_all(sent).expect("send");
            drop(daemon);
            control.hold_script(&mut proxy, len as u32)
        };
        let mut control = watch_control("script");
        assert!(!give(&control, &script[1..], script.len()), "cut short");
        assert!(!give(&control, &[], ttx_api::proxy::MAX_SCRIPT + 1));
        let other = frame(Some(Body::Output(v1::Output::default())));
        assert!(!give(&control, &other, other.len()), "no other frame");
        assert!(control.take_scripts().is_empty());

        for _ in 0..MAX_SCRIPTS {
            assert!(give(&control, &script, script.len()));
        }
        assert!(!give(&control, &script, script.len()), "one too many");
        assert_eq!(control.take_scripts().len(), MAX_SCRIPTS);
        assert!(give(&control, &script, script.len()), "taken: room again");
        control.recording = None;
        assert!(!give(&control, &script, script.len()), "nothing recorded");
    }

    #[test]
    fn live_output_starts_at_subscription_and_has_an_orderly_end() {
        let control = watch_control("framing");
        control.publish_output(b"old bytes");
        let (writer, mut reader) = UnixStream::pair().expect("socket pair");
        reader
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("deadline");
        control.watch_output(writer);
        let (lease, mut holder) = UnixStream::pair().expect("history lease");
        control.lease_history(lease);
        let mut id = [0; 16];
        holder.read_exact(&mut id).expect("recording id");
        assert_eq!(Some(id), control.recording);
        control.publish_output(b"new");
        control.finish_output();
        assert_eq!(holder.read(&mut [0]).expect("ended lease"), 0);
        assert_eq!(control.recording_for(ttx_api::proxy::RECORDING_ID), None);
        assert_eq!(
            control.recording_for(ttx_api::proxy::COMMIT_RECORDING_ID),
            control.recording
        );
        let (late, mut denied) = UnixStream::pair().expect("late watcher");
        control.watch_output(late);
        let mut refused = Vec::new();
        denied.read_to_end(&mut refused).expect("watch refused");
        assert_eq!(refused, [0]);
        let mut wire = Vec::new();
        reader.read_to_end(&mut wire).expect("watch stream");
        assert_eq!(wire, b"\x01\x03\0\0\0new\0\0\0\0");
    }

    #[test]
    fn live_output_disconnects_an_observer_that_stops_reading() {
        let control = watch_control("stalled");
        let (writer, _stalled) = UnixStream::pair().expect("socket pair");
        control.watch_output(writer);
        let payload = vec![b'x'; ttx_api::proxy::LIVE_BLOCK];
        for _ in 0..256 {
            control.publish_output(&payload);
            if control.watchers().is_empty() {
                break;
            }
        }
        assert!(
            control.watchers().is_empty(),
            "a stalled watcher was disconnected"
        );
    }

    #[test]
    fn a_command_started_before_the_last_return_is_not_typed() {
        let me = std::process::id();
        // SAFETY: getpgrp and getppid cannot fail.
        let (pgrp, ppid) = unsafe { (libc::getpgrp(), libc::getppid()) };
        let (p, g, started) = stat_of(me).expect("stat");
        assert_eq!((i64::from(p), g), (i64::from(ppid), pgrp));
        assert!(started <= boot_ns());
        // Whether or not the test runner leads its group, a return typed
        // after we started rules us out, and no return rules everyone out.
        assert!(!typed_command(
            me,
            pgrp,
            u32::try_from(ppid).expect("ppid"),
            Some(boot_ns() + 1_000_000_000)
        ));
        assert!(!typed_command(
            me,
            pgrp,
            u32::try_from(ppid).expect("ppid"),
            None
        ));
    }
}
