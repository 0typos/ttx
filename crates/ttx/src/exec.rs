//! `ttx exec CMD...`: one command, recorded, its output printed and its exit code left with.
//!
//! At a terminal it runs as `ttx shell CMD` does, on a recorded pty, so colours, progress
//! and isatty work. Anywhere else (a pipe, a file, a script, an agent) a pty would fold
//! stderr into stdout and turn line ends into CRLF, so the command runs on the descriptors
//! it was given, in a session of its own: with no terminal and leading its session, the
//! daemon records it as a run, `ttx exec` its launcher, with what it writes. That is at
//! level `pipes` only, so at any other level, or with no daemon to ask, a line on stderr
//! says it is not recorded and the command runs anyway.
//!
//! In its own session the command is out of reach of the terminal's Ctrl-C, Ctrl-\, Ctrl-Z
//! and hangup, so `ttx exec` passes them on to its process group, and dies of the signal
//! it passed on when the command did, as GNU `timeout` does.
//!
//! With `--json` it always runs on pipes: what the command writes to stdout and stderr is
//! read, up to [`CAP`] of each, and said in one `ttx.exec/1` object once every writer has
//! closed them. A signal passed on, while it runs or after, stops that wait once it has
//! exited, for writers it left out of reach (`setsid`, `ssh -f`): what was read is said, cut.

use std::io::{self, IsTerminal, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use libc::c_int;
use serde_json::{Value, json};
use signal_hook::consts::{SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU};
use signal_hook::iterator::Signals;
use ttx_api::v1::{ListRunsRequest, SetLevelRequest};

/// What `--json` keeps of each stream; past it the output is lost to the JSON, and the
/// recording has only what level `pipes` keeps (head and tail halves of `--output-max`).
const CAP: usize = 1 << 20;

/// How long asking the daemon's level may hold the command back.
const PATIENCE: Duration = Duration::from_secs(1);
/// Passed on to the command's process group.
const FORWARDED: [c_int; 4] = [SIGINT, SIGTERM, SIGHUP, SIGQUIT];
/// A stop for the command, then for `ttx exec` itself, so the shell sees the job stop.
const STOPS: [c_int; 3] = [SIGTSTP, SIGTTIN, SIGTTOU];

/// Run the command on a pty or on pipes; returns the exit status to leave with.
pub fn run(command: &[String], pty: bool, no_pty: bool) -> anyhow::Result<i32> {
    let pty = uses_pty(io::stdout().is_terminal(), pty, no_pty);
    // A recorded terminal inside a private one would be tracked; a command on pipes there
    // is dark like everything else the private terminal starts.
    let private = std::env::var_os("TTX_PRIVATE").is_some();
    if pty && private {
        anyhow::bail!(crate::IN_PRIVATE);
    }
    if pty {
        return crate::shell::run(command, None);
    }
    say_unrecorded(private);
    match on_pipes(command, false)? {
        Ended::Unstarted(code, error) => {
            eprintln!("ttx: exec: {}: {error}", command[0]);
            Ok(code)
        }
        Ended::Exited { status, passed, .. } => Ok(leave(status, passed)),
    }
}

/// `ttx exec --json CMD...`: run it on pipes, never a pty, and say how it ended with what
/// it wrote in `ttx.exec/1`; then leave as [`run`] does.
pub fn captured(command: &[String]) -> anyhow::Result<i32> {
    let recorded = say_unrecorded(std::env::var_os("TTX_PRIVATE").is_some());
    let started = crate::now_unix_ns();
    let (status, passed, ended, streams) = match on_pipes(command, true)? {
        Ended::Unstarted(code, error) => {
            let message = format!("{}: {error}", command[0]);
            eprintln!("ttx: exec: {message}");
            let kind = if code == 127 { "not_found" } else { "error" };
            crate::json::print_error_kind(&message, kind);
            return Ok(code);
        }
        Ended::Exited {
            status,
            passed,
            ended,
            streams,
        } => (status, passed, ended, streams),
    };
    let (stdout, stderr) = streams;
    let ran = Ran {
        exit: status.code(),
        signal: status.signal(),
        started,
        ended,
        session: None,
        store: recorded.then(run_store).flatten(),
        stdout,
        stderr,
    };
    ran.print()?;
    Ok(leave(status, passed))
}

/// The code to leave with, having died of a signal passed on that killed the command.
fn leave(status: ExitStatus, passed: bool) -> i32 {
    if passed && let Some(signal) = status.signal() {
        die_of(signal);
    }
    crate::shell::exit_code(status.into_raw())
}

/// Say on stderr why the command is not recorded, if it is not; whether it is. In a
/// `private` terminal it is dark like everything else the terminal starts.
fn say_unrecorded(private: bool) -> bool {
    let why = if private {
        Some("this is a private terminal".to_owned())
    } else {
        unrecorded()
    };
    if let Some(why) = &why {
        eprintln!("ttx: exec: this command is not recorded: {why}");
    }
    why.is_none()
}

/// The store key of the run the daemon records this process's commands in, where it lists
/// one. Only in the host's pid namespace, the one the daemon's pids are in.
fn run_store() -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    // PROC_PID_INIT_INO: the kernel's fixed inode for the initial pid namespace.
    const INIT_PID_NS: u64 = 0xEFFF_FFFC;
    if std::fs::metadata("/proc/self/ns/pid").ok()?.ino() != INIT_PID_NS {
        return None;
    }
    let me = std::process::id();
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let runs = crate::client::daemon_call(Some(PATIENCE), async |mut client| {
        Ok(client
            .list_runs(ListRunsRequest::default())
            .await?
            .into_inner()
            .runs)
    })
    .ok()?;
    runs.into_iter()
        // A `ttx exec` that is itself a recorded command (exec'd in place by a shell
        // without a tty) is in its parent's run, among its commands.
        .find(|r| {
            r.uid == uid
                && (r.launcher.as_ref().is_some_and(|p| p.pid == me)
                    || r.commands.iter().any(|p| p.pid == me))
        })
        .map(|r| r.recording)
}

/// What a run came to, for `ttx.exec/1`: here, or on an agent's terminal (`--session`),
/// whose queue says the exit alone.
pub(crate) struct Ran {
    pub exit: Option<i32>,
    pub signal: Option<c_int>,
    pub started: u64,
    pub ended: u64,
    pub session: Option<ttx_id::Id>,
    /// The recording's store key.
    pub store: Option<String>,
    pub stdout: Option<Captured>,
    pub stderr: Option<Captured>,
}

impl Ran {
    /// Print as `ttx.exec/1`. A reader gone before it is no reason to lose the command's
    /// exit, which is left with all the same.
    pub(crate) fn print(&self) -> anyhow::Result<()> {
        match crate::json::print("ttx.exec/1", self.json()) {
            Err(e) if crate::is_broken_pipe(&e) => Ok(()),
            result => result,
        }
    }

    pub(crate) fn json(&self) -> Value {
        let signal = self.signal.map(|s| {
            signal_hook::low_level::signal_name(s).map_or_else(|| s.to_string(), str::to_owned)
        });
        let mut body = json!({
            "exit": self.exit,
            "signal": signal,
            "started": crate::json::time(self.started),
            "ended": crate::json::time(self.ended),
            "session": self.session.map(|id| id.to_string()),
            "recording": self.store.as_deref().map_or(Value::Null, crate::json::recording),
            "store": self.store,
            // Command ids are the index's, made at its next pass.
            "command": null,
        });
        for (name, stream) in [("stdout", &self.stdout), ("stderr", &self.stderr)] {
            let (text, base64, truncated) = stream
                .as_ref()
                .map_or((Value::Null, Value::Null, Value::Null), Captured::parts);
            body[name] = text;
            body[format!("{name}_base64")] = base64;
            body[format!("{name}_truncated")] = truncated;
        }
        body
    }
}

/// The start of what a stream carried, and how much it carried.
pub(crate) struct Captured {
    kept: Vec<u8>,
    total: u64,
    /// A read failed, so bytes after `kept` may be missing.
    lost: bool,
}

impl Captured {
    /// Read `from` to its end, keeping the first [`CAP`] bytes. A read that fails ends it
    /// with what came before, said on stderr and counted as cut: the command's exit is
    /// still to be said.
    fn read(mut from: impl Read) -> Captured {
        let mut kept = Vec::new();
        let mut total = 0u64;
        let mut lost = false;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    eprintln!("ttx: exec: reading the command's output: {e}");
                    lost = true;
                    break;
                }
            };
            total += n as u64;
            let room = CAP - kept.len();
            kept.extend_from_slice(&buf[..n.min(room)]);
        }
        Captured { kept, total, lost }
    }

    /// The text (or, not UTF-8, its base64) and whether it was cut at [`CAP`].
    fn parts(&self) -> (Value, Value, Value) {
        let truncated = self.lost || self.total > CAP as u64;
        let text = match std::str::from_utf8(&self.kept) {
            Ok(text) => Some(text),
            // A character the cap went through is not a reason for base64.
            Err(e) if truncated && e.error_len().is_none() => {
                std::str::from_utf8(&self.kept[..e.valid_up_to()]).ok()
            }
            Err(_) => None,
        };
        match text {
            Some(text) => (text.into(), Value::Null, truncated.into()),
            None => (
                Value::Null,
                base64::engine::general_purpose::STANDARD
                    .encode(&self.kept)
                    .into(),
                truncated.into(),
            ),
        }
    }
}

/// A pipe's read end, read until its writers are gone or, once `stop`'s writer is dropped,
/// only for what is in it already.
struct Stoppable<R> {
    from: R,
    stop: Arc<io::PipeReader>,
}

impl<R: Read + AsRawFd> Read for Stoppable<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let poll = |fd: c_int| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut fds = [poll(self.from.as_raw_fd()), poll(self.stop.as_raw_fd())];
        // SAFETY: two pollfds, valid for the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if fds[1].revents == 0 {
            return self.from.read(buf);
        }
        let fd = self.from.as_raw_fd();
        // SAFETY: fcntl on a descriptor this reader owns; flags are plain ints.
        unsafe {
            libc::fcntl(
                fd,
                libc::F_SETFL,
                libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK,
            )
        };
        match self.from.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(io::Error::other(
                "stopped by a signal; what the command left running still holds it",
            )),
            read => read,
        }
    }
}

/// How a command on pipes ended.
enum Ended {
    /// It could not start: the code a shell gives that, and why.
    Unstarted(i32, io::Error),
    Exited {
        status: ExitStatus,
        /// It died of a signal `ttx exec` passed on.
        passed: bool,
        /// When it exited, wall-clock nanoseconds.
        ended: u64,
        /// With `capture`: its stdout and stderr, each `None` when its reader was lost.
        streams: (Option<Captured>, Option<Captured>),
    },
}

/// A pty where its output is read by a person, unless a flag says otherwise.
fn uses_pty(stdout_is_terminal: bool, pty: bool, no_pty: bool) -> bool {
    pty || (stdout_is_terminal && !no_pty)
}

/// Why the daemon will not record a run now, if it will not.
fn unrecorded() -> Option<String> {
    let level = crate::client::daemon_call(Some(PATIENCE), async |mut client| {
        // An empty request only reads the level, which anyone may.
        let reply = client.set_level(SetLevelRequest::default()).await?;
        Ok(reply.into_inner().level)
    });
    match level {
        Ok(level) if level == "pipes" => None,
        Ok(level) => Some(format!("the capture level is {level}, not pipes")),
        Err(error) => Some(format!("ttxd did not answer ({})", error.root_cause())),
    }
}

/// Run the command on this process's own descriptors (with `capture`, stdout and stderr on
/// pipes read here), in a new session, passing on the signals that would have reached it
/// had it been run directly.
fn on_pipes(command: &[String], capture: bool) -> anyhow::Result<Ended> {
    // Registered before the child exists, so a signal that comes first waits for it. One
    // ignored from the start (`nohup`, a background job) stays ignored, for the command too.
    let caught: Vec<c_int> = FORWARDED
        .iter()
        .chain(&STOPS)
        .chain(&[SIGCONT])
        .copied()
        .filter(|&signal| !ignored(signal))
        .collect();
    let mut signals = Signals::new(&caught)?;
    let parent = libc::pid_t::try_from(std::process::id())?;
    let mut child = std::process::Command::new(&command[0]);
    // Not on the terminal `ttx shell` gave this process.
    child.args(&command[1..]).env_remove("TTX_TERMINAL");
    if capture {
        child.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    // SAFETY: setsid, prctl and getppid are async-signal-safe and allocate nothing, all
    // that may run between fork and exec.
    unsafe {
        child.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            // Out of the terminal's session, a hangup no longer ends it: `ttx exec`'s death does.
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) < 0 {
                return Err(io::Error::last_os_error());
            }
            // Gone before the line above took: nothing would end the command.
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    // Made before the command starts, so failing to make it can leave no command unwatched.
    let (until, stop) = io::pipe()?;
    let mut child = match child.spawn() {
        Ok(child) => child,
        Err(error) => {
            // As a shell does: 127 for a command not found, 126 for one that cannot run.
            let code = if error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            return Ok(Ended::Unstarted(code, error));
        }
    };
    // Read as it runs, so a full pipe never stops it. Dropping `stop` ends the reading.
    let until = Arc::new(until);
    let readers = child
        .stdout
        .take()
        .zip(child.stderr.take())
        .map(|(out, err)| {
            let (a, b) = (Arc::clone(&until), Arc::clone(&until));
            (
                std::thread::spawn(move || Captured::read(Stoppable { from: out, stop: a })),
                std::thread::spawn(move || Captured::read(Stoppable { from: err, stop: b })),
            )
        });
    let group = libc::pid_t::try_from(child.id())?;
    // The signals passed on, a bit each, so its death by one is known to be asked for.
    let passed = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let handle = signals.handle();
    // A writer the command leaves may be out of the group's reach (`setsid`, `ssh -f`):
    // after a signal passed on, the reading stops once the command has exited, keeping what
    // is already read. Whichever of the two threads comes second drops the writer: each
    // stores its own flag before it loads the other's, all SeqCst, so one sees both.
    let stop = Arc::new(Mutex::new(Some(stop)));
    let unblock = |stop: &Mutex<Option<io::PipeWriter>>| {
        drop(stop.lock().unwrap_or_else(PoisonError::into_inner).take());
    };
    let forward = std::thread::spawn({
        let passed = Arc::clone(&passed);
        let done = Arc::clone(&done);
        let stop = Arc::clone(&stop);
        move || {
            for signal in &mut signals {
                if FORWARDED.contains(&signal) {
                    passed.fetch_or(1 << signal, Ordering::SeqCst);
                    if done.load(Ordering::SeqCst) {
                        unblock(&stop);
                    }
                }
                // SAFETY: kill has no memory preconditions; a gone group is ESRCH, ignored.
                unsafe {
                    if STOPS.contains(&signal) {
                        libc::kill(-group, libc::SIGSTOP);
                        libc::kill(libc::getpid(), libc::SIGSTOP);
                    } else {
                        // The whole group, as a terminal's Ctrl-C would reach it.
                        libc::kill(-group, signal);
                    }
                }
            }
        }
    });
    // Waited for but not reaped, so its number cannot be reused before forwarding stops.
    exited(child.id())?;
    done.store(true, Ordering::SeqCst);
    if passed.load(Ordering::SeqCst) != 0 {
        unblock(&stop);
    }
    let ended = crate::now_unix_ns();
    // Until every writer is gone, what the command left running in the background too, or
    // a signal stops the reading. Forwarding goes on meanwhile, so the signal still ends
    // what is left in its group.
    // A reader that panicked leaves its stream unknown: null, not empty.
    let join = |reader: std::thread::JoinHandle<Captured>| {
        let joined = reader.join().ok();
        if joined.is_none() {
            eprintln!("ttx: exec: a stream's reader panicked");
        }
        joined
    };
    let streams = readers.map_or((None, None), |(out, err)| (join(out), join(err)));
    handle.close();
    let _ = forward.join();
    let status = child.wait()?;
    let passed = status
        .signal()
        .is_some_and(|signal| passed.load(Ordering::SeqCst) & (1 << signal) != 0);
    Ok(Ended::Exited {
        status,
        passed,
        ended,
        streams,
    })
}

/// Whether this process started with `signal` ignored.
fn ignored(signal: c_int) -> bool {
    // SAFETY: sigaction with no new action only reads the current one into plain data.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Block until the child has exited, leaving it unreaped.
fn exited(pid: u32) -> io::Result<()> {
    loop {
        // SAFETY: siginfo_t is plain data that waitid fills.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) } == 0
        {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Die of `signal`, as the command did, so a shell loop around `ttx exec` stops on Ctrl-C
/// as it would around the command. Returns only if the signal did not kill.
fn die_of(signal: c_int) {
    // SAFETY: plain libc calls on this process; the sigset is plain data they fill.
    unsafe {
        // The command's core, if any, is the one that matters, as GNU timeout has it.
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
        libc::signal(signal, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, signal);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(signal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("gone"))
        }
    }

    fn captured(bytes: &[u8]) -> Captured {
        Captured::read(bytes)
    }

    #[test]
    fn a_run_is_said_as_documented_with_text_or_base64_cut_at_the_cap() {
        let ran = Ran {
            exit: None,
            signal: Some(libc::SIGTERM),
            started: 1,
            ended: 2,
            session: None,
            store: Some(format!("runs/1000/{}", ttx_id::Id::from_u128(3))),
            stdout: Some(captured(b"ok\n")),
            stderr: Some(captured(b"\xff\xfe")),
        };
        let json = crate::json::object("ttx.exec/1", ran.json());
        crate::contract::assert_documented(&json);
        assert_eq!(json["signal"], "SIGTERM");
        assert_eq!(json["recording"], ttx_id::Id::from_u128(3).to_string());
        assert_eq!(
            json["store"],
            format!("runs/1000/{}", ttx_id::Id::from_u128(3))
        );
        assert_eq!(json["stdout"], "ok\n");
        assert_eq!(json["stdout_truncated"], false);
        assert_eq!(json["stderr"], Value::Null);
        assert_eq!(json["stderr_base64"], "//4=");

        // A character the cap cuts through is dropped, not a reason for base64.
        let mut long = vec![b'a'; CAP - 1];
        long.extend("é and more".as_bytes());
        let (text, base64, truncated) = captured(&long).parts();
        assert_eq!(text.as_str().map(str::len), Some(CAP - 1));
        assert_eq!((base64, truncated), (Value::Null, Value::Bool(true)));
        let mut binary = vec![0xff; CAP + 5];
        binary[0] = b'a';
        let (text, base64, truncated) = captured(&binary).parts();
        assert_eq!(text, Value::Null);
        assert_eq!(truncated, Value::Bool(true));
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(base64.as_str().expect("base64"))
            .expect("decodes");
        assert_eq!(decoded.len(), CAP);
        // A read that fails part way leaves bytes unknown: said as cut.
        let failing = std::io::Read::chain(&b"so far"[..], Failing);
        let (text, _, truncated) = Captured::read(failing).parts();
        assert_eq!(
            (text, truncated),
            (Value::from("so far"), Value::Bool(true))
        );

        let away = Ran {
            exit: Some(3),
            signal: None,
            session: Some(ttx_id::Id::from_u128(9)),
            store: None,
            stdout: None,
            stderr: None,
            ..ran
        };
        let json = crate::json::object("ttx.exec/1", away.json());
        crate::contract::assert_documented(&json);
        assert_eq!(json["exit"], 3);
        assert_eq!(json["stdout_truncated"], Value::Null);
    }

    #[test]
    fn a_terminal_gets_a_pty_and_anything_else_pipes_unless_a_flag_says() {
        for (terminal, pty, no_pty, expected) in [
            (true, false, false, true),
            (false, false, false, false),
            (false, true, false, true),
            (true, false, true, false),
        ] {
            assert_eq!(
                uses_pty(terminal, pty, no_pty),
                expected,
                "terminal {terminal} --pty {pty} --no-pty {no_pty}"
            );
        }
    }
}
