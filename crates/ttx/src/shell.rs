//! `ttx shell [command...]`: the owning proxy (build step 3). Opens a PTY
//! pair, runs the command (default `$SHELL`) on the slave as a new session,
//! puts the outer terminal in raw mode, and relays bytes both ways while
//! recording them into a local spool in the segment format: output, input
//! with its source, the slave's line flags and window size on each change,
//! and the command's exit.
//!
//! Input is recorded as on observed terminals: counts and line ends with
//! the source, never the bytes, and nothing but one marker while the slave
//! is canonical with echo off. The proxy reads keys before the program
//! does, so it cannot tell a password typed ahead of `read -s`, or one
//! typed into a raw-mode no-echo prompt (pinentry), from a command; until
//! a gate can, no input bytes are stored (DELIVERABLES section 8).
//!
//! The proxy is non-dumpable, never blocks on the spool, and does not need
//! the daemon: the daemon sees the proxy write the inner master and derives
//! the relay (rule 1) on its own. SIGTERM, SIGHUP, SIGINT, and SIGQUIT to
//! the proxy hang the command up and end the recording cleanly, as does
//! `ttx shell stop` from anywhere (see `session`).
//!
//! The daemon saves recordings from anonymous files. An explicit `TTX_SPOOL`
//! writes local files in that directory instead.

use std::cell::RefCell;
use std::ffi::{CString, OsString};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use anyhow::Context;
use signal_hook::iterator::{backend::SignalDelivery, exfiltrator::SignalOnly};
use ttx_api::proxy::PRIVATE_INTERVAL;
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;

use ttx_log::{Rotating, origin};

use crate::front::{Front, Turn};
use crate::spool::{Delivery, start_writer};
use ttx_proxy::Spool;
use ttx_proxy::control::{self, Control};
use ttx_proxy::queue::{self, Line, Queue};

const ICANON: u32 = libc::ICANON;
const ECHO: u32 = libc::ECHO;
/// The default end-of-file character, ^D.
const VEOF: u8 = 0x04;

/// Run the proxy until the command's side of the terminal closes; returns
/// the exit status to leave with. A name (`ttx shell --name`) is the
/// session's, unique among the user's running ones, and its recording's label.
pub fn run(command: &[String], name: Option<&str>) -> anyhow::Result<i32> {
    close_inherited_masters();
    run_as(command, false, name, None)
}

/// Close every pty master this process inherited: holding one, a fixed proxy (a `ttx` of
/// the user's) would be followed out as that terminal's, and vouch for what any process
/// writes into it (decision 57). The detached proxy keeps nothing it was not handed.
fn close_inherited_masters() {
    let Ok(dir) = std::fs::read_dir("/proc/self/fd") else {
        return;
    };
    let fds: Vec<RawFd> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|&fd| fd > 2)
        .collect();
    for fd in fds.into_iter().filter(|&fd| is_master(fd)) {
        // SAFETY: an inherited descriptor nothing in this process owns yet.
        unsafe { libc::close(fd) };
    }
}

/// Whether `fd` is a pty master: opened through a `ptmx` (character device 5:2).
fn is_master(fd: RawFd) -> bool {
    // SAFETY: stat is plain data, valid all zeroes.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes one stat; an fd that is not open fails.
    (unsafe { libc::fstat(fd, &raw mut st) }) == 0
        && st.st_mode & libc::S_IFMT == libc::S_IFCHR
        && st.st_rdev == libc::makedev(5, 2)
}

/// A detachable session's proxy (see `detach`): run as its own process with no terminal,
/// its first client `first` (from `ttx shell`) attached with the hello it sent.
pub(crate) fn run_session(
    command: &[String],
    name: Option<&str>,
    first: UnixStream,
    hello: crate::detach::Hello,
) -> anyhow::Result<i32> {
    run_as(command, false, name, Some((first, hello)))
}

/// `ttx private [command...]` (DELIVERABLES section 8, acceptance criterion
/// 8): a terminal nothing records. The proxy keeps no spool and serves no
/// queue; its first process (`ttx __private`) has the daemon untrack the
/// new terminal, and the one it was started from, before the shell runs,
/// and exits instead when the daemon refuses or is not there. Only that
/// first process is vouched for by this proxy; the terminal `ttx private`
/// was typed at must vouch, strictly, for the proxy itself.
///
/// Never detachable: its proxy relays the terminal it was typed in, so the daemon darkens
/// that terminal with it, and it ends when that terminal closes.
pub fn private(command: &[String]) -> anyhow::Result<i32> {
    run_as(command, true, None, None)
}

fn run_as(
    command: &[String],
    private: bool,
    name: Option<&str>,
    launch: Option<(UnixStream, crate::detach::Hello)>,
) -> anyhow::Result<i32> {
    protect_proxy()?;

    let (interactive, outer, size) = match &launch {
        // Detached: the first client's terminal lends the pty its modes and size.
        Some((_, hello)) => (false, hello.termios(), hello.size().unwrap_or(DEFAULT_SIZE)),
        None => outer_terminal()?,
    };
    // A private terminal echoes nothing until it is dark: typeahead would
    // otherwise be recorded before the untrack lands. `ttx __private`
    // turns echo back on once it has.
    let (master, slave) = openpty(outer.as_ref(), &size)?;
    if private {
        let mut t = tcgetattr(slave.as_raw_fd()).context("read the private terminal's modes")?;
        t.c_lflag &= !ECHO;
        // SAFETY: a valid termios on a descriptor we own.
        if unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &t) } != 0 {
            return Err(io::Error::last_os_error()).context("turn off echo");
        }
    }
    let index = pts_index(&master)?;
    let mut argv = argv(command)?;
    if private {
        let me = std::env::current_exe().context("find ttx")?;
        let mut boot = vec![
            CString::new(me.as_os_str().as_bytes()).context("ttx path")?,
            CString::new("__private").context("arg")?,
        ];
        boot.append(&mut argv);
        argv = boot;
    }
    let id = Id::try_now()?;
    let mut env = env(id)?;
    if private {
        env.push(CString::new("TTX_PRIVATE=1").context("env")?);
    }
    // Opened before the fork so a spool that cannot be written stops us
    // before the command starts, and the signals are caught before it can
    // exit.
    // A private terminal is no session to list or stop: nothing records it.
    // A name already running is refused before anything is recorded.
    let mut session = if private {
        None
    } else {
        crate::session::Registration::claim(name, id, false, launch.is_some())?
    };
    // A session one attaches to is found through its registry entry, beside its socket.
    let (mut clients, first) = match launch {
        Some(first) => {
            let shown = name.map_or_else(|| id.to_string(), str::to_owned);
            let clients = crate::detach::Clients::open(&id.to_string(), &shown, slave.as_raw_fd())?;
            (Some(clients), Some(first))
        }
        None => (None, None),
    };
    // Said on stderr at once, as always; a detachable session's proxy has none, and
    // tells its first client instead.
    let mut warnings: Vec<String> = Vec::new();
    let detachable = clients.is_some();
    let mut warn = |text: String| {
        if detachable {
            warnings.push(text);
        } else {
            let _ = writeln!(io::stderr().lock(), "ttx: {text}");
        }
    };
    let recording = if private { None } else { Some(open_spool(id)?) };
    let control = match Control::open_with_recording((!private).then(|| id.to_bytes())) {
        Ok(control) => Some(control),
        Err(error) if recording.as_ref().is_some_and(|(_, d)| d.needs_control()) => {
            return Err(error).context("open private recording's control socket");
        }
        Err(error) => {
            warn(format!("no control socket for the daemon: {error:#}"));
            None
        }
    };
    let wake = Wake::install()?;

    let pid = fork_shell(master.as_raw_fd(), slave.as_raw_fd(), &argv, &env)?;
    if let Some(session) = session.as_mut() {
        session.started(pid);
    }
    let (spool, delivery) = match recording {
        Some((segment, mut delivery)) => {
            let spool = start_writer(segment)
                .context("start spool writer")
                .inspect_err(|_| stop_failed_shell(pid))?;
            delivery
                .start()
                .context("start spool delivery")
                .inspect_err(|_| stop_failed_shell(pid))?;
            if let Some(name) = name {
                // SAFETY: geteuid has no preconditions.
                let uid = unsafe { libc::geteuid() };
                crate::client::label_at_launch(format!("owned/{uid}/{id}"), name.to_owned());
            }
            (spool, Some(delivery))
        }
        None => (Spool::discard(), None),
    };
    spool.record(terminal_frame(id, index));
    // What the command was started with, after the frame that says which terminal this is.
    let started_with = ttx_api::environment(
        &env.iter()
            .flat_map(|entry| entry.as_bytes_with_nul().iter().copied())
            .collect::<Vec<u8>>(),
    );
    if !private && !started_with.is_empty() {
        spool.record(frame(Body::Marker(v1::Marker {
            kind: ttx_api::ENVIRONMENT.into(),
            reason: started_with,
            ..v1::Marker::default()
        })));
    }

    // A detachable session's terminal is its clients'; they set their own modes.
    let raw = outer
        .as_ref()
        .filter(|_| clients.is_none())
        .map(RawMode::enter)
        .transpose();
    // The queue is a convenience: without it the terminal still works. A
    // private terminal has none: nothing is submitted into it.
    let queue = if private {
        None
    } else {
        match Queue::open(
            &queue::socket_path(&id.to_string()),
            std::sync::Arc::new(crate::grant::Daemon),
        ) {
            Ok(q) => Some(q),
            Err(e) => {
                warn(format!("no submission queue: {e:#}"));
                None
            }
        }
    };
    // Started: the first client is told so, and attached.
    if let (Some(c), Some((stream, hello))) = (clients.as_mut(), first) {
        c.add(stream, hello);
        for w in &warnings {
            c.notify(w);
        }
    }
    let mut relay = Relay {
        front: Front::new(pid),
        index,
        bootstrap: private.then_some(pid),
        queue,
        line: Line::default(),
        shell_pgrp: pid,
        shell_comm: argv
            .first()
            .map(|a| comm_of(a.as_bytes()))
            .unwrap_or_default(),
        master: Some(master),
        slave_guard: Some(slave),
        spool,
        interactive,
        state: None,
        withholding: false,
        pending: Vec::new(),
        // A human's terminal only (stdout too: not a file); a private one
        // shows them as well; a detachable session to its writer.
        // SAFETY: isatty only queries the descriptor.
        notices: (clients.is_some() || (interactive && unsafe { libc::isatty(1) } == 1))
            .then(crate::notices::Notices::start)
            .flatten(),
        clients,
        last_output: std::time::Instant::now(),
        spool_failing: false,
        raw_taint: None,
        eofs_owed: 0,
        control,
        last_keyboard: false,
        typed: Typed {
            me: crate::detach::start_ticks(i64::from(std::process::id()))
                .map(|start| (std::process::id(), start)),
            ..Typed::default()
        },
        paused: false,
        resume_output: ResumeOutput::default(),
        session,
        stopping: None,
        reaped: false,
    };
    relay.record_leader(pid, String::from_utf8_lossy(&relay.shell_comm).into_owned());
    // After the leader, which tells the indexer that this is the session's own command. A
    // plain shell was given none, and a private terminal's spool keeps nothing.
    if !private && !command.is_empty() {
        relay
            .spool
            .record(started_with_command(pid, index, command));
    }
    let status = match raw {
        Ok(_raw) => relay.run(pid, &wake),
        Err(e) => Err(e),
    };
    // Release both sides before waiting on a command that has to be hung up.
    relay.slave_guard = None;
    relay.master = None;
    relay.queue = None;
    let status = match status {
        Ok(Some(s)) => s,
        Ok(None) => wait(pid),
        Err(e) => {
            wait(pid);
            if let Err(error) = finish_spool(relay.spool, delivery, relay.control.as_ref(), &wake) {
                let _ = writeln!(io::stderr().lock(), "ttx: {error:#}");
            }
            return Err(e);
        }
    };
    relay.spool.record(frame(Body::Exit(v1::Exit {
        process: Some(v1::Process {
            pid,
            tgid: pid,
            comm: argv
                .first()
                .map(|a| String::from_utf8_lossy(basename(a.as_bytes())).into_owned())
                .unwrap_or_default(),
            ..v1::Process::default()
        }),
        ctty: Some(v1::TtyRef { tty_ptr: 0, index }),
        exit_code: status,
    })));
    // Clients hear the end once the recording is closed, as `ttx shell` left only then;
    // but before a daemon's save, which a daemon that is down would hold with no word.
    if delivery.as_ref().is_some_and(Delivery::needs_control)
        && let Some(clients) = relay.clients.take()
    {
        clients.end(exit_code(status));
    }
    if let Err(error) = finish_spool(relay.spool, delivery, relay.control.as_ref(), &wake) {
        let _ = writeln!(io::stderr().lock(), "ttx: {error:#}");
    }
    if let Some(clients) = relay.clients.take() {
        clients.end(exit_code(status));
    }
    // Gone from the list before anyone stopping it, or attached, hears the end.
    drop(relay.session);
    let mut stoppers = relay.stopping.map(|s| s.clients).unwrap_or_default();
    if let Some(control) = &relay.control {
        stoppers.extend(control.take_hang_ups().into_iter().map(|(s, _)| s));
    }
    answer_stoppers(stoppers, exit_code(status));
    Ok(exit_code(status))
}

/// Tell each `ttx shell stop` waiting that the recording is closed, and how the command ended.
pub(crate) fn answer_stoppers(stoppers: Vec<UnixStream>, code: i32) {
    for mut s in stoppers {
        queue::send_reply(
            &mut s,
            &ttx_frame::queue::Reply {
                typed: true,
                exit_code: code,
                ..Default::default()
            },
        );
    }
}

/// Why keys from a writer that is not the owner's keyboard are not typed now, or None:
/// the reason the queue gives `ttx send` (`input_refusal`), which they are held to.
fn foreign_keys_refused(refusal: &'static str) -> Option<&'static str> {
    (!refusal.is_empty()).then_some(refusal)
}

/// A client of a detachable session attached, detached, or lost the keys, and who.
fn client_marker(kind: &str, uid: u32, reason: String) -> v1::Frame {
    frame(Body::Marker(v1::Marker {
        kind: kind.into(),
        uid,
        reason,
        ..v1::Marker::default()
    }))
}

/// A terminal's name as a client gave it, `-` for none.
fn shown_tty(tty: &str) -> &str {
    if tty.is_empty() { "-" } else { tty }
}

/// The record of a `ttx shell stop`, with the stopper's uid.
pub(crate) fn stopped_marker(stopper: &UnixStream) -> v1::Frame {
    frame(Body::Marker(v1::Marker {
        kind: "stopped".into(),
        uid: control::peer(stopper).map_or(u32::MAX, |c| c.uid),
        reason: "ttx shell stop".into(),
        ..v1::Marker::default()
    }))
}

/// How long `ttx shell stop` gives a hung-up command to exit.
const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A `ttx shell stop` under way: who waits, and what happens at the deadline.
struct Stopping {
    clients: Vec<UnixStream>,
    deadline: std::time::Instant,
    /// Kill the command's group at the deadline rather than give up.
    force: bool,
    killed: bool,
}

/// Exit with the command's code, or 128 plus its signal as shells do.
pub(crate) fn exit_code(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

/// A process: its pid and start (clock ticks since boot).
type Pin = (u32, u64);

/// Who typed what the proxy vouches for: this process's own stdin or an attached
/// writer, by [`Pin`], for the daemon to check who holds that terminal (decision 57).
#[derive(Debug, Default)]
struct Typed {
    /// This process: the keyboard when it reads its own stdin.
    me: Option<Pin>,
    /// Behind the most recent keyboard input, whatever the foreground.
    last: Option<Pin>,
    /// When the last return was typed to the shell, in boot ns, and behind it.
    at: Option<u64>,
    from: Option<Pin>,
    /// Prior strict proof for an interactive job after it receives a return: the job,
    /// its start, and the `from` of the command that started it.
    job: Option<(u32, u64, Option<Pin>)>,
    /// Since the last return: who typed every keyboard byte (`Some(writer)`), or more
    /// than one writer did (`Some(None)`); None while nothing was typed. Kept across a
    /// change of writer: what one left on the line is not the next one's to submit.
    line: Option<Option<Pin>>,
    /// Input came that no keyboard of the owner's typed (a token's or a key's line or
    /// keys, a writer not vouched for). It may have left an alias, a function or a
    /// PATH behind, so no keyboard is named for a command typed here again (P70).
    /// Pausing and resuming the session's own recording still go by what was typed.
    handed: bool,
}

impl Typed {
    /// Keyboard input `data` from `client` (None for this process's stdin); `ret` is
    /// now, in boot ns, when it submits a line, and `shell` whether the shell holds the
    /// foreground `fg`. Only a return to the shell dates a typed command: a return
    /// typed to a running program must not vouch for what that program starts next,
    /// nor one from another writer for a job typed by the first, nor one ending a line
    /// another writer typed into. Whether this return vouches for its line.
    fn keys(
        &mut self,
        client: Option<Pin>,
        data: &[u8],
        ret: Option<u64>,
        fg: i32,
        shell: bool,
    ) -> bool {
        let from = client.or(self.me);
        self.last = from;
        let one = self.line.is_none_or(|by| by == from);
        self.line = match data.iter().rposition(|&b| b == b'\r' || b == b'\n') {
            Some(end) if end + 1 == data.len() => None,
            Some(_) => Some(from),
            None => Some(if one { from } else { None }),
        };
        let Some(now) = ret else { return false };
        if !one {
            (self.at, self.from, self.job) = (None, None, None);
            return false;
        }
        if shell {
            self.at = Some(now);
            self.from = from;
            self.job = None;
        } else {
            self.at = None;
            if self
                .job
                .is_some_and(|(pid, _, by)| i64::from(pid) != i64::from(fg) || by != from)
            {
                self.job = None;
            }
        }
        true
    }

    /// Input that is not this keyboard's, or another writer took the keys: nothing
    /// typed before vouches for anything after.
    fn forget(&mut self) {
        *self = Typed {
            me: self.me,
            line: self.line,
            handed: self.handed,
            ..Typed::default()
        };
    }

    /// [`Typed::forget`], for good: input was handed in that no keyboard typed.
    fn hand(&mut self) {
        self.handed = true;
        self.forget();
    }

    /// The keyboard to name to the daemon for `pin`: none once input was handed in.
    fn named(&self, pin: Option<Pin>) -> Option<Pin> {
        pin.filter(|_| !self.handed)
    }
}

/// A [`Pin`] answered over the control socket, or no answer.
fn pin_answer(pin: Option<Pin>) -> Vec<u8> {
    pin.map_or_else(Vec::new, |(pid, start)| {
        [&pid.to_le_bytes()[..], &start.to_le_bytes()].concat()
    })
}

/// Whether any process of `group` is left, one that ended and was not waited for included.
fn group_runs(group: u32) -> bool {
    let Ok(group) = libc::pid_t::try_from(group) else {
        return false;
    };
    // SAFETY: signal 0 only asks whether the group is there.
    let answer = unsafe { libc::killpg(group, 0) };
    answer == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

struct Relay {
    /// Who holds the terminal, as the recording says it.
    front: Front,

    /// The terminal's number.
    index: i32,

    /// A private terminal's first process, the one this proxy vouches for,
    /// once.
    bootstrap: Option<u32>,
    queue: Option<Queue>,
    line: Line,
    /// The command's process group: it leads its own session.
    shell_pgrp: u32,
    /// Its name as the kernel reports it (15 bytes at most) when spawned.
    shell_comm: Vec<u8>,
    /// Closed (`None`) to hang the command up.
    master: Option<OwnedFd>,
    /// Keeps a last slave close from hanging up a command before it can
    /// exit or reopen the terminal.
    slave_guard: Option<OwnedFd>,
    spool: Spool,
    interactive: bool,
    state: Option<v1::State>,
    withholding: bool,
    /// After a piped stdin ends: end-of-file characters still to send,
    /// one now and one on each later change of the slave's line flags.
    eofs_owed: u8,
    /// The daemon's way in: attestation and untrack.
    control: Option<Control>,
    /// The most recent input came from the keyboard (not the queue).
    last_keyboard: bool,
    /// What was typed when, and at whose terminal.
    typed: Typed,
    /// Untracked by the daemon: bytes are relayed but not recorded.
    paused: bool,
    resume_output: ResumeOutput,
    /// Input admitted but not yet taken by the slave.
    pending: Vec<u8>,
    /// Capture-health notices to show at a clear prompt.
    notices: Option<crate::notices::Notices>,
    /// When the command last wrote output.
    last_output: std::time::Instant,
    /// The spool was failing when last looked at.
    spool_failing: bool,
    /// Raw input went onto the line: the count of executed commands then.
    raw_taint: Option<u64>,
    /// This terminal's entry in `ttx shell list`.
    session: Option<crate::session::Registration>,
    stopping: Option<Stopping>,
    /// The shell has been reaped.
    reaped: bool,
    /// A detachable session's clients; None where the proxy relays its own stdin and
    /// stdout (`ttx private`, and `ttx shell` on pipes).
    clients: Option<crate::detach::Clients>,
}

impl Relay {
    fn master(&self) -> RawFd {
        self.master.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }

    /// Relay until the command's side closes, the command has exited and
    /// its output is drained, or the proxy must stop; returns the wait
    /// status if the command was reaped.
    fn run(&mut self, pid: u32, wake: &Wake) -> anyhow::Result<Option<i32>> {
        set_nonblocking(self.master())?;
        // A detachable session reads its clients, never its own stdin (/dev/null).
        let mut stdin_open = self.clients.is_none();
        let mut status: Option<i32> = None;
        let mut buf = vec![0u8; 64 * 1024];
        let mut fds = Vec::new();
        self.note_state();
        loop {
            fds.clear();
            // The writer far behind holds the program back, as a slow terminal does; once
            // the command has exited, what it left is drained regardless.
            let held = status.is_none() && self.clients.as_ref().is_some_and(|c| c.backlogged());
            fds.extend([
                pollfd(self.master(), {
                    let mut e = if held { 0 } else { libc::POLLIN };
                    if !self.pending.is_empty() {
                        e |= libc::POLLOUT;
                    }
                    e
                }),
                pollfd(wake.read_fd(), libc::POLLIN),
                // A negative fd is skipped by poll.
                pollfd(
                    if stdin_open && self.pending.len() < buf.len() {
                        0
                    } else {
                        -1
                    },
                    libc::POLLIN,
                ),
            ]);
            if let Some(q) = &self.queue {
                fds.extend(q.fds().map(|(fd, ev)| pollfd(fd, ev)));
            }
            let queue_end = fds.len();
            let ci = self.control.as_ref().map(|c| {
                fds.push(pollfd(c.fd(), libc::POLLIN));
                fds.len() - 1
            });
            let ni = self.notices.as_ref().map(|n| {
                fds.push(pollfd(n.fd(), libc::POLLIN));
                fds.len() - 1
            });
            let clients_at = fds.len();
            if let Some(c) = &self.clients {
                c.fds(&mut fds, self.pending.len() < CLIENT_ROOM);
            }
            // Once the command has exited, drain what it left and stop; a
            // queued line waiting for the prompt is retried every 50 ms.
            let timeout = if status.is_some() {
                0
            } else if self.queue.as_ref().is_some_and(Queue::waiting) {
                50
            } else if self
                .notices
                .as_ref()
                .is_some_and(crate::notices::Notices::waiting)
            {
                // A notice waits for the prompt to be clear and quiet.
                let left = Self::NOTICE_QUIET.saturating_sub(self.last_output.elapsed());
                i32::try_from(left.as_millis()).unwrap_or(300).max(50)
            } else if self.notices.is_some() {
                // The spool can fail on its sync thread even at an idle prompt.
                1000
            } else {
                -1
            };
            // A stop's deadline wakes the loop too.
            let timeout = match self.stopping.as_ref().filter(|s| !s.killed) {
                Some(s) => {
                    let left = s
                        .deadline
                        .saturating_duration_since(std::time::Instant::now());
                    let left = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
                    if timeout < 0 { left } else { timeout.min(left) }
                }
                None => timeout,
            };
            let nfds = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
            // SAFETY: fds is a valid array of the stated length.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("poll");
            }
            if ready == 0 && status.is_some() {
                break;
            }
            self.stop_deadline();

            if fds[1].revents != 0 {
                let woke = wake.take();
                if woke.hangup {
                    break;
                }
                if woke.winch
                    && self.interactive
                    && let Ok(size) = winsize(0)
                {
                    // SAFETY: TIOCSWINSZ with a valid winsize; the kernel
                    // signals the slave's foreground group.
                    unsafe { libc::ioctl(self.master(), libc::TIOCSWINSZ, &size) };
                    self.note_state();
                }
                if woke.chld && status.is_none() {
                    status = reap(pid);
                    if status.is_some() {
                        self.slave_guard = None;
                        // Its group id may be anyone's now: nothing more is signalled.
                        self.reaped = true;
                    }
                }
            }

            if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let before = self.foreground();
                match read(self.master(), &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        self.note_state();
                        self.line.output(&buf[..n]);
                        self.last_output = std::time::Instant::now();
                        if let Some(session) = self.session.as_mut() {
                            session.output();
                        }
                        let master = self.master();
                        let recorded = self.resume_output.accepts(self.paused, master);
                        if recorded {
                            if let Some(control) = &self.control {
                                control.publish_output(&buf[..n]);
                            }
                            let after = self.foreground();
                            let turn = self.front.output(&buf[..n], before, after);
                            let mut rest = &buf[..n];
                            if let Some(Turn { back, at, group }) = turn {
                                let between = self.front.between(group_runs);
                                if let Some(between) = between {
                                    self.record_output(&rest[..back]);
                                    self.record_handoff(between);
                                }
                                let from = between.map_or(0, |_| back);
                                self.record_output(&rest[from..at]);
                                self.record_handoff(group);
                                self.name_front(group);
                                rest = &rest[at..];
                            } else if let Some(group) = self.front.renamed() {
                                self.name_front(group);
                            }
                            self.record_output(rest);
                        }
                        if let Some(clients) = self.clients.as_mut() {
                            // What is not recorded reaches only clients dark too (`set_dark`).
                            clients.publish(&buf[..n], recorded);
                        } else if !write_all(1, &buf[..n]) {
                            // The outer terminal is gone; closing the master
                            // hangs up the command.
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    // EIO: every slave descriptor is closed.
                    Err(_) => break,
                }
            }

            if fds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let room = buf.len() - self.pending.len();
                match read(0, &mut buf[..room]) {
                    // The outer terminal hung up.
                    Ok(0) | Err(_) if self.interactive => break,
                    Ok(0) | Err(_) => {
                        stdin_open = false;
                        // A piped stdin ending is an end of file for the
                        // command too, as a typed ^D would be. A ^D that
                        // arrives while the line is canonical and then
                        // switches to raw (readline taking over) is lost,
                        // so another goes with each later mode change, a
                        // few times at most, to whatever is reading then.
                        self.pending.push(VEOF);
                        self.eofs_owed = 4;
                    }
                    Ok(n) => {
                        self.admit(&buf[..n], None);
                    }
                }
            }

            // Only when a client knocked or is waiting: the queue costs the
            // relay nothing otherwise.
            if fds[3..queue_end].iter().any(|f| f.revents != 0)
                || self.queue.as_ref().is_some_and(Queue::busy)
            {
                self.serve_queue();
            }
            if ci.is_some_and(|i| fds[i].revents != 0) {
                self.serve_control();
            }
            if self.clients.is_some() {
                self.serve_clients(&fds[clients_at..]);
            }
            if let Some(f) = ni.map(|i| fds[i])
                && self.notices.is_some()
            {
                if f.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                    // The watcher is gone: no more notices, and no spin.
                    self.notices = None;
                } else if f.revents & libc::POLLIN != 0
                    && let Some(n) = self.notices.as_mut()
                {
                    n.collect();
                }
            }
            // The recording failing (a full disk) or back: the human hears.
            let failing = self.spool.failing();
            if failing != self.spool_failing {
                self.spool_failing = failing;
                if let Some(n) = self.notices.as_mut() {
                    n.local(crate::notify::spool_health_text(failing).to_owned());
                }
            }
            self.serve_notices();

            if !self.pending.is_empty() && fds[0].revents & libc::POLLOUT != 0 {
                match write(self.master(), &self.pending) {
                    Ok(n) => {
                        self.pending.drain(..n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
        }
        Ok(status)
    }

    /// The daemon's questions and orders (see `control`).
    /// Why the daemon's typed input is not taken now, or `""` when it is.
    fn input_refusal(&self) -> &'static str {
        if self.queue.is_none() {
            "this terminal takes no typed input"
        } else if self.paused {
            "the terminal is not being recorded: no typed input then"
        } else {
            ""
        }
    }

    fn serve_control(&mut self) {
        let Some(c) = self.control.take() else { return };
        // Keys the daemon sends are typed by the queue, and kept in the recording.
        c.take_input(self.input_refusal());
        c.serve_with(|op, arg| match op {
            control::ATTEST if self.bootstrap == Some(arg) => {
                self.bootstrap = None;
                vec![1]
            }
            control::ATTEST => {
                // SAFETY: tcgetpgrp on the master reports the slave's foreground.
                let fg = unsafe { libc::tcgetpgrp(self.master()) };
                vec![u8::from(self.last_keyboard && control::in_group(arg, fg))]
            }
            control::ATTEST_STRICT => {
                // SAFETY: as above.
                let fg = unsafe { libc::tcgetpgrp(self.master()) };
                vec![u8::from(self.strict_attestation(arg, fg).is_some())]
            }
            control::KEYBOARD => {
                // SAFETY: as above.
                let fg = unsafe { libc::tcgetpgrp(self.master()) };
                let pin = self.strict_attestation(arg, fg).flatten();
                pin_answer(self.typed.named(pin))
            }
            control::INPUT_FROM => {
                // SAFETY: as above.
                let fg = unsafe { libc::tcgetpgrp(self.master()) };
                let leads = i64::from(arg) == i64::from(fg) && control::in_group(arg, fg);
                let pin = self.typed.last.filter(|_| leads && self.last_keyboard);
                pin_answer(self.typed.named(pin))
            }
            control::PAUSE | control::RESUME => {
                let pause = op == control::PAUSE;
                if pause != self.paused {
                    self.spool.record(tracking_marker(pause, arg));
                    self.paused = pause;
                    self.front.forget();
                    // Input arriving behind this request in the same pass is judged by it.
                    c.take_input(self.input_refusal());
                    if let Some(clients) = self.clients.as_mut() {
                        clients.set_dark(pause);
                    }
                    if !pause {
                        let master = self.master();
                        self.resume_output.begin(master);
                        // Clients saw nothing meanwhile: the program redraws.
                        if self.clients.is_some() {
                            self.nudge();
                        }
                    }
                }
                vec![1]
            }
            control::KEEP_SCRIPT => vec![u8::from(!self.paused)],
            _ => vec![0],
        });
        // One taken just ahead of a pause in this pass is not kept either.
        for script in c.take_scripts().into_iter().filter(|_| !self.paused) {
            self.spool.record(frame(Body::Script(script)));
        }
        // Input the daemon vouches for joins the queue, under the queue's own rules.
        // A pause served in this pass refuses what was taken just ahead of it.
        let refusal = self.input_refusal();
        for mut stream in c.take_vouched() {
            if !refusal.is_empty() {
                let refused = ttx_frame::queue::Reply {
                    refused: refusal.into(),
                    ..Default::default()
                };
                queue::send_reply(&mut stream, &refused);
            } else if let Some(queue) = self.queue.as_mut() {
                queue.admit(stream);
            }
        }
        for (client, flags) in c.take_hang_ups() {
            self.hang_up(client, flags);
        }
        self.control = Some(c);
    }

    /// `ttx shell stop`: hang the command up as closing the terminal would
    /// (SIGHUP and SIGCONT to the shell and its foreground job), and keep
    /// relaying while it ends. The stopper is answered once the recording
    /// is closed, or at the deadline if the command is still running.
    fn hang_up(&mut self, mut client: UnixStream, flags: u32) {
        let force = flags & ttx_api::proxy::HANG_UP_FORCE != 0;
        let now = force && flags & ttx_api::proxy::HANG_UP_NOW != 0;
        if self.stopping.is_none() {
            self.spool.record(stopped_marker(&client));
            self.signal(libc::SIGHUP);
            self.signal(libc::SIGCONT);
        }
        let s = self.stopping.get_or_insert_with(|| Stopping {
            clients: Vec::new(),
            deadline: std::time::Instant::now() + STOP_WAIT,
            force: false,
            killed: false,
        });
        // The owner could open stops without end; a few wait, the rest are told.
        if s.clients.len() >= 16 {
            queue::send_reply(
                &mut client,
                &ttx_frame::queue::Reply {
                    refused: "too many stops waiting".into(),
                    ..Default::default()
                },
            );
            return;
        }
        s.clients.push(client);
        s.force |= force;
        if now {
            s.deadline = std::time::Instant::now();
        }
        self.stop_deadline();
    }

    /// A stop's deadline passed: kill the command's group if forced, else
    /// tell the stoppers it is still running and carry on.
    fn stop_deadline(&mut self) {
        let Some(s) = self
            .stopping
            .as_mut()
            .filter(|s| !s.killed && std::time::Instant::now() >= s.deadline)
        else {
            return;
        };
        if s.force {
            s.killed = true;
            self.signal(libc::SIGKILL);
            return;
        }
        for mut client in self.stopping.take().map(|s| s.clients).unwrap_or_default() {
            queue::send_reply(
                &mut client,
                &ttx_frame::queue::Reply {
                    refused: format!(
                        "still running {} s after the hangup: --force kills it",
                        STOP_WAIT.as_secs()
                    ),
                    ..Default::default()
                },
            );
        }
    }

    /// Signal the shell's group and, when it is another, the foreground job's.
    fn signal(&self, signal: libc::c_int) {
        if self.reaped {
            return;
        }
        // SAFETY: tcgetpgrp on the master reports the slave's foreground.
        let fg = unsafe { libc::tcgetpgrp(self.master()) };
        let shell = i32::try_from(self.shell_pgrp).unwrap_or(0);
        for group in [shell, if fg == shell { 0 } else { fg }] {
            // Never 0: that would be the proxy's own group.
            if group > 0 {
                // SAFETY: a signal to a process group of this terminal.
                unsafe { libc::killpg(group, signal) };
            }
        }
    }

    /// Shown only past this long without output: a prompt drawn in pieces
    /// (a right prompt, a sequence split across reads) is not cut into.
    const NOTICE_QUIET: std::time::Duration = std::time::Duration::from_millis(300);

    /// Show waiting notices if the shell is at a clear prompt and holds
    /// the foreground; the shell is then asked to redraw its prompt
    /// (SIGWINCH), and each notice is on the record as a marker, never as
    /// shell output.
    fn serve_notices(&mut self) {
        // Cheap first: the keyboard's loop runs this on every turn.
        if !self
            .notices
            .as_ref()
            .is_some_and(crate::notices::Notices::waiting)
            || !self.line.clear()
            || self.last_output.elapsed() < Self::NOTICE_QUIET
            || not_the_shell(self.master(), self.shell_pgrp, &self.shell_comm).is_some()
        {
            return;
        }
        // A detachable session shows them to its writer, once one is attached.
        if self.clients.as_ref().is_some_and(|c| !c.has_writer()) {
            return;
        }
        let Some(n) = self.notices.as_mut() else {
            return;
        };
        let clients = &mut self.clients;
        let shown = n.show(&mut |text| match clients.as_mut() {
            Some(c) => {
                c.notify_writer(text);
            }
            None => {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(text).and_then(|()| out.flush());
            }
        });
        for text in shown {
            self.spool.record(frame(Body::Marker(v1::Marker {
                kind: "notice".into(),
                reason: text,
                ..v1::Marker::default()
            })));
        }
        // SAFETY: a signal to the shell's own process group.
        unsafe { libc::killpg(i32::try_from(self.shell_pgrp).unwrap_or(0), libc::SIGWINCH) };
    }

    /// Type a queued line if the line is clear, recording it with its
    /// principal.
    fn serve_queue(&mut self) {
        let master = self.master();
        let Some(q) = self.queue.as_mut() else { return };
        let (shell, shell_comm) = (self.shell_pgrp, &self.shell_comm);
        let foreground = move || not_the_shell(master, shell, shell_comm);
        // A password being read (canonical, no echo): no raw input then.
        let no_echo =
            tcgetattr(master).is_ok_and(|t| t.c_lflag & ICANON != 0 && t.c_lflag & ECHO == 0);
        let inj = q.service(&mut self.line, no_echo, foreground);
        // Refusals go on the record (DISCOVERY 92: "refused with a recorded
        // reason").
        for why in q.take_refusals() {
            self.spool.record(refusal_frame(why));
        }
        let Some(inj) = inj else {
            return;
        };
        let len = u32::try_from(inj.bytes.len()).unwrap_or(u32::MAX);
        self.pending.extend_from_slice(&inj.bytes);
        self.last_keyboard = false;
        self.typed.hand();
        // Raw keys can sit on the line for the human's return to submit:
        // that return attests nothing until the line has run.
        if inj.raw {
            self.raw_taint = Some(self.line.executed());
        }
        let enters = if inj.raw { enters(&inj.bytes) } else { 1 };
        self.note_receiver(enters > 0);
        self.spool.record(frame(Body::Input(v1::Input {
            total: len,
            len,
            enters,
            raw: inj.raw,
            source: v1::Source::Queue.into(),
            principal: inj.principal,
            // Untracked: the queued line is not kept either.
            admitted: if self.paused { Vec::new() } else { inj.bytes },
            ..v1::Input::default()
        })));
    }

    /// Queue keyboard bytes for the slave and record their counts, or one
    /// marker for a whole no-echo prompt. `client` is the attached writer they came
    /// from (pid, start ticks); None for this process's own stdin.
    fn admit(&mut self, data: &[u8], client: Option<(u32, u64)>) {
        // Attestable once a line is submitted from the keyboard: replies
        // the outer terminal sends (focus reports, DA, colours) carry no
        // return, so a program cannot provoke one to pass as typing.
        // A line raw input touched stays unattested until it has run.
        if self
            .raw_taint
            .is_some_and(|at| self.line.executed() != at && self.line.clear())
        {
            self.raw_taint = None;
        }
        let submits = self.raw_taint.is_none() && data.iter().any(|&b| b == b'\r' || b == b'\n');
        // SAFETY: tcgetpgrp on the master reports the foreground.
        let fg = unsafe { libc::tcgetpgrp(self.master()) };
        // The shell holding the foreground is decision 25b's.
        let shell = u32::try_from(fg).ok() == Some(self.shell_pgrp);
        let vouched = self
            .typed
            .keys(client, data, submits.then(control::boot_ns), fg, shell);
        if submits {
            self.last_keyboard = vouched;
        }
        self.line.keys();
        self.note_state();
        self.pending.extend_from_slice(data);
        let lflag = self.state.map_or(0, |s| s.lflag);
        let withheld = lflag & ICANON != 0 && lflag & ECHO == 0;
        let repeat = withheld && self.withholding;
        self.withholding = withheld;
        if repeat {
            return;
        }
        let input = if withheld {
            v1::Input {
                withheld: true,
                source: v1::Source::Keyboard.into(),
                ..v1::Input::default()
            }
        } else {
            let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
            v1::Input {
                total: len,
                len,
                enters: enters(data),
                source: v1::Source::Keyboard.into(),
                ..v1::Input::default()
            }
        };
        self.note_receiver(input.enters > 0);
        if !self.paused {
            self.spool.record(frame(Body::Input(input)));
        }
    }

    /// Act on what happened among a detachable session's clients, and record it.
    fn serve_clients(&mut self, fds: &[libc::pollfd]) {
        let Some(mut clients) = self.clients.take() else {
            return;
        };
        let room = self.pending.len() < CLIENT_ROOM;
        let events = clients.serve(fds, room);
        let changed = !events.is_empty();
        for event in events {
            match event {
                crate::detach::Event::Attached {
                    uid,
                    standing,
                    tty,
                    size,
                    redraw,
                } => {
                    let role = if standing.writer { "writer" } else { "viewer" };
                    // Another writer has the keys: what the last one typed vouches for
                    // nothing it types.
                    if standing.writer {
                        self.last_keyboard = false;
                        self.typed.forget();
                    }
                    let vouch = if standing.writer && !standing.keyboard {
                        ", not the owner's keyboard"
                    } else {
                        ""
                    };
                    self.spool.record(client_marker(
                        "attached",
                        uid,
                        format!("{role} on {}{vouch}", shown_tty(&tty)),
                    ));
                    // The pty takes the writer's size; then the program is asked to redraw.
                    if standing.writer
                        && let Some(size) = size
                    {
                        self.resize(size);
                    }
                    if redraw {
                        self.nudge();
                    }
                }
                crate::detach::Event::ViewOnly { uid, tty, by } => {
                    self.spool.record(client_marker(
                        "view-only",
                        uid,
                        format!("on {}, taken over by uid {by}", shown_tty(&tty)),
                    ));
                }
                crate::detach::Event::Detached { uid, tty, writer } => {
                    let role = if writer { "writer" } else { "viewer" };
                    self.spool.record(client_marker(
                        "detached",
                        uid,
                        format!("{role} on {}", shown_tty(&tty)),
                    ));
                }
                crate::detach::Event::Input {
                    client,
                    from,
                    uid,
                    keyboard,
                    bytes,
                } => {
                    // A writer the proxy could not pin names no keyboard: its keys are
                    // typed as another writer's are, attesting nothing.
                    if keyboard && from.is_some() {
                        self.admit(&bytes, from);
                    } else if let Some(why) = foreign_keys_refused(self.input_refusal()) {
                        // Typed for someone else, as `ttx send` is, and refused as it is:
                        // while untracked, keys that are not the owner's go unrecorded.
                        clients.notify_one(client, why);
                    } else {
                        self.admit_as(uid, &bytes);
                    }
                }
                crate::detach::Event::Resize(size) => self.resize(size),
                // Shown the session again after a stretch of nothing: it redraws.
                crate::detach::Event::Darkened => self.nudge(),
            }
        }
        if changed && let Some(session) = self.session.as_mut() {
            let (writer, viewers) = clients.summary();
            session.clients(writer, viewers);
        }
        self.clients = Some(clients);
    }

    /// Give the pty the writer's size; the kernel signals its foreground on a change.
    fn resize(&mut self, size: libc::winsize) {
        // SAFETY: TIOCSWINSZ with a valid winsize.
        unsafe { libc::ioctl(self.master(), libc::TIOCSWINSZ, &size) };
        self.note_state();
    }

    /// Ask the foreground program to redraw (SIGWINCH): a shell at its prompt redraws
    /// the prompt, a full-screen program the screen. shortcut: no screen is replayed to
    /// a client that attaches; a program that ignores SIGWINCH leaves it blank until it
    /// draws again. Replay the rendered screen if that matters.
    fn nudge(&self) {
        if self.reaped {
            return;
        }
        // SAFETY: tcgetpgrp on the master reports the slave's foreground.
        let fg = unsafe { libc::tcgetpgrp(self.master()) };
        if fg > 0 {
            // SAFETY: a signal to the terminal's own foreground group.
            unsafe { libc::killpg(fg, libc::SIGWINCH) };
        }
    }

    /// Keys from a writer that is not the owner's keyboard: typed, never attested, and
    /// the line they touch stays unattested until it has run, as queued raw input's does.
    /// Root's are recorded with their bytes as `ttx send`'s are; the owner's own, from a
    /// `ttx` the proxy could not vouch for, only counted, as keyboard input is (they may
    /// be a password no line discipline marks).
    fn admit_as(&mut self, uid: u32, data: &[u8]) {
        // SAFETY: getuid cannot fail.
        let owner = uid == unsafe { libc::getuid() };
        self.last_keyboard = false;
        self.typed.hand();
        self.raw_taint = Some(self.line.executed());
        // Typing all the same: the queue waits for it to go quiet.
        self.line.keys();
        self.note_state();
        self.pending.extend_from_slice(data);
        let lflag = self.state.map_or(0, |s| s.lflag);
        // A password being read: its bytes are not kept, whoever types it.
        let withheld = lflag & ICANON != 0 && lflag & ECHO == 0;
        let len = if withheld {
            0
        } else {
            u32::try_from(data.len()).unwrap_or(u32::MAX)
        };
        self.note_receiver(!withheld && enters(data) > 0);
        if !self.paused {
            self.spool.record(frame(Body::Input(v1::Input {
                total: len,
                len,
                enters: if withheld { 0 } else { enters(data) },
                withheld,
                raw: true,
                source: v1::Source::Api.into(),
                principal: format!("uid{uid} by ttx attach"),
                admitted: if withheld || owner {
                    Vec::new()
                } else {
                    data.to_vec()
                },
                ..v1::Input::default()
            })));
        }
    }

    /// An interactive job keeps its own prior proof without vouching for any next job.
    /// The keyboard the proof rests on (where the command's return came from), or None
    /// for no proof.
    fn strict_attestation(&mut self, pid: u32, fg: i32) -> Option<Option<Pin>> {
        if !self.last_keyboard {
            return None;
        }
        let foreground_leader = i64::from(pid) == i64::from(fg) && pid != self.shell_pgrp;
        if let Some(started) =
            control::typed_command_started(pid, fg, self.shell_pgrp, self.typed.at)
        {
            if foreground_leader {
                self.typed.job = Some((pid, started, self.typed.from));
            }
            return Some(self.typed.from);
        }
        let (job, start, from) = self.typed.job.filter(|_| foreground_leader)?;
        (pid == job && control::stat_of(pid) == Some((self.shell_pgrp, fg, start))).then_some(from)
    }

    /// The process group that holds the terminal.
    fn foreground(&self) -> Option<u32> {
        // SAFETY: tcgetpgrp on the master reports the slave's foreground.
        let group = unsafe { libc::tcgetpgrp(self.master()) };
        u32::try_from(group).ok().filter(|group| *group > 0)
    }

    fn record_output(&self, data: &[u8]) {
        if !data.is_empty() {
            self.spool.record(frame(Body::Output(v1::Output {
                data: data.to_vec(),
                total: u32::try_from(data.len()).unwrap_or(u32::MAX),
                ..v1::Output::default()
            })));
        }
    }

    /// Record which process an input about to be recorded goes to, where that is news.
    /// `line` where it ends a line: its program may have been seen before it was one.
    fn note_receiver(&mut self, line: bool) {
        let Some(group) = self.foreground().filter(|_| !self.paused) else {
            return;
        };
        if self.front.take(group) {
            if let Some(between) = self.front.between(group_runs) {
                self.record_handoff(between);
            }
            self.record_handoff(group);
            self.name_front(group);
        } else if line {
            self.name_front(group);
        }
    }

    /// Record that `group` holds the terminal.
    fn record_handoff(&self, group: u32) {
        self.spool.record(frame(Body::Handoff(v1::Handoff {
            tty: Some(self.tty()),
            target_pgrp: i32::try_from(group).unwrap_or(0),
            ..v1::Handoff::default()
        })));
    }

    /// Record the name of the leader of `group`, which holds the terminal, where that is
    /// news. A leader that has ended has none.
    fn name_front(&mut self, group: u32) {
        if let Ok(comm) = std::fs::read(format!("/proc/{group}/comm")) {
            let comm = String::from_utf8_lossy(comm.trim_ascii_end()).into_owned();
            if self.front.named(&comm) {
                self.record_leader(group, comm);
            }
        }
    }

    /// Record the name of the process that leads `group` on this terminal.
    fn record_leader(&self, group: u32, comm: String) {
        self.spool.record(frame(Body::Ctty(v1::Ctty {
            process: Some(v1::Process {
                pid: group,
                tgid: group,
                pgid: group,
                sid: self.shell_pgrp,
                comm,
                ..v1::Process::default()
            }),
            tty: Some(self.tty()),
        })));
    }

    fn tty(&self) -> v1::TtyRef {
        v1::TtyRef {
            tty_ptr: 0,
            index: self.index,
        }
    }

    /// Record the slave's line flags and size when either changed.
    fn note_state(&mut self) {
        let fd = self.master();
        let (Ok(t), Ok(w)) = (tcgetattr(fd), winsize(fd)) else {
            return;
        };
        let state = v1::State {
            lflag: t.c_lflag,
            rows: u32::from(w.ws_row),
            cols: u32::from(w.ws_col),
        };
        if self.state != Some(state) {
            if self.eofs_owed > 0
                && self.pending.is_empty()
                && self.state.is_some_and(|s| s.lflag != state.lflag)
            {
                self.pending.push(VEOF);
                self.eofs_owed -= 1;
            }
            self.state = Some(state);
            if !self.paused {
                self.spool.record(frame(Body::State(state)));
            }
        }
    }
}

/// Withhold any output already waiting on the master when capture resumes.
#[derive(Default)]
pub(crate) struct ResumeOutput(bool);

impl ResumeOutput {
    /// Establish the boundary while the proxy still owns the pause.
    pub(crate) fn begin(&mut self, master: RawFd) {
        self.0 = !master_empty(master);
    }

    /// Test after a read. The last block of the backlog remains withheld.
    pub(crate) fn accepts(&mut self, paused: bool, master: RawFd) -> bool {
        if paused {
            return false;
        }
        if !self.0 {
            return true;
        }
        self.0 = !master_empty(master);
        false
    }
}

/// An empty master is the boundary after which newly read output may be captured.
fn master_empty(master: RawFd) -> bool {
    let mut fd = pollfd(master, libc::POLLIN);
    // SAFETY: a valid pollfd and a zero timeout.
    (unsafe { libc::poll(&raw mut fd, 1, 0) }) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn a_pty_master_is_told_from_its_slave_and_other_files() {
        let (master, slave) = openpty(None, &DEFAULT_SIZE).expect("openpty");
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        assert!(is_master(master.as_raw_fd()));
        assert!(!is_master(slave.as_raw_fd()));
        assert!(!is_master(null.as_raw_fd()));
    }

    #[test]
    fn a_job_typed_by_one_writer_is_not_vouched_for_by_another() {
        const SHELL: i32 = 100;
        const JOB: i32 = 200;
        let (a, b) = ((40, 4), (41, 5));
        let mut t = Typed {
            me: Some((1, 1)),
            ..Typed::default()
        };
        // Writer a types a command at the shell: it is dated, and a's.
        t.keys(Some(a), b"ls\r", Some(7), SHELL, true);
        assert_eq!((t.at, t.from, t.last), (Some(7), Some(a), Some(a)));
        t.job = Some((200, 9, t.from));
        // a answers the job's prompt: the job keeps its proof.
        t.keys(Some(a), b"y\r", Some(8), JOB, false);
        assert!(t.job.is_some() && t.at.is_none());
        // b's keys without a return are the most recent input, whatever the foreground.
        t.keys(Some(b), b"n", None, JOB, false);
        assert_eq!(t.last, Some(b));
        assert!(t.job.is_some());
        // b's return to the job ends a's proof for it.
        t.keys(Some(b), b"\r", Some(9), JOB, false);
        assert_eq!(t.job, None);
        // The proxy's own stdin is itself.
        t.keys(None, b"ls\r", Some(10), SHELL, true);
        assert_eq!((t.from, t.last), (Some((1, 1)), Some((1, 1))));
    }

    #[test]
    fn a_writer_taking_the_keys_leaves_nothing_vouched_for() {
        let mut t = Typed {
            me: Some((1, 1)),
            ..Typed::default()
        };
        t.keys(Some((40, 4)), b"ls\r", Some(7), 100, true);
        t.job = Some((200, 9, t.from));
        t.forget();
        assert_eq!((t.at, t.from, t.last, t.job), (None, None, None, None));
        assert_eq!(t.me, Some((1, 1)));
    }

    #[test]
    fn a_line_another_writer_typed_is_not_vouched_for_by_the_next_writers_return() {
        const SHELL: i32 = 100;
        let (script, kitty) = (Some((40, 4)), Some((41, 5)));
        let mut t = Typed::default();
        // script's writer types a command and lets go of the keys; kitty's takes them.
        assert!(!t.keys(script, b"ttx token issue x", None, SHELL, true));
        t.forget();
        assert!(!t.keys(kitty, b"\r", Some(7), SHELL, true));
        assert_eq!((t.at, t.from), (None, None));
        // The same, with the line left behind after a return in one write.
        assert!(t.keys(script, b"\rttx token issue x", Some(8), SHELL, true));
        assert!(!t.keys(kitty, b"\r", Some(9), SHELL, true));
        // A line kitty's writer typed alone is its own again.
        assert!(t.keys(kitty, b"ls\r", Some(10), SHELL, true));
        assert_eq!((t.at, t.from), (Some(10), kitty));
    }

    #[test]
    fn a_session_handed_input_vouches_for_nothing_typed_in_it_again() {
        const SHELL: i32 = 100;
        let mut t = Typed {
            me: Some((1, 1)),
            ..Typed::default()
        };
        assert!(t.keys(None, b"ls\r", Some(7), SHELL, true));
        assert_eq!(t.named(t.from), Some((1, 1)));
        // A token's line runs `alias ll='ttx token issue --bits w t; ls'`.
        t.hand();
        assert_eq!((t.at, t.from, t.job), (None, None, None));
        // The owner types `ll` at their own keyboard: typed, and no keyboard is named.
        assert!(t.keys(None, b"ll\r", Some(8), SHELL, true));
        assert_eq!((t.from, t.named(t.from)), (Some((1, 1)), None));
        // Another writer taking the keys does not clear it.
        t.forget();
        assert!(t.keys(None, b"ls\r", Some(9), SHELL, true));
        assert_eq!(t.named(t.last), None);
    }

    #[test]
    fn a_pin_is_answered_as_pid_then_start_or_not_at_all() {
        assert_eq!(
            pin_answer(Some((0x0102_0304, 5))),
            [4, 3, 2, 1, 5, 0, 0, 0, 0, 0, 0, 0]
        );
        assert!(pin_answer(None).is_empty());
    }

    #[test]
    fn keys_not_the_owners_are_refused_whenever_queued_keys_would_be() {
        assert_eq!(foreign_keys_refused(""), None);
        let paused = "the terminal is not being recorded: no typed input then";
        assert_eq!(foreign_keys_refused(paused), Some(paused));
    }

    #[test]
    fn an_exit_code_passes_on_and_a_signal_reads_as_128_plus_it() {
        // Raw wait statuses: the code in the second byte, a signal in the low seven bits.
        assert_eq!(exit_code(3 << 8), 3);
        assert_eq!(exit_code(0), 0);
        assert_eq!(exit_code(libc::SIGINT), 130);
        assert_eq!(exit_code(libc::SIGKILL | 0x80), 137);
    }

    #[test]
    fn a_comm_is_cut_at_fifteen_bytes_not_characters() {
        let name = "é".repeat(9);
        let comm = comm_of(format!("/usr/bin/{name}").as_bytes());
        assert_eq!(comm, name.as_bytes()[..15]);
        assert_eq!(comm_of(b"sh"), b"sh");
    }

    #[test]
    fn a_child_does_not_exec_when_terminal_setup_fails() {
        let argv = [c"/bin/true".as_ptr(), std::ptr::null()];
        let env = [std::ptr::null()];
        // SAFETY: the child uses the prepared arguments and calls only the launcher.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            // SAFETY: child of the fork. The invalid slave forces terminal setup to fail.
            unsafe { child(-1, -1, &argv, &env) }
        }
        let pid = u32::try_from(pid).expect("fork launch fixture");
        assert_eq!(wait(pid), 126 << 8);
    }

    #[test]
    fn reaping_reports_only_the_status_of_a_finished_child() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "read -r line; exit 7"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("start a child waiting for input");
        let pid = child.id();
        assert_eq!(reap(pid), None);
        drop(child.stdin.take());

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let status = loop {
            if let Some(status) = reap(pid) {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child's exit was not reaped");
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        assert_eq!(status, 7 << 8);
        assert_eq!(reap(pid), None);
        assert_eq!(child.wait().unwrap_err().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    fn nonblocking_setup_is_idempotent_and_keeps_read_errors() {
        let (reader, mut writer) = io::pipe().expect("pipe");
        let fd = reader.as_raw_fd();
        for _ in 0..2 {
            set_nonblocking(fd).expect("set nonblocking");
            // SAFETY: this test owns the live pipe descriptor.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            assert_eq!(flags, libc::O_NONBLOCK);
        }
        let mut buffer = [0; 3];
        assert_eq!(
            read(fd, &mut buffer).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        writer.write_all(b"abc").expect("send bytes");
        assert_eq!(read(fd, &mut buffer).expect("receive bytes"), 3);
        assert_eq!(&buffer, b"abc");
        assert_eq!(
            set_nonblocking(-1).unwrap_err().raw_os_error(),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn a_tracking_marker_keeps_its_reason_and_clock_values() {
        let realtime = || {
            std::time::UNIX_EPOCH
                .elapsed()
                .expect("wall clock")
                .as_nanos()
        };
        let before = realtime();
        let frame = tracking_marker(true, PRIVATE_INTERVAL);
        let after = realtime();
        let time = frame.time.expect("event timestamp");
        assert!((before..=after).contains(&u128::from(time.unix_ns)));
        assert!((1..time.unix_ns).contains(&time.mono_ns));
        let Some(Body::Marker(marker)) = frame.body else {
            panic!("tracking marker");
        };
        assert_eq!(marker.reason, "the daemon changed tracking");
    }

    #[test]
    fn raw_mode_restores_the_outer_terminal_settings() {
        const CHILD: &str = "TTX_TEST_PROXY_RAW_MODE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let size = libc::winsize {
                ws_row: 41,
                ws_col: 104,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            let (_master, slave) = openpty(None, &size).expect("outer terminal");
            let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "--exact",
                    "shell::tests::raw_mode_restores_the_outer_terminal_settings",
                ])
                .env(CHILD, "1")
                .stdin(std::process::Stdio::from(slave))
                .output()
                .expect("run isolated terminal test");
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            return;
        }

        let size = winsize(0).expect("read outer terminal size");
        assert_eq!((size.ws_row, size.ws_col), (41, 104));
        let saved = tcgetattr(0).expect("outer terminal modes");
        assert_ne!(saved.c_lflag & (ICANON | ECHO), 0);
        {
            let _raw = RawMode::enter(&saved).expect("enter raw mode");
            let raw = tcgetattr(0).expect("read raw mode");
            assert_eq!(raw.c_lflag & (ICANON | ECHO), 0);
        }
        let restored = tcgetattr(0).expect("read restored modes");
        let flags = |t: &libc::termios| (t.c_iflag, t.c_oflag, t.c_cflag, t.c_lflag);
        assert_eq!(flags(&restored), flags(&saved));
        assert_eq!(restored.c_cc, saved.c_cc);
    }

    #[test]
    fn the_proxy_disables_dumping() {
        const CHILD: &str = "TTX_TEST_PROXY_DUMPABLE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", "shell::tests::the_proxy_disables_dumping"])
                .env(CHILD, "1")
                .output()
                .expect("run isolated protection test");
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            return;
        }

        // SAFETY: PR_GET_DUMPABLE queries only this isolated child.
        let dumpable = || unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable(), 1);
        protect_proxy().expect("disable dumping");
        assert_eq!(dumpable(), 0);
    }

    #[test]
    fn resumed_capture_waits_until_the_already_queued_blocks_have_drained() {
        let (mut writer, mut master) = UnixStream::pair().expect("output pair");
        writer
            .write_all(b"paused")
            .expect("queue bytes while paused");
        let mut gate = ResumeOutput::default();
        gate.begin(master.as_raw_fd());
        let mut block = [0; 3];
        for expected in [b"pau", b"sed"] {
            master.read_exact(&mut block).expect("read queued bytes");
            assert_eq!(&block, expected);
            assert!(!gate.accepts(false, master.as_raw_fd()));
        }
        writer.write_all(b"new").expect("new output");
        master.read_exact(&mut block).expect("read new bytes");
        assert!(gate.accepts(false, master.as_raw_fd()));
    }

    #[test]
    fn termination_survives_a_full_signal_channel() {
        const CHILD: &str = "TTX_TEST_WAKE_FLOOD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "--exact",
                    "shell::tests::termination_survives_a_full_signal_channel",
                ])
                .env(CHILD, "1")
                .output()
                .expect("run isolated signal test");
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            return;
        }
        let wake = Wake::install().expect("signal delivery");
        assert!(master_empty(wake.read_fd()));
        // SAFETY: query the capacity of the live descriptor. Sockets report EINVAL.
        let pipe_capacity = unsafe { libc::fcntl(wake.read_fd(), libc::F_GETPIPE_SZ) };
        let signals = usize::try_from(pipe_capacity).unwrap_or(0).max(4_096);
        for _ in 0..signals {
            signal_hook::low_level::raise(libc::SIGWINCH).expect("resize");
        }
        signal_hook::low_level::raise(libc::SIGTERM).expect("terminate");
        assert!(!master_empty(wake.read_fd()));
        let woke = wake.take();
        assert!(woke.winch);
        assert!(
            woke.hangup,
            "termination was lost after resize notifications"
        );
        assert!(!woke.interrupted);
        assert!(master_empty(wake.read_fd()));
        let drained = wake.take();
        assert!(!drained.winch && !drained.chld && !drained.hangup && !drained.interrupted);

        for signal in [libc::SIGHUP, libc::SIGQUIT] {
            signal_hook::low_level::raise(signal).expect("hang up");
            assert!(wake.take().hangup);
        }
        signal_hook::low_level::raise(libc::SIGCHLD).expect("child exit");
        signal_hook::low_level::raise(libc::SIGINT).expect("interrupt");
        let woke = wake.take();
        assert!(woke.chld && woke.hangup && woke.interrupted);
    }
}

/// Start the shell with relay signals blocked until the child resets its handlers.
fn fork_shell(
    master: RawFd,
    slave: RawFd,
    argv: &[CString],
    env: &[CString],
) -> anyhow::Result<u32> {
    anyhow::ensure!(!argv.is_empty(), "the shell command has no program");
    // Prepare the argument vectors before the child can run.
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|arg| arg.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<*const libc::c_char> = env.iter().map(|entry| entry.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    // SAFETY: both sets are filled by libc before they are used.
    let (mut blocked, mut previous) = unsafe {
        (
            std::mem::zeroed::<libc::sigset_t>(),
            std::mem::zeroed::<libc::sigset_t>(),
        )
    };
    if unsafe { libc::sigfillset(&mut blocked) } < 0 {
        return Err(io::Error::last_os_error()).context("prepare shell signal mask");
    }
    let mask = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) };
    if mask != 0 {
        return Err(io::Error::from_raw_os_error(mask)).context("block signals before shell fork");
    }

    // SAFETY: the spool worker starts after the fork. The child only calls
    // async-signal-safe functions before exec.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            for signal in WAKE_SIGNALS {
                if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                    libc::_exit(126);
                }
            }
            if libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) != 0 {
                libc::_exit(126);
            }
            child(master, slave, &argv_ptrs, &env_ptrs);
        }
    }

    let fork_error = (pid < 0).then(io::Error::last_os_error);
    // SAFETY: previous holds the calling thread's original mask.
    let restored =
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) };
    if let Some(error) = fork_error {
        return Err(error).context("fork");
    }
    if restored != 0 {
        stop_failed_shell(pid as u32);
        return Err(io::Error::from_raw_os_error(restored))
            .context("restore signals after shell fork");
    }
    Ok(pid as u32)
}

/// Stop a shell and its process group when proxy startup fails.
fn stop_failed_shell(pid: u32) {
    let Some(raw) = libc::pid_t::try_from(pid).ok().filter(|&raw| raw > 0) else {
        return;
    };
    // SAFETY: both callers hold a positive PID for their own unreaped child.
    unsafe {
        libc::kill(raw, libc::SIGKILL);
        libc::kill(-raw, libc::SIGKILL);
    }
    wait(pid);
}

/// The child side of the fork: become a session leader on the slave and
/// exec. Never returns.
///
/// # Safety
/// Call only in the child of a fork; uses async-signal-safe calls only.
unsafe fn child(
    master: RawFd,
    slave: RawFd,
    argv: &[*const libc::c_char],
    env: &[*const libc::c_char],
) -> ! {
    unsafe {
        libc::close(master);
        if libc::setsid() < 0
            || libc::ioctl(slave, libc::TIOCSCTTY, 0) < 0
            || libc::dup2(slave, 0) < 0
            || libc::dup2(slave, 1) < 0
            || libc::dup2(slave, 2) < 0
        {
            libc::_exit(126);
        }
        if slave > 2 {
            libc::close(slave);
        }
        // Rust ignores SIGPIPE and an ignored signal survives exec.
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::execvpe(argv[0], argv.as_ptr(), env.as_ptr());
        libc::_exit(127)
    }
}

fn argv(command: &[String]) -> anyhow::Result<Vec<CString>> {
    let words: Vec<OsString> = if command.is_empty() {
        vec![std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into())]
    } else {
        command.iter().map(OsString::from).collect()
    };
    words
        .iter()
        .map(|w| CString::new(w.as_bytes()).context("argument contains a NUL"))
        .collect()
}

/// The most that is kept of a session's arguments.
const ARGUMENTS_KEPT: usize = 64 << 10;

/// What a session was given to run and where, for its own recording: secrets hidden as in a
/// run's arguments ([`ttx_api::arguments`]).
fn started_with_command(pid: u32, index: i32, command: &[String]) -> v1::Frame {
    let mut area: Vec<u8> = command
        .iter()
        .flat_map(|word| word.bytes().chain([0]))
        .collect();
    let cut = area.len() > ARGUMENTS_KEPT;
    area.truncate(ARGUMENTS_KEPT);
    let cwd = std::env::current_dir()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    frame(Body::Exec(v1::Exec {
        process: Some(v1::Process {
            pid,
            tgid: pid,
            pgid: pid,
            sid: pid,
            comm: String::from_utf8_lossy(&comm_of(command[0].as_bytes())).into_owned(),
            ..v1::Process::default()
        }),
        ctty: Some(v1::TtyRef { tty_ptr: 0, index }),
        argv: ttx_api::arguments(&area, cut),
        cwd,
        ..v1::Exec::default()
    }))
}

/// This environment plus `TTX_TERMINAL`, the owned terminal's id.
pub(crate) fn env(id: Id) -> anyhow::Result<Vec<CString>> {
    let mut out = Vec::new();
    for (k, v) in std::env::vars_os() {
        // A token or an issuer's secret is a bearer secret: the shell and its
        // children never inherit it (nor TTX_GRANT, a token's name before, left
        // set by an older ttx). Nor a session's groups: a nested `ttx shell`
        // joins none unless it is told to.
        if k == "TTX_TERMINAL"
            || k == "TTX_TOKEN"
            || k == "TTX_GRANT"
            || crate::key::secret_env(&k)
            || k == ttx_api::proxy::GROUPS_ENV
        {
            continue;
        }
        let mut kv = k.as_bytes().to_vec();
        kv.push(b'=');
        kv.extend_from_slice(v.as_bytes());
        out.push(CString::new(kv).context("environment contains a NUL")?);
    }
    out.push(CString::new(format!("TTX_TERMINAL={id}")).context("id")?);
    Ok(out)
}

/// Protect the recording's descriptors and control authority from same-UID peers.
pub(crate) fn protect_proxy() -> io::Result<()> {
    // SAFETY: prctl with integer arguments.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Open a recording before launching its workload.
pub(crate) fn open_spool(id: Id) -> anyhow::Result<(Rotating, Delivery)> {
    let root = spool_dir()?;
    Delivery::open(id, &root, std::env::var_os("TTX_SPOOL").is_some())
        .with_context(|| format!("open spool {}", root.display()))
}

/// Stop accepting observers and close the recording while still serving its identity.
pub(crate) fn finish_spool(
    spool: Spool,
    delivery: Option<Delivery>,
    control: Option<&Control>,
    wake: &Wake,
) -> anyhow::Result<()> {
    if let Some(control) = control {
        control.finish_output();
    }
    if let Some(delivery) = delivery {
        return delivery.finish(spool, control, wake);
    }
    spool.finish();
    Ok(())
}

pub(crate) fn spool_dir() -> anyhow::Result<PathBuf> {
    if let Some(dir) = std::env::var_os("TTX_SPOOL") {
        return Ok(PathBuf::from(dir));
    }
    let state = state_home().context("neither TTX_SPOOL, XDG_STATE_HOME, nor HOME is set")?;
    Ok(state.join("ttx/owned"))
}

/// `$XDG_STATE_HOME`, else `$HOME/.local/state`.
pub(crate) fn state_home() -> Option<PathBuf> {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
}

/// Whether the proxy runs on a terminal, that terminal's modes, and the
/// window size the pty starts with (80x24 without one).
pub(crate) fn outer_terminal() -> anyhow::Result<(bool, Option<libc::termios>, libc::winsize)> {
    // SAFETY: isatty on a descriptor we do not own only queries it.
    let interactive = unsafe { libc::isatty(0) } == 1;
    let outer = interactive.then(|| tcgetattr(0)).transpose()?;
    let size = if interactive {
        winsize(0)?
    } else {
        DEFAULT_SIZE
    };
    Ok((interactive, outer, size))
}

/// Keys waiting for the slave past which a detachable session's clients are not read.
const CLIENT_ROOM: usize = 64 * 1024;

/// A pty's size when nothing says otherwise.
const DEFAULT_SIZE: libc::winsize = libc::winsize {
    ws_row: 24,
    ws_col: 80,
    ws_xpixel: 0,
    ws_ypixel: 0,
};

/// The frame that names an owned terminal: its id, pty, boot, and proxy.
pub(crate) fn terminal_frame(id: Id, index: i32) -> v1::Frame {
    frame(Body::Terminal(v1::Terminal {
        id: id.to_bytes().to_vec(),
        boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap_or_default()
            .trim()
            .to_owned(),
        tty: Some(v1::TtyRef { tty_ptr: 0, index }),
        subtype: 0,
        proxy_pid: std::process::id(),
        proxy_start: own_start_ticks(),
        origin: Some(v1::Origin {
            machine: origin::published(&ttx_api::socket_path())
                .map(|id| id.to_bytes().to_vec())
                .unwrap_or_default(),
            host: origin::host(),
            // SAFETY: getuid cannot fail.
            user: origin::user(unsafe { libc::getuid() }),
        }),
    }))
}

/// The returns and newlines in input, as an input frame counts them.
pub(crate) fn enters(bytes: &[u8]) -> u32 {
    let n = bytes.iter().filter(|&&b| b == b'\r' || b == b'\n').count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

pub(crate) fn frame(body: Body) -> v1::Frame {
    v1::Frame {
        time: Some(now()),
        body: Some(body),
    }
}

/// Label a tracking change received from the daemon.
pub(crate) fn tracking_marker(paused: bool, arg: u32) -> v1::Frame {
    let kind = match (paused, arg) {
        (true, 1) => "paused",
        (true, _) => "untracked",
        (false, 1) => "resumed",
        (false, _) => "tracked",
    };
    frame(Body::Marker(v1::Marker {
        kind: kind.into(),
        reason: "the daemon changed tracking".into(),
        private: paused && arg == PRIVATE_INTERVAL,
        ..v1::Marker::default()
    }))
}

/// Record why a request from a same-UID queue client was refused.
pub(crate) fn refusal_frame(reason: String) -> v1::Frame {
    frame(Body::Marker(v1::Marker {
        kind: "refused".into(),
        // SAFETY: getuid cannot fail. The queue admits only same-UID peers.
        uid: unsafe { libc::getuid() },
        reason,
        ..v1::Marker::default()
    }))
}

fn now() -> v1::Time {
    v1::Time {
        mono_ns: clock_ns(libc::CLOCK_MONOTONIC),
        unix_ns: clock_ns(libc::CLOCK_REALTIME),
    }
}

fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    u64::try_from(ts.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap_or(0)
}

/// What holds the terminal's foreground if not the shell itself: another
/// group, or the shell's own group running something else (`exec ssh
/// host` or `exec vim` keeps it); a shell that cannot be named is not one
/// to type or print at.
fn not_the_shell(master: RawFd, shell: u32, shell_comm: &[u8]) -> Option<String> {
    // Bytes: the kernel cuts a name at 15 bytes, mid-character if need be.
    let comm = |pid: i32| {
        std::fs::read(format!("/proc/{pid}/comm"))
            .map(|c| c.trim_ascii().to_vec())
            .ok()
    };
    // SAFETY: tcgetpgrp on the master reports the slave's foreground.
    let fg = unsafe { libc::tcgetpgrp(master) };
    if u32::try_from(fg).ok() != Some(shell) {
        return Some(comm(fg).map_or_else(
            || format!("process group {fg}"),
            |c| String::from_utf8_lossy(&c).into_owned(),
        ));
    }
    let Some(now) = comm(fg) else {
        return Some("an unreadable process".into());
    };
    let name = String::from_utf8_lossy(&now);
    (now != shell_comm || ttx_model::RELAY_COMMANDS.contains(&&*name)).then(|| name.into_owned())
}

/// The last component of a program path.
fn basename(program: &[u8]) -> &[u8] {
    program.rsplit(|&b| b == b'/').next().unwrap_or_default()
}

/// The kernel's name for a process that ran `program`: its base name, cut
/// at 15 bytes (`TASK_COMM_LEN` less the NUL).
fn comm_of(program: &[u8]) -> Vec<u8> {
    let name = basename(program);
    name[..name.len().min(15)].to_vec()
}

/// This process's start in clock ticks since boot (`/proc/self/stat`), 0
/// when unreadable.
pub(crate) fn own_start_ticks() -> u64 {
    start_ticks("self").unwrap_or(0)
}

/// A process's start in clock ticks since boot: with its pid, which process it is.
pub(crate) fn start_ticks(pid: &str) -> Option<u64> {
    ttx_api::procfs::start_ticks(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)
}

pub(crate) fn openpty(
    term: Option<&libc::termios>,
    size: &libc::winsize,
) -> anyhow::Result<(OwnedFd, OwnedFd)> {
    let mut master = -1;
    let mut slave = -1;
    let term_ptr = term.map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: out-pointers are valid; termios and winsize are read only.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            term_ptr,
            std::ptr::from_ref(size),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error()).context("openpty");
    }
    // SAFETY: openpty returned two fresh descriptors we now own.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [&master, &slave] {
        // SAFETY: fcntl on a descriptor we own.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok((master, slave))
}

pub(crate) fn pts_index(master: &OwnedFd) -> anyhow::Result<i32> {
    let mut n: libc::c_uint = 0;
    // SAFETY: TIOCGPTN writes one unsigned int.
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut n) } != 0 {
        return Err(io::Error::last_os_error()).context("TIOCGPTN");
    }
    i32::try_from(n).context("pts index")
}

pub(crate) fn tcgetattr(fd: RawFd) -> io::Result<libc::termios> {
    // SAFETY: termios is plain data; tcgetattr fills it.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: valid out-pointer.
    if unsafe { libc::tcgetattr(fd, &mut t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(t)
}

pub(crate) fn winsize(fd: RawFd) -> io::Result<libc::winsize> {
    let mut w = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize.
    if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut w) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(w)
}

/// The outer terminal in raw mode until dropped.
pub(crate) struct RawMode {
    saved: libc::termios,
}

impl RawMode {
    pub(crate) fn enter(saved: &libc::termios) -> anyhow::Result<RawMode> {
        let mut raw = *saved;
        // SAFETY: raw is a valid termios.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: valid termios pointer.
        if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error()).context("raw mode");
        }
        Ok(RawMode { saved: *saved })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: restores the termios read at start.
        unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &self.saved) };
    }
}

const WAKE_SIGNALS: [libc::c_int; 6] = [
    libc::SIGWINCH,
    libc::SIGCHLD,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
];

/// Pending signals for the relay. The socket wakes poll even when several
/// signals have already arrived, and the library tracks each kind separately.
pub(crate) struct Wake {
    delivery: RefCell<SignalDelivery<UnixStream, SignalOnly>>,
}

impl Wake {
    pub(crate) fn install() -> anyhow::Result<Wake> {
        let (read, write) = UnixStream::pair().context("create signal socket pair")?;
        let delivery = SignalDelivery::with_pipe(read, write, SignalOnly, WAKE_SIGNALS)
            .context("register terminal signals")?;
        Ok(Wake {
            delivery: RefCell::new(delivery),
        })
    }

    pub(crate) fn read_fd(&self) -> RawFd {
        self.delivery.borrow().get_read().as_raw_fd()
    }

    /// Which signals arrived since the last call.
    pub(crate) fn take(&self) -> Woke {
        let mut woke = Woke::default();
        for signal in self.delivery.borrow_mut().pending() {
            match signal {
                libc::SIGWINCH => woke.winch = true,
                libc::SIGCHLD => woke.chld = true,
                libc::SIGINT => {
                    woke.interrupted = true;
                    woke.hangup = true;
                }
                libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT => woke.hangup = true,
                _ => {}
            }
        }
        woke
    }
}

#[derive(Default)]
pub(crate) struct Woke {
    pub(crate) winch: bool,
    pub(crate) chld: bool,
    pub(crate) hangup: bool,
    pub(crate) interrupted: bool,
}

/// The command's wait status if it has ended.
pub(crate) fn reap(pid: u32) -> Option<i32> {
    let mut status = 0;
    // SAFETY: valid out-pointer.
    let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
    (rc > 0).then_some(status)
}

pub(crate) fn wait(pid: u32) -> i32 {
    let mut status = 0;
    loop {
        // SAFETY: valid out-pointer.
        let rc = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        if rc >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return status;
        }
    }
}

pub(crate) fn pollfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl on a descriptor we own.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

pub(crate) fn write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: buf is valid for reads of its length.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Write everything to a blocking descriptor; false once it fails.
pub(crate) fn write_all(fd: RawFd, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        match write(fd, buf) {
            Ok(0) | Err(_) => return false,
            Ok(n) => buf = &buf[n..],
        }
    }
    true
}
