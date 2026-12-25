//! `ttx shell --agent`: an agent-owned terminal (decision 18). The proxy
//! holds a pty with no shell on it; each `ttx exec --session` executes its exact argv,
//! in its directory, as the session leader on the pty, one at a time, and
//! answers with the exit code once it has ended. The record links the
//! submission (input with source `queue`, its principal, and the argv), the
//! execution (an exec frame naming the pid), its output, and its exit
//! (DELIVERABLES: "the record links the exact execution, exit status, and
//! output"). Typing is never involved, so nothing is lossy.
//!
//! Whatever the human types goes to the running command, recorded as
//! keyboard input counts as on any owned terminal. SIGTERM, SIGHUP,
//! SIGINT, and SIGQUIT hang up the running command and close the record,
//! as does `ttx shell stop`, which finds it in `ttx shell list`.

use std::env::{split_paths, var_os};
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use ttx_api::caps;
use ttx_api::v1::RevokeGrantRequest;
use ttx_frame::queue::{Reply, Submit};
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;

use crate::client::daemon_call;
use crate::shell::{
    RawMode, ResumeOutput, Wake, enters, env, exit_code, finish_spool, frame, open_spool, openpty,
    outer_terminal, pollfd, protect_proxy, pts_index, read, reap, refusal_frame, set_nonblocking,
    terminal_frame, tracking_marker, winsize, write, write_all,
};
use crate::spool::start_writer;
use ttx_proxy::Spool;
use ttx_proxy::control::{self, Control};
use ttx_proxy::queue::{self, Queue};

struct Running {
    pid: u32,
    comm: String,
    client: UnixStream,
    /// When the client hung up and the command was told to stop.
    cancelled: Option<std::time::Instant>,
}

/// `ttx shell --agent [--token NAME]`. With a name, the agent terminal is
/// granted rx for its agent at creation: this command, typed at a human's
/// `ttx shell`, is attested as a token's issue is, and the token goes to a
/// file only this user reads (never the terminal, where it would be
/// recorded), removed when the terminal ends.
pub fn run(grant: Option<&str>) -> anyhow::Result<i32> {
    protect_proxy()?;
    let (interactive, outer, size) = outer_terminal()?;
    // The slave stays open here between commands, so the pty outlives
    // each of them.
    let (master, slave) = openpty(outer.as_ref(), &size)?;
    let index = pts_index(&master)?;
    let id = Id::try_now()?;
    let env = env(id)?;
    let (segment, mut delivery) = open_spool(id)?;
    let wake = Wake::install()?;
    let mut queue = Queue::open(
        &queue::socket_path(&id.to_string()),
        std::sync::Arc::new(crate::grant::Daemon),
    )?;
    eprintln!("ttx: agent terminal {id} on pts{index}");
    let mut session = crate::session::Registration::claim(None, id, true, false)?;
    // `ttx shell stop` requests, answered once the record is closed.
    let mut stoppers = Vec::new();
    let grant_file = match grant {
        Some(name) => Some(grant_for_agent(name, &id)?),
        None => None,
    };
    // The terminal's end ends its grant: the file goes, and the grant is
    // revoked (else it would hold a place in the uid's cap for a day).
    struct Ended(Option<(PathBuf, Vec<u8>)>);
    impl Drop for Ended {
        fn drop(&mut self) {
            if let Some((path, id)) = self.0.take() {
                finish_agent_grant(&path, id);
            }
        }
    }
    let grant = Ended(grant_file);
    let _raw = outer.as_ref().map(RawMode::enter).transpose()?;
    set_nonblocking(master.as_raw_fd())?;

    let control = Control::open_with_recording(Some(id.to_bytes()))
        .context("control socket")?
        .for_agent();
    // Untracked, it relays without recording.
    let mut paused = false;
    let mut resume_output = ResumeOutput::default();
    let mut running: Option<Running> = None;
    let mut pending: Vec<u8> = Vec::new();
    let mut stdin_open = true;
    let mut buf = vec![0u8; 64 * 1024];
    if !interactive {
        // Headless: the spool is the record; a stdout nobody reads must not
        // stop the terminal.
        set_nonblocking(1)?;
    }
    let spool = start_writer(segment).context("start spool writer")?;
    delivery.start().context("start spool delivery")?;
    spool.record(terminal_frame(id, index));
    let out = |data: &[u8]| {
        if interactive {
            let _ = write_all(1, data);
        } else {
            let _ = write(1, data);
        }
    };
    let mut fds = Vec::new();
    let poll_error = loop {
        fds.clear();
        fds.extend([
            pollfd(
                master.as_raw_fd(),
                if pending.is_empty() {
                    libc::POLLIN
                } else {
                    libc::POLLIN | libc::POLLOUT
                },
            ),
            pollfd(wake.read_fd(), libc::POLLIN),
            pollfd(
                if stdin_open && pending.len() < buf.len() {
                    0
                } else {
                    -1
                },
                libc::POLLIN,
            ),
        ]);
        fds.extend(queue.fds().map(|(fd, ev)| pollfd(fd, ev)));
        let ci = fds.len();
        fds.push(pollfd(control.fd(), libc::POLLIN));
        // The client waiting on the running command: its hangup cancels it.
        let ri = fds.len();
        if let Some(r) = running.as_ref().filter(|r| r.cancelled.is_none()) {
            fds.push(pollfd(r.client.as_raw_fd(), libc::POLLRDHUP));
        }
        let timeout = poll_timeout(queue.waiting(), running.is_some());
        let nfds = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
        // SAFETY: fds is a valid array of the stated length.
        if unsafe { libc::poll(fds.as_mut_ptr(), nfds, timeout) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break Some(err);
        }

        if fds[1].revents != 0 {
            let woke = wake.take();
            if woke.hangup {
                break None;
            }
            if woke.winch
                && interactive
                && let Ok(size) = winsize(0)
            {
                // SAFETY: TIOCSWINSZ with a valid winsize.
                unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
            }
        }

        if let Some(r) = running.as_mut() {
            let group = -(r.pid as libc::pid_t);
            match r.cancelled {
                None if fds.get(ri).is_some_and(|f| f.revents != 0) => {
                    // SAFETY: signalling our own child's process group.
                    unsafe { libc::kill(group, libc::SIGHUP) };
                    r.cancelled = Some(std::time::Instant::now());
                }
                // A command that ignores the hangup is made to stop.
                Some(at) if cancellation_expired(at.elapsed()) => {
                    // SAFETY: as above.
                    unsafe { libc::kill(group, libc::SIGKILL) };
                }
                _ => {}
            }
        }

        if fds[ci].revents != 0 {
            control.serve(|op, arg| match op {
                // Every command here was started by `ttx exec --session`: nothing on an
                // agent's own terminal is the human's (DISCOVERY, Actors).
                control::ATTEST => false,
                control::PAUSE | control::RESUME => {
                    let pause = op == control::PAUSE;
                    if pause != paused {
                        spool.record(tracking_marker(pause, arg));
                        paused = pause;
                        if !pause {
                            resume_output.begin(master.as_raw_fd());
                        }
                    }
                    true
                }
                control::KEEP_SCRIPT => !paused,
                _ => false,
            });
            for script in control.take_scripts().into_iter().filter(|_| !paused) {
                spool.record(crate::shell::frame(Body::Script(script)));
            }
            let hang_ups = control.take_hang_ups();
            if let Some((first, _)) = hang_ups.first() {
                // Ended as a hangup ends it: --force and --now change nothing here.
                spool.record(crate::shell::stopped_marker(first));
                stoppers.extend(hang_ups.into_iter().map(|(s, _)| s));
                break None;
            }
        }

        // One read per wake, so a fast writer cannot keep the loop from
        // signals, keys, and clients.
        if fds[0].revents & libc::POLLIN != 0
            && let Ok(n) = read(master.as_raw_fd(), &mut buf)
            && n > 0
        {
            if let Some(session) = session.as_mut() {
                session.output();
            }
            out(&buf[..n]);
            if resume_output.accepts(paused, master.as_raw_fd()) {
                record_output(&spool, &control, &buf[..n]);
            }
        }

        // Reaped on every pass, not only on a SIGCHLD byte the pipe may
        // have dropped.
        if let Some(r) = running.as_ref()
            && let Some(status) = reap(r.pid)
        {
            let r = running.take().expect("checked");
            finish(
                r,
                status,
                master.as_raw_fd(),
                &mut buf,
                &spool,
                &control,
                index,
                &out,
                paused,
                &mut resume_output,
            );
        }

        if fds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let room = buf.len() - pending.len();
            match read(0, &mut buf[..room]) {
                Ok(0) | Err(_) if interactive => break None,
                // A piped stdin ending does not end an agent's terminal.
                Ok(0) | Err(_) => stdin_open = false,
                // Keys with no command running would wait in the pty for
                // the next agent command's stdin: dropped instead.
                Ok(_) if running.is_none() => {}
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    let len = u32::try_from(n).unwrap_or(u32::MAX);
                    if !paused {
                        spool.record(frame(Body::Input(v1::Input {
                            len,
                            total: len,
                            enters: enters(&buf[..n]),
                            source: v1::Source::Keyboard.into(),
                            ..v1::Input::default()
                        })));
                    }
                }
            }
        }

        if !pending.is_empty()
            && fds[0].revents & libc::POLLOUT != 0
            && let Ok(n) = write(master.as_raw_fd(), &pending)
        {
            pending.drain(..n);
        }

        let next = queue.take_exec(running.is_none());
        for why in queue.take_refusals() {
            spool.record(refusal_frame(why));
        }
        if let Some((req, mut client)) = next {
            match start(&req, slave.as_raw_fd(), master.as_raw_fd(), &env) {
                Ok(started) => {
                    // Untracked: that something ran is kept, not what.
                    let shown = if paused {
                        Vec::new()
                    } else {
                        req.argv.join(" ").into_bytes()
                    };
                    let len = u32::try_from(shown.len()).unwrap_or(u32::MAX);
                    spool.record(frame(Body::Input(v1::Input {
                        len,
                        total: len,
                        source: v1::Source::Queue.into(),
                        principal: req.principal.clone(),
                        admitted: shown,
                        ..v1::Input::default()
                    })));
                    spool.record(frame(Body::Exec(v1::Exec {
                        process: Some(v1::Process {
                            pid: started.pid,
                            tgid: started.pid,
                            pgid: started.pid,
                            sid: started.pid,
                            comm: started.comm.clone(),
                            ..v1::Process::default()
                        }),
                        ctty: Some(v1::TtyRef { tty_ptr: 0, index }),
                        reads_terminal: false,
                        argv: if paused { Vec::new() } else { req.argv.clone() },
                        cwd: if paused {
                            String::new()
                        } else {
                            started.cwd.to_string_lossy().into_owned()
                        },
                        path: if paused {
                            String::new()
                        } else {
                            started.path.to_string_lossy().into_owned()
                        },
                    })));
                    running = Some(Running {
                        pid: started.pid,
                        comm: started.comm,
                        client,
                        cancelled: None,
                    });
                }
                Err(e) => queue::send_reply(
                    &mut client,
                    &Reply {
                        typed: false,
                        refused: format!("{e:#}"),
                        exit_code: 0,
                    },
                ),
            }
        }
    };
    // Hang the command's whole group up, then make it stop if it will not;
    // the master stays open to take what it printed last.
    if let Some(r) = running.take() {
        let group = -(r.pid as libc::pid_t);
        // SAFETY: signalling our own child's process group.
        unsafe { libc::kill(group, libc::SIGHUP) };
        let mut status = None;
        for _ in 0..40 {
            status = reap(r.pid);
            if status.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let status = status.unwrap_or_else(|| {
            // SAFETY: as above.
            unsafe { libc::kill(group, libc::SIGKILL) };
            crate::shell::wait(r.pid)
        });
        finish(
            r,
            status,
            master.as_raw_fd(),
            &mut buf,
            &spool,
            &control,
            index,
            &out,
            paused,
            &mut resume_output,
        );
    }
    drop(slave);
    drop(master);
    drop(queue);
    drop(_raw);
    // Observers hear the end before the grant's revocation, which can wait
    // on the daemon; the repeat in `finish_spool` is then a no-op.
    control.finish_output();
    drop(grant);
    let finished = finish_spool(spool, Some(delivery), Some(&control), &wake);
    drop(session);
    stoppers.extend(control.take_hang_ups().into_iter().map(|(s, _)| s));
    crate::shell::answer_stoppers(stoppers, 0);
    if let Some(error) = poll_error {
        if let Err(delivery_error) = finished {
            let _ = writeln!(io::stderr().lock(), "ttx: {delivery_error:#}");
        }
        return Err(error).context("poll");
    }
    finished?;
    Ok(0)
}

/// Give a cancelled command two seconds to handle its hangup.
fn cancellation_expired(elapsed: Duration) -> bool {
    elapsed > Duration::from_secs(2)
}

/// Block while idle and check command deadlines while work is pending.
fn poll_timeout(has_waiter: bool, command_running: bool) -> libc::c_int {
    if has_waiter || command_running {
        50
    } else {
        -1
    }
}

/// A command ended: what it printed last, its exit, and the answer.
#[expect(
    clippy::too_many_arguments,
    reason = "the loop's state, threaded through once"
)]
fn finish(
    mut r: Running,
    status: i32,
    master: RawFd,
    buf: &mut [u8],
    spool: &Spool,
    control: &Control,
    index: i32,
    out: &impl Fn(&[u8]),
    paused: bool,
    resume_output: &mut ResumeOutput,
) {
    drain_command_output(master, buf, |data| {
        out(data);
        if resume_output.accepts(paused, master) {
            record_output(spool, control, data);
        }
    });
    spool.record(frame(Body::Exit(v1::Exit {
        process: Some(v1::Process {
            pid: r.pid,
            tgid: r.pid,
            comm: r.comm.clone(),
            ..v1::Process::default()
        }),
        ctty: Some(v1::TtyRef { tty_ptr: 0, index }),
        exit_code: status,
    })));
    queue::send_reply(
        &mut r.client,
        &Reply {
            typed: true,
            refused: String::new(),
            exit_code: exit_code(status),
        },
    );
}

/// Take the output already waiting at exit, with a bound for continuing writers.
fn drain_command_output(master: RawFd, buf: &mut [u8], mut emit: impl FnMut(&[u8])) {
    for _ in 0..64 {
        match read(master, buf) {
            Ok(n) if n > 0 => emit(&buf[..n]),
            _ => break,
        }
    }
}

fn record_output(spool: &Spool, control: &Control, data: &[u8]) {
    control.publish_output(data);
    spool.record(frame(Body::Output(v1::Output {
        data: data.to_vec(),
        total: u32::try_from(data.len()).unwrap_or(u32::MAX),
        ..v1::Output::default()
    })));
}

struct Started {
    pid: u32,
    comm: String,
    path: PathBuf,
    cwd: PathBuf,
}

/// Fork the argv as session leader on the slave. Every step of the child's
/// setup reports failure through an errno pipe, so a command that never
/// ran is refused rather than reported as having exited 126 or 127.
fn start(req: &Submit, slave: RawFd, master: RawFd, env: &[CString]) -> anyhow::Result<Started> {
    let cwd = if req.cwd.is_empty() {
        std::env::current_dir()?
    } else {
        PathBuf::from(&req.cwd)
    };
    let program = resolve(&req.argv[0], &cwd)
        .with_context(|| format!("{}: not found from {}", req.argv[0], cwd.display()))?;
    let path = CString::new(program.as_os_str().as_bytes()).context("program path")?;
    let cwd_c = CString::new(cwd.as_os_str().as_bytes()).context("cwd")?;
    let argv: Vec<CString> = req
        .argv
        .iter()
        .map(|a| CString::new(a.as_bytes()).context("argument contains a NUL"))
        .collect::<anyhow::Result<_>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    // The submitter is named in the command's environment (decision 25c).
    let principal =
        CString::new(format!("TTX_PRINCIPAL={}", req.principal)).context("principal")?;
    // The last value given for a name wins; a pair with no name is refused.
    let mut by_name: Vec<(&str, &str)> = Vec::new();
    for kv in &req.env {
        let (k, v) = kv
            .split_once('=')
            .filter(|(k, _)| !k.is_empty())
            .with_context(|| format!("environment entry {kv:?} has no name"))?;
        if k != "TTX_PRINCIPAL" {
            by_name.retain(|(n, _)| *n != k);
            by_name.push((k, v));
        }
    }
    let overrides: Vec<CString> = by_name
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).context("environment contains a NUL"))
        .collect::<anyhow::Result<_>>()?;
    let overridden = |e: &CString| {
        let name = e
            .as_bytes()
            .split(|&b| b == b'=')
            .next()
            .unwrap_or_default();
        name == b"TTX_PRINCIPAL"
            || overrides.iter().any(|o| {
                o.as_bytes()
                    .split(|&b| b == b'=')
                    .next()
                    .unwrap_or_default()
                    == name
            })
    };
    let mut env_ptrs: Vec<*const libc::c_char> = env
        .iter()
        .filter(|e| !overridden(e))
        .chain(overrides.iter())
        .map(|e| e.as_ptr())
        .chain([principal.as_ptr()])
        .collect();
    env_ptrs.push(std::ptr::null());
    let comm = Path::new(&req.argv[0])
        .file_name()
        .map(|n| n.to_string_lossy().chars().take(15).collect())
        .unwrap_or_default();

    let mut pipe = [0; 2];
    // SAFETY: a valid two-element array.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error()).context("pipe");
    }
    // Signals stay blocked across the fork so the child cannot run the
    // proxy's handlers before it resets them.
    // SAFETY: sigset_t is plain data; filled and applied below.
    let mut all: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut old: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old);
    }
    // SAFETY: the child makes only async-signal-safe calls before exec
    // (the spool thread exists, so nothing that allocates or locks).
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: child side of the fork.
        unsafe {
            let fail = |fd: RawFd| -> ! {
                let e = *libc::__errno_location();
                libc::write(fd, (&raw const e).cast(), size_of::<i32>());
                libc::_exit(127)
            };
            for sig in [
                libc::SIGWINCH,
                libc::SIGCHLD,
                libc::SIGTERM,
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGPIPE,
            ] {
                libc::signal(sig, libc::SIG_DFL);
            }
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
            libc::close(pipe[0]);
            libc::close(master);
            if libc::setsid() < 0
                || libc::ioctl(slave, libc::TIOCSCTTY, 0) != 0
                || libc::dup2(slave, 0) < 0
                || libc::dup2(slave, 1) < 0
                || libc::dup2(slave, 2) < 0
                || libc::chdir(cwd_c.as_ptr()) != 0
            {
                fail(pipe[1]);
            }
            if slave > 2 {
                libc::close(slave);
            }
            libc::execve(path.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            fail(pipe[1])
        }
    }
    // SAFETY: restoring the mask saved above.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut()) };
    // SAFETY: closing our copy of the write end.
    unsafe { libc::close(pipe[1]) };
    if pid < 0 {
        // SAFETY: our read end.
        unsafe { libc::close(pipe[0]) };
        return Err(io::Error::last_os_error()).context("fork");
    }
    // The pipe closes on exec. A setup failure sends one errno.
    let mut errno = [0u8; 4];
    let reported = read(pipe[0], &mut errno);
    // SAFETY: our read end.
    unsafe { libc::close(pipe[0]) };
    let error = match reported {
        Ok(0) => {
            return Ok(Started {
                pid: pid as u32,
                comm,
                path: program,
                cwd,
            });
        }
        Ok(n) if n == errno.len() => io::Error::from_raw_os_error(i32::from_ne_bytes(errno)),
        incomplete => {
            // SAFETY: pid is our unreaped child. Stop it and its group, if created.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::kill(-pid, libc::SIGKILL);
            }
            incomplete.err().unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete exec status")
            })
        }
    };
    crate::shell::wait(pid as u32);
    Err(error).with_context(|| format!("could not start {}", req.argv[0]))
}

/// The program `name` runs from `cwd`, searched on PATH unless it has a
/// slash: done before the fork, where searching may allocate. Always
/// absolute, so the child's chdir cannot change which file runs.
fn resolve(name: &str, cwd: &Path) -> Option<PathBuf> {
    let runnable = |candidate: PathBuf| {
        let path = if candidate.is_absolute() {
            candidate
        } else {
            cwd.join(candidate)
        };
        fs::metadata(&path)
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
            .then_some(path)
    };
    if name.contains('/') {
        return runnable(name.into());
    }
    split_paths(&var_os("PATH")?).find_map(|dir| runnable(dir.join(name)))
}

/// Issue a grant for this agent terminal (its own proxy) and leave the
/// token in `$XDG_RUNTIME_DIR/ttx/<terminal id>.token`, mode 0600: the
/// file first, so a grant is never issued with nowhere to go. A same-uid
/// process could read it, as it could the agent's environment.
fn grant_for_agent(name: &str, id: &Id) -> anyhow::Result<(PathBuf, Vec<u8>)> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = queue::socket_path(&id.to_string()).with_extension("token");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("write {}", path.display()))?;
    let g = match crate::grant::issue(
        name.to_owned(),
        caps::DEFAULT.into(),
        24 * 3600,
        std::process::id(),
    ) {
        Ok(g) => g,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(e.context("issue the agent terminal a token"));
        }
    };
    if let Err(error) = writeln!(f, "{}", g.token) {
        finish_agent_grant(&path, g.id);
        return Err(error.into());
    }
    let _ = writeln!(
        io::stderr().lock(),
        "ttx: {} holds {} here: export TTX_TOKEN=$(cat {})",
        g.principal,
        caps::show(&g.bits),
        path.display()
    );
    Ok((path, g.id))
}

/// Remove the agent's token file and request revocation of its grant.
fn finish_agent_grant(path: &Path, id: Vec<u8>) {
    let _ = std::fs::remove_file(path);
    let _ = daemon_call(Some(Duration::from_millis(250)), async move |mut client| {
        client
            .revoke_grant(RevokeGrantRequest { id })
            .await
            .map_err(crate::json::status)?;
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_overrides_keep_only_the_last_value_and_the_attested_principal() {
        let (master, slave) = openpty(
            None,
            &libc::winsize {
                ws_row: 24,
                ws_col: 80,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )
        .expect("test terminal");
        let inherited = ["KEEP=ambient", "OVERRIDE=ambient", "TTX_PRINCIPAL=ambient"]
            .map(|entry| CString::new(entry).unwrap());
        let request = Submit {
            argv: vec!["/bin/env".into()],
            env: [
                "OVERRIDE=first",
                "NEW=fresh",
                "OVERRIDE=last",
                "TTX_PRINCIPAL=forged",
            ]
            .map(str::to_owned)
            .to_vec(),
            principal: "fixture/attested".into(),
            ..Default::default()
        };
        let started =
            start(&request, slave.as_raw_fd(), master.as_raw_fd(), &inherited).expect("start env");
        assert_eq!(crate::shell::wait(started.pid), 0);
        drop(slave);
        let mut output = Vec::new();
        let result = std::io::Read::read_to_end(&mut fs::File::from(master), &mut output);
        if let Err(error) = result {
            assert_eq!(error.raw_os_error(), Some(libc::EIO));
        }
        assert_eq!(
            String::from_utf8(output)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            [
                "KEEP=ambient",
                "NEW=fresh",
                "OVERRIDE=last",
                "TTX_PRINCIPAL=fixture/attested"
            ],
        );
    }

    #[test]
    fn cancellation_escalates_after_the_grace_period() {
        let grace = Duration::from_secs(2);
        let tick = Duration::from_nanos(1);
        assert!(!cancellation_expired(grace - tick));
        assert!(!cancellation_expired(grace));
        assert!(cancellation_expired(grace + tick));
    }

    #[test]
    fn an_idle_agent_waits_without_polling_on_a_timer() {
        assert_eq!(poll_timeout(false, false), -1);
        assert_eq!(poll_timeout(true, false), 50);
        assert_eq!(poll_timeout(false, true), 50);
    }

    #[test]
    fn command_exit_drains_buffered_output_up_to_its_budget() {
        let (reader, mut writer) = UnixStream::pair().expect("socket pair");
        writer.write_all(&[b'x'; 65]).expect("buffer output");
        drop(writer);

        let mut seen = Vec::new();
        let mut buf = [0; 1];
        drain_command_output(reader.as_raw_fd(), &mut buf, |part| {
            assert_eq!(part, b"x");
            seen.extend_from_slice(part);
        });
        assert_eq!(seen, [b'x'; 64]);

        drain_command_output(reader.as_raw_fd(), &mut buf, |part| {
            assert_eq!(part, b"x");
            seen.extend_from_slice(part);
        });
        assert_eq!(seen, [b'x'; 65]);
    }
}
