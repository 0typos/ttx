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

use std::io::{self, IsTerminal};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use libc::c_int;
use signal_hook::consts::{SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGTTIN, SIGTTOU};
use signal_hook::iterator::Signals;
use ttx_api::v1::SetLevelRequest;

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
    let unrecorded = if private {
        Some("this is a private terminal".to_owned())
    } else {
        unrecorded()
    };
    if let Some(why) = unrecorded {
        eprintln!("ttx: exec: this command is not recorded: {why}");
    }
    on_pipes(command)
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

/// Run the command on this process's own descriptors, in a new session, passing on the
/// signals that would have reached it had it been run directly.
fn on_pipes(command: &[String]) -> anyhow::Result<i32> {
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
    let mut child = match child.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!("ttx: exec: {}: {error}", command[0]);
            // As a shell does: 127 for a command not found, 126 for one that cannot run.
            return Ok(if error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            });
        }
    };
    let group = libc::pid_t::try_from(child.id())?;
    // The signals passed on, a bit each, so its death by one is known to be asked for.
    let passed = Arc::new(AtomicU64::new(0));
    let handle = signals.handle();
    let forward = std::thread::spawn({
        let passed = Arc::clone(&passed);
        move || {
            for signal in &mut signals {
                // SAFETY: kill has no memory preconditions; a gone group is ESRCH, ignored.
                unsafe {
                    if STOPS.contains(&signal) {
                        libc::kill(-group, libc::SIGSTOP);
                        libc::kill(libc::getpid(), libc::SIGSTOP);
                    } else {
                        if signal != SIGCONT {
                            passed.fetch_or(1 << signal, Ordering::SeqCst);
                        }
                        // The whole group, as a terminal's Ctrl-C would reach it.
                        libc::kill(-group, signal);
                    }
                }
            }
        }
    });
    // Waited for but not reaped, so its number cannot be reused before forwarding stops.
    exited(child.id())?;
    handle.close();
    let _ = forward.join();
    let status = child.wait()?;
    if let Some(signal) = status.signal()
        && passed.load(Ordering::SeqCst) & (1 << signal) != 0
    {
        die_of(signal);
    }
    Ok(crate::shell::exit_code(status.into_raw()))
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
