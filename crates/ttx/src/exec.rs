//! `ttx exec CMD...`: one command, recorded, its output printed and its exit code left with.
//!
//! At a terminal it runs as `ttx shell CMD` does, on a recorded pty, so colours, progress
//! and isatty work. Anywhere else (a pipe, a file, a script, an agent) a pty would fold
//! stderr into stdout and turn line ends into CRLF, so the command runs on the descriptors
//! it was given, in a session of its own: with no terminal and leading its session, the
//! daemon records it as a run, `ttx exec` its launcher, with what it writes. That is at
//! level `pipes` only, so at any other level, or with no daemon to ask, a line on stderr
//! says it is not recorded and the command runs anyway.

use std::io::{self, IsTerminal};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::time::Duration;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use ttx_api::v1::SetLevelRequest;

/// How long asking the daemon's level may hold the command back.
const PATIENCE: Duration = Duration::from_secs(1);

/// Run the command on a pty or on pipes; returns the exit status to leave with.
pub fn run(command: &[String], pty: bool, no_pty: bool) -> anyhow::Result<i32> {
    if uses_pty(io::stdout().is_terminal(), pty, no_pty) {
        return crate::shell::run(command);
    }
    if let Some(why) = unrecorded() {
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
    // Registered before the child exists: a signal that comes first waits for it.
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    let mut child = std::process::Command::new(&command[0]);
    child.args(&command[1..]);
    // SAFETY: setsid is async-signal-safe, all that may run between fork and exec.
    unsafe {
        child.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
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
    let handle = signals.handle();
    let forward = std::thread::spawn(move || {
        for signal in &mut signals {
            // The child leads its own session and group: signal the group, as a terminal's
            // Ctrl-C would, so what the command started stops with it.
            // SAFETY: kill has no memory preconditions; a gone group is ESRCH, ignored.
            unsafe { libc::kill(-group, signal) };
        }
    });
    let status = child.wait()?;
    handle.close();
    let _ = forward.join();
    Ok(crate::shell::exit_code(status.into_raw()))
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

    #[test]
    fn an_exit_code_passes_on_and_a_signal_reads_as_128_plus_it() {
        // Raw wait statuses: the code in the second byte, a signal in the low seven bits.
        assert_eq!(crate::shell::exit_code(3 << 8), 3);
        assert_eq!(crate::shell::exit_code(0), 0);
        assert_eq!(crate::shell::exit_code(libc::SIGINT), 130);
        assert_eq!(crate::shell::exit_code(libc::SIGKILL | 0x80), 137);
    }
}
