//! A user's `ttx` reaches a socket only root may use through
//! `sudo ttx __root-relay <target>`: that one connection is root's, made after
//! the user's own sudo prompt, and the command's work stays the user's.
//! The far end sees the relay, a root process the user's login started, as
//! its peer, just as it saw `sudo ttx ...` before.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use tokio::process::{ChildStdin, ChildStdout};

/// The sockets the relay connects to, and no others.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    /// ttxd's API socket.
    Daemon,
    /// The code socket of the dashboard on this port.
    Dashboard(u16),
}

impl Target {
    /// How the relay's command line names it.
    fn word(&self) -> String {
        match self {
            Target::Daemon => "ttxd".into(),
            Target::Dashboard(port) => format!("dashboard-{port}"),
        }
    }

    fn parse(word: &str) -> Option<Self> {
        match word {
            "ttxd" => Some(Target::Daemon),
            _ => word
                .strip_prefix("dashboard-")?
                .parse()
                .ok()
                .map(Target::Dashboard),
        }
    }

    fn path(&self) -> PathBuf {
        match self {
            Target::Daemon => ttx_api::socket_path(),
            Target::Dashboard(port) => crate::dashboard::code_socket(*port),
        }
    }
}

/// Whether this process's daemon connections go through sudo.
static THROUGH_SUDO: AtomicBool = AtomicBool::new(false);

/// Whether a connection only root may make should go through sudo: not when
/// this is root already, nor when `TTX_NO_SUDO` says to fail instead.
pub fn wanted() -> bool {
    // SAFETY: geteuid has no preconditions.
    (unsafe { libc::geteuid() }) != 0 && std::env::var_os("TTX_NO_SUDO").is_none()
}

/// Make this process's daemon connections through sudo, where [`wanted`].
pub fn enable() {
    THROUGH_SUDO.store(wanted(), Ordering::Relaxed);
}

/// Whether [`enable`] took effect.
pub fn enabled() -> bool {
    THROUGH_SUDO.load(Ordering::Relaxed)
}

/// Start `sudo ttx __root-relay <target>`: its stdout and stdin are the
/// connection. Its stderr is the user's, for sudo's prompt and the relay's refusals.
pub fn spawn(target: &Target) -> io::Result<tokio::io::Join<ChildStdout, ChildStdin>> {
    let mut sudo = tokio::process::Command::new("sudo");
    // sudo resets the environment; a scratch daemon's socket is kept.
    if std::env::var_os("TTX_SOCKET").is_some() {
        sudo.arg("--preserve-env=TTX_SOCKET");
    }
    let mut child = sudo
        .arg("--")
        .arg(std::env::current_exe()?)
        .arg("__root-relay")
        .arg(target.word())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    // The relay ends when either end closes, so the child is left to exit by itself.
    match (child.stdout.take(), child.stdin.take()) {
        (Some(stdout), Some(stdin)) => Ok(tokio::io::join(stdout, stdin)),
        _ => Err(io::Error::other("sudo's pipes were not made")),
    }
}

/// `ttx __root-relay <ttxd | dashboard-PORT>`, run by sudo: carry bytes between
/// stdin and stdout and the target's socket, which root must hold, until either
/// end closes.
pub fn child(args: &[String]) -> anyhow::Result<()> {
    let target = match args {
        [word] => Target::parse(word),
        _ => None,
    }
    .context("usage: ttx __root-relay ttxd | dashboard-PORT")?;
    let path = target.path();
    let socket =
        UnixStream::connect(&path).with_context(|| format!("connect to {}", path.display()))?;
    // `TTX_SOCKET` may name any socket: root's connection is lent to ttxd's alone.
    let (uid, pid) = peer(&socket)?;
    anyhow::ensure!(
        uid == 0 && (target != Target::Daemon || is_ttxd(pid)),
        "{} is not root's ttx socket",
        path.display()
    );
    relay(socket, io::stdin(), io::stdout())?;
    Ok(())
}

/// The uid and pid of the process listening on `socket`.
fn peer(socket: &UnixStream) -> io::Result<(u32, i32)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((cred.uid, cred.pid))
}

/// Whether process `pid` runs a ttxd binary (one replaced on disk included).
fn is_ttxd(pid: i32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| {
        exe.file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("ttxd"))
    })
}

/// Carry `input` to `socket` and `socket` to `output` until the socket closes;
/// the end of `input` closes only the socket's writing half, for the answer to come.
fn relay(
    socket: UnixStream,
    input: impl Read + Send + 'static,
    output: impl Write,
) -> io::Result<()> {
    let mut writer = socket.try_clone()?;
    std::thread::spawn(move || {
        let _ = pump(input, &mut writer);
        let _ = writer.shutdown(Shutdown::Write);
    });
    pump(&socket, output)
}

/// Copy until end of file, flushing each read: stdout is line buffered, and a
/// protocol's frames are not lines.
fn pump(mut from: impl Read, mut to: impl Write) -> io::Result<()> {
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        to.write_all(&buffer[..read])?;
        to.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_carries_both_ways_until_the_far_end_closes() {
        let (near, mut far) = UnixStream::pair().unwrap();
        // The far end answers once its asker has finished, as a one-request socket does.
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            far.read_to_end(&mut asked).unwrap();
            far.write_all(b"answer to ").unwrap();
            far.write_all(&asked).unwrap();
        });
        let mut output = Vec::new();
        relay(near, io::Cursor::new(b"question".to_vec()), &mut output).unwrap();
        server.join().unwrap();
        assert_eq!(output, b"answer to question");
    }

    #[test]
    fn only_the_daemon_and_a_dashboard_are_relayed_to() {
        assert_eq!(Target::parse("ttxd"), Some(Target::Daemon));
        assert_eq!(
            Target::parse("dashboard-18792"),
            Some(Target::Dashboard(18792))
        );
        for target in [Target::Daemon, Target::Dashboard(3000)] {
            assert_eq!(Target::parse(&target.word()), Some(target));
        }
        for word in [
            "",
            "/run/docker.sock",
            "dashboard-",
            "dashboard-70000",
            "dashboard-1/../x",
            "ttxd ",
        ] {
            assert_eq!(Target::parse(word), None, "{word:?}");
        }
        for args in [&[][..], &["ttxd".to_owned(), "extra".to_owned()]] {
            let refused = child(args).unwrap_err().to_string();
            assert!(refused.contains("usage"), "{refused}");
        }
    }

    #[test]
    fn the_relay_lends_root_only_to_root_s_socket() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("ttxd.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let socket = UnixStream::connect(&path).unwrap();
        let (uid, pid) = peer(&socket).unwrap();
        // SAFETY: geteuid has no preconditions.
        assert_eq!(uid, unsafe { libc::geteuid() });
        // The listener is this test, not ttxd.
        assert!(!is_ttxd(pid));
    }
}
