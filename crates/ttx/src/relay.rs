//! A user's `ttx` reaches a socket only root may use through
//! `sudo ttx __root-relay <target>`: that one connection is root's, made after
//! the user's own sudo prompt, and the command's work stays the user's.
//! The far end sees the relay, a root process the user's login started, as
//! its peer, just as it saw `sudo ttx ...` before.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use tokio::process::{Child, ChildStdin, ChildStdout};

/// The sockets the relay connects to, and no others.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    /// ttxd's API socket.
    Daemon,
    /// The same, with the daemon taking the caller for the user sudo ran this for,
    /// under that user's own rules (P71).
    DaemonAsUser,
    /// The code socket of the dashboard on this port.
    Dashboard(u16),
}

impl Target {
    /// How the relay's command line names it.
    fn word(&self) -> String {
        match self {
            Target::Daemon => "ttxd".into(),
            Target::DaemonAsUser => ttx_api::AS_USER.into(),
            Target::Dashboard(port) => format!("dashboard-{port}"),
        }
    }

    fn parse(word: &str) -> Option<Self> {
        match word {
            "ttxd" => Some(Target::Daemon),
            ttx_api::AS_USER => Some(Target::DaemonAsUser),
            _ => word
                .strip_prefix("dashboard-")?
                .parse()
                .ok()
                .map(Target::Dashboard),
        }
    }

    fn path(&self) -> PathBuf {
        match self {
            Target::Daemon | Target::DaemonAsUser => ttx_api::socket_path(),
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

/// Make this process's daemon connections through sudo, where [`wanted`]. Not
/// under `TTX_SOCKET`: sudo does not carry it (that takes SETENV in sudoers),
/// and the relay would reach the installed daemon instead of the one named.
pub fn enable() {
    THROUGH_SUDO.store(
        wanted() && std::env::var_os("TTX_SOCKET").is_none(),
        Ordering::Relaxed,
    );
}

/// Whether [`enable`] took effect.
pub fn enabled() -> bool {
    THROUGH_SUDO.load(Ordering::Relaxed)
}

/// This process's daemon connections: how many were made, and from which of them on,
/// counted from the first, they go through sudo as the user ([`again_as_user`]).
struct Connections {
    made: usize,
    as_user_from: Option<usize>,
    /// What needed a person has been answered ([`shown`]): the rest go without sudo.
    shown: bool,
}

impl Connections {
    /// Count a connection being made now: whether it goes through sudo as the user.
    fn next(&mut self) -> bool {
        let nth = self.made;
        self.made += 1;
        !self.shown && self.as_user_from.is_some_and(|from| nth >= from)
    }

    /// After a refusal for want of a person on the last connection made: have it, and
    /// those after it, go through sudo when the command runs again. Once: a command
    /// refused again has been through sudo already. Those before it were answered
    /// without, and stay so.
    fn again(&mut self) -> bool {
        if self.as_user_from.is_some() {
            return false;
        }
        let Some(refused) = self.made.checked_sub(1) else {
            return false;
        };
        *self = Connections {
            made: 0,
            as_user_from: Some(refused),
            shown: false,
        };
        true
    }
}

static CONNECTIONS: Mutex<Connections> = Mutex::new(Connections {
    made: 0,
    as_user_from: None,
    shown: false,
});

/// Whether a refusal for want of a person would have this command run again through
/// sudo: so what is to be read before sudo's prompt is printed on that run, once.
pub fn asks_again() -> bool {
    wanted()
        && std::env::var_os("TTX_SOCKET").is_none()
        && CONNECTIONS
            .lock()
            .is_ok_and(|made| made.as_user_from.is_none())
}

/// Say that the call of this command that needed a person has been answered, so the
/// connections after it are made without sudo: one prompt, not one for each.
pub fn shown() {
    if let Ok(mut connections) = CONNECTIONS.lock() {
        connections.shown = true;
    }
}

/// How a daemon connection being made now is to go through sudo, if it is.
pub fn next() -> Option<Target> {
    if enabled() {
        return Some(Target::Daemon);
    }
    CONNECTIONS
        .lock()
        .ok()?
        .next()
        .then_some(Target::DaemonAsUser)
}

/// Whether `error` is the daemon's refusal of a command no person was shown to be
/// behind, which sudo's prompt would show (P71).
pub fn wants_person(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<tonic::Status>()
            .is_some_and(crate::json::for_want_of_a_person)
            || cause
                .downcast_ref::<crate::json::Refused>()
                .is_some_and(|refused| refused.person)
    })
}

/// Whether `error` came of the daemon's answer, not of failing to reach it.
pub fn answered(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<tonic::Status>() || cause.is::<crate::json::Refused>())
}

/// After a refusal that [`wants_person`]: whether the command is worth running again,
/// through sudo from the connection that was refused ([`Connections::again`]). Not where
/// [`enable`] would not.
// shortcut: the whole command runs again, on the word that it makes the same connections
// in the same order; a command that printed before its refusal prints that twice. Carry
// the retry in the call when one bites.
pub fn again_as_user() -> bool {
    wanted()
        && std::env::var_os("TTX_SOCKET").is_none()
        && CONNECTIONS.lock().is_ok_and(|mut made| made.again())
}

/// What the relay writes once its connection is made: whatever sudo printed to
/// stdout before it, such as a PAM module's "touch the authenticator", is not the connection.
const READY: &[u8] = b"\0ttx-relay ready\0";

/// A connection through sudo, and the sudo making it.
pub struct Relay {
    /// The relay's stdout and stdin: the connection.
    pub io: tokio::io::Join<ChildStdout, ChildStdin>,
    /// The sudo, kept to say why a connection ended unanswered.
    pub sudo: Child,
}

/// Start `sudo ttx __root-relay <target>`. Its stderr is the user's, for sudo's
/// prompt and the relay's refusals.
pub fn spawn(target: &Target) -> anyhow::Result<Relay> {
    let mut sudo = tokio::process::Command::new("sudo")
        .arg("--")
        .arg(trusted_ttx()?)
        .arg("__root-relay")
        // An older relay refuses `--ready` rather than leave this waiting for READY.
        .arg("--ready")
        .arg(target.word())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("run sudo")?;
    // The relay ends when either end closes, so sudo is left to exit by itself.
    match (sudo.stdout.take(), sudo.stdin.take()) {
        (Some(stdout), Some(stdin)) => Ok(Relay {
            io: tokio::io::join(stdout, stdin),
            sudo,
        }),
        _ => anyhow::bail!("sudo's pipes were not made"),
    }
}

impl Relay {
    /// Wait for the relay's connection, passing what sudo prints before it, such as
    /// a prompt to touch a key, to stderr as it comes.
    pub async fn ready(&mut self) -> anyhow::Result<()> {
        let why = match skip_to_ready(self.io.reader_mut(), io::stderr()).await {
            Ok(true) => return Ok(()),
            Ok(false) => anyhow::anyhow!("the sudo relay made no connection"),
            Err(error) => anyhow::anyhow!("the sudo relay made no connection: {error}"),
        };
        Err(failure(&mut self.sudo).await.unwrap_or(why))
    }
}

/// Read `from` through [`READY`], copying what comes before it to `out` byte by
/// byte; false where it never came. Only a `\0`, which no prompt has, is held back.
async fn skip_to_ready(
    from: &mut (impl tokio::io::AsyncRead + Unpin),
    mut out: impl Write,
) -> io::Result<bool> {
    use tokio::io::AsyncReadExt;
    // How much of READY the last bytes were; READY's first byte appears in it once.
    let mut matched = 0;
    loop {
        let byte = match from.read_u8().await {
            Ok(byte) => byte,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(error) => return Err(error),
        };
        if byte == READY[matched] {
            matched += 1;
            if matched == READY.len() {
                return Ok(true);
            }
            continue;
        }
        let _ = out.write_all(&READY[..matched]);
        matched = usize::from(byte == READY[0]);
        if matched == 0 {
            let _ = out.write_all(&[byte]);
        }
        let _ = out.flush();
    }
}

/// The ttx sudo runs as root: this one where only root could have put it
/// there, else an installed one. A user's own build would be the user's code run as root.
fn trusted_ttx() -> anyhow::Result<PathBuf> {
    std::env::current_exe()
        .ok()
        .into_iter()
        .chain(["/usr/local/bin/ttx", "/usr/bin/ttx"].map(PathBuf::from))
        .find_map(|path| root_only(&path))
        .context(
            "no ttx only root can change, to run through sudo: install it in /usr/local/bin or /usr/bin, or run this with sudo",
        )
}

/// `path`, resolved, where only root can change what it runs: it and every
/// directory above it are root's and writable by no one else.
fn root_only(path: &Path) -> Option<PathBuf> {
    // A replaced binary's path names whatever now lies there.
    if path.to_string_lossy().ends_with(" (deleted)") {
        return None;
    }
    let path = std::fs::canonicalize(path).ok()?;
    path.ancestors()
        .all(|at| {
            std::fs::metadata(at).is_ok_and(|meta| meta.uid() == 0 && meta.mode() & 0o022 == 0)
        })
        .then_some(path)
}

/// The sudo of this process's daemon connection, kept for [`failure`].
static HELD: Mutex<Option<Child>> = Mutex::new(None);

/// Keep the sudo of a daemon connection, for [`failure`] to ask after.
pub fn hold(sudo: Child) {
    if let Ok(mut held) = HELD.lock() {
        *held = Some(sudo);
    }
}

/// Why the held daemon connection ended, where its sudo failed.
pub async fn held_failure() -> Option<anyhow::Error> {
    let mut sudo = HELD.lock().ok()?.take()?;
    failure(&mut sudo).await
}

/// Why a relay's connection ended, where its sudo failed: refused, cancelled,
/// or the relay's own refusal, which it has already printed.
pub async fn failure(sudo: &mut Child) -> Option<anyhow::Error> {
    // A sudo still running at this point is not why.
    let status = tokio::time::timeout(Duration::from_secs(2), sudo.wait())
        .await
        .ok()?
        .ok()?;
    match status.code() {
        Some(0) => None,
        Some(code) => Some(anyhow::anyhow!("sudo exited {code}: no root connection")),
        None => Some(anyhow::anyhow!("sudo was cancelled: no root connection")),
    }
}

/// `ttx __root-relay [--ready] <ttxd | dashboard-PORT>`, run by sudo: carry bytes
/// between stdin and stdout and the target's socket, which root must hold, until
/// either end closes. `--ready` first writes [`READY`]; an older client asks without it.
pub fn child(args: &[String]) -> anyhow::Result<()> {
    let (ready, target) = match args {
        [word] => (false, Target::parse(word)),
        [flag, word] if flag == "--ready" => (true, Target::parse(word)),
        _ => (false, None),
    };
    let target =
        target.context("usage: ttx __root-relay [--ready] ttxd | ttxd-as-user | dashboard-PORT")?;
    let path = target.path();
    let socket =
        UnixStream::connect(&path).with_context(|| format!("connect to {}", path.display()))?;
    // `TTX_SOCKET`, where sudoers keeps it, may name any socket: root's
    // connection is lent to ttxd's alone.
    let (uid, pid) = peer(&socket)?;
    anyhow::ensure!(
        uid == 0 && (matches!(target, Target::Dashboard(_)) || is_ttxd(pid)),
        "{} is not root's ttx socket",
        path.display()
    );
    let mut stdout = io::stdout();
    if ready {
        stdout.write_all(READY)?;
        stdout.flush()?;
    }
    relay(socket, io::stdin(), stdout)?;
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
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|exe| named_ttxd(&exe.to_string_lossy()))
}

/// Whether an executable's path, as `/proc/<pid>/exe` gives it, is ttxd's.
fn named_ttxd(exe: &str) -> bool {
    let name = exe.rsplit('/').next().unwrap_or_default();
    name == "ttxd" || name == "ttxd (deleted)"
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
    fn a_refusal_for_want_of_a_person_is_known_however_it_is_worded() {
        let refusal = || {
            let mut status = tonic::Status::permission_denied("not typed by hand");
            status.metadata_mut().insert(
                ttx_api::PERSON,
                tonic::metadata::MetadataValue::from_static("sudo"),
            );
            status
        };
        assert!(wants_person(
            &anyhow::Error::new(refusal()).context("issue")
        ));
        let worded = crate::json::status(refusal());
        assert_eq!(worded.to_string(), "not typed by hand");
        assert!(answered(&worded));
        assert!(wants_person(&worded.context("issue")));
        // Any other refusal is final: sudo would change nothing.
        let other = tonic::Status::permission_denied("the recording is not yours");
        assert!(!wants_person(&anyhow::Error::new(other.clone())));
        assert!(!wants_person(&crate::json::status(other)));
        // sudo failing is no answer of the daemon's.
        assert!(!answered(&anyhow::anyhow!(
            "sudo exited 1: no root connection"
        )));
    }

    #[test]
    fn a_refused_command_runs_again_through_sudo_from_the_refused_connection_once() {
        let mut made = Connections {
            made: 0,
            as_user_from: None,
            shown: false,
        };
        assert!(!made.again(), "nothing was refused: no connection was made");
        // The second connection is refused: a session looked up, then a token asked for.
        assert_eq!([made.next(), made.next()], [false, false]);
        assert!(made.again());
        // Run again: the lookup as before, the refused one and what follows through sudo.
        assert_eq!([made.next(), made.next(), made.next()], [false, true, true]);
        assert!(
            !made.again(),
            "refused through sudo too: not asked a third time"
        );
    }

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

    #[tokio::test]
    async fn a_prompt_sudo_prints_is_shown_and_not_taken_for_the_connection() {
        let mut stream = &b"Please touch the FIDO authenticator.\n\0ttx-relay ready\0PRI *"[..];
        let mut shown = Vec::new();
        assert!(skip_to_ready(&mut stream, &mut shown).await.unwrap());
        assert_eq!(shown, b"Please touch the FIDO authenticator.\n");
        assert_eq!(stream, b"PRI *");
    }

    #[tokio::test]
    async fn a_relay_that_never_connects_is_not_waited_on_past_its_end() {
        let mut refused = &b"Sorry, try again.\n\0ttx\0\0ttx-relay"[..];
        let mut shown = Vec::new();
        assert!(!skip_to_ready(&mut refused, &mut shown).await.unwrap());
        // A marker's start that did not finish is shown, not swallowed.
        assert_eq!(shown, b"Sorry, try again.\n\0ttx\0");
    }

    #[test]
    fn only_the_daemon_and_a_dashboard_are_relayed_to() {
        assert_eq!(Target::parse("ttxd"), Some(Target::Daemon));
        assert_eq!(
            Target::parse("dashboard-18792"),
            Some(Target::Dashboard(18792))
        );
        for target in [
            Target::Daemon,
            Target::DaemonAsUser,
            Target::Dashboard(3000),
        ] {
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
        for args in [
            &[][..],
            &["ttxd".to_owned(), "extra".to_owned()],
            &["--ready".to_owned()],
            &["--other".to_owned(), "ttxd".to_owned()],
        ] {
            let refused = child(args).unwrap_err().to_string();
            assert!(refused.contains("usage"), "{refused}");
        }
    }

    #[test]
    fn only_ttxd_by_name_is_lent_root_s_connection() {
        assert!(named_ttxd("/usr/local/bin/ttxd"));
        assert!(named_ttxd("/usr/local/bin/ttxd (deleted)"));
        for exe in [
            "/usr/bin/ttxd-apitest",
            "/usr/bin/sshd",
            "/ttxd/ttx",
            "ttxdd",
        ] {
            assert!(!named_ttxd(exe), "{exe}");
        }
    }

    #[test]
    fn sudo_runs_only_a_ttx_only_root_can_change() {
        let directory = tempfile::tempdir().unwrap();
        let own = directory.path().join("ttx");
        std::fs::write(&own, "").unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(root_only(&own), None);
        }
        assert_eq!(root_only(Path::new("/usr/bin/ttx (deleted)")), None);
        // A system binary, through any links to it.
        assert!(root_only(Path::new("/usr/bin/env")).is_some());
    }

    #[tokio::test]
    async fn a_sudo_that_failed_is_named_and_one_that_ran_is_not() {
        let run = |script: &str| {
            tokio::process::Command::new("sh")
                .args(["-c", script])
                .spawn()
                .unwrap()
        };
        let refused = failure(&mut run("exit 1")).await.unwrap().to_string();
        assert_eq!(refused, "sudo exited 1: no root connection");
        let cancelled = failure(&mut run("kill -TERM $$"))
            .await
            .unwrap()
            .to_string();
        assert!(cancelled.contains("cancelled"), "{cancelled}");
        assert!(failure(&mut run("exit 0")).await.is_none());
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
