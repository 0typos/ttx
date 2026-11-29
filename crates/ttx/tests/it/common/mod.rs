//! A daemon for tests: `ttxd-apitest` (no eBPF) serving one test grant, so
//! proxies can check grants without root.

pub mod contract;

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct Daemon {
    child: Child,
    pub socket: PathBuf,
    /// The bearer token of a grant named `name` (see [`principal`]).
    pub token: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn daemon(dir: &Path, name: &str) -> Daemon {
    daemon_for(dir, name, 3600, "rx")
}

pub fn daemon_for(dir: &Path, name: &str, ttl_secs: u32, bits: &str) -> Daemon {
    daemon_with(dir, name, &["--ttl", &ttl_secs.to_string(), "--bits", bits])
}

/// [`daemon`] with more of `ttxd-apitest`'s options (`--key NAME`: a service key too).
pub fn daemon_with(dir: &Path, name: &str, more: &[&str]) -> Daemon {
    let bin = std::env::var_os("TTX_TEST_DAEMON").map_or_else(
        || Path::new(env!("CARGO_BIN_EXE_ttx")).with_file_name("ttxd-apitest"),
        PathBuf::from,
    );
    let socket = dir.join("ttxd.sock");
    let child = Command::new(bin)
        .arg(&socket)
        .args(["--grant", name])
        .args(more)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ttxd-apitest; build the workspace or set TTX_TEST_DAEMON");
    let mut daemon = Daemon {
        child,
        socket,
        token: String::new(),
    };
    let start = Instant::now();
    while !daemon.socket.exists() {
        assert!(
            daemon.child.try_wait().expect("check daemon").is_none(),
            "daemon exited at startup"
        );
        assert!(start.elapsed() < Duration::from_secs(5), "no daemon socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The fixture prints a complete token before it creates the socket.
    let stdout = daemon.child.stdout.take().expect("stdout");
    let mut token = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut token)
        .expect("token");
    daemon.token = token.trim().to_owned();
    assert!(!daemon.token.is_empty(), "daemon did not print a token");
    daemon
}

/// The principal a test grant named `name` holds: the test server issues
/// as the user running the tests.
pub fn principal(name: &str) -> String {
    // SAFETY: getuid cannot fail.
    format!("uid{}/{name}", unsafe { libc::getuid() })
}

/// `XDG_STATE_HOME` for the running test alone, empty when it first asks: never the user's
/// state (whose old ids `ttx` renames), and never another test's. A `ttx` given it is also
/// given its own `TTX_SPOOL` or none, so the developer's spool is not renamed either.
pub fn state_home() -> PathBuf {
    static MADE: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    // The harness names each test's thread after it; one a test spawned gets its own.
    let Some(name) = std::thread::current().name().map(|n| n.replace("::", "-")) else {
        return tempfile::Builder::new()
            .prefix("state-")
            .tempdir_in(root)
            .expect("state home")
            .keep();
    };
    let dir = root.join(env!("CARGO_CRATE_NAME")).join(name);
    let mut made = MADE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !made.contains(&dir) {
        // What an earlier run of this test left.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("state home");
        made.push(dir.clone());
    }
    dir
}
