//! A daemon for tests: `ttxd-apitest` (no eBPF) serving one test grant, so
//! proxies can check grants without root.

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
    let bin = std::env::var_os("TTX_TEST_DAEMON").map_or_else(
        || Path::new(env!("CARGO_BIN_EXE_ttx")).with_file_name("ttxd-apitest"),
        PathBuf::from,
    );
    let socket = dir.join("ttxd.sock");
    let child = Command::new(bin)
        .arg(&socket)
        .args([
            "--grant",
            name,
            "--ttl",
            &ttl_secs.to_string(),
            "--bits",
            bits,
        ])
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
