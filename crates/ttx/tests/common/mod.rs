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
    daemon_for(dir, name, 3600)
}

pub fn daemon_for(dir: &Path, name: &str, ttl_secs: u32) -> Daemon {
    let built = Command::new(env!("CARGO"))
        .args(["build", "-p", "ttxd", "--bin", "ttxd-apitest", "--quiet"])
        .status()
        .expect("run cargo");
    assert!(built.success());
    let bin = Path::new(env!("CARGO_BIN_EXE_ttx")).with_file_name("ttxd-apitest");
    let socket = dir.join("ttxd.sock");
    let mut child = Command::new(bin)
        .arg(&socket)
        .args(["--grant", name, "--ttl", &ttl_secs.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ttxd-apitest");
    let mut token = String::new();
    std::io::BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut token)
        .expect("token");
    let start = Instant::now();
    while !socket.exists() {
        assert!(start.elapsed() < Duration::from_secs(5), "no daemon socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    Daemon {
        child,
        socket,
        token: token.trim().to_owned(),
    }
}

/// The principal a test grant named `name` holds: the test server issues
/// as the user running the tests.
pub fn principal(name: &str) -> String {
    // SAFETY: getuid cannot fail.
    format!("uid{}/{name}", unsafe { libc::getuid() })
}
