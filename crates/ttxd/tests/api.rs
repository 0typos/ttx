//! The API server answers a real client over a Unix socket and the client
//! process exits promptly afterwards.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_client_lists_terminals_and_exits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("ttxd.sock");
    let daemon = Command::new(env!("CARGO_BIN_EXE_ttxd-apitest"))
        .arg(&sock)
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn api test server");
    let mut daemon = KillOnDrop(daemon);
    let start = Instant::now();
    while !sock.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // The client lives in another package, so make sure its binary is
    // current (a no-op when the workspace was just built).
    let built = Command::new(env!("CARGO"))
        .args(["build", "-p", "ttx", "--quiet"])
        .status()
        .expect("run cargo");
    assert!(built.success());
    let ttx = Path::new(env!("CARGO_BIN_EXE_ttxd-apitest"))
        .parent()
        .expect("bin dir")
        .join("ttx");
    let mut child = Command::new(ttx)
        .arg("list")
        .env("TTX_SOCKET", &sock)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ttx list");
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "ttx list did not exit within 5 s"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success());
    let mut out = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().expect("stdout"), &mut out)
        .expect("read");
    assert!(out.starts_with("TTY"), "{out}");

    // Untracking reaches the daemon, which refuses without a capture.
    let untrack = Command::new(Path::new(env!("CARGO_BIN_EXE_ttxd-apitest")).with_file_name("ttx"))
        .args(["untrack", "pts3", "testing"])
        .env("TTX_SOCKET", &sock)
        .output()
        .expect("run ttx untrack");
    assert!(!untrack.status.success());
    let why = String::from_utf8_lossy(&untrack.stderr);
    assert!(why.contains("captures nothing"), "{why}");
    daemon.0.kill().expect("kill");
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}
