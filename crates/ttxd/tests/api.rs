//! The API server answers a real client over a Unix socket and the client
//! process exits promptly afterwards.

use std::os::unix::fs::PermissionsExt;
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
            daemon.0.try_wait().expect("check daemon").is_none(),
            "daemon exited at startup"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // A daemon that captures nothing answers its own uid only.
    // The socket is its owner's alone from the bind on, and gets its last mode just after.
    let mode = || sock.metadata().expect("socket").permissions().mode() & 0o777;
    assert_eq!(mode() & 0o077, 0, "others could reach the socket");
    while mode() != 0o600 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the socket kept mode {:o}",
            mode()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let ttx = std::env::var_os("TTX_TEST_CLI").map_or_else(
        || Path::new(env!("CARGO_BIN_EXE_ttxd-apitest")).with_file_name("ttx"),
        std::path::PathBuf::from,
    );
    let child = Command::new(&ttx)
        .arg("list")
        .env("TTX_SOCKET", &sock)
        // Never the user's own state or spool: `ttx` renames old ids there.
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env_remove("TTX_SPOOL")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ttx list; build the workspace or set TTX_TEST_CLI");
    let mut child = KillOnDrop(child);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("wait") {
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
    std::io::Read::read_to_string(&mut child.0.stdout.take().expect("stdout"), &mut out)
        .expect("read");
    assert!(out.starts_with("TTY"), "{out}");

    // Untracking reaches the daemon, which refuses without a capture.
    let untrack = Command::new(&ttx)
        .args(["capture", "untrack", "pts3", "testing"])
        .env("TTX_SOCKET", &sock)
        // Never the user's own state or spool: `ttx` renames old ids there.
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env_remove("TTX_SPOOL")
        .output()
        .expect("run ttx capture untrack");
    assert!(!untrack.status.success());
    let why = String::from_utf8_lossy(&untrack.stderr);
    assert!(why.contains("captures nothing"), "{why}");
}

struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_daemon_refuses_a_bad_flag_before_it_starts() {
    let refused = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ttxd"))
            .args(args)
            .output()
            .expect("run ttxd");
        assert!(!out.status.success(), "{args:?} was accepted");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    // Half a destination's kept output is its start and half its end: two bytes at least.
    assert!(refused(&["--output-max", "1"]).contains("for '--output-max <SIZE>'"));
    assert!(refused(&["--output-max", "2", "--bogus"]).contains("unexpected argument '--bogus'"));
}

#[test]
fn the_daemon_prints_its_configuration_without_starting() {
    let store = tempfile::tempdir().expect("store");
    let out = Command::new(env!("CARGO_BIN_EXE_ttxd"))
        .args(["--print-config", "--config", "/dev/null", "--raw-cap", "5G"])
        .arg("--data-dir")
        .arg(store.path())
        .output()
        .expect("run ttxd");
    assert!(out.status.success(), "{out:?}");
    let printed = String::from_utf8(out.stdout).expect("utf-8");
    assert!(printed.contains("raw_cap = \"5G\"  # flag\n"), "{printed}");
    assert!(
        printed.contains("# configuration file: /dev/null\n"),
        "{printed}"
    );
    assert_eq!(std::fs::read_dir(store.path()).unwrap().count(), 0);
}

#[test]
fn a_view_of_a_missing_store_makes_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = dir.path().join("typo");
    let out = Command::new(env!("CARGO_BIN_EXE_ttxd"))
        .args(["--view", "--config", "/dev/null", "--data-dir"])
        .arg(&store)
        .env("TTX_SOCKET", dir.path().join("view.sock"))
        .output()
        .expect("run ttxd");
    assert!(!out.status.success());
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(why.contains("no store at"), "{why}");
    assert!(!store.exists());
}
