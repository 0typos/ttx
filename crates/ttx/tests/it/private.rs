//! `ttx private` refuses to start a shell unless the daemon untracks the
//! terminal first (acceptance criterion 8: "Stop the daemon and run `ttx
//! private`; it refuses to start a shell"), and keeps no spool either way.
//! The untracked run itself needs the real daemon (root).

use std::process::{Command, Stdio};

use crate::common;

fn private(socket: &std::path::Path, spool: &std::path::Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["private", "sh", "-c", "echo SECRET-$((40+2))"])
        .env("TTX_SOCKET", socket)
        .env("TTX_SPOOL", spool)
        .stdin(Stdio::null())
        .output()
        .expect("run ttx private")
}

#[test]
fn without_a_daemon_no_private_shell_starts_and_nothing_is_kept() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let out = private(&tmp.path().join("no-daemon.sock"), &spool);
    let shown = String::from_utf8_lossy(&out.stdout);
    assert_ne!(out.status.code(), Some(0));
    assert!(shown.contains("no shell started"), "{shown}");
    assert!(!shown.contains("SECRET-42"), "the command ran: {shown}");
    assert!(!spool.exists(), "a private terminal keeps no spool");
}

#[test]
fn a_daemon_that_cannot_untrack_is_refused_too() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let daemon = common::daemon(tmp.path(), "unused");
    let out = private(&daemon.socket, &tmp.path().join("spool"));
    let shown = String::from_utf8_lossy(&out.stdout);
    assert_ne!(out.status.code(), Some(0));
    assert!(shown.contains("no shell started"), "{shown}");
    assert!(!shown.contains("SECRET-42"), "{shown}");
    assert!(!tmp.path().join("spool").exists());
}

#[test]
fn no_terminal_is_started_inside_a_private_one() {
    for line in [
        &["shell", "true"][..],
        &["exec", "--pty", "true"],
        &["private", "true"],
        &["shell", "--agent"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(line)
            .env("TTX_PRIVATE", "1")
            .stdin(Stdio::null())
            .output()
            .expect("run ttx");
        assert_ne!(out.status.code(), Some(0), "{line:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("private terminal"));
    }
}

#[test]
fn status_in_a_private_terminal_names_no_recording() {
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env("TTX_SOCKET", "/nonexistent/ttx-test.sock")
        .args(["status", "--json"])
        .env("TTX_PRIVATE", "1")
        .env("TTX_TERMINAL", "01a174cb-d9a3-7e92-8952-afbfc943d3fa")
        .stdin(Stdio::null())
        .output()
        .expect("run ttx status");
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(shown.contains(r#""shell_recording":null"#), "{shown}");
}

#[test]
fn a_shell_command_runs_under_a_proxy_and_passes_its_exit_code_on() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "--", "sh", "-c", "echo EXEC-$((40+2)); exit 3"])
        .env("TTX_SPOOL", &spool)
        .env("TTX_SOCKET", tmp.path().join("none.sock"))
        .stdin(Stdio::null())
        .output()
        .expect("run ttx shell");
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stdout).contains("EXEC-42"));
    assert!(spool.exists(), "an owned recording");
}

#[test]
fn a_command_on_pipes_runs_inside_a_private_terminal_unrecorded() {
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["exec", "sh", "-c", "echo ran"])
        .env("TTX_PRIVATE", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run ttx exec");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ran\n");
    let note = String::from_utf8_lossy(&out.stderr);
    assert!(
        note.contains("not recorded: this is a private terminal"),
        "{note}"
    );
}
