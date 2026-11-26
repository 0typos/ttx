//! `ttx status` against a live daemon and a missing one: the README's install check
//! relies on its exit code.

use std::process::{Command, Output, Stdio};

#[expect(dead_code, reason = "each test binary uses part of the shared helpers")]
mod common;

fn status(socket: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["status", "--json"])
        .env("TTX_SOCKET", socket)
        .stdin(Stdio::null())
        .output()
        .expect("run ttx status")
}

#[test]
fn a_live_daemon_reads_as_up_and_exits_zero() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let daemon = common::daemon(tmp.path(), "unused");
    let out = status(&daemon.socket);
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(json["daemon"]["up"], true, "{json}");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn a_missing_daemon_is_reported_then_exits_one() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = status(&tmp.path().join("none.sock"));
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(json["daemon"]["up"], false, "{json}");
    assert!(
        json["daemon"]["error"]
            .as_str()
            .is_some_and(|e| e.starts_with("not reachable at ")),
        "{json}"
    );
    assert_eq!(out.status.code(), Some(1));
}
