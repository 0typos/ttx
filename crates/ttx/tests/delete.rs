//! `ttx store delete` removes nothing of its own until the daemon has removed
//! its copies: a refusal, or no daemon, leaves the spool and index as they were.
//! The daemon's side is tested in ttxd; the attested path needs root.

use std::process::{Command, Stdio};

#[allow(dead_code, reason = "each test binary uses part of the shared helpers")]
mod common;

#[test]
fn a_deletion_the_daemon_did_not_make_leaves_the_spool_alone() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let id = ttx_id::Id::now().to_string();
    std::fs::create_dir_all(spool.join(&id)).expect("mkdir");
    std::fs::write(spool.join(&id).join("a.seg"), b"kept").expect("write");
    let daemon = common::daemon(tmp.path(), "unused");
    for socket in [tmp.path().join("no-daemon.sock"), daemon.socket.clone()] {
        let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(["store", "delete", &id])
            .env("TTX_SOCKET", &socket)
            .env("TTX_SPOOL", &spool)
            .env("XDG_STATE_HOME", tmp.path())
            .stdin(Stdio::null())
            .output()
            .expect("run ttx store delete");
        assert_ne!(out.status.code(), Some(0), "{}", socket.display());
        assert!(spool.join(&id).join("a.seg").exists());
        assert!(!ttx_log::tombstone::is_tombstoned(&spool.join(&id)));
    }
}
