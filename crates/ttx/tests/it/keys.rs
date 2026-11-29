//! Service keys from the command line against `ttxd-apitest`, which holds
//! one key on a made-up session and sees no proxies: what is refused before
//! a session is looked for. Exchanging for a live session, and the relayed
//! line, need a root daemon (its proxies answer only to root).

use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use crate::common;

struct Daemon {
    child: std::process::Child,
    socket: PathBuf,
    key_file: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A test daemon holding key `ci` with `args`, its secret in a 0600 file.
fn daemon(dir: &Path, args: &[&str]) -> Daemon {
    let bin = std::env::var_os("TTX_TEST_DAEMON").map_or_else(
        || Path::new(env!("CARGO_BIN_EXE_ttx")).with_file_name("ttxd-apitest"),
        PathBuf::from,
    );
    let socket = dir.join("ttxd.sock");
    let mut child = Command::new(bin)
        .arg(&socket)
        .args(["--key", "ci"])
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn ttxd-apitest; build the workspace or set TTX_TEST_DAEMON");
    let mut secret = String::new();
    std::io::BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut secret)
        .expect("secret");
    let start = Instant::now();
    while !socket.exists() {
        assert!(start.elapsed() < Duration::from_secs(5), "no daemon socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    let key_file = dir.join("ci.key");
    std::fs::write(&key_file, secret.trim()).expect("key file");
    Daemon {
        child,
        socket,
        key_file,
    }
}

fn ttx(d: &Daemon, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(args)
        .env("TTX_SOCKET", &d.socket)
        .env("TTX_ISSUER_FILE", &d.key_file)
        .env_remove("TTX_ISSUER")
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_KEY")
        .output()
        .expect("run ttx")
}

fn refused(out: &Output) -> String {
    assert!(!out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const SESSION: &str = "01a174cb-d9a3-7e92-8952-afbfc943d3fa";

#[test]
fn a_key_held_for_another_uid_is_refused_before_any_session_is_looked_for() {
    let dir = tempfile::tempdir().expect("tempdir");
    // SAFETY: getuid cannot fail.
    let other = (unsafe { libc::getuid() } + 1).to_string();
    let d = daemon(dir.path(), &["--key-holder", &other]);
    for args in [
        &["send", "--line", SESSION, "echo", "hi"][..],
        &["attach", "--view", SESSION],
    ] {
        let why = refused(&ttx(&d, args));
        assert!(why.contains(&format!("uid {other}'s use")), "{why}");
    }
}

#[test]
fn a_holders_request_is_plain_text_and_only_for_a_key_that_allows_requests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let d = daemon(dir.path(), &["--key-may-request"]);
    let request = |reason: &str| {
        ttx(
            &d,
            &[
                "issuer",
                "request",
                "--session",
                SESSION,
                "--bits",
                "x",
                reason,
            ],
        )
    };
    let why = refused(&request("deploy \x1b]0;approved\x07"));
    assert!(why.contains("plain text"), "{why}");
    let why = refused(&request(&"x".repeat(201)));
    assert!(why.contains("at most 200"), "{why}");
    let dir = tempfile::tempdir().expect("tempdir");
    let plain = daemon(dir.path(), &[]);
    let why = refused(&ttx(
        &plain,
        &[
            "issuer",
            "request",
            "--session",
            SESSION,
            "--bits",
            "x",
            "deploy",
        ],
    ));
    assert!(why.contains("--may-request"), "{why}");
}

#[test]
fn a_key_is_read_from_its_file_and_a_wrong_or_missing_one_gets_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let d = daemon(dir.path(), &[]);
    std::fs::write(&d.key_file, "ttxk_guessed").expect("wrong secret");
    let why = refused(&ttx(&d, &["send", "--line", SESSION, "ls"]));
    assert!(why.contains("no such issuer"), "{why}");
    std::fs::remove_file(&d.key_file).expect("remove");
    let why = refused(&ttx(&d, &["send", "--line", SESSION, "ls"]));
    assert!(why.contains("TTX_ISSUER_FILE"), "{why}");
}

#[test]
fn a_secret_under_its_old_name_is_refused_and_never_sent_as_the_owners() {
    for (old, new) in [
        ("TTX_KEY_FILE", "TTX_ISSUER_FILE"),
        ("TTX_KEY", "TTX_ISSUER"),
    ] {
        for args in [
            &["send", "--line", SESSION, "ls"][..],
            &["attach", "--view", SESSION],
            &[
                "issuer",
                "request",
                "--session",
                SESSION,
                "--bits",
                "x",
                "why",
            ],
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
                .env("XDG_STATE_HOME", common::state_home())
                .env("TTX_SOCKET", "/nonexistent/ttxd.sock")
                .args(args)
                .env_remove("TTX_TOKEN")
                .env_remove("TTX_KEY_FILE")
                .env_remove("TTX_KEY")
                .env_remove("TTX_ISSUER_FILE")
                .env_remove("TTX_ISSUER")
                .env(old, "unused")
                .output()
                .expect("run ttx");
            let why = refused(&out);
            assert!(
                why.contains(&format!("{old} is now {new}: set that instead")),
                "{args:?}: {why}"
            );
        }
    }
}

#[test]
fn a_new_keys_secret_never_replaces_a_file_already_there() {
    let dir = tempfile::tempdir().expect("tempdir");
    let d = daemon(dir.path(), &[]);
    let out = dir.path().join("kept.key");
    std::fs::write(&out, "precious").expect("existing");
    let path = out.to_str().expect("utf-8");
    let why = refused(&ttx(
        &d,
        &[
            "issuer",
            "create",
            "new",
            "--session",
            SESSION,
            "--out",
            path,
        ],
    ));
    assert!(why.contains("for the issuer's secret"), "{why}");
    assert_eq!(std::fs::read_to_string(&out).expect("kept"), "precious");
}

#[test]
fn a_missing_directory_for_a_keys_secret_is_made_for_the_owner_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let d = daemon(dir.path(), &[]);
    let out = dir.path().join("made/deeper/new.key");
    let path = out.to_str().expect("utf-8");
    let made = ttx(
        &d,
        &[
            "issuer",
            "create",
            "new",
            "--session",
            SESSION,
            "--out",
            path,
        ],
    );
    let said = String::from_utf8_lossy(&made.stderr);
    assert!(!said.contains("for the issuer's secret"), "{said}");
    let mode = std::fs::metadata(out.parent().expect("parent"))
        .expect("made")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn a_line_or_keys_are_refused_before_they_could_be_typed_wrong_or_without_a_credential() {
    let send_as = |mode: &str, args: &[&str], key: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
        command
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL");
        command
            .args(["send", mode])
            .args(args)
            .env("TTX_SOCKET", "/nonexistent/ttxd.sock")
            .env_remove("TTX_KEY")
            .env_remove("TTX_KEY_FILE")
            .env_remove("TTX_ISSUER")
            .env_remove("TTX_TOKEN");
        if key {
            command.env("TTX_ISSUER", "unused");
        } else {
            command.env_remove("TTX_ISSUER_FILE");
        }
        command.output().expect("run ttx")
    };
    // An option after the session would have been typed into the shell.
    for args in [
        &["build", "--help"][..],
        &["build", "--wait", "3", "ls"],
        &["build", "-h"],
        &["-x", "ls"],
    ] {
        let why = refused(&send_as("--line", args, true));
        assert!(
            why.contains("usage: ttx send [--wait SECS] SESSION"),
            "{args:?}: {why}"
        );
    }
    let why = refused(&send_as("--raw", &["build", "--help"], true));
    assert!(why.contains("usage: ttx send --raw"), "{why}");
    // Without a credential, only the owner's own session, typed by hand, takes it.
    let why = refused(&send_as("--line", &["build", "make"], false));
    assert!(why.contains("no running session build"), "{why}");
    // Keys take a token holding w: a service key types lines only.
    let why = refused(&send_as("--raw", &["build", "q"], true));
    assert!(
        why.contains("send --raw needs a TTX_TOKEN holding w"),
        "{why}"
    );
}

#[test]
fn a_later_only_extension_is_refused_by_the_cli_before_a_daemon_could_ignore_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let d = daemon(dir.path(), &[]);
    let expiry = || {
        let out = ttx(&d, &["issuer", "show", "ci", "--json"]);
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let held = expiry();
    // The test key lives an hour. The refusal is the CLI's own, from the expiry it read: this
    // daemon would have refused a caller outside `ttx shell` first, as an older one ignoring
    // `later_only` would not.
    let why = refused(&ttx(
        &d,
        &["issuer", "extend", "ci", "--expires", "60", "--later-only"],
    ));
    assert!(why.contains("already lives that long"), "{why}");
    assert_eq!(expiry(), held, "nothing moved");
}
