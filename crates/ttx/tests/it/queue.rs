//! The owned terminal's submission queue end to end: a bash whose prompt
//! carries OSC 133 marks runs under `ttx shell`; `ttx send --line` types a line
//! when the prompt is clear and is refused while another program holds the
//! foreground; the spool records the injection with its source.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

use crate::common;

fn submit(runtime: &std::path::Path, d: &common::Daemon, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["send", "--line"])
        .args(args)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("TTX_SOCKET", &d.socket)
        .env("TTX_TOKEN", &d.token)
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_ISSUER_FILE")
        .env_remove("TTX_KEY")
        .env_remove("TTX_ISSUER")
        .output()
        .expect("run ttx send --line")
}

#[test]
fn a_queued_line_is_typed_at_a_clear_prompt_and_refused_over_another_program() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    // `w` too: `send --raw` types keys with it.
    let daemon = common::daemon_for(tmp.path(), "agent-7", 3600, "rwx");
    let mut shell = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "bash", "--norc", "--noprofile", "-i"])
        .env("TTX_SPOOL", &spool)
        .env("TTX_SOCKET", &daemon.socket)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("PS1", "\\[\\e]133;A\\a\\]$ \\[\\e]133;B\\a\\]")
        .env("PS0", "\\e]133;C\\a")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut out = shell.stdout.take().expect("stdout");
    let reader = std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = out.read_to_end(&mut all);
        all
    });

    // The terminal's id is its spool directory's name.
    let start = Instant::now();
    let id = loop {
        if let Some(e) = std::fs::read_dir(&spool).ok().and_then(|mut d| d.next()) {
            let id = e.expect("entry").file_name().into_string().expect("utf-8");
            if runtime.join("ttx").join(format!("{id}.sock")).exists() {
                break id;
            }
        }
        assert!(start.elapsed() < Duration::from_secs(5), "no queue socket");
        std::thread::sleep(Duration::from_millis(20));
    };
    std::thread::sleep(Duration::from_millis(500));

    let typed = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        // The start of the id, lowercased: `send --line` resolves it as a name or prefix.
        .args([
            "send",
            "--line",
            "--json",
            &id[..10].to_lowercase(),
            "echo queued-$((6*7))",
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_ISSUER_FILE")
        .env_remove("TTX_KEY")
        .env_remove("TTX_ISSUER")
        .output()
        .expect("run ttx send --line");
    assert!(
        typed.status.success(),
        "{}",
        String::from_utf8_lossy(&typed.stderr)
    );
    // What was handed over, the prefix resolved to the whole id.
    let sent = common::contract::assert_printed(&typed.stdout, "ttx.send/2");
    assert_eq!(sent["mode"], "line");
    assert_eq!(sent["target"], id.as_str());
    assert_eq!(sent["bytes"], "echo queued-$((6*7))".len());
    assert_eq!(sent["via"], "token");
    // Raw keys, escapes and all, with the token's `w` bit.
    let raw = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["send", "--raw", "-j", &id, r"echo raw-$((2*3))\r"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_ISSUER_FILE")
        .env_remove("TTX_KEY")
        .env_remove("TTX_ISSUER")
        .output()
        .expect("run ttx send --raw");
    assert!(
        raw.status.success(),
        "{}",
        String::from_utf8_lossy(&raw.stderr)
    );
    let sent = common::contract::assert_printed(&raw.stdout, "ttx.send/2");
    assert_eq!(sent["mode"], "raw");
    // `\r` is one key.
    assert_eq!(sent["bytes"], r"echo raw-$((2*3))\r".len() - 1);
    let typed = submit(&runtime, &daemon, &[&id, "sleep 2"]);
    assert!(
        typed.status.success(),
        "{}",
        String::from_utf8_lossy(&typed.stderr)
    );
    std::thread::sleep(Duration::from_millis(500));
    let refused = submit(&runtime, &daemon, &["--wait", "0.2", &id, "echo never"]);
    assert!(!refused.status.success());
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(why.contains("the foreground is sleep"), "{why}");
    // No credential: the owner's own send, which this test, typed by no one, is not.
    let untyped = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["send", &id, "echo untyped"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env_remove("TTX_TOKEN")
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_ISSUER_FILE")
        .env_remove("TTX_KEY")
        .env_remove("TTX_ISSUER")
        .output()
        .expect("run ttx send");
    assert!(!untyped.status.success());
    let why = String::from_utf8_lossy(&untyped.stderr);
    assert!(why.contains("the owner's, on sudo's prompt"), "{why}");

    drop(shell.stdin.take());
    shell.wait().expect("wait");
    let shown = String::from_utf8_lossy(&reader.join().expect("reader")).into_owned();
    assert!(shown.contains("queued-42"), "{shown}");
    assert!(shown.contains("raw-6"), "{shown}");
    assert!(!shown.contains("never"), "{shown}");
    assert!(!shown.contains("untyped"), "{shown}");

    let dir = spool.join(&id);
    let mut queued = Vec::new();
    for e in std::fs::read_dir(&dir).expect("spool dir") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "seg") {
            for f in Reader::open(&p).expect("open") {
                let Ok(f) = f else { break };
                if let Ok(v1::Frame {
                    body: Some(Body::Input(i)),
                    ..
                }) = ttx_frame::decode(&f)
                    && i.source == i32::from(v1::Source::Queue)
                {
                    queued.push((i.principal, i.admitted));
                }
            }
        }
    }
    assert_eq!(queued.len(), 3);
    assert_eq!(
        queued[0].0,
        common::principal("agent-7"),
        "the grant names the principal"
    );
    assert_eq!(queued[0].1, b"echo queued-$((6*7))\r");
    assert_eq!(queued[1].1, b"echo raw-$((2*3))\r");

    // Indexed, the queued line is a command attributed to its principal.
    let db = tmp.path().join("i.sqlite");
    let ttx = |args: &[&std::ffi::OsStr]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(args)
            .output()
            .expect("ttx");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    ttx(&[
        "index".as_ref(),
        "build".as_ref(),
        "--db".as_ref(),
        db.as_os_str(),
        spool.as_os_str(),
    ]);
    let commands = ttx(&[
        "index".as_ref(),
        "commands".as_ref(),
        "--db".as_ref(),
        db.as_os_str(),
    ]);
    assert!(
        commands.lines().any(
            |l| l.contains(&format!("[{}]", common::principal("agent-7")))
                && l.ends_with("echo queued-$((6*7))")
        ),
        "{commands}"
    );
}
