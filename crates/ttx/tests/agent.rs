//! An agent-owned terminal end to end: `ttx run` executes exact argv on it,
//! one at a time, and leaves with the command's exit code; the record links
//! the submission, the exec (exact argv), the output, and the exit.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

/// Start `ttx shell --agent` and wait for its socket; returns it with its id.
#[expect(
    clippy::zombie_processes,
    reason = "returned to the caller, which waits on it"
)]
fn agent(spool: &Path, runtime: &Path, stdout: Stdio) -> (Child, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(["shell", "--agent"])
        .env("TTX_SPOOL", spool)
        .env("XDG_RUNTIME_DIR", runtime)
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let start = Instant::now();
    loop {
        if let Some(e) = std::fs::read_dir(spool).ok().and_then(|mut d| d.next()) {
            let id = e.expect("entry").file_name().into_string().expect("utf-8");
            if runtime.join("ttx").join(format!("{id}.sock")).exists() {
                return (child, id);
            }
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("no agent socket");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn run_in(runtime: &Path, dir: &Path, id: &str, argv: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(["run", "--principal", "agent-9", id, "--"])
        .args(argv)
        .current_dir(dir)
        .env("XDG_RUNTIME_DIR", runtime)
        .output()
        .expect("ttx run")
}

#[test]
fn run_executes_exact_argv_and_returns_the_exit_code() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let work = tmp.path().join("work");
    std::fs::create_dir(&work).expect("mkdir");
    let (agent, id) = agent(&spool, &runtime, Stdio::piped());
    let run = |argv: &[&str]| run_in(&runtime, tmp.path(), &id, argv);

    // Exact argv: no shell between, so `$((1+1))` stays as typed; and the
    // agent's pty is the command's controlling terminal.
    let out = run(&[
        "sh",
        "-c",
        "echo \"arg=$1\"; : </dev/tty && echo ctty-ok; exit 3",
        "x",
        "$((1+1))",
    ]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(run(&["/bin/true"]).status.code(), Some(0));

    let missing = run(&["no-such-program-xyz"]);
    assert_eq!(missing.status.code(), Some(127));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("not found"));
    let privacy = run(&["ttx", "untrack"]);
    assert_eq!(privacy.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&privacy.stderr).contains("privacy"));

    // A relative program runs from the caller's directory, not the proxy's.
    std::fs::write(work.join("x.sh"), "#!/bin/sh\npwd\nexit 5\n").expect("write");
    Command::new("chmod")
        .arg("+x")
        .arg(work.join("x.sh"))
        .status()
        .expect("chmod");
    let rel = run_in(&runtime, &work, &id, &["./x.sh"]);
    assert_eq!(
        rel.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&rel.stderr)
    );
    // A signal is reported as a shell reports it.
    assert_eq!(run(&["sh", "-c", "kill -TERM $$"]).status.code(), Some(143));

    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    let shown = agent.wait_with_output().expect("wait").stdout;
    let shown = String::from_utf8_lossy(&shown);
    assert!(shown.contains("arg=$((1+1))"), "{shown}");
    assert!(shown.contains("ctty-ok"), "{shown}");
    assert!(shown.contains(work.to_str().expect("utf-8")), "{shown}");

    let mut kinds = Vec::new();
    for e in std::fs::read_dir(spool.join(&id)).expect("spool dir") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "seg") {
            for f in Reader::open(&p).expect("open").map_while(Result::ok) {
                match ttx_frame::decode(&f).expect("frame").body {
                    Some(Body::Input(i)) if i.source == i32::from(v1::Source::Queue) => {
                        kinds.push(format!("submit {}", i.principal));
                    }
                    Some(Body::Exec(e)) => {
                        kinds.push(format!("exec {:?}", e.argv));
                    }
                    Some(Body::Output(o)) if String::from_utf8_lossy(&o.data).contains("arg=") => {
                        kinds.push("output arg=".into());
                    }
                    Some(Body::Exit(e)) => kinds.push(format!("exit {:#x}", e.exit_code)),
                    _ => {}
                }
            }
        }
    }
    // Indexed, each run is an exact command of its principal with its exit.
    let db = tmp.path().join("i.sqlite");
    let index = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .arg("index")
        .arg("--db")
        .arg(&db)
        .arg(&spool)
        .output()
        .expect("index");
    assert!(index.status.success());
    let commands = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .arg("commands")
        .arg("--db")
        .arg(&db)
        .output()
        .expect("commands");
    let commands = String::from_utf8_lossy(&commands.stdout);
    assert!(
        commands.lines().any(|l| l.contains("     3  exec-argv")
            && l.contains("[agent-9]")
            && l.contains("sh -c")),
        "{commands}"
    );
    let script = "echo \"arg=$1\"; : </dev/tty && echo ctty-ok; exit 3";
    assert_eq!(
        kinds[..6],
        [
            "submit agent-9".to_owned(),
            format!("exec {:?}", ["sh", "-c", script, "x", "$((1+1))"]),
            "output arg=".to_owned(),
            "exit 0x300".to_owned(),
            "submit agent-9".to_owned(),
            format!("exec {:?}", ["/bin/true"]),
        ]
    );
}

#[test]
fn a_command_that_ignores_the_hangup_does_not_keep_the_terminal_open() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let (mut agent, id) = agent(&spool, &runtime, Stdio::null());
    let mut client = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(["run", &id, "--", "sh", "-c", "trap '' HUP; sleep 600"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::null())
        .spawn()
        .expect("ttx run");
    std::thread::sleep(Duration::from_millis(300));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    let start = Instant::now();
    while agent.try_wait().expect("try_wait").is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "proxy hung on a HUP-proof command"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // The waiting client got its answer: killed by the proxy.
    assert_eq!(
        client.wait().expect("client").code(),
        Some(128 + libc::SIGKILL)
    );
}

#[test]
fn env_overrides_apply_and_the_last_value_wins() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let (agent, id) = agent(&spool, &runtime, Stdio::piped());
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args([
            "run",
            "--env",
            "GREETING=hi",
            "--env",
            "GREETING=hej",
            &id,
            "--",
        ])
        .args(["sh", "-c", "echo \"[$GREETING]\""])
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .expect("ttx run");
    assert_eq!(out.status.code(), Some(0));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    let shown = agent.wait_with_output().expect("wait").stdout;
    assert!(String::from_utf8_lossy(&shown).contains("[hej]"));
}

#[test]
fn a_run_that_goes_away_cancels_its_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let (mut agent, id) = agent(&spool, &runtime, Stdio::null());
    let mut client = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(["run", &id, "--", "sleep", "600"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .spawn()
        .expect("ttx run");
    // Wait until the command is recorded as started, then drop the client.
    let started = Instant::now();
    while !exits_and_execs(&spool.join(&id))
        .iter()
        .any(|k| k == "exec sleep")
    {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "sleep never started"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    client.kill().expect("kill client");
    client.wait().expect("reap client");
    let start = Instant::now();
    let next = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(["run", "--wait", "5", &id, "--", "/bin/true"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .expect("ttx run");
    assert_eq!(next.status.code(), Some(0));
    assert!(start.elapsed() < Duration::from_secs(3));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    agent.wait().expect("wait");
    let kinds = exits_and_execs(&spool.join(&id));
    // sleep ended by the hangup (wait status 1 = SIGHUP).
    assert!(kinds.contains(&"exit sleep 0x1".to_owned()), "{kinds:?}");
}

/// "exec <comm>" and "exit <comm> <status>" for every exec and exit frame.
fn exits_and_execs(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "seg") {
            // A live segment's header may still be in the writer's buffer.
            let Ok(reader) = Reader::open(&p) else {
                continue;
            };
            for f in reader.map_while(Result::ok) {
                match ttx_frame::decode(&f).map(|f| f.body) {
                    Ok(Some(Body::Exec(e))) => {
                        out.push(format!(
                            "exec {}",
                            e.process.map(|p| p.comm).unwrap_or_default()
                        ));
                    }
                    Ok(Some(Body::Exit(e))) => out.push(format!(
                        "exit {} {:#x}",
                        e.process.map(|p| p.comm).unwrap_or_default(),
                        e.exit_code
                    )),
                    _ => {}
                }
            }
        }
    }
    out
}
