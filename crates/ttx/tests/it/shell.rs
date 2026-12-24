//! `ttx shell` end to end with a piped stdin: the command runs on a fresh
//! pty, its exit code comes back, and the spool holds the recording.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

use crate::common;

fn spooled(dir: &std::path::Path) -> Vec<v1::Frame> {
    let terminals: Vec<_> = std::fs::read_dir(dir).expect("spool").collect();
    assert_eq!(terminals.len(), 1, "one owned terminal");
    let terminal = terminals
        .into_iter()
        .next()
        .expect("one")
        .expect("entry")
        .path();
    let mut segs: Vec<_> = std::fs::read_dir(terminal)
        .expect("terminal dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segs.sort();
    segs.iter()
        .flat_map(|p| Reader::open(p).expect("open"))
        .map(|f| ttx_frame::decode(&f.expect("frame")).expect("decode"))
        .collect()
}

#[test]
fn a_command_runs_on_its_own_pty_and_is_recorded() {
    let spool = tempfile::tempdir().expect("tempdir");
    // Keep the lowest two available PTY indices in use for the fixture.
    let _reserved_ptys = [
        std::fs::File::open("/dev/ptmx").expect("reserve a PTY index"),
        std::fs::File::open("/dev/ptmx").expect("reserve another PTY index"),
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "shell",
            "sh",
            "-c",
            r#"
                test -z "${TTX_TOKEN+x}${TTX_GRANT+x}" || exit 8
                test -n "$TTX_TERMINAL" && test "$TTX_TERMINAL" != stale || exit 9
                printf 'terminal=%s\n' "$TTX_TERMINAL"
                tty
                read -r x
                printf 'got %s\n' "$x"
                exit 3
            "#,
            "fixture",
            "--token=synthetic-secret",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TTX_SPOOL", spool.path())
        .env("TTX_SOCKET", spool.path().join("absent.sock"))
        .env("TTX_REVIEW_SETTING", "synthetic setting")
        .env("TTX_REVIEW_TOKEN", "synthetic secret")
        .env("TTX_TOKEN", "synthetic-token")
        .env("TTX_GRANT", "synthetic-grant")
        .env("TTX_TERMINAL", "stale")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    let proxy_pid = child.id();
    let stat = std::fs::read_to_string(format!("/proc/{proxy_pid}/stat")).expect("proxy status");
    let (_, fields) = stat.rsplit_once(") ").expect("process name and fields");
    let proxy_started: u64 = fields
        .split_ascii_whitespace()
        .nth(19)
        .expect("start ticks")
        .parse()
        .expect("start tick count");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"ls\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(3));
    let shown = String::from_utf8_lossy(&out.stdout);
    let pts_index: i32 = shown
        .lines()
        .find_map(|line| line.strip_prefix("/dev/pts/"))
        .expect("child TTY")
        .parse()
        .expect("child PTY index");
    assert!(shown.contains("got ls"), "{shown}");

    let frames = spooled(spool.path());
    let Some(Body::Terminal(t)) = &frames[0].body else {
        panic!("terminal frame first: {:?}", frames[0]);
    };
    assert_eq!(t.proxy_pid, proxy_pid);
    assert_eq!(t.proxy_start, proxy_started);
    assert_eq!(t.tty.as_ref().expect("terminal reference").index, pts_index);
    let environment = frames
        .iter()
        .find_map(|frame| match &frame.body {
            Some(Body::Marker(marker)) if marker.kind == ttx_api::ENVIRONMENT => {
                Some(&marker.reason)
            }
            _ => None,
        })
        .expect("starting environment");
    assert!(
        environment
            .lines()
            .any(|line| line == "TTX_REVIEW_SETTING=synthetic setting")
    );
    assert!(
        environment
            .lines()
            .any(|line| line == "TTX_REVIEW_TOKEN=(hidden)")
    );
    assert!(!environment.contains("synthetic secret"));
    assert!(
        !environment
            .lines()
            .any(|line| line.starts_with("TTX_TOKEN=") || line.starts_with("TTX_GRANT="))
    );
    let given: Vec<&v1::Exec> = frames
        .iter()
        .filter_map(|frame| match &frame.body {
            Some(Body::Exec(given)) => Some(given),
            _ => None,
        })
        .collect();
    assert_eq!(given.len(), 1, "what it was given to run, once");
    assert_eq!(given[0].argv[..2], ["sh", "-c"]);
    assert!(given[0].argv[2].contains("printf 'got %s"), "{given:?}");
    assert_eq!(given[0].argv[3..], ["fixture", "--token=(hidden)"]);
    let here = std::env::current_dir().expect("directory");
    assert_eq!(given[0].cwd, here.to_string_lossy());
    let id = ttx_id::Id::from_bytes(t.id.as_slice().try_into().unwrap());
    let terminal_line = format!("terminal={id}");
    assert!(shown.lines().any(|line| line == terminal_line));
    assert!(!environment.lines().any(|line| line == "TTX_TERMINAL=stale"));
    let input: Vec<&v1::Input> = frames
        .iter()
        .filter_map(|f| match &f.body {
            Some(Body::Input(i)) => Some(i),
            _ => None,
        })
        .collect();
    assert_eq!(input.len(), 1);
    assert_eq!((input[0].len, input[0].enters), (3, 1));
    assert!(input[0].admitted.is_empty(), "input bytes are never stored");
    assert_eq!(input[0].source, i32::from(v1::Source::Keyboard));
    let output: Vec<u8> = frames
        .iter()
        .filter_map(|f| match &f.body {
            Some(Body::Output(o)) => {
                assert_eq!(usize::try_from(o.total).unwrap(), o.data.len());
                Some(o.data.clone())
            }
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(output, out.stdout, "the recording is what was shown");
    let Some(Body::Exit(e)) = &frames.last().expect("frames").body else {
        panic!("exit frame last");
    };
    assert_eq!(e.exit_code, 0x300);
    let process = e.process.as_ref().expect("exit process");
    assert_ne!(process.pid, 0);
    assert_eq!(process.pid, process.tgid);
    assert_eq!(process.comm, "sh");
}

#[test]
fn the_end_of_a_piped_stdin_ends_the_commands_input() {
    let spool = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "cat"])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"one\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(0));
    // The pty echoes the line and cat prints it.
    assert_eq!(out.stdout, b"one\r\none\r\n");
}

#[test]
fn a_slow_raw_terminal_receives_large_piped_input_in_order() {
    let spool = tempfile::tempdir().expect("spool");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "shell",
            "/bin/sh",
            "-c",
            "stty raw -echo && printf 'ready\\n' && sleep 0.1 && timeout 5 head -c 131072",
        ])
        .env("TTX_SPOOL", spool.path())
        .env("TTX_SOCKET", spool.path().join("absent.sock"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start proxy");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut ready = String::new();
    stdout.read_line(&mut ready).expect("read readiness");
    assert_eq!(ready, "ready\n");

    let expected: Vec<u8> = (0..=255).cycle().take(131_072).collect();
    let payload = expected.clone();
    let mut stdin = child.stdin.take().expect("stdin");
    let writer = std::thread::spawn(move || stdin.write_all(&payload));
    let mut output = Vec::new();
    stdout
        .read_to_end(&mut output)
        .expect("read relayed output");
    writer.join().expect("input writer").expect("write input");
    assert!(child.wait().expect("wait for proxy").success());
    assert_eq!(output, expected);
}

/// A `ttx` with its own runtime directory (the session registry) and spool, and no daemon.
fn ttx(fixture: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    command
        .env("TTX_SPOOL", fixture.join("spool"))
        .env("TTX_SOCKET", fixture.join("absent.sock"))
        .env("XDG_RUNTIME_DIR", fixture.join("runtime"));
    command
}

/// Start a session whose command prints `ready` once it is running.
fn session(fixture: &std::path::Path, args: &[&str]) -> std::process::Child {
    let mut child = ttx(fixture)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start session");
    let mut ready = String::new();
    BufReader::new(child.stdout.as_mut().expect("stdout"))
        .read_line(&mut ready)
        .expect("read readiness");
    assert_eq!(ready.trim_end(), "ready");
    child
}

/// `ttx shell list --json`, parsed.
fn listed(fixture: &std::path::Path) -> Vec<serde_json::Value> {
    let out = ttx(fixture)
        .args(["shell", "list", "--json"])
        .output()
        .expect("list");
    assert!(out.status.success(), "{out:?}");
    let list = common::contract::assert_printed(&out.stdout, "ttx.shell.list/1");
    list["items"].as_array().expect("items").clone()
}

fn stop(fixture: &std::path::Path, args: &[&str]) -> std::process::Output {
    ttx(fixture)
        .args(["shell", "stop"])
        .args(args)
        .output()
        .expect("stop")
}

/// The proxy's exit code, which it must reach soon after a stop is answered.
fn ended(mut child: std::process::Child) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return status.code();
        }
        assert!(Instant::now() < deadline, "the proxy outlived its stop");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn registry_is_empty(fixture: &std::path::Path) -> bool {
    std::fs::read_dir(fixture.join("runtime/ttx/sessions"))
        .expect("registry")
        .next()
        .is_none()
}

#[test]
fn a_name_is_checked_and_unique_before_the_command_starts() {
    let fixture = tempfile::tempdir().expect("fixture");
    let refused = ttx(fixture.path())
        .args(["shell", "--name", "-", "/bin/sh", "-c", "exit 7"])
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--name <NAME>"));
    assert!(!fixture.path().join("spool").exists());

    let first = session(
        fixture.path(),
        &[
            "shell",
            "--name",
            "build",
            "--",
            "sh",
            "-c",
            "echo ready; sleep 30",
        ],
    );
    let marker = fixture.path().join("second ran");
    let second = ttx(fixture.path())
        .args([
            "shell",
            "--name",
            "build",
            "/bin/sh",
            "-c",
            ": > \"$1\"",
            "sh",
        ])
        .arg(&marker)
        .stdin(Stdio::null())
        .output()
        .expect("second");
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("named build already"),
        "{second:?}"
    );
    assert!(!marker.exists(), "the duplicate's command never ran");
    assert!(stop(fixture.path(), &["build"]).status.success());
    assert_eq!(ended(first), Some(129));
}

#[test]
fn a_group_is_stopped_whole_only_once_confirmed_and_never_a_session_outside_it() {
    let fixture = tempfile::tempdir().expect("fixture");
    let start = |name: &str, group: &[&str]| {
        let mut args = vec!["shell", "--name", name];
        for g in group {
            args.extend(["--group", g]);
        }
        args.extend(["--", "sh", "-c", "echo ready; sleep 30"]);
        session(fixture.path(), &args)
    };
    let (a, b, other) = (
        start("a", &["ci"]),
        start("b", &["ci", "cd"]),
        start("other", &[]),
    );
    let names = |args: &[&str]| -> Vec<String> {
        let out = ttx(fixture.path())
            .args(["shell", "list", "--json"])
            .args(args)
            .output()
            .expect("list");
        assert!(out.status.success(), "{out:?}");
        let rows = common::contract::assert_printed(&out.stdout, "ttx.shell.list/1");
        let mut names: Vec<String> = rows["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|r| r["name"].as_str().expect("name").to_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&["--group", "ci"]), ["a", "b"]);
    assert_eq!(names(&["--group", "cd"]), ["b"]);
    assert_eq!(names(&[]), ["a", "b", "other"]);

    // From no terminal, nothing is asked: a group stop wants --yes, and lists what it would stop.
    let refused = stop(fixture.path(), &["@ci"]);
    assert!(!refused.status.success());
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        said.contains("add --yes") && said.contains(" a (uid") && said.contains(" b (uid"),
        "{said}"
    );
    assert!(!stop(fixture.path(), &["@nobody", "--yes"]).status.success());
    assert_eq!(names(&[]), ["a", "b", "other"], "nothing stopped");

    let stopped = stop(fixture.path(), &["--group", "ci", "--yes"]);
    assert!(stopped.status.success(), "{stopped:?}");
    let out = String::from_utf8_lossy(&stopped.stdout);
    assert!(
        out.contains("a: ended, exit 129") && out.contains("b: ended, exit 129"),
        "{out}"
    );
    assert_eq!((ended(a), ended(b)), (Some(129), Some(129)));
    assert_eq!(names(&[]), ["other"]);
    // A start of its id names it too.
    let id = listed(fixture.path())[0]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let stopped = stop(fixture.path(), &[&id[..8].to_ascii_lowercase()]);
    assert!(stopped.status.success(), "{stopped:?}");
    assert_eq!(ended(other), Some(129));
}

#[test]
fn a_shell_stopped_from_another_process_ends_as_if_its_terminal_closed() {
    let fixture = tempfile::tempdir().expect("fixture");
    let child = session(
        fixture.path(),
        &[
            "shell",
            "--name",
            "stopme",
            "--",
            "sh",
            "-c",
            "echo ready; sleep 30",
        ],
    );
    let proxy = child.id();
    let rows = listed(fixture.path());
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["name"], "stopme");
    assert_eq!(rows[0]["kind"], "shell");
    assert_eq!(rows[0]["proxy_pid"], proxy);
    assert!(
        rows[0]["pid"]
            .as_u64()
            .is_some_and(|p| p != u64::from(proxy))
    );
    let table = ttx(fixture.path())
        .args(["shell", "list"])
        .output()
        .expect("table");
    let table = String::from_utf8_lossy(&table.stdout);
    assert!(
        table
            .lines()
            .nth(1)
            .is_some_and(|row| row.starts_with("stopme ")),
        "{table}"
    );

    let stopped = stop(fixture.path(), &["stopme"]);
    assert!(stopped.status.success(), "{stopped:?}");
    assert_eq!(
        String::from_utf8_lossy(&stopped.stdout),
        "stopme: ended, exit 129\n"
    );
    // Like a closed terminal: the shell died of the hangup, and the proxy leaves as it did.
    assert_eq!(ended(child), Some(129));
    assert!(
        registry_is_empty(fixture.path()),
        "the entry went with the session"
    );
    assert!(listed(fixture.path()).is_empty());

    let frames = spooled(&fixture.path().join("spool"));
    assert!(frames.iter().any(|f| matches!(&f.body,
        Some(Body::Marker(m)) if m.kind == "stopped" && m.uid == unsafe { libc::getuid() })));
    let Some(Body::Exit(e)) = &frames.last().expect("frames").body else {
        panic!("exit frame last");
    };
    assert_eq!(e.exit_code, libc::SIGHUP, "killed by the hangup");
    assert_eq!(stop(fixture.path(), &["stopme"]).status.code(), Some(1));
}

#[test]
fn a_forced_stop_kills_a_command_that_ignores_the_hangup() {
    let fixture = tempfile::tempdir().expect("fixture");
    let child = session(
        fixture.path(),
        &[
            "shell",
            "--",
            "sh",
            "-c",
            "trap '' HUP; echo ready; sleep 30",
        ],
    );
    let id = listed(fixture.path())[0]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let stopped = stop(fixture.path(), &["--force", "--now", &id]);
    assert!(stopped.status.success(), "{stopped:?}");
    assert_eq!(
        String::from_utf8_lossy(&stopped.stdout),
        format!("{id}: ended, exit 137\n")
    );
    assert_eq!(ended(child), Some(137));
}

#[test]
fn a_stop_without_force_leaves_a_command_that_ignores_the_hangup_running() {
    let fixture = tempfile::tempdir().expect("fixture");
    let child = session(
        fixture.path(),
        &[
            "shell",
            "--name",
            "stubborn",
            "--",
            "sh",
            "-c",
            "trap '' HUP; echo ready; sleep 30",
        ],
    );
    let started = Instant::now();
    let refused = stop(fixture.path(), &["stubborn"]);
    assert!(started.elapsed() >= Duration::from_secs(4), "it waited");
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--force kills it"),
        "{refused:?}"
    );
    assert_eq!(listed(fixture.path()).len(), 1, "still running");
    assert!(
        stop(fixture.path(), &["--force", "--now", "stubborn"])
            .status
            .success()
    );
    assert_eq!(ended(child), Some(137));
}

#[test]
fn an_agent_terminal_is_listed_as_one_and_stopped_by_its_owner() {
    let fixture = tempfile::tempdir().expect("fixture");
    let child = ttx(fixture.path())
        .args(["shell", "--agent"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("agent");
    let deadline = Instant::now() + Duration::from_secs(5);
    let row = loop {
        if let Some(row) = listed(fixture.path()).pop() {
            break row;
        }
        assert!(
            Instant::now() < deadline,
            "the agent terminal was never listed"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(row["kind"], "agent");
    assert_eq!(row["pid"], serde_json::Value::Null);
    let id = row["id"].as_str().expect("id");
    let stopped = stop(fixture.path(), &[id]);
    assert!(stopped.status.success(), "{stopped:?}");
    assert_eq!(ended(child), Some(0));
    assert!(registry_is_empty(fixture.path()));
}

#[test]
fn a_spool_open_failure_prevents_the_command_from_starting() {
    let fixture = tempfile::tempdir().expect("fixture directory");
    let spool = fixture.path().join("spool");
    std::fs::write(&spool, b"this is a file").expect("block the spool directory");
    let marker = fixture.path().join("started");
    let output = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "/bin/sh", "-c", ": > \"$1\"", "sh"])
        .arg(&marker)
        .env("TTX_SPOOL", &spool)
        .env("TTX_SOCKET", fixture.path().join("absent.sock"))
        .stdin(Stdio::null())
        .output()
        .expect("start the proxy");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("open spool"));
    assert!(!marker.exists());
}

#[test]
fn a_command_can_reopen_its_terminal_and_keep_its_exit_status() {
    let spool = tempfile::tempdir().expect("spool");
    let output = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "shell",
            "/bin/sh",
            "-c",
            "exec 0<&- 1>&- 2>&-; sleep 0.1; printf 'reopened\\n' >/dev/tty || exit 8; exit 7",
        ])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::null())
        .output()
        .expect("run a command that closes its terminal");
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, b"reopened\r\n");
    let frames = spooled(spool.path());
    let recorded: Vec<u8> = frames
        .iter()
        .filter_map(|frame| match &frame.body {
            Some(Body::Output(output)) => Some(output.data.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    assert_eq!(recorded, output.stdout);
    let Some(Body::Exit(exit)) = &frames.last().expect("recording frames").body else {
        panic!("exit frame last");
    };
    assert_eq!(exit.exit_code, 0x700);
}

#[test]
fn the_proxy_can_still_hang_up_a_command_after_its_pty_closes() {
    let spool = tempfile::tempdir().expect("spool");
    let ready = tempfile::tempdir().expect("readiness directory");
    let marker = ready.path().join("closed");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "shell",
            "/bin/sh",
            "-c",
            "exec 0<&- 1>&- 2>&-; : > \"$1\"; exec /bin/sleep 300",
            "sh",
        ])
        .arg(&marker)
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let start = Instant::now();
    while !marker.exists() {
        if start.elapsed() >= Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the command never closed its terminal");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // SAFETY: signaling the fixture's own live child.
    let pid = i32::try_from(child.id()).expect("pid");
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll proxy") {
            break status;
        }
        if start.elapsed() >= Duration::from_secs(5) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the proxy did not forward the hangup");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGHUP));
}

fn spool_bytes(dir: &std::path::Path) -> Vec<u8> {
    let mut all = Vec::new();
    for t in std::fs::read_dir(dir).expect("spool") {
        for f in std::fs::read_dir(t.expect("entry").path()).expect("terminal") {
            all.extend(std::fs::read(f.expect("entry").path()).expect("read"));
        }
    }
    all
}

#[test]
fn a_password_typed_ahead_of_a_no_echo_read_is_not_stored() {
    let spool = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
.env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "shell",
            "sh",
            "-c",
            // Echo off and non-canonical, as readline leaves the tty at a
            // prompt, while the keys arrive; then a canonical no-echo read.
            "stty -echo -icanon min 0; echo ready; sleep 1; stty icanon; read x; stty echo; echo len=${#x}",
        ])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdout = child.stdout.take().expect("stdout");
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("ready") {
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut stdout, &mut buf).expect("read");
        assert!(n > 0, "command ended early");
        seen.extend_from_slice(&buf[..n]);
    }
    // Typeahead the proxy cannot classify: no prompt is canonical yet.
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"hunter2\n")
        .expect("write");
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut stdout, &mut rest).expect("read");
    child.wait().expect("wait");
    assert!(String::from_utf8_lossy(&rest).contains("len=7"), "{rest:?}");
    let stored = spool_bytes(spool.path());
    assert!(
        !stored.windows(7).any(|w| w == b"hunter2"),
        "the secret reached the spool"
    );
}

#[test]
fn a_closed_stdout_hangs_the_command_up_instead_of_hanging() {
    let spool = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "yes"])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    // Read a little, then close our end, as `| head -c 5` would.
    let mut out = child.stdout.take().expect("stdout");
    let mut buf = [0u8; 5];
    std::io::Read::read_exact(&mut out, &mut buf).expect("read");
    drop(out);
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "proxy hung");
        std::thread::sleep(Duration::from_millis(20));
    };
    // yes dies of the hangup.
    assert_eq!(status.code(), Some(128 + libc::SIGHUP));
}

#[test]
fn sigterm_to_the_proxy_hangs_up_the_command_and_closes_the_recording() {
    let spool = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "sleep", "300"])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    std::thread::sleep(Duration::from_millis(300));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(child.id()).expect("pid"), libc::SIGTERM) };
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().expect("try_wait") {
            break s;
        }
        assert!(start.elapsed() < Duration::from_secs(5), "proxy hung");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(128 + libc::SIGHUP));
    let frames = spooled(spool.path());
    let Some(Body::Exit(e)) = &frames.last().expect("frames").body else {
        panic!("exit frame last");
    };
    assert_eq!(e.exit_code & 0x7f, libc::SIGHUP);
    assert_eq!(e.process.as_ref().map(|p| p.comm.as_str()), Some("sleep"));
}

#[test]
fn an_interactive_shell_on_a_piped_stdin_exits_at_its_end() {
    let spool = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "bash", "--norc", "--noprofile", "-i"])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"echo hi\n")
        .expect("write");
    let start = Instant::now();
    while child.try_wait().expect("try_wait").is_none() {
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            panic!("bash never saw the end of input");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
