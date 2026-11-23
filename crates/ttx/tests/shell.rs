//! `ttx shell` end to end with a piped stdin: the command runs on a fresh
//! pty, its exit code comes back, and the spool holds the recording.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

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
        .args([
            "shell",
            "sh",
            "-c",
            r#"
                test -z "${TTX_GRANT+x}" || exit 8
                test -n "$TTX_TERMINAL" && test "$TTX_TERMINAL" != stale || exit 9
                printf 'terminal=%s\n' "$TTX_TERMINAL"
                tty
                read -r x
                printf 'got %s\n' "$x"
                exit 3
            "#,
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TTX_SPOOL", spool.path())
        .env("TTX_SOCKET", spool.path().join("absent.sock"))
        .env("TTX_REVIEW_SETTING", "synthetic setting")
        .env("TTX_REVIEW_TOKEN", "synthetic secret")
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
            .any(|line| line.starts_with("TTX_GRANT="))
    );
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

#[test]
fn a_label_is_validated_before_the_command_starts() {
    let spool = tempfile::tempdir().expect("spool");
    let run = |label| {
        Command::new(env!("CARGO_BIN_EXE_ttx"))
            .args([
                "shell",
                "--label",
                label,
                "/bin/sh",
                "-c",
                "printf 'labelled output\\n'; exit 7",
            ])
            .env("TTX_SPOOL", spool.path())
            .env("TTX_SOCKET", spool.path().join("absent.sock"))
            .stdin(Stdio::null())
            .output()
            .expect("run labelled shell")
    };
    let refused = run("--agent");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("usage: ttx shell --label"));
    assert!(refused.stdout.is_empty());
    assert!(std::fs::read_dir(spool.path()).unwrap().next().is_none());

    let ran = run("test recording");
    assert_eq!(ran.status.code(), Some(7));
    assert_eq!(ran.stdout, b"labelled output\r\n");
}

#[test]
fn a_spool_open_failure_prevents_the_command_from_starting() {
    let fixture = tempfile::tempdir().expect("fixture directory");
    let spool = fixture.path().join("spool");
    std::fs::write(&spool, b"this is a file").expect("block the spool directory");
    let marker = fixture.path().join("started");
    let output = Command::new(env!("CARGO_BIN_EXE_ttx"))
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
