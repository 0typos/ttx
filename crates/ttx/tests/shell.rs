//! `ttx shell` end to end with a piped stdin: the command runs on a fresh
//! pty, its exit code comes back, and the spool holds the recording.

use std::io::Write;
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
    let mut child = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(["shell", "sh", "-c", "tty; read x; echo got $x; exit 3"])
        .env("TTX_SPOOL", spool.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"ls\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(3));
    let shown = String::from_utf8_lossy(&out.stdout);
    assert!(shown.contains("/dev/pts/"), "{shown}");
    assert!(shown.contains("got ls"), "{shown}");

    let frames = spooled(spool.path());
    let Some(Body::Terminal(t)) = &frames[0].body else {
        panic!("terminal frame first: {:?}", frames[0]);
    };
    assert!(t.proxy_pid != 0);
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
            Some(Body::Output(o)) => Some(o.data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(output, out.stdout, "the recording is what was shown");
    let Some(Body::Exit(e)) = &frames.last().expect("frames").body else {
        panic!("exit frame last");
    };
    assert_eq!(e.exit_code, 0x300);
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
