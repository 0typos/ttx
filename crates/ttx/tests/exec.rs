//! `ttx exec` with stdout piped: the command runs on pipes, not a pty, so what it writes
//! arrives byte for byte on the stream it wrote it to, and its exit code, or 128 plus the
//! signal that ended it, comes back. No daemon: the not-recorded line is expected.

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn exec(socket: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .arg("exec")
        .env("TTX_SOCKET", socket)
        .env_remove("TTX_PRIVATE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(args: &[&str]) -> Output {
    let tmp = tempfile::tempdir().expect("tempdir");
    exec(&tmp.path().join("none.sock"))
        .args(args)
        .output()
        .expect("run ttx exec")
}

#[test]
fn piped_output_keeps_its_streams_apart_and_the_exit_code_comes_back() {
    let out = run(&["sh", "-c", "echo out; echo err >&2; exit 3"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "out\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let (note, rest) = stderr.split_once('\n').expect("a note, then the command's");
    assert!(note.contains("not recorded"), "{stderr}");
    assert_eq!(rest, "err\n");
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn a_command_killed_by_a_signal_leaves_with_128_plus_it() {
    let out = run(&["sh", "-c", "kill -TERM $$"]);
    assert_eq!(out.status.code(), Some(128 + libc::SIGTERM));
}

#[test]
fn a_command_that_is_not_there_leaves_with_127() {
    let out = run(&["/nonexistent/ttx-exec-test"]);
    assert_eq!(out.status.code(), Some(127));
}

#[test]
fn a_signal_to_ttx_exec_reaches_the_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut child = exec(&tmp.path().join("none.sock"))
        .args(["sh", "-c", "echo ready; exec sleep 30"])
        .spawn()
        .expect("spawn ttx exec");
    let mut ready = String::new();
    BufReader::new(child.stdout.as_mut().expect("stdout"))
        .read_line(&mut ready)
        .expect("read");
    assert_eq!(ready, "ready\n");
    let started = Instant::now();
    let pid = libc::pid_t::try_from(child.id()).expect("pid");
    // SAFETY: signalling our own child, which has not been reaped.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
    let status = child.wait().expect("wait");
    assert_eq!(status.code(), Some(128 + libc::SIGINT));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the command ran on"
    );
}
