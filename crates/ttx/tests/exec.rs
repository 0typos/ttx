//! `ttx exec` with stdout piped: the command runs on pipes, not a pty, so what it writes
//! arrives byte for byte on the stream it wrote it to, its exit code comes back, and the
//! signals a terminal or a timeout would send reach it. No daemon: the not-recorded line is
//! expected.

use std::io::{BufRead, BufReader};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

#[allow(dead_code, reason = "each test binary uses part of the shared helpers")]
mod common;

/// `ttx exec` with every signal it handles at its default, whatever this runner inherited,
/// except `ignore`, ignored as `nohup` would.
fn exec(socket: &std::path::Path, ignore: Option<libc::c_int>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    command
        .arg("exec")
        .env("TTX_SOCKET", socket)
        .env_remove("TTX_PRIVATE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: signal is async-signal-safe and allocates nothing.
    unsafe {
        command.pre_exec(move || {
            for signal in [
                libc::SIGINT,
                libc::SIGTERM,
                libc::SIGHUP,
                libc::SIGQUIT,
                libc::SIGTSTP,
            ] {
                libc::signal(signal, libc::SIG_DFL);
            }
            if let Some(signal) = ignore {
                libc::signal(signal, libc::SIG_IGN);
            }
            Ok(())
        });
    }
    command
}

fn run(args: &[&str]) -> Output {
    let tmp = tempfile::tempdir().expect("tempdir");
    exec(&tmp.path().join("none.sock"), None)
        .args(args)
        .output()
        .expect("run ttx exec")
}

/// `ttx exec` running a `sleep` that has printed its pid; returns both.
fn sleeping(ignore: Option<libc::c_int>) -> (Child, libc::pid_t) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mut child = exec(&tmp.path().join("none.sock"), ignore)
        .args(["sh", "-c", "echo $$; exec sleep 30"])
        .spawn()
        .expect("spawn ttx exec");
    let mut line = String::new();
    BufReader::new(child.stdout.as_mut().expect("stdout"))
        .read_line(&mut line)
        .expect("read");
    let command = line.trim().parse().expect("the command's pid");
    (child, command)
}

fn signal(pid: libc::pid_t, signal: libc::c_int) {
    // SAFETY: kill has no memory preconditions.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0, "signal {pid}");
}

fn pid(child: &Child) -> libc::pid_t {
    libc::pid_t::try_from(child.id()).expect("pid")
}

/// The process's state letter, or None once it is gone.
fn state(pid: libc::pid_t) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

/// Wait up to five seconds for every process to be in a state `wanted` accepts.
fn until(pids: &[libc::pid_t], wanted: impl Fn(Option<char>) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pids.iter().all(|&p| wanted(state(p))) {
        let states: Vec<_> = pids.iter().map(|&p| state(p)).collect();
        assert!(Instant::now() < deadline, "states {states:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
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
fn a_command_killed_by_a_signal_no_one_passed_on_leaves_with_128_plus_it() {
    let out = run(&["sh", "-c", "kill -TERM $$"]);
    assert_eq!(out.status.code(), Some(128 + libc::SIGTERM));
}

#[test]
fn a_command_that_is_not_there_leaves_with_127() {
    let out = run(&["/nonexistent/ttx-exec-test"]);
    assert_eq!(out.status.code(), Some(127));
}

#[test]
fn a_signal_passed_on_kills_the_command_and_then_ttx_exec_with_it() {
    for sent in [libc::SIGTERM, libc::SIGINT] {
        let (mut child, _) = sleeping(None);
        let started = Instant::now();
        signal(pid(&child), sent);
        let status = child.wait().expect("wait");
        assert_eq!(status.signal(), Some(sent), "{status:?}");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the command ran on"
        );
    }
}

#[test]
fn a_signal_ignored_from_the_start_stays_ignored_for_the_command() {
    let (mut child, command) = sleeping(Some(libc::SIGHUP));
    signal(pid(&child), libc::SIGHUP);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "ttx exec hung up"
    );
    assert!(
        matches!(state(command), Some(s) if s != 'Z'),
        "the command hung up"
    );
    signal(pid(&child), libc::SIGTERM);
    child.wait().expect("wait");
}

#[test]
fn a_stop_stops_the_command_and_ttx_exec_and_a_continue_resumes_both() {
    let (mut child, command) = sleeping(None);
    let both = [pid(&child), command];
    signal(both[0], libc::SIGTSTP);
    until(&both, |s| s == Some('T'));
    signal(both[0], libc::SIGCONT);
    until(&both, |s| matches!(s, Some('S' | 'R')));
    signal(both[0], libc::SIGTERM);
    child.wait().expect("wait");
}

#[test]
fn a_killed_ttx_exec_takes_its_command_with_it() {
    let (mut child, command) = sleeping(None);
    signal(pid(&child), libc::SIGKILL);
    child.wait().expect("wait");
    until(&[command], |s| matches!(s, None | Some('Z')));
}
