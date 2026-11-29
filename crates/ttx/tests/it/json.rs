//! The `--json` contract (docs/api.md) from the outside: each promised command's one line
//! against `ttxd-apitest` (one token, one key, no terminals) or no daemon at all, its
//! failures as `ttx.error/1`, and `ttx exec --json`'s captured output.

use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::common;

use crate::common::contract::assert_printed;

/// `ttx ARGS` on `socket`, never the user's own state, spool, sudo or sessions.
fn ttx(socket: &Path, args: &[&str]) -> Output {
    command(socket, args).output().expect("run ttx")
}

/// [`ttx`], not yet run.
fn command(socket: &Path, args: &[&str]) -> Command {
    let runtime = socket.with_file_name("run");
    std::fs::create_dir_all(&runtime).expect("runtime dir");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", socket)
        .env("TTX_NO_SUDO", "1")
        .env_remove("TTX_SPOOL")
        .env_remove("TTX_TOKEN")
        .env_remove("TTX_KEY")
        .env_remove("TTX_ISSUER")
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_ISSUER_FILE")
        .env_remove("TTX_PRIVATE")
        .env_remove("TTX_TERMINAL")
        .args(args)
        .stdin(Stdio::null());
    command
}

/// A command that worked: its one object, as documented.
fn printed(out: &Output, schema: &str) -> Value {
    assert!(
        out.status.success(),
        "{schema}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_printed(&out.stdout, schema)
}

/// A command that failed: `ttx.error/1` of `kind`, and its message on stderr too.
fn failed(out: &Output, kind: &str) -> Value {
    assert!(!out.status.success(), "{out:?}");
    let error = assert_printed(&out.stdout, "ttx.error/1");
    assert_eq!(error["error"]["kind"], kind, "{error}");
    let message = error["error"]["message"].as_str().expect("message");
    // A usage error's details are on lines of their own there.
    let flat = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat(&String::from_utf8_lossy(&out.stderr)).contains(&flat(message)),
        "stderr says it too: {out:?}"
    );
    error
}

#[test]
fn the_daemons_lists_are_wrapped_and_documented() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let daemon = common::daemon_with(tmp.path(), "agent", &["--key", "ci"]);
    let socket = &daemon.socket;

    for args in [&["list", "--json"][..], &["list", "--tree", "-j"]] {
        let list = printed(&ttx(socket, args), "ttx.list/1");
        assert!(
            list["items"].is_array() && list["runs"].is_array(),
            "{list}"
        );
    }
    let shells = printed(
        &ttx(socket, &["shell", "list", "--json"]),
        "ttx.shell.list/1",
    );
    assert_eq!(shells["items"], Value::Array(Vec::new()));

    let tokens = printed(
        &ttx(socket, &["token", "list", "--json"]),
        "ttx.token.list/1",
    );
    let [token] = tokens["items"].as_array().expect("items").as_slice() else {
        panic!("one token: {tokens}");
    };
    assert_eq!(token["principal"], common::principal("agent"));
    assert_eq!(token["bits"], "rx");
    assert_eq!(token["state"], "live");
    let id = token["id"].as_str().expect("id");
    for target in [id, "agent", &common::principal("agent")] {
        let shown = printed(
            &ttx(socket, &["token", "show", target, "--json"]),
            "ttx.token.show/1",
        );
        assert_eq!(shown["id"], id, "{target}");
    }
    failed(
        &ttx(socket, &["token", "show", "nobody", "-j"]),
        "not_found",
    );
    let text = ttx(socket, &["token", "show", "agent"]);
    assert!(
        String::from_utf8_lossy(&text.stdout).starts_with(&format!("token {id}\n")),
        "{text:?}"
    );

    let keys = printed(
        &ttx(socket, &["issuer", "list", "--json"]),
        "ttx.issuer.list/1",
    );
    let [key] = keys["items"].as_array().expect("items").as_slice() else {
        panic!("one key: {keys}");
    };
    assert_eq!(key["name"], "ci");
    assert_eq!(key["sessions"][0]["bits"], "rx");
    let shown = printed(
        &ttx(socket, &["issuer", "show", "ci", "-j"]),
        "ttx.issuer.show/1",
    );
    assert_eq!(shown["id"], key["id"]);
    failed(
        &ttx(socket, &["issuer", "show", "nobody", "--json"]),
        "not_found",
    );
}

#[test]
fn a_refusal_or_an_absent_daemon_is_a_ttx_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let daemon = common::daemon(tmp.path(), "unused");
    // SAFETY: geteuid cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        let error = failed(
            &ttx(&daemon.socket, &["store", "status", "--json"]),
            "denied",
        );
        assert!(
            error["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("root")),
            "{error}"
        );
    }
    let none = tmp.path().join("none.sock");
    for args in [
        &["list", "--json"][..],
        &["token", "list", "--json"],
        &["issuer", "list", "-j"],
    ] {
        failed(&ttx(&none, args), "unavailable");
    }
    // A usage error says what is missing, not only that something is.
    let usage = failed(&ttx(&none, &["token", "show", "-j"]), "usage");
    assert!(
        usage["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("<ID|NAME>")),
        "{usage}"
    );
    // No session of that name, so nothing is typed: refused before any daemon or proxy.
    let send = command(
        &none,
        &["send", "--line", "--json", "no-such-session", "ls"],
    )
    .env("TTX_TOKEN", "ttxg_not-a-token")
    .output()
    .expect("ttx send");
    failed(&send, "not_found");
}

#[test]
fn a_usage_error_under_json_is_a_ttx_error_and_help_stays_text() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let none = tmp.path().join("none.sock");
    let out = ttx(&none, &["list", "--json", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    let error = failed(&out, "usage");
    assert!(
        error["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("--bogus")),
        "{error}"
    );
    failed(&ttx(&none, &["exec", "--json", "--pty", "true"]), "usage");
    let help = ttx(&none, &["list", "--json", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
}

#[test]
fn status_reports_a_down_daemon_in_its_own_shape() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let daemon = common::daemon(tmp.path(), "unused");
    let up = printed(&ttx(&daemon.socket, &["status", "--json"]), "ttx.status/1");
    assert_eq!(up["daemon"]["up"], true);
    assert_eq!(up["daemon"]["error"], Value::Null);
    let down = ttx(&tmp.path().join("none.sock"), &["status", "-j"]);
    assert_eq!(down.status.code(), Some(1));
    let down = assert_printed(&down.stdout, "ttx.status/1");
    assert_eq!(down["daemon"]["up"], false);
    assert_eq!(down["capture"]["level"], Value::Null);
}

/// `ttx exec --json -- ARGV`, with no daemon: not recorded, said on stderr.
fn exec(argv: &[&str]) -> (Output, Value) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = ttx(
        &tmp.path().join("none.sock"),
        &[&["exec", "--json", "--"][..], argv].concat(),
    );
    let ran = assert_printed(&out.stdout, "ttx.exec/1");
    assert!(ran["started"].as_str() <= ran["ended"].as_str(), "{ran}");
    assert_eq!(ran["recording"], Value::Null, "no daemon records it");
    assert_eq!(ran["store"], Value::Null);
    assert_eq!(ran["session"], Value::Null);
    (out, ran)
}

#[test]
fn exec_json_says_the_exit_and_each_stream_apart() {
    let (out, ran) = exec(&["sh", "-c", "printf 'out\\n'; printf err >&2; exit 3"]);
    assert_eq!(out.status.code(), Some(3), "leaves as the command did");
    assert_eq!(ran["exit"], 3);
    assert_eq!(ran["signal"], Value::Null);
    assert_eq!(ran["stdout"], "out\n");
    assert_eq!(ran["stderr"], "err");
    assert_eq!(ran["stdout_truncated"], false);
    assert_eq!(ran["stderr_base64"], Value::Null);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("err\n") && stderr.contains("not recorded"),
        "{stderr}"
    );
}

#[test]
fn exec_json_names_the_signal_that_killed_the_command() {
    let (out, ran) = exec(&["sh", "-c", "kill -KILL $$"]);
    assert_eq!(ran["exit"], Value::Null);
    assert_eq!(ran["signal"], "SIGKILL");
    assert_eq!(out.status.code(), Some(128 + libc::SIGKILL));
}

#[test]
fn exec_json_gives_output_that_is_not_utf8_as_base64() {
    let (_, ran) = exec(&["sh", "-c", "printf '\\377\\376ok'; printf '\\300' >&2"]);
    assert_eq!(ran["stdout"], Value::Null);
    assert_eq!(ran["stdout_base64"], "//5vaw==");
    assert_eq!(ran["stderr"], Value::Null);
    assert_eq!(ran["stderr_base64"], "wA==");
}

#[test]
fn exec_json_keeps_a_mebibyte_of_each_stream() {
    let (out, ran) = exec(&[
        "sh",
        "-c",
        "head -c 1048577 /dev/zero | tr '\\0' a; head -c 1048576 /dev/zero | tr '\\0' b >&2",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let text = ran["stdout"].as_str().expect("text");
    assert_eq!(text.len(), 1 << 20);
    assert!(text.bytes().all(|b| b == b'a'));
    assert_eq!(ran["stdout_truncated"], true);
    assert_eq!(ran["stderr"].as_str().map(str::len), Some(1 << 20));
    assert_eq!(
        ran["stderr_truncated"], false,
        "exactly the cap is all of it"
    );
}

/// A pidfd for `pid`, which pins it against reuse.
fn pidfd(pid: u32) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(
        fd >= 0,
        "pidfd_open {pid}: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the fd is new and ours alone.
    unsafe { std::os::fd::OwnedFd::from_raw_fd(i32::try_from(fd).expect("fd")) }
}

/// Whether `fd` becomes readable within ten seconds: a pidfd when its process exits, a
/// FIFO when a writer has written.
fn ready(fd: &impl std::os::fd::AsRawFd) -> bool {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd, valid for the call.
    unsafe { libc::poll(&raw mut poll, 1, 10_000) == 1 }
}

/// SIGKILL for a process left behind by a test that failed early.
struct KillOnDrop(std::os::fd::OwnedFd);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: a signal through a pidfd reaches that process or none; it may be gone.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
        }
    }
}

#[test]
fn exec_json_still_passes_a_signal_on_while_a_background_writer_holds_its_pipes() {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = tempfile::tempdir().expect("tempdir");
    let fifo = tmp.path().join("pids");
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    // Non-blocking, so a command that never starts is a timeout and not a hang.
    let mut pids = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .expect("open fifo");
    // The shell's last act: the background sleep's pid and its own, in one write.
    let script = format!("sleep 60 & echo hi; echo \"$! $$\" > {}", fifo.display());
    let child = command(
        &tmp.path().join("none.sock"),
        &["exec", "--json", "--", "sh", "-c", &script],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .expect("run ttx");
    let ttx = KillOnDrop(pidfd(child.id()));
    assert!(ready(&pids), "the command never started");
    let mut line = String::new();
    pids.read_to_string(&mut line).ok();
    let (background, shell) = line
        .trim()
        .split_once(' ')
        .and_then(|(b, s)| Some((b.parse::<u32>().ok()?, s.parse::<u32>().ok()?)))
        .expect("two pids");
    let _sleep = KillOnDrop(pidfd(background));
    // The shell has gone (unreaped: ttx waits without reaping); only its background sleep
    // holds the pipes now.
    assert!(ready(&pidfd(shell)), "the shell did not exit");
    let (status, ran) = terminate(child, &ttx);
    assert_eq!(status.code(), Some(0), "the command itself exited 0");
    assert_eq!(ran["exit"], 0);
    assert_eq!(ran["stdout"], "hi\n");
    // The signal reached the group: the in-group sleep died of it, not of ttx ending.
    assert!(
        ready(&_sleep.0),
        "the forwarded signal never reached the background sleep"
    );
}

/// `ttx exec --json -- sh -c SCRIPT`, SCRIPT being `setsid sleep 60 & echo hi`, the two pids
/// reported, then `tail`; once the sleep leads a session of its own, where nothing `ttx exec`
/// passes on reaches it. Returns ttx, its pidfd, the sleep's pidfd and the shell's pid.
fn exec_beside_setsid(
    tmp: &Path,
    tail: &str,
) -> (std::process::Child, KillOnDrop, KillOnDrop, u32) {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt;
    let fifo = tmp.join("pids");
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let mut pids = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .expect("open fifo");
    // Not a group leader, so setsid(1) execs in place and `$!` is the sleep.
    let script = format!(
        "setsid sleep 60 & echo hi; echo \"$! $$\" > {}{tail}",
        fifo.display()
    );
    let child = command(
        &tmp.join("none.sock"),
        &["exec", "--json", "--", "sh", "-c", &script],
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .expect("run ttx");
    let ttx = KillOnDrop(pidfd(child.id()));
    assert!(ready(&pids), "the command never started");
    let mut line = String::new();
    pids.read_to_string(&mut line).ok();
    let (background, shell) = line
        .trim()
        .split_once(' ')
        .and_then(|(b, s)| Some((b.parse::<u32>().ok()?, s.parse::<u32>().ok()?)))
        .expect("two pids");
    let sleep = KillOnDrop(pidfd(background));
    // `$!` is known before the child has called setsid(); a signal to the group earlier
    // would still reach it.
    let leads = || {
        std::fs::read_to_string(format!("/proc/{background}/stat"))
            .ok()
            .and_then(|stat| {
                let session = stat.rsplit_once(')')?.1.split_whitespace().nth(3)?;
                session.parse::<u32>().ok()
            })
            == Some(background)
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !leads() {
        assert!(
            std::time::Instant::now() < deadline,
            "the sleep never left the group"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    (child, ttx, sleep, shell)
}

/// SIGTERM to `ttx`, and what it printed once it ended.
fn terminate(
    mut child: std::process::Child,
    ttx: &KillOnDrop,
) -> (std::process::ExitStatus, Value) {
    use std::io::Read as _;
    let pid = libc::pid_t::try_from(child.id()).expect("pid");
    // SAFETY: kill has no memory preconditions; the pid is our unreaped child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    assert!(ready(&ttx.0), "SIGTERM did not end `ttx exec --json`");
    let status = child.wait().expect("wait");
    let mut stdout = Vec::new();
    child
        .stdout
        .take()
        .expect("stdout")
        .read_to_end(&mut stdout)
        .expect("read");
    (status, assert_printed(&stdout, "ttx.exec/1"))
}

#[test]
fn exec_json_stops_waiting_on_a_signal_once_a_writer_out_of_its_group_holds_its_pipes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let (child, ttx, _sleep, shell) = exec_beside_setsid(tmp.path(), "");
    assert!(ready(&pidfd(shell)), "the shell did not exit");
    let (status, ran) = terminate(child, &ttx);
    assert_eq!(status.code(), Some(0), "the command itself exited 0");
    assert_eq!(ran["exit"], 0);
    assert_eq!(ran["stdout"], "hi\n");
    assert_eq!(ran["stdout_truncated"], true, "the sleep still held stdout");
}

#[test]
fn exec_json_stops_waiting_on_one_signal_that_came_while_the_command_ran() {
    use std::os::unix::process::ExitStatusExt;
    let tmp = tempfile::tempdir().expect("tempdir");
    let (child, ttx, _sleep, _shell) = exec_beside_setsid(tmp.path(), "; sleep 30");
    let (status, ran) = terminate(child, &ttx);
    assert_eq!(
        status.signal(),
        Some(libc::SIGTERM),
        "died of what it passed on"
    );
    assert_eq!(ran["exit"], Value::Null);
    assert_eq!(ran["signal"], "SIGTERM");
    assert_eq!(ran["stdout"], "hi\n");
    assert_eq!(ran["stdout_truncated"], true, "the sleep still held stdout");
}

#[test]
fn exec_json_of_a_missing_program_is_a_ttx_error() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let out = ttx(
        &tmp.path().join("none.sock"),
        &["exec", "-j", "--", "no-such-program-xyz"],
    );
    assert_eq!(out.status.code(), Some(127));
    failed(&out, "not_found");
}
