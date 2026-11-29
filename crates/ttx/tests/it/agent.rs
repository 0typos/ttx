//! An agent-owned terminal end to end: `ttx exec --session` executes exact argv on it,
//! one at a time, and leaves with the command's exit code; the record links
//! the submission, the exec (exact argv), the output, and the exit.

use std::io::{self, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hyper_util::rt::TokioIo;
use tonic::transport::Endpoint;
use ttx_api::v1::{Grant, ListGrantsRequest, ttxd_client::TtxdClient};
use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

use crate::common;

struct Reap(Child);

impl Reap {
    fn wait_before(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().expect("child status") {
                return status;
            }
            assert!(
                start.elapsed() < timeout,
                "child did not exit within {timeout:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `ttx shell --agent` and wait for its socket; returns it with its id.
fn agent(spool: &Path, runtime: &Path, d: &common::Daemon, stdout: Stdio) -> (Child, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    command.args(["shell", "--agent"]);
    launch_agent(command, spool, runtime, d, stdout)
}

#[expect(
    clippy::zombie_processes,
    reason = "the caller owns and waits on the proxy"
)]
fn launch_agent(
    mut command: Command,
    spool: &Path,
    runtime: &Path,
    d: &common::Daemon,
    stdout: Stdio,
) -> (Child, String) {
    let mut child = command
        .env("TTX_SPOOL", spool)
        .env("XDG_RUNTIME_DIR", runtime)
        .env("TTX_SOCKET", &d.socket)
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

fn run_in(
    runtime: &Path,
    d: &common::Daemon,
    dir: &Path,
    id: &str,
    argv: &[&str],
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["exec", "--session", id, "--"])
        .env("TTX_SOCKET", &d.socket)
        .env("TTX_TOKEN", &d.token)
        .args(argv)
        .current_dir(dir)
        .env("XDG_RUNTIME_DIR", runtime)
        .output()
        .expect("ttx exec --session")
}

fn listed_grant(daemon: &common::Daemon, name: &str) -> Grant {
    let path = daemon.socket.clone();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(async {
            let channel = Endpoint::from_static("http://ttxd")
                .timeout(Duration::from_secs(3))
                .connect_with_connector(tower::service_fn(move |_| {
                    let path = path.clone();
                    async move {
                        tokio::net::UnixStream::connect(path)
                            .await
                            .map(TokioIo::new)
                    }
                }))
                .await
                .expect("connect to the test daemon");
            TtxdClient::new(channel)
                .list_grants(ListGrantsRequest {})
                .await
                .expect("list grants")
                .into_inner()
                .grants
                .into_iter()
                .find(|grant| grant.principal == common::principal(name))
                .expect("issued grant")
        })
}

/// A narrowed token that names nothing gets as much of rx as its parent holds.
#[test]
fn a_narrowed_token_naming_nothing_takes_what_its_parent_allows_of_the_default() {
    for (parent, want) in [("x", "x"), ("lrwx", "rx"), ("lr", "r")] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let daemon = common::daemon_for(tmp.path(), "parent", 3600, parent);
        let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(["token", "issue", "--from-env", "child"])
            .env("TTX_SOCKET", &daemon.socket)
            .env("TTX_TOKEN", &daemon.token)
            .env_remove("TTX_KEY_FILE")
            .env_remove("TTX_ISSUER_FILE")
            .env_remove("TTX_KEY")
            .env_remove("TTX_ISSUER")
            .output()
            .expect("run ttx token issue");
        assert!(
            out.status.success(),
            "parent {parent}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            listed_grant(&daemon, "parent/child").bits,
            want,
            "parent {parent}"
        );
    }
    // A parent with none of the default refuses, naming what it holds.
    let tmp = tempfile::tempdir().expect("tempdir");
    let daemon = common::daemon_for(tmp.path(), "parent", 3600, "w");
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["token", "issue", "--from-env", "child"])
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .env_remove("TTX_KEY_FILE")
        .env_remove("TTX_ISSUER_FILE")
        .env_remove("TTX_KEY")
        .env_remove("TTX_ISSUER")
        .output()
        .expect("run ttx token issue");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("only bits the token holds (w)"), "{err}");
}

#[test]
#[ignore = "uses mapped root in an isolated user and PID namespace to issue grants"]
fn a_failed_agent_token_write_removes_the_file_and_revokes_the_grant() {
    let tmp = tempfile::tempdir().expect("agent fixture");
    let runtime = tmp.path().join("runtime");
    let daemon = common::daemon(tmp.path(), "preissued");
    let mut proxy = Command::new(env!("CARGO_BIN_EXE_ttx"));
    proxy
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    proxy
        .args(["shell", "--agent", "--token", "write-failure"])
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_SPOOL", tmp.path().join("spool"))
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    // SAFETY: the child changes only its own signal disposition and file size limit.
    unsafe {
        proxy.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR
                || libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = Reap(
        proxy
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start agent with a zero file size limit"),
    );
    assert!(!child.wait_before(Duration::from_secs(5)).success());
    let mut stderr = String::new();
    child
        .0
        .stderr
        .take()
        .expect("agent stderr")
        .read_to_string(&mut stderr)
        .expect("read startup error");
    assert!(stderr.contains("File too large"), "{stderr}");

    assert!(listed_grant(&daemon, "write-failure").revoked);
    assert!(
        std::fs::read_dir(runtime.join("ttx"))
            .expect("queue directory")
            .all(|entry| entry.expect("queue entry").path().extension() != Some("token".as_ref()))
    );
}

#[test]
#[ignore = "uses mapped root in an isolated user and PID namespace to issue grants"]
fn an_agent_grant_is_usable_until_the_proxy_exits() {
    let tmp = tempfile::tempdir().expect("agent fixture");
    let runtime = tmp.path().join("runtime");
    let daemon = common::daemon(tmp.path(), "preissued");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    command.args(["shell", "--agent", "--token", "proxy-lifetime"]);
    let now_ns = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    };
    let before = now_ns();
    let (child, id) = launch_agent(
        command,
        &tmp.path().join("spool"),
        &runtime,
        &daemon,
        Stdio::null(),
    );
    let mut child = Reap(child);
    let file = runtime.join("ttx").join(format!("{id}.token"));
    let started = Instant::now();
    let token = loop {
        if let Ok(token) = std::fs::read_to_string(&file)
            && token.ends_with('\n')
        {
            break token;
        }
        assert!(started.elapsed() < Duration::from_secs(5), "no grant");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        file.metadata().expect("token file").permissions().mode() & 0o777,
        0o600
    );
    let issued = listed_grant(&daemon, "proxy-lifetime");
    assert!(!issued.revoked);
    assert_eq!(issued.proxy_pid, child.0.id());
    assert_eq!(issued.bits, "rx");
    let lifetime = Duration::from_secs(86_400).as_nanos();
    assert!(
        (before + lifetime..=now_ns() + lifetime).contains(&u128::from(issued.expires_unix_ns))
    );
    let result = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["exec", "--session", &id, "--", "/bin/true"])
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", token.trim())
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .expect("submit under new grant");
    assert!(
        result.status.success(),
        "the grant must authorize the command"
    );

    // SAFETY: signal only the proxy started by this test.
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGTERM) }, 0);
    let stopped = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("agent status") {
            break status;
        }
        assert!(
            stopped.elapsed() < Duration::from_secs(5),
            "agent kept running"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "agent exited with {status}");
    assert!(!file.exists());
    let revoked = listed_grant(&daemon, "proxy-lifetime");
    assert!(revoked.revoked);
    assert_eq!(revoked.id, issued.id);
}

#[test]
#[ignore = "runs daemon control as mapped root in an isolated user and network namespace"]
fn agent_marks_only_changes_in_its_tracking_state() {
    use ttx_api::proxy::{ATTEST, PAUSE, RESUME, name};

    let tmp = tempfile::tempdir().expect("agent fixture");
    let daemon_socket = tmp.path().join("test-daemon.sock");
    let _daemon = UnixListener::bind(&daemon_socket).expect("bind test daemon identity");
    let spool = tmp.path().join("spool");
    let proxy = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["shell", "--agent"])
        .env("TTX_SOCKET", &daemon_socket)
        .env("TTX_SPOOL", &spool)
        .env("XDG_RUNTIME_DIR", tmp.path().join("runtime"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("start agent");
    let mut proxy = Reap(proxy);
    let control = SocketAddr::from_abstract_name(name(proxy.0.id())).expect("control address");
    let started = Instant::now();
    let send = |op, value: u32| {
        let mut stream = loop {
            if let Ok(stream) = UnixStream::connect_addr(&control) {
                break stream;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "no control socket"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("control deadline");
        let mut msg = [op; 5];
        msg[1..].copy_from_slice(&value.to_le_bytes());
        stream.write_all(&msg).expect("control request");
        let mut reply = [0];
        stream.read_exact(&mut reply).expect("control reply");
        reply[0]
    };
    assert_eq!(send(ATTEST, 0), 0);
    for request in [PAUSE, PAUSE, RESUME, RESUME] {
        assert_eq!(send(request, 1), 1);
    }
    // SAFETY: signal only the proxy started by this test.
    assert_eq!(unsafe { libc::kill(proxy.0.id() as i32, libc::SIGTERM) }, 0);
    assert!(proxy.wait_before(Duration::from_secs(5)).success());
    let recording = std::fs::read_dir(&spool)
        .expect("spool")
        .next()
        .expect("agent recording")
        .expect("recording entry")
        .path();
    let changes: Vec<_> = recording_frames(&recording)
        .into_iter()
        .filter_map(|frame| match frame.body {
            Some(Body::Marker(marker)) if matches!(marker.kind.as_str(), "paused" | "resumed") => {
                Some(marker.kind)
            }
            _ => None,
        })
        .collect();
    assert_eq!(changes, ["paused", "resumed"]);
}

#[test]
fn run_executes_exact_argv_and_returns_the_exit_code() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let daemon = common::daemon(tmp.path(), "agent-9");
    let work = tmp.path().join("work");
    std::fs::create_dir(&work).expect("mkdir");
    let (agent, id) = agent(&spool, &runtime, &daemon, Stdio::piped());
    let run = |argv: &[&str]| run_in(&runtime, &daemon, tmp.path(), &id, argv);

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
    let bad = work.join("invalid-executable");
    std::fs::write(&bad, b"invalid executable image").expect("failed exec fixture");
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o700)).expect("executable");
    let refused = run_in(&runtime, &daemon, &work, &id, &["./invalid-executable"]);
    assert_eq!(refused.status.code(), Some(125));
    let refused = String::from_utf8_lossy(&refused.stderr);
    assert!(refused.contains("could not start"));
    assert!(refused.contains(&format!("(os error {})", libc::ENOEXEC)));
    let privacy = run(&["ttx", "capture", "untrack"]);
    assert_eq!(privacy.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&privacy.stderr).contains("privacy"));

    // A relative program runs from the caller's directory, not the proxy's.
    std::fs::write(work.join("x.sh"), "#!/bin/sh\npwd\nexit 5\n").expect("write");
    Command::new("chmod")
        .arg("+x")
        .arg(work.join("x.sh"))
        .status()
        .expect("chmod");
    let rel = run_in(&runtime, &daemon, &work, &id, &["./x.sh"]);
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
                        assert_eq!(i.len, i.total);
                        assert_eq!(i.len as usize, i.admitted.len());
                        assert!(!i.admitted.is_empty());
                        kinds.push(format!("submit {}", i.principal));
                    }
                    Some(Body::Exec(e)) => {
                        let process = e.process.as_ref().expect("exec process");
                        assert_ne!(process.pid, 0);
                        assert_eq!(process.tgid, process.pid);
                        assert_eq!(process.pgid, process.pid);
                        assert_eq!(process.sid, process.pid);
                        assert!(e.ctty.as_ref().is_some_and(|tty| tty.index >= 0));
                        assert!(Path::new(&e.path).is_absolute());
                        assert!(Path::new(&e.cwd).is_absolute());
                        kinds.push(format!("exec {:?}", e.argv));
                    }
                    Some(Body::Output(o)) if String::from_utf8_lossy(&o.data).contains("arg=") => {
                        kinds.push("output arg=".into());
                    }
                    Some(Body::Exit(e)) => {
                        let process = e.process.as_ref().expect("exit process");
                        assert_ne!(process.pid, 0);
                        assert_eq!(process.tgid, process.pid);
                        kinds.push(format!("exit {:#x}", e.exit_code));
                    }
                    _ => {}
                }
            }
        }
    }
    // Indexed, each run is an exact command of its principal with its exit.
    let db = tmp.path().join("i.sqlite");
    let index = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["index", "build"])
        .arg("--db")
        .arg(&db)
        .arg(&spool)
        .output()
        .expect("index");
    assert!(index.status.success());
    let commands = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["index", "commands"])
        .arg("--db")
        .arg(&db)
        .output()
        .expect("commands");
    let commands = String::from_utf8_lossy(&commands.stdout);
    assert!(
        commands.lines().any(|l| l.contains("     3  exec-argv")
            && l.contains(&format!("[{}]", common::principal("agent-9")))
            && l.contains("sh -c")),
        "{commands}"
    );
    let script = "echo \"arg=$1\"; : </dev/tty && echo ctty-ok; exit 3";
    assert_eq!(
        kinds[..6],
        [
            format!("submit {}", common::principal("agent-9")),
            format!("exec {:?}", ["sh", "-c", script, "x", "$((1+1))"]),
            "output arg=".to_owned(),
            "exit 0x300".to_owned(),
            format!("submit {}", common::principal("agent-9")),
            format!("exec {:?}", ["/bin/true"]),
        ]
    );
}

const HANGUP_RESISTANT_COMMAND: &str =
    r#"trap '' HUP; /bin/sleep 10 & child=$!; printf '%s\n' "$child" > "$1"; wait "$child""#;

fn wait_for_descendant(ready: &Path) -> u32 {
    let started = Instant::now();
    loop {
        if let Ok(pid) = std::fs::read_to_string(ready)
            && let Ok(pid) = pid.trim().parse::<u32>()
        {
            return pid;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "command did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_descendant_exited(descendant: u32) {
    let stat = format!("/proc/{descendant}/stat");
    let ended = Instant::now();
    loop {
        let exited = match std::fs::read_to_string(&stat) {
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, fields)| fields.split_whitespace().next() == Some("Z")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => panic!("read descendant status: {error}"),
        };
        if exited {
            return;
        }
        assert!(
            ended.elapsed() < Duration::from_secs(2),
            "command descendant kept running"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_command_that_ignores_the_hangup_does_not_keep_the_terminal_open() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let ready = tmp.path().join("ready");
    let daemon = common::daemon(tmp.path(), "agent-9");
    let (proxy, id) = agent(&spool, &runtime, &daemon, Stdio::null());
    let mut proxy = Reap(proxy);
    let client = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "exec",
            "--session",
            &id,
            "--",
            "/bin/sh",
            "-c",
            HANGUP_RESISTANT_COMMAND,
            "sh",
        ])
        .arg(&ready)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .stdout(Stdio::null())
        .spawn()
        .expect("ttx exec --session");
    let mut client = Reap(client);
    let descendant = wait_for_descendant(&ready);

    // SAFETY: signal only the proxy started by this test.
    assert_eq!(unsafe { libc::kill(proxy.0.id() as i32, libc::SIGTERM) }, 0);
    assert!(proxy.wait_before(Duration::from_secs(5)).success());
    assert_eq!(
        client.wait_before(Duration::from_secs(5)).code(),
        Some(128 + libc::SIGKILL)
    );
    assert_descendant_exited(descendant);
}

#[test]
fn exec_session_json_says_the_exit_and_ids_or_the_refusal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let daemon = common::daemon(tmp.path(), "agent-9");
    let (agent, id) = agent(&spool, &runtime, &daemon, Stdio::null());
    let _agent = Reap(agent);
    let run = |argv: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(["exec", "--session", &id, "--json", "--"])
            .args(argv)
            .env("TTX_SOCKET", &daemon.socket)
            .env("TTX_TOKEN", &daemon.token)
            .env("XDG_RUNTIME_DIR", &runtime)
            .current_dir(tmp.path())
            .output()
            .expect("ttx exec --session --json")
    };
    let out = run(&["sh", "-c", "echo shown; exit 3"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let ran = common::contract::assert_printed(&out.stdout, "ttx.exec/1");
    assert_eq!(ran["exit"], 3);
    assert_eq!(ran["session"], id.as_str());
    // SAFETY: getuid cannot fail.
    let uid = unsafe { libc::getuid() };
    assert_eq!(ran["recording"], id.as_str());
    assert_eq!(ran["store"], format!("owned/{uid}/{id}"));
    assert_eq!(
        ran["stdout"],
        serde_json::Value::Null,
        "the output is the session's"
    );

    let missing = run(&["no-such-program-xyz"]);
    assert_eq!(missing.status.code(), Some(127));
    let error = common::contract::assert_printed(&missing.stdout, "ttx.error/1");
    assert_eq!(error["error"]["kind"], "not_found");

    let nowhere = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "exec",
            "--session",
            "no-such-session",
            "--json",
            "--",
            "true",
        ])
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .expect("ttx exec --session --json");
    assert!(!nowhere.status.success(), "{nowhere:?}");
    let error = common::contract::assert_printed(&nowhere.stdout, "ttx.error/1");
    assert_eq!(error["error"]["kind"], "not_found");
}

#[test]
fn env_overrides_apply_and_the_last_value_wins() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let daemon = common::daemon(tmp.path(), "agent-9");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    command
        .args(["shell", "--agent"])
        .env("GREETING", "inherited")
        .env("TTX_PRINCIPAL", "inherited");
    let (agent, id) = launch_agent(command, &spool, &runtime, &daemon, Stdio::piped());
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "exec",
            "--session",
            &id,
            "--env",
            "GREETING=hi",
            "--env",
            "GREETING=hej",
            "--env",
            "TTX_PRINCIPAL=forged",
            "--",
        ])
        .args([
            "sh",
            "-c",
            "printf '[%s][%s]\\n' \"$GREETING\" \"$TTX_PRINCIPAL\"",
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .output()
        .expect("ttx exec --session");
    assert_eq!(out.status.code(), Some(0));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    let shown = agent.wait_with_output().expect("wait").stdout;
    let principal = common::principal("agent-9");
    assert!(String::from_utf8_lossy(&shown).contains(&format!("[hej][{principal}]")));
}

#[test]
fn path_lookup_skips_directories_and_nonexecutables_in_the_requested_directory() {
    let tmp = tempfile::tempdir().expect("agent fixture");
    let runtime = tmp.path().join("runtime");
    let work = tmp.path().join("work");
    let daemon = common::daemon(tmp.path(), "path-lookup");
    for dir in ["directory/probe", "nonexecutable", "good", "later"] {
        std::fs::create_dir_all(work.join(dir)).expect("PATH fixture");
    }
    std::fs::write(work.join("nonexecutable/probe"), b"#!/bin/sh\nexit 5\n")
        .expect("nonexecutable candidate");
    for (dir, code) in [("good", 7), ("later", 9)] {
        let executable = work.join(dir).join("probe");
        std::fs::write(&executable, format!("#!/bin/sh\nexit {code}\n")).expect("script");
        std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o700))
            .expect("make runnable");
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
    command
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    command
        .args(["shell", "--agent"])
        .env("PATH", "directory:nonexecutable:good:later");
    let (mut child, id) = launch_agent(
        command,
        &tmp.path().join("spool"),
        &runtime,
        &daemon,
        Stdio::null(),
    );
    let result = run_in(&runtime, &daemon, &work, &id, &["probe"]);
    // SAFETY: signal only the proxy started by this test.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let _ = child.wait();
    assert_eq!(result.status.code(), Some(7));
}

#[test]
fn a_run_that_goes_away_cancels_its_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let daemon = common::daemon(tmp.path(), "agent-9");
    let (mut agent, id) = agent(&spool, &runtime, &daemon, Stdio::null());
    let mut client = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["exec", "--session", &id, "--", "sleep", "600"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .spawn()
        .expect("ttx exec --session");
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
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["exec", "--wait", "5", "--session", &id, "--", "/bin/true"])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .output()
        .expect("ttx exec --session");
    assert_eq!(next.status.code(), Some(0));
    assert!(start.elapsed() < Duration::from_secs(3));
    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    agent.wait().expect("wait");
    let kinds = exits_and_execs(&spool.join(&id));
    // sleep ended by the hangup (wait status 1 = SIGHUP).
    assert!(kinds.contains(&"exit sleep 0x1".to_owned()), "{kinds:?}");
}

#[test]
fn a_disconnected_client_cannot_leave_a_hangup_resistant_command_running() {
    let tmp = tempfile::tempdir().expect("agent fixture");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("runtime");
    let ready = tmp.path().join("ready");
    let daemon = common::daemon(tmp.path(), "cancellation");
    let (proxy, id) = agent(&spool, &runtime, &daemon, Stdio::null());
    let mut proxy = Reap(proxy);
    let run = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
        command
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL");
        command
            .args(["exec", "--wait", "5", "--session", &id, "--"])
            .env("TTX_SOCKET", &daemon.socket)
            .env("TTX_TOKEN", &daemon.token)
            .env("XDG_RUNTIME_DIR", &runtime);
        command
    };
    let client = run()
        .args(["/bin/sh", "-c", HANGUP_RESISTANT_COMMAND, "sh"])
        .arg(&ready)
        .spawn()
        .expect("run a hangup-resistant command");
    let client = Reap(client);
    let descendant = wait_for_descendant(&ready);
    let disconnected = Instant::now();
    drop(client);
    let mut next = Reap(run().arg("/bin/true").spawn().expect("next command"));
    assert!(next.wait_before(Duration::from_secs(8)).success());
    assert!(disconnected.elapsed() >= Duration::from_secs(2));
    assert_descendant_exited(descendant);

    // SAFETY: signal only the proxy started by this test.
    assert_eq!(unsafe { libc::kill(proxy.0.id() as i32, libc::SIGTERM) }, 0);
    assert!(proxy.wait_before(Duration::from_secs(5)).success());
    let kinds = exits_and_execs(&spool.join(id));
    assert!(
        kinds.contains(&format!("exit sh {:#x}", libc::SIGKILL)),
        "{kinds:?}"
    );
}

#[test]
fn headless_recording_keeps_output_when_nobody_reads_its_stdout() {
    let tmp = tempfile::tempdir().expect("agent fixture");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("runtime");
    let daemon = common::daemon(tmp.path(), "unread-stdout");
    let (proxy, id) = agent(&spool, &runtime, &daemon, Stdio::piped());
    let mut proxy = Reap(proxy);
    let client = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([
            "exec",
            "--session",
            &id,
            "--",
            "head",
            "-c",
            "262144",
            "/dev/zero",
        ])
        .env("TTX_SOCKET", &daemon.socket)
        .env("TTX_TOKEN", &daemon.token)
        .env("XDG_RUNTIME_DIR", &runtime)
        .spawn()
        .expect("run output producer");
    let mut client = Reap(client);
    assert!(client.wait_before(Duration::from_secs(5)).success());

    // SAFETY: signal only the proxy started by this test.
    assert_eq!(unsafe { libc::kill(proxy.0.id() as i32, libc::SIGTERM) }, 0);
    assert!(proxy.wait_before(Duration::from_secs(5)).success());
    let mut captured = 0;
    for frame in recording_frames(&spool.join(id)) {
        if let Some(Body::Output(output)) = frame.body {
            assert_eq!(output.total as usize, output.data.len());
            assert!(output.data.iter().all(|&byte| byte == 0));
            captured += output.data.len();
        }
    }
    assert_eq!(captured, 262_144);
}

#[test]
fn piped_stdin_reaches_the_command_and_eof_leaves_the_agent_available() {
    let tmp = tempfile::tempdir().expect("agent fixture");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("runtime");
    let ready = tmp.path().join("ready");
    let daemon = common::daemon(tmp.path(), "stdin");
    let (proxy, id) = agent(&spool, &runtime, &daemon, Stdio::null());
    let mut proxy = Reap(proxy);
    let run = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ttx"));
        command
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL");
        command
            .args(["exec", "--session", &id, "--"])
            .env("TTX_SOCKET", &daemon.socket)
            .env("TTX_TOKEN", &daemon.token)
            .env("XDG_RUNTIME_DIR", &runtime);
        command
    };
    let client = run()
        .args(["/bin/sh", "-c"])
        .arg(r#": > "$1"; read first && read second && [ "$first:$second" = "one:two" ]"#)
        .arg("sh")
        .arg(&ready)
        .spawn()
        .expect("run stdin consumer");
    let mut client = Reap(client);
    let started = Instant::now();
    while !ready.is_file() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "command did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let input = b"one\rtwo\n";
    let mut stdin = proxy.0.stdin.take().expect("proxy stdin");
    stdin.write_all(input).expect("forward stdin");
    drop(stdin);
    assert!(client.wait_before(Duration::from_secs(5)).success());
    let mut next = Reap(run().arg("/bin/true").spawn().expect("following command"));
    assert!(next.wait_before(Duration::from_secs(5)).success());

    // SAFETY: signal only the proxy started by this test.
    assert_eq!(unsafe { libc::kill(proxy.0.id() as i32, libc::SIGTERM) }, 0);
    assert!(proxy.wait_before(Duration::from_secs(5)).success());
    let (mut bytes, mut enters) = (0, 0);
    for frame in recording_frames(&spool.join(id)) {
        if let Some(Body::Input(input)) = frame.body
            && input.source == v1::Source::Keyboard as i32
        {
            assert_eq!(input.len, input.total);
            assert!(input.admitted.is_empty());
            bytes += input.len;
            enters += input.enters;
        }
    }
    assert_eq!(bytes as usize, input.len());
    assert_eq!(enters, 2);
}

fn recording_frames(dir: &Path) -> Vec<v1::Frame> {
    let mut frames = Vec::new();
    for entry in std::fs::read_dir(dir).expect("recording directory") {
        let path = entry.expect("recording entry").path();
        if path.extension() != Some("seg".as_ref()) {
            continue;
        }
        for payload in Reader::open(&path).expect("recording") {
            frames.push(ttx_frame::decode(&payload.expect("frame")).expect("decode"));
        }
    }
    frames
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

#[test]
fn without_a_valid_grant_nothing_runs_and_the_refusal_is_recorded() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let runtime = tmp.path().join("run");
    let daemon = common::daemon(tmp.path(), "agent-9");
    let (agent, id) = agent(&spool, &runtime, &daemon, Stdio::null());
    let run = |grant: &str| {
        Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(["exec", "--session", &id, "--", "/bin/true"])
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("TTX_SOCKET", &daemon.socket)
            .env("TTX_TOKEN", grant)
            .output()
            .expect("ttx exec --session")
    };
    let none = run("");
    assert_eq!(none.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&none.stderr).contains("a token is required"));
    let bogus = run("0123456789abcdef");
    assert!(String::from_utf8_lossy(&bogus.stderr).contains("no such token"));
    assert_eq!(run(&daemon.token).status.code(), Some(0), "the grant holds");
    // Expiry is the queue's own unit test (a stub verifier, no clock).

    // SAFETY: signalling our own child.
    unsafe { libc::kill(i32::try_from(agent.id()).expect("pid"), libc::SIGTERM) };
    let mut agent = agent;
    agent.wait().expect("wait");
    let mut refused = 0;
    // SAFETY: getuid cannot fail. The proxy and its clients run as this uid.
    let uid = unsafe { libc::getuid() };
    for e in std::fs::read_dir(spool.join(&id)).expect("spool") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "seg") {
            for f in Reader::open(&p).expect("open").map_while(Result::ok) {
                if let Ok(v1::Frame {
                    body: Some(Body::Marker(m)),
                    ..
                }) = ttx_frame::decode(&f)
                    && m.kind == "refused"
                {
                    assert_eq!(m.uid, uid, "the marker names the requesting uid");
                    assert!(!m.reason.is_empty(), "the marker explains the refusal");
                    assert!(!m.reason.contains(&daemon.token), "the token stays secret");
                    refused += 1;
                }
            }
        }
    }
    assert_eq!(refused, 2);
}
