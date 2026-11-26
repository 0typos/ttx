//! Detachable `ttx shell` sessions end to end, each client on a pty of its own: start
//! detached, attach, type, detach, take over, lose the client's terminal, and end.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

#[expect(
    dead_code,
    reason = "the agent test needs the daemon, not the principal helper"
)]
mod common;

/// A spool, runtime directory (the registry) and absent daemon of its own; whatever
/// session is still running at the end is killed.
struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Fixture {
        Fixture {
            dir: tempfile::tempdir().expect("fixture"),
        }
    }

    fn env(&self) -> Vec<(String, PathBuf)> {
        let p = self.dir.path();
        vec![
            ("TTX_SPOOL".into(), p.join("spool")),
            ("TTX_SOCKET".into(), p.join("absent.sock")),
            ("XDG_RUNTIME_DIR".into(), p.join("runtime")),
            ("XDG_STATE_HOME".into(), p.join("state")),
        ]
    }

    fn ttx(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_ttx"));
        for (k, v) in self.env() {
            c.env(k, v);
        }
        c.env("SHELL", "/bin/sh").env("PS1", "$ ");
        c
    }

    /// `ttx shell -d --name NAME -- command...`, from no terminal.
    fn start(&self, name: &str, command: &[&str]) {
        let out = self
            .ttx()
            .args(["shell", "-d", "--name", name, "--"])
            .args(command)
            .stdin(Stdio::null())
            .output()
            .expect("start detached");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("started {name} (ttx attach {name})\n")
        );
    }

    /// The session's row in `ttx shell list --json`.
    fn row(&self, name: &str) -> Option<serde_json::Value> {
        let out = self
            .ttx()
            .args(["shell", "list", "--json"])
            .output()
            .expect("list");
        assert!(out.status.success(), "{out:?}");
        let rows = common::contract::assert_printed(&out.stdout, "ttx.shell.list/1");
        let row = rows["items"]
            .as_array()?
            .iter()
            .find(|r| r["name"] == name)?;
        assert_eq!(
            row["state"], row["attachment"],
            "a detachable session's state"
        );
        Some(row.clone())
    }

    /// Wait until the session's row says `state`.
    fn until_state(&self, name: &str, attachment: &str) -> serde_json::Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let row = self.row(name);
            if let Some(row) = row.as_ref().filter(|r| r["attachment"] == attachment) {
                return row.clone();
            }
            assert!(
                Instant::now() < deadline,
                "{name} never {attachment}: {row:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn stop(&self, name: &str) -> std::process::Output {
        self.ttx()
            .args(["shell", "stop", "--force", "--now", name])
            .output()
            .expect("stop")
    }

    /// A client: `ttx args...` on a pty of its own, as its controlling terminal.
    fn term(&self, args: &[&str]) -> Term {
        Term::spawn(self, args)
    }

    /// `ttx attach args...`, once the session counts it (and so its terminal is raw).
    fn attach(&self, args: &[&str], viewers: u64) -> Term {
        let name = args.last().expect("name");
        let t = Term::spawn(self, &[&["attach"], args].concat());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let row = self.row(name);
            if row.as_ref().is_some_and(|r| {
                r["viewers"] == viewers
                    && (args.contains(&"--view") || r["terminal"] == t.tty.as_str())
            }) {
                return t;
            }
            assert!(Instant::now() < deadline, "never attached: {row:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn frames(&self) -> Vec<v1::Frame> {
        let spool = self.dir.path().join("spool");
        let mut segs = Vec::new();
        for t in std::fs::read_dir(&spool).expect("spool") {
            for f in std::fs::read_dir(t.expect("entry").path()).expect("terminal") {
                let p = f.expect("entry").path();
                if p.extension().is_some_and(|e| e == "seg") {
                    segs.push(p);
                }
            }
        }
        segs.sort();
        segs.iter()
            .flat_map(|p| Reader::open(p).expect("open"))
            .filter_map(|f| ttx_frame::decode(&f.ok()?).ok())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let out = self.ttx().args(["shell", "list", "--json"]).output();
        if let Ok(out) = out
            && let Ok(rows) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        {
            for r in rows["items"].as_array().into_iter().flatten() {
                if let Some(id) = r["id"].as_str() {
                    let _ = self.stop(id);
                }
            }
        }
    }
}

/// A process on a pty this test holds the master of.
struct Term {
    master: Option<OwnedFd>,
    pid: libc::pid_t,
    tty: String,
    seen: Vec<u8>,
    status: Option<i32>,
}

impl Term {
    fn spawn(f: &Fixture, args: &[&str]) -> Term {
        Term::spawn_on(f, args, true)
    }

    /// As [`spawn`](Self::spawn); without `controlling`, the pty is only its stdio.
    fn spawn_on(f: &Fixture, args: &[&str], controlling: bool) -> Term {
        let (mut master, mut slave) = (-1, -1);
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid out-pointers and winsize.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        assert_eq!(rc, 0, "openpty");
        // SAFETY: fresh descriptors from openpty.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // Close-on-exec: a client another test forks meanwhile must not hold this
        // terminal open past its own end (the dup2s below clear it for this one's child).
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: fcntl on descriptors this test owns.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let tty = std::fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd()))
            .expect("slave name")
            .to_string_lossy()
            .into_owned();
        let mut argv = vec![CString::new(env!("CARGO_BIN_EXE_ttx")).expect("path")];
        argv.extend(args.iter().map(|a| CString::new(*a).expect("arg")));
        let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        let extra = f.env();
        let env: Vec<CString> = std::env::vars_os()
            // Run from inside a ttx shell, the tests' own would make `ttx shell` nest.
            .filter(|(k, _)| k != "TTX_TERMINAL" && !extra.iter().any(|(e, _)| k == e.as_str()))
            .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy()))
            .chain(extra.iter().map(|(k, v)| format!("{k}={}", v.display())))
            .chain(["SHELL=/bin/sh".into(), "PS1=$ ".into(), "TERM=dumb".into()])
            .map(|kv| CString::new(kv).expect("env"))
            .collect();
        let mut envp: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
        envp.push(std::ptr::null());
        // SAFETY: the child only makes async-signal-safe calls before exec.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // SAFETY: in the child, on descriptors it inherited.
            unsafe {
                libc::close(master.as_raw_fd());
                libc::setsid();
                if controlling {
                    libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0);
                }
                libc::dup2(slave.as_raw_fd(), 0);
                libc::dup2(slave.as_raw_fd(), 1);
                libc::dup2(slave.as_raw_fd(), 2);
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::execve(ptrs[0], ptrs.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
        }
        drop(slave);
        // SAFETY: fcntl on our own descriptor.
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        Term {
            master: Some(master),
            pid,
            tty,
            seen: Vec::new(),
            status: None,
        }
    }

    fn write(&self, bytes: &[u8]) {
        let fd = self.master.as_ref().expect("open").as_raw_fd();
        // SAFETY: a valid buffer.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(usize::try_from(n).ok(), Some(bytes.len()), "type");
    }

    /// Read what is there now, and note the client's exit.
    fn drain(&mut self) {
        if let Some(m) = &self.master {
            let mut buf = [0u8; 4096];
            loop {
                // SAFETY: buf is valid for writes.
                let n = unsafe { libc::read(m.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
                self.seen.extend_from_slice(&buf[..n as usize]);
            }
        }
        if self.status.is_none() {
            let mut status = 0;
            // SAFETY: our own child.
            if unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) } == self.pid {
                self.status = Some(status);
            }
        }
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen).into_owned()
    }

    /// Wait until the screen shows `needle`.
    fn wait_for(&mut self, needle: &str) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.text().contains(needle) {
            assert!(
                Instant::now() < deadline,
                "never saw {needle:?}; saw {:?}",
                self.text()
            );
            self.drain();
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The client's exit code, once it has left.
    fn exit(&mut self) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.drain();
            if let Some(s) = self.status {
                assert!(libc::WIFEXITED(s), "killed: {s}; saw {:?}", self.text());
                return libc::WEXITSTATUS(s);
            }
            assert!(
                Instant::now() < deadline,
                "the client never left: {:?}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Close the terminal, as closing its window does: the client is hung up.
    fn close(&mut self) {
        self.master = None;
    }
}

impl Drop for Term {
    fn drop(&mut self) {
        if self.status.is_none() {
            // SAFETY: our own child.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), 0);
            }
        }
    }
}

/// The proxy's controlling terminal (`tty_nr`, 0 for none) and session. Its descriptors
/// are not ours to read: it is not dumpable.
fn terminal_and_session(pid: u64) -> (i64, i64) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
    let rest = &stat[stat.rfind(')').expect("comm") + 2..];
    let field = |n| {
        rest.split_whitespace()
            .nth(n)
            .expect("field")
            .parse()
            .expect("number")
    };
    (field(4), field(3))
}

fn markers<'a>(frames: &'a [v1::Frame], kind: &str) -> Vec<&'a v1::Marker> {
    frames
        .iter()
        .filter_map(|f| match &f.body {
            Some(Body::Marker(m)) if m.kind == kind => Some(m),
            _ => None,
        })
        .collect()
}

#[test]
fn a_detached_session_is_listed_as_detached_and_holds_nothing_of_its_caller() {
    let f = Fixture::new();
    f.start("bg", &["sh", "-c", "sleep 30"]);
    let row = f.until_state("bg", "detached");
    assert_eq!(row["detachable"], true);
    assert_eq!(row["terminal"], serde_json::Value::Null);
    assert_eq!(row["viewers"], 0);
    let pid = row["proxy_pid"].as_u64().expect("pid");
    let (tty, session) = terminal_and_session(pid);
    assert_eq!(tty, 0, "the proxy has no controlling terminal");
    assert_eq!(
        session,
        i64::try_from(pid).expect("pid"),
        "it leads a session of its own"
    );
    let stopped = f.stop("bg");
    assert!(stopped.status.success(), "{stopped:?}");
    assert_eq!(
        String::from_utf8_lossy(&stopped.stdout),
        "bg: ended, exit 129\n"
    );
    assert!(f.row("bg").is_none());
}

#[test]
fn an_attached_owner_types_as_the_keyboard_and_the_detach_key_leaves_it_running() {
    let f = Fixture::new();
    f.start("work", &["/bin/sh"]);
    let mut a = f.attach(&["work"], 0);
    a.write(b"echo hi-$((40+2))\r");
    a.wait_for("hi-42");
    let row = f.until_state("work", "attached");
    assert_eq!(row["terminal"], a.tty.as_str());
    a.write(b"\x1dd");
    a.wait_for("detached from work (ttx attach work)");
    assert_eq!(a.exit(), 0);
    f.until_state("work", "detached");

    // It kept running: a second attach finds the same shell.
    let mut b = f.attach(&["work"], 0);
    b.write(b"echo still-$((1+1))\r");
    b.wait_for("still-2");
    b.write(b"\x1dd");
    assert_eq!(b.exit(), 0);

    // The recording is read once it is closed.
    assert!(f.stop("work").status.success());
    let frames = f.frames();
    let attached = markers(&frames, "attached");
    assert_eq!(attached.len(), 2, "{attached:?}");
    // SAFETY: getuid cannot fail.
    let me = unsafe { libc::getuid() };
    assert!(
        attached
            .iter()
            .all(|m| m.uid == me && m.reason.starts_with("writer on /dev/pts/"))
    );
    assert!(
        attached
            .iter()
            .all(|m| !m.reason.contains("not the owner's keyboard"))
    );
    assert_eq!(markers(&frames, "detached").len(), 2);
    // The owner's own ttx on its own terminal: its keys are the keyboard, as `ttx
    // grant` and the other typed-by-hand commands need (decision 19).
    let typed: Vec<&v1::Input> = frames
        .iter()
        .filter_map(|f| match &f.body {
            Some(Body::Input(i)) if i.enters > 0 => Some(i),
            _ => None,
        })
        .collect();
    assert!(!typed.is_empty());
    assert!(
        typed
            .iter()
            .all(|i| i.source == i32::from(v1::Source::Keyboard) && i.admitted.is_empty()),
        "{typed:?}"
    );
}

#[test]
fn a_second_attach_takes_the_keys_and_the_first_only_watches() {
    let f = Fixture::new();
    f.start("share", &["/bin/sh"]);
    let mut a = f.attach(&["share"], 0);
    a.write(b"echo first-$((1+0))\r");
    a.wait_for("first-1");
    let mut b = f.attach(&["share"], 1);
    a.wait_for("took over typing");
    let row = f.until_state("share", "attached");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut row = row;
    while row["viewers"] != 1 {
        assert!(Instant::now() < deadline, "{row:?}");
        std::thread::sleep(Duration::from_millis(20));
        row = f.row("share").expect("row");
    }
    assert_eq!(row["terminal"], b.tty.as_str());
    // The viewer's keys go nowhere; the writer's show on both.
    a.write(b"echo from-a\r");
    b.write(b"echo from-$((2*1))b\r");
    b.wait_for("from-2b");
    a.wait_for("from-2b");
    assert!(!b.text().contains("from-a"), "{}", b.text());
    a.write(b"\x1dd");
    assert_eq!(a.exit(), 0);
    b.write(b"\x1dd");
    assert_eq!(b.exit(), 0);
    assert!(f.stop("share").status.success());
    let frames = f.frames();
    assert_eq!(markers(&frames, "view-only").len(), 1);
}

#[test]
fn closing_the_clients_terminal_detaches_and_the_session_keeps_running() {
    let f = Fixture::new();
    f.start("hup", &["/bin/sh"]);
    let mut a = f.attach(&["hup"], 0);
    a.write(b"echo up-$((3+4))\r");
    a.wait_for("up-7");
    f.until_state("hup", "attached");
    a.close();
    let deadline = Instant::now() + Duration::from_secs(5);
    while a.status.is_none() {
        assert!(
            Instant::now() < deadline,
            "the client outlived its terminal"
        );
        a.drain();
        std::thread::sleep(Duration::from_millis(10));
    }
    f.until_state("hup", "detached");
    let mut b = f.attach(&["hup"], 0);
    b.write(b"echo back-$((2+2))\r");
    b.wait_for("back-4");
}

#[test]
fn a_shell_ending_while_attached_ends_the_client_with_its_exit_code() {
    let f = Fixture::new();
    f.start("ending", &["/bin/sh"]);
    let mut a = f.attach(&["ending"], 0);
    a.write(b"exit 5\r");
    a.wait_for("ending ended, exit 5");
    assert_eq!(a.exit(), 5);
    assert!(f.row("ending").is_none(), "the entry went with the session");
}

#[test]
fn ttx_shell_at_a_terminal_leaves_with_its_commands_exit_code_and_says_nothing_of_its_own() {
    let f = Fixture::new();
    let mut a = f.term(&["shell", "sh", "-c", "echo started-$((6*7)); exit 7"]);
    assert_eq!(a.exit(), 7);
    assert!(a.text().contains("started-42"), "{}", a.text());
    assert!(!a.text().contains("ttx:"), "{}", a.text());
}

#[test]
fn ttx_shell_at_a_terminal_detaches_and_is_attached_again() {
    let f = Fixture::new();
    let mut a = f.term(&["shell", "--name", "fg", "/bin/sh"]);
    a.wait_for("$ ");
    a.write(b"echo in-$((5+5))\r");
    a.wait_for("in-10");
    a.write(b"\x1dd");
    a.wait_for("detached from fg (ttx attach fg)");
    assert_eq!(a.exit(), 0);
    f.until_state("fg", "detached");
    let mut b = f.attach(&["fg"], 0);
    b.write(b"exit 3\r");
    assert_eq!(b.exit(), 3);
}

#[test]
fn a_view_only_attach_types_nothing() {
    let f = Fixture::new();
    f.start("watched", &["/bin/sh"]);
    let mut w = f.attach(&["watched"], 0);
    let mut v = f.attach(&["--view", "watched"], 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    while f.row("watched").is_none_or(|r| r["viewers"] != 1) {
        assert!(Instant::now() < deadline, "the viewer was never counted");
        std::thread::sleep(Duration::from_millis(20));
    }
    v.write(b"echo viewer-typed\r");
    w.write(b"echo writer-$((9*9))\r");
    v.wait_for("writer-81");
    w.wait_for("writer-81");
    assert!(!w.text().contains("viewer-typed"), "{}", w.text());
    assert!(
        !w.text().contains("took over"),
        "a viewer takes nothing over"
    );
}

#[test]
fn a_private_terminal_is_never_a_session_to_attach_to() {
    let f = Fixture::new();
    // With no daemon nothing private starts; nothing is left to attach to either.
    let mut p = f.term(&["private", "/bin/sh"]);
    assert_ne!(p.exit(), 0);
    let sockets: Vec<_> = std::fs::read_dir(f.dir.path().join("runtime/ttx/sessions"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "sock"))
        .collect();
    assert!(sockets.is_empty(), "{sockets:?}");
}

#[test]
fn a_large_paste_reaches_the_command_whole_through_the_client() {
    let f = Fixture::new();
    let mut a = f.term(&[
        "shell",
        "/bin/sh",
        "-c",
        "stty raw -echo; echo ready; head -c 300000 | wc -c; exit 4",
    ]);
    a.wait_for("ready");
    let paste: Vec<u8> = (0..300_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let fd = a.master.as_ref().expect("open").as_raw_fd();
    let mut at = 0;
    let deadline = Instant::now() + Duration::from_secs(20);
    while at < paste.len() {
        assert!(Instant::now() < deadline, "stuck after {at} bytes");
        let chunk = &paste[at..paste.len().min(at + 4096)];
        // SAFETY: a valid buffer; the master is nonblocking.
        let n = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
        if n > 0 {
            at += n as usize;
        } else {
            a.drain();
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    a.wait_for("300000");
    assert_eq!(a.exit(), 4);
}

#[test]
fn a_client_that_hands_over_no_controlling_terminal_only_watches() {
    let f = Fixture::new();
    f.start("loose", &["/bin/sh"]);
    // The pty is its stdio, not its controlling terminal: the proxy cannot tie its keys
    // to a terminal, so it gives it none to type with.
    let mut a = Term::spawn_on(&f, &["attach", "loose"], false);
    a.wait_for("this terminal only watches");
    a.write(b"echo typed-$((2+3))\r");
    let w = f.attach(&["loose"], 1);
    w.write(b"echo writer-$((1+1))\r");
    a.wait_for("writer-2");
    assert!(!w.text().contains("typed-5"), "{}", w.text());
    a.write(b"\x1dd");
    assert_eq!(a.exit(), 0);
    assert!(f.stop("loose").status.success());
    let frames = f.frames();
    let attached = markers(&frames, "attached");
    assert!(attached[0].reason.starts_with("viewer on"), "{attached:?}");
}

#[test]
fn a_command_in_an_agent_terminal_only_watches_a_session() {
    let f = Fixture::new();
    let d = common::daemon(f.dir.path(), "agent");
    f.start("human", &["/bin/sh"]);
    let runtime = f.dir.path().join("runtime");
    let agent_spool = f.dir.path().join("agent-spool");
    let mut agent = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", f.dir.path().join("state"))
        .args(["shell", "--agent"])
        .env("TTX_SPOOL", &agent_spool)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("TTX_SOCKET", &d.socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("shell --agent");
    let deadline = Instant::now() + Duration::from_secs(5);
    let id = loop {
        let found = std::fs::read_dir(&agent_spool)
            .ok()
            .and_then(|mut d| d.next())
            .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"));
        if let Some(id) = found.filter(|id| runtime.join("ttx").join(format!("{id}.sock")).exists())
        {
            break id;
        }
        assert!(Instant::now() < deadline, "no agent terminal");
        std::thread::sleep(Duration::from_millis(20));
    };
    let run = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", f.dir.path().join("state"))
        .env_remove("TTX_SPOOL")
        .args([
            "exec",
            "--session",
            &id,
            "--",
            env!("CARGO_BIN_EXE_ttx"),
            "attach",
            "human",
        ])
        .env("TTX_SOCKET", &d.socket)
        .env("TTX_TOKEN", &d.token)
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::piped())
        .spawn()
        .expect("exec --session");
    let deadline = Instant::now() + Duration::from_secs(5);
    while f.row("human").is_none_or(|r| r["viewers"] != 1) {
        assert!(
            Instant::now() < deadline,
            "the agent's attach was never counted"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // It is a viewer: no one types into the human's session.
    assert_eq!(f.row("human").expect("row")["attachment"], "detached");
    // Keys reaching the agent's terminal go nowhere.
    use std::io::Write;
    agent
        .stdin
        .as_mut()
        .expect("agent stdin")
        .write_all(b"echo agent-typed\r")
        .expect("type");
    std::thread::sleep(Duration::from_millis(200));
    assert!(f.stop("human").status.success());
    let out = run.wait_with_output().expect("run ends with the session");
    // The forced stop kills the shell: its attached viewer leaves with 128 + SIGKILL.
    assert_eq!(out.status.code(), Some(137), "{out:?}");
    let _ = agent.kill();
    let _ = agent.wait();
    let frames = f.frames();
    let attached = markers(&frames, "attached");
    assert_eq!(attached.len(), 1, "{attached:?}");
    assert!(attached[0].reason.starts_with("viewer on"), "{attached:?}");
    let shown: Vec<u8> = frames
        .iter()
        .filter_map(|f| match &f.body {
            Some(Body::Output(o)) => Some(o.data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(!String::from_utf8_lossy(&shown).contains("agent-typed"));
}

#[test]
fn a_fixed_ttx_shell_stays_with_its_terminal_and_is_not_attached_to() {
    let f = Fixture::new();
    let mut a = f.term(&["shell", "--fixed", "--name", "fixed", "/bin/sh"]);
    a.wait_for("$ ");
    let row = f.until_state("fixed", "fixed");
    assert_eq!(row["detachable"], false);
    // The proxy is the process started at the terminal: no `__session` of its own.
    assert_eq!(row["proxy_pid"].as_u64(), u64::try_from(a.pid).ok());
    assert_eq!(row["terminal"], a.tty.as_str());
    let mut b = f.term(&["attach", "fixed"]);
    assert_eq!(b.exit(), 1);
    b.wait_for("not detachable: it stays with its terminal");
    // Closing its terminal ends it, as before.
    a.close();
    let deadline = Instant::now() + Duration::from_secs(5);
    while f.row("fixed").is_some() {
        assert!(
            Instant::now() < deadline,
            "the session outlived its terminal"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    a.drain();
    let deadline = Instant::now() + Duration::from_secs(5);
    while a.status.is_none() {
        assert!(Instant::now() < deadline, "the proxy outlived its terminal");
        a.drain();
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn ttx_shell_at_a_terminal_is_detachable_and_closing_the_terminal_detaches_it() {
    let f = Fixture::new();
    let mut a = f.term(&["shell", "--name", "dflt", "/bin/sh"]);
    a.wait_for("$ ");
    let row = f.until_state("dflt", "attached");
    assert_eq!(row["detachable"], true);
    assert_ne!(
        row["proxy_pid"].as_u64(),
        u64::try_from(a.pid).ok(),
        "its proxy is a process of its own"
    );
    a.close();
    let deadline = Instant::now() + Duration::from_secs(5);
    while a.status.is_none() {
        assert!(
            Instant::now() < deadline,
            "the client outlived its terminal"
        );
        a.drain();
        std::thread::sleep(Duration::from_millis(10));
    }
    f.until_state("dflt", "detached");
    let mut b = f.attach(&["dflt"], 0);
    b.write(b"exit 6\r");
    assert_eq!(b.exit(), 6);
}

#[test]
fn ttx_shell_at_a_terminal_with_its_output_redirected_keeps_its_proxy_in_process() {
    let f = Fixture::new();
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: valid out-pointers; no termios or size.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty");
    // SAFETY: fresh descriptors from openpty.
    let (_master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let child = f
        .ttx()
        .args(["shell", "/bin/sh", "-c", "echo $PPID; exit 4"])
        .stdin(Stdio::from(slave))
        .stdout(Stdio::piped())
        .spawn()
        .expect("run");
    let me = child.id();
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(4));
    let parent: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("the shell's parent");
    assert_eq!(
        parent, me,
        "stdin a terminal, stdout a pipe: no session of its own"
    );
}

#[test]
fn ttx_shell_on_pipes_keeps_its_proxy_in_process() {
    let f = Fixture::new();
    let child = f
        .ttx()
        .args(["shell", "/bin/sh", "-c", "echo $PPID; exit 4"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("run");
    let me = child.id();
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(4));
    // The shell's parent, its proxy, is no `__session`: it is the `ttx shell` itself.
    let parent: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("the shell's parent");
    assert_eq!(parent, me);
}
