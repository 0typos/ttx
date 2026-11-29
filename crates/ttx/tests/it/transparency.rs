//! E5, the automatable part: each scenario runs twice in a fresh pty of the
//! same size, once directly and once under `ttx shell`, with the same
//! keystrokes at the same pace. The proxy is transparent when both runs end
//! with the same exit status and the same final screen (rendered through
//! the same emulator as search text). The recording must match the proxy's
//! live output bytes and the terminal's resize sequence.

use std::ffi::CString;
use std::fs;
use std::iter;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use ttx_frame::v1::frame::Body;
use ttx_log::Reader;
use ttx_render::{Ghostty, Kind, Render};

const COLS: u16 = 80;
const ROWS: u16 = 24;

enum Step {
    Type(&'static [u8]),
    Wait(u64),
    Resize(u16, u16),
}
use Step::{Resize, Type, Wait};

struct Run {
    status: i32,
    /// The bytes read from the terminal master.
    bytes: Vec<u8>,
    /// The primary screen at the end.
    screen: String,
    /// Each alternate screen as the program left it.
    alt: String,
}

/// Run `argv` on a new pty, drive it, and collect what it drew.
fn run(argv: &[&str], steps: &[Step], env: &[(&str, &str)]) -> Run {
    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: ROWS,
        ws_col: COLS,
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
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    let cargv: Vec<CString> = argv
        .iter()
        .map(|a| CString::new(*a).expect("arg"))
        .collect();
    let mut ptrs: Vec<*const libc::c_char> = cargv.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let cenv: Vec<CString> = std::env::vars()
        .filter(|(k, _)| !env.iter().any(|(ek, _)| ek == k))
        .map(|(k, v)| format!("{k}={v}"))
        .chain(env.iter().map(|(k, v)| format!("{k}={v}")))
        .map(|kv| CString::new(kv).expect("env"))
        .collect();
    let mut envp: Vec<*const libc::c_char> = cenv.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());

    // SAFETY: the child only makes async-signal-safe calls before exec.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        unsafe {
            libc::setsid();
            libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0);
            libc::dup2(slave.as_raw_fd(), 0);
            libc::dup2(slave.as_raw_fd(), 1);
            libc::dup2(slave.as_raw_fd(), 2);
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::execve(ptrs[0], ptrs.as_ptr(), envp.as_ptr());
            libc::_exit(127);
        }
    }
    drop(slave);
    let fd = master.as_raw_fd();
    let mut term = Ghostty::new(COLS, ROWS).expect("emulator");
    let mut out = Vec::new();
    let mut shown = Vec::new();
    let mut drain = |ms: u64, term: &mut Ghostty| {
        let end = Instant::now() + Duration::from_millis(ms);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let t = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut p, 1, t) } <= 0 {
                return;
            }
            let mut buf = [0u8; 65536];
            // SAFETY: buf is valid for writes.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return;
            }
            let bytes = &buf[..n as usize];
            shown.extend_from_slice(bytes);
            term.feed(bytes, &mut out).expect("feed");
        }
    };
    drain(800, &mut term);
    for step in steps {
        match step {
            Type(bytes) => {
                // SAFETY: valid buffer.
                unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
                drain(250, &mut term);
            }
            Wait(ms) => drain(*ms, &mut term),
            Resize(cols, rows) => {
                let w = libc::winsize {
                    ws_row: *rows,
                    ws_col: *cols,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                // SAFETY: valid winsize.
                let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &w) };
                assert_eq!(rc, 0, "resize PTY");
                term.resize(*cols, *rows).expect("resize");
                drain(400, &mut term);
            }
        }
    }
    let start = Instant::now();
    let mut status = 0;
    loop {
        drain(50, &mut term);
        // SAFETY: valid out-pointer.
        if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == pid {
            break;
        }
        if start.elapsed() > Duration::from_secs(10) {
            // SAFETY: our child.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            panic!("{argv:?} did not finish");
        }
    }
    drain(50, &mut term);
    term.finish(&mut out).expect("finish");
    let text = |kind| {
        out.iter()
            .filter(|t| t.kind == kind)
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join("\n--\n")
    };
    Run {
        status,
        bytes: shown,
        screen: text(Kind::Screen),
        alt: text(Kind::AlternateScreen),
    }
}

/// The same scenario direct and proxied must end the same way, with
/// `expect` on a screen.
fn same(argv: &[&str], steps: &[Step], expect: &str) {
    compare(argv, steps, expect, true);
}

/// As [`same`], for programs whose full-screen content varies run to run
/// (htop's clock and load): only the primary screen is compared.
fn same_primary(argv: &[&str], steps: &[Step], expect: &str) {
    compare(argv, steps, expect, false);
}

fn compare(argv: &[&str], steps: &[Step], expect: &str, alt: bool) {
    let home = tempfile::tempdir().expect("home");
    let spool = home.path().join("spool");
    let socket = home.path().join("unused.sock");
    let env = [
        ("TERM", "xterm-256color"),
        ("TTX_SPOOL", spool.to_str().expect("utf-8 path")),
        ("TTX_SOCKET", socket.to_str().expect("utf-8 path")),
        ("PS1", "$ "),
        ("HOME", home.path().to_str().expect("utf-8 path")),
        ("XDG_STATE_HOME", home.path().to_str().expect("utf-8 path")),
        ("TMUX_TMPDIR", home.path().to_str().expect("utf-8 path")),
    ];
    let direct = run(argv, steps, &env);
    let ttx = env!("CARGO_BIN_EXE_ttx");
    let mut proxied_argv = vec![ttx, "shell"];
    proxied_argv.extend_from_slice(argv);
    let proxied = run(&proxied_argv, steps, &env);
    assert_eq!(
        direct.status, proxied.status,
        "exit status differs for {argv:?}"
    );
    assert!(
        direct.screen.contains(expect) || direct.alt.contains(expect),
        "{argv:?}: {expect:?} not on a screen:\n{}\n--alt--\n{}",
        direct.screen,
        direct.alt
    );
    if alt {
        assert_eq!(
            direct.alt, proxied.alt,
            "alternate screen differs for {argv:?}"
        );
    }
    assert_eq!(
        direct.screen, proxied.screen,
        "final screen differs for {argv:?}"
    );
    proxied.assert_recorded(&spool, steps, argv);
}

impl Run {
    /// Compare the spool with the bytes and sizes seen at the PTY master.
    fn assert_recorded(&self, spool: &Path, steps: &[Step], argv: &[&str]) {
        let mut terminals = fs::read_dir(spool).expect("spool directory");
        let terminal = terminals.next().expect("one terminal").expect("entry");
        assert!(terminals.next().is_none(), "{argv:?}: extra recording");
        let mut segments: Vec<_> = fs::read_dir(terminal.path())
            .expect("terminal directory")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "seg"))
            .collect();
        segments.sort();
        let mut bytes = Vec::new();
        let mut sizes = Vec::new();
        for payload in segments.iter().flat_map(|p| Reader::open(p).expect("open")) {
            let frame = ttx_frame::decode(&payload.expect("frame")).expect("decode");
            match frame.body {
                Some(Body::Output(output)) => bytes.extend(output.data),
                Some(Body::State(state)) => sizes.push((state.cols, state.rows)),
                _ => {}
            }
        }
        assert!(
            bytes == self.bytes,
            "{argv:?}: {} recorded bytes differ from {} bytes shown",
            bytes.len(),
            self.bytes.len()
        );
        // A line-mode change may record the same size again.
        sizes.dedup();
        let expected: Vec<_> = iter::once((u32::from(COLS), u32::from(ROWS)))
            .chain(steps.iter().filter_map(|step| match step {
                Resize(cols, rows) => Some((u32::from(*cols), u32::from(*rows))),
                _ => None,
            }))
            .collect();
        assert_eq!(sizes, expected, "{argv:?}: recorded resize sequence");
    }
}

fn bash() -> Vec<&'static str> {
    vec!["/bin/bash", "--norc", "--noprofile", "-i"]
}

#[test]
fn a_shell_session_with_a_failing_command() {
    same(
        &bash(),
        &[Type(b"echo one; false\r"), Type(b"exit 4\r")],
        "one",
    );
}

#[test]
fn job_control_ctrl_z_and_fg() {
    same(
        &bash(),
        &[
            Type(b"sleep 0.6; echo slept\r"),
            Wait(150),
            Type(b"\x1a"),
            Type(b"fg\r"),
            Wait(900),
            Type(b"exit\r"),
        ],
        "slept",
    );
}

#[test]
fn ctrl_c_interrupts_the_foreground() {
    same(
        &bash(),
        &[
            Type(b"sleep 30\r"),
            Type(b"\x03"),
            Type(b"echo $?\r"),
            Type(b"exit\r"),
        ],
        "130",
    );
}

#[test]
fn a_resize_reaches_the_program() {
    same(
        &bash(),
        &[
            Resize(100, 30),
            Type(b"stty size; tput cols\r"),
            Resize(91, 27),
            Type(b"stty size\r"),
            Type(b"exit\r"),
        ],
        "30 100",
    );
}

#[test]
fn vim_edits_and_quits_through_the_alternate_screen() {
    same(
        &["/usr/bin/vim", "-u", "NONE", "-N", "-n", "-i", "NONE"],
        &[Type(b"ihello from vim\x1b"), Type(b":q!\r")],
        "hello from vim",
    );
}

#[test]
fn less_pages_and_quits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("pages");
    let text: String = (1..=200).map(|i| format!("page line {i}\n")).collect();
    std::fs::write(&file, text).expect("write");
    same(
        &["/usr/bin/less", file.to_str().expect("utf-8 path")],
        &[Type(b" "), Type(b"G"), Type(b"q")],
        "page line 200",
    );
}

#[test]
fn htop_starts_and_quits() {
    same_primary(&["/usr/bin/htop"], &[Wait(500), Type(b"q")], "Mem[");
}

#[test]
fn tmux_starts_a_session_and_exits() {
    // tmux's status line carries the clock: only the primary screen it
    // leaves behind is compared.
    same_primary(
        &[
            "/usr/bin/tmux",
            "-f",
            "/dev/null",
            "new-session",
            "/bin/bash --norc --noprofile -i",
        ],
        &[
            Wait(300),
            Type(b"echo in-tmux\r"),
            Type(b"exit\r"),
            Wait(300),
        ],
        "[exited]",
    );
}

#[test]
fn zellij_starts_a_session_and_quits() {
    let found = std::process::Command::new("sh")
        .args(["-c", "command -v zellij"])
        .output()
        .expect("sh");
    let zellij = String::from_utf8_lossy(&found.stdout).trim().to_owned();
    if zellij.is_empty() {
        eprintln!("zellij not installed; skipped");
        return;
    }
    // zellij's status bars carry the session name and clock: only the
    // primary screen it leaves behind is compared.
    same_primary(
        &[&zellij, "options", "--default-shell", "/bin/sh"],
        &[
            Wait(1500),
            Type(b"echo in-zellij\r"),
            Wait(300),
            Type(b"\x11"),
            Wait(800),
        ],
        "Bye from Zellij!",
    );
}
