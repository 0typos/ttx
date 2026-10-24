//! The submission queue of an owned terminal (build step 6, decision 18):
//! a same-uid client asks the proxy to type one line, and the proxy types
//! it only when the line is clear, so nothing is typed blind and the
//! human's keystrokes are never delayed. The line is clear when the slave's
//! foreground is the shell, the shell's OSC 133 markers show a prompt
//! waiting for input (B seen, no C since) with nothing typed at it, and the
//! keyboard has been idle a moment. A non-shell foreground (an editor, ssh,
//! any relay) is refused at once, with the reason; a busy line is waited
//! out up to the client's limit. Injections are recorded as input with
//! source `queue`, the principal, and the bytes.
//!
//!   ttx submit [--principal NAME] [--wait SECS] <terminal id> <text...>
//!
//! The socket is `$XDG_RUNTIME_DIR/ttx/<terminal id>.sock` (else
//! `/tmp/ttx-<uid>/`), in a directory only the user can enter, and peers of
//! another uid are refused as well.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use ttx_frame::Message;
use ttx_frame::queue::{Reply, Submit};
use ttx_model::{Mark, Scanner};

/// Largest request accepted; a line longer than a terminal's input buffer
/// would hold the keyboard back while the shell digests it.
const MAX_REQUEST: usize = 4096;
/// Clients served at once; more are refused.
const MAX_CONNS: usize = 16;
/// Longest wait a client may ask for.
const MAX_WAIT: Duration = Duration::from_secs(600);
/// Keyboard quiet needed before typing for someone else.
const IDLE: Duration = Duration::from_millis(300);
/// How long a client may take to send its request.
const READ_LIMIT: Duration = Duration::from_secs(2);

pub fn socket_path(terminal: &str) -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR").map_or_else(
        || {
            // SAFETY: getuid cannot fail.
            PathBuf::from(format!("/tmp/ttx-{}", unsafe { libc::getuid() }))
        },
        |d| PathBuf::from(d).join("ttx"),
    );
    dir.join(format!("{terminal}.sock"))
}

/// What the proxy knows about the line, from the shell's markers and the
/// keyboard.
#[derive(Default)]
pub struct Line {
    scanner: Scanner,
    marked: bool,
    at_prompt: bool,
    typed: bool,
    last_key: Option<Instant>,
}

impl Line {
    /// Output from the terminal. A line is clean again only once it was
    /// submitted (C): a prompt repainted over a typed buffer (zsh
    /// `reset-prompt`, fish) emits A and B again with the keys still there,
    /// and text the shell draws after B is typeahead it echoes.
    pub fn output(&mut self, data: &[u8]) {
        let (mut marked, mut at_prompt, mut typed) = (self.marked, self.at_prompt, self.typed);
        let mut after_b: Option<usize> = at_prompt.then_some(0);
        self.scanner.feed(data, |i, m| match m {
            Mark::InputStart => {
                marked = true;
                at_prompt = true;
                after_b = Some(i + 1);
            }
            Mark::Executed { .. } => {
                marked = true;
                at_prompt = false;
                typed = false;
                after_b = None;
            }
            Mark::PromptStart | Mark::Finished { .. } => {
                marked = true;
                at_prompt = false;
                after_b = None;
            }
            Mark::Cwd(_) => {}
        });
        if let Some(from) = after_b
            && has_text(data.get(from..).unwrap_or_default())
        {
            typed = true;
        }
        (self.marked, self.at_prompt, self.typed) = (marked, at_prompt, typed);
    }

    pub fn keys(&mut self) {
        self.typed = true;
        self.last_key = Some(Instant::now());
    }

    fn clear(&self) -> bool {
        self.marked
            && self.at_prompt
            && !self.typed
            && self.last_key.is_none_or(|t| t.elapsed() >= IDLE)
    }
}

/// Printable bytes outside escape sequences: text drawn on the line.
fn has_text(data: &[u8]) -> bool {
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            0x1b => {
                i += 1;
                match data.get(i) {
                    Some(b'[') => {
                        i += 1;
                        while i < data.len() && !(0x40..=0x7e).contains(&data[i]) {
                            i += 1;
                        }
                    }
                    Some(b']' | b'P' | b'_' | b'^' | b'X') => {
                        while i < data.len() && data[i] != 0x07 && data[i] != 0x1b {
                            i += 1;
                        }
                        if data.get(i) == Some(&0x1b) {
                            i += 1;
                        }
                    }
                    _ => {}
                }
            }
            0x21..=0x7e | 0x80.. => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Characters that would make the line run differently from how it
/// looks: controls, and invisible or reordering format characters.
fn deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

struct Conn {
    stream: UnixStream,
    buf: Vec<u8>,
    since: Instant,
    request: Option<(Submit, Instant)>,
}

pub struct Queue {
    listener: UnixListener,
    path: PathBuf,
    conns: VecDeque<Conn>,
}

/// What the proxy should type, and for whom.
pub struct Injection {
    pub bytes: Vec<u8>,
    pub principal: String,
}

impl Queue {
    pub fn open(path: &Path) -> anyhow::Result<Queue> {
        let dir = path.parent().context("socket directory")?;
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        // On the /tmp fallback another user could have planted it.
        let meta = std::fs::symlink_metadata(dir)?;
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        anyhow::ensure!(
            meta.is_dir() && std::os::unix::fs::MetadataExt::uid(&meta) == me,
            "{} is not a directory of ours",
            dir.display()
        );
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let _ = std::fs::remove_file(path);
        let listener =
            UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
        listener.set_nonblocking(true)?;
        Ok(Queue {
            listener,
            path: path.to_path_buf(),
            conns: VecDeque::new(),
        })
    }

    /// Descriptors to poll and for what: the listener and clients still
    /// sending for input, waiting clients only for their hangup (a waiting
    /// client is never read again, so its input would wake the loop
    /// forever).
    pub fn fds(&self) -> impl Iterator<Item = (RawFd, libc::c_short)> + '_ {
        std::iter::once((self.listener.as_raw_fd(), libc::POLLIN)).chain(self.conns.iter().map(
            |c| {
                let events = if c.request.is_some() {
                    libc::POLLRDHUP
                } else {
                    libc::POLLIN
                };
                (c.stream.as_raw_fd(), events)
            },
        ))
    }

    /// Whether anything is open besides the listener.
    pub fn busy(&self) -> bool {
        !self.conns.is_empty()
    }

    /// Whether a request waits on the line, so the loop must wake to retry.
    pub fn waiting(&self) -> bool {
        self.conns.iter().any(|c| c.request.is_some())
    }

    /// Accept, read, and decide; returns at most one line to type now.
    /// `foreground` names what holds the terminal when it is not the shell
    /// (asked only when a request is ready).
    pub fn service(
        &mut self,
        line: &mut Line,
        foreground: impl FnOnce() -> Option<String>,
    ) -> Option<Injection> {
        self.tidy();
        let i = self.conns.iter().position(|c| c.request.is_some())?;
        if self.conns[i]
            .request
            .as_ref()
            .is_some_and(|(r, _)| !r.argv.is_empty())
        {
            if let Some(mut c) = self.conns.remove(i) {
                reply(
                    &mut c.stream,
                    false,
                    "not an agent-owned terminal: submit a line instead",
                );
            }
            return None;
        }
        self.decide(i, line, foreground)
    }

    /// Agent-owned terminals: the next argv to execute, with the client
    /// to answer once it has run. `idle` is false while a command runs.
    pub fn take_exec(&mut self, idle: bool) -> Option<(Submit, UnixStream)> {
        self.tidy();
        let i = self.conns.iter().position(|c| c.request.is_some())?;
        let (req, _) = self.conns[i].request.clone()?;
        let refuse = |q: &mut Queue, why: &str| {
            if let Some(mut c) = q.conns.remove(i) {
                reply(&mut c.stream, false, why);
            }
            None
        };
        if req.argv.is_empty() {
            return refuse(self, "an agent-owned terminal executes argv: use `ttx run`");
        }
        if req.argv.iter().any(|a| a.chars().any(|c| c == '\0')) {
            return refuse(self, "NUL in the argv");
        }
        if is_privacy_command(&req.argv.join(" ")) {
            return refuse(
                self,
                "privacy controls cannot be submitted through the queue",
            );
        }
        if !idle {
            return None;
        }
        let c = self.conns.remove(i)?;
        let stream = c.stream;
        let _ = stream.set_nonblocking(false);
        Some((req, stream))
    }

    /// Accept, read requests, and drop clients that are done for.
    fn tidy(&mut self) {
        self.accept();
        for c in &mut self.conns {
            if c.request.is_none() {
                read_request(c);
            }
        }
        // Drop clients that sent garbage, took too long, hung up while
        // waiting, or waited past their limit.
        self.conns.retain_mut(|c| match &c.request {
            Some((_, deadline)) => {
                if hung_up(&c.stream) {
                    return false;
                }
                if Instant::now() >= *deadline {
                    reply(&mut c.stream, false, "the line did not clear in time");
                    return false;
                }
                true
            }
            None => {
                if c.since.elapsed() > READ_LIMIT || c.buf.len() > MAX_REQUEST + 4 {
                    reply(&mut c.stream, false, "no request");
                    return false;
                }
                true
            }
        });
    }

    fn decide(
        &mut self,
        i: usize,
        line: &mut Line,
        foreground: impl FnOnce() -> Option<String>,
    ) -> Option<Injection> {
        let (req, _) = self.conns[i].request.clone()?;
        let refuse = |q: &mut Queue, why: &str| {
            if let Some(mut c) = q.conns.remove(i) {
                reply(&mut c.stream, false, why);
            }
        };
        if req.text.chars().any(deceptive) {
            refuse(self, "control or invisible format characters in the text");
            return None;
        }
        // Decision 17: privacy controls are never invoked through the
        // queue (the daemon also wants the caller in the terminal's
        // foreground, which a typed line would satisfy). Best effort: a
        // script or an indirection (`sh -c`, a variable) gets past this
        // text check; proxy attestation of keyboard-side input is the fix.
        if is_privacy_command(&req.text) {
            refuse(
                self,
                "privacy controls cannot be submitted through the queue",
            );
            return None;
        }
        if let Some(fg) = foreground() {
            refuse(self, &format!("the foreground is {fg}, not the shell"));
            return None;
        }
        if !line.marked {
            refuse(
                self,
                "the shell sends no prompt markers (OSC 133): line state unknown",
            );
            return None;
        }
        if !line.clear() {
            return None;
        }
        let mut c = self.conns.remove(i)?;
        reply(&mut c.stream, true, "");
        // Typed: not clear again until the next prompt.
        line.at_prompt = false;
        let mut bytes = req.text.into_bytes();
        bytes.push(b'\r');
        Some(Injection {
            bytes,
            principal: req.principal,
        })
    }

    fn accept(&mut self) {
        while let Ok((mut stream, _)) = self.listener.accept() {
            if !same_uid(&stream) || stream.set_nonblocking(true).is_err() {
                continue;
            }
            if self.conns.len() >= MAX_CONNS {
                reply(&mut stream, false, "too many submissions waiting");
                continue;
            }
            self.conns.push_back(Conn {
                stream,
                buf: Vec::new(),
                since: Instant::now(),
                request: None,
            });
        }
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        for mut c in self.conns.drain(..) {
            reply(&mut c.stream, false, "the terminal closed");
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// `ttx untrack`, `ttx track`, `ttx private`, however the line starts the
/// program (a path, `command`, `exec`, an env assignment).
fn is_privacy_command(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    words.windows(2).any(|w| {
        let prog = w[0].rsplit('/').next().unwrap_or(w[0]);
        prog == "ttx" && matches!(w[1], "untrack" | "track" | "private")
    })
}

fn read_request(c: &mut Conn) {
    let mut chunk = [0u8; 4096];
    loop {
        match c.stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => c.buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
        if c.buf.len() > MAX_REQUEST + 4 {
            return;
        }
    }
    let Some(len) = c
        .buf
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    else {
        return;
    };
    if len > MAX_REQUEST || c.buf.len() < 4 + len {
        return;
    }
    if let Ok(req) = Submit::decode(&c.buf[4..4 + len]) {
        let wait = Duration::from_millis(u64::from(req.wait_ms)).min(MAX_WAIT);
        c.request = Some((req, Instant::now() + wait));
    } else {
        c.buf.resize(MAX_REQUEST + 5, 0);
    }
}

/// The client closed its end (a waiting client sends nothing more).
fn hung_up(stream: &UnixStream) -> bool {
    let mut b = [0u8; 1];
    // SAFETY: a one-byte peek into a valid buffer.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            b.as_mut_ptr().cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    n == 0 || (n < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock)
}

fn reply(stream: &mut UnixStream, typed: bool, refused: &str) {
    send_reply(
        stream,
        &Reply {
            typed,
            refused: refused.to_owned(),
            exit_code: 0,
        },
    );
}

/// Answer a client, giving up rather than blocking the proxy.
pub fn send_reply(stream: &mut UnixStream, r: &Reply) {
    let msg = r.encode_to_vec();
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
    let len = u32::try_from(msg.len()).unwrap_or(0).to_le_bytes();
    let _ = stream.write_all(&len).and_then(|()| stream.write_all(&msg));
}

fn same_uid(stream: &UnixStream) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    // SAFETY: getuid cannot fail.
    rc == 0 && cred.uid == unsafe { libc::getuid() }
}

/// `ttx submit`.
pub fn submit(args: &[String]) -> anyhow::Result<()> {
    let usage = "usage: ttx submit [--principal NAME] [--wait SECS] <terminal id> <text...>";
    let (mut req, rest) = flags(args)?;
    let [terminal, words @ ..] = rest else {
        anyhow::bail!(usage);
    };
    anyhow::ensure!(!words.is_empty(), usage);
    req.text = words.join(" ");
    let r = ask(terminal, &req)?;
    if r.typed {
        Ok(())
    } else {
        anyhow::bail!("refused: {}", r.refused)
    }
}

/// `ttx run [--principal NAME] [--wait SECS] <terminal id> -- <argv...>`:
/// execute an exact argv on an agent-owned terminal, wait for it, and
/// leave with its exit code.
pub fn run(args: &[String]) -> anyhow::Result<i32> {
    let usage = "usage: ttx run [--principal NAME] [--wait SECS] [--env NAME=value]... <terminal id> -- <argv...>";
    let (mut req, rest) = flags(args)?;
    let [terminal, sep, argv @ ..] = rest else {
        anyhow::bail!(usage);
    };
    anyhow::ensure!(sep == "--" && !argv.is_empty(), usage);
    req.argv = argv.to_vec();
    req.cwd = std::env::current_dir()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    let r = ask(terminal, &req)?;
    if r.typed {
        return Ok(r.exit_code);
    }
    // Not run: 127 when there was nothing to run, 125 otherwise, so a
    // caller can tell these from the command's own failures (as env(1)).
    eprintln!("ttx: refused: {}", r.refused);
    Ok(if r.refused.contains("not found") {
        127
    } else {
        125
    })
}

fn flags(args: &[String]) -> anyhow::Result<(Submit, &[String])> {
    let mut req = Submit {
        principal: std::env::var("TTX_PRINCIPAL").unwrap_or_else(|_| "local".into()),
        wait_ms: 10_000,
        ..Submit::default()
    };
    let mut rest = args;
    loop {
        match rest {
            [flag, v, more @ ..] if flag == "--principal" => {
                req.principal.clone_from(v);
                rest = more;
            }
            [flag, v, more @ ..] if flag == "--env" => {
                anyhow::ensure!(v.contains('='), "--env takes NAME=value");
                req.env.push(v.clone());
                rest = more;
            }
            [flag, v, more @ ..] if flag == "--wait" => {
                let secs: f64 = v.parse().context("--wait takes seconds")?;
                req.wait_ms = (secs * 1000.0) as u32;
                rest = more;
            }
            _ => return Ok((req, rest)),
        }
    }
}

fn ask(terminal: &str, req: &Submit) -> anyhow::Result<Reply> {
    let path = socket_path(terminal);
    let mut s = UnixStream::connect(&path).with_context(|| {
        format!(
            "connect to {} (is the terminal owned and open?)",
            path.display()
        )
    })?;
    let msg = req.encode_to_vec();
    s.write_all(
        &u32::try_from(msg.len())
            .context("request too long")?
            .to_le_bytes(),
    )?;
    s.write_all(&msg)?;
    let mut len = [0u8; 4];
    s.read_exact(&mut len).context("no reply")?;
    let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
    s.read_exact(&mut body)?;
    Reply::decode(body.as_slice()).context("bad reply")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_commands_are_recognised_however_they_are_spelled() {
        for t in [
            "ttx untrack",
            "  /usr/bin/ttx track pts3",
            "env A=1 ttx private",
            "echo hi; ttx untrack",
        ] {
            assert!(is_privacy_command(t), "{t}");
        }
        for t in ["ttx list", "echo ttx", "cargo test untrack"] {
            assert!(!is_privacy_command(t), "{t}");
        }
    }

    #[test]
    fn the_line_is_clear_only_at_an_untouched_prompt() {
        let mut l = Line::default();
        assert!(!l.clear(), "no markers yet");
        l.output(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        assert!(l.clear());
        l.keys();
        assert!(!l.clear(), "the human is typing");
        l.output(b"ls\r\n\x1b]133;C\x07");
        assert!(!l.clear(), "a command runs");
        l.output(b"\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07");
        assert!(!l.clear(), "keys were just pressed");
        l.last_key = Some(Instant::now() - IDLE);
        assert!(l.clear());
    }

    #[test]
    fn typeahead_or_a_repainted_prompt_keeps_the_line_dirty() {
        let mut l = Line::default();
        l.output(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        l.output(b"sleep 1\r\n\x1b]133;C\x07");
        // Typed during the sleep, redrawn after the next B.
        l.output(b"\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07git st");
        assert!(!l.clear(), "typeahead echoed after B");
        let mut l = Line::default();
        l.output(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        l.keys();
        l.last_key = Some(Instant::now() - IDLE);
        l.output(b"\x1b]133;A\x07\x1b[K$ \x1b]133;B\x07");
        assert!(!l.clear(), "a repaint keeps the typed buffer");
        // Only the submission cleans it.
        l.output(b"\r\n\x1b]133;C\x07\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07");
        assert!(l.clear());
    }

    #[test]
    fn deceptive_characters_are_refused() {
        assert!("ls\u{202e}".chars().any(deceptive));
        assert!("a\u{2028}b".chars().any(deceptive));
        assert!(!"ls -l ü".chars().any(deceptive));
    }
}
