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
//! The socket is `$XDG_RUNTIME_DIR/ttx/<terminal id>.sock` (else
//! `/tmp/ttx-<uid>/`), in a directory only the user can enter, and peers of
//! another uid are refused as well.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::mem;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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
    /// Commands the shell reported executed (OSC 133 C) so far.
    executed: u64,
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
                self.executed += 1;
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

    /// How many commands the shell has reported executed.
    pub fn executed(&self) -> u64 {
        self.executed
    }

    /// The keyboard has been quiet a while.
    pub fn quiet(&self) -> bool {
        self.last_key.is_none_or(|t| t.elapsed() >= IDLE)
    }

    pub fn keys(&mut self) {
        self.typed = true;
        self.last_key = Some(Instant::now());
    }

    /// A shell prompt waiting, nothing typed at it, the keyboard quiet.
    pub fn clear(&self) -> bool {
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
    grant: Grant,
    /// The daemon sent this over the proxy's root-only control socket and
    /// names the sender itself: there is no grant to check.
    vouched: bool,
}

/// Checks a bearer grant (decision 19): the daemon over its socket for a
/// `ttx shell`, in-process for a multiplexer linking this core (decision
/// 26). Called off the proxy's loop; may block.
pub trait Verifier: Send + Sync {
    /// The principal the grant names and when it expires, if `token` may
    /// use `bit` on this terminal now.
    fn check(&self, token: &str, bit: char) -> Result<Checked, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub principal: String,
    pub expires_unix_ns: u64,
}

/// Where a request's grant stands. Checked once on arrival and again the
/// moment it would be used, so a revocation or expiry in between holds.
enum Grant {
    Unchecked,
    Checking(std::sync::mpsc::Receiver<Result<Checked, String>>),
    Held(Checked),
    Rechecking(std::sync::mpsc::Receiver<Result<Checked, String>>),
}

pub struct Queue {
    verifier: std::sync::Arc<dyn Verifier>,
    /// Refusals since the caller last took them, for the record.
    refusals: Vec<String>,
    listener: UnixListener,
    path: PathBuf,
    conns: VecDeque<Conn>,
}

/// What the proxy should type, and for whom.
pub struct Injection {
    pub bytes: Vec<u8>,
    pub principal: String,
    /// Raw input (`w`), not a submitted line.
    pub raw: bool,
}

impl Queue {
    pub fn open(path: &Path, verifier: std::sync::Arc<dyn Verifier>) -> std::io::Result<Queue> {
        let dir = path
            .parent()
            .ok_or_else(|| std::io::Error::other("socket path has no directory"))?;
        std::fs::create_dir_all(dir)?;
        // On the /tmp fallback another user could have planted it.
        let meta = std::fs::symlink_metadata(dir)?;
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        if !(meta.is_dir() && std::os::unix::fs::MetadataExt::uid(&meta) == me) {
            return Err(std::io::Error::other(format!(
                "{} is not a directory of ours",
                dir.display()
            )));
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        listener.set_nonblocking(true)?;
        Ok(Queue {
            verifier,
            refusals: Vec::new(),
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
        no_echo: bool,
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
        if self.conns[i]
            .request
            .as_ref()
            .is_some_and(|(r, _)| !r.raw.is_empty())
        {
            return self.decide_raw(i, line, no_echo);
        }
        self.decide(i, line, foreground)
    }

    /// Raw input: typed once the keyboard is quiet, whatever the line
    /// shows; never into a password read, never a privacy control.
    fn decide_raw(&mut self, i: usize, line: &mut Line, no_echo: bool) -> Option<Injection> {
        let (req, _) = self.conns[i].request.clone()?;
        if !req.text.is_empty() {
            self.refuse(i, "raw input or text, not both");
            return None;
        }
        // One answer a submission: bytes after a return would land in
        // whatever reads next (a password prompt), unchecked.
        if req
            .raw
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .is_some_and(|at| at + 1 < req.raw.len())
        {
            self.refuse(i, "raw input ends at its first return: send the rest after");
            return None;
        }
        if is_privacy_command(&String::from_utf8_lossy(&req.raw)) {
            self.refuse(i, "privacy controls cannot be submitted through the queue");
            return None;
        }
        if no_echo {
            self.refuse(i, "a password is being read: no raw input then");
            return None;
        }
        let quiet = line.quiet();
        let principal = match self.grant(i, quiet) {
            None => return None,
            Some(Err(why)) => {
                self.refuse(i, &why);
                return None;
            }
            Some(Ok(p)) if line.quiet() => p,
            Some(Ok(_)) => {
                if let Some(c) = self.conns.get_mut(i) {
                    c.grant = Grant::Unchecked;
                }
                return None;
            }
        };
        let mut c = self.conns.remove(i)?;
        reply(&mut c.stream, true, "");
        // Not an untouched prompt until the next one: no `x` line on top.
        line.typed = true;
        Some(Injection {
            bytes: req.raw,
            principal,
            raw: true,
        })
    }

    /// Agent-owned terminals: the next argv to execute, with the client
    /// to answer once it has run. `idle` is false while a command runs.
    pub fn take_exec(&mut self, idle: bool) -> Option<(Submit, UnixStream)> {
        self.tidy();
        let i = self.conns.iter().position(|c| c.request.is_some())?;
        let (req, _) = self.conns[i].request.clone()?;
        if req.argv.is_empty() || !req.raw.is_empty() {
            {
                self.refuse(
                    i,
                    "an agent-owned terminal executes argv: use `ttx exec --session`",
                );
                return None;
            }
        }
        if req.argv.iter().any(|a| a.chars().any(|c| c == '\0')) {
            {
                self.refuse(i, "NUL in the argv");
                return None;
            }
        }
        if is_privacy_command(&req.argv.join(" ")) {
            {
                self.refuse(i, "privacy controls cannot be submitted through the queue");
                return None;
            }
        }
        let principal = match self.grant(i, idle) {
            None => return None,
            Some(Err(why)) => {
                self.refuse(i, &why);
                return None;
            }
            // Checked again just now; still idle, or wait for the next turn.
            Some(Ok(p)) if idle => p,
            Some(Ok(_)) => {
                if let Some(c) = self.conns.get_mut(i) {
                    c.grant = Grant::Unchecked;
                }
                return None;
            }
        };
        let c = self.conns.remove(i)?;
        let stream = c.stream;
        let _ = stream.set_nonblocking(false);
        let mut req = req;
        // The grant names the principal, not the client.
        req.principal = principal;
        Some((req, stream))
    }

    /// Refusals since the last call, each with its reason, for the record.
    pub fn take_refusals(&mut self) -> Vec<String> {
        std::mem::take(&mut self.refusals)
    }

    /// Where request `i`'s grant stands: `Some(Ok(principal))` once it has
    /// passed its final check, `Some(Err)` to refuse, `None` to wait.
    /// `now` asks for the final check: the request would be used now.
    fn grant(&mut self, i: usize, now: bool) -> Option<Result<String, String>> {
        let token = self.conns[i].request.as_ref()?.0.grant.clone();
        let bit = bit_for(&self.conns[i].request.as_ref()?.0);
        // A line the daemon relays for a service key's holder carries its
        // grant, and is checked like any other client's.
        if self.conns[i].vouched && token.is_empty() {
            // The daemon vouches for keys alone: never a line run for a
            // principal it named, never an argv.
            return Some(if bit == 'w' {
                Ok(self.conns[i].request.as_ref()?.0.principal.clone())
            } else {
                Err("the daemon sends raw input only".into())
            });
        }
        if token.is_empty() {
            return Some(Err(
                "a token is required: `ttx token issue` from the terminal, then TTX_TOKEN".into(),
            ));
        }
        let c = &mut self.conns[i];
        match std::mem::replace(&mut c.grant, Grant::Unchecked) {
            Grant::Unchecked => {
                c.grant = Grant::Checking(spawn_check(&self.verifier, &token, bit));
                None
            }
            Grant::Checking(rx) => match rx.try_recv() {
                Ok(Ok(checked)) => {
                    c.grant = Grant::Held(checked);
                    None
                }
                Ok(Err(why)) => Some(Err(why)),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    c.grant = Grant::Checking(rx);
                    None
                }
                Err(_) => Some(Err("the token check failed".into())),
            },
            Grant::Held(checked) => {
                if now_unix_ns() >= checked.expires_unix_ns {
                    return Some(Err("the token has expired".into()));
                }
                c.grant = if now {
                    Grant::Rechecking(spawn_check(&self.verifier, &token, bit))
                } else {
                    Grant::Held(checked)
                };
                None
            }
            Grant::Rechecking(rx) => match rx.try_recv() {
                Ok(Ok(checked)) => Some(Ok(checked.principal)),
                Ok(Err(why)) => Some(Err(why)),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    c.grant = Grant::Rechecking(rx);
                    None
                }
                Err(_) => Some(Err("the token check failed".into())),
            },
        }
    }

    /// Answer request `i` with a refusal, and keep the reason for the
    /// record.
    fn refuse(&mut self, i: usize, why: &str) {
        if let Some(mut c) = self.conns.remove(i) {
            // The token is a secret: nothing of it goes on record. Whom the
            // daemon vouched for is not.
            let from = match &c.request {
                Some((req, _)) if c.vouched => format!(" (from {})", req.principal),
                _ => String::new(),
            };
            self.refusals.push(format!("refused: {why}{from}"));
            reply(&mut c.stream, false, why);
        }
    }

    /// Accept, read requests, and drop clients that are done for.
    fn tidy(&mut self) {
        self.accept();
        for c in &mut self.conns {
            if c.request.is_none() {
                read_request(c);
            }
            if let (Some((req, _)), Grant::Unchecked) = (&c.request, &c.grant)
                && !req.grant.is_empty()
            {
                c.grant = Grant::Checking(spawn_check(&self.verifier, &req.grant, bit_for(req)));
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
        if req.text.chars().any(deceptive) {
            self.refuse(i, "control or invisible format characters in the text");
            return None;
        }
        // Decision 17: privacy controls are never invoked through the
        // queue (the daemon also wants the caller in the terminal's
        // foreground, which a typed line would satisfy). Best effort: a
        // script or an indirection (`sh -c`, a variable) gets past this
        // text check; proxy attestation of keyboard-side input is the fix.
        if is_privacy_command(&req.text) {
            self.refuse(i, "privacy controls cannot be submitted through the queue");
            return None;
        }
        if let Some(fg) = foreground() {
            self.refuse(i, &format!("the foreground is {fg}, not the shell"));
            return None;
        }
        if !line.marked {
            self.refuse(
                i,
                "the shell sends no prompt markers (OSC 133): line state unknown",
            );
            return None;
        }
        let clear = line.clear();
        let principal = match self.grant(i, clear) {
            None => return None,
            Some(Err(why)) => {
                self.refuse(i, &why);
                return None;
            }
            // Checked again just now; the line may have changed meanwhile.
            Some(Ok(p)) if line.clear() => p,
            Some(Ok(_)) => {
                if let Some(c) = self.conns.get_mut(i) {
                    c.grant = Grant::Unchecked;
                }
                return None;
            }
        };
        let mut c = self.conns.remove(i)?;
        reply(&mut c.stream, true, "");
        // Typed: not clear again until the next prompt.
        line.at_prompt = false;
        let mut bytes = req.text.into_bytes();
        bytes.push(b'\r');
        Some(Injection {
            bytes,
            principal,
            raw: false,
        })
    }

    /// Take a connection the daemon vouches for (see `Control::take_vouched`).
    /// Its request is read and decided like any other, by the same rules.
    pub fn admit(&mut self, mut stream: UnixStream) {
        if self.conns.len() >= MAX_CONNS {
            reply(&mut stream, false, "too many submissions waiting");
            return;
        }
        self.conns.push_back(Conn {
            stream,
            buf: Vec::new(),
            since: Instant::now(),
            request: None,
            grant: Grant::Unchecked,
            vouched: true,
        });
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
                grant: Grant::Unchecked,
                vouched: false,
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

/// `ttx shell`'s options and their values: from `--` or the first other word on,
/// the words are a command's.
fn shell_options<'a>(rest: &[&'a str]) -> Vec<&'a str> {
    let mut value = false;
    rest.iter()
        .copied()
        .take_while(|word| {
            let was = mem::replace(
                &mut value,
                matches!(*word, "--group" | "--token" | "--grant" | "--name"),
            );
            was || (word.starts_with('-') && *word != "--")
        })
        .collect()
}

/// `ttx capture untrack`, `track`, `pause`, `resume`, `ttx private` (and its first
/// process, `__private`), `ttx token ...` (and the older `ttx grant ...`, should an
/// older ttx be installed), `ttx issuer ...` (and the older `ttx key ...`), `ttx shell
/// group ...`, `ttx shell --agent --token` (it issues a token; the older `ttx agent shell --token`, and `--grant`,
/// too), `ttx store delete` and `prune`, and their old top-level names, however the
/// line starts the program (a path, `command`, `exec`, an env assignment).
fn is_privacy_command(text: &str) -> bool {
    let words: Vec<&str> = text.split_whitespace().collect();
    words.windows(2).enumerate().any(|(at, w)| {
        let prog = w[0].rsplit('/').next().unwrap_or(w[0]);
        let then = words.get(at + 2).copied();
        prog == "ttx"
            && match w[1] {
                "untrack" | "track" | "pause" | "resume" | "private" | "__private" | "token"
                | "grant" | "revoke" | "delete" | "lock" | "unlock" | "issuer" | "key" => true,
                "capture" => matches!(then, Some("untrack" | "track" | "pause" | "resume")),
                "store" => matches!(then, Some("delete" | "prune")),
                "shell" => {
                    then == Some("group") || {
                        let opts = shell_options(&words[at + 2..]);
                        opts.contains(&"--agent")
                            && opts
                                .iter()
                                .any(|w| w.starts_with("--token") || w.starts_with("--grant"))
                    }
                }
                "agent" => {
                    then == Some("shell")
                        && words[at + 3..]
                            .iter()
                            .any(|w| w.starts_with("--token") || w.starts_with("--grant"))
                }
                _ => false,
            }
    })
}

/// Run `verifier.check(token, 'x')` on a thread of its own.
/// The bit a request needs: `x` for a line or an argv, `w` for raw input
/// alone.
fn bit_for(req: &Submit) -> char {
    if req.raw.is_empty() || !req.argv.is_empty() {
        'x'
    } else {
        'w'
    }
}

fn spawn_check(
    verifier: &std::sync::Arc<dyn Verifier>,
    token: &str,
    bit: char,
) -> std::sync::mpsc::Receiver<Result<Checked, String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let verifier = std::sync::Arc::clone(verifier);
    let token = token.to_owned();
    std::thread::spawn(move || {
        let _ = tx.send(verifier.check(&token, bit));
    });
    rx
}

fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_commands_are_recognised_however_they_are_spelled() {
        for t in [
            "ttx untrack",
            "  /usr/bin/ttx track pts3",
            "ttx pause because",
            "ttx resume",
            "ttx delete 01a174cb-d9a3-7e92-8952-afbfc943d3fa",
            "env A=1 ttx private",
            "/usr/bin/ttx __private sh",
            "echo hi; ttx untrack",
            "ttx capture untrack",
            "  /usr/bin/ttx capture track pts3",
            "ttx capture pause --for 1m because",
            "ttx capture resume",
            "ttx store delete 01a174cb-d9a3-7e92-8952-afbfc943d3fa",
            "ttx store prune --older-than 1h --yes",
            "ttx token issue x",
            "ttx token unlock --proxy 1",
            "ttx token issue --session build ci",
            "ttx grant issue x",
            "ttx agent shell --token ci",
            "/usr/bin/ttx agent shell --token=ci",
            "ttx agent shell --grant ci",
            "ttx shell --agent --token ci",
            "/usr/bin/ttx shell --token=ci --group prod --agent",
            "ttx shell --group prod --token ci --agent",
            "ttx key create ci --session x",
            "ttx issuer create ci --session x",
            "ttx issuer approve 01a174cb-d9a3-7e92-8952-afbfc943d3fa",
            "ttx key approve 01a174cb-d9a3-7e92-8952-afbfc943d3fa",
            "ttx shell group add build deploy",
        ] {
            assert!(is_privacy_command(t), "{t}");
        }
        for t in [
            "ttx list",
            "echo ttx",
            "cargo test untrack",
            "ttx capture level",
            "ttx shell list",
            "ttx store status",
            "ttx store status --json",
            "ttx capture",
            "ttx capture notify",
            "ttx agent shell",
            "ttx agent run abc -- ls --token",
            "ttx agent submit abc ls",
            "ttx shell --agent",
            "ttx shell -- prog --agent --token x",
            "ttx shell prog --agent --token x",
            "ttx shell --group prod prog --agent --token x",
            "ttx exec --session abc -- ls --token",
            "ttx send --raw abc q",
        ] {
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

    #[test]
    fn an_agents_terminal_refuses_a_relayed_line_even_with_a_good_grant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut q = Queue::open(
            &dir.path().join("q.sock"),
            std::sync::Arc::new(Stub(u64::MAX)),
        )
        .expect("open");
        let (mut ours, theirs) = UnixStream::pair().expect("pair");
        theirs.set_nonblocking(true).expect("nonblocking");
        q.admit(theirs);
        let msg = Submit {
            text: "rm -rf build".into(),
            grant: "good".into(),
            wait_ms: 5000,
            ..Submit::default()
        }
        .encode_to_vec();
        ours.write_all(&u32::try_from(msg.len()).expect("len").to_le_bytes())
            .expect("write");
        ours.write_all(&msg).expect("write");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            // An agent's terminal runs argv only, as `ttx shell --agent` serves it.
            assert!(q.take_exec(true).is_none(), "nothing runs");
            if let Some(why) = q.take_refusals().pop() {
                assert!(why.contains("executes argv"), "{why}");
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the queue never answered");
    }

    #[test]
    fn every_character_the_queue_refuses_a_key_request_reason_refuses_too() {
        // ttxd checks a key request's reason with `ttx_api::hidden`, which
        // must refuse at least what a submitted line may not hold.
        let refused = (0..=0x10ffff)
            .filter_map(char::from_u32)
            .filter(|&c| deceptive(c));
        for c in refused {
            assert!(ttx_api::hidden(c), "{:?}", c);
        }
    }

    #[test]
    fn a_relayed_line_with_a_grant_is_checked_as_any_clients_is() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut q = Queue::open(
            &dir.path().join("q.sock"),
            std::sync::Arc::new(Stub(u64::MAX)),
        )
        .expect("open");
        let mut line = Line::default();
        line.output(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        let mut answer = |line: &mut Line, grant: &str| {
            let (mut ours, theirs) = UnixStream::pair().expect("pair");
            theirs.set_nonblocking(true).expect("nonblocking");
            q.admit(theirs);
            let msg = Submit {
                text: "make test".into(),
                grant: grant.into(),
                // The daemon cannot name the principal of a relayed line.
                principal: "root pid 7 (ttx)".into(),
                wait_ms: 5000,
                ..Submit::default()
            }
            .encode_to_vec();
            ours.write_all(&u32::try_from(msg.len()).expect("len").to_le_bytes())
                .expect("write");
            ours.write_all(&msg).expect("write");
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(5) {
                if let Some(inj) = q.service(line, false, || None) {
                    return Ok(inj.principal);
                }
                if let Some(why) = q.take_refusals().pop() {
                    return Err(why);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("the queue never answered");
        };
        assert_eq!(answer(&mut line, "good"), Ok("uid1/agent".into()));
        line.output(b"\x1b]133;C\x07\x1b]133;A\x07$ \x1b]133;B\x07");
        let refused = answer(&mut line, "stolen").expect_err("a bad grant");
        assert!(refused.contains("no such token"), "{refused}");
    }

    struct Stub(u64);

    impl Verifier for Stub {
        fn check(&self, token: &str, _: char) -> Result<Checked, String> {
            if token == "good" {
                Ok(Checked {
                    principal: "uid1/agent".into(),
                    expires_unix_ns: self.0,
                })
            } else {
                Err("no such token".into())
            }
        }
    }

    /// Send `argv` with `grant` to a queue and drive it until it answers.
    fn exec_with(grant: &str, expires: u64) -> (Option<Submit>, Vec<String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("q.sock");
        let mut q = Queue::open(&path, std::sync::Arc::new(Stub(expires))).expect("open");
        let mut client = UnixStream::connect(&path).expect("connect");
        let msg = Submit {
            argv: vec!["/bin/true".into()],
            grant: grant.into(),
            wait_ms: 5000,
            ..Submit::default()
        }
        .encode_to_vec();
        client
            .write_all(&u32::try_from(msg.len()).expect("len").to_le_bytes())
            .expect("write");
        client.write_all(&msg).expect("write");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Some((req, _)) = q.take_exec(true) {
                return (Some(req), q.take_refusals());
            }
            let refused = q.take_refusals();
            if !refused.is_empty() {
                return (None, refused);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the queue never answered");
    }

    #[test]
    fn a_grant_is_checked_and_names_the_principal() {
        let (req, refused) = exec_with("good", u64::MAX);
        assert!(refused.is_empty(), "{refused:?}");
        assert_eq!(req.expect("ran").principal, "uid1/agent");
    }

    #[test]
    fn a_missing_unknown_or_expired_grant_is_refused_and_recorded() {
        let (req, refused) = exec_with("", u64::MAX);
        assert!(
            req.is_none() && refused[0].contains("a token is required"),
            "{refused:?}"
        );
        let (req, refused) = exec_with("bad", u64::MAX);
        assert!(
            req.is_none() && refused[0].contains("no such token"),
            "{refused:?}"
        );
        // Checked once, then expired by the time it would be used.
        let (req, refused) = exec_with("good", 1);
        assert!(
            req.is_none() && refused[0].contains("expired"),
            "{refused:?}"
        );
    }

    /// A verifier that grants only the bit `w`.
    struct OnlyW;

    impl Verifier for OnlyW {
        fn check(&self, _: &str, bit: char) -> Result<Checked, String> {
            if bit == 'w' {
                Ok(Checked {
                    principal: "uid1/agent".into(),
                    expires_unix_ns: u64::MAX,
                })
            } else {
                Err(format!("the grant does not hold {bit}"))
            }
        }
    }

    /// Send raw keys to a queue and serve it until it answers.
    fn raw_with(raw: &[u8], no_echo: bool) -> (Option<Injection>, Vec<String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("q.sock");
        let mut q = Queue::open(&path, std::sync::Arc::new(OnlyW)).expect("open");
        let mut client = UnixStream::connect(&path).expect("connect");
        let msg = Submit {
            raw: raw.to_vec(),
            grant: "good".into(),
            wait_ms: 5000,
            ..Submit::default()
        }
        .encode_to_vec();
        client
            .write_all(&u32::try_from(msg.len()).expect("len").to_le_bytes())
            .expect("write");
        client.write_all(&msg).expect("write");
        let mut line = Line::default();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Some(inj) = q.service(&mut line, no_echo, || None) {
                assert!(line.typed, "the line is no longer an untouched prompt");
                return (Some(inj), q.take_refusals());
            }
            let refused = q.take_refusals();
            if !refused.is_empty() {
                return (None, refused);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the queue never answered");
    }

    #[test]
    fn raw_keys_need_w_and_stop_at_a_password_or_their_first_return() {
        let (inj, refused) = raw_with(b"y\r", false);
        let inj = inj.expect("typed");
        assert!(refused.is_empty(), "{refused:?}");
        assert!(inj.raw && inj.bytes == b"y\r" && inj.principal == "uid1/agent");
        let (inj, refused) = raw_with(b"y\r", true);
        assert!(
            inj.is_none() && refused[0].contains("password"),
            "{refused:?}"
        );
        let (inj, refused) = raw_with(b"y\rhunter2\r", false);
        assert!(
            inj.is_none() && refused[0].contains("first return"),
            "{refused:?}"
        );
        let (inj, refused) = raw_with(b"ttx untrack\r", false);
        assert!(
            inj.is_none() && refused[0].contains("privacy"),
            "{refused:?}"
        );
    }

    /// Hand the queue one request the way the daemon's control socket does, or
    /// the way a local client does, and serve it until it answers.
    fn sent(raw: &[u8], vouched: bool, no_echo: bool) -> (Option<Injection>, Vec<String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("q.sock");
        // A verifier that would refuse anything it was asked.
        struct Nobody;
        impl Verifier for Nobody {
            fn check(&self, _: &str, _: char) -> Result<Checked, String> {
                Err("no such token".into())
            }
        }
        let mut q = Queue::open(&path, std::sync::Arc::new(Nobody)).expect("open");
        let mut client = if vouched {
            let (ours, theirs) = UnixStream::pair().expect("pair");
            theirs.set_nonblocking(true).expect("nonblocking");
            q.admit(theirs);
            ours
        } else {
            UnixStream::connect(&path).expect("connect")
        };
        let msg = Submit {
            raw: raw.to_vec(),
            principal: "root pid 7 (ttx)".into(),
            wait_ms: 5000,
            ..Submit::default()
        }
        .encode_to_vec();
        client
            .write_all(&u32::try_from(msg.len()).expect("len").to_le_bytes())
            .expect("write");
        client.write_all(&msg).expect("write");
        let mut line = Line::default();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            if let Some(inj) = q.service(&mut line, no_echo, || None) {
                return (Some(inj), q.take_refusals());
            }
            let refused = q.take_refusals();
            if !refused.is_empty() {
                return (None, refused);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the queue never answered");
    }

    /// Why the queue refuses a daemon-vouched request that is not raw keys.
    fn refused_vouched(mut msg: Submit) -> String {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut q =
            Queue::open(&dir.path().join("q.sock"), std::sync::Arc::new(OnlyW)).expect("open");
        let (mut ours, theirs) = UnixStream::pair().expect("pair");
        theirs.set_nonblocking(true).expect("nonblocking");
        q.admit(theirs);
        let runs = !msg.argv.is_empty();
        msg.principal = "root pid 7 (ttx)".into();
        msg.wait_ms = 5000;
        let msg = msg.encode_to_vec();
        ours.write_all(&u32::try_from(msg.len()).expect("len").to_le_bytes())
            .expect("write");
        ours.write_all(&msg).expect("write");
        let mut line = Line::default();
        // A prompt waiting for input, so that only the rule under test refuses.
        line.output(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            // A shell's terminal types lines; an agent's executes an argv.
            let typed = if runs {
                q.take_exec(true).is_some()
            } else {
                q.service(&mut line, false, || None).is_some()
            };
            assert!(!typed, "the daemon's word ran something other than keys");
            if let Some(why) = q.take_refusals().pop() {
                return why;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the queue never answered");
    }

    #[test]
    fn input_the_daemon_vouches_for_needs_no_grant_but_keeps_the_queues_rules() {
        let (inj, refused) = sent(b"y\r", true, false);
        let inj = inj.expect("typed");
        assert!(refused.is_empty(), "{refused:?}");
        assert!(inj.raw && inj.bytes == b"y\r" && inj.principal == "root pid 7 (ttx)");
        // The same request from a local client names no grant, and its principal is not believed.
        let (inj, refused) = sent(b"y\r", false, false);
        assert!(inj.is_none() && refused[0].contains("token"), "{refused:?}");
        assert!(
            refused_vouched(Submit {
                text: "make".into(),
                ..Submit::default()
            })
            .contains("raw input only")
        );
        assert!(
            refused_vouched(Submit {
                argv: vec!["/bin/true".into()],
                ..Submit::default()
            })
            .contains("raw input only")
        );
        for (raw, no_echo, why) in [
            (&b"y\r"[..], true, "password"),
            (b"y\rhunter2\r", false, "first return"),
            (b"ttx untrack\r", false, "privacy"),
        ] {
            let (inj, refused) = sent(raw, true, no_echo);
            assert!(inj.is_none() && refused[0].contains(why), "{refused:?}");
        }
    }

    #[test]
    fn an_argv_needs_x_even_with_raw_bytes_beside_it() {
        assert_eq!(
            bit_for(&Submit {
                argv: vec!["/bin/true".into()],
                raw: b"y".to_vec(),
                ..Submit::default()
            }),
            'x'
        );
        assert_eq!(
            bit_for(&Submit {
                raw: b"y".to_vec(),
                ..Submit::default()
            }),
            'w'
        );
    }
}
