//! Detachable `ttx shell` sessions: one proxy process per terminal (decision 9) that
//! outlives the terminal it was started from, and the clients that attach to it.
//!
//! The default at a terminal; `ttx shell --fixed`, a `ttx shell` nested in another, one
//! on pipes, `ttx exec --pty`, `ttx shell --agent` and `ttx private` keep their proxy
//! in-process.
//!
//! While the session is dark (paused, untracked, private) each attached client is told,
//! and shown nothing until it holds its own terminal dark through the daemon, letting go
//! when the session is recorded again (see `Clients::set_dark`, `Shade`).
//!
//! `ttx shell` at a terminal starts the proxy as its own session (`ttx __session`: no
//! controlling terminal, stdio on /dev/null) and attaches to it over a socketpair; `ttx
//! attach NAME` attaches later over the session's socket, `<registry>/<id>.sock` (0600, in
//! the user's 0700 registry). The proxy holds the pty and records it whether or not anyone
//! is attached.
//!
//! Who counts as the keyboard (decisions 17 and 19): only the writer, and only when the
//! proxy itself verified that it is the session's owner (SO_PEERCRED), runs the proxy's
//! own executable (as the daemon's `typed_by_hand` asks of a caller), and sent, over
//! SCM_RIGHTS, a terminal that is its controlling terminal and not the session's own pty.
//! Nothing the client says about itself is believed. The proxy names that writer to the
//! daemon (`KEYBOARD`, `INPUT_FROM`), which checks, as root, what holds the writer's
//! terminal (decision 57): a writer in `script`'s pty is no keyboard however it looks
//! from here. Root may
//! attach to anyone's session and, holding CAP_SYS_ADMIN (as `ttx send` asks), type; what
//! root types is recorded as root's, with its bytes, as `ttx send`'s keys are, and never
//! vouches for the owner. Viewers never type.
//!
//! The wire: frames of a kind byte, a little-endian u32 length, and the payload. The
//! client's first frame is its hello, sent with its terminal descriptor when it may vouch.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;

use crate::shell::{RawMode, Wake, pollfd, tcgetattr, winsize};

/// Client: the first frame (flags, rows, cols, then the terminal's name).
const HELLO: u8 = b'H';
/// Client: keys, from the writer.
const INPUT: u8 = b'I';
/// Client: the writer's window size changed (rows, cols).
const RESIZE: u8 = b'Z';
/// Proxy: attached (role, keyboard, then the session's name).
const WELCOME: u8 = b'W';
/// Proxy: not attached, and why.
const REFUSED: u8 = b'R';
/// Proxy: what the terminal wrote.
const OUTPUT: u8 = b'O';
/// Proxy: a line to show the person attached.
const NOTICE: u8 = b'N';
/// Proxy: this client is a viewer now (then why).
const VIEW_ONLY: u8 = b'V';
/// Proxy: the command ended with this exit code (i32).
const ENDED: u8 = b'X';
/// Proxy: the session went dark (1) or is recorded again (0), then the dark's number
/// (u32): darken your own terminal to see it.
const DARK: u8 = b'K';
/// Client: my terminal is dark for the dark numbered so (u32).
const DARKENED: u8 = b'D';

/// Hello flag: watch only.
const VIEW: u8 = 1;
/// Hello flag: `ttx shell -d`: start the session, then leave at once.
const LAUNCH: u8 = 2;

/// No frame is larger: a peer that says otherwise is dropped.
const MAX_FRAME: usize = 64 * 1024;
/// A viewer this far behind is dropped rather than held for.
const VIEWER_BACKLOG: usize = 1 << 20;
/// Past this much unsent to the writer, the proxy stops reading the terminal, as a
/// terminal that is slow to draw holds the program back.
const WRITER_BACKLOG: usize = 256 * 1024;
/// At most this many connections at once; more are closed unanswered.
const MAX_CLIENTS: usize = 16;
/// Ctrl-]: the detach prefix.
const PREFIX: u8 = 0x1d;

/// One frame on the wire: kind, length, payload.
fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 5);
    out.push(kind);
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(payload);
    out
}

/// Frames out of a byte stream that arrives in pieces.
#[derive(Default)]
struct Decoder {
    buf: Vec<u8>,
    pos: usize,
}

impl Decoder {
    fn push(&mut self, bytes: &[u8]) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next whole frame; an error for one larger than [`MAX_FRAME`].
    fn next(&mut self) -> io::Result<Option<(u8, Vec<u8>)>> {
        let unread = &self.buf[self.pos..];
        let Some(head) = unread.get(..5) else {
            return Ok(None);
        };
        let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
        if len > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "frame too large",
            ));
        }
        if unread.len() < 5 + len {
            return Ok(None);
        }
        let kind = unread[0];
        let payload = unread[5..5 + len].to_vec();
        self.pos += 5 + len;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 4096 && self.pos * 2 >= self.buf.len() {
            let rem = self.buf.len() - self.pos;
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(rem);
            self.pos = 0;
        }
        Ok(Some((kind, payload)))
    }
}

/// A client's hello, as it arrived.
pub(crate) struct Hello {
    flags: u8,
    rows: u16,
    cols: u16,
    /// The terminal's name, for `ttx shell list`: shown, never trusted.
    tty: String,
    /// The terminal itself, when the client offers it to vouch for its keys.
    fd: Option<OwnedFd>,
    /// The process that sent it, as the kernel says.
    sender: Option<i32>,
}

/// Rows then columns, as a hello and a resize carry them; None for a zero size.
fn parse_size(payload: &[u8]) -> Option<libc::winsize> {
    let rows = u16::from_le_bytes(payload.get(..2)?.try_into().ok()?);
    let cols = u16::from_le_bytes(payload.get(2..4)?.try_into().ok()?);
    (rows > 0 && cols > 0).then_some(libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    })
}

impl Hello {
    fn parse(payload: &[u8], fd: Option<OwnedFd>, sender: Option<i32>) -> Option<Hello> {
        let (&flags, rest) = payload.split_first()?;
        let rows = u16::from_le_bytes(rest.get(..2)?.try_into().ok()?);
        let cols = u16::from_le_bytes(rest.get(2..4)?.try_into().ok()?);
        let tty: String = String::from_utf8_lossy(rest.get(4..)?)
            .chars()
            .filter(char::is_ascii_graphic)
            .take(64)
            .collect();
        Some(Hello {
            flags,
            rows,
            cols,
            tty,
            fd,
            sender,
        })
    }

    /// The window size the client's terminal has, if it said.
    pub(crate) fn size(&self) -> Option<libc::winsize> {
        parse_size(&[self.rows.to_le_bytes(), self.cols.to_le_bytes()].concat())
    }

    /// The client's terminal modes, which a new pty starts with as today's `ttx shell`'s does.
    pub(crate) fn termios(&self) -> Option<libc::termios> {
        self.fd
            .as_ref()
            .and_then(|fd| tcgetattr(fd.as_raw_fd()).ok())
    }
}

/// Send `data` in one message, with `fd` attached when given.
fn send_with_fd(stream: &UnixStream, data: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // u64s, so the control buffer is aligned for a cmsghdr.
    let mut control = [0u64; 4];
    // SAFETY: msghdr is plain data; the fields used are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if let Some(fd) = fd {
        // SAFETY: CMSG_SPACE only computes a size.
        let space = unsafe { libc::CMSG_SPACE(size_of::<RawFd>() as u32) } as usize;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space;
        // SAFETY: the control buffer is aligned and at least `space` bytes long.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        }
    }
    // SAFETY: msg points at live buffers for the call's duration.
    let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
    match usize::try_from(n) {
        Ok(n) if n == data.len() => Ok(()),
        Ok(_) => Err(io::Error::new(io::ErrorKind::WriteZero, "short send")),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// What one read brought: the count, a descriptor that came with it (any more are
/// closed), and the sending process's pid when the socket passes credentials.
type Received = (usize, Option<OwnedFd>, Option<i32>);

/// Read what is there; see [`Received`].
fn recv_with_fd(stream: &UnixStream, buf: &mut [u8]) -> io::Result<Received> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u64; 8];
    // SAFETY: msghdr is plain data; the fields used are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control);
    let n = loop {
        // SAFETY: msg points at live buffers for the call's duration.
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    };
    let mut fd = None;
    let mut sender = None;
    // SAFETY: the kernel filled msg's control buffer; the macros walk only it.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_CREDENTIALS
            {
                let cred: libc::ucred =
                    std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::ucred>());
                sender = Some(cred.pid);
            }
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                let count = ((*cmsg).cmsg_len - libc::CMSG_LEN(0) as usize) / size_of::<RawFd>();
                for i in 0..count {
                    let got = OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i)));
                    if fd.is_none() {
                        fd = Some(got);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }
    Ok((n, fd, sender))
}

/// Have the kernel say which process sent each message (SCM_CREDENTIALS): the one that
/// connected may have handed the socket on. Either end setting it, or a listener before
/// the connection is accepted, makes the kernel note the sender of what is sent.
fn pass_credentials(fd: &impl AsRawFd) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: SO_PASSCRED takes an int of the stated length.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&raw const on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// One read of `/proc/<pid>/stat`: what the checks of a client use, from one moment.
#[derive(Debug, Clone, Copy)]
struct Stat {
    ppid: i64,
    /// Its session leader.
    session: i64,
    /// Its controlling terminal, as (major, minor).
    ctty: Option<(u32, u32)>,
    /// Clock ticks since boot: with the pid, which process it is.
    start: u64,
}

/// When `pid` started, in clock ticks since boot.
pub(crate) fn start_ticks(pid: i64) -> Option<u64> {
    proc_stat(pid).map(|s| s.start)
}

fn proc_stat(pid: i64) -> Option<Stat> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let f: Vec<&str> = stat
        .get(stat.rfind(')')? + 2..)?
        .split_whitespace()
        .collect();
    // After the comm: state(0) ppid(1) pgrp(2) session(3) tty_nr(4) ... starttime(19).
    Some(Stat {
        ppid: f.get(1)?.parse().ok()?,
        session: f.get(3)?.parse().ok()?,
        ctty: decode_tty_nr(u64::try_from(f.get(4)?.parse::<i64>().ok()?).ok()?),
        start: f.get(19)?.parse().ok()?,
    })
}

/// Whose terminal a client runs on, judged by the proxies above it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Terminal {
    /// No `ttx` proxy owns it: the human's own (a window, an ssh login).
    Own,
    /// A human's `ttx shell` owns it, or one above it: its keys may be that proxy's
    /// queue's, and the daemon, finding no relay into this session, cannot ask it.
    Nested,
    /// An agent's terminal owns it, or one above it, or a proxy the registry does not
    /// know: an agent types there, and must ask for a grant to type here.
    Agent,
}

/// Walk out from the session led by `leader`: each terminal's proxy is its session
/// leader's parent; a proxy in a terminal of its own is the next step out.
fn terminal_of(mut leader: i64, shells: &[crate::session::Entry]) -> Terminal {
    let mut nested = false;
    // Bounded: no real nesting is this deep, and /proc could loop.
    for _ in 0..16 {
        let Some(parent) = proc_stat(leader).map(|s| s.ppid) else {
            return Terminal::Agent;
        };
        // By name, as the daemon tells a proxy: a false name can only add a refusal.
        if !std::fs::read_to_string(format!("/proc/{parent}/comm")).is_ok_and(|c| c.trim() == "ttx")
        {
            return if nested {
                Terminal::Nested
            } else {
                Terminal::Own
            };
        }
        let Some(proxy) = proc_stat(parent) else {
            return Terminal::Agent;
        };
        let known = shells
            .iter()
            .find(|e| i64::from(e.proxy_pid) == parent && e.proxy_start == proxy.start);
        if known.is_none_or(|e| e.agent) {
            return Terminal::Agent;
        }
        nested = true;
        // A detachable session's proxy leads a session of its own, on no terminal.
        if proxy.session == parent {
            return Terminal::Nested;
        }
        leader = proxy.session;
    }
    Terminal::Agent
}

/// A connected process, pinned when it connected: its pidfd (from the socket where the
/// kernel gives one), start, and executable. What /proc says later is believed only of
/// the same process, still alive, still running the same file.
struct Pin {
    pidfd: Option<OwnedFd>,
    start: Option<u64>,
    exe: Option<(u64, u64)>,
}

/// linux/socket.h, newer than the libc crate in places.
const SO_PEERPIDFD: libc::c_int = 77;

impl Pin {
    fn take(stream: &UnixStream, pid: i32) -> Pin {
        let mut fd: libc::c_int = -1;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: SO_PEERPIDFD fills an int of the stated length.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                SO_PEERPIDFD,
                (&raw mut fd).cast(),
                &mut len,
            )
        };
        let pidfd = if rc == 0 && fd >= 0 {
            // SAFETY: the kernel handed us this descriptor.
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        } else {
            // An older kernel: the pid now, which the start time below pins as well.
            // SAFETY: pidfd_open takes a pid and flags.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            // SAFETY: a fresh descriptor when non-negative.
            (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
        };
        Pin {
            pidfd,
            start: proc_stat(i64::from(pid)).map(|s| s.start),
            exe: exe_identity(pid),
        }
    }

    /// Whether `pid`, as `stat` read it just now, is still the process pinned: alive,
    /// started when it was, and running the file it ran (no exec since it connected).
    fn holds(&self, pid: i32, stat: &Stat) -> bool {
        let alive = self.pidfd.as_ref().is_some_and(|fd| {
            // SAFETY: signal 0 to a pidfd only checks the process is there.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    0,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            rc == 0
        });
        alive
            && self.start == Some(stat.start)
            && self.exe.is_some()
            && exe_identity(pid) == self.exe
    }
}

/// The executable a process runs, by device and inode.
fn exe_identity(pid: i32) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let path = if pid == 0 {
        "/proc/self/exe".to_owned()
    } else {
        format!("/proc/{pid}/exe")
    };
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Whether a debugger is attached to `pid`: what it sends may be the debugger's.
fn traced(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |s| {
        s.lines()
            .find_map(|l| l.strip_prefix("TracerPid:"))
            .is_none_or(|t| t.trim() != "0")
    })
}

/// A terminal device as (major, minor), from `/proc/<pid>/stat`'s `tty_nr` (the kernel's
/// `new_encode_dev`); None for no terminal.
fn decode_tty_nr(nr: u64) -> Option<(u32, u32)> {
    let major = ((nr >> 8) & 0xfff) as u32;
    let minor = ((nr & 0xff) | ((nr >> 12) & 0xfff00)) as u32;
    (nr != 0).then_some((major, minor))
}

/// The terminal device a descriptor is open on, as (major, minor), if it is a terminal.
fn tty_device(fd: RawFd) -> Option<(u32, u32)> {
    // SAFETY: isatty only queries the descriptor.
    if unsafe { libc::isatty(fd) } != 1 {
        return None;
    }
    // SAFETY: stat is plain data; fstat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out-pointer.
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return None;
    }
    Some((libc::major(st.st_rdev), libc::minor(st.st_rdev)))
}

/// Whether `pid` holds CAP_SYS_ADMIN in effect, as `ttx send`'s sender must.
fn holds_admin(pid: i32) -> bool {
    const CAP_SYS_ADMIN: u32 = 21;
    std::fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|status| {
        status
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
            .is_some_and(|caps| (caps >> CAP_SYS_ADMIN) & 1 == 1)
    })
}

/// What a client may do, judged from what the proxy checked itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Standing {
    /// It may type (it asked to, and is the owner or an administrating root).
    pub writer: bool,
    /// What it types is the owner's keyboard (decision 19's attestation).
    pub keyboard: bool,
}

/// The checks a peer passed, each of the process pinned when it connected (see [`Pin`]).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Checked {
    pub uid: u32,
    /// It runs this executable.
    pub same_exe: bool,
    /// It handed over a terminal, and that is its controlling one.
    pub terminal: bool,
    /// Whose that terminal is.
    pub on: Terminal,
    /// A debugger is attached to it.
    pub traced: bool,
    /// It holds CAP_SYS_ADMIN (root only).
    pub admin: bool,
}

/// May this peer attach, and as what. None: not the owner nor root, refused. The owner
/// types only from its own controlling terminal and never from an agent's, which asks
/// for a grant instead; its keys are the keyboard only from its own `ttx`, untraced, on
/// a terminal no other `ttx shell` owns. Root types with CAP_SYS_ADMIN, never as the
/// keyboard.
pub(crate) fn standing(owner: u32, peer: Checked, wants_to_type: bool) -> Option<Standing> {
    let is_owner = peer.uid == owner;
    if !is_owner && peer.uid != 0 {
        return None;
    }
    let writer = wants_to_type
        && if is_owner {
            peer.terminal && peer.on != Terminal::Agent
        } else {
            peer.admin
        };
    Some(Standing {
        writer,
        keyboard: writer && is_owner && peer.same_exe && peer.on == Terminal::Own && !peer.traced,
    })
}

/// What happened among the clients, for the proxy to act on and record.
pub(crate) enum Event {
    Attached {
        uid: u32,
        standing: Standing,
        tty: String,
        size: Option<libc::winsize>,
        /// The program is asked to redraw: not for the first client, which saw it start.
        redraw: bool,
    },
    /// A writer became a viewer: `by` took over.
    ViewOnly {
        uid: u32,
        tty: String,
        by: u32,
    },
    Detached {
        uid: u32,
        tty: String,
        writer: bool,
    },
    Input {
        /// The client, for [`Clients::notify_one`].
        client: u64,
        /// Its process (pid, start ticks), as pinned when it connected.
        from: Option<(u32, u64)>,
        uid: u32,
        keyboard: bool,
        bytes: Vec<u8>,
    },
    Resize(libc::winsize),
    /// A client darkened its terminal and is shown the session again: redraw it.
    Darkened,
}

/// One client's connection.
struct Conn {
    id: u64,
    stream: UnixStream,
    uid: u32,
    /// The process that connected (SO_PEERCRED).
    pid: i32,
    pin: Pin,
    /// Set once its hello is taken.
    hello: Option<Standing>,
    /// What came with the hello's first bytes, should the hello arrive in pieces.
    hello_fd: Option<OwnedFd>,
    hello_sender: Option<i32>,
    /// When it connected: one that sends no hello is not kept long.
    since: std::time::Instant,
    tty: String,
    decoder: Decoder,
    out: std::collections::VecDeque<u8>,
    gone: bool,
    /// Its terminal is dark for the session's present dark: it is shown output.
    darkened: bool,
    /// Its word that its terminal is dark counts: the proxy pinned it, it runs this `ttx`
    /// on its own controlling terminal, not an agent's, untraced. Others stay dark.
    may_darken: bool,
}

impl Conn {
    fn writer(&self) -> bool {
        self.hello.is_some_and(|s| s.writer)
    }

    fn send(&mut self, bytes: &[u8]) {
        self.out.extend(bytes);
        self.flush();
    }

    fn flush(&mut self) {
        while !self.out.is_empty() && !self.gone {
            let (first, second) = self.out.as_slices();
            let bufs = [io::IoSlice::new(first), io::IoSlice::new(second)];
            match self.stream.write_vectored(&bufs) {
                Ok(0) => self.gone = true,
                Ok(n) => {
                    self.out.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => self.gone = true,
            }
        }
    }
}

/// The proxy's side: the session's socket and its clients.
pub(crate) struct Clients {
    listener: UnixListener,
    path: PathBuf,
    owner: u32,
    /// The session's own pty: a client running on it would read its own output.
    slave: Option<(u32, u32)>,
    name: String,
    conns: Vec<Conn>,
    /// Paused, untracked or private: a client is shown output only once its own terminal
    /// is dark too (see [`set_dark`](Self::set_dark)).
    dark: bool,
    /// Which dark this is: a client's word on an earlier one counts for nothing.
    epoch: u32,
    events: Vec<Event>,
    next_id: std::cell::Cell<u64>,
}

/// Where a session's socket is: beside its registry entry.
pub(crate) fn socket_path(id: &str) -> PathBuf {
    crate::session::dir().join(format!("{id}.sock"))
}

impl Clients {
    /// Listen on the session's socket; `slave` is the session's pty.
    pub(crate) fn open(id: &str, name: &str, slave: RawFd) -> anyhow::Result<Clients> {
        let path = socket_path(id);
        // Only the owner may connect; root reaches it by overriding permissions.
        // SAFETY: umask only swaps the process mask; restored at once.
        let old = unsafe { libc::umask(0o177) };
        let bound = UnixListener::bind(&path);
        // SAFETY: as above.
        unsafe { libc::umask(old) };
        let listener = bound.with_context(|| format!("listen on {}", path.display()))?;
        listener.set_nonblocking(true)?;
        // Accepted connections take it from the listener.
        pass_credentials(&listener)?;
        Ok(Clients {
            listener,
            path,
            // SAFETY: getuid cannot fail.
            owner: unsafe { libc::getuid() },
            slave: tty_device(slave),
            name: name.to_owned(),
            conns: Vec::new(),
            dark: false,
            epoch: 0,
            events: Vec::new(),
            next_id: std::cell::Cell::new(0),
        })
    }

    /// Take a connected client with the hello it sent: the first, from `ttx shell`.
    pub(crate) fn add(&mut self, stream: UnixStream, hello: Hello) {
        if let Some(conn) = self.accept_stream(stream) {
            self.conns.push(conn);
            let at = self.conns.len() - 1;
            self.take_hello(at, hello);
            if let Some(Event::Attached { redraw, .. }) = self.events.last_mut() {
                *redraw = false;
            }
        }
    }

    fn accept_stream(&self, stream: UnixStream) -> Option<Conn> {
        let cred = ttx_proxy::control::peer(&stream)?;
        self.next_id.set(self.next_id.get() + 1);
        if cred.uid != self.owner && cred.uid != 0 {
            return None;
        }
        stream.set_nonblocking(true).ok()?;
        pass_credentials(&stream).ok()?;
        Some(Conn {
            id: self.next_id.get(),
            pin: Pin::take(&stream, cred.pid),
            stream,
            uid: cred.uid,
            pid: cred.pid,
            hello: None,
            hello_fd: None,
            hello_sender: None,
            since: std::time::Instant::now(),
            tty: String::new(),
            decoder: Decoder::default(),
            out: std::collections::VecDeque::new(),
            gone: false,
            darkened: false,
            may_darken: false,
        })
    }

    /// The descriptors to poll, appended to `fds`; `room` as for [`serve`](Self::serve):
    /// without it an attached client's keys wait in its socket, unpolled, not spun on.
    pub(crate) fn fds(&self, fds: &mut Vec<libc::pollfd>, room: bool) {
        fds.push(pollfd(self.listener.as_raw_fd(), libc::POLLIN));
        for c in &self.conns {
            let mut events = if room || c.hello.is_none() {
                libc::POLLIN
            } else {
                0
            };
            if !c.out.is_empty() {
                events |= libc::POLLOUT;
            }
            fds.push(pollfd(c.stream.as_raw_fd(), events));
        }
    }

    /// Serve what `fds` (from [`fds`](Self::fds), in order) says is ready; `room` is
    /// whether the terminal takes more input now.
    pub(crate) fn serve(&mut self, fds: &[libc::pollfd], room: bool) -> Vec<Event> {
        for (c, f) in self.conns.iter_mut().zip(fds.iter().skip(1)) {
            if f.revents & libc::POLLOUT != 0 {
                c.flush();
            }
            if f.revents & (libc::POLLHUP | libc::POLLERR) != 0 && f.revents & libc::POLLIN == 0 {
                c.gone = true;
            }
        }
        let readable: Vec<usize> = self
            .conns
            .iter()
            .zip(fds.iter().skip(1))
            .enumerate()
            .filter(|(_, (c, f))| f.revents & libc::POLLIN != 0 && (room || c.hello.is_none()))
            .map(|(i, _)| i)
            .collect();
        for i in readable {
            self.read(i);
        }
        if fds.first().is_some_and(|f| f.revents & libc::POLLIN != 0) {
            while let Ok((stream, _)) = self.listener.accept() {
                if self.conns.len() >= MAX_CLIENTS {
                    continue;
                }
                if let Some(conn) = self.accept_stream(stream) {
                    self.conns.push(conn);
                }
            }
        }
        self.reap();
        std::mem::take(&mut self.events)
    }

    fn read(&mut self, i: usize) {
        let mut buf = [0u8; 16 * 1024];
        let (n, fd, sender) = match recv_with_fd(&self.conns[i].stream, &mut buf) {
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => (0, None, None),
        };
        if n == 0 {
            self.conns[i].gone = true;
            return;
        }
        // A descriptor is taken only with the hello's first bytes; any later one is closed.
        let c = &mut self.conns[i];
        if c.hello.is_none() && c.decoder.buf.is_empty() {
            c.hello_fd = fd;
            c.hello_sender = sender;
        }
        // Keys are the keyboard only as the pinned process sends them: a socket handed on
        // is not, from then on.
        if let Some(s) = c.hello.as_mut()
            && s.keyboard
            && sender != Some(c.pid)
        {
            s.keyboard = false;
        }
        c.decoder.push(&buf[..n]);
        loop {
            let next = self.conns[i].decoder.next();
            let (kind, payload) = match next {
                Ok(Some(f)) => f,
                Ok(None) => return,
                Err(_) => {
                    self.conns[i].gone = true;
                    return;
                }
            };
            match (self.conns[i].hello, kind) {
                (None, HELLO) => match Hello::parse(
                    &payload,
                    self.conns[i].hello_fd.take(),
                    self.conns[i].hello_sender,
                ) {
                    Some(hello) => self.take_hello(i, hello),
                    None => self.conns[i].gone = true,
                },
                (None, _) => self.conns[i].gone = true,
                (Some(s), INPUT) if s.writer => self.events.push(Event::Input {
                    client: self.conns[i].id,
                    from: u32::try_from(self.conns[i].pid)
                        .ok()
                        .zip(self.conns[i].pin.start),
                    uid: self.conns[i].uid,
                    keyboard: s.keyboard,
                    bytes: payload,
                }),
                (Some(_), DARKENED) => {
                    // [1][the dark's number]: its terminal is dark for that one.
                    let said = payload
                        .get(1..5)
                        .filter(|_| payload.first() == Some(&1))
                        .and_then(|b| b.try_into().ok())
                        .map(u32::from_le_bytes);
                    let c = &mut self.conns[i];
                    if c.may_darken && self.dark && said == Some(self.epoch) && !c.darkened {
                        c.darkened = true;
                        self.events.push(Event::Darkened);
                    }
                }
                (Some(s), RESIZE) if s.writer => {
                    if let Some(size) = parse_size(&payload) {
                        self.events.push(Event::Resize(size));
                    }
                }
                // A viewer's keys, and anything unknown, go nowhere.
                _ => {}
            }
        }
    }

    /// Judge a hello: refuse, or attach as writer or viewer.
    fn take_hello(&mut self, i: usize, hello: Hello) {
        let c = &self.conns[i];
        let stat = proc_stat(i64::from(c.pid));
        let ctty = stat.and_then(|s| s.ctty);
        if ctty.is_some() && ctty == self.slave {
            self.refuse(i, "that is this session's own terminal");
            return;
        }
        // What /proc says counts only of the process that connected and sent the hello
        // itself, unchanged since; the reads that judge it come before that is confirmed.
        let terminal =
            ctty.is_some() && hello.fd.as_ref().and_then(|f| tty_device(f.as_raw_fd())) == ctty;
        let on = stat.map_or(Terminal::Agent, |s| {
            terminal_of(s.session, &crate::session::own_entries())
        });
        let traced = traced(c.pid);
        let same_exe = c.pin.exe.is_some() && c.pin.exe == exe_identity(0);
        let pinned = hello.sender == Some(c.pid) && stat.is_some_and(|s| c.pin.holds(c.pid, &s));
        // The terminal served its purpose: the proxy keeps none of a client's terminals.
        let checked = Checked {
            uid: c.uid,
            same_exe: pinned && same_exe,
            terminal: pinned && terminal,
            on,
            traced,
            admin: c.uid == 0 && holds_admin(c.pid),
        };
        let Some(standing) = standing(self.owner, checked, hello.flags & VIEW == 0) else {
            self.refuse(i, "not your session");
            return;
        };
        if hello.flags & LAUNCH != 0 {
            let welcome = self.welcome(Standing {
                writer: false,
                keyboard: false,
            });
            let c = &mut self.conns[i];
            c.send(&welcome);
            // Answered: it leaves now, which is no attach.
            c.gone = true;
            return;
        }
        if standing.writer {
            let by = self.conns[i].uid;
            for (j, other) in self.conns.iter_mut().enumerate() {
                if j != i && other.writer() {
                    other.hello = Some(Standing {
                        writer: false,
                        keyboard: false,
                    });
                    other.send(&frame(
                        VIEW_ONLY,
                        format!("{} took over typing; this terminal only watches now (Ctrl-] d detaches)", who(by)).as_bytes(),
                    ));
                    self.events.push(Event::ViewOnly {
                        uid: other.uid,
                        tty: other.tty.clone(),
                        by,
                    });
                }
            }
        }
        let welcome = self.welcome(standing);
        let dark = self.dark.then(|| self.dark_frame());
        let c = &mut self.conns[i];
        // Root's watchers among those that may not: their terminals are root's to hold.
        c.may_darken = c.uid == self.owner
            && checked.same_exe
            && checked.terminal
            && checked.on != Terminal::Agent
            && !traced;
        c.hello = Some(standing);
        c.tty = hello.tty.clone();
        c.send(&welcome);
        if let Some(dark) = dark {
            c.send(&dark);
        }
        self.events.push(Event::Attached {
            uid: c.uid,
            standing,
            tty: hello.tty.clone(),
            size: hello.size(),
            redraw: true,
        });
    }

    fn welcome(&self, s: Standing) -> Vec<u8> {
        let mut payload = vec![u8::from(s.writer), u8::from(s.keyboard)];
        payload.extend_from_slice(self.name.as_bytes());
        frame(WELCOME, &payload)
    }

    fn refuse(&mut self, i: usize, why: &str) {
        let c = &mut self.conns[i];
        c.send(&frame(REFUSED, why.as_bytes()));
        c.gone = true;
        c.hello = None;
    }

    /// Drop closed connections, noting the attached ones as detached.
    fn reap(&mut self) {
        for c in &mut self.conns {
            if c.hello.is_none() && c.since.elapsed() > Duration::from_secs(5) {
                c.gone = true;
            }
        }
        let mut i = 0;
        while i < self.conns.len() {
            if self.conns[i].gone {
                let c = self.conns.remove(i);
                if let Some(s) = c.hello {
                    self.events.push(Event::Detached {
                        uid: c.uid,
                        tty: c.tty,
                        writer: s.writer,
                    });
                }
            } else {
                i += 1;
            }
        }
    }

    /// Show the terminal's output: what is `recorded` to every attached client; what is
    /// not, while the session is dark, only to those whose own terminal is dark too; and
    /// the backlog left from a dark once it is over (neither) to nobody.
    pub(crate) fn publish(&mut self, bytes: &[u8], recorded: bool) {
        let dark = self.dark;
        for c in self
            .conns
            .iter_mut()
            .filter(|c| c.hello.is_some() && (recorded || (dark && c.darkened)))
        {
            for chunk in bytes.chunks(MAX_FRAME) {
                c.out.push_back(OUTPUT);
                c.out.extend((chunk.len() as u32).to_le_bytes());
                c.out.extend(chunk);
            }
            c.flush();
            if !c.writer() && c.out.len() > VIEWER_BACKLOG {
                c.gone = true;
            }
        }
    }

    /// Show a line to the writer, as the proxy's capture-health notices once were shown on
    /// its terminal; false when no one types here.
    pub(crate) fn notify_writer(&mut self, text: &[u8]) -> bool {
        let Some(c) = self.conns.iter_mut().find(|c| c.writer()) else {
            return false;
        };
        c.send(&frame(OUTPUT, text));
        true
    }

    /// Show a line to one client.
    pub(crate) fn notify_one(&mut self, client: u64, text: &str) {
        if let Some(c) = self.conns.iter_mut().find(|c| c.id == client) {
            c.send(&frame(NOTICE, text.as_bytes()));
        }
    }

    /// Show a line to every attached client.
    pub(crate) fn notify(&mut self, text: &str) {
        for c in self.conns.iter_mut().filter(|c| c.hello.is_some()) {
            c.send(&frame(NOTICE, text.as_bytes()));
        }
    }

    /// Whether a writer is attached.
    pub(crate) fn has_writer(&self) -> bool {
        self.conns.iter().any(Conn::writer)
    }

    /// Whether the writer is so far behind that the terminal should wait for it.
    pub(crate) fn backlogged(&self) -> bool {
        self.conns
            .iter()
            .any(|c| c.writer() && c.out.len() > WRITER_BACKLOG)
    }

    /// The writer's terminal (empty without one) and the viewers, for `ttx shell list`.
    pub(crate) fn summary(&self) -> (String, u32) {
        let writer = self
            .conns
            .iter()
            .find(|c| c.writer())
            .map(|c| c.tty.clone())
            .unwrap_or_default();
        let viewers = self
            .conns
            .iter()
            .filter(|c| c.hello.is_some_and(|s| !s.writer))
            .count();
        (writer, u32::try_from(viewers).unwrap_or(u32::MAX))
    }

    /// The daemon paused, untracked or resumed the session. The terminals clients run on
    /// are not rule-1 relays of it, so the daemon does not darken them with it, and their
    /// own recordings would keep what the session's does not: each client is told, and
    /// shown nothing more until it says its own terminal is dark (through the daemon, as
    /// `ttx capture untrack` would). Each dark is numbered, so a word on an earlier one
    /// counts for nothing.
    pub(crate) fn set_dark(&mut self, dark: bool) {
        if dark == self.dark {
            return;
        }
        self.dark = dark;
        self.epoch = self.epoch.wrapping_add(1);
        let tell = self.dark_frame();
        for c in self.conns.iter_mut().filter(|c| c.hello.is_some()) {
            c.darkened = false;
            c.send(&tell);
        }
    }

    /// The session's dark as it stands, for a client: in force or not, and its number.
    fn dark_frame(&self) -> Vec<u8> {
        let mut payload = vec![u8::from(self.dark)];
        payload.extend_from_slice(&self.epoch.to_le_bytes());
        frame(DARK, &payload)
    }

    /// The command ended: tell every client how, giving each a moment to take the rest.
    /// One deadline for them all: a stuck viewer does not hold the others' exit codes.
    pub(crate) fn end(mut self, code: i32) {
        for c in self.conns.iter_mut().filter(|c| c.hello.is_some()) {
            c.out.push_back(ENDED);
            c.out.extend(4u32.to_le_bytes());
            c.out.extend(code.to_le_bytes());
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let mut fds: Vec<libc::pollfd> = self
                .conns
                .iter()
                .filter(|c| !c.out.is_empty() && !c.gone)
                .map(|c| pollfd(c.stream.as_raw_fd(), libc::POLLOUT))
                .collect();
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if fds.is_empty() || left.is_zero() {
                break;
            }
            let wait = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
            let nfds = libc::nfds_t::try_from(fds.len()).unwrap_or(0);
            // SAFETY: fds is a valid array of the stated length.
            unsafe { libc::poll(fds.as_mut_ptr(), nfds, wait) };
            for c in &mut self.conns {
                c.flush();
            }
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for Clients {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn who(uid: u32) -> String {
    if uid == 0 {
        "root".into()
    } else {
        format!("uid {uid}")
    }
}

/// The detach key: Ctrl-] then `d`. A lone Ctrl-] before any other key passes both on,
/// and Ctrl-] Ctrl-] sends one.
#[derive(Default)]
pub(crate) struct DetachKey {
    held: bool,
}

impl DetachKey {
    /// The keys to pass on, and whether the detach key was typed (keys after it are dropped).
    pub(crate) fn feed(&mut self, keys: &[u8]) -> (Vec<u8>, bool) {
        let mut out = Vec::with_capacity(keys.len());
        for &b in keys {
            if self.held {
                self.held = false;
                match b {
                    b'd' => return (out, true),
                    PREFIX => out.push(PREFIX),
                    _ => out.extend_from_slice(&[PREFIX, b]),
                }
            } else if b == PREFIX {
                self.held = true;
            } else {
                out.push(b);
            }
        }
        (out, false)
    }
}

/// How a client ended.
enum End {
    Detached,
    Ended(i32),
}

/// The client's side, until it detaches or the session ends: the exit code to leave with.
/// `name` names the session in messages; `quiet` leaves out the end message, as
/// `ttx shell` printed nothing of its own when its command ended.
fn client(
    mut stream: UnixStream,
    owner: u32,
    name: &str,
    view: bool,
    quiet: bool,
) -> anyhow::Result<i32> {
    // SAFETY: isatty and geteuid only query.
    let (tty, me) = (unsafe { libc::isatty(0) } == 1, unsafe { libc::geteuid() });
    anyhow::ensure!(
        tty || view,
        "typing into a session needs a terminal: --view only watches"
    );
    let size = if tty { winsize(0).ok() } else { None };
    let tty_name = std::fs::read_link("/proc/self/fd/0")
        .ok()
        .filter(|_| tty)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut hello = vec![if view { VIEW } else { 0 }];
    hello.extend_from_slice(&size.map_or(0, |s| s.ws_row).to_le_bytes());
    hello.extend_from_slice(&size.map_or(0, |s| s.ws_col).to_le_bytes());
    hello.extend_from_slice(tty_name.as_bytes());
    // Only to a proxy of our own: root's terminal is never handed to a user's process.
    let vouch = (tty && !view && me == owner).then_some(0);
    let wake = Wake::install()?;
    let saved = if tty { Some(tcgetattr(0)?) } else { None };
    // Raw before the hello, so no key typed once the session answers is lost to the
    // change; but a session starting takes its pty's modes from this terminal, cooked.
    let mut raw = None;
    if !quiet {
        raw = saved.as_ref().map(RawMode::enter).transpose()?;
    }
    pass_credentials(&stream)?;
    send_with_fd(&stream, &frame(HELLO, &hello), vouch).context("reach the session")?;
    // What arrives behind the welcome (the shell's first output) is kept for the relay.
    let mut decoder = Decoder::default();
    let (writer, keyboard, shown) = welcome(&mut stream, &mut decoder)?;
    // The proxy has read what it checks of this process: from now on a same-uid tracer
    // cannot attach to type through it (as the proxy keeps itself, DISCOVERY Actors).
    crate::shell::protect_proxy()?;
    if raw.is_none() {
        raw = saved.as_ref().map(RawMode::enter).transpose()?;
    }
    let name = if shown.is_empty() {
        name.to_owned()
    } else {
        shown
    };
    // What a user's proxy sends reaches root's terminal only filtered, as a replay does.
    let mut filter = (me != owner).then(crate::termfilter::Filter::default);
    let mut say = |text: &str| {
        let line = format!("\r\n[ttx] {}\r\n", crate::client::clean(text));
        let _ = crate::shell::write_all(1, line.as_bytes());
    };
    if writer && !keyboard {
        say(if me == owner {
            "your keys here do not count as typed by hand, and after them nothing typed in this session does: another ttx than the session's (after an upgrade, start a new session), or a terminal that is another ttx shell's"
        } else {
            "you type as root here: recorded as root's, never as the owner's keyboard"
        });
    } else if !writer && !view {
        say("this terminal only watches (Ctrl-] d detaches)");
    }
    let mut shader = Shader::start(Box::new(DaemonTerminal {
        reason: format!("ttx attach: {name} is not being recorded"),
    }))?;
    let end = relay(
        &mut stream,
        decoder,
        &wake,
        writer,
        &mut filter,
        &mut say,
        &mut shader,
    );
    // The terminal back as it was first: letting go may wait on the daemon.
    drop(raw);
    // What this client holds dark, it lets go of however it leaves.
    if let Err(why) = shader.finish() {
        eprintln!("\r\nttx: {why}");
    }
    if let Some(f) = filter.as_ref() {
        let _ = crate::shell::write_all(1, f.leave_alternate().as_bytes());
    }
    match end? {
        End::Detached => {
            eprintln!("\r\nttx: detached from {name} (ttx attach {name})");
            Ok(0)
        }
        End::Ended(code) => {
            if !quiet {
                eprintln!("\r\nttx: {name} ended, exit {code}");
            }
            Ok(code)
        }
    }
}

/// Read the proxy's answer to a hello: (writer, keyboard, name), or why it refused.
fn welcome(stream: &mut UnixStream, decoder: &mut Decoder) -> anyhow::Result<(bool, bool, String)> {
    // A proxy starting up may wait on the daemon for its spool.
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut buf = [0u8; 4096];
    loop {
        if let Some((kind, payload)) = decoder.next()? {
            stream.set_read_timeout(None)?;
            let text = |p: &[u8]| crate::client::clean(&String::from_utf8_lossy(p));
            match (kind, payload.as_slice()) {
                (WELCOME, [writer, keyboard, name @ ..]) => {
                    return Ok((*writer != 0, *keyboard != 0, text(name)));
                }
                (REFUSED, why) => anyhow::bail!("{}", text(why)),
                _ => anyhow::bail!("the session answered out of turn"),
            }
        }
        let n = stream
            .read(&mut buf)
            .context("hear from the session (if it is still starting, see `ttx shell list`)")?;
        anyhow::ensure!(n > 0, "the session went away before answering");
        decoder.push(&buf[..n]);
    }
}

/// This client's own terminal, as the daemon tracks it.
pub(crate) trait OwnTerminal {
    /// Hold it dark while the session is (true), or let go (false): the daemon tracks it
    /// again only if this hold darkened it and nothing else has asked for it dark since,
    /// and lets nothing else track it while the hold lasts.
    fn hold(&mut self, dark: bool) -> anyhow::Result<()>;
}

/// What a client holds of its own terminal for the session's dark.
#[derive(Default)]
pub(crate) struct Shade {
    /// It holds its terminal dark, and has not let go.
    held: bool,
}

impl Shade {
    /// Follow the session dark (true: Ok once this terminal is held dark too) or
    /// recorded again (false: let go of what this client holds, and nothing else).
    pub(crate) fn follow(&mut self, dark: bool, own: &mut dyn OwnTerminal) -> Result<(), String> {
        if dark == self.held {
            return Ok(());
        }
        let done = own.hold(dark).map_err(|e| format!("{e:#}"));
        // Let go even if the daemon did not answer: what it holds dies with this process.
        if done.is_ok() || !dark {
            self.held = dark;
        }
        done.map_err(|why| {
            if dark {
                why
            } else {
                format!(
                    "this terminal was not let go of ({why}): it stays untracked until `ttx capture track`"
                )
            }
        })
    }
}

/// The client's terminal through the daemon: its controlling terminal, by kernel object,
/// which must be where its output goes.
struct DaemonTerminal {
    /// The reason its untrack is marked with.
    reason: String,
}

/// How long a client waits on the daemon for its own terminal, each time it asks.
const DAEMON_PATIENCE: Duration = Duration::from_secs(5);

impl OwnTerminal for DaemonTerminal {
    fn hold(&mut self, dark: bool) -> anyhow::Result<()> {
        let ctty = proc_stat(i64::from(std::process::id())).and_then(|s| s.ctty);
        anyhow::ensure!(
            ctty.is_some() && tty_device(1) == ctty,
            "this client's output does not go to its own controlling terminal"
        );
        // The daemon refuses while capture is too busy to order the change: it asks again.
        let mut attempt = 0u64;
        loop {
            attempt += 1;
            let reason = self.reason.clone();
            let asked = crate::client::daemon_call(Some(DAEMON_PATIENCE), async move |mut c| {
                c.set_tracking(ttx_api::v1::SetTrackingRequest {
                    index: -1,
                    tracked: !dark,
                    reason,
                    private: false,
                    pause: false,
                    for_secs: 0,
                    hold: true,
                })
                .await
                .map_err(crate::json::status)?;
                Ok(())
            });
            match asked {
                Err(e) if attempt < 5 && format!("{e:#}").contains("too busy") => {
                    std::thread::sleep(Duration::from_millis(200 * attempt));
                }
                other => return other,
            }
        }
    }
}

/// A [`Shade`] on a thread of its own, so the relay never waits on the daemon: asked
/// with the session's dark and its number, it answers through a socket the relay polls.
struct Shader {
    asks: Option<std::sync::mpsc::Sender<(bool, u32)>>,
    answers: std::sync::mpsc::Receiver<(bool, u32, Result<(), String>)>,
    ready: UnixStream,
    worker: Option<std::thread::JoinHandle<Result<(), String>>>,
}

impl Shader {
    fn start(mut own: Box<dyn OwnTerminal + Send>) -> io::Result<Shader> {
        let (ready, mut ring) = UnixStream::pair()?;
        ready.set_nonblocking(true)?;
        let (asks, asked) = std::sync::mpsc::channel::<(bool, u32)>();
        let (answer, answers) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("ttx-shade".into())
            .spawn(move || {
                let mut shade = Shade::default();
                while let Ok((dark, epoch)) = asked.recv() {
                    let done = shade.follow(dark, own.as_mut());
                    if answer.send((dark, epoch, done)).is_err() {
                        break;
                    }
                    let _ = ring.write_all(&[1]);
                }
                // However the client leaves, it lets go of what it holds.
                shade.follow(false, own.as_mut())
            })?;
        Ok(Shader {
            asks: Some(asks),
            answers,
            ready,
            worker: Some(worker),
        })
    }

    fn ask(&self, dark: bool, epoch: u32) {
        if let Some(asks) = &self.asks {
            let _ = asks.send((dark, epoch));
        }
    }

    /// The answers ready now.
    fn take(&mut self) -> Vec<(bool, u32, Result<(), String>)> {
        let _ = self.ready.read(&mut [0; 64]);
        self.answers.try_iter().collect()
    }

    /// Let go of what it holds, waiting for the daemon's answer.
    fn finish(mut self) -> Result<(), String> {
        self.asks = None;
        self.worker.take().map_or(Ok(()), |w| {
            w.join().unwrap_or(Err("the dark's thread failed".into()))
        })
    }
}

/// Relay between this terminal and the session until either ends. `shade` follows the
/// session's dark with this terminal's (see [`Shade::follow`]).
fn relay(
    stream: &mut UnixStream,
    mut decoder: Decoder,
    wake: &Wake,
    mut writer: bool,
    filter: &mut Option<crate::termfilter::Filter>,
    say: &mut dyn FnMut(&str),
    shader: &mut Shader,
) -> anyhow::Result<End> {
    // The session's latest word on its dark: an answer about an earlier one is stale.
    let mut latest: Option<(bool, u32)> = None;
    stream.set_nonblocking(true)?;
    let mut key = DetachKey::default();
    let mut to_proxy: Vec<u8> = Vec::new();
    let mut stdin_open = true;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // First what has arrived already, the welcome's tail included.
        while let Some((kind, payload)) = decoder.next()? {
            match kind {
                OUTPUT => {
                    let shown = match filter.as_mut() {
                        Some(f) => {
                            let mut out = Vec::with_capacity(payload.len());
                            f.push(&payload, &mut out);
                            out
                        }
                        None => payload,
                    };
                    anyhow::ensure!(crate::shell::write_all(1, &shown), "the terminal is gone");
                }
                NOTICE => say(&String::from_utf8_lossy(&payload)),
                VIEW_ONLY => {
                    // Keys already queued are dropped by the proxy; a word on the dark is not.
                    writer = false;
                    say(&String::from_utf8_lossy(&payload));
                }
                DARK => {
                    let (Some(&dark), Some(epoch)) = (
                        payload.first(),
                        payload
                            .get(1..5)
                            .and_then(|b| b.try_into().ok())
                            .map(u32::from_le_bytes),
                    ) else {
                        continue;
                    };
                    latest = Some((dark != 0, epoch));
                    shader.ask(dark != 0, epoch);
                }
                ENDED => {
                    let code = payload
                        .get(..4)
                        .and_then(|b| b.try_into().ok())
                        .map_or(1, i32::from_le_bytes);
                    return Ok(End::Ended(code));
                }
                REFUSED => anyhow::bail!(
                    "{}",
                    crate::client::clean(&String::from_utf8_lossy(&payload))
                ),
                _ => {}
            }
        }
        let mut fds = [
            pollfd(stream.as_raw_fd(), {
                let mut e = libc::POLLIN;
                if !to_proxy.is_empty() {
                    e |= libc::POLLOUT;
                }
                e
            }),
            pollfd(wake.read_fd(), libc::POLLIN),
            pollfd(
                if stdin_open && to_proxy.len() < MAX_FRAME {
                    0
                } else {
                    -1
                },
                libc::POLLIN,
            ),
            pollfd(shader.ready.as_raw_fd(), libc::POLLIN),
        ];
        // SAFETY: a valid array of four pollfds.
        if unsafe { libc::poll(fds.as_mut_ptr(), 4, -1) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e).context("poll");
        }
        if fds[3].revents != 0 {
            for (dark, epoch, done) in shader.take() {
                match done {
                    // Held dark for the dark still in force: say so, and be shown it again.
                    Ok(()) if dark && latest == Some((true, epoch)) => {
                        let mut word = vec![1];
                        word.extend_from_slice(&epoch.to_le_bytes());
                        to_proxy.extend_from_slice(&frame(DARKENED, &word));
                    }
                    Ok(()) => {}
                    Err(why) if dark => say(&format!(
                        "the session is not being recorded, and this terminal could not stop \
                         being recorded with it ({why}): nothing is shown here until it is \
                         recorded again (Ctrl-] d detaches)"
                    )),
                    Err(why) => say(&why),
                }
            }
        }
        if fds[1].revents != 0 {
            let woke = wake.take();
            // The terminal closed (SIGHUP), or someone asked this client to go: detach.
            if woke.hangup {
                return Ok(End::Detached);
            }
            if woke.winch
                && writer
                && let Ok(size) = winsize(0)
            {
                let mut p = size.ws_row.to_le_bytes().to_vec();
                p.extend_from_slice(&size.ws_col.to_le_bytes());
                to_proxy.extend_from_slice(&frame(RESIZE, &p));
            }
        }
        if fds[2].revents != 0 {
            match crate::shell::read(0, &mut buf[..MAX_FRAME]) {
                // A viewer reading from no terminal just stops reading it.
                Ok(0) | Err(_) if !writer => stdin_open = false,
                // The terminal hung up.
                Ok(0) | Err(_) => return Ok(End::Detached),
                Ok(n) => {
                    let (keys, detach) = key.feed(&buf[..n]);
                    if writer && !keys.is_empty() {
                        to_proxy.extend_from_slice(&frame(INPUT, &keys));
                    }
                    if detach {
                        flush_blocking(stream, &to_proxy);
                        return Ok(End::Detached);
                    }
                }
            }
        }
        if fds[0].revents & libc::POLLOUT != 0 {
            match stream.write(&to_proxy) {
                Ok(n) => {
                    to_proxy.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => anyhow::bail!("lost the session"),
            }
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match stream.read(&mut buf) {
                Ok(0) => anyhow::bail!("lost the session: its proxy went away"),
                Ok(n) => decoder.push(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e).context("lost the session"),
            }
        }
    }
}

/// Send what is left before leaving, for at most a moment.
fn flush_blocking(stream: &mut UnixStream, bytes: &[u8]) {
    if stream.set_nonblocking(false).is_ok()
        && stream
            .set_write_timeout(Some(Duration::from_millis(500)))
            .is_ok()
    {
        let _ = stream.write_all(bytes);
    }
}

/// `ttx shell [-d] [--name N] [command]` at a terminal: start the session's proxy as a
/// process of its own and attach to it (or, detached, only start it).
pub(crate) fn start(command: &[String], name: Option<&str>, detached: bool) -> anyhow::Result<i32> {
    let (ours, theirs) = UnixStream::pair().context("socket pair")?;
    // The proxy's end notes who sends the hello from the start, before it runs.
    pass_credentials(&theirs)?;
    let mut proxy = std::process::Command::new(std::env::current_exe().context("find ttx")?);
    // The name first, empty for none, so no command can pass for it.
    proxy
        .args(["__session", name.unwrap_or_default(), "--"])
        .args(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let fd = theirs.as_raw_fd();
    // SAFETY: setsid and dup2 are async-signal-safe; nothing else runs in the child.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut proxy, move || {
            // Its own session, with no controlling terminal: closing ours does not reach it.
            // dup2 onto itself is a no-op that would leave close-on-exec set.
            let moved = if fd == 3 {
                libc::fcntl(3, libc::F_SETFD, 0)
            } else {
                libc::dup2(fd, 3)
            };
            if libc::setsid() < 0 || moved < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = proxy.spawn().context("start the session's proxy")?;
    drop(theirs);
    // Reaped by whoever inherits it once this client leaves; while it stays, it is ours.
    std::mem::forget(child);
    // SAFETY: geteuid cannot fail.
    let me = unsafe { libc::geteuid() };
    if detached {
        // SAFETY: isatty only queries.
        let tty = unsafe { libc::isatty(0) } == 1;
        let mut hello = vec![LAUNCH];
        hello.extend_from_slice(&[0; 4]);
        send_with_fd(&ours, &frame(HELLO, &hello), tty.then_some(0))
            .context("reach the session")?;
        let mut stream = ours;
        let (_, _, name) = welcome(&mut stream, &mut Decoder::default())?;
        println!("started {name} (ttx attach {name})");
        return Ok(0);
    }
    client(ours, me, name.unwrap_or("the session"), false, true)
}

/// `ttx __session NAME -- [command]` (NAME empty for none): the detached proxy, with its first client's
/// socket on descriptor 3.
pub(crate) fn proxy_main(args: &[String]) -> ! {
    // Nothing of the caller's stays open here but what it handed over on purpose.
    // SAFETY: close_range on descriptors this process does not use.
    unsafe { libc::syscall(libc::SYS_close_range, 4u32, u32::MAX, 0u32) };
    // SAFETY: descriptor 3 is the socket `start` put there; nothing else owns it. The
    // command must not inherit it.
    let stream = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(3, &raw mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            eprintln!("ttx: __session is started by `ttx shell`");
            std::process::exit(2);
        }
        libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
        UnixStream::from_raw_fd(3)
    };
    let answer = stream.try_clone();
    let result = (|| {
        let (name, command) = args.split_first().context("no session name")?;
        let name = Some(name.as_str()).filter(|n| !n.is_empty());
        // Whether or not the parser kept the `--` before the command.
        let command = command.strip_prefix(&["--".to_owned()]).unwrap_or(command);
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        // Set before the hello is read: the kernel noted its sender when it was sent.
        pass_credentials(&stream)?;
        let mut buf = [0u8; 4096];
        let (n, fd, sender) = recv_with_fd(&stream, &mut buf)?;
        let mut decoder = Decoder::default();
        decoder.push(&buf[..n]);
        let hello = match decoder.next()? {
            Some((HELLO, payload)) => Hello::parse(&payload, fd, sender),
            _ => None,
        }
        .context("no hello from ttx shell")?;
        stream.set_read_timeout(None)?;
        crate::shell::run_session(command, name, stream, hello)
    })();
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            if let Ok(mut s) = answer {
                let _ = s.write_all(&frame(REFUSED, format!("{e:#}").as_bytes()));
            }
            std::process::exit(1);
        }
    }
}

/// `ttx attach [--view] ID|NAME` for a live session: owner or root.
pub(crate) fn attach(live: &crate::session::Live, view: bool) -> anyhow::Result<i32> {
    let e = &live.entry;
    let name = if e.name.is_empty() { &e.id } else { &e.name };
    let path = live.socket();
    // The owner's own socket, not a link to another's, before anything goes over it.
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta =
            std::fs::symlink_metadata(&path).with_context(|| format!("reach session {name}"))?;
        anyhow::ensure!(
            meta.file_type().is_socket() && meta.uid() == live.owner,
            "{} is not {name}'s socket",
            path.display()
        );
    }
    let stream = UnixStream::connect(&path).with_context(|| format!("reach session {name}"))?;
    // Anyone could bind there before a proxy that had gone: it must be the entry's proxy,
    // run by its owner, checked now that it is connected (the pid could have been reused).
    let pid = e.proxy_pid;
    anyhow::ensure!(
        ttx_proxy::control::peer(&stream)
            .is_some_and(|c| u32::try_from(c.pid).ok() == Some(pid) && c.uid == live.owner)
            && crate::shell::start_ticks(&pid.to_string()) == Some(e.proxy_start),
        "the socket of {name} is held by another process"
    );
    anyhow::ensure!(
        std::env::var("TTX_TERMINAL")
            .ok()
            .map(|here| ttx_id::Id::legacy_token(&here).unwrap_or(here))
            .as_deref()
            != Some(e.id.as_str()),
        "you are in {name} already"
    );
    // SAFETY: isatty only queries the descriptor.
    let view = view || unsafe { libc::isatty(0) } != 1;
    client(stream, live.owner, name, view, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_arrive_whole_however_they_are_cut() {
        let mut wire = frame(INPUT, b"abc");
        wire.extend(frame(ENDED, &7i32.to_le_bytes()));
        let mut d = Decoder::default();
        let mut got = Vec::new();
        for b in wire {
            d.push(&[b]);
            while let Some(f) = d.next().expect("frame") {
                got.push(f);
            }
        }
        assert_eq!(
            got,
            [
                (INPUT, b"abc".to_vec()),
                (ENDED, 7i32.to_le_bytes().to_vec())
            ]
        );
        let mut huge = Decoder::default();
        huge.push(&[OUTPUT, 0xff, 0xff, 0xff, 0x7f]);
        assert!(huge.next().is_err(), "an oversized frame is refused");
    }

    #[test]
    fn ctrl_bracket_d_detaches_and_any_other_key_passes_both_on() {
        let mut k = DetachKey::default();
        assert_eq!(k.feed(b"ls\r"), (b"ls\r".to_vec(), false));
        assert_eq!(k.feed(b"a\x1dd z"), (b"a".to_vec(), true));
        let mut k = DetachKey::default();
        assert_eq!(k.feed(b"\x1dx"), (b"\x1dx".to_vec(), false));
        assert_eq!(k.feed(b"\x1d\x1d"), (b"\x1d".to_vec(), false));
        // Held across reads until the next key says what it was.
        assert_eq!(k.feed(b"\x1d"), (Vec::new(), false));
        assert_eq!(k.feed(b"d"), (Vec::new(), true));
        let mut k = DetachKey::default();
        assert_eq!(k.feed(b"\x1d"), (Vec::new(), false));
        assert_eq!(k.feed(b"q"), (b"\x1dq".to_vec(), false));
    }

    #[test]
    fn only_the_owners_own_ttx_on_its_own_terminal_types_as_the_keyboard() {
        let owner = 1000;
        let all = Checked {
            uid: owner,
            same_exe: true,
            terminal: true,
            on: Terminal::Own,
            traced: false,
            admin: false,
        };
        let with = |f: &dyn Fn(&mut Checked)| {
            let mut c = all;
            f(&mut c);
            standing(owner, c, true)
        };
        let keyboard = Some(Standing {
            writer: true,
            keyboard: true,
        });
        let typing_only = Some(Standing {
            writer: true,
            keyboard: false,
        });
        let viewer = Some(Standing {
            writer: false,
            keyboard: false,
        });
        assert_eq!(standing(owner, all, true), keyboard);
        assert_eq!(
            with(&|c| c.same_exe = false),
            typing_only,
            "another ttx (an upgrade)"
        );
        assert_eq!(
            with(&|c| c.on = Terminal::Nested),
            typing_only,
            "a terminal a human's ttx shell owns"
        );
        assert_eq!(with(&|c| c.traced = true), typing_only, "under a debugger");
        assert_eq!(
            with(&|c| c.terminal = false),
            viewer,
            "no controlling terminal handed over: no typing at all"
        );
        assert_eq!(
            with(&|c| c.on = Terminal::Agent),
            viewer,
            "from an agent's terminal: a token and the queue, not an attach"
        );
        assert_eq!(standing(owner, all, false), viewer, "--view never types");
        assert_eq!(with(&|c| c.uid = 1001), None, "another user is refused");
        let root = Checked {
            uid: 0,
            admin: true,
            ..all
        };
        assert_eq!(
            standing(owner, root, true),
            typing_only,
            "root types as root"
        );
        assert_eq!(
            standing(
                owner,
                Checked {
                    admin: false,
                    ..root
                },
                true
            ),
            viewer,
            "a root without CAP_SYS_ADMIN only watches"
        );
        assert_eq!(standing(0, root, true), keyboard, "root's own session");
    }

    #[test]
    fn a_terminal_no_ttx_proxy_owns_is_the_humans_own() {
        // This test's session leads up to no `ttx` proxy.
        // SAFETY: getsid cannot fail for this process.
        let session = i64::from(unsafe { libc::getsid(0) });
        assert_eq!(terminal_of(session, &[]), Terminal::Own);
    }

    #[test]
    fn a_client_is_pinned_while_it_lives_as_itself() {
        let (a, _b) = UnixStream::pair().expect("pair");
        let me = i32::try_from(std::process::id()).expect("pid");
        let pin = Pin::take(&a, me);
        let stat = proc_stat(i64::from(me)).expect("stat");
        assert!(pin.holds(me, &stat));
        let later = Stat {
            start: stat.start + 1,
            ..stat
        };
        assert!(!pin.holds(me, &later), "another process with the same pid");
    }

    /// Clients on a socket pair: the proxy's end, and each client's.
    fn clients_for_test(dir: &std::path::Path, n: usize) -> (Clients, Vec<UnixStream>) {
        let path = dir.join("s.sock");
        let mut c = Clients {
            listener: UnixListener::bind(&path).expect("listen"),
            path,
            // SAFETY: getuid cannot fail.
            owner: unsafe { libc::getuid() },
            slave: None,
            name: "s".into(),
            conns: Vec::new(),
            dark: false,
            epoch: 0,
            events: Vec::new(),
            next_id: std::cell::Cell::new(0),
        };
        let mut ends = Vec::new();
        for _ in 0..n {
            let (proxy_end, client) = UnixStream::pair().expect("pair");
            let hello = Hello::parse(&[VIEW, 24, 0, 80, 0], None, None).expect("hello");
            c.add(proxy_end, hello);
            ends.push(client);
        }
        (c, ends)
    }

    /// Every frame a client was sent, once the proxy has ended.
    fn received(mut client: UnixStream) -> Vec<(u8, Vec<u8>)> {
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).expect("read");
        let mut d = Decoder::default();
        d.push(&wire);
        std::iter::from_fn(|| d.next().expect("frame")).collect()
    }

    fn shown(frames: &[(u8, Vec<u8>)]) -> Vec<u8> {
        frames
            .iter()
            .filter(|(k, _)| *k == OUTPUT)
            .flat_map(|(_, p)| p.clone())
            .collect()
    }

    /// Let the proxy read what its clients sent.
    fn serve_all(c: &mut Clients) -> Vec<Event> {
        let mut fds = Vec::new();
        c.fds(&mut fds, true);
        // SAFETY: a valid array of the stated length.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
        c.serve(&fds, true)
    }

    #[test]
    fn a_dark_session_shows_a_client_only_what_follows_its_own_terminal_going_dark() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut c, mut ends) = clients_for_test(dir.path(), 2);
        // Both may darken (the proxy checked them); only the first does, the second
        // cannot (no daemon, refused).
        c.conns[0].may_darken = true;
        c.conns[1].may_darken = true;
        c.publish(b"before ", true);
        c.set_dark(true);
        c.publish(b"hidden ", false);
        let mut word = vec![1];
        word.extend_from_slice(&c.epoch.to_le_bytes());
        ends[0].write_all(&frame(DARKENED, &word)).expect("say");
        let events = serve_all(&mut c);
        assert!(
            events.iter().any(|e| matches!(e, Event::Darkened)),
            "it is redrawn"
        );
        c.publish(b"dark-but-shown ", false);
        c.set_dark(false);
        // The backlog read after a resume is recorded by no one, and shown to no one.
        c.publish(b"backlog ", false);
        c.publish(b"after", true);
        c.end(0);
        let second = ends.pop().expect("second");
        let first = ends.pop().expect("first");
        let first = received(first);
        let second = received(second);
        assert_eq!(shown(&first), b"before dark-but-shown after");
        assert_eq!(shown(&second), b"before after");
        let darks: Vec<&[u8]> = second
            .iter()
            .filter(|(k, _)| *k == DARK)
            .map(|(_, p)| p.as_slice())
            .collect();
        assert_eq!(darks.len(), 2, "told of the dark and of its end");
        assert_eq!((darks[0][0], darks[1][0]), (1, 0));
    }

    #[test]
    fn a_word_on_an_earlier_dark_counts_for_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut c, mut ends) = clients_for_test(dir.path(), 1);
        c.conns[0].may_darken = true;
        c.set_dark(true);
        let stale = c.epoch;
        c.set_dark(false);
        c.set_dark(true);
        let mut word = vec![1];
        word.extend_from_slice(&stale.to_le_bytes());
        ends[0].write_all(&frame(DARKENED, &word)).expect("say");
        assert!(
            !serve_all(&mut c)
                .iter()
                .any(|e| matches!(e, Event::Darkened))
        );
        c.publish(b"hidden", false);
        c.end(0);
        assert!(shown(&received(ends.pop().expect("client"))).is_empty());
    }

    #[test]
    fn the_word_of_a_client_the_proxy_could_not_check_counts_for_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        // Its hello handed over no terminal of its own: it may not say it is dark.
        let (mut c, mut ends) = clients_for_test(dir.path(), 1);
        c.set_dark(true);
        let mut word = vec![1];
        word.extend_from_slice(&c.epoch.to_le_bytes());
        ends[0].write_all(&frame(DARKENED, &word)).expect("say");
        assert!(
            !serve_all(&mut c)
                .iter()
                .any(|e| matches!(e, Event::Darkened))
        );
        c.publish(b"hidden", false);
        c.end(0);
        assert!(shown(&received(ends.pop().expect("client"))).is_empty());
    }

    #[test]
    fn a_client_attaching_to_a_dark_session_is_told_at_once() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut c, _) = clients_for_test(dir.path(), 0);
        c.set_dark(true);
        let (proxy_end, client) = UnixStream::pair().expect("pair");
        c.add(
            proxy_end,
            Hello::parse(&[VIEW, 24, 0, 80, 0], None, None).expect("hello"),
        );
        c.publish(b"hidden", false);
        c.end(0);
        let got = received(client);
        assert_eq!(
            got.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            [WELCOME, DARK, ENDED]
        );
    }

    /// A terminal as the daemon would hold it: every hold and let-go asked, refused at will.
    #[derive(Default)]
    struct Fake {
        refuse: bool,
        asked: Vec<bool>,
    }

    impl OwnTerminal for Fake {
        fn hold(&mut self, dark: bool) -> anyhow::Result<()> {
            self.asked.push(dark);
            anyhow::ensure!(!self.refuse, "refused");
            Ok(())
        }
    }

    #[test]
    fn a_client_holds_its_terminal_dark_with_the_session_and_lets_go_once() {
        let mut t = Fake::default();
        let mut shade = Shade::default();
        assert_eq!(shade.follow(true, &mut t), Ok(()));
        assert_eq!(
            shade.follow(true, &mut t),
            Ok(()),
            "dark again: held already"
        );
        assert_eq!(shade.follow(false, &mut t), Ok(()));
        assert_eq!(
            shade.follow(false, &mut t),
            Ok(()),
            "leaving later lets go of nothing"
        );
        assert_eq!(t.asked, [true, false]);
    }

    #[test]
    fn a_terminal_the_daemon_will_not_hold_dark_is_never_let_go_of() {
        let mut t = Fake {
            refuse: true,
            ..Fake::default()
        };
        let mut shade = Shade::default();
        assert!(
            shade.follow(true, &mut t).is_err(),
            "no word that it is dark"
        );
        assert_eq!(shade.follow(false, &mut t), Ok(()));
        assert_eq!(t.asked, [true], "nothing held, nothing to let go of");
    }

    #[test]
    fn the_shade_thread_answers_each_dark_and_lets_go_when_the_client_leaves() {
        struct Shared(std::sync::Arc<std::sync::Mutex<Vec<bool>>>);
        impl OwnTerminal for Shared {
            fn hold(&mut self, dark: bool) -> anyhow::Result<()> {
                self.0.lock().expect("log").push(dark);
                Ok(())
            }
        }
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut shader = Shader::start(Box::new(Shared(log.clone()))).expect("start");
        shader.ask(true, 7);
        let mut fd = pollfd(shader.ready.as_raw_fd(), libc::POLLIN);
        // SAFETY: one valid pollfd.
        assert_eq!(
            unsafe { libc::poll(&raw mut fd, 1, 2000) },
            1,
            "the relay is woken"
        );
        assert_eq!(shader.take(), [(true, 7, Ok(()))]);
        assert_eq!(shader.finish(), Ok(()));
        assert_eq!(
            *log.lock().expect("log"),
            [true, false],
            "let go on leaving"
        );
    }

    #[test]
    fn a_tty_nr_decodes_to_the_device_fstat_reports() {
        for (major, minor) in [(136u32, 3u32), (136, 300), (4, 1), (143, 1_048_575)] {
            let nr = u64::from(minor & 0xff)
                | (u64::from(major & 0xfff) << 8)
                | (u64::from(minor & !0xff) << 12);
            assert_eq!(decode_tty_nr(nr), Some((major, minor)));
            let dev = libc::makedev(major, minor);
            assert_eq!((libc::major(dev), libc::minor(dev)), (major, minor));
        }
        assert_eq!(decode_tty_nr(0), None);
    }

    #[test]
    fn a_descriptor_sent_with_the_hello_arrives_with_it() {
        let (a, b) = UnixStream::pair().expect("pair");
        let (r, _w) = io::pipe().expect("pipe");
        let mut hello = vec![VIEW, 24, 0, 80, 0];
        hello.extend_from_slice(b"/dev/pts/9");
        pass_credentials(&a).expect("credentials");
        send_with_fd(&a, &frame(HELLO, &hello), Some(r.as_raw_fd())).expect("send");
        let mut buf = [0u8; 256];
        // The receiver asks too, or the kernel does not say.
        pass_credentials(&b).expect("credentials");
        let (n, fd, sender) = recv_with_fd(&b, &mut buf).expect("recv");
        assert_eq!(
            sender,
            i32::try_from(std::process::id()).ok(),
            "the kernel names the sender"
        );
        let mut d = Decoder::default();
        d.push(&buf[..n]);
        let (kind, payload) = d.next().expect("frame").expect("whole");
        assert_eq!(kind, HELLO);
        let h = Hello::parse(&payload, fd, sender).expect("hello");
        assert_eq!(
            (h.flags, h.rows, h.cols, h.tty.as_str()),
            (VIEW, 24, 80, "/dev/pts/9")
        );
        assert!(h.fd.is_some(), "the descriptor came along");
        assert!(
            tty_device(h.fd.as_ref().expect("fd").as_raw_fd()).is_none(),
            "a pipe is no terminal"
        );
    }
}
