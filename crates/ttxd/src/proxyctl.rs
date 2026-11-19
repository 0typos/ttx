//! Questions to a `ttx` proxy over its control socket (`ttx_api::proxy`).

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Ask the `ttx` proxy `pid` over its control socket; `None` when nobody
/// answers in time or the answer is not from that process. The name is
/// abstract and anyone can bind it, so the listener's credentials must be
/// the proxy's own; the connect never blocks (a full backlog is no answer).
pub fn ask(pid: u32, op: u8, arg: u32) -> Option<bool> {
    let answer = request::<1>(pid, op, arg)?;
    Some(answer[0] == 1)
}

/// Read the recording id from the authenticated proxy.
pub fn recording_id(pid: u32, op: u8) -> Option<ttx_id::Id> {
    request(pid, op, 0).map(ttx_id::Id::from_bytes)
}

/// Hold a nonblocking socket which closes as soon as the recorded terminal ends.
pub fn history_lease(pid: u32) -> Option<(ttx_id::Id, UnixStream)> {
    let mut socket = open_verified(pid)?;
    socket
        .write_all(&[ttx_api::proxy::LEASE_HISTORY, 0, 0, 0, 0])
        .ok()?;
    let mut id = [0; 16];
    socket.read_exact(&mut id).ok()?;
    socket.set_nonblocking(true).ok()?;
    Some((ttx_id::Id::from_bytes(id), socket))
}

/// Subscribe to the proxy's next output on a nonblocking socket.
pub fn watch_output(pid: u32) -> Option<UnixStream> {
    let mut socket = open_verified(pid)?;
    let op = ttx_api::proxy::WATCH_OUTPUT;
    socket.write_all(&[op, 0, 0, 0, 0]).ok()?;
    let mut ready = [0u8; 1];
    socket.read_exact(&mut ready).ok()?;
    if ready != [1] {
        return None;
    }
    socket.set_nonblocking(true).ok()?;
    Some(socket)
}

/// Exchange one fixed-size request and reply with the named proxy.
fn request<const N: usize>(pid: u32, op: u8, arg: u32) -> Option<[u8; N]> {
    let mut s = open_verified(pid)?;
    let mut req = [op, 0, 0, 0, 0];
    req[1..].copy_from_slice(&arg.to_le_bytes());
    s.write_all(&req).ok()?;
    let mut answer = [0u8; N];
    s.read_exact(&mut answer).ok()?;
    Some(answer)
}

/// Connect to the proxy by its kernel-authenticated peer PID.
fn open_verified(pid: u32) -> Option<UnixStream> {
    let name = ttx_api::proxy::name(pid);
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: sockaddr_un is plain data; zeroed is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = name.as_bytes();
    if bytes.len() + 1 > addr.sun_path.len() {
        return None;
    }
    // Abstract: a leading NUL, then the name, no terminator.
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i + 1] = *b as libc::c_char;
    }
    let len = size_of::<libc::sa_family_t>() + 1 + bytes.len();
    // SAFETY: addr is valid for `len` bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            libc::socklen_t::try_from(len).ok()?,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut clen = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut clen,
        )
    };
    if rc != 0 || u32::try_from(cred.pid).ok() != Some(pid) {
        return None;
    }
    let s = UnixStream::from(fd);
    s.set_nonblocking(false).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(150))).ok()?;
    s.set_write_timeout(Some(Duration::from_millis(150))).ok()?;
    Some(s)
}
