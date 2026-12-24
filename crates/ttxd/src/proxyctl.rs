//! Questions to a `ttx` proxy over its control socket (`ttx_api::proxy`).

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// Ask the `ttx` proxy `pid` over its control socket; `None` when nobody
/// answers in time or the answer is not from that process. The name is
/// abstract and anyone can bind it, so the listener's credentials must be
/// the proxy's own; the connect never blocks (a full backlog is no answer).
///
/// The listener's credentials say who made the socket, not who answers on
/// it: a process can listen, hand the socket to another, and then become
/// `ttx`. So every answer is also checked for who sent it ([`receive`]).
pub fn ask(pid: u32, op: u8, arg: u32) -> Option<bool> {
    let answer = request::<1>(pid, op, arg)?;
    Some(answer[0] == 1)
}

/// Read the recording id from the authenticated proxy.
pub fn recording_id(pid: u32, op: u8) -> Option<ttx_id::Id> {
    request(pid, op, 0).map(ttx_id::Id::from_bytes)
}

/// What the proxy `pid` says of its session (`SESSION_INFO`): its
/// recording id, whether an agent owns it, and the groups it was started
/// in (names that are not a group's are dropped).
pub fn session_info(pid: u32) -> Option<(ttx_id::Id, bool, Vec<String>)> {
    let mut s = open_verified(pid)?;
    s.write_all(&[ttx_api::proxy::SESSION_INFO, 0, 0, 0, 0])
        .ok()?;
    // A scan asks every proxy in turn: one that trickles must not hold it up.
    let deadline = answer_deadline();
    let mut head = [0u8; 19];
    fill(&s, pid, &mut head, deadline)?;
    let len = usize::from(u16::from_le_bytes([head[17], head[18]]));
    // Eight groups of 32 and their commas.
    if len > 512 {
        return None;
    }
    let mut groups = vec![0u8; len];
    fill(&s, pid, &mut groups, deadline)?;
    let groups = std::str::from_utf8(&groups)
        .ok()?
        .split(',')
        .filter(|g| ttx_api::group_name(g))
        .take(ttx_api::MAX_GROUPS)
        .map(str::to_owned)
        .collect();
    let id = ttx_id::Id::from_bytes(head[..16].try_into().ok()?);
    Some((id, head[16] == 1, groups))
}

/// Hold a nonblocking socket which closes as soon as the recorded terminal ends.
pub fn history_lease(pid: u32) -> Option<(ttx_id::Id, UnixStream)> {
    let mut socket = open_verified(pid)?;
    socket
        .write_all(&[ttx_api::proxy::LEASE_HISTORY, 0, 0, 0, 0])
        .ok()?;
    let mut id = [0; 16];
    fill(&socket, pid, &mut id, answer_deadline())?;
    socket.set_nonblocking(true).ok()?;
    Some((ttx_id::Id::from_bytes(id), socket))
}

/// Subscribe to the proxy's next output on a nonblocking socket.
pub fn watch_output(pid: u32) -> Option<UnixStream> {
    let mut socket = open_verified(pid)?;
    let op = ttx_api::proxy::WATCH_OUTPUT;
    socket.write_all(&[op, 0, 0, 0, 0]).ok()?;
    let mut ready = [0u8; 1];
    fill(&socket, pid, &mut ready, answer_deadline())?;
    if ready != [1] {
        return None;
    }
    socket.set_nonblocking(true).ok()?;
    Some(socket)
}

/// Hand the proxy one queue submission the daemon vouches for and wait for
/// its encoded reply: it types when its keyboard is quiet, so the answer
/// can take as long as the submission allows.
pub fn inject(pid: u32, submit: &[u8], wait: Duration) -> Option<Vec<u8>> {
    let mut socket = open_verified(pid)?;
    socket
        .write_all(&[ttx_api::proxy::INJECT, 0, 0, 0, 0])
        .ok()?;
    socket
        .write_all(&u32::try_from(submit.len()).ok()?.to_le_bytes())
        .ok()?;
    socket.write_all(submit).ok()?;
    let deadline = Instant::now() + wait + Duration::from_secs(2);
    let mut len = [0u8; 4];
    fill(&socket, pid, &mut len, deadline)?;
    let len = u32::from_le_bytes(len) as usize;
    // A reply is a flag and a sentence.
    if len > 4096 {
        return None;
    }
    let mut reply = vec![0u8; len];
    fill(&socket, pid, &mut reply, deadline)?;
    Some(reply)
}

/// Hand the proxy an encoded frame with a script given to an `ssh` on its terminal
/// (`KEEP_SCRIPT`), for the recording only it writes. Whether it took it.
pub fn keep_script(pid: u32, frame: &[u8]) -> bool {
    let send = || {
        let mut socket = open_verified(pid)?;
        let mut request = vec![ttx_api::proxy::KEEP_SCRIPT];
        request.extend_from_slice(&u32::try_from(frame.len()).ok()?.to_le_bytes());
        request.extend_from_slice(frame);
        socket.write_all(&request).ok()?;
        let mut answer = [0u8; 1];
        fill(&socket, pid, &mut answer, answer_deadline())?;
        Some(answer == [1])
    };
    send().unwrap_or(false)
}

/// Exchange one fixed-size request and reply with the named proxy.
fn request<const N: usize>(pid: u32, op: u8, arg: u32) -> Option<[u8; N]> {
    let mut s = open_verified(pid)?;
    let mut req = [op, 0, 0, 0, 0];
    req[1..].copy_from_slice(&arg.to_le_bytes());
    s.write_all(&req).ok()?;
    let mut answer = [0u8; N];
    // A check asks a proxy at every hop: one that trickles must not hold it up.
    fill(&s, pid, &mut answer, answer_deadline())?;
    Some(answer)
}

/// When a short answer must be complete by, however slowly it comes.
fn answer_deadline() -> Instant {
    Instant::now() + Duration::from_millis(300)
}

/// Fill `buffer` with bytes `pid` itself sent, by `deadline` for the whole of it.
fn fill(socket: &UnixStream, pid: u32, buffer: &mut [u8], deadline: Instant) -> Option<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let left = deadline.checked_duration_since(Instant::now())?;
        socket
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        filled += receive(socket, pid, &mut buffer[filled..])?;
    }
    Some(())
}

/// Read once from the socket, taking only what the process `pid` sent: the
/// kernel stamps each message with its sender (the socket asks for that
/// when it is made), and a process cannot claim another's pid. `None` at
/// the end of the stream, on an error or timeout, and for bytes from anyone else.
fn receive(socket: &UnixStream, pid: u32, buffer: &mut [u8]) -> Option<usize> {
    let mut data = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // Room for one credentials message, aligned for its header.
    let mut control = [0u64; 8];
    // SAFETY: msghdr is plain data; zeroed is valid.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &raw mut data;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control);
    // SAFETY: the message points at one valid buffer and one valid control area.
    let read = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
    let read = usize::try_from(read).ok().filter(|read| *read > 0)?;
    let mut sender = None;
    // SAFETY: the kernel filled `message`; the macros walk only what it wrote.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_CREDENTIALS
            {
                let cred: libc::ucred = std::ptr::read_unaligned(libc::CMSG_DATA(header).cast());
                sender = Some(cred.pid);
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    (sender.and_then(|sender| u32::try_from(sender).ok()) == Some(pid)).then_some(read)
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
    // Before anything can be sent to it: each message then says who sent it.
    let on: libc::c_int = 1;
    // SAFETY: the option reads one int through a valid pointer.
    let stamped = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&raw const on).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if stamped != 0 {
        return None;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_counts_only_from_the_process_asked() {
        let (ours, mut theirs) = UnixStream::pair().expect("pair");
        let on: libc::c_int = 1;
        // SAFETY: the option reads one int through a valid pointer.
        let stamped = unsafe {
            libc::setsockopt(
                ours.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(stamped, 0);
        ours.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let me = std::process::id();

        // What this process sent is taken as its own, and as nobody else's.
        theirs.write_all(b"yes").expect("write");
        let mut answer = [0u8; 3];
        assert_eq!(fill(&ours, me, &mut answer, answer_deadline()), Some(()));
        assert_eq!(&answer, b"yes");
        theirs.write_all(b"y").expect("write");
        assert_eq!(receive(&ours, me + 1, &mut answer), None);

        // Another process holding the same socket answers in its own name only:
        // a helper left behind by whoever made the socket is not the proxy.
        // SAFETY: the child only writes to a descriptor it inherited and exits.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: as above; _exit runs no destructors of the test harness.
            unsafe {
                libc::write(theirs.as_raw_fd(), b"1".as_ptr().cast(), 1);
                libc::_exit(0);
            }
        }
        assert!(child > 0);
        let mut status = 0;
        // SAFETY: waits for the child just made.
        unsafe { libc::waitpid(child, &raw mut status, 0) };
        assert_eq!(receive(&ours, me, &mut answer), None);

        // An answer that has not all come by its deadline is none.
        theirs.write_all(b"ye").expect("write");
        assert_eq!(fill(&ours, me, &mut answer, answer_deadline()), None);
    }
}
