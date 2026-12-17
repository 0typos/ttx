//! A snapshot of who holds which unix socket and which socket each is
//! connected to, for relay rule 2 (DISCOVERY, Relay): the foreground on one
//! terminal talking over a unix socket to the process holding another
//! terminal's master (tmux, zellij, podman via conmon).
//!
//! Holders come from `/proc/<pid>/fd` links (`socket:[ino]`); peers from
//! the kernel's unix sock_diag dump with `UDIAG_SHOW_PEER`. Both see only
//! the daemon's own pid and network namespaces.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

// Private requests run between drain passes. Keep a single deadline
// across the descriptor walk and all parts of the socket dump.
pub(super) const PRIVATE_BUDGET: Duration = Duration::from_millis(250);
const DISPLAY_BUDGET: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
pub struct Sockets {
    /// Socket inode to the pids holding it.
    pub holders: HashMap<u64, Vec<u32>>,
    /// Socket inode to its connected peer's inode.
    pub peer: HashMap<u64, u64>,
}

impl Sockets {
    /// Display-only. Keep any evidence we could read.
    pub fn snapshot() -> Sockets {
        let mut sockets = Self::default();
        let _ = sockets.populate(Instant::now() + DISPLAY_BUDGET);
        sockets
    }

    /// A private request must never take an unreadable dump for an
    /// absence of relays. Never reuse the listing cache here.
    pub fn try_snapshot(deadline: Instant) -> io::Result<Sockets> {
        let mut sockets = Self::default();
        remaining(deadline)?;
        sockets.populate(deadline)?;
        remaining(deadline)?;
        Ok(sockets)
    }

    fn populate(&mut self, deadline: Instant) -> io::Result<()> {
        let holders = self.read_holders(Path::new("/proc"), deadline);
        self.peer = unix_peers(deadline)?;
        holders
    }

    fn read_holders(&mut self, proc_dir: &Path, deadline: Instant) -> io::Result<()> {
        let mut entries = [MaybeUninit::uninit(); 8192];
        let mut failure = None;
        for entry in fs::read_dir(proc_dir)? {
            remaining(deadline)?;
            let entry = entry?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if let Err(err) = self.read_pid(pid, &entry.path(), &mut entries, deadline)
                && !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
            {
                failure.get_or_insert(err);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    fn read_pid(
        &mut self,
        pid: u32,
        dir: &Path,
        buf: &mut [MaybeUninit<u8>],
        deadline: Instant,
    ) -> io::Result<()> {
        use rustix::fs::{RawDir, readlinkat_raw};
        use rustix::io::Errno;

        // The directory descriptor keeps reads on one process even if
        // it exits and another process takes its number during the scan.
        let fds = fs::File::open(dir.join("fd"))?;
        let mut entries = RawDir::new(&fds, buf);
        let mut scanned = 0u32;
        while let Some(entry) = entries.next() {
            scanned += 1;
            if scanned.is_multiple_of(256) {
                remaining(deadline)?;
            }
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }

            // The full socket:[u64] fits in 29 bytes. A longer link
            // describes something else and needs no second read.
            let mut link = [0; 32];
            let n = match readlinkat_raw(&fds, name, &mut link[..]) {
                Ok(n) => n,
                Err(Errno::NOENT | Errno::SRCH) => continue,
                Err(e) => return Err(e.into()),
            };
            if let Some(ino) = socket_ino(&link[..n]) {
                self.add(pid, ino);
            }
        }
        Ok(())
    }

    /// Consume one process at a time. Duplicate descriptors for one
    /// socket always repeat the last PID appended to its holder list.
    pub fn add(&mut self, pid: u32, ino: u64) {
        let pids = self.holders.entry(ino).or_default();
        if pids.last() != Some(&pid) {
            pids.push(pid);
        }
    }

    /// Visit both orientations of each connection, including a pair
    /// dumped in just one direction. Keep inherited descriptors grouped
    /// instead of expanding every combination of processes.
    pub fn connections(&self) -> impl Iterator<Item = (&[u32], &[u32])> {
        self.peer
            .iter()
            .filter_map(|(&a, &b)| {
                if a > b && self.peer.get(&b) == Some(&a) {
                    return None;
                }
                Some((
                    self.holders.get(&a)?.as_slice(),
                    self.holders.get(&b)?.as_slice(),
                ))
            })
            .flat_map(|(a, b)| [(a, b), (b, a)])
    }
}

/// The inode of the socket a `/proc/<pid>/fd/<n>` link names, if it names one.
fn socket_ino(link: &[u8]) -> Option<u64> {
    let number = link.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    std::str::from_utf8(number).ok()?.parse().ok()
}

// linux/sock_diag.h and linux/unix_diag.h
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const UDIAG_SHOW_PEER: u32 = 0x4;
const UNIX_DIAG_PEER: u16 = 2;
const SEQ: u32 = 1;

#[repr(C)]
struct UnixDiagReq {
    family: u8,
    protocol: u8,
    pad: u16,
    states: u32,
    ino: u32,
    show: u32,
    cookie: [u32; 2],
}

#[repr(C)]
struct Request {
    nlh: libc::nlmsghdr,
    req: UnixDiagReq,
}

/// Dump every unix socket in this network namespace with its peer.
fn unix_peers(deadline: Instant) -> io::Result<HashMap<u64, u64>> {
    remaining(deadline)?;
    let fd = diag_socket()?;
    request(&fd, libc::NLM_F_DUMP as u16, 0)?;
    let mut peers = HashMap::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = receive(&fd, &mut buf, deadline)?;
        if parse(&buf[..n], &mut peers)? {
            return Ok(peers);
        }
    }
}

/// A sock_diag socket connected to the kernel.
fn diag_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // Connected to the kernel (port 0), the socket refuses unicasts from
    // any other port, so a local user cannot forge replies.
    // SAFETY: sockaddr_nl is plain data; zeroed is a valid value.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: kernel is a valid sockaddr_nl of the stated length.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const kernel).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Ask for the unix sockets with their peers: every one (`NLM_F_DUMP`, `ino` 0), or the
/// one of inode `ino`.
fn request(fd: &OwnedFd, flags: u16, ino: u32) -> io::Result<()> {
    let req = Request {
        nlh: libc::nlmsghdr {
            nlmsg_len: size_of::<Request>() as u32,
            nlmsg_type: SOCK_DIAG_BY_FAMILY,
            nlmsg_flags: libc::NLM_F_REQUEST as u16 | flags,
            nlmsg_seq: SEQ,
            nlmsg_pid: 0,
        },
        req: UnixDiagReq {
            family: libc::AF_UNIX as u8,
            protocol: 0,
            pad: 0,
            states: u32::MAX,
            ino,
            show: UDIAG_SHOW_PEER,
            cookie: [u32::MAX; 2],
        },
    };
    // SAFETY: req is a valid repr(C) value of the stated length.
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            (&raw const req).cast(),
            size_of::<Request>(),
            libc::MSG_DONTWAIT,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize != size_of::<Request>() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

/// Allow one budget for the whole scan, including all datagrams.
fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

fn receive(fd: &OwnedFd, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
    let mut socket = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let ms = remaining(deadline)?.as_millis().clamp(1, i32::MAX as u128) as i32;

        // SAFETY: one initialized pollfd lives until poll returns.
        let ready = unsafe { libc::poll(&raw mut socket, 1, ms) };
        let received = if ready > 0 {
            // SAFETY: buf is valid for writes up to its length. MSG_TRUNC
            // exposes a larger datagram even if the prefix parses cleanly.
            unsafe {
                libc::recv(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                )
            }
        } else if ready == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        } else {
            -1
        };
        if received >= 0 {
            let n = received as usize;
            if n == 0 || n > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty or truncated sock_diag reply",
                ));
            }
            return Ok(n);
        }
        let err = io::Error::last_os_error();
        if !matches!(
            err.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) {
            return Err(err);
        }
    }
}

/// Parse a single kernel datagram. Only an uninterrupted dump ending
/// in a successful DONE is evidence that a peer is absent.
fn parse(mut buf: &[u8], peers: &mut HashMap<u64, u64>) -> io::Result<bool> {
    const NLH: usize = size_of::<libc::nlmsghdr>();
    const MSG: usize = 16; // struct unix_diag_msg
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed sock_diag reply");
    let ne32 = |b: &[u8]| {
        b.try_into()
            .map(u32::from_ne_bytes)
            .map_err(|_| malformed())
    };
    let ne16 = |b: &[u8]| {
        b.try_into()
            .map(u16::from_ne_bytes)
            .map_err(|_| malformed())
    };
    loop {
        let header = buf.get(..NLH).ok_or_else(malformed)?;
        let len = ne32(&header[..4])? as usize;
        let kind = ne16(&header[4..6])?;
        let flags = ne16(&header[6..8])?;
        let body = buf.get(NLH..len).ok_or_else(malformed)?;
        if ne32(&header[8..12])? != SEQ {
            return Err(malformed());
        }
        if flags & libc::NLM_F_DUMP_INTR as u16 != 0 {
            return Err(io::Error::other("interrupted sock_diag dump"));
        }
        buf = buf.get(align4(len)..).ok_or_else(malformed)?;
        if matches!(i32::from(kind), libc::NLMSG_DONE | libc::NLMSG_ERROR) {
            let code = ne32(body.get(..4).ok_or_else(malformed)?)? as i32;
            if code < 0 {
                return Err(io::Error::from_raw_os_error(
                    code.checked_neg().ok_or_else(malformed)?,
                ));
            }
            if code != 0 || i32::from(kind) != libc::NLMSG_DONE || !buf.is_empty() {
                return Err(malformed());
            }
            return Ok(true);
        }
        if kind != SOCK_DIAG_BY_FAMILY || body.len() < MSG || body[0] != libc::AF_UNIX as u8 {
            return Err(malformed());
        }
        let ino = u64::from(ne32(&body[4..8])?);
        let mut attrs = &body[MSG..];
        while !attrs.is_empty() {
            let header = attrs.get(..4).ok_or_else(malformed)?;
            let len = ne16(&header[..2])? as usize;
            let value = attrs.get(4..len).ok_or_else(malformed)?;
            if ne16(&header[2..])? == UNIX_DIAG_PEER {
                let peer = u64::from(ne32(value)?);
                if peer != 0 && peers.insert(ino, peer).is_some_and(|old| old != peer) {
                    return Err(io::Error::other(
                        "socket peer changed during sock_diag dump",
                    ));
                }
            }
            attrs = attrs.get(align4(len)..).ok_or_else(malformed)?;
        }
        if buf.is_empty() {
            return Ok(false);
        }
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixStream;

    fn ino(s: &UnixStream) -> u64 {
        let path = format!("/proc/self/fd/{}", s.as_raw_fd());
        fs::metadata(path).expect("stat socket fd").ino()
    }

    #[test]
    fn the_kernel_reports_both_ends_of_a_socketpair() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        let peers = unix_peers(Instant::now() + DISPLAY_BUDGET).expect("sock_diag dump");
        assert_eq!(peers.get(&ino(&a)), Some(&ino(&b)));
        assert_eq!(peers.get(&ino(&b)), Some(&ino(&a)));
    }

    #[test]
    fn this_process_holds_its_own_sockets() {
        let (a, _b) = UnixStream::pair().expect("socketpair");
        let mut s = Sockets::default();
        let _ = s.read_holders(Path::new("/proc"), Instant::now() + DISPLAY_BUDGET);
        let me = std::process::id();
        assert!(s.holders[&ino(&a)].contains(&me));
    }

    #[test]
    fn connections_keep_shared_holders_in_both_directions() {
        let mut s = Sockets::default();
        s.add(10, 1);
        s.add(20, 2);
        s.add(21, 2);
        s.peer.insert(2, 1);
        for _ in 0..2 {
            let mut pairs: Vec<_> = s.connections().collect();
            pairs.sort_unstable();
            assert_eq!(
                pairs,
                [(&[10][..], &[20, 21][..]), (&[20, 21][..], &[10][..])]
            );
            s.peer.insert(1, 2);
        }
    }

    #[test]
    fn a_dump_cut_short_is_an_error_not_an_empty_answer() {
        let mut msg = message(libc::NLMSG_DONE as u16, &(-libc::EINTR).to_ne_bytes());
        let mut peers = HashMap::new();
        let err = parse(&msg, &mut peers).expect_err("cut short");
        assert_eq!(err.raw_os_error(), Some(libc::EINTR));
        msg[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert!(parse(&msg, &mut peers).expect("done"));
        msg[8..12].copy_from_slice(&9u32.to_ne_bytes());
        assert!(parse(&msg, &mut peers).is_err(), "foreign sequence");
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&u32::try_from(16 + body.len()).unwrap().to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&SEQ.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(body);
        msg
    }

    fn peer_message() -> Vec<u8> {
        let mut body = [0; 24];
        body[0] = libc::AF_UNIX as u8;
        body[4..8].copy_from_slice(&18u32.to_ne_bytes());
        body[16..18].copy_from_slice(&8u16.to_ne_bytes());
        body[18..20].copy_from_slice(&UNIX_DIAG_PEER.to_ne_bytes());
        body[20..24].copy_from_slice(&42u32.to_ne_bytes());
        message(SOCK_DIAG_BY_FAMILY, &body)
    }

    #[test]
    fn interruption_on_any_part_invalidates_the_entire_dump() {
        let data = peer_message();
        let done = message(libc::NLMSG_DONE as u16, &0i32.to_ne_bytes());
        let mut dump = [data.clone(), done.clone()].concat();
        let mut peers = HashMap::new();
        assert!(parse(&dump, &mut peers).unwrap());
        assert_eq!(peers, HashMap::from([(18, 42)]));
        for offset in [0, data.len()] {
            let flags = &mut dump[offset + 6..offset + 8];
            flags.copy_from_slice(&(libc::NLM_F_DUMP_INTR as u16).to_ne_bytes());
            assert!(parse(&dump, &mut peers).is_err());
            dump[offset + 6..offset + 8].fill(0);
        }
        for bad in [
            message(libc::NLMSG_OVERRUN as u16, &[]),
            message(libc::NLMSG_DONE as u16, &[0, 0, 0]),
            message(libc::NLMSG_ERROR as u16, &[]),
            message(libc::NLMSG_ERROR as u16, &i32::MIN.to_ne_bytes()),
            message(libc::NLMSG_DONE as u16, &1i32.to_ne_bytes()),
            [done, data].concat(),
        ] {
            assert!(parse(&bad, &mut peers).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn malformed_peer_attributes_and_foreign_messages_are_not_empty_dumps() {
        for len in [0u16, 3, 4, 7, 9] {
            let mut data = peer_message();
            data[32..34].copy_from_slice(&len.to_ne_bytes());
            assert!(parse(&data, &mut HashMap::new()).is_err(), "length {len}");
        }
        let mut foreign = peer_message();
        foreign[16] = libc::AF_INET as u8;
        for bad in [
            Vec::new(),
            foreign,
            message(99, &[0; 16]),
            message(SOCK_DIAG_BY_FAMILY, &[0; 15]),
            message(SOCK_DIAG_BY_FAMILY, &peer_message()[16..33]),
            [peer_message(), vec![0]].concat(),
        ] {
            assert!(parse(&bad, &mut HashMap::new()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn reading_holders_keeps_shared_descriptors_and_reports_incomplete_scans() {
        use std::os::unix::fs::symlink;
        let proc = tempfile::tempdir().unwrap();
        for pid in ["1", "2"] {
            let dir = proc.path().join(pid).join("fd");
            fs::create_dir_all(&dir).unwrap();
            symlink("socket:[18446744073709551615]", dir.join("0")).unwrap();
            symlink("socket:[42]", dir.join("1")).unwrap();
            symlink("socket:[42]", dir.join("2")).unwrap();
            symlink("socket:[18446744073709551615]/extra", dir.join("3")).unwrap();
        }

        // A vanished PID between readdir and open is ordinary churn.
        fs::create_dir(proc.path().join("3")).unwrap();
        let mut s = Sockets::default();
        s.read_holders(proc.path(), Instant::now() + DISPLAY_BUDGET)
            .unwrap();
        for &ino in &[42, u64::MAX] {
            s.holders.get_mut(&ino).unwrap().sort_unstable();
            assert_eq!(s.holders[&ino], [1, 2]);
        }
        assert_eq!(s.holders.len(), 2);

        // A descriptor we cannot inspect must not count as "no peer".
        fs::write(proc.path().join("2/fd/4"), b"").unwrap();
        assert!(
            Sockets::default()
                .read_holders(proc.path(), Instant::now() + DISPLAY_BUDGET)
                .is_err()
        );
        let err = Sockets::default()
            .read_holders(proc.path(), Instant::now())
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn receive_rejects_timed_out_and_truncated_datagrams() {
        use std::os::unix::net::UnixDatagram;
        let (tx, rx) = UnixDatagram::pair().unwrap();
        let rx = OwnedFd::from(rx);
        let mut buf = [0; 20];
        let err = Sockets::try_snapshot(Instant::now()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let err = receive(&rx, &mut buf, Instant::now()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        tx.send(&[0; 24]).unwrap();
        let err = receive(&rx, &mut buf, Instant::now() + DISPLAY_BUDGET).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        tx.send(&[1; 20]).unwrap();
        assert_eq!(
            receive(&rx, &mut buf, Instant::now() + DISPLAY_BUDGET).unwrap(),
            20
        );
        assert_eq!(buf, [1; 20]);
    }
}
