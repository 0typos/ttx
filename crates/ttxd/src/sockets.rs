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
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub struct Sockets {
    /// Socket inode to the pids holding it.
    pub holders: HashMap<u64, Vec<u32>>,
    /// Pid to the socket inodes it holds.
    pub held: HashMap<u32, Vec<u64>>,
    /// Socket inode to its connected peer's inode.
    pub peer: HashMap<u64, u64>,
}

impl Sockets {
    /// Read the host. Failures leave the affected part empty: rule 2 then
    /// derives nothing, which is the honest answer.
    pub fn snapshot() -> Sockets {
        let mut s = Sockets::default();
        s.read_holders(Path::new("/proc"));
        s.peer = unix_peers().unwrap_or_default();
        s
    }

    pub fn read_holders(&mut self, proc_dir: &Path) {
        let Ok(entries) = fs::read_dir(proc_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            self.read_pid(pid, &entry.path());
        }
    }

    /// The sockets `pid` holds, from its `/proc` directory `dir`.
    pub fn read_pid(&mut self, pid: u32, dir: &Path) {
        let Ok(fds) = fs::read_dir(dir.join("fd")) else {
            return;
        };
        for fd in fds.flatten() {
            if let Some(ino) = socket_ino(&fd.path()) {
                self.add(pid, ino);
            }
        }
    }

    /// Whether a unix socket `a` holds is connected to one `b` holds, as the kernel
    /// reports it now. False when that cannot be read, when either holds more than
    /// [`FDS`] descriptors, or past [`BUDGET`]: a user's millions of descriptors or
    /// sockets cost the daemon no more than that. Only `a`'s first [`LOOKUPS`] sockets
    /// are asked about, each by its inode (no dump of the host's sockets).
    pub fn connected(a: u32, b: u32) -> bool {
        let until = Instant::now() + BUDGET;
        let held = |pid: u32| sockets_of(&Path::new("/proc").join(pid.to_string()), FDS, until);
        let (Some(mine), Some(theirs)) = (held(a), held(b)) else {
            return false;
        };
        let Ok(diag) = diag_socket() else {
            return false;
        };
        mine.iter().take(LOOKUPS).any(|&ino| {
            Instant::now() < until
                && unix_peer(&diag, ino).is_ok_and(|peer| peer.is_some_and(|p| theirs.contains(&p)))
        })
    }

    pub fn add(&mut self, pid: u32, ino: u64) {
        let pids = self.holders.entry(ino).or_default();
        if !pids.contains(&pid) {
            pids.push(pid);
            self.held.entry(pid).or_default().push(ino);
        }
    }

    /// Pids at the other end of every unix socket `pid` holds.
    pub fn peers_of(&self, pid: u32) -> impl Iterator<Item = u32> + '_ {
        self.held
            .get(&pid)
            .into_iter()
            .flatten()
            .filter_map(|ino| self.peer.get(ino))
            .filter_map(|peer| self.holders.get(peer))
            .flatten()
            .copied()
    }
}

/// Most descriptors of a process [`Sockets::connected`] reads; one holding more is not
/// connected.
const FDS: usize = 1024;
/// Most of the client's sockets [`Sockets::connected`] asks the kernel about: each
/// question walks every unix socket in the namespace, in the kernel.
const LOOKUPS: usize = 16;
/// Longest [`Sockets::connected`] may take; past it, not connected.
const BUDGET: Duration = Duration::from_millis(500);

/// The inode of the socket a `/proc/<pid>/fd/<n>` link names, if it names one.
fn socket_ino(link: &Path) -> Option<u64> {
    fs::read_link(link)
        .ok()?
        .to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The sockets the process at `/proc` directory `dir` holds, reading at most `limit`
/// descriptors, before `until`. None past either, or when they cannot be read.
fn sockets_of(dir: &Path, limit: usize, until: Instant) -> Option<Vec<u64>> {
    let mut found = Vec::new();
    for (n, fd) in fs::read_dir(dir.join("fd")).ok()?.enumerate() {
        if n >= limit || Instant::now() > until {
            return None;
        }
        found.extend(socket_ino(&fd.ok()?.path()));
    }
    Some(found)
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
fn unix_peers() -> io::Result<HashMap<u64, u64>> {
    let fd = diag_socket()?;
    request(&fd, libc::NLM_F_DUMP as u16, 0)?;
    let mut peers = HashMap::new();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = receive(&fd, &mut buf)?;
        if parse(&buf[..n], &mut peers)? {
            return Ok(peers);
        }
    }
}

/// The peer of unix socket `ino`, asked of the kernel by its inode: one reply, the
/// socket or an error. None when it has no peer or is no unix socket of this namespace.
fn unix_peer(fd: &OwnedFd, ino: u64) -> io::Result<Option<u64>> {
    let Ok(ino32) = u32::try_from(ino) else {
        return Ok(None);
    };
    request(fd, 0, ino32)?;
    let mut buf = vec![0u8; 8 * 1024];
    let n = receive(fd, &mut buf)?;
    let mut peers = HashMap::new();
    match parse(&buf[..n], &mut peers) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
        Ok(_) => Ok(peers.get(&ino).copied()),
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
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// One datagram of the kernel's reply into `buf`: its length.
fn receive(fd: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: buf is valid for writes of its length.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Parse one datagram of netlink messages into `peers`; true once the dump
/// is done. An error reply, a dump the kernel cut short, or a malformed or
/// foreign message is an error: a partial dump would read as "no relay".
fn parse(mut buf: &[u8], peers: &mut HashMap<u64, u64>) -> io::Result<bool> {
    const NLH: usize = size_of::<libc::nlmsghdr>();
    const MSG: usize = 16; // struct unix_diag_msg
    let malformed = || io::Error::other("malformed sock_diag reply");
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
    while buf.len() >= NLH {
        let len = ne32(&buf[0..4])? as usize;
        let kind = ne16(&buf[4..6])?;
        let seq = ne32(&buf[8..12])?;
        if len < NLH || len > buf.len() || seq != SEQ {
            return Err(malformed());
        }
        if matches!(i32::from(kind), libc::NLMSG_DONE | libc::NLMSG_ERROR) {
            // Both carry an int: 0, or a negative errno.
            let code = buf
                .get(NLH..NLH + 4)
                .map_or(Ok(0), |b| ne32(b).map(|c| c as i32))?;
            if code < 0 {
                return Err(io::Error::from_raw_os_error(-code));
            }
            if i32::from(kind) == libc::NLMSG_DONE {
                return Ok(true);
            }
            buf = &buf[align4(len).min(buf.len())..];
            continue;
        }
        let body = &buf[NLH..len];
        if body.len() >= MSG {
            let ino = ne32(&body[4..8])?;
            let mut attrs = &body[MSG..];
            while attrs.len() >= 4 {
                let alen = ne16(&attrs[0..2])? as usize;
                let akind = ne16(&attrs[2..4])?;
                if alen < 4 || alen > attrs.len() {
                    break;
                }
                if akind == UNIX_DIAG_PEER && alen >= 8 {
                    let peer = ne32(&attrs[4..8])?;
                    if peer != 0 {
                        peers.insert(u64::from(ino), u64::from(peer));
                    }
                }
                attrs = &attrs[align4(alen).min(attrs.len())..];
            }
        }
        buf = &buf[align4(len).min(buf.len())..];
    }
    Ok(false)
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
        let peers = unix_peers().expect("sock_diag dump");
        assert_eq!(peers.get(&ino(&a)), Some(&ino(&b)));
        assert_eq!(peers.get(&ino(&b)), Some(&ino(&a)));
    }

    #[test]
    fn connected_asks_the_kernel_by_inode_within_its_bounds() {
        let (a, b) = UnixStream::pair().expect("socketpair");
        let diag = diag_socket().expect("sock_diag socket");
        assert_eq!(unix_peer(&diag, ino(&a)).expect("lookup"), Some(ino(&b)));
        // An inode that is no unix socket: no peer, and the socket answers on.
        let file = fs::File::open("/dev/null").expect("open");
        let null = fs::metadata(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .expect("stat")
            .ino();
        assert_eq!(unix_peer(&diag, null).expect("lookup"), None);
        assert_eq!(unix_peer(&diag, ino(&b)).expect("lookup"), Some(ino(&a)));
        let me = std::process::id();
        assert!(Sockets::connected(me, me));
        // A process holding more descriptors than read, or read past the budget, holds
        // nothing seen: not connected.
        let dir = Path::new("/proc/self");
        let later = Instant::now() + BUDGET;
        assert!(
            sockets_of(dir, FDS, later)
                .expect("read")
                .contains(&ino(&a))
        );
        assert_eq!(sockets_of(dir, 2, later), None);
        assert_eq!(sockets_of(dir, FDS, Instant::now() - BUDGET), None);
        // Another user's process (pid 1, unless root) or none: not connected.
        assert!(!Sockets::connected(me, u32::MAX));
    }

    #[test]
    fn this_process_holds_its_own_sockets() {
        let (a, _b) = UnixStream::pair().expect("socketpair");
        let mut s = Sockets::default();
        s.read_holders(Path::new("/proc"));
        let me = std::process::id();
        assert!(s.held[&me].contains(&ino(&a)));
    }

    #[test]
    fn peers_of_follows_the_peer_to_its_holders() {
        let mut s = Sockets::default();
        s.add(10, 1);
        s.add(20, 2);
        s.add(21, 2);
        s.peer.insert(1, 2);
        let mut got: Vec<u32> = s.peers_of(10).collect();
        got.sort_unstable();
        assert_eq!(got, vec![20, 21]);
        assert_eq!(s.peers_of(20).count(), 0);
    }

    #[test]
    fn a_dump_cut_short_is_an_error_not_an_empty_answer() {
        // nlmsghdr (len 20, NLMSG_DONE, flags 0, seq 1, pid 0) + int -EINTR.
        let mut msg = Vec::new();
        msg.extend_from_slice(&20u32.to_ne_bytes());
        msg.extend_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&SEQ.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&(-libc::EINTR).to_ne_bytes());
        let mut peers = HashMap::new();
        let err = parse(&msg, &mut peers).expect_err("cut short");
        assert_eq!(err.raw_os_error(), Some(libc::EINTR));
        msg[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert!(parse(&msg, &mut peers).expect("done"));
        msg[8..12].copy_from_slice(&9u32.to_ne_bytes());
        assert!(parse(&msg, &mut peers).is_err(), "foreign sequence");
    }
}
