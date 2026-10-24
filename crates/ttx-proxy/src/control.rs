//! The proxy's control socket for the daemon (DISCOVERY, Actors: "the
//! human's authority is attested by the proxy"). An abstract unix socket
//! named `ttx-proxy-<pid>`, served only to root (the daemon), with one
//! request per connection: a byte naming the operation and a little-endian
//! u32 argument, answered with one byte.
//!
//! - `a <pid>`: attest. 1 when `pid` is in the owned terminal's foreground
//!   and the terminal's most recent input came from the keyboard, so a
//!   privileged `ttx` command it runs was typed by the human; 0 otherwise
//!   (a queued line, an agent's `ttx run`, a background job).
//! - `p 0` / `r 0`: the daemon untracked or re-tracked this terminal; the
//!   proxy stops or resumes its own spool and marks the change in it.

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::time::Duration;

pub use ttx_api::proxy::{ATTEST, PAUSE, RESUME, name};

pub struct Control {
    listener: UnixListener,
}

impl Control {
    pub fn open() -> std::io::Result<Control> {
        let addr = SocketAddr::from_abstract_name(name(std::process::id()))?;
        let listener = UnixListener::bind_addr(&addr)?;
        listener.set_nonblocking(true)?;
        Ok(Control { listener })
    }

    pub fn fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }

    /// Answer every waiting request with `answer(op, arg)`.
    pub fn serve(&self, mut answer: impl FnMut(u8, u32) -> bool) {
        while let Ok((mut s, _)) = self.listener.accept() {
            if !from_root(&s)
                || s.set_nonblocking(false).is_err()
                || s.set_read_timeout(Some(Duration::from_millis(200)))
                    .is_err()
                || s.set_write_timeout(Some(Duration::from_millis(200)))
                    .is_err()
            {
                continue;
            }
            let mut req = [0u8; 5];
            if s.read_exact(&mut req).is_err() {
                continue;
            }
            let arg = u32::from_le_bytes([req[1], req[2], req[3], req[4]]);
            let yes = answer(req[0], arg);
            let _ = s.write_all(&[u8::from(yes)]);
        }
    }
}

fn from_root(s: &UnixStream) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    rc == 0 && cred.uid == 0
}

/// Whether `pid` runs in the foreground group `fg` of the terminal.
pub fn in_group(pid: u32, fg: i32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    // `pid (comm) state ppid pgrp ...`: the comm may hold spaces.
    let Some(rest) = stat.rfind(')').and_then(|i| stat.get(i + 2..)) else {
        return false;
    };
    rest.split_whitespace()
        .nth(2)
        .and_then(|g| g.parse::<i32>().ok())
        .is_some_and(|g| g == fg && fg > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_is_in_its_own_group_and_no_other() {
        let me = std::process::id();
        // SAFETY: getpgrp cannot fail.
        let group = unsafe { libc::getpgrp() };
        assert!(in_group(me, group));
        assert!(!in_group(me, group + 1));
        assert!(!in_group(me, 0));
    }

    #[test]
    fn the_socket_refuses_anyone_but_root() {
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let c = Control::open().expect("open");
        let addr = SocketAddr::from_abstract_name(name(std::process::id())).expect("addr");
        let mut s = UnixStream::connect_addr(&addr).expect("connect");
        s.write_all(&[ATTEST, 1, 0, 0, 0]).expect("write");
        c.serve(|_, _| true);
        let mut b = [0u8; 1];
        // Dropped unanswered: the read sees a close or a reset, no byte.
        assert!(!matches!(s.read(&mut b), Ok(1)));
    }
}
