//! The capture loop's doorbell: an eventfd in its poll set, rung after another thread queues it
//! work (or a stop signal arrives), so the loop can sleep until its next deadline instead of
//! polling its channels.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{SendError, Sender, SyncSender, TrySendError};

/// A descriptor of the bell for the stop signal's handler, which may only write to it. Never
/// closed, so a signal late in the process's life cannot write to a reused descriptor.
static SIGNAL_BELL: AtomicI32 = AtomicI32::new(-1);

/// An eventfd the capture loop polls; ringing it ends the loop's wait.
#[derive(Clone)]
pub struct Bell(Arc<OwnedFd>);

impl AsFd for Bell {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl Bell {
    /// A quiet bell.
    pub fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes no pointers.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor, owned by nothing else.
        Ok(Self(Arc::new(unsafe { OwnedFd::from_raw_fd(fd) })))
    }

    /// Wake the loop, now or at its next wait.
    pub fn ring(&self) {
        ring(self.0.as_raw_fd());
    }

    /// Quiet the bell before looking for work: a ring after this is for work queued after it.
    pub fn answer(&self) {
        let mut count = 0u64;
        // SAFETY: reads 8 bytes into a local u64; a quiet bell fails with EAGAIN, which is fine.
        unsafe {
            libc::read(
                self.0.as_raw_fd(),
                (&raw mut count).cast::<libc::c_void>(),
                size_of::<u64>(),
            )
        };
    }

    /// Let [`ring_from_signal`] ring this bell, through a descriptor of its own. Once per
    /// process: a second bell is refused, as the first's descriptor is never closed.
    pub fn ring_on_signal(&self) -> io::Result<()> {
        // SAFETY: dup of a descriptor this owns.
        let fd = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        if SIGNAL_BELL
            .compare_exchange(-1, fd, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            // SAFETY: the duplicate just made, which no handler has seen.
            unsafe { libc::close(fd) };
            return Err(io::Error::other("a stop signal rings another bell already"));
        }
        Ok(())
    }
}

/// Ring the bell given to [`Bell::ring_on_signal`], if any. Async-signal-safe.
pub fn ring_from_signal() {
    let fd = SIGNAL_BELL.load(Ordering::SeqCst);
    if fd >= 0 {
        ring(fd);
    }
}

/// Add one to the eventfd `fd`, which makes it readable.
fn ring(fd: RawFd) {
    let one = 1u64;
    // SAFETY: writes 8 bytes from a local u64. A full counter fails with EAGAIN and is still
    // readable, so the loop wakes all the same.
    unsafe {
        libc::write(
            fd,
            (&raw const one).cast::<libc::c_void>(),
            size_of::<u64>(),
        )
    };
}

/// A channel's sender whose every send rings the capture loop's bell.
pub struct Rung<S> {
    tx: S,
    bell: Bell,
}

impl<S: Clone> Clone for Rung<S> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            bell: self.bell.clone(),
        }
    }
}

impl<S> Rung<S> {
    /// `tx`, ringing `bell` after each send.
    pub fn new(tx: S, bell: &Bell) -> Self {
        Self {
            tx,
            bell: bell.clone(),
        }
    }
}

impl<T> Rung<Sender<T>> {
    /// Send, then ring: the loop reads the channel after it answers the bell.
    pub fn send(&self, value: T) -> Result<(), SendError<T>> {
        let sent = self.tx.send(value);
        self.bell.ring();
        sent
    }
}

impl<T> Rung<SyncSender<T>> {
    /// Try to send, then ring: a full channel is work for the loop all the same.
    pub fn try_send(&self, value: T) -> Result<(), TrySendError<T>> {
        let sent = self.tx.try_send(value);
        self.bell.ring();
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rsl_ebpf::ring::{Wakeup, pending};

    fn rung(source: &impl AsFd) -> bool {
        pending(source).expect("poll")
    }

    #[test]
    fn each_wakeup_is_seen_once_though_the_ring_still_holds_something() {
        let ring = Bell::new().expect("eventfd");
        let wake = Wakeup::new(ring.as_fd()).expect("epoll");
        assert!(!rung(&wake), "nothing has happened yet");
        ring.ring();
        assert!(rung(&wake), "a wakeup must end the loop's wait");
        assert!(wake.acknowledge().unwrap());
        assert!(rung(&ring) && !rung(&wake), "told once");
        ring.ring();
        assert!(rung(&wake), "a later wakeup must be told of too");
    }

    #[test]
    fn a_send_wakes_the_loop_until_it_answers_and_a_later_send_wakes_it_again() {
        let bell = Bell::new().expect("eventfd");
        let (tx, rx) = std::sync::mpsc::channel();
        let tx = Rung::new(tx, &bell);
        assert!(!rung(&bell), "a new bell is quiet");
        tx.send(1).expect("send");
        tx.send(2).expect("send");
        assert!(rung(&bell), "a send must end the loop's wait");
        bell.answer();
        assert!(!rung(&bell), "answered, the bell is quiet");
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [1, 2]);
        tx.send(3).expect("send");
        assert!(
            rung(&bell),
            "a send after the answer must wake the loop again"
        );
    }
}
