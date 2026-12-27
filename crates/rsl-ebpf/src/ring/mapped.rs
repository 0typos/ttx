use super::{Fault, HEADER, Reservation, inspect};
use crate::mapping::{Mapping, page_size};
use core::cell::Cell;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

impl Mapping {
    fn cursor(&self) -> &AtomicUsize {
        // SAFETY: Both mappings start at page-aligned native cursor words.
        // The constructors require an atomic producer and consumer.
        unsafe { self.ptr.cast::<AtomicUsize>().as_ref() }
    }
}

/// An independent, read-only view of a ring position. Does not keep an
/// event borrowed and never writes to the ring.
#[derive(Debug)]
pub struct Cursor(Mapping);

impl Cursor {
    /// Map just the consumer word.
    ///
    /// # Safety
    /// The descriptor must back a Linux BPF ring or equivalent pages. The
    /// cursor must remain mapped and only be updated with atomic stores.
    pub unsafe fn map(fd: impl AsFd) -> io::Result<Self> {
        Self::at(fd.as_fd(), 0)
    }

    fn at(fd: BorrowedFd<'_>, offset: usize) -> io::Result<Self> {
        Mapping::new(fd, size_of::<AtomicUsize>(), libc::PROT_READ, offset).map(Self)
    }

    /// Read the current cursor using acquire ordering.
    pub fn read(&self) -> u64 {
        self.0.cursor().load(Ordering::Acquire) as u64
    }
}

/// Read-only views for monitoring a ring handled by a different reader.
#[derive(Debug)]
pub struct Positions {
    /// First unacknowledged byte.
    pub consumer: Cursor,
    /// End of the last reservation, which may still be busy.
    pub producer: Cursor,
}

impl Positions {
    /// Map both native cursor words.
    ///
    /// # Safety
    /// Both pages must meet the requirements of [`Cursor::map`].
    pub unsafe fn map(fd: impl AsFd) -> io::Result<Self> {
        let fd = fd.as_fd();
        Ok(Self {
            consumer: Cursor::at(fd, 0)?,
            producer: Cursor::at(fd, page_size()?)?,
        })
    }
}

/// Single consumer of a non-overwriting Linux BPF ring.
///
/// [`Record::consume`] moves only a local cursor. [`Reader::publish`] makes
/// that progress visible to the producer. Dropping the reader never
/// publishes it. A record holds an immutable borrow of the mapping, so its
/// payload cannot be used after acknowledgement.
///
/// ```compile_fail
/// use rsl_ebpf::ring::Reader;
/// fn stale(reader: &mut Reader) {
///     let record = reader.read().unwrap().unwrap();
///     record.consume();
///     reader.publish();
///     println!("{:?}", record.data());
/// }
/// ```
#[derive(Debug)]
pub struct Reader {
    consumer: Mapping,
    producer: Mapping,
    capacity: usize,
    published: usize,
    position: Cell<usize>,
}

impl Reader {
    /// Map the consumer page read-write, and the producer page followed by
    /// two contiguous views of the data read-only.
    ///
    /// # Safety
    /// `fd` must refer to a non-overwriting BPF ring with the indicated
    /// capacity, or equivalent pages following the Linux reservation and
    /// commit protocol. No other consumer may advance the shared cursor
    /// or change committed payloads while this reader exists. Do not
    /// truncate or invalidate the backing storage.
    pub unsafe fn map(fd: impl AsFd, capacity: u32) -> io::Result<Self> {
        let fd = fd.as_fd();
        let page = page_size()?;
        let capacity = capacity as usize;
        let len = capacity
            .checked_mul(2)
            .and_then(|n| n.checked_add(page))
            .filter(|&n| n <= isize::MAX as usize && capacity >= page && capacity.is_power_of_two())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, Fault::Capacity))?;
        let consumer = Mapping::new(fd, page, libc::PROT_READ | libc::PROT_WRITE, 0)?;
        let producer = Mapping::new(fd, len, libc::PROT_READ, page)?;
        let published = consumer.cursor().load(Ordering::Acquire);
        if published & 7 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, Fault::Alignment));
        }
        Ok(Self {
            consumer,
            producer,
            capacity,
            published,
            position: Cell::new(published),
        })
    }

    /// The first byte that may still be replayed after a crash.
    pub fn published(&self) -> u64 {
        self.published as u64
    }

    /// The end of the most recent reservation, potentially still busy.
    pub fn producer(&self) -> u64 {
        self.producer.cursor().load(Ordering::Acquire) as u64
    }

    /// The next local read position, possibly ahead of [`Self::published`].
    pub fn position(&self) -> u64 {
        self.position.get() as u64
    }

    #[inline]
    fn reservation(&self, at: usize) -> Result<Option<Reservation>, Fault> {
        let producer = self.producer.cursor().load(Ordering::Acquire);
        if producer.wrapping_sub(self.published) > self.capacity {
            return Err(Fault::Overrun);
        }
        inspect(self.capacity, at, producer, |offset| {
            let start = self.consumer.len + offset;

            // SAFETY: inspect checked that a full header is available and
            // aligned in the first data mapping. Only validated boundaries
            // are traversed. Acquire pairs with the kernel's commit.
            let header = unsafe { self.producer.ptr.add(start).cast::<AtomicU32>().as_ref() };
            header.load(Ordering::Acquire)
        })
    }

    /// Borrow the next committed payload, advancing locally past discarded
    /// records. Returns the same record until consumed or rewound.
    #[inline]
    pub fn read(&self) -> Result<Option<Record<'_>>, Fault> {
        let mut position = self.position.get();
        while let Some(reservation) = self.reservation(position)? {
            if !reservation.discarded() {
                return Ok(Some(Record {
                    reader: self,
                    position,
                    reservation,
                }));
            }
            position = position.wrapping_add(reservation.stride());
            self.position.set(position);
        }
        Ok(None)
    }

    /// Make all locally consumed records available for replay.
    pub fn rewind(&mut self) {
        self.position.set(self.published);
    }

    /// Acknowledge the locally consumed prefix in one release store.
    /// No store is issued when the prefix is empty.
    #[inline]
    pub fn publish(&mut self) {
        let next = self.position.get();
        if next != self.published {
            self.consumer.cursor().store(next, Ordering::Release);
            self.published = next;
        }
    }
}

/// A committed, non-discarded record. The mapping and the record's bounds
/// are inseparable. A record cannot acknowledge another ring.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a> {
    reader: &'a Reader,
    position: usize,
    reservation: Reservation,
}

impl<'a> Record<'a> {
    /// Absolute position of this record's header.
    pub fn position(self) -> u64 {
        self.position as u64
    }

    /// The entire reserved payload, excluding the header and alignment padding.
    #[inline]
    pub fn data(self) -> &'a [u8] {
        let ring = self.reader;
        let offset = ring.consumer.len + (self.position & (ring.capacity - 1)) + HEADER;

        // SAFETY: inspect bounded the entire padded reservation by the
        // committed window and capacity. The second view covers a wrap.
        // Neither publish nor unmap can occur while these bytes are borrowed.
        unsafe {
            core::slice::from_raw_parts(
                ring.producer.ptr.add(offset).as_ptr(),
                self.reservation.payload_len(),
            )
        }
    }

    fn end(self) -> usize {
        self.position.wrapping_add(self.reservation.stride())
    }

    /// Look ahead exactly one physical record without consuming it. A
    /// discard breaks adjacency, just like a busy or absent record.
    #[inline]
    pub fn adjacent(self) -> Result<Option<Self>, Fault> {
        let position = self.end();
        Ok(self
            .reader
            .reservation(position)?
            .filter(|r| !r.discarded())
            .map(|reservation| Self {
                reader: self.reader,
                position,
                reservation,
            }))
    }

    /// Advance the local cursor through this record, including any preceding
    /// lookahead records. Consuming an older record never rewinds progress.
    #[inline]
    pub fn consume(self) {
        let ring = self.reader;
        let end = self.end();
        if end.wrapping_sub(ring.published) > ring.position.get().wrapping_sub(ring.published) {
            ring.position.set(end);
        }
    }
}

/// Sample readiness without mapping or consuming a ring. Interruption
/// conservatively counts as pending work. Closed descriptors are errors.
pub fn pending(fd: impl AsFd) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: fd.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    // SAFETY: One live descriptor and pollfd, with a non-blocking timeout.
    if unsafe { libc::poll(&raw mut poll, 1, 0) } < 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::Interrupted {
            Ok(true)
        } else {
            Err(error)
        };
    }
    if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::other("capture ring poll failed"));
    }
    Ok(poll.revents & libc::POLLIN != 0)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
