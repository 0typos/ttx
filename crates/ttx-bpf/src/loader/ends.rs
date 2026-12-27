//! The ends of commands' outputs, as the programs hold them in a map this process shares
//! ([`OutEndSlot`]): each is taken by the first writer over its output's rate, and given back here
//! once what it holds has been read.
//!
//! Neither side waits for the other in the kernel. A writer counts itself in, then looks at the
//! owner; [`Ends::take`] changes the owner, then waits until no writer is counted. So one or the
//! other sees that it came second.

use std::cell::Cell;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use ttx_bpf_event::{
    OUT_END_AT, OUT_END_BYTES, OUT_END_CLOSED, OUT_END_FREE, OUT_ENDS, OutEnd, OutEndSlot,
};

/// How long a writer already in an end is waited for: it is copying one write.
const LEAVE_WAIT: Duration = Duration::from_millis(20);

/// Every output's end, by its place in the map.
pub struct Ends {
    map: OwnedFd,
    heads: Vec<Shared>,

    /// By its place, whose an end was that is closed and that a writer had not left. Zero is none.
    leaving: [Cell<u64>; OUT_ENDS as usize],
}

/// An end some output has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldEnd {
    pub index: u32,

    /// Whose it is: [`ttx_bpf_event::out_end_key`].
    pub key: u64,

    /// Bytes written to it.
    pub bytes: u64,

    /// How far its output had been written.
    pub through: u64,

    /// Writers in it now.
    pub writers: u64,
}

/// A mapping shared with the programs, gone when dropped.
struct Shared {
    at: NonNull<u8>,
    len: usize,
}

// SAFETY: a mapping belongs to the process, not to the thread that made it.
unsafe impl Send for Shared {}

impl Shared {
    fn map(map: &OwnedFd, offset: usize, len: usize, prot: libc::c_int) -> io::Result<Shared> {
        let offset = libc::off_t::try_from(offset).map_err(io::Error::other)?;
        // SAFETY: a new shared mapping of a file's own pages, unmapped on drop.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                map.as_raw_fd(),
                offset,
            )
        };
        if at == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let at = NonNull::new(at.cast()).expect("a mapping is not at null");
        Ok(Shared { at, len })
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // SAFETY: the mapping made in [`Shared::map`], which nothing borrows any more.
        unsafe { libc::munmap(self.at.as_ptr().cast(), self.len) };
    }
}

/// One field of the [`OutEnd`] that `$head` maps.
macro_rules! field {
    ($head:expr, $field:ident) => {{
        let end = $head.at.as_ptr().cast::<OutEnd>();
        // SAFETY: the mapping holds an aligned `OutEnd` for as long as `$head` is borrowed, and
        // both sides change it atomically.
        unsafe { AtomicU64::from_ptr(&raw mut (*end).$field) }
    }};
}

impl Ends {
    /// The ends in `map`, laid out as the programs' `ENDS` is, offered to the programs from here.
    pub fn open(map: OwnedFd) -> io::Result<Ends> {
        let heads = (0..OUT_ENDS as usize)
            .map(|index| {
                Shared::map(
                    &map,
                    index * size_of::<OutEndSlot>(),
                    size_of::<OutEnd>(),
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            })
            .collect::<io::Result<Vec<_>>>()?;
        let ends = Ends {
            map,
            heads,
            leaving: Default::default(),
        };
        for head in &ends.heads {
            let _ = field!(head, owner).compare_exchange(0, OUT_END_FREE, SeqCst, SeqCst);
        }
        Ok(ends)
    }

    /// The ends that outputs have, those that [`Self::take`] could not wait for among them. Frees
    /// any that an earlier process left closed, once its last writer is out.
    pub fn held(&self) -> Vec<HeldEnd> {
        let mut held = Vec::new();
        for ((index, head), leaving) in (0..).zip(&self.heads).zip(&self.leaving) {
            let writers = field!(head, writers).load(SeqCst);
            let key = match field!(head, owner).load(SeqCst) {
                OUT_END_CLOSED => leaving.get(),
                OUT_END_FREE => 0,
                key => key,
            };
            if key != 0 {
                held.push(HeldEnd {
                    index,
                    key,
                    bytes: field!(head, bytes).load(SeqCst),
                    through: field!(head, through).load(SeqCst),
                    writers,
                });
            } else if writers == 0 && field!(head, owner).load(SeqCst) == OUT_END_CLOSED {
                free(head);
            }
        }
        held
    }

    /// Take the end at `index` from the output `key`, whose later writes go elsewhere. None if it
    /// is not that output's, or a writer stays in it: what it holds can be taken later.
    pub fn take(&self, index: u32, key: u64) -> Option<TakenEnd<'_>> {
        let head = self.heads.get(index as usize)?;
        let leaving = &self.leaving[index as usize];
        if leaving.get() != key {
            field!(head, owner)
                .compare_exchange(key, OUT_END_CLOSED, SeqCst, SeqCst)
                .ok()?;
            leaving.set(key);
        }
        let by = Instant::now() + LEAVE_WAIT;
        while field!(head, writers).load(SeqCst) != 0 {
            if Instant::now() >= by {
                return None;
            }
            thread::sleep(Duration::from_micros(50));
        }
        leaving.set(0);
        Some(TakenEnd {
            ends: self,
            index,
            data: None,
        })
    }
}

/// Offer an end that is closed, and that no writer is in.
fn free(head: &Shared) {
    for word in [
        field!(head, start),
        field!(head, bytes),
        field!(head, through),
        field!(head, valid_from),
        field!(head, broken),
        field!(head, ts_ns),
    ] {
        word.store(0, SeqCst);
    }
    // Before it is offered: a writer that still has the old tag must not take the next output's
    // end for its own.
    field!(head, turn).fetch_add(1, SeqCst);
    field!(head, owner).store(OUT_END_FREE, SeqCst);
}

/// An end no writer is in and none can enter, offered again when dropped.
pub struct TakenEnd<'a> {
    ends: &'a Ends,
    index: u32,
    data: Option<Shared>,
}

/// The latest bytes of an output.
pub struct EndBytes<'a> {
    /// When the last of them was written.
    pub ts_ns: u64,

    /// Where in the output they start.
    pub from: u64,

    /// They wrap around the end of their memory: the later part is second.
    pub parts: [&'a [u8]; 2],
}

impl TakenEnd<'_> {
    fn head(&self) -> &Shared {
        &self.ends.heads[self.index as usize]
    }

    /// How far the output had been written.
    pub fn through(&self) -> u64 {
        field!(self.head(), through).load(SeqCst)
    }

    /// What can be read of its bytes: none where a write that belongs among them went elsewhere.
    pub fn bytes(&mut self) -> io::Result<Option<EndBytes<'_>>> {
        let head = self.head();
        let [start, bytes, valid_from, broken, ts_ns] = [
            field!(head, start),
            field!(head, bytes),
            field!(head, valid_from),
            field!(head, broken),
            field!(head, ts_ns),
        ]
        .map(|word| word.load(SeqCst));
        let through = self.through();
        let from = through
            .saturating_sub(OUT_END_BYTES)
            .max(start)
            .max(valid_from);
        if broken != 0 || through.checked_sub(start) != Some(bytes) || from >= through {
            return Ok(None);
        }

        let len = OUT_END_BYTES as usize;
        let data = Shared::map(
            &self.ends.map,
            self.index as usize * size_of::<OutEndSlot>() + OUT_END_AT,
            len,
            libc::PROT_READ,
        )?;
        let data = self.data.insert(data);
        // SAFETY: `len` mapped bytes, borrowed with the end, which no writer is in till it drops.
        let data = unsafe { slice::from_raw_parts(data.at.as_ptr(), len) };
        let at = (from % OUT_END_BYTES) as usize;
        let kept = (through - from) as usize;
        let first = kept.min(len - at);
        Ok(Some(EndBytes {
            ts_ns,
            from,
            parts: [&data[at..at + first], &data[..kept - first]],
        }))
    }
}

impl Drop for TakenEnd<'_> {
    fn drop(&mut self) {
        free(self.head());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: u64 = 40;

    fn ends() -> Ends {
        let map = tempfile::tempfile().expect("a file");
        map.set_len(u64::from(OUT_ENDS) * size_of::<OutEndSlot>() as u64)
            .expect("its size");
        Ends::open(map.into()).expect("mapped")
    }

    /// Give end 1 to [`KEY`], as a writer of `start..through` would.
    fn claim(ends: &Ends, start: u64, through: u64) {
        let head = &ends.heads[1];
        assert_eq!(field!(head, owner).load(SeqCst), OUT_END_FREE);
        field!(head, start).store(start, SeqCst);
        field!(head, bytes).store(through - start, SeqCst);
        field!(head, through).store(through, SeqCst);
        field!(head, valid_from).store(start, SeqCst);
        field!(head, owner).store(KEY, SeqCst);
    }

    /// Where what can be read of end 1 starts, and how long each part is.
    fn read(ends: &Ends) -> Option<(u64, [usize; 2])> {
        let mut taken = ends.take(1, KEY).expect("no writer in it");
        let bytes = taken.bytes().expect("mapped")?;
        Some((bytes.from, bytes.parts.map(<[u8]>::len)))
    }

    #[test]
    fn only_bytes_that_are_whole_are_read() {
        let ends = ends();
        let size = OUT_END_BYTES;
        let len = OUT_END_BYTES as usize;

        claim(&ends, 10, 30);
        assert_eq!(read(&ends), Some((10, [20, 0])));

        // Written over from its start on: the latest are left, in two parts.
        claim(&ends, 10, size + 30);
        assert_eq!(read(&ends), Some((30, [len - 30, 30])));

        // A writer said that what comes before is not whole.
        claim(&ends, 10, size + 30);
        field!(ends.heads[1], valid_from).store(size + 5, SeqCst);
        assert_eq!(read(&ends), Some((size + 5, [25, 0])));

        // A write went elsewhere, a copy failed, or nothing is whole.
        claim(&ends, 10, 30);
        field!(ends.heads[1], bytes).store(19, SeqCst);
        assert_eq!(read(&ends), None);
        claim(&ends, 10, 30);
        field!(ends.heads[1], broken).store(1, SeqCst);
        assert_eq!(read(&ends), None);
        claim(&ends, 10, 30);
        field!(ends.heads[1], valid_from).store(30, SeqCst);
        assert_eq!(read(&ends), None);
    }

    #[test]
    fn an_end_is_offered_again_only_once_its_last_writer_left() {
        let ends = ends();
        let head = &ends.heads[1];
        claim(&ends, 10, 30);
        assert!(ends.take(1, KEY + 1).is_none());
        assert!(ends.take(OUT_ENDS, KEY).is_none());

        // Closed with a writer in it: still its output's, and read once that is out.
        field!(head, writers).store(1, SeqCst);
        assert!(ends.take(1, KEY).is_none());
        let held: Vec<_> = ends.held().iter().map(|e| (e.key, e.writers)).collect();
        assert_eq!(held, [(KEY, 1)]);
        assert_eq!(field!(head, owner).load(SeqCst), OUT_END_CLOSED);
        field!(head, writers).store(0, SeqCst);
        assert_eq!(read(&ends), Some((10, [20, 0])));
        assert_eq!(field!(head, owner).load(SeqCst), OUT_END_FREE);
        assert_eq!(field!(head, turn).load(SeqCst), 1);

        // Left closed by a process that is gone.
        field!(head, owner).store(OUT_END_CLOSED, SeqCst);
        field!(head, writers).store(1, SeqCst);
        assert_eq!(ends.held(), []);
        assert_eq!(field!(head, owner).load(SeqCst), OUT_END_CLOSED);
        field!(head, writers).store(0, SeqCst);
        assert_eq!(ends.held(), []);
        assert_eq!(field!(head, owner).load(SeqCst), OUT_END_FREE);
        assert_eq!(field!(head, turn).load(SeqCst), 2);
        assert_eq!(field!(head, through).load(SeqCst), 0);
    }
}
