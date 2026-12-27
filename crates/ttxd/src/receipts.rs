//! Output locations written before the BPF ring acknowledges the output.
//! After SIGKILL, segment CRCs distinguish retained frames from buffered loss.
//!
//! Receipts are queued and written a batch at a time ([`Journal`]): before the byte ring is
//! told the batch is read ([`ByteRing::publish`]), and before any of its frames reaches the
//! kernel (the terminal segments' [`ttx_log::Gate`]). A receipt in the file is therefore
//! never behind its frame, and a frame never reaches the kernel without its receipt.
//!
//! The file is in memory (`/run`), and outlives the daemon, not the kernel: writing it never
//! waits for a disk. It is a line of windows, each begun by a marker that names it. The windows
//! whose frames are on disk are let go of ([`Receipts::retire`]); those before the last may
//! still be on their way there.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
#[cfg(test)]
use std::os::fd::AsFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rsl_ebpf::ring::{Cursor, Fault, Reader, Record};
use rustix::fs::{FallocateFlags, fallocate};
use ttx_frame::v1::frame::Body;
use ttx_id::Id;
use ttx_log::ReadError;
use ttx_log::tombstone::{expired_marker, is_tombstoned};

const MAGIC: &[u8; 8] = b"TTXRCPT2";
/// The magic, the byte ring's map, the kernel's count of lost output as the file began, and
/// where its first window begins.
const HEADER: u64 = 28;
/// Where the header says that.
const START: u64 = 20;
const RECORD: usize = 60;

/// What a daemon before windows were kept beside each other left: one, named in the header after
/// the map.
const LEGACY_MAGIC: &[u8; 8] = b"TTXRCPT1";

/// The segment that a window's marker names in place of one.
const MARKER: u128 = u128::MAX;

#[cfg(test)]
pub fn cursor(fd: impl AsFd) -> io::Result<Cursor> {
    // SAFETY: Tests supply a stable native cursor page.
    unsafe { Cursor::map(fd) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    cursor: u64,
    terminal: Id,
    segment: Id,
    offset: u64,
    len: u64,
}

impl Receipt {
    /// What begins `window`.
    fn marker(window: Id) -> Receipt {
        Receipt {
            cursor: 0,
            terminal: window,
            segment: Id::from_u128(MARKER),
            offset: 0,
            len: 0,
        }
    }

    /// The window it begins, where it is a marker.
    fn begins(&self) -> Option<Id> {
        (self.segment.as_u128() == MARKER).then_some(self.terminal)
    }

    /// Where the item is in the ring.
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    #[cfg(test)]
    fn encode(self) -> [u8; RECORD] {
        let mut buf = [0; RECORD];
        self.encode_into(&mut buf);
        buf
    }

    fn encode_into(self, buf: &mut [u8; RECORD]) {
        buf[..8].copy_from_slice(&self.cursor.to_le_bytes());
        buf[8..24].copy_from_slice(&self.terminal.to_bytes());
        buf[24..40].copy_from_slice(&self.segment.to_bytes());
        buf[40..48].copy_from_slice(&self.offset.to_le_bytes());
        buf[48..56].copy_from_slice(&self.len.to_le_bytes());
        let crc = ttx_log::crc32c(&buf[..56]);
        buf[56..].copy_from_slice(&crc.to_le_bytes());
    }

    fn decode(buf: &[u8; RECORD]) -> io::Result<Self> {
        let word = |at| u64::from_le_bytes(buf[at..at + 8].try_into().expect("receipt word"));
        let id = |at| Id::from_bytes(buf[at..at + 16].try_into().expect("receipt id"));
        if buf[56..] != ttx_log::crc32c(&buf[..56]).to_le_bytes() {
            return Err(damaged("damaged output receipt"));
        }
        Ok(Self {
            cursor: word(0),
            terminal: id(8),
            segment: id(24),
            offset: word(40),
            len: word(48),
        })
    }

    fn retained(self, root: &Path) -> io::Result<bool> {
        // An output discarded at a metadata gap has no segment locator.
        if self.segment == Id::from_u128(0) {
            return Ok(false);
        }
        let dir = root.join("terminals").join(self.terminal.to_string());
        let path = dir.join(format!("{}.seg", self.segment));
        // Don't count intentional removal or resurrect that output from the ring.
        if is_tombstoned(&dir) || expired_marker(&path).exists() {
            return Ok(true);
        }
        let mut reader = match ttx_log::Reader::open_at(&path, self.offset) {
            Ok(reader) => reader,
            Err(ReadError::Io(error)) if error.kind() != io::ErrorKind::NotFound => {
                return Err(error);
            }
            Err(_) => return Ok(false),
        };
        if reader.stream() != self.segment || reader.offset() != self.offset {
            return Ok(false);
        }
        output_is_retained(reader.next(), self.len)
    }
}

/// Check a frame at the receipt's verified location, propagating storage failures.
fn output_is_retained(frame: Option<Result<Vec<u8>, ReadError>>, len: u64) -> io::Result<bool> {
    let output = match frame {
        Some(Ok(payload)) => ttx_frame::decode(&payload).ok(),
        Some(Err(ReadError::Io(error))) => return Err(error),
        _ => None,
    };
    Ok(matches!(output.and_then(|frame| frame.body),
        Some(Body::Output(output)) if output.data.len() as u64 >= len))
}

/// The output of one window that is not on record.
#[derive(Debug)]
pub struct Lost {
    pub window: Id,
    pub bytes: u64,
    pub terminals: HashSet<Id>,
}

impl Lost {
    pub fn none_in(window: Id) -> Lost {
        Lost {
            window,
            bytes: 0,
            terminals: HashSet::new(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Loss {
    /// The windows of the file, oldest first: none where nothing tells what was lost.
    pub windows: Vec<Lost>,

    /// Receipts of items not yet acknowledged whose output is on record already: replayed,
    /// they are passed over, not written twice. In file order, which a restart's carried
    /// receipts put out of ring order. Written into the next receipts file at its start, so a
    /// crash before they are passed finds them again.
    pub duplicates: Vec<Receipt>,

    /// The byte ring the receipts are of, where they were read for a restart.
    pub map: Option<u32>,
    pub kernel: Option<(u32, u64)>,
    pub kernel_base: u64,
}

/// The receipts file and the receipts queued for it, shared with every terminal segment as
/// its [`ttx_log::Gate`]. Empty until [`Receipts::start`].
#[derive(Clone, Default)]
pub struct Journal(Arc<Mutex<Option<Queue>>>);

/// The receipts file, and the receipts not yet written to it.
struct Queue {
    file: File,
    pending: Vec<Receipt>,
    buf: Vec<u8>,

    /// Where the file's first window begins, and its last.
    start: u64,
    last: u64,

    /// Where the next receipt goes: after the last whole one.
    end: u64,
}

impl Journal {
    /// What a terminal segment's writes to the kernel wait on: the queued receipts written.
    pub fn gate(&self) -> ttx_log::Gate {
        let journal = self.clone();
        Arc::new(move || journal.flush())
    }

    /// Write the queued receipts, in one call where the kernel takes them whole.
    pub fn flush(&self) -> io::Result<()> {
        self.lock().as_mut().map_or(Ok(()), Queue::flush)
    }

    /// Forget the queued receipts, as storage fails: the bytes of output they were for, which
    /// is lost (its frames wait behind them, and are dropped with the segments).
    pub fn discard_pending(&self) -> u64 {
        self.lock().as_mut().map_or(0, |queue| {
            queue
                .pending
                .drain(..)
                .fold(0, |bytes, receipt| bytes.saturating_add(receipt.len))
        })
    }

    fn lock(&self) -> MutexGuard<'_, Option<Queue>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Queue {
    /// Write `receipts` ahead of the queue: output already on record, so not counted lost if
    /// they cannot be written now (they are written again on the next attempt).
    fn write_first(&mut self, receipts: Vec<Receipt>) -> io::Result<()> {
        let queued = std::mem::replace(&mut self.pending, receipts);
        let result = self.flush();
        self.pending = queued;
        result
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        self.buf.resize(self.pending.len() * RECORD, 0);
        let (slots, _) = self.buf.as_chunks_mut::<RECORD>();
        for (receipt, slot) in self.pending.iter().zip(slots) {
            receipt.encode_into(slot);
        }
        let mut written = 0;
        let result = loop {
            let left = &self.buf[written..];
            if left.is_empty() {
                break Ok(());
            }
            match self.file.write_at(left, self.end + written as u64) {
                Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => written += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => break Err(error),
            }
        };
        // The next goes over a torn one.
        let whole = written / RECORD;
        self.pending.drain(..whole);
        self.end += (whole * RECORD) as u64;
        result
    }

    /// Begin `window` with `carried`, ahead of what is queued. Whether it began: an error may
    /// come after that.
    fn begin(&mut self, window: Id, carried: &[Receipt]) -> (bool, io::Result<()>) {
        let at = self.end;
        let mut first = vec![Receipt::marker(window)];
        first.extend_from_slice(carried);
        let result = self.write_first(first);
        let began = self.end > at;
        if began {
            self.last = at;
        }
        (began, result)
    }

    /// Let go of the windows before the last.
    fn retire(&mut self) -> io::Result<()> {
        if self.start == self.last {
            return Ok(());
        }
        self.file.write_all_at(&self.last.to_le_bytes(), START)?;
        // Kept, it would only take memory.
        let _ = fallocate(
            &self.file,
            FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
            self.start,
            self.last - self.start,
        );
        self.start = self.last;
        Ok(())
    }
}

pub struct Receipts {
    journal: Journal,
    /// The byte ring's consumer as the kernel has it: what is acknowledged.
    cursor: Cursor,
    /// The ring position of the item being written: its receipt's cursor.
    at: u64,
    /// The items, by position and length, of the frame being written when it is more than one
    /// (adjacent pieces of one writer's output): each gets a receipt pointing at it.
    pieces: Vec<(u64, u64)>,
    last_cursor: Option<u64>,
    window: Id,
    /// Output bytes recorded in the window.
    bytes: u64,
    /// A restart's duplicates ([`carry`](Self::carry)), written again into each new window
    /// until the ring has passed them.
    carried: Vec<Receipt>,
}

impl Receipts {
    /// Start a receipts file for the byte ring `map_id`, queued through `journal`, in place of
    /// what `path` holds.
    pub fn start(
        path: &Path,
        map_id: u32,
        cursor: Cursor,
        kernel_base: u64,
        journal: &Journal,
    ) -> io::Result<Self> {
        let window = Id::try_now()?;
        let new = path.with_extension("new");
        let file = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&new)?;
        let mut header = [0; HEADER as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&map_id.to_le_bytes());
        header[12..20].copy_from_slice(&kernel_base.to_le_bytes());
        header[START as usize..].copy_from_slice(&HEADER.to_le_bytes());
        file.write_all_at(&header, 0)?;
        let mut next = Queue {
            file,
            pending: Vec::new(),
            buf: Vec::new(),
            start: HEADER,
            last: HEADER,
            end: HEADER,
        };
        next.begin(window, &[]).1?;
        fs::rename(&new, path)?;

        let mut queue = journal.lock();
        debug_assert!(
            queue.as_ref().is_none_or(|old| old.pending.is_empty()),
            "receipts left queued for the file being replaced"
        );
        *queue = Some(next);
        drop(queue);
        Ok(Self {
            journal: journal.clone(),
            at: cursor.read(),
            pieces: Vec::new(),
            cursor,
            last_cursor: None,
            window,
            bytes: 0,
            carried: Vec::new(),
        })
    }

    /// Write `kept` into the file now: receipts of output on record whose items the ring has
    /// not had acknowledged yet, found at a restart.
    pub fn carry(&mut self, kept: &[Receipt]) -> io::Result<()> {
        self.carried.extend_from_slice(kept);
        let mut journal = self.journal.lock();
        journal
            .as_mut()
            .map_or(Ok(()), |queue| queue.write_first(self.carried.clone()))
    }

    /// The item at ring position `at` is the one being written now.
    pub fn at(&mut self, at: u64) {
        self.at = at;
        self.pieces.clear();
    }

    /// The items `pieces` (position, length), in ring order, are written now as one frame.
    pub fn run(&mut self, pieces: &[(u64, usize)]) {
        self.pieces.clear();
        self.pieces
            .extend(pieces.iter().map(|&(pos, len)| (pos, len as u64)));
        if let Some(&(last, _)) = self.pieces.last() {
            self.at = last;
        }
    }

    /// Queue the receipts of the item being written, or of each piece of a run (see
    /// [`run`](Self::run)): where their output frame starts, and each one's bytes in it.
    pub fn record(&mut self, terminal: Id, segment: Id, offset: u64, len: usize) -> io::Result<()> {
        let single = [(self.at, len as u64)];
        let pieces = if self.pieces.is_empty() {
            &single[..]
        } else {
            &self.pieces[..]
        };
        // Positions only rise: a first item at or before the last recorded is a retry, of the
        // same run or of one rebuilt at another length.
        if self.last_cursor.is_some_and(|last| pieces[0].0 <= last) {
            return Err(io::Error::other(
                "retried output that already has a receipt",
            ));
        }
        if let Some(queue) = self.journal.lock().as_mut() {
            queue
                .pending
                .extend(pieces.iter().map(|&(cursor, len)| Receipt {
                    cursor,
                    terminal,
                    segment,
                    offset,
                    len,
                }));
        }
        self.last_cursor = Some(self.at);
        self.bytes += pieces.iter().map(|(_, len)| len).sum::<u64>();
        Ok(())
    }

    pub fn current_is_recorded(&self) -> bool {
        self.last_cursor == Some(self.at)
    }

    /// Absolute byte ring position already returned to the kernel.
    pub fn acknowledged(&self) -> u64 {
        self.cursor.read()
    }

    pub fn window(&self) -> Id {
        self.window
    }

    /// Take the count of output bytes recorded since the window began, or since it was last
    /// taken.
    pub fn take_bytes(&mut self) -> u64 {
        std::mem::take(&mut self.bytes)
    }

    /// Count a failed round outside a pass. Queued receipts go into the next window
    /// or are counted by `Journal::discard_pending` if the journal refuses them.
    pub fn end_failed_round(&mut self) -> u64 {
        let pending = self.journal.lock().as_ref().map_or(0, |queue| {
            queue.pending.iter().map(|receipt| receipt.len).sum()
        });
        let written = self.bytes.saturating_sub(pending);

        // The outage can run another failed round before recovery reads that window.
        let _ = self.checkpoint();
        self.bytes = pending;
        written
    }

    /// Nothing recorded since the window began, no carried receipt passed by the ring, and
    /// nothing left queued: another window would hold the same, under a new id only.
    pub fn is_settled(&self) -> bool {
        let consumer = self.cursor.read();
        self.last_cursor.is_none()
            && self
                .carried
                .iter()
                .all(|receipt| receipt.cursor >= consumer)
            && self
                .journal
                .lock()
                .as_ref()
                .is_none_or(|queue| queue.pending.is_empty())
    }

    /// Start a new window: the store counts what the last one holds from here on, and has it
    /// [let go of](Self::retire) once that is on disk. Receipts still queued go into the new
    /// one, after a restart's duplicates that the ring has not passed yet.
    pub fn checkpoint(&mut self) -> io::Result<()> {
        let consumer = self.cursor.read();
        self.carried.retain(|receipt| receipt.cursor >= consumer);
        let window = Id::try_now()?;
        let mut journal = self.journal.lock();
        let (began, result) = journal
            .as_mut()
            .map_or((true, Ok(())), |queue| queue.begin(window, &self.carried));
        if began {
            self.last_cursor = None;
            self.bytes = 0;
            self.window = window;
        }
        result?;
        journal.as_mut().map_or(Ok(()), Queue::flush)
    }

    /// All windows before this one are on disk, or a gap there tells what they lost.
    pub fn retire(&self) -> io::Result<()> {
        self.journal.lock().as_mut().map_or(Ok(()), Queue::retire)
    }

    /// What of this window's output is not on record.
    pub fn pending_loss(&self, root: &Path) -> io::Result<Loss> {
        let journal = self.journal.lock();
        let Some(queue) = journal.as_ref() else {
            return Ok(Loss::default());
        };
        let mut file = &queue.file;
        file.seek(SeekFrom::Start(queue.last))?;
        let mut loss = Loss::default();
        let consumer = self.cursor.read();
        read_windows(BufReader::new(file), root, consumer, &mut loss)?;
        Ok(loss)
    }
}

/// The only reader of the byte ring. Receipts for a batch must be written
/// before [`publish`](Self::publish) releases its space back to the kernel.
#[derive(Debug)]
pub struct ByteRing {
    pub map_id: u32,
    reader: Reader,

    /// Already on record from before a restart, for this map ID only.
    skip: Vec<u64>,
}

impl ByteRing {
    pub fn new(map_id: u32, reader: Reader) -> Self {
        Self {
            map_id,
            reader,
            skip: Vec::new(),
        }
    }

    pub fn published(&self) -> u64 {
        self.reader.published()
    }

    pub fn consumer(&self) -> Cursor {
        self.reader.consumer()
    }

    /// Install recovered positions before the first read. A reused offset
    /// in a different map never identifies the same terminal write.
    pub fn replay(&mut self, loss: &Loss) -> io::Result<()> {
        if !loss.duplicates.is_empty() && loss.map != Some(self.map_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "receipts belong to another byte ring",
            ));
        }
        self.skip_positions(loss.duplicates.iter().map(Receipt::cursor));
        Ok(())
    }

    fn skip_positions(&mut self, positions: impl IntoIterator<Item = u64>) {
        self.skip.extend(positions);
        self.skip.sort_unstable();
        self.skip.dedup();
    }

    #[cfg(test)]
    pub fn map(fd: impl AsFd, size: u32, skip: Vec<u64>) -> io::Result<Self> {
        // SAFETY: These test files contain complete, stable synthetic ring pages.
        let reader = unsafe { Reader::map(fd, size) }?;
        let mut ring = Self::new(0, reader);
        ring.skip_positions(skip);
        Ok(ring)
    }

    #[inline]
    pub fn next(&self) -> Result<Option<Record<'_>>, Fault> {
        while let Some(record) = self.reader.read()? {
            if self.skip.binary_search(&record.position()).is_err() {
                return Ok(Some(record));
            }
            record.consume();
        }
        Ok(None)
    }

    /// Discarded records and positions recovered from disk both end a run.
    #[inline]
    pub fn adjacent<'a>(&self, record: Record<'a>) -> Result<Option<Record<'a>>, Fault> {
        Ok(record
            .adjacent()?
            .filter(|r| self.skip.binary_search(&r.position()).is_err()))
    }

    pub fn publish(&mut self) {
        self.reader.publish();
    }
}

/// What the receipts at `path` tell of the byte ring `map_id`, read up to `consumer`: nothing
/// where they are of another, or not there.
pub fn recover(path: &Path, root: &Path, map_id: u32, consumer: u64) -> io::Result<Loss> {
    match File::open(path) {
        Ok(file) => read_loss(BufReader::new(file), root, consumer, map_id),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Loss::default()),
        Err(error) => Err(error),
    }
}

fn read_loss(
    mut file: impl Read + Seek,
    root: &Path,
    consumer: u64,
    map_id: u32,
) -> io::Result<Loss> {
    let mut header = [0; HEADER as usize];
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(Loss::default()),
        Err(error) => return Err(error),
    }
    let legacy = &header[..8] == LEGACY_MAGIC;
    if !legacy && &header[..8] != MAGIC {
        return Err(damaged("unknown output receipt format"));
    }
    if header[8..12] != map_id.to_le_bytes() {
        return Ok(Loss::default());
    }
    let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().expect("a word"));
    let mut loss = Loss {
        map: Some(map_id),
        ..Loss::default()
    };
    if legacy {
        let window = header[12..].try_into().expect("a window's id");
        let mut base = [0; 8];
        match file.read_exact(&mut base) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(Loss::default());
            }
            Err(error) => return Err(error),
        }
        loss.kernel_base = word(&base);
        loss.windows.push(Lost::none_in(Id::from_bytes(window)));
    } else {
        loss.kernel_base = word(&header[12..20]);
        file.seek(SeekFrom::Start(word(&header[START as usize..])))?;
    }
    read_windows(file, root, consumer, &mut loss)?;
    Ok(loss)
}

/// Add to `loss` the receipts that `file` holds from where it is read.
fn read_windows(
    mut file: impl Read,
    root: &Path,
    consumer: u64,
    loss: &mut Loss,
) -> io::Result<()> {
    // One carried from a restart is in each window that began before the ring passed it.
    let mut ahead: HashSet<_> = loss.duplicates.iter().map(Receipt::cursor).collect();
    let mut buf = [0; RECORD];
    loop {
        match file.read_exact(&mut buf) {
            Ok(()) => {}
            // A trailing partial receipt supplies no count.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let receipt = Receipt::decode(&buf)?;
        if let Some(window) = receipt.begins() {
            loss.windows.push(Lost::none_in(window));
            continue;
        }
        let Some(lost) = loss.windows.last_mut() else {
            return Err(damaged("output receipts of no window"));
        };
        if receipt.cursor >= consumer {
            // Written, not acknowledged: still in the ring, to be passed over if on record.
            if !ahead.contains(&receipt.cursor) && receipt.retained(root)? {
                ahead.insert(receipt.cursor);
                loss.duplicates.push(receipt);
            }
        } else if !receipt.retained(root)? {
            lost.bytes = lost.bytes.saturating_add(receipt.len);
            if receipt.terminal != Id::from_u128(0) {
                lost.terminals.insert(receipt.terminal);
            }
        }
    }
}

fn damaged(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use rsl_ebpf::ring::{BUSY as RINGBUF_BUSY, DISCARD as RINGBUF_DISCARD};
    use ttx_frame::v1;

    /// The file that a daemon with the byte ring `map` leaves.
    fn file_of(map: u32, kernel_base: u64, windows: &[(Id, &[Receipt])]) -> Vec<u8> {
        let mut file = MAGIC.to_vec();
        file.extend(map.to_le_bytes());
        file.extend(kernel_base.to_le_bytes());
        file.extend(HEADER.to_le_bytes());
        for (window, receipts) in windows {
            file.extend(Receipt::marker(*window).encode());
            file.extend(receipts.iter().flat_map(|receipt| receipt.encode()));
        }
        file
    }

    fn bytes(loss: &Loss) -> u64 {
        loss.windows.iter().map(|lost| lost.bytes).sum()
    }

    fn newest(loss: &Loss) -> Option<Id> {
        loss.windows.last().map(|lost| lost.window)
    }

    #[test]
    fn a_checkpoint_resets_the_receipt_window_and_keeps_both_cursors_distinct() {
        let root = tempfile::tempdir().expect("store");
        let map = tempfile::NamedTempFile::new_in(root.path()).expect("fake ring");
        // SAFETY: sysconf only queries the page size.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(page > 0);
        map.as_file()
            .set_len(2 * page as u64)
            .expect("cursor pages");
        let write_consumer = |position: usize| {
            map.as_file()
                .write_all_at(&position.to_ne_bytes(), 0)
                .expect("set consumer position");
        };
        write_consumer(48);
        map.as_file()
            .write_all_at(&96usize.to_ne_bytes(), page as u64)
            .expect("set producer position");
        // SAFETY: The fixture provides stable consumer and producer pages.
        let positions =
            unsafe { rsl_ebpf::ring::Positions::map(map.as_file()) }.expect("map cursors");
        assert_eq!(positions.consumer.read(), 48);
        assert_eq!(positions.producer.read(), 96);

        let path = root.path().join("receipts");
        let terminal = Id::from_u128(1);
        let discard = Id::from_u128(0);
        let journal = Journal::default();
        let mut receipts =
            Receipts::start(&path, 17, positions.consumer, 5, &journal).expect("start");
        let first_window = receipts.window();
        receipts.record(terminal, discard, 0, 7).expect("record");
        assert!(receipts.current_is_recorded());
        assert!(receipts.record(terminal, discard, 0, 7).is_err());
        assert_eq!(
            std::fs::metadata(&path).expect("receipt header").len(),
            HEADER + RECORD as u64,
            "queued, not written"
        );
        journal.flush().expect("write the queue");
        write_consumer(96);
        receipts.at(96);
        assert!(!receipts.current_is_recorded());
        let loss = receipts
            .pending_loss(root.path())
            .expect("count acknowledged discard");
        assert_eq!((bytes(&loss), newest(&loss)), (7, Some(first_window)));

        receipts.checkpoint().expect("checkpoint");
        let second_window = receipts.window();
        assert_ne!(second_window, first_window);
        let both = recover(&path, root.path(), 17, 120).expect("two windows");
        assert_eq!(
            both.windows.len(),
            2,
            "the first is not known to be on disk"
        );
        assert_eq!((bytes(&both), newest(&both)), (7, Some(second_window)));
        receipts.retire().expect("retire");
        receipts
            .record(terminal, discard, 0, 11)
            .expect("record after checkpoint");
        journal.flush().expect("write the queue");
        let recovered = recover(&path, root.path(), 17, 120).expect("restore latest window");
        assert_eq!(recovered.windows.len(), 1);
        assert_eq!(
            (bytes(&recovered), newest(&recovered)),
            (11, Some(second_window))
        );

        let mapped = || {
            std::fs::read_to_string("/proc/self/maps")
                .expect("memory mappings")
                .contains(map.path().to_string_lossy().as_ref())
        };
        assert!(mapped());
        drop(receipts);
        drop(positions.producer);
        assert!(!mapped());
    }

    #[test]
    fn every_retained_receipt_ahead_of_the_consumer_is_a_duplicate() {
        let root = tempfile::tempdir().expect("store");
        let (terminal, segment) = (Id::from_u128(1), Id::from_u128(2));
        let dir = root.path().join("terminals").join(terminal.to_string());
        std::fs::create_dir_all(&dir).expect("recording");
        let mut writer =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("segment");
        let output = ttx_frame::encode(&v1::Frame {
            body: Some(Body::Output(v1::Output {
                data: b"text".to_vec(),
                ..Default::default()
            })),
            ..Default::default()
        });
        let kept = writer.position();
        writer.append(&output).expect("frame");
        let lost = writer.position();
        writer.sync().expect("sync");
        // A batch written whole, its first item's frame missing (another terminal's buffer
        // spilled first), and none of it acknowledged.
        let batch = [(80, lost), (160, kept), (240, kept)].map(|(cursor, offset)| Receipt {
            cursor,
            terminal,
            segment,
            offset,
            len: 4,
        });
        let journal = file_of(3, 0, &[(Id::from_u128(4), &batch)]);
        let loss = read_loss(io::Cursor::new(&journal), root.path(), 80, 3).expect("receipts");
        assert_eq!(bytes(&loss), 0, "the missing frame is still in the ring");
        assert_eq!(positions(&loss), [160, 240]);

        // Carried into the next file, they are found again by a restart before they are passed.
        let path = root.path().join("receipts");
        let ring = tempfile::tempfile().expect("cursor");
        ring.set_len(8).expect("cursor page");
        let cursor = cursor(&ring).expect("cursor");
        let journal = Journal::default();
        let mut next = Receipts::start(&path, 3, cursor, 0, &journal).expect("start");
        next.carry(&loss.duplicates).expect("carry");
        let again = recover(&path, root.path(), 3, 80).expect("recover");
        assert_eq!(positions(&again), [160, 240]);
        assert_eq!(again.map, Some(3));
        // A checkpoint before the ring passes them keeps them, in a new window all the same:
        // loss after it is not taken for what an earlier gap reported.
        next.checkpoint().expect("checkpoint");
        let after = recover(&path, root.path(), 3, 80).expect("recover");
        assert_eq!(positions(&after), [160, 240]);
        assert_ne!(newest(&after), newest(&again));
        assert_eq!(newest(&after), Some(next.window()));
        next.at(40);
        next.record(terminal, Id::from_u128(0), 0, 9)
            .expect("a discard");
        journal.flush().expect("written");
        let counted = recover(&path, root.path(), 3, 80).expect("recover");
        assert_eq!((bytes(&counted), newest(&counted)), (9, newest(&after)));
        assert_eq!(positions(&counted), [160, 240]);
        // Once the consumer is past them, the next window leaves them out.
        ring.write_all_at(&250usize.to_ne_bytes(), 0)
            .expect("consumer");
        next.checkpoint().expect("checkpoint");
        next.retire().expect("retire");
        let past = recover(&path, root.path(), 3, 250).expect("recover");
        assert!(past.duplicates.is_empty());
        assert_eq!(bytes(&past), 0);
    }

    #[test]
    fn a_checkpoint_is_owed_once_a_receipt_is_recorded_or_a_carried_one_is_passed() {
        let root = tempfile::tempdir().expect("store");
        let ring = tempfile::tempfile().expect("cursor");
        ring.set_len(8).expect("cursor page");
        let journal = Journal::default();
        let cursor = cursor(&ring).expect("cursor");
        let mut receipts =
            Receipts::start(&root.path().join("receipts"), 3, cursor, 0, &journal).expect("start");
        assert!(receipts.is_settled(), "a fresh window owes no checkpoint");
        let carried = Receipt {
            cursor: 16,
            terminal: Id::from_u128(1),
            segment: Id::from_u128(2),
            offset: 0,
            len: 4,
        };
        receipts.carry(&[carried]).expect("carry");
        assert!(
            receipts.is_settled(),
            "a carried receipt ahead of the ring is in the file already"
        );
        ring.write_all_at(&32usize.to_ne_bytes(), 0)
            .expect("consumer");
        assert!(
            !receipts.is_settled(),
            "a carried receipt the ring passed is still in the file"
        );
        receipts.checkpoint().expect("checkpoint");
        assert!(receipts.is_settled(), "a checkpoint settles the window");
        receipts.at(40);
        receipts
            .record(Id::from_u128(1), Id::from_u128(0), 0, 9)
            .expect("record");
        assert!(
            !receipts.is_settled(),
            "a recorded receipt is owed the end of its window"
        );
    }

    fn positions(loss: &Loss) -> Vec<u64> {
        loss.duplicates.iter().map(Receipt::cursor).collect()
    }

    #[test]
    fn a_short_retry_after_a_large_batch_writes_only_the_queued_receipts() {
        let file = tempfile::NamedTempFile::new().expect("journal");
        let receipt = |n: u64| Receipt {
            cursor: n * 8,
            terminal: Id::from_u128(u128::from(n) + 1),
            segment: Id::from_u128(u128::from(n) + 2),
            offset: n * 80,
            len: n + 3,
        };
        let mut queue = Queue {
            file: file.reopen().expect("writable journal"),
            pending: (0..256).map(receipt).collect(),
            buf: Vec::new(),
            start: 0,
            last: 0,
            end: 0,
        };
        queue.flush().expect("large batch");
        queue.pending.push(receipt(257));
        queue.write_first(vec![receipt(256)]).expect("carry");
        let writable = std::mem::replace(&mut queue.file, File::open(file.path()).expect("reader"));
        assert!(queue.flush().is_err());
        queue.file = writable;
        queue.flush().expect("retry");
        queue.flush().expect("empty");

        let bytes = std::fs::read(file.path()).expect("read journal");
        assert_eq!(bytes.len(), 258 * RECORD);
        for (i, slot) in bytes.as_chunks::<RECORD>().0.iter().enumerate() {
            let decoded = Receipt::decode(slot).expect("valid checksum");
            assert_eq!(decoded, receipt(i as u64));
        }
    }

    #[test]
    fn each_piece_of_a_joined_frame_has_a_receipt_at_that_frame() {
        let root = tempfile::tempdir().expect("store");
        let path = root.path().join("receipts");
        let ring = tempfile::tempfile().expect("cursor");
        ring.set_len(8).expect("cursor page");
        let journal = Journal::default();
        let mut receipts =
            Receipts::start(&path, 3, cursor(&ring).expect("cursor"), 0, &journal).expect("start");
        let (terminal, segment) = (Id::from_u128(1), Id::from_u128(2));
        receipts.run(&[(0, 77), (88, 74)]);
        receipts.record(terminal, segment, 500, 7).expect("record");
        assert!(
            receipts.current_is_recorded(),
            "the last piece is the current item"
        );
        assert!(
            receipts.record(terminal, segment, 600, 7).is_err(),
            "a retry"
        );
        // A retry rebuilt shorter, from the same first item, is one too.
        receipts.at(0);
        assert!(
            receipts.record(terminal, segment, 700, 5).is_err(),
            "a shorter retry"
        );
        let pending: Vec<_> = journal
            .lock()
            .as_ref()
            .expect("queue")
            .pending
            .iter()
            .map(|r| (r.cursor, r.offset, r.len))
            .collect();
        assert_eq!(pending, [(0, 500, 77), (88, 500, 74)]);
    }

    #[test]
    fn a_joined_frame_is_recovered_whole_or_counted_lost_whole() {
        let root = tempfile::tempdir().expect("store");
        let (terminal, segment) = (Id::from_u128(1), Id::from_u128(2));
        let dir = root.path().join("terminals").join(terminal.to_string());
        std::fs::create_dir_all(&dir).expect("recording");
        let mut writer =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("segment");
        let joined = ttx_frame::encode(&v1::Frame {
            body: Some(Body::Output(v1::Output {
                data: b"hello\r\n".to_vec(),
                ..Default::default()
            })),
            ..Default::default()
        });
        let kept = writer.position();
        writer.append(&joined).expect("frame");
        let missing = writer.position();
        writer.sync().expect("sync");
        let read = |offset, consumer| {
            let pieces = [(80, 5), (168, 2)].map(|(cursor, len)| Receipt {
                cursor,
                terminal,
                segment,
                offset,
                len,
            });
            let file = file_of(3, 0, &[(Id::from_u128(4), &pieces)]);
            read_loss(io::Cursor::new(file), root.path(), consumer, 3).expect("receipts")
        };
        // On record and unacknowledged: both pieces are passed over on replay.
        let kept_ahead = read(kept, 80);
        assert_eq!(
            (positions(&kept_ahead), bytes(&kept_ahead)),
            (vec![80, 168], 0)
        );
        // Acknowledged and on record: nothing lost.
        assert_eq!(bytes(&read(kept, 200)), 0);
        // Acknowledged and missing: every piece's bytes are lost.
        assert_eq!(bytes(&read(missing, 200)), 7);
    }

    #[test]
    fn discarded_receipts_give_the_bytes_of_their_output_and_are_not_written() {
        let root = tempfile::tempdir().expect("store");
        let path = root.path().join("receipts");
        let ring = tempfile::tempfile().expect("cursor");
        ring.set_len(8).expect("cursor page");
        let journal = Journal::default();
        let mut receipts =
            Receipts::start(&path, 3, cursor(&ring).expect("cursor"), 0, &journal).expect("start");
        for (at, len) in [(0, 5), (16, 7)] {
            receipts.at(at);
            receipts
                .record(Id::from_u128(1), Id::from_u128(2), 0, len)
                .expect("record");
        }
        assert_eq!(journal.discard_pending(), 12);
        journal.flush().expect("nothing left");
        let left = std::fs::metadata(&path).expect("receipts").len();
        assert_eq!(left, HEADER + RECORD as u64);
    }

    #[test]
    fn the_byte_ring_is_read_in_place_and_acknowledged_only_when_published() {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let size = 4 * page;
        let ring = tempfile::tempfile().expect("fake ring");
        ring.set_len(2 * page + 2 * size).expect("ring pages");
        let data = 2 * page;
        let record = |at: u64, word: u32, body: &[u8]| {
            ring.write_all_at(&word.to_ne_bytes(), data + at)
                .expect("header");
            ring.write_all_at(body, data + at + 8).expect("body");
        };
        record(0, 3, b"one");
        record(16, 2 | RINGBUF_DISCARD, b"xx");
        record(32, 3, b"two");
        record(48, 5, b"three");
        record(64, 4 | RINGBUF_BUSY, b"");
        ring.write_all_at(&80usize.to_ne_bytes(), page)
            .expect("producer");
        let mut reader = ByteRing::map(&ring, size as u32, vec![32]).expect("map");
        let consumer = || {
            let mut word = [0; 8];
            ring.read_exact_at(&mut word, 0).expect("consumer");
            usize::from_ne_bytes(word)
        };
        let first = reader.next().unwrap().expect("first");
        assert_eq!((first.position(), first.data()), (0, &b"one"[..]));
        assert!(
            reader.adjacent(first).unwrap().is_none(),
            "a discard breaks adjacency"
        );
        assert_eq!(
            reader.next().unwrap().unwrap().position(),
            0,
            "read again until consumed"
        );
        first.consume();

        // Both the discarded record and the skipped position are passed over.
        let third = reader.next().unwrap().expect("third");
        assert_eq!((third.position(), third.data()), (48, &b"three"[..]));
        assert!(reader.adjacent(third).unwrap().is_none(), "busy");
        third.consume();
        assert!(
            reader.next().unwrap().is_none(),
            "a busy record stops the read"
        );
        assert_eq!(consumer(), 0, "nothing acknowledged yet");
        reader.publish();
        assert_eq!(consumer(), 64);
        // Skips in file order, carried ones first, are passed over all the same.
        drop(reader);
        ring.write_all_at(&0usize.to_ne_bytes(), 0).expect("rewind");
        let reader = ByteRing::map(&ring, size as u32, vec![48, 32, 48]).expect("map");
        let first = reader.next().unwrap().unwrap();
        assert_eq!(first.position(), 0);
        first.consume();
        assert!(
            reader.next().unwrap().is_none(),
            "32 and 48 passed over, then the busy record"
        );
    }

    #[test]
    fn a_discard_receipt_counts_only_after_the_ring_acknowledges_it() {
        let root = tempfile::tempdir().expect("store");
        let terminal = Id::from_u128(2);
        let discard = Receipt {
            cursor: 128,
            terminal,
            segment: Id::from_u128(0),
            offset: 0,
            len: 21,
        };
        let journal = file_of(9, 0, &[(Id::from_u128(1), &[discard])]);
        let read =
            |pos| read_loss(io::Cursor::new(&journal), root.path(), pos, 9).expect("receipts");
        assert_eq!(bytes(&read(128)), 0);
        assert_eq!(bytes(&read(208)), 21);
        assert_eq!(read(208).windows[0].terminals, HashSet::from([terminal]));
    }

    #[test]
    fn only_missing_acknowledged_output_counts_and_retained_unread_output_is_skipped() {
        let root = tempfile::tempdir().expect("store");
        let terminal = Id::from_u128(1);
        let segment = Id::from_u128(2);
        let window = Id::from_u128(3);
        let dir = root.path().join("terminals").join(terminal.to_string());
        std::fs::create_dir_all(&dir).expect("recording");
        let path = dir.join(format!("{segment}.seg"));
        let mut writer = ttx_log::Writer::create(&path, segment).expect("segment");
        let output = ttx_frame::encode(&v1::Frame {
            body: Some(Body::Output(v1::Output {
                data: b"text".to_vec(),
                ..Default::default()
            })),
            ..Default::default()
        });
        let first = writer.position();
        writer.append(&output).expect("first frame");
        let second = writer.position();
        writer.append(&output).expect("second frame");
        let missing = writer.position();
        writer.sync().expect("flush");

        let receipt = Receipt {
            cursor: 0,
            terminal,
            segment,
            offset: first,
            len: 4,
        };
        assert!(
            !Receipt {
                offset: 0,
                ..receipt
            }
            .retained(root.path())
            .unwrap()
        );
        let wrong_stream = dir.join(format!("{}.seg", Id::from_u128(9)));
        std::fs::copy(&path, &wrong_stream).expect("copy segment under another ID");
        assert!(
            !Receipt {
                segment: Id::from_u128(9),
                ..receipt
            }
            .retained(root.path())
            .expect("wrong stream")
        );

        let of = [(0, first), (80, missing), (160, second)].map(|(cursor, offset)| Receipt {
            cursor,
            offset,
            ..receipt
        });
        let mut journal = file_of(11, 50, &[(window, &of)]);
        journal.extend([13, 14]); // Interrupted before the final receipt completed.

        // A daemon before windows were kept named its one in the header.
        let mut legacy = LEGACY_MAGIC.to_vec();
        legacy.extend(11_u32.to_le_bytes());
        legacy.extend(window.to_bytes());
        legacy.extend(50_u64.to_le_bytes());
        legacy.extend(&journal[HEADER as usize + RECORD..]);
        let read = |map, consumer| {
            let [now, before] = [&journal, &legacy].map(|file| {
                read_loss(io::Cursor::new(file), root.path(), consumer, map).expect("recover")
            });
            assert_eq!(format!("{now:?}"), format!("{before:?}"));
            now
        };
        let loss = read(11, 160);
        assert_eq!((bytes(&loss), newest(&loss)), (4, Some(window)));
        assert_eq!(loss.kernel_base, 50);
        assert_eq!(loss.windows[0].terminals, HashSet::from([terminal]));
        assert_eq!(positions(&loss), [160]);
        assert_eq!(
            bytes(&read(11, 80)),
            0,
            "the ring still has the missing frame"
        );
        assert_eq!(
            newest(&read(12, 160)),
            None,
            "another ring has unrelated offsets"
        );

        std::fs::write(expired_marker(&path), b"retention").expect("mark expired");
        std::fs::remove_file(&path).expect("evict");
        let loss = read(11, 160);
        assert_eq!(bytes(&loss), 0);
        assert_eq!(
            positions(&loss),
            [160],
            "intentional removal must stay removed"
        );
    }

    #[test]
    fn a_receipt_half_written_is_written_over_by_those_after_it() {
        let root = tempfile::tempdir().expect("store");
        let path = root.path().join("receipts");
        let ring = tempfile::tempfile().expect("cursor");
        ring.set_len(8).expect("cursor page");
        let journal = Journal::default();
        let mut receipts =
            Receipts::start(&path, 3, cursor(&ring).expect("cursor"), 0, &journal).expect("start");
        // What a write that found no room for all of it leaves.
        let file = File::options().append(true).open(&path).expect("receipts");
        (&file).write_all(&[0xab; RECORD / 2]).expect("half");
        for (at, len) in [(8, 5), (16, 7)] {
            receipts.at(at);
            receipts
                .record(Id::from_u128(1), Id::from_u128(0), 0, len)
                .expect("record");
        }
        journal.flush().expect("written");
        let loss = recover(&path, root.path(), 3, 24).expect("recover");
        assert_eq!(bytes(&loss), 12);
    }

    #[test]
    fn recovery_distinguishes_missing_files_from_io_failures() {
        let root = tempfile::tempdir().expect("store");
        let receipt = Receipt {
            cursor: 0,
            terminal: Id::from_u128(1),
            segment: Id::from_u128(2),
            offset: 0,
            len: 4,
        };
        let path = root.path().join("terminals");
        let journal = path.join("receipts");
        assert!(!receipt.retained(root.path()).expect("missing segment"));
        assert_eq!(newest(&recover(&journal, root.path(), 1, 0).unwrap()), None);

        std::fs::write(&path, b"not a directory").expect("block path traversal");
        assert_eq!(
            receipt.retained(root.path()).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(
            recover(&journal, root.path(), 1, 0).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
    }

    #[test]
    fn recovery_propagates_journal_and_frame_read_failures() {
        struct FaultAfter(io::Cursor<Vec<u8>>);

        impl Read for FaultAfter {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.position() == self.0.get_ref().len() as u64 {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                self.0.read(buf)
            }
        }

        impl Seek for FaultAfter {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                self.0.seek(pos)
            }
        }

        let root = tempfile::tempdir().expect("store");
        let truncated = io::Cursor::new(MAGIC);
        assert_eq!(
            newest(&read_loss(truncated, root.path(), 0, 0).unwrap()),
            None
        );

        let mut header = vec![0; HEADER as usize];
        header[..8].copy_from_slice(MAGIC);
        for prefix in [Vec::new(), header] {
            let file = FaultAfter(io::Cursor::new(prefix));
            assert_eq!(
                read_loss(file, root.path(), 0, 0).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        let frame = Err(ReadError::Io(io::ErrorKind::PermissionDenied.into()));
        assert_eq!(
            output_is_retained(Some(frame), 4).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let truncated = Err(ReadError::Truncated { offset: 24 });
        assert!(!output_is_retained(Some(truncated), 4).expect("a partial frame is absent"));
    }
}
