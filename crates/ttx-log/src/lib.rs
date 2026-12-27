//! Append-only evidence segments.
//!
//! A segment is one file belonging to one stream (a terminal, or the host's
//! process stream). It starts with a fixed header and is followed by frames,
//! each a little-endian length, a CRC-32C of the payload, and the payload.
//! Frames are opaque bytes here; the event encoding lives above this crate.
//!
//! The reader is truncation-tolerant: a file cut mid-frame by a crash yields
//! every complete frame before the cut and then a single
//! [`ReadError::Truncated`], so the writer can resume by truncating to that
//! offset. A CRC mismatch is reported as [`ReadError::Corrupt`] and reading
//! stops, because nothing after a corrupt frame can be trusted.
//!
//! A segment nothing writes to any more may be sealed ([`Sealing`]): the same bytes in
//! zstd blocks, under the same name. A [`Reader`] reads either, and offsets mean the same.

mod crc32c;
pub mod expired;
mod index;
pub mod migrate;
pub mod origin;
pub mod packs;
pub mod piped;
pub mod removals;
mod rotating;
mod sealed;
pub mod tombstone;
pub mod unsearchable;

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::Path;
use std::sync::Arc;

use ttx_id::Id;

pub use crc32c::crc32c;
pub use index::{Index, IndexWriter};
pub use rotating::{Rotating, parse_segment_selection, retained_segments, segment_id};
pub use sealed::{Sealing, lease as read_lease, logical_len, unseal, unwritten};

const MAGIC: &[u8; 6] = b"TTXSEG";
const VERSION: u16 = 1;
pub(crate) const HEADER_LEN: u64 = 6 + 2 + 16;
const FRAME_PREFIX_LEN: usize = 8;
/// Maximum decoded size of a v1 frame. Segments normally rotate at this size.
const MAX_FRAME_LEN: u32 = 64 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("io error reading segment")]
    Io(#[from] io::Error),
    #[error("not a ttx segment (bad magic)")]
    BadMagic,
    #[error("unsupported segment version {0}")]
    UnsupportedVersion(u16),
    #[error("segment truncated at byte {offset}")]
    Truncated { offset: u64 },
    #[error("frame at byte {offset} failed its checksum")]
    Corrupt { offset: u64 },
    #[error("frame at byte {offset} declares {length} bytes, past the {MAX_FRAME_LEN}-byte limit")]
    Oversized { offset: u64, length: u32 },
}

/// Run before any of a segment's bytes reach the kernel: a buffer spilled, a flush, a sync, a
/// writer dropped. An error fails that write. The daemon writes the receipts of the output
/// buffered here first.
pub type Gate = Arc<dyn Fn() -> io::Result<()> + Send + Sync + UnwindSafe + RefUnwindSafe>;

/// A segment's file, behind its [`Gate`] if it has one.
struct Gated {
    file: File,
    gate: Option<Gate>,
}

impl Write for Gated {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(gate) = &self.gate {
            gate()?;
        }
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Another handle on a flushed `file`, for a sync elsewhere, if it has anything `unsynced`.
fn hand_over(file: &File, unsynced: &mut bool) -> io::Result<Option<File>> {
    if !*unsynced {
        return Ok(None);
    }
    let handle = file.try_clone().ok();
    // Without a handle to spare it is synced here.
    if handle.is_none() {
        file.sync_data()?;
    }
    *unsynced = false;
    Ok(handle)
}

pub struct Writer {
    file: BufWriter<Gated>,
    position: u64,
    /// Written to since the last successful [`sync`](Self::sync).
    unsynced: bool,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

impl Writer {
    /// Creates a new segment for `stream`. Fails if the file already exists,
    /// because segments are never rewritten.
    pub fn create(path: &Path, stream: Id) -> io::Result<Writer> {
        let file = OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut file = BufWriter::new(Gated { file, gate: None });
        file.write_all(&Self::header(stream))?;
        Ok(Writer {
            file,
            position: HEADER_LEN,
            unsynced: true,
        })
    }

    /// Write a segment header to a fresh, writable regular file.
    /// The writer requires exclusive use of the file's write cursor.
    pub fn from_file(file: File, stream: Id) -> io::Result<Writer> {
        let mut file = fresh_file(file)?;
        file.write_all(&Self::header(stream))?;
        Ok(Writer {
            file: BufWriter::new(Gated { file, gate: None }),
            position: HEADER_LEN,
            unsynced: true,
        })
    }

    /// Put this segment's writes to the kernel behind `gate`, from its next one.
    pub fn set_gate(&mut self, gate: Gate) {
        self.file.get_mut().gate = Some(gate);
    }

    /// The header bytes shared by named and descriptor-backed segments.
    fn header(stream: Id) -> [u8; HEADER_LEN as usize] {
        let mut header = [0; HEADER_LEN as usize];
        header[..6].copy_from_slice(MAGIC);
        header[6..8].copy_from_slice(&VERSION.to_le_bytes());
        header[8..].copy_from_slice(&stream.to_bytes());
        header
    }

    pub fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        let len = u32::try_from(payload.len())
            .ok()
            .filter(|&len| len <= MAX_FRAME_LEN)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "frame exceeds size limit")
            })?;
        self.unsynced = true;
        self.file.write_all(&len.to_le_bytes())?;
        self.file.write_all(&crc32c(payload).to_le_bytes())?;
        self.file.write_all(payload)?;
        self.position += FRAME_PREFIX_LEN as u64 + u64::from(len);
        Ok(())
    }

    /// Byte offset one past the last frame written, i.e. where the next frame
    /// will start. Take this before an [`append`](Self::append) to record a
    /// checkpoint into an [`IndexWriter`]: the value is that frame's start.
    pub fn position(&self) -> u64 {
        self.position
    }

    /// Flushes buffered frames and asks the OS to persist them. Nothing written since the
    /// last sync is nothing to persist: an idle segment costs no disk flush.
    pub fn sync(&mut self) -> io::Result<()> {
        self.flush()?;
        if self.unsynced {
            self.file.get_ref().file.sync_data()?;
            self.unsynced = false;
        }
        Ok(())
    }

    /// Publish buffered frames to the kernel without a disk sync.
    pub fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    /// Flush, and leave the sync to the caller: the file, if it has anything to put on disk.
    /// Whoever syncs it is told of a failed write, and nobody after.
    pub fn hand_over(&mut self) -> io::Result<Option<File>> {
        self.flush()?;
        hand_over(&self.file.get_ref().file, &mut self.unsynced)
    }
}

/// Start a writer at the beginning of a fresh regular file.
fn fresh_file(mut file: File) -> io::Result<File> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the log writer needs a fresh regular file",
        ));
    }
    file.rewind()?;
    Ok(file)
}

/// A segment's bytes as its offsets count them: the file, or a sealed one's blocks.
enum Source {
    Plain(File),
    Sealed(sealed::Blocks),
}

impl Source {
    /// Take `file` as what its first bytes say it is, positioned at its start.
    fn open(mut file: File) -> Result<Source, ReadError> {
        let mut head = [0u8; 8];
        let filled = match read_fully(&mut file, &mut head) {
            Ok(filled) => filled,
            // Shorter than a header: for the header's own reading to say so.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => 0,
            Err(error) => return Err(ReadError::Io(error)),
        };
        if sealed::is_sealed(&head[..filled]) {
            return sealed::Blocks::open(file)
                .map(Source::Sealed)
                .map_err(|_| ReadError::Corrupt { offset: 0 });
        }
        file.rewind()?;
        Ok(Source::Plain(file))
    }
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Source::Plain(file) => file.read(buf),
            Source::Sealed(blocks) => blocks.read(buf),
        }
    }
}

impl Seek for Source {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        match self {
            Source::Plain(file) => file.seek(to),
            Source::Sealed(blocks) => blocks.seek(to),
        }
    }
}

pub struct Reader {
    stream: Id,
    file: BufReader<Source>,
    /// A sealed segment is whole: damage in one is never a writer still at work.
    sealed: bool,
    offset: u64,
    end: u64,
    done: bool,
}

impl Reader {
    pub fn open(path: &Path) -> Result<Reader, ReadError> {
        Self::open_bounded(path, u64::MAX)
    }

    /// Read only bytes below an earlier snapshot's end offset.
    pub fn open_bounded(path: &Path, end: u64) -> Result<Reader, ReadError> {
        Self::open_bounded_at(path, HEADER_LEN, end)
    }

    /// Opens a segment and begins reading at `offset`, which must be a frame
    /// boundary from an [`Index`] checkpoint. Frame checksums do not establish
    /// whether an arbitrary offset is a frame boundary. Offsets below the
    /// header are clamped to the first frame.
    pub fn open_at(path: &Path, offset: u64) -> Result<Reader, ReadError> {
        Self::open_bounded_at(path, offset, u64::MAX)
    }

    /// Read from a frame checkpoint up to an earlier snapshot's end.
    pub fn open_bounded_at(path: &Path, offset: u64, end: u64) -> Result<Reader, ReadError> {
        let mut reader = Self::from_file(File::open(path)?, end)?;
        let offset = offset.max(HEADER_LEN);
        if offset != HEADER_LEN {
            reader.file.seek(SeekFrom::Start(offset))?;
            reader.offset = offset;
        }
        Ok(reader)
    }

    /// Read an open segment from its first frame, up to `end`.
    pub(crate) fn from_file(file: File, end: u64) -> Result<Reader, ReadError> {
        let source = Source::open(file)?;
        let sealed = matches!(source, Source::Sealed(_));
        let mut file = BufReader::new(source);
        let stream = read_header(&mut (&mut file).take(end)).map_err(|error| match error {
            ReadError::Io(_) | ReadError::Truncated { .. } if sealed => {
                ReadError::Corrupt { offset: 0 }
            }
            error => error,
        })?;
        Ok(Reader {
            stream,
            file,
            sealed,
            offset: HEADER_LEN,
            end,
            done: false,
        })
    }

    pub fn stream(&self) -> Id {
        self.stream
    }

    /// Byte offset of the next frame, or of the cut when truncated. This is
    /// where a resuming writer should truncate to.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Read the next frame into a reusable buffer. As with the iterator, a
    /// read error ends the stream. Only a successful read leaves a payload.
    pub fn next_into(&mut self, payload: &mut Vec<u8>) -> Option<Result<(), ReadError>> {
        payload.clear();
        let result = self.read_frame(payload);
        if matches!(result, Some(Err(_))) {
            payload.clear();
        }
        result
    }

    fn read_frame(&mut self, payload: &mut Vec<u8>) -> Option<Result<(), ReadError>> {
        if self.done {
            return None;
        }
        let frame_start = self.offset;
        let mut snapshot = (&mut self.file).take(self.end.saturating_sub(frame_start));
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        match read_fully(&mut snapshot, &mut prefix) {
            Ok(0) => {
                self.done = true;
                return None;
            }
            Ok(_) => {}
            Err(error) => {
                return self.stop(truncated(error, frame_start));
            }
        }
        let len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        if len > MAX_FRAME_LEN {
            return self.stop(ReadError::Oversized {
                offset: frame_start,
                length: len,
            });
        }
        let len = u64::from(len);
        let expected = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
        payload.reserve((len as usize).min(64 << 10));
        if let Err(error) = snapshot.take(len).read_to_end(payload) {
            return self.stop(ReadError::Io(error));
        }
        if payload.len() as u64 != len {
            return self.stop(ReadError::Truncated {
                offset: frame_start,
            });
        }
        if crc32c(payload) != expected {
            return self.stop(ReadError::Corrupt {
                offset: frame_start,
            });
        }
        self.offset = frame_start + FRAME_PREFIX_LEN as u64 + len;
        Some(Ok(()))
    }

    fn stop(&mut self, err: ReadError) -> Option<Result<(), ReadError>> {
        self.done = true;

        // Callers take `Truncated` for a writer still at work and try again.
        Some(Err(match err {
            ReadError::Truncated { offset } if self.sealed => ReadError::Corrupt { offset },
            ReadError::Io(error) if self.sealed && error.kind() == io::ErrorKind::InvalidData => {
                ReadError::Corrupt {
                    offset: self.offset,
                }
            }
            err => err,
        }))
    }
}

impl Iterator for Reader {
    type Item = Result<Vec<u8>, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut payload = Vec::new();
        self.read_frame(&mut payload)
            .map(|read| read.map(|()| payload))
    }
}

/// Validates a segment header and leaves `file` positioned at the first
/// frame, returning the stream id.
fn read_header(file: &mut impl Read) -> Result<Id, ReadError> {
    let mut magic = [0u8; 6];
    file.read_exact(&mut magic).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            ReadError::BadMagic
        } else {
            ReadError::Io(error)
        }
    })?;
    if &magic != MAGIC {
        return Err(ReadError::BadMagic);
    }
    let mut version = [0u8; 2];
    file.read_exact(&mut version)
        .map_err(|error| truncated(error, 6))?;
    let version = u16::from_le_bytes(version);
    if version != VERSION {
        return Err(ReadError::UnsupportedVersion(version));
    }
    let mut stream = [0u8; 16];
    file.read_exact(&mut stream)
        .map_err(|error| truncated(error, 8))?;
    Ok(Id::from_bytes(stream))
}

fn truncated(error: io::Error, offset: u64) -> ReadError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        ReadError::Truncated { offset }
    } else {
        ReadError::Io(error)
    }
}

/// Reads exactly `buf.len()` bytes. Returns `Ok(0)` at a clean end of file
/// before any byte, `Ok(n)` when full, and UnexpectedEof at a torn prefix.
fn read_fully<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(0),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// Have the allocator give a large block back to the system when it is freed, for
/// the rest of the process. A process that holds whole segments or builds large
/// replies calls it once as it starts, before it starts a thread.
///
/// glibc maps a block of 128K or more on its own and unmaps it when it is freed, but
/// each such free raises that size to the block's, up to 32M. From then on a smaller
/// large block comes from the heap of the thread that asked, which keeps it when it
/// is freed: six minutes after starting, the daemon held 214M of its 228M that way.
/// Setting the size stops glibc moving it. Other C libraries have no such rule and
/// nothing to set.
pub fn return_freed_blocks() {
    #[cfg(target_env = "gnu")]
    {
        /// glibc's own size, before any free has raised it.
        const MAPPED_FROM: libc::c_int = 128 << 10;

        // SAFETY: sets one allocator parameter and touches no memory of ours.
        unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, MAPPED_FROM) };
    }
}

/// A size: `20G`, `512M`, `4K`, or bytes.
pub fn parse_size(s: &str) -> Option<u64> {
    let (n, mult) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => {
            let (n, unit) = s.split_at(i);
            let mult = match unit {
                "K" | "k" => 1 << 10,
                "M" | "m" => 1 << 20,
                "G" | "g" => 1 << 30,
                "T" | "t" => 1 << 40,
                _ => return None,
            };
            (n, mult)
        }
        None => (s, 1),
    };
    n.parse::<u64>().ok()?.checked_mul(mult)
}

/// Seconds from a number with an optional s, m, h or d unit: `90s`, `10m`, `12h`, `7d`.
pub fn parse_age(s: &str) -> Option<u64> {
    let (n, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, "s"),
    };
    n.parse::<u64>().ok()?.checked_mul(match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn descriptor_writers_reject_read_only_files_at_open() {
        let file = tempfile::NamedTempFile::new().expect("empty file");
        let read_only = || File::open(file.path()).expect("read-only");
        assert!(Writer::from_file(read_only(), Id::now()).is_err());
        assert!(IndexWriter::from_file(read_only()).is_err());
        assert_eq!(file.as_file().metadata().expect("size").len(), 0);
    }

    use super::*;
    use std::fs;

    #[test]
    fn a_gate_runs_before_any_byte_reaches_the_file_and_its_failure_fails_the_write() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("s.seg");
        let mut writer = Writer::create(&path, Id::from_u128(1)).expect("create");
        let (opened, len_seen) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicU64::new(0)));
        let (gate_open, gate_path, gate_len) = (opened.clone(), path.clone(), len_seen.clone());
        writer.set_gate(Arc::new(move || {
            // What the file held when the gate ran: nothing of this write yet.
            gate_len.store(std::fs::metadata(&gate_path)?.len(), Ordering::SeqCst);
            if gate_open.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(io::Error::other("closed"))
            }
        }));
        writer.append(b"one").expect("append");
        assert_eq!(
            std::fs::metadata(&path).expect("meta").len(),
            0,
            "still buffered"
        );
        writer.flush().expect("flush");
        assert_eq!(len_seen.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::metadata(&path).expect("meta").len(),
            writer.position()
        );
        opened.store(false, Ordering::SeqCst);
        writer.append(b"two").expect("buffered");
        assert!(writer.flush().is_err());
        // A spill past the buffer waits on the gate too.
        assert!(writer.append(&vec![0; 64 << 10]).is_err());
        let held = std::fs::metadata(&path).expect("meta").len();
        assert_eq!(held, HEADER_LEN + FRAME_PREFIX_LEN as u64 + 3);
    }

    #[test]
    fn descriptor_writer_rejects_an_existing_segment_without_changing_it() {
        let mut file = tempfile::tempfile().expect("segment file");
        file.write_all(b"original contents").expect("seed file");
        let err = Writer::from_file(file.try_clone().expect("clone"), Id::now())
            .expect_err("reject a nonempty file");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        file.rewind().expect("rewind");
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).expect("contents");
        assert_eq!(contents, b"original contents");
    }

    #[test]
    fn the_frame_limit_is_inclusive_and_an_oversized_append_keeps_position() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oversized-append.seg");
        let mut writer = Writer::create(&path, Id::now()).expect("segment");
        let oversize = vec![0; MAX_FRAME_LEN as usize + 1];
        let err = writer
            .append(&oversize)
            .expect_err("reject oversized frame");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(writer.position(), HEADER_LEN);
        let max_size = &oversize[..MAX_FRAME_LEN as usize];
        writer.append(max_size).expect("append the largest frame");
        writer.flush().expect("flush");
        let mut reader = Reader::open(&path).expect("segment");
        let frame = reader.next().expect("frame").expect("valid frame");
        assert!(frame == max_size, "the largest frame must round-trip");
        assert!(reader.next().is_none());
    }

    #[test]
    fn partial_reads_retry_interruptions_and_preserve_permanent_errors() {
        struct ScriptedReads<'a>(&'a mut dyn Iterator<Item = Result<&'static [u8], io::ErrorKind>>);

        impl Read for ScriptedReads<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let bytes = self.0.next().unwrap_or(Ok(b""))?;
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
        }

        let mut reads = [
            Err(io::ErrorKind::Interrupted),
            Ok(b"a".as_slice()),
            Ok(b"b".as_slice()),
            Err(io::ErrorKind::PermissionDenied),
        ]
        .into_iter();
        let mut reader = ScriptedReads(&mut reads);
        let mut buf = [0; 2];
        assert_eq!(read_fully(&mut reader, &mut buf).expect("complete read"), 2);
        assert_eq!(&buf, b"ab");
        let err = read_fully(&mut reader, &mut buf).expect_err("permanent error");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(matches!(truncated(err, 0), ReadError::Io(_)));
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ttx-log-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn write_segment(path: &Path, frames: &[&[u8]]) -> Id {
        let stream = Id::from_parts(1_700_000_000_000, 42);
        let mut w = Writer::create(path, stream).unwrap();
        for f in frames {
            w.append(f).unwrap();
        }
        w.sync().unwrap();
        stream
    }

    fn collect(path: &Path) -> (Id, Vec<Result<Vec<u8>, ReadError>>) {
        let reader = Reader::open(path).unwrap();
        let stream = reader.stream();
        (stream, reader.collect())
    }

    #[test]
    fn frames_read_back_in_order_with_stream_id() {
        let path = temp_path("roundtrip.seg");
        let _ = fs::remove_file(&path);
        let frames: &[&[u8]] = &[b"first", b"", b"third frame with more bytes"];
        let stream = write_segment(&path, frames);
        let (read_stream, items) = collect(&path);
        assert_eq!(read_stream, stream);
        let payloads: Vec<Vec<u8>> = items.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(
            payloads,
            frames.iter().map(|f| f.to_vec()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn reusable_payload_never_exposes_a_previous_or_partial_frame() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("frames.seg");
        write_segment(&path, &[b"first", b"", b"last"]);
        let end = fs::metadata(&path).unwrap().len();
        let mut reader = Reader::open_bounded(&path, end - 1).unwrap();
        let mut payload = Vec::with_capacity(128);
        let buffer = payload.as_ptr();
        for expected in [b"first".as_slice(), b""] {
            reader.next_into(&mut payload).unwrap().unwrap();
            assert_eq!(payload, expected);
            assert_eq!(payload.as_ptr(), buffer);
        }
        let cut = reader.offset();
        assert!(matches!(
            reader.next_into(&mut payload),
            Some(Err(ReadError::Truncated { offset })) if offset == cut
        ));
        assert!(payload.is_empty());
        assert_eq!(reader.offset(), cut);
        assert!(reader.next_into(&mut payload).is_none());

        let mut resumed = Reader::open_at(&path, cut).unwrap();
        resumed.next_into(&mut payload).unwrap().unwrap();
        assert_eq!(payload, b"last");
        assert!(resumed.next_into(&mut payload).is_none());
        assert!(payload.is_empty());
    }

    #[test]
    fn oversized_frames_are_rejected_before_reading_the_body() {
        let dir = tempfile::tempdir().expect("temporary segment");
        let path = dir.path().join("oversized.seg");
        let mut segment = File::create(&path).expect("create segment");
        segment
            .write_all(&Writer::header(Id::from_u128(1)))
            .expect("header");
        segment
            .write_all(&(MAX_FRAME_LEN + 1).to_le_bytes())
            .expect("length");
        segment.write_all(&0u32.to_le_bytes()).expect("checksum");
        assert!(matches!(
            Reader::open(&path).expect("open").next(),
            Some(Err(ReadError::Oversized { offset: HEADER_LEN, length })) if length == MAX_FRAME_LEN + 1
        ));
    }

    #[test]
    fn cut_mid_frame_yields_complete_frames_then_truncated_at_the_cut() {
        let path = temp_path("truncated.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"complete", b"this one is cut"]);
        let full_len = fs::metadata(&path).unwrap().len();
        let cut_at = full_len - 4;
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(cut_at)
            .unwrap();

        let mut reader = Reader::open(&path).unwrap();
        assert_eq!(reader.next().unwrap().unwrap(), b"complete");
        let second_frame_start = HEADER_LEN + FRAME_PREFIX_LEN as u64 + "complete".len() as u64;
        match reader.next() {
            Some(Err(ReadError::Truncated { offset })) => {
                assert_eq!(
                    offset, second_frame_start,
                    "truncation reported at the frame start"
                );
            }
            other => panic!("expected Truncated, got {other:?}"),
        }
        assert_eq!(
            reader.offset(),
            second_frame_start,
            "resume offset is the cut frame's start"
        );
        assert!(
            reader.next().is_none(),
            "reader stops after reporting truncation"
        );
    }

    #[test]
    fn a_cut_before_a_required_field_is_truncation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cut.seg");
        write_segment(&path, &[&[0; 32]]);
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("file");
        file.set_len(HEADER_LEN + FRAME_PREFIX_LEN as u64)
            .expect("cut frame payload");
        let mut reader = Reader::open(&path).expect("complete header");
        assert!(matches!(
            reader.next(),
            Some(Err(ReadError::Truncated { offset: HEADER_LEN }))
        ));
        file.set_len(8).expect("cut stream id");
        assert!(matches!(
            Reader::open(&path),
            Err(ReadError::Truncated { offset: 8 })
        ));
    }

    #[test]
    fn cut_inside_frame_prefix_is_also_truncation() {
        let path = temp_path("prefix-cut.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"ok", b"gone"]);
        let full_len = fs::metadata(&path).unwrap().len();
        // Leave 3 bytes of the second frame's 8-byte prefix.
        let cut_at = full_len - ("gone".len() as u64 + 5);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(cut_at)
            .unwrap();
        let (_, items) = collect(&path);
        assert!(matches!(
            items.as_slice(),
            [Ok(_), Err(ReadError::Truncated { .. })]
        ));
    }

    #[test]
    fn flipped_payload_byte_is_reported_as_corrupt_and_stops_reading() {
        let path = temp_path("corrupt.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"good", b"bad", b"never seen"]);
        let mut bytes = fs::read(&path).unwrap();
        let second_payload = (HEADER_LEN as usize) + FRAME_PREFIX_LEN + 4 + FRAME_PREFIX_LEN;
        bytes[second_payload] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        let (_, items) = collect(&path);
        assert!(
            matches!(items.as_slice(), [Ok(_), Err(ReadError::Corrupt { .. })]),
            "corruption must stop the reader: {items:?}"
        );
    }

    #[test]
    fn index_checkpoints_seek_open_at_to_the_right_frame() {
        let seg = temp_path("indexed.seg");
        let idx = temp_path("indexed.idx");
        let _ = fs::remove_file(&seg);
        let _ = fs::remove_file(&idx);

        // Each frame's payload is its own key, and a checkpoint is recorded
        // for every frame, so the index maps key -> that frame's start.
        let stream = Id::from_parts(1_700_000_000_000, 7);
        let mut w = Writer::create(&seg, stream).unwrap();
        let mut iw = IndexWriter::create(&idx).unwrap();
        for key in 0u64..10 {
            iw.push(key, w.position()).unwrap();
            w.append(&key.to_le_bytes()).unwrap();
        }
        w.sync().unwrap();
        iw.sync().unwrap();

        let index = Index::open(&idx).unwrap();
        let start = index.seek_offset(6);
        let mut reader = Reader::open_at(&seg, start).unwrap();
        assert_eq!(reader.stream(), stream);
        let first = reader.next().unwrap().unwrap();
        assert_eq!(
            u64::from_le_bytes(first.try_into().unwrap()),
            6,
            "open_at lands on the frame the checkpoint points to"
        );
        // The remaining frames follow in order.
        let rest: Vec<u64> = reader
            .map(|r| u64::from_le_bytes(r.unwrap().try_into().unwrap()))
            .collect();
        assert_eq!(rest, vec![7, 8, 9]);
    }

    #[test]
    fn open_at_the_header_reads_every_frame() {
        let seg = temp_path("openat-head.seg");
        let _ = fs::remove_file(&seg);
        let frames: &[&[u8]] = &[b"a", b"bb", b"ccc"];
        write_segment(&seg, frames);
        let reader = Reader::open_at(&seg, HEADER_LEN).unwrap();
        let payloads: Vec<Vec<u8>> = reader.map(Result::unwrap).collect();
        assert_eq!(
            payloads,
            frames.iter().map(|f| f.to_vec()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn position_tracks_bytes_written() {
        let seg = temp_path("position.seg");
        let _ = fs::remove_file(&seg);
        let mut w = Writer::create(&seg, Id::from_parts(0, 0)).unwrap();
        assert_eq!(w.position(), HEADER_LEN);
        w.append(b"hello").unwrap();
        assert_eq!(w.position(), HEADER_LEN + FRAME_PREFIX_LEN as u64 + 5);
    }

    #[test]
    fn foreign_file_is_rejected_by_magic() {
        let path = temp_path("foreign.seg");
        fs::write(&path, b"not a segment at all").unwrap();
        assert!(matches!(Reader::open(&path), Err(ReadError::BadMagic)));
    }

    #[test]
    fn header_validation_distinguishes_short_magic_and_io_errors() {
        assert!(matches!(
            read_header(&mut &b"TTX"[..]),
            Err(ReadError::BadMagic)
        ));
        let mut unreadable = FailingReader(io::ErrorKind::PermissionDenied);
        assert!(matches!(
            read_header(&mut unreadable),
            Err(ReadError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
        ));
        let mut header = Writer::header(Id::from_u128(1));
        header[6..8].copy_from_slice(&(VERSION + 1).to_le_bytes());
        assert!(matches!(
            read_header(&mut header.as_slice()),
            Err(ReadError::UnsupportedVersion(version)) if version == VERSION + 1
        ));
    }

    struct FailingReader(io::ErrorKind);

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }

    #[test]
    fn segments_are_never_reopened_for_writing_by_create() {
        let path = temp_path("exists.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"x"]);
        let err = Writer::create(&path, Id::from_parts(0, 0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }
}
#[test]
fn a_snapshot_reader_stops_at_the_captured_length() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("snapshot.seg");
    let mut writer = Writer::create(&path, Id::now()).expect("segment");
    writer.append(b"before").expect("first frame");
    let end = writer.position();
    writer.append(b"after").expect("later frame");
    writer.flush().expect("flush");
    let frames = Reader::open_bounded(&path, end)
        .expect("snapshot")
        .collect::<Result<Vec<_>, _>>()
        .expect("frames");
    assert_eq!(frames, [b"before"]);
}
