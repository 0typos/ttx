//! A sparse seek index sidecar for a segment.
//!
//! The segment format stays opaque: frames carry no timestamp and the index
//! adds no per-frame cost. Instead the writer records a checkpoint every so
//! often, a `(key, offset)` pair where `key` is the monotonic time of the
//! frame that starts at `offset`. A reader maps a target time to the nearest
//! earlier checkpoint and starts a [`Reader`](crate::Reader) there with
//! [`open_at`](crate::Reader::open_at), then scans forward.
//!
//! The sidecar is its own append-only file and is fully rebuildable by
//! scanning the segment, so a crash that truncates it mid-record only costs a
//! coarser seek: [`Index::open`] drops a trailing partial record and the lost
//! checkpoints fall back to an earlier offset, never a wrong one. Keys pushed
//! by the writer must be non-decreasing.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use crate::queue::{Handle, Queue, Sink};
use crate::{HEADER_LEN, ReadError, fresh_file};

const IDX_MAGIC: &[u8; 6] = b"TTXIDX";
const IDX_VERSION: u16 = 1;
const IDX_HEADER_LEN: usize = 6 + 2;
const RECORD_LEN: usize = 16;

/// Check the fixed sidecar header before interpreting any checkpoints.
fn check_header(header: &[u8]) -> Result<(), ReadError> {
    let header = header
        .first_chunk::<IDX_HEADER_LEN>()
        .ok_or(ReadError::BadMagic)?;
    if &header[..IDX_MAGIC.len()] != IDX_MAGIC {
        return Err(ReadError::BadMagic);
    }
    let version = u16::from_le_bytes([header[6], header[7]]);
    if version != IDX_VERSION {
        return Err(ReadError::UnsupportedVersion(version));
    }
    Ok(())
}

/// Appends checkpoints to a segment's sidecar index. They wait in memory for the next sync:
/// one dropped before its first leaves the file empty, which says that nobody has synced its
/// segment.
#[derive(Debug)]
pub struct IndexWriter {
    file: Sink,

    /// The header or checkpoints not written yet.
    pending: Vec<u8>,
}

impl IndexWriter {
    /// Creates a new index sidecar. Fails if it already exists.
    pub fn create(path: &Path) -> io::Result<IndexWriter> {
        Self::create_through(None, path)
    }

    /// [`create`](Self::create) it through `queue`, if there is one.
    pub(crate) fn create_through(
        queue: Option<&Arc<Queue>>,
        path: &Path,
    ) -> io::Result<IndexWriter> {
        Ok(Self::start(Sink::create(path, queue)?))
    }

    /// Write through `queue` from here on.
    pub(crate) fn set_queue(&mut self, queue: &Arc<Queue>) {
        self.file.set_queue(queue);
    }

    /// Start a seek index in a fresh, writable regular file.
    /// The writer requires exclusive use of the file's write cursor.
    pub fn from_file(file: File) -> io::Result<IndexWriter> {
        let mut file = fresh_file(file)?;

        // Nothing is written yet, and one that cannot be is refused now.
        let _ = file.write(&[])?;
        Ok(Self::start(Sink::new(file)))
    }

    /// A writer at the start of `file`, whose header is still to be written.
    fn start(file: Sink) -> IndexWriter {
        IndexWriter {
            file,
            pending: Self::header().to_vec(),
        }
    }

    /// Write out what waits.
    fn flush(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.file.write_all(&self.pending)?;
            self.pending.clear();
        }
        Ok(())
    }

    /// The header bytes shared by named and descriptor-backed indexes.
    fn header() -> [u8; IDX_HEADER_LEN] {
        let mut header = [0; IDX_HEADER_LEN];
        header[..6].copy_from_slice(IDX_MAGIC);
        header[6..].copy_from_slice(&IDX_VERSION.to_le_bytes());
        header
    }

    /// Records that the frame with monotonic time `key` begins at byte
    /// `offset` in the segment. `offset` is the writer's
    /// [`position`](crate::Writer::position) taken before that frame's append.
    pub fn push(&mut self, key: u64, offset: u64) -> io::Result<()> {
        self.pending.extend(key.to_le_bytes());
        self.pending.extend(offset.to_le_bytes());
        Ok(())
    }

    /// Flushes buffered checkpoints and asks the OS to persist them, if any were written
    /// since the last sync.
    pub fn sync(&mut self) -> io::Result<()> {
        self.flush()?;
        self.file.sync()
    }

    /// Flush, and leave the sync to the caller, as [`Writer::hand_over`](crate::Writer::hand_over).
    pub fn hand_over(&mut self) -> io::Result<Option<Handle>> {
        self.flush()?;
        Ok(self.file.hand_over())
    }

    /// Length of the index currently visible through its descriptor.
    pub(crate) fn synced_len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }
}

/// A loaded seek index: checkpoints in ascending key order.
pub struct Index {
    /// `(key, offset)` pairs, non-decreasing by key.
    checkpoints: Vec<(u64, u64)>,
}

impl Index {
    /// Loads a sidecar index. A trailing partial record from a crash is
    /// ignored. A corrupt key order is not repaired here; the writer's
    /// non-decreasing contract is assumed.
    pub fn open(path: &Path) -> Result<Index, ReadError> {
        let mut bytes = Vec::new();
        File::open(path)?.read_to_end(&mut bytes)?;
        check_header(&bytes)?;
        let mut checkpoints = Vec::new();
        let mut at = IDX_HEADER_LEN;
        while at + RECORD_LEN <= bytes.len() {
            let key = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
            let offset = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().expect("8 bytes"));
            checkpoints.push((key, offset));
            at += RECORD_LEN;
        }
        Ok(Index { checkpoints })
    }

    /// Read the last complete checkpoint without loading the sidecar into memory.
    pub fn last_offset(path: &Path) -> Result<u64, ReadError> {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();
        let mut header = [0; IDX_HEADER_LEN];
        file.read_exact(&mut header)?;
        check_header(&header)?;
        let count = length.saturating_sub(IDX_HEADER_LEN as u64) / RECORD_LEN as u64;
        if count == 0 {
            return Ok(HEADER_LEN);
        }
        let last_record = IDX_HEADER_LEN as u64 + (count - 1) * RECORD_LEN as u64;
        // The key is the first word. The segment offset is the second.
        let offset_at = last_record + size_of::<u64>() as u64;
        file.seek(SeekFrom::Start(offset_at))?;
        let mut offset = [0; 8];
        file.read_exact(&mut offset)?;
        Ok(u64::from_le_bytes(offset))
    }

    /// Segment byte offset to start reading from to reach frames at time
    /// `key`: the offset of the latest checkpoint whose key is `<= key`, or
    /// the first frame when none is. Reading from here and scanning forward
    /// reaches `key` without missing any frame at or before it.
    pub fn seek_offset(&self, key: u64) -> u64 {
        let after = self.checkpoints.partition_point(|(k, _)| *k <= key);
        if after == 0 {
            HEADER_LEN
        } else {
            self.checkpoints[after - 1].1
        }
    }

    pub fn len(&self) -> usize {
        self.checkpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checkpoints.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ttx-idx-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn write_index(path: &Path, points: &[(u64, u64)]) {
        let _ = fs::remove_file(path);
        let mut w = IndexWriter::create(path).unwrap();
        for &(k, o) in points {
            w.push(k, o).unwrap();
        }
        w.sync().unwrap();
    }

    #[test]
    fn seek_returns_the_latest_checkpoint_at_or_before_the_key() {
        let path = temp_path("seek.idx");
        write_index(&path, &[(10, 100), (20, 200), (30, 300)]);
        let idx = Index::open(&path).unwrap();
        assert_eq!(idx.len(), 3);
        assert!(!idx.is_empty());
        assert_eq!(
            idx.seek_offset(25),
            200,
            "between checkpoints picks the earlier"
        );
        assert_eq!(idx.seek_offset(20), 200, "exact key picks that checkpoint");
        assert_eq!(idx.seek_offset(30), 300);
        assert_eq!(idx.seek_offset(999), 300, "past the end picks the last");
    }

    #[test]
    fn an_index_nobody_synced_stays_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("active.idx");
        let mut writer = IndexWriter::create(&path).expect("create index");
        writer.push(1, 100).expect("checkpoint");
        drop(writer);
        assert_eq!(fs::read(&path).expect("index"), b"");
    }

    #[test]
    fn synced_length_covers_the_header_and_visible_checkpoints() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("active.idx");
        let mut writer = IndexWriter::create(&path).expect("create index");
        writer.sync().expect("sync header");
        assert_eq!(
            writer.synced_len().expect("header bytes"),
            IDX_HEADER_LEN as u64
        );
        writer.push(1, 100).expect("write checkpoint");
        writer.sync().expect("sync checkpoint");
        assert_eq!(
            writer.synced_len().expect("indexed bytes"),
            (IDX_HEADER_LEN + RECORD_LEN) as u64
        );
    }

    #[test]
    fn seek_before_the_first_checkpoint_starts_at_the_first_frame() {
        let path = temp_path("seek-early.idx");
        write_index(&path, &[(10, 100)]);
        let idx = Index::open(&path).unwrap();
        assert_eq!(idx.seek_offset(5), HEADER_LEN);
    }

    #[test]
    fn empty_index_always_seeks_to_the_first_frame() {
        let path = temp_path("empty.idx");
        write_index(&path, &[]);
        let idx = Index::open(&path).unwrap();
        assert!(idx.is_empty());
        assert_eq!(idx.seek_offset(1_000), HEADER_LEN);
        assert_eq!(Index::last_offset(&path).expect("empty index"), HEADER_LEN);
    }

    #[test]
    fn a_trailing_partial_record_from_a_crash_is_dropped() {
        let path = temp_path("partial.idx");
        write_index(&path, &[(10, 100), (20, 200)]);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&[1, 2, 3, 4, 5]); // half a record
        fs::write(&path, &bytes).unwrap();
        let idx = Index::open(&path).unwrap();
        assert_eq!(idx.len(), 2, "the partial record is ignored");
        assert_eq!(idx.seek_offset(25), 200);
        assert_eq!(Index::last_offset(&path).expect("complete tail"), 200);
    }

    #[test]
    fn foreign_sidecar_is_rejected_by_magic() {
        let path = temp_path("foreign.idx");
        fs::write(&path, b"not an index").unwrap();
        assert!(matches!(Index::open(&path), Err(ReadError::BadMagic)));
    }
}
