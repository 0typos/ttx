//! A stream's segments in one directory: each segment named by a fresh id,
//! with its seek index beside it, rotated by size.
//!
//! A failed write may leave a torn frame in the file, after which nothing
//! appended there could be read back, so the segment is abandoned and the
//! next append opens a fresh one (disk full, then space returns). Frames
//! still buffered when the write failed are lost with the torn one; the
//! caller learns only of the append that failed.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ttx_id::Id;

use crate::{IndexWriter, Writer};

/// Rotate a segment once it reaches this many bytes.
const SEGMENT_BYTES: u64 = 64 << 20;
/// Record a seek checkpoint at least this often, by bytes written.
const CHECKPOINT_STRIDE: u64 = 1 << 20;

pub struct Rotating {
    dir: PathBuf,
    /// `None` after a failed write or rotation: the next append starts a
    /// new segment.
    open: Option<(Writer, IndexWriter)>,
    last_checkpoint: u64,
    /// The current segment's id: the next one must sort after it, since
    /// readers order a stream's segments by name.
    last_id: Option<Id>,
    /// Highest checkpoint key so far; keys must not regress for the seek
    /// index's binary search, and callers' clocks can.
    last_key: u64,
}

impl Rotating {
    /// Start a new segment in `dir`, creating the directory if needed.
    pub fn open(dir: &Path) -> io::Result<Rotating> {
        // Seeded from the segments already there, so a restart after the
        // clock stepped back still sorts after them.
        let last_id = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .filter_map(|e| {
                let name = e.ok()?.file_name();
                let name = name.to_str()?;
                name.strip_suffix(".seg")
                    .or_else(|| name.strip_suffix(".expired"))?
                    .parse::<Id>()
                    .ok()
            })
            .max();
        let mut r = Rotating {
            dir: dir.to_path_buf(),
            open: None,
            last_id,
            last_checkpoint: 0,
            last_key: 0,
        };
        r.start()?;
        Ok(r)
    }

    fn start(&mut self) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let now = Id::now();
        let id = match self.last_id {
            Some(last) if now <= last => Id::from_u128(last.as_u128() + 1),
            _ => now,
        };
        self.last_id = Some(id);
        let writer = Writer::create(&self.dir.join(format!("{id}.seg")), id)?;
        let index = IndexWriter::create(&self.dir.join(format!("{id}.idx")))?;
        self.open = Some((writer, index));
        self.last_checkpoint = 0;
        Ok(())
    }

    /// Append one payload; `key` (wall-clock milliseconds) dates a seek
    /// checkpoint when one is due, `None` for a payload with no time. `Ok`
    /// means the payload is in a readable segment, though maybe not yet on
    /// disk; an error means it is not.
    pub fn append(&mut self, key: Option<u64>, payload: &[u8]) -> io::Result<()> {
        self.append_with(key, payload, |_, _| Ok(()))
    }

    /// Run `before` with the frame's position before writing the frame.
    pub fn append_with(
        &mut self,
        key: Option<u64>,
        payload: &[u8],
        before: impl FnOnce(Id, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.open.is_none() {
            self.start()?;
        }
        let segment = self.last_id.expect("open segment has an id");
        let offset = self.open.as_ref().expect("segment was opened").0.position();
        before(segment, offset)?;
        let result = self.write(key, payload);
        if let Err(error) = result {
            self.open = None;
            return Err(error);
        }
        let full = self
            .open
            .as_ref()
            .is_some_and(|(w, _)| w.position() >= SEGMENT_BYTES);
        if full {
            self.sync()?;
            self.open = None;
            // The payload is durable; the next append can retry the open.
            let _ = self.start();
        }
        Ok(())
    }

    fn write(&mut self, key: Option<u64>, payload: &[u8]) -> io::Result<()> {
        let Some((writer, index)) = self.open.as_mut() else {
            return Err(io::Error::other("no open segment"));
        };
        let position = writer.position();
        if let Some(key) = key
            && (self.last_checkpoint == 0 || position - self.last_checkpoint >= CHECKPOINT_STRIDE)
        {
            let key = key.max(self.last_key);
            index.push(key, position)?;
            self.last_checkpoint = position;
            self.last_key = key;
        }
        writer.append(payload)
    }

    /// No payload with a key written to the current segment yet (after a
    /// failed write there is none: the next append starts another).
    pub fn is_fresh(&self) -> bool {
        self.open.is_none() || self.last_checkpoint == 0
    }

    pub fn sync(&mut self) -> io::Result<()> {
        let Some((writer, index)) = self.open.as_mut() else {
            return Ok(());
        };
        let result = writer.sync().and_then(|()| index.sync());
        if result.is_err() {
            self.open = None;
        }
        result
    }

    /// Make the segment readable without syncing it or its seek index.
    pub fn flush(&mut self) -> io::Result<()> {
        let Some((writer, _)) = self.open.as_mut() else {
            return Ok(());
        };
        let result = writer.flush();
        if result.is_err() {
            self.open = None;
        }
        result
    }

    /// Close this segment and start the next.
    pub fn rotate(&mut self) -> io::Result<()> {
        self.sync()?;
        self.open = None;
        self.start()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_keys_never_regress() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut seg = Rotating::open(dir.path()).expect("open");
        seg.append(Some(5), b"a").expect("append");
        // Force a second checkpoint with an earlier key.
        seg.last_checkpoint = 0;
        seg.append(Some(2), b"b").expect("append");
        assert_eq!(seg.last_key, 5);
    }

    #[test]
    fn segments_of_one_stream_sort_in_the_order_they_were_opened() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut seg = Rotating::open(dir.path()).expect("open");
        let mut order = vec![seg.last_id.expect("id")];
        for _ in 0..50 {
            seg.rotate().expect("rotate");
            order.push(seg.last_id.expect("id"));
        }
        assert!(order.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn a_reopened_stream_sorts_after_its_existing_segments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let future = Id::from_parts(u64::MAX >> 20, 5);
        std::fs::write(dir.path().join(format!("{future}.seg")), b"").expect("write");
        let seg = Rotating::open(dir.path()).expect("open");
        assert!(seg.last_id.expect("id") > future);
    }
}
