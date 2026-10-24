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
    /// Highest checkpoint key so far; keys must not regress for the seek
    /// index's binary search, and callers' clocks can.
    last_key: u64,
}

impl Rotating {
    /// Start a new segment in `dir`, creating the directory if needed.
    pub fn open(dir: &Path) -> io::Result<Rotating> {
        let mut r = Rotating {
            dir: dir.to_path_buf(),
            open: None,
            last_checkpoint: 0,
            last_key: 0,
        };
        r.start()?;
        Ok(r)
    }

    fn start(&mut self) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let id = Id::now();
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
        if self.open.is_none() {
            self.start()?;
        }
        let result = self.write(key, payload);
        if result.is_err() {
            self.open = None;
            return result;
        }
        let full = self
            .open
            .as_ref()
            .is_some_and(|(w, _)| w.position() >= SEGMENT_BYTES);
        if full && self.rotate().is_err() {
            // The payload is written; the next append retries the open.
            self.open = None;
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

    /// No payload with a key written to the current segment yet.
    pub fn is_fresh(&self) -> bool {
        self.last_checkpoint == 0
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
}
