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
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::Path;

use ttx_id::Id;

use crate::{IndexWriter, Writer};

/// Rotate a segment once it reaches this many bytes.
const SEGMENT_BYTES: u64 = 64 << 20;
/// Record a seek checkpoint at least this often, by bytes written.
const CHECKPOINT_STRIDE: u64 = 1 << 20;

/// Creates the two fresh writers for each segment ID.
type SegmentOpener = Box<
    dyn FnMut(Id) -> io::Result<(Writer, IndexWriter)> + Send + Sync + UnwindSafe + RefUnwindSafe,
>;

/// Reports the durable data and index lengths for one segment.
type SyncObserver = Box<dyn FnMut(Id, u64, u64) + Send + Sync + UnwindSafe + RefUnwindSafe>;

pub struct Rotating {
    opener: SegmentOpener,
    synced: Option<SyncObserver>,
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
        let dir = dir.to_path_buf();
        Self::open_with(last_id, move |id| {
            fs::create_dir_all(&dir)?;
            let writer = Writer::create(&dir.join(format!("{id}.seg")), id)?;
            let index = IndexWriter::create(&dir.join(format!("{id}.idx")))?;
            Ok((writer, index))
        })
    }

    /// Start a log whose segment writers are obtained through `opener`.
    /// Pass the latest existing ID if the opener resumes an existing log.
    pub fn open_with(
        last_id: Option<Id>,
        opener: impl FnMut(Id) -> io::Result<(Writer, IndexWriter)>
        + Send
        + Sync
        + UnwindSafe
        + RefUnwindSafe
        + 'static,
    ) -> io::Result<Rotating> {
        let mut r = Rotating {
            opener: Box::new(opener),
            synced: None,
            open: None,
            last_id,
            last_checkpoint: 0,
            last_key: 0,
        };
        r.start()?;
        Ok(r)
    }

    /// Report durable data and index lengths after sync, including before rotation.
    pub fn on_sync(
        &mut self,
        synced: impl FnMut(Id, u64, u64) + Send + Sync + UnwindSafe + RefUnwindSafe + 'static,
    ) {
        self.synced = Some(Box::new(synced));
    }

    fn start(&mut self) -> io::Result<()> {
        let now = Id::now();
        let id = match self.last_id {
            Some(last) if now <= last => {
                let next = last
                    .as_u128()
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("segment ids exhausted"))?;
                Id::from_u128(next)
            }
            _ => now,
        };
        self.last_id = Some(id);
        self.open = Some((self.opener)(id)?);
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
        let result = writer.sync().and_then(|()| index.sync()).and_then(|()| {
            if let Some(report) = &mut self.synced {
                let id = self.last_id.expect("an open segment has an id");
                report(id, writer.position(), index.synced_len()?);
            }
            Ok(())
        });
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
    fn rotating_keeps_its_thread_and_unwind_traits() {
        fn require_traits<T: Send + Sync + UnwindSafe + RefUnwindSafe + Unpin>() {}
        require_traits::<Rotating>();
    }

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

    #[cfg(target_os = "linux")]
    #[test]
    fn anonymous_segments_stay_seekable_after_a_failed_rotation() {
        use std::fs::{File, OpenOptions};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::sync::{Arc, Mutex};

        let dir = tempfile::tempdir_in("/dev/shm").expect("spool tmpfs");
        let root = dir.path().to_owned();
        let leases = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&leases);
        let mut opens = 0;
        let mut log = Rotating::open_with(None, move |id| {
            opens += 1;
            if opens == 2 {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            let anonymous = || -> io::Result<File> {
                let file = OpenOptions::new()
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_TMPFILE)
                    .open(&root)?;
                assert_eq!(file.metadata()?.nlink(), 0);
                Ok(file)
            };
            let segment = anonymous()?;
            let index = anonymous()?;
            keep.lock()
                .expect("leases")
                .push((id, segment.try_clone()?, index.try_clone()?));
            Ok((
                Writer::from_file(segment, id)?,
                IndexWriter::from_file(index)?,
            ))
        })
        .expect("anonymous log");
        log.append(Some(4), b"before checkpoint").expect("prefix");
        log.last_checkpoint = 0;
        log.append(Some(5), b"first").expect("first");
        assert_eq!(
            log.rotate().expect_err("unavailable descriptor").kind(),
            io::ErrorKind::StorageFull
        );
        log.append(Some(7), b"after the failure").expect("retry");
        log.sync().expect("durable");
        assert!(
            fs::read_dir(dir.path())
                .expect("directory")
                .next()
                .is_none()
        );

        let leases = leases.lock().expect("leases");
        assert_eq!(leases.len(), 2);
        assert!(leases[0].0 < leases[1].0);
        for ((id, segment, index), (key, expected)) in leases
            .iter()
            .zip([(5, &b"first"[..]), (7, &b"after the failure"[..])])
        {
            let index =
                crate::Index::open(Path::new(&format!("/proc/self/fd/{}", index.as_raw_fd())))
                    .expect("anonymous seek index");
            let offset = index.seek_offset(key);
            if key == 5 {
                assert!(offset > crate::HEADER_LEN);
            }
            let mut reader = crate::Reader::open_at(
                Path::new(&format!("/proc/self/fd/{}", segment.as_raw_fd())),
                offset,
            )
            .expect("read anonymous segment");
            assert_eq!(reader.stream(), *id);
            assert_eq!(
                reader.next().expect("frame").expect("valid frame"),
                expected
            );
            assert!(reader.next().is_none());
        }
    }
}
