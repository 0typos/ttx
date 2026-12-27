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
use std::ops::RangeInclusive;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ttx_id::Id;

use crate::tombstone::is_tombstoned;
use crate::{Gate, Handle, IndexWriter, Queue, Writer};

/// The canonical ID shared by a segment and its sidecars.
pub fn segment_id(path: &Path) -> Option<Id> {
    Id::parse_canonical(path.file_stem()?.to_str()?)
}

/// Parse a segment or inclusive `FIRST..LAST` selector.
pub fn parse_segment_selection(selector: &str) -> Option<RangeInclusive<Id>> {
    let (first, last) = selector.split_once("..").unwrap_or((selector, selector));
    let (first, last) = (Id::parse_canonical(first)?, Id::parse_canonical(last)?);
    (first <= last).then_some(first..=last)
}

/// Resolve a selected span in order. `None` means retention took raw in
/// that span. A missing endpoint or an unexpected file type is an error.
pub fn retained_segments(
    dir: &Path,
    selection: &RangeInclusive<Id>,
) -> io::Result<Option<Vec<PathBuf>>> {
    let first = dir.join(format!("{}.seg", selection.start()));
    let last = dir.join(format!("{}.seg", selection.end()));
    let in_range = |path: &Path, ext: &str| {
        path.extension().is_some_and(|e| e == ext)
            && segment_id(path).is_some_and(|id| selection.contains(&id))
    };
    let mut paths = if first == last {
        vec![first.clone()]
    } else {
        fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .filter(|entry| match entry {
                Ok(path) => in_range(path, "seg"),
                Err(_) => true,
            })
            .collect::<io::Result<Vec<_>>>()?
    };
    // Retention publishes the sidecar before unlinking raw. Check sidecars
    // after collecting raw so a concurrent expiry cannot silently omit a
    // segment from the selection.
    if first == last {
        if is_expired_file(&first.with_extension("expired"))? {
            return Ok(None);
        }
    } else {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if in_range(&path, "expired") && is_expired_file(&path)? {
                return Ok(None);
            }
        }
    }
    paths.sort_unstable();
    if paths.first() != Some(&first) || paths.last() != Some(&last) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "range endpoint is missing",
        ));
    }
    for path in &paths {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || (first != last && meta.len() == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "segment is unavailable",
            ));
        }
    }
    if is_tombstoned(dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "recording is deleted",
        ));
    }
    Ok(Some(paths))
}

/// Check a sidecar without following links.
fn is_expired_file(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid expiry marker",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Rotate a segment once it reaches this many bytes.
const SEGMENT_BYTES: u64 = 64 << 20;
/// Record a seek checkpoint at least this often, by bytes written.
const CHECKPOINT_STRIDE: u64 = 1 << 20;

/// Creates the two fresh writers for each segment ID.
type SegmentOpener = Box<
    dyn FnMut(Id) -> io::Result<(Writer, IndexWriter)> + Send + Sync + UnwindSafe + RefUnwindSafe,
>;

/// Where a log's segments come from.
enum Segments {
    /// Files in this directory, which is made if needed.
    In {
        dir: PathBuf,
        frame_room: usize,
    },

    Opened(SegmentOpener),
}

/// Reports the durable data and index lengths for one segment.
type SyncObserver = Box<dyn FnMut(Id, u64, u64) + Send + Sync + UnwindSafe + RefUnwindSafe>;

pub struct Rotating {
    segments: Segments,
    synced: Option<SyncObserver>,
    /// What writes them, where the caller does not wait for that: see [`Queue`]. With it, how
    /// many failures it had when this log last looked.
    queue: Option<(Arc<Queue>, u64)>,
    /// What each segment's writes to the kernel wait on: see [`Gate`].
    gate: Option<Gate>,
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

    /// Files of full segments that wait for [`hand_over`](Self::hand_over), where the caller
    /// syncs. `None` syncs a segment as it fills.
    full: Option<Vec<Handle>>,
}

impl Rotating {
    /// Start a new segment in `dir`, creating the directory if needed.
    pub fn open(dir: &Path) -> io::Result<Rotating> {
        Self::open_through(None, dir)
    }

    /// [`open`](Self::open) it, its segments made and written by `queue` if there is one.
    pub fn open_through(queue: Option<&Arc<Queue>>, dir: &Path) -> io::Result<Rotating> {
        Self::open_with_frame_room(queue, dir, 0)
    }

    /// Like [`open_through`](Self::open_through), with up to `extra` bytes of room
    /// to finish a frame before spilling. A successful append still leaves at most
    /// 8 KiB buffered. Each segment gets the same room, capped at one maximum frame.
    pub fn open_with_frame_room(
        queue: Option<&Arc<Queue>>,
        dir: &Path,
        extra: usize,
    ) -> io::Result<Rotating> {
        // Seeded from the segments already there, so a restart after the
        // clock stepped back still sorts after them, old-spelled ones (a directory never
        // migrated) too.
        // What waits is asked first: made in between, a segment is seen twice and not missed.
        let unmade = queue.map_or_else(Vec::new, |queue| queue.unmade(dir));
        let made = fs::read_dir(dir).into_iter().flatten();
        let made = made.filter_map(|entry| Some(entry.ok()?.path()));
        let last_id = unmade
            .into_iter()
            .chain(made)
            .filter_map(|path| {
                let stem = path.file_name()?.to_str()?;
                let stem = stem
                    .strip_suffix(".seg")
                    .or_else(|| stem.strip_suffix(".expired"))?;
                stem.parse::<Id>().ok().or_else(|| Id::from_legacy(stem))
            })
            .max();
        let segments = Segments::In {
            dir: dir.to_path_buf(),
            frame_room: extra,
        };
        Self::begin(segments, queue.cloned(), last_id)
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
        Self::begin(Segments::Opened(Box::new(opener)), None, last_id)
    }

    fn begin(
        segments: Segments,
        queue: Option<Arc<Queue>>,
        last_id: Option<Id>,
    ) -> io::Result<Rotating> {
        let mut r = Rotating {
            segments,
            synced: None,
            queue: queue.map(|queue| (Arc::clone(&queue), queue.epoch())),
            gate: None,
            open: None,
            last_id,
            last_checkpoint: 0,
            last_key: 0,
            full: None,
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

    /// Put this stream's segment writes behind `gate`, the open one's and every later one's.
    pub fn set_gate(&mut self, gate: Gate) {
        if let Some((writer, _)) = self.open.as_mut() {
            writer.set_gate(Arc::clone(&gate));
        }
        self.gate = Some(gate);
    }

    /// Write through `queue` from here on.
    pub fn set_queue(&mut self, queue: &Arc<Queue>) {
        if let Some((writer, index)) = self.open.as_mut() {
            writer.file.get_mut().set_queue(queue);
            index.set_queue(queue);
        }
        self.queue = Some((Arc::clone(queue), queue.epoch()));
    }

    /// Let go of the segments that a write queued before may be missing from.
    fn drop_cut(&mut self) {
        let Some((queue, seen)) = &mut self.queue else {
            return;
        };
        let epoch = queue.epoch();
        if std::mem::replace(seen, epoch) != epoch {
            self.open = None;
            self.full.iter_mut().for_each(Vec::clear);
        }
    }

    /// Never sync on its own: the caller takes what is to be synced, full segments too, with
    /// [`hand_over`](Self::hand_over).
    pub fn leave_syncs(&mut self) {
        self.full.get_or_insert_default();
    }

    fn start(&mut self) -> io::Result<()> {
        let now = Id::try_now()?;
        let id = match self.last_id {
            // A millisecond past the last keeps the v7 bits and sorts after it,
            // whether the last was v7 or an older id.
            Some(last) if now <= last => {
                Some(Id::from_parts(last.unix_millis() + 1, now.as_u128()))
                    .filter(|next| *next > last)
                    .ok_or_else(|| io::Error::other("segment ids exhausted"))?
            }
            _ => now,
        };
        self.last_id = Some(id);
        let (mut writer, index) = match &mut self.segments {
            Segments::In { dir, frame_room } => {
                fs::create_dir_all(&*dir)?;
                let queue = self.queue.as_ref().map(|(queue, _)| queue);
                let segment = dir.join(format!("{id}.seg"));
                let writer = Writer::create_through(queue, &segment, id, *frame_room)?;
                let index = IndexWriter::create_through(queue, &segment.with_extension("idx"))?;
                (writer, index)
            }
            Segments::Opened(opener) => opener(id)?,
        };
        if let Some(gate) = &self.gate {
            writer.set_gate(Arc::clone(gate));
        }
        self.open = Some((writer, index));
        self.last_checkpoint = 0;
        Ok(())
    }

    /// Append one payload. When a checkpoint is due, `key` supplies its
    /// wall-clock time in milliseconds. `None` skips the checkpoint.
    /// After success, use [`flush`](Self::flush) for visibility and
    /// [`sync`](Self::sync) for durability. Sync during rotation can fail
    /// after writing the frame.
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
        self.drop_cut();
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
        let (writer, _) = self.open.as_mut().expect("appended to an open segment");

        // Spill the crossing frame together with the earlier ones, through the same gate.
        if writer.file.buffer().len() > crate::BUFFER_BYTES
            && let Err(error) = writer.flush()
        {
            // The whole failed frame can be in the buffer. BufWriter's drop would retry
            // the write and could make a frame we report as failed readable after all.
            let (writer, _) = self.open.take().expect("appended to an open segment");
            drop(writer.file.into_parts());
            return Err(error);
        }
        if writer.position() >= SEGMENT_BYTES {
            if let Some(mut files) = self.full.take() {
                let handed = self.hand_over_open(&mut files);
                self.full = Some(files);
                handed?;
            } else {
                self.sync()?;
            }
            self.open = None;
            // The payload is kept; the next append can retry the open.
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
        self.drop_cut();
        // All that was queued before is with the kernel then: the full ones too.
        if let Some((queue, _)) = &self.queue {
            queue.settle(queue.mark())?;
        }
        let mut waiting = Ok(());
        for full in self.full.iter_mut().flat_map(std::mem::take) {
            waiting = waiting.and(full.sync_data());
        }
        if waiting.is_err() {
            self.open = None;
            return waiting;
        }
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
        self.drop_cut();
        let Some((writer, _)) = self.open.as_mut() else {
            return Ok(());
        };
        let result = writer.flush();
        if result.is_err() {
            self.open = None;
        }
        result
    }

    /// The segment being written and how long it is, with what is still buffered.
    pub fn position(&self) -> Option<(Id, u64)> {
        let (writer, _) = self.open.as_ref()?;
        self.last_id.zip(Some(writer.position()))
    }

    /// Flush the segment and its seek index, and add to `files` each file that has something to
    /// put on disk. The caller syncs them, and [`abandon`](Self::abandon)s the segment if that
    /// fails.
    pub fn hand_over(&mut self, files: &mut Vec<Handle>) -> io::Result<()> {
        self.drop_cut();
        if let Some(full) = &mut self.full {
            files.append(full);
        }
        self.hand_over_open(files)
    }

    fn hand_over_open(&mut self, files: &mut Vec<Handle>) -> io::Result<()> {
        let Some((writer, index)) = self.open.as_mut() else {
            return Ok(());
        };
        let result = writer.hand_over().and_then(|segment| {
            files.extend(segment);
            files.extend(index.hand_over()?);
            Ok(())
        });
        if result.is_err() {
            self.open = None;
        }
        result
    }

    /// Append no more to this segment, whose end the disk may not hold: the next append starts
    /// another.
    pub fn abandon(&mut self) {
        self.open = None;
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
    fn segment_selectors_require_canonical_ordered_bounds() {
        let first = Id::from_u128(1);
        let last = Id::from_u128(2);
        assert_eq!(
            parse_segment_selection(&first.to_string()),
            Some(first..=first)
        );
        assert_eq!(
            parse_segment_selection(&format!("{first}..{last}")),
            Some(first..=last)
        );
        assert!(parse_segment_selection(&format!("{last}..{first}")).is_none());
        assert!(parse_segment_selection(&format!("{first}..{last}..{last}")).is_none());
    }

    #[test]
    fn retained_span_is_ordered_and_reports_expiry_in_the_middle() {
        let dir = tempfile::tempdir().expect("segment directory");
        let [first, middle, last] = [1, 2, 3].map(Id::from_u128);
        let segment = |id| dir.path().join(format!("{id}.seg"));
        for id in [last, first, middle] {
            fs::write(segment(id), b"recording").expect("raw segment");
        }
        let selection = first..=last;
        assert_eq!(
            retained_segments(dir.path(), &selection).expect("retained span"),
            Some([first, middle, last].map(segment).to_vec())
        );
        fs::write(segment(middle).with_extension("expired"), b"").expect("expiry marker");
        fs::remove_file(segment(middle)).expect("expire middle segment");
        assert_eq!(
            retained_segments(dir.path(), &selection).expect("expired span"),
            None
        );
    }

    #[test]
    fn retained_range_requires_both_endpoints_and_nonempty_segments() {
        let dir = tempfile::tempdir().expect("segment directory");
        let [first, last] = [1, 2].map(Id::from_u128);
        let first_path = dir.path().join(format!("{first}.seg"));
        fs::write(dir.path().join(format!("{last}.seg")), b"last").expect("last segment");
        let span = first..=last;
        assert_eq!(
            retained_segments(dir.path(), &span)
                .expect_err("missing first")
                .kind(),
            io::ErrorKind::NotFound
        );
        fs::write(&first_path, b"").expect("empty first segment");
        assert_eq!(
            retained_segments(dir.path(), &span)
                .expect_err("empty segment")
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            retained_segments(dir.path(), &(first..=first)).expect("single live segment"),
            Some(vec![first_path])
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_expiry_path_preserves_the_metadata_error() {
        let file = tempfile::NamedTempFile::new().expect("regular file");
        let error = is_expired_file(&file.path().join("marker")).expect_err("path through file");
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
    }

    #[cfg(unix)]
    #[test]
    fn retained_span_rejects_a_symbolic_link_for_data_or_expiry() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("segment directory");
        let id = Id::from_u128(1);
        let raw = dir.path().join(format!("{id}.seg"));
        let foreign = dir.path().join("other");
        fs::write(&foreign, b"foreign records").expect("write target");
        let selection = id..=id;
        symlink(&foreign, &raw).expect("raw link");
        assert_eq!(
            retained_segments(dir.path(), &selection)
                .expect_err("reject linked data")
                .kind(),
            io::ErrorKind::InvalidData
        );

        fs::remove_file(&raw).expect("remove raw link");
        fs::write(&raw, b"recording").expect("write segment");
        symlink(&foreign, raw.with_extension("expired")).expect("expiry link");
        assert_eq!(
            retained_segments(dir.path(), &selection)
                .expect_err("reject linked expiry")
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_refused_spill_abandons_the_segment_and_keeps_the_gate_on_its_successor() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().expect("segment directory");
        let mut log = Rotating::open_with_frame_room(None, dir.path(), 256).expect("open");
        let first = log.position().unwrap().0;
        let path = |id: Id| dir.path().join(format!("{id}.seg"));
        let refuse = Arc::new(AtomicBool::new(true));
        let gate = Arc::clone(&refuse);
        log.set_gate(Arc::new(move || {
            // A retry by BufWriter's destructor would succeed.
            if gate.swap(false, Ordering::Relaxed) {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }));
        let payload = [1; 4096];
        log.append(Some(1), &payload).expect("buffered");
        let error = log.append(Some(2), &payload).expect_err("spill refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::metadata(path(first)).unwrap().len(), 0);
        assert_eq!(log.position(), None);

        log.append(Some(3), &payload).expect("new segment");
        log.append(Some(4), &payload).expect("spill both");
        let (second, end) = log.position().unwrap();
        assert!(second > first);
        assert_eq!(fs::metadata(path(second)).unwrap().len(), end);
        log.rotate().expect("rotate");
        let third = log.position().unwrap().0;
        refuse.store(true, Ordering::Relaxed);
        log.append(Some(5), &payload)
            .expect("buffered after rotation");
        assert!(log.append(Some(6), &payload).is_err());
        assert_eq!(fs::metadata(path(third)).unwrap().len(), 0);
    }

    #[test]
    fn refused_prewrite_keeps_the_position_for_the_next_append() {
        let dir = tempfile::tempdir().expect("segment directory");
        let mut log = Rotating::open(dir.path()).expect("open");
        let segment = log.last_id.expect("open segment");
        assert!(log.is_fresh());
        let refusal = log
            .append_with(Some(1), b"refused", |id, offset| {
                assert_eq!(id, segment);
                assert_eq!(offset, crate::HEADER_LEN);
                Err(io::ErrorKind::PermissionDenied.into())
            })
            .expect_err("refuse a write");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert!(log.is_fresh());
        log.append_with(Some(2), b"kept", |id, offset| {
            assert_eq!(id, segment);
            assert_eq!(offset, crate::HEADER_LEN);
            Ok(())
        })
        .expect("keep the next frame");
        assert!(!log.is_fresh());
        log.flush().expect("make frame readable");
        let frames = crate::Reader::open(&dir.path().join(format!("{segment}.seg")))
            .expect("segment")
            .collect::<Result<Vec<_>, _>>()
            .expect("frames");
        assert_eq!(frames, [b"kept"]);
    }

    #[test]
    fn rotation_reports_both_synced_lengths_before_opening_the_successor() {
        use std::sync::{Arc, Mutex};

        let dir = tempfile::tempdir().expect("segment directory");
        let reports = Arc::new(Mutex::new(Vec::new()));
        let mut log = Rotating::open(dir.path()).expect("open");
        let first = log.last_id.expect("first segment");
        let observe = Arc::clone(&reports);
        let path = dir.path().to_owned();
        log.on_sync(move |id, data_len, index_len| {
            for (ext, len) in [("seg", data_len), ("idx", index_len)] {
                let file = fs::metadata(path.join(format!("{id}.{ext}"))).expect("synced file");
                assert_eq!(file.len(), len);
            }
            let index = crate::Index::open(&path.join(format!("{id}.idx"))).expect("synced index");
            assert_eq!(index.len(), 1);
            assert_eq!(index.seek_offset(1), crate::HEADER_LEN);
            assert_eq!(fs::read_dir(&path).expect("files").count(), 2);
            observe.lock().expect("reports").push(id);
        });
        log.append(Some(1), b"payload").expect("append");
        log.rotate().expect("rotate");
        assert_eq!(*reports.lock().expect("reports"), [first]);
        assert!(log.is_fresh());
    }

    #[test]
    fn a_handed_over_segment_is_whole_and_handed_over_once() {
        let dir = tempfile::tempdir().expect("segment directory");
        let mut log = Rotating::open(dir.path()).expect("open");
        let segment = log.last_id.expect("open segment");
        log.append(Some(1), b"payload").expect("append");
        let mut files = Vec::new();
        log.hand_over(&mut files).expect("hand over");
        assert_eq!(files.len(), 2, "the segment and its seek index");
        let index = crate::Index::open(&dir.path().join(format!("{segment}.idx"))).expect("index");
        assert_eq!(index.len(), 1, "the seek index was flushed");
        log.hand_over(&mut files).expect("nothing new");
        assert_eq!(files.len(), 2);
        // No checkpoint is due: the seek index has nothing new.
        log.append(Some(2), b"more").expect("append");
        log.hand_over(&mut files).expect("hand over");
        assert_eq!(files.len(), 3);
    }

    #[test]
    fn a_full_segment_waits_for_the_caller_who_syncs() {
        let dir = tempfile::tempdir().expect("segment directory");
        let mut log = Rotating::open(dir.path()).expect("open");
        log.leave_syncs();
        let first = log.last_id.expect("first segment");
        let frame = vec![0; crate::MAX_FRAME_LEN as usize];
        while log.last_id == Some(first) {
            log.append(Some(1), &frame).expect("append");
        }
        let raw = fs::metadata(dir.path().join(format!("{first}.seg"))).expect("full segment");
        assert!(raw.len() >= SEGMENT_BYTES, "flushed before it was left");
        let mut files = Vec::new();
        log.hand_over(&mut files).expect("hand over");
        assert_eq!(files.len(), 4, "both segments and their seek indexes");
        files.clear();
        log.hand_over(&mut files).expect("nothing new");
        assert!(files.is_empty());

        let second = log.last_id;
        while log.last_id == second {
            log.append(Some(1), &frame).expect("append");
        }
        log.sync().expect("sync");
        log.hand_over(&mut files).expect("nothing new");
        assert!(
            files.is_empty(),
            "the caller's own sync takes a full one too"
        );
    }

    #[test]
    fn an_abandoned_segment_is_not_appended_to() {
        let dir = tempfile::tempdir().expect("segment directory");
        let mut log = Rotating::open(dir.path()).expect("open");
        let first = log.last_id.expect("first segment");
        log.append(Some(1), b"kept").expect("append");
        log.flush().expect("flush");
        log.abandon();
        log.append(Some(2), b"next").expect("append");
        assert_ne!(log.last_id, Some(first));
        let frames = crate::Reader::open(&dir.path().join(format!("{first}.seg")))
            .expect("segment")
            .collect::<Result<Vec<_>, _>>()
            .expect("frames");
        assert_eq!(frames, [b"kept"]);
    }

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
    fn checkpoints_are_written_at_the_byte_stride() {
        let dir = tempfile::tempdir().expect("segment directory");
        let mut log = Rotating::open(dir.path()).expect("open");
        let segment = log.last_id.expect("open segment");
        // The first two complete frames occupy exactly one stride.
        let first_len = CHECKPOINT_STRIDE as usize - 2 * crate::FRAME_PREFIX_LEN - 1;
        log.append(Some(1), &vec![0; first_len])
            .expect("first frame");
        log.append(Some(2), b"x").expect("just below the stride");
        log.append(Some(3), b"y").expect("at the stride");
        log.sync().expect("sync");
        let index = crate::Index::open(&dir.path().join(format!("{segment}.idx"))).expect("index");
        assert_eq!(index.len(), 2);
        assert_eq!(index.seek_offset(2), crate::HEADER_LEN);
        assert_eq!(index.seek_offset(3), crate::HEADER_LEN + CHECKPOINT_STRIDE);
    }

    #[test]
    fn the_current_clock_is_used_when_it_is_ahead_of_the_last_segment() {
        let dir = tempfile::tempdir().expect("segment directory");
        let old = Id::from_u128(1);
        fs::write(dir.path().join(format!("{old}.seg")), b"").expect("old segment");
        let log = Rotating::open(dir.path()).expect("open");
        let next_after_old = Id::from_u128(old.as_u128() + 1);
        assert!(log.last_id.expect("open segment") > next_after_old);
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

    #[test]
    fn a_clock_behind_still_gives_a_later_v7_id() {
        let future_ms = u64::MAX >> 20;
        // A pre-UUID id whose version digit is above 7, and a v7 one.
        let legacy = Id::from_u128((u128::from(future_ms) << 80) | (0xf << 76) | u128::MAX >> 52);
        let v7 = Id::from_parts(future_ms, u128::MAX);
        for last in [legacy, v7] {
            let dir = tempfile::tempdir().expect("tempdir");
            fs::write(dir.path().join(format!("{last}.seg")), b"").expect("write");
            let next = Rotating::open(dir.path())
                .expect("open")
                .last_id
                .expect("id");
            assert!(next > last, "{next} after {last}");
            assert_eq!((next.as_u128() >> 76) & 0xf, 7, "v7");
        }
    }

    #[test]
    fn a_reopened_stream_sorts_after_its_old_spelled_segments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let future = Id::from_parts(u64::MAX >> 20, 5);
        let legacy = future.to_legacy();
        std::fs::write(dir.path().join(format!("{legacy}.seg")), b"").expect("write");
        let seg = Rotating::open(dir.path()).expect("open");
        assert!(seg.last_id.expect("id") > future);
    }

    #[test]
    fn ids_at_the_end_of_time_are_exhausted() {
        let last = Id::from_u128(u128::MAX);
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join(format!("{last}.seg")), b"").expect("write");
        assert!(Rotating::open(dir.path()).is_err());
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
