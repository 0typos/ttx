//! Sealing finished segments (P86): each is rewritten once as zstd blocks, the same
//! bytes at the same offsets, so the store is small on any filesystem.
//!
//! Compressing is done outside the lock retention and delete hold, and a sealed file
//! takes its segment's place under it: an expiry or a delete between the two would
//! otherwise have its bytes put back.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ttx_id::Id;
use ttx_log::{Sealing, tombstone};

use super::{QuietRuns, protect_newest};

/// Segment bytes compressed in one pass: about eight seconds of one core at the level
/// a segment is sealed at, beside capture.
const BUDGET: u64 = 64 << 20;

/// Where sealed files are written before they take a segment's place: inside the
/// store, so on its filesystem, and emptied at start.
const SCRATCH: &str = "sealing";

/// The segments already sealed or found not worth it, and the scratch directory.
pub(super) struct Compressor {
    scratch: PathBuf,
    /// Not looked at again: sealed, or left as it lies. Held to what the store has.
    settled: HashSet<PathBuf>,
    /// Why the last pass stopped short, for the loop to say once a pass.
    pub failed: Option<String>,
}

/// Remove the scratch directory with what a crash left in it. At every start, the
/// setting on or off: a compressed copy there is reached by no expiry and no delete.
pub(super) fn clear(data: &Path) -> io::Result<()> {
    match fs::remove_dir_all(data.join(SCRATCH)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// What one pass put in place.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Sealed {
    pub segments: usize,
    pub before: u64,
    pub after: u64,
}

impl Compressor {
    /// Start with an empty scratch directory.
    pub(super) fn new(data: &Path) -> io::Result<Compressor> {
        clear(data)?;
        let scratch = data.join(SCRATCH);
        fs::DirBuilder::new().mode(0o700).create(&scratch)?;
        Ok(Compressor {
            scratch,
            settled: HashSet::new(),
            failed: None,
        })
    }

    /// Compress segments that can no longer grow, up to the pass's budget. Nothing in
    /// the store changes: that is [`commit`](Self::commit), under the lock.
    pub(super) fn prepare(
        &mut self,
        data: &Path,
        open: &Mutex<HashSet<Id>>,
        quiet: &QuietRuns,
    ) -> Vec<Sealing> {
        // A reset takes the directory with the rest of the store.
        let _ = fs::DirBuilder::new().mode(0o700).create(&self.scratch);
        self.failed = None;
        let mut settled = HashSet::new();
        let mut prepared = Vec::new();
        let mut left = BUDGET;
        let raw = raw_dirs(data).into_iter().flat_map(|dir| {
            // A cache hit can only skip work. Any segment still needing
            // compression goes through all normal checks before sealing.
            if let Some(seg) = quiet.unchanged(&dir)
                && seg.iter().all(|s| self.settled.contains(s))
            {
                return seg.to_vec();
            }
            finished(&dir, data, open)
        });
        let text = data.join("text");
        for segment in raw.chain(super::text_segments(data).flatten()) {
            if self.settled.contains(&segment) {
                settled.insert(segment);
                continue;
            }
            if left == 0 {
                continue;
            }
            // Avoid taking a lease on every settled log every minute.
            // Commit checks both the path and the writer again.
            if segment.starts_with(&text)
                && (!tombstone::no_links(data, &segment)
                    || tombstone::expired_marker(&segment).exists()
                    || !ttx_log::unwritten(&segment))
            {
                continue;
            }
            match Sealing::prepare(&segment, &self.scratch) {
                Ok(Some(sealing)) => {
                    left = left.saturating_sub(sealing.len());
                    prepared.push(sealing);
                }
                Ok(None) => {
                    settled.insert(segment);
                }
                // Gone meanwhile, or a name still in the scratch directory: next pass.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
                    ) => {}
                // A full or read-only disk fails every one after its compressing:
                // the pass ends here, and eviction is not kept waiting.
                Err(e) => {
                    self.failed = Some(format!("{}: {e}", segment.display()));
                    left = 0;
                }
            }
        }
        self.settled = settled;
        prepared
    }

    /// Put each sealed file in its segment's place. Only under the lock retention and
    /// delete hold, and only where the segment has not been expired or deleted and
    /// still cannot grow.
    pub(super) fn commit(
        &mut self,
        prepared: Vec<Sealing>,
        data: &Path,
        open: &Mutex<HashSet<Id>>,
    ) -> Sealed {
        let mut sealed = Sealed::default();
        let mut dir_finished: HashMap<PathBuf, HashSet<PathBuf>> = HashMap::new();
        let text_root = data.join("text");
        for sealing in prepared {
            let segment = sealing.target().to_owned();
            let still = segment.parent().is_some_and(|dir| {
                dir_finished
                    .entry(dir.to_path_buf())
                    .or_insert_with(|| finished(dir, data, open).into_iter().collect())
                    .contains(&segment)
            });
            let (before, after) = (sealing.len(), sealing.sealed_len);
            if !still {
                continue;
            }
            let text = segment.starts_with(&text_root);
            let placed = if text {
                sealing.commit_unwritten()
            } else {
                sealing.commit()
            };
            match placed {
                Ok(true) => {
                    sealed.segments += 1;
                    sealed.before += before;
                    sealed.after += after;
                    self.settled.insert(segment);
                }
                Ok(false) => {}
                // Another filesystem under the store, or one with no leases, say: said
                // once, and not compressed again each pass until the next start.
                Err(e) => {
                    self.failed = Some(format!("{}: {e}", segment.display()));
                    self.settled.insert(segment);
                }
            }
        }
        sealed
    }
}

/// The directories whose segments are sealed: a terminal's, a run's, a boot's host log,
/// which the daemon alone writes. Owned spools still grow by byte append.
fn raw_dirs(data: &Path) -> Vec<PathBuf> {
    let children = |dir: PathBuf| {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path())
    };
    let mut dirs: Vec<PathBuf> = children(data.join("terminals"))
        .chain(children(data.join("host")))
        .chain(children(data.join("runs")).flat_map(children))
        .collect();
    dirs.sort();
    dirs
}

/// The segments of `dir` nothing will write to again: every one but the newest, and
/// the newest where retention's own rule says it cannot grow. In the text log, whose
/// writer is the indexer, every one nothing holds open for writing: a log opened again
/// starts a new segment. None of a deleted recording, and none that has expired.
fn finished(dir: &Path, data: &Path, open: &Mutex<HashSet<Id>>) -> Vec<PathBuf> {
    // The indexer can write the text log's directories: no link is followed out of them.
    // A tombstone and its ledger are the recording's, beside the raw: under `text/` the
    // ledger's name is the indexer's to make, and is not read.
    let text = dir.starts_with(data.join("text"));
    let left = match text {
        true => !tombstone::no_links(data, dir),
        false => tombstone::is_tombstoned(dir),
    };
    if left {
        return Vec::new();
    }
    let mut segments: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .collect();
    segments.sort();
    if text {
        segments.retain(|segment| ttx_log::unwritten(segment));
    } else if protect_newest(dir, &data.join("terminals"), open) {
        segments.pop();
    }
    segments.retain(|segment| !tombstone::expired_marker(segment).exists());
    segments
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_log::{Reader, Rotating};

    /// A run directory of one segment, closed or not, and the frames written to it.
    fn run(data: &Path, name: &str, closed: bool) -> (PathBuf, Vec<Vec<u8>>) {
        let dir = data.join("runs/1000").join(name);
        fs::create_dir_all(&dir).expect("dir");
        let mut log = Rotating::open(&dir).expect("open");
        let frames: Vec<Vec<u8>> = (0..300)
            .map(|n| format!("frame {n} of {name}: {}", "output ".repeat(n % 40)).into_bytes())
            .collect();
        for frame in &frames {
            log.append(None, frame).expect("append");
        }
        log.sync().expect("sync");
        drop(log);
        if closed {
            fs::write(dir.join(crate::runs::CLOSED), b"").expect("close");
        }
        (dir, frames)
    }

    fn segment(dir: &Path) -> PathBuf {
        finished(dir, Path::new("/nowhere"), &Mutex::default())
            .pop()
            .or_else(|| {
                fs::read_dir(dir)
                    .expect("list")
                    .flatten()
                    .map(|entry| entry.path())
                    .find(|path| path.extension().is_some_and(|ext| ext == "seg"))
            })
            .expect("a segment")
    }

    fn frames(segment: &Path) -> Vec<Vec<u8>> {
        Reader::open(segment)
            .expect("open")
            .collect::<Result<_, _>>()
            .expect("frames")
    }

    #[test]
    fn a_closed_run_is_sealed_and_reads_the_same_and_an_open_one_is_left() {
        let data = tempfile::tempdir().expect("data");
        let open = Mutex::default();
        let (closed, written) = run(data.path(), "closed", true);
        let (running, _) = run(data.path(), "running", false);
        let (closed, running) = (segment(&closed), segment(&running));
        let sizes = |p: &Path| fs::metadata(p).expect("meta").len();
        let (before, untouched) = (sizes(&closed), sizes(&running));

        let mut compressor = Compressor::new(data.path()).expect("compressor");
        let prepared = compressor.prepare(data.path(), &open, &QuietRuns::default());
        assert_eq!(prepared.len(), 1);
        assert_eq!(sizes(&closed), before, "nothing in place before the commit");
        let sealed = compressor.commit(prepared, data.path(), &open);

        assert_eq!((sealed.segments, sealed.before), (1, before));
        assert_eq!(sizes(&closed), sealed.after);
        assert!(sealed.after < before);
        assert_eq!(frames(&closed), written);
        assert_eq!(sizes(&running), untouched);
        assert!(
            compressor
                .prepare(data.path(), &open, &QuietRuns::default())
                .is_empty(),
            "sealed once"
        );
    }

    #[test]
    fn a_segment_expired_or_deleted_before_the_commit_is_not_put_back() {
        let data = tempfile::tempdir().expect("data");
        let open = Mutex::default();
        let (expired, _) = run(data.path(), "expired", true);
        let (deleted, _) = run(data.path(), "deleted", true);
        let (expired_seg, deleted_seg) = (segment(&expired), segment(&deleted));

        let mut compressor = Compressor::new(data.path()).expect("compressor");
        let prepared = compressor.prepare(data.path(), &open, &QuietRuns::default());
        assert_eq!(prepared.len(), 2);

        // An expiry has written its marker and not yet unlinked; a delete has marked.
        fs::write(tombstone::expired_marker(&expired_seg), b"").expect("marker");
        tombstone::mark(&deleted, "deleted").expect("tombstone");
        let kept = [&expired_seg, &deleted_seg].map(|seg| fs::read(seg).expect("read"));

        let sealed = compressor.commit(prepared, data.path(), &open);
        assert_eq!(sealed, Sealed::default());
        assert_eq!(fs::read(&expired_seg).expect("read"), kept[0]);
        assert_eq!(fs::read(&deleted_seg).expect("read"), kept[1]);
        assert_eq!(
            fs::read_dir(data.path().join(SCRATCH))
                .expect("list")
                .count(),
            0
        );
    }

    /// A directory of two segments under `parent`, and their paths, older first.
    fn two_segments(parent: &Path, name: &str) -> Vec<PathBuf> {
        let dir = parent.join(name);
        fs::create_dir_all(&dir).expect("dir");
        for _ in 0..2 {
            let mut log = Rotating::open(&dir).expect("open");
            for n in 0..300 {
                let frame = format!("frame {n}: {}", "output ".repeat(n % 40));
                log.append(None, frame.as_bytes()).expect("append");
            }
            log.sync().expect("sync");
        }
        let mut segments: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("list")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
            .collect();
        segments.sort();
        segments
    }

    #[test]
    fn the_newest_segment_is_left_where_it_may_grow_and_sealed_where_it_cannot() {
        let data = tempfile::tempdir().expect("data");
        let (live, ended) = (Id::now(), Id::now());
        let terminals = data.path().join("terminals");
        let live_segments = two_segments(&terminals, &live.to_string());
        let ended_segments = two_segments(&terminals, &ended.to_string());
        let host = two_segments(&data.path().join("host"), "boot");
        let open = Mutex::new(HashSet::from([live]));

        let mut compressor = Compressor::new(data.path()).expect("compressor");
        let prepared = compressor.prepare(data.path(), &open, &QuietRuns::default());
        compressor.commit(prepared, data.path(), &open);
        assert_eq!(compressor.failed, None);

        let sealed = |path: &PathBuf| {
            ttx_log::logical_len(path).expect("length") != fs::metadata(path).expect("meta").len()
        };
        assert_eq!(
            live_segments.iter().map(sealed).collect::<Vec<_>>(),
            [true, false]
        );
        assert_eq!(
            ended_segments.iter().map(sealed).collect::<Vec<_>>(),
            [true, true]
        );
        assert_eq!(host.iter().map(sealed).collect::<Vec<_>>(), [true, false]);
    }

    #[test]
    fn the_text_log_is_sealed_but_for_a_segment_its_writer_holds() {
        let data = tempfile::tempdir().expect("data");
        let open = Mutex::default();
        let segments = two_segments(&data.path().join("text/runs/1000"), "run");
        let sealed = |path: &PathBuf| {
            ttx_log::logical_len(path).expect("length") != fs::metadata(path).expect("meta").len()
        };
        let mut compressor = Compressor::new(data.path()).expect("compressor");
        let mut pass = || {
            let prepared = compressor.prepare(data.path(), &open, &QuietRuns::default());
            compressor.commit(prepared, data.path(), &open);
            segments.iter().map(sealed).collect::<Vec<_>>()
        };

        // A pipe where a ledger of removals would be read: never opened.
        let pipe = data.path().join("text/runs/1000/removals");
        let name = std::ffi::CString::new(pipe.to_str().expect("utf-8")).expect("name");
        // SAFETY: mkfifo with a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        let writer = fs::File::options()
            .append(true)
            .open(&segments[1])
            .expect("writer");
        assert_eq!(pass(), [true, false]);
        drop(writer);
        assert_eq!(pass(), [true, true]);
    }

    #[test]
    fn a_pass_that_cannot_write_stops_at_the_first_segment_and_says_why() {
        let data = tempfile::tempdir().expect("data");
        let open = Mutex::default();
        run(data.path(), "a", true);
        run(data.path(), "b", true);
        let mut compressor = Compressor::new(data.path()).expect("compressor");

        // A file where the scratch directory should be: nothing can be written in it.
        fs::remove_dir(data.path().join(SCRATCH)).expect("remove");
        fs::write(data.path().join(SCRATCH), b"").expect("block");
        assert!(
            compressor
                .prepare(data.path(), &open, &QuietRuns::default())
                .is_empty()
        );
        assert!(compressor.failed.is_some());
        assert!(
            compressor.settled.is_empty(),
            "tried again once it can write"
        );
    }

    #[test]
    fn what_a_crash_left_in_the_scratch_directory_goes_at_start() {
        let data = tempfile::tempdir().expect("data");
        let scratch = data.path().join(SCRATCH);
        fs::create_dir_all(&scratch).expect("dir");
        fs::write(scratch.join("left.seg"), b"half").expect("write");
        Compressor::new(data.path()).expect("compressor");
        assert_eq!(fs::read_dir(&scratch).expect("list").count(), 0);
    }
}
