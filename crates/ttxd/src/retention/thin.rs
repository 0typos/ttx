//! The host log's cap (P113). Nearly all of the host log is processes without a terminal
//! starting and ending, which nothing but `ttx debug dump` reads. Past the cap its oldest
//! segments are written again without them. The rest is kept for good: who owns each
//! recording, which terminal an address was, and where events were lost.
//!
//! A segment is read and rewritten outside the lock retention and delete hold, and takes
//! its place under it, as a sealed one does.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::{ReadError, Reader, Sealing};

use super::compress::SCRATCH;
use super::disk::{Part, allocated, part_bytes};
use crate::delete::host_segments;

/// Segment bytes read in one pass, as they count before sealing: about two seconds of one
/// core.
const BUDGET: u64 = 1 << 30;

/// What a rewritten segment says of itself in its last frame.
const THINNED: &str = "processes-thinned";

/// The files a daemon leaves beside a host segment that say where things lie in it or how
/// long it is: wrong for a rewritten one, and made again if a start wants them. `.owners`
/// is bound to the segment's bytes and replaced at the next read.
const BESIDE: [&str; 2] = ["idx", "bind"];

/// Keeps the host log under its cap.
pub(super) struct Thinner {
    cap: u64,
    scratch: PathBuf,

    /// The directory this daemon writes, whose newest segment may still grow.
    current: PathBuf,

    /// Not read again: thinned, with nothing to remove, or unreadable.
    settled: HashSet<PathBuf>,

    /// Boots where a terminal is bound to no address, as early daemons wrote it: there the
    /// indexer takes a process without a terminal for that one's, so all are kept.
    unaddressed: HashSet<PathBuf>,

    /// The cap was passed and the log is not yet the tenth under it that a pass aims for.
    /// The indexer reads the host log over after each rewrite, so they come seldom.
    draining: bool,

    /// The log is over its cap and nothing more can go.
    stuck: bool,

    /// What the log takes, at the pass that found it stuck. Not at each pass after: a
    /// notice is written to the host log itself, for good.
    pub over: Option<u64>,

    /// The first thing that went wrong this pass, for the loop to say.
    pub failed: Option<String>,
}

/// A segment written again, waiting to take its place.
pub(super) struct Thinning {
    rewritten: Sealing,

    /// Starts and ends it no longer holds.
    removed: u64,

    /// Blocks its place gives back.
    freed: u64,

    /// When the last of them was.
    youngest: Option<SystemTime>,
}

/// What one pass put in place.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Thinned {
    pub segments: usize,
    pub removed: u64,
    pub freed: u64,

    /// When the last of what was removed was.
    pub youngest: Option<SystemTime>,
}

impl Thinned {
    /// The notice of a pass.
    pub(super) fn said(&self, cap: u64) -> String {
        format!(
            "{} starts and ends of processes without a terminal were removed from the {} oldest segments of the host log that held any, {} bytes, to keep it under its cap of {cap}",
            self.removed, self.segments, self.freed
        )
    }
}

/// Whether `frame` is what the cap removes: a process that has no terminal starting or
/// ending. One the recorder started itself says what was run, and stays.
fn removable(frame: &v1::Frame) -> bool {
    let nowhere = |tty: &Option<v1::TtyRef>| tty.as_ref().is_none_or(|tty| tty.tty_ptr == 0);
    match &frame.body {
        Some(Body::Exec(e)) => {
            nowhere(&e.ctty) && e.argv.is_empty() && e.cwd.is_empty() && e.path.is_empty()
        }
        Some(Body::Exit(e)) => nowhere(&e.ctty),
        _ => false,
    }
}

/// A segment's frames but those the cap removes.
#[derive(Default)]
struct Kept {
    payloads: Vec<Vec<u8>>,

    removed: u64,

    /// When the first and the last of the removed were.
    span: Option<(v1::Time, v1::Time)>,

    /// When the segment's last frame was.
    last: Option<v1::Time>,

    /// Whether it binds a terminal to no address.
    unaddressed: bool,
}

impl Kept {
    /// Take in the frames of `reader` to its end. After an error it still holds what came
    /// before, as the indexer does.
    fn read(&mut self, reader: &mut Reader) -> Result<(), ReadError> {
        let mut payload = Vec::new();
        while let Some(read) = reader.next_into(&mut payload) {
            read?;

            // One this build cannot decode is kept as it is.
            let frame = ttx_frame::decode(&payload).unwrap_or_default();
            self.last = frame.time.or(self.last);
            if removable(&frame) {
                self.removed += 1;
                if let Some(at) = frame.time {
                    self.span = Some((self.span.map_or(at, |(first, _)| first), at));
                }
                continue;
            }
            self.unaddressed |= matches!(
                &frame.body,
                Some(Body::Terminal(t)) if t.tty.as_ref().is_none_or(|tty| tty.tty_ptr == 0)
            );
            payload.shrink_to_fit();
            self.payloads.push(std::mem::take(&mut payload));
        }
        Ok(())
    }

    /// Say at the end what is gone. It has the time of the segment's last frame, so the
    /// segment ends when it did, and there is none where nothing had a time: a daemon's
    /// replay gives up at a frame without one.
    fn note(&mut self) {
        let Some(time) = self.last else {
            return;
        };
        let span = self.span.map_or_else(String::new, |(first, last)| {
            format!(", from {} to {} (unix ns)", first.unix_ns, last.unix_ns)
        });
        self.payloads.push(ttx_frame::encode(&v1::Frame {
            time: Some(time),
            body: Some(Body::Marker(v1::Marker {
                kind: THINNED.into(),
                reason: format!(
                    "{} starts and ends of processes without a terminal removed{span}",
                    self.removed
                ),
                ..Default::default()
            })),
        }));
    }
}

impl Thinner {
    pub(super) fn new(data: &Path, boot_id: &str, cap: u64) -> Thinner {
        Thinner {
            cap,
            scratch: data.join(SCRATCH).join("host"),
            current: data.join("host").join(boot_id),
            settled: HashSet::new(),
            unaddressed: HashSet::new(),
            draining: false,
            stuck: false,
            over: None,
            failed: None,
        }
    }

    /// Rewrite the oldest segments for as long as the log is over what it should be, up to
    /// the pass's budget. Nothing in the log changes: that is [`commit`](Self::commit),
    /// under the lock.
    pub(super) fn prepare(&mut self, data: &Path) -> Vec<Thinning> {
        (self.failed, self.over) = (None, None);
        let mut prepared = Vec::new();
        if self.cap == 0 {
            return prepared;
        }
        if let Err(e) = self.fill(data, &mut prepared) {
            self.failed.get_or_insert(e.to_string());
        }
        prepared
    }

    fn fill(&mut self, data: &Path, prepared: &mut Vec<Thinning>) -> io::Result<()> {
        let mut held = part_bytes(data, Part::HostLog)?;
        let target = self.cap - self.cap / 10;
        self.draining = held > self.cap || (self.draining && held > target);
        let was_stuck = std::mem::take(&mut self.stuck);
        if !self.draining {
            return Ok(());
        }

        // Oldest first across boots: a segment's name is when it was begun.
        let mut segments = host_segments(data)?;
        segments.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        let growing = segments
            .iter()
            .rfind(|segment| segment.parent() == Some(&self.current))
            .cloned();
        segments.retain(|segment| Some(segment) != growing.as_ref());
        // Held to what the store has.
        let present: HashSet<&PathBuf> = segments.iter().collect();
        self.settled.retain(|segment| present.contains(segment));

        let mut left = BUDGET;
        for segment in &segments {
            if held <= target {
                return Ok(());
            }
            if self.settled.contains(segment) {
                continue;
            }
            if left == 0 {
                return Ok(());
            }
            // What cannot be read is settled in `thin`.
            left = left.saturating_sub(ttx_log::logical_len(segment).unwrap_or(0));
            let thinned = self
                .thin(segment)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", segment.display())))?;
            match thinned {
                Some(thinning) => {
                    held = held.saturating_sub(thinning.freed);
                    prepared.push(thinning);
                }
                None => {
                    self.settled.insert(segment.clone());
                }
            }
        }
        self.stuck = held > self.cap;
        if self.stuck && !was_stuck {
            self.over = Some(held);
        }
        Ok(())
    }

    /// `segment` written again without what the cap removes. `None`: it stays as it is,
    /// having nothing that would give back a block, or not reading whole. An error is one
    /// of writing, which the next segment would meet too.
    fn thin(&mut self, segment: &Path) -> io::Result<Option<Thinning>> {
        let boot = segment.parent().unwrap_or(segment);
        let mut kept = Kept::default();
        let read = fs::symlink_metadata(segment)
            .map_err(ReadError::Io)
            .and_then(|before| {
                let mut reader = Reader::open(segment)?;
                let whole = kept.read(&mut reader);
                Ok((before, reader, whole))
            });
        // A failed read may succeed for the indexer and bind one there.
        let unread = matches!(
            &read,
            Err(ReadError::Io(_)) | Ok((.., Err(ReadError::Io(_))))
        );
        if kept.unaddressed || unread {
            self.unaddressed.insert(boot.to_owned());
        }
        let (before, reader) = match read {
            Ok((before, reader, Ok(()))) => (before, reader),
            // Evidence of damage stays as it lies. A torn end too: a damaged length looks
            // the same, with sound frames behind it.
            Ok((.., Err(e))) | Err(e) => {
                let why = format!("{} is kept whole: {e}", segment.display());
                eprintln!("ttxd: host log cap: {why}");
                self.failed.get_or_insert(why);
                return Ok(None);
            }
        };
        if kept.removed == 0 || self.unaddressed.contains(boot) {
            return Ok(None);
        }
        kept.note();

        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&self.scratch)?;
        let rewritten = Sealing::rewrite(segment, &before, &self.scratch, &reader, &kept.payloads)?;
        let beside: u64 = BESIDE
            .iter()
            .filter_map(|ext| fs::symlink_metadata(segment.with_extension(ext)).ok())
            .map(|meta| allocated(&meta))
            .sum();
        let after = rewritten.sealed_len.next_multiple_of(4096);
        let freed = (allocated(&before) + beside).saturating_sub(after);
        Ok((freed > 0).then_some(Thinning {
            rewritten,
            removed: kept.removed,
            freed,
            youngest: kept
                .span
                .map(|(_, last)| SystemTime::UNIX_EPOCH + Duration::from_nanos(last.unix_ns)),
        }))
    }

    /// Put each rewritten segment in its place, if the segment is still the one that was
    /// read. Only under the lock retention and delete hold.
    pub(super) fn commit(&mut self, prepared: Vec<Thinning>) -> Thinned {
        let mut thinned = Thinned::default();
        for thinning in prepared {
            let segment = thinning.rewritten.target().to_owned();
            match thinning.rewritten.commit() {
                Ok(true) => {}
                // Sealed or deleted meanwhile: the next pass reads what is there.
                Ok(false) => continue,
                Err(e) => {
                    self.failed
                        .get_or_insert(format!("{}: {e}", segment.display()));
                    break;
                }
            }
            thinned.segments += 1;
            thinned.removed += thinning.removed;
            thinned.freed += thinning.freed;
            thinned.youngest = thinned.youngest.max(thinning.youngest);
            for ext in BESIDE {
                let beside = segment.with_extension(ext);
                if let Err(e) = fs::remove_file(&beside)
                    && e.kind() != io::ErrorKind::NotFound
                {
                    self.failed
                        .get_or_insert(format!("{}: {e}", beside.display()));
                }
            }
            self.settled.insert(segment);
        }
        thinned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::try_owners_cached;
    use crate::store::binds;
    use std::os::unix::fs::MetadataExt;
    use ttx_id::Id;

    /// Processes without a terminal that start and end in each segment.
    const PROCESSES: u32 = 2000;

    fn frame(at: u64, body: Body) -> Vec<u8> {
        ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: at,
                unix_ns: at,
            }),
            body: Some(body),
        })
    }

    fn process(pid: u32) -> Option<v1::Process> {
        Some(v1::Process {
            pid,
            tgid: pid,
            comm: format!("job-{pid}"),
            ..Default::default()
        })
    }

    fn tty(tty_ptr: u64) -> Option<v1::TtyRef> {
        Some(v1::TtyRef { tty_ptr, index: 3 })
    }

    fn terminal(tty_ptr: u64) -> Body {
        Body::Terminal(v1::Terminal {
            id: Id::from_u128(9).to_bytes().to_vec(),
            tty: tty(tty_ptr),
            ..Default::default()
        })
    }

    /// What must outlive the cap, one of each kind the host log holds and some that look
    /// like what goes.
    fn lasting() -> Vec<Vec<u8>> {
        [
            terminal(17),
            Body::Owner(v1::Owner {
                id: Id::from_u128(9).to_bytes().to_vec(),
                uids: vec![1000],
                ..Default::default()
            }),
            Body::Exec(v1::Exec {
                process: process(1),
                ctty: tty(17),
                ..Default::default()
            }),
            Body::Exec(v1::Exec {
                process: process(2),
                argv: vec!["true".into()],
                ..Default::default()
            }),
            Body::Ctty(v1::Ctty {
                process: process(1),
                tty: tty(17),
            }),
            Body::Handoff(v1::Handoff {
                tty: tty(17),
                target_pgrp: 1,
                ..Default::default()
            }),
            Body::Exit(v1::Exit {
                process: process(1),
                ctty: tty(17),
                exit_code: 256,
            }),
            Body::Gap(v1::Gap {
                dropped: 4,
                reason: "process events lost".into(),
                ..Default::default()
            }),
            Body::Marker(v1::Marker {
                kind: "token".into(),
                ..Default::default()
            }),
            Body::Release(v1::Release { tty: tty(17) }),
        ]
        .into_iter()
        .zip(1..)
        .map(|(body, at)| frame(at, body))
        .chain([b"\xff not a frame".to_vec()])
        .collect()
    }

    /// Write segment `n` of `boot`: `lasting` in the midst of processes with no terminal.
    fn segment(data: &Path, boot: &str, n: u128, lasting: &[Vec<u8>]) -> PathBuf {
        let dir = data.join("host").join(boot);
        fs::create_dir_all(&dir).expect("boot");
        let id = Id::from_u128(n);
        let path = dir.join(format!("{id}.seg"));
        let mut writer = ttx_log::Writer::create(&path, id).expect("create");
        for pid in 0..PROCESSES {
            let at = 100 + u64::from(pid);
            let exec = Body::Exec(v1::Exec {
                process: process(pid),
                ctty: (pid % 2 == 0).then(v1::TtyRef::default),
                ..Default::default()
            });
            writer.append(&frame(at, exec)).expect("exec");
            if pid == PROCESSES / 2 {
                for payload in lasting {
                    writer.append(payload).expect("lasting");
                }
            }
            let exit = Body::Exit(v1::Exit {
                process: process(pid),
                exit_code: i32::from(pid % 3 == 0) << 8,
                ..Default::default()
            });
            writer.append(&frame(at, exit)).expect("exit");
        }
        writer.sync().expect("sync");
        for ext in BESIDE {
            fs::write(path.with_extension(ext), b"stale").expect("sidecar");
        }
        path
    }

    fn payloads(segment: &Path) -> Vec<Vec<u8>> {
        Reader::open(segment)
            .expect("open")
            .collect::<Result<_, _>>()
            .expect("whole")
    }

    fn inode(path: &Path) -> u64 {
        fs::metadata(path).expect("segment").ino()
    }

    fn pass(thinner: &mut Thinner, data: &Path) -> Thinned {
        let prepared = thinner.prepare(data);
        thinner.commit(prepared)
    }

    #[test]
    fn past_the_cap_only_processes_without_a_terminal_go() {
        let data = tempfile::tempdir().expect("data");
        let data = data.path();
        let sealed = segment(data, "old", 1, &lasting());
        let plain = segment(data, "old", 2, &lasting());
        let finished = segment(data, "now", 3, &lasting());
        let growing = segment(data, "now", 4, &lasting());
        let aside = tempfile::tempdir_in(data).expect("scratch");
        let sealing = Sealing::prepare(&sealed, aside.path()).expect("prepare");
        assert!(sealing.expect("smaller").commit().expect("commit"));
        let whose = try_owners_cached(data).expect("owners");
        assert!(!whose.is_empty());
        let (untouched, modified) = (inode(&growing), fs::metadata(&plain).unwrap().modified());

        // A daemon's replay for its bindings reads none of what goes.
        for frame in payloads(&growing)
            .iter()
            .filter_map(|p| ttx_frame::decode(p).ok())
        {
            assert!(!(removable(&frame) && binds(&frame)), "{frame:?}");
        }

        // No cap, and room under one: nothing is touched.
        for cap in [0, 1 << 30] {
            let mut thinner = Thinner::new(data, "now", cap);
            assert_eq!(pass(&mut thinner, data), Thinned::default());
            assert_eq!((thinner.over, thinner.failed), (None, None));
        }

        let mut thinner = Thinner::new(data, "now", 1);
        let thinned = pass(&mut thinner, data);
        assert_eq!(thinner.failed, None);
        assert_eq!(
            (thinned.segments, thinned.removed),
            (3, 3 * 2 * u64::from(PROCESSES))
        );
        let last = Duration::from_nanos(100 + u64::from(PROCESSES) - 1);
        assert_eq!(thinned.youngest, Some(SystemTime::UNIX_EPOCH + last));
        for path in [&sealed, &plain, &finished] {
            let left = payloads(path);
            let (marker, rest) = left.split_last().expect("frames");
            assert_eq!(rest, lasting(), "{}", path.display());
            let marker = ttx_frame::decode(marker).expect("marker");
            assert!(!binds(&marker), "a replay would take it for a binding");
            assert_eq!(
                marker.time.expect("time").unix_ns,
                99 + u64::from(PROCESSES)
            );
            assert!(matches!(
                marker.body,
                Some(Body::Marker(m)) if m.kind == THINNED
                    && m.reason.starts_with("4000 starts and ends")
                    && m.reason.contains("from 100 to 2099")
            ));
            assert!(!BESIDE.iter().any(|ext| path.with_extension(ext).exists()));
        }
        assert_eq!(inode(&growing), untouched, "it may still grow");
        assert_eq!(try_owners_cached(data).expect("owners"), whose);
        assert_eq!(fs::metadata(&plain).unwrap().modified().ok(), modified.ok());

        // It stays in the form it had: an unsealed store is for a daemon that reads no other.
        let version = |path: &Path| fs::read(path).expect("read")[6];
        assert_eq!((version(&sealed), version(&plain)), (2, 1));

        // Nothing more can go, which is said once, and again after a restart.
        assert!(thinner.over.is_some());
        for (mut thinner, said) in [(thinner, false), (Thinner::new(data, "now", 1), true)] {
            assert_eq!(pass(&mut thinner, data), Thinned::default());
            assert_eq!(thinner.over.is_some(), said);
            assert_eq!(thinner.failed, None);
        }
        assert_eq!(
            fs::read_dir(data.join(SCRATCH).join("host"))
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn the_oldest_go_first_and_no_more_than_the_cap_asks() {
        let data = tempfile::tempdir().expect("data");
        let data = data.path();
        // The later boot's directory sorts first.
        let segments = [("z", 1), ("z", 2), ("a", 3), ("a", 4)]
            .map(|(boot, n)| segment(data, boot, n, &lasting()));
        let before = segments.each_ref().map(|path| inode(path));
        let held = part_bytes(data, Part::HostLog).expect("size");
        let mut thinner = Thinner::new(data, "a", held - 1);
        assert_eq!(pass(&mut thinner, data).segments, 1);
        assert_ne!(inode(&segments[0]), before[0]);
        assert_eq!(
            segments[1..]
                .iter()
                .map(|path| inode(path))
                .collect::<Vec<_>>(),
            before[1..]
        );
        assert_eq!(pass(&mut thinner, data), Thinned::default());
        assert_eq!(thinner.over, None);
    }

    #[test]
    fn what_changed_since_it_was_read_is_not_replaced() {
        let data = tempfile::tempdir().expect("data");
        let data = data.path();
        let changed = segment(data, "old", 1, &lasting());
        let gone = segment(data, "old", 2, &lasting());
        let mut thinner = Thinner::new(data, "now", 1);
        let prepared = thinner.prepare(data);
        assert_eq!(prepared.len(), 2);
        let aside = tempfile::tempdir_in(data).expect("scratch");
        let sealing = Sealing::prepare(&changed, aside.path()).expect("prepare");
        assert!(sealing.expect("smaller").commit().expect("commit"));
        let before = payloads(&changed);
        fs::remove_file(&gone).expect("remove");

        assert_eq!(thinner.commit(prepared), Thinned::default());
        assert_eq!(payloads(&changed), before);
        assert!(!gone.exists());
        assert_eq!(
            pass(&mut thinner, data).segments,
            1,
            "read again as it is now"
        );
    }

    /// Flip a high bit in the length of the frame in the middle, so that it runs past the
    /// end of the file as a torn one does.
    fn lengthen_a_frame(segment: &Path) {
        let mut reader = Reader::open(segment).expect("open");
        for _ in 0..PROCESSES {
            reader.next().expect("frame").expect("sound");
        }
        let at = usize::try_from(reader.offset()).expect("offset") + 3;
        let mut bytes = fs::read(segment).expect("read");
        bytes[at] ^= 2;
        fs::write(segment, bytes).expect("damage");
    }

    #[test]
    fn segments_that_do_not_read_whole_stay_and_the_rest_goes_on() {
        let data = tempfile::tempdir().expect("data");
        let data = data.path();
        let kept = [1, 2, 3, 4].map(|n| segment(data, "old", n, &lasting()));
        segment(data, "old", 5, &lasting());
        let [flipped, lengthened, torn, headless] = &kept;
        let mut bytes = fs::read(flipped).expect("read");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(flipped, &bytes).expect("damage");
        lengthen_a_frame(lengthened);
        let len = fs::metadata(torn).expect("meta").len();
        let file = fs::File::options().write(true).open(torn).expect("open");
        file.set_len(len - 3).expect("tear");
        fs::write(headless, b"ttx").expect("damage");
        let before = kept.each_ref().map(|path| fs::read(path).expect("read"));

        let mut thinner = Thinner::new(data, "now", 1);
        assert_eq!(pass(&mut thinner, data).segments, 1);
        assert_eq!(
            kept.each_ref().map(|path| fs::read(path).expect("read")),
            before
        );

        // The first is said, once and not each minute.
        let first = flipped.display().to_string();
        assert!(thinner.failed.is_some_and(|why| why.contains(&first)));
        thinner.failed = None;
        pass(&mut thinner, data);
        assert_eq!(thinner.failed, None);
    }

    #[test]
    fn a_failed_write_changes_nothing_and_is_tried_again() {
        let data = tempfile::tempdir().expect("data");
        let data = data.path();
        let path = segment(data, "old", 1, &lasting());
        let before = inode(&path);
        let mut thinner = Thinner::new(data, "now", 1);
        fs::write(data.join(SCRATCH), b"in the way").expect("block");
        assert_eq!(pass(&mut thinner, data), Thinned::default());
        let named = path.display().to_string();
        assert!(
            thinner
                .failed
                .as_ref()
                .is_some_and(|why| why.contains(&named))
        );
        assert_eq!(inode(&path), before);

        fs::remove_file(data.join(SCRATCH)).expect("unblock");
        assert_eq!(pass(&mut thinner, data).segments, 1);
        assert_eq!(thinner.failed, None);
    }

    #[test]
    fn a_boot_with_a_terminal_at_no_address_keeps_every_process_after_it() {
        let data = tempfile::tempdir().expect("data");
        let data = data.path();
        let first = segment(data, "old", 1, &lasting());
        let bound = segment(data, "old", 2, &[frame(1, terminal(0))]);
        // Damaged after the binding, which the indexer has read by then.
        let len = fs::metadata(&bound).expect("meta").len();
        let file = fs::File::options().write(true).open(&bound).expect("open");
        file.set_len(len - 3).expect("tear");
        let after = segment(data, "old", 3, &lasting());
        let other = segment(data, "older", 4, &lasting());
        let before = [&bound, &after].map(|path| inode(path));
        let (first_was, other_was) = (inode(&first), inode(&other));
        let mut thinner = Thinner::new(data, "now", 1);
        assert_eq!(pass(&mut thinner, data).segments, 2);
        assert_eq!([&bound, &after].map(|path| inode(path)), before);
        assert_ne!((inode(&first), inode(&other)), (first_was, other_was));
    }
}
