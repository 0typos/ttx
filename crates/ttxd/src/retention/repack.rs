//! Compacting finished packs of kept output (P106): each is rewritten once in the shared
//! form P83 gave on request, the newest first, at most one a pass. After those, the rows
//! of packs where all has expired are put into blobs (P107), each pack once.
//!
//! The rewrite is prepared and read back outside the lock retention, packing and delete
//! hold, and published under it, where a pack that has changed since is left alone.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use ttx_log::packs::{self, Rewrite};
use ttx_log::tombstone;

use super::{FileStamp, Packed};
use crate::retention_policy::PACK_IDLE;

/// Room kept on the pack's filesystem for capture, beside the rewrite and its journal,
/// neither of which is longer than the pack.
const RESERVE: u64 = 256 << 20;

/// A pack this short cannot save the 16 KiB a rewrite has to.
const LEAST: u64 = 16 << 10;

/// How long one pass goes on to the next pack after one that had nothing to gain: every
/// start asks each of those again. The last one begun is finished, some seconds at most.
const WITHIN: Duration = Duration::from_secs(5);

/// What an attempt that placed nothing left: the pack as it stood, and when to ask again.
struct Tried {
    stamp: FileStamp,

    /// None while the pack stands as it stood: there was nothing worth changing.
    again: Option<SystemTime>,
}

/// The packs not to try again yet.
#[derive(Default)]
pub(super) struct Repacker {
    tried: HashMap<PathBuf, Tried>,
}

/// A rewrite read back and not yet in place.
pub(super) struct Repacking {
    path: PathBuf,
    rewrite: Rewrite,
}

/// A pack put in place, with its file's length before and after.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Repacked {
    pub path: PathBuf,
    pub before: u64,
    pub after: u64,
}

impl Repacker {
    /// Rewrite the newest finished pack in memory. The newest, since the oldest is the
    /// first to expire, and one with nothing live after all that have. Nothing in the
    /// store changes: that is [`commit`](Self::commit).
    /// `min_free` is the floor of free space the journal must not dip into (P102).
    pub(super) fn prepare(
        &mut self,
        data: &Path,
        packed: &Packed,
        now: SystemTime,
        min_free: u64,
        space: fn(&Path) -> Option<(u64, u64)>,
    ) -> io::Result<Option<Repacking>> {
        self.tried.retain(|pack, _| packed.packs.contains_key(pack));
        let mut due: Vec<(&PathBuf, FileStamp, bool)> = packed
            .packs
            .iter()
            .filter(|(pack, count)| {
                let idle = now
                    .duration_since(count.stamp.modified)
                    .is_ok_and(|idle| idle >= PACK_IDLE);
                idle && (LEAST + 1..=Rewrite::MAX_BYTES).contains(&count.stamp.len)
                    && self.due(pack, count.stamp, now)
            })
            .map(|(pack, count)| (pack, count.stamp, count.runs.is_empty()))
            .collect();
        due.sort_by_key(|(pack, _, expired)| {
            let hour = pack.file_name().and_then(hour);
            (*expired, std::cmp::Reverse(hour))
        });
        let started = Instant::now();
        for (path, stamp, expired) in due {
            if started.elapsed() >= WITHIN {
                break;
            }
            // Before the work, so whatever fails is not done again at each pass.
            self.settle(path, stamp, now.checked_add(PACK_IDLE));

            // Written to since it was counted, so not idle.
            match std::fs::symlink_metadata(path) {
                Ok(meta) if FileStamp::from_meta(&meta)? == stamp => {}
                _ => continue,
            }

            // Compacted before, here or on request: what came late to it stays as it came.
            if !tombstone::no_links(data, path)
                || (!expired && packs::compacted(path).map_err(|e| named(path, &e))?)
            {
                self.settle(path, stamp, None);
                continue;
            }
            let room = path.parent().and_then(space);
            if room.is_none_or(|(free, _)| free < 2 * stamp.len + RESERVE + min_free) {
                return Ok(None);
            }
            let rewrite = if expired {
                Rewrite::freeze(path)
            } else {
                Rewrite::prepare(path, true, false)
            };
            match rewrite {
                Ok(Some(rewrite)) => {
                    return Ok(Some(Repacking {
                        path: path.clone(),
                        rewrite,
                    }));
                }
                Ok(None) => self.settle(path, stamp, None),
                Err(e) if e.kind() == io::ErrorKind::FileTooLarge => {
                    self.settle(path, stamp, None);
                }
                Err(e) if later(&e) => {}
                Err(e) => return Err(named(path, &e)),
            }
        }
        Ok(None)
    }

    /// Publish the rewrite. Only under the lock retention, packing and delete hold. None
    /// where the pack has changed since or a reader has it: it is asked for again later.
    pub(super) fn commit(data: &Path, repacking: Repacking) -> io::Result<Option<Repacked>> {
        let Repacking { path, rewrite } = repacking;
        if !tombstone::no_links(data, &path) {
            return Ok(None);
        }
        let (before, _) = rewrite.sizes();
        match rewrite.commit() {
            Ok(after) => Ok(Some(Repacked {
                path,
                before,
                after,
            })),
            Err(e) if later(&e) => Ok(None),
            Err(e) => Err(named(&path, &e)),
        }
    }

    fn due(&self, pack: &Path, stamp: FileStamp, now: SystemTime) -> bool {
        self.tried
            .get(pack)
            .is_none_or(|t| t.stamp != stamp || t.again.is_some_and(|again| again <= now))
    }

    fn settle(&mut self, pack: &Path, stamp: FileStamp, again: Option<SystemTime>) {
        self.tried.insert(pack.to_owned(), Tried { stamp, again });
    }
}

fn hour(name: &std::ffi::OsStr) -> Option<u64> {
    name.to_str().and_then(packs::hour)
}

/// Changed, held by a reader, or gone: no failure to say.
fn later(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::NotFound
    )
}

fn named(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use ttx_id::Id;
    use ttx_log::piped;

    const HOUR: u64 = 3600;
    const NOW: Duration = Duration::from_secs(1000 * HOUR);

    fn room(_: &Path) -> Option<(u64, u64)> {
        Some((1 << 40, 1 << 40))
    }

    /// The pack of `hour`, last written two hours before `NOW`: one run's twenty outputs
    /// that say the same. Its run's directory, and what was kept.
    fn pack(data: &Path, hour: u64) -> (PathBuf, PathBuf, Vec<u8>) {
        let run = data
            .join("runs/1000")
            .join(Id::from_parts(hour * 3_600_000, 1).to_string());
        fs::create_dir_all(&run).unwrap();
        let (path, id) = packs::place(&run).unwrap();
        let text: String = (0..800)
            .map(|n| format!("line {n} of a listing\n"))
            .collect();
        let records = piped::Record {
            ts_unix_ns: 1,
            offset: 0,
            kind: piped::Kind::Data,
            data: text.into_bytes(),
        }
        .encode();
        let db = packs::writer(&path).unwrap();
        for cid in 0..20 {
            packs::insert(&db, &id, cid, 0, 9, &records).unwrap();
        }
        drop(db);
        touch(&path, NOW - Duration::from_secs(2 * HOUR));
        (path, run, records)
    }

    fn touch(path: &Path, at: Duration) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + at)
            .unwrap();
    }

    fn counted(data: &Path) -> Packed {
        let mut packed = Packed::default();
        packed.refresh(data).unwrap();
        packed
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + NOW + Duration::from_secs(seconds)
    }

    /// Prepare and place, and the pack it was.
    fn one(repacker: &mut Repacker, data: &Path, now: SystemTime) -> Option<PathBuf> {
        let packed = counted(data);
        let prepared = repacker.prepare(data, &packed, now, 0, room).unwrap()?;
        Repacker::commit(data, prepared).unwrap().map(|done| {
            assert!(done.after < done.before);
            assert_eq!(fs::metadata(&done.path).unwrap().len(), done.after);
            done.path
        })
    }

    #[test]
    fn finished_packs_are_compacted_once_the_newest_first_and_read_the_same() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (old, ..) = pack(data, 10);
        let (new, run, records) = pack(data, 11);
        let (busy, ..) = pack(data, 12);
        touch(&busy, NOW - Duration::from_secs(60));
        let (expired, gone, _) = pack(data, 13);
        packs::expire(&gone).unwrap();
        touch(&expired, NOW - Duration::from_secs(2 * HOUR));
        let charged = counted(data).runs;

        let mut repacker = Repacker::default();
        assert_eq!(one(&mut repacker, data, at(0)), Some(new.clone()));
        assert_eq!(one(&mut repacker, data, at(0)), Some(old.clone()));
        assert_eq!(one(&mut repacker, data, at(0)), None);
        assert!(packs::compacted(&new).unwrap() && packs::compacted(&old).unwrap());
        assert!(!packs::compacted(&busy).unwrap() && !packs::compacted(&expired).unwrap());
        assert_eq!(counted(data).runs, charged, "the caps count the same bytes");
        let read = packs::Pack::open(&run).unwrap().unwrap().find(7, 0);
        assert_eq!(
            format!("{read:?}"),
            format!("{:?}", piped::Found::Piped(piped::decode(&records)))
        );

        // Idle again, and after a restart: a compacted pack is not rewritten.
        for path in [&old, &new] {
            touch(path, NOW - Duration::from_secs(2 * HOUR));
        }
        assert_eq!(one(&mut Repacker::default(), data, at(0)), None);
    }

    #[test]
    fn a_pack_that_changed_after_the_rewrite_keeps_the_change() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (path, run, _) = pack(data, 10);
        let mut repacker = Repacker::default();
        let packed = counted(data);
        let prepared = repacker
            .prepare(data, &packed, at(0), 0, room)
            .unwrap()
            .expect("a rewrite");
        packs::remove(&run, Some(7)).unwrap();
        assert_eq!(Repacker::commit(data, prepared).unwrap(), None);
        assert!(!packs::compacted(&path).unwrap());
        let left = packs::packed(&run).unwrap();
        assert!(left.len() == 19 && left.iter().all(|output| output.cid != 7));
    }

    #[test]
    fn expired_packs_are_frozen_after_the_live_ones_and_once() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let long_idle = |path: &Path| touch(path, NOW - Duration::from_secs(2 * HOUR));
        let (live, ..) = pack(data, 10);
        let expired: Vec<(PathBuf, PathBuf)> = [11, 12]
            .map(|hour| {
                let (path, run, _) = pack(data, hour);
                let short = piped::Record {
                    ts_unix_ns: 1,
                    offset: 0,
                    kind: piped::Kind::Data,
                    data: b"a line".to_vec(),
                }
                .encode();
                let (_, id) = packs::place(&run).unwrap();
                let db = packs::writer(&path).unwrap();
                db.execute_batch("BEGIN").unwrap();
                for cid in 20..1000 {
                    packs::insert(&db, &id, cid, 0, cid, &short).unwrap();
                }
                db.execute_batch("COMMIT").unwrap();
                drop(db);

                // The one of 11 was compacted while it had something live.
                if hour == 11 {
                    let shared = Rewrite::prepare(&path, true, false).unwrap().unwrap();
                    shared.commit().unwrap();
                }
                packs::expire(&run).unwrap();
                long_idle(&path);
                (path, run)
            })
            .into();
        let listed = |run: &Path| packs::packed(run).unwrap();
        let before: Vec<_> = expired.iter().map(|(_, run)| listed(run)).collect();
        assert_eq!(before[0].len(), 1000);

        let mut repacker = Repacker::default();
        assert_eq!(one(&mut repacker, data, at(0)), Some(live));
        for (path, _) in expired.iter().rev() {
            assert_eq!(one(&mut repacker, data, at(0)).as_ref(), Some(path));
        }
        for ((path, run), before) in expired.iter().zip(before) {
            assert_eq!(listed(run), before);
            long_idle(path);
        }
        assert_eq!(one(&mut Repacker::default(), data, at(0)), None);
    }

    /// Otherwise a start would spend a pass on each before it reached one that gains.
    #[test]
    fn packs_with_nothing_to_gain_cost_the_next_no_pass_and_one_just_written_waits() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (old, ..) = pack(data, 10);
        let (new, run, _) = pack(data, 11);
        let (nothing, gains_none, _) = pack(data, 12);
        for cid in 1..20 {
            packs::remove(&gains_none, Some(cid)).unwrap();
        }
        touch(&nothing, NOW - Duration::from_secs(2 * HOUR));
        assert!(fs::metadata(&nothing).unwrap().len() > LEAST);
        let packed = counted(data);
        packs::remove(&run, Some(1)).unwrap();

        let mut repacker = Repacker::default();
        let prepared = repacker
            .prepare(data, &packed, at(0), 0, room)
            .unwrap()
            .expect("the oldest gains");
        assert_eq!(prepared.path, old);
        assert!(repacker.tried[&nothing].again.is_none());
        assert!(!packs::compacted(&new).unwrap());
    }

    #[test]
    fn a_pack_a_reader_holds_waits_an_hour_and_the_next_goes_first() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (old, ..) = pack(data, 10);
        let (new, ..) = pack(data, 11);
        let reader = packs::writer(&new).unwrap();
        touch(&new, NOW - Duration::from_secs(2 * HOUR));
        reader
            .execute_batch("BEGIN; SELECT cid FROM output LIMIT 1;")
            .unwrap();
        let mut repacker = Repacker::default();
        assert_eq!(one(&mut repacker, data, at(0)), None);
        assert_eq!(one(&mut repacker, data, at(60)), Some(old));
        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        assert_eq!(one(&mut repacker, data, at(120)), None);
        assert_eq!(one(&mut repacker, data, at(HOUR)), Some(new));
    }

    #[test]
    fn without_room_for_the_journal_nothing_is_rewritten() {
        let root = tempfile::tempdir().unwrap();
        let (path, ..) = pack(root.path(), 10);
        let packed = counted(root.path());
        let len = fs::metadata(&path).unwrap().len();
        for space in [
            (|_: &Path| None) as fn(&Path) -> Option<(u64, u64)>,
            |_: &Path| Some(((1 << 30) + RESERVE, 1 << 40)),
        ] {
            let mut repacker = Repacker::default();
            let prepared = repacker
                .prepare(root.path(), &packed, at(0), 1 << 30, space)
                .unwrap();
            assert!(prepared.is_none());
        }
        assert_eq!(fs::metadata(&path).unwrap().len(), len);
    }
}
