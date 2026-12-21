//! Runs that expired whole leave the store (POSITIONS P94). Once a closed run's record,
//! its text and its output have all expired, nothing of it can be read again: its two
//! directories, its rows in its pack and, by the indexer, its rows in the index all go,
//! and a line in the ledger of expired runs ([`ttx_log::expired`]) is what stays.
//!
//! The line is on the disk before anything goes, so a run half taken is always named:
//! the next pass finishes it, and so does the first pass after a start, from the ledger's
//! newest lines. Nothing new is named in a user's ledger while a run it names is still
//! there, which keeps every such run among those newest lines.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ttx_id::Id;
use ttx_log::{expired, packs, tombstone};

use super::{Packed, protect_newest, run_owner, run_users};

/// The most runs one pass names in the ledgers: a backlog is spread over passes, as the
/// text that goes with a record is.
const MOST: usize = super::RECORDS_A_PASS;
/// How long one pass may spend taking runs, once it has chosen them: it holds the lock
/// capture's mirror waits on. Choosing costs a few looks at each run and one write to
/// each user's ledger.
const WITHIN: Duration = Duration::from_millis(50);

/// Whether the listing of a closed run's directory shows nothing left to expire: every
/// segment of its record gone, each leaving its marker, and no output waiting to be
/// packed or read back.
pub(super) fn spent(names: &[PathBuf]) -> bool {
    let mut marked = false;
    for path in names {
        match path.extension().and_then(|ext| ext.to_str()) {
            Some("seg" | "idx") => return false,
            Some(ext) if ext == ttx_log::piped::EXT => return false,
            // A segment's marker; an output's (`<cid>-<slot>.expired`) is still to be packed.
            Some("expired") if ttx_log::segment_id(path).is_some() => marked = true,
            Some("expired") => return false,
            _ if path
                .file_name()
                .is_some_and(|name| name == crate::piped::READBACK) =>
            {
                return false;
            }
            _ => {}
        }
    }
    marked
}

/// Where the derived text of the recording at `dir` is kept.
fn text_of(data: &Path, dir: &Path) -> Option<PathBuf> {
    Some(data.join("text").join(dir.strip_prefix(data).ok()?))
}

/// Whether `path` is there, by any kind of file.
fn present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Whether the text of a run is all expired: no segment is left where it is kept, which
/// may be nowhere. Anything unreadable keeps the run.
fn text_spent(text: &Path) -> bool {
    match fs::read_dir(text) {
        Ok(entries) => entries
            .map(|entry| entry.map(|e| e.path()))
            .all(|path| path.is_ok_and(|p| p.extension().is_none_or(|ext| ext != "seg"))),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

/// What one pass did.
#[derive(Default)]
pub(super) struct Retired {
    /// How many runs went.
    pub gone: usize,
    /// The packs that went with their last rows.
    pub packs: Vec<PathBuf>,
    /// The first thing that could not be done; the rest was.
    pub failed: Option<io::Error>,
}

impl Retired {
    fn fail(&mut self, what: &Path, e: io::Error) {
        self.failed
            .get_or_insert_with(|| io::Error::new(e.kind(), format!("{}: {e}", what.display())));
    }
}

/// The runs of one pack, each with its id as the pack's rows have it.
type ByPack<'a> = BTreeMap<PathBuf, Vec<(&'a PathBuf, [u8; 16])>>;

/// What is carried from pass to pass, and the limits of each.
pub(super) struct Retiring {
    /// The most runs one pass names.
    most: usize,

    /// How long one pass may spend taking runs.
    within: Duration,

    /// The users whose ledger's newest lines have been looked at since the start.
    recovered: HashSet<PathBuf>,

    /// Runs a ledger names that are not gone yet.
    owed: Vec<PathBuf>,
}

impl Default for Retiring {
    fn default() -> Retiring {
        Retiring {
            most: MOST,
            within: WITHIN,
            recovered: HashSet::new(),
            owed: Vec::new(),
        }
    }
}

impl Retiring {
    /// One pass: finish what the ledgers name, then name and take `spent`, the closed runs
    /// whose listings showed nothing left to expire, as many and for as long as is allowed. `packed` is the pass's count of what the packs still hold. For the
    /// caller that holds the deleter's lock.
    pub(super) fn pass(
        &mut self,
        data: &Path,
        spent: &[PathBuf],
        packed: &Packed,
        open: &Mutex<HashSet<Id>>,
        now_ns: u64,
    ) -> Retired {
        let (most, within) = (self.most, self.within);
        let began = Instant::now();
        let mut done = Retired::default();
        for user in run_users(data) {
            if self.recovered.contains(&user) {
                continue;
            }
            match expired::tail(&user, MOST.max(most)) {
                Ok(lines) => {
                    // Only a run's name, in its one spelling, is ever joined to a path.
                    let named = lines.iter().map(|line| user.join(&line.name));
                    let left = named.filter(|dir| {
                        packs::place(dir).is_some()
                            && (present(dir)
                                || text_of(data, dir).is_some_and(|text| present(&text)))
                    });
                    self.owed.extend(left);
                    self.recovered.insert(user);
                }
                Err(e) => done.fail(&user.join(expired::LEDGER), e),
            }
        }
        self.owed.sort();
        self.owed.dedup();
        let owed = std::mem::take(&mut self.owed);
        self.take(data, owed, began, within, &mut done);

        // By user, then by pack: one ledger write for each user, one transaction for each pack.
        let terminals = data.join("terminals");
        let mut chosen: BTreeMap<&Path, ByPack<'_>> = BTreeMap::new();
        let mut count = 0;
        for dir in spent {
            if count == most {
                break;
            }
            let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
                continue;
            };
            let waits = self.owed.iter().any(|owed| owed.parent() == Some(parent));
            let (Some((pack, id)), Some(text)) = (packs::place(dir), text_of(data, dir)) else {
                continue;
            };
            // By the pass's count first, so that runs whose output is still kept, or whose
            // pack was not counted, do not take the places of those that can go.
            let counted = !packed.runs.contains_key(dir)
                && (packed.packs.contains_key(&pack) || !present(&pack));
            let gone = !waits
                && counted
                && self.recovered.contains(parent)
                && run_owner(dir).is_some()
                && name.to_str().is_some_and(expired::carries)
                && tombstone::no_links(data, dir)
                && tombstone::no_links(data, &text)
                && !tombstone::is_tombstoned(dir)
                && !protect_newest(dir, &terminals, open)
                && text_spent(&text);
            if gone {
                let packed = chosen.entry(parent).or_default().entry(pack).or_default();
                packed.push((dir, id));
                count += 1;
            }
        }
        for (parent, mut by_pack) in chosen {
            // Asked of the pack itself: one that cannot be read keeps its runs.
            by_pack.retain(|pack, runs| {
                let ids: Vec<[u8; 16]> = runs.iter().map(|(_, id)| *id).collect();
                let Ok(live) = packs::unexpired(pack, &ids) else {
                    return false;
                };
                runs.retain(|(_, id)| !live.contains(id));
                !runs.is_empty()
            });
            let dirs: Vec<PathBuf> = by_pack
                .values()
                .flatten()
                .map(|(dir, _)| (*dir).clone())
                .collect();
            let names: Vec<&str> = dirs
                .iter()
                .filter_map(|dir| dir.file_name().and_then(|name| name.to_str()))
                .collect();
            if names.is_empty() {
                continue;
            }
            match expired::append(parent, &names, now_ns) {
                Ok(()) => self.take(data, dirs, began, within, &mut done),
                Err(e) => done.fail(&parent.join(expired::LEDGER), e),
            }
        }
        done
    }

    /// Take the runs at `dirs`, which a ledger names: their rows, then their text, then
    /// their directories. What is not reached in time, or cannot be taken, is owed.
    fn take(
        &mut self,
        data: &Path,
        dirs: Vec<PathBuf>,
        began: Instant,
        within: Duration,
        done: &mut Retired,
    ) {
        let mut by_pack: BTreeMap<PathBuf, Vec<(PathBuf, [u8; 16])>> = BTreeMap::new();
        for dir in dirs {
            // Anything that is not a run's directory is left alone.
            if let Some((pack, id)) = packs::place(&dir) {
                by_pack.entry(pack).or_default().push((dir, id));
            }
        }
        let mut parents = HashSet::new();
        let mut reached = false;
        for (pack, runs) in by_pack {
            // Always one pack, however long the ledger took: a slow disk still makes progress.
            if reached && began.elapsed() >= within {
                self.owed.extend(runs.into_iter().map(|(dir, _)| dir));
                continue;
            }
            reached = true;
            let ids: Vec<[u8; 16]> = runs.iter().map(|(_, id)| *id).collect();
            match packs::retire(&pack, &ids) {
                Ok(true) => done.packs.push(pack),
                Ok(false) => {}
                Err(e) => {
                    done.fail(&pack, e);
                    self.owed.extend(runs.into_iter().map(|(dir, _)| dir));
                    continue;
                }
            }
            for (dir, _) in runs {
                let removed = [text_of(data, &dir), Some(dir.clone())]
                    .into_iter()
                    .flatten()
                    .try_for_each(|path| match fs::remove_dir_all(&path) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => Err((path, e)),
                        _ => Ok(()),
                    });
                match removed {
                    Ok(()) => {
                        done.gone += 1;
                        parents.extend(dir.parent().map(Path::to_owned));
                    }
                    Err((path, e)) => {
                        done.fail(&path, e);
                        self.owed.push(dir);
                    }
                }
            }
        }
        for parent in parents {
            if let Err(e) = fs::File::open(&parent).and_then(|dir| dir.sync_all()) {
                done.fail(&parent, e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    /// A closed run whose record has expired, with its text log and one packed output.
    fn run(data: &Path, hours: u64, n: u128) -> PathBuf {
        let dir = data
            .join("runs/1000")
            .join(Id::from_parts(hours * 3_600_000 + 5, n).to_string());
        fs::create_dir_all(&dir).expect("raw");
        fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
        fs::write(dir.join("launcher"), b"").expect("launcher");
        fs::write(
            tombstone::expired_marker(&dir.join(format!("{}.seg", Id::from_parts(1, n)))),
            b"",
        )
        .expect("marker");
        let text = text_of(data, &dir).expect("text");
        fs::create_dir_all(&text).expect("text");
        fs::write(text.join("t1.expired"), b"").expect("text marker");
        let (pack, id) = packs::place(&dir).expect("place");
        let mut records = Vec::new();
        ttx_log::piped::encode_into(&mut records, 1, 0, ttx_log::piped::Kind::Data, b"kept");
        ttx_log::piped::encode_into(&mut records, 2, 4, ttx_log::piped::Kind::End, &[]);
        packs::insert(
            &packs::writer(&pack).expect("writer"),
            &id,
            5,
            0,
            2,
            &records,
        )
        .expect("insert");
        dir
    }

    /// One that is never out of time: what a test counts does not depend on its speed.
    fn patient() -> Retiring {
        Retiring {
            within: LONG,
            ..Retiring::default()
        }
    }

    fn listing(dir: &Path) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .expect("list")
            .map(|e| e.expect("entry").path())
            .collect()
    }

    fn pass(retiring: &mut Retiring, data: &Path, runs: &[&PathBuf], most: usize) -> Retired {
        let spent: Vec<PathBuf> = runs
            .iter()
            .filter(|dir| super::spent(&listing(dir)))
            .map(|dir| (*dir).clone())
            .collect();
        let mut packed = Packed::default();
        // A pack that cannot be read is left out of the count, and said by the caller.
        let _ = packed.refresh(data);
        retiring.most = most;
        retiring.pass(data, &spent, &packed, &Mutex::new(HashSet::new()), 77)
    }

    fn names(parent: &Path) -> Vec<String> {
        let lines = expired::tail(parent, 99).expect("tail");
        lines.into_iter().map(|line| line.name).collect()
    }

    #[test]
    fn a_listing_is_spent_only_with_every_segment_marked_and_no_output_waiting() {
        let dir = Path::new("/data/runs/1000/r");
        let segment = Id::from_parts(1, 1);
        let marker = tombstone::expired_marker(&dir.join(format!("{segment}.seg")));
        let with = |more: &[&str]| {
            let mut names = vec![dir.join("closed"), dir.join("launcher"), marker.clone()];
            names.extend(more.iter().map(|name| dir.join(name)));
            names
        };
        assert!(spent(&with(&[])));
        assert!(spent(&with(&["ends", "marks", "unsearchable"])));
        assert!(!spent(&[dir.join("closed"), dir.join("launcher")]));
        assert!(!spent(&with(&[&format!("{}.seg", Id::from_parts(2, 1))])));
        assert!(!spent(&with(&[&format!("5-0.{}", ttx_log::piped::EXT)])));
        assert!(!spent(&with(&["5-0.expired"])));
        assert!(!spent(&with(&[crate::piped::READBACK])));
    }

    #[test]
    fn a_run_that_expired_whole_leaves_a_line_and_one_with_anything_left_stays() {
        let data = tempfile::tempdir().expect("tempdir");
        let data = data.path();
        let whole = run(data, 3, 1);
        let output = run(data, 3, 2);
        let text = run(data, 4, 3);
        let open = run(data, 4, 4);
        packs::expire(&whole).expect("expire");
        packs::expire(&text).expect("expire");
        packs::expire(&open).expect("expire");
        fs::write(text_of(data, &text).unwrap().join("t2.seg"), b"x").expect("text segment");
        fs::remove_file(open.join(crate::runs::CLOSED)).expect("reopen");
        let parent = whole.parent().expect("parent");

        let mut retiring = patient();
        let done = pass(&mut retiring, data, &[&whole, &output, &text, &open], MOST);
        assert!(done.failed.is_none(), "{:?}", done.failed);
        assert_eq!((done.gone, done.packs.len()), (1, 0));
        assert_eq!(
            names(parent),
            [whole.file_name().unwrap().to_str().unwrap()]
        );
        assert_eq!(
            expired::find(parent, &names(parent)[0]).expect("find"),
            Some(77)
        );
        assert!(!whole.exists() && !text_of(data, &whole).unwrap().exists());
        assert!(
            packs::Pack::open(&output)
                .unwrap()
                .unwrap()
                .list()
                .unwrap()
                .len()
                == 1
        );
        for kept in [&output, &text, &open] {
            assert!(kept.is_dir() && text_of(data, kept).unwrap().is_dir());
        }

        // Its output expired too: the run goes, and the pack with its last row.
        packs::expire(&output).expect("expire");
        let done = pass(&mut retiring, data, &[&output, &text, &open], MOST);
        let pack = packs::place(&output).unwrap().0;
        assert_eq!((done.gone, &done.packs), (1, &vec![pack.clone()]));
        assert!(!output.exists() && !pack.exists());
        assert_eq!(names(parent).len(), 2);
    }

    #[test]
    fn a_run_the_ledger_names_is_finished_after_a_start_and_no_more_than_most_are_named() {
        let data = tempfile::tempdir().expect("tempdir");
        let data = data.path();
        let runs: Vec<PathBuf> = (1..=3).map(|n| run(data, 3, n)).collect();
        for dir in &runs {
            packs::expire(dir).expect("expire");
        }
        let parent = runs[0].parent().expect("parent");

        // Named, and a crash before anything went: text only of one, both of another.
        let cut: Vec<&str> = runs[..2]
            .iter()
            .map(|dir| dir.file_name().unwrap().to_str().unwrap())
            .collect();
        expired::append(parent, &cut, 5).expect("ledger");
        fs::remove_dir_all(&runs[0]).expect("raw gone");

        // A line that names no run names nothing to remove, whatever path it would make.
        expired::append(parent, &["..", "launcher"], 5).expect("ledger");
        fs::write(parent.join("launcher"), b"not a run").expect("file");

        let mut retiring = patient();
        let done = pass(&mut retiring, data, &[], MOST);
        assert!(done.failed.is_none(), "{:?}", done.failed);
        assert_eq!(done.gone, 2);
        assert!(!runs[1].exists() && !text_of(data, &runs[0]).unwrap().exists());
        assert!(runs[2].is_dir() && names(parent).len() == 4);
        assert!(parent.join("launcher").is_file() && runs[2].is_dir());

        let more = run(data, 3, 4);
        packs::expire(&more).expect("expire");
        let done = pass(&mut retiring, data, &[&runs[2], &more], 1);
        assert_eq!((done.gone, names(parent).len()), (1, 5));
        assert!(!runs[2].exists() && more.is_dir());
    }

    #[test]
    fn what_is_not_taken_in_time_is_owed_and_nothing_new_is_named_while_a_run_waits() {
        let data = tempfile::tempdir().expect("tempdir");
        let data = data.path();
        let (first, second, third) = (run(data, 3, 1), run(data, 4, 2), run(data, 5, 3));
        for dir in [&first, &second, &third] {
            packs::expire(dir).expect("expire");
        }
        let parent = first.parent().expect("parent");

        // Out of time at once: both are named, and one pack's runs go all the same.
        let mut retiring = Retiring {
            within: Duration::ZERO,
            ..Retiring::default()
        };
        let done = pass(&mut retiring, data, &[&first, &second], MOST);
        assert!(done.failed.is_none(), "{:?}", done.failed);
        assert_eq!((done.gone, names(parent).len()), (1, 2));
        assert!(!first.exists() && second.is_dir());

        // The run that waits cannot be taken: it is said, and no other run of that user
        // is named, so what waits stays among the ledger's newest lines.
        let (pack, _) = packs::place(&second).expect("place");
        fs::rename(&pack, pack.with_extension("aside")).expect("aside");
        fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        let done = pass(&mut retiring, data, &[&third], MOST);
        assert!(done.failed.is_some());
        assert_eq!((done.gone, names(parent).len()), (0, 2));
        assert!(second.is_dir() && third.is_dir());

        // Once it can be, it goes, and the next is named after it.
        fs::rename(pack.with_extension("aside"), &pack).expect("back");
        let done = pass(&mut retiring, data, &[&third], MOST);
        assert!(done.failed.is_none(), "{:?}", done.failed);
        assert_eq!((done.gone, names(parent).len()), (2, 3));
        assert!(!second.exists() && !third.exists());
    }

    #[test]
    fn a_pack_that_cannot_be_read_keeps_its_runs() {
        let data = tempfile::tempdir().expect("tempdir");
        let data = data.path();
        let dir = run(data, 3, 1);
        packs::expire(&dir).expect("expire");
        let (pack, _) = packs::place(&dir).expect("place");
        fs::rename(&pack, pack.with_extension("aside")).expect("aside");
        fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");

        let mut retiring = patient();
        let done = pass(&mut retiring, data, &[&dir], MOST);
        assert_eq!(done.gone, 0);
        assert!(dir.is_dir() && names(dir.parent().unwrap()).is_empty());
    }
}
