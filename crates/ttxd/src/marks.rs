//! Marks (POSITIONS P18, P21): a note on a recording, or on one of its commands, that it
//! is to be kept or removed, and how much of it. A mark is a tag in decision 47's sense:
//! anyone who can read what it marks may set it, it changes no access and hides nothing,
//! and here it is only listed, never acted on. One mark stands per target; setting
//! another replaces it. A recording's marks are a small file in its own directory, so the
//! daemon holds none and the store may hold any number; they go with the directory, and
//! do not outlive it: a removal is the ledger's to say.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ttx_log::removals::Level;
use ttx_log::tombstone;

const FILE: &str = "marks";
/// How many marks one recording and its commands may hold. A command's id is taken on
/// the marker's word (which commands a recording holds is the index's to say, and the
/// index is derived), so this is what keeps one file small.
const MOST_OF_ONE: usize = 4096;

/// What a mark asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    Keep,
    Remove,
}

impl Verb {
    /// The verb as it is written and typed.
    pub fn name(self) -> &'static str {
        match self {
            Verb::Keep => "keep",
            Verb::Remove => "remove",
        }
    }

    /// The verb a name means.
    pub fn parse(name: &str) -> Option<Verb> {
        [Verb::Keep, Verb::Remove]
            .into_iter()
            .find(|v| v.name() == name)
    }
}

/// One mark: what is asked, of how much, by whom and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    pub verb: Verb,
    pub level: Level,
    pub uid: u32,
    pub at_unix_ns: u64,
}

/// The marks in the recording directory `dir`, by command id, the recording's own under
/// the empty one. A directory without the file has none; a line that makes no sense is
/// dropped.
pub fn read(dir: &Path) -> io::Result<BTreeMap<String, Mark>> {
    match fs::read_to_string(dir.join(FILE)) {
        Ok(text) => Ok(text.lines().filter_map(line).collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e),
    }
}

/// The mark on the recording itself; none where its marks cannot be read.
pub fn of(dir: &Path) -> Option<Mark> {
    read(dir).ok()?.remove("")
}

/// Mark `command` of the recording at `dir` (the recording itself, where empty), or with
/// no mark clear it. Says whether anything changed. A file that cannot be read is left as
/// it is. For the caller that holds the deleter's lock and has found the recording there
/// under it: the directory is never made, and a file written into one being removed would
/// stop its removal.
pub fn set(dir: &Path, command: &str, mark: Option<Mark>) -> io::Result<bool> {
    let mut marks = read(dir)?;
    let same = |old: &Mark| mark.is_some_and(|new| (new.verb, new.level) == (old.verb, old.level));
    if marks.get(command).map_or(mark.is_none(), same) {
        return Ok(false);
    }
    match mark {
        Some(mark) => {
            if !marks.contains_key(command) && marks.len() >= MOST_OF_ONE {
                return Err(io::Error::other("too many marks on one recording"));
            }
            // One that holds nothing is not a recording yet: its owner's claim of the
            // directory takes it only while it is empty.
            let holds = fs::read_dir(dir)?
                .flatten()
                .any(|e| e.path().extension().is_some_and(|x| x == "seg"));
            if !holds {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "the recording holds nothing yet",
                ));
            }
            marks.insert(command.to_owned(), mark);
        }
        None => {
            marks.remove(command);
        }
    }
    let path = dir.join(FILE);
    if marks.is_empty() {
        fs::remove_file(&path)?;
    } else {
        let temp = dir.join("marks.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        for (command, mark) in &marks {
            writeln!(
                file,
                "{command}\t{}\t{}\t{}\t{}",
                mark.verb.name(),
                mark.level.name(),
                mark.uid,
                mark.at_unix_ns
            )?;
        }
        file.sync_all()?;
        fs::rename(&temp, &path)?;
    }
    // The rename is what a restart reads; a directory that will not sync is not undone.
    let _ = File::open(dir).and_then(|dir| dir.sync_all());
    Ok(true)
}

/// Every marked recording in the store at `data`, by key, with its directory: what root
/// lists. One look into each recording's directory.
pub fn marked(data: &Path) -> Vec<(String, PathBuf)> {
    let subdirs = |dir: PathBuf| {
        fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
    };
    let observed = subdirs(data.join("terminals"));
    let of_users = ["owned", "runs"].into_iter().flat_map(|kind| {
        subdirs(data.join(kind)).flat_map(move |(uid, users)| {
            subdirs(users).map(move |(id, dir)| (format!("{kind}/{uid}/{id}"), dir))
        })
    });
    let mut marked: Vec<(String, PathBuf)> = observed
        .chain(of_users)
        .filter(|(_, dir)| dir.join(FILE).is_file() && !tombstone::is_tombstoned(dir))
        .collect();
    marked.sort();
    marked
}

/// Move the marks an earlier daemon kept in one file beside the store into the
/// recordings they are on, once, at start. A mark on a recording that has gone, or that
/// cannot be written, is dropped: a mark does not outlive what it is on.
pub fn migrate(data: &Path) {
    let old = data.join(FILE);
    let Ok(text) = fs::read_to_string(&old) else {
        return;
    };
    for line in text.lines() {
        let Some((key, rest)) = line.split_once('\t') else {
            continue;
        };
        // The file was the daemon's own, but a key is still only ever a name under the store.
        let named = !key.is_empty()
            && key
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
        let dir = match key.split('/').count() {
            1 => data.join("terminals").join(key),
            _ => data.join(key),
        };
        let Some((command, mark)) = self::line(rest) else {
            continue;
        };
        if !named
            || !(key.split('/').count() == 1
                || key.starts_with("owned/")
                || key.starts_with("runs/"))
            || !tombstone::no_links(data, &dir)
            || !dir.is_dir()
            || tombstone::is_tombstoned(&dir)
        {
            continue;
        }
        if let Err(e) = set(&dir, &command, Some(mark)) {
            eprintln!("ttxd: a mark on {key} was not moved into its recording: {e}");
        }
    }
    if let Err(e) = fs::remove_file(&old) {
        eprintln!("ttxd: the old marks file is still there: {e}");
    }
}

/// One line of the file: `command, verb, level, uid, at`, tab-separated.
fn line(line: &str) -> Option<(String, Mark)> {
    let mut fields = line.split('\t');
    let mut field = || fields.next();
    let command = field()?.to_owned();
    let mark = Mark {
        verb: Verb::parse(field()?)?,
        level: Level::parse(field()?)?,
        uid: field()?.parse().ok()?,
        at_unix_ns: field()?.parse().ok()?,
    };
    Some((command, mark))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(verb: Verb, level: Level) -> Mark {
        Mark {
            verb,
            level,
            uid: 1000,
            at_unix_ns: 7,
        }
    }

    /// A recording directory under `data` that holds a segment.
    fn recording(data: &Path, rel: &str) -> PathBuf {
        let dir = data.join(rel);
        fs::create_dir_all(&dir).expect("recording");
        fs::write(dir.join("a.seg"), b"bytes").expect("segment");
        dir
    }

    #[test]
    fn a_mark_is_replaced_cleared_and_read_back_and_goes_with_its_recording() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = recording(data.path(), "runs/1000/a");
        let other = recording(data.path(), "terminals/b");
        let remove = mark(Verb::Remove, Level::Output);
        assert!(set(&run, "", Some(remove)).expect("set"));
        assert!(!set(&run, "", Some(remove)).expect("same"), "no change");
        // One mark per target: another replaces it; a command's is its own.
        let keep = mark(Verb::Keep, Level::All);
        assert!(set(&run, "", Some(keep)).expect("replace"));
        assert!(set(&run, "c1", Some(remove)).expect("command"));
        assert!(set(&other, "", Some(remove)).expect("other"));
        assert_eq!(of(&run), Some(keep));
        assert_eq!(read(&run).expect("read").len(), 2);
        let keys =
            |data: &Path| -> Vec<String> { marked(data).into_iter().map(|(key, _)| key).collect() };
        assert_eq!(keys(data.path()), ["b", "runs/1000/a"]);
        // Cleared, and clearing what is not marked changes nothing; the last one cleared
        // leaves no file.
        assert!(set(&run, "c1", None).expect("clear"));
        assert!(!set(&run, "c1", None).expect("clear again"));
        assert!(set(&run, "", None).expect("clear"));
        assert!(!run.join(FILE).exists() && !run.join("marks.tmp").exists());
        // A deleted recording's marks go with its directory, and no other's.
        fs::remove_dir_all(&other).expect("deleted");
        assert!(keys(data.path()).is_empty());
        // Nor is a directory made for a mark, or one that holds nothing marked.
        assert!(set(&other, "", Some(keep)).is_err() && !other.exists());
        let empty = data.path().join("owned/1000/e");
        fs::create_dir_all(&empty).expect("claimed");
        assert!(set(&empty, "", Some(keep)).is_err());
        assert_eq!(fs::read_dir(&empty).expect("list").count(), 0);
    }

    #[test]
    fn one_recording_holds_only_so_many_and_a_damaged_line_is_dropped() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = recording(data.path(), "terminals/a");
        let keep = "keep\tall\t7\t9\n";
        let full: String = (0..MOST_OF_ONE).map(|n| format!("{n}\t{keep}")).collect();
        fs::write(dir.join(FILE), full).expect("write");
        let one = mark(Verb::Keep, Level::All);
        assert!(set(&dir, "one more", Some(one)).is_err());
        // One of the full one's is still replaced.
        assert!(set(&dir, "0", Some(mark(Verb::Remove, Level::Output))).expect("replace"));
        let damaged = "\tremove\tinput\t7\t9\nd\tshred\tall\t7\t9\ne\tkeep\n";
        fs::write(dir.join(FILE), damaged).expect("write");
        let read = read(&dir).expect("read");
        assert_eq!(read.len(), 1);
        let kept = of(&dir).map(|m| (m.verb, m.level, m.uid));
        assert_eq!(kept, Some((Verb::Remove, Level::Input, 7)));
    }

    #[test]
    fn an_unreadable_marks_file_is_left_as_it_is() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = recording(data.path(), "terminals/a");
        // Not text: it cannot be read, and what it holds is not known.
        fs::write(dir.join(FILE), [0xFF, 0xFE]).expect("write");
        assert!(set(&dir, "", Some(mark(Verb::Keep, Level::All))).is_err());
        assert_eq!(fs::read(dir.join(FILE)).expect("read"), [0xFF, 0xFE]);
        assert_eq!(of(&dir), None);
    }

    #[test]
    fn an_earlier_daemons_marks_move_into_their_recordings_once() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = recording(data.path(), "runs/1000/a");
        let observed = recording(data.path(), "terminals/b");
        let outside = recording(data.path(), "elsewhere");
        let old = "runs/1000/a\t\tkeep\tall\t1000\t7\n\
                   runs/1000/a\tc1\tremove\toutput\t1000\t8\n\
                   b\t\tremove\tinput\t0\t9\n\
                   runs/1000/gone\t\tkeep\tall\t1000\t7\n\
                   ../elsewhere\t\tkeep\tall\t0\t7\n\
                   host/../elsewhere\t\tkeep\tall\t0\t7\n";
        fs::write(data.path().join(FILE), old).expect("old file");
        migrate(data.path());
        assert!(!data.path().join(FILE).exists());
        assert_eq!(of(&run), Some(mark(Verb::Keep, Level::All)));
        assert_eq!(read(&run).expect("read").len(), 2);
        assert_eq!(of(&observed).map(|m| m.level), Some(Level::Input));
        assert!(!outside.join(FILE).exists());
        assert_eq!(marked(data.path()).len(), 2);
    }
}
