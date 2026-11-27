//! Marks (POSITIONS P18, P21): a note on a recording, or on one of its commands, that it
//! is to be kept or removed, and how much of it. A mark is a tag in decision 47's sense:
//! anyone who can read what it marks may set it, it changes no access and hides nothing,
//! and here it is only listed, never acted on. One mark stands per target; setting
//! another replaces it. They are the daemon's own notes, kept in one small file beside
//! the store, and a mark does not outlive a deleted recording: its removal is the
//! ledger's to say.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ttx_log::removals::Level;

const FILE: &str = "marks";
/// How many marks are kept: the table is a root daemon's memory.
const MOST: usize = 50_000;
/// How many of them one recording and its commands may hold: a command's id is taken on
/// the marker's word, and one recording's owner must not fill the table for everyone.
const MOST_OF_ONE: usize = 1024;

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

/// What a mark is on: a recording's key, and the id of one of its commands, or empty for
/// the recording itself.
pub type Target = (String, String);

#[derive(Default)]
pub struct Marks {
    /// `None` for a daemon that keeps no store: marks then last until it stops.
    path: Option<PathBuf>,
    /// The file is there but could not be read, so nothing may replace it.
    unread: bool,
    marks: BTreeMap<Target, Mark>,
}

impl Marks {
    /// Read the marks kept in `data`. A line that makes no sense is dropped.
    pub fn load(data: &Path) -> Marks {
        let path = data.join(FILE);
        let (text, unread) = match fs::read_to_string(&path) {
            Ok(text) => (text, false),
            Err(error) => (String::new(), error.kind() != io::ErrorKind::NotFound),
        };
        Marks {
            path: Some(path),
            unread,
            marks: text.lines().filter_map(line).collect(),
        }
    }

    /// The store the marks are kept beside.
    pub fn data(&self) -> Option<&Path> {
        self.path.as_deref().and_then(Path::parent)
    }

    /// Every mark, by what it is on.
    pub fn all(&self) -> impl Iterator<Item = (&Target, &Mark)> {
        self.marks.iter()
    }

    /// The mark on a recording itself.
    pub fn of(&self, recording: &str) -> Option<&Mark> {
        self.marks.get(&(recording.to_owned(), String::new()))
    }

    /// Mark `target`, or with no mark clear it. Says whether anything changed; memory
    /// changes only once the file has.
    pub fn set(&mut self, target: Target, mark: Option<Mark>) -> io::Result<bool> {
        let same =
            |old: &Mark| mark.is_some_and(|new| (new.verb, new.level) == (old.verb, old.level));
        if self.marks.get(&target).map_or(mark.is_none(), same) {
            return Ok(false);
        }
        let mut next = self.marks.clone();
        match mark {
            Some(mark) => {
                let of_one = next.keys().filter(|(key, _)| *key == target.0).count();
                if !next.contains_key(&target) && (next.len() >= MOST || of_one >= MOST_OF_ONE) {
                    return Err(io::Error::other("too many marks"));
                }
                next.insert(target, mark);
            }
            None => {
                next.remove(&target);
            }
        }
        self.keep(next)?;
        Ok(true)
    }

    /// Drop the marks on the recordings `gone` says are, by key, and on their commands.
    pub fn forget(&mut self, gone: impl Fn(&str) -> bool) -> io::Result<()> {
        if !self.marks.keys().any(|(key, _)| gone(key)) {
            return Ok(());
        }
        let mut next = self.marks.clone();
        next.retain(|(key, _), _| !gone(key));
        self.keep(next)
    }

    /// Write `next` in place of the file, whole or not at all, then hold it.
    fn keep(&mut self, next: BTreeMap<Target, Mark>) -> io::Result<()> {
        if self.unread {
            return Err(io::Error::other(
                "the marks file could not be read, and is left as it is",
            ));
        }
        if let Some(path) = &self.path {
            let temp = path.with_extension("tmp");
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temp)?;
            for ((key, command), mark) in &next {
                writeln!(
                    file,
                    "{key}\t{command}\t{}\t{}\t{}\t{}",
                    mark.verb.name(),
                    mark.level.name(),
                    mark.uid,
                    mark.at_unix_ns
                )?;
            }
            file.sync_all()?;
            fs::rename(&temp, path)?;
            // The rename is what a restart reads; a directory that will not sync is not undone.
            if let Some(dir) = path.parent() {
                let _ = File::open(dir).and_then(|dir| dir.sync_all());
            }
        }
        self.marks = next;
        Ok(())
    }
}

/// One line of the file: `key, command, verb, level, uid, at`, tab-separated.
fn line(line: &str) -> Option<(Target, Mark)> {
    let mut fields = line.split('\t');
    let mut field = || fields.next();
    let target = (field()?.to_owned(), field()?.to_owned());
    let mark = Mark {
        verb: Verb::parse(field()?)?,
        level: Level::parse(field()?)?,
        uid: field()?.parse().ok()?,
        at_unix_ns: field()?.parse().ok()?,
    };
    Some((target, mark))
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

    #[test]
    fn a_mark_is_replaced_cleared_and_read_back_and_goes_with_its_recording() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = |command: &str| ("runs/1000/a".to_owned(), command.to_owned());
        let mut marks = Marks::load(data.path());
        let remove = mark(Verb::Remove, Level::Output);
        assert!(marks.set(run(""), Some(remove)).expect("set"));
        assert!(
            !marks.set(run(""), Some(remove)).expect("same"),
            "no change"
        );
        // One mark per target: another replaces it; a command's is its own.
        let keep = mark(Verb::Keep, Level::All);
        assert!(marks.set(run(""), Some(keep)).expect("replace"));
        assert!(marks.set(run("c1"), Some(remove)).expect("command"));
        assert!(
            marks
                .set(("b".to_owned(), String::new()), Some(remove))
                .expect("other")
        );
        let read = Marks::load(data.path());
        assert_eq!(read.of("runs/1000/a"), Some(&keep));
        assert_eq!(read.all().count(), 3);
        // Cleared, and clearing what is not marked changes nothing.
        assert!(marks.set(run("c1"), None).expect("clear"));
        assert!(!marks.set(run("c1"), None).expect("clear again"));
        // A deleted recording's marks go with it, its commands' too, and no other's.
        marks.set(run("c2"), Some(remove)).expect("command");
        marks.forget(|key| key == "runs/1000/a").expect("forget");
        let read = Marks::load(data.path());
        let left: Vec<&Target> = read.all().map(|(target, _)| target).collect();
        assert_eq!(left, [&("b".to_owned(), String::new())]);
    }

    #[test]
    fn one_recording_cannot_fill_the_table_and_a_damaged_line_is_dropped() {
        let data = tempfile::tempdir().expect("tempdir");
        let mut marks = Marks::load(data.path());
        let keep = mark(Verb::Keep, Level::All);
        let of = |key: &str, command: &str| (key.to_owned(), command.to_owned());
        marks.marks = (0..MOST_OF_ONE)
            .map(|n| (of("a", &n.to_string()), keep))
            .collect();
        assert!(marks.set(of("a", "one more"), Some(keep)).is_err());
        // Another recording still has room, and one of the full one's is still replaced.
        assert!(marks.set(of("b", ""), Some(keep)).expect("room"));
        let remove = mark(Verb::Remove, Level::Output);
        assert!(marks.set(of("a", "0"), Some(remove)).expect("replace"));
        let whole = "c\t\tremove\tinput\t7\t9\n";
        let damaged = format!("{whole}d\t\tshred\tall\t7\t9\ne\t\tkeep\n");
        fs::write(data.path().join(FILE), damaged).expect("write");
        let read = Marks::load(data.path());
        assert_eq!(read.all().count(), 1);
        let kept = read.of("c").map(|m| (m.verb, m.level, m.uid));
        assert_eq!(kept, Some((Verb::Remove, Level::Input, 7)));
    }

    #[test]
    fn an_unreadable_marks_file_is_left_as_it_is() {
        let data = tempfile::tempdir().expect("tempdir");
        // Not text: it cannot be read, and what it holds is not known.
        fs::write(data.path().join(FILE), [0xFF, 0xFE]).expect("write");
        let mut marks = Marks::load(data.path());
        let set = marks.set(
            ("a".to_owned(), String::new()),
            Some(mark(Verb::Keep, Level::All)),
        );
        assert!(set.is_err());
        assert_eq!(
            fs::read(data.path().join(FILE)).expect("read"),
            [0xFF, 0xFE]
        );
    }
}
