//! The ledger of removals (POSITIONS P12): a note of each thing removed on purpose, kept
//! where the directory it was in is kept, so the note outlives the directory.
//!
//! One file, [`LEDGER`], in each directory that holds recordings (`terminals/`,
//! `runs/<uid>/`, `owned/<uid>/`): a recording's ledger is found from its own path, and one
//! user's removals lie with that user's recordings. It is a run of records,
//!
//! ```text
//! len u32 | crc32c u32 | at_unix_ns u64 | by_uid u32 | level u8 | 0 0 0 | cid u64 | name
//! ```
//!
//! little-endian, `len` the bytes after the checksum, which covers them. It is appended to
//! by the daemon alone, never from the capture path, and a batch is one flush. A reader
//! stops at the first record that is torn or does not check, and a writer cuts that tail
//! off before it appends. The file may be rewritten whole ([`rewrite`]): a reader holds it
//! open, so it tells a new file from the old by its inode and reads it afresh.
//!
//! [`tombstone::is_tombstoned`](crate::tombstone::is_tombstoned) reads this ledger as well
//! as the `TOMBSTONE` file, so every guard on a deleted recording holds whether or not its
//! directory is still there.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::crc32c;

/// The ledger's file name in a directory of recordings.
pub const LEDGER: &str = "removals";
/// Bytes before a record's name: its length and checksum, then the fixed fields.
const FIXED: usize = 8 + 24;
/// The longest name a record may carry: past it the record is taken as damage.
const NAME_MAX: usize = 255;

/// How much of a recording, or of one command, a removal took (POSITIONS P21): a ladder,
/// each level taking what the ones before it take.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Level {
    /// What was written: output content.
    Output = 1,
    /// And what was typed for it.
    Input = 2,
    /// And the command line, with its directory and environment.
    Command = 3,
    /// Everything: nothing of it stays but this note.
    All = 4,
}

impl Level {
    /// The level a stored byte names.
    pub fn from_u8(b: u8) -> Option<Level> {
        [Level::Output, Level::Input, Level::Command, Level::All]
            .into_iter()
            .find(|l| *l as u8 == b)
    }

    /// The level as it is written and typed.
    pub fn name(self) -> &'static str {
        match self {
            Level::Output => "output",
            Level::Input => "input",
            Level::Command => "command",
            Level::All => "all",
        }
    }

    /// The level a name means.
    pub fn parse(name: &str) -> Option<Level> {
        [Level::Output, Level::Input, Level::Command, Level::All]
            .into_iter()
            .find(|l| l.name() == name)
    }
}

/// One removal: what went, how much of it, by whom and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// The recording's directory name.
    pub name: String,
    /// The command of a run it was taken from; 0 for the recording itself.
    pub cid: u64,
    pub level: Level,
    /// Who removed it; `u32::MAX` where that was not recorded.
    pub by_uid: u32,
    pub at_unix_ns: u64,
}

impl Removal {
    /// A whole recording, removed with everything it held.
    pub fn recording(name: &str, by_uid: u32, at_unix_ns: u64) -> Removal {
        Removal {
            name: name.to_owned(),
            cid: 0,
            level: Level::All,
            by_uid,
            at_unix_ns,
        }
    }

    /// Whether this removal took the whole recording: what a deletion guard asks.
    fn whole(&self) -> bool {
        self.cid == 0 && self.level == Level::All
    }

    /// The removal as it is written.
    pub fn encode(&self) -> Vec<u8> {
        let name = &self.name.as_bytes()[..self.name.len().min(NAME_MAX)];
        let mut body = Vec::with_capacity(24 + name.len());
        body.extend_from_slice(&self.at_unix_ns.to_le_bytes());
        body.extend_from_slice(&self.by_uid.to_le_bytes());
        body.extend_from_slice(&[self.level as u8, 0, 0, 0]);
        body.extend_from_slice(&self.cid.to_le_bytes());
        body.extend_from_slice(name);
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc32c(&body).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }
}

/// Decode a ledger's bytes: every record up to the first that is torn or does not check,
/// and how many bytes those took.
pub fn decode(bytes: &[u8]) -> (Vec<Removal>, usize) {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(head) = bytes.get(at..at + 8) {
        let len = u32::from_le_bytes(head[..4].try_into().expect("4 bytes")) as usize;
        let crc = u32::from_le_bytes(head[4..].try_into().expect("4 bytes"));
        if !(FIXED - 8..=FIXED - 8 + NAME_MAX).contains(&len) {
            break;
        }
        let Some(body) = bytes.get(at + 8..at + 8 + len) else {
            break;
        };
        let word = |i: usize| u64::from_le_bytes(body[i..i + 8].try_into().expect("8 bytes"));
        let (Some(level), Ok(name)) = (Level::from_u8(body[12]), str::from_utf8(&body[24..]))
        else {
            break;
        };
        if crc32c(body) != crc {
            break;
        }
        out.push(Removal {
            name: name.to_owned(),
            cid: word(16),
            level,
            by_uid: u32::from_le_bytes(body[8..12].try_into().expect("4 bytes")),
            at_unix_ns: word(0),
        });
        at += 8 + len;
    }
    (out, at)
}

/// A ledger as one process holds it: the file, kept open so that its inode names it for as
/// long as it is held, how far it has been read, and what it says is gone.
#[derive(Default)]
struct Ledger {
    file: Option<(File, u64, u64)>,
    /// Bytes read and found whole: where the next record begins.
    valid: u64,
    /// Recordings removed whole.
    gone: HashSet<String>,
    /// Commands of runs whose output, or more, was removed.
    commands: HashSet<(String, u64)>,
}

impl Ledger {
    /// Read the ledger at `path` from its start; one that is not there says nothing.
    fn load(path: &Path) -> io::Result<Ledger> {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Ledger::default()),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let mut ledger = Ledger {
            file: Some((file, meta.dev(), meta.ino())),
            ..Ledger::default()
        };
        ledger.take(&bytes);
        Ok(ledger)
    }

    /// Take in the bytes that follow what was read.
    fn take(&mut self, bytes: &[u8]) {
        let (removals, read) = decode(bytes);
        self.valid += read as u64;
        for removal in removals {
            self.note(removal);
        }
    }

    fn note(&mut self, removal: Removal) {
        if removal.whole() {
            self.gone.insert(removal.name);
        } else if removal.cid != 0 {
            self.commands.insert((removal.name, removal.cid));
        }
    }

    /// Catch up with a ledger another process writes: its new records, or all of it where
    /// the file was replaced. A failure leaves what was known.
    fn refresh(&mut self, path: &Path) {
        let Ok(now) = fs::metadata(path) else {
            // Gone, or never there: a ledger is not removed, so nothing known is dropped.
            return;
        };
        let same = self
            .file
            .as_ref()
            .is_some_and(|(_, dev, ino)| (*dev, *ino) == (now.dev(), now.ino()));
        if !same || now.len() < self.valid {
            if let Ok(fresh) = Ledger::load(path) {
                *self = fresh;
            }
            return;
        }
        if now.len() == self.valid {
            return;
        }
        let Some((file, ..)) = &self.file else {
            return;
        };
        let mut tail = vec![0u8; (now.len() - self.valid) as usize];
        if file.read_exact_at(&mut tail, self.valid).is_ok() {
            self.take(&tail);
        }
    }
}

/// Every ledger this process has read, by its path.
static LEDGERS: Mutex<Option<HashMap<PathBuf, Ledger>>> = Mutex::new(None);
/// This process is the one that writes the ledgers: what it holds is all there is, and it
/// looks at no file again to answer.
static WRITER: AtomicBool = AtomicBool::new(false);

/// Run `f` on the ledger of the directory `parent`, read first if it has not been.
fn with<T>(parent: &Path, f: impl FnOnce(&mut Ledger, &Path) -> T) -> io::Result<T> {
    let mut ledgers = LEDGERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ledgers = ledgers.get_or_insert_with(HashMap::new);
    let path = parent.join(LEDGER);
    if !ledgers.contains_key(&path) {
        ledgers.insert(path.clone(), Ledger::load(&path)?);
    } else if !WRITER.load(Ordering::Relaxed) {
        ledgers
            .get_mut(&path)
            .expect("checked above")
            .refresh(&path);
    }
    Ok(f(ledgers.get_mut(&path).expect("read above"), &path))
}

/// The directory a recording is in, and its name there.
fn place(dir: &Path) -> Option<(&Path, &str)> {
    Some((dir.parent()?, dir.file_name()?.to_str()?))
}

/// Whether the ledger beside the recording directory `dir` says it was removed whole. A
/// ledger that cannot be read says nothing: a guard must not take every recording for
/// deleted because of one bad read.
pub fn removed(dir: &Path) -> bool {
    place(dir).is_some_and(|(parent, name)| {
        with(parent, |ledger, _| ledger.gone.contains(name)).unwrap_or(false)
    })
}

/// Whether the ledger says anything was removed from command `cid` of the run at `dir`.
pub fn removed_from(dir: &Path, cid: u64) -> bool {
    place(dir).is_some_and(|(parent, name)| {
        with(parent, |ledger, _| {
            ledger.commands.contains(&(name.to_owned(), cid))
        })
        .unwrap_or(false)
    })
}

/// Make this process the ledgers' writer, reading each of `parents`' now: from here it
/// answers from what it holds, and a ledger that cannot be read is an error, not silence.
pub fn writer(parents: impl IntoIterator<Item = PathBuf>) -> io::Result<()> {
    for parent in parents {
        with(&parent, |_, _| ())?;
    }
    WRITER.store(true, Ordering::Relaxed);
    Ok(())
}

/// Append `removals` to the ledger of the directory `parent`, in one write. With `sync`
/// they are on the disk when this returns; without, the caller flushes (a batch does, once,
/// with the whole filesystem) before it removes what they name.
pub fn append(parent: &Path, removals: &[Removal], sync: bool) -> io::Result<()> {
    with(parent, |ledger, path| {
        let made = !path.exists();
        // Opened to write here: what reading holds open is for reading.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        let meta = file.metadata()?;
        let held = ledger.file.as_ref().map(|(_, dev, ino)| (*dev, *ino));
        if !made && held != Some((meta.dev(), meta.ino())) {
            // Replaced since it was read: what it says now is what is appended to.
            *ledger = Ledger::load(path)?;
        }
        ledger.file = Some((file, meta.dev(), meta.ino()));
        let (file, ..) = ledger.file.as_ref().expect("set above");
        // A torn tail would hide everything written after it.
        if file.metadata()?.len() != ledger.valid {
            file.set_len(ledger.valid)?;
        }
        let bytes: Vec<u8> = removals.iter().flat_map(Removal::encode).collect();
        file.write_all_at(&bytes, ledger.valid)?;
        if sync {
            file.sync_all()?;
            if made {
                File::open(parent)?.sync_all()?;
            }
        }
        ledger.valid += bytes.len() as u64;
        for removal in removals {
            ledger.note(removal.clone());
        }
        Ok(())
    })?
}

/// Rewrite the ledger of `parent` whole, each removal as `edit` returns it. Dropping the
/// removal of a whole recording makes its name read as never deleted: that is for a
/// recording brought back on purpose, not for tidying.
pub fn rewrite(parent: &Path, mut edit: impl FnMut(Removal) -> Option<Removal>) -> io::Result<()> {
    with(parent, |ledger, path| {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let kept: Vec<u8> = decode(&bytes)
            .0
            .into_iter()
            .filter_map(&mut edit)
            .flat_map(|removal| removal.encode())
            .collect();
        let tmp = parent.join(format!(".{LEDGER}.tmp"));
        let file = File::create(&tmp)?;
        file.write_all_at(&kept, 0)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(parent)?.sync_all()?;
        *ledger = Ledger::load(path)?;
        Ok(())
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gone(name: &str) -> Removal {
        Removal::recording(name, 7, 9)
    }

    #[test]
    fn a_removed_recording_reads_as_removed_with_no_directory_and_only_when_removed_whole() {
        let parent = tempfile::tempdir().expect("tempdir");
        let dir = |name: &str| parent.path().join(name);
        assert!(!removed(&dir("a")));
        let output = Removal {
            cid: 5,
            level: Level::Output,
            ..gone("b")
        };
        append(parent.path(), &[gone("a"), output.clone()], true).expect("append");
        assert!(removed(&dir("a")), "no directory was ever there");
        assert!(!removed(&dir("b")), "one command's output is not the run");
        assert!(removed_from(&dir("b"), 5) && !removed_from(&dir("b"), 6));
        let read = decode(&fs::read(parent.path().join(LEDGER)).expect("read")).0;
        assert_eq!(read, [gone("a"), output]);
    }

    #[test]
    fn a_torn_tail_hides_nothing_before_it_and_is_cut_off_before_the_next_append() {
        let parent = tempfile::tempdir().expect("tempdir");
        let path = parent.path().join(LEDGER);
        let mut bytes = gone("a").encode();
        let torn = gone("b").encode();
        bytes.extend_from_slice(&torn[..torn.len() - 3]);
        fs::write(&path, &bytes).expect("write");
        assert!(removed(&parent.path().join("a")));
        assert!(!removed(&parent.path().join("b")), "torn: not said");
        append(parent.path(), &[gone("c")], true).expect("append");
        let read = decode(&fs::read(&path).expect("read")).0;
        assert_eq!(read, [gone("a"), gone("c")]);
        // A record that does not check ends the reading too.
        let mut flipped = gone("d").encode();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert_eq!(decode(&flipped), (Vec::new(), 0));
    }

    #[test]
    fn a_reader_follows_what_another_writes_and_a_ledger_rewritten_whole() {
        let parent = tempfile::tempdir().expect("tempdir");
        let path = parent.path().join(LEDGER);
        let dir = |name: &str| parent.path().join(name);
        fs::write(&path, gone("a").encode()).expect("write");
        assert!(removed(&dir("a")) && !removed(&dir("b")));
        // Another process appends: only the tail is new.
        let mut all = fs::read(&path).expect("read");
        all.extend(gone("b").encode());
        fs::write(&path, &all).expect("append");
        assert!(removed(&dir("b")));
        // And replaces the file: a new inode, read afresh, the old one still held open.
        let other = parent.path().join("other");
        fs::write(&other, gone("c").encode()).expect("write");
        fs::rename(&other, &path).expect("replace");
        assert!(removed(&dir("c")) && !removed(&dir("a")));
        // Rewritten here: what the edit keeps stands.
        append(parent.path(), &[gone("d")], true).expect("append");
        rewrite(parent.path(), |r| (r.name != "c").then_some(r)).expect("rewrite");
        assert!(removed(&dir("d")) && !removed(&dir("c")));
    }
}
