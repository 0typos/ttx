//! The ledger of removals (POSITIONS P12): a note of each thing removed on purpose, kept
//! where the directory it was in is kept, so the note outlives the directory.
//!
//! One file, [`LEDGER`], in each directory that holds recordings (`terminals/`,
//! `runs/<uid>/`, `owned/<uid>/`): a recording's ledger is found from its own path, and one
//! user's removals lie with that user's recordings. It is a run of records,
//!
//! ```text
//! len u32 | crc32c u32 | at_unix_ns u64 | by_uid u32 | level u8 | 0 0 0 | cid u64 |
//! segment 16 bytes | offset u64 | name
//! ```
//!
//! little-endian, `len` the bytes after the checksum, which covers them. It is appended to
//! by the daemon alone, and a batch is one flush; from the capture path only for a rule's
//! dropping of an output already in its run's pack, unflushed (`ttxd`'s `forget_packed`). A reader
//! stops at the first record that is torn or does not check, and a writer cuts that tail
//! off before it appends; a whole record after it, or more than a torn record's worth of it,
//! is damage inside the file,
//! which a writer refuses rather than cut. The file may be rewritten whole ([`rewrite`]): a reader holds it
//! open, so it tells a new file from the old by its inode and reads it afresh.
//!
//! [`tombstone::is_tombstoned`](crate::tombstone::is_tombstoned) reads this ledger as well
//! as the `TOMBSTONE` file, so every guard on a deleted recording holds whether or not its
//! directory is still there.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::crc32c;

/// The ledger's file name in a directory of recordings.
pub const LEDGER: &str = "removals";
/// Bytes before a record's name: its length and checksum, then the fixed fields.
const FIXED: usize = 8 + 48;
/// The longest name a record may carry: past it the record is taken as damage.
const NAME_MAX: usize = 255;
/// The longest record: a torn tail is shorter.
const RECORD_MAX: usize = FIXED + NAME_MAX;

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
    /// Where that command starts in the run, its argument frame's segment and offset:
    /// what its output's text is known by to a reader that has no command ids. Zeros for
    /// the recording itself.
    pub from: ([u8; 16], u64),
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
            from: ([0; 16], 0),
            level: Level::All,
            by_uid,
            at_unix_ns,
        }
    }

    /// What command `cid` of a run wrote, removed; `from` is where the command starts.
    pub fn output(
        name: &str,
        cid: u64,
        from: ([u8; 16], u64),
        by_uid: u32,
        at_unix_ns: u64,
    ) -> Removal {
        Removal {
            cid,
            from,
            level: Level::Output,
            ..Removal::recording(name, by_uid, at_unix_ns)
        }
    }

    /// Whether this removal took the whole recording: what a deletion guard asks.
    pub fn whole(&self) -> bool {
        self.cid == 0 && self.level == Level::All
    }

    /// The removal as it is written.
    pub fn encode(&self) -> Vec<u8> {
        let name = &self.name.as_bytes()[..self.name.len().min(NAME_MAX)];
        let mut body = Vec::with_capacity(FIXED - 8 + name.len());
        body.extend_from_slice(&self.at_unix_ns.to_le_bytes());
        body.extend_from_slice(&self.by_uid.to_le_bytes());
        body.extend_from_slice(&[self.level as u8, 0, 0, 0]);
        body.extend_from_slice(&self.cid.to_le_bytes());
        body.extend_from_slice(&self.from.0);
        body.extend_from_slice(&self.from.1.to_le_bytes());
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
        let (Some(level), Ok(name)) = (Level::from_u8(body[12]), str::from_utf8(&body[48..]))
        else {
            break;
        };
        if crc32c(body) != crc {
            break;
        }
        out.push(Removal {
            name: name.to_owned(),
            cid: word(16),
            from: (body[24..40].try_into().expect("16 bytes"), word(40)),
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
    /// The commands of each run that something was removed from, and where each starts.
    commands: HashMap<String, HashMap<u64, ([u8; 16], u64)>>,
    /// A whole record follows what was read, or more than one torn record that is not an
    /// unwritten stretch of zeros: a bad record inside the file.
    damaged: bool,
    /// The file's name is known to be on the disk: its directory was synced since it was
    /// opened. A full disk, or an append left unflushed, can leave it made and not synced.
    placed: bool,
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
        let rest = &bytes[ledger.valid as usize..];
        // A torn tail is one record's worth at most, with no whole record after it.
        ledger.damaged = rest.iter().any(|&b| b != 0)
            && (rest.len() >= RECORD_MAX || (1..rest.len()).any(|at| decode(&rest[at..]).1 != 0));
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
            self.commands
                .entry(removal.name)
                .or_default()
                .insert(removal.cid, removal.from);
        }
    }

    /// Refuse to write after a bad record inside the file: cutting there would take the
    /// whole records that follow it.
    fn writable(&self) -> io::Result<()> {
        if self.damaged {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a damaged record inside the ledger of removals: not cut, not appended to",
            ));
        }
        Ok(())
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

/// Every ledger this process has read, keyed by its parent directory to avoid
/// allocating `parent.join(LEDGER)` on every lookup.
static LEDGERS: Mutex<Option<HashMap<PathBuf, (PathBuf, Ledger)>>> = Mutex::new(None);
/// This process is the one that writes the ledgers: what it holds is all there is, and it
/// looks at no file again to answer.
static WRITER: AtomicBool = AtomicBool::new(false);

/// Run `f` on the ledger of the directory `parent`, read first if it has not been.
fn with<T>(parent: &Path, f: impl FnOnce(&mut Ledger, &Path) -> T) -> io::Result<T> {
    let mut ledgers = LEDGERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ledgers = ledgers.get_or_insert_with(HashMap::new);
    if let Some((path, ledger)) = ledgers.get_mut(parent) {
        if !WRITER.load(Ordering::Relaxed) {
            ledger.refresh(path);
        }
        return Ok(f(ledger, path));
    }
    let path = parent.join(LEDGER);
    let ledger = Ledger::load(&path)?;
    let (path, ledger) = ledgers
        .entry(parent.to_path_buf())
        .or_insert((path, ledger));
    Ok(f(ledger, path))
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

/// The commands of the run at `dir` that the ledger says something was removed from: what
/// they wrote is not to be read, kept or indexed again, whatever is still found of it.
/// Each with where it starts in the run.
pub fn removed_commands(dir: &Path) -> HashMap<u64, ([u8; 16], u64)> {
    place(dir)
        .and_then(|(parent, name)| {
            with(parent, |ledger, _| ledger.commands.get(name).cloned()).ok()?
        })
        .unwrap_or_default()
}

/// Whether the ledger says something was removed from command `cid` of the run at `dir`.
pub fn removed_from(dir: &Path, cid: u64) -> bool {
    place(dir).is_some_and(|(parent, name)| {
        with(parent, |ledger, _| {
            ledger
                .commands
                .get(name)
                .is_some_and(|cids| cids.contains_key(&cid))
        })
        .unwrap_or(false)
    })
}

/// Whether the ledger says any command starting at `(segment, offset)` of the run at `dir`
/// had its output removed, without cloning the recording's command map.
pub fn has_removed_offset(dir: &Path, segment: [u8; 16], offset: u64) -> bool {
    place(dir).is_some_and(|(parent, name)| {
        with(parent, |ledger, _| {
            ledger
                .commands
                .get(name)
                .is_some_and(|cids| cids.values().any(|at| *at == (segment, offset)))
        })
        .unwrap_or(false)
    })
}

/// Make this process the ledgers' writer, reading each of `parents`' now: from here it
/// answers from what it holds, and a ledger that cannot be read, or is damaged inside, is
/// an error, not silence.
pub fn writer(parents: impl IntoIterator<Item = PathBuf>) -> io::Result<()> {
    let mut ledgers = LEDGERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let ledgers = ledgers.get_or_insert_with(HashMap::new);
    for parent in parents {
        let path = parent.join(LEDGER);
        // Afresh, whatever an earlier look held: that look forgave what this must not.
        let ledger = Ledger::load(&path)?;
        ledger.writable()?;
        ledgers.insert(parent, (path, ledger));
    }
    WRITER.store(true, Ordering::Relaxed);
    Ok(())
}

/// A reader that takes each removal once, as an indexer does to forget what was removed:
/// where it has read to in each ledger, and in which file. It holds no ledger open and
/// shares nothing with the guards' reading.
#[derive(Default)]
pub struct Follower(HashMap<PathBuf, (u64, u64, u64)>);

impl Follower {
    /// The removals added to the ledger of `parent` since the last call; all of them at
    /// the first, and again where the ledger was rewritten. A ledger that cannot be read
    /// gives none, and is read from the same place next time.
    pub fn news(&mut self, parent: &Path) -> Vec<Removal> {
        self.read_tail(parent, false).unwrap_or_default()
    }

    /// Like [`news`](Self::news), but ensures the ledger is synced to disk before
    /// returning new records, skipping `sync_all` completely when nothing changed.
    pub(crate) fn news_synced(&mut self, parent: &Path) -> io::Result<Vec<Removal>> {
        self.read_tail(parent, true)
    }

    /// Advance only after reading complete records from the same open file.
    fn read_tail(&mut self, parent: &Path, sync: bool) -> io::Result<Vec<Removal>> {
        let path = parent.join(LEDGER);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        let at = match self.0.get(&path) {
            Some(&(dev, ino, at)) if (dev, ino) == (meta.dev(), meta.ino()) && at <= meta.len() => {
                if at == meta.len() {
                    return Ok(Vec::new());
                }
                at
            }
            _ => 0,
        };
        // On the disk before it is acted on: a line may be there unflushed (a
        // batch's, a rule's), and a row taken on a line a crash then loses
        // would be gone from a run that reads as never removed.
        if sync {
            file.sync_all()?;
        }
        let mut tail = vec![0u8; (meta.len() - at) as usize];
        file.read_exact_at(&mut tail, at)?;
        let (removals, read) = decode(&tail);
        self.0
            .insert(path, (meta.dev(), meta.ino(), at + read as u64));
        Ok(removals)
    }
}

/// Open a store file to write, as the store's others are made: its owner's alone.
fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)
}

/// Append `removals` to the ledger of the directory `parent`, in one write. With `sync`
/// they are on the disk when this returns; without, the caller flushes (a batch does, once,
/// with the whole filesystem) before it removes what they name. The flush is made with no
/// lock held: a guard asked meanwhile, on the capture path too, does not wait for the disk.
pub fn append(parent: &Path, removals: &[Removal], sync: bool) -> io::Result<()> {
    if removals.iter().any(|r| r.name.len() > NAME_MAX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a recording's name too long for the ledger",
        ));
    }
    let (file, placed) = with(parent, |ledger, path| {
        let made = matches!(fs::metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound);
        // Opened to write here: what reading holds open is for reading.
        let file = create(path)?;
        let meta = file.metadata()?;
        let held = ledger.file.as_ref().map(|(_, dev, ino)| (*dev, *ino));
        if made {
            // Nothing is there, whatever was: a ledger removed under its writer.
            *ledger = Ledger::default();
        } else if held != Some((meta.dev(), meta.ino())) {
            // Replaced since it was read: what it says now is what is appended to.
            *ledger = Ledger::load(path)?;
        }
        ledger.writable()?;
        // A torn tail would hide everything written after it.
        if meta.len() != ledger.valid {
            file.set_len(ledger.valid)?;
        }
        let bytes: Vec<u8> = removals.iter().flat_map(Removal::encode).collect();
        file.write_all_at(&bytes, ledger.valid)?;
        ledger.valid += bytes.len() as u64;
        for removal in removals {
            ledger.note(removal.clone());
        }
        let writing = file.try_clone()?;
        ledger.file = Some((file, meta.dev(), meta.ino()));
        Ok::<_, io::Error>((writing, ledger.placed))
    })??;
    if sync {
        file.sync_all()?;
        if !placed {
            File::open(parent)?.sync_all()?;
            with(parent, |ledger, _| ledger.placed = true)?;
        }
    }
    Ok(())
}

/// Rewrite the ledger of `parent` whole, each removal as `edit` returns it. Dropping the
/// removal of a whole recording makes its name read as never deleted: that is for a
/// recording brought back on purpose, not for tidying. The caller holds whatever keeps
/// appends away meanwhile: the deleter's lock, and the capture thread stopped, which
/// appends for a rule's drop without that lock. One made between the reading and the
/// renaming would be lost. Only the renaming is done under the readers' lock.
pub fn rewrite(parent: &Path, mut edit: impl FnMut(Removal) -> Option<Removal>) -> io::Result<()> {
    let path = parent.join(LEDGER);
    let bytes = match fs::read(&path) {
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
    let file = create(&tmp)?;
    file.set_len(0)?;
    file.write_all_at(&kept, 0)?;
    file.sync_all()?;
    with(parent, |ledger, path| {
        fs::rename(&tmp, path)?;
        *ledger = Ledger::load(path)?;
        Ok::<_, io::Error>(())
    })??;
    File::open(parent)?.sync_all()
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
        let output = Removal::output("b", 5, ([3; 16], 48), 7, 9);
        append(parent.path(), &[gone("a"), output.clone()], true).expect("append");
        assert!(removed(&dir("a")), "no directory was ever there");
        assert!(!removed(&dir("b")), "one command's output is not the run");
        assert!(removed_from(&dir("b"), 5) && !removed_from(&dir("b"), 6));
        assert_eq!(
            removed_commands(&dir("b")),
            HashMap::from([(5, ([3; 16], 48))])
        );
        assert!(removed_commands(&dir("a")).is_empty());
        let long = gone(&"n".repeat(NAME_MAX + 1));
        assert!(append(parent.path(), &[long], true).is_err());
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
        // A bad record inside, with whole ones after it, is not a tail to cut.
        let inside = tempfile::tempdir().expect("tempdir");
        let mut bytes = gone("a").encode();
        bytes.extend(vec![0xAA; RECORD_MAX]);
        bytes.extend(gone("b").encode());
        fs::write(inside.path().join(LEDGER), &bytes).expect("write");
        assert!(removed(&inside.path().join("a")));
        assert!(append(inside.path(), &[gone("c")], true).is_err());
        assert_eq!(fs::read(inside.path().join(LEDGER)).expect("read"), bytes);
        assert!(writer([inside.path().to_owned()]).is_err());
        // Nor is one with only a little after it: a record's bit flipped, then whole ones.
        let short = tempfile::tempdir().expect("tempdir");
        let mut bytes = gone("a").encode();
        let mut bad = gone("b").encode();
        bad[20] ^= 1;
        bytes.extend(bad);
        bytes.extend(gone("c").encode());
        assert!(bytes.len() < 2 * RECORD_MAX);
        fs::write(short.path().join(LEDGER), &bytes).expect("write");
        assert!(append(short.path(), &[gone("d")], true).is_err());
        assert_eq!(fs::read(short.path().join(LEDGER)).expect("read"), bytes);
    }

    #[test]
    fn no_damage_to_a_ledger_reads_as_a_removal_it_did_not_hold() {
        let whole: Vec<u8> = [gone("a"), gone("bb"), gone("ccc")]
            .iter()
            .flat_map(Removal::encode)
            .collect();
        let all = decode(&whole).0;
        for cut in 0..whole.len() {
            let (read, valid) = decode(&whole[..cut]);
            assert!(valid <= cut && all.starts_with(&read));
        }
        for at in 0..whole.len() {
            for bit in 0..8 {
                let mut flipped = whole.clone();
                flipped[at] ^= 1 << bit;
                let (read, _) = decode(&flipped);
                assert!(
                    read.iter().zip(&all).all(|(got, was)| got == was) && read.len() < all.len(),
                    "a flipped bit ends the reading where it is"
                );
            }
        }
    }

    #[test]
    fn a_reader_follows_what_another_writes_and_a_ledger_rewritten_whole() {
        let parent = tempfile::tempdir().expect("tempdir");
        let path = parent.path().join(LEDGER);
        let dir = |name: &str| parent.path().join(name);
        fs::write(&path, gone("a").encode()).expect("write");
        assert!(removed(&dir("a")) && !removed(&dir("b")));
        // Another process appends to the same file: only the tail is new.
        OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut f| io::Write::write_all(&mut f, &gone("b").encode()))
            .expect("append");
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

    #[test]
    fn a_follower_resets_its_cursor_on_an_empty_ledger() {
        let parent = tempfile::tempdir().unwrap();
        let mut follower = Follower::default();
        append(parent.path(), &[gone("a")], true).unwrap();
        let ledger = parent.path().join(LEDGER);
        let first = fs::read(&ledger).unwrap();
        assert_eq!(follower.news(parent.path()), [gone("a")]);
        fs::write(&ledger, []).unwrap();
        assert!(follower.news(parent.path()).is_empty());
        fs::write(&ledger, first).unwrap();
        assert_eq!(follower.news_synced(parent.path()).unwrap(), [gone("a")]);
    }

    #[test]
    fn a_follower_is_given_each_removal_once_and_all_again_after_a_rewrite() {
        let parent = tempfile::tempdir().expect("tempdir");
        let mut follower = Follower::default();
        assert!(follower.news(parent.path()).is_empty(), "no ledger yet");
        append(parent.path(), &[gone("a"), gone("b")], true).expect("append");
        assert_eq!(follower.news(parent.path()), [gone("a"), gone("b")]);
        assert!(follower.news(parent.path()).is_empty());
        append(parent.path(), &[gone("c")], true).expect("append");
        assert_eq!(follower.news(parent.path()), [gone("c")]);
        rewrite(parent.path(), |r| (r.name != "a").then_some(r)).expect("rewrite");
        assert_eq!(follower.news(parent.path()), [gone("b"), gone("c")]);
    }
}
