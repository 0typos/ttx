//! The ledger of expired runs (POSITIONS P94): one line for each run that retention took
//! whole, once its record, its text and its output had all expired. The line is all that
//! is kept of the run, and it is what tells "expired" from "never recorded".
//!
//! One file, [`LEDGER`], in each `runs/<uid>/`, beside the ledger of removals. It is a run
//! of records of one size,
//!
//! ```text
//! at_unix_ns u64 | name 48 bytes, zero-filled | crc32c u32 | 0 0 0 0
//! ```
//!
//! little-endian, the checksum over the time and the name. The daemon alone appends, a
//! batch in one write, on the disk before anything the batch names is removed. One size,
//! so the newest records are read from the end without reading the rest: no process holds
//! the ledger in memory. A writer cuts off a record that was not written whole; a record
//! that does not check is passed over by every reader, never cut.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::crc32c;

/// The ledger's file name in a user's directory of runs.
pub const LEDGER: &str = "expired";
/// The bytes of one record.
const RECORD: usize = 64;
/// The longest name a record carries.
const NAME: usize = 48;
/// Where a record's checksum is, and how much of the record it covers.
const CHECKED: usize = 8 + NAME;
/// How much of the ledger one read takes.
const CHUNK: usize = 1024 * RECORD;

/// One expired run: its directory's name and when retention took it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expired {
    pub name: String,
    pub at_unix_ns: u64,
}

/// A record as it is written; none for a name the ledger cannot carry.
fn encode(name: &str, at_unix_ns: u64) -> Option<[u8; RECORD]> {
    let fits = !name.is_empty() && name.len() <= NAME && !name.as_bytes().contains(&0);
    fits.then(|| {
        let mut record = [0u8; RECORD];
        record[..8].copy_from_slice(&at_unix_ns.to_le_bytes());
        record[8..8 + name.len()].copy_from_slice(name.as_bytes());
        let crc = crc32c(&record[..CHECKED]);
        record[CHECKED..CHECKED + 4].copy_from_slice(&crc.to_le_bytes());
        record
    })
}

/// What one record says; none where it does not check.
fn decode(record: &[u8]) -> Option<Expired> {
    let crc = u32::from_le_bytes(record.get(CHECKED..CHECKED + 4)?.try_into().ok()?);
    if crc32c(&record[..CHECKED]) != crc {
        return None;
    }
    let name = &record[8..CHECKED];
    let len = name.iter().position(|&b| b == 0).unwrap_or(NAME);
    let name = str::from_utf8(&name[..len]).ok()?;
    (!name.is_empty()).then(|| Expired {
        name: name.to_owned(),
        at_unix_ns: u64::from_le_bytes(record[..8].try_into().expect("8 bytes")),
    })
}

/// The ledger of `parent`, and how many of its bytes are whole records. None where there
/// is no ledger.
fn open(parent: &Path) -> io::Result<Option<(File, u64)>> {
    match File::open(parent.join(LEDGER)) {
        Ok(file) => {
            let len = file.metadata()?.len();
            Ok(Some((file, len - len % RECORD as u64)))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The records in `from..to` of `file`, both on a record's edge, in order.
fn read(file: &File, from: u64, to: u64) -> io::Result<Vec<Expired>> {
    let mut bytes = vec![0u8; (to - from) as usize];
    file.read_exact_at(&mut bytes, from)?;
    Ok(bytes
        .as_chunks::<RECORD>()
        .0
        .iter()
        .filter_map(|record| decode(record))
        .collect())
}

/// Whether the ledger can carry `name`: a run it cannot is not taken.
pub fn carries(name: &str) -> bool {
    encode(name, 0).is_some()
}

/// Append a line for each of `names` to the ledger of `parent`, in one write, and wait
/// for the disk: when this returns the lines outlast a crash. The daemon's alone to call.
pub fn append(parent: &Path, names: &[&str], at_unix_ns: u64) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(names.len() * RECORD);
    for name in names {
        let record = encode(name, at_unix_ns).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a run's name the ledger of expired runs cannot carry",
            )
        })?;
        bytes.extend_from_slice(&record);
    }
    let path = parent.join(LEDGER);
    let made = matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == io::ErrorKind::NotFound);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let len = file.metadata()?.len();
    let whole = len - len % RECORD as u64;

    // A record a crash cut short would put every later one off its edge.
    if len != whole {
        file.set_len(whole)?;
    }
    if let Err(e) = file
        .write_all_at(&bytes, whole)
        .and_then(|()| file.sync_all())
    {
        // Lines that may not last name nothing: the caller takes none of the batch.
        let _ = file.set_len(whole);
        return Err(e);
    }
    if made {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// The newest `most` records of the ledger of `parent`, oldest first.
pub fn tail(parent: &Path, most: usize) -> io::Result<Vec<Expired>> {
    let Some((file, whole)) = open(parent)? else {
        return Ok(Vec::new());
    };
    let from = whole.saturating_sub((most * RECORD) as u64);
    read(&file, from, whole)
}

/// When the run `name` under `parent` expired, by its newest line; none where the ledger
/// has no line for it. Reads the ledger through: for an answer to a person, not a pass.
pub fn find(parent: &Path, name: &str) -> io::Result<Option<u64>> {
    let Some((file, whole)) = open(parent)? else {
        return Ok(None);
    };
    let (mut at, mut found) = (0, None);
    while at < whole {
        let to = whole.min(at + CHUNK as u64);
        found = read(&file, at, to)?
            .into_iter()
            .rfind(|line| line.name == name)
            .map(|line| line.at_unix_ns)
            .or(found);
        at = to;
    }
    Ok(found)
}

/// A reader that takes each line once, as the indexer does to drop what expired: where it
/// has read to in each ledger, and in which file.
#[derive(Default)]
pub struct Follower(HashMap<PathBuf, (u64, u64, u64)>);

impl Follower {
    /// The lines added to the ledger of `parent` since the last call, a read's worth of
    /// them at most: all from the start at the first call, so a caller asks until none
    /// comes. A ledger that cannot be read is an error, and is read from the same place
    /// next time.
    pub fn news(&mut self, parent: &Path) -> io::Result<Vec<Expired>> {
        let Some((file, whole)) = open(parent)? else {
            return Ok(Vec::new());
        };
        let meta = file.metadata()?;
        let at = match self.0.get(parent) {
            Some(&(dev, ino, at)) if (dev, ino) == (meta.dev(), meta.ino()) && at <= whole => at,
            _ => 0,
        };
        let to = whole.min(at + CHUNK as u64);
        let lines = read(&file, at, to)?;
        self.0
            .insert(parent.to_path_buf(), (meta.dev(), meta.ino(), to));
        Ok(lines)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(lines: &[Expired]) -> Vec<&str> {
        lines.iter().map(|line| line.name.as_str()).collect()
    }

    #[test]
    fn a_line_is_read_back_from_the_end_and_by_name() {
        let parent = tempfile::tempdir().expect("tempdir");
        assert_eq!(find(parent.path(), "a").expect("find"), None);
        append(parent.path(), &["a", "b"], 7).expect("append");
        append(parent.path(), &["c"], 9).expect("append");

        assert_eq!(names(&tail(parent.path(), 2).expect("tail")), ["b", "c"]);
        assert_eq!(
            names(&tail(parent.path(), 9).expect("tail")),
            ["a", "b", "c"]
        );
        assert_eq!(find(parent.path(), "b").expect("find"), Some(7));
        assert_eq!(find(parent.path(), "c").expect("find"), Some(9));
        assert_eq!(find(parent.path(), "d").expect("find"), None);
    }

    #[test]
    fn a_record_cut_short_is_cut_off_and_one_that_does_not_check_is_passed_over() {
        let parent = tempfile::tempdir().expect("tempdir");
        let path = parent.path().join(LEDGER);
        append(parent.path(), &["a", "b"], 1).expect("append");

        // The second record's name spoiled, and half a third after it.
        let mut bytes = fs::read(&path).expect("read");
        bytes[RECORD + 8] ^= 0xff;
        bytes.extend_from_slice(&[1u8; RECORD / 2]);
        fs::write(&path, &bytes).expect("write");
        assert_eq!(names(&tail(parent.path(), 9).expect("tail")), ["a"]);

        append(parent.path(), &["c"], 2).expect("append");
        assert_eq!(fs::metadata(&path).expect("stat").len(), 3 * RECORD as u64);
        assert_eq!(names(&tail(parent.path(), 9).expect("tail")), ["a", "c"]);
    }

    #[test]
    fn a_name_the_ledger_cannot_carry_is_refused_with_nothing_written() {
        let parent = tempfile::tempdir().expect("tempdir");
        let long = "n".repeat(NAME + 1);
        assert!(carries(&"n".repeat(NAME)) && !carries(&long) && !carries(""));
        assert!(append(parent.path(), &["a", &long], 1).is_err());
        assert!(!parent.path().join(LEDGER).exists());
    }

    #[test]
    fn a_follower_takes_each_line_once_a_read_at_a_time() {
        let parent = tempfile::tempdir().expect("tempdir");
        let mut follower = Follower::default();
        assert!(follower.news(parent.path()).expect("news").is_empty());

        let many: Vec<String> = (0..CHUNK / RECORD + 2).map(|n| format!("run{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        append(parent.path(), &many, 1).expect("append");
        assert_eq!(
            follower.news(parent.path()).expect("news").len(),
            CHUNK / RECORD
        );
        assert_eq!(
            names(&follower.news(parent.path()).expect("news")),
            many[CHUNK / RECORD..]
        );
        assert!(follower.news(parent.path()).expect("news").is_empty());

        append(parent.path(), &["late"], 2).expect("append");
        assert_eq!(
            names(&follower.news(parent.path()).expect("news")),
            ["late"]
        );

        // Another file under the same name, shorter than what was read, is read from its start.
        fs::remove_file(parent.path().join(LEDGER)).expect("remove");
        append(parent.path(), &["again"], 3).expect("append");
        assert_eq!(
            names(&follower.news(parent.path()).expect("news")),
            ["again"]
        );
    }
}
