//! A sealed [`ENDS`](crate::piped::ENDS) file (P105): the lines of a finished run's ends
//! as one zstd frame, under the same name.
//!
//! ```text
//! magic 8 | length u64 | packed u32 | crc32c u32 | 0xff | 0 0 0 0 0 0 0 | packed bytes | lines
//! ```
//!
//! `length` is of the lines the frame stands for, `packed` and the checksum are of the
//! frame. A line that comes late (a command that outlives its run's seal) is appended
//! after the frame as to any ends file, so the writer need not know which form it finds.
//!
//! The head is one line long and has, where a line has its kind, one that no line has:
//! neither form can be taken for the other.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{LEVEL, bad};
use crate::crc32c;
use crate::piped::END_LINE;

const MAGIC: [u8; 8] = *b"TTXENDS\x01";
/// In the head, where a line has its kind.
const NO_KIND: u8 = 0xff;
const KIND_AT: usize = 24;
/// The most bytes of lines sealed, and the most a head may say it stands for: two
/// million destinations of one run.
const MAX: u64 = 64 << 20;
/// What any filesystem gives a file at the least: a file is sealed only to take fewer.
const DISK_BLOCK: u64 = 4096;

/// Held to append a line and to put a sealed file in place, both the daemon's: a line
/// written between the look at the file and the rename would go with the old file.
pub(crate) fn placing() -> MutexGuard<'static, ()> {
    static PLACING: Mutex<()> = Mutex::new(());
    PLACING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The head of a sealed file, each field within its bound.
struct Head {
    len: u64,
    packed: u32,
    crc: u32,
}

impl Head {
    /// `None`: `bytes` begin with a line, or with a torn one.
    fn read(bytes: &[u8]) -> io::Result<Option<Head>> {
        let Some((head, _)) = bytes.split_first_chunk::<END_LINE>() else {
            return if bytes.starts_with(&MAGIC) {
                Err(bad("sealed ends cut short"))
            } else {
                Ok(None)
            };
        };
        let named = head[..8] == MAGIC;
        let marked = head[KIND_AT] == NO_KIND;
        if !named && !marked {
            return Ok(None);
        }
        let len = u64::from_le_bytes(head[8..16].try_into().expect("eight bytes"));
        if !(named && marked) || len > MAX || !len.is_multiple_of(END_LINE as u64) {
            return Err(bad("sealed ends have a damaged head"));
        }
        Ok(Some(Head {
            len,
            packed: u32::from_le_bytes(head[16..20].try_into().expect("four bytes")),
            crc: u32::from_le_bytes(head[20..24].try_into().expect("four bytes")),
        }))
    }
}

/// Whether `head`, the first bytes of an ends file, are not those of a line.
pub(super) fn is_sealed(head: &[u8]) -> bool {
    !matches!(Head::read(head), Ok(None))
}

/// The bytes of lines in an ends file of `size` bytes that begins with `head`: its own
/// size, or for a sealed one what its frame stands for and the lines after it.
pub(super) fn logical_len(head: &[u8], size: u64) -> u64 {
    Head::read(head)
        .ok()
        .flatten()
        .and_then(|head| {
            let late = size.checked_sub(END_LINE as u64 + u64::from(head.packed))?;
            Some(head.len + late)
        })
        .unwrap_or(size)
}

/// The lines of an ends file, given all its bytes in either form.
pub(crate) fn lines(bytes: Vec<u8>) -> io::Result<Vec<u8>> {
    let Some(head) = Head::read(&bytes)? else {
        return Ok(bytes);
    };
    let (packed, late) = bytes[END_LINE..]
        .split_at_checked(head.packed as usize)
        .ok_or_else(|| bad("sealed ends cut short"))?;
    if crc32c(packed) != head.crc {
        return Err(bad("sealed ends failed their checksum"));
    }
    let len = head.len as usize;
    let mut lines =
        zstd::bulk::decompress(packed, len).map_err(|_| bad("sealed ends do not decode"))?;
    if lines.len() != len {
        return Err(bad("sealed ends decode to the wrong length"));
    }
    lines.extend_from_slice(late);
    Ok(lines)
}

/// The sealed file of `lines`, a whole ends file; `None` where it is left as it lies: a
/// torn line at its end, more than is ever sealed, or no fewer blocks of a disk to gain.
pub(super) fn pack(lines: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let len = lines.len() as u64;
    if len <= DISK_BLOCK || len > MAX || !len.is_multiple_of(END_LINE as u64) {
        return Ok(None);
    }
    let packed = zstd::bulk::compress(lines, LEVEL)?;
    let sealed_len = (END_LINE + packed.len()) as u64;
    if sealed_len.div_ceil(DISK_BLOCK) >= len.div_ceil(DISK_BLOCK) {
        return Ok(None);
    }
    let mut sealed = Vec::with_capacity(END_LINE + packed.len());
    sealed.extend_from_slice(&MAGIC);
    sealed.extend_from_slice(&len.to_le_bytes());
    sealed.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    sealed.extend_from_slice(&crc32c(&packed).to_le_bytes());
    sealed.push(NO_KIND);
    sealed.resize(END_LINE, 0);
    sealed.extend_from_slice(&packed);
    Ok(Some(sealed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::piped::{ENDS, Ends, Found, Kind, Record};
    use crate::{Sealing, logical_len, unseal};
    use std::fs;
    use std::path::Path;

    fn end(n: u64) -> Record {
        Record {
            ts_unix_ns: 1_000 + n,
            offset: n % 3,
            kind: Kind::End,
            data: Vec::new(),
        }
    }

    /// A run of `count` silent commands and a scratch directory beside it.
    fn run(root: &Path, count: u64) -> (std::path::PathBuf, std::path::PathBuf) {
        let (run, scratch) = (root.join("run"), root.join("scratch"));
        fs::create_dir(&run).expect("run");
        fs::create_dir(&scratch).expect("scratch");
        for cid in 0..count {
            Ends::append(&run, cid, 0, &end(cid)).expect("append");
        }
        (run, scratch)
    }

    fn seal(run: &Path, scratch: &Path) -> bool {
        Sealing::prepare(&run.join(ENDS), scratch)
            .expect("prepare")
            .is_some_and(|sealing| sealing.commit().expect("commit"))
    }

    fn ended(run: &Path, cid: u64) -> Option<Record> {
        match Ends::read(run).find(run, cid, 0) {
            Found::Piped(piped) => piped.end,
            Found::None => None,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn sealed_ends_read_the_same_take_late_lines_and_unseal_to_the_same_bytes() {
        let root = tempfile::tempdir().expect("tempdir");
        let (run, scratch) = run(root.path(), 500);
        let path = run.join(ENDS);
        let mut plain = fs::read(&path).expect("read");

        assert!(seal(&run, &scratch));
        assert!(fs::metadata(&path).expect("meta").len() < plain.len() as u64 / 2);
        assert_eq!(logical_len(&path).expect("length"), plain.len() as u64);
        assert!((0..500).all(|cid| ended(&run, cid) == Some(end(cid))));
        assert_eq!(ended(&run, 500), None);
        assert!(!seal(&run, &scratch), "sealed once");

        // A late line counts, and does not stand over the one there was.
        Ends::append(&run, 500, 0, &end(500)).expect("late");
        Ends::append(&run, 7, 0, &end(9)).expect("late");
        for (cid, n) in [(500u64, 500u64), (7, 9)] {
            let at = plain.len();
            plain.resize(at + END_LINE, 0);
            plain[at..at + 8].copy_from_slice(&cid.to_le_bytes());
            plain[at + 8..at + 16].copy_from_slice(&(1_000 + n).to_le_bytes());
            plain[at + 16..at + 24].copy_from_slice(&(n % 3).to_le_bytes());
            plain[at + 24] = Kind::End as u8;
        }
        assert_eq!(logical_len(&path).expect("length"), plain.len() as u64);
        assert_eq!(ended(&run, 500), Some(end(500)));
        assert_eq!(ended(&run, 7), Some(end(7)));

        assert!(unseal(&path, &scratch).expect("unseal"));
        assert_eq!(fs::read(&path).expect("read"), plain);
        assert!(!unseal(&path, &scratch).expect("plain already"));
    }

    #[test]
    fn a_line_appended_after_the_file_was_read_for_sealing_is_kept() {
        let root = tempfile::tempdir().expect("tempdir");
        let (run, scratch) = run(root.path(), 500);
        let sealing = Sealing::prepare(&run.join(ENDS), &scratch)
            .expect("prepare")
            .expect("worth it");
        Ends::append(&run, 500, 0, &end(500)).expect("late");
        assert!(!sealing.commit().expect("commit"));
        assert_eq!(ended(&run, 500), Some(end(500)));
    }

    #[test]
    fn ends_that_are_torn_or_gain_no_block_are_left_as_they_lie() {
        let root = tempfile::tempdir().expect("tempdir");
        let (run, scratch) = run(root.path(), DISK_BLOCK / END_LINE as u64);
        let path = run.join(ENDS);
        let small = fs::read(&path).expect("read");
        assert!(!seal(&run, &scratch));
        assert_eq!(fs::read(&path).expect("read"), small);

        let mut torn = small.repeat(4);
        torn.pop();
        fs::write(&path, &torn).expect("write");
        assert!(!seal(&run, &scratch));
        assert_eq!(fs::read(&path).expect("read"), torn);
        assert_eq!(fs::read_dir(&scratch).expect("list").count(), 0);
    }

    /// Every byte of a sealed file changed in turn, and the file cut at every length that
    /// leaves its magic: what is said is that it cannot be read, or what it said before.
    #[test]
    fn damaged_sealed_ends_are_unreadable_and_never_said_to_have_no_end() {
        let root = tempfile::tempdir().expect("tempdir");
        let (run, scratch) = run(root.path(), 500);
        let path = run.join(ENDS);
        let plain = fs::read(&path).expect("read");
        assert!(seal(&run, &scratch));
        let sealed = fs::read(&path).expect("read");

        for at in 0..sealed.len() {
            let mut bytes = sealed.clone();
            bytes[at] ^= 0x41;
            // The head's last seven bytes say nothing.
            match lines(bytes) {
                Ok(read) => assert!((25..32).contains(&at) && read == plain, "byte {at}"),
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidData, "byte {at}"),
            }
        }
        for cut in MAGIC.len()..sealed.len() {
            assert!(lines(sealed[..cut].to_vec()).is_err(), "cut at {cut}");
        }

        fs::write(&path, &sealed[..sealed.len() - 1]).expect("cut");
        assert_eq!(Ends::read(&run).find(&run, 1, 0), Found::Unreadable);
        assert!(!seal(&run, &scratch), "damage is not sealed over");
        assert!(unseal(&path, &scratch).is_err());
    }
}
