//! What a recorded command wrote to the standard output or error it was started with
//! (decision 33): one file per destination beside its run's segments,
//! `<run>/<cid>-<slot>.out`, written by the daemon alone.
//!
//! The file is a run of records, each a 24-byte header and its bytes:
//!
//! ```text
//! ts_unix_ns u64 | offset u64 | len u32 | kind u8 | 0 0 0 | len bytes
//! ```
//!
//! all little-endian. `offset` is where the bytes fall in everything the command wrote
//! there, so a jump past the end of the record before is bytes not kept. Data records come
//! as the head was written, then the tail at the end; the last record is an end record,
//! whose `offset` is every byte the command was seen to write. A file read before its end
//! record is still being written, or its writer stopped (a torn record ends it).
//! End and cut records have zero payload bytes.
//!
//! When retention takes a file, past its age or its user's cap, an `.expired` marker replaces it. When
//! its owner removes what one command wrote, the ledger of removals beside the run says so
//! ([`crate::removals`]), and that is read first: nothing found of it afterwards is given.
//!
//! A destination that ended with no bytes kept has no file (most write nothing, and a file
//! each was two thirds of the store's files): its end record is one line of the run's
//! [`ENDS`] file, so "wrote nothing" still reads apart from "not followed". A line is
//!
//! ```text
//! cid u64 | ts_unix_ns u64 | offset u64 | kind u8 | slot u8 | 0 0 0 0 0 0
//! ```
//!
//! A finished run's are sealed under the same name ([`crate::sealed`]), and read as the
//! same lines.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::sealed::ends;

/// The extension of a destination's file.
pub const EXT: &str = "out";
/// Bytes of a record's header.
pub const HEADER: usize = 24;

/// What a record is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// Bytes the kernel saw written.
    Data = 0,
    /// Bytes read back from the file the command wrote to, at the end: there are writes the
    /// kernel does not see (`copy_file_range`, `sendfile`), and the file has them all.
    File = 1,
    /// The command ended, and what is here is all that was kept of it.
    End = 2,
    /// The daemon stopped following it before it ended (it stopped, or lost track): the
    /// last of what it wrote may be missing.
    Cut = 3,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        [Kind::Data, Kind::File, Kind::End, Kind::Cut]
            .into_iter()
            .find(|k| *k as u8 == b)
    }

    /// Whether a record of this kind is the last.
    pub fn ends(self) -> bool {
        matches!(self, Kind::End | Kind::Cut)
    }
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub ts_unix_ns: u64,
    pub offset: u64,
    pub kind: Kind,
    pub data: Vec<u8>,
}

impl Record {
    /// The record as it is written.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_into(
            &mut out,
            self.ts_unix_ns,
            self.offset,
            self.kind,
            &self.data,
        );
        out
    }

    /// The offsets of its bytes in the destination's stream.
    pub fn range(&self) -> std::ops::Range<u64> {
        self.offset..self.offset + self.data.len() as u64
    }
}

/// Append a record directly to a reusable buffer, borrowing its payload.
pub fn encode_into(out: &mut Vec<u8>, ts_unix_ns: u64, offset: u64, kind: Kind, data: &[u8]) {
    out.reserve(HEADER + data.len());
    out.extend_from_slice(&ts_unix_ns.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&[kind as u8, 0, 0, 0]);
    out.extend_from_slice(data);
}

/// Make the record that begins `record` hold `len` bytes, where more were put after it.
pub fn set_len(record: &mut [u8], len: u32) {
    record[16..20].copy_from_slice(&len.to_le_bytes());
}

/// Make an unfinished file whole after its writer was cut off: its last record is as long as what
/// is there of it, and part of a header, or nothing but zeros, is no record. Returns how many
/// bytes that leaves. None where it is damage: what follows a record is not another, or the last
/// one has another within it, so that its length is not the one written.
pub fn mend(bytes: &mut [u8]) -> Option<usize> {
    let (mut at, mut last) = (0, 0);
    let whole = loop {
        let rest = &mut bytes[at..];
        // A filesystem can have made the file longer before it had the bytes.
        if rest.len() < HEADER || rest.iter().all(|b| *b == 0) {
            break at;
        }
        let (len, kind) = header(rest)?;
        if kind.ends() || len == 0 {
            return None;
        }
        last = at;
        let held = rest.len() - HEADER;
        if len as usize >= held {
            break at + rest.len();
        }
        at += HEADER + len as usize;
    };
    let rest = &mut bytes[last..];
    if holds_another(rest) {
        return None;
    }
    if whole > last {
        set_len(rest, (whole - last - HEADER) as u32);
    }
    Some(whole)
}

/// Whether another record of the same output begins after the header of the one at the start of
/// `record`. Their times are what tells one: an output is followed for a day at most.
fn holds_another(record: &[u8]) -> bool {
    const APART_NS: u64 = 2 * 24 * 60 * 60 * 1_000_000_000;
    let time = |at: &[u8]| u64::from_le_bytes(at[..8].try_into().expect("8 bytes"));
    let after = record.get(HEADER..).unwrap_or_default();
    after.windows(HEADER).any(|at| {
        header(at).is_some_and(|(len, kind)| len > 0 || kind.ends())
            && at[21..HEADER] == [0; HEADER - 21]
            && time(at).abs_diff(time(record)) < APART_NS
    })
}

/// A kept record in stream order: it, its bytes not already given, and the bytes not kept
/// before it.
pub type Part<'a> = (&'a Record, &'a [u8], u64);

/// A destination's file as read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Piped {
    /// Data and file records, in the order written.
    pub records: Vec<Record>,
    /// The end record, once there is one.
    pub end: Option<Record>,
}

impl Piped {
    /// Bytes kept.
    pub fn kept(&self) -> u64 {
        self.records.iter().map(|r| r.data.len() as u64).sum()
    }

    /// Every byte the command was seen to write there, once it ended.
    pub fn seen(&self) -> Option<u64> {
        self.end.as_ref().map(|end| end.offset)
    }

    /// The kept bytes in stream order, each part as `(record, its bytes not already given)`,
    /// with the bytes not kept before it: writers on two processors can send out of order,
    /// and a tail can begin inside the head. Then the bytes not kept after the last.
    pub fn parts(&self) -> (Vec<Part<'_>>, u64) {
        self.selected_parts(|_| true)
    }

    /// Only writes seen at capture time. File snapshots are not evidence of who wrote them.
    pub fn observed_parts(&self) -> (Vec<Part<'_>>, u64) {
        self.selected_parts(|r| r.kind == Kind::Data)
    }

    fn selected_parts(&self, include: impl Fn(&Record) -> bool) -> (Vec<Part<'_>>, u64) {
        let mut ordered: Vec<&Record> = self.records.iter().filter(|r| include(r)).collect();
        ordered.sort_by_key(|r| r.offset);
        let mut at = 0u64;
        let mut parts = Vec::with_capacity(ordered.len());
        for r in ordered {
            let gap = r.offset.saturating_sub(at);
            let skip = at.saturating_sub(r.offset).min(r.data.len() as u64) as usize;
            parts.push((r, &r.data[skip..], gap));
            at = at.max(r.offset.saturating_add(r.data.len() as u64));
        }
        let after = self.seen().map_or(0, |seen| seen.saturating_sub(at));
        (parts, after)
    }

    /// The bytes kept in order, with `gap(n)` standing for each run of `n` bytes not kept,
    /// and for those past the last record kept.
    pub fn text(&self, gap: impl Fn(u64) -> Vec<u8>) -> Vec<u8> {
        let (parts, after) = self.parts();
        let mut out = Vec::new();
        for (_, bytes, missing) in parts {
            if missing > 0 {
                out.extend(gap(missing));
            }
            out.extend_from_slice(bytes);
        }
        if after > 0 {
            out.extend(gap(after));
        }
        out
    }
}

/// Payload length and kind of the record at this boundary.
fn header(bytes: &[u8]) -> Option<(u32, Kind)> {
    let header = bytes.get(..HEADER)?;
    let len = u32::from_le_bytes(header[16..20].try_into().expect("four-byte length"));
    let kind = Kind::from_u8(header[20])?;
    (!kind.ends() || len == 0).then_some((len, kind))
}

/// Decode a destination's file: every whole record, up to a torn one.
pub fn decode(bytes: &[u8]) -> Piped {
    let mut piped = Piped::default();
    let mut rest = bytes;
    while let Some((len, kind)) = header(rest) {
        let word = |at: usize| u64::from_le_bytes(rest[at..at + 8].try_into().expect("8 bytes"));
        let Some((data, next)) = rest[HEADER..].split_at_checked(len as usize) else {
            break;
        };
        let record = Record {
            ts_unix_ns: word(0),
            offset: word(8),
            kind,
            data: data.to_vec(),
        };
        rest = next;
        if kind.ends() {
            piped.end = rest.is_empty().then_some(record);
            break;
        } else {
            piped.records.push(record);
        }
    }
    piped
}

/// End record metadata parsed without copying record payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndMeta {
    pub ts_unix_ns: u64,
    pub offset: u64,
    pub kind: Kind,
}

/// Extract the end record metadata of `bytes` by walking record headers without
/// allocating or copying payload bytes. Matches `decode(bytes).end` exactly.
pub fn end_record(bytes: &[u8]) -> Option<EndMeta> {
    let mut rest = bytes;
    while let Some((len, kind)) = header(rest) {
        let word = |at: usize| u64::from_le_bytes(rest[at..at + 8].try_into().expect("8 bytes"));
        let ts_unix_ns = word(0);
        let offset = word(8);
        rest = rest[HEADER..].get(len as usize..)?;
        if kind.ends() {
            return rest.is_empty().then_some(EndMeta {
                ts_unix_ns,
                offset,
                kind,
            });
        }
    }
    None
}

/// A cheap hint for readers that will still decode the records. Arbitrary
/// binary payload can end in exactly the same bytes as an end record.
fn end_trailer(file: &fs::File, len: u64) -> io::Result<bool> {
    let Some(at) = len.checked_sub(HEADER as u64) else {
        return Ok(false);
    };
    let mut last = [0; HEADER];
    file.read_exact_at(&mut last, at)?;
    Ok(header(&last).is_some_and(|(_, kind)| kind.ends()))
}

/// Skip growing files before packing. The packer verifies the full framing
/// with [`end_record`] before it records or removes anything.
pub(crate) fn may_be_finished(path: &Path) -> bool {
    fs::File::open(path)
        .and_then(|file| end_trailer(&file, file.metadata()?.len()))
        .unwrap_or(false)
}

/// Whether a file can be treated as finished for retention and deletion.
/// Verify that the trailer is the first end at a record boundary. Skip large
/// payloads and buffer adjacent short records without loading the whole file.
pub fn finished(path: &Path) -> bool {
    fs::File::open(path).and_then(verified_end).unwrap_or(false)
}

/// Walk headers from byte zero up to the candidate trailer in the same file.
fn verified_end(file: fs::File) -> io::Result<bool> {
    let len = file.metadata()?.len();
    if !end_trailer(&file, len)? {
        return Ok(false);
    }
    let mut remaining = len - HEADER as u64;
    let mut reader = BufReader::new(file);
    let mut bytes = [0; HEADER];
    while remaining != 0 {
        reader.read_exact(&mut bytes)?;
        let Some((size, Kind::Data | Kind::File)) = header(&bytes) else {
            return Ok(false);
        };
        let Some(left) = remaining.checked_sub(HEADER as u64 + u64::from(size)) else {
            return Ok(false);
        };
        reader.seek_relative(i64::from(size))?;
        remaining = left;
    }
    Ok(reader.get_ref().metadata()?.len() == len)
}

/// Read a destination's file.
pub fn read(path: &Path) -> io::Result<Piped> {
    fs::read(path).map(|bytes| decode(&bytes))
}

/// The file of a command's destination in its run: `slot` 0 is what was its standard output,
/// 1 its standard error where that was another file.
pub fn path(run: &Path, cid: u64, slot: u8) -> PathBuf {
    run.join(format!("{cid}-{slot}.{EXT}"))
}

/// What a command's destination holds, as a reader finds it.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    Piped(Piped),
    /// Retention took it, past its age or its user's cap.
    Expired,
    /// Removed on purpose, with what else its command wrote.
    Removed,
    /// Nothing was kept: not followed, or not yet written.
    None,
    /// The run's pack could not be read, or its row fails its checksum: what it holds is
    /// not known, and is not to be taken for nothing.
    Unreadable,
}

/// Find a command's destination in its run: its file, its row in the run's pack
/// ([`crate::packs`]), or its line among the run's ends.
pub fn find(run: &Path, cid: u64, slot: u8) -> Found {
    Ends::read(run).find(run, cid, slot)
}

/// A destination's own file (only if finished when `only_finished`), or its expiry marker.
fn find_file(run: &Path, cid: u64, slot: u8, only_finished: bool) -> Found {
    let file = path(run, cid, slot);
    let mut handle = match fs::File::open(&file) {
        Ok(handle) => handle,
        Err(_) if crate::tombstone::expired_marker(&file).exists() => return Found::Expired,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Found::None,
        Err(_) => return Found::Unreadable,
    };
    let meta = match handle.metadata() {
        Ok(meta) if meta.is_file() => meta,
        _ => return Found::Unreadable,
    };
    if only_finished {
        match end_trailer(&handle, meta.len()) {
            Ok(true) => {}
            Ok(false) => return Found::Piped(Piped::default()),
            Err(_) => return Found::Unreadable,
        }
    }
    let mut bytes = Vec::new();
    match handle.read_to_end(&mut bytes) {
        Ok(_) => Found::Piped(decode(&bytes)),
        Err(_) => Found::Unreadable,
    }
}

/// The file of a run holding the ends of its destinations that kept no bytes.
pub const ENDS: &str = "ends";
/// Bytes of a line of it.
pub(crate) const END_LINE: usize = 32;

/// A run's [`ENDS`] file as read: the end record of each destination that has no file of
/// its own. Read once by a reader that looks up many of a run's destinations.
#[derive(Debug, Default)]
pub struct Ends {
    unreadable: bool,
    ends: HashMap<(u64, u8), Record>,
    /// The run's commands whose output was removed on purpose, as the ledger had them.
    removed: HashSet<u64>,
    /// The run's pack, where its ended destinations go from their files; or that it has
    /// one that could not be opened. Cached on first open if a pack appears mid-pass.
    pack: std::cell::RefCell<Option<io::Result<crate::packs::Pack>>>,
}

impl Ends {
    /// Read a run's ends: every whole line, the first for a destination standing. A run
    /// with none, or whose file cannot be read, has no ends.
    pub fn read(run: &Path) -> Ends {
        let read = fs::read(run.join(ENDS)).and_then(ends::lines);
        let unreadable = read
            .as_ref()
            .is_err_and(|e| e.kind() != io::ErrorKind::NotFound);
        let bytes = read.unwrap_or_default();
        let mut ends = HashMap::new();
        for line in bytes.as_chunks::<END_LINE>().0 {
            let word = |at: usize| u64::from_le_bytes(line[at..at + 8].try_into().expect("8"));
            let Some(kind) = Kind::from_u8(line[24]).filter(|k| k.ends()) else {
                continue;
            };
            ends.entry((word(0), line[25])).or_insert(Record {
                ts_unix_ns: word(8),
                offset: word(16),
                kind,
                data: Vec::new(),
            });
        }
        Ends {
            unreadable,
            ends,
            removed: crate::removals::removed_commands(run).into_keys().collect(),
            pack: std::cell::RefCell::new(crate::packs::Pack::open(run).transpose()),
        }
    }

    /// Add the end of a destination that kept nothing to a run's ends, in one append.
    pub fn append(run: &Path, cid: u64, slot: u8, end: &Record) -> io::Result<()> {
        let mut line = [0u8; END_LINE];
        line[..8].copy_from_slice(&cid.to_le_bytes());
        line[8..16].copy_from_slice(&end.ts_unix_ns.to_le_bytes());
        line[16..24].copy_from_slice(&end.offset.to_le_bytes());
        line[24] = end.kind as u8;
        line[25] = slot;
        let _placing = ends::placing();
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(run.join(ENDS))?
            .write_all(&line)
    }

    /// A destination with no file of its own: ended with nothing kept, or not known here.
    pub fn found(&self, cid: u64, slot: u8) -> Found {
        self.ends.get(&(cid, slot)).map_or(Found::None, |end| {
            Found::Piped(Piped {
                records: Vec::new(),
                end: Some(end.clone()),
            })
        })
    }

    /// Find a command's destination in the run these ends were read from, as [`find`] does.
    pub fn find(&self, run: &Path, cid: u64, slot: u8) -> Found {
        self.find_inner(run, cid, slot, false)
    }

    /// Like [`find`](Self::find), but avoids reading and decoding an unfinished loose `.out`
    /// file (returning `Found::Piped(Piped::default())` with `end: None` in O(1) via trailer check).
    pub fn find_finished(&self, run: &Path, cid: u64, slot: u8) -> Found {
        self.find_inner(run, cid, slot, true)
    }

    fn find_inner(&self, run: &Path, cid: u64, slot: u8, only_finished: bool) -> Found {
        if self.removed.contains(&cid) {
            return Found::Removed;
        }
        // The file first: a packer cut short leaves both, and they hold the same.
        let found = find_file(run, cid, slot, only_finished);
        let found = match found {
            Found::None => {
                let mut pack_slot = self.pack.borrow_mut();
                if pack_slot.is_none()
                    && let Some(opened) = crate::packs::Pack::open(run).transpose()
                {
                    *pack_slot = Some(opened);
                }
                match pack_slot.as_ref() {
                    Some(Ok(pack)) => pack.find(cid, slot),
                    Some(Err(_)) => Found::Unreadable,
                    None => Found::None,
                }
            }
            other => other,
        };
        match found {
            Found::None if self.unreadable => Found::Unreadable,
            Found::None => self.found(cid, slot),
            found => found,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(offset: u64, bytes: &[u8]) -> Record {
        Record {
            ts_unix_ns: 7,
            offset,
            kind: Kind::Data,
            data: bytes.to_vec(),
        }
    }

    #[test]
    fn a_malformed_end_cannot_hide_a_payload_from_readers_or_the_packer() {
        for kind in [Kind::End, Kind::Cut] {
            let mut bytes = data(0, b"keep").encode();
            let mut embedded = Vec::new();
            encode_into(&mut embedded, 1, 4, kind, &[]);
            encode_into(&mut bytes, 2, 4, kind, &embedded);
            let partial = decode(&bytes);
            assert_eq!(partial.records, [data(0, b"keep")]);
            assert!(partial.end.is_none());
            assert!(end_record(&bytes).is_none());
        }
    }

    #[test]
    fn a_finished_output_requires_an_end_at_a_record_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let file = path(dir.path(), 7, 1);
        let leading = data(0, &vec![1; 64 * 1024 + 7]).encode();
        for kind in [Kind::End, Kind::Cut] {
            let end = Record {
                ts_unix_ns: 11,
                offset: 70_000,
                kind,
                data: Vec::new(),
            }
            .encode();
            let mut bytes = leading.clone();
            bytes.extend(data(69_976, &end).encode());
            fs::write(&file, &bytes).unwrap();
            assert!(!finished(&file), "embedded {kind:?}");
            bytes.extend(&end);
            fs::write(&file, &bytes).unwrap();
            assert!(finished(&file), "complete {kind:?}");
            bytes.extend(&end);
            fs::write(&file, &bytes).unwrap();
            assert!(!finished(&file), "duplicate {kind:?}");

            let mut torn = data(0, &end).encode();
            torn[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
            fs::write(&file, torn).unwrap();
            assert!(!finished(&file), "torn payload before {kind:?}");
        }
    }

    #[test]
    fn records_read_back_with_their_gaps_and_a_torn_tail_is_left_off() {
        let end = Record {
            ts_unix_ns: 9,
            offset: 20,
            kind: Kind::End,
            data: Vec::new(),
        };
        let mut bytes: Vec<u8> = [data(0, b"head"), data(10, b"tail"), end.clone()]
            .iter()
            .flat_map(Record::encode)
            .collect();
        let whole = decode(&bytes);
        assert_eq!(whole.records, [data(0, b"head"), data(10, b"tail")]);
        assert_eq!(whole.end, Some(end));
        assert_eq!((whole.kept(), whole.seen()), (8, Some(20)));
        let gap = |n: u64| format!("[{n}]").into_bytes();
        assert_eq!(whole.text(gap), b"head[6]tail[6]");
        // Torn in the last record: what came before it stands, with no end.
        bytes.truncate(bytes.len() - 3);
        let torn = decode(&bytes);
        assert_eq!((torn.records.len(), torn.end), (2, None));
        // Out of order, it reads in order.
        let swapped: Vec<u8> = [data(10, b"tail"), data(0, b"head")]
            .iter()
            .flat_map(Record::encode)
            .collect();
        assert_eq!(decode(&swapped).text(gap), b"head[6]tail");
        assert!(!finished(Path::new("/nonexistent")));
        // A tail that began inside the head adds only what is new.
        let overlap: Vec<u8> = [data(0, b"abcd"), data(2, b"cdef")]
            .iter()
            .flat_map(Record::encode)
            .collect();
        let overlap = decode(&overlap);
        assert_eq!(overlap.text(gap), b"abcdef");
    }

    #[test]
    fn an_unfinished_file_is_mended_with_nothing_of_it_discarded() {
        // A time as they are: a header is told from other bytes by it.
        let data = |offset, bytes: &[u8]| Record {
            ts_unix_ns: 1_798_000_000_123_456_789 + offset,
            ..data(offset, bytes)
        };
        let whole: Vec<u8> = [data(0, b"head"), data(4, b"tail")]
            .iter()
            .flat_map(Record::encode)
            .collect();
        let first = HEADER + 4;
        for cut in 0..=whole.len() {
            let mut bytes = whole[..cut].to_vec();
            let left = mend(&mut bytes).expect("not damaged");
            let torn = (cut % first) != 0 && (cut % first) < HEADER;
            let expected = if torn { cut - cut % first } else { cut };
            assert_eq!(left, expected, "cut at {cut}");
            let text = decode(&bytes[..left]).text(|_| panic!("a gap"));
            let headers = left.div_ceil(first) * HEADER;
            assert_eq!(text, b"headtail"[..left - headers], "cut at {cut}");

            // Longer than what was written of it.
            bytes.truncate(left);
            if left.is_multiple_of(first) {
                bytes.extend([0; 3 * HEADER + 5]);
                assert_eq!(mend(&mut bytes), Some(left), "zeros after {cut}");
            }
        }

        // What cannot be a header where one must be, and an end that is not the last.
        let mut damaged = whole.clone();
        damaged[first + 20] = 9;
        assert_eq!(mend(&mut damaged), None);
        let end = Record {
            kind: Kind::End,
            data: Vec::new(),
            ..data(4, b"")
        };
        let mut early = [end.encode(), whole.clone()].concat();
        assert_eq!(mend(&mut early), None);

        // A length that is not the one written, with sound records after it.
        for bit in 0..32 {
            let mut flipped = whole.clone();
            flipped[16 + bit / 8] ^= 1 << (bit % 8);
            let before = flipped.clone();
            assert_eq!(mend(&mut flipped), None, "bit {bit}");
            assert_eq!(flipped, before, "bit {bit}");
        }
    }

    #[test]
    fn a_destination_is_found_kept_expired_or_not_at_all() {
        let run = tempfile::tempdir().expect("tempdir");
        assert_eq!(find(run.path(), 5, 0), Found::None);
        fs::write(path(run.path(), 5, 0), data(0, b"x").encode()).expect("write");
        assert!(matches!(find(run.path(), 5, 0), Found::Piped(p) if p.kept() == 1));
        fs::write(
            crate::tombstone::expired_marker(&path(run.path(), 6, 1)),
            b"",
        )
        .expect("mark");
        assert_eq!(find(run.path(), 6, 1), Found::Expired);
    }

    #[test]
    fn a_destination_that_wrote_nothing_is_found_ended_without_a_file() {
        let run = tempfile::tempdir().expect("tempdir");
        let end = |offset, kind| Record {
            ts_unix_ns: 9,
            offset,
            kind,
            data: Vec::new(),
        };
        Ends::append(run.path(), 5, 0, &end(0, Kind::End)).expect("append");
        Ends::append(run.path(), 5, 1, &end(40, Kind::Cut)).expect("append");
        // A torn line at the end is left off.
        fs::OpenOptions::new()
            .append(true)
            .open(run.path().join(ENDS))
            .and_then(|mut f| f.write_all(&[7; END_LINE - 1]))
            .expect("tear");
        let Found::Piped(nothing) = find(run.path(), 5, 0) else {
            panic!("an ended destination reads as kept, with no bytes");
        };
        assert_eq!((nothing.kept(), nothing.seen()), (0, Some(0)));
        assert_eq!(nothing.end, Some(end(0, Kind::End)));
        // Bytes seen and none kept are still said, and a cut is still a cut.
        let Found::Piped(lost) = find(run.path(), 5, 1) else {
            panic!("found");
        };
        assert_eq!(lost.text(|n| format!("[{n}]").into_bytes()), b"[40]");
        assert_eq!(lost.end.map(|e| e.kind), Some(Kind::Cut));
        // Not followed is still told apart, and a file of its own comes first.
        assert_eq!(find(run.path(), 6, 0), Found::None);
        fs::write(path(run.path(), 5, 0), data(0, b"x").encode()).expect("write");
        let ends = Ends::read(run.path());
        assert!(matches!(ends.find(run.path(), 5, 0), Found::Piped(p) if p.kept() == 1));
    }

    #[test]
    fn what_a_command_wrote_is_not_given_once_the_ledger_says_it_was_removed() {
        use crate::removals::{self, Removal};

        let parent = tempfile::tempdir().expect("tempdir");
        let run = parent.path().join("run");
        fs::create_dir(&run).expect("run");
        fs::write(path(&run, 5, 0), data(0, b"secret").encode()).expect("write");
        fs::write(path(&run, 6, 0), data(0, b"kept").encode()).expect("write");
        let removal = Removal::output("run", 5, ([0; 16], 0), 7, 9);
        removals::append(parent.path(), &[removal], true).expect("ledger");
        // Its file still there, as a crash would leave it: the ledger is read first.
        assert_eq!(find(&run, 5, 0), Found::Removed);
        assert_eq!(Ends::read(&run).find(&run, 5, 1), Found::Removed);
        assert!(matches!(find(&run, 6, 0), Found::Piped(p) if p.kept() == 4));
    }
}
