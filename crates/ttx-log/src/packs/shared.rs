//! Version 2. Only a live row strictly shorter than its original byte count is
//! indirect. Its blob is magic, CRC of the link list, link count, little-endian
//! u32 IDs, then every original record header. Short and late rows stay raw.

use std::collections::HashMap;
use std::io;

use rusqlite::{Connection, Row, ToSql, params};

use super::other;
use crate::{crc32c, piped::HEADER};

pub(super) const VERSION: i64 = 2;
pub(super) const SCHEMA: &str = "CREATE TABLE content(
    id INTEGER PRIMARY KEY, refs INTEGER NOT NULL CHECK(refs>0),
    bytes INTEGER NOT NULL, data BLOB NOT NULL, inverse INTEGER NOT NULL CHECK(inverse=-refs)); PRAGMA user_version=2;";
const MAGIC: &[u8; 4] = b"TTX2";
pub(super) const MAX_CHUNK: usize = 4096;
const MIN_CHUNK: usize = 256;
const PREFIX: usize = 12;
pub(super) const MAX_RECORDS: usize = 64 << 20;

/// Version 1 never needs a lookup to unlink a raw row.
pub(super) fn enabled(db: &Connection) -> io::Result<bool> {
    db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .map(|v| v == VERSION)
        .map_err(super::maintenance_error)
}

fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged packed output")
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().expect("four-byte field"))
}

/// A link list is checked even when unlinking, before changing any counts.
fn manifest(blob: &[u8]) -> io::Result<(&[u8], &[u8])> {
    if blob.len() < PREFIX || !blob.starts_with(MAGIC) {
        return Err(damaged());
    }
    let count = word(&blob[8..]) as usize;
    if count == 0 || count > MAX_RECORDS.div_ceil(MIN_CHUNK) {
        return Err(damaged());
    }
    let (ids, headers) = blob[PREFIX..]
        .split_at_checked(count * 4)
        .ok_or_else(damaged)?;
    if crc32c(ids) != word(&blob[4..])
        || headers.is_empty()
        || !headers.len().is_multiple_of(HEADER)
    {
        return Err(damaged());
    }
    Ok((ids, headers))
}

/// Reusable zstd context and payload scratch buffer across row decodes.
pub(super) struct Decoder {
    zstd: zstd::bulk::Decompressor<'static>,
    payload: Vec<u8>,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder").finish_non_exhaustive()
    }
}

impl Decoder {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            zstd: zstd::bulk::Decompressor::new()?,
            payload: Vec::new(),
        })
    }
}

/// Read while the outer row's cursor still pins the same snapshot as its chunks.
pub(super) fn records(
    db: &Connection,
    row: &Row<'_>,
    decoder: &mut Decoder,
) -> io::Result<Option<Vec<u8>>> {
    let Some(blob) = row.get::<_, Option<Vec<u8>>>("records").map_err(other)? else {
        return Ok(None);
    };
    let len = row.get::<_, i64>("bytes").map_err(other)? as usize;
    let raw = if len == blob.len() {
        blob
    } else {
        if len < blob.len() || len > MAX_RECORDS {
            return Err(damaged());
        }
        expand(db, &blob, len, decoder)?
    };
    if crc32c(&raw) != row.get::<_, u32>("crc").map_err(other)? {
        return Err(damaged());
    }
    Ok(Some(raw))
}

/// Decompress into bounded pieces. No size from a stored frame controls allocation.
fn expand(db: &Connection, blob: &[u8], len: usize, decoder: &mut Decoder) -> io::Result<Vec<u8>> {
    let (ids, headers) = manifest(blob)?;
    let payload_len = len - headers.len();
    decoder.payload.clear();
    if decoder.payload.capacity() < payload_len {
        decoder.payload.reserve(payload_len - decoder.payload.len());
    }
    let mut read = db
        .prepare_cached("SELECT bytes,data FROM content WHERE id=?")
        .map_err(other)?;
    for id in ids.as_chunks::<4>().0 {
        let mut query = read.query([word(id)]).map_err(other)?;
        let row = query.next().map_err(other)?.ok_or_else(damaged)?;
        let size = row.get::<_, u32>(0).map_err(other)? as usize;
        let data = row
            .get_ref(1)
            .map_err(other)?
            .as_blob()
            .map_err(|_| damaged())?;
        if !(1..=MAX_CHUNK).contains(&size)
            || data.len() > size
            || size > payload_len - decoder.payload.len()
        {
            return Err(damaged());
        }
        if size == data.len() {
            decoder.payload.extend_from_slice(data);
        } else {
            let start = decoder.payload.len();
            decoder.payload.resize(start + size, 0);
            if decoder
                .zstd
                .decompress_to_buffer(data, &mut decoder.payload[start..])?
                != size
            {
                return Err(damaged());
            }
        }
    }
    let mut raw = Vec::with_capacity(len);
    let mut rest = decoder.payload.as_slice();
    for header in headers.as_chunks::<HEADER>().0 {
        let (data, tail) = rest
            .split_at_checked(word(&header[16..]) as usize)
            .ok_or_else(damaged)?;
        raw.extend_from_slice(header);
        raw.extend_from_slice(data);
        rest = tail;
    }
    if !rest.is_empty() || raw.len() != len {
        return Err(damaged());
    }
    Ok(raw)
}

/// A damaged reference count must not collect a surviving row's data.
/// Check its redundant inverse before either mutation.
///
/// Call inside the same transaction as the mutation. The WHERE clause is
/// always a primary key or prefix, including on replacement by a late writer.
pub(super) fn release(db: &Connection, predicate: &str, keys: &[&dyn ToSql]) -> io::Result<()> {
    debug_assert!(!db.is_autocommit());
    let mut counts: HashMap<u32, u32> = HashMap::new();
    {
        let mut query = db
            .prepare_cached(&format!(
                "SELECT records FROM output WHERE {predicate} AND length(records)<bytes"
            ))
            .map_err(other)?;
        let mut rows = query.query(keys).map_err(other)?;
        while let Some(row) = rows.next().map_err(other)? {
            let blob = row
                .get_ref(0)
                .map_err(other)?
                .as_blob()
                .map_err(|_| damaged())?;
            let (ids, _) = manifest(blob)?;
            for id in ids
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(u32::from_le_bytes)
            {
                let entry = counts.entry(id).or_insert(0);
                *entry = entry.checked_add(1).ok_or_else(damaged)?;

                // Bound the working set even when deleting an entire run. Only
                // content changes here, so the output cursor stays valid.
                if counts.len() >= 8192 {
                    release_counts(db, &mut counts)?;
                }
            }
        }
    }
    release_counts(db, &mut counts)
}

fn release_counts(db: &Connection, counts: &mut HashMap<u32, u32>) -> io::Result<()> {
    if counts.is_empty() {
        return Ok(());
    }
    let mut decrement = db
        .prepare_cached(
            "UPDATE content SET refs=refs-?2, inverse=inverse+?2 WHERE id=?1 AND refs>?2 AND inverse=-refs",
        )
        .map_err(other)?;
    let mut drop_last = db
        .prepare_cached("DELETE FROM content WHERE id=?1 AND refs=?2 AND inverse=-?2")
        .map_err(other)?;
    for (id, delta) in counts.drain() {
        let delta = i64::from(delta);
        if decrement.execute(params![id, delta]).map_err(other)? == 0
            && drop_last.execute(params![id, delta]).map_err(other)? != 1
        {
            return Err(damaged());
        }
    }
    Ok(())
}

/// Deduplicate by byte equality. Hashes and the original bytes live only
/// during preparation, never in a global or persistent catalogue.
#[derive(Default)]
pub(super) struct Dictionary {
    chunks: HashMap<Vec<u8>, (u32, u32)>,
    bytes: usize,
    last_id: u32,
    headers: Vec<u8>,
    payload: Vec<u8>,
}

impl Dictionary {
    /// Separate bytes from their recording metadata before finding boundaries.
    pub(super) fn encode(&mut self, db: &Connection, raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if raw.len() < HEADER + 32 || raw.len() > MAX_RECORDS {
            return Ok(None);
        }
        self.headers.clear();
        self.payload.clear();
        let mut rest = raw;
        while !rest.is_empty() {
            let (header, tail) = rest.split_at_checked(HEADER).ok_or_else(damaged)?;
            let (data, tail) = tail
                .split_at_checked(word(&header[16..]) as usize)
                .ok_or_else(damaged)?;
            self.headers.extend_from_slice(header);
            self.payload.extend_from_slice(data);
            rest = tail;
        }
        if self.payload.len() < 32 {
            return Ok(None);
        }
        let mut blob = Vec::with_capacity(
            PREFIX + self.headers.len() + (self.payload.len() / MIN_CHUNK + 1) * 4,
        );
        blob.extend_from_slice(MAGIC);
        blob.resize(PREFIX, 0);
        let mut cursor = 0;
        while cursor < self.payload.len() {
            let n = boundary(&self.payload[cursor..]);
            let chunk = &self.payload[cursor..cursor + n];
            let id = if let Some((id, refs)) = self.chunks.get_mut(chunk) {
                *refs += 1;
                *id
            } else {
                // Close this window before adding a new chunk. Old links remain
                // valid and later windows never reuse their IDs.
                if self.bytes >= 64 << 20 || self.chunks.len() >= 262_144 {
                    self.store(db)?;
                }
                let chunk = &self.payload[cursor..cursor + n];
                self.last_id = self.last_id.checked_add(1).ok_or_else(damaged)?;
                self.bytes += chunk.len();
                self.chunks.insert(chunk.to_vec(), (self.last_id, 1));
                self.last_id
            };
            blob.extend_from_slice(&id.to_le_bytes());
            cursor += n;
        }
        let ids = &blob[PREFIX..];
        let (crc, count) = (crc32c(ids), (ids.len() / 4) as u32);
        blob[4..8].copy_from_slice(&crc.to_le_bytes());
        blob[8..12].copy_from_slice(&count.to_le_bytes());
        blob.extend_from_slice(&self.headers);
        debug_assert!(blob.len() < raw.len());
        Ok(Some(blob))
    }

    /// Write in ID order to keep the new B-tree dense.
    pub(super) fn store(&mut self, db: &Connection) -> io::Result<()> {
        let mut chunks: Vec<_> = self.chunks.drain().collect();
        self.bytes = 0;
        chunks.sort_unstable_by_key(|(_, (id, _))| *id);
        let mut encoder = zstd::bulk::Compressor::new(3)?;
        let mut scratch = Vec::with_capacity(zstd::zstd_safe::compress_bound(MAX_CHUNK));
        let mut insert = db
            .prepare("INSERT INTO content VALUES (?1,?2,?3,?4,-?2)")
            .map_err(other)?;
        for (chunk, (id, refs)) in chunks {
            scratch.clear();
            let compressed_len = encoder.compress_to_buffer(&chunk, &mut scratch)?;
            let stored: &[u8] = if compressed_len < chunk.len() {
                &scratch[..compressed_len]
            } else {
                &chunk
            };
            insert
                .execute(params![id, refs, chunk.len() as u32, stored])
                .map_err(other)?;
        }
        Ok(())
    }
}

/// Fixed Gear weights. Use the high bits of a deterministic generator
/// so adjacent bytes do not share its short low-bit cycles.
const GEAR: [u64; 256] = {
    let mut table = [0; 256];
    let mut state = 0x6f54_d1a2_u64;
    let mut i = 0;
    while i < table.len() {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        table[i] = state.rotate_left(32);
        i += 1;
    }
    table
};

/// Prefer stable line endings. Without one, Gear's low ten bits depend
/// only on the last ten bytes, so an insertion need not shift every cut.
/// Neither fingerprint is used to decide byte equality.
fn boundary(bytes: &[u8]) -> usize {
    let limit = bytes.len().min(MAX_CHUNK);
    if limit <= MIN_CHUNK {
        return limit;
    }
    let start = bytes[..MIN_CHUNK - 1]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |at| at + 1);
    let mut end = start;
    for line in bytes[start..limit].split_inclusive(|&b| b == b'\n') {
        end += line.len();
        if end >= MIN_CHUNK && line.ends_with(b"\n") && crc32c(line).is_multiple_of(16) {
            return end;
        }
    }
    // Gear's low ten bits depend only on the last ten bytes, so warming up
    // from `MIN_CHUNK - 10` yields the exact same cut points as starting at 0.
    let mut fingerprint = 0_u64;
    for &byte in &bytes[MIN_CHUNK - 10..MIN_CHUNK - 1] {
        fingerprint = fingerprint
            .wrapping_mul(2)
            .wrapping_add(GEAR[usize::from(byte)]);
    }
    for (offset, &byte) in bytes[MIN_CHUNK - 1..limit].iter().enumerate() {
        fingerprint = fingerprint
            .wrapping_mul(2)
            .wrapping_add(GEAR[usize::from(byte)]);
        if fingerprint.is_multiple_of(1024) {
            return MIN_CHUNK + offset;
        }
    }
    limit
}
