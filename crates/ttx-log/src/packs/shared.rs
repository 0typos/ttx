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

/// Read while the outer row's cursor still pins the same snapshot as its chunks.
pub(super) fn records(db: &Connection, row: &Row<'_>) -> io::Result<Option<Vec<u8>>> {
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
        expand(db, &blob, len)?
    };
    if crc32c(&raw) != row.get::<_, u32>("crc").map_err(other)? {
        return Err(damaged());
    }
    Ok(Some(raw))
}

/// Decompress into bounded pieces. No size from a stored frame controls allocation.
fn expand(db: &Connection, blob: &[u8], len: usize) -> io::Result<Vec<u8>> {
    let (ids, headers) = manifest(blob)?;
    let mut payload = Vec::with_capacity(len - headers.len());
    let mut read = db
        .prepare_cached("SELECT bytes,data FROM content WHERE id=?")
        .map_err(other)?;
    let mut decoder = zstd::bulk::Decompressor::new()?;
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
            || size > len - headers.len() - payload.len()
        {
            return Err(damaged());
        }
        if size == data.len() {
            payload.extend_from_slice(data);
        } else {
            let start = payload.len();
            payload.resize(start + size, 0);
            if decoder.decompress_to_buffer(data, &mut payload[start..])? != size {
                return Err(damaged());
            }
        }
    }
    let mut raw = Vec::with_capacity(len);
    let mut rest = payload.as_slice();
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
        let mut drop_last = db
            .prepare_cached("DELETE FROM content WHERE id=? AND refs=1 AND inverse=-1")
            .map_err(other)?;
        let mut decrement = db
            .prepare_cached("UPDATE content SET refs=refs-1, inverse=inverse+1 WHERE id=? AND refs>1 AND inverse=-refs")
            .map_err(other)?;
        for id in ids
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
        {
            if drop_last.execute([id]).map_err(other)? == 0
                && decrement.execute([id]).map_err(other)? != 1
            {
                return Err(damaged());
            }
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
}

impl Dictionary {
    /// Separate bytes from their recording metadata before finding boundaries.
    pub(super) fn encode(&mut self, db: &Connection, raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if raw.len() < HEADER + 32 || raw.len() > MAX_RECORDS {
            return Ok(None);
        }
        let (mut headers, mut payload) = (Vec::new(), Vec::new());
        let mut rest = raw;
        while !rest.is_empty() {
            let (header, tail) = rest.split_at_checked(HEADER).ok_or_else(damaged)?;
            let (data, tail) = tail
                .split_at_checked(word(&header[16..]) as usize)
                .ok_or_else(damaged)?;
            headers.extend_from_slice(header);
            payload.extend_from_slice(data);
            rest = tail;
        }
        if payload.len() < 32 {
            return Ok(None);
        }
        let mut blob = Vec::from(*MAGIC);
        blob.resize(PREFIX, 0);
        let mut payload = payload.as_slice();
        while !payload.is_empty() {
            let n = boundary(payload);
            let chunk = &payload[..n];
            let id = if let Some((id, refs)) = self.chunks.get_mut(chunk) {
                *refs += 1;
                *id
            } else {
                // Close this window before adding a new chunk. Old links remain
                // valid and later windows never reuse their IDs.
                if self.bytes >= 64 << 20 || self.chunks.len() >= 262_144 {
                    self.store(db)?;
                }
                self.last_id = self.last_id.checked_add(1).ok_or_else(damaged)?;
                self.bytes += chunk.len();
                self.chunks.insert(chunk.to_vec(), (self.last_id, 1));
                self.last_id
            };
            blob.extend_from_slice(&id.to_le_bytes());
            payload = &payload[n..];
        }
        let ids = &blob[PREFIX..];
        let (crc, count) = (crc32c(ids), (ids.len() / 4) as u32);
        blob[4..8].copy_from_slice(&crc.to_le_bytes());
        blob[8..12].copy_from_slice(&count.to_le_bytes());
        blob.extend_from_slice(&headers);
        debug_assert!(blob.len() < raw.len());
        Ok(Some(blob))
    }

    /// Write in ID order to keep the new B-tree dense.
    pub(super) fn store(&mut self, db: &Connection) -> io::Result<()> {
        let mut chunks: Vec<_> = self.chunks.drain().collect();
        self.bytes = 0;
        chunks.sort_unstable_by_key(|(_, (id, _))| *id);
        let mut encoder = zstd::bulk::Compressor::new(3)?;
        let mut insert = db
            .prepare("INSERT INTO content VALUES (?1,?2,?3,?4,-?2)")
            .map_err(other)?;
        for (chunk, (id, refs)) in chunks {
            let compressed = encoder.compress(&chunk)?;
            let stored = if compressed.len() < chunk.len() {
                &compressed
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
    let mut end = 0;
    for line in bytes[..limit].split_inclusive(|&b| b == b'\n') {
        end += line.len();
        if end >= MIN_CHUNK && line.ends_with(b"\n") && crc32c(line).is_multiple_of(16) {
            return end;
        }
    }
    let mut fingerprint = 0_u64;
    for (i, &byte) in bytes[..limit].iter().enumerate() {
        fingerprint = fingerprint
            .wrapping_mul(2)
            .wrapping_add(GEAR[usize::from(byte)]);
        if i + 1 >= MIN_CHUNK && fingerprint.is_multiple_of(1024) {
            return i + 1;
        }
    }
    limit
}
