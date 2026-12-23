//! Version 3 (P107). Of a pack with nothing live, each run's rows are one compressed
//! blob in `spent`: what `output` said of them but the checksum of bytes that are gone.
//!
//! A run is in one of the two tables, never in both. A write that touches a run in
//! `spent` first moves it back to `output` ([`thaw`]) in its own transaction, so nothing
//! that writes rows need know of the form, and output that comes late is raw there.

use std::io;

use rusqlite::{Connection, OptionalExtension, params};
use ttx_id::Id;

use super::other;

pub(super) const VERSION: i64 = 3;
pub(super) const SCHEMA: &str = "CREATE TABLE spent(
    run BLOB PRIMARY KEY NOT NULL, rows INTEGER NOT NULL, data BLOB NOT NULL); PRAGMA user_version=3;";

/// The most rows one blob holds, so what decoding allocates. A pack where a run has more
/// is left as it is; the largest run measured had 1,215.
pub(super) const MAX_ROWS: usize = 1 << 18;

/// Bytes a row takes before compression: four integers, then a slot, a kind and flags.
const WIDTH: usize = 4 * 8 + 3;
const LEVEL: i32 = 19;
const SEEN: u8 = 1;
const KIND: u8 = 2;

/// An expired destination of a run, as `output` has it but for its checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Row {
    pub cid: i64,
    pub slot: u8,
    pub bytes: i64,
    pub ended_ns: i64,
    pub seen: Option<i64>,
    pub kind: Option<u8>,
}

fn unreadable() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged expired output rows")
}

/// The same with the run's name: deleting it is what lets the rest of its pack go on.
pub(super) fn damaged(run: &[u8; 16]) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("run {}: damaged expired output rows", Id::from_bytes(*run)),
    )
}

pub(super) fn enabled(db: &Connection) -> io::Result<bool> {
    db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .map(|v| v == VERSION)
        .map_err(super::maintenance_error)
}

/// Rows in key order as columns: each integer's first bytes together, then its second,
/// with the command and the time as differences. Half of it is zeros to zstd.
pub(super) fn encode(rows: &[Row]) -> io::Result<Vec<u8>> {
    debug_assert!((1..=MAX_ROWS).contains(&rows.len()) && in_order(rows));
    let mut raw = vec![0; rows.len() * WIDTH];
    let (wide, narrow) = raw.split_at_mut(rows.len() * 32);
    let (mut cid, mut ended) = (0, 0);
    for (i, row) in rows.iter().enumerate() {
        let columns = [
            row.cid.wrapping_sub(cid),
            row.ended_ns.wrapping_sub(ended),
            row.bytes,
            row.seen.unwrap_or(0),
        ];
        (cid, ended) = (row.cid, row.ended_ns);
        let bytes = columns.iter().flat_map(|value| value.to_le_bytes());
        for (plane, byte) in bytes.enumerate() {
            wide[plane * rows.len() + i] = byte;
        }
        let flags = u8::from(row.seen.is_some()) * SEEN + u8::from(row.kind.is_some()) * KIND;
        for (plane, byte) in [row.slot, row.kind.unwrap_or(0), flags]
            .into_iter()
            .enumerate()
        {
            narrow[plane * rows.len() + i] = byte;
        }
    }
    let mut zstd = zstd::bulk::Compressor::new(LEVEL)?;
    zstd.include_checksum(true)?;
    zstd.compress(&raw)
}

/// Whether a row of `spent` is one [`encode`] can have made, by its numbers alone: asked
/// before `data` is read into memory. zstd adds under a 35th to what it cannot compress.
pub(super) fn fits() -> String {
    format!(
        "(rows BETWEEN 1 AND {MAX_ROWS} AND length(data)<=rows*{}+512)",
        WIDTH + 1
    )
}

/// The rows of a blob, whose number is stored beside it and bounds what is allocated.
pub(super) fn decode(count: i64, data: &[u8]) -> io::Result<Vec<Row>> {
    let count = usize::try_from(count)
        .ok()
        .filter(|count| (1..=MAX_ROWS).contains(count))
        .ok_or_else(unreadable)?;
    let raw = zstd::bulk::decompress(data, count * WIDTH).map_err(|_| unreadable())?;
    if raw.len() != count * WIDTH {
        return Err(unreadable());
    }
    let integer = |column: usize, i: usize| {
        i64::from_le_bytes(std::array::from_fn(|byte| {
            raw[(column * 8 + byte) * count + i]
        }))
    };
    let small = |column: usize, i: usize| raw[(32 + column) * count + i];
    let (mut cid, mut ended_ns) = (0i64, 0i64);
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        cid = cid.wrapping_add(integer(0, i));
        ended_ns = ended_ns.wrapping_add(integer(1, i));
        let flags = small(2, i);
        if flags > SEEN + KIND {
            return Err(unreadable());
        }
        rows.push(Row {
            cid,
            slot: small(0, i),
            bytes: integer(2, i),
            ended_ns,
            seen: matches!(flags, 1 | 3).then(|| integer(3, i)),
            kind: matches!(flags, 2 | 3).then(|| small(1, i)),
        });
    }
    if !in_order(&rows) {
        return Err(unreadable());
    }
    Ok(rows)
}

fn in_order(rows: &[Row]) -> bool {
    rows.is_sorted_by(|a, b| (a.cid, a.slot) < (b.cid, b.slot))
}

/// Whether the run has a blob. Only of a pack in this form.
pub(super) fn holds(db: &Connection, run: &[u8; 16]) -> io::Result<bool> {
    db.prepare_cached("SELECT EXISTS(SELECT 1 FROM spent WHERE run=?)")
        .and_then(|mut query| query.query_row([run], |row| row.get(0)))
        .map_err(other)
}

/// The run's rows, none if it has no blob. Only of a pack in this form.
pub(super) fn of(db: &Connection, run: &[u8; 16]) -> io::Result<Vec<Row>> {
    let blob: Option<(i64, Option<Vec<u8>>)> = db
        .prepare_cached(&format!(
            "SELECT rows,CASE WHEN {} THEN data END FROM spent WHERE run=?",
            fits()
        ))
        .and_then(|mut query| {
            query
                .query_row([run], |row| Ok((row.get(0)?, row.get(1)?)))
                .optional()
        })
        .map_err(other)?;
    blob.map_or(Ok(Vec::new()), |(count, data)| {
        decode(count, &data.ok_or_else(unreadable)?)
    })
}

/// Move the run's rows back to `output`, in the caller's transaction and before it writes
/// any row of the run. False, and nothing written, where it has no blob or the pack is not
/// in this form. A blob that cannot be read stays, and so does what was to be written.
pub(super) fn thaw(db: &Connection, run: &[u8; 16]) -> io::Result<bool> {
    debug_assert!(!db.is_autocommit());
    if !enabled(db)? {
        return Ok(false);
    }
    let rows = of(db, run)?;
    if rows.is_empty() {
        return Ok(false);
    }
    let mut put = db
        .prepare_cached(
            "INSERT INTO output(run,cid,slot,bytes,ended_ns,crc,seen,kind,records)
             VALUES (?,?,?,?,?,0,?,?,NULL)",
        )
        .map_err(other)?;
    for row in rows {
        put.execute(params![
            run,
            row.cid,
            row.slot,
            row.bytes,
            row.ended_ns,
            row.seen,
            row.kind
        ])
        .map_err(other)?;
    }
    forget(db, run)?;
    Ok(true)
}

/// Take the run's blob away without reading it: a damaged one goes with its run too.
pub(super) fn forget(db: &Connection, run: &[u8; 16]) -> io::Result<()> {
    db.execute("DELETE FROM spent WHERE run=?", [run])
        .map(|_| ())
        .map_err(other)
}

/// The way back to version 1: every run in `output`, and the table gone. A run that
/// cannot be read is named, as deleting it is what lets the rest go back.
pub(super) fn thaw_all(db: &Connection) -> io::Result<()> {
    let next = |db: &Connection| {
        db.prepare_cached("SELECT run FROM spent LIMIT 1")
            .and_then(|mut query| query.query_row([], |row| row.get(0)).optional())
            .map_err(super::maintenance_error)
    };
    while let Some(run) = next(db)? {
        // Listed and then not found: the index is damaged, and would list it for ever.
        match thaw(db, &run) {
            Ok(true) => {}
            Err(e) if e.kind() != io::ErrorKind::InvalidData => return Err(e),
            Ok(false) | Err(_) => return Err(damaged(&run)),
        }
    }
    db.execute_batch("DROP TABLE spent")
        .and_then(|()| db.pragma_update(None, "user_version", super::VERSION))
        .map_err(super::maintenance_error)
}
