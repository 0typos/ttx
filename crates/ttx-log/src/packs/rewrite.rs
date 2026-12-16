//! Prepare and verify a new pack off the writer lock. SQLite's backup API
//! publishes it in place, so already-open readers follow subsequent deletions.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags, Row, params};

use super::{VERSION, initialize, maintenance_error as sql_error, recognized, shared};

const BATCH_BYTES: usize = 2 << 20;
const BATCH_ROWS: usize = 512;

/// A bounded, verified pack awaiting publication by the daemon's only writer.
pub struct Rewrite {
    path: PathBuf,
    source: Connection,
    stamp: fs::Metadata,
    version: i64,
    candidate: Candidate,
    after: u64,
}

/// Small downgrades keep the verified rows. Large ones read them again
/// inside the transaction so late raw writes never affect the memory bound.
enum Candidate {
    Compact(Connection),
    Restore(Option<Vec<Output>>),
}

/// One live or expired destination, with the original signed SQLite keys.
#[derive(PartialEq)]
struct Output {
    run: [u8; 16],
    cid: i64,
    slot: u8,
    bytes: i64,
    ended_ns: i64,
    crc: i64,
    seen: Option<i64>,
    kind: Option<i64>,
    records: Option<Vec<u8>>,
}

impl Output {
    /// Check sizes before decoding, including raw rows from a v1 pack.
    fn read(db: &Connection, row: &Row<'_>) -> io::Result<Self> {
        let bytes: i64 = row.get(3).map_err(sql_error)?;
        if row.get_ref(8).map_err(sql_error)? == ValueRef::Integer(0) {
            return Err(defer("single output exceeds 64 MiB"));
        }
        Ok(Self {
            run: row.get(0).map_err(sql_error)?,
            cid: row.get(1).map_err(sql_error)?,
            slot: row.get(2).map_err(sql_error)?,
            bytes,
            ended_ns: row.get(4).map_err(sql_error)?,
            crc: row.get(5).map_err(sql_error)?,
            seen: row.get(6).map_err(sql_error)?,
            kind: row.get(7).map_err(sql_error)?,
            records: shared::records(db, row)?,
        })
    }
}

/// A later maintenance request may retry the pack without changing it.
fn defer(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, reason)
}

impl Rewrite {
    /// Bound total work and journal size independently of the batch size.
    pub const MAX_BYTES: u64 = 256 << 20;

    /// A dry run does the same work as an apply, using a read-only connection.
    /// None means there was nothing worth changing.
    pub fn prepare(path: &Path, apply: bool, restore: bool) -> io::Result<Option<Self>> {
        let stamp = fs::symlink_metadata(path)?;
        if !stamp.is_file() || stamp.nlink() != 1 {
            return Err(io::Error::other(
                "expected a regular pack with a single link",
            ));
        }
        let access = if apply {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        let source =
            Connection::open_with_flags(path, access.union(OpenFlags::SQLITE_OPEN_NOFOLLOW))
                .map_err(sql_error)?;
        source.busy_timeout(Duration::ZERO).map_err(sql_error)?;
        source
            .execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON;",
            )
            .map_err(sql_error)?;
        let version = generation(&source)?;
        if !recognized(&source).map_err(sql_error)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unrecognized output pack",
            ));
        }
        let (candidate, after) = if restore {
            if !shared::enabled(&source)? {
                return Ok(None);
            }
            let (rows, expanded) = originals(&source, version)?;
            (Candidate::Restore(rows), stamp.len() + expanded)
        } else {
            if stamp.len() > Self::MAX_BYTES {
                return Err(defer("pack exceeds 256 MiB"));
            }
            let Some(db) = rebuild(&source, version)? else {
                return Ok(None);
            };
            let after = file_size(&db)?;

            // Leave dense or incompressible packs alone, including on a retry.
            if stamp.len().saturating_sub(after) < (stamp.len() / 20).max(16384) {
                return Ok(None);
            }
            verify(&source, version, &db)?;
            (Candidate::Compact(db), after)
        };
        Ok(Some(Self {
            path: path.to_owned(),
            source,
            stamp,
            version,
            candidate,
            after,
        }))
    }

    /// Pack lengths, estimated for an in-place restore. The filesystem can charge different amounts.
    pub fn sizes(&self) -> (u64, u64) {
        (self.stamp.len(), self.after)
    }

    /// Under the daemon writer lock, reject even an in-place, same-size
    /// transaction since preparation. Never wait for a competing reader.
    pub fn commit(mut self) -> io::Result<u64> {
        let now = fs::symlink_metadata(&self.path)?;
        if now.dev() != self.stamp.dev()
            || now.ino() != self.stamp.ino()
            || now.nlink() != 1
            || now.len() != self.stamp.len()
            || now.modified()? != self.stamp.modified()?
            || generation(&self.source)? != self.version
        {
            return Err(defer("output pack changed"));
        }
        match self.candidate {
            Candidate::Compact(db) => {
                copy(&db, &mut self.source)?;
                Ok(self.after)
            }
            Candidate::Restore(rows) => restore(&mut self.source, self.version, rows),
        }
    }
}

/// Check the stored and expanded lengths in SQLite before it materializes
/// a large blob. An integer sentinel is distinct from a blob or expired NULL.
fn ordered(filter: &str) -> String {
    format!(
        "SELECT run,cid,slot,bytes,ended_ns,crc,seen,kind,
         CASE WHEN length(records)>{limit} OR (records IS NOT NULL AND bytes>{limit})
              THEN 0 ELSE records END AS records
         FROM output WHERE {filter} ORDER BY run,cid,slot",
        limit = shared::MAX_RECORDS
    )
}

/// Release the source cursor between batches, before encoding or comparing.
/// Resume by the full primary key, including negative SQLite command IDs.
/// A concurrent commit invalidates the entire attempt, even during preview.
fn batches(
    db: &Connection,
    version: i64,
    linked_only: bool,
    mut consume: impl FnMut(Vec<Output>, u64) -> io::Result<()>,
) -> io::Result<u64> {
    let filter = if linked_only {
        "length(records)<>bytes"
    } else {
        "1"
    };
    let mut first = db.prepare(&ordered(filter)).map_err(sql_error)?;
    let mut next = db
        .prepare(&ordered(&format!("(run,cid,slot)>(?,?,?) AND {filter}")))
        .map_err(sql_error)?;
    let mut cursor: Option<([u8; 16], i64, u8)> = None;
    let mut total = 0;
    loop {
        let mut batch = Vec::new();
        let mut size = 0;
        {
            let mut rows = match cursor {
                None => first.query([]),
                Some((run, cid, slot)) => next.query(params![run, cid, slot]),
            }
            .map_err(sql_error)?;
            while batch.len() < BATCH_ROWS && size < BATCH_BYTES {
                let Some(row) = rows.next().map_err(sql_error)? else {
                    break;
                };
                let output = Output::read(db, row)?;
                size += output.records.as_ref().map_or(0, Vec::len);
                batch.push(output);
            }
        }
        if generation(db)? != version {
            return Err(defer("output pack changed"));
        }
        let Some(last) = batch.last() else {
            return Ok(total);
        };
        cursor = Some((last.run, last.cid, last.slot));
        total += size as u64;
        if total > Rewrite::MAX_BYTES {
            return Err(defer("live output exceeds 256 MiB"));
        }
        consume(batch, total)?;
    }
}

/// Preview every link, retaining only a small downgrade in memory.
fn originals(db: &Connection, version: i64) -> io::Result<(Option<Vec<Output>>, u64)> {
    let mut originals = Some(Vec::new());
    let expanded = batches(db, version, true, |batch, total| {
        if let Some(rows) = &mut originals {
            if total > 16 << 20 || rows.len() + batch.len() > 65_536 {
                originals = None;
            } else {
                rows.extend(batch);
            }
        }
        Ok(())
    })?;
    Ok((originals, expanded))
}

/// Revert the format and all references together. When streaming, each
/// update happens after dropping the cursor and cannot move the primary key.
fn restore(db: &mut Connection, version: i64, rows: Option<Vec<Output>>) -> io::Result<u64> {
    let tx = db.transaction().map_err(sql_error)?;
    {
        let mut write = tx
            .prepare("UPDATE output SET records=? WHERE run=? AND cid=? AND slot=?")
            .map_err(sql_error)?;
        let mut update = |batch: Vec<Output>| {
            for row in batch {
                if write
                    .execute(params![row.records, row.run, row.cid, row.slot])
                    .map_err(sql_error)?
                    != 1
                {
                    return Err(io::Error::other("missing destination during restore"));
                }
            }
            Ok(())
        };
        match rows {
            Some(rows) => update(rows)?,
            None => {
                batches(&tx, version, true, |batch, _| update(batch))?;
            }
        }
    }
    tx.execute_batch("DROP TABLE content").map_err(sql_error)?;
    tx.pragma_update(None, "user_version", VERSION)
        .map_err(sql_error)?;
    tx.commit().map_err(sql_error)?;
    file_size(db)
}

fn file_size(db: &Connection) -> io::Result<u64> {
    db.query_row(
        "SELECT page_count*page_size FROM pragma_page_count, pragma_page_size",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n as u64)
    .map_err(sql_error)
}

/// data_version is meaningful only on the same open connection.
fn generation(db: &Connection) -> io::Result<i64> {
    db.pragma_query_value(None, "data_version", |row| row.get(0))
        .map_err(sql_error)
}

/// Keep even SQLite's temporary sorting and journals off disk.
fn memory() -> io::Result<Connection> {
    let db = Connection::open_in_memory().map_err(sql_error)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF;
         PRAGMA page_size=4096;
         PRAGMA auto_vacuum=FULL;
         PRAGMA temp_store=MEMORY;
         PRAGMA max_page_count=32768;",
    )
    .map_err(sql_error)?;
    Ok(db)
}

/// A single step holds the source snapshot only for the copy. Dropping
/// an incomplete backup rolls the destination transaction back.
fn copy(from: &Connection, to: &mut Connection) -> io::Result<()> {
    let copy = Backup::new(from, to).map_err(sql_error)?;
    match copy.step(-1).map_err(sql_error)? {
        StepResult::Done => Ok(()),
        _ => Err(defer("output pack busy")),
    }
}

/// Avoid filling memory with an incompressible candidate. The page limit
/// applies even while flushing a full window of distinct chunks.
fn rebuild(source: &Connection, version: i64) -> io::Result<Option<Connection>> {
    let mut db = memory()?;
    initialize(&db)?;
    match populate(source, version, &mut db) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(db)),
        Err(e) => {
            if e.get_ref()
                .and_then(|e| e.downcast_ref::<rusqlite::Error>())
                .and_then(rusqlite::Error::sqlite_error_code)
                == Some(ErrorCode::DiskFull)
            {
                return Err(defer("rebuilt pack exceeds 128 MiB"));
            }
            Err(e)
        }
    }
}

/// Include expired destinations and raw arrivals in previously compacted hours.
fn populate(source: &Connection, version: i64, db: &mut Connection) -> io::Result<u64> {
    let tx = db.transaction().map_err(sql_error)?;
    let mut chunks = shared::Dictionary::default();
    tx.execute_batch(shared::SCHEMA).map_err(sql_error)?;
    let live = {
        let mut put = tx
            .prepare("INSERT INTO output VALUES (?,?,?,?,?,?,?,?,?)")
            .map_err(sql_error)?;
        batches(source, version, false, |batch, _| {
            for row in batch {
                let encoded = match &row.records {
                    Some(bytes) => chunks.encode(&tx, bytes)?,
                    None => None,
                };
                put.execute(params![
                    row.run,
                    row.cid,
                    row.slot,
                    row.bytes,
                    row.ended_ns,
                    row.crc,
                    row.seen,
                    row.kind,
                    encoded.as_ref().or(row.records.as_ref())
                ])
                .map_err(sql_error)?;
            }
            Ok(())
        })?
    };
    chunks.store(&tx)?;
    tx.commit().map_err(sql_error)?;
    Ok(live)
}

/// Compare the complete recording and metadata, independently of its CRC.
fn verify(source: &Connection, version: i64, candidate: &Connection) -> io::Result<()> {
    let mismatch = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "rewritten pack differs from its source",
        )
    };
    let mut stmt = candidate.prepare(&ordered("1")).map_err(sql_error)?;
    let mut rows = stmt.query([]).map_err(sql_error)?;
    batches(source, version, false, |batch, _| {
        for left in batch {
            let right = rows.next().map_err(sql_error)?.ok_or_else(mismatch)?;
            if left != Output::read(candidate, right)? {
                return Err(mismatch());
            }
        }
        Ok(())
    })?;
    if rows.next().map_err(sql_error)?.is_some() {
        return Err(mismatch());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::{insert, tests::records, writer};

    #[test]
    fn source_can_change_between_batches_but_mixed_snapshots_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("test.sqlite");
        let mut writer = writer(&path).unwrap();
        let tx = writer.transaction().unwrap();
        for cid in 0..=BATCH_ROWS {
            insert(&tx, &[1; 16], cid as u64, 0, 1, &records("a")).unwrap();
        }
        tx.commit().unwrap();
        writer.busy_timeout(Duration::ZERO).unwrap();
        let source = Connection::open(&path).unwrap();
        let mut visited = 0;
        let result = batches(&source, generation(&source).unwrap(), false, |batch, _| {
            visited += batch.len();
            writer
                .execute("DELETE FROM output WHERE cid=0", [])
                .unwrap();
            Ok(())
        });
        assert_eq!(visited, BATCH_ROWS);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }
}
