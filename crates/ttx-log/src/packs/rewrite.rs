//! Prepare and verify a new pack off the writer lock. SQLite's backup API
//! publishes it in place, so already-open readers follow subsequent deletions.

mod cost;
mod space;
#[cfg(test)]
mod window;

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OpenFlags, Row, params};

use super::{VERSION, initialize, maintenance_error as sql_error, recognized, shared, spent};
use cost::Cost;

const SMALL: usize = 4096;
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

/// Compaction and dense restores publish a complete database. Other restores
/// update only linked rows, streaming them again if too large to retain.
enum Candidate {
    Image(Connection),
    Links(Option<Vec<Output>>),

    /// A restore of version 3: its rows are few and small, and go back in place.
    Spent,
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
    fn read(db: &Connection, row: &Row<'_>, decoder: &mut shared::Decoder) -> io::Result<Self> {
        let bytes: i64 = row.get(3).map_err(sql_error)?;
        if row.get_ref(8).map_err(sql_error)? == ValueRef::Integer(0) {
            return Err(over("single output exceeds 64 MiB"));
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
            records: shared::records(db, row, decoder)?,
        })
    }
}

/// A later maintenance request may retry the pack without changing it.
fn defer(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, reason)
}

/// The pack is past a limit, and will be for as long as it stands as it does.
fn over(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::FileTooLarge, reason)
}

impl Rewrite {
    /// Bound total work and journal size independently of the batch size.
    pub const MAX_BYTES: u64 = 256 << 20;

    /// A dry run does the same work as an apply, using a read-only connection.
    /// None means there was nothing worth changing. `WouldBlock` is worth another try;
    /// `FileTooLarge` is not until the pack changes.
    pub fn prepare(path: &Path, apply: bool, restore: bool) -> io::Result<Option<Self>> {
        let (source, stamp, version) = open(path, apply)?;
        let (candidate, after) = if spent::enabled(&source)? {
            // Late output of a pack in this form stays raw until it has expired too.
            if !restore {
                return Ok(None);
            }
            (Candidate::Spent, stamp.len() + spent_growth(&source)?)
        } else if restore {
            if !shared::enabled(&source)? {
                return Ok(None);
            }

            let staged = stage_restore(&source, version, stamp.len())?;

            // Give publication a 32 MiB cache to reduce dirty page spills.
            if apply {
                source
                    .pragma_update(None, "cache_size", -32768)
                    .map_err(sql_error)?;
            }
            if let Some((db, after)) = staged {
                (Candidate::Image(db), after)
            } else {
                let (rows, growth) = originals(&source, version)?;
                (Candidate::Links(rows), stamp.len() + growth)
            }
        } else {
            if stamp.len() > Self::MAX_BYTES {
                return Err(over("pack exceeds 256 MiB"));
            }
            let Some((db, after)) = compact(&source, version, &stamp)? else {
                return Ok(None);
            };
            (Candidate::Image(db), after)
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

    /// Put the rows of a pack with nothing live into blobs, a run each (P107), once the
    /// rest of the pack is known to have expired. None where something is live, or too
    /// little would be saved. Always for an apply.
    pub fn freeze(path: &Path) -> io::Result<Option<Self>> {
        let (source, stamp, version) = open(path, true)?;
        if stamp.len() > Self::MAX_BYTES {
            return Err(over("pack exceeds 256 MiB"));
        }
        let before = stamp.len().min(stamp.blocks().saturating_mul(512));
        let rows: bool = source
            .query_row("SELECT EXISTS(SELECT 1 FROM output)", [], |row| row.get(0))
            .map_err(sql_error)?;
        if !rows {
            return Ok(None);
        }
        let Some(db) = frozen(&source, version)? else {
            return Ok(None);
        };
        let after = file_size(&db)?;
        if before.saturating_sub(after) < (before / 20).max(16384) {
            return Ok(None);
        }
        Ok(Some(Self {
            path: path.to_owned(),
            source,
            stamp,
            version,
            candidate: Candidate::Image(db),
            after,
        }))
    }

    /// Pack lengths, estimated for a links-only restore. The filesystem can charge different amounts.
    pub fn sizes(&self) -> (u64, u64) {
        (self.stamp.len(), self.after)
    }

    /// Cap a links-only restore at the space available for the database
    /// after reserving journal and capture space. Images already have an
    /// exact length. This limit lasts only for the writer connection.
    pub fn limit_restore(&self, bytes: u64) -> io::Result<()> {
        if matches!(self.candidate, Candidate::Image(_)) {
            return Ok(());
        }
        let pages = bytes / page_size(&self.source)?;

        // SQLite treats zero as a query and cannot set a limit below
        // the current page count. Check the limit it actually accepted.
        if pages == 0 || bytes < self.stamp.len() {
            return Err(defer("insufficient space for restore"));
        }
        let limit = self
            .source
            .pragma_update_and_check(None, "max_page_count", pages as i64, |row| {
                row.get::<_, u32>(0)
            })
            .map_err(sql_error)?;
        if u64::from(limit) > pages {
            return Err(defer("restore exceeds available space"));
        }
        Ok(())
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
            Candidate::Image(db) => {
                copy(&db, &mut self.source)?;
                Ok(self.after)
            }
            Candidate::Links(rows) => match restore(&mut self.source, self.version, rows) {
                Err(e) if page_limit(&e) => Err(defer("restore exceeded available space")),
                result => result,
            },
            Candidate::Spent => match restore_spent(&mut self.source) {
                Err(e) if page_limit(&e) => Err(defer("restore exceeded available space")),
                result => result,
            },
        }
    }
}

/// Open a pack for a rewrite, never waiting for another connection: the connection, the
/// file as it stands and the generation read on it.
fn open(path: &Path, apply: bool) -> io::Result<(Connection, fs::Metadata, i64)> {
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
    let source = Connection::open_with_flags(path, access.union(OpenFlags::SQLITE_OPEN_NOFOLLOW))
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
    Ok((source, stamp, version))
}

/// The pack with every run's rows in a blob, read back and compared; none if a row is
/// live. Runs already in blobs go over as they lie.
fn frozen(source: &Connection, version: i64) -> io::Result<Option<Connection>> {
    let live: bool = source
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM output WHERE records IS NOT NULL)",
            [],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    if live {
        return Ok(None);
    }
    let mut db = memory()?;
    initialize(&db)?;
    let tx = db.transaction().map_err(sql_error)?;
    tx.execute_batch(spent::SCHEMA).map_err(sql_error)?;
    let mut run = None;
    let mut rows: Vec<Output> = Vec::new();
    let filled = batches(source, version, Scan::All, |batch, _| {
        for row in batch {
            if row.records.is_some() {
                return Err(defer("output pack changed"));
            }
            if run.replace(row.run) != Some(row.run) {
                freeze_run(&tx, &std::mem::take(&mut rows))?;
            }
            if rows.len() == spent::MAX_ROWS {
                return Err(over("a run has too many expired rows"));
            }
            rows.push(row);
        }
        Ok(())
    })
    .and_then(|_| freeze_run(&tx, &rows))
    .and_then(|()| copy_spent(source, &tx));
    match filled {
        Err(e) if page_limit(&e) => return Err(over("rebuilt pack exceeds 128 MiB")),
        filled => filled?,
    }
    if generation(source)? != version {
        return Err(defer("output pack changed"));
    }
    tx.commit().map_err(sql_error)?;
    Ok(Some(db))
}

/// One run's rows, in key order, to a blob that decodes to the same.
fn freeze_run(db: &Connection, rows: &[Output]) -> io::Result<()> {
    let Some(first) = rows.first() else {
        return Ok(());
    };
    let mismatch = || io::Error::new(io::ErrorKind::InvalidData, "expired rows do not fit");
    let spent: Vec<spent::Row> = rows
        .iter()
        .map(|row| {
            Ok(spent::Row {
                cid: row.cid,
                slot: row.slot,
                bytes: row.bytes,
                ended_ns: row.ended_ns,
                seen: row.seen,
                kind: row
                    .kind
                    .map(u8::try_from)
                    .transpose()
                    .map_err(|_| mismatch())?,
            })
        })
        .collect::<io::Result<_>>()?;
    let data = spent::encode(&spent)?;
    db.prepare_cached("INSERT INTO spent VALUES (?,?,?)")
        .and_then(|mut put| put.execute(params![first.run, rows.len() as i64, data]))
        .map_err(sql_error)?;
    if spent::of(db, &first.run)? != spent {
        return Err(mismatch());
    }
    Ok(())
}

/// The blobs a pack in version 3 has already. A run in both tables is refused by the key.
fn copy_spent(source: &Connection, db: &Connection) -> io::Result<()> {
    if !spent::enabled(source)? {
        return Ok(());
    }
    let mut query = source
        .prepare(&format!(
            "SELECT run,rows,CASE WHEN {} THEN data END FROM spent ORDER BY run",
            spent::fits()
        ))
        .map_err(sql_error)?;
    let mut rows = query.query([]).map_err(sql_error)?;
    let mut put = db
        .prepare("INSERT INTO spent VALUES (?,?,?)")
        .map_err(sql_error)?;
    while let Some(row) = rows.next().map_err(sql_error)? {
        let run: [u8; 16] = row.get(0).map_err(sql_error)?;
        let data: Option<Vec<u8>> = row.get(2).map_err(sql_error)?;
        let data = data.ok_or_else(|| spent::damaged(&run))?;
        put.execute(params![run, row.get::<_, i64>(1).map_err(sql_error)?, data])
            .map_err(sql_error)?;
    }
    Ok(())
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

/// Only verification measures stored bytes. Restore scans just the links.
enum Scan<'a> {
    All,
    Linked,
    Measure(&'a mut Cost),
}

/// Release the source cursor between batches, before encoding or comparing.
/// Resume by the full primary key, including negative SQLite command IDs.
/// A concurrent commit invalidates the entire attempt, even during preview.
fn batches(
    db: &Connection,
    version: i64,
    mut scan: Scan<'_>,
    mut consume: impl FnMut(Vec<Output>, u64) -> io::Result<()>,
) -> io::Result<u64> {
    let filter = if matches!(scan, Scan::Linked) {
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
    let mut decoder = shared::Decoder::new()?;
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
                if let Scan::Measure(cost) = &mut scan {
                    cost.record(row)?;
                }
                let output = Output::read(db, row, &mut decoder)?;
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
            return Err(over("live output exceeds 256 MiB"));
        }
        consume(batch, total)?;
    }
}

/// Move decoding and row updates off the writer lock. Copy pages in steps
/// so a concurrent writer can invalidate the attempt between read locks.
fn stage_restore(
    source: &Connection,
    version: i64,
    len: u64,
) -> io::Result<Option<(Connection, u64)>> {
    if len > 64 << 20 || page_size(source)? != 4096 {
        return Ok(None);
    }
    let mut db = memory()?;
    db.pragma_update(None, "secure_delete", true)
        .map_err(sql_error)?;
    {
        let backup = Backup::new(source, &mut db).map_err(sql_error)?;
        loop {
            let step = backup.step(512).map_err(sql_error)?;

            // The pack could have grown between stat and the first data_version.
            if backup.progress().pagecount as u64 > len / 4096 || generation(source)? != version {
                return Err(defer("output pack changed"));
            }
            match step {
                StepResult::Done => break,
                StepResult::More => continue,
                _ => return Err(defer("output pack busy")),
            }
        }
    }

    // Scan the private copy. Rewriting a mostly raw or expired pack costs
    // more than touching just the links. Page overhead can still hit the cap.
    let dense: bool = db
        .query_row(
            "SELECT total(bytes) FILTER (WHERE length(records)<>bytes)
             BETWEEN max(?1/2, total(bytes) FILTER (WHERE length(records)=bytes))
                 AND ?2-?1 FROM output",
            [len as i64, 128 << 20],
            |row| row.get(0),
        )
        .map_err(sql_error)?;
    if !dense {
        return Ok(None);
    }
    let staged_version = generation(&db)?;
    match restore(&mut db, staged_version, None) {
        Ok(_) if generation(source)? != version => Err(defer("output pack changed")),
        Ok(after) => Ok(Some((db, after))),
        Err(e) if page_limit(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Estimate page growth while verifying links. The retention and decode
/// limits still count the actual records, independent of SQLite overhead.
fn originals(db: &Connection, version: i64) -> io::Result<(Option<Vec<Output>>, u64)> {
    let page = page_size(db)?;
    let mut growth = 0;
    let mut originals = Some(Vec::new());
    batches(db, version, Scan::Linked, |batch, total| {
        for row in &batch {
            growth += row.restored_space(page);
        }
        if let Some(rows) = &mut originals {
            if total > 16 << 20 || rows.len() + batch.len() > 65_536 {
                originals = None;
            } else {
                rows.extend(batch);
            }
        }
        Ok(())
    })?;
    Ok((originals, growth.div_ceil(page) * page))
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
                batches(&tx, version, Scan::Linked, |batch, _| update(batch))?;
            }
        }
    }
    tx.execute_batch("DROP TABLE content").map_err(sql_error)?;
    tx.pragma_update(None, "user_version", VERSION)
        .map_err(sql_error)?;
    tx.commit().map_err(sql_error)?;
    file_size(db)
}

/// What rows out of their blobs take in `output`, at more than the 55 B measured.
fn spent_growth(db: &Connection) -> io::Result<u64> {
    db.query_row(
        &format!(
            "SELECT coalesce(sum(min(max(rows,0),{})),0) FROM spent",
            spent::MAX_ROWS
        ),
        [],
        |row| row.get::<_, i64>(0),
    )
    .map(|rows| u64::try_from(rows).unwrap_or(0).saturating_mul(80))
    .map_err(sql_error)
}

fn restore_spent(db: &mut Connection) -> io::Result<u64> {
    let tx = db.transaction().map_err(sql_error)?;
    spent::thaw_all(&tx)?;
    tx.commit().map_err(sql_error)?;
    file_size(db)
}

/// Read the pack's page size even when it differs from the staging database.
fn page_size(db: &Connection) -> io::Result<u64> {
    db.pragma_query_value(None, "page_size", |r| r.get::<_, u32>(0))
        .map(u64::from)
        .map_err(sql_error)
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

/// Keep the file-length threshold even on sparse or transparently compressed
/// files. Allocated blocks can lower the acceptable size, never raise it.
fn compact(
    source: &Connection,
    version: i64,
    stamp: &fs::Metadata,
) -> io::Result<Option<(Connection, u64)>> {
    let before = stamp.len().min(stamp.blocks().saturating_mul(512));
    for limit in [shared::MAX_RECORDS, SMALL] {
        let Some(db) = rebuild(source, version, limit)? else {
            break;
        };
        let after = file_size(&db)?;
        if before.saturating_sub(after) < (before / 20).max(16384) {
            break;
        }

        // Some large outputs compress better together than in distinct chunks.
        // Only retry when keeping those raw can change the decision.
        match verify(source, version, &db)? {
            Decision::Use => return Ok(Some((db, after))),
            Decision::Keep => break,
            Decision::RetrySmall => continue,
        }
    }
    Ok(None)
}

fn page_limit(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|e| e.downcast_ref::<rusqlite::Error>())
        .and_then(rusqlite::Error::sqlite_error_code)
        == Some(ErrorCode::DiskFull)
}

/// Avoid filling memory with an incompressible candidate. The page limit
/// applies even while flushing a full window of distinct chunks.
fn rebuild(source: &Connection, version: i64, limit: usize) -> io::Result<Option<Connection>> {
    let mut db = memory()?;
    initialize(&db)?;
    match populate(source, version, &mut db, limit) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(db)),
        Err(e) if page_limit(&e) => Err(over("rebuilt pack exceeds 128 MiB")),
        Err(e) => Err(e),
    }
}

/// Include expired destinations and raw arrivals in previously compacted hours.
fn populate(
    source: &Connection,
    version: i64,
    db: &mut Connection,
    limit: usize,
) -> io::Result<u64> {
    let tx = db.transaction().map_err(sql_error)?;
    let mut chunks = shared::Dictionary::default();
    tx.execute_batch(shared::SCHEMA).map_err(sql_error)?;
    let live = {
        let mut put = tx
            .prepare("INSERT INTO output VALUES (?,?,?,?,?,?,?,?,?)")
            .map_err(sql_error)?;
        batches(source, version, Scan::All, |batch, _| {
            for row in batch {
                let encoded = match &row.records {
                    Some(bytes) if bytes.len() <= limit => chunks.encode(&tx, bytes)?,
                    _ => None,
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

/// The normal candidate can get one more attempt with large rows inline.
enum Decision {
    Use,
    Keep,
    RetrySmall,
}

/// Compare the complete recording and metadata, independently of its CRC.
fn verify(source: &Connection, version: i64, candidate: &Connection) -> io::Result<Decision> {
    let mismatch = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "rewritten pack differs from its source",
        )
    };
    let mut stmt = candidate.prepare(&ordered("1")).map_err(sql_error)?;
    let mut rows = stmt.query([]).map_err(sql_error)?;
    let mut before = Cost::new()?;
    let mut after = Cost::new()?;
    after.content(candidate)?;

    // Only a v2 source needs the original links under the SQLite cursor.
    // For raw packs do all compression after releasing each batch's lock.
    let (scan, mut raw) = if shared::enabled(source)? {
        before.content(source)?;
        (Scan::Measure(&mut before), None)
    } else {
        (Scan::All, Some(&mut before))
    };
    let (mut small, mut large) = (false, false);
    let mut candidate_decoder = shared::Decoder::new()?;
    batches(source, version, scan, |batch, _| {
        for left in batch {
            if let (Some(cost), Some(bytes)) = (&mut raw, &left.records) {
                cost.push(bytes)?;
            }
            let right = rows.next().map_err(sql_error)?.ok_or_else(mismatch)?;
            after.record(right)?;
            if let ValueRef::Blob(blob) = right.get_ref(8).map_err(sql_error)?
                && blob.len() < left.bytes as usize
            {
                if left.bytes as usize > SMALL {
                    large = true;
                } else {
                    small = true;
                }
            }
            if left != Output::read(candidate, right, &mut candidate_decoder)? {
                return Err(mismatch());
            }
        }
        Ok(())
    })?;
    if rows.next().map_err(sql_error)?.is_some() {
        return Err(mismatch());
    }

    // Allow one page of uncertainty for frame boundaries and page rounding.
    if after.finish()? <= before.finish()? + 4096 {
        Ok(Decision::Use)
    } else if small && large {
        Ok(Decision::RetrySmall)
    } else {
        Ok(Decision::Keep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::{insert, tests::records, writer};
    use crate::piped::{Kind, encode_into};

    #[test]
    fn restore_rejects_growth_before_the_first_generation_sample() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("test.sqlite");
        let db = writer(&path).unwrap();
        db.execute_batch(shared::SCHEMA).unwrap();
        let len = fs::metadata(&path).unwrap().len();
        insert(&db, &[1; 16], 1, 0, 1, &records(&"a".repeat(BATCH_BYTES))).unwrap();
        let result = stage_restore(&db, generation(&db).unwrap(), len);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(shared::enabled(&db).unwrap());
    }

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
        let result = batches(
            &source,
            generation(&source).unwrap(),
            Scan::All,
            |batch, _| {
                visited += batch.len();
                writer
                    .execute("DELETE FROM output WHERE cid=0", [])
                    .unwrap();
                Ok(())
            },
        );
        assert_eq!(visited, BATCH_ROWS);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn an_unallocated_tail_is_not_a_saving() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sparse.sqlite");
        let db = writer(&path).unwrap();
        insert(&db, &[1; 16], 1, 0, 1, &records("tiny")).unwrap();
        drop(db);

        // Appending a hole cannot turn a one-page payload into a useful rewrite.
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(1024 * 1024).unwrap();
        assert!(Rewrite::prepare(&path, false, false).unwrap().is_none());
    }

    #[test]
    fn shorter_files_can_compress_worse_and_small_rows_can_still_share() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("test.sqlite");
        let mut db = writer(&path).unwrap();
        let mut state = 42_u64;
        let mut random = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state.to_be_bytes()[0]
        };

        // Neighbouring rows compress together. Small edits throughout each
        // one defeat exact matching and turn separate frames into a loss.
        let base: Vec<_> = (0..16384).map(|_| b'0' + random() % 10).collect();
        let tx = db.transaction().unwrap();
        for cid in 0..32 {
            let mut data = base.clone();
            for part in data.chunks_mut(192) {
                part[0] = random();
                part[1] = random();
            }
            let mut raw = Vec::new();
            encode_into(&mut raw, cid, 0, Kind::Data, &data);
            insert(&tx, &[1; 16], cid, 0, 1, &raw).unwrap();
        }
        tx.commit().unwrap();
        let original = fs::read(&path).unwrap();
        let full = rebuild(&db, generation(&db).unwrap(), shared::MAX_RECORDS)
            .unwrap()
            .unwrap();
        assert!(file_size(&full).unwrap() < original.len() as u64 * 3 / 4);
        for apply in [false, true] {
            assert!(Rewrite::prepare(&path, apply, false).unwrap().is_none());
        }
        assert_eq!(fs::read(&path).unwrap(), original);

        // Adding a second population of small duplicates should allow a
        // mixed pack, preserving the original large records in place.
        let tx = db.transaction().unwrap();
        let small = records(&"short".repeat(200));
        for cid in 32..288 {
            insert(&tx, &[1; 16], cid, 0, 1, &small).unwrap();
        }
        tx.commit().unwrap();
        let preview = Rewrite::prepare(&path, false, false)
            .unwrap()
            .unwrap()
            .sizes();
        let apply = Rewrite::prepare(&path, true, false).unwrap().unwrap();
        assert_eq!(apply.sizes(), preview);
        assert_eq!(apply.commit().unwrap(), preview.1);
        let counts: (i64, i64) = db
            .query_row(
                "SELECT sum(cid<32 AND length(records)=bytes),
                        sum(cid>=32 AND length(records)<bytes) FROM output",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (32, 256));
        assert!(Rewrite::prepare(&path, true, false).unwrap().is_none());
        Rewrite::prepare(&path, true, true)
            .unwrap()
            .unwrap()
            .commit()
            .unwrap();
        assert!(!shared::enabled(&db).unwrap());
    }
}
