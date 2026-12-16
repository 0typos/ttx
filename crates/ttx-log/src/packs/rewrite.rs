//! Prepare and verify a new pack off the writer lock. SQLite's backup API
//! publishes it in place, so already-open readers follow subsequent deletions.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags, params};

use super::{VERSION, initialize, other, recognized, shared};

/// A bounded, verified pack awaiting publication by the daemon's only writer.
pub struct Rewrite {
    path: PathBuf,
    source: Connection,
    stamp: fs::Metadata,
    version: i64,
    candidate: Candidate,
    after: u64,
}

/// Only indirect rows need expansion. Later raw writes can grow the file
/// beyond the snapshot budget without increasing the amount to restore.
enum Candidate {
    Compact(Connection),
    Restore(Vec<Original>),
}

struct Original {
    run: [u8; 16],
    cid: i64,
    slot: u8,
    records: Vec<u8>,
}

impl Rewrite {
    /// Bound the snapshot, dictionary and rollback journal for one job.
    pub const MAX_BYTES: u64 = 64 << 20;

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
                .map_err(other)?;
        source.busy_timeout(Duration::ZERO).map_err(other)?;
        source
            .execute_batch(
                "PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON;",
            )
            .map_err(other)?;
        let version = generation(&source)?;
        if !recognized(&source).map_err(other)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unrecognized output pack",
            ));
        }
        if restore {
            if !shared::enabled(&source)? {
                return Ok(None);
            }
            let (rows, expanded) = originals(&source)?;
            return Ok(Some(Self {
                path: path.to_owned(),
                source,
                version,
                after: stamp.len() + expanded,
                stamp,
                candidate: Candidate::Restore(rows),
            }));
        }
        if stamp.len() > Self::MAX_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "pack exceeds 64 MiB budget",
            ));
        }
        let mut snapshot = memory()?;
        copy(&source, &mut snapshot)?;
        let logical: i64 = snapshot
            .query_row(
                "SELECT coalesce(sum(bytes),0) FROM output WHERE records IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .map_err(other)?;
        let logical = logical as u64;
        if logical == 0 || logical > Self::MAX_BYTES {
            return Ok(None);
        }
        let candidate = rebuild(&snapshot)?;
        let after = file_size(&candidate)?;

        // Leave dense or incompressible packs alone, including on a retry.
        if after > Self::MAX_BYTES
            || stamp.len().saturating_sub(after) < (stamp.len() / 20).max(16384)
        {
            return Ok(None);
        }
        verify(&snapshot, &candidate)?;
        Ok(Some(Self {
            path: path.to_owned(),
            source,
            stamp,
            version,
            candidate: Candidate::Compact(candidate),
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
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "output pack changed",
            ));
        }
        match self.candidate {
            Candidate::Compact(db) => {
                copy(&db, &mut self.source)?;
                Ok(self.after)
            }
            Candidate::Restore(rows) => restore(&mut self.source, rows),
        }
    }
}

/// The entire set of links came from a single bounded rewrite. A later
/// insert is always raw and must not count against this downgrade budget.
fn originals(db: &Connection) -> io::Result<(Vec<Original>, u64)> {
    let mut read = db
        .prepare("SELECT run,cid,slot,bytes,crc,records FROM output WHERE length(records)<>bytes")
        .map_err(other)?;
    let mut rows = read.query([]).map_err(other)?;
    let mut expanded = 0;
    let mut originals = Vec::new();
    while let Some(row) = rows.next().map_err(other)? {
        let records =
            shared::records(db, row)?.ok_or_else(|| io::Error::other("missing linked output"))?;
        expanded += records.len() as u64;
        if expanded > Rewrite::MAX_BYTES {
            return Err(io::Error::other(
                "indirect records exceed the original pack budget",
            ));
        }
        originals.push(Original {
            run: row.get(0).map_err(other)?,
            cid: row.get(1).map_err(other)?,
            slot: row.get(2).map_err(other)?,
            records,
        });
    }
    Ok((originals, expanded))
}

/// Revert the format and all its references together, including for packs
/// which have grown too large to snapshot since the original compaction.
fn restore(db: &mut Connection, rows: Vec<Original>) -> io::Result<u64> {
    let tx = db.transaction().map_err(other)?;
    {
        let mut write = tx
            .prepare("UPDATE output SET records=? WHERE run=? AND cid=? AND slot=?")
            .map_err(other)?;
        for row in rows {
            if write
                .execute(params![row.records, row.run, row.cid, row.slot])
                .map_err(other)?
                != 1
            {
                return Err(io::Error::other("missing destination during restore"));
            }
        }
    }
    tx.execute_batch("DROP TABLE content").map_err(other)?;
    tx.pragma_update(None, "user_version", VERSION)
        .map_err(other)?;
    tx.commit().map_err(other)?;
    file_size(db)
}

fn file_size(db: &Connection) -> io::Result<u64> {
    db.query_row(
        "SELECT page_count*page_size FROM pragma_page_count, pragma_page_size",
        [],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n as u64)
    .map_err(other)
}

/// data_version is meaningful only on the same open connection.
fn generation(db: &Connection) -> io::Result<i64> {
    db.pragma_query_value(None, "data_version", |row| row.get(0))
        .map_err(other)
}

/// Keep even SQLite's temporary sorting and journals off disk.
fn memory() -> io::Result<Connection> {
    let db = Connection::open_in_memory().map_err(other)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA auto_vacuum=FULL; PRAGMA temp_store=MEMORY; PRAGMA max_page_count=65536;").map_err(other)?;
    Ok(db)
}

/// A single step holds the source snapshot only for the copy. Dropping
/// an incomplete backup rolls the destination transaction back.
fn copy(from: &Connection, to: &mut Connection) -> io::Result<()> {
    let copy = Backup::new(from, to).map_err(other)?;
    match copy.step(-1).map_err(other)? {
        StepResult::Done => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "output pack busy",
        )),
    }
}

const ROWS: &str =
    "SELECT run,cid,slot,bytes,ended_ns,crc,seen,kind,records FROM output ORDER BY run,cid,slot";

/// Copy every row, including expired destinations. Raw records may have
/// arrived in a previously compacted hour since its last rewrite.
fn rebuild(source: &Connection) -> io::Result<Connection> {
    let mut db = memory()?;
    initialize(&db)?;
    let tx = db.transaction().map_err(other)?;
    let mut chunks = shared::Dictionary::default();
    tx.execute_batch(shared::SCHEMA).map_err(other)?;
    {
        let mut put = tx
            .prepare("INSERT INTO output VALUES (?,?,?,?,?,?,?,?,?)")
            .map_err(other)?;
        let mut stmt = source.prepare(ROWS).map_err(other)?;
        let mut rows = stmt.query([]).map_err(other)?;
        while let Some(row) = rows.next().map_err(other)? {
            let raw = shared::records(source, row)?;
            let encoded = match &raw {
                Some(bytes) => chunks.encode(bytes)?,
                _ => None,
            };
            let field = |i: usize| row.get::<_, Option<i64>>(i).map_err(other);
            put.execute(params![
                row.get::<_, [u8; 16]>(0).map_err(other)?,
                field(1)?,
                field(2)?,
                field(3)?,
                field(4)?,
                field(5)?,
                field(6)?,
                field(7)?,
                encoded.as_ref().or(raw.as_ref())
            ])
            .map_err(other)?;
        }
    }
    chunks.store(&tx)?;
    tx.commit().map_err(other)?;
    Ok(db)
}

/// Compare the complete recording and metadata, independently of its CRC.
fn verify(source: &Connection, candidate: &Connection) -> io::Result<()> {
    let mut left = source.prepare(ROWS).map_err(other)?;
    let mut right = candidate.prepare(ROWS).map_err(other)?;
    let mut a = left.query([]).map_err(other)?;
    let mut b = right.query([]).map_err(other)?;
    loop {
        match (a.next().map_err(other)?, b.next().map_err(other)?) {
            (None, None) => return Ok(()),
            (Some(x), Some(y))
                if (0..8).all(|i| x.get_ref_unwrap(i) == y.get_ref_unwrap(i))
                    && shared::records(source, x)? == shared::records(candidate, y)? => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "rewritten pack differs from its source",
                ));
            }
        }
    }
}
