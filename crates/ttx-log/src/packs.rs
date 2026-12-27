//! Where what a command wrote lies once its command has ended (P72, P73): a row of its
//! user's pack for the hour in its run's id, `<data>/packs/<uid>/<hours>.sqlite`, hours
//! counted from the Unix epoch. A run's outputs are in the one pack its id names, however
//! late they end.
//!
//! The daemon alone writes a pack, in place, a transaction at a time with a rollback
//! journal; everything else opens it read-only, which makes no side file and so works where
//! the store is mounted read-only. A writer that died mid-transaction leaves a journal a
//! read-only reader cannot roll back: the daemon opens such a pack at start.
//!
//! A row is a destination. Its `records` hold or reconstruct the original loose file
//! ([`crate::piped`]), checked by `crc` when read. Expiry empties `records` and keeps the
//! row (P74), so "expired" still reads apart from "never kept".
//! Once nothing in a pack is live, such rows can lie compressed, a run in one blob (P107).

mod rewrite;
mod shared;
mod spent;
#[cfg(test)]
mod tests_shared;
#[cfg(test)]
mod tests_spent;

pub use rewrite::Rewrite;

use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use rusqlite::{Connection, ErrorCode, OpenFlags, params};
use tempfile::{Builder, TempPath};
use ttx_id::Id;

use crate::piped::{self, Found};

/// The directory of packs under the data root, beside `runs/`: never inside it, where every
/// directory is a run.
pub const DIR: &str = "packs";

/// New packs start raw. Only a [`Rewrite`] creates a shared pack.
const VERSION: i64 = 1;

const SCHEMA: &str = "
create table if not exists output(
  run blob not null,
  cid integer not null,
  slot integer not null,
  -- The records' length, which stays when they expire. Of one that expired as a file, its
  -- marker's length: how a listing of the run spelt it, and still does (P75).
  bytes integer not null,
  -- When it ended: its end record's time, or its file's last write if it had none. Of
  -- one that expired as a file, when it expired.
  ended_ns integer not null,
  crc integer not null,
  -- Every byte it was seen to write and how it ended (an end or a cut), from its end
  -- record; null if it had none. They stay when the records expire.
  seen integer,
  kind integer,
  -- Null once expired.
  records blob,
  primary key (run, cid, slot)
) without rowid;";

/// A destination of a run, as a listing has it: loose or packed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
    pub cid: u64,
    pub slot: u8,
    /// The bytes of its records; of what it held, once expired; of its marker, if it
    /// expired as a file.
    pub bytes: u64,
    /// When it ended, or was last written if it has not, in Unix nanoseconds.
    pub ended_ns: u64,
    pub expired: bool,
}

fn other(error: rusqlite::Error) -> io::Error {
    io::Error::other(error)
}

/// The pack of the run at `run` (`<data>/runs/<uid>/<id>`), and the run's id as its rows
/// have it. None for a directory that is not a run's.
pub fn place(run: &Path) -> Option<(PathBuf, [u8; 16])> {
    // In its one spelling: another would be another run's rows.
    let id = Id::parse_canonical(run.file_name()?.to_str()?)?;
    let uid = run.parent()?;
    let runs = uid.parent()?;
    if runs.file_name()? != "runs" {
        return None;
    }
    let hours = id.unix_millis() / 3_600_000;
    let pack = runs
        .parent()?
        .join(DIR)
        .join(uid.file_name()?)
        .join(format!("{hours:08}.sqlite"));
    Some((pack, id.to_bytes()))
}

/// The exact spelling used by `place`, with at least eight digits.
pub fn hour(name: &str) -> Option<u64> {
    let number = name.strip_suffix(".sqlite")?;
    if number.len() < 8 || (number.len() > 8 && number.starts_with('0')) || number.starts_with('+')
    {
        return None;
    }
    number.parse().ok()
}

/// A run's pack, open for reading.
#[derive(Debug)]
pub struct Pack {
    db: Connection,
    run: [u8; 16],
    decoder: std::cell::RefCell<shared::Decoder>,

    /// The run's rows out of its blob, with the state of the pack they were read in: a run
    /// is asked for one destination at a time.
    spent: std::cell::RefCell<Option<(i64, Vec<spent::Row>)>>,
}

impl Pack {
    /// Open the pack of the run at `run`, if it has one. One that is there and cannot be
    /// opened is an error, never "no pack": a listing that left its rows out would show
    /// the run smaller and older than it is.
    pub fn open(run: &Path) -> io::Result<Option<Pack>> {
        let Some((path, run)) = place(run) else {
            return Ok(None);
        };
        if !path.try_exists()? {
            return Ok(None);
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Connection::open_with_flags(&path, flags).map_err(other)?;
        Ok(Some(Pack {
            db,
            run,
            decoder: std::cell::RefCell::new(shared::Decoder::new()?),
            spent: std::cell::RefCell::default(),
        }))
    }

    /// A destination's row: its records, or that they expired; `Found::None` for no row.
    /// A pack that cannot be read now (its writer died mid-transaction, or it is damaged)
    /// and records that fail their checksum are `Found::Unreadable`.
    pub fn find(&self, cid: u64, slot: u8) -> Found {
        let found = match self.lookup(cid, slot) {
            Ok(Found::None) => self.missed(|| self.lookup(cid, slot), cid, slot),
            found => found,
        };
        found.unwrap_or(Found::Unreadable)
    }

    /// No row, asked again in one snapshot with the run's blob: a row can go from one to
    /// the other between two reads (P107). A row found needs none of this.
    fn missed(
        &self,
        again: impl Fn() -> io::Result<Found>,
        cid: u64,
        slot: u8,
    ) -> io::Result<Found> {
        let snapshot = self.db.unchecked_transaction().map_err(other)?;
        match again()? {
            Found::None if known(&snapshot)? == spent::VERSION => Ok(
                if self.spent(&snapshot, |rows| {
                    rows.binary_search_by_key(&(cid as i64, slot), |row| (row.cid, row.slot))
                        .is_ok()
                })? {
                    Found::Expired
                } else {
                    Found::None
                },
            ),
            found => Ok(found),
        }
    }

    /// Look at the run's rows in its blob, decoded once for each state of the pack.
    fn spent<T>(
        &self,
        snapshot: &Connection,
        look: impl FnOnce(&[spent::Row]) -> T,
    ) -> io::Result<T> {
        let state = snapshot
            .pragma_query_value(None, "data_version", |row| row.get(0))
            .map_err(other)?;
        let mut held = self.spent.borrow_mut();
        let rows = match held.take() {
            Some((then, rows)) if then == state => rows,
            _ => spent::of(snapshot, &self.run)?,
        };
        Ok(look(&held.insert((state, rows)).1))
    }

    /// Hold the row cursor through every chunk lookup.
    fn lookup(&self, cid: u64, slot: u8) -> io::Result<Found> {
        let mut query = self
            .db
            .prepare_cached(
                "SELECT records, crc, bytes FROM output WHERE run=? AND cid=? AND slot=?",
            )
            .map_err(other)?;
        let mut rows = query
            .query(params![self.run, cid as i64, slot])
            .map_err(other)?;
        let Some(row) = rows.next().map_err(other)? else {
            return Ok(Found::None);
        };
        let mut decoder = self.decoder.borrow_mut();
        Ok(match shared::records(&self.db, row, &mut decoder)? {
            Some(bytes) => Found::Piped(piped::decode(&bytes)),
            None => Found::Expired,
        })
    }

    /// Capture only needs to know whether to protect an existing destination.
    /// A busy or damaged pack must be treated as possibly containing it.
    pub fn may_contain(&self, cid: u64, slot: u8) -> bool {
        // Whether there is a row, never what it holds.
        let row = || {
            self.db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM output WHERE run=? AND cid=? AND slot=?)",
                    params![self.run, cid as i64, slot],
                    |row| row.get(0),
                )
                .map(|there| if there { Found::Expired } else { Found::None })
                .map_err(other)
        };
        self.db
            .busy_timeout(Duration::ZERO)
            .map_err(other)
            .and_then(|()| self.missed(row, cid, slot))
            .map_or(true, |found| !matches!(found, Found::None))
    }

    /// Whether this run has any rows, including expired output. Check one
    /// run without walking a shared pack or loading destination contents.
    /// This optional probe must defer to a busy writer, so it consumes its
    /// own connection and leaves the regular readers' timeout unchanged.
    pub fn has_rows_now(self) -> io::Result<bool> {
        self.db
            .busy_timeout(std::time::Duration::ZERO)
            .map_err(other)?;
        let snapshot = self.db.unchecked_transaction().map_err(other)?;
        let version = known(&snapshot)?;
        let rows: bool = snapshot
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM output WHERE run = ?1)",
                params![self.run],
                |row| row.get(0),
            )
            .map_err(other)?;
        Ok(rows || (version == spent::VERSION && spent::holds(&snapshot, &self.run)?))
    }

    /// The run's packed destinations.
    pub fn list(&self) -> io::Result<Vec<Output>> {
        let snapshot = self.db.unchecked_transaction().map_err(other)?;
        if known(&snapshot)? == spent::VERSION {
            let spent: Vec<Output> = self.spent(&snapshot, |rows| {
                rows.iter()
                    .map(|row| Output {
                        cid: row.cid as u64,
                        slot: row.slot,
                        bytes: row.bytes as u64,
                        ended_ns: row.ended_ns as u64,
                        expired: true,
                    })
                    .collect()
            })?;
            if !spent.is_empty() {
                return Ok(spent);
            }
        }
        let mut rows = snapshot
            .prepare(
                "select cid, slot, bytes, ended_ns, records is null from output where run = ?1",
            )
            .map_err(other)?;
        rows.query_map(params![self.run], |row| {
            Ok(Output {
                cid: row.get::<_, i64>(0)? as u64,
                slot: row.get(1)?,
                bytes: row.get::<_, i64>(2)? as u64,
                ended_ns: row.get::<_, i64>(3)? as u64,
                expired: row.get(4)?,
            })
        })
        .map_err(other)?
        .collect::<Result<_, _>>()
        .map_err(other)
    }
}

/// The pack's form, or an error for one this build does not know: its rows may lie where
/// nothing here looks, which is not to be taken for there being none.
fn known(db: &Connection) -> io::Result<i64> {
    let version = db
        .prepare_cached("PRAGMA user_version")
        .and_then(|mut query| query.query_row([], |row| row.get(0)))
        .map_err(other)?;
    if !(0..=spent::VERSION).contains(&version) {
        return Err(io::Error::other(format!(
            "unrecognized output pack (version {version})"
        )));
    }
    Ok(version)
}

/// Destinations visible only in the pack. A loose file or its expiry
/// marker takes precedence over the row, just as it does during replay.
pub fn packed(run: &Path) -> io::Result<Vec<Output>> {
    let Some(pack) = Pack::open(run)? else {
        return Ok(Vec::new());
    };
    let mut rows = pack.list()?;
    if rows.is_empty() {
        return Ok(rows);
    }

    // Large packs usually share a directory with very few loose files.
    // Bound both the scan and its set by the number of packed rows.
    let mut files = std::collections::HashSet::new();
    for (i, entry) in fs::read_dir(run)?.enumerate() {
        if i >= rows.len() * 4 {
            let mut packed = Vec::with_capacity(rows.len());
            for row in rows {
                let file = piped::path(run, row.cid, row.slot);
                if !file.try_exists()? && !crate::tombstone::expired_marker(&file).try_exists()? {
                    packed.push(row);
                }
            }
            return Ok(packed);
        }
        if let Some((cid, slot, _)) = loose(&entry?.file_name()) {
            files.insert((cid, slot));
        }
    }
    if !files.is_empty() {
        rows.retain(|row| !files.contains(&(row.cid, row.slot)));
    }
    Ok(rows)
}

impl Output {
    /// The name its file had, or its expiry marker's: how a listing spells it.
    pub fn name(&self) -> String {
        let ext = if self.expired { "expired" } else { piped::EXT };
        format!("{}-{}.{ext}", self.cid, self.slot)
    }
}

/// A bare filename has the current directory as its parent.
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Build an empty pack outside the namespace readers walk. A crash here can
/// leave only an unpublished skeleton, never output or a recovery journal.
fn stage_pack(dir: &Path) -> io::Result<TempPath> {
    let packs = parent_dir(dir);
    if packs.ends_with(DIR) && !crate::tombstone::no_links(parent_dir(packs), dir) {
        return Err(io::Error::other("linked output pack directory"));
    }
    fs::create_dir_all(dir)?;

    // First use can create both packs/ and packs/<uid>/. Persist both names
    // before publication, including directories left by an interrupted try.
    if packs.ends_with(DIR) {
        File::open(packs)?.sync_all()?;
        File::open(parent_dir(packs))?.sync_all()?;
    }
    let temp = Builder::new()
        .prefix(".pack-init-")
        .permissions(Permissions::from_mode(0o644))
        .tempfile_in(dir)?
        .into_temp_path();
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = Connection::open_with_flags(&temp, flags).map_err(other)?;
    db.execute_batch("PRAGMA journal_mode=MEMORY; PRAGMA auto_vacuum=FULL;")
        .map_err(other)?;
    initialize(&db)?;
    db.close().map_err(|(_, e)| other(e))?;
    File::open(&temp)?.sync_all()?;
    Ok(temp)
}

/// Also finish a version-zero pack left by an older writer.
fn initialize(db: &Connection) -> io::Result<()> {
    db.execute_batch(&format!(
        "BEGIN IMMEDIATE; {SCHEMA} PRAGMA user_version={VERSION}; COMMIT;"
    ))
    .map_err(other)
}

/// Older writers could stop before creating the table or between its
/// creation and setting user_version. Reject all other version-zero files.
fn checked_version(db: &Connection) -> io::Result<i64> {
    let version = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(other)?;
    if version == 0 {
        let empty: bool = db
            .query_row("SELECT NOT EXISTS (SELECT 1 FROM sqlite_schema)", [], |r| {
                r.get(0)
            })
            .map_err(other)?;
        if !empty && !recognized_with_raw_version(db, 0).map_err(other)? {
            return Err(io::Error::other("unrecognized version-zero database"));
        }
    }
    Ok(version)
}

/// A concurrent creator may already have committed rows. Never replace its file.
fn publish_pack(temp: TempPath, path: &Path) -> io::Result<()> {
    match temp.persist_noclobber(path) {
        Ok(()) => {}
        Err(e) if e.error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.error),
    }
    File::open(parent_dir(path))?.sync_all()
}

/// A rollback journal belongs to exactly one database. Never open a
/// link for recovery or pair an orphan journal with a new database.
fn regular(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.nlink() == 1 => Ok(true),
        Ok(_) => Err(io::Error::other(format!(
            "expected a regular file with a single link: {}",
            path.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn writable(path: &Path, create: bool) -> io::Result<Connection> {
    let mut journal = path.as_os_str().to_owned();
    journal.push("-journal");
    let has_journal = regular(Path::new(&journal))?;
    if !regular(path)? {
        if has_journal || !create {
            return Err(io::Error::other(format!(
                "missing output pack for journal: {}",
                path.display()
            )));
        }
        publish_pack(stage_pack(parent_dir(path))?, path)?;
    }

    // Even if the published file disappears, never expose a schema-less pack.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    Connection::open_with_flags(path, flags).map_err(other)
}

fn configure_writer(db: &Connection) -> io::Result<()> {
    // FULL returns whole free pages after expiry. Setting it again commits
    // a header write even when no row changes.
    // That also invalidates retention's count of a previously quiet pack.
    let mode: i64 = db
        .pragma_query_value(None, "auto_vacuum", |row| row.get(0))
        .map_err(other)?;
    if mode != 1 {
        db.execute_batch("PRAGMA auto_vacuum=FULL").map_err(other)?;
    }

    // `extra` syncs the directory when the journal goes, so a row that was committed is
    // not rolled back after a power loss: its loose file is taken away on that word. The
    // bytes of a removed row leave the file with it.
    db.execute_batch(
        "pragma journal_mode = delete; pragma synchronous = extra; \
         pragma secure_delete = on;",
    )
    .map_err(other)
}

/// Open the pack at `path` for writing, making it and its directory if need be. The
/// daemon's alone to call. Opening rolls back what a writer cut short left.
pub fn writer(path: &Path) -> io::Result<Connection> {
    let db = writable(path, true)?;
    let version = checked_version(&db)?;
    configure_writer(&db)?;
    match version {
        0 => initialize(&db)?,
        VERSION => {}
        shared::VERSION | spent::VERSION if recognized(&db).map_err(other)? => {}
        _ => {
            return Err(io::Error::other(format!(
                "{}: unrecognized output pack (version {version})",
                path.display()
            )));
        }
    }
    Ok(db)
}

/// Whether the pack at `path` is in the shared form a [`Rewrite`] leaves. Asked through
/// SQLite: a file of ours opened and closed beside it would drop this process's locks.
pub fn compacted(path: &Path) -> io::Result<bool> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = Connection::open_with_flags(path, flags).map_err(maintenance_error)?;
    db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .map(|version| version == shared::VERSION)
        .map_err(maintenance_error)
}

/// Take from its pack what the run at `run` has there: of its command `cid`, or all of it
/// for none. The bytes leave the file with the rows. A run with no pack has nothing there.
/// The daemon's alone to call, under the lock its deletions take.
pub fn remove(run: &Path, cid: Option<u64>) -> io::Result<()> {
    let Some((path, id)) = place(run) else {
        return Ok(());
    };
    if !path.try_exists()? {
        return Ok(());
    }
    let db = writer(&path)?;
    let tx = db.unchecked_transaction().map_err(other)?;
    let cid = cid.map(|n| n as i64);
    if spent::enabled(&tx)? {
        match cid {
            None => spent::forget(&tx, &id)?,

            // One that is not there writes nothing.
            Some(cid) if spent::of(&tx, &id)?.iter().any(|row| row.cid == cid) => {
                spent::thaw(&tx, &id)?;
            }
            Some(_) => {}
        }
    }
    let (predicate, keys) = match &cid {
        Some(_) => ("run=? AND cid=?", params![id, cid]),
        None => ("run=?", params![id]),
    };
    if shared::enabled(&tx)? {
        shared::release(&tx, predicate, keys)?;
    }
    tx.execute(&format!("DELETE FROM output WHERE {predicate}"), keys)
        .map_err(other)?;
    tx.commit().map_err(other)
}

/// Which of the runs `ids` still hold something unexpired in the pack at `pack`, asked of
/// each run's own rows. A pack that is not there holds nothing; one that cannot be read is
/// an error, so nothing is taken on its silence.
pub fn unexpired(pack: &Path, ids: &[[u8; 16]]) -> io::Result<Vec<[u8; 16]>> {
    if !regular(pack)? {
        return Ok(Vec::new());
    }
    let db = reader(pack)?;
    let mut holds = db
        .prepare("select exists(select 1 from output where run = ?1 and records is not null)")
        .map_err(other)?;
    let mut live = Vec::new();
    for id in ids {
        if holds
            .query_row(params![id], |row| row.get(0))
            .map_err(other)?
        {
            live.push(*id);
        }
    }
    Ok(live)
}

/// Take from the pack at `pack` every row of the runs `ids`, in one transaction, and then
/// the pack itself where no run has a row left in it (P94: runs that expired whole).
/// Whether the pack went. A pack that is not there is done. The daemon's alone to call,
/// under the lock its deletions take.
pub fn retire(pack: &Path, ids: &[[u8; 16]]) -> io::Result<bool> {
    if !pack.try_exists()? {
        return Ok(false);
    }
    let db = writer(pack)?;
    let tx = db.unchecked_transaction().map_err(other)?;
    let shared = shared::enabled(&tx)?;
    let spent = spent::enabled(&tx)?;
    for id in ids {
        if spent {
            spent::forget(&tx, id)?;
        }
        if shared {
            shared::release(&tx, "run=?", params![id])?;
        }
        tx.execute("DELETE FROM output WHERE run=?", params![id])
            .map_err(other)?;
    }
    let empty = |table: &str| {
        tx.query_row(
            &format!("SELECT NOT EXISTS(SELECT 1 FROM {table})"),
            [],
            |row| row.get::<_, bool>(0),
        )
        .map_err(other)
    };
    let empty = empty("output")? && (!spent || empty("spent")?);
    tx.commit().map_err(other)?;
    drop(db);
    if empty {
        fs::remove_file(pack)?;
        File::open(parent_dir(pack))?.sync_all()?;
    }
    Ok(empty)
}

/// Open the pack at `pack` to count what it holds, read-only. One [`writer`] would refuse
/// is an error: nothing of it could be expired.
fn reader(pack: &Path) -> io::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let db = Connection::open_with_flags(pack, flags).map_err(other)?;
    let version: i64 = db
        .query_row("pragma user_version", [], |row| row.get(0))
        .map_err(other)?;
    let later = matches!(version, shared::VERSION | spent::VERSION);
    if version != VERSION && !(later && recognized(&db).map_err(other)?) {
        return Err(io::Error::other(format!(
            "{}: unrecognized output pack (version {version})",
            pack.display()
        )));
    }
    Ok(db)
}

/// What each run holds in the pack at `pack` and has not expired: its id, the bytes of its
/// records, and when the last of them ended. Read-only, as [`Pack::open`].
// shortcut: reads the pack's every row, small records and all; an index over the live
// rows if a pack that is being written to is slow to count each minute.
pub fn live(pack: &Path) -> io::Result<Vec<(Id, u64, u64)>> {
    let db = reader(pack)?;
    let mut rows = db
        .prepare(
            "select run, sum(bytes), max(ended_ns) from output where records is not null \
             group by run",
        )
        .map_err(other)?;
    rows.query_map([], |row| {
        Ok((
            Id::from_bytes(row.get(0)?),
            row.get::<_, i64>(1)? as u64,
            row.get::<_, i64>(2)? as u64,
        ))
    })
    .map_err(other)?
    .collect::<Result<_, _>>()
    .map_err(other)
}

/// Count visible rows in mixed runs under the daemon's pack writer lock.
/// Reuse one connection within a pass, never a count or a read transaction.
#[derive(Default)]
pub struct LiveCounts(Option<(PathBuf, Connection)>);

impl LiveCounts {
    /// The unexpired bytes and latest end time, or none if nothing
    /// remains once loose files and expiry markers take precedence.
    pub fn excluding(
        &mut self,
        run: &Path,
        loose: &std::collections::HashSet<(u64, u8)>,
    ) -> io::Result<Option<(u64, u64)>> {
        let Some((path, id)) = place(run) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid run"));
        };
        if self.0.as_ref().is_none_or(|(old, _)| *old != path) {
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW;
            let db = Connection::open_with_flags(&path, flags).map_err(other)?;
            db.busy_timeout(Duration::ZERO).map_err(other)?;
            self.0 = Some((path, db));
        }
        let (_, db) = self.0.as_ref().expect("opened above");
        let mut query = db.prepare_cached(
            "SELECT cid, slot, bytes, ended_ns FROM output WHERE run=?1 AND records IS NOT NULL",
        ).map_err(other)?;
        let mut rows = query.query(params![id]).map_err(other)?;
        let mut count = None;
        while let Some(row) = rows.next().map_err(other)? {
            let cid = row.get::<_, i64>(0).map_err(other)? as u64;
            if !loose.contains(&(cid, row.get(1).map_err(other)?)) {
                let (bytes, last) = count.get_or_insert((0u64, 0u64));
                let len = u64::try_from(row.get::<_, i64>(2).map_err(other)?)
                    .map_err(|_| io::Error::other("negative packed output byte count"))?;
                *bytes = bytes
                    .checked_add(len)
                    .ok_or_else(|| io::Error::other("packed output byte count overflow"))?;
                *last = (*last).max(row.get::<_, i64>(3).map_err(other)? as u64);
            }
        }
        Ok(count)
    }
}

/// Avoid rewriting tiny packs and bound the work of one VACUUM under the writer lock.
pub const COMPACT_BYTES: std::ops::RangeInclusive<u64> = 1_048_576..=16_777_216;

/// Reclaim space inside pages of a fully expired pack under the daemon's writer lock.
/// Returns true only for a rewrite. A competing reader can defer it with WouldBlock.
pub fn compact_expired(path: &Path) -> io::Result<bool> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.nlink() != 1 || !COMPACT_BYTES.contains(&meta.len()) {
        return Ok(false);
    }
    compact(path, meta.len()).map_err(maintenance_error)
}

/// A busy pack is safe to retry during either form of maintenance.
fn maintenance_error(e: rusqlite::Error) -> io::Error {
    match e.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
            io::Error::new(io::ErrorKind::WouldBlock, e)
        }
        _ => other(e),
    }
}

/// Reject unrelated files and extra schema objects before any maintenance.
fn recognized(db: &Connection) -> rusqlite::Result<bool> {
    recognized_with_raw_version(db, VERSION)
}

fn recognized_with_raw_version(db: &Connection, raw: i64) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT (SELECT journal_mode FROM pragma_journal_mode)='delete'
          AND EXISTS (SELECT 1 FROM pragma_table_list WHERE schema='main' AND name='output' AND type='table' AND wr=1 AND ncol=9)
          AND (SELECT group_concat(name||pk,',' ORDER BY cid) FROM pragma_table_xinfo('output'))
              ='run1,cid2,slot3,bytes0,ended_ns0,crc0,seen0,kind0,records0'
          AND CASE (SELECT user_version FROM pragma_user_version)
            WHEN ?1 THEN (SELECT count(*) FROM sqlite_schema)=1
            WHEN ?2 THEN (SELECT count(*) FROM sqlite_schema)=2
              AND EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='content')
              AND (SELECT group_concat(name||pk,',' ORDER BY cid) FROM pragma_table_xinfo('content'))
                  ='id1,refs0,bytes0,data0,inverse0'
            WHEN ?3 THEN (SELECT count(*) FROM sqlite_schema)=3
              AND EXISTS(SELECT 1 FROM sqlite_schema WHERE name='sqlite_autoindex_spent_1' AND tbl_name='spent')
              AND (SELECT group_concat(name||pk,',' ORDER BY cid) FROM pragma_table_xinfo('spent'))
                  ='run1,rows0,data0'
            ELSE 0 END",
        [raw, shared::VERSION, spent::VERSION],
        |r| r.get(0),
    )
}

/// FULL auto-vacuum returns free pages. Expiry leaves a short row on each
/// partially occupied page, so those pages can only be reclaimed by repacking.
fn compact(path: &Path, bytes: u64) -> rusqlite::Result<bool> {
    // Unlike writer(), never create or initialize a file for maintenance.
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);
    let db = Connection::open_with_flags(path, flags)?;
    db.busy_timeout(Duration::ZERO)?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
         PRAGMA synchronous=EXTRA; PRAGMA secure_delete=ON;",
    )?;
    // In version 3 most rows are in blobs, which this neither counts nor carries over.
    let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version == spent::VERSION || !recognized(&db)? {
        return Ok(false);
    }

    // Recheck the cached count before rewriting. Dense expiry rows measured
    // about 55 B each, well below the 128 B threshold even with page overhead.
    let sparse: bool = db.query_row(
        "SELECT NOT EXISTS (SELECT 1 FROM output WHERE records IS NOT NULL)
            AND (SELECT count(*) FROM output) * 128 < ?1",
        [bytes as i64],
        |row| row.get(0),
    )?;
    if sparse {
        db.execute_batch("VACUUM")?;
    }
    Ok(sparse)
}

/// Expire what the run at `run` has in its pack (P74): the records go, the rows stay to say
/// so. The daemon's alone to call, under the lock its deletions take.
// shortcut: a transaction, and its syncs, for each run; expire a pack's runs in one if a
// cap that takes many runs at once holds the lock too long.
pub fn expire(run: &Path) -> io::Result<()> {
    let Some((path, id)) = place(run) else {
        return Ok(());
    };
    if !path.try_exists()? {
        return Ok(());
    }
    let db = writer(&path)?;
    let tx = db.unchecked_transaction().map_err(other)?;
    if shared::enabled(&tx)? {
        shared::release(&tx, "run=?", params![id])?;
    }
    tx.execute(
        "update output set records = null where run = ?1 and records is not null",
        params![id],
    )
    .map_err(other)?;
    tx.commit().map_err(other)
}

/// Brings the packs level with the ledgers of removals: what each line names is taken
/// from its pack. Every line at the first pass, so that pass finishes what a crash cut
/// short between a ledger's line and its pack; after it, the lines that are new, which
/// take what was removed where only the ledger was written (a rule's dropping of an output
/// already packed, the sweep of deleted runs). Taking what is not there costs a lookup.
#[derive(Default)]
pub struct Levelling {
    follower: crate::removals::Follower,
    /// What could not be taken, to be asked again: the run and its command, if one.
    owed: Vec<(PathBuf, Option<u64>)>,
}

impl Levelling {
    /// One pass over the ledgers under `data`. The first error is returned once the pass
    /// is done; what it left is asked again at the next.
    // shortcut: a pack is opened once for each line that names a run of its hour; group
    // the lines by pack if a start with a long ledger is slow.
    pub fn pass(&mut self, data: &Path) -> io::Result<()> {
        let mut failure = None;
        let mut asked = std::mem::take(&mut self.owed);
        match std::fs::read_dir(data.join("runs")) {
            Ok(users) => {
                for user in users {
                    let user = match user {
                        Ok(user) => user.path(),
                        Err(e) => {
                            failure.get_or_insert(e);
                            continue;
                        }
                    };
                    let removals = match self.follower.news_synced(&user) {
                        Ok(removals) => removals,
                        Err(e) => {
                            failure.get_or_insert(e);
                            continue;
                        }
                    };
                    for removal in removals {
                        let whole = removal.whole();
                        if whole || removal.cid != 0 {
                            asked.push((user.join(&removal.name), (!whole).then_some(removal.cid)));
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => failure = Some(e),
        }
        for (run, cid) in asked {
            if let Err(e) = remove(&run, cid) {
                failure.get_or_insert(e);
                self.owed.push((run, cid));
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// A failure at one name must not prevent recovery of other hours or users.
fn visit(dir: &Path, mut each: impl FnMut(fs::DirEntry) -> io::Result<()>) -> io::Result<()> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::other(format!(
            "expected a pack directory: {}",
            dir.display()
        )));
    }
    let mut failure = None;
    for entry in fs::read_dir(dir)? {
        if let Err(e) = entry.and_then(&mut each) {
            failure.get_or_insert(e);
        }
    }
    failure.map_or(Ok(()), Err)
}

/// Walk canonical hourly files only, reporting a listing or callback
/// failure after visiting all readable siblings. The suffix selects
/// databases or rollback journals without opening any other files.
fn visit_hours(
    data: &Path,
    suffix: &str,
    mut each: impl FnMut(&str, u64, PathBuf) -> io::Result<()>,
) -> io::Result<()> {
    let root = data.join(DIR);
    if matches!(fs::symlink_metadata(&root), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    visit(&root, |user| {
        let uid = user.file_name();
        let Some(uid) = uid
            .to_str()
            .filter(|s| s.parse::<u32>().is_ok_and(|n| n.to_string() == *s))
        else {
            return Ok(());
        };
        let dir = user.path();
        visit(&dir, |entry| {
            let file = entry.file_name();
            let Some(name) = file.to_str().and_then(|s| s.strip_suffix(suffix)) else {
                return Ok(());
            };
            let Some(hour) = hour(name) else {
                return Ok(());
            };
            each(uid, hour, dir.join(name))
        })
    })
}

/// Run maintenance on each pack with its owner's directory name and hour.
pub fn visit_packs(
    data: &Path,
    each: impl FnMut(&str, u64, PathBuf) -> io::Result<()>,
) -> io::Result<()> {
    visit_hours(data, "", each)
}

/// Open only existing hourly packs with rollback journals. The first
/// database read rolls back a hot journal before read-only clients start.
pub fn recover(data: &Path) -> io::Result<()> {
    visit_hours(data, "-journal", |_, _, path| {
        let db = writable(&path, false)?;
        db.busy_timeout(Duration::ZERO).map_err(other)?;
        db.execute_batch("PRAGMA trusted_schema=OFF")
            .map_err(other)?;
        if checked_version(&db)? == 0 {
            configure_writer(&db)?;
            return initialize(&db);
        }
        if !recognized(&db).map_err(other)? {
            return Err(io::Error::other(format!(
                "unrecognized output pack: {}",
                path.display()
            )));
        }
        Ok(())
    })
}

/// How much goes into a pack in one transaction, in destinations and in bytes: what is
/// held in memory, and how long a reader of that pack is kept waiting at the commit.
#[cfg(not(test))]
const BATCH: usize = 1000;
#[cfg(test)]
const BATCH: usize = 2;
const BATCH_BYTES: usize = 8 << 20;

/// The command and slot named by a loose output file or expiry marker.
pub fn loose_destination(path: &Path) -> Option<(u64, u8)> {
    let (cid, slot, _) = loose(path.file_name()?)?;
    Some((cid, slot))
}

/// A destination by the name of its file, `<cid>-<slot>.out`, or of the marker left where
/// that expired, `<cid>-<slot>.expired` (a segment's marker has its id for a name, and is
/// none): the destination, and whether it is the marker.
fn loose(name: &std::ffi::OsStr) -> Option<(u64, u8, bool)> {
    let (stem, ext) = name.to_str()?.rsplit_once('.')?;
    let marker = match ext {
        "expired" => true,
        piped::EXT => false,
        _ => return None,
    };
    let (cid, slot) = stem.split_once('-')?;
    if [cid, slot]
        .iter()
        .any(|s| s.starts_with('+') || (s.len() > 1 && s.starts_with('0')))
    {
        return None;
    }
    Some((cid.parse().ok()?, slot.parse().ok()?, marker))
}

/// Moves what commands wrote, and have ended, from their files into their runs' packs (P72).
/// Runs of the same hour, given one after another, share its pack's transactions (P148): each
/// costs the disk several syncs, however little is in it.
///
/// A row is written and synced, and then its file taken away, so a reader finds one or both
/// and never neither. A file with no end yet stays: its command may still write, or it is
/// damaged, and it is retention's as before. The marker of one that expired as a file goes the
/// same way, to a row with no records, which says what the marker said (P74). Nothing of a run
/// that was deleted, or of a command the ledger of removals names, is moved.
///
/// The daemon's alone, for no longer than it holds the lock its deletions take.
// A file left without an end is never packed. The next daemon gives one to what a crash left,
// but for a file that is damaged.
pub struct Packer<'a> {
    /// When to stop looking for more.
    until: Instant,

    /// Rows that should have gone and did not (see [`take_file`]).
    owed: &'a mut Levelling,

    open: Option<Open>,
    moved: usize,

    /// The first failure, for the daemon to say.
    failed: Option<String>,
}

/// The pack being written, with what has been read for it and is not in it yet.
struct Open {
    path: PathBuf,
    db: Connection,
    waiting: Vec<OfRun>,

    /// How many destinations and bytes wait.
    count: usize,
    held: usize,
}

/// What waits of one run.
struct OfRun {
    run: PathBuf,
    id: [u8; 16],
    loose: Vec<Loose>,
}

/// One destination, as it was read from the run's directory.
struct Loose {
    cid: u64,
    slot: u8,
    what: What,
}

enum What {
    Ended(piped::EndMeta, Vec<u8>),

    /// The marker of one that expired, with its length and when that was.
    Expired(fs::Metadata),
}

impl<'a> Packer<'a> {
    pub fn new(until: Instant, owed: &'a mut Levelling) -> Self {
        Self {
            until,
            owed,
            open: None,
            moved: 0,
            failed: None,
        }
    }

    /// Take what has ended of the run at `run`. It is in the pack, and its files gone, at the
    /// latest once this packer has [finished](Self::finish).
    pub fn add(&mut self, run: &Path) {
        match self.read(run) {
            // A run can disappear between passes.
            Err(e) if e.kind() == io::ErrorKind::NotFound && !run.exists() => {}
            Err(e) => self.fail(run, &e),
            Ok(()) => {}
        }
    }

    /// Write what still waits. How many destinations went, and the first failure.
    pub fn finish(mut self) -> (usize, Option<String>) {
        self.flush();
        (self.moved, self.failed)
    }

    fn read(&mut self, run: &Path) -> io::Result<()> {
        let Some((path, id)) = place(run) else {
            return Ok(());
        };
        // Deleted, by its directory or by the ledger.
        if crate::tombstone::is_tombstoned(run) {
            return Ok(());
        }
        let removed = crate::removals::removed_commands(run);
        let mut found: Vec<_> = fs::read_dir(run)?
            .flatten()
            .filter_map(|entry| loose(&entry.file_name()))
            .filter(|(cid, ..)| !removed.contains_key(cid))
            .collect();

        // The markers last.
        found.sort_unstable_by_key(|&(cid, slot, marker)| (marker, cid, slot));
        for (cid, slot, marker) in found {
            if Instant::now() >= self.until {
                break;
            }
            let file = piped::path(run, cid, slot);
            let what = if marker {
                let marker = crate::tombstone::expired_marker(&file);

                // One whose file is still there (retention was cut short between the two)
                // waits for the file.
                match fs::symlink_metadata(&marker) {
                    Ok(meta) if meta.is_file() && !file.exists() => What::Expired(meta),
                    _ => continue,
                }
            } else {
                // By its last record alone: most of what is not to be packed is never read
                // whole.
                if !piped::may_be_finished(&file) {
                    continue;
                }

                // Before any is read: a pack that cannot be written costs its run nothing more.
                self.open(&path)?;

                // Whole, as it was read: one with its end changes no more.
                let Ok(records) = fs::read(&file) else {
                    continue;
                };
                let Some(end) = piped::end_record(&records) else {
                    continue;
                };
                What::Ended(end, records)
            };
            let open = self.open(&path)?;
            open.wait(run, id, Loose { cid, slot, what });
            if open.count >= BATCH || open.held >= BATCH_BYTES {
                self.flush();
            }
        }
        Ok(())
    }

    /// The pack at `path`, open for writing. What waited for another is written first.
    fn open(&mut self, path: &Path) -> io::Result<&mut Open> {
        if self.open.as_ref().is_some_and(|open| open.path != path) {
            self.flush();
            self.open = None;
        }
        match &mut self.open {
            Some(open) => Ok(open),
            none => Ok(none.insert(Open {
                path: path.to_owned(),
                db: writer(path)?,
                waiting: Vec::new(),
                count: 0,
                held: 0,
            })),
        }
    }

    /// Write what waits, and keep the pack open for more.
    fn flush(&mut self) {
        if let Some(mut open) = self.open.take() {
            (open.count, open.held) = (0, 0);
            let waiting = std::mem::take(&mut open.waiting);
            self.write(&open, &waiting);
            self.open = Some(open);
        }
    }

    /// Write `runs` in one transaction. If that fails with several in it, each is tried alone:
    /// one whose rows are damaged keeps no other's output out of the pack.
    fn write(&mut self, open: &Open, runs: &[OfRun]) {
        match (commit(&open.db, runs), runs) {
            (Ok(()), _) => self.take(&open.db, runs),
            (Err(e), [of]) => self.fail(&of.run, &e),
            (Err(e), several) => {
                for of in several.chunks(1) {
                    if Instant::now() >= self.until {
                        return self.fail(&open.path, &e);
                    }
                    self.write(open, of);
                }
            }
        }
    }

    /// Take away the files whose rows are written.
    fn take(&mut self, db: &Connection, written: &[OfRun]) {
        for of in written {
            for loose in &of.loose {
                match take_file(db, of, loose, self.owed) {
                    Ok(true) => self.moved += 1,
                    Ok(false) => {}
                    Err(e) => self.fail(&of.run, &e),
                }
            }
        }
    }

    fn fail(&mut self, at: &Path, e: &io::Error) {
        self.failed
            .get_or_insert_with(|| format!("pack {}: {e}", at.display()));
    }
}

impl Open {
    fn wait(&mut self, run: &Path, id: [u8; 16], loose: Loose) {
        self.count += 1;
        if let What::Ended(_, records) = &loose.what {
            self.held += records.len();
        }
        match self.waiting.last_mut() {
            Some(of) if of.id == id => of.loose.push(loose),
            _ => self.waiting.push(OfRun {
                run: run.to_owned(),
                id,
                loose: vec![loose],
            }),
        }
    }
}

/// Write the rows of `runs`, all or none, and sync them.
fn commit(db: &Connection, runs: &[OfRun]) -> io::Result<()> {
    if runs.is_empty() {
        return Ok(());
    }
    let rows = db.unchecked_transaction().map_err(other)?;

    // Most batches are in a current, raw-only pack. One version read
    // per batch keeps a second primary-key lookup off that path.
    let shared = shared::enabled(&rows)?;
    for of in runs {
        spent::thaw(&rows, &of.id)?;
        for loose in &of.loose {
            if shared {
                shared::release(
                    &rows,
                    "run=? AND cid=? AND slot=?",
                    params![of.id, loose.cid as i64, loose.slot],
                )?;
            }
            loose.write(&rows, &of.id)?;
        }
    }
    rows.commit().map_err(other)
}

impl Loose {
    fn write(&self, db: &Connection, run: &[u8; 16]) -> io::Result<()> {
        match &self.what {
            What::Ended(end, records) => {
                let at = end.ts_unix_ns;
                write_raw(db, run, self.cid, self.slot, at, Some(*end), records)
            }
            What::Expired(marker) => write_expired(db, run, self.cid, self.slot, marker),
        }
    }
}

/// Write the row that says what the marker of an expired destination says. A row already there,
/// of one packed before it expired as a file, keeps its length and loses its records.
fn write_expired(
    db: &Connection,
    run: &[u8; 16],
    cid: u64,
    slot: u8,
    marker: &fs::Metadata,
) -> io::Result<()> {
    // When it expired: when it ended is not kept.
    let at = marker
        .modified()
        .ok()
        .and_then(|at| at.duration_since(UNIX_EPOCH).ok());
    db.prepare_cached(
        "insert into output (run, cid, slot, bytes, ended_ns, crc, records)
         values (?1, ?2, ?3, ?4, ?5, 0, null)
         on conflict (run, cid, slot) do update set records = null",
    )
    .map_err(other)?
    .execute(params![
        run,
        cid as i64,
        slot,
        marker.len() as i64,
        at.map_or(0, |at| at.as_nanos() as i64)
    ])
    .map(|_| ())
    .map_err(other)
}

/// Take away the file, or the marker, of a destination whose row is written; whether it was
/// still there. An output already gone was taken by a rule on the capture thread, which holds
/// no lock and may not have seen the row: the row goes too, now or, if it cannot, with what
/// `owed` asks for again. (A removal by the deleter cannot come between: it takes the lock. A
/// daemon that dies between the row and this leaves the row, with no line in the ledger if the
/// rule looked before the row was there: not closed, and said in POSITIONS.)
fn take_file(db: &Connection, of: &OfRun, loose: &Loose, owed: &mut Levelling) -> io::Result<bool> {
    let file = piped::path(&of.run, loose.cid, loose.slot);
    let expired = matches!(loose.what, What::Expired(_));
    let taken = if expired {
        fs::remove_file(crate::tombstone::expired_marker(&file))
    } else {
        fs::remove_file(file)
    };
    match taken {
        Ok(()) => Ok(true),
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        Err(_) if expired => Ok(true),
        Err(_) => {
            let row = db.execute(
                "delete from output where run = ?1 and cid = ?2 and slot = ?3",
                params![of.id, loose.cid as i64, loose.slot],
            );
            if row.is_err() {
                owed.owed.push((of.run.clone(), Some(loose.cid)));
            }
            Ok(false)
        }
    }
}

/// Put a destination's records in its run's row of the pack `db`, over any there.
pub fn insert(
    db: &Connection,
    run: &[u8; 16],
    cid: u64,
    slot: u8,
    ended_ns: u64,
    records: &[u8],
) -> io::Result<()> {
    if db.is_autocommit() {
        let tx = db.unchecked_transaction().map_err(other)?;
        insert(&tx, run, cid, slot, ended_ns, records)?;
        return tx.commit().map_err(other);
    }
    spent::thaw(db, run)?;
    shared::release(
        db,
        "run=? AND cid=? AND slot=?",
        params![run, cid as i64, slot],
    )?;
    let end = piped::end_record(records);
    write_raw(db, run, cid, slot, ended_ns, end, records)
}

/// The enclosing transaction has already released any previous links.
fn write_raw(
    db: &Connection,
    run: &[u8; 16],
    cid: u64,
    slot: u8,
    ended_ns: u64,
    end: Option<piped::EndMeta>,
    records: &[u8],
) -> io::Result<()> {
    db.prepare_cached(
        "insert or replace into output (run, cid, slot, bytes, ended_ns, crc, seen, kind, records)
         values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .map_err(other)?
    .execute(params![
        run,
        cid as i64,
        slot,
        records.len() as i64,
        ended_ns as i64,
        crate::crc32c(records),
        end.map(|end| end.offset as i64),
        end.map(|end| end.kind as u8),
        records
    ])
    .map(|_| ())
    .map_err(other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::piped::{Kind, Record};

    /// Pack what has ended of one run, as a pass over it alone would.
    pub(super) fn pack(
        run: &Path,
        until: Instant,
        owed: &mut Levelling,
    ) -> (usize, Option<String>) {
        let mut packer = Packer::new(until, owed);
        packer.add(run);
        packer.finish()
    }

    pub(super) fn records(word: &str) -> Vec<u8> {
        [
            Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: Kind::Data,
                data: word.as_bytes().to_vec(),
            },
            Record {
                ts_unix_ns: 2,
                offset: word.len() as u64,
                kind: Kind::End,
                data: Vec::new(),
            },
        ]
        .iter()
        .flat_map(Record::encode)
        .collect()
    }

    /// A run of uid 1000, the `n`th made in the hour `hours` after the epoch.
    pub(super) fn run_at(data: &Path, hours: u64, n: u128) -> PathBuf {
        let id = Id::from_parts(hours * 3_600_000 + 5, n);
        let run = data.join("runs/1000").join(id.to_string());
        std::fs::create_dir_all(&run).expect("run");
        run
    }

    #[test]
    fn a_runs_pack_is_named_for_its_user_and_the_hour_in_its_id() {
        let run = Path::new("/data/runs/1000").join(Id::from_parts(7_200_000, 1).to_string());
        let (pack, _) = place(&run).expect("a run");
        assert_eq!(pack, Path::new("/data/packs/1000/00000002.sqlite"));
        let observed = Path::new("/data/terminals").join(Id::from_parts(1, 1).to_string());
        assert_eq!(place(&observed), None);
    }

    #[test]
    fn mixed_counts_do_not_carry_rows_across_runs_hours_or_users() {
        let data = tempfile::tempdir().unwrap();
        let first = run_at(data.path(), 3, 1);
        let second = run_at(data.path(), 3, 2);
        let later = run_at(data.path(), 4, 1);
        let other = data
            .path()
            .join("runs/1001")
            .join(first.file_name().unwrap());
        fs::create_dir_all(&other).unwrap();
        let runs = [&first, &second, &later, &other];
        let raw = records("message");
        for (i, dir) in runs.into_iter().enumerate() {
            let (path, id) = place(dir).unwrap();
            let db = writer(&path).unwrap();
            insert(&db, &id, 5, 0, 20, &raw).unwrap();
            insert(&db, &id, 5, 1, i as u64 + 1, &raw).unwrap();
        }
        let mut counts = LiveCounts::default();
        let mut loose = std::collections::HashSet::from([(5, 0)]);
        for i in [0, 1, 0, 2, 3, 0] {
            assert_eq!(
                counts.excluding(runs[i], &loose).unwrap(),
                Some((raw.len() as u64, i as u64 + 1)),
            );
        }
        loose.insert((5, 1));
        assert_eq!(counts.excluding(&first, &loose).unwrap(), None);
        loose.clear();
        assert_eq!(
            counts.excluding(&first, &loose).unwrap(),
            Some((2 * raw.len() as u64, 20))
        );
        expire(&first).unwrap();
        assert_eq!(counts.excluding(&first, &loose).unwrap(), None);
    }

    #[test]
    fn a_loose_expiry_marker_shadows_a_live_pack_row_in_each_listing_path() {
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, id) = place(&run).unwrap();
        let db = writer(&path).unwrap();
        insert(&db, &id, 5, 0, 2, &records("stale")).unwrap();
        insert(&db, &id, 5, 1, 3, &records("sibling")).unwrap();
        drop(db);
        let marker = run.join("5-0.expired");
        fs::write(&marker, []).unwrap();
        assert_eq!(piped::find(&run, 5, 0), Found::Expired);
        for extra in [0, 10] {
            for cid in 0..extra {
                fs::write(run.join(format!("junk-{cid}")), []).unwrap();
            }
            let rows = packed(&run).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].slot, 1);
            assert!(!rows[0].expired);
        }

        // Once the marker is folded into the pack, the row itself says expired.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        assert_eq!(pack(&run, until, &mut Levelling::default()), (1, None));
        assert!(!marker.exists());
        let pack = Pack::open(&run).unwrap().unwrap();
        assert_eq!(pack.find(5, 0), Found::Expired);
        assert_eq!(
            pack.find(5, 1),
            Found::Piped(piped::decode(&records("sibling")))
        );
    }

    #[test]
    fn a_packed_destination_is_found_as_its_file_was_and_a_file_stands_over_it() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = run_at(data.path(), 3, 1);
        // No pack yet: as before there were any.
        assert_eq!(piped::find(&run, 5, 0), Found::None);
        let (path, id) = place(&run).expect("place");
        let db = writer(&path).expect("writer");
        insert(&db, &id, 5, 0, 2, &records("packed")).expect("insert");
        // Another run of the same hour shares the pack and none of the rows.
        let other = run_at(data.path(), 3, 2);
        assert_ne!(other, run);
        assert!(Pack::open(&run).unwrap().unwrap().has_rows_now().unwrap());
        assert!(!Pack::open(&other).unwrap().unwrap().has_rows_now().unwrap());
        assert_eq!(piped::find(&other, 5, 0), Found::None);
        // Read while the writer still holds it open.
        let Found::Piped(found) = piped::find(&run, 5, 0) else {
            panic!("not found");
        };
        assert_eq!(found, piped::decode(&records("packed")));
        assert_eq!(
            piped::Ends::read(&run).find(&run, 5, 0),
            Found::Piped(found)
        );
        for alias in ["05-0.out", "5-00.out", "+5-0.out"] {
            std::fs::write(run.join(alias), []).unwrap();
        }
        assert_eq!(packed(&run).unwrap().len(), 1);

        // Loose and packed both, as a packer cut short leaves them: the file is read.
        std::fs::write(piped::path(&run, 5, 0), records("loose")).expect("loose");
        assert_eq!(
            piped::find(&run, 5, 0),
            Found::Piped(piped::decode(&records("loose")))
        );
        assert_eq!(packed(&run).expect("packed"), []);

        // An active run with many loose destinations uses direct probes.
        for cid in 6..16 {
            std::fs::write(piped::path(&run, cid, 0), []).unwrap();
        }
        assert_eq!(packed(&run).unwrap(), []);
        std::fs::remove_file(piped::path(&run, 5, 0)).expect("unlink");
        let listed = packed(&run).expect("packed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name(), "5-0.out");
        assert_eq!(listed[0].bytes, records("packed").len() as u64);
    }

    #[test]
    fn a_pack_is_readable_on_publication_and_a_losing_creator_cannot_replace_it() {
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, id) = place(&run).unwrap();
        let dir = path.parent().unwrap();
        let first = stage_pack(dir).unwrap();
        let second = stage_pack(dir).unwrap();
        assert!(Pack::open(&run).unwrap().is_none());
        publish_pack(first, &path).unwrap();
        assert!(
            Pack::open(&run)
                .unwrap()
                .unwrap()
                .list()
                .unwrap()
                .is_empty()
        );
        let kept = records("already committed");
        insert(&writer(&path).unwrap(), &id, 5, 0, 2, &kept).unwrap();
        publish_pack(second, &path).unwrap();
        assert_eq!(piped::find(&run, 5, 0), Found::Piped(piped::decode(&kept)));
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_pack_publish_leaves_no_empty_database_and_an_older_empty_file_recovers() {
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, _) = place(&run).unwrap();
        let dir = path.parent().unwrap();
        let stage = stage_pack(dir).unwrap();
        fs::remove_file(&stage).unwrap();
        assert!(publish_pack(stage, &path).is_err());
        assert!(!path.exists());

        File::create(&path).unwrap();
        assert!(Pack::open(&run).unwrap().unwrap().list().is_err());
        drop(writer(&path).unwrap());
        assert!(live(&path).unwrap().is_empty());
    }

    #[test]
    fn the_optional_pack_probe_defers_when_a_writer_holds_the_database() {
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, _) = place(&run).unwrap();
        let db = writer(&path).unwrap();
        db.execute_batch("BEGIN EXCLUSIVE").unwrap();
        assert!(Pack::open(&run).unwrap().unwrap().has_rows_now().is_err());
        db.execute_batch("ROLLBACK").unwrap();
        assert!(!Pack::open(&run).unwrap().unwrap().has_rows_now().unwrap());
    }

    #[test]
    fn expired_rows_and_damaged_records_are_not_given_as_output() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = run_at(data.path(), 3, 1);
        let (path, id) = place(&run).expect("place");
        let db = writer(&path).expect("writer");
        insert(&db, &id, 5, 0, 2, &records("gone")).expect("insert");
        insert(&db, &id, 6, 1, 3, &records("spoiled")).expect("insert");
        db.execute("update output set records = null where cid = 5", [])
            .expect("expire");
        db.execute("update output set crc = crc + 1 where cid = 6", [])
            .expect("damage");
        assert_eq!(piped::find(&run, 5, 0), Found::Expired);
        assert_eq!(piped::find(&run, 6, 1), Found::Unreadable);
        let (seen, kind): (i64, u8) = db
            .query_row("select seen, kind from output where cid = 5", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .expect("what stays of an expired row");
        assert_eq!((seen, kind), (4, Kind::End as u8));
        let mut listed = packed(&run).expect("packed");
        listed.sort_by_key(|o| o.cid);
        assert_eq!(
            listed,
            [
                Output {
                    cid: 5,
                    slot: 0,
                    bytes: records("gone").len() as u64,
                    ended_ns: 2,
                    expired: true
                },
                Output {
                    cid: 6,
                    slot: 1,
                    bytes: records("spoiled").len() as u64,
                    ended_ns: 3,
                    expired: false
                },
            ]
        );
    }

    #[test]
    fn a_pack_that_cannot_be_read_is_not_taken_for_no_pack() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = run_at(data.path(), 3, 1);
        let (path, _) = place(&run).expect("place");
        std::fs::create_dir_all(path.parent().expect("dir")).expect("packs");
        std::fs::write(&path, b"not a database, and long enough to be read as one").expect("junk");
        assert!(packed(&run).is_err());
        assert_eq!(piped::find(&run, 5, 0), Found::Unreadable);
        // Its file, where it has one, is still its file.
        std::fs::write(piped::path(&run, 5, 0), records("loose")).expect("loose");
        assert!(matches!(piped::find(&run, 5, 0), Found::Piped(_)));
        // And a pack of another schema is not written into.
        std::fs::remove_file(&path).expect("junk gone");
        writer(&path)
            .expect("writer")
            .execute_batch("pragma user_version = 2")
            .expect("another version");
        assert!(writer(&path).is_err());
    }

    #[test]
    fn runs_that_expired_whole_leave_the_pack_and_an_emptied_pack_goes() {
        let data = tempfile::tempdir().expect("tempdir");
        let (first, second, other) = (
            run_at(data.path(), 3, 1),
            run_at(data.path(), 3, 2),
            run_at(data.path(), 4, 3),
        );
        for run in [&first, &second, &other] {
            let (path, id) = place(run).expect("place");
            let db = writer(&path).expect("writer");
            insert(&db, &id, 5, 0, 2, &records("word")).expect("insert");
        }
        let (pack, a) = place(&first).expect("place");
        let (_, b) = place(&second).expect("place");
        assert_eq!(unexpired(&pack, &[a, b]).expect("unexpired").len(), 2);
        expire(&first).expect("expire");
        assert_eq!(unexpired(&pack, &[a, b]).expect("unexpired"), [b]);

        // The second run still has its rows there: the pack stays.
        assert!(!retire(&pack, &[a]).expect("retire"));
        assert!(
            Pack::open(&first)
                .unwrap()
                .unwrap()
                .list()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            Pack::open(&second).unwrap().unwrap().list().unwrap().len(),
            1
        );

        assert!(retire(&pack, &[b]).expect("retire"));
        assert!(!pack.exists() && Pack::open(&second).expect("open").is_none());
        assert!(!retire(&pack, &[a, b]).expect("again"));
        assert!(unexpired(&pack, &[a]).expect("unexpired").is_empty());
        assert_eq!(
            Pack::open(&other).unwrap().unwrap().list().unwrap().len(),
            1
        );

        // A pack that cannot be read answers nothing.
        std::fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        assert!(unexpired(&pack, &[a]).is_err());
    }

    #[test]
    fn what_the_ledger_names_leaves_the_pack_and_a_cut_short_writer_is_rolled_back() {
        use crate::removals::{self, Removal};
        let data = tempfile::tempdir().expect("tempdir");
        let (whole, part, kept) = (
            run_at(data.path(), 3, 1),
            run_at(data.path(), 3, 2),
            run_at(data.path(), 4, 3),
        );
        for run in [&whole, &part, &kept] {
            let (path, id) = place(run).expect("place");
            let db = writer(&path).expect("writer");
            insert(&db, &id, 5, 0, 2, &records("secretword")).expect("insert");
            insert(&db, &id, 6, 0, 2, &records("other")).expect("insert");
        }
        let name = |run: &Path| run.file_name().unwrap().to_str().unwrap().to_owned();
        let parent = whole.parent().expect("parent");
        let lines = [
            Removal::recording(&name(&whole), 1000, 9),
            Removal::output(&name(&part), 5, ([0; 16], 0), 1000, 9),
        ];
        removals::append(parent, &lines, true).expect("ledger");
        let mut levelling = Levelling::default();
        levelling.pass(data.path()).expect("level");
        // Readers are told by the ledger; this is what the files hold.
        let rows = |run: &Path| Pack::open(run).unwrap().unwrap().list().unwrap().len();
        assert_eq!((rows(&whole), rows(&part), rows(&kept)), (0, 1, 2));
        let (path, _) = place(&whole).expect("place");
        let bytes = std::fs::read(&path).expect("pack");
        assert!(
            bytes.windows(10).filter(|w| w == b"secretword").count() == 0,
            "the bytes went with the rows"
        );
        levelling.pass(data.path()).expect("nothing new");
        assert_eq!(rows(&kept), 2);
        // What could not be taken is owed, and taken once it can be.
        let more = run_at(data.path(), 4, 4);
        let (path, id) = place(&more).expect("place");
        insert(
            &writer(&path).expect("writer"),
            &id,
            5,
            0,
            2,
            &records("later"),
        )
        .expect("insert");
        removals::append(parent, &[Removal::recording(&name(&more), 1000, 9)], true)
            .expect("ledger");
        std::fs::rename(&path, path.with_extension("aside")).expect("aside");
        std::fs::write(&path, b"not a database, and long enough to be read as one").expect("junk");
        assert!(levelling.pass(data.path()).is_err());
        std::fs::rename(path.with_extension("aside"), &path).expect("back");
        levelling.pass(data.path()).expect("owed");
        assert_eq!((rows(&more), rows(&kept)), (0, 2));
    }

    #[test]
    fn what_has_ended_moves_from_its_file_to_its_runs_pack_and_reads_the_same() {
        use crate::removals::{self, Removal};
        use std::time::{Duration, Instant};
        let data = tempfile::tempdir().expect("tempdir");
        let run = run_at(data.path(), 3, 1);
        let rows = |run: &Path| {
            Pack::open(run)
                .expect("open")
                .expect("a pack")
                .list()
                .expect("list")
                .len()
        };
        let soon = || Instant::now() + Duration::from_secs(60);
        let mut owed = Levelling::default();
        let mut pack = |run: &Path, until| pack(run, until, &mut owed);
        assert_eq!(pack(&run, soon()), (0, None));
        assert!(!place(&run).expect("place").0.exists());

        let file = |cid: u64, slot: u8| piped::path(&run, cid, slot);
        std::fs::write(file(1, 0), records("out")).expect("ended");
        std::fs::write(file(1, 1), records("err")).expect("ended");
        // More than one transaction's.
        for cid in 10..15 {
            std::fs::write(file(cid, 0), records("many")).expect("ended");
        }
        // Cut short between its row and its file's going: both there, and holding the same.
        let (path, id) = place(&run).expect("place");
        insert(
            &writer(&path).expect("writer"),
            &id,
            1,
            0,
            2,
            &records("out"),
        )
        .expect("row");
        // Still written to: no end yet.
        let writing = &records("more")[..piped::HEADER + 4];
        std::fs::write(file(2, 0), writing).expect("writing");
        // Removed by its owner, its file left by a crash: not carried into the pack.
        std::fs::write(file(3, 0), records("gone")).expect("removed");
        let name = run.file_name().unwrap().to_str().unwrap();
        let removal = Removal::output(name, 3, ([0; 16], 0), 1000, 9);
        removals::append(run.parent().unwrap(), &[removal], true).expect("ledger");
        let before = piped::find(&run, 1, 0);
        assert!(matches!(before, Found::Piped(_)));

        // No time: nothing moves.
        assert_eq!(pack(&run, Instant::now()), (0, None));
        assert!(file(1, 0).exists());
        assert_eq!(pack(&run, soon()), (7, None));
        assert!(!file(1, 0).exists() && !file(1, 1).exists());
        assert!(file(2, 0).exists() && file(3, 0).exists());
        assert_eq!(piped::find(&run, 1, 0), before);
        assert_eq!(rows(&run), 7);
        assert_eq!(pack(&run, soon()), (0, None));

        // A rule took the file after its row was written: the row goes with it.
        std::fs::write(file(4, 0), records("held")).expect("ended");
        let db = writer(&path).expect("writer");
        insert(&db, &id, 4, 0, 2, &records("held")).expect("insert");
        std::fs::remove_file(file(4, 0)).expect("forget");
        let mut owed = Levelling::default();
        let what = What::Ended(
            piped::end_record(&records("held")).expect("end"),
            Vec::new(),
        );
        let (cid, slot) = (4, 0);
        let loose = Loose { cid, slot, what };
        let of = OfRun {
            run: run.clone(),
            id,
            loose: Vec::new(),
        };
        assert!(!take_file(&db, &of, &loose, &mut owed).expect("take"));
        assert_eq!(piped::find(&run, 4, 0), Found::None);
        assert!(owed.owed.is_empty());
        drop(db);

        // What expired as a file: its marker gives way to a row that says so, listed as
        // the marker was. A segment's marker is not an output's.
        let marker = |cid: u64| crate::tombstone::expired_marker(&file(cid, 0));
        std::fs::write(marker(6), "retention: over the cap\n").expect("marker");
        std::fs::write(marker(1), "it expired as a file after it was packed\n").expect("marker");
        let segment = run.join(format!("{}.expired", Id::from_parts(9, 9)));
        std::fs::write(&segment, "raw").expect("segment's");
        // One whose file is still there waits for it, and one of a command the ledger
        // names is not moved.
        std::fs::write(marker(2), "cut short\n").expect("marker");
        std::fs::write(marker(3), "removed\n").expect("marker");
        assert_eq!(pack(&run, Instant::now()), (0, None));
        assert_eq!(pack(&run, soon()), (2, None));
        assert!(marker(2).exists() && marker(3).exists());
        assert!(!marker(6).exists() && !marker(1).exists() && segment.exists());
        assert_eq!(piped::find(&run, 6, 0), Found::Expired);
        assert_eq!(piped::find(&run, 1, 0), Found::Expired);
        let listed = packed(&run).expect("packed");
        let spelt = |cid| {
            let row = listed
                .iter()
                .find(|o| o.cid == cid && o.slot == 0)
                .expect("row");
            format!("{}:{}", row.name(), row.bytes)
        };
        assert_eq!(spelt(6), "6-0.expired:24");
        assert_eq!(spelt(1), format!("1-0.expired:{}", records("out").len()));

        // Nothing of a deleted run is moved.
        std::fs::write(file(5, 0), records("late")).expect("ended");
        let gone = Removal::recording(name, 1000, 9);
        removals::append(run.parent().unwrap(), &[gone], true).expect("ledger");
        assert_eq!(pack(&run, soon()), (0, None));
        assert!(file(5, 0).exists());
    }

    #[test]
    fn runs_of_one_hour_go_into_its_pack_together_and_another_hours_into_its_own() {
        let data = tempfile::tempdir().expect("tempdir");
        let runs = [(3, 1), (3, 2), (3, 3), (3, 4), (4, 5)].map(|(h, n)| run_at(data.path(), h, n));
        for run in &runs {
            std::fs::write(piped::path(run, 1, 0), records("said")).expect("ended");
            drop(writer(&place(run).expect("place").0).expect("writer"));
        }
        // What SQLite counts at each transaction that writes.
        let written = |run: &Path| {
            let header = std::fs::read(place(run).expect("place").0).expect("pack");
            u32::from_be_bytes(header[24..28].try_into().expect("four bytes"))
        };
        let before = [&runs[0], &runs[4]].map(|run| written(run));
        let mut owed = Levelling::default();
        let mut packer = Packer::new(Instant::now() + Duration::from_secs(60), &mut owed);
        for run in &runs {
            packer.add(run);
        }

        // Full batches are written as they fill, the last at the end.
        assert!(!piped::path(&runs[3], 1, 0).exists());
        assert!(piped::path(&runs[4], 1, 0).exists());
        assert_eq!(packer.finish(), (5, None));
        for run in &runs {
            assert!(!piped::path(run, 1, 0).exists());
            assert!(matches!(piped::find(run, 1, 0), Found::Piped(_)));
        }
        let after = [&runs[0], &runs[4]].map(|run| written(run));
        assert_eq!([after[0] - before[0], after[1] - before[1]], [2, 1]);
    }

    #[test]
    fn a_runs_packed_output_expires_to_rows_that_say_so_and_gives_its_bytes_back() {
        let data = tempfile::tempdir().expect("tempdir");
        let (old, kept) = (run_at(data.path(), 3, 1), run_at(data.path(), 3, 2));
        let (path, id) = place(&old).expect("place");
        let db = writer(&path).expect("writer");
        for cid in 0..50 {
            insert(&db, &id, cid, 0, 10 + cid, &records(&"x".repeat(4000))).expect("insert");
        }
        let other = place(&kept).expect("place").1;
        insert(&db, &other, 5, 0, 7, &records("kept")).expect("insert");
        drop(db);
        let name = |run: &Path| run.file_name().unwrap().to_str().unwrap().to_owned();
        let mut live = live(&path).expect("live");
        live.sort_by_key(|(_, bytes, _)| *bytes);
        let bytes = records(&"x".repeat(4000)).len() as u64;
        assert_eq!(live[1], (Id::from_bytes(id), 50 * bytes, 59));
        assert_eq!(live[0].0.to_string(), name(&kept));
        let before = std::fs::metadata(&path).expect("pack").len();

        expire(&old).expect("expire");
        assert_eq!(piped::find(&old, 3, 0), Found::Expired);
        assert!(matches!(piped::find(&kept, 5, 0), Found::Piped(_)));
        let rows = packed(&old).expect("packed");
        assert!(rows.len() == 50 && rows.iter().all(|row| row.expired && row.bytes == bytes));
        assert_eq!(super::live(&path).expect("live").len(), 1);
        assert!(std::fs::metadata(&path).expect("pack").len() < before / 4);
    }

    #[test]
    fn reopening_a_pack_for_an_absent_removal_does_not_rewrite_its_header() {
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, id) = place(&run).unwrap();
        let db = writer(&path).unwrap();
        insert(&db, &id, 1, 0, 2, &records("kept")).unwrap();
        let mode: i64 = db
            .pragma_query_value(None, "auto_vacuum", |r| r.get(0))
            .unwrap();
        assert_eq!(mode, 1, "new packs must return whole free pages");
        let before = std::fs::read(&path).unwrap();
        remove(&run, Some(99)).unwrap();
        assert!(
            std::fs::read(&path).unwrap() == before,
            "a no-op must leave the pack unchanged"
        );
    }

    #[test]
    fn compaction_refuses_links_unrecognized_databases_and_dense_packs() {
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, id) = place(&run).unwrap();
        let db = writer(&path).unwrap();
        db.execute(
            "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<40000)
             INSERT INTO output(run,cid,slot,bytes,ended_ns,crc)
             SELECT ?1,i,0,42,i,0 FROM ids",
            [id],
        )
        .unwrap();
        let len = || std::fs::metadata(&path).unwrap().len();
        assert!(COMPACT_BYTES.contains(&len()));
        assert!(!compact_expired(&path).unwrap(), "dense expiry rows");

        // Growing and then expiring records leaves holes inside pages.
        db.execute_batch("UPDATE output SET records=zeroblob(600) WHERE cid <= 12000")
            .unwrap();
        expire(&run).unwrap();
        assert!(
            COMPACT_BYTES.contains(&len()),
            "unexpected fixture size {}",
            len()
        );
        db.execute_batch("PRAGMA user_version=2").unwrap();
        assert!(!compact_expired(&path).unwrap());
        db.execute_batch("PRAGMA user_version=1; CREATE TABLE unrelated(x)")
            .unwrap();
        assert!(!compact_expired(&path).unwrap());
        db.execute_batch("DROP TABLE unrelated").unwrap();
        let alias = data.path().join("alias.sqlite");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(!compact_expired(&alias).unwrap());
        let linked = data.path().join("linked.sqlite");
        std::fs::hard_link(&path, &linked).unwrap();
        assert!(!compact_expired(&path).unwrap());
        std::fs::remove_file(linked).unwrap();
        assert!(compact_expired(&path).unwrap());
    }

    #[test]
    fn compaction_keeps_expiry_evidence_and_never_rewrites_a_mixed_pack() {
        let data = tempfile::tempdir().unwrap();
        let old = run_at(data.path(), 3, 1);
        let recent = run_at(data.path(), 3, 2);
        let (path, id) = place(&old).unwrap();
        let db = writer(&path).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        let output = records(&"x".repeat(384));
        for cid in 0..4096 {
            insert(&tx, &id, cid, 0, 10 + cid, &output).unwrap();
        }
        let late = place(&recent).unwrap().1;
        insert(&tx, &late, 1, 1, 21, &records("late")).unwrap();
        tx.commit().unwrap();
        expire(&old).unwrap();
        assert!(!compact_expired(&path).unwrap());
        assert!(matches!(piped::find(&recent, 1, 1), Found::Piped(_)));

        expire(&recent).unwrap();
        let before = packed(&old).unwrap();
        let size = || std::fs::metadata(&path).unwrap().len();
        let sparse = size();
        assert!(
            compact_expired(&path).unwrap(),
            "sparse pages should be reclaimed"
        );
        assert!(size() < sparse / 2);
        assert_eq!(packed(&old).unwrap(), before);
        assert_eq!(piped::find(&recent, 1, 1), Found::Expired);
        assert!(
            !compact_expired(&path).unwrap(),
            "a dense pack must stay untouched"
        );

        // An hour can still gain output if a long-running command ends late.
        insert(&db, &late, 2, 0, 42, &records("later")).unwrap();
        assert_eq!(live(&path).unwrap().len(), 1);
        assert!(matches!(piped::find(&recent, 2, 0), Found::Piped(_)));
    }

    #[test]
    fn recovery_reports_an_unlistable_root_but_allows_an_absent_one() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path().join(DIR);
        assert!(recover(data.path()).is_ok());
        fs::write(&root, []).unwrap();
        assert!(recover(data.path()).is_err());
    }

    #[test]
    fn only_a_canonical_existing_pack_is_a_recovery_target() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path().join(DIR);

        for (uid, name) in [
            ("1000", "other"),
            ("1000", "1.sqlite"),
            ("1000", "+0000001.sqlite"),
            ("1000", "000000003.sqlite"),
            ("01000", "00000003.sqlite"),
            ("xyz", "00000003.sqlite"),
        ] {
            let dir = root.join(uid);
            fs::create_dir_all(&dir).unwrap();
            let unrelated = dir.join(format!("{name}-journal"));
            fs::write(&unrelated, b"unrelated").unwrap();
            recover(data.path()).unwrap();
            assert!(!dir.join(name).exists());
            assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated");
        }
    }

    #[test]
    fn recovery_and_later_packing_leave_an_orphan_journal_intact() {
        let data = tempfile::tempdir().unwrap();

        // A missing database is not an empty hour. Leave the journal
        // untouched even when a later packer tries to create the hour.
        let run = run_at(data.path(), 3, 1);
        let (path, _) = place(&run).unwrap();
        let journal = path.with_extension("sqlite-journal");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&journal, b"orphan").unwrap();
        assert!(recover(data.path()).is_err());
        assert!(writer(&path).is_err());
        assert!(!path.exists());
        assert_eq!(fs::read(&journal).unwrap(), b"orphan");
    }

    #[test]
    fn recovery_rejects_linked_databases_journals_and_owners() {
        use std::os::unix::fs::symlink;
        let data = tempfile::tempdir().unwrap();
        let run = run_at(data.path(), 3, 1);
        let (path, _) = place(&run).unwrap();
        let journal = path.with_extension("sqlite-journal");
        let sentinel = data.path().join("sentinel");
        fs::write(&sentinel, []).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(&sentinel, &path).unwrap();
        fs::write(&journal, []).unwrap();
        assert!(recover(data.path()).is_err());
        assert!(writer(&path).is_err());
        assert_eq!(fs::metadata(&sentinel).unwrap().len(), 0);
        fs::remove_file(&path).unwrap();
        fs::remove_file(&journal).unwrap();
        drop(writer(&path).unwrap());
        symlink(&sentinel, &journal).unwrap();
        assert!(recover(data.path()).is_err());
        assert!(journal.is_symlink());
        fs::remove_file(&journal).unwrap();
        fs::hard_link(&sentinel, &journal).unwrap();
        assert!(recover(data.path()).is_err());
        assert_eq!(fs::metadata(&sentinel).unwrap().nlink(), 2);
        fs::remove_file(&journal).unwrap();
        let user = path.parent().unwrap();
        let alias = data.path().join("alias");
        fs::rename(user, &alias).unwrap();
        symlink(&alias, user).unwrap();
        fs::write(&journal, []).unwrap();
        assert!(recover(data.path()).is_err());
        assert!(journal.exists());
        let next = path.with_file_name("00000004.sqlite");
        assert!(writer(&next).is_err());
        assert!(!next.exists());
    }

    #[test]
    fn recovery_repairs_only_the_two_interrupted_legacy_schemas() {
        for sql in ["", SCHEMA, "CREATE TABLE unrelated(data)"] {
            let data = tempfile::tempdir().unwrap();
            let run = run_at(data.path(), 3, 1);
            let (path, _) = place(&run).unwrap();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let db = Connection::open(&path).unwrap();
            db.execute_batch(sql).unwrap();
            drop(db);
            fs::write(path.with_extension("sqlite-journal"), []).unwrap();
            let result = recover(data.path());
            if sql.contains("unrelated") {
                assert!(result.is_err());
                assert!(writer(&path).is_err());
                let db = Connection::open(&path).unwrap();
                let version: i64 = db
                    .pragma_query_value(None, "user_version", |row| row.get(0))
                    .unwrap();
                assert_eq!(version, 0);
                assert!(!db.table_exists(None, "output").unwrap());
            } else {
                result.unwrap();
                assert!(live(&path).unwrap().is_empty());
                if sql.is_empty() {
                    let db = Connection::open(&path).unwrap();
                    let mode: i64 = db
                        .pragma_query_value(None, "auto_vacuum", |row| row.get(0))
                        .unwrap();
                    assert_eq!(mode, 1);
                }
            }
        }
    }

    #[test]
    fn a_pack_its_writer_was_cut_short_in_reads_to_no_one_until_it_is_recovered() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = run_at(data.path(), 3, 1);
        let (path, id) = place(&run).expect("place");
        let db = writer(&path).expect("writer");
        insert(&db, &id, 5, 0, 2, &records("committed")).expect("insert");
        // Mid-transaction, with pages spilled to the file: copied as it stands, the copy
        // is what a killed writer leaves.
        db.execute_batch("pragma cache_size = 5; begin immediate;")
            .expect("begin");
        for cid in 100..400 {
            insert(&db, &id, cid, 0, 2, &records(&"x".repeat(4000))).expect("insert");
        }
        let crashed = tempfile::tempdir().expect("tempdir");
        let there = crashed
            .path()
            .join(run.strip_prefix(data.path()).expect("under"));
        std::fs::create_dir_all(&there).expect("run");
        let (copy, _) = place(&there).expect("place");
        std::fs::create_dir_all(copy.parent().expect("dir")).expect("packs");
        let journal = |pack: &Path| {
            let mut name = pack.to_owned().into_os_string();
            name.push("-journal");
            PathBuf::from(name)
        };
        std::fs::copy(&path, &copy).expect("pack");
        std::fs::copy(journal(&path), journal(&copy)).expect("a journal mid-transaction");
        assert_eq!(piped::find(&there, 5, 0), Found::Unreadable);

        // A different hour has only a journal. Its failure is reported
        // after every valid target has been given a chance to recover.
        let orphan = copy.with_file_name("00000002.sqlite-journal");
        fs::write(&orphan, b"orphan").unwrap();
        assert!(recover(crashed.path()).is_err());
        assert_eq!(fs::read(&orphan).unwrap(), b"orphan");
        assert!(!orphan.with_extension("sqlite").exists());
        assert!(matches!(piped::find(&there, 5, 0), Found::Piped(_)));
        assert_eq!(piped::find(&there, 100, 0), Found::None);
    }
}
