//! Command blocks in the database (schema 12): their tables, the writer that changes only
//! the blocks a recording's commands changed in, and finding a command by its id.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::RangeInclusive;

use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{CachedStatement, Connection, OptionalExtension, ToSql, Transaction, params};
use ttx_id::Id;
use ttx_model::{Command, OutputBounds, RULE_VERSION};

use super::blocks::{self, Block, Head, IdBytes, Packed, Row, SPAN};
use super::text_store::Packer;
use super::{Error, sql_u64};

/// What `block_has.kind` says a block has a command with: a command line, by number.
pub(super) const LINE: u8 = 0;
/// An exit other than 0, which most commands have.
pub(super) const EXIT: u8 = 1;
/// A directory, by number.
pub(super) const DIR: u8 = 2;
/// Where output pointed, by number.
const STDIO: u8 = 3;
/// An id that is not derived from the command's place, as its 16 bytes.
const NAMED: u8 = 4;

/// The tables. A block's number is its first command's start, less one until free, so the
/// table itself is in the order of first starts; its last command starts within an hour.
pub(super) const TABLES: &str = "
-- A recording's commands in the order they started, about a thousand to a block.
CREATE TABLE IF NOT EXISTS command_blocks (
    id INTEGER PRIMARY KEY,
    place INTEGER NOT NULL,
    last_ns INTEGER NOT NULL,
    n INTEGER NOT NULL,
    raw INTEGER NOT NULL,
    z BLOB NOT NULL,
    CHECK (last_ns - id BETWEEN 0 AND 3600000000000)
);
-- Which blocks have a command with a line, a directory and so on: a search for a rare one
-- opens only those, and a line no block has is removed.
CREATE TABLE IF NOT EXISTS block_has (
    kind INTEGER NOT NULL,
    value NOT NULL,
    block INTEGER NOT NULL,
    PRIMARY KEY (kind, value, block)
) WITHOUT ROWID;
";

/// Made once the rows are in. Both of the first two answer a count, or whether a block is
/// worth opening, without the block.
pub(super) const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS command_blocks_place ON command_blocks(place, last_ns, n);
CREATE INDEX IF NOT EXISTS command_blocks_last ON command_blocks(last_ns, place, n);
-- The recordings whose commands' ids are derived alike: a key ends in the id they are of.
CREATE INDEX IF NOT EXISTS places_terminal ON places(substr(key, -36));
";

/// The columns [`stored`] reads.
const STORED: &str = "b.id, b.place, b.last_ns, b.n, b.raw, b.z";

/// Unpack the block of a row of [`STORED`] columns.
fn stored(
    row: &rusqlite::Row<'_>,
    terminal: Option<Id>,
) -> Result<(Head, Result<Block, Error>), Error> {
    let head = Head {
        id: row.get(0)?,
        place: row.get(1)?,
        last: row.get(2)?,
        n: row.get(3)?,
    };
    Ok((
        head,
        unpack(head, terminal, row.get_ref(4)?, row.get_ref(5)?),
    ))
}

/// Unpack a block's `raw` and `z` columns. A value of another type is damage as well.
fn unpack(
    head: Head,
    terminal: Option<Id>,
    raw: ValueRef<'_>,
    z: ValueRef<'_>,
) -> Result<Block, Error> {
    let (ValueRef::Integer(raw), ValueRef::Blob(z)) = (raw, z) else {
        return Err(Error::Damaged("a command block's columns".into()));
    };
    Block::unpack(head, terminal, raw, z)
}

/// The id a recording's commands' ids are derived from, of the recording `place`.
pub(super) fn terminal(conn: &Connection, place: i64) -> Result<Option<Id>, Error> {
    let key: Option<String> = conn
        .prepare_cached("SELECT key FROM places WHERE id = ?1")?
        .query_row([place], |row| row.get(0))
        .optional()?;
    Ok(key.as_deref().and_then(blocks::terminal_of))
}

/// Open the block `head` names, in the recording whose id is `terminal`.
pub(super) fn open(conn: &Connection, head: Head, terminal: Option<Id>) -> Result<Block, Error> {
    let mut read = conn.prepare_cached("SELECT raw, z FROM command_blocks WHERE id = ?1")?;
    let mut rows = read.query([head.id])?;
    let row = rows
        .next()?
        .ok_or_else(|| Error::Damaged("a command block is gone".into()))?;
    unpack(head, terminal, row.get_ref(0)?, row.get_ref(1)?)
}

/// The recordings to look for an id in.
#[derive(Clone, Copy)]
pub(super) enum Within {
    Any,
    One(i64),
    AllBut(i64),
}

impl Within {
    /// The condition on a block `b`, and the recording it takes as `?3`.
    fn condition(self) -> (&'static str, i64) {
        match self {
            Within::Any => ("?3 = 0", 0),
            Within::One(place) => ("b.place = ?3", place),
            Within::AllBut(place) => ("b.place != ?3", place),
        }
    }
}

/// Find the command `id`: its block and its row there.
pub(super) fn find(
    conn: &Connection,
    id: &IdBytes,
    within: Within,
) -> Result<Option<(Block, usize)>, Error> {
    let (condition, place) = within.condition();
    let mut named = conn.prepare_cached(&format!(
        "SELECT {STORED} FROM block_has h CROSS JOIN command_blocks b ON b.id = h.block
         WHERE h.kind = ?1 AND h.value = ?2 AND {condition}"
    ))?;
    let rows = named.query(params![NAMED, id.as_slice(), place])?;
    if let Some(found) = find_in(conn, rows, id, i64::MIN..=i64::MAX)? {
        return Ok(Some(found));
    }

    // Any other id tells the millisecond its command started in.
    let first = sql_u64(Id::from_bytes(*id).unix_millis().saturating_mul(1_000_000));
    let last = first.saturating_add(999_999);
    let mut near = conn.prepare_cached(&format!(
        "SELECT {STORED} FROM command_blocks b
         WHERE b.last_ns BETWEEN ?1 AND ?2 + {SPAN} AND b.id <= ?2 AND {condition}"
    ))?;
    let rows = near.query([first, last.min(i64::MAX - SPAN), place])?;
    find_in(conn, rows, id, first..=last)
}

/// Look for `id` among the commands of the blocks `rows` gives that start in `near`.
fn find_in(
    conn: &Connection,
    mut rows: rusqlite::Rows<'_>,
    id: &IdBytes,
    near: RangeInclusive<i64>,
) -> Result<Option<(Block, usize)>, Error> {
    while let Some(row) = rows.next()? {
        let (_, block) = stored(row, terminal(conn, row.get(1)?)?)?;
        let block = block?;
        let mut found = None;
        for (at, start) in block.starts()?.iter().enumerate() {
            if near.contains(start) && block.id(at)? == *id {
                found = Some(at);
                break;
            }
        }
        if let Some(at) = found {
            return Ok(Some((block, at)));
        }
    }
    Ok(None)
}

/// Read every block whole, for damage SQLite's own check cannot see, and count what they
/// have: a line of `block_has` gone would only leave commands out. The first is the error.
pub(super) fn check(conn: &Connection) -> Result<(), Error> {
    let snapshot = conn.unchecked_transaction()?;
    let mut expected = 0;
    each(&snapshot, |block| {
        expected += has(&block.rows()?, terminal(&snapshot, block.place)?).len();
        Ok(())
    })?;
    let held: i64 = snapshot.query_row("SELECT count(*) FROM block_has", [], |row| row.get(0))?;
    if usize::try_from(held) != Ok(expected) {
        return Err(Error::Damaged(format!(
            "command blocks have {expected} facts, and {held} are listed"
        )));
    }
    Ok(())
}

/// Open every block in turn, up to the first error.
pub(super) fn each(
    conn: &Connection,
    mut visit: impl FnMut(Block) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut read = conn.prepare(&format!("SELECT {STORED} FROM command_blocks b"))?;
    let mut rows = read.query([])?;
    while let Some(row) = rows.next()? {
        let place = row.get(1)?;
        visit(stored(row, terminal(conn, place)?)?.1?)?;
    }
    Ok(())
}

/// What a block has, as `block_has` holds it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Has {
    Number(i64),
    Id(IdBytes),
}

impl ToSql for Has {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self {
            Has::Number(n) => ValueRef::Integer(*n),
            Has::Id(id) => ValueRef::Blob(id),
        }))
    }
}

/// Everything `block_has` holds of a block of these rows.
pub(super) fn has(rows: &[Row], terminal: Option<Id>) -> BTreeSet<(u8, Has)> {
    let mut has = BTreeSet::new();
    for row in rows {
        let numbers = [
            (LINE, row.line),
            (EXIT, row.exit.filter(|exit| *exit != 0)),
            (DIR, row.dir),
            (STDIO, row.stdio),
        ];
        for (kind, value) in numbers {
            has.extend(value.map(|value| (kind, Has::Number(value))));
        }
        if row.named(terminal) {
            has.insert((NAMED, Has::Id(row.id)));
        }
    }
    has
}

/// Insert a block of `rows` and return its number.
pub(super) fn insert(
    conn: &Connection,
    place: i64,
    rows: &[Row],
    packed: &Packed,
) -> Result<i64, Error> {
    let mut taken =
        conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM command_blocks WHERE id = ?1)")?;
    let mut id = rows[0].start;
    while taken.query_row([id], |row| row.get(0))? {
        id -= 1;
    }
    let last = rows[rows.len() - 1].start;
    conn.prepare_cached("INSERT INTO command_blocks VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?
        .execute(params![id, place, last, packed.n, packed.raw, packed.z])?;
    Ok(id)
}

/// How much of a recording a call of [`replace`] speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Extent {
    /// All of it: a held command that was not derived goes.
    Whole,

    /// A replay's next slice: held commands it has not reached stay.
    Slice,

    /// A live recording's tail, whose earlier commands are as they were derived before.
    Tail,
}

/// Commands to put in the place of a recording's.
pub(super) struct Replacement<'a> {
    pub(super) place: i64,
    pub(super) terminal: &'a str,
    pub(super) extent: Extent,

    /// Everything derived, the first `shared` of them as the last call derived them.
    pub(super) commands: &'a [Command],

    pub(super) shared: usize,

    /// What the last call derived after those.
    pub(super) previous: Vec<&'a Command>,
}

/// What a replacement changed.
#[derive(Default)]
pub(super) struct Changed {
    /// The commands whose record changed, and whether each was removed.
    pub(super) commands: BTreeMap<IdBytes, bool>,

    /// A held block did not read back: what changed in it is not known.
    pub(super) lost: bool,
}

/// A block a recording held before this write.
struct Held {
    id: i64,
    last: i64,

    /// None where it does not read back.
    rows: Option<Vec<Row>>,
}

/// Number of a text held once, inserted where it is new: a refused insert would still move
/// the table's sequence, which is a written page.
struct Interned<'t, 'a> {
    tx: &'t Transaction<'t>,
    find: CachedStatement<'t>,
    insert: CachedStatement<'t>,
    seen: HashMap<&'a str, i64>,
}

impl<'t, 'a> Interned<'t, 'a> {
    fn new(tx: &'t Transaction<'t>, table: &str, column: &str) -> Result<Self, Error> {
        Ok(Self {
            tx,
            find: tx.prepare_cached(&format!("SELECT id FROM {table} WHERE {column} = ?1"))?,
            insert: tx.prepare_cached(&format!("INSERT INTO {table}({column}) VALUES (?1)"))?,
            seen: HashMap::new(),
        })
    }

    fn number(&mut self, value: Option<&'a str>) -> Result<Option<i64>, Error> {
        let Some(value) = value else {
            return Ok(None);
        };
        if let Some(id) = self.seen.get(value) {
            return Ok(Some(*id));
        }
        let id = match self.find.query_row([value], |r| r.get(0)).optional()? {
            Some(id) => id,
            None => {
                self.insert.execute([value])?;
                self.tx.last_insert_rowid()
            }
        };
        self.seen.insert(value, id);
        Ok(Some(id))
    }
}

/// The rows of derived commands, their texts numbered.
fn rows_of(tx: &Transaction<'_>, commands: &[Command]) -> Result<Vec<Row>, Error> {
    let mut lines = Interned::new(tx, "command_lines", "text")?;
    let mut dirs = Interned::new(tx, "dirs", "path")?;
    let mut stdios = Interned::new(tx, "stdios", "stdio")?;
    commands
        .iter()
        .map(|c| {
            Ok(Row {
                id: c.id.to_bytes(),
                segment: c.start.segment.to_bytes(),
                offset: sql_u64(c.start.offset),
                byte: c.start.byte.into(),
                start: sql_u64(c.start_ns),
                end: c.end_ns.map(sql_u64),
                line: lines.number(c.text.as_deref())?,
                exit: c.exit.map(i64::from),
                dir: dirs.number(c.cwd.as_deref())?,
                method: c.method.name().into(),
                submission: c.submission.map(Id::to_bytes),
                rule: RULE_VERSION.into(),
                principal: c.principal.as_deref().map(Into::into),
                pid: c.pid.map(i64::from),
                ppid: c.ppid.map(i64::from),
                stdio: stdios.number(c.stdio.as_deref())?,
                // A kernel time in nanoseconds: well inside a signed 64-bit integer.
                cid: c.cid.map(|cid| cid as i64),
                output: c.output_bytes.map(sql_u64),
            })
        })
        .collect()
}

/// The recording's blocks whose last command starts at `from` or after, and always its last.
fn held(
    tx: &Transaction<'_>,
    place: i64,
    terminal: Option<Id>,
    from: i64,
) -> Result<Vec<Held>, Error> {
    let mut read = tx.prepare_cached(&format!(
        "SELECT {STORED} FROM command_blocks b
         WHERE b.place = ?1
           AND b.last_ns >= min(?2, (SELECT max(last_ns) FROM command_blocks WHERE place = ?1))
         ORDER BY b.last_ns"
    ))?;
    let mut rows = read.query([place, from])?;
    let mut held = Vec::new();
    while let Some(row) = rows.next()? {
        let (head, block) = stored(row, terminal)?;
        let rows = match block.and_then(|block| block.rows()) {
            Ok(rows) => Some(rows),
            Err(Error::Damaged(what)) => {
                eprintln!(
                    "ttx index: {what} is damaged; its block's {} commands are derived again",
                    head.n
                );
                None
            }
            Err(e) => return Err(e),
        };
        held.push(Held {
            id: head.id,
            last: head.last,
            rows,
        });
    }
    Ok(held)
}

/// Put a recording's derived commands in the place of those it held, writing only the
/// blocks they differ in. One comparison of the two decides everything that follows a
/// command: its output bounds and container, the texts only it named, and the journal.
pub(super) fn replace(tx: &Transaction<'_>, new: &Replacement<'_>) -> Result<Changed, Error> {
    let terminal = blocks::terminal_of(new.terminal);
    let whole = new.extent == Extent::Whole;
    let derived = if whole {
        new.commands
    } else {
        &new.commands[new.shared..]
    };
    if !whole && derived.is_empty() && new.previous.is_empty() {
        return Ok(Changed::default());
    }

    // One id twice in a recording is refused, as another recording's is.
    let mut ids = HashSet::with_capacity(derived.len());
    let repeated = !derived.iter().all(|c| ids.insert(c.id));
    let shared = &new.commands[..new.shared];
    if repeated || !whole && shared.iter().any(|c| ids.contains(&c.id)) {
        return Err(Error::CommandIdHeld);
    }

    let from = match new.extent {
        Extent::Tail => derived
            .iter()
            .chain(new.previous.iter().copied())
            .map(|c| sql_u64(c.start_ns))
            .min()
            .unwrap_or(i64::MAX),
        Extent::Whole | Extent::Slice => i64::MIN,
    };
    let held = held(tx, new.place, terminal, from)?;
    let lost = held.iter().any(|block| block.rows.is_none());
    if lost && new.extent == Extent::Tail {
        // The commands before the tail that were in it are at hand: all are written again.
        return replace(
            tx,
            &Replacement {
                place: new.place,
                terminal: new.terminal,
                extent: Extent::Whole,
                commands: new.commands,
                shared: new.shared,
                previous: Vec::new(),
            },
        );
    }
    let before: HashMap<IdBytes, &Row> = held
        .iter()
        .filter_map(|block| block.rows.as_ref())
        .flatten()
        .map(|row| (row.id, row))
        .collect();
    let rows = rows_of(tx, derived)?;
    refuse_held_elsewhere(tx, new.place, new.terminal, &rows, &before)?;

    let mut target = rows.clone();
    if !whole {
        let replaced: HashSet<IdBytes> = new.previous.iter().map(|c| c.id.to_bytes()).collect();
        let kept = held
            .iter()
            .filter_map(|block| block.rows.as_ref())
            .flatten()
            .filter(|row| !replaced.contains(&row.id) && !ids.contains(&Id::from_bytes(row.id)));
        target.extend(kept.cloned());
    }
    target.sort_unstable_by_key(Row::order);

    let mut changed = Changed {
        commands: BTreeMap::new(),
        lost,
    };
    let after: HashSet<IdBytes> = target.iter().map(|row| row.id).collect();
    for id in before.keys().filter(|id| !after.contains(*id)) {
        drop_facts(tx, id)?;
        changed.commands.insert(*id, true);
    }
    write_facts(tx, derived, &rows, &before, &mut changed)?;
    let mut lost_ids = HashSet::new();
    for block in held.iter().filter(|block| block.rows.is_none()) {
        let has = lost_has(tx, block.id)?;
        lost_ids.extend(has.into_iter().filter_map(|(_, value)| match value {
            Has::Id(id) => Some(id),
            Has::Number(_) => None,
        }));
    }
    write_blocks(tx, new.place, terminal, &held, &target)?;
    if lost {
        drop_lost_facts(tx, &held, lost_ids)?;
    }
    Ok(changed)
}

/// Refuse a new row whose id another recording's command has. A block of another recording
/// that does not read back does not stop this one from being written.
fn refuse_held_elsewhere(
    tx: &Transaction<'_>,
    place: i64,
    key: &str,
    rows: &[Row],
    before: &HashMap<IdBytes, &Row>,
) -> Result<(), Error> {
    let terminal = blocks::terminal_of(key);

    // Only a recording of the same id derives the same ids.
    let mut alike: Vec<i64> = Vec::new();
    if terminal.is_some() {
        alike = tx
            .prepare_cached(
                "SELECT id FROM places WHERE substr(key, -36) = substr(?1, -36) AND id != ?2",
            )?
            .query_map(params![key, place], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
    }
    let mut named = tx.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM block_has h CROSS JOIN command_blocks b ON b.id = h.block
                        WHERE h.kind = ?1 AND h.value = ?2 AND b.place != ?3)",
    )?;
    for row in rows.iter().filter(|row| !before.contains_key(&row.id)) {
        let is_named = named.query_row(params![NAMED, row.id.as_slice(), place], |r| {
            r.get::<_, bool>(0)
        })?;
        let mut elsewhere: Vec<Within> = alike.iter().copied().map(Within::One).collect();
        if row.named(terminal) {
            elsewhere = vec![Within::AllBut(place)];
        }
        let mut is_held = is_named;
        for within in elsewhere {
            is_held |= match find(tx, &row.id, within) {
                Err(Error::Damaged(_)) => false,
                found => found?.is_some(),
            };
        }
        if is_held {
            return Err(Error::CommandIdHeld);
        }
    }
    Ok(())
}

/// Remove what is held beside the blocks of a command that is gone.
fn drop_facts(tx: &Transaction<'_>, id: &IdBytes) -> Result<(), Error> {
    for sql in [
        "DELETE FROM command_output_bounds WHERE id = ?1",
        "DELETE FROM execution_containers WHERE id = ?1",
    ] {
        tx.prepare_cached(sql)?.execute([id.as_slice()])?;
    }
    Ok(())
}

/// Write the output bounds and containers of `derived`, whose rows are `rows`, and note
/// every command that is new or differs from `before` in anything but the rule that
/// derived it. An unchanged one costs no page.
fn write_facts(
    tx: &Transaction<'_>,
    derived: &[Command],
    rows: &[Row],
    before: &HashMap<IdBytes, &Row>,
    changed: &mut Changed,
) -> Result<(), Error> {
    let mut upsert_container = tx.prepare_cached(
        "INSERT INTO execution_containers(id, container) VALUES (?1, ?2)
         ON CONFLICT(id) DO UPDATE SET container = excluded.container
         WHERE container IS NOT excluded.container",
    )?;
    let mut delete_container =
        tx.prepare_cached("DELETE FROM execution_containers WHERE id = ?1")?;
    let mut delete_bounds = tx.prepare_cached("DELETE FROM command_output_bounds WHERE id = ?1")?;
    for (command, row) in derived.iter().zip(rows) {
        let id = row.id.as_slice();
        let mut written = match &command.container {
            Some(container) => upsert_container.execute(params![id, container])?,
            None => delete_container.execute([id])?,
        };
        written += match &command.output {
            Some(bounds) => upsert_bounds(tx, id, bounds)?,
            None => delete_bounds.execute([id])?,
        };
        let same = before.get(&row.id).is_some_and(|held| {
            Row {
                rule: row.rule,
                ..(*held).clone()
            } == *row
        });
        if written > 0 || !same {
            changed.commands.insert(row.id, false);
        }
    }
    Ok(())
}

/// Write a command's output bounds where they are new or differ.
fn upsert_bounds(tx: &Transaction<'_>, id: &[u8], bounds: &OutputBounds) -> Result<usize, Error> {
    let mut upsert = tx.prepare_cached(UPSERT_BOUNDS)?;
    Ok(upsert.execute(params![
        id,
        bounds.from.segment.to_bytes().as_slice(),
        sql_u64(bounds.from.offset),
        bounds.from.byte,
        bounds.to.segment.to_bytes().as_slice(),
        sql_u64(bounds.to.offset),
        bounds.to.byte,
        bounds.first_witness.to_bytes().as_slice(),
        bounds.last_witness.to_bytes().as_slice(),
    ])?)
}

/// What `block_has` is to gain and lose.
#[derive(Default)]
struct HasChange {
    added: BTreeSet<(u8, Has, i64)>,
    removed: BTreeSet<(u8, Has, i64)>,
}

impl HasChange {
    /// Note that `block` goes from having `old` to having `new`.
    fn note(&mut self, block: i64, old: &BTreeSet<(u8, Has)>, new: &BTreeSet<(u8, Has)>) {
        let of = |(kind, value): &(u8, Has)| (*kind, value.clone(), block);
        self.added.extend(new.difference(old).map(of));
        self.removed.extend(old.difference(new).map(of));
    }

    /// Write it, and remove the command lines no block has any more: a removed command's
    /// text does not stay behind.
    fn apply(self, tx: &Transaction<'_>) -> Result<(), Error> {
        // A number may be given up by one block and taken by another in the same write.
        let mut delete = tx.prepare_cached(
            "DELETE FROM block_has WHERE kind = ?1 AND value = ?2 AND block = ?3",
        )?;
        for (kind, value, block) in &self.removed {
            delete.execute(params![kind, value, block])?;
        }
        let mut insert = tx.prepare_cached("INSERT INTO block_has VALUES (?1, ?2, ?3)")?;
        for (kind, value, block) in &self.added {
            insert.execute(params![kind, value, block])?;
        }
        let mut unnamed = tx.prepare_cached(
            "DELETE FROM command_lines WHERE id = ?1
                AND NOT EXISTS (SELECT 1 FROM block_has WHERE kind = ?2 AND value = ?1)",
        )?;
        let lines: BTreeSet<&Has> = self
            .removed
            .iter()
            .filter(|(kind, ..)| *kind == LINE)
            .map(|(_, line, _)| line)
            .collect();
        for line in lines {
            unnamed.execute(params![line, LINE])?;
        }
        Ok(())
    }
}

/// Make the recording's `held` blocks hold `target`, which is in order. A row goes to the
/// first block that ends at or after it, so edges stay where they are and a block whose
/// rows did not change is not written.
fn write_blocks(
    tx: &Transaction<'_>,
    place: i64,
    terminal: Option<Id>,
    held: &[Held],
    target: &[Row],
) -> Result<(), Error> {
    let mut packer = Packer::new()?;
    let mut change = HasChange::default();
    let mut delete = tx.prepare_cached("DELETE FROM command_blocks WHERE id = ?1")?;
    let mut update = tx.prepare_cached(
        "UPDATE command_blocks SET last_ns = ?2, n = ?3, raw = ?4, z = ?5 WHERE id = ?1",
    )?;
    for block in held.iter().filter(|block| block.rows.is_none()) {
        delete.execute([block.id])?;
        change.note(block.id, &lost_has(tx, block.id)?, &BTreeSet::new());
    }

    // Blocks are made once those they replace have given up their numbers.
    let mut fresh: Vec<&[Row]> = Vec::new();
    let mut rest = target;
    let readable: Vec<(&Held, &[Row])> = held
        .iter()
        .filter_map(|block| Some((block, block.rows.as_deref()?)))
        .collect();
    for (at, (block, old)) in readable.iter().enumerate() {
        let last = at + 1 == readable.len();
        let taken = if last {
            rest.len()
        } else {
            rest.partition_point(|row| row.start <= block.last)
        };
        let (rows, after) = rest.split_at(taken);
        rest = after;
        if rows == *old {
            continue;
        }
        let old_has = has(old, terminal);
        let mut parts = cut(rows, last);
        let first = parts.next().unwrap_or_default();
        let keeps = first
            .first()
            .zip(first.last())
            .is_some_and(|(from, to)| block.id <= from.start && to.start - block.id <= SPAN);
        if !keeps {
            delete.execute([block.id])?;
            change.note(block.id, &old_has, &BTreeSet::new());
            fresh.extend(Some(first).filter(|first| !first.is_empty()));
        } else if first != *old {
            let packed = blocks::pack(&mut packer, terminal, first)?;
            let last_ns = first[first.len() - 1].start;
            update.execute(params![block.id, last_ns, packed.n, packed.raw, packed.z])?;
            change.note(block.id, &old_has, &has(first, terminal));
        }
        fresh.extend(parts);
    }
    fresh.extend(cut(rest, true));
    for rows in fresh {
        let packed = blocks::pack(&mut packer, terminal, rows)?;
        let id = insert(tx, place, rows, &packed)?;
        change.note(id, &BTreeSet::new(), &has(rows, terminal));
    }
    change.apply(tx)
}

/// `rows` as [`blocks::cuts`] cuts them.
pub(super) fn cut(rows: &[Row], last: bool) -> impl Iterator<Item = &[Row]> {
    let starts: Vec<i64> = rows.iter().map(|row| row.start).collect();
    blocks::cuts(&starts, last)
        .into_iter()
        .map(|range| &rows[range])
}

/// What `block_has` holds of a block that does not read back. No index leads from a block
/// to what it has: this reads the whole table, once for each damaged block.
fn lost_has(tx: &Transaction<'_>, block: i64) -> Result<BTreeSet<(u8, Has)>, Error> {
    let mut read = tx.prepare_cached("SELECT kind, value FROM block_has WHERE block = ?1")?;
    let rows = read.query_map([block], |row| {
        let value = match row.get_ref(1)? {
            ValueRef::Integer(n) => Has::Number(n),
            _ => Has::Id(row.get(1)?),
        };
        Ok((row.get(0)?, value))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Remove the output bounds and containers of commands that were only in blocks that did
/// not read back, now replaced. Which commands those were is not known, but an id tells
/// when its command started: any in a lost block's time that no block holds goes.
fn drop_lost_facts(
    tx: &Transaction<'_>,
    held: &[Held],
    lost_ids: HashSet<IdBytes>,
) -> Result<(), Error> {
    let mut orphans = lost_ids;
    let millis = |ns: i64| u64::try_from(ns).unwrap_or(0) / 1_000_000;
    let lost = held.iter().filter(|block| block.rows.is_none());
    let (Some(from), Some(to)) = (
        lost.clone().map(|block| block.id).min(),
        lost.map(|block| block.last).max(),
    ) else {
        return Ok(());
    };
    let from_id = Id::from_u128(u128::from(millis(from)) << 80).to_bytes();
    let to_id = Id::from_u128(u128::from(millis(to) + 1) << 80).to_bytes();
    let mut beside = tx.prepare_cached(
        "SELECT id FROM command_output_bounds WHERE id >= ?1 AND id < ?2
         UNION SELECT id FROM execution_containers WHERE id >= ?1 AND id < ?2",
    )?;
    let ids = beside.query_map([from_id.as_slice(), to_id.as_slice()], |row| row.get(0))?;
    for id in ids {
        orphans.insert(id?);
    }

    // Ids that are not derived may be of any time.
    let mut named =
        tx.prepare_cached("SELECT EXISTS(SELECT 1 FROM block_has WHERE kind = ?1 AND value = ?2)")?;
    let mut still = HashSet::new();
    for id in &orphans {
        if named.query_row(params![NAMED, id.as_slice()], |row| row.get(0))? {
            still.insert(*id);
        }
    }
    let mut near = tx.prepare_cached(&format!(
        "SELECT {STORED} FROM command_blocks b
         WHERE b.last_ns >= ?1 AND b.last_ns <= ?2 + {SPAN} AND b.id <= ?2"
    ))?;
    let mut rows = near.query([from.saturating_sub(1_000_000), to.saturating_add(1_000_000)])?;
    while let Some(row) = rows.next()? {
        let (_, block) = stored(row, terminal(tx, row.get(1)?)?)?;
        let ids = block.and_then(|block| (0..block.len()).map(|at| block.id(at)).collect());
        match ids {
            Ok(ids) => still.extend::<Vec<IdBytes>>(ids),

            // Nobody can read its commands, and it is written again with their facts: what
            // was forgotten must not stay for its sake.
            Err(Error::Damaged(_)) => {}
            Err(e) => return Err(e),
        }
    }
    for id in orphans.difference(&still) {
        drop_facts(tx, id)?;
    }
    Ok(())
}

/// Write output bounds only where they are new or a column differs; an unchanged row
/// costs no page.
const UPSERT_BOUNDS: &str = "
    INSERT INTO command_output_bounds VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
    ON CONFLICT(id) DO UPDATE SET
        from_segment = excluded.from_segment, from_offset = excluded.from_offset,
        from_byte = excluded.from_byte, to_segment = excluded.to_segment,
        to_offset = excluded.to_offset, to_byte = excluded.to_byte,
        first_witness = excluded.first_witness, last_witness = excluded.last_witness
    WHERE from_segment IS NOT excluded.from_segment OR from_offset IS NOT excluded.from_offset
        OR from_byte IS NOT excluded.from_byte OR to_segment IS NOT excluded.to_segment
        OR to_offset IS NOT excluded.to_offset OR to_byte IS NOT excluded.to_byte
        OR first_witness IS NOT excluded.first_witness
        OR last_witness IS NOT excluded.last_witness";

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ttx_model::{Coord, Method, command_id};

    use super::*;
    use crate::{CommandFilters, Derived, Index, LivePrefix};

    /// Two recordings whose commands' ids are derived, and one whose are not.
    const KEYS: [&str; 3] = [
        "terminals/01890a5d-ac96-774b-bcce-b302099a8057",
        "runs/1000/01890a5d-ac96-774b-bcce-b302099a8058",
        "plain",
    ];

    /// A repeatable source of choices (xorshift).
    struct Choices(u64);

    impl Choices {
        /// A number below `n`.
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }

        fn one_in(&mut self, n: u64) -> bool {
            self.below(n) == 0
        }
    }

    /// A command of `key` that its `offset` alone places, in what a command can hold.
    fn command(key: &str, offset: u64, start_ns: u64, pick: &mut Choices) -> Command {
        let start = Coord {
            segment: Id::from_u128(7),
            offset,
            byte: 3,
        };
        let id = blocks::terminal_of(key).map_or(Id::from_u128(u128::from(offset) + 1), |of| {
            command_id(of, start, start_ns)
        });
        let mut command = Command {
            id,
            start,
            start_ns,
            end_ns: None,
            output: None,
            text: None,
            exit: None,
            cwd: None,
            method: Method::Osc133,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
            container: None,
            output_bytes: None,
        };
        correct(&mut command, pick);
        command
    }

    /// Give a command other contents, its place and id as they were.
    fn correct(command: &mut Command, pick: &mut Choices) {
        let start = command.start;
        let word = |what: &str, n: u64| format!("{what} {n}");
        command.end_ns = (!pick.one_in(4)).then(|| command.start_ns + pick.below(9_000));
        command.text = (!pick.one_in(5)).then(|| word("line", pick.below(40)));
        command.exit = (!pick.one_in(4)).then(|| pick.below(3) as i32);
        command.cwd = (!pick.one_in(3)).then(|| word("/dir", pick.below(6)));
        command.stdio = pick.one_in(3).then(|| word("stdout", pick.below(6)));
        command.principal = pick.one_in(6).then(|| word("uid", pick.below(3)));
        command.pid = pick.one_in(2).then(|| pick.below(9_999) as u32);
        command.container = pick.one_in(5).then(|| word("podman", pick.below(4)));
        command.output_bytes = pick.one_in(2).then(|| pick.below(1 << 40));
        command.output = pick
            .one_in(3)
            .then(|| {
                let to = Coord {
                    offset: start.offset + 1 + pick.below(5),
                    ..start
                };
                OutputBounds::new(start, to, Id::from_u128(1), Id::from_u128(9))
            })
            .flatten();
    }

    fn derived(commands: &[Command]) -> Derived {
        Derived {
            commands: commands.to_vec(),
            ..Derived::default()
        }
    }

    fn column<T: rusqlite::types::FromSql>(index: &Index, sql: &str) -> Vec<T> {
        let mut read = index.conn.prepare(sql).unwrap();
        let rows = read.query_map([], |row| row.get(0)).unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }

    /// The index holds `model`'s commands and nothing that only a command gone from it named.
    fn assert_holds(index: &Index, model: &[Vec<Command>], when: &str) {
        for (key, commands) in KEYS.iter().zip(model) {
            let mut expected: Vec<&Command> = commands.iter().collect();
            expected.sort_by_key(|c| std::cmp::Reverse((c.start_ns, c.id.to_bytes())));
            let listed = index.commands_in(&[(*key).to_owned()], 100_000).unwrap();
            assert_eq!(listed.len(), expected.len(), "{when}: commands of {key}");
            for (row, command) in listed.iter().zip(expected) {
                let same = row.id == command.id.to_bytes()
                    && row.terminal == *key
                    && row.start_ns == command.start_ns
                    && row.end_ns == command.end_ns
                    && row.text == command.text
                    && row.exit == command.exit
                    && row.cwd == command.cwd
                    && row.method == command.method.name()
                    && row.principal == command.principal
                    && row.pid == command.pid
                    && row.stdio == command.stdio
                    && row.container == command.container
                    && row.output_bytes == command.output_bytes;
                assert!(same, "{when}: {row:?} is not {command:?}");
            }
            for command in commands.iter().step_by(97) {
                let bounds = index.command_output_bounds(key, command.id).unwrap();
                assert_eq!(bounds, command.output, "{when}: bounds of {command:?}");
            }
        }

        let commands = || model.iter().flatten();
        let lines: BTreeSet<String> = commands().filter_map(|c| c.text.clone()).collect();
        let held: Vec<String> = column(index, "SELECT text FROM command_lines ORDER BY text");
        assert!(
            held.iter().eq(&lines),
            "{when}: lines {held:?}, not {lines:?}"
        );
        let ids_of = |has: &dyn Fn(&Command) -> bool| -> BTreeSet<IdBytes> {
            let ids = commands().filter(|c| has(c)).map(|c| c.id.to_bytes());
            ids.collect()
        };
        for (table, expected) in [
            ("command_output_bounds", ids_of(&|c| c.output.is_some())),
            ("execution_containers", ids_of(&|c| c.container.is_some())),
        ] {
            let ids: BTreeSet<IdBytes> = column(index, &format!("SELECT id FROM {table}"))
                .into_iter()
                .collect();
            assert_eq!(ids, expected, "{when}: rows of {table}");
        }

        // What a block is said to have is what it has, and nothing is said of one that is gone.
        let mut expected = BTreeSet::new();
        for id in column::<i64>(index, "SELECT id FROM command_blocks") {
            let sql = format!("SELECT {STORED} FROM command_blocks b WHERE b.id = ?1");
            let mut read = index.conn.prepare(&sql).unwrap();
            let mut rows = read.query([id]).unwrap();
            let row = rows.next().unwrap().unwrap();
            let of = terminal(&index.conn, row.get(1).unwrap()).unwrap();
            let rows = stored(row, of).unwrap().1.unwrap().rows().unwrap();
            expected.extend(
                has(&rows, of)
                    .into_iter()
                    .map(|(kind, value)| (id, kind, value)),
            );
        }
        let said: BTreeSet<(i64, u8, Has)> = index
            .conn
            .prepare("SELECT block, kind, value FROM block_has")
            .unwrap()
            .query_map([], |row| {
                let value = match row.get_ref(2)? {
                    ValueRef::Integer(n) => Has::Number(n),
                    _ => Has::Id(row.get(2)?),
                };
                Ok((row.get(0)?, row.get(1)?, value))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(said, expected, "{when}: block_has");
        index.check().unwrap();
    }

    /// Whatever is added, corrected, moved in between or taken away, over many blocks and
    /// with many commands at one instant, the index holds the commands derived last, all
    /// they say, and nothing of those that went: written whole, as a live recording's tail,
    /// or as a replay's slices.
    #[test]
    fn any_run_of_corrections_leaves_the_commands_derived_last_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = Index::open(&dir.path().join("i.sqlite")).unwrap();
        for seed in 1..=3_u64 {
            let mut pick = Choices(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut model: Vec<Vec<Command>> = vec![Vec::new(); KEYS.len()];
            let mut offset = 0;
            let mut live: [Option<LivePrefix>; KEYS.len()] = Default::default();
            for step in 0..40 {
                let which = pick.below(KEYS.len() as u64) as usize;
                let commands = &mut model[which];
                let did = pick.below(6);
                match did {
                    0..=2 => {
                        let base = pick.below(3) * 3_000_000_000_000;
                        for _ in 0..=pick.below(700) {
                            offset += 1;
                            let at = base + pick.below(500) * 1_000_000_000;
                            commands.push(command(KEYS[which], offset, at, &mut pick));
                        }
                    }
                    3 => {
                        for command in commands.iter_mut() {
                            if pick.one_in(200) {
                                correct(command, &mut pick);
                            }
                        }
                    }
                    4 => {
                        let one_in = 1 + pick.below(30);
                        commands.retain(|_| !pick.one_in(one_in));
                    }
                    _ if pick.one_in(3) => commands.clear(),
                    _ => {}
                }
                commands.sort_by_key(|c| (c.start_ns, c.id.to_bytes()));
                let key = KEYS[which];
                let all = derived(commands);
                let how = pick.below(4);
                match how {
                    0 => index.replace(key, "s", &all).unwrap(),
                    1 => {
                        let reached = pick.below(commands.len() as u64 + 1) as usize;
                        let slice = derived(&commands[..reached]);
                        let prefix = index.replace_live(key, "s", &slice, None, 0, true).unwrap();
                        let done = index.replace_live(key, "s", &all, Some(&prefix), 0, false);
                        live[which] = Some(done.unwrap());
                    }
                    _ => {
                        let prefix = live[which].take();
                        let prefix = prefix.filter(|p| index.knows_prefix(p));
                        let done = index.replace_live(key, "s", &all, prefix.as_ref(), 0, false);
                        live[which] = Some(done.unwrap());
                    }
                }
                if step % 5 == 0 {
                    let when = format!("seed {seed}, step {step}, did {did}, written {how}");
                    assert_holds(&index, &model, &when);
                }
            }
            assert_holds(&index, &model, &format!("seed {seed}"));
            for (key, commands) in KEYS.iter().zip(&mut model) {
                index.forget(key).unwrap();
                commands.clear();
            }
            assert_holds(&index, &model, &format!("seed {seed}, forgotten"));
        }
    }

    /// A pass over a long recording writes the blocks whose commands changed and no other,
    /// wherever in it they are.
    #[test]
    fn a_change_in_a_long_recording_writes_only_its_block() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = Index::open(&dir.path().join("i.sqlite")).unwrap();
        let mut pick = Choices(5);
        let mut commands: Vec<Command> = (0..10_000)
            .map(|n| command(KEYS[0], n, 1_000_000_000 * (n + 1), &mut pick))
            .collect();
        index.replace(KEYS[0], "s", &derived(&commands)).unwrap();
        let blocks = |index: &Index| -> BTreeMap<i64, Vec<u8>> {
            index
                .conn
                .prepare("SELECT id, z FROM command_blocks")
                .unwrap()
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        let mut before = blocks(&index);
        assert!(before.len() >= 9, "{} blocks", before.len());
        for (what, at, most) in [
            ("the last command ends", 9_999, 1),
            ("one in the middle is corrected", 5_000, 1),
            // A full block is cut in two.
            ("one is put near the front", 10, 2),
        ] {
            if at == 10 {
                let between = commands[at].start_ns + 5;
                commands.insert(at + 1, command(KEYS[0], 20_000, between, &mut pick));
            } else {
                commands[at].end_ns = Some(commands[at].start_ns + 77_777);
                commands[at].exit = Some(9);
            }
            index.replace(KEYS[0], "s", &derived(&commands)).unwrap();
            let after = blocks(&index);
            let written = after
                .iter()
                .filter(|(id, z)| before.get(id) != Some(z))
                .count();
            assert!((1..=most).contains(&written), "{what}: {written} written");
            before = after;
        }
    }

    /// Change a byte in the middle of the block that holds the most.
    fn damage(path: &Path) {
        let conn = Connection::open(path).unwrap();
        let (id, mut z): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT id, z FROM command_blocks ORDER BY n DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let middle = z.len() / 2;
        z[middle] ^= 0x10;
        conn.execute(
            "UPDATE command_blocks SET z = ?2 WHERE id = ?1",
            params![id, z],
        )
        .unwrap();
    }

    /// A damaged block is said to be damage by every reader that needs it. The recording is
    /// written again over it or forgotten, and either leaves nothing of it behind.
    #[test]
    fn a_damaged_block_is_told_and_can_be_written_over_or_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        for (key, forget) in [
            (KEYS[0], false),
            (KEYS[0], true),
            (KEYS[2], false),
            (KEYS[2], true),
        ] {
            let mut index = Index::open(&path).unwrap();
            let mut pick = Choices(11);
            let which = KEYS.iter().position(|k| *k == key).unwrap();
            let mut model: Vec<Vec<Command>> = vec![Vec::new(); KEYS.len()];
            for (commands, key) in model.iter_mut().zip(KEYS) {
                let n = if key == KEYS[which] { 900 } else { 60 };
                commands
                    .extend((0..n).map(|n| command(key, n, 1_000_000_000 * (n + 1), &mut pick)));
                index.replace(key, "s", &derived(commands)).unwrap();
            }
            damage(&path);

            let damaged = |what: &str, found: Result<(), Error>| {
                assert!(
                    matches!(&found, Err(e) if e.is_damage()),
                    "{key}, {what}: {found:?}"
                );
            };
            let id = model[which][500].id;
            damaged("check", index.check());
            damaged("listing", index.commands(1_000).map(drop));
            damaged("bounds", index.command_output_bounds(key, id).map(drop));
            let failed = CommandFilters {
                exit: Some(1),
                ..CommandFilters::default()
            };
            let page = index.filter_commands_in(&[key.to_owned()], 1_000, "", None, &failed);
            damaged("filter", page.map(drop));
            let mut back = Connection::open(&path).unwrap();
            damaged("taking it back", super::super::down_to_11(&mut back));

            if forget {
                assert!(index.forget(key).unwrap());
                model[which].clear();
            } else {
                model[which].truncate(700);
                index.replace(key, "s", &derived(&model[which])).unwrap();
            }
            assert_holds(&index, &model, &format!("{key}, forget {forget}"));
            for key in KEYS {
                index.forget(key).unwrap();
            }
        }
    }

    /// What is forgotten leaves nothing, whatever else of its time is damaged.
    #[test]
    fn two_damaged_recordings_of_one_time_leave_nothing_once_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).unwrap();
        let mut pick = Choices(11);
        for key in KEYS {
            let commands: Vec<_> = (0..200)
                .map(|n| command(key, n, 1_000_000_000 * (n + 1), &mut pick))
                .collect();
            index.replace(key, "s", &derived(&commands)).unwrap();
        }
        let count = |table: &str| -> i64 {
            Connection::open(&path)
                .unwrap()
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        };
        let beside = ["command_output_bounds", "execution_containers"];
        for table in beside {
            assert!(count(table) > 0, "no {table} to leave behind");
        }

        // Of the wrong type, which must be told like any other damage.
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE command_blocks SET z = 7", [])
            .unwrap();
        assert!(index.check().is_err_and(|e| e.is_damage()));
        for key in KEYS {
            assert!(index.forget(key).unwrap());
        }
        for table in beside.into_iter().chain(["command_blocks", "block_has"]) {
            assert_eq!(count(table), 0, "{table}");
        }
        index.check().unwrap();
    }

    /// A block missing from `block_has` is left out of filtered listings without a word.
    #[test]
    fn the_check_tells_of_a_fact_no_longer_listed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).unwrap();
        let commands = [command(KEYS[0], 1, 50, &mut Choices(3))];
        index.replace(KEYS[0], "s", &derived(&commands)).unwrap();
        index.check().unwrap();
        Connection::open(&path)
            .unwrap()
            .execute("DELETE FROM block_has", [])
            .unwrap();
        assert!(index.check().is_err_and(|e| e.is_damage()));
    }

    /// Two recordings of one id, as a run and as a terminal, derive the same ids: the second
    /// is refused whole, whether an id is derived or not, and so is one id twice in one.
    #[test]
    fn an_id_is_held_by_one_command_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = Index::open(&dir.path().join("i.sqlite")).unwrap();
        let alike = KEYS[0].replace("terminals/", "runs/1000/");
        for (first, second) in [(KEYS[0], alike.as_str()), (KEYS[2], "other")] {
            let commands = [command(first, 1, 50, &mut Choices(3))];
            index.replace(first, "s", &derived(&commands)).unwrap();
            let refused = index.replace(second, "s", &derived(&commands));
            assert!(matches!(refused, Err(Error::CommandIdHeld)), "{refused:?}");
            assert_eq!(index.ingested(second).unwrap(), None);
            let twice = [commands[0].clone(), commands[0].clone()];
            let refused = index.replace(first, "t", &derived(&twice));
            assert!(matches!(refused, Err(Error::CommandIdHeld)), "{refused:?}");
            assert_eq!(index.commands(10).unwrap().len(), 1);
            index.forget(first).unwrap();
        }
    }
}
