//! Reading commands out of their blocks (schema 12): a page of them in time order, and
//! the one a piece of text came from. Within one snapshot of the caller's.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::rc::Rc;

use rusqlite::{Connection, OptionalExtension, Row, params};
use ttx_id::Id;

use super::block_store::{DIR, EXIT, open, terminal};
use super::blocks::{Block, Head, IdBytes, SPAN};
use super::{COMMAND_SCREEN, CommandFilters, CommandRow, Error, PIPED};

/// Blocks kept open: a walk through time goes back to the same few recordings. Each is
/// up to some hundred kilobytes with its columns read.
const OPEN: usize = 256;

/// Recordings whose blocks' heads are kept, and answers kept of the test of a line.
const KNOWN: usize = 1 << 16;

/// A command: its block and its row there.
#[derive(Clone)]
pub(super) struct Found {
    pub(super) block: Rc<Block>,
    pub(super) row: usize,
}

/// A recording's blocks in order, which do not overlap in when their commands started.
struct Place {
    terminal: Option<Id>,
    heads: Vec<Head>,
}

/// Where a piece of text was seen, as far as that says which command it came from.
pub(super) struct Sighting {
    pub(super) kind: String,
    pub(super) place: i64,
    pub(super) first: i64,
    pub(super) last: i64,
    pub(super) segment: Option<IdBytes>,
    pub(super) offset: Option<i64>,
}

/// The columns [`Sighting::read`] reads, of a reference `r`.
pub(super) const SIGHTING: &str = "r.kind, r.place, r.first_unix_ns, r.last_unix_ns,
    coalesce(r.from_segment, r.range_start), r.from_offset";

impl Sighting {
    /// Read the [`SIGHTING`] columns of a row, which begin at `at`.
    pub(super) fn read(row: &Row<'_>, at: usize) -> Result<Self, Error> {
        let segment: Option<Vec<u8>> = row.get(at + 4)?;
        Ok(Self {
            kind: row.get(at)?,
            place: row.get(at + 1)?,
            first: row.get(at + 2)?,
            last: row.get(at + 3)?,
            segment: segment.and_then(|bytes| bytes.try_into().ok()),
            offset: row.get(at + 5)?,
        })
    }

    /// Whether it begins at the frame the command in this row starts at.
    fn starts_at(&self, block: &Block, row: usize) -> Result<bool, Error> {
        Ok(self.offset == Some(block.offset(row)?) && self.segment == Some(block.segment(row)?))
    }
}

/// An open block's next command of a page, and the rows still behind it.
struct Next {
    row: usize,
    rows: Range<usize>,
}

/// The commands of an index, their blocks opened as they are asked for.
pub(super) struct Commands<'c> {
    conn: &'c Connection,
    places: HashMap<i64, Rc<Place>>,
    blocks: HashMap<i64, Rc<Block>>,
}

impl<'c> Commands<'c> {
    pub(super) fn new(conn: &'c Connection) -> Self {
        Self {
            conn,
            places: HashMap::new(),
            blocks: HashMap::new(),
        }
    }

    fn place(&mut self, place: i64) -> Result<Rc<Place>, Error> {
        if let Some(known) = self.places.get(&place) {
            return Ok(known.clone());
        }
        let mut read = self.conn.prepare_cached(
            "SELECT id, last_ns, n FROM command_blocks WHERE place = ?1 ORDER BY last_ns",
        )?;
        let heads = read
            .query_map([place], |row| {
                Ok(Head {
                    id: row.get(0)?,
                    place,
                    last: row.get(1)?,
                    n: row.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        let known = Rc::new(Place {
            terminal: terminal(self.conn, place)?,
            heads,
        });
        if self.places.len() == KNOWN {
            self.places.clear();
        }
        self.places.insert(place, known.clone());
        Ok(known)
    }

    fn block(&mut self, head: Head, terminal: Option<Id>) -> Result<Rc<Block>, Error> {
        if let Some(block) = self.blocks.get(&head.id) {
            return Ok(block.clone());
        }
        let block = Rc::new(open(self.conn, head, terminal)?);
        if self.blocks.len() == OPEN {
            self.blocks.clear();
        }
        self.blocks.insert(head.id, block.clone());
        Ok(block)
    }

    /// The command a piece of text came from.
    pub(super) fn command_of(&mut self, seen: &Sighting) -> Result<Option<Found>, Error> {
        match seen.kind.as_str() {
            // The innermost: the latest to start of those that ran around the whole screen.
            COMMAND_SCREEN => self.latest(seen, seen.last, |block, row| {
                let begins = block.starts()?[row];
                Ok(block.end(row)?.is_some_and(|end| end >= seen.last)
                    && (begins < seen.first || seen.starts_at(block, row)?))
            }),
            PIPED => self.writer(seen),
            "committed" => {
                let running =
                    |block: &Block, row| Ok(block.end(row)?.is_none_or(|end| end >= seen.first));
                let Some(found) = self.latest(seen, seen.first, running)? else {
                    return Ok(None);
                };

                // At one instant the later in the recording, whatever their ids are.
                let Found { block, row } = &found;
                let starts = block.starts()?;
                let mut latest = (
                    *row,
                    (block.segment(*row)?, block.offset(*row)?, block.byte(*row)?),
                );
                for at in (0..*row).rev().take_while(|at| starts[*at] == starts[*row]) {
                    let place = (block.segment(at)?, block.offset(at)?, block.byte(at)?);
                    if place > latest.1 && running(block, at)? {
                        latest = (at, place);
                    }
                }
                Ok(Some(Found {
                    block: found.block.clone(),
                    row: latest.0,
                }))
            }
            _ => Ok(None),
        }
    }

    /// The last command, in listing order, to start by the time `seen` was first seen of
    /// those `passes` takes, none of which ended before `ended`.
    fn latest(
        &mut self,
        seen: &Sighting,
        ended: i64,
        passes: impl Fn(&Block, usize) -> Result<bool, Error>,
    ) -> Result<Option<Found>, Error> {
        let place = self.place(seen.place)?;
        for head in place.heads.iter().rev().filter(|h| h.id <= seen.first) {
            let block = self.block(*head, place.terminal)?;
            if block.latest_end()? < ended {
                continue;
            }
            let begun = block
                .starts()?
                .partition_point(|start| *start <= seen.first);
            for row in (0..begun).rev() {
                if passes(&block, row)? {
                    return Ok(Some(Found { block, row }));
                }
            }
        }
        Ok(None)
    }

    /// The command whose output `seen` is. Output is first seen when its command starts,
    /// so that instant finds it; the walk of the recording is for the few written otherwise.
    fn writer(&mut self, seen: &Sighting) -> Result<Option<Found>, Error> {
        if seen.segment.is_none() || seen.offset.is_none() {
            return Ok(None);
        }
        let place = self.place(seen.place)?;
        let near = place.heads.partition_point(|head| head.last < seen.first);
        if let Some(head) = place.heads.get(near).filter(|head| head.id <= seen.first) {
            let block = self.block(*head, place.terminal)?;
            let starts = block.starts()?;
            let from = starts.partition_point(|start| *start < seen.first);
            for row in (from..block.len()).take_while(|row| starts[*row] == seen.first) {
                if seen.starts_at(&block, row)? {
                    return Ok(Some(Found {
                        block: block.clone(),
                        row,
                    }));
                }
            }
        }
        for head in &place.heads {
            let block = self.block(*head, place.terminal)?;
            for row in 0..block.len() {
                if seen.starts_at(&block, row)? {
                    return Ok(Some(Found { block, row }));
                }
            }
        }
        Ok(None)
    }

    /// Whether the recording `place` has a command, and whether all of them pass `test`.
    pub(super) fn all_pass(
        &mut self,
        place: i64,
        test: &mut CommandTest<'_>,
    ) -> Result<(bool, bool), Error> {
        let place = self.place(place)?;
        for head in &place.heads {
            let block = self.block(*head, place.terminal)?;
            for row in 0..block.len() {
                if !test.passes(self.conn, &block, row)? {
                    return Ok((true, false));
                }
            }
        }
        Ok((!place.heads.is_empty(), true))
    }

    /// The commands of a page, read from the blocks `source` gives, and whether that was
    /// all there are. Past `most` commands in the blocks opened, a block out of scope counting as
    /// one, it stops with those found by then: they are the page's first.
    pub(super) fn page(
        &mut self,
        source: &Source<'_>,
        page: &Page<'_>,
        scope: &mut PlaceTest<'_>,
        test: &mut CommandTest<'_>,
        most: Option<usize>,
    ) -> Result<(Vec<Found>, bool), Error> {
        if page.limit == 0 {
            return Ok((Vec::new(), true));
        }
        let mut heads = self.conn.prepare_cached(&source.sql(page.oldest_first))?;
        let mut heads = heads.query(params![
            page.from,
            page.to.saturating_add(SPAN),
            page.from.saturating_sub(SPAN),
            page.to,
        ])?;
        let mut next = head(&mut heads)?;

        // Each open block's next command of the page, and the rows still behind it.
        let mut ahead: BTreeMap<(i64, IdBytes), (Rc<Block>, Next)> = BTreeMap::new();
        let mut taken = Vec::new();
        let mut read = 0;
        loop {
            // A block that may hold one before the best so far is opened first.
            let best = if page.oldest_first {
                ahead.first_key_value()
            } else {
                ahead.last_key_value()
            };
            let best = best.map(|((start, _), _)| *start);
            let earlier = next.filter(|head| {
                best.is_none_or(|best| {
                    if page.oldest_first {
                        head.id <= best
                    } else {
                        head.last >= best
                    }
                })
            });
            let (block, rows) = if let Some(head_) = earlier {
                if most.is_some_and(|most| read >= most) {
                    return Ok((taken, false));
                }
                next = head(&mut heads)?;
                if !scope.allows(self.conn, head_.place)? {
                    read += 1;
                    continue;
                }
                let of = terminal(self.conn, head_.place)?;
                let block = self.block(head_, of)?;
                read += block.len();
                let starts = block.starts()?;
                let from = starts.partition_point(|start| *start < page.from);
                let to = starts.partition_point(|start| *start <= page.to);
                (block, from..to.max(from))
            } else {
                let best = if page.oldest_first {
                    ahead.pop_first()
                } else {
                    ahead.pop_last()
                };
                let Some((_, (block, Next { row, rows }))) = best else {
                    return Ok((taken, true));
                };
                taken.push(Found {
                    block: block.clone(),
                    row,
                });
                if taken.len() == page.limit {
                    return Ok((taken, next.is_none() && ahead.is_empty() && rows.is_empty()));
                }
                (block, rows)
            };
            if let Some(next) = self.next_in(&block, rows, page, test)? {
                let key = (block.starts()?[next.row], block.id(next.row)?);
                ahead.insert(key, (block, next));
            }
        }
    }

    /// The next of `rows` that is in the page, the way it goes.
    fn next_in(
        &self,
        block: &Block,
        mut rows: Range<usize>,
        page: &Page<'_>,
        test: &mut CommandTest<'_>,
    ) -> Result<Option<Next>, Error> {
        loop {
            let row = if page.oldest_first {
                rows.next()
            } else {
                rows.next_back()
            };
            let Some(row) = row else {
                return Ok(None);
            };
            if test.passes(self.conn, block, row)? {
                let key = (block.starts()?[row], block.id(row)?);
                if page.is_past_cursor(&key) {
                    return Ok(Some(Next { row, rows }));
                }
            }
        }
    }

    /// The command as a listing shows it, its texts looked up.
    pub(super) fn show(&self, found: &Found) -> Result<CommandRow, Error> {
        let row = found.block.row(found.row)?;
        let mut texts = self.conn.prepare_cached(
            "SELECT (SELECT key FROM places WHERE id = ?1),
                    (SELECT text FROM command_lines WHERE id = ?2),
                    (SELECT path FROM dirs WHERE id = ?3),
                    (SELECT stdio FROM stdios WHERE id = ?4),
                    (SELECT container FROM execution_containers WHERE id = ?5)",
        )?;
        let asked = params![
            found.block.place,
            row.line,
            row.dir,
            row.stdio,
            row.id.as_slice()
        ];
        let narrow = |value: Option<i64>| value.and_then(|value| u32::try_from(value).ok());
        let shown = texts.query_row(asked, |texts| {
            let Some(terminal) = texts.get(0)? else {
                return Ok(None);
            };
            Ok(Some(CommandRow {
                id: row.id,
                terminal,
                start_ns: u64::try_from(row.start).unwrap_or(0),
                end_ns: row.end.map(|n| u64::try_from(n).unwrap_or(0)),
                text: texts.get(1)?,
                exit: row.exit.and_then(|exit| i32::try_from(exit).ok()),
                cwd: texts.get(2)?,
                method: row.method.to_string(),
                principal: row.principal.as_deref().map(str::to_owned),
                pid: narrow(row.pid),
                ppid: narrow(row.ppid),
                stdio: texts.get(3)?,
                cid: row.cid.map(|cid| cid as u64),
                container: texts.get(4)?,
                output_bytes: row.output.and_then(|n| u64::try_from(n).ok()),
            }))
        })?;
        shown.ok_or_else(|| Error::Damaged("a command block's recording is gone".into()))
    }
}

/// The next block's head of a statement of [`Source::sql`].
fn head(rows: &mut rusqlite::Rows<'_>) -> Result<Option<Head>, Error> {
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    Ok(Some(Head {
        id: row.get(0)?,
        place: row.get(1)?,
        last: row.get(2)?,
        n: row.get(3)?,
    }))
}

/// Where a page's blocks are read from.
#[derive(Clone, Copy)]
pub(super) enum Driver {
    /// Every block, by time.
    Time,

    /// The one recording's.
    Place(i64),

    /// Those collected in `temp.blocks_hit`.
    Hit,
}

/// The blocks a page is read from, in the order it goes.
pub(super) struct Source<'a> {
    pub(super) driver: Driver,

    /// Further conditions on a block `b`, each beginning with AND.
    pub(super) conditions: &'a str,
}

impl Source<'static> {
    /// All of a driver's blocks.
    pub(super) fn of(driver: Driver) -> Self {
        Self {
            driver,
            conditions: "",
        }
    }
}

impl Source<'_> {
    fn sql(&self, oldest_first: bool) -> String {
        let (from, only) = match self.driver {
            // The table itself is in the order of first starts.
            Driver::Time if oldest_first => ("command_blocks b NOT INDEXED", String::new()),
            Driver::Time => (
                "command_blocks b INDEXED BY command_blocks_last",
                String::new(),
            ),
            Driver::Place(place) => (
                "command_blocks b INDEXED BY command_blocks_place",
                format!("AND b.place = {place}"),
            ),
            Driver::Hit => (
                "temp.blocks_hit t CROSS JOIN command_blocks b ON b.id = t.id",
                String::new(),
            ),
        };
        let order = match self.driver {
            _ if !oldest_first => "b.last_ns DESC",
            Driver::Place(_) => "b.last_ns",
            Driver::Time | Driver::Hit => "b.id",
        };
        format!(
            "SELECT b.id, b.place, b.last_ns, b.n FROM {from}
             WHERE b.last_ns BETWEEN ?1 AND ?2 AND b.id BETWEEN ?3 AND ?4 {only} {}
             ORDER BY {order}",
            self.conditions
        )
    }
}

/// Which commands a page is of, by when they started.
pub(super) struct Page<'a> {
    /// The first and the last instant a command of it may start at.
    pub(super) from: i64,

    pub(super) to: i64,

    /// The command it goes on from, by its start and id.
    pub(super) past: Option<(i64, &'a [u8])>,

    pub(super) oldest_first: bool,
    pub(super) limit: usize,
}

impl<'a> Page<'a> {
    pub(super) fn new(
        filters: &CommandFilters<'_>,
        past: Option<(i64, &'a [u8])>,
        oldest_first: bool,
        limit: usize,
    ) -> Self {
        let mut from = filters.since.unwrap_or(i64::MIN);

        // Before the first instant there is nothing: no command starts below 0.
        let mut to = filters.before.map_or(i64::MAX, |t| t.saturating_sub(1));
        match past {
            Some((start, _)) if oldest_first => from = from.max(start),
            Some((start, _)) => to = to.min(start),
            None => {}
        }
        Self {
            from,
            to,
            past,
            oldest_first,
            limit,
        }
    }

    pub(super) fn is_past_cursor(&self, (start, id): &(i64, IdBytes)) -> bool {
        self.past.is_none_or(|past| {
            let at = (*start, id.as_slice());
            if self.oldest_first {
                at > past
            } else {
                at < past
            }
        })
    }
}

/// The condition on a block `b` that one of its commands may start in `from..=to`.
pub(super) fn window(from: i64, to: i64) -> String {
    format!(
        "b.last_ns BETWEEN {from} AND {} AND b.id <= {to}",
        to.saturating_add(SPAN)
    )
}

/// Which recordings a listing may show: the conditions, each beginning with AND, on the
/// row `p` of a recording in `places`; none takes every one.
pub(super) struct PlaceTest<'a> {
    conditions: &'a str,
    known: HashMap<i64, bool>,
}

impl<'a> PlaceTest<'a> {
    pub(super) fn new(conditions: &'a str) -> Self {
        Self {
            conditions,
            known: HashMap::new(),
        }
    }

    /// Whether there is a recording it may leave out.
    pub(super) fn restricts(&self) -> bool {
        !self.conditions.is_empty()
    }

    pub(super) fn allows(&mut self, conn: &Connection, place: i64) -> Result<bool, Error> {
        if !self.restricts() {
            return Ok(true);
        }
        if let Some(allows) = self.known.get(&place) {
            return Ok(*allows);
        }
        let allows = conn
            .prepare_cached(&format!(
                "SELECT EXISTS(SELECT 1 FROM places p WHERE p.id = ?1 {})",
                self.conditions
            ))?
            .query_row([place], |row| row.get(0))?;
        if self.known.len() == KNOWN {
            self.known.clear();
        }
        self.known.insert(place, allows);
        Ok(allows)
    }
}

/// The one test of a command against a caller's predicates, for a listing and for text
/// attributed to a command alike. A field a command lacks never passes. The patterns are
/// `temp.patterns`; text that strings commands together or redirects matches none of
/// them: `ls*` must not take `ls; rm -rf x`.
pub(super) struct CommandTest<'a> {
    filters: &'a CommandFilters<'a>,
    text: &'a str,

    /// The directory asked for, by number: none passes one that has no number.
    directory: Option<Option<i64>>,

    /// Whether each command line met so far passes.
    lines: HashMap<i64, bool>,
}

impl<'a> CommandTest<'a> {
    pub(super) fn new(
        conn: &Connection,
        filters: &'a CommandFilters<'a>,
        text: &'a str,
    ) -> Result<Self, Error> {
        let directory = filters
            .directory
            .map(|path| {
                conn.prepare_cached("SELECT id FROM dirs WHERE path = ?1")?
                    .query_row([path], |row| row.get(0))
                    .optional()
            })
            .transpose()?;
        Ok(Self {
            filters,
            text,
            directory,
            lines: HashMap::new(),
        })
    }

    /// The number of the directory asked for; none within where no command ran there.
    pub(super) fn directory(&self) -> Option<Option<i64>> {
        self.directory
    }

    /// The text a command line must contain; empty: any.
    pub(super) fn text(&self) -> &'a str {
        self.text
    }

    pub(super) fn has_patterns(&self) -> bool {
        !self.filters.commands.is_empty()
    }

    /// Whether it depends on command lines.
    pub(super) fn reads_lines(&self) -> bool {
        !self.text.is_empty() || self.has_patterns()
    }

    /// Whether only a command's start can fail it.
    pub(super) fn takes_all(&self) -> bool {
        let asked = self.filters;
        !self.reads_lines()
            && asked.exit.is_none()
            && asked.directory.is_none()
            && asked.principal.is_none()
            && asked.min_duration.is_none()
    }

    /// What `block_has` holds of every block with a command that passes.
    pub(super) fn postings(&self) -> Vec<(u8, i64)> {
        let exit = self.filters.exit.filter(|exit| *exit != 0);
        let exit = exit.map(|exit| (EXIT, i64::from(exit)));
        let directory = self.directory.flatten().map(|id| (DIR, id));
        exit.into_iter().chain(directory).collect()
    }

    pub(super) fn passes(
        &mut self,
        conn: &Connection,
        block: &Block,
        row: usize,
    ) -> Result<bool, Error> {
        let asked = self.filters;
        let start = block.starts()?[row];
        if asked.since.is_some_and(|since| start < since)
            || asked.before.is_some_and(|before| start >= before)
        {
            return Ok(false);
        }
        if let Some(exit) = asked.exit
            && block.exit(row)? != Some(exit.into())
        {
            return Ok(false);
        }
        if let Some(directory) = self.directory
            && (directory.is_none() || block.dir(row)? != directory)
        {
            return Ok(false);
        }
        if let Some(least) = asked.min_duration
            && !block
                .end(row)?
                .is_some_and(|end| end >= start && end.saturating_sub(start) >= least)
        {
            return Ok(false);
        }
        if let Some(principal) = asked.principal
            && block.principal(row)?.as_deref() != Some(principal)
        {
            return Ok(false);
        }
        if !self.reads_lines() {
            return Ok(true);
        }
        let Some(line) = block.line(row)? else {
            return Ok(false);
        };
        self.line_passes(conn, line)
    }

    fn line_passes(&mut self, conn: &Connection, line: i64) -> Result<bool, Error> {
        if let Some(passes) = self.lines.get(&line) {
            return Ok(*passes);
        }
        let passes = conn
            .prepare_cached(concat!(
                "SELECT (?2 = '' OR instr(lower(cl.text), lower(?2)) > 0)",
                line_patterns!(),
                " FROM command_lines cl WHERE cl.id = ?1"
            ))?
            .query_row(params![line, self.text], |row| row.get(0))
            .optional()?
            .unwrap_or(false);
        if self.lines.len() == KNOWN {
            self.lines.clear();
        }
        self.lines.insert(line, passes);
        Ok(passes)
    }
}
