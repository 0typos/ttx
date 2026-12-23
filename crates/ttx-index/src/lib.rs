//! The search index: rendered text chunks, content-hashed, with every place
//! each was seen. SQLite with FTS5 in WAL mode; derived and rebuildable
//! from the evidence segments (DISCOVERY decision 12, DELIVERABLES storage).
//!
//! Identical text seen twice is one chunk with two references, which is how
//! "two commands printed the same output" is a fact rather than a search.
//! Derived commands and submissions (ttx-model) are materialised beside the
//! text, replaced per terminal with it, so a search hit can name the
//! command it came from.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Weak};

use std::time::{Duration, Instant};

use rusqlite::{
    Connection, OptionalExtension, ToSql, Transaction, TransactionBehavior, named_params, params,
};
use ttx_id::Id;
use ttx_model::{Command, Coord, OutputBounds, RULE_VERSION, Submission};

mod journal;
mod text_store;
pub use journal::{CommandChange, CommandChanges, CommandCursor, ScopedCommandChanges};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot check available space before rebuilding the index: {0}")]
    CheckSpace(std::io::Error),
    #[error(
        "index schema {from} left unchanged, reserve {required} bytes for the migration ({available} available)"
    )]
    MigrationSpace {
        from: i64,
        required: u64,
        available: u64,
    },
    #[error(
        "deleted text is not yet scrubbed from the index's free pages: reserve {required} bytes to rebuild it ({available} available)"
    )]
    ScrubSpace { required: u64, available: u64 },
    #[error("index database")]
    Sqlite(#[from] rusqlite::Error),
    #[error("the index is damaged: {0}")]
    Damaged(String),
    #[error(
        "another process has the index open: its log still holds deleted text; close it and run `ttx store delete` again"
    )]
    Busy,
    #[error("the index needs a current writer to enable command subscriptions")]
    CommandJournalUnavailable,
    #[error("command history changed or the cursor expired; resync before subscribing")]
    CommandCursorExpired,
    #[error("index schema {found} is newer than the supported schema {supported}")]
    NewerSchema { found: i64, supported: i64 },
    #[error("the live recording's indexed prefix changed")]
    LivePrefixChanged,
    #[error("a command id is already held by another recording")]
    CommandIdHeld,
    #[error("index text could not be compressed")]
    Compress(#[source] std::io::Error),
    #[error(
        "index schema {from} was not carried over and is left as it was: of {old} {what}, {new} were written and {same} read back the same"
    )]
    CarryOver {
        from: i64,
        what: &'static str,
        old: i64,
        new: i64,
        same: i64,
    },
}

// 8: ids are UUID text (decision 52); keys and command ids are derived again.
// 9: commands say how many bytes they wrote.
// 10: commands are linked (P85): what repeats is held once and named by number. Version 9
//     is carried over, not rebuilt.
// 11: a chunk's text is held compressed in text_store and read through the text_chunks
//     view. Versions 9 and 10 are carried over.
/// Index format that this writer would install on opening a store.
pub const SCHEMA_VERSION: i64 = 11;

/// What the write-ahead log is cut back to when the next write starts it again
/// after a checkpoint. One large indexing pass grows the log to the size of its
/// transaction, and without a limit the file stays that large.
const WAL_KEPT: i64 = 64 << 20;

/// Pages the write-ahead log takes before they are copied into the database (P109). A page
/// written again before then is copied once, and an open recording's are written again at
/// nearly every pass: against SQLite's 1000, this halves what is copied. 32 MB, half of
/// [`WAL_KEPT`], so an ordinary log is never cut back only to grow again.
const LOG_PAGES: i64 = 8000;

/// A chunk's text, held once: a zstd frame with a checksum, or the bytes themselves where
/// that would not be smaller, which is exactly when `z` is `len` bytes long.
macro_rules! text_store_sql {
    () => {
        "
CREATE TABLE IF NOT EXISTS text_store (
    id INTEGER PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE,
    len INTEGER NOT NULL,
    z BLOB NOT NULL
);"
    };
}
const TEXT_STORE: &str = text_store_sql!();

const SCHEMA: &str = concat!(
    text_store_sql!(),
    "
-- What FTS5 and every reader read a chunk's text through, as the table of this name
-- held it through version 10.
CREATE VIEW IF NOT EXISTS text_chunks AS
    SELECT id, hash, ttx_unzip(z, len) AS text FROM text_store;
CREATE VIRTUAL TABLE IF NOT EXISTS text_fts USING fts5(
    text, content = 'text_chunks', content_rowid = 'id'
);
-- A recording, named by number wherever its rows are many.
CREATE TABLE IF NOT EXISTS places (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE
);
-- What executions repeat, held once. A number is never used again, so one left
-- dangling reads as nothing and not as another's text.
CREATE TABLE IF NOT EXISTS command_lines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS dirs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS stdios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stdio TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS chunk_refs (
    id INTEGER PRIMARY KEY,
    chunk INTEGER NOT NULL REFERENCES text_store(id),
    place INTEGER NOT NULL,
    kind TEXT NOT NULL,
    first_unix_ns INTEGER NOT NULL,
    last_unix_ns INTEGER NOT NULL,
    from_segment BLOB,
    from_offset INTEGER,
    range_start BLOB,
    range_end BLOB
);
-- One row an execution, under the id it always had.
CREATE TABLE IF NOT EXISTS executions (
    id BLOB PRIMARY KEY,
    place INTEGER NOT NULL,
    start_segment BLOB NOT NULL,
    start_offset INTEGER NOT NULL,
    start_byte INTEGER NOT NULL,
    start_ns INTEGER NOT NULL,
    end_ns INTEGER,
    line INTEGER,
    exit INTEGER,
    dir INTEGER,
    method TEXT NOT NULL,
    submission BLOB,
    rule_version INTEGER NOT NULL,
    principal TEXT,
    pid INTEGER,
    ppid INTEGER,
    stdio INTEGER,
    cid INTEGER,
    output_bytes INTEGER
) WITHOUT ROWID;
-- Sparse launch evidence. Version 10 readers can still use their commands view.
CREATE TABLE IF NOT EXISTS execution_containers (
    id BLOB PRIMARY KEY,
    container TEXT NOT NULL
) WITHOUT ROWID;
-- A command as one row, as the table of that name held it through version 9.
CREATE VIEW IF NOT EXISTS commands AS
    SELECT e.id AS id, p.key AS terminal, e.start_segment AS start_segment,
           e.start_offset AS start_offset, e.start_byte AS start_byte, e.start_ns AS start_ns,
           e.end_ns AS end_ns, l.text AS text, e.exit AS exit, d.path AS cwd,
           e.method AS method, e.submission AS submission, e.rule_version AS rule_version,
           e.principal AS principal, e.pid AS pid, e.ppid AS ppid, s.stdio AS stdio,
           e.cid AS cid, e.output_bytes AS output_bytes
    FROM executions e JOIN places p ON p.id = e.place
    LEFT JOIN command_lines l ON l.id = e.line
    LEFT JOIN dirs d ON d.id = e.dir
    LEFT JOIN stdios s ON s.id = e.stdio;
CREATE TABLE IF NOT EXISTS command_output_bounds (
    id BLOB PRIMARY KEY,
    from_segment BLOB NOT NULL,
    from_offset INTEGER NOT NULL,
    from_byte INTEGER NOT NULL,
    to_segment BLOB NOT NULL,
    to_offset INTEGER NOT NULL,
    to_byte INTEGER NOT NULL,
    first_witness BLOB NOT NULL,
    last_witness BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS submissions (
    id BLOB PRIMARY KEY,
    terminal TEXT NOT NULL,
    segment BLOB NOT NULL,
    offset INTEGER NOT NULL,
    unix_ns INTEGER NOT NULL,
    text TEXT
);
CREATE INDEX IF NOT EXISTS submissions_terminal ON submissions(terminal, unix_ns);
CREATE TABLE IF NOT EXISTS ingested (
    terminal TEXT PRIMARY KEY,
    source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scrub_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    owed INTEGER NOT NULL,
    completed INTEGER NOT NULL
);
-- Older writers may have committed a tombstone without completing its scrub.
INSERT INTO scrub_state
    SELECT 1, EXISTS(SELECT 1 FROM ingested WHERE source = 'deleted'), 0
    WHERE NOT EXISTS (SELECT 1 FROM scrub_state);
CREATE TRIGGER IF NOT EXISTS owe_scrub_on_tombstone AFTER INSERT ON ingested
WHEN NEW.source = 'deleted'
BEGIN
    UPDATE scrub_state SET owed = owed + 1 WHERE singleton = 1;
END;
CREATE TRIGGER IF NOT EXISTS owe_scrub_on_new_tombstone AFTER UPDATE OF source ON ingested
WHEN NEW.source = 'deleted' AND OLD.source != NEW.source
BEGIN
    UPDATE scrub_state SET owed = owed + 1 WHERE singleton = 1;
END;
"
);

/// Made once the rows are in: a version carried over fills its tables first, so
/// no trigger sees the copy and the indexes are built over whole tables.
const AFTER_ROWS: &str = "
CREATE INDEX IF NOT EXISTS chunk_refs_chunk ON chunk_refs(chunk);
CREATE INDEX IF NOT EXISTS chunk_refs_place ON chunk_refs(place);
-- A search walks the references by time, newest or oldest first, without sorting its matches.
CREATE INDEX IF NOT EXISTS chunk_refs_time ON chunk_refs(last_unix_ns);
CREATE INDEX IF NOT EXISTS executions_place ON executions(place, start_ns);
-- The newest commands of every recording, in listing order, without sorting them all.
CREATE INDEX IF NOT EXISTS executions_start ON executions(start_ns, id);
-- The executions of a command line: the text test, and whether a line is still named.
CREATE INDEX IF NOT EXISTS executions_line ON executions(line, start_ns);
CREATE TRIGGER IF NOT EXISTS clear_command_bounds_on_delete AFTER DELETE ON executions
BEGIN
    DELETE FROM command_output_bounds WHERE id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS clear_execution_container AFTER DELETE ON executions
BEGIN
    DELETE FROM execution_containers WHERE id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS clear_command_bounds_on_insert AFTER INSERT ON executions
BEGIN
    DELETE FROM command_output_bounds WHERE id = NEW.id;
END;
";

/// The writer's own: the command lines a transaction took an execution from, to be
/// removed with it where no other names them. A line already noted is not inserted
/// again and ignored: fired from an upsert, a trigger's own conflict rule is not kept.
const WRITER_TEMP: &str = "
CREATE TEMP TABLE displaced_chunks (chunk INTEGER PRIMARY KEY);
CREATE TEMP TABLE derived_commands (id BLOB PRIMARY KEY);
CREATE TEMP TABLE displaced_lines (id INTEGER PRIMARY KEY);
CREATE TEMP TRIGGER displaced_line_on_delete AFTER DELETE ON executions
WHEN OLD.line IS NOT NULL
BEGIN
    INSERT INTO displaced_lines SELECT OLD.line
     WHERE NOT EXISTS (SELECT 1 FROM displaced_lines WHERE id = OLD.line);
END;
CREATE TEMP TRIGGER displaced_line_on_update AFTER UPDATE OF line ON executions
WHEN OLD.line IS NOT NULL AND OLD.line IS NOT NEW.line
BEGIN
    INSERT INTO displaced_lines SELECT OLD.line
     WHERE NOT EXISTS (SELECT 1 FROM displaced_lines WHERE id = OLD.line);
END;
";

/// Version 9's two tables set aside under other names, before the schema makes the new.
const SET_ASIDE_9: &str = "
ALTER TABLE commands RENAME TO commands_v9;
ALTER TABLE chunk_refs RENAME TO chunk_refs_v9;
";

/// Version 9's rows into version 10's tables. Numbers are given in the order the rows
/// are read; a reference keeps its row number, which orders a recording's text.
const CARRY_9: &str = "
INSERT OR IGNORE INTO places(key) SELECT terminal FROM ingested;
INSERT OR IGNORE INTO places(key) SELECT terminal FROM commands_v9;
INSERT OR IGNORE INTO places(key) SELECT terminal FROM chunk_refs_v9;
INSERT OR IGNORE INTO command_lines(text) SELECT text FROM commands_v9 WHERE text IS NOT NULL;
INSERT OR IGNORE INTO dirs(path) SELECT cwd FROM commands_v9 WHERE cwd IS NOT NULL;
INSERT OR IGNORE INTO stdios(stdio) SELECT stdio FROM commands_v9 WHERE stdio IS NOT NULL;
INSERT INTO executions
    SELECT c.id, (SELECT id FROM places WHERE key = c.terminal), c.start_segment,
           c.start_offset, c.start_byte, c.start_ns, c.end_ns,
           (SELECT id FROM command_lines WHERE text = c.text), c.exit,
           (SELECT id FROM dirs WHERE path = c.cwd), c.method, c.submission, c.rule_version,
           c.principal, c.pid, c.ppid, (SELECT id FROM stdios WHERE stdio = c.stdio), c.cid,
           c.output_bytes
    FROM commands_v9 c ORDER BY c.id;
INSERT INTO chunk_refs
    SELECT r.rowid, r.chunk, (SELECT id FROM places WHERE key = r.terminal), r.kind,
           r.first_unix_ns, r.last_unix_ns, r.from_segment, r.from_offset, r.range_start,
           r.range_end
    FROM chunk_refs_v9 r ORDER BY r.rowid;
";

/// How many rows version 9 held, how many version 10 holds, and how many of version 9's
/// read back the same in every column through version 10: three equal numbers, or the
/// carrying over is undone. Of commands.
const CARRIED_COMMANDS: &str = "
SELECT (SELECT count(*) FROM commands_v9), (SELECT count(*) FROM executions),
       (SELECT count(*) FROM commands_v9 o JOIN commands n ON n.id = o.id
         WHERE o.terminal IS n.terminal AND o.start_segment IS n.start_segment
           AND o.start_offset IS n.start_offset AND o.start_byte IS n.start_byte
           AND o.start_ns IS n.start_ns AND o.end_ns IS n.end_ns AND o.text IS n.text
           AND o.exit IS n.exit AND o.cwd IS n.cwd AND o.method IS n.method
           AND o.submission IS n.submission AND o.rule_version IS n.rule_version
           AND o.principal IS n.principal AND o.pid IS n.pid AND o.ppid IS n.ppid
           AND o.stdio IS n.stdio AND o.cid IS n.cid AND o.output_bytes IS n.output_bytes)";
/// The same three numbers of references, a reference found again by its row number.
const CARRIED_REFS: &str = "
SELECT (SELECT count(*) FROM chunk_refs_v9), (SELECT count(*) FROM chunk_refs),
       (SELECT count(*) FROM chunk_refs_v9 o JOIN chunk_refs n ON n.id = o.rowid
          JOIN places p ON p.id = n.place
         WHERE o.terminal IS p.key AND o.chunk IS n.chunk AND o.kind IS n.kind
           AND o.first_unix_ns IS n.first_unix_ns AND o.last_unix_ns IS n.last_unix_ns
           AND o.from_segment IS n.from_segment AND o.from_offset IS n.from_offset
           AND o.range_start IS n.range_start AND o.range_end IS n.range_end)";

/// Fill version 10's tables from the set-aside version 9 ones, prove every row came
/// over, and only then drop the old. An error leaves the transaction to be undone.
fn carry_over_9(tx: &Transaction<'_>) -> Result<(), Error> {
    tx.execute_batch(CARRY_9)?;
    for (what, sql) in [("commands", CARRIED_COMMANDS), ("references", CARRIED_REFS)] {
        let (old, new, same): (i64, i64, i64) =
            tx.query_row(sql, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        if old != new || old != same {
            return Err(Error::CarryOver {
                from: 9,
                what,
                old,
                new,
                same,
            });
        }
    }
    tx.execute_batch("DROP TABLE commands_v9; DROP TABLE chunk_refs_v9;")?;
    Ok(())
}

/// Where and when a chunk was seen.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Seen {
    pub terminal: String,
    /// What the renderer called it: committed, alternate-screen, screen.
    pub kind: String,
    pub first_unix_ns: u64,
    pub last_unix_ns: u64,
    /// The output frame to replay from: segment id and byte offset (from
    /// the frame after the previous chunk's, where these lines began).
    pub from: Option<([u8; 16], u64)>,
    /// The output frame rendering when the chunk was cut: no line of it
    /// came from after there. Not stored in the index.
    pub to: Option<([u8; 16], u64)>,
}

impl Seen {
    /// The inclusive segment bounds when replay crosses a rotation.
    pub fn replay_range(&self) -> Option<([u8; 16], [u8; 16])> {
        let ((start, _), (end, _)) = self.from.zip(self.to)?;
        (start < end).then_some((start, end))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub seen: Seen,
    /// The final segment needed for a range replay.
    pub replay_end: Option<[u8; 16]>,
    /// The command associated with the chunk's rendered interval.
    pub command: Option<String>,
    /// That command's id.
    pub command_id: Option<[u8; 16]>,
    /// Directory and derivation method of the same command, when known.
    pub cwd: Option<String>,
    pub attribution: Option<String>,
    /// The matching chunk with the match marked `[...]`.
    pub snippet: String,
    pub hash: [u8; 32],
}

/// Where a page of a search stopped, and the next resumes: a reference's last
/// sighting and its row.
type SearchCursor = (i64, i64);

/// A login user's search. Only observed terminals need individual owner evidence.
pub struct SearchOwner<'a> {
    pub uid: u32,
    pub observed: &'a [String],
    pub kinds: &'a [String],
}

impl SearchOwner<'_> {
    /// Membership tests against the places table, shared by both searches.
    /// Only a numeric UID and fixed names enter SQL. The final slash keeps
    /// a login such as 10 distinct from 100.
    fn terms(&self, terminals_only: bool) -> Vec<String> {
        let mut terms = vec!["p.key IN (SELECT key FROM temp.allowed)".to_owned()];
        for (kind, dir) in [("pipes", "runs"), ("shells", "owned")] {
            if terminals_only && kind == "pipes" {
                continue;
            }
            if self.kinds.is_empty() || self.kinds.iter().any(|k| k == kind) {
                terms.push(format!("p.key GLOB '{dir}/{}/*'", self.uid));
            }
        }
        terms
    }
}

/// Look up each prefix separately so SQLite can use the places key index.
fn owner_places(terms: &[String]) -> String {
    terms
        .iter()
        .map(|term| format!("SELECT p.id FROM places p WHERE {term}"))
        .collect::<Vec<_>>()
        .join(" UNION ALL ")
}

/// The recordings a search may read, as conditions on a reference `r`.
struct SearchScope<'a> {
    /// Every recording at once, for a walk or a count over many references.
    /// Read it through `filter()`.
    filter: &'a str,

    /// One reference's recording, for a few matches.
    by_row: &'a str,

    /// What selects the recordings `filter` reads from `temp.allowed_places`,
    /// until they are collected there.
    uncollected: Option<&'a str>,

    /// Whether the scope is one owner's share of the index, which a word's matches
    /// across the whole index say little about.
    owner: bool,
}

impl<'a> SearchScope<'a> {
    /// A scope whose one condition stands alone.
    fn plain(filter: &'a str) -> Self {
        Self {
            filter,
            by_row: filter,
            uncollected: None,
            owner: false,
        }
    }

    /// A scope over the many recordings `places` selects. A walk reads them
    /// from one table. `by_row` tests a single recording without them.
    fn held(by_row: &'a str, places: &'a str) -> Self {
        Self {
            filter: "AND r.place IN (SELECT id FROM temp.allowed_places)",
            by_row,
            uncollected: Some(places),
            owner: true,
        }
    }

    /// The condition for many references, its recordings collected on first
    /// use. A search that only tests by row never collects them.
    fn filter(&mut self, index: &Index) -> Result<&'a str, Error> {
        if let Some(places) = self.uncollected.take() {
            index.hold_places(places)?;
        }
        Ok(self.filter)
    }
}

/// Recordings eligible before ordering and limiting a history page.
pub enum HistoryScope<'a> {
    All,
    Keys(&'a [String]),
    Owner(SearchOwner<'a>),
}

/// How one page of a search is taken.
#[derive(Default)]
pub struct SearchPage {
    /// An earlier page's `next`: only hits past it in the order walked. None: from
    /// the newest (or oldest).
    pub after: Option<Vec<u8>>,
    pub oldest_first: bool,
    /// Time for setup and walking history. Checked between stretches so even
    /// a short budget advances to a new cursor. A budgeted first page can
    /// return as soon as a stretch produces hits. A resumed prefix search
    /// can also return a short page when the command filter is sparse.
    pub budget: Option<Duration>,
}

/// One page of hits, in the order asked for.
#[derive(Debug)]
pub struct Hits {
    pub hits: Vec<Hit>,
    /// Where the next page starts, sealed; none: nothing lies further.
    pub next: Option<Vec<u8>>,
}

/// Under this many references, of the matching text or of the recordings searched, a
/// search reads them all and sorts; over it, it walks the references by time. Measured
/// on 5 million synthetic references: a word in half of them is 4 s sorted and under a
/// millisecond walked; a word in 500 is 1 ms sorted and 140 ms walked.
const SORTED: i64 = 20_000;

/// How many of a word's matches an owner's search holds, so that a walk by time tests each
/// of the owner's references against them instead of looking it up in the text index.
/// Other owners' text can hold most of a word's matches, and the walk then passes over
/// many of the owner's references for each hit: one lookup each took 58 s for one word
/// after another user's 550 MB `find /`. Reading 54,000 matches took 7 ms.
const OWNER_MATCHES: i64 = 1 << 20;

// A match set cut short must never be small enough to sort.
const _: () = assert!(OWNER_MATCHES >= SORTED);

pub struct Index {
    conn: Connection,
    live_prefixes: HashMap<String, Weak<()>>,
    /// `SORTED`, but for a test of the walk over a few references.
    sorted: i64,
}

/// The source of a terminal deleted by its owner.
pub const DELETED: &str = "deleted";
/// The source of a run while it is dropped for having expired whole: there only between
/// the two steps of [`Index::retire`].
const RETIRED: &str = "expired";
/// Newly visible lines bounded by a shell's explicit command markers.
pub const COMMAND_SCREEN: &str = "command-screen";
/// What a run's command wrote to one of its destinations (decision 33): `from` is its
/// argument frame, which is where its command starts.
pub const PIPED: &str = "piped";
/// Old archived text may include an unverified file snapshot. Never assign it to a command.
pub const LEGACY_PIPED: &str = "piped-legacy";

/// Choose the innermost/latest command whose interval contains a screen.
/// Spell out the upper bound so the place/start index skips later commands
/// even when the coordinate tie-break below needs both sides of the OR.
const SCREEN_COMMAND: &str = "
    SELECT cm.id FROM executions cm
    WHERE cm.place = r.place AND cm.start_ns <= r.first_unix_ns AND cm.end_ns >= r.last_unix_ns
      AND (cm.start_ns < r.first_unix_ns
           OR (cm.start_ns = r.first_unix_ns
               AND cm.start_segment = coalesce(r.from_segment, r.range_start)
               AND cm.start_offset = r.from_offset))
    ORDER BY cm.start_ns DESC, cm.id DESC LIMIT 1";

/// Everything derived from one terminal's evidence.
#[derive(Debug, Default)]
pub struct Derived {
    pub chunks: Vec<(Seen, String)>,
    pub submissions: Vec<Submission>,
    pub commands: Vec<Command>,
}

/// A stored command, as `ttx index commands` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRow {
    pub id: [u8; 16],
    pub terminal: String,
    pub start_ns: u64,
    pub end_ns: Option<u64>,
    pub text: Option<String>,
    pub exit: Option<i32>,
    pub cwd: Option<String>,
    pub method: String,
    pub principal: Option<String>,
    /// A run's command: the process it was and the one that started it.
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    /// A run's command: where its output pointed, in words.
    pub stdio: Option<String>,
    /// A run's command: which it was to the kernel.
    pub cid: Option<u64>,
    /// The runtime-qualified container ID of the initial launch, when observed.
    pub container: Option<String>,
    /// Bytes it wrote, where that is known.
    pub output_bytes: Option<u64>,
}

/// Metadata predicates applied together before limiting authorized commands.
#[derive(Default, PartialEq, Eq)]
pub struct CommandFilters<'a> {
    pub exit: Option<i32>,
    pub directory: Option<&'a str>,
    pub principal: Option<&'a str>,
    pub since: Option<i64>,
    pub before: Option<i64>,
    pub min_duration: Option<i64>,
    /// GLOB patterns one of which the text, blanks around it ignored, matches; none: any text.
    pub commands: &'a [String],
}

impl CommandFilters<'_> {
    /// The command starts `since` and `before` allow, as a condition on `executions`.
    fn window(&self) -> String {
        let mut range = format!("start_ns >= {}", self.since.unwrap_or(i64::MIN));
        if let Some(before) = self.before {
            range.push_str(&format!(" AND start_ns < {before}"));
        }
        range
    }

    /// The named parameters of `COMMAND_FILTERS`; the patterns go in `temp.patterns`.
    fn params(&self) -> [(&'static str, &dyn ToSql); 6] {
        [
            (":exit", &self.exit),
            (":directory", &self.directory),
            (":principal", &self.principal),
            (":since", &self.since),
            (":before", &self.before),
            (":min_duration", &self.min_duration),
        ]
    }
}

/// An execution `cmd` joined to its command line `cl` and its directory `cd`, which
/// `COMMAND_FILTERS` reads.
const COMMAND_PARTS: &str = "
    LEFT JOIN command_lines cl ON cl.id = cmd.line
    LEFT JOIN dirs cd ON cd.id = cmd.dir";

/// The pattern test on a command line `cl`: `temp.patterns` is empty or one matches.
macro_rules! line_patterns {
    () => {
        "
    AND (NOT EXISTS (SELECT 1 FROM temp.patterns) OR
         (EXISTS (SELECT 1 FROM temp.patterns
                   WHERE trim(cl.text, ' ' || char(9)) GLOB pattern)
          AND NOT (cl.text GLOB '*[;&|`<>]*' OR instr(cl.text, '$(') > 0
                   OR instr(cl.text, char(10)) > 0)))"
    };
}

/// Shared predicates for command rows and hits attributed to a command: an execution
/// `cmd` with its `COMMAND_PARTS`. A field it lacks (NULL) never passes. Text that
/// strings commands together or redirects matches no pattern: `ls*` must not take
/// `ls; rm -rf x`.
const COMMAND_FILTERS: &str = concat!(
    "
    AND (:exit IS NULL OR cmd.exit = :exit)
    AND (:directory IS NULL OR cd.path = :directory)
    AND (:principal IS NULL OR cmd.principal = :principal)
    AND (:since IS NULL OR cmd.start_ns >= :since)
    AND (:before IS NULL OR cmd.start_ns < :before)
    AND (:min_duration IS NULL OR
         (cmd.end_ns >= cmd.start_ns AND cmd.end_ns - cmd.start_ns >= :min_duration))",
    line_patterns!()
);

/// Under this many executions naming the matching command lines, the text test reads
/// them by line; over it, by time. Measured on 11 million rows: by line costs what it
/// reads and sorts (1.2 million: 1.5 s; 5,000: 3 ms), by time nothing where most match.
const TEXT_BY_LINE: i64 = 100_000;
const MATCH_BY_LINE: &str = "AND cmd.line IN (SELECT id FROM temp.lines_hit)";

/// A stored submission, as `ttx index submissions` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmissionRow {
    pub id: [u8; 16],
    pub terminal: String,
    pub unix_ns: u64,
    pub text: Option<String>,
}

/// An evidence coordinate as stored: terminal, segment id, frame offset,
/// byte within the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct At {
    pub terminal: String,
    pub segment: [u8; 16],
    pub offset: u64,
    pub byte: u32,
}

/// SQLite integers are signed; nanosecond clocks fit until 2262.
fn sql_u64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Refuse to reset an index written by a newer binary.
fn check_schema_version(version: i64) -> Result<(), Error> {
    if version > SCHEMA_VERSION {
        return Err(Error::NewerSchema {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(())
}

/// Require space for the copy and for temporary work before renaming anything.
fn migration_space(conn: &Connection, from: i64, available: u64) -> Result<(), Error> {
    let required = rebuild_bytes(conn)?;
    if available < required {
        return Err(Error::MigrationSpace {
            from,
            required,
            available,
        });
    }
    Ok(())
}

/// Refuse a scrub's rebuild that `available` bytes cannot hold.
fn scrub_space(conn: &Connection, available: u64) -> Result<(), Error> {
    let required = rebuild_bytes(conn)?;
    if available < required {
        return Err(Error::ScrubSpace {
            required,
            available,
        });
    }
    Ok(())
}

/// The free bytes a rebuild of the whole database file needs: its copy, and the log the
/// copy is written back through, each as large as the file.
fn rebuild_bytes(conn: &Connection) -> Result<u64, Error> {
    let pages: i64 = conn.pragma_query_value(None, "page_count", |r| r.get(0))?;
    let page_size: i64 = conn.pragma_query_value(None, "page_size", |r| r.get(0))?;
    Ok(pages
        .unsigned_abs()
        .saturating_mul(page_size.unsigned_abs())
        .saturating_mul(2))
}

/// Remove a recording's references from `first` on, noting their chunks for
/// `reclaim_displaced`. None is nothing to remove.
fn drop_refs_from(tx: &Transaction<'_>, place: i64, first: Option<i64>) -> Result<(), Error> {
    let Some(first) = first else { return Ok(()) };
    tx.execute(
        "INSERT OR IGNORE INTO temp.displaced_chunks
         SELECT chunk FROM chunk_refs WHERE place = ?1 AND rowid >= ?2",
        params![place, first],
    )?;
    tx.execute(
        "DELETE FROM chunk_refs WHERE place = ?1 AND rowid >= ?2",
        params![place, first],
    )?;
    Ok(())
}

/// Remove the command lines this transaction took an execution from that no
/// execution names any more: a removed command's text does not stay behind.
fn reclaim_lines(tx: &Transaction<'_>) -> Result<(), Error> {
    tx.execute(
        "DELETE FROM command_lines WHERE id IN (SELECT id FROM temp.displaced_lines)
            AND NOT EXISTS (SELECT 1 FROM executions WHERE line = command_lines.id)",
        [],
    )?;
    tx.execute("DELETE FROM temp.displaced_lines", [])?;
    Ok(())
}

/// Remove only the chunks displaced by this transaction that lost their last reference.
fn reclaim_displaced(tx: &Transaction<'_>) -> Result<(), Error> {
    drop_text(
        tx,
        "SELECT chunk FROM temp.displaced_chunks AS displaced
        WHERE NOT EXISTS (SELECT 1 FROM chunk_refs WHERE chunk = displaced.chunk)",
    )?;
    tx.execute("DELETE FROM temp.displaced_chunks", [])?;
    Ok(())
}

/// Take the chunks `orphans` selects out of the FTS index and the store. FTS5 takes a
/// chunk out word by word from its text, so a chunk whose text no longer reads back,
/// damaged on disk, cannot be taken out that way. Then every such chunk in the store goes
/// with its references, and the FTS index is made again from the rest: a deletion
/// completes even so.
fn drop_text(tx: &Transaction<'_>, orphans: &str) -> Result<(), Error> {
    let unindexed = tx.execute(
        &format!(
            "INSERT INTO text_fts(text_fts, rowid, text)
                  SELECT 'delete', id, text FROM text_chunks WHERE id IN ({orphans})"
        ),
        [],
    );
    // Only a chunk that no longer reads back is worked past, and only while the
    // transaction is still open: any other failure is the deletion's.
    let rebuild = match unindexed {
        Ok(_) => false,
        Err(e) if !text_store::unreadable(&e) || tx.is_autocommit() => return Err(e.into()),
        Err(e) => match text_store::drop_unreadable(tx)? {
            0 => return Err(e.into()),
            dropped => {
                eprintln!(
                    "ttx index: {dropped} stored chunks no longer read back; \
                     dropped with every reference to them"
                );
                true
            }
        },
    };
    tx.execute(
        &format!("DELETE FROM text_store WHERE id IN ({orphans})"),
        [],
    )?;
    if rebuild {
        tx.execute("INSERT INTO text_fts(text_fts) VALUES ('rebuild')", [])?;
    }
    Ok(())
}

/// A text reference as its row holds it, less the recording: what a pass
/// compares to leave an unchanged row unwritten.
type RefRow = (
    i64,
    String,
    i64,
    i64,
    Option<Vec<u8>>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

/// Write a command only where it is new or a column differs; an unchanged row
/// costs no page. A row of another recording is never taken over.
const UPSERT_COMMAND: &str = "
    INSERT INTO executions(id, place, start_segment, start_offset,
        start_byte, start_ns, end_ns, line, exit, dir, method, submission,
        rule_version, principal, pid, ppid, stdio, cid, output_bytes)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
    ON CONFLICT(id) DO UPDATE SET
        start_segment = excluded.start_segment, start_offset = excluded.start_offset,
        start_byte = excluded.start_byte, start_ns = excluded.start_ns,
        end_ns = excluded.end_ns, line = excluded.line, exit = excluded.exit,
        dir = excluded.dir, method = excluded.method, submission = excluded.submission,
        rule_version = excluded.rule_version, principal = excluded.principal,
        pid = excluded.pid, ppid = excluded.ppid, stdio = excluded.stdio,
        cid = excluded.cid, output_bytes = excluded.output_bytes
    WHERE place = excluded.place AND (
        start_segment IS NOT excluded.start_segment OR start_offset IS NOT excluded.start_offset
        OR start_byte IS NOT excluded.start_byte OR start_ns IS NOT excluded.start_ns
        OR end_ns IS NOT excluded.end_ns OR line IS NOT excluded.line
        OR exit IS NOT excluded.exit OR dir IS NOT excluded.dir
        OR method IS NOT excluded.method OR submission IS NOT excluded.submission
        OR rule_version IS NOT excluded.rule_version OR principal IS NOT excluded.principal
        OR pid IS NOT excluded.pid OR ppid IS NOT excluded.ppid
        OR stdio IS NOT excluded.stdio OR cid IS NOT excluded.cid
        OR output_bytes IS NOT excluded.output_bytes)";

/// Look up or insert a repeated value once: a refused insert would still move the
/// table's sequence, which is a written page.
const FIND_LINE: &str = "SELECT id FROM command_lines WHERE text = ?1";
const INSERT_LINE: &str = "INSERT INTO command_lines(text) VALUES (?1)";
/// As `FIND_LINE`/`INSERT_LINE`, of a directory.
const FIND_DIR: &str = "SELECT id FROM dirs WHERE path = ?1";
const INSERT_DIR: &str = "INSERT INTO dirs(path) VALUES (?1)";
/// As `FIND_LINE`/`INSERT_LINE`, of where output pointed.
const FIND_STDIO: &str = "SELECT id FROM stdios WHERE stdio = ?1";
const INSERT_STDIO: &str = "INSERT INTO stdios(stdio) VALUES (?1)";

/// The same for a command's output bounds.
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

/// Exact comparisons keep late corrections safe. Share unchanged blocks so a new
/// snapshot does not copy every command string in a long-lived shell.
struct LiveRows<T>(Vec<Arc<[T]>>);

impl<T: Eq + Clone> LiveRows<T> {
    fn snapshot(rows: &[T], previous: Option<&Self>) -> Self {
        Self(
            rows.chunks(256)
                .enumerate()
                .map(|(i, block)| {
                    previous
                        .and_then(|old| old.0.get(i))
                        .filter(|held| held.as_ref() == block)
                        .cloned()
                        .unwrap_or_else(|| Arc::from(block))
                })
                .collect(),
        )
    }

    fn rows(&self) -> impl Iterator<Item = &T> {
        self.0.iter().flat_map(|block| block.iter())
    }

    fn shared(&self, rows: &[T]) -> usize {
        self.rows()
            .zip(rows)
            .take_while(|(old, new)| old == new)
            .count()
    }
}

/// The ids in a replay's `tail` that repeat one in its `committed` rows. Built from the
/// tail, which is one slice's worth, and scanned against the committed rows.
fn repeated(committed: impl Iterator<Item = Id>, tail: impl Iterator<Item = Id>) -> HashSet<Id> {
    let tail: HashSet<Id> = tail.collect();
    committed.filter(|id| tail.contains(id)).collect()
}

/// A committed text prefix from an earlier live index snapshot.
pub struct LivePrefix {
    commands: LiveRows<Command>,
    submissions: LiveRows<Submission>,
    terminal: String,
    source: String,
    last_ref: i64,
    committed: usize,
    revision: Arc<()>,
    data_version: i64,

    /// A replay that has not reached the end of what the index held: rows after the
    /// prefix may still be the earlier rendering's, until the call that finishes it.
    replaying: bool,
}

impl LivePrefix {
    /// The number of text chunks that the index already holds.
    pub fn committed(&self) -> usize {
        self.committed
    }
}

impl Error {
    /// Whether this says the index file itself is damaged (P98), not that it is busy,
    /// short of room or of another layout: only a rebuild mends that.
    pub fn is_damage(&self) -> bool {
        use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
        match self {
            Error::Damaged(_) => true,
            Error::Sqlite(rusqlite::Error::SqliteFailure(e, _)) => {
                matches!(e.code, DatabaseCorrupt | NotADatabase)
            }
            _ => false,
        }
    }
}

impl Index {
    /// Look the whole file over for damage (P98): SQLite's quick check, which reads every
    /// page and holds the index for as long. The first fault found is the error.
    pub fn check(&self) -> Result<(), Error> {
        let found: String = self
            .conn
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if found == "ok" {
            Ok(())
        } else {
            Err(Error::Damaged(found))
        }
    }

    pub fn open(path: &Path) -> Result<Index, Error> {
        let mut conn = Connection::open(path)?;
        // Two indexers at once wait for each other instead of failing.
        conn.busy_timeout(Duration::from_secs(30))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        check_schema_version(version)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "journal_size_limit", WAL_KEPT)?;
        conn.pragma_update(None, "wal_autocheckpoint", LOG_PAGES)?;
        // Deleted text is overwritten, not left in free pages.
        conn.pragma_update(None, "secure_delete", "ON")?;
        text_store::register(&conn)?;
        // Statement journals during a carry can be as large as the original database.
        // Ordinary journal comparisons hold command metadata only in memory.
        let migrating = matches!(version, 9 | 10);
        conn.pragma_update(
            None,
            "temp_store",
            if migrating { "FILE" } else { "MEMORY" },
        )?;
        // The index is derived: a layout older than 9 is dropped and rebuilt by
        // the next `ttx index build`. Versions 9 and 10 are carried over, since a
        // rebuild cannot derive again what expired raw showed and never scrolled off, where
        // it expired before screens were kept (P108).
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        check_schema_version(version)?;
        let carrying = matches!(version, 9 | 10);
        if carrying {
            // Room for the carry, and for the rebuild that hands the plain text's pages back.
            let space = rustix::fs::statvfs(path).map_err(|e| Error::CheckSpace(e.into()))?;
            migration_space(&tx, version, space.f_bavail.saturating_mul(space.f_frsize))?;
        }
        if version == 9 {
            tx.execute_batch(SET_ASIDE_9)?;
        }
        // Version 9 holds its text as version 10 does.
        if carrying {
            text_store::carry(&tx, version)?;
        } else if version < SCHEMA_VERSION {
            tx.execute_batch(
                "DROP TABLE IF EXISTS text_fts; DROP TABLE IF EXISTS chunk_refs;
                 DROP TABLE IF EXISTS text_chunks; DROP TABLE IF EXISTS commands;
                 DROP TABLE IF EXISTS command_output_bounds;
                 DROP TABLE IF EXISTS execution_containers;
                 DROP TABLE IF EXISTS command_events; DROP TABLE IF EXISTS command_journal;
                 DROP TABLE IF EXISTS command_cursor_key;
                 DROP TABLE IF EXISTS submissions; DROP TABLE IF EXISTS ingested;",
            )?;
        }
        tx.execute_batch(SCHEMA)?;
        if version == 9 {
            carry_over_9(&tx)?;
        }
        if carrying {
            text_store::check_references(&tx, version)?;
            // The plain text's pages are free (and zeroed) now, and the file keeps them
            // until it is rebuilt: the carry owes a scrub, as a deletion does.
            tx.execute(
                "UPDATE scrub_state SET owed = owed + 1 WHERE singleton = 1",
                [],
            )?;
        }
        tx.execute_batch(AFTER_ROWS)?;
        journal::open(&tx)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        if carrying {
            // The log now holds the whole carrying over: hand its space back. A reader
            // in the way only leaves that to a later checkpoint.
            let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        }
        if migrating {
            conn.pragma_update(None, "temp_store", "MEMORY")?;
        }
        journal::prepare_temp(&conn)?;
        conn.execute_batch(WRITER_TEMP)?;
        let mut index = Index {
            conn,
            live_prefixes: HashMap::new(),
            sorted: SORTED,
        };
        if carrying {
            // Run the scrub the carry owes now. One that cannot finish, for space or for a
            // reader in the way, stays owed, and the indexer runs it after its next pass.
            let _ = index.scrub_pending();
        }
        Ok(index)
    }

    /// Check a prefix before deriving just its remaining text. A different
    /// writer or a scrub can renumber the SQLite rowids behind the cursor.
    pub fn prefix_is_current(
        &self,
        prefix: &LivePrefix,
        source: Option<&str>,
    ) -> Result<bool, Error> {
        let version = self
            .conn
            .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))?;
        Ok(self.knows_prefix(prefix)
            && version == prefix.data_version
            && source == Some(prefix.source.as_str()))
    }

    /// Forget cursors whose indexing sessions have ended or gone idle.
    pub fn prune_live_prefixes(&mut self) {
        self.live_prefixes
            .retain(|_, revision| revision.strong_count() != 0);
    }

    /// Check that the token comes from the latest replacement on this connection.
    fn knows_prefix(&self, prefix: &LivePrefix) -> bool {
        self.live_prefixes
            .get(&prefix.terminal)
            .is_some_and(|revision| Weak::ptr_eq(revision, &Arc::downgrade(&prefix.revision)))
    }

    /// A word that differs whenever the command journal has moved: its
    /// generation and its newest entry.
    pub fn command_head(&self) -> Result<String, Error> {
        Ok(self.conn.query_row(
            "SELECT hex(epoch) || '-' ||
                    coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'command_events'), 0)
             FROM command_journal",
            [],
            |row| row.get(0),
        )?)
    }

    /// The source description recorded when `terminal` was last ingested
    /// (the caller's choice, e.g. its segment list and sizes).
    pub fn ingested(&self, terminal: &str) -> Result<Option<String>, Error> {
        self.conn
            .query_row(
                "SELECT source FROM ingested WHERE terminal = ?1",
                [terminal],
                |r| r.get(0),
            )
            .optional()
            .map_err(Error::from)
    }

    /// Replace everything recorded for `terminal` and reclaim its orphaned chunks atomically.
    /// The supplied recording key also scopes the new text chunks.
    pub fn replace(&mut self, terminal: &str, source: &str, d: &Derived) -> Result<(), Error> {
        self.replace_from(terminal, source, d, None, 0, false)?;
        self.live_prefixes.remove(terminal);
        Ok(())
    }

    /// Replace a live text tail and keep its previously confirmed prefix. The first
    /// `new_committed` text chunks in `d` become part of the confirmed prefix. A `partial`
    /// derivation stops partway through what the recording holds, as a slice of a replay
    /// does: only its confirmed chunks are written, and the text the index holds after those
    /// they repeat is left for a later call.
    pub fn replace_live(
        &mut self,
        terminal: &str,
        source: &str,
        d: &Derived,
        prefix: Option<&LivePrefix>,
        new_committed: usize,
        partial: bool,
    ) -> Result<LivePrefix, Error> {
        if prefix.is_some_and(|prefix| !self.knows_prefix(prefix)) {
            return Err(Error::LivePrefixChanged);
        }
        if d.chunks.iter().any(|(seen, _)| seen.terminal != terminal) {
            return Err(Error::LivePrefixChanged);
        }
        let (last_ref, data_version, replaying) =
            self.replace_from(terminal, source, d, prefix, new_committed, partial)?;
        let revision = Arc::new(());
        self.live_prefixes
            .insert(terminal.to_owned(), Arc::downgrade(&revision));
        Ok(LivePrefix {
            commands: LiveRows::snapshot(&d.commands, prefix.map(|p| &p.commands)),
            submissions: LiveRows::snapshot(&d.submissions, prefix.map(|p| &p.submissions)),
            terminal: terminal.to_owned(),
            source: source.to_owned(),
            last_ref,
            committed: prefix.map_or(0, LivePrefix::committed) + new_committed,
            revision,
            data_version,
            replaying,
        })
    }

    /// Replace text after an optional live prefix, with complete command metadata. Returns
    /// the last chunk ref, the data version, and whether a replay goes on past this call.
    fn replace_from(
        &mut self,
        terminal: &str,
        source: &str,
        d: &Derived,
        prefix: Option<&LivePrefix>,
        new_committed: usize,
        partial: bool,
    ) -> Result<(i64, i64, bool), Error> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = Self::replace_in(&tx, terminal, source, d, prefix, new_committed, partial)?;
        tx.commit()?;
        Ok(done)
    }

    /// [`Index::replace_from`] within the caller's write transaction, which the caller
    /// commits: a replacement that must be one with what is decided or undone around it.
    fn replace_in(
        tx: &Transaction<'_>,
        terminal: &str,
        source: &str,
        d: &Derived,
        prefix: Option<&LivePrefix>,
        new_committed: usize,
        partial: bool,
    ) -> Result<(i64, i64, bool), Error> {
        let data_version =
            tx.pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))?;
        if let Some(prefix) = prefix {
            let stored = tx
                .query_row(
                    "SELECT source FROM ingested WHERE terminal = ?1",
                    [terminal],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            if prefix.terminal != terminal
                || stored.as_deref() != Some(prefix.source.as_str())
                || data_version != prefix.data_version
            {
                return Err(Error::LivePrefixChanged);
            }
        }
        if new_committed > d.chunks.len() {
            return Err(Error::LivePrefixChanged);
        }
        let last_ref = prefix.map_or(0, |prefix| prefix.last_ref);
        // A replay renders a recording the index already holds, a slice at a time. The rows
        // it has not reached stay, so readers and the journal see no gap, until the call
        // that finishes it removes what the recording no longer holds.
        let replaying = prefix.map_or(partial, |prefix| prefix.replaying);
        let finishing = replaying && !partial && prefix.is_some();
        let (first_command, first_submission) = if let Some(old) = prefix {
            let first = old.commands.shared(&d.commands);
            let mut ids = tx.prepare_cached("INSERT INTO temp.derived_commands VALUES (?1)")?;
            for c in old.commands.rows().skip(first) {
                ids.execute([c.id.to_bytes().as_slice()])?;
            }
            if replaying {
                // The earlier rendering's rows that this call reaches are compared and
                // replaced with the tail's. A tail id that repeats a committed row keeps that
                // row, so the held check below refuses it as it refuses a live tail's.
                let repeats = repeated(
                    d.commands[..first].iter().map(|c| c.id),
                    d.commands[first..].iter().map(|c| c.id),
                );
                let mut reached =
                    tx.prepare_cached("INSERT OR IGNORE INTO temp.derived_commands VALUES (?1)")?;
                for c in d.commands[first..]
                    .iter()
                    .filter(|c| !repeats.contains(&c.id))
                {
                    reached.execute([c.id.to_bytes().as_slice()])?;
                }
            }
            (first, old.submissions.shared(&d.submissions))
        } else {
            (0, 0)
        };
        // The call that finishes a replay compares all the recording's commands, as a whole
        // replacement does, so the journal sees the rows it removes.
        let tail = prefix.is_some() && !finishing;
        journal::before_replace(tx, terminal, source == DELETED, tail)?;
        let place = Self::place(tx, terminal)?;

        let mut remove =
            tx.prepare_cached("DELETE FROM submissions WHERE id=?1 AND terminal=?2")?;
        if let Some(old) = prefix {
            tx.execute("DELETE FROM executions WHERE id IN (SELECT id FROM temp.derived_commands) AND +place=?1",[place])?;
            tx.execute("DELETE FROM temp.derived_commands", [])?;
            for row in old.submissions.rows().skip(first_submission) {
                remove.execute(params![row.id.to_bytes().as_slice(), terminal])?;
            }
        }
        if replaying {
            // As with commands, a repeat of a committed submission keeps its row and fails to
            // insert, as a live tail's does.
            let repeats = repeated(
                d.submissions[..first_submission].iter().map(|s| s.id),
                d.submissions[first_submission..].iter().map(|s| s.id),
            );
            for row in d.submissions[first_submission..]
                .iter()
                .filter(|s| !repeats.contains(&s.id))
            {
                remove.execute(params![row.id.to_bytes().as_slice(), terminal])?;
            }
        }
        if finishing {
            let derived: HashSet<[u8; 16]> =
                d.submissions.iter().map(|s| s.id.to_bytes()).collect();
            let held: Vec<[u8; 16]> = tx
                .prepare_cached("SELECT id FROM submissions WHERE terminal = ?1")?
                .query_map([terminal], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
            for id in held.iter().filter(|id| !derived.contains(*id)) {
                remove.execute(params![id.as_slice(), terminal])?;
            }
        }
        drop(remove);
        // A repeated id within the recording fails here, as it did on insert.
        {
            let mut add_derived =
                tx.prepare_cached("INSERT INTO temp.derived_commands VALUES (?1)")?;
            for c in &d.commands[first_command..] {
                add_derived.execute([c.id.to_bytes().as_slice()])?;
            }
        }
        let held: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.derived_commands d CROSS JOIN executions e
                ON e.id=d.id WHERE e.place != ?1 OR ?2)",
            params![place, prefix.is_some()],
            |row| row.get(0),
        )?;
        if held {
            return Err(Error::CommandIdHeld);
        }
        if finishing {
            let mut committed =
                tx.prepare_cached("INSERT INTO temp.derived_commands VALUES (?1)")?;
            for c in &d.commands[..first_command] {
                committed.execute([c.id.to_bytes().as_slice()])?;
            }
        }
        if prefix.is_none() && !replaying || finishing {
            tx.execute(
                "DELETE FROM executions WHERE place = ?1 AND id NOT IN (SELECT id FROM temp.derived_commands)",
                [place],
            )?;
        }
        if prefix.is_none() && !replaying {
            tx.execute("DELETE FROM submissions WHERE terminal = ?1", [terminal])?;
        }
        {
            let mut lines_cache: HashMap<&str, i64> = HashMap::new();
            let mut dirs_cache: HashMap<&str, i64> = HashMap::new();
            let mut stdios_cache: HashMap<&str, i64> = HashMap::new();
            let mut find_line = tx.prepare_cached(FIND_LINE)?;
            let mut ins_line = tx.prepare_cached(INSERT_LINE)?;
            let mut find_dir = tx.prepare_cached(FIND_DIR)?;
            let mut ins_dir = tx.prepare_cached(INSERT_DIR)?;
            let mut find_stdio = tx.prepare_cached(FIND_STDIO)?;
            let mut ins_stdio = tx.prepare_cached(INSERT_STDIO)?;
            let mut upsert_cmd = tx.prepare_cached(UPSERT_COMMAND)?;
            let mut upsert_container = tx.prepare_cached(
                "INSERT INTO execution_containers(id, container) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET container = excluded.container
                 WHERE container IS NOT excluded.container",
            )?;

            // Replacing a live tail already deleted its old executions. For
            // a full replacement only clear labels the journal actually saw.
            let clear_containers = prefix.is_none() && tx.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.previous_commands WHERE container IS NOT NULL)"
            )?.query_row([], |row| row.get::<_, bool>(0))?;
            let mut delete_container =
                tx.prepare_cached("DELETE FROM execution_containers WHERE id = ?1")?;
            let mut delete_bounds =
                tx.prepare_cached("DELETE FROM command_output_bounds WHERE id = ?1")?;
            let mut upsert_bounds = tx.prepare_cached(UPSERT_BOUNDS)?;
            fn intern<'a>(
                cache: &mut HashMap<&'a str, i64>,
                find: &mut rusqlite::CachedStatement<'_>,
                ins: &mut rusqlite::CachedStatement<'_>,
                tx: &Transaction<'_>,
                value: Option<&'a str>,
            ) -> Result<Option<i64>, Error> {
                let Some(v) = value else {
                    return Ok(None);
                };
                if let Some(&id) = cache.get(v) {
                    return Ok(Some(id));
                }
                let id = match find.query_row([v], |r| r.get(0)).optional()? {
                    Some(id) => id,
                    None => {
                        ins.execute([v])?;
                        tx.last_insert_rowid()
                    }
                };
                cache.insert(v, id);
                Ok(Some(id))
            }
            for c in &d.commands[first_command..] {
                let line_id = intern(
                    &mut lines_cache,
                    &mut find_line,
                    &mut ins_line,
                    tx,
                    c.text.as_deref(),
                )?;
                let dir_id = intern(
                    &mut dirs_cache,
                    &mut find_dir,
                    &mut ins_dir,
                    tx,
                    c.cwd.as_deref(),
                )?;
                let stdio_id = intern(
                    &mut stdios_cache,
                    &mut find_stdio,
                    &mut ins_stdio,
                    tx,
                    c.stdio.as_deref(),
                )?;
                let id_bytes = c.id.to_bytes();
                let start_seg = c.start.segment.to_bytes();
                let sub_bytes = c.submission.map(|s| s.to_bytes());
                upsert_cmd.execute(params![
                    id_bytes.as_slice(),
                    place,
                    start_seg.as_slice(),
                    sql_u64(c.start.offset),
                    c.start.byte,
                    sql_u64(c.start_ns),
                    c.end_ns.map(sql_u64),
                    line_id,
                    c.exit,
                    dir_id,
                    c.method.name(),
                    sub_bytes.as_ref().map(|b| b.as_slice()),
                    RULE_VERSION,
                    c.principal,
                    c.pid,
                    c.ppid,
                    stdio_id,
                    // A kernel time in nanoseconds: well inside a signed 64-bit integer.
                    c.cid.map(|cid| cid as i64),
                    c.output_bytes.map(sql_u64),
                ])?;
                if let Some(container) = &c.container {
                    upsert_container.execute(params![id_bytes.as_slice(), container])?;
                } else if clear_containers {
                    delete_container.execute([id_bytes.as_slice()])?;
                }

                // The insert trigger clears a new command's bounds; a kept row's are compared here.
                let Some(bounds) = c.output else {
                    delete_bounds.execute([id_bytes.as_slice()])?;
                    continue;
                };
                let from_seg = bounds.from.segment.to_bytes();
                let to_seg = bounds.to.segment.to_bytes();
                let first_w = bounds.first_witness.to_bytes();
                let last_w = bounds.last_witness.to_bytes();
                upsert_bounds.execute(params![
                    id_bytes.as_slice(),
                    from_seg.as_slice(),
                    sql_u64(bounds.from.offset),
                    bounds.from.byte,
                    to_seg.as_slice(),
                    sql_u64(bounds.to.offset),
                    bounds.to.byte,
                    first_w.as_slice(),
                    last_w.as_slice(),
                ])?;
            }
        }
        {
            let mut ins_sub = tx.prepare_cached(
                "INSERT INTO submissions(id, terminal, segment, offset, unix_ns, text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for s in &d.submissions[first_submission..] {
                let id_bytes = s.id.to_bytes();
                let seg_bytes = s.at.segment.to_bytes();
                ins_sub.execute(params![
                    id_bytes.as_slice(),
                    terminal,
                    seg_bytes.as_slice(),
                    sql_u64(s.at.offset),
                    sql_u64(s.unix_ns),
                    s.text,
                ])?;
            }
        }

        let chunks = if partial {
            &d.chunks[..new_committed]
        } else {
            &d.chunks
        };
        let last_ref = Self::replace_chunks(tx, place, chunks, last_ref, new_committed, partial)?;
        tx.execute(
            "INSERT INTO ingested(terminal, source) VALUES (?1, ?2)
             ON CONFLICT(terminal) DO UPDATE SET source = excluded.source
             WHERE source IS NOT excluded.source",
            [terminal, source],
        )?;
        journal::after_replace(tx, terminal, source == DELETED, tail)?;
        tx.execute("DELETE FROM temp.derived_commands", [])?;
        reclaim_displaced(tx)?;
        reclaim_lines(tx)?;
        Ok((last_ref, data_version, replaying && partial))
    }

    /// Refresh only searchable terminal text while host facts are still replaying.
    /// The provisional source forces a full derivation even after an interrupted
    /// startup. Commands, submissions and their change cursor stay authoritative.
    pub fn preview_text(&mut self, terminal: &str, chunks: &[(Seen, String)]) -> Result<(), Error> {
        if chunks.iter().any(|(seen, _)| seen.terminal != terminal) {
            return Err(Error::LivePrefixChanged);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "INSERT INTO ingested(terminal, source) VALUES (?1, 'live text, pending')
             ON CONFLICT(terminal) DO UPDATE SET source = excluded.source
             WHERE source != ?2",
            params![terminal, DELETED],
        )?;
        if changed == 0 {
            return Ok(());
        }
        let place = Self::place(&tx, terminal)?;
        Self::replace_chunks(&tx, place, chunks, 0, 0, false)?;
        reclaim_displaced(&tx)?;
        tx.commit()?;
        self.live_prefixes.remove(terminal);
        Ok(())
    }

    /// Resolve the recording once for all rows in this transaction.
    fn place(tx: &Transaction<'_>, terminal: &str) -> Result<i64, Error> {
        tx.execute(
            "INSERT INTO places(key) VALUES (?1) ON CONFLICT DO NOTHING",
            [terminal],
        )?;
        let place: i64 =
            tx.query_row("SELECT id FROM places WHERE key = ?1", [terminal], |row| {
                row.get(0)
            })?;
        Ok(place)
    }

    /// Replace the text tail and return the last reference confirmed by this pass.
    fn replace_chunks(
        tx: &Transaction<'_>,
        place: i64,
        chunks: &[(Seen, String)],
        last_ref: i64,
        new_committed: usize,
        partial: bool,
    ) -> Result<i64, Error> {
        // References after the prefix, oldest first: those the derived ones
        // repeat in order from the front are left as they are, so a recording
        // that only grew writes only its new rows. One past them tells where
        // any others begin.
        let read = i64::try_from(chunks.len()).map_or(i64::MAX, |n| n.saturating_add(1));
        let mut kept = {
            let mut rows = tx.prepare_cached(
                "SELECT rowid, chunk, kind, first_unix_ns, last_unix_ns,
                        from_segment, from_offset, range_start, range_end
                 FROM chunk_refs WHERE place = ?1 AND rowid > ?2 ORDER BY rowid LIMIT ?3",
            )?;
            rows.query_map(params![place, last_ref, read], |r| {
                let row: RefRow = (
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                );
                Ok((r.get::<_, i64>(0)?, row))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .peekable()
        };
        let mut matching = true;
        let mut last_ref = last_ref;
        let mut chunk_cache: HashMap<[u8; 32], i64> = HashMap::new();
        let mut find_chunk = tx.prepare_cached("SELECT id FROM text_store WHERE hash = ?1")?;
        let mut ins_chunk =
            tx.prepare_cached("INSERT INTO text_store(hash, len, z) VALUES (?1, ?2, ?3)")?;
        let mut packer = text_store::Packer::new()?;
        let mut ins_fts = tx.prepare_cached("INSERT INTO text_fts(rowid, text) VALUES (?1, ?2)")?;
        let mut ins_ref = tx.prepare_cached(
            "INSERT INTO chunk_refs(chunk, place, kind, first_unix_ns, last_unix_ns,
                from_segment, from_offset, range_start, range_end)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        for (position, (seen, text)) in chunks.iter().enumerate() {
            let hash = *blake3::hash(text.as_bytes()).as_bytes();
            let id = if let Some(&id) = chunk_cache.get(&hash) {
                id
            } else {
                let id = match find_chunk
                    .query_row([hash.as_slice()], |r| r.get(0))
                    .optional()?
                {
                    Some(id) => id,
                    None => {
                        let len = i64::try_from(text.len()).unwrap_or(i64::MAX);
                        ins_chunk.execute(params![hash.as_slice(), len, packer.pack(text)?])?;
                        let id = tx.last_insert_rowid();
                        ins_fts.execute(params![id, text])?;
                        id
                    }
                };
                chunk_cache.insert(hash, id);
                id
            };
            let range = seen.replay_range();
            let first_ns = sql_u64(seen.first_unix_ns);
            let last_ns = sql_u64(seen.last_unix_ns);
            let from_seg = seen.from.filter(|_| range.is_none()).map(|(s, _)| s);
            let from_off = seen.from.map(|(_, o)| sql_u64(o));
            let range_start = range.map(|(start, _)| start);
            let range_end = range.map(|(_, end)| end);
            let rowid = match kept.next_if(|(_, held)| {
                matching
                    && held.0 == id
                    && held.1 == seen.kind
                    && held.2 == first_ns
                    && held.3 == last_ns
                    && held.4.as_deref() == from_seg.as_ref().map(|s| s.as_slice())
                    && held.5 == from_off
                    && held.6.as_deref() == range_start.as_ref().map(|s| s.as_slice())
                    && held.7.as_deref() == range_end.as_ref().map(|s| s.as_slice())
            }) {
                Some((rowid, _)) => rowid,
                None => {
                    if matching {
                        matching = false;
                        drop_refs_from(tx, place, kept.peek().map(|(rowid, _)| *rowid))?;
                        // Release remaining kept rows eagerly once prefix diverges.
                        kept = Vec::new().into_iter().peekable();
                    }
                    ins_ref.execute(params![
                        id,
                        place,
                        seen.kind.as_str(),
                        first_ns,
                        last_ns,
                        from_seg.as_ref().map(|s| s.as_slice()),
                        from_off,
                        range_start.as_ref().map(|s| s.as_slice()),
                        range_end.as_ref().map(|s| s.as_slice()),
                    ])?;
                    tx.last_insert_rowid()
                }
            };
            if position < new_committed {
                last_ref = rowid;
            }
        }
        // A partial derivation that repeated all it had leaves the rest for a later call.
        if matching && !partial {
            drop_refs_from(tx, place, kept.peek().map(|(rowid, _)| *rowid))?;
        }
        Ok(last_ref)
    }

    /// A run's command's kernel id (decision 33), by which what it wrote is found.
    pub fn command_cid(&self, terminal: &str, id: Id) -> Result<Option<u64>, Error> {
        Ok(self
            .conn
            .query_row(
                "SELECT cid FROM commands WHERE terminal = ?1 AND id = ?2",
                params![terminal, id.to_bytes().as_slice()],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten()
            .map(|cid| cid as u64))
    }

    /// Look up verified endpoints by both recording and command identity.
    /// Old read-only indexes have no bounds until the writer opens and rebuilds them.
    pub fn command_output_bounds(
        &self,
        terminal: &str,
        id: Id,
    ) -> Result<Option<OutputBounds>, Error> {
        let has_bounds: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema
             WHERE type = 'table' AND name = 'command_output_bounds')",
            [],
            |row| row.get(0),
        )?;
        if !has_bounds {
            return Ok(None);
        }
        Ok(self.conn.query_row(
            "SELECT b.from_segment, b.from_offset, b.from_byte, b.to_segment, b.to_offset, b.to_byte,
                    b.first_witness, b.last_witness
             FROM command_output_bounds b JOIN commands c ON c.id = b.id
             WHERE c.terminal = ?1 AND b.id = ?2 AND b.from_offset >= 0 AND b.to_offset >= 0",
            params![terminal, id.to_bytes().as_slice()],
            |row| {
                let from = Coord {
                    segment: Id::from_bytes(row.get(0)?),
                    offset: row.get::<_, i64>(1)? as u64,
                    byte: row.get(2)?,
                };
                let to = Coord {
                    segment: Id::from_bytes(row.get(3)?),
                    offset: row.get::<_, i64>(4)? as u64,
                    byte: row.get(5)?,
                };
                Ok(OutputBounds::new(from, to, Id::from_bytes(row.get(6)?), Id::from_bytes(row.get(7)?)))
            },
        ).optional()?.flatten())
    }

    /// Mark `terminal` deleted: everything derived from it goes, and
    /// [`Index::scrub`] takes its text off the disk. False when it already
    /// was.
    pub fn forget(&mut self, terminal: &str) -> Result<bool, Error> {
        if self.ingested(terminal)?.as_deref() == Some(DELETED) {
            return Ok(false);
        }
        self.replace(terminal, DELETED, &Derived::default())?;
        Ok(true)
    }

    /// Whether this file holds anything of `terminal`: its stamp, a deletion's too, or its
    /// place. A run that was retired (P94) has neither, while the file may still have
    /// something of it (full-text postings not yet merged away, a directory or stdio row,
    /// the journal's events): its ledger answers for that, and the caller asks it.
    pub fn holds(&self, terminal: &str) -> Result<bool, Error> {
        Self::held(&self.conn, terminal)
    }

    /// [`Index::holds`] on `conn`, which may be a transaction.
    fn held(conn: &Connection, terminal: &str) -> Result<bool, Error> {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM ingested WHERE terminal = ?1)
                 OR EXISTS(SELECT 1 FROM places WHERE key = ?1)",
            [terminal],
            |row| row.get(0),
        )?)
    }

    /// Mark `terminal` deleted where this file never held anything of it (P101): no page
    /// has its text, so no scrub is owed, and only the log is left to empty
    /// ([`Index::empty_log`]). False, with nothing done, where the file [`Index::holds`] it.
    /// One write transaction: another writer can neither index it between the check and
    /// the mark nor see the scrub its row's trigger owes before that is taken back.
    pub fn forget_unheld(&mut self, terminal: &str) -> Result<bool, Error> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if Self::held(&tx, terminal)? {
            return Ok(false);
        }
        let owed: i64 = tx.query_row(
            "SELECT owed FROM scrub_state WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?;
        Self::replace_in(&tx, terminal, DELETED, &Derived::default(), None, 0, false)?;
        tx.execute(
            "UPDATE scrub_state SET owed = ?1 WHERE singleton = 1",
            [owed],
        )?;
        tx.commit()?;
        self.live_prefixes.remove(terminal);
        Ok(true)
    }

    /// Empty the write-ahead log, where a write cut short may have left text that no
    /// committed page has. An error while another connection keeps the log from being
    /// emptied, as from [`Index::scrub`].
    pub fn empty_log(&mut self) -> Result<(), Error> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        if busy != 0 {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Drop a run that retention took whole (P94): what was derived from `terminal` goes as
    /// at any replacement, so the journal tells of its commands, and then its stamp and its
    /// place, as if it had never been read. Not a deletion: its text had expired, and no
    /// scrub is owed. False where nothing of it was here, or it was deleted.
    pub fn retire(&mut self, terminal: &str) -> Result<bool, Error> {
        let known: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM ingested WHERE terminal = ?1 AND source != ?2)
                 OR (EXISTS(SELECT 1 FROM places WHERE key = ?1)
                     AND NOT EXISTS(SELECT 1 FROM ingested WHERE terminal = ?1))",
            [terminal, DELETED],
            |row| row.get(0),
        )?;
        if !known {
            return Ok(false);
        }
        self.replace(terminal, RETIRED, &Derived::default())?;
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM ingested WHERE terminal = ?1", [terminal])?;

        // A place's number must not come to name another recording: the newest keeps its
        // row, which is all that keeps its number from being given again.
        tx.execute(
            "DELETE FROM places WHERE key = ?1 AND id < (SELECT max(id) FROM places)",
            [terminal],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// After a deletion: drop orphaned chunks, rewrite the full-text index
    /// without them, rebuild the file (free pages written before
    /// `secure_delete` may hold old text), and empty the write-ahead log,
    /// so the text is in no page of the database or its log. An error when
    /// another connection keeps the log from being emptied.
    pub fn scrub(&mut self) -> Result<(), Error> {
        let owed = self.pending_scrub()?;
        self.scrub_through(owed)
    }

    /// Scrub if an unfinished deletion is recorded. Returns whether a scrub ran.
    pub fn scrub_pending(&mut self) -> Result<bool, Error> {
        let Some(owed) = self.pending_scrub()? else {
            return Ok(false);
        };
        self.scrub_through(Some(owed))?;
        Ok(true)
    }

    /// The latest deletion generation that still needs a scrub.
    fn pending_scrub(&self) -> Result<Option<i64>, Error> {
        Ok(self
            .conn
            .query_row(
                "SELECT owed FROM scrub_state WHERE singleton = 1 AND owed > completed",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Complete the captured generation while leaving later deletions pending.
    fn scrub_through(&mut self, owed: Option<i64>) -> Result<(), Error> {
        self.live_prefixes.clear();
        self.vacuum()?;
        self.conn
            .execute("INSERT INTO text_fts(text_fts) VALUES ('optimize')", [])?;
        self.vacuum_in_a_file()?;
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            return Err(Error::Busy);
        }
        if let Some(owed) = owed {
            self.complete_scrub(owed)?;
        }
        Ok(())
    }

    /// Rebuild the database file. VACUUM builds a copy of the whole index first: held in
    /// memory, as the writer's temp tables are, that copy needs as much RAM as the index is
    /// large. In a file it goes to SQLITE_TMPDIR, which ttxd sets to the index's own
    /// directory, and holds only what the index keeps. With the log it is copied back
    /// through, that is twice the file, so a volume without the room is not filled.
    /// Moving temp storage drops the connection's temp tables and triggers, so the
    /// writer's are made again, as on open, whether or not the VACUUM succeeds.
    fn vacuum_in_a_file(&mut self) -> Result<(), Error> {
        if let Some(path) = self.conn.path().filter(|path| !path.is_empty()) {
            let space = rustix::fs::statvfs(path).map_err(|e| Error::CheckSpace(e.into()))?;
            scrub_space(&self.conn, space.f_bavail.saturating_mul(space.f_frsize))?;
        }
        self.conn.pragma_update(None, "temp_store", "FILE")?;
        let vacuumed = self.conn.execute_batch("VACUUM");
        self.conn.pragma_update(None, "temp_store", "MEMORY")?;
        journal::prepare_temp(&self.conn)?;
        self.conn.execute_batch(WRITER_TEMP)?;
        Ok(vacuumed?)
    }

    /// Acknowledge a successful checkpoint without clearing a newer deletion.
    fn complete_scrub(&self, generation: i64) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE scrub_state SET completed = ?1 WHERE singleton = 1 AND completed < ?1",
            [generation],
        )?;
        Ok(())
    }

    /// Recover chunks left by older writers without scanning all executions
    /// before the indexer can service new recordings.
    pub fn reclaim_legacy_text(&mut self) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        Self::drop_orphan_text(&tx)?;
        Ok(tx.commit()?)
    }

    /// Erase both the full-text entry and the now unreferenced text.
    fn drop_orphan_text(tx: &Transaction<'_>) -> Result<(), Error> {
        drop_text(
            tx,
            "SELECT id FROM text_store WHERE id NOT IN (SELECT chunk FROM chunk_refs)",
        )
    }

    /// Drop orphaned text and command metadata during full cleanup and deletion scrubs.
    pub fn vacuum(&mut self) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        Self::drop_orphan_text(&tx)?;

        // No index finds a directory's or a destination's executions, so these two
        // wait for a scrub, which a deletion owes at once.
        tx.execute_batch(
            "DELETE FROM dirs WHERE id NOT IN
                (SELECT dir FROM executions WHERE dir IS NOT NULL);
             DELETE FROM stdios WHERE id NOT IN
                (SELECT stdio FROM executions WHERE stdio IS NOT NULL);",
        )?;
        Ok(tx.commit()?)
    }

    /// The newest `limit` commands, newest first.
    pub fn commands(&self, limit: usize) -> Result<Vec<CommandRow>, Error> {
        self.page_commands(
            None,
            false,
            limit,
            "",
            None,
            &CommandFilters::default(),
            None,
        )
    }

    /// Newest commands in the allowed recordings, filtered before the limit.
    pub fn commands_in(&self, keys: &[String], limit: usize) -> Result<Vec<CommandRow>, Error> {
        self.find_commands_in(keys, limit, "", None)
    }

    /// Find literal command text or one command ID within authorized recordings.
    pub fn find_commands_in(
        &self,
        keys: &[String],
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
    ) -> Result<Vec<CommandRow>, Error> {
        self.filter_commands_in(keys, limit, text, id, &CommandFilters::default())
    }

    /// Apply command metadata predicates within the authorized recordings.
    pub fn filter_commands_in(
        &self,
        keys: &[String],
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
        metadata: &CommandFilters<'_>,
    ) -> Result<Vec<CommandRow>, Error> {
        self.page_commands_in(keys, limit, text, id, metadata, None)
    }

    /// How many commands each of the authorized recordings has. One with none is left out.
    pub fn command_counts(&self, keys: &[String]) -> Result<Vec<(String, u64)>, Error> {
        self.command_counts_in(Some(keys))
    }

    /// As [`Self::command_counts`], of every recording where `keys` is none.
    pub fn command_counts_in(&self, keys: Option<&[String]>) -> Result<Vec<(String, u64)>, Error> {
        self.count_recordings(keys, false)
    }

    /// As [`Self::command_counts_in`], stopping at the first command of each recording.
    pub fn command_presence_in(
        &self,
        keys: Option<&[String]>,
    ) -> Result<Vec<(String, u64)>, Error> {
        self.count_recordings(keys, true)
    }

    fn count_recordings(
        &self,
        keys: Option<&[String]>,
        presence: bool,
    ) -> Result<Vec<(String, u64)>, Error> {
        let filter = match keys {
            Some(keys) => {
                self.allow_keys(keys)?;
                "AND p.key IN (SELECT key FROM temp.allowed)"
            }
            None => "",
        };
        let count = if presence {
            "1"
        } else {
            "(SELECT count(*) FROM executions e WHERE e.place = p.id)"
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT p.key, {count} FROM places p
             WHERE EXISTS (SELECT 1 FROM executions e WHERE e.place = p.id) {filter}"
        ))?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0)))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// For each authorized recording the index has taken in: what it took in (its source),
    /// whether it holds any command, and whether every command passes `filters` (a field
    /// a command lacks fails it). Only these verdicts leave the sandbox. One the index has
    /// not taken in is left out.
    pub fn command_matches(
        &self,
        keys: &[String],
        filters: &CommandFilters<'_>,
    ) -> Result<Vec<(String, String, bool, bool)>, Error> {
        self.allow_keys(keys)?;
        self.set_patterns(filters.commands)?;
        // NOT COALESCE: a predicate that is NULL (a field the command lacks) fails it.
        let mut stmt = self.conn.prepare(&format!(
            "SELECT i.terminal, i.source,
               EXISTS (SELECT 1 FROM executions cmd WHERE cmd.place = p.id),
               NOT EXISTS (SELECT 1 FROM executions cmd {COMMAND_PARTS}
                 WHERE cmd.place = p.id AND NOT COALESCE((1 {COMMAND_FILTERS}), 0))
             FROM ingested i LEFT JOIN places p ON p.key = i.terminal
             WHERE i.terminal IN (SELECT key FROM temp.allowed)"
        ))?;
        let rows = stmt.query_map(filters.params().as_slice(), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Page authorized commands strictly before a position in the descending listing.
    pub fn page_commands_in(
        &self,
        keys: &[String],
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
        metadata: &CommandFilters<'_>,
        page_before: Option<(i64, &[u8])>,
    ) -> Result<Vec<CommandRow>, Error> {
        self.page_commands(Some(keys), false, limit, text, id, metadata, page_before)
    }

    /// Page commands as [`Self::page_commands_in`] does, in the recordings of `keys` or, with
    /// none, in every recording: for a caller that may read them all, whose list would name
    /// the whole store. `terminals_only` leaves out the commands of runs.
    #[expect(clippy::too_many_arguments, reason = "one listing's selectors")]
    pub fn page_commands(
        &self,
        keys: Option<&[String]>,
        terminals_only: bool,
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
        metadata: &CommandFilters<'_>,
        page_before: Option<(i64, &[u8])>,
    ) -> Result<Vec<CommandRow>, Error> {
        self.ordered_commands(
            keys,
            terminals_only,
            limit,
            text,
            id,
            metadata,
            page_before,
            false,
        )
    }

    /// An exclusive (time, id) cursor in either direction. Both orders use the same index.
    #[expect(clippy::too_many_arguments, reason = "one listing's selectors")]
    pub fn ordered_commands(
        &self,
        keys: Option<&[String]>,
        terminals_only: bool,
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
        metadata: &CommandFilters<'_>,
        page_before: Option<(i64, &[u8])>,
        oldest_first: bool,
    ) -> Result<Vec<CommandRow>, Error> {
        self.scoped_commands(
            keys.map_or(HistoryScope::All, HistoryScope::Keys),
            terminals_only,
            limit,
            text,
            id,
            metadata,
            page_before,
            oldest_first,
        )
    }

    /// Page command rows within an explicit list, a login's scope or the whole store.
    #[expect(clippy::too_many_arguments, reason = "one listing's selectors")]
    pub fn scoped_commands(
        &self,
        scope: HistoryScope<'_>,
        terminals_only: bool,
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
        metadata: &CommandFilters<'_>,
        page_before: Option<(i64, &[u8])>,
        oldest_first: bool,
    ) -> Result<Vec<CommandRow>, Error> {
        // The observed IDs are only part of an owner's scope. Even an empty
        // list may include runs and managed shells by UID.
        let mut single = false;
        let mut owner_terms = None;
        let membership = match scope {
            HistoryScope::All => String::new(),
            HistoryScope::Keys([]) => return Ok(Vec::new()),
            HistoryScope::Keys(keys) => {
                self.allow_keys(keys)?;
                single = keys.len() == 1;
                "AND EXISTS (SELECT 1 FROM temp.allowed a WHERE a.key = p.key)".to_owned()
            }
            HistoryScope::Owner(owner) => {
                self.allow_keys(owner.observed)?;
                let terms = owner.terms(terminals_only);
                let condition = format!("AND ({})", terms.join(" OR "));
                owner_terms = Some(terms);
                condition
            }
        };
        let only_allowed = !membership.is_empty();

        // Optional predicates in COMMAND_FILTERS alone cannot seek to a time
        // bound. Apply it inside the probe too, before counting its candidates.
        let mut bounds = String::new();
        if metadata.since.is_some() {
            bounds.push_str(" AND cmd.start_ns >= :since");
        }
        if metadata.before.is_some() {
            bounds.push_str(" AND cmd.start_ns < :before");
        }

        // Stated plainly, so one command is found by its key and not by reading them all.
        let by_id = if id.is_some() {
            "AND cmd.id = :id"
        } else {
            "AND :id IS NULL"
        };
        let without_runs = if terminals_only {
            "AND p.key NOT LIKE 'runs/%'"
        } else {
            ""
        };

        // One snapshot for the lines collected and the executions read by them.
        let _snapshot = self.conn.unchecked_transaction()?;
        if let Some(dir) = metadata.directory {
            let exists: bool = self
                .conn
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM dirs WHERE path = ?1)")?
                .query_row([dir], |r| r.get(0))?;
            if !exists {
                return Ok(Vec::new());
            }
        }
        self.set_patterns(metadata.commands)?;
        let (limit, page_ns, page_id) = (
            i64::try_from(limit).unwrap_or(i64::MAX),
            page_before.map(|p| p.0),
            page_before.map(|p| p.1),
        );

        // Keep the tuple comparison visible to the planner so deep pages seek to the cursor.
        let order = if oldest_first { "ASC" } else { "DESC" };
        let cursor = if page_before.is_some() && oldest_first {
            "AND (cmd.start_ns, cmd.id) > (:page_ns, :page_id)"
        } else if page_before.is_some() {
            "AND (cmd.start_ns, cmd.id) < (:page_ns, :page_id)"
        } else {
            "AND :page_ns IS NULL AND :page_id IS NULL"
        };

        // Readers can precede the first writer to add the sparse table.
        // Check in this snapshot so a later page can see that upgrade.
        let containers = self.conn.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='execution_containers')",
        )?.query_row([], |row| row.get::<_, bool>(0))?;
        let container = if containers {
            "(SELECT container FROM execution_containers WHERE id = cmd.id)"
        } else {
            "NULL"
        };

        // A dense page need only touch the executions beside the cursor. The
        // outer query still applies every predicate, including recording scope.
        let read = |from: &str,
                    by_text: &str,
                    probe: bool,
                    filter: &str|
         -> Result<Vec<CommandRow>, Error> {
            let sql = format!(
                "SELECT p.key, cmd.start_ns, cmd.end_ns, cl.text, cmd.exit, cd.path, cmd.method,
                    cmd.id, cmd.principal, cmd.pid, cmd.ppid, cs.stdio, cmd.cid, cmd.output_bytes, {container}
             FROM {from} JOIN places p ON p.id = cmd.place
             {COMMAND_PARTS}
             LEFT JOIN stdios cs ON cs.id = cmd.stdio
             WHERE TRUE {by_text}
               {by_id}
               {cursor} {bounds}
               {COMMAND_FILTERS}
               {filter}
               {without_runs}
             ORDER BY cmd.start_ns {order}, cmd.id {order} LIMIT :limit"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mut params = metadata.params().to_vec();
            params.extend_from_slice(named_params! {
                ":limit": limit, ":id": id, ":page_ns": page_ns, ":page_id": page_id,
            });
            if probe {
                params.push((":text", &text));
            }
            let rows = stmt.query_map(params.as_slice(), |r| {
                Ok(CommandRow {
                    id: r.get::<_, Vec<u8>>(7)?.try_into().unwrap_or([0; 16]),
                    terminal: r.get(0)?,
                    start_ns: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                    end_ns: r
                        .get::<_, Option<i64>>(2)?
                        .map(|n| u64::try_from(n).unwrap_or(0)),
                    text: r.get(3)?,
                    exit: r.get(4)?,
                    cwd: r.get(5)?,
                    method: r.get(6)?,
                    principal: r.get(8)?,
                    pid: r.get(9)?,
                    ppid: r.get(10)?,
                    stdio: r.get(11)?,
                    cid: r.get::<_, Option<i64>>(12)?.map(|cid| cid as u64),
                    container: r.get(14)?,
                    output_bytes: r
                        .get::<_, Option<i64>>(13)?
                        .and_then(|n| u64::try_from(n).ok()),
                })
            })?;
            Ok(rows.collect::<Result<_, _>>()?)
        };

        // A single recording has its own time-ordered range. Seek straight
        // into it even if the latest global page belongs to other users.
        if single && id.is_none() && text.is_empty() && metadata.commands.is_empty() {
            return read(
                "executions cmd INDEXED BY executions_place",
                "",
                false,
                "AND cmd.place = (SELECT id FROM places WHERE key = (SELECT key FROM temp.allowed))",
            );
        }
        if id.is_none()
            && (1..=250).contains(&limit)
            && (only_allowed
                || terminals_only
                || !text.is_empty()
                || *metadata != CommandFilters::default())
        {
            // A literal found in the first stretch often fills a page a bit
            // further on. Only widen that probe when it found matches. A
            // miss goes straight to the distinct command lines.
            let first = if text.is_empty() { limit * 8 } else { 2048 };
            for cap in [first, 32_768] {
                let source = format!(
                    "(SELECT * FROM executions cmd INDEXED BY executions_start
                     WHERE TRUE {cursor} {bounds}
                     ORDER BY cmd.start_ns {order}, cmd.id {order} LIMIT {cap}) cmd"
                );
                let rows = read(
                    &source,
                    "AND (:text = '' OR instr(lower(cl.text),lower(:text)) > 0)",
                    true,
                    &membership,
                )?;
                if rows.len() as i64 == limit {
                    return Ok(rows);
                }
                if text.is_empty() || rows.is_empty() {
                    break;
                }
            }
        }
        let Some(by_text) = self.text_test(text, !metadata.commands.is_empty())? else {
            return Ok(Vec::new());
        };
        let (from, filter) = if only_allowed && id.is_none() && by_text != MATCH_BY_LINE {
            let places = owner_terms.as_deref().map_or_else(
                || {
                    "SELECT p.id FROM temp.allowed a CROSS JOIN places p ON a.key = p.key"
                        .to_owned()
                },
                owner_places,
            );
            self.hold_places(&places)?;
            let small_scope = self.below_limit(
                "temp.allowed_places ap CROSS JOIN executions cmd INDEXED BY executions_place ON cmd.place = ap.id",
                self.sorted,
            )?;
            if small_scope {
                (
                    "executions cmd",
                    "AND cmd.place IN (SELECT id FROM temp.allowed_places)",
                )
            } else {
                (
                    "executions cmd INDEXED BY executions_start",
                    "AND EXISTS (SELECT 1 FROM temp.allowed_places ap WHERE ap.id = cmd.place)",
                )
            }
        } else {
            ("executions cmd", membership.as_str())
        };
        read(from, by_text, false, filter)
    }

    /// The predicate that holds a listing to the commands whose text contains `text`,
    /// any case, and matches `temp.patterns` where `patterns` says it holds any: empty
    /// for neither, and none where no command line passes. The
    /// matching lines are collected first, being few beside their executions; how many
    /// executions name them chooses whether those are read by line or by time.
    fn text_test(&self, text: &str, patterns: bool) -> Result<Option<&'static str>, Error> {
        if text.is_empty() && !patterns {
            return Ok(Some(""));
        }
        self.conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS lines_hit(id INTEGER PRIMARY KEY);
             DELETE FROM temp.lines_hit;",
        )?;
        let lines = if patterns {
            self.conn.execute(
                concat!(
                    "INSERT INTO temp.lines_hit
                     SELECT cl.id FROM command_lines cl
                     WHERE (?1 = '' OR instr(lower(cl.text), lower(?1)) > 0)",
                    line_patterns!()
                ),
                [text],
            )?
        } else {
            // Match SQLite's instr(lower(text), lower(needle)) literally,
            // including embedded NULs and ASCII-only case folding. Reuse one
            // buffer across distinct lines instead of allocating per execution.
            let needle = text.to_ascii_lowercase();
            let mut line = String::new();
            let mut scan = self.conn.prepare("SELECT id, text FROM command_lines")?;
            let mut insert = self
                .conn
                .prepare("INSERT INTO temp.lines_hit VALUES (?1)")?;
            let mut rows = scan.query([])?;
            let mut hits = 0;
            while let Some(row) = rows.next()? {
                line.clear();
                line.push_str(row.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?);
                line.make_ascii_lowercase();
                if line.contains(&needle) {
                    hits += insert.execute([row.get::<_, i64>(0)?])?;
                }
            }
            hits
        };
        if lines == 0 {
            return Ok(None);
        }
        let named: i64 = self.conn.query_row(
            "SELECT count(*) FROM (SELECT 1 FROM executions
              WHERE line IN (SELECT id FROM temp.lines_hit) LIMIT ?1)",
            [TEXT_BY_LINE + 1],
            |row| row.get(0),
        )?;
        Ok(Some(if named > TEXT_BY_LINE {
            // The unary plus keeps the line index out of it: newest first, by time.
            "AND +cmd.line IN (SELECT id FROM temp.lines_hit)"
        } else {
            MATCH_BY_LINE
        }))
    }

    /// Read the latest command-screen text attributed to this exact command.
    /// Only call this for a row already selected in the caller's scope.
    pub fn command_screen(
        &self,
        row: &CommandRow,
        max_chars: u32,
    ) -> Result<Option<String>, Error> {
        let sql = format!(
            "SELECT substr(c.text, 1, ?3) FROM chunk_refs r
             JOIN text_chunks c ON c.id = r.chunk
             WHERE r.place = (SELECT id FROM places WHERE key = ?1)
               AND r.kind = '{COMMAND_SCREEN}'
               AND r.last_unix_ns BETWEEN ?4 AND ?5 AND ({SCREEN_COMMAND}) = ?2
             ORDER BY r.last_unix_ns DESC, r.first_unix_ns DESC LIMIT 1"
        );
        let Some(end) = row.end_ns else {
            return Ok(None);
        };
        Ok(self
            .conn
            .query_row(
                &sql,
                params![
                    row.terminal,
                    row.id.as_slice(),
                    max_chars,
                    sql_u64(row.start_ns),
                    sql_u64(end)
                ],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// The newest `limit` submissions, newest first.
    pub fn submissions(&self, limit: usize) -> Result<Vec<SubmissionRow>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT id, terminal, unix_ns, text FROM submissions
             ORDER BY unix_ns DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok(SubmissionRow {
                id: r.get::<_, Vec<u8>>(0)?.try_into().unwrap_or([0; 16]),
                terminal: r.get(1)?,
                unix_ns: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                text: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Where a command starts.
    pub fn command_start(&self, id: &[u8; 16]) -> Result<Option<At>, Error> {
        self.at(
            "SELECT terminal, start_segment, start_offset, start_byte FROM commands
             WHERE id = ?1",
            id,
        )
    }

    /// Where a submission's return is.
    pub fn submission_at(&self, id: &[u8; 16]) -> Result<Option<At>, Error> {
        self.at(
            "SELECT terminal, segment, offset, 0 FROM submissions WHERE id = ?1",
            id,
        )
    }

    fn at(&self, sql: &str, id: &[u8; 16]) -> Result<Option<At>, Error> {
        Ok(self
            .conn
            .query_row(sql, [id.as_slice()], |r| {
                Ok(At {
                    terminal: r.get(0)?,
                    segment: r.get::<_, Vec<u8>>(1)?.try_into().unwrap_or([0; 16]),
                    offset: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    byte: r.get(3)?,
                })
            })
            .optional()?)
    }

    /// Open an index to read only, waiting briefly for a writer: a search
    /// beside the indexer, which may hold the database for a scrub.
    pub fn open_read(path: &Path) -> Result<Index, Error> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        // No temp files: a sandbox has nowhere to write them.
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        text_store::register(&conn)?;
        Ok(Index {
            conn,
            live_prefixes: HashMap::new(),
            sorted: SORTED,
        })
    }

    /// Full-text search (FTS5 query syntax), newest sighting first.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Hit>, Error> {
        let all = CommandFilters::default();
        Ok(self
            .search_page(query, None, limit, &all, &SearchPage::default())?
            .hits)
    }

    /// Hits in the recordings named by `keys` only, filtered before the
    /// limit, so other recordings' hits cannot crowd them out.
    pub fn search_in(&self, query: &str, keys: &[String], limit: usize) -> Result<Vec<Hit>, Error> {
        let all = CommandFilters::default();
        Ok(self
            .search_page(query, Some(keys), limit, &all, &SearchPage::default())?
            .hits)
    }

    /// One page of the text matching `query` and the command metadata, inside an
    /// optional scope: at most `limit` hits past `page.after`, newest first or oldest.
    pub fn search_page(
        &self,
        query: &str,
        keys: Option<&[String]>,
        limit: usize,
        metadata: &CommandFilters<'_>,
        page: &SearchPage,
    ) -> Result<Hits, Error> {
        let filter = if let Some(keys) = keys {
            self.allow_keys(keys)?;
            "AND r.place IN (SELECT id FROM places WHERE key IN (SELECT key FROM temp.allowed))"
        } else {
            ""
        };
        self.search_where(query, SearchScope::plain(filter), limit, metadata, page)
    }

    /// Select the user's runs and managed shells by indexed prefix before
    /// the page limit. The daemon checks the actual directories on return.
    pub fn search_owner_page(
        &self,
        query: &str,
        owner: SearchOwner<'_>,
        limit: usize,
        metadata: &CommandFilters<'_>,
        page: &SearchPage,
    ) -> Result<Hits, Error> {
        self.allow_keys(owner.observed)?;
        let terms = owner.terms(false);
        let places = owner_places(&terms);
        let by_row = format!(
            "AND EXISTS (SELECT 1 FROM places p WHERE p.id = r.place AND ({}))",
            terms.join(" OR ")
        );
        let allowed = SearchScope::held(&by_row, &places);
        self.search_where(query, allowed, limit, metadata, page)
    }

    /// Collect the recordings `places` selects into `temp.allowed_places`, in
    /// place of what it held. A statement that tests a subquery collects it on
    /// every run, and a walk runs one for each stretch, so a walk reads an
    /// owner's recordings from here. One recording may be selected twice.
    /// A caller's snapshot rolls the table back with the rest, so the `DELETE`
    /// is for a caller that has none.
    fn hold_places(&self, places: &str) -> Result<(), Error> {
        self.conn.execute_batch(&format!(
            "CREATE TEMP TABLE IF NOT EXISTS allowed_places(id INTEGER PRIMARY KEY);
             DELETE FROM temp.allowed_places;
             INSERT OR IGNORE INTO temp.allowed_places(id) {places};"
        ))?;
        Ok(())
    }

    /// Set the recording allowlist for a scoped query.
    fn allow_keys(&self, keys: &[String]) -> Result<(), Error> {
        self.fill_temp("allowed", "key", keys)
    }

    /// Set the GLOB patterns `COMMAND_FILTERS` matches command text against; none: any text.
    fn set_patterns(&self, patterns: &[String]) -> Result<(), Error> {
        self.fill_temp("patterns", "pattern", patterns)
    }

    /// Replace the rows of the one-column temporary `table` with `values`.
    fn fill_temp(&self, table: &str, column: &str, values: &[String]) -> Result<(), Error> {
        let tx = if self.conn.is_autocommit() && values.len() > 1 {
            Some(self.conn.unchecked_transaction()?)
        } else {
            None
        };
        self.conn.execute_batch(&format!(
            "CREATE TEMP TABLE IF NOT EXISTS {table}({column} TEXT PRIMARY KEY);
             DELETE FROM temp.{table};"
        ))?;
        let sql = format!("INSERT OR IGNORE INTO temp.{table}({column}) VALUES (?1)");
        let mut insert = self.conn.prepare_cached(&sql)?;
        for v in values {
            insert.execute([v])?;
        }
        drop(insert);
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(())
    }

    /// Stop counting as soon as sorting would cost more than walking by time.
    fn fewer_refs(&self, from: &str) -> Result<bool, Error> {
        self.below_limit(from, self.sorted)
    }

    /// Count only to the largest set the caller can afford to sort.
    fn below_limit(&self, from: &str, limit: i64) -> Result<bool, Error> {
        let n: i64 = self.conn.query_row(
            &format!("SELECT count(*) FROM (SELECT 1 FROM {from} LIMIT ?1)"),
            [limit],
            |r| r.get(0),
        )?;
        Ok(n < limit)
    }

    /// Return a bounded set of recordings to search by place, always
    /// intersected with the caller's scope. None means walk by time.
    fn small_scope(
        &self,
        filter: &str,
        metadata: &CommandFilters<'_>,
    ) -> Result<Option<String>, Error> {
        if !filter.is_empty() && self.fewer_refs(&format!("chunk_refs r WHERE TRUE {filter}"))? {
            return Ok(Some(filter.to_owned()));
        }
        if metadata.since.is_none() && metadata.before.is_none() {
            return Ok(None);
        }

        // A window bounds command starts. Keep all output of those recordings,
        // even after the window, and still check the exact command predicate.
        let range = format!("executions WHERE {}", metadata.window());
        let places = format!("AND r.place IN (SELECT place FROM {range})");
        if self.fewer_refs(&range)?
            && self.fewer_refs(&format!("chunk_refs r WHERE TRUE {places}"))?
        {
            Ok(Some(format!("{places} {filter}")))
        } else {
            Ok(None)
        }
    }

    /// One page of the text hits inside `allowed`, read by match, by place or
    /// by time, whichever is cheapest.
    fn search_where(
        &self,
        query: &str,
        mut allowed: SearchScope<'_>,
        limit: usize,
        metadata: &CommandFilters<'_>,
        page: &SearchPage,
    ) -> Result<Hits, Error> {
        // Committed text is timestamped when lines scroll away. Its
        // inferred command cannot satisfy an exact metadata predicate.
        let exact = *metadata != CommandFilters::default();
        let mut kinds = if exact {
            format!("AND r.kind IN ('{COMMAND_SCREEN}', '{PIPED}')")
        } else {
            String::new()
        };

        // A reference's command is in its own recording, and most references
        // outside a window are in recordings with no command in it. The walk drops
        // those on one index probe, before their command is looked up. The exact
        // predicate still decides the rest, so output written after the window by
        // a command started in it passes.
        if metadata.since.is_some() || metadata.before.is_some() {
            kinds.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM executions INDEXED BY executions_place
                               WHERE place = r.place AND {})",
                metadata.window()
            ));
        }

        let command_of = format!(
            "CASE r.kind
                WHEN '{COMMAND_SCREEN}' THEN ({SCREEN_COMMAND})
                -- A command's output is seen first when the command starts, so it
                -- is found by that instant; the walk of the recording is for the
                -- few written otherwise.
                WHEN '{PIPED}' THEN coalesce((
                    SELECT cm.id FROM executions cm
                     WHERE cm.place = r.place AND cm.start_ns = r.first_unix_ns
                       AND cm.start_segment = coalesce(r.from_segment, r.range_start)
                       AND cm.start_offset = r.from_offset), (
                    SELECT cm.id FROM executions cm
                     WHERE cm.place = r.place
                       AND cm.start_segment = coalesce(r.from_segment, r.range_start)
                       AND cm.start_offset = r.from_offset))
                WHEN 'committed' THEN (
                    SELECT cm.id FROM executions cm
                     WHERE cm.place = r.place AND cm.start_ns <= r.first_unix_ns
                        AND (cm.end_ns IS NULL OR cm.end_ns >= r.first_unix_ns)
                     -- At one instant the later in the recording, whenever it was written.
                     ORDER BY cm.start_ns DESC, cm.start_segment DESC,
                              cm.start_offset DESC, cm.start_byte DESC LIMIT 1)
                END"
        );

        // The hits are picked first, in order, and only theirs are given a snippet: a
        // word in a million references is otherwise a million of each. Sort small
        // sets of matches or scoped references. For a broad query, walk by time
        // and test the text of each candidate. Apply exact command predicates
        // to one stretch at a time, in order, up to the remaining limit.
        let (past, within, order, start, end) = if page.oldest_first {
            (">", "<=", "ASC", (i64::MIN, i64::MIN), (i64::MAX, i64::MAX))
        } else {
            (
                "<",
                ">=",
                "DESC",
                (i64::MAX, i64::MAX),
                (i64::MIN, i64::MIN),
            )
        };
        const FIRST_STRETCH: i64 = 4096;
        const FILTERED_STRETCH: i64 = 1 << 16;
        const PROBE_ROWS: i64 = 1000;
        let deadline = page.budget.map(|budget| Instant::now() + budget);
        let _snapshot = self.conn.unchecked_transaction()?;
        self.conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS matches(id INTEGER PRIMARY KEY);
             CREATE TEMP TABLE IF NOT EXISTS hits(
                n INTEGER PRIMARY KEY, ref, chunk, place, kind, first_unix_ns, last_unix_ns,
                from_segment, range_start, from_offset);
             CREATE TEMP TABLE IF NOT EXISTS picks(n INTEGER PRIMARY KEY, ref, last_unix_ns);
             DELETE FROM temp.matches; DELETE FROM temp.hits; DELETE FROM temp.picks;",
        )?;
        // An index made by an older ttx and only read has no references by time.
        let timed = self
            .conn
            .prepare("SELECT 1 FROM sqlite_master WHERE name = 'chunk_refs_time'")?
            .exists([])?;

        let mut at = match &page.after {
            Some(sealed) => journal::unseal_position(&self.conn, sealed)?,
            None => start,
        };
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let prefix = query.contains('*');
        let probe = timed && prefix && (1..=250).contains(&limit);
        let first_stream = page.budget.is_some() && page.after.is_none();

        // Find the end of a stretch using only the time index. Both the
        // prefix sample and the full walk use the same inclusive edge.
        let edge_sql = || {
            format!(
                "SELECT last_unix_ns, id FROM chunk_refs INDEXED BY chunk_refs_time
                 WHERE (last_unix_ns, id) {past} (:t, :id)
                 ORDER BY last_unix_ns {order}, id {order} LIMIT 1 OFFSET :skip"
            )
        };
        let mut probe_scope = None;
        let mut local = false;
        let mut exhausted = false;
        self.set_patterns(metadata.commands)?;
        if probe {
            let filter = allowed.filter(self)?;

            // A narrow scope can sit anywhere in history. Otherwise stop at
            // a time edge even if every command in the stretch is rejected.
            probe_scope = self.small_scope(filter, metadata)?;
            let mut args = named_params! { ":t": at.0, ":id": at.1 }.to_vec();
            let to;
            let (source, selection, ordering, complete) = if let Some(scope) = &probe_scope {
                // A scope fits the sort budget. Order its references before
                // looking up commands so the text cap stops the joins too.
                self.conn.execute(
                    &format!(
                        "INSERT INTO temp.hits(ref)
                         SELECT r.id FROM chunk_refs r INDEXED BY chunk_refs_place
                         WHERE (r.last_unix_ns,r.id) {past} (:t,:id) {scope}
                         ORDER BY r.last_unix_ns {order},r.id {order}"
                    ),
                    args.as_slice(),
                )?;
                args.clear();
                (
                    "temp.hits h CROSS JOIN chunk_refs r ON r.id=h.ref",
                    String::new(),
                    "h.n".to_owned(),
                    true,
                )
            } else {
                // Stream the first hits from a single stretch. On a
                // continuation allow one stretch per requested hit, up to
                // the normal filtered walk's bound between budget checks.
                let stretch = if exact && page.budget.is_some() {
                    if first_stream {
                        FIRST_STRETCH
                    } else {
                        (FIRST_STRETCH * limit).min(FILTERED_STRETCH)
                    }
                } else if exact {
                    PROBE_ROWS
                } else {
                    limit * 4
                };
                let edge: Option<SearchCursor> = self
                    .conn
                    .query_row(
                        &edge_sql(),
                        named_params! { ":t": at.0, ":id": at.1, ":skip": stretch - 1 },
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                to = edge.unwrap_or(end);
                args.extend_from_slice(named_params! { ":edge_t": to.0, ":edge_id": to.1 });
                (
                    "chunk_refs r INDEXED BY chunk_refs_time",
                    format!(
                        "AND (r.last_unix_ns,r.id) {past} (:t,:id)
                           AND (r.last_unix_ns,r.id) {within} (:edge_t,:edge_id) {filter}"
                    ),
                    format!("r.last_unix_ns {order},r.id {order}"),
                    edge.is_none(),
                )
            };

            // Apply the predicate as we walk. Only matching references
            // enter the page, and never more than the text sample can use.
            let (joins, predicate) = if exact {
                args.extend_from_slice(&metadata.params());
                (
                    format!("LEFT JOIN executions cmd ON cmd.id = {command_of} {COMMAND_PARTS}"),
                    COMMAND_FILTERS,
                )
            } else {
                (String::new(), "")
            };
            let sampled = self.conn.execute(
                &format!(
                    "INSERT INTO temp.picks(ref,last_unix_ns)
                     SELECT r.id,r.last_unix_ns FROM {source} {joins}
                     WHERE TRUE {selection} {kinds} {predicate}
                     ORDER BY {ordering} LIMIT {PROBE_ROWS}"
                ),
                args.as_slice(),
            )?;
            let truncated = sampled == PROBE_ROWS as usize;
            if probe_scope.is_some() {
                self.conn.execute_batch("DELETE FROM temp.hits")?;
            }
            let complete = complete && !truncated;
            if self.page_fts()? {
                self.conn.execute(
                    "DELETE FROM temp.picks WHERE n NOT IN (
                       SELECT p.n FROM temp.picks p CROSS JOIN chunk_refs r ON r.id=p.ref
                       WHERE r.chunk IN (SELECT rowid FROM temp.page_fts WHERE page_fts MATCH ?1)
                       ORDER BY p.n LIMIT ?2)",
                    params![query, limit],
                )?;
                let picked: i64 =
                    self.conn
                        .query_row("SELECT count(*) FROM temp.picks", [], |r| r.get(0))?;

                // A filtered time sample may be short even with later hits.
                exhausted = picked < limit && complete;

                // A broad prefix over sparse commands can produce a short
                // page on every stretch. Avoid expanding it over all history
                // again when the whole filtered sample matched. A miss
                // still uses the full inverted index.
                let sparse = exact
                    && page.budget.is_some()
                    && !truncated
                    && usize::try_from(picked) == Ok(sampled);
                local = exhausted || picked == limit || (picked > 0 && (first_stream || sparse));
            }
            if !local {
                self.conn.execute("DELETE FROM temp.picks", [])?;
            }
        }
        let next = if exhausted {
            None
        } else if local {
            Some(self.conn.query_row(
                "SELECT last_unix_ns,ref FROM temp.picks ORDER BY n DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        } else {
            // Sparse prefixes still use the complete inverted index.
            // Older indexes also need all matches, since they cannot walk by time.
            // An owner's search holds more of them than it sorts, for its walk.
            let sort_cap = self.sorted.max(1);
            let cap = if !timed || prefix {
                -1
            } else if allowed.owner {
                OWNER_MATCHES
            } else {
                sort_cap
            };
            let matches = self.conn.execute(
            "INSERT INTO temp.matches SELECT rowid FROM text_fts WHERE text_fts MATCH ?1 LIMIT ?2",
            params![query, cap],
        )?;
            let matches = i64::try_from(matches).unwrap_or(i64::MAX);

            // A match set cut short is looked up one reference at a time. Too many
            // matches to sort are walked by time, or by place for a small scope.
            let broad = matches == cap;
            let wide = cap != -1 && matches >= sort_cap;
            const BY_MATCH: &str = "temp.matches m CROSS JOIN chunk_refs r ON r.chunk = m.id";
            let mut scope = None;
            let sorted = if !timed || (!wide && self.fewer_refs(BY_MATCH)?) {
                Some(BY_MATCH)
            } else {
                scope = if probe {
                    probe_scope
                } else {
                    self.small_scope(allowed.filter(self)?, metadata)?
                };
                scope
                    .as_ref()
                    .map(|_| "chunk_refs r INDEXED BY chunk_refs_place")
            };

            // A bounded match set can check each place by primary key.
            // Avoid materializing every place the user owns for a few hits.
            let bounded = timed && sorted == Some(BY_MATCH);
            let selection = if bounded {
                allowed.by_row
            } else if let Some(scope) = &scope {
                scope
            } else {
                allowed.filter(self)?
            };

            // Even a small match set can touch thousands of cold pages. Give
            // streamed searches one contiguous stretch first. Check metadata
            // before deciding whether that stretch yielded hits. On a miss, keep
            // the bounded sort for the rest instead of walking the whole store.
            const BY_TIME: &str = "chunk_refs r INDEXED BY chunk_refs_time";
            let leading = bounded && first_stream && !prefix && matches > 0;
            let source = sorted.unwrap_or(BY_TIME);
            // A broad term needs an FTS lookup per reference. With a command
            // predicate, defer it until the command passes. CASE keeps SQLite
            // from moving the lookup ahead of the join on executions.
            const LOOKUP: &str =
                "EXISTS (SELECT 1 FROM text_fts WHERE rowid = r.chunk AND text_fts MATCH :query)";
            let matching = match (broad, exact) {
                (false, _) => "r.chunk IN (SELECT id FROM temp.matches)",
                (true, false) => LOOKUP,
                (true, true) => "TRUE",
            };
            let prepare_fill = |source: &str| {
                self.conn.prepare(&format!(
                    "INSERT INTO temp.hits(ref, chunk, place, kind, first_unix_ns, last_unix_ns,
                                   from_segment, range_start, from_offset)
             SELECT r.id, r.chunk, r.place, r.kind, r.first_unix_ns, r.last_unix_ns,
                    r.from_segment, r.range_start, r.from_offset
               FROM {source}
              WHERE (r.last_unix_ns, r.id) {past} (:t, :id)
                AND (r.last_unix_ns, r.id) {within} (:edge_t, :edge_id)
                {selection} {kinds} AND {matching}
              ORDER BY r.last_unix_ns {order}, r.id {order} LIMIT :cap"
                ))
            };
            let mut fill = prepare_fill(if leading { BY_TIME } else { source })?;
            let mut edge_of = (leading || sorted.is_none())
                .then(|| self.conn.prepare(&edge_sql()))
                .transpose()?;
            let mut pick = self.conn.prepare(&if exact {
                let predicate = if broad {
                    format!("CASE WHEN TRUE {COMMAND_FILTERS} THEN {LOOKUP} END")
                } else {
                    format!("TRUE {COMMAND_FILTERS}")
                };
                format!(
                    "INSERT INTO temp.picks(ref, last_unix_ns)
                 SELECT r.ref, r.last_unix_ns FROM temp.hits r
                   LEFT JOIN executions cmd ON cmd.id = {command_of}
                   {COMMAND_PARTS}
                  WHERE {predicate}
                  ORDER BY r.n LIMIT :cap"
                )
            } else {
                "INSERT INTO temp.picks(ref, last_unix_ns)
             SELECT ref, last_unix_ns FROM temp.hits ORDER BY n LIMIT :cap"
                    .to_owned()
            })?;
            // A stretch grows while it finds too little, and stays small enough under a
            // command predicate that the deadline is looked at between its lookups.
            let mut stretch = FIRST_STRETCH;
            let mut empty_walk = exact && !broad && sorted.is_none();
            let longest = if broad {
                if exact && page.budget.is_none() {
                    FILTERED_STRETCH
                } else {
                    stretch
                }
            } else if exact {
                FILTERED_STRETCH
            } else {
                1 << 20
            };
            let mut clear_hits = self.conn.prepare_cached("DELETE FROM temp.hits")?;
            let mut picked = 0_i64;
            let next = loop {
                let edge: Option<SearchCursor> = match &mut edge_of {
                    Some(edge_of) => edge_of
                        .query_row(
                            named_params! { ":t": at.0, ":id": at.1, ":skip": stretch - 1 },
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?,
                    None => None,
                };
                let to = edge.unwrap_or(end);
                let left = limit - picked;
                // Take every candidate when the command predicate may still drop it.
                let cap = if exact { -1 } else { left };
                let mut bounds = named_params! {
                    ":t": at.0, ":id": at.1, ":edge_t": to.0, ":edge_id": to.1, ":cap": cap,
                }
                .to_vec();
                if broad && !exact {
                    bounds.push((":query", &query));
                }
                let candidates = fill.execute(bounds.as_slice())?;
                empty_walk &= candidates == 0;
                if candidates > 0 {
                    let mut params = if exact {
                        metadata.params().to_vec()
                    } else {
                        Vec::new()
                    };
                    if broad && exact {
                        params.push((":query", &query));
                    }
                    params.extend_from_slice(named_params! { ":cap": left });
                    picked += i64::try_from(pick.execute(params.as_slice())?).unwrap_or(i64::MAX);
                    clear_hits.execute([])?;
                }
                if picked >= limit {
                    break self
                        .conn
                        .query_row(
                            "SELECT last_unix_ns, ref FROM temp.picks ORDER BY n DESC LIMIT 1",
                            [],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                }
                let Some(edge) = edge else { break None };
                // Stream the first hits immediately, then let continuations fill.
                // A prefix that missed its probe already paid for expanding the
                // entire term. Avoid repeating that work on a short page.
                if (first_stream && !prefix && picked > 0)
                    || deadline.is_some_and(|d| Instant::now() >= d)
                {
                    break Some(edge);
                }
                at = edge;
                if leading {
                    // No picks in the leading stretch. The sort below has no
                    // next edge and starts strictly beyond the stretch.
                    edge_of = None;
                    fill = prepare_fill(source)?;
                } else if empty_walk && stretch == FILTERED_STRETCH {
                    // Legacy output can span millions of references without
                    // one eligible candidate. After three empty stretches,
                    // try a larger bounded sort once, strictly past the edge.
                    // A capped text match set cannot drive this fallback.
                    empty_walk = false;
                    if self.below_limit(BY_MATCH, 128 * 1024)? {
                        edge_of = None;
                        fill = prepare_fill(BY_MATCH)?;
                    }
                }
                // On a broad filtered query, grow the stretch across empty legacy regions
                // so we skip millions of ineligible rows quickly, then snap back to
                // FIRST_STRETCH once eligible candidates appear to keep deadline checks tight.
                stretch = if broad && candidates > 0 {
                    FIRST_STRETCH
                } else {
                    (stretch * 4).min(longest)
                };
            };
            drop((fill, edge_of, pick, clear_hits));
            next
        };
        let next = match next {
            Some(at) => journal::seal_position(&self.conn, at)?,
            None => None,
        };
        let fts = if local || (prefix && limit <= 250 && self.page_fts()?) {
            "page_fts"
        } else {
            "text_fts"
        };
        let sql = format!(
            "SELECT p.key, r.kind, r.first_unix_ns, r.last_unix_ns,
                    snippet({fts}, 0, '[', ']', '…', 16), c.hash,
                    coalesce(r.from_segment, r.range_start), r.from_offset,
                    cl.text, cd.path, cmd.method, r.range_end, cmd.id
             FROM temp.picks newest
             CROSS JOIN chunk_refs r ON r.rowid = newest.ref
             CROSS JOIN text_chunks c ON c.id = r.chunk
             CROSS JOIN {fts} ON {fts}.rowid = c.id
             JOIN places p ON p.id = r.place
             LEFT JOIN executions cmd ON cmd.id = {command_of}
             {COMMAND_PARTS}
             WHERE {fts} MATCH :query
             ORDER BY newest.n"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(named_params! { ":query": query }, |r| {
            let hash: Vec<u8> = r.get(5)?;
            Ok(Hit {
                seen: Seen {
                    terminal: r.get(0)?,
                    kind: r.get(1)?,
                    first_unix_ns: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    last_unix_ns: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    from: match (r.get::<_, Option<Vec<u8>>>(6)?, r.get::<_, Option<i64>>(7)?) {
                        (Some(s), Some(o)) => s
                            .try_into()
                            .ok()
                            .map(|s: [u8; 16]| (s, u64::try_from(o).unwrap_or(0))),
                        _ => None,
                    },
                    to: None,
                },
                snippet: r.get(4)?,
                hash: hash.try_into().unwrap_or([0; 32]),
                command: r.get(8)?,
                command_id: r
                    .get::<_, Option<Vec<u8>>>(12)?
                    .and_then(|id| id.try_into().ok()),
                cwd: r.get(9)?,
                attribution: r.get(10)?,
                replay_end: r
                    .get::<_, Option<Vec<u8>>>(11)?
                    .and_then(|bytes| bytes.try_into().ok()),
            })
        })?;
        let hits = rows.collect::<Result<_, _>>()?;
        Ok(Hits { hits, next })
    }

    /// Use the store's FTS5 tokenizer for this page only. Bound the work by
    /// bytes as well as rows, and copy text only after applying access scope.
    fn page_fts(&self) -> Result<bool, Error> {
        // A version 11 index holds each chunk's length beside it: no text is read to sum
        // them. Read during the carry-over, version 10 is summed from its text, which
        // also reads version 11 through its view should the carry commit between the two.
        let stored = self
            .conn
            .prepare("SELECT 1 FROM sqlite_master WHERE name = 'text_store'")?
            .exists([])?;
        let sum = if stored {
            "SELECT coalesce(sum(len),0) FROM text_store WHERE id IN ("
        } else {
            "SELECT coalesce(sum(octet_length(text)),0) FROM text_chunks WHERE id IN ("
        };
        let bytes: i64 = self.conn.query_row(
            &format!(
                "{sum} SELECT r.chunk FROM temp.picks p CROSS JOIN chunk_refs r ON r.id=p.ref)"
            ),
            [],
            |r| r.get(0),
        )?;
        if bytes > 2 << 20 {
            return Ok(false);
        }
        self.conn.execute_batch(
            "CREATE VIRTUAL TABLE IF NOT EXISTS temp.page_fts USING fts5(text);
            DELETE FROM temp.page_fts;
            INSERT INTO temp.page_fts(rowid,text)
            SELECT id,text FROM text_chunks WHERE id IN (
                SELECT r.chunk FROM temp.picks p CROSS JOIN chunk_refs r ON r.id=p.ref
            )",
        )?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn chunks(c: &[(Seen, &str)]) -> Derived {
        Derived {
            chunks: c
                .iter()
                .map(|(s, t)| (s.clone(), (*t).to_owned()))
                .collect(),
            ..Derived::default()
        }
    }

    impl Index {
        fn search_filtered(
            &self,
            query: &str,
            keys: Option<&[String]>,
            limit: usize,
            metadata: &CommandFilters<'_>,
        ) -> Result<Vec<Hit>, Error> {
            Ok(self
                .search_page(query, keys, limit, metadata, &SearchPage::default())?
                .hits)
        }

        /// Every hit for `query`, `limit` to a page, as the times they were last seen.
        fn paged(
            &self,
            query: &str,
            keys: Option<&[String]>,
            limit: usize,
            oldest: bool,
        ) -> Vec<u64> {
            let (mut seen, mut after) = (Vec::new(), None);
            loop {
                let page = SearchPage {
                    after,
                    oldest_first: oldest,
                    // Spent at once: a walk gives up after each stretch, and still ends.
                    budget: Some(Duration::ZERO),
                };
                let found = self
                    .search_page(query, keys, limit, &CommandFilters::default(), &page)
                    .expect("page");
                assert!(found.hits.len() <= limit);
                seen.extend(found.hits.iter().map(|h| h.seen.last_unix_ns));
                match found.next {
                    Some(next) => after = Some(next),
                    None => return seen,
                }
            }
        }
    }

    #[test]
    fn a_damaged_index_is_told_from_one_that_is_sound_or_only_busy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("index.sqlite");
        let idx = Index::open(&path).expect("open");
        idx.conn
            .execute_batch(
                "CREATE TABLE filler(id INTEGER PRIMARY KEY, body BLOB);
                 CREATE INDEX filler_body ON filler(body);
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
                 INSERT INTO filler SELECT i, randomblob(900) FROM n;
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .expect("fill");
        idx.check().expect("a sound index passes");
        drop(idx);

        // The second half of the file, whole pages of it, overwritten.
        let mut bytes = std::fs::read(&path).expect("read");
        let half = bytes.len() / 2 / 4096 * 4096;
        bytes[half..].fill(0xA5);
        std::fs::write(&path, bytes).expect("damage");
        let found = Index::open(&path).and_then(|idx| idx.check());
        assert!(found.expect_err("damage is found").is_damage());

        let other = dir.path().join("other.sqlite");
        std::fs::write(&other, [0x5A; 8192]).expect("not a database");
        let Err(error) = Index::open(&other) else {
            panic!("opened what is not a database");
        };
        assert!(error.is_damage(), "{error:?}");
        assert!(!Error::Busy.is_damage());
        assert!(!Error::Sqlite(rusqlite::Error::QueryReturnedNoRows).is_damage());
    }

    #[test]
    fn a_search_pages_through_its_hits_in_either_order_however_it_reads_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        // Two recordings whose hits interleave, pairs of them at one instant, and
        // text between them that does not match.
        let text = |n: u64| {
            if n.is_multiple_of(3) {
                "nothing here".to_owned()
            } else {
                format!("needle {}", n % 5)
            }
        };
        for (key, offset) in [("a", 0), ("b", 1)] {
            let texts: Vec<_> = (0..6000_u64)
                .map(|n| (seen(key, (n / 2) * 10 + offset), text(n)))
                .collect();
            let refs: Vec<_> = texts.iter().map(|(s, t)| (s.clone(), t.as_str())).collect();
            idx.replace(key, "s1", &chunks(&refs)).expect("replace");
        }
        let only_a = ["a".to_owned()];
        let mut expected = Vec::new();

        // Sorted by the matching text; by the recording searched, which holds fewer
        // references than match; and walked by time.
        for sorted in [SORTED, 7000, 0] {
            idx.sorted = sorted;
            for keys in [None, Some(only_a.as_slice())] {
                let newest = idx.paged("needle", keys, 301, false);
                assert_eq!(newest.len(), if keys.is_some() { 4000 } else { 8000 });
                assert!(newest.is_sorted_by(|a, b| a >= b), "newest first");
                let mut oldest = idx.paged("needle", keys, 301, true);
                oldest.reverse();
                assert_eq!(oldest, newest, "the same hits, oldest first");
                expected.push(newest);
            }
            assert!(idx.paged("absent", None, 301, false).is_empty());
        }
        assert_eq!(expected[..2], expected[2..4], "by match or by recording");
        assert_eq!(expected[..2], expected[4..], "sorted or walked");

        // A position another index sealed, or nothing did, is refused.
        let forged = SearchPage {
            after: Some(vec![0; 44]),
            ..Default::default()
        };
        assert!(matches!(
            idx.search_page("needle", None, 301, &CommandFilters::default(), &forged),
            Err(Error::CommandCursorExpired)
        ));

        // An index an older ttx made has no references by time: its hits are sorted.
        idx.conn
            .execute_batch("DROP INDEX chunk_refs_time")
            .expect("an older index");
        assert_eq!(idx.paged("needle", None, 301, false), expected[0]);
    }

    #[test]
    fn owner_scope_agrees_for_bounded_matches_and_time_walks() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("i.sqlite")).unwrap();
        let keys = ["runs/10/a", "runs/100/b", "owned/10/c", "sole", "shared"];
        for (n, key) in keys.iter().enumerate() {
            idx.replace(key, "s", &chunks(&[(seen(key, n as u64), "needle")]))
                .unwrap();
        }
        for sorted in [SORTED, 1] {
            idx.sorted = sorted;
            for oldest_first in [true, false] {
                let owner = SearchOwner {
                    uid: 10,
                    observed: &["sole".to_owned()],
                    kinds: &[],
                };
                let page = SearchPage {
                    oldest_first,
                    ..Default::default()
                };
                let hits = idx
                    .search_owner_page("needle", owner, 3, &CommandFilters::default(), &page)
                    .unwrap();
                let mut actual: Vec<_> =
                    hits.hits.iter().map(|h| h.seen.terminal.as_str()).collect();
                if !oldest_first {
                    actual.reverse();
                }
                assert_eq!(actual, ["runs/10/a", "owned/10/c", "sole"]);
            }
        }
    }

    /// A write larger than the log's limit does not leave the log that size once a
    /// checkpoint has emptied it and the next write starts it again.
    #[test]
    fn a_large_write_leaves_the_log_cut_back_after_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let idx = Index::open(&dir.path().join("i.sqlite")).unwrap();
        let wal = || fs::metadata(dir.path().join("i.sqlite-wal")).map_or(0, |m| m.len());
        idx.conn
            .execute_batch("CREATE TABLE bulk(b BLOB); CREATE TABLE small(x INTEGER);")
            .unwrap();
        idx.conn
            .execute(
                "INSERT INTO bulk VALUES (zeroblob(?1))",
                [WAL_KEPT + (8 << 20)],
            )
            .unwrap();
        let grown = wal();
        assert!(
            grown > WAL_KEPT as u64,
            "the write did not outgrow the limit: {grown}"
        );
        idx.conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
            .unwrap();
        idx.conn
            .execute("INSERT INTO small VALUES (1)", [])
            .unwrap();
        let kept = wal();
        assert!(
            kept <= WAL_KEPT as u64,
            "the log stayed at {kept} bytes after growing to {grown}"
        );
    }

    /// The log takes [`LOG_PAGES`] before it is copied into the database, and starts again
    /// then: earlier, a page written at every pass is copied many times over; never, the
    /// log grows without end.
    #[test]
    fn the_log_is_copied_once_it_holds_its_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let idx = Index::open(&path).unwrap();
        idx.conn
            .execute_batch("CREATE TABLE again (n INTEGER); INSERT INTO again VALUES (0)")
            .unwrap();
        let mut write = idx.conn.prepare("UPDATE again SET n = n + 1").unwrap();
        let frame = 4096 + 24;
        let pages = || {
            let log = std::fs::metadata(dir.path().join("i.sqlite-wal")).unwrap();
            log.len() as i64 / frame
        };

        for _ in 0..LOG_PAGES / 2 {
            write.execute([]).unwrap();
        }
        assert!(pages() >= LOG_PAGES / 2, "copied at {} pages", pages());

        for _ in 0..2 * LOG_PAGES {
            write.execute([]).unwrap();
        }
        assert!(pages() <= LOG_PAGES + 100, "grew to {} pages", pages());
    }

    /// An owner's few matches come back in order, newest or oldest first, when other
    /// owners' text holds more of the word's matches than a search sorts: read by place
    /// when the owner has few references, else walked by time against the held matches.
    #[test]
    fn an_owners_few_matches_among_many_of_others_come_back_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("i.sqlite")).unwrap();
        for n in 0..12_u64 {
            let key = format!("runs/100/{n}");
            let text = format!("needle other {n}");
            idx.replace(&key, "s", &chunks(&[(seen(&key, 100 + n), &text)]))
                .unwrap();
        }
        for (key, t) in [("runs/10/a", 1), ("runs/10/b", 50)] {
            let text = format!("needle own {key}");
            idx.replace(key, "s", &chunks(&[(seen(key, t), &text)]))
                .unwrap();
        }

        // Four sorts the owner's two references by place; one walks them.
        for sorted in [4, 1] {
            idx.sorted = sorted;
            for oldest_first in [false, true] {
                let owner = SearchOwner {
                    uid: 10,
                    observed: &[],
                    kinds: &[],
                };
                let page = SearchPage {
                    oldest_first,
                    ..Default::default()
                };
                let hits = idx
                    .search_owner_page("needle", owner, 5, &CommandFilters::default(), &page)
                    .unwrap();
                let actual: Vec<_> = hits.hits.iter().map(|h| h.seen.terminal.as_str()).collect();
                let expected = if oldest_first {
                    ["runs/10/a", "runs/10/b"]
                } else {
                    ["runs/10/b", "runs/10/a"]
                };
                assert_eq!(
                    actual, expected,
                    "sorted {sorted}, oldest first {oldest_first}"
                );
            }
        }
    }

    /// A search that reads an owner's recordings from the table collects them
    /// first, whichever way it reads its hits, and takes a recording that two of
    /// the owner's terms select.
    #[test]
    fn an_owners_search_collects_its_recordings_on_every_path_that_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("i.sqlite")).unwrap();
        let keys = ["runs/10/a", "runs/100/b", "owned/10/c", "owned/100/d"];
        for (n, key) in keys.iter().enumerate() {
            let text = format!("needle {n}");
            idx.replace(key, "s", &chunks(&[(seen(key, n as u64), &text)]))
                .unwrap();
        }
        let found = |idx: &Index, uid, query: &str| {
            // The first is observed too, which makes it uid 10's twice.
            let observed = ["runs/10/a".to_owned()];
            let owner = SearchOwner {
                uid,
                observed: if uid == 10 { &observed } else { &[] },
                kinds: &[],
            };
            let all = CommandFilters::default();
            let hits = idx
                .search_owner_page(query, owner, 4, &all, &SearchPage::default())
                .expect(query);
            let mut keys: Vec<_> = hits.hits.into_iter().map(|h| h.seen.terminal).collect();
            keys.sort();
            keys
        };

        // Too many matches to sort. A sort of 3 affords an owner's two references,
        // read by recording; a sort of 1 affords nothing, and they are walked by time.
        for sorted in [3, 1] {
            idx.sorted = sorted;
            for query in ["needle", "need*"] {
                let case = format!("{query}, sorting {sorted}");
                assert_eq!(
                    found(&idx, 10, query),
                    ["owned/10/c", "runs/10/a"],
                    "{case}"
                );
                assert_eq!(
                    found(&idx, 100, query),
                    ["owned/100/d", "runs/100/b"],
                    "{case}"
                );
            }
        }

        // An index an older ttx made is read by match, with the same scope.
        idx.conn
            .execute_batch("DROP INDEX chunk_refs_time")
            .expect("an older index");
        assert_eq!(found(&idx, 10, "needle"), ["owned/10/c", "runs/10/a"]);
        assert_eq!(found(&idx, 100, "needle"), ["owned/100/d", "runs/100/b"]);

        // Outside a search's snapshot the table stays, and holds only the latest.
        idx.hold_places("SELECT 1").unwrap();
        idx.hold_places("SELECT 2").unwrap();
        let held: Vec<i64> = idx
            .conn
            .prepare("SELECT id FROM temp.allowed_places")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(held, [2]);
    }

    #[test]
    fn sparse_command_matches_keep_text_scope_and_cursor_ties_in_both_orders() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("i.sqlite")).unwrap();
        for key in ["allowed", "outside"] {
            let mut rows = Derived::default();
            for offset in 0..32 {
                let mut hit = seen(key, offset / 18);
                hit.kind = PIPED.to_owned();
                hit.from = Some(([0; 16], offset));
                let word = if offset % 2 == 0 { "needle" } else { "nothing" };
                rows.chunks.push((hit, format!("{word} {offset}")));
            }
            idx.replace(key, "s", &rows).unwrap();
        }
        idx.conn
            .execute_batch(
                "INSERT INTO executions(id,place,start_segment,start_offset,start_byte,
                                        start_ns,end_ns,exit,method,rule_version)
                 SELECT CAST(printf('%016d',id) AS BLOB),place,from_segment,from_offset,0,first_unix_ns,
                        last_unix_ns,from_offset%3,'kernel-argv',1 FROM chunk_refs",
            )
            .unwrap();
        let filters = CommandFilters {
            exit: Some(0),
            ..Default::default()
        };
        let keys = ["allowed".to_owned()];
        for sorted in [1, SORTED] {
            idx.sorted = sorted;
            for query in ["needle", "nee*"] {
                for oldest_first in [true, false] {
                    let mut page = SearchPage {
                        oldest_first,
                        ..Default::default()
                    };
                    let mut offsets = Vec::new();
                    for _ in 0..=4 {
                        let result = idx
                            .search_page(query, Some(&keys), 2, &filters, &page)
                            .unwrap();
                        for hit in result.hits {
                            assert_eq!(hit.seen.terminal, "allowed");
                            offsets.push(hit.seen.from.unwrap().1);
                        }
                        page.after = result.next;
                        if page.after.is_none() {
                            break;
                        }
                    }
                    assert!(page.after.is_none());
                    if !oldest_first {
                        offsets.reverse();
                    }
                    assert_eq!(offsets, [0, 6, 12, 18, 24, 30]);
                }
            }
        }
    }

    #[test]
    fn streaming_search_returns_early_hits_and_resumes_through_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        idx.replace(
            "a",
            "s",
            &chunks(&[(seen("a", 0), "needle"), (seen("a", 1), "other")]),
        )
        .unwrap();
        idx.conn.execute_batch(
            "WITH RECURSIVE times(t) AS (VALUES(2) UNION ALL SELECT t+1 FROM times WHERE t<9000)
             INSERT INTO chunk_refs(chunk,place,kind,first_unix_ns,last_unix_ns)
             SELECT chunk,place,kind,t,t+1 FROM times JOIN chunk_refs
             ON first_unix_ns = CASE WHEN t%1500=0 THEN 0 ELSE 1 END",
        ).unwrap();
        for (query, threshold) in [("needle", SORTED), ("needle", 1), ("nee*", 1)] {
            idx.sorted = threshold;
            for oldest_first in [false, true] {
                let filters = CommandFilters::default();
                let mut page = SearchPage {
                    oldest_first,
                    budget: Some(Duration::from_secs(60)),
                    after: None,
                };
                let first = idx.search_page(query, None, 10, &filters, &page).unwrap();
                assert!(!first.hits.is_empty() && first.hits.len() < 7);
                assert!(first.next.is_some());
                page.after = first.next;
                let rest = idx.search_page(query, None, 10, &filters, &page).unwrap();
                assert!(rest.next.is_none());
                let all = idx
                    .search_page(
                        query,
                        None,
                        10,
                        &filters,
                        &SearchPage {
                            oldest_first,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                assert_eq!(all.hits.len(), 7);
                assert_eq!(
                    first.hits.into_iter().chain(rest.hits).collect::<Vec<_>>(),
                    all.hits
                );
            }
        }
    }

    #[test]
    fn a_sparse_stream_falls_back_to_matching_rows_after_a_leading_miss() {
        let dir = tempfile::tempdir().unwrap();
        let idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        idx.conn
            .execute_batch(
                "INSERT INTO places VALUES(1,'a'),(2,'b');
             INSERT INTO text_store SELECT column1, column2, octet_length(column3), CAST(column3 AS BLOB)
                FROM (VALUES(1,randomblob(32),'needle'),(2,randomblob(32),'other'));
             INSERT INTO text_fts(rowid,text) SELECT id,text FROM text_chunks;
             WITH RECURSIVE r(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM r WHERE n<10000)
             INSERT INTO chunk_refs(id,chunk,place,kind,first_unix_ns,last_unix_ns)
             SELECT n,CASE WHEN n IN (1,5000,10000) THEN 1 ELSE 2 END,
                    CASE WHEN n=5000 THEN 1 ELSE 2 END,'piped',n,n FROM r;",
            )
            .unwrap();
        for oldest_first in [true, false] {
            let page = SearchPage {
                oldest_first,
                budget: Some(Duration::from_secs(1)),
                after: None,
            };
            let found = idx
                .search_page(
                    "needle",
                    Some(&["a".into()]),
                    10,
                    &CommandFilters::default(),
                    &page,
                )
                .unwrap();
            assert_eq!(found.hits.len(), 1);
            assert_eq!(found.hits[0].seen.last_unix_ns, 5000);
            assert!(found.next.is_none());
        }
    }

    #[test]
    fn filtered_searches_stream_the_first_stretch_before_later_matches() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        let filler = "x".repeat(1024);
        idx.replace(
            "a",
            "s",
            &chunks(&[(seen("a", 0), "result"), (seen("a", 1), &filler)]),
        )
        .unwrap();

        // Sparse exits need a wide time window. Dense exits need a bounded
        // sample of the text or its size forces a global prefix expansion.
        for (count, near, far, dense) in [(6000, 1500, 4500, false), (3000, 50, 2950, true)] {
            idx.conn.execute_batch(&format!(
                "DELETE FROM executions;
                 DELETE FROM chunk_refs;
                 WITH RECURSIVE times(t) AS (VALUES(1) UNION ALL SELECT t+1 FROM times WHERE t<{count})
                 INSERT INTO chunk_refs(chunk,place,kind,first_unix_ns,last_unix_ns,from_segment,from_offset)
                 SELECT id,1,'piped',t,t,zeroblob(16),t FROM times JOIN text_chunks
                   ON (text='result') = (t IN ({near},{far}));
                 INSERT INTO executions(id,place,start_segment,start_offset,start_byte,start_ns,exit,method,rule_version)
                 SELECT CAST(printf('%016d',id) AS BLOB),place,from_segment,from_offset,0,first_unix_ns,
                        {dense} OR from_offset IN ({near},{far}),'kernel-argv',1 FROM chunk_refs;",
            )).unwrap();
            let filters = CommandFilters {
                exit: Some(1),
                ..Default::default()
            };
            for oldest_first in [false, true] {
                let expected = if oldest_first {
                    [near, far]
                } else {
                    [far, near]
                };

                // The dense fixture fits in one time stretch. Only the
                // prefix's smaller text sample can split it across pages.
                for query in ["res*", "result"]
                    .into_iter()
                    .filter(|q| !dense || *q == "res*")
                {
                    let mut page = SearchPage {
                        oldest_first,
                        budget: Some(Duration::from_secs(60)),
                        after: None,
                    };
                    for at in expected {
                        let result = idx.search_page(query, None, 10, &filters, &page).unwrap();
                        assert_eq!(result.hits.len(), 1, "{query} dense={dense}");
                        assert_eq!(result.hits[0].seen.last_unix_ns, at);
                        page.after = result.next;
                    }
                    assert!(page.after.is_none());
                }
            }
        }
    }

    #[test]
    fn a_filtered_prefix_keeps_streaming_sparse_matches_after_the_first_page() {
        let dir = tempfile::tempdir().unwrap();
        let idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        // Every text matches. Only one command per 6144 references passes.
        // A two-hit continuation can see the next command in its bounded
        // sample, but filling the page would expand the prefix over history.
        idx.conn.execute_batch(
            "INSERT INTO places VALUES(1,'a');
             INSERT INTO text_store VALUES(1,randomblob(32),6,CAST('result' AS BLOB));
             INSERT INTO text_fts(rowid,text) SELECT id,text FROM text_chunks;
             WITH RECURSIVE times(t) AS (VALUES(1) UNION ALL SELECT t+1 FROM times WHERE t<24577)
             INSERT INTO chunk_refs(chunk,place,kind,first_unix_ns,last_unix_ns,from_segment,from_offset)
             SELECT 1,1,'piped',t,t,zeroblob(16),t FROM times;
             INSERT INTO executions(id,place,start_segment,start_offset,start_byte,start_ns,exit,method,rule_version)
             SELECT CAST(printf('%016d',id) AS BLOB),place,from_segment,from_offset,0,first_unix_ns,
                    (from_offset-1)%6144=0,'kernel-argv',1 FROM chunk_refs;",
        ).unwrap();
        let filters = CommandFilters {
            exit: Some(1),
            ..Default::default()
        };
        for oldest_first in [false, true] {
            let mut page = SearchPage {
                oldest_first,
                budget: Some(Duration::from_secs(60)),
                after: None,
            };
            for i in 0..5 {
                let result = idx.search_page("res*", None, 2, &filters, &page).unwrap();
                assert_eq!(result.hits.len(), 1);
                let expected = if oldest_first { i } else { 4 - i };
                assert_eq!(result.hits[0].seen.last_unix_ns, 1 + 6144 * expected);
                page.after = result.next;
                assert_eq!(page.after.is_none(), i == 4);
            }
        }
    }

    #[test]
    fn filtered_hits_beyond_legacy_output_keep_scope_order_and_ties() {
        let dir = tempfile::tempdir().unwrap();
        let idx = Index::open(&dir.path().join("index.sqlite")).unwrap();

        // Enough legacy references at either end to switch from the time
        // walk to sorting matching references. Four candidates tie in the
        // middle. One belongs to a different owner and one has the wrong exit.
        idx.conn.execute_batch(
            "BEGIN;
             INSERT INTO places VALUES(1,'allowed'),(2,'outside');
             INSERT INTO text_store SELECT column1, column2, octet_length(column3), CAST(column3 AS BLOB)
                FROM (VALUES(1,randomblob(32),'needle'),(2,randomblob(32),'other'));
             INSERT INTO text_fts(rowid,text) SELECT id,text FROM text_chunks;
             WITH RECURSIVE times(t) AS (VALUES(1) UNION ALL SELECT t+1 FROM times WHERE t<180000)
             INSERT INTO chunk_refs(chunk,place,kind,first_unix_ns,last_unix_ns)
             SELECT 1+t%2,1,'piped-legacy',t,t FROM times;
             INSERT INTO chunk_refs(chunk,place,kind,first_unix_ns,last_unix_ns,from_segment,from_offset)
             SELECT 1,1+(value=2),'piped',value,90000,zeroblob(16),value FROM
               (SELECT 1 AS value UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4);
             INSERT INTO executions(id,place,start_segment,start_offset,start_byte,start_ns,exit,method,rule_version)
             SELECT CAST(printf('%016d',id) AS BLOB),place,from_segment,from_offset,0,first_unix_ns,
                    from_offset!=3,'kernel-argv',1 FROM chunk_refs WHERE kind='piped';
             COMMIT;",
        ).unwrap();
        let filters = CommandFilters {
            exit: Some(1),
            ..Default::default()
        };
        let keys = ["allowed".to_owned()];
        for (oldest_first, expected) in [(true, [1, 4]), (false, [4, 1])] {
            let mut page = SearchPage {
                oldest_first,
                ..Default::default()
            };
            for offset in expected {
                let hits = idx
                    .search_page("nee*", Some(&keys), 1, &filters, &page)
                    .unwrap();
                assert_eq!(hits.hits.len(), 1);
                assert_eq!(hits.hits[0].seen.from.unwrap().1, offset);
                page.after = hits.next;
                assert!(page.after.is_some());
            }
            let end = idx
                .search_page("nee*", Some(&keys), 1, &filters, &page)
                .unwrap();
            assert!(end.hits.is_empty() && end.next.is_none());
        }
    }

    #[test]
    #[ignore = "builds a six-month index with a million commands"]
    fn six_months_of_output_stream_in_both_directions_during_a_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("index.sqlite");
        let mut writer = Index::open(&path).unwrap();

        // One distinct line every 15 seconds for 180 days. A common prefix
        // has a million expansions, but only every 4096th command failed.
        writer.conn.execute_batch(
            "BEGIN;
             CREATE TEMP TABLE nums(n INTEGER PRIMARY KEY);
             WITH RECURSIVE i(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM i WHERE n<1036800)
             INSERT INTO nums SELECT n FROM i;
             INSERT INTO places SELECT n, printf('runs/1000/%d',n) FROM nums WHERE n<=1037;
             INSERT INTO text_store SELECT n, randomblob(32), octet_length(t), CAST(t AS BLOB)
                FROM (SELECT n, printf('build result%07d ',n) ||
                CASE WHEN n%4096=0 THEN 'failed' ELSE 'okay' END AS t FROM nums);
             INSERT INTO text_fts(rowid,text) SELECT id,text FROM text_chunks;
             INSERT INTO chunk_refs(id,chunk,place,kind,first_unix_ns,last_unix_ns,from_segment,from_offset)
             SELECT n,n,1+(n-1)/1000,'piped',n*15000000000,n*15000000000,zeroblob(16),n FROM nums;
             INSERT INTO executions(id,place,start_segment,start_offset,start_byte,start_ns,
                                    end_ns,exit,method,rule_version)
             SELECT cast(printf('%016d',id) AS blob),place,from_segment,from_offset,0,first_unix_ns,
                    first_unix_ns+1,id%4096=0,'kernel-argv',1 FROM chunk_refs;
             DROP TABLE nums;
             COMMIT;"
        ).unwrap();

        // The reader should still see failures while a writer is clearing them.
        let tx = writer.conn.transaction().unwrap();
        tx.execute("UPDATE executions SET exit=0 WHERE exit=1", [])
            .unwrap();
        let reader = Index::open_read(&path).unwrap();
        for (query, exit, stride) in [
            ("build", None, 1),
            ("failed", None, 4096),
            ("build", Some(1), 4096),
            ("result*", Some(1), 4096),
        ] {
            let filters = CommandFilters {
                exit,
                ..Default::default()
            };
            for oldest_first in [false, true] {
                let mut page = SearchPage {
                    oldest_first,
                    budget: Some(Duration::from_secs(1)),
                    after: None,
                };
                let (mut seen, mut pages) = (0, 0);
                let start = Instant::now();
                while seen < 20 {
                    let found = reader
                        .search_page(query, None, 10, &filters, &page)
                        .unwrap();
                    pages += 1;
                    if pages == 1 {
                        eprintln!(
                            "{query} {exit:?} oldest={oldest_first} first {:?} hits={}",
                            start.elapsed(),
                            found.hits.len()
                        );
                    }
                    for hit in found.hits {
                        let position = if oldest_first {
                            seen + 1
                        } else {
                            1036800 / stride - seen
                        };
                        assert_eq!(hit.seen.last_unix_ns, position * stride * 15_000_000_000);
                        seen += 1;
                    }
                    page.after = found.next;
                    assert!(page.after.is_some() && pages < 1000);
                }
                eprintln!("  {seen} hits in {pages} pages: {:?}", start.elapsed());
            }
        }
    }

    #[test]
    #[ignore = "builds 20 million output references and streams four searches beside a writer"]
    fn concurrent_history_streams_preserve_order_under_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.sqlite");
        let mut writer = Index::open(&path).unwrap();
        const ROWS: u64 = 20_000_000;
        // Keep the 8,192 active index leaves resident during fixture generation.
        writer
            .conn
            .pragma_update(None, "cache_size", -65536)
            .unwrap();
        writer
            .conn
            .execute_batch(&format!(
                "BEGIN;
             WITH RECURSIVE p(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM p WHERE n<20000)
             INSERT INTO places SELECT n,printf('runs/1000/%d',n) FROM p;
             WITH RECURSIVE t(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM t WHERE n<8192)
             INSERT INTO text_store SELECT n, randomblob(32), octet_length(s), CAST(s AS BLOB)
                FROM (SELECT n, printf('build step%04d ',n) ||
                CASE WHEN n%4096=0 THEN 'failed' ELSE 'okay' END AS s FROM t);
             INSERT INTO text_fts(rowid,text) SELECT id,text FROM text_chunks;
             WITH RECURSIVE r(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM r WHERE n<{ROWS})
             INSERT INTO chunk_refs(id,chunk,place,kind,first_unix_ns,last_unix_ns)
             SELECT n,1+(n-1)%8192,1+(n-1)/1000,'piped',n,n FROM r;
             COMMIT;"
            ))
            .unwrap();

        // All four connections must still see the committed endpoints.
        let tx = writer.conn.transaction().unwrap();
        let deleted = tx
            .execute(
                "DELETE FROM chunk_refs WHERE id IN (1, 4096, ?1 - (?1 % 4096), ?1)",
                [ROWS as i64],
            )
            .unwrap();
        assert_eq!(deleted, 4);
        let gate = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for (query, stride) in [("build", 1), ("failed", 4096)] {
                for oldest_first in [false, true] {
                    let (gate, path) = (&gate, &path);
                    scope.spawn(move || {
                        gate.wait();
                        let start = Instant::now();
                        let reader = Index::open_read(path).unwrap();
                        let mut page = SearchPage {
                            oldest_first,
                            budget: Some(Duration::from_secs(1)),
                            after: None,
                        };
                        let mut seen = 0;
                        for _ in 0..1000 {
                            let found = reader
                                .search_page(query, None, 50, &CommandFilters::default(), &page)
                                .unwrap();
                            for hit in found.hits {
                                if seen == 0 {
                                    eprintln!(
                                        "{query} oldest={oldest_first} first hit {:?}",
                                        start.elapsed()
                                    );
                                }
                                let position = if oldest_first {
                                    seen + 1
                                } else {
                                    ROWS / stride - seen
                                };
                                assert_eq!(hit.seen.last_unix_ns, position * stride);
                                seen += 1;
                            }
                            if seen >= 200 {
                                break;
                            }
                            page.after = found.next;
                            assert!(page.after.is_some());
                        }
                        assert!(seen >= 200);
                        eprintln!(
                            "{query} oldest={oldest_first} {seen} hits {:?}",
                            start.elapsed()
                        );
                    });
                }
            }
        });
    }

    #[test]
    fn a_prefix_walk_can_resume_beyond_a_stretch_without_matches() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        let text: Vec<_> = (0..4100)
            .map(|n| {
                let word = if n < 4 { "file" } else { "other" };
                (seen("a", n), format!("{word}{n}"))
            })
            .collect();
        let refs: Vec<_> = text.iter().map(|(s, t)| (s.clone(), t.as_str())).collect();
        idx.replace("a", "s", &chunks(&refs)).unwrap();
        idx.sorted = 2;
        assert_eq!(idx.paged(r#""file"*"#, None, 2, false), [4, 3, 2, 1]);
        assert_eq!(idx.paged(r#""file"*"#, None, 2, true), [1, 2, 3, 4]);
    }

    #[test]
    fn command_windows_keep_late_output_and_resume_past_empty_pages() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        let screens = [12, 15, 19].map(|t| {
            (
                Seen {
                    kind: COMMAND_SCREEN.into(),
                    ..seen("a", t)
                },
                "needle",
            )
        });
        idx.replace("a", "s", &chunks(&screens)).expect("screens");
        idx.replace("b", "s", &chunks(&[(seen("b", 30), "needle")]))
            .expect("noise");
        idx.conn
            .execute_batch(
                "INSERT INTO executions(id, place, start_segment, start_offset, start_byte,
                                    start_ns, end_ns, exit, method, rule_version)
             SELECT zeroblob(16), id, zeroblob(16), 0, 0, 10, 20, 3, 'osc133', 1
               FROM places WHERE key = 'a';
             WITH RECURSIVE times(t) AS (VALUES(1) UNION ALL SELECT t+1 FROM times WHERE t<4096)
             INSERT INTO chunk_refs(chunk, place, kind, first_unix_ns, last_unix_ns)
             SELECT r.chunk, r.place, r.kind, t+30, t+31 FROM chunk_refs r, times
              WHERE r.place = (SELECT id FROM places WHERE key='b');",
            )
            .expect("one command and a full stretch of newer unrelated output");
        let filters = CommandFilters {
            since: Some(10),
            before: Some(11),
            exit: Some(3),
            ..Default::default()
        };

        let scoped_prefix = idx
            .search_page(
                "nee*",
                Some(&["a".into()]),
                2,
                &filters,
                &SearchPage {
                    oldest_first: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(scoped_prefix.hits.len(), 2);
        assert!(scoped_prefix.hits[0].seen.last_unix_ns < scoped_prefix.hits[1].seen.last_unix_ns);
        assert!(
            scoped_prefix
                .hits
                .iter()
                .all(|hit| hit.command_id.is_some())
        );
        let mismatched = CommandFilters {
            exit: Some(9),
            ..filters
        };
        assert!(
            idx.search_page(
                "nee*",
                None,
                2,
                &mismatched,
                &SearchPage {
                    oldest_first: true,
                    ..Default::default()
                }
            )
            .unwrap()
            .hits
            .is_empty()
        );

        // Only b is allowed, but only a has a command in the window.
        idx.sorted = 4;
        let scoped = idx
            .search_page(
                "needle",
                Some(&["b".into()]),
                2,
                &filters,
                &SearchPage::default(),
            )
            .expect("scoped window");
        assert!(scoped.hits.is_empty() && scoped.next.is_none());

        // With a zero budget the walk must resume after the empty first stretch.
        for threshold in [4, 0] {
            idx.sorted = threshold;
            for oldest_first in [false, true] {
                let mut page = SearchPage {
                    oldest_first,
                    budget: Some(Duration::ZERO),
                    after: None,
                };
                let mut times = Vec::new();
                for n in 0..6 {
                    let found = idx
                        .search_page("needle", None, 2, &filters, &page)
                        .expect("page");
                    if n == 0 && !oldest_first {
                        assert_eq!(found.hits.len(), if threshold == 0 { 0 } else { 2 });
                    }
                    times.extend(found.hits.iter().map(|h| h.seen.last_unix_ns));
                    page.after = found.next;
                    if page.after.is_none() {
                        break;
                    }
                }
                assert!(page.after.is_none());
                assert_eq!(
                    times,
                    if oldest_first {
                        [13, 16, 20]
                    } else {
                        [20, 16, 13]
                    }
                );
            }
        }
    }

    #[test]
    fn a_window_is_on_command_starts_whenever_the_output_was_written() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        let segment = Id::from_u128(1);
        let command = |start_ns: u64| Command {
            container: None,
            output_bytes: None,
            id: Id::from_u128(u128::from(start_ns)),
            start: Coord {
                segment,
                offset: start_ns,
                byte: 0,
            },
            start_ns,
            end_ns: Some(start_ns + 5),
            output: None,
            text: Some("make".into()),
            exit: Some(0),
            cwd: None,
            method: Method::Osc133,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        };
        // What a command wrote names where the command starts, whenever it was written.
        let wrote = |key: &str, start_ns: u64, first: u64, last: u64| {
            (
                Seen {
                    terminal: key.into(),
                    kind: PIPED.into(),
                    first_unix_ns: first,
                    last_unix_ns: last,
                    from: Some((segment.to_bytes(), start_ns)),
                    to: None,
                },
                "needle".to_owned(),
            )
        };
        let record = |idx: &mut Index, key: &str, starts: &[u64], chunks: Vec<(Seen, String)>| {
            let derived = Derived {
                chunks,
                commands: starts.iter().map(|start_ns| command(*start_ns)).collect(),
                ..Default::default()
            };
            idx.replace(key, "s", &derived).expect("record");
        };

        // A command started at 10 writes at once, and again long after the window closes.
        // The next command in the same recording starts outside the window.
        let late = vec![
            wrote("long", 10, 10, 12),
            wrote("long", 10, 4000, 5000),
            wrote("long", 50, 50, 52),
        ];
        record(&mut idx, "long", &[10, 50], late);
        for start_ns in [100, 101, 102] {
            let key = format!("runs/1000/{start_ns}");
            let output = vec![wrote(&key, start_ns, start_ns, start_ns + 1)];
            record(&mut idx, &key, &[start_ns], output);
        }
        let found = |idx: &Index, since, before, oldest_first| -> Vec<(String, u64)> {
            let filters = CommandFilters {
                since: Some(since),
                before: Some(before),
                ..Default::default()
            };
            let page = SearchPage {
                oldest_first,
                ..Default::default()
            };
            idx.search_page("needle", None, 10, &filters, &page)
                .expect("page")
                .hits
                .into_iter()
                .map(|hit| (hit.seen.terminal, hit.seen.last_unix_ns))
                .collect()
        };

        // The same answers whether the matches are sorted, or the references are walked by
        // time with the text tested first, or with the command tested first.
        for sorted in [SORTED, 2, 0] {
            idx.sorted = sorted;
            let long = [("long".to_owned(), 5000), ("long".to_owned(), 12)];
            assert_eq!(found(&idx, 10, 11, false), long, "sorted under {sorted}");
            let mut oldest = long.clone();
            oldest.reverse();
            assert_eq!(found(&idx, 10, 11, true), oldest, "sorted under {sorted}");

            // The window is on command starts: the runs' own, and never the older command's
            // later output that falls inside it.
            let runs = [102_u64, 101, 100].map(|t| (format!("runs/1000/{t}"), t + 1));
            assert_eq!(found(&idx, 100, 4500, false), runs, "sorted under {sorted}");
        }
    }

    fn seen(terminal: &str, t: u64) -> Seen {
        Seen {
            terminal: terminal.into(),
            kind: "committed".into(),
            first_unix_ns: t,
            last_unix_ns: t + 1,
            from: None,
            to: None,
        }
    }

    #[test]
    fn identical_text_is_one_chunk_seen_twice_and_searchable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        let text = "error: linker `cc` not found".to_owned();
        idx.replace("a", "s1", &chunks(&[(seen("a", 10), &text)]))
            .expect("a");
        idx.replace("b", "s1", &chunks(&[(seen("b", 20), &text)]))
            .expect("b");
        let hits = idx.search("linker", 10).expect("search");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].seen.terminal, "b", "newest first");
        assert_eq!(hits[0].hash, hits[1].hash);
        assert!(hits[0].snippet.contains("[linker]"), "{}", hits[0].snippet);
        let chunks: i64 = idx
            .conn
            .query_row("SELECT count(*) FROM text_chunks", [], |r| r.get(0))
            .expect("count");
        assert_eq!(chunks, 1);
    }

    #[test]
    fn replacing_a_recording_keeps_text_in_its_own_scope() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let derived = chunks(&[(seen("other", 1), "distinctive output")]);
        index
            .replace("mine", "snapshot", &derived)
            .expect("replace");

        let mine = vec!["mine".to_owned()];
        let other = vec!["other".to_owned()];
        assert!(
            index
                .search_in("distinctive", &other, 10)
                .expect("other recording")
                .is_empty()
        );
        let hits = index.search_in("distinctive", &mine, 10).expect("mine");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].seen.terminal, "mine");
        index.forget("mine").expect("forget");
        assert!(index.search("distinctive", 10).expect("search").is_empty());
    }

    #[test]
    fn replacing_a_terminal_drops_its_old_refs_and_vacuum_their_chunks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        idx.replace("a", "s1", &chunks(&[(seen("a", 1), "old words")]))
            .expect("first");
        assert_eq!(idx.ingested("a").expect("ingested").as_deref(), Some("s1"));
        idx.replace("a", "s2", &chunks(&[(seen("a", 2), "new words")]))
            .expect("second");
        let stored: Vec<String> = idx
            .conn
            .prepare("SELECT text FROM text_chunks")
            .expect("chunk storage")
            .query_map([], |row| row.get(0))
            .expect("stored rows")
            .collect::<Result<_, _>>()
            .expect("stored text");
        assert_eq!(stored, ["new words"]);
        assert!(idx.search("old", 10).expect("search").is_empty());
        assert_eq!(idx.search("new", 10).expect("search").len(), 1);
        idx.vacuum().expect("vacuum");
        assert!(idx.search("old", 10).expect("search").is_empty());
        assert_eq!(idx.ingested("a").expect("ingested").as_deref(), Some("s2"));
    }

    #[test]
    fn startup_reclaims_legacy_text_and_the_full_scrub_reclaims_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        index
            .replace("a", "source", &chunks(&[(seen("a", 1), "orphan")]))
            .expect("initial indexed text");
        index
            .conn
            .execute("DELETE FROM chunk_refs", [])
            .expect("legacy cleanup");
        index
            .conn
            .execute_batch(
                "INSERT INTO dirs(path) VALUES ('unused');
             INSERT INTO stdios(stdio) VALUES ('unused');",
            )
            .unwrap();
        let metadata = |idx: &Index| {
            idx.conn
                .query_row(
                    "SELECT (SELECT count(*) FROM dirs) + (SELECT count(*) FROM stdios)",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
        };
        index.reclaim_legacy_text().expect("reclaim orphan");
        assert_eq!(metadata(&index), 2, "startup leaves metadata to the scrub");
        let total: i64 = index
            .conn
            .query_row(
                "SELECT (SELECT count(*) FROM text_chunks)
                    + (SELECT count(*) FROM text_fts WHERE text_fts MATCH 'orphan')",
                [],
                |row| row.get(0),
            )
            .expect("stored and indexed text count");
        assert_eq!(total, 0);
        index.scrub().expect("scrub");
        assert_eq!(metadata(&index), 0);
    }

    #[test]
    fn search_preserves_the_start_offset_and_range_across_segments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let start = Id::from_u128(1).to_bytes();
        let end = Id::from_u128(2).to_bytes();
        let mut located = Seen {
            from: Some((start, 42)),
            to: Some((end, 100)),
            ..seen("a", 1)
        };
        index
            .replace(
                "a",
                "source",
                &chunks(&[(located.clone(), "recorded output")]),
            )
            .expect("index the recording");
        let hits = index.search("recorded", 1).expect("hit");
        assert_eq!(hits[0].seen.from, Some((start, 42)));
        assert_eq!(hits[0].replay_end, Some(end));

        located.to = Some((start, 100));
        assert_eq!(located.replay_range(), None);
        located.from = Some((end, 42));
        assert_eq!(located.replay_range(), None);
    }

    #[test]
    fn a_hit_names_its_command_and_resolves_its_evidence() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        let submission = Submission {
            id: Id::from_u128(4),
            at: Coord {
                segment: Id::from_u128(1),
                offset: 18,
                byte: 0,
            },
            unix_ns: 90,
            text: Some("cargo build".into()),
            principal: None,
        };
        let output = OutputBounds::new(
            Coord {
                segment: Id::from_u128(1),
                offset: 40,
                byte: 1,
            },
            Coord {
                segment: Id::from_u128(2),
                offset: 80,
                byte: 4,
            },
            Id::from_u128(1),
            Id::from_u128(2),
        )
        .expect("ordered output bounds");
        let cmd = Command {
            container: None,
            output_bytes: Some(4096),
            id: Id::from_u128(5),
            start: Coord {
                segment: Id::from_u128(1),
                offset: 24,
                byte: 3,
            },
            start_ns: 100,
            end_ns: Some(200),
            output: Some(output),
            text: Some("cargo build".into()),
            exit: Some(101),
            cwd: Some("/src".into()),
            method: Method::Osc133,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: Some(88),
        };
        let command_id = cmd.id;
        let start = cmd.start;
        let d = Derived {
            chunks: vec![
                (seen("a", 150), "error: linker failed".into()),
                (seen("a", 250), "later error witness".into()),
                (
                    Seen {
                        kind: COMMAND_SCREEN.into(),
                        last_unix_ns: 175,
                        ..seen("a", 150)
                    },
                    "covered witness".into(),
                ),
                (
                    Seen {
                        kind: COMMAND_SCREEN.into(),
                        last_unix_ns: 125,
                        ..seen("a", 100)
                    },
                    "different opening frame".into(),
                ),
            ],
            submissions: vec![submission.clone()],
            commands: vec![cmd],
        };
        let head = idx.command_head().expect("initial journal head");
        idx.replace("a", "s1", &d).expect("replace");
        assert_ne!(idx.command_head().expect("updated journal head"), head);
        assert_eq!(
            idx.command_cid("a", command_id).expect("kernel id"),
            Some(88)
        );
        assert_eq!(
            idx.commands_in(&["a".into()], 1).expect("listing")[0].output_bytes,
            Some(4096),
            "how much it wrote, listed"
        );
        assert_eq!(
            idx.command_cid("peer", command_id).expect("peer scope"),
            None
        );
        assert_eq!(
            idx.command_output_bounds("a", command_id)
                .expect("output bounds"),
            Some(output)
        );
        assert_eq!(
            idx.command_output_bounds("peer", command_id)
                .expect("peer bounds"),
            None
        );
        assert_eq!(
            idx.command_start(&command_id.to_bytes())
                .expect("command start"),
            Some(At {
                terminal: "a".into(),
                segment: start.segment.to_bytes(),
                offset: start.offset,
                byte: start.byte,
            })
        );
        assert_eq!(
            idx.submission_at(&submission.id.to_bytes())
                .expect("submission coordinate"),
            Some(At {
                terminal: "a".into(),
                segment: submission.at.segment.to_bytes(),
                offset: submission.at.offset,
                byte: 0,
            })
        );
        assert_eq!(
            idx.submissions(1).expect("latest submission"),
            [SubmissionRow {
                id: submission.id.to_bytes(),
                terminal: "a".into(),
                unix_ns: submission.unix_ns,
                text: submission.text,
            }]
        );
        let mut hits = idx.search("error", 10).expect("search");
        hits.sort_by_key(|h| h.seen.first_unix_ns);
        assert_eq!(hits[0].command.as_deref(), Some("cargo build"));
        assert_eq!(hits[0].cwd.as_deref(), Some("/src"));
        assert_eq!(hits[0].attribution.as_deref(), Some("osc133"));
        assert_eq!(hits[0].command_id, Some(command_id.to_bytes()));
        assert_eq!(hits[1].command, None, "printed after it ended");
        assert_eq!(hits[1].command_id, None, "outside any command");
        let filters = CommandFilters {
            exit: Some(101),
            directory: Some("/src"),
            since: Some(100),
            before: Some(101),
            min_duration: Some(100),
            ..Default::default()
        };
        let filtered = idx
            .search_filtered("witness", Some(&["a".into()]), 1, &filters)
            .expect("filtered search");
        assert_eq!(
            filtered.len(),
            1,
            "the newer unattributed hit cannot take the slot"
        );
        assert_eq!(filtered[0].command.as_deref(), Some("cargo build"));
        assert!(
            idx.search_filtered("linker", Some(&["a".into()]), 1, &filters)
                .expect("scrollback does not establish exact attribution")
                .is_empty()
        );
        let peer = idx
            .search_filtered("witness", Some(&["peer".into()]), 1, &filters)
            .expect("another recording");
        assert!(peer.is_empty());
        // A pattern keeps hits whose command's text matches it, and only exact ones.
        for (pattern, hits) in [("cargo *", 1), ("ls*", 0)] {
            let commands = [pattern.to_owned()];
            let by_text = CommandFilters {
                commands: &commands,
                ..Default::default()
            };
            let found = idx
                .search_filtered("witness", Some(&["a".into()]), 10, &by_text)
                .expect("search by command text");
            assert_eq!(found.len(), hits, "{pattern}");
        }

        // The same answers where the references are walked by time.
        idx.sorted = 0;
        let walked = idx
            .search_filtered("witness", Some(&["a".into()]), 1, &filters)
            .expect("filtered search, walked");
        assert_eq!(walked[0].command.as_deref(), Some("cargo build"));
        assert!(
            idx.search_filtered("witness", Some(&["peer".into()]), 1, &filters)
                .expect("another recording, walked")
                .is_empty()
        );
        idx.sorted = SORTED;
        let covered = idx.search("covered", 10).expect("covered interval");
        assert_eq!(covered[0].command.as_deref(), Some("cargo build"));
        let other = idx.search("different", 10).expect("different start frame");
        assert_eq!(other[0].command, None, "equal times need matching evidence");
        let cmds = idx.commands(10).expect("commands");
        assert_eq!(cmds.len(), 1);
        assert_eq!(
            (cmds[0].exit, cmds[0].method.as_str()),
            (Some(101), "osc133")
        );
    }

    #[test]
    fn another_recordings_newer_command_does_not_take_a_scoped_slot() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("index.sqlite")).expect("index");
        for (key, time) in [("mine", 1), ("peer", 2)] {
            let row = Command {
                container: None,
                output_bytes: None,
                id: Id::from_u128(u128::from(time)),
                start: Coord {
                    segment: Id::now(),
                    offset: 24,
                    byte: 0,
                },
                start_ns: time,
                end_ns: Some(time + 1),
                output: None,
                text: Some(format!("printf {key}")),
                exit: Some(0),
                cwd: Some("/src".into()),
                method: Method::Osc133,
                submission: None,
                principal: Some("tester".into()),
                pid: None,
                ppid: None,
                stdio: None,
                cid: None,
            };
            idx.replace(
                key,
                "segment",
                &Derived {
                    commands: vec![row],
                    ..Default::default()
                },
            )
            .expect("record a command");
        }
        assert_eq!(idx.commands(1).expect("all")[0].terminal, "peer");
        let own = idx
            .commands_in(&["mine".into()], 1)
            .expect("scoped commands");
        assert_eq!(own[0].terminal, "mine");
        assert_eq!(own[0].exit, Some(0));
        assert!(idx.commands_in(&[], 1).expect("empty scope").is_empty());
        // Counted only where asked: a peer's recording is not in the answer.
        assert_eq!(
            idx.command_counts(&["mine".into(), "none".into()])
                .expect("counts"),
            [("mine".to_owned(), 1)]
        );
        // With no list, every recording that holds a command.
        let mut all = idx.command_counts_in(None).expect("counts of all");
        all.sort();
        assert_eq!(all, [("mine".to_owned(), 1), ("peer".to_owned(), 1)]);
        // Matched against patterns, blanks around the text ignored; one never taken in,
        // left out, and one taken in with no commands, holding none.
        idx.replace("empty", "segment", &Derived::default())
            .expect("an empty recording");
        let keys = ["mine".into(), "empty".into(), "none".into()];
        assert_eq!(
            idx.command_presence_in(Some(&keys)).unwrap(),
            [("mine".into(), 1)]
        );
        let verdicts = |patterns: &[&str]| {
            let patterns: Vec<String> = patterns.iter().map(|p| (*p).to_owned()).collect();
            let filters = CommandFilters {
                commands: &patterns,
                ..Default::default()
            };
            let mut found: Vec<(String, bool, bool)> = idx
                .command_matches(&keys, &filters)
                .expect("matches")
                .into_iter()
                .map(|(key, source, any, all)| {
                    assert_eq!(source, "segment");
                    (key, any, all)
                })
                .collect();
            found.sort();
            found
        };
        assert_eq!(
            verdicts(&["printf *"]),
            [("empty".into(), false, true), ("mine".into(), true, true)]
        );
        assert_eq!(verdicts(&["ls*"])[1], ("mine".into(), true, false));
        assert_eq!(
            verdicts(&[])[1],
            ("mine".into(), true, true),
            "nothing asked"
        );
    }

    #[test]
    fn distinct_line_scan_agrees_with_the_literal_time_probe() {
        let dir = tempfile::tempdir().unwrap();
        let idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        for text in ["Echo %_\\", "echo x", "CAFÉ", "café", "one\0TWO", ""] {
            idx.conn.execute(INSERT_LINE, [text]).unwrap();
        }
        for needle in ["ECHO", "%_", "\\", "café", "É", "two", "\0T", "absent"] {
            idx.text_test(needle, false).unwrap();
            let different: i64 = idx
                .conn
                .query_row(
                    "SELECT count(*) FROM command_lines
                 WHERE (instr(lower(text),lower(?1)) > 0) != (id IN temp.lines_hit)",
                    [needle],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(different, 0, "{needle:?}");
        }
    }

    #[test]
    fn command_pages_keep_every_id_at_a_shared_timestamp() {
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("index.sqlite")).unwrap();
        for (terminal, ids) in [
            ("mine", &[1, 2, 3][..]),
            ("other", &[4][..]),
            ("runs/1000/r", &[5][..]),
        ] {
            let commands = ids
                .iter()
                .map(|id| Command {
                    container: None,
                    output_bytes: None,
                    id: Id::from_u128(*id),
                    start: Coord {
                        segment: Id::now(),
                        offset: 24,
                        byte: 0,
                    },
                    start_ns: 100,
                    end_ns: None,
                    output: None,
                    text: Some("echo test".into()),
                    exit: None,
                    cwd: None,
                    method: Method::Osc133,
                    submission: None,
                    principal: None,
                    pid: None,
                    ppid: None,
                    stdio: None,
                    cid: None,
                })
                .collect();
            idx.replace(
                terminal,
                "segment",
                &Derived {
                    commands,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let keys = ["mine".to_string()];
        let filters = CommandFilters::default();
        assert_eq!(
            idx.command_presence_in(Some(&keys)).unwrap(),
            [("mine".into(), 1)]
        );
        assert_eq!(idx.command_counts(&keys).unwrap(), [("mine".into(), 3)]);
        let first = idx
            .page_commands_in(&keys, 2, "echo", None, &filters, None)
            .unwrap();
        let before = (100, first[1].id.as_slice());
        let older = idx
            .page_commands_in(&keys, 2, "echo", None, &filters, Some(before))
            .unwrap();
        let ids: Vec<_> = first.iter().chain(&older).map(|row| row.id).collect();
        assert_eq!(ids, [3, 2, 1].map(|id| Id::from_u128(id).to_bytes()));

        // A scoped time walk and a selective lookup agree across equal timestamps.
        for limit in [2, 10] {
            let rows = idx
                .page_commands_in(&keys, limit, "", None, &filters, Some((100, &ids[0])))
                .unwrap();
            assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), ids[1..]);
        }

        // Force both fallback plans past the initial bounded probe. A
        // missing key must never widen the scope to the other recordings.
        let scoped = ["mine".to_string(), "missing".to_string()];
        for sorted in [1, SORTED] {
            idx.sorted = sorted;
            for oldest in [false, true] {
                let owner = SearchOwner {
                    uid: 1000,
                    observed: &keys,
                    kinds: &[],
                };
                let rows = idx
                    .scoped_commands(
                        HistoryScope::Owner(owner),
                        false,
                        300,
                        "",
                        None,
                        &filters,
                        None,
                        oldest,
                    )
                    .unwrap();
                let mut expected = [5, 3, 2, 1].map(|id| Id::from_u128(id).to_bytes());
                if oldest {
                    expected.reverse();
                }
                assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), expected);
            }
            for keys in [keys.as_slice(), scoped.as_slice()] {
                for oldest in [false, true] {
                    let rows = idx
                        .ordered_commands(
                            Some(keys),
                            false,
                            300,
                            "",
                            None,
                            &filters,
                            Some((100, &ids[1])),
                            oldest,
                        )
                        .unwrap();
                    assert_eq!(rows.len(), 1);
                    assert_eq!(rows[0].id, if oldest { ids[0] } else { ids[2] });
                }
            }
        }

        // With no list every recording is read, and one command is found by its id.
        let all = idx
            .page_commands(None, false, 10, "", None, &filters, None)
            .unwrap();
        let ids: Vec<_> = all.iter().map(|row| row.id).collect();
        assert_eq!(ids, [5, 4, 3, 2, 1].map(|id| Id::from_u128(id).to_bytes()));
        let wanted = Id::from_u128(4).to_bytes();
        let one = idx
            .page_commands(None, false, 1, "", Some(&wanted), &filters, None)
            .unwrap();
        assert_eq!((one.len(), one[0].terminal.as_str()), (1, "other"));
        assert!(
            idx.page_commands(Some(&keys), false, 1, "", Some(&wanted), &filters, None)
                .unwrap()
                .is_empty(),
            "an id outside the list is not found"
        );
        // A run's commands are left out on request.
        let count = |terminals_only| {
            idx.page_commands(None, terminals_only, 10, "", None, &filters, None)
                .unwrap()
                .len()
        };
        assert_eq!((count(false), count(true)), (5, 4));
    }

    #[test]
    fn command_metadata_filters_apply_before_limit_within_scope() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let command = |start, exit, cwd: &str, principal: &str, end| Command {
            container: None,
            output_bytes: None,
            id: Id::from_u128(u128::from(start)),
            start: Coord {
                segment: Id::from_u128(1),
                offset: start,
                byte: 0,
            },
            start_ns: start,
            end_ns: end,
            output: None,
            text: Some("make".into()),
            exit,
            cwd: Some(cwd.into()),
            method: Method::Osc133,
            submission: None,
            principal: Some(principal.into()),
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        };
        let wanted = command(10, Some(0), "/src", "worker", Some(20));
        let wanted_id = wanted.id.to_bytes();
        idx.replace(
            "mine",
            "s",
            &Derived {
                commands: vec![
                    wanted,
                    command(9, Some(0), "/src", "worker", Some(20)),
                    command(11, Some(1), "/src", "worker", Some(21)),
                    command(12, Some(0), "/other", "worker", Some(22)),
                    command(13, Some(0), "/src", "other", Some(23)),
                    command(14, Some(0), "/src", "worker", None),
                    command(15, Some(0), "/src", "worker", Some(24)),
                    command(16, Some(0), "/src", "worker", Some(26)),
                ],
                ..Default::default()
            },
        )
        .expect("my history");
        let mut peer = command(15, Some(0), "/src", "worker", Some(25));
        peer.id = Id::from_u128(100);
        idx.replace(
            "peer",
            "s",
            &Derived {
                commands: vec![peer],
                ..Default::default()
            },
        )
        .expect("peer history");
        let filters = CommandFilters {
            exit: Some(0),
            directory: Some("/src"),
            principal: Some("worker"),
            since: Some(10),
            before: Some(16),
            min_duration: Some(10),
            commands: &[],
        };
        let rows = idx
            .filter_commands_in(&["mine".into()], 1, "make", None, &filters)
            .expect("scoped filter");
        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), [wanted_id]);
        let all_matches = idx
            .filter_commands_in(&["mine".into()], 20, "", None, &filters)
            .expect("all scoped matches");
        assert_eq!(all_matches.len(), 1);

        // Force the sparse text fallback. Both places have a matching command.
        let keys = ["mine".into(), "missing".into()];
        for oldest_first in [true, false] {
            let rows = idx
                .ordered_commands(
                    Some(&keys),
                    false,
                    20,
                    "make",
                    None,
                    &filters,
                    None,
                    oldest_first,
                )
                .unwrap();
            assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), [wanted_id]);
            let denied = idx
                .ordered_commands(
                    Some(&keys),
                    false,
                    1,
                    "make",
                    Some(&Id::from_u128(100).to_bytes()),
                    &filters,
                    None,
                    oldest_first,
                )
                .unwrap();
            assert!(denied.is_empty());
        }
    }

    #[test]
    fn a_command_preview_uses_its_own_invocation_and_recording() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let invoke = |id, start_ns, text: &str| Command {
            container: None,
            output_bytes: None,
            id: Id::from_u128(id),
            start: Coord {
                segment: Id::from_u128(1),
                offset: start_ns,
                byte: 0,
            },
            start_ns,
            end_ns: Some(start_ns + 8),
            output: None,
            text: Some(text.into()),
            exit: Some(0),
            cwd: None,
            method: Method::Osc133,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        };
        let snapshot = |at, text: &str| {
            (
                Seen {
                    kind: COMMAND_SCREEN.into(),
                    last_unix_ns: at + 2,
                    ..seen("mine", at)
                },
                text.to_owned(),
            )
        };
        idx.replace(
            "mine",
            "s",
            &Derived {
                commands: vec![
                    invoke(1, 10, "probe --flag"),
                    invoke(2, 20, "probe --flag"),
                    invoke(3, 30, "true"),
                ],
                chunks: vec![snapshot(11, "first result"), snapshot(21, "second result")],
                ..Default::default()
            },
        )
        .expect("insert");
        let allowed = vec!["mine".into()];
        let filtered = idx
            .find_commands_in(&allowed, 1, "PROBE --", None)
            .expect("filter");
        assert_eq!(
            filtered[0].id,
            Id::from_u128(2).to_bytes(),
            "filter before limit"
        );
        for (id, expected) in [
            (1, Some("first result")),
            (2, Some("second result")),
            (3, None),
        ] {
            let id = Id::from_u128(id).to_bytes();
            let rows = idx
                .find_commands_in(&allowed, 1, "", Some(&id))
                .expect("select by ID");
            assert_eq!(
                idx.command_screen(&rows[0], 50)
                    .expect("preview")
                    .as_deref(),
                expected
            );
            assert!(
                idx.find_commands_in(&["peer".into()], 1, "", Some(&id))
                    .expect("scope")
                    .is_empty()
            );
        }
    }

    #[test]
    fn adding_missing_output_bounds_preserves_same_version_search_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("index.sqlite");
        let mut idx = Index::open(&path).expect("index");
        idx.replace(
            "a",
            "expired",
            &chunks(&[(seen("a", 1), "archived output")]),
        )
        .expect("archive");
        idx.conn
            .execute_batch(
                "DROP TRIGGER clear_command_bounds_on_delete;
             DROP TRIGGER clear_command_bounds_on_insert;
             DROP TABLE command_output_bounds;",
            )
            .expect("remove optional bounds table");
        drop(idx);
        let old = Index::open_read(&path).expect("old read-only index");
        assert!(
            old.command_output_bounds("a", Id::from_u128(1))
                .expect("lookup")
                .is_none()
        );
        drop(old);
        let upgraded = Index::open(&path).expect("upgrade");
        assert_eq!(
            upgraded.ingested("a").expect("source").as_deref(),
            Some("expired")
        );
        assert_eq!(upgraded.search("archived", 1).expect("search").len(), 1);
    }

    /// A replay renders a recording again a slice at a time. Each slice repeats the start of
    /// what the index holds: neither those rows nor the ones after them are written again,
    /// and only the last slice trims what no longer holds.
    #[test]
    fn a_partial_replay_leaves_the_rest_of_a_recordings_text_in_place() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let all: Vec<(Seen, String)> = (1..=6)
            .map(|n| (seen("a", n), format!("alpha {n}")))
            .collect();
        let slice = |from: usize, to: usize, screen: Option<&str>| Derived {
            chunks: all[from..to]
                .iter()
                .cloned()
                .chain(screen.map(|text| (seen("a", 99), text.to_owned())))
                .collect(),
            ..Derived::default()
        };
        let refs = |index: &Index| -> Vec<i64> {
            index
                .conn
                .prepare("SELECT id FROM chunk_refs ORDER BY id")
                .expect("refs")
                .query_map([], |r| r.get(0))
                .expect("refs")
                .collect::<Result<_, _>>()
                .expect("refs")
        };
        index
            .replace_live("a", "live", &slice(0, 6, None), None, 6, false)
            .expect("indexed live");
        let held = refs(&index);

        // Its screen at a slice's cut is not written over the text after it.
        let first = index
            .replace_live("a", "replay", &slice(0, 2, Some("screen")), None, 2, true)
            .expect("first slice");
        assert_eq!(
            refs(&index),
            held,
            "the first slice rewrote what follows it"
        );
        let next = index
            .replace_live(
                "a",
                "replay",
                &slice(2, 4, Some("screen")),
                Some(&first),
                2,
                true,
            )
            .expect("next slice");
        assert_eq!(refs(&index), held, "a later slice rewrote what follows it");
        index
            .replace_live("a", "replay", &slice(4, 5, None), Some(&next), 1, false)
            .expect("last slice");
        assert_eq!(
            refs(&index),
            held[..5],
            "the last slice kept text that no longer holds"
        );
        assert!(index.search("screen", 10).expect("search").is_empty());
    }

    #[test]
    fn a_tail_row_committed_unchanged_stays_when_the_next_tail_is_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut live = Index::open(&dir.path().join("live.sqlite")).expect("live index");
        let first = live
            .replace_live(
                "a",
                "first",
                &chunks(&[(seen("a", 1), "alpha one"), (seen("a", 2), "alpha two")]),
                None,
                1,
                false,
            )
            .expect("first snapshot");
        // The provisional second chunk is confirmed as it stood.
        let second = live
            .replace_live(
                "a",
                "second",
                &chunks(&[(seen("a", 2), "alpha two"), (seen("a", 3), "alpha three")]),
                Some(&first),
                1,
                false,
            )
            .expect("second snapshot");
        live.replace_live(
            "a",
            "third",
            &chunks(&[(seen("a", 4), "alpha four")]),
            Some(&second),
            0,
            false,
        )
        .expect("third snapshot");
        let found = |query| live.search(query, 10).expect("search").len();
        assert_eq!(found("one"), 1, "the first committed chunk was dropped");
        assert_eq!(found("two"), 1, "the chunk committed unchanged was dropped");
        assert_eq!(found("three"), 0, "a replaced tail chunk was kept");
        assert_eq!(found("four"), 1);
    }

    #[test]
    fn a_live_snapshot_keeps_committed_rows_and_matches_a_rebuild() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut live = Index::open(&dir.path().join("live.sqlite")).expect("live index");
        let mut rebuilt = Index::open(&dir.path().join("rebuilt.sqlite")).expect("rebuilt index");
        let prefix = live
            .replace_live(
                "a",
                "first",
                &chunks(&[
                    (seen("a", 1), "alpha committed"),
                    (seen("a", 2), "alpha provisional"),
                ]),
                None,
                1,
                false,
            )
            .expect("first snapshot");
        let row = prefix.last_ref;
        let next = live
            .replace_live(
                "a",
                "second",
                &chunks(&[
                    (seen("a", 2), "alpha final"),
                    (seen("a", 3), "alpha screen"),
                ]),
                Some(&prefix),
                1,
                false,
            )
            .expect("advance snapshot");
        assert_eq!(next.committed(), 2);
        assert_eq!(
            live.conn
                .query_row("SELECT min(rowid) FROM chunk_refs", [], |r| r
                    .get::<_, i64>(0))
                .expect("committed row"),
            row,
        );
        rebuilt
            .replace(
                "a",
                "second",
                &chunks(&[
                    (seen("a", 1), "alpha committed"),
                    (seen("a", 2), "alpha final"),
                    (seen("a", 3), "alpha screen"),
                ]),
            )
            .expect("full snapshot");
        assert_eq!(
            live.search("alpha", 10).expect("live hits"),
            rebuilt.search("alpha", 10).expect("rebuilt hits")
        );
        live.scrub().expect("scrub may move rowids");
        assert!(
            !live
                .prefix_is_current(&next, Some("second"))
                .expect("prefix guard")
        );
        assert!(matches!(
            live.replace_live("a", "later", &Derived::default(), Some(&next), 0, false),
            Err(Error::LivePrefixChanged)
        ));
    }

    #[test]
    fn a_same_source_rebuild_invalidates_its_old_live_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let initial = chunks(&[(seen("a", 1), "alpha")]);
        let prefix = index
            .replace_live("a", "unchanged stamp", &initial, None, 1, false)
            .expect("prefix");
        index
            .replace("a", "unchanged stamp", &Derived::default())
            .expect("full rewrite");
        assert!(
            !index
                .prefix_is_current(&prefix, Some("unchanged stamp"))
                .expect("prefix guard")
        );
        assert!(matches!(
            index.replace_live("a", "next", &Derived::default(), Some(&prefix), 0, false),
            Err(Error::LivePrefixChanged)
        ));
    }

    #[test]
    fn a_live_prefix_tracks_its_recording_source_and_database_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("index");
        let empty = Derived::default();
        index
            .replace("b", "same source", &empty)
            .expect("second recording");
        let prefix = index
            .replace_live("a", "same source", &empty, None, 0, false)
            .expect("live prefix");
        assert!(
            index
                .prefix_is_current(&prefix, Some("same source"))
                .expect("same source")
        );
        assert!(
            !index
                .prefix_is_current(&prefix, Some("different source"))
                .expect("different source")
        );
        assert!(matches!(
            index.replace_live("b", "updated", &empty, Some(&prefix), 0, false),
            Err(Error::LivePrefixChanged)
        ));
        index.prune_live_prefixes();
        assert!(index.live_prefixes.contains_key("a"));

        let external = Connection::open(&path).expect("second connection");
        external
            .execute(
                "UPDATE ingested SET source = 'updated externally' WHERE terminal = 'b'",
                [],
            )
            .expect("update another recording");
        assert!(
            !index
                .prefix_is_current(&prefix, Some("same source"))
                .expect("external write")
        );
        assert!(matches!(
            index.replace_live("a", "updated", &empty, Some(&prefix), 0, false),
            Err(Error::LivePrefixChanged)
        ));
        drop(prefix);
        index.prune_live_prefixes();
        assert!(index.live_prefixes.is_empty());
    }

    /// Every row of the tables the carrying over reshapes or must leave alone.
    fn v9_rows(conn: &Connection) -> Vec<Vec<rusqlite::types::Value>> {
        let mut all = Vec::new();
        for sql in [
            "SELECT * FROM commands ORDER BY id",
            "SELECT rowid, * FROM chunk_refs ORDER BY rowid",
            "SELECT * FROM command_output_bounds ORDER BY id",
            "SELECT * FROM command_journal",
            "SELECT * FROM command_events ORDER BY seq",
            "SELECT * FROM sqlite_sequence WHERE name = 'command_events'",
            "SELECT * FROM ingested ORDER BY terminal",
            "SELECT * FROM submissions ORDER BY id",
            "SELECT id, hash, text FROM text_chunks ORDER BY id",
        ] {
            let mut rows = conn.prepare(sql).expect("statement");
            let columns = rows.column_count();
            let found = rows
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
                .expect("rows")
                .collect::<Result<Vec<Vec<rusqlite::types::Value>>, _>>()
                .expect("values");
            assert!(!found.is_empty(), "the fixture has no row for: {sql}");
            all.extend(found);
        }
        all
    }

    #[test]
    fn a_version_9_index_is_carried_over_and_back_without_a_changed_row() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut v9 = Connection::open(&path).expect("version 9 index");
        v9.execute_batch(include_str!("v9.sql"))
            .expect("version 9 schema");

        // Two commands sharing a command line and a directory, and another recording's
        // that differ from them by one trailing byte; a command with no text, directory
        // or destination and one whose text is empty, in a recording never marked taken
        // in; references with gaps in their row numbers and with each of the columns that
        // may be null; a deleted recording that holds nothing.
        v9.execute_batch(
            "INSERT INTO commands VALUES
                (x'01', 'runs/1000/a', x'aa', 10, 0, 100, 150, 'git status', 0, '/srv', 'exec',
                 NULL, 8, 'uid 1000', 7, 1, 'pipe:[1]', 77, 12),
                (x'02', 'runs/1000/a', x'aa', 20, 1, 200, NULL, 'git status', NULL, '/srv',
                 'exec', NULL, 8, NULL, 8, 1, 'pipe:[2]', 78, NULL),
                (x'03', 'terminals/b', x'bb', 30, 2, 300, 350, NULL, 1, NULL, 'osc133',
                 x'0909', 8, NULL, NULL, NULL, NULL, NULL, NULL),
                (x'04', 'terminals/b', x'bb', 40, 0, 400, 450, 'git status ', 0, '/srv/',
                 'osc133', NULL, 8, NULL, NULL, NULL, NULL, NULL, 0),
                (x'05', 'terminals/unlisted', x'cc', 50, 0, 500, NULL, '', NULL, '', 'osc133',
                 NULL, 8, NULL, NULL, NULL, '', NULL, NULL);
             INSERT INTO command_output_bounds VALUES
                (x'03', x'bb', 31, 0, x'bb', 39, 4, x'0b', x'0c');
             INSERT INTO text_chunks VALUES (1, x'1111', 'alpha out'), (2, x'2222', 'beta out');
             INSERT INTO text_fts(rowid, text) VALUES (1, 'alpha out'), (2, 'beta out');
             INSERT INTO chunk_refs(rowid, chunk, terminal, kind, first_unix_ns, last_unix_ns,
                    from_segment, from_offset, range_start, range_end) VALUES
                (5, 1, 'runs/1000/a', 'piped', 100, 100, x'aa', 10, NULL, NULL),
                (9, 1, 'runs/1000/a', 'piped', 200, 200, x'aa', 20, NULL, NULL),
                (12, 2, 'terminals/b', 'committed', 320, 330, NULL, NULL, NULL, NULL),
                (13, 2, 'terminals/b', 'screen', 320, 330, NULL, 31, x'bb', x'bc');
             INSERT INTO submissions VALUES (x'0909', 'terminals/b', x'bb', 29, 299, 'typed');
             INSERT INTO ingested VALUES ('runs/1000/a', 's1'), ('terminals/b', 's2');
             INSERT INTO ingested VALUES ('terminals/gone', 'deleted');
             DELETE FROM command_events;
             INSERT INTO command_events(terminal, command, removed) VALUES
                ('runs/1000/a', x'01', 0), ('terminals/b', x'03', 0);
             UPDATE command_journal SET floor = 1, dirty = 0;",
        )
        .expect("version 9 rows");
        let before = v9_rows(&v9);
        assert!(matches!(
            migration_space(&v9, 9, 0),
            Err(Error::MigrationSpace { .. })
        ));
        assert_eq!(v9_rows(&v9), before);

        // Simulate interruption after replacing the tables, before committing
        // the new version. The next open must see the entire old answer set.
        v9.execute_batch("PRAGMA temp_store = FILE; PRAGMA cache_size = -64;")
            .unwrap();
        text_store::register(&v9).unwrap();
        let carrying = v9
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        carrying.execute_batch(SET_ASIDE_9).unwrap();
        text_store::carry(&carrying, 9).unwrap();
        carrying.execute_batch(SCHEMA).unwrap();
        carrying.execute_batch(CARRY_9).unwrap();
        drop(carrying);
        drop(v9);
        let recovered = Connection::open(&path).unwrap();
        assert_eq!(v9_rows(&recovered), before);
        drop(recovered);

        let index = Index::open(&path).expect("carry over");
        let version: i64 = index
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("version");
        assert_eq!(version, SCHEMA_VERSION);
        let listed = index.commands(10).expect("commands");
        assert_eq!(
            listed.iter().map(|c| c.text.as_deref()).collect::<Vec<_>>(),
            [
                Some(""),
                Some("git status "),
                None,
                Some("git status"),
                Some("git status")
            ],
            "newest first, a command without text still without it"
        );
        let lines: i64 = index
            .conn
            .query_row("SELECT count(*) FROM command_lines", [], |row| row.get(0))
            .expect("lines");
        assert_eq!(lines, 3, "a repeated command line is held once");
        let hits = index.search("alpha", 10).expect("search");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].command.as_deref(), Some("git status"));
        assert_eq!(hits[0].seen.terminal, "runs/1000/a");
        drop(index);

        let back = Connection::open(&path).expect("reopen");
        back.execute(
            "INSERT INTO execution_containers SELECT id, ?1 FROM executions LIMIT 1",
            [format!("podman:{}", "a".repeat(64))],
        )
        .unwrap();
        down_to_10(&back);

        // The sqlite3 shell's own lines (`.bail on`) are not SQL.
        let script: String = include_str!("../../../scripts/index-10-to-9.sql")
            .lines()
            .filter(|line| !line.starts_with('.'))
            .map(|line| format!("{line}\n"))
            .collect();
        back.execute_batch(&script).expect("back to version 9");
        assert!(!back.table_exists(None, "execution_containers").unwrap());
        assert_eq!(
            v9_rows(&back),
            before,
            "a row differs after version 9 was carried to 10 and made 9 again"
        );
    }

    /// Version 11 made 10 again, so the test above can go on to version 9 through
    /// scripts/index-10-to-9.sql. Only a test goes back: version 11 is one-way.
    fn down_to_10(conn: &Connection) {
        text_store::register(conn).unwrap();
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             DROP VIEW text_chunks;
             CREATE TABLE text_chunks (
                 id INTEGER PRIMARY KEY,
                 hash BLOB NOT NULL UNIQUE,
                 text TEXT NOT NULL
             );
             INSERT INTO text_chunks SELECT id, hash, ttx_unzip(z, len) FROM text_store;",
        )
        .unwrap();
        let schema: i64 = conn
            .pragma_query_value(None, "schema_version", |row| row.get(0))
            .unwrap();
        conn.execute_batch(
            "PRAGMA writable_schema = ON;
             UPDATE sqlite_schema
             SET sql = replace(sql, 'REFERENCES text_store(id)', 'REFERENCES text_chunks(id)')
             WHERE name = 'chunk_refs';",
        )
        .unwrap();
        conn.pragma_update(None, "schema_version", schema + 1)
            .unwrap();
        conn.execute_batch(
            "PRAGMA writable_schema = OFF;
             DROP TABLE text_store;
             PRAGMA user_version = 10;
             COMMIT;",
        )
        .unwrap();
    }

    #[test]
    fn opening_an_older_index_rebuilds_its_derived_tables() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let legacy = Connection::open(&path).expect("legacy index");
        legacy
            .execute_batch(
                "CREATE TABLE ingested (legacy_marker TEXT); INSERT INTO ingested VALUES ('old');",
            )
            .expect("old derived table");
        legacy
            // Older than 9, which is carried over and not rebuilt.
            .pragma_update(None, "user_version", 8)
            .expect("old version");
        drop(legacy);

        let mut index = Index::open(&path).expect("rebuild");
        index
            .replace("a", "new", &Derived::default())
            .expect("write rebuilt index");
        assert_eq!(
            index.ingested("a").expect("ingested source").as_deref(),
            Some("new")
        );
    }

    #[test]
    fn a_newer_schema_is_refused_without_replacing_its_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("index.sqlite");
        let conn = Connection::open(&path).expect("index");
        conn.execute_batch(
            "CREATE TABLE commands (future TEXT); INSERT INTO commands VALUES ('keep');",
        )
        .expect("future schema");
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .expect("version");
        assert!(matches!(Index::open(&path), Err(Error::NewerSchema { .. })));
        assert_eq!(
            conn.query_row("SELECT future FROM commands", [], |row| row
                .get::<_, String>(0))
                .expect("future row"),
            "keep"
        );
    }

    #[test]
    fn a_retired_run_leaves_no_row_owes_no_scrub_and_its_place_is_not_given_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        for key in ["a", "b"] {
            idx.replace(key, "s1", &chunks(&[(seen(key, 1), "some words")]))
                .expect("replace");
        }
        let count = |idx: &Index, sql: &str| -> i64 {
            idx.conn
                .query_row(sql, [], |row| row.get(0))
                .expect("count")
        };
        let place = |idx: &Index, key: &str| -> Option<i64> {
            idx.conn
                .query_row("SELECT id FROM places WHERE key = ?1", [key], |row| {
                    row.get(0)
                })
                .optional()
                .expect("place")
        };
        let newest = place(&idx, "b").expect("b");

        assert!(idx.retire("a").expect("retire"));
        assert!(!idx.retire("a").expect("again"));
        assert!(!idx.retire("never").expect("unknown"));
        assert_eq!(idx.ingested("a").expect("ingested"), None);
        assert_eq!(place(&idx, "a"), None);
        assert_eq!(count(&idx, "SELECT count(*) FROM chunk_refs"), 1);
        assert_eq!(count(&idx, "SELECT count(*) FROM places"), 1);

        // The newest place keeps its row, so the next recording gets another number.
        assert!(idx.retire("b").expect("retire"));
        assert_eq!(idx.ingested("b").expect("ingested"), None);
        assert_eq!(count(&idx, "SELECT count(*) FROM chunk_refs"), 0);
        idx.replace("c", "s1", &chunks(&[(seen("c", 1), "more words")]))
            .expect("replace");
        assert!(place(&idx, "c").expect("c") > newest);
        assert!(idx.retire("b").expect("its place alone"));
        assert_eq!(place(&idx, "b"), None);
        assert!(!idx.scrub_pending().expect("no scrub owed"));

        // A deleted recording stays deleted.
        assert!(idx.forget("c").expect("forget"));
        assert!(!idx.retire("c").expect("deleted"));
        assert_eq!(
            idx.ingested("c").expect("ingested").as_deref(),
            Some(DELETED)
        );
    }

    #[test]
    fn a_forgotten_terminals_text_is_gone_from_every_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("i.sqlite");
        let mut idx = Index::open(&db).expect("open");
        // Short text is held as it is; long text compressed, so it is looked for as its
        // zstd frame too.
        let long = "hunter2-SECRET-xyzzy long\n".repeat(200);
        let frame = text_store::Packer::new()
            .and_then(|mut packer| packer.pack(&long))
            .expect("frame");
        let part = &frame[frame.len() / 2..][..16];
        idx.replace(
            "a",
            "s1",
            &chunks(&[
                (seen("a", 1), "hunter2-SECRET-xyzzy"),
                (seen("a", 3), long.as_str()),
            ]),
        )
        .expect("a");
        idx.replace("b", "s1", &chunks(&[(seen("b", 2), "kept words")]))
            .expect("b");
        let held = |part: &[u8]| {
            std::fs::read_dir(dir.path()).expect("read").any(|f| {
                let bytes = std::fs::read(f.expect("entry").path()).expect("file");
                bytes.windows(part.len()).any(|w| w == part)
            })
        };
        assert!(held(part), "the long text is not held as its frame");
        assert!(
            !idx.scrub_pending()
                .expect("ordinary indexing owes no scrub")
        );
        assert!(idx.forget("a").expect("forget"));
        assert!(!idx.forget("a").expect("again"));
        // An idle reader does not keep the log, and stays open while the
        // files are read, so its close cannot be what emptied the log.
        let reader = Connection::open(&db).expect("reader");
        // A reader mid-transaction keeps the log: an error, and a retry
        // once it is gone still scrubs.
        let busy = Connection::open(&db).expect("busy reader");
        busy.execute_batch("BEGIN; SELECT count(*) FROM text_store;")
            .expect("hold a snapshot");
        idx.conn
            .busy_timeout(Duration::ZERO)
            .expect("report the fixture's conflict immediately");
        assert!(matches!(idx.scrub_pending(), Err(Error::Busy)));
        drop(idx);
        let mut idx = Index::open(&db).expect("reopen for retry");
        idx.conn
            .busy_timeout(Duration::ZERO)
            .expect("report the fixture's conflict immediately");
        assert!(matches!(idx.scrub_pending(), Err(Error::Busy)));
        drop(busy);
        assert!(idx.scrub_pending().expect("scrub"));
        assert!(!idx.scrub_pending().expect("completed"));
        assert!(idx.search("xyzzy", 10).expect("search").is_empty());
        assert_eq!(idx.search("kept", 10).expect("search").len(), 1);
        assert_eq!(
            idx.ingested("a").expect("ingested").as_deref(),
            Some(DELETED)
        );
        for f in std::fs::read_dir(dir.path()).expect("read") {
            let path = f.expect("entry").path();
            let bytes = std::fs::read(&path).expect("file");
            assert!(
                !bytes.windows(6).any(|w| w == b"hunter"),
                "{} still holds the text",
                path.display()
            );
        }
        assert!(!held(part), "a file still holds the long text's frame");
        drop(reader);
    }

    #[test]
    fn only_a_deletion_of_what_the_file_never_held_is_taken_without_a_scrub() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("i.sqlite");
        let mut idx = Index::open(&db).expect("open");

        // A reader mid-transaction keeps the log from being emptied: an error, as a
        // scrub's is, and emptied once it is gone.
        let reader = Connection::open(&db).expect("reader");
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM ingested;")
            .expect("hold a snapshot");
        idx.conn
            .busy_timeout(Duration::ZERO)
            .expect("report the fixture's conflict immediately");
        assert!(idx.forget_unheld("never").expect("never held"));
        assert_eq!(idx.ingested("never").unwrap().as_deref(), Some(DELETED));
        assert_eq!(idx.pending_scrub().expect("pending"), None);
        assert!(matches!(idx.empty_log(), Err(Error::Busy)));
        drop(reader);
        idx.empty_log().expect("no other connection");
        let log = std::fs::metadata(dir.path().join("i.sqlite-wal")).expect("log");
        assert_eq!(log.len(), 0);

        // Held by its stamp: refused, and left as it was.
        idx.replace("held", "s1", &chunks(&[(seen("held", 1), "some words")]))
            .expect("replace");
        assert!(!idx.forget_unheld("held").expect("stamp"));
        assert_eq!(idx.ingested("held").unwrap().as_deref(), Some("s1"));

        // Held by its place alone, as the newest retired run is.
        assert!(idx.retire("held").expect("retire"));
        assert_eq!(idx.ingested("held").expect("ingested"), None);
        assert!(!idx.forget_unheld("held").expect("place"));
        assert_eq!(idx.pending_scrub().expect("pending"), None);

        // A scrub that is owed stays owed through one that owes none.
        assert!(idx.forget("held").expect("deletion"));
        let owed = idx.pending_scrub().expect("pending");
        assert!(owed.is_some());
        assert!(idx.forget_unheld("another").expect("never held"));
        assert_eq!(idx.pending_scrub().expect("pending"), owed);
    }

    #[test]
    fn a_newer_deletion_survives_acknowledgment_of_an_earlier_scrub() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("i.sqlite");
        let mut idx = Index::open(&db).expect("open");
        assert!(idx.forget("first").expect("first deletion"));
        let first = idx.pending_scrub().expect("pending").expect("first scrub");
        idx.scrub_through(None)
            .expect("checkpoint the first deletion");

        let mut writer = Index::open(&db).expect("other writer");
        assert!(writer.forget("second").expect("second deletion"));
        idx.complete_scrub(first).expect("acknowledge first");
        assert!(
            idx.pending_scrub()
                .unwrap()
                .is_some_and(|second| second > first)
        );
        assert!(idx.scrub_pending().expect("scrub second"));

        idx.complete_scrub(first)
            .expect("late earlier acknowledgement");
        assert!(!idx.scrub_pending().expect("both complete"));
    }

    #[test]
    fn opening_an_older_index_schedules_existing_tombstones_for_scrub() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("i.sqlite");
        let mut old = Index::open(&db).expect("open");
        old.conn
            .execute_batch(
                "DROP TRIGGER owe_scrub_on_tombstone;
                     DROP TRIGGER owe_scrub_on_new_tombstone;
                     DROP TABLE scrub_state;",
            )
            .expect("simulate the earlier schema");
        assert!(old.forget("deleted earlier").expect("legacy deletion"));
        drop(old);

        let mut idx = Index::open(&db).expect("reopen");
        assert!(
            idx.pending_scrub()
                .expect("legacy deletion is pending")
                .is_some()
        );
        idx.scrub().expect("scrub the legacy deletion");
        drop(idx);
        let mut idx = Index::open(&db).expect("reopen again");
        assert!(
            !idx.scrub_pending()
                .expect("legacy deletion already scrubbed")
        );
    }

    #[test]
    fn a_search_in_some_recordings_is_not_crowded_out_by_others() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("i.sqlite");
        let mut idx = Index::open(&db).expect("open");
        let many: Vec<(Seen, String)> = (0..100)
            .map(|i| (seen("theirs", 1000 + i), format!("needle {i}")))
            .collect();
        let many: Vec<(Seen, &str)> = many.iter().map(|(s, t)| (s.clone(), t.as_str())).collect();
        idx.replace("theirs", "s", &chunks(&many)).expect("theirs");
        idx.replace("mine", "s", &chunks(&[(seen("mine", 1), "needle mine")]))
            .expect("mine");
        drop(idx);
        let r = Index::open_read(&db).expect("open to read");
        let hits = r.search_in("needle", &["mine".into()], 10).expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].seen.terminal, "mine");
        assert!(r.search_in("needle", &[], 10).expect("none").is_empty());
    }
    #[test]
    fn a_command_strung_with_another_or_without_text_matches_no_pattern() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let row = |n: u128, text: Option<&str>| Command {
            container: None,
            output_bytes: None,
            id: Id::from_u128(n),
            start: Coord {
                segment: Id::now(),
                offset: 24,
                byte: 0,
            },
            start_ns: n as u64,
            end_ns: None,
            output: None,
            text: text.map(str::to_owned),
            exit: None,
            cwd: None,
            method: Method::Osc133,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        };
        for (n, (key, text)) in [
            ("plain", Some(" \tls -la ")),
            ("joined", Some("ls; rm -rf x")),
            ("piped", Some("ls | sh")),
            ("subshell", Some("ls $(rm x)")),
            ("redirect", Some("ls > x")),
            ("textless", None),
        ]
        .into_iter()
        .enumerate()
        {
            idx.replace(
                key,
                "segment",
                &Derived {
                    commands: vec![row(n as u128 + 1, text)],
                    ..Default::default()
                },
            )
            .expect("record a command");
        }
        let keys: Vec<String> = [
            "plain", "joined", "piped", "subshell", "redirect", "textless",
        ]
        .map(str::to_owned)
        .to_vec();
        let patterns = ["ls*".to_owned()];
        let filters = CommandFilters {
            commands: &patterns,
            ..Default::default()
        };
        let all: Vec<(String, bool)> = idx
            .command_matches(&keys, &filters)
            .expect("matches")
            .into_iter()
            .map(|(key, _, _, all)| (key, all))
            .collect();
        assert_eq!(all.len(), keys.len(), "every key answered");
        for (key, all) in all {
            assert_eq!(all, key == "plain", "{key}");
        }
    }

    #[test]
    fn every_command_filter_holds_a_recording_to_each_of_its_commands() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let full = Command {
            container: None,
            output_bytes: None,
            id: Id::from_u128(1),
            start: Coord {
                segment: Id::from_u128(1),
                offset: 24,
                byte: 0,
            },
            start_ns: 100,
            end_ns: Some(1100),
            output: None,
            text: Some("ls -la".into()),
            exit: Some(0),
            cwd: Some("/src".into()),
            method: Method::Osc133,
            submission: None,
            principal: Some("tester".into()),
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        };
        // Every field a filter reads is missing: it passes none of them.
        let bare = Command {
            id: Id::from_u128(2),
            end_ns: None,
            text: None,
            exit: None,
            cwd: None,
            principal: None,
            ..full.clone()
        };
        for (key, command) in [("full", full), ("bare", bare)] {
            idx.replace(
                key,
                "segment",
                &Derived {
                    commands: vec![command],
                    ..Default::default()
                },
            )
            .expect("record a command");
        }
        let keys = ["full".to_owned(), "bare".to_owned()];
        let (ls, cd) = (["ls*".to_owned()], ["cd*".to_owned()]);
        let verdict = |filters: CommandFilters<'_>| {
            let mut found: Vec<(String, bool)> = idx
                .command_matches(&keys, &filters)
                .expect("matches")
                .into_iter()
                .map(|(key, _, _, all)| (key, all))
                .collect();
            found.sort();
            (found[1].1, found[0].1)
        };
        let none = CommandFilters::default;
        for (name, passing, failing, bare) in [
            (
                "exit",
                CommandFilters {
                    exit: Some(0),
                    ..none()
                },
                CommandFilters {
                    exit: Some(1),
                    ..none()
                },
                false,
            ),
            (
                "directory",
                CommandFilters {
                    directory: Some("/src"),
                    ..none()
                },
                CommandFilters {
                    directory: Some("/tmp"),
                    ..none()
                },
                false,
            ),
            (
                "principal",
                CommandFilters {
                    principal: Some("tester"),
                    ..none()
                },
                CommandFilters {
                    principal: Some("other"),
                    ..none()
                },
                false,
            ),
            (
                "since",
                CommandFilters {
                    since: Some(100),
                    ..none()
                },
                CommandFilters {
                    since: Some(101),
                    ..none()
                },
                true,
            ),
            (
                "before",
                CommandFilters {
                    before: Some(101),
                    ..none()
                },
                CommandFilters {
                    before: Some(100),
                    ..none()
                },
                true,
            ),
            (
                "min duration",
                CommandFilters {
                    min_duration: Some(1000),
                    ..none()
                },
                CommandFilters {
                    min_duration: Some(1001),
                    ..none()
                },
                false,
            ),
            (
                "command",
                CommandFilters {
                    commands: &ls,
                    ..none()
                },
                CommandFilters {
                    commands: &cd,
                    ..none()
                },
                false,
            ),
        ] {
            // (full, bare): a field the bare one lacks never passes; every command starts.
            assert_eq!(verdict(passing), (true, bare), "{name} passing");
            assert_eq!(verdict(failing), (false, false), "{name} failing");
        }
        // Together: every one must hold.
        let together = CommandFilters {
            exit: Some(0),
            commands: &ls,
            ..none()
        };
        assert_eq!(verdict(together), (true, false));
        let one_off = CommandFilters {
            exit: Some(0),
            commands: &cd,
            ..none()
        };
        assert_eq!(verdict(one_off), (false, false));
    }
}
