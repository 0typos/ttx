//! The search index: rendered text chunks, content-hashed, with every place
//! each was seen. SQLite with FTS5 in WAL mode; derived and rebuildable
//! from the evidence segments (DISCOVERY decision 12, DELIVERABLES storage).
//!
//! Identical text seen twice is one chunk with two references, which is how
//! "two commands printed the same output" is a fact rather than a search.
//! Derived commands and submissions (ttx-model) are materialised beside the
//! text, replaced per terminal with it, so a search hit can name the
//! command it came from.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Weak};

use std::time::Duration;

use rusqlite::{
    Connection, OptionalExtension, ToSql, Transaction, TransactionBehavior, named_params, params,
};
use ttx_id::Id;
use ttx_model::{Command, Coord, OutputBounds, RULE_VERSION, Submission};

mod journal;
pub use journal::{CommandChange, CommandChanges, CommandCursor, ScopedCommandChanges};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("index database")]
    Sqlite(#[from] rusqlite::Error),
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
}

// 8: ids are UUID text (decision 52); keys and command ids are derived again.
// 9: commands say how many bytes they wrote.
const SCHEMA_VERSION: i64 = 9;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS text_chunks (
    id INTEGER PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE,
    text TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS text_fts USING fts5(
    text, content = 'text_chunks', content_rowid = 'id'
);
CREATE TABLE IF NOT EXISTS chunk_refs (
    chunk INTEGER NOT NULL REFERENCES text_chunks(id),
    terminal TEXT NOT NULL,
    kind TEXT NOT NULL,
    first_unix_ns INTEGER NOT NULL,
    last_unix_ns INTEGER NOT NULL,
    from_segment BLOB,
    from_offset INTEGER,
    range_start BLOB,
    range_end BLOB
);
CREATE INDEX IF NOT EXISTS chunk_refs_chunk ON chunk_refs(chunk);
CREATE INDEX IF NOT EXISTS chunk_refs_terminal ON chunk_refs(terminal);
CREATE TABLE IF NOT EXISTS commands (
    id BLOB PRIMARY KEY,
    terminal TEXT NOT NULL,
    start_segment BLOB NOT NULL,
    start_offset INTEGER NOT NULL,
    start_byte INTEGER NOT NULL,
    start_ns INTEGER NOT NULL,
    end_ns INTEGER,
    text TEXT,
    exit INTEGER,
    cwd TEXT,
    method TEXT NOT NULL,
    submission BLOB,
    rule_version INTEGER NOT NULL,
    principal TEXT,
    pid INTEGER,
    ppid INTEGER,
    stdio TEXT,
    cid INTEGER,
    output_bytes INTEGER
);
CREATE INDEX IF NOT EXISTS commands_terminal ON commands(terminal, start_ns);
-- The newest commands of every recording, in listing order, without sorting them all.
CREATE INDEX IF NOT EXISTS commands_start ON commands(start_ns, id);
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
CREATE TRIGGER IF NOT EXISTS clear_command_bounds_on_delete AFTER DELETE ON commands
BEGIN
    DELETE FROM command_output_bounds WHERE id = OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS clear_command_bounds_on_insert AFTER INSERT ON commands
BEGIN
    DELETE FROM command_output_bounds WHERE id = NEW.id;
END;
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
";

/// Where and when a chunk was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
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

pub struct Index {
    conn: Connection,
    live_prefixes: HashMap<String, Weak<()>>,
}

/// The source of a terminal deleted by its owner.
pub const DELETED: &str = "deleted";
/// Newly visible lines bounded by a shell's explicit command markers.
pub const COMMAND_SCREEN: &str = "command-screen";
/// What a run's command wrote to one of its destinations (decision 33): `from` is its
/// argument frame, which is where its command starts.
pub const PIPED: &str = "piped";

/// Choose the innermost/latest command whose interval contains a screen.
const SCREEN_COMMAND: &str = "
    SELECT cm.id FROM commands cm
    WHERE cm.terminal = r.terminal AND cm.end_ns >= r.last_unix_ns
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

/// Shared predicates for command rows and hits attributed to a command, `cmd`. A field it
/// lacks (NULL) never passes. Text that strings commands together or redirects matches no
/// pattern: `ls*` must not take `ls; rm -rf x`.
const COMMAND_FILTERS: &str = "
    AND (:exit IS NULL OR cmd.exit = :exit)
    AND (:directory IS NULL OR cmd.cwd = :directory)
    AND (:principal IS NULL OR cmd.principal = :principal)
    AND (:since IS NULL OR cmd.start_ns >= :since)
    AND (:before IS NULL OR cmd.start_ns < :before)
    AND (:min_duration IS NULL OR
         (cmd.end_ns >= cmd.start_ns AND cmd.end_ns - cmd.start_ns >= :min_duration))
    AND (NOT EXISTS (SELECT 1 FROM temp.patterns) OR
         (EXISTS (SELECT 1 FROM temp.patterns
                   WHERE trim(cmd.text, ' ' || char(9)) GLOB pattern)
          AND NOT (cmd.text GLOB '*[;&|`<>]*' OR instr(cmd.text, '$(') > 0
                   OR instr(cmd.text, char(10)) > 0)))";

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

/// Remove a recording's references from `first` on, noting their chunks for
/// `reclaim_displaced`. None is nothing to remove.
fn drop_refs_from(tx: &Transaction<'_>, terminal: &str, first: Option<i64>) -> Result<(), Error> {
    let Some(first) = first else { return Ok(()) };
    tx.execute(
        "INSERT OR IGNORE INTO temp.displaced_chunks
         SELECT chunk FROM chunk_refs WHERE terminal = ?1 AND rowid >= ?2",
        params![terminal, first],
    )?;
    tx.execute(
        "DELETE FROM chunk_refs WHERE terminal = ?1 AND rowid >= ?2",
        params![terminal, first],
    )?;
    Ok(())
}

/// Remove only the chunks displaced by this transaction that lost their last reference.
fn reclaim_displaced(tx: &Transaction<'_>) -> Result<(), Error> {
    const ORPHANS: &str = "SELECT chunk FROM temp.displaced_chunks AS displaced
        WHERE NOT EXISTS (SELECT 1 FROM chunk_refs WHERE chunk = displaced.chunk)";
    tx.execute(
        &format!(
            "INSERT INTO text_fts(text_fts, rowid, text)
                  SELECT 'delete', id, text FROM text_chunks WHERE id IN ({ORPHANS})"
        ),
        [],
    )?;
    tx.execute(
        &format!("DELETE FROM text_chunks WHERE id IN ({ORPHANS})"),
        [],
    )?;
    tx.execute("DELETE FROM temp.displaced_chunks", [])?;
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
    INSERT INTO commands(id, terminal, start_segment, start_offset,
        start_byte, start_ns, end_ns, text, exit, cwd, method, submission,
        rule_version, principal, pid, ppid, stdio, cid, output_bytes)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
    ON CONFLICT(id) DO UPDATE SET
        start_segment = excluded.start_segment, start_offset = excluded.start_offset,
        start_byte = excluded.start_byte, start_ns = excluded.start_ns,
        end_ns = excluded.end_ns, text = excluded.text, exit = excluded.exit,
        cwd = excluded.cwd, method = excluded.method, submission = excluded.submission,
        rule_version = excluded.rule_version, principal = excluded.principal,
        pid = excluded.pid, ppid = excluded.ppid, stdio = excluded.stdio,
        cid = excluded.cid, output_bytes = excluded.output_bytes
    WHERE terminal = excluded.terminal AND (
        start_segment IS NOT excluded.start_segment OR start_offset IS NOT excluded.start_offset
        OR start_byte IS NOT excluded.start_byte OR start_ns IS NOT excluded.start_ns
        OR end_ns IS NOT excluded.end_ns OR text IS NOT excluded.text
        OR exit IS NOT excluded.exit OR cwd IS NOT excluded.cwd
        OR method IS NOT excluded.method OR submission IS NOT excluded.submission
        OR rule_version IS NOT excluded.rule_version OR principal IS NOT excluded.principal
        OR pid IS NOT excluded.pid OR ppid IS NOT excluded.ppid
        OR stdio IS NOT excluded.stdio OR cid IS NOT excluded.cid
        OR output_bytes IS NOT excluded.output_bytes)";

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

/// A committed text prefix from an earlier live index snapshot.
pub struct LivePrefix {
    terminal: String,
    source: String,
    last_ref: i64,
    committed: usize,
    revision: Arc<()>,
    data_version: i64,
}

impl LivePrefix {
    /// The number of text chunks that the index already holds.
    pub fn committed(&self) -> usize {
        self.committed
    }
}

impl Index {
    pub fn open(path: &Path) -> Result<Index, Error> {
        let mut conn = Connection::open(path)?;
        // Two indexers at once wait for each other instead of failing.
        conn.busy_timeout(Duration::from_secs(30))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        check_schema_version(version)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // Deleted text is overwritten, not left in free pages.
        conn.pragma_update(None, "secure_delete", "ON")?;
        // Journal comparisons hold command metadata only in memory.
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        // The index is derived: an older layout is dropped and rebuilt by
        // the next `ttx index build`, never migrated.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        check_schema_version(version)?;
        if version < SCHEMA_VERSION {
            tx.execute_batch(
                "DROP TABLE IF EXISTS text_fts; DROP TABLE IF EXISTS chunk_refs;
                 DROP TABLE IF EXISTS text_chunks; DROP TABLE IF EXISTS commands;
                 DROP TABLE IF EXISTS command_output_bounds;
                 DROP TABLE IF EXISTS command_events; DROP TABLE IF EXISTS command_journal;
                 DROP TABLE IF EXISTS command_cursor_key;
                 DROP TABLE IF EXISTS submissions; DROP TABLE IF EXISTS ingested;",
            )?;
        }
        tx.execute_batch(SCHEMA)?;
        journal::open(&tx)?;
        tx.execute_batch(
            "CREATE TEMP TABLE displaced_chunks (chunk INTEGER PRIMARY KEY);
             CREATE TEMP TABLE derived_commands (id BLOB PRIMARY KEY)",
        )?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.commit()?;
        Ok(Index {
            conn,
            live_prefixes: HashMap::new(),
        })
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
        self.replace_from(terminal, source, d, None, 0)?;
        self.live_prefixes.remove(terminal);
        Ok(())
    }

    /// Replace a live text tail and keep its previously confirmed prefix. The first
    /// `new_committed` text chunks in `d` become part of the confirmed prefix.
    pub fn replace_live(
        &mut self,
        terminal: &str,
        source: &str,
        d: &Derived,
        prefix: Option<&LivePrefix>,
        new_committed: usize,
    ) -> Result<LivePrefix, Error> {
        if prefix.is_some_and(|prefix| !self.knows_prefix(prefix)) {
            return Err(Error::LivePrefixChanged);
        }
        if d.chunks.iter().any(|(seen, _)| seen.terminal != terminal) {
            return Err(Error::LivePrefixChanged);
        }
        let (last_ref, data_version) =
            self.replace_from(terminal, source, d, prefix, new_committed)?;
        let revision = Arc::new(());
        self.live_prefixes
            .insert(terminal.to_owned(), Arc::downgrade(&revision));
        Ok(LivePrefix {
            terminal: terminal.to_owned(),
            source: source.to_owned(),
            last_ref,
            committed: prefix.map_or(0, LivePrefix::committed) + new_committed,
            revision,
            data_version,
        })
    }

    /// Replace text after an optional live prefix, with complete command metadata.
    fn replace_from(
        &mut self,
        terminal: &str,
        source: &str,
        d: &Derived,
        prefix: Option<&LivePrefix>,
        new_committed: usize,
    ) -> Result<(i64, i64), Error> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        journal::before_replace(&tx, terminal, source == DELETED)?;

        // A repeated id within the recording fails here, as it did on insert.
        for c in &d.commands {
            tx.prepare_cached("INSERT INTO temp.derived_commands VALUES (?1)")?
                .execute([c.id.to_bytes().as_slice()])?;
        }
        let held: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM commands WHERE terminal != ?1
                AND id IN (SELECT id FROM temp.derived_commands))",
            [terminal],
            |row| row.get(0),
        )?;
        if held {
            return Err(Error::CommandIdHeld);
        }
        tx.execute(
            "DELETE FROM commands WHERE terminal = ?1
                AND id NOT IN (SELECT id FROM temp.derived_commands)",
            [terminal],
        )?;
        tx.execute("DELETE FROM temp.derived_commands", [])?;
        tx.execute("DELETE FROM submissions WHERE terminal = ?1", [terminal])?;
        for c in &d.commands {
            tx.prepare_cached(UPSERT_COMMAND)?.execute(params![
                c.id.to_bytes().as_slice(),
                terminal,
                c.start.segment.to_bytes().as_slice(),
                sql_u64(c.start.offset),
                c.start.byte,
                sql_u64(c.start_ns),
                c.end_ns.map(sql_u64),
                c.text,
                c.exit,
                c.cwd,
                c.method.name(),
                c.submission.map(|s| s.to_bytes().to_vec()),
                RULE_VERSION,
                c.principal,
                c.pid,
                c.ppid,
                c.stdio,
                // A kernel time in nanoseconds: well inside a signed 64-bit integer.
                c.cid.map(|cid| cid as i64),
                c.output_bytes.map(sql_u64),
            ])?;

            // The insert trigger clears a new command's bounds; a kept row's are compared here.
            let Some(bounds) = c.output else {
                tx.prepare_cached("DELETE FROM command_output_bounds WHERE id = ?1")?
                    .execute([c.id.to_bytes().as_slice()])?;
                continue;
            };
            tx.prepare_cached(UPSERT_BOUNDS)?.execute(params![
                c.id.to_bytes().as_slice(),
                bounds.from.segment.to_bytes().as_slice(),
                sql_u64(bounds.from.offset),
                bounds.from.byte,
                bounds.to.segment.to_bytes().as_slice(),
                sql_u64(bounds.to.offset),
                bounds.to.byte,
                bounds.first_witness.to_bytes().as_slice(),
                bounds.last_witness.to_bytes().as_slice(),
            ])?;
        }
        for s in &d.submissions {
            tx.execute(
                "INSERT OR REPLACE INTO submissions(id, terminal, segment, offset, unix_ns, text)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    s.id.to_bytes().as_slice(),
                    terminal,
                    s.at.segment.to_bytes().as_slice(),
                    sql_u64(s.at.offset),
                    sql_u64(s.unix_ns),
                    s.text,
                ],
            )?;
        }

        // References after the prefix, oldest first: those the derived ones
        // repeat in order from the front are left as they are, so a recording
        // that only grew writes only its new rows.
        let mut kept = {
            let mut rows = tx.prepare_cached(
                "SELECT rowid, chunk, kind, first_unix_ns, last_unix_ns,
                        from_segment, from_offset, range_start, range_end
                 FROM chunk_refs WHERE terminal = ?1 AND rowid > ?2 ORDER BY rowid",
            )?;
            rows.query_map(params![terminal, last_ref], |r| {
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
        for (position, (seen, text)) in d.chunks.iter().enumerate() {
            let hash = blake3::hash(text.as_bytes());
            let hash = hash.as_bytes().as_slice();
            let existing: Option<i64> = tx
                .query_row("SELECT id FROM text_chunks WHERE hash = ?1", [hash], |r| {
                    r.get(0)
                })
                .optional()?;
            let id = match existing {
                Some(id) => id,
                None => {
                    tx.execute(
                        "INSERT INTO text_chunks(hash, text) VALUES (?1, ?2)",
                        params![hash, text],
                    )?;
                    let id = tx.last_insert_rowid();
                    tx.execute(
                        "INSERT INTO text_fts(rowid, text) VALUES (?1, ?2)",
                        params![id, text],
                    )?;
                    id
                }
            };
            let range = seen.replay_range();
            let row: RefRow = (
                id,
                seen.kind.clone(),
                sql_u64(seen.first_unix_ns),
                sql_u64(seen.last_unix_ns),
                seen.from
                    .filter(|_| range.is_none())
                    .map(|(s, _)| s.to_vec()),
                seen.from.map(|(_, o)| sql_u64(o)),
                range.map(|(start, _)| start.to_vec()),
                range.map(|(_, end)| end.to_vec()),
            );
            let rowid = match kept.next_if(|(_, held)| matching && *held == row) {
                Some((rowid, _)) => rowid,
                None => {
                    if matching {
                        matching = false;
                        drop_refs_from(&tx, terminal, kept.peek().map(|(rowid, _)| *rowid))?;
                    }
                    tx.prepare_cached(
                        "INSERT INTO chunk_refs(chunk, terminal, kind, first_unix_ns, last_unix_ns,
                            from_segment, from_offset, range_start, range_end)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    )?
                    .execute(params![
                        row.0, terminal, row.1, row.2, row.3, row.4, row.5, row.6, row.7
                    ])?;
                    tx.last_insert_rowid()
                }
            };
            if position < new_committed {
                last_ref = rowid;
            }
        }
        if matching {
            drop_refs_from(&tx, terminal, kept.peek().map(|(rowid, _)| *rowid))?;
        }
        tx.execute(
            "INSERT INTO ingested(terminal, source) VALUES (?1, ?2)
             ON CONFLICT(terminal) DO UPDATE SET source = excluded.source
             WHERE source IS NOT excluded.source",
            [terminal, source],
        )?;
        journal::after_replace(&tx, terminal, source == DELETED)?;
        reclaim_displaced(&tx)?;
        tx.commit()?;
        Ok((last_ref, data_version))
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
        self.conn.execute_batch("VACUUM")?;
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

    /// Acknowledge a successful checkpoint without clearing a newer deletion.
    fn complete_scrub(&self, generation: i64) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE scrub_state SET completed = ?1 WHERE singleton = 1 AND completed < ?1",
            [generation],
        )?;
        Ok(())
    }

    /// Drop chunks nothing refers to.
    pub fn vacuum(&mut self) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO text_fts(text_fts, rowid, text)
             SELECT 'delete', id, text FROM text_chunks
             WHERE id NOT IN (SELECT chunk FROM chunk_refs)",
            [],
        )?;
        tx.execute(
            "DELETE FROM text_chunks WHERE id NOT IN (SELECT chunk FROM chunk_refs)",
            [],
        )?;
        Ok(tx.commit()?)
    }

    /// The newest `limit` commands, newest first.
    pub fn commands(&self, limit: usize) -> Result<Vec<CommandRow>, Error> {
        self.commands_where(
            (false, false),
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

    /// As [`Self::command_counts`], of every recording where `keys` is none: one grouped read
    /// of the commands, for a caller that may read them all.
    pub fn command_counts_in(&self, keys: Option<&[String]>) -> Result<Vec<(String, u64)>, Error> {
        let filter = match keys {
            Some(keys) => {
                self.allow_keys(keys)?;
                "WHERE terminal IN (SELECT key FROM temp.allowed)"
            }
            None => "",
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT terminal, COUNT(*) FROM commands {filter} GROUP BY terminal"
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
               EXISTS (SELECT 1 FROM commands cmd WHERE cmd.terminal = i.terminal),
               NOT EXISTS (SELECT 1 FROM commands cmd WHERE cmd.terminal = i.terminal
                 AND NOT COALESCE((1 {COMMAND_FILTERS}), 0))
             FROM ingested i WHERE i.terminal IN (SELECT key FROM temp.allowed)"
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
        if let Some(keys) = keys {
            self.allow_keys(keys)?;
        }
        self.commands_where(
            (keys.is_some(), terminals_only),
            limit,
            text,
            id,
            metadata,
            page_before,
        )
    }

    /// Read the command rows after applying any recording filter.
    fn commands_where(
        &self,
        (only_allowed, terminals_only): (bool, bool),
        limit: usize,
        text: &str,
        id: Option<&[u8]>,
        metadata: &CommandFilters<'_>,
        page_before: Option<(i64, &[u8])>,
    ) -> Result<Vec<CommandRow>, Error> {
        let filter = if only_allowed {
            "AND terminal IN (SELECT key FROM temp.allowed)"
        } else {
            ""
        };
        // Stated plainly, so one command is found by its key and not by reading them all.
        let by_id = if id.is_some() {
            "AND id = :id"
        } else {
            "AND :id IS NULL"
        };
        let without_runs = if terminals_only {
            "AND terminal NOT LIKE 'runs/%'"
        } else {
            ""
        };
        let sql = format!(
            "SELECT terminal, start_ns, end_ns, text, exit, cwd, method, id, principal, pid, ppid,
                    stdio, cid, output_bytes
             FROM commands cmd
             WHERE (:text = '' OR instr(lower(text), lower(:text)) > 0)
               {by_id}
               AND (:page_ns IS NULL OR (start_ns, id) < (:page_ns, :page_id))
               {COMMAND_FILTERS}
               {filter}
               {without_runs}
             ORDER BY start_ns DESC, id DESC LIMIT :limit"
        );
        self.set_patterns(metadata.commands)?;
        let mut stmt = self.conn.prepare(&sql)?;
        let (limit, page_ns, page_id) = (
            i64::try_from(limit).unwrap_or(i64::MAX),
            page_before.map(|p| p.0),
            page_before.map(|p| p.1),
        );
        let mut params = metadata.params().to_vec();
        params.extend_from_slice(named_params! {
            ":limit": limit, ":text": text, ":id": id, ":page_ns": page_ns, ":page_id": page_id,
        });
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
                output_bytes: r
                    .get::<_, Option<i64>>(13)?
                    .and_then(|n| u64::try_from(n).ok()),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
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
             WHERE r.terminal = ?1 AND r.kind = '{COMMAND_SCREEN}'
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
        Ok(Index {
            conn,
            live_prefixes: HashMap::new(),
        })
    }

    /// Full-text search (FTS5 query syntax), newest sighting first.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Hit>, Error> {
        self.search_filtered(query, None, limit, &CommandFilters::default())
    }

    /// Hits in the recordings named by `keys` only, filtered before the
    /// limit, so other recordings' hits cannot crowd them out.
    pub fn search_in(&self, query: &str, keys: &[String], limit: usize) -> Result<Vec<Hit>, Error> {
        self.search_filtered(query, Some(keys), limit, &CommandFilters::default())
    }

    /// Match terminal text and attributed command metadata inside an optional scope.
    pub fn search_filtered(
        &self,
        query: &str,
        keys: Option<&[String]>,
        limit: usize,
        metadata: &CommandFilters<'_>,
    ) -> Result<Vec<Hit>, Error> {
        if let Some(keys) = keys {
            self.allow_keys(keys)?;
        }
        self.search_where(query, keys.is_some(), limit, metadata)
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
        self.conn.execute_batch(&format!(
            "CREATE TEMP TABLE IF NOT EXISTS {table}({column} TEXT PRIMARY KEY);
             DELETE FROM temp.{table};"
        ))?;
        let mut insert = self.conn.prepare(&format!(
            "INSERT OR IGNORE INTO temp.{table}({column}) VALUES (?1)"
        ))?;
        for v in values {
            insert.execute([v])?;
        }
        Ok(())
    }

    fn search_where(
        &self,
        query: &str,
        only_allowed: bool,
        limit: usize,
        metadata: &CommandFilters<'_>,
    ) -> Result<Vec<Hit>, Error> {
        let filter = if only_allowed {
            "AND r.terminal IN (SELECT key FROM temp.allowed)"
        } else {
            ""
        };
        // Committed text is timestamped when lines scroll away. Its
        // inferred command cannot satisfy an exact metadata predicate.
        let exact = *metadata != CommandFilters::default();

        // Without such a predicate no hit is dropped for its command, so the
        // newest are picked first and only theirs are looked up: a word in a
        // million references is otherwise a million walks of a recording.
        let (newest, source) = if exact {
            (
                String::new(),
                "text_fts
                 JOIN text_chunks c ON c.id = text_fts.rowid
                 JOIN chunk_refs r ON r.chunk = c.id",
            )
        } else {
            (
                format!(
                    "WITH newest AS MATERIALIZED (
                        SELECT r.rowid AS ref FROM text_fts
                          JOIN chunk_refs r ON r.chunk = text_fts.rowid
                         WHERE text_fts MATCH :query {filter}
                         ORDER BY r.last_unix_ns DESC LIMIT :limit)"
                ),
                "newest
                 CROSS JOIN chunk_refs r ON r.rowid = newest.ref
                 CROSS JOIN text_chunks c ON c.id = r.chunk
                 CROSS JOIN text_fts ON text_fts.rowid = c.id",
            )
        };
        let sql = format!(
            "{newest}
             SELECT r.terminal, r.kind, r.first_unix_ns, r.last_unix_ns,
                    snippet(text_fts, 0, '[', ']', '…', 16), c.hash,
                    coalesce(r.from_segment, r.range_start), r.from_offset,
                    cmd.text, cmd.cwd, cmd.method, r.range_end, cmd.id
             FROM {source}
             LEFT JOIN commands cmd ON cmd.id = CASE r.kind
                WHEN '{COMMAND_SCREEN}' THEN ({SCREEN_COMMAND})
                -- A command's output is seen first when the command starts, so it
                -- is found by that instant; the walk of the recording is for the
                -- few written otherwise.
                WHEN '{PIPED}' THEN coalesce((
                    SELECT cm.id FROM commands cm
                     WHERE cm.terminal = r.terminal AND cm.start_ns = r.first_unix_ns
                       AND cm.start_segment = coalesce(r.from_segment, r.range_start)
                       AND cm.start_offset = r.from_offset), (
                    SELECT cm.id FROM commands cm
                     WHERE cm.terminal = r.terminal
                       AND cm.start_segment = coalesce(r.from_segment, r.range_start)
                       AND cm.start_offset = r.from_offset))
                WHEN 'committed' THEN (
                    SELECT cm.id FROM commands cm
                     WHERE cm.terminal = r.terminal AND cm.start_ns <= r.first_unix_ns
                        AND (cm.end_ns IS NULL OR cm.end_ns >= r.first_unix_ns)
                     -- At one instant the later in the recording, whenever it was written.
                     ORDER BY cm.start_ns DESC, cm.start_segment DESC,
                              cm.start_offset DESC, cm.start_byte DESC LIMIT 1)
                END
             WHERE text_fts MATCH :query {filter}
               AND (NOT :exact OR r.kind IN ('{COMMAND_SCREEN}', '{PIPED}')) {COMMAND_FILTERS}
             ORDER BY r.last_unix_ns DESC
             LIMIT :limit"
        );
        self.set_patterns(metadata.commands)?;
        let mut stmt = self.conn.prepare(&sql)?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut params = metadata.params().to_vec();
        params
            .extend_from_slice(named_params! { ":query": query, ":limit": limit, ":exact": exact });
        let rows = stmt.query_map(params.as_slice(), |r| {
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
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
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
    fn vacuum_reclaims_legacy_orphans_from_storage_and_full_text_search() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        index
            .replace("a", "source", &chunks(&[(seen("a", 1), "orphan")]))
            .expect("initial indexed text");
        index
            .conn
            .execute("DELETE FROM chunk_refs", [])
            .expect("legacy cleanup");
        index.vacuum().expect("reclaim orphan");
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
        let first = idx
            .page_commands_in(&keys, 2, "echo", None, &filters, None)
            .unwrap();
        let before = (100, first[1].id.as_slice());
        let older = idx
            .page_commands_in(&keys, 2, "echo", None, &filters, Some(before))
            .unwrap();
        let ids: Vec<_> = first.iter().chain(&older).map(|row| row.id).collect();
        assert_eq!(ids, [3, 2, 1].map(|id| Id::from_u128(id).to_bytes()));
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
    }

    #[test]
    fn a_command_preview_uses_its_own_invocation_and_recording() {
        use ttx_id::Id;
        use ttx_model::{Coord, Method};

        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let invoke = |id, start_ns, text: &str| Command {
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
            )
            .expect("second snapshot");
        live.replace_live(
            "a",
            "third",
            &chunks(&[(seen("a", 4), "alpha four")]),
            Some(&second),
            0,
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
            live.replace_live("a", "later", &Derived::default(), Some(&next), 0),
            Err(Error::LivePrefixChanged)
        ));
    }

    #[test]
    fn a_same_source_rebuild_invalidates_its_old_live_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("index.sqlite")).expect("index");
        let initial = chunks(&[(seen("a", 1), "alpha")]);
        let prefix = index
            .replace_live("a", "unchanged stamp", &initial, None, 1)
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
            index.replace_live("a", "next", &Derived::default(), Some(&prefix), 0),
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
            .replace_live("a", "same source", &empty, None, 0)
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
            index.replace_live("b", "updated", &empty, Some(&prefix), 0),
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
            index.replace_live("a", "updated", &empty, Some(&prefix), 0),
            Err(Error::LivePrefixChanged)
        ));
        drop(prefix);
        index.prune_live_prefixes();
        assert!(index.live_prefixes.is_empty());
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
            .pragma_update(None, "user_version", SCHEMA_VERSION - 1)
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
    fn a_forgotten_terminals_text_is_gone_from_every_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("i.sqlite");
        let mut idx = Index::open(&db).expect("open");
        idx.replace(
            "a",
            "s1",
            &chunks(&[(seen("a", 1), "hunter2-SECRET-xyzzy")]),
        )
        .expect("a");
        idx.replace("b", "s1", &chunks(&[(seen("b", 2), "kept words")]))
            .expect("b");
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
        busy.execute_batch("BEGIN; SELECT count(*) FROM text_chunks;")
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
        drop(reader);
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
