//! A bounded journal of command invalidations, committed with the index rows.
//! A cursor belongs to one journal epoch. Old writers, deletion and pruning
//! can invalidate a cursor, in which case the reader must resynchronize.

use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use ttx_id::Id;

use super::{Error, Index, SCHEMA_VERSION, sql_u64};

const KEEP: i64 = 4096;

/// All fields whose changes matter to a command history reader.
const STATE: &str = "
    SELECT c.id, c.start_segment, c.start_offset, c.start_byte,
           c.start_ns, c.end_ns, c.text, c.exit, c.cwd, c.method, c.submission, c.principal,
           b.from_segment, b.from_offset, b.from_byte, b.to_segment, b.to_offset, b.to_byte,
           b.first_witness, b.last_witness
    FROM commands c LEFT JOIN command_output_bounds b ON c.id = b.id";

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS command_journal (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        epoch BLOB NOT NULL,
        floor INTEGER NOT NULL,
        dirty INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS command_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        terminal TEXT NOT NULL,
        command BLOB NOT NULL,
        removed INTEGER NOT NULL
    );
    INSERT OR IGNORE INTO command_journal VALUES (1, randomblob(16), 0, 0);
    CREATE TRIGGER IF NOT EXISTS journal_dirty_insert AFTER INSERT ON commands
    BEGIN
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS journal_dirty_delete AFTER DELETE ON commands
    BEGIN
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS journal_dirty_update AFTER UPDATE ON commands
    BEGIN
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS journal_deleted_insert AFTER INSERT ON ingested
    WHEN NEW.source = 'deleted'
    BEGIN
        DELETE FROM command_events WHERE terminal = NEW.terminal;
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS journal_deleted_update AFTER UPDATE OF source ON ingested
    WHEN NEW.source = 'deleted'
    BEGIN
        DELETE FROM command_events WHERE terminal = NEW.terminal;
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;";

/// The highest examined sequence within one generation of the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandCursor {
    pub epoch: Id,
    pub sequence: u64,
}

/// An invalidation for a command whose current record changed or disappeared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandChange {
    pub sequence: u64,
    pub recording: String,
    pub command: Id,
    pub removed: bool,
}

/// An ordered page of authorized invalidations and the cursor to resume from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandChanges {
    pub cursor: CommandCursor,
    pub changes: Vec<CommandChange>,
}

/// Add the journal to a compatible index without touching its search rows.
pub(super) fn open(conn: &Connection) -> Result<(), Error> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA)?;
    reset_if_dirty(&tx)?;
    tx.commit()?;
    conn.execute_batch(&format!(
        "CREATE TEMP TABLE IF NOT EXISTS previous_commands AS {STATE} WHERE 0"
    ))?;
    Ok(())
}

/// Capture the previous state in the writer's memory for a semantic diff.
pub(super) fn before_replace(
    tx: &Transaction<'_>,
    recording: &str,
    deleted: bool,
) -> Result<(), Error> {
    reset_if_dirty(tx)?;
    if !deleted {
        tx.execute(
            &format!("INSERT INTO temp.previous_commands {STATE} WHERE c.terminal = ?1"),
            [recording],
        )?;
    }
    Ok(())
}

/// Publish changes only if their corresponding command transaction commits.
pub(super) fn after_replace(
    tx: &Transaction<'_>,
    recording: &str,
    deleted: bool,
) -> Result<(), Error> {
    if deleted {
        // Invalidate live cursors and erase all references to forgotten history.
        return reset(tx);
    }
    tx.execute(
        &format!(
            "WITH changed AS (
                {STATE} WHERE c.terminal = ?1
                EXCEPT SELECT * FROM temp.previous_commands
             )
             INSERT INTO command_events (terminal, command, removed)
             SELECT ?1, id, 0 FROM changed
             UNION ALL
             SELECT ?1, p.id, 1 FROM temp.previous_commands p
             WHERE NOT EXISTS (SELECT 1 FROM commands c WHERE c.id = p.id AND c.terminal = ?1)
             ORDER BY 2",
        ),
        [recording],
    )?;
    tx.execute_batch("DELETE FROM temp.previous_commands;")?;
    tx.execute(
        "UPDATE command_journal
         SET dirty = 0, floor = max(floor, coalesce((
             SELECT seq FROM command_events ORDER BY seq DESC LIMIT 1 OFFSET ?1
         ), 0))",
        [KEEP],
    )?;
    tx.execute(
        "DELETE FROM command_events WHERE seq <= (SELECT floor FROM command_journal)",
        [],
    )?;
    Ok(())
}

/// A committed command write without a journal transaction came from an old writer.
fn reset_if_dirty(tx: &Transaction<'_>) -> Result<(), Error> {
    if tx.query_row("SELECT dirty FROM command_journal", [], |row| row.get(0))? {
        reset(tx)?;
    }
    Ok(())
}

/// Start a new generation after an unjournaled change or a deletion.
fn reset(tx: &Transaction<'_>) -> Result<(), Error> {
    tx.execute_batch(
        "DELETE FROM command_events;
         UPDATE command_journal SET epoch = randomblob(16), floor = 0, dirty = 0;
         DELETE FROM sqlite_sequence WHERE name = 'command_events';",
    )?;
    Ok(())
}

impl Index {
    /// Resume from a confirmed cursor, or start at the current head with no backlog.
    /// Scope applies before the page limit. An empty page can advance the cursor
    /// over changes outside the supplied recording keys.
    pub fn command_changes(
        &mut self,
        after: Option<CommandCursor>,
        recording_keys: Option<&[String]>,
        limit: usize,
    ) -> Result<CommandChanges, Error> {
        if let Some(keys) = recording_keys {
            self.allow_keys(keys)?;
        }
        let tx = self.conn.transaction()?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version != SCHEMA_VERSION {
            return Err(Error::CommandJournalUnavailable);
        }
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'command_journal')",
            [],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(Error::CommandJournalUnavailable);
        }
        let (epoch, floor, dirty, head) = tx.query_row(
            "SELECT epoch, floor, dirty,
                    coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'command_events'), 0)
             FROM command_journal",
            [],
            |row| {
                Ok((
                    Id::from_bytes(row.get(0)?),
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, bool>(2)?,
                    row.get::<_, i64>(3)? as u64,
                ))
            },
        )?;
        if dirty {
            return Err(Error::CommandCursorExpired);
        }
        let mut cursor = CommandCursor {
            epoch,
            sequence: head,
        };
        let Some(after) = after else {
            return Ok(CommandChanges {
                cursor,
                changes: Vec::new(),
            });
        };
        if after.epoch != epoch || after.sequence < floor || after.sequence > head {
            return Err(Error::CommandCursorExpired);
        }

        let scope = if recording_keys.is_some() {
            "AND terminal IN (SELECT key FROM temp.allowed)"
        } else {
            ""
        };
        let limit = limit.clamp(1, 200);
        let mut stmt = tx.prepare(&format!(
            "SELECT seq, terminal, command, removed FROM command_events
             WHERE seq > ?1 {scope} ORDER BY seq LIMIT ?2"
        ))?;
        let rows = stmt.query_map(
            params![sql_u64(after.sequence), (limit + 1) as i64],
            |row| {
                Ok(CommandChange {
                    sequence: row.get::<_, i64>(0)? as u64,
                    recording: row.get(1)?,
                    command: Id::from_bytes(row.get(2)?),
                    removed: row.get(3)?,
                })
            },
        )?;
        let mut changes = rows.collect::<Result<Vec<_>, _>>()?;
        if changes.len() > limit {
            changes.truncate(limit);
            cursor.sequence = changes[limit - 1].sequence;
        }
        Ok(CommandChanges { cursor, changes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Derived;
    use ttx_model::{Command, Coord, Method};

    fn command(id: u64, start_ns: u64, text: &str) -> Command {
        Command {
            id: Id::from_u128(id.into()),
            start: Coord {
                segment: Id::from_u128(1),
                offset: id,
                byte: 0,
            },
            start_ns,
            end_ns: None,
            output: None,
            text: Some(text.into()),
            exit: None,
            cwd: None,
            method: Method::Osc133,
            submission: None,
            principal: None,
        }
    }

    fn replace(index: &mut Index, key: &str, commands: Vec<Command>) {
        index
            .replace(
                key,
                "fixture",
                &Derived {
                    commands,
                    ..Default::default()
                },
            )
            .expect("replace");
    }

    #[test]
    fn command_journal_pages_scoped_changes_even_for_late_and_corrected_commands() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("index");
        let original = command(1, 50, "before correction");
        let removed = command(3, 60, "will be rejected");
        replace(&mut index, "a", vec![original.clone(), removed.clone()]);
        let head = index.command_changes(None, None, 1).expect("head");
        assert!(head.changes.is_empty());
        replace(&mut index, "a", vec![original.clone(), removed.clone()]);
        assert_eq!(
            index
                .command_changes(Some(head.cursor), None, 1)
                .expect("no-op"),
            head
        );
        replace(&mut index, "peer", vec![command(2, 100, "peer")]);
        let mut corrected = original;
        corrected.text = Some("after correction".into());
        let late = command(4, 10, "late indexing");
        replace(&mut index, "a", vec![corrected.clone(), late.clone()]);
        drop(index);

        let mut index = Index::open_read(&path).expect("read after restart");
        let keys = ["a".to_owned()];
        let page = |index: &mut Index, after| {
            index
                .command_changes(Some(after), Some(&keys), 1)
                .expect("page of scoped edits")
        };
        let first = page(&mut index, head.cursor);
        assert_eq!(first.changes.len(), 1);
        assert_eq!(first.changes[0].command, corrected.id);
        assert!(!first.changes[0].removed);
        assert_eq!(first.cursor.sequence, first.changes[0].sequence);
        let second = page(&mut index, first.cursor);
        assert_eq!(second.changes[0].command, removed.id);
        assert!(second.changes[0].removed);
        let third = page(&mut index, second.cursor);
        assert_eq!(third.changes[0].command, late.id);
        assert!(!third.changes[0].removed);
        assert!(page(&mut index, third.cursor).changes.is_empty());
    }

    #[test]
    fn command_journal_rejects_cursors_after_legacy_writes_or_recording_deletion() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("index");
        let initial = index.command_changes(None, None, 1).expect("cursor").cursor;
        replace(&mut index, "a", vec![command(1, 10, "mine")]);
        let legacy = Connection::open(&path).expect("legacy connection");
        legacy
            .execute("UPDATE commands SET text = 'changed by legacy writer'", [])
            .expect("legacy rewrite");
        assert!(matches!(
            index.command_changes(Some(initial), None, 1),
            Err(Error::CommandCursorExpired)
        ));
        drop(index);

        let mut index = Index::open(&path).expect("reset dirty journal");
        let fresh = index
            .command_changes(None, None, 1)
            .expect("new epoch")
            .cursor;
        assert_ne!(fresh.epoch, initial.epoch);
        assert!(index.forget("a").expect("recording deletion"));
        assert!(matches!(
            index.command_changes(Some(fresh), None, 1),
            Err(Error::CommandCursorExpired)
        ));
        let rows: i64 = index
            .conn
            .query_row("SELECT count(*) FROM command_events", [], |r| r.get(0))
            .expect("journal cleared");
        assert_eq!(rows, 0);
    }

    #[test]
    fn command_journal_drops_old_events_when_a_legacy_writer_deletes_an_empty_recording() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("index");
        replace(&mut index, "a", vec![command(1, 10, "former command")]);
        replace(&mut index, "a", vec![]);
        let before = index.command_changes(None, None, 1).expect("head");
        let legacy = Connection::open(&path).expect("legacy connection");
        legacy
            .execute(
                "UPDATE ingested SET source = 'deleted' WHERE terminal = 'a'",
                [],
            )
            .expect("mark recording deleted");
        assert!(matches!(
            index.command_changes(Some(before.cursor), None, 1),
            Err(Error::CommandCursorExpired)
        ));
        let rows: i64 = legacy
            .query_row(
                "SELECT count(*) FROM command_events WHERE terminal = 'a'",
                [],
                |r| r.get(0),
            )
            .expect("recording references removed");
        assert_eq!(rows, 0);
        legacy
            .pragma_update(None, "user_version", 3)
            .expect("older index layout");
        assert!(matches!(
            index.command_changes(None, None, 1),
            Err(Error::CommandJournalUnavailable)
        ));
    }

    #[test]
    fn command_journal_rejects_colliding_ids_without_losing_a_recording() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let item = command(1, 10, "original");
        replace(&mut index, "a", vec![item.clone()]);
        let before = index.command_changes(None, None, 1).expect("head");
        assert!(
            index
                .replace(
                    "peer",
                    "duplicate",
                    &Derived {
                        commands: vec![item],
                        ..Default::default()
                    }
                )
                .is_err()
        );
        assert_eq!(
            index
                .command_changes(Some(before.cursor), None, 1)
                .expect("unchanged journal"),
            before
        );
        let commands = index.commands(10).expect("unchanged commands");
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].terminal, "a");
    }

    #[test]
    fn command_journal_expires_cursors_older_than_its_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let start = index.command_changes(None, None, 1).expect("cursor").cursor;
        replace(
            &mut index,
            "a",
            (1..=KEEP as u64 + 1)
                .map(|id| command(id, id, "bulk import"))
                .collect(),
        );
        assert!(matches!(
            index.command_changes(Some(start), None, 1),
            Err(Error::CommandCursorExpired)
        ));
        let floor = CommandCursor {
            sequence: 1,
            ..start
        };
        let page = index.command_changes(Some(floor), None, 2).expect("window");
        assert_eq!(
            page.changes.iter().map(|c| c.sequence).collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(page.cursor.sequence, 3);
    }
}
