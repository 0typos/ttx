//! A bounded journal of command invalidations, committed with the index rows.
//! A cursor belongs to one journal epoch. Old writers, deletion and pruning
//! can invalidate a cursor, in which case the reader must resynchronize.

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use ttx_id::Id;

use super::{Error, Index, SCHEMA_VERSION, sql_u64};

const KEEP: i64 = 4096;

/// All fields whose changes matter to a command history reader.
macro_rules! state_sql {
    () => {
        "
    SELECT c.id, c.start_segment, c.start_offset, c.start_byte,
           c.start_ns, c.end_ns, c.text, c.exit, c.cwd, c.method, c.submission, c.principal,
           c.pid, c.ppid, c.stdio, c.cid, c.output_bytes,
           b.from_segment, b.from_offset, b.from_byte, b.to_segment, b.to_offset, b.to_byte,
           b.first_witness, b.last_witness, x.container
    FROM commands c LEFT JOIN command_output_bounds b ON c.id = b.id
    LEFT JOIN execution_containers x ON c.id = x.id"
    };
}
const STATE: &str = state_sql!();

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
    CREATE TABLE IF NOT EXISTS command_cursor_key (one INTEGER PRIMARY KEY CHECK (one = 1), secret BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS command_journal_boot (one INTEGER PRIMARY KEY CHECK (one = 1), boot TEXT NOT NULL);
    INSERT OR IGNORE INTO command_journal VALUES (1, randomblob(16), 0, 0);
    CREATE TRIGGER IF NOT EXISTS journal_dirty_insert AFTER INSERT ON executions
    BEGIN
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS journal_dirty_delete AFTER DELETE ON executions
    BEGIN
        UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
    END;
    CREATE TRIGGER IF NOT EXISTS journal_dirty_update AFTER UPDATE ON executions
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

/// A scoped page with opaque continuation tokens that hide other recordings' sequences.
pub struct ScopedCommandChanges {
    pub cursor: String,
    pub changes: Vec<(String, CommandChange)>,
}

/// Seal a sequence and authenticate its index epoch and authorized scope.
fn seal(secret: [u8; 16], cursor: CommandCursor, scope: &[u8]) -> Result<String, Error> {
    let cipher = Aes128Gcm::new(&secret.into());
    let aad = [cursor.epoch.to_bytes().as_slice(), scope].concat();
    let mut nonce = [0; 12];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::CommandJournalUnavailable)?;
    let encrypted = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &cursor.sequence.to_be_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| Error::CommandJournalUnavailable)?;
    Ok(URL_SAFE_NO_PAD.encode([nonce.as_slice(), &encrypted].concat()))
}

/// Seal where a search got to: the reference a walk stopped at may be in a recording
/// the caller cannot read, and its time and row are not theirs to learn. None: an index
/// an older ttx made holds no key, and serves a first page only.
pub(super) fn seal_position(conn: &Connection, at: (i64, i64)) -> Result<Option<Vec<u8>>, Error> {
    let Some(secret) = position_key(conn)? else {
        return Ok(None);
    };
    let mut nonce = [0; 12];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| Error::CommandJournalUnavailable)?;
    let msg = [at.0.to_be_bytes(), at.1.to_be_bytes()].concat();
    let sealed = Aes128Gcm::new(&secret.into())
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &msg,
                aad: POSITION,
            },
        )
        .map_err(|_| Error::CommandJournalUnavailable)?;
    Ok(Some([nonce.as_slice(), &sealed].concat()))
}

/// The position `seal_position` sealed in this index.
pub(super) fn unseal_position(conn: &Connection, token: &[u8]) -> Result<(i64, i64), Error> {
    let opened = token.split_first_chunk::<12>().and_then(|(nonce, sealed)| {
        let secret = position_key(conn).ok()??;
        Aes128Gcm::new(&secret.into())
            .decrypt(
                &Nonce::from(*nonce),
                Payload {
                    msg: sealed,
                    aad: POSITION,
                },
            )
            .ok()
    });
    let at: [u8; 16] = opened
        .and_then(|at| at.try_into().ok())
        .ok_or(Error::CommandCursorExpired)?;
    let (t, id) = at.split_at(8);
    Ok((
        i64::from_be_bytes(t.try_into().unwrap_or_default()),
        i64::from_be_bytes(id.try_into().unwrap_or_default()),
    ))
}

/// What a sealed search position is bound to, apart from a command cursor.
const POSITION: &[u8] = b"search position";

fn position_key(conn: &Connection) -> Result<Option<[u8; 16]>, Error> {
    let held: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'command_cursor_key')",
        [],
        |row| row.get(0),
    )?;
    if !held {
        return Ok(None);
    }
    Ok(conn
        .query_row("SELECT secret FROM command_cursor_key", [], |row| {
            row.get(0)
        })
        .optional()?)
}

/// A token is only valid in the epoch and access scope that issued it.
fn unseal(secret: [u8; 16], epoch: Id, scope: &[u8], token: &str) -> Result<CommandCursor, Error> {
    let mut bytes = [0; 36];
    if token.len() != 48 || URL_SAFE_NO_PAD.decode_slice(token, &mut bytes) != Ok(bytes.len()) {
        return Err(Error::CommandCursorExpired);
    }
    let (nonce, encrypted) = bytes.split_at(12);
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| Error::CommandCursorExpired)?;
    let cipher = Aes128Gcm::new(&secret.into());
    let aad = [epoch.to_bytes().as_slice(), scope].concat();
    let sequence = cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: encrypted,
                aad: &aad,
            },
        )
        .map_err(|_| Error::CommandCursorExpired)?;
    Ok(CommandCursor {
        epoch,
        sequence: u64::from_be_bytes(
            sequence
                .try_into()
                .map_err(|_| Error::CommandCursorExpired)?,
        ),
    })
}

/// Add the journal to a compatible index without touching its search rows.
pub(super) fn open(tx: &Transaction<'_>) -> Result<(), Error> {
    tx.execute_batch(SCHEMA)?;
    let has_key: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM command_cursor_key)",
        [],
        |row| row.get(0),
    )?;
    if !has_key {
        let mut secret = [0; 16];
        OsRng
            .try_fill_bytes(&mut secret)
            .map_err(|_| Error::CommandJournalUnavailable)?;
        tx.execute(
            "INSERT INTO command_cursor_key VALUES (1, ?1)",
            [secret.as_slice()],
        )?;
    }
    reset_if_dirty(tx)?;
    if let Ok(boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        new_epoch_after_boot(tx, boot.trim())?;
    }
    Ok(())
}

/// Start a generation nobody holds a cursor of, on the first opening under another boot.
/// Commits are not synced one by one, so a power cut can take the journal back to before a
/// cursor it gave out; its sequences would then name other changes, and the cursor's holder
/// would miss them (P109). Random, as [`reset`]'s next epoch may itself have been taken back.
fn new_epoch_after_boot(tx: &Transaction<'_>, boot: &str) -> Result<(), Error> {
    let last: Option<String> = tx
        .query_row("SELECT boot FROM command_journal_boot", [], |row| {
            row.get(0)
        })
        .optional()?;
    if last.as_deref() == Some(boot) {
        return Ok(());
    }
    tx.execute(
        "INSERT OR REPLACE INTO command_journal_boot VALUES (1, ?1)",
        [boot],
    )?;
    // An index from before boots were kept goes on with its cursors.
    if last.is_some() {
        reset(tx)?;
        tx.execute("UPDATE command_journal SET epoch = randomblob(16)", [])?;
    }
    Ok(())
}

pub(super) fn prepare_temp(tx: &rusqlite::Connection) -> Result<(), Error> {
    tx.execute_batch(&format!(
        "CREATE TEMP TABLE IF NOT EXISTS previous_commands AS {STATE} WHERE 0"
    ))?;
    Ok(())
}

/// Capture the previous state in the writer's memory for a semantic diff.
pub(super) fn before_replace(
    tx: &Transaction<'_>,
    recording: &str,
    deleted: bool,
    tail: bool,
) -> Result<(), Error> {
    reset_if_dirty(tx)?;
    if !deleted {
        let sql = if tail {
            concat!(
                "INSERT INTO temp.previous_commands ",
                state_sql!(),
                " WHERE c.id IN (SELECT id FROM temp.derived_commands) AND +c.terminal = ?1"
            )
        } else {
            concat!(
                "INSERT INTO temp.previous_commands ",
                state_sql!(),
                " WHERE c.terminal = ?1"
            )
        };
        tx.prepare_cached(sql)?.execute([recording])?;
    }
    Ok(())
}

/// Publish changes only if their corresponding command transaction commits.
pub(super) fn after_replace(
    tx: &Transaction<'_>,
    recording: &str,
    deleted: bool,
    tail: bool,
) -> Result<(), Error> {
    if deleted {
        // Invalidate live cursors and erase all references to forgotten history.
        return reset(tx);
    }
    let sql = if tail {
        concat!(
            "WITH changed AS (",
            state_sql!(),
            " WHERE c.id IN (SELECT id FROM temp.derived_commands) AND +c.terminal = ?1 ",
            "EXCEPT SELECT * FROM temp.previous_commands",
            ") ",
            "INSERT INTO command_events (terminal, command, removed) ",
            "SELECT ?1, id, 0 FROM changed ",
            "UNION ALL ",
            "SELECT ?1, p.id, 1 FROM temp.previous_commands p ",
            "WHERE NOT EXISTS (SELECT 1 FROM commands c WHERE c.id = p.id AND c.terminal = ?1) ",
            "ORDER BY 2"
        )
    } else {
        concat!(
            "WITH changed AS (",
            state_sql!(),
            " WHERE c.terminal = ?1 ",
            "EXCEPT SELECT * FROM temp.previous_commands",
            ") ",
            "INSERT INTO command_events (terminal, command, removed) ",
            "SELECT ?1, id, 0 FROM changed ",
            "UNION ALL ",
            "SELECT ?1, p.id, 1 FROM temp.previous_commands p ",
            "WHERE NOT EXISTS (SELECT 1 FROM commands c WHERE c.id = p.id AND c.terminal = ?1) ",
            "ORDER BY 2"
        )
    };
    let inserted = tx.prepare_cached(sql)?.execute([recording])?;
    tx.prepare_cached("DELETE FROM temp.previous_commands")?
        .execute([])?;
    if inserted > 0 {
        let floor: i64 = tx
            .prepare_cached(
                "SELECT coalesce((SELECT seq FROM command_events ORDER BY seq DESC LIMIT 1 OFFSET ?1), 0)",
            )?
            .query_row([KEEP], |row| row.get(0))?;
        let updated = tx
            .prepare_cached(
                "UPDATE command_journal SET dirty = 0, floor = max(floor, ?1)
                 WHERE dirty OR floor < ?1",
            )?
            .execute([floor])?;
        if updated > 0 {
            tx.prepare_cached(
                "DELETE FROM command_events WHERE seq <= (SELECT floor FROM command_journal)",
            )?
            .execute([])?;
        }
    } else {
        // Still clear dirty if a trigger flipped it without inserting events.
        tx.prepare_cached("UPDATE command_journal SET dirty = 0 WHERE dirty")?
            .execute([])?;
    }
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
    let epoch: [u8; 16] =
        tx.query_row("SELECT epoch FROM command_journal", [], |row| row.get(0))?;
    let next = blake3::hash(&epoch);
    tx.execute(
        "UPDATE command_journal SET epoch = ?1, floor = 0, dirty = 0",
        [&next.as_bytes()[..16]],
    )?;
    tx.execute_batch(
        "DELETE FROM command_events;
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
        self.read_command_changes(|_, _| Ok(after), recording_keys, limit)
    }

    /// Resolve a public cursor in its access scope and seal cursors for each visible event.
    pub fn scoped_command_changes(
        &mut self,
        after: Option<&str>,
        scope: &[u8],
        recording_keys: Option<&[String]>,
        limit: usize,
    ) -> Result<ScopedCommandChanges, Error> {
        let mut secret = None;
        let page = self.read_command_changes(
            |tx, epoch| {
                let available: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'command_cursor_key' AND type = 'table')",
                    [],
                    |row| row.get(0),
                )?;
                if !available {
                    return Err(Error::CommandJournalUnavailable);
                }
                let key = tx.query_row("SELECT secret FROM command_cursor_key", [], |row| row.get(0))?;
                secret = Some(key);
                after.map(|token| unseal(key, epoch, scope, token)).transpose()
            },
            recording_keys,
            limit,
        )?;
        let secret = secret.ok_or(Error::CommandJournalUnavailable)?;
        let changes = page
            .changes
            .into_iter()
            .map(|change| {
                let cursor = seal(
                    secret,
                    CommandCursor {
                        sequence: change.sequence,
                        ..page.cursor
                    },
                    scope,
                )?;
                Ok((cursor, change))
            })
            .collect::<Result<_, Error>>()?;
        Ok(ScopedCommandChanges {
            cursor: seal(secret, page.cursor, scope)?,
            changes,
        })
    }

    /// Read a page in the same snapshot that validates the cursor epoch.
    fn read_command_changes(
        &mut self,
        resume: impl FnOnce(&Transaction<'_>, Id) -> Result<Option<CommandCursor>, Error>,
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
        let Some(after) = resume(&tx, epoch)? else {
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
    use crate::{Derived, Seen};
    use rusqlite::Connection;
    use ttx_model::{Command, Coord, Method, OutputBounds};

    fn command(id: u64, start_ns: u64, text: &str) -> Command {
        Command {
            container: None,
            output_bytes: None,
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
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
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
    fn scoped_cursor_rejects_tampering_other_scopes_and_old_epochs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("open");
        let scope = b"test owner:a";
        let keys = ["a".to_owned()];
        let head = index
            .scoped_command_changes(None, scope, Some(&keys), 1)
            .expect("head");
        replace(&mut index, "a", vec![command(1, 10, "new command")]);
        drop(index);
        let mut index = Index::open(&path).expect("restart");
        let page = index
            .scoped_command_changes(Some(&head.cursor), scope, Some(&keys), 1)
            .expect("resume");
        assert_eq!(page.changes.len(), 1);
        let mut tampered = head.cursor.clone().into_bytes();
        tampered[0] = if tampered[0] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("ASCII");
        for (token, authority) in [
            (&tampered, scope.as_slice()),
            (&head.cursor, b"another scope"),
        ] {
            assert!(matches!(
                index.scoped_command_changes(Some(token), authority, Some(&keys), 1),
                Err(Error::CommandCursorExpired)
            ));
        }
        index.forget("a").expect("forget");
        assert!(matches!(
            index.scoped_command_changes(Some(&head.cursor), scope, Some(&keys), 1),
            Err(Error::CommandCursorExpired)
        ));
    }

    #[test]
    fn live_tail_matches_full_replacement_including_corrections_and_rollbacks() {
        let dir = tempfile::tempdir().unwrap();
        let mut live = Index::open(&dir.path().join("live.sqlite")).unwrap();
        let mut clean = Index::open(&dir.path().join("full.sqlite")).unwrap();
        let mut d = Derived {
            commands: (1..=270).map(|i| command(i, i / 3, "hello")).collect(),
            ..Default::default()
        };
        let mut prefix = live.replace_live("a", "start", &d, None, 0, false).unwrap();
        for step in 0..20 {
            let mut c = command(271 + step, step + 100, "more");
            c.exit = Some(0);
            d.commands.push(c);
            if step % 3 == 0 {
                d.commands[step as usize * 7].text = Some("adjusted".into());
            }
            if step % 4 == 0 {
                d.commands.remove(120);
            }
            let old = live.command_changes(None, None, 1).unwrap().cursor;
            prefix = live
                .replace_live("a", "next", &d, Some(&prefix), 0, false)
                .unwrap();
            clean.replace("a", "clean", &d).unwrap();
            assert_eq!(
                live.command_changes(Some(old), None, 20)
                    .unwrap()
                    .changes
                    .len(),
                1 + usize::from(step % 3 == 0) + usize::from(step % 4 == 0)
            );
            let rows = |idx: &Index| format!("{:?}", idx.commands(500).unwrap());
            assert_eq!(rows(&live), rows(&clean));
        }
        d.commands.push(d.commands[0].clone());
        assert!(
            live.replace_live("a", "duplicate", &d, Some(&prefix), 0, false)
                .is_err()
        );
        assert_eq!(live.ingested("a").unwrap().as_deref(), Some("next"));
        let keys = ["a".to_owned()];
        let page = |position| {
            live.ordered_commands(
                Some(&keys),
                false,
                3,
                "hello",
                None,
                &Default::default(),
                position,
                true,
            )
            .unwrap()
        };
        let rows = page(None);
        let last = rows.last().unwrap();
        let more = page(Some((last.start_ns as i64, &last.id)));
        assert!(
            more.iter()
                .all(|r| (r.start_ns, r.id) > (last.start_ns, last.id))
        );
    }

    #[test]
    fn container_changes_follow_the_command_across_live_and_full_replacements() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.sqlite");
        let mut index = Index::open(&path).unwrap();
        let first = format!("docker:{}", "a".repeat(64));
        let second = format!("podman:{}", "b".repeat(64));
        let mut d = Derived {
            commands: vec![command(1, 10, "ls"), command(2, 20, "ls")],
            ..Default::default()
        };
        let prefix = index.replace_live("a", "live", &d, None, 0, false).unwrap();
        let cursor = index.command_changes(None, None, 1).unwrap().cursor;
        d.commands[1].container = Some(first.clone());
        index
            .replace_live("a", "live", &d, Some(&prefix), 0, false)
            .unwrap();
        let changes = index.command_changes(Some(cursor), None, 2).unwrap();
        assert_eq!(changes.changes.len(), 1);
        assert_eq!(changes.changes[0].command, d.commands[1].id);
        let reader = Index::open_read(&path).unwrap();
        let rows = reader.commands_in(&["a".into()], 2).unwrap();
        assert_eq!(rows[0].container, Some(first));
        assert_eq!(rows[1].container, None);
        let mut cursor = changes.cursor;
        for label in [Some(second.clone()), None, Some(second)] {
            d.commands[1].container.clone_from(&label);
            index.replace("a", "sealed", &d).unwrap();
            let changes = index.command_changes(Some(cursor), None, 2).unwrap();
            assert_eq!(changes.changes.len(), 1);
            assert_eq!(reader.commands(1).unwrap()[0].container, label);
            cursor = changes.cursor;
        }
        index.forget("a").unwrap();
        let left: i64 = reader
            .conn
            .query_row("SELECT count(*) FROM execution_containers", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(left, 0, "forgetting a recording must erase container facts");
    }

    #[test]
    fn container_table_is_optional_on_older_schema_ten_readers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.sqlite");
        let mut index = Index::open(&path).unwrap();
        replace(&mut index, "a", vec![command(1, 50, "old")]);
        index
            .conn
            .execute_batch(
                "DROP TRIGGER clear_execution_container;
             DROP TABLE execution_containers;",
            )
            .unwrap();
        drop(index);
        let old = Index::open_read(&path).unwrap();
        let before = old.commands(1).unwrap();
        assert_eq!(before[0].container, None);
        let mut index = Index::open(&path).unwrap();
        assert_eq!(index.commands(1).unwrap(), before);
        let mut new = command(2, 60, "new");
        new.container = Some(format!("docker:{}", "f".repeat(64)));
        replace(&mut index, "b", vec![new.clone()]);
        assert_eq!(old.commands(1).unwrap()[0].container, new.container);
    }

    #[test]
    fn each_process_detail_wakes_the_command_watch() {
        let dir = tempfile::tempdir().unwrap();
        let mut index = Index::open(&dir.path().join("watch.sqlite")).unwrap();
        let mut row = command(1, 50, "unchanged");
        replace(&mut index, "a", vec![row.clone()]);
        for field in ["pid", "ppid", "stdio", "cid"] {
            let head = index.command_changes(None, None, 1).unwrap();
            match field {
                "pid" => row.pid = Some(22),
                "ppid" => row.ppid = Some(12),
                "stdio" => row.stdio = Some("stdout: file".into()),
                _ => row.cid = Some(8),
            }
            replace(&mut index, "a", vec![row.clone()]);
            let page = index.command_changes(Some(head.cursor), None, 1).unwrap();
            assert_eq!(page.changes.len(), 1, "missed a change to {field}");
        }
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
    fn an_exactly_full_scoped_page_advances_past_hidden_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let scope = b"test owner:a";
        let keys = ["a".to_owned()];
        let initial = index.command_changes(None, None, 2).expect("initial head");
        let initial_token = index
            .scoped_command_changes(None, scope, Some(&keys), 2)
            .expect("initial scoped head");
        let first = command(1, 10, "first");
        let second = command(2, 20, "second");
        let visible = [first.id, second.id];
        replace(&mut index, "a", vec![first, second]);
        replace(&mut index, "peer", vec![command(3, 30, "hidden")]);

        let head = index.command_changes(None, None, 2).expect("updated head");
        let page = index
            .command_changes(Some(initial.cursor), Some(&keys), 2)
            .expect("exactly full page");
        assert_eq!(page.cursor, head.cursor);
        assert_eq!(
            page.changes
                .iter()
                .map(|item| item.command)
                .collect::<Vec<_>>(),
            visible
        );

        let page = index
            .scoped_command_changes(Some(&initial_token.cursor), scope, Some(&keys), 2)
            .expect("scoped page with per-change tokens");
        let after_first = index
            .scoped_command_changes(Some(&page.changes[0].0), scope, Some(&keys), 2)
            .expect("resume from the first change token");
        assert_eq!(
            after_first
                .changes
                .iter()
                .map(|(_, item)| item.command)
                .collect::<Vec<_>>(),
            [visible[1]]
        );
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
            .execute(
                "UPDATE executions SET principal = 'changed by legacy writer'",
                [],
            )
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

    fn text(terminal: &str, at: u64, text: &str) -> (Seen, String) {
        let seen = Seen {
            terminal: terminal.into(),
            kind: "piped".into(),
            first_unix_ns: at,
            last_unix_ns: at,
            from: None,
            to: None,
        };
        (seen, text.into())
    }

    #[test]
    fn startup_text_survives_a_restart_without_displacing_commands_or_submissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let mut idx = Index::open(&path).unwrap();
        let cmd = command(1, 10, "old command");
        let mut derived = Derived {
            chunks: vec![text("a", 10, "oldword")],
            submissions: vec![ttx_model::Submission {
                id: Id::from_u128(2),
                at: cmd.start,
                unix_ns: 9,
                text: Some("old command".into()),
                principal: None,
            }],
            commands: vec![cmd],
        };
        let prefix = idx
            .replace_live("a", "before", &derived, None, 1, false)
            .unwrap();
        let head = idx.command_head().unwrap();
        let commands = idx.commands(10).unwrap();
        let submissions = idx.submissions(10).unwrap();
        derived.chunks.push(text("a", 20, "freshword"));
        idx.preview_text("a", &derived.chunks).unwrap();
        assert!(!idx.prefix_is_current(&prefix, Some("before")).unwrap());
        drop(idx);

        let mut idx = Index::open(&path).unwrap();
        assert_eq!(idx.search("freshword", 10).unwrap().len(), 1);
        assert_eq!(idx.search("oldword", 10).unwrap().len(), 1);
        assert_eq!(idx.commands(10).unwrap(), commands);
        assert_eq!(idx.submissions(10).unwrap(), submissions);
        assert_eq!(idx.command_head().unwrap(), head);
        assert!(idx.ingested("a").unwrap().unwrap().ends_with(", pending"));
        idx.replace("a", "after", &derived).unwrap();
        assert_eq!(idx.search("freshword", 10).unwrap().len(), 1);
        assert_eq!(idx.command_head().unwrap(), head);

        idx.forget("a").unwrap();
        idx.preview_text("a", &derived.chunks).unwrap();
        assert_eq!(idx.ingested("a").unwrap().as_deref(), Some(crate::DELETED));
        assert!(idx.search("freshword", 10).unwrap().is_empty());
    }

    #[test]
    fn a_pass_that_derives_what_is_held_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("index");
        let reader = Connection::open(&path).expect("reader");
        // It moves when another connection commits a change to the file.
        let version = || {
            reader
                .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))
                .expect("data version")
        };
        // Every optional column set, so one that always compared unequal would show.
        let full = Command {
            end_ns: Some(15),
            output: OutputBounds::new(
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
            ),
            exit: Some(1),
            cwd: Some("/srv".into()),
            submission: Some(Id::from_u128(9)),
            principal: Some("uid 1000".into()),
            pid: Some(7),
            ppid: Some(1),
            stdio: Some("pipe".into()),
            cid: Some(77),
            container: Some(format!("docker:{}", "a".repeat(64))),
            output_bytes: Some(12),
            ..command(1, 10, "first")
        };
        assert!(full.output.is_some(), "the fixture's bounds are ordered");
        let mut derived = Derived {
            commands: vec![full, command(2, 20, "second")],
            chunks: vec![text("a", 10, "out one"), text("a", 20, "out two")],
            ..Default::default()
        };
        index.replace("a", "fixture", &derived).expect("first pass");
        let written = version();
        index.replace("a", "fixture", &derived).expect("same pass");
        assert_eq!(
            version(),
            written,
            "an unchanged recording was written again"
        );
        derived.commands[1].exit = Some(0);
        index
            .replace("a", "fixture", &derived)
            .expect("changed pass");
        assert_ne!(version(), written, "a changed command was not written");
    }

    #[test]
    fn a_removed_commands_text_goes_unless_another_execution_names_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        replace(
            &mut index,
            "a",
            vec![command(1, 10, "shared"), command(2, 20, "only here")],
        );
        replace(&mut index, "b", vec![command(3, 30, "shared")]);
        let lines = |index: &Index| -> Vec<String> {
            let mut rows = index
                .conn
                .prepare("SELECT text FROM command_lines ORDER BY text")
                .expect("statement");
            rows.query_map([], |row| row.get(0))
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("lines")
        };
        assert_eq!(lines(&index), ["only here", "shared"]);

        // A corrected command leaves its old text; a forgotten recording leaves what was its alone.
        replace(
            &mut index,
            "a",
            vec![command(1, 10, "shared"), command(2, 20, "corrected")],
        );
        assert_eq!(lines(&index), ["corrected", "shared"]);
        index.forget("a").expect("forget");
        assert_eq!(
            lines(&index),
            ["shared"],
            "text of a forgotten recording was kept"
        );
        assert_eq!(index.commands(10).expect("commands").len(), 1);
    }

    #[test]
    fn two_commands_of_one_text_are_corrected_in_one_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        replace(
            &mut index,
            "a",
            vec![command(1, 10, "make"), command(2, 20, "make")],
        );
        replace(
            &mut index,
            "a",
            vec![command(1, 10, "make all"), command(2, 20, "make test")],
        );
        let texts: Vec<_> = index
            .commands(10)
            .expect("commands")
            .into_iter()
            .map(|c| c.text)
            .collect();
        assert_eq!(
            texts,
            [Some("make test".to_owned()), Some("make all".to_owned())]
        );
    }

    #[test]
    fn a_recording_that_grew_keeps_the_rows_it_had() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut index = Index::open(&dir.path().join("i.sqlite")).expect("index");
        let rows = |index: &Index| -> Vec<i64> {
            let mut rows = index
                .conn
                .prepare("SELECT rowid FROM chunk_refs ORDER BY rowid")
                .expect("statement");
            rows.query_map([], |row| row.get(0))
                .expect("rows")
                .collect::<Result<_, _>>()
                .expect("row ids")
        };
        let mut derived = Derived {
            chunks: vec![text("a", 10, "out one"), text("a", 20, "out two")],
            ..Default::default()
        };
        index.replace("a", "one", &derived).expect("first pass");
        let held = rows(&index);
        derived.chunks.push(text("a", 30, "out three"));
        index.replace("a", "two", &derived).expect("grown");
        let grown = rows(&index);
        assert_eq!(grown[..2], held[..], "earlier references were rewritten");
        assert_eq!(grown.len(), 3);
        // A changed row is replaced with all that follow it.
        derived.chunks[1] = text("a", 21, "out two again");
        index.replace("a", "three", &derived).expect("changed");
        assert_eq!(index.search("out", 10).expect("search").len(), 3);
        assert_eq!(rows(&index)[0], held[0]);
        assert!(
            index
                .search("\"out two\" NOT again", 10)
                .expect("old text")
                .is_empty()
        );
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

    /// After a reboot the journal may be older than a cursor it gave out, and would number
    /// other changes as that cursor did. Reopened under the same boot, a cursor holds.
    #[test]
    fn command_journal_expires_cursors_of_another_boot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).expect("index");
        replace(&mut index, "a", vec![command(1, 1, "first")]);
        let cursor = index.command_changes(None, None, 1).expect("cursor").cursor;
        drop(index);
        let mut index = Index::open(&path).expect("reopened");
        assert!(index.command_changes(Some(cursor), None, 1).is_ok());

        let tx = index.conn.transaction().expect("transaction");
        new_epoch_after_boot(&tx, "another boot").expect("next boot");
        tx.commit().expect("commit");
        replace(&mut index, "a", vec![command(2, 2, "other")]);
        assert!(matches!(
            index.command_changes(Some(cursor), None, 1),
            Err(Error::CommandCursorExpired)
        ));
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

    /// A replay renders a recording the index holds a slice at a time. Commands, their
    /// containers and output bounds, and submissions it has not reached yet stay where
    /// readers see them; the journal hears only of rows the rendering changed, even when a
    /// replay starts over; and the call that finishes it removes the rows the recording no
    /// longer holds.
    #[test]
    fn a_replay_journals_only_what_its_rendering_changed() {
        let dir = tempfile::tempdir().unwrap();
        let mut idx = Index::open(&dir.path().join("i.sqlite")).unwrap();
        let commands: Vec<Command> = (1..=6)
            .map(|i| {
                let mut c = command(i, i * 10, "held");
                c.exit = Some(0);
                c.container = Some("box".into());
                c.output = OutputBounds::new(
                    c.start,
                    Coord {
                        offset: i + 1,
                        ..c.start
                    },
                    Id::from_u128(1),
                    Id::from_u128(2),
                );
                c
            })
            .collect();
        assert!(
            commands.iter().all(|c| c.output.is_some()),
            "fixture bounds"
        );
        let submissions: Vec<ttx_model::Submission> = (1..=3)
            .map(|i| ttx_model::Submission {
                id: Id::from_u128(100 + u128::from(i)),
                at: commands[0].start,
                unix_ns: i,
                text: Some("held".into()),
                principal: None,
            })
            .collect();
        let rendered = |commands: &[Command], submissions: &[ttx_model::Submission]| Derived {
            commands: commands.to_vec(),
            submissions: submissions.to_vec(),
            ..Default::default()
        };
        // Commands, submissions, containers and output bounds the index holds.
        let held = |idx: &Index| -> [i64; 4] {
            idx.conn
                .query_row(
                    "SELECT (SELECT count(*) FROM commands WHERE terminal = 'a'),
                            (SELECT count(*) FROM submissions WHERE terminal = 'a'),
                            (SELECT count(*) FROM execution_containers),
                            (SELECT count(*) FROM command_output_bounds)",
                    [],
                    |row| Ok([row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?]),
                )
                .unwrap()
        };
        idx.replace_live(
            "a",
            "live",
            &rendered(&commands, &submissions),
            None,
            0,
            false,
        )
        .unwrap();
        assert_eq!(held(&idx), [6, 3, 6, 6], "fixture rows");
        let head = idx.command_changes(None, None, 1).unwrap().cursor;
        let changes = |idx: &mut Index| -> Vec<(Id, bool)> {
            idx.command_changes(Some(head), None, 100)
                .unwrap()
                .changes
                .into_iter()
                .map(|c| (c.command, c.removed))
                .collect()
        };

        let first = idx
            .replace_live(
                "a",
                "replay",
                &rendered(&commands[..2], &submissions[..1]),
                None,
                0,
                true,
            )
            .unwrap();
        assert_eq!(
            held(&idx),
            [6, 3, 6, 6],
            "the first slice removed rows it had not reached"
        );
        assert_eq!(
            changes(&mut idx),
            [],
            "the first slice journalled unchanged rows"
        );
        let next = idx
            .replace_live(
                "a",
                "replay",
                &rendered(&commands[..4], &submissions[..2]),
                Some(&first),
                0,
                true,
            )
            .unwrap();
        assert_eq!(
            held(&idx),
            [6, 3, 6, 6],
            "a later slice removed rows it had not reached"
        );
        assert_eq!(
            changes(&mut idx),
            [],
            "a later slice journalled unchanged rows"
        );

        // A slice whose tail repeats a committed command or submission is refused, as a
        // live tail's is, and changes nothing.
        let mut repeated = commands[..4].to_vec();
        repeated.push(commands[0].clone());
        assert!(matches!(
            idx.replace_live(
                "a",
                "replay",
                &rendered(&repeated, &submissions[..2]),
                Some(&next),
                0,
                true
            ),
            Err(Error::CommandIdHeld)
        ));
        let mut repeated = submissions[..2].to_vec();
        repeated.push(submissions[0].clone());
        assert!(matches!(
            idx.replace_live(
                "a",
                "replay",
                &rendered(&commands[..4], &repeated),
                Some(&next),
                0,
                true
            ),
            Err(Error::Sqlite(_))
        ));
        assert_eq!(held(&idx), [6, 3, 6, 6], "a refused slice changed rows");

        // A replay that starts over, as after a restart, leaves the earlier one's rows.
        let restarted = idx
            .replace_live(
                "a",
                "replay",
                &rendered(&commands[..3], &submissions[..1]),
                None,
                0,
                true,
            )
            .unwrap();
        assert_eq!(
            (held(&idx), changes(&mut idx)),
            ([6, 3, 6, 6], vec![]),
            "a replay that started over removed or journalled rows"
        );

        let mut last = commands[..5].to_vec();
        last[4].text = Some("changed".into());
        let finished = idx
            .replace_live(
                "a",
                "replay",
                &rendered(&last, &submissions[..2]),
                Some(&restarted),
                0,
                false,
            )
            .unwrap();
        assert_eq!(
            held(&idx),
            [5, 2, 5, 5],
            "the last call kept rows the recording no longer holds"
        );
        assert_eq!(
            changes(&mut idx),
            [(commands[4].id, false), (commands[5].id, true)],
            "the replay journalled other than what its rendering changed"
        );

        // Once finished, later tails are a live terminal's again, burst slices included,
        // and compare only their own rows. Not observable in rows: only in their cost.
        assert!(!finished.replaying, "a finished replay goes on");
        let burst = idx
            .replace_live(
                "a",
                "live",
                &rendered(&last, &submissions[..2]),
                Some(&finished),
                0,
                true,
            )
            .unwrap();
        assert!(!burst.replaying, "a live terminal's burst became a replay");
    }

    /// A scrub moves the writer's temp storage to a file for its VACUUM and back, which
    /// drops the temp tables a write compares through. The writer still indexes commands,
    /// journals their changes and takes a command line from a removed execution afterwards,
    /// also after a rebuild that failed.
    #[test]
    fn a_scrub_leaves_the_writer_able_to_index_and_journal_commands() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let mut idx = Index::open(&path).unwrap();
        replace(&mut idx, "a", vec![command(1, 10, "before")]);

        // A rebuild that fails, as when another writer holds the lock, makes them again too.
        let other = Connection::open(&path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        idx.conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        assert!(
            idx.vacuum_in_a_file().is_err(),
            "the rebuild ran past a held write lock"
        );
        other.execute_batch("ROLLBACK").unwrap();
        replace(&mut idx, "a", vec![command(1, 10, "before")]);

        // Without room for the rebuild, a scrub is refused.
        assert!(matches!(
            crate::scrub_space(&idx.conn, 0),
            Err(Error::ScrubSpace { .. })
        ));

        idx.scrub().unwrap();
        let temp_store: i64 = idx
            .conn
            .pragma_query_value(None, "temp_store", |row| row.get(0))
            .unwrap();
        assert_eq!(temp_store, 2, "the writer's temp data left memory");
        let head = idx.command_changes(None, None, 1).unwrap().cursor;
        replace(&mut idx, "a", vec![command(2, 20, "after")]);
        let changes: Vec<(Id, bool)> = idx
            .command_changes(Some(head), None, 10)
            .unwrap()
            .changes
            .into_iter()
            .map(|c| (c.command, c.removed))
            .collect();
        assert_eq!(
            changes,
            [(Id::from_u128(1), true), (Id::from_u128(2), false)],
            "a write after a scrub journalled other than its change"
        );
        let lines: Vec<String> = idx
            .conn
            .prepare("SELECT text FROM command_lines")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(lines, ["after"], "a removed execution's line stayed");
    }
}
