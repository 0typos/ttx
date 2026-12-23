//! Carrying an index of schema 9, 10 or 11 over to blocks of commands, and back to 11: the
//! rows of versions 9 to 11, each proved to read back before the table it was in is dropped.

use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::block_store::{self, cut, has, insert, open, terminal};
use super::blocks::{self, Head, IdBytes, Row};
use super::text_store::Packer;
use super::{Error, SCHEMA_VERSION};

/// Versions 10 and 11 held one row a command, and a view of it with its texts.
const COMMANDS_11: &str = "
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
";

/// What was made of version 11's commands once their rows were in.
const AFTER_COMMANDS_11: &str = "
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
";

/// Version 9's two tables set aside under other names, before the schema makes the new.
pub(super) const SET_ASIDE_9: &str = "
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

/// Fill version 11's tables from the set-aside version 9 ones, prove every row came
/// over, and only then drop the old. An error leaves the transaction to be undone.
pub(super) fn rows_9(tx: &Transaction<'_>) -> Result<(), Error> {
    tx.execute_batch(COMMANDS_11)?;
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

/// The columns of a row of `executions`, in the table's order.
const COLUMNS_11: &str = "id, place, start_segment, start_offset, start_byte, start_ns, end_ns,
    line, exit, dir, method, submission, rule_version, principal, pid, ppid, stdio, cid,
    output_bytes";

/// Read a row of [`COLUMNS_11`]. An id of another length than 16 bytes is an error.
fn row_11(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        id: row.get(0)?,
        segment: row.get(2)?,
        offset: row.get(3)?,
        byte: row.get(4)?,
        start: row.get(5)?,
        end: row.get(6)?,
        line: row.get(7)?,
        exit: row.get(8)?,
        dir: row.get(9)?,
        method: row.get(10)?,
        submission: row.get(11)?,
        rule: row.get(12)?,
        principal: row.get(13)?,
        pid: row.get(14)?,
        ppid: row.get(15)?,
        stdio: row.get(16)?,
        cid: row.get(17)?,
        output: row.get(18)?,
    })
}

/// Put version 11's commands, `from` an index of that version or carried to it, in blocks.
/// Every block is read back and compared with its rows before the table is dropped. An
/// error leaves the transaction to be undone.
pub(super) fn commands(tx: &Transaction<'_>, from: i64) -> Result<(), Error> {
    // A block's facts come in the order of blocks, and are kept in the order of facts.
    tx.execute_batch(
        "CREATE INDEX IF NOT EXISTS executions_place ON executions(place, start_ns);
         CREATE TEMP TABLE gathered(kind INTEGER, value, block INTEGER);",
    )?;
    let mut same = 0;
    {
        let mut read = tx.prepare(&format!(
            "SELECT {COLUMNS_11} FROM executions INDEXED BY executions_place
             ORDER BY place, start_ns, id"
        ))?;
        let mut rows = read.query([])?;
        let mut packer = Packer::new()?;
        let mut place = 0;
        let mut held = Vec::new();
        while let Some(row) = rows.next()? {
            let of = row.get(1)?;
            if of != place {
                same += write_place(tx, &mut packer, place, &held)?;
                held.clear();
                place = of;
            }
            held.push(row_11(row)?);
        }
        same += write_place(tx, &mut packer, place, &held)?;
    }
    let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0));
    let old = count("SELECT count(*) FROM executions NOT INDEXED")?;
    let new = count("SELECT coalesce(sum(n), 0) FROM command_blocks")?;
    if old != new || old != same {
        return Err(Error::CarryOver {
            from,
            what: "commands",
            old,
            new,
            same,
        });
    }
    tx.execute_batch(
        "INSERT INTO block_has SELECT kind, value, block FROM temp.gathered ORDER BY 1, 2, 3;
         DROP TABLE temp.gathered;
         DROP VIEW commands;
         DROP TABLE executions;",
    )?;
    Ok(())
}

/// Write one recording's commands as blocks, and return how many read back the same.
fn write_place(
    tx: &Transaction<'_>,
    packer: &mut Packer,
    place: i64,
    rows: &[Row],
) -> Result<i64, Error> {
    let of = terminal(tx, place)?;
    let mut gather = tx.prepare_cached("INSERT INTO temp.gathered VALUES (?1, ?2, ?3)")?;
    let mut same = 0;
    for rows in cut(rows, true) {
        let packed = blocks::pack(packer, of, rows)?;
        let id = insert(tx, place, rows, &packed)?;
        for (kind, value) in has(rows, of) {
            gather.execute(params![kind, value, id])?;
        }
        let head = Head {
            id,
            place,
            last: rows[rows.len() - 1].start,
            n: packed.n,
        };
        if open(tx, head, of)?.rows()? == rows {
            same += packed.n;
        }
    }
    Ok(same)
}

/// Take an index of version 12 back to 11, for the release that reads that. The writer
/// must not be running. Every command is compared with its row before the blocks go, and
/// an error leaves version 12 as it was. The file keeps its size.
#[doc(hidden)]
pub fn down_to_11(conn: &mut Connection) -> Result<(), Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found != SCHEMA_VERSION {
        return Err(Error::NotVersion12 { found });
    }
    tx.execute_batch(COMMANDS_11)?;
    let (mut old, mut same) = (0, 0);
    {
        let mut write = tx.prepare(&format!(
            "INSERT INTO executions({COLUMNS_11})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?19)"
        ))?;
        let mut back = tx.prepare(&format!(
            "SELECT {COLUMNS_11} FROM executions WHERE id = ?1"
        ))?;
        block_store::each(&tx, |block| {
            for row in block.rows()? {
                old += 1;
                write.execute(params![
                    row.id.as_slice(),
                    block.place,
                    row.segment.as_slice(),
                    row.offset,
                    row.byte,
                    row.start,
                    row.end,
                    row.line,
                    row.exit,
                    row.dir,
                    row.method,
                    row.submission.as_ref().map(IdBytes::as_slice),
                    row.rule,
                    row.principal,
                    row.pid,
                    row.ppid,
                    row.stdio,
                    row.cid,
                    row.output,
                ])?;
                if back.query_row([row.id.as_slice()], row_11)? == row {
                    same += 1;
                }
            }
            Ok(())
        })?;
    }
    let new = tx.query_row("SELECT count(*) FROM executions", [], |row| row.get(0))?;
    if old != new || old != same {
        return Err(Error::CarryOver {
            from: found,
            what: "commands",
            old,
            new,
            same,
        });
    }
    tx.execute_batch(
        "DROP TABLE command_blocks;
         DROP TABLE block_has;
         DROP INDEX places_terminal;",
    )?;
    tx.execute_batch(AFTER_COMMANDS_11)?;
    tx.pragma_update(None, "user_version", 11)?;
    Ok(tx.commit()?)
}

/// For tests: the index's commands from here on are what `sql` inserts into version 11's
/// `executions`, in blocks.
#[cfg(test)]
pub(super) fn fill(conn: &Connection, sql: &str) {
    let tx = conn.unchecked_transaction().unwrap();
    tx.execute_batch("DELETE FROM command_blocks; DELETE FROM block_has;")
        .unwrap();
    tx.execute_batch(COMMANDS_11).unwrap();
    tx.execute_batch(sql).unwrap();
    commands(&tx, 11).unwrap();
    tx.commit().unwrap();
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use rusqlite::types::Value;
    use ttx_id::Id;
    use ttx_model::{Coord, command_id};

    use super::*;
    use crate::{Index, text_store};

    /// A version 11 index of three recordings and 3,000 commands in most shapes a row had:
    /// ids the model derives and others, ends and texts missing, launches at one instant, a
    /// recording that was never marked taken in, and what is held beside commands.
    fn version_11(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        text_store::register(&conn).unwrap();
        conn.execute_batch(include_str!("v11.sql")).unwrap();
        let terminal = "01890a5d-ac96-774b-bcce-b302099a8057";
        conn.execute_batch(&format!(
            "BEGIN;
             INSERT INTO places VALUES (3, 'terminals/{terminal}'), (5, 'runs/1000/x'), (6, 'c');
             INSERT INTO command_lines(id, text) VALUES (2, 'make'), (9, ''), (10, 'git status');
             INSERT INTO dirs(id, path) VALUES (4, '/srv');
             INSERT INTO stdios(id, stdio) VALUES (7, 'stdout: pipe');
             INSERT INTO ingested VALUES ('terminals/{terminal}', 's1'), ('runs/1000/x', 's2');"
        ))
        .unwrap();
        let of = Id::parse_canonical(terminal).unwrap();
        for n in 0..3000_i64 {
            let place = [3, 5, 6][usize::try_from(n % 3).unwrap()];
            let start = Coord {
                segment: Id::from_u128(5),
                offset: n.unsigned_abs(),
                byte: 1,
            };
            let start_ns = 1_700_000_000_000_000_000 + n / 40 * 90_000_000_000;
            let id = match place {
                3 => command_id(of, start, start_ns.unsigned_abs()),
                _ => Id::from_u128(n.unsigned_abs().into()),
            };
            conn.execute(
                "INSERT INTO executions VALUES (?1, ?2, ?3, ?4, 1, ?5,
                    CASE WHEN ?4 % 4 THEN ?5 + ?4 END,
                    CASE ?4 % 4 WHEN 0 THEN 2 WHEN 1 THEN 9 WHEN 2 THEN 10 END,
                    CASE ?4 % 5 WHEN 0 THEN 0 WHEN 1 THEN 1 WHEN 2 THEN -7 END,
                    CASE WHEN ?4 % 3 THEN 4 END,
                    CASE WHEN ?4 % 2 THEN 'osc133' ELSE 'kernel-argv' END,
                    CASE WHEN ?4 % 6 = 0 THEN ?3 END, 8 - ?4 % 2,
                    CASE WHEN ?4 % 7 = 0 THEN 'uid 1000' WHEN ?4 % 7 = 1 THEN '' END,
                    CASE WHEN ?4 % 8 THEN ?4 END, ?4 % 9,
                    CASE WHEN ?4 % 10 = 0 THEN 7 END, ?4 * 1000003, ?4 % 11)",
                params![
                    id.to_bytes().as_slice(),
                    place,
                    start.segment.to_bytes().as_slice(),
                    n,
                    start_ns
                ],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO command_output_bounds
                SELECT id, start_segment, start_offset, 1, start_segment, start_offset + 1, 0,
                       id, id FROM executions WHERE start_offset % 13 = 0;
             INSERT INTO execution_containers
                SELECT id, 'podman:1' FROM executions WHERE start_offset % 17 = 0;
             INSERT INTO submissions
                SELECT id, 'c', start_segment, start_offset, start_ns, 'typed' FROM executions
                WHERE start_offset % 500 = 0;
             UPDATE command_journal SET dirty = 0;
             COMMIT;",
        )
        .unwrap();
        conn
    }

    /// Every row of what the carry reshapes or must leave alone.
    fn rows(conn: &Connection) -> Vec<Vec<Value>> {
        let mut all = Vec::new();
        for sql in [
            "SELECT * FROM executions ORDER BY id",
            "SELECT * FROM commands ORDER BY id",
            "SELECT * FROM command_output_bounds ORDER BY id",
            "SELECT * FROM execution_containers ORDER BY id",
            "SELECT * FROM submissions ORDER BY id",
            "SELECT * FROM ingested ORDER BY terminal",
            "SELECT * FROM command_lines ORDER BY id",
            "SELECT * FROM sqlite_sequence ORDER BY name",
            "SELECT * FROM command_journal",
        ] {
            let mut read = conn.prepare(sql).unwrap();
            let width = read.column_count();
            let found = read
                .query_map([], |row| (0..width).map(|at| row.get(at)).collect())
                .unwrap()
                .collect::<Result<Vec<Vec<Value>>, _>>()
                .unwrap();
            assert!(!found.is_empty(), "the fixture has no row for: {sql}");
            all.extend(found);
        }
        all
    }

    /// What the database is made of, spaces in its statements aside.
    fn schema(conn: &Connection) -> Vec<String> {
        conn.prepare("SELECT type || ' ' || name || ' ' || coalesce(sql, '') FROM sqlite_schema")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|sql| {
                sql.unwrap()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// The release before reads the index again after `down_to_11`: every row, number and
    /// statement is as it was, and carrying it over once more loses nothing either.
    #[test]
    fn a_version_11_index_goes_to_blocks_and_back_without_a_changed_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let v11 = version_11(&path);
        let (rows_before, schema_before) = (rows(&v11), schema(&v11));
        drop(v11);

        for round in 0..2 {
            let index = Index::open(&path).unwrap();
            index.check().unwrap();
            let listed = index.commands(10_000).unwrap();
            assert_eq!(listed.len(), 3000);
            assert_eq!(listed.iter().filter(|c| c.container.is_some()).count(), 177);
            let old: i64 = index
                .conn
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name IN ('executions', 'commands')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(old, 0, "the old table stayed");
            let owed: bool = index
                .conn
                .query_row("SELECT owed > completed FROM scrub_state", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert!(!owed, "the old table's pages are still in the file");
            drop(index);

            let mut back = Connection::open(&path).unwrap();
            text_store::register(&back).unwrap();
            down_to_11(&mut back).unwrap();
            assert!(rows(&back) == rows_before, "round {round}: a row changed");
            assert_eq!(schema(&back), schema_before, "round {round}");
            assert!(matches!(
                down_to_11(&mut back),
                Err(Error::NotVersion12 { found: 11 })
            ));
        }
    }

    /// A carry that fails or is cut off leaves version 11 whole, and the next one is made
    /// from it.
    #[test]
    fn a_carry_that_does_not_finish_leaves_version_11() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let v11 = version_11(&path);

        // A row no block can hold: its id is not 16 bytes.
        v11.execute(
            "INSERT INTO executions(id, place, start_segment, start_offset, start_byte, start_ns,
                                    method, rule_version)
             VALUES (x'01', 3, zeroblob(16), 0, 0, 7, 'osc133', 8)",
            [],
        )
        .unwrap();
        let (rows_before, schema_before) = (rows(&v11), schema(&v11));
        assert!(Index::open(&path).is_err());
        assert!(rows(&v11) == rows_before, "a refused carry changed a row");
        assert_eq!(schema(&v11), schema_before);
        let version: i64 = v11
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 11);

        v11.execute("DELETE FROM executions WHERE id = x'01'", [])
            .unwrap();
        drop(v11);
        assert_eq!(
            Index::open(&path).unwrap().commands(5000).unwrap().len(),
            3000
        );
    }
}
