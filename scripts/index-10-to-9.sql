-- Make index schema 9 again from schema 10 (POSITIONS P85): every execution back as a
-- row of `commands`, every reference back under its recording's key and its row number.
-- For going back to a ttx older than schema 10. Stop ttxd first (its indexer writes the
-- file), then, as root:
--     sqlite3 /var/lib/ttx/index/index.sqlite < scripts/index-10-to-9.sql
-- and start the older ttxd. Tested by ttx-index's
-- `a_version_9_index_is_carried_over_and_back_without_a_changed_row`.
-- Stop at the first error: without this the shell goes on to the drops.
.bail on
PRAGMA secure_delete = ON;
BEGIN IMMEDIATE;
CREATE TABLE commands_v9 (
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
INSERT INTO commands_v9
    SELECT id, terminal, start_segment, start_offset, start_byte, start_ns, end_ns, text, exit,
           cwd, method, submission, rule_version, principal, pid, ppid, stdio, cid, output_bytes
    FROM commands;
CREATE TABLE chunk_refs_v9 (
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
INSERT INTO chunk_refs_v9(rowid, chunk, terminal, kind, first_unix_ns, last_unix_ns,
                          from_segment, from_offset, range_start, range_end)
    SELECT r.id, r.chunk, p.key, r.kind, r.first_unix_ns, r.last_unix_ns,
           r.from_segment, r.from_offset, r.range_start, r.range_end
    FROM chunk_refs r JOIN places p ON p.id = r.place ORDER BY r.id;
DROP VIEW commands;
DROP TABLE executions;
-- Schema 9 cannot carry container labels or remove them with their commands.
DROP TABLE IF EXISTS execution_containers;
DROP TABLE chunk_refs;
DROP TABLE command_lines;
DROP TABLE dirs;
DROP TABLE stdios;
DROP TABLE places;
ALTER TABLE commands_v9 RENAME TO commands;
ALTER TABLE chunk_refs_v9 RENAME TO chunk_refs;
CREATE INDEX chunk_refs_chunk ON chunk_refs(chunk);
CREATE INDEX chunk_refs_terminal ON chunk_refs(terminal);
CREATE INDEX commands_terminal ON commands(terminal, start_ns);
CREATE INDEX commands_start ON commands(start_ns, id);
CREATE TRIGGER clear_command_bounds_on_delete AFTER DELETE ON commands
BEGIN
    DELETE FROM command_output_bounds WHERE id = OLD.id;
END;
CREATE TRIGGER clear_command_bounds_on_insert AFTER INSERT ON commands
BEGIN
    DELETE FROM command_output_bounds WHERE id = NEW.id;
END;
CREATE TRIGGER journal_dirty_insert AFTER INSERT ON commands
BEGIN
    UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
END;
CREATE TRIGGER journal_dirty_delete AFTER DELETE ON commands
BEGIN
    UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
END;
CREATE TRIGGER journal_dirty_update AFTER UPDATE ON commands
BEGIN
    UPDATE command_journal SET dirty = 1 WHERE dirty = 0;
END;
PRAGMA user_version = 9;
COMMIT;
