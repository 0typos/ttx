-- The index as schema 11 made it (lib.rs and journal.rs at 97c7f39), verbatim: what the
-- tests of carrying version 11 over and back start from. Not used outside tests.
CREATE TABLE IF NOT EXISTS text_store (
    id INTEGER PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE,
    len INTEGER NOT NULL,
    z BLOB NOT NULL
);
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
    END;
PRAGMA user_version = 11;
