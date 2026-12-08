-- The index as schema 9 made it (lib.rs and journal.rs at 606e145), verbatim: what the
-- test of carrying version 9 over starts from. Not used outside tests.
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
END;
PRAGMA user_version = 9;
