//! The search index: rendered text chunks, content-hashed, with every place
//! each was seen. SQLite with FTS5 in WAL mode; derived and rebuildable
//! from the evidence segments (DISCOVERY decision 12, DELIVERABLES storage).
//!
//! Identical text seen twice is one chunk with two references, which is how
//! "two commands printed the same output" is a fact rather than a search.

use std::path::Path;

use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("index database")]
    Sqlite(#[from] rusqlite::Error),
}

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
    last_unix_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS chunk_refs_chunk ON chunk_refs(chunk);
CREATE INDEX IF NOT EXISTS chunk_refs_terminal ON chunk_refs(terminal);
CREATE TABLE IF NOT EXISTS ingested (
    terminal TEXT PRIMARY KEY,
    source TEXT NOT NULL
);
";

/// Where and when a chunk was seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub terminal: String,
    /// What the renderer called it: committed, alternate-screen, screen.
    pub kind: String,
    pub first_unix_ns: u64,
    pub last_unix_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub seen: Seen,
    /// The matching chunk with the match marked `[...]`.
    pub snippet: String,
    pub hash: [u8; 32],
}

pub struct Index {
    conn: Connection,
}

impl Index {
    pub fn open(path: &Path) -> Result<Index, Error> {
        let conn = Connection::open(path)?;
        // Two indexers at once wait for each other instead of failing.
        conn.busy_timeout(Duration::from_secs(30))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Index { conn })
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

    /// Replace everything recorded for `terminal` with `chunks`, atomically.
    /// Chunks no reference points to any more stay until [`Index::vacuum`].
    pub fn replace(
        &mut self,
        terminal: &str,
        source: &str,
        chunks: &[(Seen, String)],
    ) -> Result<(), Error> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM chunk_refs WHERE terminal = ?1", [terminal])?;
        for (seen, text) in chunks {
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
            tx.execute(
                "INSERT INTO chunk_refs(chunk, terminal, kind, first_unix_ns, last_unix_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    id,
                    seen.terminal,
                    seen.kind,
                    i64::try_from(seen.first_unix_ns).unwrap_or(i64::MAX),
                    i64::try_from(seen.last_unix_ns).unwrap_or(i64::MAX)
                ],
            )?;
        }
        tx.execute(
            "INSERT INTO ingested(terminal, source) VALUES (?1, ?2)
             ON CONFLICT(terminal) DO UPDATE SET source = excluded.source",
            [terminal, source],
        )?;
        Ok(tx.commit()?)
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

    /// Full-text search (FTS5 query syntax), newest sighting first.
    pub fn search(&self, query: &str, limit: usize) -> Result<Vec<Hit>, Error> {
        let mut stmt = self.conn.prepare(
            "SELECT r.terminal, r.kind, r.first_unix_ns, r.last_unix_ns,
                    snippet(text_fts, 0, '[', ']', '…', 16), c.hash
             FROM text_fts
             JOIN text_chunks c ON c.id = text_fts.rowid
             JOIN chunk_refs r ON r.chunk = c.id
             WHERE text_fts MATCH ?1
             ORDER BY r.last_unix_ns DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![query, i64::try_from(limit).unwrap_or(i64::MAX)],
            |r| {
                let hash: Vec<u8> = r.get(5)?;
                Ok(Hit {
                    seen: Seen {
                        terminal: r.get(0)?,
                        kind: r.get(1)?,
                        first_unix_ns: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                        last_unix_ns: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0),
                    },
                    snippet: r.get(4)?,
                    hash: hash.try_into().unwrap_or([0; 32]),
                })
            },
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(terminal: &str, t: u64) -> Seen {
        Seen {
            terminal: terminal.into(),
            kind: "committed".into(),
            first_unix_ns: t,
            last_unix_ns: t + 1,
        }
    }

    #[test]
    fn identical_text_is_one_chunk_seen_twice_and_searchable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        let text = "error: linker `cc` not found".to_owned();
        idx.replace("a", "s1", &[(seen("a", 10), text.clone())])
            .expect("a");
        idx.replace("b", "s1", &[(seen("b", 20), text.clone())])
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
    fn replacing_a_terminal_drops_its_old_refs_and_vacuum_their_chunks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut idx = Index::open(&dir.path().join("i.sqlite")).expect("open");
        idx.replace("a", "s1", &[(seen("a", 1), "old words".into())])
            .expect("first");
        assert_eq!(idx.ingested("a").expect("ingested").as_deref(), Some("s1"));
        idx.replace("a", "s2", &[(seen("a", 2), "new words".into())])
            .expect("second");
        assert!(idx.search("old", 10).expect("search").is_empty());
        assert_eq!(idx.search("new", 10).expect("search").len(), 1);
        idx.vacuum().expect("vacuum");
        assert!(idx.search("old", 10).expect("search").is_empty());
        assert_eq!(idx.ingested("a").expect("ingested").as_deref(), Some("s2"));
    }
}
