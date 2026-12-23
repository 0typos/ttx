//! How the index holds a chunk's text (schema 11): zstd, or the bytes themselves where
//! zstd would not make them smaller, read through the `text_chunks` view that FTS5 and
//! every query read as they read the plain table before.

use std::io;

use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, ErrorCode, Transaction, params};
use zstd::bulk::Compressor;
use zstd::zstd_safe::CParameter;

use super::Error;

/// The zstd level of a stored chunk: about 5.3 times smaller on the test host's text.
const LEVEL: i32 = 3;

/// The SQL function the `text_chunks` view reads a stored chunk's text with.
const UNZIP: &str = "ttx_unzip";

/// Compresses the chunks of one write.
pub(super) struct Packer(Compressor<'static>);

impl Packer {
    /// A compressor whose frames carry a checksum, so damage reads as an error and never
    /// as other text.
    pub(super) fn new() -> Result<Self, Error> {
        let mut zstd = Compressor::new(LEVEL).map_err(Error::Compress)?;
        zstd.set_parameter(CParameter::ChecksumFlag(true))
            .map_err(Error::Compress)?;
        Ok(Self(zstd))
    }

    /// The zstd frame of `bytes`, whether or not it is smaller.
    pub(super) fn frame(&mut self, bytes: &[u8]) -> Result<Vec<u8>, Error> {
        self.0.compress(bytes).map_err(Error::Compress)
    }

    /// What a row holds for `text`: its zstd frame, or the bytes themselves where the
    /// frame would not be smaller. A row is raw exactly when it is as long as its text.
    pub(super) fn pack(&mut self, text: &str) -> Result<Vec<u8>, Error> {
        let bytes = text.as_bytes();
        let frame = self.frame(bytes)?;
        Ok(if frame.len() < bytes.len() {
            frame
        } else {
            bytes.to_vec()
        })
    }
}

/// The text a row holds, `len` bytes long.
pub(super) fn unpack(z: &[u8], len: usize) -> io::Result<String> {
    let bytes = if z.len() == len {
        z.to_vec()
    } else {
        zstd::bulk::decompress(z, len)?
    };
    if bytes.len() != len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("stored text is {} bytes, not {len}", bytes.len()),
        ));
    }
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Make `ttx_unzip(z, len)` known to a connection: every connection that reads the
/// index's text needs it, as the `text_chunks` view calls it.
pub(super) fn register(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        UNZIP,
        2,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_INNOCUOUS,
        |ctx| {
            let z = ctx.get_raw(0).as_blob()?;
            let len = usize::try_from(ctx.get::<i64>(1)?).map_err(unreadable_error)?;
            unpack(z, len).map_err(unreadable_error)
        },
    )
}

/// The error `ttx_unzip` gives for a row that does not read back, named so that
/// [`unreadable`] can tell it from any other failure of the statement that read it.
fn unreadable_error(e: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::UserFunctionError(format!("{UNZIP}: {e}").into())
}

/// Whether a statement failed because a stored chunk no longer reads back.
pub(super) fn unreadable(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(failure, Some(message))
        if failure.code == ErrorCode::Unknown && message.starts_with(UNZIP))
}

/// Version 10's plain text into version 11's store, before the schema makes the view in
/// the plain table's place. Every row reads back the same before the plain table goes,
/// and a row that does not leaves version 10 as it was.
pub(super) fn carry(tx: &Transaction<'_>, from: i64) -> Result<(), Error> {
    tx.execute_batch(super::TEXT_STORE)?;
    {
        let mut packer = Packer::new()?;
        let mut read = tx.prepare("SELECT id, hash, text FROM text_chunks")?;
        let mut write =
            tx.prepare("INSERT INTO text_store(id, hash, len, z) VALUES (?1, ?2, ?3, ?4)")?;
        let mut rows = read.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let hash = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
            let text = row.get_ref(2)?.as_str().map_err(rusqlite::Error::from)?;
            let len = i64::try_from(text.len()).unwrap_or(i64::MAX);
            write.execute(params![id, hash, len, packer.pack(text)?])?;
        }
    }
    let count = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0));
    let old = count("SELECT count(*) FROM text_chunks")?;
    let new = count("SELECT count(*) FROM text_store")?;
    let same = count(&format!(
        "SELECT count(*) FROM text_chunks c JOIN text_store s ON s.id = c.id
         WHERE s.hash = c.hash AND {UNZIP}(s.z, s.len) = c.text"
    ))?;
    if old != new || old != same {
        return Err(Error::CarryOver {
            from,
            what: "text chunks",
            old,
            new,
            same,
        });
    }

    // A table naming the plain table's rows names the store's in its place, under the same
    // ids. This is SQLite's own procedure for changing a foreign key on a table with rows:
    // the rows stay as they are and the schema is read again.
    let schema: i64 = tx.pragma_query_value(None, "schema_version", |row| row.get(0))?;
    tx.pragma_update(None, "writable_schema", "ON")?;
    tx.execute(
        "UPDATE sqlite_schema
         SET sql = replace(sql, 'REFERENCES text_chunks(id)', 'REFERENCES text_store(id)')
         WHERE type = 'table' AND instr(sql, 'REFERENCES text_chunks(id)')",
        [],
    )?;
    tx.pragma_update(None, "schema_version", schema + 1)?;
    tx.pragma_update(None, "writable_schema", "OFF")?;
    tx.execute_batch("DROP TABLE text_chunks")?;
    Ok(())
}

/// Remove every chunk whose text no longer reads back, with the references to it, and
/// return how many went. Their words stay in the FTS index until it is made again.
pub(super) fn drop_unreadable(tx: &Transaction<'_>) -> Result<usize, Error> {
    let mut unreadable = Vec::new();
    {
        let mut rows = tx.prepare("SELECT id, z, len FROM text_store")?;
        let mut rows = rows.query([])?;
        while let Some(row) = rows.next()? {
            let z = row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?;
            let readable =
                usize::try_from(row.get::<_, i64>(2)?).is_ok_and(|len| unpack(z, len).is_ok());
            if !readable {
                unreadable.push(row.get::<_, i64>(0)?);
            }
        }
    }
    for id in &unreadable {
        tx.execute("DELETE FROM chunk_refs WHERE chunk = ?1", [id])?;
        tx.execute("DELETE FROM text_store WHERE id = ?1", [id])?;
    }
    Ok(unreadable.len())
}

/// After the carry, every reference names a chunk the store holds.
pub(super) fn check_references(tx: &Transaction<'_>, from: i64) -> Result<(), Error> {
    let old = tx.query_row("SELECT count(*) FROM chunk_refs", [], |row| row.get(0))?;
    let lost: i64 = tx.query_row(
        "SELECT count(*) FROM pragma_foreign_key_check('chunk_refs')",
        [],
        |row| row.get(0),
    )?;
    if lost > 0 {
        return Err(Error::CarryOver {
            from,
            what: "text references",
            old,
            new: old,
            same: old - lost,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rusqlite::{Connection, OptionalExtension};

    use super::*;
    use crate::{Derived, Index, SCHEMA_VERSION, Seen};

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

    /// Text that compresses well, as most terminal output does.
    fn compressible(word: &str) -> String {
        format!("{word} /usr/lib/x86_64-linux-gnu/libexample.so.1\n").repeat(200)
    }

    /// A version 10 index as ttx made it, holding `texts` as chunks 1, 2, … of one
    /// recording, in WAL mode as the store's is.
    fn version_10(path: &Path, texts: &[&str]) {
        let v10 = Connection::open(path).unwrap();
        v10.pragma_update(None, "journal_mode", "WAL").unwrap();
        v10.execute_batch(include_str!("v10.sql")).unwrap();
        v10.execute_batch(
            "INSERT INTO places(id, key) VALUES (1, 'terminals/a'), (2, 'terminals/b');",
        )
        .unwrap();
        for (n, text) in texts.iter().enumerate() {
            let id = i64::try_from(n).unwrap() + 1;
            let hash = blake3::hash(text.as_bytes());
            v10.execute(
                "INSERT INTO text_chunks VALUES (?1, ?2, ?3)",
                params![id, hash.as_bytes().as_slice(), text],
            )
            .unwrap();
            v10.execute(
                "INSERT INTO chunk_refs(chunk, place, kind, first_unix_ns, last_unix_ns)
                 VALUES (?1, 1 + ?1 % 2, 'committed', ?1, ?1)",
                [id],
            )
            .unwrap();
        }
        v10.execute_batch(
            "INSERT INTO text_fts(rowid, text) SELECT id, text FROM text_chunks;
             INSERT INTO ingested VALUES ('terminals/a', 's1'), ('terminals/b', 's2');",
        )
        .unwrap();
    }

    fn rows(conn: &Connection, sql: &str) -> Vec<Vec<rusqlite::types::Value>> {
        let mut stmt = conn.prepare(sql).unwrap();
        let width = stmt.column_count();
        stmt.query_map([], |row| (0..width).map(|i| row.get(i)).collect())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Version 10 as it was: its number, its plain table, and the reference to it.
    fn assert_version_10(conn: &Connection, after: &str) {
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 10, "{after} changed the version");
        let kind: String = conn
            .query_row(
                "SELECT type FROM sqlite_schema WHERE name = 'text_chunks'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kind, "table", "{after} left text_chunks a {kind}");
        let refs: String = conn
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE name = 'chunk_refs'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            refs.contains("REFERENCES text_chunks(id)"),
            "{after} left chunk_refs naming another table: {refs}"
        );
    }

    fn fts_intact(conn: &Connection) -> bool {
        conn.execute(
            "INSERT INTO text_fts(text_fts, rank) VALUES ('integrity-check', 1)",
            [],
        )
        .is_ok()
    }

    #[test]
    fn stored_text_reads_back_byte_for_byte_and_damage_reads_as_an_error() {
        let mut packer = Packer::new().unwrap();
        let long = compressible("build");
        for text in ["", "é✓", "a\0b", long.as_str()] {
            let z = packer.pack(text).unwrap();
            assert_eq!(unpack(&z, text.len()).unwrap(), text, "{text:.12?} changed");
        }
        let frame = packer.pack(&long).unwrap();
        assert!(frame.len() * 10 < long.len(), "compressible text held raw");
        assert_eq!(
            packer.pack("é✓").unwrap(),
            "é✓".as_bytes(),
            "short text held as a frame"
        );
        let mut damaged = frame.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0x40;
        assert!(
            unpack(&damaged, long.len()).is_err(),
            "damaged text read back"
        );
        assert!(
            unpack(&frame, long.len() - 1).is_err(),
            "a wrong length read back"
        );
    }

    /// Every chunk keeps its number, hash and text, every reference its chunk, and the
    /// result is what a new index would have been.
    #[test]
    fn a_version_10_index_is_carried_to_11_without_a_changed_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let long = compressible("needle");
        version_10(&path, &["", "é✓ needle", "a\0b", &long, "other words"]);
        let v10 = Connection::open(&path).unwrap();
        let text_before = rows(&v10, "SELECT id, hash, text FROM text_chunks ORDER BY id");
        let refs_before = rows(&v10, "SELECT * FROM chunk_refs ORDER BY id");
        drop(v10);

        let mut index = Index::open(&path).unwrap();
        let version: i64 = index
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        assert_eq!(
            rows(
                &index.conn,
                "SELECT id, hash, text FROM text_chunks ORDER BY id"
            ),
            text_before,
            "a chunk changed"
        );
        assert_eq!(
            rows(&index.conn, "SELECT * FROM chunk_refs ORDER BY id"),
            refs_before,
            "a reference changed"
        );
        let held: (i64, i64) = index
            .conn
            .query_row(
                "SELECT len, length(z) FROM text_store WHERE id = 4",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(held.1 * 10 < held.0, "the long chunk is held as {held:?}");
        let free: i64 = index
            .conn
            .pragma_query_value(None, "freelist_count", |row| row.get(0))
            .unwrap();
        assert_eq!(free, 0, "the plain text's pages were not handed back");
        // Owed and run as a deletion's is, so one that cannot finish is run again after the
        // indexer's next pass (`scrub_pending`).
        let scrubs: (i64, i64) = index
            .conn
            .query_row("SELECT owed, completed FROM scrub_state", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(scrubs, (1, 1), "the carry's rebuild was not owed and run");
        assert!(
            fts_intact(&index.conn),
            "the FTS index disagrees with its text"
        );
        assert_eq!(index.search("needle", 10).unwrap().len(), 2);

        let fresh = Index::open(&dir.path().join("fresh.sqlite")).unwrap();
        let schema = "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name";
        assert_eq!(
            rows(&index.conn, schema),
            rows(&fresh.conn, schema),
            "a carried index differs from a new one"
        );

        // Taking a recording's text out reads it back through the view.
        assert_eq!(index.search("other", 10).unwrap().len(), 1);
        assert!(index.forget("terminals/b").unwrap());
        assert!(
            fts_intact(&index.conn),
            "the FTS index disagrees after a deletion"
        );
        assert!(index.search("other", 10).unwrap().is_empty());
        assert_eq!(index.search("needle", 10).unwrap().len(), 2);
    }

    /// A reader that comes while the carry is under way is told the index is an older one,
    /// an interrupted carry leaves it that, and the reader that comes after searches it.
    #[test]
    fn a_reader_during_the_carry_is_told_and_one_after_it_searches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        version_10(&path, &["needle one", "other", "needle two"]);
        let told = |when: &str| {
            let refused = Index::open_read(&path).err();
            assert!(
                matches!(refused, Some(Error::OlderSchema { found: 10, .. })),
                "{when}: {refused:?}"
            );
        };

        let mut carrying = Connection::open(&path).unwrap();
        register(&carrying).unwrap();
        let tx = carrying
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        carry(&tx, 10).unwrap();
        tx.execute_batch(crate::SCHEMA).unwrap();
        told("during the carry");
        drop(tx);
        drop(carrying);
        let left = Connection::open(&path).unwrap();
        assert_version_10(&left, "an interrupted carry");
        drop(left);
        told("after an interrupted carry");

        drop(Index::open(&path).unwrap());
        let reader = Index::open_read(&path).unwrap();
        let stored = reader
            .conn
            .query_row(
                "SELECT 1 FROM sqlite_schema WHERE name = 'text_store'",
                [],
                |_| Ok(()),
            )
            .optional()
            .unwrap();
        assert!(stored.is_some(), "the index was not carried over");
        for query in ["needle", "needl*"] {
            assert_eq!(reader.search(query, 10).unwrap().len(), 2, "{query} after");
        }
    }

    /// A reference to text the index does not hold is refused, and version 10 is left as
    /// it was, its rows and all, for the release that reads it.
    #[test]
    fn a_carry_refuses_a_reference_to_missing_text_and_leaves_version_10() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        version_10(&path, &["needle", "other"]);
        let v10 = Connection::open(&path).unwrap();
        v10.execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO chunk_refs(chunk, place, kind, first_unix_ns, last_unix_ns)
             VALUES (99, 1, 'committed', 9, 9);",
        )
        .unwrap();
        let everything = "SELECT (SELECT group_concat(id || ':' || text) FROM text_chunks),
                                 (SELECT group_concat(chunk) FROM chunk_refs)";
        let before = rows(&v10, everything);
        drop(v10);

        let refused = Index::open(&path).err();
        assert!(
            matches!(
                refused,
                Some(Error::CarryOver {
                    from: 10,
                    what: "text references",
                    ..
                })
            ),
            "the carry was not refused: {refused:?}"
        );
        let v10 = Connection::open(&path).unwrap();
        assert_version_10(&v10, "a refused carry");
        assert_eq!(
            rows(&v10, everything),
            before,
            "a refused carry changed rows"
        );
    }

    /// A search decompresses only the chunks it shows: none to size a page, and none
    /// past the page. It needs no trust in the schema to call the view's function.
    #[test]
    fn a_search_reads_only_the_text_it_shows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).unwrap();
        let derived = Derived {
            chunks: (0..200)
                .map(|n| (seen("a", n), compressible(&format!("needle{n} needle"))))
                .collect(),
            ..Derived::default()
        };
        index.replace("a", "s", &derived).unwrap();
        let reader = Index::open_read(&path).unwrap();
        reader
            .conn
            .pragma_update(None, "trusted_schema", "OFF")
            .unwrap();
        assert_eq!(
            reader.search("needle", 50).unwrap().len(),
            50,
            "untrusted schema"
        );
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&reads);
        reader
            .conn
            .create_scalar_function(
                UNZIP,
                2,
                FunctionFlags::SQLITE_UTF8
                    | FunctionFlags::SQLITE_DETERMINISTIC
                    | FunctionFlags::SQLITE_INNOCUOUS,
                move |ctx| {
                    counted.fetch_add(1, Ordering::Relaxed);
                    let len = usize::try_from(ctx.get::<i64>(1)?).unwrap();
                    unpack(ctx.get_raw(0).as_blob()?, len)
                        .map_err(|e| rusqlite::Error::UserFunctionError(e.into()))
                },
            )
            .unwrap();
        for query in ["needle", "needl*"] {
            reads.store(0, Ordering::Relaxed);
            assert_eq!(reader.search(query, 50).unwrap().len(), 50, "{query}");
            let read = reads.load(Ordering::Relaxed);
            assert!(read <= 50, "{query} read {read} chunks for 50 hits");
        }
    }

    /// FTS5 takes a chunk out of its index word by word from the chunk's text. A chunk
    /// whose text no longer reads back still goes, and the FTS index is made again.
    #[test]
    fn a_deletion_completes_past_text_that_no_longer_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("i.sqlite");
        let mut index = Index::open(&path).unwrap();
        index
            .replace(
                "a",
                "s",
                &Derived {
                    chunks: vec![(seen("a", 1), compressible("damaged"))],
                    ..Derived::default()
                },
            )
            .unwrap();
        index
            .replace(
                "b",
                "s",
                &Derived {
                    chunks: vec![(seen("b", 2), compressible("kept"))],
                    ..Derived::default()
                },
            )
            .unwrap();
        let (id, mut z): (i64, Vec<u8>) = index
            .conn
            .query_row(
                "SELECT s.id, s.z FROM text_store s JOIN chunk_refs r ON r.chunk = s.id
                 JOIN places p ON p.id = r.place WHERE p.key = 'a'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let middle = z.len() / 2;
        z[middle] ^= 0x40;
        index
            .conn
            .execute("UPDATE text_store SET z = ?1 WHERE id = ?2", params![z, id])
            .unwrap();

        assert!(index.forget("a").unwrap(), "the deletion did not complete");
        assert!(index.scrub().is_ok(), "the scrub did not complete");
        assert!(
            fts_intact(&index.conn),
            "the FTS index disagrees after the deletion"
        );
        assert!(index.search("damaged", 10).unwrap().is_empty());
        assert_eq!(index.search("kept", 10).unwrap().len(), 1);
    }
}
