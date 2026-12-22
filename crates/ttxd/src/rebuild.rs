//! Rebuilding the search index (P100): the index file goes, and the indexer derives it
//! again from what is recorded. Asked through the API by root; done at the next start,
//! before the indexer is started (one of the last process may still be dying, and then
//! writes to a file with no name). The daemon stops and
//! starts itself again as for a reset: a start cut short finds the marker and does it over.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::reset;

/// The marker a rebuild is asked by, in the data directory: removed last. Not in `index/`,
/// which the indexer and the search children may write.
const MARKER: &str = "rebuild-index";

/// What goes, of `<data>/index`, in this order: the database, its write-ahead log and
/// shared memory, and the notes that the database owes a scrub or its log an emptying. The
/// corrections (`assertions/`) and the command journal's head stay.
const GONE: [&str; 5] = [
    "index.sqlite",
    "index.sqlite-wal",
    "index.sqlite-shm",
    "index.scrub-owed",
    "index.log-owed",
];

/// Ask for the index of the store at `data` to be rebuilt at the next start, durably, and
/// for this process to stop and start again for it. Refused, no marker is left.
pub fn ask(data: &Path) -> io::Result<()> {
    reset::mark(data, MARKER)?;
    reset::restart();
    Ok(())
}

/// Whether a rebuild was asked for the store at `data` and has not been done.
pub fn due(data: &Path) -> bool {
    data.join(MARKER).exists()
}

/// Remove the index of the store at `data`, then the marker. Returns what would not go,
/// with why: a database that stays keeps its log, which is part of it. The marker goes
/// either way, so a rebuild is tried once and a store whose index stays still starts: the
/// index directory not made durable is told the same way. An error is the marker not
/// removed, since going on would remove the index at every start after.
pub fn clear(data: &Path) -> io::Result<Vec<(PathBuf, io::Error)>> {
    let index = data.join("index");
    let mut left = Vec::new();
    for name in GONE {
        let path = index.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(none) if none.kind() == io::ErrorKind::NotFound => {}
            Err(why) => {
                left.push((path, why));
                break;
            }
        }
    }
    // No index directory: nothing was indexed yet, and nothing was removed.
    if let Ok(dir) = fs::File::open(&index)
        && let Err(why) = dir.sync_all()
    {
        left.push((index, why));
    }
    fs::remove_file(data.join(MARKER))?;
    fs::File::open(data)?.sync_all()?;
    Ok(left)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store with an index, its side files, and what a rebuild must leave.
    fn store() -> tempfile::TempDir {
        let data = tempfile::tempdir().expect("store");
        let index = data.path().join("index");
        fs::create_dir_all(index.join("assertions")).expect("dirs");
        fs::create_dir_all(data.path().join("terminals/a")).expect("dirs");
        for name in GONE {
            fs::write(index.join(name), b"x").expect("file");
        }
        for kept in [
            "index/assertions/1",
            "index/commands-head",
            "terminals/a/1.seg",
        ] {
            fs::write(data.path().join(kept), b"x").expect("file");
        }
        data
    }

    #[test]
    fn a_rebuild_takes_the_index_and_leaves_recordings_and_corrections() {
        let data = store();
        assert!(!due(data.path()));
        ask(data.path()).expect("ask");
        // That it also asks the restart is shown by root-smoke alone: the flag is the
        // process's, and another test sets it.
        assert!(due(data.path()));
        assert!(clear(data.path()).expect("clear").is_empty());
        let mut left: Vec<_> = fs::read_dir(data.path().join("index"))
            .expect("list")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        left.sort();
        assert_eq!(left, ["assertions", "commands-head"]);
        assert!(data.path().join("index/assertions/1").exists());
        assert!(data.path().join("terminals/a/1.seg").exists());
        assert!(!due(data.path()), "done once");
    }

    #[test]
    fn a_database_that_will_not_go_keeps_its_log_and_the_store_still_starts() {
        let data = store();
        let db = data.path().join("index/index.sqlite");
        // A directory by the database's name is not removed as a file.
        fs::remove_file(&db).expect("file");
        fs::create_dir(&db).expect("dir");
        reset::mark(data.path(), MARKER).expect("mark");
        let left = clear(data.path()).expect("clear");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].0, db);
        assert!(data.path().join("index/index.sqlite-wal").exists());
        assert!(!due(data.path()));
    }

    #[test]
    fn a_rebuild_of_a_store_never_indexed_removes_only_its_marker() {
        let data = tempfile::tempdir().expect("store");
        reset::mark(data.path(), MARKER).expect("mark");
        assert!(clear(data.path()).expect("clear").is_empty());
        assert!(!due(data.path()));
    }

    #[test]
    fn a_reset_takes_a_rebuild_that_was_asked_with_it() {
        let data = store();
        reset::mark(data.path(), MARKER).expect("mark");
        reset::ask(data.path()).expect("ask");
        reset::wipe(data.path()).expect("wipe");
        assert!(!due(data.path()));
    }
}
