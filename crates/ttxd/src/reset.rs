//! Resetting the store (P77): everything recorded goes, and what says who may do what
//! stays. Asked through the API by root; done at the next start, before anything in the
//! store is opened, so nothing holds what is removed. The daemon stops as it does on a
//! signal and starts itself again: a start cut short finds the marker and does it over.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// The marker a reset is asked by, in the data directory: removed last, when the rest is.
const MARKER: &str = "reset";

/// What a reset leaves: who may do what (keys, grants), which machine this is, and how the
/// daemon was told to run (level, retention, mutes); `ids-uuid` says an empty store needs
/// no migration. Everything else in the data directory is recorded, or derived from it, or
/// says where capture left off in it, and goes: a name unknown here goes too.
const KEPT: &[&str] = &[
    crate::config::SAVED_FILE,
    "keys.pb",
    "grants.pb",
    "machine-id",
    "settings",
    "retention-policy",
    "muted",
    "ids-uuid",
];

/// Set once a reset was asked of this process: the capture loop stops, and the daemon
/// starts itself again in place of exiting.
pub static ASKED: AtomicBool = AtomicBool::new(false);

/// Ask for the store at `data` to be reset at the next start, durably, and for this
/// process to stop for it. Refused, no marker is left: a later start resets nothing.
pub fn ask(data: &Path) -> io::Result<()> {
    mark(data, MARKER)?;
    ASKED.store(true, Ordering::SeqCst);
    Ok(())
}

/// Leave the empty file `name` in `data`, durably, for the next start to find. Refused,
/// none is left.
pub fn mark(data: &Path, name: &str) -> io::Result<()> {
    let marker = data.join(name);
    let made = fs::File::create(&marker)
        .and_then(|made| made.sync_all())
        .and_then(|()| fs::File::open(data)?.sync_all());
    if let Err(e) = made {
        let _ = fs::remove_file(&marker);
        return Err(e);
    }
    Ok(())
}

/// Ask this process to stop and start itself again as it was started, with nothing removed:
/// a start reads the configuration anew.
pub fn restart() {
    ASKED.store(true, Ordering::SeqCst);
}

/// Whether a reset was asked for the store at `data` and has not been finished.
pub fn due(data: &Path) -> bool {
    data.join(MARKER).exists()
}

/// Remove one entry of the data directory, whole and by name: never through a link, which
/// is removed as the name it is.
fn remove(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// Reset the store at `data` if one was asked: remove every entry but [`KEPT`], whole and
/// by name (a directory a child of the last process still has mounted is orphaned, never
/// refilled), then the marker. Returns how many entries went and those that would not go,
/// with why, each tried twice (a child of the last process may still be writing as it
/// dies). The marker goes either way: a reset is done once, never over what is recorded
/// after it, and a store part of which is left still starts. An error is the directory
/// itself not read, or the marker not removed.
pub fn wipe(data: &Path) -> io::Result<(usize, Vec<(std::path::PathBuf, io::Error)>)> {
    if !due(data) {
        return Ok((0, Vec::new()));
    }
    let (mut gone, mut left) = (0, Vec::new());
    for entry in fs::read_dir(data)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == MARKER || KEPT.iter().any(|kept| name == *kept) {
            continue;
        }
        let path = entry.path();
        match remove(&path).or_else(|_| remove(&path)) {
            Ok(()) => gone += 1,
            Err(why) => left.push((path, why)),
        }
    }
    let dir = fs::File::open(data)?;
    dir.sync_all()?;
    fs::remove_file(data.join(MARKER))?;
    dir.sync_all()?;
    Ok((gone, left))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reset_takes_what_was_recorded_and_leaves_who_may_do_what() {
        let data = tempfile::tempdir().expect("store");
        let put = |name: &str| fs::write(data.path().join(name), b"x").expect("file");
        for dir in [
            "terminals/a",
            "owned/1000/b",
            "runs/1000/c",
            "packs/1000",
            "host/boot",
            "text",
            "index",
        ] {
            fs::create_dir_all(data.path().join(dir)).expect("dir");
        }
        put("terminals/a/1.seg");
        for name in [
            "labels",
            "marks",
            "clean-stop",
            "pinned-object-id",
            "output-receipts-boot",
            "keys.tmp",
            "something-new",
        ] {
            put(name);
        }
        for name in KEPT {
            put(name);
        }
        // Outside the store, and linked from it: the link goes, what it names does not.
        let outside = tempfile::tempdir().expect("outside");
        fs::write(outside.path().join("kept"), b"x").expect("file");
        std::os::unix::fs::symlink(outside.path(), data.path().join("linked")).expect("link");

        assert_eq!(wipe(data.path()).expect("none asked").0, 0);
        assert!(
            data.path().join("terminals/a/1.seg").exists(),
            "not asked, not touched"
        );

        ask(data.path()).expect("ask");
        assert!(ASKED.load(Ordering::SeqCst) && due(data.path()));
        let (gone, left) = wipe(data.path()).expect("wipe");
        assert_eq!((gone, left.len()), (15, 0));
        let mut left: Vec<_> = fs::read_dir(data.path())
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("name")
            })
            .collect();
        left.sort();
        let mut kept: Vec<_> = KEPT.iter().map(|&name| name.to_owned()).collect();
        kept.sort();
        assert_eq!(left, kept);
        assert!(outside.path().join("kept").exists());
        assert!(!due(data.path()));
        assert_eq!(wipe(data.path()).expect("done once").0, 0);
    }

    #[test]
    fn a_reset_that_cannot_be_asked_durably_leaves_no_marker_for_a_later_start() {
        // No such directory: the marker cannot be made, and nothing says a reset is due.
        let data = tempfile::tempdir().expect("store");
        let missing = data.path().join("missing");
        assert!(ask(&missing).is_err());
        assert!(!due(&missing));
    }
}
