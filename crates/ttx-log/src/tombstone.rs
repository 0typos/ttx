//! A deleted recording (DISCOVERY, Deletion): its directory stays, holding
//! only a `TOMBSTONE` file saying who deleted it and when, so whatever
//! refers to it resolves to "deleted" and nothing copies it back. Its removal
//! is also a line of the ledger beside it ([`crate::removals`]), which says so
//! whether or not the directory is there.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

pub const TOMBSTONE: &str = "TOMBSTONE";

/// What the indexer leaves in `<data>/text/<terminal id>/` for retention:
/// the newest segment whose text is fully logged, and the mark of a
/// terminal left out as a copy of an owned recording (nothing to render).
pub const RENDERED: &str = "rendered";
pub const COPY_OF_OWNED: &str = "copy-of-owned";

/// The file beside a run's segments that says who launched it, which outlives them: a line
/// for the launcher (`name pid`, empty for a catch-all) and one for its terminal's recording.
pub const RUN_LAUNCHER: &str = "launcher";
/// The marker a sealed run carries: nothing more is written to it.
pub const RUN_CLOSED: &str = "closed";
/// The daemon has closed this managed spool to further writes.
pub const PRIVATE_CLOSED: &str = ".private-closed";
/// Closure without a confirmed final upload. An empty marker is a confirmed one, which
/// retention takes as leave to expire the terminal's observed copy first.
pub const PRIVATE_INTERRUPTED: &[u8] = b"interrupted\n";

/// Where retention records that a segment's raw bytes expired: beside it,
/// `<segment id>.expired`, saying when and why.
pub fn expired_marker(segment: &Path) -> std::path::PathBuf {
    segment.with_extension("expired")
}

/// Why a segment's raw bytes are gone, if retention took them.
pub fn expiry(segment: &Path) -> Option<String> {
    fs::read_to_string(expired_marker(segment))
        .ok()
        .map(|n| n.trim().to_owned())
}

/// Open the directory `dir` with no link followed anywhere on its path: what is then
/// done by name under the descriptor stays in the directory that was named, whatever
/// the indexer, which can write `<data>/text/`, swaps in meanwhile.
pub fn open_unfollowed(dir: &Path) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    // struct open_how (linux/openat2.h): no link anywhere on the path.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: (libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_RDONLY) as u64,
        mode: 0,
        resolve: libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    };
    let dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: openat2 with a NUL-terminated path and an open_how of the
    // stated size; the descriptor is owned below.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            dir.as_ptr(),
            &raw const how,
            size_of::<OpenHow>(),
        )
    };
    let Some(fd) = i32::try_from(fd).ok().filter(|&fd| fd >= 0) else {
        return Err(io::Error::last_os_error());
    };
    // SAFETY: open returned a fresh descriptor.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// Whether no component of `path` below `data` is a symbolic link: the
/// indexer can write `<data>/text/` and the daemon must not follow it out.
pub fn no_links(data: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(data) else {
        return false;
    };
    let mut at = data.to_owned();
    for c in rel.components() {
        at.push(c);
        if fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
    }
    true
}

/// Whether the recording at `dir` was deleted: by the tombstone in it, or by the ledger
/// of removals beside it, which answers for a directory that is gone too.
pub fn is_tombstoned(dir: &Path) -> bool {
    dir.join(TOMBSTONE).exists() || crate::removals::removed(dir)
}

/// Tombstone `dir` with `note`, then remove everything else in it. The
/// tombstone is on disk before the first removal, so a crash in between
/// leaves a directory [`finish`] completes.
pub fn bury(dir: &Path, note: &str) -> io::Result<()> {
    // By the file alone: a ledger's line does not make the tombstone.
    if !dir.join(TOMBSTONE).exists() {
        let mut f = File::create(dir.join(TOMBSTONE))?;
        f.write_all(note.as_bytes())?;
        f.sync_all()?;
        File::open(dir)?.sync_all()?;
    }
    finish(dir)
}

/// Tombstone a directory without waiting for the disk: the caller makes it durable (with
/// the whole filesystem's, say) before it removes the files or says the deletion is done.
pub fn mark(dir: &Path, note: &str) -> io::Result<()> {
    // By the file alone: a ledger's line does not make the tombstone.
    if !dir.join(TOMBSTONE).exists() {
        File::create(dir.join(TOMBSTONE))?.write_all(note.as_bytes())?;
    }
    Ok(())
}

/// Remove what a tombstoned directory still holds besides its tombstone, without waiting
/// for the disk. Whether anything was there to remove.
pub fn clear(dir: &Path) -> io::Result<bool> {
    let mut any = false;
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.file_name() != TOMBSTONE && e.file_type()?.is_file() {
            fs::remove_file(e.path())?;
            any = true;
        }
    }
    Ok(any)
}

/// Remove what a tombstoned directory still holds besides its tombstone. The disk is
/// waited for only where something went: a start that finishes every tombstone it finds
/// must not flush each one that was finished long ago.
pub fn finish(dir: &Path) -> io::Result<()> {
    if clear(dir)? {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_buried_recording_keeps_only_its_tombstone() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("a.seg"), b"secret").expect("write");
        fs::write(dir.path().join("a.idx"), b"x").expect("write");
        assert!(!is_tombstoned(dir.path()));
        bury(dir.path(), "deleted by uid 7 at 1\n").expect("bury");
        assert!(is_tombstoned(dir.path()));
        let left: Vec<_> = fs::read_dir(dir.path())
            .expect("read")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(left, vec![TOMBSTONE]);
        // Again is harmless, and keeps the first note.
        bury(dir.path(), "other").expect("again");
        assert_eq!(
            fs::read_to_string(dir.path().join(TOMBSTONE)).expect("note"),
            "deleted by uid 7 at 1\n"
        );
    }
}
