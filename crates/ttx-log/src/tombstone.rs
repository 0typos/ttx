//! A deleted recording (DISCOVERY, Deletion): its directory stays, holding
//! only a `TOMBSTONE` file saying who deleted it and when, so whatever
//! refers to it resolves to "deleted" and nothing copies it back. Its removal
//! is also a line of the ledger beside it ([`crate::removals`]), which says so
//! whether or not the directory is there.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;
use ttx_id::Id;

pub const TOMBSTONE: &str = "TOMBSTONE";
/// A tombstone being written, until its note is whole.
const NEXT: &str = ".TOMBSTONE.next";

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
    open_read_only(dir, libc::O_DIRECTORY)
}

fn open_read_only(path: &Path, flags: i32) -> io::Result<std::os::fd::OwnedFd> {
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
        flags: (flags | libc::O_CLOEXEC | libc::O_RDONLY) as u64,
        mode: 0,
        resolve: libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    };
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: openat2 with a NUL-terminated path and an open_how of the
    // stated size; the descriptor is owned below.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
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

/// The last archived segment must belong to this recording. Once
/// retention removes its raw, the synced expiry marker is its witness.
/// A malformed or unreadable watermark never authorizes eviction.
pub fn rendered(recording: &Path, text: &Path) -> Option<Id> {
    let fd = open_read_only(&text.join(RENDERED), libc::O_NONBLOCK | libc::O_NOCTTY).ok()?;
    let mut file = File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut bytes = [0; 64];
    let bytes = bytes.get_mut(..usize::try_from(meta.len()).ok()?)?;
    file.read_exact(bytes).ok()?;
    let name = std::str::from_utf8(bytes).ok()?.trim();
    let id = Id::parse_canonical(name.strip_suffix(".seg")?)?;
    let raw = recording.join(name);
    let regular = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
    (regular(&raw) || regular(&expired_marker(&raw))).then_some(id)
}

/// Have the disk hold the watermark in `text`, before raw goes on its word: the indexer
/// leaves a closed run's to the kernel (P147), and one lost to a power cut after its raw is
/// never written again. By then it is long written, and this costs next to nothing.
/// Whether there is one: the indexer may have withdrawn it since it was read.
pub fn sync_rendered(text: &Path) -> io::Result<bool> {
    let marker =
        open_read_only(&text.join(RENDERED), libc::O_NONBLOCK | libc::O_NOCTTY).map(File::from);
    match marker {
        Ok(marker) => {
            marker.sync_all()?;
            File::from(open_unfollowed(text)?).sync_all()?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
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
    if !is_noted(dir) {
        mark(dir, note)?;
        File::open(dir.join(TOMBSTONE))?.sync_all()?;
        File::open(dir)?.sync_all()?;
    }
    finish(dir)
}

/// Whether the tombstone in `dir` says something. An empty one is what an older daemon left
/// where the disk was full, or a crash: the recording is deleted, but by whom, and which
/// proxy wrote it, was lost. By the file alone: a ledger's line does not make the tombstone.
pub fn is_noted(dir: &Path) -> bool {
    fs::metadata(dir.join(TOMBSTONE)).is_ok_and(|m| m.len() != 0)
}

/// Tombstone a directory without waiting for the disk: the caller makes it durable (with
/// the whole filesystem's, say) before it removes the files or says the deletion is done.
/// The note is whole or not there where it cannot be written: a full disk leaves the
/// recording as it was, not read as deleted with its proxy forgotten. A crash before the
/// disk has it can still leave it empty.
pub fn mark(dir: &Path, note: &str) -> io::Result<()> {
    if is_noted(dir) {
        return Ok(());
    }
    let next = dir.join(NEXT);
    let written = fs::write(&next, note).and_then(|()| fs::rename(&next, dir.join(TOMBSTONE)));
    if written.is_err() {
        let _ = fs::remove_file(&next);
    }
    written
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
    fn a_watermark_names_a_segment_or_its_expiry_in_the_same_recording() {
        let root = tempfile::tempdir().unwrap();
        let raw = root.path().join("raw");
        let text = root.path().join("text");
        fs::create_dir(&raw).unwrap();
        fs::create_dir(&text).unwrap();
        let id = Id::from_u128(0xabcd);
        let segment = raw.join(format!("{id}.seg"));
        let marker = text.join(RENDERED);
        let read = || rendered(&raw, &text);
        fs::write(&marker, format!("{id}.seg")).unwrap();
        assert_eq!(read(), None);
        fs::write(&segment, []).unwrap();
        assert_eq!(read(), Some(id));
        for invalid in [
            id.to_string(),
            format!("{id}.expired"),
            format!("{id}.seg/extra"),
            format!("other/{id}.seg"),
            format!("{id}.seg{}", " ".repeat(64)),
            format!("{}.seg", id.to_string().to_uppercase()),
        ] {
            fs::write(&marker, invalid).unwrap();
            assert_eq!(read(), None);
        }
        fs::write(&marker, format!("{id}.seg\n")).unwrap();
        fs::rename(&segment, expired_marker(&segment)).unwrap();
        assert_eq!(read(), Some(id));
    }

    #[test]
    fn a_link_or_pipe_is_never_a_watermark() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let raw = root.path();
        let text = raw.join("text");
        fs::create_dir(&text).unwrap();
        let file = format!("{}.seg", Id::from_u128(1));
        fs::write(raw.join(&file), []).unwrap();
        let marker = text.join(RENDERED);
        fs::write(&marker, &file).unwrap();
        let alias = raw.join("alias");
        symlink(&text, &alias).unwrap();
        assert_eq!(rendered(raw, &alias), None);
        fs::rename(&marker, raw.join("other")).unwrap();
        symlink(raw.join("other"), &marker).unwrap();
        assert_eq!(rendered(raw, &text), None);
        fs::remove_file(&marker).unwrap();
        let name = std::ffi::CString::new(marker.as_os_str().as_bytes()).unwrap();

        // SAFETY: mkfifo receives a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(rendered(raw, &text), None);
    }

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

    #[test]
    fn an_empty_tombstone_is_a_deletion_whose_note_is_still_to_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join(TOMBSTONE), b"").expect("empty");
        assert!(is_tombstoned(dir.path()) && !is_noted(dir.path()));
        mark(dir.path(), "deleted by uid 7 at 1\n").expect("mark");
        mark(dir.path(), "other").expect("again");
        assert_eq!(
            fs::read_to_string(dir.path().join(TOMBSTONE)).expect("note"),
            "deleted by uid 7 at 1\n"
        );
        assert!(!dir.path().join(NEXT).exists());
    }

    #[test]
    fn a_note_that_cannot_be_written_leaves_no_tombstone() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::os::unix::fs::symlink("/dev/full", dir.path().join(NEXT)).expect("full");
        let e = mark(dir.path(), "deleted\n").expect_err("no room");
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert_eq!(fs::read_dir(dir.path()).expect("read").count(), 0);
    }
}
