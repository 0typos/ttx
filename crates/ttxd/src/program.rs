//! Which program a process runs, and which one is the daemon's own `ttx`.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rustix::fs::{AtFlags, CWD, StatxFlags, statx};

/// The daemon's configured `ttx` binary, set once at start.
static TTX: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Take the daemon's configured `ttx` binary (the daemon's start, once).
pub fn set_ttx(binary: Option<PathBuf>) {
    let _ = TTX.set(binary);
}

/// The `ttx` the daemon trusts to speak for a user: the configured binary, or the one
/// beside the daemon where none was set.
pub fn ttx() -> Option<&'static Path> {
    TTX.get_or_init(crate::indexer::default_binary).as_deref()
}

/// The device and inode of the file `pid` runs, without reaching a FUSE server.
pub fn exe_id(pid: u32) -> Option<(u64, u64)> {
    let wanted = StatxFlags::TYPE | StatxFlags::INO;
    let st = statx(
        CWD,
        format!("/proc/{pid}/exe"),
        AtFlags::STATX_DONT_SYNC,
        wanted,
    )
    .ok()?;
    Some((
        libc::makedev(st.stx_dev_major, st.stx_dev_minor),
        st.stx_ino,
    ))
}

/// Whether `exe`, as [`exe_id`] tells it, is the file at `path`.
pub fn is_file(exe: Option<(u64, u64)>, path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|file| exe == Some((file.dev(), file.ino())))
}
