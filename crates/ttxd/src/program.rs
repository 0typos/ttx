//! Which program a process runs, and which one is the daemon's own `ttx`.

use std::fs::File;
use std::io::Read;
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

/// More than the kernel lets a program be started with (6 MiB, with its arguments); a process
/// can afterwards call any part of its memory its environment.
const MAX_ENVIRON: u64 = 8 << 20;

/// The environment `pid` was started with, or none where it is longer than any can be. Waits
/// for as long as the process likes: not for the capture thread.
pub fn environ(pid: u32) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = File::open(format!("/proc/{pid}/environ")).ok()?;
    file.take(MAX_ENVIRON).read_to_end(&mut bytes).ok()?;
    ((bytes.len() as u64) < MAX_ENVIRON).then_some(bytes)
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
