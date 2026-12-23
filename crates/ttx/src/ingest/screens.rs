//! What a terminal showed where each of its segments ended (P108): one file a boundary,
//! `<segment>.screen` beside its text log. A session that starts after raw has expired goes
//! on from it, so lines still on the screen then are not lost with the raw that drew them.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ttx_frame::Message;
use ttx_frame::v1::Screen;
use ttx_id::Id;

const EXT: &str = "screen";

/// The file for the end of `segment`, in the text directory `text`.
pub(crate) fn path(text: &Path, segment: Id) -> PathBuf {
    text.join(format!("{segment}.{EXT}"))
}

/// What was kept for the end of `segment`. One that cannot be read is said and passed over:
/// the terminal is then rendered from a blank screen, as with none.
pub(crate) fn load(text: &Path, segment: Id) -> Option<Screen> {
    let path = path(text, segment);
    let read = match fs::read(&path) {
        Ok(bytes) => Screen::decode(bytes.as_slice())
            .map_err(io::Error::other)
            .and_then(|screen| {
                let sized = screen.cols > 0 && screen.rows > 0;
                sized
                    .then_some(screen)
                    .ok_or_else(|| io::Error::other("no grid size in it"))
            }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => Err(e),
    };
    read.inspect_err(|e| eprintln!("ttx indexd: read {}: {e}", path.display()))
        .ok()
}

/// Keep `screen` durably for the end of `segment`. One already there stays unless `whole`
/// says this one was rendered with no raw missing: a later rendering knows no more.
pub(crate) fn save(text: &Path, segment: Id, screen: &Screen, whole: bool) -> anyhow::Result<()> {
    let path = path(text, segment);
    let bytes = screen.encode_to_vec();
    let stands = match fs::read(&path) {
        Ok(held) => !whole || held == bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    if stands {
        return Ok(());
    }
    fs::create_dir_all(text)?;
    crate::indexd::write_atomic_as(&path, &bytes, 0o600)
        .with_context(|| format!("write {}", path.display()))
}

/// Remove those for segments before `needed`, or all of them, with any left half-written.
pub(crate) fn prune(text: &Path, needed: Option<Id>) -> anyhow::Result<()> {
    let entries = match fs::read_dir(text) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("list {}", text.display())),
    };
    for entry in entries {
        let path = entry?.path();
        let ours = path.extension().is_some_and(|e| e == EXT || e == "tmp");
        let segment = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(Id::parse_canonical);
        if ours && segment.is_some_and(|id| needed.is_none_or(|needed| id < needed)) {
            fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
        }
    }
    Ok(())
}
