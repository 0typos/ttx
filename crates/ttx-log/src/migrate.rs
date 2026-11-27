//! The one-time rename of a store or spool to UUID ids (DISCOVERY decision 52).
//!
//! Every file or directory whose name starts with an id in the old 26-character spelling is
//! renamed to its UUID text, keeping what follows the id (`.seg`, `.idx`, `.expired`), and
//! the few files that hold ids as text have them rewritten. Every step is an atomic rename
//! or replace, and a directory is renamed only after everything in it: a crash leaves each
//! entry under one of its two names, a directory under its UUID name is complete, and a run
//! again finishes the rest. An exclusive `flock` on the root keeps two migrators apart.
//!
//! Durability is batched, a `syncfs` per step rather than an `fsync` per entry (thousands of
//! those took minutes): the files are renamed and the rewrites written beside theirs, then
//! synced; the rewrites go in place, synced; then the directories, deepest first, a depth at
//! a time, each synced before the depth above is renamed.
//!
//! Each run first lists the directories down to the recordings, never inside one; only a
//! name still in the old spelling starts the walk. Where a root keeps a marker (a store or
//! state directory, not a spool others list), the marker says a run once finished there, so
//! old names found later (an older binary wrote again) are told apart in
//! [`Outcome::repeated`].

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};

use ttx_id::Id;

/// Written in a root that keeps one once nothing in it is left in the old spelling.
pub const MARKER: &str = "ids-uuid";
/// A rewrite in progress: `.<name>.ids-new` beside the file.
const SCRATCH: &str = ".ids-new";

/// What one [`run`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// Entries renamed (a merged directory's children each count).
    pub renamed: usize,
    /// Files whose id text was rewritten.
    pub rewritten: usize,
    /// Directories left as they are because `skip` said so; no marker is written.
    pub skipped: usize,
    /// The marker was there but old names were found and migrated again.
    pub repeated: bool,
}

/// Whether the daemon's store at `root` still has names in the old spelling, down to
/// `max_depth`, as [`run`] would find them; it renames nothing.
pub fn pending(root: &Path, max_depth: usize) -> io::Result<bool> {
    leftover(root, 1, max_depth, true)
}

/// Migrate `root` down to `max_depth` (its own entries are depth 1), leaving any
/// old-spelled directory `skip` names, or one at `max_depth` it cannot look inside, for a
/// later run, and with `marker` keeping the marker there. A root that does not exist is
/// nothing to do. Two names for one file is refused with `AlreadyExists`, deleting nothing.
///
/// `store` is the daemon's data directory: the lock is waited for, every id-named entry is
/// renamed and `labels` rewritten. Otherwise (a user's state or `$TTX_SPOOL`, which may be
/// shared with other tools) a root another migrator holds is `WouldBlock`, and only
/// directories, and segment files and notes inside a recording's directory, are touched.
pub fn run(
    root: &Path,
    max_depth: usize,
    marker: bool,
    store: bool,
    skip: impl Fn(&Path) -> bool,
) -> io::Result<Outcome> {
    // Held on the root directory itself, so there is no lock file to plant a link at.
    let lock = match File::open(root) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Outcome::default()),
        Err(e) => return Err(e),
    };
    let marker = marker.then(|| root.join(MARKER));
    // Looked at before the lock, so a migrated root costs one listing and a `ttx` run beside
    // another is not refused for nothing; a listing cut by a concurrent rename takes the lock.
    let pending = match leftover(root, 1, max_depth, store) {
        Ok(pending) => pending,
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(e) => return Err(e),
    };
    if !pending {
        // Nothing to rename: the marker alone needs no lock (two writers write one file).
        if let Some(marker) = marker.filter(|m| !m.exists()) {
            File::create(marker)?.sync_all()?;
            sync_dir(root)?;
        }
        return Ok(Outcome::default());
    }
    if store {
        lock.lock()?;
    } else {
        lock.try_lock().map_err(io::Error::from)?;
    }
    let done_before = marker.as_ref().is_some_and(|m| m.exists());
    let mut out = Outcome::default();
    // Looked for even after the marker, so an older binary that wrote again is caught: a
    // listing of the directories above the recordings, none of them entered, on every run.
    if leftover(root, 1, max_depth, store)? {
        out.repeated = done_before;
        let mut plan = Plan::new(max_depth);
        walk(root, 1, max_depth, store, &skip, &mut plan, &mut out)?;
        plan.finish(store, &mut out)?;
    }
    if let Some(marker) = marker
        && out.skipped == 0
        && !done_before
    {
        File::create(marker)?.sync_all()?;
        sync_dir(root)?;
    }
    Ok(out)
}

/// The new name of an entry whose name starts with an id in the old spelling: what follows
/// the id (`.seg`) is kept.
pub fn uuid_name(name: &str) -> Option<String> {
    let (stem, rest) = name.split_at(name.find('.').unwrap_or(name.len()));
    Id::legacy_token(stem).map(|id| id + rest)
}

/// The new name of the entry `name` in `dir`, if it is one to rename: see `store` in [`run`].
fn new_name(store: bool, dir: &Path, name: &str, is_dir: bool) -> Option<String> {
    let new = uuid_name(name)?;
    let segment = [".seg", ".idx", ".expired"]
        .iter()
        .any(|ext| name.ends_with(ext));
    (store || is_dir || (segment && is_recording(dir))).then_some(new)
}

/// Whether `dir` is named by an id, in either spelling: a recording's (or a boot's).
fn is_recording(dir: &Path) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| Id::from_legacy(n).is_some() || Id::parse_canonical(n).is_some())
}

/// Whether `name` is a rewrite's scratch file, `.<name>.ids-new`.
fn is_scratch(name: &str) -> bool {
    name.starts_with('.') && name.ends_with(SCRATCH)
}

/// Whether any entry down to the recordings still has an old name (or a rewrite's debris).
/// A directory under a UUID name is complete, so its contents are not listed; a boot's
/// (`host/<boot uuid>/`) is not one of ours, so its segments are.
fn leftover(dir: &Path, depth: usize, max_depth: usize, store: bool) -> io::Result<bool> {
    let boots = depth == 2 && dir.file_name().is_some_and(|n| n == "host");
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // Another user's (an older `sudo -E ttx` left it): not ours to rename.
        Err(e) if depth > 1 && e.kind() == io::ErrorKind::PermissionDenied => return Ok(false),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let kind = entry.file_type()?;
        // A link is never followed nor renamed by `walk`: not left over either.
        if kind.is_symlink() {
            continue;
        }
        if new_name(store, dir, name, kind.is_dir()).is_some() || is_scratch(name) {
            return Ok(true);
        }
        if kind.is_dir()
            && depth < max_depth
            && (boots || Id::parse_canonical(name).is_none())
            && leftover(&entry.path(), depth + 1, max_depth, store)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What a walk leaves to be done once what it did is durable.
struct Plan {
    /// Rewrites written beside their files, `(scratch, file)`, to go in place once synced.
    scratch: Vec<(PathBuf, PathBuf)>,
    /// Directory renames by depth: a depth's go once everything below them is synced.
    dirs: Vec<Vec<(PathBuf, PathBuf)>>,
    /// One open directory on each filesystem the walk entered, to `syncfs`.
    filesystems: Vec<(u64, File)>,
}

impl Plan {
    /// An empty plan for a walk at most `max_depth` deep.
    fn new(max_depth: usize) -> Plan {
        Plan {
            scratch: Vec::new(),
            dirs: vec![Vec::new(); max_depth + 1],
            filesystems: Vec::new(),
        }
    }

    /// Note the filesystem `dir` is on, to be synced with the rest.
    fn enter(&mut self, dir: &Path) -> io::Result<()> {
        let dev = fs::metadata(dir)?.dev();
        if !self.filesystems.iter().any(|(d, _)| *d == dev) {
            self.filesystems.push((dev, File::open(dir)?));
        }
        Ok(())
    }

    /// Put the rewrites in place, then rename the directories deepest first, each step made
    /// durable before the next relies on it.
    fn finish(self, store: bool, out: &mut Outcome) -> io::Result<()> {
        // The walk's renames and the rewrites' new text.
        self.sync()?;
        if !self.scratch.is_empty() {
            for (scratch, file) in &self.scratch {
                fs::rename(scratch, file)?;
            }
            self.sync()?;
        }
        for level in self.dirs.iter().rev().filter(|level| !level.is_empty()) {
            for (from, to) in level {
                move_entry(from, to, store, out)?;
            }
            self.sync()?;
        }
        Ok(())
    }

    /// `syncfs` each filesystem the walk entered.
    fn sync(&self) -> io::Result<()> {
        for (_, dir) in &self.filesystems {
            // SAFETY: the descriptor is open for the call; syncfs reads nothing else.
            if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// Rename the old-spelled files under `dir` (at `depth`) and write the rewrites of its files
/// beside them, leaving its directories' renames to `plan`, deepest first. A directory under
/// a UUID name is complete and not entered, a boot's (`host/<boot uuid>/`) aside, as in
/// [`leftover`].
fn walk(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    store: bool,
    skip: &impl Fn(&Path) -> bool,
    plan: &mut Plan,
    out: &mut Outcome,
) -> io::Result<()> {
    let boots = depth == 2 && dir.file_name().is_some_and(|n| n == "host");
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // Another user's, as in `leftover`: left under its name, and no marker written.
        Err(e) if depth > 1 && e.kind() == io::ErrorKind::PermissionDenied => {
            out.skipped += 1;
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    plan.enter(dir)?;
    // Listed first: renaming while reading a directory may show an entry twice or not at all.
    let mut names: Vec<String> = entries
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .collect();
    names.sort();
    for name in names {
        let path = dir.join(&name);
        // Crash debris of a rewrite: the original is still whole.
        if is_scratch(&name) {
            fs::remove_file(&path)?;
            continue;
        }
        let Some(kind) = kind(&path)? else { continue };
        if kind.is_symlink() {
            // Never followed: `text/` is the indexer's to write.
            continue;
        }
        let new = new_name(store, dir, &name, kind.is_dir());
        // Renamed only once what is inside is: one too deep to walk is left as it is.
        if new.is_some() && kind.is_dir() && (depth == max_depth || skip(&path)) {
            out.skipped += 1;
            continue;
        }
        // What is inside first, so a directory under its new name is complete.
        let skipped_before = out.skipped;
        if kind.is_dir() {
            if depth < max_depth && (boots || Id::parse_canonical(&name).is_none()) {
                walk(&path, depth + 1, max_depth, store, skip, plan, out)?;
            }
        } else if kind.is_file()
            && let Some(scratch) = rewrite(&path, depth, store, out)?
        {
            // A rewritten file never also has an id name to rename (labels, launcher,
            // unsearchable and rendered have none), so its scratch lands on the name it read.
            debug_assert!(new.is_none(), "a rewritten file is never renamed");
            plan.scratch.push((scratch, path.clone()));
        }
        // Something inside was left: under its old name, so a later run enters it again.
        if out.skipped != skipped_before {
            continue;
        }
        match new {
            // Once what is inside is synced, whichever run renamed it.
            Some(new) if kind.is_dir() => plan.dirs[depth].push((path, dir.join(new))),
            Some(new) => move_entry(&path, &dir.join(new), store, out)?,
            None => {}
        }
    }
    Ok(())
}

/// The entry's type without following a link; `None` once it is gone.
fn kind(path: &Path) -> io::Result<Option<fs::FileType>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Move `from` to `to`: a rename, or for two directories of one id (an old binary ran after
/// an upgrade) each child across and the old one removed. Nothing if `from` is gone.
fn move_entry(from: &Path, to: &Path, store: bool, out: &mut Outcome) -> io::Result<()> {
    let Some(from_kind) = kind(from)? else {
        return Ok(());
    };
    match kind(to)? {
        None => match fs::rename(from, to) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        },
        Some(to_kind) if from_kind.is_dir() && to_kind.is_dir() => {
            // A deletion on either side holds for both: tombstoned first, then cleared.
            let tombstone = from.join(crate::tombstone::TOMBSTONE);
            if tombstone.exists() && !crate::tombstone::is_tombstoned(to) {
                fs::rename(&tombstone, to.join(crate::tombstone::TOMBSTONE))?;
                sync_dir(to)?;
            }
            if crate::tombstone::is_tombstoned(to) {
                crate::tombstone::clear(from)?;
                match fs::remove_file(&tombstone) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                crate::tombstone::finish(to)?;
                fs::remove_dir(from)?;
                out.renamed += 1;
                return Ok(());
            }
            let children = fs::read_dir(from)?
                .map(|child| child.map(|child| child.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            for name in children {
                let is_dir = kind(&from.join(&name))?.is_some_and(|k| k.is_dir());
                let new = name.to_str().and_then(|n| new_name(store, from, n, is_dir));
                let target = to.join(new.as_deref().map_or(name.as_os_str(), |n| n.as_ref()));
                let child = from.join(&name);
                // Expired on either side: the bytes go, and of two markers the target's stays.
                let dropped = if has_raw_bytes(&child) {
                    crate::tombstone::expired_marker(&child).exists()
                        || crate::tombstone::expired_marker(&target).exists()
                } else {
                    child.extension().is_some_and(|e| e == "expired") && target.is_file()
                };
                if dropped {
                    fs::remove_file(&child)?;
                    continue;
                }
                move_entry(&child, &target, store, out)?;
            }
            // Raw bytes retention expired on either side never come back.
            for entry in fs::read_dir(to)? {
                let path = entry?.path();
                if has_raw_bytes(&path) && crate::tombstone::expired_marker(&path).exists() {
                    fs::remove_file(&path)?;
                }
            }
            sync_dir(to)?;
            fs::remove_dir(from)?;
        }
        // Both spellings kept something out of search: the note is a set of lines, so both
        // are kept. A crash before `from` goes merges it again, and a line twice is harmless.
        Some(to_kind)
            if from_kind.is_file()
                && to_kind.is_file()
                && from
                    .file_name()
                    .is_some_and(|n| n == crate::unsearchable::FILE) =>
        {
            let mut both = fs::read(to)?;
            if !both.is_empty() && !both.ends_with(b"\n") {
                both.push(b'\n');
            }
            both.extend(fs::read(from)?);
            replace(to, &both)?;
            fs::remove_file(from)?;
        }
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} and {} name one id: move one aside, then start again",
                    from.display(),
                    to.display()
                ),
            ));
        }
    }
    out.renamed += 1;
    Ok(())
}

/// Whether `path` is raw bytes retention can expire: a segment, its index, a run's output.
fn has_raw_bytes(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e == "seg" || e == "idx" || e == "out")
}

/// Write the file that holds ids as text with them rewritten, beside it, unsynced: the
/// scratch file to rename over it, if any changed.
fn rewrite(
    path: &Path,
    depth: usize,
    store: bool,
    out: &mut Outcome,
) -> io::Result<Option<PathBuf>> {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(None);
    };
    // Outside the store, only a recording's own notes are ours.
    if !store && !path.parent().is_some_and(is_recording) {
        return Ok(None);
    }
    let edit: fn(&str) -> Option<String> = match name {
        // The daemon's labels, in its data root only.
        "labels" if store && depth == 1 => labels,
        crate::tombstone::RUN_LAUNCHER => launcher,
        crate::unsearchable::FILE => words,
        crate::tombstone::RENDERED => uuid_name,
        _ => return Ok(None),
    };
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        // Not text: nothing of ours, left alone.
        Err(e) if e.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(new) = edit(&text) else {
        return Ok(None);
    };
    let (_, scratch) = scratch(path, new.as_bytes())?;
    out.rewritten += 1;
    Ok(Some(scratch))
}

/// Replace the file at `path` with `bytes` atomically and durably.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (file, scratch) = scratch(path, bytes)?;
    file.sync_all()?;
    fs::rename(&scratch, path)?;
    if let Some(dir) = path.parent() {
        sync_dir(dir)?;
    }
    Ok(())
}

/// Write `bytes` beside `path`, keeping its owner and mode, as the scratch file to rename
/// over it; not synced.
fn scratch(path: &Path, bytes: &[u8]) -> io::Result<(File, PathBuf)> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let meta = fs::symlink_metadata(path)?;
    let scratch = path.with_file_name(format!(".{name}{SCRATCH}"));
    // Debris of a merge that crashed, in a directory under its UUID name that no walk enters.
    match fs::remove_file(&scratch) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(meta.permissions().mode() & 0o7777)
        .open(&scratch)?;
    if file.metadata()?.uid() != meta.uid() || file.metadata()?.gid() != meta.gid() {
        fchown(&file, Some(meta.uid()), Some(meta.gid()))?;
    }
    // After the owner (a chown clears set-id bits), and past the umask `mode` went through.
    file.set_permissions(meta.permissions())?;
    file.write_all(bytes)?;
    Ok((file, scratch))
}

/// A recording key (`<id>`, `owned/<uid>/<id>`, ...) whose id is in the old spelling, in
/// UUID text. Also for reading an append-only log that is never rewritten.
pub fn uuid_key(key: &str) -> Option<String> {
    match key.rsplit_once('/') {
        Some((head, last)) => Some(format!("{head}/{}", Id::legacy_token(last)?)),
        None => Id::legacy_token(key),
    }
}

/// Apply `f` to each line (its end kept), `None` if no line changed.
fn lines(text: &str, mut f: impl FnMut(usize, &str) -> Option<String>) -> Option<String> {
    let mut changed = false;
    let out = text
        .split_inclusive('\n')
        .enumerate()
        .map(|(n, line)| {
            let (body, end) = line.split_at(line.trim_end_matches('\n').len());
            match f(n, body) {
                Some(new) => {
                    changed = true;
                    new + end
                }
                None => line.to_owned(),
            }
        })
        .collect();
    changed.then_some(out)
}

/// `key\tlabel`, and `@copy\town` for an alias: keys only, never a label's text.
fn labels(text: &str) -> Option<String> {
    lines(text, |_, line| {
        let (left, right) = line.split_once('\t')?;
        let (alias, left) = left
            .strip_prefix('@')
            .map_or(("", left), |copy| ("@", copy));
        let new_left = uuid_key(left);
        let new_right = if alias.is_empty() {
            None
        } else {
            uuid_key(right)
        };
        (new_left.is_some() || new_right.is_some()).then(|| {
            format!(
                "{alias}{}\t{}",
                new_left.as_deref().unwrap_or(left),
                new_right.as_deref().unwrap_or(right)
            )
        })
    })
}

/// A run's launcher note: its second line is its terminal's recording.
fn launcher(text: &str) -> Option<String> {
    lines(text, |n, line| (n == 1).then(|| uuid_key(line)).flatten())
}

/// Every space-separated word that is an old id.
fn words(text: &str) -> Option<String> {
    lines(text, |_, line| {
        let mut changed = false;
        let new: Vec<String> = line
            .split(' ')
            .map(|word| match Id::legacy_token(word) {
                Some(id) => {
                    changed = true;
                    id
                }
                None => word.to_owned(),
            })
            .collect();
        changed.then(|| new.join(" "))
    })
}

/// Make `dir`'s entries (a rename, a new file) durable.
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const A: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const S: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
    const T: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAX";

    fn uuid(legacy: &str) -> String {
        Id::legacy_token(legacy).expect("legacy id")
    }

    fn put(path: &Path, bytes: &str) {
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, bytes).expect("write");
    }

    /// A store as the old daemon left it: every place an id is named.
    fn fixture(root: &Path) {
        for (n, dir) in [
            format!("terminals/{A}"),
            format!("runs/1000/{A}"),
            format!("owned/1000/{A}"),
            format!("text/terminals/{A}"),
            format!("text/runs/1000/{A}"),
            format!("text/owned/1000/{A}"),
        ]
        .iter()
        .enumerate()
        {
            put(
                &root.join(dir).join(format!("{S}.seg")),
                &format!("segment {n}"),
            );
            put(&root.join(dir).join(format!("{S}.idx")), "idx");
            put(&root.join(dir).join(format!("{T}.expired")), "retention");
        }
        put(&root.join(format!("host/boot-uuid/{S}.seg")), "host");
        put(&root.join(format!("index/assertions/{S}.seg")), "assert");
        put(&root.join(format!("runs/1000/{A}/12-0.out")), "out");
        put(&root.join(format!("runs/1000/{A}/12-1.expired")), "gone");
        put(
            &root.join(format!("runs/1000/{A}/launcher")),
            &format!("make 42\n{A}\n/usr/bin/make\nboot 7\n"),
        );
        put(
            &root.join(format!("terminals/{A}/unsearchable")),
            &format!("open 7 {S} 10 99\nclose 7 {S} 20 100\ncommand 3 {S} 5\n"),
        );
        put(
            &root.join(format!("text/terminals/{A}/rendered")),
            &format!("{S}.seg"),
        );
        put(
            &root.join("labels"),
            &format!("{A}\tnamed {A} on purpose\nowned/1000/{A}\tmine\n@{A}\towned/1000/{A}\n"),
        );
    }

    fn tree(root: &Path) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("list").flatten() {
                let path = entry.path();
                let rel = path.strip_prefix(root).unwrap().display().to_string();
                if entry.file_type().unwrap().is_dir() {
                    stack.push(path);
                } else {
                    out.insert(rel, fs::read_to_string(&path).unwrap_or_default());
                }
            }
        }
        out
    }

    fn migrated(root: &Path) -> BTreeMap<String, String> {
        let out = run(root, 5, true, true, |_| false).expect("migrate");
        assert_eq!(out.skipped, 0);
        tree(root)
    }

    #[test]
    fn every_id_name_and_id_text_is_spelled_as_a_uuid() {
        let tmp = tempfile::tempdir().expect("tmp");
        fixture(tmp.path());
        let before = tree(tmp.path());
        let out = run(tmp.path(), 5, true, true, |_| false).expect("migrate");
        assert_eq!(out.rewritten, 4, "labels, launcher, unsearchable, rendered");
        let after = tree(tmp.path());
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        let old = [A, S, T];
        for (path, text) in &after {
            assert!(!old.iter().any(|o| path.contains(o)), "{path}");
            if path != "labels" {
                assert!(!old.iter().any(|o| text.contains(o)), "{path}: {text}");
            }
        }
        assert!(after.contains_key(MARKER));
        assert_eq!(
            after[&format!("terminals/{a}/{s}.seg")],
            before[&format!("terminals/{A}/{S}.seg")],
            "segment bytes are untouched"
        );
        assert!(after.contains_key(&format!("text/runs/1000/{a}/{t}.expired")));
        assert_eq!(after[&format!("runs/1000/{a}/12-0.out")], "out");
        assert_eq!(after[&format!("runs/1000/{a}/12-1.expired")], "gone");
        assert!(after.contains_key(&format!("host/boot-uuid/{s}.seg")));
        assert!(after.contains_key(&format!("index/assertions/{s}.seg")));
        assert_eq!(
            after[&format!("runs/1000/{a}/launcher")],
            format!("make 42\n{a}\n/usr/bin/make\nboot 7\n")
        );
        assert_eq!(
            after[&format!("terminals/{a}/unsearchable")],
            format!("open 7 {s} 10 99\nclose 7 {s} 20 100\ncommand 3 {s} 5\n")
        );
        assert_eq!(
            after[&format!("text/terminals/{a}/rendered")],
            format!("{s}.seg")
        );
        assert_eq!(
            after["labels"],
            format!("{a}\tnamed {A} on purpose\nowned/1000/{a}\tmine\n@{a}\towned/1000/{a}\n"),
            "keys change, a label's text never"
        );
        assert_eq!(
            run(tmp.path(), 5, true, true, |_| false).expect("again"),
            Outcome::default(),
            "a second run is a no-op"
        );
        assert_eq!(tree(tmp.path()), after);
    }

    #[test]
    fn a_run_after_a_crash_finishes_what_the_first_began() {
        let (clean, crashed) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        fixture(clean.path());
        fixture(crashed.path());
        // The crash: one directory's files renamed but not it yet, a rewrite half made.
        let dir = crashed.path().join(format!("terminals/{A}"));
        fs::rename(
            dir.join(format!("{S}.seg")),
            dir.join(format!("{}.seg", uuid(S))),
        )
        .unwrap();
        put(&crashed.path().join(".labels.ids-new"), "half");
        assert_eq!(migrated(crashed.path()), migrated(clean.path()));
        assert_eq!(
            run(crashed.path(), 5, true, true, |_| false).unwrap(),
            Outcome::default()
        );
    }

    #[test]
    fn two_directories_of_one_id_are_merged_and_two_files_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        put(&tmp.path().join(format!("terminals/{A}/{T}.seg")), "late");
        put(&tmp.path().join(format!("terminals/{a}/{s}.seg")), "early");
        let after = migrated(tmp.path());
        assert_eq!(after[&format!("terminals/{a}/{s}.seg")], "early");
        assert_eq!(after[&format!("terminals/{a}/{t}.seg")], "late");
        assert!(!tmp.path().join(format!("terminals/{A}")).exists());

        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("terminals/{A}/{S}.seg")), "one");
        put(&tmp.path().join(format!("terminals/{a}/{s}.seg")), "two");
        let err = run(tmp.path(), 5, true, true, |_| false).expect_err("a collision");
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let left = tree(tmp.path());
        assert_eq!(
            left[&format!("terminals/{A}/{s}.seg")],
            "one",
            "kept, in the old directory"
        );
        assert_eq!(left[&format!("terminals/{a}/{s}.seg")], "two");
        assert!(!left.contains_key(MARKER));
    }

    #[test]
    fn two_tombstones_of_one_id_merge_into_one() {
        let tmp = tempfile::tempdir().expect("tmp");
        let a = uuid(A);
        put(&tmp.path().join(format!("{A}/TOMBSTONE")), "old");
        put(&tmp.path().join(format!("{a}/TOMBSTONE")), "new");
        let out = run(tmp.path(), 2, false, true, |_| false).expect("migrate");
        assert_eq!(out.renamed, 1, "the directory, its tombstone dropped");
        assert!(!tmp.path().join(A).exists());
        assert_eq!(tree(tmp.path())[&format!("{a}/TOMBSTONE")], "new");
    }

    #[test]
    fn two_unsearchable_notes_of_one_id_keep_every_line() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        // The old note without its last newline, and a merge's crash debris beside the new.
        put(
            &tmp.path().join(format!("terminals/{A}/unsearchable")),
            &format!("command 3 {S} 5"),
        );
        put(
            &tmp.path().join(format!("terminals/{a}/unsearchable")),
            &format!("command 4 {t} 9\n"),
        );
        put(
            &tmp.path()
                .join(format!("terminals/{a}/.unsearchable.ids-new")),
            "half",
        );
        let after = migrated(tmp.path());
        assert_eq!(
            after[&format!("terminals/{a}/unsearchable")],
            format!("command 4 {t} 9\ncommand 3 {s} 5")
        );
        assert!(!tmp.path().join(format!("terminals/{A}")).exists());
        assert!(!after.contains_key(&format!("terminals/{a}/.unsearchable.ids-new")));
        let note =
            crate::unsearchable::Unsearchable::read(&tmp.path().join(format!("terminals/{a}")));
        assert!(note.hides_command(3) && note.hides_command(4));
    }

    #[test]
    fn a_directory_it_cannot_read_is_left_without_an_error() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root reads it anyway
        }
        let tmp = tempfile::tempdir().expect("tmp");
        let foreign = tmp.path().join(format!("owned/{A}"));
        put(&foreign.join(format!("{S}.seg")), "root's");
        put(&tmp.path().join(format!("owned/{T}/{S}.seg")), "mine");
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o000)).unwrap();
        let out = run(tmp.path(), 3, true, true, |_| false);
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o700)).unwrap();
        let out = out.expect("migrate");
        assert_eq!(out.skipped, 1);
        assert!(foreign.join(format!("{S}.seg")).exists(), "left as it was");
        let mine = tmp
            .path()
            .join(format!("owned/{}/{}.seg", uuid(T), uuid(S)));
        assert!(mine.exists());
        assert!(!tmp.path().join(MARKER).exists());
    }

    #[test]
    fn a_directory_under_a_uuid_name_is_not_entered() {
        let tmp = tempfile::tempdir().expect("tmp");
        // Only a writer that broke the order could leave this: it is not looked for.
        let inside = tmp.path().join(format!("owned/{}/{S}.seg", uuid(A)));
        put(&inside, "seg");
        put(&tmp.path().join(format!("owned/{T}/{S}.seg")), "old");
        let out = run(tmp.path(), 3, true, true, |_| false).expect("migrate");
        assert_eq!(out.renamed, 2, "{T} and its segment only");
        assert!(inside.exists());
    }

    #[test]
    fn a_link_is_not_followed() {
        let tmp = tempfile::tempdir().expect("tmp");
        let outside = tempfile::tempdir().expect("outside");
        put(&outside.path().join(format!("{S}.seg")), "elsewhere");
        fs::create_dir_all(tmp.path().join("text/terminals")).unwrap();
        std::os::unix::fs::symlink(outside.path(), tmp.path().join("text/terminals/link")).unwrap();
        migrated(tmp.path());
        assert!(outside.path().join(format!("{S}.seg")).exists());
    }

    #[test]
    fn a_skipped_directory_is_left_and_the_root_not_marked_done() {
        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("owned/{A}/{S}.seg")), "live");
        put(&tmp.path().join(format!("owned/{T}/{S}.seg")), "ended");
        let out = run(tmp.path(), 3, true, true, |dir| dir.ends_with(A)).expect("migrate");
        assert_eq!(out.skipped, 1);
        assert!(tmp.path().join(format!("owned/{A}/{S}.seg")).exists());
        assert!(
            tmp.path()
                .join(format!("owned/{}/{}.seg", uuid(T), uuid(S)))
                .exists()
        );
        assert!(!tmp.path().join(MARKER).exists());
        // The session ended: the next run finishes.
        let out = run(tmp.path(), 3, true, true, |_| false).expect("again");
        assert_eq!((out.renamed, out.repeated), (2, false));
        assert!(tmp.path().join(MARKER).exists());
    }

    #[test]
    fn an_old_name_after_the_marker_is_migrated_again_and_reported() {
        let tmp = tempfile::tempdir().expect("tmp");
        migrated(tmp.path());
        put(
            &tmp.path().join(format!("runs/0/{A}/{S}.seg")),
            "an old binary ran",
        );
        let out = run(tmp.path(), 5, true, true, |_| false).expect("again");
        assert!(out.repeated && out.renamed == 2, "{out:?}");
        assert!(
            tmp.path()
                .join(format!("runs/0/{}/{}.seg", uuid(A), uuid(S)))
                .exists()
        );
        assert_eq!(
            run(tmp.path(), 5, true, true, |_| false).unwrap(),
            Outcome::default()
        );
    }

    #[test]
    fn a_root_without_a_marker_is_left_without_one() {
        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("{A}/{S}.seg")), "spooled");
        let out = run(tmp.path(), 2, false, true, |_| false).expect("migrate");
        assert_eq!(out.renamed, 2);
        let names: Vec<_> = fs::read_dir(tmp.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "only the recording");
        assert!(
            tmp.path()
                .join(format!("{}/{}.seg", uuid(A), uuid(S)))
                .exists()
        );
        assert_eq!(
            run(tmp.path(), 2, false, true, |_| false).unwrap(),
            Outcome::default()
        );
    }

    #[test]
    fn a_missing_root_is_nothing_to_do() {
        let tmp = tempfile::tempdir().expect("tmp");
        let gone = tmp.path().join("never");
        assert_eq!(
            run(&gone, 3, true, true, |_| false).unwrap(),
            Outcome::default()
        );
        assert!(!gone.exists());
    }

    #[test]
    fn migrators_racing_on_one_root_leave_whole_files() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().to_path_buf();
        for _ in 0..20 {
            fixture(&root);
            let _ = fs::remove_file(root.join(MARKER));
            let racers: Vec<_> = (0..4)
                .map(|_| {
                    let root = root.clone();
                    std::thread::spawn(move || run(&root, 5, true, true, |_| false))
                })
                .collect();
            let outs: Vec<Outcome> = racers
                .into_iter()
                .map(|r| r.join().unwrap().unwrap())
                .collect();
            assert_eq!(outs.iter().map(|o| o.rewritten).sum::<usize>(), 4);
            let labels = fs::read_to_string(root.join("labels")).unwrap();
            assert!(labels.ends_with(&format!("@{a}\towned/1000/{a}\n", a = uuid(A))));
            fs::remove_dir_all(root.join("terminals")).unwrap();
            fs::remove_dir_all(root.join("runs")).unwrap();
            fs::remove_dir_all(root.join("owned")).unwrap();
            fs::remove_dir_all(root.join("text")).unwrap();
            fs::remove_dir_all(root.join("host")).unwrap();
            fs::remove_dir_all(root.join("index")).unwrap();
        }
    }

    #[test]
    fn a_directory_at_the_depth_limit_is_never_renamed_unwalked() {
        let tmp = tempfile::tempdir().expect("tmp");
        let spooled = tmp.path().join(format!("spools/work/{A}/{S}.seg"));
        put(&spooled, "deep");
        let out = run(tmp.path(), 3, true, true, |_| false).expect("migrate");
        assert_eq!((out.renamed, out.skipped), (0, 1));
        assert!(spooled.exists(), "left whole, under its old name");
        assert!(!tmp.path().join(MARKER).exists(), "and not marked done");
        // Walked as its own root, it is migrated whole; the next run marks the root done.
        run(&tmp.path().join("spools/work"), 2, false, true, |_| false).expect("spool");
        let out = run(tmp.path(), 3, true, true, |_| false).expect("again");
        assert_eq!(out.skipped, 0);
        assert!(
            tmp.path()
                .join(format!("spools/work/{}/{}.seg", uuid(A), uuid(S)))
                .exists()
        );
        assert!(tmp.path().join(MARKER).exists());
    }

    #[test]
    fn a_merge_cut_short_is_finished() {
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        // Midway: one child across, one still in the old directory.
        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("terminals/{a}/{s}.seg")), "moved");
        put(&tmp.path().join(format!("terminals/{A}/{T}.seg")), "left");
        let after = migrated(tmp.path());
        assert_eq!(after[&format!("terminals/{a}/{s}.seg")], "moved");
        assert_eq!(after[&format!("terminals/{a}/{t}.seg")], "left");
        assert!(!tmp.path().join(format!("terminals/{A}")).exists());
        // Every child across, the old directory not yet removed.
        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("terminals/{a}/{s}.seg")), "moved");
        fs::create_dir_all(tmp.path().join(format!("terminals/{A}"))).unwrap();
        migrated(tmp.path());
        assert!(!tmp.path().join(format!("terminals/{A}")).exists());
    }

    #[test]
    fn old_names_the_first_run_left_in_a_boot_are_found_again() {
        let tmp = tempfile::tempdir().expect("tmp");
        migrated(tmp.path());
        let boot = Id::from_u128(7);
        put(&tmp.path().join(format!("host/{boot}/{S}.seg")), "host");
        let out = run(tmp.path(), 5, true, true, |_| false).expect("again");
        assert_eq!(out.renamed, 1);
        assert!(
            tmp.path()
                .join(format!("host/{boot}/{}.seg", uuid(S)))
                .exists()
        );
    }

    #[test]
    fn a_link_with_an_old_name_does_not_start_the_walk_again() {
        let tmp = tempfile::tempdir().expect("tmp");
        migrated(tmp.path());
        fs::create_dir_all(tmp.path().join("text/terminals")).unwrap();
        std::os::unix::fs::symlink("/", tmp.path().join(format!("text/terminals/{A}"))).unwrap();
        let out = run(tmp.path(), 5, true, true, |_| false).expect("again");
        assert_eq!(out, Outcome::default());
    }

    #[test]
    fn a_rewritten_file_keeps_its_mode() {
        let tmp = tempfile::tempdir().expect("tmp");
        let labels = tmp.path().join("labels");
        put(&labels, &format!("{A}\tx\n"));
        put(&tmp.path().join(format!("terminals/{A}/{S}.seg")), "seg");
        fs::set_permissions(&labels, fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(migrated(tmp.path())["labels"], format!("{}\tx\n", uuid(A)));
        let mode = fs::metadata(&labels).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o664);
    }

    #[test]
    fn a_directory_holding_a_skipped_one_keeps_its_old_name() {
        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("{A}/{S}/x")), "live");
        let out = run(tmp.path(), 3, true, true, |dir| dir.ends_with(S)).expect("migrate");
        assert_eq!((out.renamed, out.skipped), (0, 1));
        assert!(tmp.path().join(format!("{A}/{S}/x")).exists());
        assert!(!tmp.path().join(MARKER).exists());
        let out = run(tmp.path(), 3, true, true, |_| false).expect("again");
        assert_eq!(out.renamed, 2);
        assert!(
            tmp.path()
                .join(format!("{}/{}/x", uuid(A), uuid(S)))
                .exists()
        );
    }

    #[test]
    fn a_migrated_root_another_migrator_holds_is_nothing_to_do() {
        let tmp = tempfile::tempdir().expect("tmp");
        migrated(tmp.path());
        let held = File::open(tmp.path()).unwrap();
        held.lock().unwrap();
        assert_eq!(
            run(tmp.path(), 5, true, false, |_| false).unwrap(),
            Outcome::default()
        );
    }

    #[test]
    fn a_root_another_migrator_holds_is_not_waited_for_outside_the_store() {
        let tmp = tempfile::tempdir().expect("tmp");
        put(&tmp.path().join(format!("{A}/{S}.seg")), "spooled");
        let held = File::open(tmp.path()).unwrap();
        held.lock().unwrap();
        let err = run(tmp.path(), 3, true, false, |_| false).expect_err("held");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn a_missing_marker_alone_is_written_without_the_lock() {
        let tmp = tempfile::tempdir().expect("tmp");
        let held = File::open(tmp.path()).unwrap();
        held.lock().unwrap();
        assert_eq!(
            run(tmp.path(), 3, true, false, |_| false).unwrap(),
            Outcome::default()
        );
        assert!(tmp.path().join(MARKER).exists());
    }

    #[test]
    fn outside_the_store_only_directories_and_a_recordings_files_are_touched() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, s) = (uuid(A), uuid(S));
        put(&tmp.path().join(format!("{A}/{S}.seg")), "seg");
        put(&tmp.path().join(format!("{A}/{T}")), "not a segment");
        put(
            &tmp.path().join(format!("{A}/unsearchable")),
            &format!("command 3 {S} 5\n"),
        );
        // Another tool's, in a shared `$TTX_SPOOL`.
        put(&tmp.path().join(format!("{T}.json")), "theirs");
        put(&tmp.path().join(format!("other/{S}.seg")), "theirs");
        put(&tmp.path().join("other/launcher"), &format!("x\n{A}\n"));
        let out = run(tmp.path(), 2, false, false, |_| false).expect("migrate");
        assert_eq!((out.renamed, out.rewritten), (2, 1), "{out:?}");
        let after = tree(tmp.path());
        assert!(after.contains_key(&format!("{a}/{s}.seg")));
        assert!(after.contains_key(&format!("{a}/{T}")));
        assert_eq!(
            after[&format!("{a}/unsearchable")],
            format!("command 3 {s} 5\n")
        );
        assert!(after.contains_key(&format!("{T}.json")));
        assert!(after.contains_key(&format!("other/{S}.seg")));
        assert_eq!(after["other/launcher"], format!("x\n{A}\n"));
        assert_eq!(
            run(tmp.path(), 2, false, false, |_| false).unwrap(),
            Outcome::default(),
            "what is left is not looked at again"
        );
    }

    #[test]
    fn a_merge_never_brings_back_expired_bytes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        // Expired in the store, copied back under the old name; and the other way round.
        put(
            &tmp.path().join(format!("terminals/{a}/{s}.expired")),
            "retention",
        );
        put(
            &tmp.path().join(format!("terminals/{A}/{S}.seg")),
            "expired bytes",
        );
        put(&tmp.path().join(format!("terminals/{A}/{S}.idx")), "idx");
        put(
            &tmp.path().join(format!("terminals/{A}/{T}.expired")),
            "retention",
        );
        put(
            &tmp.path().join(format!("terminals/{a}/{t}.seg")),
            "expired bytes",
        );
        let after = migrated(tmp.path());
        let left: Vec<_> = after
            .keys()
            .filter(|k| k.starts_with("terminals/"))
            .cloned()
            .collect();
        assert_eq!(
            left,
            [
                format!("terminals/{a}/{s}.expired"),
                format!("terminals/{a}/{t}.expired")
            ]
        );
    }

    #[test]
    fn a_merge_drops_expired_bytes_held_on_both_sides_and_keeps_one_marker() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        let (old, new) = (format!("runs/1000/{A}"), format!("runs/1000/{a}"));
        // Both hold one segment, expired on the new side; both expired another.
        put(&tmp.path().join(&old).join(format!("{S}.seg")), "old bytes");
        put(&tmp.path().join(&new).join(format!("{s}.seg")), "new bytes");
        put(&tmp.path().join(&new).join(format!("{s}.expired")), "kept");
        put(&tmp.path().join(&old).join(format!("{T}.expired")), "old");
        put(&tmp.path().join(&new).join(format!("{t}.expired")), "kept");
        // A run's output on both sides, expired on the old one.
        put(&tmp.path().join(&old).join("12-0.out"), "old out");
        put(&tmp.path().join(&old).join("12-0.expired"), "kept");
        put(&tmp.path().join(&new).join("12-0.out"), "new out");
        let after = migrated(tmp.path());
        let left: BTreeMap<_, _> = after
            .iter()
            .filter(|(k, _)| k.starts_with("runs/"))
            .map(|(k, v)| (k.clone(), v.as_str()))
            .collect();
        assert_eq!(
            left,
            BTreeMap::from([
                (format!("{new}/{s}.expired"), "kept"),
                (format!("{new}/{t}.expired"), "kept"),
                (format!("{new}/12-0.expired"), "kept"),
            ])
        );
        assert!(!tmp.path().join(&old).exists());
    }

    #[test]
    fn a_directory_renamed_inside_one_still_old_is_finished() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (a, s, t) = (uuid(A), uuid(S), uuid(T));
        // A run cut short between the depths: the inner directory renamed, the outer not.
        put(&tmp.path().join(format!("{A}/{s}/x")), "inner");
        put(&tmp.path().join(format!("{A}/{T}.seg")), "seg");
        let out = run(tmp.path(), 3, true, true, |_| false).expect("migrate");
        assert_eq!((out.renamed, out.skipped), (2, 0));
        let after = tree(tmp.path());
        assert_eq!(after[&format!("{a}/{s}/x")], "inner");
        assert_eq!(after[&format!("{a}/{t}.seg")], "seg");
    }

    #[test]
    fn a_merge_with_either_side_deleted_keeps_only_the_tombstone() {
        let (a, t) = (uuid(A), uuid(T));
        for old_side in [true, false] {
            let tmp = tempfile::tempdir().expect("tmp");
            let (dead, live) = if old_side {
                (format!("terminals/{A}"), format!("terminals/{a}"))
            } else {
                (format!("terminals/{a}"), format!("terminals/{A}"))
            };
            put(&tmp.path().join(&dead).join("TOMBSTONE"), "deleted");
            put(&tmp.path().join(format!("terminals/{A}/{S}.seg")), "old");
            put(&tmp.path().join(format!("terminals/{a}/{t}.seg")), "new");
            let after = migrated(tmp.path());
            let left: Vec<_> = after
                .keys()
                .filter(|k| k.starts_with("terminals/"))
                .collect();
            assert_eq!(left, [&format!("terminals/{a}/TOMBSTONE")], "{dead} {live}");
            assert_eq!(after[&format!("terminals/{a}/TOMBSTONE")], "deleted");
            assert!(!tmp.path().join(format!("terminals/{A}")).exists());
        }
    }
}
