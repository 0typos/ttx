//! Retention (decisions 13, 27 and 30): raw segments over the size cap go,
//! oldest first across every terminal, by the daemon's own copy's mtime (a
//! spool names its segments as it likes). Protect the newest segment of
//! writable observed recordings, open managed recordings, and legacy
//! mirrors. The observed copy of a `ttx shell` that closed complete goes
//! before all else. Otherwise take only segments whose text the indexer has
//! logged, unless the store is past the hard limit, when the oldest go
//! anyway, marked unrendered. Each leaves `<segment id>.expired`, synced before the
//! segment and its index are removed; host segments are never taken.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ttx_api::v1::StorageStatus;
use ttx_id::Id;
use ttx_log::tombstone;

use crate::owned;

const EVERY: Duration = Duration::from_secs(60);

/// A raw segment that could go.
#[derive(Debug)]
struct Candidate {
    seg: PathBuf,
    mtime: SystemTime,
    bytes: u64,
    rendered: bool,
    newest: bool,
    /// A `ttx shell` saved these bytes too, whole: the first to go.
    copy: bool,
}

pub fn spawn(
    data: PathBuf,
    storage: Arc<Mutex<StorageStatus>>,
    mirror: Arc<Mutex<()>>,
    health: Arc<crate::health::Health>,
    open: Arc<Mutex<HashSet<Id>>>,
    stop: &'static AtomicBool,
) -> std::io::Result<()> {
    finish(&data);
    std::thread::Builder::new()
        .name("ttxd-retention".into())
        .spawn(move || {
            let mut over = false;
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(EVERY);
                // Read before the lock, and only when the last pass ended over the cap: the host
                // segments only grow, and a stale read does no more than keep a copy a pass longer.
                let owners = over.then(|| crate::delete::owners(&data));
                // A mirror pass and an eviction wait for each other.
                let _pass = mirror
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                let (cap, text_cap, output_cap) = {
                    let status = storage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    (status.raw_cap_bytes, status.text_cap_bytes, status.output_cap_bytes)
                };
                let mut raw_bytes = None;
                match evict(&data, cap, now, &open, Some(&health), owners.as_ref()) {
                    Ok((gone, held)) => {
                        raw_bytes = Some(held);
                        over = held > cap || !gone.is_empty();
                        let unrendered = gone.iter().filter(|(_, rendered)| !rendered).count();
                        if unrendered > 0 {
                            health.emit(
                                "retention-unindexed",
                                unrendered as u64,
                                &format!(
                                    "{unrendered} raw segments went past the hard limit before \
                                     their text was indexed (is the indexer running?)"
                                ),
                            );
                        }
                        if held > cap.saturating_add(cap / 4) {
                            health.emit(
                                "retention-over-limit",
                                1,
                                &format!("raw retention remains over the hard limit: {held} bytes held with no more eligible segments"),
                            );
                        }
                    }
                    Err(e) => health.emit("retention-failed", 1, &format!("retention failed: {e}")),
                }
                let text_bytes = match evict_text(&data, text_cap, now) {
                    Ok((n, held)) => {
                        if n != 0 {
                            health.emit(
                                "retention-text",
                                n as u64,
                                &format!("{n} segments of derived text expired past the text cap"),
                            );
                        }
                        Some(held)
                    }
                    Err(e) => {
                        health.emit("retention-failed", 1, &format!("text retention failed: {e}"));
                        None
                    }
                };
                // A cap of zero: no output is kept, and none is taken.
                let output_bytes = (output_cap > 0).then(|| match evict_output(&data, output_cap, now) {
                    Ok((n, held)) => {
                        if n != 0 {
                            health.emit(
                                "retention-output",
                                n as u64,
                                &format!("{n} commands' kept output expired past a user's output cap"),
                            );
                        }
                        Some(held)
                    }
                    Err(e) => {
                        health.emit("retention-failed", 1, &format!("output retention failed: {e}"));
                        None
                    }
                }).flatten();
                let filesystem = filesystem_bytes(&data);
                let mut status = storage.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                status.raw_bytes = raw_bytes;
                status.text_bytes = text_bytes;
                status.output_bytes = output_bytes;
                status.filesystem_available_bytes = filesystem.map(|(available, _)| available);
                status.filesystem_total_bytes = filesystem.map(|(_, total)| total);
                status.sampled_unix_ns = crate::health::unix_ns();
            }
        })?;
    Ok(())
}

/// Bytes available to unprivileged writers and total bytes on the store volume.
fn filesystem_bytes(data: &Path) -> Option<(u64, u64)> {
    let file = fs::File::open(data).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the descriptor stays open, and fstatvfs writes the struct on success.
    let stats = unsafe {
        if libc::fstatvfs(file.as_raw_fd(), stats.as_mut_ptr()) != 0 {
            return None;
        }
        stats.assume_init()
    };
    Some((
        stats.f_bavail.saturating_mul(stats.f_frsize),
        stats.f_blocks.saturating_mul(stats.f_frsize),
    ))
}

/// Whether the newest segment could still grow. A managed recording closes
/// under the mirror lock and a legacy mirror may still be resumed.
fn protect_newest(dir: &Path, terminals: &Path, open: &Mutex<HashSet<Id>>) -> bool {
    // A run is written to until the daemon seals it.
    if run_owner(dir).is_some() {
        return !dir.join(crate::runs::CLOSED).is_file();
    }
    if dir.parent() != Some(terminals) {
        return !dir.join(tombstone::PRIVATE_CLOSED).is_file();
    }
    dir.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.parse().ok())
        .is_none_or(|id| open.lock().map_or(true, |ids| ids.contains(&id)))
}

/// The derived-text log's directories under `<data>/text/`, written by the
/// sandboxed indexer: walked without following a link.
fn text_dirs(data: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![(data.join("text"), 0)];
    while let Some((dir, depth)) = todo.pop() {
        if depth > 3 {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut has_segments = false;
        for e in entries.flatten() {
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                todo.push((e.path(), depth + 1));
            } else if t.is_file() && e.path().extension().is_some_and(|x| x == "seg") {
                has_segments = true;
            }
        }
        if has_segments {
            out.push(dir);
        }
    }
    out
}

/// The derived text past its cap (decision 13: kept much longer than raw,
/// not for ever): its oldest segments go, by mtime across every log, never
/// a log's newest (the indexer may be writing it), each leaving
/// `.expired`. Returns the evicted count and the bytes still held.
fn evict_text(data: &Path, cap: u64, now_ns: u128) -> std::io::Result<(usize, u64)> {
    let mut held = 0u64;
    let mut candidates: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    for dir in text_dirs(data) {
        let mut segs: Vec<(PathBuf, fs::Metadata)> = fs::read_dir(&dir)?
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .filter_map(|p| fs::symlink_metadata(&p).ok().map(|m| (p, m)))
            .collect();
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        let newest = segs.len().saturating_sub(1);
        for (i, (seg, m)) in segs.into_iter().enumerate() {
            let bytes =
                m.len() + fs::symlink_metadata(seg.with_extension("idx")).map_or(0, |m| m.len());
            held += bytes;
            if i != newest {
                candidates.push((m.modified().unwrap_or(SystemTime::UNIX_EPOCH), bytes, seg));
            }
        }
    }
    if held <= cap {
        return Ok((0, held));
    }
    candidates.sort_by_key(|c| c.0);
    let mut n = 0;
    for (_, bytes, seg) in candidates {
        if held <= cap {
            break;
        }
        expire_unfollowed(
            &seg,
            &format!("retention at {now_ns}: over the text cap of {cap} bytes\n"),
        )?;
        held = held.saturating_sub(bytes);
        n += 1;
    }
    Ok((n, held))
}

/// [`expire`] in a directory the indexer can write: the directory opened
/// without following a link, and the marker made and the segment removed
/// relative to it, so a link swapped in cannot lead root elsewhere.
fn expire_unfollowed(seg: &Path, why: &str) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let (Some(dir), Some(stem)) = (seg.parent(), seg.file_stem()) else {
        return Ok(());
    };
    let c = |p: &[u8]| CString::new(p).map_err(std::io::Error::other);
    let dir_c = c(dir.as_os_str().as_bytes())?;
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
    // SAFETY: openat2 with a NUL-terminated path and an open_how of the
    // stated size; the descriptor is owned below.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            dir_c.as_ptr(),
            &raw const how,
            size_of::<OpenHow>(),
        )
    };
    let Some(fd) = i32::try_from(fd).ok().filter(|&fd| fd >= 0) else {
        return Err(std::io::Error::last_os_error());
    };
    // SAFETY: open returned a fresh descriptor.
    let dir_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let name = |ext: &str| {
        let mut n = stem.as_bytes().to_vec();
        n.push(b'.');
        n.extend_from_slice(ext.as_bytes());
        c(&n)
    };
    let marker = name("expired")?;
    // SAFETY: openat on our directory descriptor with a plain name.
    let mfd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            marker.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if mfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(mfd) });
    f.write_all(why.as_bytes())?;
    f.sync_all()?;
    std::fs::File::from(dir_fd.try_clone()?).sync_all()?;
    for ext in ["seg", "idx"] {
        let n = name(ext)?;
        // SAFETY: unlinkat on our directory descriptor; never a directory.
        if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), n.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    std::fs::File::from(dir_fd).sync_all()
}

/// What one login user's runs may hold, whatever else the store does: sealed runs past it
/// expire oldest first, before their text is logged if need be.
const RUN_CAP: u64 = 2 << 30;
/// What a run segment is charged against that cap besides its bytes: a run of a few hundred
/// bytes still costs a directory, a segment block, an index block and a marker on the disk.
const RUN_FLOOR: u64 = 16 << 10;

/// Expire the oldest kept output of each user past `cap` (decision 33): a destination's file
/// gives way to an `.expired` marker saying when and why. Only a finished one goes: one still
/// being written has its daemon's descriptor, and is at most its share of the cap. Returns
/// how many went and the bytes still held.
fn evict_output(data: &Path, cap: u64, now_ns: u128) -> std::io::Result<(usize, u64)> {
    use ttx_log::piped;
    let mut gone = 0;
    let mut held = 0;
    for user in fs::read_dir(data.join("runs"))?.flatten() {
        if !user
            .file_name()
            .to_str()
            .is_some_and(|name| name.parse::<u32>().is_ok())
        {
            continue;
        }
        let mut files: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        for run in fs::read_dir(user.path())?.flatten() {
            let Ok(entries) = fs::read_dir(run.path()) else {
                continue;
            };
            files.extend(entries.flatten().filter_map(|e| {
                let path = e.path();
                let meta = e.metadata().ok()?;
                (meta.is_file() && path.extension().is_some_and(|x| x == piped::EXT)).then(|| {
                    (
                        path,
                        meta.len(),
                        meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    )
                })
            }));
        }
        let mut total: u64 = files.iter().map(|(_, len, _)| len).sum();
        files.sort_by_key(|(_, _, mtime)| *mtime);
        for (path, len, _) in files {
            if total <= cap {
                break;
            }
            // Finished, or left without an end by a daemon that stopped a day and more ago.
            let abandoned = fs::metadata(&path)
                .and_then(|m| m.modified())
                .is_ok_and(|at| {
                    at.elapsed()
                        .is_ok_and(|age| age > Duration::from_secs(24 * 3600))
                });
            if !abandoned && !piped::read(&path).is_ok_and(|p| p.end.is_some()) {
                continue;
            }
            fs::write(
                tombstone::expired_marker(&path),
                format!("retention at {now_ns}: over its user's cap for output of {cap} bytes\n"),
            )?;
            fs::remove_file(&path)?;
            total -= len;
            gone += 1;
        }
        held += total;
    }
    Ok((gone, held))
}

/// The login user a run directory (`<data>/runs/<uid>/<id>`) belongs to, or none for any
/// other recording.
fn run_owner(dir: &Path) -> Option<u32> {
    let user = dir.parent()?;
    (user.parent()?.file_name()? == "runs")
        .then(|| user.file_name()?.to_str()?.parse().ok())
        .flatten()
}

/// The recording directories retention covers.
fn recordings(data: &Path) -> Vec<PathBuf> {
    let dirs = |d: &Path| -> Vec<PathBuf> {
        fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect()
    };
    let mut out = dirs(&data.join("terminals"));
    // Under `runs/` only a user's directory, by its number, holds runs.
    let users = dirs(&data.join("runs")).into_iter().filter(|user| {
        user.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.parse::<u32>().is_ok())
    });
    for uid in dirs(&data.join("owned")).into_iter().chain(users) {
        out.extend(dirs(&uid));
    }
    out.retain(|d| !tombstone::is_tombstoned(d));
    out
}

/// Return evictions with their rendered status, and the raw bytes still held.
fn evict(
    data: &Path,
    cap: u64,
    now_ns: u128,
    open: &Mutex<HashSet<Id>>,
    health: Option<&crate::health::Health>,
    owners: Option<&crate::delete::Owners>,
) -> std::io::Result<(Vec<(PathBuf, bool)>, u64)> {
    let mut held = 0u64;
    let mut candidates = Vec::new();
    let terminals = data.join("terminals");
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
    for dir in recordings(data) {
        if dir.parent() != Some(terminals.as_path())
            && run_owner(&dir).is_none()
            && let Some(boot) = &boot
            && tombstone::no_links(data, &dir)
        {
            match owned::close_ended_private(&dir, boot.trim()) {
                Ok(true) => {
                    if let Some(health) = health {
                        health.proxy_interrupted();
                    }
                }
                Ok(false) => {}
                Err(error) => eprintln!("ttxd: cannot close {}: {error}", dir.display()),
            }
        }
        let mut segs: Vec<(PathBuf, fs::Metadata)> = fs::read_dir(&dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .filter_map(|p| fs::metadata(&p).ok().map(|m| (p, m)))
            .collect();
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        // Observed copies of an owned recording have no watermark.
        let text = dir
            .strip_prefix(data)
            .map(|rel| data.join("text").join(rel))
            .unwrap_or_default();
        // Written by the sandboxed indexer: only a plain file under plain
        // directories is believed (a FIFO would block, a link lead off).
        let rendered = text.join(tombstone::RENDERED);
        let plain = tombstone::no_links(data, &rendered)
            && fs::symlink_metadata(&rendered).is_ok_and(|m| m.file_type().is_file());
        let watermark = plain
            .then(|| fs::read_to_string(&rendered).ok())
            .flatten()
            .map(|w| std::ffi::OsString::from(w.trim()));
        let newest = segs.len().saturating_sub(1);
        for (i, (seg, m)) in segs.into_iter().enumerate() {
            let bytes = m.len() + fs::metadata(seg.with_extension("idx")).map_or(0, |m| m.len());
            held += bytes;
            let rendered = watermark
                .as_ref()
                .is_some_and(|w| seg.file_name().is_some_and(|n| n <= w.as_os_str()));
            candidates.push(Candidate {
                seg,
                mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                bytes,
                rendered,
                newest: i == newest,
                copy: false,
            });
        }
    }
    // A user's runs have a cap of their own, whatever the store holds: over it, that user's
    // oldest sealed runs go, logged or not, so no storm of commands can crowd out a terminal.
    let out = Vec::new();
    let mut per_user: HashMap<u32, u64> = HashMap::new();
    for c in &candidates {
        if let Some(uid) = c.seg.parent().and_then(run_owner) {
            *per_user.entry(uid).or_default() += c.bytes + RUN_FLOOR;
        }
    }
    candidates.sort_by_key(|c| c.mtime);
    let mut kept = Vec::with_capacity(candidates.len());
    for c in candidates {
        let dir = c.seg.parent().map(Path::to_path_buf).unwrap_or_default();
        let over = run_owner(&dir)
            .and_then(|uid| per_user.get_mut(&uid))
            .filter(|bytes| **bytes > RUN_CAP);
        match over {
            Some(bytes) if !(c.newest && protect_newest(&dir, &terminals, open)) => {
                let why = format!(
                    "retention at {now_ns}: over a user's cap for runs of {RUN_CAP} bytes\n"
                );
                expire(&c.seg, &why)?;
                *bytes = bytes.saturating_sub(c.bytes + RUN_FLOOR);
                held = held.saturating_sub(c.bytes);
                // Not among what is returned: that list is of what the raw cap took, and
                // is what the unindexed notice counts. The marker says why this one went.
            }
            _ => kept.push(c),
        }
    }
    let mut candidates = kept;
    if held <= cap {
        return Ok((out, held));
    }
    let mut out = out;
    // What is held twice goes before what is held once, indexed or not: the index never read it.
    let twice = owners.map_or_else(HashSet::new, |o| saved_twice(data, &terminals, open, o));
    for c in &mut candidates {
        if c.seg.parent().is_some_and(|dir| twice.contains(dir)) {
            (c.copy, c.rendered) = (true, true);
        }
    }
    candidates.sort_by_key(|c| (!c.copy, c.mtime));
    // Past this, text not yet logged goes too, rather than the disk.
    let hard = cap.saturating_add(cap / 4);
    for pass_unrendered in [false, true] {
        for c in &candidates {
            if held <= cap || (pass_unrendered && held <= hard) {
                break;
            }
            if c.rendered == pass_unrendered || out.iter().any(|(s, _)| s == &c.seg) {
                continue;
            }
            if c.newest
                && c.seg
                    .parent()
                    .is_none_or(|d| protect_newest(d, &terminals, open))
            {
                continue;
            }
            let why = if c.copy {
                format!(
                    "retention at {now_ns}: over the raw cap of {cap} bytes, and its `ttx shell` \
                     saved these bytes too\n"
                )
            } else if c.rendered {
                format!("retention at {now_ns}: over the raw cap of {cap} bytes\n")
            } else {
                format!("retention at {now_ns}: over the hard limit, before its text was logged\n")
            };
            expire(&c.seg, &why)?;
            held = held.saturating_sub(c.bytes);
            out.push((c.seg.clone(), c.rendered));
        }
    }
    Ok((out, held))
}

/// Observed recordings a `ttx shell` also saved (DISCOVERY decision 27): the daemon's own owner
/// records name one proxy for the terminal, by pid, boot and start, and that proxy's spool is
/// bound by the daemon, closed with its final upload confirmed, and still holds all the raw it
/// sent. An interrupted or thinned spool vouches for nothing, and its observed copy is kept as
/// before. A spool that dropped frames under load says so in a gap frame and still closes
/// complete: what it dropped is then in neither copy.
fn saved_twice(
    data: &Path,
    terminals: &Path,
    open: &Mutex<HashSet<Id>>,
    owners: &crate::delete::Owners,
) -> HashSet<PathBuf> {
    let whole: Vec<(u32, owned::PrivateOwner)> = recordings(data)
        .into_iter()
        .filter(|dir| dir.parent() != Some(terminals) && tombstone::no_links(data, dir))
        .filter(|dir| fs::read(dir.join(tombstone::PRIVATE_CLOSED)).is_ok_and(|m| m.is_empty()))
        .filter(|dir| {
            let names: Vec<PathBuf> = fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .collect();
            let has = |ext: &str| {
                names
                    .iter()
                    .any(|p| p.extension().is_some_and(|e| e == ext))
            };
            has("seg") && !has("expired")
        })
        .filter_map(|dir| {
            let uid = dir.parent()?.file_name()?.to_str()?.parse().ok()?;
            Some((uid, owned::private_owner(&dir).ok()??))
        })
        .collect();
    if whole.is_empty() {
        return HashSet::new();
    }
    owners
        .iter()
        .filter(|(_, records)| {
            whole.iter().any(|(uid, owner)| {
                records.iter().all(|o| {
                    o.proxy_pid == owner.proxy.pid
                        && o.boot_id == owner.boot
                        // A pid is reused within a boot: only a record that knows the start counts.
                        && o.proxy_start != 0
                        && o.proxy_start == owner.proxy.start
                        && crate::delete::sole(o, *uid)
                })
            })
        })
        .filter(|(id, _)| {
            id.parse()
                .is_ok_and(|id: Id| open.lock().is_ok_and(|ids| !ids.contains(&id)))
        })
        .map(|(id, _)| terminals.join(id))
        .collect()
}

/// Mark a segment expired, then remove it and its index.
fn expire(seg: &Path, why: &str) -> std::io::Result<()> {
    let marker = tombstone::expired_marker(seg);
    {
        use std::io::Write;
        let mut f = fs::File::create(&marker)?;
        f.write_all(why.as_bytes())?;
        f.sync_all()?;
    }
    // The marker's name on disk before the segment's goes.
    if let Some(dir) = seg.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    remove(seg)
}

fn remove(seg: &Path) -> std::io::Result<()> {
    for p in [seg.to_owned(), seg.with_extension("idx")] {
        match fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    if let Some(dir) = seg.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Finish evictions a crash interrupted: a marker is authoritative over a
/// segment still there.
fn finish(data: &Path) {
    for dir in recordings(data) {
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "expired") {
                let seg = p.with_extension("seg");
                if (seg.exists() || seg.with_extension("idx").exists())
                    && let Err(e) = remove(&seg)
                {
                    eprintln!("ttxd: finish expiring {}: {e}", seg.display());
                }
            }
        }
    }
}

/// `20G`, `512M`, or bytes.
pub fn parse_size(s: &str) -> Option<u64> {
    let (n, mult) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => {
            let (n, unit) = s.split_at(i);
            let mult = match unit {
                "K" | "k" => 1 << 10,
                "M" | "m" => 1 << 20,
                "G" | "g" => 1 << 30,
                "T" | "t" => 1 << 40,
                _ => return None,
            };
            (n, mult)
        }
        None => (s, 1),
    };
    n.parse::<u64>().ok()?.checked_mul(mult)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A recording with segments of `len` bytes, oldest first by mtime.
    fn recording(data: &Path, id: &str, segs: &[&str], len: usize) -> PathBuf {
        let d = data.join("terminals").join(id);
        fs::create_dir_all(&d).expect("mkdir");
        for (i, s) in segs.iter().enumerate() {
            let p = d.join(format!("{s}.seg"));
            fs::write(&p, vec![0u8; len]).expect("write");
            let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 + i as u64);
            fs::File::options()
                .write(true)
                .open(&p)
                .expect("open")
                .set_modified(t)
                .expect("mtime");
        }
        d
    }

    fn rendered(data: &Path, id: &str, upto: &str) {
        let t = data.join("text").join("terminals").join(id);
        fs::create_dir_all(&t).expect("mkdir");
        fs::write(t.join(tombstone::RENDERED), format!("{upto}.seg")).expect("watermark");
    }

    #[test]
    fn the_oldest_rendered_go_first_and_never_a_newest_segment() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &["a1", "a2", "a3"], 100);
        let b = recording(data.path(), "B", &["b1"], 100);
        rendered(data.path(), "A", "a2");
        // 400 held, cap 250: a1 and a2 go (rendered), a3 and b1 are newest.
        let open = Mutex::default();
        let (gone, _) = evict(data.path(), 250, 7, &open, None, None).expect("evict");
        assert_eq!(
            gone,
            vec![(a.join("a1.seg"), true), (a.join("a2.seg"), true)]
        );
        assert!(a.join("a1.expired").exists() && !a.join("a1.seg").exists());
        assert!(a.join("a3.seg").exists() && b.join("b1.seg").exists());
        // Under the cap: nothing more.
        assert!(
            evict(data.path(), 250, 8, &open, None, None)
                .expect("again")
                .0
                .is_empty()
        );
    }

    #[test]
    fn unrendered_raw_waits_until_the_hard_limit() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &["a1", "a2", "a3"], 100);
        let open = Mutex::default();
        // No watermark: 300 held, cap 250, hard 312: nothing goes.
        assert!(
            evict(data.path(), 250, 7, &open, None, None)
                .expect("evict")
                .0
                .is_empty()
        );
        // Cap 200, hard 250: the oldest goes, marked unrendered.
        assert_eq!(
            evict(data.path(), 200, 7, &open, None, None)
                .expect("evict")
                .0,
            vec![(a.join("a1.seg"), false)]
        );
        let why = fs::read_to_string(a.join("a1.expired")).expect("marker");
        assert!(why.contains("before its text was logged"), "{why}");
    }

    #[test]
    fn retention_can_expire_a_closed_recordings_only_segment() {
        let data = tempfile::tempdir().expect("tempdir");
        let closed_id = Id::from_u128(1).to_string();
        let active_id = Id::from_u128(2);
        let closed = recording(data.path(), &closed_id, &["only"], 100);
        let active = recording(data.path(), &active_id.to_string(), &["only"], 100);
        rendered(data.path(), &closed_id, "only");
        rendered(data.path(), &active_id.to_string(), "only");
        let owned = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(3).to_string());
        fs::create_dir_all(&owned).expect("owned recording");
        fs::write(owned.join("only.seg"), [0; 100]).expect("owned segment");
        let open = Mutex::new(HashSet::from([active_id]));

        let (gone, held) = evict(data.path(), 100, 7, &open, None, None).expect("evict");
        assert_eq!(gone, [(closed.join("only.seg"), true)]);
        assert_eq!(
            held, 200,
            "the remaining protected bytes explain the overage"
        );
        assert!(active.join("only.seg").exists());
        assert!(owned.join("only.seg").exists());
    }

    #[test]
    fn a_closed_shells_observed_copy_goes_before_anything_held_once() {
        // (closure marker, uid on the daemon's record, start on it, terminal open) -> the copy goes
        let rows: [(&[u8], u32, u64, bool, bool); 5] = [
            (b"", 1000, 77, false, true),
            (tombstone::PRIVATE_INTERRUPTED, 1000, 77, false, false),
            (b"", 1001, 77, false, false),
            // A record that never learnt the proxy's start could be an earlier process at that pid.
            (b"", 1000, 0, false, false),
            (b"", 1000, 77, true, false),
        ];
        for (closure, uid, start, live, copy_goes) in rows {
            let data = tempfile::tempdir().expect("tempdir");
            let root = data.path();
            let (older, twin) = (Id::from_u128(1), Id::from_u128(2));
            let once = recording(root, &older.to_string(), &["only"], 100);
            rendered(root, &older.to_string(), "only");
            // Newer than what is held once, and never indexed: it would be the last to go.
            let copy = recording(root, &twin.to_string(), &["zero", "only"], 50);
            let spool = root.join("owned/1000").join(Id::from_u128(3).to_string());
            fs::create_dir_all(&spool).expect("owned recording");
            fs::write(spool.join("only.seg"), [0; 100]).expect("owned segment");
            fs::write(spool.join(".private-owner"), "boot-1 4242 77\n").expect("binding");
            fs::write(spool.join(tombstone::PRIVATE_CLOSED), closure).expect("closure");
            // The daemon's own record of whose proxy the copy's terminal belonged to.
            let owners = crate::delete::Owners::from([(
                twin.to_string(),
                vec![ttx_frame::v1::Owner {
                    id: twin.to_bytes().to_vec(),
                    uids: vec![uid],
                    how: "exec".into(),
                    proxy_pid: 4242,
                    proxy_start: start,
                    boot_id: "boot-1".into(),
                }],
            )]);
            let open = Mutex::new(if live {
                HashSet::from([twin])
            } else {
                HashSet::new()
            });

            let (gone, _) = evict(root, 250, 7, &open, None, Some(&owners)).expect("evict");
            let want = if copy_goes {
                copy.join("zero.seg")
            } else {
                once.join("only.seg")
            };
            assert_eq!(
                gone,
                [(want, true)],
                "{closure:?} uid {uid} start {start} live {live}"
            );
            assert!(spool.join("only.seg").exists());
            if copy_goes {
                let why = fs::read_to_string(copy.join("zero.expired")).expect("marker");
                assert!(why.contains("saved these bytes too"), "{why}");
            }
        }
    }

    #[test]
    fn runs_count_against_the_cap_and_only_a_sealed_one_goes() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let run = |id: u128, sealed: bool| {
            let dir = root.join("runs/1000").join(Id::from_u128(id).to_string());
            fs::create_dir_all(&dir).expect("run");
            fs::write(dir.join("only.seg"), [0; 100]).expect("segment");
            if sealed {
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
            }
            dir
        };
        let (sealed, open_run) = (run(1, true), run(2, false));
        // Not a user's directory: nothing under it is a run, or anything else.
        fs::create_dir_all(root.join("runs/lost+found/x")).expect("stray");
        let open = Mutex::default();
        // Under the cap, both are held and counted.
        assert_eq!(
            evict(root, 500, 7, &open, None, None).expect("scan"),
            (vec![], 200)
        );
        // Past the hard limit, and still past it with the sealed one gone: that one goes
        // (unlogged, as the indexer has not been here), and the one still written to stays
        // however far over the store is.
        let (gone, held) = evict(root, 50, 8, &open, None, None).expect("evict");
        assert_eq!(gone, [(sealed.join("only.seg"), false)]);
        assert_eq!(held, 100);
        assert!(sealed.join("only.expired").is_file() && open_run.join("only.seg").is_file());
        assert_eq!(run_owner(&sealed), Some(1000));
        assert_eq!(run_owner(&root.join("owned/1000/x")), None);
        assert_eq!(run_owner(&root.join("terminals/x")), None);
    }

    #[test]
    fn a_users_runs_past_their_own_cap_go_oldest_first_whatever_the_store_holds() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        // Sparse: a length with nothing behind it, which is all the pass reads.
        let run = |uid: u32, id: u128, sealed: bool| {
            let dir = root
                .join("runs")
                .join(uid.to_string())
                .join(Id::from_u128(id).to_string());
            fs::create_dir_all(&dir).expect("run");
            let segment = fs::File::create(dir.join("only.seg")).expect("segment");
            segment.set_len(RUN_CAP / 3 + 1).expect("length");
            segment
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 + id as u64))
                .expect("mtime");
            if sealed {
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
            }
            dir
        };
        // One user over the cap with two sealed runs and one open; another under it.
        let (oldest, newer, open_run) =
            (run(1000, 1, true), run(1000, 2, true), run(1000, 3, false));
        let other = run(1001, 0, true);
        let before: u64 = 4 * (RUN_CAP / 3 + 1);
        let (gone, held) = evict(root, u64::MAX, 7, &Mutex::default(), None, None).expect("evict");
        // Not counted as taken by the raw cap, which the store is nowhere near.
        assert!(gone.is_empty());
        assert_eq!(held, before - (RUN_CAP / 3 + 1));
        let why = fs::read_to_string(oldest.join("only.expired")).expect("marker");
        assert!(why.contains("a user's cap for runs"), "{why}");
        // Two of that user's are left, which is under the cap; the other user's is untouched.
        for kept in [&newer, &open_run, &other] {
            assert!(kept.join("only.seg").is_file(), "{}", kept.display());
        }
    }

    #[test]
    fn managed_only_segment_expires_after_closure_and_rendering() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let closed = root.join("owned/1000").join(Id::from_u128(4).to_string());
        let active = root.join("owned/1000").join(Id::from_u128(5).to_string());
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
        let pid = std::process::id();
        let start = crate::live::start_ticks(pid).expect("test process start");
        for (dir, producer_start) in [(&closed, start + 1), (&active, start)] {
            fs::create_dir_all(dir).expect("recording directory");
            fs::write(dir.join("only.seg"), [0; 100]).expect("owned segment");
            fs::write(
                dir.join(".private-owner"),
                format!("{} {pid} {producer_start}\n", boot.trim()),
            )
            .expect("binding");
        }
        let open = Mutex::default();
        assert!(
            evict(root, 170, 7, &open, None, None)
                .expect("scan")
                .0
                .is_empty()
        );
        assert!(closed.join(tombstone::PRIVATE_CLOSED).is_file());
        assert!(!active.join(tombstone::PRIVATE_CLOSED).exists());

        for dir in [&closed, &active] {
            let text = root
                .join("text")
                .join(dir.strip_prefix(root).expect("owned path"));
            fs::create_dir_all(&text).expect("text directory");
            fs::write(text.join(tombstone::RENDERED), "only.seg").expect("watermark");
        }
        let (gone, held) = evict(root, 170, 8, &open, None, None).expect("evict");
        assert_eq!(gone, [(closed.join("only.seg"), true)]);
        assert_eq!(held, 100);
        assert!(closed.join("only.expired").is_file());
        assert!(active.join("only.seg").is_file());
    }

    #[test]
    fn an_interrupted_eviction_is_finished() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &["a1", "a2"], 10);
        fs::write(a.join("a1.expired"), "retention").expect("marker");
        finish(data.path());
        assert!(!a.join("a1.seg").exists());
        assert!(a.join("a2.seg").exists());
    }

    #[test]
    fn sizes_read_with_units() {
        assert_eq!(parse_size("20G"), Some(20 << 30));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("100"), Some(100));
        assert_eq!(parse_size("1X"), None);
    }

    #[test]
    fn derived_text_past_its_cap_goes_oldest_first_but_never_a_logs_newest() {
        let data = tempfile::tempdir().expect("tempdir");
        let t = data.path().join("text").join("terminals").join("A");
        fs::create_dir_all(&t).expect("mkdir");
        for (i, s) in ["t1", "t2", "t3"].iter().enumerate() {
            let p = t.join(format!("{s}.seg"));
            fs::write(&p, vec![0u8; 100]).expect("write");
            fs::File::options()
                .write(true)
                .open(&p)
                .expect("open")
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(10 + i as u64))
                .expect("mtime");
        }
        assert_eq!(evict_text(data.path(), 1_000, 7).expect("under"), (0, 300));
        assert_eq!(evict_text(data.path(), 150, 7).expect("over"), (2, 100));
        assert!(t.join("t1.expired").exists() && t.join("t2.expired").exists());
        assert!(t.join("t3.seg").exists());
    }

    #[test]
    fn a_users_oldest_finished_output_goes_past_their_cap_and_says_so() {
        use ttx_log::piped::{self, Kind, Record};
        let data = tempfile::tempdir().expect("tempdir");
        let run = data.path().join("runs/1000/01JRUN0000000000000000000A");
        fs::create_dir_all(&run).expect("run");
        let file = |cid: u64, end: bool| {
            let mut bytes = Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: Kind::Data,
                data: vec![b'x'; 100],
            }
            .encode();
            if end {
                bytes.extend(
                    Record {
                        ts_unix_ns: 2,
                        offset: 100,
                        kind: Kind::End,
                        data: Vec::new(),
                    }
                    .encode(),
                );
            }
            fs::write(piped::path(&run, cid, 0), bytes).expect("write");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        // The oldest is still being written: the next oldest goes instead.
        file(1, false);
        file(2, true);
        file(3, true);
        let (gone, held) = evict_output(data.path(), 300, 7).expect("evict");
        assert_eq!(gone, 1);
        assert!(piped::path(&run, 1, 0).exists() && !piped::path(&run, 2, 0).exists());
        assert_eq!(piped::find(&run, 2, 0), piped::Found::Expired);
        assert_eq!(held, 124 + 148);
    }
}
