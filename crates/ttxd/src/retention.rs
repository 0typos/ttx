//! Retention (decisions 13 and 30): raw segments over the size cap go,
//! oldest first across every terminal, by the daemon's own copy's mtime (a
//! spool names its segments as it likes). Never a terminal's newest
//! segment, which may still be written; only segments whose text the
//! indexer has logged (at or below its `rendered` watermark), unless the
//! store is past the hard limit, when the oldest go anyway, marked
//! unrendered. Each leaves `<segment id>.expired`, synced before the
//! segment and its index are removed; host segments are never taken.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ttx_log::tombstone;

const EVERY: Duration = Duration::from_secs(60);

/// A raw segment that could go.
#[derive(Debug)]
struct Candidate {
    seg: PathBuf,
    mtime: SystemTime,
    bytes: u64,
    rendered: bool,
}

pub fn spawn(
    data: PathBuf,
    cap: u64,
    mirror: Arc<Mutex<()>>,
    health: Arc<crate::health::Health>,
    stop: &'static AtomicBool,
) -> std::io::Result<()> {
    finish(&data);
    std::thread::Builder::new()
        .name("ttxd-retention".into())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(EVERY);
                // A mirror pass and an eviction wait for each other.
                let _pass = mirror
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                match evict(&data, cap, now) {
                    Ok(gone) => {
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
                    }
                    Err(e) => health.emit("retention-failed", 1, &format!("retention failed: {e}")),
                }
            }
        })?;
    Ok(())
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
    for uid in dirs(&data.join("owned")) {
        out.extend(dirs(&uid));
    }
    out.retain(|d| !tombstone::is_tombstoned(d));
    out
}

/// Evict until the raw is under `cap`; the segments evicted, each with
/// whether its text had been logged.
fn evict(data: &Path, cap: u64, now_ns: u128) -> std::io::Result<Vec<(PathBuf, bool)>> {
    let mut held = 0u64;
    let mut candidates = Vec::new();
    for dir in recordings(data) {
        let mut segs: Vec<(PathBuf, fs::Metadata)> = fs::read_dir(&dir)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .filter_map(|p| fs::metadata(&p).ok().map(|m| (p, m)))
            .collect();
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        // The indexer's notes on it, by its directory under the store. A
        // copy of an owned recording has none: that it is a copy rests on
        // a spool's say-so, so its raw goes only at the hard limit.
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
            if i == newest {
                continue;
            }
            let rendered = watermark
                .as_ref()
                .is_some_and(|w| seg.file_name().is_some_and(|n| n <= w.as_os_str()));
            candidates.push(Candidate {
                seg,
                mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                bytes,
                rendered,
            });
        }
    }
    if held <= cap {
        return Ok(Vec::new());
    }
    candidates.sort_by_key(|c| c.mtime);
    // Past this, text not yet logged goes too, rather than the disk.
    let hard = cap.saturating_add(cap / 4);
    let mut out = Vec::new();
    for pass_unrendered in [false, true] {
        for c in &candidates {
            if held <= cap || (pass_unrendered && held <= hard) {
                break;
            }
            if c.rendered == pass_unrendered || out.iter().any(|(s, _)| s == &c.seg) {
                continue;
            }
            let why = if c.rendered {
                format!("retention at {now_ns}: over the raw cap of {cap} bytes\n")
            } else {
                format!("retention at {now_ns}: over the hard limit, before its text was logged\n")
            };
            expire(&c.seg, &why)?;
            held = held.saturating_sub(c.bytes);
            out.push((c.seg.clone(), c.rendered));
        }
    }
    Ok(out)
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
        let gone = evict(data.path(), 250, 7).expect("evict");
        assert_eq!(
            gone,
            vec![(a.join("a1.seg"), true), (a.join("a2.seg"), true)]
        );
        assert!(a.join("a1.expired").exists() && !a.join("a1.seg").exists());
        assert!(a.join("a3.seg").exists() && b.join("b1.seg").exists());
        // Under the cap: nothing more.
        assert!(evict(data.path(), 250, 8).expect("again").is_empty());
    }

    #[test]
    fn unrendered_raw_waits_until_the_hard_limit() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &["a1", "a2", "a3"], 100);
        // No watermark: 300 held, cap 250, hard 312: nothing goes.
        assert!(evict(data.path(), 250, 7).expect("evict").is_empty());
        // Cap 200, hard 250: the oldest goes, marked unrendered.
        assert_eq!(
            evict(data.path(), 200, 7).expect("evict"),
            vec![(a.join("a1.seg"), false)]
        );
        let why = fs::read_to_string(a.join("a1.expired")).expect("marker");
        assert!(why.contains("before its text was logged"), "{why}");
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
}
