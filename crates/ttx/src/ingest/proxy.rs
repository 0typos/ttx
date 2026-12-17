//! Identify the daemon's observed copy of an owned shell before rendering it.
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Reader;

/// Candidate writer PIDs grouped by boot. A boot without a proxy needs no scan.
pub(crate) type ProxyPids = HashMap<String, HashSet<u32>>;

/// Proxy PIDs of every owned recording among `dirs`.
pub(crate) fn owned_proxies(dirs: &[String]) -> ProxyPids {
    OwnedProxies::default().read(dirs)
}

/// What [`owned_proxies`] found, kept by recording directory between reads: a recording's
/// terminal frame is its first and is never rewritten, so each is opened once, not at every
/// pass of an indexer that stays up. A recording stays in the answer while its directory
/// does, so also once it is deleted or its first segment has expired, where a fresh read
/// would no longer find it: the answer only ever leaves more observed copies out.
#[derive(Default)]
pub(crate) struct OwnedProxies {
    /// By directory: the proxy, or none where the first frame names none.
    seen: HashMap<PathBuf, Option<(String, u32)>>,
}

impl OwnedProxies {
    /// (boot id, proxy pid) of every owned recording among `dirs` now: one no longer listed
    /// is forgotten, and one whose first frame could not be read yet is tried again.
    pub(crate) fn read(&mut self, dirs: &[String]) -> ProxyPids {
        let mut listed = HashSet::new();
        for dir in dirs {
            if Path::new(dir).is_symlink() {
                continue;
            }
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    continue;
                }
                let t = entry.path();
                if !self.seen.contains_key(&t)
                    && let Some(proxy) = owned_proxy(&t)
                {
                    self.seen.insert(t.clone(), proxy);
                }
                listed.insert(t);
            }
        }
        self.seen.retain(|dir, _| listed.contains(dir));
        let mut by_boot = ProxyPids::new();
        for (boot, pid) in self.seen.values().flatten() {
            if let Some(pids) = by_boot.get_mut(boot) {
                pids.insert(*pid);
            } else {
                by_boot.insert(boot.clone(), HashSet::from([*pid]));
            }
        }
        by_boot
    }
}

/// The boot id and proxy pid in an owned recording's terminal frame, the first frame of its
/// first segment: none inside where that frame is something else or names no proxy, and
/// none at all while there is no frame to read.
fn owned_proxy(recording: &Path) -> Option<Option<(String, u32)>> {
    let first = fs::read_dir(recording)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .min()?;
    let payload = Reader::open(&first).ok()?.next()?.ok()?;
    Some(match ttx_frame::decode(&payload).ok()? {
        v1::Frame {
            body: Some(Body::Terminal(term)),
            ..
        } if term.proxy_pid != 0 => Some((term.boot_id, term.proxy_pid)),
        _ => None,
    })
}

/// The process that first wrote this observed terminal's master.
pub(crate) fn first_master_writer(segments: &[PathBuf]) -> Option<u32> {
    segments.iter().find_map(|seg| writer_in(seg))
}

fn writer_in(path: &Path) -> Option<u32> {
    master_writer(&mut Reader::open(path).ok()?).ok()?
}

/// Leave the reader at a complete frame boundary, including on a torn tail.
fn master_writer(reader: &mut Reader) -> Result<Option<u32>, ttx_log::ReadError> {
    let mut payload = Vec::new();
    while let Some(read) = reader.next_into(&mut payload) {
        read?;
        if let Ok(v1::Frame {
            body: Some(Body::Input(i)),
            ..
        }) = ttx_frame::decode(&payload)
            && let Some(w) = i.writer
        {
            return Ok(Some(w.tgid));
        }
    }
    Ok(None)
}

/// A first-segment scan belongs to an open PTY and holds no file or payload.
/// Recheck the PID against the current proxy set on each visit.
pub(crate) struct WriterScan {
    id: Id,
    dev: u64,
    ino: u64,
    len: u64,
    changed: (i64, i64),
    through: u64,
    pid: Option<u32>,
}

impl WriterScan {
    /// The daemon checks only the first retained raw segment.
    pub(crate) fn matches(
        saved: &mut Option<Self>,
        first: &Path,
        candidates: &HashSet<u32>,
    ) -> bool {
        let prior = saved.take();
        let Some(next) = Self::advance(first, prior.as_ref()) else {
            return false;
        };
        if let Some(pid) = next.pid.filter(|pid| candidates.contains(pid)) {
            // COPY suppresses future indexing. Never commit it on cached
            // evidence alone, even after an unexpected in-place rewrite.
            return prior.is_none() || writer_in(first) == Some(pid);
        }
        *saved = Some(next);
        false
    }

    fn advance(path: &Path, previous: Option<&Self>) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;

        let id = ttx_log::segment_id(path)?;
        let m = fs::symlink_metadata(path).ok().filter(|m| m.is_file())?;
        let changed = (m.ctime(), m.ctime_nsec());

        // The daemon only appends to a complete prefix. Sealing replaces
        // the inode. Rewriting that prefix in place while growing the file
        // would make a negative result stale until the session is reopened.
        let previous = previous.filter(|old| {
            old.id == id
                && old.dev == m.dev()
                && old.ino == m.ino()
                && (old.len < m.len() || (old.len == m.len() && old.changed == changed))
        });
        let mut next = Self {
            id,
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            changed,
            through: previous.map_or(0, |old| old.through),
            pid: previous.and_then(|old| old.pid),
        };
        if next.pid.is_none() && previous.is_none_or(|old| old.len != m.len()) {
            let mut reader = Reader::open_at(path, next.through).ok()?;
            if reader.stream() != id {
                return None;
            }
            next.pid = match master_writer(&mut reader) {
                Ok(pid) => pid,
                Err(ttx_log::ReadError::Truncated { .. }) => None,
                Err(_) => return None,
            };
            next.through = reader.offset();
        }
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn input(pid: u32) -> Vec<u8> {
        ttx_frame::encode(&v1::Frame {
            body: Some(Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    tgid: pid,
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        })
    }

    fn make(path: &Path, id: Id, pid: Option<u32>, extra: usize) {
        let mut writer = ttx_log::Writer::create(path, id).unwrap();
        if let Some(pid) = pid {
            writer.append(&input(pid)).unwrap();
        }
        if extra != 0 {
            writer
                .append(&ttx_frame::encode(&v1::Frame {
                    body: Some(Body::Output(v1::Output {
                        data: vec![b'x'; extra],
                        ..Default::default()
                    })),
                    ..Default::default()
                }))
                .unwrap();
        }
        writer.sync().unwrap();
    }

    #[test]
    fn simultaneous_proxies_share_their_boot_and_other_boots_stay_separate() {
        let tmp = tempfile::tempdir().unwrap();
        for (n, boot, pid) in [(1, "current", 11), (2, "current", 12), (3, "old", 11)] {
            let id = Id::from_u128(n);
            let dir = tmp.path().join(id.to_string());
            fs::create_dir(&dir).unwrap();
            let mut w = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
            w.append(&ttx_frame::encode(&v1::Frame {
                body: Some(Body::Terminal(v1::Terminal {
                    boot_id: boot.into(),
                    proxy_pid: pid,
                    ..Default::default()
                })),
                ..Default::default()
            }))
            .unwrap();
            w.sync().unwrap();
        }
        let pids = owned_proxies(&[tmp.path().display().to_string()]);
        assert_eq!(pids["current"], HashSet::from([11, 12]));
        assert_eq!(pids["old"], HashSet::from([11]));
    }

    #[test]
    fn a_partial_first_input_is_retried_at_its_frame_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        let id = Id::from_u128(1);
        let path = tmp.path().join(format!("{id}.seg"));
        let mut raw = ttx_log::Writer::create(&path, id).unwrap();
        raw.append(&ttx_frame::encode(&v1::Frame::default()))
            .unwrap();
        raw.sync().unwrap();
        let before = path.metadata().unwrap().len();
        raw.append(&input(41)).unwrap();
        raw.append(&input(42)).unwrap();
        raw.sync().unwrap();
        drop(raw);
        let complete = fs::read(&path).unwrap();
        fs::write(&path, &complete[..before as usize + 4]).unwrap();
        let mut scan = None;
        let later = HashSet::from([42]);
        assert!(!WriterScan::matches(&mut scan, &path, &later));
        assert_eq!(scan.as_ref().unwrap().through, before);
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&complete[before as usize + 4..])
            .unwrap();
        assert!(!WriterScan::matches(&mut scan, &path, &later));
        assert_eq!(scan.as_ref().unwrap().pid, Some(41));
        assert!(WriterScan::matches(&mut scan, &path, &HashSet::from([41])));
    }

    #[test]
    fn a_prior_cursor_does_not_cross_replacement_truncation_or_sealing() {
        let tmp = tempfile::tempdir().unwrap();
        let id = Id::from_u128(2);
        let path = tmp.path().join(format!("{id}.seg"));
        let mut scan = None;
        let candidates = HashSet::from([41]);
        make(&path, id, Some(42), 8192);
        assert!(!WriterScan::matches(&mut scan, &path, &candidates));
        let replacement = tmp.path().join("replacement");
        make(&replacement, id, Some(41), 8192);
        assert_eq!(
            path.metadata().unwrap().len(),
            replacement.metadata().unwrap().len()
        );
        fs::rename(&replacement, &path).unwrap();
        assert!(WriterScan::matches(&mut scan, &path, &candidates));

        let other = HashSet::from([42]);
        assert!(!WriterScan::matches(&mut scan, &path, &other));
        let scratch = tempfile::tempdir_in(tmp.path()).unwrap();
        assert!(
            ttx_log::Sealing::prepare(&path, scratch.path())
                .unwrap()
                .unwrap()
                .commit()
                .unwrap()
        );
        assert!(!WriterScan::matches(&mut scan, &path, &other));
        assert_eq!(scan.as_ref().unwrap().pid, Some(41));
        make(&replacement, id, Some(42), 0);
        fs::write(&path, fs::read(&replacement).unwrap()).unwrap();
        assert!(WriterScan::matches(&mut scan, &path, &other));
    }

    #[test]
    fn a_cached_pid_cannot_authorize_a_copy_after_an_in_place_rewrite() {
        let tmp = tempfile::tempdir().unwrap();
        let id = Id::from_u128(3);
        let path = tmp.path().join(format!("{id}.seg"));
        let mut scan = None;
        make(&path, id, Some(41), 0);
        assert!(!WriterScan::matches(&mut scan, &path, &HashSet::from([42])));

        // An in-place rewrite that also grows has the stamp of a normal append.
        let other = tmp.path().join("longer");
        make(&other, id, Some(42), 512);
        fs::write(&path, fs::read(&other).unwrap()).unwrap();
        assert!(!WriterScan::matches(&mut scan, &path, &HashSet::from([41])));
        assert!(WriterScan::matches(&mut scan, &path, &HashSet::from([42])));
    }
}
