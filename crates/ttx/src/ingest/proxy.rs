//! Identify the daemon's observed copy of an owned shell before rendering it.
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Reader;

/// Candidate writers by boot and PID. A boot without a proxy needs no scan.
pub(crate) type ProxyPids = HashMap<String, HashMap<u32, Vec<Proxy>>>;

/// One `ttx shell` proxy, as its recording's first frame says. A PID is reused within a boot,
/// so it alone does not say which process wrote to a terminal.
#[derive(Clone, Debug, Default)]
pub(crate) struct Proxy {
    /// Its start in clock ticks since boot, or 0 where that is not known.
    pub(crate) start: u64,

    /// When its recording began (monotonic), before it could write to the terminal it
    /// opened, or 0 where that is not known.
    pub(crate) since: u64,

    /// Its recording.
    pub(crate) dir: PathBuf,

    /// The last terminal compared with that recording, and whether it holds all of it.
    compared: Arc<Mutex<Option<(Compared, bool)>>>,
}

/// The same process and recording, whatever was asked of it.
#[cfg(test)]
impl PartialEq for Proxy {
    fn eq(&self, other: &Self) -> bool {
        (self.start, self.since, &self.dir) == (other.start, other.since, &other.dir)
    }
}

impl Proxy {
    pub(crate) fn new(start: u64, since: u64, dir: PathBuf) -> Self {
        Self {
            start,
            since,
            dir,
            compared: Arc::default(),
        }
    }

    /// Whether its recording, in these segments, holds everything this terminal shows, which
    /// nobody typed in. Both are read for it, once for each length they have.
    pub(crate) fn holds_all_of(&self, terminal: &Segments, recording: &Segments) -> bool {
        let Ok(mut compared) = self.compared.lock() else {
            return false;
        };
        let asked = (terminal.clone(), recording.clone());
        match &*compared {
            Some((before, held)) if *before == asked => *held,
            _ => {
                let held = shows_no_more(terminal, recording).unwrap_or(false);
                *compared = Some((asked, held));
                held
            }
        }
    }
}

/// A recording's segments in order, each with its length.
pub(crate) type Segments = Vec<(PathBuf, u64)>;

/// A terminal and a recording, as they were when compared.
type Compared = (Segments, Segments);

/// Whether a terminal without input shows only what the recording begins with. None where
/// either cannot be read that far.
fn shows_no_more(terminal: &Segments, recording: &Segments) -> Option<bool> {
    let mut recorded = Shown::new(recording);
    let mut ahead = Vec::new();
    let mut shown = Shown::new(terminal);
    while let Some(output) = shown.next()? {
        while ahead.len() < output.len() {
            let Some(more) = recorded.next()? else {
                return Some(false);
            };
            ahead.extend(more);
        }
        if !ahead.starts_with(&output) {
            return Some(false);
        }
        ahead.drain(..output.len());
    }
    Some(!shown.typed_in)
}

/// The output in some segments, frame by frame, and no further than their lengths. Without carriage returns: the terminal adds
/// them on the way to `ttx`, and the daemon sees the bytes before.
struct Shown<'a> {
    segments: std::slice::Iter<'a, (PathBuf, u64)>,
    reader: Option<Reader>,
    payload: Vec<u8>,
    typed_in: bool,
}

impl<'a> Shown<'a> {
    fn new(segments: &'a Segments) -> Self {
        Self {
            segments: segments.iter(),
            reader: None,
            payload: Vec::new(),
            typed_in: false,
        }
    }

    /// The next frame's output: none inside at the end, and none at all where it cannot be
    /// read.
    fn next(&mut self) -> Option<Option<Vec<u8>>> {
        loop {
            let Some(reader) = &mut self.reader else {
                let Some((path, len)) = self.segments.next() else {
                    return Some(None);
                };
                self.reader = Some(Reader::open_bounded(path, *len).ok()?);
                continue;
            };
            let Some(read) = reader.next_into(&mut self.payload) else {
                self.reader = None;
                continue;
            };
            read.ok()?;
            match ttx_frame::decode(&self.payload).ok()?.body {
                Some(Body::Output(mut output)) => {
                    output.data.retain(|byte| *byte != b'\r');
                    return Some(Some(output.data));
                }
                Some(Body::Input(_)) => self.typed_in = true,
                _ => {}
            }
        }
    }
}

/// Who first wrote a terminal's master, and when (monotonic, 0 where not known).
type FirstWrite = (u32, u64);

/// Whether one of these proxies can be who made that first write. `owner` is the proxy's start
/// as the daemon recorded it at the terminal's release, where it did.
fn can_be(proxies: &HashMap<u32, Vec<Proxy>>, (pid, at): FirstWrite, owner: Option<u64>) -> bool {
    let known_apart = |a: u64, b: u64| a != 0 && b != 0 && a != b;
    proxies.get(&pid).is_some_and(|proxies| {
        proxies.iter().any(|proxy| {
            (at == 0 || proxy.since <= at) && !known_apart(proxy.start, owner.unwrap_or(0))
        })
    })
}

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
    seen: HashMap<PathBuf, Option<(String, u32, Proxy)>>,
}

impl OwnedProxies {
    /// The proxy of every owned recording among `dirs` now: one no longer listed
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
        for (boot, pid, proxy) in self.seen.values().flatten() {
            if !by_boot.contains_key(boot) {
                by_boot.insert(boot.clone(), HashMap::new());
            }
            if let Some(pids) = by_boot.get_mut(boot) {
                pids.entry(*pid).or_default().push(proxy.clone());
            }
        }
        by_boot
    }
}

/// The boot id, pid and process of the proxy in an owned recording's terminal frame, the first
/// frame of its first segment: none inside where that frame is something else or names no proxy, and
/// none at all while there is no frame to read.
fn owned_proxy(recording: &Path) -> Option<Option<(String, u32, Proxy)>> {
    let first = fs::read_dir(recording)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .min()?;
    let payload = Reader::open(&first).ok()?.next()?.ok()?;
    Some(match ttx_frame::decode(&payload).ok()? {
        v1::Frame {
            time,
            body: Some(Body::Terminal(term)),
        } if term.proxy_pid != 0 => {
            let since = time.map_or(0, |time| time.mono_ns);
            let proxy = Proxy::new(term.proxy_start, since, recording.to_owned());
            Some((term.boot_id, term.proxy_pid, proxy))
        }
        _ => None,
    })
}

/// Whether the process that first wrote this observed terminal's master can be one of these
/// proxies.
pub(crate) fn first_written_by(
    segments: &[PathBuf],
    proxies: &HashMap<u32, Vec<Proxy>>,
    owner: Option<u64>,
) -> bool {
    first_write(segments).is_some_and(|first| can_be(proxies, first, owner))
}

/// The same of every boot's proxies, where the terminal's own boot is not known yet.
pub(crate) fn first_written_by_any(segments: &[PathBuf], owned: &ProxyPids) -> bool {
    !owned.is_empty()
        && first_write(segments)
            .is_some_and(|first| owned.values().any(|proxies| can_be(proxies, first, None)))
}

/// The PID whose process first wrote this terminal, where it was one of these proxies' too and
/// the process was none of them: it wrote before any of them was there. None where either is
/// not known.
pub(crate) fn first_written_by_another(
    segments: &[PathBuf],
    proxies: &HashMap<u32, Vec<Proxy>>,
) -> Option<u32> {
    let first = first_write(segments)?;
    (proxies.contains_key(&first.0) && !can_be(proxies, first, None)).then_some(first.0)
}

fn first_write(segments: &[PathBuf]) -> Option<FirstWrite> {
    segments.iter().find_map(|seg| writer_in(seg))
}

fn writer_in(path: &Path) -> Option<FirstWrite> {
    master_writer(&mut Reader::open(path).ok()?).ok()?
}

/// Leave the reader at a complete frame boundary, including on a torn tail.
fn master_writer(reader: &mut Reader) -> Result<Option<FirstWrite>, ttx_log::ReadError> {
    let mut payload = Vec::new();
    while let Some(read) = reader.next_into(&mut payload) {
        read?;
        if let Ok(v1::Frame {
            time,
            body: Some(Body::Input(i)),
        }) = ttx_frame::decode(&payload)
            && let Some(w) = i.writer
        {
            return Ok(Some((w.tgid, time.map_or(0, |time| time.mono_ns))));
        }
    }
    Ok(None)
}

/// A first-segment scan belongs to an open PTY and holds no file or payload.
/// Recheck the writer against the current proxy set on each visit.
pub(crate) struct WriterScan {
    id: Id,
    dev: u64,
    ino: u64,
    len: u64,
    changed: (i64, i64),
    through: u64,
    writer: Option<FirstWrite>,
}

impl WriterScan {
    /// The daemon checks only the first retained raw segment.
    pub(crate) fn matches(
        saved: &mut Option<Self>,
        first: &Path,
        proxies: &HashMap<u32, Vec<Proxy>>,
        owner: Option<u64>,
    ) -> bool {
        let prior = saved.take();
        let Some(next) = Self::advance(first, prior.as_ref()) else {
            return false;
        };
        if let Some(writer) = next.writer.filter(|first| can_be(proxies, *first, owner)) {
            // COPY suppresses future indexing. Never commit it on cached
            // evidence alone, even after an unexpected in-place rewrite.
            return prior.is_none() || writer_in(first) == Some(writer);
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
            writer: previous.and_then(|old| old.writer),
        };
        if next.writer.is_none() && previous.is_none_or(|old| old.len != m.len()) {
            let mut reader = Reader::open_at(path, next.through).ok()?;
            if reader.stream() != id {
                return None;
            }
            next.writer = match master_writer(&mut reader) {
                Ok(writer) => writer,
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

    /// Proxies of these PIDs, of which no more is known.
    fn pids<const N: usize>(pids: [u32; N]) -> HashMap<u32, Vec<Proxy>> {
        pids.map(|pid| (pid, vec![Proxy::default()])).into()
    }

    #[test]
    fn a_reused_pid_is_not_the_proxy_that_had_it() {
        let shell = |start, since| {
            HashMap::from([(
                41,
                vec![Proxy {
                    start,
                    since,
                    ..Default::default()
                }],
            )])
        };
        // Written before that `ttx shell` was there: another process had the number.
        assert!(!can_be(&shell(7, 100), (41, 99), None));
        assert!(can_be(&shell(7, 100), (41, 100), None));
        // Written later, by a process the daemon knew to have started at another time.
        assert!(!can_be(&shell(7, 100), (41, 200), Some(8)));
        assert!(can_be(&shell(7, 100), (41, 200), Some(7)));
        // One of the two that had the number is enough, and what is not known decides nothing.
        let two = HashMap::from([(
            41,
            vec![
                Proxy {
                    start: 9,
                    since: 300,
                    ..Default::default()
                },
                Proxy {
                    start: 7,
                    since: 100,
                    ..Default::default()
                },
            ],
        )]);
        assert!(can_be(&two, (41, 200), Some(7)));
        assert!(can_be(&shell(0, 0), (41, 200), Some(8)));
        assert!(can_be(&shell(7, 100), (41, 0), Some(0)));
        assert!(!can_be(&shell(7, 100), (42, 200), None));
    }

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
        let had = |boot: &str| {
            let mut had: Vec<u32> = pids[boot].keys().copied().collect();
            had.sort_unstable();
            had
        };
        assert_eq!(had("current"), [11, 12]);
        assert_eq!(had("old"), [11]);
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
        let later = pids([42]);
        assert!(!WriterScan::matches(&mut scan, &path, &later, None));
        assert_eq!(scan.as_ref().unwrap().through, before);
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&complete[before as usize + 4..])
            .unwrap();
        assert!(!WriterScan::matches(&mut scan, &path, &later, None));
        assert_eq!(scan.as_ref().unwrap().writer, Some((41, 0)));
        assert!(WriterScan::matches(&mut scan, &path, &pids([41]), None));
    }

    #[test]
    fn a_prior_cursor_does_not_cross_replacement_truncation_or_sealing() {
        let tmp = tempfile::tempdir().unwrap();
        let id = Id::from_u128(2);
        let path = tmp.path().join(format!("{id}.seg"));
        let mut scan = None;
        let candidates = pids([41]);
        make(&path, id, Some(42), 8192);
        assert!(!WriterScan::matches(&mut scan, &path, &candidates, None));
        let replacement = tmp.path().join("replacement");
        make(&replacement, id, Some(41), 8192);
        assert_eq!(
            path.metadata().unwrap().len(),
            replacement.metadata().unwrap().len()
        );
        fs::rename(&replacement, &path).unwrap();
        assert!(WriterScan::matches(&mut scan, &path, &candidates, None));

        let other = pids([42]);
        assert!(!WriterScan::matches(&mut scan, &path, &other, None));
        let scratch = tempfile::tempdir_in(tmp.path()).unwrap();
        assert!(
            ttx_log::Sealing::prepare(&path, scratch.path())
                .unwrap()
                .unwrap()
                .commit()
                .unwrap()
        );
        assert!(!WriterScan::matches(&mut scan, &path, &other, None));
        assert_eq!(scan.as_ref().unwrap().writer, Some((41, 0)));
        make(&replacement, id, Some(42), 0);
        fs::write(&path, fs::read(&replacement).unwrap()).unwrap();
        assert!(WriterScan::matches(&mut scan, &path, &other, None));
    }

    #[test]
    fn a_cached_pid_cannot_authorize_a_copy_after_an_in_place_rewrite() {
        let tmp = tempfile::tempdir().unwrap();
        let id = Id::from_u128(3);
        let path = tmp.path().join(format!("{id}.seg"));
        let mut scan = None;
        make(&path, id, Some(41), 0);
        assert!(!WriterScan::matches(&mut scan, &path, &pids([42]), None));

        // An in-place rewrite that also grows has the stamp of a normal append.
        let other = tmp.path().join("longer");
        make(&other, id, Some(42), 512);
        fs::write(&path, fs::read(&other).unwrap()).unwrap();
        assert!(!WriterScan::matches(&mut scan, &path, &pids([41]), None));
        assert!(WriterScan::matches(&mut scan, &path, &pids([42]), None));
    }
}
