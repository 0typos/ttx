//! The thread that alone writes what commands wrote: each destination's file, and the lines of
//! those that kept nothing. Capture hands it bytes and does not wait for the disk.
//!
//! All that comes is appended as it comes, and put on disk each second. So a file can hold more
//! than is kept of its output: the bytes between its first and last half are dropped once they
//! are several times what is kept, and at its end.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::ops::Range;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ttx_log::piped::{self, Kind, Record};
use ttx_log::tombstone;

use super::{Part, READBACK, gone, short_of_promise};

/// How long after it is written a byte is put on disk.
const SYNC_AFTER: Duration = Duration::from_secs(1);
/// Files put on disk at once: a filesystem writes its journal once for those that wait together.
const SYNCS: usize = 16;
/// With more files than this to put on disk, all of the filesystem is. It is one write of the
/// journal and few of the disk, where each file's own sync is at least one: a disk of 200 writes a
/// second takes 6 seconds for a thousand files, and a fifth of one for the filesystem.
const MANY: usize = 32;
/// Files that ended and wait to be put on disk. Past it they are, without waiting out the second.
const ENDED: usize = 1024;
/// A file is rid of its middle when it is this many times what is kept of an output.
const GROWN: u64 = 3;

/// One of a command's two destinations, in its run.
#[derive(Clone, Debug)]
pub(super) struct Spot {
    pub(super) dir: PathBuf,
    pub(super) cid: u64,
    pub(super) slot: u8,
}

impl Spot {
    fn path(&self) -> PathBuf {
        piped::path(&self.dir, self.cid, self.slot)
    }

    /// Whether its file is not to be there, whoever removed it.
    fn removed(&self) -> bool {
        gone(&self.dir, self.cid) || tombstone::expired_marker(&self.path()).exists()
    }
}

/// How a destination ended.
pub(super) struct Ending {
    pub(super) spot: Spot,
    pub(super) end: Record,

    /// The offsets of all that was handed over.
    pub(super) written: Vec<Range<u64>>,

    /// What the file that the command wrote to holds, where the kernel missed some of it.
    pub(super) parts: Option<ReadBack>,

    /// Its command is over and the kernel's end of it never came.
    pub(super) unended: bool,
}

/// What was read back of a file, counted in what waits for the disk as long as it is there.
pub(super) struct ReadBack {
    parts: Vec<Part>,
    size: u64,
    held: Arc<AtomicU64>,
}

impl ReadBack {
    pub(super) fn new(parts: Vec<Part>, held: &Arc<AtomicU64>) -> ReadBack {
        let size = parts.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        held.fetch_add(size, Ordering::Relaxed);
        ReadBack {
            parts,
            size,
            held: Arc::clone(held),
        }
    }
}

impl Drop for ReadBack {
    fn drop(&mut self) {
        self.held.fetch_sub(self.size, Ordering::Relaxed);
    }
}

/// What became of a destination that ended, once that is on disk.
pub(super) struct Done {
    pub(super) cid: u64,
    pub(super) slot: u8,
    pub(super) unended: bool,
    pub(super) kept: Kept,
}

pub(super) enum Kept {
    /// So many bytes fewer than is promised.
    Short(u64),

    /// It was deleted meanwhile.
    Gone,

    /// The disk refused it, or so many bytes of it.
    Failed(u64),
}

enum Op {
    /// Whole records, and how many bytes of output are in them.
    Append(Spot, Vec<u8>, u64),
    End(Box<Ending>),
    Forget(PathBuf, u64),
    Adopt(Spot, File, u64, u64),
    Pause(u64, u8, SyncSender<io::Result<Option<(u64, u64)>>>),
    Sync,
    Settle(SyncSender<()>),
}

/// Capture's side of the thread.
pub(super) struct Writer {
    /// Until this is dropped.
    to: Option<Sender<Op>>,
    done: Receiver<Done>,
    thread: Option<JoinHandle<()>>,

    /// Bytes taken in and not yet written, the records capture is still making among them.
    pub(super) held: Arc<AtomicU64>,
}

const GONE: &str = "the thread that writes outputs lives as long as capture";

impl Writer {
    /// For outputs of which the first and the last `half` are kept.
    pub(super) fn start(half: u64) -> Writer {
        let (to, ops) = channel();
        let (say, done) = channel();
        let held = Arc::new(AtomicU64::new(0));
        let files = Files {
            half,
            open: HashMap::new(),
            ended: Vec::new(),
            fresh: 0,
            ends: HashSet::new(),
            since: None,
            store: None,
            held: Arc::clone(&held),
            done: say,
        };
        let thread = thread::Builder::new()
            .name("ttxd-outputs".into())
            .spawn(move || files.run(&ops))
            .expect("start the thread that writes outputs");
        Writer {
            to: Some(to),
            done,
            thread: Some(thread),
            held,
        }
    }

    fn send(&self, op: Op) {
        self.to.as_ref().expect(GONE).send(op).expect(GONE);
        // A test looks at the files right after.
        #[cfg(test)]
        self.settle();
    }

    /// Append `records`, which are counted in `held` already.
    pub(super) fn append(&self, spot: Spot, records: Vec<u8>, payload: u64) {
        self.send(Op::Append(spot, records, payload));
    }

    pub(super) fn end(&self, ending: Ending) {
        self.send(Op::End(Box::new(ending)));
    }

    /// Remove what was kept of command `cid`, all that was handed over before this too.
    pub(super) fn forget(&self, dir: PathBuf, cid: u64) {
        self.send(Op::Forget(dir, cid));
    }

    /// Go on with a file an earlier daemon left, `len` bytes long, `payload` of them output.
    pub(super) fn adopt(&self, spot: Spot, file: File, len: u64, payload: u64) {
        self.send(Op::Adopt(spot, file, len, payload));
    }

    /// Put a destination's file on disk. Returns its inode and length, if it has one.
    pub(super) fn pause(&self, cid: u64, slot: u8) -> io::Result<Option<(u64, u64)>> {
        let (reply, paused) = sync_channel(1);
        self.send(Op::Pause(cid, slot, reply));
        paused.recv().expect(GONE)
    }

    /// Have all that was handed over put on disk now, and not wait for it.
    pub(super) fn sync(&self) {
        self.send(Op::Sync);
    }

    /// Wait until all that was handed over is on disk, or was refused by it.
    pub(super) fn settle(&self) {
        let (reply, settled) = sync_channel(1);
        let to = self.to.as_ref().expect(GONE);
        to.send(Op::Settle(reply)).expect(GONE);
        settled.recv().expect(GONE);
    }

    /// What ended since the last call.
    pub(super) fn done(&self) -> impl Iterator<Item = Done> {
        self.done.try_iter()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        drop(self.to.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The thread's side: every file that is written to.
struct Files {
    half: u64,
    open: HashMap<(u64, u8), Out>,
    ended: Vec<(Out, Ending, Option<Kept>)>,

    /// How many of those ended since the last round.
    fresh: usize,

    /// Runs whose lines of ends are to be put on disk.
    ends: HashSet<PathBuf>,

    /// When the first byte came that is not on disk.
    since: Option<Instant>,

    /// A directory of the store and its device, open so long that a failure of its filesystem is
    /// heard of.
    store: Option<(File, u64)>,
    held: Arc<AtomicU64>,
    done: Sender<Done>,
}

impl Files {
    fn run(mut self, ops: &Receiver<Op>) {
        loop {
            let due = self.since.map(|since| since + SYNC_AFTER);
            let op = match due {
                None => ops.recv().map_err(|_| RecvTimeoutError::Disconnected),
                Some(due) => ops.recv_timeout(due.saturating_duration_since(Instant::now())),
            };
            match op {
                Ok(op) => self.apply(op),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = due.is_some_and(|due| due <= Instant::now());
            if now || self.fresh >= ENDED {
                self.sync(false);
            }
        }
        self.sync(true);
    }

    fn apply(&mut self, op: Op) {
        let spot = match &op {
            Op::Append(spot, ..) | Op::Adopt(spot, ..) => Some(spot),
            Op::End(ending) => Some(&ending.spot),
            _ => None,
        };
        if let (None, Some(spot)) = (&self.store, spot) {
            let opened = File::open(&spot.dir).and_then(|dir| Ok((dir.metadata()?.dev(), dir)));
            self.store = opened.ok().map(|(device, dir)| (dir, device));
        }
        match op {
            Op::Append(spot, records, payload) => {
                let out = self
                    .open
                    .entry((spot.cid, spot.slot))
                    .or_insert_with(|| Out::new(spot));
                // What the disk refused is tried again each second, not at each that comes.
                let refused = !out.owed.is_empty();
                out.owed.extend_from_slice(&records);
                out.owed_payload += payload;
                if !refused {
                    out.push(&self.held);
                }
                let kept = 2 * self.half;
                if out.payload > kept && out.len >= (GROWN * kept).max(2 * out.least) {
                    // As long as it is, the next try is a while from now.
                    out.least = out.len;
                    if let Err(e) = out.trim(self.half, None) {
                        out.say("shorten", &e);
                    }
                }
            }
            Op::End(ending) => {
                let key = (ending.spot.cid, ending.spot.slot);
                let mut out = self
                    .open
                    .remove(&key)
                    .unwrap_or_else(|| Out::new(ending.spot.clone()));
                let mut ending = *ending;
                let kept = out.end(&mut ending, self.half, &self.held);
                self.note_line(&out, kept.as_ref());
                self.ended.push((out, ending, kept));
                self.fresh += 1;
            }
            Op::Forget(dir, cid) => {
                for (out, _, kept) in &mut self.ended {
                    if out.spot.cid == cid {
                        out.release(&self.held);
                        let _ = fs::remove_file(out.spot.path());
                        *kept = Some(Kept::Gone);
                    }
                }
                for slot in 0..2 {
                    if let Some(mut out) = self.open.remove(&(cid, slot)) {
                        out.release(&self.held);
                        let _ = fs::remove_file(out.spot.path());
                    }
                    let _ = fs::remove_file(piped::path(&dir, cid, slot));
                }
            }
            Op::Adopt(spot, file, len, payload) => {
                let mut out = Out::new(spot);
                (out.file, out.len, out.payload) = (Some(file), len, payload);
                self.open.insert((out.spot.cid, out.spot.slot), out);
            }
            Op::Pause(cid, slot, reply) => {
                let key = (cid, slot);
                if self.open.get(&key).is_some_and(Out::behind) {
                    self.sync(false);
                }
                let _ = reply.send(match self.open.get(&key) {
                    Some(out) => out.on_disk(),
                    None => Ok(None),
                });
            }
            Op::Sync => return self.sync(false),
            Op::Settle(reply) => {
                self.sync(true);
                let _ = reply.send(());
            }
        }
        self.since.get_or_insert_with(Instant::now);
    }

    /// Have the line that `out` left in its run's ends, if it did, put on disk at the next round.
    fn note_line(&mut self, out: &Out, kept: Option<&Kept>) {
        if out.file.is_none() && matches!(kept, Some(Kept::Short(_))) {
            self.ends.insert(out.spot.dir.clone());
        }
    }

    /// Put everything on disk, and say what became of what ended. What found the disk full is
    /// tried again at the next, unless this is the `last`.
    fn sync(&mut self, last: bool) {
        for out in self.open.values_mut().filter(|out| !out.owed.is_empty()) {
            out.push(&self.held);
        }
        self.fresh = 0;
        let mut ended = std::mem::take(&mut self.ended);
        for (out, ending, kept) in ended.iter_mut().filter(|(.., kept)| kept.is_none()) {
            *kept = out.end(ending, self.half, &self.held);
            self.note_line(out, kept.as_ref());
        }
        self.ended = ended;

        let ends: Vec<PathBuf> = self.ends.drain().collect();
        let mut outs: Vec<&mut Out> = self
            .open
            .values_mut()
            .chain(self.ended.iter_mut().map(|(out, ..)| out))
            .filter(|out| out.unsynced)
            .collect();
        let targets: Vec<Target<'_>> = ends
            .iter()
            .map(|dir| Target::Ends(dir))
            .chain(
                outs.iter()
                    .filter_map(|out| out.file.as_ref().map(Target::File)),
            )
            .collect();
        let store = self.store.as_ref().filter(|(_, device)| {
            targets.len() > MANY && targets.iter().all(|target| target.on(*device))
        });
        let all = store.is_some_and(|(store, _)| rustix::fs::syncfs(store).is_ok());
        // Where that failed, each says whether it was its own.
        let results = if all {
            targets.iter().map(|_| Ok(())).collect()
        } else {
            sync_each(&targets)
        };
        let mut results = results.into_iter();
        drop(targets);
        let mut refused = HashSet::new();
        for (dir, result) in ends.iter().zip(results.by_ref()) {
            if let Err(e) = result {
                eprintln!("ttxd: put the ends of {} on disk: {e}", dir.display());
                refused.insert(dir.as_path());
            }
        }
        for (out, result) in outs.iter_mut().zip(results) {
            out.unsynced = false;
            let payload = std::mem::take(&mut out.unsynced_payload);
            if let Err(e) = result {
                // The kernel forgets what it could not write: a later sync would not say so.
                out.lost += payload;
                out.failed = true;
                out.say("put on disk", &e);
            }
        }

        let waits =
            |kept: &Option<Kept>, waiting: usize| kept.is_none() && !last && waiting < ENDED;
        let mut waiting = Vec::new();
        for (mut out, ending, kept) in self.ended.drain(..) {
            if waits(&kept, waiting.len()) {
                waiting.push((out, ending, kept));
                continue;
            }
            let lost = out.lost + out.owed_payload;
            out.release(&self.held);
            let kept = match kept {
                Some(Kept::Short(short)) if lost > 0 || out.failed => Kept::Failed(short + lost),
                Some(Kept::Short(short))
                    if out.file.is_none() && refused.contains(ending.spot.dir.as_path()) =>
                {
                    Kept::Failed(short)
                }
                Some(Kept::Failed(bytes)) => Kept::Failed(bytes.max(lost)),
                Some(kept) => kept,
                None => Kept::Failed(lost),
            };
            // Nobody is there to be told when the daemon stops.
            let _ = self.done.send(Done {
                cid: ending.spot.cid,
                slot: ending.spot.slot,
                unended: ending.unended,
                kept,
            });
        }
        self.ended = waiting;
        let owing = self.open.values().any(|out| !out.owed.is_empty());
        self.since = (owing || !self.ended.is_empty()).then(Instant::now);
    }
}

/// What is put on disk.
enum Target<'a> {
    File(&'a File),

    /// The lines of the run at this path, wherever they are by now.
    Ends(&'a Path),
}

impl Target<'_> {
    fn on(&self, device: u64) -> bool {
        let meta = match self {
            Target::File(file) => file.metadata(),
            Target::Ends(dir) => fs::symlink_metadata(dir),
        };
        meta.is_ok_and(|meta| meta.dev() == device)
    }

    fn sync(&self) -> io::Result<()> {
        let dir = match self {
            Target::File(file) => return file.sync_data(),
            Target::Ends(dir) => dir,
        };
        let lines = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(piped::ENDS));
        match lines {
            // Deleted with its run.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            lines => lines?.sync_data(),
        }
    }
}

/// Sync each target, [`SYNCS`] at once.
fn sync_each(targets: &[Target<'_>]) -> Vec<io::Result<()>> {
    if let [one] = targets {
        return vec![one.sync()];
    }
    let next = AtomicUsize::new(0);
    let some = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(target) = targets.get(i) else {
                return done;
            };
            done.push((i, target.sync()));
        }
    };
    let mut results: Vec<_> = thread::scope(|scope| {
        let helpers: Vec<_> = (1..targets.len().min(SYNCS))
            // One less where the host has no thread to give.
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, some).ok())
            .collect();
        let mut results = some();
        for helper in helpers {
            results.extend(helper.join().expect("a sync does not panic"));
        }
        results
    });
    results.sort_unstable_by_key(|(i, _)| *i);
    results.into_iter().map(|(_, result)| result).collect()
}

/// A destination's file.
struct Out {
    spot: Spot,
    file: Option<File>,

    /// Bytes of it, all whole records, and the bytes of output in them.
    len: u64,
    payload: u64,

    /// Its length when it was last rid of its middle.
    least: u64,

    /// Records it does not hold yet: the disk refused them so far.
    owed: Vec<u8>,
    owed_payload: u64,

    /// Something of it is written and not put on disk, and how many bytes of output are.
    unsynced: bool,
    unsynced_payload: u64,

    /// Something of it the disk did not keep, and how many bytes of output.
    failed: bool,
    lost: u64,

    /// Its end is written, or owed.
    ended: bool,
    said: bool,
}

impl Out {
    fn new(spot: Spot) -> Out {
        Out {
            spot,
            file: None,
            len: 0,
            payload: 0,
            least: 0,
            owed: Vec::new(),
            owed_payload: 0,
            unsynced: false,
            unsynced_payload: 0,
            failed: false,
            lost: 0,
            ended: false,
            said: false,
        }
    }

    fn say(&mut self, what: &str, e: &io::Error) {
        if !std::mem::replace(&mut self.said, true) {
            let path = self.spot.path();
            eprintln!("ttxd: cannot {what} {}: {e}", path.display());
        }
    }

    /// Write what is owed. Returns whether nothing is any more.
    fn push(&mut self, held: &AtomicU64) -> bool {
        match self.write_owed() {
            Ok(()) => {
                self.release(held);
                true
            }
            Err(_) if gone(&self.spot.dir, self.spot.cid) => {
                self.release(held);
                true
            }
            Err(e) => {
                self.say("write", &e);
                false
            }
        }
    }

    fn write_owed(&mut self) -> io::Result<()> {
        if self.owed.is_empty() {
            return Ok(());
        }
        if self.file.is_none() {
            self.file = Some(create(&self.spot)?);
        }
        let file = self.file.as_ref().expect("made above");
        if let Err(e) = file.write_all_at(&self.owed, self.len) {
            // A part of a record would hide those after it.
            let _ = file.set_len(self.len);
            return Err(e);
        }
        self.len += self.owed.len() as u64;
        self.payload += self.owed_payload;
        self.unsynced = true;
        self.unsynced_payload += self.owed_payload;
        Ok(())
    }

    /// Owe nothing any more.
    fn release(&mut self, held: &AtomicU64) {
        held.fetch_sub(self.owed.len() as u64, Ordering::Relaxed);
        self.owed.clear();
        self.owed_payload = 0;
    }

    /// Add to what is owed here, and to what is held in memory.
    fn owe(&mut self, record: &Record, held: &AtomicU64) {
        let before = self.owed.len();
        piped::encode_into(
            &mut self.owed,
            record.ts_unix_ns,
            record.offset,
            record.kind,
            &record.data,
        );
        self.owed_payload += record.data.len() as u64;
        held.fetch_add((self.owed.len() - before) as u64, Ordering::Relaxed);
    }

    /// Whether the disk does not have all of it yet.
    fn behind(&self) -> bool {
        self.unsynced || !self.owed.is_empty()
    }

    /// Its inode and length, all of it being on disk.
    fn on_disk(&self) -> io::Result<Option<(u64, u64)>> {
        if !self.owed.is_empty() || self.failed {
            return Err(io::Error::other("the disk does not hold all of it"));
        }
        let meta = self.file.as_ref().map(File::metadata).transpose()?;
        Ok(meta.map(|meta| (meta.ino(), meta.len())))
    }

    /// Write the end. Returns what was kept, or nothing where the disk is full: to be tried again.
    fn end(&mut self, ending: &mut Ending, half: u64, held: &AtomicU64) -> Option<Kept> {
        if gone(&self.spot.dir, self.spot.cid) {
            self.release(held);
            return Some(Kept::Gone);
        }
        let short = |ending: &mut Ending| {
            let written = std::mem::take(&mut ending.written);
            Some(Kept::Short(short_of_promise(
                written,
                ending.end.offset,
                half,
            )))
        };
        let refused = |e: &io::Error| match e.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => None,
            _ => Some(Kept::Failed(0)),
        };
        if let Err(e) = self.write_owed() {
            self.say("write", &e);
            return refused(&e);
        }
        self.release(held);

        if !self.ended {
            if let Some(back) = ending.parts.take() {
                for hole in self.holes(&back.parts, ending.end.ts_unix_ns) {
                    ending.written.push(hole.range());
                    self.owe(&hole, held);
                }
            }
            if self.file.is_none() && self.owed.is_empty() {
                return match end_alone(&self.spot, &ending.end) {
                    Ok(()) => short(ending),
                    Err(_) if gone(&self.spot.dir, self.spot.cid) => Some(Kept::Gone),
                    Err(e) => {
                        self.say("write the end of", &e);
                        refused(&e)
                    }
                };
            }
            // Both at once, so that what is dropped was never the whole of an ended output.
            if self.payload + self.owed_payload > 2 * half && self.write_owed().is_ok() {
                self.release(held);
                match self.trim(half, Some(&ending.end)) {
                    Ok(()) => self.ended = true,
                    Err(e) => self.say("shorten", &e),
                }
            }
            if !self.ended {
                self.owe(&ending.end, held);
                self.ended = true;
            }
        }
        if let Err(e) = self.write_owed() {
            self.say("write", &e);
            return refused(&e);
        }
        self.release(held);
        if self.spot.removed() {
            Some(Kept::Gone)
        } else if self.named() {
            short(ending)
        } else {
            Some(Kept::Failed(self.payload))
        }
    }

    /// Whether its file is still the one of its name.
    fn named(&self) -> bool {
        let id = |meta: fs::Metadata| (meta.dev(), meta.ino());
        let ours = self.file.as_ref().and_then(|file| file.metadata().ok());
        let there = fs::symlink_metadata(self.spot.path()).ok();
        ours.map(id) == there.map(id)
    }

    /// All of its records: an error where not every byte is of one, as they are all that would be
    /// left of it.
    fn read(&self) -> io::Result<piped::Piped> {
        let Some(file) = &self.file else {
            return Ok(piped::Piped::default());
        };
        let mut bytes = vec![0; self.len as usize];
        file.read_exact_at(&mut bytes, 0)?;
        let piped = piped::decode(&bytes);
        let headers = (piped.records.len() * piped::HEADER) as u64;
        if headers + piped.kept() != self.len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "it is damaged"));
        }
        Ok(piped)
    }

    /// What of `parts` the file does not hold.
    fn holes(&mut self, parts: &[Part], ts_unix_ns: u64) -> Vec<Record> {
        match self.read() {
            Ok(kept) => holes(kept.records, parts, ts_unix_ns),
            Err(e) => {
                self.say("read", &e);
                Vec::new()
            }
        }
    }

    /// Replace the file by one with no more than is kept of an output, and its `end` if it has
    /// one, which is on disk before it takes the name.
    fn trim(&mut self, half: u64, end: Option<&Record>) -> io::Result<()> {
        let records = trimmed(self.read()?.records, half);
        let payload = records.iter().map(|r| r.data.len() as u64).sum();
        let bytes: Vec<u8> = records.iter().chain(end).flat_map(Record::encode).collect();
        let temp = self.spot.dir.join(READBACK);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&temp)?;
        let path = self.spot.path();
        let placed = file
            .write_all_at(&bytes, 0)
            .and_then(|()| file.sync_data())
            .and_then(|()| {
                if self.spot.removed() || !self.named() {
                    return Err(io::ErrorKind::NotFound.into());
                }
                fs::rename(&temp, &path)
            });
        if let Err(e) = placed {
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        (self.file, self.len, self.payload) = (Some(file), bytes.len() as u64, payload);
        self.least = self.len;
        (self.unsynced, self.unsynced_payload) = (false, 0);

        // A deletion or expiry between the look and the rename wins.
        if self.spot.removed() {
            return fs::remove_file(&path);
        }
        // Until then a power cut brings back the longer one, short of its latest bytes. The new
        // one is in place whatever comes of it.
        if let Err(e) = File::open(&self.spot.dir).and_then(|dir| dir.sync_all()) {
            self.say("put on disk the name of", &e);
        }
        Ok(())
    }
}

/// Make a destination's file. Nothing is written into a run that was deleted.
fn create(spot: &Spot) -> io::Result<File> {
    if gone(&spot.dir, spot.cid) {
        return Err(io::ErrorKind::NotFound.into());
    }
    let path = spot.path();
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)?;
    // Deleted between the look and the making: the deletion has already swept the
    // directory, so this file is removed here or nowhere.
    if gone(&spot.dir, spot.cid) {
        let _ = fs::remove_file(&path);
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(file)
}

/// Note the end of a destination that kept nothing in its run's ends, unless that was deleted.
fn end_alone(spot: &Spot, end: &Record) -> io::Result<()> {
    piped::Ends::append(&spot.dir, spot.cid, spot.slot, end)?;
    if tombstone::is_tombstoned(&spot.dir) {
        let _ = fs::remove_file(spot.dir.join(piped::ENDS));
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(())
}

/// The bytes of `parts` at offsets that none of `records` has.
fn holes(mut records: Vec<Record>, parts: &[Part], ts_unix_ns: u64) -> Vec<Record> {
    records.sort_by_key(|r| r.offset);
    let mut holes = Vec::new();
    for (start, bytes) in parts {
        let end = start + bytes.len() as u64;
        let mut at = *start;
        let after = std::iter::once(end..end);
        for held in records.iter().map(Record::range).chain(after) {
            let to = held.start.min(end);
            if at < to {
                holes.push(Record {
                    ts_unix_ns,
                    offset: at,
                    kind: Kind::File,
                    data: bytes[(at - start) as usize..(to - start) as usize].to_vec(),
                });
            }
            at = at.max(held.end);
        }
    }
    holes
}

/// What is kept of `records`: no byte twice, and of more than two halves the first that begin
/// before `half`, and the last of the rest.
fn trimmed(mut records: Vec<Record>, half: u64) -> Vec<Record> {
    // Of two that hold a byte the earlier has it, as for a reader.
    records.sort_by_key(|r| r.offset);
    let mut through = 0;
    for r in &mut records {
        let twice = through.min(r.range().end).saturating_sub(r.offset);
        r.data.drain(..twice as usize);
        r.offset += twice;
        through = through.max(r.range().end);
    }
    let distinct: u64 = records.iter().map(|r| r.data.len() as u64).sum();
    let mut spare = distinct.saturating_sub(2 * half);
    let mut kept = Vec::with_capacity(records.len());
    for mut first in records {
        let head = half
            .saturating_sub(first.offset)
            .min(first.data.len() as u64);
        let mut rest = Record {
            offset: first.offset + head,
            data: first.data.split_off(head as usize),
            ..first
        };
        let cut = spare.min(rest.data.len() as u64);
        spare -= cut;
        if cut == 0 {
            first.data.append(&mut rest.data);
        }
        rest.data.drain(..cut as usize);
        rest.offset += cut;
        kept.extend([first, rest].into_iter().filter(|r| !r.data.is_empty()));
    }
    kept
}

/// End what a daemon that did not stop cleanly left without an end in the run at `dir`, so that
/// it is read, packed and retired as the rest: but for those `followed`. Returns how many it
/// found.
pub(super) fn end_left(
    dir: &Path,
    half: u64,
    followed: impl Fn(u64, u8) -> bool,
) -> io::Result<u64> {
    let mut left = 0;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some((cid, slot)) = ttx_log::packs::loose_destination(&path) else {
            continue;
        };
        if path.extension().is_none_or(|ext| ext != piped::EXT)
            || followed(cid, slot)
            || piped::finished(&path)
        {
            continue;
        }
        let spot = Spot {
            dir: dir.to_owned(),
            cid,
            slot,
        };
        if spot.removed() {
            continue;
        }
        left += 1;
        match end_one(spot, half) {
            Ok(true) => {}
            Ok(false) => eprintln!("ttxd: {} is damaged, and left as it is", path.display()),
            // One that cannot be read must not keep the daemon from recording.
            Err(e) => eprintln!("ttxd: end {}: {e}", path.display()),
        }
    }
    Ok(left)
}

/// Whether the file could be given an end: not where something else than its last record is torn.
fn end_one(spot: Spot, half: u64) -> io::Result<bool> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(spot.path())?;
    let mut bytes = vec![0; file.metadata()?.len() as usize];
    file.read_exact_at(&mut bytes, 0)?;
    let Some(whole) = piped::mend(&mut bytes) else {
        return Ok(false);
    };
    let len = whole as u64;
    file.write_all_at(&bytes[..whole], 0)?;
    file.set_len(len)?;

    let mut out = Out::new(spot);
    (out.file, out.len) = (Some(file), len);
    let records = out.read()?.records;
    let end = Record {
        ts_unix_ns: records.iter().map(|r| r.ts_unix_ns).max().unwrap_or(0),
        offset: records.iter().map(|r| r.range().end).max().unwrap_or(0),
        kind: Kind::Cut,
        data: Vec::new(),
    };
    out.payload = records.iter().map(|r| r.data.len() as u64).sum();
    if out.payload > 2 * half {
        out.trim(half, Some(&end))?;
        return Ok(true);
    }
    let file = out.file.as_ref().expect("given above");
    file.write_all_at(&end.encode(), len)?;
    file.sync_data()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(ts_unix_ns: u64, offset: u64, bytes: &[u8]) -> Record {
        Record {
            ts_unix_ns,
            offset,
            kind: Kind::Data,
            data: bytes.to_vec(),
        }
    }

    fn end(offset: u64) -> Record {
        Record {
            ts_unix_ns: 9,
            offset,
            kind: Kind::End,
            data: Vec::new(),
        }
    }

    fn encoded(records: &[Record]) -> Vec<u8> {
        records.iter().flat_map(Record::encode).collect()
    }

    fn text(records: Vec<Record>) -> String {
        let piped = piped::Piped { records, end: None };
        let gap = |n: u64| format!("[{n}]").into_bytes();
        String::from_utf8(piped.text(gap)).expect("ascii")
    }

    #[test]
    fn of_a_long_output_its_first_and_last_bytes_are_kept_once() {
        for (what, records, kept) in [
            (
                "a record across the middle",
                vec![data(1, 0, b"abcdefghij")],
                "abc[4]hij",
            ),
            (
                "as much as is kept",
                vec![data(1, 0, b"abc"), data(2, 3, b"def")],
                "abcdef",
            ),
            (
                "bytes that came twice",
                vec![data(1, 0, b"abcd"), data(2, 2, b"CDEF")],
                "abcdEF",
            ),
            (
                "out of order",
                vec![data(1, 8, b"ij"), data(2, 0, b"abcd"), data(3, 4, b"efgh")],
                "abc[4]hij",
            ),
            (
                "a hole in the first half",
                vec![data(1, 2, b"cdefghij")],
                "[2]c[2]fghij",
            ),
        ] {
            assert_eq!(text(trimmed(records, 3)), kept, "{what}");
        }
    }

    /// The thread's side alone, with what it says of the ends.
    fn files(half: u64) -> (Files, Receiver<Done>) {
        let (say, done) = channel();
        let files = Files {
            half,
            open: HashMap::new(),
            ended: Vec::new(),
            fresh: 0,
            ends: HashSet::new(),
            since: None,
            store: None,
            held: Arc::new(AtomicU64::new(0)),
            done: say,
        };
        (files, done)
    }

    /// Hand over `ab`, and the end after it, to a file on a full disk.
    fn ended_on_a_full_disk(dir: &Path) -> (Files, Receiver<Done>) {
        let (mut files, done) = files(8);
        let spot = Spot {
            dir: dir.to_owned(),
            cid: 5,
            slot: 0,
        };
        let full = OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open");
        files.apply(Op::Adopt(spot.clone(), full, 0, 0));
        let records = encoded(&[data(1, 0, b"ab")]);
        files
            .held
            .fetch_add(records.len() as u64, Ordering::Relaxed);
        files.apply(Op::Append(spot.clone(), records, 2));
        files.apply(Op::End(Box::new(Ending {
            spot,
            end: end(2),
            written: std::iter::once(0..2).collect(),
            parts: None,
            unended: false,
        })));
        (files, done)
    }

    #[test]
    fn an_end_on_a_full_disk_is_written_once_there_is_room() {
        let run = tempfile::tempdir().expect("tempdir");
        let (mut files, done) = ended_on_a_full_disk(run.path());
        files.sync(false);
        assert!(done.try_recv().is_err(), "said before it is on disk");
        assert!(files.since.is_some(), "tried again");

        let path = piped::path(run.path(), 5, 0);
        files.ended[0].0.file = Some(File::create_new(&path).expect("room"));
        files.sync(false);
        let said = done.try_recv().expect("said");
        assert!(matches!(said.kept, Kept::Short(0)));
        let kept = piped::read(&path).expect("read");
        assert_eq!(kept.end, Some(end(2)));
        assert_eq!(text(kept.records), "ab");
        assert_eq!(files.held.load(Ordering::Relaxed), 0);
        assert!(files.since.is_none());
    }

    #[test]
    fn an_end_on_a_full_disk_is_given_up_when_the_daemon_stops_or_forgets_it() {
        for forget in [false, true] {
            let run = tempfile::tempdir().expect("tempdir");
            let (mut files, done) = ended_on_a_full_disk(run.path());
            if forget {
                files.apply(Op::Forget(run.path().to_owned(), 5));
                files.sync(false);
            } else {
                files.sync(true);
            }
            let kept = done.try_recv().expect("said").kept;
            assert_eq!(matches!(kept, Kept::Gone), forget);
            assert_eq!(matches!(kept, Kept::Failed(2)), !forget);
            assert_eq!(files.held.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn what_was_read_back_counts_until_it_is_let_go() {
        let held = Arc::new(AtomicU64::new(1));
        let back = ReadBack::new(vec![(0, b"abc".to_vec()), (9, b"de".to_vec())], &held);
        assert_eq!(held.load(Ordering::Relaxed), 6);
        drop(back);
        assert_eq!(held.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_damaged_file_is_never_made_shorter() {
        let run = tempfile::tempdir().expect("tempdir");
        let path = piped::path(run.path(), 5, 0);
        let mut bytes = encoded(&[data(1, 0, b"abcd"), data(2, 4, b"efgh"), data(3, 8, b"ij")]);
        bytes[16 + 2] ^= 1;
        fs::write(&path, &bytes).expect("write");
        let mut out = Out::new(Spot {
            dir: run.path().to_owned(),
            cid: 5,
            slot: 0,
        });
        out.file = Some(File::open(&path).expect("open"));
        out.len = bytes.len() as u64;
        out.payload = 10;
        assert!(out.trim(2, None).is_err());
        assert_eq!(fs::read(&path).expect("read"), bytes);
    }

    #[test]
    fn more_ends_than_are_put_on_disk_one_by_one_are_each_said_and_whole() {
        let run = tempfile::tempdir().expect("tempdir");
        let (mut files, done) = files(8);
        let many = 2 * MANY as u64 + 2;
        for cid in 0..many {
            let spot = Spot {
                dir: run.path().to_owned(),
                cid,
                slot: 0,
            };
            // Every other one wrote nothing.
            let wrote = 2 * (cid % 2);
            if wrote > 0 {
                files.apply(Op::Append(spot.clone(), encoded(&[data(1, 0, b"ab")]), 2));
            }
            files.apply(Op::End(Box::new(Ending {
                spot,
                end: end(wrote),
                written: std::iter::once(0..wrote).collect(),
                parts: None,
                unended: false,
            })));
        }
        assert!(done.try_recv().is_err(), "said before it is on disk");
        files.sync(false);
        let said: Vec<Done> = done.try_iter().collect();
        assert_eq!(said.len() as u64, many);
        assert!(said.iter().all(|one| matches!(one.kept, Kept::Short(0))));
        for cid in (1..many).step_by(2) {
            let kept = piped::read(&piped::path(run.path(), cid, 0)).expect("read");
            assert_eq!(kept.end, Some(end(2)));
            assert_eq!(text(kept.records), "ab");
        }
        assert!(files.since.is_none());
    }

    #[test]
    fn a_long_output_is_rid_of_its_middle_while_it_runs() {
        let run = tempfile::tempdir().expect("tempdir");
        let (mut files, _done) = files(500);
        let spot = Spot {
            dir: run.path().to_owned(),
            cid: 5,
            slot: 0,
        };
        let path = piped::path(run.path(), 5, 0);
        for at in 0..1000 {
            let one = [b'a' + (at % 26) as u8; 100];
            files.apply(Op::Append(
                spot.clone(),
                encoded(&[data(at, at * 100, &one)]),
                100,
            ));
            let long = fs::metadata(&path).expect("there").len();
            assert!(long < GROWN * 1000 + 200, "{long} bytes after {at}");
        }
        let kept = text(piped::read(&path).expect("read").records);
        assert!(kept.starts_with(&"a".repeat(100)));
        let last = char::from(b'a' + (999 % 26) as u8).to_string();
        assert!(kept.ends_with(&last.repeat(100)));
        assert!(!run.path().join(READBACK).exists());
    }

    #[test]
    fn what_a_power_cut_left_is_ended_where_it_stops() {
        let whole = encoded(&[data(1, 0, b"abcd"), data(2, 4, b"efgh")]);
        let damaged = {
            let mut bytes = whole.clone();
            // The kind of the first record: sound ones follow it.
            bytes[20] = 0xff;
            bytes
        };
        for (what, bytes, kept) in [
            ("nothing", vec![], Some("")),
            ("whole records", whole.clone(), Some("abcdefgh")),
            (
                "a part of a header",
                [&whole[..], &whole[..9]].concat(),
                Some("abcdefgh"),
            ),
            ("damage", damaged, None),
        ] {
            let run = tempfile::tempdir().expect("tempdir");
            let path = piped::path(run.path(), 5, 0);
            fs::write(&path, &bytes).expect("write");
            assert_eq!(end_left(run.path(), 8, |_, _| true).expect("look"), 0);
            assert_eq!(fs::read(&path).expect("read"), bytes, "{what}: followed");

            assert_eq!(end_left(run.path(), 8, |_, _| false).expect("end"), 1);
            let Some(kept) = kept else {
                assert_eq!(fs::read(&path).expect("read"), bytes, "{what}");
                continue;
            };
            let piped = piped::read(&path).expect("read");
            let cut = piped.end.expect("ended");
            assert_eq!((cut.kind, cut.offset), (Kind::Cut, kept.len() as u64));
            assert_eq!(text(piped.records), kept, "{what}");
            assert_eq!(end_left(run.path(), 8, |_, _| false).expect("look"), 0);
        }
    }

    #[test]
    fn what_a_power_cut_left_of_a_long_output_is_rid_of_its_middle() {
        let run = tempfile::tempdir().expect("tempdir");
        let path = piped::path(run.path(), 5, 0);
        fs::write(&path, encoded(&[data(1, 0, b"abcdefghij")])).expect("write");
        assert_eq!(end_left(run.path(), 3, |_, _| false).expect("end"), 1);
        let piped = piped::read(&path).expect("read");
        assert_eq!(piped.end.expect("ended").offset, 10);
        assert_eq!(text(piped.records), "abc[4]hij");
    }
}
