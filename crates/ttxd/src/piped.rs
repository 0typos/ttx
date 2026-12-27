//! What recorded commands write (decision 33): the kernel's chunks of each command's
//! standard output and error, kept per destination as its head and its tail in a file of
//! the command's run (`ttx_log::piped`); one that kept nothing is a line of the run's ends.
//!
//! Capture keeps count here of which bytes came, and hands them to a thread that writes them
//! ([`writer`]). A destination that is a regular file on a local filesystem is held by name from
//! the start, and read back at the end where the kernel missed any of it: some writes
//! (`copy_file_range`, `sendfile`, `splice`) never pass the hooks.

mod writer;

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::aside::Shortly;
use crate::outputs::Held;
use crate::retention_policy::FOLLOW_LIMIT;
use crate::server::run_activity::RunKey;
use ttx_bpf::loader::ends::{Ends, HeldEnd};
use ttx_bpf_event::{OUT_END_BYTES, OUT_ENDS, out_end_key};
use ttx_frame::v1;
use ttx_log::piped::{self, Kind, Record};
use ttx_log::tombstone;

use writer::{Done, Ending, Kept, ReadBack, Spot, Writer};

/// Bytes of output held in memory for the disk. Past it, what comes is dropped and shows as a gap:
/// capture never waits.
const HELD: u64 = 64 << 20;
/// Records of one destination that are handed over at once, without waiting for a flush.
const HAND_OVER: usize = 64 << 10;
/// Chunks this close in time, one after the other, are one record, up to so many bytes: apart, an
/// output written a byte at a time takes 25 times its size.
const TOGETHER: Duration = Duration::from_micros(100);
const TOGETHER_MOST: u64 = 4096;
/// Commands followed at once: past it, a new one's output is not kept.
const FOLLOWED: usize = 4096;
/// How long a destination waits after its command's exit for the kernel's end of it.
const END_WAIT: Duration = Duration::from_secs(10);
/// An output that has a place for its end in the kernel, and writes less to it between two looks
/// than this, gives it back: there are only [`OUT_ENDS`].
const END_IDLE: u64 = 64 << 10;
/// How long capture waits for files to be read back at once, and again in each second.
const READ_WAIT: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 100 });

pub(crate) struct Piped {
    /// Bytes kept per destination: half from its start, half from its end.
    max: u64,

    /// Files are read back aside: they are the user's, who can make that wait.
    reads: Shortly<Grown, Option<Vec<Part>>>,
    cmds: HashMap<u64, Cmd>,
    tgids: HashMap<u32, u64>,
    writer: Writer,

    /// Destinations with records that were not handed over yet.
    waiting: Vec<(u64, u8)>,

    /// Destinations that ended and are not on disk yet, with their runs.
    settling: HashMap<(u64, u8), PathBuf>,

    /// Where the kernel keeps the ends of outputs written faster than its ring may be filled.
    pub(crate) ends: Option<Ends>,

    /// Those ends as they were last looked at, by their place.
    looked: [Option<HeldEnd>; OUT_ENDS as usize],

    /// Chunks that belonged to no command being followed.
    pub(crate) strays: u64,

    /// Destinations not kept for a failure of the disk. Of each pair here the second is the
    /// bytes known to be missing.
    pub(crate) failed: (u64, u64),

    /// Commands not followed because [`FOLLOWED`] were.
    pub(crate) turned_away: (u64, u64),

    /// Destinations of which less was kept than is promised.
    pub(crate) short: (u64, u64),

    /// Destinations whose end never came: their command ended without it, or could not be followed
    /// on.
    pub(crate) unended: (u64, u64),
}

/// Output remains part of its run after the process exits or execs again.
#[derive(Clone, Copy)]
pub(crate) struct Output {
    pub run: RunKey,
    pub tgid: Option<u32>,
    pub at: u64,
}

struct Cmd {
    dir: PathBuf,
    /// A file is read back only if it belongs to the run owner.
    run: RunKey,
    tgid: u32,
    slots: [Option<Dest>; 2],
    since: Instant,
    exited: Option<Instant>,
}

impl Cmd {
    /// That it wrote something `at` this time.
    fn output(&self, at: u64) -> Output {
        Output {
            run: self.run,
            tgid: self.exited.is_none().then_some(self.tgid),
            at,
        }
    }
}

#[derive(Default)]
struct Dest {
    /// A local regular file the command wrote to, held by name, and where its writes began.
    held: Option<(Held, u64)>,

    /// Past the highest byte received, even if two chunks overlap.
    next: u64,

    /// Bytes were not sent, or not held.
    gaps: bool,

    /// The offsets of what was kept.
    written: Ranges,

    /// Where the latest chunks began: one given a place already taken is put after the rest.
    recent: VecDeque<u64>,

    /// Upper bound of offsets currently in `recent` to skip scanning on monotonic writes.
    max_recent: u64,

    /// Records to hand over, and how many bytes of output are in them.
    records: Vec<u8>,
    payload: u64,

    /// The last of those.
    last: Option<Last>,
}

/// A record that the next chunk may still join.
struct Last {
    /// Where it begins in [`Dest::records`].
    at: usize,
    ts_unix_ns: u64,

    /// The offsets of its bytes.
    range: Range<u64>,
}

/// Which bytes of a destination are held, in order and apart. What is missing of an output is
/// told from these: capture reads nothing back for it.
#[derive(Clone, Default, serde::Deserialize, serde::Serialize)]
struct Ranges(Vec<Range<u64>>);

impl From<Range<u64>> for Ranges {
    fn from(one: Range<u64>) -> Ranges {
        Ranges(Vec::from_iter((!one.is_empty()).then_some(one)))
    }
}

impl Ranges {
    /// Past this many, those in the middle that is left out go, and then the smallest hole is taken
    /// for held: what is said to be missing is then too little, never too much.
    const MOST: usize = 64;

    /// Add `new`, where nothing in `middle` is promised.
    fn add(&mut self, new: Range<u64>, middle: Range<u64>) {
        if new.is_empty() {
            return;
        }
        // Nearly always the next bytes in order.
        if let Some(last) = self.0.last_mut()
            && last.start <= new.start
            && new.start <= last.end
        {
            last.end = last.end.max(new.end);
            return;
        }
        let from = self.0.partition_point(|r| r.end < new.start);
        let to = self.0.partition_point(|r| r.start <= new.end);
        let joined = self.0[from..to]
            .iter()
            .fold(new, |all, r| all.start.min(r.start)..all.end.max(r.end));
        self.0.splice(from..to, [joined]);
        if self.0.len() > Self::MOST {
            self.0
                .retain(|r| r.start < middle.start || r.end > middle.end);
        }
        if self.0.len() > Self::MOST {
            let hole = |i: &usize| self.0[*i].start - self.0[i - 1].end;
            if let Some(i) = (1..self.0.len()).min_by_key(hole) {
                self.0[i - 1].end = self.0[i].end;
                self.0.remove(i);
            }
        }
    }
}

impl Dest {
    /// Keep `bytes`, which begin at `offset`, for the file. `held` is what waits for the disk.
    fn keep(&mut self, ts_unix_ns: u64, offset: u64, bytes: &[u8], half: u64, held: &AtomicU64) {
        let range = offset..offset + bytes.len() as u64;
        self.next = self.next.max(range.end);
        let size = (piped::HEADER + bytes.len()) as u64;
        if held.load(Ordering::Relaxed) + size > HELD {
            self.gaps = true;
            return;
        }
        let before = self.records.len();
        match &mut self.last {
            Some(last) if last.joins(ts_unix_ns, &range) => {
                last.range.end = range.end;
                let len = (last.range.end - last.range.start) as u32;
                self.records.extend_from_slice(bytes);
                piped::set_len(&mut self.records[last.at..], len);
            }
            last => {
                *last = Some(Last {
                    at: before,
                    ts_unix_ns,
                    range: range.clone(),
                });
                piped::encode_into(&mut self.records, ts_unix_ns, offset, Kind::Data, bytes);
            }
        }
        held.fetch_add((self.records.len() - before) as u64, Ordering::Relaxed);
        self.payload += bytes.len() as u64;
        self.written
            .add(range, half..self.next.saturating_sub(half).max(half));
    }
}

impl Last {
    /// Whether a chunk of `range` that came at `ts_unix_ns` can be of this record.
    fn joins(&self, ts_unix_ns: u64, range: &Range<u64>) -> bool {
        range.start == self.range.end
            && range.end - self.range.start <= TOGETHER_MOST
            && u128::from(self.ts_unix_ns.abs_diff(ts_unix_ns)) <= TOGETHER.as_nanos()
    }
}

impl Piped {
    pub(crate) fn new(max: u64) -> Piped {
        let max = max.max(2);
        Piped {
            max,
            reads: Shortly::new("a file a command wrote to", read_back, READ_WAIT),
            cmds: HashMap::new(),
            tgids: HashMap::new(),
            writer: Writer::start(max / 2),
            waiting: Vec::new(),
            settling: HashMap::new(),
            ends: None,
            looked: [None; OUT_ENDS as usize],
            strays: 0,
            failed: (0, 0),
            turned_away: (0, 0),
            short: (0, 0),
            unended: (0, 0),
        }
    }

    /// Follow command `cid` (process `tgid`, recorded in the run at `dir`): each of its
    /// destinations the kernel follows too, a file, a pipe or a socket, and its standard
    /// error only where that is another than its output. `held` are those to read back.
    pub(crate) fn follow(
        &mut self,
        cid: u64,
        (tgid, run): (u32, RunKey),
        dir: PathBuf,
        stdio: &[v1::Stdio],
        mut held: [Option<Held>; 2],
    ) {
        use v1::stdio::Kind as K;
        if self.cmds.contains_key(&cid) {
            return;
        }

        // An exec in place (or a reused pid) ends the previous command even if its
        // destinations are still draining. Give their ends the usual grace period.
        self.exited(tgid);
        let mut slots: [Option<Dest>; 2] = [None, None];
        for one in stdio {
            let slot = match one.fd {
                1 => 0,
                2 if !one.same_as_fd1 => 1,
                _ => continue,
            };
            if matches!(one.kind(), K::File | K::Pipe | K::Socket) {
                slots[slot] = Some(Dest {
                    held: held[slot].take().map(|file| (file, one.start)),
                    ..Dest::default()
                });
            }
        }
        if slots.iter().all(Option::is_none) {
            return;
        }
        if self.cmds.len() >= FOLLOWED {
            self.turned_away.0 += 1;
        } else {
            self.tgids.insert(tgid, cid);
            self.cmds.insert(
                cid,
                Cmd {
                    dir,
                    run,
                    tgid,
                    slots,
                    since: Instant::now(),
                    exited: None,
                },
            );
        }
    }

    /// Command `cid`, whose run is at `dir`, is held to a rule that keeps its output out (it
    /// exec'd a held program in place): it is followed no further, and what was kept of it,
    /// before the exec too, is dropped. Its chunks still to come are strays. Returns whether some
    /// of it may be on its way to the disk still.
    pub(crate) fn forget(&mut self, cid: u64, dir: &Path) -> bool {
        let mut on_its_way = (0..2).any(|slot| self.settling.contains_key(&(cid, slot)));
        // Where it was followed into, which a sealed run makes another than `dir`.
        let mut dir = dir.to_owned();
        if let Some(cmd) = self.take_command(cid) {
            for dest in cmd.slots.into_iter().flatten() {
                on_its_way |= dest.next > 0;
                let held = &self.writer.held;
                held.fetch_sub(dest.records.len() as u64, Ordering::Relaxed);
            }
            dir = cmd.dir;
        }
        for slot in 0..2 {
            self.drop_end(out_end_key(cid, slot));
            let _ = fs::remove_file(piped::path(&dir, cid, slot));
        }
        // And once more after what was handed over already.
        self.writer.forget(dir, cid);
        on_its_way
    }

    /// What command `cid` (every one, for none) writes to a file is not read back at its end:
    /// a program root's rules hold writes there too, or may, and only what the kernel sent of
    /// the command's own is kept.
    pub(crate) fn not_read_back(&mut self, cid: Option<u64>) {
        for (_, cmd) in self
            .cmds
            .iter_mut()
            .filter(|(c, _)| cid.is_none_or(|cid| **c == cid))
        {
            for dest in cmd.slots.iter_mut().flatten() {
                if dest.held.take().is_some() {
                    // What the kernel missed is not filled in: said as a gap.
                    dest.gaps = true;
                }
            }
        }
    }

    /// A chunk the kernel sent.
    pub(crate) fn data(
        &mut self,
        ts_unix_ns: u64,
        cid: u64,
        slot: u8,
        offset: u64,
        bytes: &[u8],
    ) -> Option<Output> {
        let half = self.max / 2;
        let Some(cmd) = self.cmds.get_mut(&cid) else {
            self.strays += 1;
            return None;
        };
        let output = cmd.output(ts_unix_ns);
        let Some(dest) = cmd
            .slots
            .get_mut(usize::from(slot))
            .and_then(Option::as_mut)
        else {
            self.strays += 1;
            return None;
        };
        // Two writers given one place in the stream: the second goes after what is known, so
        // its bytes are kept, if not in their place.
        let offset = if !dest.recent.is_empty()
            && offset <= dest.max_recent
            && dest.recent.contains(&offset)
        {
            dest.next
        } else {
            offset
        };
        if dest.recent.len() >= 256 {
            dest.recent.pop_front();
        }
        dest.recent.push_back(offset);
        dest.max_recent = dest.max_recent.max(offset);
        if offset > dest.next {
            dest.gaps = true;
        }
        let first = dest.records.is_empty();
        dest.keep(ts_unix_ns, offset, bytes, half, &self.writer.held);
        if dest.records.len() >= HAND_OVER {
            self.hand_over(cid, slot);
        } else if first {
            self.waiting.push((cid, slot));
        }
        Some(output)
    }

    /// Hand a destination's records to the thread that writes them.
    fn hand_over(&mut self, cid: u64, slot: u8) {
        if let Some(cmd) = self.cmds.get_mut(&cid)
            && let Some(dest) = &mut cmd.slots[usize::from(slot)]
            && !dest.records.is_empty()
        {
            let spot = Spot {
                dir: cmd.dir.clone(),
                cid,
                slot,
            };
            dest.last = None;
            self.writer.append(
                spot,
                std::mem::take(&mut dest.records),
                std::mem::take(&mut dest.payload),
            );
        }
    }

    /// Let what came be written.
    pub(crate) fn flush(&mut self) {
        for (cid, slot) in std::mem::take(&mut self.waiting) {
            self.hand_over(cid, slot);
        }
    }

    /// Take what the kernel holds of the end of an output, if it holds any. What it was written
    /// after went by the ring, or was passed over: more of it is not to come. `last`: what a
    /// writer is still in now is not waited for again. Returns whether a writer stayed in it.
    fn take_end(&mut self, cid: u64, slot: u8, last: bool) -> bool {
        let half = self.max / 2;
        let key = out_end_key(cid, slot);
        let (Some(ends), Some(dest)) = (
            &mut self.ends,
            self.cmds
                .get_mut(&cid)
                .and_then(|cmd| cmd.slots[usize::from(slot)].as_mut()),
        ) else {
            return false;
        };
        let mut stayed = false;
        for held in ends.held().into_iter().filter(|held| held.key == key) {
            // One not given back in time, or not to be read, shows as missing.
            let Some(mut taken) = ends.take(held.index, key) else {
                stayed = true;
                if last {
                    dest.gaps = true;
                    dest.next = dest.next.max(held.through);
                }
                continue;
            };
            let through = taken.through();
            let bytes = taken
                .bytes()
                .inspect_err(|e| eprintln!("ttxd: read the end of an output: {e}"))
                .unwrap_or_default();
            let from = bytes.as_ref().map_or(through, |bytes| bytes.from);
            // Of what was passed over, only the part in the first or the last `half` is missed.
            if from > dest.next && (dest.next < half || through - from < half) {
                dest.gaps = true;
            }
            if let Some(bytes) = bytes {
                let ago = crate::monotonic_ns().saturating_sub(bytes.ts_ns);
                let ts_unix_ns = crate::health::unix_ns().saturating_sub(ago);
                let mut at = from;
                for part in bytes.parts.into_iter().filter(|part| !part.is_empty()) {
                    dest.keep(ts_unix_ns, at, part, half, &self.writer.held);
                    at += part.len() as u64;
                }
            }
            dest.next = dest.next.max(through);
        }
        self.hand_over(cid, slot);
        stayed
    }

    /// Give back the kernel's place for the end of an output, with what it holds.
    fn drop_end(&mut self, key: u64) {
        let Some(ends) = &mut self.ends else {
            return;
        };
        for held in ends.held().into_iter().filter(|held| held.key == key) {
            drop(ends.take(held.index, key));
        }
    }

    /// Take the end of each output, so that the disk has it, where another place is free for it to
    /// go on in; and of one that is written to slowly by now in any case. Drop those of outputs
    /// that are not followed. Returns the commands that wrote to theirs since the last look, as
    /// nothing they write comes by the ring.
    fn look_at_ends(&mut self, now_ns: u64, now_unix_ns: u64) -> HashMap<u64, Output> {
        let mut wrote = HashMap::new();
        let Some(ends) = &self.ends else {
            return wrote;
        };
        // Where more than a place holds is kept, it is taken before it is written over.
        let long = self.max / 2 > OUT_END_BYTES;
        let held = ends.held();
        let waits = self.writer.held.load(Ordering::Relaxed);
        let early = long || (held.len() < OUT_ENDS as usize && waits < HELD / 4);
        let mut before = std::mem::replace(&mut self.looked, [None; OUT_ENDS as usize]);
        let mut took = false;
        // Waited for once in a look: the ring fills meanwhile.
        let mut stayed = false;
        for held in held {
            let (cid, slot) = (held.key >> 1, (held.key & 1) as u8);
            let Some(cmd) = self
                .cmds
                .get(&cid)
                .filter(|cmd| cmd.slots[usize::from(slot)].is_some())
            else {
                // It is named for when it started, and word of that may still be on its way here.
                let old = u128::from(now_ns.saturating_sub(cid)) >= END_WAIT.as_nanos();
                if old && !(stayed && held.writers != 0) {
                    self.drop_end(held.key);
                    stayed |= held.writers != 0;
                }
                continue;
            };
            let last = before[held.index as usize]
                .take()
                .filter(|last| last.key == held.key);
            let grew = last.map(|last| held.bytes.wrapping_sub(last.bytes));
            if grew != Some(0) {
                wrote.insert(cid, cmd.output(now_unix_ns));
            }
            let idle = grew.is_some_and(|grew| grew < END_IDLE);
            if (idle || early) && !(stayed && held.writers != 0) {
                took = true;
                if !self.take_end(cid, slot, false) {
                    continue;
                }
                stayed = true;
            }
            self.looked[held.index as usize] = Some(held);
        }
        if took {
            // They were a second in memory already.
            self.writer.sync();
        }
        wrote
    }

    /// Bytes of output that are not with the kernel yet.
    pub(crate) fn waiting(&self) -> u64 {
        self.writer.held.load(Ordering::Relaxed)
    }

    /// Runs that more is to be written to.
    pub(crate) fn active_dirs(&self) -> impl Iterator<Item = &Path> {
        self.cmds
            .values()
            .map(|cmd| &cmd.dir)
            .chain(self.settling.values())
            .map(PathBuf::as_path)
    }

    /// The kernel's end of a destination: its command ended, having written `seen` bytes there.
    pub(crate) fn end(&mut self, ts_unix_ns: u64, cid: u64, slot: u8, seen: u64) {
        if !self.cmds.contains_key(&cid) {
            self.strays += 1;
            return;
        }
        self.finish(ts_unix_ns, cid, slot, Some(seen), false);
        self.forget_if_done(cid);
    }

    /// Process `tgid` has exited: its command's ends are due.
    pub(crate) fn exited(&mut self, tgid: u32) {
        if let Some(cid) = self.tgids.remove(&tgid)
            && let Some(cmd) = self.cmds.get_mut(&cid)
        {
            cmd.exited.get_or_insert_with(Instant::now);
        }
    }

    /// Finish what is overdue: a destination whose command exited and whose end did not come,
    /// one whose command is gone unseen, and every one in a run that was deleted. Returns the
    /// commands found to have written: [`Self::look_at_ends`].
    pub(crate) fn sync(&mut self, now_unix_ns: u64) -> HashMap<u64, Output> {
        let now = Instant::now();
        let wrote = self.look_at_ends(crate::monotonic_ns(), now_unix_ns);
        self.flush();
        self.note_done();
        if self.cmds.is_empty() {
            return wrote;
        }
        let mut tombstoned: HashMap<&Path, bool> = HashMap::new();
        let pid_alive = |tgid: u32| -> bool {
            let Ok(pid) = i32::try_from(tgid) else {
                return false;
            };
            if pid <= 0 {
                return false;
            }
            // SAFETY: kill(pid, 0) sends no signal and only checks process existence.
            let rc = unsafe { libc::kill(pid, 0) };
            rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        };
        let due: Vec<u64> = self
            .cmds
            .iter()
            .filter(|(_, cmd)| {
                cmd.exited
                    .is_some_and(|at| now.saturating_duration_since(at) >= END_WAIT)
                    || now.saturating_duration_since(cmd.since) >= FOLLOW_LIMIT
                    || (cmd.exited.is_none() && !pid_alive(cmd.tgid))
                    || *tombstoned
                        .entry(cmd.dir.as_path())
                        .or_insert_with(|| tombstone::is_tombstoned(&cmd.dir))
            })
            .map(|(cid, _)| *cid)
            .collect();
        for cid in due {
            let Some(cmd) = self.cmds.get_mut(&cid) else {
                continue;
            };
            // Gone unseen: the end is given its time to come, from here.
            if cmd.exited.is_none()
                && now.saturating_duration_since(cmd.since) < FOLLOW_LIMIT
                && !tombstone::is_tombstoned(&cmd.dir)
            {
                cmd.exited = Some(now);
                continue;
            }
            let ended = cmd.exited.is_some();
            self.cut(cid, now_unix_ns, ended);
        }
        wrote
    }

    /// Nothing more is followed: every destination is finished with what it has, and is not waited
    /// for. `lost`: nobody asked for that, and what the commands write from here on is a loss.
    pub(crate) fn stop(&mut self, now_unix_ns: u64, lost: bool) {
        let all: Vec<u64> = self.cmds.keys().copied().collect();
        for cid in all {
            self.cut(cid, now_unix_ns, lost);
        }
    }

    /// Wait until what was handed over is on disk, or refused by it, and count what was not kept.
    pub(crate) fn settle(&mut self) {
        self.writer.settle();
        self.note_done();
    }

    /// Count what was not kept of the destinations that are done with.
    fn note_done(&mut self) {
        let done: Vec<Done> = self.writer.done().collect();
        for one in done {
            self.settling.remove(&(one.cid, one.slot));
            match one.kept {
                Kept::Failed(bytes) => note(&mut self.failed, bytes),
                Kept::Short(bytes) if one.unended => note(&mut self.unended, bytes),
                Kept::Short(bytes @ 1..) => note(&mut self.short, bytes),
                Kept::Short(0) | Kept::Gone => {}
            }
        }
    }

    /// Stop following a command, finishing what it has. `lost`: the kernel's end of what is left
    /// should have come, or would have.
    fn cut(&mut self, cid: u64, now_unix_ns: u64, lost: bool) {
        for slot in 0..2 {
            self.finish(now_unix_ns, cid, slot, None, lost);
        }
        self.take_command(cid);
    }

    fn forget_if_done(&mut self, cid: u64) {
        if self
            .cmds
            .get(&cid)
            .is_some_and(|cmd| cmd.slots.iter().all(Option::is_none))
        {
            self.take_command(cid);
        }
    }

    fn take_command(&mut self, cid: u64) -> Option<Cmd> {
        let cmd = self.cmds.remove(&cid)?;

        // An end can arrive after a new command has taken over this process id.
        if self.tgids.get(&cmd.tgid) == Some(&cid) {
            self.tgids.remove(&cmd.tgid);
        }
        Some(cmd)
    }

    /// End a destination, which the kernel said was written `seen` bytes, if it did. Where it is a
    /// local file the kernel did not see all of, what the file holds of it is read back.
    fn finish(&mut self, ts_unix_ns: u64, cid: u64, slot: u8, seen: Option<u64>, unended: bool) {
        self.take_end(cid, slot, true);
        self.hand_over(cid, slot);
        let Some(cmd) = self.cmds.get_mut(&cid) else {
            return;
        };
        let Some(dest) = cmd.slots.get_mut(usize::from(slot)).and_then(Option::take) else {
            return;
        };
        let confirmed = seen.unwrap_or_default().max(dest.next);
        let waits = self.writer.held.load(Ordering::Relaxed);
        let room = waits + self.max.min(confirmed) <= HELD;
        // Asked now: a moment later another command may have written to the file.
        let parts = dest
            .held
            .filter(|_| room && seen.is_some() && (dest.gaps || confirmed > dest.next))
            .and_then(|(held, start)| {
                self.reads.ask(Grown {
                    held,
                    uid: cmd.run.uid,
                    start,
                    half: self.max / 2,
                    confirmed,
                })
            })
            .flatten()
            .map(|parts| ReadBack::new(parts, &self.writer.held));
        let kind = if seen.is_some() { Kind::End } else { Kind::Cut };
        self.settling.insert((cid, slot), cmd.dir.clone());
        self.writer.end(Ending {
            spot: Spot {
                dir: cmd.dir.clone(),
                cid,
                slot,
            },
            end: Record {
                ts_unix_ns,
                offset: confirmed,
                kind,
                data: Vec::new(),
            },
            written: dest.written.0,
            parts,
            unended,
        });
        // A test looks at the counts right after.
        #[cfg(test)]
        self.note_done();
    }
}

/// Count one more destination, and the bytes missing of it.
fn note(total: &mut (u64, u64), bytes: u64) {
    total.0 += 1;
    total.1 += bytes;
}

/// How many of the first and last `half` of the `seen` bytes a destination was written are in
/// none of `ranges`. What is between them is left out on purpose.
fn short_of_promise(mut ranges: Vec<Range<u64>>, seen: u64, half: u64) -> u64 {
    ranges.sort_unstable_by_key(|r| r.start);
    let last = seen.saturating_sub(half).max(half);
    [0..half.min(seen), last..seen.max(last)]
        .into_iter()
        .map(|promised| {
            let mut at = promised.start;
            let mut missing = 0;
            for range in &ranges {
                missing += range.start.min(promised.end).saturating_sub(at);
                at = at.max(range.end).min(promised.end);
            }
            missing + (promised.end - at)
        })
        .sum()
}

/// Only offsets cross the restart in the checkpoint. Bytes stay in the destination's own file and
/// under its deletion rules.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct Pending {
    pub(crate) cid: u64,
    since_ns: u64,
    slots: [Option<PendingDest>; 2],
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingDest {
    next: u64,
    recent: VecDeque<u64>,

    /// The file's inode and length.
    file: Option<(u64, u64)>,

    /// Where a tail that is to be written again began, and its records: read by a daemon that
    /// held it in memory, for which there is none.
    head: u64,
    starts: Vec<u64>,

    /// What the file holds. A daemon that did not save it did not say what was missing: nothing is
    /// taken to be.
    #[serde(default)]
    written: Option<Ranges>,
}

impl PendingDest {
    /// The destination, and its file and that one's length if it has one. Never reacquire a user's
    /// file by pid.
    fn reopen(self, path: &Path) -> io::Result<(Dest, Option<(File, u64)>)> {
        let dest = Dest {
            next: self.next,
            max_recent: self.recent.iter().copied().max().unwrap_or_default(),
            recent: self.recent,
            written: self.written.unwrap_or_else(|| Ranges::from(0..self.next)),
            ..Dest::default()
        };
        let Some((ino, len)) = self.file else {
            if path.try_exists()? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            return Ok((dest, None));
        };
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.ino() != ino || meta.len() != len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((dest, Some((file, len))))
    }
}

impl Piped {
    pub(crate) fn limit(&self) -> u64 {
        self.max
    }

    /// Put on disk what there is of every command, before each is paused by itself.
    pub(crate) fn before_pauses(&mut self) {
        let all: Vec<u64> = self.cmds.keys().copied().collect();
        for (cid, slot) in all.into_iter().flat_map(|cid| [(cid, 0), (cid, 1)]) {
            self.take_end(cid, slot, true);
        }
        self.settle();
    }

    /// Leave the command pending, with no premature end for the packer or indexer.
    pub(crate) fn pause(
        &mut self,
        tgid: u32,
        dir: &Path,
        now_ns: u64,
    ) -> io::Result<Option<Pending>> {
        let Some(&cid) = self.tgids.get(&tgid) else {
            return Ok(None);
        };
        let to_pause = |cmd: &Cmd| cmd.exited.is_none() && cmd.dir == dir;
        if !self.cmds.get(&cid).is_some_and(to_pause) {
            return Ok(None);
        }
        for slot in 0..2 {
            self.take_end(cid, slot, true);
            self.hand_over(cid, slot);
        }
        let Some(cmd) = self.cmds.get_mut(&cid) else {
            return Ok(None);
        };
        let since_ns = now_ns.saturating_sub(cmd.since.elapsed().as_nanos() as u64);
        let mut slots = [None, None];
        for (slot, dest) in (0..).zip(&cmd.slots) {
            if let Some(dest) = dest {
                let file = self.writer.pause(cid, slot)?;
                slots[usize::from(slot)] = Some(PendingDest {
                    next: dest.next,
                    recent: dest.recent.clone(),
                    file,
                    head: file.map_or(0, |(_, len)| len),
                    starts: Vec::new(),
                    written: Some(dest.written.clone()),
                });
            }
        }
        self.take_command(cid);
        Ok(Some(Pending {
            cid,
            since_ns,
            slots,
        }))
    }

    /// A stale generation keeps its bytes and gets the usual unconfirmed end.
    pub(crate) fn restore(
        &mut self,
        pending: Pending,
        dir: &Path,
        run: RunKey,
        tgid: u32,
        pack: Option<&ttx_log::packs::Pack>,
        resume: bool,
    ) -> bool {
        let cid = pending.cid;
        if gone(dir, cid) || self.cmds.contains_key(&cid) || self.tgids.contains_key(&tgid) {
            return false;
        }
        let age = Duration::from_nanos(crate::monotonic_ns().saturating_sub(pending.since_ns));
        let overdue = age >= FOLLOW_LIMIT;
        let resume = resume && !overdue && self.cmds.len() < FOLLOWED;
        let mut slots = [None, None];
        for (i, saved) in pending.slots.into_iter().enumerate() {
            let Some(saved) = saved else { continue };
            let slot = i as u8;
            let path = piped::path(dir, cid, slot);
            if tombstone::expired_marker(&path).exists()
                || pack.is_some_and(|p| p.may_contain(cid, slot))
            {
                continue;
            }
            match saved.reopen(&path) {
                Ok((dest, file)) => {
                    if let Some((file, len)) = file {
                        let spot = Spot {
                            dir: dir.to_owned(),
                            cid,
                            slot,
                        };
                        self.writer.adopt(spot, file, len, len.min(dest.next));
                    }
                    slots[i] = Some(dest);
                }
                Err(e) => eprintln!("ttxd: cannot resume {}: {e}", path.display()),
            }
        }
        if slots.iter().all(Option::is_none) {
            return false;
        }
        self.cmds.insert(
            cid,
            Cmd {
                dir: dir.to_owned(),
                run,
                tgid,
                slots,
                since: Instant::now() - age.min(FOLLOW_LIMIT),
                exited: None,
            },
        );
        if !resume {
            self.cut(cid, crate::health::unix_ns(), !overdue);
            return false;
        }
        self.tgids.insert(tgid, cid);
        true
    }

    /// End what an earlier daemon left without an end in the run at `dir`, and this one does not
    /// follow.
    pub(crate) fn end_left(&mut self, dir: &Path) -> io::Result<()> {
        self.settle();
        let followed = |cid: u64, slot: u8| {
            self.cmds
                .get(&cid)
                .is_some_and(|cmd| cmd.slots[usize::from(slot)].is_some())
        };
        self.unended.0 += writer::end_left(dir, self.max / 2, followed)?;
        Ok(())
    }
}

/// Whether nothing more is to be kept of command `cid` in the run at `dir`: the run was
/// deleted, or what the command wrote was removed (its other destination may still be
/// followed, and must not bring a file back).
fn gone(dir: &Path, cid: u64) -> bool {
    tombstone::is_tombstoned(dir) || !dir.is_dir() || ttx_log::removals::removed_from(dir, cid)
}

/// The name a file is written under before it takes the place of another, one at a time.
pub(crate) const READBACK: &str = ".ttx-readback";

/// Bytes at an offset.
type Part = (u64, Vec<u8>);

/// A file that a command of `uid` wrote to, held by name.
struct Grown {
    held: Held,
    uid: u32,

    /// Where the command's writes began.
    start: u64,

    /// As much as is kept from their start, and from their end.
    half: u64,

    /// How many bytes the kernel counted.
    confirmed: u64,
}

/// The bytes a command added to a file: the first and last `half` of them by offset (one part
/// where they all fit).
fn read_back(grown: &Grown) -> Option<Vec<Part>> {
    let Grown {
        ref held,
        uid,
        start,
        half,
        confirmed,
    } = *grown;
    let mut file = held.open()?;
    let meta = file.metadata().ok()?;
    // Opened by root, so only a file of the run's own user: another's, which that user may
    // write to but not read, keeps what the kernel saw written and no more.
    if meta.uid() != uid {
        return None;
    }
    let size = meta.len();
    let region = size.checked_sub(start)?;
    if region != confirmed {
        return None;
    }
    let mut read = |from: u64, n: u64| -> Option<Vec<u8>> {
        file.seek(SeekFrom::Start(start + from)).ok()?;
        let mut data = vec![0; n as usize];
        file.read_exact(&mut data).ok()?;
        Some(data)
    };
    let head = region.min(half);
    let mut parts = vec![(0, read(0, head)?)];
    if region > head {
        let from = (region - half).max(head);
        parts.push((from, read(from, region - from)?));
    }
    let after = file.metadata().ok()?;
    if after.uid() != uid || after.len() != size {
        return None;
    }
    parts.retain(|(_, data)| !data.is_empty());
    Some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;
    use std::os::fd::AsRawFd;
    use ttx_bpf_event::{OUT_END_AT, OutEnd, OutEndSlot};
    use ttx_log::piped::Found;

    fn own() -> RunKey {
        RunKey {
            // SAFETY: getuid cannot fail.
            uid: unsafe { libc::getuid() },
            id: ttx_id::Id::from_u128(1),
        }
    }

    fn stdio(fd: u32, kind: v1::stdio::Kind) -> v1::Stdio {
        v1::Stdio {
            fd,
            kind: kind.into(),
            ..Default::default()
        }
    }

    fn kept(dir: &std::path::Path, cid: u64, slot: u8) -> ttx_log::piped::Piped {
        match piped::find(dir, cid, slot) {
            Found::Piped(p) => p,
            other => panic!("not kept: {other:?}"),
        }
    }

    /// Bytes in memory that wait for the disk.
    fn waits(piped: &Piped) -> u64 {
        piped.writer.held.load(Ordering::Relaxed)
    }

    /// `file` as it is held of a process of this one's mounts.
    fn by_name(file: File) -> Held {
        Held::new(file, File::open("/proc/self/mountinfo").ok())
    }

    #[test]
    fn a_long_output_keeps_its_head_and_its_tail_and_says_what_went() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(8);
        let pipe = stdio(1, v1::stdio::Kind::Pipe);
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            std::slice::from_ref(&pipe),
            [None, None],
        );
        piped.data(1, 5, 0, 0, b"abcdef");
        // Bytes 6..10 were never sent.
        piped.data(2, 5, 0, 10, b"klmnop");
        piped.end(3, 5, 0, 16);
        let p = kept(run.path(), 5, 0);
        let gap = |n: u64| format!("[{n}]").into_bytes();
        assert_eq!(p.text(gap), b"abcd[8]mnop");
        assert_eq!((p.kept(), p.seen()), (8, Some(16)));
        assert_eq!(waits(&piped), 0);
        // Two chunks given one place: both kept.
        piped.follow(
            8,
            (80, own()),
            run.path().into(),
            std::slice::from_ref(&pipe),
            [None, None],
        );
        piped.data(1, 8, 0, 0, b"aa");
        piped.data(1, 8, 0, 0, b"bb");
        piped.end(2, 8, 0, 2);
        assert_eq!(kept(run.path(), 8, 0).text(gap), b"aabb");
        // Its stderr was the same pipe, and is not followed apart.
        let both = [
            pipe,
            v1::Stdio {
                same_as_fd1: true,
                ..stdio(2, v1::stdio::Kind::Pipe)
            },
        ];
        piped.follow(6, (60, own()), run.path().into(), &both, [None, None]);
        piped.data(1, 6, 1, 0, b"x");
        assert_eq!(piped.strays, 1);
        assert!(piped.cmds[&6].slots[1].is_none());
    }

    #[test]
    fn what_the_disk_does_not_take_in_time_shows_as_missing() {
        let run = tempfile::tempdir().unwrap();
        let mut piped = Piped::new(64);
        let pipe = [stdio(1, v1::stdio::Kind::Pipe)];
        piped.follow(5, (50, own()), run.path().into(), &pipe, [None, None]);
        piped.data(1, 5, 0, 0, b"before");
        let others = HELD - waits(&piped) - 1;
        piped.writer.held.fetch_add(others, Ordering::Relaxed);
        piped.data(2, 5, 0, 6, b"dropped");
        piped.writer.held.fetch_sub(others, Ordering::Relaxed);
        piped.data(3, 5, 0, 13, b"after");
        piped.end(4, 5, 0, 18);
        let gap = |n: u64| format!("[{n}]").into_bytes();
        assert_eq!(kept(run.path(), 5, 0).text(gap), b"before[7]after");
        assert_eq!((piped.short, piped.failed), ((1, 7), (0, 0)));
        assert_eq!(waits(&piped), 0);
    }

    #[test]
    fn an_output_written_a_byte_at_a_time_takes_little_more_than_its_size() {
        let run = tempfile::tempdir().unwrap();
        let mut piped = Piped::new(200_000);
        let pipe = stdio(1, v1::stdio::Kind::Pipe);
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            std::slice::from_ref(&pipe),
            [None, None],
        );
        let byte = |offset: u64| (offset % 251) as u8;
        for offset in 100_000..250_000u64 {
            piped.data(offset * 1_000, 5, 0, offset, &[byte(offset)]);
        }
        piped.flush();
        let file = piped::path(run.path(), 5, 0);
        let long = fs::metadata(&file).unwrap().len();
        assert!(long < 200_000, "{long} bytes in the file");
        piped.end(250_000_000, 5, 0, 250_000);
        let p = kept(run.path(), 5, 0);
        let all: Vec<u8> = (100_000..250_000).map(byte).collect();
        assert_eq!(p.text(|_| Vec::new()), all);
        // What was written later than the chunk before it, by more than a moment, keeps its time.
        let at: Vec<u64> = p.records.iter().map(|r| r.ts_unix_ns).collect();
        assert!(at.windows(2).all(|two| two[0] < two[1]));
        let moment = TOGETHER.as_nanos() as u64;
        for r in p.records.iter().filter(|r| r.kind == Kind::Data) {
            assert!(r.data.len() as u64 <= moment / 1_000 + 1);
            assert!(r.offset * 1_000 >= r.ts_unix_ns);
        }
    }

    #[test]
    fn the_tail_keeps_the_highest_offsets_in_any_arrival_order() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(8);
        let pipe = stdio(1, v1::stdio::Kind::Pipe);
        let chunks = [(0, b"ABCD"), (4, b"EFGH"), (8, b"IJKL")];
        for (cid, order) in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ]
        .into_iter()
        .enumerate()
        {
            let cid = cid as u64 + 1;
            piped.follow(
                cid,
                (50, own()),
                run.path().into(),
                std::slice::from_ref(&pipe),
                [None, None],
            );
            for i in order {
                let (offset, bytes) = chunks[i];
                piped.data(1, cid, 0, offset, bytes);
            }
            piped.end(2, cid, 0, 12);
            let p = kept(run.path(), cid, 0);
            assert_eq!(
                p.text(|n| format!("[{n}]").into_bytes()),
                b"ABCD[4]IJKL",
                "{order:?}"
            );
        }
    }

    /// The kernel's memory for outputs' ends, as a file laid out the same.
    struct EndsMap(File);

    impl EndsMap {
        fn new(piped: &mut Piped) -> EndsMap {
            let map = tempfile::tempfile().expect("a file");
            map.set_len(u64::from(OUT_ENDS) * size_of::<OutEndSlot>() as u64)
                .expect("its size");

            // SAFETY: The fixture owns the full-sized file. Its only writer
            // finishes each mock update before handing the slot to Piped.
            let ends = unsafe { Ends::open(map.try_clone().expect("held twice").into()) };
            piped.ends = Some(ends.expect("mapped"));
            EndsMap(map)
        }

        /// The end at `index` as the programs leave it: `bytes` written from `start` on, by
        /// writers that are gone.
        fn write(&self, index: u32, (cid, slot): (u64, u8), start: u64, bytes: &[u8]) {
            use std::os::unix::fs::FileExt;
            let at = u64::from(index) * size_of::<OutEndSlot>() as u64;
            let through = start + bytes.len() as u64;
            for (offset, byte) in (start..).zip(bytes) {
                let place = at + OUT_END_AT as u64 + offset % OUT_END_BYTES;
                self.0.write_all_at(&[*byte], place).expect("written");
            }
            for (field, value) in [
                (offset_of!(OutEnd, start), start),
                (offset_of!(OutEnd, bytes), bytes.len() as u64),
                (offset_of!(OutEnd, through), through),
                (offset_of!(OutEnd, valid_from), start),
                (offset_of!(OutEnd, ts_ns), crate::monotonic_ns()),
                (offset_of!(OutEnd, owner), out_end_key(cid, slot)),
            ] {
                self.set(index, field, value);
            }
        }

        fn set(&self, index: u32, field: usize, value: u64) {
            use std::os::unix::fs::FileExt;
            let at = u64::from(index) * size_of::<OutEndSlot>() as u64 + field as u64;
            self.0
                .write_all_at(&value.to_ne_bytes(), at)
                .expect("written");
        }
    }

    fn held(piped: &Piped) -> usize {
        piped.ends.as_ref().expect("given").held().len()
    }

    #[test]
    fn an_output_ends_with_what_the_kernel_held_of_it() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(8);
        let map = EndsMap::new(&mut piped);
        let both = [
            stdio(1, v1::stdio::Kind::Pipe),
            stdio(2, v1::stdio::Kind::Pipe),
        ];
        piped.follow(5, (50, own()), run.path().into(), &both, [None, None]);
        piped.data(1, 5, 0, 0, b"abcdef");
        // Written across the end of its memory, after a middle that is left out on purpose.
        let start = OUT_END_BYTES - 3;
        map.write(2, (5, 0), start, b"uvwxyz");
        piped.data(1, 5, 1, 0, b"abcdef");
        // A write that belongs in this one went elsewhere: where the rest fall is not known.
        map.write(3, (5, 1), 20, b"uvwxyz");
        map.set(3, offset_of!(OutEnd, bytes), 5);
        piped.end(3, 5, 0, start + 6);
        assert_eq!((held(&piped), piped.short), (1, (0, 0)));
        piped.end(3, 5, 1, 26);
        assert_eq!((held(&piped), piped.short), (0, (1, 4)));
        let gap = |n: u64| format!("[{n}]").into_bytes();
        let text = format!("abcd[{}]wxyz", start + 2 - 4);
        assert_eq!(kept(run.path(), 5, 0).text(gap), text.as_bytes());
        assert_eq!(kept(run.path(), 5, 1).seen(), Some(26));
        assert_eq!((waits(&piped), piped.failed), (0, (0, 0)));
    }

    #[test]
    fn an_end_no_longer_written_fast_is_given_back_and_what_follows_joins_it() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(16);
        let map = EndsMap::new(&mut piped);
        // The disk is behind, so none is taken early.
        piped.writer.held.fetch_add(HELD / 4, Ordering::Relaxed);
        let pipe = [stdio(1, v1::stdio::Kind::Pipe)];
        piped.follow(5, (50, own()), run.path().into(), &pipe, [None, None]);
        piped.data(1, 5, 0, 0, b"01234567");
        map.write(0, (5, 0), 12, b"cdef");
        // One nobody follows, whose command started just now, and one's of long ago.
        let now = 2 * END_WAIT.as_nanos() as u64;
        map.write(1, (now, 0), 12, b"cdef");
        map.write(2, (6, 0), 12, b"cdef");
        let wrote = |piped: &mut Piped| !piped.look_at_ends(now, 7).is_empty();
        assert!(wrote(&mut piped));
        assert_eq!(held(&piped), 2);
        // Written on, and then not.
        map.set(0, offset_of!(OutEnd, bytes), 4 + END_IDLE);
        assert!(wrote(&mut piped));
        assert_eq!(held(&piped), 2);
        map.set(0, offset_of!(OutEnd, bytes), 4);
        assert!(wrote(&mut piped));
        map.set(0, offset_of!(OutEnd, writers), 1);
        assert!(!wrote(&mut piped));
        assert_eq!(held(&piped), 2);
        map.set(0, offset_of!(OutEnd, writers), 0);
        assert!(!wrote(&mut piped));
        assert_eq!(held(&piped), 1);
        // What was still on its way by the ring, from before it and from after.
        piped.data(2, 5, 0, 8, b"89ab");
        piped.data(3, 5, 0, 16, b"gh");
        piped.end(4, 5, 0, 18);
        let gap = |n: u64| format!("[{n}]").into_bytes();
        assert_eq!(kept(run.path(), 5, 0).text(gap), b"01234567[2]abcdefgh");
        assert_eq!((piped.short, piped.failed), ((0, 0), (0, 0)));
        assert_eq!(waits(&piped), HELD / 4);
    }

    #[test]
    fn an_end_is_taken_each_second_where_it_costs_no_byte() {
        let run = tempfile::tempdir().expect("tempdir");
        let most = 2 * OUT_END_BYTES;
        for (what, max, places, behind, writers, taken) in [
            ("another place is free", most, OUT_ENDS - 1, 0, 0, true),
            ("a writer is in it", most, OUT_ENDS - 1, 0, 1, false),
            ("the disk is behind", most, OUT_ENDS - 1, HELD / 4, 0, false),
            ("no place is free", most, OUT_ENDS, 0, 0, false),
            ("more is kept than it holds", most + 2, OUT_ENDS, 0, 0, true),
        ] {
            let mut piped = Piped::new(max);
            let map = EndsMap::new(&mut piped);
            piped.writer.held.fetch_add(behind, Ordering::Relaxed);
            let pipe = [stdio(1, v1::stdio::Kind::Pipe)];
            piped.follow(5, (50, own()), run.path().into(), &pipe, [None, None]);
            map.write(0, (5, 0), 12, b"cdef");
            map.set(0, offset_of!(OutEnd, writers), writers);
            for other in 1..places {
                map.write(other, (100 + u64::from(other), 0), 12, b"cdef");
            }
            piped.look_at_ends(0, 7);
            let left = places as usize - usize::from(taken);
            assert_eq!(held(&piped), left, "{what}");
        }
    }

    #[test]
    fn overlapping_chunks_are_read_once() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(8);
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::Pipe)],
            [None, None],
        );
        piped.data(1, 5, 0, 6, b"gh");
        piped.data(2, 5, 0, 4, b"efg");
        piped.data(3, 5, 0, 5, b"fg");
        piped.end(4, 5, 0, 8);
        let p = kept(run.path(), 5, 0);
        assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"[4]efgh");
    }

    #[test]
    fn dropping_the_middle_does_not_change_which_overlapping_bytes_win() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(8);
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::Pipe)],
            [None, None],
        );
        piped.data(1, 5, 0, 4, b"abcd");
        piped.data(2, 5, 0, 6, b"efgh");
        piped.data(3, 5, 0, 5, b"WXYZ");
        piped.end(4, 5, 0, 10);
        let p = kept(run.path(), 5, 0);
        assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"[4]abcdZh");
    }

    #[test]
    fn overlapping_writes_do_not_hide_file_growth() {
        let run = tempfile::tempdir().expect("tempdir");
        let out = tempfile::NamedTempFile::new().expect("file");
        fs::write(out.path(), b"abcdefg").expect("write");
        let mut piped = Piped::new(8);
        let held = File::open(out.path()).expect("hold");
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::File)],
            [Some(by_name(held)), None],
        );
        piped.data(1, 5, 0, 0, b"abcd");
        piped.data(2, 5, 0, 2, b"cdef");
        piped.end(3, 5, 0, 7);
        assert_eq!(kept(run.path(), 5, 0).text(|_| b"!".to_vec()), b"abcdefg");
    }

    #[test]
    fn a_shortened_file_cannot_erase_what_the_kernel_saw() {
        let run = tempfile::tempdir().expect("tempdir");
        let out = tempfile::NamedTempFile::new().expect("file");
        let mut piped = Piped::new(8);
        let file = stdio(1, v1::stdio::Kind::File);
        for (cid, len) in [(1, 0), (2, 3), (3, 6)] {
            let held = File::open(out.path()).expect("hold");
            piped.follow(
                cid,
                (50, own()),
                run.path().into(),
                std::slice::from_ref(&file),
                [Some(by_name(held)), None],
            );
            fs::write(out.path(), b"abcdefgh").expect("write");
            piped.data(1, cid, 0, 0, b"abcd");
            out.as_file().set_len(len).expect("truncate");
            piped.end(2, cid, 0, 8);
            let p = kept(run.path(), cid, 0);
            assert_eq!(
                p.text(|n| format!("[{n}]").into_bytes()),
                b"abcd[4]",
                "length {len}"
            );
            assert_eq!(p.seen(), Some(8));
        }
    }

    #[test]
    fn readback_never_replaces_another_destinations_file() {
        for head in [false, true] {
            let run = tempfile::tempdir().unwrap();
            let out = tempfile::NamedTempFile::new().unwrap();
            fs::write(out.path(), b"abcdefgh").unwrap();
            let mut writer = Piped::new(8);
            writer.follow(
                5,
                (50, own()),
                run.path().into(),
                &[stdio(1, v1::stdio::Kind::File)],
                [Some(by_name(File::open(out.path()).unwrap())), None],
            );
            let path = piped::path(run.path(), 5, 0);
            if head {
                writer.data(1, 5, 0, 0, b"ab");
                writer.flush();
                fs::rename(&path, run.path().join("ours")).unwrap();
            }
            fs::write(&path, b"previous").unwrap();
            writer.end(2, 5, 0, 8);
            assert_eq!(fs::read(path).unwrap(), b"previous");
            assert!(!run.path().join(READBACK).exists());
            assert_eq!(writer.failed, (1, 8));
        }
    }

    #[test]
    fn readback_cannot_restore_an_expired_destination() {
        let run = tempfile::tempdir().expect("tempdir");
        let out = tempfile::NamedTempFile::new().expect("file");
        fs::write(out.path(), b"abcdefgh").expect("write");
        let mut piped = Piped::new(8);
        let held = File::open(out.path()).expect("hold");
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::File)],
            [Some(by_name(held)), None],
        );
        piped.data(1, 5, 0, 0, b"abc");
        let path = piped::path(run.path(), 5, 0);
        fs::write(tombstone::expired_marker(&path), "retention").expect("mark");
        piped.flush();
        fs::remove_file(&path).expect("expire");
        piped.end(2, 5, 0, 3);
        assert_eq!(piped::find(run.path(), 5, 0), Found::Expired);
        assert!(!path.exists());
    }

    #[test]
    fn a_file_that_cannot_be_replaced_by_a_shorter_one_keeps_all_it_has() {
        let run = tempfile::tempdir().expect("tempdir");
        let out = tempfile::NamedTempFile::new().expect("file");
        fs::write(out.path(), b"abcdefgh").expect("write");
        let mut piped = Piped::new(6);
        let held = File::open(out.path()).expect("hold");
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::File)],
            [Some(by_name(held)), None],
        );
        piped.data(1, 5, 0, 0, b"abcd");
        fs::create_dir(run.path().join(READBACK)).expect("prevent staging");
        piped.end(2, 5, 0, 8);
        let p = kept(run.path(), 5, 0);
        assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"abcd[1]fgh");
        assert_eq!((piped.short, piped.failed), ((0, 0), (0, 0)));
    }

    #[test]
    fn a_local_file_is_read_back_where_the_kernel_missed_its_writes() {
        let run = tempfile::tempdir().expect("tempdir");
        let out = tempfile::NamedTempFile::new().expect("file");
        fs::write(out.path(), b"before|0123456789").expect("write");
        let held = OpenOptions::new()
            .read(true)
            .open(out.path())
            .expect("hold");
        let mut piped = Piped::new(6);
        let file = v1::Stdio {
            start: 7,
            ..stdio(1, v1::stdio::Kind::File)
        };
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            std::slice::from_ref(&file),
            [Some(by_name(held)), None],
        );
        // The kernel saw one write of four bytes; the file grew by ten.
        piped.data(1, 5, 0, 0, b"0123");
        piped.end(2, 5, 0, 4);
        let p = kept(run.path(), 5, 0);
        assert!(p.records.iter().all(|r| r.kind == Kind::Data));
        assert_eq!(p.text(|_| vec![]), b"0123");
        assert_eq!(p.seen(), Some(4));

        // The last bytes of the file are kept before those of the middle that were seen.
        piped.follow(
            8,
            (80, own()),
            run.path().into(),
            std::slice::from_ref(&file),
            [Some(by_name(File::open(out.path()).unwrap())), None],
        );
        piped.data(1, 8, 0, 0, b"abcdef");
        piped.end(2, 8, 0, 10);
        let capped = kept(run.path(), 8, 0);
        assert_eq!(capped.kept(), 6);
        assert_eq!(capped.text(|n| format!("[{n}]").into_bytes()), b"abc[4]789");

        // A matching final count corroborates a gap, never an overwrite.
        piped.follow(
            6,
            (60, own()),
            run.path().into(),
            std::slice::from_ref(&file),
            [Some(by_name(File::open(out.path()).unwrap())), None],
        );
        piped.data(1, 6, 0, 0, b"AB");
        piped.data(2, 6, 0, 9, b"Z");
        piped.end(3, 6, 0, 10);
        let p = kept(run.path(), 6, 0);
        assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"AB2[4]78Z");
        assert_eq!(p.records.iter().filter(|r| r.kind == Kind::File).count(), 2);
        // Another user's file is not read back: what the kernel saw is all that is kept.
        let held = OpenOptions::new()
            .read(true)
            .open(out.path())
            .expect("hold");
        piped.follow(
            7,
            (
                70,
                RunKey {
                    uid: own().uid + 1,
                    ..own()
                },
            ),
            run.path().into(),
            std::slice::from_ref(&file),
            [Some(by_name(held)), None],
        );
        piped.data(1, 7, 0, 0, b"0123");
        piped.end(2, 7, 0, 4);
        let p = kept(run.path(), 7, 0);
        assert!(p.records.iter().all(|r| r.kind == Kind::Data));
        assert_eq!(p.seen(), Some(4));
        assert_eq!((piped.short, piped.failed), ((0, 0), (0, 0)));
    }

    #[test]
    fn only_bytes_missing_from_what_is_promised_count_as_short() {
        // Nothing seen; all kept, in any order and overlapping; only the middle left out.
        assert_eq!(short_of_promise(vec![], 0, 4), 0);
        assert_eq!(short_of_promise(vec![3..7, 0..4], 7, 4), 0);
        assert_eq!(short_of_promise(vec![0..4, 96..100], 100, 4), 0);
        // A hole in the first half, one over the middle's edge, and a lost end.
        assert_eq!(short_of_promise(vec![0..1, 3..4, 96..100], 100, 4), 2);
        assert_eq!(short_of_promise(vec![0..4, 98..100], 100, 4), 2);
        assert_eq!(short_of_promise(Ranges::from(0..2).0, 6, 4), 4);
        assert_eq!(short_of_promise(vec![], 100, 4), 8);
        // An odd limit promises its two halves, rounded down.
        assert_eq!(short_of_promise(Ranges::from(0..3).0, 7, 3), 3);
    }

    #[test]
    fn a_pipe_the_kernel_did_not_see_whole_is_counted_short_once() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(8);
        let pipe = [stdio(1, v1::stdio::Kind::Pipe)];
        for cid in [5, 6, 7] {
            piped.follow(
                cid,
                (cid as u32 * 10, own()),
                run.path().into(),
                &pipe,
                [None, None],
            );
        }
        // More than is kept, with nothing missed: the middle is left out on purpose.
        piped.data(1, 5, 0, 0, b"0123456789");
        piped.end(2, 5, 0, 10);
        assert_eq!(piped.short, (0, 0));
        // Two bytes of the head never came, and the last of the end neither.
        piped.data(1, 6, 0, 0, b"01");
        piped.data(1, 6, 0, 4, b"456");
        piped.end(2, 6, 0, 8);
        assert_eq!(piped.short, (1, 3));
        // An end that never came is told apart, and only once its command is over.
        piped.data(1, 7, 0, 2, b"23");
        piped.sync(9);
        piped.exited(70);
        piped.cmds.get_mut(&7).expect("followed").exited = Some(Instant::now() - END_WAIT);
        piped.sync(9);
        assert_eq!((piped.short, piped.unended), ((1, 3), (1, 2)));
        assert_eq!(piped.failed, (0, 0));
    }

    #[test]
    fn a_checkpoint_never_appends_to_an_existing_path() {
        let run = tempfile::tempdir().unwrap();
        let old = piped::path(run.path(), 7, 0);
        fs::write(&old, b"previous").unwrap();
        std::os::unix::fs::symlink(&old, piped::path(run.path(), 8, 0)).unwrap();
        for cid in [7, 8] {
            let mut writer = Piped::new(8);
            writer.follow(
                cid,
                (70, own()),
                run.path().into(),
                &[stdio(1, v1::stdio::Kind::Pipe)],
                [None, None],
            );
            writer.data(1, cid, 0, 4, b"efgh");
            assert!(writer.pause(70, run.path(), crate::monotonic_ns()).is_err());
            writer.stop(2, true);
            assert_eq!(fs::read(&old).unwrap(), b"previous");
            assert_eq!(writer.failed, (1, 4));
        }
    }

    #[test]
    fn a_failed_second_checkpoint_keeps_both_outputs_for_shutdown() {
        let run = tempfile::tempdir().unwrap();
        let mut writer = Piped::new(8);
        let both = [
            stdio(1, v1::stdio::Kind::Pipe),
            stdio(2, v1::stdio::Kind::Pipe),
        ];
        writer.follow(7, (70, own()), run.path().into(), &both, [None, None]);
        writer.data(1, 7, 0, 0, b"abcdefgh");
        writer.data(2, 7, 1, 4, b"WXYZ");

        // Only stderr still needs a file. Fail its open after stdout was saved.
        let blocked = piped::path(run.path(), 7, 1);
        fs::create_dir(&blocked).unwrap();
        assert!(writer.pause(70, run.path(), crate::monotonic_ns()).is_err());
        fs::remove_dir(&blocked).unwrap();
        writer.stop(3, true);
        let stdout = kept(run.path(), 7, 0);
        let stderr = kept(run.path(), 7, 1);
        assert_eq!(stdout.records.len(), 1);
        assert_eq!(stdout.text(|_| panic!("missing stdout")), b"abcdefgh");
        assert_eq!(stderr.text(|n| format!("[{n}]").into_bytes()), b"[4]WXYZ");
        for dest in [stdout, stderr] {
            assert_eq!(dest.seen(), Some(8));
            assert_eq!(dest.end.unwrap().kind, Kind::Cut);
        }
        assert_eq!(waits(&writer), 0);
        // Neither is followed to its end, and the head of stderr never came.
        assert_eq!((writer.unended, writer.short), ((2, 4), (0, 0)));
    }

    #[test]
    fn shutdown_retries_a_short_checkpoint_write_at_the_original_boundary() {
        const CHILD: &str = "TTX_TEST_CHECKPOINT_SHORT_WRITE";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "piped::tests::shutdown_retries_a_short_checkpoint_write_at_the_original_boundary"])
                .env(CHILD, "1").output().unwrap();
            assert!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
                "{} {}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }

        // A private test process owns its signal disposition and size limit.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };

        // SAFETY: getrlimit writes to a valid local and SIG_IGN takes no callback.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit), 0);
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        let short = libc::rlimit {
            rlim_cur: piped::HEADER as u64 + 4 + 1,
            ..limit
        };
        for (restarts, initial) in [(0, &b"abcdefgh"[..]), (1, b"abcd"), (2, b"abcdefgh")] {
            let run = tempfile::tempdir().unwrap();
            let mut writer = Piped::new(8);
            writer.follow(
                7,
                (70, own()),
                run.path().into(),
                &[stdio(1, v1::stdio::Kind::Pipe)],
                [None, None],
            );
            if restarts > 0 {
                writer.data(1, 7, 0, 0, initial);
            }
            for _ in 0..restarts {
                let pending = writer
                    .pause(70, run.path(), crate::monotonic_ns())
                    .unwrap()
                    .unwrap();
                writer = Piped::new(8);
                assert!(writer.restore(pending, run.path(), own(), 70, None, true));
            }
            let (at, more) = match restarts {
                0 => (0, initial),
                1 => (4, &b"efgh"[..]),
                _ => (8, &b"ij"[..]),
            };
            writer.data(2, 7, 0, at, more);

            // SAFETY: valid soft limits scoped to this isolated process.
            let result = unsafe {
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &short), 0);
                let result = writer.pause(70, run.path(), crate::monotonic_ns());
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
                result
            };
            assert!(result.is_err(), "restart count {restarts}");
            writer.stop(3, true);
            let output = kept(run.path(), 7, 0);
            let expected: &[u8] = if restarts == 2 {
                b"abcd[2]ghij"
            } else {
                b"abcdefgh"
            };
            assert_eq!(
                output.text(|n| format!("[{n}]").into_bytes()),
                expected,
                "restart count {restarts}"
            );
            assert_eq!(output.kept(), 8);
            assert_eq!(output.end.unwrap().kind, Kind::Cut);
        }
    }

    #[test]
    fn repeated_offsets_across_takeover_keep_both_writers_bytes() {
        let run = tempfile::tempdir().unwrap();
        let mut before = Piped::new(64);
        let out = [stdio(1, v1::stdio::Kind::Pipe)];
        before.follow(7, (70, own()), run.path().into(), &out, [None, None]);
        before.data(1, 7, 0, 0, b"ab");
        before.data(2, 7, 0, 2, b"cd");
        let pending = before
            .pause(70, run.path(), crate::monotonic_ns())
            .unwrap()
            .unwrap();
        let mut after = Piped::new(64);
        assert!(after.restore(pending, run.path(), own(), 70, None, true));
        after.data(3, 7, 0, 2, b"ef");
        after.end(4, 7, 0, 6);
        let output = kept(run.path(), 7, 0);
        assert_eq!(output.text(|_| b"?".to_vec()), b"abcdef");
        assert_eq!(output.seen(), Some(6));
    }

    #[test]
    fn bytes_missed_before_a_takeover_are_counted_short_once_after_it() {
        let run = tempfile::tempdir().unwrap();
        let mut before = Piped::new(64);
        let out = [stdio(1, v1::stdio::Kind::Pipe)];
        before.follow(7, (70, own()), run.path().into(), &out, [None, None]);
        before.data(1, 7, 0, 0, b"ab");
        before.data(2, 7, 0, 5, b"fg");
        let pending = before
            .pause(70, run.path(), crate::monotonic_ns())
            .unwrap()
            .unwrap();
        assert_eq!(before.short, (0, 0));
        let mut after = Piped::new(64);
        assert!(after.restore(pending, run.path(), own(), 70, None, true));
        after.data(3, 7, 0, 7, b"h");
        after.end(4, 7, 0, 8);
        assert_eq!((after.short, after.failed), ((1, 3), (0, 0)));

        // An older daemon's checkpoint does not say what it missed: nothing is made up.
        let mut before = Piped::new(64);
        before.follow(8, (70, own()), run.path().into(), &out, [None, None]);
        before.data(2, 8, 0, 5, b"fg");
        let pending = before
            .pause(70, run.path(), crate::monotonic_ns())
            .unwrap()
            .unwrap();
        let mut saved = serde_json::to_value(pending).unwrap();
        assert!(!saved["slots"][0]["written"].take().is_null());
        saved["slots"][0].as_object_mut().unwrap().remove("written");
        let old = serde_json::from_value(saved).unwrap();
        let mut after = Piped::new(64);
        assert!(after.restore(old, run.path(), own(), 70, None, true));
        after.end(4, 8, 0, 9);
        assert_eq!(after.short, (1, 2));
    }

    #[test]
    fn ranges_join_in_any_order_and_drop_only_the_smallest_holes() {
        let mut held = Ranges::default();
        for r in [4..6, 0..2, 5..8, 2..3, 9..9, 3..4] {
            held.add(r, 0..0);
        }
        assert_eq!(held.0, Ranges::from(0..8).0);

        // Every other byte held, and one hole of ten in the middle.
        let mut held = Ranges::default();
        let most = Ranges::MOST as u64;
        for i in 0..2 * most {
            let at = 2 * i + if i < most { 0 } else { 10 };
            held.add(at..at + 1, 0..0);
        }
        assert_eq!(held.0.len(), Ranges::MOST);
        let largest = held.0.windows(2).map(|w| w[1].start - w[0].end).max();
        assert_eq!(largest, Some(11));
        assert_eq!(
            (held.0[0].start, held.0.last().unwrap().end),
            (0, 4 * most + 9)
        );

        // Holes in the middle that is left out go first.
        let mut held = Ranges::from(0..5);
        for at in (100..100 + 3 * most).step_by(3) {
            held.add(at..at + 1, 10..at - 9);
        }
        held.add(1000..1010, 10..1000);
        assert_eq!(held.0.first(), Some(&(0..5)));
        assert_eq!(short_of_promise(held.0, 1010, 10), 5);
    }

    #[test]
    fn output_deleted_before_its_end_is_no_loss() {
        let parent = tempfile::tempdir().expect("tempdir");
        let run = parent.path().join("run");
        fs::create_dir(&run).expect("run");
        let mut piped = Piped::new(64);
        let pipe = [stdio(1, v1::stdio::Kind::Pipe)];
        for cid in [5, 6] {
            piped.follow(cid, (50, own()), run.clone(), &pipe, [None, None]);
            piped.data(1, cid, 0, 4, b"late");
        }
        fs::remove_dir_all(&run).expect("deleted");
        piped.end(2, 5, 0, 8);
        piped.exited(50);
        piped.stop(3, true);
        let counted = (piped.short, piped.unended, piped.failed);
        assert_eq!(counted, ((0, 0), (0, 0), (0, 0)));
    }

    #[test]
    fn a_late_end_after_exec_does_not_lose_the_next_commands_exit() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(64);
        let tgid = std::process::id();
        let out = [stdio(1, v1::stdio::Kind::Pipe)];
        for cid in [1, 2, 3] {
            piped.follow(cid, (tgid, own()), run.path().into(), &out, [None, None]);
            piped.data(1, cid, 0, 0, b"hi");
        }

        // Output for the old image cannot mark its replacement as writing.
        let late = piped.data(2, 1, 0, 2, b"!").unwrap();
        assert_eq!(late.run, own());
        assert_eq!(late.tgid, None);
        assert_eq!(piped.data(2, 3, 0, 2, b"!").unwrap().tgid, Some(tgid));

        // One end comes late, one is lost. The third program is still running.
        piped.end(2, 1, 0, 3);
        let wait = |piped: &mut Piped| {
            for cmd in piped.cmds.values_mut() {
                if let Some(at) = &mut cmd.exited {
                    *at -= END_WAIT;
                }
            }
            piped.sync(3);
        };
        wait(&mut piped);
        assert!(piped.cmds.contains_key(&3));
        piped.exited(tgid);
        wait(&mut piped);
        assert!(piped.active_dirs().next().is_none());
        for (cid, kind) in [(1, Kind::End), (2, Kind::Cut), (3, Kind::Cut)] {
            assert_eq!(kept(run.path(), cid, 0).end.map(|e| e.kind), Some(kind));
        }
    }

    #[test]
    fn a_failed_write_releases_the_command_only_after_its_last_destination() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(64);
        let both = [
            stdio(1, v1::stdio::Kind::Pipe),
            stdio(2, v1::stdio::Kind::Pipe),
        ];
        piped.follow(1, (50, own()), run.path().into(), &both, [None, None]);
        for slot in 0..2 {
            fs::create_dir(piped::path(run.path(), 1, slot)).expect("block write");
            piped.data(1, 1, slot, 0, b"hi");
            piped.end(2, 1, slot, 2);
            assert_eq!(piped.cmds.contains_key(&1), slot == 0);
        }
        assert_eq!(piped.failed, (2, 4));
    }

    #[test]
    fn nothing_is_written_into_a_deleted_run_and_an_unseen_exit_is_finished() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(64);
        let pipe = stdio(1, v1::stdio::Kind::Pipe);
        piped.follow(
            5,
            (u32::MAX, own()),
            run.path().into(),
            std::slice::from_ref(&pipe),
            [None, None],
        );
        tombstone::bury(run.path(), "deleted\n").expect("bury");
        piped.data(1, 5, 0, 0, b"secret");
        assert!(!piped::path(run.path(), 5, 0).exists());
        // A command whose process is gone is given its wait, then finished.
        let other = tempfile::tempdir().expect("tempdir");
        piped.follow(
            6,
            (u32::MAX, own()),
            other.path().into(),
            &[pipe],
            [None, None],
        );
        piped.data(1, 6, 0, 0, b"hi");
        piped.sync(9);
        piped.cmds.get_mut(&6).expect("followed").exited = Some(Instant::now() - END_WAIT);
        piped.sync(9);
        let p = kept(other.path(), 6, 0);
        assert_eq!(p.end.map(|e| e.kind), Some(Kind::Cut));
        assert!(piped.cmds.is_empty());
        // The deletion is no loss. The end that never came is.
        assert_eq!((piped.failed, piped.unended), ((0, 0), (1, 0)));
    }

    #[test]
    fn a_destination_that_wrote_nothing_leaves_its_end_and_no_file() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(64);
        let both = [
            stdio(1, v1::stdio::Kind::Pipe),
            stdio(2, v1::stdio::Kind::Pipe),
        ];
        piped.follow(5, (50, own()), run.path().into(), &both, [None, None]);
        piped.data(1, 5, 1, 0, b"oops");
        piped.end(2, 5, 0, 0);
        piped.end(2, 5, 1, 4);
        assert!(!piped::path(run.path(), 5, 0).exists());
        let nothing = kept(run.path(), 5, 0);
        assert_eq!((nothing.kept(), nothing.seen()), (0, Some(0)));
        assert_eq!(kept(run.path(), 5, 1).kept(), 4);
        // Nor into a deleted run.
        let gone = tempfile::tempdir().expect("tempdir");
        piped.follow(6, (60, own()), gone.path().into(), &both[..1], [None, None]);
        tombstone::bury(gone.path(), "deleted\n").expect("bury");
        piped.end(2, 6, 0, 0);
        assert!(!gone.path().join(piped::ENDS).exists());
    }

    #[test]
    fn nothing_more_is_kept_of_a_command_whose_output_was_removed() {
        use ttx_log::removals::{self, Removal};
        let parent = tempfile::tempdir().expect("tempdir");
        let run = parent.path().join("run");
        fs::create_dir(&run).expect("run");
        let mut piped = Piped::new(64);
        let both = [
            stdio(1, v1::stdio::Kind::Pipe),
            stdio(2, v1::stdio::Kind::Pipe),
        ];
        piped.follow(5, (50, own()), run.clone(), &both, [None, None]);
        piped.follow(6, (60, own()), run.clone(), &both[..1], [None, None]);
        // Its output ended and was removed while its error is still followed.
        let removal = Removal::output("run", 5, ([0; 16], 0), 7, 9);
        removals::append(parent.path(), &[removal], true).expect("ledger");
        piped.data(1, 5, 1, 0, b"late");
        piped.end(2, 5, 1, 4);
        assert!(!piped::path(&run, 5, 1).exists());
        // Nor the end of one that wrote nothing.
        piped.follow(7, (70, own()), run.clone(), &both[..1], [None, None]);
        let removal = Removal::output("run", 7, ([0; 16], 0), 7, 9);
        removals::append(parent.path(), &[removal], true).expect("ledger");
        piped.end(2, 7, 0, 0);
        assert!(!run.join(piped::ENDS).exists());
        // Another command of the run is kept as before.
        piped.data(1, 6, 0, 0, b"kept");
        piped.end(2, 6, 0, 4);
        assert_eq!(kept(&run, 6, 0).kept(), 4);
        assert_eq!((piped.failed, piped.short), ((0, 0), (0, 0)));
    }

    #[test]
    fn a_removal_is_told_of_output_that_may_be_on_its_way_to_the_disk() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(64);
        let out = [stdio(1, v1::stdio::Kind::Pipe)];
        for cid in 5..8 {
            piped.follow(cid, (50, own()), run.path().to_owned(), &out, [None, None]);
        }
        assert!(!piped.forget(5, run.path()), "it wrote nothing");
        piped.data(1, 6, 0, 0, b"written");
        assert!(piped.forget(6, run.path()));

        // Its end went to the disk's thread, which has not said what came of it.
        piped.data(1, 7, 0, 0, b"ended");
        piped.end(2, 7, 0, 5);
        piped.settling.insert((7, 0), run.path().to_owned());
        assert!(piped.forget(7, run.path()));
        assert!(!piped::path(run.path(), 7, 0).exists());
    }

    #[test]
    fn a_file_under_a_lease_is_left_alone_rather_than_waited_for() {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let named = tempfile::NamedTempFile::new().expect("file");
        fs::write(named.path(), "written").expect("write");
        let grown = || Grown {
            held: by_name(
                OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_PATH)
                    .open(named.path())
                    .expect("hold by name"),
            ),
            uid: named.path().metadata().expect("stat").uid(),
            start: 0,
            half: 64,
            confirmed: 7,
        };
        assert_eq!(read_back(&grown()), Some(vec![(0, b"written".to_vec())]));

        // The holder is told by a signal that is ignored unless asked for.
        const F_SETSIG: i32 = 10;
        let holder = named.as_file().as_raw_fd();
        // SAFETY: integer arguments, for a descriptor that is open.
        let set = |to, value: i32| unsafe { libc::fcntl(holder, to, value) } == 0;
        assert!(set(F_SETSIG, libc::SIGURG));

        // Refused while a process that another test is starting still has a copy of what was
        // open here.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !set(libc::F_SETLEASE, libc::F_WRLCK) {
            let e = io::Error::last_os_error();
            let busy = e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline;
            assert!(busy, "{e}");
            std::thread::yield_now();
        }
        assert_eq!(read_back(&grown()), None);
    }
}
