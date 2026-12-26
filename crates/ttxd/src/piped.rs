//! What recorded commands write (decision 33): the kernel's chunks of each command's
//! standard output and error, kept per destination as its head and its tail in a file of
//! the command's run (`ttx_log::piped`); one that kept nothing is a line of the run's ends.
//!
//! The head is written as it comes; the tail is held here until the command ends, then
//! written. A destination that is a regular file on a local filesystem is held by name from
//! the start, and read back at the end where the kernel missed any of it: some writes
//! (`copy_file_range`, `sendfile`, `splice`) never pass the hooks.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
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

/// Shared budget for tail queues and their byte buffers. When space runs out a
/// destination keeps its latest ranges and the missing offsets show as a gap.
const TAIL_HELD: u64 = 64 << 20;
/// Chunks this close in time are held as one, up to so many bytes: held apart, a tail written a
/// few bytes at a time takes a hundred times its size, and more than the budget.
const TOGETHER: Duration = Duration::from_micros(100);
const TOGETHER_MOST: usize = 4096;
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
    tail_held: u64,
    /// Where the kernel keeps the ends of outputs written faster than its ring may be filled.
    pub(crate) ends: Option<Ends>,
    /// Those ends as they were last looked at, by their place.
    looked: [Option<HeldEnd>; OUT_ENDS as usize],
    /// One kernel chunk at a time, shared across all destinations.
    head_buf: Vec<u8>,
    /// Chunks that belonged to no command being followed.
    pub(crate) strays: u64,
    /// Destinations not kept for a failure of the disk. Of each pair here the second is the
    /// bytes known to be missing.
    pub(crate) failed: (u64, u64),

    /// Commands not followed because [`FOLLOWED`] were.
    pub(crate) turned_away: (u64, u64),

    /// Destinations of which less was kept than is promised.
    pub(crate) short: (u64, u64),

    /// Destinations whose command ended and whose end never came.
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
    out: Option<File>,
    // On takeover leave the saved tail intact until its replacement is ready.
    saved_head: Option<u64>,
    tail_changed: bool,
    /// Past the highest byte received, even if two chunks overlap.
    next: u64,
    /// Bytes were not sent, or not held.
    gaps: bool,
    /// The offsets of what its file holds, but for a saved tail that is in memory too.
    written: Ranges,
    /// Where the latest chunks began: one given a place already taken is put after the rest.
    recent: VecDeque<u64>,
    /// Upper bound of offsets currently in `recent` to skip scanning on monotonic writes.
    max_recent: u64,
    /// Original offset for overlap precedence, then the bytes still held after trimming.
    tail: VecDeque<(u64, Record)>,
    tail_len: u64,
    tail_capacity: u64,
}

/// Which bytes of a destination are held, in order and apart. What is missing of an output is
/// told from these: capture reads nothing back for it.
#[derive(Clone, Default, serde::Deserialize, serde::Serialize)]
struct Ranges(Vec<Range<u64>>);

impl From<Range<u64>> for Ranges {
    fn from(one: Range<u64>) -> Ranges {
        let mut ranges = Ranges::default();
        ranges.add(one);
        ranges
    }
}

impl Ranges {
    /// Past this many, the smallest hole is taken for held: what is said to be missing is then
    /// too little, never too much.
    const MOST: usize = 64;

    fn add(&mut self, new: Range<u64>) {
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
            let hole = |i: &usize| self.0[*i].start - self.0[i - 1].end;
            if let Some(i) = (1..self.0.len()).min_by_key(hole) {
                self.0[i - 1].end = self.0[i].end;
                self.0.remove(i);
            }
        }
    }
}

/// One of a command's two destinations, in its run.
#[derive(Clone, Copy)]
struct Place<'a> {
    dir: &'a std::path::Path,
    cid: u64,
    slot: u8,
}

impl Dest {
    /// Keep `bytes`, which begin at `offset`: those of the first `half` in the file as they come,
    /// the rest held for the tail, within `budget`.
    fn keep(
        &mut self,
        to: Place<'_>,
        ts_unix_ns: u64,
        offset: u64,
        bytes: &[u8],
        half: u64,
        (head_buf, budget): (&mut Vec<u8>, u64),
    ) -> io::Result<()> {
        let len = bytes.len() as u64;
        self.next = self.next.max(offset + len);
        let (mut at, mut rest) = (offset, bytes);
        if at < half {
            let n = (half - at).min(len) as usize;
            head_buf.clear();
            piped::encode_into(head_buf, ts_unix_ns, at, Kind::Data, &rest[..n]);
            write(self, to.dir, to.cid, to.slot, head_buf)?;
            self.written.add(at..at + n as u64);
            at += n as u64;
            rest = &rest[n..];
        }
        if rest.is_empty() {
            return Ok(());
        }
        // No record of more than is joined: the first is trimmed at each chunk that comes, and
        // what is left of it moved.
        let mut start = offset;
        for piece in rest.chunks(TOGETHER_MOST) {
            self.keep_tail(ts_unix_ns, start, at, piece, half);
            at += piece.len() as u64;
            start = at;
        }
        self.fit(budget);
        Ok(())
    }

    // Reserve headroom for deque growth so crossing a power of two does not evict
    // the entire tail. Count buffer capacity even after a partial overlap.
    fn charge(&self) -> u64 {
        self.tail_capacity + (2 * self.tail.len() * size_of::<(u64, Record)>()) as u64
    }

    fn fit(&mut self, budget: u64) {
        while self.charge() > budget {
            let (_, first) = self.tail.front_mut().expect("charged tail has a range");

            // A trimmed suffix may fit once we release its former prefix.
            let held = first.data.capacity();
            if held > first.data.len() {
                first.data.shrink_to_fit();
                self.tail_capacity -= (held - first.data.capacity()) as u64;
                if self.charge() <= budget {
                    break;
                }
            }
            self.gaps = true;
            self.trim_tail(0, u64::MAX);
        }
        if self.tail.capacity() > 2 * self.tail.len() {
            self.tail.shrink_to_fit();
        }
    }

    /// Keep the last `limit` distinct bytes by offset. Two CPUs can deliver in either order.
    fn keep_tail(
        &mut self,
        ts_unix_ns: u64,
        start: u64,
        mut at: u64,
        mut bytes: &[u8],
        limit: u64,
    ) {
        self.tail_changed = true;
        let mut i = self.tail.len();
        if let Some((_, last)) = self.tail.back()
            && last.offset + last.data.len() as u64 > at
        {
            i = self.tail.partition_point(|(offset, _)| *offset <= start);

            // As in Piped::parts, the earlier range supplies the overlapping bytes.
            if i > 0 {
                let (_, prev) = &self.tail[i - 1];
                let skip = (prev.offset + prev.data.len() as u64).saturating_sub(at);
                if skip >= bytes.len() as u64 {
                    return;
                }
                at += skip;
                bytes = &bytes[skip as usize..];
            }
            let end = at + bytes.len() as u64;
            while let Some((_, next)) = self.tail.get(i)
                && next.offset < end
            {
                self.trim_tail(i, end - next.offset);
            }
        }
        // One cut short by another keeps its own place, by which later ones are cut.
        if start == at
            && i == self.tail.len()
            && let Some((_, last)) = self.tail.back_mut()
            && last.offset + last.data.len() as u64 == at
            && last.data.len() + bytes.len() <= TOGETHER_MOST
            && u128::from(last.ts_unix_ns.abs_diff(ts_unix_ns)) <= TOGETHER.as_nanos()
        {
            let held = last.data.capacity();
            last.data.extend_from_slice(bytes);
            self.tail_capacity += (last.data.capacity() - held) as u64;
        } else {
            let data = bytes.to_vec();
            self.tail_capacity += data.capacity() as u64;
            self.tail.insert(
                i,
                (
                    start,
                    Record {
                        ts_unix_ns,
                        offset: at,
                        kind: Kind::Data,
                        data,
                    },
                ),
            );
        }
        self.tail_len += bytes.len() as u64;
        while self.tail_len > limit {
            self.trim_tail(0, self.tail_len - limit);
        }
    }

    /// Drop up to `n` bytes from the start of one retained range.
    fn trim_tail(&mut self, i: usize, n: u64) {
        let (_, record) = &mut self.tail[i];
        let cut = n.min(record.data.len() as u64);
        if cut == record.data.len() as u64 {
            self.tail_capacity -= record.data.capacity() as u64;
            self.tail.remove(i);
        } else {
            record.data.drain(..cut as usize);
            record.offset += cut;
        }
        self.tail_len -= cut;
    }
}

impl Piped {
    pub(crate) fn new(max: u64) -> Piped {
        Piped {
            max: max.max(2),
            reads: Shortly::new("a file a command wrote to", read_back, READ_WAIT),
            cmds: HashMap::new(),
            tgids: HashMap::new(),
            tail_held: 0,
            ends: None,
            looked: [None; OUT_ENDS as usize],
            head_buf: Vec::new(),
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
    /// before the exec too, is dropped. Its chunks still to come are strays.
    pub(crate) fn forget(&mut self, cid: u64, dir: &std::path::Path) {
        // Where it was followed into, which a sealed run makes another than `dir`.
        let mut dir = dir.to_owned();
        if let Some(cmd) = self.take_command(cid) {
            for dest in cmd.slots.into_iter().flatten() {
                self.tail_held -= dest.charge();
            }
            dir = cmd.dir;
        }
        for slot in 0..2 {
            self.drop_end(out_end_key(cid, slot));
            let _ = fs::remove_file(piped::path(&dir, cid, slot));
        }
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

    /// A chunk the kernel sent: kept in the head as it comes, or held for the tail.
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
        self.tail_held -= dest.charge();
        let to = Place {
            dir: &cmd.dir,
            cid,
            slot,
        };
        let room = (&mut self.head_buf, TAIL_HELD - self.tail_held);
        if dest
            .keep(to, ts_unix_ns, offset, bytes, half, room)
            .is_err()
        {
            self.failed.0 += u64::from(!gone(&cmd.dir, cid));
            cmd.slots[usize::from(slot)] = None;
            self.forget_if_done(cid);
            return None;
        }
        self.tail_held += dest.charge();
        Some(output)
    }

    /// Take what the kernel holds of the end of the output at `to` into `dest`, if it holds any.
    /// What it was written after went by the ring, or was passed over: more of it is not to come.
    fn take_end(&mut self, to: Place<'_>, dest: &mut Dest) -> io::Result<()> {
        let half = self.max / 2;
        let key = out_end_key(to.cid, to.slot);
        let Some(ends) = &self.ends else {
            return Ok(());
        };
        for held in ends.held().into_iter().filter(|held| held.key == key) {
            // One not given back in time, or not to be read, shows as missing.
            let Some(mut taken) = ends.take(held.index, key) else {
                dest.gaps = true;
                dest.next = dest.next.max(held.through);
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
                    self.tail_held -= dest.charge();
                    let room = (&mut self.head_buf, TAIL_HELD - self.tail_held);
                    let kept = dest.keep(to, ts_unix_ns, at, part, half, room);
                    self.tail_held += dest.charge();
                    kept?;
                    at += part.len() as u64;
                }
            }
            dest.next = dest.next.max(through);
        }
        Ok(())
    }

    /// [`Self::take_end`], for an output that is still followed.
    fn take_end_early(&mut self, cid: u64, slot: u8) {
        let Some(cmd) = self.cmds.get_mut(&cid) else {
            return;
        };
        let Some(mut dest) = cmd.slots[usize::from(slot)].take() else {
            return;
        };
        let dir = cmd.dir.clone();
        let to = Place {
            dir: &dir,
            cid,
            slot,
        };
        if self.take_end(to, &mut dest).is_ok() {
            if let Some(cmd) = self.cmds.get_mut(&cid) {
                cmd.slots[usize::from(slot)] = Some(dest);
            }
        } else {
            self.failed.0 += u64::from(!gone(&dir, cid));
            self.tail_held -= dest.charge();
            self.forget_if_done(cid);
        }
    }

    /// Give back the kernel's place for the end of an output, with what it holds.
    fn drop_end(&self, key: u64) {
        let Some(ends) = &self.ends else {
            return;
        };
        for held in ends.held().into_iter().filter(|held| held.key == key) {
            drop(ends.take(held.index, key));
        }
    }

    /// Take the end of each output that is written to slowly by now, and drop those of outputs
    /// that are not followed. Returns the commands that wrote to theirs since the last look, as
    /// nothing they write comes by the ring.
    fn look_at_ends(&mut self, now_ns: u64, now_unix_ns: u64) -> HashMap<u64, Output> {
        let mut wrote = HashMap::new();
        let Some(ends) = &self.ends else {
            return wrote;
        };
        // Where more than a place holds is kept, it is taken before it is written over.
        let long = self.max / 2 > OUT_END_BYTES;
        let mut before = std::mem::replace(&mut self.looked, [None; OUT_ENDS as usize]);
        for held in ends.held() {
            let (cid, slot) = (held.key >> 1, (held.key & 1) as u8);
            let Some(cmd) = self
                .cmds
                .get(&cid)
                .filter(|cmd| cmd.slots[usize::from(slot)].is_some())
            else {
                // It is named for when it started, and word of that may still be on its way here.
                if u128::from(now_ns.saturating_sub(cid)) >= END_WAIT.as_nanos() {
                    self.drop_end(held.key);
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
            if (idle || long) && held.writers == 0 {
                self.take_end_early(cid, slot);
                continue;
            }
            self.looked[held.index as usize] = Some(held);
        }
        wrote
    }

    pub(crate) fn active_dirs(&self) -> impl Iterator<Item = &std::path::Path> {
        self.cmds.values().map(|cmd| cmd.dir.as_path())
    }

    /// The kernel's end of a destination: its command ended, having written `seen` bytes there.
    pub(crate) fn end(&mut self, ts_unix_ns: u64, cid: u64, slot: u8, seen: u64) {
        let Some(cmd) = self.cmds.get_mut(&cid) else {
            self.strays += 1;
            return;
        };
        let Some(dest) = cmd.slots.get_mut(usize::from(slot)).and_then(Option::take) else {
            return;
        };
        let (dir, uid) = (cmd.dir.clone(), cmd.run.uid);
        let short = self.finish(
            ts_unix_ns,
            (&dir, uid),
            cid,
            slot,
            dest,
            Some(seen),
            Kind::End,
        );
        if let Some(bytes @ 1..) = short {
            note(&mut self.short, bytes);
        }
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
        if self.cmds.is_empty() {
            return wrote;
        }
        let mut tombstoned: HashMap<&std::path::Path, bool> = HashMap::new();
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

    /// The daemon stops: every destination is finished with what it has.
    /// `drained`: the end of each command that is over should have come by now.
    pub(crate) fn stop(&mut self, now_unix_ns: u64, drained: bool) {
        let all: Vec<u64> = self.cmds.keys().copied().collect();
        for cid in all {
            let ended = drained && self.cmds[&cid].exited.is_some();
            self.cut(cid, now_unix_ns, ended);
        }
    }

    /// Stop following a command, finishing what it has unless its run was deleted. `ended`: it
    /// is over, and the kernel's end of what is left should have come.
    fn cut(&mut self, cid: u64, now_unix_ns: u64, ended: bool) {
        let Some(mut cmd) = self.take_command(cid) else {
            return;
        };
        let deleted = tombstone::is_tombstoned(&cmd.dir);
        for slot in 0..2u8 {
            if let Some(dest) = cmd.slots[usize::from(slot)].take() {
                if deleted {
                    self.drop_end(out_end_key(cid, slot));
                    self.tail_held -= dest.charge();
                } else {
                    let short = self.finish(
                        now_unix_ns,
                        (&cmd.dir, cmd.run.uid),
                        cid,
                        slot,
                        dest,
                        None,
                        Kind::Cut,
                    );
                    match short {
                        Some(bytes) if ended => note(&mut self.unended, bytes),
                        Some(bytes @ 1..) => note(&mut self.short, bytes),
                        _ => {}
                    }
                }
            }
        }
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

    /// Write a destination's tail and its end; or, where it is a local file the kernel did not
    /// see all of, what the file holds of it, read back. Returns how many bytes fewer are kept
    /// than is promised, or `None` where it was not kept: deleted meanwhile, or counted as failed.
    #[expect(clippy::too_many_arguments, reason = "one destination's end")]
    fn finish(
        &mut self,
        ts_unix_ns: u64,
        (dir, uid): (&std::path::Path, u32),
        cid: u64,
        slot: u8,
        mut dest: Dest,
        seen: Option<u64>,
        kind: Kind,
    ) -> Option<u64> {
        let taken = self.take_end(Place { dir, cid, slot }, &mut dest);
        self.tail_held -= dest.charge();
        if taken.is_err() {
            self.failed.0 += u64::from(!gone(dir, cid));
            return None;
        }
        let half = self.max / 2;
        let confirmed = seen.unwrap_or_default().max(dest.next);
        let end = |offset| Record {
            ts_unix_ns,
            offset,
            kind,
            data: Vec::new(),
        };
        let filled = dest
            .held
            .take()
            .filter(|_| seen.is_some() && (dest.gaps || confirmed > dest.next))
            .and_then(|(held, start)| {
                self.reads.ask(Grown {
                    held,
                    uid,
                    start,
                    half,
                    confirmed,
                })
            })
            .flatten();
        let mut ranges = std::mem::take(&mut dest.written).0;
        ranges.extend(dest.tail.iter().map(|(_, r)| r.range()));
        let mut failed = false;
        if let Some(parts) = filled {
            let head = if let Some(file) = &dest.out {
                // Read our own captured head even if the path changed.
                let name = format!("/proc/self/fd/{}", file.as_raw_fd());
                piped::read(std::path::Path::new(&name))
            } else {
                Ok(piped::Piped::default())
            };
            if let Ok(mut captured) = head {
                captured
                    .records
                    .extend(dest.tail.iter().map(|(_, r)| r.clone()));
                // Overlapping reports must not consume the budget twice.
                let mut records = captured.records;
                records.sort_by_key(|r| r.offset);
                let mut through = 0u64;
                let mut room = self.max;
                records.retain_mut(|r| {
                    let skip = through.saturating_sub(r.offset).min(r.data.len() as u64);
                    r.offset += skip;
                    r.data.drain(..skip as usize);
                    through = through.max(r.offset + r.data.len() as u64);
                    room = room.saturating_sub(r.data.len() as u64);
                    !r.data.is_empty()
                });
                let mut holes = Vec::new();
                let mut at = 0;
                for record in records.iter().chain([&end(confirmed)]) {
                    if at < record.offset {
                        for (start, bytes) in &parts {
                            let lo = at.max(*start);
                            let hi = record
                                .offset
                                .min(start + bytes.len() as u64)
                                .min(lo.saturating_add(room));
                            if lo < hi {
                                room -= hi - lo;
                                holes.push(Record {
                                    ts_unix_ns,
                                    offset: lo,
                                    kind: Kind::File,
                                    data: bytes[(lo - start) as usize..(hi - start) as usize]
                                        .to_vec(),
                                });
                            }
                        }
                    }
                    at = at.max(record.offset + record.data.len() as u64);
                }
                if !holes.is_empty() {
                    ranges.extend(holes.iter().map(Record::range));
                    let combined = records.into_iter().chain(holes).chain([end(confirmed)]);
                    if replace(dir, cid, slot, dest.out.as_ref(), combined).is_ok() {
                        return (!gone(dir, cid))
                            .then(|| short_of_promise(ranges, confirmed, half));
                    }
                    failed = true;
                }
            } else {
                failed = true;
            }
        }
        let end = end(confirmed);
        let wrote = if dest.tail.is_empty() && dest.out.is_none() {
            end_alone(dir, cid, slot, &end)
        } else {
            let mut bytes = dest.encode_tail();
            piped::encode_into(&mut bytes, end.ts_unix_ns, end.offset, end.kind, &[]);
            write(&mut dest, dir, cid, slot, &bytes)
        };
        if failed || wrote.is_err() {
            self.failed.0 += u64::from(!gone(dir, cid));
            None
        } else {
            (!gone(dir, cid)).then(|| short_of_promise(ranges, confirmed, half))
        }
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

/// Only offsets cross the restart in the checkpoint. Bytes, including the
/// queued tail, stay in the destination's own file and under its deletion rules.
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
    head: u64,
    file: Option<(u64, u64)>,
    starts: Vec<u64>,

    /// What the file holds, saved tail and all. A daemon that did not save it did not say what
    /// was missing: nothing is taken to be.
    #[serde(default)]
    written: Option<Ranges>,
}

impl Dest {
    /// A second stop without intervening writes can leave the saved suffix
    /// alone. An end in that state is just one more header at EOF.
    fn encode_tail(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if self.saved_head.is_some() && !self.tail_changed {
            self.saved_head = None;
        } else {
            bytes.reserve(self.tail.len() * piped::HEADER + self.tail_len as usize);
            for (_, record) in &self.tail {
                piped::encode_into(
                    &mut bytes,
                    record.ts_unix_ns,
                    record.offset,
                    record.kind,
                    &record.data,
                );
            }
        }
        bytes
    }

    fn pause(&mut self, dir: &std::path::Path, cid: u64, slot: u8) -> io::Result<PendingDest> {
        use std::os::unix::fs::MetadataExt;
        let head = match self.saved_head {
            Some(head) => head,
            None => self
                .out
                .as_ref()
                .map(File::metadata)
                .transpose()?
                .map_or(0, |m| m.len()),
        };
        let starts = self.tail.iter().map(|(start, _)| *start).collect();
        let mut written = self.written.clone();
        for (_, record) in &self.tail {
            written.add(record.range());
        }
        let bytes = self.encode_tail();
        if (!bytes.is_empty() || self.saved_head.is_some())
            && let Err(error) = write(self, dir, cid, slot, &bytes)
        {
            // Shutdown retries with a Cut. Even a short first write must be
            // replaced from its original boundary, just like a saved suffix.
            if self.out.is_some() {
                self.saved_head = Some(head);
                self.tail_changed = true;
            }
            return Err(error);
        }

        // The suffix reached disk. Even if the stat or the other slot fails,
        // shutdown must only append the end to this destination.
        self.written = written.clone();
        self.tail.clear();
        self.tail_len = 0;
        self.tail_capacity = 0;
        let file = self
            .out
            .as_ref()
            .map(File::metadata)
            .transpose()?
            .map(|m| (m.ino(), m.len()));
        Ok(PendingDest {
            next: self.next,
            recent: std::mem::take(&mut self.recent),
            head,
            file,
            starts,
            written: Some(written),
        })
    }
}

impl PendingDest {
    /// Keep the head in place. Only the bounded suffix can change as later
    /// writes displace earlier bytes. Never reacquire a user's file by pid.
    fn reopen(
        self,
        path: &std::path::Path,
        resume: bool,
        half: u64,
        budget: u64,
    ) -> io::Result<Dest> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let written = self.written.unwrap_or_else(|| Ranges::from(0..self.next));
        let mut dest = Dest {
            next: self.next,
            max_recent: self.recent.iter().copied().max().unwrap_or_default(),
            recent: self.recent,
            ..Dest::default()
        };
        let Some((ino, len)) = self.file else {
            if path.try_exists()? {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            return Ok(dest);
        };
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.ino() != ino || meta.len() != len || self.head > len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if resume && !self.starts.is_empty() {
            let size = len - self.head;
            if size > budget {
                return Err(io::ErrorKind::InvalidData.into());
            }
            file.seek(SeekFrom::Start(self.head))?;
            let mut suffix = vec![0; size as usize];
            file.read_exact(&mut suffix)?;
            let tail = piped::decode(&suffix);
            if tail.end.is_some()
                || tail.records.len() != self.starts.len()
                || tail.kept() + tail.records.len() as u64 * piped::HEADER as u64 != size
                || tail.kept() > half
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            for (start, record) in self.starts.into_iter().zip(tail.records) {
                if record.kind != Kind::Data
                    || record.offset < half
                    || start > record.offset
                    || record
                        .offset
                        .checked_add(record.data.len() as u64)
                        .is_none_or(|end| end > self.next)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                dest.tail_len += record.data.len() as u64;
                dest.tail_capacity += record.data.capacity() as u64;
                dest.tail.push_back((start, record));
            }
            if dest.charge() > budget {
                return Err(io::ErrorKind::InvalidData.into());
            }
            dest.saved_head = Some(self.head);
            // The tail is held in memory from here, where later writes push it out.
            for r in written.0 {
                dest.written.add(r.start.min(half)..r.end.min(half));
            }
        } else {
            dest.written = written;
            file.seek(SeekFrom::End(0))?;
        }
        dest.out = Some(file);
        Ok(dest)
    }
}

impl Piped {
    pub(crate) fn limit(&self) -> u64 {
        self.max
    }

    /// Leave the command pending, with no premature end for the packer or indexer.
    pub(crate) fn pause(
        &mut self,
        tgid: u32,
        dir: &std::path::Path,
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
            self.take_end_early(cid, slot);
        }
        let Some(cmd) = self.cmds.get_mut(&cid) else {
            return Ok(None);
        };
        let since_ns = now_ns.saturating_sub(cmd.since.elapsed().as_nanos() as u64);
        let mut slots = [None, None];
        for (i, dest) in cmd.slots.iter_mut().enumerate() {
            if let Some(dest) = dest {
                self.tail_held -= dest.charge();
                let paused = dest.pause(dir, cid, i as u8);
                self.tail_held += dest.charge();
                slots[i] = Some(paused?);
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
        dir: &std::path::Path,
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
        let resume = resume && age < FOLLOW_LIMIT && self.cmds.len() < FOLLOWED;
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
            match saved.reopen(&path, resume, self.max / 2, TAIL_HELD - self.tail_held) {
                Ok(dest) => {
                    self.tail_held += dest.charge();
                    slots[i] = Some(dest);
                }
                Err(e) => {
                    eprintln!("ttxd: cannot resume {}: {e}", path.display());
                    self.unended.0 += 1;
                }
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
            self.cut(cid, crate::health::unix_ns(), false);
            return false;
        }
        self.tgids.insert(tgid, cid);
        true
    }
}

/// Whether nothing more is to be kept of command `cid` in the run at `dir`: the run was
/// deleted, or what the command wrote was removed (its other destination may still be
/// followed, and must not bring a file back).
fn gone(dir: &std::path::Path, cid: u64) -> bool {
    tombstone::is_tombstoned(dir) || !dir.is_dir() || ttx_log::removals::removed_from(dir, cid)
}

/// Note the end of a destination that kept nothing in its run's ends. As [`write`], not
/// into a run that was deleted.
fn end_alone(dir: &std::path::Path, cid: u64, slot: u8, end: &Record) -> io::Result<()> {
    if gone(dir, cid) {
        return Err(io::ErrorKind::NotFound.into());
    }
    piped::Ends::append(dir, cid, slot, end)?;
    if tombstone::is_tombstoned(dir) {
        let _ = fs::remove_file(dir.join(piped::ENDS));
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(())
}

/// Append encoded records to a destination's file, made on the first write. Nothing is written
/// into a run that was deleted: a file made as it was is removed again.
fn write(
    dest: &mut Dest,
    dir: &std::path::Path,
    cid: u64,
    slot: u8,
    bytes: &[u8],
) -> io::Result<()> {
    if dest.out.is_none() {
        if gone(dir, cid) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let path = piped::path(dir, cid, slot);
        // Resumes already own a verified descriptor. A fresh destination must
        // be new, and a short checkpoint must be rewritable by seeking.
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)?;
        // Deleted between the look and the making: the deletion has already swept the
        // directory, so this file is removed here or nowhere.
        if gone(dir, cid) {
            let _ = fs::remove_file(&path);
            return Err(io::ErrorKind::NotFound.into());
        }
        dest.out = Some(file);
    }
    let file = dest.out.as_mut().expect("made above");
    if let Some(head) = dest.saved_head {
        file.seek(SeekFrom::Start(head))?;
        file.write_all(bytes)?;
        file.set_len(head + bytes.len() as u64)?;
        dest.saved_head = None;
        Ok(())
    } else {
        file.write_all(bytes)
    }
}

/// Only the capture loop stages readback, one destination at a time.
pub(crate) const READBACK: &str = ".ttx-readback";

/// Replace captured bytes only after the entire replacement was written successfully.
fn replace(
    dir: &std::path::Path,
    cid: u64,
    slot: u8,
    current: Option<&File>,
    mut records: impl Iterator<Item = Record>,
) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use std::os::unix::fs::MetadataExt;

    let path = piped::path(dir, cid, slot);
    let removed = || gone(dir, cid) || tombstone::expired_marker(&path).exists();
    if removed() {
        return Ok(());
    }
    let temp = dir.join(READBACK);
    let mut file = File::create_new(&temp)?;
    let placed = records
        .try_for_each(|r| file.write_all(&r.encode()))
        .and_then(|()| {
            let Some(current) = current else {
                return renameat_with(CWD, &temp, CWD, &path, RenameFlags::NOREPLACE)
                    .map_err(io::Error::from);
            };
            let ours = current.metadata()?;
            let named = fs::symlink_metadata(&path)?;
            if (ours.dev(), ours.ino()) != (named.dev(), named.ino()) {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            fs::rename(&temp, &path)
        });
    if let Err(e) = placed {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }

    // A deletion or expiry between the first check and the rename wins.
    if removed() {
        fs::remove_file(path)?;
    }
    Ok(())
}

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
    use std::os::unix::fs::MetadataExt;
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
        assert_eq!(piped.tail_held, 0);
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
    fn tiny_writes_share_the_tail_budget_and_keep_the_newest_bytes() {
        let run = tempfile::tempdir().unwrap();
        let mut piped = Piped::new(1024);
        // Simulate other destinations using all but 1 KiB.
        let others = TAIL_HELD - 1024;
        piped.tail_held = others;
        piped.follow(
            5,
            (50, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::Pipe)],
            [None, None],
        );
        for offset in 512..1024 {
            piped.data(offset * 1_000_000, 5, 0, offset, &[offset as u8]);
        }
        let dest = piped.cmds[&5].slots[0].as_ref().unwrap();
        let storage = dest.tail.capacity() * size_of::<(u64, Record)>()
            + dest
                .tail
                .iter()
                .map(|(_, record)| record.data.capacity())
                .sum::<usize>();
        assert!(storage <= 1024, "tail used {storage} bytes");
        piped.end(1024, 5, 0, 1024);
        let p = kept(run.path(), 5, 0);
        assert!(p.text(|_| b"gap".to_vec()).ends_with(&[254, 255]));
        assert_eq!(p.seen(), Some(1024));
        assert_eq!(piped.tail_held, others);

        piped.follow(
            6,
            (60, own()),
            run.path().into(),
            &[stdio(1, v1::stdio::Kind::Pipe)],
            [None, None],
        );
        piped.data(1, 6, 0, 512, &[42; 4096]);
        piped.end(2, 6, 0, 4608);
        let bulk = kept(run.path(), 6, 0);
        assert_eq!(bulk.kept(), 512);
        assert_eq!(bulk.text(|_| Vec::new()), vec![42; 512]);
        assert_eq!(piped.tail_held, others);
    }

    #[test]
    fn a_tail_written_a_byte_at_a_time_takes_little_more_than_its_size() {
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
        assert!(piped.tail_held < 400_000, "{} bytes held", piped.tail_held);
        piped.end(250_000_000, 5, 0, 250_000);
        let p = kept(run.path(), 5, 0);
        let last: Vec<u8> = (150_000..250_000).map(byte).collect();
        assert_eq!(p.text(|_| Vec::new()), last);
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
            piped.ends =
                Some(Ends::open(map.try_clone().expect("held twice").into()).expect("mapped"));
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
        assert_eq!((piped.tail_held, piped.failed), (0, (0, 0)));
    }

    #[test]
    fn an_end_no_longer_written_fast_is_given_back_and_what_follows_joins_it() {
        let run = tempfile::tempdir().expect("tempdir");
        let mut piped = Piped::new(16);
        let map = EndsMap::new(&mut piped);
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
        assert_eq!(piped.tail_held, 0);
    }

    #[test]
    fn an_end_is_taken_at_once_where_more_than_it_holds_is_kept() {
        let run = tempfile::tempdir().expect("tempdir");
        for (max, left) in [(2 * OUT_END_BYTES, 1), (2 * OUT_END_BYTES + 2, 0)] {
            let mut piped = Piped::new(max);
            let map = EndsMap::new(&mut piped);
            let pipe = [stdio(1, v1::stdio::Kind::Pipe)];
            piped.follow(5, (50, own()), run.path().into(), &pipe, [None, None]);
            map.write(0, (5, 0), 12, b"cdef");
            piped.look_at_ends(0, 7);
            assert_eq!(held(&piped), left, "{max} bytes kept");
        }
    }

    #[test]
    fn overlapping_chunks_do_not_use_the_tail_budget_twice() {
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
        assert_eq!(p.kept(), 4);
    }

    #[test]
    fn trimming_a_tail_does_not_change_which_overlapping_bytes_win() {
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
        assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"[6]cdZh");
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
                fs::rename(&path, run.path().join("ours")).unwrap();
            }
            fs::write(&path, b"previous").unwrap();
            writer.end(2, 5, 0, 8);
            assert_eq!(fs::read(path).unwrap(), b"previous");
            assert!(!run.path().join(READBACK).exists());
            assert_eq!(writer.failed, (1, 0));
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
        fs::remove_file(&path).expect("expire");
        piped.end(2, 5, 0, 3);
        assert_eq!(piped::find(run.path(), 5, 0), Found::Expired);
        assert!(!path.exists());
    }

    #[test]
    fn a_failed_readback_write_preserves_the_original_head_and_tail() {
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
        assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"abcd[4]");
        assert_eq!(piped.failed, (1, 0));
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

        // A full observed tail leaves no room, even when the file grew more.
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
        assert_eq!(capped.text(|n| format!("[{n}]").into_bytes()), b"abcdef[4]");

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
        // Only the last three bytes of the second are promised and in neither place.
        assert_eq!((piped.short, piped.failed), ((1, 3), (0, 0)));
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
    fn a_tail_only_checkpoint_never_appends_to_an_existing_path() {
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
            assert_eq!(writer.failed, (1, 0));
        }
    }

    #[test]
    fn a_failed_second_checkpoint_keeps_both_tails_for_shutdown() {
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
        assert_eq!(stdout.records.len(), 2);
        assert_eq!(stdout.text(|_| panic!("missing stdout")), b"abcdefgh");
        assert_eq!(stderr.text(|n| format!("[{n}]").into_bytes()), b"[4]WXYZ");
        for dest in [stdout, stderr] {
            assert_eq!(dest.seen(), Some(8));
            assert_eq!(dest.end.unwrap().kind, Kind::Cut);
        }
        assert_eq!(writer.tail_held, 0);
        // Only the head of stderr never came.
        assert_eq!(writer.short, (1, 4));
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
            writer.data(1, 7, 0, 0, initial);
            for _ in 0..restarts {
                let pending = writer
                    .pause(70, run.path(), crate::monotonic_ns())
                    .unwrap()
                    .unwrap();
                writer = Piped::new(8);
                assert!(writer.restore(pending, run.path(), own(), 70, None, true));
            }
            if restarts == 1 {
                writer.data(2, 7, 0, 4, b"efgh");
            }
            if restarts == 2 {
                writer.data(2, 7, 0, 8, b"ij");
            }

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
            held.add(r);
        }
        assert_eq!(held.0, Ranges::from(0..8).0);

        // Every other byte held, and one hole of ten in the middle.
        let mut held = Ranges::default();
        let most = Ranges::MOST as u64;
        for i in 0..2 * most {
            let at = 2 * i + if i < most { 0 } else { 10 };
            held.add(at..at + 1);
        }
        assert_eq!(held.0.len(), Ranges::MOST);
        let largest = held.0.windows(2).map(|w| w[1].start - w[0].end).max();
        assert_eq!(largest, Some(11));
        assert_eq!(
            (held.0[0].start, held.0.last().unwrap().end),
            (0, 4 * most + 9)
        );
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
            assert_eq!(piped.cmds.contains_key(&1), slot == 0);
        }
        assert_eq!(piped.failed, (2, 0));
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
