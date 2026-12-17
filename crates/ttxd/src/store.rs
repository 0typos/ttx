//! The evidence store: per-terminal byte segments and one per-host process
//! segment under a root directory, written through ttx-log with a seek
//! index beside each segment.
//!
//! Layout:
//!
//! ```text
//! <root>/host/<segment id>.seg (+ .idx)             exec, exit, handoff, ctty, terminal, release, gap
//! <root>/terminals/<terminal id>/<segment id>.seg    state, output, input, gap
//! ```
//!
//! Every id in a name is lowercase UUID text (DISCOVERY decision 52); a store from before
//! is renamed once at start (`ttx_log::migrate`).
//!
//! A terminal is a kernel tty object within one boot. The object address is
//! the key. The kernel's release of the object (the `release_tty` hook) ends
//! the terminal; as a backstop, a sighting of the same address with a
//! different pts index also starts a new terminal.
//!
//! A terminal keeps its id for the life of the object: across an idle close,
//! and across a daemon restart, where the bindings are read back from this
//! boot's host segments. That is only sound while no release can have been
//! missed. The daemon forgets the bindings when capture was not continuous
//! or the last run did not shut down cleanly; a meta-ring loss ends every
//! terminal, open or not; and an unreadable host segment voids the replay.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tonic::Status;
use ttx_bpf_event::{ByteHeader, ECHO, ICANON, MetaEvent, PTY_TYPE_MASTER, PTY_TYPE_SLAVE};
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Rotating;

use crate::receipts::{self, Receipts};
/// Close a terminal's segment after this long without a frame, to keep
/// descriptors bounded; a later sighting of the same tty object reopens the
/// same terminal in a new segment.
const IDLE_CLOSE: Duration = Duration::from_secs(600);

/// Projects the kernel's monotonic stamps onto the wall clock.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    /// Current wall-clock correlation and the previous drain boundary.
    offset_ns: i128,
    sampled: u64,
    previous: Option<(u64, i128)>,
}

impl Clock {
    pub fn now() -> Clock {
        let sampled = clock_ns(libc::CLOCK_MONOTONIC);
        Clock {
            offset_ns: i128::from(clock_ns(libc::CLOCK_REALTIME)) - i128::from(sampled),
            sampled,
            previous: None,
        }
    }

    /// A suspend or a wall-clock step changes the offset. Retain the previous
    /// mapping for older events still queued when the change was detected.
    fn sample(&mut self, mono: u64, wall: u64) -> Option<v1::Marker> {
        let start = std::mem::replace(&mut self.sampled, mono);
        let offset = i128::from(wall) - i128::from(mono);
        let change = offset - self.offset_ns;
        if change.abs() <= 10_000_000 {
            return None;
        }

        // Between samples the instant of the step is unknown. Prefer the later
        // wall time so the uncertainty cannot age a recording out early.
        let boundary = if change > 0 {
            start
        } else {
            mono.saturating_sub(1)
        };
        self.previous = Some((boundary, self.offset_ns));
        self.offset_ns = offset;
        Some(v1::Marker {
            kind: "clock-offset".into(),
            reason: format!("change_ns={change:+} from_mono_ns={start} to_mono_ns={mono}"),
            ..Default::default()
        })
    }

    pub fn time(&self, mono_ns: u64) -> v1::Time {
        let offset = match self.previous {
            Some((boundary, old)) if mono_ns <= boundary => old,
            _ => self.offset_ns,
        };
        let unix = i128::from(mono_ns) + offset;
        v1::Time {
            mono_ns,
            unix_ns: u64::try_from(unix).unwrap_or(0),
        }
    }

    /// The current instant, in both clocks.
    pub fn current(&self) -> v1::Time {
        self.time(clock_ns(libc::CLOCK_MONOTONIC))
    }
}

fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a valid out-pointer; clock_gettime cannot fail for
    // these two clocks.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    u64::try_from(ts.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap_or(0)
}

/// A stream's open segment, remembering the time of the last frame
/// across rotations for gap frames.
struct Segment {
    inner: Rotating,
    last: Option<v1::Time>,
    encoded: Vec<u8>,
}

impl Segment {
    fn open(dir: &Path) -> io::Result<Segment> {
        Ok(Segment {
            inner: Rotating::open(dir)?,
            last: None,
            encoded: Vec::new(),
        })
    }

    /// Append a frame already encoded, dated `time`.
    fn append_encoded(&mut self, time: v1::Time, payload: &[u8]) -> io::Result<()> {
        injected()?;
        self.inner.append(Some(time.unix_ns / 1_000_000), payload)?;
        self.last = Some(time);
        Ok(())
    }

    fn append(&mut self, frame: &v1::Frame) -> io::Result<()> {
        injected()?;
        let key = frame.time.map(|t| t.unix_ns / 1_000_000);
        ttx_frame::encode_into(frame, &mut self.encoded);
        self.inner.append(key, &self.encoded)?;
        self.last = frame.time;
        Ok(())
    }

    /// No frame written yet.
    fn is_fresh(&self) -> bool {
        self.inner.is_fresh()
    }

    fn sync(&mut self) -> io::Result<()> {
        injected()?;
        self.inner.sync()
    }
}

/// A restart's duplicates, kept for the byte ring they are of.
struct Duplicates {
    map: u32,
    receipts: Vec<receipts::Receipt>,
    positions: Vec<u64>,
}

/// One output frame's storage, kept across events (see [`Store::bytes_from`]).
#[derive(Default)]
struct OutputScratch {
    output: v1::Output,
    encoded: Vec<u8>,
    /// The kernel's name its writer's name was decoded from.
    comm: [u8; 16],
}

struct Terminal {
    id: Id,
    index: i32,
    segment: Segment,
    last_seen: Instant,
    /// The slave's line flags and window size as last recorded in the
    /// segment; `None` until its first state frame.
    state: Option<v1::State>,
    /// What was last recorded as holding it ([`Store::held`]).
    held: Option<v1::Held>,
    /// A password is being read and its marker frame is already written.
    withholding: bool,
    /// An input request can encounter an I/O error during a reopen.
    /// Retry missing exclusions before accepting any more bytes.
    exclusions_pending: bool,
    /// Looks still to be taken for the environment its shell started in: none once it is
    /// recorded, for a resumed recording, or when it is given up on.
    environment_looks: u8,
    environment_due: Instant,
}

/// A login's shell takes its starter's place within a moment of the terminal first
/// speaking, and a terminal with no shell at its head never has one: a few looks, spaced.
const ENVIRONMENT_LOOKS: u8 = 20;
const ENVIRONMENT_EVERY: Duration = Duration::from_millis(500);

/// The id and pts index a tty object was last bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    id: Id,
    index: i32,
}

pub struct Store {
    root: PathBuf,
    boot_id: String,
    clock: Clock,
    host: Segment,
    /// The commands launchers start without a terminal, a recording per launcher.
    pub(crate) runs: crate::runs::Runs,
    /// Whether those are recorded at all (`--record-commands`): off, what the kernel still
    /// sends, from programs loaded with another setting, is dropped here.
    pub record_commands: bool,
    /// Where this store records (the machine and host), for the frames that name a
    /// terminal; none in a store opened without one.
    pub(crate) origin: Option<v1::Origin>,
    /// The kernel's counts, as last read, of commands its queue had no room for and of
    /// private processes it had no room to mark.
    args_lost: Option<[u64; 3]>,
    /// The kernel's count, as last read, of output records its ring had no room for.
    out_lost: u64,
    terminals: crate::addr_map::AddrMap<Terminal>,
    observed: HashMap<Id, crate::observed::Fanout>,
    observed_drops: (u64, u64),
    /// The output frame written last, its writer's name, bytes and encoding kept for the next:
    /// rewritten in place, not allocated for each.
    scratch: OutputScratch,
    /// When the current drain pass began: what a terminal is last seen at.
    pass_began: Instant,
    /// Live tty objects with no open segment: bound before this daemon
    /// started, or closed for idleness.
    known: HashMap<u64, Known>,
    /// A byte-ring loss noted in the last batch, stamped onto any terminal
    /// first seen in the next one, whose earlier bytes may be what was lost.
    pending_gap: Option<v1::Frame>,
    /// Terminals dark for `ttx private`: their processes' events stay out
    /// of the host segment too, or a private session's commands would be on
    /// record by name. A plain untrack keeps them (process tracking
    /// continues).
    private: HashSet<u64>,
    /// Processes root's terminal rules hold, by tgid: the terminal each runs on, and the
    /// recording its span was last opened in (none yet: the terminal has no recording open).
    spans: HashMap<u32, (u64, Option<Id>)>,
    /// Recordings whose note of spans has lines not yet synced.
    noted: HashSet<PathBuf>,
    /// Held processes whose exec was missed. A pts number from /proc
    /// may name several terminals across devpts instances. Keep every
    /// candidate covered until an exec identifies the object or the task exits.
    spans_by_index: HashMap<u32, i32>,
    /// While an index is ambiguous, each candidate must withhold its text.
    tentative: HashMap<(u32, u64), Id>,
    /// What each live tty's events say of who it belongs to, written as an
    /// `Owner` frame when it is released.
    owners: HashMap<u64, Owners>,
    /// Ttys whose owner cannot be known: dark for a while (their leaders'
    /// execs went unseen) or resumed across a restart. No owner record.
    ownerless: HashSet<u64>,
    /// The recordings that may still be written: open, or closed for
    /// idleness and resumable. Published for `ttx store delete`.
    open_ids: std::sync::Arc<std::sync::Mutex<HashSet<Id>>>,
    /// Whether `terminals` or `known` changed since the last `publish_open`.
    open_dirty: bool,
    /// Storage failing: since when, and how many records were dropped.
    /// Nothing is written meanwhile; the host's gap, synced, ends it.
    outage: Option<(v1::Time, u64, u64)>,
    /// Recordings still owed the storage outage gap.
    interrupted: HashSet<Id>,
    receipts: Option<Receipts>,
    /// The receipts' queue, which every terminal segment's writes to the kernel wait on.
    journal: receipts::Journal,
    /// The byte ring as read in place, mapped once.
    byte_ring: Option<receipts::ByteRing>,
    /// What a restart found on record of the ring's unacknowledged items: their receipts, for
    /// the new receipts file, and their positions, for the reader to pass over.
    replay: Option<Duplicates>,
    pub meta_positions: Option<receipts::RingPositions>,
    /// Producer and consumer cursors for the argument ring.
    pub args_positions: Option<receipts::RingPositions>,
    /// The output ring's cursors, mapped once.
    pub out_positions: Option<receipts::RingPositions>,
    byte_map_id: u32,
    pending_crash: Option<v1::Frame>,
    storage_boundary_written: bool,
    uncertain_bindings: HashMap<u64, Id>,
    discarded_output: u64,
    discard_terminals: HashSet<Id>,
    committed_discard: Option<Id>,
    legacy_metadata: bool,
    /// Terminals first seen since the drain loop last asked.
    fresh: Vec<u64>,
}

/// Whether an error is the storage's (full, over quota, failing, read
/// only): recording stops until it has room again; the daemon does not.
/// A code bug shows as another error (EBADF, EINVAL) and still stops it.
pub fn storage_trouble(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENOSPC | libc::EDQUOT | libc::EIO | libc::EROFS)
    ) || e.kind() == io::ErrorKind::StorageFull
}

#[cfg(test)]
thread_local! {
    /// Tests fail every segment write on this thread, as a full disk would.
    pub(crate) static FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn injected() -> io::Result<()> {
    #[cfg(test)]
    if FAIL.with(std::cell::Cell::get) {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(())
}

#[derive(Default)]
struct Owners {
    /// Per session leader on it: the real uid at each of its execs, and
    /// its uid when it took the terminal.
    leaders: HashMap<u32, (std::collections::BTreeSet<u32>, Option<u32>)>,
    proxy: Option<u32>,
    /// That proxy's start, as when the pty first wrote.
    proxy_start: u64,
}

impl Owners {
    /// Each leader's exec uids, or, for one that never exec'd, its uid at
    /// taking the terminal: an ssh login is its user's (sshd's child takes
    /// it as root, then execs the shell as the user), and a pty sudo's
    /// monitor leads without exec is root's.
    /// Whether every leader was seen taking the terminal: one that was not
    /// came before what was seen (a restart, a gap), so whose it was before
    /// is unknown.
    fn complete(&self) -> bool {
        !self.leaders.is_empty() && self.leaders.values().all(|(_, ctty)| ctty.is_some())
    }

    fn uids(&self) -> (Vec<u32>, &'static str) {
        let mut out = std::collections::BTreeSet::new();
        let mut how = "ctty";
        for (execs, ctty) in self.leaders.values() {
            if execs.is_empty() {
                out.extend(*ctty);
            } else {
                out.extend(execs);
                how = "exec";
            }
        }
        (out.into_iter().collect(), how)
    }
}

/// What the store did with a batch, for the daemon's counters.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    pub frames: u64,
    pub terminals_seen: u64,
    /// Of those, how many continued an id bound earlier.
    pub terminals_resumed: u64,
    /// Ring items drained but not written (undecodable or unknown kind).
    pub skipped: u64,
    /// Byte ring items read, joined into frames or not.
    pub byte_items: u64,
}

impl Store {
    pub fn acknowledged(&self) -> Option<u64> {
        self.receipts.as_ref().map(Receipts::acknowledged)
    }

    pub fn open(root: &Path, boot_id: String, clock: Clock) -> io::Result<Store> {
        // One directory per boot: a restart replays only this boot's host
        // segments, the only ones whose bindings can still hold.
        let host_dir = root.join("host").join(&boot_id);
        let known = bindings(&host_dir, &boot_id);
        let host = Segment::open(&host_dir)?;
        let runs = crate::runs::Runs::new(root, boot_id.clone());
        Ok(Store {
            runs,
            record_commands: false,
            origin: None,
            args_lost: None,
            out_lost: 0,
            root: root.to_path_buf(),
            boot_id,
            clock,
            host,
            terminals: Default::default(),
            pending_gap: None,
            private: HashSet::new(),
            spans: HashMap::new(),
            noted: HashSet::new(),
            spans_by_index: HashMap::new(),
            tentative: HashMap::new(),
            owners: HashMap::new(),
            // Resumed recordings saw execs this run did not.
            ownerless: known.keys().copied().collect(),
            open_ids: Default::default(),
            open_dirty: true,
            observed: HashMap::new(),
            observed_drops: (0, 0),
            scratch: OutputScratch::default(),
            pass_began: Instant::now(),
            outage: None,
            interrupted: HashSet::new(),
            receipts: None,
            journal: receipts::Journal::default(),
            byte_ring: None,
            replay: None,
            meta_positions: None,
            args_positions: None,
            out_positions: None,
            byte_map_id: 0,
            pending_crash: None,
            storage_boundary_written: false,
            uncertain_bindings: HashMap::new(),
            discarded_output: 0,
            discard_terminals: HashSet::new(),
            committed_discard: None,
            legacy_metadata: false,
            fresh: Vec::new(),
            known,
        })
    }

    /// A dropped notice may have said a held program writes to a command's file.
    /// Wait for all writers through this frontier before revoking readback. A
    /// nonzero first sample can cover a loss in the pinned backlog.
    pub fn prepare_pipe_output(&mut self, args_caught_up: bool, lost: u64) -> bool {
        if !args_caught_up {
            return false;
        }
        if lost > self.out_lost
            && let Some(piped) = self.runs.piped.as_mut()
        {
            piped.not_read_back(None);
        }
        self.out_lost = lost;
        true
    }

    pub fn args_dropped(&self) -> Option<u64> {
        self.args_lost.map(|counters| counters[0])
    }

    /// The kernel's counts of lost argument lists, privacy marks and commands
    /// whose output it could not follow. A lost command's exit would be read
    /// as another's, so open runs end here.
    pub fn args_lost(&mut self, lost: [u64; 3]) {
        // Pinned counts outlive a daemon: the first reading is where this one starts from.
        let seen = self.args_lost.replace(lost).unwrap_or(lost);
        if lost[0] > seen[0] {
            eprintln!(
                "ttxd: {} commands without a terminal went unrecorded: the kernel's queue was \
                 full or their arguments could not be read",
                lost[0] - seen[0]
            );
            self.runs.interrupt();
        }
        if lost[1] > seen[1] {
            eprintln!(
                "ttxd: WARNING: {} kernel privacy marks failed",
                lost[1] - seen[1]
            );
        }
        if lost[2] > seen[2] {
            eprintln!(
                "ttxd: {} commands' output went unkept: the kernel's table of followed \
                 commands was full",
                lost[2] - seen[2]
            );
        }
    }

    /// Storage failed a write: every terminal ends here, as when process
    /// events are lost (what was buffered may be gone, and a release may
    /// go unwritten), and nothing is written until it has room again.
    pub fn enter_outage(&mut self) {
        if self.outage.is_none() {
            self.runs.interrupt();
            self.cut_all_observed("the store stopped recording");
            self.interrupted.extend(self.known.values().map(|k| k.id));
            for (_, mut t) in self.terminals.drain() {
                self.interrupted.insert(t.id);
                let _ = t.segment.sync();
            }
            self.known.clear();
            self.open_dirty = true;
            self.owners.clear();
            self.ownerless.clear();
            self.tentative.clear();
            self.outage = Some((self.clock.current(), 0, 0));
            self.storage_boundary_written = false;
            // Receipts the syncs above could not write: their output waited behind them.
            let unwritten = self.journal.discard_pending();
            self.lost_output(usize::try_from(unwritten).unwrap_or(usize::MAX));
        }
    }

    /// A release whose record storage could not take: the tty's state in
    /// memory ends all the same.
    fn released_unwritten(&mut self, tty_ptr: u64) {
        self.private.remove(&tty_ptr);
        self.owners.remove(&tty_ptr);
        self.ownerless.remove(&tty_ptr);
        if self.known.remove(&tty_ptr).is_some() | self.terminals.remove(&tty_ptr).is_some() {
            self.open_dirty = true;
        }
    }

    pub fn in_outage(&self) -> bool {
        self.outage.is_some()
    }

    /// A record dropped while storage fails.
    pub fn lost_to_storage(&mut self) {
        if let Some((_, n, _)) = &mut self.outage {
            *n += 1;
        }
    }

    /// Count output skipped before any attempt to write it, excluding input.
    pub fn lost_output(&mut self, len: usize) {
        if let Some((_, _, bytes)) = &mut self.outage {
            *bytes = bytes.saturating_add(len as u64);
        }
    }

    /// Try to end an outage: the host's "storage unavailable" gap (from
    /// when it began; the count a lower bound) written and synced to disk.
    /// The records dropped, once it has ended.
    pub fn try_recover(&mut self, w: &mut Written) -> io::Result<Option<u64>> {
        let Some((since, lost, bytes)) = self.outage else {
            return Ok(None);
        };
        if self.storage_boundary_written {
            return self.finish_outage(lost);
        }
        self.host.sync()?;
        self.persist_pending_crash()?;
        let buffered = if let Some(r) = &self.receipts {
            let id = r.window();
            let window = id.to_bytes();
            let host = self.root.join("host").join(&self.boot_id);
            let reported = self.committed_discard == Some(id)
                || replay(&host, &self.boot_id, false, Some(&window), None)
                    .is_some_and(|scan| scan.discard_committed);
            if reported {
                receipts::Loss::default()
            } else {
                r.pending_loss(&self.root)?
            }
        } else {
            receipts::Loss::default()
        };
        self.interrupted.extend(buffered.terminals);
        self.interrupted
            .extend(self.discard_terminals.iter().copied());
        let now = self.clock.current();
        let mut terminal_gap = recovery_gap(
            now,
            Some(since),
            lost,
            "storage unavailable (host-wide record count)",
        );
        if let Some(Body::Gap(g)) = &mut terminal_gap.body {
            let without_receipts = if self.receipts.is_none() {
                self.discarded_output
            } else {
                0
            };
            g.lost_output_bytes = Some(
                bytes
                    .saturating_add(buffered.bytes)
                    .saturating_add(without_receipts),
            );
            if let Some(window) = buffered.window {
                g.crash_window = window.to_bytes().to_vec();
            }
        }
        while let Some(&id) = self.interrupted.iter().next() {
            let dir = self.root.join("terminals").join(id.to_string());
            if !buffered
                .window
                .is_some_and(|window| newest_has_crash_boundary(&dir, &window.to_bytes()))
            {
                self.record_boundary(id, &terminal_gap)?;
            }
            self.interrupted.remove(&id);
        }
        let mut host_gap = terminal_gap;
        if let Some(Body::Gap(g)) = &mut host_gap.body {
            g.reason = STORAGE_GAP.into();
        }
        self.host.append(&host_gap)?;
        self.host.sync()?;
        self.storage_boundary_written = true;
        self.discarded_output = 0;
        self.discard_terminals.clear();
        w.frames += 1;
        self.finish_outage(lost)
    }

    fn finish_outage(&mut self, lost: u64) -> io::Result<Option<u64>> {
        if let Some(receipts) = self.receipts.as_mut() {
            receipts.checkpoint()?;
        }
        self.outage = None;
        Ok(Some(lost))
    }

    /// Close pre-crash recordings explicitly without reusing their tty bindings.
    pub fn end_unclean(&mut self, mut loss: receipts::Loss) -> io::Result<Option<u64>> {
        let host = self.root.join("host").join(&self.boot_id);
        let window = loss.window.map(Id::to_bytes);
        let report = replay(
            &host,
            &self.boot_id,
            false,
            window.as_ref(),
            loss.kernel.map(|k| k.0),
        )
        .unwrap_or_default();
        self.interrupted
            .extend(report.bindings.into_values().map(|k| k.id));
        self.forget_all()?;
        if report.committed {
            self.interrupted.clear();
            return Ok(loss
                .kernel
                .map(|_| report.kernel_output.max(loss.kernel_base)));
        }
        if report.discard_committed {
            loss.bytes = 0;
            loss.terminals.clear();
        }
        self.interrupted.extend(loss.terminals);
        let reason = if loss.window.is_some() {
            COUNTED_CRASH
        } else {
            UNCLEAN_GAP
        };
        let mut frame = recovery_gap(self.clock.current(), None, 0, reason);
        if let Some(Body::Gap(g)) = &mut frame.body
            && let Some(window) = window
        {
            g.crash_window = window.to_vec();
            g.lost_output_bytes = Some(loss.bytes);
            if let Some((map_id, output_end)) = loss.kernel {
                g.kernel_byte_map = map_id;
                g.kernel_output_total = output_end;
                g.lost_output_bytes = Some(loss.bytes.saturating_add(
                    output_end.saturating_sub(report.kernel_output.max(loss.kernel_base)),
                ));
            }
        }
        self.pending_crash = Some(frame);
        self.persist_pending_crash()?;
        Ok(loss.kernel.map(|k| k.1))
    }

    fn persist_pending_crash(&mut self) -> io::Result<()> {
        let Some(frame) = &self.pending_crash else {
            return Ok(());
        };
        let window = match &frame.body {
            Some(Body::Gap(g)) => <&[u8; 16]>::try_from(g.crash_window.as_slice()).ok(),
            _ => None,
        };
        while let Some(&id) = self.interrupted.iter().next() {
            let dir = self.root.join("terminals").join(id.to_string());
            if !window.is_some_and(|key| newest_has_crash_boundary(&dir, key)) {
                self.record_boundary(id, frame)?;
            }
            self.interrupted.remove(&id);
        }
        self.host.append(frame)?;
        self.host.sync()?;
        self.pending_crash = None;
        Ok(())
    }

    /// How far the metadata ring has been read, once it is mapped.
    pub fn meta_consumer(&self) -> Option<u64> {
        self.meta_positions.as_ref().map(|p| p.consumer.read())
    }

    /// Where the command output ring has been read to.
    pub fn piped_consumer(&self) -> Option<u64> {
        self.out_positions.as_ref().map(|p| p.consumer.read())
    }

    /// The command output ring holds output not read yet.
    pub fn piped_unread(&self) -> bool {
        self.out_positions
            .as_ref()
            .is_some_and(|p| p.consumer.read() < p.producer.read())
    }

    /// A drain pass begins: the moment terminals written in it are seen at.
    pub fn begin_pass(&mut self) -> Option<v1::Marker> {
        self.pass_began = Instant::now();
        let mono = clock_ns(libc::CLOCK_MONOTONIC);
        let wall = clock_ns(libc::CLOCK_REALTIME);
        if clock_ns(libc::CLOCK_MONOTONIC).saturating_sub(mono) < 1_000_000 {
            self.clock.sample(mono, wall)
        } else {
            None
        }
    }

    /// The receipts' queue, for [`Receipts::start`].
    pub fn journal(&self) -> &receipts::Journal {
        &self.journal
    }

    /// The byte ring item at `pos` is the one being written now: its receipt's position.
    pub fn at_ring(&mut self, pos: u64) {
        if let Some(receipts) = self.receipts.as_mut() {
            receipts.at(pos);
        }
    }

    /// The byte ring items `pieces` (position, length), adjacent pieces of one writer's
    /// output, are written now as one frame.
    pub fn at_ring_run(&mut self, pieces: &[(u64, usize)]) {
        if let Some(receipts) = self.receipts.as_mut() {
            receipts.run(pieces);
        }
    }

    /// Write the receipts queued so far, before the ring is told their items are read.
    pub fn flush_receipts(&mut self) -> io::Result<()> {
        injected()?;
        self.journal.flush()
    }

    /// Write output receipts from here, for byte ring `map_id`. A restart's duplicates of that
    /// ring are written into them first.
    pub fn set_receipts(&mut self, mut receipts: Receipts, map_id: u32) -> io::Result<()> {
        if let Some(replay) = self.replay.as_mut().filter(|r| r.map == map_id) {
            receipts.carry(&replay.receipts)?;
            replay.receipts.clear();
        }
        self.receipts = Some(receipts);
        self.byte_map_id = map_id;
        Ok(())
    }

    /// Keep what a restart's recovery found on record of the ring's unacknowledged items.
    pub fn replay(&mut self, loss: &mut receipts::Loss) {
        let receipts = std::mem::take(&mut loss.duplicates);
        self.replay = loss
            .map
            .filter(|_| !receipts.is_empty())
            .map(|map| Duplicates {
                map,
                positions: receipts.iter().map(receipts::Receipt::cursor).collect(),
                receipts,
            });
    }

    /// The byte ring `fd` (`size` data bytes, kernel map `map_id`) as read in place: mapped
    /// once, passing over a restart's duplicates of that ring. Handed back with
    /// [`put_byte_ring`](Self::put_byte_ring).
    pub fn take_byte_ring(
        &mut self,
        fd: std::os::fd::RawFd,
        size: u32,
        map_id: u32,
    ) -> io::Result<receipts::ByteRing> {
        if let Some(ring) = self.byte_ring.take() {
            return Ok(ring);
        }
        let skip = self
            .replay
            .as_ref()
            .filter(|r| r.map == map_id)
            .map(|r| r.positions.clone())
            .unwrap_or_default();
        let ring = receipts::ByteRing::map(fd, size, skip)?;
        if self.replay.as_ref().is_some_and(|r| r.map == map_id) {
            self.replay = None;
        }
        Ok(ring)
    }

    pub fn put_byte_ring(&mut self, ring: receipts::ByteRing) {
        self.byte_ring = Some(ring);
    }

    /// Cursors, replay and loss counters belong to one generation of kernel maps.
    pub fn reset_rings(&mut self) {
        self.byte_ring = None;
        self.replay = None;
        self.meta_positions = None;
        self.args_positions = None;
        self.out_positions = None;
        self.args_lost = None;
        self.out_lost = 0;
    }

    /// Write the queued receipts, then acknowledge what `ring` has read. A store that cannot
    /// write them goes into an outage, which counts their output lost; a failure of another
    /// kind acknowledges nothing.
    pub fn settle(&mut self, ring: &mut receipts::ByteRing) -> io::Result<()> {
        if !self.in_outage()
            && let Err(error) = self.flush_receipts()
        {
            if !storage_trouble(&error) {
                return Err(error);
            }
            self.enter_outage();
        }
        ring.publish();
        Ok(())
    }

    pub fn set_legacy_metadata(&mut self, legacy: bool) {
        self.legacy_metadata = legacy;
    }

    pub fn output_has_receipt(&self) -> bool {
        self.receipts
            .as_ref()
            .is_some_and(Receipts::current_is_recorded)
    }

    /// Append a discontinuity in its own segment without reopening the capture.
    fn record_boundary(&self, id: Id, frame: &v1::Frame) -> io::Result<()> {
        let dir = self.root.join("terminals").join(id.to_string());
        if dir.is_dir() && !ttx_log::tombstone::is_tombstoned(&dir) {
            let mut segment = Segment::open(&dir)?;
            segment.append(frame)?;
            segment.sync()?;
        }
        Ok(())
    }

    /// How many tty objects have an id to resume.
    pub fn bindings(&self) -> usize {
        self.known.len()
    }

    /// End every terminal, open or resumable: a release may have gone
    /// unseen, so any address could now belong to another tty object. The
    /// next sighting of each gets a fresh id.
    pub fn forget_all(&mut self) -> io::Result<()> {
        self.cut_all_observed("terminal identity was lost");
        self.tentative.clear();
        self.known.clear();
        self.open_dirty = true;
        for (_, mut terminal) in self.terminals.drain() {
            terminal.segment.sync()?;
        }
        Ok(())
    }

    /// Project a kernel monotonic stamp onto both clocks.
    pub fn time(&self, mono_ns: u64) -> v1::Time {
        self.clock.time(mono_ns)
    }

    /// Record one driver write from the byte ring. Returns the id of the
    /// terminal it was written to, or `None` if the write was skipped.
    #[cfg(test)]
    pub fn bytes(
        &mut self,
        h: &ByteHeader,
        data: &[u8],
        w: &mut Written,
    ) -> io::Result<Option<Id>> {
        self.bytes_from(h, data, None, w)
    }

    /// [`Store::bytes`], with the environment the terminal's shell started
    /// in, to open the recording with if this write begins one.
    pub fn bytes_from(
        &mut self,
        h: &ByteHeader,
        data: &[u8],
        environment: Option<&str>,
        w: &mut Written,
    ) -> io::Result<Option<Id>> {
        if h.subtype != PTY_TYPE_SLAVE && h.subtype != PTY_TYPE_MASTER {
            w.skipped += 1;
            return Ok(None);
        }
        let time = self.clock.time(h.ts_ns);
        self.ensure_terminal(h, &time, environment, w)?;
        let terminal = self
            .terminals
            .get_mut(&h.tty_ptr)
            .expect("terminal was opened");
        // One marker for the whole read: a frame per keystroke would give
        // away the length and the typing rhythm.
        let withheld = h.lflag & ICANON != 0 && h.lflag & ECHO == 0;
        let repeat = withheld && terminal.withholding && h.subtype == PTY_TYPE_MASTER;
        terminal.withholding = withheld && (terminal.withholding || h.subtype == PTY_TYPE_MASTER);
        let id = terminal.id;
        let state = v1::State {
            lflag: h.lflag,
            rows: u32::from(h.rows),
            cols: u32::from(h.cols),
        };
        // Every segment opens with the state, so one read from a rotated
        // segment, or after older ones are pruned, still has it.
        let fresh = terminal.segment.is_fresh();
        if terminal.state != Some(state) || fresh {
            terminal.segment.append(&v1::Frame {
                time: Some(time),
                body: Some(Body::State(state)),
            })?;
            terminal.state = Some(state);
            w.frames += 1;
        }
        // And with what held the terminal, for the same reason.
        if fresh && let Some(held) = &terminal.held {
            terminal.segment.append(&v1::Frame {
                time: Some(time),
                body: Some(Body::Held(held.clone())),
            })?;
            w.frames += 1;
        }
        if repeat {
            return Ok(Some(id));
        }

        if h.subtype == PTY_TYPE_SLAVE {
            // The scratch frame's buffers keep their room from one event to the next.
            let mut output = std::mem::take(&mut self.scratch.output);
            let writer = output.writer.get_or_insert_with(v1::Writer::default);
            (writer.pid, writer.tgid, writer.fd) = (h.pid, h.tgid, h.fd);
            if self.scratch.comm != h.comm || writer.comm.is_empty() {
                set_comm(&mut writer.comm, &h.comm);
                self.scratch.comm = h.comm;
            }
            output.data.clear();
            output.data.extend_from_slice(data);
            (output.seq, output.total) = (u32::from(h.seq), h.total);
            let mut frame = v1::Frame {
                time: Some(time),
                body: Some(Body::Output(output)),
            };
            ttx_frame::encode_into(&frame, &mut self.scratch.encoded);
            if let Some(Body::Output(output)) = frame.body.take() {
                self.scratch.output = output;
            }
            let encoded = &self.scratch.encoded;
            if let Some(receipts) = self.receipts.as_mut() {
                injected()?;
                terminal.segment.inner.append_with(
                    Some(time.unix_ns / 1_000_000),
                    encoded,
                    |segment, offset| receipts.record(id, segment, offset, data.len()),
                )?;
                terminal.segment.last = Some(time);
            } else {
                terminal.segment.append_encoded(time, encoded)?;
            }
        } else {
            let writer = Some(v1::Writer {
                pid: h.pid,
                tgid: h.tgid,
                fd: h.fd,
                comm: comm(&h.comm),
            });
            terminal.segment.append(&v1::Frame {
                time: Some(time),
                body: Some(Body::Input(input(h, data, writer, withheld))),
            })?;
        }
        w.frames += 1;
        if h.subtype == PTY_TYPE_SLAVE
            && let Some(viewers) = self.observed.get_mut(&id)
        {
            viewers.stage(h.ts_ns, data);
        }
        Ok(Some(id))
    }

    /// Whether keys may be typed into this observed terminal now, which is
    /// only when they can be recorded: it is still the terminal named, its
    /// capture is on, and the store is writing. Opens its recording if a
    /// quiet spell closed it. The outer error is the disk's; the inner one
    /// is why nothing may be typed. Returns the moment to date the keys by.
    pub fn may_type(
        &mut self,
        tty: u64,
        id: Id,
        untracked: Option<&ttx_bpf::Untracked>,
        w: &mut Written,
    ) -> io::Result<Result<v1::Time, &'static str>> {
        // First: an outage forgets which terminals there are.
        if self.in_outage() {
            return Ok(Err("the store cannot record now: nothing is typed then"));
        }
        let bound = self
            .terminals
            .get(&tty)
            .map(|t| (t.id, t.index))
            .or_else(|| self.known.get(&tty).map(|k| (k.id, k.index)));
        let Some((_, index)) = bound.filter(|(bound, _)| *bound == id) else {
            return Ok(Err("the terminal is no longer the one named"));
        };
        if self.private.contains(&tty) || untracked.is_some_and(|set| set.contains(tty)) {
            return Ok(Err(
                "capture is paused for this terminal: nothing is typed then",
            ));
        }
        let time = self.clock.current();
        // Opened as the terminal's next byte would open it.
        let opening = ByteHeader {
            version: 0,
            pid: 0,
            tgid: 0,
            fd: 0,
            ts_ns: time.mono_ns,
            tty_ptr: tty,
            tty_index: index,
            subtype: PTY_TYPE_MASTER,
            seq: 0,
            len: 0,
            total: 0,
            lflag: 0,
            rows: 0,
            cols: 0,
            comm: [0; 16],
        };
        self.ensure_terminal(&opening, &time, None, w)?;
        Ok(Ok(time))
    }

    /// Record keys the daemon has just typed into an observed terminal
    /// ([`Store::may_type`] said it could), before anything the terminal
    /// says in answer is written. Capture never sees such keys itself: they
    /// reach the terminal without passing its other end.
    pub fn typed(
        &mut self,
        tty: u64,
        data: &[u8],
        principal: &str,
        time: v1::Time,
        w: &mut Written,
    ) -> io::Result<()> {
        let Some(terminal) = self.terminals.get_mut(&tty) else {
            return Err(io::Error::other("the terminal's recording is not open"));
        };
        let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let enters = data.iter().filter(|&&b| b == b'\r' || b == b'\n').count();
        terminal.segment.append(&v1::Frame {
            time: Some(time),
            body: Some(Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    pid: std::process::id(),
                    tgid: std::process::id(),
                    fd: 0,
                    comm: "ttxd".into(),
                }),
                total: len,
                len,
                enters: u32::try_from(enters).unwrap_or(u32::MAX),
                source: v1::Source::Api.into(),
                admitted: data.to_vec(),
                principal: principal.to_owned(),
                raw: true,
                ..v1::Input::default()
            })),
        })?;
        w.frames += 1;
        terminal.segment.inner.flush()
    }

    /// Whether the recording open on `tty` began without its shell's environment and is due
    /// another look for it.
    pub fn wants_environment(&self, tty: u64) -> bool {
        self.terminals.get(&tty).is_some_and(|terminal| {
            terminal.environment_looks > 0 && terminal.environment_due <= Instant::now()
        })
    }

    /// What the live model found holding the terminal `h` names, recorded where it differs
    /// from what was last recorded. A walk that reached the end is not given up for one that
    /// did not: the holder may be gone before the terminal is.
    pub fn held(&mut self, h: &ByteHeader, held: v1::Held, w: &mut Written) -> io::Result<()> {
        let time = self.clock.time(h.ts_ns);
        let Some(terminal) = self.terminals.get_mut(&h.tty_ptr) else {
            return Ok(());
        };
        let known = terminal.held.as_ref();
        if known == Some(&held) || (!held.whole && known.is_some_and(|known| known.whole)) {
            return Ok(());
        }
        // A segment begins with its head state: left for the write that starts one.
        if !terminal.segment.is_fresh() {
            terminal.segment.append(&v1::Frame {
                time: Some(time),
                body: Some(Body::Held(held.clone())),
            })?;
            w.frames += 1;
        }
        terminal.held = Some(held);
        Ok(())
    }

    /// What a look found for the recording open on the terminal `h` names: its shell's
    /// environment, recorded from here on, or nothing yet.
    pub fn environment(
        &mut self,
        h: &ByteHeader,
        environment: Option<&str>,
        w: &mut Written,
    ) -> io::Result<()> {
        let time = self.clock.time(h.ts_ns);
        let Some(terminal) = self.terminals.get_mut(&h.tty_ptr) else {
            return Ok(());
        };
        let Some(environment) = environment.filter(|kept| !kept.is_empty()) else {
            terminal.environment_looks = terminal.environment_looks.saturating_sub(1);
            terminal.environment_due = Instant::now() + ENVIRONMENT_EVERY;
            return Ok(());
        };
        // A segment begins with its head state: left for the write that starts one.
        if terminal.environment_looks == 0 || terminal.segment.is_fresh() {
            return Ok(());
        }
        terminal.environment_looks = 0;
        terminal.segment.append(&v1::Frame {
            time: Some(time),
            body: Some(Body::Marker(v1::Marker {
                kind: ttx_api::ENVIRONMENT.into(),
                reason: environment.to_owned(),
                ..v1::Marker::default()
            })),
        })?;
        w.frames += 1;
        Ok(())
    }

    /// Whether the next byte from `tty` opens a recording rather than adding to an open one.
    pub fn opens(&self, tty: u64) -> bool {
        !self.terminals.contains_key(&tty)
    }

    /// Whether a terminal is marked private.
    pub fn is_private(&self, tty_ptr: u64) -> bool {
        self.private.contains(&tty_ptr)
    }

    /// Mark a terminal private, or no longer.
    pub fn set_private(&mut self, tty_ptr: u64, private: bool) {
        if private {
            self.cut_observed(tty_ptr);
            self.private.insert(tty_ptr);
            self.ownerless.insert(tty_ptr);
        } else {
            self.private.remove(&tty_ptr);
        }
    }

    /// A lost release makes address-based privacy hints stale. Keep every
    /// terminal the kernel still considers dark private until tracking resumes.
    pub fn reconcile_dark(&mut self, dark: Vec<u64>) {
        self.private = dark.into_iter().collect();
        self.ownerless.extend(self.private.iter().copied());
    }

    /// The `ttx` proxy that owns a terminal about to be released, as the
    /// live model knows it.
    pub fn note_proxy(&mut self, tty_ptr: u64, proxy: u32) {
        self.owners.entry(tty_ptr).or_default().proxy = Some(proxy);
    }

    /// The proxy owning a terminal and its start, at its first output.
    pub fn note_proxy_start(&mut self, tty_ptr: u64, proxy: u32, start: u64) {
        let o = self.owners.entry(tty_ptr).or_default();
        o.proxy = Some(proxy);
        o.proxy_start = start;
    }

    /// Terminals first seen since the last call.
    pub fn take_fresh(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.fresh)
    }

    /// Arguments drain before terminal metadata. A PID may have been
    /// recycled while stopped, even twice. Split at a queued exit, never at
    /// a changed command id alone (a stricter exec can also change it).
    pub fn before_args(
        &mut self,
        h: &ttx_bpf_event::ArgsHeader,
        held: &std::collections::VecDeque<MetaEvent>,
        w: &mut Written,
    ) -> io::Result<()> {
        let Some(first) = self.runs.first_command(h.tgid) else {
            return Ok(());
        };
        if first != h.cid
            && let Some(exit) = held.iter().find(|ev| {
                ev.kind == ttx_bpf_event::KIND_EXIT
                    && ev.tgid == h.tgid
                    && (first..h.ts_ns).contains(&ev.ts_ns)
            })
        {
            if exit.ret == 1 || self.private.contains(&exit.tty_ptr) {
                self.runs.gone(exit.tgid)?;
            } else {
                w.frames += self.runs.exit(
                    self.clock.time(exit.ts_ns),
                    &event_process(exit),
                    exit.exit_code,
                )?;
            }
        }
        Ok(())
    }

    /// Update search exclusions even while recording is interrupted.
    /// With no open terminals in an outage these transitions are in memory
    /// only. The first write to a new recording opens any surviving spans.
    fn update_exclusions(&mut self, ev: &MetaEvent, w: &mut Written) -> io::Result<()> {
        // Root's terminal rules: what the terminal shows while a held program runs is kept out
        // of search, from its exec to its exit.
        match ev.kind {
            // Held again by an exec in place: the span it has stays open. One left by an
            // earlier process of the number (its exit lost) is not this one's.
            ttx_bpf_event::KIND_EXEC
                if ev.ret & i64::from(ttx_bpf_event::RULE_TERMINAL) != 0
                    && ev.tty_ptr != 0
                    && self
                        .spans
                        .get(&ev.tgid)
                        .is_none_or(|(tty, _)| *tty != ev.tty_ptr) =>
            {
                let time = self.clock.time(ev.ts_ns);
                let opened = self.tentative.remove(&(ev.tgid, ev.tty_ptr));
                self.spans.insert(ev.tgid, (ev.tty_ptr, opened));

                // Keep the matching marker. Establish the new binding
                // before any close can encounter a full disk.
                if self.spans_by_index.remove(&ev.tgid).is_some() {
                    self.close_candidates(ev.tgid, time, w)?;
                }
                self.open_bound(ev.tgid, ev.tty_ptr, time, w)?;
            }
            // Sent once the whole process has exited, by whichever thread was last.
            ttx_bpf_event::KIND_EXIT => {
                self.close_spans(ev.tgid, self.clock.time(ev.ts_ns), w)?;
            }
            ttx_bpf_event::KIND_RELEASE => {
                self.spans.retain(|_, (tty, _)| *tty != ev.tty_ptr);
                self.tentative.retain(|(_, tty), _| *tty != ev.tty_ptr);
            }
            _ => {}
        }
        Ok(())
    }

    /// Observe a process event and record it when storage is available.
    pub fn meta(&mut self, ev: &MetaEvent, w: &mut Written) -> io::Result<()> {
        let release = ev.kind == ttx_bpf_event::KIND_RELEASE;
        let exit = ev.kind == ttx_bpf_event::KIND_EXIT;
        let hidden = !release
            && (self.legacy_metadata
                || (exit && ev.ret == 1)
                || self.private.contains(&ev.tty_ptr));
        if release {
            if self.in_outage() {
                self.released_unwritten(ev.tty_ptr);
            } else {
                self.private.remove(&ev.tty_ptr);
            }
        }

        // A process can go private after an ordinary held exec. Its exit
        // still ends that exclusion without recording the private process.
        if !hidden || (exit && !self.legacy_metadata) {
            self.update_exclusions(ev, w)?;
        }
        if self.in_outage() {
            self.lost_to_storage();
            return Ok(());
        }

        // The old exit still belongs in the host timeline, never to a newer command.
        let old_exit = exit
            && self
                .runs
                .first_command(ev.tgid)
                .is_some_and(|cid| cid > ev.ts_ns);
        if hidden {
            if exit && !old_exit {
                self.runs.gone(ev.tgid)?;
            }
            w.skipped += 1;
            return Ok(());
        }

        // The session leader, on its own terminal: whose terminal it is.
        if ev.tty_ptr != 0 && ev.tgid == ev.sid {
            match ev.kind {
                ttx_bpf_event::KIND_EXEC => {
                    let o = self.owners.entry(ev.tty_ptr).or_default();
                    o.leaders.entry(ev.tgid).or_default().0.insert(ev.uid);
                }
                ttx_bpf_event::KIND_CTTY => {
                    let o = self.owners.entry(ev.tty_ptr).or_default();
                    o.leaders
                        .entry(ev.tgid)
                        .or_default()
                        .1
                        .get_or_insert(ev.uid);
                }
                _ => {}
            }
        }
        let process = Some(event_process(ev));
        let tty = (ev.tty_ptr != 0).then_some(v1::TtyRef {
            tty_ptr: ev.tty_ptr,
            index: ev.tty_index,
        });
        let body = match ev.kind {
            ttx_bpf_event::KIND_EXEC => Body::Exec(v1::Exec {
                process,
                ctty: tty,
                ..v1::Exec::default()
            }),
            ttx_bpf_event::KIND_EXIT => {
                // Beside its arguments, where it was a recorded command, and the end of its
                // run, where it was a launcher.
                if !old_exit && let Some(process) = &process {
                    w.frames += self
                        .runs
                        .exit(self.clock.time(ev.ts_ns), process, ev.exit_code)?;
                }
                Body::Exit(v1::Exit {
                    process,
                    ctty: tty,
                    exit_code: ev.exit_code,
                })
            }
            ttx_bpf_event::KIND_HANDOFF => Body::Handoff(v1::Handoff {
                caller: process,
                tty,
                target_pgrp: ev.target_pgrp,
                ret: ev.ret,
            }),
            ttx_bpf_event::KIND_CTTY => Body::Ctty(v1::Ctty { process, tty }),
            ttx_bpf_event::KIND_RELEASE => {
                if let Some(old) = self.terminals.get_mut(&ev.tty_ptr) {
                    old.segment.sync()?;
                }
                let known = self.known.remove(&ev.tty_ptr).map(|k| k.id);
                let id = self.terminals.remove(&ev.tty_ptr).map(|t| t.id).or(known);
                if id.is_some() {
                    self.open_dirty = true;
                }
                if let Some(viewers) = id.and_then(|id| self.observed.get_mut(&id)) {
                    viewers.release();
                }
                let unknown = self.ownerless.remove(&ev.tty_ptr);
                if let (Some(id), Some(o), false) = (id, self.owners.remove(&ev.tty_ptr), unknown)
                    && o.complete()
                {
                    let (uids, how) = o.uids();
                    if !Vec::is_empty(&uids) {
                        self.host.append(&v1::Frame {
                            time: Some(self.clock.time(ev.ts_ns)),
                            body: Some(Body::Owner(v1::Owner {
                                id: id.to_bytes().to_vec(),
                                uids,
                                how: how.into(),
                                proxy_pid: o.proxy.unwrap_or(0),
                                proxy_start: o.proxy_start,
                                boot_id: self.boot_id.clone(),
                            })),
                        })?;
                        w.frames += 1;
                    }
                } else {
                    self.owners.remove(&ev.tty_ptr);
                }
                Body::Release(v1::Release { tty })
            }
            _ => {
                w.skipped += 1;
                return Ok(());
            }
        };
        self.host.append(&v1::Frame {
            time: Some(self.clock.time(ev.ts_ns)),
            body: Some(body),
        })?;
        w.frames += 1;
        Ok(())
    }

    /// Record what a command was started with, in its launcher's run.
    pub fn args(
        &mut self,
        h: &ttx_bpf_event::ArgsHeader,
        area: &[u8],
        fresh: bool,
        w: &mut Written,
    ) -> io::Result<()> {
        if self.legacy_metadata || !self.record_commands {
            w.skipped += 1;
            return Ok(());
        }
        // The terminal its launcher is on, and the recording that terminal has, if any.
        let launcher = (h.parent_tty != 0).then(|| {
            let bound = self
                .terminals
                .get(&h.parent_tty)
                .map(|t| (t.index, t.id))
                .or_else(|| self.known.get(&h.parent_tty).map(|k| (k.index, k.id)));
            (
                v1::TtyRef {
                    tty_ptr: h.parent_tty,
                    index: bound.map_or(-1, |(index, _)| index),
                },
                bound.map(|(_, id)| id),
            )
        });
        let time = self.clock.time(h.ts_ns);
        w.frames += self.runs.args(time, h, area, fresh, launcher)?;
        Ok(())
    }

    /// What a recorded command wrote, or the end of it, as the kernel sent it. Returns,
    /// for output of a command followed, when it was written, the run it went to, and the
    /// command whose output it is (the writer may be a process it started).
    pub fn out(
        &mut self,
        h: &ttx_bpf_event::OutHeader,
        data: &[u8],
    ) -> Option<crate::piped::Output> {
        let piped = self.runs.piped.as_mut()?;
        let at = self.clock.time(h.ts_ns).unix_ns;
        // A held program wrote, or may, as this command: its files are not read back.
        if h.flags & ttx_bpf_event::OUT_HELD != 0 {
            piped.not_read_back(Some(h.cid));
            if h.flags & ttx_bpf_event::OUT_END == 0 {
                return None;
            }
        }
        if h.flags & ttx_bpf_event::OUT_END != 0 {
            piped.end(at, h.cid, h.slot, h.offset);
            return None;
        }
        piped.data(at, h.cid, h.slot, h.offset, data)
    }

    /// Processes the kernel holds to a terminal rule (`rule_tasks`: tgid and bits, from its
    /// pinned map), whose exec this daemon did not see (it started since, or the event was
    /// lost): a span opens for each on its terminal, by the pts /proc says it is on.
    pub fn reopen_spans(&mut self, rule_tasks: &[(u32, u32)], w: &mut Written) -> io::Result<()> {
        for &(tgid, bits) in rule_tasks {
            if bits & ttx_bpf_event::RULE_TERMINAL == 0
                || self.spans.contains_key(&tgid)
                || self.spans_by_index.contains_key(&tgid)
            {
                continue;
            }
            let Some(index) = pts_of(tgid) else {
                continue;
            };
            self.hold_index(tgid, index, w)?;
        }
        Ok(())
    }

    fn hold_index(&mut self, pid: u32, index: i32, w: &mut Written) -> io::Result<()> {
        self.spans_by_index.insert(pid, index);
        let candidates: Vec<_> = self
            .terminals
            .iter()
            .filter(|(_, terminal)| terminal.index < 0 || terminal.index == index)
            .map(|(&tty, terminal)| (tty, terminal.id))
            .collect();
        let time = self.clock.current();
        for (tty, id) in candidates {
            self.mark_span(tty, pid, true, time, w)?;
            self.tentative.insert((pid, tty), id);
        }
        Ok(())
    }

    /// End exclusions whose exit was missed at the lower level, and start
    /// those created meanwhile. Only a complete kernel snapshot can end one.
    pub fn resume_spans(&mut self, tasks: &[(u32, u32)], w: &mut Written) -> io::Result<()> {
        let held: HashSet<_> = tasks
            .iter()
            .filter(|(_, bits)| bits & ttx_bpf_event::RULE_TERMINAL != 0)
            .map(|&(pid, _)| pid)
            .collect();
        let gone: Vec<_> = self
            .spans
            .keys()
            .chain(self.spans_by_index.keys())
            .filter(|pid| !held.contains(*pid))
            .copied()
            .collect();
        for pid in gone {
            self.close_spans(pid, self.clock.current(), w)?;
        }
        self.reopen_spans(tasks, w)
    }

    /// Close only markers belonging to the same recording generation.
    fn close_spans(&mut self, pid: u32, time: v1::Time, w: &mut Written) -> io::Result<()> {
        if self.spans_by_index.remove(&pid).is_some() {
            self.close_candidates(pid, time, w)?;
        }
        if let Some((tty, Some(id))) = self.spans.remove(&pid)
            && self.terminals.get(&tty).is_some_and(|t| t.id == id)
        {
            self.mark_span(tty, pid, false, time, w)?;
        }
        Ok(())
    }

    fn close_candidates(&mut self, pid: u32, time: v1::Time, w: &mut Written) -> io::Result<()> {
        if !self.tentative.is_empty() {
            let candidates: Vec<_> = self
                .tentative
                .iter()
                .filter_map(|(&(p, tty), &id)| (p == pid).then_some((tty, id)))
                .collect();
            for (tty, id) in candidates {
                if self.terminals.get(&tty).is_some_and(|t| t.id == id) {
                    self.mark_span(tty, pid, false, time, w)?;
                }
                self.tentative.remove(&(pid, tty));
            }
        }
        Ok(())
    }

    /// A new recording may be the first sighting of a held terminal,
    /// or a replacement for its previous segment after an outage.
    fn open_spans(&mut self, tty: u64, time: v1::Time, w: &mut Written) -> io::Result<()> {
        if !self.spans_by_index.is_empty() {
            let terminal = &self.terminals[&tty];
            let id = terminal.id;
            let due: Vec<_> = self
                .spans_by_index
                .iter()
                .filter(|(_, index)| terminal.index < 0 || **index == terminal.index)
                .map(|(&pid, _)| pid)
                .collect();
            for pid in due {
                if self.tentative.get(&(pid, tty)) != Some(&id) {
                    self.mark_span(tty, pid, true, time, w)?;
                    self.tentative.insert((pid, tty), id);
                }
            }
        }
        if !self.spans.is_empty() {
            let held: Vec<_> = self
                .spans
                .iter()
                .filter(|(_, (bound, _))| *bound == tty)
                .map(|(&pid, _)| pid)
                .collect();
            for pid in held {
                self.open_bound(pid, tty, time, w)?;
            }
        }
        Ok(())
    }

    fn open_bound(
        &mut self,
        pid: u32,
        tty: u64,
        time: v1::Time,
        w: &mut Written,
    ) -> io::Result<()> {
        if let Some(id) = self.terminals.get(&tty).map(|t| t.id)
            && self.spans[&pid].1 != Some(id)
        {
            self.mark_span(tty, pid, true, time, w)?;
            self.spans.insert(pid, (tty, Some(id)));
        }
        Ok(())
    }

    /// Write where process `tgid`'s span opens or closes into the open recording of `tty`:
    /// a marker frame, which the indexer obeys, and a line of the recording's
    /// [`ttx_log::unsearchable`] note, which search obeys as well.
    fn mark_span(
        &mut self,
        tty: u64,
        tgid: u32,
        open: bool,
        time: v1::Time,
        w: &mut Written,
    ) -> io::Result<()> {
        use ttx_log::unsearchable;
        let Some(terminal) = self.terminals.get_mut(&tty) else {
            return Ok(());
        };
        let frame = v1::Frame {
            time: Some(time),
            body: Some(Body::Marker(v1::Marker {
                kind: if open {
                    unsearchable::MARK_OPEN
                } else {
                    unsearchable::MARK_CLOSE
                }
                .into(),
                tty: Some(v1::TtyRef {
                    tty_ptr: tty,
                    index: terminal.index,
                }),
                uid: 0,
                reason: tgid.to_string(),
                private: false,
            })),
        };
        injected()?;
        let mut at = None;
        terminal.segment.inner.append_with(
            Some(time.unix_ns / 1_000_000),
            &ttx_frame::encode(&frame),
            |segment, offset| {
                at = Some((segment, offset));
                Ok(())
            },
        )?;
        terminal.segment.last = Some(time);
        w.frames += 1;
        let dir = self.root.join("terminals").join(terminal.id.to_string());
        unsearchable::span(
            &dir,
            open,
            tgid,
            at.expect("an appended frame has a place"),
            time.unix_ns,
        )?;
        // A span's opening is synced at once (they are few); its close with the segment.
        if open {
            unsearchable::sync(&dir)
        } else {
            self.noted.insert(dir);
            Ok(())
        }
    }

    /// Record a tracking change on the host segment and, when it is open,
    /// on the terminal's own.
    pub fn marker(&mut self, m: &v1::Marker, w: &mut Written) -> io::Result<()> {
        let frame = v1::Frame {
            time: Some(self.clock.current()),
            body: Some(Body::Marker(m.clone())),
        };
        let ptr = m.tty.as_ref().map_or(0, |t| t.tty_ptr);
        if let Some(t) = self.terminals.get_mut(&ptr) {
            t.segment.append(&frame)?;
            w.frames += 1;
        }
        self.host.append(&frame)?;
        w.frames += 1;
        Ok(())
    }

    /// Called once per batch with how many byte events the kernel dropped
    /// since the last one. Which terminals lost them is unknowable, so every
    /// open terminal gets a gap frame dated from its own last frame, the
    /// host segment records the loss itself, and a terminal first seen in
    /// the next batch starts with the gap. A batch with no loss clears that.
    pub fn byte_drops(
        &mut self,
        dropped: u64,
        lost_output_bytes: Option<u64>,
        output_end: u64,
        w: &mut Written,
    ) -> io::Result<()> {
        if dropped == 0 && lost_output_bytes.is_none() {
            self.pending_gap = None;
            return Ok(());
        }
        self.cut_all_observed("kernel capture lost bytes");
        let now = self.clock.current();
        let gap = |last| {
            let mut frame = recovery_gap(now, last, dropped, "kernel capture loss");
            if let Some(Body::Gap(g)) = &mut frame.body {
                g.lost_output_bytes = lost_output_bytes;
            }
            frame
        };
        for terminal in self.terminals.values_mut() {
            let last = terminal.segment.last;
            terminal.segment.append(&gap(last))?;
            if lost_output_bytes.is_some() {
                // Do not publish the host watermark before this gap survives SIGKILL.
                terminal.segment.inner.flush()?;
            }
            w.frames += 1;
        }
        for known in self.known.values() {
            self.record_boundary(known.id, &gap(None))?;
            w.frames += 1;
        }
        let last = self.host.last;
        let mut host_gap = gap(last);
        if let Some(Body::Gap(g)) = &mut host_gap.body
            && lost_output_bytes.is_some()
        {
            g.kernel_byte_map = self.byte_map_id;
            g.kernel_output_total = output_end;
        }
        self.host.append(&host_gap)?;
        w.frames += 1;
        self.pending_gap = Some(gap(None));
        Ok(())
    }

    /// The meta ring lost events. One of them may have been a release, so
    /// every terminal ends here.
    pub fn meta_gap(&mut self, dropped: u64, through: u64, w: &mut Written) -> io::Result<()> {
        self.uncertain_bindings.clear();
        self.uncertain_bindings
            .extend(self.terminals.iter().map(|(&ptr, t)| (ptr, t.id)));
        self.uncertain_bindings
            .extend(self.known.iter().map(|(&ptr, t)| (ptr, t.id)));
        self.forget_all()?;
        // A lost exit may have been a command's or a launcher's.
        self.runs.interrupt();
        // A lost exec could have changed hands: whose they were is unknown.
        self.owners.clear();
        self.ownerless.clear();
        let last = self.host.last;
        let frame = recovery_gap(self.clock.time(through), last, dropped, META_GAP);
        self.host.append(&frame)?;
        w.frames += 1;
        Ok(())
    }

    /// Record a known loss before acknowledging a ring item whose lifetime
    /// cannot be associated safely. Its receipt never carries input or text.
    pub fn discard_uncertain_output(&mut self, tty_ptr: u64, len: usize) -> io::Result<()> {
        let terminal = self.uncertain_bindings.get(&tty_ptr).copied();
        if let Some(receipts) = self.receipts.as_mut() {
            receipts.record(
                terminal.unwrap_or(Id::from_u128(0)),
                Id::from_u128(0),
                0,
                len,
            )?;
        }
        self.discarded_output = self.discarded_output.saturating_add(len as u64);
        self.discard_terminals.extend(terminal);
        Ok(())
    }

    /// Flush buffered frames and indexes to disk, and close terminals idle
    /// past [`IDLE_CLOSE`].
    /// The recordings that may still be written, shared.
    pub fn open_ids(&self) -> std::sync::Arc<std::sync::Mutex<HashSet<Id>>> {
        std::sync::Arc::clone(&self.open_ids)
    }

    pub fn subscribe_observed(
        &mut self,
        id: Id,
        caller_tty: Option<u64>,
        untracked: Option<&ttx_bpf::Untracked>,
        drops: (u64, u64),
    ) -> Result<crate::observed::Subscription, Status> {
        if self.in_outage() {
            return Err(Status::unavailable("the store is not recording"));
        }
        let ptr = self
            .terminals
            .iter()
            .find_map(|(&ptr, terminal)| (terminal.id == id).then_some(ptr))
            .or_else(|| {
                self.known
                    .iter()
                    .find_map(|(&ptr, known)| (known.id == id).then_some(ptr))
            })
            .ok_or_else(|| Status::not_found("no active observed recording with that id"))?;
        if self.private.contains(&ptr) || untracked.is_some_and(|set| set.contains(ptr)) {
            return Err(Status::failed_precondition(
                "capture is paused for this terminal",
            ));
        }
        if caller_tty == Some(ptr) {
            return Err(Status::failed_precondition("attach from another terminal"));
        }
        self.observed.retain(|_, fanout| fanout.has_viewers());
        self.observed_drops = drops;
        Ok(self
            .observed
            .entry(id)
            .or_default()
            .subscribe(crate::monotonic_ns()))
    }

    pub fn cut_observed(&mut self, tty_ptr: u64) {
        let id = self
            .terminals
            .get(&tty_ptr)
            .map(|t| t.id)
            .or_else(|| self.known.get(&tty_ptr).map(|k| k.id));
        if let Some(viewers) = id.and_then(|id| self.observed.remove(&id)) {
            viewers.stop(Status::failed_precondition(
                "capture is paused for this terminal",
            ));
        }
    }

    pub fn cut_all_observed(&mut self, reason: &'static str) {
        for (_, viewers) in self.observed.drain() {
            viewers.stop(Status::data_loss(reason));
        }
    }

    pub fn observed_drop_cursor(&self) -> Option<(u64, u64)> {
        (!self.observed.is_empty()).then_some(self.observed_drops)
    }

    pub fn publish_observed(&mut self) {
        self.observed.retain(|_, fanout| fanout.publish());
    }

    /// Bring the shared set of writable recordings up to date.
    pub fn publish_open(&mut self) {
        if !self.open_dirty {
            return;
        }
        self.open_dirty = false;
        let mut guard = self
            .open_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
        guard.extend(
            self.terminals
                .values()
                .map(|t| t.id)
                .chain(self.known.values().map(|k| k.id)),
        );
    }

    /// Let readers see what has been captured, without waiting for the disk:
    /// the indexer follows the files, and durability is `sync`'s business.
    pub fn flush(&mut self) -> io::Result<()> {
        // A terminal's frames before the host frames that speak of them.
        for terminal in self.terminals.values_mut() {
            terminal.segment.inner.flush()?;
        }
        self.host.inner.flush()
    }

    pub fn sync(&mut self) -> io::Result<()> {
        self.host.sync()?;
        let mut failed = None;
        for dir in std::mem::take(&mut self.noted) {
            if let Err(e) = ttx_log::unsearchable::sync(&dir) {
                self.noted.insert(dir);
                failed.get_or_insert(e);
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }
        self.observed.retain(|_, fanout| fanout.has_viewers());
        // A recording deleted while open is not written to again: its tty's
        // next bytes start another.
        let dir = |id: Id| self.root.join("terminals").join(id.to_string());
        let gone: Vec<u64> = self
            .terminals
            .iter()
            .filter(|(_, t)| ttx_log::tombstone::is_tombstoned(&dir(t.id)))
            .map(|(p, _)| *p)
            .collect();
        for p in gone {
            if let Some(t) = self.terminals.remove(&p) {
                self.open_dirty = true;
                if let Some(viewers) = self.observed.remove(&t.id) {
                    viewers.stop(Status::not_found("the recording was deleted"));
                }
            }
            self.ownerless.insert(p);
        }
        let open_dirty = &mut self.open_dirty;
        self.known.retain(|_, k| {
            if !ttx_log::tombstone::is_tombstoned(&dir(k.id)) {
                return true;
            }
            *open_dirty = true;
            if let Some(viewers) = self.observed.remove(&k.id) {
                viewers.stop(Status::not_found("the recording was deleted"));
            }
            false
        });
        let now = Instant::now();
        let mut idle = Vec::new();
        for (ptr, terminal) in &mut self.terminals {
            terminal.segment.sync()?;
            // A close marker must go into this same recording even if
            // the held program has been quiet for the entire idle interval.
            if now.duration_since(terminal.last_seen) >= IDLE_CLOSE
                && !self.spans.values().any(|(_, id)| *id == Some(terminal.id))
                && !self.tentative.values().any(|id| *id == terminal.id)
            {
                idle.push(*ptr);
            }
        }
        for ptr in idle {
            if let Some(t) = self.terminals.remove(&ptr) {
                self.known.insert(
                    ptr,
                    Known {
                        id: t.id,
                        index: t.index,
                    },
                );
            }
        }
        let discarded = self.persist_discards()?;
        // An idle store writes nothing: a window advances only past receipts it holds, or
        // past a discard gap, which names it as reported.
        if let Some(receipts) = self.receipts.as_mut()
            && (discarded || !receipts.is_settled())
        {
            receipts.checkpoint()?;
        }
        // Terminal evidence and its replay checkpoint are durable before
        // flushing run metadata and pipe output.
        self.runs.sync()
    }

    /// Record the output discarded since the last sync as one gap naming the receipt window,
    /// if there was any: whether a gap was written.
    fn persist_discards(&mut self) -> io::Result<bool> {
        if self.discarded_output == 0 {
            return Ok(false);
        }
        let mut frame = recovery_gap(
            self.clock.current(),
            None,
            0,
            ttx_frame::OUTPUT_DISCARD_REASON,
        );
        let window = self.receipts.as_ref().map(|r| r.window().to_bytes());
        if let Some(Body::Gap(gap)) = &mut frame.body {
            gap.lost_output_bytes = Some(self.discarded_output);
            if let Some(window) = window {
                gap.crash_window = window.to_vec();
            }
        }
        for &id in &self.discard_terminals {
            let dir = self.root.join("terminals").join(id.to_string());
            if !window.is_some_and(|key| newest_has_crash_boundary(&dir, &key)) {
                self.record_boundary(id, &frame)?;
            }
        }
        self.host.append(&frame)?;
        self.host.sync()?;
        self.committed_discard = self.receipts.as_ref().map(Receipts::window);
        self.discarded_output = 0;
        self.discard_terminals.clear();
        Ok(true)
    }

    fn ensure_terminal(
        &mut self,
        h: &ByteHeader,
        time: &v1::Time,
        environment: Option<&str>,
        w: &mut Written,
    ) -> io::Result<()> {
        // A failed index read reports -1. It cannot prove that the
        // kernel object was replaced or invalidate a known pts number.
        let reused = h.tty_index >= 0
            && self
                .terminals
                .get(&h.tty_ptr)
                .is_some_and(|t| t.index != h.tty_index);
        if reused && let Some(old) = self.terminals.get_mut(&h.tty_ptr) {
            old.segment.sync()?;
            if let Some(viewers) = self.observed.remove(&old.id) {
                viewers.stop(Status::data_loss("the terminal was replaced"));
            }
            self.terminals.remove(&h.tty_ptr);
            self.open_dirty = true;
        }
        let seen = self.pass_began;
        match self.terminals.entry(h.tty_ptr) {
            Entry::Occupied(entry) => {
                let terminal = entry.into_mut();
                terminal.last_seen = seen;
                if !terminal.exclusions_pending {
                    return Ok(());
                }
            }
            Entry::Vacant(entry) => {
                let (id, index, resumed) = match self.known.get(&h.tty_ptr) {
                    Some(known) if h.tty_index < 0 || known.index == h.tty_index => {
                        w.terminals_resumed += 1;
                        (known.id, known.index, true)
                    }
                    Some(known) => {
                        if let Some(viewers) = self.observed.remove(&known.id) {
                            viewers.stop(Status::data_loss("the terminal was replaced"));
                        }
                        (Id::try_now()?, h.tty_index, false)
                    }
                    None => (Id::try_now()?, h.tty_index, false),
                };
                // Retention must see the id as writable before the directory appears.
                self.open_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(id);
                let mut segment = Segment::open(&self.root.join("terminals").join(id.to_string()))?;
                segment.inner.set_gate(self.journal.gate());
                self.host.append(&v1::Frame {
                    time: Some(*time),
                    body: Some(Body::Terminal(v1::Terminal {
                        id: id.to_bytes().to_vec(),
                        boot_id: self.boot_id.clone(),
                        tty: Some(v1::TtyRef {
                            tty_ptr: h.tty_ptr,
                            index,
                        }),
                        subtype: u32::from(h.subtype),
                        proxy_pid: 0,
                        proxy_start: 0,
                        origin: self.origin.clone(),
                    })),
                })?;
                w.frames += 1;
                w.terminals_seen += 1;
                // A new recording opens with the environment its shell started in, where a
                // reader finds it before anything the terminal says. Only there: the host's
                // own segments outlive a recording that is deleted.
                let environment = environment.filter(|kept| !resumed && !kept.is_empty());
                if let Some(environment) = environment {
                    segment.append(&v1::Frame {
                        time: Some(*time),
                        body: Some(Body::Marker(v1::Marker {
                            kind: ttx_api::ENVIRONMENT.into(),
                            reason: environment.to_owned(),
                            ..v1::Marker::default()
                        })),
                    })?;
                    w.frames += 1;
                }
                if !resumed && let Some(gap) = &self.pending_gap {
                    segment.append(gap)?;
                    w.frames += 1;
                }
                self.known.remove(&h.tty_ptr);
                self.fresh.push(h.tty_ptr);
                self.open_dirty = true;
                entry.insert(Terminal {
                    id,
                    index,
                    segment,
                    last_seen: Instant::now(),
                    state: None,
                    held: None,
                    withholding: false,
                    exclusions_pending: true,
                    environment_looks: if resumed || environment.is_some() {
                        0
                    } else {
                        ENVIRONMENT_LOOKS
                    },
                    // The next write may already be the shell's: a login's banner and its
                    // first prompt come a moment apart.
                    environment_due: Instant::now(),
                });
            }
        }
        self.open_spans(h.tty_ptr, *time, w)?;
        self.terminals
            .get_mut(&h.tty_ptr)
            .expect("terminal opened")
            .exclusions_pending = false;
        Ok(())
    }
}

/// Replay the host segments for the tty objects of this boot still bound to
/// a terminal id. A lost terminal frame costs a fresh id, but a lost release
/// would resume a wrong one, so anything unreadable voids the whole replay.
fn bindings(host: &Path, boot_id: &str) -> HashMap<u64, Known> {
    replay(host, boot_id, true, None, None)
        .unwrap_or_default()
        .bindings
}

/// Host gap reasons after which no binding holds: a release may be missing.
const META_GAP: &str = "process events lost";
const STORAGE_GAP: &str = "storage unavailable";
const UNCLEAN_GAP: &str = "unclean daemon stop (loss count unknown)";
const COUNTED_CRASH: &str = "unclean daemon stop (measured output loss)";

#[derive(Default)]
struct Replay {
    bindings: HashMap<u64, Known>,
    committed: bool,
    discard_committed: bool,
    kernel_output: u64,
}

fn newest_has_crash_boundary(dir: &Path, window: &[u8; 16]) -> bool {
    let path = fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .max();
    path.and_then(|path| ttx_log::Reader::open(&path).ok()).is_some_and(|mut frames| {
        frames.any(|bytes| bytes.ok().and_then(|bytes| ttx_frame::decode(&bytes).ok())
            .is_some_and(|frame| matches!(frame.body, Some(Body::Gap(g)) if g.crash_window == window)))
    })
}

/// Bump when the frames [`Replaying::frame`] reads change: a sidecar another version made
/// lacks what this one would look for, and is not used.
const BIND_VERSION: u32 = 1;

/// Whether a replay reads this frame. Of a host log these are few: nearly all of it is
/// processes starting and ending.
fn binds(frame: &v1::Frame) -> bool {
    matches!(
        frame.body,
        Some(Body::Terminal(_) | Body::Release(_) | Body::Gap(_))
    )
}

/// A finished host segment's frames a replay reads, from the sidecar a replay left beside
/// it, where that can be trusted: this version's, this segment's, made from it at the length
/// it has now, whole (every frame sound and as many as it says), each frame decoding with a time.
/// Anything else is no sidecar, and the segment is read.
fn bound_frames(segment: &Path) -> Option<Vec<v1::Frame>> {
    let mut reader = ttx_log::Reader::open(&segment.with_extension("bind")).ok()?;
    // Its own segment's: finished segments are nearly of one length, so the length alone
    // would take another's sidecar, put here by a copy or a restore.
    if Some(reader.stream()) != ttx_log::segment_id(segment) {
        return None;
    }
    let header = reader.next()?.ok()?;
    let (version, rest) = header.split_first_chunk::<4>()?;
    let (len, count) = rest.split_first_chunk::<8>()?;
    if u32::from_le_bytes(*version) != BIND_VERSION
        || u64::from_le_bytes(*len) != ttx_log::logical_len(segment).ok()?
    {
        return None;
    }
    let frames = reader
        .map(|payload| {
            ttx_frame::decode(&payload.ok()?)
                .ok()
                .filter(|frame| frame.time.is_some())
        })
        .collect::<Option<Vec<_>>>()?;
    (u64::from_le_bytes(count.try_into().ok()?) == frames.len() as u64).then_some(frames)
}

/// Leave the sidecar [`bound_frames`] reads beside a finished segment read to its end:
/// `kept` are the payloads of its frames a replay reads, in order. It is a copy of what the
/// segment says and is made again if lost, so nothing waits for the disk and no failure is
/// reported: a start must not fail, or slow, for want of it.
fn keep_bound_frames(segment: &Path, stream: Id, len: u64, kept: &[Vec<u8>]) {
    let Some(dir) = segment.parent() else {
        return;
    };
    let scratch = dir.join("bind.tmp");
    let _ = fs::remove_file(&scratch);
    let written = (|| {
        let mut sidecar = ttx_log::Writer::create(&scratch, stream)?;
        let mut header = BIND_VERSION.to_le_bytes().to_vec();
        header.extend_from_slice(&len.to_le_bytes());
        header.extend_from_slice(&(kept.len() as u64).to_le_bytes());
        sidecar.append(&header)?;
        for payload in kept {
            sidecar.append(payload)?;
        }
        sidecar.flush()?;
        fs::rename(&scratch, segment.with_extension("bind"))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&scratch);
    }
}

/// A replay as it reads: what it has found, and the bindings in the order to apply them.
struct Replaying<'a> {
    replay: Replay,
    /// (when, tty, bound or released); tty 0 with a release: all of them.
    events: Vec<(u64, u64, Option<Known>)>,
    complete: bool,
    boot_id: &'a str,
    window: Option<&'a [u8; 16]>,
    map_id: Option<u32>,
}

impl Replaying<'_> {
    /// Take in one frame; none where it lacks what every frame of the daemon's has, which
    /// ends the replay with no answer.
    fn frame(&mut self, frame: v1::Frame) -> Option<()> {
        let (window, map_id) = (self.window, self.map_id);
        let at = frame.time?.mono_ns;
        if let Some(Body::Gap(gap)) = &frame.body
            && map_id == Some(gap.kernel_byte_map)
        {
            self.replay.kernel_output = self.replay.kernel_output.max(gap.kernel_output_total);
        }
        match frame.body {
            Some(Body::Terminal(t)) if t.boot_id == self.boot_id => {
                let tty = t.tty?;
                let bound = Known {
                    id: Id::from_bytes(<[u8; 16]>::try_from(t.id.as_slice()).ok()?),
                    index: tty.index,
                };
                self.events.push((at, tty.tty_ptr, Some(bound)));
            }
            Some(Body::Release(release)) => {
                self.events.push((at, release.tty?.tty_ptr, None));
            }
            // A pinned event read after this marker can predate the marker.
            Some(Body::Gap(g))
                if matches!(g.reason.as_str(), UNCLEAN_GAP | COUNTED_CRASH | STORAGE_GAP) =>
            {
                self.replay.committed |= window.is_some_and(|window| g.crash_window == window);
                self.events.clear();
                self.complete = true;
            }
            Some(Body::Gap(g)) if g.reason == META_GAP => {
                self.events.push((at, 0, None));
            }
            Some(Body::Gap(g)) if g.reason == ttx_frame::OUTPUT_DISCARD_REASON => {
                self.replay.discard_committed |=
                    window.is_some_and(|window| g.crash_window == window);
            }
            _ => {}
        }
        Some(())
    }
}

fn replay(
    host: &Path,
    boot_id: &str,
    require_complete: bool,
    window: Option<&[u8; 16]>,
    map_id: Option<u32>,
) -> Option<Replay> {
    let Ok(entries) = fs::read_dir(host) else {
        return Some(Replay::default());
    };
    let mut segments = Vec::new();
    for entry in entries {
        let path = entry.ok()?.path();
        if path.extension().is_some_and(|e| e == "seg") {
            segments.push(path);
        }
    }
    // Read the physical stream in order to find the last crash boundary.
    // Within that run, events are ordered by their kernel stamps.
    segments.sort();
    let mut state = Replaying {
        replay: Replay::default(),
        events: Vec::new(),
        complete: true,
        boot_id,
        window,
        map_id,
    };
    // Every segment but the newest is finished: none is written again once the next is
    // made. Nearly all a host log holds a replay passes over, so what it reads of a
    // finished segment is kept beside it, and a later start reads that and not the segment.
    let newest = segments.len().saturating_sub(1);
    for (n, path) in segments.iter().enumerate() {
        if n != newest
            && let Some(frames) = bound_frames(path)
        {
            for frame in frames {
                state.frame(frame)?;
            }
            continue;
        }
        let Ok(mut reader) = ttx_log::Reader::open(path) else {
            state.complete = false;
            continue;
        };
        let (mut kept, mut whole) = (Vec::new(), true);
        for payload in reader.by_ref() {
            let Some((frame, payload)) = payload
                .ok()
                .and_then(|p| Some((ttx_frame::decode(&p).ok()?, p)))
            else {
                state.complete = false;
                whole = false;
                break;
            };
            if binds(&frame) {
                kept.push(payload);
            }
            state.frame(frame)?;
        }
        if n != newest
            && whole
            && ttx_log::logical_len(path).is_ok_and(|len| len == reader.offset())
        {
            keep_bound_frames(path, reader.stream(), reader.offset(), &kept);
        }
    }
    let Replaying {
        mut replay,
        mut events,
        complete,
        ..
    } = state;
    if require_complete && !complete {
        return None;
    }
    events.sort_by_key(|e| e.0);
    for (_, ptr, bound) in events {
        match bound {
            Some(bound) => {
                replay.bindings.insert(ptr, bound);
            }
            None if ptr == 0 => replay.bindings.clear(),
            None => {
                replay.bindings.remove(&ptr);
            }
        }
    }
    Some(replay)
}

/// What is kept of a master-side write: never the bytes. In canonical mode
/// with echo off a password is being read, and the frame is a bare marker.
fn input(h: &ByteHeader, data: &[u8], writer: Option<v1::Writer>, withheld: bool) -> v1::Input {
    let (len, enters) = if withheld {
        (0, 0)
    } else {
        let enters = data.iter().filter(|&&b| b == b'\r' || b == b'\n').count();
        (h.len, u32::try_from(enters).unwrap_or(u32::MAX))
    };
    v1::Input {
        writer,
        seq: if withheld { 0 } else { u32::from(h.seq) },
        total: if withheld { 0 } else { h.total },
        len,
        enters,
        withheld,
        ..v1::Input::default()
    }
}

/// Construct a timed break in the evidence with the available loss count.
fn recovery_gap(now: v1::Time, last: Option<v1::Time>, dropped: u64, reason: &str) -> v1::Frame {
    v1::Frame {
        time: Some(now),
        body: Some(Body::Gap(v1::Gap {
            dropped,
            last,
            reason: reason.into(),
            ..Default::default()
        })),
    }
}

fn event_process(ev: &MetaEvent) -> v1::Process {
    v1::Process {
        pid: ev.pid,
        tgid: ev.tgid,
        ppid: ev.ppid,
        pgid: ev.pgid,
        sid: ev.sid,
        comm: comm(&ev.comm),
    }
}

fn comm(raw: &[u8; 16]) -> String {
    let mut name = String::new();
    set_comm(&mut name, raw);
    name
}

/// [`comm`], into `name`: its room is kept.
fn set_comm(name: &mut String, raw: &[u8; 16]) {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
    name.clear();
    name.push_str(&String::from_utf8_lossy(&raw[..end]));
}

/// The pts process `tgid` has as its terminal, from `/proc/<tgid>/stat` (pty slaves are
/// majors 136 to 143).
fn pts_of(tgid: u32) -> Option<i32> {
    let stat = fs::read_to_string(format!("/proc/{tgid}/stat")).ok()?;
    // After the name, which may hold anything: state, ppid, pgrp, session, tty_nr.
    let tty: u32 = stat
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(4)?
        .parse()
        .ok()?;
    let major = (tty >> 8) & 0xfff;
    let minor = (tty & 0xff) | ((tty >> 12) & 0xfff00);
    (136..=143)
        .contains(&major)
        .then(|| i32::try_from((major - 136) * 256 + minor).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_bpf_event::{EVENT_VERSION, KIND_EXEC};
    use ttx_log::{Index, Reader};

    fn header(tty_ptr: u64, index: i32, subtype: u16, ts_ns: u64, len: u32) -> ByteHeader {
        ByteHeader {
            version: EVENT_VERSION,
            pid: 10,
            tgid: 10,
            fd: 1,
            ts_ns,
            tty_ptr,
            tty_index: index,
            subtype,
            seq: 0,
            len,
            total: len,
            lflag: ECHO | ICANON,
            rows: 24,
            cols: 80,
            comm: *b"cat\0\0\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    fn exec(pid: u32, tty_ptr: u64, index: i32) -> MetaEvent {
        MetaEvent {
            kind: ttx_bpf_event::KIND_EXEC,
            pid,
            tgid: pid,
            ..release(tty_ptr, index)
        }
    }

    fn release(tty_ptr: u64, index: i32) -> MetaEvent {
        MetaEvent {
            version: EVENT_VERSION,
            kind: ttx_bpf_event::KIND_RELEASE,
            ts_ns: 2,
            pid: 1,
            tgid: 1,
            ppid: 0,
            pgid: 1,
            sid: 1,
            tty_index: index,
            target_pgrp: -1,
            exit_code: 0,
            ret: 0,
            tty_ptr,
            comm: *b"fish\0\0\0\0\0\0\0\0\0\0\0\0",
            uid: 0,
            gid: 0,
        }
    }

    #[test]
    fn a_new_recording_opens_with_its_shells_environment_and_the_host_log_holds_none() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).unwrap();
        let mut written = Written::default();
        assert!(store.opens(10));
        let env = Some("EDITOR=nvim\nPATH=/usr/bin");
        let id = store
            .bytes_from(
                &header(10, 1, PTY_TYPE_SLAVE, 1, 1),
                b"$ ",
                env,
                &mut written,
            )
            .unwrap()
            .unwrap();
        assert!(!store.opens(10));
        // Given again for a terminal already recording, it is not written again, and
        // the next terminal at that address, given none, gets none of this one's.
        store
            .bytes_from(
                &header(10, 1, PTY_TYPE_SLAVE, 2, 1),
                b"ls",
                Some("LATER=1"),
                &mut written,
            )
            .unwrap();
        assert!(!store.wants_environment(10));
        let next = store
            .bytes(&header(10, 2, PTY_TYPE_SLAVE, 3, 1), b"$ ", &mut written)
            .unwrap()
            .unwrap();
        assert_ne!(next, id);
        // Begun without one, it is looked for again after a moment, and recorded once when found.
        let late = header(11, 3, PTY_TYPE_SLAVE, 4, 1);
        let later = store.bytes(&late, b"login", &mut written).unwrap().unwrap();
        assert!(store.wants_environment(11));
        store.environment(&late, None, &mut written).unwrap();
        assert!(!store.wants_environment(11));
        store
            .environment(&late, Some("SHELL=/bin/fish"), &mut written)
            .unwrap();
        store
            .environment(&late, Some("AGAIN=1"), &mut written)
            .unwrap();
        assert!(!store.wants_environment(11));
        store.sync().unwrap();
        let marked = |frames: Vec<v1::Frame>| -> Vec<(usize, String)> {
            frames
                .into_iter()
                .enumerate()
                .filter_map(|(at, frame)| match frame.body {
                    Some(Body::Marker(m)) if m.kind == ttx_api::ENVIRONMENT => Some((at, m.reason)),
                    _ => None,
                })
                .collect()
        };
        let found = marked(frames(
            &root.path().join("terminals").join(later.to_string()),
        ));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, "SHELL=/bin/fish");
        let terminal = frames(&root.path().join("terminals").join(id.to_string()));
        let first_output = terminal
            .iter()
            .position(|frame| matches!(frame.body, Some(Body::Output(_))))
            .unwrap();
        let kept = marked(terminal);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].1, "EDITOR=nvim\nPATH=/usr/bin");
        assert!(kept[0].0 < first_output);
        assert!(
            marked(frames(
                &root.path().join("terminals").join(next.to_string())
            ))
            .is_empty()
        );
        let host = frames(&root.path().join("host").join("boot"));
        assert!(marked(host).is_empty());
    }

    #[test]
    fn typed_keys_are_recorded_with_their_sender_only_where_capture_is_on() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).unwrap();
        let mut written = Written::default();
        let id = store
            .bytes(&header(10, 1, PTY_TYPE_SLAVE, 1, 1), b"$ ", &mut written)
            .unwrap()
            .unwrap();

        // Another terminal's id, a private terminal and a failing store type nothing.
        let other = Id::now();
        assert!(
            store
                .may_type(10, other, None, &mut written)
                .unwrap()
                .is_err()
        );
        assert!(store.may_type(99, id, None, &mut written).unwrap().is_err());
        store.set_private(10, true);
        assert!(store.may_type(10, id, None, &mut written).unwrap().is_err());
        store.set_private(10, false);
        store.enter_outage();
        assert!(store.may_type(10, id, None, &mut written).unwrap().is_err());
        assert!(
            store
                .typed(99, b"x", "root pid 7 (ttx)", store.time(1), &mut written)
                .is_err()
        );
    }

    #[test]
    fn typed_keys_reopen_a_quiet_terminals_own_recording() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).unwrap();
        let mut written = Written::default();
        let id = store
            .bytes(&header(10, 1, PTY_TYPE_SLAVE, 1, 1), b"$ ", &mut written)
            .unwrap()
            .unwrap();
        let dir = root.path().join("terminals").join(id.to_string());
        // A restart leaves the terminal known but its recording closed, as a quiet spell does.
        store.sync().unwrap();
        drop(store);
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).unwrap();
        let time = store
            .may_type(10, id, None, &mut written)
            .unwrap()
            .expect("may type");
        let before = written.frames;
        store
            .typed(10, b"make\r", "root pid 7 (ttx)", time, &mut written)
            .unwrap();
        assert_eq!(written.frames, before + 1);
        let typed: Vec<_> = frames(&dir)
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Input(input)) => Some(input),
                _ => None,
            })
            .collect();
        let [input] = typed.as_slice() else {
            panic!("one input frame, not {typed:?}");
        };
        assert_eq!(input.source, i32::from(v1::Source::Api));
        assert_eq!(input.admitted, b"make\r");
        assert_eq!(input.principal, "root pid 7 (ttx)");
        assert_eq!(
            (input.len, input.total, input.enters, input.raw),
            (5, 5, 1, true)
        );
        let writer = input.writer.as_ref().expect("writer identity");
        let daemon = std::process::id();
        assert_eq!((writer.pid, writer.tgid, writer.fd), (daemon, daemon, 0));
        assert_eq!(writer.comm, "ttxd");
        // The same recording, not a new one for the same terminal.
        assert_eq!(
            std::fs::read_dir(root.path().join("terminals"))
                .unwrap()
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn observed_stream_follows_only_its_recordings_output() {
        let root = tempfile::tempdir().unwrap();
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).unwrap();
        let mut written = Written::default();
        let id = store
            .bytes(&header(10, 1, PTY_TYPE_SLAVE, 1, 1), b"a", &mut written)
            .unwrap()
            .unwrap();
        assert_eq!(store.observed_drop_cursor(), None);
        let mut viewer = store.subscribe_observed(id, None, None, (4, 11)).unwrap();
        assert_eq!(store.observed_drop_cursor(), Some((4, 11)));
        let at = crate::monotonic_ns();
        for (ptr, index, subtype, byte) in [
            (10, 1, PTY_TYPE_MASTER, b"b"),
            (20, 2, PTY_TYPE_SLAVE, b"c"),
            (10, 1, PTY_TYPE_SLAVE, b"d"),
        ] {
            store
                .bytes(&header(ptr, index, subtype, at, 1), byte, &mut written)
                .unwrap();
        }
        store.publish_observed();
        let next = tokio::time::timeout(Duration::from_secs(2), viewer.next())
            .await
            .expect("staged output was published");
        assert_eq!(next.unwrap().unwrap().data, b"d");
        store
            .bytes(&header(10, 3, PTY_TYPE_SLAVE, at, 1), b"e", &mut written)
            .unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), viewer.next())
            .await
            .expect("replacement closed the viewer");
        assert_eq!(closed.unwrap_err().code(), tonic::Code::DataLoss);
        assert_eq!(store.observed_drop_cursor(), None);
    }

    #[tokio::test]
    async fn privacy_and_reported_loss_close_existing_viewers() {
        let root = tempfile::tempdir().expect("store");
        let open = || Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut store = open();
        let mut written = Written::default();
        let id = store
            .bytes(&header(10, 1, PTY_TYPE_SLAVE, 1, 1), b"a", &mut written)
            .expect("output")
            .expect("id");
        store.sync().expect("sync");
        drop(store);

        let mut store = open();
        let mut viewer = store
            .subscribe_observed(id, None, None, (0, 0))
            .expect("watch a resumable recording");
        store.set_private(10, true);
        let closed = tokio::time::timeout(Duration::from_secs(2), viewer.next())
            .await
            .expect("privacy closed the viewer");
        assert_eq!(closed.unwrap_err().code(), tonic::Code::FailedPrecondition);
        let rejected = store.subscribe_observed(id, None, None, (0, 0));
        assert_eq!(
            rejected.err().expect("private recording").code(),
            tonic::Code::FailedPrecondition
        );

        store.set_private(10, false);
        let mut viewer = store
            .subscribe_observed(id, None, None, (0, 0))
            .expect("watch after resuming");
        store.byte_drops(1, None, 0, &mut written).expect("loss");
        let closed = tokio::time::timeout(Duration::from_secs(2), viewer.next())
            .await
            .expect("loss closed the viewer");
        assert_eq!(closed.unwrap_err().code(), tonic::Code::DataLoss);
    }

    /// A directory's frames without the state frames, which every terminal
    /// segment opens with.
    fn frames(dir: &Path) -> Vec<v1::Frame> {
        let mut all = all_frames(dir);
        all.retain(|f| !matches!(f.body, Some(Body::State(_))));
        all
    }

    fn all_frames(dir: &Path) -> Vec<v1::Frame> {
        let mut segs: Vec<_> = fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .collect();
        segs.sort();
        segs.iter()
            .flat_map(|p| Reader::open(p).expect("open segment"))
            .map(|payload| ttx_frame::decode(&payload.expect("frame")).expect("decode"))
            .collect()
    }

    fn terminal_dirs(root: &Path) -> Vec<PathBuf> {
        let mut dirs: Vec<_> = fs::read_dir(root.join("terminals"))
            .expect("terminals dir")
            .map(|e| e.expect("entry").path())
            .collect();
        dirs.sort();
        dirs
    }

    #[test]
    fn output_and_input_land_in_the_terminals_segment_and_the_host_sees_it_once() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 100, 5), b"hello", &mut w)
            .expect("output");
        let mut input = header(0xabc, 3, PTY_TYPE_MASTER, 200, 1);
        input.seq = 1;
        input.total = 4_097;
        store.bytes(&input, b"\r", &mut w).expect("input");
        store.flush().expect("make frames visible before syncing");

        let dirs = terminal_dirs(root.path());
        assert_eq!(dirs.len(), 1);
        let got = frames(&dirs[0]);
        assert_eq!(got.len(), 2);
        assert!(matches!(&got[0].body, Some(Body::Output(o)) if o.data == b"hello"));
        let Some(Body::Input(input)) = &got[1].body else {
            panic!("input frame");
        };
        assert_eq!(
            (input.len, input.enters, input.seq, input.total),
            (1, 1, 1, 4_097)
        );
        let writer = input.writer.as_ref().expect("pty writer");
        assert_eq!((writer.pid, writer.tgid, writer.fd), (10, 10, 1));
        assert_eq!(writer.comm, "cat");
        assert_eq!(got[0].time.as_ref().map(|t| t.mono_ns), Some(100));

        let host = frames(&root.path().join("host").join("boot"));
        assert_eq!(host.len(), 1);
        assert!(matches!(&host[0].body, Some(Body::Terminal(t)) if t.boot_id == "boot"));
        assert_eq!(
            w,
            Written {
                frames: 4,
                terminals_seen: 1,
                terminals_resumed: 0,
                skipped: 0,
                byte_items: 0,
            }
        );
        store.sync().expect("sync");
    }

    #[test]
    fn what_held_a_terminal_is_recorded_once_and_a_whole_walk_is_not_given_up_for_a_part() {
        let root = tempfile::tempdir().expect("store");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let h = header(0xabc, 3, PTY_TYPE_MASTER, 1, 1);
        let held = |by: &[&str], whole| v1::Held {
            by: by.iter().map(|&name| name.to_owned()).collect(),
            whole,
        };
        store.bytes(&h, b"a", &mut w).expect("input");
        for (by, whole) in [
            (&["script"][..], false),
            (&["script"], false),
            (&["script", "kitty"], true),
            (&["script"], false),
            (&["script", "kitty"], true),
        ] {
            store.held(&h, held(by, whole), &mut w).expect("held");
        }
        // A terminal with no recording open is nothing to write on.
        let other = header(0xdef, 4, PTY_TYPE_MASTER, 1, 1);
        store
            .held(&other, held(&["kitty"], true), &mut w)
            .expect("no recording");
        store.sync().expect("sync");

        let got: Vec<_> = all_frames(&terminal_dirs(root.path())[0])
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Held(held)) => Some((held.by.join(" < "), held.whole)),
                _ => None,
            })
            .collect();
        assert_eq!(
            got,
            [("script".into(), false), ("script < kitty".into(), true)]
        );
    }

    #[test]
    fn a_segment_opens_with_the_tty_state_and_records_each_change_once() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let mut h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        store.bytes(&h, b"a", &mut w).expect("first");
        store.bytes(&h, b"b", &mut w).expect("same state");
        (h.rows, h.cols) = (50, 132);
        store.bytes(&h, b"c", &mut w).expect("resized");
        store.sync().expect("sync");

        let got = all_frames(&terminal_dirs(root.path())[0]);
        let kinds: Vec<_> = got.iter().map(ttx_frame::kind).collect();
        assert_eq!(kinds, ["state", "output", "output", "state", "output"]);
        assert!(matches!(&got[0].body, Some(Body::State(s)) if (s.rows, s.cols) == (24, 80)));
        assert!(matches!(&got[3].body, Some(Body::State(s)) if (s.rows, s.cols) == (50, 132)));
    }

    #[test]
    fn the_shared_open_set_includes_resumable_recordings_until_release() {
        let root = tempfile::tempdir().expect("store");
        let open = || Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut store = open();
        let mut written = Written::default();
        let id = store
            .bytes(&header(1, 1, PTY_TYPE_SLAVE, 1, 1), b"a", &mut written)
            .expect("record")
            .expect("id");
        assert_eq!(store.take_fresh(), [1]);
        assert!(store.take_fresh().is_empty());
        store.sync().expect("sync");
        drop(store);

        let mut store = open();
        let shared = store.open_ids();
        store.publish_open();
        assert_eq!(*shared.lock().expect("open IDs"), HashSet::from([id]));
        store.meta(&release(1, 1), &mut written).expect("release");
        store.publish_open();
        assert!(shared.lock().expect("open IDs").is_empty());
    }

    #[test]
    fn input_at_a_no_echo_canonical_prompt_is_withheld() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let mut h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        h.lflag = ICANON;
        store.bytes(&h, b"?", &mut w).expect("password prompt");
        h.subtype = PTY_TYPE_MASTER;
        h.seq = 3;
        h.len = 7;
        h.total = 7;
        for (index, key) in [b"s", b"e", b"c", b"\r"].into_iter().enumerate() {
            if index == 1 {
                let mut output = h;
                output.subtype = PTY_TYPE_SLAVE;
                output.len = 1;
                output.total = 1;
                store.bytes(&output, b"!", &mut w).expect("output");
            }
            if index == 2 {
                h.cols = 100;
            }
            store.bytes(&h, key, &mut w).expect("password");
        }
        // A line editor also runs without echo, but not in canonical mode.
        h.lflag = 0;
        h.len = 3;
        h.total = 3;
        store.bytes(&h, b"ls\r", &mut w).expect("readline");
        h.lflag = ICANON | ECHO;
        store.bytes(&h, b"cd\n", &mut w).expect("echo on");
        h.lflag = ICANON;
        store.bytes(&h, b"123", &mut w).expect("next password");
        store.sync().expect("sync");

        let terminals = terminal_dirs(root.path());
        let got = frames(&terminals[0]);
        assert_eq!(got.len(), 6, "one marker per password");
        assert!(matches!(&got[0].body, Some(Body::Output(o)) if o.data == b"?"));
        assert!(matches!(&got[2].body, Some(Body::Output(o)) if o.data == b"!"));
        for i in [1, 5] {
            assert!(
                matches!(&got[i].body, Some(Body::Input(password)) if password.withheld
                && (password.len, password.enters, password.total, password.seq) == (0, 0, 0, 0)
                && password.admitted.is_empty())
            );
        }
        for frame in &got[3..5] {
            assert!(matches!(&frame.body, Some(Body::Input(i))
                if !i.withheld && i.len == 3 && i.enters == 1));
        }
        let states: Vec<_> = all_frames(&terminals[0])
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::State(state)) => Some((state.lflag, state.cols)),
                _ => None,
            })
            .collect();
        assert_eq!(
            states,
            [
                (ICANON, 80),
                (ICANON, 100),
                (0, 100),
                (ICANON | ECHO, 100),
                (ICANON, 100),
            ]
        );
    }

    /// A ring of `size` data bytes in a file, laid out as the kernel maps it (consumer page,
    /// producer page, data), holding `records` (position, length) back to back.
    fn fake_ring(records: &[(u64, u32)]) -> (std::fs::File, u64) {
        use std::os::unix::fs::FileExt;
        // SAFETY: sysconf only queries the page size.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let ring = tempfile::tempfile().expect("ring");
        ring.set_len(4 * page).expect("ring pages");
        let mut end = 0;
        for &(at, len) in records {
            ring.write_all_at(&len.to_ne_bytes(), 2 * page + at)
                .expect("record");
            end = at + (8 + u64::from(len)).next_multiple_of(8);
        }
        ring.write_all_at(&(end as usize).to_ne_bytes(), page)
            .expect("producer");
        (ring, page)
    }

    fn consumer_of(ring: &std::fs::File) -> usize {
        use std::os::unix::fs::FileExt;
        let mut word = [0; 8];
        ring.read_exact_at(&mut word, 0).expect("consumer");
        usize::from_ne_bytes(word)
    }

    #[test]
    fn a_pass_settles_its_receipts_before_the_ring_is_acknowledged() {
        use std::os::fd::AsRawFd;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let (ring_file, page) = fake_ring(&[(0, 3)]);
        let cursor = receipts::Cursor::map(ring_file.as_raw_fd()).expect("cursor");
        let path = root.path().join("receipts");
        let receipts = Receipts::start(&path, 7, cursor, 0, store.journal()).expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let mut ring = store
            .take_byte_ring(ring_file.as_raw_fd(), page as u32, 7)
            .expect("ring");
        let (pos, len) = ring.next().expect("item");
        store.at_ring(pos);
        store
            .bytes(
                &header(0xabc, 3, PTY_TYPE_SLAVE, 1, 3),
                b"abc",
                &mut Written::default(),
            )
            .expect("output");
        ring.consume(pos, len);
        let empty = fs::metadata(&path).expect("receipts").len();
        assert_eq!(consumer_of(&ring_file), 0);
        store.settle(&mut ring).expect("settle");
        assert_eq!(fs::metadata(&path).expect("receipts").len(), empty + 60);
        assert_eq!(
            consumer_of(&ring_file),
            16,
            "acknowledged once its receipt is written"
        );
    }

    #[test]
    fn a_restarts_duplicates_are_passed_over_only_on_their_own_ring() {
        use std::os::fd::AsRawFd;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        // A crash left the item at 0 written, and its receipt, but not acknowledged.
        let (ring_file, page) = fake_ring(&[(0, 3), (16, 4)]);
        let path = root.path().join("receipts");
        let mut first = Receipts::start(
            &path,
            7,
            receipts::Cursor::map(ring_file.as_raw_fd()).expect("cursor"),
            0,
            store.journal(),
        )
        .expect("receipts");
        first.at(0);
        store.set_receipts(first, 7).expect("receipts");
        store
            .bytes(
                &header(0xabc, 3, PTY_TYPE_SLAVE, 1, 3),
                b"abc",
                &mut Written::default(),
            )
            .expect("output");
        // Written to its file, its receipt first; a sync would end the window.
        store.flush().expect("written");
        let mut loss = receipts::recover(&path, root.path(), 7, 0).expect("recover");
        assert_eq!(loss.duplicates.len(), 1);
        store.replay(&mut loss);
        let mut other = store
            .take_byte_ring(ring_file.as_raw_fd(), page as u32, 8)
            .expect("another ring");
        assert_eq!(
            other.next().map(|(pos, _)| pos),
            Some(0),
            "not this ring's to skip"
        );
        drop(other);
        let mut ring = store
            .take_byte_ring(ring_file.as_raw_fd(), page as u32, 7)
            .expect("its ring");
        assert_eq!(ring.next().map(|(pos, _)| pos), Some(16));
    }

    #[test]
    fn each_output_frame_carries_only_its_own_writer_and_bytes() {
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let mut w = Written::default();
        let first = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 11);
        store.bytes(&first, b"long output", &mut w).expect("first");
        let mut second = header(0xabc, 3, PTY_TYPE_SLAVE, 2, 2);
        (second.pid, second.fd, second.seq) = (11, 2, 1);
        second.comm = *b"sh\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
        store.bytes(&second, b"ok", &mut w).expect("second");
        store.sync().expect("sync");
        let outputs: Vec<_> = all_frames(&terminal_dirs(root.path())[0])
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Output(output)) => Some(output),
                _ => None,
            })
            .collect();
        let seen: Vec<_> = outputs
            .iter()
            .map(|o| {
                let writer = o.writer.as_ref().expect("writer");
                (
                    o.data.as_slice(),
                    writer.comm.as_str(),
                    writer.pid,
                    writer.fd,
                    o.seq,
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (&b"long output"[..], "cat", 10, 1, 0),
                (&b"ok"[..], "sh", 11, 2, 1)
            ]
        );
    }

    #[test]
    fn an_output_frame_reaches_its_file_only_after_its_receipt() {
        use std::os::fd::AsRawFd;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::Cursor::map(cursor_file.as_raw_fd()).expect("mapped cursor");
        let path = root.path().join("receipts");
        let receipts = Receipts::start(&path, 7, cursor, 0, store.journal()).expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let receipts_len = || fs::metadata(&path).expect("receipts").len();
        let empty = receipts_len();
        let mut w = Written::default();
        for (pos, ts) in [(0, 1), (16, 2)] {
            store.at_ring(pos);
            store
                .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, ts, 1), b"a", &mut w)
                .expect("output");
        }
        assert_eq!(
            receipts_len(),
            empty,
            "queued while the frames are buffered"
        );
        let recording = terminal_dirs(root.path()).remove(0);
        let segment_len = || {
            fs::read_dir(&recording)
                .expect("recording")
                .map(|e| e.expect("entry").path())
                .filter(|p| p.extension().is_some_and(|ext| ext == "seg"))
                .map(|p| fs::metadata(p).expect("segment").len())
                .sum::<u64>()
        };
        assert_eq!(segment_len(), 0, "nothing of the segment written yet");
        store.flush().expect("flush");
        assert!(segment_len() > 0);
        assert_eq!(
            receipts_len(),
            empty + 2 * 60,
            "both receipts, before their frames"
        );
    }

    #[test]
    fn only_output_gets_a_receipt_and_its_seek_key_is_in_milliseconds() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;

        let root = tempfile::tempdir().expect("store");
        let mut store = Store::open(
            root.path(),
            "boot".into(),
            Clock {
                offset_ns: 0,
                sampled: 0,
                previous: None,
            },
        )
        .expect("open");
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::Cursor::map(cursor_file.as_raw_fd()).expect("mapped cursor");
        let receipts =
            Receipts::start(&root.path().join("receipts"), 7, cursor, 0, store.journal())
                .expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let mut written = Written::default();
        let at = 2_300_123_456;
        assert_eq!(store.time(at).unix_ns, at);
        store
            .bytes(
                &header(1, 1, PTY_TYPE_MASTER, 1_000_000_000, 1),
                b"x",
                &mut written,
            )
            .expect("input");
        assert!(!store.output_has_receipt());

        // One synthetic frame spans the distance between seek checkpoints.
        let large = vec![b'a'; 1 << 20];
        let first = header(1, 1, PTY_TYPE_SLAVE, 1_500_000_000, 1 << 20);
        store
            .bytes(&first, &large, &mut written)
            .expect("large output");
        assert!(store.output_has_receipt());
        cursor_file
            .write_all_at(&8usize.to_ne_bytes(), 0)
            .expect("advance the consumer cursor");
        store.at_ring(8);
        assert!(!store.output_has_receipt());
        store
            .bytes(&header(1, 1, PTY_TYPE_SLAVE, at, 1), b"b", &mut written)
            .expect("output at the next checkpoint");
        assert!(store.output_has_receipt());
        store.sync().expect("sync");

        let recording = terminal_dirs(root.path()).remove(0);
        let index = fs::read_dir(&recording)
            .expect("recording directory")
            .map(|entry| entry.expect("entry").path())
            .find(|path| path.extension().is_some_and(|ext| ext == "idx"))
            .expect("seek index");
        let segment = index.with_extension("seg");
        let index = Index::open(&index).expect("index");
        let checkpoint = index.seek_offset(2_300);
        assert!(checkpoint > index.seek_offset(2_299));
        let frame = Reader::open_at(&segment, checkpoint)
            .expect("seek")
            .next()
            .expect("frame")
            .expect("valid payload");
        assert!(matches!(ttx_frame::decode(&frame).expect("decode").body,
            Some(Body::Output(output)) if output.data == b"b"));
    }

    #[test]
    fn a_rotated_segment_opens_with_the_state_again() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        store.bytes(&h, b"a", &mut w).expect("first");
        store
            .terminals
            .get_mut(&0xabc)
            .expect("open terminal")
            .segment
            .inner
            .rotate()
            .expect("rotate");
        store.bytes(&h, b"b", &mut w).expect("second");
        store.sync().expect("sync");
        let got = all_frames(&terminal_dirs(root.path())[0]);
        let kinds: Vec<_> = got.iter().map(ttx_frame::kind).collect();
        assert_eq!(kinds, ["state", "output", "state", "output"]);
    }

    #[test]
    fn a_reused_tty_object_with_another_index_starts_a_new_terminal() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("first");
        store
            .bytes(&header(0xabc, 9, PTY_TYPE_SLAVE, 2, 1), b"b", &mut w)
            .expect("second");
        store.sync().expect("sync");
        assert_eq!(terminal_dirs(root.path()).len(), 2);
        assert_eq!(w.terminals_seen, 2);
    }

    #[test]
    fn a_byte_gap_is_recorded_on_every_open_terminal_after_its_last_frame() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(1, 1, PTY_TYPE_SLAVE, 10, 1), b"a", &mut w)
            .expect("t1");
        store
            .bytes(&header(2, 2, PTY_TYPE_SLAVE, 20, 1), b"b", &mut w)
            .expect("t2");
        store.byte_drops(42, Some(137), 137, &mut w).expect("gap");
        store.sync().expect("sync");
        for dir in terminal_dirs(root.path()) {
            let got = frames(&dir);
            assert_eq!(got.len(), 2);
            let Some(Body::Gap(gap)) = &got[1].body else {
                panic!("second frame is a gap");
            };
            assert_eq!(gap.dropped, 42);
            assert_eq!(gap.lost_output_bytes, Some(137));
            assert_eq!(gap.last, got[0].time);
        }
    }

    #[test]
    fn a_loss_with_no_open_terminal_is_recorded_on_the_host_and_the_next_terminal() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store.byte_drops(5, None, 0, &mut w).expect("gap");
        store
            .bytes(&header(1, 1, PTY_TYPE_SLAVE, 10, 1), b"a", &mut w)
            .expect("t1");
        store.byte_drops(0, None, 0, &mut w).expect("clear");
        store
            .bytes(&header(2, 2, PTY_TYPE_SLAVE, 20, 1), b"b", &mut w)
            .expect("t2");
        store.sync().expect("sync");

        let host = frames(&root.path().join("host").join("boot"));
        assert!(matches!(&host[0].body, Some(Body::Gap(g)) if g.dropped == 5));
        // Ids minted in the same millisecond do not sort by creation, so
        // tell the terminals apart by their output byte.
        let mut by_byte: Vec<(Vec<u8>, Vec<v1::Frame>)> = terminal_dirs(root.path())
            .iter()
            .map(|d| {
                let got = frames(d);
                let byte = got
                    .iter()
                    .find_map(|f| match &f.body {
                        Some(Body::Output(o)) => Some(o.data.clone()),
                        _ => None,
                    })
                    .expect("an output frame");
                (byte, got)
            })
            .collect();
        by_byte.sort_by(|a, b| a.0.cmp(&b.0));
        let (first, second) = (&by_byte[0].1, &by_byte[1].1);
        assert_eq!(by_byte[0].0, b"a");
        assert!(matches!(&first[0].body, Some(Body::Gap(g)) if g.dropped == 5));
        assert!(matches!(&first[1].body, Some(Body::Output(_))));
        assert_eq!(second.len(), 1);
        assert!(matches!(&second[0].body, Some(Body::Output(_))));
    }

    #[test]
    fn an_unknown_subtype_opens_no_terminal() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(1, 1, 7, 10, 1), b"a", &mut w)
            .expect("skipped");
        assert_eq!(w.skipped, 1);
        assert!(!root.path().join("terminals").exists());
    }

    #[test]
    fn a_release_ends_the_terminal_and_a_later_sighting_starts_another() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("first");
        store.meta(&release(0xabc, 3), &mut w).expect("release");
        // Same address and same index: without the release this would have
        // been merged into the first terminal.
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 3, 1), b"b", &mut w)
            .expect("second");
        store.sync().expect("sync");
        assert_eq!(terminal_dirs(root.path()).len(), 2);
        let host = frames(&root.path().join("host").join("boot"));
        assert!(
            matches!(&host[1].body, Some(Body::Release(r)) if r.tty.as_ref().map(|t| t.tty_ptr) == Some(0xabc))
        );
    }

    /// One output byte on tty object 0xabc, pts 3, through a fresh store on
    /// `root`, as a daemon run would leave it.
    fn run(root: &Path, boot: &str, prepare: impl FnOnce(&mut Store)) -> Written {
        let mut store = Store::open(root, boot.into(), Clock::now()).expect("open");
        prepare(&mut store);
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("bytes");
        store.sync().expect("sync");
        w
    }

    #[test]
    fn a_restarted_store_resumes_the_terminal_bound_to_a_live_tty_object() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        let w = run(root.path(), "boot", |s| assert_eq!(s.bindings(), 1));
        assert_eq!((w.terminals_seen, w.terminals_resumed), (1, 1));
        let dirs = terminal_dirs(root.path());
        assert_eq!(dirs.len(), 1);
        assert_eq!(frames(&dirs[0]).len(), 2);
    }

    #[test]
    fn a_binding_from_another_boot_is_not_resumed() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        let w = run(root.path(), "next boot", |s| assert_eq!(s.bindings(), 0));
        assert_eq!(w.terminals_resumed, 0);
        assert_eq!(terminal_dirs(root.path()).len(), 2);
    }

    #[test]
    fn forgotten_bindings_are_not_resumed() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        let w = run(root.path(), "boot", |s| s.forget_all().expect("forget"));
        assert_eq!(w.terminals_resumed, 0);
        assert_eq!(terminal_dirs(root.path()).len(), 2);
    }

    #[test]
    fn a_meta_loss_ends_open_terminals_too() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let ptr = 0xabc;
        let first = header(ptr, 3, PTY_TYPE_SLAVE, 1, 1);
        let old = store
            .bytes(&first, b"a", &mut w)
            .expect("first")
            .expect("id");
        store.meta_gap(1, 4, &mut w).expect("gap");
        store
            .discard_uncertain_output(ptr, 8)
            .expect("old tty backlog");
        store
            .discard_uncertain_output(ptr, 13)
            .expect("reused pointer backlog");
        let after = header(ptr, 3, PTY_TYPE_SLAVE, 5, 1);
        let new = store
            .bytes(&after, b"b", &mut w)
            .expect("second")
            .expect("id");
        assert_ne!(old, new);
        assert_eq!((w.terminals_seen, w.terminals_resumed), (2, 0));
        store.sync().expect("persist discard count");
        let dir = root.path().join("terminals").join(old.to_string());
        assert!(
            all_frames(&dir)
                .iter()
                .any(|f| matches!(&f.body, Some(Body::Gap(g))
            if g.reason == ttx_frame::OUTPUT_DISCARD_REASON && g.lost_output_bytes == Some(21)))
        );
        drop(store);
        let store = Store::open(root.path(), "boot".into(), Clock::now()).expect("reopen");
        assert_eq!(store.known.get(&ptr).map(|known| known.id), Some(new));
    }

    #[test]
    fn a_torn_host_segment_voids_every_binding() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        let seg = fs::read_dir(root.path().join("host").join("boot"))
            .expect("host dir")
            .map(|e| e.expect("entry").path())
            .find(|p| p.extension().is_some_and(|e| e == "seg"))
            .expect("a host segment");
        let len = fs::metadata(&seg).expect("metadata").len();
        fs::OpenOptions::new()
            .write(true)
            .open(&seg)
            .expect("open")
            .set_len(len - 1)
            .expect("truncate");
        run(root.path(), "boot", |s| assert_eq!(s.bindings(), 0));
    }

    #[test]
    fn a_released_tty_object_is_not_resumed_after_a_restart() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        {
            let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
            store
                .meta(&release(0xabc, 3), &mut Written::default())
                .expect("release");
            store.sync().expect("sync");
        }
        let w = run(root.path(), "boot", |s| assert_eq!(s.bindings(), 0));
        assert_eq!(w.terminals_resumed, 0);
    }

    #[test]
    fn a_terminal_rules_program_is_kept_out_of_search_from_its_exec_to_its_exit() {
        use ttx_log::unsearchable::{self, Unsearchable};
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        // Held by its file, at its exec, before the terminal has a recording open.
        let held = MetaEvent {
            ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
            ts_ns: 2,
            ..exec(7, 0xabc, 3)
        };
        store.meta(&held, &mut w).expect("exec");
        // Another exec on it, not held, opens nothing more.
        store.meta(&exec(8, 0xabc, 3), &mut w).expect("exec");
        let id = store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 3, 6), b"select", &mut w)
            .expect("bytes")
            .expect("recorded");
        let exit = |pid| MetaEvent {
            kind: ttx_bpf_event::KIND_EXIT,
            pid,
            tgid: pid,
            ts_ns: 4,
            ..release(0xabc, 3)
        };
        // Another process's exit closes nothing.
        store.meta(&exit(8), &mut w).expect("exit");
        store.meta(&exit(7), &mut w).expect("exit");
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 5, 2), b"$ ", &mut w)
            .expect("bytes");
        store.sync().expect("sync");
        let dir = root.path().join("terminals").join(id.to_string());
        let kinds: Vec<String> = frames(&dir)
            .into_iter()
            .map(|f| match f.body {
                Some(Body::Marker(m)) => format!("{} {}", m.kind, m.reason),
                Some(Body::Output(o)) => String::from_utf8_lossy(&o.data).into_owned(),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                format!("{} 7", unsearchable::MARK_OPEN),
                "select".into(),
                format!("{} 7", unsearchable::MARK_CLOSE),
                "$ ".into(),
            ]
        );
        let note = Unsearchable::read(&dir);
        let [(_, from, Some((_, to)))] = note.spans[..] else {
            panic!("one span, closed at the exit: {note:?}");
        };
        assert!(note.hides_time(from) && note.hides_time(to) && !note.hides_time(to + 1));
    }

    /// The span markers in the recording `id`, as `kind reason`.
    fn span_marks(root: &Path, id: Id) -> Vec<String> {
        frames(&root.join("terminals").join(id.to_string()))
            .into_iter()
            .filter_map(|f| match f.body {
                Some(Body::Marker(m)) => Some(format!("{} {}", m.kind, m.reason)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_first_writer_after_recovery_cannot_claim_a_shared_pts_number() {
        use ttx_log::unsearchable::{MARK_CLOSE, MARK_OPEN};
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();

        // A recovered snapshot only knows the pts number. The unrelated
        // terminal in another devpts instance happens to speak first.
        store.hold_index(7, 3, &mut w).unwrap();
        let mut speak = |tty, ts| {
            store
                .bytes(&header(tty, 3, PTY_TYPE_SLAVE, ts, 1), b"x", &mut w)
                .unwrap()
                .unwrap()
        };
        let other = speak(0xa, 1);
        let held = speak(0xb, 2);
        assert_eq!(speak(0xa, 3), other);
        store.sync().unwrap();
        for id in [other, held] {
            assert_eq!(span_marks(root.path(), id), [format!("{MARK_OPEN} 7")]);
        }

        // Only the exec event identifies the exact kernel object.
        store
            .meta(
                &MetaEvent {
                    ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                    ts_ns: 4,
                    ..exec(7, 0xb, 3)
                },
                &mut w,
            )
            .unwrap();
        store.sync().unwrap();
        let closed = [format!("{MARK_OPEN} 7"), format!("{MARK_CLOSE} 7")];
        assert_eq!(span_marks(root.path(), other), closed);
        assert_eq!(span_marks(root.path(), held), [format!("{MARK_OPEN} 7")]);
        store
            .meta(
                &MetaEvent {
                    kind: ttx_bpf_event::KIND_EXIT,
                    ts_ns: 5,
                    ..exec(7, 0xb, 3)
                },
                &mut w,
            )
            .unwrap();
        store.sync().unwrap();
        assert_eq!(span_marks(root.path(), held), closed);
    }

    #[test]
    fn an_incomplete_exclusion_on_reopen_is_retried_before_accepting_output() {
        use ttx_log::unsearchable::{FILE, Unsearchable};
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let h = header(10, 3, PTY_TYPE_SLAVE, 1, 1);
        let id = store.bytes(&h, b"a", &mut w).unwrap().unwrap();
        store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
        store.sync().unwrap();
        store.hold_index(7, 3, &mut w).unwrap();

        // A failed typing request leaves the daemon running. Repair
        // the note path before the terminal's next real write.
        let dir = root.path().join("terminals").join(id.to_string());
        fs::create_dir(dir.join(FILE)).unwrap();
        assert!(store.may_type(10, id, None, &mut w).is_err());
        fs::remove_dir(dir.join(FILE)).unwrap();
        let h = header(10, 3, PTY_TYPE_SLAVE, 3, 1);
        assert_eq!(store.bytes(&h, b"b", &mut w).unwrap(), Some(id));
        store.sync().unwrap();
        assert!(Unsearchable::read(&dir).hides_time(store.time(3).unix_ns));
    }

    #[test]
    fn a_missing_pts_index_is_not_evidence_against_a_search_exclusion() {
        use ttx_log::unsearchable::MARK_OPEN;
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let write = |store: &mut Store, ptr, index, ts| {
            store
                .bytes(
                    &header(ptr, index, PTY_TYPE_SLAVE, ts, 1),
                    b"x",
                    &mut Written::default(),
                )
                .unwrap()
                .unwrap()
        };
        let known = write(&mut store, 10, 3, 1);
        let unknown = write(&mut store, 11, -1, 2);
        store.hold_index(7, 3, &mut w).unwrap();
        assert_eq!(write(&mut store, 10, -1, 3), known);
        let late = write(&mut store, 12, -1, 4);
        let unrelated = write(&mut store, 13, 4, 5);
        store.sync().unwrap();
        for id in [known, unknown, late] {
            assert_eq!(span_marks(root.path(), id), [format!("{MARK_OPEN} 7")]);
        }
        assert!(span_marks(root.path(), unrelated).is_empty());
    }

    #[test]
    fn a_failed_candidate_close_cannot_lose_the_confirmed_binding() {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        store.hold_index(7, 3, &mut w).unwrap();
        for tty in [0xa, 0xb] {
            store
                .bytes(&header(tty, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
                .unwrap();
        }
        FAIL.set(true);
        let result = store.meta(
            &MetaEvent {
                ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                ts_ns: 3,
                ..exec(7, 0xb, 3)
            },
            &mut w,
        );
        FAIL.set(false);
        assert!(storage_trouble(&result.unwrap_err()));
        store.enter_outage();
        store.try_recover(&mut w).unwrap().unwrap();
        for tty in [0xa, 0xb, 0xc] {
            let id = store
                .bytes(&header(tty, 3, PTY_TYPE_SLAVE, 4, 1), b"z", &mut w)
                .unwrap()
                .unwrap();
            store.sync().unwrap();
            assert_eq!(span_marks(root.path(), id).len(), usize::from(tty == 0xb));
        }
    }

    #[test]
    fn a_held_process_waits_for_its_pts_while_two_terminals_have_it_and_is_never_let_go() {
        use ttx_log::unsearchable::MARK_OPEN;
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        // Two terminals of pts 3: another devpts's, or an old one not yet released.
        let old = store
            .bytes(&header(0xa, 3, PTY_TYPE_SLAVE, 1, 1), b"o", &mut w)
            .expect("bytes")
            .expect("old");
        let new = store
            .bytes(&header(0xb, 3, PTY_TYPE_SLAVE, 1, 1), b"n", &mut w)
            .expect("bytes")
            .expect("new");
        // Held on pts 3, its exec unseen: which terminal cannot be told.
        store.hold_index(7, 3, &mut w).unwrap();
        store
            .bytes(&header(0xa, 3, PTY_TYPE_SLAVE, 2, 1), b"o", &mut w)
            .expect("bytes");
        assert!(
            store.spans_by_index.contains_key(&7),
            "an ambiguous index waits"
        );
        // Seeing one candidate released cannot identify the other.
        store.meta(&release(0xa, 3), &mut w).expect("release");
        assert_eq!(store.spans_by_index.get(&7), Some(&3));
        store
            .bytes(&header(0xb, 3, PTY_TYPE_SLAVE, 3, 1), b"s", &mut w)
            .expect("bytes");
        store.sync().expect("sync");
        assert_eq!(span_marks(root.path(), new), [format!("{MARK_OPEN} 7")]);
        assert_eq!(span_marks(root.path(), old), [format!("{MARK_OPEN} 7")]);
        store.terminals.get_mut(&0xb).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
        store.sync().unwrap();
        store.resume_spans(&[], &mut w).unwrap();
        store.sync().unwrap();
        assert_eq!(
            span_marks(root.path(), new).len(),
            2,
            "end while detached closes the hold"
        );
    }

    #[test]
    fn a_held_process_whose_only_terminal_is_released_still_waits() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xa, 4, PTY_TYPE_SLAVE, 1, 1), b"o", &mut w)
            .expect("bytes");
        // Waiting for pts 5, which no terminal has yet: pts 4's release lets nothing go.
        store.hold_index(9, 5, &mut w).unwrap();
        store.meta(&release(0xa, 4), &mut w).expect("release");
        assert_eq!(store.spans_by_index.get(&9), Some(&5));
        // The first known pts 5 is covered before its first byte.
        let id = store
            .bytes(&header(0xc, 5, PTY_TYPE_SLAVE, 2, 1), b"x", &mut w)
            .expect("bytes")
            .expect("recorded");
        store.sync().expect("sync");
        assert_eq!(store.spans_by_index.get(&9), Some(&5));
        assert_eq!(span_marks(root.path(), id).len(), 1);
        // Its exit closes it.
        let exit = MetaEvent {
            kind: ttx_bpf_event::KIND_EXIT,
            pid: 9,
            tgid: 9,
            ..release(0xc, 5)
        };
        store.meta(&exit, &mut w).expect("exit");
        store.sync().expect("sync");
        assert_eq!(span_marks(root.path(), id).len(), 2);
    }

    #[test]
    fn exec_goes_to_the_host_segment_with_its_tty() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let ev = MetaEvent {
            version: EVENT_VERSION,
            kind: KIND_EXEC,
            ts_ns: 5,
            pid: 7,
            tgid: 7,
            ppid: 3,
            pgid: 7,
            sid: 3,
            tty_index: 4,
            target_pgrp: -1,
            exit_code: 0,
            ret: 0,
            tty_ptr: 0xdead,
            comm: *b"ls\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
            uid: 0,
            gid: 0,
        };
        store.meta(&ev, &mut w).expect("meta");
        store.sync().expect("sync");
        let host = frames(&root.path().join("host").join("boot"));
        let Some(Body::Exec(exec)) = &host[0].body else {
            panic!("exec frame");
        };
        assert_eq!(exec.process.as_ref().map(|p| p.comm.as_str()), Some("ls"));
        assert_eq!(exec.ctty.as_ref().map(|t| t.index), Some(4));
    }

    #[test]
    fn what_a_command_was_started_with_goes_to_its_launchers_run_and_not_the_host_log() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let area = b"curl\0--token=abc\0https://example.test/";
        let header = ttx_bpf_event::ArgsHeader {
            version: ttx_bpf_event::ARGS_VERSION,
            len: area.len() as u32,
            ts_ns: 5,
            pid: 7,
            tgid: 7,
            // Longer than what was read: cut.
            total: 9000,
            uid: 1000,
            ppid: 3,
            pgid: 7,
            sid: 7,
            rules: 0,
            parent_start_ns: 99,
            parent_tty: 0,
            session_slice: 0,
            cid: 5,
            stdio: Default::default(),
        };
        // Off, as it is unless asked for, nothing is kept of it.
        store.args(&header, area, false, &mut w).expect("args");
        assert!(!root.path().join("runs/1000").exists());
        store.record_commands = true;
        store.args(&header, area, false, &mut w).expect("args");
        let exit = MetaEvent {
            version: EVENT_VERSION,
            kind: ttx_bpf_event::KIND_EXIT,
            ts_ns: 6,
            pid: 7,
            tgid: 7,
            ppid: 3,
            pgid: 7,
            sid: 7,
            tty_index: -1,
            target_pgrp: -1,
            exit_code: 256,
            ret: 0,
            tty_ptr: 0,
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
            uid: 1000,
            gid: 1000,
        };
        store.meta(&exit, &mut w).expect("exit");
        store.sync().expect("sync");
        // The host log has the exit, as of any process, and no word of what was run.
        let host = frames(&root.path().join("host").join("boot"));
        assert!(host.iter().all(|f| !matches!(f.body, Some(Body::Args(_)))));
        assert!(matches!(host[0].body, Some(Body::Exit(_))));
        let users = root.path().join("runs/1000");
        let run = std::fs::read_dir(&users)
            .expect("runs")
            .flatten()
            .next()
            .expect("a run")
            .path();
        let kept = frames(&run);
        assert!(
            matches!(&kept[0].body, Some(Body::Run(r)) if r.launcher_pid == 3 && r.launcher_start_ns == 99)
        );
        let Some(Body::Args(args)) = &kept[1].body else {
            panic!("args frame");
        };
        // Cut, its last word may be half of anything, and is hidden with the token.
        assert_eq!(args.argv, ["curl", "--token=(hidden)", "(hidden)"]);
        assert!(args.cut && args.cwd.is_empty());
        assert_eq!(
            (args.tgid, args.uid, args.ppid, args.parent_start_ns),
            (7, 1000, 3, 99)
        );
        assert!(matches!(&kept[2].body, Some(Body::Exit(e)) if e.exit_code == 256));
        assert_eq!(
            w.frames, 4,
            "run, args, the exit's copy, and the host's exit"
        );
        assert_eq!(w.skipped, 1, "the one sent while recording was off");
    }

    #[test]
    fn the_first_frame_gets_a_checkpoint_that_seeks_to_it() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(1, 1, PTY_TYPE_SLAVE, 10, 1), b"a", &mut w)
            .expect("t1");
        store.sync().expect("sync");
        let dir = terminal_dirs(root.path()).remove(0);
        let idx = fs::read_dir(&dir)
            .expect("dir")
            .map(|e| e.expect("entry").path())
            .find(|p| p.extension().is_some_and(|e| e == "idx"))
            .expect("index file");
        let index = Index::open(&idx).expect("open index");
        assert_eq!(index.len(), 1);
        let seg = idx.with_extension("seg");
        let mut reader = Reader::open_at(&seg, index.seek_offset(u64::MAX)).expect("open_at");
        let payload = reader.next().expect("frame").expect("ok");
        let frame = ttx_frame::decode(&payload).expect("decode");
        assert!(matches!(&frame.body, Some(Body::State(_))));
    }

    #[test]
    fn a_sleep_does_not_age_fresh_output_or_redate_the_old_queue() {
        let mut clock = Clock {
            offset_ns: 200,
            sampled: 100,
            previous: None,
        };
        let sleep = 28_800_000_000_000;
        assert!(clock.sample(110, 311).is_none());
        let forward = clock.sample(150, 350 + sleep).expect("sleep marker");
        assert_eq!(forward.kind, "clock-offset");
        assert_eq!(
            forward.reason,
            format!("change_ns=+{sleep} from_mono_ns=110 to_mono_ns=150")
        );
        assert_eq!(clock.time(99).unix_ns, 299);
        assert_eq!(clock.time(120).unix_ns, 320 + sleep);
        let back = clock.sample(200, 400).expect("backward step");
        assert_eq!(
            back.reason,
            format!("change_ns=-{sleep} from_mono_ns=150 to_mono_ns=200")
        );
        assert_eq!(clock.time(150).unix_ns, 350 + sleep);
        assert_eq!(clock.time(199).unix_ns, 399 + sleep);
        assert_eq!(clock.time(200).unix_ns, 400);
        assert!(clock.sample(201, 401).is_none());
        assert_eq!(clock.time(201).unix_ns, 401);
    }

    #[test]
    fn clock_projection_is_monotonic_plus_offset() {
        use std::time::SystemTime;

        let realtime = || {
            let elapsed = SystemTime::UNIX_EPOCH.elapsed().expect("realtime");
            i128::try_from(elapsed.as_nanos()).expect("realtime fits")
        };
        let mono_before = i128::from(crate::monotonic_ns());
        let real_before = realtime();
        let clock = Clock::now();
        let real_after = realtime();
        let mono_after = i128::from(crate::monotonic_ns());
        let earliest = real_before.min(real_after) - mono_after;
        let latest = real_before.max(real_after) - mono_before;
        assert!((earliest..=latest).contains(&clock.offset_ns));

        let t = clock.time(1_000);
        assert_eq!(t.mono_ns, 1_000);
        let before = crate::monotonic_ns();
        let now = clock.current();
        let after = crate::monotonic_ns();
        assert!((before..=after).contains(&now.mono_ns));
        assert_eq!(
            i128::from(now.unix_ns),
            i128::from(now.mono_ns) + clock.offset_ns
        );
    }

    #[test]
    fn storage_outages_distinguish_disk_errors_from_bad_requests() {
        for error in [libc::ENOSPC, libc::EDQUOT, libc::EIO, libc::EROFS] {
            assert!(storage_trouble(&io::Error::from_raw_os_error(error)));
        }
        assert!(storage_trouble(&io::ErrorKind::StorageFull.into()));
        assert!(!storage_trouble(&io::Error::from_raw_os_error(
            libc::EINVAL
        )));
    }

    #[test]
    fn a_private_terminals_process_events_stay_off_the_record() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        store.set_private(0xabc, true);
        let mut w = Written::default();
        store.meta(&exec(7, 0xabc, 3), &mut w).expect("dark exec");
        store.meta(&exec(8, 0xdef, 4), &mut w).expect("lit exec");
        store.meta(&release(0xabc, 3), &mut w).expect("release");
        // The address comes back as another terminal; a plain untrack
        // (never private) and a private one ended both record.
        store.meta(&exec(9, 0xabc, 5), &mut w).expect("reused exec");
        store.set_private(0xdef, true);
        store.set_private(0xdef, false);
        store.meta(&exec(10, 0xdef, 4), &mut w).expect("lit again");
        store.set_private(0xdef, true);
        store.reconcile_dark(vec![0xabc]);
        assert!(store.is_private(0xabc));
        assert!(!store.is_private(0xdef));
        store.meta(&exec(11, 0xabc, 3), &mut w).expect("still dark");
        store
            .meta(&exec(12, 0xdef, 4), &mut w)
            .expect("stale private address");
        store.sync().expect("sync");
        let host = frames(&root.path().join("host").join("boot"));
        let execs: Vec<u32> = host
            .iter()
            .filter_map(|f| match &f.body {
                Some(Body::Exec(e)) => e.process.as_ref().map(|p| p.pid),
                _ => None,
            })
            .collect();
        assert_eq!(execs, [8, 9, 10, 12]);
        assert!(
            host.iter()
                .any(|f| matches!(f.body, Some(Body::Release(_))))
        );
    }

    fn owners(root: &Path) -> Vec<v1::Owner> {
        frames(&root.join("host").join("boot"))
            .into_iter()
            .filter_map(|f| match f.body {
                Some(Body::Owner(o)) => Some(o),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_released_terminal_is_owned_by_its_leaders_uids_at_exec() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("bytes");
        // sshd's child takes the terminal as root, then the shell it
        // becomes execs as the user: the user's. A child's exec is not the
        // leader's.
        let ctty = MetaEvent {
            kind: ttx_bpf_event::KIND_CTTY,
            tgid: 1,
            sid: 1,
            uid: 0,
            ..release(0xabc, 3)
        };
        store.meta(&ctty, &mut w).expect("ctty");
        store
            .meta(
                &MetaEvent {
                    uid: 1000,
                    ..exec(1, 0xabc, 3)
                },
                &mut w,
            )
            .expect("leader exec");
        store
            .meta(
                &MetaEvent {
                    uid: 0,
                    sid: 1,
                    ..exec(2, 0xabc, 3)
                },
                &mut w,
            )
            .expect("child exec");
        store.note_proxy(0xabc, 77);
        store.meta(&release(0xabc, 3), &mut w).expect("release");
        store.sync().expect("sync");
        let got = owners(root.path());
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].uids.clone(), got[0].how.as_str(), got[0].proxy_pid),
            (vec![1000], "exec", 77)
        );
    }

    #[test]
    fn lost_process_events_leave_a_terminal_ownerless() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("bytes");
        store
            .meta(
                &MetaEvent {
                    uid: 1000,
                    ..exec(1, 0xabc, 3)
                },
                &mut w,
            )
            .expect("leader exec");
        store.meta_gap(5, 2, &mut w).expect("gap");
        store.meta(&release(0xabc, 3), &mut w).expect("release");
        store.sync().expect("sync");
        assert!(owners(root.path()).is_empty());
    }

    #[test]
    fn a_leader_seen_only_at_exec_does_not_establish_terminal_ownership() {
        let root = tempfile::tempdir().expect("store");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut written = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut written)
            .expect("bytes");
        let leader = MetaEvent {
            uid: 1000,
            ..exec(1, 0xabc, 3)
        };
        store.meta(&leader, &mut written).expect("leader exec");
        store
            .meta(&release(0xabc, 3), &mut written)
            .expect("release");
        store.sync().expect("sync");
        assert!(owners(root.path()).is_empty());
    }

    #[test]
    fn a_leader_that_never_execs_owns_by_its_uid_at_taking_the_terminal() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("bytes");
        // sudo's monitor leads the pty as root and never execs.
        let ctty = MetaEvent {
            kind: ttx_bpf_event::KIND_CTTY,
            tgid: 5,
            sid: 5,
            uid: 0,
            ..release(0xabc, 3)
        };
        store.meta(&ctty, &mut w).expect("ctty");
        store.meta(&release(0xabc, 3), &mut w).expect("release");
        store.sync().expect("sync");
        let got = owners(root.path());
        assert_eq!(
            (got[0].uids.clone(), got[0].how.as_str()),
            (vec![0], "ctty")
        );
    }

    #[test]
    fn a_crash_ends_the_old_recording_and_keeps_pinned_events_in_the_new_epoch() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut w = Written::default();
        let boot = "boot";
        let mut store = Store::open(root.path(), boot.into(), Clock::now()).expect("store");
        let h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        let old = store
            .bytes(&h, b"a", &mut w)
            .expect("before crash")
            .expect("id");
        store.sync().expect("sync");
        drop(store);

        use std::io::Write;
        let host_dir = root.path().join("host").join(boot);
        let seg = fs::read_dir(&host_dir)
            .expect("host")
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "seg"))
            .expect("host segment");
        fs::OpenOptions::new()
            .append(true)
            .open(seg)
            .expect("open tail")
            .write_all(&[0])
            .expect("torn tail");
        let mut store = Store::open(root.path(), boot.into(), Clock::now()).expect("reopen");
        assert_eq!(store.bindings(), 0, "strict replay rejects the torn tail");
        store
            .end_unclean(receipts::Loss::default())
            .expect("end old recording");
        // A pinned event from while the daemon was down predates recovery.
        let queued = header(0xabc, 3, PTY_TYPE_SLAVE, 2, 1);
        let new = store
            .bytes(&queued, b"b", &mut w)
            .expect("drain")
            .expect("id");
        assert_ne!(old, new);
        store.sync().expect("sync");
        let old_dir = root.path().join("terminals").join(old.to_string());
        assert!(
            all_frames(&old_dir)
                .iter()
                .any(|f| matches!(&f.body, Some(Body::Gap(g)) if g.reason == UNCLEAN_GAP))
        );
        drop(store);
        let resumed = Store::open(root.path(), boot.into(), Clock::now()).expect("reopen again");
        assert_eq!(resumed.known.get(&0xabc).map(|k| k.id), Some(new));
    }

    #[test]
    fn crash_recovery_leaves_missing_and_deleted_recordings_alone() {
        let root = tempfile::tempdir().expect("store");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let absent = Id::from_u128(1);
        let deleted = Id::from_u128(2);
        let terminals = root.path().join("terminals");
        let tombstone = terminals.join(deleted.to_string());
        fs::create_dir_all(&tombstone).expect("recording directory");
        ttx_log::tombstone::bury(&tombstone, "deleted\n").expect("tombstone");

        store
            .end_unclean(receipts::Loss {
                terminals: HashSet::from([absent, deleted]),
                ..receipts::Loss::default()
            })
            .expect("recover");

        assert!(!terminals.join(absent.to_string()).exists());
        assert!(ttx_log::tombstone::is_tombstoned(&tombstone));
        assert!(all_frames(&tombstone).is_empty());
    }

    #[test]
    fn crash_count_retries_when_the_disk_is_full_and_excludes_already_reported_kernel_loss() {
        let root = tempfile::tempdir().expect("store");
        let open = || Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let mut store = open();
        let header = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        let terminal = store
            .bytes(&header, b"a", &mut w)
            .expect("record")
            .expect("terminal");
        store.byte_map_id = 7;
        store
            .byte_drops(1, Some(130), 130, &mut w)
            .expect("prior kernel gap");
        store.sync().expect("sync");
        drop(store);

        let window = Id::from_u128(2);
        let loss = || receipts::Loss {
            window: Some(window),
            bytes: 21,
            kernel: Some((7, 165)),
            kernel_base: 110,
            ..Default::default()
        };
        let mut store = open();
        FAIL.with(|flag| flag.set(true));
        let attempt = store.end_unclean(loss());
        FAIL.with(|flag| flag.set(false));
        assert!(storage_trouble(&attempt.expect_err("disk full")));
        store.enter_outage();
        store.try_recover(&mut w).expect("retry crash boundary");
        drop(store);

        let mut store = open();
        assert_eq!(
            store
                .end_unclean(loss())
                .expect("retry after a second crash"),
            Some(165)
        );
        let dir = root.path().join("terminals").join(terminal.to_string());
        let counts: Vec<_> = all_frames(&dir)
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Gap(gap)) if gap.crash_window == window.to_bytes() => {
                    gap.lost_output_bytes
                }
                _ => None,
            })
            .collect();
        assert_eq!(counts, [56]);
        let later = Id::from_u128(3);
        store
            .end_unclean(receipts::Loss {
                window: Some(later),
                ..Default::default()
            })
            .expect("a later crash");
        store.sync().expect("sync");
        let boundaries = |window: Id| {
            let host = all_frames(&root.path().join("host").join("boot"));
            host.iter()
                .filter(|frame| matches!(&frame.body, Some(Body::Gap(gap)) if gap.reason == COUNTED_CRASH && gap.crash_window == window.to_bytes()))
                .count()
        };
        assert_eq!((boundaries(window), boundaries(later)), (1, 1));
    }

    #[test]
    fn a_full_disk_ends_terminals_drops_records_and_leaves_one_gap_once_synced() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let mut w = Written::default();
        let h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        let first = store
            .bytes(&h, b"a", &mut w)
            .expect("bytes")
            .expect("an id");
        store.sync().expect("sync");

        FAIL.with(|f| f.set(true));
        let e = store
            .meta(&release(0xabc, 3), &mut w)
            .expect_err("release sync finds disk full");
        assert!(storage_trouble(&e));
        store.enter_outage();
        store.lost_to_storage();
        store.lost_to_storage();
        store.lost_output(17);
        assert!(store.in_outage());
        assert!(store.try_recover(&mut w).is_err(), "still full");
        assert!(store.in_outage());
        FAIL.with(|f| f.set(false));
        assert_eq!(store.try_recover(&mut w).expect("room again"), Some(2));
        assert!(!store.in_outage());

        // The tty's next bytes are another recording, opening with its state
        // (stamped after the gap, as the kernel's would be; one stamped
        // before it would only start yet another on a restart).
        let later = header(0xabc, 3, PTY_TYPE_SLAVE, u64::MAX / 4, 1);
        let second = store
            .bytes(&later, b"c", &mut w)
            .expect("bytes")
            .expect("an id");
        assert_ne!(first, second);
        store.sync().expect("sync");
        let gaps: Vec<_> = frames(&root.path().join("host").join("boot"))
            .into_iter()
            .filter(|f| matches!(&f.body, Some(Body::Gap(g)) if g.reason == STORAGE_GAP))
            .collect();
        assert_eq!(gaps.len(), 1);
        assert!(matches!(&gaps[0].body, Some(Body::Gap(g)) if g.lost_output_bytes == Some(17)));
        let old_dir = root.path().join("terminals").join(first.to_string());
        assert!(all_frames(&old_dir).iter().any(|f| matches!(&f.body, Some(Body::Gap(g)) if g.dropped == 2 && g.lost_output_bytes == Some(17) && g.reason.starts_with(STORAGE_GAP))));
        let dir = root.path().join("terminals").join(second.to_string());
        assert!(matches!(all_frames(&dir)[0].body, Some(Body::State(_))));

        // A restart resumes the recording after the gap, not the one before.
        drop(store);
        let store = Store::open(root.path(), "boot".into(), Clock::now()).expect("reopen");
        assert_eq!(store.known.get(&0xabc).map(|k| k.id), Some(second));
    }

    fn host(root: &Path) -> Vec<v1::Frame> {
        frames(&root.join("host").join("boot"))
    }

    fn opened(root: &Path) -> Store {
        Store::open(root, "boot".into(), Clock::now()).expect("open")
    }

    fn command(tgid: u32, parent_tty: u64) -> ttx_bpf_event::ArgsHeader {
        ttx_bpf_event::ArgsHeader {
            version: ttx_bpf_event::ARGS_VERSION,
            len: 4,
            ts_ns: 5,
            pid: tgid,
            tgid,
            total: 4,
            uid: 1000,
            ppid: 3,
            pgid: tgid,
            sid: tgid,
            rules: 0,
            parent_start_ns: 99,
            parent_tty,
            session_slice: 0,
            cid: u64::from(tgid),
            stdio: Default::default(),
        }
    }

    fn exit(tgid: u32) -> MetaEvent {
        MetaEvent {
            ts_ns: 100,
            kind: ttx_bpf_event::KIND_EXIT,
            pid: tgid,
            tgid,
            ppid: 3,
            pgid: tgid,
            sid: tgid,
            uid: 1000,
            ..release(0, -1)
        }
    }

    /// How many frames one call reported writing.
    fn wrote(
        store: &mut Store,
        w: &mut Written,
        call: impl FnOnce(&mut Store, &mut Written),
    ) -> u64 {
        let before = w.frames;
        call(store, w);
        w.frames - before
    }

    #[test]
    fn an_exit_queued_before_pid_reuse_cannot_retire_the_new_command() {
        for private in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut store = opened(root.path());
            store.record_commands = true;
            let mut w = Written::default();
            let first = command(7, 0);
            store.args(&first, b"last", false, &mut w).unwrap();
            let old = MetaEvent {
                ts_ns: 19,
                ret: i64::from(private),
                ..exit(7)
            };
            let next = ttx_bpf_event::ArgsHeader {
                ts_ns: 20,
                cid: 20,
                ..first
            };
            store.before_args(&next, &[old].into(), &mut w).unwrap();
            assert!(store.runs.first_command(7).is_none());
            store.args(&next, b"next", false, &mut w).unwrap();
            store.meta(&old, &mut w).unwrap();
            assert_eq!(store.runs.first_command(7), Some(20));
            store.meta(&exit(7), &mut w).unwrap();
            assert!(store.runs.first_command(7).is_none());
        }
    }

    #[test]
    fn kernel_command_loss_ends_open_runs_only_when_its_count_grows() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        store
            .args(&command(7, 0), b"true", false, &mut w)
            .expect("args");
        store.args_lost([4, 4, 0]);
        store.args_lost([4, 4, 0]);
        let known = wrote(&mut store, &mut w, |s, w| {
            s.meta(&exit(7), w).expect("exit")
        });
        assert_eq!(known, 2, "the run's copy and the host's");
        store
            .args(&command(8, 0), b"true", false, &mut w)
            .expect("args");
        // Output not followed loses no command: runs stay open.
        store.args_lost([4, 4, 3]);
        store.args_lost([5, 4, 3]);
        let cut = wrote(&mut store, &mut w, |s, w| {
            s.meta(&exit(8), w).expect("exit")
        });
        assert_eq!(cut, 1, "the interrupted run no longer knows the command");
    }

    #[test]
    fn an_unwritten_release_still_ends_the_terminal() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        let mut w = Written::default();
        let h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
        let first = store.bytes(&h, b"a", &mut w).expect("bytes");
        store.released_unwritten(0xabc);
        assert!(store.opens(0xabc));
        assert_ne!(store.bytes(&h, b"b", &mut w).expect("bytes"), first);
        assert_eq!(w.terminals_resumed, 0);
    }

    #[test]
    fn a_segments_seek_keys_are_in_milliseconds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut segment = Segment::open(dir.path()).expect("segment");
        let frame = |unix_ns: u64, reason: String| v1::Frame {
            time: Some(v1::Time {
                mono_ns: unix_ns,
                unix_ns,
            }),
            body: Some(Body::Marker(v1::Marker {
                reason,
                ..v1::Marker::default()
            })),
        };
        // One frame spans the distance between seek checkpoints.
        segment
            .append(&frame(1_500_000_000, "a".repeat(1 << 20)))
            .expect("large frame");
        segment
            .append(&frame(2_300_123_456, String::new()))
            .expect("frame at the next checkpoint");
        segment.sync().expect("sync");
        let index = fs::read_dir(dir.path())
            .expect("directory")
            .map(|entry| entry.expect("entry").path())
            .find(|path| path.extension().is_some_and(|ext| ext == "idx"))
            .expect("seek index");
        let index = Index::open(&index).expect("index");
        assert!(index.seek_offset(2_300) > index.seek_offset(2_299));
    }

    #[test]
    fn recovery_counts_output_whose_receipt_is_still_pending() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::Cursor::map(cursor_file.as_raw_fd()).expect("mapped cursor");
        let receipts =
            Receipts::start(&root.path().join("receipts"), 7, cursor, 0, store.journal())
                .expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("output");
        cursor_file
            .write_all_at(&8usize.to_ne_bytes(), 0)
            .expect("advance the consumer cursor");
        store.at_ring(8);
        store.meta_gap(1, 4, &mut w).expect("gap");
        store.discard_uncertain_output(0xabc, 13).expect("backlog");
        // Written before the ring is acknowledged, as a pass settles.
        store.flush_receipts().expect("receipts");
        cursor_file
            .write_all_at(&16usize.to_ne_bytes(), 0)
            .expect("the ring item is consumed");
        store.enter_outage();
        let recovered = wrote(&mut store, &mut w, |s, w| {
            assert_eq!(s.try_recover(w).expect("recover"), Some(0));
        });
        assert_eq!(recovered, 1);
        let lost: Vec<_> = host(root.path())
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Gap(gap)) if gap.reason == STORAGE_GAP => gap.lost_output_bytes,
                _ => None,
            })
            .collect();
        assert_eq!(lost, [13]);
    }

    #[test]
    fn an_idle_sync_starts_no_receipt_window_and_output_after_it_does() {
        use std::os::fd::AsRawFd;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::Cursor::map(cursor_file.as_raw_fd()).expect("mapped cursor");
        let path = root.path().join("receipts");
        let receipts = Receipts::start(&path, 7, cursor, 0, store.journal()).expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let window = || {
            receipts::recover(&path, root.path(), 7, 0)
                .expect("recover")
                .window
        };
        store.sync().expect("sync");
        let idle = window();
        store.sync().expect("idle sync");
        assert_eq!(window(), idle, "an idle sync rewrote the receipts file");
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("output");
        store.flush_receipts().expect("receipts");
        store.sync().expect("sync");
        assert_ne!(
            window(),
            idle,
            "receipts on disk did not end their window at the sync"
        );
    }

    #[test]
    fn a_discard_gap_never_names_the_window_later_output_is_recorded_in() {
        use std::os::fd::AsRawFd;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::Cursor::map(cursor_file.as_raw_fd()).expect("mapped cursor");
        let path = root.path().join("receipts");
        let receipts = Receipts::start(&path, 7, cursor, 0, store.journal()).expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        store.discard_uncertain_output(0xabc, 13).expect("discard");
        store.sync().expect("sync");
        store.sync().expect("idle sync");
        let reported: Vec<_> = host(root.path())
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Gap(gap)) if gap.reason == ttx_frame::OUTPUT_DISCARD_REASON => {
                    Some(gap.crash_window)
                }
                _ => None,
            })
            .collect();
        let current = receipts::recover(&path, root.path(), 7, 0)
            .expect("recover")
            .window
            .expect("a window");
        assert_eq!(reported.len(), 1, "the discard has one gap");
        assert_ne!(
            reported[0],
            current.to_bytes(),
            "loss in the current window would be taken as reported"
        );
    }

    #[test]
    fn a_crash_boundary_already_in_a_recording_is_not_written_twice() {
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let (recording, window) = (Id::from_u128(1), Id::from_u128(2));
        let dir = root.path().join("terminals").join(recording.to_string());
        fs::create_dir_all(&dir).expect("recording");
        let mut boundary = recovery_gap(store.clock.current(), None, 0, COUNTED_CRASH);
        if let Some(Body::Gap(gap)) = &mut boundary.body {
            gap.crash_window = window.to_bytes().to_vec();
        }
        store
            .record_boundary(recording, &boundary)
            .expect("boundary");
        store
            .end_unclean(receipts::Loss {
                window: Some(window),
                terminals: HashSet::from([recording]),
                ..receipts::Loss::default()
            })
            .expect("recover");
        let marked = |frames: Vec<v1::Frame>| {
            frames
                .iter()
                .filter(|frame| matches!(&frame.body, Some(Body::Gap(gap)) if gap.crash_window == window.to_bytes()))
                .count()
        };
        assert_eq!(marked(all_frames(&dir)), 1);
        assert_eq!(marked(host(root.path())), 1);
    }

    #[test]
    fn a_reported_discard_is_not_counted_again_after_a_crash() {
        let window = Id::from_u128(2);
        let crash_loss = |reason: &str| {
            let root = tempfile::tempdir().expect("store");
            let mut store = opened(root.path());
            let mut reported = recovery_gap(store.clock.current(), None, 0, reason);
            if let Some(Body::Gap(gap)) = &mut reported.body {
                gap.crash_window = window.to_bytes().to_vec();
            }
            store.host.append(&reported).expect("earlier gap");
            store.sync().expect("sync");
            drop(store);
            let mut store = opened(root.path());
            store
                .end_unclean(receipts::Loss {
                    window: Some(window),
                    bytes: 21,
                    ..receipts::Loss::default()
                })
                .expect("recover");
            host(root.path())
                .into_iter()
                .find_map(|frame| match frame.body {
                    Some(Body::Gap(gap)) if gap.reason == COUNTED_CRASH => gap.lost_output_bytes,
                    _ => None,
                })
        };
        assert_eq!(crash_loss(ttx_frame::OUTPUT_DISCARD_REASON), Some(0));
        assert_eq!(crash_loss("kernel capture loss"), Some(21));
    }

    #[test]
    fn legacy_metadata_is_not_recorded() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        store.record_commands = true;
        store.set_legacy_metadata(true);
        let mut w = Written::default();
        store.meta(&exec(7, 0xabc, 3), &mut w).expect("meta");
        store
            .args(&command(7, 0), b"true", false, &mut w)
            .expect("args");
        store.sync().expect("sync");
        assert_eq!((w.frames, w.skipped), (0, 2));
        assert!(host(root.path()).is_empty());
    }

    #[test]
    fn a_recording_opens_with_one_more_frame_for_an_environment_or_a_pending_gap() {
        let open_with = |environment: Option<&str>, lost: bool| {
            let root = tempfile::tempdir().expect("tempdir");
            let mut store = opened(root.path());
            let mut w = Written::default();
            if lost {
                store.byte_drops(1, None, 0, &mut w).expect("loss");
            }
            let h = header(10, 1, PTY_TYPE_SLAVE, 1, 1);
            let count = wrote(&mut store, &mut w, |s, w| {
                s.bytes_from(&h, b"$ ", environment, w).expect("bytes");
            });
            let late = wrote(&mut store, &mut w, |s, w| {
                s.environment(&h, Some("LATE=1"), w).expect("late look");
            });
            store.sync().expect("sync");
            let kinds: Vec<_> = frames(&terminal_dirs(root.path())[0])
                .into_iter()
                .map(|frame| match frame.body {
                    Some(Body::Marker(marker)) => marker.reason,
                    Some(Body::Gap(_)) => "gap".into(),
                    _ => "other".into(),
                })
                .filter(|kind| kind != "other")
                .collect();
            (count, late, kinds)
        };
        let (plain, late, kinds) = open_with(None, false);
        assert_eq!((late, kinds), (1, vec!["LATE=1".to_owned()]));
        assert_eq!(
            open_with(Some(""), false),
            (plain, 1, vec!["LATE=1".to_owned()])
        );
        assert_eq!(
            open_with(Some("A=1"), false),
            (plain + 1, 0, vec!["A=1".to_owned()])
        );
        let (after_loss, _, kinds) = open_with(None, true);
        assert_eq!((after_loss, kinds[0].as_str()), (plain + 1, "gap"));
    }

    #[test]
    fn a_tty_object_bound_under_another_index_is_not_resumed_after_a_restart() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        let mut store = opened(root.path());
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 4, PTY_TYPE_SLAVE, 2, 1), b"b", &mut w)
            .expect("bytes");
        assert_eq!((w.terminals_seen, w.terminals_resumed), (1, 0));
        assert_eq!(terminal_dirs(root.path()).len(), 2);
    }

    #[test]
    fn an_owner_record_names_the_proxy_and_its_start() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        let mut w = Written::default();
        store
            .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .expect("bytes");
        let ctty = MetaEvent {
            kind: ttx_bpf_event::KIND_CTTY,
            uid: 1000,
            ..release(0xabc, 3)
        };
        store.meta(&ctty, &mut w).expect("ctty");
        store.note_proxy_start(0xabc, 77, 1234);
        let released = wrote(&mut store, &mut w, |s, w| {
            s.meta(&release(0xabc, 3), w).expect("release");
        });
        assert_eq!(released, 2, "the owner record and the release");
        store.sync().expect("sync");
        let got = owners(root.path());
        assert_eq!((got[0].proxy_pid, got[0].proxy_start), (77, 1234));
    }

    #[test]
    fn handoffs_and_terminal_claims_are_recorded_and_unknown_events_skipped() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        let mut w = Written::default();
        let of = |kind| MetaEvent {
            kind,
            target_pgrp: 9,
            ret: 3,
            ..release(0xabc, 3)
        };
        for kind in [ttx_bpf_event::KIND_HANDOFF, ttx_bpf_event::KIND_CTTY, 250] {
            store.meta(&of(kind), &mut w).expect("meta");
        }
        store.sync().expect("sync");
        assert_eq!((w.frames, w.skipped), (2, 1));
        let recorded = host(root.path());
        assert!(matches!(&recorded[0].body, Some(Body::Handoff(h))
            if h.target_pgrp == 9 && h.ret == 3 && h.tty.as_ref().map(|t| t.tty_ptr) == Some(0xabc)));
        assert!(matches!(&recorded[1].body, Some(Body::Ctty(c))
            if c.tty.as_ref().map(|t| t.index) == Some(3)));
    }

    #[test]
    fn an_unrecorded_exit_forgets_its_command_and_other_unrecorded_events_do_not() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        store
            .args(&command(7, 0), b"true", false, &mut w)
            .expect("args");
        let hidden = MetaEvent { ret: 1, ..exit(7) };
        let unrecorded = wrote(&mut store, &mut w, |s, w| s.meta(&hidden, w).expect("exit"));
        assert_eq!((unrecorded, w.skipped), (0, 1));
        let reused = wrote(&mut store, &mut w, |s, w| {
            s.meta(&exit(7), w).expect("exit")
        });
        assert_eq!(reused, 1, "only the host's: the command was forgotten");

        store
            .args(&command(9, 0), b"true", false, &mut w)
            .expect("args");
        store.set_private(0x77, true);
        store.meta(&exec(9, 0x77, 1), &mut w).expect("private exec");
        assert_eq!(w.skipped, 2);
        let kept = wrote(&mut store, &mut w, |s, w| {
            s.meta(&exit(9), w).expect("exit")
        });
        assert_eq!(kept, 2, "the run's copy and the host's");
    }

    #[test]
    fn a_run_names_its_launchers_terminal_and_the_recording_bound_to_it() {
        let run_of = |parent_tty: u64| {
            let root = tempfile::tempdir().expect("tempdir");
            let mut store = opened(root.path());
            store.record_commands = true;
            let mut w = Written::default();
            let id = store
                .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1), b"$ ", &mut w)
                .expect("bytes")
                .expect("id");
            store
                .args(&command(7, parent_tty), b"true", false, &mut w)
                .expect("args");
            store.sync().expect("sync");
            let run = fs::read_dir(root.path().join("runs/1000"))
                .expect("runs")
                .flatten()
                .next()
                .expect("a run")
                .path();
            let Some(Body::Run(run)) = frames(&run).remove(0).body else {
                panic!("run frame");
            };
            let tty = run.launcher_tty.map(|tty| (tty.tty_ptr, tty.index));
            (tty, run.terminal == id.to_bytes())
        };
        assert_eq!(run_of(0xabc), (Some((0xabc, 3)), true));
        assert_eq!(run_of(0xdef), (Some((0xdef, -1)), false));
        assert_eq!(run_of(0), (None, false));
    }

    #[test]
    fn a_lost_notice_covers_files_registered_by_the_argument_pass() {
        use std::os::unix::fs::MetadataExt;
        use ttx_log::piped::{Found, find};

        let root = tempfile::tempdir().unwrap();
        let run = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.runs.piped = Some(crate::piped::Piped::new(64));
        let out = tempfile::NamedTempFile::new().unwrap();
        fs::write(out.path(), b"abcdef").unwrap();
        let uid = out.as_file().metadata().unwrap().uid();
        let follow = |store: &mut Store, cid| {
            store.runs.piped.as_mut().unwrap().follow(
                cid,
                (
                    50,
                    crate::server::run_activity::RunKey {
                        uid,
                        id: Id::from_u128(1),
                    },
                ),
                run.path().into(),
                &[v1::Stdio {
                    fd: 1,
                    kind: v1::stdio::Kind::File.into(),
                    ..Default::default()
                }],
                [Some(out.as_file().try_clone().unwrap()), None],
            );
        };
        let drain = |store: &mut Store, cid, lost| {
            assert!(store.prepare_pipe_output(true, lost));
            let piped = store.runs.piped.as_mut().unwrap();
            piped.data(1, cid, 0, 0, b"ab");
            piped.end(2, cid, 0, 6);
            let Found::Piped(kept) = find(run.path(), cid, 0) else {
                panic!("missing output for {cid}");
            };
            assert_eq!(kept.seen(), Some(6));
            kept.kept()
        };

        // A pinned backlog can include a loss before the first counter sample.
        follow(&mut store, 1);
        assert_eq!(drain(&mut store, 1, 7), 2);

        // A busy ARG reservation holds up OUT. The next pass registers the writer.
        assert!(!store.prepare_pipe_output(false, 8));
        follow(&mut store, 2);
        assert_eq!(drain(&mut store, 2, 8), 2);

        // Later files are still recoverable once the counter is stable.
        follow(&mut store, 3);
        assert_eq!(drain(&mut store, 3, 8), 6);

        // The replacement map counts from zero.
        store.args_lost([9, 0, 0]);
        store.reset_rings();
        assert_eq!(store.args_dropped(), None);
        follow(&mut store, 4);
        assert_eq!(drain(&mut store, 4, 1), 2);
    }

    #[test]
    fn piped_output_and_its_end_reach_the_followed_command() {
        use ttx_log::piped::Found;

        let root = tempfile::tempdir().expect("tempdir");
        let run = tempfile::tempdir().expect("run");
        let mut store = opened(root.path());
        let mut piped = crate::piped::Piped::new(64);
        let pipe = v1::Stdio {
            fd: 1,
            kind: v1::stdio::Kind::Pipe.into(),
            ..Default::default()
        };
        // SAFETY: getuid cannot fail.
        let uid = unsafe { libc::getuid() };
        piped.follow(
            5,
            (
                50,
                crate::server::run_activity::RunKey {
                    uid,
                    id: Id::from_u128(1),
                },
            ),
            run.path().into(),
            std::slice::from_ref(&pipe),
            [None, None],
        );
        store.runs.piped = Some(piped);
        let chunk = |offset, flags| ttx_bpf_event::OutHeader {
            version: ttx_bpf_event::OUT_VERSION,
            len: 3,
            ts_ns: 1,
            cid: 5,
            offset,
            tgid: 50,
            slot: 0,
            flags,
            reserved: 0,
        };
        store.out(&chunk(0, 0), b"abc");
        store.out(&chunk(3, ttx_bpf_event::OUT_END), b"");
        let Found::Piped(kept) = ttx_log::piped::find(run.path(), 5, 0) else {
            panic!("not kept");
        };
        assert_eq!(kept.text(|_| Vec::new()), b"abc");
        assert_eq!(kept.seen(), Some(3));
    }

    #[test]
    fn a_marker_goes_to_the_host_and_to_its_terminal_when_one_is_open() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = opened(root.path());
        let mut w = Written::default();
        store
            .bytes(&header(10, 1, PTY_TYPE_SLAVE, 1, 1), b"$ ", &mut w)
            .expect("bytes");
        let marker = |kind: &str, tty_ptr| v1::Marker {
            kind: kind.into(),
            tty: Some(v1::TtyRef { tty_ptr, index: 1 }),
            ..v1::Marker::default()
        };
        let open = wrote(&mut store, &mut w, |s, w| {
            s.marker(&marker("open", 10), w).expect("marker")
        });
        let closed = wrote(&mut store, &mut w, |s, w| {
            s.marker(&marker("closed", 11), w).expect("marker")
        });
        assert_eq!((open, closed), (2, 1));
        store.sync().expect("sync");
        let kinds = |frames: Vec<v1::Frame>| -> Vec<String> {
            frames
                .into_iter()
                .filter_map(|frame| match frame.body {
                    Some(Body::Marker(marker)) => Some(marker.kind),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(kinds(frames(&terminal_dirs(root.path())[0])), ["open"]);
        assert_eq!(kinds(host(root.path())), ["open", "closed"]);
    }

    #[test]
    fn a_loss_writes_one_gap_per_open_or_resumable_recording_and_one_on_the_host() {
        let root = tempfile::tempdir().expect("tempdir");
        run(root.path(), "boot", |_| {});
        let mut store = opened(root.path());
        let mut w = Written::default();
        store
            .bytes(&header(10, 1, PTY_TYPE_SLAVE, 2, 1), b"$ ", &mut w)
            .expect("bytes");
        let lost = wrote(&mut store, &mut w, |s, w| {
            s.byte_drops(3, None, 0, w).expect("loss")
        });
        assert_eq!(lost, 3);
        let events = wrote(&mut store, &mut w, |s, w| s.meta_gap(1, 4, w).expect("gap"));
        assert_eq!(events, 1);
    }

    #[test]
    fn a_restart_drops_only_released_bindings_and_all_of_them_after_lost_events() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut w = Written::default();
        let mut store = opened(root.path());
        for (ptr, index) in [(0xa, 1), (0xb, 2)] {
            store
                .bytes(&header(ptr, index, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
                .expect("bytes");
        }
        store.meta(&release(0xa, 1), &mut w).expect("release");
        store.sync().expect("sync");
        let host_dir = root.path().join("host").join("boot");
        assert!(bindings(&host_dir, "another boot").is_empty());
        drop(store);

        let mut store = opened(root.path());
        assert_eq!(store.known.keys().copied().collect::<Vec<_>>(), [0xb]);
        // A resumable binding survives a sync until its recording is deleted.
        store.sync().expect("sync");
        assert_eq!(store.bindings(), 1);
        let recording = store.known[&0xb].id.to_string();
        ttx_log::tombstone::bury(&root.path().join("terminals").join(recording), "deleted\n")
            .expect("bury");
        store.sync().expect("sync");
        assert_eq!(store.bindings(), 0);
        drop(store);

        let mut store = opened(root.path());
        assert_eq!(store.bindings(), 1, "the host log still binds it");
        store.meta_gap(1, 9, &mut w).expect("gap");
        store.sync().expect("sync");
        drop(store);
        assert_eq!(opened(root.path()).bindings(), 0);
    }

    #[test]
    fn a_replay_reads_the_same_from_the_frames_kept_beside_finished_segments() {
        let host = tempfile::tempdir().expect("tempdir");
        let window = [7u8; 16];
        let at = |mono_ns| {
            Some(v1::Time {
                mono_ns,
                ..Default::default()
            })
        };
        let tty = |tty_ptr, index| Some(v1::TtyRef { tty_ptr, index });
        let terminal = |mono_ns, boot: &str, id: u128, ptr| v1::Frame {
            time: at(mono_ns),
            body: Some(Body::Terminal(v1::Terminal {
                id: Id::from_u128(id).to_bytes().to_vec(),
                boot_id: boot.into(),
                tty: tty(ptr, 3),
                ..Default::default()
            })),
        };
        let release = |mono_ns, ptr| v1::Frame {
            time: at(mono_ns),
            body: Some(Body::Release(v1::Release { tty: tty(ptr, 3) })),
        };
        let gap = |mono_ns, reason: &str, crash_window: &[u8]| v1::Frame {
            time: at(mono_ns),
            body: Some(Body::Gap(v1::Gap {
                reason: reason.into(),
                crash_window: crash_window.to_vec(),
                kernel_byte_map: 5,
                kernel_output_total: mono_ns,
                ..Default::default()
            })),
        };
        let passed_over = |mono_ns| v1::Frame {
            time: at(mono_ns),
            body: Some(Body::Exit(v1::Exit::default())),
        };
        let segment = |n: u128, frames: &[v1::Frame]| {
            let id = Id::from_u128(n);
            let path = host.path().join(format!("{id}.seg"));
            let mut w = ttx_log::Writer::create(&path, id).expect("segment");
            for frame in frames {
                w.append(&ttx_frame::encode(frame)).expect("append");
            }
            w.sync().expect("sync");
            path
        };
        // Bound before a crash boundary, which forgets it; then bound, released, bound
        // out of order by their stamps, with a meta gap and another boot's terminal between.
        let first = segment(
            1,
            &[
                terminal(10, "boot", 1, 0xa),
                passed_over(11),
                gap(12, UNCLEAN_GAP, &window),
                terminal(30, "boot", 2, 0xb),
                passed_over(31),
            ],
        );
        let second = segment(
            2,
            &[
                release(25, 0xb),
                terminal(40, "other boot", 3, 0xc),
                gap(41, ttx_frame::OUTPUT_DISCARD_REASON, &window),
                terminal(50, "boot", 4, 0xd),
                gap(45, META_GAP, &[]),
                passed_over(60),
            ],
        );
        segment(3, &[terminal(70, "boot", 5, 0xe), passed_over(71)]);
        let read = |window: Option<&[u8; 16]>, map_id| {
            let r = replay(host.path(), "boot", true, window, map_id).expect("replay");
            let mut bound: Vec<_> = r.bindings.into_iter().collect();
            bound.sort_by_key(|(ptr, _)| *ptr);
            (bound, r.committed, r.discard_committed, r.kernel_output)
        };
        let sidecar = |segment: &Path| segment.with_extension("bind");
        assert!(!sidecar(&first).exists());
        let cold = [read(None, None), read(Some(&window), Some(5))];
        assert_eq!(
            cold[0].0,
            [0xd, 0xe].map(|ptr: u64| {
                let id = if ptr == 0xd { 4 } else { 5 };
                (
                    ptr,
                    Known {
                        id: Id::from_u128(id),
                        index: 3,
                    },
                )
            })
        );
        assert_eq!((cold[1].1, cold[1].2, cold[1].3), (true, true, 45));
        // The finished segments now have their frames beside them; the newest never does.
        assert!(sidecar(&first).is_file() && sidecar(&second).is_file());
        assert!(
            !host
                .path()
                .join(format!("{}.bind", Id::from_u128(3)))
                .exists()
        );
        let warm = || [read(None, None), read(Some(&window), Some(5))];
        // Read from them: the segments themselves may be unreadable now.
        let whole = fs::read(&first).expect("first");
        let mut torn = whole.clone();
        let last = torn.len() - 1;
        torn[last] ^= 0xff;
        fs::write(&first, &torn).expect("damage the segment, its length kept");
        assert_eq!(warm(), cold, "the sidecar is read, not the segment");
        fs::write(&first, &whole).expect("restore");
        // A sidecar that cannot be trusted is no sidecar: damaged, cut at a frame, made
        // from a segment of another length, or by another version.
        let kept = fs::read(sidecar(&first)).expect("sidecar");
        let mut damaged = kept.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 0xff;
        fs::write(sidecar(&first), &damaged).expect("damage");
        assert_eq!(warm(), cold, "damaged");
        assert_eq!(fs::read(sidecar(&first)).expect("made again"), kept);
        // Another segment's, though sound and of this length, is not this one's.
        fs::remove_file(sidecar(&first)).expect("drop");
        let mut w = ttx_log::Writer::create(&sidecar(&first), Id::from_u128(2)).expect("other");
        let mut header = BIND_VERSION.to_le_bytes().to_vec();
        header.extend_from_slice(&(whole.len() as u64).to_le_bytes());
        header.extend_from_slice(&0u64.to_le_bytes());
        w.append(&header).expect("header");
        w.sync().expect("sync");
        drop(w);
        assert_eq!(warm(), cold, "another segment's");
        // Sound in itself, but not to be trusted: fewer frames than it says, made from a
        // segment of another length, or by another version. Each would bind nothing.
        let forged = |version: u32, len: u64, count: u64| {
            fs::remove_file(sidecar(&first)).expect("drop");
            let mut w = ttx_log::Writer::create(&sidecar(&first), Id::from_u128(1)).expect("new");
            let mut header = version.to_le_bytes().to_vec();
            header.extend_from_slice(&len.to_le_bytes());
            header.extend_from_slice(&count.to_le_bytes());
            w.append(&header).expect("header");
            w.sync().expect("sync");
        };
        let len = whole.len() as u64;
        forged(BIND_VERSION, len, 3);
        assert_eq!(warm(), cold, "cut short");
        forged(BIND_VERSION, len + 1, 0);
        assert_eq!(warm(), cold, "another length");
        forged(BIND_VERSION + 1, len, 0);
        assert_eq!(warm(), cold, "another version");
        // Each was made again from its segment.
        assert_eq!(fs::read(sidecar(&first)).expect("made again"), kept);
        // With nowhere to write one, the answer is the same.
        fs::remove_file(sidecar(&second)).expect("drop");
        let mode = fs::metadata(host.path()).expect("mode").permissions();
        fs::set_permissions(
            host.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o555),
        )
        .expect("read-only");
        let read_only = warm();
        fs::set_permissions(host.path(), mode).expect("writable");
        assert_eq!(read_only, cold, "nowhere to keep one");
    }

    #[test]
    fn a_host_segment_a_replay_cannot_read_whole_gets_no_frames_kept_beside_it() {
        let host = tempfile::tempdir().expect("tempdir");
        let timed = ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time::default()),
            body: Some(Body::Exit(v1::Exit::default())),
        });
        let segment = |n: u128, payloads: &[&[u8]]| {
            let id = Id::from_u128(n);
            let path = host.path().join(format!("{id}.seg"));
            let mut w = ttx_log::Writer::create(&path, id).expect("segment");
            for payload in payloads {
                w.append(payload).expect("append");
            }
            w.sync().expect("sync");
            path
        };
        // Sound as a segment to its end, but its last frame is no frame; and one torn.
        let undecodable = segment(1, &[&timed, &[0xff, 0xff, 0xff]]);
        let torn = segment(2, &[&timed, &timed]);
        let mut bytes = fs::read(&torn).expect("torn");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&torn, bytes).expect("tear");
        segment(3, &[&timed]);
        for _ in 0..2 {
            assert!(replay(host.path(), "boot", true, None, None).is_none());
            assert!(replay(host.path(), "boot", false, None, None).is_some());
            assert!(!undecodable.with_extension("bind").exists());
            assert!(!torn.with_extension("bind").exists());
        }
    }
}
