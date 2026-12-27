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

mod bindings;
mod durable;
mod exclusions;
mod holds;
mod launch;
mod scripts;

pub(crate) use launch::Queued;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tonic::Status;
use ttx_bpf_event::{ByteHeader, ECHO, ICANON, MetaEvent, PTY_TYPE_MASTER, PTY_TYPE_SLAVE};
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::queue::Mark;
use ttx_log::{Handle, Queue, Rotating};

use crate::aside::Shortly;
use crate::receipts::{self, Receipts};
use crate::relay_input::{Relay, RelayInputs};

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

    /// What each segment states before anything else: see [`Store::state_relays`].
    relays: Option<v1::Relays>,
}

impl Segment {
    /// A new segment in `dir`, written through `queue` if there is one.
    fn open(queue: Option<&Arc<Queue>>, dir: &Path) -> io::Result<Segment> {
        Ok(Self::new(Rotating::open_through(queue, dir)?, None))
    }

    /// A new segment of the observed terminal recorded in `dir`, stating `relays`.
    fn of_terminal(
        queue: Option<&Arc<Queue>>,
        dir: &Path,
        relays: Option<&v1::Relays>,
    ) -> io::Result<Segment> {
        // Two full 4 KiB joins fit together with their framing and writer metadata.
        let inner = Rotating::open_with_frame_room(queue, dir, 256)?;
        Ok(Self::new(inner, relays))
    }

    fn new(mut inner: Rotating, relays: Option<&v1::Relays>) -> Segment {
        inner.leave_syncs();
        Segment {
            inner,
            last: None,
            encoded: Vec::new(),
            relays: relays.cloned(),
        }
    }

    /// Before a frame of time `time`: what a segment with none yet states first.
    fn head(&mut self, time: Option<v1::Time>) -> io::Result<()> {
        let Some(relays) = self.relays.as_ref().filter(|_| self.inner.is_fresh()) else {
            return Ok(());
        };
        let frame = v1::Frame {
            time,
            body: Some(Body::Relays(relays.clone())),
        };
        ttx_frame::encode_into(&frame, &mut self.encoded);
        self.inner
            .append(time.map(|t| t.unix_ns / 1_000_000), &self.encoded)
    }

    /// Append a frame already encoded, dated `time`, telling `before` where it goes.
    fn append_with(
        &mut self,
        time: v1::Time,
        payload: &[u8],
        before: impl FnOnce(Id, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        injected()?;
        self.head(Some(time))?;
        self.inner
            .append_with(Some(time.unix_ns / 1_000_000), payload, before)?;
        self.last = Some(time);
        Ok(())
    }

    /// Append a frame already encoded, dated `time`.
    fn append_encoded(&mut self, time: v1::Time, payload: &[u8]) -> io::Result<()> {
        injected()?;
        self.head(Some(time))?;
        self.inner.append(Some(time.unix_ns / 1_000_000), payload)?;
        self.last = Some(time);
        Ok(())
    }

    fn append(&mut self, frame: &v1::Frame) -> io::Result<()> {
        injected()?;
        self.head(frame.time)?;
        let key = frame.time.map(|t| t.unix_ns / 1_000_000);
        ttx_frame::encode_into(frame, &mut self.encoded);
        self.inner.append(key, &self.encoded)?;
        self.last = frame.time;
        Ok(())
    }

    /// Leader metadata belongs to this recording. The host log can outlive deletion.
    fn leader_marker(
        &mut self,
        time: v1::Time,
        kind: &str,
        reason: &str,
        w: &mut Written,
    ) -> io::Result<()> {
        self.append(&v1::Frame {
            time: Some(time),
            body: Some(Body::Marker(v1::Marker {
                kind: kind.into(),
                reason: reason.to_owned(),
                ..v1::Marker::default()
            })),
        })?;
        w.frames += 1;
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

    /// Flush it, and add to `files` what is to be put on disk of it.
    fn hand_over(&mut self, files: &mut Vec<Handle>) -> io::Result<()> {
        injected()?;
        self.inner.hand_over(files)
    }
}

/// A restart's duplicates, carried into the next journal for this byte map.
struct Duplicates {
    map: u32,
    receipts: Vec<receipts::Receipt>,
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
    binding: Known,
    segment: Segment,
    last_seen: Instant,
    /// The slave's line flags and window size as last recorded in the
    /// segment; `None` until its first state frame.
    state: Option<v1::State>,
    /// What was last recorded as holding it ([`Store::held`]).
    held: Option<v1::Held>,
    /// The validated session leader's container when this recording began.
    container: Option<String>,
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
/// How long capture waits for slow looks at environments: [`Shortly`].
/// The tests here are of what the look answers, which a busy machine can be later with.
const ENVIRONMENT_WAIT: Duration = Duration::from_millis(if cfg!(test) { 5000 } else { 10 });

/// The last recorded binding of a tty object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    id: Id,
    index: i32,
    subtype: u32,
    bound_ns: u64,
    /// Opening stamp for this ID, before any idle reopen or refinement.
    first_bound_ns: u64,
}

impl Known {
    fn frame(
        self,
        ptr: u64,
        clock: &Clock,
        boot_id: &str,
        origin: &Option<v1::Origin>,
    ) -> v1::Frame {
        v1::Frame {
            time: Some(clock.time(self.bound_ns)),
            body: Some(Body::Terminal(v1::Terminal {
                id: self.id.to_bytes().to_vec(),
                boot_id: boot_id.to_owned(),
                tty: Some(v1::TtyRef {
                    tty_ptr: ptr,
                    index: self.index,
                }),
                subtype: self.subtype,
                origin: origin.clone(),
                ..v1::Terminal::default()
            })),
        }
    }
}

/// Losses a store counts itself, each a number and the bytes known of it.
#[derive(Debug, Default)]
pub(crate) struct Missed {
    /// Records dropped in an outage.
    pub(crate) storage: (u64, u64),

    /// Ends without a clean stop.
    pub(crate) crash: (u64, u64),

    /// Terminal writes whose terminal was not certain.
    pub(crate) uncertain: (u64, u64),
}

pub struct Store {
    root: PathBuf,
    /// See [`Store::state_relays`].
    relays: Option<v1::Relays>,
    boot_id: String,
    clock: Clock,
    host: Segment,
    /// The commands launchers start without a terminal, a recording per launcher.
    pub(crate) runs: crate::runs::Runs,
    /// Whether those are recorded at all (`--record-commands`): off, what the kernel still
    /// sends, from programs loaded with another setting, is dropped here.
    pub record_commands: bool,
    /// The scripts given to `ssh` to look at, where they are kept (`ssh_scripts`).
    pub(crate) scripts: Option<crate::script::Scripts>,
    /// What tells whether a relay reads its terminal; none in a store no daemon captures to.
    pub(crate) relay_inputs: Option<RelayInputs>,
    /// Reads the environment of a terminal's leader, by its directory in `/proc`.
    pub(crate) environments: Shortly<File, Option<String>>,
    /// Where this store records (the machine and host), for the frames that name a
    /// terminal; none in a store opened without one.
    pub(crate) origin: Option<v1::Origin>,
    /// The kernel's counts, as last read, of commands its queue had no room for and of
    /// private processes it had no room to mark.
    args_lost: Option<[u64; 3]>,
    /// What this store could not keep, until the daemon's totals take it.
    pub(crate) missed: Missed,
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
    /// Held processes whose exec was missed. A pts number from /proc
    /// may name several terminals across devpts instances. Keep every
    /// candidate covered until an exec identifies the object or the task exits.
    spans_by_index: HashMap<u32, i32>,
    /// While an index is ambiguous, each candidate must withhold its text.
    tentative: HashMap<(u32, u64), Id>,
    /// Inherited markers whose exits may have been read by a dead daemon.
    /// First allow earlier queued writes and exits to run in timestamp order.
    missing_exits: Option<(u64, HashSet<u32>)>,
    pinned_holds: Option<holds::Holds>,
    /// Held execs taken off the old metadata ring, newest first. Older
    /// output can still be waiting on the byte ring when they are read.
    held_starts: Vec<(u64, u32, i32)>,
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
    /// Recordings that ended, whose last frames were queued before this and are not all written.
    closing: HashMap<Id, Mark>,
    /// Storage failing: since when, and how many records were dropped.
    /// Nothing is written meanwhile; the host's gap, synced, ends it.
    outage: Option<(v1::Time, u64, u64)>,
    /// Recordings still owed the storage outage gap.
    interrupted: HashSet<Id>,
    receipts: Option<Receipts>,
    /// The receipts' queue, which every terminal segment's writes to the kernel wait on.
    journal: receipts::Journal,
    /// Receipts still to carry after a restart. The reader owns the skip positions.
    replay: Option<Duplicates>,
    byte_map_id: u32,
    /// With the output bytes it alone tells of: the kernel's own are counted from its counters.
    pending_crash: Option<(v1::Frame, u64)>,
    storage_boundary_written: bool,
    uncertain_bindings: HashMap<u64, Id>,
    discarded_output: u64,
    discarded_writes: u64,
    discard_terminals: HashSet<Id>,
    committed_discard: Option<Id>,
    legacy_metadata: bool,

    /// Behind all that holds segments: as they are dropped, what they still hold is written.
    durable: durable::Durable,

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
    /// A terminal claim or exec can precede the first recorded byte.
    before_bytes: Option<(i32, u64)>,
    /// Per session leader on it: the real uid at each of its execs, and
    /// its uid when it took the terminal.
    leaders: HashMap<u32, (std::collections::BTreeSet<u32>, Option<u32>)>,
    proxy: ProxyEvidence,
}

/// First output (including after an idle close) can supply a start time.
/// Release can name just a PID. A conflict must survive further sightings
/// or deletion could match a different process by PID alone.
#[derive(Default)]
enum ProxyEvidence {
    #[default]
    Unknown,
    Observed {
        pid: u32,
        // A missed lookup (None) can contradict a later PID, but cannot
        // establish a link alone. Release confirms at least the PID (Some(0)).
        start: Option<u64>,
    },
    Conflicting,
}

impl ProxyEvidence {
    fn observe(&mut self, pid: u32, start: Option<u64>) {
        match self {
            Self::Unknown => *self = Self::Observed { pid, start },
            Self::Observed {
                pid: old,
                start: born,
            } if *old == pid => {
                if let (Some(a), Some(b)) = (*born, start)
                    && a != 0
                    && b != 0
                    && a != b
                {
                    *self = Self::Conflicting;
                } else {
                    *born = (*born).max(start);
                }
            }
            _ => *self = Self::Conflicting,
        }
    }

    fn identity(self) -> (u32, u64) {
        match self {
            Self::Observed {
                pid,
                start: Some(start),
            } => (pid, start),
            _ => (0, 0),
        }
    }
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
        let host = Segment::open(None, &host_dir)?;
        let runs = crate::runs::Runs::new(root, boot_id.clone());
        let durable = durable::Durable::since(clock.current());
        Ok(Store {
            runs,
            record_commands: false,
            scripts: None,
            relay_inputs: None,
            environments: Shortly::new(
                "the environment of a terminal's shell",
                crate::environment_of,
                ENVIRONMENT_WAIT,
            ),
            origin: None,
            args_lost: None,
            missed: Missed::default(),
            out_lost: 0,
            root: root.to_path_buf(),
            relays: None,
            boot_id,
            clock,
            host,
            terminals: Default::default(),
            pending_gap: None,
            private: HashSet::new(),
            spans: HashMap::new(),
            spans_by_index: HashMap::new(),
            tentative: HashMap::new(),
            missing_exits: None,
            pinned_holds: None,
            held_starts: Vec::new(),
            owners: HashMap::new(),
            // Resumed recordings saw execs this run did not.
            ownerless: known.keys().copied().collect(),
            open_ids: Default::default(),
            open_dirty: true,
            closing: HashMap::new(),
            observed: HashMap::new(),
            observed_drops: (0, 0),
            scratch: OutputScratch::default(),
            pass_began: Instant::now(),
            outage: None,
            interrupted: HashSet::new(),
            receipts: None,
            journal: receipts::Journal::default(),
            replay: None,
            byte_map_id: 0,
            pending_crash: None,
            storage_boundary_written: false,
            uncertain_bindings: HashMap::new(),
            discarded_output: 0,
            discarded_writes: 0,
            discard_terminals: HashSet::new(),
            committed_discard: None,
            legacy_metadata: false,
            durable,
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
                "ttxd: the output of {} commands, or of processes they started, went unkept: \
                 the kernel could not add them to the commands it follows",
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
                self.interrupted.insert(t.binding.id);
                let _ = t.segment.hand_over(&mut self.durable.round.files);
            }
            let failed = self.end_rounds();
            self.known.clear();
            self.open_dirty = true;
            self.owners.clear();
            self.ownerless.clear();
            self.tentative.clear();
            let (since, unsynced) = failed.unwrap_or((self.clock.current(), 0));
            self.outage = Some((since, 0, 0));
            self.storage_boundary_written = false;
            // No receipt tells of what a round held any more: all of it counts.
            self.lost_output(usize::try_from(unsynced).unwrap_or(usize::MAX));
            // Receipts the syncs above could not write: their output waited behind them.
            let unwritten = self.journal.discard_pending();
            self.lost_output(usize::try_from(unwritten).unwrap_or(usize::MAX));
            // Last: until here a write that failed keeps those behind it from the disk.
            self.reset_writes();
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
            self.missed.storage.0 += 1;
        }
    }

    /// Count output skipped before any attempt to write it, excluding input.
    pub fn lost_output(&mut self, len: usize) {
        if let Some((_, _, bytes)) = &mut self.outage {
            *bytes = bytes.saturating_add(len as u64);
            self.missed.storage.1 = self.missed.storage.1.saturating_add(len as u64);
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
        // The last try may have failed there.
        self.reset_writes();
        self.host.sync()?;
        self.persist_pending_crash()?;
        let buffered = if let Some(r) = &self.receipts {
            let id = r.window();
            let host = self.root.join("host").join(&self.boot_id);
            let reported = self.committed_discard == Some(id)
                || replay(&host, &self.boot_id, false, &[id], None)
                    .is_some_and(|scan| !scan.discarded.is_empty());
            if reported {
                // Their own gap can be read back, though something after it failed.
                self.count_discards();
                None
            } else {
                r.pending_loss(&self.root)?.windows.pop()
            }
        } else {
            None
        };
        let (window, buffered) = buffered.map_or((None, 0), |lost| {
            self.interrupted.extend(lost.terminals);
            (Some(lost.window.to_bytes()), lost.bytes)
        });
        self.interrupted
            .extend(self.discard_terminals.iter().copied());
        let now = self.clock.current();
        let mut terminal_gap = recovery_gap(
            now,
            Some(since),
            lost,
            "storage unavailable (host-wide record count)",
        );
        let without_receipts = if self.receipts.is_none() {
            self.discarded_output
        } else {
            0
        };
        if let Some(Body::Gap(g)) = &mut terminal_gap.body {
            g.lost_output_bytes = Some(
                bytes
                    .saturating_add(buffered)
                    .saturating_add(without_receipts),
            );
            if let Some(window) = window {
                g.crash_window = window.to_vec();
            }
        }
        while let Some(&id) = self.interrupted.iter().next() {
            let dir = self.root.join("terminals").join(id.to_string());
            if !window.is_some_and(|window| newest_has_crash_boundary(&dir, &window)) {
                self.record_boundary(id, &terminal_gap)?;
            }
            self.interrupted.remove(&id);
        }
        let mut host_gap = terminal_gap;
        if let Some(Body::Gap(g)) = &mut host_gap.body {
            g.reason = STORAGE_GAP.into();
            // It tells of the windows before this one too, also where the discards' own gap
            // named this one already.
            if let Some(receipts) = &self.receipts {
                g.crash_window = receipts.window().to_bytes().to_vec();
            }
        }
        self.host.append(&host_gap)?;
        self.host.sync()?;
        self.storage_boundary_written = true;
        // Discards no gap told of yet are in this one: they count as storage's, and only so.
        self.missed.storage.1 += buffered + without_receipts;
        self.discarded_output = 0;
        self.discarded_writes = 0;
        self.discard_terminals.clear();
        w.frames += 1;
        self.finish_outage(lost)
    }

    fn finish_outage(&mut self, lost: u64) -> io::Result<Option<u64>> {
        if let Some(receipts) = self.receipts.as_mut() {
            receipts.checkpoint()?;
            // The gap tells of all before.
            receipts.retire()?;
        }
        self.begin_window();
        self.outage = None;
        Ok(Some(lost))
    }

    /// Close pre-crash recordings explicitly without reusing their tty bindings.
    pub fn end_unclean(&mut self, loss: receipts::Loss) -> io::Result<Option<u64>> {
        let host = self.root.join("host").join(&self.boot_id);
        let windows: Vec<_> = loss.windows.iter().map(|lost| lost.window).collect();
        let report = replay(
            &host,
            &self.boot_id,
            false,
            &windows,
            loss.kernel.map(|k| k.0),
        )
        .unwrap_or_default();
        // A torn tail voids every binding. The complete earlier frames
        // still identify recordings whose rules must be carried forward.
        if self.pinned_holds.is_some() && self.known.is_empty() {
            self.inherit_notes(&report.bindings)?;
        }
        self.interrupted
            .extend(report.bindings.into_values().map(|k| k.id));
        self.forget_all()?;
        let last = windows.len().checked_sub(1);
        if last.is_some() && report.told == last {
            self.interrupted.clear();
            return Ok(loss
                .kernel
                .map(|_| report.kernel_output.max(loss.kernel_base)));
        }
        let mut lost_bytes = 0_u64;
        for (n, lost) in loss.windows.into_iter().enumerate() {
            // The gap of an outage tells of the windows before the one that it names too.
            let told = report.told.is_some_and(|told| n <= told) || report.discarded.contains(&n);
            if !told {
                lost_bytes = lost_bytes.saturating_add(lost.bytes);
                self.interrupted.extend(lost.terminals);
            }
        }
        let reason = if last.is_some() {
            COUNTED_CRASH
        } else {
            UNCLEAN_GAP
        };
        let mut frame = recovery_gap(self.clock.current(), None, 0, reason);
        if let Some(Body::Gap(g)) = &mut frame.body
            && let Some(window) = windows.last()
        {
            g.crash_window = window.to_bytes().to_vec();
            g.lost_output_bytes = Some(lost_bytes);
            if let Some((map_id, output_end)) = loss.kernel {
                g.kernel_byte_map = map_id;
                g.kernel_output_total = output_end;
                g.lost_output_bytes = Some(lost_bytes.saturating_add(
                    output_end.saturating_sub(report.kernel_output.max(loss.kernel_base)),
                ));
            }
        }
        self.pending_crash = Some((frame, lost_bytes));
        self.persist_pending_crash()?;
        Ok(loss.kernel.map(|k| k.1))
    }

    fn persist_pending_crash(&mut self) -> io::Result<()> {
        let Some((frame, lost)) = &self.pending_crash else {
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
        // Counted with the gap: until that is on disk, the next start finds the same loss again.
        self.missed.crash.0 += 1;
        self.missed.crash.1 += lost;
        self.pending_crash = None;
        Ok(())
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
        if let Some(replay) = self.replay.as_ref().filter(|r| r.map == map_id) {
            receipts.carry(&replay.receipts)?;
            self.replay = None;
        }
        self.receipts = Some(receipts);
        self.byte_map_id = map_id;
        Ok(())
    }

    /// An unacknowledged item already on disk must be skipped on this
    /// ring and remain recoverable until the next journal accepts it.
    pub fn replay(
        &mut self,
        loss: &mut receipts::Loss,
        ring: &mut receipts::ByteRing,
    ) -> io::Result<()> {
        ring.replay(loss)?;
        if !loss.duplicates.is_empty() {
            self.replay = Some(Duplicates {
                map: ring.map_id,
                receipts: std::mem::take(&mut loss.duplicates),
            });
        }
        Ok(())
    }

    /// Replay and loss counters belong to one generation of kernel maps.
    pub fn reset_rings(&mut self) {
        // No old tty pointer identifies a terminal on replacement hooks.
        // The same rule table can carry over pending starts without the old pointers.
        self.spans.clear();
        self.spans_by_index.clear();
        self.tentative.clear();
        self.missing_exits = None;
        self.pinned_holds = None;
        self.held_starts.clear();
        self.replay = None;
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

    /// The relay commands the daemon is set to. Where they are not the built-in ones, each
    /// segment of an observed terminal opened from here on says so, for the index to go by
    /// what was in force as it was recorded.
    pub fn state_relays(&mut self, commands: &[String]) {
        let built_in = ttx_model::RELAY_COMMANDS;
        let same = built_in.iter().all(|c| commands.iter().any(|own| own == c))
            && commands.iter().all(|own| built_in.contains(&own.as_str()));
        self.relays = (!same).then(|| v1::Relays {
            commands: commands.to_vec(),
        });
    }

    /// Whether `ev` is the start of a relay whose standard input the index has a use for. One
    /// that leads its group is a relay whatever it reads, and one in the session leader's own
    /// group is beneath a shell. Nor is it asked where the terminal's process events are not
    /// recorded, or a rule of root's keeps the command's output out.
    pub(crate) fn wants_relay_input(&self, ev: &MetaEvent) -> bool {
        ev.kind == ttx_bpf_event::KIND_EXEC
            && ev.tty_ptr != 0
            && ev.pgid != ev.tgid
            && ev.pgid != ev.sid
            && ev.ret & ttx_bpf_event::RULE_NO_OUTPUT as i64 == 0
            && self.is_relay(&comm(&ev.comm))
            && !self.legacy_metadata
            && !self.private.contains(&ev.tty_ptr)
            && !self.in_outage()
    }

    /// Whether the relay that `ev` tells of was seen to read its terminal.
    pub(crate) fn reads_terminal(&mut self, ev: &MetaEvent) -> bool {
        let relay = Relay {
            tgid: ev.tgid,
            ts_ns: ev.ts_ns,
            index: ev.tty_index,
        };
        self.relay_inputs
            .as_mut()
            .is_some_and(|inputs| inputs.is_terminal(relay))
    }

    /// Whether the daemon takes the program `comm` for a relay to another terminal.
    fn is_relay(&self, comm: &str) -> bool {
        match &self.relays {
            Some(stated) => stated.commands.iter().any(|own| own == comm),
            None => ttx_model::RELAY_COMMANDS.contains(&comm),
        }
    }

    /// Append a discontinuity in its own segment without reopening the capture. None where the
    /// recording is gone.
    fn boundary(&self, id: Id, frame: &v1::Frame) -> io::Result<Option<Segment>> {
        let dir = self.root.join("terminals").join(id.to_string());
        if !dir.is_dir() || ttx_log::tombstone::is_tombstoned(&dir) {
            return Ok(None);
        }
        let mut segment = Segment::of_terminal(self.durable.queue(), &dir, self.relays.as_ref())?;
        segment.append(frame)?;
        Ok(Some(segment))
    }

    /// Append a discontinuity that ends an outage or a crash, on disk when this returns.
    fn record_boundary(&self, id: Id, frame: &v1::Frame) -> io::Result<()> {
        self.boundary(id, frame)?
            .map_or(Ok(()), |mut segment| segment.sync())
    }

    /// Append a discontinuity, on disk with the next round.
    fn leave_boundary(&mut self, id: Id, frame: &v1::Frame) -> io::Result<()> {
        if let Some(mut segment) = self.boundary(id, frame)? {
            segment.hand_over(&mut self.durable.round.files)?;
            self.leave(Some(id))?;
        }
        Ok(())
    }

    /// How many tty objects have an id to resume.
    pub fn bindings(&self) -> usize {
        self.known.len()
    }

    /// A clean takeover can display an existing ID before the next byte.
    /// This snapshot neither opens segments nor creates live input targets.
    pub(super) fn resumable_ids(&self) -> crate::addr_map::AddrMap<(i32, Id)> {
        self.known
            .iter()
            .map(|(&ptr, k)| (ptr, (k.index, k.id)))
            .collect()
    }

    /// End every terminal, open or resumable: a release may have gone
    /// unseen, so any address could now belong to another tty object. The
    /// next sighting of each gets a fresh id.
    pub fn forget_all(&mut self) -> io::Result<()> {
        self.cut_all_observed("terminal identity was lost");
        self.tentative.clear();
        self.known.clear();
        self.open_dirty = true;
        let mut ended = Vec::new();
        let mut handed = Ok(());
        for (_, mut terminal) in self.terminals.drain() {
            ended.push(terminal.binding.id);
            let this = terminal.segment.hand_over(&mut self.durable.round.files);
            handed = handed.and(this);
        }
        self.leave(ended).and(handed)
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
        self.bytes_from(h, data, None, None, w)
    }

    /// Record a write, including any initial session leader context.
    pub fn bytes_from(
        &mut self,
        h: &ByteHeader,
        data: &[u8],
        environment: Option<&str>,
        container: Option<&str>,
        w: &mut Written,
    ) -> io::Result<Option<Id>> {
        if h.subtype != PTY_TYPE_SLAVE && h.subtype != PTY_TYPE_MASTER {
            w.skipped += 1;
            return Ok(None);
        }
        self.advance_exclusions(h.ts_ns, w)?;
        let time = self.clock.time(h.ts_ns);
        if !self.ensure_terminal(h, &time, environment, container, w)? {
            // A contradictory older write has no safe recording. Keep
            // the existing loss receipt, never the current user's ID.
            if h.subtype == PTY_TYPE_SLAVE {
                self.discard_uncertain_output(0, data.len())?;
            }
            w.skipped += 1;
            return Ok(None);
        }
        let terminal = self
            .terminals
            .get_mut(&h.tty_ptr)
            .expect("terminal was opened");
        // One marker for the whole read: a frame per keystroke would give
        // away the length and the typing rhythm.
        let withheld = h.lflag & ICANON != 0 && h.lflag & ECHO == 0;
        let repeat = withheld && terminal.withholding && h.subtype == PTY_TYPE_MASTER;
        terminal.withholding = withheld && (terminal.withholding || h.subtype == PTY_TYPE_MASTER);
        let id = terminal.binding.id;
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
        if fresh && let Some(container) = &terminal.container {
            terminal
                .segment
                .leader_marker(time, ttx_frame::CONTAINER, container, w)?;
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
                terminal
                    .segment
                    .append_with(time, encoded, |segment, offset| {
                        receipts.record(id, segment, offset, data.len())
                    })?;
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
        let Some(Known { index, .. }) = self.recorded(tty).filter(|k| k.id == id) else {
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
        if !self.ensure_terminal(&opening, &time, None, None, w)? {
            return Ok(Err("the terminal is no longer the one named"));
        }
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
        terminal.segment.inner.flush()?;
        self.settle_writes()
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

    /// A login banner can precede the leader. Accept each fact only once.
    pub fn leader_context(
        &mut self,
        h: &ByteHeader,
        environment: Option<&str>,
        container: Option<&str>,
        w: &mut Written,
    ) -> io::Result<()> {
        let time = self.clock.time(h.ts_ns);
        let Some(terminal) = self.terminals.get_mut(&h.tty_ptr) else {
            return Ok(());
        };
        if terminal.environment_looks == 0 {
            return Ok(());
        }
        if terminal.container.is_none()
            && let Some(id) = container.filter(|id| ttx_frame::valid_container(id))
        {
            if !terminal.segment.is_fresh() {
                terminal
                    .segment
                    .leader_marker(time, ttx_frame::CONTAINER, id, w)?;
            }
            terminal.container = Some(id.to_owned());
        }
        let Some(environment) = environment.filter(|kept| !kept.is_empty()) else {
            terminal.environment_looks = terminal.environment_looks.saturating_sub(1);
            terminal.environment_due = Instant::now() + ENVIRONMENT_EVERY;
            return Ok(());
        };
        // A segment begins with its head state: left for the write that starts one.
        if terminal.segment.is_fresh() {
            return Ok(());
        }
        terminal.environment_looks = 0;
        terminal
            .segment
            .leader_marker(time, ttx_api::ENVIRONMENT, environment, w)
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
        self.note_proxy_start(tty_ptr, proxy, Some(0));
    }

    /// The proxy owning a terminal and its start, at its first output.
    pub fn note_proxy_start(&mut self, tty_ptr: u64, proxy: u32, start: Option<u64>) {
        self.owners
            .entry(tty_ptr)
            .or_default()
            .proxy
            .observe(proxy, start);
    }

    /// Terminals first seen since the last call.
    pub fn take_fresh(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.fresh)
    }

    #[cfg(test)]
    pub fn meta(&mut self, ev: &MetaEvent, w: &mut Written) -> io::Result<()> {
        self.record_meta(ev, true, false, w)
    }

    /// Keep process facts and exclusion coverage even if the old terminal
    /// reference cannot be joined to the one now at that address. `reads_terminal` is what
    /// [`Store::reads_terminal`] saw.
    pub(super) fn record_meta(
        &mut self,
        ev: &MetaEvent,
        current: bool,
        reads_terminal: bool,
        w: &mut Written,
    ) -> io::Result<()> {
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
        let pending = self.advance_exclusions(ev.ts_ns, w);
        let sighting = if current
            && ev.tty_ptr != 0
            && !self.in_outage()
            && (matches!(ev.kind, ttx_bpf_event::KIND_CTTY | ttx_bpf_event::KIND_EXEC)
                || (ev.kind == ttx_bpf_event::KIND_HANDOFF && ev.ret == 0))
        {
            self.observe_index(ev.tty_ptr, ev.tty_index, ev.ts_ns, !hidden, w)
        } else {
            Ok(())
        };
        if !hidden || exit || self.legacy_metadata {
            self.update_exclusions(ev, w)?;
        }
        pending?;
        sighting?;
        if self.in_outage() {
            self.lost_to_storage();
            return Ok(());
        }

        // A queued exit can close the previous command ahead of metadata.
        // Retire its mute when applying the metadata, never at that early close.
        if exit && let Some(mutes) = &self.runs.mutes {
            mutes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .exited(ev.tgid, ev.ts_ns);
        }

        // The old exit still belongs in the host timeline, never to a newer command.
        let old_exit = exit
            && self
                .runs
                .first_command(ev.tgid)
                .is_some_and(|cid| cid > ev.ts_ns);
        if old_exit {
            self.runs.seal_launchers(ev.tgid, ev.ts_ns)?;
        }
        if hidden {
            if exit && !old_exit {
                self.runs.gone(ev.tgid, ev.ts_ns)?;
            }
            w.skipped += 1;
            return Ok(());
        }

        // The session leader, on its own terminal: whose terminal it is.
        if current && ev.tty_ptr != 0 && ev.tgid == ev.sid {
            match ev.kind {
                ttx_bpf_event::KIND_EXEC => {
                    let o = self.owners.entry(ev.tty_ptr).or_default();
                    o.leaders.entry(ev.tgid).or_default().0.insert(ev.uid);
                }
                ttx_bpf_event::KIND_CTTY => {
                    let o = self.owners.entry(ev.tty_ptr).or_default();
                    o.before_bytes.get_or_insert((ev.tty_index, ev.ts_ns));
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
        let tty = (current && ev.tty_ptr != 0).then_some(v1::TtyRef {
            tty_ptr: ev.tty_ptr,
            index: ev.tty_index,
        });
        let body = match ev.kind {
            ttx_bpf_event::KIND_EXEC => Body::Exec(v1::Exec {
                process,
                ctty: tty,
                reads_terminal,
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
                let mismatch = ev.tty_index >= 0
                    && self
                        .binding(ev.tty_ptr)
                        .is_some_and(|(i, _)| i >= 0 && i != ev.tty_index);
                if let Some(old) = self.terminals.get_mut(&ev.tty_ptr) {
                    old.segment.hand_over(&mut self.durable.round.files)?;
                    let id = old.binding.id;
                    self.leave(Some(id))?;
                }
                let known = self.known.remove(&ev.tty_ptr).map(|k| k.id);
                let id = self
                    .terminals
                    .remove(&ev.tty_ptr)
                    .map(|t| t.binding.id)
                    .or(known);
                if id.is_some() {
                    self.open_dirty = true;
                }
                if let Some(viewers) = id.and_then(|id| self.observed.get_mut(&id)) {
                    viewers.release();
                }
                let unknown = self.ownerless.remove(&ev.tty_ptr);
                if let (Some(id), Some(o), false) =
                    (id, self.owners.remove(&ev.tty_ptr), unknown || mismatch)
                    && o.complete()
                {
                    let (uids, how) = o.uids();
                    let (proxy_pid, proxy_start) = o.proxy.identity();
                    if !Vec::is_empty(&uids) {
                        self.host.append(&v1::Frame {
                            time: Some(self.clock.time(ev.ts_ns)),
                            body: Some(Body::Owner(v1::Owner {
                                id: id.to_bytes().to_vec(),
                                uids,
                                how: how.into(),
                                proxy_pid,
                                proxy_start,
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
        let known: Vec<_> = self.known.values().map(|known| known.id).collect();
        for id in known {
            self.leave_boundary(id, &gap(None))?;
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
            .extend(self.terminals.iter().map(|(&ptr, t)| (ptr, t.binding.id)));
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
        self.discarded_writes += 1;
        self.discard_terminals.extend(terminal);
        Ok(())
    }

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
            .find_map(|(&ptr, terminal)| (terminal.binding.id == id).then_some(ptr))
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
        let id = self.recorded(tty_ptr).map(|k| k.id);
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
        let queue = self.durable.queue();
        let written = |mark: &Mark| queue.is_none_or(|queue| queue.is_past(*mark));
        if !self.open_dirty && !self.closing.values().any(written) {
            return;
        }
        self.open_dirty = false;
        let open = self.terminals.values().map(|t| t.binding.id);
        let open: HashSet<Id> = open.chain(self.known.values().map(|k| k.id)).collect();
        let mut guard = self
            .open_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(queue) = queue {
            let mark = queue.mark();
            for id in guard.difference(&open) {
                self.closing.entry(*id).or_insert(mark);
            }
            self.closing
                .retain(|id, mark| !open.contains(id) && !written(mark));
        }
        *guard = open;
        guard.extend(self.closing.keys());
    }

    /// Let readers see what has been captured, without waiting for the disk:
    /// the indexer follows the files, and durability is `sync`'s business.
    pub fn flush(&mut self) -> io::Result<()> {
        // A terminal's frames before the host frames that speak of them.
        for terminal in self.terminals.values_mut() {
            terminal.segment.inner.flush()?;
        }
        if let Some(piped) = &mut self.runs.piped {
            piped.flush();
        }
        self.host.inner.flush()
    }

    /// Record the output discarded since the last round as one gap naming the receipt window,
    /// if there was any: whether a gap was written. It counts once that is on disk.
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
        for id in self.discard_terminals.clone() {
            let dir = self.root.join("terminals").join(id.to_string());
            if !window.is_some_and(|key| newest_has_crash_boundary(&dir, &key)) {
                self.leave_boundary(id, &frame)?;
            }
        }
        self.host.append(&frame)?;
        Ok(true)
    }

    /// The gap that tells of the output discarded so far can be read back.
    fn count_discards(&mut self) {
        self.missed.uncertain.0 += std::mem::take(&mut self.discarded_writes);
        self.missed.uncertain.1 += std::mem::take(&mut self.discarded_output);
    }

    fn ensure_terminal(
        &mut self,
        h: &ByteHeader,
        time: &v1::Time,
        environment: Option<&str>,
        container: Option<&str>,
        w: &mut Written,
    ) -> io::Result<bool> {
        let mut index = h.tty_index;
        let mut bound_ns = time.mono_ns;
        if self
            .terminals
            .get(&h.tty_ptr)
            .is_none_or(|t| index >= 0 && t.binding.index != index)
            && let Some((previous, since)) = self.binding(h.tty_ptr)
        {
            if previous >= 0 && index >= 0 && previous != index {
                if bound_ns != 0 && bound_ns < since {
                    return Ok(false);
                }
                self.observe_index(h.tty_ptr, index, bound_ns, false, w)?;
            } else {
                // A write is stamped on entry and published on return.
                // Its binding cannot precede the claim that closed the
                // previous recording. The output keeps its own timestamp.
                index = index.max(previous);
                bound_ns = bound_ns.max(since);
            }
        }
        let subtype = u32::from(h.subtype);
        let binding = |id: Id, first_bound_ns| Known {
            id,
            index,
            subtype,
            bound_ns,
            first_bound_ns,
        };
        let frame = |k: Known| k.frame(h.tty_ptr, &self.clock, &self.boot_id, &self.origin);
        let seen = self.pass_began;
        match self.terminals.entry(h.tty_ptr) {
            Entry::Occupied(entry) => {
                let terminal = entry.into_mut();
                if terminal.binding.index < 0 && index >= 0 {
                    // The first successful index read refines this same ID.
                    let updated = binding(terminal.binding.id, terminal.binding.first_bound_ns);
                    self.host.append(&frame(updated))?;
                    w.frames += 1;
                    terminal.binding = updated;
                }
                terminal.last_seen = seen;
                if !terminal.exclusions_pending {
                    return Ok(true);
                }
            }
            Entry::Vacant(entry) => {
                let (id, first_bound_ns, resumed) = if let Some(known) = self.known.get(&h.tty_ptr)
                {
                    w.terminals_resumed += 1;
                    (known.id, known.first_bound_ns, true)
                } else {
                    (Id::try_now()?, bound_ns, false)
                };
                // Retention must see the id as writable before the directory appears.
                self.open_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(id);
                let dir = self.root.join("terminals").join(id.to_string());
                let container = if resumed {
                    // A current leader must never relabel an older recording.
                    recorded_container(&dir)
                } else {
                    container
                        .filter(|id| ttx_frame::valid_container(id))
                        .map(str::to_owned)
                };
                let mut segment =
                    Segment::of_terminal(self.durable.queue(), &dir, self.relays.as_ref())?;
                segment.inner.set_gate(self.journal.gate());
                let binding = binding(id, first_bound_ns);
                self.host.append(&frame(binding))?;
                w.frames += 1;
                w.terminals_seen += 1;

                if let Some(id) = &container {
                    segment.leader_marker(*time, ttx_frame::CONTAINER, id, w)?;
                }
                let environment = environment.filter(|kept| !resumed && !kept.is_empty());
                if let Some(environment) = environment {
                    segment.leader_marker(*time, ttx_api::ENVIRONMENT, environment, w)?;
                }
                if !resumed && let Some(gap) = &self.pending_gap {
                    segment.append(gap)?;
                    w.frames += 1;
                }
                self.known.remove(&h.tty_ptr);
                self.fresh.push(h.tty_ptr);
                self.open_dirty = true;
                entry.insert(Terminal {
                    binding,
                    segment,
                    last_seen: Instant::now(),
                    state: None,
                    held: None,
                    container,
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
        Ok(true)
    }
}

/// Restore only the recording's own evidence after idle close or restart. Look
/// once on reopen, in the same early frames as history, also bounding bytes
/// because this runs on the capture thread. A late marker can follow output.
fn recorded_container(dir: &Path) -> Option<String> {
    let mut first = None;
    for entry in fs::read_dir(dir).ok()? {
        let path = entry.ok()?.path();
        if path.extension().is_some_and(|ext| ext == "seg") {
            let id = ttx_log::segment_id(&path)?;
            first = Some(first.map_or(id, |old: Id| old.min(id)));
        }
    }
    let id = first?;
    let retained = ttx_log::retained_segments(dir, &(id..=id)).ok()??;
    let mut reader = ttx_log::Reader::open_bounded(retained.first()?, 64 << 10).ok()?;
    if reader.stream() != id {
        return None;
    }
    let mut payload = Vec::new();
    for _ in 0..400 {
        reader.next_into(&mut payload)?.ok()?;
        if let Some(Body::Marker(marker)) = ttx_frame::decode(&payload).ok()?.body {
            if marker.kind == ttx_frame::CONTAINER {
                return ttx_frame::valid_container(&marker.reason).then_some(marker.reason);
            }
            // A leader's container always precedes its environment.
            if marker.kind == ttx_api::ENVIRONMENT {
                return None;
            }
        }
    }
    None
}

/// Replay the host segments for the tty objects of this boot still bound to
/// a terminal id. A lost terminal frame costs a fresh id, but a lost release
/// would resume a wrong one, so anything unreadable voids the whole replay.
fn bindings(host: &Path, boot_id: &str) -> HashMap<u64, Known> {
    replay(host, boot_id, true, &[], None)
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

    /// Of the receipt windows asked about, the last that the gap of a crash or an outage names.
    told: Option<usize>,

    /// Those whose loss a gap of discarded output tells of.
    discarded: HashSet<usize>,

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
pub(crate) fn binds(frame: &v1::Frame) -> bool {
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
    windows: &'a [Id],
    map_id: Option<u32>,
}

impl Replaying<'_> {
    /// Take in one frame; none where it lacks what every frame of the daemon's has, which
    /// ends the replay with no answer.
    fn frame(&mut self, frame: v1::Frame) -> Option<()> {
        let (windows, map_id) = (self.windows, self.map_id);
        let named = |gap: &v1::Gap| {
            windows
                .iter()
                .position(|window| gap.crash_window == window.to_bytes())
        };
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
                    subtype: t.subtype,
                    bound_ns: at,
                    first_bound_ns: at,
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
                self.replay.told = self.replay.told.max(named(&g));
                self.events.clear();
                self.complete = true;
            }
            Some(Body::Gap(g)) if g.reason == META_GAP => {
                self.events.push((at, 0, None));
            }
            Some(Body::Gap(g)) if g.reason == ttx_frame::OUTPUT_DISCARD_REASON => {
                self.replay.discarded.extend(named(&g));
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
    windows: &[Id],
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
        windows,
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
            Some(mut bound) => {
                if let Some(prior) = replay.bindings.get(&ptr).filter(|k| k.id == bound.id) {
                    bound.first_bound_ns = prior.first_bound_ns;
                    if bound.index < 0 {
                        bound.index = prior.index;
                    }
                }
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

#[cfg(test)]
mod tests {
    mod bindings;
    mod durable;
    mod exclusions;
    mod launch;
    mod scripts;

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
                None,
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
                None,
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
        store
            .leader_context(&late, None, None, &mut written)
            .unwrap();
        assert!(!store.wants_environment(11));
        store
            .leader_context(&late, Some("SHELL=/bin/fish"), None, &mut written)
            .unwrap();
        store
            .leader_context(&late, Some("AGAIN=1"), None, &mut written)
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
    fn every_segment_states_relay_commands_that_are_not_the_built_in_ones_first() {
        let built_in = ttx_model::RELAY_COMMANDS;
        let mut reordered: Vec<&str> = built_in.to_vec();
        reordered.reverse();
        for (set, stated) in [
            (reordered, false),
            (vec!["ssh", "autossh"], true),
            (vec![], true),
        ] {
            let root = tempfile::tempdir().expect("store");
            let set: Vec<String> = set.into_iter().map(str::to_owned).collect();
            let open = || {
                let mut store =
                    Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
                store.state_relays(&set);
                store
            };
            let container = format!("docker:{}", "ab".repeat(32));
            let mut w = Written::default();
            let h = header(0xabc, 3, PTY_TYPE_SLAVE, 1, 1);
            let mut store = open();
            // A container, then a rotation after which a line the daemon types comes first,
            // then restarts: one, and one where a held program's marker comes first.
            store
                .bytes_from(&h, b"a", None, Some(&container), &mut w)
                .expect("output");
            let segment = &mut store.terminals.get_mut(&0xabc).expect("open").segment;
            segment.inner.rotate().expect("rotate");
            let time = store.clock.time(2);
            store
                .typed(0xabc, b"ls\r", "root", time, &mut w)
                .expect("typed");
            store.bytes(&h, b"b", &mut w).expect("output");
            store.sync().expect("sync");
            drop(store);
            let mut store = open();
            store.bytes(&h, b"c", &mut w).expect("resumed");
            store.sync().expect("sync");
            drop(store);
            let mut store = open();
            store.hold_index(77, 3, &mut w).expect("hold");
            store.bytes(&h, b"d", &mut w).expect("held");
            store.sync().expect("sync");

            let mut segments: Vec<PathBuf> = fs::read_dir(&terminal_dirs(root.path())[0])
                .expect("recording")
                .map(|entry| entry.expect("entry").path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
                .collect();
            segments.sort();
            assert_eq!(segments.len(), 4, "{set:?}");
            for segment in segments {
                let found: Vec<Option<Vec<String>>> = ttx_log::Reader::open(&segment)
                    .expect("segment")
                    .map(|payload| ttx_frame::decode(&payload.expect("frame")).expect("decode"))
                    .map(|frame| match frame.body {
                        Some(Body::Relays(relays)) => Some(relays.commands),
                        _ => None,
                    })
                    .collect();
                let first = stated.then(|| set.clone());
                assert_eq!(found[0], first, "{set:?}");
                assert!(found[1..].iter().all(Option::is_none), "{set:?}: once");
            }
        }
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
        assert_eq!(store.resumable_ids().get(&1), Some(&(1, id)));
        assert_eq!(*shared.lock().expect("open IDs"), HashSet::from([id]));
        store.meta(&release(1, 1), &mut written).expect("release");
        store.publish_open();
        assert!(store.resumable_ids().is_empty());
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

    fn test_reader(ring: &std::fs::File, page: u64) -> io::Result<rsl_ebpf::ring::Reader> {
        // SAFETY: fake_ring wrote a complete ring with no other consumers.
        unsafe { rsl_ebpf::ring::Reader::map(ring, page as u32) }
    }

    fn consumer_of(ring: &std::fs::File) -> usize {
        use std::os::unix::fs::FileExt;
        let mut word = [0; 8];
        ring.read_exact_at(&mut word, 0).expect("consumer");
        usize::from_ne_bytes(word)
    }

    #[test]
    fn a_pass_settles_its_receipts_before_the_ring_is_acknowledged() {
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let (ring_file, page) = fake_ring(&[(0, 3)]);
        let cursor = receipts::cursor(&ring_file).expect("cursor");
        let path = root.path().join("receipts");
        let receipts = Receipts::start(&path, 7, cursor, 0, store.journal()).expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let mut ring = receipts::ByteRing::new(7, test_reader(&ring_file, page).expect("ring"));
        let item = ring.next().unwrap().expect("item");
        store.at_ring(item.position());
        store
            .bytes(
                &header(0xabc, 3, PTY_TYPE_SLAVE, 1, 3),
                b"abc",
                &mut Written::default(),
            )
            .expect("output");
        item.consume();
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
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        // A crash left the item at 0 written, and its receipt, but not acknowledged.
        let (ring_file, page) = fake_ring(&[(0, 3), (16, 4)]);
        let path = root.path().join("receipts");
        let mut first = Receipts::start(
            &path,
            7,
            receipts::cursor(&ring_file).expect("cursor"),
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
        let mut other = receipts::ByteRing::new(8, test_reader(&ring_file, page).unwrap());
        let error = store.replay(&mut loss, &mut other).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            loss.duplicates.len(),
            1,
            "a failed replay must be retryable"
        );
        assert_eq!(
            other.next().unwrap().map(|r| r.position()),
            Some(0),
            "not this ring's to skip"
        );
        drop(other);
        let mut ring = receipts::ByteRing::new(7, test_reader(&ring_file, page).unwrap());
        store.replay(&mut loss, &mut ring).unwrap();
        assert_eq!(consumer_of(&ring_file), 0);

        // Starting the reader before replacing the journal must leave the
        // duplicate recoverable if we crash again before acknowledgement.
        let next = Receipts::start(
            &path,
            7,
            receipts::cursor(&ring_file).unwrap(),
            0,
            store.journal(),
        )
        .unwrap();
        store.set_receipts(next, 7).unwrap();
        let another = receipts::recover(&path, root.path(), 7, 0).unwrap();
        assert_eq!(another.duplicates.len(), 1);
        assert_eq!(another.duplicates[0].cursor(), 0);
        assert_eq!(ring.next().unwrap().map(|r| r.position()), Some(16));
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
    fn a_terminal_spills_two_full_joins_together_without_holding_a_third() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = tempfile::tempdir().expect("terminal");
        let relays = v1::Relays {
            commands: vec!["custom-relay".into()],
        };
        let mut segment = Segment::of_terminal(None, root.path(), Some(&relays)).expect("open");
        let writes = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&writes);
        segment.inner.set_gate(Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));
        let mut frame = v1::Frame {
            time: Some(v1::Time {
                mono_ns: 1_000_000_000,
                unix_ns: 1_700_000_000_000_000_000,
            }),
            body: Some(Body::Output(v1::Output {
                writer: Some(v1::Writer {
                    pid: 10,
                    tgid: 10,
                    fd: 1,
                    comm: "cat".into(),
                }),
                data: vec![b'x'; crate::JOIN_BYTES],
                total: crate::JOIN_BYTES as u32,
                seq: 0,
            })),
        };
        for i in 1..=100 {
            frame.time.as_mut().unwrap().mono_ns += 1;
            segment.append(&frame).expect("output");
            assert_eq!(writes.load(Ordering::Relaxed), i / 2);
        }
        let stored = all_frames(root.path());
        assert_eq!(stored.len(), 101);
        assert_eq!(stored[0].body, Some(Body::Relays(relays)));
        assert_eq!(stored[100], frame);
    }

    #[test]
    fn an_output_frame_reaches_its_file_only_after_its_receipt() {
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::cursor(&cursor_file).expect("mapped cursor");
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
        let cursor = receipts::cursor(&cursor_file).expect("mapped cursor");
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
    fn a_container_follows_its_recording_across_rotation_but_not_a_reused_pty() {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let label = format!("podman:{}", "a".repeat(64));
        let h = header(10, 1, PTY_TYPE_SLAVE, 1, 1);
        let first = store
            .bytes_from(&h, b"welcome", None, Some(&label), &mut w)
            .unwrap()
            .unwrap();
        store
            .terminals
            .get_mut(&10)
            .unwrap()
            .segment
            .inner
            .rotate()
            .unwrap();
        store.bytes(&h, b"hello", &mut w).unwrap();
        let reused = header(10, 3, PTY_TYPE_SLAVE, 3, 2);
        let second = store.bytes(&reused, b"login", &mut w).unwrap().unwrap();
        assert_ne!(first, second);
        let late = header(11, 3, PTY_TYPE_SLAVE, 4, 3);
        let third = store.bytes(&late, b"login", &mut w).unwrap().unwrap();
        store
            .leader_context(&late, None, Some(&label), &mut w)
            .unwrap();
        store
            .leader_context(&late, Some("SHELL=/bin/sh"), Some(&label), &mut w)
            .unwrap();
        store.sync().unwrap();
        drop(store);

        // On a restart a current leader must never relabel an old recording.
        let mut resumed = opened(root.path());
        let other = format!("docker:{}", "1".repeat(64));
        assert_eq!(
            resumed
                .bytes_from(&late, b"resumed", None, Some(&other), &mut w)
                .unwrap(),
            Some(third)
        );
        resumed
            .leader_context(&late, None, Some(&other), &mut w)
            .unwrap();
        resumed
            .terminals
            .get_mut(&11)
            .unwrap()
            .segment
            .inner
            .rotate()
            .unwrap();
        resumed.bytes(&late, b"rotated", &mut w).unwrap();
        assert_eq!(
            resumed
                .bytes_from(&reused, b"unlabeled", None, Some(&other), &mut w)
                .unwrap(),
            Some(second)
        );
        resumed.sync().unwrap();

        let labels = |dir: PathBuf| {
            all_frames(&dir)
                .into_iter()
                .filter_map(|f| match f.body {
                    Some(Body::Marker(m)) if m.kind == ttx_frame::CONTAINER => Some(m.reason),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let terminal = |id: Id| root.path().join("terminals").join(id.to_string());
        assert_eq!(labels(terminal(first)), [label.as_str(), label.as_str()]);
        assert!(labels(terminal(second)).is_empty());
        assert_eq!(labels(terminal(third)), vec![label; 3]);
        assert!(labels(root.path().join("host/boot")).is_empty());
    }

    #[test]
    fn container_restore_rejects_invalid_expired_or_unreadable_evidence() {
        let label = format!("docker:{}", "2".repeat(64));
        let write = |dir: &Path, reason: &str| {
            let mut segment = Segment::open(None, dir).unwrap();
            segment
                .leader_marker(
                    Clock::now().current(),
                    ttx_frame::CONTAINER,
                    reason,
                    &mut Written::default(),
                )
                .unwrap();
            segment.sync().unwrap();
            fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|entry| entry.path())
                .find(|path| path.extension().is_some_and(|ext| ext == "seg"))
                .unwrap()
        };
        let invalid = tempfile::tempdir().unwrap();
        write(invalid.path(), "docker:bad");
        assert_eq!(recorded_container(invalid.path()), None);
        let expired = tempfile::tempdir().unwrap();
        let segment = write(expired.path(), &label);
        assert_eq!(recorded_container(expired.path()).as_ref(), Some(&label));
        fs::write(ttx_log::tombstone::expired_marker(&segment), b"").unwrap();
        assert_eq!(recorded_container(expired.path()), None);
        let damaged = tempfile::tempdir().unwrap();
        fs::write(write(damaged.path(), &label), b"damaged").unwrap();
        assert_eq!(recorded_container(damaged.path()), None);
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

    fn claim(ptr: u64, index: i32, at: u64, uid: u32) -> MetaEvent {
        MetaEvent {
            kind: ttx_bpf_event::KIND_CTTY,
            ts_ns: at,
            uid,
            ..release(ptr, index)
        }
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
                windows: vec![receipts::Lost {
                    terminals: HashSet::from([absent, deleted]),
                    ..receipts::Lost::none_in(Id::from_u128(3))
                }],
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
            windows: vec![receipts::Lost {
                bytes: 21,
                ..receipts::Lost::none_in(window)
            }],
            kernel: Some((7, 165)),
            kernel_base: 110,
            ..Default::default()
        };
        let mut store = open();
        FAIL.with(|flag| flag.set(true));
        let attempt = store.end_unclean(loss());
        FAIL.with(|flag| flag.set(false));
        assert!(storage_trouble(&attempt.expect_err("disk full")));
        // Counted once its gap is on disk, without the 35 the kernel's own counter tells of.
        assert_eq!(store.missed.crash, (0, 0));
        store.enter_outage();
        store.try_recover(&mut w).expect("retry crash boundary");
        assert_eq!(store.missed.crash, (1, 21));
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
        assert_eq!(store.missed.crash, (0, 0), "counted before");
        let later = Id::from_u128(3);
        store
            .end_unclean(receipts::Loss {
                windows: vec![receipts::Lost::none_in(later)],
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
    fn a_crash_counts_the_windows_that_no_gap_tells_of() {
        let root = tempfile::tempdir().expect("store");
        let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
        let windows = |asked: &[(u128, u64)]| receipts::Loss {
            windows: asked
                .iter()
                .map(|&(window, bytes)| receipts::Lost {
                    bytes,
                    ..receipts::Lost::none_in(Id::from_u128(window))
                })
                .collect(),
            ..receipts::Loss::default()
        };
        store.end_unclean(windows(&[(1, 3), (2, 5)])).expect("both");
        assert_eq!(store.missed.crash, (1, 8));
        // The gap names the second, and tells of the first with it.
        let later = [(1, 3), (2, 5), (3, 7), (4, 0)];
        store.end_unclean(windows(&later)).expect("the later ones");
        assert_eq!(store.missed.crash, (2, 15));
        store.end_unclean(windows(&later)).expect("all told");
        assert_eq!(store.missed.crash, (2, 15));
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
        assert_eq!(store.missed.storage, (2, 17));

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
        let mut segment = Segment::open(None, dir.path()).expect("segment");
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
        use std::os::unix::fs::FileExt;

        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::cursor(&cursor_file).expect("mapped cursor");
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
        // One loss, told of by one gap, is counted under one cause.
        assert_eq!(
            (store.missed.storage, store.missed.uncertain),
            ((0, 13), (0, 0))
        );
    }

    #[test]
    fn an_idle_sync_starts_no_receipt_window_and_output_after_it_does() {
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::cursor(&cursor_file).expect("mapped cursor");
        let path = root.path().join("receipts");
        let receipts = Receipts::start(&path, 7, cursor, 0, store.journal()).expect("receipts");
        store.set_receipts(receipts, 7).expect("receipts");
        let window = || {
            receipts::recover(&path, root.path(), 7, 0)
                .expect("recover")
                .windows
                .pop()
                .map(|lost| lost.window)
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
        let root = tempfile::tempdir().expect("store");
        let mut store = opened(root.path());
        let cursor_file = tempfile::tempfile().expect("cursor backing file");
        cursor_file
            .set_len(size_of::<usize>() as u64)
            .expect("cursor size");
        let cursor = receipts::cursor(&cursor_file).expect("mapped cursor");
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
            .windows[0]
            .window;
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
                windows: vec![receipts::Lost {
                    terminals: HashSet::from([recording]),
                    ..receipts::Lost::none_in(window)
                }],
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
                    windows: vec![receipts::Lost {
                        bytes: 21,
                        ..receipts::Lost::none_in(window)
                    }],
                    ..receipts::Loss::default()
                })
                .expect("recover");
            let recorded = host(root.path())
                .into_iter()
                .find_map(|frame| match frame.body {
                    Some(Body::Gap(gap)) if gap.reason == COUNTED_CRASH => gap.lost_output_bytes,
                    _ => None,
                });
            // The daemon's total agrees with the recording.
            assert_eq!(Some(store.missed.crash), recorded.map(|bytes| (1, bytes)));
            recorded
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
                s.bytes_from(&h, b"$ ", environment, None, w)
                    .expect("bytes");
            });
            let late = wrote(&mut store, &mut w, |s, w| {
                s.leader_context(&h, Some("LATE=1"), None, w)
                    .expect("late look");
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
    fn a_missed_proxy_lookup_can_dispute_but_not_establish_a_link() {
        for (release, expected) in [(None, (0, 0)), (Some(77), (77, 0)), (Some(88), (0, 0))] {
            let mut proxy = ProxyEvidence::default();
            proxy.observe(77, None);
            if let Some(pid) = release {
                proxy.observe(pid, Some(0));
            }
            assert_eq!(proxy.identity(), expected);
        }
    }

    #[test]
    fn conflicting_proxy_lifetimes_do_not_inherit_the_first_start_or_fall_back_to_pid() {
        for (fresh, release_pid, expected) in [
            (None, 77, (77, 1234)),
            (None, 88, (0, 0)),
            (Some((77, 1234)), 77, (77, 1234)),
            (Some((77, 5678)), 77, (0, 0)),
            (Some((88, 1234)), 88, (0, 0)),
            (Some((88, 5678)), 77, (0, 0)),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut store = Store::open(root.path(), "boot".into(), Clock::now()).unwrap();
            let mut w = Written::default();
            let ptr = 0xabc;
            let id = store
                .bytes(&header(ptr, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
                .unwrap()
                .unwrap();
            store
                .meta(
                    &MetaEvent {
                        kind: ttx_bpf_event::KIND_CTTY,
                        uid: 1000,
                        ..release(ptr, 3)
                    },
                    &mut w,
                )
                .unwrap();
            store.note_proxy_start(ptr, 77, Some(1234));
            if let Some((pid, start)) = fresh {
                // Idle close and resume rediscover the proxy for the same recording.
                store.terminals.get_mut(&ptr).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
                store.sync().unwrap();
                assert!(store.known.contains_key(&ptr));
                assert_eq!(
                    store
                        .bytes(&header(ptr, 3, PTY_TYPE_SLAVE, 2, 1), b"b", &mut w)
                        .unwrap(),
                    Some(id)
                );
                store.note_proxy_start(ptr, pid, Some(start));
            }
            store.note_proxy(ptr, release_pid);
            store.meta(&release(ptr, 3), &mut w).unwrap();
            store.sync().unwrap();
            let got = owners(root.path());
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].uids, [1000]);
            assert_eq!(
                (got[0].proxy_pid, got[0].proxy_start),
                expected,
                "fresh {fresh:?}, release {release_pid}"
            );
        }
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
        store.note_proxy_start(0xabc, 77, Some(1234));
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
                [
                    Some(crate::outputs::Held::new(
                        out.as_file().try_clone().unwrap(),
                        fs::File::open("/proc/self/mountinfo").ok(),
                    )),
                    None,
                ],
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
        let asked = [Id::from_u128(6), Id::from_bytes(window)];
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
        let read = |windows: &[Id], map_id| {
            let r = replay(host.path(), "boot", true, windows, map_id).expect("replay");
            let mut bound: Vec<_> = r.bindings.into_iter().collect();
            bound.sort_by_key(|(ptr, _)| *ptr);
            (bound, r.told, r.discarded, r.kernel_output)
        };
        let sidecar = |segment: &Path| segment.with_extension("bind");
        assert!(!sidecar(&first).exists());
        let cold = [read(&[], None), read(&asked, Some(5))];
        assert_eq!(
            cold[0].0,
            [0xd, 0xe].map(|ptr: u64| {
                let id = if ptr == 0xd { 4 } else { 5 };
                (
                    ptr,
                    Known {
                        id: Id::from_u128(id),
                        index: 3,
                        subtype: 0,
                        bound_ns: if ptr == 0xd { 50 } else { 70 },
                        first_bound_ns: if ptr == 0xd { 50 } else { 70 },
                    },
                )
            })
        );
        assert_eq!((cold[1].1, cold[1].3), (Some(1), 45));
        assert_eq!(cold[1].2, HashSet::from([1]));
        // The finished segments now have their frames beside them; the newest never does.
        assert!(sidecar(&first).is_file() && sidecar(&second).is_file());
        assert!(
            !host
                .path()
                .join(format!("{}.bind", Id::from_u128(3)))
                .exists()
        );
        let warm = || [read(&[], None), read(&asked, Some(5))];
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
            assert!(replay(host.path(), "boot", true, &[], None).is_none());
            assert!(replay(host.path(), "boot", false, &[], None).is_some());
            assert!(!undecodable.with_extension("bind").exists());
            assert!(!torn.with_extension("bind").exists());
        }
    }
}
