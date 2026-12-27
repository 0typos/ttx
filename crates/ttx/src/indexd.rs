//! `ttx __indexd <data dir>`: the daemon store's indexer (decision 30).
//! `ttxd` runs it as a sandboxed child with no capabilities, so a fault in
//! the emulator on a user's bytes stops indexing for a while.
//!
//! Each pass renders what each terminal gained since the last (a session
//! per terminal, fed from its watermark), logs what is final or changed to
//! the derived-text log under `<data>/text/<terminal id>/`, writes the
//! `rendered` watermark retention reads, and loads the root index at
//! `<data>/index/index.sqlite`: records from segments whose raw expired as the
//! log holds them, the rest as derived now, assertions applied to both.
//! A closed run's watermark waits until the kernel has put its text on disk
//! by itself ([`unsettled`]).
//!
//! A pass follows as soon as the kernel reports a recording changed, so a
//! command is searchable within a moment, and otherwise once a minute for
//! what leaves no bytes behind (assertions, releases, expiry of derived
//! text). A waiting indexer does no work, and a pass the kernel brought
//! on visits only the recordings it named. A burst is one larger pass, and
//! repeated work is paced separately from the one-time startup scan: a long
//! pass is followed by a longer rest, during which only a recording that has
//! gone quiet is visited ([`Rest`]).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use ttx_api::index_notice;
use ttx_id::Id;
use ttx_index::{Derived, Index};
use ttx_log::segment_id;

use crate::ingest::{self, ProxyPids, Session, WriterScan};
use crate::textlog::{ChunkMode, TextLog};

mod unsettled;

use unsettled::{Unsettled, Waiting};

/// The longest wait between passes, when no recording has grown.
const EVERY: Duration = Duration::from_secs(60);
/// The shortest wait between passes, however busy the terminals are.
const SOONEST: Duration = Duration::from_millis(100);
/// The rest from which a pass counts as long, a pass of 100 ms or more: what a
/// person searching for text they have just seen would notice.
const PROMPT_AFTER: Duration = Duration::from_secs(1);
/// How often a waiting indexer looks for growth when the kernel cannot tell it, and a
/// resting one for recordings that have gone quiet.
const LOOK: Duration = Duration::from_secs(1);
/// A recording not written to for this long is visited during a long rest (P152): the
/// rest saves work only on what is still growing.
const QUIET: Duration = Duration::from_secs(3);
/// Raw bytes one slice of a live terminal's backlog renders and commits: the index
/// transaction, its write-ahead log and the copy of the new text stay near this size
/// however much the terminal wrote since the last pass.
#[cfg(not(test))]
const SLICE: u64 = 8 << 20;
/// Small enough that a test's few kilobytes of output cross slices.
#[cfg(test)]
const SLICE: u64 = 1 << 10;
/// A terminal quiet this long is dropped from memory; if it speaks again
/// its retained raw is replayed, and the log keeps what it had.
const IDLE: Duration = Duration::from_secs(600);
/// How long an open terminal that missed a process fact goes on before it is rendered
/// again: facts that keep coming too late must not have it rendered at every pass. It is
/// rendered again at its end in any case.
const MISSED: Duration = Duration::from_secs(600);
/// In the stamp of a terminal whose process facts were each put in its place (P110).
const IN_ORDER: &str = " in order";
/// A terminal left out as a copy of an owned recording is decided once (the
/// evidence for it is in its first segment).
use ttx_log::tombstone::{COPY_OF_OWNED as COPY, PRIVATE_CLOSED, RENDERED, TOMBSTONE};

/// A run or owned recording found indexed as it stands: when its directory and its text's
/// last changed, and its corrections. A file made or taken changes the first, and bytes
/// added to one are an event of the watch, which forgets this; so a sweep that finds the
/// three the same need not list its files: a busy host keeps millions. A closed run takes
/// no more bytes and has no watch ([`Watch::unwatched`]). An observed terminal is always
/// read, as the host's facts speak of it and leave it no byte.
type Settled = (
    std::time::SystemTime,
    Option<std::time::SystemTime>,
    Option<String>,
);

/// What the passes know of the runs and owned recordings they need not read again.
#[derive(Default)]
struct Visited {
    settled: HashMap<PathBuf, Settled>,
    unsettled: Unsettled,
}

impl Visited {
    /// `dir` has gone, or is not to be read.
    fn forget(&mut self, dir: &Path) {
        self.settled.remove(dir);
        self.unsettled.take(dir);
    }
}

/// How long a directory must have been still before its stamp is trusted: far longer than
/// a filesystem's clock is coarse.
const STILL: Duration = Duration::from_secs(2);

/// How long a recording that could not be read is left alone while nothing about it
/// changes. Under an hour, so the notice of one that stays unreadable is always among the
/// past hour's.
const ASIDE: Duration = Duration::from_secs(50 * 60);

/// When a recording's directory and its text's last changed.
type Stamp = (Option<std::time::SystemTime>, Option<std::time::SystemTime>);

/// A recording that failed a visit: how it stood after, and whether a second visit found
/// it the same and failed too, and since when.
struct Failed {
    stamp: Stamp,
    again: Option<Instant>,
}

/// The recordings a visit could not read (P97). One that fails twice as it stood is set
/// aside: the sweeps pass over it until its stamp differs or [`ASIDE`] is up. Once is not
/// enough, as what fails a visit is often what changed under it. A visit a watch, a ledger
/// or the host's facts ask for is never passed over, and one that succeeds forgets the
/// recording; the next indexer starts with none. A file rewritten in place under no watch
/// changes no stamp, and waits for [`ASIDE`].
#[derive(Default)]
pub(crate) struct Aside {
    held: HashMap<PathBuf, Failed>,

    /// One was set aside since this was last taken: the daemon is owed a notice.
    fresh: bool,
}

impl Aside {
    /// Whether anything is known of `dir`: its stamp is not worth reading otherwise.
    fn knows(&self, dir: &Path) -> bool {
        self.held.contains_key(dir)
    }

    /// Whether a sweep at `now` passes over `dir`, which stands at `stamp`.
    fn holds(&self, dir: &Path, stamp: Stamp, now: Instant) -> bool {
        self.held.get(dir).is_some_and(|failed| {
            failed.stamp == stamp
                && failed
                    .again
                    .is_some_and(|since| now.saturating_duration_since(since) < ASIDE)
        })
    }

    /// A visit to `dir` failed at `now`. It stood at `before` when the visit began, if
    /// that was looked at, and at `after` once the failure was dealt with. A directory
    /// that cannot be looked at may have gone, and is never set aside.
    fn failed(&mut self, dir: &Path, before: Option<Stamp>, after: Stamp, now: Instant) {
        if after.0.is_none() {
            self.held.remove(dir);
            return;
        }
        let known = self
            .held
            .get(dir)
            .filter(|failed| Some(failed.stamp) == before);
        let again = match known {
            // Still held: nothing new to say.
            Some(Failed {
                again: Some(since), ..
            }) if now.saturating_duration_since(*since) < ASIDE => Some(*since),
            Some(_) => {
                self.fresh = true;
                Some(now)
            }
            None => None,
        };
        self.held.insert(
            dir.to_owned(),
            Failed {
                stamp: after,
                again,
            },
        );
    }

    /// `dir` was read, was deleted, or has facts that may change how it reads.
    fn forget(&mut self, dir: &Path) {
        self.held.remove(dir);
    }

    /// Nothing vouches for the stamps: every recording is read again.
    fn clear(&mut self) {
        self.held.clear();
    }

    /// Drop the recordings that have gone: no sweep lists them again.
    fn drop_gone(&mut self) {
        self.held.retain(|dir, _| fs::symlink_metadata(dir).is_ok());
    }

    /// Whether one was set aside since the last call.
    fn take_fresh(&mut self) -> bool {
        std::mem::take(&mut self.fresh)
    }
}

/// `dir`'s stamp for [`Aside`], read after a failed visit's own writes.
fn stamp_of(data: &Path, dir: &Path) -> Stamp {
    let changed = |path: &Path| fs::metadata(path).and_then(|m| m.modified()).ok();
    (
        changed(dir),
        text_dir(data, dir).and_then(|text| changed(&text)),
    )
}

/// Whether a visit's failure speaks of the recording and not of the index or of a disk
/// with no room, which fail every recording alike and are over once they are over.
fn recordings_own(error: &anyhow::Error) -> bool {
    !error.chain().any(|cause| {
        cause.is::<ttx_index::Error>()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
                )
            })
    })
}

struct Open {
    session: Session,

    /// When it may be rendered again, if a process fact came too late for this rendering.
    again: Instant,

    log: TextLog,
    seen: Instant,
    text_expired: usize,
    raw_expired: usize,
    indexed_prefix: Option<ttx_index::LivePrefix>,
    rendered: Option<String>,
    writer: Option<WriterScan>,
    /// The kept screens before this segment's end were removed.
    screens_from: Option<Id>,
}

/// Time until we can take a change, and until another full scan is due.
/// A cold start may take minutes. Its cost says nothing about a warm pass.
/// Charge a watched sweep to the next sweep, including one prompted by
/// lost events. Its duration must never delay the next live change.
fn pauses(elapsed: Duration, startup: bool, watched_sweep: bool) -> (Duration, Duration) {
    if startup {
        return (SOONEST, EVERY);
    }
    let cost = elapsed * 10;
    if watched_sweep {
        (SOONEST, EVERY.max(cost).saturating_sub(elapsed))
    } else {
        (cost.clamp(SOONEST, EVERY), EVERY.saturating_sub(elapsed))
    }
}

/// A long pass would keep new text out of search for ten times its length:
/// a burst of closed terminals, or a replaced host segment that makes an
/// otherwise incremental pass read the whole history. Give queued recordings
/// one prompt turn. Require twice the normal rest between such discounts so
/// sustained work cannot advance every other pass. A short pass that replayed
/// nothing keeps its own rest and leaves the mark alone. A replay of any
/// length takes the turn, and only ever moves the mark later.
fn after_named(
    started: Instant,
    finished: Instant,
    rest: Duration,
    replayed: bool,
    allow: &mut Instant,
) -> Duration {
    if !replayed && rest < PROMPT_AFTER {
        return rest;
    }
    let quiet = started >= *allow;
    *allow = (*allow).max(finished + 2 * rest);
    if quiet { SOONEST } else { rest }
}

/// The rest after a pass, and what the kernel named while it lasts (P152). A long rest
/// lets a growing recording gather more for one visit. One that has gone quiet, and stays
/// so, costs the same now as later: it is visited once the rest has been as long as the
/// pass before it, or [`QUIET`] if that is less. After each such visit in one rest it has to
/// be quiet for twice as long, as one that speaks again every few seconds would be visited
/// each time it paused. What still grows waits for the end of the rest.
struct Rest {
    /// From when the quiet ones may be visited.
    early: Instant,

    /// When everything named is visited.
    until: Instant,

    /// The recordings not visited since they were named, and when each last was.
    named: HashMap<PathBuf, Instant>,

    /// How long those that had an early visit in this rest must be quiet for another.
    patience: HashMap<PathBuf, Duration>,

    /// Something changed, if only the host's facts, which name no recording here.
    heard: bool,

    /// The last turn was an early one.
    was_early: bool,
}

/// Whose turn it is to be visited.
#[derive(Debug, PartialEq, Eq)]
enum Turn {
    /// The recordings that went quiet during the rest.
    Quiet(HashSet<PathBuf>),

    /// The rest is over: everything named, or `None` if nothing changed.
    Everything(Option<HashSet<PathBuf>>),
}

impl Rest {
    fn new(now: Instant) -> Rest {
        Rest {
            early: now,
            until: now,
            named: HashMap::new(),
            patience: HashMap::new(),
            heard: false,
            was_early: false,
        }
    }

    /// A pass of `elapsed` ended at `finished` and asks for `rest`. An early pass leaves
    /// the end of the rest where it was, so that a run of them cannot keep a growing
    /// recording, or the next sweep, waiting for ever. One that `replayed` the host log
    /// may have read all of it: nothing is visited before its whole rest is over.
    fn begin(&mut self, finished: Instant, elapsed: Duration, rest: Duration, replayed: bool) {
        let was_early = std::mem::take(&mut self.was_early);
        self.early = finished + elapsed.min(QUIET);
        if replayed {
            self.until = finished + rest;
            self.early = self.until;
        } else if was_early {
            self.until = self.until.max(self.early);
        } else {
            self.until = finished + rest;
        }
    }

    /// The kernel named `dirs` as changed by `now`.
    fn name(&mut self, dirs: HashSet<PathBuf>, now: Instant) {
        self.heard = true;
        self.named.extend(dirs.into_iter().map(|dir| (dir, now)));
    }

    /// How long to sleep before asking for the next [`Turn`].
    fn next_look(&self, now: Instant) -> Duration {
        self.until.saturating_duration_since(now).min(LOOK)
    }

    /// Whose turn it is by `now`, if anybody's.
    fn turn(&mut self, now: Instant) -> Option<Turn> {
        if now >= self.until {
            self.patience.clear();
            let named = self.named.drain().map(|(dir, _)| dir).collect();
            let heard = std::mem::take(&mut self.heard);
            return Some(Turn::Everything(heard.then_some(named)));
        }
        if now < self.early {
            return None;
        }
        let quiet: HashSet<PathBuf> = self
            .named
            .extract_if(|dir, last| {
                let enough = self.patience.get(dir).copied().unwrap_or(QUIET);
                now.saturating_duration_since(*last) >= enough
            })
            .map(|(dir, _)| dir)
            .collect();
        for dir in &quiet {
            let patience = self.patience.entry(dir.clone()).or_insert(QUIET);
            *patience *= 2;
        }
        self.was_early = !quiet.is_empty();
        self.was_early.then_some(Turn::Quiet(quiet))
    }

    /// Sleep until it is somebody's turn, taking down what `watch` names meanwhile.
    fn sleep(&mut self, watch: &mut Watch, data: &Path) -> Turn {
        loop {
            std::thread::sleep(self.next_look(Instant::now()));
            if let Some(dirs) = watch.changes(data) {
                self.name(dirs, Instant::now());
            }
            if let Some(turn) = self.turn(Instant::now()) {
                return turn;
            }
        }
    }
}

/// How often a running indexer looks its index over for damage (P98).
const CHECK_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Whether a failure says the index itself is damaged (P98).
pub(crate) fn index_damaged(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<ttx_index::Error>()
            .is_some_and(ttx_index::Error::is_damage)
    })
}

/// Run the indexer. A damaged index ends it with a status of its own (P98): the daemon
/// can then say so, where any other failure is only an indexer that exited.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    match serve(args) {
        Err(error) if index_damaged(&error) => {
            eprintln!("ttx indexd: {error:#}");
            std::process::exit(index_notice::EXIT_INDEX_DAMAGED)
        }
        done => done,
    }
}

fn serve(args: &[String]) -> anyhow::Result<()> {
    if args == ["--schema-version"] {
        println!("{}", ttx_index::SCHEMA_VERSION);
        return Ok(());
    }
    let [data] = args else {
        anyhow::bail!("usage: ttx __indexd <data dir>");
    };
    ttx_log::return_freed_blocks();

    // Resolve the store before the link-free reads under its text directory.
    // Only the dedicated index and text directories need to be writable.
    fs::create_dir_all(Path::new(data).join("index"))?;
    let data = fs::canonicalize(data)?;
    let index = data.join("index");
    let db = index.join("index.sqlite");
    let mut idx = ingest::open(&db)?;
    let mut open: HashMap<PathBuf, Open> = HashMap::new();
    let mut visited = Visited::default();
    let mut host = ingest::HostReader::default();
    let mut watch = Watch::new().ok();
    let mut told = false;
    // The recordings the next pass visits; `None` is every one.
    let mut dirty: Option<HashSet<PathBuf>> = None;
    let mut next_sweep = Instant::now();
    let mut allow_catch_up = next_sweep;
    let mut resting = Rest::new(next_sweep);
    let mut startup = true;
    let mut recovery = false;

    // When the index is next looked over: at once if the daemon asks, as after an
    // indexer that found damage; else after the first whole sweep, so that a start is
    // not held up, and daily from then.
    let mut next_check = std::env::var_os(index_notice::CHECK_ENV).map(|_| Instant::now());
    // What the file says already, so a restart that changed nothing wakes nobody.
    let head_path = index.join("commands-head");
    let mut head = fs::read_to_string(&head_path).ok();
    let supervised = std::env::var_os(index_notice::ENV).is_some();
    let notify = |event| {
        if supervised {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&[event]).and_then(|()| out.flush());
        }
    };
    loop {
        let started = Instant::now();
        if next_check.is_some_and(|at| started >= at) {
            idx.check().context("check the index")?;
            next_check = Some(Instant::now() + CHECK_EVERY);
        }
        if dirty.is_none() {
            notify(index_notice::BEGIN);
        }
        // Watched or measured first, so bytes that land during the pass bring the next one.
        let covered = watch.as_mut().is_some_and(|watch| match &dirty {
            Some(dirs) => dirs.iter().all(|dir| {
                !ttx_log::tombstone::no_links(&data, dir) || watch.add(dir, Kind::Recording)
            }),
            None => watch.cover(&data, &host.host.released),
        });
        if !covered {
            if dirty.take().is_some() {
                notify(index_notice::BEGIN);
            }
            // No watch to say a file changed under an unchanged directory.
            visited.settled.clear();
            host.aside.clear();
            if !std::mem::replace(&mut told, true) {
                eprintln!("ttx indexd: the store cannot be watched; looking every second instead");
            }
        }
        let seen = (!covered).then(|| written(&data));
        if startup {
            // Watch first, so arrivals during legacy cleanup are queued.
            idx.reclaim_legacy_text()?;
        }
        let rebuilds = host.rebuilds;
        match pass(
            &data,
            &db,
            &mut idx,
            &mut open,
            &mut visited,
            &mut host,
            match (dirty.as_ref(), watch.as_mut()) {
                (Some(dirs), Some(watch)) if resting.was_early => {
                    Visit::Quiet(dirs, &mut resting.named, watch)
                }
                (Some(dirs), watch) => Visit::Only(dirs, watch),
                (None, Some(watch)) if covered => Visit::Watched(watch, &mut head),
                _ => Visit::All,
            },
        ) {
            Ok(true) if dirty.is_none() => {
                notify(index_notice::COMPLETE);
                next_check.get_or_insert_with(Instant::now);
            }
            Ok(true) => {}
            Ok(false) => notify(index_notice::FAILED),
            Err(e) if index_damaged(&e) => return Err(e),
            Err(e) => {
                notify(index_notice::FAILED);
                eprintln!("ttx indexd: {e:#}");
            }
        }
        if host.aside.take_fresh() {
            notify(index_notice::DAMAGED);
        }
        publish_commands(&idx, &db, &mut head);
        let waiting = Instant::now();
        let elapsed = waiting.duration_since(started);
        let (mut rest, delay) = pauses(elapsed, startup, dirty.is_none() && covered);
        let replayed = dirty.is_some() && host.rebuilds != rebuilds;
        if dirty.is_none() {
            next_sweep = waiting + delay;
        } else if replayed || !resting.was_early {
            rest = after_named(started, waiting, rest, replayed, &mut allow_catch_up);
        }
        if recovery && let Some(watch) = &mut watch {
            // Apply the old backoff only to repeated recovery scans.
            watch.recover_after = waiting + (elapsed * 10).clamp(SOONEST, EVERY);
        }
        startup = false;
        recovery = false;
        resting.begin(waiting, elapsed, rest, replayed);
        dirty = None;
        match &mut watch {
            Some(watch) if covered => {
                let changed = match resting.sleep(watch, &data) {
                    Turn::Quiet(dirs) => {
                        dirty = Some(dirs);
                        continue;
                    }
                    // What leaves no bytes in a recording is found by visiting them all,
                    // even when a steady stream of changes keeps us busy.
                    Turn::Everything(named) => watch.after_rest(named, next_sweep),
                };
                match changed {
                    Some(Changed::Some(dirs)) => {
                        // An event is a change, whatever the directory's stamp says.
                        for dir in &dirs {
                            visited.settled.remove(dir);
                        }
                        if Instant::now() < next_sweep {
                            dirty = Some(dirs);
                        }
                    }
                    // Events may have been lost.
                    Some(Changed::All) => {
                        visited.settled.clear();
                        host.aside.clear();
                        recovery = true;
                    }
                    None => {}
                }
            }
            _ => {
                std::thread::sleep(rest);
                resting.named.clear();
                while waiting.elapsed() < EVERY && Some(written(&data)) == seen {
                    std::thread::sleep(LOOK);
                }
                // What that pass settled had no watch behind it.
                visited.settled.clear();
                host.aside.clear();

                // Every recording is read again whatever the watches held say. Their
                // events are read only so that the queue does not fill, as it would with
                // the kernel's word of each watch the sweeps give up.
                if let Some(watch) = &mut watch {
                    watch.drain(Duration::ZERO);
                }
            }
        }
    }
}

/// Wake subscribers after each live batch and at the end of a pass.
/// Output alone must not wake them. Retry a failed write on the next batch.
fn publish_commands(idx: &Index, db: &Path, head: &mut Option<String>) {
    if let Ok(now) = idx.command_head()
        && head.as_deref() != Some(now.as_str())
        && fs::write(db.with_file_name("commands-head"), &now).is_ok()
    {
        *head = Some(now);
    }
}

/// What a watched directory holds.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// The store root also holds the compressor's transient scratch.
    Root,
    /// The store's shape: a change here calls for a look at everything.
    Top,
    /// Recordings, each a directory.
    Parent,
    /// One recording's segments.
    Recording,
    /// A recording whose watch was given up: what was queued before the kernel says it
    /// went is still named.
    Leaving,
    /// One boot's process facts.
    Host,
}

/// What changed while the indexer waited.
#[derive(Debug, PartialEq)]
enum Changed {
    /// More than can be named: every recording is visited.
    All,
    /// These recordings, and the process facts if it names none.
    Some(HashSet<PathBuf>),
}

/// The kernel's word that the store changed, so a waiting indexer does no work.
struct Watch {
    fd: OwnedFd,
    watched: HashMap<i32, (PathBuf, Kind)>,
    /// Each watched directory's watch and the `(dev, ino)` it was added as: `None` once
    /// events were lost, so that it is added again.
    paths: HashMap<PathBuf, (i32, Option<(u64, u64)>)>,

    /// The closed runs and the ended terminals, which have no watch. A user may hold only
    /// so many watches (`fs.inotify.max_user_watches`), and a store keeps every recording
    /// it made, so one watch each would in time leave none for the rest.
    ///
    /// The daemon appends nothing to a closed run, and what is made or taken in it moves
    /// its directory's stamp, which each sweep compares. One stays here while its
    /// directory does: nothing takes a `closed` marker away, and no later run has its id.
    ///
    /// A terminal has ended when the host's facts released it. Each sweep reads every
    /// terminal, so what retention or a loss boundary changes in an ended one is found
    /// then. The daemon binds a terminal in the host's facts each time it opens a segment
    /// in it, which is when its watch is put back ([`Self::bound`]).
    unwatched: HashSet<PathBuf>,

    /// An overflow or an unwatched tree during a sweep still needs a fresh sweep.
    rescan: bool,
    /// Earliest next recovery. Named changes can still be handled meanwhile.
    recover_after: Instant,
}

impl Watch {
    fn new() -> std::io::Result<Self> {
        // SAFETY: the call takes no pointers.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: the descriptor was just created and nothing else owns it.
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            watched: HashMap::new(),
            paths: HashMap::new(),
            unwatched: HashSet::new(),
            rescan: false,
            recover_after: Instant::now(),
        })
    }

    /// Watch every directory whose change calls for a pass, but a closed run's and that
    /// of a terminal `released` in the host's facts. False if one that exists could not
    /// be watched, so the caller measures the store instead.
    fn cover(&mut self, data: &Path, released: &HashSet<String>) -> bool {
        // Each parent before it is listed, so a child made meanwhile is announced.
        let owned = data.join("owned");
        let runs = data.join("runs");
        let host = data.join("host");
        let terminals = data.join("terminals");
        let mut covered = self.add(data, Kind::Root);
        covered &= [&host, &owned, &runs]
            .into_iter()
            .all(|dir| self.add(dir, Kind::Top));
        covered &= self.add(&terminals, Kind::Parent);
        covered &= subdirs(&owned)
            .iter()
            .chain(&subdirs(&runs))
            .all(|dir| self.add(dir, Kind::Parent));
        covered &= subdirs(&host).iter().all(|dir| self.add(dir, Kind::Host));
        let (dirs, complete) = recordings(data);
        covered &= complete;

        // Built again from the recordings listed, so one deleted since is not kept, and a
        // terminal bound again is watched again.
        let known = std::mem::take(&mut self.unwatched);
        let mut unwatched = HashSet::with_capacity(known.len());
        let mut budget = GIVEN_UP_A_SWEEP;
        let (mut ended, mut live) = (Vec::new(), Vec::new());
        for dir in dirs {
            let over = if dir.starts_with(&runs) {
                known.contains(&dir) || dir.join(RUN_CLOSED).is_file()
            } else {
                dir.parent() == Some(&terminals)
                    && dir
                        .file_name()
                        .and_then(|id| id.to_str())
                        .is_some_and(|id| released.contains(id))
            };
            if over { &mut ended } else { &mut live }.push(dir);
        }

        // Given up first, so their watches are there for the rest to take.
        for dir in ended {
            if self.release(&dir, &mut budget) {
                unwatched.insert(dir);
            } else {
                live.push(dir);
            }
        }
        for dir in live {
            if !covered {
                break;
            }
            covered = self.add(&dir, Kind::Recording);
        }
        self.unwatched = unwatched;
        covered
    }

    /// Give up the watch of `dir`, if it has one and `budget` has room; whether it has none
    /// now. The kernel's word that it went ([`libc::IN_IGNORED`]) takes it from `watched`,
    /// so a change queued before then is still named.
    fn release(&mut self, dir: &Path, budget: &mut usize) -> bool {
        let Some(&(watch, _)) = self.paths.get(dir) else {
            return true;
        };
        if *budget == 0 {
            return false;
        }
        self.paths.remove(dir);
        if let Some((_, kind)) = self.watched.get_mut(&watch).filter(|(path, _)| path == dir) {
            *kind = Kind::Leaving;
            *budget -= 1;
            // SAFETY: the call takes no pointers.
            unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), watch) };
        }
        true
    }

    /// Watch again each terminal the host's facts just spoke of and have not `released`:
    /// one that had ended is bound again, and the daemon writes to it once more. Called
    /// before any of them is read, so that what lands after the reading is an event.
    fn bound(&mut self, data: &Path, spoken: &HashSet<String>, released: &HashSet<String>) {
        if self.unwatched.is_empty() {
            return;
        }
        let terminals = data.join("terminals");
        for id in spoken.iter().filter(|id| !released.contains(*id)) {
            let dir = terminals.join(id);
            if self.unwatched.remove(&dir) && !self.add(&dir, Kind::Recording) {
                self.rescan = true;
            }
        }
    }

    /// Watch one directory. One not there yet is announced by its parent's watch, and a
    /// closed run or an ended terminal needs none.
    fn add(&mut self, dir: &Path, kind: Kind) -> bool {
        use std::os::unix::fs::MetadataExt;
        if self.unwatched.contains(dir) {
            return true;
        }
        let id = match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => (meta.dev(), meta.ino()),
            Ok(_) => return false,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.paths.remove(dir);
                return true;
            }
            Err(_) => return false,
        };
        if self
            .paths
            .get(dir)
            .is_some_and(|(_, seen)| *seen == Some(id))
        {
            return true;
        }
        let Ok(path) = CString::new(dir.as_os_str().as_bytes()) else {
            return false;
        };
        let shape = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_DELETE | libc::IN_MOVED_FROM;
        // The daemon rewrites its own journals in the store root every second,
        // so only segments and their parents' ledgers need write events.
        let mask = match kind {
            // A recording's own stamp moved (the daemon, at `ttx index recheck`) is reported
            // as a write to it too.
            Kind::Recording | Kind::Leaving | Kind::Host | Kind::Parent => shape | libc::IN_MODIFY,
            Kind::Root | Kind::Top => shape,
        };
        // SAFETY: `path` is a NUL-terminated string that outlives the call.
        let added = unsafe {
            libc::inotify_add_watch(
                self.fd.as_raw_fd(),
                path.as_ptr(),
                mask | libc::IN_DONT_FOLLOW | libc::IN_ONLYDIR,
            )
        };
        if added >= 0 {
            let owned = dir.to_owned();
            if let Some((old, _)) = self.watched.insert(added, (owned.clone(), kind))
                && old != owned
            {
                self.paths.remove(&old);
            }
            self.paths.insert(owned, (added, Some(id)));
            return true;
        }
        std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
    }

    /// Events were lost: have the next `cover` add every watch again, and keep each one's
    /// number, which `release` needs for a recording that ends meanwhile. The kernel's word
    /// of a watch given up may be among what was lost, so none is waited for.
    fn lost(&mut self) {
        for (_, seen) in self.paths.values_mut() {
            *seen = None;
        }
        self.watched.retain(|_, (_, kind)| *kind != Kind::Leaving);
    }

    /// What to visit after a rest in which `named` changed: everything if a recovery is
    /// owed and its time has come. If nothing changed, wait for it until `next_sweep`.
    fn after_rest(
        &mut self,
        named: Option<HashSet<PathBuf>>,
        next_sweep: Instant,
    ) -> Option<Changed> {
        let now = Instant::now();
        let Some(named) = named else {
            return self.wait(next_sweep.saturating_duration_since(now));
        };
        if self.rescan && now >= self.recover_after {
            self.rescan = false;
            Some(Changed::All)
        } else {
            Some(Changed::Some(named))
        }
    }

    /// Coalesce repeated losses without blocking named changes or sleeping
    /// past the time we owe a recovery, even when no more events arrive.
    fn wait(&mut self, limit: Duration) -> Option<Changed> {
        let mut wait = limit;
        if self.rescan {
            let remaining = self.recover_after.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.rescan = false;
                return Some(Changed::All);
            }
            wait = wait.min(remaining);
        }
        let changes = self.drain(wait);
        self.rescan |= changes.as_ref().is_some_and(|(_, all)| *all);
        if self.rescan && (changes.is_none() || Instant::now() >= self.recover_after) {
            self.rescan = false;
            return Some(Changed::All);
        }
        changes.map(|(dirs, _)| Changed::Some(dirs))
    }

    /// Keep the known recordings even when another event in this burst
    /// requires a follow-up sweep. Watch new directories before reading.
    fn changes(&mut self, data: &Path) -> Option<HashSet<PathBuf>> {
        let (dirs, all) = self.drain(Duration::ZERO)?;
        self.rescan |= all;
        for dir in &dirs {
            if ttx_log::tombstone::no_links(data, dir) && !self.add(dir, Kind::Recording) {
                self.rescan = true;
            }
        }
        Some(dirs)
    }

    /// Named recordings and whether any event also demands a full scan.
    fn drain(&mut self, limit: Duration) -> Option<(HashSet<PathBuf>, bool)> {
        let fd = self.fd.as_raw_fd();
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let limit = i32::try_from(limit.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `poll` is one valid entry for the length given.
        unsafe { libc::poll(&raw mut poll, 1, limit) };
        let (mut dirs, mut all, mut any) = (HashSet::new(), false, false);
        let mut lately = Lately::default();
        let mut events = [0u8; 16384];
        loop {
            // SAFETY: the buffer is valid for its length, and the descriptor does not block.
            let read = unsafe { libc::read(fd, events.as_mut_ptr().cast(), events.len()) };
            let Ok(read) = usize::try_from(read) else {
                break;
            };
            if read == 0 {
                break;
            }
            any = true;
            // Each event: watch i32, mask u32, cookie u32, name length u32, name.
            let mut rest = &events[..read];
            while let Some((head, tail)) = rest.split_first_chunk::<16>() {
                let field = |at: usize| {
                    u32::from_ne_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]])
                };
                let (mask, len) = (field(4), field(12) as usize);
                let name = tail.get(..len).unwrap_or_default();
                rest = tail.get(len..).unwrap_or_default();
                let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
                let made = mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0;
                let watch = field(0) as i32;
                // Removed watches and queue overflow (wd -1) both need a full pass; but for
                // the watch of a deleted recording whose directory went, which the pass
                // forgets by its ledger line, and one given up, which may be held again
                // by now under another number.
                if mask & libc::IN_Q_OVERFLOW != 0 {
                    self.lost();
                    all = true;
                    continue;
                }
                if mask & libc::IN_IGNORED != 0 {
                    if let Some((dir, kind)) = self.watched.remove(&watch) {
                        if kind == Kind::Leaving {
                            continue;
                        }
                        self.paths.remove(&dir);
                        if kind == Kind::Recording
                            && (ttx_log::tombstone::is_tombstoned(&dir) || lately.named(&dir))
                        {
                            continue;
                        }
                    }
                    all = true;
                    continue;
                }
                match self.watched.get(&watch) {
                    // Retention clears and recreates its scratch at startup.
                    // It never contains a recording that we need to watch.
                    Some((_, Kind::Root))
                        if name == b"sealing"
                            && mask & libc::IN_ISDIR != 0
                            && mask & (libc::IN_CREATE | libc::IN_DELETE) != 0 => {}
                    Some((dir, Kind::Recording | Kind::Leaving)) => {
                        dirs.insert(dir.clone());
                    }
                    // A recording's own stamp moved, as at `ttx index recheck`. Its parent
                    // names it, so one with no watch of its own is read again all the same.
                    Some((dir, Kind::Parent))
                        if mask & libc::IN_MODIFY != 0
                            && mask & libc::IN_ISDIR != 0
                            && !name.is_empty() =>
                    {
                        dirs.insert(dir.join(std::ffi::OsStr::from_bytes(name)));
                    }
                    // The follower reads all new ledger entries on the next
                    // pass. The ledger itself is never a recording to watch.
                    Some((_, Kind::Parent))
                        if mask & libc::IN_MODIFY != 0
                            || (made
                                && (name == ttx_log::removals::LEDGER.as_bytes()
                                    || name == ttx_log::expired::LEDGER.as_bytes())) => {}
                    Some((dir, Kind::Parent)) if made && !name.is_empty() => {
                        dirs.insert(dir.join(std::ffi::OsStr::from_bytes(name)));
                    }
                    // A deleted recording's directory going: the pass forgets it by its
                    // ledger line, and need not visit every other for it.
                    Some((dir, Kind::Parent))
                        if ttx_log::tombstone::is_tombstoned(
                            &dir.join(std::ffi::OsStr::from_bytes(name)),
                        ) => {}
                    // An expired run's directory going (P94): the pass drops it by its
                    // ledger line, as it forgets a deleted one.
                    Some((dir, Kind::Parent))
                        if lately.named(&dir.join(std::ffi::OsStr::from_bytes(name))) => {}
                    // The pass reads which terminals the new facts concern.
                    Some((_, Kind::Host)) => {}
                    _ => all = true,
                }
            }
        }
        any.then_some((dirs, all))
    }
}

/// The runs the ledgers of expired runs named last, read once for each directory of
/// runs while one batch of events is taken: whether a directory that went was taken by
/// retention, which names it before it removes it.
#[derive(Default)]
struct Lately(HashMap<PathBuf, HashSet<String>>);

impl Lately {
    /// More lines than retention adds while a long pass keeps events waiting.
    const LINES: usize = 4096;

    /// Whether the newest lines of the ledger beside `dir` name it.
    fn named(&mut self, dir: &Path) -> bool {
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
        else {
            return false;
        };
        if !self.0.contains_key(parent) {
            let lines = ttx_log::expired::tail(parent, Self::LINES).unwrap_or_default();
            let names = lines.into_iter().map(|line| line.name).collect();
            self.0.insert(parent.to_path_buf(), names);
        }
        self.0.get(parent).is_some_and(|names| names.contains(name))
    }
}

/// The marker a sealed run carries (`ttxd`'s `runs::CLOSED`): nothing more is written to it.
const RUN_CLOSED: &str = "closed";

/// The most watches one sweep gives up. The kernel queues a word for each, and loses
/// events once 16,384 wait (`fs.inotify.max_queued_events`, as shipped): a start finds
/// every terminal ever recorded watched and most of them ended. The rest keep their
/// watches until the next sweep.
const GIVEN_UP_A_SWEEP: usize = 4096;
const TTY_OPEN: &str = ", tty open";
/// Ends the stamp of a recording there is more to read of: a command's output still coming,
/// or the rest of a replay after the slice that committed.
const PENDING: &str = ", pending";
/// Ends the stamp of a closed terminal read to its end, where the last record is cut short:
/// nothing more will come of it. Not [`PENDING`], which a slice also leaves (P109).
const TORN: &str = ", torn";

/// Every recording directory in the store: observed terminals, then each uid's owned ones.
fn recordings(data: &Path) -> (Vec<PathBuf>, bool) {
    let mut complete = true;
    let mut list = |dir: &Path| {
        let (dirs, ok) = list_dirs(dir);
        complete &= ok;
        dirs
    };
    let mut dirs = list(&data.join("terminals"));
    for root in ["owned", "runs"] {
        for uid in list(&data.join(root)) {
            dirs.extend(list(&uid));
        }
    }
    (dirs, complete)
}

/// The directories of runs and observed recordings affected by one or more removals.
fn removed(data: &Path, follower: &mut ttx_log::removals::Follower) -> HashSet<PathBuf> {
    let mut parents = subdirs(&data.join("runs"));
    let terminals = data.join("terminals");
    if ttx_log::tombstone::no_links(data, &terminals) {
        parents.push(terminals);
    }
    parents
        .iter()
        .flat_map(|parent| {
            follower
                .news(parent)
                .into_iter()
                .map(|removal| parent.join(&removal.name))
        })
        .collect()
}

/// Drop from the index the runs that retention took whole (P94): each line a ledger of
/// expired runs has gained names one. A run whose directory is still there is kept
/// aside, unread, until it has gone: read meanwhile, it would be indexed again from
/// what is left of it, after its line was passed. A ledger is read from its start at a
/// start, a read's worth at a time, and what the index has nothing of costs one lookup.
fn retire_expired(
    data: &Path,
    reader: &mut ingest::HostReader,
    idx: &mut Index,
    open: &mut HashMap<PathBuf, Open>,
    visited: &mut Visited,
) {
    let absent = |path: &Path| matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    let mut drop_gone = |expiring: &mut HashSet<PathBuf>| {
        expiring.retain(|dir| {
            open.remove(dir);
            visited.forget(dir);
            let Some((_, key)) = recording_key(data, dir) else {
                return false;
            };

            // Deleted since it was named: the pass forgets it by the removal's line,
            // which owes the scrub a deletion is owed.
            if ttx_log::tombstone::is_tombstoned(dir) {
                return false;
            }
            if !absent(dir) {
                return true;
            }

            // Text that a visit under way when the line came wrote after retention
            // took the rest: nothing else would take it.
            if let Some(text) = text_dir(data, dir)
                && ttx_log::tombstone::no_links(data, &text)
                && !absent(&text)
                && let Err(e) = fs::remove_dir_all(&text)
            {
                eprintln!("ttx indexd: cannot remove {}: {e}", text.display());
                return true;
            }

            // Kept, to be asked again, only where the index could not be written.
            idx.retire(&key)
                .inspect_err(|e| eprintln!("ttx indexd: cannot drop expired {key}: {e}"))
                .is_err()
        });
    };
    for parent in subdirs(&data.join("runs")) {
        loop {
            match reader.expired.news(&parent) {
                Ok(lines) if lines.is_empty() => break,
                Ok(lines) => {
                    let named = lines.into_iter().map(|line| parent.join(line.name));
                    reader.expiring.extend(named);
                    drop_gone(&mut reader.expiring);
                }
                Err(e) => {
                    let ledger = parent.join(ttx_log::expired::LEDGER);
                    eprintln!("ttx indexd: cannot read {}: {e}", ledger.display());
                    break;
                }
            }
        }
    }
    drop_gone(&mut reader.expiring);
}

/// The stored byte count used to notice growth between full sweeps.
fn written(data: &Path) -> u64 {
    let (mut dirs, _) = recordings(data);
    let host = data.join("host");
    dirs.extend(subdirs(&host));
    if !host.is_symlink() {
        dirs.push(host);
    }
    dirs.iter()
        .filter_map(|dir| fs::read_dir(dir).ok())
        .flatten()
        .filter_map(|entry| entry.ok()?.metadata().ok())
        .filter(|metadata| metadata.is_file())
        .map(|file| file.len())
        .sum()
}

/// Bound speculative rendering during replay. Larger recordings get their
/// normal incremental renderer as soon as the host facts are available.
const PREVIEW_BYTES: u64 = 4 << 20;
/// Only work ahead of the normal pass. Every changed path is still reconciled.
const PREVIEW_QUEUE: usize = 256;

/// Show fresh PTY text before process replay can establish command boundaries.
/// Use a disposable renderer and never advance a retention watermark. A
/// partial archive or a possible copy of an owned shell needs the full pass.
fn preview(data: &Path, dir: &Path, owned: &ProxyPids, idx: &mut Index) -> anyhow::Result<()> {
    let Some((id, key)) = recording_key(data, dir) else {
        return Ok(());
    };
    let text = text_dir(data, dir).context("a recording outside the store")?;
    if dir.starts_with(data.join("runs"))
        || !ttx_log::tombstone::no_links(data, dir)
        || !ttx_log::tombstone::no_links(data, &text)
        || ttx_log::tombstone::is_tombstoned(dir)
        || text.join(COPY).exists()
        || idx.ingested(&key)?.as_deref() == Some(COPY)
        || expired_text(&text)? != 0
    {
        return Ok(());
    }
    let mut segments = Vec::new();
    let mut bytes = 0_u64;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "seg") {
            // Do not turn a burst of appends into repeated large replays.
            bytes = bytes.saturating_add(ttx_log::logical_len(&path)?);
            if bytes > PREVIEW_BYTES {
                return Ok(());
            }
            segments.push(path);
        }
    }
    segments.sort();
    let Some(first) = segments.first().and_then(|p| segment_id(p)) else {
        return Ok(());
    };
    if !ingest::expired_raw(dir)?.is_empty()
        || (dir.starts_with(data.join("terminals"))
            && ingest::first_written_by_any(&segments[..1], owned))
    {
        return Ok(());
    }
    let mut session = Session::keyed(&key, &id)?;
    session.seed(dir, first);
    session.feed(&segments, &[], &[])?;
    if session
        .unresolved(segments.last().and_then(|p| segment_id(p)))
        .is_some()
    {
        return Ok(());
    }
    let text = session.snapshot(&[], 0)?;
    if !ttx_log::tombstone::is_tombstoned(dir) && ingest::expired_raw(dir)?.is_empty() {
        idx.preview_text(&key, &text.chunks)?;
    }
    Ok(())
}

/// Keep separate admission limits and alternate across replay callbacks so
/// a burst of new runs cannot displace terminals, or vice versa.
#[derive(Default)]
struct Previews {
    terminals: VecDeque<PathBuf>,
    runs: VecDeque<PathBuf>,
    run_next: bool,
}

impl Previews {
    /// Admission is best effort. The regular pass still visits every change.
    fn push(&mut self, dir: &Path, runs: &Path) {
        let queue = if dir.starts_with(runs) {
            &mut self.runs
        } else {
            &mut self.terminals
        };
        if queue.len() < PREVIEW_QUEUE && !queue.iter().any(|path| path == dir) {
            queue.push_back(dir.to_owned());
        }
    }

    /// Prefer the other kind after each successful dequeue.
    fn pop(&mut self) -> Option<PathBuf> {
        if !self.runs.is_empty() && (self.run_next || self.terminals.is_empty()) {
            self.run_next = false;
            self.runs.pop_front()
        } else {
            let path = self.terminals.pop_front()?;
            self.run_next = true;
            Some(path)
        }
    }
}

/// Bound the number of filesystem entries inspected for one early run.
const EARLY_RUN_FILES: usize = 256;

/// Only small loose runs can jump ahead of host replay. Count the retained
/// log too, since deriving an old command can require its archived text.
fn small_run(data: &Path, dir: &Path) -> std::io::Result<bool> {
    let Some(text) = text_dir(data, dir) else {
        return Ok(false);
    };
    let mut bytes = 0_u64;
    let mut files = 0;
    for folder in [dir, &text] {
        if !ttx_log::tombstone::no_links(data, folder) {
            return Ok(false);
        }
        let entries = match fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            files += 1;
            let entry = entry?;
            if files > EARLY_RUN_FILES || !entry.file_type()?.is_file() {
                return Ok(false);
            }
            let path = entry.path();
            let len = if path.extension().is_some_and(|ext| ext == "seg") {
                ttx_log::logical_len(&path)?
            } else {
                entry.metadata()?.len()
            };
            bytes = bytes.saturating_add(len);
            if bytes > PREVIEW_BYTES {
                return Ok(false);
            }
        }
    }
    // The normal pass invalidates old renderers against the removal ledger
    // before it can rebuild the remaining outputs of a withdrawn run.
    if !ttx_log::removals::removed_commands(dir).is_empty() {
        return Ok(false);
    }
    match ttx_log::packs::Pack::open(dir)? {
        Some(pack) => Ok(!pack.has_rows_now()?),
        None => Ok(true),
    }
}

/// Which recordings to visit and whether to accept live changes on the way.
enum Visit<'a> {
    All,
    Watched(&'a mut Watch, &'a mut Option<String>),

    /// These, and the terminals the host's facts speak of. The watch, where the store has
    /// one, is for a terminal among them that is bound again.
    Only(&'a HashSet<PathBuf>, Option<&'a mut Watch>),

    /// These, gone quiet in a rest that goes on, and no others: another terminal the host's
    /// facts speak of is busy, and is named now in the second ([`Rest::named`]). The facts
    /// are kept, and it is visited with them in its turn. An index scrub that is owed waits
    /// for the end of the rest, so that deletions one after another cost one scrub. The
    /// watch is as for `Only`.
    Quiet(
        &'a HashSet<PathBuf>,
        &'a mut HashMap<PathBuf, Instant>,
        &'a mut Watch,
    ),
}

/// Include terminals named by process events even when no byte followed.
fn include_spoken(data: &Path, dirs: &mut HashSet<PathBuf>, spoken: HashSet<String>) {
    let terminals = data.join("terminals");
    dirs.extend(
        spoken
            .into_iter()
            .map(|id| terminals.join(id))
            .filter(|dir| dir.is_dir()),
    );
}

/// The terminals the host's new facts speak of, each one they bind again watched again
/// ([`Watch::bound`]) before a caller reads it.
fn read_host(
    reader: &mut ingest::HostReader,
    data: &Path,
    watch: Option<&mut Watch>,
) -> HashSet<String> {
    let spoken = reader.read(&data.join("host")).1;
    if let Some(watch) = watch {
        watch.bound(data, &spoken, &reader.host.released);
    }
    spoken
}

/// Refresh the proxy list before checking observed terminals for owned copies.
fn proxies(data: &Path, cache: &mut ingest::OwnedProxies) -> ProxyPids {
    cache.read(
        &subdirs(&data.join("owned"))
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>(),
    )
}

/// During host replay a terminal can show provisional text. Runs have their
/// own process evidence and can be indexed in full. Reconcile both between
/// historical visits, including removals and retries.
fn pass(
    data: &Path,
    db: &Path,
    idx: &mut Index,
    open: &mut HashMap<PathBuf, Open>,
    visited: &mut Visited,
    reader: &mut ingest::HostReader,
    visit: Visit<'_>,
) -> anyhow::Result<bool> {
    // With a head to publish, live changes are taken on the way.
    let (only, mut waiting, mut watch, mut head) = match visit {
        Visit::All => (None, None, None, None),
        Visit::Watched(watch, head) => (None, None, Some(watch), Some(head)),
        Visit::Only(dirs, watch) => (Some(dirs), None, watch, None),
        Visit::Quiet(dirs, waiting, watch) => (Some(dirs), Some(waiting), Some(watch), None),
    };
    let mut next = Instant::now();
    let mut pending = HashSet::new();
    let mut previews = Previews::default();
    let mut retry = HashSet::new();
    let host_dir = data.join("host");
    let mut host_changed = false;
    let owed = db.with_extension("scrub-owed");
    let runs = data.join("runs");
    let spoken = reader.read_with_progress(&host_dir, |cache| {
        let (Some(watch), Some(head)) = (watch.as_deref_mut(), head.as_deref_mut()) else {
            return;
        };
        if Instant::now() < next {
            return;
        }
        if let Some(changed) = watch.changes(data) {
            host_changed = true;
            for dir in changed {
                previews.push(&dir, &runs);
                pending.insert(dir);
            }
        }
        if !previews.runs.is_empty() || !previews.terminals.is_empty() {
            let deadline = Instant::now() + SOONEST;
            let mut owned = None;
            let mut assertions = None;
            while Instant::now() < deadline {
                let Some(dir) = previews.pop() else {
                    break;
                };

                // A run never uses terminal bindings or proxy ownership. Keep
                // the regular checks for hidden, removed and unfinished output.
                if dir.starts_with(&runs) {
                    if small_run(data, &dir).unwrap_or(false) {
                        let assertions = assertions.get_or_insert_with(|| {
                            ingest::read_assertions(&ingest::assertions_dir(db))
                        });
                        // A deletion may have unlinked the previous text log
                        // between callbacks. Reopen from the checked evidence.
                        open.remove(&dir);
                        visited.settled.remove(&dir);
                        if let Err(error) = one(
                            data,
                            &dir,
                            &ingest::Host::default(),
                            &ProxyPids::new(),
                            assertions,
                            &owed,
                            idx,
                            open,
                            visited,
                        ) {
                            failed_recording(data, &dir, open, idx, &owed, error, &mut retry);
                        }
                    }
                } else {
                    let owned = owned.get_or_insert_with(|| proxies(data, cache));
                    let _ = preview(data, &dir, owned, idx);
                }
            }
            if assertions.is_some() {
                publish_commands(idx, db, head);
            }
        }
        next = Instant::now() + SOONEST;
    });
    if let Some(watch) = watch.as_deref_mut() {
        watch.bound(data, &spoken, &reader.host.released);
    }
    let (dirs, mut complete) = match only {
        Some(only) => {
            include_spoken(data, &mut pending, spoken);
            if let Some(waiting) = &mut waiting {
                let now = Instant::now();
                let busy = pending.drain().filter(|dir| !only.contains(dir));
                waiting.extend(busy.map(|dir| (dir, now)));
            }
            pending.extend(only.iter().cloned());
            (Vec::new(), true)
        }
        None => {
            // The host's new facts may change how a terminal reads.
            for id in &spoken {
                reader.aside.forget(&data.join("terminals").join(id));
            }
            recordings(data)
        }
    };
    let mut removed_dirs = removed(data, &mut reader.removals);
    removed_dirs.extend(reader.retry_withdrawals.drain());
    retire_expired(data, reader, idx, open, visited);
    let mut owned = proxies(data, &mut reader.owned);
    let mut assertions = ingest::read_assertions(&ingest::assertions_dir(db));

    // A withdrawal invalidates even an open renderer: its memory can still
    // contain text the ledger removed, and some directories are already gone.
    for dir in &removed_dirs {
        open.remove(dir);
    }
    pending.extend(removed_dirs.iter().cloned());
    if host_changed {
        // A watch event can be only a release or a rotation of the host log.
        let spoken = read_host(reader, data, watch.as_deref_mut());
        include_spoken(data, &mut pending, spoken);
    }
    let mut live = HashSet::new();
    let mut remaining = dirs.into_iter();
    let mut urgent = pending.into_iter();
    loop {
        let historical = urgent.len() == 0;
        let dir = if let Some(dir) = urgent.next() {
            visited.settled.remove(&dir);
            if head.is_some() {
                live.insert(dir.clone());
            }
            dir
        } else if let Some(dir) = remaining.find(|dir| !live.contains(dir)) {
            dir
        } else {
            break;
        };
        if reader.expiring.contains(&dir) {
            continue;
        }

        // What failed twice as it stands is not read a third time (P97), unless asked for.
        let before = reader.aside.knows(&dir).then(|| stamp_of(data, &dir));
        if historical && before.is_some_and(|stamp| reader.aside.holds(&dir, stamp, Instant::now()))
        {
            continue;
        }

        // One terminal must not stop the rest; it is retried next pass.
        match one(
            data,
            &dir,
            &reader.host,
            &owned,
            &assertions,
            &owed,
            idx,
            open,
            visited,
        ) {
            Ok(()) => {
                retry.remove(&dir);
                reader.aside.forget(&dir);
            }
            // Every recording would fail the same way: the index is what is wrong (P98).
            Err(error) if index_damaged(&error) => return Err(error),
            Err(error) => {
                complete = false;
                let its_own = recordings_own(&error);
                failed_recording(data, &dir, open, idx, &owed, error, &mut retry);
                if removed_dirs.contains(&dir) && dir.is_dir() {
                    // A withdrawal hides all hits until its remaining text can be read again.
                    retry.insert(dir.clone());
                }

                // Stamped after the failure's own writes. Never what is deleted or owed a
                // withdrawal: that is retried every pass.
                let owed_removal = retry.contains(&dir) || ttx_log::tombstone::is_tombstoned(&dir);
                if its_own && !owed_removal {
                    let after = stamp_of(data, &dir);
                    reader.aside.failed(&dir, before, after, Instant::now());
                } else {
                    reader.aside.forget(&dir);
                }
            }
        }

        visited.unsettled.settle(data, Instant::now());

        // Finish each live batch and advance history between bursts.
        if historical
            && let (Some(watch), Some(head)) = (watch.as_deref_mut(), head.as_deref_mut())
            && Instant::now() >= next
        {
            publish_commands(idx, db, head);
            if let Some(mut changed) = watch.changes(data) {
                let spoken = read_host(reader, data, Some(&mut *watch));
                include_spoken(data, &mut changed, spoken);
                for dir in removed(data, &mut reader.removals) {
                    open.remove(&dir);
                    removed_dirs.insert(dir.clone());
                    changed.insert(dir);
                }
                retire_expired(data, reader, idx, open, visited);
                if !changed.is_empty() {
                    owned = proxies(data, &mut reader.owned);
                    assertions = ingest::read_assertions(&ingest::assertions_dir(db));
                    urgent = changed.into_iter();
                }
            }
            next = Instant::now() + SOONEST;
        }
    }
    reader.retry_withdrawals = retry;
    if only.is_none() {
        reader.aside.drop_gone();

        // Walking the heap to see what is free costs more than a pass over a few recordings.
        trim_freed();
    }

    // A visit takes a run out of the queue, so a pass with none to visit settles here.
    visited.unsettled.settle(data, Instant::now());
    if waiting.is_none() {
        finish_pass(open, idx, &owed, Instant::now())?;
    }
    Ok(complete)
}

/// A failed early visit has the same retention and withdrawal obligations
/// as a normal one. Do not wait for the historical sweep to reach this path.
fn failed_recording(
    data: &Path,
    dir: &Path,
    open: &mut HashMap<PathBuf, Open>,
    idx: &mut Index,
    owed: &Path,
    error: anyhow::Error,
    retry: &mut HashSet<PathBuf>,
) {
    open.remove(dir);
    if let Some(text) = text_dir(data, dir)
        && ttx_log::tombstone::no_links(data, &text)
        && let Err(error) = revoke_rendered(&text)
    {
        eprintln!(
            "ttx indexd: cannot revoke watermark for {}: {error}",
            dir.display()
        );
    }
    eprintln!("ttx indexd: {}: {error:#}", dir.display());
    if let Err(error) = forget_stale(data, dir, idx, owed) {
        eprintln!("ttx indexd: cannot withdraw {}: {error:#}", dir.display());
        retry.insert(dir.to_owned());
    }
}

/// Release idle renderer state, and finish any pending index scrub.
fn finish_pass(
    open: &mut HashMap<PathBuf, Open>,
    idx: &mut Index,
    owed: &Path,
    now: Instant,
) -> anyhow::Result<()> {
    if let Some(cutoff) = now.checked_sub(IDLE) {
        open.retain(|_, recording| recording.seen > cutoff);
    }
    idx.prune_live_prefixes();
    scrub_if_owed(idx, owed)
}

/// Free heap the allocator may keep between passes. A terminal's text, released when it
/// ends or goes idle, otherwise stays resident: 278 MB after an 80 MB burst, 21 MB trimmed.
#[cfg(target_env = "gnu")]
const FREE_KEPT: usize = 64 << 20;

/// Hand back to the system what released terminals held, once glibc keeps much of it free.
#[cfg(target_env = "gnu")]
fn trim_freed() {
    // SAFETY: both calls only read or adjust glibc's own heap, and take no pointers.
    let free = unsafe { libc::mallinfo2() }.fordblks;
    if free > FREE_KEPT {
        // SAFETY: as above.
        unsafe { libc::malloc_trim(0) };
    }
}

/// Other allocators hand back freed memory on their own terms.
#[cfg(not(target_env = "gnu"))]
fn trim_freed() {}

/// Retry an interrupted privacy scrub even when no recording directories remain.
/// Whether a run's source names removals (`without`, its `, removed [..]` part) that what
/// was ingested of it did not: the list is whole and sorted, so one more is another text.
fn newly_removed(ingested: Option<&str>, without: &str) -> bool {
    !without.is_empty() && !ingested.is_some_and(|was| was.contains(without))
}

fn scrub_if_owed(idx: &mut Index, owed: &Path) -> anyhow::Result<()> {
    // A deletion of what the index never held (P101) owes only the log an emptying. First,
    // so a scrub that fails below does not keep it waiting; a reader in the way is an
    // error, as it is to the scrub, and the note stays for the next pass.
    let log = log_owed(owed);
    if log.exists() {
        idx.empty_log()?;
        match fs::remove_file(&log) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    // Older indexers record the obligation in this file.
    if owed.exists() {
        idx.scrub()?;
        match fs::remove_file(owed) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    } else {
        idx.scrub_pending()?;
    }
    Ok(())
}

/// Leave the note that a scrub is owed, or at [`log_owed`] that the log is owed an
/// emptying. It is on the disk before the write it is for: where output was removed from a
/// run that stays, nothing in the database says so.
fn owe(note: &Path) -> std::io::Result<()> {
    fs::File::create(note)?.sync_all()?;
    match note.parent() {
        Some(parent) => fs::File::open(parent)?.sync_all(),
        None => Ok(()),
    }
}

/// The note, beside the one that says a scrub is owed, that only the index's log is owed
/// an emptying: a deletion of what the index never held (P101).
fn log_owed(owed: &Path) -> PathBuf {
    owed.with_extension("log-owed")
}

/// Whether the index's file may have something of the recording `key` at `dir`: the index
/// holds its stamp or its place, or it is a run its ledger of expiry names (P94: retired,
/// its stamp and place gone, while full-text postings not yet merged away and other rows
/// may remain), or that ledger cannot be read. Only what this denies is deleted without a
/// scrub.
fn may_hold(idx: &Index, key: &str, dir: &Path, run: bool) -> anyhow::Result<bool> {
    if idx.holds(key)? {
        return Ok(true);
    }
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
    else {
        return Ok(true);
    };
    let unnamed = !run || matches!(ttx_log::expired::find(parent, name), Ok(None));
    Ok(!unnamed)
}

/// Where a recording's derived text lives: by its directory under the
/// store, not its id (a spool names its own ids, and may name another's).
pub fn text_dir(data: &Path, dir: &Path) -> Option<PathBuf> {
    let relative = dir.strip_prefix(data).ok()?;
    relative
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
        .then(|| data.join("text").join(relative))
}

/// The canonical recording id and the key used for this recording in the root index.
fn recording_key(data: &Path, dir: &Path) -> Option<(String, String)> {
    let id = dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(Id::parse_canonical)
        .map(|id| id.to_string())?;
    // Its key in the root index: an owned recording under its uid, as two
    // uids' spools may name one id.
    let run = dir.starts_with(data.join("runs"));
    let key = match dir.parent().and_then(|u| u.file_name()) {
        Some(uid) if dir.starts_with(data.join("owned")) => {
            format!("owned/{}/{id}", uid.to_string_lossy())
        }
        Some(uid) if run => format!("runs/{}/{id}", uid.to_string_lossy()),
        _ => id.clone(),
    };
    Some((id, key))
}

/// Number of derived segments intentionally expired, including any awaiting unlink.
fn expired_text(text: &Path) -> std::io::Result<usize> {
    match fs::read_dir(text) {
        Ok(mut entries) => entries.try_fold(0, |n, entry| {
            let expired = entry?.path().extension().is_some_and(|x| x == "expired");
            Ok::<_, std::io::Error>(n + usize::from(expired))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// The removal ledger's contribution to the source stamp.
fn removed_output(dir: &Path) -> String {
    let removed = ttx_log::removals::removed_commands(dir);
    let mut without: Vec<u64> = removed.keys().copied().collect();
    without.sort_unstable();
    if without.is_empty() {
        String::new()
    } else {
        format!(", removed {without:?}")
    }
}

/// Preserve the last good index on read errors, except where it could expose withdrawn
/// history. Check again here because a failure can precede even the directory listing.
fn forget_stale(data: &Path, dir: &Path, idx: &mut Index, owed: &Path) -> anyhow::Result<()> {
    let Some((_, key)) = recording_key(data, dir) else {
        return Ok(());
    };
    let Some(source) = idx.ingested(&key)?.map(ingest::stamp::expand) else {
        return Ok(());
    };
    if source == ttx_index::DELETED {
        return Ok(());
    }
    if ttx_log::tombstone::no_links(data, dir)
        && text_dir(data, dir).is_some_and(|text| ttx_log::tombstone::no_links(data, &text))
        && !ttx_log::tombstone::is_tombstoned(dir)
        && !newly_removed(Some(&source), &removed_output(dir))
    {
        // This transaction already cleared the recording. Only the copy
        // marker awaits publication, regardless of earlier text expiry.
        if source == COPY {
            return Ok(());
        }
        let text = text_dir(data, dir).context("a recording outside the store")?;
        let count = expired_text(&text)?;
        if count == 0 || source.contains(&format!(", text expired {count},")) {
            return Ok(());
        }
    }
    owe(owed)?;
    idx.forget(&key)?;
    Ok(())
}

/// Whether an ended terminal was left out as a `ttx shell`'s copy by a PID its writer had
/// before that shell did: an index built from nothing matches every terminal against every
/// PID there has been. Taken back only where the daemon names no shell for it and no deleted
/// shell had that PID, as its text must not come back into search.
#[expect(clippy::too_many_arguments, reason = "the visit's shared state")]
fn mistaken_copy(
    data: &Path,
    dir: &Path,
    text: &Path,
    id: &str,
    key: &str,
    host: &ingest::Host,
    owned: &ProxyPids,
    idx: &Index,
) -> anyhow::Result<bool> {
    if !host.released.contains(id) || !host.names_no_owner(id) {
        return Ok(false);
    }
    let Some((boot, proxies)) = host
        .boots
        .get(id)
        .and_then(|boot| Some((boot, owned.get(boot)?)))
    else {
        return Ok(false);
    };
    // The stamp alone, where a stop came between the marker's removal and the index.
    if !text.join(COPY).exists() && idx.ingested(key)?.as_deref() != Some(COPY) {
        return Ok(false);
    }
    // Without its raw the decision stands.
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(false);
    };
    let mut segments: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .collect();
    segments.sort();
    let another = ingest::first_written_by_another(&segments, proxies);
    Ok(another.is_some_and(|pid| !may_be_deleted_shell(data, boot, pid)))
}

/// Whether a `ttx shell`'s recording can stand for the daemon's copy in `dir`, which may be in
/// search already: it holds everything the copy shows, and the index has all of it as it is
/// now. A shell that was killed can have shown more than it recorded.
fn stands_for_copy(
    data: &Path,
    dir: &Path,
    proxy: &ingest::Proxy,
    idx: &Index,
) -> anyhow::Result<bool> {
    let Some((_, key)) = recording_key(data, &proxy.dir) else {
        return Ok(false);
    };
    let Some(source) = idx.ingested(&key)?.map(ingest::stamp::expand) else {
        return Ok(false);
    };
    let Some((copy, recording)) = segments_and_lengths(dir).zip(segments_and_lengths(&proxy.dir))
    else {
        return Ok(false);
    };
    let read: HashSet<&str> = source.split([',', ' ']).collect();
    let all_read = source.contains(", expired [], text expired 0, ")
        && !source.ends_with(PENDING)
        && !source.ends_with(TORN)
        && recording
            .iter()
            .all(|(path, len)| read.contains(stamped(path, *len).as_str()));

    // What is gone of the copy cannot be compared.
    let copy_kept = !copy.is_empty() && ingest::expired_raw(dir)?.is_empty();
    Ok(all_read && copy_kept && proxy.holds_all_of(&copy, &recording))
}

/// A recording's segments in order, each with its length. None where one cannot be told.
fn segments_and_lengths(dir: &Path) -> Option<ingest::Segments> {
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).ok()? {
        let path = entry.ok()?.path();
        if path.extension().is_some_and(|ext| ext == "seg") {
            let len = ttx_log::logical_len(&path).ok()?;
            segments.push((path, len));
        }
    }
    segments.sort();
    Some(segments)
}

/// How a source stamp says that a segment was read, and how much of it there was.
fn stamped(segment: &Path, len: u64) -> String {
    let name = segment.file_name().unwrap_or_default().to_string_lossy();
    format!("{name}:{len}")
}

/// Leave this copy of a `ttx shell`'s recording out of the index, and out of every later pass.
/// `decided` is whether the index says so already.
fn leave_out_copy(
    dir: &Path,
    text: &Path,
    key: &str,
    decided: bool,
    idx: &mut Index,
    open: &mut HashMap<PathBuf, Open>,
) -> anyhow::Result<()> {
    open.remove(dir);
    fs::create_dir_all(text)?;

    // Clear provisional hits and remember the decision together. After
    // a crash between the commit and the marker, retry only publication.
    revoke_rendered(text)?;
    if !decided {
        idx.replace(key, COPY, &Derived::default())?;
    }
    ingest::screens::prune(text, None)?;
    write_atomic(&text.join(COPY), b"")?;
    Ok(())
}

/// Whether a deleted `ttx shell` had this PID on this boot, by what its tombstone notes, or
/// whether that cannot be told.
fn may_be_deleted_shell(data: &Path, boot: &str, pid: u32) -> bool {
    let named = format!("proxy {pid} boot {boot}");
    let (users, mut complete) = list_dirs(&data.join("owned"));
    for user in users {
        let (recordings, listed) = list_dirs(&user);
        complete &= listed;
        for recording in recordings {
            match fs::read_to_string(recording.join(TOMBSTONE)) {
                Ok(note) => {
                    let names_it = |line: &str| {
                        line.strip_prefix(&named)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
                    };
                    if note.lines().any(names_it) {
                        return true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return true,
            }
        }
    }
    !complete
}

/// Index one recording.
#[expect(clippy::too_many_arguments, reason = "the pass's shared state")]
fn one(
    data: &Path,
    dir: &Path,
    host: &ingest::Host,
    owned: &ProxyPids,
    assertions: &ingest::Assertions,
    owed: &Path,
    idx: &mut Index,
    open: &mut HashMap<PathBuf, Open>,
    visited: &mut Visited,
) -> anyhow::Result<()> {
    let Some((id, key)) = recording_key(data, dir) else {
        return Ok(());
    };
    let run = dir.starts_with(data.join("runs"));
    let text = text_dir(data, dir).context("a recording outside the store")?;
    // A watch event can name a directory which has since become a link.
    if !ttx_log::tombstone::no_links(data, dir) || !ttx_log::tombstone::no_links(data, &text) {
        open.remove(dir);
        visited.forget(dir);
        if idx.ingested(&key)?.is_some_and(|s| s != ttx_index::DELETED) {
            owe(owed)?;
            idx.forget(&key)?;
        }
        return Ok(());
    }

    // Read before the files are, so a change during the pass is a later stamp.
    let changed = |path: &Path| fs::metadata(path).and_then(|m| m.modified()).ok();
    let stamp = changed(dir).map(|at| (at, changed(&text), assertions.made.get(&key).cloned()));
    if stamp.is_some() && visited.settled.get(dir) == stamp.as_ref() {
        return Ok(());
    }
    visited.settled.remove(dir);

    // Its text waits only for the run as it was: whatever this visit finds changed, or
    // fails on, has no marker to come.
    let waiting = visited.unsettled.take(dir);
    if ttx_log::tombstone::is_tombstoned(dir) {
        open.remove(dir);
        if text.exists() {
            fs::remove_dir_all(&text).with_context(|| format!("remove {}", text.display()))?;
        }
        if idx.ingested(&key)?.as_deref() == Some(ttx_index::DELETED) {
            return Ok(());
        }

        // What the index never held leaves no page to scrub, only a log to empty (P101).
        // Each obligation is recorded before the forget commits, the scrub's for older
        // indexers too.
        if !may_hold(idx, &key, dir, run)? {
            owe(&log_owed(owed))?;
            if idx.forget_unheld(&key)? {
                return Ok(());
            }
        }
        owe(owed)?;
        idx.forget(&key)?;
        return Ok(());
    }

    // A run that expired whole and was dropped (P94), named by an event that came late:
    // there is nothing to read and nothing to drop. Only one that is not there: any other
    // failure to look is a failure of the visit.
    let absent =
        matches!(fs::symlink_metadata(dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    if run && stamp.is_none() && absent && idx.ingested(&key)?.is_none() {
        open.remove(dir);
        return Ok(());
    }
    // The host segments speak of observed terminals only: a spool may name
    // an observed terminal's id, and must not take on its facts.
    let observed = !dir.starts_with(data.join("owned")) && !run;
    let mistaken = observed && mistaken_copy(data, dir, &text, &id, &key, host, owned, idx)?;
    if mistaken {
        remove_marker(&text, COPY)?;
    }
    if text.join(COPY).exists() {
        // The marker is on the disk before the index's own word must be: a power cut can
        // take that back, and bring back what a preview had put in search (P109).
        if idx
            .ingested(&key)?
            .is_some_and(|source| source != COPY && source != ttx_index::DELETED)
        {
            idx.replace(&key, COPY, &Derived::default())?;
        }
        return Ok(());
    }
    // One nobody typed in shows no writer to match while it is open: it is told at its end, by
    // the daemon's record, which names a process and so settles it for one long indexed too.
    if observed {
        for proxy in host.recorded_as(&id, owned) {
            if stands_for_copy(data, dir, proxy, idx)? {
                let decided = idx.ingested(&key)?.as_deref() == Some(COPY);
                return leave_out_copy(dir, &text, &key, decided, idx, open);
            }
        }
    }
    // Once this is visible the daemon cannot append another segment.
    let closed = !observed
        && dir
            .join(if run { RUN_CLOSED } else { PRIVATE_CLOSED })
            .is_file();
    let ended = closed || (observed && host.released.contains(&id));
    let entries: Vec<PathBuf> = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    let expired = ingest::expired_raw(dir)?;
    let mut segments: Vec<PathBuf> = entries
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .filter(|p| segment_id(p).is_none_or(|id| expired.binary_search(&id).is_err()))
        .cloned()
        .collect();
    segments.sort();
    let text_expired = expired_text(&text)?;
    let facts = if observed {
        host.facts.get(&id).map_or(&[][..], Vec::as_slice)
    } else {
        &[][..]
    };
    let asserts = assertions.in_force.get(&key).map_or(&[][..], Vec::as_slice);
    let closure = if closed {
        ", private recording closed"
    } else {
        ""
    };
    // What a run's commands wrote, in files beside its segments: their changes are changes too.
    let mut outputs: Vec<String> = entries
        .iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_string_lossy();
            // `<cid>-<slot>.expired`, not a segment's `<uuid>.expired` (nor, in a directory
            // not yet renamed, its old spelling's).
            let is_output = name.ends_with(".out")
                || name == ttx_log::piped::ENDS
                || name.strip_suffix(".expired").is_some_and(|stem| {
                    ttx_log::segment_id(path).is_none() && Id::from_legacy(stem).is_none()
                });
            is_output.then(|| {
                // Sealed or not, a run's ends are the same lines, and no change (P105).
                let size = if name == ttx_log::piped::ENDS {
                    ttx_log::logical_len(path).unwrap_or(0)
                } else {
                    fs::symlink_metadata(path).map_or(0, |metadata| metadata.len())
                };
                format!("{name}:{size}")
            })
        })
        .collect();
    // And in the run's pack, spelt as the files they were: a destination that moves from
    // its file to its row changes nothing here (P75).
    if run {
        let packed = if entries
            .iter()
            .any(|p| ttx_log::packs::loose_destination(p).is_some())
        {
            // A loose file or expiry marker wins over an older row.
            ttx_log::packs::packed(dir)?
        } else {
            // No loose files to shadow rows. Avoid a failed stat per packed destination.
            ttx_log::packs::Pack::open(dir)?
                .map(|pack| pack.list())
                .transpose()?
                .unwrap_or_default()
        };
        outputs.extend(packed.iter().map(|o| format!("{}:{}", o.name(), o.bytes)));
    }
    outputs.sort();
    // One packed between the two listings is in both, spelt the same.
    outputs.dedup();
    // What the ledger says was removed from the run's commands: the first word on their
    // output, whatever of it the files or the text log still hold.
    let without = removed_output(dir);
    let policy = if run {
        ", output v2"
    } else if dir.join("unsearchable").exists() {
        ", spans v2"
    } else {
        ""
    };
    // Those derived before late facts were put in their place (P110) are read once more,
    // while all their raw is there: a replay of the rest of it could know less.
    let ordered = if facts.is_empty() || !expired.is_empty() {
        ""
    } else {
        IN_ORDER
    };
    let mut source = format!(
        "rules {}, facts {} to {}{ordered}, assertions {}, expired {expired:?}, text expired {text_expired}, output {outputs:?}{without}, {}{closure}{policy}",
        ttx_model::RULE_VERSION,
        facts.len(),
        facts.last().map_or(0, |(t, _)| *t),
        assertions.made.get(&key).map_or("0", String::as_str),
        segments
            .iter()
            .map(|p| stamped(p, ttx_log::logical_len(p).unwrap_or(0)))
            .collect::<Vec<_>>()
            .join(",")
    );
    let ingested = idx.ingested(&key)?.map(ingest::stamp::expand);
    let same_input = ingested.as_deref().is_some_and(|old| {
        let old = old
            .strip_suffix(PENDING)
            .or_else(|| old.strip_suffix(TORN))
            .unwrap_or(old);
        // The word alone is no change of what there is to read.
        old.strip_suffix(TTY_OPEN)
            .unwrap_or(old)
            .replacen(IN_ORDER, "", 1)
            == source.replacen(IN_ORDER, "", 1)
    });
    if observed && !ended {
        // A legacy singleton can skip migration unless a prior failed
        // reopening revoked its marker but left a command closed.
        if segments.len() == 1
            && ingested.as_deref() == Some(&source)
            && fs::symlink_metadata(text.join(RENDERED))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            && idx
                .command_presence_in(Some(std::slice::from_ref(&key)))?
                .is_empty()
        {
            return Ok(());
        }
        source.push_str(TTY_OPEN);
    }

    // A torn terminal tail only changes when its source changes. Run
    // destinations, in contrast, have their own time-based deadline. A stop or a power cut
    // between slices leaves the first of them, still pending, and the rest to be read.
    if !run && ended && ingested.as_deref().and_then(|s| s.strip_suffix(TORN)) == Some(&source) {
        return Ok(());
    }
    let needs_marker = || {
        if ended && !segments.is_empty() {
            // A legacy pass may have missed release because a marker
            // for an earlier segment already existed.
            !rendered_through(dir, &text, &segments)
        } else {
            // One rendered before screens were kept (P108) is rendered once more, while
            // all its raw is there.
            let screenless = || {
                !run && expired.is_empty()
                    && ttx_log::tombstone::rendered(dir, &text)
                        .is_some_and(|end| !ingest::screens::path(&text, end).is_file())
            };
            segments.len() > 1 && (!text.join(RENDERED).is_file() || screenless())
        }
    };
    let unchanged = ingested.as_deref() == Some(source.as_str());
    if unchanged && let Some(waiting) = waiting {
        visited.unsettled.put_back(dir, waiting);
        return Ok(());
    }
    if unchanged && !needs_marker() {
        if !observed
            && let Some(stamp) = stamp
            && [Some(stamp.0), stamp.1]
                .into_iter()
                .flatten()
                .all(|at| at.elapsed().is_ok_and(|still| still > STILL))
        {
            visited.settled.insert(dir.to_owned(), stamp);
        }
        return Ok(());
    }

    // A replay can lose the release witness. With only one live
    // segment there is no earlier watermark to replace the old one.
    if observed
        && !ended
        && segments.len() == 1
        && !open.contains_key(dir)
        && rendered_through(dir, &text, &segments)
    {
        revoke_rendered(&text)?;
    }

    // Once per removal: an open run changes at every command, and a scrub is the whole index.
    let must_scrub = ingested.as_deref() != Some(ttx_index::DELETED)
        && newly_removed(ingested.as_deref(), &without);
    if must_scrub {
        // Its text leaves the index as the run is derived again here, and the database's
        // pages only with a scrub, which no tombstone asks for. A run the index never held
        // is read here for the first time, without what was removed: only the log is owed.
        if ingested.is_some() || may_hold(idx, &key, dir, run)? {
            owe(owed)?;
        } else {
            owe(&log_owed(owed))?;
        }
    }
    // The daemon also observes every `ttx shell`'s inner pty: the proxy's
    // spool is that recording, and this copy is left out of the index. The
    // match here rests on the spool's say-so, so it gives the copy no
    // watermark; retention expires the copy first only on the daemon's own
    // records of who owned the terminal. A release alone is no reason
    // to match a previously indexed writer against a possibly reused PID.
    let committed_copy = !mistaken && ingested.as_deref() == Some(COPY);
    let mut writer = open.get_mut(dir).and_then(|o| o.writer.take());
    let new_copy = observed
        && !same_input
        && !committed_copy
        && host
            .boots
            .get(&id)
            .and_then(|boot| owned.get(boot))
            .zip(segments.first())
            .is_some_and(|(proxies, first)| {
                WriterScan::matches(&mut writer, first, proxies, host.owner_start(&id))
            });
    if observed && (committed_copy || new_copy) {
        return leave_out_copy(dir, &text, &key, committed_copy, idx, open);
    }
    let result = index_one(
        &key,
        &id,
        dir,
        &text,
        &segments,
        &expired,
        facts,
        host.read_ns,
        asserts,
        &source,
        ended,
        text_expired,
        idx,
        open,
    );

    // A sweep can find many archive-only PTYs without a release witness.
    // There is no raw prefix to resume, so do not retain idle renderers.
    if observed && segments.is_empty() {
        open.remove(dir);
    } else if let Some(o) = open.get_mut(dir) {
        o.writer = writer;
    }
    if let Some(waiting) = result? {
        visited.unsettled.wait(dir, waiting);
    }
    Ok(())
}

#[expect(clippy::too_many_arguments, reason = "one terminal's inputs")]
fn index_one(
    key: &str,
    id: &str,
    dir: &Path,
    text: &Path,
    segments: &[PathBuf],
    expired: &[Id],
    facts: &[(u64, ttx_model::Fact)],
    facts_read_ns: u64,
    asserts: &[ttx_model::Assert],
    source: &str,
    ended: bool,
    text_expired: usize,
    idx: &mut Index,
    open: &mut HashMap<PathBuf, Open>,
) -> anyhow::Result<Option<Waiting>> {
    // The ledger's word on what its commands wrote, as this pass begins on it.
    let removed = ttx_log::removals::removed_commands(dir);

    // A live terminal's backlog is rendered and committed a slice at a time. A run, or a
    // terminal whose evidence has partly expired, is derived and replaced whole each pass,
    // so it is fed whole.
    let sliced = expired.is_empty() && text_expired == 0 && !key.starts_with("runs/");
    let budget = if sliced { SLICE } else { u64::MAX };
    let mut replayed = false;
    loop {
        if open.get(dir).is_none_or(|o| o.text_expired != text_expired) {
            let mut session = Session::keyed(key, id)?;
            if let Some(first) = segments.first().and_then(|p| ttx_log::segment_id(p)) {
                session.seed(dir, first);
            }
            if !key.starts_with("runs/") {
                session.with_screens(text);
            }
            open.insert(
                dir.to_owned(),
                Open {
                    session,
                    again: Instant::now() + MISSED,
                    log: TextLog::open(text, key)?,
                    seen: Instant::now(),
                    text_expired,
                    raw_expired: expired.len(),
                    indexed_prefix: None,
                    rendered: None,
                    writer: None,
                    screens_from: None,
                },
            );
        }
        let partial = {
            let o = open.get_mut(dir).context("open terminal")?;
            // Recheck the archive when it becomes the only copy. Keep the live
            // renderer and its command state across the raw segment boundary.
            if o.raw_expired != expired.len() {
                o.log.verify()?;
                o.raw_expired = expired.len();
            }
            o.seen = Instant::now();
            o.session.facts_read(facts_read_ns);
            let stopped = o.session.feed_some(segments, expired, facts, budget)?;
            if o.session.missed_fact() && expired.is_empty() && (ended || Instant::now() >= o.again)
            {
                open.remove(dir);
                continue;
            }
            o.session.piped(dir)?;
            if stopped {
                Some(
                    o.session
                        .fed_segment()
                        .context("the segment of the last frame fed")?,
                )
            } else {
                None
            }
        };
        if ttx_log::tombstone::is_tombstoned(dir) {
            open.remove(dir);
            return Ok(None);
        }
        let fed = index_fed(
            key,
            id,
            dir,
            text,
            segments,
            expired,
            facts,
            asserts,
            source,
            ended,
            text_expired,
            idx,
            open,
            &removed,
            partial,
        )?;
        if let Fed::Unsynced(waiting) = fed {
            return Ok(Some(waiting));
        } else if let Fed::Lost = fed {
            // Rendered again from its raw, in slices, as after a restart: the first slice
            // replaces what the index holds of it. A scrub loses every live position, and
            // so does another connection's write.
            anyhow::ensure!(
                !replayed,
                "lost the index of {key} again while rendering it again"
            );
            eprintln!(
                "ttx indexd: {key}: the index lost its text this indexer let go of; rendering it again"
            );
            open.remove(dir);
            replayed = true;
        } else if partial.is_none() || !open.contains_key(dir) {
            return Ok(None);
        }
    }
}

/// What indexing a session's fed output came to.
enum Fed {
    /// Logged and indexed, as far as it goes.
    Indexed,

    /// A closed run, indexed whole. Its text is yet to be synced and its marker written.
    Unsynced(Waiting),

    /// The index no longer holds the final chunks the session let go of: the session must
    /// render its raw again.
    Lost,
}

/// Derive, log and index what the session has been fed. `partial` names the segment
/// a slice stopped in: what follows there is unread, so the terminal is not ended
/// yet and nothing from that segment on counts as rendered.
#[expect(clippy::too_many_arguments, reason = "one terminal's inputs")]
fn index_fed(
    key: &str,
    id: &str,
    dir: &Path,
    text: &Path,
    segments: &[PathBuf],
    expired: &[Id],
    facts: &[(u64, ttx_model::Fact)],
    asserts: &[ttx_model::Assert],
    source: &str,
    ended: bool,
    text_expired: usize,
    idx: &mut Index,
    open: &mut HashMap<PathBuf, Open>,
    removed: &HashMap<u64, ([u8; 16], u64)>,
    partial: Option<[u8; 16]>,
) -> anyhow::Result<Fed> {
    let ended = ended && partial.is_none();
    let mut ended_log;
    // What missed a fact is to be rendered again from its first segment. Not once some of
    // its raw has expired: what is known of it by now is more than the rest would tell.
    let again = segments
        .first()
        .and_then(|first| segment_id(first))
        .filter(|_| expired.is_empty() && open[dir].session.missed_fact())
        .map(Id::to_bytes);
    let mut pending = open[dir]
        .session
        .unresolved(segments.last().and_then(|s| segment_id(s)))
        .into_iter()
        .chain(partial)
        .chain(again)
        .min();
    let provisional;
    let source = if pending.is_some() {
        let torn = ended && !key.starts_with("runs/");
        provisional = format!("{source}{}", if torn { TORN } else { PENDING });
        provisional.as_str()
    } else {
        source
    };
    // Counted from the session's first final chunk, let go of or not: `derived` starts at
    // chunk number `first`.
    let finals;
    let first;
    let intact = expired.is_empty() && text_expired == 0;
    let mode = if intact {
        ChunkMode::Intact
    } else {
        ChunkMode::AfterExpiry
    };
    let incremental = !ended && intact && !key.starts_with("runs/");
    let mut prefix = None;
    let mut indexed = 0;
    // What root's rules keep out of search, as the frames and the daemon's note say: the
    // records derived and logged, and those logged before a mark came, are held to it.
    let hidden = open
        .get(dir)
        .context("open terminal")?
        .session
        .unsearchable()
        .clone();
    let shown = |segment: Id, offset: u64| !hidden.hides((segment, offset));
    // When the store closed it, by its marker; an observed terminal has none.
    let closed_ns = [RUN_CLOSED, PRIVATE_CLOSED]
        .iter()
        .filter(|_| ended)
        .find_map(|marker| {
            let at = fs::metadata(dir.join(marker)).ok()?.modified().ok()?;
            let since = at.duration_since(std::time::UNIX_EPOCH).ok()?;
            u64::try_from(since.as_nanos()).ok()
        });
    let o = open.get_mut(dir).context("open terminal")?;
    let screens = o.session.take_screens();
    let released = o.session.released();
    // A session that let go of final chunks adds only what follows them to the index, unless
    // raw has expired and the text comes from the log.
    let tail = released > 0 && expired.is_empty();
    if incremental || tail {
        let ingested = idx.ingested(key)?;
        if let Some(previous) = o.indexed_prefix.take()
            && idx.prefix_is_current(&previous, ingested.as_deref())?
        {
            prefix = Some(previous);
        }
        indexed = prefix.as_ref().map_or(0, ttx_index::LivePrefix::committed);
    }
    // The index no longer holds them, or this pass would replace its text whole: the session
    // is rendered again.
    if tail && (indexed < released || !(incremental || ended)) {
        return Ok(Fed::Lost);
    }
    let (mut derived, log, mut rendered): (Derived, &mut TextLog, Option<&mut Option<String>>) =
        if ended {
            let o = open.remove(dir).context("open terminal")?;
            let mut d = o.session.finish_closed(facts, closed_ns)?;
            ended_log = o.log;
            // The completed log already holds the full screen and seam between
            // segments. Replaying a retained suffix cuts the same lines again.
            let final_text_logged = text_expired == 0 && rendered_through(dir, text, segments);
            ended_log.chunks(
                released,
                &d.chunks,
                if final_text_logged {
                    ChunkMode::Backfill
                } else {
                    mode
                },
            )?;
            finals = released + d.chunks.len();
            first = indexed.max(released);
            d.chunks.drain(..first - released);
            (d, &mut ended_log, None)
        } else {
            let o = open.get_mut(dir).context("open terminal")?;
            if !incremental {
                o.indexed_prefix = None;
            }
            // Where raw has expired, the final chunks' text comes from the log.
            first = indexed.max(released);
            let d = o.session.snapshot(facts, first)?;
            o.log.chunks(released, o.session.final_chunks(), mode)?;
            pending = pending.into_iter().chain(o.session.pending_segment()).min();
            finals = o.session.finals();
            (d, &mut o.log, Some(&mut o.rendered))
        };
    // Take the frozen records before a replay interrupted by expiry can
    // replace a previously complete command with a shortened one.
    let (mut submissions, mut commands) = log.frozen(expired);
    // By start, as the text log keys them: a frozen record may carry a pre-v7 id.
    let frozen_commands: HashSet<_> = commands.iter().map(|command| command.start).collect();
    commands.retain(|command| shown(command.start.segment, command.start.offset));
    let ended_since = given_their_ends(&mut commands, &derived.commands);
    derived.submissions.retain(|sub| {
        expired.binary_search(&sub.at.segment).is_err() && shown(sub.at.segment, sub.at.offset)
    });
    submissions.retain(|sub| shown(sub.at.segment, sub.at.offset));
    derived.commands.retain(|command| {
        expired.binary_search(&command.start.segment).is_err()
            && !frozen_commands.contains(&command.start)
            && shown(command.start.segment, command.start.offset)
    });
    // How much a run's command wrote outlives its files, as what it wrote does below.
    if key.starts_with("runs/") {
        for command in derived
            .commands
            .iter_mut()
            .filter(|c| c.output_bytes.is_none())
        {
            command.output_bytes = log.output_bytes(command.start);
        }
    }
    log.records(&derived.submissions, &derived.commands)?;
    log.records(&[], &ended_since)?;

    // A closed run read whole leaves its text to the kernel, and gets its marker once that has
    // written it (P147). Its raw is all there to read again until then.
    let intact_run = intact && key.starts_with("runs/");
    let unsynced = if intact_run && ended && pending.is_none() {
        Some(log.leave()?)
    } else if intact_run && !ended && segments.len() == 1 {
        // Its only segment is still open: nothing it left can expire, and it is read again
        // once closed. Most runs end within the second, and are synced once, then.
        log.flush()?;
        None
    } else {
        log.sync()?;
        None
    };

    // Before the watermark can let a segment expire, what it left on the screen is kept.
    for (segment, screen) in &screens {
        ingest::screens::save(text, *segment, screen, expired.is_empty())?;
    }
    // Closing a recording does not complete outstanding destinations.
    let eligible = segments.len().saturating_sub(usize::from(!ended));
    let done = {
        segments[..eligible].iter().rev().find(|p| {
            let id = p
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<Id>().ok());
            match (id, pending) {
                (Some(id), Some(pending)) => id < Id::from_bytes(pending),
                (Some(_), None) => true,
                (None, _) => false,
            }
        })
    };

    let done_name = done.map(|seg| {
        seg.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    });
    let rendered_unchanged = done_name.is_some()
        && pending.is_none()
        && rendered.as_deref().and_then(|r| r.as_deref()) == done_name.as_deref()
        && text.join(RENDERED).is_file();

    // An older marker would make a crash after commit look like successful
    // publication. Absence tells the next pass to retry even with a current index.
    if (done.is_some() || pending.is_some()) && !rendered_unchanged {
        revoke_rendered(text)?;
        if let Some(slot) = rendered.as_mut() {
            **slot = None;
        }
    }
    let logged = log.fed();
    let mut chunks = if !expired.is_empty() {
        log.text(derived.chunks, finals - first)?
    } else {
        derived.chunks
    };
    // What commands wrote outlives its files: what was logged and is not derived again stays.
    if key.starts_with("runs/") {
        let derived_piped: HashSet<_> = chunks
            .iter()
            .filter(|(seen, _)| {
                matches!(
                    seen.kind.as_str(),
                    ttx_index::PIPED | ttx_index::LEGACY_PIPED
                )
            })
            .map(|(seen, _)| (seen.from, seen.to))
            .collect();
        chunks.extend(
            log.piped()
                .filter(|(seen, _)| !derived_piped.contains(&(seen.from, seen.to)))
                .filter(|(seen, _)| match seen.from {
                    Some((segment, offset)) => shown(Id::from_bytes(segment), offset),
                    None => hidden.is_empty(),
                })
                .cloned(),
        );
        // Nor what the ledger says was removed, by where its command starts: the log may
        // still hold it, from a pass that crossed the removal.
        let removed_from: HashSet<([u8; 16], u64)> = removed.values().copied().collect();
        chunks.retain(|(seen, text)| {
            !matches!(
                seen.kind.as_str(),
                ttx_index::PIPED | ttx_index::LEGACY_PIPED
            ) || !text.is_empty() && !seen.from.is_some_and(|from| removed_from.contains(&from))
        });
    }
    submissions.extend(derived.submissions);
    commands.extend(derived.commands);
    let mut all = ingest::asserted(
        id,
        Derived {
            chunks,
            submissions,
            commands,
        },
        asserts,
    );
    if ended {
        ingest::close_commands(&mut all, closed_ns);
    }
    if incremental {
        let next = idx
            .replace_live(
                key,
                source,
                &all,
                prefix.as_ref(),
                finals - indexed,
                partial.is_some(),
            )
            .with_context(|| format!("index tail for terminal {key}"))?;
        let o = open.get_mut(dir).context("open terminal")?;
        // The index and the log both hold these now.
        o.session.release(next.committed().min(logged));
        o.indexed_prefix = Some(next);
    } else if let Some(prefix) = &prefix {
        // A closed terminal's tail.
        idx.replace_live(key, source, &all, Some(prefix), finals - indexed, false)
            .with_context(|| format!("index the last of terminal {key}"))?;
    } else {
        // Only a settled run with its original evidence can safely be
        // re-derived by a reader that predates compressed stamps.
        let packed = if key.starts_with("runs/")
            && ended
            && pending.is_none()
            && expired.is_empty()
            && text_expired == 0
            && removed.is_empty()
        {
            ingest::stamp::pack(source)
        } else {
            None
        };

        // Removed from while this pass read it: what it logged may hold what went. The
        // text is made again by the pass that reads the ledger's new word.
        if ttx_log::removals::removed_commands(dir) != *removed {
            open.remove(dir);
            let _ = fs::remove_dir_all(text);
            anyhow::bail!("output was removed from {key} during the pass: derived again next");
        }
        idx.replace(key, packed.as_deref().unwrap_or(source), &all)
            .with_context(|| format!("index terminal {key}"))?;

        // Once raw has expired, the final chunks' text comes from the log.
        if !expired.is_empty()
            && let Some(o) = open.get_mut(dir)
        {
            o.session.release(logged);
        }
    }

    // A terminal may have to go on from the end of the newest segment that expired before
    // its first retained one, and from no earlier.
    if !key.starts_with("runs/")
        && let Some(needed) = segments
            .first()
            .and_then(|p| segment_id(p))
            .and_then(|first| expired.iter().copied().filter(|id| *id < first).max())
    {
        let pruned = open.get_mut(dir).map(|o| &mut o.screens_from);
        if pruned.as_deref() != Some(&Some(needed)) {
            ingest::screens::prune(text, Some(needed))?;
        }
        if let Some(pruned) = pruned {
            *pruned = Some(needed);
        }
    }

    // Closed with a torn tail it stays pending, until no raw of it is left.
    let complete = ended && (segments.is_empty() || (done_name.is_some() && pending.is_none()));
    // Retention trusts this marker as soon as it appears. Advance it only
    // once both the derived log and the index transaction have succeeded.
    if let Some(name) = done_name
        && !rendered_unchanged
    {
        // With no derived records the text log has not created its directory.
        fs::create_dir_all(text)?;
        match unsynced {
            Some(log) if !log.is_empty() => {
                return Ok(Fed::Unsynced(Waiting::new(text, log, name)));
            }
            // Nothing to wait for. Retention puts a run's marker on the disk before it relies
            // on it, so half of all runs, which have no text, cost no sync here.
            Some(_) => write_visible(&text.join(RENDERED), name.as_bytes())?,
            None => write_atomic(&text.join(RENDERED), name.as_bytes())?,
        }
        if let Some(o) = open.get_mut(dir) {
            o.rendered = Some(name);
        }
    }
    // An ended terminal's last screen is logged, and the marker says so: a replay logs no
    // text again, and needs no screen to go on from.
    if complete && !key.starts_with("runs/") {
        ingest::screens::prune(text, None)?;
    }
    Ok(Fed::Indexed)
}

/// Give the `frozen` commands logged as running the ends `derived` saw since, and say which
/// got one: a command can outlive the segment it began in. Only an end that was seen: a gap
/// in the evidence also ends what ran, and can leave it the exit of its first process. A
/// terminal's command has output bounds only where its end was read, and one of a run its
/// exit only from its own process.
fn given_their_ends(
    frozen: &mut [ttx_model::Command],
    derived: &[ttx_model::Command],
) -> Vec<ttx_model::Command> {
    let ends: HashMap<_, _> = derived
        .iter()
        .filter(|c| c.end_ns.is_some())
        .filter(|c| {
            c.output.is_some() || (c.method == ttx_model::Method::KernelArgv && c.exit.is_some())
        })
        .map(|c| (c.start, c))
        .collect();
    let mut given = Vec::new();
    for command in frozen.iter_mut().filter(|c| c.end_ns.is_none()) {
        if let Some(end) = ends.get(&command.start) {
            command.end_ns = end.end_ns;
            command.exit = end.exit;
            command.output = end.output;
            command.output_bytes = end.output_bytes;
            given.push(command.clone());
        }
    }
    given
}

fn rendered_through(dir: &Path, text: &Path, segments: &[PathBuf]) -> bool {
    ttx_log::tombstone::rendered(dir, text).is_some_and(|end| {
        segments
            .last()
            .is_none_or(|p| segment_id(p).is_some_and(|id| id <= end))
    })
}

fn revoke_rendered(text: &Path) -> std::io::Result<()> {
    remove_marker(text, RENDERED)
}

/// Remove one of a recording's markers, where it is there, for good.
fn remove_marker(text: &Path, name: &str) -> std::io::Result<()> {
    match fs::remove_file(text.join(name)) {
        Ok(()) => fs::File::open(text)?.sync_all(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    list_dirs(dir).0
}

/// A missing tree may simply have no recordings yet. Other errors leave
/// the scan incomplete, but the readable siblings can still be indexed.
fn list_dirs(dir: &Path) -> (Vec<PathBuf>, bool) {
    if dir.is_symlink() {
        return (Vec::new(), true);
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return (Vec::new(), e.kind() == std::io::ErrorKind::NotFound),
    };
    let mut complete = true;
    let mut out = Vec::new();
    for entry in entries {
        match entry.and_then(|e| Ok((e.file_type()?, e))) {
            Ok((kind, entry)) if kind.is_dir() => out.push(entry.path()),
            Ok(_) => {}
            Err(e) => complete &= e.kind() == std::io::ErrorKind::NotFound,
        }
    }
    out.sort();
    (out, complete)
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic_as(path, bytes, 0o666)
}

/// `write_atomic`, for a file made with `mode` (less the umask).
pub(crate) fn write_atomic_as(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let (tmp, file) = write_beside(path, bytes, mode)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// `write_atomic` for what no power cut may be told by: readers see the file whole or not at
/// all, and the disk gets it in the kernel's own time.
pub(crate) fn write_visible(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let (tmp, _) = write_beside(path, bytes, 0o666)?;
    fs::rename(tmp, path)
}

/// Write `bytes` to a new file that is to be renamed to `path`.
fn write_beside(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<(PathBuf, fs::File)> {
    let tmp = path.with_extension("tmp");
    let mut file = fs::File::options()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    file.write_all(bytes)?;
    Ok((tmp, file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use ttx_frame::v1::{self, frame::Body};

    fn output(at: u64, data: &[u8]) -> Vec<u8> {
        ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: at,
                unix_ns: at,
            }),
            body: Some(Body::Output(v1::Output {
                data: data.to_vec(),
                ..Default::default()
            })),
        })
    }

    /// One pass over every recording, reading the host facts afresh.
    fn pass(
        data: &Path,
        db: &Path,
        idx: &mut Index,
        open: &mut HashMap<PathBuf, Open>,
    ) -> anyhow::Result<bool> {
        let mut visited = Visited::default();
        let done = super::pass(
            data,
            db,
            idx,
            open,
            &mut visited,
            &mut ingest::HostReader::default(),
            Visit::All,
        );
        visited.unsettled.settle_all(data);
        done
    }

    /// How many watches the kernel holds for `watch`.
    fn watches(watch: &Watch) -> usize {
        let info = format!("/proc/self/fdinfo/{}", watch.fd.as_raw_fd());
        fs::read_to_string(info)
            .expect("fdinfo")
            .lines()
            .filter(|line| line.starts_with("inotify wd:"))
            .count()
    }

    /// A segment named by its stream id, as the store writes them, in time
    /// order (ids minted in one millisecond need not sort as made).
    fn segment(dir: &Path, at: u64, text: &str) -> PathBuf {
        let id = Id::from_u128(u128::from(at));
        let path = dir.join(format!("{id}.seg"));
        let mut w = ttx_log::Writer::create(&path, id).expect("segment");
        let lines: String = (0..40).map(|i| format!("{text}-{i}\r\n")).collect();
        w.append(&output(at, lines.as_bytes())).expect("append");
        w.sync().expect("sync");
        path
    }

    fn hits(idx: &Index, word: &str) -> usize {
        idx.search(word, 100).expect("search").len()
    }

    #[test]
    fn bursts_cannot_displace_the_other_kind_during_host_replay() {
        let runs = Path::new("runs");
        let terminal = Path::new("terminals/1");
        let other = Path::new("terminals/2");
        let mut queue = Previews::default();
        for n in 0..=PREVIEW_QUEUE {
            queue.push(&runs.join(n.to_string()), runs);
        }
        queue.push(terminal, runs);
        queue.push(terminal, runs);
        queue.push(other, runs);
        for expected in [terminal, Path::new("runs/0"), other, Path::new("runs/1")] {
            assert_eq!(queue.pop().as_deref(), Some(expected));
        }
        assert_eq!(
            std::iter::from_fn(|| queue.pop()).count(),
            PREVIEW_QUEUE - 2
        );
    }

    #[test]
    fn early_run_budget_counts_both_loose_output_and_derived_text() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let dir = data.join("runs/1000").join(Id::now().to_string());
        let text = text_dir(data, &dir).unwrap();
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&text).unwrap();
        fs::File::create(dir.join("1-0.out"))
            .unwrap()
            .set_len(PREVIEW_BYTES)
            .unwrap();
        assert!(small_run(data, &dir).unwrap());
        fs::write(text.join("one"), b"x").unwrap();
        assert!(!small_run(data, &dir).unwrap());
    }

    /// One visit to a run, with nothing known of it but what is in `visited`.
    fn visit_run(
        data: &Path,
        dir: &Path,
        idx: &mut Index,
        visited: &mut Visited,
    ) -> anyhow::Result<()> {
        one(
            data,
            dir,
            &ingest::Host::default(),
            &ProxyPids::new(),
            &ingest::Assertions::default(),
            &data.join("index.scrub-owed"),
            idx,
            &mut HashMap::new(),
            visited,
        )
    }

    /// A closed run of one segment, and its text's directory. It printed enough for some of it
    /// to be logged while the run is still open, and a command of it wrote to a pipe.
    fn closed_run(data: &Path, word: &str) -> (PathBuf, PathBuf) {
        use ttx_log::piped::{Kind, Record};
        let dir = data.join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("run");
        let id = Id::from_u128(1);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).expect("segment");
        let lines: String = (0..200).map(|i| format!("{word}-{i}\r\n")).collect();
        raw.append(&output(1, lines.as_bytes())).expect("output");
        let args = v1::Args {
            pid: 10,
            tgid: 10,
            cid: 1,
            argv: vec!["tool".into()],
            stdio: vec![v1::Stdio {
                fd: 1,
                kind: v1::stdio::Kind::Pipe.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        raw.append(&ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: 2,
                unix_ns: 2,
            }),
            body: Some(Body::Args(args)),
        }))
        .expect("command");
        raw.sync().expect("sync");
        let written = format!("{word} in a pipe\n").into_bytes();
        let end = Record {
            ts_unix_ns: 4,
            offset: written.len() as u64,
            kind: Kind::End,
            data: Vec::new(),
        };
        let record = Record {
            ts_unix_ns: 3,
            offset: 0,
            kind: Kind::Data,
            data: written,
        };
        let records = [record.encode(), end.encode()].concat();
        fs::write(ttx_log::piped::path(&dir, 1, 0), records).expect("pipe");
        fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
        let text = text_dir(data, &dir).expect("text");
        (dir, text)
    }

    /// The one text segment in `text`.
    fn text_segment(text: &Path) -> PathBuf {
        let mut segments = fs::read_dir(text)
            .expect("text")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.extension().is_some_and(|e| e == "seg"));
        let one = segments.next().expect("a text segment");
        assert_eq!(segments.next(), None);
        one
    }

    #[test]
    fn a_closed_run_is_found_at_once_and_vouched_for_once_its_text_is_synced() {
        let root = tempfile::tempdir().expect("store");
        let data = root.path();
        let mut idx = ingest::open(&data.join("index.sqlite")).expect("index");
        let mut visited = Visited::default();
        let (dir, text) = closed_run(data, "waitingword");
        let vouched = || text.join(RENDERED).exists() || text.join("confirmed").exists();

        visit_run(data, &dir, &mut idx, &mut visited).expect("indexed");
        let found = hits(&idx, "waitingword");
        assert!(found > 0);
        assert!(!vouched());
        let segment = text_segment(&text);
        let logged = fs::metadata(&segment).expect("segment").len();
        assert_eq!(
            fs::metadata(segment.with_extension("idx"))
                .expect("index")
                .len(),
            0
        );

        // A sweep finds it as it was, and leaves it waiting in its place.
        visit_run(data, &dir, &mut idx, &mut visited).expect("visited");
        assert!(!vouched());
        visited.unsettled.settle_all(data);
        assert!(ttx_log::tombstone::rendered(&dir, &text).is_some());
        assert!(text.join("confirmed").exists());
        visit_run(data, &dir, &mut idx, &mut visited).expect("settled");
        assert_eq!(
            fs::metadata(text_segment(&text)).expect("segment").len(),
            logged
        );
        assert_eq!(hits(&idx, "waitingword"), found);
    }

    #[test]
    fn an_open_run_is_found_at_once_and_its_text_is_synced_once_it_has_closed() {
        let root = tempfile::tempdir().expect("store");
        let data = root.path();
        let mut idx = ingest::open(&data.join("index.sqlite")).expect("index");
        let mut visited = Visited::default();
        let (dir, text) = closed_run(data, "openword");
        fs::remove_file(dir.join(RUN_CLOSED)).expect("still open");

        visit_run(data, &dir, &mut idx, &mut visited).expect("indexed");
        let found = hits(&idx, "openword");
        assert!(found > 0);
        assert!(!text.join("confirmed").exists());
        let seek_index = text_segment(&text).with_extension("idx");
        assert_eq!(fs::metadata(seek_index).expect("seek index").len(), 0);

        fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
        visit_run(data, &dir, &mut idx, &mut visited).expect("indexed");
        visited.unsettled.settle_all(data);
        assert!(ttx_log::tombstone::rendered(&dir, &text).is_some());
        assert!(text.join("confirmed").exists());
        assert_eq!(hits(&idx, "openword"), found);
    }

    #[test]
    fn what_a_power_cut_leaves_of_a_waiting_text_is_logged_whole_again() {
        what_a_power_cut_leaves_is_logged_whole_again(true);
    }

    #[test]
    fn what_a_power_cut_leaves_of_an_open_runs_text_is_logged_whole_again() {
        what_a_power_cut_leaves_is_logged_whole_again(false);
    }

    /// Cut the power on a run that was `closed`, or that the daemon closes when it is back.
    fn what_a_power_cut_leaves_is_logged_whole_again(closed: bool) {
        let read = |text: &Path| {
            let log = TextLog::open(text, "t").expect("text log");
            let mut texts = log.text(vec![], 0).expect("texts");
            texts.sort_by_key(|(seen, _)| (seen.from, seen.to));
            texts.dedup();
            texts
        };
        let undisturbed = tempfile::tempdir().expect("store");
        let data = undisturbed.path();
        let mut idx = ingest::open(&data.join("index.sqlite")).expect("index");
        let (dir, text) = closed_run(data, "powerword");
        visit_run(data, &dir, &mut idx, &mut Visited::default()).expect("indexed");
        let (logged, found) = (read(&text), hits(&idx, "powerword"));
        assert!(logged.iter().any(|(_, text)| text.contains("in a pipe")));

        for (case, kept, zeros, seek_index, committed) in [
            ("whole", 1.0, 0.0..0.0, true, true),
            ("cut", 0.5, 0.0..0.0, true, true),
            ("empty", 0.0, 0.0..0.0, true, true),
            ("without its seek index", 0.5, 0.0..0.0, false, true),
            ("all zeros", 1.0, 0.0..1.0, true, true),
            ("ending in zeros", 1.0, 0.5..1.0, true, true),
            ("zeros inside", 1.0, 0.4..0.6, true, true),
            ("all zeros, never committed", 1.0, 0.0..1.0, true, false),
        ] {
            let root = tempfile::tempdir().expect("store");
            let data = root.path();
            let mut idx = ingest::open(&data.join("index.sqlite")).expect("index");
            let (dir, text) = closed_run(data, "powerword");
            if !closed {
                fs::remove_file(dir.join(RUN_CLOSED)).expect("still open");
            }
            visit_run(data, &dir, &mut idx, &mut Visited::default()).expect("indexed");
            let segment = text_segment(&text);
            let length = fs::metadata(&segment).expect("segment").len();
            let left = (length as f64 * kept) as u64;
            let mut survived = fs::read(&segment).expect("segment");
            survived.truncate(left as usize);
            let place = |part: f64| (length as f64 * part) as usize;
            if !zeros.is_empty() {
                survived[place(zeros.start)..place(zeros.end)].fill(0);
            }
            fs::write(&segment, survived).expect("what survived");
            if !seek_index {
                fs::remove_file(segment.with_extension("idx")).expect("no seek index");
            }
            if !committed {
                idx = ingest::open(&data.join("again.sqlite")).expect("index");
            }
            fs::write(dir.join(RUN_CLOSED), b"").expect("closed");

            let mut visited = Visited::default();
            visit_run(data, &dir, &mut idx, &mut visited)
                .unwrap_or_else(|e| panic!("{case}: {e:#}"));
            visited.unsettled.settle_all(data);
            assert!(
                ttx_log::tombstone::rendered(&dir, &text).is_some(),
                "{case}"
            );
            assert_eq!(read(&text), logged, "{case}");
            assert_eq!(hits(&idx, "powerword"), found, "{case}");
        }
    }

    #[test]
    fn a_waiting_run_that_changed_or_went_gets_no_marker_from_its_old_text() {
        let root = tempfile::tempdir().expect("store");
        let data = root.path();
        let mut idx = ingest::open(&data.join("index.sqlite")).expect("index");
        let mut visited = Visited::default();
        let (grown, grown_text) = closed_run(data, "grownword");
        let (deleted, deleted_text) = closed_run(data, "deletedword");
        let (gone, gone_text) = closed_run(data, "goneword");
        for dir in [&grown, &deleted, &gone] {
            visit_run(data, dir, &mut idx, &mut visited).expect("indexed");
        }

        let last = segment(&grown, 2, "laterword");
        fs::write(deleted.join(TOMBSTONE), b"").expect("tombstone");
        fs::remove_dir_all(&gone).expect("raw gone");
        fs::remove_dir_all(&gone_text).expect("text gone");
        for dir in [&grown, &deleted] {
            visit_run(data, dir, &mut idx, &mut visited).expect("visited");
        }
        assert!(hits(&idx, "laterword") > 0);
        visited.unsettled.settle_all(data);
        let marker = fs::read(grown_text.join(RENDERED)).expect("marker");
        assert_eq!(marker, last.file_name().expect("name").as_encoded_bytes());
        assert!(!deleted_text.exists());
        assert!(!gone_text.exists());
        assert_eq!(hits(&idx, "deletedword"), 0);
    }

    #[test]
    fn a_crash_between_commit_and_publication_leaves_a_retryable_marker() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let db = data.join("index.sqlite");
        let dir = data.join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        let first = segment(&dir, 1, "first");
        let last = segment(&dir, 2, "last");
        fs::write(dir.join(RUN_CLOSED), b"").unwrap();
        let marker = text_dir(data, &dir).unwrap().join(RENDERED);
        let mut idx = ingest::open(&db).unwrap();
        let derive = |idx: &mut Index| visit_run(data, &dir, idx, &mut Visited::default());
        assert!(derive(&mut Index::open_read(&db).unwrap()).is_err());
        assert!(
            !marker.exists(),
            "a failed write exposed raw data to expiry"
        );

        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(&marker, first.file_name().unwrap().as_bytes()).unwrap();
        assert!(derive(&mut Index::open_read(&db).unwrap()).is_err());
        assert!(
            !marker.exists(),
            "the superseded marker must be gone before the commit"
        );
        derive(&mut idx).unwrap();

        // The database committed, but publication of the new file was interrupted.
        assert!(!marker.exists(), "the text may not be on the disk yet");
        drop(idx);
        let mut visited = Visited::default();
        visit_run(data, &dir, &mut ingest::open(&db).unwrap(), &mut visited).unwrap();
        visited.unsettled.settle_all(data);
        assert_eq!(
            fs::read(&marker).unwrap(),
            last.file_name().unwrap().as_bytes()
        );
    }

    #[test]
    fn provisional_output_never_marks_raw_safe_to_expire_and_is_reconciled() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let key = Id::now().to_string();
        let dir = data.join("terminals").join(&key);
        let text = text_dir(data, &dir).unwrap();
        fs::create_dir_all(&dir).unwrap();
        segment(&dir, 1, "earlierword");
        segment(&dir, 2, "newword");
        preview(data, &dir, &ProxyPids::new(), &mut idx).unwrap();
        assert!(hits(&idx, "newword") > 0);
        assert!(
            !text.exists(),
            "preview must not write durable derived records"
        );
        drop(idx);

        let mut idx = ingest::open(&db).unwrap();
        pass(data, &db, &mut idx, &mut HashMap::new()).unwrap();
        assert!(!idx.ingested(&key).unwrap().unwrap().ends_with(", pending"));
        assert!(text.join(RENDERED).exists());
        assert!(hits(&idx, "newword") > 0);
        assert!(hits(&idx, "earlierword") > 0);

        // A partial replay may not displace the archived text.
        fs::write(dir.join(format!("{}.expired", Id::from_u128(1))), b"").unwrap();
        segment(&dir, 3, "deferredword");
        preview(data, &dir, &ProxyPids::new(), &mut idx).unwrap();
        assert_eq!(hits(&idx, "deferredword"), 0);
        assert!(hits(&idx, "earlierword") > 0);
    }

    /// A live terminal that wrote more than a slice since the last pass is indexed a
    /// slice at a time within that pass: every line is searchable after it, the stamp is
    /// final, and the rendered marker stays off the segment still being written.
    #[test]
    fn a_backlog_of_many_slices_is_indexed_whole_in_one_pass() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let key = Id::now().to_string();
        let dir = data.join("terminals").join(&key);
        fs::create_dir_all(&dir).unwrap();
        let words: Vec<String> = (1..=8).map(|n| format!("sliceword{n}")).collect();
        let segments: Vec<PathBuf> = (1..)
            .zip(&words)
            .map(|(at, word)| segment(&dir, at, word))
            .collect();
        let written: u64 = segments
            .iter()
            .map(|s| fs::metadata(s).unwrap().len())
            .sum();
        assert!(
            written > 4 * SLICE,
            "the backlog should span slices: {written}"
        );

        pass(data, &db, &mut idx, &mut HashMap::new()).unwrap();
        for word in &words {
            assert!(hits(&idx, word) > 0, "{word} is not searchable");
        }
        assert!(!idx.ingested(&key).unwrap().unwrap().ends_with(", pending"));
        let marker = fs::read(text_dir(data, &dir).unwrap().join(RENDERED)).unwrap();
        let last = segments
            .last()
            .unwrap()
            .file_name()
            .unwrap()
            .as_encoded_bytes();
        assert!(
            segments
                .iter()
                .any(|s| s.file_name().unwrap().as_encoded_bytes() == marker),
            "the marker names no segment"
        );
        assert_ne!(
            marker, last,
            "the segment still being written is marked rendered"
        );
    }

    /// A private terminal of eight segments, each its own word, indexed live in slices.
    fn released_terminal(
        data: &Path,
        db: &Path,
        idx: &mut Index,
        open: &mut HashMap<PathBuf, Open>,
    ) -> (PathBuf, Vec<String>) {
        let dir = data.join("owned/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        let words: Vec<String> = (1..=8).map(|n| format!("heldword{n}")).collect();
        for (at, word) in (1..).zip(&words) {
            segment(&dir, at, word);
        }
        pass(data, db, idx, open).unwrap();
        let session = &open[&dir].session;
        assert!(
            session.released() > 0 && session.released() == session.finals(),
            "the session kept final chunks the index and the log hold"
        );
        (dir, words)
    }

    /// How many chunks in a recording's text log hold `line`, as read back from disk.
    fn logged_with(data: &Path, dir: &Path, line: &str) -> usize {
        let (_, key) = recording_key(data, dir).unwrap();
        TextLog::open(&text_dir(data, dir).unwrap(), &key)
            .unwrap()
            .text(Vec::new(), 0)
            .unwrap()
            .iter()
            .filter(|(_, text)| text.lines().any(|l| l == line))
            .count()
    }

    /// Lines of the first segments, long scrolled off: each logged once.
    fn logged_once(data: &Path, dir: &Path) {
        for n in 1..=4 {
            let line = format!("heldword{n}-0");
            assert_eq!(
                logged_with(data, dir, &line),
                1,
                "{line} is not logged once"
            );
        }
    }

    /// Closing a terminal that let go of its indexed text adds only its tail to the index:
    /// nothing it wrote earlier leaves search.
    #[test]
    fn a_closed_terminal_keeps_the_text_it_let_go_of_searchable() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut open = HashMap::new();
        let (dir, words) = released_terminal(data, &db, &mut idx, &mut open);

        fs::write(dir.join(PRIVATE_CLOSED), b"").unwrap();
        pass(data, &db, &mut idx, &mut open).unwrap();
        assert!(
            !open.contains_key(&dir),
            "the closed terminal is still open"
        );
        for word in &words {
            assert!(
                hits(&idx, word) > 0,
                "{word} left search when its terminal closed"
            );
        }
    }

    /// When the index no longer holds what a live terminal let go of, the terminal is
    /// rendered again from its raw rather than indexed on from where it was.
    #[test]
    fn a_terminal_whose_index_changed_elsewhere_is_rendered_again() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut open = HashMap::new();
        let (dir, mut words) = released_terminal(data, &db, &mut idx, &mut open);

        // Another connection's write: this one's position in the index no longer holds.
        ingest::open(&db)
            .unwrap()
            .replace("terminals/elsewhere", "elsewhere", &Derived::default())
            .unwrap();
        words.push("laterword".into());
        segment(&dir, 9, "laterword");
        pass(data, &db, &mut idx, &mut open).unwrap();
        for word in &words {
            assert!(
                hits(&idx, word) > 0,
                "{word} is not searchable after rendering again"
            );
        }
        let session = &open[&dir].session;
        assert_eq!(
            session.released(),
            session.finals(),
            "the replay kept its text"
        );
        logged_once(data, &dir);

        // So is one that closes then.
        ingest::open(&db)
            .unwrap()
            .replace("terminals/elsewhere", "again", &Derived::default())
            .unwrap();
        fs::write(dir.join(PRIVATE_CLOSED), b"").unwrap();
        pass(data, &db, &mut idx, &mut open).unwrap();
        assert!(
            !open.contains_key(&dir),
            "the closed terminal is still open"
        );
        for word in &words {
            assert!(hits(&idx, word) > 0, "{word} is not searchable once closed");
        }
        logged_once(data, &dir);
    }

    /// A terminal that let go of its indexed text and then lost raw to retention takes its
    /// text from the log, live and once closed.
    #[test]
    fn a_terminal_that_let_go_of_its_text_keeps_it_once_raw_expires() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut open = HashMap::new();
        let (dir, words) = released_terminal(data, &db, &mut idx, &mut open);

        // A line still on screen: provisional, it comes from the session, not the log.
        let id = Id::from_u128(9);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        raw.append(&output(9, b"screenword\r\n")).unwrap();
        raw.sync().unwrap();
        let first = dir.join(format!("{}.seg", Id::from_u128(1)));
        fs::write(ttx_log::tombstone::expired_marker(&first), "retention").unwrap();
        fs::remove_file(first).unwrap();
        pass(data, &db, &mut idx, &mut open).unwrap();
        assert!(open.contains_key(&dir), "the live terminal was dropped");
        assert!(
            hits(&idx, "screenword") > 0,
            "the screen left search once raw expired"
        );
        fs::write(dir.join(PRIVATE_CLOSED), b"").unwrap();
        pass(data, &db, &mut idx, &mut open).unwrap();
        assert!(
            !open.contains_key(&dir),
            "the closed terminal is still open"
        );
        for word in &words {
            assert!(hits(&idx, word) > 0, "{word} left search once raw expired");
        }
        logged_once(data, &dir);
    }

    /// A terminal's owner record: the proxy that held it, and user 1000's alone.
    fn held(pid: u32, start: u64) -> ingest::TerminalOwner {
        let uid = Some(1000);
        ingest::TerminalOwner { pid, start, uid }
    }

    fn index_after_restart(
        data: &Path,
        dir: &Path,
        host: &ingest::Host,
        owned: &ProxyPids,
        idx: &mut Index,
    ) -> anyhow::Result<()> {
        one(
            data,
            dir,
            host,
            owned,
            &ingest::Assertions::default(),
            &data.join("index.scrub-owed"),
            idx,
            &mut HashMap::new(),
            &mut Visited::default(),
        )
    }

    #[test]
    fn no_early_text_for_a_possible_owned_copy_before_its_boot_is_known() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let dir = data.join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        let id = Id::now();
        let mut w = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        w.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    tgid: 91,
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        }))
        .unwrap();
        w.append(&output(1, b"copiedword\r\n")).unwrap();
        w.sync().unwrap();
        let mut idx = ingest::open(&data.join("index.sqlite")).unwrap();
        let owned = ProxyPids::from([(
            "boot".to_owned(),
            HashMap::from([(91, vec![ingest::Proxy::default()])]),
        )]);
        preview(data, &dir, &owned, &mut idx).unwrap();
        assert_eq!(hits(&idx, "copiedword"), 0);
        preview(data, &dir, &ProxyPids::new(), &mut idx).unwrap();
        assert!(hits(&idx, "copiedword") > 0);

        // If replay then proves it was a copy, a failed index transaction
        // must not leave a marker that makes the next run skip the repair.
        let mut host = ingest::Host::default();
        host.boots
            .insert(recording_key(data, &dir).unwrap().0, "boot".into());
        let db = data.join("index.sqlite");
        let reconcile = |idx: &mut Index| index_after_restart(data, &dir, &host, &owned, idx);
        let text = text_dir(data, &dir).unwrap();
        let marker = text.join(COPY);
        fs::create_dir_all(&text).unwrap();
        let rendered = text.join(RENDERED);
        fs::write(&rendered, format!("{id}.seg")).unwrap();
        assert!(reconcile(&mut Index::open_read(&db).unwrap()).is_err());
        assert!(!marker.exists());
        assert!(!rendered.exists());
        reconcile(&mut idx).unwrap();
        assert!(marker.exists());
        assert_eq!(hits(&idx, "copiedword"), 0);

        // Simulate a stop after the transaction, before marker publication.
        // Even the startup preview may no longer know the matching proxy.
        fs::remove_file(&marker).unwrap();
        preview(data, &dir, &ProxyPids::new(), &mut idx).unwrap();
        assert_eq!(hits(&idx, "copiedword"), 0);

        // A failed retry after text expiry must not forget the copy decision.
        fs::write(text.join(format!("{id}.expired")), []).unwrap();
        let blocked = marker.with_extension("tmp");
        fs::create_dir(&blocked).unwrap();
        let error = reconcile(&mut idx).unwrap_err();
        failed_recording(
            data,
            &dir,
            &mut HashMap::new(),
            &mut idx,
            &db.with_extension("scrub-owed"),
            error,
            &mut HashSet::new(),
        );
        fs::remove_dir(&blocked).unwrap();
        assert_eq!(
            idx.ingested(&recording_key(data, &dir).unwrap().0)
                .unwrap()
                .as_deref(),
            Some(COPY)
        );
        host.released.insert(recording_key(data, &dir).unwrap().0);
        index_after_restart(data, &dir, &host, &ProxyPids::new(), &mut idx).unwrap();
        assert!(marker.exists());
        assert!(!rendered.exists());
        assert_eq!(hits(&idx, "copiedword"), 0);

        // A power cut can take the index back to its preview while the marker stays.
        let seen = ttx_index::Seen {
            terminal: recording_key(data, &dir).unwrap().0,
            first_unix_ns: 1,
            last_unix_ns: 1,
            kind: "committed".to_owned(),
            from: None,
            to: None,
        };
        idx.preview_text(&seen.terminal.clone(), &[(seen, "copiedword".to_owned())])
            .unwrap();
        assert_eq!(hits(&idx, "copiedword"), 1);
        index_after_restart(data, &dir, &host, &ProxyPids::new(), &mut idx).unwrap();
        assert_eq!(hits(&idx, "copiedword"), 0);
    }

    #[test]
    fn a_failed_index_write_after_revoking_release_retries_on_restart() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (dir, _, _) = observed(data);
        let id = Id::from_u128(1);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        raw.append(&output(1, b"\x1b]133;C;cmdline_url=build\x07"))
            .unwrap();
        raw.append(&output(3, b"building\r\n")).unwrap();
        raw.sync().unwrap();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let key = recording_key(data, &dir).unwrap().0;
        let mut host = ingest::Host::default();
        host.released.insert(key);
        let index = |idx: &mut Index, host: &ingest::Host| {
            index_after_restart(data, &dir, host, &ProxyPids::new(), idx)
        };
        index(&mut idx, &host).unwrap();
        let marker = text_dir(data, &dir).unwrap().join(RENDERED);
        assert!(marker.exists());
        assert_eq!(idx.commands(1).unwrap()[0].end_ns, Some(3));

        host.released.clear();
        assert!(index(&mut Index::open_read(&db).unwrap(), &host).is_err());
        assert!(!marker.exists());
        index(&mut idx, &host).unwrap();
        assert_eq!(idx.commands(1).unwrap()[0].end_ns, None);
    }

    #[test]
    fn only_a_matching_boot_starts_a_scan_and_a_late_writer_finishes_it() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (dir, _, _) = observed(data);
        let id = Id::from_u128(1);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut host = ingest::Host::default();
        host.boots
            .insert(recording_key(data, &dir).unwrap().0, "now".into());
        let mut open = HashMap::new();
        let mut index = |idx: &mut Index, boot: &str| {
            let owned = ProxyPids::from([(
                boot.to_owned(),
                HashMap::from([(91, vec![ingest::Proxy::default()])]),
            )]);
            one(
                data,
                &dir,
                &host,
                &owned,
                &ingest::Assertions::default(),
                &db.with_extension("scrub-owed"),
                idx,
                &mut open,
                &mut Visited::default(),
            )
            .unwrap();
            open.get(&dir).map(|s| s.writer.is_some())
        };
        raw.append(&output(1, b"observedword\r\n")).unwrap();
        raw.sync().unwrap();
        assert_eq!(index(&mut idx, "earlier"), Some(false));
        raw.append(&output(2, b"secondword\r\n")).unwrap();
        raw.sync().unwrap();
        assert_eq!(index(&mut idx, "now"), Some(true));
        assert!(hits(&idx, "observedword") > 0);

        raw.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    tgid: 91,
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        }))
        .unwrap();
        raw.sync().unwrap();
        assert_eq!(index(&mut idx, "now"), None);
        assert!(text_dir(data, &dir).unwrap().join(COPY).exists());
        assert_eq!(hits(&idx, "observedword"), 0);
    }

    #[test]
    fn a_release_alone_does_not_turn_an_indexed_pty_into_a_proxy_copy() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (dir, _, _) = observed(data);
        let id = Id::from_u128(1);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        raw.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    tgid: 91,
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        }))
        .unwrap();
        raw.append(&output(1, b"recognizedword\r\n")).unwrap();
        raw.sync().unwrap();
        let db = data.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let key = recording_key(data, &dir).unwrap().0;
        let mut host = ingest::Host::default();
        host.boots.insert(key.clone(), "boot".into());
        let handoff = ttx_model::Fact::Handoff { pgrp: 91 };
        host.facts.insert(key.clone(), vec![(1, handoff)]);
        index_after_restart(data, &dir, &host, &ProxyPids::new(), &mut idx).unwrap();
        assert!(hits(&idx, "recognizedword") > 0);

        // An unrelated shell acquired the writer's old PID in the same boot.
        host.released.insert(key.clone());
        let owned = ProxyPids::from([(
            "boot".to_owned(),
            HashMap::from([(91, vec![ingest::Proxy::default()])]),
        )]);
        index_after_restart(data, &dir, &host, &owned, &mut idx).unwrap();
        let text = text_dir(data, &dir).unwrap();
        assert!(!text.join(COPY).exists());
        assert!(text.join(RENDERED).exists());
        assert!(hits(&idx, "recognizedword") > 0);

        // Nor is being read once more for the order of its facts (P110).
        let stamp = idx.ingested(&key).unwrap().unwrap();
        let before = stamp.replacen(IN_ORDER, "", 1);
        assert_ne!(before, stamp);
        idx.replace(&key, &before, &Derived::default()).unwrap();
        assert_eq!(hits(&idx, "recognizedword"), 0);
        index_after_restart(data, &dir, &host, &owned, &mut idx).unwrap();
        assert_eq!(idx.ingested(&key).unwrap(), Some(stamp));
        assert!(!text.join(COPY).exists());
        assert!(hits(&idx, "recognizedword") > 0);
    }

    #[test]
    fn a_terminal_hidden_as_a_copy_by_a_reused_pid_is_read_again() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (dir, _, _) = observed(data);
        let id = Id::from_u128(1);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        raw.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    tgid: 91,
                    ..Default::default()
                }),
                ..Default::default()
            })),
            time: Some(v1::Time {
                mono_ns: 10,
                unix_ns: 10,
            }),
        }))
        .unwrap();
        raw.append(&output(1, b"hiddenword\r\n")).unwrap();
        raw.sync().unwrap();
        let mut idx = ingest::open(&data.join("index.sqlite")).unwrap();
        let key = recording_key(data, &dir).unwrap().0;
        let marker = text_dir(data, &dir).unwrap().join(COPY);
        let mut host = ingest::Host::default();
        host.boots.insert(key.clone(), "boot".into());
        host.released.insert(key.clone());
        let began = |since| {
            let proxy = ingest::Proxy::new(7, since, PathBuf::new());
            ProxyPids::from([("boot".to_owned(), HashMap::from([(91, vec![proxy])]))])
        };
        let (writer, later) = (began(5), began(20));

        // The shell was there when it was written, whatever the daemon could tell of it.
        for owner in [None, Some(held(0, 0)), Some(held(91, 7))] {
            host.owners.extend(owner.map(|owner| (key.clone(), owner)));
            index_after_restart(data, &dir, &host, &writer, &mut idx).unwrap();
            assert!(marker.exists(), "{owner:?}");
            assert_eq!(hits(&idx, "hiddenword"), 0, "{owner:?}");
        }

        // Nor is it taken back while the daemon names this shell or has no record of it,
        // while no shell is known by that PID, or where one that had it was deleted.
        let stays = |host: &ingest::Host, owned: &ProxyPids, idx: &mut Index| {
            index_after_restart(data, &dir, host, owned, idx).unwrap();
            assert!(marker.exists());
            assert_eq!(hits(idx, "hiddenword"), 0);
        };
        stays(&host, &later, &mut idx);
        host.owners.clear();
        stays(&host, &later, &mut idx);
        host.owners.insert(key.clone(), held(0, 0));
        stays(&host, &ProxyPids::new(), &mut idx);
        let deleted = data.join("owned/1000").join(Id::from_u128(5).to_string());
        fs::create_dir_all(&deleted).unwrap();
        let note = |pid| format!("deleted\nproxy {pid} boot boot start 3\n");
        fs::write(deleted.join(TOMBSTONE), note(91)).unwrap();
        stays(&host, &later, &mut idx);
        fs::write(deleted.join(TOMBSTONE), note(9)).unwrap();

        // The one shell with that PID came later. A stop can come between marker and index.
        for stopped in [false, true] {
            if stopped {
                idx.replace(&key, COPY, &Derived::default()).unwrap();
            }
            index_after_restart(data, &dir, &host, &later, &mut idx).unwrap();
            assert!(!marker.exists());
            assert!(hits(&idx, "hiddenword") > 0, "stopped: {stopped}");
        }

        // Matched anew, an earlier shell is not it where the daemon knew another start.
        for (start, copy) in [(8, false), (7, true)] {
            idx.replace(&key, "older", &Derived::default()).unwrap();
            host.owners.insert(key.clone(), held(91, start));
            index_after_restart(data, &dir, &host, &writer, &mut idx).unwrap();
            assert_eq!(marker.exists(), copy);
            assert_eq!(hits(&idx, "hiddenword") == 0, copy);
        }
    }

    #[test]
    fn a_copy_nobody_typed_in_is_left_out_at_its_end_by_the_daemons_record() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let (dir, _, _) = observed(data);
        let id = Id::from_u128(1);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).unwrap();
        raw.append(&output(1, b"untypedword\r\n")).unwrap();
        raw.sync().unwrap();
        let mut idx = ingest::open(&data.join("index.sqlite")).unwrap();
        let key = recording_key(data, &dir).unwrap().0;
        let marker = text_dir(data, &dir).unwrap().join(COPY);
        let mut host = ingest::Host::default();
        host.boots.insert(key.clone(), "boot".into());
        let recording = data.join("owned/1000").join(Id::from_u128(5).to_string());
        fs::create_dir_all(&recording).unwrap();
        let own_key = recording_key(data, &recording).unwrap().1;
        let shell = |boot: &str, start| {
            let proxy = ingest::Proxy::new(start, 1, recording.clone());
            ProxyPids::from([(boot.to_owned(), HashMap::from([(91, vec![proxy])]))])
        };
        let hidden = |host: &ingest::Host, owned: &ProxyPids, idx: &mut Index| {
            index_after_restart(data, &dir, host, owned, idx).unwrap();
            assert_eq!(marker.exists(), hits(idx, "untypedword") == 0);
            marker.exists()
        };
        let own = Id::from_u128(6);
        let segment = recording.join(format!("{own}.seg"));
        let text = output(1, b"untypedword\r\n");
        let (one, two) = (output(1, b"untyped"), output(2, b"word\r\r\n$ "));

        // The recording as these frames, less its last `cut` bytes, and all of that indexed.
        let holds = |frames: &[&[u8]], cut: usize, idx: &mut Index| {
            let _ = fs::remove_file(&segment);
            let mut w = ttx_log::Writer::create(&segment, own).unwrap();
            for frame in frames {
                w.append(frame).unwrap();
            }
            w.sync().unwrap();
            let bytes = fs::read(&segment).unwrap();
            fs::write(&segment, &bytes[..bytes.len() - cut]).unwrap();
            let len = ttx_log::logical_len(&segment).unwrap();
            let read = format!("rules 8, expired [], text expired 0, output [], {own}.seg:{len}");
            idx.replace(&own_key, &read, &Derived::default()).unwrap();
            read
        };
        holds(&[&text], 0, &mut idx);

        let other = ingest::TerminalOwner {
            uid: Some(1001),
            ..held(91, 7)
        };
        let shared = ingest::TerminalOwner {
            uid: None,
            ..held(91, 7)
        };

        // Open, or ended with no process named that has a recording here.
        host.owners.insert(key.clone(), held(91, 7));
        assert!(!hidden(&host, &shell("boot", 7), &mut idx));
        host.released.insert(key.clone());
        for owner in [
            held(0, 0),
            held(91, 0),
            held(91, 8),
            held(92, 7),
            other,
            shared,
        ] {
            host.owners.insert(key.clone(), owner);
            assert!(!hidden(&host, &shell("boot", 7), &mut idx), "{owner:?}");
        }
        host.owners.insert(key.clone(), held(91, 7));
        assert!(!hidden(&host, &shell("earlier", 7), &mut idx));
        host.owners.insert(key.clone(), held(91, 0));
        assert!(!hidden(&host, &shell("boot", 0), &mut idx));

        // Named, but that recording holds less than was shown, or something else.
        host.owners.insert(key.clone(), held(91, 7));
        let named = shell("boot", 7);
        let other_text = output(1, b"otherwords\r\n");
        for (at, (frames, cut)) in [
            (&[][..], 0),
            (&[&one[..]], 0),
            (&[&one, &two], 1),
            (&[&other_text, &text], 0),
        ]
        .into_iter()
        .enumerate()
        {
            holds(frames, cut, &mut idx);
            assert!(!hidden(&host, &named, &mut idx), "{at}");
        }

        // Or is not in the index, or not all of it.
        let read = holds(&[&text], 0, &mut idx);
        for source in [
            ttx_index::DELETED.to_owned(),
            format!("{read}{PENDING}"),
            format!("{read}{TORN}"),
            read.replace(".seg:", ".seg:1"),
            read.replace("expired []", "expired [5]"),
            read.replace("text expired 0", "text expired 1"),
        ] {
            idx.replace(&own_key, &source, &Derived::default()).unwrap();
            assert!(!hidden(&host, &named, &mut idx), "{source}");
        }
        idx.replace(&own_key, &read, &Derived::default()).unwrap();

        // Or the copy has lost some of its raw, or was typed in: then it can hold more.
        let expired = dir.join(format!("{}.expired", Id::from_u128(9)));
        fs::write(&expired, b"").unwrap();
        assert!(!hidden(&host, &named, &mut idx));
        fs::remove_file(&expired).unwrap();
        let shown = fs::read(dir.join(format!("{id}.seg"))).unwrap();
        raw.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Input(v1::Input::default())),
            ..Default::default()
        }))
        .unwrap();
        raw.sync().unwrap();
        assert!(!hidden(&host, &named, &mut idx));
        let first = dir.join(format!("{id}.seg"));
        fs::remove_file(&first).unwrap();
        index_after_restart(data, &dir, &host, &named, &mut idx).unwrap();
        assert!(!marker.exists());
        fs::write(&first, shown).unwrap();

        // Or it goes on in a second segment, which that recording has nothing of yet.
        let second = Id::from_u128(2);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{second}.seg")), second).unwrap();
        raw.append(&output(2, b"$ \r\n")).unwrap();
        raw.sync().unwrap();
        holds(&[&one, &two], 0, &mut idx);
        assert!(!hidden(&host, &named, &mut idx));

        // Named, though it was indexed long before, and by a recording that held less when
        // it was first looked at, cuts its output elsewhere and goes on past it.
        let read = holds(&[&one, &two], 0, &mut idx);
        let next = Id::from_u128(7);
        let more = recording.join(format!("{next}.seg"));
        let mut w = ttx_log::Writer::create(&more, next).unwrap();
        w.append(&output(3, b"\r\n$ ")).unwrap();
        w.sync().unwrap();
        assert!(!hidden(&host, &named, &mut idx));
        let len = ttx_log::logical_len(&more).unwrap();
        idx.replace(
            &own_key,
            &format!("{read},{next}.seg:{len}"),
            &Derived::default(),
        )
        .unwrap();
        assert!(hidden(&host, &named, &mut idx));
        assert!(hidden(&host, &ProxyPids::new(), &mut idx));
    }

    #[test]
    fn a_tree_change_does_not_hide_a_live_pty_or_cancel_the_follow_up_scan() {
        let root = tempfile::tempdir().unwrap();
        let terminals = root.path().join("terminals");
        fs::create_dir(&terminals).unwrap();
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(root.path(), &HashSet::new()));
        fs::create_dir(root.path().join("runs")).unwrap();
        let dir = terminals.join(Id::now().to_string());
        fs::create_dir(&dir).unwrap();
        assert_eq!(
            watch.changes(root.path()),
            Some(HashSet::from([dir.clone()]))
        );
        assert_eq!(watch.wait(Duration::ZERO), Some(Changed::All));
        segment(&dir, 7, "anotherword");
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::from([dir])))
        );
    }

    #[test]
    fn resetting_sealing_scratch_during_startup_preserves_live_arrivals_without_a_rescan() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let terminals = data.join("terminals");
        let scratch = data.join("sealing");
        let host = data.join("host");
        for dir in [&terminals, &scratch, &host] {
            fs::create_dir(dir).unwrap();
        }
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(data, &HashSet::new()));

        // Retention clears the previous compressor's scratch and creates its own.
        fs::remove_dir(&scratch).unwrap();
        fs::create_dir(&scratch).unwrap();
        let dir = terminals.join(Id::now().to_string());
        fs::create_dir(&dir).unwrap();
        assert_eq!(watch.changes(data), Some(HashSet::from([dir.clone()])));
        assert_eq!(watch.wait(Duration::ZERO), None);
        segment(&dir, 7, "liveword");
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::from([dir])))
        );

        // The name alone is insufficient. A new host subtree needs coverage.
        fs::create_dir(host.join("sealing")).unwrap();
        assert_eq!(watch.wait(Duration::ZERO), Some(Changed::All));

        // Scratch churn must never absorb an explicit recheck in the same burst.
        fs::remove_dir(&scratch).unwrap();
        fs::write(data.join("recheck"), []).unwrap();
        assert_eq!(watch.wait(Duration::ZERO), Some(Changed::All));
    }

    #[test]
    fn repeated_recovery_waits_but_named_recordings_are_delivered() {
        let root = tempfile::tempdir().unwrap();
        let terminals = root.path().join("terminals");
        fs::create_dir(&terminals).unwrap();
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(root.path(), &HashSet::new()));
        watch.recover_after = Instant::now() + EVERY;
        for tree in ["owned", "runs"] {
            fs::create_dir(root.path().join(tree)).unwrap();
            let dir = terminals.join(Id::now().to_string());
            fs::create_dir(&dir).unwrap();
            assert_eq!(watch.wait(EVERY), Some(Changed::Some(HashSet::from([dir]))));
            assert!(watch.rescan);
        }
        watch.recover_after = Instant::now();
        assert_eq!(watch.wait(EVERY), Some(Changed::All));
        assert_eq!(watch.wait(Duration::ZERO), None);
    }

    #[test]
    fn a_recovery_owed_during_a_rest_waits_for_its_own_time() {
        let root = tempfile::tempdir().unwrap();
        let terminals = root.path().join("terminals");
        fs::create_dir(&terminals).unwrap();
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(root.path(), &HashSet::new()));
        watch.recover_after = Instant::now() + EVERY;

        // One change that asks for a full pass, and one that names its recording.
        fs::create_dir(root.path().join("owned")).unwrap();
        let dir = terminals.join(Id::now().to_string());
        fs::create_dir(&dir).unwrap();
        let mut rest = Rest::new(Instant::now());
        assert_eq!(
            rest.sleep(&mut watch, root.path()),
            Turn::Everything(Some(HashSet::from([dir])))
        );
        let after = |watch: &mut Watch| watch.after_rest(Some(HashSet::new()), Instant::now());
        let named = Some(Changed::Some(HashSet::new()));
        assert_eq!(after(&mut watch), named, "not before its time");
        watch.recover_after = Instant::now();
        assert_eq!(after(&mut watch), Some(Changed::All), "still owed");
        assert_eq!(after(&mut watch), named, "and made once");
    }

    #[test]
    fn cold_and_watched_scans_do_not_put_new_recordings_to_sleep() {
        let cold = Duration::from_secs(67);
        assert_eq!(pauses(cold, true, false), (SOONEST, EVERY));
        let (rest, next) = pauses(cold, false, true);
        assert_eq!(rest, SOONEST);
        assert_eq!(cold + next, 10 * cold);
        let quick = Duration::from_millis(200);
        assert_eq!(pauses(quick, false, true), (SOONEST, EVERY - quick));
        assert_eq!(pauses(quick, false, false).0, 10 * quick);
        assert_eq!(pauses(cold, false, false).0, EVERY);
    }

    #[test]
    fn a_burst_of_long_passes_advances_only_the_first_followup() {
        // A replaced host segment read whole, and a pass as long with none replaced.
        for replayed in [true, false] {
            let row = if replayed { "replay" } else { "long pass" };
            let now = Instant::now();
            let mut allow = now;
            let slow = Duration::from_secs(4);
            let usual = pauses(slow, false, false).0;
            let done = now + slow;
            assert_eq!(
                after_named(now, done, usual, replayed, &mut allow),
                SOONEST,
                "{row}: the first is followed promptly"
            );
            let mut again = done + SOONEST;
            for _ in 0..5 {
                let end = again + slow;
                assert_eq!(
                    after_named(again, end, usual, replayed, &mut allow),
                    usual,
                    "{row}: sustained work pays ten times its length"
                );
                again = end + usual;
            }
            assert_eq!(allow, again + usual, "{row}");

            // One that was admitted early still pays its own full
            // backoff even if it runs beyond the previous deadline.
            let long = Duration::from_secs(67);
            assert_eq!(
                after_named(again, again + long, EVERY, replayed, &mut allow),
                EVERY,
                "{row}"
            );
            let later = again + long + 2 * EVERY;
            let quick = again + long + EVERY;
            after_named(quick, quick + SOONEST, SOONEST, replayed, &mut allow);
            assert_eq!(allow, later, "{row}: a cheap pass never shortens the wait");
            assert_eq!(
                after_named(later, later + slow, usual, replayed, &mut allow),
                SOONEST,
                "{row}: quiet for twice the rest earns the next prompt turn"
            );
        }
    }

    fn named(dirs: &[&str]) -> HashSet<PathBuf> {
        dirs.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn a_long_rest_is_cut_short_only_for_what_has_gone_quiet() {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let at = |seconds: u32| start + second * seconds;
        let mut rest = Rest::new(start);

        // A pass of 4 s asks for 40 s.
        rest.begin(start, 4 * second, 40 * second, false);
        assert_eq!(rest.next_look(start), LOOK);
        rest.name(named(&["ended", "ended later", "growing"]), start);
        rest.name(named(&["ended later", "growing"]), at(2));
        assert_eq!(rest.turn(at(2)), None, "not quiet for long enough");
        assert_eq!(rest.turn(at(3)), Some(Turn::Quiet(named(&["ended"]))));

        // That visit took 2 s. What it left keeps the end of its rest.
        rest.begin(at(5), 2 * second, 20 * second, false);
        rest.name(named(&["growing"]), at(5));
        assert_eq!(rest.turn(at(6)), None, "no sooner than the visit took");
        assert_eq!(rest.turn(at(7)), Some(Turn::Quiet(named(&["ended later"]))));
        rest.begin(at(8), second, 10 * second, false);
        for now in 9..40 {
            rest.name(named(&["growing"]), at(now));
            assert_eq!(rest.turn(at(now)), None, "still growing at {now} s");
        }
        assert_eq!(
            rest.turn(at(40)),
            Some(Turn::Everything(Some(named(&["growing"]))))
        );
        assert_eq!(rest.turn(at(40)), Some(Turn::Everything(None)), "all taken");
    }

    #[test]
    fn early_visits_do_not_put_off_the_end_of_a_rest() {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let mut rest = Rest::new(start);
        let end = start + 40 * second;
        rest.begin(start, 4 * second, 40 * second, false);

        // One recording after another ends, each worth a visit of a second.
        let mut now = start;
        let mut visits = 0;
        loop {
            now += second;
            assert!(now <= end + 2 * second, "a visit and its length at most");
            rest.name(named(&["growing"]), now);
            match rest.turn(now) {
                None => rest.name(named(&[&format!("ended {visits}")]), now - QUIET),
                Some(Turn::Quiet(dirs)) => {
                    assert!(!dirs.contains(Path::new("growing")));
                    visits += 1;
                    now += second;
                    rest.begin(now, second, 10 * second, false);
                }
                Some(Turn::Everything(dirs)) => {
                    assert!(dirs.is_some_and(|dirs| dirs.contains(Path::new("growing"))));
                    break;
                }
            }
        }
        assert!(visits > 5, "{visits}");
    }

    /// When a recording that writes every `every` seconds is visited, in two rests of 40 s.
    fn visits_of_one_that_pauses(every: u32) -> Vec<u32> {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let mut rest = Rest::new(start);
        rest.begin(start, second, 40 * second, false);
        let pauses = named(&["pauses"]);
        let mut visits = Vec::new();
        for at in 0..=80 {
            let now = start + at * second;
            if at % every == 0 {
                rest.name(pauses.clone(), now);
            }
            let asked = match rest.turn(now) {
                None => continue,
                Some(Turn::Quiet(dirs)) => {
                    assert_eq!(dirs, pauses);
                    10
                }
                Some(Turn::Everything(dirs)) => {
                    assert_eq!(dirs, Some(pauses.clone()), "at {at}");
                    40
                }
            };
            visits.push(at);
            rest.begin(now, second, asked * second, false);
        }
        visits
    }

    #[test]
    fn each_early_visit_in_a_rest_asks_for_twice_the_quiet() {
        // The rests end at 40 and at 80, and take what is written then.
        assert_eq!(visits_of_one_that_pauses(5), [3, 40, 48, 80]);
        assert_eq!(visits_of_one_that_pauses(10), [3, 16, 40, 53, 66, 80]);
        assert_eq!(visits_of_one_that_pauses(20), [3, 26, 40, 63, 80]);
    }

    #[test]
    fn a_replay_is_paid_for_whole_before_any_visit() {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let mut rest = Rest::new(start);
        rest.begin(start, 4 * second, 40 * second, true);
        rest.name(named(&["ended"]), start);
        assert_eq!(rest.turn(start + 39 * second), None);

        // The host's facts alone are something changed, and name nobody.
        let end = start + 40 * second;
        assert_eq!(
            rest.turn(end),
            Some(Turn::Everything(Some(named(&["ended"]))))
        );
        rest.begin(end, second, 10 * second, false);
        rest.name(HashSet::new(), end);
        assert_eq!(rest.turn(end + 9 * second), None);
        assert_eq!(
            rest.turn(end + 10 * second),
            Some(Turn::Everything(Some(HashSet::new())))
        );
    }

    #[test]
    fn a_short_pass_neither_takes_nor_moves_the_prompt_turn() {
        let now = Instant::now();
        let mut allow = now;
        // A live terminal's passes: each rests less than a second, back to back.
        let live = Duration::from_millis(40);
        let rest = pauses(live, false, false).0;
        assert!(rest < PROMPT_AFTER);
        let mut at = now;
        for _ in 0..5 {
            assert_eq!(after_named(at, at + live, rest, false, &mut allow), rest);
            at += live + rest;
        }
        assert_eq!(
            allow, now,
            "live output must not use up a burst's prompt turn"
        );

        // A burst of closed terminals in the middle of it is still followed promptly,
        // and the next one, begun a nanosecond before the wait is over, is not.
        let burst = Duration::from_millis(500);
        let usual = pauses(burst, false, false).0;
        assert_eq!(
            after_named(at, at + burst, usual, false, &mut allow),
            SOONEST
        );
        let mark = at + burst + 2 * usual;
        assert_eq!(allow, mark);
        let early = mark - Duration::from_nanos(1);
        assert_eq!(
            after_named(early, early + burst, usual, false, &mut allow),
            usual
        );

        // The boundary: a pass that would rest a whole second is long, and one of 99 ms is not.
        let mut fresh = now;
        let edge = Duration::from_millis(100);
        assert_eq!(pauses(edge, false, false).0, PROMPT_AFTER);
        let under = Duration::from_millis(990);
        assert_eq!(
            after_named(now, now + edge, under, false, &mut fresh),
            under
        );
        assert_eq!(fresh, now);
        assert_eq!(
            after_named(now, now + edge, PROMPT_AFTER, false, &mut fresh),
            SOONEST
        );

        // A replay is followed promptly however short it was, and moves the mark.
        let mut fresh = now;
        let half = Duration::from_millis(500);
        let ended = now + Duration::from_millis(50);
        assert_eq!(after_named(now, ended, half, true, &mut fresh), SOONEST);
        assert_eq!(fresh, ended + 2 * half);
    }

    #[test]
    fn an_unreadable_tree_leaves_a_full_scan_incomplete_without_stopping_siblings() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let db = root.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut open = HashMap::new();
        let bad = root.join("runs");
        fs::write(&bad, b"not a directory").unwrap();
        assert!(!pass(root, &db, &mut idx, &mut open).unwrap());
        let dir = root.join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        segment(&dir, 1, "siblingword");
        assert!(!pass(root, &db, &mut idx, &mut open).unwrap());
        assert!(hits(&idx, "siblingword") > 0);
        fs::remove_file(bad).unwrap();
        assert!(pass(root, &db, &mut idx, &mut open).unwrap());
    }

    #[test]
    fn a_recording_that_fails_twice_as_it_stands_is_passed_over_until_asked_for_or_changed() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let db = root.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        let mut visit = |idx: &mut Index, reader: &mut ingest::HostReader, visit: Visit<'_>| {
            super::pass(
                root,
                &db,
                idx,
                &mut open,
                &mut Visited::default(),
                reader,
                visit,
            )
            .unwrap()
        };
        let dir = root.join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join(format!("{}.seg", Id::from_u128(1)));
        fs::write(&bad, b"not a segment, and long enough to have a header").unwrap();

        assert!(!visit(&mut idx, &mut reader, Visit::All));
        assert!(
            !reader.aside.take_fresh(),
            "once may be a change under the visit"
        );
        assert!(
            !visit(&mut idx, &mut reader, Visit::All),
            "so it is read again"
        );
        assert!(
            reader.aside.take_fresh(),
            "twice the same: the daemon is told"
        );
        assert!(
            visit(&mut idx, &mut reader, Visit::All),
            "and it fails no sweep"
        );
        assert!(!reader.aside.take_fresh(), "nor is told again");

        // A visit asked for by name reads it whatever is held, and may fail.
        let only = HashSet::from([dir.clone()]);
        assert!(!visit(&mut idx, &mut reader, Visit::Only(&only, None)));
        assert!(!reader.aside.take_fresh(), "still held: nothing new to say");
        assert!(visit(&mut idx, &mut reader, Visit::All));

        // A change is read at once: here the segment made good.
        fs::remove_file(&bad).unwrap();
        segment(&dir, 1, "mendedword");
        let later = std::time::SystemTime::now() + Duration::from_secs(10);
        fs::File::open(&dir).unwrap().set_modified(later).unwrap();
        assert!(visit(&mut idx, &mut reader, Visit::All));
        assert!(hits(&idx, "mendedword") > 0);
        assert!(!reader.aside.knows(&dir), "read, it is forgotten");
    }

    #[test]
    fn a_deleted_recording_that_fails_is_never_set_aside() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let db = root.join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let mut reader = ingest::HostReader::default();
        let dir = root.join("owned").join("1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(ttx_log::tombstone::TOMBSTONE), b"").unwrap();

        // Its text cannot be removed: a file stands where the directory would.
        let text = text_dir(root, &dir).unwrap();
        fs::create_dir_all(text.parent().unwrap()).unwrap();
        fs::write(&text, b"in the way").unwrap();
        for _ in 0..3 {
            let complete = super::pass(
                root,
                &db,
                &mut idx,
                &mut HashMap::new(),
                &mut Visited::default(),
                &mut reader,
                Visit::All,
            )
            .unwrap();
            assert!(!complete, "a deletion that fails is tried every sweep");
            assert!(!reader.aside.knows(&dir));
        }
    }

    #[test]
    fn what_fails_is_set_aside_only_the_second_time_it_stands_the_same() {
        let dir = Path::new("terminals/1");
        let at = |secs| std::time::UNIX_EPOCH + Duration::from_secs(secs);
        let stamp = (Some(at(1)), Some(at(2)));
        let moved = (Some(at(3)), Some(at(2)));
        let start = Instant::now();
        let mut aside = Aside::default();

        aside.failed(dir, None, stamp, start);
        assert!(!aside.holds(dir, stamp, start), "once is not held");
        aside.failed(dir, Some(moved), moved, start);
        assert!(
            !aside.holds(dir, moved, start),
            "nor twice, if it changed between"
        );
        assert!(!aside.take_fresh());
        aside.failed(dir, Some(moved), moved, start);
        assert!(aside.take_fresh());
        assert!(aside.holds(dir, moved, start + ASIDE - Duration::from_secs(1)));
        assert!(!aside.holds(dir, stamp, start), "its directory changed");
        assert!(
            !aside.holds(dir, (moved.0, None), start),
            "its text changed"
        );

        // Asked for while held, it has nothing new to say, and is held no longer than it was.
        aside.failed(dir, Some(moved), moved, start + Duration::from_secs(60));
        assert!(!aside.take_fresh());
        assert!(
            !aside.holds(dir, moved, start + ASIDE),
            "read again in time"
        );

        // In time one failure says it again: it is known to stand as it stood.
        aside.failed(dir, Some(moved), moved, start + ASIDE);
        assert!(aside.take_fresh());
        assert!(aside.holds(dir, moved, start + ASIDE));

        aside.failed(dir, Some(moved), (None, None), start);
        assert!(
            !aside.knows(dir),
            "one that cannot be looked at may have gone"
        );
    }

    #[test]
    fn a_failure_of_the_index_or_a_full_disk_sets_no_recording_aside() {
        let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
        assert!(!recordings_own(
            &anyhow::Error::new(full).context("write text")
        ));
        let index = anyhow::Error::new(ttx_index::Error::Busy).context("ingest");
        assert!(!recordings_own(&index));
        let read = anyhow::Error::new(ttx_log::ReadError::BadMagic).context("open");
        assert!(recordings_own(&read));
    }

    #[test]
    fn a_growing_recording_changes_what_the_waiting_indexer_sees() {
        let data = tempfile::tempdir().expect("tempdir");
        let observed = data.path().join("terminals").join(Id::now().to_string());
        let owned = data
            .path()
            .join("owned")
            .join("1000")
            .join(Id::now().to_string());
        fs::create_dir_all(&observed).expect("observed recording");
        fs::create_dir_all(&owned).expect("owned recording");
        let empty = written(data.path());
        segment(&observed, 1, "first");
        let one = written(data.path());
        assert!(one > empty);
        segment(&owned, 2, "second");
        let two = written(data.path());
        assert!(two > one);
        fs::create_dir_all(data.path().join("host")).expect("host facts");
        fs::write(data.path().join("host").join("facts.seg"), b"fact").expect("host segment");
        let three = written(data.path());
        assert!(three > two);

        // What a pass writes must not bring on the next pass.
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let observed_key = observed.file_name().unwrap().to_str().unwrap();
        let owned_key = format!("owned/1000/{}", owned.file_name().unwrap().display());
        let source = idx.ingested(&owned_key).unwrap().expect("owned recording");
        assert!(idx.ingested(observed_key).unwrap().is_some());
        assert_eq!(written(data.path()), three);
        fs::write(owned.join("unrelated-file"), b"note").expect("unrelated file");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert_eq!(
            idx.ingested(&owned_key).unwrap().as_deref(),
            Some(source.as_str())
        );
    }

    #[test]
    fn polling_detects_an_append_to_an_existing_host_boot_segment() {
        let data = tempfile::tempdir().expect("tempdir");
        let boot = data.path().join("host").join("boot");
        fs::create_dir_all(&boot).expect("host boot directory");
        let facts = boot.join("facts.seg");
        fs::write(&facts, b"initial fact").expect("host segment");
        let before = written(data.path());
        let appended = b"new fact";
        fs::OpenOptions::new()
            .append(true)
            .open(&facts)
            .expect("host segment")
            .write_all(appended)
            .expect("append host fact");
        assert_eq!(written(data.path()), before + appended.len() as u64);
    }

    #[test]
    fn derived_text_stays_under_the_store() {
        let root = Path::new("/store");
        assert_eq!(
            text_dir(root, Path::new("/store/owned/1000/recording")),
            Some(root.join("text/owned/1000/recording"))
        );
        assert_eq!(
            text_dir(root, Path::new("/other/terminals/recording")),
            None
        );
        assert_eq!(
            text_dir(root, Path::new("/store/../../other/recording")),
            None
        );
        assert_eq!(
            text_dir(Path::new("store"), Path::new("store/terminals/recording")),
            Some(PathBuf::from("store/text/terminals/recording"))
        );
        assert_eq!(text_dir(Path::new(""), Path::new("/other/recording")), None);
    }

    #[test]
    fn a_waiting_indexer_is_told_which_recordings_grew_and_not_of_its_own_pass() {
        let data = tempfile::tempdir().expect("tempdir");
        let observed = data.path().join("terminals").join(Id::now().to_string());
        let quiet = data.path().join("terminals").join(Id::now().to_string());
        let uid = data.path().join("owned").join("1000");
        let boot = data.path().join("host").join("boot");
        for dir in [&observed, &quiet, &uid, &boot] {
            fs::create_dir_all(dir).expect("store directory");
        }
        segment(&quiet, 9, "quiet");
        // These names already exist on a routine restart.
        fs::create_dir_all(data.path().join("index")).expect("index directory");
        fs::create_dir_all(data.path().join("text")).expect("text directory");
        let receipts = data.path().join("output-receipts-boot");
        fs::write(&receipts, [0; 36]).expect("receipts");
        let mut watch = Watch::new().expect("inotify");
        assert!(watch.cover(data.path(), &HashSet::new()));
        assert_eq!(watch.wait(Duration::ZERO), None);
        let some = |dirs: &[&PathBuf]| {
            Some(Changed::Some(
                dirs.iter().map(|dir| (*dir).clone()).collect(),
            ))
        };

        segment(&observed, 1, "first");
        assert_eq!(watch.wait(Duration::from_secs(5)), some(&[&observed]));
        assert_eq!(watch.wait(Duration::ZERO), None);

        // A recording that appears while waiting is named by its uid's directory.
        let owned = uid.join(Id::now().to_string());
        fs::create_dir(&owned).expect("owned recording");
        assert_eq!(watch.wait(Duration::from_secs(5)), some(&[&owned]));
        assert!(watch.add(&owned, Kind::Recording));
        segment(&owned, 2, "second");
        assert_eq!(watch.wait(Duration::from_secs(5)), some(&[&owned]));

        // Process facts name no recording, and a new uid changes the store's shape.
        fs::write(boot.join("facts.seg"), b"fact").expect("host segment");
        assert_eq!(watch.wait(Duration::from_secs(5)), some(&[]));
        fs::create_dir(data.path().join("owned").join("1001")).expect("another uid");
        assert_eq!(watch.wait(Duration::from_secs(5)), Some(Changed::All));

        // The daemon's journal in the store root is rewritten every second.
        fs::OpenOptions::new()
            .write(true)
            .open(&receipts)
            .expect("open receipts")
            .set_len(36)
            .expect("checkpoint");
        assert_eq!(
            watch.wait(Duration::ZERO),
            None,
            "a receipt checkpoint is not growth"
        );

        // A pass told of one recording indexes it alone, and does not wake the next.
        let db = data.path().join("index").join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut host = ingest::HostReader::default();
        let mut open = HashMap::new();
        let only = HashSet::from([observed.clone()]);
        let head = idx.command_head().expect("journal head");
        super::pass(
            data.path(),
            &db,
            &mut idx,
            &mut open,
            &mut Visited::default(),
            &mut host,
            Visit::Only(&only, None),
        )
        .expect("pass");
        // Output alone moves no command, so the daemon's watchers are not woken.
        assert_eq!(idx.command_head().expect("journal head"), head);
        assert!(hits(&idx, "first") > 0);
        assert_eq!(hits(&idx, "quiet"), 0);
        let now = Instant::now();
        let cutoff = now - IDLE;
        let owed = db.with_extension("scrub-owed");
        open.get_mut(&observed).expect("observed session").seen = cutoff + Duration::from_nanos(1);
        finish_pass(&mut open, &mut idx, &owed, now).expect("before idle limit");
        assert!(open.contains_key(&observed));
        open.get_mut(&observed).expect("observed session").seen = cutoff;
        finish_pass(&mut open, &mut idx, &owed, now).expect("at idle limit");
        assert!(!open.contains_key(&observed));
        assert_eq!(
            watch.wait(Duration::ZERO),
            None,
            "a pass must not bring on the next"
        );
    }

    #[test]
    fn the_daemons_two_askings_reach_a_waiting_indexer() {
        // As `ttx index recheck` has ttxd do them (`recheck_one`, `recheck_all`).
        let data = tempfile::tempdir().expect("tempdir");
        let run = data.path().join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&run).expect("run");
        let mut watch = Watch::new().expect("inotify");
        assert!(watch.cover(data.path(), &HashSet::new()));
        assert_eq!(watch.wait(Duration::ZERO), None);
        // One recording: its directory's stamp moved, and nothing in it touched.
        fs::File::open(&run)
            .and_then(|dir| dir.set_modified(std::time::SystemTime::now()))
            .expect("stamp");
        assert_eq!(
            watch.wait(Duration::from_secs(5)),
            Some(Changed::Some(HashSet::from([run.clone()])))
        );
        // A closed run has no watch of its own, and its parent names it all the same.
        fs::write(run.join(RUN_CLOSED), b"").expect("closed");
        assert!(watch.cover(data.path(), &HashSet::new()));
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::from([run.clone()])))
        );
        fs::File::open(&run)
            .and_then(|dir| dir.set_modified(std::time::SystemTime::now()))
            .expect("stamp");
        assert_eq!(
            watch.wait(Duration::from_secs(5)),
            Some(Changed::Some(HashSet::from([run.clone()])))
        );
        // Every recording: a file made in the store's own directory, and taken away.
        let asked = data.path().join("recheck");
        fs::write(&asked, b"").expect("made");
        fs::remove_file(&asked).expect("taken");
        assert_eq!(watch.wait(Duration::from_secs(5)), Some(Changed::All));
    }

    #[test]
    fn watching_falls_back_when_any_directory_cannot_be_watched() {
        let data = tempfile::tempdir().expect("tempdir");
        let mut watch = Watch::new().expect("inotify");
        assert!(watch.add(&data.path().join("not-created"), Kind::Recording));
        std::os::unix::fs::symlink("host", data.path().join("host")).expect("unwatchable host");
        assert!(!watch.cover(data.path(), &HashSet::new()));
    }

    #[test]
    fn each_ledger_append_wakes_the_follower_without_a_recording_event() {
        use ttx_log::removals::{self, Follower, Removal};

        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let owner = data.join("runs/1000");
        let terminals = data.join("terminals");
        for parent in [&owner, &terminals] {
            fs::create_dir_all(parent).unwrap();
        }
        let mut follower = Follower::default();
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(data, &HashSet::new()));
        for parent in [&owner, &terminals] {
            for _ in 0..2 {
                let id = Id::now().to_string();
                let removal = Removal::recording(&id, 7, 9);
                removals::append(parent, &[removal], true).unwrap();
                assert_eq!(
                    watch.wait(Duration::ZERO),
                    Some(Changed::Some(HashSet::new()))
                );
                assert_eq!(
                    removed(data, &mut follower),
                    HashSet::from([parent.join(id)])
                );
                assert_eq!(watch.wait(Duration::ZERO), None);
            }
        }
    }

    #[test]
    fn deleting_a_watched_recording_requests_a_full_pass() {
        let data = tempfile::tempdir().expect("tempdir");
        let recording = data.path().join("recording");
        fs::create_dir(&recording).expect("recording");
        let mut watch = Watch::new().expect("inotify");
        assert!(watch.add(data.path(), Kind::Parent));
        fs::remove_dir(&recording).expect("remove recording");
        assert_eq!(watch.wait(Duration::from_secs(1)), Some(Changed::All));

        fs::create_dir(&recording).expect("recreate recording");
        assert_eq!(
            watch.wait(Duration::from_secs(1)),
            Some(Changed::Some(HashSet::from([recording.clone()])))
        );
        drop(watch);
        let mut watch = Watch::new().expect("recording watch");
        assert!(watch.add(&recording, Kind::Recording));
        fs::remove_dir(&recording).expect("remove recording");
        assert_eq!(watch.wait(Duration::from_secs(1)), Some(Changed::All));
        assert!(watch.watched.is_empty());

        // A deleted recording's directory going asks for no full pass: its ledger line
        // is what the next pass reads.
        let gone = data.path().join("gone");
        fs::create_dir(&gone).expect("recording");
        let line = ttx_log::removals::Removal::recording("gone", 7, 9);
        ttx_log::removals::append(data.path(), &[line], true).expect("ledger");
        let mut watch = Watch::new().expect("inotify");
        assert!(watch.add(data.path(), Kind::Parent) && watch.add(&gone, Kind::Recording));
        fs::remove_dir(&gone).expect("remove recording");
        assert_eq!(
            watch.wait(Duration::from_secs(1)),
            Some(Changed::Some(HashSet::new()))
        );
    }

    #[test]
    fn a_scrub_is_owed_once_per_removal_and_not_at_a_runs_other_changes() {
        let was = "rules 1, output [\"5-0.out:9\"], removed [5], a.seg:10";
        assert!(newly_removed(None, ", removed [5]"));
        assert!(
            !newly_removed(Some(was), ", removed [5]"),
            "a later command"
        );
        assert!(
            newly_removed(Some(was), ", removed [5, 7]"),
            "another removal"
        );
        assert!(!newly_removed(Some(was), ""), "nothing removed");
    }

    #[test]
    fn an_empty_store_prunes_idle_sessions_and_finishes_an_owed_scrub() {
        let data = tempfile::tempdir().expect("tempdir");
        let recording = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&recording).expect("recording");
        segment(&recording, 1, "retired");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("initial pass");
        open.get_mut(&recording).expect("cached recording").seen =
            Instant::now() - IDLE - Duration::from_secs(1);
        fs::rename(&recording, data.path().join("retired")).expect("retire raw directory");

        let owed = db.with_extension("scrub-owed");
        fs::write(&owed, b"").expect("owe a scrub");
        pass(data.path(), &db, &mut idx, &mut open).expect("empty pass");
        assert!(!owed.exists());
        assert!(open.is_empty());

        assert!(
            idx.forget("retired")
                .expect("record a SQLite scrub obligation")
        );
        pass(data.path(), &db, &mut idx, &mut open).expect("empty pass with SQLite debt");
        assert!(!idx.scrub_pending().expect("empty pass completed the scrub"));
    }

    #[test]
    fn a_legacy_scrub_marker_removal_error_is_returned() {
        let data = tempfile::tempdir().expect("tempdir");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let owed = db.with_extension("scrub-owed");
        fs::create_dir(&owed).expect("directory in place of the marker");

        let error = scrub_if_owed(&mut idx, &owed).expect_err("cannot unlink a directory");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(libc::EISDIR),
        );
        assert!(owed.is_dir());
    }

    /// A terminal and the boot log that binds it, ready for later host events.
    fn observed(data: &Path) -> (PathBuf, ttx_log::Writer, v1::TtyRef) {
        let id = Id::from_u128(100);
        let dir = data.join("terminals").join(id.to_string());
        let boot = data.join("host/boot");
        fs::create_dir_all(&dir).expect("recording");
        fs::create_dir_all(&boot).expect("boot directory");
        let segment = Id::from_u128(101);
        let mut host = ttx_log::Writer::create(&boot.join(format!("{segment}.seg")), segment)
            .expect("host segment");
        let tty = v1::TtyRef {
            tty_ptr: 17,
            index: 3,
        };
        host.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Terminal(v1::Terminal {
                id: id.to_bytes().to_vec(),
                boot_id: "boot".into(),
                tty: Some(tty),
                ..Default::default()
            })),
            ..Default::default()
        }))
        .expect("bind");
        host.sync().expect("publish binding");
        (dir, host, tty)
    }

    /// Visit just the recordings the new host events name.
    fn host_pass(
        data: &Path,
        idx: &mut Index,
        open: &mut HashMap<PathBuf, Open>,
        reader: &mut ingest::HostReader,
    ) {
        assert!(
            super::pass(
                data,
                &data.join("index.sqlite"),
                idx,
                open,
                &mut Visited::default(),
                reader,
                Visit::Only(&HashSet::new(), None),
            )
            .expect("host-directed pass")
        );
    }

    /// Frames of a terminal and facts of its host, each `(time, body)`, appended as given.
    fn append(writer: &mut ttx_log::Writer, frames: impl IntoIterator<Item = (u64, Body)>) {
        for (at, body) in frames {
            writer
                .append(&ttx_frame::encode(&v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: at,
                        unix_ns: at,
                    }),
                    body: Some(body),
                }))
                .expect("append");
        }
        writer.sync().expect("sync");
    }

    /// A command's start, end and exit.
    type Ran = (u64, Option<u64>, Option<i32>);

    /// The commands of an observed terminal whose host facts come after the frames they
    /// precede by `behind`, then those of an index made afresh. With `waited`, the terminal
    /// is rendered again while it is open.
    fn commands_with_late_facts(behind: u64, waited: bool) -> [Vec<Ran>; 2] {
        const MS: u64 = 1_000_000;
        let data = tempfile::tempdir().expect("store");
        let (dir, mut host, tty) = observed(data.path());
        let id = Id::from_u128(102);
        let mut raw = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).expect("segment");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let (mut open, mut reader) = (HashMap::new(), ingest::HostReader::default());
        let only = HashSet::from([dir.clone()]);
        let mut visit = |idx: &mut Index, open: &mut HashMap<PathBuf, Open>| {
            let visit = Visit::Only(&only, None);
            super::pass(
                data.path(),
                &db,
                idx,
                open,
                &mut Visited::default(),
                &mut reader,
                visit,
            )
            .expect("pass");
        };

        let process = |pid| v1::Process {
            tgid: pid,
            pgid: pid,
            sid: 5,
            ..Default::default()
        };
        let exec = |pid| {
            Body::Exec(v1::Exec {
                process: Some(process(pid)),
                ctty: Some(tty),
                ..Default::default()
            })
        };
        let foreground = |pgrp| {
            Body::Handoff(v1::Handoff {
                tty: Some(tty),
                target_pgrp: pgrp,
                ..Default::default()
            })
        };
        let shows = |text: &str| {
            Body::Output(v1::Output {
                data: text.as_bytes().to_vec(),
                ..Default::default()
            })
        };
        let enter = Body::Input(v1::Input {
            enters: 1,
            ..Default::default()
        });
        let start = 100_000 * MS;
        append(&mut raw, [(start + MS, shows("$ "))]);
        visit(&mut idx, &mut open);
        for n in 0..4_u64 {
            let at = start + (n + 1) * 2 * behind;
            let pid = 100 + n as u32;
            append(
                &mut raw,
                [
                    (at, enter.clone()),
                    (at + 10 * MS, shows("work\r\ndone\r\n$ ")),
                    (at + behind, shows(" ")),
                ],
            );
            visit(&mut idx, &mut open);
            if n == 0 {
                append(&mut host, [(start, exec(5))]);
            }
            append(
                &mut host,
                [
                    (at + MS, exec(pid)),
                    (at + 2 * MS, foreground(pid as i32)),
                    (
                        at + 5 * MS,
                        Body::Exit(v1::Exit {
                            process: Some(process(pid)),
                            ctty: Some(tty),
                            exit_code: 256,
                        }),
                    ),
                    (at + 6 * MS, foreground(5)),
                ],
            );
            visit(&mut idx, &mut open);
        }

        // One that missed a fact is left to be visited again, whatever comes of it.
        let key = Id::from_u128(100).to_string();
        let pending = |idx: &Index| {
            let stamp = idx.ingested(&key).expect("stamp").expect("ingested");
            stamp.ends_with(PENDING)
        };
        let missed = behind > 10_000 * MS;
        assert_eq!(open[&dir].session.missed_fact(), missed);
        assert_eq!(pending(&idx), missed);
        if waited {
            open.get_mut(&dir).expect("open terminal").again = Instant::now();
            visit(&mut idx, &mut open);
            assert!(!open[&dir].session.missed_fact());
            assert!(!pending(&idx));
        }
        append(
            &mut host,
            [(
                start + 100 * behind,
                Body::Release(v1::Release { tty: Some(tty) }),
            )],
        );
        visit(&mut idx, &mut open);
        assert!(open.is_empty(), "it has ended");

        let db = data.path().join("afresh.sqlite");
        let mut afresh = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut afresh, &mut HashMap::new()).expect("replay");
        [&idx, &afresh].map(|idx| {
            let mut commands: Vec<_> = idx
                .commands_in(std::slice::from_ref(&key), 100)
                .expect("commands")
                .into_iter()
                .map(|c| (c.start_ns, c.end_ns, c.exit))
                .collect();
            commands.sort_unstable();
            commands
        })
    }

    #[test]
    fn facts_behind_the_frames_give_a_live_terminal_the_commands_of_a_replay() {
        const MS: u64 = 1_000_000;
        // Merged from memory; so late that the terminal is rendered again, at its end or before.
        for (behind, waited) in [(100 * MS, false), (30_000 * MS, false), (30_000 * MS, true)] {
            let [live, replay] = commands_with_late_facts(behind, waited);
            let each: Vec<_> = (1..=4)
                .map(|n| {
                    let at = 100_000 * MS + n * 2 * behind;
                    (at, Some(at + 6 * MS), Some(1))
                })
                .collect();
            assert_eq!(replay, each, "a replay, {behind} ns behind");
            assert_eq!(live, each, "live, {behind} ns behind, waited {waited}");
        }
    }

    #[test]
    fn an_ended_terminal_has_no_watch_until_it_is_bound_again() {
        let data = tempfile::tempdir().expect("store");
        let (dir, mut host, tty) = observed(data.path());
        segment(&dir, 2, "beforetheend");
        // Beside the store's root, as the indexer keeps it, and the store's text made
        // already: a directory made in the root is a change to the store's shape.
        let db = data.path().join("index").join("index.sqlite");
        for made in ["index", "text"] {
            fs::create_dir_all(data.path().join(made)).expect("mkdir");
        }
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        let mut watch = Watch::new().expect("inotify");
        let mut visit = |reader: &mut ingest::HostReader, idx: &mut Index, visit: Visit<'_>| {
            super::pass(
                data.path(),
                &db,
                idx,
                &mut open,
                &mut Visited::default(),
                reader,
                visit,
            )
            .expect("pass");
        };
        let none = HashSet::new();
        let only = HashSet::from([dir.clone()]);
        visit(&mut reader, &mut idx, Visit::Only(&none, Some(&mut watch)));
        assert!(watch.cover(data.path(), &reader.host.released));
        let held = watches(&watch);

        // Released, it gives its watch up at the next sweep. What was queued before is
        // still named, and the watch that went asks for no full pass.
        host.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Release(v1::Release { tty: Some(tty) })),
            ..Default::default()
        }))
        .expect("release");
        host.sync().expect("publish release");
        visit(&mut reader, &mut idx, Visit::Only(&none, Some(&mut watch)));
        segment(&dir, 3, "queuedword");
        assert!(watch.cover(data.path(), &reader.host.released));
        assert_eq!(watches(&watch), held - 1);
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(only.clone()))
        );

        // What is made in it now is no event, and is read by the sweep all the same.
        segment(&dir, 4, "unseenword");
        assert_eq!(watch.wait(Duration::ZERO), None);
        assert_eq!(hits(&idx, "unseenword"), 0);
        visit(&mut reader, &mut idx, Visit::All);
        assert_ne!(hits(&idx, "unseenword"), 0);

        // Bound again, as the daemon does before it writes to it once more: the pass that
        // reads the binding watches it before reading it.
        host.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Terminal(v1::Terminal {
                id: Id::from_u128(100).to_bytes().to_vec(),
                boot_id: "boot".into(),
                tty: Some(tty),
                ..Default::default()
            })),
            ..Default::default()
        }))
        .expect("bind again");
        host.sync().expect("publish binding");
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::new())),
            "the host's facts changed, and name no recording"
        );
        visit(&mut reader, &mut idx, Visit::Only(&none, Some(&mut watch)));
        assert_eq!(watches(&watch), held);
        segment(&dir, 5, "boundagainword");
        assert_eq!(watch.wait(Duration::ZERO), Some(Changed::Some(only)));
        assert!(watch.cover(data.path(), &reader.host.released));
        assert_eq!(watches(&watch), held, "and the next sweep keeps it");
    }

    #[test]
    fn an_early_visit_leaves_another_terminal_the_host_speaks_of_to_its_own_turn() {
        let data = tempfile::tempdir().expect("store");
        let (dir, _host, _) = observed(data.path());
        segment(&dir, 2, "growingword");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        let mut watch = Watch::new().expect("inotify");
        let mut visit = |idx: &mut Index, visit: Visit<'_>| {
            super::pass(
                data.path(),
                &db,
                idx,
                &mut open,
                &mut Visited::default(),
                &mut reader,
                visit,
            )
            .expect("pass");
        };

        // This pass reads the terminal's binding, which is said once.
        let quiet = HashSet::new();
        let mut waiting = HashMap::new();
        visit(&mut idx, Visit::Quiet(&quiet, &mut waiting, &mut watch));
        assert_eq!(hits(&idx, "growingword"), 0);
        assert!(waiting.contains_key(&dir), "it would not be visited again");

        visit(&mut idx, Visit::Only(&HashSet::from([dir]), None));
        assert_ne!(hits(&idx, "growingword"), 0);
    }

    #[test]
    fn a_terminal_bound_again_before_the_kernel_says_its_watch_went_keeps_the_new_one() {
        let data = tempfile::tempdir().expect("store");
        let (dir, mut host, tty) = observed(data.path());
        segment(&dir, 2, "beforetheend");
        let db = data.path().join("index").join("index.sqlite");
        for made in ["index", "text"] {
            fs::create_dir_all(data.path().join(made)).expect("mkdir");
        }
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        let mut watch = Watch::new().expect("inotify");
        let mut visit = |reader: &mut ingest::HostReader, watch: &mut Watch| {
            super::pass(
                data.path(),
                &db,
                &mut idx,
                &mut open,
                &mut Visited::default(),
                reader,
                Visit::Only(&HashSet::new(), Some(watch)),
            )
            .expect("pass");
        };
        let mut says = |body: Body| {
            host.append(&ttx_frame::encode(&v1::Frame {
                body: Some(body),
                ..Default::default()
            }))
            .expect("append");
            host.sync().expect("publish");
        };
        let release = || Body::Release(v1::Release { tty: Some(tty) });
        let bind = || {
            Body::Terminal(v1::Terminal {
                id: Id::from_u128(100).to_bytes().to_vec(),
                boot_id: "boot".into(),
                tty: Some(tty),
                ..Default::default()
            })
        };
        visit(&mut reader, &mut watch);
        assert!(watch.cover(data.path(), &reader.host.released));
        let held = watches(&watch);
        assert_eq!(watch.wait(Duration::ZERO), None);

        says(release());
        visit(&mut reader, &mut watch);
        assert!(watch.cover(data.path(), &reader.host.released));
        assert_eq!(watches(&watch), held - 1);
        says(bind());
        visit(&mut reader, &mut watch);
        assert_eq!(watches(&watch), held);
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::new())),
            "the old watch's going is no lost watch"
        );
        segment(&dir, 5, "boundagainword");
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::from([dir])))
        );

        // The new watch is the one known: ended again, it is the one given up.
        says(release());
        visit(&mut reader, &mut watch);
        assert!(watch.cover(data.path(), &reader.host.released));
        assert_eq!(watches(&watch), held - 1);
    }

    #[test]
    fn a_sweep_gives_up_no_more_watches_than_the_kernel_queues_word_of() {
        let data = tempfile::tempdir().expect("store");
        let terminals = data.path().join("terminals");
        let ended: HashSet<String> = (1..=GIVEN_UP_A_SWEEP as u128 + 2)
            .map(|id| Id::from_u128(id).to_string())
            .collect();
        for id in &ended {
            fs::create_dir_all(terminals.join(id)).expect("terminal");
        }
        let mut watch = Watch::new().expect("inotify");
        assert!(watch.cover(data.path(), &HashSet::new()));
        let held = watches(&watch);

        assert!(watch.cover(data.path(), &ended));
        assert_eq!(watches(&watch), held - GIVEN_UP_A_SWEEP);
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::new())),
            "the kernel's word of each is no lost watch"
        );
        assert!(watch.cover(data.path(), &ended));
        assert_eq!(watches(&watch), held - ended.len());

        // A sweep that finds them bound watches them again, whoever missed the binding.
        assert!(watch.cover(data.path(), &HashSet::new()));
        assert_eq!(watches(&watch), held);
    }

    #[test]
    fn release_alone_finalizes_an_observed_screen_past_an_earlier_watermark() {
        let data = tempfile::tempdir().expect("store");
        let (dir, mut host, tty) = observed(data.path());
        let first = Id::from_u128(1);
        let head = dir.join(format!("{first}.seg"));
        ttx_log::Writer::create(&head, first)
            .expect("header-only segment")
            .sync()
            .expect("publish header");
        let tail = segment(&dir, 2, "finalobservedword");
        let mut idx = ingest::open(&data.path().join("index.sqlite")).expect("index");
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        host_pass(data.path(), &mut idx, &mut open, &mut reader);
        let watermark = text_dir(data.path(), &dir).unwrap().join(RENDERED);
        assert_eq!(
            fs::read_to_string(&watermark).unwrap(),
            format!("{first}.seg")
        );

        host.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Release(v1::Release { tty: Some(tty) })),
            ..Default::default()
        }))
        .expect("release");
        host.sync().expect("publish release");
        host_pass(data.path(), &mut idx, &mut open, &mut reader);
        assert_eq!(
            fs::read_to_string(&watermark).unwrap(),
            tail.file_name().unwrap().to_string_lossy(),
            "release alone must make the last complete segment eligible for retention"
        );
        let before = idx.search("finalobservedword", 100).unwrap();
        assert!(!before.is_empty());

        // Older indexers could have the final source stamp and still
        // leave only the previous segment's watermark behind.
        fs::write(&watermark, format!("{first}.seg")).unwrap();
        let db = data.path().join("index.sqlite");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert_eq!(
            fs::read_to_string(&watermark).unwrap(),
            tail.file_name().unwrap().to_string_lossy()
        );
        for raw in [head, tail] {
            fs::write(ttx_log::tombstone::expired_marker(&raw), "retention").unwrap();
            fs::remove_file(raw).unwrap();
        }
        let db = data.path().join("rebuilt.sqlite");
        let mut rebuilt = ingest::open(&db).expect("new index");
        pass(data.path(), &db, &mut rebuilt, &mut HashMap::new()).expect("rebuild");
        assert_eq!(rebuilt.search("finalobservedword", 100).unwrap(), before);
    }

    #[test]
    fn a_released_tail_must_be_covered_even_after_earlier_raw_expired() {
        let data = tempfile::tempdir().unwrap();
        let (dir, mut host, tty) = observed(data.path());
        let old = Id::from_u128(1);
        fs::write(dir.join(format!("{old}.expired")), "retention").unwrap();
        let tail = segment(&dir, 2, "retainedtail");
        host.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Release(v1::Release { tty: Some(tty) })),
            ..Default::default()
        }))
        .unwrap();
        host.sync().unwrap();
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        let marker = text_dir(data.path(), &dir).unwrap().join(RENDERED);
        for stale in [format!("{old}.seg"), "zzzz".into()] {
            fs::write(&marker, stale).unwrap();
            pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
            assert_eq!(
                fs::read_to_string(&marker).unwrap(),
                tail.file_name().unwrap().to_string_lossy()
            );
        }
    }

    #[test]
    fn losing_the_only_binding_withdraws_a_live_tails_watermark() {
        let data = tempfile::tempdir().unwrap();
        let (dir, mut host, tty) = observed(data.path());
        segment(&dir, 1, "resumeword");
        host.append(&ttx_frame::encode(&v1::Frame {
            body: Some(Body::Release(v1::Release { tty: Some(tty) })),
            ..Default::default()
        }))
        .unwrap();
        host.sync().unwrap();
        drop(host);
        let mut idx = ingest::open(&data.path().join("index.sqlite")).unwrap();
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        host_pass(data.path(), &mut idx, &mut open, &mut reader);
        let marker = text_dir(data.path(), &dir).unwrap().join(RENDERED);
        assert!(marker.is_file());

        let segment = Id::from_u128(101);
        fs::remove_file(data.path().join(format!("host/boot/{segment}.seg"))).unwrap();
        host_pass(data.path(), &mut idx, &mut open, &mut reader);
        assert!(!marker.exists());
        assert!(open.contains_key(&dir));
        assert!(hits(&idx, "resumeword") > 0);
    }

    #[test]
    fn host_facts_include_their_terminal_in_a_scoped_pass() {
        let data = tempfile::tempdir().expect("tempdir");
        let id = Id::now();
        let missing_id = Id::now();
        let missing_key = missing_id.to_string();
        let recording = data.path().join("terminals").join(id.to_string());
        let missing = data.path().join("terminals").join(&missing_key);
        let boot = data.path().join("host/boot");
        fs::create_dir_all(&recording).expect("recording");
        fs::create_dir_all(&boot).expect("host boot");
        segment(&recording, 1, "hostnamedword");
        let id_segment = Id::from_u128(2);
        let mut log = ttx_log::Writer::create(&boot.join(format!("{id_segment}.seg")), id_segment)
            .expect("host segment");
        for terminal in [id, missing_id] {
            log.append(&ttx_frame::encode(&v1::Frame {
                body: Some(Body::Terminal(v1::Terminal {
                    id: terminal.to_bytes().to_vec(),
                    ..Default::default()
                })),
                ..Default::default()
            }))
            .expect("binding");
        }
        log.sync().expect("sync");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::from([(
            missing.clone(),
            Open {
                session: Session::keyed(&missing_key, &missing_key).expect("cached session"),
                again: Instant::now() + MISSED,
                log: TextLog::open(&text_dir(data.path(), &missing).unwrap(), &missing_key)
                    .expect("text log"),
                seen: Instant::now(),
                text_expired: 0,
                raw_expired: 0,
                indexed_prefix: None,
                rendered: None,
                writer: None,
                screens_from: None,
            },
        )]);
        super::pass(
            data.path(),
            &db,
            &mut idx,
            &mut open,
            &mut Visited::default(),
            &mut ingest::HostReader::default(),
            Visit::Only(&HashSet::new(), None),
        )
        .expect("host-directed pass");
        assert!(hits(&idx, "hostnamedword") > 0);
        assert!(
            open.contains_key(&missing),
            "missing directories are skipped"
        );
    }

    #[test]
    fn a_deletion_of_what_was_never_indexed_owes_only_the_log_and_a_bad_text_path_is_reported() {
        let data = tempfile::tempdir().expect("tempdir");
        let id = Id::now().to_string();
        let recording = data.path().join("terminals").join(&id);
        fs::create_dir_all(&recording).expect("recording");
        let text = text_dir(data.path(), &recording).unwrap();
        fs::create_dir_all(text.parent().unwrap()).expect("text parent");
        fs::write(&text, b"not a directory").expect("malformed text path");
        let db = data.path().join("index.sqlite");
        let owed = db.with_extension("scrub-owed");
        let mut idx = ingest::open(&db).expect("index");
        let record = |idx: &mut Index| {
            one(
                data.path(),
                &recording,
                &ingest::Host::default(),
                &ProxyPids::new(),
                &ingest::Assertions::default(),
                &owed,
                idx,
                &mut HashMap::new(),
                &mut Visited::default(),
            )
        };
        let error = record(&mut idx).expect_err("invalid text path");
        assert!(
            error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotADirectory)
        );
        fs::remove_file(text).expect("remove malformed text path");
        ttx_log::tombstone::bury(&recording, "deleted").expect("tombstone");
        record(&mut idx).expect("forget recording");
        // Nothing of it was ever committed: no page to scrub, and a log to empty.
        let log = log_owed(&owed);
        assert!(!owed.exists() && log.is_file());
        assert_eq!(
            idx.ingested(&id).unwrap().as_deref(),
            Some(ttx_index::DELETED)
        );
        assert!(!idx.scrub_pending().expect("none owed"));
        scrub_if_owed(&mut idx, &owed).expect("empty the log");
        let wal = fs::metadata(data.path().join("index.sqlite-wal")).expect("log");
        assert_eq!(wal.len(), 0, "the log is emptied, not only checkpointed");
        record(&mut idx).expect("revisit tombstone");
        assert!(!owed.exists() && !log.exists());
    }

    #[test]
    fn a_deleted_recording_the_index_held_or_an_expiry_ledger_names_owes_the_whole_scrub() {
        let data = tempfile::tempdir().expect("tempdir");
        let db = data.path().join("index.sqlite");
        let owed = db.with_extension("scrub-owed");
        let log = log_owed(&owed);
        let mut idx = ingest::open(&db).expect("index");
        let delete = |idx: &mut Index, recording: &Path| {
            ttx_log::tombstone::bury(recording, "deleted").expect("tombstone");
            one(
                data.path(),
                recording,
                &ingest::Host::default(),
                &ProxyPids::new(),
                &ingest::Assertions::default(),
                &owed,
                idx,
                &mut HashMap::new(),
                &mut Visited::default(),
            )
            .expect("forget recording");
            let notes = (owed.exists(), log.exists());
            scrub_if_owed(idx, &owed).expect("scrub");
            assert!(!owed.exists() && !log.exists(), "{}", recording.display());
            notes
        };
        let (whole, log_only) = ((true, false), (false, true));

        // Indexed, then deleted: its text is in the file's pages.
        let held = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&held).expect("recording");
        segment(&held, 1, "heldword");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert!(hits(&idx, "heldword") > 0);
        assert_eq!(delete(&mut idx, &held), whole, "held");
        assert_eq!(hits(&idx, "heldword"), 0);

        // Runs the index has no row of. One a ledger names expired whole (P94): it was
        // retired, and a page may still have it. One beside it that no line names.
        let runs = data.path().join("runs/1000");
        fs::create_dir_all(&runs).expect("runs");
        let run = |name: &Id| {
            let dir = runs.join(name.to_string());
            fs::create_dir_all(&dir).expect("run");
            dir
        };
        let (named, unnamed, unread) = (Id::now(), Id::now(), Id::now());
        ttx_log::expired::append(&runs, &[&named.to_string()], 9).expect("ledger");
        assert_eq!(delete(&mut idx, &run(&named)), whole, "named");
        assert_eq!(delete(&mut idx, &run(&unnamed)), log_only, "unnamed");

        // A ledger that cannot be read answers for nothing: the whole scrub. A link to
        // itself, which root cannot open either.
        let ledger = runs.join(ttx_log::expired::LEDGER);
        fs::remove_file(&ledger).expect("ledger");
        std::os::unix::fs::symlink(&ledger, &ledger).expect("loop");
        assert_eq!(delete(&mut idx, &run(&unread)), whole, "unread");
    }

    #[test]
    fn a_recording_deleted_with_no_directory_left_is_forgotten_by_its_ledger_line() {
        use ttx_log::removals::{self, Removal};

        let data = tempfile::tempdir().expect("tempdir");
        let id = Id::now().to_string();
        let terminals = data.path().join("terminals");
        let recording = terminals.join(&id);
        fs::create_dir_all(&recording).expect("recording");
        segment(&recording, 1, "ledgerword");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let mut host = ingest::HostReader::default();
        let mut scoped = |idx: &mut Index, open: &mut HashMap<PathBuf, Open>| {
            // A pass that was told of no directory: the ledger alone names what went.
            super::pass(
                data.path(),
                &db,
                idx,
                open,
                &mut Visited::default(),
                &mut host,
                Visit::Only(&HashSet::new(), None),
            )
        };
        pass(data.path(), &db, &mut idx, &mut open).expect("initial pass");
        assert!(hits(&idx, "ledgerword") > 0);
        removals::append(&terminals, &[Removal::recording(&id, 7, 9)], true).expect("ledger");
        fs::remove_dir_all(&recording).expect("no directory is kept");
        let marker = db.with_extension("scrub-owed");
        fs::create_dir(&marker).unwrap();
        assert!(scoped(&mut idx, &mut open).is_err());
        fs::remove_dir(&marker).unwrap();
        scoped(&mut idx, &mut open).expect("retry failed withdrawal");
        assert_eq!(hits(&idx, "ledgerword"), 0);
        assert_eq!(
            idx.ingested(&id).unwrap().as_deref(),
            Some(ttx_index::DELETED)
        );
        assert!(!text_dir(data.path(), &recording).unwrap().exists());
    }

    #[test]
    fn an_indexed_live_prefix_keeps_the_old_and_new_output() {
        let data = tempfile::tempdir().expect("tempdir");
        let recording = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&recording).expect("recording");
        segment(&recording, 1, "prefixword");
        segment(&recording, 2, "prefixword");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("initial pass");
        let prefix = open[&recording]
            .indexed_prefix
            .as_ref()
            .expect("live prefix");
        assert!(prefix.committed() > 0);
        let key = recording.file_name().unwrap().to_str().unwrap();
        let source = idx.ingested(key).unwrap();
        assert!(idx.prefix_is_current(prefix, source.as_deref()).unwrap());

        segment(&recording, 3, "appendedword");
        pass(data.path(), &db, &mut idx, &mut open).expect("append pass");
        assert!(hits(&idx, "prefixword") > 0);
        assert!(hits(&idx, "appendedword") > 0);
        let recording = &open[&recording];
        let prefix = recording.indexed_prefix.as_ref().expect("updated prefix");
        assert_eq!(prefix.committed(), recording.session.finals());
    }

    #[test]
    fn what_a_command_wrote_leaves_the_index_and_the_text_log_once_it_is_removed() {
        use ttx_log::piped::{Kind, Record};
        use ttx_log::removals::{self, Removal};
        let data = tempfile::tempdir().expect("tempdir");
        let name = Id::now().to_string();
        let dir = data.path().join("runs/1000").join(&name);
        fs::create_dir_all(&dir).expect("run");
        let segment = Id::from_u128(7);
        let mut w =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("seg");
        const S: u64 = 1_000_000_000;
        let mut starts = HashMap::new();
        for (tgid, cid) in [(10, 1), (20, 2)] {
            starts.insert(cid, w.position());
            let args = v1::Args {
                pid: tgid,
                tgid,
                cid,
                argv: vec![format!("tool{cid}")],
                stdio: vec![v1::Stdio {
                    fd: 1,
                    kind: v1::stdio::Kind::Pipe.into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            w.append(&ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: S,
                    unix_ns: S + u64::from(tgid),
                }),
                body: Some(Body::Args(args)),
            }))
            .expect("append");
            let records: Vec<u8> = [
                Record {
                    ts_unix_ns: 2 * S,
                    offset: 0,
                    kind: Kind::Data,
                    data: format!("output{cid}word\n").into_bytes(),
                },
                Record {
                    ts_unix_ns: 3 * S,
                    offset: 12,
                    kind: Kind::End,
                    data: Vec::new(),
                },
            ]
            .iter()
            .flat_map(Record::encode)
            .collect();
            fs::write(ttx_log::piped::path(&dir, cid, 0), records).expect("output");
        }
        w.sync().expect("sync");
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        // The run is still open: what the indexer holds of it lasts from pass to pass.
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("pass");
        assert_eq!(
            (hits(&idx, "output1word"), hits(&idx, "output2word")),
            (1, 1)
        );
        assert!(small_run(data.path(), &dir).unwrap());

        // The ledger's line alone, as a crash after it would leave things: the file and
        // the logged text still there, and neither is indexed.
        let removal = Removal::output(&name, 1, (segment.to_bytes(), starts[&1]), 1000, 9);
        removals::append(dir.parent().expect("parent"), &[removal], true).expect("ledger");

        // Replay must defer this run until the renderer is invalidated.
        assert!(!small_run(data.path(), &dir).unwrap());

        // A failed rebuild must not keep a removed command's output searchable.
        let text = text_dir(data.path(), &dir).expect("text");
        let damaged = text.join("damaged.seg");
        let saved = data.path().join("saved");
        fs::rename(&text, &saved).expect("save text");
        fs::write(&text, b"not a directory").expect("obstruct traversal");
        let mut reader = ingest::HostReader::default();
        super::pass(
            data.path(),
            &db,
            &mut idx,
            &mut open,
            &mut Visited::default(),
            &mut reader,
            Visit::Only(&HashSet::new(), None),
        )
        .expect("failed traversal isolated");
        assert!(
            super::removed(data.path(), &mut reader.removals).is_empty(),
            "successfully withdrawn output was scheduled again"
        );
        assert_eq!(hits(&idx, "output1word"), 0);
        fs::remove_file(&text).expect("unblock");
        fs::rename(saved, &text).expect("restore");
        fs::write(&damaged, b"bad header").expect("damage");
        let mut retry = |idx: &mut Index, open: &mut HashMap<PathBuf, Open>| {
            super::pass(
                data.path(),
                &db,
                idx,
                open,
                &mut Visited::default(),
                &mut reader,
                Visit::Only(&HashSet::new(), None),
            )
        };
        retry(&mut idx, &mut open).expect("failed run isolated");
        assert_eq!(hits(&idx, "output1word"), 0);
        fs::remove_file(damaged).expect("repair");
        retry(&mut idx, &mut open).expect("retry just the damaged run");
        let found = |idx: &Index| (hits(idx, "output1word"), hits(idx, "output2word"));
        assert_eq!(found(&idx), (0, 1));
        // Then as the daemon finishes it: the run's text, then the file.
        fs::remove_dir_all(&text).expect("text");
        fs::remove_file(ttx_log::piped::path(&dir, 1, 0)).expect("file");
        pass(data.path(), &db, &mut idx, &mut open).expect("pass");
        assert_eq!(found(&idx), (0, 1));
        let commands = idx.commands(10).expect("commands");
        assert_eq!(commands.len(), 2, "the commands themselves stay");
        let logged: Vec<u8> = fs::read_dir(&text)
            .expect("text log, made again")
            .flatten()
            .flat_map(|e| fs::read(e.path()).unwrap_or_default())
            .collect();
        let holds = |word: &[u8]| logged.windows(word.len()).any(|w| w == word);
        assert!(holds(b"output2word") && !holds(b"output1word"));
    }

    #[test]
    fn commands_and_output_roots_rules_keep_out_are_neither_indexed_nor_logged() {
        use ttx_log::piped::{Kind, Record};
        use ttx_log::unsearchable;
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data.path().join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("run");
        let host = data.path().join("host");
        fs::create_dir_all(&host).unwrap();
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(data.path(), &HashSet::new()));

        // Drive one replay callback while a real inotify change is queued.
        let id = Id::now();
        let mut events = ttx_log::Writer::create(&host.join(format!("{id}.seg")), id).unwrap();
        let event = ttx_frame::encode(&v1::Frame {
            body: Some(Body::Exec(v1::Exec::default())),
            ..Default::default()
        });
        for _ in 0..16_384 {
            events.append(&event).unwrap();
        }
        events.sync().unwrap();
        let segment = Id::from_u128(7);
        let mut w =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("seg");
        const S: u64 = 1_000_000_000;
        let args = |tgid: u32, cid: u64, argv: &str, not_searchable: bool| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: S,
                    unix_ns: S + u64::from(tgid),
                }),
                body: Some(Body::Args(v1::Args {
                    pid: tgid,
                    tgid,
                    cid,
                    argv: argv.split(' ').map(str::to_owned).collect(),
                    stdio: vec![v1::Stdio {
                        fd: 1,
                        kind: v1::stdio::Kind::Pipe.into(),
                        ..Default::default()
                    }],
                    not_searchable,
                    ..Default::default()
                })),
            })
        };
        let mut at = HashMap::new();
        for (tgid, cid, argv, hidden) in [
            (10, 1, "ls shownword", false),
            // Held at its own exec.
            (20, 2, "vault heldword", true),
            // `sh -c '...; exec vault'`: the command from its start.
            (30, 3, "sh -c execword", false),
            (30, 3, "vault execword", true),
            // Marked by the daemon's note alone (its marking frame since gone).
            (40, 4, "aws noteword", false),
        ] {
            at.entry(cid).or_insert(w.position());
            w.append(&args(tgid, cid, argv, hidden)).expect("append");
        }
        w.sync().expect("sync");
        unsearchable::command(&dir, 4, (segment, at[&4])).expect("note");
        for cid in [1, 2, 3, 4] {
            let records: Vec<u8> = [
                Record {
                    ts_unix_ns: 2 * S,
                    offset: 0,
                    kind: Kind::Data,
                    data: format!("output{cid}word\n").into_bytes(),
                },
                Record {
                    ts_unix_ns: 3 * S,
                    offset: 12,
                    kind: Kind::End,
                    data: Vec::new(),
                },
            ]
            .iter()
            .flat_map(Record::encode)
            .collect();
            fs::write(ttx_log::piped::path(&dir, cid, 0), records).expect("output");
        }
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        let mut head = Some(idx.command_head().unwrap());
        let previous = head.clone();
        super::pass(
            data.path(),
            &db,
            &mut idx,
            &mut HashMap::new(),
            &mut Visited::default(),
            &mut ingest::HostReader::default(),
            Visit::Watched(&mut watch, &mut head),
        )
        .unwrap();
        assert_ne!(
            head, previous,
            "live subscribers were left waiting for the end of the sweep"
        );
        assert_eq!(
            fs::read_to_string(db.with_file_name("commands-head")).unwrap(),
            idx.command_head().unwrap()
        );
        let texts: Vec<_> = idx
            .commands(10)
            .expect("commands")
            .into_iter()
            .filter_map(|c| c.text)
            .collect();
        assert_eq!(texts, ["ls shownword"]);
        assert_eq!(hits(&idx, "output1word"), 1);
        for word in [
            "heldword",
            "execword",
            "noteword",
            "output2word",
            "output3word",
            "output4word",
        ] {
            assert_eq!(hits(&idx, word), 0, "{word}");
        }
        // Nor logged: an index rebuilt from the text log alone has none of them either.
        fs::write(dir.join(RUN_CLOSED), b"").expect("sealed");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let logged = fs::read_dir(text_dir(data.path(), &dir).expect("text"))
            .expect("text log")
            .flatten()
            .map(|e| fs::read(e.path()).unwrap_or_default())
            .collect::<Vec<_>>()
            .concat();
        let logged = String::from_utf8_lossy(&logged);
        assert!(
            logged.contains("output1word"),
            "the log has the shown command"
        );
        for word in [
            "heldword",
            "execword",
            "noteword",
            "output2word",
            "output3word",
            "output4word",
        ] {
            assert!(!logged.contains(word), "{word} logged");
        }
    }

    #[test]
    fn what_a_terminal_shows_while_a_held_program_runs_is_not_indexed() {
        use ttx_log::unsearchable;
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("recording");
        let id = Id::from_u128(9);
        let mut w = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).expect("seg");
        let marker = |at: u64, kind: &str| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: at,
                    unix_ns: at,
                }),
                body: Some(Body::Marker(v1::Marker {
                    kind: kind.into(),
                    reason: "7".into(),
                    ..Default::default()
                })),
            })
        };
        let lines = |word: &str| -> String { (0..40).map(|i| format!("{word}-{i}\r\n")).collect() };
        // A line typed at the program's prompt and entered: a submission, inside the span.
        let enter = |at: u64| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: at,
                    unix_ns: at,
                }),
                body: Some(Body::Input(v1::Input {
                    len: 1,
                    enters: 1,
                    ..Default::default()
                })),
            })
        };
        for frame in [
            output(1, lines("beforeword").as_bytes()),
            output(1, b"visiblebeforehold\r\n$ echo shownquery"),
            enter(1),
            output(1, b"\r\n"),
            marker(2, unsearchable::MARK_OPEN),
            output(3, lines("secretword").as_bytes()),
            output(3, b"db=> select secretquery"),
            enter(3),
            // Left on the screen as the program ends: not cut later either.
            output(4, b"lastsecretword\r\n"),
            marker(5, unsearchable::MARK_CLOSE),
            output(6, lines("afterword").as_bytes()),
        ] {
            w.append(&frame).expect("append");
        }
        w.sync().expect("sync");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        preview(data.path(), &dir, &ProxyPids::new(), &mut idx).unwrap();
        assert!(hits(&idx, "afterword") > 0);
        assert_eq!(hits(&idx, "secretword"), 0);
        assert_eq!(hits(&idx, "lastsecretword"), 0);
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert!(hits(&idx, "beforeword") > 0);
        assert!(hits(&idx, "visiblebeforehold") > 0);
        assert!(hits(&idx, "afterword") > 0);
        assert_eq!(hits(&idx, "secretword"), 0);
        assert_eq!(hits(&idx, "lastsecretword"), 0);
        let submitted: Vec<_> = idx
            .submissions(10)
            .expect("submissions")
            .into_iter()
            .map(|s| format!("{s:?}"))
            .collect();
        assert!(
            submitted.iter().all(|s| !s.contains("secretquery")),
            "{submitted:?}"
        );
        assert!(
            submitted.iter().any(|s| s.contains("shownquery")),
            "a line entered outside the span is a submission: {submitted:?}"
        );
    }

    #[test]
    fn a_span_whose_opening_has_expired_hides_from_the_first_frame_left() {
        use ttx_log::unsearchable;
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("recording");
        // Opened in a segment retention has taken: only the daemon's note says so.
        unsearchable::span(&dir, true, 7, (Id::from_u128(8), 40), 1).expect("note");
        let id = Id::from_u128(9);
        let mut w = ttx_log::Writer::create(&dir.join(format!("{id}.seg")), id).expect("seg");
        let close = ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: 5,
                unix_ns: 5,
            }),
            body: Some(Body::Marker(v1::Marker {
                kind: unsearchable::MARK_CLOSE.into(),
                reason: "7".into(),
                ..Default::default()
            })),
        });
        let lines = |word: &str| -> String { (0..40).map(|i| format!("{word}-{i}\r\n")).collect() };
        for frame in [
            output(3, lines("secretword").as_bytes()),
            close,
            output(6, lines("afterword").as_bytes()),
        ] {
            w.append(&frame).expect("append");
        }
        w.sync().expect("sync");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert!(hits(&idx, "afterword") > 0);
        assert_eq!(hits(&idx, "secretword"), 0);
    }

    #[test]
    fn raw_segments_without_text_get_a_rendered_watermark() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("recording");
        for n in [1, 2] {
            let id = Id::from_u128(n);
            let seg = dir.join(format!("{id}.seg"));
            ttx_log::Writer::create(&seg, id)
                .expect("empty segment")
                .sync()
                .expect("sync");
        }
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let text = text_dir(data.path(), &dir).expect("text directory");
        assert_eq!(
            fs::read_to_string(text.join(RENDERED)).expect("watermark"),
            format!("{}.seg", Id::from_u128(1))
        );
    }

    #[test]
    fn a_runs_commands_are_indexed_overlap_and_survive_its_raw_and_the_index() {
        use ttx_frame::v1::{self, frame::Body};
        use ttx_log::piped::{Kind, Record};
        // Where every command here sent its output, as the index words it.
        const TO: &str = "stdout: file \"/work/out\" (appending) · stderr: same";
        let data = tempfile::tempdir().expect("tempdir");
        let run = Id::now();
        let dir = data.path().join("runs/1000").join(run.to_string());
        fs::create_dir_all(&dir).expect("run");
        let segment = Id::from_u128(7);
        let path = dir.join(format!("{segment}.seg"));
        let mut w = ttx_log::Writer::create(&path, segment).expect("segment");
        let frame = |unix_ns: u64, body: Body| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: unix_ns,
                    unix_ns,
                }),
                body: Some(body),
            })
        };
        let args = |tgid: u32, ppid: u32, argv: &[&str]| {
            Body::Args(v1::Args {
                pid: tgid,
                tgid,
                argv: argv.iter().map(|a| (*a).to_owned()).collect(),
                cwd: "/work".into(),
                leader: true,
                uid: 1000,
                ppid,
                stdio: vec![
                    v1::Stdio {
                        fd: 1,
                        kind: v1::stdio::Kind::File.into(),
                        path: "/work/out".into(),
                        append: true,
                        ..Default::default()
                    },
                    v1::Stdio {
                        fd: 2,
                        kind: v1::stdio::Kind::File.into(),
                        same_as_fd1: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            })
        };
        let exit = |tgid: u32, exit_code: i32| {
            Body::Exit(v1::Exit {
                process: Some(v1::Process {
                    pid: tgid,
                    tgid,
                    ..Default::default()
                }),
                ctty: None,
                exit_code,
            })
        };
        const S: u64 = 1_000_000_000;
        for payload in [
            frame(
                S,
                Body::Run(v1::Run {
                    uid: 1000,
                    launcher_pid: 5,
                    ..Default::default()
                }),
            ),
            // A shell and, while it runs, what it starts; then the shell execs once more.
            frame(2 * S, args(10, 5, &["bash", "-c", "cargo test && true"])),
            // What this one wrote to its output is kept beside the run.
            frame(3 * S, {
                let mut body = args(11, 10, &["cargo", "test"]);
                if let Body::Args(a) = &mut body {
                    a.cid = 77;
                }
                body
            }),
            frame(4 * S, args(10, 5, &["true"])),
            frame(5 * S, exit(11, 101 << 8)),
            frame(6 * S, exit(10, 0)),
            // Still running when the run was sealed.
            frame(7 * S, args(12, 5, &["sleep", "1000"])),
        ] {
            w.append(&payload).expect("append");
        }
        w.sync().expect("sync");
        let kept_file = ttx_log::piped::path(&dir, 77, 0);
        let kept = Record {
            ts_unix_ns: 4 * S,
            offset: 0,
            kind: Kind::Data,
            data: b"\x1b[31mtest result: FAILED\x1b[0m pipedword\n".to_vec(),
        };
        fs::write(&kept_file, kept.encode()).expect("unfinished output");
        let piped_hit = |idx: &Index| {
            idx.search("pipedword", 5)
                .expect("search")
                .into_iter()
                .map(|hit| (hit.seen.kind, hit.command, hit.snippet))
                .collect::<Vec<_>>()
        };
        // The same frames in a user's own spool are that user's say-so, and no command.
        let spool = data.path().join("owned/1000").join(Id::now().to_string());
        fs::create_dir_all(&spool).expect("spool");
        let mut forged = ttx_log::Writer::create(&spool.join(format!("{segment}.seg")), segment)
            .expect("segment");
        forged
            .append(&frame(2 * S, args(10, 5, &["never", "ran"])))
            .expect("append");
        forged.sync().expect("sync");
        let key = format!("runs/1000/{run}");
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let rows = |idx: &Index| {
            let mut rows: Vec<_> = idx
                .commands_in(std::slice::from_ref(&key), 10)
                .expect("commands")
                .into_iter()
                .map(|c| {
                    (
                        c.start_ns / S,
                        c.text,
                        c.exit,
                        c.end_ns.map(|ns| ns / S),
                        c.cwd,
                        c.method,
                        (c.pid, c.ppid, c.stdio.as_deref() == Some(TO)),
                    )
                })
                .collect();
            rows.sort();
            rows
        };
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let text = |t: &str| Some(t.to_owned());
        let want = vec![
            (
                2,
                text("bash -c 'cargo test && true'"),
                Some(0),
                Some(6),
                text("/work"),
                "kernel-argv".to_owned(),
                (Some(10), Some(5), true),
            ),
            (
                3,
                text("cargo test"),
                Some(101),
                Some(5),
                text("/work"),
                "kernel-argv".to_owned(),
                (Some(11), Some(10), true),
            ),
            (
                7,
                text("sleep 1000"),
                None,
                None,
                text("/work"),
                "kernel-argv".to_owned(),
                (Some(12), Some(5), true),
            ),
        ];
        assert_eq!(rows(&idx), want);
        assert!(piped_hit(&idx).is_empty());
        let end = Record {
            ts_unix_ns: 5 * S,
            offset: kept.data.len() as u64,
            kind: Kind::End,
            data: Vec::new(),
        };
        fs::OpenOptions::new()
            .append(true)
            .open(&kept_file)
            .expect("open output")
            .write_all(&end.encode())
            .expect("finish output");
        // Only the output file changed. The existing index must pick up its ending.
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let found = vec![(
            "piped".to_owned(),
            text("cargo test"),
            "test result: FAILED [pipedword]".to_owned(),
        )];
        assert_eq!(piped_hit(&idx), found);
        let wrote = |idx: &Index| {
            idx.commands_in(std::slice::from_ref(&key), 10)
                .expect("commands")
                .into_iter()
                .find(|c| c.text.as_deref() == Some("cargo test"))
                .and_then(|c| c.output_bytes)
        };
        assert_eq!(wrote(&idx), Some(kept.data.len() as u64));
        let logged_commands = || {
            let text = text_dir(data.path(), &dir).expect("text");
            let mut segs: Vec<_> = fs::read_dir(&text)
                .expect("text log")
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "seg"))
                .collect();
            segs.sort();
            segs.iter()
                .flat_map(|seg| ttx_log::Reader::open(seg).expect("text segment"))
                .filter_map(|payload| ttx_frame::decode(&payload.ok()?).ok())
                .filter(|frame| matches!(frame.body, Some(Body::Command(_))))
                .count()
        };
        fs::write(dir.join(RUN_CLOSED), b"").expect("sealed");
        fs::File::options()
            .write(true)
            .open(dir.join(RUN_CLOSED))
            .and_then(|marker| {
                marker.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(900))
            })
            .expect("the seal's time");
        // The seal ends the command that was still open, which is logged once.
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let before_expiry = logged_commands();
        let sealed = rows(&idx);
        assert!(
            sealed[..2] == want[..2] && sealed[2].2.is_none() && sealed[2].3 == Some(900),
            "what still ran is ended by the seal, its exit unknown: {sealed:?}"
        );
        // Its file expires while the run's raw stays, and the index is rebuilt: the logged
        // text still answers.
        let kept_bytes = fs::read(&kept_file).expect("kept");
        fs::write(ttx_log::tombstone::expired_marker(&kept_file), "retention").expect("mark");
        fs::remove_file(&kept_file).expect("expire output");
        drop(idx);
        fs::remove_dir_all(data.path().join("index")).expect("drop the index");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert_eq!(piped_hit(&idx), found, "past its file");
        assert_eq!(
            wrote(&idx),
            Some(kept.data.len() as u64),
            "how much it wrote, past its file"
        );
        assert_eq!(
            logged_commands(),
            before_expiry,
            "and logged again as no change"
        );
        fs::remove_file(ttx_log::tombstone::expired_marker(&kept_file)).expect("unmark");
        fs::write(&kept_file, kept_bytes).expect("restore");
        assert!(
            idx.commands(10)
                .expect("all")
                .iter()
                .all(|c| c.terminal == key)
        );
        // Sealed and logged: retention may take its raw, and a new index gets the same back.
        let logged = text_dir(data.path(), &dir).expect("text");
        assert_eq!(
            fs::read_to_string(logged.join(RENDERED)).expect("watermark"),
            format!("{segment}.seg")
        );
        fs::write(ttx_log::tombstone::expired_marker(&path), "retention").expect("expire");
        fs::remove_file(&path).expect("evict");
        fs::remove_file(ttx_log::piped::path(&dir, 77, 0)).expect("evict output");
        drop(idx);
        fs::remove_dir_all(data.path().join("index")).expect("drop the index");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("rebuild");
        assert_eq!(rows(&idx), sealed, "frozen from the text log");
        assert_eq!(piped_hit(&idx), found, "its output's text too");
        // Deleted, it is forgotten.
        ttx_log::tombstone::bury(&dir, "deleted\n").expect("bury");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("forget");
        assert!(rows(&idx).is_empty() && !logged.exists());
    }

    #[test]
    fn a_cold_replay_after_a_state_change_does_not_multiply_archived_hits() {
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join("owned/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        let segment = Id::now();
        let path = dir.join(format!("{segment}.seg"));
        let mut raw = ttx_log::Writer::create(&path, segment).unwrap();
        raw.append(&output(1, &b"sameword\r\n".repeat(256)))
            .unwrap();
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        for _ in 0..3 {
            raw.append(&ttx_frame::encode(&v1::Frame {
                body: Some(Body::State(v1::State::default())),
                ..Default::default()
            }))
            .unwrap();
            raw.sync().unwrap();
            pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        }
        drop(raw);
        fs::write(dir.join(PRIVATE_CLOSED), b"").unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        let before = idx.search("sameword", 100).unwrap();
        assert!(before.len() > 1);

        fs::write(ttx_log::tombstone::expired_marker(&path), "retention").unwrap();
        fs::remove_file(path).unwrap();
        let db = data.path().join("rebuilt.sqlite");
        let mut rebuilt = ingest::open(&db).unwrap();
        pass(data.path(), &db, &mut rebuilt, &mut HashMap::new()).unwrap();
        assert_eq!(rebuilt.search("sameword", 100).unwrap(), before);
    }

    #[test]
    fn search_survives_the_oldest_raw_expiring_and_the_index_being_rebuilt() {
        let data = tempfile::tempdir().expect("tempdir");
        let t = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&t).expect("mkdir");
        let old = segment(&t, 1_000, "oldword");
        let mid = segment(&t, 2_000, "midword");
        segment(&t, 3_000, "newword");
        let next = Id::from_u128(4_000);
        fs::File::create(t.join(format!("{next}.seg")))
            .expect("newest segment with buffered header");
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("pass");
        let (before_old, before_new) = (hits(&idx, "oldword"), hits(&idx, "newword"));
        assert!(before_old > 0 && before_new > 0);
        let rendered = fs::read_to_string(text_dir(data.path(), &t).expect("text").join(RENDERED))
            .expect("watermark");
        // Not the newest segment, where the chunk under way began.
        assert_eq!(rendered, mid.file_name().expect("name").to_string_lossy());
        let before_mid = hits(&idx, "midword");

        // Retention takes the oldest segment; the index is lost; a new
        // indexer starts.
        for seg in [&old, &mid] {
            fs::write(ttx_log::tombstone::expired_marker(seg), "retention").expect("expire");
            fs::remove_file(seg).expect("evict");
        }
        drop(idx);
        fs::remove_dir_all(data.path().join("index")).expect("drop the index");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("rebuild");
        assert_eq!(
            hits(&idx, "oldword"),
            before_old,
            "frozen from the text log"
        );
        assert_eq!(hits(&idx, "midword"), before_mid);
        assert!(hits(&idx, "newword") > 0, "derived again from raw");
    }

    /// `count` lines, each a word of its own.
    fn filler(word: &str, count: usize) -> String {
        (0..count).map(|n| format!("{word}{n}\r\n")).collect()
    }

    /// The segments 10 and 20 of a terminal 60 rows tall: a chunk was cut in the second, so
    /// the first may expire, while the line `stillshown` from it is still on the screen.
    fn tall(dir: &Path) -> PathBuf {
        let first = dir.join(format!("{}.seg", Id::from_u128(10)));
        let mut w = ttx_log::Writer::create(&first, Id::from_u128(10)).expect("segment");
        let size = ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: 10,
                unix_ns: 10,
            }),
            body: Some(Body::State(v1::State {
                cols: 80,
                rows: 60,
                ..Default::default()
            })),
        });
        w.append(&size).expect("size");
        let lines = filler("early", 40) + "stillshown\r\n";
        w.append(&output(11, lines.as_bytes())).expect("append");
        w.sync().expect("sync");
        raw(dir, 20, &[filler("later", 52).as_bytes()]);
        first
    }

    /// A segment of `dir` holding `frames`, each written at the segment's own time.
    fn raw(dir: &Path, at: u64, frames: &[&[u8]]) -> PathBuf {
        let id = Id::from_u128(u128::from(at));
        let path = dir.join(format!("{id}.seg"));
        let mut w = ttx_log::Writer::create(&path, id).expect("segment");
        for (n, bytes) in (0..).zip(frames) {
            w.append(&output(at + n, bytes)).expect("append");
        }
        w.sync().expect("sync");
        path
    }

    fn expire(segment: &Path) {
        fs::write(ttx_log::tombstone::expired_marker(segment), "retention").expect("expire");
        fs::remove_file(segment).expect("evict");
    }

    /// The kept screens in `text`, by segment.
    fn kept_screens(text: &Path) -> Vec<u128> {
        let mut out: Vec<u128> = fs::read_dir(text)
            .expect("text directory")
            .filter_map(|e| {
                let path = e.expect("entry").path();
                let id = path.file_stem()?.to_str()?.parse::<Id>().ok()?;
                (path.extension()? == "screen").then(|| u128::from_be_bytes(id.to_bytes()))
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// An open recording in a new store, and its text directory.
    struct Terminal {
        root: tempfile::TempDir,
        dir: PathBuf,
        text: PathBuf,
        db: PathBuf,
    }

    impl Terminal {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("store");
            let dir = root
                .path()
                .join("owned/1000")
                .join(Id::from_u128(1).to_string());
            fs::create_dir_all(&dir).expect("recording");
            let text = text_dir(root.path(), &dir).expect("text directory");
            let db = root.path().join("index.sqlite");
            Self {
                root,
                dir,
                text,
                db,
            }
        }

        /// One pass by an indexer just started, on the index there is.
        fn restarted(&self) -> Index {
            let mut idx = ingest::open(&self.db).expect("index");
            pass(self.root.path(), &self.db, &mut idx, &mut HashMap::new()).expect("pass");
            idx
        }

        /// The same on an empty index.
        fn rebuilt(&self) -> Index {
            let mut idx = ingest::open(&self.root.path().join("rebuilt.sqlite")).expect("index");
            pass(self.root.path(), &self.db, &mut idx, &mut HashMap::new()).expect("rebuild");
            idx
        }

        fn rendered(&self) -> String {
            fs::read_to_string(self.text.join(RENDERED)).expect("watermark")
        }
    }

    #[test]
    fn a_line_still_on_the_screen_outlives_its_raw_through_a_restart_and_a_rebuild() {
        let t = Terminal::new();
        let first = tall(&t.dir);
        // The next segment's header is not written yet.
        let next = t.dir.join(format!("{}.seg", Id::from_u128(30)));
        fs::File::create(&next).expect("next");
        assert_eq!(hits(&t.restarted(), "stillshown"), 1);
        assert_eq!(kept_screens(&t.text), [10, 20]);
        let mode = fs::metadata(ingest::screens::path(&t.text, Id::from_u128(10)))
            .expect("screen")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "only root reads what a terminal showed");
        assert_eq!(t.rendered(), first.file_name().unwrap().to_string_lossy());

        expire(&first);
        fs::remove_file(&next).expect("the empty segment");
        raw(&t.dir, 30, &[b"addedlater\r\n"]);
        for idx in [t.restarted(), t.rebuilt()] {
            assert_eq!(hits(&idx, "stillshown"), 1);
            assert_eq!(hits(&idx, "addedlater"), 1);
        }

        // Closed: what it showed is logged whole, and no screen is kept.
        fs::write(t.dir.join(PRIVATE_CLOSED), b"").expect("close");
        fs::remove_file(t.root.path().join("rebuilt.sqlite")).expect("drop the index");
        for idx in [t.restarted(), t.rebuilt()] {
            assert_eq!(hits(&idx, "stillshown"), 1);
            assert_eq!(hits(&idx, "addedlater"), 1);
        }
        assert!(kept_screens(&t.text).is_empty());
    }

    #[test]
    fn lines_are_counted_once_however_often_a_terminal_is_rendered_from_a_kept_screen() {
        let t = Terminal::new();
        let mut last = None;
        let word = |n: u64, line: u64| format!("word{n}x{line}");
        for n in 1..=5_u64 {
            // Not a whole number of chunks, so one is always under way at a boundary.
            let lines: String = (0..45).map(|l| word(n, l) + "\r\n").collect();
            let segment = raw(&t.dir, n * 10, &[lines.as_bytes()]);
            t.restarted();
            // Twice: a replay meets the frame the last chunk was cut in again.
            let idx = t.restarted();
            for (m, l) in (1..=n).flat_map(|m| (0..45).map(move |l| (m, l))) {
                assert_eq!(hits(&idx, &word(m, l)), 1, "{} after {n}", word(m, l));
            }
            if let Some(last) = last.replace(segment) {
                expire(&last);
            }
        }
        // Only the screens a later rendering can need stay.
        t.restarted();
        assert_eq!(kept_screens(&t.text), [40]);
    }

    #[test]
    fn a_terminal_rendered_before_screens_were_kept_gets_them_once() {
        let t = Terminal::new();
        tall(&t.dir);
        t.restarted();
        let path = ingest::screens::path(&t.text, Id::from_u128(10));
        fs::remove_file(&path).expect("as an earlier version left it");
        let idx = t.restarted();
        assert_eq!(hits(&idx, "stillshown"), 1);
        let kept = fs::metadata(&path).expect("kept now").ino();
        t.restarted();
        assert_eq!(fs::metadata(&path).expect("kept").ino(), kept);
        assert!(!t.text.join(COPY).exists());
    }

    #[test]
    fn a_terminal_closed_with_a_torn_tail_keeps_no_screen_past_its_raw() {
        let t = Terminal::new();
        let first = tall(&t.dir);
        let second = t.dir.join(format!("{}.seg", Id::from_u128(20)));
        let mut torn = fs::read(&second).expect("raw");
        torn.extend_from_slice(&[1, 0, 0]);
        fs::write(&second, torn).expect("tear");
        fs::write(t.dir.join(PRIVATE_CLOSED), b"").expect("close");
        t.restarted();
        assert_eq!(kept_screens(&t.text), [10]);
        expire(&first);
        t.restarted();
        assert_eq!(
            kept_screens(&t.text),
            [10],
            "its tail may yet be rendered again"
        );
        expire(&second);
        t.restarted();
        assert!(kept_screens(&t.text).is_empty());
    }

    #[test]
    fn a_damaged_screen_file_costs_only_its_own_lines() {
        let t = Terminal::new();
        let first = tall(&t.dir);
        t.restarted();
        expire(&first);
        assert_eq!(hits(&t.rebuilt(), "stillshown"), 1);
        for bytes in [b"".as_slice(), b"\xff\xff\xff"] {
            fs::write(ingest::screens::path(&t.text, Id::from_u128(10)), bytes).expect("damage");
            let _ = fs::remove_file(t.root.path().join("rebuilt.sqlite"));
            let idx = t.rebuilt();
            assert_eq!(hits(&idx, "stillshown"), 0);
            assert_eq!(hits(&idx, "later51"), 1);
        }
    }

    #[test]
    fn a_screen_kept_inside_a_hidden_span_holds_no_text() {
        use ttx_log::unsearchable;
        let t = Terminal::new();
        let mark = |at: u64, kind: &str| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: at,
                    unix_ns: at,
                }),
                body: Some(Body::Marker(v1::Marker {
                    kind: kind.into(),
                    reason: "7".into(),
                    ..Default::default()
                })),
            })
        };
        let write = |at: u64, frames: [Vec<u8>; 3]| {
            let id = Id::from_u128(u128::from(at));
            let path = t.dir.join(format!("{id}.seg"));
            let mut w = ttx_log::Writer::create(&path, id).expect("segment");
            for frame in frames {
                w.append(&frame).expect("append");
            }
            w.sync().expect("sync");
            path
        };
        let first = write(
            10,
            [
                output(10, b"visibleword\r\n"),
                mark(11, unsearchable::MARK_OPEN),
                output(12, b"secretword\r\n"),
            ],
        );
        unsearchable::span(&t.dir, true, 7, (Id::from_u128(10), 40), 11).expect("note");
        write(
            20,
            [
                output(20, b"stillsecret\r\n"),
                mark(21, unsearchable::MARK_CLOSE),
                output(22, b"afterword\r\n"),
            ],
        );
        t.restarted();
        let kept = fs::read(ingest::screens::path(&t.text, Id::from_u128(10))).expect("screen");
        assert!(kept.len() < 16, "a grid size and nothing else: {kept:?}");
        expire(&first);
        for idx in [t.restarted(), t.rebuilt()] {
            assert_eq!(hits(&idx, "visibleword"), 1);
            assert_eq!(hits(&idx, "afterword"), 1);
            assert_eq!(hits(&idx, "secretword"), 0);
            assert_eq!(hits(&idx, "stillsecret"), 0);
        }
    }

    #[test]
    fn a_closed_torn_tail_is_provisional_and_repair_with_the_old_stamp_restores_progress() {
        let data = tempfile::tempdir().unwrap();
        let key = format!("owned/1000/{}", Id::from_u128(1));
        let dir = data.path().join(&key);
        fs::create_dir_all(&dir).unwrap();
        let raw = segment(&dir, 1_000, "intact");
        let good = fs::read(&raw).unwrap();
        fs::write(dir.join(PRIVATE_CLOSED), b"").unwrap();
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        let marker = text_dir(data.path(), &dir).unwrap().join(RENDERED);
        let mut open = HashMap::new();
        let mut torn = good.clone();
        torn.extend_from_slice(&[1, 0, 0]);
        fs::write(&raw, torn).unwrap();
        pass(data.path(), &db, &mut idx, &mut open).unwrap();
        assert!(!marker.exists());
        assert!(idx.ingested(&key).unwrap().unwrap().ends_with(TORN));
        let logged = || {
            fs::read_dir(marker.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().metadata().unwrap().len())
                .sum::<u64>()
        };
        let once = logged();
        pass(data.path(), &db, &mut idx, &mut open).unwrap();
        assert_eq!(logged(), once);
        fs::write(&raw, &good).unwrap();
        pass(data.path(), &db, &mut idx, &mut open).unwrap();
        assert!(marker.exists());
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        bad.push(0);
        fs::write(&raw, bad).unwrap();
        pass(data.path(), &db, &mut idx, &mut open).unwrap();
        assert!(!marker.exists());
        fs::write(&raw, good).unwrap();
        pass(data.path(), &db, &mut idx, &mut open).unwrap();
        assert!(marker.exists());
        assert!(hits(&idx, "intact") > 0);
    }

    /// A stop, or a power cut that takes back the later commits, leaves the index with a
    /// closed terminal's first slice, whatever its watermark says: the rest is read again.
    #[test]
    fn a_closed_terminal_left_at_a_slice_is_read_to_its_end() {
        let data = tempfile::tempdir().unwrap();
        let key = format!("owned/1000/{}", Id::from_u128(1));
        let dir = data.path().join(&key);
        fs::create_dir_all(&dir).unwrap();
        segment(&dir, 1, "firstword");
        segment(&dir, 2, "lastword");
        fs::write(dir.join(PRIVATE_CLOSED), b"").unwrap();
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        let whole = idx.ingested(&key).unwrap().unwrap();
        assert!(text_dir(data.path(), &dir).unwrap().join(RENDERED).exists());

        let slice = Derived {
            chunks: vec![(
                ttx_index::Seen {
                    terminal: key.clone(),
                    first_unix_ns: 1,
                    last_unix_ns: 1,
                    kind: "committed".to_owned(),
                    from: None,
                    to: None,
                },
                "firstword-0".to_owned(),
            )],
            ..Derived::default()
        };
        idx.replace(&key, &format!("{whole}{PENDING}"), &slice)
            .unwrap();
        assert_eq!(hits(&idx, "lastword"), 0);

        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert!(hits(&idx, "lastword") > 0, "the later slices were not read");
        assert_eq!(idx.ingested(&key).unwrap().unwrap(), whole);
    }

    #[test]
    fn closing_an_unchanged_managed_recording_preserves_its_final_screen() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(1).to_string());
        fs::create_dir_all(&dir).expect("recording directory");
        let raw = segment(&dir, 1_000, "finalmanagedword");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("live pass");
        let watermark = text_dir(data.path(), &dir)
            .expect("text directory")
            .join(RENDERED);
        assert!(!watermark.exists());

        fs::write(dir.join(PRIVATE_CLOSED), b"").expect("close without changing raw");
        pass(data.path(), &db, &mut idx, &mut open).expect("closed pass");
        assert_eq!(
            fs::read_to_string(watermark).expect("final watermark"),
            raw.file_name().expect("segment name").to_string_lossy()
        );
        let before = idx.search("finalmanagedword", 100).expect("final hits");
        assert!(!before.is_empty());
        fs::write(ttx_log::tombstone::expired_marker(&raw), "retention").expect("expire");
        fs::remove_file(raw).expect("evict");

        let rebuilt_db = data.path().join("rebuilt.sqlite");
        let mut rebuilt = ingest::open(&rebuilt_db).expect("empty index");
        pass(data.path(), &rebuilt_db, &mut rebuilt, &mut HashMap::new()).expect("rebuild");
        assert_eq!(
            rebuilt
                .search("finalmanagedword", 100)
                .expect("rebuilt hits"),
            before
        );
    }

    #[test]
    fn a_recovered_alternate_screen_survives_expiry_and_rebuild() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(9).to_string());
        fs::create_dir_all(&dir).expect("recording directory");
        let (old_id, kept_id) = (Id::from_u128(1), Id::from_u128(2));
        let old = dir.join(format!("{old_id}.seg"));
        ttx_log::Writer::create(&old, old_id)
            .expect("first segment")
            .sync()
            .expect("sync");
        let kept = dir.join(format!("{kept_id}.seg"));
        let mut raw = ttx_log::Writer::create(&kept, kept_id).expect("kept segment");
        for (at, bytes) in [
            (2, b"\x1b[?1049h\x1b[Hupgradededitor\x1b[?104".as_slice()),
            (3, b"9l".as_slice()),
        ] {
            raw.append(&output(at, bytes)).expect("append");
        }
        raw.sync().expect("sync");
        fs::write(dir.join(PRIVATE_CLOSED), b"").expect("close recording");
        // The earlier renderer completed the archive without a snapshot.
        let archive = text_dir(data.path(), &dir).expect("text directory");
        fs::create_dir_all(&archive).expect("archive");
        fs::write(
            archive.join(RENDERED),
            kept.file_name().unwrap().as_encoded_bytes(),
        )
        .expect("old watermark");

        let db = data.path().join("upgraded.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("upgrade");
        assert_eq!(hits(&idx, "upgradededitor"), 1);

        fs::write(ttx_log::tombstone::expired_marker(&old), "retention").expect("expire");
        fs::remove_file(old).expect("evict");
        let db = data.path().join("rebuilt.sqlite");
        let mut idx = ingest::open(&db).expect("fresh index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("rebuild");
        assert_eq!(hits(&idx, "upgradededitor"), 1);
    }

    #[test]
    fn rebuilding_a_closed_managed_recording_with_partial_expiry_keeps_exact_hits() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(2).to_string());
        fs::create_dir_all(&dir).expect("recording directory");
        let old = segment(&dir, 1_000, "expiredmanagedword");
        segment(&dir, 2_000, "retainedmanagedword");
        fs::write(dir.join(PRIVATE_CLOSED), b"").expect("closed");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("closed pass");
        let words = ["expiredmanagedword", "retainedmanagedword"];
        let before = words.map(|word| idx.search(word, 100).expect("original hits"));
        assert!(before.iter().all(|hits| !hits.is_empty()));

        fs::write(ttx_log::tombstone::expired_marker(&old), "retention").expect("expire");
        fs::remove_file(old).expect("evict");
        let rebuilt_db = data.path().join("rebuilt.sqlite");
        let mut rebuilt = ingest::open(&rebuilt_db).expect("empty index");
        pass(data.path(), &rebuilt_db, &mut rebuilt, &mut HashMap::new()).expect("rebuild");
        for (word, hits) in words.into_iter().zip(before) {
            assert_eq!(
                rebuilt.search(word, 100).expect("rebuilt hits"),
                hits,
                "{word}"
            );
        }
    }

    #[test]
    fn interior_expiry_keeps_the_archived_command_and_both_replay_bounds() {
        let data = tempfile::tempdir().expect("store");
        let dir = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(1).to_string());
        fs::create_dir_all(&dir).expect("recording");
        for (id, bytes) in [
            (
                10u64,
                b"\x1b]133;C;cmdline_url=make%20broken\x07".as_slice(),
            ),
            (20, b"rotatedfailure\r\n"),
            (30, b"\x1b]133;D;2\x07"),
        ] {
            let segment = Id::from_u128(u128::from(id));
            let mut log = ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment)
                .expect("segment");
            log.append(&output(id, bytes)).expect("output");
            log.sync().expect("sync");
        }
        fs::write(dir.join(PRIVATE_CLOSED), b"").expect("closed");
        let db = data.path().join("first.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("index");
        let before = idx.search("rotatedfailure", 10).expect("original search");
        assert!(before.iter().any(|hit| {
            hit.command.as_deref() == Some("make broken")
                && hit
                    .seen
                    .from
                    .is_some_and(|(id, _)| Id::from_bytes(id) == Id::from_u128(10))
                && hit.replay_end == Some(Id::from_u128(30).to_bytes())
        }));

        let middle = dir.join(format!("{}.seg", Id::from_u128(20)));
        fs::write(middle.with_extension("expired"), "retention").expect("expiry marker");
        fs::remove_file(middle).expect("eviction");
        let db = data.path().join("rebuilt.sqlite");
        let mut rebuilt = ingest::open(&db).expect("empty index");
        pass(data.path(), &db, &mut rebuilt, &mut HashMap::new()).expect("rebuild");
        assert_eq!(
            rebuilt
                .search("rotatedfailure", 10)
                .expect("rebuilt search"),
            before
        );
    }

    #[test]
    fn a_command_whose_start_expired_while_it_ran_is_given_its_end() {
        let marks = |bytes: &[u8]| {
            Body::Output(v1::Output {
                data: bytes.to_vec(),
                ..Default::default()
            })
        };
        let data = tempfile::tempdir().expect("store");
        let id = Id::from_u128(1).to_string();
        let dir = data.path().join("owned/1000").join(&id);
        fs::create_dir_all(&dir).expect("recording");
        let segment = |id: u64, bodies: Vec<Body>| {
            let segment = Id::from_u128(u128::from(id));
            let path = dir.join(format!("{segment}.seg"));
            let mut log = ttx_log::Writer::create(&path, segment).expect("segment");
            append(&mut log, (id..).zip(bodies));
            path
        };
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let begun = marks(b"\x1b]133;C;cmdline_url=make%20slow\x07");
        let first = segment(100, vec![begun]);
        segment(200, vec![marks(b"working\r\n")]);
        pass(data.path(), &db, &mut idx, &mut open).expect("while it runs");

        fs::write(first.with_extension("expired"), "retention").expect("expiry marker");
        fs::remove_file(first).expect("eviction");
        pass(data.path(), &db, &mut idx, &mut open).expect("its start gone");

        let next = marks(b"\x1b]133;C;cmdline_url=make%20next\x07");
        segment(300, vec![marks(b"\x1b]133;D;7\x07"), next]);
        pass(data.path(), &db, &mut idx, &mut open).expect("once it ended");
        let ran = |idx: &Index| {
            let key = format!("owned/1000/{id}");
            let mut commands: Vec<_> = idx
                .commands_in(&[key], 10)
                .expect("commands")
                .into_iter()
                .map(|c| (c.start_ns, c.end_ns, c.exit))
                .collect();
            commands.sort_unstable();
            commands
        };
        let expected = [(100, Some(300), Some(7)), (301, None, None)];
        assert_eq!(ran(&idx), expected);

        // Its end is in the text log, for an index made anew.
        let db = data.path().join("afresh.sqlite");
        let mut afresh = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut afresh, &mut HashMap::new()).expect("rebuild");
        assert_eq!(ran(&afresh), expected, "rebuilt");
    }

    #[test]
    fn a_command_ended_by_a_gap_is_not_given_that_end() {
        use ttx_model::{Coord, Deriver, Fact, Mark};
        let at = |offset| Coord {
            segment: Id::from_u128(1),
            offset,
            byte: 0,
        };
        // A loop whose first process is done, and which runs on.
        let looping = |gap: bool| {
            let mut deriver = Deriver::new(Id::from_u128(1));
            let begins = Mark::Executed { cmdline: None };
            deriver.mark_at(at(1), Some(at(1)), 100, begins);
            let mut running = deriver.clone().finish().1;
            let process = Fact::Exec {
                pid: 7,
                ppid: 5,
                pgid: 7,
                sid: 5,
                comm: "true".into(),
                reads_terminal: false,
            };
            deriver.fact(200, process);
            deriver.fact(300, Fact::Exit { pid: 7, status: 0 });
            if gap {
                deriver.gap(400);
            }
            let ends = Mark::Finished { exit: Some(3) };
            deriver.mark_at(at(5), Some(at(5)), 500, ends);
            let derived = deriver.finish().1;
            assert!(derived[0].end_ns.is_some() && derived[0].exit.is_some());
            given_their_ends(&mut running, &derived);
            (running[0].end_ns, running[0].exit)
        };
        assert_eq!(looping(false), (Some(500), Some(3)));
        assert_eq!(looping(true), (None, None));
    }

    #[test]
    fn a_frozen_command_logged_before_uuid_ids_survives_its_rederivation_once() {
        let data = tempfile::tempdir().expect("store");
        let dir = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(1).to_string());
        fs::create_dir_all(&dir).expect("recording");
        for (id, bytes) in [
            (10u64, b"\x1b]133;C;cmdline_url=make\x07".as_slice()),
            (20, b"middle\r\n"),
            (30, b"\x1b]133;D;0\x07"),
        ] {
            let segment = Id::from_u128(u128::from(id));
            let mut log = ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment)
                .expect("segment");
            log.append(&output(id, bytes)).expect("output");
            log.sync().expect("sync");
        }
        fs::write(dir.join(PRIVATE_CLOSED), b"").expect("closed");
        let db = data.path().join("first.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("index");
        // The text log as a pre-v7 indexer wrote it: the same command under its old id.
        let middle = Id::from_u128(20);
        let text = text_dir(data.path(), &dir).expect("text dir");
        let mut log = TextLog::open(&text, "t").expect("text log");
        let (_, frozen) = log.frozen(&[middle]);
        let [logged] = frozen.as_slice() else {
            panic!("one command spans the middle: {frozen:?}");
        };
        let v7_bits = (0xf << 76) | (0b11 << 62);
        let old = ttx_model::Command {
            id: Id::from_u128(logged.id.as_u128() & !v7_bits),
            ..logged.clone()
        };
        log.records(&[], &[old]).expect("old record");
        log.sync().expect("sync");
        drop(log);

        let seg = dir.join(format!("{middle}.seg"));
        fs::write(seg.with_extension("expired"), "retention").expect("expiry marker");
        fs::remove_file(seg).expect("eviction");
        let db = data.path().join("rebuilt.sqlite");
        let mut rebuilt = ingest::open(&db).expect("empty index");
        pass(data.path(), &db, &mut rebuilt, &mut HashMap::new()).expect("rebuild");
        let commands = rebuilt.commands(10).expect("commands");
        assert_eq!(commands.len(), 1, "one command at that start: {commands:?}");
        assert_eq!(Id::from_bytes(commands[0].id), logged.id, "re-derived, v7");
        assert_eq!(commands[0].text.as_deref(), Some("make"));
    }

    #[test]
    fn damaged_frozen_text_keeps_the_last_good_index_and_retries_after_repair() {
        for damage in [
            "sealed",
            "partial",
            "missing",
            "legacy partial",
            "legacy missing",
            "warm",
        ] {
            repair_frozen_text(damage);
        }
    }

    fn repair_frozen_text(damage: &str) {
        let data = tempfile::tempdir().expect("store");
        let id = Id::now().to_string();
        let dir = data.path().join("terminals").join(&id);
        fs::create_dir_all(&dir).expect("recording");
        let old = segment(&dir, 1_000, "oldword");
        segment(&dir, 2_000, "newword");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("initial pass");
        if damage != "warm" {
            open.clear();
        }
        let source = idx.ingested(&id).expect("stamp");
        let old_hits = hits(&idx, "oldword");
        assert!(old_hits > 0);

        let text = text_dir(data.path(), &dir).expect("text directory");
        let log = fs::read_dir(&text)
            .expect("text files")
            .map(|e| e.expect("entry").path())
            .find(|p| p.extension().is_some_and(|e| e == "seg"))
            .expect("text segment");
        if damage == "sealed" {
            let scratch = tempfile::tempdir_in(data.path()).expect("scratch");
            assert!(
                ttx_log::Sealing::prepare(&log, scratch.path())
                    .expect("prepare")
                    .expect("sealable")
                    .commit()
                    .expect("seal")
            );
        }
        if damage.starts_with("legacy") {
            fs::remove_file(text.join("confirmed")).unwrap();
        }
        let good = fs::read(&log).expect("text");
        match damage {
            "sealed" => {
                let mut damaged = good.clone();
                *damaged.last_mut().expect("block") ^= 1;
                fs::write(&log, damaged).expect("damage");
            }
            "partial" | "legacy partial" | "warm" => {
                fs::write(&log, &good[..26]).expect("partial frame")
            }
            _ => fs::remove_file(&log).expect("missing text"),
        }
        fs::write(ttx_log::tombstone::expired_marker(&old), "retention").expect("mark");
        fs::remove_file(old).expect("evict raw");
        assert!(
            !pass(data.path(), &db, &mut idx, &mut open).expect("other recordings still index")
        );
        assert_eq!(hits(&idx, "oldword"), old_hits);
        assert_eq!(idx.ingested(&id).unwrap(), source);
        assert!(
            !text.join(RENDERED).exists(),
            "archive cannot authorize expiry"
        );

        fs::write(&log, good).expect("repair");
        pass(data.path(), &db, &mut idx, &mut open).expect("retry");
        assert_ne!(idx.ingested(&id).unwrap(), source);
        assert!(hits(&idx, "oldword") > 0);
    }

    #[test]
    fn expiring_derived_text_refreshes_a_quiet_recording() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("recording");
        let old = segment(&dir, 1_000, "oldword");
        let abandoned = Id::from_u128(1_500);
        fs::File::create(dir.join(format!("{abandoned}.seg"))).expect("abandoned header");
        segment(&dir, 2_000, "newword");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        pass(data.path(), &db, &mut idx, &mut open).expect("initial pass");
        assert!(open[&dir].indexed_prefix.is_some());
        fs::write(ttx_log::tombstone::expired_marker(&old), "retention").expect("mark raw");
        fs::remove_file(old).expect("evict raw");
        pass(data.path(), &db, &mut idx, &mut open).expect("raw expiry pass");
        assert!(open[&dir].indexed_prefix.is_none());
        assert!(hits(&idx, "oldword") > 0, "search retained derived text");

        let text = text_dir(data.path(), &dir).expect("text directory");
        let log = fs::read_dir(&text)
            .expect("derived text files")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|p| p.extension().is_some_and(|e| e == "seg"))
            .expect("derived text segment");
        let mut next = ttx_log::Rotating::open(&text).expect("next derived segment");
        next.sync().expect("sync");
        fs::write(ttx_log::tombstone::expired_marker(&log), "retention").expect("mark text");
        // What the terminal still shows is not the log's to forget: here nothing was kept.
        ingest::screens::prune(&text, None).expect("no screens");

        // An unreadable sibling must not keep expired text searchable.
        let damaged = text.join("damaged.seg");
        fs::write(&damaged, b"bad header").expect("damage");
        pass(data.path(), &db, &mut idx, &mut open).expect("failed pass");
        assert_eq!(hits(&idx, "oldword"), 0);
        fs::remove_file(damaged).expect("repair");

        // The marker is durable before the daemon removes the segment.
        pass(data.path(), &db, &mut idx, &mut open).expect("text expiry pass");
        assert_eq!(hits(&idx, "oldword"), 0);
        assert!(hits(&idx, "newword") > 0);
    }

    #[test]
    fn linked_recording_and_text_directories_do_not_displace_a_real_sibling() {
        use std::os::unix::fs::symlink;
        let data = tempfile::tempdir().unwrap();
        let group = data.path().join("terminals");
        let real = group.join(Id::now().to_string());
        let alias = group.join(Id::now().to_string());
        let other = group.join(Id::now().to_string());
        fs::create_dir_all(&real).unwrap();
        fs::create_dir(&other).unwrap();
        segment(&real, 1000, "visibleword");
        segment(&other, 2000, "linkedword");
        symlink(&real, &alias).unwrap();
        let text = text_dir(data.path(), &real).unwrap();
        fs::create_dir_all(&text).unwrap();
        symlink(&text, text_dir(data.path(), &other).unwrap()).unwrap();
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        let key = real.file_name().unwrap().to_str().unwrap();
        let alias = group.join(key.replace('-', ""));
        symlink(&real, &alias).unwrap();
        super::pass(
            data.path(),
            &db,
            &mut idx,
            &mut HashMap::new(),
            &mut Visited::default(),
            &mut ingest::HostReader::default(),
            Visit::Only(&HashSet::from([alias]), None),
        )
        .unwrap();
        let good = idx.search("visibleword", 10).unwrap();
        assert!(!good.is_empty() && good.iter().all(|hit| hit.seen.terminal == key));
        assert_eq!(hits(&idx, "linkedword"), 0);
    }

    #[test]
    fn a_replay_from_a_later_segment_loses_no_line_at_the_seam() {
        let data = tempfile::tempdir().expect("tempdir");
        let t = data.path().join("terminals").join(Id::now().to_string());
        fs::create_dir_all(&t).expect("mkdir");
        // 37 lines a segment, so chunk boundaries fall mid-segment and a
        // replay from the second segment cuts its chunks elsewhere.
        let seg = |at: u64, word: &str| {
            let id = Id::from_u128(u128::from(at));
            let path = t.join(format!("{id}.seg"));
            let mut w = ttx_log::Writer::create(&path, id).expect("segment");
            let lines: String = (0..37).map(|i| format!("{word}-{i}\r\n")).collect();
            w.append(&output(at, lines.as_bytes())).expect("append");
            w.sync().expect("sync");
            path
        };
        let old = seg(1_000, "aaa");
        seg(2_000, "bbb");
        seg(3_000, "ccc");
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        fs::write(ttx_log::tombstone::expired_marker(&old), "retention").expect("expire");
        fs::remove_file(&old).expect("evict");
        // A new indexer: the session replays from the second segment.
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("replay");
        for word in ["aaa", "bbb", "ccc"] {
            for i in 0..37 {
                let q = ingest::fts_query(&[format!("{word}-{i}")]);
                assert!(
                    !idx.search(&q, 10).expect("search").is_empty(),
                    "{word}-{i} lost"
                );
            }
        }
    }

    #[test]
    fn a_long_closed_run_stamp_survives_restart_output_changes_and_deletion() {
        let data = tempfile::tempdir().unwrap();
        let key = format!("runs/1000/{}", Id::now());
        let dir = data.path().join(&key);
        fs::create_dir_all(&dir).unwrap();
        segment(&dir, 1, "hello");
        let end = ttx_log::piped::Record {
            ts_unix_ns: 2,
            offset: 0,
            kind: ttx_log::piped::Kind::End,
            data: Vec::new(),
        }
        .encode();
        for cid in 1..=120 {
            fs::write(ttx_log::piped::path(&dir, cid, 0), &end).unwrap();
        }
        fs::write(dir.join(RUN_CLOSED), b"").unwrap();
        let db = data.path().join("index/index.sqlite");
        fs::create_dir_all(db.parent().unwrap()).unwrap();
        let mut idx = ingest::open(&db).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        let stored = idx.ingested(&key).unwrap().unwrap();
        let source = ingest::stamp::expand(stored.clone());
        assert!(source.len() > stored.len());
        assert!(source.contains("120-0.out:"));
        drop(idx);

        // Re-deriving the same run would replace its retention watermark.
        let marker = text_dir(data.path(), &dir).unwrap().join(RENDERED);
        let then = std::time::UNIX_EPOCH + Duration::from_secs(1);
        fs::File::open(&marker).unwrap().set_modified(then).unwrap();
        let mut idx = ingest::open(&db).unwrap();
        assert!(pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap());
        assert_eq!(marker.metadata().unwrap().modified().unwrap(), then);
        assert_eq!(idx.ingested(&key).unwrap().unwrap(), stored);
        fs::write(ttx_log::piped::path(&dir, 121, 0), end).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert!(ingest::stamp::expand(idx.ingested(&key).unwrap().unwrap()).contains("121-0.out:"));
        assert!(idx.forget(&key).unwrap());
        assert_eq!(
            idx.ingested(&key).unwrap().as_deref(),
            Some(ttx_index::DELETED)
        );
    }

    #[test]
    fn an_output_moved_to_its_runs_pack_is_indexed_the_same_and_derives_nothing_again() {
        use ttx_log::piped::{Kind, Record};
        const S: u64 = 1_000_000_000;
        let data = tempfile::tempdir().expect("tempdir");
        let run = Id::now();
        let dir = data.path().join("runs/1000").join(run.to_string());
        fs::create_dir_all(&dir).expect("run");
        let segment = Id::from_u128(7);
        let mut w =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("seg");
        let args = v1::Args {
            pid: 1,
            tgid: 1,
            cid: 1,
            argv: vec!["tool".into()],
            stdio: vec![v1::Stdio {
                fd: 1,
                kind: v1::stdio::Kind::Pipe.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        w.append(&ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: S,
                unix_ns: crate::now_unix_ns(),
            }),
            body: Some(Body::Args(args)),
        }))
        .expect("append");
        w.sync().expect("sync");
        let records: Vec<u8> = [
            Record {
                ts_unix_ns: 2 * S,
                offset: 0,
                kind: Kind::Data,
                data: [b"packedword\n".as_slice(), &[b' '; 65536]].concat(),
            },
            Record {
                ts_unix_ns: 3 * S,
                offset: 65536 + 11,
                kind: Kind::End,
                data: Vec::new(),
            },
        ]
        .iter()
        .flat_map(Record::encode)
        .collect();
        let loose = ttx_log::piped::path(&dir, 1, 0);

        // And one that expired as a file.
        let marker = dir.join("2-0.expired");
        fs::write(&marker, "retention: over the cap\n").expect("marker");

        // And many that wrote nothing.
        let nothing = Record {
            ts_unix_ns: 3 * S,
            offset: 0,
            kind: Kind::End,
            data: Vec::new(),
        };
        for cid in 100..400 {
            ttx_log::piped::Ends::append(&dir, cid, 0, &nothing).expect("end");
        }
        fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        let key = format!("runs/1000/{run}");
        let rendered = text_dir(data.path(), &dir).unwrap().join(RENDERED);
        assert!(!rendered.exists());
        assert!(idx.ingested(&key).unwrap().unwrap().ends_with(", pending"));
        assert_eq!(hits(&idx, "packedword"), 0);

        // The launcher has closed but a pipe can still finish later.
        fs::write(&loose, &records).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert!(rendered.exists());
        assert_eq!(hits(&idx, "packedword"), 1);
        let source = idx.ingested(&key).expect("ingested");
        assert!(
            source
                .as_ref()
                .is_some_and(|s| s.contains("2-0.expired:24") && s.contains("1-0.out:"))
        );
        assert!(source.as_ref().is_some_and(|s| s.contains("ends:9600")));
        let soon = std::time::Instant::now() + Duration::from_secs(60);
        let mut owed = ttx_log::packs::Levelling::default();
        let mut packer = ttx_log::packs::Packer::new(soon, &mut owed);
        packer.add(&dir);
        assert_eq!(packer.finish(), (2, None));
        assert!(!loose.exists() && !marker.exists());
        assert!(!small_run(data.path(), &dir).unwrap());
        let (pack, _) = ttx_log::packs::place(&dir).unwrap();

        // Deduplication changes neither the source stamp nor the search hits.
        ttx_log::packs::Rewrite::prepare(&pack, true, false)
            .unwrap()
            .unwrap()
            .commit()
            .unwrap();

        // Nor does sealing the run's ends (P105).
        let ends = dir.join(ttx_log::piped::ENDS);
        let sealing = ttx_log::Sealing::prepare(&ends, data.path()).unwrap();
        assert!(sealing.expect("worth sealing").commit().unwrap());
        assert!(fs::metadata(&ends).unwrap().len() < 9600);
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert_eq!(idx.ingested(&key).unwrap(), source);
        assert_eq!(hits(&idx, "packedword"), 1);
        let good = fs::read(&pack).unwrap();
        fs::write(&pack, b"not sqlite").unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert!(!rendered.exists());
        fs::write(&pack, good).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        assert!(rendered.exists());
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert_eq!(idx.ingested(&key).expect("ingested"), source);
        // And an index made from nothing finds it where it now is.
        fs::remove_dir_all(data.path().join("index")).expect("index gone");
        fs::remove_dir_all(data.path().join("text")).expect("text gone");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).expect("pass");
        assert_eq!(hits(&idx, "packedword"), 1);
        assert_eq!(idx.ingested(&key).expect("ingested"), source);

        // If packing stopped before unlink, the loose file still wins, even
        // if the row has a different size. The other row is still counted.
        let empty = Record {
            ts_unix_ns: 3 * S,
            offset: 0,
            kind: Kind::End,
            data: Vec::new(),
        }
        .encode();
        fs::write(&loose, &empty).unwrap();
        pass(data.path(), &db, &mut idx, &mut HashMap::new()).unwrap();
        let mixed = idx.ingested(&key).unwrap().unwrap();
        assert_eq!(mixed.matches("1-0.out:").count(), 1);
        assert!(mixed.contains(&format!("1-0.out:{}", empty.len())));
        assert!(mixed.contains("2-0.expired:24"));
    }

    #[test]
    fn a_run_whose_record_and_text_expired_leaves_nothing_in_the_index() {
        use ttx_log::piped::{Kind, Record};
        const S: u64 = 1_000_000_000;
        let data = tempfile::tempdir().expect("tempdir");
        let run = Id::now();
        let dir = data.path().join("runs/1000").join(run.to_string());
        fs::create_dir_all(&dir).expect("run");
        let segment = Id::from_u128(7);
        let raw = dir.join(format!("{segment}.seg"));
        let mut w = ttx_log::Writer::create(&raw, segment).expect("seg");
        let args = v1::Args {
            pid: 1,
            tgid: 1,
            cid: 1,
            argv: vec!["recordtool".into()],
            stdio: vec![v1::Stdio {
                fd: 1,
                kind: v1::stdio::Kind::Pipe.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        w.append(&ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: S,
                unix_ns: S,
            }),
            body: Some(Body::Args(args)),
        }))
        .expect("append");
        w.sync().expect("sync");
        drop(w);
        let records: Vec<u8> = [
            Record {
                ts_unix_ns: 2 * S,
                offset: 0,
                kind: Kind::Data,
                data: b"outputword\n".to_vec(),
            },
            Record {
                ts_unix_ns: 3 * S,
                offset: 11,
                kind: Kind::End,
                data: Vec::new(),
            },
        ]
        .iter()
        .flat_map(Record::encode)
        .collect();
        let out = ttx_log::piped::path(&dir, 1, 0);
        fs::write(&out, records).expect("output");
        fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
        let key = format!("runs/1000/{run}");
        let text = text_dir(data.path(), &dir).expect("text");
        let db = data.path().join("index.sqlite");
        let mut idx = ingest::open(&db).expect("index");
        let (mut open, mut visited) = (HashMap::new(), Visited::default());
        // A pass as the indexer makes them; `still`, once the run and its text have been
        // still for longer than a stamp is doubted, so that passes find it settled.
        let mut sweep = |idx: &mut Index, visited: &mut Visited, still: bool| {
            for path in [&dir, &text].into_iter().filter(|_| still) {
                if let Ok(d) = fs::File::open(path) {
                    d.set_modified(std::time::SystemTime::now() - 5 * STILL)
                        .expect("stamp");
                }
            }
            super::pass(
                data.path(),
                &db,
                idx,
                &mut open,
                visited,
                &mut ingest::HostReader::default(),
                Visit::All,
            )
            .expect("pass");
            visited.unsettled.settle_all(data.path());
        };
        let commands = |idx: &Index| {
            idx.commands_in(std::slice::from_ref(&key), 10)
                .expect("commands")
                .len()
        };
        for _ in 0..3 {
            sweep(&mut idx, &mut visited, true);
        }
        assert!(
            visited.settled.contains_key(&dir),
            "settled before its record expires"
        );
        assert_eq!((commands(&idx), hits(&idx, "outputword")), (1, 1));

        // Its record expires: what it did is still found, from its text.
        fs::write(ttx_log::tombstone::expired_marker(&raw), "retention").expect("mark raw");
        fs::remove_file(&raw).expect("evict raw");
        sweep(&mut idx, &mut visited, false);
        assert_eq!((commands(&idx), hits(&idx, "outputword")), (1, 1));
        for _ in 0..3 {
            sweep(&mut idx, &mut visited, true);
        }
        assert!(
            visited.settled.contains_key(&dir),
            "settled before its text expires"
        );

        // Its text goes with it, as retention takes it: then nothing is found, though an
        // output file outlived both.
        let logged = |ext: &str| {
            let mut found: Vec<_> = fs::read_dir(&text)
                .expect("text log")
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == ext))
                .collect();
            found.sort();
            found
        };
        let segments = logged("seg");
        assert!(!segments.is_empty(), "the run's text was logged");
        for seg in &segments {
            fs::write(ttx_log::tombstone::expired_marker(seg), "retention").expect("mark text");
            fs::remove_file(seg).expect("evict text");
            let _ = fs::remove_file(seg.with_extension("idx"));
        }
        sweep(&mut idx, &mut visited, false);
        assert!(out.exists());
        assert_eq!((commands(&idx), hits(&idx, "outputword")), (0, 0));
        for _ in 0..3 {
            sweep(&mut idx, &mut visited, true);
        }
        assert!(logged("seg").is_empty(), "and nothing is logged again");
        assert!(
            visited.settled.contains_key(&dir),
            "nor derived again each pass"
        );
    }

    #[test]
    fn a_run_the_ledger_says_expired_is_dropped_once_gone_and_not_read_while_it_goes() {
        let data = tempfile::tempdir().expect("store");
        let run = Id::now();
        let parent = data.path().join("runs/1000");
        let dir = parent.join(run.to_string());
        let other = parent.join(Id::from_parts(5, 5).to_string());
        for dir in [&dir, &other] {
            fs::create_dir_all(dir).expect("run");
            segment(dir, 1, "expiringword");
            fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
        }
        let key = format!("runs/1000/{run}");
        let text = text_dir(data.path(), &dir).expect("text");
        let db = data.path().join("index").join("index.sqlite");
        for made in ["index", "text"] {
            fs::create_dir_all(data.path().join(made)).expect("mkdir");
        }
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        let mut watch = Watch::new().expect("inotify");
        let mut visit = |reader: &mut ingest::HostReader, idx: &mut Index, visit: Visit<'_>| {
            super::pass(
                data.path(),
                &db,
                idx,
                &mut open,
                &mut Visited::default(),
                reader,
                visit,
            )
            .expect("pass");
        };
        let none = HashSet::new();
        visit(&mut reader, &mut idx, Visit::All);
        assert!(watch.cover(data.path(), &reader.host.released));
        let stamp = idx.ingested(&key).expect("ingested").expect("indexed");
        assert_ne!(hits(&idx, "expiringword"), 0);

        // Named, and its text gone first, as retention takes it: what is left of it is
        // not read as a recording that lost its text.
        ttx_log::expired::append(&parent, &[&run.to_string()], 9).expect("ledger");
        fs::remove_dir_all(&text).expect("text gone");
        visit(&mut reader, &mut idx, Visit::All);
        assert_eq!(idx.ingested(&key).expect("ingested"), Some(stamp));
        assert!(!text.exists());

        // Its directory going asks for no full pass, and the pass that follows drops it.
        fs::remove_dir_all(&dir).expect("raw gone");
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(none.clone()))
        );
        visit(&mut reader, &mut idx, Visit::Only(&none, Some(&mut watch)));
        assert_eq!(idx.ingested(&key).expect("ingested"), None);
        assert!(reader.expiring.is_empty());

        // An event that names it late finds nothing to do, and makes nothing.
        let late = HashSet::from([dir.clone()]);
        visit(&mut reader, &mut idx, Visit::Only(&late, None));
        visit(&mut reader, &mut idx, Visit::All);
        assert_eq!(idx.ingested(&key).expect("ingested"), None);
        assert!(!text.exists() && !dir.exists());
        let kept = format!("runs/1000/{}", other.file_name().unwrap().to_str().unwrap());
        assert!(idx.ingested(&kept).expect("ingested").is_some());

        // A start reads the ledger from its beginning and finds it done.
        visit(&mut ingest::HostReader::default(), &mut idx, Visit::All);
        assert!(idx.ingested(&kept).expect("ingested").is_some());

        // A directory that went with no line to say why still asks for a full pass.
        fs::remove_dir_all(&other).expect("removed by hand");
        assert_eq!(watch.wait(Duration::ZERO), Some(Changed::All));
    }

    #[test]
    fn a_deleted_run_is_forgotten_as_deleted_whether_it_was_named_expired_or_never_indexed() {
        use ttx_log::removals::{self, Removal};
        let data = tempfile::tempdir().expect("store");
        let parent = data.path().join("runs/1000");
        let run = |n: u128| {
            let id = Id::from_parts(5, n);
            let dir = parent.join(id.to_string());
            fs::create_dir_all(&dir).expect("run");
            segment(&dir, 1, "deletedword");
            fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
            (dir, id.to_string(), format!("runs/1000/{id}"))
        };
        let (named, named_id, named_key) = run(1);
        let (unread, unread_id, unread_key) = run(2);
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(db.parent().unwrap()).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        let mut open = HashMap::new();
        let mut reader = ingest::HostReader::default();
        let mut visit = |reader: &mut ingest::HostReader, idx: &mut Index| {
            super::pass(
                data.path(),
                &db,
                idx,
                &mut open,
                &mut Visited::default(),
                reader,
                Visit::All,
            )
            .expect("pass");
        };
        visit(&mut reader, &mut idx);
        let texts = [&named, &unread].map(|dir| text_dir(data.path(), dir).expect("text"));
        assert!(texts.iter().all(|text| text.is_dir()));

        // One is named as expired and kept aside while its directory stays; the other's
        // rows are lost, as with an index made again. Then their owner deletes both.
        ttx_log::expired::append(&parent, &[&named_id], 9).expect("ledger");
        visit(&mut reader, &mut idx);
        assert!(reader.expiring.contains(&named));
        assert!(idx.retire(&unread_key).expect("rows lost"));
        let lines = [&named_id, &unread_id].map(|id| Removal::recording(id, 1000, 9));
        removals::append(&parent, &lines, true).expect("ledger");
        for dir in [&named, &unread] {
            fs::remove_dir_all(dir).expect("deleted");
        }
        visit(&mut reader, &mut idx);
        for key in [&named_key, &unread_key] {
            assert_eq!(
                idx.ingested(key).expect("ingested").as_deref(),
                Some(ttx_index::DELETED)
            );
        }
        assert!(texts.iter().all(|text| !text.exists()));
        assert!(reader.expiring.is_empty());
    }

    #[test]
    fn a_run_found_indexed_is_not_listed_again_until_its_directory_or_an_event_says_so() {
        use ttx_log::piped::{Kind, Record};
        const S: u64 = 1_000_000_000;
        let data = tempfile::tempdir().expect("tempdir");
        let dir = data.path().join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("run");
        let segment = Id::from_u128(7);
        let mut w =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("seg");
        let mut starts = HashMap::new();
        for cid in [1u32, 2] {
            starts.insert(cid, w.position());
            let args = v1::Args {
                pid: cid,
                tgid: cid,
                cid: cid.into(),
                argv: vec![format!("tool{cid}")],
                stdio: vec![v1::Stdio {
                    fd: 1,
                    kind: v1::stdio::Kind::Pipe.into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            w.append(&ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: S,
                    unix_ns: S + u64::from(cid),
                }),
                body: Some(Body::Args(args)),
            }))
            .expect("append");
        }
        w.sync().expect("sync");
        let wrote = |cid: u64, word: &str| {
            let records: Vec<u8> = [
                Record {
                    ts_unix_ns: 2 * S,
                    offset: 0,
                    kind: Kind::Data,
                    data: format!("{word}\n").into_bytes(),
                },
                Record {
                    ts_unix_ns: 3 * S,
                    offset: word.len() as u64 + 1,
                    kind: Kind::End,
                    data: Vec::new(),
                },
            ]
            .iter()
            .flat_map(Record::encode)
            .collect();
            fs::write(ttx_log::piped::path(&dir, cid, 0), records).expect("output");
        };
        wrote(1, "firstword");
        // Still for longer than a stamp is doubted: the run and, once made, its text.
        let still = || {
            let text = text_dir(data.path(), &dir).expect("text");
            for path in [&dir, &text] {
                if let Ok(d) = fs::File::open(path) {
                    d.set_modified(std::time::SystemTime::now() - 5 * STILL)
                        .expect("stamp");
                }
            }
        };
        still();
        let db = data.path().join("index").join("index.sqlite");
        fs::create_dir_all(data.path().join("index")).expect("mkdir");
        let mut idx = ingest::open(&db).expect("index");
        let (mut open, mut visited) = (HashMap::new(), Visited::default());
        let mut sweep = |idx: &mut Index, visited: &mut Visited| {
            let mut host = ingest::HostReader::default();
            super::pass(
                data.path(),
                &db,
                idx,
                &mut open,
                visited,
                &mut host,
                Visit::All,
            )
            .expect("pass");
            visited.unsettled.settle_all(data.path());
        };
        sweep(&mut idx, &mut visited);
        assert!(
            visited.settled.is_empty(),
            "indexed in this pass, not yet found so"
        );
        sweep(&mut idx, &mut visited);
        assert!(visited.settled.is_empty(), "its text was only just written");
        still();
        sweep(&mut idx, &mut visited);
        assert!(visited.settled.contains_key(&dir));

        // A file rewritten in place moves no stamp. Only the event collected
        // during a watched sweep invalidates this otherwise settled directory.
        let mut watch = Watch::new().unwrap();
        assert!(watch.cover(data.path(), &HashSet::new()));
        wrote(1, "secondword!");
        sweep(&mut idx, &mut visited);
        assert_eq!((hits(&idx, "firstword"), hits(&idx, "secondword")), (1, 0));
        super::pass(
            data.path(),
            &db,
            &mut idx,
            &mut HashMap::new(),
            &mut visited,
            &mut ingest::HostReader::default(),
            Visit::Watched(&mut watch, &mut None),
        )
        .expect("watched sweep");
        assert_eq!((hits(&idx, "firstword"), hits(&idx, "secondword")), (0, 1));
        // Closed, the run takes no more bytes and gives up its watch. What was queued
        // before is still named, and the watch that went asks for no full pass.
        fs::write(dir.join(RUN_CLOSED), b"").expect("closed");
        let held = watches(&watch);
        // Lost events must not lose the watch's number with them.
        watch.lost();
        assert!(watch.cover(data.path(), &HashSet::new()));
        assert_eq!(watches(&watch), held - 1);
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::from([dir.clone()])))
        );
        assert!(
            watch.add(&dir, super::Kind::Recording) && watch.cover(data.path(), &HashSet::new())
        );
        assert_eq!(watches(&watch), held - 1, "nor watched again");
        // A file made or taken moves the directory's stamp, and is seen with no event.
        sweep(&mut idx, &mut visited);
        still();
        sweep(&mut idx, &mut visited);
        assert!(visited.settled.contains_key(&dir));
        // The stamp set by hand is the one event, as its parent tells it.
        assert_eq!(
            watch.wait(Duration::ZERO),
            Some(Changed::Some(HashSet::from([dir.clone()])))
        );
        wrote(2, "thirdword");
        assert_eq!(watch.wait(Duration::ZERO), None);
        sweep(&mut idx, &mut visited);
        assert_eq!(hits(&idx, "thirdword"), 1);
        // The ledger's line is beside the run, and moves no stamp of its own: what it
        // names leaves the index all the same.
        still();
        sweep(&mut idx, &mut visited);
        assert!(visited.settled.contains_key(&dir));
        let name = dir.file_name().and_then(|n| n.to_str()).expect("name");
        let removal =
            ttx_log::removals::Removal::output(name, 2, (segment.to_bytes(), starts[&2]), 1000, 9);
        ttx_log::removals::append(dir.parent().expect("parent"), &[removal], true).expect("ledger");
        sweep(&mut idx, &mut visited);
        assert_eq!(hits(&idx, "thirdword"), 0);
    }
}
