//! Runs (DISCOVERY decision 32): the commands a launcher starts without a terminal, as a
//! coding agent starts its commands, recorded per user.
//!
//! ```text
//! <root>/runs/<uid>/<run id>/<segment id>.seg (+ .idx)   run, args, exit
//! <root>/runs/<uid>/<run id>/closed                      written when it is sealed
//! ```
//!
//! A run is one launcher's commands: the launcher is the parent at each command's exec,
//! told from another process of its number by when it was started. The daemon is the only
//! writer. A run is sealed when its launcher exits, after a day, at its size, when process
//! events were lost, and when the daemon starts. Runs with resumed output drain until their
//! commands end. The launcher's next command opens
//! another, which names the last where the same daemon sealed it. Every
//! argument frame carries its launcher, so which directory a frame is in decides only what
//! is expired and deleted together, never how commands are grouped. A command started by a
//! command already on record joins that command's run: an agent's shell and what the shell
//! starts are one run, the agent's.

mod handoff;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ttx_bpf_event::{ArgsHeader, RULE_NO_OUTPUT, RULE_NOT_SEARCHABLE, STDIO_APPEND, StdioFact};
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::tombstone::RUN_LAUNCHER as LAUNCHER;
use ttx_log::{Handle, Queue, Rotating, tombstone};

use crate::aside::Shortly;
use crate::disk::{self, Seal};
use crate::live::Image;
use crate::outputs::{self, Named, Started};
use crate::server::run_activity::{Activity, Member, RunKey, Shared};
use crate::store::Queued;

/// The marker a sealed run carries: nothing more is written to it.
pub(crate) const CLOSED: &str = ttx_log::tombstone::RUN_CLOSED;
/// A run is sealed at this age, so the unit a user deletes to remove one line is a day.
const RUN_AGE: Duration = Duration::from_secs(24 * 3600);
/// And at this size: short of a segment's, so a run is one segment.
const RUN_BYTES: u64 = 60 << 20;
/// And at this many argument frames: the indexer reads an open run whole at each pass,
/// so a long build under one launcher is several runs, each naming the one before.
const RUN_COMMANDS: usize = 2000;
/// Leave at least 1% for execs in place, even for a serial launcher.
const ROTATE_AT: usize = RUN_COMMANDS - RUN_COMMANDS / 100;
/// New runs a user may have opened between two syncs: each costs a directory and, sealed,
/// four waits on the disk. Past it, a new launcher uses the catch-all until the next sync.
const OPENED_PER_SYNC: usize = 8;
/// Launchers with an open run, per user: past it, commands go to the user's catch-all run.
const RUNS_PER_UID: usize = 64;

// Keep at most 1.6 MiB of filtered argument text across all live runs.
const PREVIEW_COMMANDS: usize = 4096;
const PREVIEW_BYTES: usize = 400;

/// How long capture waits for slow looks at what holds a `ttx shell` session: [`Shortly`].
/// The tests here are of what the look answers, which a busy machine can be later with.
const SESSION_WAIT: Duration = Duration::from_millis(if cfg!(test) { 5000 } else { 10 });

/// Parents asked for the recorded command a process was started under.
const MAX_ANCESTORS: usize = 64;

/// Whether the `ttx` process `tgid` records its session in this daemon's store and not in a
/// directory of its own.
fn records_here(tgid: &u32) -> bool {
    crate::program::environ(*tgid).is_some_and(|environ| {
        !environ
            .split(|&b| b == 0)
            .any(|entry| entry.starts_with(b"TTX_SPOOL="))
    })
}

fn preview(argv: &[String]) -> Option<std::sync::Arc<str>> {
    let mut line = ttx_model::shell_words(argv);
    if line.len() > PREVIEW_BYTES {
        let mut end = PREVIEW_BYTES - '…'.len_utf8();
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push('…');
    }
    (!line.is_empty()).then(|| line.into())
}

/// Whose session, and which launcher: its pid and its start in nanoseconds since boot. The
/// catch-all of a user is launcher `(0, 0)`.
type Key = (u32, u32, u64);

struct Run {
    id: Id,
    // A resumed command can keep writing without creating a new segment
    // (and making its arguments eligible for retention) on every restart.
    dir: PathBuf,
    segment: Option<Rotating>,
    opened: Instant,
    bytes: u64,
    commands: usize,
    /// Only a direct child witnesses this launcher's lifetime. Descendants
    /// may keep running after it exits. Use the exit event's clock here.
    last_direct_ns: u64,
}

impl Run {
    /// Flush its segment, and add to `files` what is to be put on disk of it.
    fn hand_over(&mut self, files: &mut Vec<Handle>) -> io::Result<()> {
        if let Some(segment) = &mut self.segment {
            segment.hand_over(files)?;
        }
        Ok(())
    }

    /// Let readers see all of its segment.
    fn flush(&mut self) -> io::Result<()> {
        self.segment.as_mut().map_or(Ok(()), Rotating::flush)
    }

    fn full(&self) -> bool {
        self.bytes >= RUN_BYTES || self.commands >= RUN_COMMANDS || self.opened.elapsed() >= RUN_AGE
    }
}

pub(crate) struct Runs {
    pub(crate) skipped: u64,
    root: PathBuf,
    boot_id: String,
    open: HashMap<Key, Run>,
    /// Retired for new commands, still accepting exits and outstanding writes.
    draining: HashMap<Id, (Key, Run)>,
    /// Commands still running, by tgid: where each one's exit is to be recorded.
    commands: Commands,
    /// The run each launcher last had sealed under it and when, for its next to name.
    last: HashMap<Key, (Id, Instant)>,
    /// Runs opened by each user since the last pass.
    opened: HashMap<u32, usize>,
    /// Process events were lost: an exit may have been, and a number may be another
    /// process's by now. Before anything more is written, every open run is sealed.
    interrupted: bool,

    /// What is to be put on disk of what was written here, with the markers of the runs that
    /// were sealed.
    pub(crate) round: disk::Round,

    /// The store takes the round and puts it on disk. Otherwise it is done here, at once for a
    /// marker.
    pub(crate) deferred: bool,

    /// What the segments are written through, where another thread writes them.
    pub(crate) queue: Option<Arc<Queue>>,

    /// Where login users' session cgroups are, and the users found there by cgroup id.
    slices_root: PathBuf,
    slices: HashMap<u64, u32>,
    /// What the commands write, where that is kept.
    pub(crate) piped: Option<crate::piped::Piped>,

    /// Looks at the files commands write to as they start.
    files: Shortly<Started, [Option<Named>; 2]>,

    /// Asks of a process that holds a `ttx shell` session whether it records it here.
    sessions: Shortly<u32, bool>,

    /// Where the store records (the machine and host), for each run's first frame.
    pub(crate) origin: Option<v1::Origin>,
    /// Login names asked for already: the name service is not asked at every run.
    users: HashMap<u32, String>,
    /// Launchers not to record.
    pub(crate) mutes: Option<std::sync::Arc<std::sync::Mutex<crate::mute::Mutes>>>,
    /// Names the daemon's own `ttx`: asked at each use, since the store opens before it is set.
    ttx: fn() -> Option<&'static Path>,
}

/// A command's first argument frame: its kernel id, where it is, and in which run.
type Start = (u64, ttx_log::unsearchable::At, PathBuf);

/// Commands still running, by tgid, with the run each is in shared for listings: changed
/// only together.
#[derive(Default)]
struct Commands {
    of: HashMap<u32, (Key, Id)>,
    /// Number of distinct live processes in each run, including draining runs.
    live: HashMap<Id, usize>,
    shared: Shared,
    /// Where each one's first argument frame is, with its kernel id and its run's directory: a
    /// rule found at a later exec in place keeps the command out of search from its start.
    starts: HashMap<u32, Start>,
    /// Those whose output a rule keeps out: neither is a script one of them sends kept.
    no_output: HashSet<u32>,
}

impl Commands {
    /// Leave room for each live wrapper to exec once. The incoming command
    /// needs both its launch and its own replacement. Before halfway even
    /// a run made entirely of live wrappers has room for both.
    fn rotate_before_launch(&self, run: &Run) -> bool {
        run.commands >= ROTATE_AT
            || (run.commands >= RUN_COMMANDS / 2
                && run.commands + self.live.get(&run.id).copied().unwrap_or(0) + 2 > RUN_COMMANDS)
    }

    fn get(&self, tgid: u32) -> Option<&Key> {
        self.of.get(&tgid).map(|(key, _)| key)
    }

    /// Command `tgid` has an argument frame, `start`, in the run `key` names. Returns the
    /// command's first: an exec in place is the command it was.
    fn insert(
        &mut self,
        tgid: u32,
        key: Key,
        run: Id,
        image: Image,
        start: Start,
        argv: &[String],
    ) -> Start {
        let previous = self.of.insert(tgid, (key, run));
        if previous != Some((key, run)) {
            if let Some((_, old)) = previous {
                self.leave(old);
                self.starts.remove(&tgid);
                self.no_output.remove(&tgid);
            }
            *self.live.entry(run).or_default() += 1;
            let preview = if image != Image::Unknown && self.of.len() <= PREVIEW_COMMANDS {
                preview(argv)
            } else {
                None
            };
            self.shared().members.insert(
                tgid,
                Member {
                    run: RunKey {
                        uid: key.0,
                        id: run,
                    },
                    image,
                    preview,
                    last: 0,
                },
            );
        } else {
            self.replace_image(tgid, image);
        }
        self.starts.entry(tgid).or_insert(start).clone()
    }

    /// An exec in place preserves activity but changes the image.
    fn replace_image(&self, tgid: u32, image: Image) {
        if let Some(member) = self.shared().members.get_mut(&tgid) {
            member.image = image;
            if image == Image::Unknown {
                member.preview = None;
            }
        }
    }

    fn remove(&mut self, tgid: u32) -> Option<(Key, Id)> {
        let removed = self.of.remove(&tgid)?;
        self.leave(removed.1);
        self.starts.remove(&tgid);
        self.no_output.remove(&tgid);
        self.shared().members.remove(&tgid);
        Some(removed)
    }

    fn leave(&mut self, id: Id) {
        let count = self.live.get_mut(&id).expect("recorded command");
        *count -= 1;
        if *count == 0 {
            self.live.remove(&id);
        }
    }

    fn clear(&mut self) {
        self.of.clear();
        self.live.clear();
        self.starts.clear();
        self.no_output.clear();
        self.shared().members.clear();
    }

    /// Forget only this generation of the launcher.
    fn forget_run(&mut self, id: Id) {
        if self.live.remove(&id).is_none() {
            return;
        }
        self.of.retain(|_, (_, of)| *of != id);
        let of = &self.of;
        self.starts.retain(|tgid, _| of.contains_key(tgid));
        self.no_output.retain(|tgid| of.contains_key(tgid));
        self.shared()
            .members
            .retain(|tgid, _| of.contains_key(tgid));
    }

    /// The shared map, locked; a panic while it was held left it whole.
    fn shared(&self) -> std::sync::MutexGuard<'_, Activity> {
        self.shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The terminal a launcher is on, where it has one: the tty object, and the recording bound
/// to it when one is.
pub(crate) type Launcher = Option<(v1::TtyRef, Option<Id>)>;

impl Runs {
    /// Open and draining runs, with the commands currently in each.
    pub(crate) fn activity(&self) -> Shared {
        std::sync::Arc::clone(&self.commands.shared)
    }

    /// Late chunks can still update a draining run. They cannot resurrect
    /// a closed run or follow a reused PID to its new command.
    pub(crate) fn wrote(&self, writes: HashMap<u64, crate::piped::Output>) {
        if writes.is_empty() {
            return;
        }
        let mut activity = self.commands.shared();
        for output in writes.into_values() {
            let Some(last) = activity.open.get_mut(&output.run) else {
                continue;
            };
            *last = (*last).max(output.at);
            if let Some(tgid) = output.tgid
                && let Some(member) = activity.members.get_mut(&tgid)
                && member.run == output.run
            {
                member.last = member.last.max(output.at);
            }
        }
    }

    #[cfg(test)]
    fn open(root: &Path, boot_id: String) -> io::Result<Runs> {
        let mut runs = Runs::new(root, boot_id);
        runs.recover(None, &Default::default())?;
        Ok(runs)
    }

    /// The caller recovers or seals previous runs once kernel takeover is known.
    pub(crate) fn new(root: &Path, boot_id: String) -> Runs {
        Runs {
            skipped: 0,
            root: root.join("runs"),
            boot_id,
            open: HashMap::new(),
            draining: HashMap::new(),
            commands: Commands::default(),
            last: HashMap::new(),
            opened: HashMap::new(),
            interrupted: false,
            round: disk::Round::default(),
            deferred: false,
            queue: None,
            slices_root: PathBuf::from("/sys/fs/cgroup/user.slice"),
            slices: HashMap::new(),
            piped: None,
            files: Shortly::new("the output file of a command", outputs::look, outputs::WAIT),
            sessions: Shortly::new("the holder of a session", records_here, SESSION_WAIT),
            origin: None,
            users: HashMap::new(),
            mutes: None,
            ttx: crate::program::ttx,
        }
    }

    /// The login user a session cgroup belongs to (`user-<uid>.slice`, by its directory's
    /// inode number), or `fallback` where it names none: the process's own uid.
    fn owner(&mut self, slice: u64, fallback: u32) -> u32 {
        use std::os::unix::fs::MetadataExt;
        if let Some(uid) = self.slices.get(&slice) {
            return *uid;
        }
        let found = directories(&self.slices_root).into_iter().find_map(|dir| {
            let uid = dir
                .file_name()?
                .to_str()?
                .strip_prefix("user-")?
                .strip_suffix(".slice")?
                .parse()
                .ok()?;
            (fs::metadata(&dir).ok()?.ino() == slice).then_some(uid)
        });
        if let Some(uid) = found {
            self.slices.insert(slice, uid);
        }
        found.unwrap_or(fallback)
    }

    pub(crate) fn first_command(&self, tgid: u32) -> Option<u64> {
        self.commands.starts.get(&tgid).map(|s| s.0)
    }

    #[cfg(test)]
    pub(crate) fn args(
        &mut self,
        time: v1::Time,
        h: &ArgsHeader,
        area: &[u8],
        fresh: bool,
        launcher: Launcher,
    ) -> io::Result<u64> {
        self.record_args(time, h, area, fresh, launcher, &Queued::default())
    }

    /// Record the command in its launcher's run. Only inherit a recorded
    /// parent's run if that process was current at the child's exec.
    pub(crate) fn record_args(
        &mut self,
        time: v1::Time,
        h: &ArgsHeader,
        area: &[u8],
        fresh: bool,
        launcher: Launcher,
        queued: &Queued<'_>,
    ) -> io::Result<u64> {
        self.settle()?;
        let muted = self.mutes.as_ref().is_some_and(|mutes| {
            mutes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .muted_with_exits(h, |after, before| {
                    queued.exited_between(h.tgid, after, before)
                })
        });
        if muted && !self.commands.of.contains_key(&h.tgid) {
            return Ok(0);
        }
        // Only now: a muted launcher's session is marked above, for what is started in it.
        if fresh && !self.commands.of.contains_key(&h.tgid) && self.hosts_session(h.tgid, area) {
            return Ok(0);
        }
        let uid = self.owner(h.session_slice, h.uid);

        // An exec in place belongs to the first frame, across rotation too.
        let prior = self
            .commands
            .of
            .get(&h.tgid)
            .copied()
            .filter(|(k, id)| k.0 == uid && !tombstone::is_tombstoned(&self.dir(uid, *id)));
        if muted {
            if prior.is_some() {
                self.restrict_prior(h, time.unix_ns)?;
            }
            return Ok(0);
        }
        let mut key = (uid, h.ppid, h.parent_start_ns);
        // Started by a command that is itself on record (the shell an agent ran, starting
        // what its line says): one more command of that launcher's run, not a run of its own
        // per shell. The frame still names its parent.
        if self
            .first_command(h.ppid)
            .is_some_and(|first| queued.same_parent(h, first))
            && let Some(of) = self.commands.get(h.ppid).filter(|of| of.0 == uid)
        {
            key = *of;
        }
        // A launcher that cannot be told from another of its number, or one too many for
        // this user, shares the user's catch-all: its frames still say whose commands they are.
        let draining = self.draining.values().filter(|(k, _)| k.0 == uid).count();
        let crowded = !self.open.contains_key(&key)
            && (self.open.keys().filter(|k| k.0 == uid).count() + draining >= RUNS_PER_UID
                || self.opened.get(&uid).is_some_and(|n| *n >= OPENED_PER_SYNC));
        if h.ppid == 0 || h.parent_start_ns == 0 || crowded {
            key = (uid, 0, 0);
        }
        let mut last_direct_ns = 0;
        if let Some((original, id)) = prior {
            key = original;
            // Exec in place must stay with its original command for privacy
            // and exit attribution. At the bound, still honor a stricter rule.
            if self
                .draining
                .get(&id)
                .map(|(_, run)| run)
                .or_else(|| self.open.get(&key))
                .is_some_and(Run::full)
            {
                self.skipped += 1;
                self.restrict_prior(h, time.unix_ns)?;
                return Ok(0);
            }
        } else if let Some(run) = self.open.get(&key)
            && (run.full()
                || (draining < RUNS_PER_UID && self.commands.rotate_before_launch(run))
                || tombstone::is_tombstoned(&self.dir(uid, run.id)))
        {
            if draining >= RUNS_PER_UID && self.still_writing(uid, run.id) {
                self.skipped += 1;
                return Ok(0);
            }
            last_direct_ns = run.last_direct_ns;
            self.seal(key)?;
        }
        let direct = key.1 != 0 && (key.1, key.2) == (h.ppid, h.parent_start_ns);
        let frames = if prior.is_some() || self.open.contains_key(&key) {
            0
        } else {
            self.start_run(
                key,
                time,
                fresh,
                launcher.filter(|_| direct),
                last_direct_ns,
            )?;
            1
        };
        // Where it runs, for a command just started: later, the number may be another
        // process's.
        let cwd = fresh
            .then(|| fs::read_link(format!("/proc/{}/cwd", h.tgid)).ok())
            .flatten()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        // Root's rules, as the kernel held the process at its exec: by the file it runs.
        let no_output = h.rules & RULE_NO_OUTPUT != 0;
        let not_searchable = h.rules & RULE_NOT_SEARCHABLE != 0;
        let follow_output = self.piped.is_some() && !no_output;
        // The files it writes to, by path and to read back at its end, while it is there to ask.
        let found = Started::of(h.tgid, &h.stdio, follow_output)
            .filter(|_| fresh)
            .and_then(|started| self.files.ask(started))
            .unwrap_or_default();
        let stdio = stdio(h, &found);
        let held = found.map(|found| found.and_then(|found| found.held));
        let run = prior
            .and_then(|(_, id)| self.draining.get_mut(&id).map(|(_, run)| run))
            .or_else(|| self.open.get_mut(&key))
            .expect("opened above");
        let run_id = run.id;
        let frame = v1::Frame {
            time: Some(time),
            body: Some(Body::Args(v1::Args {
                cid: h.cid,
                stdio,
                pid: h.pid,
                tgid: h.tgid,
                argv: ttx_api::arguments(area, h.total > h.len),
                cut: h.total > h.len,
                cwd,
                leader: true,
                uid: h.uid,
                ppid: h.ppid,
                pgid: h.pgid,
                sid: h.sid,
                parent_start_ns: h.parent_start_ns,
                not_searchable,
                container: (fresh && prior.is_none() && !not_searchable)
                    .then(|| crate::container::command(h))
                    .flatten(),
            })),
        };
        let at = append(self.queue.as_ref(), run, &frame)?;
        if direct {
            run.last_direct_ns = run.last_direct_ns.max(h.ts_ns);
        }
        run.commands += 1;
        let dir = self.dir(key.0, run_id);
        let Some(Body::Args(args)) = &frame.body else {
            unreachable!("built an argument frame above")
        };
        let (cid, start, start_dir) = self.commands.insert(
            h.tgid,
            key,
            run_id,
            if not_searchable {
                Image::Unknown
            } else {
                Image::Exec(h.ts_ns)
            },
            (h.cid, at, dir.clone()),
            &args.argv,
        );
        if no_output {
            self.commands.no_output.insert(h.tgid);
        }
        // Output first: a note that cannot be written leaves nothing kept that a rule drops.
        let mut packed = Ok(());
        if let Some(piped) = &mut self.piped {
            if no_output {
                // Held at an exec in place: the kernel ended the command it was, with a kernel
                // id of its own, whose kept output goes too, as the rule says of the command.
                piped.forget(h.cid, &dir);
                if cid != h.cid {
                    let on_its_way = piped.forget(cid, &start_dir);
                    // Said after the notes below are written: they must not wait on it.
                    packed = forget_packed(&start_dir, cid, start, on_its_way, time.unix_ns);
                }
            } else {
                piped.follow(
                    h.cid,
                    (
                        h.tgid,
                        RunKey {
                            uid: key.0,
                            id: run_id,
                        },
                    ),
                    dir,
                    &args.stdio,
                    held,
                );
            }
        }
        // Beside the frame it starts at. An exec in place is one command with a kernel id for
        // each program it ran: both are named.
        if not_searchable {
            ttx_log::unsearchable::command(&start_dir, h.cid, start)?;
            if cid != h.cid {
                ttx_log::unsearchable::command(&start_dir, cid, start)?;
            }
            self.round.notes.insert(start_dir);
        }
        packed?;
        Ok(frames + 1)
    }

    /// Whether process `tgid`, started with `area`, is what `ttx shell` leaves running to hold a
    /// session (`ttx __session NAME -- CMD...`). The session's own recording lists it, and says
    /// what command it was given. By the file it runs and not its name alone: any other program
    /// is recorded, as is one that cannot be told, or an older `ttx`, which kept no arguments.
    /// So is one whose recording goes to a directory of its own (`TTX_SPOOL`) and not here.
    fn hosts_session(&mut self, tgid: u32, area: &[u8]) -> bool {
        let mut args = area.split(|&b| b == 0);
        args.nth(1) == Some(b"__session")
            && args.nth(1) == Some(b"--")
            && (self.ttx)()
                .is_some_and(|ttx| crate::program::is_file(crate::program::exe_id(tgid), ttx))
            && self.sessions.ask(tgid) == Some(true)
    }

    /// A muted exec or a full run admits no new frame. Stricter rules
    /// still apply to the command it replaced, including after takeover.
    fn restrict_prior(&mut self, h: &ArgsHeader, now_ns: u64) -> io::Result<()> {
        self.commands.replace_image(h.tgid, Image::Unknown);
        let Some((cid, start, dir)) = self.commands.starts.get(&h.tgid) else {
            return Ok(());
        };
        let mut packed = Ok(());
        if h.rules & RULE_NO_OUTPUT != 0 {
            self.commands.no_output.insert(h.tgid);
        }
        if h.rules & RULE_NO_OUTPUT != 0
            && let Some(piped) = &mut self.piped
        {
            let on_its_way = piped.forget(*cid, dir);
            packed = forget_packed(dir, *cid, *start, on_its_way, now_ns);
        }
        if h.rules & RULE_NOT_SEARCHABLE != 0 {
            ttx_log::unsearchable::command(dir, *cid, *start)?;
            self.round.notes.insert(dir.clone());
        }
        packed
    }

    /// Begin a run and publish its launcher note before accepting command frames.
    fn start_run(
        &mut self,
        key: Key,
        time: v1::Time,
        fresh: bool,
        launcher: Launcher,
        last_direct_ns: u64,
    ) -> io::Result<()> {
        let uid = key.0;
        let id = Id::try_now()?;
        let dir = self.dir(uid, id);
        fs::create_dir_all(&dir)?;
        *self.opened.entry(uid).or_default() += 1;
        // From here the directory exists: if its first frame cannot be written, it is
        // owed the marker that says nothing more will be.
        self.round.seals.push(Seal::now(dir.clone()));
        let mut run = Run {
            id,
            dir: dir.clone(),
            segment: None,
            opened: Instant::now(),
            bytes: 0,
            commands: 0,
            last_direct_ns,
        };

        // Fetch both fields before the append, from the same verified process.
        let (comm, exe) = (fresh && key.1 != 0)
            .then(|| launcher_description(key.1, key.2))
            .flatten()
            .unwrap_or_default();
        let (tty, terminal) = launcher.unzip();
        let terminal_id = terminal.flatten();
        let origin = self.origin.clone().map(|origin| v1::Origin {
            user: self
                .users
                .entry(uid)
                .or_insert_with(|| ttx_log::origin::user(uid))
                .clone(),
            ..origin
        });
        append(
            self.queue.as_ref(),
            &mut run,
            &v1::Frame {
                time: Some(time),
                body: Some(Body::Run(v1::Run {
                    id: id.to_bytes().to_vec(),
                    boot_id: self.boot_id.clone(),
                    uid,
                    launcher_pid: key.1,
                    launcher_start_ns: key.2,
                    launcher_comm: comm.clone(),
                    launcher_tty: tty,
                    terminal: terminal_id
                        .map(|id| id.to_bytes().to_vec())
                        .unwrap_or_default(),
                    continues: self
                        .last
                        .get(&key)
                        .map(|(id, _)| id.to_bytes().to_vec())
                        .unwrap_or_default(),
                    origin,
                })),
            },
        )?;
        // Who launched it, for listings, once retention has taken the frame that says so.
        let launcher = match (key.1, comm.as_str()) {
            (0, _) => String::new(),
            (pid, "") => pid.to_string(),
            (pid, comm) => format!("{comm} {pid}"),
        };
        let on = terminal_id.map(|id: Id| id.to_string()).unwrap_or_default();
        fs::write(
            dir.join(LAUNCHER),
            format!("{launcher}\n{on}\n{exe}\n{} {}\n", self.boot_id, key.2),
        )?;
        self.round.seals.pop();
        self.commands.shared().open.insert(
            RunKey {
                uid: key.0,
                id: run.id,
            },
            0,
        );
        self.open.insert(key, run);
        Ok(())
    }

    /// The running command of `uid`'s that process `tgid` is, or was started under, where its
    /// run may have a script that process sends: its number and kernel id.
    pub(crate) fn script_command(&self, uid: u32, tgid: u32) -> Option<(u32, u64)> {
        let mut mutes = self
            .mutes
            .as_ref()?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pid = tgid;
        for _ in 0..MAX_ANCESTORS {
            if pid <= 1 || mutes.holds(pid) {
                return None;
            }
            if let Some(&(key, id)) = self.commands.of.get(&pid) {
                let run = self
                    .draining
                    .get(&id)
                    .map(|(_, run)| run)
                    .or_else(|| self.open.get(&key).filter(|run| run.id == id))?;
                let open = !run.full() && !tombstone::is_tombstoned(&run.dir);
                let kept = !self.interrupted && !self.commands.no_output.contains(&pid);
                return (key.0 == uid && open && kept)
                    .then(|| self.first_command(pid))
                    .flatten()
                    .map(|cid| (pid, cid));
            }
            let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
            pid = crate::live::parse_stat(pid, &stat)?.ppid;
        }
        None
    }

    /// Record `script` in the run of `command`, as [`Runs::script_command`] just named it.
    pub(crate) fn script(
        &mut self,
        time: v1::Time,
        command: u32,
        script: v1::Script,
    ) -> io::Result<u64> {
        let Some(&(key, id)) = self.commands.of.get(&command) else {
            return Ok(0);
        };
        let Some(run) = self
            .draining
            .get_mut(&id)
            .map(|(_, run)| run)
            .or_else(|| self.open.get_mut(&key).filter(|run| run.id == id))
        else {
            return Ok(0);
        };
        append(
            self.queue.as_ref(),
            run,
            &v1::Frame {
                time: Some(time),
                body: Some(Body::Script(script)),
            },
        )?;
        Ok(1)
    }

    /// A process has exited: a recorded command's exit goes beside its arguments, and a
    /// launcher's own exit seals its run. Returns the frames written.
    pub(crate) fn exit(
        &mut self,
        time: v1::Time,
        process: &v1::Process,
        exit_code: i32,
    ) -> io::Result<u64> {
        let mut frames = 0;
        self.settle()?;
        if let Some(piped) = self.piped.as_mut() {
            piped.exited(process.tgid);
        }
        if let Some((key, id)) = self.commands.remove(process.tgid)
            && let Some(run) = self
                .draining
                .get_mut(&id)
                .map(|(_, run)| run)
                .or_else(|| self.open.get_mut(&key).filter(|run| run.id == id))
            && !tombstone::is_tombstoned(&run.dir)
        {
            append(
                self.queue.as_ref(),
                run,
                &v1::Frame {
                    time: Some(time),
                    body: Some(Body::Exit(v1::Exit {
                        process: Some(process.clone()),
                        ctty: None,
                        exit_code,
                    })),
                },
            )?;
            frames += 1;
        }
        self.seal_launchers(process.tgid, time.mono_ns)?;
        Ok(frames)
    }

    /// A process is gone with no exit to record (a private one's, say): its number names no
    /// command and no launcher any more.
    pub(crate) fn gone(&mut self, tgid: u32, mono_ns: u64) -> io::Result<()> {
        self.commands.remove(tgid);
        if let Some(piped) = self.piped.as_mut() {
            piped.exited(tgid);
        }
        self.seal_launchers(tgid, mono_ns)
    }

    /// An exit carries no process start time. If a direct child was seen
    /// later, prefer leaving a possible new launcher's run open.
    pub(crate) fn seal_launchers(&mut self, tgid: u32, mono_ns: u64) -> io::Result<()> {
        if tgid == 0 || self.open.is_empty() {
            return Ok(());
        }
        let launched: Vec<Key> = self
            .open
            .iter()
            .filter(|(key, run)| key.1 == tgid && run.last_direct_ns <= mono_ns)
            .map(|(&key, _)| key)
            .collect();
        launched.into_iter().try_for_each(|key| self.seal(key))
    }

    /// Process events were lost. Nothing is written here (the disk may be why): the runs
    /// are sealed before the next thing is.
    pub(crate) fn interrupt(&mut self) {
        self.commands.clear();
        self.interrupted = true;
    }

    /// Seal every open run after an interruption, and give the runs owed a marker theirs.
    fn settle(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.interrupted) {
            let open: Vec<Key> = self.open.keys().copied().collect();
            for key in open {
                if let Err(error) = self.seal(key) {
                    self.interrupted = true;
                    return Err(error);
                }
            }
        }
        self.settle_round()
    }

    /// Put the round on disk here, unless the store does.
    fn settle_round(&mut self) -> io::Result<()> {
        if self.deferred {
            Ok(())
        } else {
            self.round.run(None, None)
        }
    }

    fn still_writing(&self, uid: u32, id: Id) -> bool {
        let dir = self.dir(uid, id);
        !tombstone::is_tombstoned(&dir)
            && dir.is_dir()
            && (self.commands.live.contains_key(&id)
                || self
                    .piped
                    .as_ref()
                    .is_some_and(|p| p.active_dirs().any(|d| d == dir)))
    }

    fn seal(&mut self, key: Key) -> io::Result<()> {
        let Some(run) = self.open.remove(&key) else {
            return Ok(());
        };
        self.last.insert(key, (run.id, Instant::now()));
        if self.still_writing(key.0, run.id) {
            self.draining.insert(run.id, (key, run));
            return Ok(());
        }
        self.finish_run(key, run)
    }

    fn finish_run(&mut self, key: Key, mut run: Run) -> io::Result<()> {
        self.commands.shared().open.remove(&RunKey {
            uid: key.0,
            id: run.id,
        });
        self.commands.forget_run(run.id);
        let dir = self.dir(key.0, run.id);
        // A run deleted while open has its tombstone and nothing else; one removed by hand
        // has not even that, and is not a reason to stop recording terminals.
        if tombstone::is_tombstoned(&dir) || !dir.is_dir() {
            return Ok(());
        }
        // Forgotten here whatever the disk says: it is owed its marker.
        let handed = run.hand_over(&mut self.round.files);
        self.round.seals.push(Seal::now(dir));
        handed?;
        self.settle_round()
    }

    /// Each second: give the outputs their ends that are due one, and seal the runs that nothing
    /// more is written to or that have reached their age.
    fn pass(&mut self) -> io::Result<()> {
        self.settle()?;
        if let Some(piped) = self.piped.as_mut() {
            let wrote = piped.sync(crate::health::unix_ns());
            self.wrote(wrote);
        }
        self.opened.clear();
        // A launcher silent for a day after its seal loses only the link to its last run.
        let open = &self.open;
        self.last
            .retain(|key, (_, at)| open.contains_key(key) || recent_run(at.elapsed()));
        let old: Vec<Key> = self
            .open
            .iter()
            .filter(|(_, run)| run.opened.elapsed() >= RUN_AGE)
            .map(|(key, _)| *key)
            .collect();
        for key in old {
            self.seal(key)?;
        }
        if !self.draining.is_empty() {
            let pending: std::collections::HashSet<_> =
                self.piped.iter().flat_map(|p| p.active_dirs()).collect();
            let done: Vec<_> = self
                .draining
                .iter()
                .filter_map(|(&id, (key, _))| {
                    let dir = self.dir(key.0, id);
                    (tombstone::is_tombstoned(&dir)
                        || !dir.is_dir()
                        || (!self.commands.live.contains_key(&id)
                            && !pending.contains(dir.as_path())))
                    .then_some(id)
                })
                .collect();
            for id in done {
                let (key, run) = self.draining.remove(&id).expect("selected above");
                self.finish_run(key, run)?;
            }
        }
        Ok(())
    }

    /// The second's work, and put what is written on disk, or in the round for the store to.
    pub(crate) fn sync(&mut self) -> io::Result<()> {
        self.pass()?;
        self.hand_over()
    }

    /// Put what is written on disk, or in the round for the store to.
    pub(crate) fn hand_over(&mut self) -> io::Result<()> {
        let draining = self.draining.values_mut().map(|(_, run)| run);
        for run in self.open.values_mut().chain(draining) {
            run.hand_over(&mut self.round.files)?;
        }
        self.settle_round()
    }

    /// The second's work while the disk is still at the last round: what is written waits with
    /// the kernel, for readers to see and to outlive this process.
    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.pass()?;
        let draining = self.draining.values_mut().map(|(_, run)| run);
        self.open
            .values_mut()
            .chain(draining)
            .try_for_each(Run::flush)
    }

    fn dir(&self, uid: u32, id: Id) -> PathBuf {
        self.root.join(uid.to_string()).join(id.to_string())
    }
}

/// Whether a closed run is still recent enough to link from its successor.
fn recent_run(age: Duration) -> bool {
    age < RUN_AGE
}

/// Where a command's standard output and error pointed, from the kernel's facts: none
/// where the kernel sent none, with the paths of the files that were `found`.
fn stdio(h: &ArgsHeader, found: &[Option<Named>; 2]) -> Vec<v1::Stdio> {
    use v1::stdio::Kind;
    if h.stdio.iter().all(|fact| *fact == StdioFact::default()) {
        return Vec::new();
    }
    (1u32..)
        .zip(h.stdio)
        .zip(found)
        .map(|((fd, fact), found)| {
            let kind = match u32::from(fact.mode) & libc::S_IFMT {
                _ if fact.file == 0 => Kind::Closed,
                libc::S_IFREG => Kind::File,
                libc::S_IFIFO => Kind::Pipe,
                libc::S_IFSOCK => Kind::Socket,
                libc::S_IFCHR => Kind::Char,
                _ => Kind::Other,
            };
            let path = found.as_ref().map(|found| found.path.clone());
            v1::Stdio {
                fd,
                kind: kind.into(),
                ino: fact.ino,
                fs_magic: fact.magic,
                path: path.unwrap_or_default(),
                append: fact.flags & STDIO_APPEND != 0,
                start: fact.start,
                same_as_fd1: fd == 2 && fact.file != 0 && fact.file == h.stdio[0].file,
            }
        })
        .collect()
}

/// A PID can already belong to someone else by the time even a fresh event
/// is drained. Pin the directory and match the launcher's kernel start time.
fn launcher_description(pid: u32, start_ns: u64) -> Option<(String, String)> {
    let dir = fs::File::open(format!("/proc/{pid}")).ok()?;
    let root = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let stat = fs::read(root.join("stat")).ok()?;
    if ttx_api::procfs::start_ticks(&stat)? != crate::mute::ticks(start_ns) {
        return None;
    }
    let comm = std::str::from_utf8(ttx_api::procfs::stat_parts(&stat)?.0)
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| !ttx_api::hidden(*c))
        .collect();
    let exe = fs::read_link(root.join("exe"))
        .ok()
        .and_then(launcher_executable)
        .unwrap_or_default();
    Some((comm, exe))
}

/// A program mute can use this line for deletion. Never turn a path that
/// cannot be represented exactly in the note into another program's name.
fn launcher_executable(path: PathBuf) -> Option<String> {
    let path = path.into_os_string().into_string().ok()?;
    (!path.contains(['\n', '\r']) && !path.ends_with(" (deleted)")).then_some(path)
}

/// A rule drops what command `cid` of the run at `dir` wrote, and it ended at its exec,
/// perhaps long before: its output may be in the run's pack by now, where no unlink
/// reaches. The ledger's line for it, which every reader obeys at once and retention's
/// next pass takes the row by. Only where the pack has it (or cannot say), or some of it is
/// on its way to a file still, which could be packed before that is dropped: the ledger is
/// not written for what was only ever a file. The packer may hold the file it has read and
/// not yet written its row: it takes its own row back when it finds the file gone before
/// it unlinks it (P72).
fn forget_packed(
    dir: &Path,
    cid: u64,
    from: ttx_log::unsearchable::At,
    on_its_way: bool,
    now_ns: u64,
) -> io::Result<()> {
    // Its two rows asked for, not the run's every row listed: this is the capture thread.
    let packed = on_its_way
        || ttx_log::packs::Pack::open(dir).map_or(true, |pack| {
            pack.is_some_and(|pack| (0..2).any(|slot| pack.may_contain(cid, slot)))
        });
    let place = dir
        .parent()
        .zip(dir.file_name().and_then(|name| name.to_str()));
    let (true, Some((parent, name))) = (packed, place) else {
        return Ok(());
    };
    // By no one: a rule's. Not waited for on the disk, as the unlink is not.
    let removal = ttx_log::removals::Removal::output(
        name,
        cid,
        (from.0.to_bytes(), from.1),
        u32::MAX,
        now_ns,
    );
    ttx_log::removals::append(parent, &[removal], false)
}

/// Append `frame` to the run's segment. Returns where it went.
fn append(
    queue: Option<&Arc<Queue>>,
    run: &mut Run,
    frame: &v1::Frame,
) -> io::Result<ttx_log::unsearchable::At> {
    let payload = ttx_frame::encode(frame);
    let mut at = None;
    let segment = match &mut run.segment {
        Some(segment) => segment,
        None => {
            let mut segment = Rotating::open_through(queue, &run.dir)?;
            segment.leave_syncs();
            run.segment.insert(segment)
        }
    };
    segment.append_with(
        frame.time.map(|t| t.unix_ns / 1_000_000),
        &payload,
        |segment, offset| {
            at = Some((segment, offset));
            Ok(())
        },
    )?;
    run.bytes += payload.len() as u64;
    Ok(at.expect("an appended frame has a place"))
}

/// List real child directories without following symbolic links.
fn directories(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .map(|entry| entry.path())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_bpf_event::ARGS_VERSION;

    fn header(tgid: u32, ppid: u32, parent_start_ns: u64) -> ArgsHeader {
        ArgsHeader {
            version: ARGS_VERSION,
            len: 0,
            ts_ns: 0,
            pid: tgid,
            tgid,
            total: 0,
            uid: 1000,
            ppid,
            pgid: tgid,
            sid: tgid,
            rules: 0,
            parent_start_ns,
            parent_tty: 0,
            session_slice: 0,
            cid: 0,
            stdio: [StdioFact::default(); 2],
        }
    }

    fn time(unix_ns: u64) -> v1::Time {
        v1::Time {
            mono_ns: unix_ns,
            unix_ns,
        }
    }

    fn process(tgid: u32) -> v1::Process {
        v1::Process {
            pid: tgid,
            tgid,
            ..Default::default()
        }
    }

    /// The frames of a run directory, oldest segment first.
    fn frames(dir: &Path) -> Vec<Body> {
        let mut segments: Vec<PathBuf> = fs::read_dir(dir)
            .expect("run directory")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|e| e == "seg"))
            .collect();
        segments.sort();
        segments
            .iter()
            .flat_map(|segment| ttx_log::Reader::open(segment).expect("segment"))
            .filter_map(|payload| ttx_frame::decode(&payload.expect("frame")).ok()?.body)
            .collect()
    }

    fn run_dirs(root: &Path, uid: u32) -> Vec<PathBuf> {
        directories(&root.join("runs").join(uid.to_string()))
    }

    /// A user's runs of one launcher, those still holding their frames, oldest first by the
    /// time on their run frame (ids minted in one millisecond do not sort by when).
    fn runs_of(root: &Path, uid: u32, launcher: (u32, u64)) -> Vec<PathBuf> {
        let mut found: Vec<(u64, PathBuf)> = run_dirs(root, uid)
            .into_iter()
            .filter(|dir| !tombstone::is_tombstoned(dir))
            .filter_map(|dir| {
                let segment = fs::read_dir(&dir)
                    .ok()?
                    .flatten()
                    .map(|entry| entry.path())
                    .find(|path| path.extension().is_some_and(|e| e == "seg"))?;
                let first = ttx_log::Reader::open(&segment).ok()?.next()?.ok()?;
                let frame = ttx_frame::decode(&first).ok()?;
                match frame.body? {
                    Body::Run(run) if (run.launcher_pid, run.launcher_start_ns) == launcher => {
                        Some((frame.time?.unix_ns, dir))
                    }
                    _ => None,
                }
            })
            .collect();
        found.sort();
        found.into_iter().map(|(_, dir)| dir).collect()
    }

    #[test]
    fn a_launchers_commands_share_a_run_that_its_exit_seals_and_its_next_command_continues() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let args = |runs: &mut Runs, tgid, ppid, start, area: &[u8]| {
            let mut h = header(tgid, ppid, start);
            h.len = area.len() as u32;
            h.total = h.len;
            runs.args(time(u64::from(tgid)), &h, area, false, None)
                .expect("args")
        };
        // Two launchers, two runs; the first frame of each says which launcher it is.
        assert_eq!(args(&mut runs, 10, 5, 77, b"cargo\0test\0"), 2);
        assert_eq!(args(&mut runs, 11, 5, 77, b"git\0status\0"), 1);
        assert_eq!(args(&mut runs, 20, 6, 88, b"ls\0"), 2);
        // A number reused by another process is another launcher.
        assert_eq!(args(&mut runs, 30, 5, 99, b"true\0"), 2);
        assert_eq!(runs.exit(time(40), &process(10), 3 << 8).expect("exit"), 1);
        // An exit nothing recorded is nothing here.
        assert_eq!(runs.exit(time(41), &process(999), 0).expect("exit"), 0);
        runs.sync().expect("sync");
        assert_eq!(run_dirs(root.path(), 1000).len(), 3);
        let of = |launcher| runs_of(root.path(), 1000, launcher)[0].clone();
        let dirs = [of((5, 77)), of((6, 88)), of((5, 99))];
        let first = frames(&dirs[0]);
        let Body::Run(run) = &first[0] else {
            panic!("a run opens with its run frame");
        };
        assert_eq!(
            (
                run.uid,
                run.launcher_pid,
                run.launcher_start_ns,
                run.boot_id.as_str()
            ),
            (1000, 5, 77, "boot")
        );
        assert!(run.continues.is_empty() && run.terminal.is_empty());
        let texts: Vec<Vec<String>> = first
            .iter()
            .filter_map(|body| match body {
                Body::Args(a) => Some(a.argv.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, [vec!["cargo", "test"], vec!["git", "status"]]);
        assert!(matches!(&first[3], Body::Exit(e) if e.exit_code == 3 << 8
            && e.process.as_ref().is_some_and(|p| p.tgid == 10)));
        assert!(dirs.iter().all(|dir| !dir.join(CLOSED).exists()));

        // The launcher exits, but its outstanding commands still own their exits.
        runs.exit(time(50), &process(5), 0).expect("exit");
        assert!(!dirs[0].join(CLOSED).exists() && !dirs[2].join(CLOSED).exists());
        assert!(!dirs[1].join(CLOSED).exists());
        assert_eq!(runs.exit(time(51), &process(11), 0).expect("exit"), 1);
        runs.sync().unwrap();
        assert!(dirs[0].join(CLOSED).is_file());
        // The same launcher again (it had not exited after all): another run, naming the last.
        assert_eq!(args(&mut runs, 12, 5, 77, b"make\0"), 2);
        runs.sync().expect("sync");
        assert_eq!(run_dirs(root.path(), 1000).len(), 4);
        let Body::Run(next) = &frames(&runs_of(root.path(), 1000, (5, 77))[1])[0] else {
            panic!("run frame");
        };
        assert_eq!(next.continues, run.id);
    }

    #[test]
    fn a_restart_seals_what_was_open_and_a_deleted_run_is_left_alone() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let h = header(10, 5, 77);
        runs.args(time(1), &h, b"", false, None).expect("args");
        runs.args(time(2), &header(20, 6, 88), b"", false, None)
            .expect("args");
        runs.sync().expect("sync");
        let dirs = [
            runs_of(root.path(), 1000, (5, 77))[0].clone(),
            runs_of(root.path(), 1000, (6, 88))[0].clone(),
        ];
        tombstone::bury(&dirs[1], "deleted\n").expect("bury");
        let staged = dirs[0].join(crate::piped::READBACK);
        fs::write(&staged, b"partial readback").expect("stage");
        drop(runs);
        let mut runs = Runs::open(root.path(), "boot".into()).expect("reopen");
        assert!(!staged.exists());
        assert!(dirs[0].join(CLOSED).is_file());
        assert!(
            !dirs[1].join(CLOSED).exists(),
            "a tombstone is all a deleted run has"
        );
        // Open again, deleted from under the daemon: the next command goes to a new run.
        runs.args(time(3), &h, b"", false, None).expect("args");
        runs.sync().expect("sync");
        let open = runs_of(root.path(), 1000, (5, 77))[1].clone();
        tombstone::bury(&open, "deleted\n").expect("bury");
        runs.args(time(4), &h, b"", false, None).expect("args");
        assert_eq!(run_dirs(root.path(), 1000).len(), 4);
        assert!(!open.join(CLOSED).exists());
    }

    #[test]
    fn restart_seals_real_runs_and_skips_linked_directories() {
        let root = tempfile::tempdir().expect("store");
        let owned_runs = root.path().join("runs/1000");
        let real_run = owned_runs.join("real");
        fs::create_dir_all(&real_run).expect("real run");

        let external = tempfile::tempdir().expect("external store");
        let external_run = external.path().join("elsewhere");
        fs::create_dir(&external_run).expect("external run");
        std::os::unix::fs::symlink(&external_run, owned_runs.join("linked")).expect("run link");
        std::os::unix::fs::symlink(external.path(), root.path().join("runs/1001"))
            .expect("owner link");

        Runs::open(root.path(), "boot".into()).expect("reopen");

        assert!(real_run.join(CLOSED).is_file());
        assert!(!external_run.join(CLOSED).exists());
    }

    #[test]
    fn a_run_says_where_it_was_recorded_and_for_which_user_by_name() {
        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        // Root's uid: the one name every host has.
        let mut h = header(std::process::id(), 5, 7);
        h.uid = 0;
        let here = v1::Origin {
            machine: Id::from_u128(9).to_bytes().to_vec(),
            host: "here".into(),
            user: String::new(),
        };
        runs.origin = Some(here.clone());
        let argv = b"example\0";
        h.len = argv.len() as u32;
        h.total = h.len;
        runs.args(time(1), &h, argv, true, None)
            .expect("record command");
        runs.sync().expect("publish run");
        let frames = frames(&run_dirs(root.path(), 0)[0]);
        let Body::Run(run) = &frames[0] else {
            panic!("a run frame first");
        };
        assert_eq!(
            run.origin,
            Some(v1::Origin {
                user: "root".into(),
                ..here
            })
        );
    }

    #[test]
    fn a_launcher_note_never_changes_the_program_a_deletion_would_match() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            launcher_executable("/a path/bin".into()).as_deref(),
            Some("/a path/bin")
        );
        for path in ["/bin/tool\nname", "/bin/tool\r", "/bin/tool (deleted)"] {
            assert_eq!(launcher_executable(path.into()), None);
        }
        let invalid = std::ffi::OsStr::from_bytes(b"/bin/tool\xff");
        assert_eq!(launcher_executable(invalid.into()), None);
    }

    #[test]
    fn launch_metadata_respects_freshness_and_requires_a_launcher_identity() {
        let pid = std::process::id();
        let comm: String = fs::read_to_string(format!("/proc/{pid}/comm"))
            .expect("command name")
            .trim()
            .chars()
            .filter(|ch| !ttx_api::hidden(*ch))
            .collect();
        let cwd = fs::read_link(format!("/proc/{pid}/cwd")).expect("working directory");
        let exe = fs::read_link(format!("/proc/{pid}/exe")).expect("executable");
        // SAFETY: sysconf reads a constant.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let started =
            crate::live::start_ticks(pid).expect("test process lifetime") * (1_000_000_000 / hz);
        let terminal = Id::from_u128(5);
        for (parent, start, fresh) in [
            (pid, started, true),
            (pid, started, false),
            (pid, started + 1_000_000_000, true),
            (pid, 0, true),
            (0, 7, true),
        ] {
            let root = tempfile::tempdir().expect("store");
            let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
            let mut h = header(pid, parent, start);
            let argv = b"example\0";
            h.len = argv.len() as u32;
            h.total = h.len;
            runs.args(
                time(1),
                &h,
                argv,
                fresh,
                Some((
                    v1::TtyRef {
                        tty_ptr: 2,
                        index: 3,
                    },
                    Some(terminal),
                )),
            )
            .expect("record command");
            runs.sync().expect("publish run");
            let dirs = run_dirs(root.path(), 1000);
            let dir = &dirs[0];
            let frames = frames(dir);
            let [Body::Run(run), Body::Args(args)] = frames.as_slice() else {
                panic!("expected run and argument frames");
            };
            let identified = parent != 0 && start != 0;
            assert_eq!(run.launcher_pid, if identified { parent } else { 0 });
            assert_eq!(run.launcher_start_ns, if identified { start } else { 0 });
            assert_eq!(run.launcher_tty.is_some(), identified);
            assert_eq!(
                run.terminal,
                if identified {
                    terminal.to_bytes().to_vec()
                } else {
                    Vec::new()
                }
            );
            let verified = identified && fresh && start == started;
            assert_eq!(run.launcher_comm, if verified { &comm } else { "" });
            let note = fs::read_to_string(dir.join(LAUNCHER)).expect("launcher note");
            assert_eq!(
                note.lines().nth(2),
                Some(if verified {
                    exe.to_str().expect("executable path")
                } else {
                    ""
                })
            );
            assert_eq!(
                args.cwd,
                if fresh {
                    cwd.to_str().expect("working directory path")
                } else {
                    ""
                }
            );
            assert_eq!(args.argv, ["example"]);
            assert!(!args.cut);
        }
    }

    #[test]
    fn a_process_that_holds_a_session_is_no_run() {
        let started = |ttx: fn() -> Option<&'static Path>, fresh, area: &[u8]| {
            let root = tempfile::tempdir().expect("tempdir");
            let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
            runs.ttx = ttx;
            let mut h = header(std::process::id(), 5, 77);
            h.len = area.len() as u32;
            h.total = h.len;
            runs.args(time(1), &h, area, fresh, None).expect("args");
            run_dirs(root.path(), 1000).len()
        };
        let this = || Some(Path::new("/proc/self/exe"));
        let host = b"/usr/bin/ttx\0__session\0ops\0--\0";
        assert_eq!(started(this, true, host), 0, "the session's host");
        let unnamed = b"ttx\0__session\0\0--\0";
        assert_eq!(started(this, true, unnamed), 0, "one with no name");
        let given = b"ttx\0__session\0build\0--\0make\0-j8\0";
        assert_eq!(started(this, true, given), 0, "one given a command");
        for (why, ttx, fresh, area) in [
            (
                "another file by that name",
                (|| Some(Path::new("/dev/null"))) as fn() -> _,
                true,
                host.as_slice(),
            ),
            ("no ttx to compare with", || None, true, host),
            ("too late to ask what it runs", this, false, host),
            ("another ttx command", this, true, b"ttx\0exec\0__session\0"),
            (
                "an older ttx, whose recording lacks the arguments",
                || Some(Path::new("/dev/null")),
                true,
                b"ttx\0__session\0build\0--\0make\0-j8\0",
            ),
            ("no arguments", this, true, b"ttx\0"),
        ] {
            assert_eq!(started(ttx, fresh, area), 1, "{why}");
        }
    }

    #[test]
    fn a_session_recorded_elsewhere_keeps_its_run() {
        for (spool, expected) in [(None, 0), (Some("/elsewhere"), 1)] {
            let mut program = std::process::Command::new("/usr/bin/sleep");
            program.arg("60").env_remove("TTX_SPOOL");
            if let Some(spool) = spool {
                program.env("TTX_SPOOL", spool);
            }
            let mut host = program.spawn().expect("sleep");
            let root = tempfile::tempdir().expect("tempdir");
            let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
            runs.ttx = || Some(Path::new("/usr/bin/sleep"));
            let area = b"ttx\0__session\0build\0--\0make\0";
            let mut h = header(host.id(), 5, 77);
            h.len = area.len() as u32;
            h.total = h.len;
            runs.args(time(1), &h, area, true, None).expect("args");
            let kept = run_dirs(root.path(), 1000).len();
            host.kill().expect("kill");
            host.wait().expect("wait");
            assert_eq!(kept, expected, "TTX_SPOOL {spool:?}");
        }
    }

    #[test]
    fn a_muted_launchers_session_is_still_marked() {
        let root = tempfile::tempdir().expect("tempdir");
        let start = 1_000_000_000;
        let ticks = crate::mute::ticks(start);
        fs::write(
            root.path().join("muted"),
            format!("process boot 5 {ticks} fixture\n"),
        )
        .expect("mute");
        let mutes = crate::mute::Mutes::load(root.path(), "boot");
        mutes.check_loaded().expect("mutes");
        let mutes = std::sync::Arc::new(std::sync::Mutex::new(mutes));
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.ttx = || Some(Path::new("/proc/self/exe"));
        runs.mutes = Some(mutes.clone());
        let me = std::process::id();
        let host = b"ttx\0__session\0\0--\0";
        runs.args(time(1), &header(me, 5, start), host, true, None)
            .expect("args");
        assert!(mutes.lock().expect("mutes").darken.contains(&me));
        assert!(run_dirs(root.path(), 1000).is_empty());
    }

    #[test]
    fn a_recorded_command_that_becomes_a_sessions_host_keeps_its_frames() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.ttx = || Some(Path::new("/proc/self/exe"));
        let h = header(std::process::id(), 5, 77);
        for area in [b"sh\0".as_slice(), b"ttx\0__session\0\0--\0"] {
            assert!(runs.args(time(1), &h, area, true, None).expect("args") > 0);
        }
    }

    #[test]
    fn a_runs_command_registers_its_pipe_for_output_capture() {
        use ttx_log::piped::{Found, find};

        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.piped = Some(crate::piped::Piped::new(256));
        let mut command = header(10, 5, 77);
        command.cid = 89;
        command.stdio[0] = StdioFact {
            file: 1,
            mode: libc::S_IFIFO as u16,
            ..StdioFact::default()
        };
        runs.args(time(1), &command, b"", false, None)
            .expect("record command");
        let output = runs.piped.as_mut().expect("pipe capture");
        output.data(2, command.cid, 0, 0, b"stdout");
        output.end(3, command.cid, 0, 6);
        let recordings = run_dirs(root.path(), 1000);
        let [recording] = recordings.as_slice() else {
            panic!("expected one run");
        };
        let Found::Piped(kept) = find(recording, command.cid, 0) else {
            panic!("missing command output");
        };
        assert_eq!(kept.kept(), 6);
        assert_eq!(kept.seen(), Some(6));
        assert_eq!(kept.text(|_| panic!("unexpected gap")), b"stdout");
    }

    /// A command started on a pipe, as the kernel tells it, held to `rules`, named `argv`.
    fn piped_command(tgid: u32, cid: u64, rules: u32) -> ArgsHeader {
        let mut command = header(tgid, 5, 77);
        command.cid = cid;
        command.rules = rules;
        command.stdio[0] = StdioFact {
            file: 1,
            mode: libc::S_IFIFO as u16,
            ..StdioFact::default()
        };
        command
    }

    // Keep a real process lifetime so sync cannot classify the fixture as exited.
    fn paused_command(root: &Path) -> PathBuf {
        let mut runs = Runs::new(root, "boot".into());
        runs.piped = Some(crate::piped::Piped::new(8));
        let h = piped_command(std::process::id(), 89, 0);
        runs.args(time(89), &h, b"sh\0", false, None).unwrap();
        runs.piped.as_mut().unwrap().data(90, 89, 0, 0, b"abcdefgh");
        runs.pause(Some((11, 7)), &Default::default()).unwrap();
        runs.sync().unwrap();
        run_dirs(root, 1000).pop().unwrap()
    }

    #[test]
    fn an_idle_stop_does_not_authorize_a_stale_handoff() {
        let root = tempfile::tempdir().unwrap();
        let mut runs = Runs::new(root.path(), "boot".into());
        fs::write(root.path().join("command-handoff-v1"), b"previous").unwrap();
        assert!(runs.pause(None, &Default::default()).is_err());
        assert!(runs.pause(Some((11, 7)), &Default::default()).is_err());
        runs.piped = Some(crate::piped::Piped::new(8));
        assert!(runs.pause(Some((11, 7)), &Default::default()).is_err());
    }

    #[test]
    fn a_stale_handoff_blocks_a_clean_stop_but_keeps_current_bytes() {
        use ttx_log::piped::{self, Kind};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("command-handoff-v1");
        fs::write(&path, b"previous").unwrap();
        let mut runs = Runs::new(root.path(), "boot".into());
        runs.piped = Some(crate::piped::Piped::new(8));
        let h = piped_command(std::process::id(), 89, 0);
        runs.args(time(89), &h, b"sh\0", false, None).unwrap();
        runs.piped.as_mut().unwrap().data(90, 89, 0, 0, b"abcdefgh");
        assert_eq!(
            runs.pause(Some((11, 7)), &Default::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        runs.sync().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"previous");
        let dir = run_dirs(root.path(), 1000).pop().unwrap();
        let kept = piped::read(&piped::path(&dir, 89, 0)).unwrap();
        assert_eq!(kept.text(|_| panic!("unexpected gap")), b"abcdefgh");
        assert_eq!(kept.end.unwrap().kind, Kind::Cut);
        assert_eq!(runs.piped.as_ref().unwrap().unended, (1, 0));
    }

    #[test]
    fn handoff_lists_only_fields_that_were_visible_before_the_pause() {
        let pid = std::process::id();
        let start = crate::live::start_ticks(pid).unwrap();
        let census = |name: &str| {
            let mut live = crate::live::Live::default();
            let line =
                format!("{pid} ({name}) S 1 7 7 34817 -1 0 0 0 0 0 0 0 0 0 0 0 0 88 {start} 111");
            live.learn(pid, line.as_bytes());
            live
        };
        for (hidden, previous, current, expected) in [
            (false, "old", "old", Image::Census(start)),
            (false, "old", "other", Image::Unknown),
            (true, "old", "old", Image::Unknown),
            (false, "old\u{fffd}", "old\u{fffd}", Image::Unknown),
        ] {
            let root = tempfile::tempdir().unwrap();
            let new = || {
                let mut runs = Runs::new(root.path(), "boot".into());
                runs.piped = Some(crate::piped::Piped::new(8));
                runs
            };
            let mut runs = new();
            let h = piped_command(pid, 89, if hidden { RULE_NOT_SEARCHABLE } else { 0 });
            runs.args(time(89), &h, b"command\0", false, None).unwrap();
            if !hidden {
                runs.commands.shared().members.get_mut(&pid).unwrap().image = Image::Census(start);
            }
            let live = std::sync::Arc::new(std::sync::Mutex::new(census(previous)));
            runs.pause(Some((11, 7)), &live).unwrap();
            runs.sync().unwrap();
            drop(runs);

            let mut runs = new();
            assert_eq!(
                runs.recover(Some((11, 7)), &census(current)).unwrap(),
                (1, 1)
            );
            assert_eq!(runs.commands.shared().members[&pid].image, expected);
            assert_eq!(runs.first_command(pid), Some(89));
        }
    }

    #[test]
    fn a_handoff_keeps_its_tail_until_a_replacement_and_ends_exactly_once() {
        use ttx_log::piped::{self, Kind};
        let root = tempfile::tempdir().unwrap();
        let dir = paused_command(root.path());
        let file = piped::path(&dir, 89, 0);
        let saved = fs::read(&file).unwrap();
        let checkpoint = fs::read(root.path().join("command-handoff-v1")).unwrap();
        assert!(!checkpoint.windows(8).any(|s| s == b"abcdefgh"));
        for repeat in [true, false] {
            let mut runs = Runs::new(root.path(), "boot".into());
            runs.piped = Some(crate::piped::Piped::new(8));
            assert_eq!(
                runs.recover(Some((11, 7)), &Default::default()).unwrap(),
                (1, 1)
            );
            assert!(!root.path().join("command-handoff-v1").exists());
            assert_eq!(
                fs::read(&file).unwrap(),
                saved,
                "a failed startup must keep the suffix"
            );
            assert!(!dir.join(CLOSED).exists());
            assert_eq!(
                fs::read_dir(&dir)
                    .unwrap()
                    .flatten()
                    .filter(|f| f.path().extension().is_some_and(|e| e == "seg"))
                    .count(),
                1
            );
            if repeat {
                runs.pause(Some((11, 7)), &Default::default()).unwrap();
                runs.sync().unwrap();
                continue;
            }
            let output = runs.piped.as_mut().unwrap();
            output.data(91, 89, 0, 8, b"ij");
            output.end(92, 89, 0, 10);
            runs.exit(time(92), &process(std::process::id()), 0)
                .unwrap();
            runs.sync().unwrap();
            let p = piped::read(&file).unwrap();
            assert_eq!(p.text(|n| format!("[{n}]").into_bytes()), b"abcd[2]ghij");
            assert_eq!(p.end.unwrap().kind, Kind::End);
            assert!(dir.join(CLOSED).exists());
            assert_eq!(runs.piped.as_ref().unwrap().unended, (0, 0));
            assert_eq!(
                frames(&dir)
                    .iter()
                    .filter(|b| matches!(b, Body::Exit(_)))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn a_different_generation_or_budget_leaves_an_unconfirmed_end() {
        use ttx_log::piped::{self, Kind};
        for (boot, generation, limit) in [
            ("boot", None, 8),
            ("other", Some((11, 7)), 8),
            ("boot", Some((12, 7)), 8),
            ("boot", Some((11, 8)), 8),
            ("boot", Some((11, 7)), 16),
        ] {
            let root = tempfile::tempdir().unwrap();
            let dir = paused_command(root.path());
            let mut runs = Runs::new(root.path(), boot.into());
            runs.piped = Some(crate::piped::Piped::new(limit));
            assert_eq!(
                runs.recover(generation, &Default::default()).unwrap(),
                (0, 1)
            );
            let p = piped::read(&piped::path(&dir, 89, 0)).unwrap();
            assert_eq!(p.text(|_| panic!("unexpected gap")), b"abcdefgh");
            assert_eq!(p.end.unwrap().kind, Kind::Cut);
            assert!(dir.join(CLOSED).exists());
            assert_eq!(runs.piped.as_ref().unwrap().unended, (1, 0));
        }
    }

    #[test]
    fn a_handoff_cannot_resurrect_deleted_expired_sealed_or_changed_files() {
        use ttx_log::piped::{self, Kind};
        for (reason, left) in [
            ("deleted", None),
            ("expired", None),
            ("closed", None),
            ("changed", Some(&b""[..])),
            ("corrupt", Some(b"abcdefgh")),
        ] {
            let root = tempfile::tempdir().unwrap();
            let dir = paused_command(root.path());
            let file = piped::path(&dir, 89, 0);
            match reason {
                "deleted" => tombstone::bury(&dir, "gone").unwrap(),
                "expired" => fs::rename(&file, tombstone::expired_marker(&file)).unwrap(),
                "closed" => Seal::now(dir.clone()).put().unwrap(),
                "changed" => fs::write(&file, b"torn").unwrap(),
                _ => fs::write(root.path().join("command-handoff-v1"), b"broken").unwrap(),
            }
            let before = fs::read(&file).ok();
            let mut runs = Runs::new(root.path(), "boot".into());
            runs.piped = Some(crate::piped::Piped::new(8));
            assert_eq!(
                runs.recover(Some((11, 7)), &Default::default()).unwrap().0,
                0,
                "{reason}"
            );
            let output = runs.piped.as_mut().unwrap();
            output.data(91, 89, 0, 8, b"ij");
            assert_eq!(output.strays, 1, "{reason}");
            let Some(left) = left else {
                assert_eq!(fs::read(&file).ok(), before, "{reason}");
                continue;
            };
            // What nobody goes on with is given an end, and no more.
            let p = piped::read(&file).unwrap();
            assert_eq!(p.text(|_| panic!("unexpected gap")), left, "{reason}");
            assert_eq!(p.end.unwrap().kind, Kind::Cut, "{reason}");
        }
    }

    #[test]
    fn a_stricter_exec_after_handoff_still_hides_the_original_command() {
        let root = tempfile::tempdir().unwrap();
        let dir = paused_command(root.path());
        let mut runs = Runs::new(root.path(), "boot".into());
        runs.piped = Some(crate::piped::Piped::new(8));
        assert_eq!(
            runs.recover(Some((11, 7)), &Default::default()).unwrap(),
            (1, 1)
        );
        let first = runs.commands.starts[&std::process::id()].1;
        let h = piped_command(std::process::id(), 90, RULE_NO_OUTPUT | RULE_NOT_SEARCHABLE);
        runs.args(time(90), &h, b"held\0", false, None).unwrap();
        assert!(!ttx_log::piped::path(&dir, 89, 0).exists());
        assert!(ttx_log::unsearchable::Unsearchable::read(&dir).hides(first));
    }

    #[test]
    fn a_suppressed_exec_after_handoff_still_honors_stricter_rules() {
        let root = tempfile::tempdir().unwrap();
        let dir = paused_command(root.path());
        fs::write(root.path().join("muted"), b"program\n").unwrap();
        let mut runs = Runs::new(root.path(), "boot".into());
        runs.piped = Some(crate::piped::Piped::new(8));
        runs.mutes = Some(std::sync::Arc::new(std::sync::Mutex::new(
            crate::mute::Mutes::load(root.path(), "boot"),
        )));
        assert_eq!(
            runs.recover(Some((11, 7)), &Default::default()).unwrap(),
            (1, 1)
        );
        let first = runs.commands.starts[&std::process::id()].1;
        let h = piped_command(std::process::id(), 90, RULE_NO_OUTPUT | RULE_NOT_SEARCHABLE);
        assert_eq!(runs.args(time(90), &h, b"muted\0", false, None).unwrap(), 0);
        assert!(!ttx_log::piped::path(&dir, 89, 0).exists());
        assert!(ttx_log::unsearchable::Unsearchable::read(&dir).hides(first));
    }

    #[test]
    fn a_command_a_rule_holds_by_its_file_has_its_arguments_recorded_and_no_output_kept() {
        use ttx_bpf_event::{RULE_DESCENDANTS, RULE_NO_OUTPUT};
        use ttx_log::piped::{Found, find};

        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.piped = Some(crate::piped::Piped::new(256));
        // Named nothing like the program: the kernel matched the file it runs.
        let held = piped_command(10, 89, RULE_NO_OUTPUT | RULE_DESCENDANTS);
        runs.args(time(1), &held, b"innocent\0--secret\0", false, None)
            .expect("record held command");
        // Named as the program, but another file: not held, and followed.
        let other = piped_command(11, 90, 0);
        runs.args(time(2), &other, b"aws\0s3\0", false, None)
            .expect("record other command");
        let piped = runs.piped.as_mut().expect("pipe capture");
        for cid in [89, 90] {
            piped.data(3, cid, 0, 0, b"secret");
            piped.end(4, cid, 0, 6);
        }
        assert_eq!(
            piped.strays, 2,
            "the held command's chunk and end belong to nothing"
        );
        runs.sync().expect("sync");
        let [dir] = run_dirs(root.path(), 1000).try_into().expect("one run");
        assert!(matches!(find(&dir, 89, 0), Found::None));
        assert!(matches!(find(&dir, 90, 0), Found::Piped(_)));
        let argv: Vec<Vec<String>> = frames(&dir)
            .into_iter()
            .filter_map(|body| match body {
                Body::Args(a) => Some(a.argv),
                _ => None,
            })
            .collect();
        assert_eq!(argv, [vec!["innocent", "--secret"], vec!["aws", "s3"]]);
    }

    #[test]
    fn a_rule_found_at_an_exec_in_place_drops_what_was_kept_from_its_runs_pack_too() {
        use ttx_bpf_event::{RULE_NO_OUTPUT, RULE_NOT_SEARCHABLE};
        use ttx_log::piped::{Found, find};

        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.piped = Some(crate::piped::Piped::new(256));
        runs.args(time(1), &piped_command(10, 89, 0), b"sh\0", false, None)
            .expect("shell");
        let piped = runs.piped.as_mut().expect("pipe capture");
        piped.data(2, 89, 0, 0, b"hi\n");
        piped.end(3, 89, 0, 3);
        let [dir] = run_dirs(root.path(), 1000).try_into().expect("one run");
        // Ended, and packed before the held program is exec'd in its place.
        let loose = dir.join("89-0.out");
        let (pack, id) = ttx_log::packs::place(&dir).expect("place");
        let db = ttx_log::packs::writer(&pack).expect("writer");
        ttx_log::packs::insert(&db, &id, 89, 0, 3, &fs::read(&loose).expect("loose"))
            .expect("insert");
        fs::remove_file(&loose).expect("unlink");
        assert!(matches!(find(&dir, 89, 0), Found::Piped(_)));
        let held = piped_command(10, 90, RULE_NO_OUTPUT | RULE_NOT_SEARCHABLE);
        runs.args(time(3), &held, b"vault\0read\0x\0", false, None)
            .expect("exec in place");
        // No reader gives it from then, and retention's next pass takes the row.
        assert_eq!(find(&dir, 89, 0), Found::Removed);
        ttx_log::packs::Levelling::default()
            .pass(root.path())
            .expect("level");
        assert_eq!(ttx_log::packs::packed(&dir).expect("packed"), []);
    }

    #[test]
    fn a_rule_found_at_an_exec_in_place_drops_what_was_kept_and_marks_the_command_from_its_start() {
        use ttx_bpf_event::{RULE_NO_OUTPUT, RULE_NOT_SEARCHABLE};
        use ttx_log::piped::{Found, find};
        use ttx_log::unsearchable::Unsearchable;

        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.piped = Some(crate::piped::Piped::new(256));
        // `sh -c 'echo hi; exec vault read x'`: one command to the kernel, one cid.
        runs.args(time(1), &piped_command(10, 89, 0), b"sh\0", false, None)
            .expect("shell");
        runs.piped
            .as_mut()
            .expect("pipe capture")
            .data(2, 89, 0, 0, b"hi\n");
        runs.piped.as_mut().expect("pipe capture").flush();
        let [dir] = run_dirs(root.path(), 1000).try_into().expect("one run");
        assert!(dir.join("89-0.out").exists(), "written as it comes");
        // The kernel ends the shell's command there, and the held program is another to it.
        runs.piped.as_mut().expect("pipe capture").end(3, 89, 0, 3);
        let held = piped_command(10, 90, RULE_NO_OUTPUT | RULE_NOT_SEARCHABLE);
        runs.args(time(3), &held, b"vault\0read\0x\0", false, None)
            .expect("exec in place");
        assert!(
            matches!(find(&dir, 89, 0), Found::None),
            "what was kept goes"
        );
        let piped = runs.piped.as_mut().expect("pipe capture");
        piped.data(4, 90, 0, 0, b"token");
        assert_eq!(piped.strays, 1);
        runs.sync().expect("sync");
        let marks: Vec<bool> = frames(&dir)
            .into_iter()
            .filter_map(|body| match body {
                Body::Args(a) => Some(a.not_searchable),
                _ => None,
            })
            .collect();
        assert_eq!(marks, [false, true]);
        // The daemon's note names the command by its first frame, where it starts.
        let note = Unsearchable::read(&dir);
        assert!(note.hides_command(89) && note.hides_command(90));
        let first = frames_at(&dir)
            .into_iter()
            .find(|(_, body)| matches!(body, Body::Args(_)))
            .map(|(at, _)| at)
            .expect("first argument frame");
        assert!(note.hides(first));
    }

    /// The frames of a run directory's one segment, with where each is.
    fn frames_at(dir: &Path) -> Vec<(ttx_log::unsearchable::At, Body)> {
        let segment = fs::read_dir(dir)
            .expect("run directory")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|e| e == "seg"))
            .expect("a segment");
        let id: Id = segment
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse().ok())
            .expect("segment id");
        let mut reader = ttx_log::Reader::open(&segment).expect("segment");
        let mut out = Vec::new();
        loop {
            let offset = reader.offset();
            let Some(payload) = reader.next() else { break };
            if let Some(body) = ttx_frame::decode(&payload.expect("frame"))
                .ok()
                .and_then(|f| f.body)
            {
                out.push(((id, offset), body));
            }
        }
        out
    }

    #[test]
    fn only_a_fresh_command_keeps_a_file_descriptor_for_output_recovery() {
        use std::os::unix::fs::MetadataExt;
        use ttx_log::piped::{Found, find};

        for fresh in [false, true] {
            let root = tempfile::tempdir().expect("store");
            let out = tempfile::NamedTempFile::new().expect("output");
            fs::write(out.path(), b"output").expect("output bytes");
            let metadata = out.as_file().metadata().expect("output metadata");
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("5")
                .stdout(out.as_file().try_clone().expect("output descriptor"))
                .spawn()
                .expect("command holding the file");
            let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
            runs.piped = Some(crate::piped::Piped::new(256));
            let mut command = header(child.id(), 5, 77);
            command.uid = metadata.uid();
            command.cid = 89;
            command.stdio[0] = StdioFact {
                file: 1,
                ino: metadata.ino(),
                magic: 0xef53,
                mode: libc::S_IFREG as u16,
                ..StdioFact::default()
            };
            let archived = runs.args(time(1), &command, b"", fresh, None);
            child.kill().expect("stop fixture");
            child.wait().expect("reap fixture");
            archived.expect("record command");

            let output = runs.piped.as_mut().expect("pipe capture");
            output.end(3, command.cid, 0, 6);
            let recordings = run_dirs(root.path(), command.uid);
            let Found::Piped(kept) = find(&recordings[0], command.cid, 0) else {
                panic!("missing command output");
            };
            assert_eq!(kept.seen(), Some(6));
            assert_eq!(kept.kept(), if fresh { 6 } else { 0 });
        }
    }

    #[test]
    fn a_file_a_held_program_wrote_to_is_not_read_back_and_after_a_loss_none_is() {
        use std::os::unix::fs::MetadataExt;
        use ttx_log::piped::{Found, find};

        // Told of the held program for this command, or of a lost notice for any.
        for whose in [Some(89), None] {
            let root = tempfile::tempdir().expect("store");
            let out = tempfile::NamedTempFile::new().expect("output");
            fs::write(out.path(), b"secret").expect("what the held program wrote");
            let metadata = out.as_file().metadata().expect("output metadata");
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("5")
                .stdout(out.as_file().try_clone().expect("output descriptor"))
                .spawn()
                .expect("command holding the file");
            let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
            runs.piped = Some(crate::piped::Piped::new(256));
            let mut command = header(child.id(), 5, 77);
            command.uid = metadata.uid();
            command.cid = 89;
            command.stdio[0] = StdioFact {
                file: 1,
                ino: metadata.ino(),
                magic: 0xef53,
                mode: libc::S_IFREG as u16,
                ..StdioFact::default()
            };
            let archived = runs.args(time(1), &command, b"", true, None);
            child.kill().expect("stop fixture");
            child.wait().expect("reap fixture");
            archived.expect("record command");
            let output = runs.piped.as_mut().expect("pipe capture");
            output.not_read_back(whose);
            output.end(3, command.cid, 0, 6);
            let recordings = run_dirs(root.path(), command.uid);
            let Found::Piped(kept) = find(&recordings[0], command.cid, 0) else {
                panic!("missing command output");
            };
            assert_eq!((kept.seen(), kept.kept()), (Some(6), 0), "{whose:?}");
        }
    }

    #[test]
    fn what_a_recorded_command_starts_joins_that_commands_run() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        // An agent (5) starts a shell (10), which starts a build (11), which starts a tool (12).
        for (tgid, ppid, start) in [(10, 5, 77), (11, 10, 500), (12, 11, 600)] {
            runs.args(
                time(u64::from(tgid)),
                &header(tgid, ppid, start),
                b"",
                false,
                None,
            )
            .expect("args");
        }
        // Once the shell has exited, what was its child is a launcher like any other.
        runs.exit(time(20), &process(10), 0).expect("exit");
        runs.args(time(21), &header(13, 10, 500), b"", false, None)
            .expect("args");
        runs.sync().expect("sync");
        assert_eq!(run_dirs(root.path(), 1000).len(), 2);
        let agents = frames(&runs_of(root.path(), 1000, (5, 77))[0]);
        let parents: Vec<(u32, u32)> = agents
            .iter()
            .filter_map(|body| match body {
                Body::Args(a) => Some((a.tgid, a.ppid)),
                _ => None,
            })
            .collect();
        assert_eq!(parents, [(10, 5), (11, 10), (12, 11)]);
        assert_eq!(runs_of(root.path(), 1000, (10, 500)).len(), 1);
    }

    #[test]
    fn a_rule_can_hide_a_running_command_without_losing_its_exit_route() {
        for suppressed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut runs = Runs::open(root.path(), "boot".into()).unwrap();
            let mut command = piped_command(10, 100, RULE_NO_OUTPUT);
            command.ts_ns = 100;
            runs.args(
                time(1),
                &command,
                b"ordinary\0--token\0private-value\0",
                false,
                None,
            )
            .unwrap();
            assert_eq!(runs.commands.shared().members[&10].image, Image::Exec(100));
            assert_eq!(
                runs.commands.shared().members[&10].preview.as_deref(),
                Some("ordinary --token '(hidden)'")
            );
            if suppressed {
                fs::write(root.path().join("muted"), b"program\n").unwrap();
                runs.mutes = Some(std::sync::Arc::new(std::sync::Mutex::new(
                    crate::mute::Mutes::load(root.path(), "boot"),
                )));
            }
            command.ts_ns = 101;
            command.rules = RULE_NOT_SEARCHABLE;
            runs.args(time(2), &command, b"held\0", false, None)
                .unwrap();
            assert_eq!(runs.commands.shared().members[&10].image, Image::Unknown);
            assert!(runs.commands.shared().members[&10].preview.is_none());
            assert_eq!(runs.exit(time(3), &process(10), 0).unwrap(), 1);
        }
    }

    #[test]
    fn a_preview_never_splits_a_code_point_or_exceeds_its_budget() {
        assert_eq!(
            preview(&["echo".into(), "a b".into(), "".into()]).as_deref(),
            Some("echo 'a b' ''")
        );
        let prefix = "x".repeat(PREVIEW_BYTES - 3);
        let args = [prefix.clone(), "東京".into(), "more".into()];
        assert_eq!(&*preview(&args).unwrap(), format!("{prefix}…"));
        let wide = preview(&["東京".repeat(150)]).unwrap();
        assert!(wide.ends_with('…') && wide.len() <= PREVIEW_BYTES);
        assert_eq!(preview(&[]), None);
    }

    #[test]
    fn activity_survives_exit_only_until_its_run_finishes() {
        use crate::piped::Output;
        let root = tempfile::tempdir().unwrap();
        let mut runs = Runs::open(root.path(), "boot".into()).unwrap();
        let mut h = header(10, 5, 77);
        runs.args(time(1), &h, b"sh\0", false, None).unwrap();
        let run = runs.commands.shared().members[&10].run;
        let write = |at| {
            HashMap::from([(
                1,
                Output {
                    run,
                    tgid: Some(10),
                    at,
                },
            )])
        };
        runs.wrote(write(9));
        runs.wrote(write(7));
        h.ts_ns = 20;
        runs.args(time(2), &h, b"cat\0", false, None).unwrap();
        assert_eq!(runs.commands.shared().members[&10].last, 9);
        assert_eq!(runs.commands.shared().members[&10].image, Image::Exec(20));
        runs.exit(time(3), &process(10), 0).unwrap();
        runs.wrote(write(11));
        assert!(runs.commands.shared().members.is_empty());
        assert_eq!(runs.commands.shared().open[&run], 11);

        runs.gone(5, u64::MAX).unwrap();
        runs.wrote(write(12));
        assert!(runs.commands.shared().open.is_empty());
    }

    #[test]
    fn reassigning_a_pid_releases_only_its_old_run() {
        let root = tempfile::tempdir().unwrap();
        let mut runs = Runs::open(root.path(), "boot".into()).unwrap();
        let mut h = header(10, 5, 77);
        runs.args(time(1), &h, b"sh\0", false, None).unwrap();
        runs.args(time(2), &h, b"cat\0", false, None).unwrap();
        let original = runs.open[&(1000, 5, 77)].dir.clone();
        let old = runs.commands.shared().members[&10].run;
        runs.gone(5, u64::MAX).unwrap();

        // A reused PID recorded under a different owner takes a new route.
        // Neither the exec nor the reassignment can pin the old run open.
        h.uid = 1001;
        runs.args(time(3), &h, b"new\0", false, None).unwrap();
        runs.wrote(HashMap::from([(
            1,
            crate::piped::Output {
                run: old,
                tgid: Some(10),
                at: 9,
            },
        )]));
        assert_eq!(runs.commands.shared().open[&old], 9);
        assert_eq!(runs.commands.shared().members[&10].last, 0);
        runs.sync().unwrap();
        assert!(!runs.commands.shared().open.contains_key(&old));
        assert!(original.join(CLOSED).is_file());
        assert_eq!(runs.commands.shared().members[&10].run.uid, 1001);
        assert_eq!(runs.exit(time(4), &process(10), 0).unwrap(), 1);
        assert!(runs.commands.live.is_empty());
    }

    #[test]
    fn a_burst_of_wrappers_can_all_exec_in_their_original_run() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let wrappers = RUN_COMMANDS as u32 / 2;
        for n in 0..wrappers {
            runs.args(time(1), &header(1000 + n, 5, 77), b"sh\0", false, None)
                .unwrap();
        }

        // A new process needs a successor. Each wrapper still has room
        // to replace itself before its output and exit arrive.
        runs.args(time(2), &header(10, 5, 77), b"other\0", false, None)
            .unwrap();
        for n in 0..wrappers {
            runs.args(time(3), &header(1000 + n, 5, 77), b"cat\0", false, None)
                .unwrap();
        }
        runs.sync().expect("sync");
        assert_eq!(runs.skipped, 0);
        let both = runs_of(root.path(), 1000, (5, 77));
        assert_eq!(both.len(), 2);
        assert_eq!(frames(&both[0]).len(), 1 + RUN_COMMANDS);
        assert!(matches!(frames(&both[1]).last(), Some(Body::Args(a)) if a.tgid == 10));
        assert!(both.iter().all(|dir| !dir.join(CLOSED).exists()));
        assert_eq!(runs.exit(time(3000), &process(1000), 9).unwrap(), 1);
        for n in 1..wrappers {
            runs.gone(1000 + n, u64::MAX).unwrap();
        }
        runs.sync().unwrap();
        assert!(matches!(frames(&both[0]).last(), Some(Body::Exit(e)) if e.exit_code == 9));
        assert!(both[0].join(CLOSED).is_file() && !both[1].join(CLOSED).exists());
        // Not there to ask in a test, the launcher goes by its number; it had no terminal, and
        // its program is not known; then the boot and its start, for a mute to match on.
        assert_eq!(
            fs::read_to_string(both[0].join(LAUNCHER)).expect("launcher"),
            "5\n\n\nboot 77\n"
        );
    }

    #[test]
    fn inherited_rotation_keeps_the_direct_launch_time_and_omits_the_childs_tty() {
        let root = tempfile::tempdir().unwrap();
        let mut runs = Runs::open(root.path(), "boot".into()).unwrap();
        let mut parent = header(8, 7, 300);
        parent.ts_ns = 22;
        parent.cid = 22;
        runs.args(time(22), &parent, b"sh", false, None).unwrap();
        let key = (1000, 7, 300);
        let first = runs.open[&key].id;
        runs.open.get_mut(&key).unwrap().commands = ROTATE_AT;

        let mut child = header(9, 8, 400);
        child.ts_ns = 24;
        child.cid = 24;
        let tty = v1::TtyRef {
            tty_ptr: 77,
            index: 3,
        };
        runs.args(time(24), &child, b"true", false, Some((tty, Some(first))))
            .unwrap();
        let successor = runs.open[&key].id;
        assert_ne!(successor, first);
        runs.gone(7, 19).unwrap();
        assert!(runs.open.contains_key(&key));
        runs.sync().unwrap();
        let record = &frames(&runs.open[&key].dir)[0];
        assert!(
            matches!(record, Body::Run(r) if r.launcher_tty.is_none() && r.terminal.is_empty())
        );
        runs.gone(7, 23).unwrap();
        assert!(!runs.open.contains_key(&key));
    }

    #[test]
    fn a_launch_near_rotation_keeps_its_exec_output_and_exit_together() {
        use ttx_log::piped::{Found, find};

        let root = tempfile::tempdir().unwrap();
        let mut runs = Runs::open(root.path(), "boot".into()).unwrap();
        runs.piped = Some(crate::piped::Piped::new(256));
        for n in 1..ROTATE_AT as u32 {
            runs.args(time(n.into()), &header(1000 + n, 5, 77), b"", false, None)
                .unwrap();
            runs.gone(1000 + n, u64::MAX).unwrap();
        }

        // The wrapper takes the last ordinary slot. Another launch rotates
        // the run before the wrapper replaces itself, keeping the same cid.
        let start = ROTATE_AT as u64;
        let wrapper = piped_command(10, 80, 0);
        runs.args(time(start), &wrapper, b"sh\0", false, None)
            .unwrap();
        runs.args(time(start + 1), &header(11, 5, 77), b"other\0", false, None)
            .unwrap();
        runs.args(time(start + 2), &wrapper, b"cat\0", false, None)
            .unwrap();
        let output = runs.piped.as_mut().unwrap();
        output.data(start + 3, 80, 0, 0, b"hi");
        output.end(start + 4, 80, 0, 2);
        runs.exit(time(start + 5), &process(10), 7).unwrap();
        runs.sync().unwrap();

        assert_eq!(
            runs.skipped, 0,
            "a wrapper filled the run and lost its exec"
        );
        let [original, next]: [PathBuf; 2] =
            runs_of(root.path(), 1000, (5, 77)).try_into().unwrap();
        let recorded = frames(&original);
        let programs: Vec<_> = recorded
            .iter()
            .filter_map(|frame| match frame {
                Body::Args(args) if args.tgid == 10 => Some(args.argv[0].as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(programs, ["sh", "cat"]);
        assert!(matches!(recorded.last(), Some(Body::Exit(e)) if e.exit_code == 7));
        assert!(matches!(frames(&next).last(), Some(Body::Args(a)) if a.tgid == 11));
        let Found::Piped(bytes) = find(&original, 80, 0) else {
            panic!("missing exec output")
        };
        assert_eq!(bytes.text(|_| panic!("unexpected gap")), b"hi");
    }

    #[test]
    fn a_full_run_cannot_grow_on_exec_or_under_writer_pressure() {
        let root = tempfile::tempdir().unwrap();
        let mut runs = Runs::open(root.path(), "boot".into()).unwrap();
        let key = (1000, 0, 0);
        for n in 0..=RUNS_PER_UID as u32 {
            runs.args(time(1), &header(1000 + n, 0, 0), b"", false, None)
                .unwrap();
            runs.open.get_mut(&key).unwrap().commands = RUN_COMMANDS;
        }
        let active = 1000 + RUNS_PER_UID as u32;
        for pid in [active, active + 1] {
            assert_eq!(
                runs.args(time(2), &header(pid, 0, 0), b"", false, None)
                    .unwrap(),
                0
            );
        }
        assert_eq!(runs.skipped, 2);
        assert_eq!(runs.exit(time(3), &process(active), 0).unwrap(), 1);
        assert_eq!(
            runs.args(time(4), &header(active + 2, 0, 0), b"", false, None)
                .unwrap(),
            2
        );
        assert_eq!(runs.draining.len(), RUNS_PER_UID);
    }

    #[test]
    fn where_output_went_is_told_by_kind_and_a_file_by_its_path() {
        use std::os::unix::fs::MetadataExt;
        let out = tempfile::NamedTempFile::new().expect("file");
        let meta = out.as_file().metadata().expect("stat");
        // Descriptors of this very process: its own entry under /proc is what is asked.
        let fact = |mode: u32, ino: u64| StdioFact {
            file: 0xf00,
            ino,
            start: 7,
            magic: 1,
            mode: mode as u16,
            flags: STDIO_APPEND,
        };
        let looked = |h: &ArgsHeader| {
            Started::of(h.tgid, &h.stdio, false).map_or([None, None], |s| outputs::look(&s))
        };
        let mut h = header(std::process::id(), 5, 77);
        h.stdio = [fact(libc::S_IFIFO, 3), fact(libc::S_IFIFO, 3)];
        let told = stdio(&h, &[None, None]);
        assert_eq!(told.len(), 2);
        assert_eq!((told[0].fd, told[0].kind()), (1, v1::stdio::Kind::Pipe));
        assert!(!told[0].same_as_fd1);
        assert!(told[1].same_as_fd1 && told[0].append && told[0].start == 7);
        // A closed descriptor is said to be closed; no fact at all says nothing.
        h.stdio = [StdioFact::default(); 2];
        assert!(stdio(&h, &[None, None]).is_empty());
        h.stdio[1] = fact(libc::S_IFSOCK, 4);
        let told = stdio(&h, &[None, None]);
        assert_eq!(
            (told[0].kind(), told[1].kind()),
            (v1::stdio::Kind::Closed, v1::stdio::Kind::Socket)
        );
        // A path is kept only for the file the kernel named: this process's descriptor 1 is
        // not `out`, so asking by that inode keeps none.
        h.stdio = [fact(libc::S_IFREG, meta.ino()), StdioFact::default()];
        let told = stdio(&h, &looked(&h));
        assert_eq!(told[0].kind(), v1::stdio::Kind::File);
        assert!(told[0].path.is_empty());
        h.stdio[0].mode = libc::S_IFCHR as u16;
        h.stdio[0].flags = STDIO_APPEND << 1;
        let told = stdio(&h, &looked(&h));
        assert_eq!(told[0].kind(), v1::stdio::Kind::Char);
        assert!(!told[0].append);
        assert!(told[0].path.is_empty());
        h.stdio[0].file = 0;
        assert!(!stdio(&h, &[None, None])[1].same_as_fd1);

        // A file that was found gives its path.
        h.stdio[0] = fact(libc::S_IFREG, meta.ino());
        let found = Named {
            path: "/tmp/out".into(),
            held: None,
        };
        let told = stdio(&h, &[Some(found), None]);
        assert_eq!(
            (told[0].path.as_str(), told[1].path.as_str()),
            ("/tmp/out", "")
        );
    }

    #[test]
    fn appending_accounts_for_payload_bytes_and_millisecond_checkpoints() {
        let dir = tempfile::tempdir().expect("run");
        let mut run = Run {
            id: Id::from_u128(1),
            dir: dir.path().to_owned(),
            segment: None,
            opened: Instant::now(),
            bytes: 0,
            commands: 0,
            last_direct_ns: 0,
        };
        let mut bytes = 0;
        for (unix_ns, text) in [
            (10_000_000, "x".repeat(1 << 20)),
            (20_000_000, "last".into()),
        ] {
            let frame = v1::Frame {
                time: Some(time(unix_ns)),
                body: Some(Body::Args(v1::Args {
                    argv: vec![text],
                    ..Default::default()
                })),
            };
            bytes += ttx_frame::encode(&frame).len() as u64;
            append(None, &mut run, &frame).expect("append");
        }
        assert_eq!(run.bytes, bytes);
        run.hand_over(&mut Vec::new()).expect("flush");
        let index = fs::read_dir(dir.path())
            .expect("run directory")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|extension| extension == "idx"))
            .expect("run index");
        let index = ttx_log::Index::open(&index).expect("read index");
        assert_eq!(index.len(), 2);
        assert!(index.seek_offset(19) < index.seek_offset(20));
    }

    #[test]
    fn a_run_directory_removed_by_hand_does_not_stop_the_writer() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let h = header(10, 5, 77);
        runs.args(time(1), &h, b"", false, None).expect("args");
        runs.sync().expect("sync");
        fs::remove_dir_all(&runs_of(root.path(), 1000, (5, 77))[0]).expect("rm");
        // Sealed at its launcher's exit with its directory gone, and written to again after.
        runs.exit(time(2), &process(5), 0).expect("exit");
        runs.args(time(3), &h, b"", false, None).expect("args");
        runs.sync().expect("sync");
        assert_eq!(runs_of(root.path(), 1000, (5, 77)).len(), 1);
    }

    #[test]
    fn lost_events_and_silent_exits_leave_no_number_pointing_at_a_run() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        runs.args(time(1), &header(10, 5, 77), b"", false, None)
            .expect("args");
        runs.args(time(2), &header(20, 6, 88), b"", false, None)
            .expect("args");
        runs.sync().expect("sync");
        // The launcher and command are both gone.
        runs.gone(20, u64::MAX).unwrap();
        runs.gone(6, u64::MAX).expect("gone");
        let of = |launcher| runs_of(root.path(), 1000, launcher);
        assert!(of((6, 88))[0].join(CLOSED).is_file());
        // Events lost: nothing is written at once, and the next write seals what was open.
        runs.interrupt();
        assert!(!of((5, 77))[0].join(CLOSED).exists());
        // The exit of a number that named a command before the loss is no command's now.
        assert_eq!(runs.exit(time(3), &process(10), 0).expect("exit"), 0);
        assert!(of((5, 77))[0].join(CLOSED).is_file());
        // The launcher's next command opens another run, naming the one the loss sealed.
        runs.args(time(4), &header(11, 5, 77), b"", false, None)
            .expect("args");
        runs.sync().expect("sync");
        let both = of((5, 77));
        let Body::Run(next) = &frames(&both[1])[0] else {
            panic!("run frame");
        };
        let named = Id::from_bytes(next.continues.clone().try_into().expect("id"));
        assert_eq!(
            named.to_string(),
            both[0].file_name().expect("name").to_string_lossy()
        );
    }

    #[test]
    fn settling_retries_only_existing_runs_that_still_need_a_marker() {
        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let pending = root.path().join("pending");
        let removed = root.path().join("removed");
        let deleted = root.path().join("deleted");
        let ready = root.path().join("ready");
        fs::create_dir_all(pending.join(CLOSED)).expect("block marker creation");
        fs::create_dir(&deleted).expect("deleted directory");
        tombstone::bury(&deleted, "deleted").expect("tombstone");
        fs::create_dir(&ready).expect("ready directory");
        let owed = [&pending, &removed, &deleted, &ready];
        runs.round.seals = owed.map(|dir| Seal::now(dir.clone())).into();

        runs.settle().expect("settle owed markers");
        let left: Vec<_> = runs.round.seals.iter().map(|seal| &seal.dir).collect();
        assert_eq!(left, [&pending]);
        assert!(!removed.exists());
        assert!(!deleted.join(CLOSED).exists());
        assert!(ready.join(CLOSED).is_file());
        fs::remove_dir(pending.join(CLOSED)).expect("unblock marker");
        runs.settle().expect("retry owed marker");
        assert!(runs.round.is_empty());
        assert!(pending.join(CLOSED).is_file());
    }

    #[test]
    fn sealing_one_run_keeps_the_exit_route_for_other_runs() {
        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        for (command, launcher) in [(10, 5), (11, 6)] {
            runs.args(time(1), &header(command, launcher, 77), b"", false, None)
                .expect("record command");
        }
        assert_eq!(
            runs.exit(time(2), &process(5), 0).expect("seal first run"),
            0
        );
        assert_eq!(
            runs.exit(time(3), &process(10), 0)
                .expect("old command exit"),
            1
        );
        assert_eq!(
            runs.exit(time(4), &process(11), 0)
                .expect("other command exit"),
            1
        );
    }

    #[test]
    fn sync_keeps_the_last_run_for_live_and_recent_launchers() {
        let root = tempfile::tempdir().expect("store");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let active = (1000, 5, 77);
        let recent = (1000, 6, 77);
        let silent = (1000, 7, 77);
        runs.args(time(1), &header(10, 5, 77), b"", false, None)
            .expect("active run");
        let now = Instant::now();
        let old = now - RUN_AGE - Duration::from_secs(1);
        for (key, at) in [(active, old), (recent, now), (silent, old)] {
            runs.last.insert(key, (Id::from_u128(1), at));
        }
        runs.sync().expect("sync");
        assert!(runs.last.contains_key(&active));
        assert!(runs.last.contains_key(&recent));
        assert!(!runs.last.contains_key(&silent));

        assert!(recent_run(RUN_AGE - Duration::from_nanos(1)));
        assert!(!recent_run(RUN_AGE));
    }

    #[test]
    fn a_burst_of_new_launchers_shares_the_catch_all_until_the_next_sync() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let launch = |runs: &mut Runs, n: u32| {
            let h = header(1000 + n, 100 + n, 7);
            runs.args(time(u64::from(n)), &h, b"", false, None)
                .expect("args");
        };
        for n in 0..20 {
            launch(&mut runs, n);
        }
        // Eight of their own, and the catch-all for the other twelve.
        assert_eq!(run_dirs(root.path(), 1000).len(), OPENED_PER_SYNC + 1);
        runs.sync().expect("sync");
        launch(&mut runs, 50);
        assert_eq!(run_dirs(root.path(), 1000).len(), OPENED_PER_SYNC + 2);
    }

    #[test]
    fn a_run_belongs_to_the_login_user_of_its_session_and_a_crowd_shares_one() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let slices = root.path().join("slices");
        let mine = slices.join("user-1234.slice");
        fs::create_dir_all(&mine).expect("slice");
        fs::create_dir_all(slices.join("other.slice")).expect("slice");
        runs.slices_root = slices;
        // A command run with sudo is root's process in the user's session: the user's run.
        let mut h = header(10, 5, 77);
        h.uid = 0;
        h.session_slice = fs::metadata(&mine).expect("slice").ino();
        runs.args(time(1), &h, b"", false, None).expect("args");
        assert_eq!(run_dirs(root.path(), 1234).len(), 1);
        // A session that names no user falls back to the process's own.
        h.session_slice = 1;
        runs.args(time(2), &h, b"", false, None).expect("args");
        assert_eq!(run_dirs(root.path(), 0).len(), 1);
        // Past the bound, and with no launcher to tell apart, one catch-all run takes the rest.
        for launcher in 0..RUNS_PER_UID as u32 + 5 {
            // A sync between them: the bound here is on open runs, not on a burst.
            runs.sync().expect("sync");
            runs.args(
                time(3),
                &header(1000 + launcher, 100 + launcher, 7),
                b"",
                false,
                None,
            )
            .expect("args");
        }
        runs.args(time(4), &header(5000, 0, 0), b"", false, None)
            .expect("args");
        assert_eq!(run_dirs(root.path(), 1000).len(), RUNS_PER_UID + 1);
        runs.sync().expect("sync");
        let shared = runs.open.get(&(1000, 0, 0)).expect("catch-all").id;
        let Body::Run(run) = &frames(&runs.dir(1000, shared))[0] else {
            panic!("run frame");
        };
        assert_eq!((run.launcher_pid, run.launcher_start_ns), (0, 0));
    }

    #[test]
    fn members_follow_the_runs_their_commands_are_recorded_in() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut runs = Runs::open(root.path(), "boot".into()).expect("open");
        let shared = runs.activity();
        let run_of = |tgid| {
            let RunKey { uid, id } = shared.lock().expect("members").members[&tgid].run;
            root.path().join(format!("runs/{uid}/{id}"))
        };
        let members = || {
            let mut tgids: Vec<u32> = shared
                .lock()
                .expect("members")
                .members
                .keys()
                .copied()
                .collect();
            tgids.sort_unstable();
            tgids
        };
        let args = |runs: &mut Runs, tgid, ppid, start| {
            runs.args(
                time(u64::from(tgid)),
                &header(tgid, ppid, start),
                &[],
                false,
                None,
            )
            .expect("args")
        };
        // The runs listed as open are exactly those on disk with no seal.
        let listed_matches_disk = || {
            let mut listed: Vec<_> = shared
                .lock()
                .expect("open runs")
                .open
                .keys()
                .map(|RunKey { uid, id }| root.path().join(format!("runs/{uid}/{id}")))
                .collect();
            listed.sort();
            let mut unsealed: Vec<_> = directories(&root.path().join("runs"))
                .iter()
                .flat_map(|uid| directories(uid))
                .filter(|run| !run.join(CLOSED).exists())
                .collect();
            unsealed.sort();
            assert!(!listed.is_empty() || unsealed.is_empty());
            listed == unsealed
        };
        args(&mut runs, 10, 5, 77);
        // Started by a recorded command: that command's run.
        args(&mut runs, 11, 10, 1);
        // Started by a process nothing recorded: a run of its own.
        args(&mut runs, 20, 6, 88);
        assert!(run_of(10).is_dir(), "the key names the run's directory");
        assert_eq!(run_of(10), run_of(11));
        assert_ne!(run_of(10), run_of(20));
        assert!(listed_matches_disk(), "two runs open");
        runs.exit(time(30), &process(11), 0).expect("exit");
        assert_eq!(members(), [10, 20]);
        // Full runs retain live members while new commands go to a successor.
        let full = run_of(20);
        for n in 0..RUN_COMMANDS as u32 {
            args(&mut runs, 1000 + n, 6, 88);
        }
        assert_ne!(run_of(1000 + RUN_COMMANDS as u32 - 1), full);
        assert_eq!(run_of(20), full);
        assert!(listed_matches_disk(), "a run sealed full and its successor");
        // A launcher's death does not lose its children. Lost events invalidate all routes.
        runs.gone(5, u64::MAX).expect("launcher gone");
        assert!(members().contains(&10));
        assert!(listed_matches_disk(), "a launcher gone");
        runs.interrupt();
        assert!(members().is_empty());
    }
}
