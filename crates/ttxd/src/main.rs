//! ttxd: loads the observed-capture eBPF object, drains its rings, and
//! writes evidence segments under the data directory.
//!
//!   ttxd [--config /etc/ttx/ttxd.toml] [--data-dir /var/lib/ttx] [--no-pin] ...
//!
//! `ttxd --help` lists the flags, and `config.rs` the configuration file they override.
//! Runs as root (eBPF and host-wide observation). Programs, links, and rings
//! are pinned on bpffs so a restart takes over the rings and loses nothing
//! they held (E3); a restart with a different build drains the old rings,
//! unloads the old set, and attaches its own. Stops on SIGINT or SIGTERM
//! after flushing every open segment; the pins stay.

mod addr_map;
mod aside;
mod bell;
mod config;
mod container;
mod delete;
mod deploy;
mod disk;
mod grants;
mod health;
mod indexer;
mod keys;
mod labels;
mod levels;
mod live;
mod losses;
mod marks;
mod mute;
mod observed;
mod outputs;
mod owned;
mod pauses;
mod piped;
mod program;
mod proxyctl;
mod reach;
mod rebuild;
mod receipts;
mod relay_input;
mod reset;
mod retention;
mod retention_policy;
mod rules;
mod runs;
mod script;
mod server;
mod settings;
mod sockets;
mod store;
mod tracking;

use std::collections::HashMap;
use std::fs::File;
use std::fs::{self, DirBuilder};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use rsl_ebpf::ring::{self, Reader, Wakeup};
use ttx_bpf::{Capture, Level, loader::ring_pending};
use ttx_bpf_event::{
    ByteHeader, EVENT_VERSION, MetaEvent, RingRecord, STAT_ARGS_DROP, STAT_BYTE_DROP,
    STAT_LOST_OUTPUT_BYTES, STAT_META_DROP, STAT_OUT_UNFOLLOWED, STAT_PRIVATE_FULL, decode,
};

use bell::Rung;
use disk::Filesystem;
use live::{Live, clock_ns};
use losses::Cause;
use pauses::{HoldStep, Pauses, TimedPause};
use server::{BUSY, SharedLive};
use store::{Clock, Store, Written};
use tracking::TrackingPlan;

/// Items drained from one ring per poll pass before re-checking signals
/// and drop counters.
const DRAIN_BUDGET: u32 = 1 << 16;
const SYNC_EVERY: Duration = Duration::from_secs(1);
/// How long captured frames may sit in the daemon before readers can see
/// them. A flush is a write per terminal that spoke, and no disk sync.
const FLUSH_EVERY: Duration = Duration::from_millis(50);
/// How long a pass waits after one that read fewer than [`PACE_BELOW`] byte items while bytes kept
/// coming. A pass costs some twenty microseconds of system calls whatever it writes, and one
/// stops at the moment it began: unpaced, a steady stream is read a few items a pass.
const PACE: Duration = Duration::from_millis(1);
/// Below a pass's smallest budget (an observer's): a pass its budget cut short is not slowed,
/// or a millisecond a pass would cap the drain below what a flood writes.
const PACE_BELOW: u64 = 64;
/// How often the daemon looks while process events keep coming: the kernel wakes it for one
/// only every 10 ms (`PROCESS_WAKE_NS` in the programs), and those between wait for a pass.
const PROCESS_EVERY: Duration = Duration::from_millis(10);
/// How long after the last process event it keeps looking that often.
const PROCESS_RECENT: Duration = Duration::from_millis(20);
/// How often the loop looks again while recorded commands may be writing: their output ring
/// wakes no one until a quarter of it waits, so this bounds how long less waits unread.
const PIPED_EVERY: Duration = Duration::from_millis(200);
/// How long after the last command output read [`PIPED_EVERY`] still holds, for commands
/// followed from before a level was lowered or a start took the programs over.
const PIPED_RECENT: Duration = Duration::from_secs(5);
const _: () = assert!(PACE_BELOW < observed::DRAIN_BUDGET as u64);
const STORAGE_RETELL: Duration = Duration::from_secs(600);
/// How soon a timed pause's end is tried again when capture was too busy for it.
const RETRY_RESUME: Duration = Duration::from_secs(1);
/// How long a stop keeps draining rings that stay busy.
const STOP_DRAIN: Duration = Duration::from_secs(5);
/// How long the daemon goes on recording once told to stop, for the disk to catch up: from its
/// last sync on nobody reads the kernel's buffers, and a slow disk can take seconds for one.
const STOP_CATCH_UP: Duration = Duration::from_secs(10);
/// What that last sync may have left to do: what was recorded within this time.
const STOP_LEFT: Duration = Duration::from_millis(300);
/// How often the daemon looks meanwhile whether the disk is done with a round, to begin the next.
const STOP_LOOK_EVERY: Duration = Duration::from_millis(20);
/// How often root's rules' paths are resolved again: an upgrade puts another file at one.
const RULES_EVERY: Duration = Duration::from_secs(60);
/// And at most this often when their directories change.
const RULES_SOONEST: Duration = Duration::from_millis(250);

fn main() -> anyhow::Result<()> {
    indexer::enter();
    ttx_log::return_freed_blocks();
    let opts = config::Options::from_env()?;
    for note in &opts.notes {
        eprintln!("ttxd: {note}");
    }
    if opts.check_deploy {
        return deploy::check(&opts);
    }
    if opts.stage_upgrade {
        return deploy::stage(&opts);
    }
    config::started(&opts);
    if let Some(annotated) = opts.print_only {
        print!("{}", opts.print(annotated));
        return Ok(());
    }
    if opts.view {
        return view(opts);
    }
    let data_dir = opts.data_dir.clone();
    let mut daemon = start(opts)?;
    while !STOP.load(Ordering::SeqCst) && !reset::ASKED.load(Ordering::SeqCst) {
        daemon.pass()?;
    }

    // A reset removes what would be waited for. The stop is as clean where the wait failed.
    if !reset::due(&data_dir)
        && let Err(e) = daemon.catch_up()
    {
        eprintln!("ttxd: recording on before the stop: {e:#}");
    }
    let stopped = daemon.stop();
    // Told to stop as well, the daemon stops: a reset or a rebuild of the index that was
    // asked waits for the next start.
    if !reset::ASKED.load(Ordering::SeqCst) || STOP.load(Ordering::SeqCst) {
        return stopped;
    }
    // A reset or a restart was asked: the daemon starts again as it was started, in this
    // process (a unit that does not restart what exits would leave nothing capturing). A stop
    // that failed is told and not waited on: it wrote no clean stop, so the start repairs as
    // after a crash, and for a reset or a rebuild finds the marker and does it first.
    if let Err(e) = stopped {
        eprintln!("ttxd: stopping to start again: {e:#}");
    }
    use std::os::unix::process::CommandExt;
    let mut args = std::env::args_os();
    let name = args.next().unwrap_or_else(|| "ttxd".into());
    // By its own path, so it keeps its name; by the image it runs where that path is gone.
    let image = std::env::current_exe()
        .ok()
        .filter(|path| path.is_file())
        .unwrap_or_else(|| "/proc/self/exe".into());
    let failed = std::process::Command::new(image)
        .arg0(name)
        .args(args)
        .exec();
    Err(failed).context("start again: a reset or rebuild that was asked is done at the next start")
}

/// `--view`: serve the store for reading only, to root, until a signal. No capture, retention,
/// indexer, spool mirror or unclean-stop repair; grants and keys live in memory. The store is
/// read as it is: all that is written is what a history query's SQLite keeps beside the index,
/// and empty `index/` and `text/` where the store has none (the sandbox mounts them).
fn view(opts: config::Options) -> anyhow::Result<()> {
    // `prepare_store` would make a mistyped one: a view only reads a store that is there.
    anyhow::ensure!(
        opts.data_dir.is_dir(),
        "no store at {}",
        opts.data_dir.display()
    );
    // The directories the sandbox will walk, not the links that name them.
    let data_dir = fs::canonicalize(&opts.data_dir)
        .with_context(|| format!("resolve {}", opts.data_dir.display()))?;
    prepare_store(&data_dir)?;
    // History queries run without root's capabilities, so each directory above must let them pass.
    for dir in data_dir.ancestors().skip(1) {
        let meta = fs::metadata(dir).with_context(|| format!("inspect {}", dir.display()))?;
        anyhow::ensure!(
            searchable_without_capabilities(meta.uid(), meta.gid(), meta.mode()),
            "{} is closed to history queries, which run without root's capabilities: keep the \
             store where only root-owned or world-searchable directories lie above it",
            dir.display()
        );
    }
    anyhow::ensure!(
        !ttx_log::migrate::pending(&data_dir, 5).context("look for ids in the old spelling")?,
        "{} has ids in the old spelling, and a view renames nothing (see `Upgrading to UUID ids` \
         in docs/operator.md)",
        data_dir.display()
    );
    // Never the capturing daemon's path: a client would take the view for it.
    let socket = std::env::var_os("TTX_SOCKET")
        .map(PathBuf::from)
        .filter(|p| !same_place(p, Path::new(ttx_api::DEFAULT_SOCKET_PATH)))
        .with_context(|| {
            format!(
                "--view needs TTX_SOCKET, naming a socket other than {}",
                ttx_api::DEFAULT_SOCKET_PATH
            )
        })?;
    // `spawn` removes what is at the path: only ever a socket, and not a running daemon's.
    if let Ok(meta) = fs::symlink_metadata(&socket) {
        anyhow::ensure!(
            std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()),
            "{} is there and is not a socket",
            socket.display()
        );
    }
    anyhow::ensure!(
        std::os::unix::net::UnixStream::connect(&socket).is_err(),
        "a daemon already answers at {}",
        socket.display()
    );
    let binary = opts.indexer.or_else(indexer::default_binary).context(
        "history queries run in ttx, and there is none beside ttxd: --indexer names one",
    )?;
    server::spawn(
        &socket,
        Arc::new(Mutex::new(Live::default())),
        None,
        Arc::new(Mutex::new(grants::Grants::default())),
        Arc::new(Mutex::new(keys::Keys::default())),
        Some((binary, data_dir.clone())),
    )?;
    install_signals();
    eprintln!(
        "ttxd: viewing {} on {}, capturing nothing (pid {})",
        data_dir.display(),
        socket.display(),
        std::process::id()
    );
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

/// Whether a directory with this owner, group and mode lets uid 0 and gid 0, with no
/// capabilities, pass through: the class that matches decides, as the kernel checks it.
fn searchable_without_capabilities(uid: u32, gid: u32, mode: u32) -> bool {
    let bit = match (uid, gid) {
        (0, _) => 0o100,
        (_, 0) => 0o010,
        _ => 0o001,
    };
    mode & bit != 0
}

/// Whether two socket paths name one place: one file name in one directory, however spelled.
fn same_place(a: &Path, b: &Path) -> bool {
    let dir = |p: &Path| p.parent().and_then(|d| fs::canonicalize(d).ok());
    a.file_name() == b.file_name()
        && match (dir(a), dir(b)) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        }
}

/// The store's names in UUID text (DISCOVERY decision 52), once, before anything reads it.
/// Any failure stops the start: deletion and the spool mirror look only under UUID names, so
/// on a half-renamed store a deleted recording would come back and a mirrored one be doubled.
fn migrate_ids(data_dir: &Path) -> anyhow::Result<ttx_log::migrate::Outcome> {
    let ids = ttx_log::migrate::run(data_dir, 5, true, true, |_| false).context(
        "rename the store to UUID ids (see `Upgrading to UUID ids` in docs/operator.md)",
    )?;
    anyhow::ensure!(
        ids.skipped == 0,
        "rename the store to UUID ids: {} directories under old names were left as they \
         are (unreadable, or deeper than the walk goes)",
        ids.skipped
    );
    Ok(ids)
}

/// Open the store and the capture, close what an unclean stop left, and start the server and
/// the background threads: everything the capture loop holds, in the order it is taken.
fn start(opts: config::Options) -> anyhow::Result<Daemon> {
    let data_dir = opts.data_dir;
    prepare_store(&data_dir)?;
    raise_fd_limit();
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("read boot id")?
        .trim()
        .to_owned();
    let clock = Clock::now();
    // A second daemon must not touch the store before it owns the pins.
    let _pins_lock = match opts.pin_dir.as_deref() {
        Some(dir) => {
            Some(lock_pins(Path::new(PIN_LOCK_DIR), dir).context("lock the pin directory")?)
        }
        None => None,
    };
    let stage_lock = opts
        .pin_dir
        .as_deref()
        .filter(|dir| opts.live_upgrades || dir.join("ACTIVE").exists())
        .map(deploy::stage_lock)
        .transpose()?;
    let receipt_files = _pins_lock
        .as_ref()
        .map(|pins| ReceiptFiles::of(pins, &data_dir, &boot_id))
        .transpose()
        .context("find the output receipts")?;

    // A reset that was asked (P77), before anything in the store is opened or read.
    if reset::due(&data_dir) {
        // They tell of output that is to go.
        if let Some(files) = &receipt_files {
            remove_if_there(&files.path).context("remove the output receipts")?;
        }
        let (gone, left) = reset::wipe(&data_dir).context("reset the store")?;
        eprintln!("ttxd: the store was reset as asked: {gone} entries removed");
        // Said, and gone on from: a daemon that would not start captures nothing.
        for (name, why) in left {
            eprintln!("ttxd: the reset could not remove {}: {why}", name.display());
        }
    }
    // A rebuild of the index that was asked (P100), before the indexer is started.
    if rebuild::due(&data_dir) {
        let left = rebuild::clear(&data_dir).context("remove the search index to rebuild it")?;
        if left.is_empty() {
            eprintln!("ttxd: the search index was removed as asked, and is built again");
        }
        // Said, and gone on from, as a reset is.
        for (name, why) in left {
            eprintln!(
                "ttxd: rebuilding the index: could not remove or make durable {}: {why}",
                name.display()
            );
        }
    }
    // A store from an earlier run: its absence of a clean stop is news.
    let had_store = data_dir.join("host").exists();
    let ids = migrate_ids(&data_dir)?;
    if ids.renamed + ids.rewritten > 0 {
        eprintln!(
            "ttxd: store ids in UUID text: {} renamed, {} rewritten",
            ids.renamed, ids.rewritten
        );
    }
    // What root set last outlasts a restart; the flags set only the first.
    let loaded_settings = settings::Settings::load(&data_dir, opts.level, opts.allow_input);
    let keep_pinned_evidence = loaded_settings.is_ok();
    let settings_error = loaded_settings.as_ref().err().map(ToString::to_string);
    let mut settings = loaded_settings.unwrap_or_else(|_| settings::Settings::disabled(&data_dir));
    let level = settings.level;
    ttx_bpf::loader::start_at(level);
    let mut storage = ttx_api::v1::StorageStatus {
        data_dir: data_dir.display().to_string(),
        pin_dir: opts.pin_dir.as_ref().map(|path| path.display().to_string()),
        indexer: opts.indexer.as_ref().map(|path| path.display().to_string()),
        relay_commands: opts.relay_commands.clone(),
        interactive_programs: opts.interactive_programs.clone(),
        output_max_bytes: opts.output_max,
        output_cap_bytes: opts.output_cap,
        ..Default::default()
    };
    let mut policy = opts.retention;
    retention_policy::load(&data_dir, &mut policy).context("read saved retention policy")?;
    policy
        .check()
        .map_err(anyhow::Error::msg)
        .context("retention limits, from the configuration, flags and any saved policy")?;
    policy.apply(&mut storage);
    let storage = Arc::new(Mutex::new(storage));
    let health = Arc::new(health::Health::new(format!(
        "{boot_id}/{}",
        health::unix_ns()
    )));
    health.losses.open(&data_dir, &boot_id);
    if ids.repeated {
        health.emit(
            "ids-migrated",
            ids.renamed as u64,
            "store names in the old 26-character id spelling were found and renamed again: \
             an older ttxd or ttx wrote to the store",
        );
    }
    // Age takes only text the indexer logged: without one, only copies a `ttx shell` also saved.
    if opts.indexer.is_none() && policy.kind_max_ages.iter().any(|&age| age != 0) {
        let warning = "maximum ages are set but there is no indexer: no text is logged, so \
                       age expires only observed copies a `ttx shell` also saved";
        eprintln!("ttxd: {warning}");
        health.emit("retention-age-unindexed", 1, warning);
    }
    if let Some(error) = settings_error {
        health.emit(
            "capture-settings",
            1,
            &format!(
                "saved capture settings are unusable: host capture and typing disabled: {error}"
            ),
        );
    }
    // Read whole before anything asks what is deleted: an unreadable ledger must stop the
    // start, not answer that nothing was.
    delete::ledger_parents(&data_dir)
        .and_then(ttx_log::removals::writer)
        .context("read the ledgers of removals")?;
    delete::finish_all(&data_dir);
    // Before anything reads a pack of kept output: one its writer was cut short in reads
    // to no one until a writer has opened it. One that cannot be opened stays unreadable,
    // which every reader says; recording does not wait on it.
    if let Err(e) = ttx_log::packs::recover(&data_dir) {
        eprintln!("ttxd: a pack of kept output could not be recovered: {e}");
        health.emit(
            "retention-pack",
            1,
            "Command output recovery was incomplete. Some output may be unavailable. Check the daemon journal before repairing the store.",
        );
    }
    let deleter = Arc::new(delete::Deleter::new(data_dir.clone()));
    let mut store = Store::open(&data_dir, boot_id.clone(), clock)
        .with_context(|| format!("open store at {}", data_dir.display()))?;
    store.record_commands = level == Level::Pipes;
    store.state_relays(&opts.relay_commands);
    store.relay_inputs = Some(relay_input::RelayInputs::new(relay_input::WAIT));
    if opts.ssh_scripts {
        let scripts = script::Scripts::start().context("start the thread for ssh scripts")?;
        store.scripts = Some(scripts);
    }
    store.runs.piped = Some(piped::Piped::new(opts.output_max));
    // Without a machine id the frames say no origin, rather than half of one.
    let machine = ttx_log::origin::machine(&data_dir)
        .inspect_err(|e| {
            eprintln!("ttxd: machine id: {e}: recordings will not say where they were made")
        })
        .ok();
    store.origin = machine.map(|id| ttx_frame::v1::Origin {
        machine: id.to_bytes().to_vec(),
        host: ttx_log::origin::host(),
        user: String::new(),
    });
    store.runs.origin = store.origin.clone();
    let mutes = mute::Mutes::load(&data_dir, &boot_id);
    if let Err(warning) = mutes.check_loaded() {
        health.emit("mutes-unavailable", 1, warning);
    }
    let mutes = Arc::new(Mutex::new(mutes));
    let rules = Arc::new(Mutex::new(rules::Rules::new(opts.rules.clone())));
    store.runs.mutes = Some(Arc::clone(&mutes));
    let mut plan = opts
        .pin_dir
        .as_deref()
        .map(|dir| deploy::Plan::new(dir, &data_dir, level, opts.live_upgrades))
        .transpose()?;
    let clean_file = data_dir.join(CLEAN_STOP);
    let clean = read_counters(&clean_file);
    let last_receipts = match &receipt_files {
        Some(files) => files.last()?,
        None => None,
    };
    let mut installed = None;
    if let Some(plan) = &mut plan {
        plan.prepare()?;

        // Open once under the pin lock, while a failed open can still
        // be retried with the previous recorder's clean handoff intact.
        installed = match plan.action {
            deploy::Pins::Reuse => {
                let cap = Capture::open(plan.dir).context("open pinned maps")?;
                cap.configured_level()?;
                cap.privacy_stopped()?;
                Some(Input::open(cap)?)
            }
            deploy::Pins::Drain(_)
                if keep_pinned_evidence
                    || (clean.is_none() && had_store && last_receipts.is_some()) =>
            {
                Some(Input::open(
                    Capture::open_for_drain(plan.dir).context("open old pinned maps")?,
                )?)
            }
            _ => None,
        };
        if installed.is_some() && keep_pinned_evidence {
            if let Some(map) = Capture::pinned_rule_map_id(plan.dir)? {
                let pins = _pins_lock.as_ref().expect("pin lock acquired");
                store
                    .pin_holds(pins.holds.with_extension("exclusions"), map)
                    .context("recover held terminal programs")?;
            }
            store
                .inherit_exclusions()
                .context("read unfinished terminal exclusions")?;
        }
    }

    // Consumed here and rewritten at a clean stop: a run that died may have
    // taken a release off the ring without its frame reaching the disk.
    let heartbeat = data_dir.join("recorder-alive");
    let previous = if clean.is_some() {
        &clean_file
    } else {
        &heartbeat
    };
    let last_seen = fs::symlink_metadata(previous)
        .ok()
        .filter(|m| m.is_file())
        .and_then(|m| m.modified().ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|age| u64::try_from(age.as_nanos()).ok());
    match std::fs::remove_file(&clean_file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("remove {}", clean_file.display()));
        }
        _ => {}
    }
    let mut recovered_kernel = None;
    if clean.is_none() && had_store {
        // What was written last may be in memory only, and is about to be sealed.
        if let Err(e) = Filesystem::of(&data_dir).and_then(|store| store.sync()) {
            eprintln!("ttxd: what the last daemon wrote may not all be on disk: {e}");
        }
        recovered_kernel =
            end_unclean_run(installed.as_mut(), last_receipts, &data_dir, &mut store)?;
        // Its gap is on record: no later start counts it.
        health.losses.take(Cause::Crash, &mut store.missed.crash);
        health.losses.keep();
    }
    program::set_ttx(opts.indexer.clone().or_else(indexer::default_binary));
    live::set_interactive(opts.interactive_programs);
    let live: SharedLive = Arc::new(Mutex::new(Live::new(opts.relay_commands)));
    lock(&live)?.census(Path::new("/proc"));
    // Root's rules are in the kernel's table before freshly loaded programs attach.
    let rule_table = {
        let mut rules = rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rules.resolve();
        (!rules.rules.is_empty()).then(|| rules.kernel())
    };
    let (mut input, took_over) = capture(
        plan,
        &data_dir,
        &mut store,
        &live,
        receipt_files.as_ref(),
        installed.filter(|_| keep_pinned_evidence),
        rule_table.as_deref(),
        &health.losses,
    )?;
    let cap = &mut input.cap;
    health.losses.kernel(cap);
    if !took_over
        && let (Some(pins), Some(dir)) = (&_pins_lock, &opts.pin_dir)
        && let Some(map) = Capture::pinned_rule_map_id(dir)?
    {
        store
            .pin_holds(pins.holds.with_extension("exclusions"), map)
            .context("prepare held terminal programs")?;
    }
    drop(stage_lock);

    // A program replaced in the meantime is seen at once, the minute's pass the backstop.
    let rules_watch = watch_rules(
        &rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    // And in a taken-over set's, before anything is drained.
    let mut rules_applied = Err("not yet given to the kernel".to_owned());
    let rules_warnings = apply_rules(cap, &rules, &mut rules_applied)?;

    // The drain loop alone changes the untracked set, so a change is
    // ordered against the bytes around it; the server sees a mirror.
    let untracked = cap.take_untracked();
    if let Some(piped) = &mut store.runs.piped {
        // SAFETY: This daemon owns the private capture or retains the
        // pin lock. The matching programs use the OutEndSlot protocol.
        piped.ends = unsafe { cap.take_ends() };
    }
    // Typing into a terminal needs the kernel's word on which terminal a
    // descriptor is, and the operator's leave.
    let able = std::fs::read("/proc/self/status").is_ok_and(|status| server::holds_admin(&status));
    let probe = cap.take_probe().filter(|_| able);
    // What the server queues for the loop rings its bell, as a stop signal does.
    let bell = bell::Bell::new().context("create the capture loop's bell")?;
    bell.ring_on_signal()
        .context("let a stop signal ring the capture loop's bell")?;
    let (type_tx, typings) =
        std::sync::mpsc::sync_channel::<server::TypeRequest>(server::CONTROL_QUEUE);

    // A held task started at shells may exit before the first drain.
    // Restore its exclusion before enabling bytes. Old queues may still
    // need earlier holds, so only the later snapshot can retire those.
    let mut totals = Written::default();
    let previous_level = cap.configured_level()?;
    let mut privacy_stopped = cap.privacy_stopped().context("read kernel privacy stop")?;
    let resuming =
        !privacy_stopped && previous_level == Level::Shells && settings.level > previous_level;
    if resuming {
        let boundary = monotonic_ns();
        privacy_stopped = !levels::arm_resume(cap, |held| {
            store.snapshot_resume_holds(held, boundary)?;
            restore_exclusions(&mut store, held, &mut totals)
                .context("restore terminal exclusions before startup")
        })?;
    } else {
        // A previous daemon may have stopped partway through resuming.
        cap.arm_resume(false)?;
    }
    if privacy_stopped {
        stop_recording_for_privacy(&mut settings, &mut store, &health);
    }
    let restored = cap.set_level(settings.level);
    if resuming && !privacy_stopped {
        cap.arm_resume(false)?;
    }
    if settings.input && probe.is_none() {
        eprintln!(
            "ttxd: typing into terminals needs CAP_SYS_ADMIN and the kernel tty identity probe: it is off"
        );
    }
    let can_continue = took_over
        && restored.is_ok()
        && !privacy_stopped
        && previous_level != Level::Shells
        && settings.level != Level::Shells;
    let lower_on_start =
        can_continue && previous_level == Level::Pipes && settings.level == Level::Ptys;
    match restored {
        Ok(detached) => settings.detached = detached,
        Err(error) => {
            eprintln!("ttxd: set the recording level: {error}");
            settings.level = cap
                .configured_level()
                .context("read effective kernel level")?;
            settings.detached = cap.detached();
            store.record_commands = settings.level == Level::Pipes;
            health.emit(
                "capture-level",
                1,
                &format!(
                    "Could not restore all capture hooks. Recording at {}. Check the daemon log and retry the level change.",
                    settings.level.name()
                ),
            );
        }
    }
    // Rebind only to the same kernel queues after a complete drain. Seed
    // argument loss here so the first pass also detects loss during recovery.
    let generation = if can_continue
        && let Some((_, meta, _)) = clean
        && cap.stat(STAT_META_DROP)? == meta
    {
        let lost = command_counters(cap)?;
        store.args_lost(lost);
        Some((cap.byte_map_id(), lost[0]))
    } else {
        None
    };
    let commands = store
        .runs
        .recover(generation, &*lock(&live)?)
        .context("recover command runs")?;
    let settings = Arc::new(Mutex::new(settings));
    let (level_tx, levels) =
        std::sync::mpsc::sync_channel::<server::LevelRequest>(server::CONTROL_QUEUE);
    let typing = probe.is_some().then(|| Rung::new(type_tx, &bell));
    // A private terminal carried across a restart stays private until
    // tracking resumes. Older builds did not distinguish kinds of pause.
    if let Some(set) = &untracked {
        recover_pauses(&mut *lock(&live)?, &mut store, set)?;
    }
    let pauses = Pauses::open(
        _pins_lock.as_ref().map(|pin| pin.holds.clone()),
        &lock(&live)?.untracked,
    )?;
    pauses.recovered_status(&mut *lock(&live)?);
    if generation.is_some() {
        lock(&live)?.resumable_ids = store.resumable_ids();
    }
    let (request_tx, requests) = std::sync::mpsc::sync_channel(server::CONTROL_QUEUE);
    let (observe_tx, observations) =
        std::sync::mpsc::sync_channel::<observed::Request>(server::LIVE_STREAMS);
    let (audit_tx, audits) = std::sync::mpsc::channel::<ttx_frame::v1::Marker>();
    health.record_to(Rung::new(audit_tx.clone(), &bell));
    // Inherited recordings count as open from the first request.
    store.publish_open();
    let owners = cap.take_owners();
    if owners.is_none() {
        health.emit("pty-owner", 1, "the kernel PTY owner hook is unavailable");
    }
    let coverage = cap
        .coverage()
        .inspect_err(|e| eprintln!("ttxd: what the hooks leave out is not known: {e}"))
        .ok();
    let pending_spools = Arc::new(owned::PendingSpools::default());
    let applied_before = lock(&live)?.applied_before.clone();
    let socket = ttx_api::socket_path();
    server::spawn(
        &socket,
        Arc::clone(&live),
        Some(server::Tracking {
            storage: Arc::clone(&storage),
            applied_before,
            owners,
            coverage,
            requests: Rung::new(request_tx, &bell),
            typing,
            observe: Rung::new(observe_tx, &bell),
            audit: Rung::new(audit_tx, &bell),
            deleter: Arc::clone(&deleter),
            pending_spools: Arc::clone(&pending_spools),
            private_watches: Arc::new(owned::PrivateWatches::new(
                Arc::clone(&deleter),
                Arc::clone(&health),
                boot_id.clone(),
            )),
            open: store.open_ids(),
            health: Arc::clone(&health),
            search: opts.indexer.clone().map(|b| (b, data_dir.clone())),
            mutes: Arc::clone(&mutes),
            rules: Arc::clone(&rules),
            run_activity: store.runs.activity(),
            boot_id: Arc::from(boot_id.as_str()),
            settings: Arc::clone(&settings),
            levels: Rung::new(level_tx, &bell),
            bell: bell.clone(),
        }),
        Arc::new(Mutex::new(grants::Grants::persisted(
            data_dir.join("grants.pb"),
            boot_id.clone(),
        ))),
        // Unlike grants, keys outlive a reboot: they name sessions by id.
        Arc::new(Mutex::new(keys::Keys::load(data_dir.join("keys.pb")))),
        None,
    )?;
    // Beside the socket, where a `ttx shell` can read it for its own terminal frame.
    if let Some(id) = machine
        && let Err(e) = ttx_log::origin::publish(&socket, id)
    {
        eprintln!("ttxd: publish the machine id: {e}");
    }
    install_signals();
    losses::spawn(Arc::clone(&health), &STOP).context("start the thread that saves losses")?;
    {
        let live = Arc::clone(&live);
        owned::spawn(
            data_dir.clone(),
            move || live.lock().map(|l| l.all_proxies()).unwrap_or_default(),
            Arc::clone(&deleter.mirror),
            pending_spools,
            &STOP,
        )
        .context("start the owned-spool mirror")?;
    }
    match &opts.indexer {
        Some(bin) => indexer::spawn(
            bin.clone(),
            data_dir.clone(),
            Arc::clone(&health),
            Arc::clone(&storage),
            &STOP,
        )
        .context("start the indexer")?,
        None => eprintln!("ttxd: no indexer (no `ttx` beside ttxd; --indexer names one)"),
    }
    retention::spawn(
        data_dir.clone(),
        Arc::clone(&storage),
        Arc::clone(&deleter.mirror),
        Arc::clone(&health),
        store.open_ids(),
        &STOP,
        retention::AtStart {
            output_max_age: opts.output_max_age,
            promised_age: opts.promised_age,
            runs_cap: opts.runs_cap,
            min_free: opts.min_free,
            host_log_cap: opts.host_log_cap,
            boot_id: boot_id.clone(),
            compress: opts.compress,
        },
    )
    .context("start retention")?;
    eprintln!(
        "ttxd: capturing into {} (pid {})",
        data_dir.display(),
        std::process::id()
    );
    let active_level = cap
        .configured_level()
        .context("read kernel recording level")?;
    eprintln!("ttxd: recording level {}", active_level.name());
    // The kernel programs read arguments only beneath this cgroup, and found none to name.
    if active_level == Level::Pipes && !Path::new("/sys/fs/cgroup/user.slice").is_dir() {
        eprintln!(
            "ttxd: recording commands needs the user.slice cgroup, and there is none here: no \
             commands are recorded"
        );
    }

    let output = cap
        .out()
        .map(|ring| Wakeup::new(ring.as_fd()))
        .transpose()
        .context("watch the command output ring")?;
    let bad_version = 0u64;
    // Pinned counters outlive the daemon, so a takeover continues from what
    // the last run had accounted for (its clean stop, else its last drop
    // checkpoint). Seeded before the first drain: a meta loss while the
    // daemon was away ends the bindings before any is used.
    let checkpoint_file = data_dir.join(DROP_CHECKPOINT);
    let (mut byte_drops, meta_drops, mut output_drops) =
        resume_drops(cap, &checkpoint_file, clean, took_over, recovered_kernel)?;
    let mut receipts_ready = false;
    if let Some(files) = &receipt_files {
        stored(&mut store, |s| {
            start_receipts(&input.bytes, files, s, output_drops).map(|()| receipts_ready = true)
        })?;
    }
    let last_sync = Instant::now();
    let last_flush = Instant::now();
    // What the notices have told of so far.
    let (told_bytes, told_meta) = (byte_drops, meta_drops);
    account_drops(
        cap,
        &mut store,
        &mut totals,
        &mut byte_drops,
        &mut output_drops,
    )?;
    eprintln!("ttxd: {} terminals to resume", store.bindings());
    // Terminal rules' processes from before this start: their spans open again.
    let held = cap.rule_tasks()?;
    store.expect_missing_exits(&held, monotonic_ns());
    restore_exclusions(&mut store, &held, &mut totals)
        .context("reopen the spans of held processes")?;

    // Report only once the replacement can drain events. The old marker is
    // evidence about the previous process, never a reason to refuse a start.
    let restart = ttx_api::v1::RecorderRestart {
        pid: std::process::id(),
        byte_map: cap.byte_map_id(),
        clean_stop: clean.is_some(),
        took_over,
        offered: commands.1 as u64,
        resumed: commands.0 as u64,
    };
    storage
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .restart = Some(restart);
    if had_store {
        health.restarted(
            clean.is_some(),
            last_seen,
            health::unix_ns(),
            clock_ns(libc::CLOCK_BOOTTIME),
            took_over,
            commands,
        );
    }
    let heartbeat = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(heartbeat)
        .and_then(|file| {
            file.set_modified(std::time::SystemTime::now())?;
            Ok(file)
        })
        .inspect_err(|e| eprintln!("ttxd: recorder check-in unavailable: {e}"))
        .ok();
    store.defer_syncs(Arc::clone(&deleter.mirror));
    let mut daemon = Daemon {
        evidence: Evidence {
            heartbeat,
            storage,
            boot: boot_id,
            object: format!(
                "{:016x}",
                ttx_bpf::loader::object_id(ttx_bpf_object::object())
            ),
            previous: Sample::read(cap, &totals),
            sampled: Instant::now(),
        },
        run: Loop {
            input,
            store,
            live,
            totals,
            bad_version,
            meta_drops,
            untracked,
            pauses,
        },
        audits,
        observations,
        requests,
        levels,
        settings,
        typings,
        probe,
        deleter,
        health,
        _pins_lock,
        output,
        bell,
        privacy_stopped,
        receipt_files,
        clean_file,
        checkpoint_file,
        byte_drops,
        output_drops,
        checkpointed: None,
        receipts_ready,
        last_sync,
        stopping: false,
        last_flush,
        spoken: false,
        paced: false,
        pending: false,
        typed: false,
        process_seen: Instant::now(),
        piped_seen: Instant::now(),
        told_bytes,
        told_meta,
        storage_told: None,
        write_cleanup_warned: false,
        rules,
        rules_told: Vec::new(),
        rules_resolved: Instant::now(),
        rules_applied,
        rules_watch,
        rules_changed: false,
    };
    if lower_on_start {
        // Commands launched during the stop were still admitted at pipes.
        // Only drain them once handoff, exclusions and receipts are ready.
        daemon.run.store.record_commands = true;
        daemon.run.finish_lowering(Level::Ptys, &daemon.health)?;
    }
    daemon.tell_rules(rules_warnings);
    Ok(daemon)
}

/// Resolve root's rules' paths again and give the kernel their files when they changed or are
/// not applied yet (`applied`: the kernel has the current table, or why not; not yet at start,
/// so what an earlier start left pinned is replaced). Returns what is wrong, a line each.
fn apply_rules(
    cap: &mut Capture,
    rules: &Mutex<rules::Rules>,
    applied: &mut Result<(), String>,
) -> anyhow::Result<rules::Warnings> {
    let mut rules = rules
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (changed, mut warnings) = rules.resolve();
    if changed || applied.is_err() {
        // An empty policy can remove stale pins without a field layout.
        // Configured paths that did not resolve still need a usable reader.
        *applied = if rules.rules.is_empty() {
            cap.clear_rules()
        } else {
            cap.set_rules(&rules.kernel())
        }
        .map_err(|e| format!("{:#}", anyhow::Error::from(e)));
        if let Err(why) = applied
            && rules.rules.is_empty()
        {
            warnings.push(format!("cannot clear previous file rules: {why}"));
        }
    }
    // Unapplied, what root's rules keep out would be recorded: recording stops, as it does when
    // a privacy mark fails.
    if let Err(why) = applied
        && !rules.rules.is_empty()
    {
        warnings.push(format!(
            "root's rules cannot be given to the kernel, so host capture stops: {why}. The stop \
             holds across restarts: correct the rules, stop ttxd, remove the pinned programs \
             (the pin directory, /sys/fs/bpf/ttx by default; a reboot does too) and start it"
        ));
        cap.stop_for_privacy()
            .context("stop host capture: root's rules cannot be applied")?;
    }
    Ok(warnings)
}

/// An inotify descriptor watching the directories root's rules' files are in, as named and as
/// their links lead: what is put there, moved there or removed. None where there are no rules
/// or the kernel will not watch (the minute's pass still resolves them).
fn watch_rules(rules: &rules::Rules) -> Option<File> {
    use std::os::fd::FromRawFd;
    let mut dirs: Vec<PathBuf> = Vec::new();
    for path in rules.paths() {
        let target = std::fs::canonicalize(path).ok();
        for dir in [path.parent(), target.as_deref().and_then(Path::parent)]
            .into_iter()
            .flatten()
        {
            if !dirs.iter().any(|d| d == dir) {
                dirs.push(dir.to_owned());
            }
        }
    }
    if dirs.is_empty() {
        return None;
    }
    // SAFETY: inotify_init1 takes flags and returns a new descriptor or -1.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // SAFETY: the descriptor was just made and is owned here alone.
    let watch = unsafe { File::from_raw_fd(fd) };
    let mask = libc::IN_CREATE
        | libc::IN_MOVED_TO
        | libc::IN_MOVED_FROM
        | libc::IN_DELETE
        | libc::IN_CLOSE_WRITE
        | libc::IN_ATTRIB;
    for dir in dirs {
        let Ok(name) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
            continue;
        };
        // SAFETY: the descriptor is open and the path a NUL-terminated string.
        unsafe { libc::inotify_add_watch(watch.as_raw_fd(), name.as_ptr(), mask) };
    }
    Some(watch)
}

/// Whether the watch has seen a change since last asked: what it holds is read away.
fn changed(watch: &mut File) -> bool {
    use std::io::Read as _;
    let mut buf = [0u8; 4096];
    let mut seen = false;
    while matches!(watch.read(&mut buf), Ok(n) if n > 0) {
        seen = true;
    }
    seen
}

/// What the capture loop's next wait is bounded by.
struct Waits {
    /// Until the next sync.
    sync: Duration,
    /// Frames to flush, terminal work left over, or a typed request's successor may wait.
    soon: bool,
    /// Process events were read lately: those whose wakeup was skipped are read on a timer.
    processes: bool,
    /// Commands' output may be arriving, which wakes no one until there is much of it.
    piped: bool,
    /// Until the first timed pause ends.
    timed: Option<Duration>,
    /// Until the rules are due to be resolved.
    rules: Duration,
}

/// How long the capture loop may sleep: until its next sync, or sooner for what wakes no one.
fn next_wait(w: Waits) -> Duration {
    let mut wait = w.sync.min(w.rules);
    if w.soon {
        wait = wait.min(FLUSH_EVERY);
    }
    if w.processes {
        wait = wait.min(PROCESS_EVERY);
    }
    if w.piped {
        wait = wait.min(PIPED_EVERY);
    }
    w.timed.map_or(wait, |timed| wait.min(timed))
}

/// Raise the soft descriptor limit to the hard one.
fn raise_fd_limit() {
    // Every stream and connection is a descriptor: the soft limit (often
    // 1024) up to the hard one, so a crowd of clients meets the caps, not
    // a lack of descriptors (which would stop the daemon).
    // SAFETY: getrlimit/setrlimit on a local struct.
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            lim.rlim_cur = lim.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

/// Close recordings after a crash. Return the pinned byte map's id and the loss counted against it.
fn end_unclean_run(
    input: Option<&mut Input>,
    receipts: Option<&Path>,
    data_dir: &Path,
    store: &mut Store,
) -> anyhow::Result<Option<(u32, u64)>> {
    let loss = match input {
        Some(input) => {
            let mut loss = recover_receipts(input, receipts, data_dir)?;
            store.replay(&mut loss, &mut input.bytes)?;
            loss
        }
        None => receipts::Loss::default(),
    };
    let map_id = loss.kernel.map(|k| k.0);
    let mut counted = loss.kernel.map(|k| k.1);
    stored(store, |s| s.end_unclean(loss).map(|last| counted = last))
        .context("close recordings after an unclean stop")?;
    Ok(map_id.zip(counted))
}

/// The byte, metadata, and output drop counts this run continues from (see [`seed_drops`]).
fn resume_drops(
    cap: &Capture,
    checkpoint_file: &Path,
    clean: Option<(u64, u64, u64)>,
    took_over: bool,
    recovered_kernel: Option<(u32, u64)>,
) -> anyhow::Result<(u64, u64, u64)> {
    let (byte_drops, meta_drops, mut output_drops) =
        seed_drops(clean, read_counters(checkpoint_file), took_over);
    if !took_over {
        // It counted another set's losses.
        let _ = std::fs::remove_file(checkpoint_file);
    }
    if took_over && clean.is_none() {
        // Without a clean stop, a pinned total may include loss already
        // recorded by the previous daemon.
        output_drops = match recovered_kernel {
            Some((map, output)) if map == cap.byte_map_id() => output,
            _ => cap
                .stat(STAT_LOST_OUTPUT_BYTES)
                .context("read output drop counter")?,
        };
    }
    Ok((byte_drops, meta_drops, output_drops))
}

/// Everything the capture loop holds beside [`Loop`]: the server's queues, timers and relay
/// groups, drop counts and notices, and sync clocks. Fields drop in order: the loop first, the
/// pin lock after what was taken under it.
struct Daemon {
    evidence: Evidence,
    /// The rings, store, and live model.
    run: Loop,
    /// Markers the server and health notices want recorded.
    audits: Receiver<ttx_frame::v1::Marker>,
    /// Requests to watch a terminal's output live.
    observations: Receiver<observed::Request>,
    /// Track, untrack, and pause requests.
    requests: Receiver<server::TrackRequest>,
    /// Recording-level changes.
    levels: Receiver<server::LevelRequest>,
    /// The saved capture settings.
    settings: Arc<Mutex<settings::Settings>>,
    /// Keys to type into a terminal.
    typings: Receiver<server::TypeRequest>,
    /// The kernel's word on which terminal a descriptor is, when typing is allowed.
    probe: Option<ttx_bpf::Probe>,
    /// Recordings being deleted, kept out of an outage's recovery.
    deleter: Arc<delete::Deleter>,
    /// Notices for the operator.
    health: Arc<health::Health>,
    /// The pin directory, held until the daemon is gone.
    _pins_lock: Option<PinsLock>,
    /// Commands' output is read on a timer, and at the kernel's word when much of it waits.
    output: Option<Wakeup>,
    /// Rung when the server queues work for the loop, or a stop signal comes.
    bell: bell::Bell,
    /// Host capture stopped after a privacy mark failed.
    privacy_stopped: bool,
    /// Where output receipts are kept, where programs are pinned.
    receipt_files: Option<ReceiptFiles>,
    /// Written at a clean stop with the drop counts.
    clean_file: PathBuf,
    /// Written at each sync with the drop counts whose gaps are on disk.
    checkpoint_file: PathBuf,
    /// The kernel's byte drop count, as accounted.
    byte_drops: u64,
    /// The kernel's lost output byte count, as accounted.
    output_drops: u64,
    /// The counts last written to the checkpoint file.
    checkpointed: Option<(u64, u64, u64)>,
    /// Output receipts have started.
    receipts_ready: bool,
    /// When the store was last synced.
    last_sync: Instant,
    /// Told to stop, the daemon records on until the disk has caught up.
    stopping: bool,
    /// When the store was last flushed.
    last_flush: Instant,
    /// Frames may be waiting in the daemon: look again soon whatever the rings say.
    spoken: bool,
    /// The last pass left bytes unread yet wrote few: the next waits [`PACE`] first.
    paced: bool,
    /// The last pass left terminal work for the next: held events or unread bytes.
    pending: bool,
    /// The last pass typed a request: another may be queued behind it.
    typed: bool,
    /// When a pass last read process events or left queued commands: see [`PROCESS_EVERY`].
    process_seen: Instant,
    /// When a pass last read command output, or left some unread: see [`PIPED_RECENT`].
    piped_seen: Instant,
    /// The byte drops the notices have told of so far.
    told_bytes: u64,
    /// The metadata drops the notices have told of so far.
    told_meta: u64,
    /// When a storage outage was last told of.
    storage_told: Option<Instant>,
    /// Report each failed cleanup once while the recorder keeps trying.
    write_cleanup_warned: bool,
    /// Root's rules, and what was last told of their paths, and when they were resolved.
    rules: Arc<Mutex<rules::Rules>>,
    rules_told: rules::Warnings,
    rules_resolved: Instant,
    rules_applied: Result<(), String>,
    /// The directories of the rules' files, watched: a change there resolves them again.
    rules_watch: Option<File>,
    /// The watch saw a change not yet resolved.
    rules_changed: bool,
}

/// Sampling stays off the hot drain path. Never block capture on a status reader.
struct Evidence {
    heartbeat: Option<File>,
    storage: Arc<Mutex<ttx_api::v1::StorageStatus>>,
    boot: String,
    object: String,
    sampled: Instant,
    previous: Sample,
}

struct Sample {
    at: u64,
    counters: [Option<u64>; ttx_bpf_event::STAT_COUNT as usize],
    skipped: u64,
}

impl Sample {
    fn read(cap: &Capture, totals: &Written) -> Self {
        let mut counters = [None; ttx_bpf_event::STAT_COUNT as usize];
        for i in [
            ttx_bpf_event::STAT_PTY_CALLS,
            ttx_bpf_event::STAT_UNTRACKED,
            STAT_BYTE_DROP,
            STAT_LOST_OUTPUT_BYTES,
            STAT_META_DROP,
            STAT_ARGS_DROP,
            STAT_OUT_UNFOLLOWED,
            ttx_bpf_event::STAT_OUT_DROP,
            ttx_bpf_event::STAT_OUT_LOST_BYTES,
            ttx_bpf_event::STAT_OUT_LIMIT_BYTES,
            ttx_bpf_event::STAT_OUT_CEILING_BYTES,
            ttx_bpf_event::STAT_OUT_RATE_BYTES,
            ttx_bpf_event::STAT_OUT_WRITE_BYTES,
            ttx_bpf_event::STAT_OUT_CONTENTION_BYTES,
        ] {
            counters[i as usize] = cap.stat(i).ok();
        }
        Self {
            at: health::unix_ns() / 1_000_000,
            counters,
            skipped: totals.skipped,
        }
    }

    fn since(&self, before: &Self) -> Option<ttx_api::v1::CaptureWindow> {
        use ttx_bpf_event as k;
        let delta = |i: u32| self.counters[i as usize]?.checked_sub(before.counters[i as usize]?);
        let mut window = ttx_api::v1::CaptureWindow {
            from_ms: before.at,
            to_ms: self.at,
            pty_calls: delta(k::STAT_PTY_CALLS)?,
            untracked_calls: delta(k::STAT_UNTRACKED)?,
            incomplete_calls: delta(STAT_BYTE_DROP)?,
            missing_pty_bytes: delta(STAT_LOST_OUTPUT_BYTES)?,
            lost_metadata: delta(STAT_META_DROP)?,
            lost_arguments: delta(STAT_ARGS_DROP)?,
            unfollowed_commands: delta(STAT_OUT_UNFOLLOWED)?,
            lost_output_records: delta(k::STAT_OUT_DROP)?,
            missing_output_bytes: delta(k::STAT_OUT_LOST_BYTES)?,
            limited_output_bytes: delta(k::STAT_OUT_LIMIT_BYTES)?,
            skipped_records: self.skipped.checked_sub(before.skipped)?,
            ..Default::default()
        };

        // Each per-CPU counter is read separately. A write straddling a
        // sample boundary can skew the split. Keep the independent totals.
        if let [Some(ceiling), Some(rate), Some(write), Some(contention)] = [
            k::STAT_OUT_CEILING_BYTES,
            k::STAT_OUT_RATE_BYTES,
            k::STAT_OUT_WRITE_BYTES,
            k::STAT_OUT_CONTENTION_BYTES,
        ]
        .map(delta)
            && [ceiling, rate, write, contention]
                .into_iter()
                .try_fold(0u64, u64::checked_add)
                == Some(window.limited_output_bytes)
        {
            window.output_ceiling_bytes = Some(ceiling);
            window.output_rate_bytes = Some(rate);
            window.output_write_limit_bytes = Some(write);
            window.output_contention_bytes = Some(contention);
        }
        (self.at > before.at).then_some(window)
    }
}

impl Evidence {
    fn publish(&mut self, run: &Loop) {
        if self.sampled.elapsed() < Duration::from_secs(10) {
            return;
        }
        self.sampled = Instant::now();
        // The drop checkpoint can stay unchanged for days. Refresh only
        // metadata at the existing ten-second cadence, without another fsync.
        if !run.store.in_outage()
            && let Some(file) = &self.heartbeat
        {
            let _ = file.set_modified(std::time::SystemTime::now());
        }
        let next = Sample::read(&run.input.cap, &run.totals);
        let Ok(mut storage) = self.storage.try_lock() else {
            return;
        };
        storage.capture = next.since(&self.previous).map(|mut sample| {
            sample.boot.clone_from(&self.boot);
            sample.object.clone_from(&self.object);
            sample.byte_map = run.input.cap.byte_map_id();
            sample.acknowledged_cursor = run.store.acknowledged();
            sample.synced_ms = run.store.synced_ms();
            sample
        });
        self.previous = next;
    }
}

/// Skip disconnected callers only at RPC dequeue. Internal timed
/// resumes deliberately have no receiver. Cancellations count against
/// the pass budget so continuous refills cannot starve the rings.
fn pending_tracking(
    requests: &Receiver<server::TrackRequest>,
) -> impl Iterator<Item = server::TrackRequest> {
    requests
        .try_iter()
        .take(server::CONTROL_QUEUE)
        .filter(|req| !req.done.is_closed())
}

/// What the flush and rules checks still need from this pass's wait.
struct Ready {
    any: bool,
    rules: bool,
}

impl Daemon {
    /// One pass of the capture loop: wait for the rings, answer what the server queued, drain,
    /// account for losses, and flush and sync when due.
    fn pass(&mut self) -> anyhow::Result<()> {
        let ready = self.wait()?;
        self.write_audits()?;

        // Take one request before servicing controls. Keys arriving
        // during a slow scan must wait behind any earlier disable or
        // pause. Likewise, a timer expiring during the tracking batch
        // may have already been superseded by a newly queued pause.
        let typing = self.typings.try_recv().ok();
        self.apply_levels()?;
        let cutoff = Instant::now();
        self.apply_tracking();
        self.end_timed_pauses(cutoff)?;

        // Items, not frames: a writer's pieces are joined into a few.
        let before = self.run.totals.byte_items;
        let meta_before = self.run.input.meta.published();
        let piped_before = self.run.input.output_position();
        let work = self.run.drain()?;

        // A little pipe output wakes no one. Use the short process timer while a
        // known backlog remains instead of waiting out the idle interval.
        if work == Drain::CommandsPending || self.run.input.meta.published() != meta_before {
            self.process_seen = Instant::now();
        }
        if self.run.input.output_position() != piped_before || self.run.input.output_pending() {
            self.piped_seen = Instant::now();
            // It is to be written soon too, and wakes no one.
            self.spoken = true;
        }
        self.pending = work == Drain::TerminalPending;
        self.paced = self.pending && self.run.totals.byte_items - before < PACE_BELOW;
        self.notice_privacy_stop()?;

        // Keys are typed only once everything the terminal already said is
        // written, and one request a pass, so each one's echo is written
        // before the next request is recorded.
        self.typed = typing.is_some();
        if let Some(req) = typing {
            self.type_request(req)?;
        }
        self.run.follow_releases()?;
        self.tell_drops()?;
        self.answer_observers()?;
        self.health.flush();
        self.flush_and_sync(ready)?;
        self.tell_storage();
        Ok(())
    }

    /// Wait for a ring, the bell or the rules' watch, until [`wait_for`](Self::wait_for) says.
    /// An interrupted wait behaves like a timeout, with no ready descriptors.
    fn wait(&mut self) -> anyhow::Result<Ready> {
        if self.paced {
            std::thread::sleep(PACE);
        }

        // A burst of path changes wakes the loop once. Leave the watch
        // out until the pending change has been resolved.
        let cap = &self.run.input.cap;
        let sources = [
            Some(cap.bytes().as_fd()),
            Some(cap.meta().as_fd()),
            Some(self.bell.as_fd()),
            self.rules_watch
                .as_ref()
                .filter(|_| !self.rules_changed)
                .map(AsFd::as_fd),
            self.output.as_ref().map(AsFd::as_fd),
        ];
        let seen = match ring::wait(sources, self.wait_for()) {
            Ok(seen) => seen,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => [false; 5],
            Err(e) => return Err(e).context("poll"),
        };
        let [bytes, meta, bell, rules, wake] = seen;

        // Before the channels are read: a send after this rings again.
        if bell {
            self.bell.answer();
        }

        // Likewise for output. An interrupted acknowledgement leaves
        // the notification pending for the next pass.
        if wake
            && let Some(output) = &self.output
            && let Err(e) = output.acknowledge()
            && e.kind() != std::io::ErrorKind::Interrupted
        {
            return Err(e).context("acknowledge command output wakeup");
        }

        // Only a ring's readiness says frames may be waiting.
        self.spoken |= bytes || meta;
        Ok(Ready {
            any: seen.contains(&true),
            rules,
        })
    }

    /// How long the loop may sleep: until the next sync, or sooner while something waits that
    /// wakes no one: frames to flush, terminal work left over, process events and command
    /// output read on a timer, a typed request's successor, a timed pause or the rules due.
    fn wait_for(&self) -> Duration {
        let rules = if self.rules_changed {
            RULES_SOONEST
        } else {
            RULES_EVERY
        };
        let sync = if self.stopping {
            STOP_LOOK_EVERY
        } else {
            SYNC_EVERY.saturating_sub(self.last_sync.elapsed())
        };
        next_wait(Waits {
            sync,
            soon: self.spoken || self.pending || self.typed,
            processes: self.process_seen.elapsed() < PROCESS_RECENT,
            // shortcut: command output is looked for on a timer at pipes, as before, and for
            // a while after any is read (a command followed from before a lower level, quiet
            // longer than that, waits up to a second); a throttled wakeup of its ring for a
            // little too, as process events have, would let pipes sleep.
            piped: self.run.store.record_commands || self.piped_seen.elapsed() < PIPED_RECENT,
            timed: self
                .run
                .pauses
                .timed
                .iter()
                .map(|t| t.due.saturating_duration_since(Instant::now()))
                .min(),
            rules: rules.saturating_sub(self.rules_resolved.elapsed()),
        })
    }

    /// Record the queued audit markers.
    fn write_audits(&mut self) -> anyhow::Result<()> {
        while let Ok(m) = self.audits.try_recv() {
            stored(&mut self.run.store, |s| s.marker(&m, &mut self.run.totals))
                .context("write audit")?;
        }
        Ok(())
    }

    /// Service the pending controls before timers and typed keys.
    fn apply_tracking(&mut self) {
        for req in pending_tracking(&self.requests) {
            let change = self.run.set_tracking(&req);
            let reply = self
                .run
                .refresh_pauses()
                .and(change)
                .unwrap_or_else(|e| Err(format!("{e:#}")));
            let _ = req.done.send(reply);
        }
    }

    /// Timed pauses whose time is up resume, as root would ask.
    fn end_timed_pauses(&mut self, now: Instant) -> anyhow::Result<()> {
        let timed_evidence = self.run.meta_drops;
        let due: Vec<TimedPause> = self
            .run
            .pauses
            .timed
            .iter()
            .filter(|t| t.due <= now)
            .copied()
            .collect();
        if due.is_empty() {
            return Ok(());
        }
        self.run.pauses.timed.retain(|t| t.due > now);
        for TimedPause {
            tty: ptr,
            index,
            uid,
            first_seen,
            until_ms,
            ..
        } in due
        {
            if self.run.meta_drops != timed_evidence {
                break;
            }

            // TrackingPlan verifies the saved lifetime and owner after the
            // drain, including any PTY release that was still on the ring.
            let (done, _) = tokio::sync::oneshot::channel();
            let req = server::TrackRequest {
                pid: 0,
                peer: server::PeerPin::Unsupported,
                uid: 0,
                index,
                expected_terminal: Some((ptr, first_seen, uid)),
                tracked: true,
                reason: "the timed pause ended".into(),
                private: false,
                pause: true,
                for_secs: 0,
                binary: None,
                hold: false,
                done,
            };
            // Its timer is gone either way: a pause that stays is said, not left silent.
            match self.run.set_tracking(&req) {
                Ok(Ok(_)) => {}
                // Not a refusal of this terminal: its time comes again shortly.
                Ok(Err(why)) if why == BUSY => {
                    self.run.pauses.timed.push(TimedPause {
                        tty: ptr,
                        index,
                        due: Instant::now() + RETRY_RESUME,
                        until_ms,
                        uid,
                        first_seen,
                    });
                }
                Ok(Err(why)) => eprintln!("ttxd: pts{index} stays paused past its time: {why}"),
                Err(e) => eprintln!("ttxd: end a timed pause on pts{index}: {e:#}"),
            }
        }
        self.run.refresh_pauses()
    }

    /// Stop recording, once, when the kernel has stopped host capture for privacy.
    fn notice_privacy_stop(&mut self) -> anyhow::Result<()> {
        if !self.privacy_stopped
            && self
                .run
                .input
                .cap
                .privacy_stopped()
                .context("read kernel privacy stop")?
        {
            self.privacy_stopped = true;
            let mut settings = self
                .settings
                .lock()
                .map_err(|_| anyhow::anyhow!("settings poisoned"))?;
            stop_recording_for_privacy(&mut settings, &mut self.run.store, &self.health);
        }
        Ok(())
    }

    /// Type one request's keys once the rings are drained, answer it, and note it on record.
    fn type_request(&mut self, req: server::TypeRequest) -> anyhow::Result<()> {
        let mut passes = 0;
        while passes < DRAIN_PASSES && self.run.drain()? == Drain::TerminalPending {
            passes += 1;
        }
        let unsure = lock(&self.run.live).map_or(true, |model| model.uncertain_through != 0);
        let typed = if self
            .run
            .input
            .cap
            .privacy_stopped()
            .context("read kernel privacy stop")?
        {
            Err(server::TypeError::Refused(
                "host capture is stopped after a privacy mark failed".into(),
            ))
        } else if !self.settings.lock().is_ok_and(|s| s.input) {
            // An administrator may have disabled input since admission.
            Err(server::TypeError::Refused(server::INPUT_DISABLED.into()))
        } else if passes >= DRAIN_PASSES {
            Err(server::TypeError::Refused(
                "capture is too busy to place the keys: nothing typed".into(),
            ))
        } else if unsure {
            Err(server::TypeError::Refused(
                "the daemon lost track of some processes: nothing typed".into(),
            ))
        } else {
            type_keys(
                &req,
                self.probe.as_mut(),
                &mut self.run.store,
                &mut self.run.totals,
                self.run.untracked.as_ref(),
            )
        };
        let (kind, what) = match &typed {
            Ok(queued) => (
                "input",
                format!(
                    "{}: {queued} of {} bytes from {}",
                    req.id,
                    req.data.len(),
                    req.who
                ),
            ),
            Err(server::TypeError::Refused(why)) => (
                "input-refused",
                format!("{}: {why} (from {})", req.id, req.who),
            ),
            Err(server::TypeError::Unrecorded(why)) => {
                // The store may be unable to take even this: say it where it will be seen.
                eprintln!(
                    "ttxd: keys typed into {} for {} went unrecorded: {why}",
                    req.id, req.who
                );
                (
                    "input-unrecorded",
                    format!("{}: {why} (from {})", req.id, req.who),
                )
            }
        };
        let note = ttx_frame::v1::Marker {
            kind: kind.into(),
            tty: Some(ttx_frame::v1::TtyRef {
                tty_ptr: req.tty,
                index: req.index,
            }),
            uid: req.uid,
            reason: what,
            private: false,
        };
        // The sender hears first: a note that cannot be written must not leave it guessing.
        let _ = req.done.send(typed);
        if let Err(error) = stored(&mut self.run.store, |s| {
            s.marker(&note, &mut self.run.totals)
        }) {
            eprintln!("ttxd: could not note typed input: {error:#}");
        }
        self.spoken = true;
        Ok(())
    }

    /// Record the kernel's new drops as gaps and tell the operator of them.
    fn tell_drops(&mut self) -> anyhow::Result<()> {
        account_drops(
            &self.run.input.cap,
            &mut self.run.store,
            &mut self.run.totals,
            &mut self.byte_drops,
            &mut self.output_drops,
        )?;
        let skipped = std::mem::take(&mut self.run.store.runs.skipped);
        if skipped != 0 {
            self.health.losses.add(Cause::RunLimit, skipped, 0);
            self.health.emit(
                "run-capacity",
                skipped,
                &format!(
                    "{skipped} execution events omitted at the run limit to preserve active writers"
                ),
            );
        }
        if self.byte_drops > self.told_bytes {
            let n = self.byte_drops - self.told_bytes;
            self.health.emit(
                "byte-drop",
                n,
                &format!(
                    "capture missed part or all of {n} terminal writes (a gap in the recordings)"
                ),
            );
        }
        if self.run.meta_drops > self.told_meta {
            let n = self.run.meta_drops - self.told_meta;
            self.health.emit(
                "meta-drop",
                n,
                &format!("{n} process events were lost (terminals open then end there)"),
            );
        }
        (self.told_bytes, self.told_meta) = (self.byte_drops, self.run.meta_drops);
        Ok(())
    }

    /// Add what was lost since the last call to the totals `ttx status` shows.
    fn count_losses(&mut self) {
        let losses = &self.health.losses;
        losses.kernel(&self.run.input.cap);
        let store = &mut self.run.store;
        losses.take(Cause::Storage, &mut store.missed.storage);
        losses.take(Cause::Crash, &mut store.missed.crash);
        losses.take(Cause::Uncertain, &mut store.missed.uncertain);
        if let Some(scripts) = &mut store.scripts {
            losses.take(Cause::Scripts, &mut scripts.missed);
        }
        if let Some(piped) = &mut store.runs.piped {
            losses.take(Cause::Unfollowed, &mut piped.turned_away);
            losses.take(Cause::CutShort, &mut piped.short);
            losses.take(Cause::EndUnknown, &mut piped.unended);
            losses.take(Cause::Unwritten, &mut piped.failed);
        }
    }

    /// The last count of a stop, starts left out while it drained among it.
    fn save_losses(&mut self) {
        let skipped = std::mem::take(&mut self.run.store.runs.skipped);
        self.health.losses.add(Cause::RunLimit, skipped, 0);
        self.count_losses();
        self.health.losses.keep();
    }

    /// Answer the queued requests to watch a terminal's output.
    fn answer_observers(&mut self) -> anyhow::Result<()> {
        for req in self.observations.try_iter().take(server::LIVE_STREAMS) {
            if req.done.is_closed() {
                continue;
            }
            let caller_tty = lock(&self.run.live)?.ctty_of(req.pid).map(|(ptr, _)| ptr);
            let _ = req.done.send(self.run.store.subscribe_observed(
                req.id,
                caller_tty,
                self.run.untracked.as_ref(),
                (self.byte_drops, self.output_drops),
            ));
        }
        Ok(())
    }

    /// Flush the segments when frames wait, and each second sync them, or try to end a
    /// storage outage.
    fn flush_and_sync(&mut self, ready: Ready) -> anyhow::Result<()> {
        // An outage is ended by the sync below; a flush then would only count false losses.
        if self.spoken && self.last_flush.elapsed() >= FLUSH_EVERY && !self.run.store.in_outage() {
            stored(&mut self.run.store, Store::flush).context("flush segments")?;
            self.last_flush = Instant::now();
            self.spoken = ready.any;
        }
        if self.last_sync.elapsed() >= SYNC_EVERY {
            match self.run.input.cap.finish_writes() {
                Ok(()) => self.write_cleanup_warned = false,
                Err(error) if !self.write_cleanup_warned => {
                    eprintln!("ttxd: retire idle write hooks: {error}");
                    self.health.emit(
                        "write-hook-cleanup",
                        1,
                        "Could not remove idle write hooks. Recording continues while the daemon retries. Check the daemon log for the affected hook.",
                    );
                    self.write_cleanup_warned = true;
                }
                Err(_) => {}
            }
            if self.run.store.in_outage() {
                // It may have waited behind the write that failed.
                self.checkpointed = None;
                match recover_store(&mut self.run.store, &mut self.run.totals, &self.deleter) {
                    Ok(Some(lost)) => {
                        if let Some(files) = &self.receipt_files
                            && !self.receipts_ready
                        {
                            stored(&mut self.run.store, |s| {
                                start_receipts(&self.run.input.bytes, files, s, self.output_drops)
                                    .map(|()| self.receipts_ready = true)
                            })?;
                        }
                        self.health.emit(
                            "storage-recovered",
                            1,
                            &format!(
                                "the store can write again: {lost} records were lost, a gap in \
                                 the record"
                            ),
                        );
                        self.storage_told = None;
                    }
                    Ok(None) => {}
                    Err(e) if store::storage_trouble(&e) => {}
                    Err(e) => return Err(e).context("end the storage outage"),
                }
            } else {
                stored(&mut self.run.store, Store::pass).context("sync segments")?;
                // The gaps for these counts are written: a kill from here on does not
                // report them again.
                let counts = (self.byte_drops, self.run.meta_drops, self.output_drops);
                if self.run.store.take_unreplaced() {
                    self.checkpointed = None;
                }
                if !self.run.store.in_outage() && self.checkpointed != Some(counts) {
                    let text = format!("{} {} {}", counts.0, counts.1, counts.2);
                    let written = self
                        .run
                        .store
                        .write_after(&self.checkpoint_file, text.into_bytes());
                    match written {
                        Ok(()) => self.checkpointed = Some(counts),
                        Err(error) => {
                            eprintln!("ttxd: write {}: {error}", self.checkpoint_file.display())
                        }
                    }
                }
            }
            if self.run.pauses.check_exits() {
                self.run.refresh_pauses()?;
            }
            self.last_sync = Instant::now();
            self.count_losses();
            self.evidence.publish(&self.run);
        }

        // A directory changing as a package manager writes it is looked at no more than four
        // times a second.
        if ready.rules {
            self.rules_changed |= self.rules_watch.as_mut().is_some_and(changed);
        }
        let due = self.rules_resolved.elapsed();
        if due >= RULES_EVERY || (due >= RULES_SOONEST && self.rules_changed) {
            self.rules_changed = false;
            self.resolve_rules()?;
        }
        Ok(())
    }

    /// Resolve root's rules' paths again and give the kernel what changed. What is wrong is
    /// told when it changes, not each minute it lasts.
    fn resolve_rules(&mut self) -> anyhow::Result<()> {
        self.rules_resolved = Instant::now();
        let warnings = apply_rules(
            &mut self.run.input.cap,
            &self.rules,
            &mut self.rules_applied,
        )?;
        self.tell_rules(warnings);
        Ok(())
    }

    fn tell_rules(&mut self, warnings: rules::Warnings) {
        if warnings != self.rules_told {
            for warning in &warnings {
                eprintln!("ttxd: {warning}");
            }
            if !warnings.is_empty() {
                self.health.emit("rules", 1, &warnings.join("; "));
            }
            self.rules_told = warnings;
        }
    }

    /// Tell of a storage outage when it starts, and again every ten minutes it lasts.
    fn tell_storage(&mut self) {
        if self.run.store.in_outage()
            && self
                .storage_told
                .is_none_or(|t| t.elapsed() >= STORAGE_RETELL)
        {
            self.health.emit(
                "storage-failing",
                1,
                "the store's disk is full or failing: nothing is recorded until it has room",
            );
            self.storage_told = Some(Instant::now());
        }
    }

    /// Final counters and evidence that a successor may resume an existing
    /// writer. The level only needs to allow continuation, even at ptys.
    fn handoff_generation(&mut self, cut_short: bool) -> anyhow::Result<Option<(u32, u64)>> {
        account_drops(
            &self.run.input.cap,
            &mut self.run.store,
            &mut self.run.totals,
            &mut self.byte_drops,
            &mut self.output_drops,
        )?;
        Ok(
            if self.receipt_files.is_some()
                && !cut_short
                && !self.run.store.in_outage()
                && !self.run.input.cap.privacy_stopped()?
                && self.run.input.cap.configured_level()? != Level::Shells
            {
                self.run
                    .store
                    .args_dropped()
                    .map(|dropped| (self.run.input.cap.byte_map_id(), dropped))
            } else {
                None
            },
        )
    }

    /// Told to stop, go on recording until little is left that is not on disk, within
    /// [`STOP_CATCH_UP`]. In an outage there is nothing to wait for.
    fn catch_up(&mut self) -> anyhow::Result<()> {
        self.stopping = true;
        let deadline = Instant::now() + STOP_CATCH_UP;
        while Instant::now() < deadline && !self.run.store.in_outage() {
            let mut caught_up = false;
            stored(&mut self.run.store, |store| {
                caught_up = store.catch_up(STOP_LEFT)?;
                Ok(())
            })
            .context("sync before the stop")?;
            self.tell_storage();
            if caught_up {
                break;
            }
            self.pass()?;
        }
        Ok(())
    }

    /// Drain what the rings hold, within [`STOP_DRAIN`], sync, and write the clean-stop counts
    /// unless the store is failing or capture was cut short.
    fn stop(mut self) -> anyhow::Result<()> {
        self.run
            .store
            .cut_all_observed("the capture daemon stopped");

        // Each pass takes fixed producer snapshots. An exit consumed on a
        // later pass can have its own queued end, beyond the first snapshot.
        let pending = self.run.drain_until(|_, work| work == Drain::Quiet)?;
        if pending == Some(Drain::CommandsPending) {
            // A command backlog does not invalidate terminal bindings
            // or prevent active writers from resuming on pinned maps.
            eprintln!("ttxd: command drain timed out: exited commands may have incomplete output");
        }
        let cut_short = pending == Some(Drain::TerminalPending);
        let last_read = Instant::now();

        // Unreadable evidence rules out a handoff. Still retire a stale
        // checkpoint and sync the output already drained before returning.
        let generation = self.handoff_generation(cut_short);
        let handoff = self
            .run
            .store
            .runs
            .pause(generation.as_ref().copied().unwrap_or(None), &self.run.live);
        if let Some(piped) = self.run.store.runs.piped.as_mut() {
            piped.stop(health::unix_ns(), true);
            piped.settle();
        }
        let synced = stored(&mut self.run.store, Store::sync).context("final sync");
        self.save_losses();
        synced?;
        handoff.context("cannot rule out a stale command handoff at shutdown")?;
        generation.context("check recording state at shutdown")?;

        // A stop in an outage is not clean: the next start must not trust a
        // replay whose gap and releases never reached the disk.
        if self.run.store.in_outage() {
            let _ = recover_store(&mut self.run.store, &mut self.run.totals, &self.deleter);
            self.save_losses();
        }
        if self.run.store.in_outage() {
            eprintln!("ttxd: stopped with the store failing: the next start trusts no binding");
        } else if cut_short {
            eprintln!("ttxd: stopped with capture still busy: the next start trusts no binding");
        } else {
            std::fs::write(
                &self.clean_file,
                format!(
                    "{} {} {}",
                    self.byte_drops, self.run.meta_drops, self.output_drops
                ),
            )
            .with_context(|| format!("write {}", self.clean_file.display()))?;
        }
        eprintln!(
            "ttxd: stopped; {} frames, {} terminals ({} resumed), {} skipped, byte drops {}, meta drops {}, bad version {}, last sync {} ms",
            self.run.totals.frames,
            self.run.totals.terminals_seen,
            self.run.totals.terminals_resumed,
            self.run.totals.skipped,
            self.byte_drops,
            self.run.meta_drops,
            self.run.bad_version,
            last_read.elapsed().as_millis()
        );
        Ok(())
    }
}

/// Ensure recordings never start in a store readable by other users.
fn prepare_store(dir: &Path) -> anyhow::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))?;
    let meta = fs::symlink_metadata(dir).with_context(|| format!("inspect {}", dir.display()))?;
    anyhow::ensure!(
        meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o777 == 0o700,
        "{} must be a root-owned directory accessible only to root (mode 0700)",
        dir.display(),
    );
    Ok(())
}

/// Terminal ordering takes priority. A stop or a switch to shells
/// also needs command output through the last producer snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Drain {
    TerminalPending,
    CommandsPending,
    Quiet,
}

/// One generation of capture descriptors and their exclusive readers.
/// Mapping a replacement never advances the previous generation.
struct Input {
    cap: Capture,
    bytes: receipts::ByteRing,
    meta: Reader,
    args: Option<Reader>,
    out: Option<Reader>,
}

impl Input {
    /// Called once under the daemon's pin lock or for a fresh unpinned
    /// object. All mappings must succeed before consuming a clean handoff.
    fn open(cap: Capture) -> anyhow::Result<Self> {
        // SAFETY: The daemon has exclusive consumption for this pin set
        // or owns the only unpinned handles. Capture verified distinct IDs.
        unsafe {
            let bytes = cap.bytes().reader().context("mmap BYTES ring")?;
            Ok(Self {
                bytes: receipts::ByteRing::new(cap.byte_map_id(), bytes),
                meta: cap.meta().reader().context("mmap META ring")?,
                args: cap
                    .args()
                    .map(|m| m.reader())
                    .transpose()
                    .context("mmap ARGS ring")?,
                out: cap
                    .out()
                    .map(|m| m.reader())
                    .transpose()
                    .context("mmap OUT ring")?,
                cap,
            })
        }
    }

    fn output_position(&self) -> Option<u64> {
        self.out.as_ref().map(Reader::published)
    }

    fn output_pending(&self) -> bool {
        self.out
            .as_ref()
            .is_some_and(|ring| ring.published() != ring.producer())
    }
}

/// Service each ring up to its own budget and producer snapshot.
fn drain(
    input: &mut Input,
    store: &mut Store,
    live: &SharedLive,
    totals: &mut Written,
    bad_version: &mut u64,
    meta_drops: &mut u64,
    untracked: Option<&ttx_bpf::Untracked>,
) -> anyhow::Result<Drain> {
    let Input {
        cap,
        meta,
        args,
        out,
        ..
    } = input;
    let mut live = lock(live)?;

    // A release that preceded a byte no newer than this cutoff has already
    // reserved a metadata record or incremented the loss counter.
    let frontier = monotonic_ns();
    let clock_change = store.begin_pass();

    // A pending gap starts at the previous host frame, before the new clock marker.
    account_meta_loss(cap, store, &mut live, totals, meta_drops, untracked)?;
    if let Some(marker) = clock_change {
        stored(store, |s| s.marker(&marker, totals))?;
    }
    store.args_lost(command_counters(cap)?);
    if !hold_meta(meta, store, &mut live, totals, bad_version)? {
        store.publish_open();
        return Ok(Drain::TerminalPending);
    }

    // Save this boundary before reading any arguments. A discarded output
    // cannot let a newer writer pass the arguments that describe it.
    let out_target = out.as_ref().map(Reader::producer);

    // Sample after the output frontier and before the argument frontier. A dropped
    // notice can concern a writer whose descriptor this very pass will register.
    let out_lost = cap
        .stat(ttx_bpf_event::STAT_OUT_DROP)
        .context("read output drop counter")?;
    let args_caught_up = read_args(args.as_mut(), store, &mut live, totals, bad_version)?;
    if cap.supports_mutes() {
        darken_muted(cap, store)?;
    }
    let bytes_pending = write_bytes(input, store, &mut live, totals, bad_version, frontier)?;
    // The byte ring is empty up to the frontier: the events held are
    // before every byte still to come.
    if !bytes_pending {
        while live.held.front().is_some_and(|ev| ev.ts_ns < frontier) {
            if let Some(ev) = live.held.pop_front() {
                apply_meta(&ev, store, &mut live, totals)?;
            }
        }
        if frontier >= store.exclusion_boundary() {
            let result = store.advance_exclusions(frontier, totals);
            storage_result(store, result).context("close inherited terminal exclusions")?;
        }
    }
    live.publish_progress(frontier);
    // write_bytes has published the whole pass, including bytes that
    // preceded an exit processed after the last terminal write.
    store
        .publish_holds()
        .context("retire held terminal programs")?;
    store.publish_open();
    deliver_observed(&input.cap, store)?;
    let terminal_work_pending = bytes_pending || !live.held.is_empty();
    let scripts = store.scripts_noted(&live);
    // Let API readers see the completed terminal model while pipe writes run.
    drop(live);
    for (started, place) in scripts {
        stored(store, |s| s.keep_script(&started, place, untracked, totals))?;
    }
    // Service terminal writes before pipe output. Keep the bounded pipe pass
    // so queued end records can report their exact trailing gaps.
    // The snapshot and argument budget keep output behind its command metadata.
    if let Some((ring, target)) = input.out.as_mut().zip(out_target)
        && store.prepare_pipe_output(args_caught_up, out_lost)
    {
        write_pipe_output(ring, store, totals, bad_version, target)?;
    }

    if terminal_work_pending {
        Ok(Drain::TerminalPending)
    } else if !args_caught_up
        || out_target
            .zip(input.output_position())
            .is_some_and(|(target, at)| at != target)
    {
        Ok(Drain::CommandsPending)
    } else {
        Ok(Drain::Quiet)
    }
}

fn command_counters(cap: &Capture) -> anyhow::Result<[u64; 3]> {
    Ok([
        cap.stat(STAT_ARGS_DROP).context("read args drop counter")?,
        cap.stat(STAT_PRIVATE_FULL)
            .context("read private mark counter")?,
        cap.stat(STAT_OUT_UNFOLLOWED)
            .context("read unfollowed output counter")?,
    ])
}

/// Do not lose the kernel snapshot if a span marker fills the disk.
/// Revisit only unbound processes, now with no open files to mark.
fn restore_exclusions(
    store: &mut Store,
    held: &[(u32, u32)],
    totals: &mut Written,
) -> anyhow::Result<()> {
    if let Err(error) = store.reopen_spans(held, totals) {
        storage_result(store, Err(error))?;
        store.reopen_spans(held, totals)?;
    }
    Ok(())
}

/// Recover both the display mask and the store's exclusions from the
/// same kernel evidence, without publishing a partial walk.
fn recover_pauses(
    live: &mut Live,
    store: &mut Store,
    set: &ttx_bpf::Untracked,
) -> anyhow::Result<()> {
    let dark = set.all().context("read pinned untracked terminals")?;
    let mut recovered = HashMap::with_capacity(dark.len());
    for &ptr in &dark {
        recovered.insert(
            ptr,
            set.is_private(ptr).context("identify private terminals")?,
        );
    }
    live.restore_pauses(recovered);
    store.reconcile_dark(dark);
    Ok(())
}

/// Turn a rise in the kernel's metadata loss counter into a gap, after which the live model
/// trusts nothing older and the untracked set is marked dark afresh.
fn account_meta_loss(
    cap: &Capture,
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
    meta_drops: &mut u64,
    untracked: Option<&ttx_bpf::Untracked>,
) -> anyhow::Result<()> {
    let meta = cap.stat(STAT_META_DROP).context("read meta drop counter")?;
    if meta > *meta_drops {
        let through = monotonic_ns();
        live.lose_metadata(through);
        store.lose_exclusion_bindings(through);
        stored(store, |s| s.meta_gap(meta - *meta_drops, through, totals))?;
        // A held program's exec may have been among what was lost.
        let held = cap.rule_tasks()?;
        store.expect_missing_exits(&held, monotonic_ns());
        restore_exclusions(store, &held, totals)?;
        if let Some(set) = untracked {
            recover_pauses(live, store, set)?;
        }
        *meta_drops = meta;
    }
    Ok(())
}

/// Hold process events up to the current producer position. A busy
/// reservation or exhausted budget defers the byte pass.
fn hold_meta(
    ring: &mut Reader,
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
    bad_version: &mut u64,
) -> anyhow::Result<bool> {
    let target = ring.producer();
    for _ in 0..DRAIN_BUDGET {
        let Some(item) = ring.read_before(target).context("read META ring")? else {
            break;
        };

        // The version first: an older build's events are another size.
        let bytes = item.data();
        let version = bytes
            .get(..4)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_ne_bytes);
        if version.is_some_and(|v| v != EVENT_VERSION) {
            *bad_version += 1;
        } else if let Some(ev) = decode::<MetaEvent>(bytes) {
            if ev.ts_ns > live.uncertain_through {
                // Do not acknowledge a held exec until its recovery record
                // exists. A failed write leaves this item for the next daemon.
                store
                    .remember_held_exec(&ev)
                    .context("retain held terminal exec")?;
                live.held.push_back(ev);
            }
        } else {
            totals.skipped += 1;
        }
        item.consume();
        ring.publish();
    }

    // A pass can end with discarded reservations alone.
    ring.publish();
    Ok(ring.published() == target)
}

/// Keep the arguments in launch order. Release their space before a
/// potentially slow store write, including on takeover.
fn read_args(
    ring: Option<&mut Reader>,
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
    bad_version: &mut u64,
) -> anyhow::Result<bool> {
    let target = ring.as_deref().map(Reader::producer);

    // The byte pass also needs this stable ordering when draining a
    // legacy capture with no argument ring.
    let queued = store::Queued::ordered(live.held.make_contiguous());
    let Some((ring, target)) = ring.zip(target) else {
        return Ok(true);
    };

    // Copy before publishing, reusing the allocation only within this pass.
    let mut area = Vec::new();
    for _ in 0..DRAIN_BUDGET {
        let Some(item) = ring.read_before(target).context("read ARGS ring")? else {
            break;
        };
        let header = header_and_payload::<ttx_bpf_event::ArgsHeader>(
            item.data(),
            ttx_bpf_event::ARGS_VERSION,
            |h| (h.version, h.len),
            totals,
            bad_version,
        )
        .filter(|(h, _)| h.ts_ns > live.uncertain_through)
        .map(|(h, payload)| {
            payload.clone_into(&mut area);
            h
        });
        item.consume();
        ring.publish();
        if let Some(h) = header {
            let fresh = monotonic_ns().saturating_sub(h.ts_ns) < 1_000_000_000;
            stored(store, |s| {
                s.args_with_held(&h, &area, fresh, &queued, totals)
            })?;
        }
    }
    ring.publish();
    Ok(ring.published() == target)
}

/// Muted commands, and the processes muted, marked dark: what they start is not read.
fn darken_muted(cap: &mut Capture, store: &Store) -> anyhow::Result<()> {
    if let Some(mutes) = &store.runs.mutes {
        let dark = std::mem::take(
            &mut mutes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .darken,
        );
        for tgid in dark {
            if let Err(error) = cap.darken(tgid) {
                eprintln!("ttxd: mark muted process: {error}");
                cap.stop_for_privacy()
                    .context("stop after a failed mute mark")?;
                break;
            }
        }
    }
    Ok(())
}

/// Write the byte ring's terminal writes older than `frontier`, with the held process events
/// before each. Returns whether bytes remain for another pass.
fn write_bytes(
    input: &mut Input,
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
    bad_version: &mut u64,
    frontier: u64,
) -> anyhow::Result<bool> {
    let observing = store.observed_drop_cursor().is_some();
    let budget = if observing {
        observed::DRAIN_BUDGET
    } else {
        DRAIN_BUDGET
    };
    let result = write_items(
        &mut input.bytes,
        store,
        live,
        totals,
        bad_version,
        frontier,
        budget,
    );
    // Every exit: the receipts reach the kernel before the ring forgets their items.
    let flushed = store
        .settle(&mut input.bytes)
        .context("write output receipts");
    let deferred = result?;
    flushed?;
    Ok(deferred || ring_pending(input.cap.bytes()).context("sample capture ring readiness")?)
}

/// Items read between acknowledgements: each batch's receipts are written in one call.
const RECEIPT_BATCH: u32 = 256;

/// The most bytes one frame joins of a writer's adjacent pieces, and the piece below which a
/// join starts: a frame's own cost is worth sharing for lines, not for chunks already this
/// size, where the joining copy costs more than it saves.
const JOIN_BYTES: usize = 4096;
const JOIN_BELOW: usize = 1024;
/// How long after a frame's first piece a later one may join it: the frame is dated by its
/// first, so a backlog read late (a restart, a slow sync) keeps its own times.
const JOIN_WITHIN_NS: u64 = 1_000_000;

/// The loop of [`write_bytes`]. Returns whether it stopped at the frontier.
///
/// A line's text and its line end are two driver calls, so two ring items; pieces the ring
/// holds side by side, of one writer on one terminal with nothing to apply between them, are
/// written as one frame, each with its own receipt (see [`joinable`]).
fn write_items(
    ring: &mut receipts::ByteRing,
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
    bad_version: &mut u64,
    frontier: u64,
    mut budget: u32,
) -> anyhow::Result<bool> {
    let mut batch = 0;
    let mut joined = Vec::new();
    let mut pieces = Vec::new();
    while budget > 0
        && let Some(record) = ring.next()?
    {
        budget -= 1;
        let pos = record.position();
        let Some((h, data)) = header_and_payload::<ByteHeader>(
            record.data(),
            EVENT_VERSION,
            |h| (h.version, h.len),
            totals,
            bad_version,
        ) else {
            record.consume();
            continue;
        };
        let uncertain = h.ts_ns <= live.uncertain_through;
        if !uncertain && h.ts_ns >= frontier {
            // Left unread: acknowledged, it would have no log position.
            return Ok(true);
        }
        pieces.clear();
        // Advance over the whole reserved record, but receipt only its payload.
        let mut last = record;
        pieces.push((pos, data.len()));
        let mut written = h;
        if uncertain {
            store.at_ring(pos);
            if h.subtype == ttx_bpf_event::PTY_TYPE_SLAVE {
                store_discard(store, h.tty_ptr, data.len(), totals)?;
            }
        } else {
            joined.clear();
            // During an outage nothing is written: each item counts as one record lost.
            if h.subtype == ttx_bpf_event::PTY_TYPE_SLAVE
                && whole_call(&h)
                && data.len() < JOIN_BELOW
                && !store.in_outage()
            {
                // The first process event after this one must be applied before what follows.
                let next_idx = live.held.partition_point(|ev| ev.ts_ns <= h.ts_ns);
                let until = live
                    .held
                    .get(next_idx)
                    .map_or(frontier, |ev| ev.ts_ns.min(frontier))
                    .min(store.exclusion_boundary());
                while budget > 0
                    && let Some(adjacent) = ring.adjacent(last)?
                    && let Some(next) = decode::<ByteHeader>(adjacent.data())
                    && joinable(&h, &next, until, live.uncertain_through)
                    && let Some(more) = adjacent
                        .data()
                        .get(size_of::<ByteHeader>()..size_of::<ByteHeader>() + next.len as usize)
                    && written.len as usize + more.len() <= JOIN_BYTES
                {
                    if joined.is_empty() {
                        // The first call may be too old to associate while
                        // the next one, on the same writer, is still valid.
                        if older_byte(&h, live.sighting(h.tty_ptr))
                            || older_byte(&h, store.binding(h.tty_ptr))
                        {
                            break;
                        }
                        joined.extend_from_slice(data);
                    }
                    joined.extend_from_slice(more);
                    written.len += next.len;
                    written.total = written.total.saturating_add(next.total);
                    last = adjacent;
                    pieces.push((last.position(), more.len()));
                    budget -= 1;
                }
            }
            if pieces.len() == 1 {
                store.at_ring(pos);
            } else {
                store.at_ring_run(&pieces);
            }
            let bytes = if joined.is_empty() { data } else { &joined };
            write_byte(&written, bytes, store, live, totals)?;
        }
        last.consume();
        totals.byte_items += pieces.len() as u64;
        batch += pieces.len() as u32;
        if batch >= RECEIPT_BATCH {
            store.settle(ring).context("write output receipts")?;
            batch = 0;
        }
    }
    Ok(false)
}

/// Whether output item `next` continues `first` in one frame: a whole call of the same version,
/// terminal, side, writer and state (a state change is a frame between), within
/// [`JOIN_WITHIN_NS`] of the first, dated before `until` (the next process event, or the pass's
/// frontier) and after what is uncertain.
fn joinable(first: &ByteHeader, next: &ByteHeader, until: u64, uncertain_through: u64) -> bool {
    next.version == EVENT_VERSION
        && whole_call(next)
        && next.ts_ns >= first.ts_ns
        && next.ts_ns - first.ts_ns <= JOIN_WITHIN_NS
        && next.subtype == first.subtype
        && next.tty_ptr == first.tty_ptr
        && next.tty_index == first.tty_index
        && (next.pid, next.tgid, next.fd) == (first.pid, first.tgid, first.fd)
        && next.comm == first.comm
        && (next.lflag, next.rows, next.cols) == (first.lflag, first.rows, first.cols)
        && next.ts_ns < until
        && next.ts_ns > uncertain_through
}

/// An older timestamp alone is not enough. A write starts before its
/// payload reaches the ring, sometimes before the first observed claim.
fn older_byte(h: &ByteHeader, evidence: Option<(i32, u64)>) -> bool {
    h.ts_ns != 0
        && h.tty_index >= 0
        && evidence
            .is_some_and(|(index, since)| h.ts_ns < since && index >= 0 && h.tty_index != index)
}

/// Whether a byte item is a whole driver call: not one of the chunks a long call is cut into,
/// whose `seq` and `total` say where they fall in it.
fn whole_call(h: &ByteHeader) -> bool {
    h.seq == 0 && h.len == h.total
}

/// Deliver this pass's output to its observers, or cut them all if the kernel lost bytes.
fn deliver_observed(cap: &Capture, store: &mut Store) -> anyhow::Result<()> {
    if let Some((byte_drops, output_drops)) = store.observed_drop_cursor() {
        // A lost write in this batch must not be followed by delivered output.
        let lost = cap
            .stat(STAT_BYTE_DROP)
            .context("read live byte drop counter")?
            > byte_drops
            || cap
                .stat(STAT_LOST_OUTPUT_BYTES)
                .context("read live output loss counter")?
                > output_drops;
        if lost {
            store.cut_all_observed("kernel capture lost bytes");
        } else {
            store.publish_observed();
        }
    }
    Ok(())
}

/// Write the output ring's pipe output up to `target`, its producer before the arguments were read.
/// Publish at most one activity update per command, after the pass.
fn write_pipe_output(
    ring: &mut Reader,
    store: &mut Store,
    totals: &mut Written,
    bad_version: &mut u64,
    target: u64,
) -> anyhow::Result<()> {
    let mut writes = HashMap::new();
    for _ in 0..DRAIN_BUDGET {
        let Some(item) = ring.read_before(target).context("read OUT ring")? else {
            break;
        };
        if let Some((h, data)) = header_and_payload::<ttx_bpf_event::OutHeader>(
            item.data(),
            ttx_bpf_event::OUT_VERSION,
            |h| (h.version, h.len),
            totals,
            bad_version,
        ) && let Some(output) = store.out(&h, data)
        {
            let latest = writes.entry(h.cid).or_insert(output);
            latest.at = latest.at.max(output.at);
        }
        item.consume();
        ring.publish();
    }
    ring.publish();
    store.runs.wrote(writes);
    Ok(())
}

/// A ring item's header and the payload after it. An item too short for either counts as
/// skipped, and one of another `version` as a bad version.
fn header_and_payload<'a, H: RingRecord>(
    item: &'a [u8],
    version: u32,
    fields: impl FnOnce(&H) -> (u32, u32),
    totals: &mut Written,
    bad_version: &mut u64,
) -> Option<(H, &'a [u8])> {
    let Some(h) = decode::<H>(item) else {
        totals.skipped += 1;
        return None;
    };
    let (v, len) = fields(&h);
    if v != version {
        *bad_version += 1;
        return None;
    }
    let start = size_of::<H>();
    let Some(payload) = item.get(start..start + len as usize) else {
        totals.skipped += 1;
        return None;
    };
    Some((h, payload))
}

fn store_discard(
    store: &mut Store,
    tty_ptr: u64,
    len: usize,
    totals: &mut Written,
) -> anyhow::Result<()> {
    stored(store, |s| s.discard_uncertain_output(tty_ptr, len))?;
    if store.in_outage() {
        store.lost_output(len);
    }
    totals.skipped += 1;
    Ok(())
}

/// What is kept of the environment the shell `pid` was started with: the
/// kernel's record of it, which later `export`s in the shell do not change.
/// None unless `pid` is running a shell now and still is once it has been
/// read: a session leader that has yet to become the shell (sshd's child,
/// `su`, sudo's monitor) still has the environment of whoever started it,
/// which belongs to another user's session. None for a private shell. The process can make
/// this take as long as it likes, so capture asks through [`Store::environments`].
fn environment_of(dir: &File) -> Option<String> {
    let root = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    use std::io::Read;
    const MAX_ENVIRONMENT_BYTES: u64 = 1 << 17;
    let shell = || {
        std::fs::read_to_string(root.join("comm"))
            .ok()
            .filter(|comm| live::SHELLS.contains(&comm.trim()))
    };
    let before = shell()?;
    let start = live::read_start_ticks(&root.join("stat"))?;
    let mut raw = Vec::new();
    std::fs::File::open(root.join("environ"))
        .ok()?
        .take(MAX_ENVIRONMENT_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    // The private marker may be beyond the read limit.
    if raw.len() as u64 > MAX_ENVIRONMENT_BYTES
        || shell()? != before
        || live::read_start_ticks(&root.join("stat"))? != start
    {
        return None;
    }
    if raw
        .split(|byte| *byte == 0)
        .any(|entry| entry.starts_with(b"TTX_PRIVATE="))
    {
        return None;
    }
    Some(ttx_api::environment(&raw)).filter(|kept| !kept.is_empty())
}

/// One driver write, after every process event stamped at or before it.
fn write_byte(
    h: &ByteHeader,
    data: &[u8],
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
) -> anyhow::Result<()> {
    while live.held.front().is_some_and(|ev| ev.ts_ns <= h.ts_ns) {
        if let Some(ev) = live.held.pop_front() {
            apply_meta(&ev, store, live, totals)?;
        }
    }
    let unix_ns = store.time(h.ts_ns).unix_ns;
    let mut id = None;
    let already_in_outage = store.in_outage();
    let output = h.subtype == ttx_bpf_event::PTY_TYPE_SLAVE;
    let opening = !already_in_outage && store.opens(h.tty_ptr);

    // Storage forgets all its bindings during an outage. Live evidence
    // can still disqualify a delayed first write, including after recovery.
    if (opening || already_in_outage) && older_byte(h, live.sighting(h.tty_ptr)) {
        if output {
            store_discard(store, 0, data.len(), totals)?;
        } else {
            totals.skipped += 1;
        }
        return Ok(());
    }

    // Only a confirmed leader on this exact terminal can supply context.
    // Share its pinned proc directory, including for programs without a shell.
    let leader = |store: &mut Store| {
        let Some((dir, container)) =
            live.leader_context(h.tty_ptr, h.tty_index, Path::new("/proc"))
        else {
            return (None, None);
        };
        (store.environments.ask(dir).flatten(), container)
    };
    let (environment, container) = if opening { leader(store) } else { (None, None) };
    let mut receipted = false;
    stored(store, |s| {
        s.bytes_from(
            h,
            data,
            environment.as_deref(),
            container.as_deref(),
            totals,
        )
        // Entering the outage can count the whole failed round and clear its receipts.
        .inspect_err(|_| receipted = s.output_has_receipt())
        .map(|i| id = i)
    })
    .context("write byte frame")?;
    if store.in_outage() && output && !receipted {
        store.lost_output(data.len());
    }

    // A login banner may precede the session leader. Schedule a retry
    // on the opening write without reading the same directory twice.
    if id.is_some() && !store.in_outage() && store.wants_environment(h.tty_ptr) {
        let (environment, container) = if opening { (None, None) } else { leader(store) };
        stored(store, |s| {
            s.leader_context(h, environment.as_deref(), container.as_deref(), totals)
        })
        .context("write terminal context")?;
    }
    // The live model follows even when storage fails: relays and owners
    // are found from it.
    let pty =
        h.subtype == ttx_bpf_event::PTY_TYPE_SLAVE || h.subtype == ttx_bpf_event::PTY_TYPE_MASTER;
    if id.is_some() || (store.in_outage() && pty && !older_byte(h, live.sighting(h.tty_ptr))) {
        live.bytes(h, unix_ns, id);
    }
    // What holds the terminal, asked as input reaches it: only then is its holder seen, and
    // a holder further out may have been seen since.
    if id.is_some() && !store.in_outage() && h.subtype == ttx_bpf_event::PTY_TYPE_MASTER {
        learn_unseen(h.tgid, live);
        if let Some(held) = live.held_by(h.tty_ptr) {
            stored(store, |s| s.held(h, held, totals)).context("write held frame")?;
        }
    }
    // A new terminal's proxy, while it lives: its start pins which process
    // it was, for `ttx store delete` to match its spool by.
    for ptr in store.take_fresh() {
        if let Some(proxy) = live.owner_proxy(ptr) {
            store.note_proxy_start(ptr, proxy, live::start_ticks(proxy));
        }
        if live.recording_proxy(ptr).is_none()
            && let Some(proxy) = live.recording_owner(ptr)
            && let Some(start) = live::start_ticks(proxy)
        {
            live.note_recording_proxy(ptr, proxy, start);
        }
    }
    if id.is_some()
        && h.subtype == ttx_bpf_event::PTY_TYPE_MASTER
        && live.recording_proxy(h.tty_ptr).is_none()
        && live.is_proxy(h.tgid)
        && let Some(start) = live::start_ticks(h.tgid)
    {
        live.note_recording_proxy(h.tty_ptr, h.tgid, start);
    }
    Ok(())
}

/// `CLOCK_MONOTONIC` now, as `bpf_ktime_get_ns` stamps events.
fn monotonic_ns() -> u64 {
    clock_ns(libc::CLOCK_MONOTONIC)
}

/// Take a process that raised no event from `/proc`, as those the daemon found running were:
/// one that forked and never exec'd (sshd's child for a login, a multiplexer's server).
fn learn_unseen(pid: u32, live: &mut Live) {
    if !live.knows(pid)
        && let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat"))
    {
        live.learn(pid, &stat);
    }
}

/// Whether the terminal of `ev` is recorded by the daemon alone, and not paused. A `ttx shell`
/// is told by its session leader's parent as well, which holds before its proxy is seen to
/// write (after a restart). Where that is not known, the answer is no.
fn observed(ev: &MetaEvent, live: &mut Live) -> bool {
    if live.untracked.contains(&ev.tty_ptr)
        || live.recording_proxy(ev.tty_ptr).is_some()
        || live.owner_proxy(ev.tty_ptr).is_some()
    {
        return false;
    }
    learn_unseen(ev.sid, live);
    let Some(parent) = live.process(ev.sid).map(|leader| leader.ppid) else {
        return false;
    };
    learn_unseen(parent, live);
    live.knows(parent) && !live.is_proxy(parent)
}

fn apply_meta(
    ev: &MetaEvent,
    store: &mut Store,
    live: &mut Live,
    totals: &mut Written,
) -> anyhow::Result<()> {
    let current = ev.tty_ptr == 0 || !store.superseded(ev, live.sighting(ev.tty_ptr));
    if !current && ev.kind == ttx_bpf_event::KIND_RELEASE {
        let result = store.late_release(ev, live.first_seen(ev.tty_ptr), totals);
        storage_result(
            store,
            result.map(|bound| {
                if let Some((bound, retired)) = bound {
                    live.late_release(ev.tty_ptr, ev.ts_ns, bound, retired);
                }
            }),
        )?;
        totals.skipped += 1;
        return Ok(());
    }

    // The kernel made a terminal led from a private one private: its
    // process events stay off the record the same way, and the mirror of
    // the kernel's set learns it (so `ttx capture track` and `ttx list` see it).
    if ev.kind == ttx_bpf_event::KIND_CTTY && ev.ret == 1 {
        store.set_private(ev.tty_ptr, true);
    }
    if !current {
        live.late_process(ev);
    }
    if ev.kind == ttx_bpf_event::KIND_RELEASE
        && !store.in_outage()
        && let Some(proxy) = live.owner_proxy(ev.tty_ptr)
    {
        store.note_proxy(ev.tty_ptr, proxy);
    }

    // A full store still needs the lifetimes of private terminals and
    // search exclusions. Store::record_meta counts the unwritten events.
    let reads_terminal =
        current && store.wants_relay_input(ev) && observed(ev, live) && store.reads_terminal(ev);
    let result = store.record_meta(ev, current, reads_terminal, totals);
    storage_result(store, result).context("write process frame")?;
    if current {
        live.meta(ev);
        store.note_script(ev);
    }
    Ok(())
}

impl Loop {
    fn refresh_pauses(&self) -> anyhow::Result<()> {
        self.pauses.refresh_status(&mut *lock(&self.live)?);
        Ok(())
    }

    /// Apply one tracking change between drain passes. Untrack: owned spools
    /// pause first, then the kernel stops, the rings are drained, then the
    /// marker, so every byte recorded before it is from before. Track: the
    /// marker first, then the kernel resumes, then the spools. A terminal
    /// relayed by or relaying the target (rule 1) goes with it, or its other
    /// side would record the same screen; it comes back when the target is
    /// tracked again or ends.
    ///
    /// Who may: root names any unambiguous pts. Anyone else changes only the
    /// terminal it runs in (by kernel object, so a pts number never crosses
    /// devpts namespaces), from its foreground, and only terminals whose
    /// session leader runs as the caller's uid, partners included; and on an
    /// owned terminal its proxy must attest keyboard-side input (decision 17).
    fn set_tracking(
        &mut self,
        req: &server::TrackRequest,
    ) -> anyhow::Result<Result<Vec<i32>, String>> {
        // What the caller's exec put on the rings is in the model first.
        let before = self.meta_drops;
        let quiet = self.drain_quiet()?;
        if self.meta_drops != before {
            return Ok(Err(
                "terminal identity changed while draining capture; retry the request".into(),
            ));
        }
        if !quiet {
            return Ok(Err(BUSY.into()));
        }
        // A release in this drain may have retired a partner of the
        // requested terminal, even if the target itself is unchanged.
        self.follow_releases()?;

        let caller = if req.hold {
            let Some(start) = live::start_ticks(req.pid) else {
                return Ok(Err(
                    "cannot confirm the lifetime of the attaching client".into()
                ));
            };
            let client = (req.pid, start);
            if req.tracked
                && req.peer.require_live().is_ok()
                && self.pauses.release_restored(client)?
            {
                return Ok(Ok(Vec::new()));
            }
            client
        } else {
            (0, 0)
        };

        let mut plan = {
            let live = lock(&self.live)?;
            match TrackingPlan::resolve(&live, &self.pauses, req) {
                Ok(plan) => plan,
                Err(why) => return Ok(Err(why)),
            }
        };
        let index = plan.targets[0].1;
        if req.uid != 0 {
            for &(proxy_pid, op, who, i) in &plan.attest {
                if proxyctl::ask(proxy_pid, op, who) != Some(true) {
                    return Ok(Err(format!(
                        "pts{i}'s proxy does not attest that this was typed at pts{index}'s keyboard"
                    )));
                }
            }
            // What was judged and vouched for is a pid: the caller's only while it still lives.
            if let Err(gone) = req.peer.require_live() {
                return Ok(Err(gone.message().to_owned()));
            }
        }

        let sockets = if plan.needs_sockets() {
            match self.tracking_sockets(before, &mut plan, req, caller)? {
                Ok(sockets) => Some(sockets),
                Err(why) => return Ok(Err(why)),
            }
        } else {
            None
        };
        let targets = &plan.targets;
        let seen = &plan.seen;
        let Some(set) = &self.untracked else {
            return Ok(Err(
                "no untracked map (the eBPF set predates untracking)".into()
            ));
        };
        let was_dark = targets
            .iter()
            .map(|&(p, _)| set.try_contains(p))
            .collect::<Result<Vec<_>, _>>()?;
        if req.hold && req.index >= 0 {
            return Ok(Err("a hold is on the caller's own terminal".into()));
        }
        if req.private && was_dark[0] && !set.is_private(targets[0].0)? {
            return Ok(Err("the new private terminal is already paused".into()));
        }

        // Capture each writer's lifetime before pausing any spool. A
        // resumed inner PTY will no longer be in the kernel pause set.
        let mut relays = Vec::with_capacity(plan.route.relays.len());
        if !plan.route.relays.is_empty() {
            let live = lock(&self.live)?;
            for &(display, source, pid) in &plan.route.relays {
                let Some(start) = live.relay_start(pid) else {
                    return Ok(Err("cannot verify the lifetime of a private relay".into()));
                };
                relays.push((display, source, grants::Proxy { pid, start }));
            }
        }

        let step = self.pauses.step(req, caller, targets, was_dark[0]);
        match &step {
            HoldStep::Refused(why) => return Ok(Err(why.clone())),
            HoldStep::LetGo => {
                self.pauses.commit(&step, caller, targets, &was_dark)?;
                return Ok(Ok(Vec::new()));
            }
            _ => {}
        }

        // Untrack: owned spools stop first, all of them or none.
        let mut paused = Vec::new();
        if !req.tracked {
            let reason = if req.private {
                ttx_api::proxy::PRIVATE_INTERVAL
            } else {
                u32::from(req.pause)
            };
            for &(proxy, i, n) in &plan.owned {
                if live::start_ticks(proxy.pid) != Some(proxy.start)
                    || proxyctl::ask(proxy.pid, ttx_api::proxy::PAUSE, reason) != Some(true)
                {
                    self.resume_if_safe(before, &plan, &was_dark, &paused)?;
                    return Ok(Err(format!("pts{i}'s proxy did not stop its recording")));
                }
                if !was_dark[n] {
                    paused.push(proxy);
                }
            }
        }

        // Both a refusal and an I/O error after PAUSE need the same
        // guarded spool rollback, including errors from the next drain.
        let ready = if !plan.attest.is_empty() || !plan.owned.is_empty() {
            self.recheck_tracking(before, &plan, req, caller, sockets.as_ref())
        } else {
            Ok(Ok(()))
        };
        let result = match ready {
            Ok(Ok(())) => self.change(req, &plan, &was_dark, caller, sockets.as_ref()),
            failed => failed,
        };
        if !matches!(result, Ok(Ok(()))) {
            self.resume_if_safe(before, &plan, &was_dark, &paused)?;
        }
        if let Err(why) = result? {
            return Ok(Err(why));
        }
        self.pauses.commit(&step, caller, targets, &was_dark)?;
        self.pauses.hold_relays(&relays)?;

        // Keep the exact object from authorization. Looking it up by
        // pts number again could select a different devpts namespace.
        if !req.hold && !req.private {
            self.pauses.supersede(targets);
            if req.pause && !req.tracked && req.for_secs > 0 {
                self.pauses.timed.push(TimedPause {
                    tty: targets[0].0,
                    index,
                    due: Instant::now() + Duration::from_secs(u64::from(req.for_secs)),
                    until_ms: health::unix_ns() / 1_000_000 + u64::from(req.for_secs) * 1000,
                    uid: req.uid,
                    first_seen: seen[0],
                });
            } else if !req.tracked {
                self.pauses
                    .note_manual(&mut *lock(&self.live)?, targets, req.pause);
            }
        }

        // Track: the kernel resumed; the owned spools follow. One that does not
        // answer stays paused, which fails closed.
        if req.tracked {
            for &(proxy, i, _) in &plan.owned {
                let pid = proxy.pid;
                if live::start_ticks(pid) != Some(proxy.start)
                    || proxyctl::ask(pid, ttx_api::proxy::RESUME, u32::from(req.pause))
                        != Some(true)
                {
                    eprintln!("ttxd: pts{i}'s proxy {pid} did not resume its recording");
                }
            }
        }
        Ok(Ok(targets.iter().map(|&(_, i)| i).collect()))
    }

    /// Private and hold requests need a fresh snapshot after caller
    /// authorization. Keep the live model unlocked during each scan.
    /// A late writer gets at most one rescan within the same deadline.
    fn tracking_sockets(
        &mut self,
        before: u64,
        plan: &mut TrackingPlan,
        req: &server::TrackRequest,
        caller: (u32, u64),
    ) -> anyhow::Result<Result<sockets::Sockets, String>> {
        let deadline = Instant::now() + sockets::PRIVATE_BUDGET;
        let mut refreshed = false;
        loop {
            let sockets = match sockets::Sockets::try_snapshot(deadline) {
                Ok(s) => s,
                Err(e) => {
                    return Ok(Err(format!(
                        "cannot verify socket relays: {e}; retry before starting a private session"
                    )));
                }
            };
            if let Err(why) = self.drain_tracking(before)? {
                return Ok(Err(why));
            }
            let live = lock(&self.live)?;
            if !refreshed {
                match plan.refresh_writers(&live, &self.pauses, req, caller) {
                    Ok(true) => {
                        refreshed = true;
                        continue;
                    }
                    Ok(false) => {}
                    Err(why) => return Ok(Err(why)),
                }
            }
            if let Err(why) = plan.recheck(&live, &self.pauses, req, caller, Some(&sockets)) {
                return Ok(Err(why));
            }
            return Ok(Ok(sockets));
        }
    }

    fn recheck_tracking(
        &mut self,
        before: u64,
        plan: &TrackingPlan,
        req: &server::TrackRequest,
        caller: (u32, u64),
        sockets: Option<&sockets::Sockets>,
    ) -> anyhow::Result<Result<(), String>> {
        if let Err(why) = self.drain_tracking(before)? {
            return Ok(Err(why));
        }
        let live = lock(&self.live)?;
        Ok(plan.recheck(&live, &self.pauses, req, caller, sockets))
    }

    fn drain_tracking(&mut self, before: u64) -> anyhow::Result<Result<(), String>> {
        let quiet = self.drain_quiet()?;
        if self.meta_drops != before {
            return Ok(Err(
                "terminal identity changed during tracking authorization".into(),
            ));
        }
        if !quiet {
            return Ok(Err(BUSY.into()));
        }
        Ok(Ok(()))
    }

    fn resume_if_safe(
        &self,
        before: u64,
        plan: &TrackingPlan,
        was_dark: &[bool],
        paused: &[grants::Proxy],
    ) -> anyhow::Result<()> {
        if paused.is_empty() || self.meta_drops != before {
            return Ok(());
        }

        // An unreadable mark or a partial rollback cannot authorize resume.
        let rolled_back = self.untracked.as_ref().is_some_and(|set| {
            plan.targets
                .iter()
                .zip(was_dark)
                .all(|(&(ptr, _), &dark)| dark || !set.contains(ptr))
        });
        if !rolled_back || !plan.same_spools(&*lock(&self.live)?) {
            return Ok(());
        }
        for &grants::Proxy { pid, start } in paused {
            if live::start_ticks(pid) != Some(start)
                || proxyctl::ask(pid, ttx_api::proxy::RESUME, 0) != Some(true)
            {
                eprintln!("ttxd: proxy {pid} did not resume after a failed untrack");
            }
        }
        Ok(())
    }
}

/// The capture loop's state: the rings, the store and live model they are read into, and
/// the counts kept of both. One value, so a pass or a tracking change takes it whole.
struct Loop {
    input: Input,
    store: Store,
    live: SharedLive,
    totals: Written,
    bad_version: u64,
    meta_drops: u64,
    /// The kernel's untracked set, which this loop alone changes.
    untracked: Option<ttx_bpf::Untracked>,
    pauses: Pauses,
}

impl Loop {
    /// One pass over the rings: see [`drain`].
    fn drain(&mut self) -> anyhow::Result<Drain> {
        let before = self.meta_drops;
        let result = drain(
            &mut self.input,
            &mut self.store,
            &self.live,
            &mut self.totals,
            &mut self.bad_version,
            &mut self.meta_drops,
            self.untracked.as_ref(),
        );
        if self.meta_drops != before {
            let mut live = lock(&self.live)?;
            self.pauses.reset(&live.untracked);
            self.pauses.recovered_status(&mut live);
        }
        result
    }

    /// Return the unfinished work on timeout. Busy reservations should
    /// neither spin for the stop budget nor slow down productive passes.
    fn drain_until(
        &mut self,
        ready: impl Fn(&mut Self, Drain) -> bool,
    ) -> anyhow::Result<Option<Drain>> {
        let progress = |run: &Self| {
            (
                run.totals.byte_items,
                run.input.meta.published(),
                run.input.output_position(),
                run.input.args.as_ref().map(Reader::published),
            )
        };
        let deadline = Instant::now() + STOP_DRAIN;
        loop {
            let before = progress(self);
            let work = self.drain()?;
            if ready(self, work) {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                return Ok(Some(work));
            }
            if progress(self) == before {
                std::thread::sleep(PACE);
            }
        }
    }

    /// Bound the wait for terminal evidence even when a writer floods.
    fn drain_quiet(&mut self) -> anyhow::Result<bool> {
        for _ in 0..DRAIN_PASSES {
            if self.drain()? != Drain::TerminalPending {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Restore surviving partners after their last hold ends.
    fn follow_releases(&mut self) -> anyhow::Result<()> {
        let released = lock(&self.live)?.take_released();
        if released.is_empty() || self.pauses.is_empty() {
            return Ok(());
        }
        let ready = self.pauses.retire(released);
        for p in ready {
            let Some(set) = self.untracked.as_mut() else {
                continue;
            };
            let (index, proxy) = {
                let mut live = lock(&self.live)?;
                let Some(index) = live.index_of(p) else {
                    continue;
                };
                if !live.untracked.contains(&p) || live.may_display_private(p) {
                    continue;
                }
                match set.remove_matching(p, false) {
                    Ok(true) => {}
                    Ok(false) => continue,
                    Err(e) => {
                        eprintln!("ttxd: pts{index} remains untracked: {e}");
                        continue;
                    }
                }
                live.forget_pause(p);
                (index, live.owner_proxy(p))
            };
            self.store.set_private(p, false);
            let m = ttx_frame::v1::Marker {
                kind: "tracked".into(),
                tty: Some(ttx_frame::v1::TtyRef { tty_ptr: p, index }),
                uid: 0,
                reason: "the terminal it relayed ended".into(),
                private: false,
            };
            stored(&mut self.store, |s| s.marker(&m, &mut self.totals)).context("write marker")?;
            if let Some(pid) = proxy
                && proxyctl::ask(pid, ttx_api::proxy::RESUME, 0) != Some(true)
            {
                eprintln!("ttxd: pts{index}'s proxy {pid} did not resume its recording");
            }
        }
        self.refresh_pauses()
    }
}

/// Passes a tracking request waits for the rings to go quiet, as a typing request does.
const DRAIN_PASSES: u32 = 64;
/// What an untrack is told when it was begun and taken back for the same reason.
const BUSY_UNDONE: &str =
    "capture is too busy to order the change: it was undone and the moment marked, try again";

impl Loop {
    /// The kernel set, the drain, and the markers, once authorized.
    fn change(
        &mut self,
        req: &server::TrackRequest,
        plan: &TrackingPlan,
        was_dark: &[bool],
        caller: (u32, u64),
        sockets: Option<&sockets::Sockets>,
    ) -> anyhow::Result<Result<(), String>> {
        let targets = plan.targets.as_slice();
        let Some(set) = self.untracked.as_mut() else {
            return Ok(Err("no untracked map".into()));
        };
        let private = req.private && !req.tracked;
        let marker = |ptr: u64, index: i32| ttx_frame::v1::Marker {
            kind: match (req.tracked, req.pause && !private) {
                (true, false) => "tracked",
                (false, false) => "untracked",
                (true, true) => "resumed",
                (false, true) => "paused",
            }
            .into(),
            tty: Some(ttx_frame::v1::TtyRef {
                tty_ptr: ptr,
                index,
            }),
            uid: req.uid,
            reason: req.reason.clone(),
            private,
        };
        if req.tracked {
            for &(ptr, index) in targets {
                if set.is_private(ptr)? {
                    return Ok(Err(format!("pts{index} is a private terminal")));
                }
            }
            for &(ptr, index) in targets {
                if set.try_contains(ptr)? {
                    stored(&mut self.store, |s| {
                        s.marker(&marker(ptr, index), &mut self.totals)
                    })?;
                    if !set
                        .remove_matching(ptr, false)
                        .context("remove from the untracked set")?
                    {
                        return Ok(Err(format!(
                            "the privacy mark on pts{index} changed while resuming"
                        )));
                    }
                }
                lock(&self.live)?.forget_pause(ptr);
                self.store.set_private(ptr, false);
            }
            self.pauses.groups.remove(&targets[0].0);
        } else {
            // A timer can only take ownership of a previously recording terminal.
            if req.pause && req.for_secs > 0 && was_dark[0] {
                return Ok(Err(
                    "this terminal is already dark: a timed pause would end that when it ends"
                        .into(),
                ));
            }
            let mut done = Vec::new();
            {
                // Publish each pause together with the kernel change.
                // The following drain takes this lock again.
                let mut live = lock(&self.live)?;
                for (n, &(ptr, index)) in targets.iter().enumerate() {
                    if was_dark[n] {
                        live.untracked.insert(ptr);
                        continue;
                    }
                    let inserted = if req.private && n == 0 {
                        set.insert_private(ptr)
                    } else {
                        set.insert(ptr)
                    };
                    if let Err(e) = inserted {
                        for &(p, _) in &done {
                            if set
                                .remove_matching(p, private && p == targets[0].0)
                                .context("undo partial tracking change")?
                            {
                                live.forget_pause(p);
                            }
                        }
                        return Ok(Err(format!("untracked set full or failing: {e}")));
                    }
                    live.untracked.insert(ptr);
                    done.push((ptr, index));
                }
            }
            for &(ptr, _) in &done {
                self.store.cut_observed(ptr);
            }

            // Only entries this request actually inserted may come back
            // when the target does. A previous pause has its own lifetime.
            let fresh = done.iter().copied().filter(|&(p, _)| p != targets[0].0);
            // Exactly what this target's release clears. Those this request is first to
            // mark are remembered, to be unmarked if it comes to nothing.
            let mut marked = Vec::new();
            if req.private {
                for p in std::iter::once(targets[0].0).chain(fresh.clone().map(|(p, _)| p)) {
                    if !self.store.is_private(p) {
                        marked.push(p);
                    }
                    self.store.set_private(p, true);
                }
            }
            let before = self.meta_drops;
            let quiet = self.drain_quiet()?;
            {
                let live = lock(&self.live)?;
                if self.meta_drops != before || !live.same_terminals(targets, &plan.seen) {
                    // A replacement object cannot inherit this rollback.
                    return Ok(Err(
                        "terminal identity changed while draining capture".into()
                    ));
                }
                if plan.needs_sockets()
                    && let Err(why) = plan.recheck(&live, &self.pauses, req, caller, sockets)
                {
                    return Ok(Err(format!(
                        "{why}. Recording remains paused on the affected terminals"
                    )));
                }
            }
            if !quiet {
                // The marker cannot be placed after everything recorded before the change:
                // what this request made dark is lit again, with both ends of the dark
                // moment on record.
                let set = self.untracked.as_mut().context("no untracked map")?;
                for &(ptr, index) in &done {
                    stored(&mut self.store, |s| {
                        s.marker(&marker(ptr, index), &mut self.totals)
                    })?;
                    if !set
                        .remove_matching(ptr, private && ptr == targets[0].0)
                        .context("undo busy tracking change")?
                    {
                        return Ok(Err(format!(
                            "the privacy mark on pts{index} changed during rollback"
                        )));
                    }
                    lock(&self.live)?.forget_pause(ptr);
                    let undone = ttx_frame::v1::Marker {
                        kind: "tracked".into(),
                        tty: Some(ttx_frame::v1::TtyRef {
                            tty_ptr: ptr,
                            index,
                        }),
                        uid: 0,
                        reason: "capture was too busy to order the change: undone".into(),
                        private: false,
                    };
                    stored(&mut self.store, |s| s.marker(&undone, &mut self.totals))?;
                }
                for p in marked {
                    self.store.set_private(p, false);
                }
                return Ok(Err(BUSY_UNDONE.into()));
            }
            for &(ptr, index) in targets {
                stored(&mut self.store, |s| {
                    s.marker(&marker(ptr, index), &mut self.totals)
                })?;
            }
            // Added to what earlier requests on this target darkened with it: a second
            // untrack (a client's hold retried, a pause before it) finds those partners
            // dark already and must not drop them from what the target's track restores.
            if !req.private {
                for partner in fresh {
                    let group = self.pauses.groups.entry(targets[0].0).or_default();
                    if !group.contains(&partner) {
                        group.push(partner);
                    }
                }
            }
        }
        Ok(Ok(()))
    }
}

/// Sample the kernel drop counters; any advance since the last sample
/// becomes a gap frame.
fn account_drops(
    cap: &Capture,
    store: &mut Store,
    totals: &mut Written,
    byte_drops: &mut u64,
    output_drops: &mut u64,
) -> anyhow::Result<()> {
    let bytes = cap.stat(STAT_BYTE_DROP).context("read byte drop counter")?;
    let output = cap
        .stat(STAT_LOST_OUTPUT_BYTES)
        .context("read output drop counter")?;
    let n = bytes.saturating_sub(*byte_drops);
    let lost_output = output.saturating_sub(*output_drops);
    let measured = (lost_output > 0).then_some(lost_output);
    if n == 0 && measured.is_none() {
        // Writes nothing: clears the pending gap of a batch with no loss.
        store.byte_drops(0, None, 0, totals)?;
    } else if !store.in_outage() {
        stored(store, |s| s.byte_drops(n, measured, output, totals))?;
    }
    *byte_drops = bytes;
    if !store.in_outage() {
        *output_drops = output;
    }
    Ok(())
}

/// Type an administrator's keys into an observed terminal through a
/// descriptor already opened on it. Nothing is typed unless the request is
/// still wanted, the kernel confirms the descriptor is that terminal, the
/// terminal is not reading a hidden line, it has read what it was given,
/// and the keys can be recorded. The keys go on record as soon as they are
/// typed, before any answer to them is read from the rings. The count is of
/// bytes handed to the terminal, which says nothing of whether its line
/// discipline had room for them.
fn type_keys(
    req: &server::TypeRequest,
    probe: Option<&mut ttx_bpf::Probe>,
    store: &mut Store,
    totals: &mut Written,
    untracked: Option<&ttx_bpf::Untracked>,
) -> Result<u32, server::TypeError> {
    use server::TypeError::{Refused, Unrecorded};
    use std::os::fd::AsRawFd;
    // Whoever asked has been told it did not happen.
    let late = || {
        (Instant::now() >= req.deadline)
            .then(|| Refused("the request waited too long: nothing typed".into()))
    };
    if let Some(late) = late() {
        return Err(late);
    }
    let fd = req.fd.as_raw_fd();
    let probe = probe.ok_or_else(|| {
        Refused("this daemon cannot confirm which terminal a descriptor is".into())
    })?;
    // SAFETY: gettid has no preconditions.
    let thread = unsafe { libc::syscall(libc::SYS_gettid) } as u64;
    let asker = u64::from(std::process::id()) << 32 | thread;
    let seen = probe.tty_seen(asker, || {
        let mut group: libc::pid_t = 0;
        // Refused for a terminal that is not ours, as expected: the kernel
        // hook has seen the call by then.
        // SAFETY: the ioctl writes at most one pid_t through a valid pointer.
        unsafe { libc::ioctl(fd, libc::TIOCGPGRP, &raw mut group) };
    });
    if seen != Some(req.tty) {
        return Err(Refused(
            "the kernel did not confirm that terminal: nothing typed".into(),
        ));
    }
    let hidden = || {
        // SAFETY: termios is plain data, and tcgetattr fills it through a valid pointer.
        let mut modes: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { libc::tcgetattr(fd, &raw mut modes) } != 0 {
            return Err(Refused(
                "the terminal's modes could not be read: nothing typed".into(),
            ));
        }
        if modes.c_lflag & libc::ICANON != 0 && modes.c_lflag & libc::ECHO == 0 {
            return Err(Refused(
                "a line is being read without echo (a password?): nothing typed".into(),
            ));
        }
        Ok(())
    };
    hidden()?;
    let mut unread: libc::c_int = 0;
    // SAFETY: the ioctl writes one int through a valid pointer.
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut unread) } != 0 || unread > 0 {
        return Err(Refused(
            "the terminal has input it has not read yet: nothing typed".into(),
        ));
    }
    let time = match store.may_type(req.tty, req.id, untracked, totals) {
        Ok(Ok(time)) => time,
        Ok(Err(why)) => return Err(Refused(why.into())),
        Err(error) => {
            if store::storage_trouble(&error) {
                store.enter_outage();
            }
            return Err(Refused(format!(
                "the terminal's recording could not be opened, so nothing was typed: {error}"
            )));
        }
    };
    // Time has passed since the request was judged: look once more, right
    // before the keys, at who asked, what the terminal is reading, and what
    // would read them.
    if let Some(late) = late() {
        return Err(late);
    }
    hidden()?;
    if let Some(why) = server::not_for_a_shell(req.index, &req.binary) {
        return Err(Refused(why));
    }
    let mut queued = 0;
    let mut refused = None;
    for byte in &req.data {
        // SAFETY: TIOCSTI reads one byte through a valid pointer.
        if unsafe { libc::ioctl(fd, libc::TIOCSTI, std::ptr::from_ref(byte)) } != 0 {
            refused = Some(std::io::Error::last_os_error());
            break;
        }
        queued += 1;
    }
    if queued == 0 {
        let error = refused.map_or_else(String::new, |error| format!(": {error}"));
        return Err(Refused(format!("the kernel refused the keys{error}")));
    }
    // Exactly what was handed over, dated before any answer to it.
    if let Err(error) = store.typed(req.tty, &req.data[..queued], &req.who, time, totals) {
        if store::storage_trouble(&error) {
            store.enter_outage();
        }
        return Err(Unrecorded(format!(
            "{queued} bytes were typed, but could not be recorded: {error}"
        )));
    }
    Ok(u32::try_from(queued).unwrap_or(u32::MAX))
}

/// A store write, unless storage is failing: then the record is dropped
/// and counted, and a storage error starts the outage (recovery matrix:
/// a full disk stops recording, not the daemon).
fn stored(
    store: &mut Store,
    f: impl FnOnce(&mut Store) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    if store.in_outage() {
        store.lost_to_storage();
        return Ok(());
    }
    let result = f(store);
    storage_result(store, result)
}

fn storage_result(store: &mut Store, result: std::io::Result<()>) -> anyhow::Result<()> {
    match result {
        Err(e) if store::storage_trouble(&e) => {
            store.enter_outage();
            store.lost_to_storage();
            Ok(())
        }
        r => Ok(r?),
    }
}

/// Gap writes touch closed recordings. Keep eviction and deletion out of that pass.
fn recover_store(
    store: &mut Store,
    w: &mut Written,
    deleter: &delete::Deleter,
) -> std::io::Result<Option<u64>> {
    let _guard = match deleter.mirror.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return Ok(None),
    };
    store.try_recover(w)
}

/// Where a daemon taking over pinned programs resumes their drop counters: the clean
/// stop's counts, else those last synced with their gaps. Programs loaded now count from nothing.
fn seed_drops(
    clean: Option<(u64, u64, u64)>,
    checkpoint: Option<(u64, u64, u64)>,
    took_over: bool,
) -> (u64, u64, u64) {
    clean
        .or(checkpoint)
        .filter(|_| took_over)
        .unwrap_or_default()
}

/// The write, metadata, and output-byte drop counts a clean stop or drop checkpoint recorded.
fn read_counters(path: &Path) -> Option<(u64, u64, u64)> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut fields = text.split_whitespace();
    let writes = fields.next()?.parse().ok()?;
    let meta = fields.next()?.parse().ok()?;
    let output = fields.next().map_or(Some(0), |s| s.parse().ok())?;
    fields.next().is_none().then_some((writes, meta, output))
}

/// Name of the file in the data directory recording which build pinned the
/// current set (bpffs itself holds only BPF objects).
const PINNED_OBJECT_ID: &str = "pinned-object-id";
/// Written in the data directory after the final sync of a clean stop,
/// holding the drop counts accounted for so far.
const CLEAN_STOP: &str = "clean-stop";
/// The same counts, rewritten after each sync that follows an advance, for a start that
/// finds no clean stop.
const DROP_CHECKPOINT: &str = "drop-checkpoint";

/// Where the [receipts](receipts) of terminal output are.
struct ReceiptFiles {
    /// In memory beside the pin lock, named for the pins and for the store.
    path: PathBuf,

    /// Where a daemon before that keeps them, in the store. If it is there, that daemon ran last.
    legacy: PathBuf,
}

impl ReceiptFiles {
    fn of(pins: &PinsLock, data_dir: &Path, boot_id: &str) -> std::io::Result<ReceiptFiles> {
        let store = fs::metadata(data_dir)?;
        let of_store = format!("{}-{}.receipts", store.dev(), store.ino());
        Ok(ReceiptFiles {
            path: pins.holds.with_extension(of_store),
            legacy: data_dir.join(format!("output-receipts-{boot_id}")),
        })
    }

    /// The file that the last daemon wrote.
    fn last(&self) -> std::io::Result<Option<&Path>> {
        for path in [&self.legacy, &self.path] {
            if path.try_exists()? {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }
}

fn remove_if_there(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Reconcile the last daemon's receipts, at `path`, before anything drains or unloads
/// its byte ring.
fn recover_receipts(
    input: &Input,
    path: Option<&Path>,
    data_dir: &Path,
) -> anyhow::Result<receipts::Loss> {
    let Some(path) = path else {
        return Ok(receipts::Loss::default());
    };
    let map_id = input.bytes.map_id;
    let mut loss = receipts::recover(path, data_dir, map_id, input.bytes.published())
        .context("reconcile observed output receipts")?;
    if !loss.windows.is_empty() {
        loss.kernel = input
            .cap
            .output_loss()
            .context("read pinned output loss")?
            .map(|total| (map_id, total));
    }
    Ok(loss)
}

fn start_receipts(
    bytes: &receipts::ByteRing,
    files: &ReceiptFiles,
    store: &mut Store,
    baseline: u64,
) -> std::io::Result<()> {
    let journal = receipts::Receipts::start(
        &files.path,
        bytes.map_id,
        bytes.consumer(),
        baseline,
        store.journal(),
    )?;
    remove_if_there(&files.legacy)?;
    store.set_receipts(journal, bytes.map_id)
}

/// Take over a complete pinned set from the same build, or replace whatever
/// is there. A set from another build (or of unknown origin) is drained
/// into the store first so its ring contents are not lost, then unloaded.
/// Returns whether the set was taken over; if not, there was a time with no
/// hooks attached, and the store has forgotten every terminal.
#[expect(clippy::too_many_arguments, reason = "one start of capture")]
fn capture(
    plan: Option<deploy::Plan<'_>>,
    data_dir: &Path,
    store: &mut Store,
    live: &SharedLive,
    receipt_files: Option<&ReceiptFiles>,
    installed: Option<Input>,
    policy: Option<&[ttx_bpf::loader::RuleFile]>,
    losses: &losses::Losses,
) -> anyhow::Result<(Input, bool)> {
    let object = ttx_bpf_object::object();
    let Some((
        deploy::Plan {
            dir,
            action,
            dispatcher,
        },
        receipt_files,
    )) = plan.zip(receipt_files)
    else {
        store.forget_all().context("forget bindings")?;
        let cap = Capture::attach_with_policy(object, None, policy).context("load eBPF object")?;
        return Ok((Input::open(cap)?, false));
    };
    let id_file = data_dir.join(PINNED_OBJECT_ID);
    match (action, installed) {
        (deploy::Pins::KeepMode | deploy::Pins::Upgrade(_), _) | (deploy::Pins::Reuse, None) => {
            anyhow::bail!("capture startup was not prepared")
        }
        (deploy::Pins::Reuse, Some(input)) => {
            eprintln!("ttxd: taking over pinned programs under {}", dir.display());
            return Ok((input, true));
        }
        (deploy::Pins::Drain(_), Some(mut old)) => {
            eprintln!(
                "ttxd: pinned programs are from another build or another setting; draining and \
                 replacing"
            );
            let mut totals = Written::default();
            if store.in_outage() {
                store
                    .try_recover(&mut totals)
                    .context("commit the old capture's recovery gap")?;
            }
            let baseline = old
                .cap
                .output_loss()
                .context("read old output loss")?
                .unwrap_or(0);
            start_receipts(&old.bytes, receipt_files, store, baseline)
                .context("track the old byte ring")?;
            let mut bad_version = 0;
            let mut meta_drops = 0;
            let legacy_untracked = old.cap.take_untracked();
            if let Some(set) = &legacy_untracked {
                store.reconcile_dark(set.all().context("read old untracked terminals")?);
            }
            let held = old.cap.rule_tasks()?;
            restore_exclusions(store, &held, &mut totals)?;
            store.set_legacy_metadata(true);
            // The old programs stay attached and may keep producing: bounded, as a stop is.
            let drain_by = Instant::now() + STOP_DRAIN;
            loop {
                let more = drain(
                    &mut old,
                    store,
                    live,
                    &mut totals,
                    &mut bad_version,
                    &mut meta_drops,
                    legacy_untracked.as_ref(),
                )?;
                if store.in_outage() {
                    store
                        .try_recover(&mut totals)
                        .context("finish recording old rings")?;
                } else if more != Drain::TerminalPending {
                    break;
                } else if Instant::now() >= drain_by {
                    eprintln!(
                        "ttxd: the old rings stayed busy: what they still hold is not recorded"
                    );
                    // On record too, in the shape a health notice takes there.
                    let cut = ttx_frame::v1::Marker {
                        kind: "notice".into(),
                        tty: None,
                        uid: 0,
                        reason: "takeover-cut: the replaced capture programs stayed busy; what \
                                 their rings still held is not recorded"
                            .into(),
                        private: false,
                    };
                    stored(store, |s| s.marker(&cut, &mut totals))
                        .context("note the cut-short takeover")?;
                    losses.add(Cause::Takeover, 1, 0);
                    break;
                }
            }
            store.set_legacy_metadata(false);
            store
                .sync()
                .context("flush old rings before replacing them")?;
            // Its counters go with it, whether or not the new set loads.
            losses.kernel(&old.cap);
            losses.keep();
            let mut live = lock(live)?;
            live.lose_metadata(monotonic_ns());
            live.held.clear();
            live.census(Path::new("/proc"));
            eprintln!(
                "ttxd: drained {} frames from the old rings ({} bad version)",
                totals.frames, bad_version
            );
        }
        _ => {}
    }
    store.reset_rings();
    // From here until the new programs attach nothing is hooked, so a tty
    // object may be released and its address reused unseen.
    store.forget_all().context("forget bindings")?;
    let cap = Capture::replace_with_policy(object, dir, policy, dispatcher)
        .context("replace and pin eBPF object")?;
    let input = Input::open(cap)?;
    let marker = match dispatcher {
        Some(front) => ttx_bpf::loader::live::fingerprint(dir, object, front)?,
        None => deploy::pin_id(ttx_bpf::loader::object_id(object)).to_string(),
    };
    std::fs::write(&id_file, marker).with_context(|| format!("write {}", id_file.display()))?;
    Ok((input, false))
}

/// Where pin-directory locks live, whatever socket path is in use.
const PIN_LOCK_DIR: &str = "/run/ttx";

/// Exclusive ownership of one pin directory until daemon shutdown.
#[derive(Debug)]
struct PinsLock {
    file: File,
    holds: PathBuf,
}

impl Drop for PinsLock {
    fn drop(&mut self) {
        // A child between fork and exec can still share the open file description.
        // SAFETY: flock takes a live descriptor owned by this guard.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Take a lock outside bpffs, which holds only BPF objects.
fn lock_pins(lock_dir: &Path, pins: &Path) -> anyhow::Result<PinsLock> {
    std::fs::create_dir_all(lock_dir).with_context(|| format!("create {}", lock_dir.display()))?;
    std::fs::create_dir_all(pins).with_context(|| format!("create {}", pins.display()))?;
    let pins = pins
        .canonicalize()
        .with_context(|| format!("resolve {}", pins.display()))?;
    let key = ttx_bpf::loader::object_id(pins.as_os_str().as_encoded_bytes());
    let path = lock_dir.join(format!("pins-{key:016x}.lock"));
    // Root's alone: anyone able to open it could hold the lock and keep the
    // daemon from starting.
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    // SAFETY: flock on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        anyhow::bail!(
            "another ttxd is using the pin directory {} (lock {})",
            pins.display(),
            path.display()
        );
    }
    Ok(PinsLock {
        file,
        holds: path.with_extension("holds"),
    })
}

/// Report the kernel's privacy stop and close streams that can no longer be recorded.
fn stop_recording_for_privacy(
    settings: &mut settings::Settings,
    store: &mut Store,
    health: &health::Health,
) {
    settings.level = Level::Shells;
    settings.input = false;
    store.record_commands = false;
    store.cut_all_observed("host capture stopped after a privacy mark failed");
    if let Some(piped) = store.runs.piped.as_mut() {
        piped.stop(health::unix_ns(), true);
    }
    store.runs.interrupt();
    health.emit(
        "privacy-stop",
        1,
        "host capture and typing stopped after a privacy mark failed",
    );
}

fn lock(live: &SharedLive) -> anyhow::Result<std::sync::MutexGuard<'_, Live>> {
    live.lock()
        .map_err(|_| anyhow::anyhow!("live model poisoned"))
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
    // SAFETY: errno is this thread's; the interrupted code finds it as it left it.
    let errno = unsafe { *libc::__errno_location() };
    bell::ring_from_signal();
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = errno };
}

fn install_signals() {
    let handler: extern "C" fn(libc::c_int) = on_stop;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: on_stop only stores an atomic and writes to an eventfd, both async-signal-safe.
        unsafe { libc::signal(signal, handler as libc::sighandler_t) };
    }
}

#[cfg(test)]
mod tests {
    mod terminal_lifetimes;

    #[test]
    fn output_limit_details_require_a_complete_consistent_sample() {
        use ttx_bpf_event as k;
        let sample = |at| super::Sample {
            at,
            counters: [Some(100); k::STAT_COUNT as usize],
            skipped: 0,
        };
        let old = sample(10);
        let mut now = sample(20);
        now.counters[k::STAT_OUT_LOST_BYTES as usize] = Some(150);
        now.counters[k::STAT_OUT_LIMIT_BYTES as usize] = Some(140);
        now.counters[k::STAT_OUT_CEILING_BYTES as usize] = Some(101);
        now.counters[k::STAT_OUT_RATE_BYTES as usize] = Some(103);
        now.counters[k::STAT_OUT_WRITE_BYTES as usize] = Some(132);
        let split = |sample: &super::Sample| {
            let window = sample.since(&old).expect("independent totals survive");
            assert_eq!(
                (window.missing_output_bytes, window.limited_output_bytes),
                (50, 40)
            );
            [
                window.output_ceiling_bytes,
                window.output_rate_bytes,
                window.output_write_limit_bytes,
                window.output_contention_bytes,
            ]
        };
        for partial in [None, Some(99), Some(105)] {
            now.counters[k::STAT_OUT_CONTENTION_BYTES as usize] = partial;
            assert_eq!(split(&now), [None; 4]);
        }
        now.counters[k::STAT_OUT_CONTENTION_BYTES as usize] = Some(104);
        assert_eq!(split(&now), [Some(1), Some(3), Some(32), Some(4)]);
        now.counters[k::STAT_OUT_LOST_BYTES as usize] = None;
        assert!(now.since(&old).is_none());
    }

    #[test]
    fn capture_windows_measure_deltas_and_discard_clock_or_counter_resets() {
        let sample = |at, n| super::Sample {
            at,
            counters: [Some(n); ttx_bpf_event::STAT_COUNT as usize],
            skipped: n,
        };
        let old = sample(30, 11);
        let window = sample(40, 14).since(&old).unwrap();
        assert_eq!(
            (
                window.from_ms,
                window.to_ms,
                window.pty_calls,
                window.skipped_records
            ),
            (30, 40, 3, 3)
        );
        assert!(sample(29, 14).since(&old).is_none());
        assert!(sample(40, 9).since(&old).is_none());
    }

    #[test]
    fn a_view_store_is_reached_by_the_class_that_matches() {
        use super::searchable_without_capabilities as passes;
        assert!(passes(0, 0, 0o700));
        assert!(!passes(0, 0, 0o011), "root's own bit decides");
        assert!(passes(1000, 0, 0o710));
        assert!(!passes(1000, 0, 0o701), "the group bit decides for gid 0");
        assert!(passes(1000, 1000, 0o711));
        assert!(!passes(1000, 1000, 0o770));
    }

    #[test]
    fn a_socket_path_is_the_default_however_spelled() {
        let dir = tempfile::tempdir().expect("dir");
        let a = dir.path().join("ttxd.sock");
        let b = dir.path().join(".").join("ttxd.sock");
        assert!(super::same_place(&a, &b));
        assert!(!super::same_place(&a, &dir.path().join("view.sock")));
        assert!(super::same_place(
            std::path::Path::new("/nonexistent/x.sock"),
            std::path::Path::new("/nonexistent/x.sock")
        ));
    }

    fn waits() -> super::Waits {
        super::Waits {
            sync: super::SYNC_EVERY,
            soon: false,
            processes: false,
            piped: false,
            timed: None,
            rules: super::RULES_EVERY,
        }
    }

    #[test]
    fn an_idle_loop_sleeps_until_its_sync_and_what_wakes_no_one_shortens_it() {
        use super::{FLUSH_EVERY, PIPED_EVERY, PROCESS_EVERY, SYNC_EVERY, Waits, next_wait};
        use std::time::Duration;
        assert_eq!(
            next_wait(waits()),
            SYNC_EVERY,
            "idle, the loop wakes only to sync"
        );
        let cases: [(&str, Waits, Duration); 5] = [
            (
                "frames to flush",
                Waits {
                    soon: true,
                    ..waits()
                },
                FLUSH_EVERY,
            ),
            (
                "process events",
                Waits {
                    processes: true,
                    ..waits()
                },
                PROCESS_EVERY,
            ),
            (
                "command output",
                Waits {
                    piped: true,
                    ..waits()
                },
                PIPED_EVERY,
            ),
            (
                "a timed pause ending",
                Waits {
                    timed: Some(Duration::from_millis(30)),
                    ..waits()
                },
                Duration::from_millis(30),
            ),
            (
                "rules due",
                Waits {
                    rules: Duration::from_millis(70),
                    ..waits()
                },
                Duration::from_millis(70),
            ),
        ];
        for (what, w, bound) in cases {
            assert_eq!(next_wait(w), bound, "{what} must end the wait by then");
        }
    }

    use super::*;

    #[test]
    fn the_recording_store_requires_a_private_root_directory() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = tempfile::tempdir().expect("store parent");
        let fresh = root.path().join("fresh");
        let _ = prepare_store(&fresh);
        assert_eq!(fs::metadata(&fresh).unwrap().mode() & 0o077, 0);

        let store = root.path().join("store");
        fs::create_dir(&store).unwrap();
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: geteuid has no preconditions.
        assert_eq!(
            prepare_store(&store).is_ok(),
            unsafe { libc::geteuid() } == 0
        );

        let alias = root.path().join("alias");
        symlink(&store, &alias).unwrap();
        assert!(prepare_store(&alias).is_err());

        fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_store(&store).is_err());
    }

    #[test]
    fn any_failure_renaming_the_store_to_uuid_ids_stops_the_start() {
        let root = tempfile::tempdir().expect("store");
        // A rewrite's debris that cannot be removed: EISDIR, not two names for one id.
        fs::create_dir(root.path().join(".labels.ids-new")).unwrap();
        let error = migrate_ids(root.path()).expect_err("a half-renamed store");
        let io = error.downcast_ref::<std::io::Error>().expect("io error");
        assert_ne!(io.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!root.path().join(ttx_log::migrate::MARKER).exists());
    }

    #[test]
    fn records_lost_to_storage_are_counted_until_the_mirror_releases_its_lock() {
        let root = tempfile::tempdir().expect("store");
        let mut store = Store::open(root.path(), "boot".into(), store::Clock::now()).expect("open");
        let deleter = delete::Deleter::new(root.path().to_path_buf());
        let mut written = Written::default();

        let error = stored(&mut store, |_| {
            Err(std::io::Error::from_raw_os_error(libc::EINVAL))
        })
        .expect_err("non-storage error");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        assert!(!store.in_outage());

        stored(&mut store, |_| {
            Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
        })
        .expect("storage failure enters outage");
        assert!(store.in_outage());
        stored(&mut store, |_| {
            panic!("do not attempt writes during an outage")
        })
        .unwrap();
        let mirror = deleter.mirror.lock().unwrap();
        assert_eq!(
            recover_store(&mut store, &mut written, &deleter).unwrap(),
            None
        );
        assert!(store.in_outage());
        drop(mirror);

        assert_eq!(
            recover_store(&mut store, &mut written, &deleter).unwrap(),
            Some(2)
        );
        assert!(!store.in_outage());
        assert_eq!(
            recover_store(&mut store, &mut written, &deleter).unwrap(),
            None
        );
    }

    #[test]
    fn both_daemon_shutdown_signals_set_the_stop_flag() {
        const CHILD: &str = "TTX_TEST_DAEMON_STOP_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::both_daemon_shutdown_signals_set_the_stop_flag",
                ])
                .env(CHILD, "1")
                .output()
                .expect("isolated signal test");
            assert!(
                child.status.success(),
                "{:?}: {}",
                child.status,
                String::from_utf8_lossy(&child.stdout)
            );
            return;
        }

        install_signals();
        for signal in [libc::SIGINT, libc::SIGTERM] {
            STOP.store(false, Ordering::SeqCst);
            // SAFETY: the child installed the daemon's handler for these signals.
            assert_eq!(unsafe { libc::raise(signal) }, 0);
            assert!(STOP.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn shell_environment_requires_a_complete_non_private_snapshot() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        const LIMIT: usize = 1 << 17;

        fn pad(command: &mut Command, bytes: usize) {
            let fixed = b"HOME=/fixture\0API_TOKEN=synthetic token\0Y_FIXTURE=\0Z_FIXTURE=\0".len();
            let first = "a".repeat(65_000);
            let second = "b".repeat(bytes - fixed - first.len());
            command.env("Y_FIXTURE", first).env("Z_FIXTURE", second);
        }

        let read = |configure: fn(&mut Command)| {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "printf 'ready\\n'; IFS= read -r line || :"])
                .env_clear()
                .env("HOME", "/fixture")
                .env("API_TOKEN", "synthetic token")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
            configure(&mut command);
            let mut child = command.spawn().expect("start shell");
            let mut ready = String::new();
            BufReader::new(child.stdout.take().expect("shell output"))
                .read_line(&mut ready)
                .expect("shell readiness");
            let environment = environment_of(&File::open(format!("/proc/{}", child.id())).unwrap());
            drop(child.stdin.take());
            assert!(child.wait().expect("reap shell").success());
            assert_eq!(ready, "ready\n");
            environment
        };

        let retained = read(|_| {}).expect("complete shell environment");
        assert!(retained.lines().any(|line| line == "HOME=/fixture"));
        assert!(retained.lines().any(|line| line == "API_TOKEN=(hidden)"));
        assert!(read(|command| pad(command, LIMIT)).is_some());
        assert!(
            read(|command| {
                command.env("TTX_PRIVATE", "1");
            })
            .is_none()
        );
        assert!(read(|command| pad(command, LIMIT + 1)).is_none());
    }

    #[test]
    fn a_privacy_stop_disables_host_capture_and_typing() {
        let root = tempfile::tempdir().expect("store");
        let mut settings =
            settings::Settings::load(root.path(), Level::Pipes, true).expect("settings");
        let mut store = Store::open(root.path(), "boot".into(), store::Clock::now()).expect("open");
        store.record_commands = true;
        let health = health::Health::new("fixture".into());

        stop_recording_for_privacy(&mut settings, &mut store, &health);

        assert_eq!(settings.level, Level::Shells);
        assert!(!settings.input);
        assert!(!store.record_commands);
        let (notices, _) = health.after(0);
        let [notice] = notices.as_slice() else {
            panic!("one privacy notice");
        };
        assert_eq!(notice.kind, "privacy-stop");
    }

    #[test]
    fn a_takeover_resumes_the_drop_counters_last_on_record() {
        let (clean, checkpoint) = (Some((7, 11, 19)), Some((5, 3, 2)));
        assert_eq!(seed_drops(clean, checkpoint, true), (7, 11, 19));
        // After a kill there is no clean stop: the losses already reported are not new.
        assert_eq!(seed_drops(None, checkpoint, true), (5, 3, 2));
        assert_eq!(seed_drops(None, None, true), (0, 0, 0));
        assert_eq!(seed_drops(clean, checkpoint, false), (0, 0, 0));
    }

    #[test]
    fn clean_stop_reads_both_counter_formats() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(CLEAN_STOP);
        assert_eq!(read_counters(&path), None);
        for (text, expected) in [
            ("7 11\n", Some((7, 11, 0))),
            ("13\t17 19\n", Some((13, 17, 19))),
            ("7", None),
            ("7 11 broken", None),
            ("7 11 19 extra", None),
        ] {
            fs::write(&path, text).expect("write counters");
            assert_eq!(read_counters(&path), expected);
        }
    }

    #[test]
    fn ring_readiness_distinguishes_bytes_from_a_closed_writer() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (mut reader, mut writer) = UnixStream::pair().expect("socket pair");
        assert!(!ring_pending(&reader).expect("empty descriptor"));
        writer.write_all(b"x").expect("write");
        assert!(ring_pending(&reader).expect("readable descriptor"));
        reader.read_exact(&mut [0]).expect("read");
        // Not by dropping it: a child another test is starting can hold it a moment longer.
        writer
            .shutdown(std::net::Shutdown::Both)
            .expect("close the writer");
        let error = ring_pending(&reader).expect_err("closed writer");
        assert_eq!(error.to_string(), "capture ring poll failed");
    }

    #[test]
    fn a_second_daemon_on_the_same_pin_directory_is_refused() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let locks = tmp.path().join("locks");
        let pins = tmp.path().join("pins");
        fs::create_dir(&pins).expect("pin directory");
        let first = lock_pins(&locks, &pins).expect("first");
        let err = lock_pins(&locks, &pins).expect_err("second");
        assert!(format!("{err:#}").contains("another ttxd"));
        // Another pin directory is another lock.
        lock_pins(&locks, &tmp.path().join("other")).expect("other");
        assert!(lock_pins(&locks, &pins.join("")).is_err());
        let alias = tmp.path().join("alias");
        symlink(&pins, &alias).expect("alias");
        let err = lock_pins(&locks, &alias).expect_err("same directory through an alias");
        assert!(format!("{err:#}").contains("another ttxd"));
        let inherited = first.file.try_clone().expect("child's descriptor");
        drop(first);
        lock_pins(&locks, &alias).expect("free again");
        drop(inherited);
    }

    struct Fixture {
        root: tempfile::TempDir,
        store: Store,
        live: Live,
        totals: Written,
    }

    impl Fixture {
        fn new() -> Fixture {
            let root = tempfile::tempdir().expect("store");
            let store = Store::open(root.path(), "boot".into(), store::Clock::now()).expect("open");
            Fixture {
                root,
                store,
                live: Live::default(),
                totals: Written::default(),
            }
        }

        fn write(&mut self, h: &ByteHeader, data: &[u8]) {
            write_byte(h, data, &mut self.store, &mut self.live, &mut self.totals).expect("write");
        }

        fn apply(&mut self, ev: &MetaEvent) {
            apply_meta(ev, &mut self.store, &mut self.live, &mut self.totals).expect("apply");
        }

        fn fail_storage(&mut self) {
            stored(&mut self.store, |_| {
                Err(std::io::Error::from_raw_os_error(libc::ENOSPC))
            })
            .expect("outage");
        }

        fn recover(&mut self) -> u64 {
            let deleter = delete::Deleter::new(self.root.path().to_path_buf());
            recover_store(&mut self.store, &mut self.totals, &deleter)
                .expect("recover")
                .expect("recovered")
        }

        /// The synced frames of the host log, or of the only terminal recording on `tty`.
        fn frames(&mut self, dir: &Path) -> Vec<ttx_frame::v1::Frame> {
            self.store.sync().expect("sync");
            let mut segments: Vec<_> = std::fs::read_dir(dir)
                .expect("directory")
                .map(|entry| entry.expect("entry").path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
                .collect();
            segments.sort();
            segments
                .iter()
                .flat_map(|path| ttx_log::Reader::open(path).expect("segment"))
                .map(|payload| ttx_frame::decode(&payload.expect("frame")).expect("decode"))
                .collect()
        }

        fn host(&mut self) -> Vec<ttx_frame::v1::Frame> {
            let dir = self.root.path().join("host").join("boot");
            self.frames(&dir)
        }
    }

    fn byte(tty_ptr: u64, tty_index: i32, subtype: u16, ts_ns: u64, tgid: u32) -> ByteHeader {
        ByteHeader {
            version: ttx_bpf_event::EVENT_VERSION,
            pid: tgid,
            tgid,
            fd: 1,
            ts_ns,
            tty_ptr,
            tty_index,
            subtype,
            seq: 0,
            len: 1,
            total: 1,
            lflag: 0,
            rows: 24,
            cols: 80,
            comm: *b"cat\0\0\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    fn event(kind: u32, pid: u32, ppid: u32, tty_ptr: u64, comm: &str) -> MetaEvent {
        let mut name = [0; 16];
        name[..comm.len()].copy_from_slice(comm.as_bytes());
        MetaEvent {
            version: ttx_bpf_event::EVENT_VERSION,
            kind,
            ts_ns: 1,
            pid,
            tgid: pid,
            ppid,
            pgid: pid,
            sid: pid,
            tty_index: 3,
            target_pgrp: -1,
            exit_code: 0,
            ret: 0,
            tty_ptr,
            comm: name,
            uid: 1000,
            gid: 1000,
        }
    }

    use ttx_bpf_event::{KIND_CTTY, KIND_EXEC, KIND_RELEASE, PTY_TYPE_MASTER, PTY_TYPE_SLAVE};
    use ttx_frame::v1::frame::Body;

    fn hold_request(pid: u32) -> server::TrackRequest {
        server::TrackRequest {
            pid,
            uid: 0,
            peer: server::PeerPin::Unsupported,
            index: -1,
            tracked: false,
            reason: String::new(),
            private: false,
            hold: true,
            pause: false,
            for_secs: 0,
            binary: None,
            expected_terminal: None,
            done: tokio::sync::oneshot::channel().0,
        }
    }

    #[test]
    fn a_timer_follows_one_pty_lifetime_even_when_its_number_is_ambiguous() {
        let me = std::process::id();
        let uid = live::uid_of(me).unwrap();
        let mut live = Live::default();
        live.meta(&event(KIND_EXEC, me, 1, 41, "shell"));
        live.meta(&event(KIND_EXEC, me + 1, 1, 42, "other"));
        let pauses = Pauses::default();
        let mut req = server::TrackRequest {
            tracked: true,
            hold: false,
            pause: true,
            index: 3,
            ..hold_request(0)
        };
        assert!(TrackingPlan::resolve(&live, &pauses, &req).is_err());
        req.expected_terminal = Some((41, 1, uid));
        let plan = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        assert_eq!(plan.targets, [(41, 3)]);

        // A changed owner or a recycled address cannot resume this terminal.
        req.expected_terminal = Some((41, 1, uid.saturating_add(1)));
        assert!(TrackingPlan::resolve(&live, &pauses, &req).is_err());
        req.expected_terminal = Some((41, 1, uid));
        let release = event(KIND_RELEASE, me, 1, 41, "shell");
        live.held.push_back(release);
        assert!(TrackingPlan::resolve(&live, &pauses, &req).is_err());
        live.held.clear();
        live.meta(&release);
        assert!(TrackingPlan::resolve(&live, &pauses, &req).is_err());
        live.meta(&MetaEvent {
            ts_ns: 2,
            ..event(KIND_EXEC, me, 1, 41, "shell")
        });
        assert!(TrackingPlan::resolve(&live, &pauses, &req).is_err());
    }

    #[test]
    fn cancelled_tracking_is_skipped_and_still_counts_toward_the_pass_budget() {
        let (tx, rx) = std::sync::mpsc::sync_channel(server::CONTROL_QUEUE);
        let mut replies = Vec::new();
        for i in 0..server::CONTROL_QUEUE {
            let mut req = hold_request(i as u32);
            if i != 0 {
                let (done, reply) = tokio::sync::oneshot::channel();
                req.done = done;
                replies.push(reply);
            }
            tx.try_send(req).unwrap();
        }
        let mut pending = pending_tracking(&rx);
        assert_eq!(pending.next().unwrap().pid, 1);
        let (done, reply) = tokio::sync::oneshot::channel();
        tx.try_send(server::TrackRequest {
            done,
            ..hold_request(99)
        })
        .unwrap();
        assert_eq!(pending.count(), server::CONTROL_QUEUE - 2);
        assert_eq!(pending_tracking(&rx).next().unwrap().pid, 99);
        drop(reply);
    }

    #[test]
    fn a_hold_rechecks_the_caller_and_proxy_even_when_the_terminal_survives() {
        let mut live = Live::default();
        let me = std::process::id();
        let caller = (me, live::start_ticks(me).unwrap());
        live.meta(&event(KIND_EXEC, me, 1, 41, "client"));
        let pauses = Pauses::default();
        let mut req = hold_request(me);
        let first = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        let s = sockets::Sockets::default();
        let check = |plan: &TrackingPlan, live: &Live, req: &server::TrackRequest| {
            plan.recheck(live, &pauses, req, caller, Some(&s))
        };
        check(&first, &live, &req).unwrap();
        assert!(
            first
                .recheck(&live, &pauses, &req, (me, caller.1 + 1), Some(&s))
                .is_err()
        );
        req.peer = server::PeerPin::Failed;
        assert!(check(&first, &live, &req).is_err());
        req.peer = server::PeerPin::Unsupported;

        // A new writer without a controlling tty can introduce a socket
        // relay after the scan, even when it owns no spool.
        let mut retry = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        assert!(!retry.refresh_writers(&live, &pauses, &req, caller).unwrap());
        let helper = me + 1;
        live.bytes(&byte(41, 3, PTY_TYPE_MASTER, 2, helper), 2, None);
        assert!(live.same_terminals(&first.targets, &first.seen));
        assert!(check(&first, &live, &req).is_err());
        assert!(retry.refresh_writers(&live, &pauses, &req, caller).unwrap());
        assert!(retry.recheck(&live, &pauses, &req, caller, None).is_err());
        check(&retry, &live, &req).unwrap();
        live.meta(&event(ttx_bpf_event::KIND_EXIT, helper, 1, 0, "helper"));
        assert!(check(&retry, &live, &req).is_err());
        check(&first, &live, &req).unwrap();

        // The controlling terminal is unchanged, but a spool would now
        // have to acknowledge a pause before the client can show output.
        let proxy = rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32;
        live.meta(&MetaEvent {
            tty_index: -1,
            ..event(KIND_EXEC, proxy, 1, 0, "ttx")
        });
        live.bytes(&byte(41, 3, PTY_TYPE_MASTER, 2, proxy), 2, None);
        assert!(live.same_terminals(&first.targets, &first.seen));
        assert!(!first.same_spools(&live));
        assert!(retry.refresh_writers(&live, &pauses, &req, caller).is_err());
        assert!(check(&first, &live, &req).is_err());
        let mut second = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        check(&second, &live, &req).unwrap();
        assert!(second.same_spools(&live));
        second.owned[0].0.start += 1;
        assert!(!second.same_spools(&live));
        assert!(check(&second, &live, &req).is_err());
        second.owned[0].0.start -= 1;
        live.held
            .push_back(event(KIND_RELEASE, me, 1, 41, "client"));
        assert!(check(&second, &live, &req).is_err());
    }

    #[test]
    fn a_late_relay_cannot_extend_an_attach_hold() {
        let mut live = Live::default();
        let me = std::process::id();
        let caller = (me, live::start_ticks(me).unwrap());
        let req = hold_request(me);
        let pauses = Pauses::default();
        live.meta(&event(KIND_EXEC, me, 1, 41, "client"));
        let mut plan = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        live.meta(&MetaEvent {
            tty_index: 4,
            ..event(KIND_EXEC, me + 1, 1, 42, "script")
        });
        live.bytes(&byte(41, 3, PTY_TYPE_MASTER, 2, me + 1), 2, None);
        assert_eq!(live.relay_partners(41), [(42, 4)]);
        assert!(plan.refresh_writers(&live, &pauses, &req, caller).is_err());
    }

    fn private_request(live: &mut Live) -> server::TrackRequest {
        let proxy = std::process::id();
        let child = proxy + 1;
        live.meta(&event(KIND_EXEC, proxy, 1, 20, "ttx"));
        live.meta(&MetaEvent {
            tty_index: 4,
            ..event(KIND_EXEC, child, proxy, 10, "sh")
        });
        server::TrackRequest {
            private: true,
            hold: false,
            ..hold_request(child)
        }
    }

    #[test]
    fn a_late_private_display_needs_fresh_socket_evidence() {
        let mut live = Live::default();
        let req = private_request(&mut live);
        let (script, server) = (req.pid + 1, req.pid + 2);
        let pauses = Pauses::default();
        live.meta(&MetaEvent {
            tty_index: 5,
            ..event(KIND_EXEC, script, 1, 30, "script")
        });
        let mut plan = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        assert_eq!(plan.targets, [(10, 4), (20, 3)]);

        live.meta(&MetaEvent {
            tty_index: -1,
            ..event(KIND_EXEC, server, 1, 0, "tmux")
        });
        live.bytes(&byte(30, 5, PTY_TYPE_MASTER, 2, server), 2, None);

        // The first write by script reveals pts5 as another display.
        live.bytes(&byte(20, 3, PTY_TYPE_MASTER, 2, script), 2, None);
        let check = |plan: &TrackingPlan, live: &Live, sockets: Option<&sockets::Sockets>| {
            plan.recheck(live, &pauses, &req, (0, 0), sockets)
        };
        let mut sockets = sockets::Sockets::default();
        assert!(check(&plan, &live, Some(&sockets)).is_err());
        assert!(plan.refresh_writers(&live, &pauses, &req, (0, 0)).unwrap());
        assert_eq!(plan.targets, [(10, 4), (20, 3), (30, 5)]);
        assert_eq!(plan.route.relays, [(30, 20, script)]);
        assert!(check(&plan, &live, None).is_err());
        check(&plan, &live, Some(&sockets)).unwrap();

        // The fresh census must check the new display too.
        sockets.add(script, 1);
        sockets.add(server, 2);
        sockets.peer.insert(1, 2);
        assert!(
            check(&plan, &live, Some(&sockets))
                .unwrap_err()
                .contains("pts5 is drawn through a socket")
        );

        // A refresh may not discard an earlier display.
        live.meta(&event(ttx_bpf_event::KIND_EXIT, script, 1, 30, "script"));
        assert!(plan.refresh_writers(&live, &pauses, &req, (0, 0)).is_err());
    }

    #[test]
    fn a_late_private_display_requiring_new_proxy_approval_is_refused() {
        let mut live = Live::default();
        let req = private_request(&mut live);
        let pauses = Pauses::default();
        let mut plan = TrackingPlan::resolve(&live, &pauses, &req).unwrap();

        // The outer terminal has its own proxy. Use a live PID so the
        // lifetime check succeeds and the added approval is what blocks it.
        let outer = rustix::process::getppid().unwrap().as_raw_nonzero().get() as u32;
        let script = req.pid + 1;
        live.meta(&MetaEvent {
            tty_index: -1,
            ..event(KIND_EXEC, outer, 1, 0, "ttx")
        });
        live.meta(&MetaEvent {
            tty_index: 5,
            ..event(KIND_EXEC, script, outer, 30, "script")
        });
        live.bytes(&byte(20, 3, PTY_TYPE_MASTER, 2, script), 2, None);
        let next = TrackingPlan::resolve(&live, &pauses, &req).unwrap();
        assert_eq!(next.targets, [(10, 4), (20, 3), (30, 5)]);
        assert_eq!(next.attest.len(), plan.attest.len() + 1);
        assert!(plan.refresh_writers(&live, &pauses, &req, (0, 0)).is_err());
        assert_eq!(plan.targets, [(10, 4), (20, 3)]);
    }

    /// A ring in a file as the kernel maps it (consumer page, producer page, data) holding
    /// `items`, and its data bytes.
    fn ring_of(items: &[(ByteHeader, &[u8])]) -> (std::fs::File, u32) {
        use std::os::unix::fs::FileExt;
        // SAFETY: sysconf only queries the page size.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        // Four pages of data, the file holding them twice over as the kernel maps them; the
        // items must fit in the first copy.
        let size = 4 * page;
        let ring = tempfile::tempfile().expect("ring");
        ring.set_len(2 * page + 2 * size).expect("ring pages");
        let mut at = 0;
        for (h, data) in items {
            // SAFETY: ByteHeader is plain repr(C) data with no padding.
            let header = unsafe {
                std::slice::from_raw_parts(
                    (h as *const ByteHeader).cast::<u8>(),
                    size_of::<ByteHeader>(),
                )
            };
            let len = (header.len() + data.len()) as u32;
            ring.write_all_at(&len.to_ne_bytes(), 2 * page + at)
                .expect("record");
            ring.write_all_at(header, 2 * page + at + 8)
                .expect("header");
            ring.write_all_at(data, 2 * page + at + 8 + header.len() as u64)
                .expect("data");
            at += (8 + u64::from(len)).next_multiple_of(8);
        }
        assert!(at <= size, "the items fit the ring");
        ring.write_all_at(&(at as usize).to_ne_bytes(), page)
            .expect("producer");
        (ring, size as u32)
    }

    #[test]
    fn retrying_receipts_observes_the_same_published_cursor() {
        let mut f = Fixture::new();
        let mut ring = receipts::ByteRing::new(7, event_reader(&[0; 16]));
        let dir = f.root.path().join("missing");
        let files = ReceiptFiles {
            path: dir.join("receipts"),
            legacy: f.root.path().join("legacy"),
        };
        fs::write(&files.legacy, "an older daemon's").unwrap();
        let err = start_receipts(&ring, &files, &mut f.store, 0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(f.store.acknowledged(), None);
        assert_eq!(files.last().unwrap(), Some(files.legacy.as_path()));

        ring.next().unwrap().unwrap().consume();
        ring.publish();
        fs::create_dir(dir).unwrap();
        start_receipts(&ring, &files, &mut f.store, 0).unwrap();
        assert_eq!(files.last().unwrap(), Some(files.path.as_path()));
        assert_eq!(f.store.acknowledged(), Some(8));
        ring.next().unwrap().unwrap().consume();
        assert_eq!(f.store.acknowledged(), Some(8));
        ring.publish();
        assert_eq!(f.store.acknowledged(), Some(16));
    }

    #[test]
    fn joined_short_payloads_survive_both_sides_of_ring_acknowledgement() {
        let mut f = Fixture::new();
        let item = |ts, len| ByteHeader {
            len,
            total: len,
            ..byte(10, 3, PTY_TYPE_SLAVE, ts, 7)
        };
        let mut hello = [0; ttx_bpf_event::SMALL];
        hello[..5].copy_from_slice(b"hello");
        let mut end = [0; ttx_bpf_event::SMALL];
        end[..2].copy_from_slice(b"\r\n");
        let (file, size) = ring_of(&[(item(1, 5), &hello), (item(2, 2), &end)]);
        let mut ring = receipts::ByteRing::map(&file, size, Vec::new()).unwrap();
        let path = f.root.path().join("journal");
        let log = receipts::Receipts::start(
            &path,
            7,
            receipts::cursor(&file).unwrap(),
            0,
            f.store.journal(),
        )
        .unwrap();
        f.store.set_receipts(log, 7).unwrap();
        write_items(
            &mut ring,
            &mut f.store,
            &mut f.live,
            &mut f.totals,
            &mut 0,
            u64::MAX,
            2,
        )
        .unwrap();
        f.store.flush().unwrap();
        assert_eq!(
            receipts::recover(&path, f.root.path(), 7, 0)
                .unwrap()
                .duplicates
                .len(),
            2
        );
        f.store.settle(&mut ring).unwrap();
        let at = receipts::cursor(&file).unwrap().read();
        assert_eq!(at, 288);
        assert_eq!(
            receipts::recover(&path, f.root.path(), 7, at)
                .unwrap()
                .windows[0]
                .bytes,
            0
        );
        fs::rename(
            f.root.path().join("terminals"),
            f.root.path().join("missing"),
        )
        .unwrap();
        assert_eq!(
            receipts::recover(&path, f.root.path(), 7, at)
                .unwrap()
                .windows[0]
                .bytes,
            7
        );
    }

    #[test]
    fn a_writers_adjacent_pieces_are_one_frame_split_by_whatever_comes_between() {
        let mut f = Fixture::new();
        let piece = |ts_ns, fd| ByteHeader {
            fd,
            ..byte(10, 3, PTY_TYPE_SLAVE, ts_ns, 7)
        };
        let items: [(ByteHeader, &[u8]); 5] = [
            (piece(1, 1), b"hello"),
            (piece(2, 1), b"\r\n"),
            // A process event at 3 comes between.
            (piece(4, 1), b"world"),
            (piece(5, 1), b"\r\n"),
            // Another descriptor is another writer.
            (piece(6, 2), b"err"),
        ];
        let items = items.map(|(h, data)| {
            (
                ByteHeader {
                    len: data.len() as u32,
                    total: data.len() as u32,
                    ..h
                },
                data,
            )
        });
        f.live.held.push_back(MetaEvent {
            ts_ns: 3,
            ..event(KIND_EXEC, 8, 1, 0, "ls")
        });
        let (file, size) = ring_of(&items);
        let mut ring = receipts::ByteRing::map(&file, size, Vec::new()).expect("ring");
        let mut bad_version = 0;
        let deferred = write_items(
            &mut ring,
            &mut f.store,
            &mut f.live,
            &mut f.totals,
            &mut bad_version,
            u64::MAX,
            DRAIN_BUDGET,
        )
        .expect("write");
        assert!(!deferred);
        assert!(ring.next().unwrap().is_none(), "every item read");
        let dir = f.root.path().join("terminals");
        let recording = std::fs::read_dir(&dir)
            .expect("terminals")
            .next()
            .expect("one")
            .expect("entry")
            .path();
        let outputs: Vec<_> = f
            .frames(&recording)
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Output(output)) => Some((output.data, output.total)),
                _ => None,
            })
            .collect();
        assert_eq!(
            outputs,
            [
                (b"hello\r\n".to_vec(), 7),
                (b"world\r\n".to_vec(), 7),
                (b"err".to_vec(), 3)
            ]
        );
        assert!(f.live.held.is_empty(), "the process event applied between");
    }

    /// What a drain loop gave back: whether it stopped at the frontier, the output frames of
    /// terminal 10, and the item left unread.
    type Drained = (bool, Vec<Vec<u8>>, Option<(u64, usize)>);

    /// Write `items` through the drain loop with `frontier`.
    /// An item's `len` is its bytes', and its `total` too unless already larger.
    fn joined_outputs(items: &[(ByteHeader, &[u8])], frontier: u64) -> Drained {
        joined_in(Fixture::new(), items, frontier).0
    }

    /// [`joined_outputs`], on fixture `f`, which it hands back.
    fn joined_in(
        mut f: Fixture,
        items: &[(ByteHeader, &[u8])],
        frontier: u64,
    ) -> (Drained, Fixture) {
        let items: Vec<_> = items
            .iter()
            .map(|&(h, data)| {
                let len = data.len() as u32;
                let total = h.total.max(len);
                (ByteHeader { len, total, ..h }, data)
            })
            .collect();
        let (file, size) = ring_of(&items);
        let mut ring = receipts::ByteRing::map(&file, size, Vec::new()).expect("ring");
        let deferred = write_items(
            &mut ring,
            &mut f.store,
            &mut f.live,
            &mut f.totals,
            &mut 0,
            frontier,
            DRAIN_BUDGET,
        )
        .expect("write");
        let left = ring.next().unwrap().map(|r| (r.position(), r.data().len()));
        let recording = std::fs::read_dir(f.root.path().join("terminals"))
            .ok()
            .and_then(|mut dirs| dirs.next())
            .map(|entry| entry.expect("entry").path());
        let outputs = match recording {
            Some(dir) => f
                .frames(&dir)
                .into_iter()
                .filter_map(|frame| match frame.body {
                    Some(Body::Output(output)) => Some(output.data),
                    _ => None,
                })
                .collect(),
            None => Vec::new(),
        };
        ((deferred, outputs, left), f)
    }

    #[test]
    fn a_chunk_of_a_longer_call_joins_nothing_and_an_outage_joins_nothing() {
        let out = |ts_ns| byte(10, 3, PTY_TYPE_SLAVE, ts_ns, 7);
        // The last chunk of a call cut in two (its total is the call's), then a line end.
        let chunk = ByteHeader {
            seq: 1,
            total: 4196,
            ..out(1_000)
        };
        let short = ByteHeader {
            total: 9,
            ..out(4_000)
        };
        let (_, frames, _) = joined_outputs(
            &[
                (chunk, b"tail"),
                (out(2_000), b"\r\n"),
                (out(3_000), b"a"),
                (short, b"b"),
            ],
            u64::MAX,
        );
        // The line end and the next whole call join; a chunk or a cut call joins nothing.
        let want: [&[u8]; 3] = [b"tail", b"\r\na", b"b"];
        assert_eq!(frames, want.map(<[u8]>::to_vec));

        // In an outage nothing is written, and each item counts as one record lost.
        let mut f = Fixture::new();
        f.fail_storage();
        let lines: [(ByteHeader, &[u8]); 3] = [
            (out(1_000), b"x"),
            (out(2_000), b"\r\n"),
            (out(3_000), b"y"),
        ];
        let ((_, frames, _), mut f) = joined_in(f, &lines, u64::MAX);
        assert!(frames.is_empty());
        f.recover();
        let lost: Vec<_> = f
            .host()
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Gap(gap)) if gap.reason == "storage unavailable" => Some(gap.dropped),
                _ => None,
            })
            .collect();
        assert_eq!(
            lost,
            [1 + 3],
            "the failed write and the three items read during it"
        );
    }

    #[test]
    fn a_rejected_older_write_cannot_absorb_the_first_valid_write() {
        let mut f = Fixture::new();
        f.apply(&MetaEvent {
            ts_ns: 15,
            tty_index: 9,
            ..event(KIND_CTTY, 6, 1, 10, "sh")
        });
        let out = |ts| byte(10, 3, PTY_TYPE_SLAVE, ts, 7);
        let ((_, frames, _), mut f) = joined_in(f, &[(out(10), b"a"), (out(20), b"b")], u64::MAX);
        assert_eq!(frames, [b"b".to_vec()]);
        assert!(
            f.host().iter().any(
                |frame| matches!(&frame.body,Some(Body::Gap(g)) if g.lost_output_bytes==Some(1))
            )
        );
    }

    #[test]
    fn a_join_stops_at_a_state_change_input_its_time_bound_its_size_and_the_frontier() {
        let out = |ts_ns| byte(10, 3, PTY_TYPE_SLAVE, ts_ns, 7);
        let (_, reversed, _) = joined_outputs(&[(out(2_000), b"a"), (out(1_000), b"b")], u64::MAX);
        assert_eq!(reversed, [b"a".to_vec(), b"b".to_vec()]);
        let big = vec![b'x'; 900];
        let (_, frames, _) = joined_outputs(
            &[
                (out(1_000), b"a"),
                // Another window size: a state frame between.
                (
                    ByteHeader {
                        rows: 30,
                        ..out(2_000)
                    },
                    b"b",
                ),
                // Input between.
                (byte(10, 3, PTY_TYPE_MASTER, 3_000, 7), b"k"),
                (out(4_000), b"c"),
                // More than a millisecond after the frame's first piece.
                (out(1_010_000), b"d"),
                // Past the 4 KiB a frame joins.
                (out(1_011_000), &big),
                (out(1_012_000), &big),
                (out(1_013_000), &big),
                (out(1_014_000), &big),
                (out(1_015_000), &big),
            ],
            u64::MAX,
        );
        let sizes: Vec<_> = frames.iter().map(Vec::len).collect();
        assert_eq!(sizes, [1, 1, 1, 1 + 4 * 900, 900], "{frames:?}");

        // A piece at the frontier stays unread; the one before it is written alone.
        let (deferred, frames, left) =
            joined_outputs(&[(out(1_000), b"hello"), (out(2_000), b"\r\n")], 2_000);
        assert!(deferred);
        assert_eq!(frames, [b"hello".to_vec()]);
        assert!(left.is_some(), "the line end is still in the ring");
    }

    #[test]
    fn a_write_first_applies_the_process_events_stamped_up_to_it() {
        let mut f = Fixture::new();
        for (pid, ts_ns) in [(7, 1), (8, 5)] {
            f.live.held.push_back(MetaEvent {
                ts_ns,
                ..event(KIND_EXEC, pid, 1, 0, "ls")
            });
        }
        f.write(&byte(10, 3, PTY_TYPE_SLAVE, 3, 1), b"a");
        assert_eq!(f.live.held.len(), 1);
        assert!(f.live.has(10));
        let host = f.host();
        assert!(matches!(&host[0].body, Some(Body::Exec(_))), "{host:?}");
        assert!(matches!(&host[1].body, Some(Body::Terminal(_))), "{host:?}");
        assert_eq!(host.len(), 2);
    }

    fn held_exec() -> MetaEvent {
        MetaEvent {
            ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
            ..event(KIND_EXEC, 7, 1, 41, "held")
        }
    }

    /// A complete prefix of reservations with no wrap, followed by empty space.
    fn event_reader(data: &[u8]) -> Reader {
        use std::os::unix::fs::FileExt;

        // SAFETY: sysconf only queries the page size.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let capacity = data.len().max(page).next_power_of_two();
        let file = tempfile::tempfile().unwrap();
        file.set_len((2 * (page + capacity)) as u64).unwrap();
        file.write_all_at(data, (2 * page) as u64).unwrap();
        file.write_all_at(&data.len().to_ne_bytes(), page as u64)
            .unwrap();

        // SAFETY: The pages outlive the descriptor. There are no other
        // readers or writers and each reservation fits the first view.
        unsafe { Reader::map(&file, capacity as u32) }.unwrap()
    }

    fn reservation(stream: &mut Vec<u8>, flags: u32, payload: &[u8]) {
        stream.extend_from_slice(&(flags | payload.len() as u32).to_ne_bytes());
        stream.extend_from_slice(&[0; 4]);
        stream.extend_from_slice(payload);
        stream.resize(stream.len().next_multiple_of(8), 0);
    }

    #[test]
    fn a_failed_hold_leaves_exactly_that_exec_pending() {
        let mut f = Fixture::new();
        let mut data = Vec::new();
        reservation(&mut data, 0, b"");
        reservation(&mut data, 0, &EVENT_VERSION.wrapping_add(1).to_ne_bytes());
        let before_exec = data.len() as u64;
        let ev = held_exec();

        // SAFETY: MetaEvent's 88 bytes are initialized fields with no padding.
        let bytes = unsafe {
            std::slice::from_raw_parts(std::ptr::from_ref(&ev).cast::<u8>(), size_of::<MetaEvent>())
        };
        reservation(&mut data, 0, bytes);
        reservation(&mut data, rsl_ebpf::ring::DISCARD, b"");
        let mut ring = event_reader(&data);
        let dir = f.root.path().join("holds");
        let away = f.root.path().join("away");
        f.store.pin_holds(dir.clone(), 19).unwrap();
        fs::rename(&dir, &away).unwrap();
        let mut bad = 0;
        let result = hold_meta(
            &mut ring,
            &mut f.store,
            &mut f.live,
            &mut f.totals,
            &mut bad,
        );
        assert_eq!(result.unwrap_err().to_string(), "retain held terminal exec");
        assert_eq!(
            (ring.published(), ring.position()),
            (before_exec, before_exec)
        );
        assert_eq!((f.totals.skipped, bad), (1, 1));
        assert!(f.live.held.is_empty());

        fs::rename(&away, &dir).unwrap();
        assert!(
            hold_meta(
                &mut ring,
                &mut f.store,
                &mut f.live,
                &mut f.totals,
                &mut bad
            )
            .unwrap()
        );
        assert_eq!(f.live.held.len(), 1);
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
        assert_eq!((f.totals.skipped, bad), (1, 1));
        assert_eq!(ring.published(), ring.producer());
    }

    fn argument_payload(pid: u32, area: &[u8]) -> Vec<u8> {
        use std::mem::offset_of;
        use ttx_bpf_event::{ARGS_VERSION, ArgsHeader};

        let mut payload = vec![0; size_of::<ArgsHeader>()];
        for (at, value) in [
            (offset_of!(ArgsHeader, version), ARGS_VERSION),
            (offset_of!(ArgsHeader, len), area.len() as u32),
            (offset_of!(ArgsHeader, total), area.len() as u32),
            (offset_of!(ArgsHeader, uid), 1000),
            (offset_of!(ArgsHeader, tgid), pid),
            (offset_of!(ArgsHeader, pid), pid),
        ] {
            payload[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
        for at in [offset_of!(ArgsHeader, ts_ns), offset_of!(ArgsHeader, cid)] {
            payload[at..at + 8].copy_from_slice(&u64::from(pid).to_ne_bytes());
        }
        payload.extend_from_slice(area);
        payload
    }

    #[test]
    fn a_failed_command_write_leaves_only_the_next_arguments_pending() {
        let mut f = Fixture::new();
        f.store.record_commands = true;
        let runs = f.root.path().join("runs");
        fs::create_dir_all(&runs).unwrap();
        fs::write(runs.join("1000"), b"block run creation").unwrap();

        let mut data = Vec::new();
        reservation(&mut data, 0, &argument_payload(7, b"first\0"));
        let second = data.len() as u64;
        let payload = argument_payload(8, b"next\0");
        reservation(&mut data, 0, &payload);
        let mut ring = event_reader(&data);
        let error = read_args(
            Some(&mut ring),
            &mut f.store,
            &mut f.live,
            &mut f.totals,
            &mut 0,
        )
        .unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotADirectory
        );
        assert_eq!((ring.published(), ring.position()), (second, second));
        assert_eq!(ring.read().unwrap().unwrap().data(), payload);
    }

    #[test]
    fn a_shorter_command_keeps_none_of_the_previous_arguments() {
        let mut f = Fixture::new();
        f.store.record_commands = true;
        let mut data = Vec::new();
        reservation(&mut data, 0, &argument_payload(7, b"first\0extra\0"));
        reservation(&mut data, 0, &argument_payload(8, b"x\0"));
        let mut ring = event_reader(&data);
        assert!(
            read_args(
                Some(&mut ring),
                &mut f.store,
                &mut f.live,
                &mut f.totals,
                &mut 0
            )
            .unwrap()
        );
        assert_eq!(ring.published(), ring.producer());
        let run = fs::read_dir(f.root.path().join("runs/1000"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let args: Vec<_> = f
            .frames(&run)
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Args(args)) => Some(args.argv),
                _ => None,
            })
            .collect();
        assert_eq!(args, [vec!["first", "extra"], vec!["x"]]);
    }

    #[test]
    fn a_command_pass_honors_its_budget_and_cannot_pass_a_busy_record() {
        let mut f = Fixture::new();
        let mut bad = 0;
        let mut data = vec![0; 8 * (DRAIN_BUDGET as usize + 1)];
        reservation(&mut data, rsl_ebpf::ring::DISCARD, b"");
        reservation(&mut data, rsl_ebpf::ring::BUSY, b"");
        let mut ring = event_reader(&data);
        for count in [u64::from(DRAIN_BUDGET), u64::from(DRAIN_BUDGET) + 1] {
            assert!(
                !read_args(
                    Some(&mut ring),
                    &mut f.store,
                    &mut f.live,
                    &mut f.totals,
                    &mut bad
                )
                .unwrap()
            );
            assert_eq!(f.totals.skipped, count);
        }
        assert_eq!(ring.published() + 8, ring.producer());
    }

    #[test]
    fn legacy_drain_orders_held_events_even_without_arguments() {
        let mut f = Fixture::new();
        let mut bad = 0;
        for (ts_ns, pid) in [(9, 1), (4, 2), (4, 3)] {
            f.live.held.push_back(MetaEvent {
                ts_ns,
                ..event(KIND_RELEASE, pid, 1, 41, "release")
            });
        }
        assert!(read_args(None, &mut f.store, &mut f.live, &mut f.totals, &mut bad).unwrap());
        assert_eq!(
            f.live.held.iter().map(|ev| ev.pid).collect::<Vec<_>>(),
            [2, 3, 1]
        );
    }

    #[test]
    fn an_output_discard_does_not_admit_a_newer_writers_data() {
        let mut f = Fixture::new();
        let mut data = Vec::new();
        reservation(&mut data, rsl_ebpf::ring::DISCARD, b"");
        let target = data.len() as u64;
        reservation(&mut data, 0, b"short");
        let mut ring = event_reader(&data);
        let mut bad = 0;
        write_pipe_output(&mut ring, &mut f.store, &mut f.totals, &mut bad, target).unwrap();
        assert_eq!(ring.published(), target);
        assert_eq!(f.totals.skipped, 0);
        let next = ring.producer();
        write_pipe_output(&mut ring, &mut f.store, &mut f.totals, &mut bad, next).unwrap();
        assert_eq!(ring.published(), next);
        assert_eq!(f.totals.skipped, 1);
    }

    fn span_terminal(f: &mut Fixture, ts: u64, data: &[u8; 1]) -> PathBuf {
        let id = f
            .store
            .bytes(&byte(41, 3, PTY_TYPE_SLAVE, ts, 7), data, &mut f.totals)
            .unwrap()
            .unwrap();
        f.root.path().join("terminals").join(id.to_string())
    }

    #[test]
    fn an_exclusion_started_during_an_outage_covers_the_first_recovered_output() {
        use ttx_log::unsearchable::{MARK_CLOSE, MARK_OPEN, Unsearchable};

        let mut f = Fixture::new();
        f.fail_storage();
        f.apply(&held_exec());
        assert_eq!(f.recover(), 2);
        let dir = span_terminal(&mut f, 2, b"x");
        f.apply(&MetaEvent {
            ts_ns: 3,
            ..event(ttx_bpf_event::KIND_EXIT, 7, 1, 41, "held")
        });
        assert_eq!(span_terminal(&mut f, 4, b"y"), dir);
        let frames = f.frames(&dir);
        let kinds: Vec<_> = frames
            .iter()
            .filter_map(|frame| match &frame.body {
                Some(Body::Marker(m)) => Some(m.kind.as_str()),
                Some(Body::Output(o)) => Some(std::str::from_utf8(&o.data).unwrap()),
                _ => None,
            })
            .collect();
        assert_eq!(kinds, [MARK_OPEN, "x", MARK_CLOSE, "y"]);
        let note = Unsearchable::read(&dir);
        assert!(note.hides_time(f.store.time(2).unix_ns));
        assert!(!note.hides_time(f.store.time(4).unix_ns));
    }

    #[test]
    fn an_exit_or_release_during_an_outage_ends_the_old_exclusion() {
        for kind in [ttx_bpf_event::KIND_EXIT, KIND_RELEASE] {
            let mut f = Fixture::new();
            f.apply(&held_exec());
            span_terminal(&mut f, 2, b"x");
            f.fail_storage();
            f.apply(&MetaEvent {
                ts_ns: 3,
                ..event(kind, 7, 1, 41, "held")
            });
            assert_eq!(f.recover(), 2);
            let dir = span_terminal(&mut f, 4, b"y");
            f.store.sync().unwrap();
            assert!(
                !ttx_log::unsearchable::Unsearchable::read(&dir)
                    .hides_time(f.store.time(4).unix_ns),
                "kind {kind}"
            );
        }
    }

    #[test]
    fn the_transition_that_fills_the_disk_still_controls_the_next_recording() {
        for opening in [true, false] {
            let mut f = Fixture::new();
            if !opening {
                f.apply(&held_exec());
            }
            span_terminal(&mut f, 2, b"x");
            let transition = if opening {
                held_exec()
            } else {
                event(ttx_bpf_event::KIND_EXIT, 7, 1, 41, "held")
            };
            store::FAIL.set(true);
            f.apply(&MetaEvent {
                ts_ns: 3,
                ..transition
            });
            store::FAIL.set(false);
            assert!(f.store.in_outage());
            assert_eq!(f.recover(), 1);
            let dir = span_terminal(&mut f, 4, b"y");
            f.store.sync().unwrap();
            assert_eq!(
                ttx_log::unsearchable::Unsearchable::read(&dir).hides_time(f.store.time(4).unix_ns),
                opening
            );
        }
    }

    #[test]
    fn a_private_exit_ends_an_exclusion_without_recording_the_process() {
        let mut f = Fixture::new();
        f.apply(&held_exec());
        let dir = span_terminal(&mut f, 2, b"x");
        f.apply(&MetaEvent {
            ts_ns: 3,
            ret: 1,
            ..event(ttx_bpf_event::KIND_EXIT, 7, 1, 0, "")
        });
        assert_eq!(span_terminal(&mut f, 4, b"y"), dir);
        assert!(
            !f.host()
                .iter()
                .any(|f| matches!(f.body, Some(Body::Exit(_))))
        );
        let note = ttx_log::unsearchable::Unsearchable::read(&dir);
        assert!(note.hides_time(f.store.time(2).unix_ns));
        assert!(!note.hides_time(f.store.time(4).unix_ns));
    }

    #[test]
    fn an_outage_during_a_rule_snapshot_keeps_every_held_terminal() {
        let mut terminals = [shell(), shell()];
        for already_failing in [true, false] {
            let mut f = Fixture::new();
            let held = terminals
                .each_ref()
                .map(|(_, pid, _, _)| (*pid, ttx_bpf_event::RULE_TERMINAL));
            for (_, pid, _, index) in &terminals {
                f.write(
                    &byte(u64::from(*pid), *index, PTY_TYPE_SLAVE, 1, *pid),
                    b"x",
                );
            }
            if already_failing {
                f.fail_storage();
            }
            store::FAIL.set(true);
            let result = restore_exclusions(&mut f.store, &held, &mut f.totals);
            store::FAIL.set(false);
            result.unwrap();
            assert_eq!(f.recover(), 1);
            for (_, pid, _, index) in &terminals {
                let h = byte(u64::from(*pid), *index, PTY_TYPE_SLAVE, 2, *pid);
                let id = f.store.bytes(&h, b"y", &mut f.totals).unwrap().unwrap();
                f.store.sync().unwrap();
                let dir = f.root.path().join("terminals").join(id.to_string());
                assert!(
                    ttx_log::unsearchable::Unsearchable::read(&dir)
                        .hides_time(f.store.time(2).unix_ns)
                );
            }
        }
        for (child, ..) in &mut terminals {
            drop(child.stdin.take());
            child.wait().unwrap();
        }
    }

    #[test]
    fn output_lost_to_a_storage_outage_is_counted_once_and_the_live_model_follows() {
        let mut f = Fixture::new();
        f.write(&byte(10, 3, PTY_TYPE_SLAVE, 1, 1), b"a");
        f.write(&byte(14, 4, 99, 1, 1), b"unknown kind");
        assert!(!f.live.has(14));

        store::FAIL.with(|fail| fail.set(true));
        f.write(&byte(10, 3, PTY_TYPE_SLAVE, 2, 1), b"1234");
        store::FAIL.with(|fail| fail.set(false));
        assert!(f.store.in_outage());
        f.write(&byte(10, 3, PTY_TYPE_SLAVE, 3, 1), b"12345");
        f.write(&byte(10, 3, PTY_TYPE_MASTER, 4, 1), b"123");
        f.write(&byte(11, 5, 99, 5, 1), b"unknown kind");
        f.write(&byte(12, 6, PTY_TYPE_MASTER, 6, 1), b"k");
        assert!(!f.live.has(11) && f.live.has(12));
        f.live = Live::default();
        f.write(&byte(13, 7, PTY_TYPE_SLAVE, 7, 1), b"o");
        assert!(f.live.has(13));

        f.recover();
        let lost: Vec<_> = f
            .host()
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Gap(gap)) => gap.lost_output_bytes,
                _ => None,
            })
            .collect();
        assert_eq!(lost, [4 + 5 + 1]);
    }

    #[test]
    fn a_relays_input_is_looked_at_only_where_the_daemons_own_recording_takes_the_command() {
        use std::os::fd::{FromRawFd, OwnedFd};
        use std::os::unix::fs::MetadataExt;
        let (mut master, mut slave) = (0, 0);

        // SAFETY: writable descriptors and no optional outputs.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0);

        // SAFETY: both descriptors are freshly owned here.
        let (_master, slave) = unsafe {
            (
                OwnedFd::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        };
        let index = i32::try_from(libc::minor(slave.metadata().unwrap().rdev())).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdin(slave)
            .spawn()
            .expect("start the relay");

        type Change = fn(&mut Fixture, &mut MetaEvent);
        let nothing: Change = |_, _| {};
        let cases: [(&str, bool, Change); 11] = [
            ("recorded", true, nothing),
            ("no relay", false, |_, ev| {
                ev.comm = *b"cat\0\0\0\0\0\0\0\0\0\0\0\0\0"
            }),
            ("another terminal", false, |_, ev| ev.tty_index += 1),
            ("under a rule", false, |_, ev| {
                ev.ret = i64::from(ttx_bpf_event::RULE_NO_OUTPUT);
            }),
            ("private", false, |f, ev| {
                f.store.set_private(ev.tty_ptr, true)
            }),
            ("paused", false, |f, ev| {
                f.live.untracked.insert(ev.tty_ptr);
            }),
            ("a session of ttx", false, |f, ev| {
                f.apply(&event(KIND_EXEC, 7, 1, 0, "ttx"));
                f.apply(&event(KIND_EXEC, ev.sid, 7, ev.tty_ptr, "bash"));
            }),
            ("a session of ttx, after a restart", false, |f, ev| {
                // The census knows a terminal by its number alone.
                f.live = Live::default();
                f.live.learn(7, b"7 (ttx) S 1 7 7 0 -1");
                let tty = libc::makedev(136, ev.tty_index as u32);
                let shell = format!("{0} (bash) S 7 {0} {0} {tty} {0}", ev.sid);
                f.live.learn(ev.sid, shell.as_bytes());
            }),
            ("another process of that number", false, |_, ev| {
                // Recent, and two ticks before this one started.
                let start = live::start_ticks(ev.tgid).expect("the child runs");
                let monotonic = live::clock_ns(libc::CLOCK_MONOTONIC);
                let asleep = live::clock_ns(libc::CLOCK_BOOTTIME).saturating_sub(monotonic);
                ev.ts_ns = (start - 2) * 10_000_000 - asleep;
            }),
            ("leads its job", false, |_, ev| ev.pgid = ev.pid),
            ("beneath the session's shell", false, |_, ev| {
                ev.pgid = ev.sid
            }),
        ];
        for (case, seen, change) in cases {
            let mut f = Fixture::new();
            f.store.relay_inputs = Some(relay_input::RelayInputs::new(Duration::from_secs(60)));
            let mut ev = MetaEvent {
                ts_ns: live::clock_ns(libc::CLOCK_MONOTONIC),
                pgid: 9,
                sid: 8,
                tty_index: index,
                ..event(KIND_EXEC, child.id(), 9, 30, "ssh")
            };
            f.apply(&MetaEvent {
                tty_index: index,
                ..event(KIND_EXEC, 8, 1, 30, "bash")
            });
            change(&mut f, &mut ev);

            // A private terminal's frame would not show that the daemon had looked.
            assert!(case != "private" || !f.store.wants_relay_input(&ev));
            f.apply(&ev);
            let said = f
                .host()
                .into_iter()
                .any(|frame| matches!(frame.body, Some(Body::Exec(exec)) if exec.reads_terminal));
            assert_eq!(said, seen, "{case}");
        }
        child.kill().expect("end the relay");
        child.wait().expect("reap the relay");
    }

    /// A shell that lives until its input closes, and its process id.
    fn shell() -> (std::process::Child, u32, std::os::fd::OwnedFd, i32) {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::{fs::MetadataExt, process::CommandExt};
        let (mut master, mut slave) = (0, 0);

        // SAFETY: writable descriptors and no optional outputs.
        let opened = unsafe {
            libc::openpty(
                &raw mut master,
                &raw mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0);

        // SAFETY: both descriptors are freshly owned here.
        let (master, slave) = unsafe {
            (
                OwnedFd::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
            )
        };
        let index = i32::try_from(libc::minor(slave.metadata().unwrap().rdev())).unwrap();
        let mut command = std::process::Command::new("/bin/sh");

        // SAFETY: only session and tty syscalls before exec. Keep the parent test's tty untouched.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 || libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        let mut child = command
            .args(["-c", "printf 'ready\\n'; IFS= read -r line || :"])
            .env_clear()
            .env("HOME", "/fixture")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start shell");
        let mut ready = String::new();
        BufReader::new(child.stdout.take().expect("shell output"))
            .read_line(&mut ready)
            .expect("shell readiness");
        let pid = child.id();
        (child, pid, master, index)
    }

    fn environments(frames: &[ttx_frame::v1::Frame]) -> Vec<usize> {
        frames
            .iter()
            .enumerate()
            .filter(|(_, frame)| matches!(&frame.body, Some(Body::Marker(marker)) if marker.kind == ttx_api::ENVIRONMENT && marker.reason.contains("HOME=/fixture")))
            .map(|(at, _)| at)
            .collect()
    }

    #[test]
    fn a_recording_opens_with_its_shells_environment_or_gains_it_at_a_later_look() {
        let mut f = Fixture::new();
        let (mut child, pid, _master, index) = shell();
        let uid = live::uid_of(pid).unwrap();
        let terminals = f.root.path().join("terminals");
        let only = |terminals: &Path| {
            let mut dirs: Vec<_> = std::fs::read_dir(terminals)
                .expect("terminals")
                .map(|entry| entry.expect("entry").path())
                .collect();
            assert_eq!(dirs.len(), 1);
            dirs.remove(0)
        };

        // Unlike the synthetic PIDs in other fixtures, this shell has a
        // real start tick. Its exec event must not predate that lifetime.
        f.live.meta(&MetaEvent {
            ts_ns: monotonic_ns(),
            tty_index: index,
            uid,
            ..event(KIND_EXEC, pid, 1, 10, "sh")
        });
        f.write(&byte(10, index, PTY_TYPE_SLAVE, monotonic_ns(), 1), b"$ ");
        let known = only(&terminals);
        let frames = f.frames(&known);
        let output = frames
            .iter()
            .position(|frame| matches!(frame.body, Some(Body::Output(_))))
            .expect("output");
        assert!(
            matches!(environments(&frames)[..], [at] if at < output),
            "{frames:?}"
        );
        std::fs::remove_dir_all(&known).expect("set the first recording aside");

        // Begun before its shell is known: one look fails, and the next waits its turn.
        f.write(
            &byte(20, index, PTY_TYPE_SLAVE, monotonic_ns(), 1),
            b"login: ",
        );
        f.live.meta(&MetaEvent {
            ts_ns: monotonic_ns(),
            tty_index: index,
            uid,
            ..event(KIND_EXEC, pid, 1, 20, "sh")
        });
        f.write(&byte(20, index, PTY_TYPE_SLAVE, monotonic_ns(), 1), b"$ ");
        let late = only(&terminals);
        assert!(environments(&f.frames(&late)).is_empty());
        std::thread::sleep(Duration::from_millis(520));
        f.write(&byte(20, index, PTY_TYPE_SLAVE, monotonic_ns(), 1), b"ls");
        assert_eq!(environments(&f.frames(&late)).len(), 1);
        drop(child.stdin.take());
        child.wait().expect("reap shell");
    }

    #[test]
    fn a_proxys_first_master_write_pins_it_to_the_recording() {
        let mut f = Fixture::new();
        let me = std::process::id();
        f.live.meta(&MetaEvent {
            tty_index: -1,
            ..event(KIND_EXEC, me, 1, 0, "ttx")
        });
        f.write(&byte(21, 3, PTY_TYPE_SLAVE, 1, me), b"o");
        assert!(f.live.recording_proxy(21).is_none());
        f.write(&byte(20, 4, PTY_TYPE_MASTER, 2, me), b"k");
        let pinned = f.live.recording_proxy(20).expect("pinned");
        assert_eq!(
            Some((pinned.pid, pinned.start)),
            live::start_ticks(me).map(|start| (me, start))
        );
    }

    #[test]
    fn only_a_kernel_marked_terminal_claim_inherits_privacy() {
        let mut f = Fixture::new();
        f.apply(&MetaEvent {
            ret: 1,
            ..event(KIND_CTTY, 5, 1, 30, "sh")
        });
        assert!(f.live.untracked.contains(&30));
        f.apply(&event(KIND_CTTY, 6, 1, 31, "sh"));
        f.apply(&MetaEvent {
            ret: 1,
            ..event(KIND_EXEC, 7, 1, 32, "sh")
        });
        assert_eq!(f.live.untracked, std::collections::HashSet::from([30]));
        assert!(f.live.has(31));
        let host = f.host();
        assert!(matches!(&host[0].body, Some(Body::Ctty(_))), "{host:?}");
    }

    #[test]
    fn a_release_during_an_outage_ends_the_terminals_privacy_and_other_events_do_not() {
        let mut f = Fixture::new();
        f.store.set_private(40, true);
        f.store.set_private(41, true);
        f.fail_storage();
        f.apply(&event(KIND_EXEC, 5, 1, 40, "ls"));
        f.apply(&event(KIND_RELEASE, 5, 1, 41, "ls"));
        f.recover();
        let skipped = f.totals.skipped;
        f.apply(&event(KIND_EXEC, 6, 1, 40, "ls"));
        assert_eq!(f.totals.skipped, skipped + 1, "still private");
        let frames = f.totals.frames;
        f.apply(&event(KIND_EXEC, 7, 1, 41, "ls"));
        assert_eq!(
            (f.totals.frames, f.totals.skipped),
            (frames + 1, skipped + 1)
        );
    }

    #[test]
    fn a_release_records_the_terminals_owner_with_its_proxy() {
        let mut f = Fixture::new();
        // The proxy has no terminal of its own for the model to confuse with this one.
        f.live.meta(&MetaEvent {
            tty_index: -1,
            ..event(KIND_EXEC, 77, 1, 0, "ttx")
        });
        f.apply(&event(KIND_CTTY, 5, 77, 50, "sh"));
        f.write(&byte(50, 3, PTY_TYPE_SLAVE, 2, 5), b"$ ");
        f.apply(&MetaEvent {
            ts_ns: 3,
            ..event(KIND_RELEASE, 5, 77, 50, "sh")
        });
        let owners: Vec<_> = f
            .host()
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Owner(owner)) => Some((owner.uids, owner.proxy_pid)),
                _ => None,
            })
            .collect();
        assert_eq!(owners, [(vec![1000], 77)]);
    }

    #[test]
    fn releases_are_reported_to_the_drain_loop_once() {
        let live: SharedLive = Arc::default();
        lock(&live)
            .expect("lock")
            .meta(&event(KIND_RELEASE, 5, 1, 9, "sh"));
        let mut live = lock(&live).unwrap();
        assert_eq!(live.take_released(), [9]);
        assert!(live.take_released().is_empty());
    }

    #[test]
    fn a_discarded_ring_item_is_counted_and_reported_in_the_host_log() {
        let mut f = Fixture::new();
        store_discard(&mut f.store, 60, 5, &mut f.totals).expect("discard");
        assert_eq!(f.totals.skipped, 1);
        let lost: Vec<_> = f
            .host()
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Gap(gap)) => gap.lost_output_bytes,
                _ => None,
            })
            .collect();
        assert_eq!(lost, [5]);
    }
}
