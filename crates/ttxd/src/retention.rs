//! Retention (decisions 13, 27 and 30): raw segments over the size cap go,
//! oldest first across every terminal, by the daemon's own copy's mtime (a
//! spool names its segments as it likes). Protect the newest segment of
//! writable observed recordings, open managed recordings, and legacy
//! mirrors. The observed copy of a `ttx shell` that closed complete goes
//! before all else. Otherwise take only segments whose text the indexer has
//! logged, unless the store is past the hard limit, when the oldest go
//! anyway, marked unrendered. Each leaves `<segment id>.expired`, synced before the
//! segment and its index are removed; host segments are never taken.
//!
//! Each [`Kind`] may also have a cap of its own, a share of the raw cap, and a maximum age.
//! A segment past its kind's age goes, whatever the space, if it could go under a cap (its
//! text logged, never a newest the protections keep); age is a segment's, not its
//! recording's, so a long-lived terminal sheds its old segments as it goes on. A kind over
//! its cap gives up its own oldest logged segments; a store over the raw cap gives up pipes,
//! then ptys, then shells, and only it has the hard limit past which unlogged text goes too.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::retention_policy::{PACK_IDLE, filesystem_bytes};
use ttx_api::v1::StorageStatus;
use ttx_id::Id;
use ttx_log::tombstone;

use crate::losses::Cause;
use crate::owned;
use crate::reach::{Capped, Promise, What};
use crate::retention_policy::{Kind, Policy, kind_of, run_owner};

mod compress;
mod disk;
mod repack;
mod retire;
mod thin;
mod usage;

const EVERY: Duration = Duration::from_secs(60);

/// A raw segment, or a run's kept output, that could go.
#[derive(Debug)]
struct Candidate {
    seg: PathBuf,
    mtime: SystemTime,
    bytes: u64,
    rendered: bool,
    newest: bool,
    /// A `ttx shell` saved these bytes too, whole: the first to go.
    copy: bool,
    kind: Kind,
    /// A run's kept output (`.out`): counted with pipes, never against the raw cap.
    output: bool,
    /// All of a run's kept output that is in its pack: `seg` is the run's directory.
    packed: bool,
    /// Expired by an earlier cap in this pass.
    taken: bool,
}

/// What one eviction pass did, and what it left.
#[derive(Debug, Default)]
struct Pass {
    /// The store.
    data: PathBuf,

    /// The youngest that limits on size took, but copies of what is still held.
    capped: Capped,
    /// What the caps took, with whether its text was logged first.
    gone: Vec<(PathBuf, bool, Kind)>,
    /// How many segments a user's cap for runs took before their text was logged.
    runs_unread: usize,
    /// How many went for their age.
    aged: usize,
    /// How many went for the floor of free space (P102).
    floored: usize,
    /// Whether raw still held more than the floor allowed when the pass ended.
    floor_unmet: bool,
    /// Raw bytes held, by kind.
    held: [u64; 3],
    /// Kept output held, which pipes count and the raw cap does not.
    output: u64,
    /// The first pack that could not be written: what it holds did not expire.
    pack_failed: Option<String>,
    /// Directories of runs and observed recordings that are deleted and still there: the
    /// deleter's sweep takes a piece of them after the pass.
    deleted: Vec<PathBuf>,
    /// Whether any packed output row was expired during this pass.
    packed_expired: bool,

    /// Closed runs whose listings showed nothing left to expire (P94).
    spent: Vec<PathBuf>,

    /// The first recording that could not be listed or segment that could not be expired,
    /// and why: it was kept, and the pass went on (P95).
    failed: Option<String>,
}

/// The limits only a start sets.
pub struct AtStart {
    /// Seconds after it ended that kept output is kept; zero is no limit.
    pub output_max_age: u64,
    /// Seconds everything is meant to be kept (P144); zero promises nothing.
    pub promised_age: u64,
    /// Bytes one user's run records may hold; zero is no cap.
    pub runs_cap: u64,

    /// Bytes the store's filesystem keeps free (P102); zero is no floor.
    pub min_free: u64,

    /// Bytes of disk the host log may take (P113); zero is no cap.
    pub host_log_cap: u64,

    /// This boot's id, which names the one directory of the host log still written to.
    pub boot_id: String,

    /// Whether finished segments are sealed as zstd blocks (P86).
    pub compress: bool,
}

pub fn spawn(
    data: PathBuf,
    storage: Arc<Mutex<StorageStatus>>,
    mirror: Arc<Mutex<()>>,
    health: Arc<crate::health::Health>,
    open: Arc<Mutex<HashSet<Id>>>,
    stop: &'static AtomicBool,
    at_start: AtStart,
) -> std::io::Result<()> {
    let AtStart {
        output_max_age,
        promised_age,
        runs_cap,
        min_free,
        host_log_cap,
        boot_id,
        compress,
    } = at_start;
    let filesystem = filesystem_bytes(&data);
    if min_free != 0 && !floor_applies(min_free, filesystem) {
        let why = format!(
            "no floor of free space is kept (retention.min_free, {min_free} bytes): the \
             store's filesystem {}",
            filesystem.map_or_else(
                || "would not say what it holds".to_owned(),
                |(_, total)| format!("holds {total} bytes in all"),
            )
        );
        eprintln!("ttxd: {why}");
        health.emit("retention-free-floor", 1, &why);
    }
    finish(&data);
    compress::clear(&data)?;
    let mut compressor = compress
        .then(|| compress::Compressor::new(&data))
        .transpose()?;
    let mut thinner = thin::Thinner::new(&data, &boot_id, host_log_cap);
    measure_disk(data.clone(), Arc::clone(&storage), stop)?;
    std::thread::Builder::new()
        .name("ttxd-retention".into())
        .spawn(move || {
            // Every line of the ledgers at the first pass, then what is new.
            let mut removed = ttx_log::packs::Levelling::default();
            let mut packed = Packed::default();
            let mut packing = Packing::default();
            let mut repacker = compress.then(repack::Repacker::default);
            let mut retiring = retire::Retiring::default();
            let mut usage = usage::Sampler::default();
            let first = usage.sample();
            storage.lock().unwrap_or_else(std::sync::PoisonError::into_inner).service = first;

            // The first PTY filter otherwise pays for the whole host log.
            // Warm the shared cache off the capture path. Each caller still
            // checks for new evidence and retries any failed reads.
            let _ = crate::server::refresh_owners(&data, true);
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(EVERY);
                // Read before the lock, from what the last read left off: the host segments only
                // grow, and a stale read does no more than keep a copy, or a pty's count, a pass
                // longer.
                let owners = crate::server::refresh_owners(&data, true);
                // Compressed before the lock, which capture's mirror waits on too.
                let sealing = compressor
                    .as_mut()
                    .map(|compressor| compressor.prepare(&data, &open, &packed.quiet));
                let repacking = repacker
                    .as_mut()
                    .filter(|_| !crate::server::compact::requested())
                    .map_or(Ok(None), |repacker| {
                        repacker.prepare(
                            &data,
                            &packed,
                            SystemTime::now(),
                            min_free,
                            filesystem_bytes,
                        )
                    });
                let thinning = thinner.prepare(&data);

                // A mirror pass and an eviction wait for each other.
                let _pass = mirror
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let (Some(compressor), Some(sealing)) = (compressor.as_mut(), sealing) {
                    let sealed = compressor.commit(sealing, &data, &open);
                    if sealed.files > 0 {
                        eprintln!(
                            "ttxd: sealed {} files, {} bytes in {}",
                            sealed.files, sealed.before, sealed.after
                        );
                    }
                    if let Some(why) = compressor.failed.take() {
                        health.emit(
                            "retention-failed",
                            1,
                            &format!("a segment could not be sealed: {why}"),
                        );
                    }
                }
                let mut capped = Capped::default();
                let thinned = thinner.commit(thinning);
                if let Some(at) = thinned.youngest {
                    capped.took(What::HostLog, at, "retention.host_log_cap");
                }
                if thinned.segments > 0 {
                    health.emit("retention-host-log", 1, &thinned.said(host_log_cap));
                }
                if let Some(over) = thinner.over {
                    health.emit(
                        "retention-host-log-protected",
                        1,
                        &format!(
                            "the host log takes {over} bytes, over its cap of {host_log_cap}: what is left in it is still written to, could not be read or is needed to say whose recordings are whose"
                        ),
                    );
                }
                if let Some(why) = thinner.failed.take() {
                    health.emit(
                        "retention-failed",
                        1,
                        &format!("the host log could not be cut back to its cap: {why}"),
                    );
                }

                // Before the packing below, which may write to the pack that was rewritten.
                let placed = place(&data, repacking).err();
                let now = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos());
                // What was removed leaves the packs too: at once where the deleter did it,
                // here where only the ledger was written, or a crash came between the two.
                if let Err(e) = removed.pass(&data) {
                    health.emit(
                        "retention-failed",
                        1,
                        &format!("removed output could not be taken from its pack: {e}"),
                    );
                }
                // A pack that cannot be read or written: what it holds is not counted or does
                // not expire, the rest goes on, and the first is said once a pass.
                let mut pack_failed = packing.pack_ended(&data, PACK_WITHIN, &mut removed, &packed).1;
                if let Some(why) = placed {
                    pack_failed.get_or_insert(why);
                }
                // Measured each pass and never summed from what went: a filesystem that
                // compresses frees less than a segment's length, and the next pass asks again.
                let short = short_of(min_free, filesystem_bytes(&data));
                let (policy, output_cap) = {
                    let status = storage
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    (
                        Policy {
                            runs_cap,
                            short,
                            ..Policy::of(&status)
                        },
                        status.output_cap_bytes,
                    )
                };
                if let Err(e) = packed.refresh(&data) {
                    pack_failed.get_or_insert(format!("count: {e}"));
                }
                let mut raw_held = None;
                let mut spent = Vec::new();
                let packed_expired;
                match owners.map(|owners| evict(
                    &data,
                    &policy,
                    now,
                    &open,
                    Some(&health),
                    Some(owners.as_ref()),
                    &mut packed,
                )) {
                    Ok(pass) => {
                        notify(&health, &policy, &pass);
                        if policy.short != 0 {
                            health.emit(
                                "retention-free-floor",
                                1,
                                &floor_notice(
                                    min_free,
                                    policy.short,
                                    pass.floored,
                                    pass.floor_unmet,
                                ),
                            );
                        }
                        if let Some(failed) = &pass.failed {
                            health.emit(
                                "retention-failed",
                                1,
                                &format!(
                                    "retention kept what it could not list or expire, the first: {failed}"
                                ),
                            );
                        }
                        capped.join(pass.capped);
                        pack_failed = pack_failed.or(pass.pack_failed);
                        raw_held = Some(pass.held);
                        packed_expired = pass.packed_expired;
                        spent = pass.spent;
                        // Under the lock deletions take, and never on the capture thread.
                        if let Err(e) = crate::delete::sweep(
                            &pass.deleted,
                            crate::delete::SWEEP_MOST,
                            crate::delete::SWEEP_WITHIN,
                        ) {
                            health.emit(
                                "retention-failed",
                                1,
                                &format!("removing deleted recordings' directories failed: {e}"),
                            );
                        }
                    }
                    Err(e) => {
                        // No pass ran, so no packed output expired: whose recording is whose
                        // is not known.
                        packed_expired = false;
                        health.emit("retention-failed", 1, &format!("retention failed: {e}"));
                    }
                }
                let text_bytes = match evict_text(&data, policy.text_cap, now, &open, &mut capped) {
                    Ok((_, held)) => {
                        if held > policy.text_cap {
                            health.emit("retention-text-protected",1,&format!("{held} text bytes remain over a {} byte limit. Logs still writable or without proof of closure are protected",policy.text_cap));
                        }
                        Some(held)
                    }
                    Err(e) => {
                        health.emit(
                            "retention-failed",
                            1,
                            &format!("text retention failed: {e}"),
                        );
                        None
                    }
                };
                // A run with nothing left to expire goes whole, leaving its line (P94): after
                // the text that goes with a record, so a later pass finds that text gone.
                let retired = retiring.pass(
                    &data,
                    &spent,
                    &packed,
                    &open,
                    now as u64,
                );
                for pack in &retired.packs {
                    packed.packs.remove(pack);
                }
                if let Some(e) = retired.failed {
                    health.emit(
                        "retention-failed",
                        1,
                        &format!("removing what expired runs left failed: {e}"),
                    );
                }

                // Only rescan packs when eviction actually expired packed output (mirror
                // lock was held continuously since the first refresh).
                if packed_expired
                    && let Err(e) = packed.refresh(&data)
                {
                    pack_failed.get_or_insert(format!("count: {e}"));
                }
                // A cap of zero: no output is kept, and none is taken by it; an age still
                // takes what was kept before.
                let output_bytes = (output_cap > 0 || output_max_age > 0)
                    .then(|| match expire_kept_output(
                        &data,
                        output_cap,
                        output_max_age,
                        now,
                        &packed,
                        &mut pack_failed,
                        &mut capped,
                    ) {
                        Ok((aged, _, held)) => {
                            if aged != 0 {
                                health.emit(
                                    "retention-output-age",
                                    aged as u64,
                                    &format!(
                                        "{aged} commands' or runs' kept output expired past the output age"
                                    ),
                                );
                            }
                            Some(held)
                        }
                        Err(e) => {
                            health.emit(
                                "retention-failed",
                                1,
                                &format!("output retention failed: {e}"),
                            );
                            None
                        }
                    })
                    .flatten();

                // A cap is a safety limit: told of only where it took what is promised.
                let promise = Promise::new(promised_age, &policy, output_max_age);
                if let Some(said) = health.losses.capped(&capped, promise) {
                    // Nothing works it out again if the daemon is killed before the next save.
                    health.losses.keep();
                    health.emit("retention-reach", 1, &said);
                }

                // What a pack that cannot be counted holds goes with the pack, at the age
                // its output would have gone at (P104). Said in the journal too: a notice
                // of this kind within the minute is only counted.
                let (gone, failed) = packed.remove_aged(&data, output_max_age, SystemTime::now());
                for why in gone {
                    let said = format!(
                        "a pack of kept output that could not be counted was removed past the output age of {output_max_age} seconds: {why}"
                    );
                    eprintln!("ttxd: {said}");
                    health.emit("retention-pack", 1, &said);
                }
                if let Some(failed) = failed {
                    pack_failed.get_or_insert(failed);
                }

                // One attempt per minute, after both counts and all expiry.
                // Where packs are compressed the repacker has those with nothing live too.
                if repacker.is_none()
                    && let Err(e) = packed.compact_one(&data, SystemTime::now(), filesystem_bytes)
                {
                    pack_failed.get_or_insert(format!("compact expired output: {e}"));
                }
                drop(_pass);
                if let Some(failed) = pack_failed {
                    health.emit(
                        "retention-pack",
                        1,
                        &format!("a pack of kept output could not be written, counted or expired: {failed}"),
                    );
                }
                let filesystem = filesystem_bytes(&data);
                let service = usage.sample();
                let mut status = storage
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                status.service = service;
                status.raw_bytes = raw_held.map(|held| held.iter().sum());
                // Shares of `raw_bytes`: the pipes cap counts `output_bytes` beside its share.
                [status.pipes_bytes, status.ptys_bytes, status.shells_bytes] =
                    Kind::ALL.map(|kind| Some(raw_held?[kind as usize]));
                status.text_bytes = text_bytes;
                status.output_bytes = output_bytes;
                status.filesystem_available_bytes = filesystem.map(|(available, _)| available);
                status.filesystem_total_bytes = filesystem.map(|(_, total)| total);
                status.sampled_unix_ns = crate::health::unix_ns();
            }
        })?;
    Ok(())
}

/// Keep the store's size on disk in `storage` (P112), on a thread of its own: a cold walk of
/// a large store on a slow disk takes minutes, which no expiry should wait for.
fn measure_disk(
    data: PathBuf,
    storage: Arc<Mutex<StorageStatus>>,
    stop: &'static AtomicBool,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("ttxd-disk".into())
        .spawn(move || {
            let mut disk = disk::Sampler::default();
            while !stop.load(Ordering::SeqCst) {
                for part in disk::Part::ALL {
                    // Said as each is known: the next may be a walk of minutes.
                    if disk.measure(&data, part) {
                        storage
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .disk = Some(disk.usage());
                    }
                }
                std::thread::sleep(EVERY);
            }
        })?;
    Ok(())
}

/// Put a prepared pack in its place and say so in the journal, with how long that held
/// the lock. What went wrong in preparing or placing it.
fn place(data: &Path, repacking: std::io::Result<Option<repack::Repacking>>) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("compact: {e}");
    let Some(repacking) = repacking.map_err(failed)? else {
        return Ok(());
    };
    let started = Instant::now();
    if let Some(done) = repack::Repacker::commit(data, repacking).map_err(failed)? {
        eprintln!(
            "ttxd: compacted {}, {} bytes in {}, placed in {} ms",
            done.path.display(),
            done.before,
            done.after,
            started.elapsed().as_millis()
        );
    }
    Ok(())
}

/// The most time one pass spends expiring for the floor: it holds the lock a mirror pass
/// waits on, and a floor's worth of small segments is many markers to sync. What is left
/// is asked for again at the next pass.
const FLOOR_WITHIN: Duration = Duration::from_secs(1);

/// Whether the floor `min_free` can be kept on a filesystem that answered `(available,
/// total)` bytes (P102). Not on one that would not answer, that answers no size at all (a
/// ramfs, a FUSE mount without statfs), or that is no larger than the floor: there it would
/// take every logged recording for nothing.
fn floor_applies(min_free: u64, filesystem: Option<(u64, u64)>) -> bool {
    min_free != 0 && filesystem.is_some_and(|(_, total)| total > min_free)
}

/// Bytes the filesystem is short of the floor `min_free`, where one applies
/// ([`floor_applies`]): nothing goes on a guess.
fn short_of(min_free: u64, filesystem: Option<(u64, u64)>) -> u64 {
    match filesystem {
        Some((available, _)) if floor_applies(min_free, filesystem) => {
            min_free.saturating_sub(available)
        }
        _ => 0,
    }
}

/// What a pass says while the store's filesystem is `short` of its floor (P102): how many
/// segments went for it, and whether raw gave up as much as was short (`unmet` if not).
fn floor_notice(min_free: u64, short: u64, floored: usize, unmet: bool) -> String {
    let went = match floored {
        0 if unmet => "no recorded segment whose text is logged was left to expire".to_owned(),
        0 => "what the other limits took this pass made up for it".to_owned(),
        n => format!("{n} recorded segments expired, their text kept"),
    };
    let more = if unmet && floored != 0 {
        ", and that was not enough this pass"
    } else {
        ""
    };
    format!(
        "the store's filesystem is {short} bytes short of the {min_free} bytes it is to keep \
         free (retention.min_free): {went}{more}"
    )
}

/// How many segments a pass took before their text was logged, and by which limits.
fn unindexed_notice(pass: &Pass) -> Option<(u64, String)> {
    let unrendered: Vec<String> = Kind::ALL
        .into_iter()
        .filter_map(|kind| {
            let n = pass
                .gone
                .iter()
                .filter(|(_, rendered, k)| !rendered && *k == kind)
                .count();
            (n > 0).then(|| format!("{n} {}", kind.name()))
        })
        .collect();
    let hard = pass
        .gone
        .iter()
        .filter(|(_, rendered, _)| !rendered)
        .count();
    let mut limits = Vec::new();
    if hard > 0 {
        limits.push(format!(
            "{hard} raw segments ({}) past the hard limit",
            unrendered.join(", ")
        ));
    }
    if pass.runs_unread > 0 {
        limits.push(format!(
            "{} raw segments of runs past a user's cap for runs (retention.runs_cap)",
            pass.runs_unread
        ));
    }
    (!limits.is_empty()).then(|| {
        let went = limits.join(" and ");
        (
            (hard + pass.runs_unread) as u64,
            format!("{went} went before their text was indexed (is the indexer running?)"),
        )
    })
}

/// Tell what a pass could not do, or did unlogged, naming the kind.
fn notify(health: &crate::health::Health, policy: &Policy, pass: &Pass) {
    if let Some((n, why)) = unindexed_notice(pass) {
        health.emit("retention-unindexed", n, &why);
        health.losses.add(Cause::Unindexed, n, 0);
    }
    if pass.aged > 0 {
        health.emit(
            "retention-age",
            pass.aged as u64,
            &format!(
                "{} segments expired past their kind's maximum age",
                pass.aged
            ),
        );
    }
    let hard = |cap: u64| cap.saturating_add(cap / 4);
    let mut over: Vec<String> = Kind::ALL
        .into_iter()
        .filter(|&kind| {
            let cap = policy.kind_caps[kind as usize];
            cap != 0 && pass.kind_held(kind) > hard(cap)
        })
        .map(|kind| {
            format!(
                "{} {} bytes held of a {} byte cap, the rest waiting for the indexer",
                kind.name(),
                pass.kind_held(kind),
                policy.kind_caps[kind as usize]
            )
        })
        .collect();
    if pass.raw() > hard(policy.raw_cap) {
        let [pipes, ptys, shells] = pass.held;
        over.insert(
            0,
            format!(
                "raw {} bytes held (pipes {pipes}, ptys {ptys}, shells {shells})",
                pass.raw()
            ),
        );
    }
    if !over.is_empty() {
        health.emit(
            "retention-over-limit",
            1,
            &format!(
                "retention remains over the hard limit with no more eligible segments: {}",
                over.join("; ")
            ),
        );
    }
}

/// Whether the newest segment could still grow. A managed recording closes
/// under the mirror lock and a legacy mirror may still be resumed.
fn protect_newest(dir: &Path, terminals: &Path, open: &Mutex<HashSet<Id>>) -> bool {
    // A run is written to until the daemon seals it.
    if run_owner(dir).is_some() {
        return !dir.join(crate::runs::CLOSED).is_file();
    }
    if dir.parent() != Some(terminals) {
        return !dir.join(tombstone::PRIVATE_CLOSED).is_file();
    }
    dir.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.parse().ok())
        .is_none_or(|id| open.lock().map_or(true, |ids| ids.contains(&id)))
}

/// Segments grouped by log under `<data>/text/`, written by the
/// sandboxed indexer: walked without following a link.
fn text_segments(data: &Path) -> impl Iterator<Item = Vec<PathBuf>> {
    let mut todo = vec![(data.join("text"), 0)];
    std::iter::from_fn(move || {
        loop {
            let (dir, depth) = todo.pop()?;
            if depth > 3 {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            let mut segments = Vec::new();
            for e in entries.flatten() {
                let Ok(t) = e.file_type() else { continue };
                if t.is_dir() {
                    todo.push((e.path(), depth + 1));
                } else if t.is_file() && e.path().extension().is_some_and(|x| x == "seg") {
                    segments.push(e.path());
                }
            }
            if !segments.is_empty() {
                return Some(segments);
            }
        }
    })
}

/// The most runs whose text goes with their record in one pass. A backlog, as of runs that
/// expired before the rule did, is spread over passes, so the indexer drops their rows a few
/// hundred runs a minute rather than in one sweep. A storm's runs expire a few a minute.
const RECORDS_A_PASS: usize = 256;

/// Whether the text log at `log` is a run's whose record has expired (P91): the run is
/// closed, unlinked and not deleted, and its raw segments have all gone, leaving expiry
/// markers. Its derived text then goes with it, whatever the text cap. The listing is
/// read first, as most runs a pass meets still hold raw. Anything unreadable keeps the text.
fn run_record_expired(data: &Path, log: &Path, open: &Mutex<HashSet<Id>>) -> bool {
    let Ok(rel) = log.strip_prefix(data.join("text")) else {
        return false;
    };
    let raw = data.join(rel);
    if run_owner(&raw).is_none() {
        return false;
    }
    let Ok(entries) = fs::read_dir(&raw) else {
        return false;
    };
    let mut marked = false;
    for entry in entries {
        let Ok(path) = entry.map(|e| e.path()) else {
            return false;
        };
        match path.extension() {
            Some(ext) if ext == "seg" => return false,
            // A segment's marker, not an output file's (`<cid>-<slot>.expired`).
            Some(ext) if ext == "expired" => marked |= ttx_log::segment_id(&path).is_some(),
            _ => {}
        }
    }
    marked
        && tombstone::no_links(data, &raw)
        && !tombstone::is_tombstoned(&raw)
        && !protect_newest(&raw, &data.join("terminals"), open)
}

/// The derived text past its cap (decision 13: kept much longer than raw,
/// not for ever): its oldest segments go, by mtime across every log. A run's
/// goes with its record instead, whatever the cap (P91). A final
/// segment needs closure and a read lease. Each leaves
/// `.expired`. One that cannot go is kept and the next oldest asked. Returns the count
/// evicted for the cap and the bytes still held, or the first failure, once the rest is done.
fn evict_text(
    data: &Path,
    cap: u64,
    now_ns: u128,
    open: &Mutex<HashSet<Id>>,
    capped: &mut Capped,
) -> std::io::Result<(usize, u64)> {
    let mut held = 0u64;
    let mut candidates = Vec::new();
    let mut records = RECORDS_A_PASS;
    let mut failed = None;
    for paths in text_segments(data) {
        let mut segs: Vec<_> = paths
            .into_iter()
            .filter_map(|p| {
                let m = fs::symlink_metadata(&p).ok()?;
                m.is_file().then_some((p, m))
            })
            .collect();
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        let newest = segs.len().saturating_sub(1);
        let with_record = records > 0
            && segs
                .first()
                .and_then(|(seg, _)| seg.parent())
                .is_some_and(|log| run_record_expired(data, log, open));
        records -= usize::from(with_record);
        for (i, (seg, m)) in segs.into_iter().enumerate() {
            // Not counted as the cap's: what took the record told of it (`Pass::limited`).
            // One that fails is kept, and the pass goes on without it.
            let gone = with_record
                && expire_unfollowed(
                    &seg,
                    i == newest,
                    &format!("retention at {now_ns}: its run's record expired\n"),
                )
                .unwrap_or_else(|e| {
                    first_failure(&mut failed, &seg, &e);
                    gone(&seg)
                });
            if gone {
                continue;
            }
            let bytes =
                m.len() + fs::symlink_metadata(seg.with_extension("idx")).map_or(0, |m| m.len());
            held += bytes;
            candidates.push((
                m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                bytes,
                seg,
                i == newest,
            ));
        }
    }
    if held <= cap {
        return failed.map_or(Ok((0, held)), Err);
    }
    candidates.sort_by_key(|c| c.0);
    let mut n = 0;
    for (at, bytes, seg, last) in candidates {
        if held <= cap {
            break;
        }
        if last {
            let Some(rel) = seg
                .parent()
                .and_then(|dir| dir.strip_prefix(data.join("text")).ok())
            else {
                continue;
            };
            let raw = data.join(rel);
            if !tombstone::no_links(data, &raw)
                || !raw.is_dir()
                || tombstone::is_tombstoned(&raw)
                || protect_newest(&raw, &data.join("terminals"), open)
            {
                continue;
            }
            // Raw that cannot be listed may still hold a segment: its last text stays.
            let listed = fs::read_dir(&raw).and_then(|mut entries| {
                entries.try_fold(false, |any, entry| {
                    Ok(any || entry?.path().extension().is_some_and(|ext| ext == "seg"))
                })
            });
            match listed {
                Ok(false) => {}
                Ok(true) => continue,
                Err(e) => {
                    first_failure(&mut failed, &raw, &e);
                    continue;
                }
            }
        }
        // One that fails is kept, and the next oldest is asked.
        let went = expire_unfollowed(
            &seg,
            last,
            &format!("retention at {now_ns}: over the text cap of {cap} bytes\n"),
        )
        .unwrap_or_else(|e| {
            first_failure(&mut failed, &seg, &e);
            gone(&seg)
        });
        if !went {
            continue;
        }
        held = held.saturating_sub(bytes);
        capped.took(What::Text, at, "retention.text_cap");
        n += 1;
    }
    failed.map_or(Ok((n, held)), Err)
}

/// Whether nothing holds `file` open for writing, by a read lease held until it closes.
/// A lease refused for any reason but a writer is an error that names the lease: the
/// store's filesystem may have none (P99).
fn no_writer(file: &fs::File) -> std::io::Result<bool> {
    ttx_log::read_lease(file).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("no read lease to be had, which a log's last text needs to expire: {e}"),
        )
    })
}

/// [`expire`] in a directory the indexer can write: the directory opened
/// without following a link, and the marker made and the segment removed
/// relative to it, so a link swapped in cannot lead root elsewhere.
fn expire_unfollowed(seg: &Path, last: bool, why: &str) -> std::io::Result<bool> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let (Some(dir), Some(stem)) = (seg.parent(), seg.file_stem()) else {
        return Ok(false);
    };
    let c = |p: &[u8]| CString::new(p).map_err(std::io::Error::other);
    let dir_fd = tombstone::open_unfollowed(dir)?;
    let name = |ext: &str| {
        let mut n = stem.as_bytes().to_vec();
        n.push(b'.');
        n.extend_from_slice(ext.as_bytes());
        c(&n)
    };
    // A closed log can still have a writer while the last index pass settles.
    // Keep the lease until both names are unlinked. A filesystem with no leases is a
    // failure the pass tells of (P99), not a segment quietly kept for ever.
    let _guard = if last {
        use rustix::fs::{Mode, OFlags, openat};
        let fd = openat(
            &dir_fd,
            name("seg")?,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let file = fs::File::from(fd);
        if !file.metadata()?.is_file() || !no_writer(&file)? {
            return Ok(false);
        }
        Some(file)
    } else {
        None
    };
    let marker = name("expired")?;
    // SAFETY: openat on our directory descriptor with a plain name.
    let mfd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            marker.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if mfd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a fresh descriptor.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(mfd) });
    let marked = reason(&mut f, why)
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::File::from(dir_fd.try_clone()?).sync_all());
    if let Err(e) = marked {
        // No marker stays beside a segment that does, as in [`expire`].
        // SAFETY: unlinkat on our directory descriptor; never a directory.
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), marker.as_ptr(), 0) };
        return Err(e);
    }
    for ext in ["seg", "idx"] {
        let n = name(ext)?;
        // SAFETY: unlinkat on our directory descriptor; never a directory.
        if unsafe { libc::unlinkat(dir_fd.as_raw_fd(), n.as_ptr(), 0) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    std::fs::File::from(dir_fd).sync_all()?;
    Ok(true)
}

/// What a run segment is charged against its user's cap for runs besides its bytes: a run of a few hundred
/// bytes still costs a directory, a segment block, an index block and a marker on the disk.
const RUN_FLOOR: u64 = 16 << 10;

/// Expire kept output by two checks, each on its own: what ended more than `max_age` seconds
/// ago (zero: no age), then the oldest of each user past `cap` (decision 33). A destination's
/// file gives way to an `.expired` marker saying when and why, and what a run has in its pack
/// goes together, its rows left to say so (P74). Only a finished one goes: one still
/// being written has its daemon's descriptor, and is at most its share of the cap. Returns
/// how many went by age and how many by the cap (a run's packed output as one), and the
/// bytes still held.
fn expire_kept_output(
    data: &Path,
    cap: u64,
    max_age: u64,
    now_ns: u128,
    packed: &Packed,
    pack_failed: &mut Option<String>,
    capped: &mut Capped,
) -> std::io::Result<(usize, usize, u64)> {
    use std::io::ErrorKind;
    let mut aged = 0;
    let mut gone = 0;
    let mut held = 0;
    let now =
        SystemTime::UNIX_EPOCH + Duration::from_nanos(u64::try_from(now_ns).unwrap_or(u64::MAX));
    let oldest = (max_age > 0)
        .then(|| now.checked_sub(Duration::from_secs(max_age)))
        .flatten();
    // `runs/` is made by the first command kept: a store without one holds no output.
    let users = match fs::read_dir(data.join("runs")) {
        Ok(users) => users,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0, 0)),
        Err(e) => return Err(e),
    };
    // Group packed runs by user directory once: O(|packed.runs|) instead of O(U * |packed.runs|).
    let mut by_user: HashMap<&Path, Vec<OutputCandidate<'_>>> = HashMap::new();
    for (run, &(bytes, ended_ns)) in &packed.runs {
        if let Some(parent) = run.parent() {
            let ended = SystemTime::UNIX_EPOCH + Duration::from_nanos(ended_ns);
            by_user
                .entry(parent)
                .or_default()
                .push((Cow::Borrowed(run), bytes, ended));
        }
    }
    let mut failure = None;
    for user in users {
        let user = user?;
        if !user.file_type()?.is_dir()
            || !user
                .file_name()
                .to_str()
                .is_some_and(|name| name.parse::<u32>().is_ok())
        {
            continue;
        }
        // A run's directory, for what it has in its pack; else a file.
        let user = user.path();
        let mut files = by_user.remove(user.as_path()).unwrap_or_default();
        if let Err(e) = include_loose_output(&user, &mut files, packed, pack_failed) {
            if e.kind() != ErrorKind::NotFound {
                failure.get_or_insert(e);
            }
            continue;
        }
        let mut total: u64 = files.iter().map(|(_, len, _)| len).sum();

        // The cap includes every byte, but an under-budget user only needs
        // the aged subset in expiry order. Successful expiry only lowers total.
        if cap == 0 || total <= cap {
            files.retain(|(_, _, mtime)| oldest.is_some_and(|limit| *mtime < limit));
        }
        files.sort_by_key(|(_, _, mtime)| *mtime);
        for (path, len, mtime) in files {
            // Oldest first: past the first that is neither too old nor over the cap, none is.
            let old = oldest.is_some_and(|oldest| mtime < oldest);
            // A cap of zero is no cap here: the caller keeps no output then, and only the age asks.
            if !old && (cap == 0 || total <= cap) {
                break;
            }
            if packed.runs.contains_key(path.as_ref()) {
                if !expire_packed(&path, pack_failed) {
                    continue;
                }
            } else if output_ready(&path, len, mtime, Some(&mut total)) {
                let why = if old {
                    format!("retention at {now_ns}: past the output age of {max_age} seconds\n")
                } else {
                    format!(
                        "retention at {now_ns}: over its user's cap for output of {cap} bytes\n"
                    )
                };
                // One that fails is kept and still counted, and the next oldest is asked.
                if let Err(e) = expire_output(&path, &why) {
                    first_failure(&mut failure, &path, &e);
                    continue;
                }
            } else {
                continue;
            }
            total -= len;
            if old {
                aged += 1;
            } else {
                capped.took(What::Output, mtime, "retention.output_cap");
                gone += 1;
            }
        }
        held += total;
    }
    failure.map_or(Ok((aged, gone, held)), Err)
}

/// A run directory borrowed from the pack count or a newly found loose file,
/// its charge, and when the output last changed.
type OutputCandidate<'a> = (Cow<'a, Path>, u64, SystemTime);

/// Reconcile this user's packed candidates with the loose files and
/// markers visible now. On a listing failure skip this user only.
fn include_loose_output(
    user: &Path,
    files: &mut Vec<OutputCandidate<'_>>,
    packed: &Packed,
    pack_failed: &mut Option<String>,
) -> std::io::Result<()> {
    use std::io::ErrorKind;
    use ttx_log::piped;
    let mut mixed = HashMap::new();
    let mut counts = ttx_log::packs::LiveCounts::default();
    let mut loose = HashSet::new();

    // A vanished directory is expected. An incomplete listing could
    // charge a masked row and evict an unrelated run under the cap.
    for entry in fs::read_dir(user)? {
        let entry = entry?;
        let run = entry.path();
        if !entry.file_type()?.is_dir() {
            if packed.runs.contains_key(&run) {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("packed run {} is not a directory", run.display()),
                ));
            }
            continue;
        }
        if packed.quiet.unchanged(&run).is_some() {
            continue;
        }
        let entries = match fs::read_dir(&run) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        loose.clear();
        let has_rows = packed.runs.contains_key(&run);
        for e in entries {
            let e = e?;
            let path = e.path();
            if has_rows && let Some(dest) = ttx_log::packs::loose_destination(&path) {
                loose.insert(dest);
            }
            if path.extension().is_none_or(|ext| ext != piped::EXT) {
                continue;
            }
            let meta = match e.metadata() {
                Ok(meta) => meta,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if meta.is_file() {
                files.push((Cow::Owned(path), meta.len(), meta.modified()?));
            }
        }
        if !loose.is_empty() {
            let kept = visible_packed(&mut counts, &run, &loose, pack_failed);
            mixed.insert(run, kept);
        }
    }
    if !mixed.is_empty() {
        files.retain_mut(|(run, bytes, ended)| {
            let Some(kept) = mixed.get(run.as_ref()) else {
                return true;
            };
            let Some((len, ns)) = *kept else {
                return false;
            };
            *bytes = len;
            *ended = SystemTime::UNIX_EPOCH + Duration::from_nanos(ns);
            true
        });
    }
    Ok(())
}

/// A writer can finish or replace an output during sorting. Defer stale
/// candidates and credit any shrink before the same cap takes a newer file.
/// Age-only checks leave the accounting for the cap pass.
fn output_ready(path: &Path, bytes: u64, mtime: SystemTime, cap_total: Option<&mut u64>) -> bool {
    let done = crate::retention_policy::output_done(path);
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if meta.len() < bytes
        && let Some(held) = cap_total
    {
        *held = held.saturating_sub(bytes - meta.len());
    }
    done && meta.len() == bytes && meta.modified().ok() == Some(mtime)
}

/// How long one pass may spend moving ended output into packs, deletions waiting on it.
const PACK_WITHIN: Duration = Duration::from_secs(3);

fn run_users(data: &Path) -> impl Iterator<Item = PathBuf> {
    // Under `runs/` only a user's directory, by its number, holds runs.
    subdirs(&data.join("runs")).into_iter().filter(|user| {
        user.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.parse::<u32>().is_ok())
    })
}

/// A round keeps only the remaining users and one user's runs. A growing first
/// user's backlog cannot keep the others waiting forever. No open handles or
/// decisions about what may be packed survive the lock.
#[derive(Default)]
struct Packing {
    users: std::vec::IntoIter<PathBuf>,
    runs: std::vec::IntoIter<PathBuf>,
}

impl Packing {
    fn visit(
        &mut self,
        data: &Path,
        mut ready: impl FnMut() -> bool,
        mut visit: impl FnMut(&Path),
    ) {
        if self.users.len() == 0 && self.runs.len() == 0 {
            let mut users: Vec<_> = run_users(data).collect();
            users.sort_unstable();
            self.users = users.into_iter();
        }

        // Check again after listing a large directory. A run we had no
        // time even to start stays at the front for the next pass.
        while ready() {
            if let Some(run) = self.runs.next() {
                visit(&run);
            } else if let Some(user) = self.users.next() {
                // A run's id begins with its time.
                let mut runs = subdirs(&user);
                runs.sort_unstable();
                self.runs = runs.into_iter();
            } else {
                break;
            }
        }
    }

    /// Move ended output into packs (P72). Revisit partial runs and failures
    /// next round, giving later runs their turn even when one exhausts the budget.
    /// Nothing goes into a pack that is set aside (P103): there it would be neither
    /// counted nor expired, and loose it is both.
    fn pack_ended(
        &mut self,
        data: &Path,
        within: Duration,
        owed: &mut ttx_log::packs::Levelling,
        packed: &Packed,
    ) -> (usize, Option<String>) {
        let until = std::time::Instant::now() + within;
        let mut packer = ttx_log::packs::Packer::new(until, owed);
        self.visit(
            data,
            || std::time::Instant::now() < until,
            |run| {
                if packed.quiet.unchanged(run).is_none() && !packed.is_aside(run) {
                    packer.add(run);
                }
            },
        );
        packer.finish()
    }
}

/// A packer's commit can survive without its unlink. Recompute both
/// bytes and age for mixed runs only. A loose name can disappear without
/// touching the pack, so never cache this filtered count.
fn visible_packed(
    counts: &mut ttx_log::packs::LiveCounts,
    run: &Path,
    loose: &HashSet<(u64, u8)>,
    failed: &mut Option<String>,
) -> Option<(u64, u64)> {
    match counts.excluding(run, loose) {
        Ok(count) => count,
        Err(e) => {
            failed.get_or_insert_with(|| format!("count {}: {e}", run.display()));
            None
        }
    }
}

/// Expire what a run has in its pack, and stamp its directory: the indexer holds a run it
/// found settled to its directory's stamp, and this changes what the run lists. Whether it
/// went: a pack that cannot be written stops nothing else going, is said in `failed`, and
/// is asked again at the next pass.
fn expire_packed(run: &Path, failed: &mut Option<String>) -> bool {
    if let Err(e) = ttx_log::packs::expire(run) {
        failed.get_or_insert(format!("{}: {e}", run.display()));
        return false;
    }
    match crate::server::recheck_one(run) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            failed.get_or_insert(format!("stamp {}: {e}", run.display()));
        }
        _ => {}
    }
    true
}

/// A pack is believed as it was last counted once its stamp has been still this long: a
/// write in the same tick of the clock as the count would otherwise never be seen.
const STILL: Duration = Duration::from_secs(2);

/// A pack as it was counted.
struct Counted {
    /// The pack's stamp then, and when that was.
    stamp: FileStamp,
    read: SystemTime,
    /// Each run's directory, the bytes of its records, and when the last of them ended.
    runs: Vec<(PathBuf, u64, u64)>,

    /// Check density at most once per unchanged pack, deferring on contention.
    compact_after: Option<SystemTime>,
}

/// A replaced pack can have the old modification time and SQLite file
/// size, but a different set of runs. Directory listings need the same
/// protection against a rename over an old path.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: SystemTime,
    changed: (i64, i64),
}

impl FileStamp {
    fn from_meta(m: &fs::Metadata) -> std::io::Result<Self> {
        Ok(Self {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            modified: m.modified()?,
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }
}

/// Take the stamp before enumeration and leave recent directories uncached so
/// two changes in one filesystem clock tick cannot conceal a new file.
fn run_stamp(dir: &Path) -> Option<FileStamp> {
    let m = fs::symlink_metadata(dir).ok()?;
    let stamp = FileStamp::from_meta(&m).ok()?;
    (m.is_dir() && stamp.modified.elapsed().ok()? > STILL).then_some(stamp)
}

/// Only closed runs with at most one raw segment or raw expiry marker and
/// no loose output or output markers. Never cache counts or eviction decisions.
#[derive(Default)]
struct QuietRuns(HashMap<PathBuf, QuietRun>);

struct QuietRun {
    stamp: FileStamp,
    name: Option<PathBuf>,
    visited: bool,
}

impl QuietRuns {
    const LIMIT: usize = 65_536;

    /// Keep one bounded table across passes: a run the walk did not reach is dropped,
    /// and listed again when it next does. Every use still checks the directory stamp.
    fn finish(&mut self) {
        self.0.retain(|_, run| std::mem::take(&mut run.visited));
        if self.0.capacity() > 4 * self.0.len() {
            self.0.shrink_to_fit();
        }
    }

    /// Compression needs the segment only. An expired tail still matters
    /// to retention, which gets its name through `files`.
    fn unchanged(&self, dir: &Path) -> Option<&[PathBuf]> {
        let run = self.0.get(dir)?;
        if Some(run.stamp) != run_stamp(dir) {
            return None;
        }
        Some(match &run.name {
            Some(p) if p.extension().is_some_and(|e| e == "seg") => std::slice::from_ref(p),
            _ => &[],
        })
    }

    fn files(&mut self, dir: &Path, kind: Kind) -> std::io::Result<(Vec<PathBuf>, bool)> {
        // A full cache can still reuse its resident names.
        let stamp = (kind == Kind::Pipes
            && (self.0.len() < Self::LIMIT || self.0.contains_key(dir)))
        .then(|| run_stamp(dir))
        .flatten();
        if let Some(stamp) = stamp
            && let Some(run) = self.0.get_mut(dir)
            && run.stamp == stamp
        {
            run.visited = true;
            return Ok((run.name.iter().cloned().collect(), true));
        }

        // A run sealed during the walk may have added a final segment we missed.
        let closed = kind == Kind::Pipes && dir.join(crate::runs::CLOSED).is_file();
        let names = fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        if let Some(stamp) = stamp
            && closed
            && !names.iter().any(|p| {
                p.extension().is_some_and(|e| {
                    e == ttx_log::piped::EXT || (e == "expired" && ttx_log::segment_id(p).is_none())
                })
            })
        {
            let mut raw = names
                .iter()
                .filter(|p| p.extension().is_some_and(|e| e == "seg" || e == "expired"));
            let first = raw.next();
            if raw.next().is_none() {
                self.0.insert(
                    dir.to_owned(),
                    QuietRun {
                        stamp,
                        name: first.cloned(),
                        visited: true,
                    },
                );
            }
        }
        Ok((names, closed))
    }
}

/// How long a pack that could not be counted is left unread while it stands as it stood.
const ASIDE: Duration = Duration::from_secs(50 * 60);

/// A pack that could not be counted, set aside (P103).
struct Aside {
    /// The pack's stamp at the failure, and when that was.
    stamp: FileStamp,
    read: SystemTime,

    /// When it first failed under this stamp, as far as this daemon has seen.
    since: SystemTime,

    /// What the count said, said again at each pass that does not read the pack.
    why: String,
}

/// What each run holds in its pack and has not expired, counted again only for a pack
/// that has changed: the packs of past hours are never read twice. Every writer of a pack
/// holds the lock the pass does, so none changes under a count.
#[derive(Default)]
struct Packed {
    quiet: QuietRuns,
    packs: HashMap<PathBuf, Counted>,

    /// The packs that could not be counted, by the same rule as those that could: one is
    /// read again once it has changed, and once `ASIDE` has passed.
    aside: HashMap<PathBuf, Aside>,

    /// By run directory: the bytes of its records and when the last of them ended.
    runs: HashMap<PathBuf, (u64, u64)>,
}

impl Packed {
    /// Whether the pack of the run at `run` is set aside, as the last count left it.
    fn is_aside(&self, run: &Path) -> bool {
        !self.aside.is_empty()
            && ttx_log::packs::place(run).is_some_and(|(pack, _)| self.aside.contains_key(&pack))
    }

    /// Remove each pack set aside whose last write was more than `max_age` seconds before
    /// `now` (P104): output is packed after it has ended, so nothing in the pack ended
    /// later, and all of it would have expired by its age had the pack been counted. Only
    /// one that has failed as it stands for `ASIDE`, so at two counts that far apart: a
    /// failure that passes costs no pack. No age, none removed. What each removed pack's
    /// count had said, and the first failure; a pack that has changed since its count is
    /// left to the next.
    fn remove_aged(
        &mut self,
        data: &Path,
        max_age: u64,
        now: SystemTime,
    ) -> (Vec<String>, Option<String>) {
        let (mut gone, mut failed) = (Vec::new(), None);
        let oldest = (max_age > 0)
            .then(|| now.checked_sub(Duration::from_secs(max_age)))
            .flatten();
        let Some(oldest) = oldest else {
            return (gone, failed);
        };
        let due: Vec<PathBuf> = self
            .aside
            .iter()
            .filter(|(pack, aside)| {
                aside.stamp.modified < oldest
                    && now.duration_since(aside.since).is_ok_and(|d| d >= ASIDE)
                    && tombstone::no_links(data, pack)
            })
            .map(|(pack, _)| pack.clone())
            .collect();
        for pack in due {
            match remove_pack(&pack, self.aside[&pack].stamp) {
                Ok(true) => {
                    gone.extend(self.aside.remove(&pack).map(|aside| aside.why));
                    // The pack is gone and said so, whatever of this fails.
                    if let Err(e) = after_removal(data, &pack) {
                        failed.get_or_insert(format!("after removing {}: {e}", pack.display()));
                    }
                }
                Ok(false) => {}
                Err(e) => {
                    failed.get_or_insert(format!("remove {}: {e}", pack.display()));
                }
            }
        }
        (gone, failed)
    }

    /// Try the oldest idle pack first. A busy pack goes behind the other
    /// candidates. Capture, deletion and packing share the caller's mirror lock.
    fn compact_one(
        &mut self,
        data: &Path,
        now: SystemTime,
        space: fn(&Path) -> Option<(u64, u64)>,
    ) -> std::io::Result<()> {
        let Some((path, count)) = self
            .packs
            .iter_mut()
            .filter(|(_, c)| c.compact_after.is_some_and(|due| due <= now))
            .min_by_key(|(_, c)| c.compact_after)
        else {
            return Ok(());
        };
        count.compact_after = None;
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let uid = parent.file_name().and_then(|name| name.to_str());
        let hour = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(ttx_log::packs::hour);
        if !uid.is_some_and(|s| s.parse::<u32>().is_ok_and(|n| n.to_string() == s))
            || hour.is_none()
            || !tombstone::no_links(data, path)
        {
            return Ok(());
        }

        // Budget the rollback journal and rewritten pages on the pack's own
        // filesystem, leaving room for ongoing capture even at the size limit.
        count.compact_after = now.checked_add(PACK_IDLE);
        if space(parent).is_none_or(|(free, _)| free < 256 * 1024 * 1024) {
            return Ok(());
        }
        if FileStamp::from_meta(&fs::symlink_metadata(path)?)? != count.stamp {
            return Ok(());
        }
        match ttx_log::packs::compact_expired(path) {
            Ok(_) => {
                count.compact_after = None;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Count what has changed. A pack that cannot be read is left out, so nothing of it is
    /// counted or expired, and the first such error is returned once the rest is counted.
    /// It is set aside as it stood (P103): its error is returned at each pass, from memory
    /// while its stamp is the one it failed under and `ASIDE` has not passed.
    fn refresh(&mut self, data: &Path) -> std::io::Result<()> {
        let mut packs = HashMap::new();
        let mut aside = HashMap::new();
        let mut changed = false;
        let result = ttx_log::packs::visit_packs(data, |uid, hour, pack| {
            let m = fs::symlink_metadata(&pack)?;
            if !m.is_file() || m.nlink() != 1 {
                return Err(std::io::Error::other(format!(
                    "expected a regular pack with a single link: {}",
                    pack.display()
                )));
            }
            let stamp = FileStamp::from_meta(&m)?;
            if let Some(held) = self.packs.remove(&pack).filter(|c| {
                c.stamp == stamp
                    && c.read
                        .duration_since(stamp.modified)
                        .is_ok_and(|d| d > STILL)
            }) {
                packs.insert(pack, held);
                return Ok(());
            }
            let failed = self.aside.remove(&pack).filter(|a| a.stamp == stamp);
            if let Some(held) = failed.as_ref().filter(|a| {
                a.read
                    .duration_since(stamp.modified)
                    .is_ok_and(|d| d > STILL)
                    && a.read.elapsed().is_ok_and(|d| d < ASIDE)
            }) {
                let why = std::io::Error::other(held.why.clone());
                aside.extend(failed.map(|held| (pack, held)));
                return Err(why);
            }
            changed = true;
            let read = SystemTime::now();
            let since = failed.map_or(read, |a| a.since);
            // What a writer cut short left reads to no one until a writer opens the pack,
            // and none will while it is set aside: so one opens it here, once, first.
            let live = live_of(&pack, hour).or_else(|e| {
                ttx_log::packs::writer(&pack).map_err(|_| e)?;
                live_of(&pack, hour)
            });
            let live = match live {
                Ok(live) => live,
                Err(e) => {
                    // The journal has this text alone to find the pack by.
                    let why = format!("{}: {e}", pack.display());
                    let said = std::io::Error::other(why.clone());
                    aside.insert(
                        pack,
                        Aside {
                            stamp,
                            read,
                            since,
                            why,
                        },
                    );
                    return Err(said);
                }
            };
            let compact_after =
                if live.is_empty() && ttx_log::packs::COMPACT_BYTES.contains(&m.len()) {
                    stamp.modified.checked_add(PACK_IDLE)
                } else {
                    None
                };
            let runs = data.join("runs").join(uid);
            packs.insert(
                pack,
                Counted {
                    stamp,
                    read,
                    compact_after,
                    runs: live
                        .into_iter()
                        .map(|(id, bytes, ended)| (runs.join(id.to_string()), bytes, ended))
                        .collect(),
                },
            );
            Ok(())
        });
        if !self.packs.is_empty() {
            changed = true;
        }
        self.packs = packs;
        self.aside = aside;
        if changed {
            self.runs = self
                .packs
                .values()
                .flat_map(|c| {
                    c.runs
                        .iter()
                        .map(|(run, bytes, ended)| (run.clone(), (*bytes, *ended)))
                })
                .collect();
        }
        result
    }
}

/// Unlink the pack at `pack` if it stands as `stamp` has it. Whether it went: one that
/// has changed is another pack.
fn remove_pack(pack: &Path, stamp: FileStamp) -> std::io::Result<bool> {
    let meta = fs::symlink_metadata(pack)?;
    if !meta.is_file() || meta.nlink() != 1 || FileStamp::from_meta(&meta)? != stamp {
        return Ok(false);
    }
    fs::remove_file(pack)?;
    Ok(true)
}

/// What is owed once the pack at `pack` has been removed: the journal a cut-short writer
/// left beside it goes, the removal is made to last, and the indexer is told of each run
/// of the pack's hour, which it holds settled by its directory's stamp and whose output
/// it would otherwise keep the text of. The first failure, once all has been tried.
fn after_removal(data: &Path, pack: &Path) -> std::io::Result<()> {
    use std::io::ErrorKind::NotFound;
    let mut failure = None;

    // A journal without its pack would refuse the hour's next pack.
    let mut journal = pack.as_os_str().to_owned();
    journal.push("-journal");
    match fs::remove_file(&journal) {
        Err(e) if e.kind() != NotFound => failure = Some(e),
        _ => {}
    }
    let dir = pack.parent().unwrap_or(data);
    if let Err(e) = fs::File::open(dir).and_then(|dir| dir.sync_all()) {
        failure.get_or_insert(e);
    }
    let hour = pack
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(ttx_log::packs::hour);
    let (Some(hour), Some(uid)) = (hour, dir.file_name()) else {
        return failure.map_or(Ok(()), Err);
    };
    let runs = match fs::read_dir(data.join("runs").join(uid)) {
        Ok(runs) => runs,
        Err(e) if e.kind() == NotFound => return failure.map_or(Ok(()), Err),
        Err(e) => return Err(failure.unwrap_or(e)),
    };
    for run in runs {
        let of_hour = |name: &std::ffi::OsStr| {
            Id::parse_canonical(name.to_str()?).filter(|id| id.unix_millis() / 3_600_000 == hour)
        };
        match run {
            Ok(run) if of_hour(&run.file_name()).is_some() => {
                match crate::server::recheck_one(&run.path()) {
                    Err(e) if e.kind() != NotFound => {
                        failure.get_or_insert(e);
                    }
                    _ => {}
                }
            }
            Ok(_) => {}
            Err(e) => {
                failure.get_or_insert(e);
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

/// What each run holds unexpired in the pack at `pack`, which is `hour`'s.
fn live_of(pack: &Path, hour: u64) -> std::io::Result<Vec<(Id, u64, u64)>> {
    let live = ttx_log::packs::live(pack)?;

    // An unrelated copy must never charge a run and then
    // direct expiry to its real pack in another hour.
    if live
        .iter()
        .any(|(id, ..)| id.unix_millis() / 3_600_000 != hour)
    {
        return Err(std::io::Error::other(format!(
            "misplaced run in {}",
            pack.display()
        )));
    }
    Ok(live)
}

/// Give kept output's file way to an `.expired` marker saying why.
fn expire_output(path: &Path, why: &str) -> std::io::Result<()> {
    reason(&mut fs::File::create(tombstone::expired_marker(path))?, why)?;
    fs::remove_file(path)
}

/// The directories in `d`.
fn subdirs(d: &Path) -> Vec<PathBuf> {
    fs::read_dir(d)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect()
}

/// The recording directories retention covers.
fn recordings(data: &Path) -> Vec<PathBuf> {
    covered(data).0
}

/// The recording directories retention covers, and the directories of runs and observed
/// recordings that are deleted and still there, from the one walk.
fn covered(data: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut out = subdirs(&data.join("terminals"));
    for uid in run_users(data) {
        out.extend(subdirs(&uid));
    }
    let (deleted, mut out): (Vec<PathBuf>, Vec<PathBuf>) =
        out.into_iter().partition(|d| tombstone::is_tombstoned(d));
    out.extend(owned_recordings(data));
    (out, deleted)
}

/// The `ttx shell` recordings, `owned/<uid>/<id>`, not deleted.
fn owned_recordings(data: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = subdirs(&data.join("owned"))
        .iter()
        .flat_map(|uid| subdirs(uid))
        .collect();
    out.retain(|d| !tombstone::is_tombstoned(d));
    out
}

/// Read a recording's current watermark only when an eviction is possible.
/// Candidates are still grouped by recording and in segment order here.
fn check_rendered(data: &Path, candidates: &mut [Candidate], expired_runs: &HashMap<PathBuf, Id>) {
    // The configured store can live below a symlink. Resolve only that trusted
    // prefix once, never the text directory controlled by the indexer.
    let text = fs::canonicalize(data).ok().map(|root| root.join("text"));
    for group in candidates.chunk_by_mut(|a, b| a.dir() == b.dir()) {
        let dir = group[0].dir();
        let watermark = text
            .as_ref()
            .and_then(|text| tombstone::rendered(dir, &text.join(dir.strip_prefix(data).ok()?)));
        let covered = |seg: &Path| {
            watermark.is_some_and(|end| ttx_log::segment_id(seg).is_some_and(|id| id <= end))
        };

        // Only sealed runs contribute output candidates. Even if a hard cap has
        // taken their last raw segment, its earlier siblings cannot vouch for it.
        let output_logged = group[0].kind == Kind::Pipes
            && watermark.is_some_and(|id| expired_runs.get(dir).is_none_or(|last| *last <= id))
            && group
                .iter()
                .rfind(|c| !c.output)
                .is_none_or(|c| covered(&c.seg));
        for c in group {
            c.rendered = if c.output {
                output_logged
            } else {
                covered(&c.seg)
            };
        }
    }
}

/// Expire what the limits in `policy` take at `now_ns`: a user's runs over their own cap,
/// what is past its kind's age, each kind over its own cap, then the store over the raw cap.
fn evict(
    data: &Path,
    policy: &Policy,
    now_ns: u128,
    open: &Mutex<HashSet<Id>>,
    health: Option<&crate::health::Health>,
    owners: Option<&crate::delete::Owners>,
    packed: &mut Packed,
) -> Pass {
    let mut pass = Pass {
        data: data.to_owned(),
        ..Pass::default()
    };
    let mut candidates = Vec::new();
    let terminals = data.join("terminals");
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok();
    let (dirs, deleted) = covered(data);
    let owned_root = data.join("owned");
    // Include retained tombstones, exactly as the upload admission check does.
    let mut private: HashMap<_, _> = subdirs(&owned_root)
        .into_iter()
        .map(|user| {
            let usage = owned::private_usage(&user);
            (user, usage)
        })
        .collect();
    pass.deleted = deleted;
    let mut counts = ttx_log::packs::LiveCounts::default();
    let mut loose = HashSet::new();
    let mut expired_runs = HashMap::new();
    for dir in dirs {
        if dir.parent() != Some(terminals.as_path())
            && run_owner(&dir).is_none()
            && let Some(boot) = &boot
            && tombstone::no_links(data, &dir)
        {
            match owned::close_ended_private(&dir, boot.trim()) {
                Ok(true) => {
                    if let Some(health) = health {
                        health.proxy_interrupted();
                    }
                }
                Ok(false) => {}
                Err(error) => eprintln!("ttxd: cannot close {}: {error}", dir.display()),
            }
        }
        let kind = kind_of(&dir, &terminals, owners);
        // One that cannot be listed is not counted and gives nothing up: the rest go on.
        let (names, closed) = match packed.quiet.files(&dir, kind) {
            Ok(listed) => listed,
            Err(e) => {
                pass.fail(&dir, &e);
                continue;
            }
        };
        if closed && kind == Kind::Pipes && retire::spent(&names) {
            pass.spent.push(dir.clone());
        }
        let mut complete = closed;
        let mut segs: Vec<(PathBuf, fs::Metadata)> = names
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .filter_map(|p| match fs::metadata(p) {
                Ok(m) => Some((p.clone(), m)),
                Err(_) => {
                    // A missing stat must not turn the preceding raw into the last.
                    complete = false;
                    None
                }
            })
            .collect();
        segs.sort_by(|a, b| a.0.cmp(&b.0));
        let newest = segs.len().saturating_sub(1);
        for (i, (seg, m)) in segs.into_iter().enumerate() {
            let bytes = m.len() + fs::metadata(seg.with_extension("idx")).map_or(0, |m| m.len());
            pass.held[kind as usize] += bytes;
            candidates.push(Candidate {
                seg,
                mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                bytes,
                rendered: false,
                newest: i == newest,
                copy: false,
                kind,
                output: false,
                packed: false,
                taken: false,
            });
        }
        if kind == Kind::Pipes {
            let visible = packed.runs.get(&dir).and_then(|&count| {
                loose.clear();
                loose.extend(
                    names
                        .iter()
                        .filter_map(|p| ttx_log::packs::loose_destination(p)),
                );
                if loose.is_empty() {
                    Some(count)
                } else {
                    visible_packed(&mut counts, &dir, &loose, &mut pass.pack_failed)
                }
            });

            // Count open output too, but only consider it for expiry once sealed.
            let before_output = candidates.len();
            let mut expired_tail = None;
            for path in names {
                let ext = path.extension();
                if ext.is_some_and(|e| e == "expired") {
                    expired_tail = expired_tail.max(ttx_log::segment_id(&path));
                }
                if ext.is_none_or(|x| x != ttx_log::piped::EXT) {
                    continue;
                }
                let Ok(m) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if m.is_file() {
                    pass.output += m.len();
                    if !complete {
                        continue;
                    }
                    candidates.push(Candidate {
                        seg: path,
                        mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                        bytes: m.len(),
                        rendered: false,
                        newest: false,
                        copy: false,
                        kind,
                        output: true,
                        packed: false,
                        taken: false,
                    });
                }
            }
            // What the run has in its pack goes together: it ended, and is logged with its run.
            if let Some((bytes, ended_ns)) = visible {
                pass.output += bytes;
                if !complete {
                    continue;
                }
                candidates.push(Candidate {
                    seg: dir.clone(),
                    mtime: SystemTime::UNIX_EPOCH + Duration::from_nanos(ended_ns),
                    bytes,
                    rendered: false,
                    newest: false,
                    copy: false,
                    kind,
                    output: true,
                    packed: true,
                    taken: false,
                });
            }
            if candidates.len() > before_output
                && let Some(last) = expired_tail
            {
                expired_runs.insert(dir, last);
            }
        }
    }
    packed.quiet.finish();
    drop(counts);

    // A user's runs have a cap of their own, whatever the store holds: over it, that user's
    // oldest sealed runs go, logged or not, so no storm of commands can crowd out a terminal.
    let mut per_user: HashMap<u32, u64> = HashMap::new();
    for c in candidates.iter().filter(|c| !c.output) {
        if let Some(uid) = c.seg.parent().and_then(run_owner) {
            *per_user.entry(uid).or_default() += c.bytes + RUN_FLOOR;
        }
    }
    let now =
        SystemTime::UNIX_EPOCH + Duration::from_nanos(u64::try_from(now_ns).unwrap_or(u64::MAX));
    let old = |c: &Candidate| {
        let age = policy.kind_max_ages[c.kind as usize];
        age != 0
            && now
                .duration_since(c.mtime)
                .is_ok_and(|since| since.as_secs() >= age)
    };
    let aging = candidates.iter().any(old);

    // The floor of free space (P102): raw is to hold this much less than it does now.
    let floor = (policy.short != 0).then(|| pass.raw().saturating_sub(policy.short));
    let over_limit = |pass: &Pass| {
        pass.raw() > policy.raw_cap
            || floor.is_some_and(|floor| pass.raw() > floor)
            || Kind::ALL.into_iter().any(|kind| {
                let cap = policy.kind_caps[kind as usize];
                cap != 0 && pass.kind_held(kind) > cap
            })
    };
    if !aging
        && !over_limit(&pass)
        && !private
            .values()
            .any(|&(bytes, files)| owned::needs_room(bytes, files))
        && (policy.runs_cap == 0 || per_user.values().all(|&bytes| bytes <= policy.runs_cap))
    {
        return pass;
    }
    check_rendered(data, &mut candidates, &expired_runs);
    candidates.sort_by_key(|c| c.mtime);
    let mut kept = Vec::with_capacity(candidates.len());
    for c in candidates {
        let dir = c.dir();
        // Per-user upload capacity can run out before any store-wide limit.
        // Only reclaim logged, sealed evidence and charge the replacement marker.
        if let Some(user) = dir.parent()
            && let Some((bytes, files)) = private.get_mut(user)
            && owned::needs_room(*bytes, *files)
            && c.rendered
            && may_go(&c, &terminals, open, None)
        {
            let idx = fs::symlink_metadata(c.seg.with_extension("idx")).ok();
            let freed = fs::symlink_metadata(&c.seg).map(|seg| {
                owned::private_charge(&seg)
                    .saturating_add(idx.as_ref().map_or(0, owned::private_charge))
            });
            match freed {
                Ok(freed) if (freed > 8192 && owned::needs_room(*bytes, 0)) || idx.is_some() => {
                    let done = expire(
                        &c.seg,
                        &format!("retention at {now_ns}: private upload headroom\n"),
                    );
                    if pass.tried(&c.seg, done) {
                        *bytes = bytes.saturating_sub(freed).saturating_add(8192);
                        *files = files.saturating_sub(u64::from(idx.is_some()));
                        pass.release(&c);
                        pass.limited(&c, "a user's room for uploads");
                        pass.gone.push((c.seg, true, c.kind));
                        continue;
                    }
                }
                Ok(_) => {}
                Err(e) => pass.fail(&c.seg, &e),
            }
        }
        let over = run_owner(dir)
            .filter(|_| !c.output)
            .and_then(|uid| per_user.get_mut(&uid))
            .filter(|bytes| policy.runs_cap != 0 && **bytes > policy.runs_cap);
        match over {
            Some(bytes) if !(c.newest && protect_newest(dir, &terminals, open)) => {
                let why = format!(
                    "retention at {now_ns}: over a user's cap for runs of {} bytes\n",
                    policy.runs_cap
                );
                if pass.went(&c, &why) {
                    *bytes = bytes.saturating_sub(c.bytes + RUN_FLOOR);
                    pass.release(&c);
                    // One past its own maximum age was about to go in any case.
                    if !old(&c) {
                        pass.limited(&c, "retention.runs_cap");
                    }
                    // Not among what is returned: that list is of what the raw cap took. The
                    // marker says why this one went.
                    pass.runs_unread += usize::from(!c.rendered);
                } else {
                    kept.push(c);
                }
            }
            _ => kept.push(c),
        }
    }
    if let Some(health) = health {
        for (user, (bytes, files)) in private {
            if owned::needs_room(bytes, files) {
                let reason = format!(
                    "{} has {bytes} charged bytes in {files} files. No more safely reclaimable recordings",
                    user.display()
                );
                health.emit("private-quota", 1, &reason);
            }
        }
    }
    let mut candidates = kept;
    if !aging && !over_limit(&pass) {
        return pass;
    }
    // What is held twice goes before what is held once, indexed or not: the index never read it.
    let twice = owners.map_or_else(HashSet::new, |o| saved_twice(data, &terminals, open, o));
    for c in &mut candidates {
        if twice.contains(c.dir()) {
            (c.copy, c.rendered) = (true, true);
        }
    }
    candidates.sort_by_key(|c| (!c.copy, c.kind, c.mtime));
    if aging {
        let mut kept = Vec::with_capacity(candidates.len());
        for c in candidates {
            // Age is never a reason to take text the index has not logged.
            if old(&c)
                && c.rendered
                && may_go(&c, &terminals, open, None)
                && pass.went(
                    &c,
                    &format!(
                        "retention at {now_ns}: older than the {} maximum age of {} seconds\n",
                        c.kind.name(),
                        policy.kind_max_ages[c.kind as usize]
                    ),
                )
            {
                pass.release(&c);
                pass.aged += 1;
            } else {
                kept.push(c);
            }
        }
        candidates = kept;
    }
    for kind in Kind::ALL {
        let cap = policy.kind_caps[kind as usize];
        if cap != 0 {
            take(
                &mut candidates,
                Some(kind),
                cap,
                &mut pass,
                &terminals,
                open,
                now_ns,
            );
        }
    }
    take(
        &mut candidates,
        None,
        policy.raw_cap,
        &mut pass,
        &terminals,
        open,
        now_ns,
    );
    if let Some(floor) = floor {
        take_for_floor(
            &mut candidates,
            floor,
            policy.short,
            &mut pass,
            &terminals,
            open,
            now_ns,
        );
        pass.floor_unmet = pass.raw() > floor;
    }
    pass
}

impl Pass {
    /// Raw bytes held, every kind's.
    fn raw(&self) -> u64 {
        self.held.iter().sum()
    }

    /// What counts against `kind`'s own cap.
    fn kind_held(&self, kind: Kind) -> u64 {
        let output = if kind == Kind::Pipes { self.output } else { 0 };
        self.held[kind as usize] + output
    }

    /// Note the first thing that could not be listed or expired.
    fn fail(&mut self, what: &Path, e: &std::io::Error) {
        self.failed
            .get_or_insert_with(|| format!("{}: {e}", what.display()));
    }

    /// Whether `seg` went in the expiry that ended as `done`: a failure is noted, and
    /// one that came after the unlink still took the segment.
    fn tried(&mut self, seg: &Path, done: std::io::Result<()>) -> bool {
        done.map_or_else(
            |e| {
                self.fail(seg, &e);
                gone(seg)
            },
            |()| true,
        )
    }

    /// Expire `c`, saying `why`. Whether it went, as [`Pass::tried`] has it.
    fn went(&mut self, c: &Candidate, why: &str) -> bool {
        let gone_now = match self.logged_on_disk(c) {
            Ok(true) => c.expire(why, &mut self.pack_failed),
            kept => kept,
        };
        match gone_now {
            Ok(went) => went,
            Err(e) => {
                self.fail(&c.seg, &e);
                gone(&c.seg)
            }
        }
    }

    /// Whether a run's raw that is to go because its text was logged has that on disk too.
    /// Anything else goes for another reason, or has its marker synced by the indexer.
    fn logged_on_disk(&self, c: &Candidate) -> std::io::Result<bool> {
        let on_the_markers_word = c.kind == Kind::Pipes && c.rendered && !c.output && !c.copy;
        if !on_the_markers_word {
            return Ok(true);
        }
        let rel = c.dir().strip_prefix(&self.data).unwrap_or(c.dir());
        let text = fs::canonicalize(&self.data)?.join("text").join(rel);
        tombstone::sync_rendered(&text)
    }

    /// Note that `limit`, one on size, took `c`: what its `ttx shell` still holds is not lost.
    fn limited(&mut self, c: &Candidate, limit: &'static str) {
        if c.copy {
            return;
        }
        self.capped.took(c.what(), c.mtime, limit);
        // A run's text goes with its last segment (P91).
        if c.kind == Kind::Pipes && c.newest {
            self.capped.took(What::Text, c.mtime, limit);
        }
    }

    /// Account for a candidate that went.
    fn release(&mut self, c: &Candidate) {
        if c.packed {
            self.packed_expired = true;
        }
        let held = if c.output {
            &mut self.output
        } else {
            &mut self.held[c.kind as usize]
        };
        *held = held.saturating_sub(c.bytes);
    }
}

impl Candidate {
    /// What its age is promised as.
    fn what(&self) -> What {
        if self.output {
            What::Output
        } else {
            What::Raw(self.kind)
        }
    }

    /// The recording's directory.
    fn dir(&self) -> &Path {
        if self.packed {
            &self.seg
        } else {
            self.seg.parent().unwrap_or(Path::new(""))
        }
    }

    /// Whether it went: what is in a pack that cannot be written stays, said in `failed`.
    fn expire(&self, why: &str, failed: &mut Option<String>) -> std::io::Result<bool> {
        if self.packed {
            return Ok(expire_packed(&self.seg, failed));
        }
        if self.output {
            expire_output(&self.seg, why)
        } else {
            expire(&self.seg, why)
        }
        .map(|()| true)
    }
}

/// Whether the protections let `c` go: never a newest segment that could still grow, nor
/// output still being written.
fn may_go(
    c: &Candidate,
    terminals: &Path,
    open: &Mutex<HashSet<Id>>,
    output_cap_total: Option<&mut u64>,
) -> bool {
    if c.output {
        // Only what has ended is packed.
        return c.packed || output_ready(&c.seg, c.bytes, c.mtime, output_cap_total);
    }
    !(c.newest
        && c.seg
            .parent()
            .is_none_or(|d| protect_newest(d, terminals, open)))
}

/// Let `candidates`, in the order they give way, go until what `kind` holds (the raw store,
/// for none) is within `cap`: logged text only, but for the raw store, whose unlogged text
/// goes too once it is a quarter over (the disk before the index).
fn take(
    candidates: &mut [Candidate],
    kind: Option<Kind>,
    cap: u64,
    pass: &mut Pass,
    terminals: &Path,
    open: &Mutex<HashSet<Id>>,
    now_ns: u128,
) {
    let held = |pass: &Pass| kind.map_or_else(|| pass.raw(), |k| pass.kind_held(k));
    let what = kind.map_or_else(
        || "the raw cap".to_owned(),
        |k| format!("the {} cap", k.name()),
    );
    let limit = match kind {
        None => "retention.raw_cap",
        Some(Kind::Pipes) => "retention.pipes.cap",
        Some(Kind::Ptys) => "retention.ptys.cap",
        Some(Kind::Shells) => "retention.shells.cap",
    };
    let hard = cap.saturating_add(cap / 4);
    let passes: &[bool] = if kind.is_some() {
        &[false]
    } else {
        &[false, true]
    };
    for &pass_unrendered in passes {
        for c in candidates.iter_mut() {
            let now = held(pass);
            if now <= cap || (pass_unrendered && now <= hard) {
                break;
            }
            // Kept output is not raw, and only its kind's cap takes it.
            let other = kind.map_or(c.output, |k| k != c.kind);
            if other
                || c.taken
                || c.rendered == pass_unrendered
                || !may_go(c, terminals, open, Some(&mut pass.output))
            {
                continue;
            }
            let why = if c.copy {
                format!(
                    "retention at {now_ns}: over {what} of {cap} bytes, and its `ttx shell` \
                     saved these bytes too\n"
                )
            } else if c.rendered {
                format!("retention at {now_ns}: over {what} of {cap} bytes\n")
            } else {
                format!("retention at {now_ns}: over the hard limit, before its text was logged\n")
            };
            if !pass.went(c, &why) {
                continue;
            }
            c.taken = true;
            pass.release(c);
            pass.limited(c, limit);
            pass.gone.push((c.seg.clone(), c.rendered, c.kind));
        }
    }
}

/// Let `candidates`, in the order they give way over the raw cap, go until the raw store
/// holds no more than `floor`: the store's filesystem is `short` of the free space it is to
/// keep (P102). Logged text only, however short: what the index has not read stays, and so
/// does kept output. For no longer than [`FLOOR_WITHIN`]: the next pass asks again.
fn take_for_floor(
    candidates: &mut [Candidate],
    floor: u64,
    short: u64,
    pass: &mut Pass,
    terminals: &Path,
    open: &Mutex<HashSet<Id>>,
    now_ns: u128,
) {
    let why = format!(
        "retention at {now_ns}: the store's filesystem was {short} bytes short of the free \
         space it is to keep\n"
    );
    let until = std::time::Instant::now() + FLOOR_WITHIN;
    for c in candidates.iter_mut() {
        if pass.raw() <= floor || std::time::Instant::now() >= until {
            break;
        }
        if c.output
            || c.taken
            || !c.rendered
            || !may_go(c, terminals, open, None)
            || !pass.went(c, &why)
        {
            continue;
        }
        c.taken = true;
        pass.release(c);
        pass.limited(c, "retention.min_free");
        pass.floored += 1;
    }
}

/// Observed recordings a `ttx shell` also saved (DISCOVERY decision 27): the daemon's own owner
/// records name one proxy for the terminal, by pid, boot and start, and that proxy's spool is
/// bound by the daemon, closed with its final upload confirmed, and still holds all the raw it
/// sent. An interrupted or thinned spool vouches for nothing, and its observed copy is kept as
/// before. A spool that dropped frames under load says so in a gap frame and still closes
/// complete: what it dropped is then in neither copy.
fn saved_twice(
    data: &Path,
    terminals: &Path,
    open: &Mutex<HashSet<Id>>,
    owners: &crate::delete::Owners,
) -> HashSet<PathBuf> {
    let whole: Vec<(u32, owned::PrivateOwner)> = owned_recordings(data)
        .into_iter()
        .filter(|dir| tombstone::no_links(data, dir))
        .filter(|dir| fs::read(dir.join(tombstone::PRIVATE_CLOSED)).is_ok_and(|m| m.is_empty()))
        .filter(|dir| {
            // One that does not list whole vouches for nothing: a marker may be unseen.
            let listed = fs::read_dir(dir).and_then(|entries| {
                entries
                    .map(|e| e.map(|e| e.path()))
                    .collect::<std::io::Result<Vec<PathBuf>>>()
            });
            let Ok(names) = listed else {
                return false;
            };
            let has = |ext: &str| {
                names
                    .iter()
                    .any(|p| p.extension().is_some_and(|e| e == ext))
            };
            has("seg") && !has("expired")
        })
        .filter_map(|dir| {
            let uid = dir.parent()?.file_name()?.to_str()?.parse().ok()?;
            Some((uid, owned::private_owner(&dir).ok()??))
        })
        .collect();
    if whole.is_empty() {
        return HashSet::new();
    }
    let whole_keys: HashSet<(&str, u32, u64, u32)> = whole
        .iter()
        .map(|(uid, owner)| {
            (
                owner.boot.as_str(),
                owner.proxy.pid,
                owner.proxy.start,
                *uid,
            )
        })
        .collect();
    let open_ids = open.lock().ok().map(|ids| ids.clone());
    owners
        .iter()
        .filter(|(_, records)| {
            let Some(first) = records.first() else {
                return true;
            };
            // A pid is reused within a boot: only a record that knows the start counts.
            let Some(&uid) = first.uids.first() else {
                return false;
            };
            if first.proxy_start == 0 {
                return false;
            }
            let key = (
                first.boot_id.as_str(),
                first.proxy_pid,
                first.proxy_start,
                uid,
            );
            whole_keys.contains(&key)
                && records.iter().all(|o| {
                    o.proxy_pid == first.proxy_pid
                        && o.boot_id == first.boot_id
                        && o.proxy_start == first.proxy_start
                        && crate::delete::sole(o, uid)
                })
        })
        .filter(|(id, _)| {
            id.parse()
                .is_ok_and(|id: Id| open_ids.as_ref().is_some_and(|ids| !ids.contains(&id)))
        })
        .map(|(id, _)| terminals.join(id))
        .collect()
}

/// Mark a segment expired, then remove it and its index. An error leaves either the
/// segment without a marker, or (from [`remove`]) the marker with the segment perhaps gone:
/// [`gone`] tells which.
fn expire(seg: &Path, why: &str) -> std::io::Result<()> {
    let marker = tombstone::expired_marker(seg);
    if let Err(e) = mark(&marker, seg, why) {
        // Every reader takes a marker for the segment's end: none stays beside one kept.
        let _ = fs::remove_file(&marker);
        return Err(e);
    }
    remove(seg)
}

/// Write `seg`'s expiry marker, and have its name on disk before the segment's goes.
fn mark(marker: &Path, seg: &Path, why: &str) -> std::io::Result<()> {
    let mut f = fs::File::create(marker)?;
    reason(&mut f, why)?;
    f.sync_all()?;
    if let Some(dir) = seg.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Say `why` in an expiry marker. On a full disk the marker stays as it is, empty: that reads
/// as expired, and the expiry it stands for is what gives the disk room again (P96).
fn reason(marker: &mut fs::File, why: &str) -> std::io::Result<()> {
    use std::io::{ErrorKind, Write};
    match marker.write_all(why.as_bytes()) {
        Err(e) if matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded) => {
            // Not half a reason, where that can be helped.
            let _ = marker.set_len(0);
            Ok(())
        }
        done => done,
    }
}

/// Whether nothing has `path`'s name any more: an expiry that failed after its unlink
/// still freed the bytes.
fn gone(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

/// Keep the first failure of a pass, with the path it was at.
fn first_failure(failed: &mut Option<std::io::Error>, at: &Path, e: &std::io::Error) {
    failed.get_or_insert_with(|| std::io::Error::new(e.kind(), format!("{}: {e}", at.display())));
}

fn remove(seg: &Path) -> std::io::Result<()> {
    for p in [seg.to_owned(), seg.with_extension("idx")] {
        match fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    if let Some(dir) = seg.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Finish evictions a crash interrupted: a marker is authoritative over a
/// segment still there.
fn finish(data: &Path) {
    for dir in recordings(data) {
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "expired") {
                let seg = p.with_extension("seg");
                if (seg.exists() || seg.with_extension("idx").exists())
                    && let Err(e) = remove(&seg)
                {
                    eprintln!("ttxd: finish expiring {}: {e}", seg.display());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cap for a user's runs that `evict_raw` passes.
    const RUN_CAP: u64 = 2 << 30;

    /// [`evict`] with only a raw cap, in the shape it had before kinds: what went, and the
    /// raw bytes held.
    fn evict_raw(
        data: &Path,
        cap: u64,
        now_ns: u128,
        open: &Mutex<HashSet<Id>>,
        health: Option<&crate::health::Health>,
        owners: Option<&crate::delete::Owners>,
    ) -> (Vec<(PathBuf, bool)>, u64) {
        let pass = evict_pass(data, cap, now_ns, open, health, owners);
        let raw = pass.raw();
        (pass.gone.into_iter().map(|(s, r, _)| (s, r)).collect(), raw)
    }

    fn evict_pass(
        data: &Path,
        cap: u64,
        now_ns: u128,
        open: &Mutex<HashSet<Id>>,
        health: Option<&crate::health::Health>,
        owners: Option<&crate::delete::Owners>,
    ) -> Pass {
        let policy = Policy {
            raw_cap: cap,
            runs_cap: RUN_CAP,
            ..Policy::default()
        };
        let pass = evict(
            data,
            &policy,
            now_ns,
            open,
            health,
            owners,
            &mut Packed::default(),
        );
        assert_eq!(
            pass.failed, None,
            "the pass kept something it could not expire"
        );
        pass
    }

    /// A pass whose limit on size took what was last written `secs` after the epoch.
    fn took(what: What, secs: u64, limit: &'static str) -> Capped {
        let mut capped = Capped::default();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        capped.took(what, at, limit);
        capped
    }

    #[test]
    fn the_pass_names_the_closed_runs_with_nothing_left_to_expire() {
        let data = tempfile::tempdir().expect("tempdir");
        let run = |closed: bool, files: &[String]| {
            let dir = data.path().join("runs/1000").join(Id::now().to_string());
            fs::create_dir_all(&dir).expect("run");
            for name in files {
                fs::write(dir.join(name), b"x").expect("file");
            }
            if closed {
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
            }
            dir
        };
        let marker = format!("{}.expired", Id::from_u128(1));
        let spent = run(true, std::slice::from_ref(&marker));
        let many = run(
            true,
            &[marker.clone(), format!("{}.expired", Id::from_u128(2))],
        );
        run(false, std::slice::from_ref(&marker));
        run(true, &[marker, seg(2)]);
        run(true, &[]);
        let policy = Policy {
            raw_cap: RUN_CAP,
            runs_cap: RUN_CAP,
            ..Policy::default()
        };
        let mut packed = Packed::default();
        let open = Mutex::new(HashSet::new());
        // Twice: a pass changes nothing that the next one reads.
        for _ in 0..2 {
            let mut pass = evict(data.path(), &policy, 0, &open, None, None, &mut packed);
            pass.spent.sort();
            let mut expected = vec![spent.clone(), many.clone()];
            expected.sort();
            assert_eq!(pass.spent, expected);
        }
    }

    fn seg(n: u128) -> String {
        format!("{}.seg", Id::from_u128(n))
    }

    fn expired(n: u128) -> String {
        format!("{}.expired", Id::from_u128(n))
    }

    /// A recording with segments of `len` bytes, oldest first by mtime.
    fn recording(data: &Path, id: &str, segs: &[u128], len: usize) -> PathBuf {
        let d = data.join("terminals").join(id);
        fs::create_dir_all(&d).expect("mkdir");
        for (i, s) in segs.iter().enumerate() {
            let p = d.join(seg(*s));
            fs::write(&p, vec![0u8; len]).expect("write");
            let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 + i as u64);
            fs::File::options()
                .write(true)
                .open(&p)
                .expect("open")
                .set_modified(t)
                .expect("mtime");
        }
        d
    }

    fn rendered(data: &Path, id: &str, upto: u128) {
        let t = data.join("text").join("terminals").join(id);
        fs::create_dir_all(&t).expect("mkdir");
        fs::write(t.join(tombstone::RENDERED), seg(upto)).expect("watermark");
    }

    #[test]
    fn only_deleted_runs_and_observed_recordings_are_handed_to_the_sweep() {
        let data = tempfile::tempdir().expect("tempdir");
        let dir = |rel: &str| {
            let dir = data.path().join(rel);
            fs::create_dir_all(&dir).expect("recording");
            dir
        };
        let (observed, run, managed) =
            (dir("terminals/a"), dir("runs/1000/b"), dir("owned/1000/c"));
        let live = dir("terminals/d");
        for deleted in [&observed, &run, &managed] {
            fs::write(deleted.join(tombstone::TOMBSTONE), b"deleted\n").expect("tombstone");
        }
        let (kept, mut deleted) = covered(data.path());
        deleted.sort();
        assert_eq!(kept, [live]);
        // A managed recording's directory stays, with its tombstone.
        assert_eq!(deleted, [run, observed]);
        assert_eq!(owned::private_usage(managed.parent().unwrap()).1, 1);
    }

    #[test]
    fn a_store_below_a_linked_ancestor_can_still_archive_raw() {
        let tmp = tempfile::tempdir().unwrap();
        let alias = tmp.path().join("current");
        std::os::unix::fs::symlink(".", &alias).unwrap();
        let store = alias.join("store");
        let dir = recording(&store, "A", &[1, 2, 3], 100);
        rendered(&store, "A", 1);
        let (gone, _) = evict_raw(&store, 250, 7, &Mutex::default(), None, None);
        assert_eq!(gone, vec![(dir.join(seg(1)), true)]);
    }

    #[test]
    fn the_oldest_rendered_go_first_and_never_a_newest_segment() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2, 3], 100);
        let b = recording(data.path(), "B", &[1], 100);
        rendered(data.path(), "A", 2);
        // 400 held, cap 250: A's first two go. The newest in each stay.
        let open = Mutex::default();
        let (gone, _) = evict_raw(data.path(), 250, 7, &open, None, None);
        assert_eq!(gone, vec![(a.join(seg(1)), true), (a.join(seg(2)), true)]);
        assert!(a.join(expired(1)).exists() && !a.join(seg(1)).exists());
        assert!(a.join(seg(3)).exists() && b.join(seg(1)).exists());
        // Under the cap: nothing more.
        assert!(
            evict_raw(data.path(), 250, 8, &open, None, None)
                .0
                .is_empty()
        );
    }

    #[test]
    fn short_of_its_free_floor_the_store_gives_up_logged_raw_and_nothing_else() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2, 3, 4], 100);
        let b = recording(data.path(), "B", &[1, 2], 100);
        rendered(data.path(), "A", 4);
        let open = Mutex::default();
        let pass = |short: u64, now_ns: u128| {
            // Far under every cap: only the floor asks for anything.
            let policy = Policy {
                raw_cap: 1 << 30,
                runs_cap: RUN_CAP,
                short,
                ..Policy::default()
            };
            let pass = evict(
                data.path(),
                &policy,
                now_ns,
                &open,
                None,
                None,
                &mut Packed::default(),
            );
            assert_eq!(pass.failed, None);
            assert!(pass.gone.is_empty(), "the caps took nothing");
            assert_eq!(pass.floor_unmet, short == u64::MAX);
            (pass.floored, pass.raw())
        };

        // On its floor: nothing goes.
        assert_eq!(pass(0, 6), (0, 600));

        // 150 short of 600 held: the two oldest logged go, and the third stays.
        assert_eq!(pass(150, 7), (2, 400));
        let why = fs::read_to_string(a.join(expired(1))).expect("marker");
        assert!(why.contains("150 bytes short of the free space"), "{why}");
        assert!(!a.join(seg(2)).exists() && a.join(seg(3)).exists());

        // However short: never a newest segment, nor one whose text is not logged.
        assert_eq!(pass(u64::MAX, 8), (1, 300));
        assert!(a.join(seg(4)).exists());
        assert!(b.join(seg(1)).exists() && b.join(seg(2)).exists());
        assert_eq!(pass(u64::MAX, 9), (0, 300));
    }

    #[test]
    fn the_floor_leaves_a_runs_kept_output_and_counts_what_a_cap_took_in_the_same_pass() {
        use ttx_log::piped::{self, Kind as Part, Record};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let run = root.join("runs/1000").join(Id::from_u128(1).to_string());
        fs::create_dir_all(&run).expect("run");
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let mut bytes = Record {
            ts_unix_ns: 1,
            offset: 0,
            kind: Part::Data,
            data: vec![b'x'; 200],
        }
        .encode();
        bytes.extend(
            Record {
                ts_unix_ns: 2,
                offset: 200,
                kind: Part::End,
                data: Vec::new(),
            }
            .encode(),
        );
        let output = piped::path(&run, 1, 0);
        fs::write(&output, bytes).expect("output");
        segments(&run, &[1, 2], 100, now - 100);
        logged(root, &run, 2);
        fs::write(run.join(crate::runs::CLOSED), b"").expect("sealed");

        // A terminal that gives nothing up keeps raw over the floor, so every candidate is
        // asked, the output too.
        recording(root, "B", &[1], 100);
        let evict = |policy: Policy| {
            evict(
                root,
                &policy,
                u128::from(now) * 1_000_000_000,
                &Mutex::default(),
                None,
                None,
                &mut Packed::default(),
            )
        };

        // The raw cap takes one segment, which is all the filesystem was short: the floor
        // takes none, and is met.
        let pass = evict(Policy {
            raw_cap: 200,
            short: 100,
            ..Policy::default()
        });
        assert_eq!(
            (pass.gone.len(), pass.floored, pass.floor_unmet),
            (1, 0, false)
        );
        let raw = What::Raw(Kind::Pipes);
        assert_eq!(pass.capped, took(raw, now - 100, "retention.raw_cap"));

        // However short, the run's last raw goes and its finished, logged output stays.
        let pass = evict(Policy {
            raw_cap: 1 << 30,
            short: u64::MAX,
            ..Policy::default()
        });
        assert_eq!((pass.floored, pass.raw(), pass.floor_unmet), (1, 100, true));
        // The run's text goes with its last raw, and not before.
        let mut both = took(raw, now - 99, "retention.min_free");
        both.join(took(What::Text, now - 99, "retention.min_free"));
        assert_eq!(pass.capped, both);
        assert!(pass.output > 0 && output.exists());
    }

    #[test]
    fn the_floor_asks_only_for_what_a_filesystem_that_answers_is_short() {
        assert_eq!(short_of(100, Some((30, 1000))), 70);
        assert_eq!(short_of(100, Some((100, 1000))), 0);
        assert_eq!(short_of(100, Some((900, 1000))), 0);
        assert_eq!(short_of(0, Some((0, 1000))), 0);

        // One that would not say, says it has no size, or is no larger than the floor:
        // nothing goes on a guess, or for a floor that cannot be kept.
        assert_eq!(short_of(100, None), 0);
        assert_eq!(short_of(100, Some((0, 0))), 0);
        assert_eq!(short_of(100, Some((10, 100))), 0);
        assert_eq!(short_of(100, Some((10, 101))), 90);

        let said = floor_notice(100, 70, 0, true);
        assert!(said.contains("no recorded segment"), "{said}");
        assert!(!said.contains("  "), "{said}");
        // The caps took enough in the same pass: not "none was left".
        assert!(floor_notice(100, 70, 0, false).contains("made up for it"));
        assert!(
            floor_notice(100, 70, 3, false)
                .ends_with("3 recorded segments expired, their text kept")
        );
        assert!(floor_notice(100, 70, 3, true).ends_with("not enough this pass"));
    }

    #[test]
    fn a_segment_that_cannot_expire_is_kept_and_said_and_the_next_oldest_goes() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2, 3], 100);
        rendered(data.path(), "A", 2);
        // No marker can be made for the oldest: a directory has its name.
        fs::create_dir(a.join(expired(1))).expect("in the marker's way");
        let policy = Policy {
            raw_cap: 250,
            runs_cap: RUN_CAP,
            ..Policy::default()
        };
        let open = Mutex::default();
        let pass = evict(
            data.path(),
            &policy,
            7,
            &open,
            None,
            None,
            &mut Packed::default(),
        );
        let gone: Vec<_> = pass.gone.iter().map(|(seg, ..)| seg.clone()).collect();
        assert_eq!(gone, [a.join(seg(2))], "the pass stopped at the failure");
        assert!(a.join(seg(1)).exists(), "the stuck segment was not kept");
        assert_eq!(pass.raw(), 200, "the kept segment left the count");
        let failed = pass.failed.expect("the failure is not said");
        assert!(failed.starts_with(&a.join(seg(1)).display().to_string()));
    }

    #[test]
    fn a_recording_that_cannot_be_listed_is_passed_over_and_said() {
        use std::os::unix::fs::PermissionsExt;
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2, 3], 100);
        rendered(data.path(), "A", 2);
        let shut = recording(data.path(), "B", &[1], 100);
        let mode = |mode| fs::set_permissions(&shut, fs::Permissions::from_mode(mode));
        mode(0o000).expect("shut");
        // Root reads it all the same: nothing is unlistable to it.
        let shut_to_us = fs::read_dir(&shut).is_err();
        let policy = Policy {
            raw_cap: 250,
            runs_cap: RUN_CAP,
            ..Policy::default()
        };
        let pass = evict(
            data.path(),
            &policy,
            7,
            &Mutex::default(),
            None,
            None,
            &mut Packed::default(),
        );
        mode(0o755).expect("open again");
        if shut_to_us {
            // 300 counted of the 400 there: one goes, where two would if it were counted.
            assert_eq!(pass.gone.len(), 1, "the shut recording was counted");
            assert!(a.join(seg(2)).exists());
            let failed = pass.failed.expect("the failure is not said");
            assert!(failed.starts_with(&shut.display().to_string()), "{failed}");
        }
    }

    #[test]
    fn a_lease_refused_for_want_of_one_is_a_failure_and_a_writer_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("last.seg");
        let writer = fs::File::create(&path).unwrap();
        let reader = || fs::File::open(&path).unwrap();
        assert!(!no_writer(&reader()).expect("a writer is an answer"));
        drop(writer);
        assert!(no_writer(&reader()).expect("no writer"));

        // The kernel refuses a lease on a file of another user's to one without the
        // capability: a refusal that is not a writer, as a filesystem's is.
        if !rustix::process::geteuid().is_root() {
            let refused = no_writer(&fs::File::open("/proc/version").unwrap()).unwrap_err();
            assert!(refused.to_string().contains("no read lease"), "{refused}");
        }
    }

    #[test]
    fn a_full_disk_costs_a_marker_its_reason_and_nothing_else() {
        // `/dev/full` answers every write as a full disk does.
        let mut full = fs::File::options()
            .write(true)
            .open("/dev/full")
            .expect("/dev/full");
        reason(&mut full, "retention at 7: over the raw cap\n").expect("a full disk is no failure");
        // Any other failure is one: this file is not open for writing.
        let data = tempfile::tempdir().expect("tempdir");
        let path = data.path().join("1.expired");
        fs::write(&path, b"").expect("marker");
        let mut shut = fs::File::open(&path).expect("read only");
        reason(&mut shut, "why\n").expect_err("a marker that cannot be written");
        // And with room the reason is there.
        let mut marker = fs::File::create(&path).expect("marker");
        reason(&mut marker, "why\n").expect("written");
        assert_eq!(fs::read_to_string(&path).expect("read"), "why\n");
    }

    #[test]
    #[ignore = "needs TTX_FULL_DIR: a writable directory on a small filesystem of its own, which it fills"]
    fn a_segment_expires_on_a_filesystem_with_no_room() {
        use std::io::Write;
        let dir = PathBuf::from(std::env::var_os("TTX_FULL_DIR").expect("TTX_FULL_DIR"));
        let raw = dir.join(seg(1));
        fs::write(&raw, vec![7u8; 8192]).expect("segment");
        let mut filler = fs::File::create(dir.join("filler")).expect("filler");
        for chunk in [vec![7u8; 4096], vec![7u8; 1]] {
            while filler.write_all(&chunk).is_ok() {}
        }
        fs::write(dir.join("probe"), b"x").expect_err("the filesystem still has room");
        expire(&raw, "retention at 7: over the raw cap\n").expect("expire with no room");
        assert!(!raw.exists(), "the segment stayed");
        let why = fs::read_to_string(dir.join(expired(1))).expect("the marker");
        eprintln!("marker holds {} bytes", why.len());
    }

    #[test]
    fn a_segment_that_went_before_its_expiry_failed_is_not_counted_as_kept() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2, 3], 100);
        rendered(data.path(), "A", 2);
        // The segment is unlinked, and then its index cannot be: a directory has the name.
        fs::create_dir(a.join(seg(1)).with_extension("idx")).expect("in the index's way");
        let policy = Policy {
            raw_cap: 250,
            runs_cap: RUN_CAP,
            ..Policy::default()
        };
        let pass = evict(
            data.path(),
            &policy,
            7,
            &Mutex::default(),
            None,
            None,
            &mut Packed::default(),
        );
        assert!(!a.join(seg(1)).exists() && a.join(expired(1)).is_file());
        assert!(
            a.join(seg(2)).exists(),
            "the next oldest went for bytes already freed"
        );
        assert_eq!(pass.raw(), 200);
        assert!(pass.failed.is_some(), "the failure is not said");
    }

    #[test]
    fn a_bad_watermark_does_not_make_unlogged_raw_eligible_for_soft_eviction() {
        for value in ["zzzz".to_owned(), seg(99), seg(0)] {
            let data = tempfile::tempdir().unwrap();
            let root = data.path();
            let dir = recording(root, "A", &[1, 2, 3], 100);
            fs::write(dir.join(expired(0)), b"evicted").unwrap();
            let text = root.join("text/terminals/A");
            fs::create_dir_all(&text).unwrap();
            fs::write(text.join(tombstone::RENDERED), &value).unwrap();

            // Between the soft and hard limits only logged text can go.
            let (gone, held) = evict_raw(root, 250, 7, &Mutex::default(), None, None);
            assert!(gone.is_empty(), "watermark {value:?} cost a raw segment");
            assert_eq!(held, 300);
        }
    }

    #[test]
    fn kept_output_needs_the_final_watermark_even_after_all_raw_expires() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let dir = root.join("runs/1000").join(Id::from_u128(1).to_string());
        fs::create_dir_all(&dir).unwrap();
        let mut records = Vec::new();
        piped::encode_into(&mut records, 1, 0, piped::Kind::Data, b"kept");
        piped::encode_into(&mut records, 2, 4, piped::Kind::End, &[]);
        fs::write(piped::path(&dir, 5, 0), &records).unwrap();
        let (pack, id) = packs::place(&dir).unwrap();
        packs::insert(&packs::writer(&pack).unwrap(), &id, 5, 1, 2, &records).unwrap();
        let mut packed = Packed::default();
        packed.refresh(root).unwrap();
        let policy = Policy {
            raw_cap: 10_000,
            kind_caps: [1, 0, 0],
            ..Policy::default()
        };
        let mut held = || {
            let pass = evict(
                root,
                &policy,
                100_000_000_000,
                &Mutex::default(),
                None,
                None,
                &mut packed,
            );
            assert!(pass.pack_failed.is_none(), "{pass:?}");
            pass.output
        };
        let both = 2 * records.len() as u64;
        logged(root, &dir, 1);
        fs::write(dir.join(expired(1)), b"retention").unwrap();
        assert_eq!(held(), both, "the run is open");

        // A hard limit took the last segment before it was rendered.
        fs::write(dir.join(expired(2)), b"retention").unwrap();
        fs::write(dir.join(crate::runs::CLOSED), []).unwrap();
        assert_eq!(held(), both, "only the earlier segment was rendered");
        logged(root, &dir, 2);

        // Simulate a directory entry whose metadata cannot be read.
        std::os::unix::fs::symlink("missing", dir.join(seg(3))).unwrap();
        assert_eq!(held(), both, "the final segment could not be checked");
        fs::remove_file(dir.join(seg(3))).unwrap();
        assert_eq!(held(), 0);
    }

    #[test]
    fn output_after_raw_expiry_needs_a_real_watermark() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let dir = root.join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(crate::runs::CLOSED), []).unwrap();
        let mut output = [false, true].map(|packed| Candidate {
            seg: if packed {
                dir.clone()
            } else {
                dir.join("1-1.out")
            },
            mtime: SystemTime::UNIX_EPOCH,
            bytes: 100,
            rendered: false,
            newest: false,
            copy: false,
            kind: Kind::Pipes,
            output: true,
            packed,
            taken: false,
        });
        let text = root.join("text").join(dir.strip_prefix(root).unwrap());
        fs::create_dir_all(&text).unwrap();
        let marker = text.join(tombstone::RENDERED);
        for value in [String::new(), "zzzz".to_owned(), seg(1)] {
            fs::write(&marker, &value).unwrap();
            check_rendered(root, &mut output, &HashMap::new());
            assert!(output.iter().all(|c| !c.rendered), "unwitnessed {value:?}");
        }
        fs::write(dir.join(expired(1)), b"retention").unwrap();
        check_rendered(root, &mut output, &HashMap::new());
        assert!(output.iter().all(|c| c.rendered));
    }

    #[test]
    fn a_runs_raw_stays_once_its_marker_was_withdrawn_after_it_was_read() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let dir = root.join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&dir).expect("run");
        let raw = dir.join(seg(1));
        fs::write(&raw, b"raw").expect("raw");
        logged(root, &dir, 1);
        let mut read = [Candidate {
            output: false,
            ..selected_output(raw.clone(), 3, SystemTime::UNIX_EPOCH)
        }];
        check_rendered(root, &mut read, &HashMap::new());
        let mut pass = Pass {
            data: root.to_owned(),
            ..Pass::default()
        };

        let marker = root
            .join("text")
            .join(dir.strip_prefix(root).expect("in the store"))
            .join(tombstone::RENDERED);
        let word = fs::read(&marker).expect("marker");
        fs::remove_file(&marker).expect("withdrawn");
        assert!(!pass.went(&read[0], "retention"));
        assert!(raw.exists() && pass.failed.is_none());

        fs::write(&marker, word).expect("indexed again");
        assert!(pass.went(&read[0], "retention"));
        assert!(!raw.exists());
    }

    #[test]
    fn unrendered_raw_waits_until_the_hard_limit() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2, 3], 100);
        let open = Mutex::default();
        // No watermark: 300 held, cap 250, hard 312: nothing goes.
        assert!(
            evict_raw(data.path(), 250, 7, &open, None, None)
                .0
                .is_empty()
        );
        // Cap 200, hard 250: the oldest goes, marked unrendered.
        assert_eq!(
            evict_raw(data.path(), 200, 7, &open, None, None).0,
            vec![(a.join(seg(1)), false)]
        );
        let why = fs::read_to_string(a.join(expired(1))).expect("marker");
        assert!(why.contains("before its text was logged"), "{why}");
    }

    #[test]
    fn retention_can_expire_a_closed_recordings_only_segment() {
        let data = tempfile::tempdir().expect("tempdir");
        let closed_id = Id::from_u128(1).to_string();
        let active_id = Id::from_u128(2);
        let closed = recording(data.path(), &closed_id, &[1], 100);
        let active = recording(data.path(), &active_id.to_string(), &[1], 100);
        rendered(data.path(), &closed_id, 1);
        rendered(data.path(), &active_id.to_string(), 1);
        let owned = data
            .path()
            .join("owned/1000")
            .join(Id::from_u128(3).to_string());
        fs::create_dir_all(&owned).expect("owned recording");
        fs::write(owned.join(seg(1)), [0; 100]).expect("owned segment");
        let open = Mutex::new(HashSet::from([active_id]));

        let (gone, held) = evict_raw(data.path(), 100, 7, &open, None, None);
        assert_eq!(gone, [(closed.join(seg(1)), true)]);
        assert_eq!(
            held, 200,
            "the remaining protected bytes explain the overage"
        );
        assert!(active.join(seg(1)).exists());
        assert!(owned.join(seg(1)).exists());
    }

    #[test]
    fn a_closed_shells_observed_copy_goes_before_anything_held_once() {
        // (closure marker, uid on the daemon's record, start on it, terminal open) -> the copy goes
        let rows: [(&[u8], u32, u64, bool, bool); 5] = [
            (b"", 1000, 77, false, true),
            (tombstone::PRIVATE_INTERRUPTED, 1000, 77, false, false),
            (b"", 1001, 77, false, false),
            // A record that never learnt the proxy's start could be an earlier process at that pid.
            (b"", 1000, 0, false, false),
            (b"", 1000, 77, true, false),
        ];
        for (closure, uid, start, live, copy_goes) in rows {
            let data = tempfile::tempdir().expect("tempdir");
            let root = data.path();
            let (older, twin) = (Id::from_u128(1), Id::from_u128(2));
            let once = recording(root, &older.to_string(), &[1], 100);
            rendered(root, &older.to_string(), 1);
            // Newer than what is held once, and never indexed: it would be the last to go.
            let copy = recording(root, &twin.to_string(), &[0, 1], 50);
            let spool = root.join("owned/1000").join(Id::from_u128(3).to_string());
            fs::create_dir_all(&spool).expect("owned recording");
            fs::write(spool.join(seg(1)), [0; 100]).expect("owned segment");
            fs::write(spool.join(".private-owner"), "boot-1 4242 77\n").expect("binding");
            fs::write(spool.join(tombstone::PRIVATE_CLOSED), closure).expect("closure");
            // The daemon's own record of whose proxy the copy's terminal belonged to.
            let owners = crate::delete::Owners::from([(
                twin.to_string(),
                vec![ttx_frame::v1::Owner {
                    id: twin.to_bytes().to_vec(),
                    uids: vec![uid],
                    how: "exec".into(),
                    proxy_pid: 4242,
                    proxy_start: start,
                    boot_id: "boot-1".into(),
                }],
            )]);
            let open = Mutex::new(if live {
                HashSet::from([twin])
            } else {
                HashSet::new()
            });

            let pass = evict_pass(root, 250, 7, &open, None, Some(&owners));
            // Its other copy is still held, so no promise is broken.
            assert_eq!(pass.capped == Capped::default(), copy_goes);
            let gone: Vec<_> = pass.gone.into_iter().map(|(s, r, _)| (s, r)).collect();
            let want = if copy_goes {
                copy.join(seg(0))
            } else {
                once.join(seg(1))
            };
            assert_eq!(
                gone,
                [(want, true)],
                "{closure:?} uid {uid} start {start} live {live}"
            );
            assert!(spool.join(seg(1)).exists());
            if copy_goes {
                let why = fs::read_to_string(copy.join(expired(0))).expect("marker");
                assert!(why.contains("saved these bytes too"), "{why}");
            }
        }
    }

    #[test]
    fn runs_count_against_the_cap_and_only_a_sealed_one_goes() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let run = |id: u128, sealed: bool| {
            let dir = root.join("runs/1000").join(Id::from_u128(id).to_string());
            fs::create_dir_all(&dir).expect("run");
            fs::write(dir.join(seg(1)), [0; 100]).expect("segment");
            if sealed {
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
            }
            dir
        };
        let (sealed, open_run) = (run(1, true), run(2, false));
        // Not a user's directory: nothing under it is a run, or anything else.
        fs::create_dir_all(root.join("runs/lost+found/x")).expect("stray");
        let open = Mutex::default();
        // Under the cap, both are held and counted.
        assert_eq!(evict_raw(root, 500, 7, &open, None, None), (vec![], 200));
        // Past the hard limit, and still past it with the sealed one gone: that one goes
        // (unlogged, as the indexer has not been here), and the one still written to stays
        // however far over the store is.
        let (gone, held) = evict_raw(root, 50, 8, &open, None, None);
        assert_eq!(gone, [(sealed.join(seg(1)), false)]);
        assert_eq!(held, 100);
        assert!(sealed.join(expired(1)).is_file() && open_run.join(seg(1)).is_file());
        assert_eq!(run_owner(&sealed), Some(1000));
        assert_eq!(run_owner(&root.join("owned/1000/x")), None);
        assert_eq!(run_owner(&root.join("terminals/x")), None);
    }

    #[test]
    fn a_users_runs_past_their_own_cap_go_oldest_first_whatever_the_store_holds() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        // Sparse: a length with nothing behind it, which is all the pass reads.
        let run = |uid: u32, id: u128, sealed: bool| {
            let dir = root
                .join("runs")
                .join(uid.to_string())
                .join(Id::from_u128(id).to_string());
            fs::create_dir_all(&dir).expect("run");
            let segment = fs::File::create(dir.join(seg(1))).expect("segment");
            segment.set_len(RUN_CAP / 3 + 1).expect("length");
            segment
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 + id as u64))
                .expect("mtime");
            if sealed {
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
            }
            dir
        };
        // One user over the cap with two sealed runs and one open; another under it.
        let (oldest, newer, open_run) =
            (run(1000, 1, true), run(1000, 2, true), run(1000, 3, false));
        let other = run(1001, 0, true);
        let before: u64 = 4 * (RUN_CAP / 3 + 1);
        // A cap of zero is none.
        let free = Policy {
            raw_cap: u64::MAX,
            ..Policy::default()
        };
        evict(
            root,
            &free,
            7,
            &Mutex::default(),
            None,
            None,
            &mut Packed::default(),
        );
        assert!(oldest.join(seg(1)).is_file());
        let pass = evict_pass(root, u64::MAX, 7, &Mutex::default(), None, None);
        // Not counted as taken by the raw cap, which the store is nowhere near.
        assert!(pass.gone.is_empty());
        assert_eq!(pass.raw(), before - (RUN_CAP / 3 + 1));
        // Its text goes with it, and is told of too.
        let mut runs_cap = took(What::Raw(Kind::Pipes), 1_001, "retention.runs_cap");
        runs_cap.join(took(What::Text, 1_001, "retention.runs_cap"));
        assert_eq!(pass.capped, runs_cap);
        let why = fs::read_to_string(oldest.join(expired(1))).expect("marker");
        assert!(why.contains("a user's cap for runs"), "{why}");
        // Two of that user's are left, which is under the cap; the other user's is untouched.
        for kept in [&newer, &open_run, &other] {
            assert!(kept.join(seg(1)).is_file(), "{}", kept.display());
        }
    }

    #[test]
    fn a_run_its_users_cap_took_before_it_was_indexed_is_told() {
        let said = |indexed: bool| {
            let data = tempfile::tempdir().expect("tempdir");
            for id in [1, 2] {
                let run = Path::new("runs/1000").join(Id::from_u128(id).to_string());
                let dir = data.path().join(&run);
                fs::create_dir_all(&dir).expect("run");
                fs::write(dir.join(seg(1)), [0; 100]).expect("segment");
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
                if indexed {
                    logged(data.path(), &dir, 1);
                }
            }
            let policy = Policy {
                raw_cap: u64::MAX,
                runs_cap: RUN_FLOOR + 100,
                ..Policy::default()
            };
            let open = Mutex::default();
            let mut packed = Packed::default();
            let pass = evict(data.path(), &policy, 7, &open, None, None, &mut packed);
            assert_eq!(pass.raw(), 100, "one of the two went");
            unindexed_notice(&pass)
        };
        assert_eq!(said(true), None);
        let (count, why) = said(false).expect("a notice");
        assert_eq!(count, 1);
        assert!(
            why.starts_with("1 raw segments of runs past a user's cap"),
            "{why}"
        );
    }

    #[test]
    fn managed_only_segment_expires_after_closure_and_rendering() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let closed = root.join("owned/1000").join(Id::from_u128(4).to_string());
        let active = root.join("owned/1000").join(Id::from_u128(5).to_string());
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
        let pid = std::process::id();
        let start = crate::live::start_ticks(pid).expect("test process start");
        for (dir, producer_start) in [(&closed, start + 1), (&active, start)] {
            fs::create_dir_all(dir).expect("recording directory");
            fs::write(dir.join(seg(1)), [0; 100]).expect("owned segment");
            fs::write(
                dir.join(".private-owner"),
                format!("{} {pid} {producer_start}\n", boot.trim()),
            )
            .expect("binding");
        }
        let open = Mutex::default();
        assert!(evict_raw(root, 170, 7, &open, None, None).0.is_empty());
        assert!(closed.join(tombstone::PRIVATE_CLOSED).is_file());
        assert!(!active.join(tombstone::PRIVATE_CLOSED).exists());

        for dir in [&closed, &active] {
            let text = root
                .join("text")
                .join(dir.strip_prefix(root).expect("owned path"));
            fs::create_dir_all(&text).expect("text directory");
            fs::write(text.join(tombstone::RENDERED), seg(1)).expect("watermark");
        }
        let (gone, held) = evict_raw(root, 170, 8, &open, None, None);
        assert_eq!(gone, [(closed.join(seg(1)), true)]);
        assert_eq!(held, 100);
        assert!(closed.join(expired(1)).is_file());
        assert!(active.join(seg(1)).is_file());
    }

    /// Segments of `len` bytes in `dir`, last written `at` seconds after the epoch and on.
    fn segments(dir: &Path, segs: &[u128], len: usize, at: u64) {
        fs::create_dir_all(dir).expect("mkdir");
        for (i, s) in segs.iter().enumerate() {
            let f = fs::File::create(dir.join(seg(*s))).expect("segment");
            f.set_len(len as u64).expect("length");
            f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(at + i as u64))
                .expect("mtime");
        }
    }

    /// The indexer's watermark for the recording `dir`, through `upto`.
    fn logged(data: &Path, dir: &Path, upto: u128) {
        let t = data
            .join("text")
            .join(dir.strip_prefix(data).expect("in the store"));
        fs::create_dir_all(&t).expect("mkdir");
        fs::write(t.join(tombstone::RENDERED), seg(upto)).expect("watermark");
    }

    /// A closed recording of each kind, its one segment logged, written `at` seconds in.
    fn one_of_each(data: &Path, at: [u64; 3]) -> [PathBuf; 3] {
        let run = data.join("runs/1000").join(Id::from_u128(1).to_string());
        let pty = data.join("terminals").join(Id::from_u128(2).to_string());
        let shell = data.join("owned/1000").join(Id::from_u128(3).to_string());
        for (dir, at) in [&run, &pty, &shell].into_iter().zip(at) {
            segments(dir, &[1], 100, at);
            logged(data, dir, 1);
        }
        fs::write(run.join(crate::runs::CLOSED), b"").expect("sealed");
        fs::write(shell.join(tombstone::PRIVATE_CLOSED), b"").expect("closed");
        [run, pty, shell]
    }

    #[test]
    fn a_recording_is_of_the_kind_its_place_and_owner_record_say() {
        let data = Path::new("/store");
        let terminals = data.join("terminals");
        let record = |proxy_pid| ttx_frame::v1::Owner {
            uids: vec![1000],
            how: "exec".into(),
            proxy_pid,
            ..Default::default()
        };
        let owners = crate::delete::Owners::from([
            ("SHELL".to_owned(), vec![record(4242)]),
            ("PTY".to_owned(), vec![record(0)]),
        ]);
        for (dir, with, without) in [
            ("runs/1000/R", Kind::Pipes, Kind::Pipes),
            ("owned/1000/S", Kind::Shells, Kind::Shells),
            ("terminals/SHELL", Kind::Shells, Kind::Ptys),
            ("terminals/PTY", Kind::Ptys, Kind::Ptys),
            ("terminals/UNKNOWN", Kind::Ptys, Kind::Ptys),
        ] {
            let dir = data.join(dir);
            assert_eq!(kind_of(&dir, &terminals, Some(&owners)), with, "{dir:?}");
            assert_eq!(kind_of(&dir, &terminals, None), without, "{dir:?}");
        }
    }

    #[test]
    fn a_kind_over_its_own_cap_gives_up_its_oldest_and_leaves_older_of_other_kinds() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let [_, _, shell] = one_of_each(root, [500, 600, 100]);
        let pty = root.join("terminals").join(Id::from_u128(9).to_string());
        segments(&pty, &[1, 2], 100, 1_000);
        logged(root, &pty, 2);
        let policy = Policy {
            raw_cap: 10_000,
            kind_caps: [0, 150, 0],
            ..Policy::default()
        };
        let pass = evict(
            root,
            &policy,
            7,
            &Mutex::default(),
            None,
            None,
            &mut Packed::default(),
        );
        // Ptys hold 300: the oldest pty goes, then the next, while the older shell stays.
        let first = root.join("terminals").join(Id::from_u128(2).to_string());
        assert_eq!(
            pass.gone,
            [
                (first.join(seg(1)), true, Kind::Ptys),
                (pty.join(seg(1)), true, Kind::Ptys)
            ]
        );
        assert_eq!(pass.held, [100, 100, 100]);
        let ptys_cap = took(What::Raw(Kind::Ptys), 1_000, "retention.ptys.cap");
        assert_eq!(pass.capped, ptys_cap);
        let why = fs::read_to_string(pty.join(expired(1))).expect("marker");
        assert!(why.contains("over the ptys cap of 150 bytes"), "{why}");
        assert!(shell.join(seg(1)).is_file());
    }

    #[test]
    fn over_the_raw_cap_pipes_go_before_ptys_before_shells_whatever_their_age() {
        for (cap, left) in [(200, [false, true, true]), (100, [false, false, true])] {
            let data = tempfile::tempdir().expect("tempdir");
            // The shell is oldest and the run newest.
            let dirs = one_of_each(data.path(), [3_000, 2_000, 1_000]);
            let pass = evict(
                data.path(),
                &Policy {
                    raw_cap: cap,
                    ..Policy::default()
                },
                7,
                &Mutex::default(),
                None,
                None,
                &mut Packed::default(),
            );
            let kept = dirs.map(|dir| dir.join(seg(1)).is_file());
            assert_eq!(kept, left, "cap {cap}: {:?}", pass.gone);
        }
    }

    #[test]
    fn kind_caps_keep_every_protection_and_never_take_unlogged_text() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let live = Id::from_u128(5);
        let open_pty = root.join("terminals").join(live.to_string());
        segments(&open_pty, &[1, 2], 100, 1_000);
        logged(root, &open_pty, 2);
        let unlogged = root.join("terminals").join(Id::from_u128(6).to_string());
        segments(&unlogged, &[1, 2], 100, 2_000);
        // A run still written to, and a shell whose proxy has not closed it.
        let run = root.join("runs/1000").join(Id::from_u128(7).to_string());
        segments(&run, &[1], 100, 500);
        logged(root, &run, 1);
        let shell = root.join("owned/1000").join(Id::from_u128(8).to_string());
        segments(&shell, &[1], 100, 500);
        logged(root, &shell, 1);
        let open = Mutex::new(HashSet::from([live]));
        let policy = Policy {
            raw_cap: 10_000,
            kind_caps: [1, 160, 1],
            ..Policy::default()
        };
        // Ptys hold 400 of 160, past their hard limit too: the open one's older segment goes
        // and its newest stays; unlogged text waits for the indexer, or the raw cap's hard
        // limit. The run and the shell, each over a cap of a byte, keep the segments still
        // being written.
        let pass = evict(root, &policy, 7, &open, None, None, &mut Packed::default());
        assert_eq!(pass.gone, [(open_pty.join(seg(1)), true, Kind::Ptys)]);
        for kept in [
            open_pty.join(seg(2)),
            unlogged.join(seg(1)),
            unlogged.join(seg(2)),
            run.join(seg(1)),
            shell.join(seg(1)),
        ] {
            assert!(kept.is_file(), "{}", kept.display());
        }
    }

    #[test]
    fn past_its_kinds_age_a_segment_goes_unless_a_protection_keeps_it() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let day = 86_400;
        let now = 100 * day;
        // An open terminal: its old segment goes, its newest stays however old.
        let live = Id::from_u128(5);
        let open_pty = root.join("terminals").join(live.to_string());
        segments(&open_pty, &[1, 2], 100, day);
        logged(root, &open_pty, 2);
        // A long-lived closed one: only what is past the age goes.
        let long = root.join("terminals").join(Id::from_u128(6).to_string());
        segments(&long, &[1], 100, day);
        segments(&long, &[2], 100, now - 60);
        logged(root, &long, 2);
        // Old, but its text not logged.
        let unlogged = root.join("terminals").join(Id::from_u128(7).to_string());
        segments(&unlogged, &[1], 100, day);
        // A run still written to, and a shell whose proxy has not closed it.
        let run = root.join("runs/1000").join(Id::from_u128(8).to_string());
        segments(&run, &[1], 100, day);
        logged(root, &run, 1);
        let shell = root.join("owned/1000").join(Id::from_u128(9).to_string());
        segments(&shell, &[1], 100, day);
        logged(root, &shell, 1);
        let policy = Policy {
            raw_cap: 10_000,
            kind_max_ages: [day, 30 * day, day],
            ..Policy::default()
        };
        let open = Mutex::new(HashSet::from([live]));
        let now_ns = u128::from(now) * 1_000_000_000;
        let pass = evict(
            root,
            &policy,
            now_ns,
            &open,
            None,
            None,
            &mut Packed::default(),
        );
        assert_eq!((pass.aged, pass.gone.len()), (2, 0));
        let why = fs::read_to_string(long.join(expired(1))).expect("marker");
        assert!(
            why.contains("older than the ptys maximum age of 2592000 seconds"),
            "{why}"
        );
        assert!(open_pty.join(expired(1)).is_file());
        for kept in [
            open_pty.join(seg(2)),
            long.join(seg(2)),
            unlogged.join(seg(1)),
            run.join(seg(1)),
            shell.join(seg(1)),
        ] {
            assert!(kept.is_file(), "{}", kept.display());
        }
    }

    #[test]
    fn a_runs_kept_output_counts_with_pipes_and_goes_under_their_cap_once_finished() {
        use ttx_log::piped::{self, Kind as Part, Record};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let run = root.join("runs/1000").join(Id::from_u128(1).to_string());
        fs::create_dir_all(&run).expect("run");
        // A day old, and what is not finished would be taken for abandoned.
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let output = |cid: u64, end: bool, at: u64| {
            let mut bytes = Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: Part::Data,
                data: vec![b'x'; 200],
            }
            .encode();
            if end {
                bytes.extend(
                    Record {
                        ts_unix_ns: 2,
                        offset: 200,
                        kind: Part::End,
                        data: Vec::new(),
                    }
                    .encode(),
                );
            }
            let path = piped::path(&run, cid, 0);
            fs::write(&path, bytes).expect("output");
            fs::File::options()
                .write(true)
                .open(&path)
                .expect("open")
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(at))
                .expect("mtime");
            path
        };
        // The oldest is still being written: the finished one after it goes instead.
        let (writing, finished) = (output(1, false, now - 300), output(2, true, now - 200));
        segments(&run, &[1], 100, now - 100);
        let policy = Policy {
            raw_cap: 10_000,
            kind_caps: [400, 0, 0],
            kind_max_ages: [1, 0, 0],
            ..Policy::default()
        };
        // Its text is logged with the run's once that is sealed: until then neither cap nor
        // age takes it.
        logged(root, &run, 1);
        let now_ns = u128::from(now) * 1_000_000_000;
        let pass = evict(
            root,
            &policy,
            now_ns,
            &Mutex::default(),
            None,
            None,
            &mut Packed::default(),
        );
        assert!(pass.gone.is_empty() && pass.aged == 0, "{pass:?}");
        fs::write(run.join(crate::runs::CLOSED), b"").expect("sealed");
        let policy = Policy {
            kind_max_ages: [0; 3],
            ..policy
        };
        let pass = evict(
            root,
            &policy,
            7,
            &Mutex::default(),
            None,
            None,
            &mut Packed::default(),
        );
        assert_eq!(pass.gone, [(finished.clone(), true, Kind::Pipes)]);
        assert_eq!(piped::find(&run, 2, 0), piped::Found::Expired);
        assert!(writing.is_file() && run.join(seg(1)).is_file());
        // Not raw: the raw cap neither counts it nor takes it.
        assert_eq!(pass.held, [100, 0, 0]);
        assert!(pass.output > 0);
    }

    #[test]
    fn an_interrupted_eviction_is_finished() {
        let data = tempfile::tempdir().expect("tempdir");
        let a = recording(data.path(), "A", &[1, 2], 10);
        fs::write(a.join(expired(1)), "retention").expect("marker");
        finish(data.path());
        assert!(!a.join(seg(1)).exists());
        assert!(a.join(seg(2)).exists());
    }

    #[test]
    fn sizes_read_with_units() {
        use ttx_log::parse_size;
        assert_eq!(parse_size("20G"), Some(20 << 30));
        assert_eq!(parse_size("512M"), Some(512 << 20));
        assert_eq!(parse_size("100"), Some(100));
        assert_eq!(parse_size("1X"), None);
    }

    #[test]
    fn quota_reserves_an_upload_and_text_waits_for_a_closed_unwritten_log() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let rel = PathBuf::from("owned/1000").join(Id::now().to_string());
        let raw = data.join(&rel);
        let text = data.join("text").join(&rel);
        fs::create_dir_all(&raw).unwrap();
        fs::create_dir_all(&text).unwrap();
        let name = format!("{}.seg", Id::now());
        let seg = raw.join(&name);
        fs::File::create(&seg).unwrap().set_len(8 << 30).unwrap();
        fs::write(text.join(tombstone::RENDERED), &name).unwrap();
        let log = text.join(&name);
        let mut writer = fs::File::create(&log).unwrap();
        std::io::Write::write_all(&mut writer, &[1; 64]).unwrap();
        let open = Mutex::default();
        assert_eq!(
            evict_text(data, 1, 1, &open, &mut Capped::default()).unwrap(),
            (0, 64)
        );
        fs::write(raw.join(tombstone::PRIVATE_CLOSED), b"").unwrap();
        assert_eq!(
            evict_text(data, 1, 1, &open, &mut Capped::default()).unwrap(),
            (0, 64)
        );
        assert_eq!(evict_raw(data, 20 << 30, 1, &open, None, None).1, 0);
        assert!(!seg.exists());
        assert_eq!(
            evict_text(data, 1, 1, &open, &mut Capped::default()).unwrap(),
            (0, 64)
        );
        drop(writer);
        assert_eq!(
            evict_text(data, 1, 1, &open, &mut Capped::default()).unwrap(),
            (1, 0)
        );
        assert!(log.with_extension("expired").exists());
    }

    #[test]
    fn derived_text_past_its_cap_goes_oldest_first_but_never_a_logs_newest() {
        let data = tempfile::tempdir().expect("tempdir");
        let t = data.path().join("text").join("terminals").join("A");
        fs::create_dir_all(&t).expect("mkdir");
        for (i, s) in ["t1", "t2", "t3"].iter().enumerate() {
            let p = t.join(format!("{s}.seg"));
            fs::write(&p, vec![0u8; 100]).expect("write");
            fs::File::options()
                .write(true)
                .open(&p)
                .expect("open")
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(10 + i as u64))
                .expect("mtime");
        }
        let mut capped = Capped::default();
        assert_eq!(
            evict_text(data.path(), 1_000, 7, &Mutex::default(), &mut capped).expect("under"),
            (0, 300)
        );
        assert_eq!(capped, Capped::default());
        assert_eq!(
            evict_text(data.path(), 150, 7, &Mutex::default(), &mut capped).expect("over"),
            (2, 100)
        );
        assert_eq!(capped, took(What::Text, 11, "retention.text_cap"));
        assert!(t.join("t1.expired").exists() && t.join("t2.expired").exists());
        assert!(t.join("t3.seg").exists());
    }

    #[test]
    fn text_that_cannot_expire_is_kept_and_said_and_the_next_oldest_goes() {
        let data = tempfile::tempdir().expect("tempdir");
        let t = data.path().join("text").join("terminals").join("A");
        fs::create_dir_all(&t).expect("mkdir");
        for (i, s) in ["t1", "t2", "t3"].iter().enumerate() {
            let p = t.join(format!("{s}.seg"));
            fs::write(&p, vec![0u8; 100]).expect("write");
            fs::File::options()
                .write(true)
                .open(&p)
                .expect("open")
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(10 + i as u64))
                .expect("mtime");
        }
        // No marker can be made for the oldest: a directory has its name.
        fs::create_dir(t.join("t1.expired")).expect("in the marker's way");
        let error = evict_text(
            data.path(),
            250,
            7,
            &Mutex::default(),
            &mut Capped::default(),
        )
        .expect_err("the stuck segment is said");
        assert!(error.to_string().contains("t1.seg"), "{error}");
        assert!(t.join("t1.seg").exists(), "the stuck segment was not kept");
        assert!(
            t.join("t2.expired").is_file(),
            "the pass stopped at the failure"
        );
    }

    #[test]
    fn a_runs_text_goes_with_its_record_and_no_other_logs_does() {
        let data = tempfile::tempdir().expect("tempdir");
        let segment = Id::now();
        // A recording at `rel` and its text log: two segments of 100 bytes.
        let recording = |rel: &str, closed: bool, raw: &[&str]| {
            let dir = data.path().join(rel).join(Id::now().to_string());
            fs::create_dir_all(&dir).expect("raw");
            if closed {
                fs::write(dir.join(crate::runs::CLOSED), b"").expect("closed");
            }
            for name in raw {
                fs::write(dir.join(name), b"").expect("raw file");
            }
            let text = data
                .path()
                .join("text")
                .join(dir.strip_prefix(data.path()).unwrap());
            fs::create_dir_all(&text).expect("text");
            for name in ["t1.seg", "t2.seg"] {
                fs::write(text.join(name), [0; 100]).expect("text segment");
            }
            text
        };
        let expired = format!("{segment}.expired");
        let kept = format!("{segment}.seg");
        let spent = recording("runs/1000", true, &[&expired, "1-0.expired"]);
        let cases = [
            (
                "a run still written to",
                recording("runs/1000", false, &[&expired]),
            ),
            (
                "a run holding raw",
                recording("runs/1000", true, &[&expired, &kept]),
            ),
            (
                "a run whose output alone expired",
                recording("runs/1000", true, &["1-0.expired"]),
            ),
            (
                "a terminal whose raw expired",
                recording("terminals", true, &[&expired]),
            ),
        ];
        let deleted = recording("runs/1000", true, &[&expired]);
        tombstone::mark(
            &data
                .path()
                .join(deleted.strip_prefix(data.path().join("text")).unwrap()),
            "deleted\n",
        )
        .expect("tombstone");

        // Under the cap, only the spent run's text goes, its newest segment too; and it is
        // not counted as the cap's.
        assert_eq!(
            evict_text(
                data.path(),
                1 << 30,
                7,
                &Mutex::default(),
                &mut Capped::default()
            )
            .expect("pass"),
            (0, 1_000)
        );
        for name in ["t1", "t2"] {
            assert!(!spent.join(format!("{name}.seg")).exists());
            assert!(
                fs::read_to_string(spent.join(format!("{name}.expired")))
                    .expect("marker")
                    .contains("its run's record expired")
            );
        }
        for (case, text) in cases.iter().chain([&("a deleted run", deleted)]) {
            assert!(
                text.join("t1.seg").exists() && text.join("t2.seg").exists(),
                "{case} keeps its text"
            );
        }
    }

    #[test]
    fn a_pass_takes_the_text_of_a_bounded_number_of_expired_runs() {
        let data = tempfile::tempdir().expect("tempdir");
        let segment = Id::now();
        let logs: Vec<_> = (0..=RECORDS_A_PASS)
            .map(|_| {
                let rel = Path::new("runs/1000").join(Id::now().to_string());
                let raw = data.path().join(&rel);
                fs::create_dir_all(&raw).expect("raw");
                fs::write(raw.join(crate::runs::CLOSED), b"").expect("closed");
                fs::write(raw.join(format!("{segment}.expired")), b"").expect("marker");
                let text = data.path().join("text").join(rel);
                fs::create_dir_all(&text).expect("text");
                fs::write(text.join("t1.seg"), [0; 10]).expect("text segment");
                text
            })
            .collect();
        let left = || logs.iter().filter(|t| t.join("t1.seg").exists()).count();
        let open = Mutex::default();
        evict_text(data.path(), 1 << 30, 7, &open, &mut Capped::default()).expect("first pass");
        assert_eq!(left(), 1, "one pass takes {RECORDS_A_PASS} runs");
        evict_text(data.path(), 1 << 30, 7, &open, &mut Capped::default()).expect("second pass");
        assert_eq!(left(), 0, "the next takes the rest");
    }

    #[test]
    fn a_run_whose_text_cannot_expire_keeps_it_and_the_pass_goes_on() {
        let data = tempfile::tempdir().expect("tempdir");
        let segment = Id::now();
        let spent = || {
            let rel = Path::new("runs/1000").join(Id::now().to_string());
            let raw = data.path().join(&rel);
            fs::create_dir_all(&raw).expect("raw");
            fs::write(raw.join(crate::runs::CLOSED), b"").expect("closed");
            fs::write(raw.join(format!("{segment}.expired")), b"").expect("marker");
            let text = data.path().join("text").join(rel);
            fs::create_dir_all(&text).expect("text");
            fs::write(text.join("t1.seg"), [0; 10]).expect("text segment");
            text
        };
        let (stuck, other) = (spent(), spent());
        // What the indexer, which writes here, could leave: a link where the marker goes.
        std::os::unix::fs::symlink("/nonexistent", stuck.join("t1.expired")).expect("link");
        let error = evict_text(
            data.path(),
            1 << 30,
            7,
            &Mutex::default(),
            &mut Capped::default(),
        )
        .expect_err("the stuck run is said");
        assert!(error.to_string().contains("t1.seg"), "{error}");
        assert!(
            stuck.join("t1.seg").exists(),
            "the stuck run keeps its text"
        );
        assert!(
            !other.join("t1.seg").exists(),
            "the other's goes all the same"
        );
    }

    #[test]
    fn old_unfinished_output_only_expires_after_the_run_is_closed() {
        use ttx_log::piped;
        let data = tempfile::tempdir().unwrap();
        let run = data.path().join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&run).unwrap();
        let path = piped::path(&run, 1, 0);
        fs::write(&path, b"unfinished").unwrap();
        fs::File::open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let pass = || {
            expire_kept_output(
                data.path(),
                1,
                0,
                7,
                &Packed::default(),
                &mut None,
                &mut Capped::default(),
            )
            .unwrap()
        };
        assert_eq!(pass(), (0, 0, 10));
        fs::write(run.join(crate::runs::CLOSED), b"").unwrap();
        assert_eq!(pass(), (0, 1, 0));
        assert_eq!(piped::find(&run, 1, 0), piped::Found::Expired);
    }

    fn selected_output(seg: PathBuf, bytes: u64, mtime: SystemTime) -> Candidate {
        Candidate {
            seg,
            mtime,
            bytes,
            rendered: true,
            newest: false,
            copy: false,
            kind: Kind::Pipes,
            output: true,
            packed: false,
            taken: false,
        }
    }

    #[test]
    fn output_that_finishes_after_it_was_selected_gets_a_fresh_age_and_size() {
        use ttx_log::piped;
        let run = tempfile::tempdir().unwrap();
        let mut bytes = Vec::new();
        piped::encode_into(&mut bytes, 1, 0, piped::Kind::Data, b"hi");
        let mut selected = selected_output(
            piped::path(run.path(), 1, 0),
            bytes.len() as u64,
            SystemTime::UNIX_EPOCH,
        );
        let can_expire = |c: &Candidate| may_go(c, run.path(), &Mutex::default(), None);
        piped::encode_into(&mut bytes, 2, 2, piped::Kind::End, &[]);
        fs::write(&selected.seg, &bytes).unwrap();
        assert!(!can_expire(&selected));
        selected.bytes = bytes.len() as u64;
        assert!(!can_expire(&selected), "same length, new modification time");
        selected.mtime = fs::metadata(&selected.seg).unwrap().modified().unwrap();
        assert!(can_expire(&selected));
    }

    #[test]
    fn a_smaller_final_output_does_not_cost_a_newer_recording_its_place() {
        use ttx_log::piped;
        let run = tempfile::tempdir().unwrap();
        let mut outputs = [1, 2].map(|cid| {
            let mut bytes = Vec::new();
            piped::encode_into(&mut bytes, 1, 0, piped::Kind::Data, &[0; 52]);
            piped::encode_into(&mut bytes, 2, 52, piped::Kind::End, &[]);
            let path = piped::path(run.path(), cid, 0);
            fs::write(&path, &bytes).unwrap();
            let time = path.metadata().unwrap().modified().unwrap();
            selected_output(path, bytes.len() as u64, time)
        });
        let mut shorter = Vec::new();
        piped::encode_into(&mut shorter, 3, 0, piped::Kind::Data, b"hi");
        piped::encode_into(&mut shorter, 4, 2, piped::Kind::End, &[]);
        fs::write(&outputs[0].seg, shorter).unwrap();
        let mut pass = Pass {
            output: 200,
            ..Default::default()
        };
        take(
            &mut outputs,
            Some(Kind::Pipes),
            160,
            &mut pass,
            run.path(),
            &Mutex::default(),
            9,
        );
        assert!(outputs.iter().all(|c| c.seg.is_file()));
        assert_eq!(pass.output, 150);
        assert!(pass.gone.is_empty());
    }

    #[test]
    fn output_pressure_does_not_expire_an_end_marker_inside_live_payload() {
        use ttx_log::piped::{self, Kind, Record};
        let data = tempfile::tempdir().unwrap();
        let run = data.path().join("runs/1000").join(Id::now().to_string());
        fs::create_dir_all(&run).unwrap();
        let path = piped::path(&run, 1, 0);
        let pass = || {
            expire_kept_output(
                data.path(),
                1,
                0,
                7,
                &Packed::default(),
                &mut None,
                &mut Capped::default(),
            )
            .unwrap()
        };
        let end = Record {
            ts_unix_ns: 2,
            offset: piped::HEADER as u64,
            kind: Kind::End,
            data: Vec::new(),
        }
        .encode();
        let mut bytes = Record {
            ts_unix_ns: 1,
            offset: 0,
            kind: Kind::Data,
            data: end.clone(),
        }
        .encode();
        fs::write(&path, &bytes).unwrap();
        assert_eq!(pass(), (0, 0, bytes.len() as u64));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        bytes.extend(end);
        fs::write(&path, bytes).unwrap();
        assert_eq!(pass(), (0, 1, 0));
        assert_eq!(piped::find(&run, 1, 0), piped::Found::Expired);
    }

    #[test]
    fn a_users_oldest_finished_output_goes_past_their_cap_and_says_so() {
        use ttx_log::piped::{self, Kind, Record};
        let data = tempfile::tempdir().expect("tempdir");
        let run = data.path().join("runs/1000/01JRUN0000000000000000000A");
        fs::create_dir_all(&run).expect("run");
        let file = |cid: u64, end: bool| {
            let mut bytes = Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: Kind::Data,
                data: vec![b'x'; 100],
            }
            .encode();
            if end {
                bytes.extend(
                    Record {
                        ts_unix_ns: 2,
                        offset: 100,
                        kind: Kind::End,
                        data: Vec::new(),
                    }
                    .encode(),
                );
            }
            fs::write(piped::path(&run, cid, 0), bytes).expect("write");
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        // The oldest is still being written: the next oldest goes instead.
        file(1, false);
        file(2, true);
        file(3, true);
        let second = piped::path(&run, 2, 0);
        let written = fs::metadata(&second).and_then(|m| m.modified());
        let mut capped = Capped::default();
        let (_, gone, held) = expire_kept_output(
            data.path(),
            300,
            0,
            7,
            &Packed::default(),
            &mut None,
            &mut capped,
        )
        .expect("evict");
        assert_eq!(gone, 1);
        let mut taken = Capped::default();
        taken.took(What::Output, written.expect("time"), "retention.output_cap");
        assert_eq!(capped, taken);
        assert!(piped::path(&run, 1, 0).exists() && !piped::path(&run, 2, 0).exists());
        assert_eq!(piped::find(&run, 2, 0), piped::Found::Expired);
        assert_eq!(held, 124 + 148);

        // The oldest finished one cannot go (a directory has its marker's name): the next does.
        file(4, true);
        fs::create_dir(tombstone::expired_marker(&piped::path(&run, 3, 0))).expect("in the way");
        let error = expire_kept_output(
            data.path(),
            300,
            0,
            7,
            &Packed::default(),
            &mut None,
            &mut Capped::default(),
        )
        .expect_err("the stuck output is said");
        assert!(
            error
                .to_string()
                .contains(&piped::path(&run, 3, 0).display().to_string())
        );
        assert!(piped::path(&run, 3, 0).exists() && !piped::path(&run, 4, 0).exists());
    }

    #[test]
    fn kept_output_past_its_age_goes_whatever_room_the_cap_has() {
        use ttx_log::piped::{self, Kind, Record};
        let data = tempfile::tempdir().expect("tempdir");
        let run = data.path().join("runs/1000/01JRUN0000000000000000000A");
        fs::create_dir_all(&run).expect("run");
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("clock");
        let file = |cid: u64, ago: u64| {
            let mut bytes = Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: Kind::Data,
                data: vec![b'x'; 100],
            }
            .encode();
            bytes.extend(
                Record {
                    ts_unix_ns: 2,
                    offset: 100,
                    kind: Kind::End,
                    data: Vec::new(),
                }
                .encode(),
            );
            let path = piped::path(&run, cid, 0);
            fs::write(&path, bytes).expect("write");
            fs::File::options()
                .write(true)
                .open(&path)
                .expect("open")
                .set_modified(SystemTime::UNIX_EPOCH + now - Duration::from_secs(ago))
                .expect("mtime");
        };
        file(1, 3 * 3600);
        file(2, 60);
        let pass = |age| {
            expire_kept_output(
                data.path(),
                1 << 30,
                age,
                now.as_nanos(),
                &Packed::default(),
                &mut None,
                &mut Capped::default(),
            )
            .expect("expire")
        };
        // No age: nothing goes under the cap.
        assert_eq!((pass(0).0, pass(0).1), (0, 0));
        // Two hours: the older goes by age, not by the cap, and the newer stays.
        let (aged, capped, held) = pass(2 * 3600);
        assert_eq!((aged, capped), (1, 0));
        assert_eq!(piped::find(&run, 1, 0), piped::Found::Expired);
        assert!(piped::path(&run, 2, 0).exists());
        assert_eq!(held, 148);
    }

    #[test]
    fn a_runs_packed_output_past_its_age_goes_and_a_cap_of_zero_takes_none() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let run = |n: u64, ended_ns: u64| {
            let dir = root
                .join("runs/1000")
                .join(Id::from_parts(n, n.into()).to_string());
            fs::create_dir_all(&dir).expect("run");
            let (pack, id) = packs::place(&dir).expect("place");
            let records = piped::Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: piped::Kind::End,
                data: vec![b'x'; 200],
            }
            .encode();
            let db = packs::writer(&pack).expect("writer");
            packs::insert(&db, &id, 5, 0, ended_ns, &records).expect("insert");
            (dir, records.len() as u64)
        };
        let hour = 3_600_000_000_000_u64;
        let now = 4 * hour;
        let (old, old_bytes) = run(1, now - 3 * hour);
        let (new, bytes) = run(2, now - hour / 60);
        let (edge, edge_bytes) = run(3, now - 2 * hour);
        let now = u128::from(now);
        let mut packed = Packed::default();
        packed.refresh(root).expect("count");
        let total = old_bytes + edge_bytes + bytes;
        assert_eq!(
            expire_kept_output(
                root,
                total,
                10_800,
                now,
                &packed,
                &mut None,
                &mut Capped::default()
            )
            .unwrap(),
            (0, 0, total)
        );

        // With no cap at all, the age alone asks: the older run's output goes, the newer stays.
        assert_eq!(
            expire_kept_output(
                root,
                0,
                7200,
                now,
                &packed,
                &mut None,
                &mut Capped::default()
            )
            .expect("expire"),
            (1, 0, edge_bytes + bytes)
        );
        assert_eq!(piped::find(&old, 5, 0), piped::Found::Expired);
        assert!(matches!(piped::find(&edge, 5, 0), piped::Found::Piped(_)));

        // Exactly at the age boundary, the run can still go for space.
        packed.refresh(root).unwrap();
        assert_eq!(
            expire_kept_output(
                root,
                edge_bytes + bytes - 1,
                7200,
                now,
                &packed,
                &mut None,
                &mut Capped::default()
            )
            .unwrap(),
            (0, 1, bytes)
        );
        assert_eq!(piped::find(&edge, 5, 0), piped::Found::Expired);
        assert!(matches!(piped::find(&new, 5, 0), piped::Found::Piped(_)));
    }

    #[test]
    fn interrupted_packing_does_not_cost_an_older_run_its_output_under_either_cap() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let run = |n| {
            let dir = root.join("runs/1000").join(Id::from_u128(n).to_string());
            segments(&dir, &[1], 100, 95);
            logged(root, &dir, 1);
            fs::write(dir.join(crate::runs::CLOSED), b"").unwrap();
            dir
        };
        let older = run(1);
        let mixed = run(2);
        let insert = |dir: &Path, slot, seconds: u64| {
            let end = seconds * 1_000_000_000;
            let mut records = Vec::new();
            piped::encode_into(&mut records, end - 1, 0, piped::Kind::Data, b"kept");
            piped::encode_into(&mut records, end, 4, piped::Kind::End, &[]);
            let (pack, id) = packs::place(dir).unwrap();
            packs::insert(&packs::writer(&pack).unwrap(), &id, 5, slot, end, &records).unwrap();
            records
        };
        insert(&older, 0, 1);
        insert(&mixed, 1, 2);

        // The packer committed both slots but unlinked only stderr.
        let records = insert(&mixed, 0, 90);
        let loose = piped::path(&mixed, 5, 0);
        fs::write(&loose, &records).unwrap();
        let now = 100_000_000_000;
        let mut packed = Packed::default();
        packed.refresh(root).unwrap();
        let check = |packed: &mut Packed, destinations: u64| {
            let output = records.len() as u64 * destinations;
            let policy = Policy {
                raw_cap: 10_000,
                kind_caps: [200 + output, 0, 0],
                ..Policy::default()
            };
            let open = Mutex::default();
            let pass = evict(root, &policy, now, &open, None, None, packed);
            assert!(pass.gone.is_empty(), "{pass:?}");
            assert!(pass.pack_failed.is_none(), "{pass:?}");
            assert_eq!(pass.output, output);
            let mut failed = None;
            let kept = expire_kept_output(
                root,
                output,
                0,
                now,
                packed,
                &mut failed,
                &mut Capped::default(),
            )
            .unwrap();
            assert_eq!(kept, (0, 0, output));
            assert!(failed.is_none(), "{failed:?}");
            for (dir, slot) in [(&older, 0), (&mixed, 1)] {
                assert!(matches!(piped::find(dir, 5, slot), piped::Found::Piped(_)));
            }
        };
        check(&mut packed, 3);

        // A later pass sees a marker but the same unchanged pack.
        expire_output(&loose, "expired").unwrap();
        assert_eq!(piped::find(&mixed, 5, 0), piped::Found::Expired);
        check(&mut packed, 2);

        // The expired stdout must not keep older stderr young.
        assert_eq!(
            expire_kept_output(root, 0, 30, now, &packed, &mut None, &mut Capped::default())
                .unwrap(),
            (2, 0, 0)
        );
        assert_eq!(piped::find(&mixed, 5, 1), piped::Found::Expired);
    }

    #[test]
    fn an_unlistable_packed_run_cannot_evict_another_runs_output() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().unwrap();
        let user = data.path().join("runs/1000");
        let old = user.join(Id::from_u128(1).to_string());
        let damaged = user.join(Id::from_u128(2).to_string());
        let other = data.path().join("runs/1001");
        let older = other.join(Id::from_u128(1).to_string());
        let newer = other.join(Id::from_u128(2).to_string());
        fs::create_dir_all(&old).unwrap();
        fs::create_dir_all(&older).unwrap();
        fs::create_dir_all(&newer).unwrap();
        fs::write(&damaged, b"not a directory").unwrap();
        let mut records = Vec::new();
        piped::encode_into(&mut records, 1, 0, piped::Kind::Data, b"kept");
        piped::encode_into(&mut records, 2, 4, piped::Kind::End, &[]);
        for (dir, time) in [(&old, 1), (&damaged, 2), (&older, 1), (&newer, 2)] {
            let (pack, id) = packs::place(dir).unwrap();
            packs::insert(&packs::writer(&pack).unwrap(), &id, 5, 0, time, &records).unwrap();
        }
        let mut packed = Packed::default();
        packed.refresh(data.path()).unwrap();
        let cap = records.len() as u64;
        assert!(
            expire_kept_output(
                data.path(),
                cap,
                0,
                7,
                &packed,
                &mut None,
                &mut Capped::default()
            )
            .is_err()
        );
        assert!(matches!(piped::find(&old, 5, 0), piped::Found::Piped(_)));
        assert_eq!(piped::find(&older, 5, 0), piped::Found::Expired);
        assert!(matches!(piped::find(&newer, 5, 0), piped::Found::Piped(_)));
    }

    #[test]
    fn what_a_run_has_in_its_pack_counts_and_expires_under_both_caps() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let run = |n: u64| {
            let dir = root
                .join("runs/1000")
                .join(Id::from_parts(n, n.into()).to_string());
            fs::create_dir_all(&dir).expect("run");
            let (pack, id) = packs::place(&dir).expect("place");
            let records = piped::Record {
                ts_unix_ns: 1,
                offset: 0,
                kind: piped::Kind::End,
                data: vec![b'x'; 200],
            }
            .encode();
            let db = packs::writer(&pack).expect("writer");
            packs::insert(&db, &id, 5, 0, n, &records).expect("insert");
            fs::File::open(&dir)
                .and_then(|d| d.set_modified(SystemTime::UNIX_EPOCH))
                .expect("stamp");
            (dir, records.len() as u64)
        };
        let ((old, bytes), (new, _)) = (run(1), run(2));
        let mut packed = Packed::default();
        packed.refresh(root).expect("count");
        assert_eq!(packed.runs.get(&old), Some(&(bytes, 1)));

        // A user's cap takes the run that ended first, and the indexer is told.
        let cap = bytes + 1;
        assert_eq!(
            expire_kept_output(root, cap, 0, 7, &packed, &mut None, &mut Capped::default())
                .expect("evict"),
            (0, 1, bytes)
        );
        assert_eq!(piped::find(&old, 5, 0), piped::Found::Expired);
        assert!(matches!(piped::find(&new, 5, 0), piped::Found::Piped(_)));
        let stamp = |dir: &Path| fs::metadata(dir).and_then(|m| m.modified()).expect("stamp");
        assert_ne!(stamp(&old), SystemTime::UNIX_EPOCH);
        assert_eq!(stamp(&new), SystemTime::UNIX_EPOCH);
        packed.refresh(root).expect("count");
        assert_eq!(packed.runs.keys().collect::<Vec<_>>(), [&new]);
        assert_eq!(
            expire_kept_output(root, cap, 0, 7, &packed, &mut None, &mut Capped::default())
                .expect("evict"),
            (0, 0, bytes)
        );

        // The pipes' cap counts it, and takes it once its run is sealed and logged.
        segments(&new, &[1], 100, 50);
        let policy = Policy {
            raw_cap: 10_000,
            kind_caps: [150, 0, 0],
            ..Policy::default()
        };
        let evict =
            |packed: &mut Packed| evict(root, &policy, 7, &Mutex::default(), None, None, packed);
        let pass = evict(&mut packed);
        assert!(pass.gone.is_empty() && pass.output == bytes, "{pass:?}");
        logged(root, &new, 1);
        fs::write(new.join(crate::runs::CLOSED), b"").expect("sealed");
        let pass = evict(&mut packed);
        assert_eq!(pass.gone, [(new.clone(), true, Kind::Pipes)]);
        assert_eq!((pass.output, pass.held), (0, [100, 0, 0]));
        assert_eq!(piped::find(&new, 5, 0), piped::Found::Expired);

        // Its kind's age takes it too, and a pack that cannot be written keeps what it has,
        // says so, and stops nothing else.
        let (aged, _) = run(3 * 3_600_000);
        let (stuck, _) = run(4 * 3_600_000);
        for dir in [&aged, &stuck] {
            segments(dir, &[1], 10, 50);
            logged(root, dir, 1);
            fs::write(dir.join(crate::runs::CLOSED), b"").expect("sealed");
        }
        packed.refresh(root).expect("count");
        let (pack, _) = packs::place(&stuck).expect("place");
        fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        let policy = Policy {
            raw_cap: 10_000,
            kind_max_ages: [1, 0, 0],
            ..Policy::default()
        };
        let now_ns = 1_000_000_000_000_000_000;
        let pass = super::evict(
            root,
            &policy,
            now_ns,
            &Mutex::default(),
            None,
            None,
            &mut packed,
        );
        assert_eq!(piped::find(&aged, 5, 0), piped::Found::Expired);
        assert!(
            pass.pack_failed
                .is_some_and(|said| said.contains("runs/1000"))
        );
        assert_eq!((pass.output, pass.aged), (bytes, 1 + 3), "{:?}", pass.gone);
        // Counted again, it is left out and said; the rest is counted.
        assert!(packed.refresh(root).is_err());
        assert!(packed.runs.is_empty());
    }

    #[test]
    fn short_packing_passes_reach_every_user_and_revisit_unfinished_runs() {
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path().join("runs");
        for name in ["1000/b", "1000/a", "1001/c", "packs/other"] {
            fs::create_dir_all(root.join(name)).expect("run");
        }
        let mut packing = Packing::default();
        let mut visited = Vec::new();
        for turn in 0..4 {
            if turn == 1 {
                fs::create_dir(root.join("1000/new")).expect("new run during round");
            }
            let ready = std::cell::Cell::new(true);
            packing.visit(
                data.path(),
                || ready.get(),
                |run| {
                    visited.push(run.strip_prefix(&root).unwrap().to_owned());
                    ready.set(false);
                },
            );
        }
        assert_eq!(
            visited,
            ["1000/a", "1000/b", "1001/c", "1000/a"].map(PathBuf::from)
        );
    }

    #[test]
    fn ended_output_is_packed_for_as_long_as_a_pass_may_and_a_run_that_fails_stops_no_other() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().expect("tempdir");
        let run = |hours: u64| {
            let dir = data
                .path()
                .join("runs/1000")
                .join(Id::from_parts(hours * 3_600_000, 1).to_string());
            fs::create_dir_all(&dir).expect("run");
            let records =
                [(piped::Kind::Data, &b"kept"[..]), (piped::Kind::End, b"")].map(|(kind, data)| {
                    piped::Record {
                        ts_unix_ns: 1,
                        offset: 0,
                        kind,
                        data: data.to_vec(),
                    }
                });
            let bytes: Vec<u8> = records.iter().flat_map(piped::Record::encode).collect();
            fs::write(piped::path(&dir, 5, 0), bytes).expect("output");
            dir
        };
        let (stuck, old, new) = (run(1), run(2), run(3));
        fs::create_dir_all(data.path().join("runs/packs")).expect("not a user");
        let (pack, _) = packs::place(&stuck).expect("place");
        fs::create_dir_all(pack.parent().expect("dir")).expect("packs");
        fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        let mut owed = packs::Levelling::default();
        let mut packing = Packing::default();
        assert_eq!(
            packing.pack_ended(data.path(), Duration::ZERO, &mut owed, &Packed::default()),
            (0, None)
        );
        let (moved, failed) = packing.pack_ended(
            data.path(),
            Duration::from_secs(60),
            &mut owed,
            &Packed::default(),
        );
        assert_eq!(moved, 2);
        assert!(failed.is_some_and(|said| said.contains("pack ")));
        assert!(piped::path(&stuck, 5, 0).exists());
        for dir in [&old, &new] {
            assert!(!piped::path(dir, 5, 0).exists());
            assert!(matches!(piped::find(dir, 5, 0), piped::Found::Piped(_)));
        }
        let mut packed = Packed::default();
        assert!(packed.refresh(data.path()).is_err());
        assert_eq!(packed.runs.len(), 2);
    }

    #[test]
    fn a_pack_that_cannot_be_counted_is_left_unread_until_it_changes_or_its_time_is_up() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let mut records = Vec::new();
        piped::encode_into(&mut records, 1, 0, piped::Kind::Data, b"kept");
        piped::encode_into(&mut records, 2, 4, piped::Kind::End, &[]);
        let run = |hours: u64| {
            let dir = root
                .join("runs/1000")
                .join(Id::from_parts(hours * 3_600_000, 1).to_string());
            fs::create_dir_all(&dir).expect("run");
            let (pack, id) = packs::place(&dir).expect("place");
            packs::insert(
                &packs::writer(&pack).expect("writer"),
                &id,
                5,
                0,
                2,
                &records,
            )
            .expect("insert");
            (dir, pack)
        };
        let ((good, _), (stuck, pack)) = (run(1), run(2));
        let last_written = |pack: &Path, ago: Duration| {
            fs::File::open(pack)
                .and_then(|f| f.set_modified(SystemTime::now() - ago))
                .expect("stamp");
        };
        let junk = |bytes: &[u8], ago: Duration| {
            fs::write(&pack, bytes).expect("junk");
            last_written(&pack, ago);
        };
        // Whether a count read the pack: one from memory says what memory was made to hold.
        let recounted = |packed: &mut Packed| {
            let said = packed.refresh(root).expect_err("damaged").to_string();
            let read = said != "remembered";
            assert!(read || packed.runs.keys().eq([&good]), "{said}");
            if let Some(aside) = packed.aside.get_mut(&pack) {
                aside.why = "remembered".into();
            }
            read
        };

        // It is read once and then said from memory, by its name: the rest is counted as
        // before.
        junk(
            b"not a database, and long enough to be read as one",
            3 * ASIDE,
        );
        let mut packed = Packed::default();
        let said = packed.refresh(root).expect_err("damaged").to_string();
        assert!(said.contains(pack.to_str().expect("utf-8")), "{said}");
        assert!(recounted(&mut packed));
        assert!(!recounted(&mut packed));
        assert!(!recounted(&mut packed));

        // What ended in its hour is not offered to it.
        let loose = piped::path(&stuck, 6, 0);
        fs::write(&loose, &records).expect("output");
        let mut owed = packs::Levelling::default();
        let within = Duration::from_secs(60);
        assert_eq!(
            Packing::default().pack_ended(root, within, &mut owed, &packed),
            (0, None)
        );

        // Its time up, it is read again, and has failed since it first did; and at once
        // when it has changed, which is a failure of its own.
        let aside = packed.aside.get_mut(&pack).expect("aside");
        aside.read -= ASIDE;
        aside.since = SystemTime::UNIX_EPOCH;
        assert!(recounted(&mut packed));
        assert!(!recounted(&mut packed));
        assert_eq!(packed.aside[&pack].since, SystemTime::UNIX_EPOCH);
        junk(
            b"still not a database, and long enough to be read as one",
            ASIDE / 2,
        );
        assert!(recounted(&mut packed));
        assert!(!recounted(&mut packed));
        assert_ne!(packed.aside[&pack].since, SystemTime::UNIX_EPOCH);

        // Read too soon after its last write, a failure is believed no more than a count
        // would be.
        let aside = packed.aside.get_mut(&pack).expect("aside");
        aside.read = aside.stamp.modified + STILL;
        assert!(recounted(&mut packed));

        // Repaired, it is counted, and its hour's output is packed again.
        fs::remove_file(&pack).expect("remove");
        run(2);
        last_written(&pack, ASIDE);
        packed.refresh(root).expect("count");
        assert!(packed.aside.is_empty());
        assert_eq!(packed.runs.len(), 2);
        assert_eq!(
            Packing::default().pack_ended(root, within, &mut owed, &packed),
            (1, None)
        );
        assert!(!loose.exists());
    }

    #[test]
    fn a_pack_set_aside_goes_whole_once_its_last_write_is_past_the_output_age() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let mut records = Vec::new();
        piped::encode_into(&mut records, 1, 0, piped::Kind::Data, b"kept");
        piped::encode_into(&mut records, 2, 4, piped::Kind::End, &[]);
        let run = |hours: u64| {
            let dir = root
                .join("runs/1000")
                .join(Id::from_parts(hours * 3_600_000, 1).to_string());
            fs::create_dir_all(&dir).expect("run");
            let (pack, id) = packs::place(&dir).expect("place");
            let db = packs::writer(&pack).expect("writer");
            packs::insert(&db, &id, 5, 0, 2, &records).expect("insert");
            (dir, pack)
        };
        let hour = Duration::from_secs(3600);
        let now = SystemTime::now();
        let junk = |pack: &Path, bytes: &[u8]| {
            fs::write(pack, bytes).expect("junk");
            fs::File::open(pack)
                .and_then(|f| f.set_modified(now - 3 * hour))
                .expect("stamp");
        };
        let ((good, kept), (stuck, pack)) = (run(1), run(2));
        fs::File::open(&kept)
            .and_then(|f| f.set_modified(now - 3 * hour))
            .expect("stamp");
        junk(&pack, b"not a database, and long enough to be read as one");
        let mut journal = pack.clone().into_os_string();
        journal.push("-journal");
        let mut packed = Packed::default();
        assert!(packed.refresh(root).is_err());

        // Not while it has failed for less than a pack is set aside for: a failure that
        // passes costs no pack.
        assert_eq!(packed.remove_aged(root, 2 * 3600, now), (Vec::new(), None));
        assert!(packed.refresh(root).is_err());
        let now = now + ASIDE;
        assert_eq!(
            packed.remove_aged(root, 2 * 3600, now - Duration::from_secs(60)),
            (Vec::new(), None)
        );

        // Not with no age, nor before the age; and never a pack that could be counted.
        assert_eq!(packed.remove_aged(root, 0, now), (Vec::new(), None));
        assert_eq!(packed.remove_aged(root, 5 * 3600, now), (Vec::new(), None));
        assert!(pack.exists());

        // Nor one that has changed since it was counted: that is another pack.
        junk(
            &pack,
            b"still not a database, and long enough to be read as one",
        );
        assert_eq!(packed.remove_aged(root, 2 * 3600, now), (Vec::new(), None));
        assert!(pack.exists());

        // Past the age as it was counted, it goes with its journal, and is said by name.
        assert!(packed.refresh(root).is_err());
        assert_eq!(packed.remove_aged(root, 2 * 3600, now), (Vec::new(), None));
        let now = now + ASIDE;
        fs::write(&journal, b"cut short").expect("journal");
        let stamp = |dir: &Path| fs::metadata(dir).and_then(|m| m.modified()).expect("stamp");
        for dir in [&good, &stuck] {
            fs::File::open(dir)
                .and_then(|d| d.set_modified(SystemTime::UNIX_EPOCH))
                .expect("stamp");
        }
        let (gone, failed) = packed.remove_aged(root, 2 * 3600, now);
        assert!(failed.is_none(), "{failed:?}");
        assert!(
            matches!(&gone[..], [why] if why.contains(pack.to_str().expect("utf-8"))),
            "{gone:?}"
        );
        assert!(!pack.exists() && !Path::new(&journal).exists());
        assert!(kept.exists());

        // The indexer is told of its hour's runs, and of no other's.
        assert_ne!(stamp(&stuck), SystemTime::UNIX_EPOCH);
        assert_eq!(stamp(&good), SystemTime::UNIX_EPOCH);
        packed.refresh(root).expect("count");
        assert!(packed.aside.is_empty());
        assert!(packed.runs.keys().eq([&good]));

        // Its hour takes a pack again.
        let loose = piped::path(&stuck, 6, 0);
        fs::write(&loose, &records).expect("output");
        let mut owed = packs::Levelling::default();
        let within = Duration::from_secs(60);
        assert_eq!(
            Packing::default().pack_ended(root, within, &mut owed, &packed),
            (1, None)
        );
    }

    #[test]
    fn output_stays_loose_beside_a_pack_set_aside_and_a_cut_short_writer_sets_none_aside() {
        use ttx_log::{packs, piped};
        let data = tempfile::tempdir().expect("tempdir");
        let root = data.path();
        let mut records = Vec::new();
        piped::encode_into(&mut records, 1, 0, piped::Kind::Data, b"kept");
        piped::encode_into(&mut records, 2, 4, piped::Kind::End, &[]);
        let run = |hours: u64| {
            let dir = root
                .join("runs/1000")
                .join(Id::from_parts(hours * 3_600_000, 1).to_string());
            fs::create_dir_all(&dir).expect("run");
            dir
        };
        let long_ago = |pack: &Path| {
            fs::File::open(pack)
                .and_then(|f| f.set_modified(SystemTime::now() - 3 * ASIDE))
                .expect("stamp");
        };

        // A pack that can be written and not counted: it holds another hour's run.
        let (elsewhere, here) = (run(1), run(2));
        let (pack, _) = packs::place(&here).expect("place");
        let (_, id) = packs::place(&elsewhere).expect("place");
        packs::insert(
            &packs::writer(&pack).expect("writer"),
            &id,
            5,
            0,
            2,
            &records,
        )
        .expect("insert");
        long_ago(&pack);
        let loose = piped::path(&here, 6, 0);
        fs::write(&loose, &records).expect("output");
        let mut packed = Packed::default();
        let said = packed.refresh(root).expect_err("misplaced").to_string();
        assert!(said.contains("misplaced run"), "{said}");
        // The writer's open before the second count changed its stamp, if it changed any.
        long_ago(&pack);
        assert!(packed.refresh(root).is_err());
        let mut owed = packs::Levelling::default();
        let within = Duration::from_secs(60);
        assert_eq!(
            Packing::default().pack_ended(root, within, &mut owed, &packed),
            (0, None)
        );
        assert!(loose.exists());
        fs::remove_file(&pack).expect("remove");
        fs::remove_file(&loose).expect("remove");

        // Mid-transaction, with pages spilled to the file: copied as it stands, the copy is
        // what a killed writer leaves, and reads to no one until a writer opens it.
        let cut = run(3);
        let (path, id) = packs::place(&cut).expect("place");
        let db = packs::writer(&path).expect("writer");
        packs::insert(&db, &id, 5, 0, 2, &records).expect("insert");
        db.execute_batch("pragma cache_size = 5; begin immediate;")
            .expect("begin");
        let big = piped::Record {
            ts_unix_ns: 1,
            offset: 0,
            kind: piped::Kind::End,
            data: vec![b'x'; 4000],
        }
        .encode();
        for cid in 100..400 {
            packs::insert(&db, &id, cid, 0, 2, &big).expect("insert");
        }
        let journal = |pack: &Path| {
            let mut name = pack.to_owned().into_os_string();
            name.push("-journal");
            PathBuf::from(name)
        };
        let crashed = tempfile::tempdir().expect("tempdir");
        let copy = crashed.path().join(path.strip_prefix(root).expect("under"));
        fs::create_dir_all(copy.parent().expect("dir")).expect("packs");
        fs::copy(&path, &copy).expect("pack");
        fs::copy(journal(&path), journal(&copy)).expect("a journal mid-transaction");
        assert!(packs::live(&copy).is_err());
        let mut packed = Packed::default();
        packed.refresh(crashed.path()).expect("count");
        assert!(packed.aside.is_empty());
        let there = crashed.path().join(cut.strip_prefix(root).expect("under"));
        assert_eq!(packed.runs.get(&there), Some(&(records.len() as u64, 2)));
    }

    #[test]
    fn compaction_waits_for_space_and_skips_a_busy_pack_without_stalling_the_next() {
        use ttx_log::packs;
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let make_pack = |hour: u64| {
            let run = root
                .join("runs/1000")
                .join(Id::from_parts(hour * 3_600_000, 1).to_string());
            let (path, id) = packs::place(&run).unwrap();
            let db = packs::writer(&path).unwrap();
            db.execute(
                "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<4096)
                 INSERT INTO output(run,cid,slot,bytes,ended_ns,crc,records)
                 SELECT ?1,i,0,400,i,0,zeroblob(400) FROM ids",
                [id],
            )
            .unwrap();
            packs::expire(&run).unwrap();
            let stamp = SystemTime::UNIX_EPOCH + Duration::from_secs(hour);
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(stamp)
                .unwrap();
            path
        };
        let first = make_pack(1);
        let second = make_pack(2);
        let sizes = || [&first, &second].map(|p| fs::metadata(p).unwrap().len());
        let original = sizes();
        let mut packed = Packed::default();
        packed.refresh(root).unwrap();
        let room = |_: &Path| Some((1 << 30, 1 << 30));
        let start = SystemTime::UNIX_EPOCH + PACK_IDLE;
        packed.compact_one(root, start, room).unwrap();
        assert_eq!(sizes(), original, "the packs are still recent");
        let now = start + EVERY;
        packed.compact_one(root, now, |_| None).unwrap();
        packed
            .compact_one(root, now + EVERY, |_| Some((1, 1 << 30)))
            .unwrap();
        assert_eq!(sizes(), original, "unknown or insufficient free space");

        let reader = packs::writer(&first).unwrap();
        reader
            .execute_batch("BEGIN; SELECT cid FROM output LIMIT 1;")
            .unwrap();
        let later = now + PACK_IDLE + EVERY;
        packed.compact_one(root, later, room).unwrap();
        assert_eq!(sizes(), original, "only the oldest pack gets an attempt");
        reader.execute_batch("COMMIT").unwrap();
        packed.compact_one(root, later + EVERY, room).unwrap();
        assert_eq!(sizes()[0], original[0], "the busy pack waits");
        assert!(sizes()[1] < original[1]);

        // A failed stat must not disarm the retry on an unchanged cached pack.
        drop(reader);
        let missing = first.with_extension("away");
        fs::rename(&first, &missing).unwrap();
        assert!(packed.compact_one(root, later + PACK_IDLE, room).is_err());
        assert_eq!(
            packed.packs[&first].compact_after,
            Some(later + PACK_IDLE * 2)
        );
        fs::rename(&missing, &first).unwrap();
        packed.refresh(root).unwrap();
        packed
            .compact_one(root, later + PACK_IDLE * 2, room)
            .unwrap();
        assert!(sizes()[0] < original[0], "the deferred pack is retried");
    }

    #[test]
    fn a_linked_pack_root_cannot_supply_or_retain_an_expiry_candidate() {
        use ttx_log::packs;
        let data = tempfile::tempdir().unwrap();
        let run = data
            .path()
            .join("runs/1000")
            .join(Id::from_parts(1, 1).to_string());
        let (pack, id) = packs::place(&run).unwrap();
        packs::insert(&packs::writer(&pack).unwrap(), &id, 5, 0, 9, b"records").unwrap();
        let mut packed = Packed::default();
        packed.refresh(data.path()).unwrap();
        assert!(packed.runs.contains_key(&run));
        let root = data.path().join(packs::DIR);
        let other = data.path().join("other");
        fs::rename(&root, &other).unwrap();
        std::os::unix::fs::symlink(&other, &root).unwrap();
        assert!(packed.refresh(data.path()).is_err());
        assert!(packed.runs.is_empty() && packed.packs.is_empty());
    }

    #[test]
    fn a_backup_or_misplaced_pack_never_charges_another_hour() {
        use ttx_log::packs;
        let data = tempfile::tempdir().unwrap();
        let run = data
            .path()
            .join("runs/1000")
            .join(Id::from_parts(1, 1).to_string());
        let (path, id) = packs::place(&run).unwrap();
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        let backup = parent.join("backup.sqlite");
        packs::insert(&packs::writer(&backup).unwrap(), &id, 5, 0, 9, b"leftover").unwrap();
        let mut packed = Packed::default();
        packed.refresh(data.path()).unwrap();
        assert!(packed.runs.is_empty());
        fs::rename(&backup, parent.join("00000001.sqlite")).unwrap();
        assert!(packed.refresh(data.path()).is_err());
        assert!(packed.runs.is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn a_same_time_pack_replacement_cannot_cost_a_run_its_output() {
        use ttx_log::{packs, piped};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let run = |n| root.join("runs/1000").join(Id::from_u128(n).to_string());
        let older = run(1);
        let newer = run(2);
        let (path, first) = packs::place(&older).unwrap();
        let (_, second) = packs::place(&newer).unwrap();
        for dir in [&older, &newer] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(crate::runs::CLOSED), b"").unwrap();
        }
        let write = |path: &Path, bytes| {
            let db = packs::writer(path).unwrap();
            for (id, len, end) in [(first, 52, 10), (second, bytes, 20)] {
                let mut records = Vec::new();
                piped::encode_into(
                    &mut records,
                    end - 1,
                    0,
                    piped::Kind::Data,
                    &vec![b'x'; len],
                );
                piped::encode_into(&mut records, end, len as u64, piped::Kind::End, &[]);
                packs::insert(&db, &id, 5, 0, end, &records).unwrap();
            }
            drop(db);
            fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(100))
                .unwrap();
        };
        write(&path, 152);
        let mut packed = Packed::default();
        packed.refresh(root).unwrap();
        assert_eq!(packed.runs[&newer].0, 200);

        // Even the SQLite file length may be unchanged when the live bytes differ.
        let other = root.join("replacement");
        write(&other, 2);
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            fs::metadata(&other).unwrap().len()
        );
        fs::rename(&other, &path).unwrap();
        packed.refresh(root).unwrap();
        let mut failed = None;
        let kept = expire_kept_output(
            root,
            160,
            0,
            100,
            &packed,
            &mut failed,
            &mut Capped::default(),
        )
        .unwrap();
        assert!(failed.is_none(), "{failed:?}");
        assert_eq!(kept, (0, 0, 150));
        for dir in [&older, &newer] {
            assert!(matches!(piped::find(dir, 5, 0), piped::Found::Piped(_)));
        }
    }

    #[test]
    fn a_pack_is_counted_again_only_when_its_stamp_has_moved() {
        use ttx_log::packs;
        let data = tempfile::tempdir().expect("tempdir");
        let run = data
            .path()
            .join("runs/1000")
            .join(Id::from_parts(1, 1).to_string());
        let (pack, id) = packs::place(&run).expect("place");
        packs::insert(
            &packs::writer(&pack).expect("writer"),
            &id,
            5,
            0,
            9,
            b"records",
        )
        .expect("insert");
        let stamp = |at: u64| {
            fs::File::options()
                .write(true)
                .open(&pack)
                .and_then(|f| f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(at)))
                .expect("stamp");
        };
        stamp(100);
        let mut packed = Packed::default();
        packed.refresh(data.path()).expect("count");
        assert_eq!(packed.runs.get(&run), Some(&(7, 9)));
        let read = SystemTime::UNIX_EPOCH + Duration::from_secs(120);
        packed.packs.get_mut(&pack).unwrap().read = read;
        packed.refresh(data.path()).expect("held");
        assert_eq!(packed.packs[&pack].read, read);
        assert_eq!(packed.runs.get(&run), Some(&(7, 9)));
        stamp(200);
        packed.refresh(data.path()).expect("changed mtime");
        assert_ne!(packed.packs[&pack].read, read);

        // An in-place rewrite can restore the mtime too.
        fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        stamp(200);
        assert!(packed.refresh(data.path()).is_err());
        assert!(packed.runs.is_empty());
    }

    #[test]
    fn a_store_that_has_kept_no_output_holds_none_and_is_no_failure() {
        let data = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            expire_kept_output(
                data.path(),
                300,
                0,
                7,
                &Packed::default(),
                &mut None,
                &mut Capped::default()
            )
            .expect("evict"),
            (0, 0, 0)
        );
    }

    #[test]
    fn quiet_raw_expiry_keeps_the_marker_but_rechecks_rendering_and_late_output() {
        use ttx_log::{packs, piped};
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let run = root.join("runs/1000").join(Id::from_u128(1).to_string());
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join(crate::runs::CLOSED), []).unwrap();
        let marker = run.join(expired(2));
        fs::write(&marker, b"expired").unwrap();
        let (pack, id) = packs::place(&run).unwrap();
        let mut records = Vec::new();
        piped::encode_into(&mut records, 1, 0, piped::Kind::Data, b"kept");
        piped::encode_into(&mut records, 2, 4, piped::Kind::End, &[]);
        packs::insert(&packs::writer(&pack).unwrap(), &id, 5, 0, 2, &records).unwrap();
        let mut packed = Packed::default();
        packed.refresh(root).unwrap();
        let policy = Policy {
            raw_cap: 10_000,
            kind_caps: [1, 0, 0],
            ..Policy::default()
        };
        let scan = |packed: &mut Packed| {
            evict(
                root,
                &policy,
                100_000_000_000,
                &Mutex::default(),
                None,
                None,
                packed,
            )
            .output
        };
        let settle = || {
            fs::File::open(&run)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH)
                .unwrap()
        };
        settle();
        logged(root, &run, 1);
        assert_eq!(scan(&mut packed), records.len() as u64);
        assert_eq!(
            packed.quiet.unchanged(&run),
            Some([].as_slice()),
            "nothing to compress"
        );
        let (files, closed) = packed.quiet.files(&run, Kind::Pipes).unwrap();
        assert!(closed);
        assert_eq!(files, [marker]);
        assert_eq!(scan(&mut packed), records.len() as u64);
        logged(root, &run, 2);
        assert_eq!(scan(&mut packed), 0);

        // Refresh after expiry before testing a late write against a warm cache.
        packed.refresh(root).unwrap();
        settle();
        assert_eq!(scan(&mut packed), 0);
        assert!(packed.quiet.unchanged(&run).is_some());
        let late = piped::path(&run, 5, 1);
        fs::write(&late, &records).unwrap();
        assert!(packed.quiet.unchanged(&run).is_none());
        assert_eq!(
            expire_kept_output(root, 0, 0, 7, &packed, &mut None, &mut Capped::default())
                .unwrap()
                .2,
            records.len() as u64
        );
    }

    #[test]
    fn a_full_quiet_cache_reuses_names_and_drops_stale_entries_after_interruption() {
        let tmp = tempfile::tempdir().unwrap();
        let run = |n| {
            let dir = tmp.path().join(Id::from_u128(n).to_string());
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join(crate::runs::CLOSED), []).unwrap();
            fs::write(dir.join(expired(1)), []).unwrap();
            fs::File::open(&dir)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH)
                .unwrap();
            dir
        };
        let a = run(1);
        let b = run(2);
        let mut quiet = QuietRuns::default();
        quiet.files(&a, Kind::Pipes).unwrap();
        quiet.files(&b, Kind::Pipes).unwrap();
        quiet.finish();
        let stamp = run_stamp(&b).unwrap();
        for i in 2..QuietRuns::LIMIT {
            quiet.0.insert(
                PathBuf::from(i.to_string()),
                QuietRun {
                    stamp,
                    name: None,
                    visited: false,
                },
            );
        }

        let c = run(3);
        quiet.files(&c, Kind::Pipes).unwrap();
        assert!(quiet.unchanged(&c).is_none());
        assert_eq!(quiet.0.len(), QuietRuns::LIMIT);

        // Interrupt the pass after visiting A, then a late file arrives.
        assert_eq!(
            quiet.files(&a, Kind::Pipes).unwrap().0,
            [a.join(expired(1))]
        );
        fs::write(ttx_log::piped::path(&a, 1, 0), b"late").unwrap();
        assert!(quiet.unchanged(&a).is_none());

        for _ in 0..2 {
            assert_eq!(
                quiet.files(&b, Kind::Pipes).unwrap().0,
                [b.join(expired(1))]
            );
            quiet.finish();
        }
        assert_eq!(quiet.0.len(), 1);
        assert!(quiet.unchanged(&b).is_some());
    }

    #[test]
    fn quiet_runs_never_hide_output_markers_or_a_second_raw_name() {
        for names in [
            vec!["5-1.expired".to_string()],
            vec!["invalid.expired".to_string()],
            vec![expired(1), expired(2)],
            vec![seg(1), expired(2)],
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            fs::write(dir.join(crate::runs::CLOSED), []).unwrap();
            for name in &names {
                fs::write(dir.join(name), []).unwrap();
            }
            fs::File::open(dir)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH)
                .unwrap();
            let mut quiet = QuietRuns::default();
            quiet.files(dir, Kind::Pipes).unwrap();
            assert!(quiet.unchanged(dir).is_none(), "{names:?}");
        }
    }

    #[test]
    fn quiet_runs_still_age_and_need_a_current_watermark() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let run = root.join("runs/1000").join(Id::now().to_string());
        segments(&run, &[1], 100, 1);
        fs::write(run.join(crate::runs::CLOSED), b"").unwrap();
        fs::File::open(&run)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let mut policy = Policy {
            raw_cap: 500,
            ..Policy::default()
        };
        policy.kind_max_ages[Kind::Pipes as usize] = 60;
        let mut packed = Packed::default();
        let scan = |packed: &mut Packed, seconds: u128| {
            evict(
                root,
                &policy,
                seconds * 1_000_000_000,
                &Mutex::default(),
                None,
                None,
                packed,
            )
        };
        assert_eq!(scan(&mut packed, 10).raw(), 100);
        assert!(packed.quiet.unchanged(&run).is_some());
        assert_eq!(scan(&mut packed, 61).aged, 0);
        logged(root, &run, 1);
        assert_eq!(scan(&mut packed, 62).aged, 1);
        assert!(packed.quiet.unchanged(&run).is_none());
        assert_eq!(scan(&mut packed, 63).raw(), 0);
    }

    #[test]
    fn late_or_growing_output_never_stays_hidden_by_a_closed_run() {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        let run = root.join("runs/1000").join(Id::now().to_string());
        segments(&run, &[1], 100, 1);
        let settle = || {
            fs::File::open(&run)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH)
                .unwrap()
        };
        let policy = Policy {
            raw_cap: 500,
            ..Policy::default()
        };
        let mut packed = Packed::default();
        let scan =
            |packed: &mut Packed| evict(root, &policy, 7, &Mutex::default(), None, None, packed);
        settle();
        assert_eq!(scan(&mut packed).raw(), 100);
        assert!(packed.quiet.0.is_empty());
        fs::write(run.join(crate::runs::CLOSED), b"").unwrap();
        settle();
        assert_eq!(scan(&mut packed).raw(), 100);
        assert!(packed.quiet.unchanged(&run).is_some());

        let path = ttx_log::piped::path(&run, 1, 0);
        fs::write(&path, b"new").unwrap();
        assert_eq!(
            expire_kept_output(root, 100, 0, 7, &packed, &mut None, &mut Capped::default())
                .unwrap()
                .2,
            3
        );
        assert_eq!(scan(&mut packed).output, 3);
        settle();
        assert_eq!(scan(&mut packed).output, 3);
        assert!(packed.quiet.0.is_empty());
        fs::write(path, b"growing").unwrap();
        assert_eq!(scan(&mut packed).output, 7);
    }

    #[test]
    #[ignore = "measures a minute of quiet retention on 8,000 closed runs"]
    fn quiet_retention_cost() {
        measure_quiet_runs(false);
        measure_quiet_runs(true);
    }

    fn measure_quiet_runs(raw_expired: bool) {
        let data = tempfile::tempdir().unwrap();
        let root = data.path();
        for n in 0..8000 {
            let run = root
                .join("runs/1000")
                .join(Id::from_parts(n, 1).to_string());
            if raw_expired {
                fs::create_dir_all(&run).unwrap();
                fs::write(run.join(expired(1)), b"expired").unwrap();
            } else {
                segments(&run, &[1], 100, 1);
            }
            fs::write(run.join(crate::runs::CLOSED), b"").unwrap();
            logged(root, &run, 1);
            fs::File::open(&run)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH)
                .unwrap();
        }
        let policy = Policy {
            raw_cap: u64::MAX,
            ..Policy::default()
        };
        let mut packed = Packed::default();
        let open = Mutex::default();
        let mut packing = Packing::default();
        let mut removed = ttx_log::packs::Levelling::default();
        for _ in 0..4 {
            let start = std::time::Instant::now();
            assert_eq!(
                packing.pack_ended(root, PACK_WITHIN, &mut removed, &packed),
                (0, None)
            );
            let packed_at = start.elapsed();
            let pass = evict(root, &policy, 7, &open, None, None, &mut packed);
            assert_eq!(pass.raw(), if raw_expired { 0 } else { 800_000 });
            let counted_at = start.elapsed();
            assert_eq!(
                expire_kept_output(root, 100, 0, 7, &packed, &mut None, &mut Capped::default())
                    .unwrap(),
                (0, 0, 0)
            );
            eprintln!(
                "raw_expired={raw_expired}, packing {packed_at:?}, counting {:?}, total {:?}",
                counted_at - packed_at,
                start.elapsed()
            );
        }
    }
}
