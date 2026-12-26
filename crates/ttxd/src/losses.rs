//! What was lost since counting began, by cause, for `ttx status` (POSITIONS P140): every loss
//! rule 1 of `docs/guide/guarantees.md` asks to be counted, over restarts and new hooks alike.
//!
//! [`Tally`] does the counting and touches nothing else. [`Losses`] shares it between the
//! capture loop, retention and the server, and a thread of its own saves it: capture waits for
//! no disk to say what it lost.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ttx_bpf_event as k;

use crate::health::{Health, unix_ns};
use crate::reach::{Broken, Capped, Promise, Reaches};

/// Its name in the data directory.
const FILE: &str = "losses.json";

/// How often what changed is saved: a crash forgets at most this much of what the daemon itself
/// counted. What the kernel counts is read again.
const SAVE_EVERY: Duration = Duration::from_secs(10);

/// Why something was not recorded, or went before it could be searched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cause {
    /// Writes to a terminal missed in whole or in part.
    TerminalWrites,

    /// Process events the kernel's queue had no room for.
    ProcessEvents,

    /// Commands without a terminal whose start was not recorded.
    Commands,

    /// Commands, or processes they started, whose output was not followed.
    Unfollowed,

    /// Destinations of a command's output of which less was kept than is promised.
    CutShort,

    /// Destinations whose end never came: what was last written to them may be missing.
    EndUnknown,

    /// Destinations given up because the store could not take them.
    Unwritten,

    /// Command starts left out because a user had too many runs at once.
    RunLimit,

    /// `ssh` commands not looked at for a script file, or whose script was not kept.
    Scripts,

    /// Records dropped while the store's disk was full or failing.
    Storage,

    /// Times the daemon ended without a clean stop.
    Crash,

    /// Terminal writes read after process events were lost, whose terminal was not certain.
    Uncertain,

    /// Times replaced hooks were unloaded with records still unread.
    Takeover,

    /// Segments a hard limit removed before their text was indexed.
    Unindexed,
}

impl Cause {
    /// As the file and the API say it: never changed, only added to.
    fn name(self) -> &'static str {
        match self {
            Cause::TerminalWrites => "terminal-writes",
            Cause::ProcessEvents => "process-events",
            Cause::Commands => "commands",
            Cause::Unfollowed => "output-unfollowed",
            Cause::CutShort => "output-cut-short",
            Cause::EndUnknown => "output-end-unknown",
            Cause::Unwritten => "output-unwritten",
            Cause::RunLimit => "run-limit",
            Cause::Scripts => "scripts",
            Cause::Storage => "storage",
            Cause::Crash => "crash",
            Cause::Uncertain => "terminal-uncertain",
            Cause::Takeover => "takeover-cut",
            Cause::Unindexed => "unindexed",
        }
    }
}

/// What one cause took.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Total {
    pub(crate) count: u64,

    /// Of those whose size is known.
    #[serde(default)]
    pub(crate) bytes: u64,

    pub(crate) last_ms: u64,
}

/// The kernel's loss counters, which start anew with each load of the hooks.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Counters {
    pub(crate) terminal_writes: u64,
    pub(crate) terminal_bytes: u64,
    pub(crate) process_events: u64,
    pub(crate) commands: u64,
    pub(crate) unfollowed: u64,
}

impl Counters {
    /// Read them from the hooks `cap` holds.
    fn read(cap: &ttx_bpf::Capture) -> Option<Counters> {
        let stat = |i| cap.stat(i).ok();
        Some(Counters {
            terminal_writes: stat(k::STAT_BYTE_DROP)?,
            terminal_bytes: stat(k::STAT_LOST_OUTPUT_BYTES)?,
            process_events: stat(k::STAT_META_DROP)?,
            commands: stat(k::STAT_ARGS_DROP)?,
            unfollowed: stat(k::STAT_OUT_UNFOLLOWED)?,
        })
    }
}

/// Which load of the hooks a reading is of, and the reading.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Seen {
    boot: String,
    byte_map: u32,
    counters: Counters,
}

/// The totals. No clock and no file: a caller says when it is.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Tally {
    pub(crate) since_ms: u64,

    /// By [`Cause::name`]: one a newer daemon counted is kept.
    pub(crate) causes: BTreeMap<String, Total>,

    /// The kernel's counters as last added. None until the first reading, which only says where
    /// counting starts.
    kernel: Option<Seen>,

    /// How far back what is kept reaches, which limits on size decide.
    #[serde(default)]
    reaches: Reaches,
}

impl Tally {
    fn new(now_ms: u64) -> Tally {
        Tally {
            since_ms: now_ms,
            ..Tally::default()
        }
    }

    fn add(&mut self, cause: Cause, count: u64, bytes: u64, now_ms: u64) {
        if count == 0 && bytes == 0 {
            return;
        }
        let total = self.causes.entry(cause.name().to_owned()).or_default();
        total.count = total.count.saturating_add(count);
        total.bytes = total.bytes.saturating_add(bytes);
        total.last_ms = now_ms;
    }

    /// Add what the kernel counted since its last reading. Hooks loaded since then count from
    /// nothing, so all they say is new.
    fn kernel(&mut self, boot: &str, byte_map: u32, now: Counters, now_ms: u64) {
        let before = match &self.kernel {
            None => now,
            Some(seen) if (seen.boot.as_str(), seen.byte_map) == (boot, byte_map) => seen.counters,
            Some(_) => Counters::default(),
        };
        self.kernel = Some(Seen {
            boot: boot.to_owned(),
            byte_map,
            counters: now,
        });
        let since = |f: fn(&Counters) -> u64| f(&now).saturating_sub(f(&before));
        self.add(
            Cause::TerminalWrites,
            since(|c| c.terminal_writes),
            since(|c| c.terminal_bytes),
            now_ms,
        );
        self.add(Cause::ProcessEvents, since(|c| c.process_events), 0, now_ms);
        self.add(Cause::Commands, since(|c| c.commands), 0, now_ms);
        self.add(Cause::Unfollowed, since(|c| c.unfollowed), 0, now_ms);
    }
}

/// How the ages promised hold.
pub(crate) struct Promised {
    /// Zero promises nothing.
    pub(crate) secs: u64,

    /// When what limits on size took was first noted.
    pub(crate) since_ms: u64,

    /// What does not hold.
    pub(crate) broken: Vec<Broken>,
}

/// The totals as every thread adds to them. Its lock is never held over a file.
pub(crate) struct Losses {
    tally: Mutex<Tally>,

    /// Where they are saved, and as they last were.
    saved: Mutex<Option<(PathBuf, Tally)>>,

    /// This boot's id: a map's number means nothing past it.
    boot: Mutex<String>,

    /// The ages promised as of retention's last pass. None before the first.
    promise: Mutex<Option<Promise>>,
}

impl Default for Losses {
    fn default() -> Losses {
        Losses {
            tally: Mutex::new(Tally::new(now_ms())),
            saved: Mutex::default(),
            boot: Mutex::default(),
            promise: Mutex::default(),
        }
    }
}

impl Losses {
    /// Go on from what is saved in `data`, on the boot named `boot`. A file that is missing or does not read starts the
    /// count anew, which `since_ms` says.
    pub(crate) fn open(&self, data: &Path, boot: &str) {
        let path = data.join(FILE);
        let read = fs::read(&path).and_then(|bytes| Ok(serde_json::from_slice(&bytes)?));
        let before: Tally = read.unwrap_or_else(|e: io::Error| {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "ttxd: {}: {e}: what was lost is counted from now",
                    path.display()
                );
            }
            Tally::default()
        });
        if before.since_ms != 0 {
            *lock(&self.tally) = before.clone();
        }
        *lock(&self.saved) = Some((path, before));
        boot.clone_into(&mut lock(&self.boot));
    }

    pub(crate) fn add(&self, cause: Cause, count: u64, bytes: u64) {
        if (count, bytes) == (0, 0) {
            return;
        }
        lock(&self.tally).add(cause, count, bytes, now_ms());
    }

    /// What `counted` holds since the last call, which leaves it empty.
    pub(crate) fn take(&self, cause: Cause, counted: &mut (u64, u64)) {
        let (count, bytes) = std::mem::take(counted);
        self.add(cause, count, bytes);
    }

    /// What the hooks `cap` holds counted since the last reading. One that fails is made up for
    /// by the next.
    pub(crate) fn kernel(&self, cap: &ttx_bpf::Capture) {
        if let Some(now) = Counters::read(cap) {
            lock(&self.tally).kernel(&lock(&self.boot), cap.byte_map_id(), now, now_ms());
        }
    }

    /// Save now what a failure of the daemon after this would otherwise take with it.
    pub(crate) fn keep(&self) {
        if let Err(e) = self.save() {
            eprintln!("ttxd: save what was lost: {e}");
        }
    }

    /// Take in what limits on size took in one pass of retention. What to say of the promises
    /// that broke, if anything.
    pub(crate) fn capped(&self, capped: &Capped, promise: Promise) -> Option<String> {
        let said = lock(&self.tally).reaches.pass(capped, &promise, now_ms());
        *lock(&self.promise) = Some(promise);
        said
    }

    /// How the ages promised hold now. None before retention's first pass.
    pub(crate) fn promised(&self) -> Option<Promised> {
        let promise = (*lock(&self.promise))?;
        let tally = lock(&self.tally);
        Some(Promised {
            secs: promise.age,
            since_ms: tally.reaches.since_ms(),
            broken: tally.reaches.broken(&promise, now_ms()),
        })
    }

    pub(crate) fn totals(&self) -> Tally {
        lock(&self.tally).clone()
    }

    /// Save what changed since the last time. One that fails is tried again at the next.
    pub(crate) fn save(&self) -> io::Result<()> {
        let mut saved = lock(&self.saved);
        let Some((path, before)) = saved.as_mut() else {
            return Ok(());
        };
        let now = self.totals();
        if now != *before {
            replace(path, &serde_json::to_vec(&now)?)?;
            *before = now;
        }
        Ok(())
    }
}

/// Save the totals of `health` as they change, until `stop`: the last save is the caller's.
pub(crate) fn spawn(health: Arc<Health>, stop: &'static AtomicBool) -> io::Result<()> {
    std::thread::Builder::new()
        .name("ttxd-losses".into())
        .spawn(move || {
            let mut said = false;
            while !stop.load(Ordering::SeqCst) {
                match health.losses.save() {
                    Ok(()) => said = false,
                    Err(e) if !said => {
                        eprintln!("ttxd: save what was lost: {e}: tried again until it is");
                        said = true;
                    }
                    Err(_) => {}
                }
                std::thread::sleep(SAVE_EVERY);
            }
        })
        .map(drop)
}

/// A crash leaves the old file or the new one, whole.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let fresh = path.with_extension("json.new");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&fresh)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&fresh, path)?;
    File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

fn now_ms() -> u64 {
    unix_ns() / 1_000_000
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;
    use crate::reach::What;

    fn count(tally: &Tally, cause: Cause) -> (u64, u64, u64) {
        tally
            .causes
            .get(cause.name())
            .map_or((0, 0, 0), |t| (t.count, t.bytes, t.last_ms))
    }

    #[test]
    fn hooks_count_once_over_restarts_and_from_nothing_when_loaded_anew() {
        let lost = |writes, bytes| Counters {
            terminal_writes: writes,
            terminal_bytes: bytes,
            ..Counters::default()
        };
        let mut tally = Tally::new(5);
        // What they counted before anyone kept a total is not since `since_ms`.
        tally.kernel("boot", 7, lost(100, 1000), 10);
        assert!(tally.causes.is_empty());
        tally.kernel("boot", 7, lost(103, 1030), 20);
        assert_eq!(count(&tally, Cause::TerminalWrites), (3, 30, 20));

        // A restart over the same hooks reads the same counters on.
        let saved = serde_json::to_vec(&tally).expect("saved");
        let mut tally: Tally = serde_json::from_slice(&saved).expect("read");
        tally.kernel("boot", 7, lost(103, 1030), 30);
        assert_eq!(count(&tally, Cause::TerminalWrites), (3, 30, 20));

        // Another load, or the same number after a reboot, starts at nothing.
        tally.kernel("boot", 8, lost(2, 5), 40);
        tally.kernel("again", 8, lost(4, 5), 50);
        assert_eq!(count(&tally, Cause::TerminalWrites), (9, 40, 50));
        assert_eq!(tally.since_ms, 5);
    }

    #[test]
    fn totals_outlast_the_daemon_and_a_damaged_file_starts_them_anew() {
        let data = tempfile::tempdir().expect("tempdir");
        let first = Losses::default();
        first.open(data.path(), "boot");
        first.add(Cause::CutShort, 1, 4096);
        first.save().expect("save");
        let since = first.totals().since_ms;

        let second = Losses::default();
        second.open(data.path(), "boot");
        second.add(Cause::CutShort, 1, 1);
        assert_eq!(second.totals().since_ms, since);
        let (cut, bytes, _) = count(&second.totals(), Cause::CutShort);
        assert_eq!((cut, bytes), (2, 4097));

        fs::write(data.path().join(FILE), "{").expect("damage");
        let third = Losses::default();
        third.open(data.path(), "boot");
        assert!(third.totals().causes.is_empty() && third.totals().since_ms >= since);
        third.save().expect("saved over it");
        let read: Tally =
            serde_json::from_slice(&fs::read(data.path().join(FILE)).expect("file")).expect("json");
        assert_eq!(read, third.totals());
    }

    #[test]
    fn a_broken_promise_is_known_after_a_restart_and_not_said_again() {
        let data = tempfile::tempdir().expect("tempdir");
        let promise = Promise {
            age: 86_400,
            max_ages: [0; 3],
            output_max_age: 0,
        };
        let mut capped = Capped::default();
        capped.took(What::Output, SystemTime::now(), "a cap");
        let first = Losses::default();
        first.open(data.path(), "boot");
        assert!(first.promised().is_none());
        assert!(first.capped(&capped, promise).is_some());
        let before = first.promised().expect("a pass was made");
        first.save().expect("save");

        let second = Losses::default();
        second.open(data.path(), "boot");
        assert_eq!(second.capped(&capped, promise), None);
        let after = second.promised().expect("a pass was made");
        assert_eq!(after.since_ms, before.since_ms);
        assert_eq!(after.broken, before.broken);
        assert_eq!(after.broken.len(), 1);
    }

    #[test]
    fn a_save_that_failed_is_made_by_the_next() {
        let data = tempfile::tempdir().expect("tempdir");
        let losses = Losses::default();
        losses.open(data.path(), "boot");
        losses.add(Cause::Storage, 3, 0);
        let blocked = data.path().join("losses.json.new");
        fs::create_dir(&blocked).expect("block the save");
        assert!(losses.save().is_err());
        fs::remove_dir(&blocked).expect("unblock");
        losses.save().expect("save");
        assert!(data.path().join(FILE).exists());
    }
}
