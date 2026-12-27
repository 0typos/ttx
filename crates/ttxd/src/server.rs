//! The control API server: tonic over a Unix socket on its own thread with
//! its own tokio runtime, so the drain loop stays a plain blocking loop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Read};
use std::ops::RangeInclusive;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::Context;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Child;
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};
use ttx_api::index_notice;
use ttx_api::proxy::{COMMIT_RECORDING_ID, RECORDING_ID};
use ttx_api::v1::ttxd_server::{Ttxd, TtxdServer};
use ttx_api::v1::{
    AcquireLockRequest, AttenuateGrantRequest, CheckGrantReply, CheckGrantRequest,
    CommandChangesChildReply, CommandNotice, CommitPrivateSegmentReply,
    CommitPrivateSegmentRequest, DeleteRecordingReply, DeleteRecordingRequest,
    ExportCommandRequest, ExportStoreChunk, ExportStoreRequest, FinishPrivateRecordingReply,
    FinishPrivateRecordingRequest, HealthNotice, IssueGrantRequest, ListGrantsReply,
    ListGrantsRequest, ListMarksReply, ListMarksRequest, ListStoreCommandsReply,
    ListStoreCommandsRequest, ListTerminalsReply, ListTerminalsRequest, LiveOutput, LockReply,
    MuteReply, MuteRequest, PreemptLockRequest, QueueOwnedSpoolReply, QueueOwnedSpoolRequest,
    RecheckIndexReply, RecheckIndexRequest, ReleaseLockReply, ReleaseLockRequest,
    RemoveOutputReply, RemoveOutputRequest, RevokeGrantReply, RevokeGrantRequest,
    SearchGrantedStoreRequest, SearchStoreReply, SearchStoreRequest, SendInputReply,
    SendInputRequest, SetLabelReply, SetLabelRequest, SetMarkReply, SetMarkRequest,
    SetTrackingReply, SetTrackingRequest, StoreHit, Terminal, WatchCommandsRequest,
    WatchHealthRequest, WatchLiveRequest,
};
use ttx_api::v1::{
    GetCallerTerminalReply, GetCallerTerminalRequest, GetStorageRequest, ListRunsReply,
    ListRunsRequest, SetRetentionRequest, StorageStatus,
};
use ttx_api::{ExportFailure, caps};

use ttx_frame::{Message, v1 as frame};
use ttx_id::Id;
use ttx_log::removals::Level;
use ttx_log::tombstone::{expired_marker, is_tombstoned, no_links};

use crate::marks::{Mark, Verb};
use ttx_log::{parse_segment_selection, retained_segments};

use crate::bell::Rung;
use crate::delete::Deleter;
use crate::grants::Proxy;
use crate::live::Live;
use crate::mute::{Launched, Mutes};
use crate::program;
use crate::sockets::Sockets;

#[path = "server/access.rs"]
mod access;
#[path = "server/compact.rs"]
pub(crate) mod compact;
#[path = "server/history.rs"]
mod history;
#[path = "server/keys.rs"]
mod key_rpc;
#[path = "server/owner_cache.rs"]
mod owner_cache;
#[path = "server/run_activity.rs"]
pub(crate) mod run_activity;

use history::{
    HistoryScope, commands_child, live_recording_keys, recording_available, restrict_recording,
    search_child, started_within, user_recording_keys,
};
use ttx_api::v1::{PruneEvent, PruneRecordingsRequest, PruneSummary, PrunedRecording, prune_event};

#[cfg(test)]
use history::{newest_of_each, segments_held, shell_seen};

pub type SharedLive = Arc<Mutex<Live>>;

/// A full queue and an unfinished drain are both safe to retry.
pub const BUSY: &str = "capture is too busy to order the change: nothing changed, try again";

fn control_queue_error<T>(err: std::sync::mpsc::TrySendError<T>) -> Status {
    match err {
        // Attaching clients retry an explicitly busy response.
        std::sync::mpsc::TrySendError::Full(_) => Status::resource_exhausted(BUSY),
        std::sync::mpsc::TrySendError::Disconnected(_) => {
            Status::unavailable("the capture loop has stopped")
        }
    }
}

/// Validate the mode before the request can reach the capture loop.
fn tracking_mode(req: &SetTrackingRequest) -> Result<(), Status> {
    if req.index < -1 {
        return Err(Status::invalid_argument("expected a pts index or -1"));
    }
    if (req.private || req.hold) && (req.index != -1 || req.pause)
        || req.private && (req.hold || req.tracked)
    {
        return Err(Status::invalid_argument(
            "private and hold are separate actions on the caller's own terminal",
        ));
    }
    if req.for_secs > 0 && (!req.pause || req.tracked) {
        return Err(Status::invalid_argument("only a pause can have a duration"));
    }
    Ok(())
}

/// A tracking change for the drain loop, which alone touches the kernel's
/// untracked set: there it is ordered against the bytes around it.
pub struct TrackRequest {
    /// The caller, from its socket credentials.
    pub pid: u32,
    /// How firmly that pid is known to be the process that connected.
    pub peer: PeerPin,
    pub uid: u32,
    /// The pts index asked for, or -1 for the caller's own terminal.
    pub index: i32,
    /// Timed resumes must still refer to the same observed tty lifetime.
    pub expected_terminal: Option<(u64, u64, u32)>,
    pub tracked: bool,
    pub reason: String,
    /// `ttx private`: the terminals it was started from go dark too.
    pub private: bool,
    /// `ttx capture pause`/`resume`: marked `paused`/`resumed`.
    pub pause: bool,
    /// A pause the daemon ends after this many seconds (0: none).
    pub for_secs: u32,
    /// The configured `ttx`, whose detachable proxies darken their clients (none: no
    /// proxy is trusted to).
    pub binary: Option<PathBuf>,
    /// Hold the caller's own terminal dark, or let go of it (see `SetTrackingRequest`).
    pub hold: bool,
    /// The pts indexes changed, target first, or why not.
    pub done: tokio::sync::oneshot::Sender<Result<Vec<i32>, String>>,
}

/// Why a request to type did not end with keys typed and on record.
pub enum TypeError {
    /// Nothing was typed.
    Refused(String),
    /// Keys were typed, and the record of them could not be written.
    Unrecorded(String),
}

/// Keys an administrator sends to an observed terminal. The capture loop
/// types them, so the record of them is ordered against what the terminal
/// said before and says after.
pub struct TypeRequest {
    pub id: Id,
    /// The terminal as the kernel names it, and its pts index.
    pub tty: u64,
    pub index: i32,
    /// Opened on what should be that terminal; the loop has the kernel confirm it.
    pub fd: OwnedFd,
    pub data: Vec<u8>,
    pub uid: u32,
    pub who: String,
    /// The installed `ttx`, to know a proxy by.
    pub binary: PathBuf,
    /// Past this the sender has been told nothing was typed, and nothing is.
    pub deadline: Instant,
    /// How many bytes were handed to the terminal, or why not all were recorded as such.
    pub done: std::sync::mpsc::Sender<Result<u32, TypeError>>,
}

/// A recording level, or whether terminals may be typed into, for the capture loop to put in
/// force and save: there, so the kernel, the store and the saved settings agree.
pub struct LevelRequest {
    pub level: Option<ttx_bpf::Level>,
    pub input: Option<bool>,
    pub done: tokio::sync::oneshot::Sender<Result<LevelState, String>>,
}

/// What is in force once a [`LevelRequest`] is.
pub struct LevelState {
    pub level: ttx_bpf::Level,
    pub input: bool,
    /// The kernel's recording hooks are detached.
    pub detached: bool,
}

pub struct Tracking {
    /// Effective caps and the last completed retention sample.
    pub storage: Arc<Mutex<StorageStatus>>,
    /// Only subscribe here. The capture loop publishes the ordered time.
    pub applied_before: tokio::sync::watch::Sender<u64>,
    /// Read-only creation evidence for terminal listings.
    pub owners: Option<ttx_bpf::loader::PtyOwners>,
    /// What the attached hooks leave out.
    pub coverage: Option<ttx_bpf::loader::Coverage>,
    pub requests: Rung<std::sync::mpsc::SyncSender<TrackRequest>>,
    /// Keys for the capture loop to type into observed terminals, where the daemon allows it.
    pub typing: Option<Rung<std::sync::mpsc::SyncSender<TypeRequest>>>,
    pub observe: Rung<std::sync::mpsc::SyncSender<crate::observed::Request>>,
    /// Grant issues and revocations, for the host segment.
    pub audit: Rung<std::sync::mpsc::Sender<frame::Marker>>,
    /// Owned recordings deleted by their owners.
    pub deleter: Arc<crate::delete::Deleter>,
    /// Closed owned spools waiting for the mirror worker.
    pub pending_spools: Arc<crate::owned::PendingSpools>,
    /// Process watches for managed recordings.
    pub private_watches: Arc<crate::owned::PrivateWatches>,
    /// The recordings the store may still write: never deleted.
    pub open: Arc<Mutex<std::collections::HashSet<ttx_id::Id>>>,
    /// Launchers not to record.
    pub mutes: Arc<Mutex<crate::mute::Mutes>>,
    /// The capture loop's bell, for work it takes from shared state rather than a channel.
    pub bell: crate::bell::Bell,
    /// Root's rules, for listing.
    pub rules: Arc<Mutex<crate::rules::Rules>>,
    /// Open runs and command activity, without walking the store.
    pub run_activity: run_activity::Shared,
    /// Launchers from another boot cannot own a current PID.
    pub boot_id: Arc<str>,
    /// The recording level and whether terminals may be typed into, as root last set them.
    pub settings: Arc<Mutex<crate::settings::Settings>>,
    /// Level changes, for the capture loop, which holds the kernel programs.
    pub levels: Rung<std::sync::mpsc::SyncSender<LevelRequest>>,
    /// Capture-health notices.
    pub health: Arc<crate::health::Health>,
    /// The `ttx` binary searches run in, and the store; none, no search.
    pub search: Option<(std::path::PathBuf, std::path::PathBuf)>,
}

impl Tracking {
    /// Fill the capture fields from the effective settings.
    fn storage_status(&self, mut storage: StorageStatus) -> Result<StorageStatus, Status> {
        let settings = self
            .settings
            .lock()
            .map_err(|_| Status::internal("capture settings lock poisoned"))?;
        storage.level = settings.level.name().to_owned();
        storage.input = settings.input;
        Ok(storage)
    }

    /// Resolve the configured executable for proxy authentication.
    fn proxy_binary(&self) -> Result<PathBuf, Status> {
        self.search
            .as_ref()
            .map(|(binary, _)| binary.clone())
            .or_else(crate::indexer::default_binary)
            .ok_or_else(|| Status::unavailable("this daemon has no configured ttx proxy binary"))
    }
}

/// What a search child reads at most, and writes at most.
const HISTORY_INPUT: usize = 8 << 20;
const HISTORY_OUTPUT: usize = 4 << 20;

/// Concurrent history children and live subscribers have independent budgets.
static HISTORY_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
static COMMAND_WATCHES: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
static LIVE_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
static PRIVATE_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
static STATUS_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
const STATUS_PER_UID: usize = 8;
const STATUS_READERS: usize = 32;
const HISTORY_PER_UID: usize = 2;
const HISTORY_CHILDREN: usize = 6;
const LIVE_PER_UID: usize = 2;
pub const LIVE_STREAMS: usize = 16;

/// Per queue. Eight private scans at the 250 ms budget use two of the
/// attaching client's five seconds, leaving time for drains and proxies.
pub const CONTROL_QUEUE: usize = 8;
/// Private spool commits and finishes: one per uid, a few at once in all.
const PRIVATE_PER_UID: usize = 1;
const PRIVATE_COMMITS: usize = 4;

/// The most changes one command journal page holds.
const WATCH_PAGE: u32 = 50;
/// The length of a command journal cursor.
const CURSOR_LEN: usize = 48;

const HOUR_MS: u64 = 3_600_000;
/// The length of a command id in a journal notice.
const COMMAND_ID_LEN: usize = 16;

/// One UID's place under a resource budget.
struct UserSlot {
    counts: &'static Mutex<HashMap<u32, usize>>,
    uid: u32,
}

impl UserSlot {
    /// Reserve one place if both the caller and the daemon have room.
    fn take(
        counts: &'static Mutex<HashMap<u32, usize>>,
        uid: u32,
        per_uid: usize,
        all: usize,
    ) -> Option<Self> {
        let mut active = counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total: usize = active.values().sum();
        if total >= all || active.get(&uid).copied().unwrap_or(0) >= per_uid {
            return None;
        }
        *active.entry(uid).or_default() += 1;
        Some(Self { counts, uid })
    }

    /// Reserve one place under the shared history process budget.
    fn history(uid: u32) -> Option<Self> {
        Self::take(&HISTORY_RUNNING, uid, HISTORY_PER_UID, HISTORY_CHILDREN)
    }
}

impl Drop for UserSlot {
    fn drop(&mut self) {
        let mut active = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = active.get_mut(&self.uid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.uid);
            }
        }
    }
}

/// The host segments' owner records. The segments only grow, so each is read on from where
/// the last look stopped: a scan of them all on every search or listing would be unbounded
/// work any uid could ask for.
#[derive(Default)]
struct OwnerSegment {
    stopped: u64,
    stamp: Option<owner_cache::Stamp>,
    logical_len: u64,
    records: Vec<crate::delete::OwnerRecord>,
    needs_summary: bool,
}

#[derive(Default)]
struct OwnersCache {
    read: HashMap<PathBuf, OwnerSegment>,
    merged: Arc<crate::delete::Owners>,
    // Invalidation must survive an error partway through the directory walk.
    merged_dirty: bool,
}

static OWNERS: LazyLock<Mutex<OwnersCache>> = LazyLock::new(Default::default);

/// Without a complete scan no observed terminal has a proven owner.
fn owners_cached(data: &Path) -> Arc<crate::delete::Owners> {
    try_owners_cached(data).unwrap_or_default()
}

/// Destructive operations must distinguish missing evidence from a failed scan.
pub(crate) fn try_owners_cached(data: &Path) -> io::Result<Arc<crate::delete::Owners>> {
    refresh_owners(data, false)
}

/// Only the recorder's maintenance thread may leave summaries for a restart.
pub(crate) fn refresh_owners(data: &Path, save: bool) -> io::Result<Arc<crate::delete::Owners>> {
    // Held across the walk: sizes read before another caller advanced the cache would
    // pass for shrunken segments and have them read again from the start.
    let mut cache = OWNERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    read_owners(&mut cache, data, save)
}

/// Refresh every changed segment before publishing an ownership decision.
fn read_owners(
    cache: &mut OwnersCache,
    data: &Path,
    save: bool,
) -> io::Result<Arc<crate::delete::Owners>> {
    let paths = crate::delete::host_segments(data)?;
    let before = cache.read.len();
    cache
        .read
        .retain(|path, _| paths.binary_search(path).is_ok());
    if cache.read.len() != before {
        cache.merged_dirty = true;
    }
    let mut pending = Vec::new();
    for path in &paths {
        let file_id = owner_cache::Stamp::read(path)?;
        let segment = cache.read.entry(path.clone()).or_default();

        // The API may have won the startup race with maintenance. Rebuild
        // its misses from the file before persisting any ownership proof.
        let rebuild_summary = save && segment.needs_summary && segment.stamp == Some(file_id);
        if !rebuild_summary
            && segment.stamp == Some(file_id)
            && segment.stopped >= segment.logical_len
        {
            continue;
        }
        let len = ttx_log::logical_len(path)?;
        let replaced = segment
            .stamp
            .is_some_and(|old| old != file_id && !file_id.extends(old));
        let reset = rebuild_summary || replaced || len < segment.stopped;
        if reset {
            *segment = OwnerSegment::default();
        }

        // A zero-length file still needs a valid header. Retry unfinished
        // frames even when the physical length has not changed.
        if segment.stamp.is_none() || segment.stopped < len {
            pending.push((path, segment.stopped, (file_id, len), None));
        } else {
            segment.stamp = Some(file_id);
            segment.logical_len = len;
        }
        if reset {
            cache.merged_dirty = true;
        }
    }

    // Hash buffers are small. Keep full frame decoding at six readers.
    let cold = pending
        .iter_mut()
        .filter(|(_, offset, ..)| *offset == 0)
        .collect();
    owner_cache::parallel(cold, 12, |(path, _, (stamp, len), result)| {
        *result = stamp.load(path, *len).map(|records| (records, *len));
    });
    let multiple = pending.len() > 1;
    let mut scans = Vec::new();
    for task in &mut pending {
        let (path, offset, _, result) = task;
        cache
            .read
            .get_mut(*path)
            .expect("queued host segment")
            .needs_summary = !save && *offset == 0 && result.is_none();
        if multiple && result.is_none() {
            scans.push(task);
        }
    }
    if scans.len() > 1 {
        owner_cache::parallel(scans, 6, |(path, offset, (stamp, len), result)| {
            *result = stamp.scan(path, *offset, *len, save).ok();
        });
    }

    // Retry failed parallel opens with no other readers competing for file
    // descriptors. Cache successful reads but never serve a partial merge.
    let mut failure = None;
    let mut appended = Vec::new();
    let rebuild =
        cache.merged_dirty || pending.iter().any(|(path, ..)| Some(*path) != paths.last());
    for (path, offset, (file_id, len), result) in pending {
        let (more, at) = match result {
            Some(read) => read,
            None => match file_id.scan(path, offset, len, save) {
                Ok(read) => read,
                Err(error) => {
                    failure.get_or_insert_with(|| {
                        io::Error::other(format!("read {}: {error}", path.display()))
                    });
                    continue;
                }
            },
        };
        let segment = cache.read.get_mut(path).expect("queued host segment");
        if !more.is_empty() {
            if !rebuild {
                appended.extend(more.iter().cloned());
            }
            segment.records.extend(more);
        }
        segment.needs_summary &= at == len;
        segment.stopped = at;
        segment.logical_len = len;
        segment.stamp = Some(file_id);
    }
    if rebuild {
        let mut merged = crate::delete::Owners::default();
        for path in &paths {
            for (id, owner) in &cache.read[path].records {
                merged.entry(id.clone()).or_default().push(owner.clone());
            }
        }
        cache.merged = Arc::new(merged);
        cache.merged_dirty = false;
    } else if !appended.is_empty() {
        let merged = Arc::make_mut(&mut cache.merged);
        for (id, owner) in appended {
            merged.entry(id).or_default().push(owner);
        }
    }
    failure.map_or_else(|| Ok(Arc::clone(&cache.merged)), Err)
}

/// A user's runs are its own by where they are kept: the daemon alone files them.
fn run_keys(data: &Path, uid: u32) -> impl Iterator<Item = String> {
    user_recording_keys(data, "runs", uid, true)
}

/// Only a complete, unanimous set of owner records grants observed access.
fn sole_owner(records: &[frame::Owner], uid: u32) -> bool {
    !records.is_empty() && records.iter().all(|o| crate::delete::sole(o, uid))
}

fn allowed_keys(data: &Path, uid: u32, owners: &crate::delete::Owners) -> Vec<String> {
    let mut keys = allowed_terminal_keys(data, uid, owners);
    keys.extend(run_keys(data, uid));
    keys
}

/// The terminals `uid` may search: its owned ones, and the observed ones
/// every owner record names it alone in; only those still in the store.
fn allowed_terminal_keys(data: &Path, uid: u32, owners: &crate::delete::Owners) -> Vec<String> {
    let mut keys: Vec<_> = user_recording_keys(data, "owned", uid, true).collect();
    keys.extend(
        owners
            .iter()
            .filter(|(id, recs)| {
                sole_owner(recs, uid)
                    && Id::parse_canonical(id).is_some_and(|id| {
                        recording_available(data, &RecordingKey::Observed(id).dir(data))
                    })
            })
            .map(|(id, _)| id.clone()),
    );
    keys
}

/// A command watcher keeps the authenticated peer and its requested scope.
struct CommandWatchAccess {
    uid: u32,
    pid: u32,
    /// The connecting process, held for as long as the watch repeats its authorization.
    peer: PeerPin,
    start: u64,
    grants: Arc<Mutex<crate::grants::Grants>>,
    binary: PathBuf,
    data: PathBuf,
    request: WatchCommandsRequest,
}

impl CommandWatchAccess {
    /// Keep the original process and repeat the ordinary history authorization.
    fn scope(&self) -> Result<HistoryScope, Status> {
        if crate::live::start_ticks(self.pid) != Some(self.start) {
            return Err(Status::permission_denied("the command watcher has ended"));
        }
        match &self.request.token {
            Some(token) => {
                let (uid, id) = grant_recording(&self.grants, token, self.uid, &self.binary)?;
                Ok(HistoryScope::OwnedRecording { uid, id })
            }
            None => owner_history_scope(self.uid, &self.peer, "command changes are watched"),
        }
    }

    /// Read one bounded page. The cursor contains no public journal sequence.
    fn page(&self, after: Option<String>) -> Result<CommandChangesChildReply, Status> {
        let scope = self.scope()?;
        let requested = self.request.recording.as_deref().unwrap_or("");
        let cursor_scope = match scope {
            HistoryScope::OwnedRecording { id, .. } => {
                format!("ttx command watch v1:grant:{}:{id}:{requested}", self.uid)
            }
            _ => format!("ttx command watch v1:owner:{}:{requested}", self.uid),
        };
        let mut keys = scope.keys(&self.data);
        restrict_recording(&self.data, &mut keys, self.request.recording.clone())?;
        let all = keys.is_none();
        let request = ttx_api::v1::SearchChildRequest {
            keys: keys.unwrap_or_default(),
            all,
            limit: WATCH_PAGE,
            command_cursor: after,
            cursor_scope: cursor_scope.into_bytes(),
            ..Default::default()
        };
        let page: CommandChangesChildReply =
            history_child(&self.binary, &self.data, "__watch-commands", &request, None)?;
        if page.resync {
            return Err(Status::failed_precondition(
                "command cursor expired; resync and start without a cursor",
            ));
        }
        if page.cursor.len() != CURSOR_LEN || page.changes.len() > WATCH_PAGE as usize {
            return Err(Status::internal("invalid command journal page"));
        }
        Ok(page)
    }

    /// Recheck the requested recording immediately before yielding a command reference.
    fn permit(&self, notice: &CommandNotice) -> Result<(), Status> {
        let scope = self.scope()?;
        if notice.command_id.is_empty() && notice.recording.is_empty() {
            return Ok(());
        }
        if notice.command_id.len() != COMMAND_ID_LEN || notice.cursor.len() != CURSOR_LEN {
            return Err(Status::internal("invalid command journal notice"));
        }
        let key = RecordingKey::parse(&notice.recording)
            .ok_or_else(|| Status::internal("invalid journal recording"))?;
        let requested = self
            .request
            .recording
            .as_ref()
            .is_none_or(|wanted| *wanted == notice.recording);
        let allowed = match scope {
            HistoryScope::All => true,
            HistoryScope::Owner(uid) => key.owned_by(uid, &self.data),
            HistoryScope::OwnedRecording { uid, id } => key == RecordingKey::Owned(uid, id),
        };
        if !requested || !allowed || !recording_available(&self.data, &key.dir(&self.data)) {
            return Err(Status::failed_precondition(
                "the command watch scope changed; resync and start without a cursor",
            ));
        }
        Ok(())
    }
}

/// Each stream owns only one page. The consumer drives delivery and backpressure.
struct CommandWatch {
    access: Arc<CommandWatchAccess>,
    _slot: UserSlot,
    cursor: Option<String>,
    pending: VecDeque<CommandNotice>,
    initial: bool,
    idle: bool,
    stamp: IndexStamp,
    /// The last early look found nothing, so the next one waits its full time.
    patient: bool,
}

/// What the index's files look like from outside: different once the indexer has written.
type IndexStamp = [Option<(std::time::SystemTime, u64)>; 2];

/// Read the stamp without opening the index. The indexer rewrites
/// `commands-head` when a pass changed a command; an indexer that keeps no
/// such file is watched by its database, which output alone changes too.
/// The flag says the stamp is of commands alone.
fn index_stamp(data: &Path) -> (IndexStamp, bool) {
    let stamp = |name: &str| {
        let file = std::fs::metadata(data.join("index").join(name)).ok()?;
        Some((file.modified().ok()?, file.len()))
    };
    match stamp("commands-head") {
        Some(head) => ([Some(head), None], true),
        None => (["index.sqlite", "index.sqlite-wal"].map(stamp), false),
    }
}

impl CommandWatch {
    /// Fetch only when needed and revalidate each notice at the point of delivery.
    async fn next(mut self) -> Result<Option<(CommandNotice, Self)>, Status> {
        loop {
            if let Some(notice) = self.pending.pop_front() {
                let access = Arc::clone(&self.access);
                let notice = tokio::task::spawn_blocking(move || {
                    access.permit(&notice)?;
                    Ok::<_, Status>(notice)
                })
                .await
                .map_err(|_| Status::internal("command watch authorization failed"))??;
                return Ok(Some((notice, self)));
            }
            let mut early = false;
            if self.idle && self.patient {
                tokio::time::sleep(Duration::from_secs(2)).await;
            } else if self.idle {
                // Ask again as soon as the indexer has written, and every 2 s regardless.
                for _ in 0..100 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    early = index_stamp(&self.access.data).0 != self.stamp;
                    if early {
                        break;
                    }
                }
            }
            let access = Arc::clone(&self.access);
            let after = self.cursor.clone();
            let Some(slot) = UserSlot::history(access.uid) else {
                self.idle = true;
                continue;
            };
            // Taken before the page, so a write during it is asked about next.
            let commands_only;
            (self.stamp, commands_only) = index_stamp(&self.access.data);
            let page = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                access.page(after)
            })
            .await
            .map_err(|_| Status::internal("command journal query failed"))??;
            self.idle = page.changes.is_empty();
            // Where output alone also changes the stamp, do not spawn a query for each write.
            self.patient = early && self.idle && !commands_only;
            self.pending.extend(page.changes);
            if self.initial {
                self.initial = false;
                self.pending.push_front(CommandNotice {
                    cursor: self.cursor.clone().unwrap_or_else(|| page.cursor.clone()),
                    ..Default::default()
                });
            }
            self.cursor = Some(page.cursor);
        }
    }
}

/// Query the sandbox with bounded pipes and keep its spawning thread alive.
/// Follow-up pages share the original request's deadline.
fn history_child<T: Message + Default>(
    binary: &Path,
    data: &Path,
    operation: &str,
    request: &ttx_api::v1::SearchChildRequest,
    deadline: Option<Instant>,
) -> Result<T, Status> {
    let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(5));
    if Instant::now() >= deadline {
        return Err(Status::deadline_exceeded("the history query took too long"));
    }
    if request.encoded_len() > HISTORY_INPUT {
        return Err(Status::resource_exhausted(
            "too many recordings to query at once",
        ));
    }
    let encoded = request.encode_to_vec();
    let mut command = crate::indexer::sandboxed(binary, data, false)
        .map_err(|e| Status::internal(e.to_string()))?;
    command
        .arg(operation)
        .arg(data.join("index").join("index.sqlite"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Status::unavailable(format!("start history query: {e}")))?;
    tokio::runtime::Handle::current().block_on(async {
        let transfer = async {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| Status::internal("history query has no input pipe"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| Status::internal("history query has no output pipe"))?;
            // A worker that ended before it had read the question says why by its status.
            let send = async {
                let sent = stdin.write_all(&encoded).await;
                drop(stdin);
                match sent {
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(false),
                    sent => sent.map(|()| true),
                }
            };
            let receive = async {
                let mut bytes = Vec::new();
                stdout
                    .take(HISTORY_OUTPUT as u64 + 1)
                    .read_to_end(&mut bytes)
                    .await?;
                Ok::<_, std::io::Error>(bytes)
            };
            let (read, out) = tokio::try_join!(send, receive)
                .map_err(|e| Status::unavailable(format!("history query: {e}")))?;
            if out.len() > HISTORY_OUTPUT {
                return Err(Status::resource_exhausted("history reply is too large"));
            }
            let status = child
                .wait()
                .await
                .map_err(|e| Status::unavailable(format!("wait for history query: {e}")))?;
            if let Some(refusal) = index_refusal(status) {
                return Err(refusal);
            }
            if !status.success() || !read {
                return Err(Status::unavailable("the history query failed"));
            }
            T::decode(out.as_slice())
                .map_err(|_| Status::internal("the history reply did not decode"))
        };
        let result = tokio::time::timeout_at(deadline.into(), transfer)
            .await
            .unwrap_or_else(|_| Err(Status::deadline_exceeded("the history query took too long")));
        if result.is_err() {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        result
    })
}

/// Drop deleted recordings from search and resolve replay for remaining hits.
fn resolve_store_hit(data: &Path, hit: &mut StoreHit, requires_root: bool) -> bool {
    use std::fs;

    hit.replay_path.clear();
    hit.raw_expired = false;
    hit.replay_requires_root = false;
    hit.replay_via_store = false;
    let Some(recording) = RecordingKey::parse(&hit.recording) else {
        return false;
    };
    let dir = recording.dir(data);
    if !no_links(data, &dir) || is_tombstoned(&dir) {
        return false;
    }
    if let Some(selector) = hit.segment_range.as_deref() {
        hit.segment.clear();
        if let Some(offset) = hit.offset
            && let Some(selection) = parse_segment_selection(selector)
        {
            match retained_segments(&dir, &selection) {
                Ok(None) => hit.raw_expired = true,
                Ok(Some(paths)) => {
                    hit.replay_via_store = paths.first().is_some_and(|path| {
                        fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
                            && ttx_log::logical_len(path).is_ok_and(|len| offset < len)
                    });
                }
                Err(_) => {}
            }
        }
        return true;
    }
    let (Some(offset), Ok(segment)) = (hit.offset, <[u8; 16]>::try_from(hit.segment.as_slice()))
    else {
        return true;
    };
    let segment = dir.join(format!("{}.seg", Id::from_bytes(segment)));
    let marker = expired_marker(&segment);
    if fs::symlink_metadata(marker).is_ok_and(|m| m.file_type().is_file()) {
        hit.raw_expired = true;
    } else if fs::symlink_metadata(&segment).is_ok_and(|m| m.file_type().is_file())
        && ttx_log::logical_len(&segment).is_ok_and(|len| offset < len)
        && let Ok(path) = fs::canonicalize(segment)
        && let Some(path) = path.to_str()
        && !path.chars().any(char::is_control)
    {
        hit.replay_path = path.into();
        hit.replay_requires_root = requires_root;
        hit.replay_via_store = true;
    }
    true
}

/// A canonical store key, parsed before constructing any filesystem path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordingKey {
    Observed(Id),
    Owned(u32, Id),
    /// A login user's run: the commands one launcher started without a terminal.
    Run(u32, Id),
}

/// The store's spelling of a key: what [`RecordingKey::parse`] reads back.
impl std::fmt::Display for RecordingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Observed(id) => write!(f, "{id}"),
            Self::Owned(uid, id) => write!(f, "owned/{uid}/{id}"),
            Self::Run(uid, id) => write!(f, "runs/{uid}/{id}"),
        }
    }
}

impl RecordingKey {
    /// Accept the same keys emitted by store search.
    fn parse(key: &str) -> Option<Self> {
        let mut fields = key.splitn(4, '/');
        match [fields.next(), fields.next(), fields.next(), fields.next()] {
            [Some(id), None, None, None] => Some(Self::Observed(Id::parse_canonical(id)?)),
            [Some("owned"), Some(uid), Some(id), None] => {
                Some(Self::Owned(canonical_uid(uid)?, Id::parse_canonical(id)?))
            }
            [Some("runs"), Some(uid), Some(id), None] => {
                Some(Self::Run(canonical_uid(uid)?, Id::parse_canonical(id)?))
            }
            _ => None,
        }
    }

    /// Resolve a previously parsed key under the root-owned store.
    fn dir(self, data: &Path) -> PathBuf {
        match self {
            Self::Observed(id) => data.join("terminals").join(id.to_string()),
            Self::Owned(uid, id) => crate::owned::store_dir(data, uid).join(id.to_string()),
            Self::Run(uid, id) => data.join("runs").join(uid.to_string()).join(id.to_string()),
        }
    }

    /// Check the caller's ownership using the same evidence as store search.
    fn owned_by(self, uid: u32, data: &Path) -> bool {
        match self {
            Self::Owned(owner, _) | Self::Run(owner, _) => uid == owner,
            Self::Observed(id) => owners_cached(data)
                .get(&id.to_string())
                .is_some_and(|records| sole_owner(records, uid)),
        }
    }
}

/// Parse a canonical user directory name.
fn canonical_uid(s: &str) -> Option<u32> {
    s.parse::<u32>().ok().filter(|uid| uid.to_string() == s)
}

/// The requested cast payload. Command export uses its own worker entry point.
enum ExportSelection {
    /// The selection, and whether the header carries the starting environment.
    Recording(Option<(RangeInclusive<Id>, Option<u64>)>, bool),

    /// Aggregate byte counts for one whole terminal.
    Sizes,

    Command(Id),
}

/// A JSON document asked for instead of a cast.
#[derive(Clone, Copy)]
enum Preview {
    /// The first of the original output bytes.
    Bytes,

    /// A command's inputs, each with the output it brought.
    Inputs,
}

/// What a command export asks for instead of a cast.
fn command_preview(req: &ExportCommandRequest) -> Result<Option<Preview>, Status> {
    match (req.inputs, req.inspect_bytes) {
        (true, true) => Err(Status::invalid_argument(
            "ask for a command's inputs or its bytes, not both",
        )),
        // A read grant shows a terminal's output; what others sent it was never part of that.
        (true, false) if req.token.is_some() => Err(Status::permission_denied(
            "a token does not show what a command was sent",
        )),
        (true, false) => Ok(Some(Preview::Inputs)),
        (false, true) => Ok(Some(Preview::Bytes)),
        (false, false) => Ok(None),
    }
}

/// Start the sandboxed exporter for an already-authorized key.
fn start_export(
    binary: &Path,
    data: &Path,
    key: RecordingKey,
    selection: ExportSelection,
    preview: Option<Preview>,
) -> Result<Child, Status> {
    let dir = key.dir(data);
    if !recording_available(data, &dir) {
        let expired = match key {
            RecordingKey::Run(uid, id) => crate::delete::expired_run(data, uid, &id.to_string()),
            RecordingKey::Observed(_) | RecordingKey::Owned(..) => None,
        };
        return Err(Status::not_found(
            expired.unwrap_or_else(|| "recording is unavailable".to_owned()),
        ));
    }
    if let ExportSelection::Recording(Some((range, offset)), _) = &selection {
        let files = retained_segments(&dir, range)
            .map_err(|_| Status::not_found("segment is unavailable"))?
            .ok_or_else(|| Status::failed_precondition("raw segment expired"))?;
        let first = files
            .first()
            .filter(|path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()))
            .and_then(|path| ttx_log::logical_len(path).ok())
            .ok_or_else(|| Status::not_found("segment is unavailable"))?;
        if offset.is_some_and(|offset| offset >= first) {
            return Err(Status::invalid_argument(
                "offset is outside the retained segment",
            ));
        }
    }
    let mut command = crate::indexer::sandboxed(binary, data, false)
        .map_err(|e| Status::internal(e.to_string()))?;
    match preview {
        Some(Preview::Bytes) => {
            command.env("TTX_EXPORT_BYTES", "1");
        }
        Some(Preview::Inputs) => {
            command.env("TTX_EXPORT_INPUTS", "1");
        }
        None => {}
    }
    match selection {
        ExportSelection::Recording(selection, environment) => {
            command.arg("__export").arg(dir);
            // The sandbox starts from an empty environment.
            if environment && preview.is_none() {
                command.env("TTX_EXPORT_ENVIRONMENT", "1");
            }
            if let Some((range, offset)) = selection {
                let (first, last) = (range.start(), range.end());
                command.arg(if first == last {
                    first.to_string()
                } else {
                    format!("{first}..{last}")
                });
                if let Some(offset) = offset {
                    command.arg(offset.to_string());
                }
            }
        }
        ExportSelection::Sizes => {
            command.arg("__export").arg(dir).arg("sizes");
        }
        ExportSelection::Command(id) => {
            let recording = key.to_string();
            command
                .arg("__export-command")
                .arg(data.join("index").join("index.sqlite"))
                .arg(recording)
                .arg(dir)
                .arg(id.to_string());
        }
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Status::unavailable(format!("start export: {e}")))
}

/// What a question of the index is answered where its worker's status says that the question
/// is not why there is no answer: the indexer is still carrying the index over from an earlier
/// release's format, the index is damaged, or the worker was never started.
fn index_refusal(status: std::process::ExitStatus) -> Option<Status> {
    let why = match status.code()? {
        index_notice::EXIT_INDEX_OLDER => {
            "the index is being carried over to this release's format; try again later (if this lasts, ttxd's journal says why)"
        }
        index_notice::EXIT_INDEX_DAMAGED => {
            "the search index is damaged, so this cannot be answered; the recordings are not affected. An administrator checks the disk, then rebuilds the index with `ttx store rebuild-index`"
        }
        index_notice::EXIT_NOT_SANDBOXED => {
            "ttxd could not enter the sandbox in which this is answered (is it running without root's capabilities, or under a stricter unit?)"
        }
        index_notice::EXIT_NOT_RUN => {
            "ttxd could not run the `ttx` program that answers this: check that it is installed beside ttxd"
        }
        _ => return None,
    };
    Some(Status::unavailable(why))
}

/// Send a bounded cast stream and reap its child on completion or disconnect.
async fn stream_export(
    mut child: Child,
    tx: mpsc::Sender<Result<ExportStoreChunk, Status>>,
    error: mpsc::OwnedPermit<Result<ExportStoreChunk, Status>>,
    check: impl Fn() -> Result<(), Status>,
) {
    let transfer = async {
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| Status::internal("export has no output pipe"))?;
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = export_progress(stdout.read(&mut buffer))
                .await?
                .map_err(|e| Status::unavailable(format!("read export: {e}")))?;
            if read == 0 {
                break;
            }
            let permit = export_progress(tx.reserve())
                .await?
                .map_err(|_| Status::cancelled("export closed"))?;
            check()?;
            permit.send(Ok(ExportStoreChunk {
                data: buffer[..read].to_vec(),
            }));
        }
        let status = export_progress(child.wait())
            .await?
            .map_err(|e| Status::unavailable(format!("wait for export: {e}")))?;
        if !status.success() {
            check()?;
            if let Some(refusal) = index_refusal(status) {
                return Err(refusal);
            }
            let Some(reason) = status.code().and_then(ExportFailure::from_exit) else {
                return Err(Status::failed_precondition(
                    "export could not read the complete selection",
                ));
            };
            let code = match reason {
                ExportFailure::Expired => tonic::Code::OutOfRange,
                ExportFailure::Missing | ExportFailure::NoStreams => tonic::Code::NotFound,
                ExportFailure::NoBounds => tonic::Code::FailedPrecondition,
                ExportFailure::Interrupted | ExportFailure::Unreadable => tonic::Code::DataLoss,
            };
            let mut failure = Status::new(code, reason.to_string());
            if matches!(reason, ExportFailure::NoBounds) {
                failure.metadata_mut().insert(
                    "ttx-output-bounds",
                    "unavailable".parse().expect("static metadata"),
                );
            }
            return Err(failure);
        }
        Ok(())
    };
    let result = tokio::select! {
        _ = tx.closed() => None,
        result = transfer => Some(result),
    };
    match result {
        Some(Ok(())) => return,
        Some(Err(status)) => {
            error.send(Err(status));
        }
        None => drop(error),
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// Stop a stalled read or send without imposing a cap on a progressing export.
async fn export_progress<T>(operation: impl Future<Output = T>) -> Result<T, Status> {
    tokio::time::timeout(Duration::from_secs(60), operation)
        .await
        .map_err(|_| Status::deadline_exceeded("export stopped making progress"))
}

/// Forward a proxy stream with bounded backpressure and live grant checks.
async fn stream_live(
    mut socket: UnixStream,
    tx: mpsc::Sender<Result<LiveOutput, Status>>,
    error: mpsc::OwnedPermit<Result<LiveOutput, Status>>,
    check: impl Fn() -> Result<(), Status>,
) {
    let output = async {
        loop {
            let len =
                socket.read_u32_le().await.map_err(|_| {
                    Status::data_loss("live proxy disconnected before the end marker")
                })? as usize;
            if len == 0 {
                return Ok(());
            }
            if len > ttx_api::proxy::LIVE_BLOCK {
                return Err(Status::data_loss("invalid live output frame"));
            }
            let mut data = vec![0; len];
            socket
                .read_exact(&mut data)
                .await
                .map_err(|_| Status::data_loss("live output frame was cut short"))?;
            let permit = tokio::time::timeout(Duration::from_secs(2), tx.reserve())
                .await
                .map_err(|_| Status::data_loss("live observer fell behind"))?
                .map_err(|_| Status::cancelled("live observer closed"))?;
            check()?;
            permit.send(Ok(LiveOutput { data }));
        }
    };
    let idle_check = async {
        let mut ticks = tokio::time::interval(Duration::from_millis(100));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            check()?;
        }
    };
    let result = tokio::select! {
        _ = tx.closed() => Ok(()),
        result = output => result,
        result = idle_check => result,
    };
    if let Err(status) = result {
        error.send(Err(status));
    }
}

/// Reuse a socket snapshot this young: every listing costs root a walk of
/// every process's descriptors, and the socket is open to every user.
const SNAPSHOT_TTL: Duration = Duration::from_secs(1);

struct Service {
    live: SharedLive,
    /// The last snapshot; the async lock makes callers queue for one
    /// snapshot at a time instead of each taking a blocking thread.
    sockets: tokio::sync::Mutex<Option<(Instant, Arc<Sockets>)>>,
    tracking: Option<Tracking>,
    grants: Arc<Mutex<crate::grants::Grants>>,
    labels: Arc<Mutex<crate::labels::Labels>>,
    keys: Arc<Mutex<crate::keys::Keys>>,
    /// The requests for a token waiting to be decided (P60).
    asks: Arc<access::Asks>,
    /// The `ttx` binary history queries run in, and the store they read; none, no history.
    history: Option<(PathBuf, PathBuf)>,
}

/// The grants, written out when they change once this is dropped.
struct Saving<'a>(std::sync::MutexGuard<'a, crate::grants::Grants>);

impl std::ops::Deref for Saving<'_> {
    type Target = crate::grants::Grants;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Saving<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for Saving<'_> {
    fn drop(&mut self) {
        // Not a change a panic cut short.
        if !std::thread::panicking() {
            self.0.save();
        }
    }
}

impl Service {
    fn grants(&self) -> Result<Saving<'_>, Status> {
        self.grants
            .lock()
            .map(Saving)
            .map_err(|_| Status::internal("grants poisoned"))
    }

    async fn sockets(&self) -> Result<Arc<Sockets>, Status> {
        let mut cached = self.sockets.lock().await;
        if let Some((at, s)) = cached.as_ref()
            && at.elapsed() < SNAPSHOT_TTL
        {
            return Ok(Arc::clone(s));
        }
        let fresh = tokio::task::spawn_blocking(|| Arc::new(Sockets::snapshot()))
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        *cached = Some((Instant::now(), Arc::clone(&fresh)));
        Ok(fresh)
    }

    /// Run an authorized store query within the shared history process budget.
    async fn run_history<T: Send + 'static>(
        &self,
        uid: u32,
        query: impl FnOnce(&Path, &Path) -> Result<T, Status> + Send + 'static,
    ) -> Result<Response<T>, Status> {
        let (binary, data) = self.history_store()?;
        let slot = UserSlot::history(uid)
            .ok_or_else(|| Status::resource_exhausted("too many history requests running"))?;
        let reply = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            query(&binary, &data)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        Ok(Response::new(reply))
    }

    /// Stream either export mode under the same recording access and lifetime checks.
    async fn export_recording(
        &self,
        uid: u32,
        peer: PeerPin,
        key: RecordingKey,
        token: Option<String>,
        selection: ExportSelection,
        preview: Option<Preview>,
    ) -> Result<Response<ReceiverStream<Result<ExportStoreChunk, Status>>>, Status> {
        let (binary, data) = self.history_store()?;
        let slot = UserSlot::history(uid)
            .ok_or_else(|| Status::resource_exhausted("too many history requests running"))?;
        let grants = Arc::clone(&self.grants);
        let (tx, rx) = mpsc::channel(5);
        // Keep room for the terminal error even when a reader stalls.
        let error = tx
            .clone()
            .try_reserve_owned()
            .map_err(|_| Status::internal("cannot reserve an export error slot"))?;
        let (started, ready) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let authorize = || {
                let mut lease = None;
                if let Some(token) = &token {
                    let (proxy, owner) = read_grant(&grants, token, uid)?;
                    require_configured_proxy(proxy, &binary)?;
                    let (id, socket) =
                        crate::proxyctl::history_lease(proxy.pid).ok_or_else(|| {
                            Status::unavailable("the proxy did not grant a history lease")
                        })?;
                    require_read_proxy(proxy, owner)?;
                    require_configured_proxy(proxy, &binary)?;
                    if key != RecordingKey::Owned(owner, id) {
                        return Err(Status::permission_denied(
                            "the token is for another recording",
                        ));
                    }
                    lease = Some(socket);
                } else if uid != 0 {
                    person(&peer, "history is exported")?;
                    if !key.owned_by(uid, &data) {
                        return Err(Status::permission_denied("the recording is not yours"));
                    }
                }
                let child = start_export(&binary, &data, key, selection, preview)?;
                Ok((child, lease))
            };
            let (child, lease) = match authorize() {
                Ok(active) => active,
                Err(status) => {
                    let _ = started.send(Err(status));
                    return;
                }
            };
            let _ = started.send(Ok(()));
            // The sandbox's parent-death signal follows the spawning thread.
            tokio::runtime::Handle::current().block_on(stream_export(child, tx, error, || {
                if let Some(token) = &token {
                    read_grant(&grants, token, uid)?;
                }
                if let Some(mut socket) = lease.as_ref()
                    && !matches!(
                        socket.read(&mut [0]),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock
                    )
                {
                    return Err(Status::permission_denied("the token's recording has ended"));
                }
                Ok(())
            }));
        });
        ready
            .await
            .map_err(|_| Status::internal("export task failed to start"))??;
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    /// What a daemon that captures has, for the handlers that need capture.
    fn tracking(&self) -> Result<&Tracking, Status> {
        self.tracking
            .as_ref()
            .ok_or_else(|| Status::unavailable("this daemon captures nothing"))
    }

    /// Binary and data root shared by the sandboxed history commands.
    fn history_store(&self) -> Result<(PathBuf, PathBuf), Status> {
        self.history
            .clone()
            .ok_or_else(|| Status::unavailable("this daemon has no indexer for history"))
    }
}

fn health_stream(
    health: Arc<crate::health::Health>,
    req: WatchHealthRequest,
    place: crate::health::Stream,
    watcher: Option<tokio::sync::watch::Receiver<bool>>,
) -> Response<ReceiverStream<Result<HealthNotice, Status>>> {
    // Another run's cursor means nothing here: all of this run's.
    let mut cursor = if req.run == health.run {
        req.after_seq
    } else {
        0
    };
    let snapshot = req.snapshot_only;
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        let _place = place;
        let mut watching = watcher.is_some();
        let preempted = async move {
            let Some(mut watcher) = watcher else {
                return false;
            };
            watcher.wait_for(|&barred| barred).await.is_ok()
        };
        tokio::pin!(preempted);
        let notice = |n: crate::health::Notice, run: &str| HealthNotice {
            run: run.to_owned(),
            seq: n.seq,
            unix_ns: n.unix_ns,
            kind: n.kind,
            text: n.text,
        };
        loop {
            // Armed before the ring is read: a notice in between wakes it.
            let changed = health.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (list, lost) = health.after(cursor);
            if lost > 0 {
                let n = crate::health::Notice {
                    seq: cursor,
                    unix_ns: crate::health::unix_ns(),
                    kind: "lost".into(),
                    text: format!("{lost} notices were missed"),
                };
                if tx.send(Ok(notice(n, &health.run))).await.is_err() {
                    return;
                }
            }
            for n in list {
                cursor = n.seq;
                if tx.send(Ok(notice(n, &health.run))).await.is_err() {
                    return;
                }
            }
            if snapshot {
                return;
            }
            tokio::select! {
                () = &mut changed => {}
                () = tx.closed() => return,
                barred = &mut preempted, if watching => {
                    watching = false;
                    if barred {
                        let notice = HealthNotice {
                            unix_ns: crate::health::unix_ns(),
                            kind: "lock-preempted".into(),
                            text: "Your token can no longer lock after preemption".into(),
                            ..HealthNotice::default()
                        };
                        if tx.send(Ok(notice)).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    });
    let mut response = Response::new(ReceiverStream::new(rx));
    if snapshot {
        response.metadata_mut().insert(
            ttx_api::HEALTH_SNAPSHOT,
            tonic::metadata::MetadataValue::from_static("1"),
        );
    }
    response
}

#[tonic::async_trait]
impl Ttxd for Service {
    async fn get_storage(
        &self,
        request: Request<GetStorageRequest>,
    ) -> Result<Response<StorageStatus>, Status> {
        let (uid, _) = caller(&request)?;
        require_root(uid, "storage status requires root")?;
        let tracking = self.tracking()?;
        let storage = tracking
            .storage
            .lock()
            .map_err(|_| Status::internal("storage status lock poisoned"))?
            .clone();
        Ok(Response::new(tracking.storage_status(storage)?))
    }

    async fn set_retention(
        &self,
        request: Request<SetRetentionRequest>,
    ) -> Result<Response<StorageStatus>, Status> {
        let (uid, _) = caller(&request)?;
        require_root(uid, "changing retention requires root")?;
        let tracking = self.tracking()?;
        let storage = Arc::clone(&tracking.storage);
        let deleter = Arc::clone(&tracking.deleter);
        let request = request.into_inner();
        let status = tokio::task::spawn_blocking(move || {
            let _pass = deleter
                .mirror
                .lock()
                .map_err(|_| Status::internal("retention lock poisoned"))?;
            let snapshot = || {
                storage
                    .lock()
                    .map_err(|_| Status::internal("storage status lock poisoned"))
            };
            let mut proposed = snapshot()?.clone();
            let result =
                crate::retention_policy::update(deleter.data_dir(), &mut proposed, request);
            // Capture and index samples can advance while the policy is
            // syncing. Merge only the limits, including a post-rename error.
            let mut current = snapshot()?;
            crate::retention_policy::Policy::of(&proposed).apply(&mut current);
            result?;
            Ok::<_, Status>(current.clone())
        })
        .await
        .map_err(|_| Status::internal("retention change worker failed"))??;
        Ok(Response::new(tracking.storage_status(status)?))
    }

    async fn commit_private_segment(
        &self,
        request: Request<CommitPrivateSegmentRequest>,
    ) -> Result<Response<CommitPrivateSegmentReply>, Status> {
        let (uid, pid, peer_pid) = private_peer(&request)?;
        let req = request.into_inner();
        let id = |bytes: Vec<u8>| id_arg(&bytes, "a private spool id is 16 bytes");
        let recording = id(req.recording)?;
        let segment = id(req.segment)?;
        let segment_fd = req
            .segment_fd
            .ok_or_else(|| Status::invalid_argument("missing segment descriptor"))?;
        let index_fd = req
            .index_fd
            .ok_or_else(|| Status::invalid_argument("missing index descriptor"))?;
        if req.segment_bytes == 0 && req.index_bytes > 0 {
            return Err(Status::invalid_argument("an index needs segment bytes"));
        }
        let tracking = self.tracking()?;
        let binary = tracking.proxy_binary()?;
        let deleter = Arc::clone(&tracking.deleter);
        let watches = Arc::clone(&tracking.private_watches);
        let slot = UserSlot::take(&PRIVATE_RUNNING, uid, PRIVATE_PER_UID, PRIVATE_COMMITS)
            .ok_or_else(|| Status::resource_exhausted("too many private spool commits"))?;
        let reply = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let owner = private_producer(pid)?;
            let proxy = owner.proxy;
            require_configured_proxy(proxy, &binary)?;
            let procfs =
                std::fs::File::open(format!("/proc/{pid}")).map_err(private_spool_status)?;
            require_live_peer(&peer_pid)?;
            let source = crate::owned::PrivateSegment::open(
                &procfs,
                uid,
                proxy,
                segment,
                (segment_fd, req.segment_bytes),
                (index_fd, req.index_bytes),
            )
            .map_err(private_spool_status)?;
            require_configured_proxy(proxy, &binary)?;
            require_live_peer(&peer_pid)?;
            let data = deleter.data_dir();
            let lock_mirror = || {
                deleter
                    .mirror
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            };
            let bound = {
                let _mirror = lock_mirror();
                crate::owned::private_bound(data, uid, recording, &owner)
                    .map_err(private_spool_status)?
            };
            if !bound {
                if proxy_recording(proxy, uid, &binary, COMMIT_RECORDING_ID)? != recording {
                    return Err(Status::permission_denied(
                        "the proxy owns another recording",
                    ));
                }
                require_live_peer(&peer_pid)?;
            }
            // Read before the lock is taken: the peer's files may be slow to answer.
            let read = source.read(data, uid, recording);
            let mirror = lock_mirror();
            let result = read.and_then(|segment| {
                crate::owned::commit_private(data, uid, &owner, recording, segment)
            });
            let bound = result.is_ok()
                || crate::owned::private_bound(data, uid, recording, &owner).unwrap_or(false);
            drop(mirror);
            if bound {
                watches.watch(uid, recording, owner, &peer_pid);
            }
            result.map_err(private_spool_status)
        })
        .await
        .map_err(|_| Status::internal("private spool commit task failed"))??;
        Ok(Response::new(reply))
    }

    async fn finish_private_recording(
        &self,
        request: Request<FinishPrivateRecordingRequest>,
    ) -> Result<Response<FinishPrivateRecordingReply>, Status> {
        let (uid, pid, peer_pid) = private_peer(&request)?;
        let id = id_arg(
            &request.into_inner().recording,
            "a private spool id is 16 bytes",
        )?;
        let tracking = self.tracking()?;
        let binary = tracking.proxy_binary()?;
        let deleter = Arc::clone(&tracking.deleter);
        let slot = UserSlot::take(&PRIVATE_RUNNING, uid, PRIVATE_PER_UID, PRIVATE_COMMITS)
            .ok_or_else(|| Status::resource_exhausted("too many private spool commits"))?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let owner = private_producer(pid)?;
            let _mirror = deleter
                .mirror
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            require_read_proxy(owner.proxy, uid)?;
            require_configured_proxy(owner.proxy, &binary)?;
            require_live_peer(&peer_pid)?;
            crate::owned::finish_private(deleter.data_dir(), uid, id, &owner)
                .map_err(private_spool_status)
        })
        .await
        .map_err(|_| Status::internal("private spool finish task failed"))??;
        Ok(Response::new(FinishPrivateRecordingReply {}))
    }

    async fn queue_owned_spool(
        &self,
        request: Request<QueueOwnedSpoolRequest>,
    ) -> Result<Response<QueueOwnedSpoolReply>, Status> {
        // Directory opening can block, even without reading any segment.
        static OPENING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let tracking = self.tracking()?;
        let (uid, pid) = caller(&request)?;
        let fd = request
            .into_inner()
            .fd
            .ok_or_else(|| Status::invalid_argument("missing spool directory descriptor"))?;
        let pending = Arc::clone(&tracking.pending_spools);
        let permit = OPENING
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("too many spool handoffs"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            pending.queue(uid, pid, fd)
        })
        .await
        .map_err(|_| Status::internal("spool handoff task failed"))?
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock => Status::resource_exhausted("owned spool queue full"),
            std::io::ErrorKind::PermissionDenied => {
                Status::permission_denied("spool access refused")
            }
            _ => Status::invalid_argument("cannot open peer's spool directory"),
        })?;
        Ok(Response::new(QueueOwnedSpoolReply {}))
    }

    async fn list_runs(
        &self,
        request: Request<ListRunsRequest>,
    ) -> Result<Response<ListRunsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let previews = request.into_inner().include_previews;
        if previews {
            require_root(uid, "live command previews require root")?;
        }
        // A daemon without a store records no runs.
        let Some(tracking) = self.tracking.as_ref() else {
            return Ok(Response::new(ListRunsReply::default()));
        };
        let data = tracking.deleter.data_dir().to_path_buf();
        // A user's runs are theirs by where the daemon files them; root sees every user's.
        let owner = (uid != 0).then_some(uid);
        let boot_id = Arc::clone(&tracking.boot_id);
        let activity = Arc::clone(&tracking.run_activity);
        let live = Arc::clone(&self.live);
        let runs = tokio::task::spawn_blocking(move || {
            let open = activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys(owner);
            let found = crate::mute::launchers(&data, &boot_id, owner, open);
            let (joined, containers) = {
                let model = live
                    .lock()
                    .map_err(|_| Status::internal("live model poisoned"))?;
                let joined = run_activity::join(&activity, &model, found, previews);
                let containers = crate::container::Lookup::snapshot(
                    &model,
                    crate::container::Scope::Run,
                    joined.iter().flat_map(|(r, _)| &r.commands),
                );
                (joined, containers)
            };
            let mut runs = run_activity::verify_launchers(joined, crate::live::start_ticks);
            containers.label(runs.iter_mut().flat_map(|r| &mut r.commands));
            Ok::<_, Status>(runs)
        })
        .await
        .map_err(|_| Status::internal("listing runs failed"))??;
        Ok(Response::new(ListRunsReply { runs }))
    }

    async fn get_caller_terminal(
        &self,
        request: Request<GetCallerTerminalRequest>,
    ) -> Result<Response<GetCallerTerminalReply>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        peer.require_live()?;
        let tracking = self.tracking()?;
        let slot = UserSlot::take(&STATUS_RUNNING, uid, STATUS_PER_UID, STATUS_READERS)
            .ok_or_else(|| Status::resource_exhausted("too many terminal status requests"))?;

        // The peer may have connected before its exec crossed the rings.
        // Wait off the capture lock until the model includes that point.
        {
            let mut applied = tracking.applied_before.subscribe();
            let now = crate::live::clock_ns(libc::CLOCK_MONOTONIC);
            tracking.bell.ring();
            let ready = applied.wait_for(|&before| before > now);
            if !matches!(
                tokio::time::timeout(Duration::from_millis(250), ready).await,
                Ok(Ok(_))
            ) {
                return Err(Status::unavailable("terminal events have not caught up"));
            }
        }

        let live = Arc::clone(&self.live);
        let row = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let proc = Path::new("/proc");
            let Some((subject, index)) = ttx_api::procfs::controlling_terminal(proc, pid) else {
                return Ok(None);
            };
            let snapshot = live
                .lock()
                .map_err(|_| Status::internal("live model poisoned"))?
                .caller_terminal(subject, index, uid);
            let Some((process, row)) = snapshot else {
                return Ok(None);
            };

            // No procfs I/O under the capture lock. The socket peer and the
            // process observed on the PTY must both still be the originals.
            if process.verified_start(proc, false).is_none() {
                return Ok(None);
            }
            peer.require_live()?;
            Ok::<_, Status>(Some(row))
        })
        .await
        .map_err(|_| Status::internal("identifying the caller's terminal failed"))??;
        let terminal = row.and_then(|row| {
            let creator = tracking
                .owners
                .as_ref()
                .and_then(|map| map.observed(row.terminal.tty_ptr, row.first_seen));
            let mut t = row.visible(uid, creator)?;
            if let Ok(bytes) = <[u8; 16]>::try_from(t.id.as_slice()) {
                let id = Id::from_bytes(bytes);

                // Storage failure can retire a binding without a PTY release.
                if !tracking.open.lock().is_ok_and(|open| open.contains(&id)) {
                    t.id.clear();
                    t.last_output_unix_ns = 0;
                } else if (uid == 0 || t.owner_uid == Some(uid))
                    && let Ok(labels) = self.labels.try_lock()
                {
                    t.label = labels.get(&id.to_string()).cloned();
                }
            }
            Some(t)
        });
        Ok(Response::new(GetCallerTerminalReply { terminal }))
    }

    async fn list_terminals(
        &self,
        request: Request<ListTerminalsRequest>,
    ) -> Result<Response<ListTerminalsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let request = request.into_inner();
        if uid != 0 && request.resolve_managed {
            return Err(Status::permission_denied(
                "resolving managed recordings requires root",
            ));
        }
        let selected = if let Some(bytes) = &request.recording_id {
            require_root(uid, "selecting a live recording requires root")?;
            Some(Id::from_bytes(bytes.as_slice().try_into().map_err(
                |_| Status::invalid_argument("a recording id is 16 bytes"),
            )?))
        } else {
            None
        };
        let resolve = selected.is_some() || request.resolve_managed;
        // Only root sees relay topology. A user listing their own
        // processes never needs to scan the host's socket descriptors.
        let sockets = if uid == 0 {
            self.sockets().await?
        } else {
            Arc::default()
        };
        let owners = self.tracking.as_ref().and_then(|t| t.owners.as_ref());
        let (rows, proxies, containers) = {
            let live = self
                .live
                .lock()
                .map_err(|_| Status::internal("live model poisoned"))?;
            let mut rows = live.listing(&sockets, uid);
            if let Some(id) = selected {
                rows.retain(|r| r.terminal.id == id.to_bytes());
            }
            let proxies = if resolve {
                rows.iter()
                    .filter_map(|r| {
                        let ptr = r.terminal.tty_ptr;
                        Some((ptr, live.recording_proxy(ptr)?))
                    })
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let containers = crate::container::Lookup::snapshot(
                &live,
                crate::container::Scope::Terminal,
                rows.iter()
                    .filter(|row| row.can_label_containers)
                    .flat_map(|row| &row.terminal.processes),
            );
            (rows, proxies, containers)
        };
        let mut terminals: Vec<_> = rows
            .into_iter()
            .filter_map(|row| {
                let owner =
                    owners.and_then(|map| map.observed(row.terminal.tty_ptr, row.first_seen));
                row.visible(uid, owner)
            })
            .collect();
        let ids: Vec<Option<Id>> = terminals
            .iter()
            .map(|t| {
                <[u8; 16]>::try_from(t.id.as_slice())
                    .ok()
                    .map(Id::from_bytes)
            })
            .collect();
        if resolve {
            self.resolve_managed(&mut terminals, &ids, proxies, selected.is_some())
                .await?;
        }
        if terminals
            .iter()
            .any(|t| !t.untracked && !t.id.is_empty() && !t.processes.is_empty())
        {
            terminals = tokio::task::spawn_blocking(move || {
                containers.label(
                    terminals
                        .iter_mut()
                        .filter(|t| !t.untracked && !t.id.is_empty())
                        .flat_map(|t| &mut t.processes),
                );
                for t in &mut terminals {
                    if let Some(leader) = &mut t.session_leader
                        && let Some(p) = t.processes.iter().find(|p| p.pid == leader.pid)
                    {
                        leader.container.clone_from(&p.container);
                    }
                }
                terminals
            })
            .await
            .map_err(|_| Status::internal("identifying terminal processes failed"))?;
        }

        // A terminal shows its owner and root the name of its recording. A
        // shell's own recording and the daemon's copy of it are one session,
        // noted the first time the two are seen together. A listing never
        // waits for a label being saved: it goes without them that once.
        let mut pairs = Vec::new();
        if let Ok(labels) = self.labels.try_lock() {
            for (t, id) in terminals.iter_mut().zip(&ids) {
                let Some(id) = id.map(|id| id.to_string()) else {
                    continue;
                };
                if let Some(own) = &t.managed_recording
                    && !labels.pairs(&id, own)
                {
                    pairs.push((id.clone(), own.clone()));
                }
                if uid == 0 || t.owner_uid == Some(uid) {
                    let own = t.managed_recording.as_ref().and_then(|key| labels.get(key));
                    t.label = own.or_else(|| labels.get(&id)).cloned();
                }
            }
        }
        if !pairs.is_empty() {
            let labels = Arc::clone(&self.labels);
            tokio::task::spawn_blocking(move || {
                if let Ok(mut labels) = labels.lock() {
                    for (copy, own) in pairs {
                        let _ = labels.pair(&copy, &own);
                    }
                }
            });
        }
        Ok(Response::new(ListTerminalsReply { terminals }))
    }

    async fn set_tracking(
        &self,
        request: Request<SetTrackingRequest>,
    ) -> Result<Response<SetTrackingReply>, Status> {
        let tracking = self.tracking()?;
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        tracking_mode(&req)?;
        let binary = tracking.proxy_binary().ok();
        // Authorization happens in the drain loop, after it has seen the
        // caller's own exec, and with the live model it changes.
        let (done, result) = tokio::sync::oneshot::channel();
        tracking
            .requests
            .try_send(TrackRequest {
                pid,
                peer,
                uid,
                index: req.index,
                expected_terminal: None,
                tracked: req.tracked,
                reason: req.reason,
                private: req.private,
                pause: req.pause,
                for_secs: req.for_secs,
                binary,
                hold: req.hold,
                done,
            })
            .map_err(control_queue_error)?;
        let changed = result
            .await
            .map_err(|_| Status::unavailable("the capture loop has stopped"))?
            .map_err(Status::failed_precondition)?;
        let index = changed.first().copied().unwrap_or(-1);
        Ok(Response::new(SetTrackingReply { index, changed }))
    }
    async fn create_key(
        &self,
        request: Request<ttx_api::v1::CreateKeyRequest>,
    ) -> Result<Response<ttx_api::v1::CreateKeyReply>, Status> {
        self.create_key_rpc(request).await
    }

    async fn add_to_key(
        &self,
        request: Request<ttx_api::v1::AddToKeyRequest>,
    ) -> Result<Response<ttx_api::v1::KeyInfo>, Status> {
        self.add_to_key_rpc(request).await
    }

    async fn revoke_key(
        &self,
        request: Request<ttx_api::v1::RevokeKeyRequest>,
    ) -> Result<Response<ttx_api::v1::KeyInfo>, Status> {
        self.revoke_key_rpc(request).await
    }

    async fn list_session_groups(
        &self,
        request: Request<ttx_api::v1::ListSessionGroupsRequest>,
    ) -> Result<Response<ttx_api::v1::ListSessionGroupsReply>, Status> {
        self.list_session_groups_rpc(request).await
    }

    async fn extend_key(
        &self,
        request: Request<ttx_api::v1::ExtendKeyRequest>,
    ) -> Result<Response<ttx_api::v1::KeyInfo>, Status> {
        self.extend_key_rpc(request).await
    }

    async fn list_keys(
        &self,
        request: Request<ttx_api::v1::ListKeysRequest>,
    ) -> Result<Response<ttx_api::v1::ListKeysReply>, Status> {
        self.list_keys_rpc(request).await
    }

    async fn exchange_key(
        &self,
        request: Request<ttx_api::v1::ExchangeKeyRequest>,
    ) -> Result<Response<ttx_api::v1::Grant>, Status> {
        self.exchange_key_rpc(request).await
    }

    async fn relay_submit(
        &self,
        request: Request<ttx_api::v1::RelaySubmitRequest>,
    ) -> Result<Response<ttx_api::v1::RelaySubmitReply>, Status> {
        self.relay_submit_rpc(request).await
    }

    async fn request_key_access(
        &self,
        request: Request<ttx_api::v1::KeyAccessRequest>,
    ) -> Result<Response<ttx_api::v1::KeyRequestInfo>, Status> {
        self.request_key_access_rpc(request).await
    }

    async fn list_key_requests(
        &self,
        request: Request<ttx_api::v1::ListKeyRequestsRequest>,
    ) -> Result<Response<ttx_api::v1::ListKeyRequestsReply>, Status> {
        self.list_key_requests_rpc(request).await
    }

    async fn decide_key_request(
        &self,
        request: Request<ttx_api::v1::DecideKeyRequestRequest>,
    ) -> Result<Response<ttx_api::v1::KeyRequestInfo>, Status> {
        self.decide_key_request_rpc(request).await
    }

    type RequestAccessStream = ReceiverStream<Result<ttx_api::v1::AccessEvent, Status>>;

    async fn request_access(
        &self,
        request: Request<ttx_api::v1::RequestAccessRequest>,
    ) -> Result<Response<Self::RequestAccessStream>, Status> {
        self.request_access_rpc(request).await
    }

    async fn list_access_requests(
        &self,
        request: Request<ttx_api::v1::ListAccessRequestsRequest>,
    ) -> Result<Response<ttx_api::v1::ListAccessRequestsReply>, Status> {
        self.list_access_requests_rpc(request).await
    }

    async fn decide_access_request(
        &self,
        request: Request<ttx_api::v1::DecideAccessRequestRequest>,
    ) -> Result<Response<ttx_api::v1::DecideAccessRequestReply>, Status> {
        self.decide_access_request_rpc(request).await
    }

    async fn add_session_group(
        &self,
        request: Request<ttx_api::v1::AddSessionGroupRequest>,
    ) -> Result<Response<ttx_api::v1::AddSessionGroupReply>, Status> {
        self.add_session_group_rpc(request).await
    }

    async fn issue_grant(
        &self,
        request: Request<IssueGrantRequest>,
    ) -> Result<Response<ttx_api::v1::Grant>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let granted = self
            .mint(uid, pid, peer, request.into_inner(), None)
            .await?;
        Ok(Response::new(granted))
    }

    async fn who_holds(
        &self,
        request: Request<ttx_api::v1::WhoHoldsRequest>,
    ) -> Result<Response<ttx_api::v1::WhoHoldsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let token = request.into_inner().token;
        let grants = self
            .grants
            .lock()
            .map_err(|_| Status::internal("grants poisoned"))?;
        let grant = grants
            .usable(&token, uid, now_unix_ns())
            .map_err(Status::permission_denied)?;
        Ok(Response::new(ttx_api::v1::WhoHoldsReply {
            principal: grant.principal.clone(),
            lock_preempted: grant.no_lock,
        }))
    }

    async fn attenuate_grant(
        &self,
        request: Request<AttenuateGrantRequest>,
    ) -> Result<Response<ttx_api::v1::Grant>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let (g, token) = self
            .grants()?
            .attenuate(
                &req.token,
                uid,
                &req.name,
                &req.bits,
                req.ttl_secs,
                now_unix_ns(),
            )
            .map_err(Status::invalid_argument)?;
        self.audit(
            "token",
            uid,
            &format!(
                "token {} narrowed from token {}: {} holds {} on proxy {} until {}",
                g.id,
                g.parent.map_or_else(String::new, |p| p.to_string()),
                g.principal,
                caps::show(&g.bits),
                g.proxy.pid,
                g.expires_unix_ns
            ),
        );
        let mut reply = to_api(&g);
        reply.token = token;
        Ok(Response::new(reply))
    }

    async fn revoke_grant(
        &self,
        request: Request<RevokeGrantRequest>,
    ) -> Result<Response<RevokeGrantReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let id = id_arg(&request.into_inner().id, "a token id is 16 bytes")?;
        let g = self
            .grants()?
            .revoke(id, uid)
            .map_err(Status::permission_denied)?;
        self.audit(
            "token",
            uid,
            &format!("token {} revoked ({})", g.id, g.principal),
        );
        // The owner's word, shown to be a person's, or root's, bars the key there: a
        // key holder of the owner's uid ending its own grant is not. Nothing refuses a
        // plain caller, so its `ttx` is told what was not done.
        let mut issuer_not_barred = false;
        if g.key.is_some() {
            let by_hand = uid == 0
                || tokio::task::spawn_blocking(move || person(&peer, "tokens are revoked").is_ok())
                    .await
                    .unwrap_or(false);
            if by_hand {
                self.bar_key_of(g.id, uid, true)?;
            }
            issuer_not_barred = !by_hand;
        }
        Ok(Response::new(RevokeGrantReply { issuer_not_barred }))
    }

    async fn list_grants(
        &self,
        request: Request<ListGrantsRequest>,
    ) -> Result<Response<ListGrantsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let grants = self
            .grants()?
            .list(uid, now_unix_ns())
            .iter()
            .map(to_api)
            .collect();
        Ok(Response::new(ListGrantsReply { grants }))
    }

    async fn check_grant(
        &self,
        request: Request<CheckGrantRequest>,
    ) -> Result<Response<CheckGrantReply>, Status> {
        // Only the proxy the grant names may check it: the caller, by pid,
        // start time, and uid.
        let (uid, pid) = caller(&request)?;
        let me = crate::grants::Proxy {
            pid,
            start: crate::live::start_ticks(pid)
                .ok_or_else(|| Status::permission_denied("the caller has gone"))?,
        };
        let req = request.into_inner();
        let mut bits = req.bit.chars();
        let (Some(bit), None) = (bits.next(), bits.next()) else {
            return Err(Status::invalid_argument("which bit: one of them"));
        };
        // Read only: locked without the guard that saves the grants when it goes.
        let grants = self
            .grants
            .lock()
            .map_err(|_| Status::internal("grants poisoned"))?;
        let now = now_unix_ns();
        let g = grants
            .check(&req.token, bit, me, uid, now)
            .map_err(Status::permission_denied)?;
        if (bit == 'x' || bit == 'w')
            && let Some(l) = grants.locked_against(g, now)
        {
            return Err(Status::permission_denied(format!(
                "the terminal is locked by {} for {} s more",
                l.principal,
                (l.expires_unix_ns - now).div_ceil(1_000_000_000)
            )));
        }
        Ok(Response::new(CheckGrantReply {
            principal: g.principal.clone(),
            expires_unix_ns: g.expires_unix_ns,
        }))
    }

    type WatchHealthStream = ReceiverStream<Result<HealthNotice, Status>>;

    async fn watch_health(
        &self,
        request: Request<WatchHealthRequest>,
    ) -> Result<Response<Self::WatchHealthStream>, Status> {
        let health = self
            .tracking
            .as_ref()
            .map(|t| Arc::clone(&t.health))
            .ok_or_else(|| Status::unavailable("this daemon keeps no health notices"))?;
        let (uid, _) = caller(&request)?;
        // Open to every uid without a grant, so bounded: a few per uid.
        let place = health
            .open_stream(uid)
            .ok_or_else(|| Status::resource_exhausted("too many health streams open"))?;
        let req = request.into_inner();
        let watcher = if req.snapshot_only || req.grant_token.is_empty() {
            None
        } else {
            self.grants
                .lock()
                .ok()
                .and_then(|mut g| g.watch_preemption(&req.grant_token, uid, now_unix_ns()))
        };
        Ok(health_stream(health, req, place, watcher))
    }

    async fn search_store(
        &self,
        request: Request<SearchStoreRequest>,
    ) -> Result<Response<SearchStoreReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        self.run_history(uid, move |binary, data| {
            let scope = owner_history_scope(uid, &peer, "the store is searched")?;
            search_child(binary, data, scope, req)
        })
        .await
    }

    async fn search_granted_store(
        &self,
        request: Request<SearchGrantedStoreRequest>,
    ) -> Result<Response<SearchStoreReply>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let grants = Arc::clone(&self.grants);
        self.run_history(uid, move |binary, data| {
            let (owner, id) = grant_recording(&grants, &req.token, uid, binary)?;
            let scope = HistoryScope::OwnedRecording { uid: owner, id };
            let asked = SearchStoreRequest {
                query: req.query,
                limit: req.limit,
                recording: req.recording,
                filters: req.filters,
                cursor: req.cursor,
                oldest_first: req.oldest_first,
                ..Default::default()
            };
            let reply = search_child(binary, data, scope, asked)?;
            grant_recording(&grants, &req.token, uid, binary)?;
            Ok(reply)
        })
        .await
    }

    async fn list_store_commands(
        &self,
        request: Request<ListStoreCommandsRequest>,
    ) -> Result<Response<ListStoreCommandsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let grants = Arc::clone(&self.grants);
        let labels = Arc::clone(&self.labels);
        self.run_history(uid, move |binary, data| {
            let scope = match &req.token {
                Some(token) => {
                    let (uid, id) = grant_recording(&grants, token, uid, binary)?;
                    HistoryScope::OwnedRecording { uid, id }
                }
                None => owner_history_scope(uid, &peer, "store commands are listed")?,
            };
            let mut reply = commands_child(binary, data, scope, &req, &labels)?;
            reply.selectors_applied = !req.recordings_only;
            if let Some(token) = &req.token {
                grant_recording(&grants, token, uid, binary)?;
            }
            // A marked recording is listed still, with its mark.
            if let Some(listed) = &mut reply.recordings {
                listed.marks = listed
                    .keys
                    .iter()
                    .filter_map(|key| {
                        let dir = RecordingKey::parse(key)?.dir(data);
                        Some((key.clone(), mark_reply(key, "", &crate::marks::of(&dir)?)))
                    })
                    .collect();
            }
            Ok(reply)
        })
        .await
    }

    type WatchCommandsStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<CommandNotice, Status>> + Send>>;

    async fn watch_commands(
        &self,
        request: Request<WatchCommandsRequest>,
    ) -> Result<Response<Self::WatchCommandsStream>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let request = request.into_inner();
        if request
            .recording
            .as_ref()
            .is_some_and(|key| RecordingKey::parse(key).is_none())
        {
            return Err(Status::invalid_argument("invalid recording key"));
        }
        if request
            .after
            .as_ref()
            .is_some_and(|cursor| cursor.len() != CURSOR_LEN)
        {
            return Err(Status::invalid_argument("invalid command cursor"));
        }
        let (binary, data) = self.history_store()?;
        let start = crate::live::start_ticks(pid)
            .ok_or_else(|| Status::permission_denied("the command watcher has ended"))?;
        let slot = UserSlot::take(&COMMAND_WATCHES, uid, LIVE_PER_UID, LIVE_STREAMS)
            .ok_or_else(|| Status::resource_exhausted("too many command watches open"))?;
        let cursor = request.after.clone();
        let watch = CommandWatch {
            access: Arc::new(CommandWatchAccess {
                uid,
                pid,
                peer,
                start,
                grants: Arc::clone(&self.grants),
                binary,
                data,
                request,
            }),
            _slot: slot,
            cursor,
            pending: VecDeque::new(),
            initial: true,
            idle: false,
            stamp: IndexStamp::default(),
            patient: false,
        };
        Ok(Response::new(Box::pin(futures_util::stream::try_unfold(
            watch,
            CommandWatch::next,
        ))))
    }

    type WatchLiveStream = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = Result<LiveOutput, Status>> + Send + 'static>,
    >;

    async fn watch_live(
        &self,
        request: Request<WatchLiveRequest>,
    ) -> Result<Response<Self::WatchLiveStream>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let id = id_arg(&req.recording, "the recording id is 16 bytes")?;
        let tracking = self.tracking()?;
        let binary = tracking.proxy_binary()?;
        let slot = UserSlot::take(&LIVE_RUNNING, uid, LIVE_PER_UID, LIVE_STREAMS)
            .ok_or_else(|| Status::resource_exhausted("too many live observers"))?;
        let grants = Arc::clone(&self.grants);
        let (socket, slot, token) = tokio::task::spawn_blocking(move || {
            let (proxy, owner) = granted_proxy(&grants, &req.token, uid, 'l')?;
            if proxy_recording(proxy, owner, &binary, RECORDING_ID)? != id {
                return Err(Status::permission_denied(
                    "the token is for another recording",
                ));
            }
            let socket = crate::proxyctl::watch_output(proxy.pid)
                .ok_or_else(|| Status::unavailable("the proxy did not accept a live observer"))?;
            require_read_proxy(proxy, owner)?;
            require_configured_proxy(proxy, &binary)?;
            granted_proxy(&grants, &req.token, uid, 'l')?;
            Ok((socket, slot, req.token))
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let socket = UnixStream::from_std(socket).map_err(|e| Status::internal(e.to_string()))?;
        let (tx, rx) = mpsc::channel(5);
        let error = tx
            .clone()
            .try_reserve_owned()
            .map_err(|_| Status::internal("cannot reserve a live error slot"))?;
        let grants = Arc::clone(&self.grants);
        let slot = Arc::new(slot);
        let producer_slot = Arc::clone(&slot);
        tokio::spawn(async move {
            let _slot = producer_slot;
            stream_live(socket, tx, error, || {
                granted_proxy(&grants, &token, uid, 'l').map(|_| ())
            })
            .await;
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx).map(
            move |item| {
                let _slot = &slot;
                item
            },
        ))))
    }

    type WatchObservedLiveStream = Self::WatchLiveStream;

    async fn watch_observed_live(
        &self,
        request: Request<ttx_api::v1::WatchObservedLiveRequest>,
    ) -> Result<Response<Self::WatchObservedLiveStream>, Status> {
        let (uid, pid) = caller(&request)?;
        require_root(uid, "observed live output requires root")?;
        let id = id_arg(
            &request.into_inner().recording,
            "the recording id is 16 bytes",
        )?;
        let tracking = self.tracking()?;
        let slot = UserSlot::take(&LIVE_RUNNING, uid, LIVE_PER_UID, LIVE_STREAMS)
            .ok_or_else(|| Status::resource_exhausted("too many live observers"))?;
        let (done, result) = tokio::sync::oneshot::channel();
        tracking
            .observe
            .try_send(crate::observed::Request { id, pid, done })
            .map_err(|error| match error {
                std::sync::mpsc::TrySendError::Full(_) => {
                    Status::resource_exhausted("too many pending live requests")
                }
                std::sync::mpsc::TrySendError::Disconnected(_) => {
                    Status::unavailable("the capture loop has stopped")
                }
            })?;
        let subscription = result
            .await
            .map_err(|_| Status::unavailable("the capture loop has stopped"))??;
        Ok(Response::new(Box::pin(futures_util::stream::try_unfold(
            (subscription, slot),
            |(mut subscription, slot)| async move {
                Ok(subscription
                    .next()
                    .await?
                    .map(|item| (item, (subscription, slot))))
            },
        ))))
    }

    type ExportStoreStream = ReceiverStream<Result<ExportStoreChunk, Status>>;

    async fn export_store(
        &self,
        request: Request<ExportStoreRequest>,
    ) -> Result<Response<Self::ExportStoreStream>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let key = RecordingKey::parse(&req.recording)
            .ok_or_else(|| Status::invalid_argument("invalid recording key"))?;
        let segment = req
            .segment
            .as_deref()
            .map(|s| {
                parse_segment_selection(s)
                    .ok_or_else(|| Status::invalid_argument("invalid segment selection"))
            })
            .transpose()?;
        if req.offset.is_some() && segment.is_none() {
            return Err(Status::invalid_argument("an offset needs a segment id"));
        }
        let selection = if req.sizes {
            if segment.is_some()
                || req.environment
                || req.inspect_bytes
                || matches!(key, RecordingKey::Run(..))
            {
                return Err(Status::invalid_argument(
                    "sizes require a whole terminal only",
                ));
            }
            ExportSelection::Sizes
        } else {
            ExportSelection::Recording(segment.map(|id| (id, req.offset)), req.environment)
        };
        let preview = req.inspect_bytes.then_some(Preview::Bytes);
        self.export_recording(uid, peer, key, req.token, selection, preview)
            .await
    }

    type ExportCommandStream = ReceiverStream<Result<ExportStoreChunk, Status>>;

    async fn export_command(
        &self,
        request: Request<ExportCommandRequest>,
    ) -> Result<Response<Self::ExportCommandStream>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let key = RecordingKey::parse(&req.recording)
            .ok_or_else(|| Status::invalid_argument("invalid recording key"))?;
        let id = id_arg(&req.command_id, "a command id is 16 bytes")?;
        let preview = command_preview(&req)?;
        self.export_recording(
            uid,
            peer,
            key,
            req.token,
            ExportSelection::Command(id),
            preview,
        )
        .await
    }

    async fn acquire_lock(
        &self,
        request: Request<AcquireLockRequest>,
    ) -> Result<Response<LockReply>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let ttl = if req.ttl_secs == 0 {
            crate::grants::DEFAULT_LOCK_SECS
        } else {
            req.ttl_secs
        };
        let now = now_unix_ns();
        let (proxy, l) = self
            .grants()?
            .lock(&req.token, uid, ttl, now)
            .map_err(Status::failed_precondition)?;
        self.audit(
            "lock",
            uid,
            &format!(
                "{} locks proxy {} for {} s",
                l.principal,
                proxy.pid,
                (l.expires_unix_ns - now) / 1_000_000_000
            ),
        );
        Ok(Response::new(lock_reply(proxy, l)))
    }

    async fn release_lock(
        &self,
        request: Request<ReleaseLockRequest>,
    ) -> Result<Response<ReleaseLockReply>, Status> {
        let (uid, _) = caller(&request)?;
        let token = request.into_inner().token;
        let released = self
            .grants()?
            .unlock(&token, uid, now_unix_ns())
            .map_err(Status::failed_precondition)?;
        if released {
            self.audit("lock", uid, "lock released by its holder");
        }
        Ok(Response::new(ReleaseLockReply { released }))
    }

    async fn preempt_lock(
        &self,
        request: Request<PreemptLockRequest>,
    ) -> Result<Response<LockReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        // By trust: a grant over what it narrowed, with no human needed.
        if !req.token.is_empty() {
            let gone = self
                .grants()?
                .preempt_by(&req.token, uid, now_unix_ns())
                .map_err(Status::permission_denied)?;
            let reply = match gone {
                Some((proxy, l)) => {
                    self.audit(
                        "lock",
                        uid,
                        &format!(
                            "{}'s lock on proxy {} preempted by the token it was narrowed from",
                            l.principal, proxy.pid
                        ),
                    );
                    lock_reply(proxy, l)
                }
                None => LockReply::default(),
            };
            return Ok(Response::new(reply));
        }
        let target = req.proxy_pid;
        // The terminal's owner, by hand, or root.
        // The process at that pid now, by start time: a lock on an earlier
        // one is not this terminal's.
        let proxy = tokio::task::spawn_blocking(move || {
            if uid != 0 {
                person(&peer, "locks are preempted")?;
                return grant_target(Path::new("/proc"), target, Some(uid)).map(|(proxy, _)| proxy);
            }
            Ok(crate::grants::Proxy {
                pid: target,
                start: crate::live::start_ticks(target)
                    .ok_or_else(|| Status::not_found(format!("no process {target}")))?,
            })
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let gone = self.grants()?.preempt(proxy, now_unix_ns());
        let reply = match gone {
            Some((proxy, l)) => {
                self.audit(
                    "lock",
                    uid,
                    &format!("{}'s lock on proxy {} preempted", l.principal, proxy.pid),
                );
                self.bar_key_of(l.holder, uid, false)?;
                lock_reply(proxy, l)
            }
            None => LockReply {
                proxy_pid: target,
                ..LockReply::default()
            },
        };
        Ok(Response::new(reply))
    }

    async fn delete_recording(
        &self,
        request: Request<DeleteRecordingRequest>,
    ) -> Result<Response<DeleteRecordingReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let request = request.into_inner();
        let by = signed_in(
            request.dashboard_login.as_deref(),
            request.approver_login_uid,
            uid == 0,
        )?;
        // Canonical, so it names one directory and never a path.
        let id = request
            .id
            .parse::<ttx_id::Id>()
            .map_err(|_| Status::invalid_argument("not a terminal id"))?
            .to_string();
        let deleter = self
            .tracking
            .as_ref()
            .map(|t| Arc::clone(&t.deleter))
            .ok_or_else(|| Status::unavailable("this daemon keeps no store"))?;
        let open = self
            .tracking
            .as_ref()
            .map(|t| Arc::clone(&t.open))
            .ok_or_else(|| Status::unavailable("this daemon keeps no store"))?;
        // Irreversible: only by the owner's own hand (as a grant is
        // issued), or root.
        let asked = id.clone();
        let result = tokio::task::spawn_blocking(move || {
            if uid != 0 {
                person(&peer, "recordings are deleted")?;
            }
            let owner = (uid != 0).then_some(uid);
            // Past the attestation: a refusal now is the owner's, worth
            // recording (unattested callers could flood the log).
            Ok::<_, Status>(
                deleter
                    .delete(&id, owner, uid, now_unix_ns(), &|t: &str| {
                        still_open(&open, t)
                    })
                    .map_err(Status::failed_precondition),
            )
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let removed = match result {
            Ok(removed) => removed,
            Err(s) => {
                self.audit(
                    "refused",
                    uid,
                    &format!("delete {asked}{by}: {}", s.message()),
                );
                return Err(s);
            }
        };
        if !removed.is_empty() {
            self.audit("deleted", uid, &format!("{}{by}", removed.join(" ")));
            let (labels, gone) = (Arc::clone(&self.labels), removed.clone());
            tokio::task::spawn_blocking(move || {
                if let Ok(mut labels) = labels.lock()
                    && let Err(e) = labels.forget(&gone)
                {
                    eprintln!("ttxd: forget labels of deleted recordings: {e}");
                }
            });
        }
        Ok(Response::new(DeleteRecordingReply { removed }))
    }

    async fn remove_output(
        &self,
        request: Request<RemoveOutputRequest>,
    ) -> Result<Response<RemoveOutputReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        // Canonical, so it names one directory and never a path.
        let Some(RecordingKey::Run(of, id)) = RecordingKey::parse(&req.recording) else {
            return Err(Status::invalid_argument(
                "not a run: what one command wrote is removed only from a run",
            ));
        };
        if req.cid == 0 {
            return Err(Status::invalid_argument("not a command of a run"));
        }
        let deleter = self
            .tracking
            .as_ref()
            .map(|t| Arc::clone(&t.deleter))
            .ok_or_else(|| Status::unavailable("this daemon keeps no store"))?;
        let cid = req.cid;
        let result = tokio::task::spawn_blocking(move || {
            // Not undone: only by the run's user's own hand (as a grant is issued), or root.
            if uid != 0 {
                person(&peer, "what a command wrote is removed")?;
            }
            // Past the attestation: a refusal now is worth recording.
            if uid != 0 && of != uid {
                return Ok(Err(Status::not_found("no such run of yours")));
            }
            Ok::<_, Status>(
                deleter
                    .remove_output(&id.to_string(), cid, of, uid, now_unix_ns())
                    .map_err(Status::failed_precondition),
            )
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let what = format!("output of command {cid} of {}", req.recording);
        match result {
            Ok(()) => {
                self.audit("removed", uid, &what);
                Ok(Response::new(RemoveOutputReply {}))
            }
            Err(s) => {
                self.audit("refused", uid, &format!("remove {what}: {}", s.message()));
                Err(s)
            }
        }
    }

    type CompactStoreStream = ReceiverStream<Result<ttx_api::v1::CompactProgress, Status>>;

    async fn compact_store(
        &self,
        request: Request<ttx_api::v1::CompactStoreRequest>,
    ) -> Result<Response<Self::CompactStoreStream>, Status> {
        let (uid, _) = caller(&request)?;
        if uid != 0 {
            person(&peer_handle(&request), "output packs are compacted")?;
        }
        let events = compact::start(self.tracking()?, uid, request.into_inner())?;
        Ok(Response::new(events))
    }

    type PruneRecordingsStream = ReceiverStream<Result<PruneEvent, Status>>;

    async fn prune_recordings(
        &self,
        request: Request<PruneRecordingsRequest>,
    ) -> Result<Response<Self::PruneRecordingsStream>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let request = request.into_inner();
        let (filters, older_than_secs) = prune_filters(&request)?;
        let by = signed_in(
            request.dashboard_login.as_deref(),
            request.approver_login_uid,
            uid == 0,
        )?;
        // When a recording started, as its id has it, to the nanosecond the ids are compared in.
        let ns = |ms: u64| ms.saturating_mul(1_000_000);
        let started = (
            request.started_since_ms.map(ns),
            request.started_before_ms.map(ns),
        );
        let tracking = self.tracking()?;
        let asks_index = filters.on_commands() || request.no_commands;
        let binary = match (asks_index, &tracking.search) {
            (false, _) => None,
            (true, Some((binary, _))) => Some(binary.clone()),
            (true, None) => {
                return Err(Status::failed_precondition(
                    "command filters need the daemon's indexer",
                ));
            }
        };
        let deleter = Arc::clone(&tracking.deleter);
        let open = Arc::clone(&tracking.open);
        let audit = tracking.audit.clone();
        let labels = Arc::clone(&self.labels);
        let now = now_unix_ns();
        // With no age asked (chosen by when they started), whatever was last written to.
        let cutoff_ms = filters.older_than_secs.map_or(u64::MAX, |_| {
            (now / 1_000_000).saturating_sub(older_than_secs.saturating_mul(1000))
        });
        // A little at a time: a caller that goes away is noticed before the next is deleted.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        // Everything is done in the task, audit and labels too. A caller that goes away
        // stops it; what was deleted before then is recorded.
        tokio::task::spawn_blocking(move || {
            let send = |event: prune_event::Event| {
                tx.blocking_send(Ok(PruneEvent { event: Some(event) }))
                    .is_ok()
            };
            let selected = (|| {
                // Listing shows what search would: only to the owner's own hand, or root.
                if uid != 0 {
                    person(&peer, "recordings are listed for pruning")?;
                }
                let data = deleter.data_dir();
                // One read of who owns what: the host segments only grow.
                let records = try_owners_cached(data)
                    .map_err(|_| Status::unavailable("cannot verify recording ownership"))?;
                let mut keys = if uid == 0 {
                    live_recording_keys(data)
                } else {
                    allowed_keys(data, uid, &records)
                };
                if started != (None, None) {
                    keys.retain(|key| started_within(key, started));
                }
                let (old, still_written) = prune_candidates(
                    data,
                    keys,
                    cutoff_ms,
                    &filters.kinds,
                    filters.smaller_than_bytes,
                    &|key| still_open(&open, key),
                    &records,
                );
                let (mut old, not_indexed) = match &binary {
                    Some(binary) => by_commands(binary, data, old, &filters, request.no_commands)?,
                    None => (old, 0),
                };
                old.sort_by_key(|r| r.last_write_unix_ms);
                Ok::<_, Status>((records, old, still_written, not_indexed))
            })();
            let (records, old, still_written, not_indexed) = match selected {
                Ok(selected) => selected,
                Err(status) => {
                    let _ = tx.blocking_send(Err(status));
                    return;
                }
            };
            let mut selection = String::new();
            if request.dashboard_login.is_some() {
                let mut keys: Vec<_> = old.iter().map(|r| r.key.as_str()).collect();
                if request.preview_reset && !request.delete {
                    keys.extend(still_written.iter().map(String::as_str));
                }
                selection = selection_id(keys, request.preview_reset && !request.delete);
                if request.delete && (old.is_empty() || request.preview_selection != selection) {
                    let _ = tx.blocking_send(Err(selection_changed()));
                    return;
                }
            }
            if !send(prune_event::Event::Matching(old.len() as u64)) {
                return;
            }
            let owner = (uid != 0).then_some(uid);
            // Deleted a batch at a time: the disk is flushed twice a batch, not three times
            // a recording. Each is audited as it is marked (an audit that says more than a
            // crash left is the safe side) and reported once it is durable.
            // A dashboard preview authorizes exactly those keys. A selected
            // observed twin is handled separately with its own ownership check.
            let no_twins = crate::delete::Owners::new();
            let mut rest = old.into_iter();
            loop {
                let mut batch: Vec<PrunedRecording> = rest.by_ref().take(256).collect();
                if batch.is_empty() {
                    break;
                }
                if request.delete {
                    let store = match deleter.batch() {
                        Ok(store) => store,
                        Err(why) => {
                            let _ = tx.blocking_send(Err(Status::internal(why)));
                            return;
                        }
                    };
                    let mut dirs = Vec::new();
                    let mut marked = 0;
                    for recording in &mut batch {
                        // The caller has gone: nothing more is deleted.
                        if tx.is_closed() {
                            break;
                        }
                        prune_one(
                            &deleter,
                            recording,
                            owner,
                            uid,
                            now,
                            &open,
                            if request.dashboard_login.is_some()
                                && matches!(
                                    RecordingKey::parse(&recording.key),
                                    Some(RecordingKey::Owned(..))
                                )
                            {
                                &no_twins
                            } else {
                                &records
                            },
                            &mut dirs,
                        );
                        if !recording.removed.is_empty() {
                            mark(
                                &audit,
                                "deleted",
                                uid,
                                format!("{} (pruned){by}", recording.removed.join(" ")),
                            );
                            if let Ok(mut labels) = labels.lock()
                                && let Err(e) = labels.forget(&recording.removed)
                            {
                                eprintln!("ttxd: forget labels of deleted recordings: {e}");
                            }
                        } else if !recording.refused.is_empty() {
                            mark(
                                &audit,
                                "refused",
                                uid,
                                format!("prune {}{by}: {}", recording.key, recording.refused),
                            );
                        }
                        marked += 1;
                    }
                    if let Err(why) = deleter.settle(&store, &dirs) {
                        // Tombstoned, perhaps not yet on disk: the next start finishes what is.
                        let _ = tx.blocking_send(Err(Status::internal(why)));
                        return;
                    }
                    batch.truncate(marked);
                }
                if !batch
                    .into_iter()
                    .all(|recording| send(prune_event::Event::Recording(recording)))
                {
                    return;
                }
            }
            send(prune_event::Event::Summary(PruneSummary {
                still_written,
                not_indexed,
                selection,
            }));
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn reset_store(
        &self,
        request: Request<ttx_api::v1::ResetStoreRequest>,
    ) -> Result<Response<ttx_api::v1::ResetStoreReply>, Status> {
        let (uid, _) = caller(&request)?;
        require_root(uid, "only root resets the store")?;
        let request = request.into_inner();
        let by = signed_in(
            request.dashboard_login.as_deref(),
            request.approver_login_uid,
            true,
        )?;
        let tracking = self.tracking()?;
        let data = tracking.deleter.data_dir().to_owned();
        if request.dashboard_login.is_some() {
            let selection = tokio::task::spawn_blocking(move || {
                let keys = live_recording_keys(&data);
                selection_id(keys.iter().map(String::as_str).collect(), true)
            })
            .await
            .map_err(|_| Status::internal("could not recheck the reset"))?;
            if request.preview_selection != selection {
                return Err(selection_changed());
            }
        }
        require_no_late_copy(tracking)?;
        crate::reset::ask(tracking.deleter.data_dir())
            .map_err(|e| Status::internal(format!("ask for the reset: {e}")))?;
        // On the journal: the store's own record of who asked goes with the store.
        eprintln!("ttxd: a reset of the store was asked by uid {uid}{by}");
        // The capture loop stops at its next look, and the daemon starts again.
        tracking.bell.ring();
        Ok(Response::new(ttx_api::v1::ResetStoreReply {}))
    }

    async fn rebuild_index(
        &self,
        request: Request<ttx_api::v1::RebuildIndexRequest>,
    ) -> Result<Response<ttx_api::v1::RebuildIndexReply>, Status> {
        let (uid, _) = caller(&request)?;
        require_root(uid, "only root rebuilds the search index")?;
        let tracking = self.tracking()?;
        // With no indexer, nothing would build again what is removed.
        if tracking.search.is_none() {
            return Err(Status::failed_precondition(
                "this daemon runs no indexer: nothing would rebuild the index",
            ));
        }
        // A daemon that would not start is not stopped, as for a restart by its settings.
        crate::config::Options::from_env()
            .and_then(|options| options.check_start())
            .map_err(|e| {
                Status::failed_precondition(format!(
                    "the daemon would not start by its configuration as it is: {e:#}"
                ))
            })?;
        require_no_late_copy(tracking)?;
        crate::rebuild::ask(tracking.deleter.data_dir())
            .map_err(|e| Status::internal(format!("ask for the rebuild: {e}")))?;
        eprintln!("ttxd: a rebuild of the search index was asked by uid {uid}");
        // The capture loop stops at its next look, and the daemon starts again.
        tracking.bell.ring();
        Ok(Response::new(ttx_api::v1::RebuildIndexReply {}))
    }

    async fn get_config(
        &self,
        request: Request<ttx_api::v1::GetConfigRequest>,
    ) -> Result<Response<ttx_api::v1::GetConfigReply>, Status> {
        let (uid, _) = caller(&request)?;
        require_root(uid, "only root reads the daemon's configuration")?;
        let mut running = crate::config::running();
        if let Ok(tracking) = self.tracking() {
            let storage = tracking
                .storage
                .lock()
                .map_err(|_| Status::internal("storage lock poisoned"))?
                .clone();
            crate::config::effective(&mut running, &tracking.storage_status(storage)?);
        }
        let was = |key: &str| {
            running
                .iter()
                .find(|row| row.key == key)
                .map_or_else(String::new, |row| row.value.clone())
        };
        // As a start would read it now: the file, the flags, and what the store saved.
        let (rows, error) = match crate::config::Options::from_env() {
            Ok(options) => (options.listing(), String::new()),
            Err(e) => (running.clone(), format!("{e:#}")),
        };
        let rows = rows
            .into_iter()
            .map(|row| ttx_api::v1::ConfigRow {
                running: was(&row.key),
                settable: crate::config::SETTABLE.contains(&row.key.as_str()),
                key: row.key,
                value: row.value,
                source: row.source,
                doc: row.doc,
            })
            .collect();
        Ok(Response::new(ttx_api::v1::GetConfigReply { rows, error }))
    }

    async fn apply_config(
        &self,
        request: Request<ttx_api::v1::ApplyConfigRequest>,
    ) -> Result<Response<ttx_api::v1::ApplyConfigReply>, Status> {
        let (uid, _) = caller(&request)?;
        require_root(uid, "only root changes the daemon's configuration")?;
        let request = request.into_inner();
        let tracking = self.tracking()?;
        let data = tracking.deleter.data_dir();
        let set: Vec<(String, Option<String>)> = request
            .set
            .into_iter()
            .map(|set| (set.key, set.value))
            .collect();
        // A daemon that would not start is not stopped: the file may have been changed by
        // hand since the last start, or the limits saved since. What is saved here is
        // checked as it is saved, and one that does not read is left out at a start.
        if request.restart {
            crate::config::Options::from_env()
                .and_then(|options| options.check_start())
                .map_err(|e| {
                    Status::failed_precondition(format!(
                        "the daemon would not start by its configuration as it is: {e:#}"
                    ))
                })?;
            require_no_late_copy(tracking)?;
        }
        crate::config::save(data, &set).map_err(|e| Status::invalid_argument(format!("{e:#}")))?;
        let keys: Vec<&str> = set.iter().map(|(key, _)| key.as_str()).collect();
        eprintln!(
            "ttxd: configuration saved for the next start ({}){} by uid {uid}",
            keys.join(", "),
            if request.restart {
                ", and a restart asked,"
            } else {
                ""
            }
        );
        if request.restart {
            crate::reset::restart();
            tracking.bell.ring();
        }
        Ok(Response::new(ttx_api::v1::ApplyConfigReply {}))
    }

    async fn list_rules(
        &self,
        request: Request<ttx_api::v1::ListRulesRequest>,
    ) -> Result<Response<ttx_api::v1::ListRulesReply>, Status> {
        caller(&request)?;
        let rules = self
            .tracking()?
            .rules
            .lock()
            .map_err(|_| Status::internal("rules poisoned"))?
            .listing();
        Ok(Response::new(ttx_api::v1::ListRulesReply { rules }))
    }

    async fn set_level(
        &self,
        request: Request<ttx_api::v1::SetLevelRequest>,
    ) -> Result<Response<ttx_api::v1::LevelReply>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let tracking = self.tracking()?;
        let settings = Arc::clone(&tracking.settings);
        let coverage = tracking.coverage.as_ref();
        let read = || -> Result<ttx_api::v1::LevelReply, Status> {
            let lost = tracking.health.losses.totals();
            let promised = tracking.health.losses.promised();
            let now_ms = crate::health::unix_ns() / 1_000_000;
            let s = settings
                .lock()
                .map_err(|_| Status::internal("settings poisoned"))?;
            Ok(ttx_api::v1::LevelReply {
                level: s.level.name().to_owned(),
                input: s.input,
                detached: s.detached,
                notes: Vec::new(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                started_unix_ns: tracking.health.started_unix_ns,
                skipped_hooks: coverage.and_then(|c| c.skipped().ok()),
                splices: coverage.map(ttx_bpf::loader::Coverage::splices),
                losses_since_ms: lost.since_ms,
                losses: lost
                    .causes
                    .into_iter()
                    .map(|(cause, total)| ttx_api::v1::LossTotal {
                        cause,
                        count: total.count,
                        bytes: (uid == 0).then_some(total.bytes),
                        last_ms: total.last_ms,
                    })
                    .collect(),
                promised_secs: promised.as_ref().map(|p| p.secs),
                reaches_since_ms: promised.as_ref().map_or(0, |p| p.since_ms),
                short_reaches: promised
                    .into_iter()
                    .flat_map(|p| p.broken)
                    .map(|broken| ttx_api::v1::ShortReach {
                        what: broken.what.to_owned(),
                        // To root alone when, to the millisecond, someone's command last wrote.
                        since_ms: if uid == 0 {
                            broken.since_ms
                        } else {
                            broken.since_ms.next_multiple_of(HOUR_MS).min(now_ms)
                        },
                        promised_secs: broken.promised_secs,
                        limit: broken.limit,
                    })
                    .collect(),
            })
        };
        if req.level.is_none() && req.input.is_none() {
            return read().map(Response::new);
        }
        // Less or more is recorded of everyone: root's to say.
        // Not put on record: any user could fill the host log with refusals.
        require_root(uid, "the recording level is root's to set")?;
        let level = req
            .level
            .as_deref()
            .map(|name| {
                ttx_bpf::Level::parse(name)
                    .ok_or_else(|| Status::invalid_argument("a level is pipes, ptys or shells"))
            })
            .transpose()?;
        if req.input == Some(true) && tracking.typing.is_none() {
            return Err(Status::failed_precondition(
                "typing into terminals needs ttxd to hold CAP_SYS_ADMIN and the kernel tty identity probe",
            ));
        }
        let (done, answer) = tokio::sync::oneshot::channel();
        tracking
            .levels
            .try_send(crate::server::LevelRequest {
                level,
                input: req.input,
                done,
            })
            .map_err(control_queue_error)?;
        let audit = tracking.audit.clone();
        let started_unix_ns = tracking.health.started_unix_ns;
        let input = req.input;
        // On a task of its own: a caller that stops waiting must not leave a change
        // made for everyone off the record.
        tokio::spawn(async move {
        let state = answer
            .await
            .map_err(|_| Status::unavailable("the capture loop has stopped"))?
            .map_err(Status::internal)?;
        let mut notes = Vec::new();
        if level.is_some() {
            notes.push(format!("recording level {}", state.level.name()));
            if state.level == ttx_bpf::Level::Shells && !state.detached {
                notes.push(
                    "the kernel programs were taken over from an earlier start: they stay attached and record nothing until ttxd restarts, which loads them anew"
                        .to_owned(),
                );
            }
        }
        if let Some(input) = input {
            notes.push(format!(
                "typing into terminals {}",
                if input { "on" } else { "off" }
            ));
        }
        mark(&audit, "level", uid, notes.join("; "));
        Ok(Response::new(ttx_api::v1::LevelReply {
            level: state.level.name().to_owned(),
            input: state.input,
            detached: state.detached,
            notes,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            started_unix_ns,
            skipped_hooks: None,
            splices: None,
            losses: Vec::new(),
            losses_since_ms: 0,
            promised_secs: None,
            reaches_since_ms: 0,
            short_reaches: Vec::new(),
        }))
        })
        .await
        .map_err(|_| Status::internal("the level change was interrupted"))?
    }

    async fn mute(&self, request: Request<MuteRequest>) -> Result<Response<MuteReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let tracking = self
            .tracking
            .as_ref()
            .ok_or_else(|| Status::unavailable("this daemon keeps no store"))?;
        let (mutes, deleter, open) = (
            Arc::clone(&tracking.mutes),
            Arc::clone(&tracking.deleter),
            Arc::clone(&tracking.open),
        );
        let what = format!("{:?} {:?}", req.pid, req.program);
        let reply = tokio::task::spawn_blocking(move || {
            if req.list {
                let mutes = mutes
                    .lock()
                    .map_err(|_| Status::internal("mutes poisoned"))?;
                mutes.check_loaded().map_err(Status::failed_precondition)?;
                return Ok(Ok(MuteReply {
                    muted: visible_mutes(&mutes, uid),
                    ..Default::default()
                }));
            }
            let launcher = match (req.pid, req.program.as_deref()) {
                (Some(target), None) => Launcher::Process(target),
                (None, Some(program)) => Launcher::Program(Path::new(program)),
                _ => {
                    return Err(Status::invalid_argument(
                        "name one launcher: a process or a program",
                    ));
                }
            };
            if matches!(launcher, Launcher::Program(_)) && uid != 0 {
                return Err(Status::permission_denied(
                    "a program is muted for every user: root's to do",
                ));
            }
            // Which process that number names, read before whose it is: the attestation
            // below takes time, and the number may be another user's process after it.
            let judged = match launcher {
                Launcher::Process(target) if uid != 0 => Some((
                    crate::live::start_ticks(target),
                    crate::live::uid_of(target),
                )),
                _ => None,
            };
            if let (Launcher::Process(target), Some((_, owner))) = (launcher, judged)
                && owner != Some(uid)
                && !(req.unmute && owner.is_none())
            {
                return Err(Status::permission_denied(format!(
                    "process {target} is not yours"
                )));
            }
            // Less is recorded from here: only by the owner's own hand, or root, as a
            // deletion is. An agent is not to switch its own recording off.
            if uid != 0 {
                person(&peer, "launchers are muted")?;
            }
            // Past the attestation: a refusal now is the owner's, worth recording
            // (unattested callers could flood the log).
            let judged = judged.map(|(start, _)| start);
            Ok(apply_mute(
                &req, launcher, judged, uid, &mutes, &deleter, &open,
            ))
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        // A muted command already followed is darkened by the loop's next pass.
        tracking.bell.ring();
        match &reply {
            Ok(reply) if !reply.notes.is_empty() || !reply.deleted.is_empty() => {
                self.audit(
                    "muted",
                    uid,
                    &format!(
                        "{what}: {} {}",
                        reply.notes.join("; "),
                        reply.deleted.join(" ")
                    ),
                );
            }
            Err(s) => self.audit("refused", uid, &format!("mute {what}: {}", s.message())),
            _ => {}
        }
        reply.map(Response::new)
    }

    async fn set_label(
        &self,
        request: Request<SetLabelRequest>,
    ) -> Result<Response<SetLabelReply>, Status> {
        let (uid, pid) = caller(&request)?;
        // A label is written into the store, which a daemon that captures nothing leaves as it is.
        self.tracking()?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let label = ttx_api::clean_label(&req.label).map_err(Status::invalid_argument)?;
        // Canonical, so it names one recording and never a path.
        let key = RecordingKey::parse(&req.recording)
            .ok_or_else(|| Status::invalid_argument("not a recording key"))?;
        let (binary, data) = self.history_store()?;
        let labels = Arc::clone(&self.labels);
        let name = req.recording.clone();
        let changed = tokio::task::spawn_blocking(move || {
            // A shell may name the recording it is making, once, before the store holds it.
            let at_launch = uid != 0
                && matches!(key, RecordingKey::Owned(owner, id) if owner == uid
                    && crate::live::start_ticks(pid)
                        .map(|start| crate::grants::Proxy { pid, start })
                        .and_then(|proxy| proxy_recording(proxy, uid, &binary, RECORDING_ID).ok())
                        == Some(id));
            if uid != 0 && !at_launch {
                let scope = owner_history_scope(uid, &peer, "recordings are labelled")?;
                if !scope.keys(&data).is_some_and(|keys| keys.contains(&name)) {
                    return Err(Status::permission_denied("not a recording of yours"));
                }
            }
            let mut labels = labels
                .lock()
                .map_err(|_| Status::internal("labels poisoned"))?;
            // Root names what the store holds, or a shell seen running that it does not hold yet.
            if uid == 0
                && !label.is_empty()
                && !recording_available(&data, &key.dir(&data))
                && !labels.paired(&name)
            {
                return Err(Status::not_found("no such recording"));
            }
            labels
                .set(&name, &label, at_launch)
                .map_err(|error| Status::internal(format!("could not save the label: {error}")))
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        if changed {
            // The key alone: the trail outlives a label that is cleared.
            self.audit("labelled", uid, &req.recording);
        }
        Ok(Response::new(SetLabelReply {}))
    }

    async fn recheck_index(
        &self,
        request: Request<RecheckIndexRequest>,
    ) -> Result<Response<RecheckIndexReply>, Status> {
        let (uid, _) = caller(&request)?;
        // It writes a stamp in the store, which a daemon that captures nothing leaves as it is.
        self.tracking()?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let (_, data) = self.history_store()?;
        let name = req.recording.clone();
        tokio::task::spawn_blocking(move || {
            if name.is_empty() {
                if uid != 0 {
                    return Err(Status::permission_denied(
                        "every recording is read again at root's word: sudo ttx index recheck --all",
                    ));
                }
                return recheck_all(&data).map_err(|e| Status::internal(e.to_string()));
            }
            // Canonical, so it names one recording and never a path.
            let key = RecordingKey::parse(&name)
                .ok_or_else(|| Status::invalid_argument("not a recording key"))?;
            let scope = owner_history_scope(uid, &peer, "a recording is listed again")?;
            // Root's scope names no keys: it is every recording.
            if !scope.keys(&data).is_none_or(|keys| keys.contains(&name)) {
                return Err(Status::permission_denied("not a recording of yours"));
            }
            recheck_one(&key.dir(&data)).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Status::not_found("no such recording"),
                _ => Status::internal(e.to_string()),
            })
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        self.audit("rechecked", uid, &req.recording);
        Ok(Response::new(RecheckIndexReply {}))
    }

    async fn set_mark(
        &self,
        request: Request<SetMarkRequest>,
    ) -> Result<Response<SetMarkReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        // Canonical, so it names one recording and never a path; and a command by its id.
        let key = RecordingKey::parse(&req.recording)
            .ok_or_else(|| Status::invalid_argument("not a recording key"))?;
        // In its one spelling: another would be another target, and a second mark.
        if !req.command.is_empty() && ttx_id::Id::parse_canonical(&req.command).is_none() {
            return Err(Status::invalid_argument("not a command id"));
        }
        let mark = match Verb::parse(&req.verb) {
            Some(verb) => {
                let level = match (req.level.as_str(), verb) {
                    ("", Verb::Remove) => Level::Output,
                    ("", Verb::Keep) => Level::All,
                    (name, _) => Level::parse(name).ok_or_else(|| {
                        Status::invalid_argument("a level is output, input, command or all")
                    })?,
                };
                Some(Mark {
                    verb,
                    level,
                    uid,
                    at_unix_ns: crate::health::unix_ns(),
                })
            }
            None if req.verb.is_empty() => None,
            None => return Err(Status::invalid_argument("a mark is keep or remove")),
        };
        let (_, data) = self.history_store()?;
        let deleter = Arc::clone(&self.tracking()?.deleter);
        let target = (req.recording.clone(), req.command.clone());
        let changed = tokio::task::spawn_blocking(move || {
            // Whoever can read it may mark it: its owner, or root.
            let scope = owner_history_scope(uid, &peer, "recordings are marked")?;
            let readable = scope
                .keys(&data)
                .is_none_or(|keys| keys.contains(&target.0));
            let dir = key.dir(&data);
            // Under the lock deletions take, and found there under it: a mark written
            // into a directory being removed would stop its removal, and one written
            // after a deletion would be on nothing.
            let _pass = deleter
                .mirror
                .lock()
                .map_err(|_| Status::internal("retention lock poisoned"))?;
            if !readable || !recording_available(&data, &dir) {
                return Err(Status::not_found(if uid == 0 {
                    "no such recording"
                } else {
                    "no such recording of yours"
                }));
            }
            crate::marks::set(&dir, &target.1, mark).map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => Status::failed_precondition(error.to_string()),
                _ => Status::internal(format!("could not save the mark: {error}")),
            })
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        if changed {
            let what = mark.map_or("unmarked".to_owned(), |mark| {
                format!("{} {}", mark.verb.name(), mark.level.name())
            });
            self.audit(
                "marked",
                uid,
                &format!("{} {} {what}", req.recording, req.command),
            );
        }
        Ok(Response::new(SetMarkReply {}))
    }

    async fn list_marks(
        &self,
        request: Request<ListMarksRequest>,
    ) -> Result<Response<ListMarksReply>, Status> {
        let (uid, _) = caller(&request)?;
        let peer = peer_handle(&request);
        let (_, data) = self.history_store()?;
        let marks = tokio::task::spawn_blocking(move || {
            let scope = owner_history_scope(uid, &peer, "marks are listed")?;
            // Root's are all; an owner's, those on their own recordings.
            let dirs: Vec<(String, PathBuf)> = match scope.keys(&data) {
                None => crate::marks::marked(&data),
                Some(keys) => keys
                    .into_iter()
                    .filter_map(|key| {
                        let dir = RecordingKey::parse(&key)?.dir(&data);
                        Some((key, dir))
                    })
                    .collect(),
            };
            Ok::<Vec<ttx_api::v1::Mark>, Status>(
                dirs.iter()
                    .flat_map(|(key, dir)| {
                        let marks = crate::marks::read(dir).unwrap_or_default();
                        marks
                            .iter()
                            .map(|(command, mark)| mark_reply(key, command, mark))
                            .collect::<Vec<_>>()
                    })
                    .collect(),
            )
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        Ok(Response::new(ListMarksReply { marks }))
    }

    async fn send_input(
        &self,
        request: Request<SendInputRequest>,
    ) -> Result<Response<SendInputReply>, Status> {
        // The kernel's handle on the process that connected: its pid alone
        // could be another process by the time it is looked at.
        let (uid, pid, peer) = private_peer(&request)
            .map_err(|_| Status::failed_precondition("typing needs SO_PEERPIDFD"))?;
        let req = request.into_inner();
        require_root(
            uid,
            "typing into a terminal through the daemon is root's (`sudo ttx send --keys`); in a ttx shell use `ttx send SESSION LINE`, or `ttx send --raw SESSION KEYS`",
        )?;
        let id = id_arg(&req.terminal, "a terminal id is 16 bytes")?;
        if req.data.is_empty() || req.data.len() > MAX_INPUT {
            return Err(Status::invalid_argument("input is 1 to 1024 bytes"));
        }
        let tracking = self
            .tracking
            .as_ref()
            .ok_or_else(|| Status::unavailable("this daemon keeps no store"))?;
        let binary = tracking.proxy_binary()?;
        let audit = tracking.audit.clone();
        let typing = tracking
            .typing
            .clone()
            .filter(|_| tracking.settings.lock().is_ok_and(|s| s.input));
        let live = Arc::clone(&self.live);
        let wait_ms = req.wait_ms.min(30_000);
        // The whole request runs here, record included: a caller that goes
        // away cannot have its keys typed with nothing said of it.
        tokio::task::spawn_blocking(move || {
            // Uid 0 alone could be a container's root, which could not type there itself.
            let able = administrator(pid);
            let mut who = sender(pid);
            who.push_str(&signed_in(
                req.dashboard_login.as_deref(),
                req.approver_login_uid,
                able,
            )?);
            require_live_peer(&peer)?;
            let call = InputCall {
                id,
                uid,
                who,
                binary,
                audit,
            };
            if !able {
                call.note(
                    "input-refused",
                    format!("{id}: {} lacks administrative capability", call.who),
                );
                return Err(Status::permission_denied(
                    "the sender needs full administrative capability on this host",
                ));
            }
            let target = InputTarget::read(&live, id)?;
            // A ttx shell's own queue types it, so its rules and its record hold.
            // Typing behind a proxy's back would also pass for its keyboard.
            let Some(proxy) = target.proxy else {
                return type_unproxied(call, target, typing, req.data);
            };
            submit_to_proxy(&call, &live, proxy, target.tty, req.data, wait_ms)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map(|queued| {
            Response::new(SendInputReply {
                queued: Some(queued),
            })
        })
    }
}

/// The one launcher a mute request names: a running process, or a program by its path.
#[derive(Clone, Copy)]
enum Launcher<'a> {
    /// A running process, by its number.
    Process(u32),
    /// A program, by the path the caller gave.
    Program(&'a Path),
}

/// The mutes `uid` may see: every one to root, otherwise the caller's own and the unowned.
fn visible_mutes(mutes: &Mutes, uid: u32) -> Vec<String> {
    mutes
        .list()
        .into_iter()
        .filter(|(owner, _)| uid == 0 || owner.is_none_or(|o| o == uid))
        .map(|(_, line)| line)
        .collect()
}

/// Mute or unmute `launcher` for an attested caller, deleting its runs when asked; `judged`
/// is the process's start when its owner was checked. Errors here are audited as refusals.
fn apply_mute(
    req: &MuteRequest,
    launcher: Launcher<'_>,
    judged: Option<Option<u64>>,
    uid: u32,
    mutes: &Mutex<Mutes>,
    deleter: &Deleter,
    open: &Mutex<HashSet<Id>>,
) -> Result<MuteReply, Status> {
    let mut notes = Vec::new();
    let by = {
        let mut mutes = mutes
            .lock()
            .map_err(|_| Status::internal("mutes poisoned"))?;
        if req.unmute {
            let program = req.program.as_deref().map(Path::new);
            let changed = mutes
                .unmute(req.pid, program, judged)
                .map_err(Status::failed_precondition)?;
            notes.push(if changed {
                "unmuted: launchers started from here are recorded (processes already marked stay unrecorded until they exit)".to_owned()
            } else {
                "it was not muted".to_owned()
            });
            None
        } else {
            match launcher {
                Launcher::Process(target) => {
                    let (name, start) = mutes
                        .mute_process(target, judged)
                        .map_err(Status::failed_precondition)?;
                    notes.push(format!("muted process {target} ({name}) for its life"));
                    Some(Launched::Process(target, start))
                }
                Launcher::Program(program) => {
                    let path = mutes
                        .mute_program(program)
                        .map_err(Status::failed_precondition)?;
                    notes.push(format!("muted program {}", path.display()));
                    Some(Launched::Program(path))
                }
            }
        }
    };
    let mut deleted = Vec::new();
    if req.delete
        && let Some(by) = by
    {
        let owner = (uid != 0).then_some(uid);
        for id in crate::mute::runs_of(deleter.data_dir(), owner, &by) {
            let result = deleter.delete(&id, owner, uid, now_unix_ns(), &|t: &str| {
                still_open(open, t)
            });
            match result {
                Ok(removed) => deleted.extend(removed),
                Err(e) => notes.push(format!("{id} not deleted: {e}")),
            }
        }
    }
    let muted = visible_mutes(
        &*mutes
            .lock()
            .map_err(|_| Status::internal("mutes poisoned"))?,
        uid,
    );
    Ok(MuteReply {
        muted,
        deleted,
        notes,
    })
}

/// One `send_input` call past its first checks: the terminal, who sends, the installed
/// ttx, and the trail its outcome is noted in.
struct InputCall {
    /// The terminal the keys are for.
    id: Id,
    /// The caller's uid.
    uid: u32,
    /// The sender as the trail names them.
    who: String,
    /// The installed ttx, which a proxy must be.
    binary: PathBuf,
    /// The audit trail, through the drain loop.
    audit: Rung<std::sync::mpsc::Sender<frame::Marker>>,
}

impl InputCall {
    /// Note `what` in the audit trail under `kind`, as this caller's.
    fn note(&self, kind: &str, what: String) {
        mark(&self.audit, kind, self.uid, what);
    }
}

/// What the live model says of a terminal keys are sent to, read under one hold of its lock.
struct InputTarget {
    /// The terminal as the kernel names it.
    tty: u64,
    /// The ttx shell recording it, if one is known.
    proxy: Option<Proxy>,
    /// Whether a ttx shell owns it, known well or not.
    owned: bool,
    /// Whether a ttx shell run from it, or from one it relays, reads it as its keyboard.
    relays: bool,
    /// Whether the daemon has lost track of some processes.
    unsure: bool,
    /// Its pts index and the processes on it.
    on_terminal: Option<(i32, Vec<u32>)>,
}

impl InputTarget {
    /// Read terminal `id` from the live model; not found when no running terminal has it.
    fn read(live: &Mutex<Live>, id: Id) -> Result<Self, Status> {
        let live = live
            .lock()
            .map_err(|_| Status::internal("live model poisoned"))?;
        let tty = live
            .tty_of(id)
            .ok_or_else(|| Status::not_found("no running terminal has that id"))?;
        // A ttx shell run from this terminal, or from one this terminal
        // relays, reads it as its keyboard.
        let relays = live.all_proxies().into_iter().any(|proxy| {
            live.ctty_of(proxy)
                .is_some_and(|(theirs, _)| live.shown_on(theirs, tty))
        });
        Ok(Self {
            tty,
            proxy: live.recording_proxy(tty),
            owned: live.owner_proxy(tty).is_some(),
            relays,
            unsure: live.uncertain_through != 0,
            on_terminal: live.on_terminal(tty),
        })
    }
}

/// Type keys into a terminal no ttx shell records, through the capture loop, which records
/// what it did; refused wherever a ttx shell could read them as its keyboard.
fn type_unproxied(
    call: InputCall,
    target: InputTarget,
    typing: Option<Rung<std::sync::mpsc::SyncSender<TypeRequest>>>,
    data: Vec<u8>,
) -> Result<u32, Status> {
    if target.owned {
        return Err(Status::unavailable(
            "the terminal's ttx shell is not known well enough yet",
        ));
    }
    let Some(typing) = typing else {
        return Err(Status::failed_precondition(INPUT_DISABLED));
    };
    let refuse = |why: &str| {
        call.note(
            "input-refused",
            format!("{}: {why} (from {})", call.id, call.who),
        );
        Status::failed_precondition(why.to_owned())
    };
    // Keys typed there would pass for that shell's own keyboard,
    // and with it for the hand that grants and deletes.
    let (index, pids) = target
        .on_terminal
        .ok_or_else(|| Status::not_found("no running terminal has that id"))?;
    // What the daemon knows of processes has a hole in it: it cannot
    // say no ttx shell is involved, so it does not type.
    if target.unsure {
        return Err(refuse(
            "the daemon lost track of some processes and cannot tell what would read the keys: restart ttxd to type again",
        ));
    }
    if target.relays {
        return Err(refuse(
            "a ttx shell is involved with that terminal: send to the shell itself",
        ));
    }
    if let Some(why) = not_for_a_shell(index, &call.binary) {
        return Err(refuse(&why));
    }
    if data
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .is_some_and(|at| at + 1 < data.len())
    {
        return Err(refuse(
            "input ends at its first return: send the rest after",
        ));
    }
    let Some(fd) = open_slave(&pids, index) else {
        return Err(refuse(
            "no process on that terminal has it open where the daemon can reach it",
        ));
    };
    let (done, typed) = std::sync::mpsc::channel();
    typing
        .try_send(TypeRequest {
            id: call.id,
            tty: target.tty,
            index,
            fd,
            data,
            uid: call.uid,
            who: call.who,
            binary: call.binary,
            // Sooner than this side gives up, so "not typed" stays true.
            deadline: Instant::now() + Duration::from_secs(4),
            done,
        })
        .map_err(|error| {
            if let std::sync::mpsc::TrySendError::Full(req) = &error {
                mark(
                    &call.audit,
                    "input-refused",
                    req.uid,
                    format!(
                        "{}: capture too busy, nothing typed (from {})",
                        req.id, req.who
                    ),
                );
            }
            control_queue_error(error)
        })?;
    // The loop records what it did, typed or refused.
    match typed.recv_timeout(Duration::from_secs(6)) {
        Ok(Ok(queued)) => Ok(queued),
        Ok(Err(TypeError::Refused(why))) => Err(Status::failed_precondition(why)),
        Ok(Err(TypeError::Unrecorded(why))) => Err(Status::data_loss(why)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Status::unavailable(
            "the capture loop was too busy to take the keys: nothing was typed",
        )),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(Status::unavailable(
            "the capture loop stopped while it had the keys: they may or may not have been typed",
        )),
    }
}

/// Submit keys through the queue of `proxy`, the ttx shell recording `tty`, so its rules
/// and its record hold; it must be the same installed proxy before and after.
fn submit_to_proxy(
    call: &InputCall,
    live: &Mutex<Live>,
    proxy: Proxy,
    tty: u64,
    data: Vec<u8>,
    wait_ms: u32,
) -> Result<u32, Status> {
    let InputCall { id, who, .. } = call;
    // The same proxy process before and after, and still that terminal's.
    let same = || {
        crate::live::start_ticks(proxy.pid) == Some(proxy.start)
            && require_configured_proxy(proxy, &call.binary).is_ok()
    };
    if !same() {
        return Err(Status::failed_precondition(
            "the terminal's ttx shell has ended or is not the installed ttx",
        ));
    }
    let sent = data.len();
    let submit = ttx_frame::queue::Submit {
        raw: data,
        principal: who.clone(),
        wait_ms,
        ..Default::default()
    }
    .encode_to_vec();
    let wait = Duration::from_millis(u64::from(wait_ms));
    let answer = crate::proxyctl::inject(proxy.pid, &submit, wait)
        .and_then(|answer| ttx_frame::queue::Reply::decode(answer.as_slice()).ok());
    let bound = same() && live.lock().is_ok_and(|live| live.has_recording(tty, *id));
    match answer {
        Some(reply) if reply.typed && bound => {
            // The proxy records the keys and their sender; this trail says only that it happened.
            call.note("input", format!("{id}: {sent} bytes from {who}"));
            Ok(u32::try_from(sent).unwrap_or(u32::MAX))
        }
        Some(reply) if reply.typed => {
            call.note(
                "input",
                format!("{id}: {sent} bytes from {who}, as the terminal changed"),
            );
            Err(Status::aborted(
                "the keys were typed, but the terminal changed meanwhile: check where they went",
            ))
        }
        Some(reply) => {
            let why: String = reply
                .refused
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            call.note("input-refused", format!("{id}: {why} (from {who})"));
            Err(Status::failed_precondition(why))
        }
        None => {
            call.note(
                "input-unknown",
                format!("{id}: {sent} bytes from {who}, no answer"),
            );
            Err(Status::unavailable(
                "the terminal's ttx shell did not answer (one started before this version cannot); the keys may or may not have been typed",
            ))
        }
    }
}

/// Open the slave side of pts `index` through a process that has it open,
/// so the right devpts instance is used whichever mount the daemon sees.
/// Read-only: typing asks the kernel, not the file. What is opened is only
/// a candidate until the kernel says which terminal it is.
///
/// A process chooses what its descriptors are, so each is first held as a
/// path (which opens nothing and cannot hang) and looked at: only a pty
/// slave of that number on a devpts mount is then opened, and it is that
/// same held file which is opened, not whatever the descriptor is by then.
fn open_slave(pids: &[u32], index: i32) -> Option<OwnedFd> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
    let minor = u32::try_from(index).ok()?;
    let mut pids = pids.to_vec();
    pids.sort_unstable();
    for pid in pids.iter().take(64) {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for entry in fds.flatten().take(256) {
            let Ok(held) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
                .open(entry.path())
            else {
                continue;
            };
            let slave = held.metadata().is_ok_and(|meta| {
                // Unix98 pty slaves.
                meta.file_type().is_char_device()
                    && libc::major(meta.rdev()) == 136
                    && libc::minor(meta.rdev()) == minor
            });
            if !slave {
                continue;
            }
            // SAFETY: statfs is plain data, filled through a valid pointer.
            let mut mount: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: as above, on a descriptor held open here.
            let devpts = unsafe { libc::fstatfs(held.as_raw_fd(), &raw mut mount) } == 0
                && mount.f_type == libc::DEVPTS_SUPER_MAGIC;
            if !devpts {
                continue;
            }
            // Never our controlling terminal, and never a wait for the other end.
            if let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(format!("/proc/self/fd/{}", held.as_raw_fd()))
            {
                return Some(file.into());
            }
        }
    }
    None
}

/// Why keys typed into pts `index` would not simply be read by a shell
/// waiting there (see [`crate::live::not_for_a_shell`]), with `binary` the
/// installed `ttx`.
pub(crate) fn not_for_a_shell(index: i32, binary: &Path) -> Option<String> {
    crate::live::not_for_a_shell(Path::new("/proc"), index, &|pid| {
        program::is_file(program::exe_id(pid), binary)
    })
}

pub const INPUT_DISABLED: &str = "typing into terminals that are not a ttx shell is off: root turns it on with `ttx capture level --input on`, and ttxd needs CAP_SYS_ADMIN and the kernel tty identity probe";

/// The most input one request types.
const MAX_INPUT: usize = 1024;

/// Whether `pid` holds CAP_SYS_ADMIN in the daemon's own user namespace: a
/// root that could have typed into the terminal without the daemon's help.
fn administrator(pid: u32) -> bool {
    let namespace = |of: &str| std::fs::read_link(format!("/proc/{of}/ns/user")).ok();
    std::fs::read(format!("/proc/{pid}/status")).is_ok_and(|status| holds_admin(&status))
        && namespace(&pid.to_string()).is_some_and(|theirs| Some(theirs) == namespace("self"))
}

/// Whether a `/proc/<pid>/status` text shows CAP_SYS_ADMIN in effect.
pub(crate) fn holds_admin(status: &[u8]) -> bool {
    const CAP_SYS_ADMIN: u32 = 21;
    ttx_api::procfs::effective_caps(status).is_some_and(|caps| (caps >> CAP_SYS_ADMIN) & 1 == 1)
}

/// Who sent input, for the record: the process, and the user who logged in to run it.
fn sender(pid: u32) -> String {
    let read = |name: &str| {
        std::fs::read_to_string(format!("/proc/{pid}/{name}"))
            .map(|text| text.trim().to_owned())
            .unwrap_or_default()
    };
    // The name is the process's own to choose: plain characters only.
    let comm: String = read("comm")
        .chars()
        .filter(char::is_ascii_graphic)
        .collect();
    match read("loginuid").parse::<u32>() {
        // Unset for a process no login started.
        Ok(login) if login != u32::MAX => format!("root pid {pid} ({comm}), login uid {login}"),
        _ => format!("root pid {pid} ({comm})"),
    }
}

impl Service {
    /// Mint a token as `uid` asks, shown to be a person or root ([`issuer_of`]): what
    /// `IssueGrant` does, and an approved request too (P60). With `asked`, only for that
    /// very proxy and owner: a request's pid may name another process by the time it is
    /// approved, which no one was shown.
    async fn mint(
        &self,
        uid: u32,
        pid: u32,
        peer: PeerPin,
        req: IssueGrantRequest,
        asked: Option<(crate::grants::Proxy, u32)>,
    ) -> Result<ttx_api::v1::Grant, Status> {
        let live = Arc::clone(&self.live);
        // Deciding asks a proxy and reads /proc: off the async thread.
        let (proxy, owner, issuer, minted) =
            tokio::task::spawn_blocking(move || issuer_of(&live, uid, pid, &peer, req.proxy_pid))
                .await
                .map_err(|e| Status::internal(e.to_string()))??;
        if asked.is_some_and(|asked| asked != (proxy, owner)) {
            return Err(Status::failed_precondition(
                "the session it asked for has ended",
            ));
        }
        let now = now_unix_ns();
        // The grant belongs to the user whose proxy it is for (root may
        // issue one for a user's terminal; the user checks and revokes it).
        let (g, token) = self
            .grants()?
            .issue(
                owner,
                &req.name,
                &req.bits,
                req.ttl_secs,
                proxy,
                issuer,
                minted,
                now,
            )
            .map_err(Status::invalid_argument)?;
        self.audit(
            "token",
            uid,
            &format!(
                "token {} issued: {} holds {} on proxy {} for {} s, by {}",
                g.id,
                g.principal,
                caps::show(&g.bits),
                g.proxy.pid,
                req.ttl_secs,
                g.issuer
            ),
        );
        let mut reply = to_api(&g);
        reply.token = token;
        Ok(reply)
    }

    /// Name each listed terminal's managed recording, asking its recording proxy, and
    /// keep only names the live model still bears out; a `selected` terminal that changed
    /// meanwhile fails the listing.
    async fn resolve_managed(
        &self,
        terminals: &mut [Terminal],
        ids: &[Option<Id>],
        proxies: Vec<(u64, Proxy)>,
        selected: bool,
    ) -> Result<(), Status> {
        let selected_proxy = proxies
            .first()
            .map(|(_, proxy)| *proxy)
            .filter(|_| selected);
        let mut resolved = self.managed_recordings(proxies, selected).await?;
        let live = self
            .live
            .lock()
            .map_err(|_| Status::internal("live model poisoned"))?;
        let hidden = live.hidden_terminals();
        for (t, &id) in terminals.iter_mut().zip(ids) {
            let unchanged = id.is_some_and(|id| live.has_recording(t.tty_ptr, id));
            // Never restore process details or carry advice across an
            // identity change while a proxy lookup was in flight.
            let pause = hidden.get(&t.tty_ptr);
            if t.untracked || pause.is_some() {
                crate::live::mask_processes(
                    t,
                    pause.filter(|_| unchanged).copied().unwrap_or_default(),
                );
            }
            let proxy = live.recording_proxy(t.tty_ptr);
            if let Some((expected, key)) = resolved.remove(&t.tty_ptr)
                && unchanged
                && proxy == Some(expected)
            {
                t.managed_recording = Some(key);
            }
            if selected && (!unchanged || proxy != selected_proxy) {
                return Err(Status::failed_precondition(
                    "the selected terminal changed, refresh the listing",
                ));
            }
        }
        Ok(())
    }

    /// Ask each proxy, four at a time, which recording it makes, keyed by terminal: every
    /// answer when `wait_all`, otherwise those that come within half a second.
    async fn managed_recordings(
        &self,
        proxies: Vec<(u64, Proxy)>,
        wait_all: bool,
    ) -> Result<HashMap<u64, (Proxy, String)>, Status> {
        let mut resolved = HashMap::new();
        if !proxies.is_empty()
            && let Some(binary) = self.tracking.as_ref().and_then(|t| t.proxy_binary().ok())
        {
            let work = futures_util::stream::iter(proxies).map(|(tty, proxy)| {
                let binary = binary.clone();
                tokio::task::spawn_blocking(move || {
                    let uid = crate::live::uid_of(proxy.pid)?;
                    let recording = proxy_recording(proxy, uid, &binary, RECORDING_ID).ok()?;
                    Some((tty, (proxy, format!("owned/{uid}/{recording}"))))
                })
            });
            let mut lookups = futures_util::StreamExt::buffer_unordered(work, 4);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            loop {
                let next = if wait_all {
                    lookups.next().await
                } else {
                    tokio::time::timeout_at(deadline, lookups.next())
                        .await
                        .ok()
                        .flatten()
                };
                let Some(result) = next else { break };
                if let Some((tty, result)) =
                    result.map_err(|_| Status::internal("proxy lookup failed"))?
                {
                    resolved.insert(tty, result);
                }
            }
        }
        Ok(resolved)
    }
}

/// Bind `path` (replacing a stale socket), make it connectable by every
/// local user, and serve until the process exits.
pub fn spawn(
    path: &Path,
    live: SharedLive,
    tracking: Option<Tracking>,
    grants: Arc<Mutex<crate::grants::Grants>>,
    keys: Arc<Mutex<crate::keys::Keys>>,
    // The `ttx` binary and store for history queries, when there is no `tracking` to name them.
    history: Option<(PathBuf, PathBuf)>,
) -> anyhow::Result<()> {
    let history = tracking.as_ref().and_then(|t| t.search.clone()).or(history);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("remove stale {}", path.display())),
    }
    // A daemon that captures nothing serves a store whose uids may be another machine's: root
    // only, from the bind on (the umask), not only once the mode is set.
    let mode = if tracking.is_some() { 0o666 } else { 0o600 };
    // SAFETY: umask has no preconditions; restored at once.
    let umask = (mode == 0o600).then(|| unsafe { libc::umask(0o077) });
    let bound = std::os::unix::net::UnixListener::bind(path);
    if let Some(old) = umask {
        // SAFETY: as above.
        unsafe { libc::umask(old) };
    }
    let std_listener = bound.with_context(|| format!("bind {}", path.display()))?;
    std_listener.set_nonblocking(true)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod {}", path.display()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    std::thread::Builder::new()
        .name("ttxd-api".into())
        .spawn(move || {
            runtime.block_on(async move {
                let listener = match UnixListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("ttxd: api listener: {e}");
                        return;
                    }
                };
                if let Some(t) = &tracking {
                    t.private_watches.restore();
                }
                // A revocation, bar or use the store would not take is
                // written again every minute, as at every key operation.
                let unsaved = Arc::clone(&keys);
                tokio::spawn(async move {
                    let mut minute = tokio::time::interval(Duration::from_secs(60));
                    loop {
                        minute.tick().await;
                        if let Ok(mut keys) = unsaved.lock() {
                            keys.retry_save();
                        }
                    }
                });
                if let Some((_, data)) = tracking.as_ref().and_then(|t| t.search.as_ref()) {
                    crate::marks::migrate(data);
                }
                let result = tonic::transport::Server::builder()
                    .add_service(TtxdServer::new(Service {
                        live,
                        sockets: tokio::sync::Mutex::new(None),
                        labels: Arc::new(Mutex::new(
                            history
                                .as_ref()
                                .map(|(_, data)| crate::labels::Labels::load(data))
                                .unwrap_or_default(),
                        )),
                        tracking,
                        grants,
                        keys,
                        asks: Arc::default(),
                        history,
                    }))
                    .serve_with_incoming(
                        UnixListenerStream::new(listener).map(|s| s.map(ApiSocket)),
                    )
                    .await;
                if let Err(e) = result {
                    eprintln!("ttxd: api server stopped: {e}");
                }
            });
        })
        .context("spawn api thread")?;
    Ok(())
}

impl Service {
    /// Record an audited action (grants, locks, deletes, labels, mutes, refusals) in the
    /// host segment, through the drain loop.
    fn audit(&self, kind: &str, uid: u32, what: &str) {
        if let Some(t) = &self.tracking {
            mark(&t.audit, kind, uid, what.to_owned());
        }
    }
}

/// Send one host-segment marker to the drain loop; a stopped loop drops it.
fn mark(audit: &Rung<std::sync::mpsc::Sender<frame::Marker>>, kind: &str, uid: u32, what: String) {
    let _ = audit.send(frame::Marker {
        kind: kind.into(),
        tty: None,
        uid,
        reason: what,
        private: false,
    });
}

/// What a dashboard says of the browser sign-in it acts for, for the record: nothing when it
/// names none. Only from a `privileged` caller (the dashboard is root), and only in the shape a
/// sign-in code has, so it can pass for nobody else.
fn signed_in(
    login: Option<&str>,
    approver: Option<u32>,
    privileged: bool,
) -> Result<String, Status> {
    if (login.is_some() || approver.is_some()) && !privileged {
        return Err(Status::permission_denied(
            "only the dashboard names a sign-in",
        ));
    }
    let Some(login) = login else {
        return match approver {
            Some(_) => Err(Status::invalid_argument(
                "an approver without a dashboard sign-in",
            )),
            None => Ok(String::new()),
        };
    };
    let (port, nonce) = login.split_once('-').unwrap_or_default();
    let shaped = (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && nonce.len() == 12
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !shaped {
        return Err(Status::invalid_argument("not a dashboard sign-in code"));
    }
    // Said either way, so the dashboard's own login is not read as the approver's.
    let approver = approver.map_or_else(
        || "an unknown login".to_owned(),
        |uid| format!("login uid {uid}"),
    );
    Ok(format!(
        " for dashboard sign-in {login} approved by {approver}"
    ))
}

/// Connection credentials and the original peer's kernel process handle.
#[derive(Clone)]
struct Peer {
    cred: Option<tokio::net::unix::UCred>,
    pid: Option<Arc<OwnedFd>>,
    /// The kernel knows no `SO_PEERPIDFD`: the reason `pid` is none.
    no_pidfds: bool,
    /// The user sudo ran the peer for, where it is root's end of that user's own
    /// `ttx` ([`asker`]): the caller is then that user, shown to be there by sudo (P71).
    asker: Option<u32>,
}

/// Whom a connection's peer is taken for.
#[derive(Debug, PartialEq, Eq)]
enum Standing {
    /// Itself, by its own uid.
    Own,
    /// This user: the peer is root's end of that user's own `ttx` through sudo (P71).
    User(u32),
    /// No one: it is, or may be, such an end, and whose could not be told. Root's own
    /// reach is not lent to it.
    Unknown,
}

/// The standing of a peer of `uid`: root's process run as `ttx __root-relay ...
/// ttxd-as-user` (its `/proc` cmdline) stands for the user sudo names in `SUDO_UID` (its
/// environ, never root), where it `is_ttx` (the configured one: any other program's word
/// is worth nothing) and was `pinned` alive after both were read.
fn standing(
    uid: u32,
    is_ttx: bool,
    pinned: bool,
    cmdline: Option<&[u8]>,
    environ: Option<&[u8]>,
) -> Standing {
    if uid != 0 {
        return Standing::Own;
    }
    // A root process gone before its command line was read may have been one.
    let Some(cmdline) = cmdline.filter(|cmdline| !cmdline.is_empty()) else {
        return Standing::Unknown;
    };
    let mut args = cmdline.split(|b| *b == 0).skip(1);
    if args.next() != Some(b"__root-relay") || !args.any(|arg| arg == ttx_api::AS_USER.as_bytes()) {
        return Standing::Own;
    }
    let asker = environ
        .into_iter()
        .flat_map(|environ| environ.split(|b| *b == 0))
        .find_map(|var| var.strip_prefix(b"SUDO_UID="))
        .and_then(|uid| std::str::from_utf8(uid).ok()?.parse().ok())
        .filter(|uid| *uid != 0);
    match asker {
        Some(asker) if is_ttx && pinned => Standing::User(asker),
        _ => Standing::Unknown,
    }
}

/// Whether `exe` is the configured `ttx`.
fn is_ttx(exe: Option<(u64, u64)>) -> bool {
    crate::program::ttx().is_some_and(|ttx| crate::program::is_file(exe, ttx))
}

struct ApiSocket(UnixStream);

impl Connected for ApiSocket {
    type ConnectInfo = Peer;

    fn connect_info(&self) -> Peer {
        let mut fd = -1;
        let mut size = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the option writes a new pidfd into a writable c_int on success.
        let result = unsafe {
            libc::getsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                (&raw mut fd).cast(),
                &raw mut size,
            )
        };
        let no_pidfds =
            result != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOPROTOOPT);
        let cred = self.0.peer_cred().ok();
        let pid = cred
            .and_then(|cred| cred.pid())
            .and_then(|pid| u32::try_from(pid).ok());
        let exe = pid.and_then(program_of);
        // SAFETY: a successful SO_PEERPIDFD returns ownership to the caller.
        let handle = (result == 0).then(|| Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }));
        // Asked of root's processes alone: no other is taken for anyone else.
        let root = cred.is_some_and(|cred| cred.uid() == 0);
        let read = |name: &str| {
            let pid = pid.filter(|_| root)?;
            std::fs::read(format!("/proc/{pid}/{name}")).ok()
        };
        let (cmdline, environ) = (read("cmdline"), read("environ"));
        // Pinned after the reads: they were of this peer, not of a later holder of its pid.
        let pinned = handle
            .as_deref()
            .is_some_and(|peer| require_live_peer(peer).is_ok());
        let standing = standing(
            cred.map_or(u32::MAX, |cred| cred.uid()),
            is_ttx(exe),
            pinned,
            cmdline.as_deref(),
            environ.as_deref(),
        );
        Peer {
            asker: match standing {
                Standing::User(asker) => Some(asker),
                _ => None,
            },
            // With no credentials every call is refused.
            cred: cred.filter(|_| standing != Standing::Unknown),
            pid: handle,
            no_pidfds,
        }
    }
}

impl AsyncRead for ApiSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for ApiSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// The pidfd is readable once the original socket peer has exited.
fn require_live_peer(pid: &OwnedFd) -> Result<(), Status> {
    if !crate::owned::producer_exited(pid).is_ok_and(|ended| !ended) {
        return Err(Status::permission_denied("the socket peer has ended"));
    }
    Ok(())
}

/// Require the original socket peer's kernel process handle for private writes.
fn private_peer<T>(request: &Request<T>) -> Result<(u32, u32, Arc<OwnedFd>), Status> {
    let (uid, pid) = caller(request)?;
    let handle = request
        .extensions()
        .get::<Peer>()
        .and_then(|peer| peer.pid.as_ref().cloned())
        .ok_or_else(|| Status::failed_precondition("private spooling needs SO_PEERPIDFD"))?;
    Ok((uid, pid, handle))
}

/// Read the producer lifetime that a private recording binds to.
fn private_producer(pid: u32) -> Result<crate::owned::PrivateOwner, Status> {
    let start = crate::live::start_ticks(pid)
        .ok_or_else(|| Status::permission_denied("the proxy has ended"))?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(private_spool_status)?
        .trim()
        .to_owned();
    Ok(crate::owned::PrivateOwner {
        boot,
        proxy: crate::grants::Proxy { pid, start },
    })
}

/// The kernel's handle on the process that connected. Its pid alone may name another
/// process by the time it is looked at.
#[derive(Clone)]
pub enum PeerPin {
    /// The handle.
    Held(Arc<OwnedFd>),
    /// The handle of root's end of a user's own `ttx`, which sudo let through ([`asker`]).
    Sudo(Arc<OwnedFd>),
    /// This kernel hands out none: the pid is all there is, as before it did.
    Unsupported,
    /// It could not be had this time (descriptors ran out, the peer is gone already).
    Failed,
}

impl PeerPin {
    /// Refuse unless the process that connected is, as far as can be told, still the caller.
    pub fn require_live(&self) -> Result<(), Status> {
        match self {
            PeerPin::Held(peer) | PeerPin::Sudo(peer) => require_live_peer(peer),
            PeerPin::Unsupported => Ok(()),
            PeerPin::Failed => Err(Status::unavailable(
                "the calling process could not be pinned: try again",
            )),
        }
    }
}

/// The file `pid` is running, by device and inode.
fn program_of(pid: u32) -> Option<(u64, u64)> {
    crate::program::exe_id(pid)
}

/// How firmly the request's caller is held.
fn peer_handle<T>(request: &Request<T>) -> PeerPin {
    match request.extensions().get::<Peer>() {
        Some(Peer {
            pid: Some(pid),
            asker: Some(_),
            ..
        }) => PeerPin::Sudo(Arc::clone(pid)),
        Some(Peer { pid: Some(pid), .. }) => PeerPin::Held(Arc::clone(pid)),
        Some(Peer {
            no_pidfds: true, ..
        }) => PeerPin::Unsupported,
        _ => PeerPin::Failed,
    }
}

/// An id a request carries as its sixteen bytes, or what to say of one that is not.
fn id_arg(bytes: &[u8], what: &'static str) -> Result<Id, Status> {
    <[u8; 16]>::try_from(bytes)
        .map(Id::from_bytes)
        .map_err(|_| Status::invalid_argument(what))
}

/// The caller's uid and pid, from its socket credentials: for root's end of a user's
/// own `ttx` through sudo, that user, so the user's own rules hold and not root's.
fn caller<T>(request: &Request<T>) -> Result<(u32, u32), Status> {
    let peer = request.extensions().get::<Peer>();
    let asker = peer.and_then(|peer| peer.asker);
    let cred = peer
        .and_then(|peer| peer.cred)
        .ok_or_else(|| Status::permission_denied("no peer credentials"))?;
    let pid = cred
        .pid()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| Status::permission_denied("no peer pid"))?;
    Ok((asker.unwrap_or(cred.uid()), pid))
}

/// Whether the store may still write recording `id`; a bad id or a poisoned set fails safe: open.
fn still_open(open: &Mutex<HashSet<Id>>, id: &str) -> bool {
    let Ok(id) = id.parse::<Id>() else {
        return true;
    };
    open.lock().map_or(true, |o| o.contains(&id))
}

/// Bind the preview to the exact set, independent of directory iteration order.
/// Authorization and open-recording protection are checked separately at deletion.
fn selection_id(mut keys: Vec<&str>, reset: bool) -> String {
    keys.sort_unstable();
    let mut hash = blake3::Hasher::new();
    hash.update(&[u8::from(reset)]);
    for key in keys {
        hash.update(key.as_bytes());
        hash.update(&[0]);
    }
    hash.finalize().to_hex().to_string()
}

fn selection_changed() -> Status {
    Status::failed_precondition("The selection changed. Reopen the preview before deleting.")
}

/// Delete one pruned recording by its key's kind, noting what went or why not; its
/// directories are left in `deferred` for [`crate::delete::Deleter::settle`].
#[expect(clippy::too_many_arguments, reason = "a deletion's who, what and when")]
fn prune_one(
    deleter: &crate::delete::Deleter,
    recording: &mut PrunedRecording,
    owner: Option<u32>,
    by: u32,
    now: u64,
    open: &Mutex<HashSet<Id>>,
    records: &crate::delete::Owners,
    deferred: &mut Vec<PathBuf>,
) {
    let Some(key) = RecordingKey::parse(&recording.key) else {
        recording.refused = "not a recording key".into();
        return;
    };
    let (kind, id) = match key {
        RecordingKey::Observed(id) => (crate::delete::Kind::Observed, id),
        RecordingKey::Run(u, id) => (crate::delete::Kind::Run(u), id),
        RecordingKey::Owned(u, id) => (crate::delete::Kind::Owned(u), id),
    };
    let is_live = |t: &str| still_open(open, t);
    let id = id.to_string();
    match deleter.delete_kind(kind, &id, owner, by, now, &is_live, records, Some(deferred)) {
        Ok(gone) => recording.removed = gone,
        Err(why) => recording.refused = why,
    }
}

/// Require every command of a recording to pass, and its source to
/// still describe the files on disk. A failed batch aborts the selection.
fn by_commands(
    binary: &Path,
    data: &Path,
    old: Vec<PrunedRecording>,
    filters: &ttx_api::v1::CommandFilters,
    no_commands: bool,
) -> Result<(Vec<PrunedRecording>, u64), Status> {
    select_indexed(data, old, filters, no_commands, |ask| {
        history_child(binary, data, "__commands", ask, None)
    })
}

/// Large runs can exceed the history reply limit in aggregate. Retry the
/// same keys in smaller groups, keeping only one batch of stamps in memory.
fn select_indexed(
    data: &Path,
    old: Vec<PrunedRecording>,
    filters: &ttx_api::v1::CommandFilters,
    no_commands: bool,
    mut query: impl FnMut(
        &ttx_api::v1::SearchChildRequest,
    ) -> Result<ttx_api::v1::CommandMatchesReply, Status>,
) -> Result<(Vec<PrunedRecording>, u64), Status> {
    let mut old = old.into_iter();
    const MAX_BATCH: usize = 1024;
    let mut batch = MAX_BATCH;
    let mut not_indexed = 0;
    let mut taken = Vec::new();
    while old.len() > 0 {
        let n = old.len().min(batch);
        let ask = ttx_api::v1::SearchChildRequest {
            keys: old.as_slice()[..n].iter().map(|r| r.key.clone()).collect(),
            matches: true,
            filters: Some(filters.clone()),
            ..Default::default()
        };
        let reply = match query(&ask) {
            Err(error) if n > 1 && error.code() == tonic::Code::ResourceExhausted => {
                batch = n.div_ceil(2);
                continue;
            }
            result => result?,
        };

        // A single large run should not force one worker per key for the
        // rest of a prune. Leave room for the next batch to be less uniform.
        if batch < MAX_BATCH && reply.encoded_len() <= HISTORY_OUTPUT / 4 {
            batch = (batch * 2).min(MAX_BATCH);
        }
        let found: HashMap<_, _> = reply.matches.iter().map(|m| (m.key.as_str(), m)).collect();
        taken.extend(old.by_ref().take(n).filter(|r| {
            let Some(dir) = RecordingKey::parse(&r.key).map(|key| key.dir(data)) else {
                return false;
            };
            // A `ttx shell`'s observed copy is taken in empty: its commands are the shell
            // recording's. It goes with that, never on its own.
            if dir.strip_prefix(data).is_ok_and(|rel| {
                data.join("text")
                    .join(rel)
                    .join(ttx_log::tombstone::COPY_OF_OWNED)
                    .exists()
            }) {
                return false;
            }
            match found.get(r.key.as_str()) {
                Some(m) if indexed_as_is(&dir, &m.source) => {
                    takes(no_commands, filters.on_commands(), m.any, m.all_match)
                }
                _ => {
                    not_indexed += 1;
                    false
                }
            }
        }));
    }
    Ok((taken, not_indexed))
}

/// A prune request's filters, valid, and its age, none where it goes by when recordings
/// started. An older client's request carries its
/// filters in fields now reserved, and none here: refused rather than read as none.
fn prune_filters(
    request: &PruneRecordingsRequest,
) -> Result<(ttx_api::v1::CommandFilters, u64), Status> {
    let Some(filters) = request.filters.clone() else {
        return Err(Status::invalid_argument(
            "update ttx: filters are carried in `filters`",
        ));
    };
    filters.validate().map_err(Status::invalid_argument)?;
    // Recordings chosen by when they started need no age: whatever was last written to.
    let started = request.started_since_ms.is_some() || request.started_before_ms.is_some();
    let Some(older_than_secs) = filters.older_than_secs.or(started.then_some(0)) else {
        return Err(Status::invalid_argument("an age of more than none"));
    };
    Ok((filters, older_than_secs))
}

/// Whether the command filters (if `filtered`) take a recording that holds `any` command,
/// every one of which passes them if `all_match`.
fn takes(no_commands: bool, filtered: bool, any: bool, all_match: bool) -> bool {
    (no_commands && !any) || (filtered && any && all_match)
}

/// Whether the index's `source` for the recording at `dir` was derived under today's rules
/// and names every segment and output file it holds now, at its size now: nothing written
/// since is unseen by the index.
// shortcut: an assertion made since the last pass (a split) is not seen here; the next pass,
// within a minute, takes it in. Compare the assertion count too if that window matters.
fn indexed_as_is(dir: &Path, source: &str) -> bool {
    if source.ends_with(", pending")
        || source.ends_with(", torn")
        || !source.starts_with(&format!("rules {}, ", ttx_model::RULE_VERSION))
    {
        return false;
    }
    // Listed before its pack is asked: an output moved between the two is in both, not neither.
    let Ok(entries) = std::fs::read_dir(dir).map(|entries| entries.flatten().collect::<Vec<_>>())
    else {
        return false;
    };
    let tokens: HashSet<&str> = source
        .split([',', ' ', '"', '[', ']'])
        .filter(|tok| tok.contains(':'))
        .collect();
    let is_run = dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "runs");
    // What its pack holds of it counts as the files it was.
    let packed = if is_run {
        match ttx_log::packs::packed(dir) {
            Ok(packed) => packed,
            Err(_) => return false,
        }
    } else {
        Vec::new()
    };
    packed
        .iter()
        .filter(|output| !output.expired)
        .all(|output| tokens.contains(format!("{}:{}", output.name(), output.bytes).as_str()))
        && entries.iter().all(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !(name.ends_with(".seg") || name.ends_with(".out")) {
                return true;
            }
            // Gone since it was listed: into the pack, where it was counted above.
            // A segment by the length it stands for, as the indexer named it: sealing
            // one does not make it another.
            let len = if name.ends_with(".seg") {
                ttx_log::logical_len(&entry.path())
            } else {
                entry.metadata().map(|meta| meta.len())
            };
            let len = match len {
                Ok(len) => len,
                Err(e) => {
                    return name.ends_with(".out") && e.kind() == std::io::ErrorKind::NotFound;
                }
            };
            tokens.contains(format!("{name}:{len}").as_str())
        })
}

/// When a recording was last written (its segments and command output) in Unix
/// milliseconds, and the bytes its files and its rows in its pack hold. Marker files are
/// left out of the time: retention and sealing leave them long after.
fn held(dir: &Path) -> Option<(u64, u64)> {
    let (mut newest, mut bytes) = (None, 0u64);
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();

        // A segment counts as what it holds, sealed or not, and so do a run's ends: a
        // recording is no smaller in a listing, or to a filter on size, for having been
        // sealed.
        bytes = bytes.saturating_add(if name.ends_with(".seg") || name == ttx_log::piped::ENDS {
            ttx_log::logical_len(&entry.path()).unwrap_or(meta.len())
        } else {
            meta.len()
        });
        if name.ends_with(".seg") || name.ends_with(".out") {
            newest = newest.max(meta.modified().ok());
        }
    }
    // A run whose outputs were packed is no smaller and no older for it: pruning filters
    // on these two. After the directory, so one packed meanwhile is counted twice, never
    // not at all; and a pack that cannot be read holds an unknown amount.
    for output in ttx_log::packs::packed(dir).ok()? {
        if !output.expired {
            bytes += output.bytes;
            newest = newest.max(Some(
                std::time::UNIX_EPOCH + Duration::from_nanos(output.ended_ns),
            ));
        }
    }
    let since = newest?.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((u64::try_from(since.as_millis()).ok()?, bytes))
}

/// Only an observed terminal can change kind with the host log. Its proxy matters
/// only when the query accepts one of ptys and shells but not both.
fn matches_kind<'a>(
    data: &Path,
    dir: &Path,
    kinds: &[String],
    owners: impl FnOnce() -> &'a crate::delete::Owners,
) -> bool {
    use crate::retention_policy::{Kind, kind_of};

    if kinds.is_empty() {
        return true;
    }
    let accepts = |kind: Kind| kinds.iter().any(|k| k == kind.name());
    let terminals = data.join("terminals");
    let distinguish =
        dir.parent() == Some(&terminals) && accepts(Kind::Ptys) != accepts(Kind::Shells);
    accepts(kind_of(dir, &terminals, distinguish.then(owners)))
}

/// When the recording at `dir` was last written (Unix milliseconds) and the bytes it holds, if
/// it is of one of `kinds` (any, for none), last written before `cutoff_ms` and holding fewer
/// than `smaller_than` bytes (any size, for none). A kind is what retention counts it as, by
/// `owners`. Pruning and search share it.
fn of_kind_age_size<'a>(
    data: &Path,
    dir: &Path,
    kinds: &[String],
    cutoff_ms: u64,
    smaller_than: Option<u64>,
    owners: impl FnOnce() -> &'a crate::delete::Owners,
) -> Option<(u64, u64)> {
    if !matches_kind(data, dir, kinds, owners) {
        return None;
    }
    let (last_write_unix_ms, bytes) = held(dir)?;
    (last_write_unix_ms < cutoff_ms && smaller_than.is_none_or(|limit| bytes < limit))
        .then_some((last_write_unix_ms, bytes))
}

/// Match recording kind, age and size at one cutoff for a search or listing.
fn recording_filter<'a>(
    data: &'a Path,
    filters: &ttx_api::v1::CommandFilters,
) -> impl Fn(&str) -> bool + use<'a> {
    let now_ms = now_unix_ns() / 1_000_000;
    let cutoff_ms = filters.older_than_secs.map_or(u64::MAX, |secs| {
        now_ms.saturating_sub(secs.saturating_mul(1000))
    });

    // Keep the original cutoff and predicates while a search narrows the
    // worker request between pages.
    let mut kinds = Vec::new();
    for kind in &filters.kinds {
        if !kinds.contains(kind) {
            kinds.push(kind.clone());
        }
    }
    let smaller_than = filters.smaller_than_bytes;
    let owners = LazyLock::new(|| owners_cached(data));
    move |key| {
        RecordingKey::parse(key).is_some_and(|parsed| {
            of_kind_age_size(
                data,
                &parsed.dir(data),
                &kinds,
                cutoff_ms,
                smaller_than,
                || &owners,
            )
            .is_some()
        })
    }
}

/// Of the recordings `keys`, those `of_kind_age_size` passes, with their size, and apart the
/// keys of those still being written: an open run, an observed recording `is_open` says the
/// store may still write, or a managed one whose `ttx shell` still runs.
fn prune_candidates(
    data: &Path,
    keys: Vec<String>,
    cutoff_ms: u64,
    kinds: &[String],
    smaller_than: Option<u64>,
    is_open: &dyn Fn(&str) -> bool,
    owners: &crate::delete::Owners,
) -> (Vec<PrunedRecording>, Vec<String>) {
    let (mut old, mut still_written) = (Vec::new(), Vec::new());
    for key in keys {
        let Some(parsed) = RecordingKey::parse(&key) else {
            continue;
        };
        let dir = parsed.dir(data);
        // With no age, kind or size asked, one with nothing left to date or weigh it by (its
        // segments all expired) is taken too: it is still listed, and still holds its text.
        let any = cutoff_ms == u64::MAX && kinds.is_empty() && smaller_than.is_none();
        let Some((last_write_unix_ms, bytes)) =
            of_kind_age_size(data, &dir, kinds, cutoff_ms, smaller_than, || owners)
                .or(any.then_some((0, 0)))
        else {
            continue;
        };
        let open = match parsed {
            RecordingKey::Run(..) => !dir.join(ttx_log::tombstone::RUN_CLOSED).exists(),
            RecordingKey::Observed(id) => is_open(&id.to_string()),
            RecordingKey::Owned(uid, _) => crate::delete::shell_running(&dir, uid),
        };
        if open {
            still_written.push(key);
        } else {
            old.push(PrunedRecording {
                key,
                last_write_unix_ms,
                bytes,
                ..Default::default()
            });
        }
    }
    (old, still_written)
}

/// Refuse a caller other than root with `msg`.
fn require_root(uid: u32, msg: &'static str) -> Result<(), Status> {
    if uid != 0 {
        return Err(Status::permission_denied(msg));
    }
    Ok(())
}

/// Translate private spool I/O outcomes without exposing peer paths.
fn private_spool_status(error: std::io::Error) -> Status {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::PermissionDenied => Status::permission_denied("private spool access refused"),
        ErrorKind::InvalidInput | ErrorKind::NotFound => {
            Status::invalid_argument(error.to_string())
        }
        ErrorKind::QuotaExceeded | ErrorKind::StorageFull => {
            Status::resource_exhausted(error.to_string())
        }
        _ => Status::unavailable(error.to_string()),
    }
}

/// A mark as the API gives it.
fn mark_reply(recording: &str, command: &str, mark: &Mark) -> ttx_api::v1::Mark {
    ttx_api::v1::Mark {
        recording: recording.to_owned(),
        command: command.to_owned(),
        verb: mark.verb.name().to_owned(),
        level: mark.level.name().to_owned(),
        uid: mark.uid,
        at_unix_ns: mark.at_unix_ns,
    }
}

/// Have the indexer list one recording's files again: its directory's stamp, moved to now,
/// is what the indexer holds a recording settled by, and its watch reports the change.
pub(crate) fn recheck_one(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?
        .set_modified(std::time::SystemTime::now())
}

/// Have the indexer list every recording's files again: a file made in the store's own
/// directory is a change of its shape, at which the indexer holds nothing settled.
fn recheck_all(data: &Path) -> std::io::Result<()> {
    let asked = data.join("recheck");
    std::fs::write(&asked, b"")?;
    std::fs::remove_file(asked)
}

/// History with no grant is available to root and to its owner shown to be there
/// ([`person`]).
fn owner_history_scope(uid: u32, peer: &PeerPin, action: &str) -> Result<HistoryScope, Status> {
    if uid == 0 {
        return Ok(HistoryScope::All);
    }
    person(peer, action)?;
    Ok(HistoryScope::Owner(uid))
}

/// Authorize a granted operation under the requested permission bit: the
/// grant's proxy, and its owner (the holder's uid, unless a service key's
/// holder of another uid holds it).
fn granted_proxy(
    grants: &Mutex<crate::grants::Grants>,
    token: &str,
    uid: u32,
    bit: char,
) -> Result<(crate::grants::Proxy, u32), Status> {
    let grants = grants
        .lock()
        .map_err(|_| Status::internal("grants poisoned"))?;
    let grant = grants
        .usable(token, uid, now_unix_ns())
        .map_err(Status::permission_denied)?;
    if grant.any_proxy || !grant.bits.contains(bit) {
        let message = format!(
            "the token does not hold {}",
            caps::explain(&bit.to_string())
        );
        return Err(Status::permission_denied(message));
    }
    Ok((grant.proxy, grant.owner_uid))
}

/// Authorize read access with a grant bound to a live owned proxy.
fn read_grant(
    grants: &Mutex<crate::grants::Grants>,
    token: &str,
    uid: u32,
) -> Result<(crate::grants::Proxy, u32), Status> {
    let (proxy, owner) = granted_proxy(grants, token, uid, 'r')?;
    require_read_proxy(proxy, owner)?;
    Ok((proxy, owner))
}

/// Bind a live read grant to the recording named by the configured proxy:
/// the recording's owner, and its id.
fn grant_recording(
    grants: &Mutex<crate::grants::Grants>,
    token: &str,
    uid: u32,
    binary: &Path,
) -> Result<(u32, Id), Status> {
    // proxy_recording checks the proxy as read_grant would.
    let (proxy, owner) = granted_proxy(grants, token, uid, 'r')?;
    Ok((owner, proxy_recording(proxy, owner, binary, RECORDING_ID)?))
}

/// Verify the proxy lifetime and binary around its recording lookup.
fn proxy_recording(
    proxy: crate::grants::Proxy,
    uid: u32,
    binary: &Path,
    op: u8,
) -> Result<Id, Status> {
    require_read_proxy(proxy, uid)?;
    require_configured_proxy(proxy, binary)?;
    let id = crate::proxyctl::recording_id(proxy.pid, op)
        .ok_or_else(|| Status::unavailable("the proxy did not identify a recording"))?;
    require_read_proxy(proxy, uid)?;
    require_configured_proxy(proxy, binary)?;
    Ok(id)
}

/// Refuse to start again in place while a copy waits for a user's files. The process cannot
/// replace itself before they answer, and would have stopped capturing by then.
fn require_no_late_copy(tracking: &Tracking) -> Result<(), Status> {
    let late = tracking.pending_spools.late();
    if late.is_empty() {
        return Ok(());
    }
    Err(Status::failed_precondition(format!(
        "the recording directory of uid {} does not answer, and until it does the daemon cannot \
         start again in place: end that user's `ttx shell` or unmount the directory",
        late.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

/// Refuse reads after the scoped proxy exits, changes UID or its PID is reused.
fn require_read_proxy(proxy: crate::grants::Proxy, uid: u32) -> Result<(), Status> {
    if crate::live::start_ticks(proxy.pid) != Some(proxy.start)
        || crate::live::uid_of(proxy.pid) != Some(uid)
    {
        return Err(Status::failed_precondition("the token's proxy has ended"));
    }
    Ok(())
}

/// Only the daemon's configured executable may name a grant's recording.
fn require_configured_proxy(proxy: crate::grants::Proxy, binary: &Path) -> Result<(), Status> {
    if !program::is_file(program::exe_id(proxy.pid), binary) {
        return Err(Status::failed_precondition(
            "the token's proxy must run the daemon's configured ttx binary",
        ));
    }
    Ok(())
}

/// Read the target's owner and lifetime through one process directory.
fn grant_target(
    proc_root: &Path,
    pid: u32,
    expected_owner: Option<u32>,
) -> Result<(crate::grants::Proxy, u32), Status> {
    let missing = || Status::not_found(format!("no process {pid}"));
    let denied = || Status::permission_denied(format!("{pid} is not a ttx proxy of yours"));
    let dir = std::fs::File::open(proc_root.join(pid.to_string())).map_err(|_| {
        if expected_owner.is_some() {
            denied()
        } else {
            missing()
        }
    })?;
    let entry = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let owner = crate::live::read_uid(&entry.join("status"));
    if let Some(expected) = expected_owner {
        let is_proxy = std::fs::read_to_string(entry.join("comm")).is_ok_and(|c| c.trim() == "ttx");
        if !is_proxy || owner != Some(expected) {
            return Err(denied());
        }
    }
    let start = crate::live::read_start_ticks(&entry.join("stat")).ok_or_else(missing)?;
    let owner = owner.ok_or_else(|| Status::not_found("the proxy has gone"))?;
    Ok((crate::grants::Proxy { pid, start }, owner))
}

/// Who may issue a grant, and for which proxy. Root names any proxy. Anyone else
/// names a proxy of their own uid, and is shown to be a person ([`person`]: not an
/// agent the human started, decision 19).
fn issuer_of(
    live: &SharedLive,
    uid: u32,
    pid: u32,
    peer: &PeerPin,
    wanted: u32,
) -> Result<(crate::grants::Proxy, u32, String, crate::grants::Minted), Status> {
    use crate::grants::Minted;
    if uid == 0 {
        let own_proxy = {
            let live = live
                .lock()
                .map_err(|_| Status::internal("live model poisoned"))?;
            live.ctty_of(pid).and_then(|(ptr, _)| live.owner_proxy(ptr))
        };
        let target = if wanted != 0 {
            wanted
        } else {
            own_proxy.unwrap_or(0)
        };
        if target == 0 {
            return Err(Status::invalid_argument(
                "name the session (--session S) or its proxy (--proxy PID)",
            ));
        }
        let (proxy, owner) = grant_target(Path::new("/proc"), target, None)?;
        return Ok((proxy, owner, "root".into(), Minted::root()));
    }
    // Before the prompt: no one is asked for a request that names nothing.
    if wanted == 0 {
        return Err(Status::invalid_argument("name the session (--session S)"));
    }
    person(peer, "tokens are issued")?;
    let (proxy, owner) = grant_target(Path::new("/proc"), wanted, Some(uid))?;
    Ok((proxy, owner, by_sudo(uid), Minted::sudo()))
}

/// Who a command shown to be a person's ([`person`]) was from, for the record.
pub(crate) fn by_sudo(uid: u32) -> String {
    format!("uid {uid} through sudo")
}

/// Refuse unless a person was shown to be behind a non-root caller: sudo's prompt let the
/// user's own `ttx` through ([`Standing::User`], P71). Where a command was typed shows
/// nothing. The refusal tells the user's `ttx` that asking through sudo would do.
fn person(peer: &PeerPin, what: &str) -> Result<(), Status> {
    if let PeerPin::Sudo(_) = peer {
        return peer.require_live();
    }
    let mut refusal = Status::permission_denied(format!(
        "{what} on sudo's prompt, which `ttx` asks for where it has a terminal to ask on; a \
         program with none needs a token or an issuer"
    ));
    refusal.metadata_mut().insert(
        ttx_api::PERSON,
        tonic::metadata::MetadataValue::from_static("sudo"),
    );
    Err(refusal)
}

/// The reply naming a lock and the proxy it is on.
fn lock_reply(proxy: crate::grants::Proxy, lock: crate::grants::Lock) -> LockReply {
    LockReply {
        principal: lock.principal,
        expires_unix_ns: lock.expires_unix_ns,
        proxy_pid: proxy.pid,
    }
}

fn to_api(g: &crate::grants::Grant) -> ttx_api::v1::Grant {
    ttx_api::v1::Grant {
        id: g.id.to_bytes().to_vec(),
        token: String::new(),
        principal: g.principal.clone(),
        bits: g.bits.clone(),
        proxy_pid: g.proxy.pid,
        expires_unix_ns: g.expires_unix_ns,
        issuer: g.issuer.clone(),
        revoked: g.revoked,
        holder_uid: g.holder_uid,
        minted_by: g.minted.by.clone(),
        proof: g.minted.proof.into(),
    }
}

fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_token_is_refused_what_a_command_was_sent() {
        let asked = |inputs, inspect_bytes, token: Option<&str>| {
            command_preview(&ExportCommandRequest {
                inputs,
                inspect_bytes,
                token: token.map(Into::into),
                ..Default::default()
            })
            .map_err(|status| status.code())
        };
        assert!(matches!(
            asked(true, false, None),
            Ok(Some(Preview::Inputs))
        ));
        assert!(matches!(
            asked(false, true, Some("t")),
            Ok(Some(Preview::Bytes))
        ));
        assert!(matches!(asked(false, false, Some("t")), Ok(None)));
        assert_eq!(
            asked(true, false, Some("t")).err(),
            Some(tonic::Code::PermissionDenied)
        );
        assert_eq!(
            asked(true, true, None).err(),
            Some(tonic::Code::InvalidArgument)
        );
    }

    #[tokio::test]
    async fn health_snapshot_closes_after_one_backlog_and_followers_stay_live() {
        let health = Arc::new(crate::health::Health::new("current".into()));
        let subscribe = |snapshot_only, after_seq| {
            health_stream(
                Arc::clone(&health),
                WatchHealthRequest {
                    snapshot_only,
                    run: health.run.clone(),
                    after_seq,
                    ..Default::default()
                },
                health.open_stream(1000).unwrap(),
                None,
            )
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            let empty = subscribe(true, 0);
            assert_eq!(empty.metadata().get(ttx_api::HEALTH_SNAPSHOT).unwrap(), "1");
            assert!(empty.into_inner().next().await.is_none());

            // Overflow the ring and the stream queue. A new notice while the
            // queue drains belongs to the live follower only.
            for i in 1..=300 {
                health.emit(&format!("kind-{i}"), 1, "before");
            }
            let mut backlog = subscribe(true, 0).into_inner();
            assert_eq!(backlog.next().await.unwrap().unwrap().kind, "lost");
            let live = subscribe(false, 299);
            assert!(live.metadata().get(ttx_api::HEALTH_SNAPSHOT).is_none());
            let mut live = live.into_inner();
            assert_eq!(live.next().await.unwrap().unwrap().seq, 300);
            health.emit("later", 1, "after");
            assert_eq!(live.next().await.unwrap().unwrap().seq, 301);
            for seq in 45..=300 {
                assert_eq!(backlog.next().await.unwrap().unwrap().seq, seq);
            }
            assert!(backlog.next().await.is_none());
        })
        .await
        .expect("empty and full snapshots must reach EOF");
    }

    #[test]
    fn only_distinct_tracking_modes_can_reach_the_capture_loop() {
        for index in [-2, -1, 0, 1] {
            for flags in 0..32 {
                let req = SetTrackingRequest {
                    index,
                    tracked: flags & 1 != 0,
                    private: flags & 2 != 0,
                    pause: flags & 4 != 0,
                    hold: flags & 8 != 0,
                    for_secs: if flags & 16 != 0 { 30 } else { 0 },
                    ..Default::default()
                };
                let valid = match flags {
                    0 | 1 | 4 | 5 | 20 => index >= -1,
                    2 | 8 | 9 => index == -1,
                    _ => false,
                };
                assert_eq!(tracking_mode(&req).is_ok(), valid, "{req:?}");
            }
        }
    }

    #[test]
    fn only_sudo_running_the_relay_as_a_user_stands_for_that_user() {
        use Standing::{Own, Unknown, User};
        let relay: &[u8] = b"/usr/local/bin/ttx\0__root-relay\0--ready\0ttxd-as-user\0";
        let sudo: &[u8] = b"HOME=/root\0SUDO_UID=1000\0SUDO_USER=u\0";
        let of = |uid, is_ttx, pinned, cmdline: &[u8], environ: &[u8]| {
            standing(uid, is_ttx, pinned, Some(cmdline), Some(environ))
        };
        assert_eq!(of(0, true, true, relay, sudo), User(1000));
        // A user running the relay's command with the variable set is that user still.
        assert_eq!(of(1001, true, true, relay, sudo), Own);
        // Root's own relay, and any other command of root's, stay root.
        assert_eq!(
            of(0, true, true, b"ttx\0__root-relay\0--ready\0ttxd\0", sudo),
            Own
        );
        assert_eq!(of(0, true, true, b"ttx\0search\0ttxd-as-user\0", sudo), Own);
        // Asked as a user and not shown whose: no one, never root.
        assert_eq!(of(0, false, true, relay, sudo), Unknown, "another program");
        assert_eq!(of(0, true, false, relay, sudo), Unknown, "not pinned");
        assert_eq!(
            of(0, true, true, relay, b"HOME=/root\0"),
            Unknown,
            "no sudo"
        );
        assert_eq!(
            of(0, true, true, relay, b"SUDO_UID=0\0"),
            Unknown,
            "root's sudo"
        );
        assert_eq!(of(0, true, true, relay, b"NOT_SUDO_UID=1000\0"), Unknown);
        assert_eq!(standing(0, true, true, Some(relay), None), Unknown);
        assert_eq!(standing(0, true, true, None, Some(sudo)), Unknown, "gone");
        assert_eq!(
            standing(0, true, true, Some(b""), Some(sudo)),
            Unknown,
            "gone"
        );
    }

    #[tokio::test]
    async fn a_user_through_sudo_is_that_user_and_shown_to_be_there() {
        let (server, _client) = UnixStream::pair().expect("peer socket");
        // SAFETY: pidfd_open takes a process ID and flags, and returns a fresh descriptor.
        let me = Arc::new(unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0u32);
            assert!(fd >= 0, "pidfd_open: {}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(i32::try_from(fd).unwrap())
        });
        let mut request = Request::new(());
        request.extensions_mut().insert(Peer {
            cred: server.peer_cred().ok(),
            pid: Some(Arc::clone(&me)),
            no_pidfds: false,
            asker: Some(4242),
        });
        // The user's own rules, not root's and not the relay's uid.
        assert_eq!(caller(&request).unwrap().0, 4242);
        let peer = peer_handle(&request);
        assert!(matches!(peer, PeerPin::Sudo(_)));
        person(&peer, "x").expect("sudo showed the person");
        // Anyone else is refused, wherever typed, and told sudo would do.
        let refusal = person(&PeerPin::Held(me), "x").unwrap_err();
        assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
        assert_eq!(refusal.metadata().get(ttx_api::PERSON).unwrap(), "sudo");
    }

    #[tokio::test]
    async fn only_root_can_request_live_argument_previews() {
        let service = Service {
            live: Default::default(),
            sockets: Default::default(),
            tracking: None,
            grants: Default::default(),
            labels: Default::default(),
            keys: Default::default(),
            asks: Default::default(),
            history: None,
        };
        let (server, _client) = UnixStream::pair().unwrap();
        let list = |uid, include_previews| {
            let mut request = Request::new(ListRunsRequest { include_previews });
            request.extensions_mut().insert(Peer {
                cred: Some(server.peer_cred().unwrap()),
                pid: None,
                no_pidfds: true,
                asker: Some(uid),
            });
            service.list_runs(request)
        };
        assert_eq!(
            list(4242, true).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        assert!(list(4242, false).await.is_ok());
        assert!(list(0, true).await.is_ok());
    }

    #[tokio::test]
    async fn only_root_can_ask_for_the_index_to_be_rebuilt() {
        let service = Service {
            live: Default::default(),
            sockets: Default::default(),
            tracking: None,
            grants: Default::default(),
            labels: Default::default(),
            keys: Default::default(),
            asks: Default::default(),
            history: None,
        };
        let (server, _client) = UnixStream::pair().unwrap();
        let rebuild = |uid| {
            let mut request = Request::new(ttx_api::v1::RebuildIndexRequest {});
            request.extensions_mut().insert(Peer {
                cred: Some(server.peer_cred().unwrap()),
                pid: None,
                no_pidfds: true,
                asker: Some(uid),
            });
            service.rebuild_index(request)
        };
        assert_eq!(
            rebuild(4242).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        // Root is let past the gate, to a daemon that here records nothing.
        assert_ne!(
            rebuild(0).await.unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    #[tokio::test]
    async fn private_writes_require_credentials_and_a_live_peer_handle() {
        let mut request = Request::new(());
        assert_eq!(
            private_peer(&request).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
        let (server, _client) = UnixStream::pair().expect("peer socket");
        let cred = server.peer_cred().expect("socket credentials");
        request.extensions_mut().insert(Peer {
            cred: Some(cred),
            pid: None,
            no_pidfds: false,
            asker: None,
        });
        assert!(
            peer_handle(&request).require_live().is_err(),
            "a caller that could not be pinned is not taken on its pid alone"
        );
        request.extensions_mut().insert(Peer {
            cred: Some(cred),
            pid: None,
            no_pidfds: true,
            asker: None,
        });
        assert!(peer_handle(&request).require_live().is_ok());
        let self_pid = std::process::id();
        assert_eq!(caller(&request).unwrap(), (cred.uid(), self_pid));
        assert_eq!(
            private_peer(&request).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );

        let pidfd = |pid: u32| {
            // SAFETY: pidfd_open takes a process ID and flags.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0u32) };
            assert!(fd >= 0, "pidfd_open: {}", io::Error::last_os_error());
            // SAFETY: a successful pidfd_open returns a fresh descriptor.
            unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).unwrap()) }
        };
        let handle = Arc::new(pidfd(self_pid));
        request.extensions_mut().insert(Peer {
            cred: Some(cred),
            pid: Some(Arc::clone(&handle)),
            no_pidfds: false,
            asker: None,
        });
        let (uid, pid, claimed) = private_peer(&request).expect("original peer");
        assert_eq!((uid, pid), (cred.uid(), self_pid));
        assert!(Arc::ptr_eq(&claimed, &handle));
        require_live_peer(&claimed).expect("peer still alive");

        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .expect("peer process");
        let retired = pidfd(child.id());
        assert!(child.wait().expect("reap peer").success());
        assert_eq!(
            require_live_peer(&retired).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn private_spool_errors_have_distinct_statuses() {
        for (kind, code) in [
            (
                io::ErrorKind::PermissionDenied,
                tonic::Code::PermissionDenied,
            ),
            (io::ErrorKind::InvalidInput, tonic::Code::InvalidArgument),
            (io::ErrorKind::NotFound, tonic::Code::InvalidArgument),
            (io::ErrorKind::QuotaExceeded, tonic::Code::ResourceExhausted),
            (io::ErrorKind::StorageFull, tonic::Code::ResourceExhausted),
            (io::ErrorKind::Other, tonic::Code::Unavailable),
        ] {
            let status = private_spool_status(io::Error::new(kind, "synthetic error detail"));
            assert_eq!(status.code(), code, "{kind:?}");
            if kind == io::ErrorKind::PermissionDenied {
                assert_eq!(status.message(), "private spool access refused");
            }
        }
    }

    #[test]
    fn full_control_queues_let_a_client_retry_without_waiting_for_the_recorder() {
        let bell = crate::bell::Bell::new().unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let queue = Rung::new(tx, &bell);
        queue.try_send(1).unwrap();
        let busy = control_queue_error(queue.try_send(2).unwrap_err());
        assert_eq!(busy.code(), tonic::Code::ResourceExhausted);
        assert!(busy.message().contains("too busy"));
        assert_eq!(rx.try_recv().unwrap(), 1);
        queue.try_send(3).unwrap();
        drop(rx);
        let stopped = control_queue_error(queue.try_send(4).unwrap_err());
        assert_eq!(stopped.code(), tonic::Code::Unavailable);
    }

    #[test]
    fn user_slots_enforce_both_limits_and_return_capacity_on_drop() {
        use super::UserSlot;
        use std::collections::HashMap;
        use std::sync::{LazyLock, Mutex};

        static COUNTS: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
        let first = UserSlot::take(&COUNTS, 1000, 2, 3).unwrap();
        let second = UserSlot::take(&COUNTS, 1000, 2, 3).unwrap();
        assert!(UserSlot::take(&COUNTS, 1000, 2, 3).is_none());
        let third = UserSlot::take(&COUNTS, 1001, 2, 3).unwrap();
        assert!(UserSlot::take(&COUNTS, 1002, 2, 3).is_none());

        drop(second);
        let replacement = UserSlot::take(&COUNTS, 1000, 2, 3).unwrap();
        assert!(UserSlot::take(&COUNTS, 1001, 2, 3).is_none());
        drop((first, third, replacement));
        assert!(COUNTS.lock().unwrap().is_empty());
    }

    #[test]
    fn recording_keys_only_accept_the_exact_store_spelling() {
        let id = Id::from_u128(u128::MAX);
        assert!(RecordingKey::parse(&id.to_string()) == Some(RecordingKey::Observed(id)));
        assert!(RecordingKey::parse(&format!("owned/0/{id}")) == Some(RecordingKey::Owned(0, id)));
        assert!(
            RecordingKey::parse(&format!("runs/{}/{id}", u32::MAX))
                == Some(RecordingKey::Run(u32::MAX, id))
        );
        for key in [
            RecordingKey::Observed(id),
            RecordingKey::Owned(7, id),
            RecordingKey::Run(7, id),
        ] {
            assert!(RecordingKey::parse(&key.to_string()) == Some(key));
        }
        for invalid in [
            id.to_string().to_ascii_uppercase(),
            id.to_string().replace('-', ""),
            id.to_legacy(),
            format!("/{id}"),
            format!("owned/+1/{id}"),
            format!("owned/4294967296/{id}"),
            format!("owned/1/{id}/"),
            format!("owned//{id}"),
            format!("terminals/1/{id}"),
        ] {
            assert!(
                RecordingKey::parse(&invalid).is_none(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn only_the_dashboard_names_a_sign_in_and_only_in_its_shape() {
        use super::signed_in;
        assert_eq!(signed_in(None, None, false).unwrap(), "");
        assert_eq!(
            signed_in(Some("3000-0123456789ab"), Some(1000), true).unwrap(),
            " for dashboard sign-in 3000-0123456789ab approved by login uid 1000"
        );
        assert!(signed_in(Some("3000-0123456789ab"), None, false).is_err());
        assert!(signed_in(None, Some(0), false).is_err());
        assert!(signed_in(None, Some(0), true).is_err());
        assert!(signed_in(Some("3000-xyz"), None, true).is_err());
    }

    #[test]
    fn a_listing_keeps_the_newest_with_commands_and_the_newest_without() {
        let counted = [("d", 1), ("b", 2), ("a", 3)]
            .into_iter()
            .map(|(key, commands)| {
                let facts = ttx_api::v1::recording_counts_reply::Count {
                    commands: Some(commands),
                };
                (key.to_owned(), facts)
            })
            .collect();
        let newest = || ["f", "e", "d", "c", "b", "a"].map(String::from).to_vec();
        let mut keys = newest();
        super::newest_of_each(&mut keys, Some(&counted), 2, &mut |_| true);
        assert_eq!(keys, ["f", "e", "d", "b"]);
        // Uncounted, it is the newest and no more.
        let mut keys = newest();
        super::newest_of_each(&mut keys, None, 2, &mut |_| true);
        assert_eq!(keys, ["f", "e"]);
        // One that is gone gives its place to the next, and only those in reach are asked.
        let (mut keys, mut asked) = (newest(), Vec::new());
        super::newest_of_each(&mut keys, Some(&counted), 2, &mut |key| {
            asked.push(key.to_owned());
            key != "e" && key != "d"
        });
        assert_eq!(keys, ["f", "c", "b", "a"]);
        assert_eq!(asked, ["f", "e", "d", "c", "b", "a"]);
        let (mut keys, mut asked) = (newest(), 0);
        super::newest_of_each(&mut keys, None, 2, &mut |_| {
            asked += 1;
            true
        });
        assert_eq!((keys.len(), asked), (2, 2));
    }

    #[test]
    fn a_recordings_shell_is_the_first_known_one_seen_writing_to_it() {
        let dir = tempfile::tempdir().unwrap();
        for (name, writers, want) in [
            (
                "shelled",
                &["sshd-session", "fish", "bash"][..],
                Some("fish"),
            ),
            ("program", &["cargo", "rustc"][..], None),
        ] {
            let recording = dir.path().join(name);
            std::fs::create_dir(&recording).unwrap();
            let mut log = ttx_log::Writer::create(&recording.join("a.seg"), Id::now()).unwrap();
            for comm in writers {
                log.append(&ttx_frame::encode(&frame::Frame {
                    time: None,
                    body: Some(frame::frame::Body::Output(frame::Output {
                        writer: Some(frame::Writer {
                            comm: (*comm).into(),
                            ..Default::default()
                        }),
                        data: b"x".to_vec(),
                        ..Default::default()
                    })),
                }))
                .unwrap();
            }
            log.sync().unwrap();
            // Written this instant, a recording with no shell yet may still get one: only a
            // shell that was found is remembered.
            let fresh = format!("fresh-{name}");
            assert_eq!(
                super::shell_seen(&fresh, &recording, u64::MAX / 2).as_deref(),
                want
            );
            // Written long ago, so the answer is settled and remembered.
            assert_eq!(super::shell_seen(name, &recording, 1).as_deref(), want);
            std::fs::remove_dir_all(&recording).unwrap();
            assert_eq!(
                super::shell_seen(&fresh, &recording, u64::MAX / 2).as_deref(),
                want
            );
            assert_eq!(
                super::shell_seen(name, &recording, 1).as_deref(),
                want,
                "remembered"
            );
        }
    }

    #[test]
    fn a_run_key_names_one_users_run_and_is_that_users_alone() {
        let id = Id::now();
        let key = RecordingKey::parse(&format!("runs/1000/{id}")).expect("key");
        assert!(key == RecordingKey::Run(1000, id));
        let data = Path::new("/data");
        assert_eq!(key.dir(data), data.join("runs/1000").join(id.to_string()));
        assert!(RecordingKey::Run(1000, id).owned_by(1000, data));
        assert!(!RecordingKey::Run(1000, id).owned_by(1001, data));
        for wrong in [
            format!("runs/01000/{id}"),
            format!("runs/1000/../{id}"),
            "runs/1000".into(),
        ] {
            assert!(RecordingKey::parse(&wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn a_recording_was_last_written_when_its_newest_segment_was() {
        use std::time::{Duration, UNIX_EPOCH};
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(super::segments_held(dir.path()), None);
        for (name, seconds) in [("a.seg", 10), ("b.seg", 20), ("b.expired", 30)] {
            std::fs::write(dir.path().join(name), [0; 7]).unwrap();
            let file = std::fs::File::options()
                .write(true)
                .open(dir.path().join(name))
                .unwrap();
            file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
                .unwrap();
        }
        // Two segments of seven bytes; the marker beside them counts for neither fact.
        assert_eq!(super::segments_held(dir.path()), Some((20_000, 14)));
    }

    #[test]
    fn a_terminal_is_opened_through_a_process_that_holds_it_and_no_other_is() {
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::MetadataExt;
        use std::process::{Child, Command, Stdio};
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty fills both descriptors; the other arguments may be null.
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
        // SAFETY: both descriptors are fresh and owned here.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // openpty's own descriptors would pass to every child. A copy closes on exec.
        let unshared = |end: OwnedFd| end.try_clone().expect("clone");
        let (master, slave) = (unshared(master), unshared(slave));
        let device = std::fs::File::from(slave.try_clone().expect("clone"))
            .metadata()
            .expect("slave")
            .rdev();
        let index = i32::try_from(libc::minor(device)).expect("pts index");
        // Each end is held by a child, as its only descriptor of ours. Only the first 256 of
        // a holder are looked through, and this process has more open while other tests run.
        let hold = |end: Stdio| -> Child {
            Command::new("sleep")
                .arg("30")
                .stdin(end)
                .spawn()
                .expect("a holder")
        };
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("pts")).expect("mkdir");
        let decoy =
            std::fs::File::create(dir.path().join("pts").join(index.to_string())).expect("decoy");
        let mut holders = [hold(slave.into()), hold(master.into()), hold(decoy.into())];
        let [of_slave, of_master, of_decoy] = holders.each_ref().map(Child::id);
        let found = super::open_slave(&[of_slave], index).expect("the holder's pts");
        let same = std::fs::File::from(found).metadata().expect("found").rdev();
        assert_eq!(same, device);
        // The master side is no slave of that number, and nor is a file that is only named like one.
        assert!(super::open_slave(&[of_master, of_decoy], index).is_none());
        assert!(super::open_slave(&[of_slave], 1_000_000).is_none());
        assert!(super::open_slave(&[u32::MAX - 1], index).is_none());
        for holder in &mut holders {
            holder.kill().expect("kill");
            holder.wait().expect("reap");
        }
    }

    #[test]
    fn only_a_process_with_cap_sys_admin_in_effect_counts_as_an_administrator() {
        // Full capabilities, then everything but CAP_SYS_ADMIN (bit 21), then none.
        assert!(super::holds_admin(
            b"Name:\tttx\nCapEff:\t000001ffffffffff\n"
        ));
        assert!(!super::holds_admin(
            b"Name:\tttx\nCapEff:\t000001ffffdfffff\n"
        ));
        assert!(!super::holds_admin(b"CapEff:\t0000000000000000\n"));
        // Permitted or bounding capabilities that are not in effect do not count.
        assert!(!super::holds_admin(
            b"CapPrm:\t000001ffffffffff\nCapBnd:\t000001ffffffffff\n"
        ));
        assert!(!super::holds_admin(b"CapEff:\tnonsense\n"));
    }

    #[test]
    fn replay_is_resolved_only_for_the_recordings_own_raw_segment() {
        use ttx_id::Id;

        let data = tempfile::tempdir().expect("store");
        let recording = Id::from_u128(1).to_string();
        let id = Id::from_u128(2);
        let dir = data.path().join("terminals").join(&recording);
        std::fs::create_dir_all(&dir).expect("recording");
        let segment = dir.join(format!("{id}.seg"));
        std::fs::write(&segment, [0; 100]).expect("raw segment");
        let mut hit = StoreHit {
            recording,
            segment: id.to_bytes().to_vec(),
            offset: Some(24),
            ..Default::default()
        };
        assert!(super::resolve_store_hit(data.path(), &mut hit, true));
        assert_eq!(hit.replay_path, segment.to_str().expect("UTF-8"));
        assert!(hit.replay_requires_root);

        std::fs::write(ttx_log::tombstone::expired_marker(&segment), "expired").expect("marker");
        assert!(super::resolve_store_hit(data.path(), &mut hit, false));
        assert!(hit.raw_expired && hit.replay_path.is_empty());
        // A provisional screen may have no replay coordinate at all.
        hit.offset = None;
        assert!(super::resolve_store_hit(data.path(), &mut hit, false));
        ttx_log::tombstone::bury(&dir, "deleted").expect("tombstone");
        assert!(!super::resolve_store_hit(data.path(), &mut hit, false));
        hit.recording = "../../outside".into();
        assert!(!super::resolve_store_hit(data.path(), &mut hit, false));
        assert!(!hit.raw_expired && hit.replay_path.is_empty());
    }
    use super::*;
    use crate::grants::{Grants, Proxy};
    use ttx_frame::v1;

    #[tokio::test]
    async fn a_cut_live_frame_reports_loss_even_after_valid_output() {
        let (socket, mut proxy) = UnixStream::pair().expect("socket pair");
        proxy
            .write_all(b"\x03\0\0\0one\x03\0\0\0x")
            .await
            .expect("proxy frames");
        drop(proxy);
        let (tx, mut rx) = mpsc::channel(2);
        let error = tx
            .clone()
            .try_reserve_owned()
            .expect("terminal status slot");
        stream_live(socket, tx, error, || Ok(())).await;
        assert_eq!(
            rx.recv().await.expect("valid frame").expect("bytes").data,
            b"one"
        );
        assert_eq!(
            rx.recv()
                .await
                .expect("terminal status")
                .expect_err("cut frame")
                .code(),
            tonic::Code::DataLoss
        );
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn an_export_of_a_run_that_expired_whole_says_when_it_did() {
        let data = tempfile::tempdir().expect("store");
        let runs = data.path().join("runs/1000");
        std::fs::create_dir_all(&runs).expect("runs");
        let id = Id::from_u128(7);
        // 2026-12-20 00:00:00 UTC.
        let at = 1_797_724_800 * 1_000_000_000;
        ttx_log::expired::append(&runs, &[&id.to_string()], at).expect("ledger");
        let said = |key| {
            let whole = ExportSelection::Recording(None, false);
            let refused = start_export(Path::new("/none"), data.path(), key, whole, None);
            refused.expect_err("nothing to export").message().to_owned()
        };
        let expired = format!("recording {id} expired on 2026-12-20: nothing of it is kept");
        assert_eq!(said(RecordingKey::Run(1000, id)), expired);
        let unknown = "recording is unavailable";
        assert_eq!(said(RecordingKey::Run(1001, id)), unknown);
        assert_eq!(said(RecordingKey::Owned(1000, id)), unknown);
    }

    #[test]
    fn a_question_a_damaged_index_cannot_answer_is_told_what_mends_it() {
        use std::os::unix::process::ExitStatusExt;

        let refused = |code: i32| index_refusal(std::process::ExitStatus::from_raw(code << 8));
        let damaged = refused(index_notice::EXIT_INDEX_DAMAGED).expect("a refusal");
        assert!(damaged.message().contains("ttx store rebuild-index"));
        let older = refused(index_notice::EXIT_INDEX_OLDER).expect("a refusal");
        assert!(!older.message().contains("rebuild-index"));
        let unstarted = refused(index_notice::EXIT_NOT_SANDBOXED).expect("a refusal");
        assert!(unstarted.message().contains("sandbox"));
        let missing = refused(index_notice::EXIT_NOT_RUN).expect("a refusal");
        assert!(missing.message().contains("installed beside ttxd"));
        assert!(refused(0).is_none() && refused(1).is_none());
    }

    #[tokio::test]
    async fn export_expiry_survives_the_sandbox_without_forwarding_stderr() {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "echo sensitive-path >&2; exit 82"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (tx, mut rx) = mpsc::channel(2);
        let error = tx.clone().try_reserve_owned().unwrap();
        stream_export(child, tx, error, || Ok(())).await;
        let status = rx.recv().await.unwrap().unwrap_err();
        assert_eq!(status.code(), tonic::Code::OutOfRange);
        assert!(status.message().contains("expired"));
        assert!(!status.message().contains("sensitive-path"));
    }

    #[tokio::test]
    async fn a_failed_export_reports_an_error_after_its_buffered_stdout() {
        let child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "printf prefix; exit 7"])
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("export child");
        let (tx, mut rx) = mpsc::channel(2);
        let error = tx.clone().try_reserve_owned().expect("terminal error slot");
        stream_export(child, tx, error, || Ok(())).await;
        assert_eq!(
            rx.recv().await.expect("prefix").expect("bytes").data,
            b"prefix"
        );
        assert_eq!(
            rx.recv()
                .await
                .expect("terminal status")
                .expect_err("child failed")
                .code(),
            tonic::Code::FailedPrecondition
        );
        assert!(rx.recv().await.is_none());
    }

    #[test]
    fn a_grant_target_requires_the_owner_and_start_time_from_proc() {
        let proc = tempfile::tempdir().expect("proc fixture");
        let entry = proc.path().join("42");
        std::fs::create_dir(&entry).expect("process directory");
        std::fs::write(entry.join("comm"), "ttx\n").expect("command name");
        std::fs::write(entry.join("status"), "Uid: 1000 1001 1001 1001\n").expect("status");
        let stat = entry.join("stat");
        std::fs::write(&stat, format!("42 (ttx) S {}99\n", "0 ".repeat(18))).expect("stat");

        let (proxy, owner) = grant_target(proc.path(), 42, Some(1000)).expect("owned proxy");
        assert_eq!(proxy, crate::grants::Proxy { pid: 42, start: 99 });
        assert_eq!(owner, 1000);
        assert_eq!(
            grant_target(proc.path(), 42, Some(1001))
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        std::fs::write(entry.join("comm"), "other\n").expect("other command name");
        assert_eq!(
            grant_target(proc.path(), 42, Some(1000))
                .unwrap_err()
                .code(),
            tonic::Code::PermissionDenied
        );
        assert_eq!(grant_target(proc.path(), 42, None).unwrap(), (proxy, owner));
        std::fs::remove_file(stat).expect("process lifetime no longer available");
        assert_eq!(
            grant_target(proc.path(), 42, None).unwrap_err().code(),
            tonic::Code::NotFound
        );
    }

    #[test]
    fn reading_history_requires_the_right_bit_uid_and_proxy_lifetime() {
        let grants = Mutex::new(Grants::default());
        let pid = std::process::id();
        let uid = crate::live::uid_of(pid).expect("current UID");
        let start = crate::live::start_ticks(pid).expect("current process start");
        let proxy = Proxy { pid, start };
        let exe = std::env::current_exe().expect("test binary");
        require_configured_proxy(proxy, &exe).expect("matching binary");
        assert!(require_configured_proxy(proxy, exe.parent().expect("binary directory")).is_err());
        let issue = |bits, proxy| {
            grants
                .lock()
                .expect("grants")
                .issue(
                    uid,
                    "read-test",
                    bits,
                    60,
                    proxy,
                    "test".into(),
                    crate::grants::Minted::default(),
                    now_unix_ns(),
                )
                .expect("grant")
        };
        let (grant, token) = issue("r", proxy);
        assert_eq!(
            read_grant(&grants, &token, uid).expect("own read"),
            (proxy, uid)
        );
        assert!(read_grant(&grants, &token, uid + 1).is_err());
        assert_eq!(
            granted_proxy(&grants, &token, uid, 'l')
                .unwrap_err()
                .message(),
            "the token does not hold l (live observation)"
        );
        let (_, observer) = issue("l", proxy);
        assert_eq!(
            granted_proxy(&grants, &observer, uid, 'l').expect("live observer"),
            (proxy, uid)
        );
        assert_eq!(
            read_grant(&grants, &observer, uid).unwrap_err().message(),
            "the token does not hold r (read history)"
        );
        let (_, write_only) = issue("x", proxy);
        assert!(read_grant(&grants, &write_only, uid).is_err());
        let (_, stale) = issue(
            "r",
            Proxy {
                start: start + 1,
                ..proxy
            },
        );
        assert!(read_grant(&grants, &stale, uid).is_err());
        grants
            .lock()
            .expect("grants")
            .revoke(grant.id, uid)
            .expect("revoke");
        assert!(read_grant(&grants, &token, uid).is_err());
    }

    #[test]
    fn a_key_holder_of_another_uid_reads_the_owners_session_and_the_owner_cannot_use_its_grant() {
        let grants = Mutex::new(Grants::default());
        let pid = std::process::id();
        let uid = crate::live::uid_of(pid).expect("current UID");
        let proxy = Proxy {
            pid,
            start: crate::live::start_ticks(pid).expect("current process start"),
        };
        let link = crate::grants::KeyLink {
            key: Id::try_now().expect("id"),
            session: Id::try_now().expect("id"),
        };
        let holder = uid + 1;
        let (grant, token) = grants
            .lock()
            .expect("grants")
            .issue_for_key(uid, "ci", "lrx", 60, proxy, holder, link, now_unix_ns())
            .expect("grant");
        assert_eq!(grant.principal, format!("uid{uid}/key:ci"));
        // The proxy, and the owner's checks of it, stay the owner's.
        assert_eq!(
            read_grant(&grants, &token, holder).expect("holder reads"),
            (proxy, uid)
        );
        assert!(read_grant(&grants, &token, uid).is_err(), "not the holder");
    }

    fn owner(uids: &[u32]) -> v1::Owner {
        v1::Owner {
            uids: uids.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn a_uid_searches_what_is_its_alone_and_still_there() {
        let data = tempfile::tempdir().expect("tempdir");
        let id = |n: u128| ttx_id::Id::from_u128(n).to_string();
        for n in 1..=4 {
            std::fs::create_dir_all(data.path().join("terminals").join(id(n))).expect("mkdir");
        }
        let owned = crate::owned::store_dir(data.path(), 1000);
        std::fs::create_dir_all(owned.join(id(9))).expect("mkdir");
        std::fs::create_dir_all(owned.join("not-an-id")).expect("mkdir");
        let mut owners = crate::delete::Owners::new();
        owners.insert(id(1), vec![owner(&[1000])]);
        // Root's once, or another's: not 1000's.
        owners.insert(id(2), vec![owner(&[1000]), owner(&[0, 1000])]);
        owners.insert(id(3), vec![owner(&[1001])]);
        // 1000's but deleted.
        owners.insert(id(4), vec![owner(&[1000])]);
        ttx_log::tombstone::bury(&data.path().join("terminals").join(id(4)), "x").expect("bury");
        let mut keys = allowed_keys(data.path(), 1000, &owners);
        keys.sort();
        let mut want = vec![id(1), format!("owned/1000/{}", id(9))];
        want.sort();
        assert_eq!(keys, want);
        let mut root = live_recording_keys(data.path());
        root.sort();
        assert_eq!(root, [id(1), id(2), id(3), format!("owned/1000/{}", id(9))]);
    }
    #[test]
    fn prune_takes_whole_recordings_older_than_the_cutoff_and_leaves_open_ones() {
        let data = tempfile::tempdir().expect("data");
        let id = |n: u128| Id::from_u128(n).to_string();
        let old = std::time::SystemTime::now() - Duration::from_secs(7200);
        let recording = |dir: &str, written: std::time::SystemTime, closed: bool| {
            let dir = data.path().join(dir);
            std::fs::create_dir_all(&dir).expect("dir");
            let seg = std::fs::File::create(dir.join("a.seg")).expect("segment");
            seg.set_len(10).expect("size");
            seg.set_modified(written).expect("mtime");
            if closed {
                std::fs::write(dir.join(ttx_log::tombstone::RUN_CLOSED), b"").expect("closed");
            }
        };
        recording(&format!("runs/1000/{}", id(1)), old, true);
        recording(&format!("runs/1000/{}", id(2)), old, false);
        recording(&format!("terminals/{}", id(3)), old, false);
        recording(&format!("terminals/{}", id(4)), old, false);
        recording(
            &format!("owned/1000/{}", id(5)),
            std::time::SystemTime::now(),
            false,
        );
        let keys = vec![
            format!("runs/1000/{}", id(1)),
            format!("runs/1000/{}", id(2)),
            id(3),
            id(4),
            format!("owned/1000/{}", id(5)),
        ];
        let cutoff = u64::try_from(
            (old + Duration::from_secs(60))
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_millis(),
        )
        .expect("ms");
        let open = id(4);
        let is_open = |key: &str| key == open;
        // The daemon's record that a `ttx shell`'s proxy owned the third: retention counts it
        // with shells, and so does pruning.
        let owners = crate::delete::Owners::from([(
            id(3),
            vec![ttx_frame::v1::Owner {
                uids: vec![1000],
                proxy_pid: 4242,
                ..Default::default()
            }],
        )]);
        let (found, still) = prune_candidates(
            data.path(),
            keys.clone(),
            cutoff,
            &[],
            None,
            &is_open,
            &owners,
        );
        let found: Vec<_> = found.iter().map(|r| (r.key.as_str(), r.bytes)).collect();
        assert_eq!(found, [(keys[0].as_str(), 10), (keys[2].as_str(), 10)]);
        assert_eq!(still, [keys[1].clone(), keys[3].clone()]);
        let (pipes, still) = prune_candidates(
            data.path(),
            keys.clone(),
            cutoff,
            &["pipes".into()],
            None,
            &is_open,
            &owners,
        );
        let pipes: Vec<_> = pipes.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(pipes, [keys[0].as_str()]);
        assert_eq!(still, [keys[1].clone()]);
        // With no age asked, one written this instant goes, and so does one whose segments
        // have all expired: nothing dates it, and it is still listed.
        let expired = format!("runs/1000/{}", id(6));
        std::fs::create_dir_all(data.path().join(&expired)).expect("dir");
        std::fs::write(data.path().join(&expired).join("a.expired"), b"").expect("marker");
        std::fs::write(
            data.path()
                .join(&expired)
                .join(ttx_log::tombstone::RUN_CLOSED),
            b"",
        )
        .expect("closed");
        let all = [keys.clone(), vec![expired.clone()]].concat();
        let (found, _) = prune_candidates(
            data.path(),
            all.clone(),
            u64::MAX,
            &[],
            None,
            &is_open,
            &owners,
        );
        let found: Vec<_> = found.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(
            found,
            [
                keys[0].as_str(),
                keys[2].as_str(),
                keys[4].as_str(),
                expired.as_str()
            ]
        );
        let (aged, _) = prune_candidates(data.path(), all, cutoff, &[], None, &is_open, &owners);
        assert!(
            aged.iter().all(|r| r.key != expired),
            "an age asked is not met by one nothing dates"
        );
        for (kind, want) in [("shells", vec![keys[2].as_str()]), ("ptys", vec![])] {
            let (found, _) = prune_candidates(
                data.path(),
                keys.clone(),
                cutoff,
                &[kind.into()],
                None,
                &is_open,
                &owners,
            );
            let found: Vec<_> = found.iter().map(|r| r.key.as_str()).collect();
            assert_eq!(found, want, "{kind}");
        }
        // Ten bytes each: smaller than ten takes none, than eleven takes both.
        for (limit, taken) in [(10, 0), (11, 2)] {
            let (small, _) = prune_candidates(
                data.path(),
                keys.clone(),
                cutoff,
                &[],
                Some(limit),
                &is_open,
                &owners,
            );
            assert_eq!(small.len(), taken, "smaller than {limit}");
        }
        // What search looks in: the same kind, age and size, open or not.
        let searched = |filters: ttx_api::v1::CommandFilters| {
            let mut kept = keys.clone();
            let matches = recording_filter(data.path(), &filters);
            kept.retain(|key| matches(key));
            kept
        };
        let pipes = ttx_api::v1::CommandFilters {
            kinds: vec!["pipes".into()],
            ..Default::default()
        };
        assert_eq!(searched(pipes), keys[..2]);
        let hour_old = ttx_api::v1::CommandFilters {
            older_than_secs: Some(3600),
            ..Default::default()
        };
        assert_eq!(searched(hour_old), keys[..4]);
        let small = ttx_api::v1::CommandFilters {
            smaller_than_bytes: Some(10),
            ..Default::default()
        };
        assert!(searched(small).is_empty());
    }
    #[test]
    fn preview_checks_identity_even_when_the_count_did_not_change() {
        let id = selection_id(vec!["a", "b"], false);
        assert_eq!(id, selection_id(vec!["b", "a"], false));
        assert_ne!(id, selection_id(vec!["a", "c"], false));
        assert_ne!(id, selection_id(vec!["a", "b"], true));
    }

    #[test]
    fn a_prune_request_without_its_filters_or_an_age_is_refused() {
        // An older ttx's: its age, kinds and patterns sit in reserved fields.
        let old = PruneRecordingsRequest {
            delete: true,
            ..Default::default()
        };
        let refused = prune_filters(&old).expect_err("old shape");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert!(refused.message().contains("update ttx"), "{refused:?}");
        let ageless = PruneRecordingsRequest {
            filters: Some(ttx_api::v1::CommandFilters::default()),
            ..old.clone()
        };
        assert!(prune_filters(&ageless).is_err());
        let aged = PruneRecordingsRequest {
            filters: Some(ttx_api::v1::CommandFilters {
                older_than_secs: Some(60),
                ..Default::default()
            }),
            ..old
        };
        assert_eq!(prune_filters(&aged).expect("valid").1, 60);
        // Chosen by when they started, recordings need no age: any last write will do.
        let day = PruneRecordingsRequest {
            filters: Some(Default::default()),
            started_before_ms: Some(1),
            ..Default::default()
        };
        assert_eq!(prune_filters(&day).expect("by start").1, 0);
    }

    #[test]
    fn oversized_prune_checks_retry_without_skipping_or_returning_partial_selections() {
        let data = tempfile::tempdir().unwrap();
        let old: Vec<_> = (1..=5)
            .map(|n| {
                let key = format!("runs/1000/{}", Id::from_u128(n));
                std::fs::create_dir_all(data.path().join(&key)).unwrap();
                PrunedRecording {
                    key,
                    ..Default::default()
                }
            })
            .collect();
        let ask = |request: &ttx_api::v1::SearchChildRequest| {
            if request.keys.len() > 2 {
                return Err(Status::resource_exhausted("history reply is too large"));
            }
            Ok(ttx_api::v1::CommandMatchesReply {
                matches: request
                    .keys
                    .iter()
                    .map(|key| ttx_api::v1::CommandMatch {
                        key: key.clone(),
                        source: format!("rules {}, output []", ttx_model::RULE_VERSION),
                        ..Default::default()
                    })
                    .collect(),
            })
        };
        let all = ttx_api::v1::CommandFilters::default();
        let result = select_indexed(data.path(), old.clone(), &all, true, ask).unwrap();
        assert_eq!(result, (old.clone(), 0));

        // A single stamp that cannot fit, or an unrelated worker failure,
        // must fail the whole request, including earlier successful batches.
        for code in [tonic::Code::ResourceExhausted, tonic::Code::Unavailable] {
            let error = select_indexed(data.path(), old.clone(), &all, true, |request| {
                if request.keys.len() == 1 {
                    return Err(Status::new(code, "last recording failed"));
                }
                ask(request)
            })
            .unwrap_err();
            assert_eq!(error.code(), code);
        }
    }

    #[test]
    fn command_filters_take_only_what_they_name_and_only_what_the_index_saw_as_it_is() {
        // --no-commands: none; command filters: some, every one passing; both: either.
        assert!(takes(true, false, false, true));
        assert!(!takes(true, false, true, true));
        assert!(takes(false, true, true, true));
        assert!(!takes(false, true, true, false));
        assert!(
            !takes(false, true, false, true),
            "no commands is not every command passing"
        );
        assert!(takes(true, true, false, true) && takes(true, true, true, true));
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("a.seg"), [0; 10]).expect("segment");
        std::fs::write(dir.path().join("closed"), b"").expect("marker");
        let rules = format!("rules {}, ", ttx_model::RULE_VERSION);
        let source = |rest: &str| format!("{rules}{rest}");
        assert!(indexed_as_is(dir.path(), &source("x, a.seg:10")));
        assert!(!indexed_as_is(dir.path(), &source("x, a.seg:10, pending")));
        assert!(!indexed_as_is(dir.path(), &source("x, a.seg:10, torn")));
        assert!(
            !indexed_as_is(dir.path(), "rules 0, x, a.seg:10"),
            "older rules"
        );
        assert!(
            !indexed_as_is(dir.path(), &source("x, a.seg:100")),
            "a size is not a prefix"
        );
        assert!(!indexed_as_is(dir.path(), &source("x, a.seg:1")));
        assert!(
            !indexed_as_is(dir.path(), &source("x, ba.seg:10")),
            "a name is not a suffix"
        );
        std::fs::write(dir.path().join("1-0.out"), [0; 3]).expect("output");
        assert!(
            !indexed_as_is(dir.path(), &source("x, a.seg:10")),
            "output unseen"
        );
        assert!(indexed_as_is(
            dir.path(),
            &source(r#"output ["1-0.out:3"], a.seg:10"#)
        ));
        assert_eq!(held(dir.path()).map(|(_, bytes)| bytes), Some(13));
    }

    #[test]
    fn a_run_is_no_smaller_for_having_its_ends_sealed() {
        let data = tempfile::tempdir().expect("data");
        let run = data.path().join("runs/1000/run");
        std::fs::create_dir_all(&run).expect("run");
        std::fs::write(run.join("a.seg"), [0; 10]).expect("segment");
        let ends = run.join(ttx_log::piped::ENDS);
        std::fs::write(&ends, [0; 32 * 300]).expect("ends");
        let before = held(&run);
        assert_eq!(before.map(|(_, bytes)| bytes), Some(9610));
        let sealing = ttx_log::Sealing::prepare(&ends, data.path()).expect("prepare");
        assert!(sealing.expect("worth it").commit().expect("commit"));
        assert!(std::fs::metadata(&ends).expect("meta").len() < 9600);
        assert_eq!(held(&run), before);
    }

    #[test]
    fn a_runs_packed_output_counts_as_the_file_it_was() {
        let data = tempfile::tempdir().expect("data");
        let hour = 3_600_000;
        let run = data
            .path()
            .join("runs/1000")
            .join(ttx_id::Id::from_parts(2 * hour, 1).to_string());
        std::fs::create_dir_all(&run).expect("run");
        std::fs::write(run.join("a.seg"), [0; 10]).expect("segment");
        let source = |rest: &str| format!("rules {}, {rest}", ttx_model::RULE_VERSION);
        let before = held(&run).expect("held");
        let (pack, id) = ttx_log::packs::place(&run).expect("place");
        let db = ttx_log::packs::writer(&pack).expect("writer");
        // Ended an hour after the segment was written here.
        let ended_ns = (before.0 + hour) * 1_000_000;
        ttx_log::packs::insert(&db, &id, 2, 0, ended_ns, &[7; 40]).expect("insert");
        assert!(
            !indexed_as_is(&run, &source("x, a.seg:10")),
            "packed output unseen"
        );
        assert!(indexed_as_is(
            &run,
            &source(r#"output ["2-0.out:40"], a.seg:10"#)
        ));
        // Neither smaller nor older for having been packed: pruning filters on both.
        assert_eq!(held(&run), Some((before.0 + hour, before.1 + 40))); // An expired row holds nothing now, and need not be named.
        ttx_log::packs::insert(&db, &id, 3, 0, ended_ns + 1, &[7; 90]).expect("insert");
        db.execute("update output set records = null where cid = 3", [])
            .expect("expire");
        assert!(indexed_as_is(
            &run,
            &source(r#"output ["2-0.out:40"], a.seg:10"#)
        ));
        assert_eq!(held(&run), Some((before.0 + hour, before.1 + 40)));
        // A pack that cannot be read: the run is not known to be indexed as it is, nor
        // how much it holds, and so passes no filter.
        drop(db);
        std::fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        assert!(!indexed_as_is(
            &run,
            &source(r#"output ["2-0.out:40"], a.seg:10"#)
        ));
        assert_eq!(held(&run), None);
    }
}
