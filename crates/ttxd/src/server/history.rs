//! Scoped history queries and recording listings over the sandboxed index.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tonic::Status;
use ttx_api::v1::{
    ListStoreCommandsReply, ListStoreCommandsRequest, SearchStoreReply, StoreRecordings,
};
use ttx_id::Id;
use ttx_log::tombstone::{is_tombstoned, no_links};

use super::{
    RecordingKey, allowed_keys, canonical_id, canonical_uid, history_child, owners_cached,
    resolve_store_hit,
};

/// The recordings a history request may read.
pub(super) enum HistoryScope {
    All,
    Owner(u32),
    OwnedRecording { uid: u32, id: Id },
}

impl HistoryScope {
    /// Explicit recording keys for a scoped request.
    pub(super) fn keys(self, data: &Path) -> Option<Vec<String>> {
        match self {
            Self::All => None,
            Self::Owner(uid) => Some(allowed_keys(data, uid, &owners_cached(data))),
            Self::OwnedRecording { uid, id } => Some(vec![format!("owned/{uid}/{id}")]),
        }
    }
}

/// Intersect a request's recording with its already authorized scope.
pub(super) fn restrict_recording(
    data: &Path,
    keys: &mut Option<Vec<String>>,
    recording: Option<String>,
) -> Result<(), Status> {
    let Some(recording) = recording else {
        return Ok(());
    };
    let key = RecordingKey::parse(&recording)
        .ok_or_else(|| Status::invalid_argument("invalid recording key"))?;
    if let Some(keys) = keys {
        keys.retain(|candidate| *candidate == recording);
    } else {
        *keys = Some(if recording_available(data, &key.dir(data)) {
            vec![recording]
        } else {
            Vec::new()
        });
    }
    Ok(())
}

/// Run one search in the sandboxed child and keep only hits it may show.
pub(super) fn search_child(
    binary: &Path,
    data: &Path,
    scope: HistoryScope,
    query: String,
    limit: u32,
    recording: Option<String>,
    filters: Option<ttx_api::v1::CommandFilters>,
) -> Result<SearchStoreReply, Status> {
    if query.len() > 4096 {
        return Err(Status::invalid_argument("a query is at most 4 KiB"));
    }
    if let Some(filters) = &filters {
        filters.validate().map_err(Status::invalid_argument)?;
    }
    let filtered = filters.is_some();
    let mut keys = scope.keys(data);
    let requires_root = keys.is_some();
    restrict_recording(data, &mut keys, recording)?;
    if keys.as_ref().is_some_and(Vec::is_empty) {
        return Ok(SearchStoreReply {
            filters_applied: filtered,
            ..Default::default()
        });
    }
    let all = keys.is_none();
    let request = ttx_api::v1::SearchChildRequest {
        query,
        keys: keys.clone().unwrap_or_default(),
        limit: limit.clamp(1, 250),
        all,
        filters,
        ..Default::default()
    };
    let mut reply: SearchStoreReply = history_child(binary, data, "__search", request)?;
    if filtered && !reply.filters_applied {
        return Err(Status::failed_precondition(
            "update ttx to apply output search metadata filters",
        ));
    }
    reply.filters_applied = filtered;
    if let Some(keys) = keys {
        let keys: std::collections::HashSet<_> = keys.into_iter().collect();
        reply.hits.retain(|h| keys.contains(&h.recording));
    }
    reply
        .hits
        .retain_mut(|hit| resolve_store_hit(data, hit, requires_root));
    Ok(reply)
}

/// Query derived commands for eligible recordings and check that each still exists.
/// The scope check catches faulty replies. The worker can read the global index.
pub(super) fn commands_child(
    binary: &Path,
    data: &Path,
    scope: HistoryScope,
    req: &ListStoreCommandsRequest,
    labels: &Mutex<crate::labels::Labels>,
) -> Result<ListStoreCommandsReply, Status> {
    if req.query.len() > 4096 {
        return Err(Status::invalid_argument("a query is at most 4 KiB"));
    }
    if req.command_id.as_ref().is_some_and(|id| id.len() != 16) {
        return Err(Status::invalid_argument("a command id is 16 bytes"));
    }
    if let Some(position) = &req.page_before
        && (req.recordings_only
            || req.command_id.is_some()
            || position.id.len() != 16
            || i64::try_from(position.start_ns).is_err())
    {
        return Err(Status::invalid_argument("invalid command listing cursor"));
    }
    if let Some(filters) = &req.filters {
        if req.recordings_only {
            return Err(Status::invalid_argument(
                "metadata filters require commands",
            ));
        }
        filters.validate().map_err(Status::invalid_argument)?;
    }
    let mut keys = scope.keys(data);
    restrict_recording(data, &mut keys, req.recording.clone())?;
    let mut keys = keys.unwrap_or_else(|| live_recording_keys(data));
    if req.terminals_only && req.recording.is_none() {
        keys.retain(|key| !key.starts_with("runs/"));
    }
    let limit = req.limit.clamp(1, 250);
    if req.recordings_only {
        let query = req.query.to_uppercase();
        // A copy, so the lock is not held while the store is walked.
        let labels = labels
            .lock()
            .map_err(|_| Status::internal("labels poisoned"))?
            .clone();
        // A recording is found by its key or by the name it was given.
        keys.retain(|key| {
            (key.to_ascii_uppercase().contains(&query)
                || labels
                    .get(key)
                    .is_some_and(|label| label.to_uppercase().contains(&query)))
                && RecordingKey::parse(key)
                    .is_some_and(|key| recording_available(data, &key.dir(data)))
        });
        // All key forms end in a 26-character time-ordered ID.
        keys.sort_unstable_by(|a, b| {
            b[b.len() - 26..]
                .cmp(&a[a.len() - 26..])
                .then_with(|| a.cmp(b))
        });
        // The index counts each one's commands. A list is still a list without them: the
        // index may not be built yet, or the installed ttx may predate the question.
        let counted = (req.facts && !keys.is_empty())
            .then(|| {
                let request = ttx_api::v1::SearchChildRequest {
                    keys: keys.clone(),
                    counts: true,
                    ..Default::default()
                };
                history_child::<ListStoreCommandsReply>(binary, data, "__commands", request)
                    .inspect_err(|status| {
                        if status.code() != tonic::Code::Unavailable {
                            eprintln!("ttxd: counting commands: {}", status.message());
                        }
                    })
                    .ok()?
                    .recordings
                    .map(|counted| counted.facts)
            })
            .flatten();
        // Runs and terminals are cut to their newest apart: neither crowds out the other.
        let (mut runs, mut rest): (Vec<String>, Vec<String>) =
            keys.drain(..).partition(|key| key.starts_with("runs/"));
        newest_of_each(&mut rest, counted.as_ref(), limit as usize);
        newest_of_each(&mut runs, counted.as_ref(), limit as usize);
        keys = rest;
        keys.append(&mut runs);
        // One list again, newest first, as its readers take it.
        keys.sort_unstable_by(|a, b| {
            b[b.len() - 26..]
                .cmp(&a[a.len() - 26..])
                .then_with(|| a.cmp(b))
        });
        let labels = keys
            .iter()
            .filter_map(|key| Some((key.clone(), labels.get(key)?.clone())))
            .collect();
        // Whose each terminal was, by the store's own records of it.
        let owners = if req.facts {
            owners_cached(data)
        } else {
            Arc::default()
        };
        let facts = keys
            .iter()
            .filter(|_| req.facts)
            .map(|key| {
                let parsed = RecordingKey::parse(key);
                let (written_ms, bytes) = parsed
                    .as_ref()
                    .and_then(|key| segments_held(&key.dir(data)))
                    .unwrap_or_default();
                let run = match &parsed {
                    Some(run @ RecordingKey::Run(..)) => run_seen(key, &run.dir(data)),
                    _ => None,
                };
                let uid = match &parsed {
                    Some(RecordingKey::Owned(uid, _) | RecordingKey::Run(uid, _)) => Some(*uid),
                    _ => owners.get(key).and_then(|records| {
                        let first = *records.first()?.uids.first()?;
                        records
                            .iter()
                            .all(|o| crate::delete::sole(o, first))
                            .then_some(first)
                    }),
                };
                let facts = ttx_api::v1::RecordingFacts {
                    commands: counted.as_ref().map(|counted| {
                        counted
                            .get(key)
                            .and_then(|facts| facts.commands)
                            .unwrap_or(0)
                    }),
                    written_ms,
                    bytes,
                    uid,
                    // Only the daemon's own recordings: a spool's frames are its user's to shape.
                    shell: match &parsed {
                        Some(observed @ RecordingKey::Observed(_)) => {
                            shell_seen(key, &observed.dir(data), written_ms)
                        }
                        _ => None,
                    }
                    .unwrap_or_default(),
                    launcher: run
                        .clone()
                        .map(|(launcher, _)| launcher)
                        .unwrap_or_default(),
                    terminal: run.map(|(_, terminal)| terminal).unwrap_or_default(),
                };
                (key.clone(), facts)
            })
            .collect();
        return Ok(ListStoreCommandsReply {
            recordings: Some(StoreRecordings {
                keys,
                labels,
                facts,
            }),
            ..Default::default()
        });
    }
    if keys.is_empty() {
        return Ok(ListStoreCommandsReply {
            filters_applied: req.filters.is_some(),
            page_applied: req.page_before.is_some(),
            ..Default::default()
        });
    }
    let request = ttx_api::v1::SearchChildRequest {
        keys: keys.clone(),
        limit,
        query: req.query.clone(),
        command_id: req.command_id.clone(),
        filters: req.filters.clone(),
        page_before: req.page_before.clone(),
        ..Default::default()
    };
    let mut reply: ListStoreCommandsReply = history_child(binary, data, "__commands", request)?;
    if req.filters.is_some() && !reply.filters_applied {
        return Err(Status::failed_precondition(
            "update ttx to apply command metadata filters",
        ));
    }
    if req.page_before.is_some() && !reply.page_applied {
        return Err(Status::failed_precondition(
            "update ttx to page command listings",
        ));
    }
    let keys: std::collections::HashSet<_> = keys.into_iter().collect();
    reply.commands.retain(|row| {
        row.id.len() == 16
            && i64::try_from(row.start_ns).is_ok()
            && req.command_id.as_ref().is_none_or(|id| *id == row.id)
            && keys.contains(&row.recording)
            && req
                .page_before
                .as_ref()
                .is_none_or(|page| (row.start_ns, &row.id) < (page.start_ns, &page.id))
    });
    // Advance over a recording that expired after the worker took its scoped snapshot.
    let next_page_before = reply
        .commands
        .last()
        .filter(|_| req.command_id.is_none() && reply.commands.len() == limit as usize)
        .map(|row| ttx_api::v1::CommandPageBefore {
            start_ns: row.start_ns,
            id: row.id.clone(),
        });
    reply.commands.retain(|row| {
        RecordingKey::parse(&row.recording)
            .is_some_and(|key| recording_available(data, &key.dir(data)))
    });
    if req.command_id.is_none() {
        for row in &mut reply.commands {
            row.output = None;
        }
    }
    Ok(ListStoreCommandsReply {
        commands: reply.commands,
        recordings: None,
        filters_applied: req.filters.is_some(),
        page_applied: req.page_before.is_some(),
        next_page_before,
    })
}

/// Root's command query includes retained directories regardless of owner.
pub(super) fn live_recording_keys(data: &Path) -> Vec<String> {
    let mut keys: Vec<_> = recording_ids(data, &data.join("terminals"))
        .into_iter()
        .map(|id| id.to_string())
        .collect();
    let owned = data.join("owned");
    if !no_links(data, &owned) {
        return keys;
    }
    for (kind, root) in [("owned", owned), ("runs", data.join("runs"))] {
        if !no_links(data, &root) {
            continue;
        }
        for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some(uid) = name.to_str().and_then(canonical_uid) else {
                continue;
            };
            keys.extend(
                recording_ids(data, &entry.path())
                    .into_iter()
                    .map(|id| format!("{kind}/{uid}/{id}")),
            );
        }
    }
    keys
}

/// Enumerate real recording directories that have not been deleted.
pub(super) fn recording_ids(data: &Path, parent: &Path) -> Vec<Id> {
    if !no_links(data, parent) {
        return Vec::new();
    }
    std::fs::read_dir(parent)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_dir()) && !is_tombstoned(&entry.path())
        })
        .filter_map(|entry| canonical_id(entry.file_name().to_str()?))
        .collect()
}

/// Cut a newest-first list to the newest `limit`. Where the commands were counted, to the
/// newest `limit` that have any and the newest `limit` that have none: most terminals are
/// opened by programs for themselves, and would crowd out the ones somebody worked in.
pub(super) fn newest_of_each(
    keys: &mut Vec<String>,
    counted: Option<&HashMap<String, ttx_api::v1::RecordingFacts>>,
    limit: usize,
) {
    let Some(counted) = counted else {
        return keys.truncate(limit);
    };
    let (mut busy, mut quiet) = (0, 0);
    keys.retain(|key| {
        let commands = counted.get(key).and_then(|facts| facts.commands);
        let seen = if commands.unwrap_or(0) > 0 {
            &mut busy
        } else {
            &mut quiet
        };
        *seen += 1;
        *seen <= limit
    });
}

/// What a run's first frame says of it: its launcher (`name pid`, empty for a catch-all) and
/// the recording of the terminal the launcher was on, if any. The daemon wrote the frame and
/// it does not change: remembered once read.
fn run_seen(key: &str, dir: &Path) -> Option<(String, String)> {
    use ttx_frame::v1::frame::Body;
    static SEEN: Mutex<Option<HashMap<String, (String, String)>>> = Mutex::new(None);
    if let Some(known) = SEEN
        .lock()
        .ok()
        .and_then(|seen| seen.as_ref()?.get(key).cloned())
    {
        return Some(known);
    }
    // The daemon's own note beside the segments, which outlives them; a run from before
    // there was one says it in its first frame, while it still has that.
    let noted = std::fs::read_to_string(dir.join(ttx_log::tombstone::RUN_LAUNCHER))
        .ok()
        .and_then(|note| {
            let mut lines = note.lines();
            Some((
                lines.next()?.to_owned(),
                lines.next().unwrap_or("").to_owned(),
            ))
        });
    let found = match noted {
        Some(found) => found,
        None => {
            let mut segments: Vec<PathBuf> = std::fs::read_dir(dir)
                .ok()?
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|e| e == "seg"))
                .collect();
            segments.sort();
            let first = ttx_log::Reader::open(segments.first()?)
                .ok()?
                .next()?
                .ok()?;
            let Body::Run(run) = ttx_frame::decode(&first).ok()?.body? else {
                return None;
            };
            let launcher = match (run.launcher_pid, run.launcher_comm.as_str()) {
                (0, _) => String::new(),
                (pid, "") => pid.to_string(),
                (pid, comm) => format!("{comm} {pid}"),
            };
            let terminal = <[u8; 16]>::try_from(run.terminal.as_slice())
                .map(|id| Id::from_bytes(id).to_string())
                .unwrap_or_default();
            (launcher, terminal)
        }
    };
    if let Ok(mut seen) = SEEN.lock() {
        let seen = seen.get_or_insert_with(HashMap::new);
        if seen.len() >= 20_000 {
            seen.clear();
        }
        seen.insert(key.to_owned(), found.clone());
    }
    Some(found)
}

/// The shell that wrote to a recording's terminal: the first of its early output frames a
/// known shell wrote. A terminal a program opened for itself has none. Remembered once the
/// answer is settled: found, looked for through every early frame, or not found in a
/// recording an hour quiet.
pub(super) fn shell_seen(key: &str, dir: &Path, written_ms: u64) -> Option<String> {
    use ttx_frame::v1::frame::Body;
    const FRAMES: usize = 400;
    static SEEN: Mutex<Option<HashMap<String, Option<String>>>> = Mutex::new(None);
    if let Some(known) = SEEN
        .lock()
        .ok()
        .and_then(|seen| seen.as_ref()?.get(key).cloned())
    {
        return known;
    }
    let mut segments: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|e| e == "seg"))
        .collect();
    segments.sort();
    let mut read = 0;
    let found = ttx_log::Reader::open(segments.first()?)
        .ok()?
        .take(FRAMES)
        .map_while(Result::ok)
        .inspect(|_| read += 1)
        .find_map(|payload| match ttx_frame::decode(&payload).ok()?.body? {
            Body::Output(output) => {
                let comm = output.writer?.comm;
                crate::live::SHELLS.contains(&comm.as_str()).then_some(comm)
            }
            _ => None,
        });
    let quiet = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .is_ok_and(|now| now.as_millis() > u128::from(written_ms) + 3_600_000);
    if (found.is_some() || read == FRAMES || quiet)
        && let Ok(mut seen) = SEEN.lock()
    {
        let seen = seen.get_or_insert_with(HashMap::new);
        // Deleted recordings are never asked after again: start over rather than keep them all.
        if seen.len() >= 20_000 {
            seen.clear();
        }
        seen.insert(key.to_owned(), found.clone());
    }
    found
}

/// When a recording's newest segment was last written, in Unix milliseconds, and the bytes
/// its segments hold. Only segments: retention and sealing leave marker files beside them
/// long after.
pub(super) fn segments_held(dir: &Path) -> Option<(u64, u64)> {
    let (mut newest, mut bytes) = (None, 0u64);
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        if entry.path().extension().is_none_or(|e| e != "seg") {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        bytes += meta.len();
        newest = newest.max(meta.modified().ok());
    }
    let since = newest?.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((u64::try_from(since.as_millis()).ok()?, bytes))
}

/// Whether a recording can still be read through the store.
pub(super) fn recording_available(data: &Path, dir: &Path) -> bool {
    no_links(data, dir) && dir.is_dir() && !is_tombstoned(dir)
}
