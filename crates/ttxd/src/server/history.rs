//! Scoped history queries and recording listings over the sandboxed index.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tonic::Status;
use ttx_api::v1::{
    CommandFilters, CommandPageBefore, ListStoreCommandsReply, ListStoreCommandsRequest,
    RecordingCountsReply, SearchChildRequest, SearchStoreReply, StoreCommand, StoreRecordings,
    recording_counts_reply::Count,
};
use ttx_frame::Message;
use ttx_id::Id;
use ttx_log::tombstone::{is_tombstoned, no_links};
use ttx_log::unsearchable::Unsearchable;

use crate::labels::Labels;

use super::{
    RecordingKey, allowed_keys, allowed_terminal_keys, canonical_uid, history_child, matches_kind,
    owners_cached, recording_filter, resolve_store_hit, run_keys, sole_owner,
};

/// What root's rules keep out of search in each recording a reply names, read once a reply:
/// the second word, after the indexer's, which kept it out of the index first.
#[derive(Default)]
struct Unsearchables(HashMap<String, Unsearchable>);

impl Unsearchables {
    fn of(&mut self, data: &Path, recording: &str) -> &Unsearchable {
        self.0.entry(recording.to_owned()).or_insert_with(|| {
            RecordingKey::parse(recording)
                .map(|key| Unsearchable::read(&key.dir(data)))
                .unwrap_or_default()
        })
    }

    /// Whether a hit, by where its lines began, is one the rules keep out.
    fn hides_hit(&mut self, data: &Path, hit: &ttx_api::v1::StoreHit) -> bool {
        let start = match hit.segment_range.as_deref() {
            Some(range) => ttx_log::parse_segment_selection(range).map(|ids| *ids.start()),
            None => <[u8; 16]>::try_from(hit.segment.as_slice())
                .ok()
                .map(Id::from_bytes),
        };
        let at = start.zip(hit.offset);
        let u = self.of(data, &hit.recording);
        // A hit that says not where it began cannot be told apart in a recording with a note.
        match at {
            Some(coordinate) => u.hides(coordinate),
            None => !u.is_empty(),
        }
    }

    /// Whether a command is one the rules keep out: a run's by its kernel id, a terminal's
    /// by when it began.
    fn hides_command(&mut self, data: &Path, row: &ttx_api::v1::StoreCommand) -> bool {
        let u = self.of(data, &row.recording);
        row.cid.is_some_and(|cid| u.hides_command(cid)) || u.hides_time(row.start_ns)
    }
}

/// Whether a hit begins where a command starts whose output was removed on purpose: the
/// ledger is the first word, and the index, which an indexer clears in its own time, is
/// not served past it.
fn removed_output(data: &Path, hit: &ttx_api::v1::StoreHit) -> bool {
    let (Some(key), Ok(segment), Some(offset)) = (
        RecordingKey::parse(&hit.recording),
        <[u8; 16]>::try_from(hit.segment.as_slice()),
        hit.offset,
    ) else {
        return false;
    };
    ttx_log::removals::has_removed_offset(&key.dir(data), segment, offset)
}

/// The recordings a history request may read.
pub(super) enum HistoryScope {
    All,
    Owner(u32),
    OwnedRecording { uid: u32, id: Id },
}

impl HistoryScope {
    fn owner(&self) -> Option<u32> {
        match self {
            Self::Owner(uid) => Some(*uid),
            _ => None,
        }
    }

    /// Explicit recording keys for a scoped request.
    pub(super) fn keys(self, data: &Path) -> Option<Vec<String>> {
        match self {
            Self::All => None,
            Self::Owner(uid) => Some(allowed_keys(data, uid, &owners_cached(data))),
            Self::OwnedRecording { uid, id } => Some(vec![format!("owned/{uid}/{id}")]),
        }
    }

    /// A named recording can be authorized directly. A pipes-only query can
    /// never include an observed terminal, even if it has a sole owner.
    fn query_keys(
        self,
        data: &Path,
        recording: Option<String>,
        filters: Option<&CommandFilters>,
    ) -> Result<Option<Vec<String>>, Status> {
        if let Self::Owner(uid) = self {
            let pipes_only = pipes_only(filters);
            if let Some(name) = recording {
                let key = RecordingKey::parse(&name)
                    .ok_or_else(|| Status::invalid_argument("invalid recording key"))?;
                let allowed = (!pipes_only || matches!(key, RecordingKey::Run(..)))
                    && key.owned_by(uid, data)
                    && recording_available(data, &key.dir(data));
                return Ok(Some(allowed.then_some(name).into_iter().collect()));
            }
            if pipes_only {
                return Ok(Some(run_keys(data, uid).collect()));
            }
            return Ok(self.keys(data));
        }
        let mut keys = self.keys(data);
        restrict_recording(data, &mut keys, recording)?;
        Ok(keys)
    }
}

/// Pipe recordings never need ownership evidence from the host log.
fn pipes_only(filters: Option<&CommandFilters>) -> bool {
    filters.is_some_and(|f| !f.kinds.is_empty() && f.kinds.iter().all(|kind| kind == "pipes"))
}

/// Observed terminals have no UID in their keys. Send their exact names
/// and defer directory and deletion checks to the hits the index returns.
fn observed_keys(data: &Path, uid: u32, filters: Option<&CommandFilters>) -> Vec<String> {
    if pipes_only(filters) {
        return Vec::new();
    }
    owners_cached(data)
        .iter()
        .filter(|(_, records)| sole_owner(records, uid))
        .map(|(id, _)| id.clone())
        .collect()
}

/// Owner records outlive their directories. Only probe the whole list when
/// it might crowd out a 44-byte continuation plus its protobuf tag and length.
fn fit_observed_keys(data: &Path, request: &mut SearchChildRequest, max_input: usize) {
    if request.owner_uid.is_some() && request.encoded_len() + 46 > max_input {
        request.keys.retain(|key| {
            Id::parse_canonical(key)
                .is_some_and(|id| recording_available(data, &RecordingKey::Observed(id).dir(data)))
        });
    }
}

/// Check canonical owner prefixes. Observed terminal IDs have no prefix,
/// so the caller must establish their membership separately.
fn owner_key(recording: &str, uid: u32, observed: impl FnOnce() -> bool) -> Option<RecordingKey> {
    let key = RecordingKey::parse(recording)?;
    let authorized = match key {
        RecordingKey::Run(owner, _) | RecordingKey::Owned(owner, _) => owner == uid,
        RecordingKey::Observed(_) => observed(),
    };
    authorized.then_some(key)
}

/// Refresh once per check, and only when a page includes observed terminals.
fn still_owned(data: &Path, uid: u32) -> impl Fn(&str) -> bool + '_ {
    let owners = LazyLock::new(|| owners_cached(data));
    move |key| {
        owners
            .get(key)
            .is_some_and(|records| sole_owner(records, uid))
    }
}

/// Check the worker's claims before reading even the recording's privacy notes.
/// A UID query names only observed terminals. An explicit list limits all
/// kinds of recording, including the caller's own runs and owned terminals.
fn retain_scoped_hits(
    data: &Path,
    owner: Option<u32>,
    by_owner: bool,
    keys: &HashSet<String>,
    reply: &mut SearchStoreReply,
) {
    if !by_owner || owner.is_none() {
        reply.hits.retain(|hit| keys.contains(&hit.recording));
    }
    let Some(uid) = owner else {
        return;
    };
    let owns = still_owned(data, uid);
    reply.hits.retain(|hit| {
        owner_key(&hit.recording, uid, || {
            keys.contains(&hit.recording) && owns(&hit.recording)
        })
        .is_some_and(|key| recording_available(data, &key.dir(data)))
    });
}

/// A revoked row can be a cursor or a command collected on a previous
/// page. Dropping it would turn a full page into a false end of history.
fn confirm_observed(data: &Path, uid: u32, observed: &HashSet<&str>) -> Result<(), Status> {
    if !observed.iter().copied().all(still_owned(data, uid)) {
        return Err(Status::aborted(
            "terminal ownership changed, retry the command listing",
        ));
    }
    Ok(())
}

/// A selected row may have disappeared or lost its sole owner while a later
/// page or the exact command counts were being read.
fn confirm_recordings(data: &Path, owner: Option<u32>, keys: &[String]) -> Result<(), Status> {
    let mut observed = HashSet::new();
    for key in keys {
        let Some(parsed) =
            RecordingKey::parse(key).filter(|parsed| recording_available(data, &parsed.dir(data)))
        else {
            return Err(Status::aborted("recording changed, retry the listing"));
        };
        if owner.is_some() && matches!(parsed, RecordingKey::Observed(_)) {
            observed.insert(key.as_str());
        }
    }
    if let Some(uid) = owner {
        confirm_observed(data, uid, &observed)?;
    }
    Ok(())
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

/// Drop unrelated kinds without opening segments or output packs.
fn retain_kinds(data: &Path, keys: &mut Vec<String>, kinds: &[String]) {
    if kinds.is_empty() {
        return;
    }
    let owners = LazyLock::new(|| owners_cached(data));
    keys.retain(|key| {
        RecordingKey::parse(key)
            .is_some_and(|key| matches_kind(data, &key.dir(data), kinds, || &owners))
    });
}

/// Time available to fill a sparse page before returning a continuation.
const REFILL_BUDGET: Duration = Duration::from_millis(1500);

/// Run one search in the sandboxed child and keep only hits it may show.
pub(super) fn search_child(
    binary: &Path,
    data: &Path,
    scope: HistoryScope,
    asked: ttx_api::v1::SearchStoreRequest,
) -> Result<SearchStoreReply, Status> {
    let ttx_api::v1::SearchStoreRequest {
        query,
        limit,
        recording,
        filters,
        cursor,
        oldest_first,
        started_since_unix_ns,
        started_before_unix_ns,
    } = asked;
    if query.len() > 4096 {
        return Err(Status::invalid_argument("a query is at most 4 KiB"));
    }
    if !matches!(cursor.len(), 0 | 44) {
        return Err(Status::invalid_argument("invalid search cursor"));
    }
    if let Some(filters) = &filters {
        filters.validate().map_err(Status::invalid_argument)?;
    }
    let filtered = filters.is_some();
    let requires_root = !matches!(scope, HistoryScope::All);
    let window = (started_since_unix_ns, started_before_unix_ns);
    let windowed = window != (None, None);
    let owner = scope.owner();
    let (owner_uid, mut keys) = match scope {
        HistoryScope::Owner(uid)
            if recording.is_none() && !windowed && data.join("index/index.sqlite").is_file() =>
        {
            (Some(uid), Some(observed_keys(data, uid, filters.as_ref())))
        }
        _ => (None, scope.query_keys(data, recording, filters.as_ref())?),
    };
    if windowed {
        let keys = keys.get_or_insert_with(|| recording_keys(data, false));
        retain_window(data, keys, window, true);
    }
    if let Some(keys) = &mut keys
        && let Some(filters) = filters.as_ref().filter(|f| f.on_recordings())
    {
        retain_kinds(data, keys, &filters.kinds);
        if owner_uid.is_none()
            && let [only] = keys.as_slice()
            && !recording_filter(data, filters)(only)
        {
            keys.clear();
        }
    }
    if owner_uid.is_none() && keys.as_ref().is_some_and(Vec::is_empty) {
        return Ok(SearchStoreReply {
            filters_applied: filtered || windowed,
            paged: true,
            ..Default::default()
        });
    }
    let all = keys.is_none();
    let mut request = ttx_api::v1::SearchChildRequest {
        query,
        keys: keys.unwrap_or_default(),
        owner_uid,
        limit: limit.clamp(1, 250),
        all,
        filters,
        search_cursor: cursor,
        oldest_first,
        ..Default::default()
    };
    fit_observed_keys(data, &mut request, super::HISTORY_INPUT);
    let mut keys = None;

    // Measuring a recording can require opening its pack. Check only recordings
    // with authorized hits. A single recording was checked in full above.
    let matches = request
        .filters
        .as_ref()
        .filter(|f| f.on_recordings() && (owner_uid.is_some() || request.keys.len() != 1))
        .map(|filters| recording_filter(data, filters));
    let mut checked = HashMap::new();
    let mut can_narrow = true;
    let mut unsearchable = Unsearchables::default();
    let refill_until = Instant::now() + REFILL_BUDGET;
    // The page before, where it held nothing to show: what the caller gets if the
    // search cannot go on from it.
    let mut reached = None;
    loop {
        let paging = !request.search_cursor.is_empty() || oldest_first;
        let before = checked.len();
        let mut reply: SearchStoreReply = match history_child(
            binary,
            data,
            "__search",
            &request,
            reached.is_some().then_some(refill_until),
        ) {
            Ok(reply) => reply,
            Err(error) => return reached.ok_or(error),
        };
        if request.owner_uid.is_some() && !reply.owner_applied {
            return Err(Status::failed_precondition("update ttx to search by owner"));
        }
        reply.owner_applied = false;
        if filtered && !reply.filters_applied {
            return Err(Status::failed_precondition(
                "update ttx to apply output search metadata filters",
            ));
        }
        if (paging || matches.is_some()) && !reply.paged {
            return Err(Status::failed_precondition("update ttx to page a search"));
        }
        reply.filters_applied = filtered || windowed;
        if !request.all {
            // Oversized scopes fail at the worker boundary before allocating
            // a duplicate set of keys for reply checks.
            let keys = keys.get_or_insert_with(|| request.keys.iter().cloned().collect());
            retain_scoped_hits(data, owner, request.owner_uid.is_some(), keys, &mut reply);
        }
        reply.hits.retain_mut(|hit| {
            !unsearchable.hides_hit(data, hit)
                && !removed_output(data, hit)
                && resolve_store_hit(data, hit, requires_root)
                && matches.as_ref().is_none_or(|matches| {
                    *checked
                        .entry(hit.recording.clone())
                        .or_insert_with(|| matches(&hit.recording))
                })
        });

        // Replay resolution and size filters can open many packs. Check the
        // observed hits again after that work, before handing back the page.
        if let Some(uid) = owner {
            let owns = still_owned(data, uid);
            reply
                .hits
                .retain(|h| h.recording.contains('/') || owns(&h.recording));
        }

        // A page none of whose hits may be shown is not handed back empty while there is
        // time to look further: a caller would ask again for each such page. The time
        // is shared by all follow-up workers.
        if !reply.hits.is_empty() || reply.next_cursor.is_empty() || Instant::now() >= refill_until
        {
            return Ok(reply);
        }

        // A common word can fill thousands of pages from a rejected run.
        // Narrow the remaining search once we know that is possible. The
        // cursor is a position in time, independent of the recording list.
        request.search_cursor.clone_from(&reply.next_cursor);
        if can_narrow && checked.len() > before {
            can_narrow = narrow_search(
                data,
                &mut request,
                &mut keys,
                &checked,
                super::HISTORY_INPUT,
            )?;
            if can_narrow && request.keys.is_empty() {
                reply.next_cursor.clear();
                return Ok(reply);
            }
        }
        reached = Some(reply);
    }
}

/// Keep the worker's explicit keys and the daemon's reply checks in sync.
/// If the list would not fit, keep the original scope for all later pages.
fn narrow_search(
    data: &Path,
    request: &mut SearchChildRequest,
    allowed: &mut Option<HashSet<String>>,
    checked: &HashMap<String, bool>,
    max_input: usize,
) -> Result<bool, Status> {
    let Some(filters) = &request.filters else {
        return Ok(false);
    };
    if !request.all && request.owner_uid.is_none() {
        request.keys.retain(|key| {
            let keep = checked.get(key) != Some(&false);
            if !keep && let Some(keys) = allowed {
                keys.remove(key);
            }
            keep
        });
        return Ok(true);
    }

    let mut candidates = if let Some(uid) = request.owner_uid {
        let mut keys = HistoryScope::Owner(uid)
            .query_keys(data, None, Some(filters))?
            .expect("owner scope always has explicit keys");

        // A new owner fact must not add an observed terminal mid-search.
        keys.retain(|key| {
            key.contains('/') || allowed.as_ref().is_some_and(|set| set.contains(key))
        });
        keys
    } else {
        recording_keys(data, false)
    };
    retain_kinds(data, &mut candidates, &filters.kinds);
    candidates.retain(|key| checked.get(key) != Some(&false));
    let previous = std::mem::replace(&mut request.keys, candidates);
    let owner_uid = request.owner_uid.take();
    let all = std::mem::take(&mut request.all);
    if request.encoded_len() > max_input {
        request.keys = previous;
        request.owner_uid = owner_uid;
        request.all = all;
        return Ok(false);
    }
    drop(previous);
    let keys = allowed.get_or_insert_default();
    keys.clear();
    keys.extend(request.keys.iter().cloned());
    Ok(true)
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
    let refill_until = Instant::now() + REFILL_BUDGET;
    let window = (req.started_since_unix_ns, req.started_before_unix_ns);
    let windowed = window != (None, None);
    let limit = req.limit.clamp(1, 250);
    let excludes_runs = req
        .filters
        .as_ref()
        .is_some_and(|f| !f.kinds.is_empty() && !f.kinds.iter().any(|kind| kind == "pipes"));
    let mut request = SearchChildRequest {
        limit,
        query: req.query.clone(),
        command_id: req.command_id.clone(),
        filters: req.filters.clone(),
        page_before: req.page_before.clone(),
        oldest_first: req.oldest_first,
        ..Default::default()
    };

    // The recording cabinet and start windows need explicit recording
    // names. Grants and named recordings are already bounded to one key.
    let indexed = !windowed
        && !req.recordings_only
        && req.recording.is_none()
        && data.join("index/index.sqlite").is_file();
    let owner = scope.owner();
    if indexed && let Some(uid) = owner {
        request.owner_uid = Some(uid);
        request.terminals_only = req.terminals_only || excludes_runs;
        request.keys = observed_keys(data, uid, req.filters.as_ref());
        if let Some(filters) = &req.filters {
            retain_kinds(data, &mut request.keys, &filters.kinds);
        }
        fit_observed_keys(data, &mut request, super::HISTORY_INPUT);
        return command_pages(binary, data, req, owner, request, None, refill_until);
    }

    // A caller that may read every recording, asking of them all: the worker reads the
    // index without a list, which would name the whole store and take a walk of it to
    // make. What it returns is still checked against the store below. An older worker
    // does not know the question and says so by leaving `all_applied` unset.
    // With no index yet there is nothing to ask: the listed path answers an empty store.
    // A named run still wins over the terminal-only listing default.
    let terminals_only = req.terminals_only && req.recording.is_none();
    let keys = match scope {
        HistoryScope::Owner(uid) if terminals_only => Some(if pipes_only(req.filters.as_ref()) {
            Vec::new()
        } else {
            allowed_terminal_keys(data, uid, &owners_cached(data))
        }),
        _ => scope.query_keys(data, req.recording.clone(), req.filters.as_ref())?,
    };
    let everything = keys.is_none() && indexed;
    request.all = everything;
    request.terminals_only = everything && (req.terminals_only || excludes_runs);
    let unlisted = everything
        .then(|| {
            history_child::<ListStoreCommandsReply>(binary, data, "__commands", &request, None)
        })
        .transpose()?
        .filter(|reply| reply.all_applied);
    if let Some(reply) = unlisted {
        return command_pages(binary, data, req, owner, request, Some(reply), refill_until);
    }

    // Restrict the worker to the authorized scope before inspecting candidates.
    request.all = false;
    request.terminals_only = false;
    let every = keys.is_none();
    let mut keys = keys.unwrap_or_else(|| {
        let live = !req.recordings_only && !windowed;
        if terminals_only {
            terminal_keys(data, live)
        } else {
            recording_keys(data, live)
        }
    });
    if windowed {
        retain_window(data, &mut keys, window, !req.recordings_only);
    }
    if req.recordings_only {
        let recordings = list_recordings(
            binary,
            data,
            req,
            (keys, every && !windowed && !req.terminals_only),
            limit as usize,
            labels,
            refill_until,
        )?;

        confirm_recordings(data, owner, &recordings.keys)?;
        return Ok(ListStoreCommandsReply {
            recordings: Some(recordings),
            filters_applied: windowed,
            ..Default::default()
        });
    }
    request.keys = keys;
    narrow_command_keys(data, &mut request, super::HISTORY_INPUT);
    if request.keys.is_empty() {
        return Ok(ListStoreCommandsReply {
            filters_applied: req.filters.is_some() || windowed,
            page_applied: req.page_before.is_some(),
            oldest_first: req.oldest_first,
            ..Default::default()
        });
    }
    command_pages(binary, data, req, owner, request, None, refill_until)
}

/// Narrow an authorized list before sending it to the worker. A single
/// recording can be ruled out here without starting the worker at all.
fn narrow_command_keys(data: &Path, request: &mut SearchChildRequest, max_input: usize) {
    if let Some(filters) = request.filters.as_ref().filter(|f| f.on_recordings()) {
        retain_kinds(data, &mut request.keys, &filters.kinds);

        // An age or size filter may be what makes a very large scope fit.
        // Leave space for a continuation cursor and the larger page limit.
        if request.keys.len() == 1 || request.encoded_len() + 32 > max_input {
            let matches = recording_filter(data, filters);
            request.keys.retain(|key| matches(key));
        }
    }
}

/// Read through rejected candidates in index order. A recording may have thousands
/// of commands and require opening a pack to measure, so cache the result across pages.
fn command_pages(
    binary: &Path,
    data: &Path,
    req: &ListStoreCommandsRequest,
    owner: Option<u32>,
    mut request: SearchChildRequest,
    mut first: Option<ListStoreCommandsReply>,
    refill_until: Instant,
) -> Result<ListStoreCommandsReply, Status> {
    let limit = request.limit as usize;
    let keys: HashSet<_> = request.keys.iter().collect();
    let matches = req
        .filters
        .as_ref()
        .filter(|f| f.on_recordings() && (request.owner_uid.is_some() || request.keys.len() != 1))
        .map(|filters| recording_filter(data, filters));
    let mut checked = HashMap::new();
    let mut unsearchable = Unsearchables::default();
    let mut commands = Vec::with_capacity(limit);
    let mut observed = HashSet::new();
    let next_page_before = loop {
        let continuing = request.page_before != req.page_before;
        let mut reply = match first.take() {
            Some(reply) => reply,
            None => match history_child(
                binary,
                data,
                "__commands",
                &request,
                continuing.then_some(refill_until),
            ) {
                Ok(reply) => reply,
                // Keep the last completed page. Retrying begins at the failed page.
                Err(_) if continuing => break request.page_before,
                Err(error) => return Err(error),
            },
        };
        if request.all && !reply.all_applied {
            return Err(Status::failed_precondition(
                "update ttx to list all commands",
            ));
        }
        if request.owner_uid.is_some() && !reply.owner_applied {
            return Err(Status::failed_precondition(
                "update ttx to list commands by owner",
            ));
        }
        if req.filters.is_some() && !reply.filters_applied {
            return Err(Status::failed_precondition(
                "update ttx to apply command metadata filters",
            ));
        }
        if req.oldest_first != reply.oldest_first {
            return Err(Status::failed_precondition(
                "update ttx to list oldest commands first",
            ));
        }
        if request.page_before.is_some() && !reply.page_applied {
            return Err(Status::failed_precondition(
                "update ttx to page command listings",
            ));
        }
        reply.commands.retain(|row| {
            row.id.len() == 16
                && i64::try_from(row.start_ns).is_ok()
                && req.command_id.as_ref().is_none_or(|id| *id == row.id)
                && match owner {
                    Some(_) if request.owner_uid.is_none() && !keys.contains(&row.recording) => {
                        false
                    }
                    Some(uid) => owner_key(&row.recording, uid, || {
                        let Some(key) = keys.get(&row.recording) else {
                            return false;
                        };
                        observed.insert(key.as_str());
                        true
                    })
                    .is_some(),
                    None => request.all || keys.contains(&row.recording),
                }
                && !(req.terminals_only
                    && req.recording.is_none()
                    && row.recording.starts_with("runs/"))
                && request.page_before.as_ref().is_none_or(|page| {
                    if req.oldest_first {
                        (row.start_ns, &row.id) > (page.start_ns, &page.id)
                    } else {
                        (row.start_ns, &row.id) < (page.start_ns, &page.id)
                    }
                })
        });

        if let Some(uid) = owner {
            confirm_observed(data, uid, &observed)?;
        }

        // Advance past expired and rejected rows, but never past an unconsumed
        // match when the response fills in the middle of a worker page.
        let position = |row: &StoreCommand| CommandPageBefore {
            start_ns: row.start_ns,
            id: row.id.clone(),
        };
        let next = reply
            .commands
            .last()
            .filter(|_| req.command_id.is_none() && reply.commands.len() >= request.limit as usize)
            .map(position);
        let take = limit - commands.len();
        let mut rows = reply.commands.into_iter();
        commands.extend(
            rows.by_ref()
                .filter(|row| {
                    RecordingKey::parse(&row.recording)
                        .is_some_and(|key| recording_available(data, &key.dir(data)))
                        && !unsearchable.hides_command(data, row)
                        && matches.as_ref().is_none_or(|matches| {
                            *checked
                                .entry(row.recording.clone())
                                .or_insert_with(|| matches(&row.recording))
                        })
                })
                .take(take),
        );
        if req.command_id.is_none() && !rows.as_slice().is_empty() {
            break commands.last().map(position);
        }
        if commands.len() == limit || next.is_none() {
            break next;
        }
        if (matches.is_none() && request.owner_uid.is_none()) || Instant::now() >= refill_until {
            break next;
        }
        request.page_before = next;
        request.limit = 250;
    };

    // A slow recording check or a failed refill can leave earlier rows
    // waiting. Check the entire result again before handing it to the caller.
    if let Some(uid) = owner {
        confirm_observed(data, uid, &observed)?;
    }
    if req.command_id.is_none() {
        for row in &mut commands {
            row.output = None;
        }
    }
    Ok(ListStoreCommandsReply {
        commands,
        recordings: None,
        filters_applied: req.filters.is_some()
            || req.started_since_unix_ns.is_some()
            || req.started_before_unix_ns.is_some(),
        page_applied: req.page_before.is_some(),
        next_page_before,
        oldest_first: req.oldest_first,
        all_applied: false,
        ..Default::default()
    })
}

/// List the eligible recordings, optionally with stored size and command counts.
fn list_recordings(
    binary: &Path,
    data: &Path,
    req: &ListStoreCommandsRequest,
    (mut keys, every): (Vec<String>, bool),
    limit: usize,
    labels: &Mutex<Labels>,
    refill_until: Instant,
) -> Result<StoreRecordings, Status> {
    let query = req.query.to_uppercase();
    // A copy, so the lock is not held while the store is walked.
    let labels = labels
        .lock()
        .map_err(|_| Status::internal("labels poisoned"))?
        .clone();
    // A recording is found by its key or by the name it was given.
    // Whether each still exists is asked below, of those the cut is about to keep: asked of
    // every one, it is several looks at the disk for each recording in the store. One found
    // deleted is remembered, so that it is asked once and not at every listing: most of an
    // old store's directories are tombstones, which are kept and never lifted.
    static DELETED: Mutex<Option<HashMap<PathBuf, HashSet<String>>>> = Mutex::new(None);
    let mut deleted = DELETED
        .lock()
        .ok()
        .and_then(|all| all.as_ref()?.get(data).cloned())
        .unwrap_or_default();
    let deleted_before = deleted.len();
    keys.retain(|key| {
        !deleted.contains(key)
            && (query.is_empty()
                || key.to_ascii_uppercase().contains(&query)
                || labels
                    .get(key)
                    .is_some_and(|label| label.to_uppercase().contains(&query)))
    });
    // All key forms end in a time-ordered ID.
    newest_recordings_first(&mut keys);

    // A single presence reply is faster when every run has commands.
    // Reserve 64 bytes per canonical key, including the presence flag.
    let paged = req.facts && keys.len() > SINGLE_PROBE;
    let deadline = paged.then_some(refill_until);

    // The index counts each one's commands. A list is still a list without them: the
    // index may not be built yet, or the installed ttx may predate the question.
    let count = |keys: Vec<String>, all: bool, presence: bool| {
        let request = ttx_api::v1::SearchChildRequest {
            keys,
            all,
            counts: true,
            limit: u32::from(presence),
            ..Default::default()
        };
        history_child::<RecordingCountsReply>(binary, data, "__commands", &request, deadline)
            .inspect_err(|status| {
                if let Some(message) = count_failure_message(status) {
                    eprintln!("ttxd: counting commands: {message}");
                }
            })
            .ok()
    };
    // For a caller that may read every recording, listing them all, the worker counts
    // them in one question with no list of the store to take in. An older worker does
    // not know it and leaves the listed question to ask; a listing narrowed to a few asks
    // that one outright, as does a store with no index yet.
    let unnarrowed = every && query.is_empty() && data.join("index/index.sqlite").is_file();

    // Beyond two quotas per kind, probe for presence first. Only recordings
    // selected below need an exact count, which can visit millions of commands.
    let runs = keys.iter().filter(|key| key.starts_with("runs/")).count();
    let presence = runs.max(keys.len() - runs) > limit * 2;
    let mut counted = (req.facts && !paged && !keys.is_empty())
        .then(|| {
            unnarrowed
                .then(|| count(Vec::new(), true, presence))
                .flatten()
                .filter(|reply| reply.all_applied)
                .or_else(|| count(keys.clone(), false, presence))?
                .recordings
                .map(|counted| counted.facts)
        })
        .flatten();
    let mut available = |key: &str| {
        let Some(dir) = RecordingKey::parse(key).map(|key| key.dir(data)) else {
            return false;
        };
        let available = recording_available(data, &dir);
        if !available && is_tombstoned(&dir) {
            deleted.insert(key.to_owned());
        }
        available
    };

    // Runs and terminals have independent quotas.
    let (mut runs, mut terminals): (Vec<_>, Vec<_>) =
        keys.into_iter().partition(|key| key.starts_with("runs/"));
    let mut select = |keys: &[String]| {
        newest_in_pages(keys, limit, &mut available, |page| {
            Some(count(page.to_vec(), false, true)?.recordings?.facts)
        })
    };
    let selected = if paged {
        select(&terminals).and_then(|terms| select(&runs).map(|runs| (terms, runs)))
    } else {
        None
    };
    let recount = selected.is_some() || (presence && counted.is_some());
    if let Some((t, r)) = selected {
        terminals = t;
        runs = r;
    } else {
        // A failed page must not turn unexamined recordings into zero counts.
        newest_of_each(&mut terminals, counted.as_ref(), limit, &mut available);
        newest_of_each(&mut runs, counted.as_ref(), limit, &mut available);
    }

    // Put back only newly discovered tombstones so concurrent listings never lose the cache.
    if deleted.len() > deleted_before
        && let Ok(mut all) = DELETED.lock()
    {
        all.get_or_insert_default()
            .entry(data.to_path_buf())
            .or_default()
            .extend(deleted);
    }
    let mut keys = terminals;
    keys.append(&mut runs);
    // One list again, newest first, as its readers take it.
    newest_recordings_first(&mut keys);
    if recount && !keys.is_empty() {
        // A failed recount means unknown. A presence flag is never a displayed count.
        counted = count(keys.clone(), false, false).and_then(|reply| Some(reply.recordings?.facts));
    }
    let labels = keys
        .iter()
        .filter_map(|key| Some((key.clone(), labels.get(key)?.clone())))
        .collect();
    // Whose each terminal was, by the store's own records of it.
    let owners = LazyLock::new(|| owners_cached(data));
    let facts = keys
        .iter()
        .filter(|_| req.facts)
        .map(|key| {
            let parsed = RecordingKey::parse(key);
            let (written_ms, bytes) = parsed
                .as_ref()
                .and_then(|key| segments_held(&key.dir(data)))
                .unwrap_or_default();
            let (launcher, terminal) = match &parsed {
                Some(run @ RecordingKey::Run(..)) => {
                    run_seen(key, &run.dir(data)).unwrap_or_default()
                }
                _ => (String::new(), String::new()),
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
            // Only the daemon's own recordings: a spool's frames are its user's to shape.
            let seen = match &parsed {
                Some(observed @ RecordingKey::Observed(_)) => {
                    terminal_seen(key, &observed.dir(data), written_ms)
                }
                _ => Seen::default(),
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
                container: seen.container,
                shell: seen.shell.unwrap_or_default(),
                typed_by: seen.typed_by.unwrap_or_default(),
                interactive: seen.held.as_ref().is_some_and(crate::live::interactive),
                held_by: seen
                    .held
                    .filter(|held| held.whole)
                    .map(|held| held.by)
                    .unwrap_or_default(),
                launcher,
                terminal,
            };
            (key.clone(), facts)
        })
        .collect();
    Ok(StoreRecordings {
        keys,
        labels,
        facts,
        // The daemon's, added where the listing is answered.
        marks: Default::default(),
    })
}

/// Report a count failure unless its status is Unavailable.
fn count_failure_message(status: &Status) -> Option<&str> {
    (status.code() != tonic::Code::Unavailable).then(|| status.message())
}

/// Whether recording `key` started (the time in its id) at or after `since` and before
/// `before`, to the millisecond its id keeps; one whose id says no time is not.
pub(super) fn started_within(key: &str, (since, before): (Option<u64>, Option<u64>)) -> bool {
    let Some(id) = key.rsplit('/').next().and_then(Id::parse_canonical) else {
        return false;
    };
    let started = id.unix_millis().saturating_mul(1_000_000);
    // `since` within the millisecond it started still takes it.
    since.is_none_or(|s| started >= s - s % 1_000_000) && before.is_none_or(|b| started < b)
}

/// Check availability only inside the window. Recording listings check it at the cut.
fn retain_window(
    data: &Path,
    keys: &mut Vec<String>,
    window: (Option<u64>, Option<u64>),
    live: bool,
) {
    keys.retain(|key| {
        started_within(key, window)
            && (!live
                || RecordingKey::parse(key)
                    .is_some_and(|key| recording_available(data, &key.dir(data))))
    });
}

/// Sort all recording key forms by their shared time-ordered ID suffix.
fn newest_recordings_first(keys: &mut [String]) {
    keys.sort_unstable_by(|left, right| {
        fn id(key: &str) -> &[u8] {
            // Every accepted key ends in a canonical, fixed-width ID.
            &key.as_bytes()[key.len().saturating_sub(ttx_id::TEXT_LEN)..]
        }
        id(right).cmp(id(left)).then_with(|| left.cmp(right))
    });
}

/// Root's command query includes retained directories regardless of owner.
pub(super) fn live_recording_keys(data: &Path) -> Vec<String> {
    recording_keys(data, true)
}

/// Every recording directory by its key: with `live`, only those not deleted, which costs a
/// look into each. Without it the caller checks the ones it goes on to use.
fn recording_keys(data: &Path, live: bool) -> Vec<String> {
    let mut keys = terminal_keys(data, live);
    append_user_keys(data, "runs", live, &mut keys);
    keys
}

fn terminal_keys(data: &Path, live: bool) -> Vec<String> {
    let mut keys = recording_names(data, &data.join("terminals"), live).collect();
    append_user_keys(data, "owned", live, &mut keys);
    keys
}

fn append_user_keys(data: &Path, kind: &str, live: bool, keys: &mut Vec<String>) {
    let root = data.join(kind);
    if !no_links(data, &root) {
        return;
    }
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if let Some(uid) = entry.file_name().to_str().and_then(canonical_uid) {
            keys.extend(user_recording_keys(data, kind, uid, live));
        }
    }
}

pub(super) fn user_recording_keys(
    data: &Path,
    kind: &str,
    uid: u32,
    live: bool,
) -> impl Iterator<Item = String> + use<> {
    let prefix = format!("{kind}/{uid}/");
    recording_names(data, &data.join(&prefix), live).map(move |id| [prefix.as_str(), &id].concat())
}

/// Validate each directory name once and reuse its exact canonical text.
fn recording_names(data: &Path, parent: &Path, live: bool) -> impl Iterator<Item = String> + use<> {
    let entries = no_links(data, parent).then(|| std::fs::read_dir(parent));
    entries
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(move |entry| {
            let entry = entry.ok()?;
            if !entry.file_type().ok()?.is_dir() {
                return None;
            }
            let name = entry.file_name().into_string().ok()?;
            Id::parse_canonical(&name)?;
            (!live || !is_tombstoned(&entry.path())).then_some(name)
        })
}

const SINGLE_PROBE: usize = super::HISTORY_OUTPUT / 64;

// Even the largest canonical key and an older worker's full uint64 count
// fit comfortably under the 4 MiB reply limit at 32,768 rows.
const COUNT_PAGE: usize = 32_768;
type Counts = HashMap<String, Count>;

/// Availability checks only belong to rows that can still win a place.
struct RecordingQuota {
    busy: usize,
    quiet: usize,
}

impl RecordingQuota {
    fn take(
        &mut self,
        key: &str,
        counts: Option<&Counts>,
        available: &mut dyn FnMut(&str) -> bool,
    ) -> bool {
        let left = if counts.is_none_or(|c| c.get(key).and_then(|v| v.commands).unwrap_or(0) != 0) {
            &mut self.busy
        } else {
            &mut self.quiet
        };
        if *left == 0 || !available(key) {
            return false;
        }
        *left -= 1;
        true
    }
}

/// Keep only the winners of each page. Leave the caller's full list intact
/// for the uncounted fallback if any worker fails.
fn newest_in_pages(
    mut keys: &[String],
    limit: usize,
    available: &mut dyn FnMut(&str) -> bool,
    mut probe: impl FnMut(&[String]) -> Option<Counts>,
) -> Option<Vec<String>> {
    let mut places = RecordingQuota {
        busy: limit,
        quiet: limit,
    };
    let mut kept = Vec::new();

    // Mixed histories often fill both quotas immediately. Grow the page
    // when a rare or absent category forces a longer walk.
    let mut size = 4096;
    while !keys.is_empty() {
        let (page, rest) = keys.split_at(size.min(keys.len()));
        let counts = probe(page)?;
        for key in page {
            if places.take(key, Some(&counts), available) {
                kept.push(key.clone());
                if places.busy == 0 && places.quiet == 0 {
                    return Some(kept);
                }
            }
        }
        keys = rest;
        size = (size * 4).min(COUNT_PAGE);
    }
    Some(kept)
}

/// Cut a newest-first list to the newest `limit` that are `available`, which is asked only
/// of one about to be kept. Where the commands were counted, to the newest `limit` that have
/// any and the newest `limit` that have none: most terminals are opened by programs for
/// themselves, and would crowd out the ones somebody worked in.
pub(super) fn newest_of_each(
    keys: &mut Vec<String>,
    counted: Option<&Counts>,
    limit: usize,
    available: &mut dyn FnMut(&str) -> bool,
) {
    let mut places = RecordingQuota {
        busy: limit,
        quiet: limit,
    };
    keys.retain(|key| places.take(key, counted, available));
}

/// The first regular segment in the recording's filename order.
fn earliest_segment(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .min()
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
            let first = ttx_log::Reader::open(&earliest_segment(dir)?)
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

/// What the early frames of a recording's terminal say of how it was used.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Seen {
    /// The session leader's runtime and full container ID, when known.
    pub container: Option<String>,
    /// The first known shell that wrote output to it. A terminal a program opened for itself
    /// has none.
    pub shell: Option<String>,
    /// The first program that wrote input to it, the daemon aside: the emulator someone typed
    /// at, or a program driving it. A terminal opened only to be read from has none.
    pub typed_by: Option<String>,
    /// What held it, as the daemon recorded it: the first walk that reached the end, else
    /// the last that did not. None in a recording from before this was recorded.
    pub held: Option<ttx_frame::v1::Held>,
}

/// The shell that wrote to a recording's terminal: [`Seen::shell`] of [`terminal_seen`].
#[cfg(test)]
pub(super) fn shell_seen(key: &str, dir: &Path, written_ms: u64) -> Option<String> {
    terminal_seen(key, dir, written_ms).shell
}

/// What a recording's early frames say of its terminal. What was found is remembered, and
/// not looked for again once the answer is settled: all found, every early frame looked
/// through, or the recording an hour quiet.
// shortcut: only the first 400 frames of the earliest segment are read, so what is first recorded after them is not seen; read further if that is found to matter.
pub(super) fn terminal_seen(key: &str, dir: &Path, written_ms: u64) -> Seen {
    use ttx_frame::v1::frame::Body;
    const FRAMES: usize = 400;
    static SEEN: Mutex<Option<HashMap<String, (Seen, bool)>>> = Mutex::new(None);
    let (known, settled) = SEEN
        .lock()
        .ok()
        .and_then(|seen| seen.as_ref()?.get(key).cloned())
        .unwrap_or_default();
    if settled {
        return known;
    }
    let (mut read, mut found) = (0, known);
    let all = |found: &Seen, environment: bool| {
        found.shell.is_some()
            && found.typed_by.is_some()
            && found.held.as_ref().is_some_and(|held| held.whole)
            && (found.container.is_some() || environment)
    };
    let mut environment = false;
    let frames = earliest_segment(dir).and_then(|segment| ttx_log::Reader::open(&segment).ok());
    for payload in frames
        .into_iter()
        .flatten()
        .take(FRAMES)
        .map_while(Result::ok)
    {
        read += 1;
        match ttx_frame::decode(&payload)
            .ok()
            .and_then(|frame| frame.body)
        {
            Some(Body::Marker(marker))
                if marker.kind == ttx_frame::CONTAINER
                    && ttx_frame::valid_container(&marker.reason) =>
            {
                found.container = Some(marker.reason);
            }
            // The leader lookup writes any container before its environment.
            Some(Body::Marker(marker)) if marker.kind == ttx_api::ENVIRONMENT => {
                environment = true;
            }
            Some(Body::Output(output)) if found.shell.is_none() => {
                found.shell = output
                    .writer
                    .map(|writer| writer.comm)
                    .filter(|comm| crate::live::SHELLS.contains(&comm.as_str()));
            }
            Some(Body::Input(input))
                if found.typed_by.is_none() && input.source() != ttx_frame::v1::Source::Api =>
            {
                found.typed_by = input.writer.map(|writer| writer.comm);
            }
            Some(Body::Held(held)) if found.held.as_ref().is_none_or(|known| !known.whole) => {
                found.held = Some(held);
            }
            _ => {}
        }
        if all(&found, environment) {
            break;
        }
    }
    let settled = all(&found, environment)
        || read == FRAMES
        || recording_is_quiet(SystemTime::now(), written_ms);
    if (settled || found != Seen::default())
        && let Ok(mut seen) = SEEN.lock()
    {
        let seen = seen.get_or_insert_with(HashMap::new);
        // Deleted recordings are never asked after again: start over rather than keep them all.
        if seen.len() >= 20_000 {
            seen.clear();
        }
        seen.insert(key.to_owned(), (found.clone(), settled));
    }
    found
}

/// Whether the wall clock is more than an hour past the recording's last write.
fn recording_is_quiet(now: SystemTime, written_ms: u64) -> bool {
    const QUIET_FOR: Duration = Duration::from_secs(3_600);
    now.duration_since(UNIX_EPOCH)
        .is_ok_and(|now| now.as_millis() > u128::from(written_ms) + QUIET_FOR.as_millis())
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
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            // What it holds, sealed or not.
            bytes = bytes.saturating_add(ttx_log::logical_len(&entry.path()).unwrap_or(meta.len()));
            newest = newest.max(meta.modified().ok());
        }
    }
    let since = newest?.duration_since(UNIX_EPOCH).ok()?;
    Some((u64::try_from(since.as_millis()).ok()?, bytes))
}

/// Whether a recording can still be read through the store.
pub(super) fn recording_available(data: &Path, dir: &Path) -> bool {
    no_links(data, dir) && dir.is_dir() && !is_tombstoned(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use ttx_api::v1::{RecordingFacts, StoreHit};
    use ttx_frame::{v1, v1::frame::Body};

    fn write_segment(dir: &Path, id: Id, body: Body) {
        let path = dir.join(format!("{id}.seg"));
        let mut writer = ttx_log::Writer::create(&path, id).expect("segment");
        writer
            .append(&ttx_frame::encode(&v1::Frame {
                time: None,
                body: Some(body),
            }))
            .expect("frame");
        writer.flush().expect("publish frame");
    }

    /// Supply a scripted reply through the real sandbox after checking the request bytes.
    fn history_worker(
        data: &Path,
        operation: &str,
        request: &SearchChildRequest,
        reply: &impl Message,
    ) -> PathBuf {
        let index = data.join("index");
        std::fs::create_dir_all(&index).expect("index directory");
        std::fs::write(index.join("expected-operation"), operation).expect("expected operation");
        std::fs::write(index.join("expected-request"), request.encode_to_vec())
            .expect("expected request");
        std::fs::write(index.join("reply"), reply.encode_to_vec()).expect("reply");
        let worker = data.join("worker");
        std::fs::write(
            &worker,
            r#"#!/bin/bash
set -euo pipefail
index=${2%/*}
[ "$1" = "$(/bin/cat "$index/expected-operation")" ]
# Preserve binary protobuf bytes, including NULs, for both comparisons.
request=$(/bin/base64)
if [[ $request == "$(/bin/base64 < "$index/expected-request")" ]]; then
    exec /bin/cat "$index/reply"
fi
[[ -f "$index/expected-next" && $request == "$(/bin/base64 < "$index/expected-next")" ]]
exec /bin/cat "$index/reply-next"
"#,
        )
        .expect("worker");
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700))
            .expect("executable worker");
        worker
    }

    /// Drive the runtime while the blocking history entry point waits on its child.
    fn with_history_runtime(test: impl FnOnce() + Send + 'static) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("history runtime")
            .block_on(async {
                tokio::task::spawn_blocking(test)
                    .await
                    .expect("history test");
            });
    }

    #[test]
    fn owner_and_grant_scopes_name_only_the_recordings_they_authorize() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let id = Id::from_u128(1);
        let own = format!("owned/1000/{id}");
        let run = format!("runs/1000/{id}");
        let other = format!("owned/1001/{id}");
        let other_run = format!("runs/1001/{id}");
        for recording in [&own, &run, &other, &other_run] {
            std::fs::create_dir_all(data.join(recording)).expect("recording");
        }
        let pipes = CommandFilters {
            kinds: vec!["pipes".into()],
            ..Default::default()
        };
        let query = |recording, filters| {
            HistoryScope::Owner(1000)
                .query_keys(data, recording, filters)
                .unwrap()
                .unwrap()
        };
        assert_eq!(query(None, Some(&pipes)), std::slice::from_ref(&run));
        for key in [&run, &own] {
            assert_eq!(query(Some(key.clone()), None), std::slice::from_ref(key));
        }
        for key in [other, other_run] {
            assert!(query(Some(key), None).is_empty());
        }
        assert_eq!(HistoryScope::All.keys(data), None);
        assert_eq!(
            HistoryScope::Owner(1000).keys(data),
            Some(vec![own.clone(), run])
        );
        assert_eq!(
            HistoryScope::OwnedRecording { uid: 1000, id }.keys(data),
            Some(vec![own])
        );
    }

    #[test]
    fn a_recording_filter_can_only_narrow_the_existing_scope() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let first = format!("owned/1000/{}", Id::from_u128(1));
        let second = format!("owned/1000/{}", Id::from_u128(2));
        std::fs::create_dir_all(data.join(&first)).expect("retained recording");

        let mut keys = Some(vec![first.clone(), second.clone()]);
        restrict_recording(data, &mut keys, None).expect("unfiltered");
        assert_eq!(keys, Some(vec![first.clone(), second.clone()]));
        restrict_recording(data, &mut keys, Some(first.clone())).expect("intersect");
        assert_eq!(keys.as_deref(), Some(std::slice::from_ref(&first)));
        restrict_recording(data, &mut keys, Some(second.clone())).expect("disjoint");
        assert_eq!(keys, Some(Vec::new()));

        for (recording, expected) in [(&first, vec![first.clone()]), (&second, Vec::new())] {
            let mut keys = None;
            restrict_recording(data, &mut keys, Some(recording.clone())).expect("restrict root");
            assert_eq!(keys, Some(expected));
        }
        assert_eq!(
            restrict_recording(data, &mut None, Some("../invalid".into()))
                .expect_err("invalid recording")
                .code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn an_unreadable_host_segment_withholds_observed_access_until_repaired() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let host = data.join("host");
        std::fs::create_dir_all(&host).unwrap();
        let id = Id::from_u128(1);
        std::fs::create_dir_all(data.join("terminals").join(id.to_string())).unwrap();
        write_segment(
            &host,
            id,
            Body::Owner(v1::Owner {
                id: id.to_bytes().to_vec(),
                uids: vec![1000],
                ..Default::default()
            }),
        );
        let broken = host.join("broken.seg");
        std::fs::write(&broken, [0; 32]).unwrap();
        let key = RecordingKey::Observed(id);
        assert!(!key.owned_by(1000, data));
        assert_eq!(HistoryScope::Owner(1000).keys(data), Some(Vec::new()));

        std::fs::remove_file(broken).unwrap();
        assert!(key.owned_by(1000, data));
    }

    #[test]
    fn conflicting_owners_in_separate_segments_never_authorize_a_recording() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let host = data.join("host/boot");
        std::fs::create_dir_all(&host).unwrap();
        let id = Id::from_u128(1);
        std::fs::create_dir_all(data.join("terminals").join(id.to_string())).unwrap();
        for n in (1..=12).rev() {
            write_segment(
                &host,
                Id::from_u128(n),
                Body::Owner(v1::Owner {
                    id: id.to_bytes().to_vec(),
                    uids: vec![if n == 7 { 1001 } else { 1000 }],
                    proxy_pid: n as u32,
                    ..Default::default()
                }),
            );
        }
        let owners = owners_cached(data);
        let proxies: Vec<_> = owners[&id.to_string()]
            .iter()
            .map(|o| o.proxy_pid)
            .collect();
        assert_eq!(proxies, (1..=12).collect::<Vec<_>>());
        for recording in [None, Some(id.to_string())] {
            assert_eq!(
                HistoryScope::Owner(1000)
                    .query_keys(data, recording, None)
                    .unwrap(),
                Some(vec![])
            );
        }
    }

    #[test]
    fn only_distinguishing_observed_shells_from_ptys_reads_the_host_log_for_kind() {
        use rustix::fs::inotify::{self, CreateFlags, WatchFlags};

        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let host = data.join("host");
        std::fs::create_dir(&host).unwrap();
        let id = Id::from_u128(1);
        let observed = id.to_string();
        let run = format!("runs/1000/{id}");
        let shell = format!("owned/1000/{id}");
        for key in [&observed, &run, &shell] {
            let dir = RecordingKey::parse(key).unwrap().dir(data);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("one.seg"), [0; 16]).unwrap();
        }
        write_segment(
            &host,
            id,
            Body::Owner(v1::Owner {
                id: id.to_bytes().to_vec(),
                uids: vec![1000],
                proxy_pid: 42,
                ..Default::default()
            }),
        );
        let watch = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC).unwrap();
        inotify::add_watch(&watch, &host, WatchFlags::OPEN).unwrap();
        let check = |kinds: &[&str], key: &str| {
            let filters = CommandFilters {
                kinds: kinds.iter().map(|s| s.to_string()).collect(),
                smaller_than_bytes: Some(17),
                ..Default::default()
            };
            let mut keys = vec![key.to_string()];
            retain_kinds(data, &mut keys, &filters.kinds);
            let matches = recording_filter(data, &filters)(key);
            assert_eq!(matches, !keys.is_empty());
            matches
        };
        assert!(check(&["pipes"], &run));
        assert!(check(&["shells"], &shell));
        assert!(!check(&["ptys"], &run));
        assert!(check(&[], &observed));
        assert!(check(&["ptys", "shells"], &observed));
        assert!(!check(&["pipes"], &observed));
        let pipes = CommandFilters {
            kinds: vec!["pipes".into()],
            ..Default::default()
        };
        assert_eq!(
            HistoryScope::Owner(1000)
                .query_keys(data, None, Some(&pipes))
                .unwrap(),
            Some(vec![run])
        );
        assert_eq!(
            HistoryScope::Owner(1000)
                .query_keys(data, Some(shell.clone()), None)
                .unwrap(),
            Some(vec![shell])
        );
        assert_eq!(
            rustix::io::read(&watch, &mut [0u8; 512]),
            Err(rustix::io::Errno::WOULDBLOCK)
        );

        assert!(check(&["shells"], &observed));
        assert!(!check(&["ptys"], &observed));
        assert!(rustix::io::read(&watch, &mut [0u8; 512]).is_ok());
    }

    #[test]
    fn a_single_granted_recording_that_fails_its_filters_never_starts_a_search() {
        let store = tempfile::tempdir().unwrap();
        let id = Id::from_u128(1);
        let dir = store.path().join(format!("owned/1000/{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("one.seg"), [0; 16]).unwrap();
        for filters in [
            CommandFilters {
                kinds: vec!["pipes".into()],
                ..Default::default()
            },
            CommandFilters {
                smaller_than_bytes: Some(16),
                ..Default::default()
            },
        ] {
            let reply = search_child(
                Path::new("/unused"),
                store.path(),
                HistoryScope::OwnedRecording { uid: 1000, id },
                ttx_api::v1::SearchStoreRequest {
                    query: "match".into(),
                    filters: Some(filters),
                    ..Default::default()
                },
            )
            .expect("empty before the worker starts");
            assert!(reply.filters_applied && reply.hits.is_empty() && reply.next_cursor.is_empty());
        }
    }

    #[test]
    fn expired_observed_names_make_room_for_the_search_cursor() {
        let store = tempfile::tempdir().unwrap();
        let live = Id::from_u128(1).to_string();
        std::fs::create_dir_all(store.path().join("terminals").join(&live)).unwrap();
        let mut request = SearchChildRequest {
            owner_uid: Some(10),
            keys: vec![live.clone(), Id::from_u128(2).to_string()],
            ..Default::default()
        };
        let budget = request.encoded_len() + 45;
        fit_observed_keys(store.path(), &mut request, budget);
        assert_eq!(request.keys, [live]);
        request.search_cursor = vec![0; 44];
        assert!(request.encoded_len() <= budget);
    }

    #[test]
    fn owner_search_rechecks_the_recording_before_reading_its_notes() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let id = |n| Id::from_u128(n).to_string();
        let run = format!("runs/10/{}", id(1));
        let deleted = format!("runs/10/{}", id(2));
        let linked = format!("runs/10/{}", id(3));
        let other = format!("runs/100/{}", id(4));
        let shell = format!("owned/10/{}", id(5));
        let missing = format!("owned/10/{}", id(6));
        for key in [&run, &deleted, &other, &shell] {
            std::fs::create_dir_all(data.join(key)).unwrap();
        }
        ttx_log::tombstone::bury(&data.join(&deleted), "removed").unwrap();
        std::os::unix::fs::symlink(data.join(&other), data.join(&linked)).unwrap();
        let host = data.join("host");
        std::fs::create_dir(&host).unwrap();
        for (n, uids) in [(7, vec![10]), (8, vec![10, 100]), (9, vec![10])] {
            std::fs::create_dir_all(data.join("terminals").join(id(n))).unwrap();
            let terminal = Id::from_u128(n);
            write_segment(
                &host,
                terminal,
                Body::Owner(v1::Owner {
                    id: terminal.to_bytes().to_vec(),
                    uids,
                    ..Default::default()
                }),
            );
        }
        let allowed = observed_keys(data, 10, None)
            .into_iter()
            .collect::<HashSet<_>>();
        assert_eq!(allowed, HashSet::from([id(7), id(9)]));

        // The ninth terminal acquired a second owner while the worker ran.
        write_segment(
            &host,
            Id::from_u128(10),
            Body::Owner(v1::Owner {
                id: Id::from_u128(9).to_bytes().to_vec(),
                uids: vec![100],
                ..Default::default()
            }),
        );
        let mut reply = SearchStoreReply {
            hits: [
                run.clone(),
                deleted,
                linked,
                other,
                shell.clone(),
                missing,
                id(7),
                id(8),
                id(9),
                "../bad".into(),
            ]
            .into_iter()
            .map(|recording| StoreHit {
                recording,
                ..Default::default()
            })
            .collect(),
            ..Default::default()
        };

        // A named or windowed scope cannot expand to the owner's other
        // recordings. The previously eligible ninth terminal is now shared.
        let mut explicit = reply.clone();
        let selected = HashSet::from([id(9), shell.clone()]);
        retain_scoped_hits(data, Some(10), false, &selected, &mut explicit);
        let visible: Vec<_> = explicit.hits.into_iter().map(|hit| hit.recording).collect();
        assert_eq!(visible, std::slice::from_ref(&shell));

        retain_scoped_hits(data, Some(10), true, &allowed, &mut reply);
        let visible: Vec<_> = reply.hits.into_iter().map(|hit| hit.recording).collect();
        assert_eq!(visible, [run, shell, id(7)]);
    }

    #[test]
    fn narrowing_a_search_preserves_its_original_observed_scope_and_reply_checks() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let [first, later] = [1, 2].map(Id::from_u128);
        let kept = format!("runs/10/{first}");
        let skipped = format!("runs/10/{later}");
        for run in [&kept, &skipped] {
            std::fs::create_dir_all(data.join(run)).unwrap();
        }
        let host = data.join("host");
        std::fs::create_dir(&host).unwrap();
        for id in [first, later] {
            std::fs::create_dir_all(data.join("terminals").join(id.to_string())).unwrap();
            write_segment(
                &host,
                id,
                Body::Owner(v1::Owner {
                    id: id.to_bytes().to_vec(),
                    uids: vec![10],
                    ..Default::default()
                }),
            );
        }
        let checked = HashMap::from([(skipped.clone(), false)]);
        let initial = SearchChildRequest {
            owner_uid: Some(10),
            keys: vec![first.to_string()],
            filters: Some(CommandFilters {
                smaller_than_bytes: Some(10),
                ..Default::default()
            }),
            search_cursor: vec![1; 44],
            ..Default::default()
        };

        // An all-recordings search may also outgrow the wire on expansion.
        let root = SearchChildRequest {
            owner_uid: None,
            all: true,
            keys: vec![],
            ..initial.clone()
        };
        let mut request = root.clone();
        let mut allowed = None;
        assert!(
            !narrow_search(
                data,
                &mut request,
                &mut allowed,
                &checked,
                root.encoded_len()
            )
            .unwrap()
        );
        assert_eq!(request, root);
        assert!(allowed.is_none());

        let mut request = initial.clone();
        let mut allowed = Some(HashSet::from([first.to_string()]));
        assert!(
            !narrow_search(
                data,
                &mut request,
                &mut allowed,
                &checked,
                initial.encoded_len()
            )
            .unwrap()
        );
        assert_eq!(request, initial);
        assert_eq!(allowed, Some(HashSet::from([first.to_string()])));

        assert!(narrow_search(data, &mut request, &mut allowed, &checked, usize::MAX).unwrap());
        assert_eq!(request.owner_uid, None);
        let expected = HashSet::from([first.to_string(), kept.clone()]);
        assert_eq!(
            request.keys.iter().cloned().collect::<HashSet<_>>(),
            expected
        );
        assert_eq!(allowed.as_ref(), Some(&expected));
        let mut reply = SearchStoreReply {
            hits: [skipped, later.to_string(), kept.clone(), first.to_string()]
                .into_iter()
                .map(|recording| StoreHit {
                    recording,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        retain_scoped_hits(data, Some(10), false, allowed.as_ref().unwrap(), &mut reply);
        assert_eq!(
            reply
                .hits
                .iter()
                .map(|h| h.recording.clone())
                .collect::<Vec<_>>(),
            [kept.clone(), first.to_string()]
        );

        let rejected = HashMap::from([(kept, false)]);
        assert!(narrow_search(data, &mut request, &mut allowed, &rejected, usize::MAX).unwrap());
        assert_eq!(request.keys, [first.to_string()]);
        assert_eq!(allowed, Some(HashSet::from([first.to_string()])));
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_worker_that_never_read_its_question_still_says_why() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().unwrap();
            let larger_than_a_pipe = SearchChildRequest {
                query: "x".repeat(1 << 20),
                ..Default::default()
            };
            let missing = store.path().join("missing");
            let refused = history_child::<SearchStoreReply>(
                &missing,
                store.path(),
                "__search",
                &larger_than_a_pipe,
                None,
            );
            let why = refused.unwrap_err();
            assert!(why.message().contains("installed beside ttxd"), "{why}");
        });
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_owner_search_refills_without_losing_its_scope() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().unwrap();
            let data = store.path();
            let small = format!("runs/10/{}", Id::from_u128(1));
            let large = format!("runs/10/{}", Id::from_u128(2));
            let other = format!("runs/100/{}", Id::from_u128(3));
            for (key, size) in [(&small, 9), (&large, 10), (&other, 9)] {
                let dir = data.join(key);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("one.out"), vec![0; size]).unwrap();
            }
            let mut request = SearchChildRequest {
                query: "match".into(),
                owner_uid: Some(10),
                limit: 1,
                filters: Some(CommandFilters {
                    kinds: vec!["pipes".into()],
                    smaller_than_bytes: Some(10),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let asked = ttx_api::v1::SearchStoreRequest {
                query: request.query.clone(),
                limit: 1,
                filters: request.filters.clone(),
                ..Default::default()
            };
            let hit = |recording| StoreHit {
                recording,
                ..Default::default()
            };
            let mut reply = SearchStoreReply {
                hits: vec![hit(large)],
                filters_applied: true,
                paged: true,
                next_cursor: vec![1; 44],
                ..Default::default()
            };
            let worker = history_worker(data, "__search", &request, &reply);
            std::fs::write(data.join("index/index.sqlite"), []).unwrap();
            let query = || search_child(&worker, data, HistoryScope::Owner(10), asked.clone());
            assert_eq!(query().unwrap_err().code(), tonic::Code::FailedPrecondition);

            // The first page failed the size filter. Only the smaller run
            // may be searched past the original page's exclusive cursor.
            reply.owner_applied = true;
            history_worker(data, "__search", &request, &reply);
            request.owner_uid = None;
            request.keys = vec![small.clone()];
            request.search_cursor = reply.next_cursor;
            reply.owner_applied = false;
            reply.next_cursor = Vec::new();
            reply.hits = vec![hit(other), hit(small.clone())];
            std::fs::write(data.join("index/expected-next"), request.encode_to_vec()).unwrap();
            std::fs::write(data.join("index/reply-next"), reply.encode_to_vec()).unwrap();
            let results = query().unwrap();
            assert_eq!(results.hits.len(), 1);
            assert_eq!(results.hits[0].recording, small);
        });
    }

    #[test]
    fn search_validates_a_query_even_when_the_scope_is_empty() {
        let store = tempfile::tempdir().expect("store");
        let search = |query, filters| {
            search_child(
                Path::new("/unused"),
                store.path(),
                HistoryScope::Owner(1000),
                ttx_api::v1::SearchStoreRequest {
                    query,
                    limit: 1,
                    filters: Some(filters),
                    ..Default::default()
                },
            )
        };
        let filter = CommandFilters {
            exit: Some(0),
            ..Default::default()
        };
        let at_limit = search("é".repeat(2048), filter.clone()).expect("4 KiB query");
        assert!(at_limit.hits.is_empty());
        assert!(at_limit.filters_applied);
        assert_eq!(
            search("x".repeat(4097), filter).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        let invalid = CommandFilters {
            directory: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(
            search("query".into(), invalid).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }

    #[test]
    fn oversized_scopes_can_still_fit_after_recording_filters() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let small = format!("runs/1000/{}", Id::from_u128(1));
        let large = format!("runs/1000/{}", Id::from_u128(2));
        for (key, bytes) in [(&small, 9), (&large, 10)] {
            std::fs::create_dir_all(data.join(key)).unwrap();
            std::fs::write(data.join(key).join("one.out"), vec![0; bytes]).unwrap();
        }
        let mut request = SearchChildRequest {
            keys: vec![small.clone(), large],
            filters: Some(CommandFilters {
                smaller_than_bytes: Some(10),
                ..Default::default()
            }),
            ..Default::default()
        };
        narrow_command_keys(data, &mut request, super::super::HISTORY_INPUT);
        assert_eq!(request.keys.len(), 2);
        let budget = request.encoded_len() - 1;
        narrow_command_keys(data, &mut request, budget);
        assert_eq!(request.keys, [small]);
        assert!(request.encoded_len() <= budget && !request.all);
    }

    #[test]
    fn command_requests_validate_filters_and_cursors_before_querying() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let labels = Mutex::new(Labels::load(data));
        let query = |request: &ListStoreCommandsRequest| {
            commands_child(
                Path::new("/unused"),
                data,
                HistoryScope::Owner(1000),
                request,
                &labels,
            )
        };
        let page = CommandPageBefore {
            id: vec![0; 16],
            start_ns: 1,
        };
        let valid = ListStoreCommandsRequest {
            query: "é".repeat(2048),
            page_before: Some(page.clone()),
            filters: Some(CommandFilters {
                exit: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        };
        let reply = query(&valid).expect("valid filtered empty scope");
        assert!(reply.commands.is_empty());
        assert!(reply.filters_applied);
        assert!(reply.page_applied);
        let invalid = [
            ListStoreCommandsRequest {
                query: "x".repeat(4097),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                command_id: Some(vec![0; 15]),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                page_before: Some(CommandPageBefore {
                    id: vec![0; 15],
                    ..page.clone()
                }),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                page_before: Some(CommandPageBefore {
                    start_ns: u64::MAX,
                    ..page.clone()
                }),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                page_before: Some(page.clone()),
                recordings_only: true,
                ..Default::default()
            },
            ListStoreCommandsRequest {
                page_before: Some(page),
                command_id: Some(vec![0; 16]),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                recordings_only: true,
                filters: valid.filters,
                ..Default::default()
            },
            ListStoreCommandsRequest {
                filters: Some(CommandFilters {
                    directory: Some(String::new()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                filters: Some(CommandFilters {
                    kinds: vec!["files".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                filters: Some(CommandFilters {
                    commands: vec![String::new()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ListStoreCommandsRequest {
                filters: Some(CommandFilters {
                    older_than_secs: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        for request in invalid {
            assert_eq!(
                query(&request).expect_err("invalid request").code(),
                tonic::Code::InvalidArgument
            );
        }
    }

    #[test]
    fn presence_pages_fit_the_worker_reply_limit() {
        use ttx_api::v1::recording_counts_reply::Recordings;
        let key = format!("owned/{}/{}", u32::MAX, Id::from_u128(u128::MAX));
        let row_bytes = |commands| {
            Recordings {
                facts: [(
                    key.clone(),
                    Count {
                        commands: Some(commands),
                    },
                )]
                .into(),
            }
            .encoded_len()
        };

        // Allow for the outer recordings message and the all-applied field.
        assert!(row_bytes(1) * SINGLE_PROBE + 16 <= super::super::HISTORY_OUTPUT);
        assert!(row_bytes(u64::MAX) * COUNT_PAGE + 16 <= super::super::HISTORY_OUTPUT);
    }

    #[test]
    fn recording_pages_fill_both_quotas_only_from_available_rows() {
        let keys = (0..(COUNT_PAGE * 2))
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        let mut seen = Vec::new();
        let mut asked = Vec::new();
        let result = newest_in_pages(
            &keys,
            2,
            &mut |key| {
                asked.push(key.to_owned());
                !matches!(key, "0" | "4096")
            },
            |page| {
                seen.push(page.len());
                // A successful empty page means no commands. Old workers can give the full count.
                Some(match page[0].as_str() {
                    "0" => Counts::new(),
                    "4096" => page
                        .iter()
                        .take(3)
                        .map(|key| (key.clone(), Count { commands: Some(7) }))
                        .collect(),
                    _ => panic!("both quotas were already full"),
                })
            },
        )
        .unwrap();
        assert_eq!(result, ["1", "2", "4097", "4098"]);
        assert_eq!(seen, [4096, 16_384]);
        assert_eq!(asked, ["0", "1", "2", "4096", "4097", "4098"]);
    }

    #[test]
    fn a_failed_presence_page_leaves_the_whole_list_for_an_uncounted_cut() {
        let mut keys = (0..(COUNT_PAGE * 2))
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        let mut seen = Vec::new();
        let partial = newest_in_pages(&keys, 2, &mut |_| true, |page| {
            seen.push(page.len());
            if seen.len() == 3 {
                return None;
            }
            Some(Counts::new())
        });
        assert!(partial.is_none());
        assert_eq!(seen, [4096, 16_384, COUNT_PAGE]);
        newest_of_each(&mut keys, None, 2, &mut |k| k != "0");
        assert_eq!(keys, ["1", "2"]);
    }

    #[test]
    fn recording_list_matches_names_and_keys_and_respects_terminal_scope() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let own = format!("owned/1000/{}", Id::from_u128(7));
        let run = format!("runs/1000/{}", Id::from_u128(1 << 125));
        let observed = Id::from_u128(5).to_string();
        for key in [&own, &run] {
            std::fs::create_dir_all(data.join(key)).expect("recording");
        }
        std::fs::create_dir_all(data.join("terminals").join(&observed))
            .expect("observed recording");
        let mut labels = Labels::load(data);
        labels.set(&observed, "Daily Build", false).expect("label");
        let labels = Mutex::new(labels);
        let list = |scope, recording, query: &str, terminals_only| {
            commands_child(
                Path::new("/unused"),
                data,
                scope,
                &ListStoreCommandsRequest {
                    recording,
                    query: query.into(),
                    terminals_only,
                    recordings_only: true,
                    limit: 3,
                    ..Default::default()
                },
                &labels,
            )
            .expect("recording list")
            .recordings
            .expect("recordings")
        };
        let all = list(HistoryScope::All, None, "", false);
        assert_eq!(all.keys, [run.as_str(), own.as_str(), observed.as_str()]);
        assert_eq!(all.labels[&observed], "Daily Build");
        assert!(all.facts.is_empty());
        assert_eq!(
            list(HistoryScope::All, None, "", true).keys,
            [own.as_str(), observed.as_str()]
        );
        assert_eq!(
            list(HistoryScope::All, Some(run.clone()), "", true).keys,
            [run.as_str()]
        );
        assert_eq!(
            list(HistoryScope::Owner(1000), None, "", true).keys,
            [own.as_str()]
        );
        assert_eq!(
            list(HistoryScope::Owner(1000), Some(run.clone()), "", true).keys,
            [run.as_str()]
        );
        assert!(
            list(HistoryScope::Owner(1001), None, "", true)
                .keys
                .is_empty()
        );
        assert_eq!(
            list(HistoryScope::All, None, "build", false).keys,
            [observed.as_str()]
        );
        assert_eq!(
            list(HistoryScope::All, None, "owned/", false).keys,
            [own.as_str()]
        );
        ttx_log::tombstone::bury(&data.join(&own), "deleted").expect("tombstone");
        assert!(
            list(
                HistoryScope::OwnedRecording {
                    uid: 1000,
                    id: Id::from_u128(7),
                },
                None,
                "",
                false
            )
            .keys
            .is_empty()
        );
        // Nor is it listed for one who may read them all: it gives its place to the next.
        let left = list(HistoryScope::All, None, "", false).keys;
        assert!(!left.contains(&own) && left.contains(&run) && left.contains(&observed));
    }

    #[test]
    fn a_recording_list_takes_a_start_window_before_its_limit() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let at = |ms: u64| Id::from_parts(ms, 1).to_string();
        let (old, middle, new) = (at(1_000), format!("owned/1000/{}", at(2_000)), at(3_000));
        for key in [&old, &new] {
            std::fs::create_dir_all(data.join("terminals").join(key)).expect("observed");
        }
        std::fs::create_dir_all(data.join(&middle)).expect("owned");
        let labels = Mutex::new(Labels::default());
        let list = |recordings_only, since: Option<u64>, before: Option<u64>| {
            commands_child(
                Path::new("/unused"),
                data,
                HistoryScope::All,
                &ListStoreCommandsRequest {
                    recordings_only,
                    started_since_unix_ns: since.map(|ms| ms * 1_000_000),
                    started_before_unix_ns: before.map(|ms| ms * 1_000_000),
                    limit: 1,
                    ..Default::default()
                },
                &labels,
            )
        };
        let keys = |since, before| {
            let reply = list(true, since, before).expect("recording list");
            assert_eq!(reply.filters_applied, since.is_some() || before.is_some());
            reply.recordings.expect("recordings").keys
        };
        assert_eq!(keys(None, None), [new.as_str()], "the newest, unwindowed");
        assert_eq!(keys(Some(1_500), Some(2_500)), [middle.as_str()]);
        assert_eq!(
            keys(None, Some(2_000)),
            [old.as_str()],
            "before is exclusive"
        );
        assert_eq!(
            keys(Some(2_000), Some(3_000)),
            [middle.as_str()],
            "since inclusive"
        );
        assert!(keys(Some(4_000), None).is_empty());
        let mid_millisecond = commands_child(
            Path::new("/unused"),
            data,
            HistoryScope::All,
            &ListStoreCommandsRequest {
                recordings_only: true,
                started_since_unix_ns: Some(2_000_500_000),
                started_before_unix_ns: Some(2_500_000_000),
                limit: 1,
                ..Default::default()
            },
            &labels,
        );
        assert_eq!(
            mid_millisecond
                .expect("listing")
                .recordings
                .expect("recordings")
                .keys,
            [middle.as_str()],
            "since inside the millisecond the id keeps"
        );
        let none = list(false, Some(4_000), None).expect("window on commands");
        assert!(none.filters_applied && none.commands.is_empty());

        let output = search_child(
            Path::new("/unused"),
            data,
            HistoryScope::All,
            ttx_api::v1::SearchStoreRequest {
                started_since_unix_ns: Some(4_000_000_000),
                ..Default::default()
            },
        )
        .expect("empty output window");
        assert!(output.filters_applied && output.hits.is_empty());

        // The 201st matching label is still in reach when the window narrows first.
        labels.lock().unwrap().set(&old, "build", false).unwrap();
        for ms in 4_000..4_200 {
            std::fs::create_dir_all(data.join("terminals").join(at(ms))).expect("newer");
            labels.lock().unwrap().set(&at(ms), "build", false).unwrap();
        }
        let named = commands_child(
            Path::new("/unused"),
            data,
            HistoryScope::All,
            &ListStoreCommandsRequest {
                recordings_only: true,
                query: "build".into(),
                limit: 200,
                started_before_unix_ns: Some(2_000_000_000),
                ..Default::default()
            },
            &labels,
        )
        .unwrap()
        .recordings
        .unwrap();
        assert_eq!(named.keys, [old.as_str()]);
        assert_eq!(named.labels[&old], "build");
    }

    #[test]
    fn count_diagnostics_suppress_unavailable_status() {
        assert_eq!(
            count_failure_message(&Status::unavailable("no worker")),
            None
        );
        assert_eq!(
            count_failure_message(&Status::internal("could not decode counts")),
            Some("could not decode counts")
        );
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_oversized_recording_list_probes_in_order_and_recounts_only_winners() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().unwrap();
            let data = store.path();
            let keys = (0..=SINGLE_PROBE)
                .rev()
                .map(|n| format!("runs/1000/{}", Id::from_u128(n as u128)))
                .collect::<Vec<_>>();
            for key in &keys[..2] {
                std::fs::create_dir_all(data.join(key)).unwrap();
            }
            let request = |slice: &[String], limit| SearchChildRequest {
                counts: true,
                keys: slice.to_owned(),
                limit,
                ..Default::default()
            };
            let reply = |cmd| ListStoreCommandsReply {
                recordings: Some(StoreRecordings {
                    facts: [(
                        keys[0].clone(),
                        RecordingFacts {
                            commands: Some(cmd),
                            ..Default::default()
                        },
                    )]
                    .into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let worker = history_worker(data, "__commands", &request(&keys[..4096], 1), &reply(1));
            let labels = Mutex::new(Labels::load(data));
            let list = || {
                list_recordings(
                    &worker,
                    data,
                    &ListStoreCommandsRequest {
                        facts: true,
                        recordings_only: true,
                        limit: 1,
                        ..Default::default()
                    },
                    (keys.clone(), false),
                    1,
                    &labels,
                    Instant::now() + REFILL_BUDGET,
                )
                .unwrap()
            };
            let unknown = list();
            assert_eq!(unknown.keys, keys[..2]);
            assert_eq!(unknown.facts[&keys[0]].commands, None);
            assert_eq!(unknown.facts[&keys[1]].commands, None);
            std::fs::write(
                data.join("index/expected-next"),
                request(&keys[..2], 0).encode_to_vec(),
            )
            .unwrap();
            std::fs::write(data.join("index/reply-next"), reply(23).encode_to_vec()).unwrap();
            let exact = list();
            assert_eq!(exact.keys, keys[..2]);
            assert_eq!(exact.facts[&keys[0]].commands, Some(23));
            assert_eq!(exact.facts[&keys[1]].commands, Some(0));
        });
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_recording_facts_keep_runs_and_terminals_in_their_own_limits() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().expect("store");
            let data = store.path();
            let own = format!("owned/1000/{}", Id::from_u128(7));
            let run = format!("runs/1000/{}", Id::from_u128(1 << 125));
            let observed_id = Id::from_u128(5);
            let observed = observed_id.to_string();
            let terminal = data.join("terminals").join(&observed);
            for recording in [data.join(&own), data.join(&run), terminal.clone()] {
                std::fs::create_dir_all(recording).expect("recording");
            }
            write_segment(
                &data.join(&run),
                Id::from_u128(1),
                Body::Run(v1::Run {
                    launcher_pid: 42,
                    launcher_comm: "launcher".into(),
                    terminal: observed_id.to_bytes().to_vec(),
                    ..Default::default()
                }),
            );
            write_segment(
                &terminal,
                Id::from_u128(1),
                Body::Output(v1::Output {
                    writer: Some(v1::Writer {
                        comm: "fish".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            );
            let order = [run, own, observed];
            let counts = order
                .iter()
                .cloned()
                .zip([3, 0, 2])
                .map(|(key, commands)| {
                    (
                        key,
                        RecordingFacts {
                            commands: Some(commands),
                            ..Default::default()
                        },
                    )
                })
                .collect();
            let worker = history_worker(
                data,
                "__commands",
                &SearchChildRequest {
                    keys: order.to_vec(),
                    counts: true,
                    ..Default::default()
                },
                &ListStoreCommandsReply {
                    recordings: Some(StoreRecordings {
                        facts: counts,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            let labels = Mutex::new(Labels::load(data));
            let list = |facts| {
                commands_child(
                    &worker,
                    data,
                    HistoryScope::All,
                    &ListStoreCommandsRequest {
                        facts,
                        recordings_only: true,
                        limit: 1,
                        ..Default::default()
                    },
                    &labels,
                )
                .expect("recording list")
                .recordings
                .expect("recordings")
            };
            let result = list(true);
            assert_eq!(result.keys, order);
            let [run, own, observed] = order;
            assert_eq!(result.facts[&run].commands, Some(3));
            assert_eq!(result.facts[&run].uid, Some(1000));
            assert_eq!(result.facts[&run].launcher, "launcher 42");
            assert_eq!(result.facts[&run].terminal, observed);
            assert_eq!(result.facts[&own].commands, Some(0));
            assert_eq!(result.facts[&own].uid, Some(1000));
            assert_eq!(result.facts[&observed].shell, "fish");
            let retained = std::fs::metadata(terminal.join(format!("{}.seg", Id::from_u128(1))))
                .expect("retained segment");
            assert_eq!(result.facts[&observed].bytes, retained.len());

            let plain = list(false);
            assert_eq!(plain.keys, [run.clone(), own.clone()]);
            assert!(plain.facts.is_empty());

            // Another busy terminal exceeds the quotas. Probe all four, then count
            // only the three retained, including the quiet owned terminal.
            let older = Id::from_u128(3).to_string();
            std::fs::create_dir_all(data.join("terminals").join(&older)).unwrap();
            let retained = vec![run.clone(), own, observed.clone()];
            let mut candidates = retained.clone();
            candidates.push(older.clone());
            let counts = |keys: Vec<String>, limit| SearchChildRequest {
                keys,
                counts: true,
                limit,
                ..Default::default()
            };
            let reply = |commands: Vec<(String, u64)>| ListStoreCommandsReply {
                recordings: Some(StoreRecordings {
                    facts: commands
                        .into_iter()
                        .map(|(key, n)| {
                            (
                                key,
                                RecordingFacts {
                                    commands: Some(n),
                                    ..Default::default()
                                },
                            )
                        })
                        .collect(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            history_worker(
                data,
                "__commands",
                &counts(candidates, 1),
                &reply(vec![(run.clone(), 1), (observed.clone(), 1), (older, 1)]),
            );
            let before = list(true);
            assert_eq!(before.keys, retained);
            assert!(before.facts.values().all(|facts| facts.commands.is_none()));
            std::fs::write(
                data.join("index/expected-next"),
                counts(retained.clone(), 0).encode_to_vec(),
            )
            .unwrap();
            std::fs::write(
                data.join("index/reply-next"),
                reply(vec![(run.clone(), 3), (observed.clone(), 7)]).encode_to_vec(),
            )
            .unwrap();
            let after = list(true);
            assert_eq!(after.keys, retained);
            assert_eq!(after.facts[&run].commands, Some(3));
            assert_eq!(after.facts[&observed].commands, Some(7));
        });
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_command_replies_enforce_scope_and_exclusive_pages() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().expect("store");
            let data = store.path();
            let id = Id::from_u128(1);
            let own = format!("owned/1000/{id}");
            let other = format!("owned/1001/{id}");
            std::fs::create_dir_all(data.join(&own)).expect("owned recording");
            std::fs::create_dir_all(data.join(&other)).expect("other recording");
            let labels = Mutex::new(Labels::load(data));
            let row = |recording: &str, id: u8, start_ns| StoreCommand {
                recording: recording.into(),
                id: vec![id; 16],
                start_ns,
                output: Some("preview".into()),
                ..Default::default()
            };
            let requested_page = CommandPageBefore {
                start_ns: 20,
                id: vec![3; 16],
            };
            let mut request = ListStoreCommandsRequest {
                query: "match".into(),
                limit: 2,
                filters: Some(CommandFilters {
                    exit: Some(0),
                    ..Default::default()
                }),
                page_before: Some(requested_page.clone()),
                ..Default::default()
            };
            let mut child_request = SearchChildRequest {
                query: "match".into(),
                keys: vec![own.clone()],
                limit: 2,
                filters: request.filters.clone(),
                page_before: Some(requested_page),
                ..Default::default()
            };
            let missing_id = StoreCommand {
                id: vec![1; 15],
                ..row(&own, 1, 19)
            };
            let kept = [row(&own, 2, 20), row(&own, 1, 19)];
            let mut reply = ListStoreCommandsReply {
                commands: vec![
                    row(&own, 1, 21),
                    row(&own, 4, 20),
                    row(&own, 3, 20),
                    kept[0].clone(),
                    row(&other, 1, 19),
                    row(&own, 1, u64::MAX),
                    missing_id,
                    kept[1].clone(),
                ],
                filters_applied: true,
                page_applied: true,
                ..Default::default()
            };
            let worker = history_worker(data, "__commands", &child_request, &reply);
            let query = |scope, request: &ListStoreCommandsRequest| {
                commands_child(&worker, data, scope, request, &labels)
            };
            let listed = query(HistoryScope::Owner(1000), &request).expect("command page");
            assert!(listed.filters_applied && listed.page_applied);
            assert_eq!(
                listed.commands,
                kept.clone().map(|row| StoreCommand {
                    output: None,
                    ..row
                })
            );
            assert_eq!(
                listed.next_page_before,
                Some(CommandPageBefore {
                    start_ns: 19,
                    id: vec![1; 16],
                })
            );

            for (filters, page) in [(false, true), (true, false)] {
                reply.filters_applied = filters;
                reply.page_applied = page;
                history_worker(data, "__commands", &child_request, &reply);
                assert_eq!(
                    query(HistoryScope::Owner(1000), &request)
                        .expect_err("unsupported worker")
                        .code(),
                    tonic::Code::FailedPrecondition
                );
            }

            request.command_id = Some(kept[1].id.clone());
            request.filters = None;
            request.page_before = None;
            request.limit = 1;
            child_request.command_id = request.command_id.clone();
            child_request.filters = None;
            child_request.page_before = None;
            child_request.limit = 1;
            reply.commands = kept.to_vec();
            history_worker(data, "__commands", &child_request, &reply);
            let detail = query(HistoryScope::Owner(1000), &request).expect("command detail");
            assert_eq!(detail.commands, [kept[1].clone()]);
            assert!(!detail.filters_applied && !detail.page_applied);
            assert_eq!(detail.next_page_before, None);

            std::fs::remove_dir(data.join(&own)).expect("expire recording");
            request.command_id = None;
            child_request.command_id = None;
            reply.commands = vec![kept[1].clone()];
            history_worker(data, "__commands", &child_request, &reply);
            let expired = query(HistoryScope::OwnedRecording { uid: 1000, id }, &request)
                .expect("page with an expired recording");
            assert!(expired.commands.is_empty());
            assert_eq!(
                expired.next_page_before,
                Some(CommandPageBefore {
                    start_ns: 19,
                    id: vec![1; 16],
                })
            );
        });
    }

    #[test]
    fn explicit_command_keys_never_expand_to_other_runs_of_the_same_owner() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let selected = format!("runs/10/{}", Id::from_u128(1));
        let other = format!("runs/10/{}", Id::from_u128(2));
        for key in [&selected, &other] {
            std::fs::create_dir_all(data.join(key)).unwrap();
        }
        let request = SearchChildRequest {
            keys: vec![selected.clone()],
            limit: 3,
            ..Default::default()
        };
        let first = ListStoreCommandsReply {
            commands: [other, selected.clone()]
                .into_iter()
                .enumerate()
                .map(|(i, recording)| StoreCommand {
                    recording,
                    id: vec![i as u8; 16],
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let reply = command_pages(
            &data.join("unused"),
            data,
            &ListStoreCommandsRequest::default(),
            Some(10),
            request,
            Some(first),
            Instant::now(),
        )
        .unwrap();
        assert_eq!(reply.commands.len(), 1);
        assert_eq!(reply.commands[0].recording, selected);
        assert!(reply.next_page_before.is_none());
    }

    #[test]
    fn a_revoked_observed_command_cannot_end_a_page_or_supply_a_cursor() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let id = Id::from_u128(1);
        std::fs::create_dir_all(data.join("terminals").join(id.to_string())).unwrap();
        std::fs::create_dir(data.join("host")).unwrap();
        let add_owner = |uid: u32| {
            write_segment(
                &data.join("host"),
                Id::from_u128(uid.into()),
                Body::Owner(v1::Owner {
                    id: id.to_bytes().to_vec(),
                    uids: vec![uid],
                    ..Default::default()
                }),
            );
        };
        add_owner(10);
        let keys = observed_keys(data, 10, None);
        assert_eq!(keys, [id.to_string()]);
        add_owner(100);
        let request = SearchChildRequest {
            owner_uid: Some(10),
            keys,
            limit: 1,
            ..Default::default()
        };
        let first = ListStoreCommandsReply {
            commands: vec![StoreCommand {
                recording: id.to_string(),
                id: vec![1; 16],
                ..Default::default()
            }],
            owner_applied: true,
            ..Default::default()
        };
        for by_owner in [true, false] {
            let mut request = request.clone();
            if !by_owner {
                request.owner_uid = None;
            }
            let error = command_pages(
                &data.join("unused"),
                data,
                &ListStoreCommandsRequest::default(),
                Some(10),
                request,
                Some(first.clone()),
                Instant::now(),
            )
            .unwrap_err();
            assert_eq!(error.code(), tonic::Code::Aborted);
        }
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_owner_commands_require_scope_on_every_page_and_refill_past_expiry() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().unwrap();
            let data = store.path();
            let labels = Mutex::new(Labels::load(data));
            let id = Id::from_u128(1);
            let expired = format!("runs/10/{id}");
            let foreign = format!("runs/100/{id}");
            let shell = format!("owned/10/{id}");
            let observed = Id::from_u128(2);
            let large = format!("runs/10/{observed}");
            for key in [&foreign, &shell, &large] {
                std::fs::create_dir_all(data.join(key)).unwrap();
            }
            std::fs::write(data.join(&large).join("one.out"), [0; 10]).unwrap();
            std::fs::write(data.join(&shell).join("one.out"), [0; 9]).unwrap();
            std::fs::create_dir(data.join("host")).unwrap();
            write_segment(
                &data.join("host"),
                observed,
                Body::Owner(v1::Owner {
                    id: observed.to_bytes().to_vec(),
                    uids: vec![10],
                    ..Default::default()
                }),
            );
            for oldest_first in [false, true] {
                let row = |key: &str, n: u8| StoreCommand {
                    recording: key.into(),
                    id: vec![if oldest_first { n } else { 10 - n }; 16],
                    start_ns: 42,
                    ..Default::default()
                };

                // A single observed key does not narrow the whole request to
                // one recording. Run the other direction without any filter.
                let filters = oldest_first.then(|| CommandFilters {
                    smaller_than_bytes: Some(10),
                    ..Default::default()
                });
                let request = ListStoreCommandsRequest {
                    limit: 1,
                    filters: filters.clone(),
                    oldest_first,
                    ..Default::default()
                };
                let mut child = SearchChildRequest {
                    owner_uid: Some(10),
                    keys: vec![observed.to_string()],
                    limit: 1,
                    filters,
                    oldest_first,
                    ..Default::default()
                };
                let mut reply = ListStoreCommandsReply {
                    commands: vec![row(&expired, 1)],
                    filters_applied: oldest_first,
                    oldest_first,
                    ..Default::default()
                };
                let worker = history_worker(data, "__commands", &child, &reply);
                std::fs::write(data.join("index/index.sqlite"), []).unwrap();
                let list =
                    || commands_child(&worker, data, HistoryScope::Owner(10), &request, &labels);
                assert_eq!(list().unwrap_err().code(), tonic::Code::FailedPrecondition);
                reply.owner_applied = true;
                history_worker(data, "__commands", &child, &reply);

                child.limit = 250;
                child.page_before = Some(CommandPageBefore {
                    start_ns: 42,
                    id: row(&expired, 1).id,
                });
                std::fs::write(data.join("index/expected-next"), child.encode_to_vec()).unwrap();
                reply.page_applied = true;
                reply.commands = vec![
                    row(&shell, 1),
                    row(&foreign, 2),
                    row(&large, 3),
                    row(&shell, 4),
                ];
                for supported in [false, true] {
                    reply.owner_applied = supported;
                    std::fs::write(data.join("index/reply-next"), reply.encode_to_vec()).unwrap();
                    if !supported {
                        assert_eq!(list().unwrap_err().code(), tonic::Code::FailedPrecondition);
                    } else {
                        let expected = if oldest_first {
                            row(&shell, 4)
                        } else {
                            row(&large, 3)
                        };
                        assert_eq!(list().unwrap().commands, [expected]);
                    }
                }
            }
        });
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_command_filters_resume_inside_a_page_in_both_directions() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().unwrap();
            let data = store.path();
            let labels = Mutex::new(Labels::load(data));
            let run = format!("runs/1000/{}", Id::from_u128(1));
            let large = format!("runs/1000/{}", Id::from_u128(2));
            let shell = format!("owned/1000/{}", Id::from_u128(3));
            for (key, size) in [(&run, 9), (&large, 10), (&shell, 9)] {
                let dir = data.join(key);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("one.out"), vec![0; size]).unwrap();
            }
            let filters = CommandFilters {
                kinds: vec!["pipes".into()],
                smaller_than_bytes: Some(10),
                ..Default::default()
            };
            for oldest_first in [false, true] {
                // All rows share a timestamp. The id is the only way to advance.
                let row = |key: &str, n: u8| StoreCommand {
                    recording: key.into(),
                    id: vec![if oldest_first { n } else { 10 - n }; 16],
                    start_ns: 42,
                    ..Default::default()
                };
                let cursor = |n| CommandPageBefore {
                    start_ns: 42,
                    id: row(&run, n).id,
                };
                let mut request = SearchChildRequest {
                    all: true,
                    query: "match".into(),
                    limit: 2,
                    filters: Some(filters.clone()),
                    oldest_first,
                    ..Default::default()
                };
                let mut reply = ListStoreCommandsReply {
                    commands: vec![row(&shell, 1), row(&large, 2)],
                    filters_applied: true,
                    all_applied: true,
                    oldest_first,
                    ..Default::default()
                };
                let worker = history_worker(data, "__commands", &request, &reply);
                std::fs::write(data.join("index/index.sqlite"), []).unwrap();
                let query = || {
                    commands_child(
                        &worker,
                        data,
                        HistoryScope::All,
                        &ListStoreCommandsRequest {
                            query: "match".into(),
                            limit: 2,
                            filters: Some(filters.clone()),
                            oldest_first,
                            ..Default::default()
                        },
                        &labels,
                    )
                    .unwrap()
                };
                if !oldest_first {
                    // With no second reply available, preserve a partial page.
                    let mut partial = reply.clone();
                    partial.commands[0] = row(&run, 1);
                    history_worker(data, "__commands", &request, &partial);
                    let listed = query();
                    assert_eq!(listed.commands, [row(&run, 1)]);
                    assert_eq!(listed.next_page_before, Some(cursor(2)));
                    history_worker(data, "__commands", &request, &reply);
                }
                request.limit = 250;
                request.page_before = Some(cursor(2));
                reply.page_applied = true;
                reply.commands = vec![row(&run, 2), row(&run, 3), row(&run, 4), row(&run, 5)];
                std::fs::write(data.join("index/expected-next"), request.encode_to_vec()).unwrap();
                std::fs::write(data.join("index/reply-next"), reply.encode_to_vec()).unwrap();
                let listed = query();
                assert_eq!(listed.commands, [row(&run, 3), row(&run, 4)]);
                assert_eq!(listed.next_page_before, Some(cursor(4)));
                assert!(listed.filters_applied && !listed.page_applied);
            }
        });
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_search_filters_matching_recordings_and_resumes_after_rejected_hits() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().unwrap();
            let data = store.path();
            let run = format!("runs/1000/{}", Id::from_u128(1));
            let large = format!("runs/1000/{}", Id::from_u128(2));
            let owned = format!("owned/1000/{}", Id::from_u128(3));
            for (key, size) in [(&run, 9), (&large, 10), (&owned, 9)] {
                let dir = data.join(key);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("one.out"), vec![0; size]).unwrap();
            }
            let filters = CommandFilters {
                kinds: vec!["pipes".into()],
                smaller_than_bytes: Some(10),
                ..Default::default()
            };

            // Root's index lookup should need no inventory of the store.
            let mut request = SearchChildRequest {
                all: true,
                query: "match".into(),
                limit: 2,
                filters: Some(filters.clone()),
                oldest_first: true,
                ..Default::default()
            };
            let hit = |recording| StoreHit {
                recording,
                ..Default::default()
            };
            let mut reply = SearchStoreReply {
                owner_applied: false,
                hits: vec![hit(owned), hit(large)],
                filters_applied: true,
                paged: true,
                next_cursor: vec![1; 44],
            };
            let worker = history_worker(data, "__search", &request, &reply);
            request.search_cursor = reply.next_cursor;

            // After a rejected page, skip all other hits from those recordings.
            request.all = false;
            request.keys = vec![run.clone()];
            reply.next_cursor = vec![2; 44];
            reply.hits = vec![hit(run.clone())];
            std::fs::write(data.join("index/expected-next"), request.encode_to_vec()).unwrap();
            std::fs::write(data.join("index/reply-next"), reply.encode_to_vec()).unwrap();
            let result = search_child(
                &worker,
                data,
                HistoryScope::All,
                ttx_api::v1::SearchStoreRequest {
                    query: "match".into(),
                    limit: 2,
                    filters: Some(filters),
                    oldest_first: true,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(result.hits.len(), 1);
            assert_eq!(result.hits[0].recording, run);
            assert_eq!(result.next_cursor, [2; 44]);
        });
    }

    #[test]
    #[ignore = "runs the production history sandbox inside a disposable user namespace"]
    fn sandboxed_search_checks_scope_filters_and_raw_replay() {
        with_history_runtime(|| {
            let store = tempfile::tempdir().expect("store");
            let data = store.path();
            let id = Id::from_u128(1);
            let segment = Id::from_u128(2);
            let own = format!("owned/1000/{id}");
            let other = format!("owned/1001/{id}");
            std::fs::create_dir_all(data.join(&own)).expect("owned recording");
            std::fs::create_dir_all(data.join(&other)).expect("other recording");
            std::fs::write(data.join(&own).join(format!("{segment}.seg")), [0; 48])
                .expect("raw segment");
            let filters = CommandFilters {
                exit: Some(3),
                ..Default::default()
            };
            let mut request = SearchChildRequest {
                query: "match".into(),
                keys: vec![own.clone()],
                limit: 250,
                filters: Some(filters.clone()),
                ..Default::default()
            };
            let mut reply = SearchStoreReply {
                owner_applied: false,
                hits: vec![
                    StoreHit {
                        recording: own.clone(),
                        segment: segment.to_bytes().to_vec(),
                        offset: Some(24),
                        ..Default::default()
                    },
                    StoreHit {
                        recording: other.clone(),
                        ..Default::default()
                    },
                    StoreHit {
                        recording: "../invalid".into(),
                        ..Default::default()
                    },
                ],
                filters_applied: true,
                ..Default::default()
            };
            let worker = history_worker(data, "__search", &request, &reply);
            let scoped = || {
                search_child(
                    &worker,
                    data,
                    HistoryScope::Owner(1000),
                    ttx_api::v1::SearchStoreRequest {
                        query: "match".into(),
                        limit: 500,
                        recording: Some(own.clone()),
                        filters: Some(filters.clone()),
                        ..Default::default()
                    },
                )
            };
            let result = scoped().expect("scoped search");
            assert!(result.filters_applied);
            assert_eq!(result.hits.len(), 1);
            assert_eq!(result.hits[0].recording, own);
            assert!(result.hits[0].replay_requires_root);

            // A page none of whose hits may be shown is followed to the next, and a
            // worker that did not follow the cursor is not believed.
            let mut hidden = reply.clone();
            hidden.hits.remove(0);
            hidden.next_cursor = vec![1; 44];
            history_worker(data, "__search", &request, &hidden);
            let next = data.join("index").join("reply-next");
            let mut follow = request.clone();
            follow.search_cursor.clone_from(&hidden.next_cursor);
            std::fs::write(next.with_file_name("expected-next"), follow.encode_to_vec())
                .expect("exact follow-up request");
            let mut second = reply.clone();
            std::fs::write(&next, second.encode_to_vec()).expect("an older worker's page");
            assert_eq!(
                scoped().unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );
            second.paged = true;
            std::fs::write(&next, second.encode_to_vec()).expect("next page");
            let result = scoped().expect("search past a hidden page");
            assert_eq!(result.hits.len(), 1);
            assert!(result.next_cursor.is_empty());
            std::fs::remove_file(&next).expect("no second page");

            reply.filters_applied = false;
            history_worker(data, "__search", &request, &reply);
            assert_eq!(
                scoped().unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );

            request.keys.clear();
            request.all = true;
            request.limit = 1;
            request.filters = None;
            reply.filters_applied = true;
            history_worker(data, "__search", &request, &reply);
            let result = search_child(
                &worker,
                data,
                HistoryScope::All,
                ttx_api::v1::SearchStoreRequest {
                    query: "match".into(),
                    ..Default::default()
                },
            )
            .expect("unrestricted search");
            assert!(!result.filters_applied);
            assert_eq!(result.hits.len(), 2);
            assert!(!result.hits[0].replay_requires_root);
            assert_eq!(result.hits[1].recording, other);
        });
    }

    #[test]
    fn hits_and_commands_roots_rules_keep_out_are_dropped_whatever_the_index_says() {
        use ttx_log::unsearchable;
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let (run_id, term_id, segment) = (Id::from_u128(1), Id::from_u128(2), Id::from_u128(3));
        let run = format!("runs/1000/{run_id}");
        let term = term_id.to_string();
        let run_dir = data.join(&run);
        let term_dir = data.join("terminals").join(&term);
        for dir in [&run_dir, &term_dir] {
            std::fs::create_dir_all(dir).expect("recording");
        }
        unsearchable::command(&run_dir, 77, (segment, 24)).expect("note");
        unsearchable::span(&term_dir, true, 7, (segment, 30), 1_000).expect("open");
        unsearchable::span(&term_dir, false, 7, (segment, 90), 2_000).expect("close");
        let hit = |recording: &str, offset| StoreHit {
            recording: recording.to_owned(),
            segment: segment.to_bytes().to_vec(),
            offset: Some(offset),
            ..Default::default()
        };
        let mut notes = Unsearchables::default();
        let shown: Vec<_> = [hit(&run, 24), hit(&run, 25), hit(&term, 60), hit(&term, 91)]
            .into_iter()
            .filter(|h| !notes.hides_hit(data, h))
            .map(|h| (h.recording, h.offset))
            .collect();
        assert_eq!(shown, [(run.clone(), Some(25)), (term.clone(), Some(91))]);
        let command = |recording: &str, cid, start_ns| StoreCommand {
            recording: recording.to_owned(),
            start_ns,
            cid,
            ..Default::default()
        };
        let shown: Vec<_> = [
            command(&run, Some(77), 5),
            command(&run, Some(78), 6),
            command(&term, None, 1_500),
            command(&term, None, 2_500),
        ]
        .into_iter()
        .filter(|c| !notes.hides_command(data, c))
        .map(|c| c.start_ns)
        .collect();
        assert_eq!(shown, [6, 2_500]);
    }

    #[test]
    fn a_linked_owned_directory_does_not_hide_real_runs() {
        let root = tempfile::tempdir().expect("temporary store");
        let data = root.path().join("store");
        let id = Id::from_u128(1);
        let run = format!("runs/1000/{id}");
        std::fs::create_dir_all(data.join(&run)).expect("real run");
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir_all(elsewhere.join(format!("1000/{id}"))).expect("external directory");
        std::os::unix::fs::symlink(&elsewhere, data.join("owned")).expect("owned link");
        assert_eq!(live_recording_keys(&data), [run]);
    }

    #[test]
    fn names_from_the_filesystem_must_be_real_canonical_recordings() {
        use std::os::unix::ffi::OsStrExt;

        let root = tempfile::tempdir().unwrap();
        let data = root.path();
        let parent = data.join("runs/42");
        let id = Id::from_u128(u128::MAX).to_string();
        let valid = parent.join(&id);
        std::fs::create_dir_all(&valid).unwrap();
        for invalid in [id.to_uppercase(), id.replace('-', ""), format!("{id}0")] {
            std::fs::create_dir(parent.join(invalid)).unwrap();
        }
        let mut bytes = id.as_bytes().to_vec();
        bytes[0] = 0xff;
        std::fs::create_dir(parent.join(std::ffi::OsStr::from_bytes(&bytes))).unwrap();
        std::fs::write(parent.join(Id::from_u128(2).to_string()), []).unwrap();
        std::os::unix::fs::symlink(&valid, parent.join(Id::from_u128(3).to_string())).unwrap();
        std::os::unix::fs::symlink(&parent, data.join("runs/43")).unwrap();
        std::fs::create_dir_all(data.join("runs/042").join(&id)).unwrap();
        let expected = [format!("runs/42/{id}")];
        assert_eq!(live_recording_keys(data), expected);
        ttx_log::tombstone::bury(&valid, "deleted").unwrap();
        assert!(live_recording_keys(data).is_empty());
        assert_eq!(recording_keys(data, false), expected);
    }

    #[test]
    fn recording_size_counts_regular_segments() {
        let dir = tempfile::tempdir().expect("recording");
        let segment = dir.path().join("evidence.seg");
        std::fs::write(&segment, b"recorded bytes").expect("segment");
        std::fs::write(dir.path().join("closed"), b"closed").expect("marker");
        std::fs::create_dir(dir.path().join("directory.seg")).expect("directory");
        std::os::unix::fs::symlink(&segment, dir.path().join("link.seg")).expect("segment link");
        let (_, bytes) = segments_held(dir.path()).expect("recording size");
        assert_eq!(bytes, b"recorded bytes".len() as u64);
    }

    #[test]
    fn initial_shell_and_launcher_are_read_from_the_earliest_segment() {
        let shell = tempfile::tempdir().expect("shell recording");
        let run = tempfile::tempdir().expect("run");
        for (order, comm, launcher) in [(2, "zsh", "second"), (1, "bash", "first")] {
            write_segment(
                shell.path(),
                Id::from_u128(order),
                Body::Output(v1::Output {
                    writer: Some(v1::Writer {
                        comm: comm.into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            );
            write_segment(
                run.path(),
                Id::from_u128(order),
                Body::Run(v1::Run {
                    launcher_pid: 42,
                    launcher_comm: launcher.into(),
                    ..Default::default()
                }),
            );
        }
        let empty = shell.path().join("0-unknown");
        std::fs::write(&empty, []).expect("unrelated file");
        std::os::unix::fs::symlink(&empty, run.path().join("0-linked.seg"))
            .expect("unrelated segment link");
        assert_eq!(
            shell_seen(&Id::now().to_string(), shell.path(), 0).as_deref(),
            Some("bash")
        );
        assert_eq!(
            run_seen(&Id::now().to_string(), run.path()),
            Some(("first 42".into(), String::new()))
        );
    }

    #[test]
    fn a_launcher_note_is_cached_without_evicting_other_recent_launchers() {
        let run = tempfile::tempdir().expect("run");
        let note = run.path().join(ttx_log::tombstone::RUN_LAUNCHER);
        let terminal = Id::from_u128(1);
        std::fs::write(&note, format!("launcher 42\n{terminal}\n")).expect("launcher note");
        let first = Id::now().to_string();
        let second = Id::now().to_string();
        let expected = Some(("launcher 42".into(), terminal.to_string()));
        assert_eq!(run_seen(&first, run.path()), expected);
        assert_eq!(run_seen(&second, run.path()), expected);
        std::fs::remove_file(note).expect("remove note");
        assert_eq!(run_seen(&first, run.path()), expected);
    }

    #[test]
    fn no_shell_is_cached_only_after_the_scan_is_complete_or_the_recording_is_quiet() {
        let output = |comm: &str| {
            Body::Output(v1::Output {
                writer: Some(v1::Writer {
                    comm: comm.into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
        };
        let unknown = ttx_frame::encode(&v1::Frame {
            time: None,
            body: Some(output("application")),
        });
        for (written_ms, frames, first, later) in [
            (u64::MAX, 1, None, Some("fish")),
            (1, 1, None, None),
            (u64::MAX, 400, None, None),
            (u64::MAX, 399, Some("bash"), Some("bash")),
        ] {
            let recording = tempfile::tempdir().expect("recording");
            let segment = Id::from_u128(2);
            let path = recording.path().join(format!("{segment}.seg"));
            let mut writer = ttx_log::Writer::create(&path, segment).expect("segment");
            for _ in 0..frames {
                writer.append(&unknown).expect("early frame");
            }
            if let Some(shell) = first {
                let known = ttx_frame::encode(&v1::Frame {
                    time: None,
                    body: Some(output(shell)),
                });
                writer.append(&known).expect("shell on frame 400");
            }
            writer.flush().expect("publish frames");
            let key = Id::now().to_string();
            assert_eq!(
                shell_seen(&key, recording.path(), written_ms).as_deref(),
                first
            );
            write_segment(recording.path(), Id::from_u128(1), output("fish"));
            assert_eq!(
                shell_seen(&key, recording.path(), written_ms).as_deref(),
                later
            );
        }
    }

    #[test]
    fn a_selected_terminal_needs_current_ownership_even_without_container_facts() {
        let store = tempfile::tempdir().unwrap();
        let data = store.path();
        let id = Id::from_u128(1);
        let observed = data.join("terminals").join(id.to_string());
        let own = format!("owned/1000/{id}");
        let host = data.join("host/boot");
        for dir in [&observed, &data.join(&own), &host] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let add = |n, uid| {
            write_segment(
                &host,
                Id::from_u128(n),
                Body::Owner(v1::Owner {
                    id: id.to_bytes().to_vec(),
                    uids: vec![uid],
                    ..Default::default()
                }),
            )
        };
        add(1, 1000);
        let selected = [id.to_string(), own.clone()];
        confirm_recordings(data, Some(1000), &selected).unwrap();
        add(2, 2000);
        assert_eq!(
            confirm_recordings(data, Some(1000), &selected)
                .unwrap_err()
                .code(),
            tonic::Code::Aborted
        );
        confirm_recordings(data, None, &selected).unwrap();
        ttx_log::tombstone::mark(&data.join(own), "removed").unwrap();
        assert_eq!(
            confirm_recordings(data, None, &selected)
                .unwrap_err()
                .code(),
            tonic::Code::Aborted
        );
    }

    #[test]
    fn container_facts_follow_observed_access_and_ignore_user_supplied_markers() {
        let store = tempfile::tempdir().expect("store");
        let data = store.path();
        let id = Id::now();
        let observed = data.join("terminals").join(id.to_string());
        let owned = format!("owned/1000/{id}");
        let container = format!("podman:{}", "1".repeat(64));
        let host = data.join("host/boot");
        std::fs::create_dir_all(&host).unwrap();
        write_segment(
            &host,
            id,
            Body::Owner(v1::Owner {
                id: id.to_bytes().to_vec(),
                uids: vec![1000],
                ..Default::default()
            }),
        );
        for dir in [&observed, &data.join(&owned)] {
            std::fs::create_dir_all(dir).unwrap();
            write_segment(
                dir,
                id,
                Body::Marker(v1::Marker {
                    kind: ttx_frame::CONTAINER.into(),
                    reason: container.clone(),
                    ..Default::default()
                }),
            );
        }

        // Session facts must work without an index or an available count worker.
        std::fs::write(data.join("index"), b"unavailable").unwrap();
        let labels = Mutex::new(Labels::load(data));
        let list = |uid| {
            commands_child(
                Path::new("/unused"),
                data,
                HistoryScope::Owner(uid),
                &ListStoreCommandsRequest {
                    facts: true,
                    recordings_only: true,
                    limit: 10,
                    ..Default::default()
                },
                &labels,
            )
            .unwrap()
            .recordings
            .unwrap()
            .facts
        };
        let facts = list(1000);
        assert_eq!(facts[&id.to_string()].container.as_ref(), Some(&container));
        assert!(facts[&owned].container.is_none());
        assert!(list(1001).is_empty());
        ttx_log::tombstone::mark(&observed, "removed").unwrap();
        assert!(!list(1000).contains_key(&id.to_string()));
    }

    #[test]
    fn terminal_container_is_validated_even_when_it_arrives_after_the_shell() {
        let recording = tempfile::tempdir().expect("recording");
        let key = Id::now().to_string();
        let segment = Id::from_u128(1);
        let path = recording.path().join(format!("{segment}.seg"));
        let mut writer = ttx_log::Writer::create(&path, segment).expect("segment");
        let append = |writer: &mut ttx_log::Writer, body| {
            writer
                .append(&ttx_frame::encode(&v1::Frame {
                    time: None,
                    body: Some(body),
                }))
                .expect("write frame");
        };
        let marker = |reason: &str| {
            Body::Marker(v1::Marker {
                kind: ttx_frame::CONTAINER.into(),
                reason: reason.into(),
                ..Default::default()
            })
        };
        let who = |comm: &str| {
            Some(v1::Writer {
                comm: comm.into(),
                ..Default::default()
            })
        };
        append(
            &mut writer,
            Body::Output(v1::Output {
                writer: who("bash"),
                ..Default::default()
            }),
        );
        append(
            &mut writer,
            Body::Input(v1::Input {
                writer: who("tmux"),
                ..Default::default()
            }),
        );
        append(
            &mut writer,
            Body::Held(v1::Held {
                whole: true,
                ..Default::default()
            }),
        );
        append(&mut writer, marker("docker:short"));
        writer.flush().expect("publish initial frames");
        let seen = || terminal_seen(&key, recording.path(), u64::MAX);
        assert_eq!(seen().container, None);

        let id = format!("docker:{}", "9".repeat(64));
        append(&mut writer, marker(&id));
        writer.flush().expect("publish the container");
        assert_eq!(seen().container, Some(id));
    }

    #[test]
    fn who_typed_at_a_terminal_is_the_first_to_write_it_input_and_never_the_daemon() {
        let input = |comm: &str, source: v1::Source| {
            Body::Input(v1::Input {
                writer: Some(v1::Writer {
                    comm: comm.into(),
                    ..Default::default()
                }),
                source: source.into(),
                ..Default::default()
            })
        };
        let recording = tempfile::tempdir().expect("recording");
        let segment = Id::from_u128(1);
        let mut writer =
            ttx_log::Writer::create(&recording.path().join(format!("{segment}.seg")), segment)
                .expect("segment");
        for body in [
            input("ttxd", v1::Source::Api),
            Body::Output(v1::Output {
                writer: Some(v1::Writer {
                    comm: "fish".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            input("alacritty", v1::Source::Unknown),
            input("tmux: server", v1::Source::Unknown),
        ] {
            writer
                .append(&ttx_frame::encode(&v1::Frame {
                    time: None,
                    body: Some(body),
                }))
                .expect("frame");
        }
        writer.flush().expect("publish frames");
        assert_eq!(
            terminal_seen(&Id::now().to_string(), recording.path(), u64::MAX),
            Seen {
                container: None,
                shell: Some("fish".into()),
                typed_by: Some("alacritty".into()),
                held: None,
            }
        );
        // One a program only read from: output, and no input but the daemon's.
        let read = tempfile::tempdir().expect("recording");
        write_segment(
            read.path(),
            Id::from_u128(1),
            input("ttxd", v1::Source::Api),
        );
        assert_eq!(
            terminal_seen(&Id::now().to_string(), read.path(), u64::MAX).typed_by,
            None
        );
    }

    #[test]
    fn what_held_a_terminal_is_the_first_whole_walk_recorded_else_the_last_part() {
        let held = |by: &[&str], whole| {
            Body::Held(v1::Held {
                by: by.iter().map(|&name| name.to_owned()).collect(),
                whole,
            })
        };
        let seen = |frames: Vec<Body>| {
            let recording = tempfile::tempdir().expect("recording");
            let segment = Id::from_u128(1);
            let mut writer =
                ttx_log::Writer::create(&recording.path().join(format!("{segment}.seg")), segment)
                    .expect("segment");
            for body in frames {
                writer
                    .append(&ttx_frame::encode(&v1::Frame {
                        time: None,
                        body: Some(body),
                    }))
                    .expect("frame");
            }
            writer.flush().expect("publish frames");
            terminal_seen(&Id::now().to_string(), recording.path(), u64::MAX).held
        };
        assert_eq!(seen(Vec::new()), None, "recorded before this was");
        let by = |frames| seen(frames).map(|held| (held.by.join(" < "), held.whole));
        assert_eq!(
            by(vec![
                held(&["script"], false),
                held(&["script", "kitty"], true)
            ]),
            Some(("script < kitty".into(), true))
        );
        assert_eq!(
            by(vec![
                held(&["ttx", "sshd-session"], true),
                held(&["ttx"], false)
            ]),
            Some(("ttx < sshd-session".into(), true)),
            "a later walk that stopped short says less"
        );
        assert_eq!(
            by(vec![
                held(&["a"], false),
                held(&["b"], false),
                held(&["c"], true),
                held(&["d"], true)
            ]),
            Some(("c".into(), true))
        );
        assert_eq!(
            by(vec![held(&["a"], false), held(&["b"], false)]),
            Some(("b".into(), false))
        );
    }

    #[test]
    fn a_recording_becomes_quiet_after_a_full_hour() {
        let now = UNIX_EPOCH + Duration::from_millis(3_600_100);
        assert!(!recording_is_quiet(now, 100));
        assert!(recording_is_quiet(now + Duration::from_millis(1), 100));
        assert!(!recording_is_quiet(UNIX_EPOCH - Duration::from_secs(1), 0));
    }

    #[test]
    fn every_key_form_sorts_newest_first_by_its_id() {
        let [a, b, c] = [1, 2, 3].map(|ms| Id::from_parts(ms, 0).to_string());
        let mut keys = vec![format!("owned/1000/{a}"), c.clone(), format!("runs/0/{b}")];
        newest_recordings_first(&mut keys);
        assert_eq!(keys, [c, format!("runs/0/{b}"), format!("owned/1000/{a}")]);

        // Equal IDs use the full key in ascending order, including the UID.
        let mut tied = vec![
            format!("runs/0/{a}"),
            format!("owned/2/{a}"),
            format!("owned/10/{a}"),
            a.clone(),
        ];
        newest_recordings_first(&mut tied);
        assert_eq!(
            tied,
            [
                a.clone(),
                format!("owned/10/{a}"),
                format!("owned/2/{a}"),
                format!("runs/0/{a}")
            ]
        );
    }
}
