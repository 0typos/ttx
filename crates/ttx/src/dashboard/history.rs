//! Dashboard history and replay through the daemon's scoped store APIs.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::io;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::stream;
use serde::Deserialize;
use serde_json::{Value, json};
use ttx_api::v1::{
    CommandFilters, CommandPageBefore, ExportCommandRequest, ExportStoreRequest,
    ListStoreCommandsRequest, SearchStoreRequest, StoreHit,
};

use super::{
    Dashboard, Reply, access, command_json, connect_shared, dashboard_call, parse_id,
    with_container,
};
use crate::ingest::fts_query;

const PAGE: u32 = 40;
const RECORDINGS: u32 = 200;
/// The daemon runs two history children at once for one uid and refuses a third ("too many
/// history requests running"), and every sign-in here is root to it. So the dashboard's
/// history requests take turns: one that finds both busy waits for a turn instead of failing.
static TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// The last few whole listings of recordings, each by its version, as a hash of every row: a
/// browser that names the version it holds is sent only the rows that differ and the keys gone.
/// Every sign-in is shown the same listing, so one set serves them all; a few are kept so that
/// browsers asking in turn do not push each other back to whole listings.
static LISTINGS: LazyLock<Mutex<Listings>> = LazyLock::new(|| Mutex::new(Listings::new()));
const KEPT_LISTINGS: usize = 8;

struct Listings {
    next: u64,
    /// Versions are this process's own and cannot be guessed: a number from before a restart,
    /// or one never sent, names no listing, and is answered whole.
    numbers: RandomState,
    kept: VecDeque<(u64, HashMap<String, u64>)>,
}

impl Listings {
    /// None kept yet, numbered from a seed of this process's own.
    fn new() -> Self {
        Self {
            next: 0,
            numbers: RandomState::new(),
            kept: VecDeque::new(),
        }
    }

    /// The version of a listing whose rows hash to `rows`, numbering it if it is new, and the
    /// rows of the version a browser said it holds, while that is kept.
    fn version(
        &mut self,
        rows: &HashMap<String, u64>,
        held: Option<u64>,
    ) -> (u64, Option<HashMap<String, u64>>) {
        let held = held
            .and_then(|held| self.kept.iter().find(|(version, _)| *version == held))
            .map(|(_, rows)| rows.clone());
        let version = match self.kept.back() {
            Some((version, last)) if last == rows => *version,
            _ => {
                let version = self.numbers.hash_one(self.next);
                self.next += 1;
                self.kept.push_back((version, rows.clone()));
                if self.kept.len() > KEPT_LISTINGS {
                    self.kept.pop_front();
                }
                version
            }
        };
        (version, held)
    }
}

/// A listing for a browser that holds `held`: the whole of it, or with `delta` only the rows
/// that are new or differ, and the keys no longer listed.
fn listing(listings: &mut Listings, recordings: Vec<Value>, held: Option<u64>) -> Value {
    let hash = |row: &Value| {
        let mut hasher = std::hash::DefaultHasher::new();
        row.hash(&mut hasher);
        hasher.finish()
    };
    let keyed: Vec<_> = recordings
        .iter()
        .map(|row| {
            (
                row["recording"].as_str().unwrap_or_default().to_owned(),
                hash(row),
            )
        })
        .collect();
    let rows: HashMap<_, _> = keyed.iter().cloned().collect();
    let (version, held) = listings.version(&rows, held);
    let Some(held) = held else {
        return json!({"recordings": recordings, "limit": RECORDINGS, "version": version.to_string()});
    };
    let changed: Vec<_> = recordings
        .into_iter()
        .zip(&keyed)
        .filter(|(_, (key, hash))| held.get(key) != Some(hash))
        .map(|(row, _)| row)
        .collect();
    let removed: Vec<_> = held.keys().filter(|key| !rows.contains_key(*key)).collect();
    json!({"recordings": changed, "removed": removed, "limit": RECORDINGS, "version": version.to_string(), "delta": true})
}

/// A turn at the daemon's history, held until dropped.
pub(super) async fn turn() -> Option<tokio::sync::SemaphorePermit<'static>> {
    TURNS.acquire().await.ok()
}

/// Find retained recording keys, including sessions that have already ended.
pub(super) async fn recordings(Query(filter): Query<History>) -> Reply {
    let _turn = turn().await;
    let ns = |ms: Option<u64>| ms.map(|ms| ms.saturating_mul(1_000_000));
    let (since, before) = (ns(filter.started_since_ms), ns(filter.started_before_ms));
    // Only the whole listing, which the open cabinet asks for again and again, is sent by what changed.
    let whole =
        filter.query.as_deref().is_none_or(str::is_empty) && (since, before) == (None, None);
    let held = filter.version.filter(|_| whole);
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let reply = daemon
            .list_store_commands(ListStoreCommandsRequest {
                recordings_only: true,
                facts: true,
                query: filter.query.unwrap_or_default(),
                limit: RECORDINGS,
                started_since_unix_ns: since,
                started_before_unix_ns: before,
                ..Default::default()
            })
            .await?
            .into_inner();
        anyhow::ensure!(
            (since, before) == (None, None) || reply.filters_applied,
            "update ttxd to list sessions by when they started"
        );
        let listed = reply
            .recordings
            .ok_or_else(|| anyhow::anyhow!("update ttxd to list retained sessions"))?;
        // The dashboard runs on the host it shows: its own account names serve.
        let users = passwd_map();
        let recordings = listed
            .keys
            .into_iter()
            .filter_map(|key| {
                let created = created_ms(&key)?;
                let label = listed.labels.get(&key);
                let facts = listed.facts.get(&key);
                let row = json!({
                    "recording": key, "created_ms": created, "label": label,
                    "commands": facts.and_then(|facts| facts.commands),
                    "ended_ms": facts.map(|facts| facts.written_ms).filter(|ms| *ms > 0),
                    // Zero from a daemon that does not say, and never true of a recording that is listed.
                    "bytes": facts.map(|facts| facts.bytes).filter(|bytes| *bytes > 0),
                    "shell": facts.map(|facts| facts.shell.as_str()).filter(|shell| !shell.is_empty()),
                    "interactive": facts.is_some_and(|facts| facts.interactive),
                    "held_by": facts.map(|facts| facts.held_by.as_slice()).filter(|by| !by.is_empty()),
                    "launcher": facts.map(|facts| facts.launcher.as_str()).filter(|l| !l.is_empty()),
                    "terminal": facts.map(|facts| facts.terminal.as_str()).filter(|t| !t.is_empty()),
                    "by": facts.and_then(|facts| facts.uid).map(|uid| user_name(&users, uid)),
                });
                Some(with_container(row, facts.and_then(|facts| facts.container.as_deref())))
            })
            .collect::<Vec<_>>();
        if whole {
            let mut listings = LISTINGS.lock().unwrap_or_else(PoisonError::into_inner);
            return Ok(listing(&mut listings, recordings, held));
        }
        Ok(json!({"recordings": recordings, "limit": RECORDINGS}))
    })
    .await
}

/// Cached `/etc/passwd` UID -> username map, reloaded only when mtime or length changes.
pub(super) fn passwd_map() -> Arc<HashMap<u32, String>> {
    type Stamp = (Option<SystemTime>, u64);
    type PasswdEntry = (Stamp, Arc<HashMap<u32, String>>);
    static CACHE: LazyLock<Mutex<Option<PasswdEntry>>> = LazyLock::new(|| Mutex::new(None));
    let stamp = std::fs::metadata("/etc/passwd")
        .ok()
        .map(|meta| (meta.modified().ok(), meta.len()));
    let mut guard = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let (Some(stamp), Some((cached, map))) = (&stamp, guard.as_ref())
        && cached == stamp
    {
        return Arc::clone(map);
    }
    let Ok(passwd) = std::fs::read_to_string("/etc/passwd") else {
        return Arc::default();
    };
    let map = Arc::new(parse_passwd(&passwd));
    if let Some(stamp) = stamp {
        *guard = Some((stamp, Arc::clone(&map)));
    }
    map
}

fn parse_passwd(passwd: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in passwd.lines() {
        let mut fields = line.split(':');
        if let Some(name) = fields.next()
            && let Some(Ok(uid)) = fields.nth(1).map(str::parse::<u32>)
        {
            map.entry(uid).or_insert_with(|| name.to_owned());
        }
    }
    map
}

/// A user's name from the cached account map, or the number where it has none.
pub(super) fn user_name(users: &HashMap<u32, String>, uid: u32) -> String {
    users.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
}

#[cfg(test)]
fn user(passwd: &str, uid: u32) -> String {
    user_name(&parse_passwd(passwd), uid)
}

/// When a recording began, from the time its id was minted.
fn created_ms(key: &str) -> Option<u64> {
    let id = key.rsplit('/').next()?.parse::<ttx_id::Id>().ok()?;
    Some(id.unix_millis())
}

/// Pages of matching commands read before a session search reports itself partial.
const SESSION_PAGES: usize = 3;

/// Narrow sessions to a window of recording start times and to text they contain.
#[derive(Deserialize)]
pub(super) struct Sessions {
    query: Option<String>,
    source: Option<SessionSource>,
    before: Option<String>,
    cursor: Option<String>,
    since_ms: Option<u64>,
    before_ms: Option<u64>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum SessionSource {
    Commands,
    Output,
    Names,
}

/// One recording's share of a session search.
#[derive(Default)]
struct Found {
    commands: u32,
    hits: u32,
    last_ms: u64,
    sample: Option<String>,
    label: Option<String>,
}

impl Found {
    /// Count one match, keeping the newest moment and the first sample seen.
    fn note(&mut self, unix_ns: u64, sample: Option<&str>) {
        self.last_ms = self.last_ms.max(unix_ns / 1_000_000);
        if self.sample.is_none() {
            self.sample = sample.map(str::to_owned);
        }
    }
}

/// Find sessions started in a window by their commands, output or names.
pub(super) async fn sessions(Query(find): Query<Sessions>) -> Reply {
    let start = find.before.as_deref().map(position).transpose()?;
    let cursor = output_cursor(find.cursor.as_deref())?;
    let _turn = turn().await;
    let query = find.query.unwrap_or_default();
    let started_since_unix_ns = find.since_ms.map(|ms| ms.saturating_mul(1_000_000));
    let started_before_unix_ns = find.before_ms.map(|ms| ms.saturating_mul(1_000_000));
    let windowed = started_since_unix_ns.is_some() || started_before_unix_ns.is_some();
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let mut found = HashMap::<String, Found>::new();
        let mut page_before = start;
        let mut next = None;
        let mut complete = true;
        let pages = match find.source {
            None => SESSION_PAGES,
            Some(SessionSource::Commands) => 1,
            _ => 0,
        };
        for _ in 0..pages {
            let resumed = page_before.is_some();
            let reply = daemon
                .list_store_commands(ListStoreCommandsRequest {
                    query: query.clone(),
                    started_since_unix_ns,
                    started_before_unix_ns,
                    page_before: page_before.clone(),
                    limit: RECORDINGS,
                    ..Default::default()
                })
                .await;
            // A later page that fails leaves the earlier pages as a partial answer.
            let reply = match reply {
                Ok(reply) => reply.into_inner(),
                Err(_) if !found.is_empty() => {
                    complete = false;
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            anyhow::ensure!(
                !windowed || reply.filters_applied,
                "update ttxd to search sessions"
            );
            anyhow::ensure!(
                !resumed || reply.page_applied,
                "update ttxd to continue session search"
            );
            for row in reply.commands {
                let entry = found.entry(row.recording).or_default();
                entry.commands += 1;
                entry.note(row.start_ns, row.text.as_deref());
            }
            page_before = reply.next_page_before;
            if page_before.is_none() {
                break;
            }
        }
        if let Some(position) = page_before {
            complete = false;
            if let Some(id) = super::id_string(&position.id) {
                next = Some(format!("{}-{id}", position.start_ns));
            }
        }
        if !query.is_empty() && matches!(find.source, None | Some(SessionSource::Output)) {
            let resumed = !cursor.is_empty();
            let hits = daemon
                .search_store(SearchStoreRequest {
                    query: fts_query(std::slice::from_ref(&query)),
                    cursor,
                    limit: RECORDINGS,
                    started_since_unix_ns,
                    started_before_unix_ns,
                    ..Default::default()
                })
                .await?
                .into_inner();
            anyhow::ensure!(
                !windowed || hits.filters_applied,
                "update ttxd to search sessions"
            );
            anyhow::ensure!(
                !resumed || hits.paged,
                "update ttxd to continue output search"
            );
            let (hits, more) = (hits.hits, hits.next_cursor);
            if !more.is_empty() {
                next = Some(URL_SAFE_NO_PAD.encode(&more));
            }
            complete &= hits.len() < RECORDINGS as usize && more.is_empty();
            for hit in hits {
                let entry = found.entry(hit.recording).or_default();
                entry.hits += 1;
                entry.note(hit.last_unix_ns, Some(&hit.snippet));
            }
        }
        if !query.is_empty() && matches!(find.source, None | Some(SessionSource::Names)) {
            // A session is also found by the name it was given, within the window by when it began.
            let named = daemon
                .list_store_commands(ListStoreCommandsRequest {
                    recordings_only: true,
                    started_since_unix_ns,
                    started_before_unix_ns,
                    query: query.clone(),
                    limit: RECORDINGS,
                    ..Default::default()
                })
                .await?
                .into_inner();
            anyhow::ensure!(
                !windowed || named.filters_applied,
                "update ttxd to list sessions by start time"
            );
            let named = named
                .recordings
                .ok_or_else(|| anyhow::anyhow!("update ttxd to list retained sessions"))?;

            // Terminals and runs have independent limits and no continuation token.
            let runs = named
                .keys
                .iter()
                .filter(|key| key.starts_with("runs/"))
                .count();
            complete &= runs.max(named.keys.len() - runs) < RECORDINGS as usize;
            let wanted = query.to_uppercase();
            for (key, label) in named.labels {
                // The listing also matches keys, which is not what was asked for here.
                if !label.to_uppercase().contains(&wanted) {
                    continue;
                }
                let Some(created) = created_ms(&key) else {
                    continue;
                };
                if find.since_ms.is_some_and(|since| created < since)
                    || find.before_ms.is_some_and(|before| created >= before)
                {
                    continue;
                }
                let entry = found.entry(key).or_default();
                entry.last_ms = entry.last_ms.max(created);
                entry.label = Some(label);
            }
        }
        let mut sessions = found.into_iter().collect::<Vec<_>>();
        sessions.sort_by(|a, b| b.1.last_ms.cmp(&a.1.last_ms).then_with(|| a.0.cmp(&b.0)));
        let sessions = sessions.into_iter().map(session_json).collect::<Vec<_>>();
        Ok(json!({ "sessions": sessions, "complete": complete, "next":next }))
    })
    .await
}

/// Describe one found session for the browser.
fn session_json((recording, found): (String, Found)) -> Value {
    json!({
        "recording": recording, "created_ms": created_ms(&recording), "commands": found.commands, "hits": found.hits,
        "last_ms": found.last_ms, "sample": found.sample, "label": found.label,
    })
}

/// Select a single page of indexed commands or output matches, optionally within one recording,
/// narrowed by what the daemon's command filters can answer.
#[derive(Deserialize)]
pub(super) struct History {
    #[serde(default)]
    oldest_first: bool,
    recording: Option<String>,
    query: Option<String>,
    before: Option<String>,
    /// Opaque position in the output search, independent of command paging.
    cursor: Option<String>,
    /// A listing of recordings: those started in this window, in Unix milliseconds.
    started_since_ms: Option<u64>,
    started_before_ms: Option<u64>,
    /// A listing of recordings: the version of it the browser holds.
    version: Option<u64>,
    exit: Option<i32>,
    directory: Option<String>,
    since_ms: Option<u64>,
    before_ms: Option<u64>,
    min_ms: Option<u64>,
    /// `pipes`, `ptys` or `shells`.
    kind: Option<String>,
}

fn output_cursor(token: Option<&str>) -> Result<Vec<u8>, (StatusCode, String)> {
    let Some(token) = token else {
        return Ok(Vec::new());
    };
    URL_SAFE_NO_PAD
        .decode(token)
        .ok()
        .filter(|bytes| bytes.len() == 44)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid output search cursor".into(),
            )
        })
}

impl History {
    fn output_cursor(&self) -> Result<Vec<u8>, (StatusCode, String)> {
        output_cursor(self.cursor.as_deref())
    }

    /// The daemon's filters for what was asked, or none where nothing narrows the search: an
    /// older daemon is then never asked for filters it does not know.
    fn filters(&self) -> Option<CommandFilters> {
        let filters = CommandFilters {
            exit: self.exit,
            directory: self.directory.clone(),
            since_unix_ns: self.since_ms.map(|ms| ms.saturating_mul(1_000_000)),
            before_unix_ns: self.before_ms.map(|ms| ms.saturating_mul(1_000_000)),
            min_duration_ns: self.min_ms.map(|ms| ms.saturating_mul(1_000_000)),
            kinds: self.kind.iter().cloned().collect(),
            ..Default::default()
        };
        (filters != CommandFilters::default()).then_some(filters)
    }
}

/// List commands using the daemon's exclusive position instead of a fixed cap.
pub(super) async fn commands(Query(filter): Query<History>) -> Reply {
    let _turn = turn().await;
    let page_before = filter.before.as_deref().map(position).transpose()?;
    let filters = filter.filters();
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let reply = daemon
            .list_store_commands(ListStoreCommandsRequest {
                recording: filter.recording.clone(),
                query: filter.query.unwrap_or_default(),
                page_before: page_before.clone(),
                oldest_first: filter.oldest_first,
                filters: filters.clone(),
                limit: PAGE,
                ..Default::default()
            })
            .await?
            .into_inner();
        anyhow::ensure!(
            filters.is_none() || reply.filters_applied,
            "update ttxd to filter commands"
        );
        anyhow::ensure!(
            filter.oldest_first == reply.oldest_first,
            "update ttxd to list oldest commands first"
        );
        anyhow::ensure!(
            page_before.is_none() || reply.page_applied,
            "update ttxd to load older commands"
        );
        let mut rows = reply.commands;
        rows.retain(|row| {
            filter
                .recording
                .as_ref()
                .is_none_or(|key| *key == row.recording)
        });
        let next = reply
            .next_page_before
            .or_else(|| {
                // Older daemons can list the first page and report the upgrade on the next.
                rows.last()
                    .filter(|_| rows.len() == PAGE as usize)
                    .map(|row| CommandPageBefore {
                        start_ns: row.start_ns,
                        id: row.id.clone(),
                    })
            })
            .and_then(|row| Some(format!("{}-{}", row.start_ns, super::id_string(&row.id)?)));
        Ok(json!({ "commands": rows.iter().map(command_json).collect::<Vec<_>>(), "next": next }))
    })
    .await
}

/// Decode a position as a nanosecond timestamp and exact command identifier.
fn position(text: &str) -> Result<CommandPageBefore, (StatusCode, String)> {
    let (time, id) = text.split_once('-').ok_or_else(bad_position)?;
    let start_ns = time
        .parse::<u64>()
        .ok()
        .filter(|n| i64::try_from(*n).is_ok())
        .ok_or_else(bad_position)?;
    Ok(CommandPageBefore {
        start_ns,
        id: parse_id(id)?,
    })
}

/// Return a client error for an invalid page position.
fn bad_position() -> (StatusCode, String) {
    (
        StatusCode::BAD_REQUEST,
        "invalid command listing cursor".into(),
    )
}

/// Search across indexed output, keeping the matched excerpt separate.
pub(super) async fn search(Query(filter): Query<History>) -> Reply {
    let cursor = filter.output_cursor()?;
    let _turn = turn().await;
    let filters = filter.filters();
    let resumed = !cursor.is_empty();
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let reply = daemon
            .search_store(SearchStoreRequest {
                query: fts_query(&[filter.query.unwrap_or_default()]),
                limit: PAGE,
                recording: filter.recording,
                filters: filters.clone(),
                cursor,
                oldest_first: filter.oldest_first,
                ..Default::default()
            })
            .await?
            .into_inner();
        anyhow::ensure!(
            filters.is_none() || reply.filters_applied,
            "update ttxd to filter output matches"
        );
        anyhow::ensure!(!resumed || reply.paged, "update ttxd to load older output");
        Ok(output_page(reply.hits, &reply.next_cursor))
    })
    .await
}

/// A full page can have a successor, and a timed slice can be empty with more to read.
fn output_page(found: Vec<StoreHit>, cursor: &[u8]) -> Value {
    let next = (!cursor.is_empty()).then(|| URL_SAFE_NO_PAD.encode(cursor));
    let unfinished = next.is_some() && found.len() < PAGE as usize;
    let hits = found.into_iter().map(|hit| json!({
        "recording": hit.recording, "kind": hit.kind, "time_ms": hit.last_unix_ns / 1_000_000,
        "match": hit.snippet, "command": hit.command, "directory": hit.cwd,
        "command_id": hit.command_id.as_deref().and_then(super::id_string),
    })).collect::<Vec<_>>();
    json!({ "hits": hits, "next": next, "unfinished": unfinished })
}

/// Measure only the selected terminal. Leave one history slot for search and replay.
pub(super) async fn sizes(
    State(state): State<Arc<Dashboard>>,
    Path(recording): Path<String>,
    headers: HeaderMap,
) -> Reply {
    static MEASURING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _measurement = MEASURING.try_acquire().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            "Another log is being measured".into(),
        )
    })?;
    let _turn = turn().await;
    let authorized = || {
        state.scope(access(&headers)).ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "Dashboard session expired".to_owned(),
            )
        })
    };
    authorized()?;
    let reply = dashboard_call(async {
        let mut stream = connect_shared()?
            .export_store(ExportStoreRequest {
                recording,
                sizes: true,
                ..Default::default()
            })
            .await?
            .into_inner();

        // An older daemon ignores the flag and streams a cast. Never forward it here.
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.message().await? {
            anyhow::ensure!(
                bytes.len() + chunk.data.len() <= 1024,
                "unexpected size response"
            );
            bytes.extend(chunk.data);
        }
        let sizes: Value = serde_json::from_slice(&bytes)?;
        anyhow::ensure!(
            sizes["schema"] == "ttx.sizes/1",
            "update ttxd to measure logs"
        );
        Ok(sizes)
    })
    .await;
    authorized()?;
    reply
}

/// Limit the cast to one command when invoked from command details.
#[derive(Deserialize)]
pub(super) struct Replay {
    command: Option<String>,
    #[serde(default)]
    inspect_bytes: bool,
    /// The command's inputs, each with what it brought, instead of its output.
    #[serde(default)]
    inputs: bool,
}

/// Stream a retained asciicast or an output byte preview through the same access checks.
pub(super) async fn replay(
    State(state): State<Arc<Dashboard>>,
    Path(recording): Path<String>,
    Query(replay): Query<Replay>,
    headers: HeaderMap,
) -> Response {
    let Ok(slot) = Arc::clone(&state.replays).try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let secret = access(&headers).to_vec();
    let Replay {
        inspect_bytes,
        inputs,
        ..
    } = replay;
    let command = match replay.command.as_deref().map(parse_id).transpose() {
        Ok(id) => id,
        Err(error) => return error.into_response(),
    };
    if inputs && command.is_none() {
        return (StatusCode::BAD_REQUEST, "inputs are one command's").into_response();
    }
    // Held while the cast streams, as the daemon holds its child.
    let slot = (slot, turn().await);
    // Inputs come in one piece, once the command has been read.
    let wait = Duration::from_secs(if inputs { 20 } else { 5 });
    let opened = tokio::time::timeout(wait, async {
        let mut daemon = connect_shared()?;
        let response = if let Some(command_id) = command {
            daemon
                .export_command(ExportCommandRequest {
                    recording,
                    command_id,
                    token: None,
                    inspect_bytes,
                    inputs,
                })
                .await?
        } else {
            daemon
                .export_store(ExportStoreRequest {
                    recording,
                    // The replay's header shows what the shell started with.
                    environment: !inspect_bytes,
                    inspect_bytes,
                    ..Default::default()
                })
                .await?
        };
        let mut cast = response.into_inner();
        let first = cast
            .message()
            .await?
            .ok_or_else(|| tonic::Status::not_found("No retained replay data"))?;
        Ok::<_, anyhow::Error>((cast, first))
    })
    .await;
    if state.scope(&secret).is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let (cast, first) = match opened {
        Ok(Ok(cast)) => cast,
        Ok(Err(error)) => {
            if let Some(status) = error.downcast_ref::<tonic::Status>() {
                let code = match status.code() {
                    tonic::Code::NotFound => StatusCode::NOT_FOUND,
                    tonic::Code::OutOfRange => StatusCode::GONE,
                    tonic::Code::FailedPrecondition
                        if status.metadata().contains_key("ttx-output-bounds") =>
                    {
                        StatusCode::CONFLICT
                    }
                    tonic::Code::DataLoss => StatusCode::UNPROCESSABLE_ENTITY,
                    tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
                    tonic::Code::ResourceExhausted => StatusCode::TOO_MANY_REQUESTS,
                    _ => StatusCode::BAD_GATEWAY,
                };
                return (code, status.message().to_owned()).into_response();
            }
            return (StatusCode::BAD_GATEWAY, error.to_string()).into_response();
        }
        Err(_) => return (StatusCode::GATEWAY_TIMEOUT, "ttxd did not respond").into_response(),
    };

    // The browser player loads the cast into memory. The CLI can stream larger sessions.
    let body = stream::try_unfold(
        (cast, Some(first), 0usize, slot),
        move |(mut cast, first, total, slot)| {
            let state = Arc::clone(&state);
            let secret = secret.clone();
            async move {
                let chunk = if first.is_some() {
                    first
                } else {
                    tokio::time::timeout(Duration::from_secs(15), cast.message())
                        .await
                        .map_err(io::Error::other)?
                        .map_err(io::Error::other)?
                };
                if state.scope(&secret).is_none() {
                    return Err(io::Error::other("dashboard session expired"));
                }
                let Some(chunk) = chunk else { return Ok(None) };
                let total = total + chunk.data.len();
                if inspect_bytes && total > 256 * 1024 {
                    return Err(io::Error::other("byte preview exceeds limit"));
                }
                if total > 64 * 1024 * 1024 {
                    return Err(io::Error::other("browser replay exceeds 64 MiB"));
                }
                Ok(Some((Bytes::from(chunk.data), (cast, None, total, slot))))
            }
        },
    );
    (
        [(
            header::CONTENT_TYPE,
            if inspect_bytes || inputs {
                "application/json"
            } else {
                "application/x-asciicast"
            },
        )],
        Body::from_stream(body),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::extract::Query;
    use axum::http::Uri;
    use ttx_api::v1::CommandFilters;

    use serde_json::{Value, json};

    use super::{History, KEPT_LISTINGS, Listings, listing};

    /// What a search address asks the daemon to filter by.
    fn asked(query: &str) -> Option<CommandFilters> {
        let uri: Uri = format!("/api/history?{query}").parse().unwrap();
        Query::<History>::try_from_uri(&uri).unwrap().0.filters()
    }

    #[test]
    fn a_session_can_start_before_midnight_and_match_after_it() {
        let key = format!("owned/1000/{}", ttx_id::Id::from_parts(86_399_999, 1));
        let mut found = super::Found::default();
        found.note(86_400_001_000_000, Some("next day"));
        let row = super::session_json((key, found));
        assert_eq!(row["created_ms"], 86_399_999);
        assert_eq!(row["last_ms"], 86_400_001);
    }

    #[test]
    fn a_full_or_empty_page_can_still_have_output_to_search() {
        use ttx_api::v1::StoreHit;

        for n in [0, super::PAGE as usize] {
            let cursor = vec![0xff; 44];
            let page = super::output_page(vec![StoreHit::default(); n], &cursor);
            let token = page["next"].as_str().expect("more output");
            let uri = format!("/api/search?cursor={token}&exit=1")
                .parse()
                .unwrap();
            let Query(filter) = Query::<History>::try_from_uri(&uri).unwrap();
            assert_eq!(filter.output_cursor().unwrap(), cursor);
            assert_eq!(filter.filters().unwrap().exit, Some(1));
            assert_eq!(page["hits"].as_array().unwrap().len(), n);
        }
        assert!(super::output_page(vec![], &[])["next"].is_null());
        let uri = "/api/search?cursor=!invalid".parse().unwrap();
        assert!(
            Query::<History>::try_from_uri(&uri)
                .unwrap()
                .0
                .output_cursor()
                .is_err()
        );
    }

    #[test]
    fn a_search_that_narrows_nothing_sends_the_daemon_no_filters() {
        assert_eq!(asked("query=cargo&recording=owned/x"), None);
    }

    #[test]
    fn a_search_narrows_by_the_daemons_command_filters_in_its_units() {
        assert_eq!(
            asked("exit=101&directory=/srv/app&since_ms=1000&before_ms=2000&min_ms=5&kind=shells"),
            Some(CommandFilters {
                exit: Some(101),
                directory: Some("/srv/app".into()),
                since_unix_ns: Some(1_000_000_000),
                before_unix_ns: Some(2_000_000_000),
                min_duration_ns: Some(5_000_000),
                kinds: vec!["shells".into()],
                ..Default::default()
            })
        );
    }

    #[test]
    fn a_user_goes_by_the_hosts_name_for_it_or_by_number() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nme:x:1000:1000::/home/me:/bin/fish\nbroken\n";
        assert_eq!(super::user(passwd, 1000), "me");
        assert_eq!(super::user(passwd, 0), "root");
        assert_eq!(super::user(passwd, 77), "77");
    }

    #[tokio::test]
    async fn a_third_history_request_waits_for_a_turn() {
        use std::time::Duration;
        let (first, second) = (super::turn().await, super::turn().await);
        let third = tokio::time::timeout(Duration::from_millis(20), super::turn()).await;
        assert!(third.is_err(), "both turns are taken");
        drop(first);
        let third = tokio::time::timeout(Duration::from_secs(5), super::turn()).await;
        assert!(third.is_ok_and(|turn| turn.is_some()), "a turn given back");
        drop(second);
    }

    #[test]
    fn a_listing_is_sent_by_what_changed_since_the_version_held() {
        let mut listings = Listings::new();
        let row = |key: &str, bytes: u64| json!({"recording": key, "bytes": bytes});
        let keys = |listing: &Value, field: &str| {
            let mut keys: Vec<_> = listing[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| {
                    item.get("recording")
                        .unwrap_or(item)
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            keys.sort();
            keys
        };
        // A version is text, so a page's numbers keep every digit.
        let version =
            |listing: &Value| listing["version"].as_str().unwrap().parse::<u64>().unwrap();
        let first = listing(&mut listings, vec![row("a", 1), row("b", 2)], None);
        assert!(first["delta"].is_null());
        assert_eq!(keys(&first, "recordings"), ["a", "b"]);
        let v1 = version(&first);
        // Held and unchanged: nothing to send, and the version stays.
        let same = listing(&mut listings, vec![row("b", 2), row("a", 1)], Some(v1));
        assert_eq!((version(&same), same["delta"].as_bool()), (v1, Some(true)));
        assert!(keys(&same, "recordings").is_empty() && keys(&same, "removed").is_empty());
        // A row that changed and one that is new are sent; one gone is named.
        let moved = listing(&mut listings, vec![row("a", 5), row("c", 3)], Some(v1));
        assert_ne!(version(&moved), v1);
        assert_eq!(keys(&moved, "recordings"), ["a", "c"]);
        assert_eq!(keys(&moved, "removed"), ["b"]);
        assert!(
            moved["recordings"]
                .as_array()
                .unwrap()
                .contains(&row("a", 5))
        );
        // A version this process never gave, as after a restart, is answered whole: the new
        // process has listings of its own, and none of them is that number.
        let mut restarted = Listings::new();
        for bytes in 0..3 {
            listing(&mut restarted, vec![row("a", bytes)], None);
        }
        let after = listing(&mut restarted, vec![row("a", 5)], Some(v1));
        assert!(after["delta"].is_null());
        assert_ne!(version(&after), v1);
        assert!(
            listing(&mut listings, vec![row("a", 5)], Some(v1.wrapping_add(1)))["delta"].is_null()
        );
        // So is one long since dropped.
        for bytes in 0..KEPT_LISTINGS as u64 {
            listing(&mut listings, vec![row("a", 100 + bytes)], None);
        }
        let late = listing(&mut listings, vec![row("a", 7)], Some(v1));
        assert!(late["delta"].is_null());
        assert_eq!(keys(&late, "recordings"), ["a"]);
    }
}
