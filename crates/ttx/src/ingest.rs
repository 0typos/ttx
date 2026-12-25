//! `ttx index build`, `ttx search`, `ttx index commands`: replay each
//! terminal's evidence through the renderer and the deriver, and load text
//! chunks, submissions, and commands into the index (build steps 4 and 5).
//!
//!   ttx index build [--db PATH] <dir>...   each dir holds terminal directories:
//!                                    /var/lib/ttx/terminals, ~/.local/state/ttx/owned
//!   ttx search [--db PATH | --store] [--pretty] <word>... chunks holding every word; `word*`
//!                                    matches a prefix
//!   ttx index commands [--db PATH | --store]   the latest derived commands
//!
//! The index lives at `$XDG_STATE_HOME/ttx/index.sqlite` unless `--db`.

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use ttx_api::index_notice;
use ttx_api::v1::{ListStoreCommandsReply, ListStoreCommandsRequest, StoreHit};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_index::{CommandRow, Derived, Hit, Index};
use ttx_log::{Reader, parse_segment_selection, segment_id};
use ttx_model::{Assert, Coord, Deriver, Fact};

use crate::client::clean;

mod bindings;
mod derivation;
mod proxy;
pub(crate) mod screens;
mod session;
pub(crate) mod stamp;

pub(crate) use proxy::Proxy;
use proxy::owned_proxies;
pub(crate) use proxy::{
    OwnedProxies, ProxyPids, Segments, WriterScan, first_written_by, first_written_by_another,
    first_written_by_any,
};
pub(crate) use session::{Session, stdio_words};

/// `ttx index build`'s arguments, also the old `ttx index DIR...` form's.
#[derive(clap::Args, Debug)]
pub struct BuildArgs {
    /// The index (default: $XDG_STATE_HOME/ttx/index.sqlite).
    #[arg(long, value_name = "PATH")]
    pub db: Option<PathBuf>,
    /// Directories of terminal directories: /var/lib/ttx/terminals, ~/.local/state/ttx/owned.
    #[arg(required = true, value_name = "DIR")]
    pub dirs: Vec<String>,
}

/// `ttx index build [--db PATH] <dir>...`.
pub fn index(args: BuildArgs) -> anyhow::Result<()> {
    let (db, dirs) = (db_or_default(args.db)?, args.dirs.as_slice());
    let mut idx = open(&db)?;
    let asserts = read_assertions(&assertions_dir(&db));
    let owned = owned_proxies(dirs);
    let (mut done, mut skipped, mut failed) = (0, 0, 0);
    let mut scan_error = None;
    for dir in dirs {
        let entries = match fs::read_dir(dir).with_context(|| format!("read {dir}")) {
            Ok(entries) => entries,
            Err(error) => {
                scan_error = Some(error);
                break;
            }
        };
        let mut terminals: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        terminals.sort();
        // The daemon's layout keeps the host's process segments beside its
        // terminals; a proxy spool has none.
        let host = Path::new(dir)
            .parent()
            .map(|p| host_facts(&p.join("host")))
            .unwrap_or_default();
        for t in terminals {
            // One unreadable terminal must not keep the rest out of the
            // index; it is retried on the next run.
            match ingest(&mut idx, &t, &host, &owned, &asserts) {
                Ok(true) => done += 1,
                Ok(false) => skipped += 1,
                Err(e) => {
                    failed += 1;
                    eprintln!("ttx: skipping {}: {e:#}", t.display());
                }
            }
        }
    }
    let scrubbed = idx.scrub_pending().context("scrub the index")?;
    if let Some(error) = scan_error {
        return Err(error);
    }
    if !scrubbed {
        idx.vacuum().context("vacuum index")?;
    }
    eprintln!(
        "ttx: indexed {done} terminals, {skipped} unchanged, {failed} failed, into {}",
        db.display()
    );
    anyhow::ensure!(failed == 0, "{failed} terminals could not be indexed");
    Ok(())
}

/// `ttx search`'s arguments.
#[derive(clap::Args, Debug)]
pub struct SearchArgs {
    /// The local index (default: $XDG_STATE_HOME/ttx/index.sqlite).
    #[arg(long, value_name = "PATH", conflicts_with = "store")]
    pub db: Option<PathBuf>,
    /// Search the daemon's store instead: your own recordings (root's: all).
    #[arg(long)]
    pub store: bool,
    /// With --store: only this recording.
    #[arg(long, value_name = "KEY", requires = "store")]
    pub recording: Option<String>,
    /// With --store: which recordings and commands to search.
    #[command(flatten)]
    pub filters: Filters,
    /// Labelled text rather than JSON.
    #[arg(long)]
    pub pretty: bool,
    /// JSON (the default), as other commands take it.
    #[arg(short, long, conflicts_with = "pretty")]
    pub json: bool,
    /// Oldest hits first; without it, the newest
    #[arg(long)]
    pub oldest: bool,
    /// Words every hit holds; `word*` matches a prefix. After `--`, words may start with a
    /// dash.
    #[arg(required = true)]
    pub query: Vec<String>,
}

/// Which recordings and commands to take, shared by `ttx search --store`, `ttx index commands
/// --store` and `ttx store prune`. Search and listing keep the commands that pass; pruning
/// takes a recording whose every command does. A command lacking a field never passes it.
#[derive(clap::Args, Debug)]
pub struct Filters {
    /// Only recordings of this kind; repeat for more: pipes (commands without a terminal),
    /// ptys (observed terminals), shells (`ttx shell`). Default: every kind.
    #[arg(long, value_parser = ["pipes", "ptys", "shells"])]
    pub kind: Vec<String>,
    /// Only recordings last written longer ago than this: 90s, 10m, 1h, 2d, or seconds.
    #[arg(long, value_name = "AGE", value_parser = crate::grant::period)]
    pub older_than: Option<u32>,
    /// Only recordings holding less than this: 512, 4K, 1M, or bytes.
    #[arg(long, value_name = "SIZE", value_parser = crate::client::size)]
    pub smaller_than: Option<u64>,
    /// Commands whose text matches one of these patterns (`ls*`, `cd *`, `git status*`, as a
    /// shell matches names), never one that strings commands together or redirects; repeat
    /// for more.
    #[arg(long, value_name = "PATTERN")]
    pub command: Vec<String>,
    /// Commands that exited with this code.
    #[arg(long, value_name = "CODE", allow_hyphen_values = true)]
    pub exit: Option<i32>,
    /// Commands run in this directory.
    #[arg(long, value_name = "PATH")]
    pub directory: Option<String>,
    /// Commands given by this sender: its name as shown, `keyboard`, or `via PROGRAM` for
    /// what a program wrote to an observed terminal.
    #[arg(long, value_name = "NAME")]
    pub principal: Option<String>,
    /// Commands that started at or after this time: Unix seconds, or an age (2h, 7d) for
    /// that long ago.
    #[arg(long, value_name = "WHEN", value_parser = instant)]
    pub since: Option<u64>,
    /// Commands that started before this time: Unix seconds, or an age (2h, 7d) for that
    /// long ago.
    #[arg(long, value_name = "WHEN", value_parser = instant)]
    pub before: Option<u64>,
    /// Commands that ran at least this long.
    #[arg(long, value_name = "MILLISECONDS")]
    pub min_duration_ms: Option<u64>,
}

impl Filters {
    /// The request's filters, validated; none when nothing is filtered.
    pub(crate) fn active(self) -> anyhow::Result<Option<ttx_api::v1::CommandFilters>> {
        active_filters(ttx_api::v1::CommandFilters {
            exit: self.exit,
            directory: self.directory,
            principal: self.principal,
            since_unix_ns: scaled_nanos(self.since, 1_000_000_000, "--since")?,
            before_unix_ns: scaled_nanos(self.before, 1_000_000_000, "--before")?,
            min_duration_ns: scaled_nanos(self.min_duration_ms, 1_000_000, "--min-duration-ms")?,
            commands: self.command,
            kinds: self.kind,
            older_than_secs: self.older_than.map(u64::from),
            smaller_than_bytes: self.smaller_than,
        })
    }
}

/// A moment in Unix seconds: a number of them, or an age (`2h`, `7d`) meaning that long ago.
/// A small bare number is refused: `--older-than 3600` means an hour ago, so it is likely
/// meant as an age here too.
fn instant(s: &str) -> Result<u64, String> {
    if let Ok(secs) = s.parse::<u64>() {
        if secs < 1_000_000_000 {
            return Err("Unix seconds before 2001: give an age a unit (e.g. 86400s)".to_owned());
        }
        return Ok(secs);
    }
    let age = ttx_log::parse_age(s).ok_or("takes Unix seconds, or an age: 90s, 10m, 2h, 7d")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(now.saturating_sub(age))
}

/// Search either index and print the shared result format.
pub fn search(args: SearchArgs) -> anyhow::Result<()> {
    let SearchArgs {
        db,
        store,
        recording,
        filters,
        pretty,
        query,
        oldest,
        ..
    } = args;
    let filters = filters.active()?;
    // clap drops `requires = "store"` once `--db` conflicts with `--store`.
    anyhow::ensure!(
        store || (recording.is_none() && filters.is_none()),
        "--recording and filters need --store"
    );
    let args = query.as_slice();
    let out = std::io::stdout();
    let color = out.is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").as_deref() != Some("dumb".as_ref());
    let mut out = out.lock();

    // A page of hits is printed as it arrives; the one JSON document, at the end.
    let (mut shown, mut items) = (0, Vec::new());
    let mut show = |hits: Vec<SearchResult>| -> anyhow::Result<()> {
        for hit in hits {
            if !pretty {
                items.push(hit.json());
                continue;
            }
            if shown != 0 {
                writeln!(out)?;
            }
            hit.write_pretty(&mut out, color)?;
            shown += 1;
        }
        Ok(out.flush()?)
    };
    if store {
        if recording.is_some() {
            require_store_selectors(recording.clone())?;
        }
        search_store(args, recording, filters, oldest, |hits| {
            show(hits.into_iter().map(SearchResult::from).collect())
        })?;
    } else {
        let db = match db {
            Some(path) => path,
            None => default_db()?,
        };
        let page = ttx_index::SearchPage {
            oldest_first: oldest,
            ..Default::default()
        };
        let all = ttx_index::CommandFilters::default();
        let found = open(&db)?
            .search_page(&fts_query(args), None, 50, &all, &page)
            .context("search")?;
        show(found.hits.into_iter().map(SearchResult::from).collect())?;
    }
    if pretty {
        if shown == 0 {
            writeln!(out, "No matches.")?;
        }
    } else {
        let json = crate::json::object("ttx.search/1", json!({ "items": items }));
        writeln!(out, "{json}")?;
    }
    Ok(())
}

/// One search hit, independent of whether it came from SQLite or the daemon.
pub(crate) struct SearchResult {
    pub(crate) snippet: String,
    pub(crate) kind: String,
    pub(crate) recording: String,
    pub(crate) unix_ns: u64,
    pub(crate) command: Option<String>,
    /// The command's id, as UUID text.
    pub(crate) command_id: Option<String>,
    pub(crate) directory: Option<String>,
    pub(crate) attribution: Option<String>,
    replay: Option<SearchReplay>,
}

/// An available replay or an explicit expiry marker.
enum SearchReplay {
    Available {
        /// The command a script can run: an export, which writes to any output.
        command: String,
        /// What a person types instead, where it differs: `ttx replay` needs a terminal.
        play: Option<String>,
        offset: u64,
        segment: Option<String>,
    },
    Expired,
}

impl From<Hit> for SearchResult {
    fn from(h: Hit) -> Self {
        // What a run's command wrote is not in the run's frames: its own export has it.
        let from = h.seen.from.filter(|_| {
            !matches!(
                h.seen.kind.as_str(),
                ttx_index::PIPED | ttx_index::LEGACY_PIPED
            )
        });
        let replay = from.map(|(start, offset)| {
            let start = Id::from_bytes(start);
            let dir = format!("<dir>/{}", h.seen.terminal);
            let (command, segment) = if let Some(end) = h.replay_end {
                let range = format!("{start}..{}", Id::from_bytes(end));
                let dir = shell_quote(&dir);
                let command = format!(
                    "ttx store export {dir} --segment {range} --from {offset} > recording.cast"
                );
                (command, range)
            } else {
                let path = shell_quote(&format!("{dir}/{start}.seg"));
                (
                    format!("ttx debug cat --from {offset} {path}"),
                    start.to_string(),
                )
            };
            SearchReplay::Available {
                command,
                play: None,
                offset,
                segment: Some(segment),
            }
        });
        Self {
            snippet: h.snippet,
            kind: h.seen.kind,
            recording: h.seen.terminal,
            unix_ns: h.seen.last_unix_ns,
            command: h.command,
            command_id: h.command_id.map(|id| Id::from_bytes(id).to_string()),
            directory: h.cwd,
            attribution: h.attribution,
            replay,
        }
    }
}

impl From<StoreHit> for SearchResult {
    fn from(h: StoreHit) -> Self {
        let selection = h
            .segment_range
            .filter(|text| parse_segment_selection(text).is_some())
            .or_else(|| {
                <[u8; 16]>::try_from(h.segment.as_slice())
                    .ok()
                    .map(|id| Id::from_bytes(id).to_string())
            });
        let replay = if matches!(h.kind.as_str(), ttx_index::PIPED | ttx_index::LEGACY_PIPED) {
            None
        } else if h.raw_expired {
            Some(SearchReplay::Expired)
        } else {
            h.offset.and_then(|offset| {
                let (command, play) = if h.replay_via_store
                    && let Some(segment) = &selection
                {
                    let recording = shell_quote(&h.recording);
                    let selector = format!("{recording} --segment {segment} --from {offset}");
                    (
                        format!("ttx store export --store {selector} > recording.cast"),
                        Some(format!("ttx replay {selector}")),
                    )
                } else if !h.replay_path.is_empty() {
                    let path = shell_quote(&h.replay_path);
                    let sudo = if h.replay_requires_root { "sudo " } else { "" };
                    (format!("{sudo}ttx debug cat --from {offset} {path}"), None)
                } else {
                    return None;
                };
                Some(SearchReplay::Available {
                    command,
                    play,
                    offset,
                    segment: selection,
                })
            })
        };
        Self {
            snippet: h.snippet,
            kind: h.kind,
            recording: h.recording,
            unix_ns: h.last_unix_ns,
            command: (!h.command.is_empty()).then_some(h.command),
            command_id: h
                .command_id
                .and_then(|id| <[u8; 16]>::try_from(id).ok())
                .map(|id| Id::from_bytes(id).to_string()),
            directory: (!h.cwd.is_empty()).then_some(h.cwd),
            attribution: (!h.attribution.is_empty()).then_some(h.attribution),
            replay,
        }
    }
}

impl SearchResult {
    /// Show the same replay instruction in the browse view and CLI.
    pub(crate) fn replay_hint(&self) -> Option<&str> {
        match &self.replay {
            Some(SearchReplay::Available { command, play, .. }) => {
                Some(play.as_deref().unwrap_or(command))
            }
            Some(SearchReplay::Expired) => Some("Raw output has expired."),
            None => None,
        }
    }

    /// Serialize a hit with matched text separate from its context and replay.
    fn json(&self) -> Value {
        let replay = match &self.replay {
            Some(SearchReplay::Available {
                command,
                offset,
                segment,
                ..
            }) => json!({
                "status": "available", "command": command, "offset": offset, "segment": segment,
            }),
            Some(SearchReplay::Expired) => {
                json!({ "status": "expired", "command": null, "offset": null, "segment": null })
            }
            None => Value::Null,
        };
        json!({
            "match": { "text": self.snippet, "kind": self.kind },
            "metadata": {
                "recording": crate::json::recording(&self.recording),
                "store": self.recording,
                "last_output": crate::json::time(self.unix_ns),
                "command": self.command,
                "command_id": self.command_id,
                "directory": self.directory,
                "attribution": self.attribution,
            },
            "replay": replay,
        })
    }

    /// Write labeled groups with styling only on the labels.
    fn write_pretty(&self, out: &mut impl Write, color: bool) -> std::io::Result<()> {
        let heading = |label: &str, style| {
            if color {
                format!("\x1b[1;{style}m{label}\x1b[0m")
            } else {
                label.to_owned()
            }
        };
        writeln!(
            out,
            "{} ({})",
            heading("Matched output", 36),
            clean(&self.kind)
        )?;
        for line in self.snippet.split('\n') {
            writeln!(out, "  {}", clean(line))?;
        }
        writeln!(out, "{}", heading("Metadata", 33))?;
        writeln!(out, "  Recording: {}", clean(&self.recording))?;
        writeln!(out, "  Time:      {}", crate::time(self.unix_ns))?;
        for (label, value) in [
            ("Command", &self.command),
            ("Directory", &self.directory),
            ("Attribution", &self.attribution),
        ] {
            if let Some(value) = value {
                writeln!(out, "  {label:<12} {}", clean(value))?;
            }
        }
        if let Some(line) = self.replay_hint() {
            writeln!(out, "{}\n  {}", heading("Replay", 35), clean(line))?;
        }
        Ok(())
    }
}

/// Quote recording names and paths embedded in replay commands.
pub(crate) fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// `ttx index commands`'s arguments: the local index, or with `--store` the daemon's.
#[derive(clap::Args, Debug)]
pub struct CommandsArgs {
    /// The local index (default: $XDG_STATE_HOME/ttx/index.sqlite).
    #[arg(long, value_name = "PATH", conflicts_with = "store")]
    pub db: Option<PathBuf>,
    /// List the daemon's store instead: your own recordings (root's: all).
    #[arg(long)]
    pub store: bool,
    /// With --store: only this recording.
    #[arg(long, value_name = "KEY", requires = "store")]
    pub recording: Option<String>,
    /// With --store: commands whose text matches.
    #[arg(
        long = "match",
        value_name = "TEXT",
        requires = "store",
        conflicts_with = "id"
    )]
    pub query: Option<String>,
    /// With --store: one command, in detail.
    #[arg(long, value_name = "ID", requires = "store")]
    pub id: Option<String>,
    /// With --store: JSON records.
    #[arg(long, requires = "store")]
    pub json: bool,
    /// Each command under the one it was given to, as at an ssh, or that started it.
    #[arg(long, conflicts_with_all = ["json", "id"])]
    pub by_process: bool,
    /// With --store: which recordings and commands to list.
    #[command(flatten)]
    pub filters: Filters,
}

/// `ttx index commands`: the newest derived commands, oldest of them first.
pub fn commands(args: CommandsArgs) -> anyhow::Result<()> {
    if args.store {
        return commands_store(args);
    }
    // clap drops `requires = "store"` once `--db` conflicts with `--store`.
    anyhow::ensure!(
        args.recording.is_none()
            && args.query.is_none()
            && args.id.is_none()
            && !args.json
            && args.filters.active()?.is_none(),
        "--recording, --match, --id, --json and filters need --store"
    );
    let rows = open(&db_or_default(args.db)?)?.commands(50)?;
    print_commands(&rows, false, args.by_process)
}

/// The authorized command-history request `ttx index commands --store` makes.
fn command_selectors(args: CommandsArgs) -> anyhow::Result<(ListStoreCommandsRequest, bool)> {
    let mut req = ListStoreCommandsRequest {
        limit: 50,
        recording: args.recording,
        ..Default::default()
    };
    if let Some(text) = args.query {
        anyhow::ensure!(!text.trim().is_empty(), "--match takes text");
        req.query = text;
    }
    if let Some(id) = args.id {
        req.command_id = Some(
            id.parse::<Id>()
                .context("invalid command ID")?
                .to_bytes()
                .to_vec(),
        );
        req.limit = 1;
    }
    req.filters = args.filters.active()?;
    Ok((req, args.json))
}

/// Validate filters and omit the request field for unfiltered clients.
fn active_filters(
    filters: ttx_api::v1::CommandFilters,
) -> anyhow::Result<Option<ttx_api::v1::CommandFilters>> {
    if filters == ttx_api::v1::CommandFilters::default() {
        return Ok(None);
    }
    filters.validate().map_err(anyhow::Error::msg)?;
    Ok(Some(filters))
}

/// Convert a nonnegative CLI time or duration to nanoseconds without overflow.
fn scaled_nanos(value: Option<u64>, unit: u64, flag: &str) -> anyhow::Result<Option<u64>> {
    value
        .map(|n| {
            n.checked_mul(unit)
                .with_context(|| format!("invalid value for {flag}"))
        })
        .transpose()
}

/// List the newest matching commands or inspect one invocation.
fn commands_store(args: CommandsArgs) -> anyhow::Result<()> {
    let by_process = args.by_process;
    let (request, json) = command_selectors(args)?;
    let detail = request.command_id.is_some();
    let mut reply = newest_commands(request, |req| {
        let check = detail || req.recording.is_some() || !req.query.is_empty();
        let recording = req.recording.clone();
        let reply = list_store(req)?;

        // Older daemons prove selector support with a separate recording
        // lookup. Never print their rows until that proof succeeds.
        if check && !reply.selectors_applied {
            require_store_selectors(recording)?;
        }
        Ok(reply)
    })?;
    if json {
        let records = reply
            .commands
            .iter()
            .rev()
            .map(|c| {
                let id = <[u8; 16]>::try_from(c.id.as_slice()).context("invalid command id")?;
                Ok(json!({
                    "id": Id::from_bytes(id).to_string(),
                    "recording": c.recording,
                    "input": c.text,
                    "output_preview": c.output,
                    "metadata": {
                        "start_unix_ns": c.start_ns.to_string(),
                        "end_unix_ns": c.end_ns.map(|ns| ns.to_string()),
                        "exit": c.exit,
                        "directory": c.cwd,
                        "attribution": c.method,
                        "principal": c.principal,
                        "pid": c.pid,
                        "ppid": c.ppid,
                        "container": c.container.as_deref().filter(|id| ttx_frame::valid_container(id)),
                        "output_bytes": c.output_bytes,
                    },
                }))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut out = std::io::stdout().lock();
        serde_json::to_writer(&mut out, &records).map_err(std::io::Error::from)?;
        writeln!(out)?;
        return Ok(());
    }
    let output = detail.then(|| reply.commands.first_mut().and_then(|c| c.output.take()));
    let rows = reply
        .commands
        .into_iter()
        .map(|c| {
            Ok(CommandRow {
                id: c
                    .id
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid command id"))?,
                terminal: c.recording,
                start_ns: c.start_ns,
                end_ns: c.end_ns,
                text: c.text,
                exit: c.exit,
                cwd: c.cwd,
                method: c.method,
                principal: c.principal,
                pid: c.pid,
                ppid: c.ppid,
                stdio: c.stdio,
                cid: c.cid,
                container: c.container,
                output_bytes: c.output_bytes,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    print_commands(&rows, true, by_process)?;
    if let Some(output) = output
        && let Some(row) = rows.first()
    {
        let mut out = std::io::stdout().lock();
        if let Some(id) = row
            .container
            .as_deref()
            .filter(|id| ttx_frame::valid_container(id))
        {
            writeln!(out, "Container  {id}")?;
        }
        match output {
            Some(text) => {
                writeln!(out, "\nCommand output preview")?;
                for line in text.lines() {
                    writeln!(out, "  {}", clean(line))?;
                }
            }
            None => writeln!(out, "\nNo indexed output preview is available.")?,
        }
    }
    Ok(())
}

/// Expiry or recording filters may leave a page short or empty. The CLI promises the
/// newest matches, so follow the daemon's exclusive cursor until we have them.
fn newest_commands(
    mut request: ListStoreCommandsRequest,
    mut list: impl FnMut(ListStoreCommandsRequest) -> anyhow::Result<ListStoreCommandsReply>,
) -> anyhow::Result<ListStoreCommandsReply> {
    let mut reply = list(request.clone())?;
    if request.command_id.is_some() {
        return Ok(reply);
    }
    let limit = request.limit as usize;
    while reply.commands.len() < limit {
        let Some(next) = reply.next_page_before.take() else {
            break;
        };
        anyhow::ensure!(
            request
                .page_before
                .as_ref()
                .is_none_or(|prev| (next.start_ns, &next.id) < (prev.start_ns, &prev.id)),
            "command history cursor did not advance"
        );
        request.page_before = Some(next);
        request.limit = (limit - reply.commands.len()) as u32;
        let page = list(request.clone())?;
        anyhow::ensure!(page.page_applied, "update ttxd to page command listings");
        reply.commands.extend(page.commands);
        reply.next_page_before = page.next_page_before;
    }
    Ok(reply)
}

/// Old daemons can silently ignore selectors. The recording-list reply
/// proves support for the fields introduced alongside it.
fn require_store_selectors(recording: Option<String>) -> anyhow::Result<()> {
    // With no recording named, one that cannot exist: the reply proves the same, and the
    // daemon does not walk the whole store to list one recording nobody reads.
    let recording = recording.or_else(|| Some(Id::from_u128(0).to_string()));
    let reply = list_store(ListStoreCommandsRequest {
        limit: 1,
        recording,
        recordings_only: true,
        ..Default::default()
    })?;
    anyhow::ensure!(
        reply.recordings.is_some(),
        "update ttxd to use history selectors"
    );
    Ok(())
}

/// Send a history listing request with the same grant handling as search.
pub(crate) fn list_store(
    mut req: ListStoreCommandsRequest,
) -> anyhow::Result<ListStoreCommandsReply> {
    req.token = crate::client::optional_grant()?;
    crate::client::with_daemon(async move |mut client| {
        let mut reply = client
            .list_store_commands(req.clone())
            .await
            .map_err(crate::json::status)?
            .into_inner();
        anyhow::ensure!(
            req.filters.is_none() || reply.filters_applied,
            "update ttxd to use command metadata filters"
        );
        // Defense in depth for identity selectors, including with older daemons.
        reply.commands.retain(|row| {
            req.recording
                .as_ref()
                .is_none_or(|key| *key == row.recording)
                && req.command_id.as_ref().is_none_or(|id| *id == row.id)
        });
        Ok(reply)
    })
}

/// `rows`, which are newest first, in the order they ran, each with how many commands hold it.
/// Grouped, one stands under the command it was given to or that started it: the newest before
/// it whose `pid` is its `ppid`, as a number comes round again. One whose holder is not among
/// `rows` stands alone.
fn in_order(rows: &[CommandRow], by_process: bool) -> Vec<(usize, &CommandRow)> {
    if !by_process {
        return rows.iter().rev().map(|row| (0, row)).collect();
    }
    let mut holders: HashMap<(&str, u32), usize> = HashMap::new();
    let mut held: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut waiting = Vec::new();
    for (i, row) in rows.iter().enumerate().rev() {
        let holder = row
            .ppid
            .and_then(|pid| holders.get(&(row.terminal.as_str(), pid)));
        match holder {
            Some(&holder) => held.entry(holder).or_default().push(i),
            None => waiting.push((0, i)),
        }
        if let Some(pid) = row.pid {
            holders.insert((&row.terminal, pid), i);
        }
    }

    // Taken from the end, so what comes first goes in last.
    waiting.reverse();
    let mut ordered = Vec::with_capacity(rows.len());
    while let Some((depth, i)) = waiting.pop() {
        ordered.push((depth, &rows[i]));
        let within = held.remove(&i).unwrap_or_default();
        waiting.extend(within.into_iter().rev().map(|i| (depth + 1, i)));
    }
    ordered
}

/// Print the selected commands in chronological order, or `by_process`.
fn print_commands(
    rows: &[CommandRow],
    show_recording: bool,
    by_process: bool,
) -> anyhow::Result<()> {
    let out = std::io::stdout();
    let mut out = out.lock();
    for (depth, c) in in_order(rows, by_process) {
        if show_recording {
            write!(out, "{}  ", crate::client::clean(&c.terminal))?;
        }
        let took = c.end_ns.map_or_else(
            || "running".to_owned(),
            |e| format!("{:.1}s", e.saturating_sub(c.start_ns) as f64 / 1e9),
        );
        let exit = c.exit.map_or_else(|| "-".to_owned(), |e| e.to_string());
        writeln!(
            out,
            "{}  {}  {:>8}  {:>4}  {:<14}  {}{}{}{}  {}",
            Id::from_bytes(c.id),
            crate::time(c.start_ns),
            took,
            exit,
            crate::client::clean(&c.method),
            "  ".repeat(depth),
            // Grouped, a command given to another says who gave it even where that is the keyboard.
            c.principal
                .as_deref()
                .filter(|p| depth > 0 || (*p != "keyboard" && !p.starts_with("via ")))
                .map_or_else(String::new, |p| format!("[{}] ", crate::client::clean(p))),
            c.container
                .as_deref()
                .and_then(ttx_frame::container_label)
                .map_or_else(String::new, |label| format!("[{label}] ")),
            crate::client::clean(c.cwd.as_deref().unwrap_or("?")),
            crate::client::clean(&c.text.as_deref().unwrap_or("?").replace('\n', " ⏎ "))
        )?;
    }
    Ok(())
}

/// `ttx index submissions`: the newest returns, oldest of them first, with
/// ids for `ttx index assert split`.
pub fn submissions(db: Option<PathBuf>) -> anyhow::Result<()> {
    let idx = open(&db_or_default(db)?)?;
    let out = std::io::stdout();
    let mut out = out.lock();
    for s in idx.submissions(50)?.iter().rev() {
        writeln!(
            out,
            "{}  {}  {}",
            Id::from_bytes(s.id),
            crate::time(s.unix_ns),
            crate::client::clean(s.text.as_deref().unwrap_or("?"))
        )?;
    }
    Ok(())
}

/// `ttx index assert reject|merge <command id> [reason]`, `split
/// <submission id> [reason]` and `retract <assertion id> [reason]`: append
/// a correction to the assertion log beside the index, at the evidence
/// coordinate the id stands for, then re-index to see it applied.
pub fn assert(db: Option<PathBuf>, verb: &str, id: &str, reason: &[String]) -> anyhow::Result<()> {
    let db = db_or_default(db)?;
    let id: Id = id.parse().map_err(|e| anyhow::anyhow!("{id}: {e}"))?;
    // An agent asserts under its grant's principal, vouched for by the
    // daemon; an unusable grant is an error, not the human's name.
    let principal = match crate::client::optional_grant()? {
        Some(token) => crate::client::with_daemon(async move |mut c| {
            let r = c
                .who_holds(ttx_api::v1::WhoHoldsRequest { token })
                .await
                .map_err(|s| anyhow::anyhow!("TTX_TOKEN: {}", s.message()))?;
            Ok(r.into_inner().principal)
        })?,
        None => String::new(),
    };
    if verb == "retract" {
        let dir = assertions_dir(&db);
        let all = assertion_frames(&dir);
        let target = all
            .iter()
            .find(|a| a.id == id.to_bytes())
            .cloned()
            .with_context(|| format!("no assertion {id}"))?;
        // A retraction is final: to undo one, assert again.
        anyhow::ensure!(
            target.kind() != v1::assertion::Kind::Retract,
            "{id} is a retraction; assert again instead of retracting it"
        );
        let key = assertion_key(&target).context("invalid assertion target")?;
        anyhow::ensure!(
            !superseded_assertions(&all)
                .get(&key)
                .is_some_and(|ids| ids.contains(&target.id)),
            "{id} is already superseded"
        );
        let retract = v1::Assertion {
            kind: v1::assertion::Kind::Retract.into(),
            supersedes: target.id.clone(),
            reason: reason.join(" "),
            // SAFETY: getuid cannot fail.
            uid: unsafe { libc::getuid() },
            principal,
            ..target
        };
        return append_assertion(&dir, retract, "retract", id);
    }
    let idx = open(&db)?;
    let (kind, at) = match verb {
        "reject" | "merge" => {
            let at = idx
                .command_start(&id.to_bytes())?
                .with_context(|| format!("no command {id} in the index"))?;
            let kind = if verb == "reject" {
                v1::assertion::Kind::Reject
            } else {
                v1::assertion::Kind::Merge
            };
            (kind, at)
        }
        "split" => {
            let at = idx
                .submission_at(&id.to_bytes())?
                .with_context(|| format!("no submission {id} in the index"))?;
            (v1::assertion::Kind::Split, at)
        }
        _ => anyhow::bail!("no assertion verb {verb}: reject, merge, split or retract"),
    };
    let terminal = assertion_terminal(&at.terminal)
        .with_context(|| format!("invalid terminal key {}", at.terminal))?;
    let recording = at.terminal.starts_with("owned/").then_some(at.terminal);
    let assertion = v1::Assertion {
        kind: kind.into(),
        terminal: if recording.is_some() {
            Vec::new()
        } else {
            terminal.to_bytes().to_vec()
        },
        recording,
        segment: at.segment.to_vec(),
        offset: at.offset,
        byte: at.byte,
        // SAFETY: getuid cannot fail.
        uid: unsafe { libc::getuid() },
        principal,
        reason: reason.join(" "),
        ..v1::Assertion::default()
    };
    append_assertion(&assertions_dir(&db), assertion, verb, id)
}

/// Resolve an assertion to its exact index key.
fn assertion_key(a: &v1::Assertion) -> Option<String> {
    if let Some(key) = &a.recording {
        return (a.terminal.is_empty()
            && key.starts_with("owned/")
            && assertion_terminal(key).is_some())
        .then(|| key.clone());
    }
    let terminal = <[u8; 16]>::try_from(a.terminal.as_slice()).ok()?;
    Some(Id::from_bytes(terminal).to_string())
}

/// Older writers drop the managed key when retracting by assertion ID.
fn assertion_scope(a: &v1::Assertion, all: &[v1::Assertion]) -> Option<String> {
    if a.kind() != v1::assertion::Kind::Retract
        || a.recording.is_some()
        || !a.terminal.is_empty()
        || a.supersedes.len() != 16
    {
        return assertion_key(a);
    }
    let mut targets = all.iter().filter(|target| {
        target.id == a.supersedes && target.kind() != v1::assertion::Kind::Retract
    });
    let key = assertion_key(targets.next()?)?;
    targets.next().is_none().then_some(key)
}

/// A withdrawal only affects its recording.
fn superseded_assertions(all: &[v1::Assertion]) -> HashMap<String, HashSet<Vec<u8>>> {
    let mut superseded: HashMap<String, HashSet<Vec<u8>>> = HashMap::new();
    for (key, id) in all
        .iter()
        .filter(|a| !a.supersedes.is_empty())
        .filter_map(|a| assertion_scope(a, all).map(|key| (key, a.supersedes.clone())))
    {
        superseded.entry(key).or_default().insert(id);
    }
    superseded
}

/// Assertion coordinates use the terminal ID, including in the managed index.
fn assertion_terminal(recording: &str) -> Option<Id> {
    let Some(owned) = recording.strip_prefix("owned/") else {
        return recording.parse().ok();
    };
    let (uid, terminal) = owned.split_once('/')?;
    let owner = uid.parse::<u32>().ok()?;
    let id = Id::parse_canonical(terminal)?;
    (owner.to_string() == uid).then_some(id)
}

/// Give `a` an id and append it to the log.
fn append_assertion(dir: &Path, mut a: v1::Assertion, verb: &str, about: Id) -> anyhow::Result<()> {
    let made = Id::try_now()?;
    a.id = made.to_bytes().to_vec();
    let mut log = ttx_log::Rotating::open(dir)?;
    let apply = if a.recording.is_some() {
        "the daemon applies it on its next index pass"
    } else {
        "run `ttx index build` to apply"
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let frame = v1::Frame {
        time: Some(v1::Time {
            mono_ns: 0,
            unix_ns: now,
        }),
        body: Some(Body::Assertion(a)),
    };
    log.append(Some(now / 1_000_000), &ttx_frame::encode(&frame))?;
    log.sync()?;
    eprintln!("ttx: assertion {made}: {verb} {about}. {apply}");
    Ok(())
}

pub(crate) fn assertions_dir(db: &Path) -> PathBuf {
    db.parent()
        .map_or_else(|| PathBuf::from("assertions"), |d| d.join("assertions"))
}

/// Every assertion frame in the log, in the order made.
fn assertion_frames(dir: &Path) -> Vec<v1::Assertion> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return out;
    };
    let mut segments: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    // In the order made, by segment id: a log beside a `--db` may still hold old-spelled
    // names, which sort after the lowercase UUID text of later ones.
    segments.sort_by_key(|seg| {
        let stem = seg.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        (
            Id::parse_canonical(stem).or_else(|| Id::from_legacy(stem)),
            seg.clone(),
        )
    });
    for seg in segments {
        let Ok(reader) = Reader::open(&seg) else {
            continue;
        };
        for payload in reader {
            let Ok(payload) = payload else { break };
            if let Ok(v1::Frame {
                body: Some(Body::Assertion(mut a)),
                ..
            }) = ttx_frame::decode(&payload)
            {
                // The log is never rewritten: a key made before the UUID ids is read in its new spelling.
                if let Some(key) = a.recording.as_deref().and_then(ttx_log::migrate::uuid_key) {
                    a.recording = Some(key);
                }
                out.push(a);
            }
        }
    }
    out
}

/// The assertions in force, by terminal, in the order made: those no later
/// assertion supersedes.
pub(crate) fn read_assertions(dir: &Path) -> Assertions {
    let all = assertion_frames(dir);
    // How many were made about each terminal and the last one's id: the
    // re-derivation key, which a pruned log cannot leave unchanged.
    let mut made: HashMap<String, String> = HashMap::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for a in &all {
        if let Some(t) = assertion_scope(a, &all) {
            let n = counts.entry(t.clone()).or_default();
            *n += 1;
            let last = <[u8; 16]>::try_from(a.id.as_slice())
                .map_or_else(|_| "-".to_owned(), |b| Id::from_bytes(b).to_string());
            made.insert(t, format!("{n} to {last} v2"));
        }
    }
    let superseded = superseded_assertions(&all);
    let mut out: HashMap<String, Vec<Assert>> = HashMap::new();
    for a in all {
        let (Some(key), Ok(seg)) = (
            assertion_key(&a),
            <[u8; 16]>::try_from(a.segment.as_slice()),
        ) else {
            continue;
        };
        if superseded.get(&key).is_some_and(|ids| ids.contains(&a.id)) {
            continue;
        }
        let at = Coord {
            segment: Id::from_bytes(seg),
            offset: a.offset,
            byte: a.byte,
        };
        let assert = match a.kind() {
            v1::assertion::Kind::Reject => Assert::Reject(at),
            v1::assertion::Kind::Split => Assert::Split(at),
            v1::assertion::Kind::Merge => Assert::Merge(at),
            v1::assertion::Kind::Retract | v1::assertion::Kind::Unknown => continue,
        };
        out.entry(key).or_default().push(assert);
    }
    Assertions {
        in_force: out,
        made,
    }
}

/// The assertions in force per terminal, and how many were ever made
/// about it (retractions included), which keys re-derivation.
#[derive(Default)]
pub(crate) struct Assertions {
    pub(crate) in_force: HashMap<String, Vec<Assert>>,
    pub(crate) made: HashMap<String, String>,
}

/// `ttx index assertions [--db PATH]`: every assertion made, with its id,
/// and whether a later one withdrew or replaced it.
pub fn assertions(db: Option<PathBuf>) -> anyhow::Result<()> {
    let db = db_or_default(db)?;
    let all = assertion_frames(&assertions_dir(&db));
    let superseded = superseded_assertions(&all);
    let out = std::io::stdout();
    let mut out = out.lock();
    let id = |b: &[u8]| {
        <[u8; 16]>::try_from(b).map_or_else(|_| "-".to_owned(), |b| Id::from_bytes(b).to_string())
    };
    for a in &all {
        let target = assertion_scope(a, &all).unwrap_or_else(|| "-".into());
        let state = if superseded
            .get(&target)
            .is_some_and(|ids| ids.contains(&a.id))
        {
            "superseded"
        } else {
            "in force"
        };
        writeln!(
            out,
            "{}  {:<8} {:<11} terminal {}  uid {}{}  {}",
            id(&a.id),
            format!("{:?}", a.kind()).to_lowercase(),
            state,
            target,
            a.uid,
            if a.principal.is_empty() {
                String::new()
            } else {
                format!(" as {}", crate::client::clean(&a.principal))
            },
            crate::client::clean(&a.reason)
        )?;
    }
    Ok(())
}

/// Each word as a literal FTS5 string, so punctuation (`-`, `:`, `.`)
/// in an error message or a path means itself; a trailing `*` stays a
/// prefix match.
pub(crate) fn fts_query(words: &[String]) -> String {
    words
        .iter()
        .map(|w| {
            let (w, prefix) = w.strip_suffix('*').map_or((w.as_str(), ""), |w| (w, "*"));
            format!("\"{}\"{prefix}", w.replace('"', "\"\""))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The index `--db` names, or the default one.
fn db_or_default(db: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    db.map_or_else(default_db, Ok)
}

/// `ttx search --store <query>`: the daemon's index of the store, over
/// the caller's own recordings (root's: all), searched in a sandboxed
/// child of the daemon.
pub(crate) fn search_store(
    words: &[String],
    recording: Option<String>,
    filters: Option<ttx_api::v1::CommandFilters>,
    oldest_first: bool,
    mut page: impl FnMut(Vec<StoreHit>) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    const LIMIT: usize = 50;
    let query = fts_query(words);
    let token = crate::client::optional_grant()?;
    crate::client::with_daemon(async move |mut c| {
        let (mut cursor, mut found) = (Vec::new(), 0);

        // A page is what the daemon found in the time one search has: the next goes
        // on from it, further back, until there are enough or nothing is left.
        loop {
            let limit = u32::try_from(LIMIT - found).unwrap_or(1);
            let r = if let Some(token) = token.clone() {
                c.search_granted_store(ttx_api::v1::SearchGrantedStoreRequest {
                    query: query.clone(),
                    limit,
                    token,
                    recording: recording.clone(),
                    filters: filters.clone(),
                    cursor,
                    oldest_first,
                })
                .await
            } else {
                c.search_store(ttx_api::v1::SearchStoreRequest {
                    query: query.clone(),
                    limit,
                    recording: recording.clone(),
                    filters: filters.clone(),
                    cursor,
                    oldest_first,
                    ..Default::default()
                })
                .await
            }
            .map_err(crate::json::status)?;
            let mut reply = r.into_inner();
            anyhow::ensure!(
                filters.is_none() || reply.filters_applied,
                "update ttxd to use output search metadata filters"
            );
            anyhow::ensure!(
                !oldest_first || reply.paged,
                "update ttxd to search oldest first"
            );
            if let Some(key) = &recording {
                reply.hits.retain(|hit| hit.recording == *key);
            }
            reply.hits.truncate(LIMIT - found);
            found += reply.hits.len();
            page(reply.hits)?;
            cursor = reply.next_cursor;
            if cursor.is_empty() || found >= LIMIT {
                return Ok(());
            }
        }
    })
}

/// At most 2 KiB of a history field, at a character boundary: 250 rows fit
/// the daemon's cap on a reply.
fn cut(mut s: String) -> String {
    const LIMIT: usize = 2 * 1024;
    const MARKER: char = '…';
    if s.len() > LIMIT {
        let mut at = LIMIT - MARKER.len_utf8();
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
        s.push(MARKER);
    }
    s
}

/// `ttx __search <db>`: the daemon's search child, in its sandbox. A
/// `SearchChildRequest` on stdin; a `SearchStoreReply` on stdout.
pub fn search_child(args: &[String]) -> anyhow::Result<()> {
    use ttx_frame::Message;
    let (idx, mut req) = history_request(args)?;
    let limit = usize::try_from(req.limit).unwrap_or(50);
    let filters = index_filters(req.filters.as_ref())?;
    let page = ttx_index::SearchPage {
        after: Some(std::mem::take(&mut req.search_cursor)).filter(|cursor| !cursor.is_empty()),
        oldest_first: req.oldest_first,
        // Well under the daemon's limit on this child, so a long walk is answered with
        // how far it got and not killed with nothing.
        budget: Some(Duration::from_secs(1)),
    };
    let found = match history_scope(&req)? {
        ttx_index::HistoryScope::Owner(owner) => {
            idx.search_owner_page(&req.query, owner, limit, &filters, &page)
        }
        ttx_index::HistoryScope::All => idx.search_page(&req.query, None, limit, &filters, &page),
        ttx_index::HistoryScope::Keys(keys) => {
            idx.search_page(&req.query, Some(keys), limit, &filters, &page)
        }
    }
    .context("search")?;
    let reply = ttx_api::v1::SearchStoreReply {
        owner_applied: req.owner_uid.is_some(),
        next_cursor: found.next.unwrap_or_default(),
        paged: true,
        hits: found
            .hits
            .into_iter()
            .map(|h| {
                let (segment, offset) = h.seen.from.map_or((Vec::new(), None), |(id, offset)| {
                    (id.to_vec(), Some(offset))
                });
                let segment_range = h.seen.from.zip(h.replay_end).map(|((start, _), end)| {
                    format!("{}..{}", Id::from_bytes(start), Id::from_bytes(end))
                });
                ttx_api::v1::StoreHit {
                    recording: h.seen.terminal,
                    kind: h.seen.kind,
                    last_unix_ns: h.seen.last_unix_ns,
                    snippet: cut(h.snippet),
                    command: cut(h.command.unwrap_or_default()),
                    cwd: cut(h.cwd.unwrap_or_default()),
                    attribution: cut(h.attribution.unwrap_or_default()),
                    segment: if segment_range.is_some() {
                        Vec::new()
                    } else {
                        segment
                    },
                    offset,
                    segment_range,
                    command_id: h.command_id.map(|id| id.to_vec()),
                    ..Default::default()
                }
            })
            .collect(),
        filters_applied: req.filters.is_some(),
    };
    std::io::Write::write_all(&mut std::io::stdout(), &reply.encode_to_vec())?;
    Ok(())
}

/// Validate and borrow metadata filters for the SQLite worker.
fn index_filters(
    input: Option<&ttx_api::v1::CommandFilters>,
) -> anyhow::Result<ttx_index::CommandFilters<'_>> {
    let mut filters = ttx_index::CommandFilters::default();
    if let Some(f) = input {
        f.validate().map_err(anyhow::Error::msg)?;
        filters = ttx_index::CommandFilters {
            exit: f.exit,
            directory: f.directory.as_deref(),
            principal: f.principal.as_deref(),
            since: f.since_unix_ns.map(i64::try_from).transpose()?,
            before: f.before_unix_ns.map(i64::try_from).transpose()?,
            min_duration: f.min_duration_ns.map(i64::try_from).transpose()?,
            commands: &f.commands,
        };
    }
    Ok(filters)
}

/// The filters a `matches` request holds every command to. An older daemon sends its
/// patterns in a field now reserved and no filters: answered with none, every recording
/// that holds a command would pass, and be pruned.
fn match_filters(
    req: &ttx_api::v1::SearchChildRequest,
) -> anyhow::Result<ttx_index::CommandFilters<'_>> {
    let filters = req
        .filters
        .as_ref()
        .context("update ttxd: a match request carries its filters")?;
    index_filters(Some(filters))
}

/// The daemon supplies either a whole-store grant, an owner or explicit keys.
fn history_scope(
    req: &ttx_api::v1::SearchChildRequest,
) -> anyhow::Result<ttx_index::HistoryScope<'_>> {
    use ttx_index::HistoryScope;
    Ok(if let Some(uid) = req.owner_uid {
        anyhow::ensure!(
            !req.all && !req.counts && !req.matches,
            "conflicting search scopes"
        );
        HistoryScope::Owner(ttx_index::SearchOwner {
            uid,
            observed: &req.keys,
            kinds: req.filters.as_ref().map_or(&[], |f| &f.kinds),
        })
    } else if req.all {
        HistoryScope::All
    } else {
        HistoryScope::Keys(&req.keys)
    })
}

/// List derived commands in the sandbox with a read-only index handle.
pub fn commands_child(args: &[String]) -> anyhow::Result<()> {
    use ttx_frame::Message;
    let (idx, req) = history_request(args)?;
    let scope = history_scope(&req)?;
    if req.matches {
        // A repeated protobuf field can be sent one entry at a time. Keep
        // only one expanded stamp here. The parent checks the wire size and
        // requires a successful exit before using any of the reply.
        let mut out = std::io::stdout().lock();
        let mut buf = Vec::new();
        for (key, source, any, all_match) in
            idx.command_matches(&req.keys, &match_filters(&req)?)?
        {
            let reply = ttx_api::v1::CommandMatchesReply {
                matches: vec![ttx_api::v1::CommandMatch {
                    key,
                    source: stamp::expand(source),
                    any,
                    all_match,
                }],
            };
            buf.clear();
            reply.encode(&mut buf)?;
            out.write_all(&buf)?;
        }
        out.flush()?;
        return Ok(());
    }
    if req.counts {
        use ttx_api::v1::{
            RecordingCountsReply,
            recording_counts_reply::{Count, Recordings},
        };

        let keys = (!req.all).then_some(req.keys.as_slice());
        let counts = if req.limit == 1 {
            idx.command_presence_in(keys)?
        } else {
            idx.command_counts_in(keys)?
        };
        let facts = counts
            .into_iter()
            .map(|(key, commands)| {
                let facts = Count {
                    commands: Some(commands),
                };
                (key, facts)
            })
            .collect();
        let reply = RecordingCountsReply {
            recordings: Some(Recordings { facts }),
            all_applied: req.all,
        };
        std::io::stdout().write_all(&reply.encode_to_vec())?;
        return Ok(());
    }
    let limit = req.limit.clamp(1, 250) as usize;
    let id = req.command_id.as_deref();
    let filters = index_filters(req.filters.as_ref())?;
    let position = req
        .page_before
        .as_ref()
        .map(|page| -> anyhow::Result<_> {
            Ok((i64::try_from(page.start_ns)?, page.id.as_slice()))
        })
        .transpose()?;
    let rows = idx.scoped_commands(
        scope,
        (req.all || req.owner_uid.is_some()) && req.terminals_only,
        if id.is_some() { 1 } else { limit },
        &req.query,
        id,
        &filters,
        position,
        req.oldest_first,
    )?;
    let reply = ttx_api::v1::ListStoreCommandsReply {
        oldest_first: req.oldest_first,
        commands: rows
            .into_iter()
            .map(|c| {
                let output = if id.is_some() {
                    idx.command_screen(&c, 2049)?.map(cut)
                } else {
                    None
                };
                Ok(ttx_api::v1::StoreCommand {
                    id: c.id.to_vec(),
                    recording: cut(c.terminal),
                    start_ns: c.start_ns,
                    end_ns: c.end_ns,
                    text: c.text.map(cut),
                    exit: c.exit,
                    cwd: c.cwd.map(cut),
                    method: cut(c.method),
                    principal: c.principal.map(cut),
                    output,
                    pid: c.pid,
                    ppid: c.ppid,
                    stdio: c.stdio.map(cut),
                    cid: c.cid,
                    container: c.container.filter(|id| ttx_frame::valid_container(id)),
                    output_bytes: c.output_bytes,
                })
            })
            .collect::<Result<_, ttx_index::Error>>()?,
        recordings: None,
        filters_applied: req.filters.is_some(),
        page_applied: req.page_before.is_some(),
        next_page_before: None,
        all_applied: req.all,
        owner_applied: req.owner_uid.is_some(),
        ..Default::default()
    };
    std::io::stdout().write_all(&reply.encode_to_vec())?;
    Ok(())
}

/// Read the bounded scope payload and open the index without writes.
pub(crate) fn history_request(
    args: &[String],
) -> anyhow::Result<(Index, ttx_api::v1::SearchChildRequest)> {
    use std::io::Read;
    use ttx_frame::Message;
    /// The largest scope payload accepted.
    const LIMIT: usize = 8 << 20;
    let [db] = args else {
        anyhow::bail!("the history worker needs an index path");
    };
    let mut input = Vec::new();
    std::io::stdin()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut input)?;
    anyhow::ensure!(input.len() <= LIMIT, "the request is too large");
    let req = ttx_api::v1::SearchChildRequest::decode(input.as_slice())?;
    Ok((open_for_worker(Path::new(db))?, req))
}

/// End a worker of ttxd's that read the index: with the status that tells ttxd so where the
/// index is damaged, which only a rebuild mends (P132).
pub(crate) fn worked(done: anyhow::Result<()>) -> anyhow::Result<()> {
    if done.as_ref().is_err_and(crate::indexd::index_damaged) {
        std::process::exit(index_notice::EXIT_INDEX_DAMAGED)
    }
    done
}

/// Open the index for a worker of ttxd's, which exits with the status that tells ttxd so
/// when the index is still being carried over from an earlier release's format.
pub(crate) fn open_for_worker(db: &Path) -> anyhow::Result<Index> {
    match Index::open_read(db) {
        Err(ttx_index::Error::OlderSchema { .. }) => {
            std::process::exit(index_notice::EXIT_INDEX_OLDER)
        }
        opened => opened.context("open the index"),
    }
}

/// Take a deleted terminal out of the default index, if there is one, and
/// its text off the disk. False when there was nothing to forget.
pub fn forget(terminal: &str) -> anyhow::Result<bool> {
    Ok(forget_all(&[terminal])? > 0)
}

/// Forget each of `terminals` from the caller's index, opening it and scrubbing once: how
/// many it held.
pub fn forget_all(terminals: &[&str]) -> anyhow::Result<usize> {
    let db = default_db()?;
    let Ok(meta) = fs::metadata(&db) else {
        return Ok(0);
    };
    // Root with a user's environment (`sudo -E`) would leave the user's
    // index with files they cannot write.
    // SAFETY: getuid cannot fail.
    if unsafe { libc::getuid() } == 0 && std::os::unix::fs::MetadataExt::uid(&meta) != 0 {
        eprintln!("ttx: not touching {}: it is not root's", db.display());
        return Ok(0);
    }
    let mut idx = open(&db)?;
    let mut forgot = 0;
    for terminal in terminals {
        forgot += usize::from(idx.forget(terminal).context("forget")?);
    }
    idx.scrub_pending().context("scrub the index")?;
    Ok(forgot)
}

fn default_db() -> anyhow::Result<PathBuf> {
    let state =
        crate::shell::state_home().context("neither XDG_STATE_HOME nor HOME is set; pass --db")?;
    Ok(state.join("ttx/index.sqlite"))
}

pub(crate) fn open(db: &Path) -> anyhow::Result<Index> {
    if let Some(dir) = db.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    Index::open(db).with_context(|| format!("open index {}", db.display()))
}

/// Re-render one terminal if its segments changed since the last run.
// shortcut: a changed terminal is re-rendered from its first segment, since
// emulator state cannot be saved between runs; checkpoint the emulator (or
// index from the daemon as segments are written) if long-lived terminals
// make this slow.
fn ingest(
    idx: &mut Index,
    dir: &Path,
    host: &Host,
    owned: &ProxyPids,
    assertions: &Assertions,
) -> anyhow::Result<bool> {
    let terminal = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("terminal directory name")?
        .to_owned();
    // Deleted by its owner: nothing of it stays.
    if ttx_log::tombstone::is_tombstoned(dir) {
        return Ok(idx.forget(&terminal)?);
    }
    let facts = host.facts.get(&terminal).map_or(&[][..], Vec::as_slice);
    let released = host.released.contains(&terminal);
    let asserts = assertions
        .in_force
        .get(&terminal)
        .map_or(&[][..], Vec::as_slice);
    let made = assertions
        .made
        .get(&terminal)
        .cloned()
        .unwrap_or_else(|| "0".into());
    let entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    let expired = expired_raw(dir)?;
    let mut segments: Vec<PathBuf> = entries
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .filter(|p| segment_id(p).is_none_or(|id| expired.binary_search(&id).is_err()))
        .collect();
    segments.sort();
    // The rule version is part of the key: new rules re-derive everything.
    let mut source = std::iter::once(format!(
        "rules {}, facts {} to {}, assertions {}",
        ttx_model::RULE_VERSION,
        facts.len(),
        facts.last().map_or(0, |(t, _)| *t),
        made
    ))
    .chain(segments.iter().map(|p| {
        let len = ttx_log::logical_len(p).unwrap_or(0);
        format!(
            "{}:{len}",
            p.file_name().unwrap_or_default().to_string_lossy()
        )
    }))
    .chain(expired.iter().map(|id| format!("{id}.expired")))
    .collect::<Vec<_>>()
    .join(",");
    const RELEASED: &str = ", released";
    let previous = idx.ingested(&terminal)?;
    let same_input = previous
        .as_deref()
        .is_some_and(|old| old.strip_suffix(RELEASED).unwrap_or(old) == source);
    if released {
        source.push_str(RELEASED);
    }
    if previous.as_deref() == Some(&source) {
        return Ok(false);
    }

    // A release alone changes only command end times. Preserve an earlier
    // copy decision and never match the unchanged writer against a reused PID.
    if same_input
        && idx
            .command_presence_in(Some(std::slice::from_ref(&terminal)))?
            .is_empty()
    {
        return Ok(false);
    }

    // The daemon also observes the inner pty of every `ttx shell`; when that
    // proxy's own spool is indexed too, the spool is the recording (it has
    // input sources and survives a daemon outage) and this copy is left out.
    if !same_input
        && let Some(proxies) = host.boots.get(&terminal).and_then(|boot| owned.get(boot))
        && first_written_by(&segments, proxies, host.owner_start(&terminal))
    {
        idx.replace(&terminal, &source, &Derived::default())
            .with_context(|| format!("index terminal {terminal}"))?;
        return Ok(true);
    }
    let derived = render(&terminal, &segments, &expired, facts, asserts, released)
        .with_context(|| format!("render terminal {}", dir.display()))?;
    idx.replace(&terminal, &source, &derived)
        .with_context(|| format!("index terminal {terminal}"))?;
    Ok(true)
}

/// Replay a terminal's frames in order: output through the renderer (text
/// chunks) and the marker scanner (boundaries), carriage returns on input
/// as submissions with the line the screen showed, all derived into
/// commands (ttx-model).
fn render(
    terminal: &str,
    segments: &[PathBuf],
    expired: &[Id],
    facts: &[(u64, Fact)],
    asserts: &[Assert],
    released: bool,
) -> anyhow::Result<Derived> {
    let mut s = Session::new(terminal)?;
    s.feed(segments, expired, facts)?;
    let d = if released {
        s.finish_closed(facts, None)?
    } else {
        s.finish(facts)?
    };
    let mut all = asserted(terminal, d, asserts);
    if released {
        close_commands(&mut all, None);
    }
    Ok(all)
}

/// Read expiry markers after listing raw. Retention publishes the marker
/// before unlinking raw, so a removed segment cannot escape both scans.
pub(crate) fn expired_raw(dir: &Path) -> std::io::Result<Vec<Id>> {
    let mut expired = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "expired")
            && let Some(id) = segment_id(&path)
        {
            expired.push(id);
        }
    }
    expired.sort_unstable();
    Ok(expired)
}

/// Records with the assertions in force applied.
pub(crate) fn asserted(terminal: &str, mut d: Derived, asserts: &[Assert]) -> Derived {
    let Ok(id) = terminal.parse::<Id>() else {
        return d;
    };
    d.commands.sort_by_key(|c| c.start);
    let (submissions, commands) = Deriver::asserted(id, d.submissions, d.commands, asserts);
    d.submissions = submissions;
    d.commands = commands;
    d
}

/// Include commands recovered from the archive or added by assertions,
/// which were not present when the renderer finished.
pub(crate) fn close_commands(all: &mut Derived, closed_ns: Option<u64>) {
    let known = all.commands.iter().map(|c| c.end_ns.unwrap_or(c.start_ns));
    let at = closed_ns.or_else(|| known.max()).unwrap_or(0);
    for command in all.commands.iter_mut().filter(|c| c.end_ns.is_none()) {
        command.end_ns = Some(at.max(command.start_ns));
    }
}

/// Each terminal's process facts, by terminal id, in time order.
pub(crate) type HostFacts = HashMap<String, Vec<(u64, Fact)>>;

/// What the daemon's host segments say about its terminals.
#[derive(Default)]
pub(crate) struct Host {
    pub(crate) facts: HostFacts,
    /// Each terminal's boot id, from its terminal frame.
    pub(crate) boots: HashMap<String, String>,
    /// Terminals whose tty object was released: ended.
    pub(crate) released: std::collections::HashSet<String>,

    /// Who held each ended terminal.
    pub(crate) owners: HashMap<String, TerminalOwner>,

    /// When the host segments were last read, before the first of them.
    pub(crate) read_ns: u64,
}

impl Host {
    /// Whether the daemon followed this terminal to its end and names no `ttx` for it. One
    /// it did not follow, as over its own restart, has no record at all.
    pub(crate) fn names_no_owner(&self, terminal: &str) -> bool {
        self.owners
            .get(terminal)
            .is_some_and(|owner| owner.pid == 0)
    }

    /// The recordings this ended terminal can be a copy of, by the daemon's own record of who
    /// held it: the same process by boot, PID and start, all known, and its one owner's.
    pub(crate) fn recorded_as<'a>(&self, terminal: &str, owned: &'a ProxyPids) -> Vec<&'a Proxy> {
        let of_owner = |owner: &TerminalOwner| {
            let uid = owner.uid?.to_string();
            let proxies = owned.get(self.boots.get(terminal)?)?.get(&owner.pid)?;
            let its = proxies.iter().filter(|proxy| {
                let user = proxy.dir.parent().and_then(Path::file_name);
                proxy.start == owner.start && user.is_some_and(|user| *user == *uid)
            });
            Some(its.collect())
        };
        self.owners
            .get(terminal)
            .filter(|owner| owner.start != 0 && self.released.contains(terminal))
            .and_then(of_owner)
            .unwrap_or_default()
    }

    /// The start of the proxy the daemon recorded for this terminal, where it did.
    pub(crate) fn owner_start(&self, terminal: &str) -> Option<u64> {
        self.owners.get(terminal).map(|owner| owner.start)
    }
}

/// Who held a terminal that ended, as the daemon recorded at its release.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TerminalOwner {
    /// The `ttx` proxy it was the daemon's copy for: 0 where the daemon knew of none, or
    /// could not tell which.
    pub(crate) pid: u32,

    /// That proxy's start in clock ticks since boot, or 0 where that is not known.
    pub(crate) start: u64,

    /// The one user it was recorded as belonging to, where there is one and every record of
    /// it says the same.
    pub(crate) uid: Option<u32>,
}

/// The daemon's host segments in replay order.
fn host_segments(host: &Path) -> Vec<PathBuf> {
    if host.is_symlink() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(host) else {
        return Vec::new();
    };
    // One directory per boot (older stores kept segments flat).
    let mut segments: Vec<PathBuf> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        let Ok(kind) = e.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if let Ok(inner) = fs::read_dir(&p) {
                segments.extend(
                    inner
                        .flatten()
                        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
                        .map(|e| e.path())
                        .filter(|p| p.extension().is_some_and(|e| e == "seg")),
                );
            }
        } else if kind.is_file() && p.extension().is_some_and(|e| e == "seg") {
            segments.push(p);
        }
    }
    // Each boot's segments together, in id (time) order, and the boots in
    // the order of their first segment: a clock stepped back across a
    // reboot must not interleave two boots.
    segments.sort_by(|a, b| (a.parent(), a.file_name()).cmp(&(b.parent(), b.file_name())));
    let mut groups: Vec<Vec<PathBuf>> = Vec::new();
    for seg in segments {
        match groups.last_mut() {
            Some(g) if g[0].parent() == seg.parent() => g.push(seg),
            _ => groups.push(vec![seg]),
        }
    }
    groups.sort_by(|a, b| a[0].file_name().cmp(&b[0].file_name()));
    groups.into_iter().flatten().collect()
}

type HostSegmentState = (PathBuf, u64, u64, Option<(u64, u64, u64)>);

/// The host segments replayed so far, so that a later read takes in only
/// what the daemon has written since.
#[derive(Default)]
pub(crate) struct HostReader {
    pub(crate) host: Host,
    /// Counts invalidations, including those followed by an ordinary
    /// append or a second read in the same indexing pass.
    pub(crate) rebuilds: u64,
    /// The owned recordings' proxies, read once each.
    pub(crate) owned: OwnedProxies,
    /// Each segment replayed: path, next frame offset, logical length, and last seen file
    /// identity `(dev, ino, file_len)` so unchanged historical segments skip `logical_len()`.
    read: Vec<HostSegmentState>,
    bindings: bindings::Bindings,
    boot_dir: Option<PathBuf>,
    /// Where the ledgers of removals were read to: a deleted run or observed recording
    /// has no directory to visit, and is forgotten by its ledger line.
    pub(crate) removals: ttx_log::removals::Follower,
    /// Failed withdrawals may have no directory to bring them back on a sweep.
    pub(crate) retry_withdrawals: HashSet<PathBuf>,

    /// Where the ledgers of expired runs were read to (P94).
    pub(crate) expired: ttx_log::expired::Follower,

    /// The runs those ledgers name whose directories have not gone yet: they are not
    /// read again, and are dropped from the index once they have gone.
    pub(crate) expiring: HashSet<PathBuf>,

    /// The recordings a sweep could not read, which the next pass over (P97).
    pub(crate) aside: crate::indexd::Aside,
}

/// Recognize only the short host frames consisting of Time (field 1)
/// followed by Exec (5) or Exit (6) containing just Process (1).
/// The exact lengths exclude a controlling tty, another body or a
/// continuation byte. Everything else goes through the full decoder.
fn process_without_tty(payload: &[u8]) -> bool {
    let [0x0a, time_len, rest @ ..] = payload else {
        return false;
    };
    let Some([0x2a | 0x32, body_len, 0x0a, process_len, process @ ..]) =
        rest.get(usize::from(*time_len)..)
    else {
        return false;
    };
    payload.len() < 128
        && usize::from(*body_len) == process.len() + 2
        && usize::from(*process_len) == process.len()
}

impl HostReader {
    /// Replay the daemon's host segments: terminal frames bind a tty object to
    /// a terminal id (release frames unbind), and exec, ctty, exit, and handoff
    /// frames on a bound tty become that terminal's facts. Unreadable host
    /// segments give fewer facts, so weaker derivation, never an error.
    /// Also names the terminals this read said something new about.
    pub(crate) fn read(&mut self, host: &Path) -> (&Host, std::collections::HashSet<String>) {
        let touched = self.read_with_progress(host, |_| {});
        (&self.host, touched)
    }

    /// Let the indexer service new terminal output during a long replay.
    /// No partial process history escapes to a command derivation.
    pub(crate) fn read_with_progress(
        &mut self,
        host: &Path,
        mut progress: impl FnMut(&mut OwnedProxies),
    ) -> HashSet<String> {
        use std::os::unix::fs::MetadataExt;
        let read_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let segments = host_segments(host);
        let file_id = |seg: &Path| fs::metadata(seg).ok().map(|m| (m.dev(), m.ino(), m.len()));
        let size = |seg: &Path| ttx_log::logical_len(seg).unwrap_or(0);
        // The daemon only appends, and only to its newest segment. Anything
        // else (a segment gone, cut short, changed, or out of order) is replayed whole.
        let newest = self.read.len().saturating_sub(1);
        let appended = self.read.len() <= segments.len()
            && self.read.iter().zip(&segments).enumerate().all(
                |(at, ((seen, from, len, stamp), now))| {
                    if seen != now {
                        return false;
                    }
                    let (Some((dev, ino, old_size)), Some((new_dev, new_ino, new_size))) =
                        (*stamp, file_id(now))
                    else {
                        return false;
                    };
                    if (dev, ino) != (new_dev, new_ino) {
                        return false;
                    }
                    if old_size == new_size {
                        return true;
                    }
                    if at == newest {
                        size(now) >= *from
                    } else {
                        size(now) == *len
                    }
                },
            );
        let mut touched = HashSet::new();
        if !appended {
            // A vanished binding cannot announce itself in the replay.
            touched.extend(std::mem::take(&mut self.host.boots).into_keys());
            *self = Self {
                rebuilds: self.rebuilds.saturating_add(1),
                owned: std::mem::take(&mut self.owned),
                removals: std::mem::take(&mut self.removals),
                retry_withdrawals: std::mem::take(&mut self.retry_withdrawals),
                expired: std::mem::take(&mut self.expired),
                expiring: std::mem::take(&mut self.expiring),
                aside: std::mem::take(&mut self.aside),
                ..Self::default()
            };
        }
        // The newest segment read may have grown; those before it are done,
        // and reading them again would take their boot for a new one.
        let resume = self.read.len().saturating_sub(1);
        let known = self.read.len();
        self.read.extend(
            segments
                .into_iter()
                .skip(known)
                .map(|seg| (seg, 0, 0, None)),
        );
        let mut payload = Vec::new();
        let mut frames = 0;
        for (seg, from, len, stamp) in &mut self.read[resume..] {
            let cur_stamp = file_id(seg);

            // Another file since it was compared above: a sealing, or a rewrite (P113) in
            // which the offset means nothing. Without a stamp the next read starts over.
            if let (Some((dev, ino, _)), Some((new_dev, new_ino, _))) = (*stamp, cur_stamp)
                && (dev, ino) != (new_dev, new_ino)
            {
                *stamp = None;
                break;
            }
            if *stamp != cur_stamp || cur_stamp.is_none() {
                *len = size(seg);
                *stamp = cur_stamp;
            }
            // A tty object's address means nothing across a reboot.
            let dir = seg.parent().map(Path::to_path_buf);
            if dir != self.boot_dir {
                self.bindings.clear();
                self.boot_dir = dir;
            }
            let Ok(mut reader) = Reader::open_at(seg, *from) else {
                continue;
            };
            // A frame caught half written is read whole on a later pass.
            while let Some(Ok(())) = reader.next_into(&mut payload) {
                *from = reader.offset();

                // Keep the clock off the per-frame path.
                frames += 1;
                if frames == 16_384 {
                    progress(&mut self.owned);
                    frames = 0;
                }

                // Host replay uses process events only for terminal attribution.
                // A legacy binding at zero still sees events with a missing tty.
                if process_without_tty(&payload) && !self.bindings.has_legacy_zero() {
                    continue;
                }
                let Ok(frame) = ttx_frame::decode(&payload) else {
                    continue;
                };
                self.bindings.apply(frame, &mut self.host, &mut touched);
            }
        }
        for terminal in &touched {
            if let Some(facts) = self.host.facts.get_mut(terminal)
                && !facts.is_sorted_by_key(|(t, _)| *t)
            {
                facts.sort_by_key(|(t, _)| *t);
            }
        }
        self.host.read_ns = read_ns;
        touched
    }
}

/// Replay every host segment once.
pub(crate) fn host_facts(host: &Path) -> Host {
    let mut reader = HostReader::default();
    let _ = reader.read(host);
    reader.host
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_by_process_puts_each_command_under_the_one_it_was_given_to() {
        let row = |start_ns, terminal: &str, text: &str, pid, ppid| CommandRow {
            id: [0; 16],
            terminal: terminal.into(),
            start_ns,
            end_ns: None,
            text: Some(text.into()),
            exit: None,
            cwd: None,
            method: "osc133".into(),
            principal: None,
            pid,
            ppid,
            stdio: None,
            cid: None,
            container: None,
            output_bytes: None,
        };
        // 7 comes round again, and is another terminal's too.
        let mut rows = vec![
            row(1, "a", "ssh one", Some(7), None),
            row(2, "a", "bash", Some(8), Some(7)),
            row(3, "b", "elsewhere", None, Some(7)),
            row(4, "a", "deep", None, Some(8)),
            row(5, "a", "shallow", None, Some(7)),
            row(6, "a", "ssh two", Some(7), None),
            row(7, "a", "later", None, Some(7)),
        ];
        rows.reverse();
        let list = |by_process| {
            in_order(&rows, by_process)
                .into_iter()
                .map(|(depth, row)| (depth, row.text.as_deref().unwrap()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            list(true),
            [
                (0, "ssh one"),
                (1, "bash"),
                (2, "deep"),
                (1, "shallow"),
                (0, "elsewhere"),
                (0, "ssh two"),
                (1, "later"),
            ]
        );
        assert_eq!(list(false).len(), 7);
        assert!(list(false).iter().all(|(depth, _)| *depth == 0));
    }

    #[test]
    fn a_match_request_without_filters_is_refused() {
        // An older daemon's: its patterns sit in a reserved field, and none would take all.
        let old = ttx_api::v1::SearchChildRequest {
            matches: true,
            ..Default::default()
        };
        let error = match_filters(&old).err().expect("refused");
        assert!(error.to_string().contains("update ttxd"), "{error}");
        let new = ttx_api::v1::SearchChildRequest {
            filters: Some(ttx_api::v1::CommandFilters::default()),
            ..old
        };
        assert!(match_filters(&new).is_ok());
    }

    #[test]
    fn a_moment_is_unix_seconds_or_an_age_never_a_small_bare_number() {
        assert_eq!(instant("1700000000"), Ok(1_700_000_000));
        assert!(instant("86400").is_err(), "an age without its unit");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs();
        let day_ago = instant("86400s").expect("an age");
        assert!(day_ago <= now - 86400 && day_ago + 60 > now - 86400);
        assert!(instant("yesterday").is_err());
    }

    #[test]
    fn forget_retries_an_owed_scrub_for_an_already_deleted_recording() {
        const CHILD: &str = "TTX_TEST_FORGET_INDEX_CHILD";
        const TERMINAL: &str = "synthetic";
        if std::env::var_os(CHILD).is_none() {
            let state = tempfile::tempdir().expect("state directory");
            let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "--exact",
                    "ingest::tests::forget_retries_an_owed_scrub_for_an_already_deleted_recording",
                ])
                .env(CHILD, "1")
                .env("XDG_STATE_HOME", state.path())
                .output()
                .expect("run forget with isolated state");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }

        assert!(!forget(TERMINAL).expect("default index is absent"));
        let db = default_db().expect("default index path");
        let mut idx = open(&db).expect("default index");
        assert!(forget(TERMINAL).expect("first deletion"));
        assert!(!idx.scrub_pending().expect("first deletion was scrubbed"));
        assert!(
            idx.forget("owed")
                .expect("deletion before a previous scrub failed")
        );
        assert!(!forget("owed").expect("repeat deletion still scrubs"));
        assert!(!idx.scrub_pending().expect("previous deletion was scrubbed"));
    }
    use ttx_index::COMMAND_SCREEN;

    #[test]
    fn history_fields_include_the_truncation_marker_within_the_byte_limit() {
        let exact = "x".repeat(2048);
        assert_eq!(cut(exact.clone()), exact);
        assert_eq!(cut("x".repeat(2049)), format!("{}…", "x".repeat(2045)));

        let prefix = "x".repeat(2044);
        assert_eq!(cut(format!("{prefix}🦀z")), format!("{prefix}…"));
    }

    #[test]
    fn a_store_only_option_without_store_is_refused() {
        use crate::cli::{Cli, Command, Index};
        use clap::Parser;
        let db = ["--db", "/nonexistent/ttx-test/index.sqlite"];
        let id = Id::from_u128(42).to_string();
        for option in [&["--exit", "2"][..], &["--recording", "k"]] {
            let line = ["ttx", "search"]
                .iter()
                .chain(&db)
                .chain(option)
                .chain(&["word"]);
            // Refused by clap or by the handler, never run unfiltered.
            let Ok(cli) = Cli::try_parse_from(line) else {
                continue;
            };
            let Command::Search(args) = cli.command else {
                panic!("not `ttx search`");
            };
            let error = search(args).expect_err("a store-only option without --store");
            assert!(
                error.to_string().contains("need --store"),
                "{option:?}: {error}"
            );
        }
        for option in [
            &["--json"][..],
            &["--exit", "2"],
            &["--recording", "k"],
            &["--match", "make"],
            &["--id", &id],
        ] {
            let line = ["ttx", "index", "commands"].iter().chain(&db).chain(option);
            let Ok(cli) = Cli::try_parse_from(line) else {
                continue;
            };
            let Command::Index {
                command: Index::Commands(args),
            } = cli.command
            else {
                panic!("not `ttx index commands`");
            };
            let error = commands(args).expect_err("a store-only option without --store");
            assert!(
                error.to_string().contains("need --store"),
                "{option:?}: {error}"
            );
        }
    }

    #[test]
    fn newest_commands_continues_across_empty_pages_and_rejects_a_stuck_cursor() {
        use ttx_api::v1::{CommandPageBefore, StoreCommand};
        let request = ListStoreCommandsRequest {
            limit: 2,
            filters: Some(ttx_api::v1::CommandFilters {
                kinds: vec!["pipes".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        let page = |n| ListStoreCommandsReply {
            commands: if n == 2 {
                vec![]
            } else {
                vec![StoreCommand {
                    id: vec![n; 16],
                    ..Default::default()
                }]
            },
            next_page_before: Some(CommandPageBefore {
                start_ns: 4,
                id: vec![n; 16],
            }),
            page_applied: true,
            ..Default::default()
        };
        for filters in [None, request.filters.clone()] {
            let request = ListStoreCommandsRequest {
                filters,
                ..request.clone()
            };
            let mut n = 3;
            let rows = newest_commands(request.clone(), |req| {
                assert_eq!(req.limit, if n == 3 { 2 } else { 1 });
                assert_eq!(
                    req.page_before.map(|p| p.id),
                    (n != 3).then(|| vec![n + 1; 16])
                );
                let result = page(n);
                n -= 1;
                Ok(result)
            })
            .unwrap();
            assert_eq!(rows.commands[0].id, vec![3; 16]);
            assert_eq!(rows.commands[1].id, vec![1; 16]);
            assert!(newest_commands(request, |_| Ok(page(2))).is_err());
        }
    }

    #[test]
    fn store_command_selectors_keep_metadata_and_exclusive_lookup_modes() {
        use crate::cli::{Cli, Command, Index};
        use clap::Parser;
        let parse = |args: &[&str]| {
            let line = ["ttx", "index", "commands", "--store"].iter().chain(args);
            let Command::Index {
                command: Index::Commands(args),
            } = Cli::try_parse_from(line)?.command
            else {
                anyhow::bail!("not `ttx index commands`");
            };
            command_selectors(args)
        };
        let (request, json) = parse(&[
            "--recording",
            "owned/1000/example",
            "--match",
            " make ",
            "--json",
            "--exit",
            "-9",
            "--directory",
            "/srv/app",
            "--principal",
            "builder",
            "--since",
            "2000000000",
            "--before",
            "3000000000",
            "--min-duration-ms",
            "5",
        ])
        .unwrap();
        assert!(json);
        assert_eq!(request.recording.as_deref(), Some("owned/1000/example"));
        assert_eq!(request.query, " make ");
        assert_eq!(request.command_id, None);
        assert_eq!(request.limit, 50);
        let filters = request.filters.unwrap();
        let indexed = index_filters(Some(&filters)).unwrap();
        assert_eq!(indexed.exit, Some(-9));
        assert_eq!(indexed.directory, Some("/srv/app"));
        assert_eq!(indexed.principal, Some("builder"));
        assert_eq!(indexed.since, Some(2_000_000_000_000_000_000));
        assert_eq!(indexed.before, Some(3_000_000_000_000_000_000));
        assert_eq!(indexed.min_duration, Some(5_000_000));

        let id = Id::from_u128(42);
        let (request, json) = parse(&["--id", &id.to_string()]).unwrap();
        assert!(!json);
        assert_eq!(
            request.command_id.as_deref(),
            Some(id.to_bytes().as_slice())
        );
        assert_eq!(request.filters, None);
        assert_eq!(request.limit, 1);

        for invalid in [
            vec!["--match", " "],
            vec!["--match", "make", "--match", "check"],
            vec!["--recording", "--json"],
            vec!["--recording", "one", "--recording", "two"],
            vec!["--json", "--json"],
            vec!["--unknown", "value"],
            vec!["--directory", ""],
            vec!["--since", "3000000000", "--before", "3000000000"],
            vec!["--since", "-1"],
            vec!["--since", "18446744073709551615"],
        ] {
            assert!(parse(&invalid).is_err(), "accepted {invalid:?}");
        }
        let id = id.to_string();
        assert!(parse(&["--id", &id, "--match", "ls"]).is_err());
        assert!(parse(&["--match", "ls", "--id", &id]).is_err());
        assert!(parse(&["--id", &id, "--id", &id]).is_err());

        for (flag, value) in [
            ("--exit", "1"),
            ("--directory", "/srv/app"),
            ("--principal", "builder"),
            ("--since", "2000000000"),
            ("--before", "3000000000"),
            ("--min-duration-ms", "5"),
        ] {
            assert!(
                parse(&[flag, value, flag, value]).is_err(),
                "a duplicate {flag} was accepted"
            );
        }
    }

    #[test]
    fn store_search_replay_keeps_ranges_and_expiry() {
        let first = Id::from_u128(1);
        let last = Id::from_u128(2);
        let range = format!("{first}..{last}");
        let hit = StoreHit {
            recording: first.to_string(),
            offset: Some(42),
            replay_via_store: true,
            segment_range: Some(range.clone()),
            last_unix_ns: 1_000_000_000_123_456_789,
            ..StoreHit::default()
        };
        let available = SearchResult::from(hit.clone()).json();
        assert_eq!(
            available["metadata"]["last_output"],
            "2001-09-09T01:46:40.123456789Z"
        );
        let replay = &available["replay"];
        assert_eq!(replay["segment"], range);
        assert_eq!(replay["offset"], 42);
        assert_eq!(
            replay["command"],
            format!(
                "ttx store export --store '{first}' --segment {range} --from 42 > recording.cast"
            )
        );
        assert_eq!(
            SearchResult::from(hit.clone()).replay_hint(),
            Some(format!("ttx replay '{first}' --segment {range} --from 42").as_str())
        );

        let expired = SearchResult::from(StoreHit {
            raw_expired: true,
            ..hit
        })
        .json();
        assert_eq!(expired["replay"]["status"], "expired");
        assert!(expired["replay"]["offset"].is_null());
        crate::contract::assert_documented(&crate::json::object(
            "ttx.search/1",
            json!({ "items": [available.clone(), expired.clone()] }),
        ));
        assert!(expired["metadata"]["directory"].is_null());
        assert!(expired["metadata"]["attribution"].is_null());
    }

    #[test]
    fn store_search_replay_selects_a_valid_segment_and_can_use_a_local_path() {
        let segment = Id::from_u128(42);
        let hit = StoreHit {
            recording: "user's terminal".into(),
            segment: segment.to_bytes().to_vec(),
            segment_range: Some("invalid".into()),
            offset: Some(7),
            replay_via_store: true,
            replay_path: "/tmp/user's directory/recording.seg".into(),
            replay_requires_root: true,
            cwd: "/srv/project".into(),
            attribution: "osc133".into(),
            ..StoreHit::default()
        };
        let remote = SearchResult::from(hit.clone());
        assert_eq!(
            remote.replay_hint(),
            Some(format!("ttx replay 'user'\\''s terminal' --segment {segment} --from 7").as_str())
        );
        assert_eq!(remote.json()["replay"]["segment"], segment.to_string());
        assert_eq!(remote.directory.as_deref(), Some("/srv/project"));
        assert_eq!(remote.attribution.as_deref(), Some("osc133"));

        let local = SearchResult::from(StoreHit {
            segment: vec![1],
            ..hit.clone()
        });
        assert_eq!(
            local.replay_hint(),
            Some("sudo ttx debug cat --from 7 '/tmp/user'\\''s directory/recording.seg'")
        );
        assert!(local.json()["replay"]["segment"].is_null());
        assert!(
            SearchResult::from(StoreHit {
                replay_requires_root: false,
                replay_via_store: false,
                ..hit.clone()
            })
            .replay_hint()
            .unwrap()
            .starts_with("ttx debug cat")
        );
        assert!(
            SearchResult::from(StoreHit {
                kind: ttx_index::PIPED.into(),
                raw_expired: true,
                ..hit.clone()
            })
            .replay_hint()
            .is_none()
        );
        assert!(
            SearchResult::from(StoreHit {
                offset: None,
                ..hit
            })
            .replay_hint()
            .is_none()
        );
    }

    #[test]
    fn owned_proxy_identity_comes_from_the_first_segment() {
        let root = tempfile::tempdir().expect("recordings");
        let recording = root.path().join("owned");
        fs::create_dir(&recording).unwrap();
        fs::write(recording.join("000-before-segments.txt"), b"unrelated").unwrap();

        let expected = (String::from("boot-a"), 123);
        for (number, boot, proxy) in [(2, "boot-b", 456), (1, &expected.0, expected.1)] {
            let id = Id::from_u128(number);
            let mut segment =
                ttx_log::Writer::create(&recording.join(format!("{id}.seg")), id).unwrap();
            let terminal = v1::Terminal {
                boot_id: boot.to_owned(),
                proxy_pid: proxy,
                proxy_start: 7,
                ..Default::default()
            };
            segment
                .append(&ttx_frame::encode(&v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: 5,
                        unix_ns: 9,
                    }),
                    body: Some(Body::Terminal(terminal)),
                }))
                .unwrap();
            segment.sync().unwrap();
        }
        let linked = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&recording, linked.path().join("alias")).unwrap();
        assert!(owned_proxies(&[linked.path().display().to_string()]).is_empty());
        assert!(host_segments(linked.path()).is_empty());
        assert!(host_segments(&linked.path().join("alias")).is_empty());
        let dirs = [root.path().display().to_string()];
        let proxy = Proxy::new(7, 5, recording.clone());
        let expected = ProxyPids::from([(expected.0, HashMap::from([(expected.1, vec![proxy])]))]);
        assert_eq!(owned_proxies(&dirs), expected);
        // Read once and remembered: its segments are not opened again, and a recording
        // that is gone is forgotten.
        let mut remembered = OwnedProxies::default();
        // One with no frame yet is tried again at the next read.
        let late = root.path().join("late");
        fs::create_dir(&late).unwrap();
        assert_eq!(remembered.read(&dirs), expected);
        let id = Id::from_u128(7);
        let mut segment = ttx_log::Writer::create(&late.join(format!("{id}.seg")), id).unwrap();
        segment
            .append(&ttx_frame::encode(&v1::Frame {
                body: Some(Body::Terminal(v1::Terminal {
                    boot_id: "boot-c".into(),
                    proxy_pid: 789,
                    ..Default::default()
                })),
                ..Default::default()
            }))
            .unwrap();
        segment.sync().unwrap();
        assert!(remembered.read(&dirs)["boot-c"].contains_key(&789));
        fs::remove_dir_all(&late).unwrap();
        assert_eq!(remembered.read(&dirs), expected);
        fs::remove_file(recording.join(format!("{}.seg", Id::from_u128(1)))).unwrap();
        assert_eq!(remembered.read(&dirs), expected);
        fs::remove_dir_all(&recording).unwrap();
        assert!(remembered.read(&dirs).is_empty());
    }

    #[test]
    fn assertions_use_the_terminal_id_from_a_managed_recording_key() {
        let id = Id::from_u128(1);
        assert_eq!(assertion_terminal(&id.to_string()), Some(id));
        assert_eq!(assertion_terminal(&format!("owned/2001/{id}")), Some(id));
        assert!(assertion_terminal(&format!("owned/02001/{id}")).is_none());
        assert!(assertion_terminal(&format!("owned/2001/extra/{id}")).is_none());
    }

    #[test]
    fn assertion_logs_keep_legacy_and_duplicate_managed_terminal_ids_separate() {
        let log = tempfile::tempdir().expect("assertion log");
        let id = Id::from_u128(1);
        let (a, b) = (format!("owned/2001/{id}"), format!("owned/2002/{id}"));
        let legacy = v1::Assertion {
            kind: v1::assertion::Kind::Reject.into(),
            terminal: id.to_bytes().to_vec(),
            segment: Id::from_u128(2).to_bytes().to_vec(),
            offset: 42,
            ..Default::default()
        };
        append_assertion(log.path(), legacy.clone(), "reject", id).expect("bare assertion");
        for key in [&a, &b] {
            append_assertion(
                log.path(),
                v1::Assertion {
                    terminal: Vec::new(),
                    recording: Some(key.clone()),
                    ..legacy.clone()
                },
                "reject",
                id,
            )
            .expect("managed assertion");
        }
        let original = read_assertions(log.path());
        assert_eq!(original.in_force.len(), 3);
        assert!(original.made[&a].starts_with("1 to "));
        let recorded = assertion_frames(log.path());
        let first = recorded
            .iter()
            .find(|a_record| a_record.recording.as_ref() == Some(&a))
            .expect("first managed assertion");
        let retraction = v1::Assertion {
            kind: v1::assertion::Kind::Retract.into(),
            supersedes: first.id.clone(),
            recording: None,
            ..first.clone()
        };
        append_assertion(log.path(), retraction, "retract", id).expect("withdraw one correction");
        let restored = read_assertions(log.path());
        assert!(!restored.in_force.contains_key(&a));
        assert!(restored.made[&a].starts_with("2 to "));
        assert_eq!(restored.in_force.get(&b), original.in_force.get(&b));
        assert_eq!(
            restored.in_force.get(&id.to_string()),
            original.in_force.get(&id.to_string())
        );
    }

    #[test]
    fn an_assertion_made_under_an_old_spelling_applies_to_the_uuid_key() {
        let log = tempfile::tempdir().expect("assertion log");
        let id = Id::from_legacy("01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("legacy id");
        let made = v1::Assertion {
            kind: v1::assertion::Kind::Reject.into(),
            segment: Id::from_u128(2).to_bytes().to_vec(),
            recording: Some(format!("owned/1000/{}", id.to_legacy())),
            ..Default::default()
        };
        append_assertion(log.path(), made, "reject", id).expect("assertion");
        let read = read_assertions(log.path());
        assert!(read.in_force.contains_key(&format!("owned/1000/{id}")));
        assert_eq!(
            ttx_log::migrate::uuid_key(&id.to_legacy()),
            Some(id.to_string())
        );
        assert_eq!(ttx_log::migrate::uuid_key(&id.to_string()), None);
    }

    #[test]
    fn assertion_segments_are_read_in_id_order_across_spellings() {
        let log = tempfile::tempdir().expect("assertion log");
        let made = |n: u128| v1::Assertion {
            kind: v1::assertion::Kind::Reject.into(),
            recording: Some(format!("owned/1000/{}", Id::from_u128(n))),
            ..Default::default()
        };
        // The older one keeps its old name, which sorts after the newer one's UUID text.
        let older = Id::from_parts(1_700_000_000_000, 1);
        let newer = Id::from_parts(1_700_000_000_001, 1);
        assert!(newer.to_string() < older.to_legacy());
        for (n, name) in [(1, older.to_legacy()), (2, newer.to_string())] {
            let one = tempfile::tempdir().expect("one");
            append_assertion(one.path(), made(n), "reject", Id::from_u128(n)).expect("append");
            let seg = fs::read_dir(one.path())
                .expect("list")
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|e| e == "seg"))
                .expect("a segment");
            fs::rename(seg, log.path().join(format!("{name}.seg"))).expect("move");
        }
        let order: Vec<_> = assertion_frames(log.path())
            .into_iter()
            .map(|a| a.recording.expect("key"))
            .collect();
        assert_eq!(
            order,
            [1, 2].map(|n| format!("owned/1000/{}", Id::from_u128(n)))
        );
    }

    #[test]
    fn legacy_retractions_require_one_unambiguous_assertion_target() {
        let terminal = Id::from_u128(1);
        let assertion_id = Id::from_u128(2).to_bytes().to_vec();
        let recording = format!("owned/1000/{terminal}");
        let original = v1::Assertion {
            id: assertion_id.clone(),
            recording: Some(recording.clone()),
            kind: v1::assertion::Kind::Reject.into(),
            ..Default::default()
        };
        let retraction = v1::Assertion {
            supersedes: assertion_id,
            kind: v1::assertion::Kind::Retract.into(),
            ..Default::default()
        };
        assert_eq!(
            assertion_scope(&retraction, std::slice::from_ref(&original)),
            Some(recording)
        );
        let duplicate = v1::Assertion {
            recording: Some(format!("owned/1001/{terminal}")),
            ..original.clone()
        };
        let modern = v1::Assertion {
            recording: duplicate.recording.clone(),
            ..retraction.clone()
        };
        assert_eq!(
            assertion_scope(&modern, std::slice::from_ref(&original)),
            duplicate.recording
        );
        assert_eq!(
            assertion_scope(&retraction, &[original.clone(), duplicate]),
            None
        );
        let mut short = retraction.clone();
        short.supersedes.pop();
        assert_eq!(
            assertion_scope(&short, std::slice::from_ref(&original)),
            None
        );
        let bare = v1::Assertion {
            terminal: terminal.to_bytes().to_vec(),
            ..retraction.clone()
        };
        assert_eq!(
            assertion_scope(&bare, std::slice::from_ref(&original)),
            Some(terminal.to_string())
        );
        let mut correction = retraction;
        correction.kind = v1::assertion::Kind::Reject.into();
        assert_eq!(assertion_scope(&correction, &[original]), None);
    }

    #[test]
    fn assertions_with_a_managed_key_reject_an_extra_terminal_id() {
        let id = Id::from_u128(1);
        let valid = v1::Assertion {
            recording: Some(format!("owned/1000/{id}")),
            ..Default::default()
        };
        assert_eq!(assertion_key(&valid), valid.recording);
        assert_eq!(
            assertion_key(&v1::Assertion {
                terminal: id.to_bytes().to_vec(),
                ..valid
            }),
            None
        );
        for invalid in [id.to_string(), format!("owned/01000/{id}")] {
            assert_eq!(
                assertion_key(&v1::Assertion {
                    recording: Some(invalid),
                    ..Default::default()
                }),
                None
            );
        }
    }

    #[test]
    fn assertion_seek_keys_use_the_frames_unix_milliseconds() {
        let log = tempfile::tempdir().expect("assertion log");
        let id = Id::from_u128(1);
        let assertion = v1::Assertion {
            kind: v1::assertion::Kind::Reject.into(),
            terminal: id.to_bytes().to_vec(),
            ..Default::default()
        };
        append_assertion(log.path(), assertion, "reject", id).unwrap();
        let segment = fs::read_dir(log.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "seg"))
            .unwrap();
        let payload = Reader::open(&segment).unwrap().next().unwrap().unwrap();
        let time = ttx_frame::decode(&payload).unwrap().time.unwrap();
        // TTXIDX v1 starts with an eight-byte header and writes the key first.
        let index = fs::read(segment.with_extension("idx")).unwrap();
        assert_eq!(&index[..8], b"TTXIDX\x01\x00");
        let key = u64::from_le_bytes(index[8..16].try_into().unwrap());
        assert_eq!(key, time.unix_ns / 1_000_000);
    }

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

    /// Lines enough to scroll several screens, each distinct.
    fn lines(from: u32, n: u32) -> Vec<u8> {
        (from..from + n)
            .map(|i| format!("line-{i}\r\n"))
            .collect::<String>()
            .into_bytes()
    }

    #[test]
    fn command_bounds_use_bytes_even_when_markers_share_frames_or_span_rotation() {
        let dir = tempfile::tempdir().expect("recording");
        let terminal = Id::from_u128(1).to_string();
        let lead = Id::from_u128(1);
        let first = Id::from_u128(2);
        let next = Id::from_u128(3);
        let lead_path = dir.path().join(format!("{lead}.seg"));
        let path = dir.path().join(format!("{first}.seg"));
        let next_path = dir.path().join(format!("{next}.seg"));
        let c = b"\x1b]133;C\x07";
        let d = b"\x1b]133;D;0\x07";
        let first_data = [&c[1..], b"one", d, b"prompt ", c, b"two\x1b]133;D"].concat();
        let mut writer = ttx_log::Writer::create(&lead_path, lead).expect("leading segment");
        writer
            .append(&output(0, b"before \x1b"))
            .expect("opening escape");
        writer.sync().expect("leading sync");
        let mut writer = ttx_log::Writer::create(&path, first).expect("segment");
        let offset = writer.position();
        writer
            .append(&output(1, &first_data))
            .expect("first output");
        writer.sync().expect("first sync");
        let mut writer = ttx_log::Writer::create(&next_path, next).expect("next segment");
        writer
            .append(&output(
                2,
                b";0\x07later prompt\x1b]133;C\x07bare\x1b]133;D\x07",
            ))
            .expect("finish mark");
        writer.sync().expect("next sync");

        let mut session = Session::new(&terminal).expect("session");
        session
            .feed(&[lead_path, path, next_path], &[], &[])
            .expect("derive bounds");
        let derived = session.finish(&[]).expect("finish");
        assert_eq!(derived.commands.len(), 3);
        assert!(
            derived.commands[2].output.is_none(),
            "a bare D is not a completion witness"
        );
        let mut index = Index::open(&dir.path().join("index.sqlite")).expect("index");
        index
            .replace(&terminal, "test", &derived)
            .expect("store bounds");
        for ((command, expected), witnesses) in derived
            .commands
            .iter()
            .zip([b"one", b"two"])
            .zip([(lead, first), (first, next)])
        {
            let range = index
                .command_output_bounds(&terminal, command.id)
                .expect("query")
                .expect("output bounds");
            assert_eq!(
                command.start.byte + 1,
                range.from.byte,
                "same command anchor"
            );
            assert_eq!((range.from.segment, range.from.offset), (first, offset));
            assert_eq!((range.to.segment, range.to.offset), (first, offset));
            assert_eq!((range.first_witness, range.last_witness), witnesses);
            assert_eq!(
                &first_data[range.from.byte as usize..range.to.byte as usize],
                expected
            );
            assert!(
                index
                    .command_output_bounds("another recording", command.id)
                    .expect("wrong recording")
                    .is_none()
            );
        }
        index.forget(&terminal).expect("forget");
        assert!(
            index
                .command_output_bounds(&terminal, derived.commands[0].id)
                .expect("deleted command")
                .is_none()
        );
    }

    #[test]
    fn a_short_build_names_its_command_without_claiming_earlier_screen_text() {
        let dir = tempfile::tempdir().expect("recording");
        let terminal = Id::from_u128(1).to_string();
        let segment = dir.path().join("capture.seg");
        let mut log = ttx_log::Writer::create(&segment, Id::from_u128(2)).expect("segment");
        for (time, bytes) in [
            (1, b"earliererror\r\n".as_slice()),
            (
                2,
                b"make broken\r\n\x1b]7;file://host/src\x07\x1b]133;C;cmdline_url=make%20broken\x07",
            ),
            (3, b"buildfailure\r\n"),
            (4, b"\x1b]133;D;2\x07\x1b]133;A\x07prompt> "),
        ] {
            log.append(&output(time, bytes)).expect("output");
        }
        log.sync().expect("sync");
        let mut session = Session::new(&terminal).expect("session");
        session.feed(&[segment], &[], &[]).expect("replay");
        let derived = session.finish(&[]).expect("finish");

        let mut index = Index::open(&dir.path().join("index.sqlite")).expect("index");
        index.replace(&terminal, "test", &derived).expect("derive");
        let build = index.search("buildfailure", 10).expect("find build error");
        assert!(build.iter().any(|hit| {
            hit.command.as_deref() == Some("make broken")
                && hit.cwd.as_deref() == Some("/src")
                && hit.attribution.as_deref() == Some("osc133")
        }));
        let earlier = index.search("earliererror", 10).expect("find earlier text");
        assert!(!earlier.is_empty() && earlier.iter().all(|hit| hit.command.is_none()));
    }

    #[test]
    fn a_command_screen_spans_rotation_but_cannot_cross_an_expired_segment() {
        let dir = tempfile::tempdir().expect("recording");
        let before = dir.path().join("before.seg");
        let middle = dir.path().join("middle.seg");
        let after = dir.path().join("later.seg");
        for (path, sid, frames) in [
            (
                &before,
                2,
                vec![output(10, b"\x1b]133;C;cmdline_url=make%20broken\x07")],
            ),
            (&middle, 3, vec![output(11, b"buildfailure\r\n")]),
            (
                &after,
                4,
                vec![output(12, b"surviving\r\n\x1b]133;D;2\x07")],
            ),
        ] {
            let mut log = ttx_log::Writer::create(path, Id::from_u128(sid)).expect("segment");
            for bytes in frames {
                log.append(&bytes).expect("output");
            }
            log.sync().expect("sync");
        }
        let terminal = Id::from_u128(1).to_string();
        let d = render(
            &terminal,
            &[before.clone(), middle, after.clone()],
            &[],
            &[],
            &[],
            false,
        )
        .expect("complete recording");
        assert!(d.commands[0].output.is_some());
        let (seen, text) = d
            .chunks
            .iter()
            .find(|(seen, _)| seen.kind == COMMAND_SCREEN)
            .expect("cross-segment command screen");
        assert!(text.contains("buildfailure"));
        assert_eq!(
            seen.replay_range(),
            Some((Id::from_u128(2).to_bytes(), Id::from_u128(4).to_bytes()))
        );
        let partial = render(
            &terminal,
            &[before, after],
            &[Id::from_u128(3)],
            &[],
            &[],
            false,
        )
        .expect("recording with expiry");
        assert!(
            partial
                .commands
                .iter()
                .all(|command| command.output.is_none())
        );
        assert!(
            partial
                .chunks
                .iter()
                .any(|(_, text)| text.contains("surviving"))
        );
        assert!(
            partial
                .chunks
                .iter()
                .all(|(seen, _)| seen.kind != COMMAND_SCREEN)
        );
    }

    #[test]
    fn pinned_process_facts_after_a_crash_belong_to_the_new_recording() {
        let host = tempfile::tempdir().expect("host directory");
        let mut writer = ttx_log::Writer::create(&host.path().join("host.seg"), Id::now())
            .expect("host segment");
        let mut append = |time, body| {
            writer
                .append(&ttx_frame::encode(&v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: time,
                        unix_ns: time,
                    }),
                    body: Some(body),
                }))
                .expect("host frame");
        };
        let tty = v1::TtyRef {
            tty_ptr: 17,
            index: 3,
        };
        let terminal = |id: Id| {
            Body::Terminal(v1::Terminal {
                id: id.to_bytes().to_vec(),
                tty: Some(tty),
                ..Default::default()
            })
        };
        let old = Id::from_u128(1);
        let new = Id::from_u128(2);
        append(1, terminal(old));
        append(
            10,
            Body::Gap(v1::Gap {
                reason: "unclean daemon stop (loss count unknown)".into(),
                ..Default::default()
            }),
        );
        append(
            5,
            Body::Exec(v1::Exec {
                ctty: Some(tty),
                process: Some(v1::Process::default()),
                ..Default::default()
            }),
        );
        append(6, terminal(new));
        writer.sync().expect("sync");

        let host = host_facts(host.path());
        assert!(host.released.contains(&old.to_string()));
        assert!(matches!(
            host.facts[&old.to_string()].as_slice(),
            [(10, Fact::Gap)]
        ));
        assert!(matches!(
            host.facts[&new.to_string()].as_slice(),
            [(5, Fact::Exec { .. })]
        ));
    }

    #[test]
    fn host_replay_skips_only_standalone_process_events_without_a_tty() {
        let encode = |body| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: 1,
                    unix_ns: 2,
                }),
                body: Some(body),
            })
        };
        let process = Some(v1::Process {
            tgid: 3,
            comm: "test".into(),
            ..Default::default()
        });
        let exec = |ctty| {
            encode(Body::Exec(v1::Exec {
                process: process.clone(),
                ctty,
                ..Default::default()
            }))
        };
        let exit = |ctty| {
            encode(Body::Exit(v1::Exit {
                process: process.clone(),
                ctty,
                ..Default::default()
            }))
        };
        let tty = Some(v1::TtyRef {
            tty_ptr: 42,
            index: 1,
        });
        for payload in [exec(tty), exit(tty)] {
            assert!(!process_without_tty(&payload));
        }
        let gap = encode(Body::Gap(v1::Gap::default()));
        for mut payload in [exec(None), exit(None)] {
            assert!(process_without_tty(&payload));
            for end in 0..payload.len() {
                assert!(!process_without_tty(&payload[..end]));
            }
            payload.extend_from_slice(&gap);
            assert!(!process_without_tty(&payload));
            assert!(matches!(
                ttx_frame::decode(&payload).unwrap().body,
                Some(Body::Gap(_))
            ));
        }
    }

    #[test]
    fn host_segments_read_as_they_grow_say_what_one_whole_read_says() {
        let host = tempfile::tempdir().expect("tempdir");
        let boot = host.path().join("boot");
        fs::create_dir_all(&boot).expect("boot directory");
        let frame = |time, body| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: time,
                    unix_ns: time,
                }),
                body: Some(body),
            })
        };
        let tty = |tty_ptr| v1::TtyRef { tty_ptr, index: 3 };
        let terminal = |id: Id, at| {
            Body::Terminal(v1::Terminal {
                id: id.to_bytes().to_vec(),
                tty: Some(tty(at)),
                ..Default::default()
            })
        };
        let exec = |at| {
            Body::Exec(v1::Exec {
                ctty: Some(tty(at)),
                process: Some(v1::Process::default()),
                ..Default::default()
            })
        };
        let (one, two) = (Id::from_u128(1), Id::from_u128(2));
        let said = |host: &Host| {
            let mut facts: Vec<_> = host.facts.iter().collect();
            facts.sort_by_key(|(id, _)| (*id).clone());
            let mut boots: Vec<_> = host.boots.iter().collect();
            boots.sort();
            let mut released: Vec<_> = host.released.iter().collect();
            released.sort();
            format!("{facts:?} {boots:?} {released:?}")
        };

        // An earlier boot used the same tty address for another terminal.
        let before = host.path().join("before");
        fs::create_dir_all(&before).expect("boot directory");
        let zero = Id::from_u128(3);
        let mut earlier =
            ttx_log::Writer::create(&before.join(format!("{}.seg", Id::from_u128(5))), Id::now())
                .expect("host segment");
        earlier
            .append(&frame(1, terminal(zero, 17)))
            .expect("frame");
        earlier.append(&frame(2, exec(17))).expect("frame");
        earlier.sync().expect("sync");

        let first = boot.join(format!("{}.seg", Id::from_u128(10)));
        let mut writer = ttx_log::Writer::create(&first, Id::now()).expect("host segment");
        writer.append(&frame(0, exec(17))).expect("new boot fact");
        writer.append(&frame(1, terminal(one, 17))).expect("frame");
        writer.append(&frame(9, exec(17))).expect("frame");
        // Waits for the terminal frame that binds its tty.
        writer.append(&frame(3, exec(18))).expect("frame");
        writer.sync().expect("sync");
        let mut reader = HostReader::default();
        assert_eq!(
            said(reader.read(host.path()).0),
            said(&host_facts(host.path()))
        );
        assert_eq!(reader.host.facts[&one.to_string()].len(), 2);
        assert_eq!(reader.host.facts[&zero.to_string()].len(), 1);

        // An earlier fact arrives late, the orphan is bound, and a frame is caught half written.
        writer.append(&frame(4, exec(17))).expect("frame");
        writer.append(&frame(5, terminal(two, 18))).expect("frame");
        writer.sync().expect("sync");
        let whole = fs::metadata(&first).expect("segment").len();
        writer.append(&frame(6, exec(18))).expect("frame");
        writer.sync().expect("sync");
        let grown = fs::read(&first).expect("segment");
        fs::write(&first, &grown[..grown.len() - 2]).expect("tear");
        let _ = reader.read(host.path());
        assert_eq!(reader.read[1].1, whole);
        assert_eq!(reader.host.facts[&two.to_string()].len(), 1);

        // The frame is completed and the daemon starts its next segment.
        fs::write(&first, &grown).expect("complete");
        let second = boot.join(format!("{}.seg", Id::from_u128(11)));
        let mut next = ttx_log::Writer::create(&second, Id::now()).expect("host segment");
        next.append(&frame(7, Body::Release(v1::Release { tty: Some(tty(17)) })))
            .expect("frame");
        next.sync().expect("sync");
        assert_eq!(
            said(reader.read(host.path()).0),
            said(&host_facts(host.path()))
        );
        assert_eq!(reader.host.facts[&one.to_string()].len(), 3);
        assert_eq!(reader.host.facts[&zero.to_string()].len(), 1);
        assert!(reader.host.released.contains(&one.to_string()));

        // A read names the terminals it said something new about, and no others.
        next.append(&frame(8, exec(18))).expect("frame");
        next.sync().expect("sync");
        let (_, spoken) = reader.read(host.path());
        assert_eq!(spoken, HashSet::from([two.to_string()]));
        assert_eq!(reader.rebuilds, 0);

        // Losing the newest segment also loses its release witness.
        fs::remove_file(&second).expect("remove newest segment");
        let _ = reader.read(host.path());
        assert_eq!(reader.rebuilds, 1);
        assert!(!reader.host.released.contains(&one.to_string()));
        assert_eq!(reader.host.facts[&two.to_string()].len(), 2);

        // A segment with a new name must be replayed even when it is longer.
        let replacement = boot.join(format!("{}.seg", Id::from_u128(12)));
        fs::rename(&first, &replacement).expect("move segment");
        writer.append(&frame(10, exec(17))).expect("new frame");
        writer.sync().expect("sync moved segment");
        let _ = reader.read(host.path());
        assert_eq!(reader.rebuilds, 2);
        assert_eq!(reader.host.facts[&one.to_string()].len(), 4);

        // An equal-size replacement at the same path must also be replayed.
        let swapped = boot.join("replacement");
        let mut fresh = ttx_log::Writer::create(&swapped, Id::now()).unwrap();
        fresh.append(&frame(1, terminal(two, 17))).unwrap();
        fresh.append(&frame(2, exec(17))).unwrap();
        fresh.sync().unwrap();
        let old = before.join(format!("{}.seg", Id::from_u128(5)));
        assert_eq!(
            fs::metadata(&old).unwrap().len(),
            fs::metadata(&swapped).unwrap().len()
        );
        fs::rename(swapped, old).unwrap();
        assert_eq!(
            said(reader.read(host.path()).0),
            said(&host_facts(host.path()))
        );
        assert!(!reader.host.facts.contains_key(&zero.to_string()));
        assert_eq!(reader.rebuilds, 3);
        let _ = reader.read(host.path());
        assert_eq!(reader.rebuilds, 3);

        fs::remove_file(&replacement).expect("remove remaining segment");
        assert_eq!(
            said(reader.read(host.path()).0),
            said(&host_facts(host.path()))
        );
        assert!(!reader.host.facts.contains_key(&one.to_string()));
    }

    #[test]
    fn late_release_or_process_gap_cannot_end_a_newer_terminal_binding() {
        // The byte and metadata rings need not reach disk in kernel timestamp order.
        // Keep wall time deliberately misleading to catch comparisons across clocks.
        let tty = |tty_ptr| Some(v1::TtyRef { tty_ptr, index: 3 });
        let terminal = |id: Id, ptr| {
            Body::Terminal(v1::Terminal {
                id: id.to_bytes().to_vec(),
                tty: tty(ptr),
                ..Default::default()
            })
        };
        let release = || Body::Release(v1::Release { tty: tty(17) });
        let gap = |reason: &str| {
            Body::Gap(v1::Gap {
                reason: reason.into(),
                ..Default::default()
            })
        };
        let (old, new) = (Id::from_u128(1), Id::from_u128(2));
        for (name, time, boundary, ends_old, ends_new) in [
            ("release", 25, release(), false, false),
            ("process gap", 25, gap("process events lost"), true, false),
            ("storage", 25, gap("storage unavailable"), true, true),
            (
                "crash",
                25,
                gap("unclean daemon stop (measured output loss)"),
                true,
                true,
            ),
            ("legacy", 0, release(), false, true),
            ("same tick", 30, release(), false, true),
        ] {
            let host = tempfile::tempdir().unwrap();
            let id = Id::from_u128(3);
            let path = host.path().join(format!("{id}.seg"));
            let mut writer = ttx_log::Writer::create(&path, id).unwrap();
            let mut append = |mono_ns, unix_ns, body| {
                writer
                    .append(&ttx_frame::encode(&v1::Frame {
                        time: Some(v1::Time { mono_ns, unix_ns }),
                        body: Some(body),
                    }))
                    .unwrap();
                writer.sync().unwrap();
            };
            append(10, 100, terminal(old, 18));
            append(15, 150, terminal(Id::from_u128(4), 17));
            append(30, 200, terminal(new, 17));
            let mut reader = HostReader::default();
            let _ = reader.read(host.path());

            append(time, 300, boundary);
            append(
                40,
                400,
                Body::Handoff(v1::Handoff {
                    tty: tty(17),
                    target_pgrp: 51,
                    ..Default::default()
                }),
            );
            let replay = host_facts(host.path());
            for state in [reader.read(host.path()).0, &replay] {
                assert_eq!(
                    state.released.contains(&old.to_string()),
                    ends_old,
                    "{name}"
                );
                assert_eq!(
                    state.released.contains(&new.to_string()),
                    ends_new,
                    "{name}"
                );
                if ends_new {
                    continue;
                }
                assert!(
                    matches!(
                        state.facts[&new.to_string()].as_slice(),
                        [(400, Fact::Handoff { pgrp: 51 })]
                    ),
                    "{name} must leave the newer terminal's process history intact"
                );
            }

            // A real release after this binding still ends it, even after a clock step.
            append(50, 150, release());
            assert!(
                reader
                    .read(host.path())
                    .0
                    .released
                    .contains(&new.to_string()),
                "{name}"
            );

            // A resumed terminal binds again with its original recording id.
            append(60, 160, terminal(new, 17));
            assert!(
                !reader
                    .read(host.path())
                    .0
                    .released
                    .contains(&new.to_string()),
                "{name}"
            );
            assert!(
                !host_facts(host.path()).released.contains(&new.to_string()),
                "{name}"
            );
        }
    }

    #[test]
    fn claims_before_first_output_cannot_cross_a_reused_tty_address() {
        let tty = |index| Some(v1::TtyRef { tty_ptr: 17, index });
        let frame = |time, body| {
            ttx_frame::encode(&v1::Frame {
                time: Some(v1::Time {
                    mono_ns: time,
                    unix_ns: time,
                }),
                body: Some(body),
            })
        };
        for (claims, index, expected) in [
            (&[3][..], 9, &[] as &[u64]),
            (&[0], 9, &[]),
            (&[3, 9, 3], 3, &[3]),
            (&[3, 9, -1], 9, &[2, 3]),
            (&[-1, 3, -1], 3, &[1, 2, 3]),
            (&[3], -1, &[1]),
        ] {
            let host = tempfile::tempdir().unwrap();
            let create = |n| {
                let id = Id::from_u128(n);
                ttx_log::Writer::create(&host.path().join(format!("{id}.seg")), id).unwrap()
            };
            let mut before = create(1);
            for (n, &index) in claims.iter().enumerate() {
                let body = Body::Ctty(v1::Ctty {
                    tty: tty(index),
                    process: Some(v1::Process::default()),
                });
                before.append(&frame(n as u64 + 1, body)).unwrap();
            }
            before.sync().unwrap();
            let mut reader = HostReader::default();
            assert!(reader.read(host.path()).0.facts.is_empty());

            // A clean restart on the same boot can miss a release while
            // no recording exists to remember the earlier terminal.
            let mut after = create(2);
            let id = Id::from_u128(42);
            let terminal = Body::Terminal(v1::Terminal {
                id: id.to_bytes().to_vec(),
                tty: tty(index),
                ..Default::default()
            });
            after.append(&frame(10, terminal)).unwrap();
            after.sync().unwrap();
            let cold = host_facts(host.path());
            for state in [reader.read(host.path()).0, &cold] {
                let times: Vec<_> = state
                    .facts
                    .get(&id.to_string())
                    .into_iter()
                    .flatten()
                    .map(|(at, _)| *at)
                    .collect();
                assert_eq!(times, expected, "claims {claims:?}, terminal {index}");
            }
        }
    }

    #[test]
    fn host_replay_tracks_terminal_handoffs_and_stops_at_crash_boundaries() {
        let dir = tempfile::tempdir().expect("host log");
        let id = Id::from_u128(1);
        let path = dir.path().join(format!("{id}.seg"));
        let mut segment = ttx_log::Writer::create(&path, id).expect("host segment");
        let tty = Some(v1::TtyRef {
            tty_ptr: 17,
            index: 3,
        });
        let handoff = |target_pgrp, ret| {
            Body::Handoff(v1::Handoff {
                tty,
                target_pgrp,
                ret,
                ..Default::default()
            })
        };
        for (unix_ns, body) in [
            (
                1,
                Body::Ctty(v1::Ctty {
                    tty,
                    process: Some(v1::Process {
                        tgid: 42,
                        ..Default::default()
                    }),
                }),
            ),
            (
                2,
                Body::Terminal(v1::Terminal {
                    id: id.to_bytes().to_vec(),
                    tty,
                    ..Default::default()
                }),
            ),
            (
                3,
                Body::Gap(v1::Gap {
                    reason: "ordinary gap".into(),
                    ..Default::default()
                }),
            ),
            (
                4,
                Body::Gap(v1::Gap {
                    reason: ttx_frame::OUTPUT_DISCARD_REASON.into(),
                    crash_window: vec![1],
                    ..Default::default()
                }),
            ),
            (5, handoff(51, 0)),
            (6, handoff(52, -1)),
            (7, handoff(0, 0)),
            (8, handoff(-53, 0)),
            (
                9,
                Body::Gap(v1::Gap {
                    reason: "interrupted write".into(),
                    crash_window: vec![2],
                    ..Default::default()
                }),
            ),
            (10, handoff(54, 0)),
        ] {
            segment
                .append(&ttx_frame::encode(&v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: unix_ns,
                        unix_ns,
                    }),
                    body: Some(body),
                }))
                .expect("append host fact");
        }
        segment.sync().expect("sync host segment");
        let host = host_facts(dir.path());
        let key = id.to_string();
        assert!(matches!(
            host.facts[&key].as_slice(),
            [
                (1, Fact::Exec { pid: 42, .. }),
                (3, Fact::Gap),
                (5, Fact::Handoff { pgrp: 51 }),
                (9, Fact::Gap)
            ]
        ));
        assert!(host.released.contains(&key));
    }

    #[test]
    fn offline_index_closes_a_command_when_only_the_host_release_changes() {
        let data = tempfile::tempdir().unwrap();
        let id = Id::from_u128(100).to_string();
        let dir = data.path().join(&id);
        fs::create_dir(&dir).unwrap();
        let segment = Id::from_u128(1);
        let mut writer =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).unwrap();
        writer
            .append(&ttx_frame::encode(&v1::Frame {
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
        writer
            .append(&output(
                1,
                b"\x1b]133;A\x07$ \x1b]133;B\x07make\r\n\x1b]133;C\x07",
            ))
            .unwrap();
        writer.append(&output(3, b"building\r\n")).unwrap();
        writer.sync().unwrap();
        let mut host = Host::default();
        host.boots.insert(id.clone(), "boot".into());
        let mut idx = open(&data.path().join("index.sqlite")).unwrap();
        let update = |idx: &mut Index, host: &Host| {
            ingest(idx, &dir, host, &ProxyPids::new(), &Assertions::default()).unwrap()
        };
        assert!(update(&mut idx, &host));
        assert_eq!(idx.commands(10).unwrap()[0].end_ns, None);
        host.released.insert(id);

        // A later proxy happens to have reused the writer's PID.
        let owned = ProxyPids::from([(
            "boot".to_owned(),
            HashMap::from([(91, vec![Proxy::default()])]),
        )]);
        assert!(ingest(&mut idx, &dir, &host, &owned, &Assertions::default()).unwrap());
        let done = idx.commands(10).unwrap();
        assert_eq!(done[0].end_ns, Some(3));
        assert_eq!(done[0].exit, None);
        assert!(!update(&mut idx, &host));
    }

    #[test]
    fn a_frame_caught_half_written_is_read_whole_on_the_next_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        let terminal = Id::now().to_string();
        let t = dir.path().join(&terminal);
        fs::create_dir_all(&t).expect("mkdir");
        let a = t.join(format!("{}.seg", Id::now()));
        let mut w = ttx_log::Writer::create(&a, Id::now()).expect("segment");
        w.append(&output(
            1,
            b"\x1b]133;A\x07$ \x1b]133;B\x07make\r\n\x1b]133;C\x07building\r\n",
        ))
        .expect("append");
        w.sync().expect("sync");
        let first = usize::try_from(fs::metadata(&a).expect("metadata").len()).expect("length");
        w.append(&output(2, b"done\r\n\x1b]133;D;0\x07"))
            .expect("append");
        w.sync().expect("sync");
        let whole = fs::read(&a).expect("segment bytes");

        // The writer's buffer spilled the start of the second frame ahead of its payload.
        fs::write(&a, &whole[..first + 8]).expect("torn segment");
        let mut s = Session::new(&terminal).expect("session");
        s.feed(std::slice::from_ref(&a), &[], &[])
            .expect("feed the torn tail");
        fs::write(&a, &whole).expect("whole segment");
        s.feed(std::slice::from_ref(&a), &[], &[])
            .expect("feed the finished frame");
        let passes = s.finish(&[]).expect("finish");

        let once = render(&terminal, std::slice::from_ref(&a), &[], &[], &[], false).expect("once");
        assert_eq!(passes.commands, once.commands);
        assert_eq!(once.commands.len(), 1);
        assert_eq!(once.commands[0].exit, Some(0));
    }

    #[test]
    fn a_prompt_repainted_over_the_first_key_leaves_the_command_whole() {
        let dir = tempfile::tempdir().expect("tempdir");
        let terminal = Id::now().to_string();
        let a = dir.path().join(format!("{}.seg", Id::now()));
        let mut w = ttx_log::Writer::create(&a, Id::now()).expect("segment");
        // Bash with B last in PS1: it echoes the first key, then draws the prompt again.
        for (at, data) in [
            (1, &b"\x1b]133;A\x07$ \x1b]133;B\x07"[..]),
            (2, b"f"),
            (3, b"\r\x1b]133;A\x07$ \x1b]133;B\x07\x1b[C"),
            (4, b"ree -h"),
        ] {
            w.append(&output(at, data)).expect("append");
        }
        w.append(&ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: 5,
                unix_ns: 5,
            }),
            body: Some(Body::Input(v1::Input {
                len: 1,
                enters: 1,
                ..Default::default()
            })),
        }))
        .expect("append");
        w.append(&output(6, b"\r\n\x1b]133;C\x07total\r\n\x1b]133;D;0\x07"))
            .expect("append");
        w.sync().expect("sync");
        let read = render(&terminal, &[a], &[], &[], &[], false).expect("render");
        assert_eq!(read.commands.len(), 1);
        assert_eq!(read.commands[0].text.as_deref(), Some("free -h"));
    }

    #[test]
    fn a_session_fed_in_passes_derives_what_one_pass_does() {
        let dir = tempfile::tempdir().expect("tempdir");
        let terminal = Id::now().to_string();
        let t = dir.path().join(&terminal);
        fs::create_dir_all(&t).expect("mkdir");
        let (a, b) = (
            t.join(format!("{}.seg", Id::now())),
            t.join(format!("{}.seg", Id::now())),
        );
        let mut w = ttx_log::Writer::create(&a, Id::now()).expect("a");
        w.append(&output(1, &lines(0, 30))).expect("append");
        w.sync().expect("sync");

        let mut s = Session::new(&terminal).expect("session");
        s.feed(std::slice::from_ref(&a), &[], &[])
            .expect("first feed");
        let early = s.snapshot(&[], 0).expect("snapshot");
        let early_text: String = early.chunks.iter().map(|(_, t)| t.as_str()).collect();
        assert!(
            early_text.contains("line-29"),
            "the screen shows: {early_text}"
        );
        // The segment grows, then the next one starts.
        w.append(&output(2, &lines(30, 30))).expect("append");
        w.sync().expect("sync");
        s.feed(std::slice::from_ref(&a), &[], &[])
            .expect("second feed");
        let mut w2 = ttx_log::Writer::create(&b, Id::now()).expect("b");
        w2.append(&output(3, &lines(60, 30))).expect("append");
        w2.sync().expect("sync");
        let both = [a.clone(), b.clone()];
        s.feed(&both, &[], &[]).expect("third feed");
        s.feed(&both, &[], &[]).expect("nothing new");
        let passes = s.finish(&[]).expect("finish");

        let once = render(&terminal, &both, &[], &[], &[], false).expect("once");
        assert_eq!(passes.chunks, once.chunks);
        assert_eq!(passes.commands, once.commands);
        let all: String = once.chunks.iter().map(|(_, t)| format!("{t}\n")).collect();
        // Every line once, the screen left at the end included.
        for i in [0, 45, 89] {
            assert_eq!(
                all.matches(&format!("line-{i}\n")).count(),
                1,
                "line-{i} in {all}"
            );
        }
    }

    #[test]
    fn words_are_literal_and_a_trailing_star_is_a_prefix() {
        let q = fts_query(&["needle-alpha".into(), "ca\"t".into(), "row-2*".into()]);
        assert_eq!(q, "\"needle-alpha\" \"ca\"\"t\" \"row-2\"*");
    }
}
