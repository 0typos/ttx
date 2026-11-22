//! `ttx index`, `ttx search`, `ttx commands`: replay each terminal's
//! evidence through the renderer and the deriver, and load text chunks,
//! submissions, and commands into the index (build steps 4 and 5).
//!
//!   ttx index [--db PATH] <dir>...   each dir holds terminal directories:
//!                                    /var/lib/ttx/terminals, ~/.local/state/ttx/owned
//!   ttx search [--db PATH | --store] [--pretty] <word>... chunks holding every word; `word*`
//!                                    matches a prefix
//!   ttx commands [--db PATH | --store]         the latest derived commands
//!
//! The index lives at `$XDG_STATE_HOME/ttx/index.sqlite` unless `--db`.

use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use ttx_api::v1::{ListStoreCommandsReply, ListStoreCommandsRequest, StoreHit};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_index::{COMMAND_SCREEN, CommandRow, Derived, Hit, Index, Seen};
use ttx_log::{Reader, parse_segment_selection, segment_id};
use ttx_model::{Assert, Coord, Deriver, Fact, Mark, Scanner};
use ttx_render::{Ghostty, Kind, Render, Text};

use crate::{client::clean, stops_capture};

/// Lines per chunk: small enough that a hit points somewhere useful, large
/// enough that a screenful of identical output hashes the same.
const CHUNK_LINES: usize = 32;

pub fn index(args: &[String]) -> anyhow::Result<()> {
    let (db, dirs) = db_arg(args)?;
    anyhow::ensure!(!dirs.is_empty(), "usage: ttx index [--db PATH] <dir>...");
    let mut idx = open(&db)?;
    let asserts = read_assertions(&assertions_dir(&db));
    let owned = owned_proxies(&dirs);
    let (mut done, mut skipped, mut failed) = (0, 0, 0);
    for dir in dirs {
        let entries =
            fs::read_dir(&dir).with_context(|| format!("read {}", Path::new(&dir).display()))?;
        let mut terminals: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        terminals.sort();
        // The daemon's layout keeps the host's process segments beside its
        // terminals; a proxy spool has none.
        let host = Path::new(&dir)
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
    idx.vacuum().context("vacuum index")?;
    eprintln!(
        "ttx: indexed {done} terminals, {skipped} unchanged, {failed} failed, into {}",
        db.display()
    );
    anyhow::ensure!(failed == 0, "{failed} terminals could not be indexed");
    Ok(())
}

/// Search either index and print the shared result format.
pub fn search(mut args: &[String]) -> anyhow::Result<()> {
    const USAGE: &str =
        "usage: ttx search [--db PATH | --store [--recording KEY] [metadata filters]] [--pretty] <query>
         filters: --exit CODE --directory PATH --principal NAME --since UNIX_SECONDS
                  --before UNIX_SECONDS --min-duration-ms MILLISECONDS";
    let (mut pretty, mut store, mut db, mut recording) = (false, false, None, None);
    let mut filters = ttx_api::v1::CommandFilters::default();
    loop {
        match args {
            [flag, rest @ ..] if flag == "--pretty" => {
                pretty = true;
                args = rest;
            }
            [flag, rest @ ..] if flag == "--store" => {
                store = true;
                args = rest;
            }
            [flag, path, rest @ ..]
                if flag == "--db"
                    && !matches!(
                        path.as_str(),
                        "--" | "--db" | "--store" | "--pretty" | "--recording"
                    ) =>
            {
                db = Some(PathBuf::from(path));
                args = rest;
            }
            [flag, ..] if flag == "--db" => anyhow::bail!(USAGE),
            [flag, key, rest @ ..]
                if flag == "--recording" && recording.is_none() && !key.starts_with('-') =>
            {
                recording = Some(key.clone());
                args = rest;
            }
            [flag, ..] if flag == "--recording" => anyhow::bail!(USAGE),
            [flag, rest @ ..] if flag == "--" => {
                args = rest;
                break;
            }
            [flag, value, rest @ ..] if parse_metadata_filter(&mut filters, flag, value)? => {
                args = rest;
            }
            [flag] if parse_metadata_filter(&mut filters, flag, "")? => anyhow::bail!(USAGE),
            _ => break,
        }
    }
    let filters = active_filters(filters)?;
    anyhow::ensure!(
        !args.is_empty()
            && !(store && db.is_some())
            && (store || (recording.is_none() && filters.is_none())),
        USAGE
    );
    let hits = if store {
        if recording.is_some() {
            require_store_selectors(recording.clone())?;
        }
        search_store(args, recording, filters)?
            .into_iter()
            .map(SearchResult::from)
            .collect()
    } else {
        let db = match db {
            Some(path) => path,
            None => default_db()?,
        };
        open(&db)?
            .search(&fts_query(args), 50)
            .context("search")?
            .into_iter()
            .map(SearchResult::from)
            .collect::<Vec<_>>()
    };
    let out = std::io::stdout();
    let color = out.is_terminal()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").as_deref() != Some("dumb".as_ref());
    let mut out = out.lock();
    if pretty {
        if hits.is_empty() {
            writeln!(out, "No matches.")?;
        }
        for (n, hit) in hits.iter().enumerate() {
            if n != 0 {
                writeln!(out)?;
            }
            hit.write_pretty(&mut out, color)?;
        }
    } else {
        let json: Vec<_> = hits.iter().map(SearchResult::json).collect();
        serde_json::to_writer(&mut out, &json).map_err(std::io::Error::from)?;
        writeln!(out)?;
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
    pub(crate) directory: Option<String>,
    pub(crate) attribution: Option<String>,
    replay: Option<SearchReplay>,
}

/// An available replay or an explicit expiry marker.
enum SearchReplay {
    Available {
        command: String,
        offset: u64,
        segment: Option<String>,
    },
    Expired,
}

impl From<Hit> for SearchResult {
    fn from(h: Hit) -> Self {
        // What a run's command wrote is not in the run's frames: its own export has it.
        let from = h.seen.from.filter(|_| h.seen.kind != ttx_index::PIPED);
        let replay = from.map(|(start, offset)| {
            let start = Id::from_bytes(start);
            let dir = format!("<dir>/{}", h.seen.terminal);
            let (command, segment) = if let Some(end) = h.replay_end {
                let range = format!("{start}..{}", Id::from_bytes(end));
                let dir = shell_quote(&dir);
                let command =
                    format!("ttx export {dir} --segment {range} --from {offset} > recording.cast");
                (command, range)
            } else {
                let path = shell_quote(&format!("{dir}/{start}.seg"));
                (format!("ttx cat --from {offset} {path}"), start.to_string())
            };
            SearchReplay::Available {
                command,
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
        let replay = if h.kind == ttx_index::PIPED {
            None
        } else if h.raw_expired {
            Some(SearchReplay::Expired)
        } else {
            h.offset.and_then(|offset| {
                let command = if h.replay_via_store && let Some(segment) = &selection {
                    let recording = shell_quote(&h.recording);
                    format!("ttx export --store {recording} --segment {segment} --from {offset} > recording.cast")
                } else if !h.replay_path.is_empty() {
                    let path = shell_quote(&h.replay_path);
                    let sudo = if h.replay_requires_root { "sudo " } else { "" };
                    format!("{sudo}ttx cat --from {offset} {path}")
                } else {
                    return None;
                };
                Some(SearchReplay::Available { command, offset, segment: selection })
            })
        };
        Self {
            snippet: h.snippet,
            kind: h.kind,
            recording: h.recording,
            unix_ns: h.last_unix_ns,
            command: (!h.command.is_empty()).then_some(h.command),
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
            Some(SearchReplay::Available { command, .. }) => Some(command),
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
            }) => json!({
                "status": "available", "command": command, "offset": offset, "segment": segment,
            }),
            Some(SearchReplay::Expired) => json!({ "status": "expired" }),
            None => Value::Null,
        };
        json!({
            "match": { "text": self.snippet, "kind": self.kind },
            "metadata": {
                "recording": self.recording,
                "timestamp_unix_ns": self.unix_ns.to_string(),
                "command": self.command,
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
fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

/// `ttx commands`: the newest derived commands, oldest of them first.
pub fn commands(args: &[String]) -> anyhow::Result<()> {
    if let [flag, rest @ ..] = args
        && flag == "--store"
    {
        return commands_store(rest);
    }
    let (db, rest) = db_arg(args)?;
    anyhow::ensure!(rest.is_empty(), "usage: ttx commands [--db PATH | --store]");
    print_commands(&open(&db)?.commands(50)?, false)
}

/// Parse selectors for the existing authorized command-history request.
fn command_selectors(mut args: &[String]) -> anyhow::Result<(ListStoreCommandsRequest, bool)> {
    const USAGE: &str =
        "usage: ttx commands --store [--recording KEY] [--match TEXT | --id ID] [--json]
         filters: --exit CODE --directory PATH --principal NAME --since UNIX_SECONDS
                  --before UNIX_SECONDS --min-duration-ms MILLISECONDS";
    let mut req = ListStoreCommandsRequest {
        limit: 50,
        ..Default::default()
    };
    let mut filters = ttx_api::v1::CommandFilters::default();
    let mut json = false;
    while !args.is_empty() {
        match args {
            [flag, rest @ ..] if flag == "--json" && !json => {
                json = true;
                args = rest;
            }
            [flag, key, rest @ ..]
                if flag == "--recording" && req.recording.is_none() && !key.starts_with('-') =>
            {
                req.recording = Some(key.clone());
                args = rest;
            }
            [flag, text, rest @ ..]
                if flag == "--match"
                    && req.query.is_empty()
                    && req.command_id.is_none()
                    && !text.trim().is_empty() =>
            {
                req.query = text.clone();
                args = rest;
            }
            [flag, id, rest @ ..]
                if flag == "--id" && req.query.is_empty() && req.command_id.is_none() =>
            {
                req.command_id = Some(
                    id.parse::<Id>()
                        .context("invalid command ID")?
                        .to_bytes()
                        .to_vec(),
                );
                req.limit = 1;
                args = rest;
            }
            [flag, value, rest @ ..] if parse_metadata_filter(&mut filters, flag, value)? => {
                args = rest;
            }
            _ => anyhow::bail!(USAGE),
        }
    }
    req.filters = active_filters(filters)?;
    Ok((req, json))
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

/// Consume a shared command metadata option, or leave other arguments alone.
fn parse_metadata_filter(
    filters: &mut ttx_api::v1::CommandFilters,
    flag: &str,
    value: &str,
) -> anyhow::Result<bool> {
    match flag {
        "--exit" if filters.exit.is_none() => {
            filters.exit = Some(value.parse().context("invalid exit code")?);
        }
        "--directory" if filters.directory.is_none() => {
            filters.directory = Some(value.to_owned());
        }
        "--principal" if filters.principal.is_none() => {
            filters.principal = Some(value.to_owned());
        }
        "--since" if filters.since_unix_ns.is_none() => {
            filters.since_unix_ns = Some(scaled_nanos(value, 1_000_000_000, flag)?);
        }
        "--before" if filters.before_unix_ns.is_none() => {
            filters.before_unix_ns = Some(scaled_nanos(value, 1_000_000_000, flag)?);
        }
        "--min-duration-ms" if filters.min_duration_ns.is_none() => {
            filters.min_duration_ns = Some(scaled_nanos(value, 1_000_000, flag)?);
        }
        "--exit" | "--directory" | "--principal" | "--since" | "--before" | "--min-duration-ms" => {
            anyhow::bail!("duplicate history filter {flag}");
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Convert a nonnegative CLI time or duration without overflow.
fn scaled_nanos(value: &str, unit: u64, flag: &str) -> anyhow::Result<u64> {
    value
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .with_context(|| format!("invalid value for {flag}"))
}

/// List the newest matching commands or inspect one invocation.
fn commands_store(args: &[String]) -> anyhow::Result<()> {
    let (request, json) = command_selectors(args)?;
    let detail = request.command_id.is_some();
    if detail || request.recording.is_some() || !request.query.is_empty() {
        require_store_selectors(request.recording.clone())?;
    }
    let mut reply = list_store(request)?;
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
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    print_commands(&rows, true)?;
    if let Some(output) = output
        && !rows.is_empty()
    {
        let mut out = std::io::stdout().lock();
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

/// Old daemons can silently ignore selectors. The recording-list reply
/// proves support for the fields introduced alongside it.
fn require_store_selectors(recording: Option<String>) -> anyhow::Result<()> {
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
            .map_err(|s| anyhow::anyhow!("{}", s.message()))?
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

/// Print the selected commands in chronological order.
fn print_commands(rows: &[CommandRow], show_recording: bool) -> anyhow::Result<()> {
    let out = std::io::stdout();
    let mut out = out.lock();
    for c in rows.iter().rev() {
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
            "{}  {}  {:>8}  {:>4}  {:<14}  {}{}  {}",
            Id::from_bytes(c.id),
            crate::time(c.start_ns),
            took,
            exit,
            crate::client::clean(&c.method),
            c.principal
                .as_deref()
                .map_or_else(String::new, |p| format!("[{}] ", crate::client::clean(p))),
            crate::client::clean(c.cwd.as_deref().unwrap_or("?")),
            crate::client::clean(&c.text.as_deref().unwrap_or("?").replace('\n', " ⏎ "))
        )?;
    }
    Ok(())
}

/// `ttx submissions`: the newest returns, oldest of them first, with ids
/// for `ttx assert split`.
pub fn submissions(args: &[String]) -> anyhow::Result<()> {
    let (db, rest) = db_arg(args)?;
    anyhow::ensure!(rest.is_empty(), "usage: ttx submissions [--db PATH]");
    let idx = open(&db)?;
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

/// `ttx assert reject|merge <command id> [reason]` and `ttx assert split
/// <submission id> [reason]`: append a correction to the assertion log
/// beside the index, at the evidence coordinate the id stands for, then
/// re-index to see it applied.
pub fn assert(args: &[String]) -> anyhow::Result<()> {
    let (db, rest) = db_arg(args)?;
    let usage = "usage: ttx assert [--db PATH] reject|merge <command id> [reason] | split <submission id> [reason] | retract <assertion id> [reason]";
    // An agent asserts under its grant's principal, vouched for by the
    // daemon; an unusable grant is an error, not the human's name.
    let principal = match std::env::var("TTX_GRANT") {
        Ok(token) => crate::client::with_daemon(async move |mut c| {
            let r = c
                .who_holds(ttx_api::v1::WhoHoldsRequest { token })
                .await
                .map_err(|s| anyhow::anyhow!("TTX_GRANT: {}", s.message()))?;
            Ok(r.into_inner().principal)
        })?,
        Err(_) => String::new(),
    };
    let [verb, id, reason @ ..] = rest.as_slice() else {
        anyhow::bail!(usage);
    };
    let id: Id = id.parse().map_err(|e| anyhow::anyhow!("{id}: {e:?}"))?;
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
            principal: principal.clone(),
            ..target
        };
        return append_assertion(&dir, retract, "retract", id);
    }
    let idx = open(&db)?;
    let (kind, at) = match verb.as_str() {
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
        _ => anyhow::bail!(usage),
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
        principal: principal.clone(),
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
    let id: Id = terminal.parse().ok()?;
    (owner.to_string() == uid && id.to_string() == terminal).then_some(id)
}

/// Give `a` an id and append it to the log.
fn append_assertion(dir: &Path, mut a: v1::Assertion, verb: &str, about: Id) -> anyhow::Result<()> {
    let made = Id::now();
    a.id = made.to_bytes().to_vec();
    let mut log = ttx_log::Rotating::open(dir)?;
    let apply = if a.recording.is_some() {
        "the daemon applies it on its next index pass"
    } else {
        "run `ttx index` to apply"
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
    segments.sort();
    for seg in segments {
        let Ok(reader) = Reader::open(&seg) else {
            continue;
        };
        for payload in reader {
            let Ok(payload) = payload else { break };
            if let Ok(v1::Frame {
                body: Some(Body::Assertion(a)),
                ..
            }) = ttx_frame::decode(&payload)
            {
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
            made.insert(t, format!("{n} to {last}"));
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

/// `ttx assertions [--db PATH]`: every assertion made, with its id, and
/// whether a later one withdrew or replaced it.
pub fn assertions(args: &[String]) -> anyhow::Result<()> {
    let (db, rest) = db_arg(args)?;
    anyhow::ensure!(rest.is_empty(), "usage: ttx assertions [--db PATH]");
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

fn db_arg(args: &[String]) -> anyhow::Result<(PathBuf, Vec<String>)> {
    match args {
        [flag, path, rest @ ..] if flag == "--db" => Ok((PathBuf::from(path), rest.to_vec())),
        rest => Ok((default_db()?, rest.to_vec())),
    }
}

/// `ttx search --store <query>`: the daemon's index of the store, over
/// the caller's own recordings (root's: all), searched in a sandboxed
/// child of the daemon.
pub(crate) fn search_store(
    words: &[String],
    recording: Option<String>,
    filters: Option<ttx_api::v1::CommandFilters>,
) -> anyhow::Result<Vec<StoreHit>> {
    let query = fts_query(words);
    let token = crate::client::optional_grant()?;
    let reply = crate::client::with_daemon(async move |mut c| {
        let r = if let Some(token) = token {
            c.search_granted_store(ttx_api::v1::SearchGrantedStoreRequest {
                query,
                limit: 50,
                token,
                recording: recording.clone(),
                filters: filters.clone(),
            })
            .await
        } else {
            c.search_store(ttx_api::v1::SearchStoreRequest {
                query,
                limit: 50,
                recording: recording.clone(),
                filters: filters.clone(),
            })
            .await
        }
        .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        let mut reply = r.into_inner();
        anyhow::ensure!(
            filters.is_none() || reply.filters_applied,
            "update ttxd to use output search metadata filters"
        );
        if let Some(key) = recording {
            reply.hits.retain(|hit| hit.recording == key);
        }
        Ok(reply)
    })?;
    Ok(reply.hits)
}

/// At most 2 KiB of a history field, at a character boundary: 250 rows fit
/// the daemon's cap on a reply.
fn cut(mut s: String) -> String {
    if s.len() > 2048 {
        let mut at = 2048;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
        s.push('…');
    }
    s
}

/// `ttx __search <db>`: the daemon's search child, in its sandbox. A
/// `SearchChildRequest` on stdin; a `SearchStoreReply` on stdout.
pub fn search_child(args: &[String]) -> anyhow::Result<()> {
    use ttx_frame::Message;
    let (idx, req) = history_request(args)?;
    let limit = usize::try_from(req.limit).unwrap_or(50);
    let filters = index_filters(req.filters.as_ref())?;
    let keys = (!req.all).then_some(req.keys.as_slice());
    let hits = idx
        .search_filtered(&req.query, keys, limit, &filters)
        .context("search")?;
    let reply = ttx_api::v1::SearchStoreReply {
        hits: hits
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
        };
    }
    Ok(filters)
}

/// List derived commands in the sandbox with a read-only index handle.
pub fn commands_child(args: &[String]) -> anyhow::Result<()> {
    use ttx_frame::Message;
    let (idx, req) = history_request(args)?;
    if req.counts {
        let facts = idx
            .command_counts(&req.keys)?
            .into_iter()
            .map(|(key, commands)| {
                let facts = ttx_api::v1::RecordingFacts {
                    commands: Some(commands),
                    ..Default::default()
                };
                (key, facts)
            })
            .collect();
        let reply = ttx_api::v1::ListStoreCommandsReply {
            recordings: Some(ttx_api::v1::StoreRecordings {
                facts,
                ..Default::default()
            }),
            ..Default::default()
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
    let rows = idx.page_commands_in(
        &req.keys,
        if id.is_some() { 1 } else { limit },
        &req.query,
        id,
        &filters,
        position,
    )?;
    let reply = ttx_api::v1::ListStoreCommandsReply {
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
                })
            })
            .collect::<Result<_, ttx_index::Error>>()?,
        recordings: None,
        filters_applied: req.filters.is_some(),
        page_applied: req.page_before.is_some(),
        next_page_before: None,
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
    let [db] = args else {
        anyhow::bail!("the history worker needs an index path");
    };
    let mut input = Vec::new();
    std::io::stdin()
        .take((8 << 20) + 1)
        .read_to_end(&mut input)?;
    anyhow::ensure!(input.len() <= 8 << 20, "the request is too large");
    let req = ttx_api::v1::SearchChildRequest::decode(input.as_slice())?;
    let idx = Index::open_read(Path::new(db)).context("open the index")?;
    Ok((idx, req))
}

/// Take a deleted terminal out of the default index, if there is one, and
/// its text off the disk. False when there was nothing to forget.
pub fn forget(terminal: &str) -> anyhow::Result<bool> {
    let db = default_db()?;
    let Ok(meta) = fs::metadata(&db) else {
        return Ok(false);
    };
    // Root with a user's environment (`sudo -E`) would leave the user's
    // index with files they cannot write.
    // SAFETY: getuid cannot fail.
    if unsafe { libc::getuid() } == 0 && std::os::unix::fs::MetadataExt::uid(&meta) != 0 {
        eprintln!("ttx: not touching {}: it is not root's", db.display());
        return Ok(false);
    }
    let mut idx = open(&db)?;
    let forgot = idx.forget(terminal).context("forget")?;
    // Scrubbed again on every retry: one a busy reader stopped is not done.
    if forgot || idx.ingested(terminal)?.as_deref() == Some(ttx_index::DELETED) {
        idx.scrub().context("scrub the index")?;
    }
    Ok(forgot)
}

fn default_db() -> anyhow::Result<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .context("neither XDG_STATE_HOME nor HOME is set; pass --db")?;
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
    owned: &std::collections::HashSet<(String, u32)>,
    assertions: &Assertions,
) -> anyhow::Result<bool> {
    let terminal = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("terminal directory name")?
        .to_owned();
    // Deleted by its owner: nothing of it stays.
    if ttx_log::tombstone::is_tombstoned(dir) {
        let forgot = idx.forget(&terminal)?;
        if forgot {
            idx.scrub()?;
        }
        return Ok(forgot);
    }
    let facts = host.facts.get(&terminal).map_or(&[][..], Vec::as_slice);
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
    let source = std::iter::once(format!(
        "rules {}, facts {} to {}, assertions {}",
        ttx_model::RULE_VERSION,
        facts.len(),
        facts.last().map_or(0, |(t, _)| *t),
        made
    ))
    .chain(segments.iter().map(|p| {
        let len = fs::metadata(p).map_or(0, |m| m.len());
        format!(
            "{}:{len}",
            p.file_name().unwrap_or_default().to_string_lossy()
        )
    }))
    .chain(expired.iter().map(|id| format!("{id}.expired")))
    .collect::<Vec<_>>()
    .join(",");
    if idx.ingested(&terminal)?.as_deref() == Some(source.as_str()) {
        return Ok(false);
    }
    // The daemon also observes the inner pty of every `ttx shell`; when that
    // proxy's own spool is indexed too, the spool is the recording (it has
    // input sources and survives a daemon outage) and this copy is left out.
    if let Some(boot) = host.boots.get(&terminal)
        && let Some(writer) = first_master_writer(&segments)
        && owned.contains(&(boot.clone(), writer))
    {
        idx.replace(&terminal, &source, &Derived::default())
            .with_context(|| format!("index terminal {terminal}"))?;
        return Ok(true);
    }
    let derived = render(&terminal, &segments, &expired, facts, asserts)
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
) -> anyhow::Result<Derived> {
    let mut s = Session::new(terminal)?;
    s.feed(segments, expired, facts)?;
    let d = s.finish(facts)?;
    Ok(asserted(terminal, d, asserts))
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

/// One terminal's rendering in progress (decision 30): each frame is fed
/// once, from where the last feed stopped, and what it amounts to can be
/// read at any point without ending it.
pub(crate) struct Session {
    r: Ghostty,
    chunks: Chunks,
    scanner: Scanner,
    deriver: Deriver,
    texts: Vec<Text>,
    last: u64,
    /// The segment last read ended torn: a gap, if anything follows it (a
    /// live segment's tail is torn as a matter of course).
    torn: bool,
    /// How many of the terminal's process facts have been fed.
    facts_fed: usize,
    size: (u16, u16),
    screen_start: Option<ScreenStart>,
    last_segment: Option<Id>,
    /// The segment being read and the offset of its next frame; segments
    /// sorted before it are done.
    at: Option<(PathBuf, u64)>,
    /// A run, which the daemon alone writes: only there is an argument frame a command.
    /// A proxy's spool is its user's to shape, and what it says the kernel saw is not taken.
    run: bool,
    /// A run's commands whose output may be kept, waiting for its files to be finished.
    piped: Vec<Waiting>,
}

/// A run's command whose output is kept in its run's directory (decision 33).
#[derive(Clone)]
struct Waiting {
    cid: u64,
    /// Its argument frame: where its command starts.
    from: ([u8; 16], u64),
    start_ns: u64,
    /// Its destinations: 0 its standard output, 1 its error where that was another.
    slots: Vec<u8>,
}

/// How long a command's output is waited for: its files are finished at its end.
const PIPED_WAIT_NS: u64 = 24 * 3600 * 1_000_000_000;

/// The text of what a command wrote: its kept bytes with a line for each run not kept,
/// escapes and carriage returns taken out. None for what reads as binary.
fn piped_text(p: &ttx_log::piped::Piped) -> Option<String> {
    let (parts, after) = p.parts();
    if parts.iter().any(|(_, bytes, _)| bytes.contains(&0)) {
        return None;
    }
    let gap = |n: u64| format!("\n[… {n} bytes not kept …]\n");
    let mut out = String::new();
    let (mut chars, mut bad) = (0usize, 0usize);
    // Each record on its own: a cut through an escape cannot swallow the line saying so.
    for (_, bytes, missing) in parts {
        if missing > 0 {
            out.push_str(&gap(missing));
        }
        let text = String::from_utf8_lossy(bytes);
        chars += text.chars().count();
        bad += text.matches('\u{FFFD}').count();
        out.push_str(&plain(&text));
    }
    if after > 0 {
        out.push_str(&gap(after));
    }
    if bad * 20 > chars.max(1) {
        return None;
    }
    out.truncate(out.trim_end().len());
    Some(out)
}

/// Text with terminal escapes taken out (CSI, OSC and the like, and an escape's
/// intermediates and final byte), a carriage return read as a line end, and other controls
/// dropped.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.next() {
                // CSI: parameters and intermediates, then one final byte.
                Some('[') => while chars.next().is_some_and(|c| !('@'..='~').contains(&c)) {},
                // OSC and the like: up to BEL or ST.
                Some(']' | 'P' | '_' | '^') => {
                    while let Some(c) = chars.next() {
                        if c == '\x07' || (c == '\x1b' && chars.next_if_eq(&'\\').is_some()) {
                            break;
                        }
                    }
                }
                // Intermediates (`ESC ( B`), then a final byte.
                Some(' '..='/') => {
                    while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                    chars.next();
                }
                _ => {}
            },
            '\r' if chars.peek() == Some(&'\n') => {}
            '\r' => out.push('\n'),
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// Where a run's command sent its output, in words: `stdout: file "/tmp/out" (appending) ·
/// stderr: same`. Nothing where the record does not say.
pub(crate) fn stdio_words(stdio: &[v1::Stdio]) -> Option<String> {
    use v1::stdio::Kind;
    let told: Vec<String> = stdio
        .iter()
        .map(|one| {
            let name = if one.fd == 2 { "stderr" } else { "stdout" };
            let to = match one.kind() {
                _ if one.same_as_fd1 => "same".to_owned(),
                Kind::File if one.path.is_empty() => "file".to_owned(),
                // Quoted: a name is its owner's to choose, and is not to read as the rest of the line.
                Kind::File => format!("file {:?}", one.path),
                Kind::Pipe => "pipe".to_owned(),
                Kind::Socket => "socket".to_owned(),
                Kind::Char => "device".to_owned(),
                Kind::Closed => "closed".to_owned(),
                Kind::Other => "other".to_owned(),
            };
            let appending = one.append && !one.same_as_fd1 && one.kind() == Kind::File;
            format!(
                "{name}: {to}{}",
                if appending { " (appending)" } else { "" }
            )
        })
        .collect();
    (!told.is_empty()).then(|| told.join(" · "))
}

impl Session {
    pub(crate) fn new(terminal: &str) -> anyhow::Result<Session> {
        Session::keyed(terminal, terminal)
    }

    /// A session whose text is filed under `key` (the index's name for the
    /// recording) for terminal `id`.
    pub(crate) fn keyed(key: &str, id: &str) -> anyhow::Result<Session> {
        let terminal_id: Id = id
            .parse()
            .with_context(|| format!("terminal directory {id} is not an id"))?;
        Ok(Session {
            r: Ghostty::new(80, 24)?,
            chunks: Chunks::new(key),
            scanner: Scanner::default(),
            deriver: Deriver::new(terminal_id),
            texts: Vec::new(),
            last: 0,
            torn: false,
            facts_fed: 0,
            size: (80, 24),
            screen_start: None,
            last_segment: None,
            at: None,
            run: key.starts_with("runs/"),
            piped: Vec::new(),
        })
    }

    /// Feed every frame of `segments` (sorted) not fed before, with the
    /// process facts (in time order, the list only growing) up to each.
    pub(crate) fn feed(
        &mut self,
        segments: &[PathBuf],
        expired: &[Id],
        facts: &[(u64, Fact)],
    ) -> anyhow::Result<()> {
        let (first, mut offset) = match &self.at {
            // The segment last read, or the first after it if it went.
            Some((p, off)) => match segments.iter().position(|s| s == p) {
                Some(i) => (i, *off),
                None => (segments.partition_point(|s| s < p), 0),
            },
            None => (0, 0),
        };
        if let (Some(start), Some(last)) = (&self.screen_start, self.last_segment)
            && expired
                .iter()
                .any(|id| (Id::from_bytes(start.from.0)..=last).contains(id))
        {
            self.evidence_gap();
        }
        for seg in &segments[first..] {
            if fs::metadata(seg).is_ok_and(|m| m.len() == 0) {
                // A live header may be buffered. An older empty file was abandoned.
                if Some(seg) == segments.last() {
                    break;
                }
                self.torn = true;
                offset = 0;
                continue;
            }
            let mut reader =
                Reader::open_at(seg, offset).with_context(|| format!("open {}", seg.display()))?;
            offset = 0;
            let segment = reader.stream();
            // A torn tail is a gap only once another segment follows it. Read
            // again where it tore, the writer may have finished the frame.
            let retried = self.at.as_ref().is_some_and(|(at, _)| at == seg);
            if (self.torn && !retried)
                || self.last_segment.is_some_and(|previous| {
                    expired.iter().any(|id| (previous..segment).contains(id))
                })
            {
                self.evidence_gap();
            }
            self.torn = false;
            self.last_segment = Some(segment);
            loop {
                let frame_at = reader.offset();
                self.at = Some((seg.clone(), frame_at));
                let Some(payload) = reader.next() else { break };
                // A torn tail (a writer still running, or a crash) ends this
                // segment's usable frames, not the run; what follows starts
                // with no marker half-read. The next feed retries it.
                let Ok(payload) = payload else {
                    self.torn = true;
                    break;
                };
                self.at = Some((seg.clone(), reader.offset()));
                let Ok(frame) = ttx_frame::decode(&payload) else {
                    self.evidence_gap();
                    continue;
                };
                self.frame(segment, frame_at, frame, facts)?;
            }
        }
        Ok(())
    }

    /// What a run's commands wrote, from their destinations' files in the run's directory
    /// `dir`: a chunk each, once a file is finished. One that expired, or never came, is let go.
    pub(crate) fn piped(&mut self, dir: &Path) {
        use ttx_log::piped::{self, Found};
        if self.piped.is_empty() {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let mut waiting = std::mem::take(&mut self.piped);
        for w in &mut waiting {
            let chunks = &mut self.chunks;
            // Read whole only once finished: until then its last record says it is not.
            w.slots.retain(|slot| match piped::path(dir, w.cid, *slot) {
                file if file.exists() && !piped::finished(&file) => {
                    now.saturating_sub(w.start_ns) < PIPED_WAIT_NS
                }
                _ => true,
            } && match piped::find(dir, w.cid, *slot) {
                Found::Piped(p) if p.end.is_some() => {
                    if let Some(text) = piped_text(&p).filter(|t| !t.trim().is_empty()) {
                        chunks.out.push((
                            Seen {
                                terminal: chunks.terminal.clone(),
                                kind: ttx_index::PIPED.into(),
                                first_unix_ns: w.start_ns,
                                last_unix_ns: p.end.as_ref().map_or(w.start_ns, |e| e.ts_unix_ns),
                                from: Some(w.from),
                                // One chunk per destination: told apart by this alone.
                                to: Some((w.from.0, w.from.1 + u64::from(*slot))),
                            },
                            text,
                        ));
                    }
                    false
                }
                Found::Expired => false,
                _ => now.saturating_sub(w.start_ns) < PIPED_WAIT_NS,
            });
        }
        waiting.retain(|w| !w.slots.is_empty());
        self.piped = waiting;
    }

    /// End inference at a gap in the retained evidence.
    fn evidence_gap(&mut self) {
        self.scanner.reset();
        self.deriver.gap(self.last);
        self.screen_start = None;
    }

    fn frame(
        &mut self,
        segment: Id,
        offset: u64,
        frame: v1::Frame,
        facts: &[(u64, Fact)],
    ) -> anyhow::Result<()> {
        let (r, chunks, scanner, deriver, texts, screen_start) = (
            &mut self.r,
            &mut self.chunks,
            &mut self.scanner,
            &mut self.deriver,
            &mut self.texts,
            &mut self.screen_start,
        );
        let at = frame.time.map_or(self.last, |t| t.unix_ns);
        // Process facts up to this frame's time come first.
        while let Some((t, f)) = facts.get(self.facts_fed).filter(|(t, _)| *t <= at) {
            if matches!(f, Fact::Gap) {
                *screen_start = None;
                scanner.reset();
            }
            deriver.fact(*t, f.clone());
            self.facts_fed += 1;
        }
        let coord = |byte: usize| Coord {
            segment,
            offset,
            byte: u32::try_from(byte).unwrap_or(u32::MAX),
        };
        match frame.body {
            Some(Body::State(s)) if s.cols > 0 && s.rows > 0 => {
                let size = (
                    u16::try_from(s.cols).unwrap_or(u16::MAX),
                    u16::try_from(s.rows).unwrap_or(u16::MAX),
                );
                if size != self.size {
                    *screen_start = None;
                    self.size = size;
                }
                r.resize(size.0, size.1)?;
            }
            Some(Body::Output(o)) => {
                self.last = at;
                chunks.frame(segment, offset);
                // Keys and their return often arrive in one read, before
                // the echo: the submitted line is read just before the
                // first line feed that leaves it.
                let mut from = 0;
                while from < o.data.len() {
                    let end = if deriver.awaiting_line() {
                        o.data[from..]
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|i| from + i)
                    } else {
                        None
                    };
                    let part = &o.data[from..end.unwrap_or(o.data.len())];
                    let mut marks = Vec::new();
                    scanner.feed_at(part, coord(from), |byte, opening, mark| {
                        marks.push((byte, opening, mark));
                    });
                    let mut fed = 0;
                    for (byte, opening, mark) in marks {
                        r.feed(&part[fed..=byte], texts)?;
                        fed = byte + 1;
                        match &mark {
                            Mark::Executed { cmdline: Some(_) } => {
                                let nested = screen_start.take().is_some();
                                if !nested && r.cursor_line()?.is_some() {
                                    let before = r.peek(texts)?;
                                    chunks.rendered(texts, screen_start, at);
                                    *screen_start = Some(ScreenStart {
                                        lines: screen_lines(&before).map(str::to_owned).collect(),
                                        at,
                                        from: (segment.to_bytes(), offset),
                                    });
                                }
                            }
                            Mark::Finished { .. } if screen_start.is_some() => {
                                if r.cursor_line()?.is_some() {
                                    let after = r.peek(texts)?;
                                    chunks.rendered(texts, screen_start, at);
                                    if let Some(start) = screen_start.take() {
                                        chunks.command_screen(start, &after, at);
                                    }
                                }
                                *screen_start = None;
                            }
                            Mark::Executed { .. } | Mark::PromptStart => *screen_start = None,
                            _ => {}
                        }
                        let input_start = mark == Mark::InputStart;
                        deriver.mark_at(coord(from + byte), opening, at, mark);
                        if input_start && let Some(prompt) = r.cursor_line()? {
                            deriver.prompt(&prompt);
                        }
                    }
                    r.feed(&part[fed..], texts)?;
                    match end {
                        Some(lf) => {
                            if let Some(line) = r.cursor_line()? {
                                deriver.submitted_line(&line);
                            }
                            from = lf;
                        }
                        None => break,
                    }
                }
                chunks.rendered(texts, screen_start, at);
            }
            // An agent-owned terminal's spool: the recorder started a
            // submitted argv, and it ended.
            Some(Body::Exec(e)) if !e.argv.is_empty() => {
                deriver.executed(coord(0), at, &e.argv, &e.cwd);
            }
            Some(Body::Exit(e)) => {
                deriver.exited_at(Some(coord(0)), at, e.exit_code);
                // In a run, the exit of the command that process was.
                if let Some(process) = e.process.as_ref().filter(|_| self.run) {
                    deriver.launch_exited(process.tgid, at, e.exit_code);
                }
            }
            // A run: a command started without a terminal, as the kernel saw it started.
            Some(Body::Args(a)) if self.run => {
                // Its destinations the daemon follows: a file, a pipe or a socket, and its
                // standard error only where that is another.
                use v1::stdio::Kind as K;
                let slots: Vec<u8> = a
                    .stdio
                    .iter()
                    .filter(|one| matches!(one.kind(), K::File | K::Pipe | K::Socket))
                    .filter_map(|one| match one.fd {
                        1 => Some(0),
                        2 if !one.same_as_fd1 => Some(1),
                        _ => None,
                    })
                    .collect();
                if a.cid != 0 && !slots.is_empty() && !self.piped.iter().any(|w| w.cid == a.cid) {
                    self.piped.push(Waiting {
                        cid: a.cid,
                        from: (segment.to_bytes(), offset),
                        start_ns: at,
                        slots,
                    });
                }
                deriver.launched(
                    coord(0),
                    at,
                    (a.tgid, a.ppid),
                    &a.argv,
                    &a.cwd,
                    (stdio_words(&a.stdio), a.cid),
                );
            }
            Some(Body::Input(i)) => {
                // Typed for someone by a proxy's queue or by the daemon: theirs, not the keyboard's.
                let queued = i.source == i32::from(v1::Source::Queue)
                    || i.source == i32::from(v1::Source::Api);
                if i.enters > 0 {
                    // Inside a full-screen program a return is not a
                    // submission to the shell. A queued line names its
                    // principal on its own submission and nowhere else.
                    if !i.withheld && r.cursor_line()?.is_some() {
                        if queued {
                            deriver.queued(&i.principal);
                        }
                        deriver.enter(coord(0), at);
                    }
                } else if queued && !i.raw {
                    // An agent's argv: the exec frame comes next.
                    deriver.queued(&i.principal);
                }
            }
            // Nothing captured in between: a gap to the marks and the
            // commands as much as lost evidence is.
            Some(Body::Gap(_)) => {
                *screen_start = None;
                scanner.reset();
                deriver.gap(at);
            }
            Some(Body::Marker(m)) if stops_capture(&m) => {
                *screen_start = None;
                scanner.reset();
                deriver.gap(at);
            }
            _ => {}
        }
        Ok(())
    }

    /// What it amounts to so far, as if it ended now, before assertions:
    /// the screen showing is provisional, and the session goes on.
    pub(crate) fn snapshot(&mut self, facts: &[(u64, Fact)]) -> anyhow::Result<Derived> {
        let now = self.r.peek(&mut self.texts)?;
        self.chunks
            .rendered(&mut self.texts, &mut self.screen_start, self.last);
        let mut chunks = self.chunks.clone();
        for t in &now {
            chunks.add(t, self.last);
        }
        Ok(derive(
            self.deriver.clone(),
            chunks,
            &facts[self.facts_fed.min(facts.len())..],
        ))
    }

    /// The segment where text not yet in a final chunk began: nothing from
    /// it on is fully logged.
    pub(crate) fn pending_segment(&self) -> Option<[u8; 16]> {
        self.chunks
            .from
            .map(|(s, _)| s)
            .into_iter()
            .chain(self.screen_start.as_ref().map(|start| start.from.0))
            .min()
    }

    /// The chunks final so far: they will not change.
    pub(crate) fn final_chunks(&self) -> &[(Seen, String)] {
        &self.chunks.out
    }

    /// The stream has ended; before assertions.
    pub(crate) fn finish(mut self, facts: &[(u64, Fact)]) -> anyhow::Result<Derived> {
        self.r.finish(&mut self.texts)?;
        for t in self.texts.drain(..) {
            self.chunks.add(&t, self.last);
        }
        Ok(derive(
            self.deriver,
            self.chunks,
            &facts[self.facts_fed.min(facts.len())..],
        ))
    }
}

/// The records, with the facts not yet fed.
fn derive(mut deriver: Deriver, chunks: Chunks, facts: &[(u64, Fact)]) -> Derived {
    for (t, f) in facts {
        deriver.fact(*t, f.clone());
    }
    let (submissions, commands) = deriver.finish();
    Derived {
        chunks: chunks.finish(),
        submissions,
        commands,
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
}

/// (boot id, proxy pid) of every owned recording among `dirs`.
pub(crate) fn owned_proxies(dirs: &[String]) -> std::collections::HashSet<(String, u32)> {
    let mut out = std::collections::HashSet::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for t in entries.filter_map(|e| e.ok().map(|e| e.path())) {
            let Ok(segs) = fs::read_dir(&t) else { continue };
            let mut segs: Vec<PathBuf> = segs
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "seg"))
                .collect();
            segs.sort();
            let Some(first) = segs.first() else { continue };
            let Some(Ok(payload)) = Reader::open(first).ok().and_then(|mut r| r.next()) else {
                continue;
            };
            if let Ok(v1::Frame {
                body: Some(Body::Terminal(term)),
                ..
            }) = ttx_frame::decode(&payload)
                && term.proxy_pid != 0
            {
                out.insert((term.boot_id, term.proxy_pid));
            }
        }
    }
    out
}

/// The process that first wrote this observed terminal's master.
pub(crate) fn first_master_writer(segments: &[PathBuf]) -> Option<u32> {
    for seg in segments {
        let Ok(reader) = Reader::open(seg) else {
            continue;
        };
        for payload in reader {
            let Ok(payload) = payload else { break };
            if let Ok(v1::Frame {
                body: Some(Body::Input(i)),
                ..
            }) = ttx_frame::decode(&payload)
                && let Some(w) = i.writer
            {
                return Some(w.tgid);
            }
        }
    }
    None
}

/// The daemon's host segments in replay order.
fn host_segments(host: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(host) else {
        return Vec::new();
    };
    // One directory per boot (older stores kept segments flat).
    let mut segments: Vec<PathBuf> = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Ok(inner) = fs::read_dir(&p) {
                segments.extend(
                    inner
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.extension().is_some_and(|e| e == "seg")),
                );
            }
        } else if p.extension().is_some_and(|e| e == "seg") {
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

/// The host segments replayed so far, so that a later read takes in only
/// what the daemon has written since.
#[derive(Default)]
pub(crate) struct HostReader {
    host: Host,
    /// Each segment replayed, the offset its next frame starts at, and its length then.
    read: Vec<(PathBuf, u64, u64)>,
    bound: HashMap<u64, String>,
    /// Facts about a tty not yet bound: the daemon writes a terminal frame
    /// at the terminal's first byte, after the session leader's exec and
    /// ctty facts, so those wait here for the binding (and are dropped by a
    /// release first).
    orphans: HashMap<u64, Vec<(u64, Fact)>>,
    boot_dir: Option<PathBuf>,
}

impl HostReader {
    /// Replay the daemon's host segments: terminal frames bind a tty object to
    /// a terminal id (release frames unbind), and exec, ctty, exit, and handoff
    /// frames on a bound tty become that terminal's facts. Unreadable host
    /// segments give fewer facts, so weaker derivation, never an error.
    /// Also names the terminals this read said something new about.
    pub(crate) fn read(&mut self, host: &Path) -> (&Host, std::collections::HashSet<String>) {
        let segments = host_segments(host);
        let size = |seg: &Path| fs::metadata(seg).map_or(0, |file| file.len());
        // The daemon only appends, and only to its newest segment. Anything
        // else (a segment gone, cut short, changed, or out of order) is replayed whole.
        let newest = self.read.len().saturating_sub(1);
        let appended =
            self.read.len() <= segments.len()
                && self.read.iter().zip(&segments).enumerate().all(
                    |(at, ((seen, from, len), now))| {
                        seen == now
                            && if at == newest {
                                size(now) >= *from
                            } else {
                                size(now) == *len
                            }
                    },
                );
        if !appended {
            *self = Self::default();
        }
        // The newest segment read may have grown; those before it are done,
        // and reading them again would take their boot for a new one.
        let resume = self.read.len().saturating_sub(1);
        let known = self.read.len();
        self.read
            .extend(segments.into_iter().skip(known).map(|seg| (seg, 0, 0)));
        let Host {
            facts: out,
            boots,
            released,
        } = &mut self.host;
        let (bound, orphans) = (&mut self.bound, &mut self.orphans);
        let mut touched = std::collections::HashSet::new();
        for (seg, from, len) in &mut self.read[resume..] {
            *len = size(seg);
            // A tty object's address means nothing across a reboot.
            let dir = seg.parent().map(Path::to_path_buf);
            if dir != self.boot_dir {
                bound.clear();
                orphans.clear();
                self.boot_dir = dir;
            }
            let Ok(mut reader) = Reader::open_at(seg, *from) else {
                continue;
            };
            // A frame caught half written is read whole on a later pass.
            while let Some(Ok(payload)) = reader.next() {
                *from = reader.offset();
                let Ok(frame) = ttx_frame::decode(&payload) else {
                    continue;
                };
                let at = frame.time.map_or(0, |t| t.unix_ns);
                let tty = |t: Option<&v1::TtyRef>| t.map_or(0, |t| t.tty_ptr);
                let exec = |p: &v1::Process| Fact::Exec {
                    pid: p.tgid,
                    ppid: p.ppid,
                    pgid: p.pgid,
                    sid: p.sid,
                    comm: p.comm.clone(),
                };
                let (ptr, fact) = match frame.body {
                    Some(Body::Terminal(t)) => {
                        if let Ok(id) = <[u8; 16]>::try_from(t.id.as_slice()) {
                            let ptr = tty(t.tty.as_ref());
                            let id = Id::from_bytes(id).to_string();
                            boots.insert(id.clone(), t.boot_id.clone());
                            touched.insert(id.clone());
                            if let Some(early) = orphans.remove(&ptr) {
                                out.entry(id.clone()).or_default().extend(early);
                            }
                            bound.insert(ptr, id);
                        }
                        continue;
                    }
                    Some(Body::Release(r)) => {
                        let ptr = tty(r.tty.as_ref());
                        if let Some(id) = bound.remove(&ptr) {
                            touched.insert(id.clone());
                            released.insert(id);
                        }
                        orphans.remove(&ptr);
                        continue;
                    }
                    Some(Body::Exec(e)) => match &e.process {
                        Some(p) => (tty(e.ctty.as_ref()), exec(p)),
                        None => continue,
                    },
                    Some(Body::Ctty(c)) => match &c.process {
                        Some(p) => (tty(c.tty.as_ref()), exec(p)),
                        None => continue,
                    },
                    Some(Body::Exit(e)) => match &e.process {
                        Some(p) => (
                            tty(e.ctty.as_ref()),
                            Fact::Exit {
                                pid: p.tgid,
                                status: e.exit_code,
                            },
                        ),
                        None => continue,
                    },
                    // The counted discard summary follows its own earlier
                    // boundary and must not affect new commands.
                    Some(Body::Gap(g)) if g.reason == ttx_frame::OUTPUT_DISCARD_REASON => continue,
                    // Lost process events concern every bound terminal.
                    Some(Body::Gap(g)) => {
                        for terminal in bound.values() {
                            touched.insert(terminal.clone());
                            out.entry(terminal.clone())
                                .or_default()
                                .push((at, Fact::Gap));
                        }
                        if !g.crash_window.is_empty()
                            || matches!(
                                g.reason.as_str(),
                                "process events lost"
                                    | "storage unavailable"
                                    | "unclean daemon stop (loss count unknown)"
                            )
                        {
                            released.extend(bound.drain().map(|(_, id)| id));
                            orphans.clear();
                        }
                        continue;
                    }
                    Some(Body::Handoff(h)) if h.ret == 0 && h.target_pgrp > 0 => (
                        tty(h.tty.as_ref()),
                        Fact::Handoff {
                            pgrp: h.target_pgrp.unsigned_abs(),
                        },
                    ),
                    _ => continue,
                };
                if let Some(terminal) = bound.get(&ptr) {
                    touched.insert(terminal.clone());
                    out.entry(terminal.clone()).or_default().push((at, fact));
                } else if ptr != 0 {
                    orphans.entry(ptr).or_default().push((at, fact));
                }
            }
        }
        for terminal in &touched {
            if let Some(facts) = out.get_mut(terminal) {
                facts.sort_by_key(|(t, _)| *t);
            }
        }
        (&self.host, touched)
    }
}

/// Replay every host segment once.
pub(crate) fn host_facts(host: &Path) -> Host {
    let mut reader = HostReader::default();
    let _ = reader.read(host);
    reader.host
}

/// Primary-screen lines present when an explicit shell command began.
struct ScreenStart {
    lines: VecDeque<String>,
    at: u64,
    from: ([u8; 16], u64),
}

impl ScreenStart {
    /// Account for old lines that the renderer actually saw scroll away.
    fn scrolled(&mut self, text: &Text) -> bool {
        text.kind == Kind::Committed
            && text
                .text
                .lines()
                .filter(|line| !line.is_empty())
                .all(|line| self.lines.pop_front().is_none_or(|old| old == line))
    }
}

/// Nonblank logical lines for comparing primary screens across a command.
fn screen_lines(texts: &[Text]) -> impl Iterator<Item = &str> {
    texts
        .iter()
        .filter(|text| text.kind == Kind::Screen)
        .flat_map(|text| text.text.lines())
        .filter(|line| !line.is_empty())
}

/// Lines gathered into chunks of [`CHUNK_LINES`], one kind per chunk.
#[derive(Clone)]
struct Chunks {
    terminal: String,
    kind: Kind,
    lines: Vec<String>,
    first: u64,
    last: u64,
    /// Where the next chunk's lines began: the first output frame after the
    /// last chunk was cut, and the frame being read now.
    from: Option<([u8; 16], u64)>,
    current: Option<([u8; 16], u64)>,
    out: Vec<(Seen, String)>,
}

impl Chunks {
    fn new(terminal: &str) -> Chunks {
        Chunks {
            terminal: terminal.to_owned(),
            kind: Kind::Committed,
            lines: Vec::new(),
            first: 0,
            last: 0,
            from: None,
            current: None,
            out: Vec::new(),
        }
    }

    /// An output frame at (segment, offset) is about to be rendered.
    fn frame(&mut self, segment: Id, offset: u64) {
        let at = (segment.to_bytes(), offset);
        self.current = Some(at);
        if self.from.is_none() {
            self.from = Some(at);
        }
    }

    /// Preserve ordinary rendered text and verify any older rows scrolled off.
    fn rendered(&mut self, texts: &mut Vec<Text>, start: &mut Option<ScreenStart>, at: u64) {
        for text in texts.drain(..) {
            if start.as_mut().is_some_and(|start| !start.scrolled(&text)) {
                *start = None;
            }
            self.add(&text, at);
        }
    }

    /// Add new rows only when all the earlier ones are accounted for.
    fn command_screen(&mut self, start: ScreenStart, after: &[Text], at: u64) {
        let mut lines = screen_lines(after);
        if start.at >= at
            || !start
                .lines
                .iter()
                .all(|old| lines.next() == Some(old.as_str()))
        {
            return;
        }
        let text = lines.collect::<Vec<_>>().join("\n");
        if !text.is_empty() {
            self.out.push((
                Seen {
                    terminal: self.terminal.clone(),
                    kind: COMMAND_SCREEN.into(),
                    first_unix_ns: start.at,
                    last_unix_ns: at,
                    from: Some(start.from),
                    to: self.current,
                },
                text,
            ));
        }
    }

    fn add(&mut self, t: &Text, at: u64) {
        if t.kind != self.kind {
            self.flush(self.lines.len());
            self.kind = t.kind;
        }
        for line in t.text.lines() {
            if self.lines.is_empty() {
                self.first = at;
            }
            self.lines.push(line.to_owned());
            self.last = at;
            if self.lines.len() == CHUNK_LINES {
                self.flush(CHUNK_LINES);
            }
        }
        // A snapshot is a whole screen: it never shares a chunk.
        if t.kind != Kind::Committed {
            self.flush(self.lines.len());
        }
    }

    fn flush(&mut self, n: usize) {
        let part: Vec<String> = self.lines.drain(..n).collect();
        let text = part.join("\n");
        if text.trim().is_empty() {
            return;
        }
        let kind = match self.kind {
            Kind::Committed => "committed",
            Kind::AlternateScreen => crate::textlog::ALTERNATE_SCREEN,
            Kind::Screen => "screen",
        };
        self.out.push((
            Seen {
                terminal: self.terminal.clone(),
                kind: kind.to_owned(),
                first_unix_ns: self.first,
                last_unix_ns: self.last,
                from: self.from,
                to: self.current,
            },
            text,
        ));
        // Lines still to come may have been printed by the current frame.
        self.from = self.current;
    }

    fn finish(mut self) -> Vec<(Seen, String)> {
        self.flush(self.lines.len());
        self.out
    }
}
#[cfg(test)]
mod tests {
    use super::*;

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
            ..StoreHit::default()
        };
        let replay = &SearchResult::from(hit.clone()).json()["replay"];
        assert_eq!(replay["segment"], range);
        assert_eq!(replay["offset"], 42);
        assert!(replay["command"].as_str().unwrap().contains("--from 42"));

        let expired = SearchResult::from(StoreHit {
            raw_expired: true,
            ..hit
        })
        .json();
        assert_eq!(expired["replay"], json!({ "status": "expired" }));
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
        assert_ne!(restored.made.get(&a), original.made.get(&a));
        assert_eq!(restored.in_force.get(&b), original.in_force.get(&b));
        assert_eq!(
            restored.in_force.get(&id.to_string()),
            original.in_force.get(&id.to_string())
        );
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
        let partial = render(&terminal, &[before, after], &[Id::from_u128(3)], &[], &[])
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
        assert_eq!(reader.host.facts[&one.to_string()].len(), 1);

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
        assert_eq!(reader.host.facts[&one.to_string()].len(), 2);
        assert_eq!(reader.host.facts[&zero.to_string()].len(), 1);
        assert!(reader.host.released.contains(&one.to_string()));

        // A read names the terminals it said something new about, and no others.
        next.append(&frame(8, exec(18))).expect("frame");
        next.sync().expect("sync");
        let (_, spoken) = reader.read(host.path());
        assert_eq!(spoken, HashSet::from([two.to_string()]));

        // A segment that goes away is not something the daemon does: start again.
        fs::remove_file(&first).expect("remove");
        assert_eq!(
            said(reader.read(host.path()).0),
            said(&host_facts(host.path()))
        );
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

        let once = render(&terminal, std::slice::from_ref(&a), &[], &[], &[]).expect("once");
        assert_eq!(passes.commands, once.commands);
        assert_eq!(once.commands.len(), 1);
        assert_eq!(once.commands[0].exit, Some(0));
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
        let early = s.snapshot(&[]).expect("snapshot");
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

        let once = render(&terminal, &both, &[], &[], &[]).expect("once");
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

    #[test]
    fn committed_lines_fill_chunks_across_harvests_and_snapshots_stand_alone() {
        let mut c = Chunks::new("t");
        let line = |k, s: &str| Text {
            kind: k,
            text: s.to_owned(),
        };
        for i in 0..40 {
            c.add(&line(Kind::Committed, &format!("l{i}")), i);
        }
        c.add(&line(Kind::AlternateScreen, "vim"), 50);
        c.add(&line(Kind::Committed, "after"), 60);
        let out = c.finish();
        let shape: Vec<(&str, usize, u64, u64)> = out
            .iter()
            .map(|(s, t)| {
                (
                    s.kind.as_str(),
                    t.lines().count(),
                    s.first_unix_ns,
                    s.last_unix_ns,
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                ("committed", 32, 0, 31),
                ("committed", 8, 32, 39),
                ("alternate-screen", 1, 50, 50),
                ("committed", 1, 60, 60),
            ]
        );
    }
}
