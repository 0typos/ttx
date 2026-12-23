//! `ttx list` and `ttx list --tree`: the daemon's live picture over its socket.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tonic::transport::{Endpoint, Uri};
use ttx_api::v1::ttxd_client::TtxdClient;
use ttx_api::v1::{GetStorageRequest, ListRunsRequest, Run};
use ttx_api::v1::{
    ListTerminalsRequest, PauseReason, Process, QueueOwnedSpoolRequest, SetTrackingRequest,
    Terminal,
};

use crate::json;

/// Run `f` against the daemon on a fresh connection.
pub(crate) fn with_daemon<T>(
    f: impl AsyncFnOnce(TtxdClient<tonic::transport::Channel>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    daemon_call(None, f)
}

/// `ttx store label <recording> [text...]`: name a recording, or with no
/// text take its name away. `.` is the `ttx shell` this is typed in.
pub fn label(recording: &str, text: &[String]) -> anyhow::Result<()> {
    let last = recording.rsplit('/').next().unwrap_or(recording);
    if let Err(e @ ttx_id::ParseIdError::Legacy(..)) = last.parse::<ttx_id::Id>() {
        anyhow::bail!("{recording}: {e}");
    }
    let recording = match std::env::var("TTX_TERMINAL") {
        // SAFETY: geteuid has no preconditions.
        Ok(here) if recording == "." || *recording == here => {
            // A shell started before the UUID migration still carries its old spelling: only
            // `.` reaches here with it, an old-spelled argument was refused above.
            let here = ttx_id::Id::legacy_token(&here).unwrap_or(here);
            format!("owned/{}/{here}", unsafe { libc::geteuid() })
        }
        _ if recording == "." => anyhow::bail!("`.` names a ttx shell, and this is not one"),
        _ => recording.to_owned(),
    };
    let label = text.join(" ");
    set_label(None, recording.clone(), label.clone()).map_err(crate::json::status)?;
    if label.trim().is_empty() {
        println!("{recording} has no label now");
    } else {
        println!("{recording} is labelled {}", label.trim());
    }
    Ok(())
}

/// `ttx send`'s arguments. The terminal and the keys are one list, so that
/// an option after the terminal reaches the refusal instead of being taken.
#[derive(clap::Args, Debug)]
pub struct SendArgs {
    /// How long to wait for the terminal to be clear, in seconds: up to 30; 5 for root's
    /// keys, 10 for a line or --raw unless given.
    #[arg(long, value_name = "SECS")]
    pub wait: Option<f64>,
    /// Root: start a ttx shell on the terminal (ptsN or id) instead of typing keys.
    #[arg(long, conflicts_with_all = ["line", "keys"])]
    pub wrap: bool,
    /// A line at a clear shell prompt: the default, accepted.
    #[arg(long, hide = true)]
    pub line: bool,
    /// Keys instead of a line, through the session's rules (w): \r, \n, \t, \e, \\ and \xNN
    /// escapes.
    #[arg(long, conflicts_with_all = ["line", "wrap", "keys"])]
    pub raw: bool,
    /// Root: type keys into any running terminal (ptsN or id); \r is return, one at the end.
    #[arg(long, conflicts_with = "line")]
    pub keys: bool,
    /// One JSON object saying what was handed over, for scripts (docs/api.md).
    #[arg(short, long)]
    pub json: bool,
    /// The session's name or id, then the line (--raw: the keys). With --keys: the
    /// terminal, then the keys; with --wrap, the terminal alone.
    #[arg(
        required = true,
        value_name = "TARGET INPUT",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    pub words: Vec<String>,
}

/// `ttx send SESSION LINE`: a line at the session's clear prompt, typed by its owner at
/// their `ttx shell` or with the holder's token or key (decisions 54, 56); `ttx send --raw
/// SESSION KEYS`: keys, `w`. `ttx send --keys [--wait SECS] <ptsN | terminal id> <keys...>`:
/// root has the daemon type keys into a running `ttx shell`. One return at most, and
/// last: what follows a return would be read by whatever runs next.
pub fn send(args: SendArgs) -> anyhow::Result<()> {
    const USAGE: &str = "usage: sudo ttx send --keys [--wait SECS] <ptsN | terminal id> <keys...> | sudo ttx send --wrap <ptsN | terminal id>   (\\r is return, one a time; `ttx list` shows terminals; --wrap starts a ttx shell there)";
    let root = args.keys || args.wrap;
    // A line or keys through the proxy: its queue checks --wait and caps it.
    if let Some(secs) = args.wait.filter(|_| root) {
        anyhow::ensure!(
            secs > 0.0 && secs <= 30.0,
            "--wait takes more than 0, up to 30 seconds"
        );
    }
    // Root typed keys with a bare `ttx send` before it took a line (decision 54); a line
    // is the session's owner's or a holder's, sent without sudo.
    // SAFETY: geteuid only reads the caller's id.
    if !root && unsafe { libc::geteuid() } == 0 {
        return Err(json::refused(
            "usage",
            "root types keys into a terminal with `sudo ttx send --keys TERMINAL KEYS`; \
             a line is typed without sudo: `ttx send SESSION LINE`",
        ));
    }
    if !root {
        const LINE: &str = "usage: ttx send [--wait SECS] SESSION [--] LINE   (yours on sudo's prompt, or with TTX_TOKEN, or an issuer's secret in TTX_ISSUER_FILE or TTX_ISSUER; after `--` the line may start with '-')";
        const RAW: &str = "usage: ttx send --raw [--wait SECS] SESSION [--] KEYS   (yours on sudo's prompt, or with a TTX_TOKEN holding w; \\r, \\n, \\t, \\e, \\\\ and \\xNN escapes; after `--` the keys may start with '-')";
        let usage = if args.raw { RAW } else { LINE };
        let (target, text) = match args.words.as_slice() {
            [target, dashes, text @ ..] if dashes == "--" => (target, text),
            // An option after the session would be typed into it.
            [target, text @ ..]
                if !text.first().is_some_and(|word| {
                    word.starts_with("--") || matches!(word.as_str(), "-h" | "-j")
                }) =>
            {
                (target, text)
            }
            _ => return Err(json::refused("usage", usage)),
        };
        if target.starts_with('-') || text.is_empty() {
            return Err(json::refused("usage", usage));
        }
        let sent = if args.raw {
            crate::submit::send_raw(target, text, args.wait)?
        } else {
            crate::submit::send_line(target, text, args.wait)?
        };
        if args.json {
            let mode = if args.raw { "raw" } else { "line" };
            crate::json::print("ttx.send/2", sent.json(mode))?;
        }
        return Ok(());
    }
    let wait_ms = args.wait.map_or(5000, |secs| (secs * 1000.0) as u32);
    // `--wrap`: start a `ttx shell` there, so that grants can be issued for
    // the terminal and what holders type goes through the shell's own rules.
    // The path is typed into someone's shell, and the shell it starts can be
    // granted only if it is the daemon's own ttx: an installed one, then.
    let wrap = std::env::current_exe()
        .ok()
        .and_then(|ttx| ttx.to_str().map(str::to_owned))
        .filter(|ttx| matches!(ttx.as_str(), "/usr/bin/ttx" | "/usr/local/bin/ttx"))
        .map(|ttx| format!("{ttx} shell\\r"));
    let (terminal, keys) = match (args.wrap, args.words.as_slice()) {
        (true, [_]) if wrap.is_none() => {
            anyhow::bail!("--wrap needs the installed ttx (/usr/bin/ttx or /usr/local/bin/ttx)")
        }
        (true, [terminal]) => (terminal, wrap.as_slice()),
        (false, [terminal, keys @ ..]) => (terminal, keys),
        _ => return Err(json::refused("usage", USAGE)),
    };
    // An option after the terminal would be typed into it.
    if keys.is_empty()
        || terminal.starts_with('-')
        || keys[0].starts_with("--")
        || matches!(keys[0].as_str(), "-h" | "-j")
    {
        return Err(json::refused("usage", USAGE));
    }
    let keys = crate::submit::unescape(&keys.join(" "))?;
    if keys.is_empty() {
        return Err(crate::json::refused("usage", "no keys to send"));
    }
    anyhow::ensure!(
        keys.iter()
            .position(|b| *b == b'\r' || *b == b'\n')
            .is_none_or(|at| at + 1 == keys.len()),
        "send one line at a time: keys end at their first return"
    );
    let sent = keys.len();
    // One connection for the lookup and the keys: through sudo, one prompt.
    let (target, queued) = with_daemon(async move |mut client| {
        let terminal = terminal_id_on(&mut client, terminal).await?;
        let request = ttx_api::v1::SendInputRequest {
            terminal: terminal.clone(),
            data: keys,
            wait_ms,
            ..Default::default()
        };
        let reply = client
            .send_input(request)
            .await
            .map_err(crate::json::status)?;
        // A daemon from before the count existed sends none: it typed all or refused.
        let queued = reply
            .into_inner()
            .queued
            .map_or(sent, |queued| queued as usize);
        Ok((terminal, queued))
    })?;
    anyhow::ensure!(
        queued == sent,
        "only {queued} of {sent} bytes were handed to the terminal"
    );
    if args.json {
        let target = <[u8; 16]>::try_from(target.as_slice())
            .map(ttx_id::Id::from_bytes)
            .context("the daemon's terminal id")?;
        let sent = crate::submit::Sent {
            target,
            bytes: sent,
            via: "root",
        };
        return crate::json::print("ttx.send/2", sent.json("keys"));
    }
    println!("handed {sent} bytes to the terminal");
    Ok(())
}

/// The id of the running terminal named `ptsN` or by its id.
pub(crate) fn terminal_id(terminal: &str) -> anyhow::Result<Vec<u8>> {
    with_daemon(async |mut client| terminal_id_on(&mut client, terminal).await)
}

/// [`terminal_id`], asked on a connection already made.
async fn terminal_id_on(
    client: &mut TtxdClient<tonic::transport::Channel>,
    terminal: &str,
) -> anyhow::Result<Vec<u8>> {
    match terminal.strip_prefix("pts").map(str::parse::<i32>) {
        Some(Ok(index)) => {
            let terminals = client
                .list_terminals(ListTerminalsRequest::default())
                .await
                .context("list terminals")?
                .into_inner()
                .terminals;
            let mut found = terminals.into_iter().filter(|t| t.index == index);
            let one = found
                .next()
                .ok_or_else(|| json::refused("not_found", format!("no terminal pts{index}")))?;
            anyhow::ensure!(
                found.next().is_none(),
                "several terminals are pts{index}: name one by its id"
            );
            anyhow::ensure!(!one.id.is_empty(), "pts{index} has produced no output yet");
            Ok(one.id)
        }
        _ => Ok(terminal
            .parse::<ttx_id::Id>()
            .map_err(|e| anyhow::anyhow!("{terminal}: {e}"))?
            .to_bytes()
            .to_vec()),
    }
}

/// Mark a recording or one of its commands, or with `clear` take its mark away.
pub fn mark(
    recording: String,
    verb: &str,
    level: Option<String>,
    command: Option<String>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        verb != "clear" || level.is_none(),
        "clear takes no level: it takes the mark away"
    );
    let what = match &command {
        Some(command) => format!("{recording} command {command}"),
        None => recording.clone(),
    };
    let request = ttx_api::v1::SetMarkRequest {
        recording,
        command: command.unwrap_or_default(),
        verb: if verb == "clear" { "" } else { verb }.to_owned(),
        level: level.unwrap_or_default(),
    };
    daemon_call(None, async move |mut client| {
        Ok(client.set_mark(request).await.map(|_| ()))
    })?
    .map_err(crate::json::status)?;
    match verb {
        "clear" => println!("{what} has no mark now"),
        verb => {
            println!("{what} is marked to {verb}; nothing is removed or kept by a mark yet");
        }
    }
    Ok(())
}

/// Remove what one command of a run wrote: the daemon is asked which command of the run
/// the id names to the kernel, then to remove its output.
pub fn remove(recording: String, command: &str) -> anyhow::Result<()> {
    let id: ttx_id::Id = command
        .parse()
        .map_err(|e| anyhow::anyhow!("{command}: {e}"))?;
    let listed = crate::ingest::list_store(ttx_api::v1::ListStoreCommandsRequest {
        limit: 1,
        recording: Some(recording.clone()),
        command_id: Some(id.to_bytes().to_vec()),
        ..Default::default()
    })?;
    let cid = listed
        .commands
        .iter()
        .find(|c| c.id == id.to_bytes())
        .and_then(|c| c.cid)
        .with_context(|| format!("{recording} holds no command {id} of a run"))?;
    let request = ttx_api::v1::RemoveOutputRequest {
        recording: recording.clone(),
        cid,
    };
    daemon_call(None, async move |mut client| {
        Ok(client.remove_output(request).await.map(|_| ()))
    })?
    .map_err(crate::json::status)?;
    println!("what command {id} of {recording} wrote is removed");
    Ok(())
}

/// List the marks the daemon holds on the caller's recordings.
pub fn marks() -> anyhow::Result<()> {
    let reply = daemon_call(None, async move |mut client| {
        Ok(client
            .list_marks(ttx_api::v1::ListMarksRequest {})
            .await
            .map(tonic::Response::into_inner))
    })?
    .map_err(crate::json::status)?;
    if reply.marks.is_empty() {
        println!("nothing is marked");
    }
    for mark in reply.marks {
        let command = if mark.command.is_empty() {
            String::new()
        } else {
            format!(" command {}", clean(&mark.command))
        };
        println!(
            "{}{command}  {} {}  by uid {}",
            clean(&mark.recording),
            clean(&mark.verb),
            clean(&mark.level),
            mark.uid
        );
    }
    Ok(())
}

/// Ask the daemon to have its indexer list `recording` again; every recording, with none.
pub fn recheck(recording: Option<String>) -> anyhow::Result<()> {
    let recording = recording.unwrap_or_default();
    let named = recording.clone();
    daemon_call(None, async move |mut client| {
        Ok(client
            .recheck_index(ttx_api::v1::RecheckIndexRequest { recording })
            .await
            .map(|_| ()))
    })?
    .map_err(crate::json::status)?;
    if named.is_empty() {
        println!("the indexer lists every recording again: allow one slow pass");
    } else {
        println!("the indexer lists {} again", clean(&named));
    }
    Ok(())
}

/// Ask the daemon to label a recording.
fn set_label(
    deadline: Option<Duration>,
    recording: String,
    label: String,
) -> Result<(), tonic::Status> {
    daemon_call(deadline, async move |mut client| {
        Ok(client
            .set_label(ttx_api::v1::SetLabelRequest { recording, label })
            .await
            .map(|_| ()))
    })
    .unwrap_or_else(|error| Err(tonic::Status::unavailable(format!("{error:#}"))))
}

/// Name a starting shell's recording. The daemon asks this proxy which
/// recording it makes, so this runs beside the proxy's loop, and tries
/// again for a while: the daemon may be starting too. It says nothing, as
/// the terminal now belongs to the shell.
pub(crate) fn label_at_launch(recording: String, label: String) {
    std::thread::spawn(move || {
        for wait in [0, 300, 1000, 3000, 10_000, 30_000] {
            std::thread::sleep(Duration::from_millis(wait));
            let tried = set_label(
                Some(Duration::from_secs(5)),
                recording.clone(),
                label.clone(),
            );
            // An answer that another try cannot change ends the tries.
            if !matches!(&tried, Err(status) if matches!(status.code(), tonic::Code::Unavailable | tonic::Code::FailedPrecondition | tonic::Code::PermissionDenied))
            {
                return;
            }
        }
    });
}

/// Print effective retention targets and the daemon's last storage sample.
pub fn storage(json: bool) -> anyhow::Result<()> {
    let storage = with_daemon(async |mut client| {
        Ok(client
            .get_storage(GetStorageRequest {})
            .await
            .map_err(crate::json::status)?
            .into_inner())
    })?;
    if json {
        crate::json::print("ttx.store.status/1", storage_fields(Some(&storage)))?;
    } else {
        print!("{}", storage_text(&storage, now_unix_ns()));
    }
    Ok(())
}

/// `ttx store status` for a person: what each kind holds against its limits. Unknown is
/// `-` (the daemon has not sampled yet). A zero cap or age is `no limit`, but a zero
/// output cap is `off`: no output is kept.
fn storage_text(s: &ttx_api::v1::StorageStatus, now_unix_ns: u64) -> String {
    let or_dash = |v: &str| {
        if v.is_empty() {
            "-".to_owned()
        } else {
            clean(v)
        }
    };
    let used = |n: Option<u64>| n.map_or_else(|| "-".to_owned(), human);
    let limit = |n: u64| {
        if n == 0 {
            "no limit".to_owned()
        } else {
            human(n)
        }
    };
    let age = |secs: u64| match secs {
        0 => "no limit".to_owned(),
        s if s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s % 3600 == 0 => format!("{}h", s / 3600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    };
    let mut text = format!(
        "data {}  level {}  typing {}  indexer {}\n{:<8} {:>10} {:>10}  MAX AGE\n",
        or_dash(&s.data_dir),
        or_dash(&s.level),
        if s.input { "on" } else { "off" },
        or_dash(s.indexer.as_deref().unwrap_or_default()),
        "",
        "USED",
        "CAP",
    );
    for (kind, bytes, cap, max_age) in [
        (
            "shells",
            s.shells_bytes,
            s.shells_cap_bytes,
            s.shells_max_age_secs,
        ),
        ("ptys", s.ptys_bytes, s.ptys_cap_bytes, s.ptys_max_age_secs),
        (
            "pipes",
            s.pipes_bytes,
            s.pipes_cap_bytes,
            s.pipes_max_age_secs,
        ),
    ] {
        text += &format!(
            "{kind:<8} {:>10} {:>10}  {}\n",
            used(bytes),
            limit(cap),
            age(max_age)
        );
    }
    text += &format!(
        "{:<8} {:>10} {:>10}\n{:<8} {:>10} {:>10}\n{:<8} {:>10} {:>10}",
        "raw",
        used(s.raw_bytes),
        limit(s.raw_cap_bytes),
        "text",
        used(s.text_bytes),
        limit(s.text_cap_bytes),
        "output",
        used(s.output_bytes),
        if s.output_cap_bytes == 0 {
            "off".to_owned()
        } else {
            human(s.output_cap_bytes)
        },
    );
    if s.output_max_bytes > 0 {
        text += &format!("  ({} kept per destination)", human(s.output_max_bytes));
    }
    text += &format!(
        "\nfilesystem {} free of {}\n",
        used(s.filesystem_available_bytes),
        used(s.filesystem_total_bytes)
    );
    if let Some(disk) = &s.disk {
        text += &format!("\n{:<10} {:>10}\n", "", "ON DISK");
        for (part, bytes) in disk_parts(disk) {
            text += &format!("{part:<10} {:>10}\n", used(bytes));
        }
        text += &format!(
            "{:<10} {:>10}  (oldest figure {} old)\n",
            "total",
            used(disk_total(disk)),
            disk_age(disk, now_unix_ns)
        );
    }
    text
}

/// The parts of the store on disk, as a person is told them.
pub(crate) fn disk_parts(disk: &ttx_api::v1::DiskUsage) -> [(&'static str, Option<u64>); 6] {
    [
        ("recordings", disk.recordings_bytes),
        ("text", disk.text_bytes),
        ("output", disk.output_bytes),
        ("index", disk.index_bytes),
        ("host log", disk.host_log_bytes),
        ("other", disk.other_bytes),
    ]
}

/// What the whole store takes on disk, unknown while any part of it is.
pub(crate) fn disk_total(disk: &ttx_api::v1::DiskUsage) -> Option<u64> {
    disk_parts(disk).into_iter().map(|(_, bytes)| bytes).sum()
}

/// How old the figure measured longest ago is.
pub(crate) fn disk_age(disk: &ttx_api::v1::DiskUsage, now_unix_ns: u64) -> String {
    age(now_unix_ns.saturating_sub(disk.oldest_unix_ns) / 1_000_000_000)
}

fn disk_json(disk: &ttx_api::v1::DiskUsage) -> serde_json::Value {
    serde_json::json!({
        "total_bytes": disk_total(disk),
        "recordings_bytes": disk.recordings_bytes,
        "text_bytes": disk.text_bytes,
        "output_bytes": disk.output_bytes,
        "index_bytes": disk.index_bytes,
        "host_log_bytes": disk.host_log_bytes,
        "other_bytes": disk.other_bytes,
        "oldest": crate::json::time(disk.oldest_unix_ns),
    })
}

/// Bytes in binary units, one decimal past a KiB. The unit is chosen after rounding,
/// so just under a MiB reads `1.0 MiB`, not `1024.0 KiB`; EiB holds any u64.
pub(crate) fn human(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut n = bytes as f64 / 1024.0;
    let mut unit = 0;
    while (n * 10.0).round() >= 10240.0 && unit < UNITS.len() - 1 {
        n /= 1024.0;
        unit += 1;
    }
    format!("{n:.1} {}", UNITS[unit])
}

/// `ttx store status --json`'s fields (and `ttx status`'s storage): sizes and ages as
/// numbers, every one null when unknown or with no sample at all.
pub(crate) fn storage_fields(s: Option<&ttx_api::v1::StorageStatus>) -> serde_json::Value {
    use crate::json::text;
    let n = |f: fn(&ttx_api::v1::StorageStatus) -> u64| s.map(f);
    let o = |f: fn(&ttx_api::v1::StorageStatus) -> Option<u64>| s.and_then(f);
    serde_json::json!({
        "data_dir": s.map(|s| text(&s.data_dir)),
        "level": s.map(|s| text(&s.level)),
        "input": s.map(|s| s.input),
        "indexer": s.and_then(|s| s.indexer.clone()),
        "pin_dir": s.and_then(|s| s.pin_dir.clone()),
        "relay_commands": s.map(|s| s.relay_commands.clone()),
        "interactive_programs": s.map(|s| s.interactive_programs.clone()),
        "raw_bytes": o(|s| s.raw_bytes),
        "raw_cap_bytes": n(|s| s.raw_cap_bytes),
        "text_bytes": o(|s| s.text_bytes),
        "text_cap_bytes": n(|s| s.text_cap_bytes),
        "output_bytes": o(|s| s.output_bytes),
        "output_cap_bytes": n(|s| s.output_cap_bytes),
        "output_max_bytes": n(|s| s.output_max_bytes),
        "shells_bytes": o(|s| s.shells_bytes),
        "shells_cap_bytes": n(|s| s.shells_cap_bytes),
        "shells_max_age_secs": n(|s| s.shells_max_age_secs),
        "ptys_bytes": o(|s| s.ptys_bytes),
        "ptys_cap_bytes": n(|s| s.ptys_cap_bytes),
        "ptys_max_age_secs": n(|s| s.ptys_max_age_secs),
        "pipes_bytes": o(|s| s.pipes_bytes),
        "pipes_cap_bytes": n(|s| s.pipes_cap_bytes),
        "pipes_max_age_secs": n(|s| s.pipes_max_age_secs),
        "filesystem_available_bytes": o(|s| s.filesystem_available_bytes),
        "filesystem_total_bytes": o(|s| s.filesystem_total_bytes),
        "disk": s.and_then(|s| s.disk.as_ref()).map(disk_json),
        "capture": s.and_then(|s| s.capture.as_ref()).map(capture_json),
        "restart": s.and_then(|s| s.restart.as_ref()).map(restart_json),
        "index_progress": s.and_then(|s| s.index_progress.as_ref()).map(progress_json),
        "service": s.and_then(|s| s.service.as_ref()).map(service_json),
        "sampled": s.map_or(serde_json::Value::Null, |s| crate::json::time(s.sampled_unix_ns)),
    })
}

fn restart_json(r: &ttx_api::v1::RecorderRestart) -> serde_json::Value {
    serde_json::json!({
        "pid": r.pid,
        "byte_map": r.byte_map,
        "clean_stop": r.clean_stop,
        "took_over": r.took_over,
        "offered": r.offered,
        "resumed": r.resumed,
    })
}

fn progress_json(p: &ttx_api::v1::IndexProgress) -> serde_json::Value {
    serde_json::json!({
        "started_ms": p.started_ms,
        "completed_ms": p.completed_ms,
        "duration_ms": p.duration_ms,
        "retrying": p.retrying,
    })
}

fn service_json(s: &ttx_api::v1::ServiceUsage) -> serde_json::Value {
    serde_json::json!({
        "cpu_millicores": s.cpu_millicores,
        "memory_bytes": s.memory_bytes,
        "anon_bytes": s.anon_bytes,
        "file_bytes": s.file_bytes,
        "reclaimable_slab_bytes": s.reclaimable_slab_bytes,
        "memory_high_bytes": s.memory_high_bytes,
        "high_events": s.high_events,
    })
}

fn capture_json(c: &ttx_api::v1::CaptureWindow) -> serde_json::Value {
    serde_json::json!({
        "boot": c.boot,
        "byte_map": c.byte_map,
        "object": c.object,
        "from_ms": c.from_ms,
        "to_ms": c.to_ms,
        "pty_calls": c.pty_calls,
        "untracked_calls": c.untracked_calls,
        "incomplete_calls": c.incomplete_calls,
        "missing_pty_bytes": c.missing_pty_bytes,
        "lost_metadata": c.lost_metadata,
        "lost_arguments": c.lost_arguments,
        "unfollowed_commands": c.unfollowed_commands,
        "lost_output_records": c.lost_output_records,
        "missing_output_bytes": c.missing_output_bytes,
        "limited_output_bytes": c.limited_output_bytes,
        "output_ceiling_bytes": c.output_ceiling_bytes,
        "output_rate_bytes": c.output_rate_bytes,
        "output_write_limit_bytes": c.output_write_limit_bytes,
        "output_contention_bytes": c.output_contention_bytes,
        "skipped_records": c.skipped_records,
        "acknowledged_cursor": c.acknowledged_cursor.map(|v| v.to_string()),
        "synced_ms": c.synced_ms,
    })
}

/// The dashboard's storage: decimal strings, so a browser round-trips any u64 cap exactly.
pub fn storage_json(storage: ttx_api::v1::StorageStatus) -> serde_json::Value {
    serde_json::json!({
        "data_dir": storage.data_dir,
        "capture": storage.capture.as_ref().map(capture_json),
        "restart": storage.restart.as_ref().map(restart_json),
        "index_progress": storage.index_progress.as_ref().map(progress_json),
        "service": storage.service.as_ref().map(service_json),
        "disk": storage.disk.as_ref().map(disk_json),
        "raw_cap_bytes": storage.raw_cap_bytes.to_string(),
        "text_cap_bytes": storage.text_cap_bytes.to_string(),
        "raw_bytes": storage.raw_bytes.map(|n| n.to_string()),
        "text_bytes": storage.text_bytes.map(|n| n.to_string()),
        "output_max_bytes": storage.output_max_bytes.to_string(),
        "output_cap_bytes": storage.output_cap_bytes.to_string(),
        "output_bytes": storage.output_bytes.map(|n| n.to_string()),
        "shells_cap_bytes": storage.shells_cap_bytes.to_string(),
        "ptys_cap_bytes": storage.ptys_cap_bytes.to_string(),
        "pipes_cap_bytes": storage.pipes_cap_bytes.to_string(),
        "shells_max_age_secs": storage.shells_max_age_secs.to_string(),
        "ptys_max_age_secs": storage.ptys_max_age_secs.to_string(),
        "pipes_max_age_secs": storage.pipes_max_age_secs.to_string(),
        "shells_bytes": storage.shells_bytes.map(|n| n.to_string()),
        "ptys_bytes": storage.ptys_bytes.map(|n| n.to_string()),
        "pipes_bytes": storage.pipes_bytes.map(|n| n.to_string()),
        "filesystem_available_bytes": storage.filesystem_available_bytes.map(|n| n.to_string()),
        "filesystem_total_bytes": storage.filesystem_total_bytes.map(|n| n.to_string()),
        "sampled_unix_ns": (storage.sampled_unix_ns != 0).then(|| storage.sampled_unix_ns.to_string()),
        "pin_dir": storage.pin_dir,
        "indexer": storage.indexer,
        "relay_commands": storage.relay_commands,
        "interactive_programs": storage.interactive_programs,
        "level": storage.level,
        "input": storage.input,
    })
}

/// The optional bearer grant. A malformed value must not broaden the request.
pub(crate) fn optional_grant() -> anyhow::Result<Option<String>> {
    std::env::var_os("TTX_TOKEN")
        .map(|token| {
            token
                .into_string()
                .map_err(|_| anyhow::anyhow!("TTX_TOKEN is not valid UTF-8"))
        })
        .transpose()
}

/// Ask a live daemon to keep the spool open after this proxy exits.
pub(crate) fn hand_off_spool(spool: &File) {
    let _ = daemon_call(Some(Duration::from_millis(250)), async |mut client| {
        client
            .queue_owned_spool(QueueOwnedSpoolRequest {
                fd: Some(spool.as_raw_fd() as u32),
            })
            .await?;
        Ok(())
    });
}

/// Run the whole Unix-socket call, optionally with a deadline.
pub(crate) fn daemon_call<T>(
    deadline: Option<Duration>,
    f: impl AsyncFnOnce(TtxdClient<tonic::transport::Channel>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let call = async { f(connect().await?).await };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let result = match deadline {
                Some(deadline) => tokio::time::timeout(deadline, call).await?,
                None => call.await,
            };
            // A connection through a sudo that failed ends as a transport error: say why.
            match result {
                Err(error) => Err(crate::relay::held_failure().await.unwrap_or(error)),
                ok => ok,
            }
        })
}

/// Create a lazy-reconnecting tonic client for the daemon's Unix socket.
/// Multiplexes concurrent RPCs over a single HTTP/2 connection and reconnects
/// automatically across daemon restarts.
pub fn connect_lazy() -> anyhow::Result<TtxdClient<tonic::transport::Channel>> {
    let endpoint = Endpoint::try_from("http://ttxd")?;
    let path = ttx_api::socket_path();
    let channel = endpoint.connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
        let path = path.clone();
        async move { UnixStream::connect(path).await.map(TokioIo::new) }
    }));
    Ok(TtxdClient::new(channel))
}

/// Connect to the daemon's Unix socket from an existing Tokio runtime.
pub async fn connect() -> anyhow::Result<TtxdClient<tonic::transport::Channel>> {
    // The URI is required by tonic. All connections go to the Unix socket.
    let endpoint = Endpoint::try_from("http://ttxd")?;
    if let Some(target) = crate::relay::next() {
        match crate::relay::spawn(&target) {
            Ok(mut relay) => {
                relay.ready().await?;
                let crate::relay::Relay { io, sudo } = relay;
                crate::relay::hold(sudo);
                // The relay is one connection: made once, never again.
                let relay = std::sync::Mutex::new(Some(io));
                let channel = endpoint
                    .connect_with_connector(tower::service_fn(move |_: Uri| {
                        let relay = relay.lock().ok().and_then(|mut relay| relay.take());
                        async move {
                            relay
                                .map(TokioIo::new)
                                .ok_or_else(|| std::io::Error::other("the sudo relay is spent"))
                        }
                    }))
                    .await
                    .context("connect to ttxd through sudo")?;
                return Ok(TtxdClient::new(channel));
            }
            // Without sudo the command meets the daemon's own refusal.
            Err(error) => eprintln!("ttx: could not run sudo: {error}"),
        }
    }
    let path = ttx_api::socket_path();
    let channel = endpoint
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let path = path.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await
        .with_context(|| format!("connect to ttxd at {}", ttx_api::socket_path().display()))?;
    Ok(TtxdClient::new(channel))
}

/// Live terminals and open runs fetched concurrently on a single daemon connection.
fn fetch_live() -> anyhow::Result<(Vec<Terminal>, Vec<Run>)> {
    with_daemon(async |mut terminals_client| {
        let mut runs_client = terminals_client.clone();
        let terminals = async {
            let reply = terminals_client
                .list_terminals(ListTerminalsRequest::default())
                .await
                .context("list terminals")?;
            Ok::<_, anyhow::Error>(reply.into_inner().terminals)
        };
        let runs = async {
            match runs_client.list_runs(ListRunsRequest::default()).await {
                Ok(reply) => Ok(reply.into_inner().runs),
                Err(status) if status.code() == tonic::Code::Unimplemented => Ok(Vec::new()),
                Err(status) => Err(anyhow::Error::from(status).context("list runs")),
            }
        };
        tokio::try_join!(terminals, runs)
    })
}

/// A change of capture: `ttx capture untrack`, `track`, `pause`, `resume`, and
/// `ttx private`'s own untrack.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Untrack,
    Track,
    Pause,
    Resume,
    Private,
}

/// `ttx capture track|untrack|resume`'s arguments.
#[derive(clap::Args, Debug)]
pub struct TrackArgs {
    /// `ptsN` first names a terminal (default: your own); the rest is the reason.
    #[arg(value_name = "PTSN REASON", trailing_var_arg = true)]
    pub words: Vec<String>,
}

/// `ttx capture pause`'s arguments.
#[derive(clap::Args, Debug)]
pub struct PauseArgs {
    /// Resume by itself after this long: 90s, 10m, 1h, or seconds.
    #[arg(long = "for", value_name = "DURATION", value_parser = crate::grant::period)]
    pub for_secs: Option<u32>,
    /// `ptsN` first names a terminal (default: your own); the rest is the reason.
    #[arg(value_name = "PTSN REASON", trailing_var_arg = true)]
    pub words: Vec<String>,
}

/// `ttx capture untrack|pause [ptsN] [reason...]` and `track|resume
/// [ptsN]`: stop or resume capture of a terminal, the caller's own by
/// default. A pause `for_secs` long (not 0) is resumed by the daemon when
/// the time is up.
pub fn set_tracking(change: Change, for_secs: u32, args: &[String]) -> anyhow::Result<()> {
    let tracked = matches!(change, Change::Track | Change::Resume);
    let private = change == Change::Private;
    let pause = matches!(change, Change::Pause | Change::Resume);
    // Only `ptsN` names a terminal: a bare number may begin the reason.
    let (index, reason) = match args
        .first()
        .and_then(|a| a.strip_prefix("pts"))
        .and_then(|n| n.parse::<i32>().ok())
    {
        Some(i) => (i, &args[1..]),
        None => (-1, args),
    };
    let reason = reason.join(" ");
    let changed = with_daemon(async |mut c| {
        let reply = c
            .set_tracking(SetTrackingRequest {
                index,
                tracked,
                reason,
                private,
                pause,
                for_secs,
                hold: false,
            })
            .await
            .map_err(crate::json::status)?;
        Ok(reply.into_inner().changed)
    })?;
    let verb = match change {
        Change::Track => "tracked again",
        Change::Resume => "resumed",
        Change::Pause => "paused",
        Change::Untrack | Change::Private => "untracked",
    };
    let names: Vec<String> = changed.iter().map(|i| format!("pts{i}")).collect();
    eprintln!("ttx: {} {verb}", names.join(", "));
    if changed.len() > 1 {
        eprintln!("ttx: (the others relay the same screen)");
    }
    Ok(())
}

/// Show or set what is recorded, and whether terminals may be typed into.
pub fn level(level: Option<String>, input: Option<bool>) -> anyhow::Result<()> {
    let request = ttx_api::v1::SetLevelRequest { level, input };
    let reply = with_daemon(async move |mut c| {
        Ok(c.set_level(request)
            .await
            .map_err(crate::json::status)?
            .into_inner())
    })?;
    for note in &reply.notes {
        println!("{note}");
    }
    println!(
        "level {}: {}{}",
        reply.level,
        level_meaning(&reply.level),
        if reply.detached {
            " (kernel recording hooks detached)"
        } else {
            ""
        }
    );
    println!(
        "typing into terminals that are not a ttx shell: {}",
        if reply.input { "on" } else { "off" }
    );
    Ok(())
}

/// `ttx rule list`: root's rules, as the daemon holds them.
pub fn rules() -> anyhow::Result<()> {
    let reply = with_daemon(async move |mut c| {
        Ok(c.list_rules(ttx_api::v1::ListRulesRequest {})
            .await
            .map_err(crate::json::status)?
            .into_inner())
    })?;
    if reply.rules.is_empty() {
        println!("no rules: everything is recorded as the level says");
    }
    for line in &reply.rules {
        println!("{line}");
    }
    Ok(())
}

/// What a recording level records, in a person's words.
pub(crate) fn level_meaning(level: &str) -> &'static str {
    match level {
        "pipes" => "every terminal, and commands without one with what they write",
        "ptys" => "every terminal",
        _ => "only ttx shell sessions",
    }
}

/// `ttx capture mute`'s arguments: a launcher by pid, or a program, or `--list`.
#[derive(clap::Args, Debug)]
pub struct MuteArgs {
    /// Only list the mutes in force.
    #[arg(long)]
    pub list: bool,
    /// Take the mute off instead.
    #[arg(long)]
    pub unmute: bool,
    /// Delete the runs it launched, too.
    #[arg(long)]
    pub delete: bool,
    /// A program, by its name on the PATH or its path: every launcher running it.
    #[arg(long, value_name = "NAME OR PATH")]
    pub program: Option<String>,
    /// A running launcher, by its process id: muted for its life.
    #[arg(required_unless_present_any = ["program", "list"], conflicts_with = "program")]
    pub pid: Option<u32>,
}

/// `ttx capture mute`: stop recording what a launcher starts without a terminal.
pub fn mute(args: MuteArgs) -> anyhow::Result<()> {
    let request = ttx_api::v1::MuteRequest {
        pid: args.pid,
        program: args.program.as_deref().map(program_path).transpose()?,
        unmute: args.unmute,
        delete: args.delete,
        list: args.list,
    };
    let reply = with_daemon(async move |mut c| {
        Ok(c.mute(request)
            .await
            .map_err(crate::json::status)?
            .into_inner())
    })?;
    for note in &reply.notes {
        println!("{note}");
    }
    if !reply.deleted.is_empty() {
        // The store's indexer drops their text and commands at its next pass.
        println!(
            "deleted {} runs: {}",
            reply.deleted.len(),
            reply.deleted.join(" ")
        );
    }
    if reply.muted.is_empty() {
        println!("nothing is muted");
    } else {
        println!("muted:");
        for line in &reply.muted {
            println!("  {line}");
        }
    }
    Ok(())
}

/// A program by its path, or by its name on the PATH.
fn program_path(name: &str) -> anyhow::Result<String> {
    // The daemon's working directory is not this one: a path goes whole.
    if name.contains('/') {
        return std::fs::canonicalize(name)
            .map(|path| path.display().to_string())
            .with_context(|| format!("no program at {name}"));
    }
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
        .map(|found| found.display().to_string())
        .with_context(|| format!("no program {name} on the PATH: give its path"))
}

/// What is typed to go on with `ttx store rebuild-index`.
const REBUILD_WORDS: &str = "rebuild the index";

/// What `ttx store rebuild-index` says before it asks for [`REBUILD_WORDS`].
const REBUILD_ASKS: &str = "\
This removes the search index and reads every recording again.
Kept: every recording, what was deleted, and corrections.
Lost for good: the command journal's position (a subscriber starts over), and
text an open terminal still showed when a version before 2026-12-22 let its
raw recording expire.
The recorder restarts, and search lags as long as a first indexing.
Check the disk first: an index rebuilt on a failing disk is damaged again.
";

/// Whether what was typed is [`REBUILD_WORDS`], with only space around it.
fn rebuild_confirmed(typed: &str) -> bool {
    typed.trim() == REBUILD_WORDS
}

/// `ttx store rebuild-index`: have the daemon remove its search index at a restart and
/// build it again (P100). Said first, and nothing is asked of the daemon until the words
/// are typed: from a terminal or a pipe alike.
pub fn rebuild_index() -> anyhow::Result<()> {
    eprint!("{REBUILD_ASKS}Type \"{REBUILD_WORDS}\" to go on: ");
    let mut typed = String::new();
    std::io::stdin()
        .read_line(&mut typed)
        .context("read the confirmation")?;
    anyhow::ensure!(
        rebuild_confirmed(&typed),
        "nothing was done: \"{REBUILD_WORDS}\" was not typed"
    );
    with_daemon(async |mut client| {
        client
            .rebuild_index(ttx_api::v1::RebuildIndexRequest {})
            .await
            .map_err(crate::json::status)?;
        Ok(())
    })?;
    println!("The recorder is restarting to rebuild the index: `ttx status` shows its progress.");
    Ok(())
}

/// `ttx store delete <terminal id>`: delete a whole owned recording. The
/// daemon removes its copies first (or nothing is removed); then this user's
/// spool and default index, which only they can reach.
pub fn delete(id: &str) -> anyhow::Result<()> {
    let id = id
        .parse::<ttx_id::Id>()
        .map_err(|e| anyhow::anyhow!("{id}: {e}"))?
        .to_string();
    let request = id.clone();
    let removed = with_daemon(async move |mut c| {
        let r = c
            .delete_recording(ttx_api::v1::DeleteRecordingRequest {
                id: request,
                ..Default::default()
            })
            .await
            .map_err(crate::json::status)?;
        Ok(r.into_inner().removed)
    })?;
    let owned = bury_spool(&id)?;
    let forgot = crate::ingest::forget(&id)?;
    if removed.is_empty() {
        eprintln!("ttx: {id} was already deleted from the store");
    } else {
        eprintln!("ttx: deleted {id} from the store");
    }
    if forgot {
        eprintln!("ttx: and from your index");
    }
    // SAFETY: getuid cannot fail.
    if unsafe { libc::getuid() } == 0 {
        eprintln!(
            "ttx: the owner's own spool and index are theirs to delete (`ttx store delete` as them)"
        );
    }
    if removed.len() > 1 {
        eprintln!(
            "ttx: with its pty's observed recording {}",
            removed[1..].join(", ")
        );
    } else if owned {
        eprintln!(
            "ttx: its pty's observed recording was not found (still open, or not yet recorded): \
             run `ttx store delete {id}` again once it has ended"
        );
    }
    eprintln!(
        "ttx: the terminal `ttx shell` ran in showed the same screen: delete its recording too \
         once it ends (`ttx list --tree` shows recording ids); exports and other indexes are not touched"
    );
    Ok(())
}

/// After the store deleted `id`: bury the caller's own spool of it, if there is one. A
/// spool a shell started before the UUID ids still writes keeps its old name.
fn bury_spool(id: &str) -> anyhow::Result<bool> {
    bury_spool_in(&crate::shell::spool_dir()?, id)
}

/// [`bury_spool`] in the spool directory `dir`: whether a spool of `id` was there.
fn bury_spool_in(dir: &std::path::Path, id: &str) -> anyhow::Result<bool> {
    let legacy = id.parse::<ttx_id::Id>().ok().map(ttx_id::Id::to_legacy);
    let spellings: Vec<_> = std::iter::once(id)
        .chain(legacy.as_deref())
        .map(|name| dir.join(name))
        .collect();
    let mut owned = false;
    for (n, spool) in spellings.iter().enumerate() {
        if !spool.is_dir() {
            continue;
        }
        owned = true;
        // SAFETY: getuid cannot fail.
        let uid = unsafe { libc::getuid() };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let other = &spellings[spellings.len() - 1 - n];
        bury_either(spool, other, &format!("deleted by uid {uid} at {now}\n"))
            .with_context(|| format!("delete the spool {}", spool.display()))?;
    }
    Ok(owned)
}

/// Bury `spool`, or `other` if it went (a `ttx` beside this one renamed it to UUID text).
fn bury_either(
    spool: &std::path::Path,
    other: &std::path::Path,
    note: &str,
) -> std::io::Result<()> {
    match ttx_log::tombstone::bury(spool, note) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && other != spool => {
            ttx_log::tombstone::bury(other, note)
        }
        done => done,
    }
}

/// Stream progress for the owner selected by the daemon. A disconnect can
/// leave completed packs in place and must never look like a full success.
pub fn compact(apply: bool, owner_uid: Option<u32>, restore: bool) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    with_daemon(async |mut client| {
        let request = ttx_api::v1::CompactStoreRequest {
            apply,
            owner_uid,
            restore,
        };
        let mut stream = client
            .compact_store(request)
            .await
            .map_err(json::status)?
            .into_inner();
        let interactive = std::io::stderr().is_terminal();
        let mut last_error = String::new();
        while let Some(p) = stream.message().await.map_err(json::status)? {
            if !p.last_error.is_empty() && p.last_error != last_error {
                eprintln!("ttx: {}", p.last_error);
                last_error = p.last_error;
            }
            if !p.done {
                if interactive {
                    eprint!(
                        "\rUID {} · {} packs checked · {} {}   ",
                        p.owner_uid,
                        p.checked,
                        p.changed,
                        if apply { "rewritten" } else { "eligible" }
                    );
                }
                continue;
            }
            if interactive && p.checked > 0 {
                eprintln!();
            }
            println!(
                "UID {} · {} checked · {} {} · {} deferred · {} failed",
                p.owner_uid,
                p.checked,
                p.changed,
                if apply { "rewritten" } else { "eligible" },
                p.deferred,
                p.failed
            );
            if p.changed > 0 {
                println!(
                    "{} {} → {} ({} {})",
                    if restore && !apply {
                        "Estimated pack files"
                    } else {
                        "Pack files"
                    },
                    human(p.before_bytes),
                    human(p.after_bytes),
                    human(p.before_bytes.abs_diff(p.after_bytes)),
                    if p.before_bytes >= p.after_bytes {
                        "smaller"
                    } else {
                        "larger"
                    }
                );
                if !restore {
                    println!(
                        "These are file sizes. Filesystem compression and snapshots affect free space."
                    );
                }
                if !apply {
                    println!(
                        "Preview only. Allow {} free including the capture reserve. Repeat with --yes to apply.",
                        human(p.workspace_bytes)
                    );
                }
            }
            anyhow::ensure!(
                p.failed == 0 && !(restore && p.deferred > 0),
                "some packs could not be processed"
            );
            return Ok(());
        }
        anyhow::bail!("compaction stream ended early. Previously committed packs remain in place")
    })
}

/// `ttx store prune`'s arguments: an age, and the filters search takes. With a command
/// filter, a recording goes only if it holds a command and every one passes.
#[derive(clap::Args, Debug)]
#[command(mut_arg("older_than", |a| a.required(true)))]
pub struct PruneArgs {
    #[command(flatten)]
    pub filters: crate::ingest::Filters,
    /// Recordings with no commands at all; with command filters, those too.
    #[arg(long)]
    pub no_commands: bool,
    /// Delete them; without it, only list what would go.
    #[arg(long)]
    pub yes: bool,
}

/// A size that is some bytes.
pub(crate) fn size(s: &str) -> Result<u64, String> {
    ttx_log::parse_size(s)
        .filter(|&n| n > 0)
        .ok_or_else(|| "takes 512, 4K, 1M, or bytes, more than none".to_owned())
}

/// `ttx store prune`: whole recordings last written more than an age ago, yours (root:
/// everyone's), listed, or deleted with `--yes` as the daemon streams each one back.
pub fn prune(args: PruneArgs) -> anyhow::Result<()> {
    let request = ttx_api::v1::PruneRecordingsRequest {
        delete: args.yes,
        no_commands: args.no_commands,
        filters: args.filters.active()?,
        ..Default::default()
    };
    let mut report = Pruning::new(args.yes);
    let streamed = with_daemon(async |mut c| {
        let mut events = c
            .prune_recordings(request)
            .await
            .map_err(crate::json::status)?
            .into_inner();
        // One for the whole run, so a Ctrl-C while an event is being taken is not lost.
        let interrupt = tokio::signal::ctrl_c();
        tokio::pin!(interrupt);
        loop {
            let event = tokio::select! {
                event = events.message() => event.map_err(crate::json::status)?,
                // Dropping the stream stops the daemon before it marks another recording.
                _ = &mut interrupt => {
                    report.interrupted = true;
                    return Ok(());
                }
            };
            let Some(event) = event else {
                return Ok(());
            };
            report.take(event)?;
        }
    });
    // What was done before a failure or a Ctrl-C is still summed up.
    report.finish()?;
    streamed?;
    anyhow::ensure!(
        report.interrupted || report.summary.is_some(),
        "the daemon stopped before it finished"
    );
    Ok(())
}

/// A prune as it goes: progress while it deletes, every recording's outcome in a log, and
/// the totals for the summary.
struct Pruning {
    delete: bool,
    /// The daemon said how many match: from here a summary means something.
    started: bool,
    /// Stopped by Ctrl-C.
    interrupted: bool,
    matching: u64,
    seen: u64,
    /// Per kind: recordings and bytes listed or deleted.
    kinds: BTreeMap<&'static str, (u64, u64)>,
    refused: Vec<(String, String)>,
    /// Ids deleted with a shell recording: its observed copy.
    copies: u64,
    removed: Vec<String>,
    summary: Option<ttx_api::v1::PruneSummary>,
    log: Option<(std::path::PathBuf, std::io::LineWriter<File>)>,
    dry_out: Option<std::io::BufWriter<std::io::Stdout>>,
    progress: Option<std::time::Instant>,
}

/// The longest key, `owned/<u32 uid>/<UUID>`: the column the streamed sizes line up after.
const KEY_WIDTH: usize = "owned/4294967295/".len() + 36;

impl Pruning {
    fn new(delete: bool) -> Pruning {
        use std::io::IsTerminal;
        Pruning {
            delete,
            started: false,
            interrupted: false,
            matching: 0,
            seen: 0,
            kinds: BTreeMap::new(),
            refused: Vec::new(),
            copies: 0,
            removed: Vec::new(),
            summary: None,
            log: None,
            dry_out: (!delete).then(|| std::io::BufWriter::new(std::io::stdout())),
            progress: std::io::stderr()
                .is_terminal()
                .then(std::time::Instant::now),
        }
    }

    /// The log of every recording's outcome, made at the first: root's under /var/log (a
    /// user's own state directory, kept by `sudo -E`, is no place for root's files).
    fn log(&mut self) -> anyhow::Result<&mut std::io::LineWriter<File>> {
        if self.log.is_none() {
            // SAFETY: geteuid cannot fail.
            let dir = if unsafe { libc::geteuid() } == 0 {
                std::path::PathBuf::from("/var/log/ttx/prune")
            } else {
                crate::shell::state_home()
                    .context("neither XDG_STATE_HOME nor HOME is set")?
                    .join("ttx/prune")
            };
            // Its keys name everyone's recordings: for its owner's eyes only.
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)
                .with_context(|| format!("make {}", dir.display()))?;
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let path = dir.join(format!("prune-{at}-{}.log", std::process::id()));
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .with_context(|| format!("make {}", path.display()))?;
            self.log = Some((path, std::io::LineWriter::new(file)));
        }
        Ok(&mut self.log.as_mut().expect("made above").1)
    }

    fn take(&mut self, event: ttx_api::v1::PruneEvent) -> anyhow::Result<()> {
        use ttx_api::v1::prune_event::Event;
        match event.event {
            Some(Event::Matching(n)) => (self.matching, self.started) = (n, true),
            Some(Event::Recording(r)) => self.recording(r)?,
            Some(Event::Summary(summary)) => self.summary = Some(summary),
            None => {}
        }
        Ok(())
    }

    fn recording(&mut self, r: ttx_api::v1::PrunedRecording) -> anyhow::Result<()> {
        self.seen += 1;
        let kind = match r.key.split('/').next() {
            Some("runs") => "pipes",
            Some("owned") => "shells",
            _ => "ptys",
        };
        let last_write = ago(r.last_write_unix_ms.saturating_mul(1_000_000));
        if !self.delete {
            let (n, bytes) = self.kinds.entry(kind).or_default();
            (*n, *bytes) = (*n + 1, *bytes + r.bytes);
            let out = self
                .dry_out
                .get_or_insert_with(|| std::io::BufWriter::new(std::io::stdout()));
            writeln!(
                out,
                "{:<KEY_WIDTH$} {:>11}  last write {last_write:>4} ago",
                r.key,
                mib(r.bytes),
            )?;
            return Ok(());
        }
        let outcome = if r.refused.is_empty() {
            let (n, bytes) = self.kinds.entry(kind).or_default();
            (*n, *bytes) = (*n + 1, *bytes + r.bytes);
            let own = r.key.rsplit('/').next().unwrap_or_default();
            self.copies += r.removed.iter().filter(|id| *id != own).count() as u64;
            if kind != "pipes" {
                for id in &r.removed {
                    // The store has it gone: a local copy that will not go is said, not fatal.
                    if let Err(e) = bury_spool(id) {
                        eprintln!("ttx: {id}: {e:#}");
                    }
                }
            }
            self.removed.extend(r.removed.iter().cloned());
            format!("deleted\t{}", r.removed.join(" "))
        } else {
            self.refused.push((r.key.clone(), r.refused.clone()));
            format!("refused\t{}", r.refused)
        };
        let log = self.log()?;
        writeln!(
            log,
            "{}\t{}\t{}\t{outcome}",
            r.key, r.bytes, r.last_write_unix_ms
        )?;
        if self
            .progress
            .is_some_and(|at| at.elapsed() >= Duration::from_millis(100))
        {
            let freed: u64 = self.kinds.values().map(|(_, b)| b).sum();
            eprint!(
                "\r\x1b[2Kdeleting {}/{} ({}%), {} freed",
                self.seen,
                self.matching,
                self.seen * 100 / self.matching.max(1),
                mib(freed)
            );
            self.progress = Some(std::time::Instant::now());
        }
        Ok(())
    }

    fn finish(&mut self) -> anyhow::Result<()> {
        if let Some(out) = &mut self.dry_out {
            out.flush()?;
        }
        if self.progress.is_some() && self.delete {
            eprint!("\r\x1b[2K");
        }
        // Refused before anything matched: the error says why, and there is nothing to sum.
        if !self.started {
            return Ok(());
        }
        let out = std::io::stdout();
        let mut out = out.lock();
        write!(out, "{}", self.summary_text())?;
        if !self.removed.is_empty() {
            let ids: Vec<&str> = self.removed.iter().map(String::as_str).collect();
            if let Err(e) = crate::ingest::forget_all(&ids) {
                eprintln!("ttx: forget them from your index: {e:#}");
            }
        }
        Ok(())
    }

    fn summary_text(&self) -> String {
        let mut text = String::new();
        let verb = if self.delete {
            "deleted"
        } else {
            "would delete"
        };
        let (all, bytes) = self
            .kinds
            .values()
            .fold((0, 0), |(n, b), (kn, kb)| (n + kn, b + kb));
        text += &format!("{verb} {all} recordings, {}\n", mib(bytes));
        for (kind, (n, b)) in &self.kinds {
            text += &format!("  {kind:<7} {n:>7}  {:>11}\n", mib(*b));
        }
        if self.copies > 0 {
            text += &format!(
                "  with {} observed copies of shell recordings\n",
                self.copies
            );
        }
        if !self.refused.is_empty() {
            text += &format!("refused {}:\n", self.refused.len());
            for (key, why) in self.refused.iter().take(20) {
                text += &format!("  {key}: {why}\n");
            }
            if self.refused.len() > 20 {
                text += &format!("  and {} more, in the log\n", self.refused.len() - 20);
            }
        }
        if self.seen < self.matching {
            let why = if self.interrupted {
                "Ctrl-C"
            } else {
                "the daemon went away"
            };
            text += &format!("stopped after {} of {}: {why}\n", self.seen, self.matching);
            if self.delete {
                text += "  a few more may have gone after the last shown: the daemon's audit names them\n";
            }
        }
        if let Some(summary) = &self.summary {
            if !summary.still_written.is_empty() {
                text += &format!(
                    "left {} still being written: {}\n",
                    summary.still_written.len(),
                    summary.still_written.join(" ")
                );
            }
            if summary.not_indexed > 0 {
                text += &format!(
                    "left {} the index has not taken in yet, which a command filter needs\n",
                    summary.not_indexed
                );
            }
        }
        if let Some((path, _)) = &self.log {
            text += &format!("every recording's outcome: {}\n", path.display());
        } else if !self.delete && all > 0 {
            text += "run again with --yes to delete them\n";
        }
        text
    }
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / f64::from(1 << 20))
}

/// Keep the container on the process that supplied it. A foreground command
/// may enter a container without moving the shell that started it.
fn terminal_containers(t: &Terminal) -> String {
    if t.untracked || t.id.is_empty() {
        return String::new();
    }
    let session = t
        .session_leader
        .as_ref()
        .and_then(|p| p.container.as_deref());
    let front = foreground(t).and_then(|p| p.container.as_deref());
    let mut note = String::new();
    if let Some(label) = session.and_then(ttx_frame::container_label) {
        note.push_str(&format!("  session [{label}]"));
    }
    if front != session
        && let Some(label) = front.and_then(ttx_frame::container_label)
    {
        note.push_str(&format!("  fg [{label}]"));
    }
    note
}

/// Summarize containers among visible commands without labeling the launcher.
fn run_containers(r: &Run) -> String {
    let mut ids = r
        .commands
        .iter()
        .filter_map(|p| p.container.as_deref())
        .filter(|id| ttx_frame::valid_container(id));
    let Some(first) = ids.next() else {
        return String::new();
    };
    if ids.any(|id| id != first) {
        return "  commands [multiple containers]".into();
    }
    ttx_frame::container_label(first)
        .map_or_else(String::new, |label| format!("  commands [{label}]"))
}

/// The labels shared by both JSON commands and the dashboard. Older
/// daemons and future reasons keep the ordinary untracked presentation.
pub(crate) fn pause_reason(t: &Terminal) -> Option<&'static str> {
    if !t.untracked {
        return None;
    }
    Some(match t.pause_reason() {
        PauseReason::Unspecified => return None,
        PauseReason::Manual => "manual",
        PauseReason::Untracked => "untracked",
        PauseReason::Timed => "timed",
        PauseReason::Private => "private",
        PauseReason::Relay => "relay",
        PauseReason::Attached => "attached",
        PauseReason::Resume => "resume",
    })
}

pub(crate) fn pause_until_ms(t: &Terminal) -> Option<u64> {
    t.pause_until_unix_ms
        .filter(|_| t.untracked && t.pause_reason() == PauseReason::Timed)
}

pub(crate) fn pause_remaining_secs(t: &Terminal, now_ns: u64) -> Option<u64> {
    pause_until_ms(t).map(|until| until.saturating_sub(now_ns / 1_000_000).div_ceil(1000))
}

pub(crate) fn pause_hint(t: &Terminal, now_ns: u64) -> Option<String> {
    if !t.untracked {
        return None;
    }
    Some(match t.pause_reason() {
        PauseReason::Unspecified => return None,
        PauseReason::Manual => format!("Manual pause · in pts{} run ttx capture resume", t.index),
        PauseReason::Untracked => format!("Tracking off · in pts{} run ttx capture track", t.index),
        PauseReason::Timed => match pause_remaining_secs(t, now_ns) {
            Some(0) => "Timer ended · waiting for capture to resume".into(),
            Some(secs) => {
                let remaining = match secs {
                    0..60 => format!("{secs}s"),
                    60..3600 => format!("{}m {}s", secs / 60, secs % 60),
                    _ => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
                };
                format!("Timed pause · {remaining} left")
            }
            None => "Timed pause".into(),
        },
        PauseReason::Private => "Privacy protected · wait for the private session to end".into(),
        PauseReason::Relay => "Private relay · close the nested terminal first".into(),
        PauseReason::Attached => "Attached session paused · resume that session or detach".into(),
        PauseReason::Resume => format!("Ready to resume · in pts{} run ttx capture track", t.index),
    })
}

pub fn list() -> anyhow::Result<()> {
    let (terminals, runs) = fetch_live()?;
    let now = now_unix_ns();
    let out = std::io::stdout();
    let mut out = out.lock();
    writeln!(
        out,
        "{:<6} {:<22} {:<8} {:<10} {:<8} {:<5} OWNER",
        "TTY", "SESSION", "FG", "LAST OUT", "RELAY", "PROCS"
    )?;
    for t in &terminals {
        let session = t.session_leader.as_ref().map_or_else(
            || "?".to_owned(),
            |p| format!("{}[{}]", clean(&p.comm), p.pid),
        );
        let fg = foreground(t).map_or_else(String::new, |p| clean(&p.comm));
        let relay = if t.untracked {
            "untracked".to_owned()
        } else if t.relayed_by_index >= 0 {
            format!("pts{}", t.relayed_by_index)
        } else if !t.relay_foreground.is_empty() {
            format!("via {}", clean(&t.relay_foreground))
        } else {
            String::new()
        };
        writeln!(
            out,
            "pts{:<3} {:<22} {:<8} {:<10} {:<8} {:<5} {}{}",
            t.index,
            session,
            fg,
            ago(t.last_output_unix_ns),
            relay,
            t.processes.len(),
            t.owner_uid
                .map_or_else(|| "?".into(), |uid| format!("uid{uid}")),
            pause_hint(t, now).map_or_else(|| terminal_containers(t), |hint| format!("  {hint}"))
        )?;
    }
    if runs.is_empty() {
        return Ok(());
    }
    let width = runs
        .iter()
        .map(|r| r.recording.len())
        .chain(["RUN (no terminal)".len()])
        .max()
        .unwrap_or_default();
    writeln!(
        out,
        "\n{:<width$} {:<22} {:<5} {:<7} {:<10} OWNER",
        "RUN (no terminal)", "LAUNCHER", "PROCS", "WRITING", "LAST OUT"
    )?;
    for r in &runs {
        writeln!(
            out,
            "{:<width$} {:<22} {:<5} {:<7} {:<10} uid{}{}",
            r.recording,
            launcher(r),
            procs(r),
            writing(r, now).len(),
            ago(r.last_output_unix_ns),
            r.uid,
            run_containers(r)
        )?;
    }
    Ok(())
}

/// `ttx list --json` (and with `--tree`): the terminals, their processes included, and the
/// runs.
pub fn list_json() -> anyhow::Result<()> {
    let (terminals, runs) = fetch_live()?;
    crate::json::print("ttx.list/1", list_value(&terminals, &runs, now_unix_ns()))
}

fn list_value(terminals: &[Terminal], runs: &[Run], now: u64) -> serde_json::Value {
    use crate::json::{id, process, text, time};
    let terminals: Vec<_> = terminals
        .iter()
        .map(|t| {
            serde_json::json!({
                "tty": format!("pts{}", t.index),
                "recording": id(&t.id),
                "store": id(&t.id),
                "managed_recording": t.managed_recording.as_deref().map_or(serde_json::Value::Null, crate::json::recording),
                "managed_store": t.managed_recording,
                "label": t.label,
                "owner_uid": t.owner_uid,
                "untracked": t.untracked,
                "pause_reason": pause_reason(t),
                "pause_remaining_secs": pause_remaining_secs(t, now),
                "last_output": time(t.last_output_unix_ns),
                "session_leader": t.session_leader.as_ref().map(process),
                "foreground": foreground(t).map(process),
                "relayed_by": (t.relayed_by_index >= 0).then(|| format!("pts{}", t.relayed_by_index)),
                "relay_rule": text(&t.relay_rule),
                "relay_foreground": text(&t.relay_foreground),
                "processes": t.processes.iter().map(process).collect::<Vec<_>>(),
            })
        })
        .collect();
    let runs: Vec<_> = runs
        .iter()
        .map(|r| {
            let mut writing: Vec<u32> = writing(r, now).into_iter().collect();
            writing.sort_unstable();
            serde_json::json!({
                "recording": crate::json::recording(&r.recording),
                "store": r.recording,
                "uid": r.uid,
                "launcher": r.launcher.as_ref().map(|p| serde_json::json!({ "pid": p.pid, "comm": p.comm })),
                "last_output": time(r.last_output_unix_ns),
                "writing": writing,
                "commands": r.commands.iter().map(process).collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({ "items": terminals, "runs": runs })
}

/// A run's launcher as `comm[pid]`.
fn launcher(r: &Run) -> String {
    r.launcher.as_ref().map_or_else(
        || "?".to_owned(),
        |p| format!("{}[{}]", clean(&p.comm), p.pid),
    )
}

pub fn tree() -> anyhow::Result<()> {
    let (terminals, runs) = fetch_live()?;
    let now = now_unix_ns();
    let out = std::io::stdout();
    let mut out = out.lock();
    for t in &terminals {
        let mut relay = if t.relayed_by_index >= 0 {
            format!("  (relayed by pts{}, {})", t.relayed_by_index, t.relay_rule)
        } else {
            String::new()
        };
        if !t.relay_foreground.is_empty() {
            relay += &format!("  (relays via {}, weak)", clean(&t.relay_foreground));
        }
        if t.untracked {
            relay += "  (untracked)";
            if let Some(hint) = pause_hint(t, now) {
                relay += &format!("  {hint}");
            }
        }
        // The recording's id: what `ttx store delete` takes once it has ended.
        let id = <[u8; 16]>::try_from(t.id.as_slice())
            .map(|b| format!("  recording {}", ttx_id::Id::from_bytes(b)))
            .unwrap_or_default();
        writeln!(out, "pts{}{id}{relay}", t.index)?;
        let by_parent: BTreeMap<u32, Vec<&Process>> =
            t.processes.iter().fold(BTreeMap::new(), |mut m, p| {
                m.entry(p.ppid).or_default().push(p);
                m
            });
        let on_tty: std::collections::HashSet<u32> = t.processes.iter().map(|p| p.pid).collect();
        // Roots: processes whose parent is not on this terminal.
        let roots: Vec<&Process> = t
            .processes
            .iter()
            .filter(|p| !on_tty.contains(&p.ppid))
            .collect();
        for root in roots {
            print_tree(&mut out, root, &by_parent, 1, &|p| foreground_mark(p, t))?;
        }
    }
    for r in runs {
        print_run(&mut out, &r, now)?;
    }
    Ok(())
}

/// A run in `ttx list --tree`: only what is writing, hung from its launcher by its parents.
fn print_run(out: &mut impl Write, r: &Run, now: u64) -> anyhow::Result<()> {
    let writing = writing(r, now);
    writeln!(
        out,
        "{}  (no terminal)  {} processes, {} writing",
        r.recording,
        procs(r),
        writing.len()
    )?;
    let Some(launcher) = &r.launcher else {
        return Ok(());
    };
    let by_pid: HashMap<u32, &Process> = r.commands.iter().map(|p| (p.pid, p)).collect();
    let mut shown = HashSet::new();
    for &pid in &writing {
        let mut at = by_pid.get(&pid);
        while let Some(p) = at
            && shown.insert(p.pid)
        {
            at = by_pid.get(&p.ppid);
        }
    }
    // A command whose parent is neither the launcher nor another command (it exited, the
    // command was reparented) hangs from the launcher.
    let by_parent: BTreeMap<u32, Vec<&Process>> = r
        .commands
        .iter()
        .filter(|p| shown.contains(&p.pid))
        .fold(BTreeMap::new(), |mut m, p| {
            let parent = if by_pid.contains_key(&p.ppid) {
                p.ppid
            } else {
                launcher.pid
            };
            m.entry(parent).or_default().push(p);
            m
        });
    let mark = |p: &Process| {
        if writing.contains(&p.pid) {
            "  writing"
        } else {
            ""
        }
    };
    print_tree(out, launcher, &by_parent, 1, &mark)
}

/// The launcher and its commands, counted; the daemon sends at most 256 commands.
fn procs(r: &Run) -> String {
    match r.commands.len() {
        n @ 256.. => format!("{}+", n + 1),
        n => (n + 1).to_string(),
    }
}

/// How recently a process must have written to count as writing.
const WRITING_WITHIN_NS: u64 = 10_000_000_000;

/// The run's processes, launcher included, that wrote recorded output lately.
fn writing(r: &Run, now: u64) -> HashSet<u32> {
    r.output_by_pid_unix_ns
        .iter()
        .filter(|&(_, &at)| now.saturating_sub(at) <= WRITING_WITHIN_NS)
        .map(|(&pid, _)| pid)
        .collect()
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// ` *` on a process in its terminal's foreground group.
fn foreground_mark(p: &Process, t: &Terminal) -> &'static str {
    if p.pgid == t.foreground_pgrp && t.foreground_pgrp != 0 {
        " *"
    } else {
        ""
    }
}

fn print_tree(
    out: &mut impl Write,
    p: &Process,
    by_parent: &BTreeMap<u32, Vec<&Process>>,
    depth: usize,
    mark: &dyn Fn(&Process) -> &'static str,
) -> anyhow::Result<()> {
    let tag = mark(p);
    let leader = if p.pid == p.sid { " (session)" } else { "" };
    let container = p
        .container
        .as_deref()
        .and_then(ttx_frame::container_label)
        .map_or_else(String::new, |label| format!("  [{label}]"));
    writeln!(
        out,
        "{}{}[{}]{leader}{tag}{container}",
        "  ".repeat(depth),
        clean(&p.comm),
        p.pid
    )?;
    if let Some(children) = by_parent.get(&p.pid) {
        for child in children {
            print_tree(out, child, by_parent, depth + 1, mark)?;
        }
    }
    Ok(())
}

/// A comm comes from the kernel untouched; keep control bytes off the
/// terminal.
pub(crate) fn clean(comm: &str) -> String {
    comm.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

pub(crate) fn foreground(t: &Terminal) -> Option<&Process> {
    if t.foreground_pgrp == 0 {
        return None;
    }
    t.processes
        .iter()
        .find(|p| p.pid == t.foreground_pgrp)
        .or_else(|| t.processes.iter().find(|p| p.pgid == t.foreground_pgrp))
}

fn ago(unix_ns: u64) -> String {
    if unix_ns == 0 {
        return "-".into();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    age(u64::try_from(now.saturating_sub(u128::from(unix_ns)) / 1_000_000_000).unwrap_or(u64::MAX))
}

/// A span of seconds in its largest whole unit: `5s`, `12m`, `3h`.
pub(crate) fn age(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        _ => format!("{}h", secs / 3600),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::cli::{Cli, Command};

    #[test]
    fn a_deleted_recordings_spool_is_buried_under_either_spelling() {
        let spool = tempfile::tempdir().expect("spool");
        let id = ttx_id::Id::now();
        let old = spool.path().join(id.to_legacy());
        std::fs::create_dir(&old).expect("a spool an old shell still writes");
        std::fs::write(old.join("a.seg"), b"secret").expect("segment");
        assert!(bury_spool_in(spool.path(), &id.to_string()).expect("bury"));
        assert!(ttx_log::tombstone::is_tombstoned(&old));
        assert!(!old.join("a.seg").exists());
        assert!(!bury_spool_in(spool.path(), &ttx_id::Id::now().to_string()).expect("none"));
    }

    #[test]
    fn a_spool_renamed_before_its_burial_is_buried_under_its_new_name() {
        let spool = tempfile::tempdir().expect("spool");
        let id = ttx_id::Id::now();
        let (old, new) = (
            spool.path().join(id.to_legacy()),
            spool.path().join(id.to_string()),
        );
        std::fs::create_dir(&new).expect("renamed");
        std::fs::write(new.join("a.seg"), b"secret").expect("segment");
        bury_either(&old, &new, "deleted\n").expect("bury");
        assert!(ttx_log::tombstone::is_tombstoned(&new));
        assert!(!new.join("a.seg").exists());
    }

    #[test]
    fn store_status_reads_as_a_table_with_unknowns_dashed() {
        const G: u64 = 1 << 30;
        let sampled = ttx_api::v1::StorageStatus {
            data_dir: "/var/lib/ttx".into(),
            level: "pipes".into(),
            input: true,
            indexer: Some("/usr/bin/ttx".into()),
            raw_cap_bytes: 8 * G,
            raw_bytes: Some(3 * G + G / 2),
            text_cap_bytes: G,
            text_bytes: Some(12_345_678),
            output_max_bytes: 64 << 10,
            output_cap_bytes: 2 * G,
            output_bytes: Some(512),
            shells_cap_bytes: 4 * G,
            shells_max_age_secs: 30 * 86_400,
            shells_bytes: Some(G),
            ptys_max_age_secs: 12 * 3600,
            ptys_bytes: Some(1536),
            pipes_cap_bytes: G,
            pipes_max_age_secs: 90,
            filesystem_available_bytes: Some(120 * G),
            filesystem_total_bytes: Some(500 * G),
            disk: Some(ttx_api::v1::DiskUsage {
                recordings_bytes: Some(4 * G),
                text_bytes: Some(20 << 20),
                output_bytes: Some(4096),
                index_bytes: Some(G),
                host_log_bytes: Some(2 * G),
                other_bytes: Some(0),
                oldest_unix_ns: 100_000_000_000,
            }),
            ..Default::default()
        };
        assert_eq!(
            storage_text(&sampled, 2_800_000_000_000),
            "data /var/lib/ttx  level pipes  typing on  indexer /usr/bin/ttx\n\
             \x20              USED        CAP  MAX AGE\n\
             shells      1.0 GiB    4.0 GiB  30d\n\
             ptys        1.5 KiB   no limit  12h\n\
             pipes             -    1.0 GiB  90s\n\
             raw         3.5 GiB    8.0 GiB\n\
             text       11.8 MiB    1.0 GiB\n\
             output        512 B    2.0 GiB  (64.0 KiB kept per destination)\n\
             filesystem 120.0 GiB free of 500.0 GiB\n\
             \n\
             \x20             ON DISK\n\
             recordings    4.0 GiB\n\
             text         20.0 MiB\n\
             output        4.0 KiB\n\
             index         1.0 GiB\n\
             host log      2.0 GiB\n\
             other             0 B\n\
             total         7.0 GiB  (oldest figure 45m old)\n"
        );
        assert_eq!(
            storage_text(&ttx_api::v1::StorageStatus::default(), 0),
            "data -  level -  typing off  indexer -\n\
             \x20              USED        CAP  MAX AGE\n\
             shells            -   no limit  no limit\n\
             ptys              -   no limit  no limit\n\
             pipes             -   no limit  no limit\n\
             raw               -   no limit\n\
             text              -   no limit\n\
             output            -        off\n\
             filesystem - free of -\n"
        );
        let extremes = ttx_api::v1::StorageStatus {
            raw_bytes: Some((1 << 20) - 1),
            raw_cap_bytes: u64::MAX,
            text_bytes: Some(1023),
            text_cap_bytes: (1 << 30) - (1 << 19),
            ..Default::default()
        };
        let text = storage_text(&extremes, 0);
        let rows: Vec<&str> = text.lines().skip(5).take(2).collect();
        assert_eq!(
            rows,
            [
                "raw         1.0 MiB   16.0 EiB",
                "text         1023 B 1023.5 MiB",
            ]
        );
    }

    #[test]
    fn a_timer_is_only_a_hint_for_a_known_timed_pause() {
        let mut t = Terminal {
            untracked: true,
            pause_reason: PauseReason::Timed.into(),
            pause_until_unix_ms: Some(2001),
            ..Default::default()
        };
        let row = |t: &Terminal, ms: u64| {
            list_value(std::slice::from_ref(t), &[], ms * 1_000_000)["items"][0].clone()
        };
        assert_eq!(row(&t, 1000)["pause_remaining_secs"], 2);
        assert_eq!(row(&t, 3000)["pause_remaining_secs"], 0);
        assert_eq!(row(&t, 3000)["untracked"], true);
        assert!(pause_hint(&t, 3_000_000_000).unwrap().contains("waiting"));
        t.set_pause_reason(PauseReason::Private);
        assert_eq!(row(&t, 0)["pause_reason"], "private");
        assert!(row(&t, 0)["pause_remaining_secs"].is_null());
        for (paused, reason) in [(true, 0), (true, 999), (false, PauseReason::Timed as i32)] {
            t.untracked = paused;
            t.pause_reason = reason;
            assert_eq!(pause_hint(&t, 0), None);
            assert!(row(&t, 0)["pause_reason"].is_null());
            assert!(row(&t, 0)["pause_remaining_secs"].is_null());
        }
    }

    #[test]
    fn the_json_list_and_store_status_are_as_documented() {
        use serde_json::{Value, json};
        let p = |pid, ppid, comm: &str| Process {
            pid,
            ppid,
            pgid: pid,
            sid: ppid,
            comm: comm.into(),
            container: None,
        };
        let now = 1_000_000_000_123_456_789;
        let terminal = Terminal {
            id: ttx_id::Id::from_u128(1).to_bytes().to_vec(),
            index: 3,
            session_leader: Some(p(10, 1, "fish")),
            foreground_pgrp: 11,
            processes: vec![p(10, 1, "fish"), p(11, 10, "make")],
            last_output_unix_ns: now,
            relayed_by_index: 4,
            relay_rule: "ctty".into(),
            owner_uid: Some(1000),
            label: Some("build".into()),
            ..Default::default()
        };
        let census = Terminal {
            index: 5,
            relayed_by_index: -1,
            ..Default::default()
        };
        let run = Run {
            recording: format!("runs/1000/{}", ttx_id::Id::from_u128(3)),
            uid: 1000,
            launcher: Some(p(20, 1, "claude")),
            commands: vec![p(21, 20, "cargo"), p(22, 20, "sleep")],
            output_by_pid_unix_ns: [(21, now), (22, now - 60_000_000_000)].into(),
            preview_by_pid: HashMap::new(),
            last_output_unix_ns: now,
        };
        let list = crate::json::object("ttx.list/1", list_value(&[terminal, census], &[run], now));
        crate::contract::assert_documented(&list);
        let shown = &list["items"][0];
        assert_eq!(shown["recording"], ttx_id::Id::from_u128(1).to_string());
        assert_eq!(shown["foreground"]["comm"], "make");
        assert_eq!(shown["relayed_by"], "pts4");
        assert_eq!(shown["last_output"], "2001-09-09T01:46:40.123456789Z");
        let census = &list["items"][1];
        for key in [
            "recording",
            "last_output",
            "foreground",
            "relayed_by",
            "relay_rule",
        ] {
            assert_eq!(census[key], Value::Null, "{key}");
        }
        assert_eq!(list["runs"][0]["writing"], json!([21]));
        assert_eq!(
            list["runs"][0]["launcher"],
            json!({ "pid": 20, "comm": "claude" })
        );

        let sampled = ttx_api::v1::StorageStatus {
            data_dir: "/var/lib/ttx".into(),
            raw_bytes: Some(3),
            raw_cap_bytes: u64::MAX,
            sampled_unix_ns: now,
            restart: Some(ttx_api::v1::RecorderRestart {
                pid: 42,
                byte_map: 15,
                clean_stop: true,
                took_over: true,
                offered: 3,
                resumed: 2,
            }),
            capture: Some(ttx_api::v1::CaptureWindow {
                missing_output_bytes: 24,
                limited_output_bytes: 20,
                output_ceiling_bytes: Some(0),
                output_rate_bytes: Some(6),
                output_write_limit_bytes: Some(12),
                output_contention_bytes: Some(2),
                ..Default::default()
            }),
            index_progress: Some(ttx_api::v1::IndexProgress {
                completed_ms: Some(1600),
                ..Default::default()
            }),
            service: Some(ttx_api::v1::ServiceUsage {
                cpu_millicores: Some(180),
                ..Default::default()
            }),
            disk: Some(ttx_api::v1::DiskUsage {
                recordings_bytes: Some(4096),
                ..Default::default()
            }),
            ..Default::default()
        };
        let full = crate::json::object("ttx.store.status/1", storage_fields(Some(&sampled)));
        crate::contract::assert_documented(&full);
        let dashboard = storage_json(sampled);
        for key in ["index_progress", "service", "capture", "restart", "disk"] {
            assert_eq!(dashboard[key], full[key]);
        }
        assert_eq!(full["restart"]["offered"], 3);
        assert_eq!(full["restart"]["resumed"], 2);
        assert_eq!(full["capture"]["output_rate_bytes"], 6);
        assert_eq!(full["capture"]["output_write_limit_bytes"], 12);
        assert_eq!(full["capture"]["output_ceiling_bytes"], 0);
        assert_eq!(full["capture"]["output_contention_bytes"], 2);
        assert_eq!(
            capture_json(&Default::default())["output_rate_bytes"],
            Value::Null
        );
        assert_eq!(full["index_progress"]["completed_ms"], 1600);
        assert_eq!(full["service"]["cpu_millicores"], 180);
        assert_eq!(full["disk"]["recordings_bytes"], 4096);
        // One part is not known, so the whole is not.
        assert_eq!(full["disk"]["total_bytes"], Value::Null);
        assert_eq!(full["raw_cap_bytes"], u64::MAX);
        assert_eq!(full["raw_bytes"], 3);
        assert_eq!(full["shells_bytes"], Value::Null);
        assert_eq!(full["shells_cap_bytes"], 0);
        assert_eq!(full["sampled"], "2001-09-09T01:46:40.123456789Z");
        let none = crate::json::object("ttx.store.status/1", storage_fields(None));
        crate::contract::assert_documented(&none);
        assert!(
            none.as_object()
                .expect("object")
                .iter()
                .all(|(k, v)| k == "schema" || v.is_null()),
            "{none}"
        );
    }

    #[test]
    fn an_option_after_the_terminal_is_never_typed() {
        for keys in [
            &["--wait", "3", "x"][..],
            &["--wait=3", "x"],
            &["--wrap"],
            &["--help"],
            &["-h"],
            &["-j", "x"],
        ] {
            let line = ["ttx", "send", "--keys", "-j", "pts1"].iter().chain(keys);
            let Command::Send(args) = Cli::try_parse_from(line).expect("parses").command else {
                panic!("not `ttx send`");
            };
            let error = send(args).expect_err("an option is not keys");
            assert!(
                error.to_string().starts_with("usage: sudo ttx send"),
                "{keys:?}: {error}"
            );
            assert_eq!(json::kind(&error), "usage", "{keys:?}");
        }
        let line = ["ttx", "send", "--keys", "-j", "--", "-x", "y"];
        let Command::Send(args) = Cli::try_parse_from(line).expect("parses").command else {
            panic!("not `ttx send`");
        };
        assert_eq!(
            json::kind(&send(args).expect_err("-x is no terminal")),
            "usage"
        );
        for words in [&["-j", "make"][..], &["--json", "make"], &["-h"]] {
            let line = ["ttx", "send", "build"].iter().chain(words);
            let Command::Send(args) = Cli::try_parse_from(line).expect("parses").command else {
                panic!("not `ttx send`");
            };
            let error = send(args).expect_err("an option is not the line");
            assert!(
                error
                    .to_string()
                    .starts_with("usage: ttx send [--wait SECS] SESSION"),
                "{words:?}: {error}"
            );
            assert_eq!(json::kind(&error), "usage", "{words:?}");
        }
    }
    #[test]
    fn a_run_can_have_commands_in_multiple_containers_and_an_unattributed_launcher() {
        let command = |pid, runtime: &str| Process {
            pid,
            container: Some(format!("{runtime}:{}", "a".repeat(64))),
            ..Default::default()
        };
        let mut run = Run {
            launcher: Some(Process {
                pid: 1,
                ..Default::default()
            }),
            commands: vec![command(2, "podman")],
            ..Default::default()
        };
        assert_eq!(run_containers(&run), "  commands [podman · aaaaaaaaaaaa]");
        run.commands.push(command(3, "docker"));
        assert!(run_containers(&run).contains("multiple containers"));
        let list = list_value(&[], &[run], 0);
        let json = &list["runs"][0];
        assert!(json["launcher"]["container"].is_null());
        assert_eq!(
            json["commands"][1]["container"],
            format!("docker:{}", "a".repeat(64))
        );
    }

    #[test]
    fn a_run_tree_shows_only_writers_and_their_parents() {
        let p = |pid, ppid, comm: &str| Process {
            pid,
            ppid,
            comm: comm.into(),
            ..Default::default()
        };
        let now = 100_000_000_000;
        let run = Run {
            recording: "runs/1000/x".into(),
            uid: 1000,
            launcher: Some(p(1, 0, "agent")),
            commands: vec![
                p(2, 1, "sh"),
                p(3, 2, "make"),
                p(4, 3, "cc"),
                p(7, 99, "orphan"),
                p(5, 1, "sleep"),
                p(6, 1, "tail"),
            ],
            output_by_pid_unix_ns: [(4, now - 1), (6, now - 60_000_000_000), (7, now)].into(),
            preview_by_pid: HashMap::new(),
            last_output_unix_ns: now - 1,
        };
        let mut out = Vec::new();
        print_run(&mut out, &run, now).expect("print");
        assert_eq!(
            String::from_utf8(out).expect("utf-8"),
            "runs/1000/x  (no terminal)  7 processes, 2 writing\n\
             \x20 agent[1]\n\
             \x20   sh[2]\n\
             \x20     make[3]\n\
             \x20       cc[4]  writing\n\
             \x20   orphan[7]  writing\n"
        );
    }
    #[test]
    fn a_prune_summary_sums_kinds_and_names_what_was_left() {
        let mut p = Pruning {
            delete: true,
            started: true,
            interrupted: false,
            matching: 4,
            seen: 3,
            kinds: [("pipes", (2, 3 << 20)), ("shells", (1, 1 << 20))].into(),
            refused: vec![(
                "owned/1000/x".into(),
                "its `ttx shell` is still running".into(),
            )],
            copies: 1,
            removed: Vec::new(),
            summary: Some(ttx_api::v1::PruneSummary {
                still_written: vec!["runs/1000/y".into()],
                not_indexed: 2,
                ..Default::default()
            }),
            log: None,
            dry_out: None,
            progress: None,
        };
        assert_eq!(
            p.summary_text(),
            "deleted 3 recordings, 4.0 MiB\n\
             \x20 pipes         2      3.0 MiB\n\
             \x20 shells        1      1.0 MiB\n\
             \x20 with 1 observed copies of shell recordings\n\
             refused 1:\n\
             \x20 owned/1000/x: its `ttx shell` is still running\n\
             stopped after 3 of 4: the daemon went away\n\
             \x20 a few more may have gone after the last shown: the daemon's audit names them\n\
             left 1 still being written: runs/1000/y\n\
             left 2 the index has not taken in yet, which a command filter needs\n"
        );
        p.delete = false;
        p.seen = 4;
        p.refused.clear();
        p.copies = 0;
        p.summary = None;
        assert!(
            p.summary_text()
                .ends_with("run again with --yes to delete them\n")
        );
    }
}
