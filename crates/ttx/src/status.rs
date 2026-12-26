//! `ttx status`: one screen on whether capture works here. Each line is read on its
//! own, so an old daemon, a refusal or a slow answer costs that line, not the screen.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};
use ttx_api::procfs::controlling_terminal;
use ttx_api::v1::{
    GetCallerTerminalRequest, GetStorageRequest, HealthNotice, LevelReply, SetLevelRequest,
    StorageStatus, Terminal, WatchHealthRequest,
};

use crate::client::{clean, human, level_meaning};

/// How long one answer may take: the screen should come back in well under a second.
const PATIENCE: Duration = Duration::from_millis(500);
/// How long reaching the daemon may take, when no sudo prompt is in the way.
const CONNECT_PATIENCE: Duration = Duration::from_secs(2);
/// Older daemons ignore snapshot_only and wait for news after the backlog.
const LEGACY_BACKLOG_PAUSE: Duration = Duration::from_millis(100);
/// Older notices are history, not health.
const RECENT_NS: u64 = 3600 * 1_000_000_000;
/// Notices listed, newest last.
const SHOWN: usize = 5;
/// Why the storage line is missing for someone who is not root.
const STORAGE_HINT: &str = "root's: `ttx status --storage` asks sudo for it";

/// What `ttx status` learned; each `Err` says why that part is missing.
#[derive(Debug)]
struct Report {
    socket: String,
    /// Why ttxd could not be reached, if it could not.
    down: Option<String>,
    level: Result<LevelReply, String>,
    /// This process's controlling terminal, `ptsN`'s N.
    tty: Option<i32>,
    /// The daemon's row for it.
    terminal: Result<Option<Terminal>, String>,
    /// `TTX_TERMINAL`: the owned recording of the ttx shell this runs in.
    shell: Option<String>,
    /// `TTX_PRIVATE`: this was started from a `ttx private` terminal, which nothing records.
    private: bool,
    /// The past hour's notices, oldest first.
    notices: Result<RecentNotices, String>,
    storage: Result<StorageStatus, String>,
    now_unix_ns: u64,
}

/// `ttx status [--json] [--storage]`: the report, then exit 1 if ttxd did not answer,
/// so `ttx status` alone checks an install.
pub fn run(json: bool, storage: bool) -> anyhow::Result<()> {
    let report = gather(storage);
    let mut out = std::io::stdout().lock();
    if json {
        writeln!(out, "{}", report.json())?;
    } else {
        write!(out, "{}", report.text())?;
    }
    out.flush()?;
    if report.down.is_some() {
        std::process::exit(1);
    }
    Ok(())
}

fn gather(storage: bool) -> Report {
    let now = crate::now_unix_ns();
    let tty = controlling_pts(Path::new("/proc"));
    // SAFETY: geteuid has no preconditions.
    let ask_storage = storage || unsafe { libc::geteuid() } == 0;
    // Through sudo the connection waits on its prompt: no deadline then.
    let deadline = (!crate::relay::enabled()).then_some(CONNECT_PATIENCE);
    let answered = crate::client::daemon_call(deadline, async |client| {
        Ok(tokio::join!(
            async { answer(client.clone().set_level(SetLevelRequest::default())).await },
            here(client.clone(), tty),
            recent_notices(client.clone(), now),
            async {
                if ask_storage {
                    answer(client.clone().get_storage(GetStorageRequest {})).await
                } else {
                    Err(STORAGE_HINT.to_owned())
                }
            },
        ))
    });
    let private = std::env::var_os("TTX_PRIVATE").is_some();
    let mut report = Report {
        private,
        socket: ttx_api::socket_path().display().to_string(),
        down: None,
        level: Err(String::new()),
        tty,
        terminal: Err(String::new()),
        // A shell started before the UUID ids (decision 52) names itself the old way.
        // A private terminal has an id in it too, but no recording.
        shell: std::env::var("TTX_TERMINAL")
            .ok()
            .filter(|_| !private)
            .map(|here| {
                here.parse::<ttx_id::Id>()
                    .ok()
                    .or_else(|| ttx_id::Id::from_legacy(&here))
                    .map_or(here, |id| id.to_string())
            }),
        notices: Err(String::new()),
        storage: Err(String::new()),
        now_unix_ns: crate::now_unix_ns(),
    };
    match answered {
        Ok((level, terminal, notices, storage)) => {
            report.level = level;
            report.terminal = terminal;
            report.notices = notices;
            report.storage = storage;
        }
        Err(error) => {
            let down = "ttxd is not reachable".to_owned();
            report.down = Some(if error.is::<tokio::time::error::Elapsed>() {
                format!("did not answer within {} s", CONNECT_PATIENCE.as_secs())
            } else if crate::relay::enabled() {
                let why = error.to_string();
                let why = why.strip_suffix(": no root connection").unwrap_or(&why);
                format!("no root connection: {why}")
            } else {
                // The context names the socket, which the line already does.
                format!("not reachable at {}: {}", report.socket, error.root_cause())
            });
            report.level = Err(down.clone());
            report.terminal = Err(down.clone());
            report.notices = Err(down.clone());
            report.storage = Err(down);
        }
    }
    report
}

/// One answer within [`PATIENCE`], or why not.
async fn answer<T>(
    call: impl Future<Output = Result<tonic::Response<T>, tonic::Status>>,
) -> Result<T, String> {
    within_patience(call).await.map(tonic::Response::into_inner)
}

async fn within_patience<T>(
    call: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<T, String> {
    match tokio::time::timeout(PATIENCE, call).await {
        Ok(Ok(reply)) => Ok(reply),
        Ok(Err(status)) => Err(status.message().to_owned()),
        Err(_) => Err(format!("no answer within {} ms", PATIENCE.as_millis())),
    }
}

#[derive(Debug, Default)]
struct RecentNotices {
    entries: Vec<HealthNotice>,
    /// A gap in the ring may overlap this hour.
    truncated: bool,
}

impl RecentNotices {
    fn keep(&mut self, n: HealthNotice, now: u64) {
        if n.kind == "lost" {
            self.truncated = true;
        } else if n.unix_ns.saturating_add(RECENT_NS) >= now {
            self.entries.push(n);
        } else if self.entries.is_empty() {
            // The ring still reaches back past the cutoff. A gap before
            // this notice cannot affect the requested hour.
            self.truncated = false;
        }
    }
}

/// The notices of the past hour the daemon holds for this run.
async fn recent_notices(
    mut client: ttx_api::v1::ttxd_client::TtxdClient<tonic::transport::Channel>,
    now: u64,
) -> Result<RecentNotices, String> {
    within_patience(async {
        let reply = client
            .watch_health(WatchHealthRequest {
                snapshot_only: true,
                ..Default::default()
            })
            .await?;
        let snapshot = reply
            .metadata()
            .get(ttx_api::HEALTH_SNAPSHOT)
            .is_some_and(|v| v == "1");
        let mut stream = reply.into_inner();
        let mut recent = RecentNotices::default();
        loop {
            // Only a clean end of a confirmed snapshot means the whole
            // backlog arrived. A broken stream must not imply good health.
            let next = if snapshot {
                stream.message().await?
            } else {
                match tokio::time::timeout(LEGACY_BACKLOG_PAUSE, stream.message()).await {
                    Ok(message) => message?,
                    Err(_) => break,
                }
            };
            let Some(n) = next else { break };
            recent.keep(n, now);
        }
        Ok(recent)
    })
    .await
}

/// A container can keep its parent's procfs mount. Use the PID in that
/// mount's namespace, which may differ from the one returned by getpid().
fn controlling_pts(proc: &Path) -> Option<i32> {
    let pid = std::fs::read_link(proc.join("self")).ok()?;
    controlling_terminal(proc, pid.to_str()?.parse().ok()?).map(|(_, index)| index)
}

/// Only the daemon can bind this caller to an exact PTY. Never substitute
/// another session that happens to have the same number in a different devpts.
async fn here(
    mut client: ttx_api::v1::ttxd_client::TtxdClient<tonic::transport::Channel>,
    tty: Option<i32>,
) -> Result<Option<Terminal>, String> {
    let Some(index) = tty else { return Ok(None) };

    // With --storage, sudo relays the privileged calls. The daemon must
    // see this process as the peer for the terminal lookup.
    if crate::relay::enabled() {
        client = crate::client::connect_lazy().map_err(|e| e.to_string())?;
    }
    let reply = answer(async {
        match client
            .get_caller_terminal(GetCallerTerminalRequest {})
            .await
        {
            Err(e) if e.code() == tonic::Code::Unimplemented => Err(tonic::Status::unimplemented(
                "update ttxd to identify the caller's terminal",
            )),
            result => result,
        }
    })
    .await?;
    if reply.terminal.as_ref().is_some_and(|t| t.index != index) {
        return Err("the controlling terminal changed".to_owned());
    }
    Ok(reply.terminal)
}

/// A span of seconds in its two largest units.
fn span(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86_400 => format!("{}h {}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d {}h", secs / 86_400, secs % 86_400 / 3600),
    }
}

/// A terminal's recording id, once it has written anything.
fn recording(t: &Terminal) -> Option<String> {
    <[u8; 16]>::try_from(t.id.as_slice())
        .ok()
        .map(|b| ttx_id::Id::from_bytes(b).to_string())
}

impl Report {
    fn ago(&self, unix_ns: u64) -> String {
        span(self.now_unix_ns.saturating_sub(unix_ns) / 1_000_000_000)
    }

    fn text(&self) -> String {
        let Some(why) = self.down.clone() else {
            let mut lines = vec![("ttxd", self.daemon())];
            lines.extend(self.capture());
            lines.extend(self.lost());
            lines.extend(self.kept());
            lines.push(("indexer", self.indexer()));
            lines.extend(self.here());
            lines.extend(self.notices());
            lines.extend(self.storage());
            return render(&lines);
        };
        let mut lines = vec![("ttxd", why)];
        lines.extend(self.here());
        render(&lines)
    }

    fn capture(&self) -> Vec<(&'static str, String)> {
        let l = match &self.level {
            Ok(l) => l,
            Err(e) => return vec![("capture", format!("unknown: {e}"))],
        };
        let detached = if l.detached {
            " (kernel recording hooks detached)"
        } else {
            ""
        };
        let mut lines = vec![
            (
                "capture",
                format!("level {}: {}{detached}", l.level, level_meaning(&l.level)),
            ),
            (
                "",
                format!(
                    "typing into terminals that are not a ttx shell: {}",
                    if l.input { "on" } else { "off" }
                ),
            ),
        ];
        // Below `pipes` neither is recorded at all, which the level says.
        if l.level == "pipes" {
            if l.splices == Some(false) {
                lines.push((
                    "",
                    "what commands splice or sendfile is not kept: ttxd's log says why, where it loaded the hooks"
                        .to_owned(),
                ));
            }
            if let Some(skipped @ 1..) = l.skipped_hooks {
                lines.push((
                    "",
                    format!(
                        "the kernel skipped a hook {skipped} time{} since the hooks were loaded: at most so many command starts, ends, splices or writes without a terminal are missing",
                        if skipped == 1 { "" } else { "s" }
                    ),
                ));
            }
        }
        lines
    }

    /// What was lost here since counting began, a line for each cause.
    fn lost(&self) -> Vec<(&'static str, String)> {
        let l = match &self.level {
            Ok(l) => l,
            Err(e) => return vec![("lost", format!("unknown: {e}"))],
        };
        if l.losses_since_ms == 0 {
            return vec![("lost", "unknown: this ttxd keeps no totals".to_owned())];
        }
        let since = self.ago(l.losses_since_ms * 1_000_000);
        if l.losses.is_empty() {
            return vec![(
                "lost",
                format!("nothing in the {since} since counting began"),
            )];
        }
        let mut lines = vec![("lost", format!("in the {since} since counting began:"))];
        lines.extend(l.losses.iter().map(|loss| {
            let bytes = match loss.bytes {
                Some(n @ 1..) => format!(", {} known missing", human(n)),
                _ => String::new(),
            };
            let last = self.ago(loss.last_ms * 1_000_000);
            (
                "",
                format!(
                    "{} {}{bytes} (last {last} ago)",
                    loss.count,
                    lost_what(&loss.cause)
                ),
            )
        }));
        lines
    }

    /// What reaches back less far than it is promised to, a line for each.
    fn kept(&self) -> Vec<(&'static str, String)> {
        let Ok(l) = &self.level else {
            return Vec::new();
        };
        let promised = match l.promised_secs {
            None => return Vec::new(),
            Some(0) => return vec![("kept", "no age is promised".to_owned())],
            Some(secs) => days(secs),
        };
        let since_ns = l.reaches_since_ms * 1_000_000;
        let counted = self.now_unix_ns.saturating_sub(since_ns) / 1_000_000_000;
        if l.short_reaches.is_empty() && counted < l.promised_secs.unwrap_or(0) {
            return vec![(
                "kept",
                format!(
                    "no size limit took anything promised for {promised} since counting began {} ago",
                    self.ago(since_ns)
                ),
            )];
        }
        if l.short_reaches.is_empty() {
            return vec![(
                "kept",
                format!("no size limit took anything of the last {promised}, as promised"),
            )];
        }
        let short = l.short_reaches.iter().map(|short| {
            format!(
                "{} reaches back {} of {}: {} took what is older",
                kept_what(&short.what),
                self.ago(short.since_ms * 1_000_000),
                days(short.promised_secs),
                clean(&short.limit)
            )
        });
        let mut label = "kept";
        short
            .map(|line| (std::mem::take(&mut label), line))
            .collect()
    }

    fn daemon(&self) -> String {
        let mut text = "up".to_owned();
        if let Ok(l) = &self.level {
            if l.started_unix_ns > 0 {
                text += &format!(" {}", self.ago(l.started_unix_ns));
            }
            if !l.version.is_empty() {
                text += &format!(", version {}", clean(&l.version));
            }
        }
        text + &format!(", at {}", self.socket)
    }

    fn notice_span(&self) -> &'static str {
        match self.level.as_ref().map(|level| level.started_unix_ns) {
            Ok(start) if start > 0 && start <= self.now_unix_ns => {
                if self.now_unix_ns - start < RECENT_NS {
                    "since daemon start"
                } else {
                    "in the past hour"
                }
            }
            _ => "in available history",
        }
    }

    fn indexer(&self) -> String {
        let path = match &self.storage {
            Ok(s) => match &s.indexer {
                Some(path) => format!("{}, ", clean(path)),
                None => return "none: nothing is indexed for search".to_owned(),
            },
            Err(_) => String::new(),
        };
        let notices = match &self.notices {
            Ok(notices) => notices,
            Err(e) => return format!("{path}failures unknown: {e}"),
        };
        let mut failures = notices.entries.iter().filter(|n| n.kind == "indexer");
        let Some(last) = failures.next_back() else {
            return if notices.truncated {
                format!("{path}no failure notices in available history")
            } else {
                format!("{path}no failure notices {}", self.notice_span())
            };
        };
        let count = 1 + failures.count();
        format!(
            "{path}{}{count} failure notice{} {}, the last {} ago: {}",
            if notices.truncated { "at least " } else { "" },
            if count == 1 { "" } else { "s" },
            self.notice_span(),
            self.ago(last.unix_ns),
            clean(&last.text)
        )
    }

    /// This terminal, and the ttx shell it is, if it is one.
    fn here(&self) -> Vec<(&'static str, String)> {
        let Some(tty) = self.tty else {
            return vec![("here", "no controlling terminal".to_owned())];
        };
        let mut text = format!("pts{tty}");
        let mut pause = None;
        match &self.terminal {
            Err(_) if self.down.is_some() => {}
            Err(e) => text += &format!(", unknown to ttxd: {e}"),
            Ok(None) => text += ", not seen by ttxd",
            Ok(Some(t)) => {
                // At `shells` the kernel records no terminal; a ttx shell records its own.
                let shells_only = self.level.as_ref().is_ok_and(|l| l.level == "shells");
                if t.untracked {
                    pause = crate::client::pause_hint(t, self.now_unix_ns);
                    text += if pause.is_some() {
                        ", capture paused"
                    } else {
                        ", not recorded now (untracked or paused)"
                    };
                } else if shells_only {
                    text += ", not observed (level shells)";
                }
                text += &recording(t).map_or_else(
                    || ", no output recorded yet".to_owned(),
                    |id| format!(", recording {id}"),
                );
                if let Some(uid) = t.owner_uid {
                    text += &format!(", owner uid {uid}");
                }
                if let Some(label) = &t.label {
                    text += &format!(", labelled {}", clean(label));
                }
            }
        }
        let mut lines = vec![("here", text)];
        if let Some(hint) = pause {
            lines.push(("", hint));
        }
        if self.private {
            // Inherited, as `TTX_TERMINAL` below is.
            lines.push((
                "",
                "inside a private terminal (TTX_PRIVATE), which nothing records".to_owned(),
            ));
        }
        if let Some(shell) = &self.shell {
            // Inherited by whatever the shell started (a tmux server, say): not proof
            // that this terminal is the shell's.
            lines.push((
                "",
                format!(
                    "inside a ttx shell (TTX_TERMINAL), recorded as {}",
                    clean(shell)
                ),
            ));
        }
        lines
    }

    fn notices(&self) -> Vec<(&'static str, String)> {
        let recent = match &self.notices {
            Ok(recent) => recent,
            Err(e) => return vec![("notices", format!("unknown: {e}"))],
        };
        let notices = &recent.entries;
        if notices.is_empty() {
            let summary = if recent.truncated {
                "history incomplete".to_owned()
            } else {
                format!("none {}", self.notice_span())
            };
            return vec![("notices", summary)];
        }
        let shown = &notices[notices.len().saturating_sub(SHOWN)..];
        let mut lines = vec![(
            "notices",
            format!(
                "{} {}{}{}",
                notices.len(),
                self.notice_span(),
                if recent.truncated {
                    " (history incomplete)"
                } else {
                    ""
                },
                if shown.len() < notices.len() {
                    format!(", the last {}", shown.len())
                } else {
                    String::new()
                }
            ),
        )];
        for n in shown {
            lines.push((
                "",
                format!(
                    "{:>7} ago  {}: {}",
                    self.ago(n.unix_ns),
                    clean(&n.kind),
                    clean(&n.text)
                ),
            ));
        }
        lines
    }

    /// The raw recordings against their cap, then what the whole store takes on disk.
    fn storage(&self) -> Vec<(&'static str, String)> {
        let s = match &self.storage {
            Ok(s) => s,
            Err(e) => return vec![("storage", e.clone())],
        };
        let mut text = format!(
            "raw {} of {}",
            s.raw_bytes.map_or_else(|| "-".to_owned(), human),
            if s.raw_cap_bytes == 0 {
                "no limit".to_owned()
            } else {
                human(s.raw_cap_bytes)
            }
        );
        if let Some(free) = s.filesystem_available_bytes {
            text += &format!(", {} free on its filesystem", human(free));
        }
        let mut lines = vec![("storage", text)];
        if let Some(disk) = &s.disk {
            let known = |bytes: Option<u64>| bytes.map_or_else(|| "-".to_owned(), human);
            let parts = crate::client::disk_parts(disk)
                .map(|(part, bytes)| format!("{part} {}", known(bytes)));
            let total = known(crate::client::disk_total(disk));
            let age = crate::client::disk_age(disk, self.now_unix_ns);
            lines.push((
                "",
                format!(
                    "{total} on disk in all, oldest figure {age} old: {}",
                    parts.join(", ")
                ),
            ));
        }
        lines
    }

    /// `ttx.status/1`: a section per line, each with every key and its `error` (null when
    /// the section was read); a daemon that is down is reported here, not as `ttx.error/1`.
    fn json(&self) -> Value {
        let error = |r: Result<(), &String>| r.err().cloned();
        let level = self.level.as_ref().ok();
        let terminal = self.terminal.as_ref().ok().and_then(Option::as_ref);
        let seen = match &self.terminal {
            Ok(t) if self.tty.is_some() => Some(t.is_some()),
            _ => None,
        };
        let mut storage = crate::client::storage_fields(self.storage.as_ref().ok());
        storage["error"] = error(self.storage.as_ref().map(|_| ())).into();
        crate::json::object(
            "ttx.status/1",
            json!({
                "daemon": {
                    "socket": self.socket,
                    "up": self.down.is_none(),
                    "version": level.map(|l| crate::json::text(&l.version)),
                    "started": level.map_or(Value::Null, |l| crate::json::time(l.started_unix_ns)),
                    "error": self.down,
                },
                "capture": {
                    "level": level.map(|l| l.level.clone()),
                    "input": level.map(|l| l.input),
                    "detached": level.map(|l| l.detached),
                    "skipped_hooks": level.and_then(|l| l.skipped_hooks),
                    "splices": level.and_then(|l| l.splices),
                    "losses_since": level.map_or(Value::Null, |l| crate::json::time(l.losses_since_ms * 1_000_000)),
                    // Null where no totals are kept: an empty list says that nothing was lost.
                    "losses": level.filter(|l| l.losses_since_ms > 0).map(|l| {
                        l.losses
                            .iter()
                            .map(|loss| json!({
                                "cause": loss.cause,
                                "count": loss.count,
                                "bytes": loss.bytes,
                                "last": crate::json::time(loss.last_ms * 1_000_000),
                            }))
                            .collect::<Vec<_>>()
                    }),
                    "promised_secs": level.and_then(|l| l.promised_secs),
                    "reaches_since": level.filter(|l| l.promised_secs.is_some())
                        .map(|l| crate::json::time(l.reaches_since_ms * 1_000_000)),
                    // Null where nothing is known: an empty list says that every promise holds.
                    "short_reaches": level.filter(|l| l.promised_secs.is_some()).map(|l| {
                        l.short_reaches
                            .iter()
                            .map(|short| json!({
                                "what": short.what,
                                "since": crate::json::time(short.since_ms * 1_000_000),
                                "promised_secs": short.promised_secs,
                                "limit": short.limit,
                            }))
                            .collect::<Vec<_>>()
                    }),
                    "error": error(self.level.as_ref().map(|_| ())),
                },
                "terminal": {
                    "tty": self.tty.map(|i| format!("pts{i}")),
                    // Not an id (set by hand, say): the text says it as it is.
                    "shell_recording": self.shell.as_deref()
                        .and_then(|s| s.parse::<ttx_id::Id>().ok())
                        .map(|id| id.to_string()),
                    "seen": seen,
                    "recording": terminal.and_then(recording),
                    "store": terminal.and_then(recording),
                    "untracked": terminal.map(|t| t.untracked),
                    "pause_reason": terminal.and_then(crate::client::pause_reason),
                    "pause_remaining_secs": terminal.and_then(|t| crate::client::pause_remaining_secs(t, self.now_unix_ns)),
                    "owner_uid": terminal.and_then(|t| t.owner_uid),
                    "label": terminal.and_then(|t| t.label.clone()),
                    "error": error(self.terminal.as_ref().map(|_| ())),
                },
                "notices": {
                    "truncated": self.notices.as_ref().ok().map(|notices| notices.truncated),
                    "past_hour": self.notices.as_ref().ok().map(|notices| {
                        notices.entries
                            .iter()
                            .map(|n| json!({
                                "time": crate::json::time(n.unix_ns),
                                "kind": n.kind,
                                "text": n.text,
                            }))
                            .collect::<Vec<_>>()
                    }),
                    "error": error(self.notices.as_ref().map(|_| ())),
                },
                "storage": storage,
            }),
        )
    }
}

/// What a count of `cause` is of. One a newer ttxd counts is said as it names it.
fn lost_what(cause: &str) -> String {
    let what = match cause {
        "terminal-writes" => "terminal writes missed in whole or in part",
        "terminal-uncertain" => "terminal writes dropped: it was not certain whose they were",
        "process-events" => "process events lost: terminals open then end there",
        "commands" => "commands without a terminal not recorded",
        "output-unfollowed" => "commands or their children whose output was not followed",
        "output-cut-short" => "command outputs kept with less than is promised",
        "output-end-unknown" => "command outputs whose end never came",
        "output-unwritten" => "command outputs the store could not take",
        "run-limit" => "command starts and ends left out: a user had too many at once",
        "scripts" => "ssh commands not looked at for a script, or whose script was not kept",
        "storage" => "records dropped while the store could not be written",
        "crash" => "times ttxd ended without a clean stop",
        "takeover-cut" => "times replaced kernel programs were unloaded with records unread",
        "unindexed" => "segments expired before they could be searched",
        other => return clean(other),
    };
    what.to_owned()
}

/// What `what` of a [`ttx_api::v1::ShortReach`] is.
fn kept_what(what: &str) -> String {
    let known = match what {
        "pipes" => "the record of commands",
        "ptys" => "replay of observed terminals",
        "shells" => "replay of ttx shells",
        "output" => "command output",
        "text" => "searchable text",
        "host-log" => "the log of processes without a terminal",
        other => return clean(other),
    };
    known.to_owned()
}

/// An age as it is set: `30d`, not `30d 0h`.
fn days(secs: u64) -> String {
    if secs > 0 && secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else {
        span(secs)
    }
}

/// Labelled lines, the labels in a column.
fn render(lines: &[(&str, String)]) -> String {
    lines
        .iter()
        .map(|(label, text)| format!("{label:<9} {text}\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000_000;
    const NOW: u64 = 1_800_000_000 * SEC;

    fn healthy() -> Report {
        let notice = |ago: u64, kind: &str, text: &str| HealthNotice {
            unix_ns: NOW - ago * SEC,
            kind: kind.into(),
            text: text.into(),
            ..Default::default()
        };
        Report {
            socket: "/run/ttx/ttxd.sock".into(),
            down: None,
            level: Ok(LevelReply {
                level: "ptys".into(),
                version: "0.1.0".into(),
                started_unix_ns: NOW - (3 * 3600 + 12 * 60) * SEC,
                losses_since_ms: (NOW - 50 * 3600 * SEC) / 1_000_000,
                ..Default::default()
            }),
            tty: Some(4),
            terminal: Ok(Some(Terminal {
                id: vec![1; 16],
                index: 4,
                owner_uid: Some(1000),
                label: Some("build".into()),
                ..Default::default()
            })),
            shell: None,
            private: false,
            notices: Ok(RecentNotices {
                entries: vec![
                    notice(1500, "byte-drop", "3 bytes lost"),
                    notice(240, "indexer", "the indexer exited (signal 9): search lags"),
                ],
                truncated: false,
            }),
            storage: Err(STORAGE_HINT.into()),
            now_unix_ns: NOW,
        }
    }

    #[test]
    fn missing_notices_only_qualify_the_hour_the_gap_could_reach() {
        let event = |kind: &str, ago| HealthNotice {
            kind: kind.into(),
            unix_ns: NOW - ago,
            ..Default::default()
        };
        let mut report = healthy();
        let mut recent = RecentNotices::default();
        recent.keep(event("lost", 0), NOW);
        assert!(recent.truncated);
        recent.keep(event("indexer", RECENT_NS + 1), NOW);
        assert!(!recent.truncated);
        assert!(recent.entries.is_empty());

        recent.keep(event("lost", 0), NOW);
        recent.keep(event("retention", RECENT_NS), NOW);
        report.notices = Ok(recent);
        assert!(report.indexer().contains("available history"));
        assert!(report.text().contains("history incomplete"));
        let notices = &report.json()["notices"];
        assert_eq!(notices["truncated"], true);
        assert_eq!(notices["past_hour"].as_array().unwrap().len(), 1);
        report
            .notices
            .as_mut()
            .unwrap()
            .keep(event("indexer", SEC), NOW);
        assert!(report.indexer().contains("at least 1 failure notice"));
        report.notices = Err("unavailable".into());
        assert!(report.json()["notices"]["truncated"].is_null());
    }

    #[test]
    fn a_fresh_daemon_only_knows_about_notices_since_it_started() {
        let mut report = healthy();
        report.level.as_mut().unwrap().started_unix_ns = NOW - SEC;
        report.notices = Ok(RecentNotices::default());
        assert_eq!(report.indexer(), "no failure notices since daemon start");
        assert_eq!(report.notices()[0].1, "none since daemon start");
    }

    #[test]
    fn a_healthy_daemon_reads_as_one_screen() {
        let id = ttx_id::Id::from_bytes([1; 16]);
        assert_eq!(
            healthy().text(),
            format!(
                "ttxd      up 3h 12m, version 0.1.0, at /run/ttx/ttxd.sock\n\
                 capture   level ptys: every terminal\n\
                 \x20         typing into terminals that are not a ttx shell: off\n\
                 lost      nothing in the 2d 2h since counting began\n\
                 indexer   1 failure notice in the past hour, the last 4m ago: the indexer exited (signal 9): search lags\n\
                 here      pts4, recording {id}, owner uid 1000, labelled build\n\
                 notices   2 in the past hour\n\
                 \x20             25m ago  byte-drop: 3 bytes lost\n\
                 \x20              4m ago  indexer: the indexer exited (signal 9): search lags\n\
                 storage   root's: `ttx status --storage` asks sudo for it\n"
            )
        );
    }

    #[test]
    fn what_the_hooks_leave_out_is_said_where_it_would_be_recorded() {
        let mut report = healthy();
        let level = report.level.as_mut().unwrap();
        level.skipped_hooks = Some(1);
        level.splices = Some(false);
        assert!(!report.text().contains("skipped") && !report.text().contains("splice"));

        report.level.as_mut().unwrap().level = "pipes".into();
        assert!(report.text().contains("skipped a hook 1 time since"));
        assert!(report.text().contains("splice or sendfile is not kept"));
        assert_eq!(report.json()["capture"]["skipped_hooks"], 1);

        // An older daemon says neither.
        let level = report.level.as_mut().unwrap();
        level.skipped_hooks = None;
        level.splices = None;
        assert!(!report.text().contains("skipped") && !report.text().contains("splice"));
        assert!(report.json()["capture"]["splices"].is_null());
    }

    #[test]
    fn nothing_lost_is_said_only_by_a_daemon_that_counts() {
        use ttx_api::v1::LossTotal;
        let mut report = healthy();
        report.level.as_mut().unwrap().losses_since_ms = 0;
        assert!(report.text().contains("this ttxd keeps no totals"));
        assert_eq!(report.json()["capture"]["losses"], Value::Null);
        report.level.as_mut().unwrap().losses_since_ms = NOW / 1_000_000;

        let loss = |cause: &str, count, bytes| LossTotal {
            cause: cause.into(),
            count,
            bytes,
            last_ms: (NOW - 60 * SEC) / 1_000_000,
        };
        report.level.as_mut().unwrap().losses = vec![
            loss("output-cut-short", 2, Some(3 << 20)),
            loss("commands", 4, None),
            loss("one\x1b[2Jnew", 1, None),
        ];
        let text = report.text();
        assert!(!text.contains("nothing in") && !text.contains('\x1b'));
        assert!(text.contains("2 command outputs kept with less than is promised, "));
        assert!(text.contains("4 commands without a terminal not recorded (last "));
        let json = report.json();
        crate::contract::assert_documented(&json);
        assert_eq!(json["capture"]["losses"][0]["bytes"], 3 << 20);
        assert_eq!(json["capture"]["losses"][1]["bytes"], Value::Null);
    }

    #[test]
    fn what_a_size_limit_took_too_soon_is_said_until_the_promise_holds_again() {
        use ttx_api::v1::ShortReach;
        let mut report = healthy();
        // An older daemon, or one that has not looked yet.
        assert!(!report.text().contains("promised"));
        assert!(report.json()["capture"]["short_reaches"].is_null());

        let level = report.level.as_mut().unwrap();
        level.promised_secs = Some(30 * 86_400);
        level.reaches_since_ms = (NOW - 2 * 86_400 * SEC) / 1_000_000;
        assert!(
            report
                .text()
                .contains("took anything promised for 30d since counting began 2d 0h ago")
        );
        // Said of the whole age only once it was watched for as long.
        let level = report.level.as_mut().unwrap();
        level.reaches_since_ms = (NOW - 30 * 86_400 * SEC) / 1_000_000;
        assert!(
            report
                .text()
                .contains("kept      no size limit took anything of the last 30d")
        );
        assert_eq!(report.json()["capture"]["short_reaches"], json!([]));

        let short = |what: &str, days: u64| ShortReach {
            what: what.into(),
            since_ms: (NOW - days * 86_400 * SEC) / 1_000_000,
            promised_secs: 30 * 86_400,
            limit: "retention.output_cap".into(),
        };
        let level = report.level.as_mut().unwrap();
        level.short_reaches = vec![short("output", 6), short("a\x1b[2Jnew", 2)];
        let text = report.text();
        assert!(text.contains(
            "kept      command output reaches back 6d 0h of 30d: retention.output_cap took what is older\n"
        ));
        assert!(!text.contains('\x1b') && !text.contains("no size limit"));
        let json = report.json();
        crate::contract::assert_documented(&json);
        assert_eq!(json["capture"]["short_reaches"][0]["what"], "output");
    }

    #[test]
    fn status_explains_a_pause_even_before_the_first_recorded_byte() {
        let mut report = healthy();
        let t = report.terminal.as_mut().unwrap().as_mut().unwrap();
        t.untracked = true;
        t.id.clear();
        t.set_pause_reason(ttx_api::v1::PauseReason::Relay);
        assert!(report.text().contains("nested terminal"));
        assert_eq!(report.json()["terminal"]["pause_reason"], "relay");
        assert!(report.json()["terminal"]["pause_remaining_secs"].is_null());
    }

    #[test]
    fn root_sees_storage_and_an_untracked_ttx_shell_says_so() {
        let mut report = healthy();
        report.shell = Some("01a174cb-d9a3-7e92-8952-afbfc943d3fa".into());
        report.notices = Ok(RecentNotices::default());
        if let Ok(Some(t)) = &mut report.terminal {
            t.untracked = true;
            t.id.clear();
            t.label = None;
        }
        report.storage = Ok(StorageStatus {
            indexer: Some("/usr/local/bin/ttx".into()),
            raw_bytes: Some(3 << 30),
            raw_cap_bytes: 8 << 30,
            filesystem_available_bytes: Some(120 << 30),
            disk: Some(ttx_api::v1::DiskUsage {
                recordings_bytes: Some(4 << 30),
                text_bytes: Some(2 << 30),
                output_bytes: Some(1 << 30),
                index_bytes: Some(3 << 30),
                host_log_bytes: Some(1 << 30),
                other_bytes: Some(0),
                oldest_unix_ns: NOW - 45 * 60 * SEC,
            }),
            ..Default::default()
        });
        let text = report.text();
        let lines: Vec<&str> = text.lines().skip(4).collect();
        assert_eq!(
            lines,
            [
                "indexer   /usr/local/bin/ttx, no failure notices in the past hour",
                "here      pts4, not recorded now (untracked or paused), no output recorded yet, owner uid 1000",
                "          inside a ttx shell (TTX_TERMINAL), recorded as 01a174cb-d9a3-7e92-8952-afbfc943d3fa",
                "notices   none in the past hour",
                "storage   raw 3.0 GiB of 8.0 GiB, 120.0 GiB free on its filesystem",
                "          11.0 GiB on disk in all, oldest figure 45m old: recordings 4.0 GiB, text 2.0 GiB, output 1.0 GiB, index 3.0 GiB, host log 1.0 GiB, other 0 B",
            ]
        );
    }

    #[test]
    fn a_missing_daemon_leaves_only_what_is_known_here() {
        let report = Report {
            socket: "/run/ttx/ttxd.sock".into(),
            down: Some(
                "not reachable at /run/ttx/ttxd.sock: No such file or directory (os error 2)"
                    .into(),
            ),
            level: Err("ttxd is not reachable".into()),
            tty: Some(7),
            terminal: Err("ttxd is not reachable".into()),
            shell: None,
            private: false,
            notices: Err("ttxd is not reachable".into()),
            storage: Err("ttxd is not reachable".into()),
            now_unix_ns: NOW,
        };
        assert_eq!(
            report.text(),
            "ttxd      not reachable at /run/ttx/ttxd.sock: No such file or directory (os error 2)\n\
             here      pts7\n"
        );
        let json = report.json();
        crate::contract::assert_documented(&json);
        assert_eq!(json["daemon"]["up"], false);
        assert_eq!(json["capture"]["error"], "ttxd is not reachable");
        assert_eq!(json["capture"]["level"], Value::Null);
        assert_eq!(json["storage"]["raw_bytes"], Value::Null);
    }

    #[test]
    fn a_private_terminal_is_said_to_have_no_recording() {
        let mut report = healthy();
        report.private = true;
        let text = report.text();
        assert!(
            text.contains(
                "\n          inside a private terminal (TTX_PRIVATE), which nothing records\n"
            ),
            "{text}"
        );
        assert!(!text.contains("TTX_TERMINAL"), "{text}");
    }

    #[test]
    fn an_old_daemon_without_a_version_or_level_costs_only_those() {
        let mut report = healthy();
        report.level = Err("this daemon keeps no settings".into());
        let text = report.text();
        assert!(
            text.starts_with(
                "ttxd      up, at /run/ttx/ttxd.sock\ncapture   unknown: this daemon keeps no settings\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn the_json_has_a_section_per_line_with_errors_in_place() {
        let json = healthy().json();
        crate::contract::assert_documented(&json);
        let id = ttx_id::Id::from_bytes([1; 16]).to_string();
        assert_eq!(
            json["daemon"],
            json!({
                "socket": "/run/ttx/ttxd.sock",
                "up": true,
                "version": "0.1.0",
                "started": crate::json::rfc3339(NOW - (3 * 3600 + 12 * 60) * SEC),
                "error": null,
            })
        );
        assert_eq!(
            json["capture"],
            json!({
                "level": "ptys",
                "input": false,
                "detached": false,
                "skipped_hooks": null,
                "splices": null,
                "losses_since": crate::json::rfc3339(NOW - 50 * 3600 * SEC),
                "losses": [],
                "promised_secs": null,
                "reaches_since": null,
                "short_reaches": null,
                "error": null,
            })
        );
        assert_eq!(
            json["terminal"],
            json!({
                "tty": "pts4",
                "shell_recording": null,
                "seen": true,
                "recording": id,
                "store": id,
                "untracked": false,
                "pause_reason": null,
                "pause_remaining_secs": null,
                "owner_uid": 1000,
                "label": "build",
                "error": null,
            })
        );
        assert_eq!(json["notices"]["past_hour"][1]["kind"], "indexer");
        assert_eq!(
            json["notices"]["past_hour"][1]["time"],
            crate::json::rfc3339(NOW - 240 * SEC)
        );
        assert_eq!(json["storage"]["error"], STORAGE_HINT);
        assert_eq!(json["storage"]["raw_cap_bytes"], Value::Null);
    }

    #[test]
    fn under_sudo_the_terminal_is_the_topmost_sudos() {
        let proc = tempfile::tempdir().expect("tempdir");
        let pts = |n: u32| (136 << 8) | n;
        let write = |pid: &str, comm: &str, ppid: u32, tty: u32| {
            let dir = proc.path().join(pid);
            std::fs::create_dir(&dir).expect("mkdir");
            std::fs::write(
                dir.join("stat"),
                format!("{pid} ({comm}) S {ppid} 1 1 {tty} 0 4194304 0\n"),
            )
            .expect("write stat");
            std::fs::write(dir.join("status"), b"Uid:\t1000\t0\t0\t0\n").unwrap();
        };

        // fish on pts/3 > sudo on pts/3 > sudo's monitor on pts/9 > ttx on pts/9.
        write("40", "ttx", 30, pts(9));
        write("30", "sudo", 20, pts(9));
        write("20", "sudo", 10, pts(3));
        write("10", "fish (x)", 1, pts(3));
        std::os::unix::fs::symlink("40", proc.path().join("self")).unwrap();
        assert_eq!(controlling_terminal(proc.path(), 40), Some((20, 3)));
        assert_eq!(controlling_pts(proc.path()), Some(3));

        // An unprivileged process named sudo does not redirect the lookup.
        std::fs::write(
            proc.path().join("30/status"),
            b"Uid:\t1000\t1000\t1000\t1000\n",
        )
        .unwrap();
        assert_eq!(controlling_pts(proc.path()), Some(9));
    }

    #[test]
    fn a_pts_device_number_gives_its_index_and_nothing_else_does() {
        use ttx_api::procfs::pts_index;

        let dev = |major: u32, minor: u32| (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
        assert_eq!(pts_index(dev(136, 3)), Some(3));
        assert_eq!(pts_index(dev(136, 300)), Some(300));
        // tty1, a virtual console.
        assert_eq!(pts_index(dev(4, 1)), None);
        assert_eq!(pts_index(0), None);
    }
}
