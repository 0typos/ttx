"use strict";
// A code `ttx dashboard code` opened this page with: out of the address bar and
// its history before anything else, then signed in with as if typed.
const linkedCode = new URLSearchParams(location.hash.slice(1)).get("code");
if (linkedCode !== null) history.replaceState(null, "", location.pathname + location.search);
const byId = (id) => document.getElementById(id);
const { plainText, styledText, pictured, clip, isConversation, showsSession, sessionBegun, commandsGiven, inputPath, inputSource, inputSources, isSent, inputText } = Transcript;
const units = "BKMGT";
const api = async (path, init = {}) => {
  const response = await fetch(path, {
    ...init,
    headers: { "X-Ttx-Access": key, ...init.headers },
    cache: "no-store",
  });
  if (!response.ok) {
    const error = new Error(await response.text() || `HTTP ${response.status}`);
    error.status = response.status;
    throw error;
  }
  return response.json();
};

const sessionKey = "ttx-access";
let key = "";
try { key = sessionStorage.getItem(sessionKey) ?? ""; } catch {}
let socket = null;
let reconnect = null;
let socketDelay = 1000;
let manageRetention = false;
// This sign-in's code was minted with `--delete`.
let mayDelete = false;
// Leave to type into one terminal: its id, the seconds left, and the next send's number.
let control = null;
let sending = false;
let focusAfterSignIn = false;
let latest = null;
let baseline = null;
let dirty = false;
let busy = false;
let refreshing = false;
let mutation = 0;
// The sessions in view. Their commands are read as one stream.
let watched = [];
// The cabinet's two sets of sessions: `peek`, the one picked in the cabinet to look at, and
// `follow`, those being followed. The pane shows one set at a time, `viewing`, and `watched` is
// that set. `remember` keeps both for a reload.
const sets = { peek: watched, follow: [] };
let viewing = "peek";
const inSet = (set, id) => sets[set].some(terminal => terminal.id === id || terminal.recording === id);
let tapeSnapshot = "";
let streaming = null;
const outputPanels = new Map();
let refreshingOutputs = false;
let forceOutputRefresh = false;
let liveTerminals = new Map();
let managedToLive = new Map();
// The names given to sessions, by each key a session is kept under.
const labels = new Map();
let listedSessions = new Map();
let recordingRows = [];
let recordingByKey = new Map();
// The version of the whole listing those rows are, which the server then sends by what changed.
let listingVersion = null;
let listingWindowed = false;
// The live terminals as last sent: a report leaves out a section that has not changed.
let shownSessions = null;
let pauseClockOffset = 0;
let pauseTick = null;
// The runs still going, by recording: commands started without a terminal, as `ttx exec` or an
// agent starts them, whose launcher has not exited.
let openRuns = new Map();
let recordingFilter = null;
let sessionSearch = null;
let recordingRequest = 0;
let recordingRefreshAt = 0;
// When the page, already signed in, asked for the cabinet before the first report came.
let recordingsEarly = 0;
// Ended sessions' casts, shared by their replays and outputs: see castText.
const casts = new Map();
const castRoom = 16 << 20;
// When this page last knew each session or run live, by its own clock, and since when it has heard reports.
const liveSeen = new Map();
let reportsSince = null;
let historyPage = null;
let found = null;
// One replay per watched session, keyed by recording. `replay` is the one in front.
const replays = new Map();
let replay = null;
const idle = 3;
const outputLimit = 4 << 20;
// The clock places a command in its cast up to about this many seconds late.
const clockLate = 5;
let restore = null;
const openKey = "ttx-open";
function remember() {
  sets[viewing] = watched;
  try { sessionStorage.setItem(openKey, JSON.stringify({ follow: sets.follow.map(terminal => terminal.recording), peek: sets.peek[0]?.recording ?? null, viewing })); } catch {}
  renderViewing();
}
// The control that goes between the session picked and those followed says which is in view.
function renderViewing() {
  for (const control of byId("viewing").querySelectorAll("[data-view]")) control.setAttribute("aria-pressed", String(control.dataset.view === viewing));
  byId("viewing").querySelector('[data-view="peek"]').textContent = sets.peek.length ? "Selected" : "Overview";
  byId("back-latest").hidden = viewing !== "peek" || !sets.peek.length;
  byId("empty-following").hidden = viewing !== "follow" || sets.follow.length > 0;
  byId("session-placeholder").hidden = viewing !== "peek" || sets.peek.length > 0;
  label("viewing-count", sets.follow.length);
}
const raw = byId("raw-input");
const text = byId("text-input");
const save = byId("save");
const kinds = ["shells", "ptys", "pipes"];
const kindNames = { shells: "Shells", ptys: "Terminals", pipes: "Commands without a terminal" };
// Each limit the retention form sets: its input, its field in the storage report, how it is
// read and shown, and whether zero (left empty) means none.
const limits = [
  { input: raw, key: "raw_cap_bytes", read: parse, show: syntax },
  { input: text, key: "text_cap_bytes", read: parse, show: syntax },
  ...kinds.map((k) => ({ input: byId(`${k}-cap-input`), key: `${k}_cap_bytes`, read: optional(parse), show: none(syntax), none: true })),
  ...kinds.map((k) => ({ input: byId(`${k}-age-input`), key: `${k}_max_age_secs`, read: optional(parseAge), show: none(age), none: true })),
];

const sizeFmt0 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
const sizeFmt1 = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const SIZE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB"];
function size(value) {
  if (value === null) return "Awaiting sample";
  const n = Number(value);
  let unit = 0;
  while (unit < 4 && n >= 1024 ** (unit + 1)) unit++;
  return `${(unit ? sizeFmt1 : sizeFmt0).format(n / 1024 ** unit)} ${SIZE_UNITS[unit]}`;
}

// Keep exact counts alongside rounded sizes for reconciliation and hex offsets.
function exactSize(value) {
  return value >= 1024 ? `${size(value)} (${value.toLocaleString()} B)` : size(value);
}

function span(ms) {
  if (ms < 1000) return `${ms} ms`;
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${(ms / 1000).toFixed(1)} s`;
  return s < 3600 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${Math.floor(s / 3600)}h ${Math.floor(s % 3600 / 60)}m`;
}

function count(n, noun, plural = "s") {
  return `${n} ${noun}${n === 1 ? "" : plural}`;
}

const clockTodayFmt = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit", second: "2-digit" });
const clockFullFmt = new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "medium" });
function clock(ms) {
  const date = new Date(ms);
  return date.toDateString() === new Date().toDateString() ? clockTodayFmt.format(date) : clockFullFmt.format(date);
}

// How loaded commands are ordered. They arrive newest started first, which every other order falls back on.
const started = (a, b) => {
  const gap = BigInt(b.started_ns) - BigInt(a.started_ns);
  return gap > 0n ? 1 : gap < 0n ? -1 : 0;
};
const lasted = item => (item.ended_ms ?? Date.now()) - item.started_ms;
const sorts = {
  newest: started,
  oldest: (a, b) => started(b, a),
  // A command still running has not ended yet: it is the latest.
  ended: (a, b) => (b.ended_ms ?? Infinity) - (a.ended_ms ?? Infinity) || started(a, b),
  longest: (a, b) => lasted(b) - lasted(a) || started(a, b),
  failed: (a, b) => ["fail", "open", "unknown", "ok"].indexOf(state(a)) - ["fail", "open", "unknown", "ok"].indexOf(state(b)) || started(a, b),
  session: (a, b) => a.recording.localeCompare(b.recording) || started(a, b),
  // Listed by `byProcess`, not by comparing two rows.
  process: started,
};

// Commands under the command that started them, or that they were given to: what one source
// program ran, directly or through a shell it started, and what was typed or sent to the shell
// a program such as `ssh` held. Told by each command's process and its parent's, where the
// record has them; the rest stand alone. Newest first at each level but
// the first below a parent, which reads in the order it ran.
const processDepth = new WeakMap();
function startedUnder(commands) {
  const of = (item, pid) => pid == null ? null : `${item.recording}\n${pid}`;
  // A process number comes round again: a command's parent is the newest holder of the number started before it.
  const ordered = commands.toSorted((a, b) => started(b, a));
  const made = new Map();
  for (const item of ordered) {
    if (item.pid != null) {
      const k = of(item, item.pid);
      let list = made.get(k);
      if (!list) made.set(k, list = []);
      list.push(item);
    }
  }
  const parents = new Map();
  const kids = new Map();
  const roots = [];
  for (const item of ordered) {
    const parent = made.get(of(item, item.ppid))?.findLast(other => other !== item && started(other, item) >= 0);
    if (parent) {
      parents.set(item, parent);
      let list = kids.get(parent);
      if (!list) kids.set(parent, list = []);
      list.push(item);
    } else roots.push(item);
  }
  return { parents, kids, roots };
}
function byProcess(commands, { kids, roots }) {
  const out = [];
  const walk = (item, depth) => {
    // A number reused within what is loaded could make a loop: each row is listed once.
    if (processDepth.get(item) === out) return;
    out.push(item);
    processDepth.set(item, out);
    item.depth = depth;
    for (const kid of kids.get(item) ?? []) walk(kid, depth + 1);
  };
  for (const root of roots.toReversed()) walk(root, 0);
  // Anything a loop kept out of the roots still has its row.
  for (const item of commands) if (processDepth.get(item) !== out) walk(item, 0);
  return out;
}
let sortBy = "newest";
try { sortBy = sorts[localStorage.getItem("ttx-sort")] ? localStorage.getItem("ttx-sort") : "newest"; } catch {}
// Follow: the newest running command opens itself and shows its output as it is written.
let following = false;
try { following = sessionStorage.getItem("ttx-follow") === "1"; } catch {}
let tail = null;
let feedRows = [];

function state(item) {
  return item.ended === false ? "open" : item.exit === null ? "unknown" : item.exit === 0 ? "ok" : "fail";
}

function button(text, onclick) {
  const el = document.createElement("button");
  el.type = "button";
  el.className = "secondary";
  el.textContent = text;
  el.onclick = onclick;
  return el;
}

async function copy(el, value) {
  // An icon button keeps its picture and says the result beside it.
  const icon = el.classList.contains("icon");
  el.dataset.label ??= el.getAttribute("aria-label") ?? el.textContent;
  let said = "Copied";
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    said = "Copy failed";
  }
  if (icon) el.dataset.said = said; else el.textContent = said;
  label("announce", `${el.dataset.label}: ${said}`);
  setTimeout(() => {
    if (icon) delete el.dataset.said; else el.textContent = el.dataset.label;
    label("announce", "");
  }, 1200);
}

// Switch views without the hashchange handler moving focus to the page heading.
function go(view) {
  if (location.hash !== `#${view}`) history.pushState(null, "", `#${view}`);
  showView();
}

function syntax(value) {
  const bytes = BigInt(value);
  for (let i = 4; i > 0; i--) {
    const scale = 1024n ** BigInt(i);
    if (bytes >= scale && bytes % scale === 0n) return `${bytes / scale}${units[i]}`;
  }
  return value;
}

function parse(value) {
  const match = /^(\d{1,20})([KMGT]?)$/i.exec(value.trim());
  if (!match) return null;
  const bytes = BigInt(match[1]) * (1024n ** BigInt(match[2] ? units.indexOf(match[2].toUpperCase()) : 0));
  return bytes > 0n && bytes <= 18446744073709551615n ? bytes : null;
}

// As ttxd reads an age: seconds, or a lower-case s, m, h or d, within a u64.
function parseAge(value) {
  const match = /^(\d{1,20})([smhd]?)$/.exec(value.trim());
  if (!match) return null;
  const secs = BigInt(match[1]) * BigInt({ "": 1, s: 1, m: 60, h: 3600, d: 86400 }[match[2]]);
  return secs <= 18446744073709551615n ? secs : null;
}

function age(secs) {
  const n = BigInt(secs);
  for (const [unit, scale] of [["d", 86400n], ["h", 3600n], ["m", 60n]]) if (n % scale === 0n) return `${n / scale}${unit}`;
  return `${n}s`;
}

// A per-kind limit: empty or zero is none.
function optional(read) {
  return (value) => (["", "0"].includes(value.trim()) ? 0n : read(value));
}

function none(show) {
  return (value) => (value === "0" ? "" : show(value));
}

// A field an older daemon does not report is no limit.
function limitOf(storage, key) {
  return storage[key] ?? "0";
}

function label(id, value) {
  byId(id).textContent = value;
}

// A limit as the storage table shows it, marked where what is used has passed it.
function limitCell(id, used, cap, none) {
  const over = cap !== "0" && used !== null && BigInt(used) > BigInt(cap);
  byId(id).classList.toggle("over-target", over);
  label(id, cap === "0" ? none : over ? `${size(cap)}, ${size(BigInt(used) - BigInt(cap))} over` : size(cap));
}

function fill() {
  baseline = latest;
  for (const limit of limits) limit.input.value = limit.show(limitOf(latest, limit.key));
  dirty = false;
  byId("confirm").checked = false;
  controls();
}

function controls() {
  if (!baseline) return;
  const proposed = limits.map((limit) => limit.read(limit.input.value));
  const valid = proposed.every((n) => n !== null);
  const prior = limits.map((limit) => BigInt(limitOf(baseline, limit.key)));
  // No limit is looser than any.
  const loose = (n, i) => (limits[i].none && n === 0n ? 2n ** 64n : n);
  const changed = valid && proposed.some((n, i) => n !== prior[i]);
  const lowers = valid && proposed.some((n, i) => loose(n, i) < loose(prior[i], i));
  byId("decrease").hidden = !lowers;
  byId("reset").hidden = !dirty;
  save.disabled = busy || !changed || (lowers && !byId("confirm").checked);
  return { proposed, lowers };
}

// How many of the latest commands across all sessions are asked for and shown: the viewer's
// choice, kept in this browser.
const feedSizes = [25, 50, 100, 175, 250];
let feedLimit = 25;
try { feedLimit = feedSizes.find(n => n === Number(localStorage.getItem("ttx-feed"))) ?? 25; } catch {}
function setFeed(limit) {
  feedLimit = limit;
  try { localStorage.setItem("ttx-feed", limit); } catch {}
  byId("feed-size").value = limit;
}

// Whether that feed includes commands that had no terminal (an agent's). Left out unless the
// viewer turns them on, which is kept in this browser: an agent at work starts many a minute,
// and they have a section of their own in the cabinet.
let feedRuns = false;
try { feedRuns = localStorage.getItem("ttx-feed-runs") === "1"; } catch {}

// A report carries only the sections that changed since the last: the rest stand as they were.
function render(report) {
  if (report.storage) renderStorage(report.storage);
  renderMeta();
  if (report.running) {
    const before = openRuns;
    openRuns = new Map(report.running.map(run => [run.recording, run]));
    sawLive([...before.keys(), ...openRuns.keys()]);
  }
  // Shown again even unchanged: what says how long a session has been up reads the clock.
  if (report.sessions) {
    const sampled = Number.isSafeInteger(report.pause_sample_ms) ? report.pause_sample_ms : Date.now();
    pauseClockOffset = sampled - performance.now();
  }
  shownSessions = report.sessions ?? shownSessions;
  if (shownSessions) renderTerminals(shownSessions);
  if (report.commands) {
    feedRows = report.commands.slice(0, feedLimit);
    commandEntries("commands", feedRows);
    label("command-empty", report.history_error ?? (report.commands.length ? "" : "No indexed commands yet."));
  }
  if (report.notices) renderNotices(report.notices, report.health_error ?? null);
}

// Reports belong to this host. Only their identities are kept by the browser.
// The daemon can report missed notices at the very same sequence as a real event.
const ackKey = "ttx-health-acknowledged";
let activity = [];
let activityRequest = 0;
const activityKey = "ttx-activity-cleared";
const activityCleared = new Set();
const activityTitles = {
  "passkey-added": "Passkey registered",
  "passkey-changed": "Passkey permissions changed",
  "passkey-revoked": "Passkey revoked",
  "sessions-revoked": "Dashboard sign-ins ended",
  "issuer-extended": "Issuer expiry extended",
  "dashboard-started": "Dashboard started",
  "configuration-saved": "Configuration saved",
  "restart-requested": "Daemon restart requested",
  "capture-changed": "Capture settings changed",
  "retention-changed": "Retention settings changed",
  "recording-deleted": "Recording deleted",
  "recordings-pruned": "Recording cleanup completed",
  "compact-requested": "Output compaction requested",
  "store-reset": "Store reset requested",
};
const noticeId = item => item.id ?? JSON.stringify([item.run, item.seq ?? item.time_ms, item.kind]);
const clearedKey = "ttx-health-cleared";
const acknowledged = new Set();
const cleared = new Set();
let oldCutoff = 0;
let notices = [];
let healthError = null;
try { oldCutoff = Number(localStorage.getItem("ttx-notices-cleared")) || 0; } catch {}

function mergeReportIds(storageKey, ids, items = []) {
  try {
    for (const id of JSON.parse(localStorage.getItem(storageKey) ?? "[]")) ids.add(id);
  } catch {}
  for (const item of items) ids.add(noticeId(item));
  while (ids.size > 512) ids.delete(ids.values().next().value);
}
mergeReportIds(ackKey, acknowledged);
mergeReportIds(clearedKey, cleared);
mergeReportIds(activityKey, activityCleared);
window.addEventListener("storage", event => {
  if (event.key === ackKey) mergeReportIds(ackKey, acknowledged);
  else if (event.key === activityKey) mergeReportIds(activityKey, activityCleared);
  else if (event.key === clearedKey) mergeReportIds(clearedKey, cleared);
  else return;
  if (key) renderNotices();
});

// Store only the reports the viewer saw. An event arriving during the click stays new.
function markReports(items, storageKey, ids) {
  mergeReportIds(storageKey, ids, items);
  try {
    localStorage.setItem(storageKey, JSON.stringify([...ids]));
    if (oldCutoff && storageKey === ackKey) localStorage.removeItem("ttx-notices-cleared");
    label("ack-error", "");
  } catch {
    label("ack-error", "This browser could not save report changes. They apply only to this tab until reload.");
  }
}

// Use the unit the daemon counts. A report can describe many writes, or an
// additional batch held back by the one-minute reporting limit.
const noticeKinds = {
  "byte-drop": { title: "Terminal output was missed", target: "evidence",
    quantity: /missed part or all of (\d+) terminal writes/, unit: "terminal write",
    means: "Some terminal output never reached the recorder. The count covers the whole host.",
    act: "Check replays near the report time for gaps. If losses keep rising, check CPU load on the host." },
  "meta-drop": { title: "Process events were missed", target: "evidence",
    quantity: /^(\d+) process events were lost/, unit: "process event",
    means: "Commands may be missing or sessions may appear to end immediately.",
    act: "Check the process tracking counters. Repeated losses during bursts can point to host overload." },
  "run-capacity": { title: "Some program launches were missed", target: "evidence",
    quantity: /^(\d+) execution events omitted/, unit: "execution event",
    means: "A run reached its tracking limit. The recorder prioritized output and exits for programs already running.",
    act: "Look for a launcher repeatedly starting background processes. Check for unfollowed commands in the latest sample." },
  "storage-failing": { title: "Recording stopped during a disk write failure", target: "usage",
    means: "Activity is lost while the store cannot write. The disk may be full or failing.",
    act: "Check available space on the store volume now. If space is available, check the system journal for I/O errors." },
  "storage-recovered": { title: "Recording resumed after a storage outage",
    means: "The store could write again. Anything missed during the outage cannot be replayed.",
    act: "Check the reported loss below and look for gaps around this time in session replays." },
  "private-quota": { title: "A shell upload is waiting for space", target: "usage",
    means: "A user reached a file or byte limit. Unsent recording data remains in the local spool.",
    act: "Check the reported file count and size, then review shell usage and retention limits." },
  "retention-host-log-protected": { title: "The host log exceeded its cap", target: "config",
    means: "Nothing more can be removed from the host log. What is left is still being written, could not be read, or says whose recordings are whose.",
    act: "Raise retention.host_log_cap in the configuration file. If the journal names a segment that could not be read, check the disk." },
  "retention-text-protected": { title: "Searchable text exceeded its limit", target: "usage",
    means: "Cleanup kept text for recordings that are still active or lack proof of closure.",
    act: "Compare searchable text usage with its limit. If the excess persists, check which sessions are still open." },
  "retention-reach": { title: "A size limit removed data sooner than promised", target: "config",
    means: "Something younger than retention.promised_age was removed to stay within a size limit. The report says how far back that data now reaches, and which limit it was.",
    act: "Raise the setting the report names, if it names one, or lower retention.promised_age." },
  "retention-unindexed": { title: "Recordings expired before indexing", target: "usage",
    means: "The hard storage limit, or a user's cap for run records, forced cleanup before the indexer could read these segments. Their contents are missing from search.",
    act: "Check that the history indexer is enabled below. Review recording limits if indexing regularly falls behind." },
  "retention-over-limit": { title: "Cleanup could not meet the recording limit", target: "usage",
    means: "The remaining recordings were active or still waiting for indexing.",
    act: "Check free disk space and compare usage to each limit. Look for long-running sessions or a stalled indexer." },
  "retention-failed": { title: "Recording cleanup failed",
    means: "Cleanup could not finish. Storage may grow beyond the configured limits.",
    act: "Check the reported error and the daemon journal for disk or permission failures." },
  "index-corrupt": { title: "The search index is damaged",
    means: "The history indexer found its index file damaged and stopped. Search is incomplete and nothing new is indexed. Recording is not affected.",
    act: "Check the disk for errors, then run \"ttx store rebuild-index\" as root. \"Rebuild a damaged index\" in the operator guide says what a rebuild loses." },
  "index-damaged": { title: "Recordings could not be indexed",
    means: "The history indexer could not read some recordings and set them aside. Their contents are missing from search. It tries them again when they change, and within the hour.",
    act: "The daemon journal names each recording and the error. Check the disk for read errors." },
  "retention-pack": { title: "Command output maintenance failed",
    means: "The recorder could not write, count or expire a pack of saved output. Output in a pack that cannot be counted does not expire one piece at a time. The recorder reads such a pack again when it changes, and within the hour, and, if an output age is set, removes it whole once its last write is older than that.",
    act: "Check available storage and the daemon journal around this report, which names the pack." },
  "retention-free-floor": { title: "The store’s disk is low on free space", target: "usage",
    means: "Free space fell under retention.min_free. Cleanup expires the oldest replay recordings whose text is indexed, whatever the size limits allow, so recording can continue. Their text stays searchable.",
    act: "Find what is filling the disk. If the report says no segment was left to expire, free space another way before recording stops. A report at start that no floor is kept means the disk is smaller than the setting." },
  "retention-age-unindexed": { title: "Age limits need the history indexer", target: "usage",
    means: "Most recordings cannot expire by age until their text is indexed.",
    act: "Check the history indexer setting below. Enable indexing or review the configured maximum ages." },
  "recorder-restarted": { routine: true, title: "Recorder restarted after a clean stop",
    means: "The recorder is back online. The interval can include time the host was powered off.",
    act: "For an unexpected delay, check when ttxd started in the system journal." },
  "unclean-start": { title: "Recorder recovered after an unexpected stop",
    means: "The last check-in can precede the crash. An interruption does not establish how much output was lost.",
    act: "Check the journal for ttxd exits and host reboots. Look for gap markers in recordings from this interval." },
  "indexer": { title: "The search indexer stopped",
    means: "New commands may take longer to appear in search. Recording can continue while the indexer restarts.",
    act: "The recorder retries automatically. If this repeats, check the exit reason in the journal and the indexer path below." },
  "capture-settings": { title: "Saved capture settings could not be read", target: "recorded",
    means: "Host capture and typing were disabled at startup. Only ttx shell sessions could still be recorded.",
    act: "Check the settings error below and confirm the intended recording level before reapplying it." },
  "privacy-stop": { title: "Host capture stopped to protect a private session", target: "recorded",
    means: "A privacy mark could not be applied. Host recording and typing stopped to avoid recording private activity.",
    act: "Check the daemon journal and verify privacy protection before re-enabling capture." },
  "proxy-interrupted": { title: "A shell recording may end early",
    means: "The shell ended before the recorder confirmed that it saved the final output.",
    act: "Check the end of the replay around this time. If this repeats, check how the shell processes are stopping." },
  "pty-owner": { title: "Terminal ownership information is incomplete",
    means: "A kernel hook that identifies a terminal’s owner was unavailable.",
    act: "Check the daemon startup journal for hook errors and confirm kernel support." },
  "rules": { title: "A capture rule could not be applied", target: "config",
    means: "The affected rule may have changed what was recorded.",
    act: "Review the named rule and correct its configuration before relying on it." },
  "ids-migrated": { title: "Old recording names appeared again",
    means: "A program using the previous identifier format wrote to the store.",
    act: "Verify that every running recorder and client uses the current version." },
  "lost": { title: "Some health reports were missed",
    means: "The dashboard was behind the daemon’s report buffer. This alone does not imply lost recordings.",
    act: "Check the daemon journal for earlier notices that are missing from this log." },
  "retention-output": { routine: true, title: "Command output expired at the size limit", target: "config",
    means: "Cleanup removed older output to meet a user’s output limit. Command history can still show what ran.",
    act: "Check retention.output_cap in Configuration to see how much output each user can keep." },
  "retention-output-age": { routine: true, title: "Command output expired by age", target: "config",
    means: "Saved stdout or stderr reached its age limit. The command may still appear in history without its original bytes.",
    act: "Check retention.output_max_age in Configuration to see how long output is kept." },
  "retention-text": { routine: true, title: "Searchable text expired at the size limit", target: "usage",
    means: "Cleanup removed older text segments to stay within the search budget. Searches may no longer find their contents.",
    act: "Review the searchable text limit if searches need to reach further back." },
  "retention-host-log": { routine: true, title: "The host log was cut back to its cap", target: "config",
    means: "Cleanup removed the oldest starts and ends of processes that had no terminal. Recordings, their commands and who owns them are not affected.",
    act: "Check retention.host_log_cap in Configuration to see how much of the host log is kept." },
  "retention-age": { routine: true, title: "Recordings expired by age", target: "usage",
    means: "Recording segments reached their maximum age. Indexed text may still be searchable after replay expires.",
    act: "Review the age limits for shells, terminals and pipes if you need longer replay history." },
};
const noticeKind = kind => Object.hasOwn(noticeKinds, kind) ? noticeKinds[kind] : {
  title: kind, act: "Check the original report and the daemon journal around this time.",
};

function issueTitle(known, items) {
  if (!known.quantity) return known.title;
  let total = 0n;
  for (const { message } of items) {
    const match = known.quantity.exec(message) ?? /^(\d+) more of the above in the last minute$/.exec(message);
    if (!match) return known.title;
    total += BigInt(match[1]);
  }
  return `${total.toLocaleString()} ${known.unit}${total === 1n ? "" : "s"} missed`;
}

// Older recorders and unavailable timestamps still show the original report.
function recoveryTimes(report) {
  const crash = report.kind === "unclean-start";
  if (!crash && report.kind !== "recorder-restarted") return null;
  const times = /(?:Stopped|Last confirmed) at (\S+)\. Ready at (\S+)\. Recorder offline for (.+?)\.(?: |$)(.*)$/.exec(report.message);
  if (!times) return null;
  const from = Date.parse(times[1]), ready = Date.parse(times[2]);
  if (!Number.isFinite(from) || !Number.isFinite(ready) || ready < from) return null;
  return { from, ready, label: crash ? "Last confirmed" : "Stopped", duration: times[3], note: times[4] };
}

// A fast restart can start and finish in the same second.
function recoveryStamp(ms) {
  return new Date(ms).toLocaleString(undefined, {
    year: "numeric", month: "numeric", day: "numeric", hour: "numeric",
    minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3,
  });
}

function investigate(control, { target }, time, recovery) {
  const panes = { usage: "Review usage and limits", recorded: "Check recording settings" };
  if (target === "evidence") {
    control.textContent = "View capture evidence";
    control.onclick = () => {
      byId("capture-evidence").open = true;
      byId("capture-evidence").querySelector("summary").focus();
    };
  } else if (target === "config") {
    control.textContent = "Review configuration";
    control.onclick = () => { go("config"); byId("config-title").focus(); };
  } else if (panes[target]) {
    control.textContent = panes[target];
    control.onclick = () => { storagePane(target); byId("storage-tabs").querySelector('[aria-selected="true"]').focus(); };
  } else {
    const at = Math.floor(time / 1000);
    control.textContent = "Copy journal command";
    const start = Math.floor((recovery?.from ?? time) / 1000);
    control.title = `journalctl -u ttxd --since @${Math.max(0, start - 300)} --until @${at + 60}`;
    control.onclick = () => copy(control, control.title);
  }
}

function issueRow(items, expanded) {
  const { kind, time_ms, message } = items[0];
  const known = noticeKind(kind);
  const row = byId("notice-row").content.firstElementChild.cloneNode(true);
  row.dataset.kind = kind;
  const title = issueTitle(known, items);
  const recovery = recoveryTimes(items[0]);
  row.querySelector("h3").textContent = recovery ? `${title} · ${recovery.duration}` : title;
  row.querySelector(".notice-impact").textContent = known.means ?? message;
  row.querySelector(".notice-action").textContent = known.act;
  if (["indexer", "storage-recovered", "rules", "retention-failed", "retention-reach", "private-quota", "lost"].includes(kind)) {
    const specific = items.find(item => !/^\d+ more of the above/.test(item.message));
    if (specific) row.querySelector(".notice-impact").after(Object.assign(document.createElement("code"), { textContent: specific.message }));
  }
  const ack = row.querySelector(".ack");
  ack.setAttribute("aria-label", `Acknowledge ${title}`);
  ack.onclick = () => acknowledgeIssues(items);
  investigate(row.querySelector(".investigate"), known, time_ms, recovery);
  const details = row.querySelector("details");
  details.open = expanded.has(kind);
  const first = items.at(-1).time_ms;
  const range = first === time_ms ? timestamp(time_ms) : `${timestamp(first)} – ${dayOf(first) === dayOf(time_ms) ? new Date(time_ms).toLocaleTimeString() : timestamp(time_ms)}`;
  details.querySelector("summary").textContent = `${count(items.length, "report")} · ${range}`;
  if (kind === "byte-drop" || kind === "meta-drop") {
    details.append("Host-wide counts cannot identify the affected terminal.");
  }
  for (const report of items) {
    const line = document.createElement("p");
    const text = `${timestamp(report.time_ms)} · ${report.message}`;
    line.append(Object.assign(document.createElement("span"), { textContent: text }), clearButton(report));
    details.append(line);
  }
  return row;
}

// A later recovery in the same daemon run supersedes the write failure.
// The recovery still reports the gap and the original failure stays in the log.
function noticeStates() {
  const recovered = new Set();
  return notices.map(item => {
    if (item.kind === "storage-recovered") recovered.add(item.run);
    if (cleared.has(noticeId(item))) return "Cleared";
    if (noticeKind(item.kind).routine) return "Routine";
    if (acknowledged.has(noticeId(item))) return "Acknowledged";
    if (item.kind === "storage-failing" && recovered.has(item.run)) return "Recovered";
    return "New";
  });
}

function clearButton(report) {
  const clear = button("Clear", () => clearReport(report, clear));
  clear.dataset.report = noticeId(report);
  const title = report.id ? `${activityTitles[report.kind]} · ${report.target}` : `${noticeKind(report.kind).title} · report ${report.seq}`;
  clear.setAttribute("aria-label", `Clear ${title} · ${timestamp(report.time_ms)}`);
  return clear;
}

function clearReport(report, control) {
  const list = control.closest("ul, ol");
  const controls = () => [...list.querySelectorAll("button[data-report]")].filter(el => el.checkVisibility());
  const index = controls().indexOf(control);
  if (report.id) markReports([report], activityKey, activityCleared);
  else markReports([report], clearedKey, cleared);
  renderNotices();
  const buttons = controls();
  const next = buttons[index] ?? buttons[index - 1] ?? list.querySelector(".ack") ?? byId("health-log").querySelector("summary");
  next.focus({ preventScroll: true });
  label("announce", "Report cleared in this browser. Show cleared in the event log to read it again.");
}

function eventRow(report) {
  const row = byId("event-row").content.firstElementChild.cloneNode(true);
  const known = noticeKind(report.kind);
  row.dataset.id = noticeId(report);
  row.querySelector("time").textContent = timestamp(report.time_ms);
  const recovery = recoveryTimes(report);
  const amount = known.routine && /^(\d+) /.exec(report.message);
  const title = row.querySelector("b");
  title.textContent = report.id ? `${activityTitles[report.kind] ?? report.kind} · ${report.target}` : issueTitle(known, [report]);
  if (recovery) title.append(` · ${recovery.duration.replace(/(\d) /g, "$1\u00a0")}`);
  if (amount) {
    const single = amount[1] === "1";
    const unit = report.kind.startsWith("retention-output")
      ? (single ? "command or run" : "commands or runs")
      : (single ? "segment" : "segments");
    title.append(` · ${amount[1]} ${unit}`);
  }
  row.append(clearButton(report));
  const details = row.querySelector("details");
  details.ontoggle = () => {
    if (!details.open) return;
    details.ontoggle = null;
    const facts = row.querySelector(".event-facts");
    const field = (name, text, mono = false) => {
      if (!text) return;
      const value = document.createElement("dd");
      value.append(mono ? Object.assign(document.createElement("code"), { textContent: text }) : text);
      facts.append(Object.assign(document.createElement("dt"), { textContent: name }), value);
    };
    const action = row.querySelector(".investigate");
    if (report.id) {
      field("Source", "Dashboard activity");
      field("Actor", report.actor, true);
      field("Target", report.target, true);
      field("Previous access", report.before, true);
      field("New access", report.after, true);
      field("Result", report.message);
      action.hidden = true;
    } else {
      const batch = /^\d+ more of the above/.test(report.message) ? "Additional occurrences in the previous minute. " : "";
      if (recovery) {
        field(recovery.label, recoveryStamp(recovery.from));
        field("Ready", recoveryStamp(recovery.ready));
        field("Time offline", recovery.duration);
        field("Details", recovery.note);
      } else field("Report", report.message, true);
      field("Impact", batch + (known.means ?? ""));
      field("Next step", known.act);
      field("Source", `${report.kind} · Report #${report.seq}`, true);
      field("Daemon run", report.run, true);
      investigate(action, known, report.time_ms, recovery);
    }
  };
  return row;
}

function renderHealthLog(states = noticeStates()) {
  const log = byId("health-events");
  const source = byId("event-filter").value;
  const entries = [];
  if (source !== "activity") notices.forEach((report, i) => entries.push([report, states[i]]));
  if (source !== "health") {
    for (const event of activity) entries.push([event, activityCleared.has(event.id) ? "Cleared" : "Recorded"]);
  }
  const removed = entries.filter(([, state]) => state === "Cleared").length;
  const show = byId("show-cleared");
  show.parentElement.hidden = !removed;
  if (!removed) show.checked = false;
  const visible = entries.length - (show.checked ? 0 : removed);
  label("health-log-count", byId("health-log").open ? `· ${visible} shown${removed ? ` · ${removed} cleared` : ""}` : "· Capture health and dashboard activity");
  label("all-cleared", removed ? "All reports cleared. Select Show cleared to read them again." : "No events from this source yet.");
  byId("all-cleared").hidden = visible !== 0;
  if (!byId("health-log").open) return log.replaceChildren();

  // Reuse expanded reports across feed refreshes, including their focused controls.
  const previous = new Map([...log.children].map(row => [row.dataset.id, row]));
  const focused = log.contains(document.activeElement) ? document.activeElement : null;
  const rows = [];
  entries.sort(([a], [b]) => b.time_ms - a.time_ms);
  entries.forEach(([report, state]) => {
    const isCleared = state === "Cleared";
    if (isCleared && !show.checked) return;
    const row = previous.get(noticeId(report)) ?? eventRow(report);
    row.dataset.state = row.querySelector(".event-state").textContent = state;
    row.querySelector("[data-report]").hidden = isCleared;
    rows.push(row);
  });
  log.replaceChildren(...rows);
  focused?.focus({ preventScroll: true });
}
async function loadActivity() {
  if (!key || !byId("health-log").open || byId("health-log").closest("[hidden]")) return;
  const request = ++activityRequest;
  try {
    const result = await api("/api/activity");
    if (!key || request !== activityRequest) return;
    activity = result.events ?? [];
    label("activity-status", result.missed ? "Some activity could not be saved. Check the dashboard service log."
      : result.persistent === false ? "Dashboard activity is kept until this dashboard stops." : "");
    renderHealthLog();
  } catch (error) {
    if (!key || request !== activityRequest) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("activity-status", `Dashboard activity unavailable. ${error.message}`);
  }
}

byId("event-filter").onchange = () => renderHealthLog();
byId("health-log").ontoggle = () => {
  renderHealthLog();
  loadActivity();
};
for (const link of document.querySelectorAll(".open-events")) link.onclick = () => {
  byId("event-filter").value = "activity";
  storagePane("health");
  go("storage");
  const log = byId("health-log");
  log.open = true;
  renderHealthLog();
  log.querySelector("summary").focus();
  log.scrollIntoView({ block: "start" });
};
byId("show-cleared").onchange = () => renderHealthLog();

function acknowledgeIssues(items) {
  markReports(items, ackKey, acknowledged);
  renderNotices();
  const next = byId("notices").querySelector(".ack") ?? byId("health-log").querySelector("summary");
  next.focus({ preventScroll: true });
  label("announce", `${count(items.length, "report")} acknowledged. Available in the event log.`);
}

function renderNotices(listed = notices, error = healthError) {
  notices = listed;
  healthError = error;

  // Migrate the old "Clear notices" cutoff once. A timestamp alone must
  // never suppress a future event with the same time or after a clock change.
  if (oldCutoff && notices.length) {
    markReports(notices.filter(item => item.time_ms <= oldCutoff), ackKey, acknowledged);
    oldCutoff = 0;
  }
  const states = noticeStates();
  const groups = new Map();
  notices.forEach((item, i) => {
    if (states[i] !== "New") return;
    if (!groups.has(item.kind)) groups.set(item.kind, []);
    groups.get(item.kind).push(item);
  });

  const list = byId("notices");
  const focused = document.activeElement;
  const kind = focused.closest("#notices li")?.dataset.kind;
  const expanded = new Set([...list.querySelectorAll("details[open]")].map(el => el.closest("li").dataset.kind));
  list.replaceChildren(...[...groups.values()].map(items => issueRow(items, expanded)));
  if (kind) {
    const current = [...list.children].find(el => el.dataset.kind === kind);
    const report = current && focused.dataset.report &&
      [...current.querySelectorAll("[data-report]")].find(el => el.dataset.report === focused.dataset.report);
    const selector = focused.matches("summary") ? "summary" : focused.matches(".ack") ? ".ack" : ".investigate";
    (report ?? current?.querySelector(selector))?.focus({ preventScroll: true });
  }
  const asking = groups.size;
  for (const id of ["notice-count", "health-count"]) {
    byId(id).firstElementChild.textContent = asking;
    byId(id).hidden = !asking;
  }
  label("health-summary", asking ? `· ${count(asking, "issue")} to review` : "");
  label("health-error", error ?? "");
  label("health-empty", asking ? "" : notices.length ? "No new issues. Earlier reports are in the event log."
    : error ? "" : "No health reports yet.");
  byId("health-guidance").hidden = !asking;
  byId("ack-all").hidden = !asking;
  byId("ack-all").onclick = () => acknowledgeIssues([...groups.values()].flat());
  renderHealthLog(states);
}

function renderCapture(sample) {
  const rows = byId("capture-counters");
  if (!sample) {
    label("capture-interval", "· Waiting for a complete sample");
    rows.replaceChildren();
    return;
  }
  const c = sample;
  label("capture-interval", `· ${timestamp(c.from_ms)} – ${clock(c.to_ms)}`);
  const metric = (value, description, tone = "loss", format = n => n.toLocaleString()) => {
    const part = document.createElement("span");
    const number = document.createElement("b");
    number.textContent = value == null ? "—" : format(value);
    number.className = value == null || Number(value) === 0 ? "quiet" : tone;
    const unit = Number(value) === 1 ? description.replace(/\b(calls|writes|events|lists|commands|records)\b/, word => word.slice(0, -1)) : description;
    part.append(number, ` ${unit}`);
    return part;
  };
  const volume = (bytes, description, tone) => metric(bytes, description, tone, size);
  const sync = Object.assign(document.createElement("span"), {
    className: c.synced_ms == null ? "loss" : "synced",
    textContent: c.synced_ms == null ? "sync unconfirmed" : "Synced " + timestamp(c.synced_ms),
  });
  const limits = [];
  if (c.limited_output_bytes > 0) {
    const reasons = [
      [c.output_write_limit_bytes, "over the per-write cap"],
      [c.output_rate_bytes, "over the rate limit"],
      [c.output_ceiling_bytes, "past the lifetime cap"],
      [c.output_contention_bytes, "skipped when writers overlapped"],
    ];
    const details = reasons.every(([value]) => value != null)
      ? reasons.filter(([value]) => value > 0).map(([value, why]) => volume(value, why))
      : ["Breakdown unavailable for this interval"];
    limits.push(["Why limited", ...details]);
  }
  const entries = [
    ["PTY calls", metric(c.pty_calls, "calls", "total"), metric(c.untracked_calls, "skipped by policy", "total")],
    ["Terminal loss", metric(c.incomplete_calls, "incomplete writes"), volume(c.missing_pty_bytes, "of output missed")],
    ["Process tracking", metric(c.lost_metadata, "metadata events lost"), metric(c.lost_arguments, "argument lists missed")],
    ["Command output", metric(c.unfollowed_commands, "commands unfollowed"), metric(c.lost_output_records, "records lost")],
    ["Unsent output", volume(c.missing_output_bytes, "total"), volume(c.limited_output_bytes, "outside the capture budget", "total")],
    ...limits,
    ["Daemon", metric(c.skipped_records, "records skipped"), sync],
    ["Ring cursor", c.acknowledged_cursor == null ? "Unavailable without pinned receipts" : metric(c.acknowledged_cursor, "acknowledged", "total")],
    ["Boot ID", c.boot], ["Ring map", c.byte_map], ["eBPF object", c.object],
  ];
  rows.replaceChildren(...entries.flatMap(([name, ...values]) => {
    const dd = document.createElement("dd");
    dd.append(...values.map(value => value ?? "—"));
    return [Object.assign(document.createElement("dt"), { textContent: name }), dd];
  }));
}

function renderService(storage, now = Date.now()) {
  const { index_progress: scan, service } = storage;
  const elapsed = ms => span(Math.max(0, now - ms));
  const completed = scan?.completed_ms;
  const started = scan?.started_ms;
  const late = now - (completed ?? started) > 120000;
  const facts = [];
  let summary = storage.indexer ? "Waiting for first scan" : "Indexer disabled";
  if (completed != null) {
    summary = `Full scan ${elapsed(completed)} ago`;
    facts.push(["Last successful scan", clock(completed)]);
    if (scan.duration_ms != null) facts.push(["Scan duration", span(scan.duration_ms)]);
  }
  if (started != null) {
    summary = `Scanning for ${elapsed(started)}`;
    facts.push(["Scan started", clock(started)]);
  }
  if (scan?.retrying) summary = "Retrying · results may be incomplete";
  else if (late) summary += " · scan overdue";
  label("scan-summary", "· " + summary);
  byId("scan-summary").classList.toggle("warn", Boolean(scan?.retrying || late));

  const cpu = service?.cpu_millicores == null ? null : (service.cpu_millicores / 10).toFixed(1) + "%";
  label("service-summary", service ? `· ${cpu ? `CPU ${cpu} · ` : ""}${size(service.memory_bytes)} total` : "");
  if (service) {
    if (cpu) facts.push(["Average CPU", cpu + " of one core"]);
    facts.push(["Service memory", size(service.memory_bytes)],
      ["Anonymous memory", size(service.anon_bytes)],
      ["File cache", size(service.file_bytes)],
      ["Reclaimable kernel memory", size(service.reclaimable_slab_bytes)]);
    if (service.memory_high_bytes != null) facts.push(["Memory soft limit", size(service.memory_high_bytes)]);
    if (service.high_events != null) facts.push(["Memory throttles", service.high_events.toLocaleString()]);
  }
  label("service-note", service
    ? "The service includes capture, indexing and search. Linux can reclaim cache and kernel memory. Memory throttles count times the kernel slowed service tasks to reclaim memory."
    : "Resource usage requires a sample from the dedicated ttxd service.");
  byId("service-facts").replaceChildren(...facts.flatMap(([name, value]) => [
    Object.assign(document.createElement("dt"), { textContent: name }),
    Object.assign(document.createElement("dd"), { textContent: value }),
  ]));
}

// A bar of parts, each as wide as its share, and its legend. A part that is null is not known.
function drawBar(id, parts) {
  const told = parts.map(([, name, bytes]) => `${name} ${bytes === null ? "—" : size(bytes)}`);
  byId(id).setAttribute("aria-label", told.join(", "));
  byId(id).replaceChildren(...parts.map(([part, , bytes]) => {
    const piece = Object.assign(document.createElement("i"), { className: part });
    piece.style.flexGrow = bytes ?? 0;
    piece.hidden = !bytes;
    return piece;
  }));
  byId(`${id}-legend`).replaceChildren(...parts.map(([part], at) => {
    const item = document.createElement("span");
    item.append(Object.assign(document.createElement("i"), { className: part }), told[at]);
    return item;
  }));
}

// Two bars: the store's volume, with ttx as one part of it, and ttx alone by part, as
// `ttx store status` has it. While a part is not known the total is not either, and what ttx
// takes is counted with what else is on the volume, whose name then says so.
function renderDisk({ disk, filesystem_available_bytes, filesystem_total_bytes }, now = Date.now()) {
  const parts = [["recordings", "Recordings"], ["text", "Searchable text"], ["output", "Command output"], ["index", "Search index"], ["host_log", "Host log"], ["other", "Other ttx files"]]
    .map(([part, name]) => [part, name, disk?.[`${part}_bytes`] ?? null]);
  const held = disk?.total_bytes ?? null;
  const [free, whole] = [Number(filesystem_available_bytes ?? 0), Number(filesystem_total_bytes ?? 0)];
  byId("volume-box").hidden = !whole;
  label("volume-total", whole ? size(whole) : "");
  drawBar("volume", [["held", "ttx", held], ["beside", held === null ? "Everything else" : "Other files", Math.max(0, whole - free - held)], ["free", "Free", free]]);
  byId("store-box").hidden = !disk;
  label("store-total", held === null ? "" : size(held));
  drawBar("store", parts);
  label("store-note", held === null
    ? "Part of this is not measured yet, or could not be read."
    : `Counted in whole blocks and with files no limit covers, so more than the table counts. Large parts are measured about hourly: the oldest figure is ${span(Math.max(0, now - Date.parse(disk.oldest)))} old.`);
}

function renderStorage(storage) {
  latest = storage;
  renderCapture(storage.capture);
  renderService(storage);
  label("store-path", latest.data_dir);
  const stamp = latest.sampled_unix_ns;
  label("sample-time", stamp ? `Sampled ${new Date(Number(BigInt(stamp) / 1000000n)).toLocaleTimeString()}` : "First retention sweep pending");
  label("raw-used", size(latest.raw_bytes));
  label("text-used", size(latest.text_bytes));
  limitCell("raw-target", latest.raw_bytes, latest.raw_cap_bytes, "none");
  limitCell("text-target", latest.text_bytes, latest.text_cap_bytes, "none");
  renderDisk(latest);
  for (const k of kinds) {
    const cap = limitOf(latest, `${k}_cap_bytes`);
    // Each kind's share of the recordings; the pipes limit counts kept output beside its share.
    const share = latest[`${k}_bytes`] ?? null;
    const output = k === "pipes" && cap !== "0" && share !== null ? latest.output_bytes ?? null : null;
    const used = output === null ? share : (BigInt(share) + BigInt(output)).toString();
    const maxAge = limitOf(latest, `${k}_max_age_secs`);
    label(`${k}-used`, size(used));
    byId(`${k}-used`).title = output === null ? "" : `${size(output)} of it is kept command output`;
    limitCell(`${k}-target`, used, cap, "shared");
    byId(`${k}-target`).title = cap === "0" ? "No limit of its own: it shares the limit for all recordings" : "";
    label(`${k}-age`, maxAge === "0" ? "none" : age(maxAge));
  }
  const levels = { pipes: "every terminal, and commands without one", ptys: "every terminal", shells: "only ttx shell sessions" };
  label("level-summary", latest.level ? `· ${levels[latest.level] ?? latest.level}${latest.input ? " · typing into other terminals allowed" : ""}` : "");
  label("pin-dir", latest.pin_dir ?? "Disabled");
  label("indexer", latest.indexer ?? "Disabled");
  label("relay-commands", latest.relay_commands?.join(", ") || "None");
  label("interactive-programs", latest.interactive_programs?.join(", ") || "None");
  if (!dirty && !busy) fill();
  byId("compact-panel").hidden = !manageRetention;
  byId("limit-fields").disabled = !manageRetention;
  byId("retention-scope").hidden = manageRetention;
  showLevel();

}

// The box for typing shows only on the one terminal this sign-in was approved to type into,
// and only while that leave lasts.
function showControl() {
  const terminal = watched.length === 1 ? watched[0] : null;
  const here = terminal && control && [terminal.id, activeRecording(terminal.recording)?.recording].includes(control.terminal);
  byId("send-form").hidden = !here;
  if (!here) return;
  const left = control.seconds;
  label("send-left", `Typing access expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`);
}

// The id a session is deleted by: the last part of its key.
const deletionId = recording => recording?.split("/").pop() ?? "";

// Deleting shows on one session at a time, for a sign-in approved to delete.
function showDelete() {
  // The fold always shows, so it can be found; without the leave it says how to get it.
  byId("clear-locked").hidden = mayDelete;
  for (const field of byId("clear-box").querySelectorAll("input, button")) field.disabled = !mayDelete;
  const form = byId("delete-form");
  const id = watched.length === 1 ? deletionId(watched[0].recording) : "";
  const shown = mayDelete && id.length > 6;
  if (form.hidden === !shown && form.dataset.id === id) return;
  form.hidden = !shown;
  form.dataset.id = id;
  byId("delete-end").textContent = id.slice(-6);
  byId("delete-confirm").value = "";
  label("delete-status", "");
}

// Tags on sessions, by recording. They are kept in this browser until ttx stores tags
// (docs/dashboard-backend-deferred.md). Two are marks the cabinet draws rather than lists.
const HIDE = "ttx_tagged_hide";
const HIGHLIGHT = "ttx_tagged_highlight";
const tagKey = "ttx-tags";
let tags = new Map();
try { tags = new Map(Object.entries(JSON.parse(localStorage.getItem(tagKey)) ?? {})); } catch {}
const tagsOf = id => tags.get(id) ?? [];
const hasTag = (id, tag) => tagsOf(id).includes(tag);

function setTags(id, list) {
  if (list.length) tags.set(id, list); else tags.delete(id);
  saveTags();
}

function saveTags() {
  try { localStorage.setItem(tagKey, JSON.stringify(Object.fromEntries(tags))); } catch {}
  metaSnapshot = "";
  for (const list of ["following", "recordings"]) byId(list).dataset.snapshot = "";
  renderRecordings();
}

// Highlight or hide a session, or take that mark away. A session has one mark at most.
function mark(id, tag) {
  const had = hasTag(id, tag);
  // Hiding the session being looked at, or the one the keyboard is on, moves on to the session
  // that takes its place in the list: the page does not stay on what was just put away.
  const rows = stepRows();
  const at = rows.findIndex(row => row.dataset.recording === id);
  const moves = tag === HIDE && !had && at >= 0 && (inSet("peek", id) || rows[at].closest("li").contains(document.activeElement));
  setTags(id, [...tagsOf(id).filter(other => other !== HIDE && other !== HIGHLIGHT), ...(had ? [] : [tag])]);
  if (!moves) return;
  const left = stepRows();
  if (left.length) restOn(left[Math.min(at, left.length - 1)]);
  else closeSessions();
}

// Tags read from an export are added to those here: a file never takes a tag away.
function mergeTags(read) {
  if (!read || typeof read !== "object") throw new Error("no tags");
  for (const [id, list] of Object.entries(read)) {
    if (!Array.isArray(list)) continue;
    const merged = [...new Set([...tagsOf(id), ...list.filter(tag => typeof tag === "string" && tag && tag.length <= 64)])];
    // Marked both ways between here and the file, a session stays in view.
    if (merged.includes(HIDE) && merged.includes(HIGHLIGHT)) merged.splice(merged.indexOf(HIDE), 1);
    if (merged.length) tags.set(id, merged);
  }
  saveTags();
}

// The Access page: who can reach what, as the daemon and this dashboard's own state list it.
// Read-only but for moving a key's expiry, which a managing sign-in may do.
let accessData = null;
const dayCurYearFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const dayOtherYearFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" });
const dayOf = ms => {
  const date = new Date(ms);
  return (date.getFullYear() === new Date().getFullYear() ? dayCurYearFmt : dayOtherYearFmt).format(date);
};
// When something lapses, how long that leaves, and whether it is `soon` (inside a week) or `gone`.
function expiry(ms, revoked = false, revokedMs = 0) {
  if (revoked) return { text: revokedMs ? `revoked ${dayOf(revokedMs)}` : "revoked", gone: true };
  const left = ms - Date.now();
  if (left <= 0) return { text: `expired ${dayOf(ms)}`, gone: true };
  return { text: `${dayOf(ms)} · ${left < 2 * 864e5 ? span(left) : `${Math.floor(left / 864e5)} days`}`, soon: left < 7 * 864e5 };
}

// Rows in shared columns under a heading row. A cell is text or a node; a row may carry a class.
// What an issuer or token may do, in the words the CLI takes for its letters. Anything else
// is shown as it is.
const mayWords = { l: "read:live", r: "read", w: "input", x: "run" };
const may = letters => /^[lrwx]+$/.test(letters ?? "") ? [...letters].map(letter => mayWords[letter]).join(", ") : letters;
function rowTable(host, columns, heads, rows, none) {
  host.style.gridTemplateColumns = columns;
  const line = (cells, className = "") => {
    const row = Object.assign(document.createElement("div"), { className });
    row.setAttribute("role", "row");
    row.append(...cells.map((cell, index) => {
      const span = document.createElement("span");
      span.setAttribute("role", className === "head" ? "columnheader" : "cell");
      if (className !== "head" && className !== "group" && heads[index]) span.dataset.column = heads[index];
      span.append(cell ?? "");
      return span;
    }));
    return row;
  };
  host.setAttribute("role", "table");
  host.replaceChildren(...(rows.length ? [line(heads, "head"), ...rows.map(({ cells, className }) => line(cells, className))]
    : [Object.assign(document.createElement("p"), { className: "meta", textContent: none })]));
}

// The daemon's configuration as it would start with now, each setting beside where it came
// from. Those the page may set are fields for a sign-in that may manage; what the daemon is
// running with is said where it differs, since nothing takes effect before a restart.
let configRows = [];
let configRequest = 0;
async function loadConfig(preserve = false) {
  const request = ++configRequest;
  try {
    const { rows, error } = await api("/api/config");
    if (request !== configRequest || !key) return;
    const edits = preserve ? configEdits() : {};
    configRows = rows;
    // The rules in force come with the access listing.
    loadAccess();
    byId("config-error").hidden = !error;
    label("config-error", error ? `The configuration does not read as it is now, so the daemon would not start by it and a restart is refused: ${error}` : "");
    showConfig(edits);
  } catch (error) {
    if (request !== configRequest) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    byId("config-error").hidden = false;
    label("config-error", error.message);
  }
}
// What the fields hold that the daemon would not start with yet.
const configEdits = () => Object.fromEntries([...byId("config-rows").querySelectorAll("input[data-key]")]
  .filter(field => field.value.trim() !== configRows.find(row => row.key === field.dataset.key)?.value)
  .map(field => [field.dataset.key, field.value.trim()]));
// The file's table a key is in, and its name there: `retention.pipes.cap` is `cap` under
// `[retention.pipes]`, `rules.2.on` is `on` under the second `[[rules]]`.
function configTable(key) {
  if (key === "rules") return ["rules", ""];
  const dot = key.lastIndexOf(".");
  return dot < 0 ? ["", key] : [key.slice(0, dot), key.slice(dot + 1)];
}
function configHeading(table) {
  const rule = /^rules\.(\d+)$/.exec(table);
  const head = Object.assign(document.createElement("h2"), { textContent: !table ? "Top level" : rule ? `[[rules]] ${rule[1]}` : table === "rules" ? "[[rules]]" : `[${table}]` });
  return head;
}
// The settings the Storage page sets: listed here under a fold that says so.
const configOnStorage = key => key === "level" || key === "allow_input" || /^retention\.(raw_cap|text_cap|(pipes|ptys|shells)\.)/.test(key);
// The settings that are lists: one item to a line, and added to one at a time.
const configIsList = key => key === "relay_commands" || key === "interactive_programs" || key.endsWith(".program");
// Which lists are open, kept across a redraw.
const configOpen = new Set();
// A list's items one to a line under a count that folds them away. Given `field`, the hidden
// input a save reads, each item can be removed and one added: the change waits there for Save.
function configList(key, text, field) {
  const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); node.append(...kids); return node; };
  const items = text.split(",").map(item => item.trim()).filter(Boolean);
  if (!items.length && !field) return "(none)";
  const fold = el("details", { className: "config-list", open: configOpen.has(key) || items.length <= 4 });
  fold.addEventListener("toggle", () => { if (fold.open) configOpen.add(key); else configOpen.delete(key); });
  const put = next => {
    field.value = next.join(",");
    configOpen.add(key);
    fold.replaceWith(configList(key, field.value, field));
    field.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const list = el("ul", {}, ...items.map(item => {
    const line = el("li", {}, el("span", { textContent: item }));
    if (field) {
      const remove = button("×", () => put(items.filter(other => other !== item)));
      remove.setAttribute("aria-label", `Remove ${item} from ${key}`);
      line.append(remove);
    }
    return line;
  }));
  fold.append(el("summary", { textContent: count(items.length, "item") }), list);
  if (field) {
    const one = el("input", { type: "text", maxLength: 255, spellcheck: false, autocomplete: "off", placeholder: "Add one…" });
    one.setAttribute("aria-label", `Add one to ${key}`);
    const add = () => {
      const item = one.value.trim();
      if (!item || item.includes(",") || items.includes(item)) return one.focus();
      put([...items, item]);
      byId("config-rows").querySelector(`input[data-key="${CSS.escape(key)}"]`)?.parentElement.querySelector(".config-add input")?.focus();
    };
    // Enter adds the item; it does not save the form.
    one.addEventListener("keydown", event => { if (event.key === "Enter") { event.preventDefault(); add(); } });
    // Typing an item is not yet a change to save.
    one.addEventListener("input", event => event.stopPropagation());
    fold.append(el("span", { className: "config-add" }, one, button("Add", add)));
  }
  return fold;
}
function showConfig(edits = {}) {
  const span = (className, text) => Object.assign(document.createElement("span"), { className, textContent: text });
  const draw = (host, listed, none) => rowTable(host, "minmax(0, 2.2fr) minmax(0, 1.2fr) minmax(0, 1.6fr) 7rem", ["Setting", "Effective now", "Saved", "From"],
    listed.flatMap((row, at) => {
      // Rows under the heading of the table the file would have them in.
      const [table, name] = configTable(row.key);
      const heading = at && configTable(listed[at - 1].key)[0] === table ? [] : [{ cells: [configHeading(table)], className: "group" }];
      const key = span("", "");
      key.append(Object.assign(document.createElement("b"), { textContent: name || "(none)", title: row.key }), span("doc", row.doc));
      if (row.key === "rules") return [...heading, { cells: [key, "", "", row.source] }];
      const list = configIsList(row.key);
      const value = document.createElement("span");
      if (row.settable && manageRetention) {
        const field = Object.assign(document.createElement("input"), { type: list ? "hidden" : "text", value: edits[row.key] ?? row.value, maxLength: 4096, spellcheck: false, autocomplete: "off" });
        field.dataset.key = row.key;
        field.setAttribute("aria-label", row.key);
        value.append(field);
        if (list) value.append(configList(row.key, field.value, field));
        if (row.source === "saved in store") {
          const unset = button("Unset", () => saveConfig({ [row.key]: null }));
          unset.title = "Leave this to the file and the flags again";
          value.append(" ", unset);
        }
      } else {
        value.append(list ? configList(row.key, row.value) : row.value || "(none)");
      }
      const differs = row.running !== row.value;
      if (differs) value.append(span("meta pending", configOnStorage(row.key) ? "Live value differs. Check Storage." : "Applies at the next restart."));
      const running = list ? configList(`${row.key} now`, row.running) : row.running || "(none)";
      return [...heading, { cells: [key, running, value, row.source], className: differs ? "differs" : "" }];
    }), none);
  const elsewhere = configRows.filter(row => configOnStorage(row.key));
  draw(byId("config-rows"), configRows.filter(row => !configOnStorage(row.key)), "The daemon did not say what it is configured with.");
  draw(byId("config-storage-rows"), elsewhere, "");
  byId("config-storage").hidden = !elsewhere.length;
  label("config-storage-count", `· ${count(elsewhere.length, "setting")}`);
  const waiting = configRows.filter(row => !configOnStorage(row.key) && row.running !== row.value).length;
  label("config-pending", waiting ? `${count(waiting, "setting")} saved ${waiting === 1 ? "differs" : "differ"} from what the daemon is running with. Restart it to apply.` : "No restart required for saved settings.");
  byId("config-scope").hidden = manageRetention;
  byId("config-actions").hidden = !manageRetention;
  byId("config-pending").hidden = !waiting && !manageRetention;
  byId("config-save").disabled = !Object.keys(configEdits()).length;
  byId("config-restart").disabled = !manageRetention || !byId("config-error").hidden;
}
for (const link of byId("config-storage").querySelectorAll("a[data-pane]")) link.addEventListener("click", () => storagePane(link.dataset.pane));
async function saveConfig(set, restart = false) {
  label("config-status", restart ? "Restarting…" : "Saving…");
  try {
    await api("/api/config", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ set, restart, confirm: restart ? "restart" : undefined }) });
    label("config-status", restart ? "The daemon is restarting. This page reads its configuration again in a few seconds." : "Saved for the next start. Restart the daemon to apply it.");
    // A restarting daemon answers again within seconds, on a slow disk after ten and more.
    if (restart) for (const wait of [4000, 10000, 20000]) setTimeout(loadConfig, wait);
    else await loadConfig();
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("config-status", error.message);
  }
}
byId("config-rows").addEventListener("input", () => { byId("config-save").disabled = !Object.keys(configEdits()).length; });
byId("config-form").addEventListener("submit", event => {
  event.preventDefault();
  saveConfig(configEdits());
});
// What the fields held when the restart was asked: what the box listed is what is saved.
let configAsked = {};
byId("config-restart").addEventListener("click", () => {
  const edits = configAsked = configEdits();
  const lines = [
    ...Object.entries(edits).map(([key, value]) => `${key}: ${value || "(none)"} (not saved yet: saved first)`),
    ...configRows.filter(row => row.running !== row.value && !(row.key in edits)).map(row => `${row.key}: ${row.running || "(none)"} becomes ${row.value || "(none)"}`),
  ];
  byId("config-changes").replaceChildren(...(lines.length ? lines : ["None: it starts with what it is running with now."])
    .map(line => Object.assign(document.createElement("li"), { textContent: line })));
  byId("config-confirm").value = "";
  byId("config-go").disabled = true;
  byId("config-dialog").returnValue = "";
  byId("config-dialog").showModal();
});
byId("config-confirm").addEventListener("input", event => { byId("config-go").disabled = event.target.value.trim() !== "restart"; });
byId("config-dialog").addEventListener("close", event => {
  if (event.target.returnValue === "go" && byId("config-confirm").value.trim() === "restart") saveConfig(configAsked, true);
});

let accessRequest = 0;
async function loadAccess() {
  const request = ++accessRequest;
  if (!accessData) label("access-status", "Loading…");
  try {
    const data = await api("/api/access");
    if (request !== accessRequest || !key) return;
    accessData = data;
    label("access-status", "");
    renderAccess();
  } catch (error) {
    if (request !== accessRequest || !key) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("access-status", error.message);
  }
}

function renderAccess() {
  // A part the daemon would not list says why in its place.
  const part = (name, host, counted, draw) => {
    const listed = accessData[name];
    if (Array.isArray(listed)) return draw(listed);
    label(counted, "");
    if (name === "keys") byId("keys-soon").hidden = true;
    if (byId(`${name}-ended`)) byId(`${name}-ended`).hidden = true;
    byId(host).replaceChildren(Object.assign(document.createElement(byId(host).tagName === "UL" ? "li" : "p"), { className: "error", textContent: listed?.error ?? "Not listed." }));
  };
  const state = when => when.gone ? "gone" : when.soon ? "soon" : "";
  part("keys", "keys", "keys-count", keys => {
    const soon = keys.filter(item => expiry(item.expires_ms, item.revoked).soon).length;
    const ended = keys.filter(item => expiry(item.expires_ms, item.revoked).gone).length;
    label("keys-count", keys.length - ended);
    label("keys-soon", soon || "");
    byId("keys-soon").hidden = !soon;
    byId("keys-soon").title = soon ? `${soon} ${soon === 1 ? "expires" : "expire"} within a week` : "";
    endedToggle("keys", ended);
    rowTable(byId("keys"), "minmax(0, 1fr) minmax(4rem, .7fr) minmax(0, 1.2fr) minmax(0, .8fr) 10rem auto", ["Name", "May", "Reaches", "Holder", "Expires", ""], keys.filter(item => accessEnded.keys || !expiry(item.expires_ms, item.revoked).gone).map(item => {
      const when = expiry(item.expires_ms, item.revoked, item.revoked_ms);
      const reaches = [...item.sessions.map(session => session.name || session.id?.slice(-7).toLowerCase() || "a session"), ...item.groups.map(scope => `@${scope.group}`)];
      const acts = Object.assign(document.createElement("span"), { className: "acts" });
      const history = button("History", () => showKey(item));
      history.setAttribute("aria-label", `History of ${item.name}`);
      acts.append(history);
      if (!when.gone) {
        const extend = button("Extend", () => showKey(item, true));
        extend.setAttribute("aria-label", `Extend ${item.name}`);
        acts.append(extend);
      }
      return { className: state(when), cells: [item.name, may(item.may), reaches.length > 3 ? `${reaches.slice(0, 2).join(", ")}, +${reaches.length - 2}` : reaches.join(", ") || "nothing yet", item.holder, when.text, acts] };
    }), ended ? "No active issuers." : "No issuers.");
  });
  part("tokens", "tokens", "tokens-count", tokens => {
    const live = tokens.filter(item => !expiry(item.expires_ms, item.revoked).gone);
    const next = Math.min(...live.map(item => item.expires_ms));
    label("tokens-count", live.length);
    label("tokens-note", live.length ? `The next expires in ${span(next - Date.now())}.` : "");
    endedToggle("tokens", tokens.length - live.length);
    rowTable(byId("tokens"), "minmax(0, 1.2fr) minmax(4rem, .7fr) 6rem minmax(0, 1fr) 10rem 6rem", ["Holder", "May", "Terminal", "Issued by", "Expires", "Id"], (accessEnded.tokens ? tokens : live).map(item => {
      const when = expiry(item.expires_ms, item.revoked);
      // A token is short-lived by design: that it lapses soon is not a warning.
      return { className: when.gone ? "gone" : "", cells: [item.holder, may(item.may), item.proxy_pid ? `proxy ${item.proxy_pid}` : "its own", item.issuer, when.text, item.id?.slice(-7).toLowerCase()] };
    }), tokens.length ? "No active tokens." : "No tokens.");
  });
  part("rules", "capture-rules", "rules-count", rules => {
    byId("rules-help").hidden = !rules.length;
    label("rules-count", rules.length ? `· ${rules.length}, set by root` : "· none");
    byId("capture-rules").replaceChildren(...rules.map(rule => Object.assign(document.createElement("li"), { textContent: rule })));
  });
  const signins = accessData.signins;
  if (editingKey && !editingKey.pending) {
    const { name, version } = editingKey.item;
    if (!signins?.passkeys.some(item => item.name === name && item.version === version)) {
      closePasskeyEditor();
      label("passkey-result", `${name} changed or was revoked. Review the list before making another change.`);
    }
  }
  label("signins-count", signins ? signins.sessions.length : "");
  label("passkeys-count", signins ? signins.passkeys.length : "");
  rowTable(byId("signins"), "minmax(0, 1.4fr) minmax(0, 1fr) 8rem 8rem 6rem", ["How", "May", "Since", "Last seen", "Id"],
    (signins?.sessions ?? []).map(item => ({ cells: [item.how, item.may, clock(item.created_ms), clock(item.last_seen_ms), item.id] })),
    signins ? "Nobody is signed in." : "This dashboard keeps its sign-ins in memory only, and does not list them.");
  rowTable(byId("passkeys"), "minmax(0, 1.4fr) minmax(0, 1fr) 8rem auto", ["Passkey", "Access", "Registered", ""],
    (signins?.passkeys ?? []).map(item => {
      const actions = Object.assign(document.createElement("span"), { className: "acts" });
      for (const revoke of [false, true]) {
        const action = button(revoke ? "Revoke" : "Edit permissions", () => editPasskey(item, signins, revoke, action));
        action.setAttribute("aria-label", `${action.textContent} for ${item.name}`);
        if (revoke) action.classList.add("revoke");
        actions.append(action);
      }
      return { cells: [item.name, item.may, dayOf(item.created_ms), actions] };
    }), signins ? "No passkeys registered." : "Passkeys require a public HTTPS origin.");
  accessOverview();
}

const changeForm = byId("passkey-change");
const changeAccess = byId("change-access");
const changeCode = byId("change-code");
const changeSubmit = byId("change-submit");
let editingKey = null;

function closePasskeyEditor() {
  editingKey = null;
  changeForm.reset();
  byId("change-cancel").disabled = false;
  changeForm.hidden = true;
  for (const id of ["change-title", "change-current", "change-effect", "change-sessions", "change-command", "change-error"]) label(id, "");
}

function editPasskey(item, signins, revoke, opener) {
  if (editingKey?.pending) return;
  closePasskeyEditor();
  label("passkey-result", "");
  editingKey = { item, signins, revoke, opener, pending: false };
  const sessions = signins.sessions.filter(session => session.how === `security key ${item.name}`);
  const current = sessions.some(session => session.id === signins.current);
  label("change-title", revoke ? `Revoke ${item.name}?` : `Edit permissions for ${item.name}`);
  label("change-current", `Current access · ${item.may}`);
  label("change-sessions", `All sign-ins with this key will end${current ? ", including this one" : ""}. ${sessions.length} active now.`);
  changeAccess.disabled = changeAccess.parentElement.hidden = revoke;
  for (const option of changeAccess.options) {
    option.disabled = option.value === (item.may === "manage, delete" ? "delete" : item.may);
  }
  changeSubmit.classList.toggle("danger", revoke);
  changeSubmit.textContent = revoke ? "Revoke passkey" : "Save permissions";
  changeForm.hidden = false;
  updateApproval();
  (revoke ? byId("change-title") : changeAccess).focus();
  changeForm.scrollIntoView({ block: "nearest" });
}

function updateApproval() {
  const { item, signins, revoke } = editingKey;
  const action = revoke ? "revoke" : changeAccess.value;
  const effects = {
    monitor: "Read recordings, name sessions and monitor live terminals.",
    manage: "Monitor and change recording settings, retention and issuer expiry.",
    delete: "Allow managing settings and permanently deleting recordings.",
    revoke: "This key will lose access. To use it again, register it as a new passkey.",
  };
  label("change-effect", effects[action] ?? "");
  label("change-command", action ? `sudo ttx dashboard code --port ${signins.port} --passkey ${item.name} --set-access ${action}` : "");
  label("change-error", "");
  changeCode.value = "";
  changeCode.disabled = byId("change-approval").hidden = !action;
  changeSubmit.disabled = true;
}

changeAccess.onchange = updateApproval;
changeCode.oninput = () => { changeSubmit.disabled = !changeCode.value.trim(); };
byId("copy-change").onclick = event => copy(event.currentTarget, byId("change-command").textContent);
byId("change-cancel").onclick = () => {
  const { opener } = editingKey;
  closePasskeyEditor();
  (opener.isConnected ? opener : byId("access-title")).focus();
};
changeForm.onsubmit = async event => {
  event.preventDefault();
  if (!editingKey || changeSubmit.disabled) return;
  const edit = editingKey;
  const { item: { name, version }, revoke } = edit;
  const action = revoke ? "revoke" : changeAccess.value;
  const session = key;
  const code = changeCode.value;
  changeCode.value = "";
  edit.pending = true;
  byId("change-cancel").disabled = changeSubmit.disabled = changeCode.disabled = changeAccess.disabled = true;
  byId("passkeys").inert = true;
  try {
    const result = await api("/api/passkey/change", posted({ name, version, action, code }));
    if (session !== key) return;
    const message = `${name} ${revoke ? "revoked" : "permissions updated"}. ${count(result.ended, "sign-in")} ended.`;
    if (result.signed_out) return lock(`${message} Sign in again.`);
    if (edit === editingKey) {
      closePasskeyEditor();
      label("passkey-result", message);
    }
    await loadAccess();
  } catch (error) {
    if (session !== key) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    if (edit !== editingKey) return;
    changeAccess.disabled = revoke;
    changeCode.disabled = false;
    label("change-error", error.message);
    changeCode.focus();
  } finally {
    edit.pending = false;
    byId("passkeys").inert = false;
    byId("change-cancel").disabled = false;
  }
};

// Whether the ended rows of a list are shown: off until asked for, since what is live is what is looked for.
const accessEnded = { keys: false, tokens: false };
function endedToggle(name, ended) {
  const toggle = byId(`${name}-ended`);
  toggle.hidden = !ended;
  toggle.textContent = accessEnded[name] ? "Hide ended" : `Show ended (${ended})`;
  toggle.onclick = () => {
    accessEnded[name] = !accessEnded[name];
    renderAccess();
  };
}
// The Access page's first tab: how many of each, what wants doing, and the five most recent of each list.
function accessOverview() {
  const el = (tag, props = {}, ...kids) => { const node = Object.assign(document.createElement(tag), props); node.append(...kids); return node; };
  const listed = name => Array.isArray(accessData[name]) ? accessData[name] : [];
  const live = items => items.filter(item => !expiry(item.expires_ms, item.revoked).gone);
  const [keys, tokens] = [live(listed("keys")), live(listed("tokens"))];
  const soon = keys.filter(item => expiry(item.expires_ms, item.revoked).soon);
  const { sessions = [], passkeys = [] } = accessData.signins ?? {};
  const tile = (pane, n, text, warn = false) => {
    const one = el("button", { type: "button", className: warn ? "warn" : "" }, el("b", { textContent: n }), el("span", { textContent: text }));
    one.onclick = () => accessPane(pane);
    return one;
  };
  byId("access-tiles").replaceChildren(tile("issuers", keys.length, keys.length === 1 ? "issuer" : "issuers"),
    tile("issuers", soon.length, `${soon.length === 1 ? "expires" : "expire"} within a week`, soon.length > 0),
    tile("tokens", tokens.length, `active ${tokens.length === 1 ? "token" : "tokens"}`),
    accessData.signins ? tile("signins", sessions.length, `signed in · ${count(passkeys.length, "passkey")}`) : tile("signins", "—", "Not listed in this mode"));
  // What could not be listed wants looking at as much as what is about to lapse.
  const unlisted = [["keys", "Issuers"], ["tokens", "Tokens"]].filter(([name]) => !Array.isArray(accessData[name]));
  rowTable(byId("access-attention"), "minmax(0, 1fr) 6rem minmax(0, 1.4fr) auto", ["What", "Kind", "Why", ""], [
    ...soon.map(item => {
      const extend = button("Extend", () => showKey(item, true));
      extend.setAttribute("aria-label", `Extend ${item.name}`);
      return { className: "soon-row", cells: [item.name, "issuer", `expires ${expiry(item.expires_ms).text}`, extend] };
    }),
    ...unlisted.map(([name, title]) => ({ cells: [title, "list", accessData[name]?.error ?? "Not listed.", ""] })),
  ], "Nothing needs attention.");
  const recent = (title, pane, total, columns, heads, rows, none) => {
    const all = button(`All ${total}`, () => accessPane(pane));
    const host = el("div", { className: "rows" });
    rowTable(host, columns, heads, rows.slice(0, 5), none);
    return [el("h3", { className: "recent-h" }, title, " ", all), host];
  };
  byId("access-recent").replaceChildren(
    ...recent("Issuers, by last use", "issuers", keys.length, "minmax(0, 1fr) minmax(0, 1fr) 9rem 10rem", ["Name", "May", "Last used", "Expires"],
      keys.toSorted((a, b) => (b.last_used_ms || b.created_ms) - (a.last_used_ms || a.created_ms))
        .map(item => ({ className: expiry(item.expires_ms).soon ? "soon-row" : "", cells: [item.name, may(item.may), item.last_used_ms ? clock(item.last_used_ms) : "never", expiry(item.expires_ms).text] })), "No active issuers."),
    ...recent("Tokens, soonest to expire", "tokens", tokens.length, "minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1fr) 10rem", ["Holder", "May", "Issued by", "Expires"],
      tokens.toSorted((a, b) => a.expires_ms - b.expires_ms).map(item => ({ cells: [item.holder, may(item.may), item.issuer, expiry(item.expires_ms).text] })), "No active tokens."),
    ...recent("Sign-ins, by last seen", "signins", sessions.length, "minmax(0, 1fr) minmax(0, 1fr) 9rem", ["How", "May", "Last seen"],
      sessions.toSorted((a, b) => b.last_seen_ms - a.last_seen_ms).map(item => ({ cells: [item.how, item.may, clock(item.last_seen_ms)] })), accessData.signins ? "Nobody is signed in." : "Not listed."));
}

// One key in full: what the daemon keeps of it, its recent uses, and the field that extends it.
let openedKey = null;
function showKey(item, extending = false) {
  openedKey = item;
  label("key-title", item.name);
  const when = expiry(item.expires_ms, item.revoked, item.revoked_ms);
  const reach = [...item.sessions.map(session => `${session.name || session.id?.slice(-7).toLowerCase()} (${may(session.may)})`), ...item.groups.map(scope => `@${scope.group} (${may(scope.may)})`)];
  byId("key-facts").replaceChildren(...[
    ["May", may(item.may)], ["Reaches", reach.join(", ") || "Nothing yet."], ["Holder", item.holder], ["Owner", item.owner],
    ["Created", `${dayOf(item.created_ms)}${item.created_by ? ` by ${item.created_by}` : ""}`],
    ["Last used", item.last_used_ms ? clock(item.last_used_ms) : "Never."], ["Expires", when.text],
    ["Follows", item.follow ? "Sessions that join its groups." : null],
    ["Barred", item.barred ? `${count(item.barred, "session")}, after a token from it there was revoked or preempted.` : null],
    ["Requests", item.may_request ? "Its holder may ask for more access." : null],
  ].filter(([, said]) => said).flatMap(([name, said]) => [Object.assign(document.createElement("dt"), { textContent: name }), Object.assign(document.createElement("dd"), { textContent: said })]));
  rowTable(byId("key-uses"), "9rem 6rem minmax(0, 1.4fr) minmax(0, 1fr) 3rem", ["When", "Holder", "Program", "Session", "Gave"],
    item.uses.toSorted((a, b) => b.at_ms - a.at_ms).map(used => ({ cells: [clock(used.at_ms), used.holder, used.exe || `pid ${used.pid}`,
      item.sessions.find(session => session.id === used.session)?.name || used.session?.slice(-7).toLowerCase(), may(used.may)] })), "No use of it is on record.");
  byId("key-extend").hidden = Boolean(when.gone);
  for (const control of byId("key-extend").elements) control.disabled = !manageRetention;
  label("key-status", when.gone ? "" : manageRetention ? ""
    : `This sign-in can read access. Extending needs a code from ttx dashboard code --manage-retention, or run: ttx issuer extend ${item.name} --expires 90d`);
  previewExpiry();
  if (!byId("key-dialog").open) byId("key-dialog").showModal();
  if (extending && manageRetention) byId("key-expires").select();
}
function previewExpiry() {
  const ms = Filters.span(byId("key-expires").value.trim());
  label("key-new-expiry", Number.isNaN(ms) ? "a length of time such as 90d or 12h" : `new expiry ${dayOf(Date.now() + ms)}`);
  return ms;
}

// The groups running `ttx shell` sessions are in, for a session's own page; asked for again at most every 15 s.
let liveGroups = [];
let groupsAt = 0;
async function refreshGroups() {
  if (Date.now() < groupsAt) return;
  groupsAt = Date.now() + 15000;
  try { liveGroups = (await api("/api/groups")).groups; } catch { return; }
  metaSnapshot = "";
  renderMeta();
}

// What ttx and the viewer have added to the one open session: its kind and state beside its name,
// a line of facts, and separate folds for marks and session details. `metaId` is the
// key its tags are kept under.
let metaId = null;
let metaSnapshot = "";
let measurement = null;
const automaticMeasureLimit = 16 << 20;

// Measure just the terminal in view. A late reply must never describe the next one.
async function measureLog(current) {
  const { signal } = current.abort = new AbortController();
  current.failed = false;
  try {
    const path = current.recording.split("/").map(encodeURIComponent).join("/");
    const sizes = await api(`/api/sizes/${path}`, { signal });
    if (sizes.schema !== "ttx.sizes/1") throw new Error("Size breakdown unavailable");
    current.sizes = sizes;
  } catch (error) {
    if (signal.aborted) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    current.failed = true;
  }
  if (signal.aborted || current !== measurement) return;
  current.abort = null;
  renderMeta();
}

// Wait for the first command page. A large or still growing log is read only on request.
function logMeasurement(listed, going) {
  const recording = listed?.recording;
  const version = going ? "live" : `${listed?.bytes}/${listed?.ended_ms}`;
  if (measurement?.recording !== recording || measurement?.version !== version) {
    measurement?.abort?.abort();
    measurement = recording && !isRun(listed) ? { recording, version } : null;
  }
  if (measurement && !going && listed.bytes > 0 && listed.bytes <= automaticMeasureLimit && watched[0].page?.loaded
      && !measurement.abort && !measurement.failed && !measurement.sizes) measureLog(measurement);
  return measurement;
}

// Retention can invalidate a snapshot before the session listing changes.
function discardMeasurement(recording) {
  if (measurement?.recording !== keyOf(recording)) return;
  measurement.abort?.abort();
  measurement = { recording: measurement.recording, version: measurement.version, failed: true };
  renderMeta();
}

let processView = "table";
try { processView = localStorage.getItem("ttx-process-view") === "tree" ? "tree" : "table"; } catch {}
// A running `ttx shell` is listed, once it ends, under its own key, not the daemon's copy of it.
const keyOf = recording => activeRecording(recording)?.managed ?? recording;

// A terminal may host commands from several containers. Its own attribution
// belongs to the session leader, and a paused live row must stay masked.
function sessionContainer(live, listed) {
  if (live?.paused) return null;
  const leader = live ? live.procs?.find(p => p.role === "session") : listed;
  return leader?.container ? leader : null;
}

// Display the runtime alongside the ID. Copy the exact ID for use with the runtime CLI.
function containerButton(item, full = false) {
  if (!item.container) return "—";
  const [runtime, id] = item.container.split(":");
  const value = button(full ? item.container : item.container_label, () => copy(value, id));
  value.className = "copy-value";
  value.title = `Copy ${runtime} container ID ${id}`;
  return value;
}

function renderMeta() {
  const one = watched.length === 1 ? watched[0].recording : null;
  for (const id of ["session-meta", "about", "session-kind", "session-state", "session-facts"]) byId(id).hidden = !one;
  metaId = one ? keyOf(one) : null;
  if (!one) {
    if (!watched.length) byId("terminal-follow").replaceChildren();
    logMeasurement(null, false);
    metaSnapshot = "";
    return;
  }
  const listed = recordingByKey.get(metaId) ?? { recording: metaId };
  const live = activeRecording(one) ?? activeRecording(watched[0].id);
  const container = sessionContainer(live, listed);
  const run = openRuns.get(metaId);
  const going = Boolean(live || run);
  const kind = metaId.startsWith("owned/") ? "shells" : isRun(listed) ? "pipes" : "ptys";
  const measured = logMeasurement(listed, going);
  const sizes = measured?.sizes;
  const snapshot = JSON.stringify([metaId, labelOf(one), tagsOf(metaId), liveGroups, listed, measured, latest && kinds.map(k => [latest[`${k}_bytes`], latest[`${k}_cap_bytes`], latest[`${k}_max_age_secs`]]), live ?? null, run ?? null, processView]);
  if (snapshot === metaSnapshot) return;
  metaSnapshot = snapshot;
  // A run still going may not be listed with its launcher yet: the daemon's list of them has it.
  const launched = { ...listed, launcher: listed.launcher ?? run?.launcher };
  const launcher = isRun(listed) && (listed.launcher || run?.launcher) ? sessionKind(launched) : null;
  label("session-kind", kind === "shells" ? "shell" : kind === "ptys" ? "pty" : originOf(launched) === "ttx exec" ? "exec" : "piped");
  label("session-state", live ? (live.paused ? "paused" : "live") : run ? "running" : "ended");
  byId("session-state").toggleAttribute("data-live", going && !live?.paused);
  byId("session-state").toggleAttribute("data-paused", Boolean(live?.paused));
  // Retention is by kind: what is said of this session is its kind's rule, and where that puts it.
  const maxAge = latest && limitOf(latest, `${kind}_max_age_secs`);
  const due = latest && maxAge !== "0" && listed.ended_ms && !going ? dayOf(listed.ended_ms + Number(maxAge) * 1000) : null;
  label("session-facts", [
    live?.paused ? null : isRun(listed) ? launcher && `started by ${launcher}` : live?.session ?? listed.shell,
    container?.container_label,
    !live?.paused && live?.foreground && live.foreground !== live.session ? `${live.foreground} in front` : null,
    listed.created_ms == null ? null : going ? `since ${ran(listed.created_ms)}` : listed.ended_ms > listed.created_ms ? `ran ${span(listed.ended_ms - listed.created_ms)}` : null,
    listed.commands == null ? null : count(listed.commands, "command"),
    due ? `kept until ${due}` : null,
  ].filter(Boolean).join(" · "));
  const line = byId("session-facts");
  const add = part => line.append(line.textContent ? " · " : "", part);
  if (sizes) {
    if (going) add("Snapshot");
    const metric = (n, name, tag = "span") => Object.assign(document.createElement(tag), { textContent: `${size(n)} ${name}` });
    add(metric(sizes.output, "output", "strong"));
    if (sizes.input) add(metric(sizes.input, "saved input"));
    add(metric(sizes.metadata, "metadata"));
  } else if (listed.bytes) {
    add(`${size(listed.bytes)} log${isRun(listed) ? " · output kept separately" : " incl. metadata"}`);
  }
  if (measured?.abort) add("Measuring…");
  else if (measured && (!sizes || going)) {
    const action = measured.failed ? "Retry byte split" : sizes ? "Refresh byte split" : "Show byte split";
    add(button(action, () => { measureLog(measured); renderMeta(); }));
  }
  const mine = tagsOf(metaId).filter(tag => tag !== HIDE && tag !== HIGHLIGHT);
  // The tags are dealt again only when they change: a session still running redraws the rest each second.
  const tagged = JSON.stringify([metaId, mine]);
  if (byId("meta-tags").dataset.snapshot !== tagged) byId("meta-tags").replaceChildren(...mine.map(tag => {
    const chip = button(`${tag} ×`, () => setTags(metaId, tagsOf(metaId).filter(other => other !== tag)));
    chip.setAttribute("aria-label", `Remove the tag ${tag}`);
    const item = document.createElement("li");
    item.append(chip);
    return item;
  }));
  byId("meta-tags").dataset.snapshot = tagged;
  byId("tag-names").replaceChildren(...[...new Set([...tags.values()].flat())].filter(tag => tag !== HIDE && tag !== HIGHLIGHT && !mine.includes(tag)).sort()
    .map(tag => Object.assign(document.createElement("option"), { value: tag })));
  byId("mark-highlight").setAttribute("aria-pressed", String(hasTag(metaId, HIGHLIGHT)));
  byId("mark-hide").setAttribute("aria-pressed", String(hasTag(metaId, HIDE)));
  // Identity. The session's id and the key it is stored under are each copied by a click.
  label("about-label", labelOf(one) ?? "None.");
  for (const [id, value] of [["about-id", metaId.split("/").at(-1)], ["about-key", metaId]]) {
    delete byId(id).dataset.label;
    label(id, value);
  }
  label("about-owner", listed.by ?? (live?.owner == null ? "Not listed." : `UID ${live.owner}`));
  byId("about-container-name").hidden = byId("about-container").hidden = !container;
  byId("about-container").replaceChildren(...(container ? [containerButton(container, true)] : []));
  label("about-where-name", isRun(listed) ? "Launched from" : "Terminal");
  label("about-where", isRun(listed)
    ? (listed.terminal ? `${labelOf(listed.terminal) ?? `…${listed.terminal.split("/").at(-1).slice(-12)}`}, the terminal session its launcher was in` : "No terminal.")
    : live ? `pts${live.tty}` : "Not kept once a session has ended.");
  const facts = (id, rows) => byId(id).replaceChildren(...rows.filter(([, said]) => said).flatMap(([name, said]) => [
    Object.assign(document.createElement("dt"), { textContent: name }), Object.assign(document.createElement("dd"), { textContent: said })]));
  facts("about-lifetime", [
    ["Started", listed.created_ms == null ? "Not listed." : clock(listed.created_ms)],
    ["Stopped", !going && listed.ended_ms ? `${clock(listed.ended_ms)}, its last write` : null],
    [going ? "Up" : "Ran", listed.created_ms == null ? null : going ? span(Date.now() - listed.created_ms) : listed.ended_ms > listed.created_ms ? span(listed.ended_ms - listed.created_ms) : null],
    ["Last output", run?.last_output_ms ? clock(run.last_output_ms) : null],
  ]);
  byId("about-log").hidden = !sizes;
  if (sizes) {
    const portion = n => {
      if (!sizes.log) return exactSize(n);
      const fraction = n / sizes.log;
      const percent = fraction > 0 && fraction < .00001 ? "<0.001%" : fraction < 1 && fraction > .99999 ? ">99.999%"
        : fraction.toLocaleString(undefined, { style: "percent", maximumFractionDigits: 3 });
      return `${exactSize(n)} · ${percent}`;
    };
    facts("about-bytes", [
      ["Output", portion(sizes.output)],
      ["Saved input", sizes.input ? portion(sizes.input) : null],
      ["Metadata", portion(sizes.metadata)],
      ["Log total", `${exactSize(sizes.log)} before compression`],
      ["Stored", `${exactSize(sizes.stored)} in segment files when measured`],
    ]);
    label("about-input", sizes.input_events
      ? `${exactSize(sizes.input_metadata)} of metadata came from ${sizes.input_events.toLocaleString()} input event${sizes.input_events === 1 ? "" : "s"}.` : "");
  }
  // A paused session must not fall back to the shell on its saved record.
  const procs = live ? (live.paused ? [] : live.procs ?? []) : run?.procs?.length ? run.procs
    : isRun(listed) ? (launcher ? [{ role: "launcher", name: launcher, pid: Number(listed.launcher?.split(" ").find(word => /^\d+$/.test(word))) || null }] : [])
    : listed.shell ? [{ role: "session", name: listed.shell }] : [];
  const none = live?.paused ? "Process details are hidden while capture is paused." : "No process is on record for this session.";
  const containers = procs.some(item => item.container);
  rowTable(byId("about-process"), "5.5rem 5rem 7rem minmax(0, 1fr)" + (containers ? " minmax(8rem, 14rem)" : ""),
    ["Role", "Pid", "Name", "Command line", ...(containers ? ["Container"] : [])],
    procs.map(item => ({ cells: [item.role, item.pid ?? "—", item.name ?? "—", item.command ?? "—", ...(containers ? [containerButton(item)] : [])] })), none);
  // Each under the one that started it; what is in front or still going, started further down, under the first.
  const above = item => procs.find(other => other !== item && other.pid === item.ppid) ?? (["foreground", "command"].includes(item.role) ? procs.find(other => ["session", "launcher"].includes(other.role)) : undefined);
  const depth = (item, seen = 0) => above(item) && seen < 8 ? depth(above(item), seen + 1) + 1 : 0;
  byId("about-tree").textContent = procs.map(item => `${depth(item) ? `${"   ".repeat(depth(item) - 1)}└─ ` : ""}${item.name ?? "?"} ${item.pid ?? ""}${item.container_label ? `  [${item.container_label}]` : ""}${item.command ? `  ${item.command}` : ""}`).join("\n") || none;
  byId("about-process").hidden = processView !== "table";
  byId("about-tree").hidden = processView !== "tree";
  for (const choice of byId("process-view").children) choice.setAttribute("aria-pressed", String(choice.dataset.process === processView));
  label("about-process-note", going && run ? "Command lines show filtered launch arguments when available." : "");
  const mark = hasTag(metaId, HIGHLIGHT) ? "★" : hasTag(metaId, HIDE) ? "hidden" : "";
  label("mark-summary", `${mark ? ` · ${mark}` : ""}${mine.length ? ` · ${mine.length}` : ""}`);
  label("about-tags", mine.join(", ") || "None.");
  // Groups last as long as their sessions run: a running `ttx shell` is asked for its own.
  const running = Boolean(live) && metaId.startsWith("owned/");
  if (running) refreshGroups();
  // The daemon lists the groups a session has joined since it started, not those it started in.
  const joined = running ? liveGroups.find(entry => metaId === `owned/${entry.owner_uid}/${entry.session}`)?.groups ?? [] : [];
  label("about-groups", `${joined.length ? `Joined while running: ${joined.map(group => `@${group}`).join(", ")}. ` : ""}The groups a session started in, and those of a session that has ended, are not listed here.`);
  if (!latest) return label("about-retention", "Shown once the first storage report arrives."), label("about-due", "");
  const cap = limitOf(latest, `${kind}_cap_bytes`);
  const used = latest[`${kind}_bytes`] ?? null;
  label("about-retention", `${kindNames[kind]} are kept ${maxAge === "0" ? "with no age limit" : `${age(maxAge)} after their last write`}, ${
    cap === "0" ? "within their share of the raw target" : `or until they pass ${size(cap)}`}${used === null ? "" : ` (${size(used)} used)`}. Oldest go first.`);
  label("about-due", due ? `Due to expire about ${due}.` : going ? "Still running: its age counts from its last write." : "Kept while its kind has room.");
}
for (const choice of byId("process-view").children) choice.onclick = () => {
  processView = choice.dataset.process;
  try { localStorage.setItem("ttx-process-view", processView); } catch {}
  renderMeta();
};

// One menu serves every row: its actions, under the button that opened it. Each has a key.
function rowMenu(anchor, items) {
  const menu = byId("row-menu");
  menu.replaceChildren(...items.map(([text, key, act]) => {
    const item = button(text, () => {
      menu.hidePopover();
      act();
    });
    item.setAttribute("role", "menuitem");
    item.dataset.key = key;
    item.setAttribute("aria-keyshortcuts", key);
    item.append(Object.assign(document.createElement("kbd"), { textContent: key, ariaHidden: "true" }));
    return item;
  }));
  menu.showPopover();
  const at = anchor.getBoundingClientRect();
  menu.style.top = `${Math.max(0, Math.min(at.bottom, innerHeight - menu.offsetHeight))}px`;
  menu.style.left = `${Math.max(0, at.right - menu.offsetWidth)}px`;
  menu.firstChild.focus();
}

// Saved filter profiles and each place's own list of conditions, kept in this browser until
// ttx stores them (docs/dashboard-backend-deferred.md). The rules themselves are in filters.js.
const profileKey = "ttx-profiles";
const filterKey = "ttx-filters";
const plain = ({ or, hide, field, op, value }) => or === true ? { or } : { hide: Boolean(hide), field: String(field), op: String(op), value: String(value) };
// What was read from storage or a file is taken for what it should be, or left out.
const cleanConditions = read => (Array.isArray(read) ? read : []).filter(cond => cond && typeof cond === "object").map(plain);
const cleanProfiles = read => (Array.isArray(read) ? read : [])
  .filter(profile => profile && typeof profile.name === "string" && profile.name.trim() && profile.name.length <= 64)
  .map(profile => ({ name: profile.name.trim(), conditions: cleanConditions(profile.conditions) }));
let profiles = [];
let filterSets = {};
let filterMode = "builder";
try { profiles = cleanProfiles(JSON.parse(localStorage.getItem(profileKey))); } catch {}
try { filterSets = JSON.parse(localStorage.getItem(filterKey)) ?? {}; } catch {}
try { if (localStorage.getItem("ttx-filter-mode") === "type") filterMode = "type"; } catch {}
const filterPanels = [];
function saveProfiles() {
  try { localStorage.setItem(profileKey, JSON.stringify(profiles)); } catch {}
  for (const panel of filterPanels) panel.draw();
}
// Profiles from a file are added: one whose name is taken by a different profile comes in beside it.
function mergeProfiles(read) {
  for (const profile of cleanProfiles(read)) {
    const mine = profiles.find(other => other.name === profile.name);
    if (!mine) profiles.push(profile);
    else if (JSON.stringify(mine) !== JSON.stringify(profile)) profiles.push({ ...profile, name: `${profile.name} (imported)`.slice(0, 64) });
  }
  saveProfiles();
}
function download(name, data) {
  const link = Object.assign(document.createElement("a"), {
    href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" })),
    download: name,
  });
  link.click();
  URL.revokeObjectURL(link.href);
}

// The Profiles and Filters folds, the same wherever a list is filtered. `fields` is what this
// place can filter by (filters.js), `changed` is called when what passes may have. Conditions are
// listed in the order added; the builder and the typed line both add to that one list, and a
// profile is added as a copy of its conditions, so a list never changes behind the viewer's back.
function filterPanel({ key, host, fields, changed }) {
  const el = (tag, props = {}, ...kids) => {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...kids);
    return node;
  };
  // What a field or a value was called before it was renamed is read as what it is called now.
  const renamed = cond => ({ ...cond, field: Filters.fieldName(cond.field, fields),
    value: cond.field === "mark" && Filters.norm(cond.value) === "highlighted" ? "starred" : cond.value });
  let list = cleanConditions(filterSets[key]).map((cond, at) => ({ ...renamed(cond), from: String(filterSets[key][at]?.from ?? "builder") }));
  let result = Filters.resolve(list, fields);
  let resolvedAt = Date.now();
  // "Within 7 days" moves with the clock: what is in effect is read again once a minute.
  const current = () => {
    if (Date.now() - resolvedAt > 60000) [result, resolvedAt] = [Filters.resolve(list, fields), Date.now()];
    return result;
  };
  let noted = "";
  const words = cond => cond.or ? "or" : `${cond.hide ? "Hide" : "Show"} ${cond.field} ${cond.op} ${cond.op === "matches" ? `/${cond.value}/` : cond.value}`;

  const profileCount = el("span");
  const profileList = el("ul", { className: "profile-list" });
  const profileNone = el("p", { className: "meta", textContent: "None saved yet. Save a set of filters below to use it again here and wherever else there are filters." });
  const counted = el("span");
  const warned = el("span", { className: "warn" });
  const status = el("p", { className: "meta" });
  status.setAttribute("role", "status");
  const rows = el("div", { className: "cond-rows" });
  rows.setAttribute("role", "table");
  rows.setAttribute("aria-label", "Conditions, in the order added");
  const droppedCount = el("span", { className: "warn" });
  const droppedList = el("ul", { className: "dropped-list" });
  const droppedFold = el("details", { className: "fold", open: true }, el("summary", {}, "Not applied ", droppedCount), droppedList);

  const mode = el("select", {}, el("option", { value: "show", textContent: "Show only" }), el("option", { value: "hide", textContent: "Hide" }), el("option", { value: "or", textContent: "Or: start an alternative" }), el("option", { value: "profile", textContent: "Add profile" }));
  mode.setAttribute("aria-label", "Show only, hide, start an alternative, or add a saved profile");
  const field = el("select");
  const op = el("select");
  op.setAttribute("aria-label", "How the value is compared");
  const value = el("input", { type: "text", maxLength: 300, spellcheck: false, autocomplete: "off" });
  value.setAttribute("aria-label", "Value");
  const line = el("input", { type: "text", maxLength: 1000, spellcheck: false, autocomplete: "off", placeholder: `${Object.keys(fields).slice(0, 3).map(name => `${name}:…`).join(" ")}  -field: hides  profile:name` });
  line.setAttribute("aria-label", "Conditions as field:value words; a leading minus hides, profile:name adds a profile");
  const hints = { text: "text, or a regular expression with matches", time: "7d, 12h, or 2026-11-20..2026-11-25", number: "a number", bytes: "a size such as 10M", span: "a length of time such as 5m" };
  const byBuilder = el("button", { type: "button", textContent: "Builder" });
  const byLine = el("button", { type: "button", textContent: "Type" });
  const options = (select, names, keep) => {
    select.replaceChildren(...names.map(name => el("option", { value: name, textContent: name })));
    if (names.includes(keep)) select.value = keep;
  };
  // The builder's selects follow each other: a profile needs no operator or value, and a field
  // offers only the operators of its type.
  function builder() {
    const adding = mode.value === "profile";
    options(field, adding ? profiles.map(profile => profile.name) : Object.keys(fields), field.value);
    field.setAttribute("aria-label", adding ? "Profile to add" : "Field");
    const type = fields[field.value]?.type;
    options(op, adding || !type ? [] : Filters.OPS[type], op.value);
    value.placeholder = hints[type] ?? "";
    const or = mode.value === "or";
    mode.hidden = filterMode !== "builder";
    field.hidden = filterMode !== "builder" || or;
    for (const part of [op, value]) part.hidden = filterMode !== "builder" || adding || or;
    line.hidden = filterMode === "builder";
    byBuilder.setAttribute("aria-pressed", String(filterMode === "builder"));
    byLine.setAttribute("aria-pressed", String(filterMode !== "builder"));
  }
  mode.onchange = field.onchange = builder;
  for (const [control, name] of [[byBuilder, "builder"], [byLine, "type"]]) {
    control.onclick = () => {
      filterMode = name;
      try { localStorage.setItem("ttx-filter-mode", name); } catch {}
      for (const panel of filterPanels) panel.draw();
      (name === "builder" ? value : line).focus();
    };
  }

  function set(next, said = "") {
    list = next;
    filterSets[key] = list;
    try { localStorage.setItem(filterKey, JSON.stringify(filterSets)); } catch {}
    [result, resolvedAt] = [Filters.resolve(list, fields), Date.now()];
    status.textContent = said;
    draw();
    changed();
  }
  const copies = profile => profile.conditions.map(cond => ({ ...renamed(cond), from: profile.name }));

  const add = el("form", { className: "filter-add" }, el("span", { className: "filter-mode" }, byBuilder, byLine), mode, field, op, value, line, el("button", { className: "secondary", type: "submit", textContent: "Add" }));
  add.setAttribute("role", "search");
  add.onsubmit = event => {
    event.preventDefault();
    if (filterMode === "builder") {
      const profile = mode.value === "profile" ? profiles.find(other => other.name === field.value) : null;
      if (profile) return set([...list, ...copies(profile)]);
      if (mode.value === "or") {
        mode.value = "show";
        return set([...list, { or: true, from: "builder" }]);
      }
      if (mode.value === "profile" || !value.value.trim()) return;
      set([...list, { hide: mode.value === "hide", field: field.value, op: op.value, value: value.value.trim(), from: "builder" }]);
      value.value = "";
      return;
    }
    const read = Filters.parse(line.value, fields);
    const unknown = [];
    // In the order typed, since order decides what wins. A profile asked for by a name none has is left on the line.
    const added = read.conditions.flatMap(cond => {
      if (cond.profile === undefined) return [{ ...cond, from: "typed" }];
      const profile = profiles.find(other => Filters.slug(other.name) === Filters.slug(cond.profile));
      if (!profile) unknown.push(cond.profile);
      return profile ? copies(profile) : [];
    });
    // What could not be read stays on the line to be put right.
    line.value = [...unknown.map(word => `profile:${word}`), ...read.stray].join(" ");
    set([...list, ...added],
      [unknown.length ? `No profile is named ${unknown.join(", ")}.` : "", read.stray.length ? "Not read: write each condition as field:value." : ""].filter(Boolean).join(" "));
  };

  const name = el("input", { type: "text", maxLength: 64, autocomplete: "off", spellcheck: false, placeholder: "Name this filter set…" });
  name.setAttribute("aria-label", "Name for a new profile");
  const save = el("form", { className: "profile-save" }, name, el("button", { className: "secondary", type: "submit", textContent: "Save as profile" }),
    Object.assign(button("Clear filters", () => set([])), { title: "Remove every condition here" }));
  // A profile holds what is in effect and nothing else: it stands on its own, whatever it was built from.
  save.onsubmit = event => {
    event.preventDefault();
    const called = name.value.trim();
    const { kept: held, alternatives } = current();
    // With its alternatives where it has more than one, else an `or` would stand for nothing.
    const kept = list.filter(cond => alternatives > 1 && cond.or || held.some(row => row.cond === cond)).map(plain);
    if (!called) return void (status.textContent = "Give the profile a name.");
    if (!held.length) return void (status.textContent = "Nothing is in effect to save.");
    if (profiles.some(profile => profile.name === called) && !confirm(`Replace the profile “${called}”?`)) return;
    profiles = [...profiles.filter(profile => profile.name !== called), { name: called, conditions: kept }];
    name.value = "";
    status.textContent = `Saved “${called}” with ${count(kept.length, "condition")}.`;
    saveProfiles();
  };

  const profileFold = el("details", { className: "fold" }, el("summary", {}, "Profiles ", profileCount), profileNone, profileList);
  const filterFold = el("details", { className: "fold" }, el("summary", {}, "Filters ", counted, " ", warned), add, status, rows, droppedFold, save);
  host.prepend(filterFold, profileFold);

  function draw() {
    const { kept, dropped } = current();
    builder();
    profileCount.textContent = profiles.length ? `· ${profiles.length} saved` : "";
    profileNone.hidden = profiles.length > 0;
    profileList.replaceChildren(...profiles.map(profile => {
      const more = button("⋯", () => rowMenu(more, [
        // shortcut: the browser's own prompt, a field in place when renaming is common enough to want one.
        ["Rename", "r", () => {
          const next = prompt("Name for this profile", profile.name)?.trim().slice(0, 64);
          if (!next || next === profile.name || profiles.some(other => other.name === next)) return;
          profile.name = next;
          saveProfiles();
        }],
        ["Export", "e", () => download(`ttx-profile-${Filters.slug(profile.name)}.json`, { profiles: [profile] })],
        ["Delete", "d", () => {
          if (!confirm(`Delete the profile “${profile.name}”? Lists it was added to keep their conditions.`)) return;
          profiles = profiles.filter(other => other !== profile);
          saveProfiles();
        }],
      ]));
      more.setAttribute("aria-label", `More for ${profile.name}`);
      more.setAttribute("aria-haspopup", "menu");
      const adding = button("Add", () => set([...list, ...copies(profile)]));
      adding.setAttribute("aria-label", `Add ${profile.name} to the filters`);
      return el("li", {}, el("span", {}, profile.name, el("span", { className: "meta", textContent: ` · ${count(profile.conditions.length, "condition")}` })), adding, more);
    }));
    const lost = new Map(dropped.map(drop => [drop.at, drop]));
    const { alternatives } = current();
    counted.textContent = list.length ? `· ${kept.length} in effect${alternatives > 1 ? ` in ${alternatives} alternatives` : ""}${noted ? ` · ${noted}` : ""}` : "";
    warned.textContent = dropped.length ? `· ${dropped.length} not applied` : "";
    rows.hidden = save.hidden = !list.length;
    rows.replaceChildren(el("div", { className: "head" }, ...["#", "Does", "Field", "Is", "Value", "From", ""].map(text => el("span", { textContent: text }))),
      ...list.map((cond, at) => {
        const drop = lost.get(at + 1);
        const remove = button("×", () => {
          set(list.filter((_, other) => other !== at));
          (rows.querySelectorAll("button")[Math.min(at, list.length - 1)] ?? (filterMode === "builder" ? value : line)).focus();
        });
        remove.setAttribute("aria-label", `Remove condition ${at + 1}: ${words(cond)}`);
        if (cond.or) return el("div", { className: "or" }, el("span", { textContent: at + 1 }), el("span", { textContent: "or" }), el("span", { className: "from", textContent: "any of what is above, or all of what follows" }), remove);
        const does = el("span", { textContent: cond.hide ? "Hide" : "Show" });
        does.dataset.does = cond.hide ? "hide" : "show";
        return el("div", { className: drop ? "off" : "" }, el("span", { textContent: at + 1 }), does, el("span", { textContent: cond.field }), el("span", { textContent: cond.op }),
          el("span", { textContent: cond.op === "matches" ? `/${cond.value}/` : cond.value }),
          el("span", { className: "from", textContent: drop ? `not applied${drop.by ? `: #${drop.by}` : ""}` : cond.from }), remove);
      }));
    for (const row of rows.children) row.setAttribute("role", "row");
    droppedFold.hidden = !dropped.length;
    droppedCount.textContent = `· ${dropped.length}`;
    droppedList.replaceChildren(...dropped.map(({ at, cond, reason }) => el("li", {}, el("span", { textContent: at }),
      el("span", {}, el("s", { textContent: words(cond) }), ["builder", "typed"].includes(list[at - 1]?.from) ? "" : ` (from profile ${list[at - 1]?.from})`, el("em", { textContent: reason })))));
  }

  const panel = {
    draw,
    open() {
      filterFold.open = true;
      mode.focus();
    },
    pass: (item, applies) => current().pass(item, applies),
    active: () => current().kept.length,
    conditions: () => current().kept.map(({ cond }) => cond),
    // More than one: no single condition narrows the whole list, so none can be asked of the server alone.
    alternatives: () => current().alternatives,
    // The first and last moment the conditions in effect allow a time field, or nothing where none pins it.
    span(name) {
      const cond = current().alternatives > 1 ? null : current().kept.findLast(({ cond }) => cond.field === name && !cond.hide)?.cond;
      return cond ? Filters.range(cond.op, cond.value, Date.now()) : null;
    },
    // What the place says of its own count, shown beside how many conditions are in effect.
    note(text) {
      if (text === noted) return;
      noted = text;
      draw();
    },
  };
  filterPanels.push(panel);
  draw();
  return panel;
}

// Take in what a listing says of a session's label: a string names it, null says it has none.
function learnLabel(key, value) {
  if (!key || value === undefined) return;
  if (value) labels.set(key, value); else labels.delete(key);
}

// The label of a session, whichever of its keys it was given under.
function labelOf(recording) {
  const live = activeRecording(recording);
  return labels.get(recording) ?? labels.get(live?.managed) ?? labels.get(live?.recording);
}

function sawLive(recordings) {
  const now = Date.now();
  reportsSince ??= now;
  for (const recording of recordings) if (recording) liveSeen.set(recording, now);
}

function renderTerminals(sessions) {
  const previous = liveTerminals;
  liveTerminals = new Map(sessions.filter(item => item.recording).map(item => [
    item.recording, { ...item, managed: item.managed ?? previous.get(item.recording)?.managed },
  ]));
  managedToLive = new Map();
  for (const item of liveTerminals.values()) {
    if (item.managed) managedToLive.set(item.managed, item);
  }
  // Those that just stopped count as seen live now: a report may come only when the set changes.
  sawLive([...previous.values(), ...liveTerminals.values()].flatMap(item => [item.recording, item.managed]));
  for (const item of liveTerminals.values()) {
    // The daemon keeps one label for a shell's recording and its own copy of it.
    learnLabel(item.recording, item.label);
    learnLabel(item.managed, item.label);
  }
  renderLive();
  renderRecordings();
  updateReplayControls();
  updateFollowing();
  // A label given elsewhere shows in the heading.
  const named = JSON.stringify(watched.map(terminal => labelOf(terminal.recording) ?? labelOf(terminal.id)));
  const list = byId("sessions");
  if (watched.length && list.dataset.named !== named) heading();
  list.dataset.named = named;
}


// A find lists matches instead of the session's command count, log size and start.
const liveFacts = item => recordingFilter === null ? (recordingByKey.get(item.recording) ?? (item.managed ? recordingByKey.get(item.managed) : undefined)) : undefined;

// Only the daemon can lift a pause. A timer reaching zero is not confirmation.
function pauseText(item) {
  switch (item.pause_reason) {
    case "manual": return ["Manual pause", `In pts${item.tty}, run`, "ttx capture resume"];
    case "untracked": return ["Tracking off", `In pts${item.tty}, run`, "ttx capture track"];
    case "timed": return ["Timed pause", "Capture resumes automatically when the timer and any privacy holds end."];
    case "private": return ["Privacy protected", "Wait for the private session to end."];
    case "relay": return ["Private relay", "Close the nested terminal. It may still have private output to forward."];
    case "attached": return ["Attachment paused", "Resume the attached session or detach from it."];
    case "resume": return ["Ready to resume", `In pts${item.tty}, run`, "ttx capture track"];
    default: return ["Capture paused", "The daemon did not report a reason."];
  }
}

// Share one clock across the drawer and the selected session. Updating just
// the time preserves focus, open menus and the current recording selection.
function showPauseTime(node) {
  const left = Math.ceil((Number(node.dataset.pauseUntil) - performance.now() - pauseClockOffset) / 1000);
  const text = left > 0 ? `${left < 60 ? left + "s" : span(left * 1000)} left` : "Checking capture…";
  if (node.textContent !== text) node.textContent = text;
  return left > 0;
}

function showPause(node, item, full) {
  // Preserve the selection when someone copies the suggested command.
  const signature = full && JSON.stringify([item.tty, item.pause_reason, item.pause_until_ms]);
  if (full && node.firstElementChild?.dataset.pause === signature) return;
  const [reason, action, command] = pauseText(item);
  const detail = Object.assign(document.createElement("strong"), { textContent: reason });
  node.replaceChildren(detail);
  if (item.pause_reason === "timed" && Number.isSafeInteger(item.pause_until_ms)) {
    detail.dataset.pauseUntil = item.pause_until_ms;
    if (showPauseTime(detail) && pauseTick === null) {
      pauseTick = setInterval(() => {
        let running = false;
        for (const timer of document.querySelectorAll("[data-pause-until]")) {
          if (showPauseTime(timer)) running = true;
        }
        if (!running) {
          clearInterval(pauseTick);
          pauseTick = null;
        }
      }, 1000);
    }
  }
  if (full) {
    detail.dataset.pause = signature;
    node.append(" · ", action);
    if (command) node.append(" ", Object.assign(document.createElement("code"), { textContent: command }));
  } else node.title = [reason + " ·", action, command].filter(Boolean).join(" ");
}

function liveRow(item) {
  const title = `pts${item.tty}`;
  const named = labelOf(item.recording);
  if (item.paused) {
    const row = sessionRow(item.recording, named ?? title, "", "Paused", true, true, title);
    showPause(row.querySelector(".session-row > .meta"), item, false);
    return row;
  }
  const listed = liveFacts(item);
  const session = sessionContainer(item);
  const front = item.procs?.find(p => p.role === "foreground" && p.container && p.container !== session?.container);
  const meta = [named ? title : null, session?.container_label, front && `foreground ${front.container_label}`,
    item.session, item.foreground && item.foreground !== item.session ? item.foreground : null,
    listed?.commands == null ? null : count(listed.commands, "command"), listed?.bytes ? `${size(listed.bytes)} log` : null,
    listed?.created_ms ? `since ${ran(listed.created_ms)}` : null,
    listed?.by ?? (item.owner == null ? null : `UID ${item.owner}`)].filter(Boolean).join(" · ");
  return sessionRow(item.recording, named ?? title, meta, "Live", true, false, title);
}

// Keep an in-place name edit focused without freezing the privacy state
// of other terminals. Finishing the edit restores the full list and order.
function updateLiveRows(list, snapshot, build) {
  if (list.dataset.snapshot === snapshot) return;
  list.dataset.snapshot = snapshot;
  if (list.contains(naming)) {
    for (const button of list.querySelectorAll(".session-row")) {
      const live = activeRecording(button.dataset.recording);
      if (live && (live.paused || button.hasAttribute("data-paused"))) {
        button.parentElement.replaceWith(liveRow(live));
      }
    }
    return;
  }
  const focused = document.activeElement;
  list.replaceChildren(...build());
  refocus(list, focused);
}

// All active terminals, including those also being followed.
function renderLive() {
  const rows = [...liveTerminals.values()];
  label("session-count", liveTerminals.size);
  label("session-empty", liveTerminals.size ? "" : "No active terminal has a recording yet.");
  const list = byId("sessions");
  const snapshot = JSON.stringify([rows, rows.map(item => labelOf(item.recording)), rows.map(item => liveFacts(item) ?? null)]);
  updateLiveRows(list, snapshot, () => rows.map(liveRow));
}

// The sessions in view, live or ended, in a bucket of their own at the top of the cabinet.
function renderFollowing() {
  const list = byId("following");
  byId("following-box").hidden = !sets.follow.length;
  label("following-count", sets.follow.length || "");
  const rows = sets.follow.map(terminal => {
    const live = activeRecording(terminal.id) ?? activeRecording(terminal.recording);
    return { terminal: [terminal.id, terminal.recording, terminal.title], live, named: labelOf(terminal.recording) ?? labelOf(terminal.id),
      listed: recordingByKey.get(terminal.recording) };
  });
  updateLiveRows(list, JSON.stringify(rows), () => rows.map(({ terminal: [id, recording, title], live, named, listed }) => live ? liveRow(live)
    : sessionRow(recording ?? id, named ?? listed?.launcher ?? (listed ? "" : title), listed?.commands == null ? "" : count(listed.commands, "command"),
      listed && isRun(listed) ? "" : "Ended", false, false, undefined, listed ? ran(listed.created_ms, listed.ended_ms) : null)));
}

// `title` is what the row shows; a live row opens under `opens`, its terminal's own name.
// A recorded row goes by its label, or unlabelled by the short form of its id, like a commit's;
// `when` it ran follows in the small print.
function sessionRow(id, title, meta, state, live = false, paused = false, opens = title, when = null, cells = null) {
  const row = document.createElement("li");
  const button = document.createElement("button");
  const heading = document.createElement("span");
  const status = document.createElement("span");
  const details = document.createElement("span");
  button.type = "button";
  button.className = "session-row";
  button.dataset.recording = id;
  const short = id.slice(-7).toLowerCase();
  button.dataset.name = title || short;
  button.title = id;
  const open = add => live ? openTerminal(id, opens, true, !add, null, add) : openSession(id, !add, null, add);
  // A click on the session already selected closes it. Not the keyboard resting on it, which has no click count, nor the second of a double click.
  button.onclick = event => event.detail === 1 && viewing === "peek" && inSet("peek", id) ? closeSessions() : open(false);
  heading.className = "session-row-title";
  if (paused) {
    button.dataset.paused = "";
    heading.append(Object.assign(document.createElement("span"), { className: "session-name", textContent: title || short }));
  } else heading.textContent = title || short;
  heading.title = title || id;
  heading.classList.toggle("unnamed", !title);
  // Marks are kept under a recording's key, which a live row may not go by yet.
  const marked = !live && hasTag(id, HIGHLIGHT);
  if (marked) {
    button.dataset.mark = "highlight";
    heading.prepend(Object.assign(document.createElement("span"), { className: "star", textContent: "★", ariaHidden: "true" }),
      Object.assign(document.createElement("span"), { className: "visually-hidden", textContent: "Starred: " }));
  }
  status.className = "meta session-row-state";
  status.textContent = state;
  if (live) status.setAttribute(paused ? "data-paused" : "data-live", "");
  heading.append(status);
  details.className = "meta";
  // Cut short where the row runs out of room: the whole of it is in the tooltip.
  details.textContent = [meta, when].filter(Boolean).join(" · ");
  details.title = details.textContent;
  button.append(heading, details);
  // Under the cabinet's column headings a session is a row of cells, named once above.
  if (cells) {
    button.classList.add("session-cells");
    details.remove();
    button.append(...cells.map(([text, numeric, hint]) => {
      const cell = Object.assign(document.createElement("span"), { className: numeric ? "meta num" : "meta", textContent: text, title: hint ?? text });
      if (hint) cell.setAttribute("aria-label", `${text} ${hint}`);
      return cell;
    }));
    if (meta) {
      details.classList.add("session-container");
      button.append(details);
    }
  }
  // Follow it with +, stop with −: markRows keeps the sign and its name in step with what is followed.
  const add = document.createElement("button");
  add.type = "button";
  add.className = "secondary session-add";
  add.dataset.recording = id;
  add.textContent = "+";
  add.onclick = () => {
    open(true);
    // The lists are dealt again: the keyboard stays on this session's button, wherever it still is.
    [...document.querySelectorAll("#drawer .session-add")].find(el => el.dataset.recording === id)?.focus({ preventScroll: true });
  };
  const more = document.createElement("button");
  more.type = "button";
  more.className = "secondary session-more";
  more.dataset.recording = id;
  more.textContent = "⋯";
  more.setAttribute("aria-label", `Actions for ${title || short}`);
  more.setAttribute("aria-haspopup", "menu");
  // The lists are dealt again by most of these: the keyboard stays on the row's button.
  const after = act => () => {
    act();
    const again = [...document.querySelectorAll("#drawer .session-more")].find(el => el.dataset.recording === id);
    // A row just hidden is inside a closed fold: the fold's heading takes the keyboard instead.
    (again?.checkVisibility() ? again : again?.closest("details")?.querySelector("summary"))?.focus({ preventScroll: true });
  };
  // What can be done to this session: listed by its menu, and done at once by the same keys
  // while the keyboard is on its row.
  const actions = () => [
    ...(live ? [] : [
      [marked ? "Unstar" : "Star", "s", after(() => mark(id, HIGHLIGHT))],
      [hasTag(id, HIDE) ? "Show again" : "Hide", "x", after(() => mark(id, HIDE))],
    ]),
    [labelOf(id) ? "Change the name" : "Give it a name", "n", () => nameSession(row, id)],
    button.hasAttribute("data-followed") ? ["Stop following", "-", after(() => open(true))] : ["Follow", "+", after(() => open(true))],
  ];
  more.onclick = () => rowMenu(more, actions());
  row.act = pressed => actions().find(([, key]) => key === pressed)?.[2];
  row.append(button, add, more);
  return row;
}

// Label a session where it is listed: its row becomes a field, Enter keeps it and Escape leaves it.
// The list keeps the field in place while its other rows can still change status.
let naming = null;
function nameSession(row, recording) {
  const form = document.createElement("form");
  const field = Object.assign(document.createElement("input"), { type: "text", maxLength: 64, value: labelOf(recording) ?? "", placeholder: "Name, or empty for none", autocomplete: "off", spellcheck: false });
  field.setAttribute("aria-label", "Session name");
  form.className = "session-naming";
  form.append(field);
  // Put back whichever lists the row may be in, as they were or with the new name.
  const redeal = () => {
    naming = null;
    for (const list of ["following", "sessions", "recordings"]) byId(list).dataset.snapshot = "";
    heading();
  };
  form.onsubmit = async event => {
    event.preventDefault();
    try {
      await saveLabel(recording, field.value.trim());
      label("recording-status", "");
    } catch (error) {
      if (error.status === 401) return lock("The session expired. Sign in again.");
      label("recording-status", error.message);
    }
    redeal();
  };
  field.onkeydown = event => {
    if (event.key !== "Escape") return;
    event.stopPropagation();
    redeal();
  };
  naming = form;
  row.replaceChildren(form);
  // Left for something else, the row goes back as it was.
  field.onblur = () => naming === form && redeal();
  field.focus();
  field.select();
}

// Name a session, or with nothing take its name away.
async function saveLabel(recording, value) {
  // A running `ttx shell` is kept under its own key and under the daemon's copy, which
  // the daemon treats as one session. The copy is the key the store is sure to hold.
  const live = activeRecording(recording);
  const recordings = [...new Set([recording, live?.recording, live?.managed].filter(Boolean))];
  await api("/api/label", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ recording: live?.recording ?? recording, label: value }),
  });
  for (const key of recordings) learnLabel(key, value || null);
  for (const row of recordingRows) if (recordings.includes(row.recording)) row.label = value || null;
}

// What is followed has changed: every bucket is dealt again.
function markSession() {
  renderLive();
  renderRecordings();
}

function markRows() {
  renderFollowing();
  renderMeta();
  for (const row of document.querySelectorAll(".session-row")) {
    const id = row.dataset.recording;
    // A live shell goes by its own key and by the daemon's copy of it.
    const managed = liveTerminals.get(id)?.managed;
    const within = set => inSet(set, id) || (managed != null && inSet(set, managed));
    // Run on every report over every row: only what changed is written.
    if (!within("peek")) row.removeAttribute("aria-current");
    else if (row.getAttribute("aria-current") !== "true") row.setAttribute("aria-current", "true");
    const followed = within("follow");
    row.toggleAttribute("data-followed", followed);
    const add = row.nextElementSibling;
    const [sign, tip] = followed ? ["−", "Stop following"] : ["+", "Follow"];
    if (add.textContent !== sign) add.textContent = sign;
    if (add.title !== tip) add.title = tip;
    if (add.getAttribute("aria-label") !== `${tip} ${row.dataset.name}`) add.setAttribute("aria-label", `${tip} ${row.dataset.name}`);
  }
}

function activeRecording(key) {
  if (!key) return;
  return liveTerminals.get(key) ?? managedToLive.get(key);
}

// When a session ran: its start, and its end with the date left off where it is the start's.
const ranTimeFmt = new Intl.DateTimeFormat(undefined, { hour: "numeric", minute: "2-digit" });
const ranFullFmt = new Intl.DateTimeFormat(undefined, { month: "numeric", day: "numeric", hour: "numeric", minute: "2-digit" });
function ran(start, end) {
  if (start == null) return "";
  const [from, to] = [new Date(start), end ? new Date(end) : null];
  const short = (date, fmt) => fmt.format(date).replace(", ", " ");
  if (!to) return short(from, ranFullFmt);
  return `${short(from, ranFullFmt)} – ${short(to, to.toDateString() === from.toDateString() ? ranTimeFmt : ranFullFmt)}`;
}

// The cabinet's order: any column of its table, either way, by a click on the heading, and
// kept in this browser. The list holds only the newest the server lists.
const sessionKeys = {
  name: item => (labelOf(item.recording) ?? item.launcher ?? item.recording.slice(-7)).toLowerCase(),
  kind: item => sessionKind(item),
  by: item => item.by ?? "",
  started: item => item.created_ms ?? 0,
  took: item => Math.max(0, (item.ended_ms ?? 0) - (item.created_ms ?? 0)),
  cmds: item => item.commands ?? -1,
  bytes: item => item.bytes ?? -1,
};
let sessionSort = { key: "started", down: true };
try {
  const kept = JSON.parse(localStorage.getItem("ttx-session-sort"));
  if (sessionKeys[kept?.key]) sessionSort = { key: kept.key, down: Boolean(kept.down) };
} catch {}
function sortSessions(key) {
  // The same heading again turns the order round; another starts words A to Z and amounts largest first.
  sessionSort = key === sessionSort.key ? { key, down: !sessionSort.down } : { key, down: !["name", "kind", "by"].includes(key) };
  try { localStorage.setItem("ttx-session-sort", JSON.stringify(sessionSort)); } catch {}
  renderRecordings();
}

// A run: one launcher's commands that had no terminal, listed apart from the terminals.
const isRun = item => item.recording.startsWith("runs/");

// What a recorded session most likely was. The store does not record how a terminal was started,
// so this is told from what was found in it.
function sessionKind(item) {
  if (item.recording.startsWith("owned/")) return "ttx shell";
  // A run: the program that launched its commands.
  if (isRun(item)) return item.launcher?.split(" ").find(word => !/^\d+$/.test(word)) ?? "launcher";
  // The shell seen writing to it, by name; with none, a guess from whether commands were found.
  return item.shell ?? (item.commands == null ? "—" : item.commands > 0 ? "shell" : "program");
}

// What the cabinet can filter its recorded sessions by: the columns of its table, by their
// headings, and what the viewer has added to a session.
let cabinetFilters = null;
const cabinetFields = {
  name: { type: "text", loose: true, get: item => item.label || labelOf(item.recording) || "" },
  tag: { type: "text", many: true, get: item => tagsOf(item.recording).filter(tag => tag !== HIDE && tag !== HIGHLIGHT) },
  mark: { type: "text", get: item => hasTag(item.recording, HIGHLIGHT) ? "starred" : hasTag(item.recording, HIDE) ? "hidden" : "none" },
  origin: { type: "text", get: item => originOf(item) },
  kind: { type: "text", get: item => sessionKind(item) },
  by: { type: "text", get: item => item.by ?? "" },
  held: { type: "text", many: true, get: item => item.held_by ?? [] },
  started: { type: "time", get: item => item.created_ms },
  ended: { type: "time", get: item => item.ended_ms },
  took: { type: "span", get: item => item.ended_ms > item.created_ms ? item.ended_ms - item.created_ms : null },
  cmds: { type: "number", get: item => item.commands },
  // Segment bytes include metadata. A run's output is stored separately.
  log: { type: "bytes", get: item => item.bytes },
  group: { type: "text", get: () => null, missing: "the groups a session belonged to are not recorded yet" },
};

// Where a session came from: ttx shell, ttx exec, terminals or no terminal, which the filters go by.
// `ttx exec` at a terminal is kept as a `ttx shell` session is, and is listed with them.
function originOf(item) {
  if (item.recording.startsWith("owned/")) return "ttx shell";
  if (isRun(item)) {
    const known = item.launcher ? item : listedSessions.get(item.recording);
    return !known?.launcher ? "unknown launcher" : sessionKind(known) === "ttx" ? "ttx exec" : "no terminal";
  }
  return "terminals";
}

// What can be recorded, the cabinet's outermost folds in this order; each folds by day within.
// A terminal is interactive where the daemon traced what held it out to a program someone sits
// at: an emulator, a multiplexer, or sshd. One a program opened for itself is not, and one
// recorded before what held a terminal was recorded is not judged: it is with the rest.
const cabinetTypes = ["ttx shell", "ttx exec", "interactive terminals", "terminals", "no terminal", "unknown launcher", "no commands"];
function typeOf(item) {
  const origin = originOf(item);
  if (origin === "no terminal") return origin;
  // Asked before its commands are: a program's terminal seldom has any, and every such
  // terminal would be among those with no commands.
  if (origin === "terminals" && !item.interactive) return "terminals";
  // Typed at, with nothing to list: a shell where no command was run. It still replays.
  if (item.commands === 0 && !isRun(item)) return "no commands";
  return origin === "terminals" ? "interactive terminals" : origin;
}

// Which of the cabinet's kinds, and the days within them, are folded open, as the viewer left them.
const dayFolds = new Map();
function cabinetFold(className, key, open, title, note, ...body) {
  const fold = Object.assign(document.createElement("details"), { className });
  fold.open = dayFolds.get(key) ?? open;
  const summary = document.createElement("summary");
  // Only the viewer's own folding is kept: a click arrives before the fold has changed.
  summary.addEventListener("click", () => dayFolds.set(key, !fold.open));
  summary.textContent = title;
  if (note) summary.append(Object.assign(document.createElement("span"), { className: "meta", textContent: ` ${note}` }));
  fold.append(summary, ...body);
  return fold;
}

function renderRecordings() {
  const found = recordingFilter !== null;
  // A session stays where it is listed whether it is picked or followed: the list can be read on.
  const base = found ? recordingRows : recordingRows.filter(item => !activeRecording(item.recording));
  const listed = base.filter(item => cabinetFilters?.pass(item) ?? true);
  cabinetFilters?.note(cabinetFilters.active() ? `${listed.length} of ${count(base.length, "session")}` : "");
  byId("recording-filter-empty").hidden = !base.length || Boolean(listed.length);
  const { key: order, down } = sessionSort;
  const by = sessionKeys[order];
  const rows = found ? listed : listed.toSorted((a, b) => {
    const [x, y] = [by(a), by(b)];
    const way = typeof x === "string" ? x.localeCompare(y) : x - y;
    // Ties keep the newest first, whichever way the column runs.
    return (down ? -way : way) || (b.created_ms ?? 0) - (a.created_ms ?? 0);
  });
  for (const head of byId("session-cols").children) {
    if (head.dataset.sort === order) head.setAttribute("aria-sort", down ? "descending" : "ascending");
    else head.removeAttribute("aria-sort");
  }
  label("recordings-title", found ? "Matching sessions" : "Recorded");
  byId("recording-clear").hidden = !found;
  const list = byId("recordings");
  for (const item of rows) learnLabel(item.recording, found && !item.label ? undefined : item.label);
  // A run still going says so, with the commands of it that have not ended: one with no word
  // beside its name has finished.
  const going = item => {
    const run = openRuns.get(item.recording);
    return run ? `Running${run.commands.length ? ` · ${[...new Set(run.commands)].join(", ")}` : ""}` : "";
  };
  const stateOf = item => {
    if (!found) return going(item);
    const live = activeRecording(item.recording);
    return live ? (live.paused ? "Paused" : "Live") : isRun(item) ? going(item) : "Ended";
  };
  // What a run is doing changes by the second: it is written into its row, not rebuilt with the list.
  const showRuns = () => {
    const byKey = new Map(rows.map(item => [item.recording, item]));
    for (const button of list.querySelectorAll(".session-row")) {
      const item = byKey.get(button.dataset.recording);
      const status = item && button.querySelector(".session-row-state");
      if (!status) continue;
      const state = stateOf(item);
      if (status.textContent !== state) status.textContent = state;
      status.toggleAttribute("data-live", openRuns.has(item.recording));
      status.toggleAttribute("data-paused", state === "Paused");
    }
  };
  const signature = JSON.stringify([sessionSort, rows, rows.map(item => labelOf(item.recording)), found && rows.map(item => Boolean(activeRecording(item.recording)))]);
  if (list.dataset.snapshot === signature || list.contains(naming)) {
    showRuns();
    return markRows();
  }
  list.dataset.snapshot = signature;
  const focused = document.activeElement;
  const hour = ms => ranTimeFmt.format(new Date(ms));
  const row = item => {
    const made = rowFor(item);
    if (openRuns.has(item.recording)) made.querySelector(".session-row-state").setAttribute("data-live", "");
    if (found && activeRecording(item.recording)?.paused) made.querySelector(".session-row-state").setAttribute("data-paused", "");
    return made;
  };
  const rowFor = item => found
    ? sessionRow(item.recording, labelOf(item.recording) ?? "",
      [count(item.matchingCommands, "matching command"), item.hits ? count(item.hits, "output match", "es") : null, item.sample].filter(Boolean).join(" · "),
      stateOf(item), false, false, undefined, ran(item.last_ms))
    : sessionRow(item.recording, labelOf(item.recording) ?? item.launcher ?? "", item.container_label, stateOf(item), false, false, undefined, null, [
      [sessionKind(item)], [dated ? hour(item.created_ms) : ran(item.created_ms)],
      [item.ended_ms > item.created_ms ? span(item.ended_ms - item.created_ms) : "—", true],
      [item.commands == null ? "—" : String(item.commands), true],
      [item.bytes == null ? "—" : size(item.bytes), true, isRun(item) ? "log only, stdout and stderr are stored separately" : "Uncompressed log. Open the session for output and metadata sizes."],
    ]);
  // Recorded sessions fold by what they are and then by the day they started, whatever they are
  // ordered by: the order is within each day, and the days run newest first unless the oldest starts are asked for.
  const dated = !found;
  const listing = items => {
    const all = Object.assign(document.createElement("ul"), { className: "session-list" });
    all.append(...items.map(row));
    return all;
  };
  // A run with no commands has nothing at all to show, not even a replay: it is left out.
  const busy = rows.filter(item => found || !isRun(item) || item.commands !== 0);
  const hidden = item => hasTag(item.recording, HIDE);
  byId("session-cols").hidden = found || !rows.length;
  label("recorded-count", found ? "" : busy.filter(item => !hidden(item)).length);
  if (!dated) {
    // What was searched for is listed whole, hidden or not.
    list.replaceChildren(listing(busy));
  } else {
    // A fold a kind, and in it a fold a day, the first open. Within a day the highlighted lead,
    // and the hidden ones wait in a fold at its foot.
    const way = order === "started" && !down ? -1 : 1;
    list.replaceChildren(...cabinetTypes.flatMap(type => {
      const mine = busy.filter(item => typeOf(item) === type);
      if (!mine.length) return [];
      const days = [...Map.groupBy(mine, item => new Date(item.created_ms).toDateString())].sort(([a], [b]) => (new Date(b) - new Date(a)) * way);
      // Programs can start commands, and open terminals, by the hundred, and what has no commands is seldom wanted: those wait folded.
      const folded = type === "no terminal" || type === "no commands" || (type === "terminals" && mine.length > 12);
      return [cabinetFold(type === "no commands" ? "origin quiet" : "origin", type, !folded, type, mine.filter(item => !hidden(item)).length, ...days.map(([day, items], index) => {
        const kept = items.filter(item => !hidden(item)).sort((a, b) => hasTag(b.recording, HIGHLIGHT) - hasTag(a.recording, HIGHLIGHT));
        const away = items.filter(hidden);
        // With no terminal, each program's runs are together under its name (claude, codex, make,
        // systemd), so one source can be read alone.
        const body = !kept.length ? [] : type !== "no terminal" ? [listing(kept)]
          : [...Map.groupBy(kept, sessionKind)].map(([program, runs]) => cabinetFold("program", `${type}|${day}|${program}`, true, program,
            `${count(runs.length, "launch", "es")} · ${count(runs.reduce((sum, run) => sum + (run.commands ?? 0), 0), "command")}`, listing(runs)));
        return cabinetFold("day", `${type}|${day}`, index === 0,
          new Date(day).toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric", year: "numeric" }),
          count(kept.length, "session"), ...body,
          ...(away.length ? [cabinetFold("hidden-fold", `${type}|${day}|hidden`, false, `${away.length} hidden`, "", listing(away))] : []));
      }))];
    }));
  }
  refocus(list, focused);
  markRows();
}

// Keep keyboard focus on the same session's same button when its list is rebuilt.
function refocus(list, was) {
  if (was?.isConnected || !was?.dataset?.recording) return;
  [...list.querySelectorAll("button")].find(el => el.dataset.recording === was.dataset.recording && el.className === was.className)
    ?.focus({ preventScroll: true });
}

// List every recorded session, or with a filter only those whose commands or output match it.
async function refreshRecordings(force = false) {
  // Only the open drawer shows this list, and a search costs the daemon several queries.
  if (!key || (!force && (byId("drawer").inert || Date.now() < recordingRefreshAt))) return;
  // The first report opens the drawer, which would ask again for what is already coming.
  if (force && recordingFilter === null && Date.now() - recordingsEarly < 5000) {
    recordingsEarly = 0;
    return;
  }
  if (recordingFilter && !force && sessionSearch) return;
  sessionSearch?.abort.abort();
  sessionSearch = null;
  byId("more-sessions").hidden = true;
  const request = ++recordingRequest;
  recordingRefreshAt = Date.now() + 15000;
  const filter = recordingFilter;
  const params = new URLSearchParams();
  if (filter) params.set("query", filter.query);
  const [since, before] = cabinetFilters?.span("started") ?? [];
  listingWindowed = Number.isFinite(since) || Number.isFinite(before);
  if (Number.isFinite(since)) params.set(filter ? "since_ms" : "started_since_ms", Math.max(0, Math.floor(since)));
  if (Number.isFinite(before)) params.set(filter ? "before_ms" : "started_before_ms", Math.max(0, Math.floor(before) + 1));
  if (!filter && !listingWindowed && listingVersion !== null) params.set("version", listingVersion);
  try {
    if (filter) {
      listingVersion = null;
      const sources = ["commands", "output", "names"];
      sessionSearch = { params, request, abort: new AbortController(), rows: new Map(),
        pages: new Map(sources.map(source => [source, null])) };
      return await moreSessions();
    }
    const data = await api(`/api/recordings?${params}`);
    if (request !== recordingRequest) return;
    if (data.delta) {
      const rows = new Map(recordingRows.map(item => [item.recording, item]));
      for (const gone of data.removed) rows.delete(gone);
      for (const item of data.recordings) rows.set(item.recording, item);
      recordingRows = [...rows.values()];
    } else recordingRows = data.recordings;
    listedSessions = new Map(recordingRows.map(item => [item.recording, item]));
    recordingByKey = listedSessions;
    const owners = new Set(recordingRows.map(item => /^runs\/(\d+)\//.exec(item.recording)?.[1]).filter(Boolean));
    byId("compact-owners").replaceChildren(...[...owners].map(uid => new Option(uid, uid)));
    listingVersion = listingWindowed ? null : data.version ?? null;
    label("recording-status", !recordingRows.length ? (listingWindowed ? "No sessions match." : "No recorded sessions yet.")
      : [true, false].some(run => recordingRows.filter(item => item.commands !== 0 && isRun(item) === run).length >= data.limit) ? `Showing the newest ${data.limit} sessions with commands. Find by text for older ones.` : "");
    renderRecordings();
  } catch (error) {
    if (request !== recordingRequest) return;
    // A failed early ask must not swallow the drawer's own.
    recordingsEarly = 0;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("recording-status", error.message);
  }
}

// Let each source publish matches independently. A retry advances only the
// cursors still outstanding and never counts an already delivered page twice.
async function moreSessions() {
  const search = sessionSearch;
  if (!search || search.busy) return;
  const { params, abort: { signal }, pages, rows } = search;
  const button = byId("more-sessions");
  button.disabled = search.busy = true;
  let failure = "";
  await Promise.all([...pages].map(async ([source, cursor]) => {
    const query = new URLSearchParams(params);
    query.set("source", source);
    if (cursor) query.set(source === "commands" ? "before" : "cursor", cursor);
    try {
      const data = await api(`/api/sessions?${query}`, { signal });
      if (signal.aborted || search !== sessionSearch) return;
      if (cursor && data.next === cursor) throw new Error("Session search could not advance.");
      if (data.next) pages.set(source, data.next);
      else {
        pages.delete(source);
        search.partial ||= !data.complete;
      }
      for (const item of data.sessions) {
        const old = rows.get(item.recording);
        if (!old) {
          // A match counts the commands that matched. The session's own total stays as listed,
          // and is unknown for a session the list does not hold.
          const known = listedSessions.get(item.recording);
          const { commands: matchingCommands, ...match } = item;
          rows.set(item.recording, { ...known, ...match, matchingCommands, label: item.label ?? known?.label });
        }
        else {
          old.matchingCommands += item.commands;
          old.hits += item.hits;
          old.label ??= item.label;
          if (item.sample && (!old.sample || item.last_ms > old.last_ms)) old.sample = item.sample;
          old.last_ms = Math.max(old.last_ms, item.last_ms);
        }
      }
      recordingRows = [...rows.values()].sort((a,b) => b.last_ms - a.last_ms || a.recording.localeCompare(b.recording));
      recordingByKey = new Map(recordingRows.map(item => [item.recording, item]));
      renderRecordings();
    } catch (error) {
      if (signal.aborted) return;
      if (error.status === 401) return lock("The session expired. Sign in again.");
      failure = error.message;
    }
  }));
  if (signal.aborted || search !== sessionSearch) return;
  button.disabled = search.busy = false;
  button.hidden = pages.size === 0;
  button.textContent = failure ? "Retry unfinished searches" : "Find more sessions";
  const incomplete = pages.size || search.partial;
  label("recording-status", [rows.size ? count(rows.size, "session") : incomplete ? "No matches so far." : "No sessions match.",
    failure || (search.partial ? "Incomplete results. Narrow the session start range." : pages.size ? "More results available" : "")].filter(Boolean).join(" · "));
}

// The side-by-side preference shouldn't leave the commands covered on a smaller screen.
const overlayDrawer = matchMedia("(max-width: 72rem)");
function drawerPreferred() {
  if (overlayDrawer.matches) return false;
  try { return localStorage.getItem("ttx-drawer") !== "0"; } catch { return true; }
}
overlayDrawer.addEventListener("change", () => {
  if (key) setDrawer(drawerPreferred(), false);
});
function setDrawer(open, remember = true) {
  const drawer = byId("drawer");
  const inside = drawer.contains(document.activeElement);
  if (remember && !overlayDrawer.matches) try { localStorage.setItem("ttx-drawer", Number(open)); } catch {}
  drawer.inert = !open;
  drawer.toggleAttribute("data-open", open);
  byId("drawer-toggle").setAttribute("aria-expanded", String(open));
  if (open && document.body.dataset.view === "session-list") {
    refreshRecordings(true);
    // The keyboard goes to the sessions, not into the Find box: single keys move about, and typed
    // into a field they would only be letters.
    if (remember) (stepRows()[0] ?? byId("recording-query")).focus({ preventScroll: true });
  } else if (inside) {
    byId("drawer-toggle").focus();
  }
}

function timestamp(ms) {
  return ms == null ? "" : new Date(ms).toLocaleString();
}

function commandTime(command) {
  return [timestamp(command.started_ms), command.ended_ms == null ? "" : `Ended ${timestamp(command.ended_ms)}`].filter(Boolean).join(" · ");
}

const exitOf = item => ({ open: "Still open", unknown: "Exit unknown" }[state(item)] ?? `Exit ${item.exit}`);

function invocation(item) {
  return JSON.stringify([item.recording, item.id]);
}

function commandEntries(id, commands, keepExpanded = false) {
  const list = byId(id);
  const previous = new Map([...list.children].map(row => [row.dataset.invocation, row]));
  const focused = document.activeElement;
  const hadFocus = list.contains(focused);
  let position = list.firstElementChild;
  // Commands that had no terminal read best under what started them: listed so unless the
  // viewer chose another order.
  const order = id === "history-commands" ? "newest"
    : sortBy === "newest" && id === "terminal-commands" && commands.length && commands.every(item => item.method === "kernel-argv") ? "process" : sortBy;
  const under = startedUnder(commands);
  const shown = order === "process" ? byProcess(commands, under) : order === "newest" ? commands : commands.toSorted(sorts[order]);
  // By start time, neighbours within a millisecond are one moment, and within a second need its fraction.
  const within = (a, b, ns) => a && b && (order === "newest" || order === "oldest")
    && (BigInt(a.started_ns) - BigInt(b.started_ns)) ** 2n < ns * ns;
  for (const [index, item] of shown.entries()) {
    const key = invocation(item);
    const neighbours = [shown[index - 1], shown[index + 1]];
    let row = previous.get(key);
    if (!row) {
      row = document.createElement("li");
      row.className = "command-entry";
      row.dataset.invocation = key;
      const foldable = item.id && item.recording;
      const head = document.createElement(foldable ? "summary" : "div");
      head.className = "command-head";
      for (const name of ["command-name", "meta command-when", "meta command-meta"]) {
        head.append(Object.assign(document.createElement("span"), { className: name }));
      }
      if (foldable) {
        const fold = document.createElement("details");
        fold.className = "command-fold";
        fold.append(head);
        fold.ontoggle = () => {
          if (!fold.isConnected) return;
          const automatic = automaticFolds.delete(fold);
          if (fold.open) {
            openCommand(item, fold);
            if (id === "terminal-commands" && !automatic) showInReplay(item.recording, item.started_ms, false, key);
          }
          else if (row.hasAttribute("data-rotated")) {
            removeOutput(fold);
            row.remove();
            list.querySelector("summary")?.focus();
          } else {
            const panel = outputPanels.get(fold);
            if (panel?.inspection) {
              panel.view = "text";
              showOutput(panel);
            }
          }
        };
        row.append(fold);
      } else {
        row.append(head);
      }
    }
    row.removeAttribute("data-rotated");
    row.dataset.state = state(item);
    // How far below the command that started it, where the list is by process.
    if (order === "process" && item.depth) row.dataset.depth = Math.min(item.depth, 6);
    else delete row.dataset.depth;
    row.querySelector(".command-name").textContent = item.command ?? "Command text unavailable";
    const when = row.querySelector(".command-when");
    const fraction = neighbours.some(other => within(item, other, 1000000000n))
      ? ` .${String(item.started_ms % 1000).padStart(3, "0")}` : "";
    const output = item.output_bytes > 0 ? `${size(item.output_bytes)} written` : null;
    row.toggleAttribute("data-output", Boolean(output));
    when.textContent = [output, item.ended_ms == null ? null : span(item.ended_ms - item.started_ms), clock(item.started_ms) + fraction].filter(Boolean).join(" · ");
    if (item.container_label) when.append(Object.assign(document.createElement("span"),
      { className: "command-container", textContent: item.container_label, title: item.container }));
    // What a command of a terminal was given there, whoever gave it. A run's children were started, not given.
    const holders = [];
    for (let up = under.parents.get(item); up && !holders.includes(up); up = under.parents.get(up)) holders.unshift(up);
    const given = item.method === "kernel-argv" ? [] : under.kids.get(item) ?? [];
    row.given = { holders, count: given.length };
    if (given.length) when.append(Object.assign(document.createElement("span"),
      { className: "command-given", textContent: commandsGiven(given), title: "Commands given to this one while it held the terminal, of those listed" }));
    // Within a group every command says who gave it; elsewhere `keyboard` on most would say nothing.
    const sent = isSent(item.sender);
    if (sent || (order === "process" && item.sender && (holders.length || given.length))) {
      const from = Object.assign(document.createElement("span"), { className: "command-sender", textContent: sent ? `from ${item.sender}` : item.sender,
        title: sent ? "Sent to the terminal, not typed at its keyboard" : "Who gave the return that submitted it" });
      from.toggleAttribute("data-sent", sent);
      when.append(from);
    }
    const moment = neighbours.some(other => within(item, other, 1000000n));
    when.title = commandTime(item) + (moment ? " · started within a millisecond of its neighbour: their order is not certain" : "");
    if (moment) row.dataset.moment = ""; else delete row.dataset.moment;
    // Among several sessions each command says which one it came from.
    const session = id !== "terminal-commands" && item.recording ? labelOf(item.recording) ?? item.recording.slice(-7).toLowerCase()
      : id === "terminal-commands" && watched.length > 1 ? watched.find(terminal => terminal.recording === item.recording)?.title : null;
    if (session) when.prepend(Object.assign(document.createElement("b"), { className: "command-session", textContent: session, title: session }));
    row.querySelector(".command-name").title = item.command ?? "";
    row.querySelector(".command-meta").textContent = exitOf(item);
    showPath(outputPanels.get(row.querySelector(".command-fold")));
    previous.delete(key);
    if (row !== position) list.insertBefore(row, position);
    position = row.nextElementSibling;
  }
  for (const row of previous.values()) {
    const fold = row.querySelector(".command-fold");
    if (keepExpanded && fold?.open) {
      row.setAttribute("data-rotated", "");
    } else {
      removeOutput(fold);
      row.remove();
    }
  }
  if (hadFocus && document.activeElement !== focused) {
    (list.contains(focused) ? focused : list.querySelector("summary"))?.focus({ preventScroll: true });
  }
  if (id === "terminal-commands") renderPulse(commands);
  if (id !== "history-commands") follow(id, commands);
}

function stopTail() {
  const ending = tail;
  tail = null;
  if (!ending) return;
  if (ending.raf) cancelAnimationFrame(ending.raf);
  ending.panel.live = false;
  ending.socket.close();
}

// Only an intentional expansion should seek. The queued toggle can run after
// a replay has already started at an explicit search hit.
const automaticFolds = new WeakSet();
function expandAutomatically(fold) {
  if (fold.open) return;
  automaticFolds.add(fold);
  fold.open = true;
}

// With Follow on, open the newest command still running in the list in view and show what it
// writes as it writes it. One at a time: the daemon lets few terminals be watched at once.
function follow(id, commands) {
  if (!following || byId(id).closest("[hidden]")) return;
  const item = commands.find(command => {
    if (command.ended || !command.id) return false;
    const live = activeRecording(command.recording);
    return live && !live.paused;
  });
  if (!item || tail?.key === invocation(item)) return;
  const fold = [...byId(id).children].find(row => row.dataset.invocation === invocation(item))?.querySelector(".command-fold");
  if (!fold) return;
  stopTail();
  expandAutomatically(fold);
  openCommand(item, fold);
  const panel = outputPanels.get(fold);
  const socket = new WebSocket(`${location.origin.replace("http", "ws")}/api/live/${activeRecording(item.recording).recording}`);
  socket.binaryType = "arraybuffer";
  const decoder = new TextDecoder();
  const mine = tail = { key: invocation(item), socket, panel, raw: "", pending: "", raf: 0 };
  panel.live = true;
  const status = panel.element.querySelector(".command-status");
  const flushTail = () => {
    mine.raf = 0;
    if (tail !== mine || !mine.pending) return;
    mine.raw = clip(mine.raw + mine.pending, 256 << 10, true);
    mine.pending = "";
    status.textContent = "Live output · from when it was followed. The whole output loads when the command ends.";
    panel.raw = mine.raw;
    showOutput(panel, plainText(mine.raw));
    const output = panel.element.querySelector(".command-output");
    output.scrollTop = output.scrollHeight;
  };
  socket.addEventListener("open", () => socket.send(key));
  socket.addEventListener("message", event => {
    if (typeof event.data === "string" || tail !== mine) return;
    // shortcut: output from before the command was noticed is not here, and only the last
    // 256 KiB is kept; the whole output loads when the command ends.
    mine.pending += decoder.decode(event.data, { stream: true });
    // Cap pending buffer even while the tab is backgrounded and rAF is suspended.
    if (mine.pending.length > (512 << 10)) {
      mine.raw = "";
      mine.pending = clip(mine.pending, 256 << 10, true);
    }
    if (!mine.raf) mine.raf = requestAnimationFrame(flushTail);
  });
  socket.addEventListener("close", event => {
    if (mine.raf) cancelAnimationFrame(mine.raf);
    if (mine.pending && tail === mine) flushTail();
    if (tail === mine) tail = null;
    panel.live = false;
    if (event.reason && !panel.item.ended) status.textContent = `Live output ended. ${event.reason}`;
  });
}

// One bar per loaded command, oldest first: height is log duration, colour is the exit state.
function renderPulse(commands) {
  const counts = { all: commands.length, fail: 0, open: 0 };
  byId("pulse").replaceChildren(...commands.toReversed().map(item => {
    const tick = button("", () => reveal(invocation(item)));
    tick.className = "";
    tick.tabIndex = -1;
    tick.dataset.state = state(item);
    if (tick.dataset.state in counts) counts[tick.dataset.state]++;
    const ms = item.ended_ms == null ? 0 : item.ended_ms - item.started_ms;
    tick.style.setProperty("--h", Math.min(1, .18 + Math.log10(1 + ms / 100) / 5));
    tick.title = `${item.command ?? ""}\n${commandTime(item)}`;
    return tick;
  }));
  for (const el of document.querySelectorAll(".filters button")) el.lastElementChild.textContent = counts[el.dataset.filter];
  if (!counts[byId("terminal-commands").dataset.filter]) setFilter("all");
}

function setFilter(name) {
  byId("terminal-commands").dataset.filter = name;
  for (const el of document.querySelectorAll(".filters button")) el.setAttribute("aria-pressed", String(el.dataset.filter === name));
}

function reveal(key) {
  const fold = [...byId("terminal-commands").children].find(row => row.dataset.invocation === key)?.querySelector("details");
  if (!fold) return;
  setFilter("all");
  fold.open = true;
  fold.firstElementChild.focus({ preventScroll: true });
  fold.scrollIntoView({ block: "center" });
}

function openSession(recording, show = true, at = null, add = false) {
  if (show) go("session-list");
  // A session already in view is shown at that moment, and the others stay.
  if (!add && at !== null && watched.some(terminal => terminal.recording === recording)) {
    stopStream();
    return showInReplay(recording, at, true);
  }
  const live = activeRecording(recording);
  // A run goes by the program that launched its commands, where the list has said which.
  const launcher = recordingByKey.get(recording)?.launcher;
  return openTerminal(live?.recording ?? recording, live ? `pts${live.tty}` : launcher ?? `Recorded …${recording.slice(-6)}`, Boolean(live), show, at, add);
}


// A session as one of the cabinet's sets holds it: `page` is its loaded commands, once asked for.
const terminalFor = (id, title, live, at = null) => ({ id, recording: id, title, at, page: null, live });

// The pane has something in view: the session's page takes the place of the latest commands.
function showDetail() {
  byId("terminal-detail").hidden = false;
  byId("session-placeholder").hidden = true;
  if (watched.length === 1) {
    label("terminal-history-status", "Loading indexed commands…");
    setFilter("all");
  }
  heading();
}

// Pick a session to look at on its own; with `add`, follow it or stop following it instead.
async function openTerminal(id, title, live, focus = true, at = null, add = false) {
  if (add) return followSession(id, title, live);
  // The cabinet covers a narrow window, so it steps aside there.
  if (overlayDrawer.matches) setDrawer(false, false);
  // What is picked is looked at alone: those followed are left as they are, out of view.
  switchView("peek", false);
  closeSessions();
  const terminal = terminalFor(id, title, live, at);
  watched.push(terminal);
  showDetail();
  // Stepped to from the keyboard, a session is opened without the keyboard leaving the cabinet.
  if (focus && !stepping) {
    const title = byId("terminal-detail-title");
    title.focus({ preventScroll: true });
    title.scrollIntoView({ block: window.matchMedia("(max-width: 56rem)").matches ? "start" : "nearest" });
  }
  updateFollowing();
  return settleTerminal(terminal);
}

// Follow a session, or stop following it. It changes what is in view only while those followed are.
function followSession(id, title, live) {
  const known = sets.follow.find(terminal => terminal.id === id || terminal.recording === id);
  if (viewing === "follow") {
    if (known) return closeSession(known);
    const terminal = terminalFor(id, title, live);
    watched.push(terminal);
    showDetail();
    updateFollowing();
    return settleTerminal(terminal);
  }
  sets.follow = known ? sets.follow.filter(terminal => terminal !== known) : [...sets.follow, terminalFor(id, title, live)];
  remember();
  markSession();
}

// Find which recording a session in view is kept under, and load its commands.
async function settleTerminal(terminal) {
  if (terminal.live) {
    try {
      const data = await api(`/api/terminals/${encodeURIComponent(terminal.id)}`);
      if (!watched.includes(terminal)) return;
      terminal.recording = data.recording;
    } catch (error) {
      if (!watched.includes(terminal)) return;
      if (error.status === 401) return lock("The session expired. Sign in again.");
      terminal.recording = liveTerminals.get(terminal.id)?.managed ?? terminal.id;
    }
  }
  // A live terminal and its recording are one session.
  if (watched.some(other => other !== terminal && other.recording === terminal.recording)) return dropTwin(terminal);
  return loadTerminalPage(terminal);
}

// Put the other set in view: the session picked in the cabinet, or those followed. Each set keeps
// the commands it has loaded, so going between them shows at once and asks the daemon for nothing
// new but what has happened since. With nothing in the set, the latest commands show.
function switchView(mode, show = true) {
  if (mode === viewing) return;
  stopStream();
  replay = null;
  for (const recording of [...replays.keys()]) stopReplay(recording);
  focusReplay();
  viewing = mode;
  watched = sets[mode];
  tapeSnapshot = "";
  openedFor = "";
  if (!show) return;
  byId("terminal-detail").hidden = !watched.length;
  commandEntries("terminal-commands", tapeRows(), false);
  if (!watched.length) {
    showWhole();
    remember();
    return markSession();
  }
  setFilter("all");
  heading();
  renderTape();
  updateFollowing();
  resumeSet();
}

// What a set coming back into view needs: commands for a session followed while out of view, a
// replay for each as when it was first opened, and whatever has happened since.
async function resumeSet() {
  const set = watched;
  for (const terminal of [...set]) {
    if (watched !== set || !set.includes(terminal)) return;
    // What changed while the set was out of view is asked again once.
    terminal.settled = false;
    if (terminal.page) await startReplay(terminal);
    else await settleTerminal(terminal);
  }
  if (watched === set) refreshTerminal();
}

// Name what is in view, and remember it for a reload.
function heading() {
  // Whether there is anything to replay follows what is open.
  setReplay();
  // A session goes by its label where it has one, with its key always beside it.
  // A session goes by the name it was given, else by the end of its id: the part that tells ids apart.
  const name = terminal => labelOf(terminal.recording) ?? labelOf(terminal.id) ?? `…${keyOf(terminal.recording ?? terminal.id).slice(-12)}`;
  label("terminal-detail-title", watched.length === 1 ? name(watched[0]) : count(watched.length, "session"));
  // Several are named where they are listed, in the cabinet and on the replay's tabs, not again here.
  // One is renamed by a click on its name; its whole id is under About, and copied by the button here.
  const [only] = watched.length === 1 ? watched : [];
  const named = only && (labelOf(only.recording) ?? labelOf(only.id));
  const title = byId("terminal-detail-title");
  title.toggleAttribute("data-rename", Boolean(only));
  title.toggleAttribute("data-unnamed", Boolean(only) && !named);
  title.title = only ? "Click to rename" : "";
  byId("session-unnamed").hidden = !only || Boolean(named);
  byId("copy-session-id").hidden = !only;
  for (const terminal of watched) {
    const tab = replays.get(terminal.recording)?.tab;
    if (tab) tab.textContent = name(terminal);
  }
  showControl();
  showDelete();
  // Any signed-in viewer may name a session. Its label is plain text until the pencil is pressed,
  // and a field opened for one session does not stay open on the next.
  const form = byId("label-form");
  if (form.dataset.recording !== (watched[0]?.recording ?? "")) {
    form.dataset.recording = watched[0]?.recording ?? "";
    byId("session-meta").open = byId("about").open = false;
    byId("tag-input").value = "";
    editLabel(false);
    label("label-status", "");
  }
  remember();
  markSession();
}

// Forget a second entry for a session already in view, leaving that session's replay alone.
function dropTwin(terminal) {
  watched = watched.filter(other => other !== terminal);
  sets[viewing] = watched;
  heading();
}

function closeSession(terminal) {
  watched = watched.filter(other => other !== terminal);
  sets[viewing] = watched;
  if (!watched.length) return closeSessions();
  stopStream();
  stopReplay(terminal.recording);
  heading();
  // Its expanded commands leave with it.
  tapeSnapshot = "";
  commandEntries("terminal-commands", tapeRows(), false);
  renderTape();
  updateFollowing();
}

function closeSessions() {
  stopStream();
  // Nothing is in front while they all go, so none is fetched to take another's place.
  replay = null;
  for (const recording of [...replays.keys()]) stopReplay(recording);
  focusReplay();
  watched = [];
  showWhole();
  tapeSnapshot = "";
  openedFor = "";
  commandEntries("terminal-commands", []);
  remember();
  byId("terminal-detail").hidden = true;
  markSession();
}

function loadTerminalPage(terminal) {
  heading();
  const page = terminal.page = commandPage("older-terminal", { recording: terminal.recording }, true, renderTape);
  byId("older-terminal").onclick = () => { for (const { page } of watched) page?.older(); };
  return page.load().then(() => {
    if (terminal.page !== page || !watched.includes(terminal)) return;
    const { at = null } = terminal;
    terminal.at = null;
    return startReplay(terminal, at);
  });
}

// A session opened at a moment plays from it. Otherwise the first replay waits at the start,
// and a session beside it is fetched when its tab is first wanted.
function startReplay(terminal, at = null) {
  if (terminal.recording.startsWith("runs/")) return;
  if (at === null && !replayDock.open && !replayDock.pinned) {
    replayShell(terminal.recording);
    if (!replay) focusReplay(terminal.recording);
    return;
  }
  if (at === null && replay && !replay.shell) return void replayShell(terminal.recording);
  return showInReplay(terminal.recording, at, at !== null);
}

// The watched sessions' commands as one stream, newest first.
// What the followed sessions' loaded commands can be filtered by. The filters apply to what is
// loaded; they are never sent to the server.
const ruleFields = {
  command: item => item.command ?? "",
  directory: item => item.directory ?? "",
  exit: item => ({ open: "open", unknown: "unknown" }[state(item)] ?? String(item.exit)),
  session: item => [labelOf(item.recording), watched.find(terminal => terminal.recording === item.recording)?.title, item.recording].filter(Boolean).join("\n"),
};
ruleFields.any = item => ["command", "directory", "exit", "session"].map(field => ruleFields[field](item)).join("\n");
let tapeFilters = null;
const tapeFields = {
  command: { type: "text", loose: true, get: ruleFields.command },
  directory: { type: "text", loose: true, get: ruleFields.directory },
  exit: { type: "text", get: ruleFields.exit },
  session: { type: "text", loose: true, get: ruleFields.session },
  any: { type: "text", loose: true, get: ruleFields.any },
  output: { type: "bytes", get: item => item.output_bytes },
  started: { type: "time", get: item => item.started_ms },
  took: { type: "span", get: item => item.ended_ms == null ? null : item.ended_ms - item.started_ms },
};
const passes = item => tapeFilters?.pass(item) ?? true;

// The loaded commands of the followed sessions, newest first; `all` leaves the viewer's rules aside.
function tapeRows(all = false) {
  // Rows older than a session's loaded edge wait until that session has loaded as far back.
  const edge = watched.filter(({ page }) => page?.more() && page.rows().length)
    .reduce((newest, { page }) => {
      const ns = BigInt(page.rows().at(-1).started_ns);
      return ns > newest ? ns : newest;
    }, 0n);
  return watched.flatMap(({ page }) => page?.rows() ?? []).filter(item => BigInt(item.started_ns) >= edge && (all || passes(item)))
    .sort((a, b) => {
      const gap = BigInt(b.started_ns) - BigInt(a.started_ns);
      return gap > 0n ? 1 : gap < 0n ? -1 : 0;
    });
}

// The sessions whose initial command has been opened for the viewer: done once each time they
// come into view, so a command the viewer then closes stays closed.
let openedFor = "";
// Everything one terminal showed, including text outside the indexed commands.
let whole = { recording: null, view: "text" };
function showWhole() {
  const fold = byId("whole-output");
  const recording = watched.length === 1 && !watched[0].recording?.startsWith("runs/") ? watched[0].recording : null;
  fold.hidden = !recording;
  const page = watched[0]?.page;
  const ready = Boolean(page?.loaded || page?.note);
  if (recording === whole.recording && (!ready || whole.ready)) return;
  whole.abort?.abort();
  clearInspection(whole);
  whole = { recording, raw: "", text: "", view: whole.view, ready };
  if (ready) renderMeta();
  fold.parentElement.scrollTop = 0;
  byId("whole-text").textContent = "";
  byId("whole-text").parentElement.hidden = true;
  label("whole-size", "");
  label("whole-status", "");
  // The command page also works when the session was opened from search, without a listing.
  const was = fold.open;
  fold.open = Boolean(recording && ready && !page.rows().length);
  if (fold.open && was) loadWhole();
}
function drawWhole() {
  for (const toggle of document.querySelectorAll("[data-whole]")) toggle.setAttribute("aria-pressed", String(toggle.dataset.whole === whole.view));
  const output = byId("whole-text");
  if (inspectInline(whole, output)) {
    output.hidden = byId("whole-copy").hidden = true;
    return;
  }
  if (whole.view === "styled") output.replaceChildren(styledText(whole.raw));
  else output.textContent = whole.view === "raw" ? pictured(whole.raw) : whole.text;
  output.hidden = byId("whole-copy").hidden = whole.view !== "raw" && !Transcript.visible(whole.text);
}
async function loadWhole(fresh = false) {
  const { recording } = whole;
  if (!recording) return;
  whole.abort?.abort();
  whole.live = Boolean(castLive(recording));
  whole.abort = new AbortController();
  const { signal } = whole.abort;
  label("whole-status", "Loading…");
  try {
    const { events, cut, notice } = await castEvents(replayPath(recording), undefined, fresh ? null : recording, signal);
    if (signal.aborted) return;
    whole.raw = clip(events.map(event => event[2]).join(""), outputLimit);
    whole.text = plainText(whole.raw);
    byId("whole-text").parentElement.hidden = !whole.raw;
    const bytes = new TextEncoder().encode(whole.raw).length;
    label("whole-size", `· ${size(bytes)}${cut ? "+" : ""} decoded output`);
    label("whole-status", [
      !whole.raw && !cut ? Transcript.noOutput(whole.live)
        : !Transcript.visible(whole.text) ? Transcript.blankReason(whole.raw) + " Choose Raw or Hex to examine the stream." : "",
      notice,
      cut ? "Partial preview · showing the beginning. Use replay or export for the rest." : "",
      /\x1b\[\?(?:1049|1047|47)h/.test(whole.raw) ? "Full-screen program. Use Replay to see its screens." : "",
    ].filter(Boolean).join(" "));
    drawWhole();
  } catch (error) {
    if (signal.aborted) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    if (error.status === 404 || error.status === 410) {
      invalidateReplay(recording, error.message);
      clearInspection(whole);
      whole.raw = whole.text = "";
      byId("whole-text").replaceChildren();
      byId("whole-text").parentElement.hidden = true;
      label("whole-size", "· unavailable");
    }
    label("whole-status", error.status === 429 ? "The server is busy with other replays. Close and open this to try again." : error.message);
  }
}
byId("whole-output").addEventListener("toggle", event => {
  if (event.target.open) {
    whole.initial = null;
    loadWhole();
  } else {
    whole.abort?.abort();
    if (whole.inspection) {
      whole.view = "text";
      drawWhole();
    }
  }
});
for (const toggle of document.querySelectorAll("[data-whole]")) toggle.addEventListener("click", () => {
  whole.view = toggle.dataset.whole;
  drawWhole();
});
byId("whole-copy").addEventListener("click", event => copy(event.currentTarget, byId("whole-text").textContent));

function renderTape() {
  showWhole();
  const rows = tapeRows();
  const loaded = tapeFilters?.active() ? tapeRows(true).length : rows.length;
  const more = watched.some(({ page }) => page?.more());

  // Keep the filter editor reachable even when its rules exclude every command.
  byId("command-tools").hidden = loaded < 2 && !more && !filterSets.tape?.length
    && !watched.some(({ recording }) => castLive(recording));
  byId("older-terminal").hidden = !more;
  const snapshot = JSON.stringify([rows, watched.map(terminal => terminal.title)]);
  if (snapshot !== tapeSnapshot) commandEntries("terminal-commands", rows, true);
  tapeSnapshot = snapshot;
  // A launcher or a final cleanup command often prints nothing. Prefer a command with
  // known output in the order on screen, keeping the first row for older indexes.
  const inView = watched.map(terminal => terminal.recording).join("\n");
  if (rows.length && openedFor !== inView && watched.every(terminal => terminal.page?.loaded)) {
    openedFor = inView;
    const list = byId("terminal-commands");
    const fold = list.querySelector("[data-output] .command-fold") ?? list.querySelector(".command-fold");
    if (fold) {
      if (whole.recording === inView && !tapeFilters.active()) whole.initial = fold;
      expandAutomatically(fold);
      const pane = list.parentElement;
      const top = fold.getBoundingClientRect().top - pane.getBoundingClientRect().top + pane.scrollTop;
      pane.scrollTop = top > pane.clientHeight / 2 ? top : 0;
    }
  }
  tapeFilters?.note(tapeFilters.active() ? `${rows.length} of ${count(loaded, "loaded command")}` : "");
  label("terminal-history-status", watched.map(({ page }) => page?.note).find(Boolean)
    ?? (rows.length || watched.some(({ page }) => !page?.loaded) ? ""
      : loaded ? "No loaded command passes the filters. Load older commands, or change the filters."
        : watched.every(terminal => terminal.recording?.startsWith("runs/")) ? "No indexed commands found."
        : "No commands were recognised in this terminal."));
}

function updateFollowing() {
  if (!watched.length) return;
  markSession();
  const live = watched.map(terminal => activeRecording(terminal.id) ?? activeRecording(terminal.recording)).filter(Boolean);
  const paused = live.filter(item => item.paused).length;
  const active = live.length - paused;
  const note = byId("terminal-follow");
  byId("terminal-detail").querySelector(".follow").hidden = !active;
  note.toggleAttribute("data-live", active > 0);
  note.toggleAttribute("data-paused", paused > 0 && !active);
  if (paused && watched.length === 1) return showPause(note, live[0], true);
  const going = watched.filter(terminal => openRuns.has(terminal.recording)).length;
  label("terminal-follow", paused ? `${active + going} of ${watched.length} active · ${paused} paused. Open a paused session for details.`
    : going ? `Still running${watched.length > 1 ? `: ${going} of ${watched.length}` : ""}. Commands appear as the index updates.`
    : !live.length ? ""
    : watched.length === 1 ? "New commands appear as they are indexed."
    : `Following ${count(live.length, "live session")} of ${watched.length}. Commands appear as the index updates.`);
}

// One session at a time: the server answers only a few history requests at once.
async function refreshTerminal() {
  for (const terminal of [...watched]) {
    // One without a page is still being settled, which loads its commands once it knows its recording.
    if (!watched.includes(terminal) || !terminal.page) continue;
    const managed = liveTerminals.get(terminal.id)?.managed;
    if (!managed || terminal.recording === managed) {
      // A session seen stopped for a minute or more, whose commands then came back unchanged and
      // all ended, has them all: asking again on every report finds nothing new. The index takes a while to learn
      // a command's end, so the minute runs from when this page saw it stop.
      const going = activeRecording(terminal.recording) || activeRecording(terminal.id) || openRuns.has(terminal.recording);
      terminal.stoppedAt = going ? null : terminal.stoppedAt ?? Date.now();
      const stopped = !going && Date.now() - terminal.stoppedAt > 60000;
      if (terminal.settled && stopped) continue;
      const before = JSON.stringify(terminal.page.rows());
      // Only an answer that arrived counts: a failed or skipped ask settles nothing.
      const answered = await terminal.page.refresh();
      terminal.settled = stopped && answered === true && JSON.stringify(terminal.page.rows()) === before
        && terminal.page.rows().every(row => row.ended_ms != null);
    } else if (watched.some(other => other.recording === managed)) {
      dropTwin(terminal);
    } else {
      stopReplay(terminal.recording);
      terminal.recording = managed;
      await loadTerminalPage(terminal);
    }
  }
}

// One paged listing. `render` shows its rows; a watched session's page feeds the shared stream instead.
function commandPage(older, filter, follow, render, signal) {
  let next = null;
  let loadedOlder = false;
  let loading = false;
  let previous = null;
  let rows = [];
  const button = byId(older);
  const current = () => page === historyPage || watched.some(terminal => terminal.page === page);
  const load = async (append = false) => {
    if (loading || (append && !next)) return;
    loading = true;
    button.disabled = true;
    try {
      const params = new URLSearchParams(filter);
      if (append) params.set("before", next);
      const data = await api(`/api/history?${params}`, { signal });
      if (!current()) return;
      let reset = false;
      if (append) {
        const known = new Set(rows.map(invocation));
        rows = [...rows, ...data.commands.filter(item => !known.has(invocation(item)))];
      } else if (follow && loadedOlder) {
        const known = new Set(rows.map(invocation));
        reset = Boolean(data.next && !data.commands.some(item => known.has(invocation(item))));
        if (reset || !data.next) {
          loadedOlder = false;
          rows = data.commands;
        } else {
          const separator = data.next.indexOf("-");
          const oldest = BigInt(data.next.slice(0, separator));
          const id = data.next.slice(separator + 1);
          rows = [...data.commands, ...rows.filter(item => {
            const time = BigInt(item.started_ns);
            return time < oldest || (time === oldest && item.id < id);
          })];
        }
      } else {
        rows = data.commands;
      }
      const snapshot = JSON.stringify(rows);
      const changed = snapshot !== previous;
      previous = snapshot;
      if (append || !loadedOlder) next = data.next;
      loadedOlder ||= append;
      button.hidden = !next;
      page.loaded = true;
      page.note = reset ? "New activity moved the first page. Load older commands to review earlier entries." : "";
      render(rows, changed);
      return true;
    } catch (error) {
      if (!current()) return;
      page.note = error.message;
      if (error.status === 401) return lock("The session expired. Sign in again.");
      render(rows, false);
    } finally {
      loading = false;
      if (current()) button.disabled = false;
    }
  };
  const page = {
    load, rows: () => rows, more: () => Boolean(next), older: () => load(true),
    refresh: () => loadedOlder && !follow ? undefined : load(),
  };
  button.onclick = () => load(true);
  return page;
}

// What the search page can filter what it found by. A found thing is a command or an output
// match, and a field one of them lacks matches no "show".
let searchFilters = null;
const searchFields = {
  command: { type: "text", loose: true, get: item => item.command ?? "" },
  directory: { type: "text", loose: true, get: item => item.directory ?? "" },
  exit: { type: "number", get: item => item.exit },
  took: { type: "span", get: item => item.ended_ms == null || item.started_ms == null ? null : item.ended_ms - item.started_ms },
  started: { type: "time", get: item => item.started_ms ?? item.time_ms },
  origin: { type: "text", get: item => foundOrigin(item.recording) },
  session: { type: "text", loose: true, get: item => [labelOf(item.recording), item.recording].filter(Boolean).join("\n") },
  tag: { type: "text", many: true, get: item => tagsOf(item.recording).filter(tag => tag !== HIDE && tag !== HIGHLIGHT) },
  mark: { type: "text", get: item => hasTag(item.recording, HIGHLIGHT) ? "starred" : hasTag(item.recording, HIDE) ? "hidden" : "none" },
  env: { type: "text", get: () => null, missing: "environment variables are not indexed yet" },
};
// Where something found came from. What was found names its recording but not what launched it:
// Missing launcher metadata cannot satisfy either specific origin.
function foundOrigin(recording) {
  const listed = recordingByKey.get(recording);
  return originOf(listed ?? { recording });
}

// The conditions the server can answer itself: `asked` as its search takes them, and `sent` the
// conditions they stand for. They reach further back than what the page has loaded. A command
// that comes back is still checked here against everything in effect; an output match is checked
// against all but `sent`, which the server has answered of the command the match belongs to.
function searchNarrow() {
  const asked = {};
  const sent = new Set();
  // A `ttx shell` and the daemon's own copy of it are both "shells" there, so asking for shells
  // can only bring back more than wanted; "terminals" has no kind that is sure to hold them all.
  const kinds = { "ttx shell": "shells", "no terminal": "pipes", "ttx exec": "pipes" };
  const sane = n => Number.isFinite(n) && n >= 0 && n < 1e15;
  // With alternatives, what one condition leaves out another may let in: the page checks them all.
  const conditions = searchFilters?.alternatives() > 1 ? [] : searchFilters?.conditions() ?? [];
  for (const cond of conditions) {
    const text = cond.value.trim();
    const took = cond.field === "took" && cond.op === "over" ? Math.floor(Filters.span(text)) : NaN;
    if (cond.hide) continue;
    // A kind only narrows what the server reads: which origin a run has is still told here.
    if (cond.field === "origin" && cond.op === "is" && kinds[Filters.norm(text)]) asked.kind = kinds[Filters.norm(text)];
    if (cond.field === "exit" && cond.op === "is" && /^-?\d{1,9}$/.test(text)) asked.exit = text;
    // The server compares a directory exactly, case and all.
    else if (cond.field === "directory" && cond.op === "is") asked.directory = text;
    else if (sane(took)) asked.min_ms = Math.max(asked.min_ms ?? 0, took);
    else continue;
    sent.add(cond);
  }
  const started = conditions.findLast(cond => cond.field === "started" && !cond.hide);
  const [since, before] = started ? Filters.range(started.op, started.value, Date.now()) : [];
  if (sane(since)) asked.since_ms = Math.floor(since);
  // The range runs to its last millisecond; the server's end is the first one after.
  if (sane(before)) asked.before_ms = Math.floor(before) + 1;
  if (started && (sane(since) || sane(before))) sent.add(started);
  return { asked, sent };
}

// A matched line with its matches marked. The index brackets each match; brackets that hold no
// query term were in the output itself.
function matchLine(text, terms) {
  const line = Object.assign(document.createElement("pre"), { className: "match-line" });
  line.append(...text.split(/(\[[^\[\]]+\])/).map(part => {
    const word = part.slice(1, -1).toLowerCase();
    return part.startsWith("[") && part.endsWith("]") && terms.some(term => word.includes(term) || term.includes(word))
      ? Object.assign(document.createElement("mark"), { textContent: part.slice(1, -1) }) : part;
  }));
  return line;
}

// Use the recording and command ID supplied by the index. Two runs of the same command
// can overlap, and a timestamp alone cannot tell which run produced a line.
function renderFound() {
  const { query, hits, details, sent } = found;
  const commands = new Map(historyPage.rows().map(row => [invocation(row), row]));
  const lines = new Map();
  const loose = [];
  const untold = cond => cond.field === "exit" || cond.field === "took";
  for (const hit of hits) {
    const id = invocation({ recording: hit.recording, id: hit.command_id });
    const row = hit.command_id && (commands.get(id) ?? details.get(id));
    if (!row) {
      // Loose output has no exit code or duration. The server already checked sent filters.
      if (searchFilters.pass(hit, cond => !sent.has(cond) && !untold(cond))) loose.push(hit);
      continue;
    }
    // A later refresh can move this command off the first page while the hit is still shown.
    details.set(id, row);
    commands.set(id, row);
    if (!lines.has(id)) lines.set(id, []);
    lines.get(id).push(hit.match);
  }
  const all = [...commands.values()].filter(row => !query || lines.has(invocation(row)) || Filters.hasWords(row.command ?? "", query));
  const shown = all.filter(item => searchFilters.pass(item)).sort(found.oldest ? sorts.oldest : sorts.newest);
  searchFilters.note(searchFilters.active() ? `${shown.length} of ${count(all.length, "loaded command")}` : "");
  commandEntries("history-commands", shown, true);
  let matches = loose.length;
  for (const row of byId("history-commands").children) {
    for (const old of row.querySelectorAll(":scope > .match-line")) old.remove();
    const snippets = lines.get(row.dataset.invocation) ?? [];
    matches += snippets.length;
    row.append(...snippets.map(text => matchLine(text, found.terms)));
  }
  renderLoose(loose);
  const more = historyPage.more() || found.next;
  const complete = historyPage.loaded && !historyPage.note && !found.loading && !found.error && !more;
  const empty = !shown.length && !matches && complete;
  label("history-status", historyPage.note || (empty ? "No matches. Try another word or adjust the filters."
    : !historyPage.loaded ? "Searching commands…" : count(shown.length, "command") + (historyPage.more() ? " shown · more available" : "")));
  const notice = [
    matches || (!empty && !found.loading && !found.error) ? count(matches, "output match", "es") : "",
    found.error || (found.loading ? "Searching output…" : found.next ? "More output available" : ""),
    found.lookupError ? "Some command details were unavailable. Their output is listed separately." : "",
    Object.keys(found.filter).some(key => key !== "kind" && key !== "query" && key !== "oldest_first") ? "Command filters exclude output without an identified command." : "",
    loose.length && searchFilters.conditions().some(cond => !sent.has(cond) && untold(cond)) ? "Exit and duration filters cannot be checked on unassigned output." : "",
  ];
  label("search-status", query ? notice.filter(Boolean).join(" · ") : "");
  return shown.length;
}

// How many commands a search aims to show before it stops loading on its own, and how many pages
// it will read to get there: whole words and filters can leave a page of what the daemon found thin.
const SEARCH_SHOWN = 50;
const SEARCH_PAGES = 8;

// The matches a search could not place under a command, session by session.
function renderLoose(loose) {
  byId("search-output").hidden = !loose.length;
  label("loose-count", loose.length ? `· ${loose.length}` : "");
  byId("output-matches").replaceChildren(...[...Map.groupBy(loose, item => item.recording)].flatMap(([recording, hits]) => {
    const head = Object.assign(document.createElement("li"), { className: "match-session" });
    head.append(labelOf(recording) ?? recording.slice(-7).toLowerCase(),
      Object.assign(document.createElement("span"), { className: "meta", textContent: ` · ${[foundOrigin(recording)].flat().at(-1)} · ${count(hits.length, "match", "es")}` }));
    return [head, ...hits.map(item => {
      const row = document.createElement("li");
      const meta = Object.assign(document.createElement("span"), { className: "meta" });
      meta.textContent = [clock(item.time_ms), item.kind === "piped-legacy" ? "Legacy text · writer unverified" : item.kind, item.command, item.directory].filter(Boolean).join(" · ");
      const tools = Object.assign(document.createElement("div"), { className: "toolbar" });
      tools.append(button("Open session", () => openSession(item.recording)));
      // What a command without a terminal wrote is in its own fold, not in a replay.
      if (item.kind !== "piped" && item.kind !== "piped-legacy") tools.append(button("Replay from here", () => openSession(item.recording, true, item.time_ms)));
      row.append(matchLine(item.match, found.terms), meta, tools);
      return row;
    })];
  }));
}

function clearResults() {
  found?.abort.abort();
  historyPage = null;
  found = null;
  commandEntries("history-commands", []);
  renderLoose([]);
  byId("search-output").open = true;
  byId("older-history").hidden = byId("older-output").hidden = true;
  byId("search-results").hidden = true;
  label("history-status", "");
  label("search-status", "");
  searchFilters.note("");
}

// The two searches share a snapshot of the filters and a cancellation signal. Each can
// deliver results while the other is still waiting, within the dashboard's two turns.
function searchHistory(query) {
  clearResults();
  byId("clear-search").hidden = !query;
  if (!query && (!searchFilters?.active() || document.body.dataset.view !== "history")) return;
  byId("search-results").hidden = false;

  const { asked, sent } = searchNarrow();
  const abort = new AbortController();
  const oldest = byId("search-order").value === "oldest";
  const filter = { ...(query && { query }), ...asked, ...(oldest && { oldest_first: true }) };
  byId("older-history").textContent = oldest ? "Load newer commands" : "Load older commands";
  found = { query, oldest, filter, sent, abort, hits: [], details: new Map(), terms: query.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean) };
  let pages = 0;
  const page = commandPage("older-history", filter, false, () => {
    const shown = renderFound();
    if (shown < SEARCH_SHOWN && page.more() && !page.note && ++pages < SEARCH_PAGES) {
      setTimeout(() => { if (page === historyPage) page.older(); });
    }
  }, abort.signal);
  historyPage = page;
  label("history-status", "Searching commands…");
  label("search-status", "");
  page.load();
  if (query) loadOutput();
}

function commandPath(id, recording) {
  return "/api/commands/" + encodeURIComponent(id) + "/" + recording.split("/").map(encodeURIComponent).join("/");
}

// One lookup at a time, independent of paging. Newly arrived hits join the same queue.
async function resolveHits(search) {
  if (search.resolving) return;
  search.resolving = true;
  search.resolved ??= 0;
  const { hits, details, abort: { signal } } = search;
  let changed = 0;
  try {
    while (search.resolved < hits.length && !signal.aborted) {
      const { command_id: id, recording } = hits[search.resolved++];
      if (!id) continue;
      const key = invocation({ id, recording });
      if (details.has(key)) continue;
      try {
        const row = await api(commandPath(id, recording), { signal });
        if (signal.aborted) return;
        if (invocation(row) === key) details.set(key, row);
        if (++changed % 8 === 0) renderFound();
      } catch (error) {
        if (signal.aborted) return;
        if (error.status === 401) return lock("The session expired. Sign in again.");
        if (!details.has(key)) details.set(key, null);
        if (error.status === 404) continue;
        search.lookupError = true;
      }
    }
  } finally {
    search.resolving = false;
    if (!signal.aborted && (changed % 8 || search.lookupError)) renderFound();
  }
}

async function loadOutput() {
  if (!found || found.loading) return;
  const search = found;
  const { filter, abort: { signal }, hits } = search;
  const button = byId("older-output");
  button.disabled = search.loading = true;
  search.error = "";
  label("search-status", "Searching output…");
  try {
    const deadline = performance.now() + 1500;
    const params = new URLSearchParams(filter);
    for (let page = 0; page < SEARCH_PAGES; page++) {
      const cursor = search.next;
      if (cursor) params.set("cursor", cursor);
      const data = await api("/api/search?" + params, { signal });
      if (signal.aborted) return;
      if (cursor && data.next === cursor) throw new Error("Output search could not advance.");
      search.next = data.next;
      hits.push(...data.hits);
      renderFound();
      void resolveHits(search);
      if (!data.unfinished || !data.next || performance.now() >= deadline) break;
    }
  } catch (error) {
    if (signal.aborted) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    search.error = error.message;
  } finally {
    if (!signal.aborted) {
      button.disabled = search.loading = false;
      button.hidden = !search.next && !search.error;
      button.textContent = search.error ? "Retry output search" : search.oldest ? "Load newer output" : "Load older output";
      renderFound();
    }
  }
}

function removeOutput(fold) {
  const panel = outputPanels.get(fold);
  panel?.read?.abort();
  panel?.download?.abort();
  panel?.detail?.abort();
  panel?.inputs?.read?.abort();
  clearInspection(panel);
  outputPanels.delete(fold);
}

function openCommand(item, fold) {
  let panel = outputPanels.get(fold);
  if (!panel) {
    const element = byId("output-template").content.firstElementChild.cloneNode(true);
    panel = { fold, element, item, loaded: false, loading: false };
    outputPanels.set(fold, panel);
    showFacts(panel);
    const inputs = element.querySelector(".command-inputs");
    // A run's command had no terminal to be given input at: `findScripts` shows this where it has any.
    inputs.hidden = item.method === "kernel-argv";
    inputs.ontoggle = () => { if (inputs.open) loadInputs(panel); };
    // A conversation is read by its inputs first. Anything else is one result, and its output comes
    // first; so does that of a relay whose far side marked its commands, which are rows of their own.
    if (!inputs.hidden && isConversation(item.command) && !fold.parentElement.given?.count) {
      element.querySelector(".command-status").before(inputs);
      inputs.open = true;
    }
    for (const view of ["text", "styled", "raw", "hex", "unicode"]) element.querySelector(`.${view}-view`).onclick = () => {
      panel.view = view;
      showOutput(panel);
    };
    element.querySelector(".prompt-toggle").onclick = () => setPrompts(!showPrompt);
    element.querySelector(".play-command").onclick = () => {
      const { recording, started_ms } = panel.item;
      if (!watched.some(terminal => terminal.recording === recording)) return openSession(recording, true, started_ms);
      go("session-list");
      stopStream();
      showInReplay(recording, started_ms, true, fold.parentElement.dataset.invocation);
    };
    element.querySelector("[data-copy=command]").hidden = item.command == null;
    const open = element.querySelector(".open-session");
    open.hidden = Boolean(fold.closest("#terminal-commands"));
    open.onclick = () => openSession(panel.item.recording);
    for (const el of element.querySelectorAll("[data-copy]")) el.onclick = () => copy(el, {
      command: panel.item.command ?? "", output: element.querySelector(".command-output").textContent,
      export: `ttx store export --store ${panel.item.recording} --command ${panel.item.id} > command.cast`,
    }[el.dataset.copy]);
    fold.append(element);
  }
  if (!panel.loaded || !panel.item.ended || panel.full === undefined) return refreshCommand(panel);
}

// A terminal can have output before its first prompt or outside any command.
function revealTranscript(panel) {
  if (panel.fold !== whole.initial) return;
  whole.initial = null;
  if (!panel.fold.open || (panel.shown && Transcript.visible(panel.shown)) || tapeFilters.active()) return;
  const transcript = byId("whole-output");
  transcript.open = true;
  transcript.parentElement.scrollTop = 0;
}

async function refreshCommand(panel) {
  if (panel.loading || outputPanels.get(panel.fold) !== panel) return;
  panel.loading = true;
  const { element, item } = panel;
  const status = element.querySelector(".command-status");
  try {
    panel.detail = new AbortController();
    const detail = await api(commandPath(item.id, item.recording), { signal: panel.detail.signal });
    if (outputPanels.get(panel.fold) !== panel) return;
    panel.item = detail;
    panel.loaded = true;
    // A command with no terminal: what it wrote to its output and error, where that is kept,
    // once it has ended. There is nothing to play.
    if (detail.method === "kernel-argv") {
      element.querySelector(".play-command").hidden = true;
      panel.source = "What it wrote to its output and error, as the kernel saw it";
      if (!detail.ended) {
        status.textContent = "Ran without a terminal: what it writes is shown once it ends.";
        element.querySelector(".command-output").hidden = true;
      } else if (panel.full === undefined) {
        // One after the other: the server streams two at a time, for every reader.
        loadPiped(panel, panel.tail).then(() => findScripts(panel));
      }
      return showFacts(panel);
    }
    // The command is over: what was followed live gives way to the whole output.
    if (detail.ended && tail?.panel === panel) stopTail();
    element.querySelector("[data-copy=export]").hidden = !detail.ended;
    // The index keeps only a short screen preview. It stands in until the recorded output arrives.
    if (panel.full === undefined && !panel.live) {
      // A live tail is not part of the indexed preview or an exact export.
      panel.raw = "";
      panel.prompt = null;
      panel.screen = panel.exact = false;
      status.textContent = detail.output ? "" : "No output preview is indexed for this invocation.";
      panel.source = "The index's screen preview";
      showOutput(panel, detail.output);
      if (detail.ended) loadFullOutput(panel);
    }
    if (!detail.ended) revealTranscript(panel);
    loadInputs(panel);
  } catch (error) {
    if (outputPanels.get(panel.fold) !== panel) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    if (error.status === 404) {
      panel.raw = "";
      panel.full = undefined;
      showOutput(panel, null);
      revealTranscript(panel);
      element.querySelector("[data-copy=export]").hidden = true;
    }
    status.textContent = error.message;
  } finally {
    panel.loading = false;
    showFacts(panel);
  }
}

// The scripts a run's command gave to ssh, read once when it is opened: with none, as almost always,
// there is nothing to say. A server too busy to answer is asked again a few times.
async function findScripts(panel) {
  const fold = panel.element.querySelector(".command-inputs");
  if (panel.inputs || outputPanels.get(panel.fold) !== panel) return;
  const inputs = panel.inputs = { read: new AbortController(), whole: false, ended: false, next: 0 };
  const { id, recording } = panel.item;
  const { signal } = inputs.read;
  try {
    let answer;
    for (let attempt = 0; !answer; attempt++) {
      try {
        answer = await api(`${replayPath(recording)}?${new URLSearchParams({ command: id, inputs: "true" })}`, { signal });
      } catch (error) {
        if (error.status !== 429 || attempt === 5 || signal.aborted) throw error;
        await new Promise(resolve => setTimeout(resolve, 1500));
      }
    }
    if (signal.aborted || !answer.scripts?.length) return;
    inputs.whole = true;
    showInputs(fold, answer);
    fold.hidden = false;
  } catch (error) {
    // Most often none were kept, which is no news. The output says itself that a recording is gone.
    if (!signal.aborted && error.status === 401) lock("The session expired. Sign in again.");
  } finally {
    inputs.read = null;
  }
}

// A command taken apart into the inputs it was given and what each brought, read from the
// recording while the fold is open. A running command is read again as it goes on, but from its
// start each time, so the longer a read takes the longer until the next. Its end is read at once.
async function loadInputs(panel) {
  const fold = panel.element.querySelector(".command-inputs");
  const inputs = panel.inputs ??= { read: null, whole: false, ended: false, next: 0 };
  const { id, recording, ended } = panel.item;
  const early = performance.now() < inputs.next && !(ended && !inputs.ended);
  if (outputPanels.get(panel.fold) !== panel || !fold.open || fold.hidden || inputs.read || inputs.whole || early) return;
  inputs.ended = Boolean(ended);
  const note = fold.querySelector(".inputs-note");
  const began = performance.now();
  if (!fold.querySelector(".exchange")) note.textContent = "Reading the recording…";
  const read = inputs.read = new AbortController();
  try {
    const params = new URLSearchParams({ command: id, inputs: "true" });
    const answer = await api(`${replayPath(recording)}?${params}`, { signal: read.signal })
      // A daemon from before this sends the command's cast, which is lines of JSON.
      .catch(error => { if (error instanceof SyntaxError) return {}; throw error; });
    if (read.signal.aborted) return;
    if (answer.schema === "ttx.inputs/1") {
      inputs.whole = Boolean(ended && !answer.open);
      showInputs(fold, answer);
    } else {
      inputs.whole = true;
      note.textContent = "The running ttxd is older than this page and cannot read a command by its inputs. Update ttxd.";
    }
  } catch (error) {
    if (read.signal.aborted) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    note.textContent = error.status === 429 ? "The server is busy. This is read again shortly." : error.message;
    // Only a busy server or a command still going can answer otherwise later.
    inputs.whole = Boolean(ended && error.status !== 429);
  } finally {
    inputs.read = null;
    const wait = Math.max(3000, 10 * (performance.now() - began));
    inputs.next = performance.now() + wait;
    // Nothing else asks again once the command has ended.
    if (panel.item.ended && !inputs.whole && !read.signal.aborted) {
      setTimeout(() => loadInputs(panel), inputs.ended ? wait + 50 : 0);
    }
  }
}

function showInputs(fold, { inputs, total, earlier, late, unsubmitted, open, scripts = [], scripts_total = 0 }) {
  fold.querySelector(".inputs-count").textContent = [
    scripts_total ? `· ${count(scripts_total, "script")}` : "",
    total ? `· ${late ? "last " : ""}${count(total, "input")}${earlier ? "" : `: ${inputSources(inputs)}`}` : "",
  ].filter(Boolean).join(" ") || "· none";
  fold.querySelector(".inputs-note").textContent = [
    scripts_total ? "The command's output is not divided by a script's lines: a script is sent all at once." : "",
    scripts_total > scripts.length ? `Showing the first ${scripts.length} of ${scripts_total} scripts.` : "",
    total || scripts_total ? "" : "No line was given to this command at its terminal. Where the far side's shell marks its commands, each is listed as a command of its own.",
    earlier ? `Showing the last ${total - earlier} of ${total} inputs.` : "",
    late ? "Only the command's latest part was read: the rest is too long to read here, or has expired." : "",
    unsubmitted ? "More was typed since, without a return." : "",
    open && total ? "Still running." : "",
  ].filter(Boolean).join(" ");
  const list = fold.querySelector(".inputs-list");
  // Follow the newest input only for a reader already at the end.
  const atEnd = list.scrollTop > 0 && list.scrollHeight - list.scrollTop - list.clientHeight < 8;
  // An entry that has not changed stays as it is, with its scroll position and any selection.
  const shown = [...scripts.map(script => ({ script })), ...(total ? inputs : [])];
  const keys = shown.map(input => JSON.stringify([input, late]));
  for (const row of [...list.children]) if (!keys.includes(row.key)) row.remove();
  shown.forEach((input, i) => {
    if (list.children[i]?.key === keys[i]) return;
    list.insertBefore(Object.assign(input.script ? scriptRow(input.script) : inputRow(input, late), { key: keys[i] }), list.children[i] ?? null);
  });
  while (list.children.length > shown.length) list.lastChild.remove();
  if (atEnd) list.scrollTop = list.scrollHeight;
}

const make = (tag, className, textContent = "") => Object.assign(document.createElement(tag), { className, textContent });

// A script file given to ssh on standard input, as it was when the command began.
function scriptRow({ name, text, size: whole, offset, cut, at_ms }) {
  const row = make("li", "exchange");
  const head = make("div", "exchange-head");
  const lines = text.replace(/\n$/, "").split("\n").length;
  head.append(make("span", "exchange-line", pictured(name)), make("span", "exchange-from", "script file, on standard input"),
    make("span", "exchange-size meta", [cut ? `first ${count(lines, "line")} of ${size(whole)}` : `${count(lines, "line")} · ${size(whole)}`, clock(at_ms)].join(" · ")));
  const body = make("pre", "", text.replace(/\n$/, "").split("\t").map(pictured).join("\t"));
  body.tabIndex = 0;
  row.append(head, body);
  const notes = [
    offset && offset < whole ? `Its first ${size(offset)} had been read when it was recorded, by ssh or by a program before it.` : "",
  ].filter(Boolean).join(" ");
  if (notes) row.append(make("p", "exchange-note meta", notes));
  return row;
}

// One input and what it brought.
function inputRow(input, late) {
  const row = make("li", "exchange");
  const head = make("div", "exchange-head");
  const { text, note } = inputText(input, late);
  const line = make("span", "exchange-line");
  if (input.prompt) line.append(make("span", "meta", `${input.prompt.trimEnd()} `));
  if (text) line.append(text);
  if (note) line.append(make("span", "meta", text ? ` ${note}` : note));
  head.append(line);
  if (input.source) {
    const from = make("span", "exchange-from", inputSource(input));
    from.toggleAttribute("data-sent", input.source === "queue" || input.source === "api");
    head.append(from);
  }
  const sizes = [input.source && input.bytes != null ? `${size(input.bytes)} in` : "", `${size(input.output_bytes)} out`,
    input.at_ms == null ? "" : clock(input.at_ms)];
  head.append(make("span", "exchange-size meta", sizes.filter(Boolean).join(" · ")));
  row.append(head);
  if (Transcript.visible(plainText(input.output))) {
    const output = make("pre", "");
    output.tabIndex = 0;
    output.append(styledText(input.output.trimEnd()));
    row.append(output);
  }
  const notes = [
    input.overlap ? "Given while inputs were still unanswered: which of them brought this output is not known." : "",
    input.output_cut ? "Output cut here; the command's output has the rest." : "",
    input.gap ? "Part of this was not recorded." : "",
  ].filter(Boolean).join(" ");
  if (notes) row.append(make("p", "exchange-note meta", notes));
  return row;
}

// Each open output owns its snapshot. Leaving both byte views releases it.
function clearInspection(panel) {
  if (!panel?.inspection) return;
  panel.inspection.read?.abort();
  panel.inspection.root.remove();
  panel.inspection = null;
  if (panel.view === "hex" || panel.view === "unicode") panel.view = "text";
}

function inspectInline(panel, output) {
  const { item, view, raw, tail } = panel;
  if (!raw || (view !== "hex" && view !== "unicode")) {
    if (panel.inspection) clearInspection(panel);
    return false;
  }
  const exact = !item || Boolean(panel.exact && item.ended && !panel.live);
  let inspection = panel.inspection;

  // Live writes must not move a reader's Unicode page or trigger another export.
  if (!inspection || inspection.exact !== exact || inspection.tail !== tail ||
      (!panel.live && inspection.raw !== raw)) {
    if (inspection) {
      clearInspection(panel);
      panel.view = view;
    }
    const root = byId("inspection-template").content.firstElementChild.cloneNode(true);
    output.after(root);
    const find = name => root.querySelector("." + name);
    inspection = panel.inspection = {
      root, find, raw, exact, tail, starts: [0], recording: item?.recording ?? panel.recording,
      command: item?.id, live: panel.live,
    };
    find("inspect-prev").onclick = () => { inspection.starts.pop(); showUnicode(inspection); };
    find("inspect-next").onclick = () => { inspection.starts.push(inspection.next); showUnicode(inspection); };
    find("inspect-copy").onclick = event => copy(event.currentTarget, find("byte-dump").textContent);
    find("terminal-hex").onclick = () => {
      panel.element.querySelector(".hex-view").focus({ preventScroll: true });
      showHex(inspection);
    };
  }
  if (inspection.view === view) return true;
  inspection.read?.abort();
  inspection.view = view;
  const { find } = inspection;
  const unicode = view === "unicode";
  find("inspect-scroll").hidden = true;
  find("inspect-copy").hidden = find("inspect-pages").hidden = true;
  find("code-points").hidden = !unicode;
  find("byte-dump").hidden = unicode;
  find("terminal-hex").hidden = unicode || exact;
  if (unicode) showUnicode(inspection);
  else if (exact || inspection.dump) showHex(inspection);
  else {
    find("inspect-note").textContent = "No exact byte range for this command. Terminal hex starts at the beginning of the session.";
  }
  return true;
}

function showUnicode(inspection) {
  const { raw, starts, exact, tail, live, find } = inspection;
  const { rows, next } = Transcript.unicodePage(raw, starts.at(-1));
  inspection.next = next;
  const body = find("code-points").tBodies[0];
  body.replaceChildren();
  for (const { display, size, codes } of rows) {
    const row = body.insertRow();
    for (const value of [display, size, codes]) row.insertCell().textContent = value;
  }
  const source = live ? "Live snapshot" : !exact ? "Estimated command output" : tail ? "Decoded tail" : "Decoded preview";
  find("inspect-note").textContent = source + " · before cursor edits. Cells show the expected terminal width.";
  find("inspect-page").textContent = "Page " + starts.length;
  find("inspect-prev").disabled = starts.length === 1;
  find("inspect-next").disabled = next >= raw.length;
  find("inspect-pages").hidden = starts.length === 1 && next >= raw.length;
  find("inspect-scroll").hidden = false;
  find("inspect-scroll").scrollTo(0, 0);
}

async function showHex(inspection) {
  const { recording, command, exact, tail, find } = inspection;
  find("terminal-hex").hidden = true;
  const note = find("inspect-note");
  inspection.read = new AbortController();
  const { signal } = inspection.read;
  try {
    if (!inspection.dump) {
      const params = new URLSearchParams({ inspect_bytes: "true" });
      if (exact && command) params.set("command", command);
      note.textContent = "Loading up to 64 KiB of original output…";
      const preview = await api(`${replayPath(recording)}?${params}`, { signal });
      if (signal.aborted) return;
      inspection.dump = { ...Transcript.hexDump(preview), cut: preview.cut };
    }
    const { bytes, text, cut } = inspection.dump;
    note.textContent = (command && exact ? "Command output" : "Terminal output") + " · "
      + (cut ? "First " : "") + exactSize(bytes) + " retained · hexadecimal offsets."
      + (!exact || tail ? " Hex starts at the beginning." : "");
    find("byte-dump").textContent = text || "No retained output bytes.";
    find("inspect-copy").hidden = !text;
    find("inspect-scroll").hidden = false;
    find("inspect-scroll").scrollTo(0, 0);
  } catch (error) {
    if (signal.aborted) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    inspection.view = null;
    find("terminal-hex").hidden = exact;
    note.textContent = error.status === 429 ? "The server is busy. Select Hex to retry."
      : "Original bytes unavailable. Check that the recording is retained and the exporter supports Hex.";
  }
}

// Which of the lines cut for a command are its own output. The line it was typed at is the one
// ending in the command: `typed` where the cut found it, else looked for near the top. What comes
// before the command on that line is the prompt, and lines at the end that begin with it are the
// shell asking for the next one.
function ownLines(lines, command, typed = null) {
  const first = (command ?? "").trim().split("\n")[0];
  let [from, lead] = [0, typed];
  if (lead == null && first) {
    const at = lines.slice(0, 40).findLastIndex(line => line.trimEnd().endsWith(first));
    if (at >= 0) [from, lead] = [at + 1, lines[at]];
  }
  const prefix = lead != null && first && lead.trimEnd().endsWith(first) ? lead.trimEnd().slice(0, -first.length).trim() : "";
  let to = lines.length;
  while (to > from && (!lines[to - 1].trim() || (prefix && lines[to - 1].trim().startsWith(prefix)))) to--;
  return { from, to, lead };
}

// Whether outputs show the shell's prompt: the line a command was typed at, and the prompt that
// came back after it. Off unless the viewer turns it on, and theirs to keep in this browser.
let showPrompt = false;
try { showPrompt = localStorage.getItem("ttx-prompt") === "1"; } catch {}
function setPrompts(on) {
  showPrompt = on;
  try { localStorage.setItem("ttx-prompt", on ? "1" : "0"); } catch {}
  for (const toggle of document.querySelectorAll(".prompts")) toggle.setAttribute("aria-pressed", String(on));
  for (const panel of outputPanels.values()) {
    showOutput(panel);
    showFacts(panel);
  }
}

// Only the displayed preview includes the optional prompt.
function showOutput(panel, value = panel.text) {
  panel.text = value;
  const { element } = panel;
  const view = panel.raw && !(panel.screen && panel.view === "styled") ? panel.view ?? "text" : "text";
  // Where the bytes are in hand and draw lines, the command's own lines are told from the prompt's.
  // Exact exports contain no command echo. A line ending in the command is real output.
  const lines = panel.raw && !panel.screen && !panel.exact && typeof value === "string" ? value.split("\n") : null;
  const own = lines && ownLines(lines, panel.item.command, panel.prompt ? plainText(panel.prompt) : null);
  panel.typed = own?.lead ?? null;
  const lead = showPrompt && panel.prompt ? `${panel.prompt}\n` : "";
  // The typed line is among the lines themselves where the cut did not find it apart.
  const from = own ? (showPrompt && !panel.prompt ? Math.max(0, own.from - 1) : own.from) : 0;
  const to = own && !showPrompt ? own.to : Infinity;
  panel.shown = (lead ? `${plainText(lead)}\n` : "") + (lines ? lines.slice(from, to).join("\n") : value ?? "");
  for (const name of ["text", "styled", "raw", "hex", "unicode"]) {
    const toggle = element.querySelector(`.${name}-view`);
    // A full-screen program's bytes draw a screen, not lines: there is nothing to colour line by line.
    toggle.hidden = !panel.raw || (name === "styled" && panel.screen);
    toggle.setAttribute("aria-pressed", String(view === name));
  }
  const output = element.querySelector(".command-output");
  const inspecting = inspectInline(panel, output);
  const prompt = element.querySelector(".prompt-toggle");
  prompt.hidden = !lines && !panel.prompt;
  prompt.disabled = inspecting;
  prompt.setAttribute("aria-pressed", String(showPrompt));
  element.querySelector(".preview-copy").hidden = inspecting;
  if (inspecting) {
    output.hidden = element.querySelector("[data-copy=output]").hidden = true;
    return;
  }
  if (view === "styled") output.replaceChildren(lead ? styledText(lead + panel.raw) : styledText(panel.raw, from, to));
  else output.textContent = view === "raw" ? pictured(lead + panel.raw) : panel.shown;
  output.hidden = view === "raw" ? !output.textContent : !Transcript.visible(output.textContent);
  element.querySelector("[data-copy=output]").hidden = output.hidden;
}

// How an open command reached the process that ran it: who gave it, the program that held the
// terminal, and the shell inside that. What the recording does not state says it is inferred.
function showPath(panel) {
  if (!panel) return;
  const line = panel.element.querySelector(".command-path");
  // One given to an `ssh` ran on another host, and its commands are listed here.
  if (panel.item.method !== "kernel-argv" && panel.item.ppid == null && showsSession(panel.item.command)) {
    const begun = sessionBegun(panel.item, recordingRows);
    line.hidden = false;
    line.replaceChildren("The commands given in it are in that session's own recording",
      ...(begun ? [": ", button(begun.label ?? `…${begun.recording.slice(-6)}`, () => openSession(begun.recording))] : ["."]));
    return;
  }
  const steps = inputPath(panel.item, panel.fold.parentElement?.given?.holders);
  // Typed at the shell itself is the plain case, which the metadata line already says.
  line.hidden = !steps.length || (panel.item.ppid == null && !isSent(panel.item.sender));
  line.replaceChildren(...steps.flatMap(({ text, inferred, title = "" }, i) => {
    const step = Object.assign(document.createElement("span"), { className: "path-step", textContent: text, title });
    if (inferred) step.append(Object.assign(document.createElement("i"), { textContent: "inferred" }));
    return i ? [" → ", step] : [step];
  }));
}

// What is known about a command besides its output, in a fold that starts closed.
function showFacts(panel) {
  const { element, item } = panel;
  showPath(panel);
  const env = replays.get(item.recording)?.env;
  const names = Object.keys(env ?? {}).sort();
  const endedBy = { open: "Still open", unknown: "End recorded without exit status",
    "process-exit": "Process exit", "shell-status": "Shell status", "status-recorded": "Status recorded" };
  const bytes = item.output_bytes == null ? "Output size unknown" : `${size(item.output_bytes)} written`;
  const countSource = { "destination-ends": "followed streams", "terminal-bounds": "terminal output bounds" };
  const evidence = element.querySelector(".output-evidence");
  const method = item.method === "kernel-argv" ? "Process capture" : item.method === "osc133" ? "Shell markers"
    : item.method === "exec-argv" ? "Started by ttx" : item.method;
  evidence.textContent = [bytes, method, !item.sender ? "" : isSent(item.sender) ? `From ${item.sender}` : item.sender === "keyboard" ? "Keyboard" : item.sender, item.end_reason === "unknown" ? "Exit unknown" : ""].filter(Boolean).join(" · ");
  const facts = [
    ["Command", item.command],
    ["Prompt", panel.prompt ? styledText(panel.prompt) : panel.typed],
    ["Sent by", item.sender?.startsWith("via ") ? `${item.sender}: this terminal cannot tell typed from sent`
      : item.sender || (["kernel-argv", "exec-argv"].includes(item.method) ? null : "Not known from the index")],
    ["Started", timestamp(item.started_ms)],
    ["Ended", item.ended_ms == null ? null : timestamp(item.ended_ms)],
    ["Took", item.ended_ms == null ? null : span(item.ended_ms - item.started_ms)],
    ["Status", exitOf(item)],
    ["End evidence", item.ended ? endedBy[item.end_reason] : null],
    ["Output count", [bytes, countSource[item.output_count_source]].filter(Boolean).join(" · ")],
    ["Index", { "indexed-preview": "Text preview available", empty: "No bytes counted", open: "Command still open", unknown: "No indexed preview" }[item.availability]],
    ["Directory", item.directory],
    ["Container", item.container ? containerButton(item, true) : null],
    ["Session", item.recording],
    ["Command id", item.id],
    ["Found by", item.method],
    ["Process", item.pid == null ? null : item.method === "kernel-argv" ? `pid ${item.pid}${item.ppid == null ? "" : `, started by pid ${item.ppid}`}`
      : `process group ${item.pid}`],
    ["Given to", item.ppid == null || item.method === "kernel-argv" ? null
      : `process group ${item.ppid}, which held the terminal`],
    ["Output went to", item.stdio],
    ["Output", panel.source],
    ["Environment", item.method === "kernel-argv" ? null : env === undefined ? "Shown once this session's replay has loaded"
      : names.length ? `${count(names.length, "variable")} the shell started with` : "Not recorded for this session"],
  ].filter(([, value]) => value != null && value !== "");
  const pair = (name, value, kind = "") => [
    Object.assign(document.createElement("dt"), { textContent: name, className: kind }),
    Object.assign(document.createElement("dd"), { className: kind }),
  ];
  // A value is text, or what was drawn (the prompt, in its colours).
  const filled = ([dt, dd], value) => (dd.append(value), [dt, dd]);
  element.querySelector(".facts").replaceChildren(
    ...facts.flatMap(([name, value]) => filled(pair(name, value), value)),
    ...names.flatMap(name => filled(pair(name, env[name], "variable"), env[name])),
  );
}

// Stream a cast and keep its output events between the bounds `range` derives from the header.
// Output before `counted` is only lead-in for finding a command, so just its tail is kept.
// With `recording`, the session's cast is read from the copy its replay keeps, when it has one.
async function castEvents(path, range = () => [-Infinity, Infinity, -Infinity], recording = null, signal, tail = false) {
  // A cast already here whole is read from memory; otherwise the read stops at the range's end.
  const kept = recording && castKept(recording);
  const response = kept ? new Response(kept.text) : await fetch(path, { headers: { "X-Ttx-Access": key }, cache: "no-store", signal });
  if (!response.ok) {
    throw Object.assign(new Error(await response.text() || `HTTP ${response.status}`), { status: response.status });
  }
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  const events = [];
  const interruptions = Transcript.interruptions();
  let streams, pending = false;
  let [from, to, counted] = range({});
  let rest = "";
  let lead = 0, length = 0, keptLength = 0, dropped = 0;
  // Discarding a prefix by index avoids shifting the array on every tiny write.
  const drop = () => {
    const n = events[dropped][2].length;
    events[dropped++] = null;
    if (dropped > 256 && dropped * 2 >= events.length) {
      events.splice(0, dropped);
      dropped = 0;
    }
    return n;
  };
  try {
    read: for (;;) {
      const { done, value } = await reader.read();
      const lines = (rest + (value ?? "")).split("\n");
      rest = done ? "" : lines.pop();
      for (const line of lines) {
        if (!line) continue;
        const event = JSON.parse(line);
        if (!Array.isArray(event)) {
          pending = event.ttx_pending === true;
          streams = event.ttx_streams;
          [from, to, counted] = range(event);
          continue;
        }
        if (event[0] > to) break read;
        if (event[1] === "m" && event[0] >= counted && event[0] >= from) interruptions.add(event[2]);
        if (event[1] !== "o" || event[0] < from) continue;
        if (event[0] < counted) {
          events.push(event);
          lead += event[2].length;
          while (lead > 1 << 18 && events.length - dropped > 1) lead -= drop();
          continue;
        }
        length += event[2].length;
        if (!tail) {
          events.push(event);
          if (length > outputLimit) break read;
          continue;
        }
        // A tail preview has no time-based slicing. Pack small writes into blocks.
        const last = events.at(-1);
        if (last && last[2].length < 65536) last[2] += event[2];
        else events.push(event);
        keptLength += event[2].length;
        // Keep context across a block boundary for the final grapheme cut.
        while (keptLength - events[dropped][2].length > outputLimit) keptLength -= drop();
      }
      if (done) break;
    }
  } catch (error) {
    if (signal?.aborted) throw error;
    throw new Error("The replay stream ended before the preview was complete. Retry or use ttx store export.", { cause: error });
  } finally {
    await reader.cancel().catch(() => {});
  }
  return { events: dropped ? events.slice(dropped) : events, cut: length > outputLimit, notice: interruptions.summary(), streams, pending };
}

// Cut one command's output out of its session's events, for commands the daemon cannot export alone.
// `start` and `end` are the clock's estimate in cast seconds, which runs up to `clockLate` late.
function commandSlice(events, command, start, end, slack = clockLate) {
  const text = data => data.map(event => event[2]).join("");
  // The shell echoed the command line as it ran. One echo ending in reach of the estimate is the command.
  const head = text(events.filter(event => event[0] <= start + .05));
  const line = (command ?? "").trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const echoes = line ? [...head.matchAll(new RegExp(`${line}[ \\t]*(?:\\x1b\\[[0-?]*[ -\\/]*[@-~])*\\r`, "g"))].map(match => {
    const stop = match.index + match[0].length;
    let seen = 0;
    return [stop, events.find(event => (seen += event[2].length) >= stop)[0]];
  }).filter(([, time]) => time >= start - slack) : [];
  if (echoes.length === 1) {
    const [[stop, echoed]] = echoes;
    const raw = text(events.filter(event => event[0] <= echoed + end - start + .05));
    // The line the echo ends is the prompt as it stood, with the command typed at it.
    const prompt = raw.slice(raw.lastIndexOf("\n", stop - 2) + 1, stop).replace(/\r$/, "");
    return { raw: raw.slice(stop).replace(/^\n/, ""), exact: true, prompt };
  }
  return { raw: text(events.filter(event => event[0] >= start - slack && event[0] <= end)), exact: false };
}

// A shell that marks its commands marks its prompt too: from the last prompt mark before the command
// ran to where typing began. With no mark for that, the prompt is what was drawn in one go.
function markedPrompt(events, command, start) {
  const head = events.filter(event => event[0] <= start + .05);
  const text = head.map(event => event[2]).join("");
  const ran = text.lastIndexOf("\x1b]133;C");
  const at = text.lastIndexOf("\x1b]133;A", ran < 0 ? Infinity : ran);
  if (at < 0) return undefined;
  let stop = text.indexOf("\x1b]133;B", at);
  if (stop < 0 || (ran >= 0 && stop > ran)) {
    let [seen, last] = [0, null];
    stop = ran < 0 ? text.length : ran;
    for (const event of head) {
      if (seen > at && last != null && event[0] - last > .15) { stop = Math.min(stop, seen); break; }
      seen += event[2].length;
      if (seen > at) last = event[0];
    }
  }
  return text.slice(at, stop).replace(/[\r\n]+$/, "") + (command ?? "").trim().split("\n")[0];
}

async function downloadOutput(panel) {
  const { item, element, fold } = panel;
  const download = panel.download = new AbortController();
  const current = () => outputPanels.get(fold) === panel && !download.signal.aborted;
  const button = element.querySelector(".preview-export");
  button.disabled = true;
  try {
    const response = await fetch(`${replayPath(item.recording)}?${new URLSearchParams({ command: item.id })}`,
      { headers: { "X-Ttx-Access": key }, cache: "no-store", signal: download.signal });
    if (!response.ok) throw new Error(await response.text() || `HTTP ${response.status}`);
    const blob = await response.blob();
    if (!current()) return;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = `${item.id}.cast`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
  } catch (error) {
    if (current()) element.querySelector(".command-status").textContent = `Partial preview · export failed. ${error.message}`;
  } finally {
    button.disabled = false;
  }
}

// What a command with no terminal wrote, from its own export: kept bytes, and a line where some were not.
async function loadPiped(panel, tail = false) {
  panel.read?.abort();
  const read = panel.read = new AbortController();
  const { element, item, fold } = panel;
  const status = element.querySelector(".command-status");
  const current = () => outputPanels.get(fold) === panel && panel.read === read && !read.signal.aborted;
  panel.full = null;
  panel.failed = false;
  const tools = element.querySelector(".preview-tools");
  tools.hidden = true;
  status.textContent = tail ? "Reading the end of the retained output…" : "Reading retained output…";
  try {
    let found;
    // The server streams two casts at a time, so a busy reply is worth waiting out.
    for (let attempt = 0; ; attempt++) {
      try {
        found = await castEvents(`${replayPath(item.recording)}?${new URLSearchParams({ command: item.id })}`, undefined, null, read.signal, tail);
        break;
      } catch (error) {
        if (error.status !== 429 || attempt === 5 || !current() || !fold.open) throw error;
        await new Promise(resolve => setTimeout(resolve, 1500));
      }
    }
    if (!current()) return;
    const evidence = found.streams && Transcript.pipeSummary(found.streams, size);
    const raw = evidence?.kept === 0 ? "" : found.events.map(event => event[2]).join("");
    panel.raw = clip(raw, outputLimit, tail);
    panel.tail = tail && found.cut;
    panel.source = evidence?.note || "Retained stdout and stderr · file snapshots are marked separately";
    panel.exact = true;
    panel.full = plainText(panel.raw);
    showOutput(panel, panel.full);
    const notices = [evidence?.note];
    if (!panel.raw) notices.push(item.output_bytes === 0 ? "This command wrote nothing."
      : "No retained output bytes are available for this command.");
    else if (!Transcript.visible(panel.full)) notices.push(Transcript.blankReason(panel.raw) + " Choose Raw or Hex.");
    if (found.cut) {
      notices.push(`Partial preview · showing the ${tail ? "end" : "beginning"} of retained output. Export for the full recording.`);
      tools.hidden = false;
      const side = tools.querySelector(".preview-side");
      side.textContent = tail ? "Show beginning" : "Show tail";
      side.onclick = () => loadPiped(panel, !tail);
      tools.querySelector(".preview-copy").onclick = () => element.querySelector("[data-copy=output]").click();
      tools.querySelector(".preview-export").onclick = () => downloadOutput(panel);
    } else if (panel.full.trim() && !evidence) {
      notices.push("Export preview · gaps and snapshots are marked inline.");
    }
    const output = element.querySelector(".command-output");
    output.scrollTop = tail ? output.scrollHeight : 0;
    // Ended, but its end not yet kept: asked again on the next refresh.
    if (found.pending) {
      panel.full = undefined;
      notices.push(evidence ? "This preview will refresh." : "Stream end unconfirmed. This preview will refresh.");
    }
    status.textContent = notices.filter(Boolean).join(" · ");
  } catch (error) {
    if (!current()) return;
    panel.failed = true;
    if (error.status === 429) panel.full = undefined;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    panel.raw = "";
    showOutput(panel, "");
    status.textContent = [item.output_bytes === 0 ? "This command wrote nothing." : "", error.message].filter(Boolean).join(" ");
    panel.source = error.status === 404 ? "No retained export" : "Export unavailable";
  } finally {
    if (current()) showFacts(panel);
  }
}

// Show everything the command printed, not the index's preview.
async function loadFullOutput(panel) {
  const { element, item, fold } = panel;
  const status = element.querySelector(".command-status");
  panel.read?.abort();
  const read = panel.read = new AbortController();
  const current = () => outputPanels.get(fold) === panel && panel.read === read && !read.signal.aborted;
  const path = replayPath(item.recording);
  // The server streams two casts at a time, so a busy reply is worth waiting out.
  const stream = async (url, range, recording) => {
    for (let attempt = 0; ; attempt++) {
      try {
        return await castEvents(url, range, recording, read.signal);
      } catch (error) {
        if (error.status !== 429 || attempt === 5 || !current() || !fold.open) throw error;
        await new Promise(resolve => setTimeout(resolve, 1500));
      }
    }
  };
  panel.full = null;
  panel.failed = false;
  try {
    let found = null;
    let note = "";
    panel.source = "The command's own export";
    // Both shell markers and direct exec can bound the exact output.
    if (item.method === "osc133" || item.method === "exec-argv") {
      try {
        found = await stream(`${path}?${new URLSearchParams({ command: item.id })}`);
        found.raw = found.events.map(event => event[2]).join("");
      } catch (error) {
        if (!current() || error.status !== 409) throw error;
        note = error.message;
      }
      // Its own export starts after the prompt, which is in the session's cast just before it.
      if (found && item.method === "osc133") try {
        let base;
        const lead = await stream(path, header => {
          base = header.ttx_start_ms != null ? header.ttx_start_ms / 1000 : header.timestamp;
          const start = item.started_ms / 1000 - base;
          return [start - 60, start + .05, Infinity];
        }, item.recording);
        if (base) panel.prompt = markedPrompt(lead.events, item.command, item.started_ms / 1000 - base);
      } catch (error) {
        if (error.status === 401) throw error;
      }
    }
    panel.exact = Boolean(found);
    if (!found) {
      // Others are cut from the session's cast, with a minute of lead-in to find the typed line.
      let base, slack;
      found = await stream(path, header => {
        slack = header.ttx_start_ms != null ? .05 : clockLate;
        base = header.ttx_start_ms != null ? header.ttx_start_ms / 1000 : header.timestamp;
        const start = item.started_ms / 1000 - base;
        return [start - 60, item.ended_ms / 1000 - base + .05, start - slack];
      }, item.recording);
      if (!base) throw new Error("the recording has no start time");
      const slice = commandSlice(found.events, item.command, item.started_ms / 1000 - base, item.ended_ms / 1000 - base, slack);
      found.raw = slice.raw;
      panel.prompt = slice.prompt;
      panel.source = slice.exact ? "Cut from the session after this command's echo" : "Cut from the session by time";
      note = [note, slice.exact ? "Estimated from the command echo." : "Cut by time, so it may include neighbouring commands."].filter(Boolean).join(" ");
    }
    if (!current()) return;
    panel.raw = clip(found.raw, outputLimit);
    note = [note, found.notice].filter(Boolean).join(" · ");
    if (!panel.exact && !panel.raw && panel.text?.trim()) {
      panel.source = "The index's screen preview";
      status.textContent = ["Showing the indexed preview. The recording could not isolate this command.", note].filter(Boolean).join(" ");
      return;
    }
    if (/\x1b\[\?(?:1049|1047|47)h/.test(found.raw)) {
      status.textContent = panel.text?.trim() ? "Full-screen program · showing its indexed screen. Use Replay for the rest."
        : "Full-screen program. Use Replay for the screen or Raw for the output stream.";
      panel.source = "The index's screen preview";
      if (note) status.textContent += " " + note;
      panel.screen = true;
      showOutput(panel);
      return;
    }
    panel.full = plainText(panel.raw);
    showOutput(panel, panel.full);
    const empty = !panel.raw ? item.output_bytes === 0 ? "This command printed nothing." : "No output could be isolated for this command."
      : Transcript.visible(panel.shown) ? "" : Transcript.visible(panel.full) ? "Only the prompt or command echo is visible. Choose Raw to check the stream."
        : Transcript.blankReason(panel.raw) + " Choose Raw or Hex.";
    status.textContent = [empty, note, found.cut || found.raw.length > outputLimit
      ? "Partial preview · showing the beginning. Use replay or export for the rest." : ""].filter(Boolean).join(" ");
  } catch (error) {
    if (!current()) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    panel.failed = true;
    if (error.status === 429) panel.full = undefined;
    const indexed = Boolean(panel.text?.trim());
    panel.source = indexed ? "The index's screen preview" : "Export unavailable";
    status.textContent = [indexed ? "Showing the indexed preview." : "", error.message].filter(Boolean).join(" ");
  } finally {
    if (current()) {
      showFacts(panel);
      revealTranscript(panel);
    }
  }
}

async function refreshOutputs(force) {
  forceOutputRefresh ||= force;
  if (refreshingOutputs) return;
  refreshingOutputs = true;
  try {
    do {
      const refreshAll = forceOutputRefresh;
      forceOutputRefresh = false;
      for (const panel of [...outputPanels.values()]) {
        const waiting = !panel.loaded || !panel.item.ended || panel.full === undefined;
        if (panel.fold.open && (refreshAll || (waiting && !panel.fold.closest("[hidden]")))) {
          if (refreshAll && panel.full === null && panel.failed) panel.full = undefined;
          await refreshCommand(panel);
        }
      }
    } while (forceOutputRefresh);
  } finally {
    refreshingOutputs = false;
  }
}

function showView(focus = false) {
  const requested = location.hash.slice(1);
  const view = ["history", "storage", "access", "config"].includes(requested) ? requested : "session-list";
  for (const id of ["session-list", "history", "storage", "access", "config"]) byId(id).hidden = id !== view;
  if (view === "access" && key) loadAccess();
  if (view !== "access" && editingKey) closePasskeyEditor();
  if (view === "config" && key) loadConfig();
  if (view === "storage") loadActivity();
  // The session cabinet belongs to the sessions it opens: every other page has the window to itself.
  document.body.dataset.view = view;
  if (overlayDrawer.matches && view !== "session-list") setDrawer(false, false);
  if (view === "history" && key && !historyPage) searchHistory(byId("search-query").value.trim());
  for (const link of byId("dashboard-nav").querySelectorAll("a")) {
    if (link.hash === `#${view}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (focus) {
    refreshOutputs(false);
    (view === "history" ? byId("search-query") : byId(view).querySelector("h1")).focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
}

function showConnection(error) {
  const scope = mayDelete ? "Manage & delete" : manageRetention ? "Manage" : control ? "Monitor" : "Read only";
  label("connection", error ? "Daemon unavailable" : scope + (control ? " + typing" : ""));
  byId("connection").dataset.state = error ? "error" : "live";
  byId("report-error").hidden = !error;
  if (error) {
    label("report-error", error);
    byId("limit-fields").disabled = true;
  } else byId("limit-fields").disabled = !manageRetention;
}

async function refresh() {
  if (!key || refreshing || busy) return;
  refreshing = true;
  const version = mutation;
  if (document.body.dataset.view === "access") loadAccess();
  if (document.body.dataset.view === "storage") loadActivity();
  try {
    const report = await api(`/api/status?commands=${feedLimit}&runs=${Number(feedRuns)}`);
    if (version !== mutation || !key) return;
    render(report);
    // The stream leaves out what it has sent, which this answer may have drawn over: it sends all again.
    if (socket?.readyState === WebSocket.OPEN) socket.send("whole");
    if (document.body.dataset.view === "config") loadConfig(true);
    await refreshDetails(true);
  } catch (error) {
    if (version !== mutation) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    showConnection(error.message);
  } finally {
    refreshing = false;
  }
}

async function refreshDetails(force = false) {
  await refreshTerminal();
  const reload = whole.recording && byId("whole-output").open && (force || (whole.live && !castLive(whole.recording)));
  await Promise.allSettled([refreshOutputs(force), reload ? loadWhole(true) : null,
    document.body.dataset.view === "history" ? historyPage?.refresh() : null]);
  await refreshRecordings(force);
}

function lock(message = "") {
  clearInspection(whole);
  compaction?.abort();
  resetCompaction();
  byId("compact-uid").value = "";
  byId("compact-owners").replaceChildren();
  byId("compact-panel").open = false;
  key = "";
  manageRetention = false;
  mayDelete = false;
  control = null;
  stopTail();
  latest = baseline = null;
  activityRequest++;
  activity = [];
  label("activity-status", "");
  byId("event-filter").value = "all";
  renderNotices([], null);
  byId("health-log").open = false;
  dirty = false;
  byId("sign-in").disabled = false;
  offerKey();
  try { sessionStorage.removeItem(sessionKey); } catch {}
  clearTimeout(reconnect);
  socket?.close();
  socket = null;
  closeSessions();
  sets.peek = watched = [];
  sets.follow = [];
  viewing = "peek";
  renderViewing();
  // Nothing of who can reach what stays on a locked page.
  accessRequest++;
  byId("passkeys").inert = false;
  closePasskeyEditor();
  label("passkey-result", "");
  accessData = openedKey = null;
  liveGroups = [];
  groupsAt = 0;
  byId("key-dialog").close();
  for (const id of ["keys", "tokens", "signins", "passkeys", "capture-rules", "key-facts", "key-uses"]) byId(id).replaceChildren();
  restore = null;
  clearResults();
  recordingRequest++;
  recordingRefreshAt = recordingsEarly = 0;
  casts.clear();
  liveSeen.clear();
  reportsSince = null;
  recordingFilter = null;
  sessionSearch?.abort.abort();
  sessionSearch = null;
  recordingRows = [];
  recordingByKey = new Map();
  listingVersion = null;
  shownSessions = null;
  clearInterval(pauseTick);
  pauseTick = null;
  pauseClockOffset = 0;
  byId("recording-search").reset();
  setDrawer(false, false);
  liveTerminals.clear();
  managedToLive.clear();
  labels.clear();
  listedSessions.clear();
  byId("sessions").replaceChildren();
  delete byId("sessions").dataset.snapshot;
  renderRecordings();
  for (const fold of outputPanels.keys()) removeOutput(fold);
  for (const id of ["terminal-commands", "commands"]) commandEntries(id, []);
  byId("dashboard").hidden = true;
  byId("dashboard-nav").hidden = true;
  byId("session-placeholder").hidden = false;
  byId("refresh").hidden = true;
  byId("sign-out").hidden = true;
  byId("passkey-offer").hidden = true;
  byId("unlock").hidden = false;
  byId("connection").dataset.state = "locked";
  label("connection", "Locked");
  label("unlock-error", message);
  byId("code-input").focus();
}

function connect() {
  if (!key) return;
  byId("sign-in").disabled = true;
  label("connection", "Connecting…");
  byId("connection").dataset.state = "pending";
  socket?.close();
  const connection = new WebSocket(`${location.origin.replace("http", "ws")}/api/events?commands=${feedLimit}&runs=${Number(feedRuns)}`);
  socket = connection;
  connection.addEventListener("open", () => {
    if (socket === connection && key) connection.send(key);
  });
  connection.addEventListener("message", ({ data }) => {
    if (socket !== connection || !key) return;
    const { manage, report, error, control: leave, enrol, delete: deleting } = JSON.parse(data);
    // Leave to register a passkey, under the name its code gave it; the offer stands in for it,
    // and goes with it.
    if (!enrol) byId("passkey-offer").hidden = true;
    byId("enrol").hidden = !enrol || !byId("passkey-offer").hidden;
    if (enrol) byId("enrol-button").textContent = `Register a passkey “${enrol}”`;
    socketDelay = 1000;
    manageRetention = manage;
    control = leave ?? null;
    mayDelete = deleting === true;
    showDelete();
    // This report carries the number the next send must name.
    if (!sending) byId("send-button").disabled = false;
    showControl();
    if (byId("dashboard").hidden) {
      byId("unlock").hidden = true;
      byId("dashboard").hidden = false;
      byId("dashboard-nav").hidden = false;
      byId("search-query").value = "";
      showView(focusAfterSignIn);
      try { restore = sessionStorage.getItem(openKey); } catch {}
      renderViewing();
      setDrawer(drawerPreferred(), false);
      focusAfterSignIn = false;
      byId("refresh").hidden = false;
      byId("sign-out").hidden = false;
    }
    showConnection(error);
    if (!report) return;
    // Preserve a retention write and any open replay across stream updates.
    if (busy) delete report.storage;
    render(report);
    // Only history reports resolve a live terminal's managed recording.
    if (restore && report.history) {
      // Earlier builds stored the sessions in view: one as plain text, then a list of them.
      let saved = restore;
      try { saved = JSON.parse(restore); } catch {}
      if (typeof saved !== "object" || saved === null || Array.isArray(saved)) saved = { follow: [saved].flat(), viewing: "follow" };
      restore = null;
      // Those followed are noted, to be loaded when they are next in view; the one picked is opened.
      for (const recording of [saved.follow].flat().filter(key => typeof key === "string")) {
        const live = activeRecording(recording);
        if (!inSet("follow", recording)) sets.follow.push(terminalFor(live?.recording ?? recording, live ? `pts${live.tty}` : `Recorded …${recording.slice(-6)}`, Boolean(live)));
      }
      if (typeof saved.peek === "string") openSession(saved.peek, false);
      if (saved.viewing === "follow") switchView("follow");
      else remember();
      markSession();
    }
    if (report.history) refreshDetails();
  });
  connection.addEventListener("close", ({ code }) => {
    if (socket !== connection || !key) return;
    // What started and stopped while no reports came was never seen live: nothing is kept until they have run a while again.
    reportsSince = null;
    if (code === 1008) return lock("The session expired. Sign in again.");
    label("connection", "Reconnecting…");
    byId("connection").dataset.state = "pending";
    byId("limit-fields").disabled = true;
    reconnect = setTimeout(connect, socketDelay);
    socketDelay = Math.min(socketDelay * 2, 15000);
  });
}

function replayPath(recording) {
  return `/api/replay/${recording.split("/").map(encodeURIComponent).join("/")}`;
}

// An ended session's cast no longer changes, so once one has arrived whole its replay and its
// commands' outputs share it, kept through a change of view. It is kept only when the listing has
// the session ended half a minute before the server answered, and this page, hearing reports for
// longer than that, has not known it live for half a minute: a listing can be older than the
// session's last write, and a managed session's own copy lags its terminal by seconds.
function castLive(recording) {
  return activeRecording(recording) || openRuns.has(recording)
    || [...sets.peek, ...sets.follow].some(terminal => terminal.recording === recording && liveTerminals.has(terminal.id));
}

// Quiet as of when the cast was asked for: a stop learnt while it was coming is too late.
function castFinal(recording, served, asked) {
  const ended = recordingRows.find(row => row.recording === recording)?.ended_ms;
  const quiet = reportsSince != null && asked - Math.max(reportsSince, liveSeen.get(recording) ?? 0) > 30000;
  return ended != null && served - ended > 30000 && quiet && !castLive(recording);
}

// A kept cast serves while its session stays ended and listed: a recording deleted or hidden goes
// back to the server, which decides. Timing was settled when it was kept, so no clock is read here.
function castKept(recording) {
  const path = replayPath(recording);
  const kept = casts.get(path);
  if (!kept) return null;
  const row = recordingRows.find(row => row.recording === recording);
  if (row && !castLive(recording) && row.bytes === kept.bytes && row.ended_ms === kept.ended_ms) return kept;
  casts.delete(path);
  return null;
}

async function castText(recording, signal) {
  const path = replayPath(recording);
  const kept = castKept(recording);
  casts.delete(path);
  if (kept) {
    casts.set(path, kept);
    return kept;
  }
  const asked = key;
  const sent = Date.now();
  const { bytes, ended_ms } = recordingRows.find(row => row.recording === recording) ?? {};
  const response = await fetch(path, { headers: { "X-Ttx-Access": key }, signal, cache: "no-store" });
  if (!response.ok) throw Object.assign(new Error(await response.text() || `HTTP ${response.status}`), { status: response.status });
  const cast = { text: await response.text(), date: Date.parse(response.headers.get("Date")), bytes, ended_ms };
  // Kept by the server's clock, which stamped the end: a viewer's fast clock would keep a lagging copy.
  if (asked !== key || cast.text.length > castRoom || !castFinal(recording, cast.date, sent)) return cast;
  casts.set(path, cast);
  // The least recently wanted go first once the kept casts pass their room.
  let total = 0;
  for (const { text } of casts.values()) total += text.length;
  for (const [name, { text }] of casts) {
    if (total <= castRoom || name === path) break;
    casts.delete(name);
    total -= text.length;
  }
  return cast;
}

// Retention can take an ended recording while its player is still mounted.
function invalidateReplay(recording, reason) {
  casts.delete(replayPath(recording));
  discardMeasurement(recording);
  const state = replays.get(recording);
  if (!state || state.live || state.following || state.shell) return;
  haltReplay(state);
  const { box, tab } = state;
  const failed = { recording, box, tab, failed: true, note: reason, abort: new AbortController(), fetched: Date.now() };
  replays.set(recording, failed);
  if (replay === state) focusReplay(recording);
}

// Move the docked replay to a wall-clock moment, loading the session's cast when it is missing or older.
function showInReplay(recording, ms, play = false, row = null, fresh = true) {
  // A run has nothing to replay.
  if (recording.startsWith("runs/")) return;
  // Asked to play, the replay comes out; only seeking to a command leaves it where it is.
  if (!replayDock.pinned && !replayDock.open) {
    if (!play) {
      const tab = replayShell(recording);
      Object.assign(tab, { at: ms, row });
      focusReplay(recording);
      return;
    }
    setReplay({ open: true, explicit: true });
  }
  const state = replays.get(recording);
  // Reading a command's output does not leave a live view; asking to play does.
  if (state?.live && !play) return focusReplay(recording);
  // A live recording may have grown and an ended one may have lost segments.
  const listing = listedSessions.get(recording);
  const changed = state?.bytes != null && listing && (listing.bytes !== state.bytes || listing.ended_ms !== state.ended_ms);
  if (state && !changed && !state.shell && !state.following && (ms === null || ms <= state.fetched) && !(fresh && play && activeRecording(recording))) {
    focusReplay(recording);
    if (state.player) return seekReplay(state, ms, play, row);
    if (!state.failed && !state.empty) {
      Object.assign(state, { at: ms ?? state.at, play: state.play || play, row: row ?? state.row });
      return;
    }
    // A failed load is retried only when asked to play, since it may have streamed the size limit.
    if (!play) return;
  }
  return loadReplay(recording, ms, play, row);
}

// The environment the session in front started with, as its recording has it.
function showEnvironment() {
  for (const panel of outputPanels.values()) showFacts(panel);
  const box = byId("environment");
  const env = replay?.env;
  // Nothing is said until the recording has been read, and then it says if there is none.
  box.hidden = !replay || env === undefined;
  if (box.hidden) return byId("environment-list").replaceChildren();
  const names = Object.keys(env ?? {}).sort();
  label("environment-summary", names.length ? `Environment · ${count(names.length, "variable")}` : "Environment was not recorded for this session");
  byId("environment-list").replaceChildren(...names.flatMap(name => [
    Object.assign(document.createElement("dt"), { textContent: name }),
    Object.assign(document.createElement("dd"), { textContent: env[name] }),
  ]));
}

// An environment learnt after the terminal first spoke comes as an event of its own kind, not in the
// header. It is taken out of the cast, which the player would not know what to do with.
function lateEnvironment(lines) {
  const at = lines.findIndex(line => /^\[[^,]*,\s*"e"/.test(line));
  if (at < 0) return null;
  const [line] = lines.splice(at, 1);
  return Object.fromEntries(JSON.parse(line)[2].split("\n").map(entry => {
    const cut = entry.indexOf("=");
    return [entry.slice(0, cut), entry.slice(cut + 1)];
  }));
}

function updateReplayControls() {
  const button = byId("replay-live");
  const terminal = activeRecording(replay?.recording);
  button.hidden = !replay || (!replay.live && (!terminal || terminal.paused));
  button.setAttribute("aria-pressed", String(Boolean(replay?.live)));
  byId("terminal-replay").hidden = Boolean(replay?.empty && button.hidden);
  byId("stream-play").hidden = Boolean(replay?.empty && watched.length === 1);
}

// Bring one session's replay to the front. The others pause where they are.
function focusReplay(recording) {
  for (const [name, state] of replays) {
    const front = name === recording;
    if (!front && !state.box.hidden) {
      state.player?.pause();
      clearInterval(state.watch);
      state.watch = null;
    }
    if (front && !byId("replay").inert && state.poll && !state.watch) state.watch = setInterval(state.poll, 400);
    state.box.hidden = !front;
    state.tab.setAttribute("aria-pressed", String(front));
  }
  replay = replays.get(recording) ?? null;
  label("replay-status", replay?.note ?? "");
  updateReplayControls();
  showEnvironment();
  if (!replay) markPlaying(null);
}

// A replay's status shows while it is the one in front.
function replayNote(state, note) {
  state.note = [note, state.interruptions].filter(Boolean).join(" · ");
  if (replay === state) label("replay-status", state.note);
}

// Bring a session's replay to the front, fetching it if it has only its tab so far.
function wantReplay(recording) {
  return replays.get(recording)?.shell ? showInReplay(recording, null) : focusReplay(recording);
}

// A session's tab and player box, made once and kept through reloads of its cast.
function replayShell(recording) {
  const known = replays.get(recording);
  if (known) return known;
  const box = Object.assign(document.createElement("div"), { className: "player-box", hidden: true });
  const tab = Object.assign(button(labelOf(recording) ?? watched.find(terminal => terminal.recording === recording)?.title ?? recording, () => {
    stopStream();
    wantReplay(recording);
  }), { className: "" });
  tab.setAttribute("aria-pressed", "false");
  byId("player-frame").append(box);
  byId("replay-tabs").append(tab);
  stretch.observe(box);
  const shell = { recording, box, tab, shell: true, abort: new AbortController() };
  replays.set(recording, shell);
  return shell;
}

// Stop a replay's fetch and player, leaving its tab and box.
function haltReplay(state) {
  state.abort.abort();
  state.socket?.close();
  clearInterval(state.watch);
  state.player?.dispose();
  if (state.terminal) stretch.unobserve(state.terminal);
  state.box.replaceChildren();
}

// The player and its styles come with the first replay, not with the page: most views never
// play one. Its styles go ahead of the dashboard's, which override them.
let playerLoad = null;
function loadPlayer() {
  if (playerLoad) return playerLoad;
  const load = element => new Promise((resolve, reject) => {
    element.onload = resolve;
    element.onerror = () => reject(new Error("The replay player could not be loaded."));
  });
  const css = Object.assign(document.createElement("link"), { rel: "stylesheet", href: "/player.css" });
  const js = Object.assign(document.createElement("script"), { src: "/player.js" });
  document.querySelector('link[href="/dashboard.css"]').before(css);
  document.head.append(js);
  playerLoad = Promise.all([load(css), load(js)]).catch(error => {
    css.remove();
    js.remove();
    playerLoad = null;
    throw error;
  });
  // Whoever awaits it hears of a failure; one that gave up first does not leave it unhandled.
  playerLoad.catch(() => {});
  return playerLoad;
}

function loadReplay(recording, at, play, row) {
  const { box, tab } = replayShell(recording);
  haltReplay(replays.get(recording));
  const current = { recording, at, play, row, box, tab, abort: new AbortController(), fetched: Date.now() };
  replays.set(recording, current);
  focusReplay(recording);
  replayNote(current, "Loading retained recording…");
  return current.ready = fillReplay(current);
}

async function fillReplay(current) {
  const { recording, box } = current;
  try {
    const player = loadPlayer();
    const cast = await castText(recording, current.abort.signal).catch(error => {
      if (error.status === 429) throw new Error("Another replay is still loading. Use Play from start to retry.");
      if (error.status) throw error;
      throw new Error("Replay could not finish loading. Retry or stream large recordings with ttx store export.");
    });
    if (replays.get(recording) !== current) return;
    // Command times come from the server, so staleness is judged on its clock.
    current.fetched = cast.date || current.fetched;
    current.bytes = cast.bytes;
    current.ended_ms = cast.ended_ms;
    const lines = cast.text.split(/(?<=\n)/);
    const header = JSON.parse(lines[0]);
    current.base = header.ttx_start_ms != null ? header.ttx_start_ms / 1000 : header.timestamp;
    current.precise = header.ttx_start_ms != null;
    current.env = header.env ?? lateEnvironment(lines);
    if (replay === current) showEnvironment();
    // Repeat the player's idle compression so cast moments map onto its timeline.
    current.times = [];
    current.cuts = [];
    current.starts = [];
    const marks = current.marks = [];
    let previous = 0;
    let trimmed = 0;
    let output = false;
    const scan = { prefix: "" };
    const interruptions = Transcript.interruptions();
    for (const line of lines.slice(1)) {
      const time = parseFloat(line.slice(1));
      if (Number.isNaN(time)) continue;
      trimmed += Math.max(0, time - previous - idle);
      previous = time;
      if (current.firstText == null && /^\[[^,]*,\s*"o"/.test(line)) {
        const data = JSON.parse(line)[2];
        output ||= Boolean(data);
        const frame = scan.prefix + data;
        if (Transcript.visible(plainText(frame))) current.firstText = time - trimmed;
        else if (data) scan.blank = Transcript.blankReason(frame, scan);
      }
      if (line.includes("]133;C")) current.starts.push(current.times.length);
      current.times.push(time);
      current.cuts.push(trimmed);
      if (/^\[[^,]*,\s*"m"/.test(line)) {
        const marker = JSON.parse(line)[2];
        interruptions.add(marker);
        marks.push([time - trimmed, marker, null]);
      }
    }
    current.blank = scan.blank;
    current.interruptions = interruptions.summary();

    // A valid capture can contain only metadata. The player rejects an eventless cast.
    if (!output) {
      current.empty = true;
      if (replay === current) updateReplayControls();
      return replayNote(current, Transcript.noOutput(Boolean(castLive(recording))));
    }

    // Passing markers drops the cast's own, so they are merged with one per loaded command.
    for (const item of tapeRows()) {
      const time = item.recording === recording ? castTime(current, item.started_ms) : null;
      if (time !== null) marks.push([time, item.command ?? "", invocation(item)]);
    }
    // Every command the shell marked gets a point, whether or not its row is loaded.
    const claimed = new Set(marks.map(mark => mark[0]));
    for (const index of current.starts) {
      const time = Math.max(0, current.times[index] - current.cuts[index] - .001);
      if (!claimed.has(time)) marks.push([time, "command", null]);
    }
    marks.sort((a, b) => a[0] - b[0]);
    await player;
    if (replays.get(recording) !== current) return;
    current.player = AsciinemaPlayer.create({ data: new Response(new Blob(lines)) }, box, {
      controls: true, fit: false, terminalFontSize: "1em", terminalFontFamily: termFont(), idleTimeLimit: idle, markers: marks.map(([time, name]) => [time, name]),
    });
    current.terminal = box.querySelector(".ap-player");
    if (current.terminal) stretch.observe(current.terminal);
    // Follow the replay wherever it is played or dragged to, and show its command in the list.
    // Rows loaded since the replay opened are placed as they are first seen.
    const placed = new Map();
    current.poll = async () => {
      if (replay !== current || current.abort.signal.aborted) return;
      const time = await current.player.getCurrentTime();
      if (replay !== current || current.abort.signal.aborted) return;
      let at = null;
      for (const item of tapeRows()) {
        const row = invocation(item);
        if (!placed.has(row)) placed.set(row, item.recording === recording ? castTime(current, item.started_ms) : null);
        const start = placed.get(row);
        // Commands that share a moment keep the one the viewer chose.
        if (start !== null && start <= time + .01 && (!at || start > at[0] || (start === at[0] && row === current.chosen))) at = [start, row];
      }
      if (at) markPlaying(at[1]);
    };
    if (replay === current) current.watch = setInterval(current.poll, 400);
    replayNote(current, "");
    await seekReplay(current, current.at ?? 0, current.play, current.row);
  } catch (error) {
    if (replays.get(recording) !== current) return;
    clearInterval(current.watch);
    current.player?.dispose();
    current.player = null;
    current.failed = true;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    if (error.status === 404 || error.status === 410) discardMeasurement(recording);
    replayNote(current, error.message);
  }
}

// How much of a session's earlier output a live view draws before following it.
// shortcut: the screen is rebuilt from this tail alone, so state set earlier (colours, an
// alternate screen) can be missing until the terminal redraws, and the whole cast is fetched
// to find it, so a session past the replay limit cannot be joined. The join is by matching
// text, which repeats or drops a little when the same output recurs at the seam. Upgrade
// when ttxd can export from a position and say where its live stream begins.
const liveTail = 512 << 10;

// The length of the longest end of `past` that `next` begins with.
function overlap(past, next) {
  const text = `${next}￿${past.slice(-next.length)}`;
  const reach = new Int32Array(text.length);
  for (let at = 1, same = 0; at < text.length; at++) {
    while (same && text[at] !== text[same]) same = reach[same - 1];
    if (text[at] === text[same]) same++;
    reach[at] = same;
  }
  return reach.at(-1) ?? 0;
}

// Follow a running session as it is written: its recent output, then each byte as it arrives.
function showLive(recording) {
  const terminal = activeRecording(recording);
  const { box, tab } = replayShell(recording);
  if (!terminal) {
    focusReplay(recording);
    return label("replay-status", "This session is not running now. Its replay is still available.");
  }
  haltReplay(replays.get(recording));
  const current = { recording, box, tab, abort: new AbortController(), fetched: Date.now(), following: true, live: true };
  replays.set(recording, current);
  stopStream();
  focusReplay(recording);
  replayNote(current, "Joining the live session…");
  const socket = current.socket = new WebSocket(`${location.origin.replace("http", "ws")}/api/live/${terminal.recording}`);
  socket.binaryType = "arraybuffer";
  const decoder = new TextDecoder();
  // Output that arrives before the retained part is drawn waits here.
  let waiting = "";
  let feed = null;
  let following;
  const subscribed = new Promise(resolve => following = resolve);
  socket.addEventListener("open", () => socket.send(key));
  socket.addEventListener("message", event => {
    // The one text message says the daemon is now passing on everything the terminal writes.
    if (typeof event.data === "string") return following();
    const text = decoder.decode(event.data, { stream: true });
    if (feed) feed(text); else waiting += text;
  });
  socket.addEventListener("close", event => {
    if (replays.get(recording) !== current) return;
    current.live = false;
    if (!current.player) current.abort.abort();
    if (replay === current) updateReplayControls();
    if (!current.failed) replayNote(current, `Live view ended. ${event.reason || "The connection closed."}`);
  });
  current.ready = (async () => {
    try {
      const player = loadPlayer();
      // The daemon writes a recording out every second: wait for what preceded the stream.
      await subscribed;
      await new Promise(resolve => setTimeout(resolve, 1200));
      // The same capture the socket follows: a managed session's own copy lags it by seconds.
      const response = await fetch(replayPath(terminal.recording), {
        headers: { "X-Ttx-Access": key }, signal: current.abort.signal, cache: "no-store",
      });
      if (!response.ok) throw new Error(await response.text() || `HTTP ${response.status}`);
      const lines = (await response.text()).split("\n");
      if (replays.get(recording) !== current) return;
      const header = JSON.parse(lines[0]);
      current.env = header.env ?? lateEnvironment(lines);
      if (replay === current) showEnvironment();
      let [cols, rows] = [header.width, header.height];
      let past = "";
      for (const line of lines.slice(1)) {
        if (!line) continue;
        const [, kind, data] = JSON.parse(line);
        if (kind === "o") past += data;
        else if (kind === "r") [cols, rows] = data.split("x").map(Number);
      }
      await player;
      if (replays.get(recording) !== current) return;
      current.player = AsciinemaPlayer.create(({ dispatch }) => ({
        init() {
          // What the socket already delivered may also be at the end of the retained part.
          const fresh = waiting.slice(overlap(past, waiting));
          if (past.length > liveTail) {
            const line = past.indexOf("\n", past.length - liveTail);
            past = `\u001bc${line < 0 ? clip(past, liveTail, true) : past.slice(line + 1)}`;
          }
          dispatch("reset", { size: { cols, rows } });
          dispatch("output", past + fresh);
          feed = text => dispatch("output", text);
        },
        play() {
          dispatch("play");
          dispatch("playing");
          return true;
        },
        stop() {},
        getTiming: () => ({ time: null, rate: 0 }),
      }), box, { controls: false, fit: false, terminalFontSize: "1em", terminalFontFamily: termFont(), autoPlay: true });
      current.terminal = box.querySelector(".ap-player");
      if (current.terminal) stretch.observe(current.terminal);
      if (current.live) replayNote(current, "Live");
    } catch (error) {
      if (replays.get(recording) !== current || error.name === "AbortError") return;
      current.failed = true;
      socket.close();
      replayNote(current, error.message);
    }
  })();
}

// Player seconds for a wall-clock moment, or null when the cast does not cover it.
function castTime(state, ms) {
  const { base, times, cuts, starts, precise } = state;
  const target = ms / 1000 - base;
  const slack = precise ? .05 : clockLate;
  state.exactSeek = false;
  if (!base || !times.length || target < -.05 || target > times.at(-1) + slack) return null;
  // Use the nearest shell mark. The old seconds-only origin is approximate.
  let event = -1;
  let distance = slack;
  for (const index of starts) {
    const delta = times[index] - target;
    if (delta > .05) break;
    if (Math.abs(delta) <= distance) {
      event = index;
      distance = Math.abs(delta);
    }
  }
  state.exactSeek = precise && event >= 0;
  const late = target + .05;
  if (event < 0) {
    // No mark: aim two seconds early and take the last event before that.
    let high = times.length;
    event = 0;
    while (event < high) {
      const middle = (event + high) >> 1;
      if (times[middle] <= late - 2) event = middle + 1;
      else high = middle;
    }
    if (event === times.length) return times[event - 1] - cuts[event - 1];
  }
  // Stop just short of the event, so the prompt is drawn and the command's output is not.
  return Math.max(0, times[event] - cuts[event] - .001);
}

async function seekReplay(state, ms, play, row = null) {
  const { player } = state;
  const time = ms === 0 ? 0 : ms === null ? null : castTime(state, ms);
  if (ms && time === null) return replayNote(state, "The retained recording does not cover this moment.");
  replayNote(state, [
    state.firstText == null && state.blank ? state.blank + " Choose Raw under All output." : "",
    ms && !state.exactSeek ? "Approximate position · no matching shell marker." : "",
  ].filter(Boolean).join(" "));
  if (time !== null || !play) {
    // The player trims idle time in milliseconds. Aim a microsecond past the first
    // visible event so rounding cannot leave a paused preview on the blank frame.
    const first = state.firstText == null ? 0 : state.firstText + .000001;
    await player.seek(play ? time : Math.max(time ?? 0, first));
    if (time === null) return;
    state.chosen = row;
    if (replay === state) markPlaying(row);
  }
  // Only the replay in front plays.
  if (play && replay === state && state.player === player) await player.play();
}

function stopStream() {
  streaming = null;
  label("stream-play", "Play commands");
}

// Play the listed commands in order, oldest first, each in its own session's replay.
async function playStream() {
  if (streaming) {
    stopStream();
    return replay?.player?.pause();
  }
  const token = streaming = {};
  label("stream-play", "Stop commands");
  for (const item of tapeRows().toReversed()) {
    // Anything the viewer does to the replays or the sessions ends the run before it acts again.
    if (streaming !== token) return;
    // A session that left the view, or whose replay failed, is passed over.
    if (!watched.some(terminal => terminal.recording === item.recording) || replays.get(item.recording)?.failed) continue;
    await showInReplay(item.recording, item.started_ms, true, invocation(item), false);
    await replays.get(item.recording)?.ready;
    const state = replays.get(item.recording);
    if (streaming !== token) return;
    if (!state?.player) continue;
    const player = state.player;
    const start = await player.getCurrentTime();
    if (streaming !== token || replay !== state || state.player !== player) return;
    // Its turn ends at this session's next command, or shortly after its own end.
    const end = Math.min(state.marks.find(mark => mark[0] > start + .01)?.[0] ?? Infinity,
      start + (item.ended_ms == null ? 5 : (item.ended_ms - item.started_ms) / 1000 + 1));
    // A replay the viewer paused, or one that ran out, stops advancing: move on.
    for (let still = 0, last = start; streaming === token && replay === state && still < 6;) {
      await new Promise(resolve => setTimeout(resolve, 250));
      if (streaming !== token || replay !== state || state.player !== player) return;
      const time = await player.getCurrentTime();
      if (time >= end) break;
      still = time === last ? still + 1 : 0;
      last = time;
    }
  }
  if (streaming !== token) return;
  stopStream();
  replay?.player?.pause();
}

function markPlaying(key) {
  for (const row of byId("terminal-commands").children) {
    if (!key || row.dataset.invocation !== key) row.removeAttribute("aria-current");
    else if (!row.hasAttribute("aria-current")) {
      row.setAttribute("aria-current", "true");
      row.scrollIntoView({ block: "nearest" });
    }
  }
}

// The player keeps the terminal's shape, which leaves a short wide pane mostly empty.
// Stretch it sideways so the terminal always spans the pane.
// The replay slides in over the page from the right, or is pinned beside the commands. Which, and
// whether it is out, are the viewer's own and stay in this browser.
let replayDock = { pinned: false, open: false };
try { replayDock = { ...replayDock, ...JSON.parse(localStorage.getItem("ttx-replay-dock")) }; } catch {}
function setReplay({ explicit = false, ...change } = {}) {
  const opening = !replayDock.pinned && !replayDock.open;
  replayDock = { ...replayDock, ...change };
  try { localStorage.setItem("ttx-replay-dock", JSON.stringify(replayDock)); } catch {}
  const pane = byId("replay"), toggle = byId("replay-toggle"), { pinned, open } = replayDock;
  const inside = pane.contains(document.activeElement);
  pane.toggleAttribute("data-overlay", !pinned);
  pane.toggleAttribute("data-open", !pinned && open);
  pane.inert = !pinned && !open;
  byId("replay-pin").setAttribute("aria-pressed", String(pinned));
  byId("replay-hide").hidden = pinned;
  // Its size is the viewer's to set only where it shares the page.
  for (const el of document.querySelectorAll(".replay-size")) el.hidden = !pinned;
  // A run has nothing to replay: with only runs open, the replay is not offered.
  const bare = watched.length > 0 && watched.every(terminal => terminal.recording?.startsWith("runs/"));
  toggle.hidden = pinned || open || bare;
  byId("replay-open").hidden = pane.hidden = bare;
  toggle.setAttribute("aria-expanded", String(open));
  if (inside && pane.inert) toggle.focus({ preventScroll: true });
  if (pane.inert) {
    stopStream();
    if (replay && !replay.shell) {
      const { recording, box, tab, env } = replay;
      haltReplay(replay);
      replay = { recording, box, tab, env, shell: true, abort: new AbortController() };
      replays.set(recording, replay);
    }
    markPlaying(null);
  } else if (opening && replay?.shell && !explicit) {
    showInReplay(replay.recording, replay.at ?? null, false, replay.row);
  }
  fitReplay();
}

// A replay is drawn in its terminal's own proportions at a reading size, and its pane is only
// as large as that takes. With less room than that the text shrinks, so the whole terminal and
// the player's controls under it are always in view. Pinned, the room is the viewer's share of
// the window; out over the page it is nearly all of it.
const [READ, SMALL] = [15, 5];
function fitReplay() {
  const body = document.querySelector(".session-body"), pane = byId("replay"), frame = byId("player-frame");
  const box = frame.querySelector(".player-box:not([hidden])"), terminal = box?.querySelector(".ap-term");
  if (!terminal?.offsetWidth) return void (pane.style.inlineSize = "");
  // Slid over the page it has the window to measure against, and all of a narrow one.
  const overlay = pane.hasAttribute("data-overlay");
  const row = overlay || getComputedStyle(body).flexDirection === "row";
  const share = overlay ? (matchMedia("(max-width: 56rem)").matches ? 1 : .92) : Number(body.style.getPropertyValue("--share")) / 100;
  const room = overlay ? { clientWidth: innerWidth, clientHeight: pane.offsetHeight } : body;
  const size = parseFloat(getComputedStyle(box).fontSize);
  const [besideW, besideH] = [pane.offsetWidth - frame.clientWidth, pane.offsetHeight - frame.clientHeight];
  const wide = room.clientWidth * (row ? share : 1) - besideW;
  const tall = room.clientHeight * (row ? 1 : share) - besideH;
  const termWidth = terminal.offsetWidth;
  const termHeight = terminal.offsetHeight;
  const next = Math.max(SMALL, Math.min(READ, size * wide / termWidth, size * tall / termHeight));
  const scaledWidth = Math.abs(next - size) > .05 ? (box.style.fontSize = `${next}px`, termWidth * next / size) : termWidth;
  pane.style.inlineSize = row ? `${Math.min(room.clientWidth * share, scaledWidth + besideW + 1)}px` : "";
}
let fitReplayRaf = 0;
function scheduleFitReplay() {
  if (!fitReplayRaf) fitReplayRaf = requestAnimationFrame(() => { fitReplayRaf = 0; fitReplay(); });
}
const stretch = new ResizeObserver(scheduleFitReplay);
stretch.observe(document.querySelector(".session-body"));
addEventListener("resize", scheduleFitReplay);

// The replay measures and draws with the page's own terminal font, so a prompt's glyphs match the outputs.
const termFont = () => getComputedStyle(document.documentElement).getPropertyValue("--mono").trim();

// The most of the view the replay may take is the viewer's own, so it stays in this browser.
function replayView(share) {
  let view = 45;
  try { view = share ?? JSON.parse(localStorage.getItem("ttx-replay-most")).share; } catch { view = share ?? 45; }
  view = Math.min(85, Math.max(15, Number(view) || 45));
  try { localStorage.setItem("ttx-replay-most", JSON.stringify({ share: view })); } catch {}
  document.querySelector(".session-body").style.setProperty("--share", view);
  byId("replay-share").value = view;
  fitReplay();
  return view;
}

function stopReplay(recording) {
  const state = replays.get(recording);
  if (!state) return;
  haltReplay(state);
  stretch.unobserve(state.box);
  state.box.remove();
  state.tab.remove();
  replays.delete(recording);
  if (replay === state) wantReplay(replays.keys().next().value);
}

// What a security key signs and returns is bytes; they travel as unpadded URL-safe base64.
const bytesOut = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const bytesIn = text => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), char => char.charCodeAt(0));
const posted = body => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

// Offer the security key where this dashboard has any registered and the browser can use one.
// The command a first sign-in asks for, built from what it should be allowed: only values that
// pass the same shapes the command accepts go in, so what is copied always runs.
function codeCommand() {
  const parts = ["ttx", "dashboard", "code"];
  const notes = [];
  const del = byId("opt-delete").checked;
  byId("opt-manage").disabled = del;
  if (del) parts.push("--delete");
  else if (byId("opt-manage").checked) parts.push("--manage-retention");
  const tty = byId("opt-control-tty");
  const terminal = tty.value.trim();
  const goodTty = /^pts\d{1,6}$/.test(terminal) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(terminal);
  tty.setAttribute("aria-invalid", byId("opt-control").checked && !goodTty ? "true" : "false");
  if (byId("opt-control").checked) {
    if (goodTty) parts.push("--control", terminal);
    else notes.push("Enter a terminal such as pts3 or its recording ID.");
  }
  const named = byId("opt-enroll-name");
  const name = named.value.trim();
  const goodName = /^[a-z0-9][a-z0-9-]{0,31}$/.test(name);
  named.setAttribute("aria-invalid", byId("opt-enroll").checked && !goodName ? "true" : "false");
  if (byId("opt-enroll").checked) {
    if (goodName) parts.push("--enroll", name);
    else notes.push("Use 1–32 lowercase letters, digits or hyphens. Start with a letter or digit.");
  }
  if (byId("opt-no-open").checked) parts.push("--no-open");
  const typing = byId("opt-control").checked;
  label("code-scope", [del ? "Manage & delete" : byId("opt-manage").checked ? "Manage" : typing ? "" : "Read only",
    typing ? "Terminal typing" : "", byId("opt-enroll").checked ? "Named passkey" : ""].filter(Boolean).join(" · "));
  byId("copy-code-command").disabled = notes.length > 0;
  byId("code-command").textContent = parts.join(" ");
  label("code-command-note", notes.join(" "));
}

for (const id of ["opt-manage", "opt-delete", "opt-control", "opt-control-tty", "opt-enroll", "opt-enroll-name", "opt-no-open"]) {
  byId(id).addEventListener("input", codeCommand);
}
// Typing a terminal or a name means wanting it.
for (const [field, box] of [["opt-control-tty", "opt-control"], ["opt-enroll-name", "opt-enroll"]]) {
  byId(field).addEventListener("input", () => {
    byId(box).checked = byId(field).value.trim() !== "";
    codeCommand();
  });
}
byId("copy-code-command").addEventListener("click", (e) => copy(e.currentTarget, byId("code-command").textContent));
codeCommand();

// Both ways in are always shown. With a passkey saved, it leads; on first use the code leads and the
// passkey button says why it cannot be used yet.
function showKeyPath(usable, note) {
  byId("unlock").classList.toggle("first-time", !usable);
  byId("key-sign-in").disabled = !usable;
  byId("key-sign-in").classList.toggle("secondary", !usable);
  byId("sign-in").classList.toggle("secondary", usable);
  label("passkey-note", note);
}

async function offerKey() {
  if (!window.PublicKeyCredential) {
    showKeyPath(false, "This browser cannot use passkeys: sign in with a code.");
    return;
  }
  try {
    const saved = (await api("/api/passkey/begin", { method: "POST" })).credentials.length > 0;
    showKeyPath(saved, saved
      ? "Use the passkey you saved for this dashboard."
      : "No passkey is saved for this dashboard yet: register with a code first.");
  } catch {
    // A busy server says nothing about which keys there are: leave both paths as they were.
  }
}

byId("key-sign-in").addEventListener("click", async () => {
  if (key) return;
  label("unlock-error", "");
  try {
    const begin = await api("/api/passkey/begin", { method: "POST" });
    const used = await navigator.credentials.get({ publicKey: {
      challenge: bytesIn(begin.challenge), rpId: begin.host, userVerification: "preferred", timeout: 100000,
      allowCredentials: begin.credentials.map(id => ({ type: "public-key", id: bytesIn(id) })),
    } });
    const result = await api("/api/passkey/finish", posted({
      id: bytesOut(used.rawId), client: bytesOut(used.response.clientDataJSON),
      authenticator: bytesOut(used.response.authenticatorData), signature: bytesOut(used.response.signature),
    }));
    key = result.secret;
    focusAfterSignIn = true;
    try { sessionStorage.setItem(sessionKey, key); } catch {}
    connect();
  } catch (error) {
    label("unlock-error", error.name === "NotAllowedError" ? "The security key was not used." : error.message);
  }
});

async function enrolKey() {
  label("enrol-status", "");
  try {
    const begin = await api("/api/passkey/enrol/begin", { method: "POST" });
    const made = await navigator.credentials.create({ publicKey: {
      rp: { id: begin.host, name: "ttx dashboard" },
      user: { id: bytesIn(begin.user), name: begin.name, displayName: begin.name },
      challenge: bytesIn(begin.challenge), pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      // A key you hold, unless this dashboard also takes keys a password manager syncs.
      authenticatorSelection: begin.synced
        ? { residentKey: "discouraged", userVerification: "preferred" }
        : { authenticatorAttachment: "cross-platform", residentKey: "discouraged", userVerification: "preferred" },
      attestation: "none", timeout: 100000,
      excludeCredentials: begin.exclude.map(id => ({ type: "public-key", id: bytesIn(id) })),
    } });
    const kept = await api("/api/passkey/enrol", posted({
      client: bytesOut(made.response.clientDataJSON), authenticator: bytesOut(made.response.getAuthenticatorData()),
    }));
    label("enrol-status", `Registered ${kept.name}. Next time, sign in with it.`);
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("enrol-status", error.name === "NotAllowedError" || error.name === "InvalidStateError" ? "The passkey was not saved." : error.message);
  }
}

byId("enrol-button").addEventListener("click", enrolKey);

// Either answer hands over to the button that lasts while the leave does.
byId("offer-save").addEventListener("click", () => {
  byId("passkey-offer").hidden = true;
  byId("enrol").hidden = false;
  enrolKey();
});

byId("offer-skip").addEventListener("click", () => {
  byId("passkey-offer").hidden = true;
  byId("enrol").hidden = false;
});

byId("code-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (key) return;
  const start = byId("sign-in");
  start.disabled = true;
  label("unlock-error", "");
  try {
    const result = await api("/api/login", posted({ code: byId("code-input").value }));
    byId("code-input").value = "";
    // The first sign-in to a dashboard with no passkey yet is offered one for next time.
    byId("passkey-offer").hidden = !(result.offer && window.PublicKeyCredential);
    // Where the key may be kept: a password manager only where this dashboard takes synced keys.
    byId("offer-where").textContent = result.synced ? "Bitwarden or a security key will do." : "Use a security key.";
    key = result.secret;
    focusAfterSignIn = true;
    try { sessionStorage.setItem(sessionKey, key); } catch {}
    connect();
  } catch (error) {
    label("unlock-error", error.message);
  } finally {
    start.disabled = Boolean(key);
  }
});

byId("sign-out").addEventListener("click", async () => {
  try {
    await api("/api/logout", { method: "POST" });
    lock();
  } catch (error) {
    if (error.status === 401) return lock();
    label("report-error", error.message);
    byId("report-error").hidden = false;
  }
});

for (const { input } of limits) input.addEventListener("input", () => {
  dirty = true;
  byId("confirm").checked = false;
  label("save-result", "");
  controls();
});
byId("confirm").addEventListener("change", controls);
byId("reset").addEventListener("click", fill);
// The limits are read as a table until they are being changed: then each is a field in its place.
const editLimits = on => {
  byId("retention").toggleAttribute("data-editing", on);
  if (!on) fill();
  (on ? raw : byId("limits-edit")).focus();
};
byId("limits-edit").onclick = () => editLimits(true);
byId("limits-cancel").onclick = () => editLimits(false);
byId("refresh").addEventListener("click", refresh);
for (const control of byId("viewing").querySelectorAll("[data-view]")) control.onclick = () => switchView(control.dataset.view);
byId("back-latest").onclick = () => {
  closeSessions();
  byId("command-title").focus();
};
byId("browse-following").onclick = () => setDrawer(true);
byId("show-help").onclick = () => byId("help").showModal();
byId("stream-play").addEventListener("click", playStream);
window.addEventListener("hashchange", () => { if (!byId("dashboard").hidden) showView(true); });
for (const el of document.querySelectorAll(".filters button")) el.onclick = () => setFilter(el.dataset.filter);
// In the row menu a key picks its action and the arrows move; nothing reaches the page's own keys.
byId("row-menu").addEventListener("keydown", event => {
  if (event.key === "Escape" || event.key === "Tab") return;
  event.stopPropagation();
  const items = [...event.currentTarget.children];
  const picked = items.find(item => item.dataset.key === event.key);
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (picked) picked.click();
  else if (step) items[(items.indexOf(document.activeElement) + step + items.length) % items.length].focus();
  else return;
  event.preventDefault();
});

byId("key-expires").addEventListener("input", previewExpiry);
let extending = false;
byId("key-extend").addEventListener("submit", async event => {
  event.preventDefault();
  const item = openedKey;
  const ms = previewExpiry();
  if (!item || !manageRetention || Number.isNaN(ms) || extending) return;
  // Only later: an earlier expiry ends the key's tokens, which is the CLI's to do.
  if (Date.now() + ms <= item.expires_ms) return label("key-status", "The issuer already lives at least that long. Shortening one is done with ttx issuer extend.");
  if (!confirm(`Extend the issuer “${item.name}” to live until ${dayOf(Date.now() + ms)}?`)) return;
  label("key-status", "Extending…");
  extending = true;
  try {
    const reply = await api("/api/keys/extend", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // What was previewed and confirmed is what is sent, in the seconds the daemon counts in.
      body: JSON.stringify({ name: item.name, uid: item.owner_uid, expires: String(Math.floor(ms / 1000)) }),
    });
    await loadAccess();
    const again = accessData?.keys?.find?.(other => other.id === item.id);
    // A dialog closed meanwhile stays closed.
    if (again && byId("key-dialog").open) showKey(again);
    label("key-status", `It now lives until ${dayOf(reply.expires_ms)}.`);
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("key-status", error.message);
  } finally {
    extending = false;
  }
});
byId("tag-form").addEventListener("submit", event => {
  event.preventDefault();
  const tag = byId("tag-input").value.trim();
  byId("tag-input").value = "";
  if (!tag || !metaId || hasTag(metaId, tag)) return;
  // The two marks are tags too, and typed here they act as marks do.
  if (tag === HIDE || tag === HIGHLIGHT) mark(metaId, tag);
  else setTags(metaId, [...tagsOf(metaId), tag]);
});
for (const id of ["about-id", "about-key"]) byId(id).onclick = event => copy(event.currentTarget, event.currentTarget.dataset.label ?? event.currentTarget.textContent);
byId("copy-session-id").onclick = event => metaId && copy(event.currentTarget, metaId.split("/").at(-1));
byId("mark-highlight").onclick = () => metaId && mark(metaId, HIGHLIGHT);
byId("mark-hide").onclick = () => metaId && mark(metaId, HIDE);

byId("tags-export").onclick = () => download("ttx-browser-data.json", { tags: Object.fromEntries(tags), profiles });
byId("tags-import").onclick = () => byId("tags-file").click();
byId("tags-file").onchange = async event => {
  const [file] = event.target.files;
  event.target.value = "";
  if (!file) return;
  try {
    const read = JSON.parse(await file.text());
    if (!read?.tags && !read?.profiles) throw new Error("neither");
    if (read.tags) mergeTags(read.tags);
    if (read.profiles) mergeProfiles(read.profiles);
    label("tag-status", "Imported.");
  } catch {
    label("tag-status", "That file is not a ttx export.");
  }
};

// Moving by the keyboard. The page has up to three panes side by side: the cabinet, the main
// view and the replay. `h` and `l` go left and right between those that are open, and never open
// one; `j` and `k` go down and up the items of the pane the keyboard is in: the cabinet's
// sessions, or the main view's commands. `keyPane` is where the keyboard is, kept as the viewer
// moves, since a list dealt again can leave the keyboard nowhere.
let keyPane = "main";
let lastCommand = null;
document.addEventListener("focusin", ({ target }) => {
  const pane = target.closest?.("#drawer") ? "cabinet" : target.closest?.("#replay") ? "replay" : target.closest?.("main") ? "main" : null;
  if (pane) keyPane = pane;
  if (target.matches?.("summary.command-head")) lastCommand = target;
});
const openPanes = () => [
  ...(document.body.dataset.view === "session-list" && byId("drawer").hasAttribute("data-open") ? ["cabinet"] : []),
  "main",
  // Closed, the replay is still laid out, off to the side and out of reach.
  ...(!byId("replay").inert && byId("replay").checkVisibility() ? ["replay"] : []),
];
// The commands listed in the view that is showing, a metadata fold inside an open one not among them.
const commandRows = () => [...document.querySelectorAll(".tape summary.command-head")].filter(row => row.checkVisibility());
function focusPane(pane) {
  keyPane = pane;
  const rows = pane === "cabinet" ? stepRows() : pane === "main" ? commandRows() : [];
  const target = pane === "cabinet" ? rows[stepAt(rows)] ?? rows[0] ?? byId("recording-query")
    : pane === "main" ? (rows.includes(lastCommand) ? lastCommand : rows[0]) ?? [...document.querySelectorAll("main [tabindex='-1']")].find(el => el.checkVisibility())
    : byId("replay").querySelector(".ap-wrapper[tabindex], .ap-player[tabindex]") ?? [...byId("replay").querySelectorAll("button")].find(el => el.checkVisibility());
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest" });
}

// Stepping through the cabinet's sessions puts the keyboard on each at once, and selects the one
// come to rest on as a click would: held or pressed fast, only that one is opened, since each one
// opened asks the daemon for its commands. With the keyboard nowhere in the list, it starts at the top.
let stepping = null;
// The cabinet's sessions in the order listed, those in view only; and where among them the
// keyboard is: on a row or one of its buttons, else at the session selected.
const stepRows = () => [...document.querySelectorAll("#sessions .session-row, #recordings .session-row")].filter(row => row.checkVisibility());
function stepAt(rows) {
  const focused = rows.indexOf(document.activeElement.closest?.("#drawer li")?.querySelector(".session-row"));
  return focused >= 0 ? focused : rows.findIndex(row => row.hasAttribute("aria-current"));
}
function stepSession(by) {
  const rows = stepRows();
  if (!rows.length) return;
  const at = stepAt(rows);
  restOn(rows[at < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, at + by))]);
}
// Put the keyboard on a row and, once it has rested there, select its session.
function restOn(next) {
  next.focus({ preventScroll: true });
  next.scrollIntoView({ block: "nearest" });
  clearTimeout(stepping?.timer);
  stepping = { timer: setTimeout(() => {
    if (next.isConnected && document.activeElement === next && !byId("drawer").inert && !document.querySelector("dialog[open]")) next.click();
    stepping = null;
  }, 180) };
}

document.addEventListener("keydown", (event) => {
  const open = byId("drawer").hasAttribute("data-open");
  if (event.isComposing || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || byId("dashboard").hidden) return;
  if (event.key === "Escape") { clearTimeout(stepping?.timer); stepping = null; }
  if (event.key === "Escape" && event.target.closest?.("#drawer")) return setDrawer(false);
  // Single-key shortcuts never act from a field.
  if (event.target.matches?.("input, select, textarea")) return;
  if (event.key === "?") {
    event.preventDefault();
    return byId("help").open ? byId("help").close() : byId("help").showModal();
  }
  // Nor behind a dialog that is open over the page.
  if (document.querySelector("dialog[open]")) return;
  const sessions = document.body.dataset.view === "session-list";
  // A row's actions by their keys, without opening its menu: star, hide, name, follow, stop.
  // They act on the row the keyboard is on, else on the session selected. The keyboard then
  // rests on the row now in that place, so a list can be gone down marking as it goes.
  if (["s", "x", "n", "+", "-"].includes(event.key) && sessions && open) {
    const rows = stepRows();
    const at = stepAt(rows);
    const act = rows[at]?.closest("li").act?.(event.key);
    if (act) {
      event.preventDefault();
      act();
      if (event.key !== "n") {
        const left = stepRows();
        left[Math.min(at, left.length - 1)]?.focus({ preventScroll: true });
      }
      return;
    }
  }
  // Go between the session picked in the cabinet and those followed.
  if (event.key === "f" && sessions) {
    event.preventDefault();
    return switchView(viewing === "peek" ? "follow" : "peek");
  }
  if (event.key === "`" && sessions) {
    event.preventDefault();
    return setDrawer(!open);
  }
  // The replay's own key, where a session is open and the replay is not pinned in place.
  if ((event.key === "\\" || (event.key === "Escape" && event.target.closest?.("#replay"))) && !replayDock.pinned && !byId("terminal-detail").hidden) {
    event.preventDefault();
    return setReplay({ open: event.key === "\\" && !replayDock.open });
  }
  // Escape in the main view closes the session selected. Those followed are stopped with -.
  if (event.key === "Escape" && !event.repeat && sessions && viewing === "peek" && watched.length && !document.querySelector(":popover-open")) {
    event.preventDefault();
    return closeSessions();
  }
  if (event.key === "/") {
    event.preventDefault();
    go("history");
    byId("search-query").focus();
    return byId("search-query").select();
  }
  // Left and right between the panes that are open.
  const side = { h: -1, l: 1 }[event.key];
  if (side) {
    event.preventDefault();
    const panes = openPanes();
    const at = panes.includes(keyPane) ? panes.indexOf(keyPane) : panes.indexOf("main");
    return focusPane(panes[Math.max(0, Math.min(panes.length - 1, at + side))]);
  }
  // A command's fold opens with o and closes with c. Enter is left out of it: see below.
  if (event.key === "o" || event.key === "c") {
    const fold = document.activeElement.closest?.(".command-entry")?.querySelector(".command-fold");
    if (!fold) return;
    event.preventDefault();
    fold.open = event.key === "o";
    return;
  }
  // Down and up the items of the pane the keyboard is in.
  const step = { j: 1, k: -1 }[event.key];
  if (!step) return;
  event.preventDefault();
  const pane = openPanes().includes(keyPane) ? keyPane : "main";
  if (pane === "cabinet") return stepSession(step);
  if (pane === "replay") return;
  const rows = commandRows();
  const at = rows.indexOf(document.activeElement) >= 0 ? rows.indexOf(document.activeElement) : rows.indexOf(lastCommand);
  const next = rows[at < 0 ? 0 : Math.max(0, Math.min(rows.length - 1, at + step))];
  next?.focus({ preventScroll: true });
  next?.scrollIntoView({ block: "nearest" });
});
// Enter does not fold a command: o and c do, each meaning one thing.
document.addEventListener("keydown", event => {
  if (event.key === "Enter" && event.target.matches?.("summary.command-head")) event.preventDefault();
});
function findSessions(filter) {
  recordingsEarly = 0;
  recordingFilter = filter;
  recordingRows = [];
  recordingByKey = new Map();
  listingVersion = null;
  renderRecordings();
  label("recording-status", filter ? "Finding sessions…" : "Loading recorded sessions…");
  refreshRecordings(true);
}
byId("more-sessions").onclick = moreSessions;
byId("recording-search").addEventListener("submit", event => {
  event.preventDefault();
  const query = byId("recording-query").value.trim();
  findSessions(query ? { query } : null);
});
for (const head of byId("session-cols").children) head.addEventListener("click", () => sortSessions(head.dataset.sort));
// The rules an earlier build kept for the followed sessions' commands become their filters.
try {
  const old = JSON.parse(localStorage.getItem("ttx-rules"));
  if (Array.isArray(old) && !filterSets.tape) filterSets.tape = old.map(({ hide, field, pattern }) => ({ hide: Boolean(hide), field: String(field), op: "matches", value: String(pattern), from: "builder" }));
  localStorage.removeItem("ttx-rules");
} catch {}
cabinetFilters = filterPanel({
  key: "cabinet", host: byId("cabinet-filters"), fields: cabinetFields,
  changed() {
    renderRecordings();

    // Clearing the window also needs a fresh, unrestricted listing.
    if (listingWindowed || cabinetFilters?.span("started")) {
      recordingsEarly = 0;
      refreshRecordings(true);
    }
  },
});
searchFilters = filterPanel({
  key: "search", host: byId("search-filters"), fields: searchFields,
  changed: () => key && searchHistory(byId("search-query").value.trim()),
});
tapeFilters = filterPanel({
  key: "tape", host: byId("tape-filters"), fields: tapeFields,
  changed() {
    // What a filter now hides is folded away with it; what still shows stays as it was.
    const kept = new Set(tapeRows().map(invocation));
    for (const row of byId("terminal-commands").children) {
      if (!kept.has(row.dataset.invocation)) row.querySelector(".command-fold")?.removeAttribute("open");
    }
    tapeSnapshot = "";
    renderTape();

    // Removing the last rule can also remove the editor from the tab order.
    if (byId("command-tools").hidden) {
      (byId("terminal-commands").querySelector("summary.command-head") ?? byId("terminal-detail-title")).focus();
    }
  },
});
byId("replay-pin").addEventListener("click", () => setReplay({ pinned: !replayDock.pinned, open: true }));
byId("replay-hide").addEventListener("click", () => setReplay({ open: false }));
// The replay by name, where the slim handle at the page's edge is not found: open, and play.
byId("replay-open").addEventListener("click", () => {
  setReplay({ open: true });
  byId("terminal-replay").click();
});
byId("replay-toggle").addEventListener("click", () => {
  setReplay({ open: true });
  byId("replay-hide").focus({ preventScroll: true });
});
setReplay();
byId("recording-clear").addEventListener("click", () => {
  byId("recording-search").reset();
  findSessions(null);
});
byId("replay-share").addEventListener("input", event => replayView(event.target.value));
byId("zoom-fit").addEventListener("click", () => replayView(45));
replayView();
byId("drawer-toggle").addEventListener("click", () => setDrawer(!byId("drawer").hasAttribute("data-open")));
// On other pages the brand links back to Sessions.
document.querySelector(".brand").addEventListener("click", event => {
  if (byId("dashboard-nav").hidden || document.body.dataset.view !== "session-list") return;
  event.preventDefault();
  byId("drawer-toggle").click();
});
byId("drawer-close").addEventListener("click", () => setDrawer(false));
byId("search-order").onchange = () => searchHistory(byId("search-query").value.trim());
byId("older-output").onclick = loadOutput;
byId("search-query").addEventListener("keydown", event => {
  if (event.isComposing) return;
  if (event.key === "Escape") event.target.blur();
  if (event.key === "ArrowDown") {
    const first = byId("search-results").querySelector("summary.command-head, #output-matches button");
    if (first) {
      event.preventDefault();
      first.focus();
    }
  }
});
byId("search").addEventListener("submit", (event) => {
  event.preventDefault();
  const query = byId("search-query").value.trim();
  searchHistory(query);
  if (!query && !searchFilters.active()) searchFilters.open();
});
byId("clear-search").addEventListener("click", () => {
  byId("search-query").value = "";
  searchHistory("");
  byId("search-query").focus();
});
byId("delete-form").addEventListener("submit", async event => {
  event.preventDefault();
  const terminal = watched[0];
  const id = byId("delete-form").dataset.id;
  if (!terminal || watched.length !== 1 || deletionId(terminal.recording) !== id) return;
  const typed = byId("delete-confirm").value.trim();
  if (typed !== id.slice(-6)) return label("delete-status", `Type ${id.slice(-6)} to delete.`);
  const button = byId("delete-button");
  button.disabled = true;
  try {
    const { removed } = await api("/api/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id, confirm: typed }),
    });
    closeSession(terminal);
    casts.clear();
    clearResults();
    label("delete-status", removed?.length ? `Deleted ${removed.join(", ")}.` : "Already deleted.");
    byId("sessions").dataset.snapshot = "";
    refreshRecordings(true);
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("delete-status", error.message);
  } finally {
    button.disabled = false;
  }
});
// Delete every session that started on a day, or every one there is. The daemon does it, a
// batch at a time, and leaves those still being written; the page waits and says what went.
async function clearRecordings(body, path = "/api/prune") {
  // One at a time: the day and everything share what is said of them.
  const buttons = byId("clear-box").querySelectorAll("button");
  for (const button of buttons) button.disabled = true;
  label("clear-status", path === "/api/reset" ? "Resetting…" : "Deleting…");
  try {
    const { deleted, refused, still_written, reset } = await api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    label("clear-status", reset ? "The store is being reset: the daemon is starting again, empty." : [`Deleted ${count(deleted, "session")}.`,
      still_written ? `${count(still_written, "session")} still being written left.` : "",
      refused ? `${refused} refused.` : ""].filter(Boolean).join(" "));
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("clear-status", error.message);
  } finally {
    for (const button of buttons) button.disabled = !mayDelete;
    // Whatever was said, some may be gone: the lists are asked for again.
    closeSessions();
    casts.clear();
    clearResults();
    byId("sessions").dataset.snapshot = "";
    refreshRecordings(true);
  }
}
// The Storage page's parts, one in view at a time: the one last looked at, kept in this browser.
// The Access page's are the same.
function viewPane(view, name) {
  if (view === "access" && name !== "passkeys" && editingKey) closePasskeyEditor();
  for (const tab of byId(`${view}-tabs`).children) tab.setAttribute("aria-selected", String(tab.dataset.pane === name));
  for (const pane of byId(view).querySelectorAll(".pane")) pane.hidden = pane.dataset.pane !== name;
  if (view === "storage" && name === "health") loadActivity();
  try { localStorage.setItem(`ttx-${view}-pane`, name); } catch {}
}
function storagePane(name) { viewPane("storage", name); }
function accessPane(name) { viewPane("access", name); }
for (const view of ["storage", "access"]) {
  for (const tab of byId(`${view}-tabs`).children) tab.addEventListener("click", () => viewPane(view, tab.dataset.pane));
  try {
    const kept = localStorage.getItem(`ttx-${view}-pane`);
    if ([...byId(`${view}-tabs`).children].some(tab => tab.dataset.pane === kept)) viewPane(view, kept);
  } catch {}
}
byId("clear-link").addEventListener("click", () => storagePane("delete"));
// The Storage badge leads straight to issues awaiting review.
byId("notice-count").parentElement.addEventListener("click", () => { if (!byId("notice-count").hidden) storagePane("health"); });
// The three ways to delete, as the box that confirms one tells them: what goes, what stays,
// and the words that must be typed. The lists say the same as the table on the page.
const stays = ["Issuers, grants, settings, retention limits and mutes", "Passkeys and dashboard sign-ins"];
const record = ["The host log: who was granted access and who deleted what", "The store's record of what was deleted or expired before"];
const clearWays = {
  day: {
    title: day => `Delete every session that started on ${day}?`, phrase: day => day, go: "Delete the day",
    gone: ["Every session that started on that day, of every kind", "Their output, commands, labels and search entries"],
    kept: ["Sessions that started on any other day", "Sessions still being written, even from that day", ...record, ...stays],
    note: "Capture goes on; nothing restarts. The day is midnight to midnight by this browser's clock.",
  },
  all: {
    title: () => "Delete every recorded session?", phrase: () => "delete everything", go: "Delete everything",
    gone: ["Every session recorded up to now, of every kind and every day", "Their output, commands, labels and search entries"],
    kept: ["Sessions still being written: they go on recording", ...record, ...stays],
    note: "Capture goes on; nothing restarts. A large store can take minutes.",
  },
  reset: {
    title: () => "Reset the store?", phrase: () => "reset the store", go: "Reset the store",
    gone: ["Every session of every kind and every day, those still being written too", "The whole search index and every label", ...record],
    kept: [...stays, "Nothing that was recorded"],
    note: "Capture stops for a few seconds while the daemon restarts, empty. A ttx shell still running is copied in again whole from its user's spool, and where that spool is kept on disk older sessions in it come back too. That a reset was asked is only in the daemon's journal.",
  },
};
// What is asked once the words are typed.
let clearing = null;
function clearReady() {
  return Boolean(clearing?.body.selection) && byId("clear-confirm").value.trim() === clearing.phrase;
}
function updateClearButton() {
  byId("clear-go").disabled = !clearReady();
}
async function askClear(way) {
  const day = byId("clear-day").value;
  if (way === "day" && !day) {
    byId("clear-day").focus();
    return label("clear-status", "Pick the day to delete first.");
  }
  const said = clearWays[way];
  // The day as this browser's clock has it, midnight to midnight.
  const [year, month, date] = day.split("-").map(Number);
  const body = way === "day" ? { day, since_ms: new Date(year, month - 1, date).getTime(), before_ms: new Date(year, month - 1, date + 1).getTime() }
    : way === "all" ? { all: true } : {};
  const request = { way, body, phrase: said.phrase(day) };
  clearing = request;
  label("clear-title", said.title(day));
  label("clear-phrase", clearing.phrase);
  label("clear-go", said.go);
  label("clear-note", said.note);
  const list = (id, lines) => byId(id).replaceChildren(...lines.map(line => Object.assign(document.createElement("li"), { textContent: line })));
  list("clear-gone", said.gone);
  list("clear-kept", said.kept);
  byId("clear-confirm").value = "";
  byId("clear-go").disabled = true;
  label("clear-count", "Counting what this would delete…");
  // What an earlier close said must not stand for this one: Escape leaves it as it is.
  byId("clear-dialog").returnValue = "";
  byId("clear-dialog").showModal();
  // The daemon lists what the same choosing would take, deleting nothing.
  try {
    const found = await api("/api/prune", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...(way === "reset" ? { all: true, reset: true } : body), preview: true }) });
    if (clearing !== request) return;
    if (!found.preview || !/^[a-f0-9]{64}$/.test(found.selection)) throw new Error("Update the daemon to verify the preview.");
    if (found.deleted > 0 || (way === "reset" && found.still_written > 0)) body.selection = found.selection;
    updateClearButton();
    const kinds = [[found.shells, "ttx shell"], [found.terminals, "terminal"], [found.runs, "without a terminal"]]
      .filter(([n]) => n).map(([n, name]) => `${n} ${name}`).join(", ");
    const open = found.still_written;
    label("clear-count", way === "reset"
      ? `This deletes ${count(found.deleted + open, "session")}: ${count(found.deleted, "recorded session")} (${size(found.bytes)}${kinds ? `: ${kinds}` : ""}) and ${open} still being written.`
      : found.deleted ? `This deletes ${count(found.deleted, "session")}, ${size(found.bytes)}${kinds ? `: ${kinds}` : ""}. ${open ? `${count(open, "session")} still being written ${open === 1 ? "is" : "are"} left.` : "None is still being written."}`
        : `Nothing to delete: no finished session matches.${open ? ` ${count(open, "session")} still being written would be left.` : ""}`);
  } catch (error) {
    if (clearing !== request) return;
    if (error.status === 401) { byId("clear-dialog").close(); return lock("The session expired. Sign in again."); }
    label("clear-count", `What this would delete could not be counted: ${error.message}`);
  }
}
for (const button of document.querySelectorAll("[data-clear]")) button.addEventListener("click", () => askClear(button.dataset.clear));
byId("clear-confirm").addEventListener("input", updateClearButton);
byId("clear-dialog").addEventListener("close", event => {
  if (event.target.open) return;
  const asked = clearReady() ? clearing : null;
  clearing = null;
  if (event.target.returnValue !== "go" || !asked) return;
  clearRecordings({ ...asked.body, confirm: asked.phrase }, asked.way === "reset" ? "/api/reset" : "/api/prune");
});
// Swap a session's label between the text it is shown as and the field it is changed in.
function editLabel(on) {
  byId("label-form").hidden = !on;
  byId("terminal-detail-title").hidden = on;
  if (!on) return;
  const field = byId("session-label");
  field.value = (watched[0] && labelOf(watched[0].recording)) ?? "";
  field.focus();
  field.select();
}
const leaveLabel = () => {
  editLabel(false);
  byId("terminal-detail-title").focus();
};
// The name is changed where it is read, by a click on it, or by the pencil under About.
byId("label-edit").onclick = () => editLabel(true);
byId("terminal-detail-title").onclick = () => watched.length === 1 && editLabel(true);
// Left for something else, the name goes back as it was.
byId("session-label").onblur = () => byId("label-form").hidden || editLabel(false);
byId("session-label").addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  event.stopPropagation();
  leaveLabel();
});
byId("label-form").addEventListener("submit", async event => {
  event.preventDefault();
  const terminal = watched[0];
  if (!terminal || watched.length !== 1) return;
  const value = byId("session-label").value.trim();
  try {
    await saveLabel(terminal.recording, value);
    label("label-status", value ? "Saved." : "Name removed.");
    leaveLabel();
    byId("sessions").dataset.snapshot = "";
    heading();
    renderRecordings();
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("label-status", error.message);
  }
});
function showSort() {
  for (const select of document.querySelectorAll(".sort")) select.value = sortBy;
  for (const choice of document.querySelectorAll("[data-order]")) choice.setAttribute("aria-pressed", String(choice.dataset.order === sortBy));
}
function setSort(order) {
  sortBy = order;
  try { localStorage.setItem("ttx-sort", sortBy); } catch {}
  showSort();
  commandEntries("commands", feedRows);
  tapeSnapshot = "";
  if (watched.length) renderTape();
}
for (const select of document.querySelectorAll(".sort")) select.addEventListener("change", () => setSort(select.value));
for (const choice of document.querySelectorAll("[data-order]")) choice.addEventListener("click", () => setSort(choice.dataset.order));
showSort();
setFeed(feedLimit);
for (const toggle of document.querySelectorAll(".feed-runs")) {
  toggle.setAttribute("aria-pressed", String(feedRuns));
  toggle.addEventListener("click", () => {
    feedRuns = !feedRuns;
    try { localStorage.setItem("ttx-feed-runs", feedRuns ? "1" : "0"); } catch {}
    toggle.setAttribute("aria-pressed", String(feedRuns));
    connect();
    refresh();
  });
}
// The server sends that many from now on, over a new connection, and at once.
byId("feed-size").addEventListener("change", event => { setFeed(Number(event.target.value)); connect(); refresh(); });
for (const toggle of document.querySelectorAll(".prompts")) {
  toggle.setAttribute("aria-pressed", String(showPrompt));
  toggle.addEventListener("click", () => setPrompts(!showPrompt));
}
for (const toggle of document.querySelectorAll(".follow")) {
  toggle.setAttribute("aria-pressed", String(following));
  toggle.addEventListener("click", () => {
    following = !following;
    try { sessionStorage.setItem("ttx-follow", following ? "1" : "0"); } catch {}
    for (const other of document.querySelectorAll(".follow")) other.setAttribute("aria-pressed", String(following));
    if (!following) return stopTail();
    follow("commands", feedRows);
    if (watched.length) follow("terminal-commands", tapeRows());
  });
}

// Return does not send, in the box or on its checkbox: what is typed into a terminal is sent on purpose.
byId("send-form").addEventListener("keydown", event => {
  if (event.key === "Enter" && event.target !== byId("send-button")) event.preventDefault();
});
byId("send-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!control || sending) return;
  const keys = byId("send-keys").value;
  const enter = byId("send-enter").checked;
  if (!keys && !enter) return;
  // Each send names its number, and the next one comes with the next report: wait for it.
  sending = true;
  byId("send-button").disabled = true;
  try {
    await api("/api/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keys, enter, send: control.send }),
    });
    byId("send-keys").value = "";
    label("send-status", "Typed.");
  } catch (error) {
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("send-status", error.status === 403 ? "Leave to type has ended. Sign in again with --control to type." : error.message);
  } finally {
    sending = false;
  }
});
byId("replay-live").addEventListener("click", () => {
  const recording = replay?.recording ?? watched[0]?.recording;
  if (!recording) return;
  if (replay?.live) loadReplay(recording, null, false, null);
  else showLive(recording);
});
byId("terminal-replay").addEventListener("click", () => {
  stopStream();
  showInReplay(replay?.recording ?? watched[0].recording, 0, true);
});
window.addEventListener("pagehide", () => {
  clearTimeout(reconnect);
  const connection = socket;
  socket = null;
  connection?.close();
});
window.addEventListener("pageshow", (event) => { if (event.persisted) { reportsSince = null; connect(); } });
// The header wraps on narrow screens, and the session view and scroll offsets are sized from it.
new ResizeObserver(([entry]) => document.documentElement.style.setProperty("--header-offset", `${entry.target.offsetHeight}px`))
  .observe(document.querySelector(".app-header"));
if (key) {
  connect();
  // The cabinet's listing is the slowest part of the first view: it is asked for with the stream,
  // not after its first report.
  if (drawerPreferred()) {
    refreshRecordings(true);
    recordingsEarly = Date.now();
  }
}
else {
  offerKey();
  if (linkedCode) {
    byId("code-input").value = linkedCode;
    byId("code-form").requestSubmit();
  }
}
// What is recorded, as the daemon has it, until the viewer changes the form.
let levelDirty = false;
function showLevel() {
  if (!levelDirty && latest?.level) {
    for (const choice of document.querySelectorAll('#level-form [name="level"]')) choice.checked = choice.value === latest.level;
    byId("level-input").checked = !!latest.input;
  }
  byId("level-fields").disabled = !manageRetention;
  byId("level-scope").hidden = manageRetention;
  const picked = document.querySelector('#level-form [name="level"]:checked')?.value;
  byId("level-save").disabled = !levelDirty || !picked;
}
byId("level-form").addEventListener("change", () => { levelDirty = true; showLevel(); });
byId("level-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!manageRetention || byId("level-save").disabled) return;
  const result = byId("level-result");
  result.classList.remove("error");
  byId("level-save").disabled = true;
  try {
    const reply = await api("/api/level", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      // Typing is asked about only when it changed: a daemon that cannot type refuses it.
      body: JSON.stringify({
        level: document.querySelector('#level-form [name="level"]:checked').value,
        ...(byId("level-input").checked !== !!latest.input ? { input: byId("level-input").checked } : {}),
      }),
    });
    levelDirty = false;
    result.textContent = reply.notes.join(". ") + ".";
  } catch (error) {
    result.classList.add("error");
    result.textContent = error.message;
  } finally {
    await refresh();
    showLevel();
  }
});
// Applying always targets the owner just previewed. The daemon rechecks
// each pack since capture, deletion and expiry can continue during a scan.
let compaction = null;
let previewOwner = null;

function resetCompaction() {
  previewOwner = null;
  byId("compact-apply").hidden = true;
  label("compact-state", "");
  label("compact-result", "");
}

async function compactOutput(apply) {
  const input = byId("compact-uid");
  const uid = Number(input.value);
  if (!manageRetention || compaction || (apply && uid !== previewOwner)) return;
  if (!input.value || !Number.isInteger(uid) || uid < 0 || uid > 4294967295) {
    label("compact-result", "Choose a valid numeric owner UID.");
    return;
  }
  const task = new AbortController();
  compaction = task;
  resetCompaction();
  input.disabled = byId("compact-preview").disabled = true;
  byId("compact-stop").hidden = false;
  label("compact-state", apply ? "Compacting…" : "Checking…");
  try {
    const response = await fetch("/api/compact", {
      method: "POST", headers: { "Content-Type": "application/json", "X-Ttx-Access": key },
      body: JSON.stringify({ uid, apply }), signal: task.signal, cache: "no-store",
    });
    if (!response.ok) throw new Error(await response.text() || `HTTP ${response.status}`);
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let rest = "";
    for (;;) {
      const { value, done } = await reader.read();
      task.signal.throwIfAborted();
      if (done) throw new Error("Connection closed before the final count.");
      const lines = (rest + value).split("\n");
      rest = lines.pop();
      for (const line of lines) {
        if (!line) continue;
        const p = JSON.parse(line);
        const saved = size(p.before - p.after);
        const details = [`UID ${uid}`, `${p.checked} checked`, `${p.changed} ${apply ? "compacted" : "eligible"}`];
        if (p.changed) {
          details.push(`${size(p.before)} → ${size(p.after)}`);
          if (!apply) details.push(`${size(p.workspace)} free required including capture reserve`);
        }
        if (p.deferred) details.push(`${p.deferred} deferred`);
        if (p.failed) details.push(`${p.failed} failed`);
        if (p.error) details.push(p.error);
        byId("compact-result").replaceChildren(...details.map(textContent =>
          Object.assign(document.createElement("span"), { textContent })));
        if (!p.done) continue;
        label("compact-state", p.changed ? `Pack files ${apply ? "shrank" : "could shrink"} by ${saved}` : "No changes");
        if (!apply && p.changed) {
          previewOwner = uid;
          byId("compact-apply").hidden = false;
        }
        return;
      }
    }
  } catch (error) {
    if (compaction !== task || !key) return;
    label("compact-state", task.signal.aborted ? "Stopped" : "Interrupted");
    label("compact-result", [task.signal.aborted ? "" : error.message,
      apply ? "Completed packs are kept. Preview again to see what remains." : "No packs changed."].filter(Boolean).join(" "));
  } finally {
    if (compaction === task) {
      compaction = null;
      input.disabled = byId("compact-preview").disabled = false;
      byId("compact-stop").hidden = true;
    }
  }
}
byId("compact-form").onsubmit = event => { event.preventDefault(); compactOutput(false); };
byId("compact-uid").oninput = resetCompaction;
byId("compact-apply").onclick = () => compactOutput(true);
byId("compact-stop").onclick = () => compaction?.abort();

byId("retention").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!manageRetention || save.disabled || busy) return;
  const { proposed, lowers } = controls();
  busy = true;
  mutation++;
  controls();
  const result = byId("save-result");
  result.classList.remove("error");
  try {
    latest = await api("/api/retention", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(Object.fromEntries([
        ...limits.flatMap((limit, i) => [[`expected_${limit.key}`, limitOf(baseline, limit.key)], [limit.key, proposed[i].toString()]]),
        ["confirm_lower_caps", lowers && byId("confirm").checked],
      ])),
    });
    renderStorage(latest);
    editLimits(false);
    result.textContent = "Limits saved. They apply on the next retention sweep.";
  } catch (error) {
    result.classList.add("error");
    result.textContent = error.message;
  } finally {
    busy = false;
    controls();
    await refresh();
  }
});
