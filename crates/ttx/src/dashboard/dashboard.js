"use strict";
const byId = (id) => document.getElementById(id);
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
let focusAfterSignIn = false;
let latest = null;
let baseline = null;
let dirty = false;
let busy = false;
let refreshing = false;
let mutation = 0;
let activeTerminal = null;
const outputPanels = new Map();
let refreshingOutputs = false;
let forceOutputRefresh = false;
let terminalRequest = 0;
let liveTerminals = new Map();
let recordingRows = [];
let recordingFilter = null;
let recordingRequest = 0;
let recordingRefreshAt = 0;
let terminalPage = null;
let historyPage = null;
let searchRequest = 0;
let replay = null;
const idle = 3;
const outputLimit = 4 << 20;
// The clock places a command in its cast up to about this many seconds late.
const clockLate = 5;
let restore = null;
const openKey = "ttx-open";
const raw = byId("raw-input");
const text = byId("text-input");
const save = byId("save");

function size(value) {
  if (value === null) return "Awaiting sample";
  const n = Number(value);
  let unit = 0;
  while (unit < 4 && n >= 1024 ** (unit + 1)) unit++;
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits: unit ? 1 : 0 }).format(n / 1024 ** unit)} ${["B", "KiB", "MiB", "GiB", "TiB"][unit]}`;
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

function clock(ms) {
  const date = new Date(ms);
  return date.toDateString() === new Date().toDateString() ? date.toLocaleTimeString()
    : date.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
}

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
  el.dataset.label ??= el.textContent;
  try {
    await navigator.clipboard.writeText(value);
    el.textContent = "Copied";
  } catch {
    el.textContent = "Copy failed";
  }
  label("announce", `${el.dataset.label}: ${el.textContent}`);
  setTimeout(() => {
    el.textContent = el.dataset.label;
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

function label(id, value) {
  byId(id).textContent = value;
}

function meter(id, value, target, name) {
  const el = byId(id);
  el.hidden = value === null;
  if (value !== null) {
    el.value = target === "0" ? Number(BigInt(value) > 0n) : Math.min(1, Number(value) / Number(target));
    el.setAttribute("aria-label", `${name} ${size(value)} of ${size(target)}`);
  }
}

function target(id, used, cap) {
  const over = used !== null && BigInt(used) > BigInt(cap);
  byId(id).classList.toggle("over-target", over);
  label(id, over ? `${size(BigInt(used) - BigInt(cap))} over ${size(cap)} target` : `Target ${size(cap)}`);
}

function fill() {
  baseline = latest;
  raw.value = syntax(latest.raw_cap_bytes);
  text.value = syntax(latest.text_cap_bytes);
  dirty = false;
  byId("confirm").checked = false;
  controls();
}

function controls() {
  if (!baseline) return;
  const proposed = [parse(raw.value), parse(text.value)];
  const valid = proposed.every((n) => n !== null);
  const prior = [BigInt(baseline.raw_cap_bytes), BigInt(baseline.text_cap_bytes)];
  const changed = valid && proposed.some((n, i) => n !== prior[i]);
  const lowers = valid && proposed.some((n, i) => n < prior[i]);
  byId("decrease").hidden = !lowers;
  byId("reset").hidden = !dirty;
  save.disabled = busy || !changed || (lowers && !byId("confirm").checked);
  return { proposed, lowers };
}

function render(report) {
  if (report.storage) renderStorage(report.storage);
  if (report.sessions) renderTerminals(report.sessions);
  if (report.commands) {
    commandEntries("commands", report.commands.slice(0, 8));
    label("command-empty", report.history_error ?? (report.commands.length ? "" : "No indexed commands yet."));
  }
  if (report.notices) {
    entries("notices", report.notices, (item) => [item.message, `${item.kind} · ${new Date(item.time_ms).toLocaleString()}`]);
    label("health-empty", report.health_error ?? (report.notices.length ? "" : "No capture notices in this daemon run."));
    byId("notice-count").firstElementChild.textContent = report.notices.length;
    byId("notice-count").hidden = !report.notices.length;
  }
}

function renderStorage(storage) {
  latest = storage;
  label("store-path", latest.data_dir);
  const stamp = latest.sampled_unix_ns;
  label("sample-time", stamp ? `Sampled ${new Date(Number(BigInt(stamp) / 1000000n)).toLocaleTimeString()}` : "First retention sweep pending");
  label("raw-used", size(latest.raw_bytes));
  label("text-used", size(latest.text_bytes));
  label("available", size(latest.filesystem_available_bytes));
  target("raw-target", latest.raw_bytes, latest.raw_cap_bytes);
  target("text-target", latest.text_bytes, latest.text_cap_bytes);
  label("volume-total", latest.filesystem_total_bytes === null ? "Store filesystem" : `of ${size(latest.filesystem_total_bytes)} on the store filesystem`);
  meter("raw-meter", latest.raw_bytes, latest.raw_cap_bytes, "Raw recordings");
  meter("text-meter", latest.text_bytes, latest.text_cap_bytes, "Derived text");
  meter("free-meter", latest.filesystem_available_bytes, latest.filesystem_total_bytes, "Available space");
  label("cap-summary", `Combined targets are ${size(BigInt(latest.raw_cap_bytes) + BigInt(latest.text_cap_bytes))}.`);
  label("pin-dir", latest.pin_dir ?? "Disabled");
  label("indexer", latest.indexer ?? "Disabled");
  label("relay-commands", latest.relay_commands?.join(", ") || "None");
  if (!dirty && !busy) fill();
  byId("limit-fields").disabled = !manageRetention;
  byId("retention-scope").hidden = manageRetention;

}

function renderTerminals(sessions) {
  const previous = liveTerminals;
  liveTerminals = new Map(sessions.filter(item => item.recording).map(item => [
    item.recording, { ...item, managed: item.managed ?? previous.get(item.recording)?.managed },
  ]));
  label("session-count", liveTerminals.size);
  label("session-empty", liveTerminals.size ? "" : "No active terminal has a recording yet.");
  const list = byId("sessions");
  const snapshot = JSON.stringify([...liveTerminals.values()]);
  if (list.dataset.snapshot !== snapshot) {
    list.dataset.snapshot = snapshot;
    const focused = document.activeElement?.dataset.recording;
    list.replaceChildren(...[...liveTerminals.values()].map(item => {
      const title = `pts${item.tty}`;
      const meta = [item.session, item.foreground && item.foreground !== item.session ? item.foreground : null,
        item.owner == null ? null : `UID ${item.owner}`].filter(Boolean).join(" · ");
      return sessionRow(item.recording, title, meta, item.paused ? "Paused" : "Live", true, item.paused);
    }));
    if (focused) [...list.querySelectorAll("button")].find(button => button.dataset.recording === focused)?.focus({ preventScroll: true });
  }
  renderRecordings();
  updateFollowing();
}

function sessionRow(id, title, meta, state, live = false, paused = false) {
  const row = document.createElement("li");
  const button = document.createElement("button");
  const heading = document.createElement("span");
  const status = document.createElement("span");
  const details = document.createElement("span");
  button.type = "button";
  button.className = "session-row";
  button.dataset.recording = id;
  button.onclick = () => live ? openTerminal(id, title, true) : openSession(id);
  heading.className = "session-row-title";
  heading.textContent = title;
  status.className = "meta session-row-state";
  status.textContent = state;
  if (live) status.setAttribute(paused ? "data-paused" : "data-live", "");
  heading.append(status);
  details.className = "meta";
  details.textContent = meta;
  button.append(heading, details);
  row.append(button);
  return row;
}

function markSession() {
  for (const button of document.querySelectorAll(".session-row")) {
    if (button.dataset.recording === activeTerminal?.id) button.setAttribute("aria-current", "true");
    else button.removeAttribute("aria-current");
  }
}

function activeRecording(key) {
  return liveTerminals.get(key) ?? [...liveTerminals.values()].find(item => item.managed === key);
}

function renderRecordings() {
  const found = recordingFilter !== null;
  const rows = found ? recordingRows : recordingRows.filter(item => !activeRecording(item.recording));
  label("recordings-title", found ? "Matching sessions" : "Recorded");
  byId("recording-clear").hidden = !found;
  const list = byId("recordings");
  const signature = JSON.stringify([rows, found && rows.map(item => Boolean(activeRecording(item.recording)))]);
  if (list.dataset.snapshot === signature) return;
  list.dataset.snapshot = signature;
  const focused = list.contains(document.activeElement) && document.activeElement.dataset.recording;
  list.replaceChildren(...rows.map(item => found
    ? sessionRow(item.recording, clock(item.last_ms),
      [count(item.commands, "command"), item.hits ? count(item.hits, "output match", "es") : null, item.sample].filter(Boolean).join(" · "),
      activeRecording(item.recording) ? "Live" : "Ended")
    : sessionRow(item.recording,
      item.created_ms ? clock(item.created_ms) : item.recording,
      item.created_ms ? item.recording : "", item.recording.startsWith("owned/") ? "Retained" : "Ended")));
  if (focused) [...list.querySelectorAll("button")].find(button => button.dataset.recording === focused)?.focus({ preventScroll: true });
  markSession();
}

// List every recorded session, or with a filter only those whose commands or output match it.
async function refreshRecordings(force = false) {
  // Only the open drawer shows this list, and a search costs the daemon several queries.
  if (!key || (!force && (byId("drawer").inert || Date.now() < recordingRefreshAt))) return;
  const request = ++recordingRequest;
  recordingRefreshAt = Date.now() + 15000;
  const filter = recordingFilter;
  const params = new URLSearchParams();
  if (filter) {
    const since = filter.span === "custom" ? filter.since : filter.span ? Date.now() - Number(filter.span) : null;
    if (filter.query) params.set("query", filter.query);
    if (since) params.set("since_ms", since);
    if (filter.span === "custom" && filter.before) params.set("before_ms", filter.before);
  }
  try {
    const data = await api(filter ? `/api/sessions?${params}` : "/api/recordings");
    if (request !== recordingRequest) return;
    recordingRows = filter ? data.sessions : data.recordings;
    label("recording-status", !recordingRows.length ? (filter ? "No sessions match." : "No recorded sessions yet.")
      : filter ? `${count(recordingRows.length, "session")}${data.complete ? "" : " · from the newest matches only. Narrow the window for the rest."}`
      : recordingRows.length === data.limit ? `Showing the newest ${data.limit} sessions. Narrow by time or text for older ones.` : "");
    renderRecordings();
  } catch (error) {
    if (request !== recordingRequest) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    label("recording-status", error.message);
  }
}

// The session cabinet slides in from the left, is out of reach while away, and stays how the viewer left it.
function setDrawer(open) {
  const drawer = byId("drawer");
  const inside = drawer.contains(document.activeElement);
  try { localStorage.setItem("ttx-drawer", Number(open)); } catch {}
  drawer.inert = !open;
  drawer.toggleAttribute("data-open", open);
  byId("drawer-toggle").setAttribute("aria-expanded", String(open));
  if (open) {
    refreshRecordings(true);
    (drawer.querySelector(".session-row") ?? byId("recording-query")).focus({ preventScroll: true });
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

function invocation(item) {
  return JSON.stringify([item.recording, item.id]);
}

function commandEntries(id, commands, keepExpanded = false) {
  const list = byId(id);
  const previous = new Map([...list.children].map(row => [row.dataset.invocation, row]));
  const focused = document.activeElement;
  const hadFocus = list.contains(focused);
  let position = list.firstElementChild;
  for (const item of commands) {
    const key = invocation(item);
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
          if (fold.open) {
            openCommand(item, fold);
            if (id === "terminal-commands") showInReplay(item.recording, item.started_ms, false, key);
          }
          else if (row.hasAttribute("data-rotated")) {
            outputPanels.delete(fold);
            row.remove();
            list.querySelector("summary")?.focus();
          }
        };
        row.append(fold);
      } else {
        row.append(head);
      }
    }
    row.removeAttribute("data-rotated");
    row.dataset.state = state(item);
    row.querySelector(".command-name").textContent = item.command ?? "Command text unavailable";
    const when = row.querySelector(".command-when");
    when.textContent = [item.ended_ms == null ? null : span(item.ended_ms - item.started_ms), clock(item.started_ms)].filter(Boolean).join(" · ");
    when.title = commandTime(item);
    row.querySelector(".command-meta").textContent = [
      { open: "Still open", unknown: "Exit unknown" }[row.dataset.state] ?? `Exit ${item.exit}`,
      item.directory, id === "terminal-commands" ? null : item.recording,
    ].filter(Boolean).join(" · ");
    previous.delete(key);
    if (row !== position) list.insertBefore(row, position);
    position = row.nextElementSibling;
  }
  for (const row of previous.values()) {
    const fold = row.querySelector(".command-fold");
    if (keepExpanded && fold?.open) {
      row.setAttribute("data-rotated", "");
    } else {
      outputPanels.delete(fold);
      row.remove();
    }
  }
  if (hadFocus && document.activeElement !== focused) {
    (list.contains(focused) ? focused : list.querySelector("summary"))?.focus({ preventScroll: true });
  }
  if (id === "terminal-commands") renderPulse(commands);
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

function openSession(recording, show = true, at = null) {
  if (show) go("session-list");
  const live = activeRecording(recording);
  return openTerminal(live?.recording ?? recording, live ? `pts${live.tty}` : "Retained session", Boolean(live), show, at);
}

function entries(id, records, describe) {
  byId(id).replaceChildren(...records.map((record) => {
    const item = document.createElement("li");
    for (const [index, value] of describe(record).entries()) {
      item.append(Object.assign(document.createElement("span"), { className: index ? "meta" : "", textContent: value }));
    }
    return item;
  }));
}

async function openTerminal(id, title, live, focus = true, at = null) {
  const request = ++terminalRequest;
  const terminal = { id, recording: id, at };
  // The cabinet covers a narrow window, so it steps aside there.
  if (window.matchMedia("(max-width: 56rem)").matches) setDrawer(false);
  activeTerminal = terminal;
  terminalPage = null;
  byId("terminal-detail").hidden = false;
  byId("session-placeholder").hidden = true;
  label("terminal-detail-title", title);
  label("terminal-recording", "");
  markSession();
  if (focus) {
    const heading = byId("terminal-detail-title");
    heading.focus({ preventScroll: true });
    heading.scrollIntoView({ block: window.matchMedia("(max-width: 56rem)").matches ? "start" : "nearest" });
  }
  label("terminal-history-status", "Loading indexed commands…");
  stopReplay();
  byId("older-terminal").hidden = true;
  commandEntries("terminal-commands", []);
  setFilter("all");
  updateFollowing();
  if (live) {
    try {
      const data = await api(`/api/terminals/${encodeURIComponent(id)}`);
      if (request !== terminalRequest) return;
      terminal.recording = data.recording;
    } catch (error) {
      if (request !== terminalRequest) return;
      if (error.status === 401) return lock("The session expired. Sign in again.");
      terminal.recording = liveTerminals.get(id)?.managed ?? id;
    }
  }
  return loadTerminalPage(terminal);
}

function loadTerminalPage(terminal) {
  label("terminal-recording", terminal.recording);
  try { sessionStorage.setItem(openKey, terminal.recording); } catch {}
  const page = terminalPage = commandPage("terminal-commands", "terminal-history-status", "older-terminal", { recording: terminal.recording }, true);
  return page.load().then(() => {
    if (page !== terminalPage) return;
    const { at = null } = terminal;
    terminal.at = null;
    // A session opened at a moment plays from it. Otherwise the replay waits at the start.
    return showInReplay(terminal.recording, at, at !== null);
  });
}

function updateFollowing() {
  if (!activeTerminal) return;
  const terminal = activeRecording(activeTerminal.id);
  markSession();
  const foreground = terminal?.foreground;
  const process = terminal ? (foreground ? `Foreground process · ${foreground}` : "Waiting for foreground activity") : "";
  if (byId("terminal-foreground").textContent !== process) label("terminal-foreground", process);
  byId("terminal-follow").toggleAttribute("data-live", Boolean(terminal));
  label("terminal-follow", terminal ? "Following this session. Commands appear as the index updates."
    : "Viewing retained command history.");
}

function refreshTerminal() {
  if (!terminalPage || !activeTerminal) return;
  const managed = liveTerminals.get(activeTerminal.id)?.managed;
  if (managed && activeTerminal.recording !== managed) {
    activeTerminal.recording = managed;
    label("terminal-history-status", "Loading indexed commands…");
    commandEntries("terminal-commands", []);
    return loadTerminalPage(activeTerminal);
  }
  return terminalPage.refresh();
}

function commandPage(list, status, older, filter, follow = false) {
  let next = null;
  let loadedOlder = false;
  let loading = false;
  let previous = null;
  let rows = [];
  const button = byId(older);
  const current = () => page === terminalPage || page === historyPage;
  const load = async (append = false) => {
    if (loading || (append && !next)) return;
    loading = true;
    button.disabled = true;
    try {
      const params = new URLSearchParams(filter);
      if (append) params.set("before", next);
      const data = await api(`/api/history?${params}`);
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
          const [ns, id] = data.next.split("-");
          const oldest = BigInt(ns);
          rows = [...data.commands, ...rows.filter(item => {
            const time = BigInt(item.started_ns);
            return time < oldest || (time === oldest && item.id < id);
          })];
        }
      } else {
        rows = data.commands;
      }
      const snapshot = JSON.stringify(rows);
      if (snapshot !== previous) commandEntries(list, rows, true);
      previous = snapshot;
      if (append || !loadedOlder) next = data.next;
      loadedOlder ||= append;
      button.hidden = !next;
      label(status, reset ? "New activity moved the first page. Load older commands to review earlier entries."
        : rows.length ? "" : next ? "No retained commands on this page." : "No indexed commands found.");
    } catch (error) {
      if (current()) label(status, error.message);
    } finally {
      loading = false;
      if (current()) button.disabled = false;
    }
  };
  const page = { load, rows: () => rows, refresh: () => loadedOlder && !follow ? undefined : load() };
  button.onclick = () => load(true);
  return page;
}

function loadHistory(query = "") {
  commandEntries("history-commands", []);
  byId("older-history").hidden = true;
  label("history-status", query ? "Loading indexed commands…" : "");
  if (!query) {
    historyPage = null;
    return;
  }
  historyPage = commandPage("history-commands", "history-status", "older-history", { query });
  return historyPage.load();
}

async function searchHistory(query) {
  const request = ++searchRequest;
  byId("search-results").hidden = !query;
  byId("search-output").hidden = !query;
  byId("clear-search").hidden = !query;
  loadHistory(query);
  if (!query) return;
  byId("output-matches").replaceChildren();
  label("search-status", "Searching indexed output…");
  try {
    const data = await api(`/api/search?${new URLSearchParams({ query })}`);
    if (request !== searchRequest) return;
    const terms = query.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    byId("output-matches").replaceChildren(...data.hits.map(item => {
      const row = document.createElement("li");
      const match = document.createElement("pre");
      // The index brackets each match. Brackets that hold no query term were in the output itself.
      match.append(...item.match.split(/(\[[^\[\]]+\])/).map(part => {
        const word = part.slice(1, -1).toLowerCase();
        return part.startsWith("[") && part.endsWith("]") && terms.some(term => word.includes(term) || term.includes(word))
          ? Object.assign(document.createElement("mark"), { textContent: part.slice(1, -1) }) : part;
      }));
      const meta = Object.assign(document.createElement("span"), { className: "meta" });
      meta.textContent = [clock(item.time_ms), item.kind, item.command, item.directory, item.recording].filter(Boolean).join(" · ");
      const tools = Object.assign(document.createElement("div"), { className: "toolbar" });
      tools.append(button("Open session", () => openSession(item.recording)), button("Replay from here", () => openSession(item.recording, true, item.time_ms)));
      row.append(match, meta, tools);
      return row;
    }));
    label("search-status", data.hits.length ? `${data.hits.length} ${data.hits.length === 1 ? "match" : "matches"} shown` : "No indexed output matches.");
  } catch (error) {
    if (request === searchRequest) label("search-status", error.message);
  }
}

function openCommand(item, fold) {
  let panel = outputPanels.get(fold);
  if (!panel) {
    const element = byId("output-template").content.firstElementChild.cloneNode(true);
    panel = { fold, element, item, loaded: false, loading: false };
    outputPanels.set(fold, panel);
    element.querySelector(".command-time").textContent = commandTime(item);
    element.querySelector(".play-command").onclick = () => {
      const { recording, started_ms } = panel.item;
      if (activeTerminal?.recording !== recording || !fold.closest("#terminal-commands")) return openSession(recording, true, started_ms);
      showInReplay(recording, started_ms, true, fold.parentElement.dataset.invocation);
    };
    element.querySelector("[data-copy=command]").hidden = item.command == null;
    const open = element.querySelector(".open-session");
    open.hidden = Boolean(fold.closest("#terminal-commands"));
    open.onclick = () => openSession(panel.item.recording);
    for (const el of element.querySelectorAll("[data-copy]")) el.onclick = () => copy(el, {
      command: panel.item.command ?? "", output: panel.full ?? panel.item.output ?? "",
      export: `ttx export --store ${panel.item.recording} --command ${panel.item.id} > command.cast`,
    }[el.dataset.copy]);
    fold.append(element);
  }
  if (!panel.loaded || !panel.item.ended || panel.full === undefined) return refreshCommand(panel);
}

async function refreshCommand(panel) {
  if (panel.loading || outputPanels.get(panel.fold) !== panel) return;
  panel.loading = true;
  const { element, item } = panel;
  const recording = item.recording.split("/").map(encodeURIComponent).join("/");
  const status = element.querySelector(".command-status");
  try {
    const detail = await api(`/api/commands/${encodeURIComponent(item.id)}/${recording}`);
    if (outputPanels.get(panel.fold) !== panel) return;
    panel.item = detail;
    panel.loaded = true;
    element.querySelector(".command-time").textContent = commandTime(detail);
    element.querySelector("[data-copy=export]").hidden = !detail.ended;
    // The index keeps only a short screen preview. It stands in until the recorded output arrives.
    if (typeof panel.full !== "string") {
      status.textContent = detail.output
        ? `Indexed output preview · ${detail.method}`
        : "No output preview is indexed for this invocation.";
      showOutput(panel, detail.output);
      if (detail.ended && panel.full === undefined) loadFullOutput(panel);
    }
  } catch (error) {
    if (outputPanels.get(panel.fold) !== panel) return;
    if (error.status === 401) return lock("The session expired. Sign in again.");
    if (error.status === 404) {
      showOutput(panel, null);
      element.querySelector("[data-copy=export]").hidden = true;
    }
    status.textContent = error.message;
  } finally {
    panel.loading = false;
  }
}

function showOutput({ element }, value) {
  const output = element.querySelector(".command-output");
  output.textContent = value ?? "";
  output.hidden = !value;
  element.querySelector("[data-copy=output]").hidden = !value;
}

// Stream a cast and keep its output events between the bounds `range` derives from the header.
// Output before `counted` is only lead-in for finding a command, so just its tail is kept.
async function castEvents(path, range = () => [-Infinity, Infinity, -Infinity]) {
  const response = await fetch(path, { headers: { "X-Ttx-Access": key }, cache: "no-store" });
  if (!response.ok) {
    throw Object.assign(new Error(await response.text() || `HTTP ${response.status}`), { status: response.status });
  }
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  const events = [];
  let [from, to, counted] = range({});
  let rest = "";
  let lead = 0;
  let length = 0;
  read: for (let chunk; length <= outputLimit && !(chunk = await reader.read()).done;) {
    const lines = (rest + chunk.value).split("\n");
    rest = lines.pop();
    for (const line of lines) {
      const event = JSON.parse(line);
      if (!Array.isArray(event)) [from, to, counted] = range(event);
      else if (event[0] > to) break read;
      else if (event[1] !== "o" || event[0] < from) continue;
      else if (event[0] >= counted) length += events[events.push(event) - 1][2].length;
      else for (lead += events[events.push(event) - 1][2].length; lead > 1 << 18 && events.length > 1;) lead -= events.shift()[2].length;
    }
  }
  await reader.cancel();
  return { events, cut: length > outputLimit };
}

// Cut one command's output out of its session's events, for commands the daemon cannot export alone.
// `start` and `end` are the clock's estimate in cast seconds, which runs up to `clockLate` late.
function commandSlice(events, command, start, end) {
  const text = data => data.map(event => event[2]).join("");
  // The shell echoed the command line as it ran. One echo ending in reach of the estimate is the command.
  const head = text(events.filter(event => event[0] <= start + .05));
  const line = (command ?? "").trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const echoes = line ? [...head.matchAll(new RegExp(`${line}[ \\t]*(?:\\x1b\\[[0-?]*[ -\\/]*[@-~])*\\r`, "g"))].map(match => {
    const stop = match.index + match[0].length;
    let seen = 0;
    return [stop, events.find(event => (seen += event[2].length) >= stop)[0]];
  }).filter(([, time]) => time >= start - clockLate) : [];
  if (echoes.length === 1) {
    const [[stop, echoed]] = echoes;
    const raw = text(events.filter(event => event[0] <= echoed + end - start + .05));
    return { raw: raw.slice(stop).replace(/^\n/, ""), exact: true };
  }
  return { raw: text(events.filter(event => event[0] >= start - clockLate && event[0] <= end)), exact: false };
}

// Show everything the command printed, not the index's preview.
async function loadFullOutput(panel) {
  const { element, item, fold } = panel;
  const status = element.querySelector(".command-status");
  const current = () => outputPanels.get(fold) === panel;
  const path = replayPath(item.recording);
  // The server streams two casts at a time, so a busy reply is worth waiting out.
  const stream = async (...request) => {
    for (let attempt = 0; ; attempt++) {
      try {
        return await castEvents(...request);
      } catch (error) {
        if (error.status !== 429 || attempt === 5 || !current() || !fold.open) throw error;
        await new Promise(resolve => setTimeout(resolve, 1500));
      }
    }
  };
  panel.full = null;
  try {
    let found = null;
    let note = "Full output";
    // Only shell-integrated commands export alone.
    if (item.method === "osc133") {
      try {
        found = await stream(`${path}?${new URLSearchParams({ command: item.id })}`);
        found.raw = found.events.map(event => event[2]).join("");
      } catch (error) {
        if (error.status === 429 || error.status === 401) throw error;
      }
    }
    if (!found) {
      // Others are cut from the session's cast, with a minute of lead-in to find the typed line.
      let base;
      found = await stream(path, header => {
        base = header.timestamp;
        const start = item.started_ms / 1000 - base;
        return [start - 60, item.ended_ms / 1000 - base + .05, start - clockLate];
      });
      if (!base) throw new Error("the recording has no start time");
      const slice = commandSlice(found.events, item.command, item.started_ms / 1000 - base, item.ended_ms / 1000 - base);
      found.raw = slice.raw;
      note = slice.exact ? "Full output · cut from the session after this command's echo"
        : "Output around this command · cut from the session by time, so it may include its neighbours";
    }
    if (!current()) return;
    if (found.raw.includes("\x1b[?1049h")) {
      status.textContent = "Full-screen program · showing its indexed screen. Use the replay for the rest.";
      return;
    }
    panel.full = plainText(found.raw.slice(0, outputLimit));
    showOutput(panel, panel.full);
    status.textContent = found.cut ? `Output · first ${size(outputLimit)} shown. Use the replay or ttx export for the rest.`
      : panel.full ? note : "This command printed nothing.";
  } catch (error) {
    // A busy server is worth another try when the fold is next opened.
    if (error.status === 429) panel.full = undefined;
    if (current()) status.textContent += ` · Full output unavailable: ${error.message}`;
  }
}

// Terminal bytes as the text they left behind: styling dropped, carriage returns and erases applied.
function plainText(raw) {
  return raw.replace(/\x1b\[[02]?K/g, "\0")
    .replace(/\x1b(?:\[[0-?]*[ -\/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[()][0-9A-Za-z]|[@-Z\\^_=>])/g, "")
    .split("\n").map(line => {
      const cells = [];
      let column = 0;
      for (const char of line) {
        if (char === "\r") column = 0;
        else if (char === "\b") column = Math.max(0, column - 1);
        else if (char === "\0") cells.length = Math.min(cells.length, column);
        else if (char >= " " || char === "\t") cells[column++] = char;
      }
      return Array.from(cells, cell => cell ?? " ").join("");
    }).join("\n").replace(/\s+$/, "");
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
        if (panel.fold.open && (refreshAll || (!panel.fold.closest("[hidden]") && (!panel.loaded || !panel.item.ended)))) {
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
  const view = requested === "history" || requested === "storage" ? requested : "session-list";
  for (const id of ["session-list", "history", "storage"]) byId(id).hidden = id !== view;
  for (const link of byId("dashboard-nav").querySelectorAll("a")) {
    if (link.hash === `#${view}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  if (focus) {
    refreshOutputs(false);
    byId(view).querySelector("h1").focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
}

function showConnection(error) {
  label("connection", error ? "Daemon unavailable" : manageRetention ? "Live · Manage retention" : "Live · Monitor");
  byId("connection").dataset.state = error ? "error" : "live";
  byId("report-error").hidden = !error;
  if (error) {
    label("report-error", error);
    byId("limit-fields").disabled = true;
  }
}

async function refresh() {
  if (!key || refreshing || busy) return;
  refreshing = true;
  const version = mutation;
  try {
    const report = await api("/api/status");
    if (version !== mutation || !key) return;
    render(report);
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
  await Promise.allSettled([refreshOutputs(force), historyPage?.refresh()]);
  await refreshRecordings(force);
}

function lock(message = "") {
  key = "";
  manageRetention = false;
  latest = baseline = null;
  dirty = false;
  byId("sign-in").disabled = false;
  try { sessionStorage.removeItem(sessionKey); } catch {}
  clearTimeout(reconnect);
  socket?.close();
  socket = null;
  stopReplay();
  restore = null;
  try { sessionStorage.removeItem(openKey); } catch {}
  activeTerminal = null;
  terminalPage = historyPage = null;
  terminalRequest++;
  searchRequest++;
  recordingRequest++;
  recordingRefreshAt = 0;
  recordingFilter = null;
  recordingRows = [];
  byId("recording-search").reset();
  byId("recording-custom").hidden = true;
  setDrawer(false);
  liveTerminals.clear();
  byId("sessions").replaceChildren();
  delete byId("sessions").dataset.snapshot;
  renderRecordings();
  byId("terminal-detail").hidden = true;
  outputPanels.clear();
  byId("output-matches").replaceChildren();
  for (const id of ["terminal-commands", "history-commands", "commands"]) commandEntries(id, []);
  byId("dashboard").hidden = true;
  byId("dashboard-nav").hidden = true;
  byId("session-placeholder").hidden = false;
  byId("refresh").hidden = true;
  byId("sign-out").hidden = true;
  byId("approval").hidden = true;
  byId("unlock").hidden = false;
  byId("connection").dataset.state = "locked";
  label("connection", "Locked");
  label("unlock-error", message);
  byId("sign-in").focus();
}

function connect() {
  if (!key) return;
  byId("sign-in").disabled = true;
  label("connection", "Connecting…");
  byId("connection").dataset.state = "pending";
  socket?.close();
  const connection = new WebSocket(`ws://${location.host}/api/events`);
  socket = connection;
  connection.addEventListener("open", () => {
    if (socket === connection && key) connection.send(key);
  });
  connection.addEventListener("message", ({ data }) => {
    if (socket !== connection || !key) return;
    const { manage, report, error } = JSON.parse(data);
    socketDelay = 1000;
    manageRetention = manage;
    if (byId("dashboard").hidden) {
      byId("unlock").hidden = true;
      byId("dashboard").hidden = false;
      byId("dashboard-nav").hidden = false;
      showView(focusAfterSignIn);
      try { restore = sessionStorage.getItem(openKey); } catch {}
      let folded = false;
      try { folded = localStorage.getItem("ttx-drawer") === "0"; } catch {}
      setDrawer(!folded);
      focusAfterSignIn = false;
      byId("refresh").hidden = false;
      byId("sign-out").hidden = false;
      byId("search-query").value = "";
      searchHistory("");
    }
    showConnection(error);
    if (!report) return;
    // Preserve a retention write and any open replay across stream updates.
    if (busy) delete report.storage;
    render(report);
    // Only history reports resolve a live terminal's managed recording.
    if (restore && report.commands) {
      openSession(restore, false);
      restore = null;
    }
    if (report.commands) refreshDetails();
  });
  connection.addEventListener("close", ({ code }) => {
    if (socket !== connection || !key) return;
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

// Move the docked replay to a wall-clock moment, loading the session's cast when it is missing or older.
function showInReplay(recording, ms, play = false, row = null) {
  // A live recording has grown since it was fetched, so playing it fetches it again.
  if (replay?.recording === recording && (ms === null || ms <= replay.fetched) && !(play && activeRecording(recording))) {
    if (replay.player) return seekReplay(ms, play, row);
    if (!replay.failed) {
      Object.assign(replay, { at: ms ?? replay.at, play: replay.play || play, row: row ?? replay.row });
      return;
    }
    // A failed load is retried only when asked to play, since it may have streamed the size limit.
    if (!play) return;
  }
  return loadReplay(recording, ms, play, row);
}

async function loadReplay(recording, at, play, row) {
  stopReplay();
  const current = replay = { recording, at, play, row, abort: new AbortController(), fetched: Date.now() };
  label("replay-status", "Loading retained recording…");
  try {
    const response = await fetch(replayPath(recording), {
      headers: { "X-Ttx-Access": key }, signal: current.abort.signal, cache: "no-store",
    });
    if (!response.ok) {
      throw new Error(response.status === 429 ? "Another replay is still loading. Use Play from start to retry."
        : `${await response.text() || `HTTP ${response.status}`} · Large recordings can be streamed with ttx export.`);
    }
    // Command times come from the server, so staleness is judged on its clock.
    current.fetched = Date.parse(response.headers.get("Date")) || current.fetched;
    const lines = (await response.text()).split(/(?<=\n)/);
    if (replay !== current) return;
    current.base = JSON.parse(lines[0]).timestamp;
    // Repeat the player's idle compression so cast moments map onto its timeline.
    current.times = [];
    current.cuts = [];
    current.starts = [];
    const marks = current.marks = [];
    let previous = 0;
    let trimmed = 0;
    for (const line of lines.slice(1)) {
      const time = parseFloat(line.slice(1));
      if (Number.isNaN(time)) continue;
      trimmed += Math.max(0, time - previous - idle);
      previous = time;
      if (line.includes("]133;C")) current.starts.push(current.times.length);
      current.times.push(time);
      current.cuts.push(trimmed);
      if (/^\[[^,]*,\s*"m"/.test(line)) marks.push([time - trimmed, JSON.parse(line)[2], null]);
    }
    // Passing markers drops the cast's own, so they are merged with one per loaded command.
    for (const item of terminalPage?.rows() ?? []) {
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
    current.player = AsciinemaPlayer.create({ data: new Response(new Blob(lines)) }, byId("player"), {
      controls: true, fit: "both", idleTimeLimit: idle, markers: marks.map(([time, name]) => [time, name]),
    });
    const terminal = byId("player").querySelector(".ap-player");
    if (terminal) stretch.observe(terminal);
    // Follow the replay wherever it is played or dragged to, and show its command in the list.
    // Rows loaded since the replay opened are placed as they are first seen.
    const placed = new Map();
    current.watch = setInterval(async () => {
      const time = await current.player.getCurrentTime();
      if (replay !== current) return;
      let at = null;
      for (const item of terminalPage?.rows() ?? []) {
        const row = invocation(item);
        if (!placed.has(row)) placed.set(row, item.recording === recording ? castTime(current, item.started_ms) : null);
        const start = placed.get(row);
        // Commands that share a moment keep the one the viewer chose.
        if (start !== null && start <= time + .01 && (!at || start > at[0] || (start === at[0] && row === current.chosen))) at = [start, row];
      }
      if (at) markPlaying(at[1]);
    }, 400);
    label("replay-status", "");
    await seekReplay(current.at ?? 0, current.play, current.row);
  } catch (error) {
    if (replay !== current) return;
    clearInterval(current.watch);
    current.player?.dispose();
    current.player = null;
    current.failed = true;
    label("replay-status", error.message);
  }
}

// Player seconds for a wall-clock moment, or null when the cast does not cover it.
function castTime({ base, times, cuts, starts }, ms) {
  // The header's start is in whole seconds and precedes the first event, so this estimate runs late.
  const late = ms / 1000 - base + .05;
  if (!base || !times.length || late < 0 || late > times.at(-1) + clockLate) return null;
  // The shell marks each command start (OSC 133 C). The last one in reach of the estimate is exact.
  let event = -1;
  for (const index of starts) {
    if (times[index] > late) break;
    if (times[index] >= late - clockLate) event = index;
  }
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

async function seekReplay(ms, play, row = null) {
  const { player } = replay;
  const time = ms === 0 ? 0 : ms === null ? null : castTime(replay, ms);
  if (ms && time === null) label("replay-status", "The retained recording does not cover this moment.");
  else label("replay-status", "");
  if (time !== null) {
    await player.seek(time);
    replay.chosen = row;
    markPlaying(row);
  }
  if (play && replay?.player === player) await player.play();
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
const stretch = new ResizeObserver(() => {
  const box = byId("player");
  const terminal = box.querySelector(".ap-player");
  box.style.transform = terminal?.offsetWidth ? `scaleX(${box.clientWidth / terminal.offsetWidth})` : "";
});
stretch.observe(byId("player"));

// The replay's height and zoom are the viewer's own, so they stay in this browser.
function replayView(change = {}) {
  const view = { share: 33, zoom: 1 };
  try { Object.assign(view, JSON.parse(localStorage.getItem("ttx-replay")), change); } catch { Object.assign(view, change); }
  view.share = Math.min(85, Math.max(15, Number(view.share) || 33));
  view.zoom = Math.min(4, Math.max(1, Number(view.zoom) || 1));
  try { localStorage.setItem("ttx-replay", JSON.stringify(view)); } catch {}
  const body = document.querySelector(".session-body");
  body.style.setProperty("--share", view.share);
  body.style.setProperty("--zoom", view.zoom);
  byId("replay-share").value = view.share;
  label("zoom-fit", view.zoom === 1 ? "Fit" : `${view.zoom * 100}%`);
  return view;
}

function stopReplay() {
  replay?.abort.abort();
  clearInterval(replay?.watch);
  replay?.player?.dispose();
  replay = null;
  byId("player").replaceChildren();
  label("replay-status", "");
  markPlaying(null);
}

byId("sign-in").addEventListener("click", async () => {
  if (key) return;
  const start = byId("sign-in");
  start.disabled = true;
  label("unlock-error", "");
  try {
    const challenge = await api("/api/login", { method: "POST" });
    byId("approval-command").value = challenge.approval;
    label("approval-status", "Waiting for approval…");
    byId("approval").hidden = false;
    while (true) {
      const result = await api(`/api/login/${encodeURIComponent(challenge.code)}`, {
        method: "POST", headers: { "X-Ttx-Access": challenge.secret },
      });
      if (result.approved) {
        key = challenge.secret;
        focusAfterSignIn = true;
        try { sessionStorage.setItem(sessionKey, key); } catch {}
        connect();
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  } catch (error) {
    label("unlock-error", error.message);
    byId("approval").hidden = true;
  } finally {
    start.disabled = Boolean(key);
  }
});

byId("copy-approval").addEventListener("click", async () => {
  const input = byId("approval-command");
  try {
    await navigator.clipboard.writeText(input.value);
    label("approval-status", "Copied. Run the command in a local terminal.");
  } catch {
    input.select();
    label("approval-status", "Copy the selected command.");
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

for (const input of [raw, text]) input.addEventListener("input", () => {
  dirty = true;
  byId("confirm").checked = false;
  label("save-result", "");
  controls();
});
byId("confirm").addEventListener("change", controls);
byId("reset").addEventListener("click", fill);
byId("refresh").addEventListener("click", refresh);
byId("close-terminal").addEventListener("click", () => {
  activeTerminal = terminalPage = null;
  terminalRequest++;
  stopReplay();
  byId("terminal-detail").hidden = true;
  commandEntries("terminal-commands", []);
  try { sessionStorage.removeItem(openKey); } catch {}
  byId("session-placeholder").hidden = false;
  markSession();
});
window.addEventListener("hashchange", () => { if (!byId("dashboard").hidden) showView(true); });
for (const el of document.querySelectorAll(".filters button")) el.onclick = () => setFilter(el.dataset.filter);
document.addEventListener("keydown", (event) => {
  const open = byId("drawer").hasAttribute("data-open");
  if (event.isComposing || event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || byId("dashboard").hidden) return;
  if (event.key === "Escape" && event.target.closest?.("#drawer")) return setDrawer(false);
  // Single-key shortcuts never act from a field.
  if (event.target.matches?.("input, select, textarea")) return;
  if (event.key === "`") {
    event.preventDefault();
    return setDrawer(!open);
  }
  // The rest act only from the page, a heading or a command list.
  if (!(event.target === document.body || event.target.matches?.("h1, h2") || event.target.closest?.(".tape"))) return;
  if (event.key === "/") {
    event.preventDefault();
    go("history");
    byId("search-query").focus();
  }
  const step = { j: 1, k: -1 }[event.key];
  if (!step) return;
  const rows = [...document.querySelectorAll(".tape summary")].filter(row => row.offsetParent);
  const at = rows.indexOf(document.activeElement);
  const next = rows[at < 0 ? 0 : at + step];
  next?.focus({ preventScroll: true });
  next?.scrollIntoView({ block: "nearest" });
});
function findSessions(filter) {
  recordingFilter = filter;
  recordingRows = [];
  renderRecordings();
  label("recording-status", filter ? "Finding sessions…" : "Loading recorded sessions…");
  refreshRecordings(true);
}
byId("recording-search").addEventListener("submit", event => {
  event.preventDefault();
  const query = byId("recording-query").value.trim();
  const since = Date.parse(byId("recording-since").value) || null;
  const before = Date.parse(byId("recording-before").value) || null;
  // "Between" with neither end set is no window at all.
  const span = byId("recording-window").value === "custom" && !since && !before ? "" : byId("recording-window").value;
  if (span === "custom" && since && before && since >= before) return label("recording-status", "The window ends before it starts.");
  findSessions(query || span ? { query, span, since, before } : null);
});
byId("recording-window").addEventListener("change", event => { byId("recording-custom").hidden = event.target.value !== "custom"; });
byId("recording-clear").addEventListener("click", () => {
  byId("recording-search").reset();
  byId("recording-custom").hidden = true;
  findSessions(null);
});
byId("replay-share").addEventListener("input", event => replayView({ share: event.target.value }));
byId("zoom-in").addEventListener("click", () => replayView({ zoom: replayView().zoom + .25 }));
byId("zoom-out").addEventListener("click", () => replayView({ zoom: replayView().zoom - .25 }));
byId("zoom-fit").addEventListener("click", () => replayView({ zoom: 1 }));
replayView();
byId("drawer-toggle").addEventListener("click", () => setDrawer(!byId("drawer").hasAttribute("data-open")));
byId("drawer-close").addEventListener("click", () => setDrawer(false));
byId("search").addEventListener("submit", (event) => {
  event.preventDefault();
  searchHistory(byId("search-query").value.trim());
});
byId("clear-search").addEventListener("click", () => {
  byId("search-query").value = "";
  searchHistory("");
  byId("search-query").focus();
});
byId("terminal-replay").addEventListener("click", () => showInReplay(activeTerminal.recording, 0, true));
window.addEventListener("pagehide", () => {
  clearTimeout(reconnect);
  const connection = socket;
  socket = null;
  connection?.close();
});
window.addEventListener("pageshow", (event) => { if (event.persisted) connect(); });
// The header wraps on narrow screens, and the session view and scroll offsets are sized from it.
new ResizeObserver(([entry]) => document.documentElement.style.setProperty("--header-offset", `${entry.target.offsetHeight}px`))
  .observe(document.querySelector(".app-header"));
if (key) connect();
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
      body: JSON.stringify({
        expected_raw_cap_bytes: baseline.raw_cap_bytes,
        expected_text_cap_bytes: baseline.text_cap_bytes,
        raw_cap_bytes: proposed[0].toString(),
        text_cap_bytes: proposed[1].toString(),
        confirm_lower_caps: lowers && byId("confirm").checked,
      }),
    });
    renderStorage(latest);
    fill();
    result.textContent = "Targets saved. They apply on the next retention sweep.";
  } catch (error) {
    result.classList.add("error");
    result.textContent = error.message;
  } finally {
    busy = false;
    controls();
    await refresh();
  }
});
