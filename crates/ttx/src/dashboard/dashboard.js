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

let key = "";
let manageRetention = false;
let latest = null;
let baseline = null;
let dirty = false;
let busy = false;
let refreshing = false;
let mutation = 0;
let activeTerminal = null;
let activeCommand = null;
let terminalRequest = 0;
let commandRequest = 0;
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
  latest = report.storage;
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

  label("session-count", `${report.sessions.length} active`);
  byId("sessions").hidden = report.sessions.length === 0;
  label("session-empty", report.sessions.length ? "" : "No active terminals reported.");
  const body = byId("sessions").tBodies[0];
  const focusedRecording = document.activeElement?.dataset.recording;
  body.replaceChildren();
  for (const item of report.sessions) {
    const row = body.insertRow();
    const terminal = row.insertCell();
    const title = `pts${item.tty}`;
    if (item.recording) {
      const button = inspectButton(title, () => openTerminal(item.recording, title));
      button.dataset.recording = item.recording;
      terminal.append(button);
      if (focusedRecording === item.recording) button.focus({ preventScroll: true });
    } else {
      terminal.textContent = title;
      terminal.title = "No recording ID yet";
    }
    for (const value of [item.session ?? "Unknown", item.foreground ?? "Unknown", item.owner ?? "Unknown", item.paused ? "Paused or untracked" : "Tracking"]) {
      row.insertCell().textContent = value;
    }
  }

  commandEntries("commands", report.commands);
  label("command-empty", report.history_error ?? (report.commands.length ? "" : "No indexed commands yet."));
  entries("notices", report.notices, (item) => [item.message, `${item.kind} · ${new Date(item.time_ms).toLocaleString()}`]);
  label("health-empty", report.health_error ?? (report.notices.length ? "" : "No capture notices in this daemon run."));
}

function inspectButton(text, inspect) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "inspect";
  button.textContent = text;
  button.addEventListener("click", inspect);
  return button;
}

function commandEntries(id, commands) {
  entries(id, commands, (item) => [
    item.command ?? "Command text unavailable",
    [item.ended === false ? "Open in index" : item.exit === null ? "Exit unknown" : `Exit ${item.exit}`,
      item.directory, item.recording].filter(Boolean).join(" · "),
  ], (item) => item.id && item.recording ? () => openCommand(item) : null);
}

function entries(id, records, describe, action = () => null) {
  const list = byId(id);
  list.replaceChildren(...records.map((record) => {
    const item = document.createElement("li");
    const [name, meta] = describe(record);
    const inspect = action(record);
    const primary = inspect ? inspectButton(name, inspect) : document.createElement("span");
    primary.textContent = name;
    const detail = document.createElement("span");
    detail.className = "meta";
    detail.textContent = meta;
    item.append(primary, detail);
    return item;
  }));
}

function openTerminal(id, title) {
  activeTerminal = { id, title };
  byId("terminal-detail").hidden = false;
  label("terminal-detail-title", `${title} · Command history`);
  byId("terminal-detail-title").focus();
  label("terminal-history-status", "Loading indexed commands…");
  label("terminal-foreground", "");
  commandEntries("terminal-commands", []);
  closeCommand();
  return refreshTerminal();
}

async function refreshTerminal() {
  if (!activeTerminal) return;
  const request = ++terminalRequest;
  try {
    const data = await api(`/api/terminals/${encodeURIComponent(activeTerminal.id)}`);
    if (request !== terminalRequest) return;
    label("terminal-foreground", data.foreground ? `Foreground process · ${data.foreground}` : "Foreground process unknown");
    label("terminal-history-status", data.history_error ?? (data.commands.length
      ? `Recording ${data.recording} · Updated by the indexer`
      : "No commands indexed for this recording yet."));
    commandEntries("terminal-commands", data.commands);
  } catch (error) {
    if (request !== terminalRequest) return;
    label("terminal-history-status", error.message);
    label("terminal-foreground", "");
    commandEntries("terminal-commands", []);
  }
}

function openCommand(item) {
  activeCommand = item;
  byId("command-detail").hidden = false;
  byId("command-detail-title").focus();
  label("selected-command", item.command ?? "Command text unavailable");
  label("command-detail-status", "Loading indexed output…");
  byId("command-output").hidden = true;
  byId("command-replay").hidden = true;
  return refreshCommand();
}

function closeCommand() {
  activeCommand = null;
  commandRequest++;
  byId("command-detail").hidden = true;
}

async function refreshCommand() {
  if (!activeCommand) return;
  const request = ++commandRequest;
  const key = activeCommand.recording.split("/").map(encodeURIComponent).join("/");
  try {
    const detail = await api(`/api/commands/${encodeURIComponent(activeCommand.id)}/${key}`);
    if (request !== commandRequest) return;
    label("selected-command", detail.command ?? "Command text unavailable");
    label("command-detail-status", detail.output
      ? `Indexed output preview · ${detail.method}`
      : "No output preview is indexed for this invocation.");
    label("command-output", detail.output ?? "");
    byId("command-output").hidden = !detail.output;
    byId("command-replay").hidden = !detail.ended;
    label("command-replay-command", `ttx export --store ${detail.recording} --command ${detail.id} > command.cast`);
  } catch (error) {
    if (request !== commandRequest) return;
    label("command-detail-status", error.message);
    byId("command-output").hidden = true;
    byId("command-replay").hidden = true;
  }
}

async function refresh() {
  if (!key || refreshing || busy) return;
  refreshing = true;
  const version = mutation;
  try {
    const report = await api("/api/status");
    if (version !== mutation) return;
    render(report);
    label("connection", manageRetention ? "Connected · Manage retention" : "Connected · Monitor");
    byId("connection").classList.remove("error-tone");
    byId("report-error").hidden = true;
    await Promise.allSettled([refreshTerminal(), refreshCommand()]);
  } catch (error) {
    if (version !== mutation) return;
    if (error.status === 401) {
      key = "";
      manageRetention = false;
      byId("dashboard").hidden = true;
      byId("refresh").hidden = true;
      byId("sign-out").hidden = true;
      byId("approval").hidden = true;
      byId("unlock").hidden = false;
      label("connection", "Locked");
      label("unlock-error", "The session expired. Sign in again.");
      return;
    }
    label("connection", "Daemon unavailable");
    byId("connection").classList.add("error-tone");
    label("report-error", error.message);
    byId("report-error").hidden = false;
    byId("limit-fields").disabled = true;
  } finally {
    refreshing = false;
  }
}

byId("sign-in").addEventListener("click", async () => {
  const start = byId("sign-in");
  start.disabled = true;
  label("unlock-error", "");
  try {
    const challenge = await api("/api/login", { method: "POST" });
    label("approval-command", challenge.approval);
    label("approval-status", "Waiting for approval…");
    byId("approval").hidden = false;
    while (true) {
      const result = await api(`/api/login/${encodeURIComponent(challenge.code)}`, {
        method: "POST", headers: { "X-Ttx-Access": challenge.secret },
      });
      if (result.approved) {
        key = challenge.secret;
        manageRetention = result.manage;
        byId("unlock").hidden = true;
        byId("dashboard").hidden = false;
        byId("refresh").hidden = false;
        byId("sign-out").hidden = false;
        await refresh();
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  } catch (error) {
    label("unlock-error", error.message);
    byId("approval").hidden = true;
  } finally {
    start.disabled = false;
  }
});

byId("copy-approval").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(byId("approval-command").textContent);
    label("approval-status", "Copied. Run the command in a local terminal.");
  } catch {
    label("approval-status", "Select and copy the command above.");
  }
});

byId("sign-out").addEventListener("click", async () => {
  try {
    await api("/api/logout", { method: "POST" });
    window.location.reload();
  } catch (error) {
    if (error.status === 401) return window.location.reload();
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
  const id = activeTerminal?.id;
  activeTerminal = null;
  terminalRequest++;
  byId("terminal-detail").hidden = true;
  closeCommand();
  const button = byId("sessions").querySelector(`button[data-recording="${id}"]`);
  (button ?? byId("refresh")).focus();
});
byId("close-command").addEventListener("click", () => {
  closeCommand();
  byId(activeTerminal ? "terminal-detail-title" : "refresh").focus();
});
setInterval(refresh, 15000);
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
