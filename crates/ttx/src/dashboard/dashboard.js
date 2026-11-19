"use strict";
const byId = (id) => document.getElementById(id);
const units = "BKMGT";
const api = async (path, init = {}) => {
  const response = await fetch(path, {
    ...init,
    headers: { "X-Ttx-Access": key, ...init.headers },
    cache: "no-store",
  });
  if (!response.ok) throw new Error(await response.text() || `HTTP ${response.status}`);
  return response.json();
};

let key = "";
let latest = null;
let baseline = null;
let dirty = false;
let busy = false;
let refreshing = false;
let mutation = 0;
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
  byId("limit-fields").disabled = false;

  label("session-count", `${report.sessions.length} active`);
  byId("sessions").hidden = report.sessions.length === 0;
  label("session-empty", report.sessions.length ? "" : "No active terminals reported.");
  const body = byId("sessions").tBodies[0];
  body.replaceChildren();
  for (const item of report.sessions) {
    const row = body.insertRow();
    for (const value of [`pts${item.tty}`, item.session ?? "Unknown", item.owner ?? "Unknown", item.processes, item.paused ? "Paused or untracked" : "Tracking"]) {
      row.insertCell().textContent = value;
    }
  }

  entries("commands", report.commands, (item) => [
    item.command ?? "Command text unavailable",
    [item.exit === null ? "Exit unknown" : `Exit ${item.exit}`, item.directory, item.recording, item.id].filter(Boolean).join(" · "),
  ]);
  label("command-empty", report.history_error ?? (report.commands.length ? "" : "No indexed commands yet."));
  entries("notices", report.notices, (item) => [item.message, `${item.kind} · ${new Date(item.time_ms).toLocaleString()}`]);
  label("health-empty", report.health_error ?? (report.notices.length ? "" : "No capture notices in this daemon run."));
}

function entries(id, records, describe) {
  const list = byId(id);
  list.replaceChildren(...records.map((record) => {
    const item = document.createElement("li");
    const [name, meta] = describe(record);
    const primary = document.createElement(id === "commands" ? "code" : "span");
    primary.textContent = name;
    const detail = document.createElement("span");
    detail.className = "meta";
    detail.textContent = meta;
    item.append(primary, detail);
    return item;
  }));
}

async function refresh() {
  if (!key || refreshing || busy) return;
  refreshing = true;
  const version = mutation;
  try {
    const report = await api("/api/status");
    if (version !== mutation) return;
    render(report);
    label("connection", "Daemon connected");
    byId("connection").classList.remove("error-tone");
    byId("report-error").hidden = true;
  } catch (error) {
    if (version !== mutation) return;
    label("connection", "Daemon unavailable");
    byId("connection").classList.add("error-tone");
    label("report-error", error.message);
    byId("report-error").hidden = false;
    byId("limit-fields").disabled = true;
  } finally {
    refreshing = false;
  }
}

byId("access").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  try {
    key = (await file.text()).trim();
    if (!/^[a-f0-9]{64}$/.test(key)) throw new Error("Choose the dashboard access file.");
    await api("/api/session");
    byId("unlock").hidden = true;
    byId("dashboard").hidden = false;
    byId("refresh").hidden = false;
    await refresh();
  } catch (error) {
    key = "";
    label("unlock-error", error.message === "HTTP 401" ? "This file did not unlock the dashboard." : error.message);
  } finally {
    event.target.value = "";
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
setInterval(refresh, 15000);
byId("retention").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (save.disabled || busy) return;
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
