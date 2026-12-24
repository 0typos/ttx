// Headless, synthetic data only. Intercept every request, including the initial document.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { chromium } = require("playwright-core");

function fixture({ manage = false, empty = false, multiple = false, sizes = null, notices = [], signins = null, activity = [], paused = false }) {
  sessionStorage.setItem("ttx-access", "fixture");
  const now = Date.now();
  const recording = "0195a83d-678b-7043-87ac-000000254102";
  const row = { recording, label: "Build log", created_ms: now - 8000, ended_ms: now - 1000, bytes: 12288, commands: 1, shell: "bash" };
  if (sizes) row.bytes = sizes.log;
  const item = { recording, id: "c1", command: "make test", started_ms: now - 6000, ended_ms: now - 4000,
    started_ns: String(BigInt(now - 6000) * 1000000n), exit: 0, ended: true, method: "shell", output: "ok", output_bytes: 4 };
  if (empty) {
    row.commands = 0;
    localStorage.removeItem("ttx-replay-dock");
    sessionStorage.removeItem("ttx-open");
  }
  const commands = empty ? [] : [item];
  if (multiple) {
    commands.push({ ...item, id: "c2", command: "make clean", exit: 1,
      started_ms: now - 7000, started_ns: String(BigInt(now - 7000) * 1000000n), ended_ms: now - 6500 });
    row.commands = commands.length;
  }
  const report = { history: true, sessions: [], commands, running: [], notices,
    storage: { data_dir: "/fixture", level: "pipes", raw_bytes: "12345", text_bytes: "456", raw_cap_bytes: "102400", text_cap_bytes: "409600" } };
  if (paused) report.sessions.push({ recording, tty: 3, paused: true, procs: [], processes: 0 });
  window.WebSocket = class extends EventTarget {
    constructor() { super(); setTimeout(() => this.dispatchEvent(new Event("open")), 20); }
    send() { this.dispatchEvent(new MessageEvent("message", { data: JSON.stringify({ report, manage }) })); }
    close() {}
  };
  window.replayReads = 0;
  window.sizeReads = 0;
  window.fetch = async (url, options = {}) => {
    if (options.method === "POST") throw new Error("Unexpected write");
    const endpoint = url.split("?")[0].split("/")[2];
    if (endpoint === "sizes") {
      window.sizeReads++;
      if (window.sample?.status === 410) return new Response("Expired", { status: 410 });
      const output = window.sample?.output ?? 22;
      return Response.json({ schema: "ttx.sizes/1", log: row.bytes, output, input: 0,
        metadata: row.bytes - output, stored: row.bytes, ...sizes });
    }
    if (endpoint === "replay" && url.includes("inputs=true")) {
      window.inputReads = (window.inputReads ?? 0) + 1;
      if (window.inputsBusy) return new Response("", { status: 429 });
      if (window.inputsOld) return new Response('{"version":3}\n[0,"o","x"]\n');
      return Response.json(window.inputs ?? { schema: "ttx.inputs/1", inputs: [], total: 0, earlier: 0, late: false, unsubmitted: false, open: false });
    }
    if (endpoint === "replay") {
      window.replayReads++;
      if (window.sample) return new Response(window.sample.text, { status: window.sample.status });
      return new Response(JSON.stringify({ version: 2, width: 80, height: 24, ttx_start_ms: now - 7000 }) + '\n[1,"o","é 東京 👩‍💻"]\n');
    }
    const result = { status: report, terminals: { recording, tty: 3 }, recordings: { recordings: [row], limit: 100 }, history: { commands },
      commands: commands.find(c => c.id === url.split("/")[3]) ?? item, groups: { groups: [] }, access: { keys: [], tokens: [], rules: [], signins }, activity: { events: activity }, search: { hits: [] } };
    return Response.json(result[endpoint] ?? {});
  };
}

async function dashboard(t, options = {}) {
  const browser = await chromium.launch({ executablePath: process.env.CHROME || "/usr/bin/google-chrome", args: ["--disable-background-networking"] });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.setDefaultTimeout(6000);
  await page.addInitScript(fixture, options);
  await page.route("**/*", route => {
    const file = new URL(route.request().url()).pathname.slice(1) || "index.html";
    const player = { "player.js": "asciinema-player.min.js", "player.css": "asciinema-player.css" }[file];
    if (player) return route.fulfill({ path: path.resolve(__dirname, "../crates/ttx/src/dashboard/player", player) });
    if (!["index.html", "filters.js", "widths.js", "terminal.js", "dashboard.css", "dashboard.js", "favicon.svg"].includes(file)) return route.abort();
    return route.fulfill({ path: path.resolve(__dirname, "../crates/ttx/src/dashboard", file) });
  });
  return { page, errors };
}

async function selectRecording(page) {
  const row = page.locator("#recordings .session-row").filter({ hasText: "Build log" }).first();
  await row.evaluate(el => {
    for (let p = el.parentElement; p; p = p.parentElement) if (p.tagName === "DETAILS") p.open = true;
    el.click();
  });
}

test("the dashboard keeps the transcript independent and binds confirmation to one preview", async t => {
  const { page, errors } = await dashboard(t);
  await page.goto("http://127.0.0.1/");
  await selectRecording(page);
  await page.waitForFunction(() => replay && document.querySelector("#terminal-commands details[open] .command-output"));
  await page.setViewportSize({ width: 390, height: 844 });
  const initial = await page.evaluate(() => ({
    player: Boolean(replay.player || replay.watch),
    selected: document.querySelectorAll("#terminal-commands [aria-current]").length,
    overflow: document.documentElement.scrollWidth > innerWidth,
    times: [1, 1.25, 1.5].map(sec => castTime({ base: 100.75, precise: true,
      times: [1, 1.25, 1.5], cuts: [0, 0, 0], starts: [0, 1, 2] }, 100750 + 1000 * sec)),
  }));
  assert.deepEqual(initial, { player: false, selected: 0, overflow: false, times: [.999, 1.249, 1.499] });

  await page.locator("#replay-toggle").click();
  await page.waitForFunction(() => replay?.player && Boolean(replay.watch));
  await page.evaluate(async () => { await replay.player.pause(); await replay.player.seek(1.01); });
  await page.waitForFunction(() => document.querySelector(".ap-term")?.textContent.includes("é 東京 👩‍💻"));
  await page.evaluate(() => { streaming = {}; });
  await page.keyboard.press("Escape");
  assert.equal(await page.evaluate(() => streaming), null);
  await page.waitForFunction(() => replay?.shell && !replay.player && !replay.watch);
  assert.equal(await page.evaluate(() => document.activeElement.id), "replay-toggle");
  const preview = await page.evaluate(async () => {
    const requests = [], original = window.fetch;
    window.fetch = (url, options) => {
      if (url !== "/api/prune") return original(url, options);
      if (!JSON.parse(options.body).preview) throw new Error("Unexpected deletion");
      return new Promise(resolve => requests.push(resolve));
    };
    const day = byId("clear-day"), dialog = byId("clear-dialog"), button = byId("clear-go");
    day.value = "2026-12-07";
    const first = askClear("day");
    await new Promise(resolve => { dialog.addEventListener("close", resolve, { once: true }); dialog.close(); });
    day.value = "2026-12-08";
    const second = askClear("day");
    byId("clear-confirm").value = clearing.phrase;
    byId("clear-confirm").dispatchEvent(new Event("input"));
    const blocked = button.disabled;
    requests[1](Response.json({ preview: true, selection: "b".repeat(64), deleted: 72, bytes: 720, still_written: 0, terminals: 72 }));
    await second;
    const caption = byId("clear-count").textContent;
    requests[0](Response.json({ preview: true, selection: "a".repeat(64), deleted: 0, bytes: 0, still_written: 0 }));
    await first;
    const current = !button.disabled && clearing.body.selection === "b".repeat(64) && byId("clear-count").textContent === caption;
    dialog.close();
    window.fetch = original;
    return { blocked, current };
  });
  assert.deepEqual(preview, { blocked: true, current: true });

  const result = await page.evaluate(async () => {
    const panel = outputPanels.get(document.querySelector("#terminal-commands details[open]"));
    const original = window.fetch;
    const log = "東京 " + "x".repeat(5 << 20) + "ERROR\n";
    window.fetch = async () => new Response('{}\n' + JSON.stringify([1, "o", log]) + '\n');
    await loadPiped(panel);
    const tools = panel.element.querySelector(".preview-tools");
    const partial = !tools.hidden && !panel.shown.includes("ERROR") && panel.element.querySelector(".command-status").textContent.includes("Partial");
    await tools.querySelector(".preview-side").onclick();
    window.fetch = original;
    return { partial, tail: panel.shown.endsWith("ERROR"), styled: styledText(panel.raw).textContent.endsWith("ERROR") };
  });
  assert.deepEqual(result, { partial: true, tail: true, styled: true });
  // Exercise inline formats, focused controls and cancellation without loading
  // private recordings or fetching original bytes on a normal page view.
  await page.evaluate(() => {
    const panel = outputPanels.get(document.querySelector("#terminal-commands details[open]"));
    panel.raw = "界A\r12\r\ne\u0301 👩‍💻\u200b\x1b[31m東京\x1b[0m\n" + "x".repeat(270);
    showOutput(panel, plainText(panel.raw));
    const original = window.fetch;
    window.byteQueries = [];
    window.fetch = (url, options) => {
      if (!url.includes("inspect_bytes")) return original(url, options);
      window.byteQueries.push(url);
      if (window.byteQueries.length === 2) {
        window.pendingBytes = options.signal;
        return new Promise(() => {});
      }
      return Promise.resolve(Response.json({
        schema: "ttx.bytes/1", data: btoa("\0\xff\n"), marks: [[0, "stdout"], [3, "2 bytes missing"]], cut: true,
      }));
    };
  });
  const command = page.locator("#terminal-commands details[open]").first();
  await command.locator(".styled-view").click();
  assert.match(await command.locator(".command-output").textContent(), /^12A\né 👩‍💻東京/);
  await command.locator(".raw-view").click();
  assert.match(await command.locator(".command-output").textContent(), /界A␍12␍\n.*⟨U\+200B⟩␛/);
  await command.locator(".text-view").click();
  assert.deepEqual(await page.evaluate(() => window.byteQueries), []);
  const hex = command.getByRole("button", { name: "Hex", exact: true });
  const unicode = command.getByRole("button", { name: "Unicode", exact: true });
  await hex.click();
  assert.equal(await page.locator("dialog[open]").count(), 0);
  assert.equal(await hex.getAttribute("aria-pressed"), "true");
  assert.equal(await command.locator(".command-output").isVisible(), false);
  await command.locator(".inspect-copy").waitFor({ state: "visible" });
  assert.match(await command.locator(".byte-dump").textContent(), /stdout\n0000  00 ff 0a .*2 bytes missing/s);
  assert.match(await command.locator(".inspect-note").textContent(), /First 3 .*beginning/);
  assert.match(await page.evaluate(() => window.byteQueries[0]), /^\/api\/replay\/[^?]+\?inspect_bytes=true&command=c1$/);
  assert.equal(await command.locator("tbody tr").count(), 0);
  assert.equal(await command.locator(".inspect-pages").isVisible(), false);
  await unicode.click();
  const rows = await command.locator("tbody").textContent();
  for (const code of ["U+0065 U+0301", "U+1F469 U+200D U+1F4BB", "ZERO WIDTH SPACE", "CR LF"]) assert.ok(rows.includes(code), code);
  assert.equal(await command.locator("tbody tr").count(), 256);
  assert.equal(await command.evaluate(el => el.scrollWidth > el.clientWidth || document.documentElement.scrollWidth > innerWidth), false);
  await command.locator(".inspect-next").click();
  assert.equal(await command.locator(".inspect-next").isDisabled(), true);
  await command.locator(".inspect-prev").click();
  assert.equal(await command.locator(".inspect-page").textContent(), "Page 1");
  await hex.click();
  await command.locator(".inspect-copy").waitFor({ state: "visible" });
  assert.equal(await page.evaluate(() => window.byteQueries.length), 1);
  await command.locator(".text-view").click();
  await hex.click();
  await page.waitForFunction(() => window.pendingBytes);
  await command.locator(".raw-view").click();
  await page.waitForFunction(() => pendingBytes.aborted);
  assert.equal(await command.locator(".command-output").isVisible(), true);
  assert.equal(await command.locator(".byte-dump").count(), 0);
  await page.evaluate(() => { outputPanels.get(document.querySelector("#terminal-commands details[open]")).exact = false; });
  await hex.click();
  assert.match(await command.locator(".inspect-note").innerText(), /exact.*command/i);
  await unicode.click();
  assert.equal(await command.locator("tbody tr").count(), 256);
  assert.equal(await page.evaluate(() => window.byteQueries.length), 2);
  await hex.click();
  await command.getByRole("button", { name: "Show terminal hex" }).click();
  await command.locator(".inspect-copy").waitFor({ state: "visible" });
  assert.match(await command.locator(".inspect-note").innerText(), /Terminal output/);
  assert.match(await page.evaluate(() => window.byteQueries[2]), /^\/api\/replay\/[^?]+\?inspect_bytes=true$/);
  const all = page.locator("#whole-output");
  await all.locator("summary").click();
  await all.getByRole("button", { name: "Unicode" }).click();
  assert.match(await all.locator("tbody").innerText(), /U\+6771/);
  assert.equal(await all.locator(".inspect-pages").isVisible(), false);
  assert.equal(await page.evaluate(() => window.byteQueries.length), 3);
  assert.equal(await command.locator(".byte-dump").isVisible(), true);
  await all.getByRole("button", { name: "Hex", exact: true }).click();
  await all.locator(".inspect-copy").waitFor({ state: "visible" });
  assert.match(await page.evaluate(() => window.byteQueries[3]), /^\/api\/replay\/[^?]+\?inspect_bytes=true$/);
  await all.locator("summary").click();
  await all.locator(".byte-dump").waitFor({ state: "detached" });
  assert.equal(await all.locator("[data-whole=text]").getAttribute("aria-pressed"), "true");
  assert.equal(await all.locator("#whole-text").evaluate(el => el.hidden), false);
  await command.locator(".text-view").click();

  const evidence = await page.evaluate(() => {
    renderCapture({ from_ms: 1000, to_ms: 2000, pty_calls: 42, untracked_calls: 7, incomplete_calls: 1,
      missing_pty_bytes: 9, lost_metadata: 0, lost_arguments: 0, unfollowed_commands: 1,
      lost_output_records: 3, missing_output_bytes: 17, limited_output_bytes: 4, skipped_records: 0,
      boot: "fixture", byte_map: 11, object: "test", acknowledged_cursor: "12345678901234567890", synced_ms: null });
    return byId("capture-counters").textContent;
  });
  for (const text of ["9 B of output missed", "4 B outside", "12345678901234567890", "sync unconfirmed"]) assert.ok(evidence.includes(text));

  const scans = await page.evaluate(() => {
    const snapshot = storage => {
      renderService(storage, 300000);
      return [byId("scan-summary").textContent, byId("scan-summary").classList.contains("warn"),
        byId("service-summary").textContent, byId("service-facts").textContent];
    };
    const normal = snapshot({ index_progress: { completed_ms: 282000, duration_ms: 240 },
      service: { cpu_millicores: 185, memory_bytes: 1073741824, anon_bytes: 104857600, file_bytes: 524288000,
        reclaimable_slab_bytes: 314572800, memory_high_bytes: null, high_events: 0 } });
    return [normal, snapshot({ index_progress: { started_ms: 290000 } }),
      snapshot({ index_progress: { completed_ms: 100000 } }), snapshot({ index_progress: { retrying: true } }),
      snapshot({ indexer: "ttx" }), snapshot({})];
  });
  assert.match(scans[0][0], /Full scan 18.0 s ago/);
  assert.equal(scans[0][1], false);
  assert.match(scans[0][2], /18.5%.*1 GiB/);
  assert.match(scans[0][3], /240 ms.*100 MiB.*500 MiB.*300 MiB.*throttles0/);
  assert.match(scans[1][0], /Scanning/);
  assert.equal(scans[2][1], true);
  assert.match(scans[3][0], /Retrying/);
  assert.match(scans[4][0], /Waiting/);
  assert.deepEqual(scans[5], ["· Indexer disabled", false, "", ""]);

  const origins = await page.evaluate(() => {
    const run = { recording: "runs/1000/" + replay.recording, commands: 1, created_ms: Date.now(), label: "Unidentified job" };
    recordingRows = [run];
    renderRecordings();
    const visible = byId("recordings").textContent.includes(run.label);
    listedSessions.set(run.recording, { ...run, launcher: "ttx 42" });
    return { visible, origin: originOf(run) };
  });
  assert.deepEqual(origins, { visible: true, origin: "ttx exec" });

  const progressive = await page.evaluate(async () => {
    const original = window.fetch, previous = recordingFilter;
    const slow = [];
    const row = { recording: replay.recording, last_ms: Date.now(), label: "Fast match", commands: 1, hits: 0, sample: "build" };
    window.fetch = (url, opts) => {
      if (!url.startsWith("/api/sessions?")) return original(url, opts);
      const q = new URL(url, location.href).searchParams;
      if (q.get("query") === "next") return Response.json({ sessions: [], complete: true });
      if (q.get("source") === "commands") return Response.json({ sessions: [row], next: "more", complete: false });
      return new Promise(resolve => slow.push({ resolve, signal: opts.signal }));
    };
    recordingFilter = { query: "first" };
    const first = refreshRecordings(true);
    await new Promise(resolve => setTimeout(resolve, 10));
    const early = recordingRows[0]?.label === row.label && sessionSearch.busy;
    recordingFilter = { query: "next" };
    await refreshRecordings(true);
    for (const delayed of slow) delayed.resolve(Response.json({ sessions: [row], complete: true }));
    await first;
    recordingFilter = previous;
    window.fetch = original;
    return { early, cancelled: slow.filter(delayed => delayed.signal.aborted).length, rows: recordingRows.length };
  });
  assert.deepEqual(progressive, { early: true, cancelled: 2, rows: 0 });
  assert.deepEqual(errors, []);
});

test("a pinned replay leaves command names readable beside the open session list", async t => {
  const { page, errors } = await dashboard(t, { multiple: true });
  await page.setViewportSize({ width: 1200, height: 800 });
  await page.goto("http://127.0.0.1/");
  await selectRecording(page);
  await page.locator("#replay-open").click();
  await page.locator("#replay-pin").click();
  await page.locator("#replay .ap-term").waitFor();
  const session = page.locator("#terminal-detail");
  const names = session.locator(".command-name");
  assert.ok(await names.first().evaluate(el => el.clientHeight <= Math.ceil(parseFloat(getComputedStyle(el).lineHeight))),
    "a short command should fit on one line even in a narrow pane");
  assert.ok(await session.locator(".tape-scroll").evaluate(el => el.scrollWidth <= el.clientWidth),
    "reading the exit status should not require horizontal scrolling");
  await session.getByLabel("Sort loaded commands").selectOption("oldest");
  assert.equal(await names.first().textContent(), "make clean");
  await session.locator(".command-head").filter({ hasText: "make test" }).click();
  await session.getByRole("button", { name: "Failed 1" }).click();
  assert.deepEqual(await session.locator(".command-name:visible").allTextContents(), ["make clean"]);
  assert.deepEqual(errors, []);
});

test("an active command filter can be cleared even when it hides the only result", async t => {
  const { page, errors } = await dashboard(t);
  await page.addInitScript(() => localStorage.setItem("ttx-filters", JSON.stringify({
    tape: [{ field: "command", op: "is", value: "another command" }],
  })));
  await page.goto("http://127.0.0.1/");
  await selectRecording(page);
  await page.getByText(/No loaded command passes/).waitFor();
  await page.locator("#tape-filters").getByText(/^Filters/).click();
  await page.getByRole("button", { name: /Remove condition 1/ }).press("Enter");
  await page.locator("#terminal-commands .command-output").filter({ hasText: "東京" }).waitFor();
  assert.equal(await page.locator("#terminal-commands .command-head").evaluate(el => el === document.activeElement), true);
  assert.deepEqual(errors, []);
});

test("a short recording leaves at least half the phone screen for command output", async t => {
  const { page, errors } = await dashboard(t);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("http://127.0.0.1/");
  await page.locator("#drawer-toggle").click();
  await selectRecording(page);
  const session = page.locator("#terminal-detail");
  const output = session.locator("#terminal-commands .command-output");
  await output.filter({ hasText: "東京" }).waitFor();
  assert.ok(await output.evaluate(el => el.getBoundingClientRect().top < innerHeight / 2));
  assert.equal(await session.getByLabel("Sort loaded commands").isVisible(), false);
  assert.equal(await session.getByLabel("Filter loaded commands").isVisible(), false);
  assert.equal(await session.getByRole("button", { name: /show the shell's prompt/i }).count(), 1);
  assert.equal(await session.getByText(/Cut by time/).isVisible(), true);
  await session.getByText("Marks and tags").press("Enter");
  await session.getByLabel("Add a tag").fill("build");
  await session.getByLabel("Add a tag").press("Enter");
  await session.getByRole("button", { name: "Remove the tag build" }).click();
  await session.getByText("About this session").click();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  assert.ok(await output.evaluate(el => el.clientHeight > 0 && el.closest(".tape-scroll").clientHeight > 0));
  assert.deepEqual(errors, []);
});

test("a paused session never falls back to its saved shell in either process view", async t => {
  const { page, errors } = await dashboard(t, { paused: true });
  await page.goto("http://127.0.0.1/");
  await page.locator("#sessions .session-row").filter({ hasText: "Paused" }).first().evaluate(row => row.click());
  await page.locator("#session-state").filter({ hasText: "paused" }).waitFor({ state: "attached" });
  await page.locator("#about-label").filter({ hasText: "Build log" }).waitFor({ state: "attached" });
  for (const id of ["about-process", "about-tree", "session-facts"]) {
    assert.doesNotMatch(await page.locator("#" + id).textContent(), /bash/);
  }
  assert.match(await page.locator("#about-process").textContent(), /paused/i);
  assert.doesNotMatch(await page.locator("#terminal-follow").innerText(), /New commands|capture track/);
  assert.deepEqual(errors, []);
});

test("pause guidance follows the live terminal, its managed alias and the daemon's confirmation", async t => {
  const { page, errors } = await dashboard(t, { paused: true });
  await page.goto("http://127.0.0.1/");
  const row = page.locator("#sessions .session-row").first();
  await row.evaluate(el => el.click());
  await page.locator("#about-label").filter({ hasText: "Build log" }).waitFor({ state: "attached" });
  const note = page.locator("#terminal-follow");
  await page.evaluate(() => {
    const session = shownSessions[0];
    const managed = "owned/1000/" + session.recording;
    window.pauseReport = (reason, extra = {}) => render({ pause_sample_ms: 1000, sessions: [{
      ...session, managed, paused: Boolean(reason), pause_reason: reason, session: "shell-name", foreground: "command-name",
      procs: [{ role: "foreground", container: "test", container_label: "private-container" }], ...extra,
    }] });
    window.pauseReport("manual");
    watched[0].recording = managed;
    sets.follow.push(terminalFor(managed, "test", true));
    markSession();
  });
  const following = page.locator("#following .session-row").first();
  await page.evaluate(() => {
    setDrawer(true, false);
    byId("following-box").open = true;
    byId("sessions").closest("details").open = true;
  });
  await row.focus();
  for (const [reason, label, advice] of [
    ["manual", "Manual pause", "ttx capture resume"],
    ["untracked", "Tracking off", "ttx capture track"],
    ["private", "Privacy protected", "private session"],
    ["attached", "Attachment paused", "detach"],
    ["relay", "Private relay", "nested terminal"],
    ["resume", "Ready to resume", "ttx capture track"],
    ["future", "Capture paused", "did not report a reason"],
  ]) {
    await page.evaluate(reason => window.pauseReport(reason), reason);
    assert.equal(await row.evaluate(el => el === document.activeElement), true, "keeps focus in the original list");
    for (const el of [row, following, note]) {
      assert.ok((await el.textContent()).includes(label), label);
      assert.doesNotMatch(await el.textContent(), /shell-name|command-name|private-container/);
    }
    assert.ok((await note.textContent()).includes(advice), advice);
    if (reason === "resume") {
      const selected = await page.evaluate(() => {
        const selection = getSelection();
        selection.selectAllChildren(byId("terminal-follow").querySelector("code"));
        render({});
        return selection.toString();
      });
      assert.equal(selected, "ttx capture track");
    }
    assert.equal(await page.locator("#terminal-detail .follow").isVisible(), false);
    assert.equal(await page.locator("#replay-live").evaluate(el => el.hidden), true);
    assert.doesNotMatch(await page.locator("#session-facts").textContent(), /shell-name|command-name|private-container/);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.evaluate(() => {
    learnLabel(shownSessions[0].recording, "A very long session name that would otherwise hide the state");
    window.pauseReport("resume");
    setDrawer(true, false);
  });
  assert.ok(await row.evaluate(el => {
    const state = el.querySelector(".session-row-state");
    return state.getBoundingClientRect().right <= state.parentElement.getBoundingClientRect().right + 1;
  }));
  await page.evaluate(() => setDrawer(false, false));
  const initial = await page.evaluate(() => {
    window.pauseReport("timed", { pause_until_ms: 2600 });
    window.timedRow = byId("sessions").firstElementChild;
    render({});
    return byId("terminal-follow").textContent;
  });
  assert.match(initial, /2s left/);
  await note.filter({ hasText: "Checking capture" }).waitFor({ state: "attached" });
  assert.equal(await page.evaluate(() => window.timedRow === byId("sessions").firstElementChild), true);
  assert.equal(await page.locator("#session-state").textContent(), "paused");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await page.evaluate(() => window.pauseReport(null));
  assert.equal(await page.locator("#session-state").textContent(), "live");
  assert.match(await note.textContent(), /New commands/);
  assert.doesNotMatch(await following.textContent(), /Paused|Checking/);
  assert.equal(await page.locator("[data-pause-until]").count(), 0);
  await page.evaluate(() => {
    window.pauseReport("timed", { pause_until_ms: 600_000 });
    closeSessions();
    window.pauseReport(null);
  });
  assert.equal(await page.locator("[data-pause-until]").count(), 0);
  assert.deepEqual(errors, []);
});

test("editing one session keeps the other paused rows masked and up to date", async t => {
  const { page, errors } = await dashboard(t, { paused: true });
  await page.goto("http://127.0.0.1/");
  await page.locator("#sessions .session-row").first().waitFor({ state: "attached" });
  const state = await page.evaluate(() => {
    setDrawer(true, false);
    const first = shownSessions[0];
    const other = { ...first, recording: "0195a83d-678b-7043-87ac-000000254103", tty: 4, paused: false, session: "previous-shell" };
    sets.follow.push(terminalFor(other.recording, "pts4", true));
    render({ sessions: [first, other] });
    nameSession(byId("sessions").firstElementChild, first.recording);
    const field = naming.querySelector("input");
    field.value = "Work in progress";
    render({ sessions: [first, { ...other, paused: true, pause_reason: "relay" }] });
    return { focused: field === document.activeElement, value: field.value,
      lists: ["sessions", "following"].map(id => byId(id).textContent) };
  });
  assert.equal(state.focused, true);
  assert.equal(state.value, "Work in progress");
  for (const list of state.lists) {
    assert.match(list, /Private relay/);
    assert.doesNotMatch(list, /previous-shell/);
  }
  assert.deepEqual(errors, []);
});

test("one selected terminal shows raw output, metadata and the smaller stored file", async t => {
  const sizes = { log: 323406, output: 13, metadata: 323393, stored: 27282, input_metadata: 323172, input_events: 4688 };
  const { page, errors } = await dashboard(t, { empty: true, sizes });
  await page.goto("http://127.0.0.1/");
  await page.evaluate(() => {
    window.sample = { status: 200, text: '{"version":2,"width":80,"height":24}\n[1,"o","Test output\\r\\n"]\n' };
  });
  await page.locator("#recordings .session-row").first().waitFor({ state: "attached" });
  assert.equal(await page.evaluate(() => window.sizeReads), 0);
  await selectRecording(page);
  const header = page.locator("#session-facts");
  await header.getByText("13 B output").waitFor();
  assert.match(await header.innerText(), /0 commands · 13 B output · 315.8 KiB metadata/);
  await page.locator("#about > summary").click();
  const about = await page.locator("#about-log").innerText();
  for (const detail of ["315.8 KiB (323,393 B)", "99.996%", "315.8 KiB (323,406 B)",
    "26.6 KiB (27,282 B)", "315.6 KiB (323,172 B)", "4,688 input events"]) assert.ok(about.includes(detail), detail);
  await page.evaluate(() => { renderMeta(); renderTape(); });
  assert.equal(await page.evaluate(() => window.sizeReads), 1);

  // A slow, on-demand measurement cannot leak into a different selection.
  await page.evaluate(() => {
    recordingRows[0].bytes = 128 << 20;
    renderMeta();
    const original = window.fetch;
    window.fetch = (url, options) => url.startsWith("/api/sizes/") ? new Promise(resolve => {
      window.finishSize = () => { resolve(Response.json({ schema: "ttx.sizes/1", output: 42 })); return options.signal.aborted; };
    }) : original(url, options);
  });
  assert.equal(await page.evaluate(() => window.sizeReads), 1);
  await header.getByRole("button", { name: "Show byte split" }).click();
  await page.evaluate(() => openSession("runs/1000/demo"));
  assert.equal(await page.evaluate(() => window.finishSize()), true);
  assert.equal(await page.evaluate(() => window.sizeReads), 1);
  assert.doesNotMatch(await header.innerText(), /42 B|byte split/);
  assert.equal(await page.locator("#about-log").isVisible(), false);
  assert.deepEqual(errors, []);
});

test("a 12 KiB log with no visible text explains why in both the transcript and replay", async t => {
  const { page, errors } = await dashboard(t, { empty: true });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.setViewportSize({ width: 390, height: 844 });
  for (const [kind, events, expected] of [
    ["metadata", [], /no output events.*metadata/i],
    ["controls", [[1, "o", "\x1b]0;window "], [2, "o", "title\x07\x1b["], [3, "o", "32m"]], /only controls/i],
    ["cleared", [[1, "o", "real output\r\x1b[2K"]], /cleared or overwritten/i],
    ["paused", [[1, "m", "paused"], [2, "m", "private"]], /paused.*private/i],
    ["loss", [[1, "o", " "], [2, "m", "gap: 3 events lost"]], /3 events lost/],
    ["expired", null, /expired/i],
  ]) {
    await page.goto("http://127.0.0.1/");
    const sample = events ? { status: 200, text: [{ version: 2, width: 80, height: 24 }, ...events].map(e => JSON.stringify(e)).join("\n") + "\n" }
      : { status: 410, text: "Part of the raw recording expired." };
    if (events) sample.output = events.reduce((n, [, type, data]) => n + (type === "o" ? Buffer.byteLength(data) : 0), 0);
    await page.evaluate(value => { window.sample = value; }, sample);
    await page.locator("#drawer-toggle").click();
    await page.locator("#recordings .session-row").first().waitFor({ state: "attached" });
    assert.equal(await page.evaluate(() => window.replayReads), 0);
    await selectRecording(page);
    await page.waitForFunction(() => byId("whole-status").textContent && byId("whole-status").textContent !== "Loading…");
    assert.equal(await page.locator("#terminal-detail .tape-bar").isVisible(), false);
    assert.equal(await page.locator("#tape-filters").isVisible(), false);
    assert.equal(await page.locator("#replay-open").isVisible(), true);
    const header = await page.locator("#session-facts").textContent();
    if (events) assert.ok(header.includes(`${sample.output} B output · 12 KiB metadata`), header);
    else assert.match(header, /12 KiB log incl. metadata · Retry byte split/);
    assert.match(await page.locator("#whole-status").innerText(), expected, kind);
    assert.equal(await page.locator("[data-whole=hex]").isVisible(), kind === "cleared" || kind === "controls" || kind === "loss");
    await page.locator("#replay-toggle").click();
    await page.waitForFunction(() => replay && !replay.shell && (replay.empty || replay.failed || replay.player && replay.note));
    assert.match(await page.locator("#replay-status").innerText(), expected, kind);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    if (kind === "cleared") {
      await page.evaluate(async () => {
        window.sample = { status: 410, text: "Recording expired." };
        await loadWhole(true);
      });
      assert.match(await page.locator("#replay-status").innerText(), /expired/i);
      assert.equal(await page.locator(".player-box .ap-player").count(), 0);
      assert.match(await page.locator("#session-facts").textContent(), /Retry byte split/);
      assert.equal(await page.locator("#about-log").evaluate(el => el.hidden), true);
    }
    await page.locator("#replay-hide").click();
  }
  assert.deepEqual(errors, []);
});

test("capture evidence explains only the limited part of command output", async t => {
  const { page, errors } = await dashboard(t);
  await page.goto("http://127.0.0.1/#storage");
  await page.locator('#storage-tabs [data-pane="health"]').click();
  const evidence = page.locator("#capture-evidence");
  await evidence.locator("summary").click();
  const render = fields => page.evaluate(fields => {
    renderCapture({ from_ms: 1000, to_ms: 2000, missing_output_bytes: 1024 ** 3,
      limited_output_bytes: 12 * 1024 ** 2 + 12 * 1024 + 1, ...fields });
    return byId("capture-counters").innerText;
  }, fields);
  const reasons = { output_ceiling_bytes: 1, output_rate_bytes: 12 * 1024 ** 2,
    output_write_limit_bytes: 8192, output_contention_bytes: 4096 };
  const text = await render(reasons);
  for (const part of ["1 GiB total", "12 MiB outside", "1 B past the lifetime cap",
    "12 MiB over the rate limit", "8 KiB over the per-write cap", "4 KiB skipped when writers overlapped"]) {
    assert.ok(text.includes(part), part);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await evidence.evaluate(el => el.scrollWidth > el.clientWidth), false);
  assert.match(await render({}), /Breakdown unavailable/);
  assert.doesNotMatch(await render({ limited_output_bytes: 0 }), /Why limited|writers overlapped/);
  assert.deepEqual(errors, []);
});

test("health acknowledgements survive reloads and reading the log never reopens old issues", async t => {
  const missed = { run: "a", seq: 1, time_ms: 1000, kind: "byte-drop", message: "capture missed part or all of 9 terminal writes (a gap in the recordings)" };
  const failed = { run: "a", seq: 2, time_ms: 1000, kind: "indexer", message: "the indexer exited (signal 9)" };
  const extra = { ...missed, seq: 3, time_ms: 61000, message: "17 more of the above in the last minute" };
  const routine = { run: "a", seq: 4, time_ms: 61000, kind: "retention-age", message: "4 segments expired" };
  const reports = [routine, extra, failed, missed];
  const { page, errors } = await dashboard(t, { notices: reports });
  await page.goto("http://127.0.0.1/#storage");
  await page.locator('#storage-tabs [data-pane="health"]').click();
  const issues = page.locator("#notices");
  const drops = issues.locator('[data-kind="byte-drop"]');
  const log = page.locator("#health-log");
  const badge = page.locator("#health-count");
  assert.equal(await issues.locator("li").count(), 2);
  assert.equal(await badge.locator("b").textContent(), "2");
  assert.match(await drops.innerText(), /26 terminal writes/);
  assert.match(await drops.innerText(), /replay/i);
  await drops.locator("summary").click();
  await page.evaluate(list => renderNotices(list, "Updates paused"), reports);
  for (const text of ["Host-wide", "17 more", "9 terminal writes"]) assert.ok((await drops.innerText()).includes(text));
  await drops.getByRole("button", { name: /Acknowledge/ }).click();
  assert.equal(await badge.locator("b").textContent(), "1");
  assert.match(await page.locator("#health-error").innerText(), /Updates paused/);
  assert.match(await issues.innerText(), /indexer/);
  await page.reload();
  await log.locator(":scope > summary").click();
  await log.locator("li").first().waitFor();
  assert.equal(await log.locator("li").count(), 4);
  assert.equal(await log.getByText("Acknowledged", { exact: true }).count(), 2);
  assert.equal(await log.getByText("Routine", { exact: true }).count(), 1);
  assert.equal(await badge.locator("b").textContent(), "1");
  await page.getByRole("button", { name: "Acknowledge all" }).click();
  for (const selector of ["#notice-count", "#health-count"]) assert.equal(await page.locator(selector).isVisible(), false);
  assert.equal(await log.getByText("Acknowledged", { exact: true }).count(), 3);
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /9 terminal writes|signal 9/);

  // Same millisecond and a new daemon reusing a sequence number are both new reports.
  await page.evaluate(list => renderNotices(list), [{ ...failed, run: "b" }, { ...extra, seq: 5 }, ...reports]);
  assert.equal(await badge.locator("b").textContent(), "2");
  assert.match(await drops.innerText(), /17 terminal writes/);
  assert.equal(await log.locator("li").count(), 6);
  await drops.getByRole("button", { name: /capture evidence/i }).click();
  assert.ok(await page.locator("#capture-evidence[open] summary").isVisible());
  assert.deepEqual(errors, []);
});

test("cleared notices migrate once and recovery retires the disk warning", async t => {
  const failure = { run: "a", seq: 1, time_ms: 500, kind: "storage-failing", message: "Disk full" };
  const recovery = { ...failure, seq: 2, time_ms: 600, kind: "storage-recovered", message: "Writing again" };
  const old = { ...failure, seq: 3, time_ms: 700, kind: "meta-drop", message: "3 process events were lost" };
  const { page, errors } = await dashboard(t, { notices: [old] });
  await page.addInitScript(() => localStorage.setItem("ttx-notices-cleared", "700"));
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("http://127.0.0.1/#storage");
  await page.locator('#storage-tabs [data-pane="health"]').click();
  assert.equal(await page.locator("#notice-count").isVisible(), false);
  await page.evaluate(items => renderNotices(items), [recovery, failure, old]);
  const issues = page.locator("#notices");
  assert.equal(await issues.locator("li").count(), 1);
  assert.match(await issues.innerText(), /Writing again/);
  await page.locator("#health-log summary").click();
  await page.locator("#health-log").getByText("Recovered", { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await page.evaluate(item => renderNotices([item]), { ...failure, run: "b" });
  await issues.getByRole("button", { name: /usage and limits/i }).click();
  assert.equal(await page.locator('#storage-tabs [data-pane="usage"]').getAttribute("aria-selected"), "true");
  assert.deepEqual(errors, []);
});

test("clearing one report keeps its neighbours, recovery history and later reports distinct", async t => {
  const first = { run: "a", seq: 1, time_ms: 1000, kind: "run-capacity", message: "9 execution events omitted" };
  const more = { ...first, seq: 2, message: "17 more of the above in the last minute" };
  const failure = { ...first, seq: 3, kind: "storage-failing", message: "Disk full" };
  const recovery = { ...first, seq: 4, kind: "storage-recovered", message: "Writing again" };
  const routine = { ...first, seq: 5, kind: "retention-output-age", message: "4 commands' or runs' kept output expired past the output age" };
  const reports = [routine, recovery, failure, more, first];
  const { page, errors } = await dashboard(t, { notices: reports });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("http://127.0.0.1/#storage");
  await page.locator('#storage-tabs [data-pane="health"]').click();
  const log = page.locator("#health-log");
  const rows = log.locator("li");
  const clear = row => row.getByRole("button", { name: /^Clear/ }).click();
  const issues = page.locator("#notices");
  const openLog = () => log.locator(":scope > summary").click();
  await openLog();
  await rows.first().locator("summary").click();
  await rows.first().getByText(/retention-output-age/).waitFor();
  assert.match(await rows.first().innerText(), /retention-output-age/);
  assert.match(await rows.first().innerText(), /4 commands/);
  assert.match(await rows.first().innerText(), /retention.output_max_age/);
  assert.ok(await rows.first().getByRole("button", { name: /review configuration/i }).isVisible());
  await rows.nth(3).locator("summary").click();
  await rows.nth(3).getByText(/run-capacity/).waitFor();
  await page.evaluate(list => renderNotices(list), reports);
  assert.ok(await rows.nth(3).locator("details[open] summary").evaluate(el => el === document.activeElement));
  for (const text of ["17 execution events", "17 more", "tracking limit", "run-capacity"]) assert.ok((await rows.nth(3).innerText()).includes(text), text);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await clear(rows.nth(3));
  assert.match(await issues.innerText(), /9 execution events/);
  await clear(rows.nth(1));
  await clear(rows.first());
  assert.equal(await rows.count(), 2);
  await page.reload();
  await openLog();
  await rows.first().waitFor();
  assert.equal(await rows.count(), 2);
  assert.equal(await log.getByText("Recovered", { exact: true }).count(), 1);
  assert.equal(await issues.locator("li").count(), 1);
  await log.getByLabel(/Show cleared/).check();
  assert.equal(await rows.count(), 5);
  assert.equal(await log.getByText("Cleared", { exact: true }).count(), 3);
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /Disk full|17 more|Writing again/);
  await page.evaluate(list => renderNotices(list), [{ ...more, seq: 6 }, ...reports]);
  assert.match(await issues.innerText(), /26 execution events/);
  await issues.locator("summary").click();
  await clear(issues.locator("details p").first());
  assert.match(await issues.innerText(), /9 execution events/);
  await clear(issues.locator("details p").first());
  assert.equal(await page.locator("#health-count").isVisible(), false);
  await log.getByLabel(/Show cleared/).uncheck();
  await clear(rows.first());
  assert.ok(await log.getByText(/All reports cleared/).isVisible());
  assert.equal(await rows.count(), 0);
  assert.deepEqual(errors, []);
});

test("a key edit needs its own approval and recorded changes stay separate from health alerts", async t => {
  const signins = {
    port: 18792, current: "this",
    sessions: [{ id: "this", how: "security key laptop", may: "manage", created_ms: 900, last_seen_ms: 1000 }],
    passkeys: [{ name: "laptop", may: "manage", version: "v1", created_ms: 900 }],
  };
  const activity = [{ id: "mutation-1", kind: "passkey-changed", target: "laptop", actor: "Login UID 1000",
    before: "monitor", after: "manage", message: "Sign-ins ended: 1", time_ms: 3000 }];
  const { page, errors } = await dashboard(t, { signins, activity });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("http://127.0.0.1/#access");
  await page.locator('#access-tabs [data-pane="passkeys"]').click();
  const edit = page.getByRole("button", { name: "Edit permissions for laptop" });
  const log = page.locator("#health-log");
  const code = page.locator("#change-code");
  await edit.click();
  assert.match(await page.locator("#change-sessions").innerText(), /including this one/);
  assert.ok(await page.locator("#change-submit").isDisabled());
  await page.selectOption("#change-access", "delete");
  assert.equal(await page.locator("#change-command").innerText(), "sudo ttx dashboard code --port 18792 --passkey laptop --set-access delete");
  await code.fill("DEMO-ONLY");
  await page.selectOption("#change-access", "monitor");
  assert.equal(await code.inputValue(), "");
  assert.ok(await page.locator("#change-submit").isDisabled());
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await code.fill("DEMO-ONLY");
  await page.locator("#change-cancel").click();
  assert.equal(await code.inputValue(), "");
  await edit.click();
  await page.selectOption("#change-access", "monitor");
  await code.fill("DEMO-ONLY");
  await page.evaluate(async () => {
    const fetch = window.fetch;
    window.fetch = async (url, options) => {
      const response = await fetch(url, options);
      if (url !== "/api/access") return response;
      const data = await response.json();
      data.signins.passkeys[0].version = "v2";
      return Response.json(data);
    };
    await loadAccess();
  });
  assert.equal(await code.inputValue(), "");
  assert.ok(await page.locator("#passkey-change").isHidden());
  assert.match(await page.locator("#passkey-result").innerText(), /changed or was revoked/);
  await page.locator("#access .open-events").click();
  const row = log.locator("li").first();
  await row.locator("summary").click();
  await row.getByText("Login UID 1000").waitFor();
  for (const text of ["Passkey permissions changed", "monitor", "manage", "Sign-ins ended: 1"]) {
    assert.ok((await row.innerText()).includes(text));
  }
  assert.ok(await page.locator("#health-count").isHidden());
  await row.getByRole("button", { name: /^Clear/ }).click();
  assert.equal(await log.locator("li").count(), 0);
  assert.doesNotMatch(await page.evaluate(() => JSON.stringify(localStorage)), /laptop|Login UID|DEMO-ONLY/);
  await page.reload();
  await log.locator(":scope > summary").click();
  await log.getByLabel("Show cleared").check();
  assert.equal(await log.getByText("Cleared", { exact: true }).count(), 1);
  await page.locator('#dashboard-nav [href="#access"]').click();
  await page.getByRole("button", { name: "Revoke for laptop" }).click();
  assert.ok(await page.locator("#change-access").isHidden());
  assert.match(await page.locator("#change-command").innerText(), /--set-access revoke/);
  await page.evaluate(() => {
    const fetch = window.fetch;
    window.fetch = async (url, options) => {
      if (url !== "/api/passkey/change") return fetch(url, options);
      window.change = JSON.parse(options.body);
      return Response.json({ signed_out: true, ended: 1 });
    };
  });
  await code.fill("DEMO-ONLY");
  await page.locator("#change-submit").click();
  await page.locator("#unlock").waitFor();
  assert.deepEqual(await page.evaluate(() => window.change), { name: "laptop", action: "revoke", version: "v1", code: "DEMO-ONLY" });
  assert.match(await page.locator("#unlock-error").innerText(), /laptop revoked/);
  assert.equal(await code.inputValue(), "");
  assert.equal(await log.locator("li").count(), 0);
  assert.deepEqual(errors, []);
});

test("the storage bars show the volume and ttx by part, and say when a part is unknown", async t => {
  const { page, errors } = await dashboard(t);
  await page.goto("http://127.0.0.1/#storage");
  await page.locator("#storage-title").waitFor();
  const GiB = 2 ** 30;
  const show = disk => page.evaluate(([disk, GiB]) => {
    renderDisk({ disk, filesystem_available_bytes: String(1500 * GiB), filesystem_total_bytes: String(1800 * GiB) },
      Date.parse("2026-12-23T06:45:00Z"));
    const bar = id => {
      const pieces = [...byId(id).children].filter(piece => !piece.hidden);
      return { parts: pieces.map(piece => piece.className), widths: pieces.map(piece => piece.getBoundingClientRect().width),
        legend: [...byId(id + "-legend").children].map(item => item.textContent), name: byId(id).getAttribute("aria-label"),
        total: byId(id + "-total").textContent, hidden: byId(id + "-box").hidden };
    };
    return { volume: bar("volume"), store: bar("store"), note: byId("store-note").textContent };
  }, [disk, GiB]);
  const disk = { total_bytes: 19 * GiB + 2 * 2 ** 20, recordings_bytes: 4 * GiB, text_bytes: 4 * GiB, output_bytes: 3 * GiB,
    index_bytes: 5 * GiB, host_log_bytes: 3 * GiB, other_bytes: 2 * 2 ** 20, oldest: "2026-12-23T06:00:00Z" };
  const { volume, store, note } = await show(disk);
  assert.deepEqual(volume.legend, ["ttx 19 GiB", "Other files 281 GiB", "Free 1.5 TiB"]);
  assert.deepEqual(store.parts, ["recordings", "text", "output", "index", "host_log", "other"]);
  assert.deepEqual(store.legend, ["Recordings 4 GiB", "Searchable text 4 GiB", "Command output 3 GiB", "Search index 5 GiB",
    "Host log 3 GiB", "Other ttx files 2 MiB"]);
  assert.deepEqual([volume.total, store.total], ["1.8 TiB", "19 GiB"]);
  for (const bar of [volume, store]) {
    assert.equal(bar.name, bar.legend.join(", "));
    assert.ok(bar.widths.every(width => width >= 3), String(bar.widths));
  }
  // Widths are the shares: the index is five parts to the recordings' four.
  assert.ok(Math.abs(store.widths[3] / store.widths[0] - 5 / 4) < 0.02, String(store.widths));
  assert.match(note, /oldest figure is 45m 0s old/);
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT + "-wide.png" });

  const partly = await show({ ...disk, total_bytes: null, text_bytes: null });
  assert.equal(partly.store.legend[1], "Searchable text —");
  assert.deepEqual(partly.volume.legend.slice(0, 2), ["ttx —", "Everything else 300 GiB"]);
  assert.equal(partly.store.total, "");
  assert.match(partly.note, /not measured yet/);
  // An older daemon sends no parts.
  const older = await show(undefined);
  assert.deepEqual([older.volume.parts, older.store.hidden], [["beside", "free"], true]);

  await show(disk);
  await page.setViewportSize({ width: 390, height: 844 });
  for (const id of ["#volume-legend", "#store-legend"]) {
    assert.equal(await page.locator(id).evaluate(el => el.scrollWidth > el.clientWidth), false);
  }
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT + "-narrow.png" });
  assert.deepEqual(errors, []);
});

test("compaction previews a single owner and streams pack savings before apply", async t => {
  const { page, errors } = await dashboard(t, { manage: true });
  await page.goto("http://127.0.0.1/#storage");
  await page.locator("#compact-panel summary").click();
  await page.evaluate(() => {
    const original = window.fetch;
    window.compactRequests = [];
    window.fetch = (url, options) => {
      if (url !== "/api/compact") return original(url, options);
      window.compactRequests.push(JSON.parse(options.body));
      const p = { checked: 3, changed: 2, deferred: 0, failed: 0, before: 4194304, after: 1048576, workspace: 273678336 };
      return new Response(JSON.stringify({ ...p, done: false }) + "\n" + JSON.stringify({ ...p, done: true }) + "\n");
    };
  });
  const input = page.locator("#compact-uid"), apply = page.locator("#compact-apply");
  await input.fill("1000");
  await page.locator("#compact-preview").click();
  await apply.waitFor();
  assert.match(await page.locator("#compact-state").innerText(), /Pack files could shrink by 3 MiB/);
  await input.fill("1001");
  assert.equal(await apply.isVisible(), false);
  await page.locator("#compact-preview").click();
  await apply.click();
  await page.getByText("Pack files shrank by 3 MiB", { exact: true }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.compactRequests), [
    { uid: 1000, apply: false }, { uid: 1001, apply: false }, { uid: 1001, apply: true }
  ]);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.locator("#compact-panel").evaluate(el => el.scrollWidth > el.clientWidth), false);
  assert.deepEqual(errors, []);
});

test("a relay is subdivided into its inputs, who gave each and what it brought", async t => {
  const { page, errors } = await dashboard(t, { multiple: true });
  await page.addInitScript(() => {
    const input = { at_ms: Date.now(), source: "keyboard", principal: null, mixed: false, overlap: false, bytes: 3, returns: 1, withheld: false, sent: null,
      sent_shown: null, prompt: "far$", line: "ls", output: "a b\r\n", output_bytes: 5, output_cut: false, gap: false };
    window.inputs = { schema: "ttx.inputs/1", total: 203, earlier: 200, late: false, unsubmitted: false, open: false, inputs: [
      { ...input, at_ms: null, source: null, bytes: 0, returns: 0, prompt: null, line: null, output: "Welcome\r\n", output_bytes: 9 },
      input,
      { ...input, source: "queue", principal: "uid1000/bot", bytes: 7, sent: "uptime\r", sent_shown: true, line: "uptime", output: " up 3 days\r\n", output_bytes: 12 },
      { ...input, source: "queue", principal: "uid1000/bot", bytes: null, sent: null, sent_shown: false, prompt: "Password:", line: null, output: "<img src=x onerror=alert(1)>\r\n", output_bytes: 30, gap: true },
    ] };
    const original = window.fetch;
    window.fetch = async (url, options) => {
      const answer = await original(url, options);
      if (!/^\/api\/(status|commands|history|terminals)/.test(url)) return answer;
      const text = (await answer.text()).replaceAll("make test", "ssh far").replaceAll('"id":"c1"', '"id":"c1","sender":"uid1000/bot"');
      return new Response(text, { status: answer.status });
    };
  });
  await page.goto("http://127.0.0.1/");
  await page.locator("#recordings .session-row").first().waitFor({ state: "attached" });
  await selectRecording(page);
  const relay = page.locator("#terminal-commands .command-entry").filter({ hasText: "ssh far" });
  await relay.waitFor();
  assert.match(await relay.locator(".command-sender").innerText(), /from uid1000\/bot/);
  if (!await relay.locator(".command-fold").evaluate(fold => fold.open)) await relay.locator(".command-head").click();
  const exchanges = relay.locator(".exchange");
  await exchanges.nth(3).waitFor();
  const said = await exchanges.allInnerTexts();
  assert.match(said[0], /Before any input[\s\S]*Welcome/);
  assert.match(said[1], /far\$ ls[\s\S]*keyboard[\s\S]*3 B in · 5 B out[\s\S]*a b/);
  assert.match(said[2], /uptime[\s\S]*from uid1000\/bot[\s\S]*up 3 days/);
  assert.match(said[3], /Password: Sent, but the terminal did not show the same text[\s\S]*<img[\s\S]*not recorded/);
  assert.doesNotMatch(said[3], /null|B in/);
  assert.match(await relay.locator(".inputs-note").innerText(), /last 3 of 203/);
  assert.equal(await page.evaluate(() => window.inputReads), 1);

  // Any other command keeps the fold shut and reads nothing until it is opened.
  const plain = page.locator("#terminal-commands .command-entry").filter({ hasText: "make clean" });
  await plain.locator(".command-head").click();
  await plain.locator(".command-output").waitFor({ state: "attached" });
  assert.equal(await plain.locator(".command-inputs").evaluate(fold => fold.open), false);
  assert.equal(await page.evaluate(() => window.inputReads), 1);
  await plain.locator(".command-inputs > summary").click();
  await page.waitForFunction(() => window.inputReads === 2);
  assert.deepEqual(errors, []);

  // An entry that did not change stays the same element when the document is read again.
  assert.deepEqual(await relay.locator(".command-inputs").evaluate(fold => {
    const before = [...fold.querySelectorAll(".exchange")];
    const next = structuredClone(window.inputs);
    next.inputs.shift();
    next.inputs[2].output = "changed";
    next.inputs.push({ ...next.inputs[0], line: "last" });
    showInputs(fold, next);
    const after = [...fold.querySelectorAll(".exchange")];
    return [after.length, after[0] === before[1], after[1] === before[2], after[2] === before[3]];
  }), [4, true, true, false]);
});

test("a script given to ssh is shown with its command, on a terminal and in a run", async t => {
  const { page, errors } = await dashboard(t, { multiple: true });
  await page.addInitScript(() => {
    window.inputs = { schema: "ttx.inputs/1", total: 0, earlier: 0, late: false, unsubmitted: false, open: false, inputs: [], scripts_total: 2, scripts: [
      { at_ms: Date.now(), pid: 7, name: "deploy.sh", size: 60, offset: 60, cut: false, text: "if true; then\n\techo '<img src=x onerror=alert(1)>'\nfi\n" },
      { at_ms: Date.now(), pid: 8, name: "long.sh", size: 70000, offset: 9, cut: true, text: "echo a\u202eb\n" },
    ] };
  });
  await page.goto("http://127.0.0.1/");
  await page.locator("#recordings .session-row").first().waitFor({ state: "attached" });
  await selectRecording(page);
  const entry = page.locator("#terminal-commands .command-entry").filter({ hasText: "make clean" });
  await entry.locator(".command-head").click();
  await entry.locator(".command-inputs > summary").click();
  const scripts = entry.locator(".exchange");
  await scripts.nth(1).waitFor();
  const said = await scripts.allInnerTexts();
  assert.match(said[0], /deploy\.sh[\s\S]*script file[\s\S]*3 lines · 60 B/);
  assert.match(said[0], /\techo '<img/);
  assert.doesNotMatch(said[0], /had been read/, "ssh reads a small script at once");
  assert.match(said[1], /first 1 line of 68\.4 KiB ·[\s\S]*a⟨U\+202E⟩b[\s\S]*Its first 9 B had been read/);
  assert.match(await entry.locator(".inputs-count").innerText(), /2 scripts/);
  assert.match(await entry.locator(".inputs-note").innerText(), /not divided/);

  // A run's command says nothing of input unless a script is found.
  const run = (answer, busy = false) => page.evaluate(async ({ answer, busy }) => {
    const element = byId("output-template").content.firstElementChild.cloneNode(true);
    const panel = { element, fold: element, item: { id: "c9", recording: "runs/1/x", method: "kernel-argv" } };
    outputPanels.set(element, panel);
    const kept = window.inputs;
    window.inputs = answer ?? kept;
    window.inputsBusy = busy;
    setTimeout(() => { window.inputsBusy = false; }, 200);
    await findScripts(panel);
    window.inputs = kept;
    outputPanels.delete(element);
    const fold = element.querySelector(".command-inputs");
    return [fold.hidden, fold.querySelectorAll(".exchange").length];
  }, { answer, busy });
  assert.deepEqual(await run(), [false, 2]);
  assert.deepEqual(await run(undefined, true), [false, 2], "a busy server is asked again");
  assert.deepEqual(await run({ schema: "ttx.inputs/1", inputs: [], total: 0 }), [true, 0]);
  assert.deepEqual(errors, []);
});

test("inputs are asked for again when the server was busy, and an older daemon is said", async t => {
  const { page, errors } = await dashboard(t, { multiple: true });
  await page.addInitScript(() => { window.inputsBusy = true; });
  await page.goto("http://127.0.0.1/");
  await page.locator("#recordings .session-row").first().waitFor({ state: "attached" });
  await selectRecording(page);
  const plain = page.locator("#terminal-commands .command-entry").filter({ hasText: "make clean" });
  await plain.locator(".command-head").click();
  await plain.locator(".command-inputs > summary").click();
  const note = plain.locator(".inputs-note");
  await note.filter({ hasText: "busy" }).waitFor();
  await page.evaluate(() => { window.inputsBusy = false; window.inputsOld = true; });
  await note.filter({ hasText: "Update ttxd" }).waitFor();
  assert.equal(await page.evaluate(() => window.inputReads), 2);
  assert.deepEqual(errors, []);
});

test("commands given to a program sit under it, with who gave each and the path it took", async t => {
  const { page, errors } = await dashboard(t, { multiple: true });
  await page.addInitScript(() => {
    const original = window.fetch;
    window.fetch = async (url, options) => {
      const answer = await original(url, options);
      if (!/^\/api\/(status|commands|history|terminals)/.test(url)) return answer;
      const text = await answer.text();
      const whole = JSON.parse(text);
      const add = commands => {
        const base = commands.find(item => item.id === "c1");
        if (!base) return;
        Object.assign(base, { command: "ssh far", method: "osc133", sender: "keyboard", pid: 4200, ppid: null });
        const nested = (id, command, sender, after) => ({ ...base, id, command, sender, pid: null, ppid: 4200,
          started_ms: base.started_ms + after, started_ns: String(BigInt(base.started_ns) + BigInt(after) * 1000000n), ended_ms: base.started_ms + after + 100 });
        commands.push(nested("n1", "hostname", "keyboard", 500), nested("n2", "uptime", "uid1000/bot", 900));
        commands.sort((a, b) => b.started_ms - a.started_ms);
        window.nested = commands;
      };
      if (whole.commands) add(whole.commands);
      const id = url.split("?")[0].split("/")[3];
      const one = /^\/api\/commands\//.test(url) && window.nested?.find(item => item.id === id);
      return Response.json(one || whole);
    };
  });
  await page.goto("http://127.0.0.1/");
  await page.locator("#recordings .session-row").first().waitFor({ state: "attached" });
  await selectRecording(page);
  const rows = page.locator("#terminal-commands .command-entry");
  const names = () => rows.locator(".command-name").allInnerTexts();
  await rows.nth(3).waitFor();
  assert.deepEqual(await names(), ["uptime", "hostname", "ssh far", "make clean"]);
  await page.locator("#command-tools [data-order=process]").click();
  assert.deepEqual(await names(), ["ssh far", "hostname", "uptime", "make clean"]);
  assert.deepEqual(await rows.evaluateAll(list => list.map(row => row.dataset.depth ?? "")), ["", "1", "1", ""]);
  assert.equal(await page.locator("#command-tools .sort").inputValue(), "process");
  assert.equal(await rows.nth(0).locator(".command-given").innerText(), "2 commands: 1 keyboard, 1 from uid1000/bot");
  assert.equal(await rows.nth(1).locator(".command-sender").innerText(), "keyboard");
  const uptime = rows.nth(2);
  if (!await uptime.locator(".command-fold").evaluate(fold => fold.open)) await uptime.locator(".command-head").click();
  const path = uptime.locator(".command-path");
  await path.waitFor();
  assert.match(await path.innerText(), /uid1000\/bot, sent → this terminal → ssh far → the shell inside it\s*inferred/);
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT + "-process.png" });

  // Its commands are listed, so the relay does not divide the same bytes a second time unasked.
  const relay = rows.nth(0);
  if (!await relay.locator(".command-fold").evaluate(fold => fold.open)) await relay.locator(".command-head").click();
  await relay.locator(".command-inputs").waitFor();
  assert.equal(await relay.locator(".command-path").isVisible(), false);
  assert.equal(await relay.locator(".command-inputs").evaluate(fold => fold.open), false);

  // A command that shows a session says where that session's commands are.
  const shown = await page.evaluate(() => {
    const element = document.createElement("div");
    element.innerHTML = '<p class="command-path" hidden></p>';
    const began = recordingRows[0].created_ms;
    recordingRows.push({ recording: "owned/1000/ops", label: "ops", created_ms: began + 200 });
    showPath({ element, item: { command: "ttx shell --name ops", method: "osc133", started_ms: began, ended_ms: null } });
    recordingRows.pop();
    return [element.innerText, element.querySelector("button")?.textContent];
  });
  assert.deepEqual(shown, ["The commands given in it are in that session's own recording: ops", "ops"]);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT + "-process-narrow.png" });
  assert.deepEqual(errors, []);
});
