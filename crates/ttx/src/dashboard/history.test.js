"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const source = require("node:fs").readFileSync(require.resolve("./dashboard.js"), "utf8");

// Run the page's own handlers with just the controls and responses each test uses.
// Top-level functions end at an unindented brace. No browser or live store is needed.
function page(names, overrides = {}) {
  const controls = new Map();
  const byId = id => {
    if (!controls.has(id)) controls.set(id, { textContent: "", parentElement: {}, setAttribute() {} });
    return controls.get(id);
  };
  const context = vm.createContext({
    Transcript: require("./terminal.js"), clip: require("./terminal.js").clip,
    URLSearchParams, AbortController, TextEncoder, byId, listedSessions: new Map(), listingWindowed: false, watched: [], outputPanels: new Map(),
    label(id, text) { byId(id).textContent = text; },
    ...overrides,
  });
  for (const name of (names + " inspectInline clearInspection").split(" ")) {
    const fn = source.match(new RegExp("^(?:async )?function " + name + "\\([\\s\\S]*?^}", "m"));
    assert.ok(fn, name);
    vm.runInContext(fn[0], context);
  }
  return context;
}

const item = { recording: "session", id: "018c256f-0000-7567-8201-410123458920", started_ns: "9000000000" };

test("a paused or unresolved live session never inherits a recorded container", () => {
  const p = page("sessionContainer");
  const listed = { container: "docker:" + "a".repeat(64), container_label: "docker · aaaaaaaaaaaa" };
  const leader = { ...listed, role: "session" };
  const front = { role: "foreground", container: "containerd:" + "b".repeat(64), container_label: "containerd · bbbbbbbbbbbb" };
  assert.equal(p.sessionContainer(null, listed), listed);
  assert.equal(p.sessionContainer({ procs: [front, leader] }, listed), leader);
  assert.equal(p.sessionContainer({ procs: [front] }, listed), null);
  assert.equal(p.sessionContainer({ paused: true, procs: [leader] }, listed), null);
  assert.equal(p.sessionContainer(null, {}), null);
});

test("live rows distinguish a container foreground command from its host shell", () => {
  const p = page("liveRow sessionContainer showPause pauseText", {
    labelOf: () => null, liveFacts: () => null, document: { createElement: () => ({}) },
    sessionRow: (_id, _title, textContent) => ({
      textContent, querySelector() { return this; },
      replaceChildren(child) { this.textContent = child.textContent; },
    }),
  });
  const front = { role: "foreground", container: "podman:" + "b".repeat(64), container_label: "podman · bbbbbbbbbbbb" };
  const live = { recording: "id", tty: 2, session: "bash", foreground: "make", procs: [front] };
  assert.match(p.liveRow(live).textContent, /foreground podman · bbbbbbbbbbbb/);
  const paused = p.liveRow({ ...live, paused: true, pause_reason: "manual" });
  assert.equal(paused.textContent, "Manual pause");
  assert.match(paused.title, /ttx capture resume/);
  assert.doesNotMatch(paused.title, /podman|make|bash/);
  const same = p.liveRow({ ...live, procs: [{ ...front, role: "session" }, front] });
  assert.equal(same.textContent.split("podman").length, 2, "show the same container only once");
});

test("both short and expanded container labels copy the full runtime-ready ID", () => {
  let copied;
  const p = page("containerButton", {
    button: (textContent, onclick) => ({ textContent, onclick }),
    copy: (_element, id) => { copied = id; },
  });
  const id = "cafe".repeat(16);
  const proc = { container: `docker:${id}`, container_label: "docker · cafecafecafe" };
  for (const full of [true, false]) {
    copied = null;
    const button = p.containerButton(proc, full);
    assert.equal(button.textContent, full ? proc.container : proc.container_label);
    button.onclick();
    assert.equal(copied, id);
  }
});

test("the recovery report preserves a crash bound and the journal covers the whole interval", () => {
  const p = page("recoveryTimes investigate");
  const crash = {
    kind: "unclean-start",
    message: "Recorder stopped unexpectedly. Last confirmed at 2026-12-15T01:00:00.000Z. Ready at 2026-12-15T02:00:00.000Z. Recorder offline for at most 60 min 0 s. Ready 4.000 s after boot.",
  };
  const times = p.recoveryTimes(crash);
  assert.equal(times.label, "Last confirmed");
  assert.equal(times.duration, "at most 60 min 0 s");
  assert.equal(times.note, "Ready 4.000 s after boot.");
  const button = {};
  p.investigate(button, {}, times.ready, times);
  assert.ok(button.title.includes(`--since @${times.from / 1000 - 300}`));
  assert.equal(p.recoveryTimes({ ...crash, message: "Previous time unknown." }), null);
  assert.equal(p.recoveryTimes({
    kind: "recorder-restarted",
    message: "Stopped at 2026-12-15T01:00:00.000Z. Ready at 2026-12-15T01:00:00.115Z. Recorder offline for 0.115 s.",
  }).duration, "0.115 s");
});

test("a tail beginning at an event boundary still has the preceding grapheme context", async () => {
  const cast = [{}, [0, "o", "a".repeat(65535) + "e"], [1, "o", "\u0301abc"]];
  const p = page("castEvents", {
    key: "", outputLimit: 4, Response, TextDecoderStream,
    fetch: async () => new Response(cast.map(event => JSON.stringify(event)).join("\n")),
  });
  const { events, cut } = await p.castEvents("/fixture", undefined, null, undefined, true);
  assert.equal(cut, true);
  assert.equal(p.clip(events.map(event => event[2]).join(""), 4, true), "abc");
});

test("a live first command without a preview reveals the transcript only once", async () => {
  const fold = { open: true };
  const p = page("refreshCommand commandPath showOutput revealTranscript", {
    whole: { initial: fold }, showPrompt: false, showFacts() {}, loadInputs() {}, tail: null,
    tapeFilters: { active: () => false }, api: async () => ({ ...item, ended: false, output: null }),
  });
  const panel = { item, fold, element: { querySelector: p.byId } };
  p.outputPanels.set(fold, panel);
  const transcript = p.byId("whole-output");
  await p.refreshCommand(panel);
  assert.equal(transcript.open, true);
  transcript.open = false;
  await p.refreshCommand(panel);
  assert.equal(transcript.open, false);
});

test("an empty pipe cast proves silence only with a confirmed zero", async () => {
  const p = page("loadPiped replayPath showOutput", {
    castEvents: async () => ({ events: [] }), outputLimit: 4096, plainText: text => text, showPrompt: false, showFacts() {},
  });
  for (const bytes of [null, 12, 0]) {
    const panel = { item: { ...item, output_bytes: bytes }, fold: { open: true }, element: { querySelector: p.byId } };
    p.outputPanels.set(panel.fold, panel);
    await p.loadPiped(panel);
    const notice = p.byId(".command-status").textContent;
    assert.ok(notice);
    assert.equal(notice.includes("wrote nothing"), bytes === 0);
  }
});

test("Refresh fetches the open transcript again, without polling a closed one", async () => {
  let calls = 0, live = true;
  const p = page("refreshDetails loadWhole drawWhole replayPath", {
    document: { body: { dataset: {} }, querySelectorAll: () => [] },
    castLive: () => live, whole: { recording: item.recording, view: "text" }, outputLimit: 4096,
    castEvents: async () => ({ events: ++calls === 1 ? [] : [[1, "o", "now visible"]] }),
    plainText: text => text, size: String,
    refreshTerminal() {}, refreshOutputs() {}, refreshRecordings() {},
  });
  p.byId("whole-output").open = true;
  await p.loadWhole();
  await p.refreshDetails(true);
  assert.equal(p.byId("whole-text").textContent, "now visible");
  await p.refreshDetails();
  assert.equal(calls, 2);
  live = false;
  await p.refreshDetails();
  await p.refreshDetails();
  assert.equal(calls, 3);
  p.byId("whole-output").open = false;
  await p.refreshDetails(true);
  assert.equal(calls, 3);
});

test("a refresh preserves the full UUID tie breaker across a page boundary", async () => {
  const earlier = { ...item, id: "018c256f-0000-7567-8201-410123458919" };
  const first = { commands: [item], next: item.started_ns + "-" + item.id };
  const replies = [first, { commands: [earlier], next: null }, first];
  const p = page("invocation commandPage", { api: async () => replies.shift() });
  const list = p.historyPage = p.commandPage("older", {}, true, () => {});
  await list.load();
  await list.older();
  await list.refresh();
  assert.deepEqual(Array.from(list.rows(), row => row.id), [item.id, earlier.id]);
  assert.equal(list.more(), false);
});

test("a highlighted newest command does not skip earlier commands on Play", async () => {
  const played = [];
  const rows = [9, 5, 2].map(ms => ({ ...item, id: String(ms), started_ms: ms }));
  const p = page("invocation playStream stopStream", {
    tapeRows: () => rows, watched: [item], streaming: null, replay: null, replays: new Map(),
    showInReplay: (_, ms) => played.push(ms),
  });
  p.byId("terminal-commands").querySelector = () => ({ dataset: { invocation: p.invocation(rows[0]) } });
  await p.playStream();
  assert.deepEqual(played, [2, 5, 9]);
});

function search(api) {
  const p = page("loadOutput commandPath invocation resolveHits", {
    api, renderFound() {}, performance, SEARCH_PAGES: 8,
    found: { filter: {}, hits: [], details: new Map(), abort: new AbortController() },
  });
  return p;
}

test("unfinished output continues to the next hit without a click", async () => {
  const requests = [];
  const p = search(async url => {
    requests.push(url);
    return requests.length === 1 ? { hits: [], next: "carry", unfinished: true }
      : { hits: [{ match: "needle" }], next: null };
  });
  await p.loadOutput();
  assert.equal(p.found.hits[0]?.match, "needle");
  assert.match(requests[1], /cursor=carry/);
});

test("paging remains available during a slow invocation lookup", async () => {
  const detail = Promise.withResolvers();
  const p = search(async url => url.startsWith("/api/search?")
    ? { hits: [{ command_id: item.id, recording: item.recording }], next: "more" }
    : detail.promise);
  const loading = p.loadOutput();
  await new Promise(resolve => setImmediate(resolve));
  const button = p.byId("older-output");
  assert.equal(button.disabled, false);
  assert.equal(button.hidden, false);
  detail.resolve(item);
  await loading;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.found.details.get(p.invocation(item)), item);
});

test("an incomplete session search never claims there are no matches", async () => {
  const p = page("refreshRecordings moreSessions", { sessionSearch: null,
    key: "signed in", recordingFilter: { query: "find" }, recordingRequest: 0, recordingRefreshAt: 0,
    cabinetFilters: { span: () => [] }, recordingRows: [], listingVersion: null, renderRecordings() {},
    api: async () => ({ sessions: [], complete: false }),
  });
  await p.refreshRecordings(true);
  assert.match(p.byId("recording-status").textContent, /partial|incomplete|so far/i);
});

test("Find accumulates matches without replacing session command totals", async () => {
  const listedSessions = new Map([["known", { commands: 9 }], ["quiet", { commands: 0 }], ["uncounted", { commands: null }]]);
  const match = (recording, last_ms, commands, hits) => ({ recording, last_ms, commands, hits, sample: null, label: null });
  const replies = {
    commands: [
      { sessions: [match("known", 60, 1, 0)], next: "older", complete: false },
      { sessions: [match("known", 10, 2, 0)], complete: true },
    ],
    output: [{ sessions: [match("known", 50, 0, 1), match("quiet", 40, 0, 1), match("uncounted", 30, 0, 1)], complete: true }],
    names: [{ sessions: [{ ...match("unlisted", 20, 0, 0), label: "find" }], complete: true }],
  };
  const p = page("refreshRecordings moreSessions count", { sessionSearch: null, listedSessions,
    key: "signed in", recordingFilter: { query: "find" }, recordingRequest: 0, recordingRefreshAt: 0,
    cabinetFilters: { span: () => [] }, recordingRows: [], listingVersion: null, renderRecordings() {},
    api: async url => replies[new URLSearchParams(url.split("?")[1]).get("source")].shift(),
  });
  await p.refreshRecordings(true);
  assert.equal(p.recordingByKey.get("known").commands, 9);
  assert.equal(p.recordingByKey.get("known").matchingCommands, 1);
  assert.equal(p.recordingByKey.get("quiet").commands, 0);
  assert.equal(p.recordingByKey.get("uncounted").commands, null);
  assert.ok(p.recordingByKey.get("unlisted").commands == null);
  await p.moreSessions();
  const known = p.recordingByKey.get("known");
  assert.equal(known.commands, 9);
  assert.equal(known.matchingCommands, 3);
  assert.equal(known.hits, 1);
  assert.equal(listedSessions.get("known").commands, 9);
  assert.equal(p.recordingRows[0], known, "an older match must not shift a session down the list");
});

test("a session start window narrows both endpoints before the page limit", async () => {
  const urls = [];
  const p = page("refreshRecordings moreSessions", { sessionSearch: null,
    key: "signed in", recordingFilter: null, recordingRequest: 0, recordingRefreshAt: 0, recordingsEarly: 0,
    cabinetFilters: { span: () => [100, 199] }, recordingRows: [], listingVersion: "old", renderRecordings() {},
    api: async url => { urls.push(url); return { recordings: [], sessions: [], complete: true }; },
  });
  await p.refreshRecordings(true);
  p.recordingFilter = { query: "find" };
  await p.refreshRecordings(true);
  assert.equal(urls[0], "/api/recordings?started_since_ms=100&started_before_ms=200");
  assert.equal(urls[1], "/api/sessions?query=find&since_ms=100&before_ms=200&source=commands");
  p.cabinetFilters.span = () => [-100, -50];
  await p.refreshRecordings(true);
  assert.equal(urls[4], "/api/sessions?query=find&since_ms=0&before_ms=0&source=commands");
});

test("a stuck cursor stops and a cancelled page cannot add stale results", async () => {
  const p = search(async () => ({ hits: [], unfinished: true, next: "stuck" }));
  await p.loadOutput();
  assert.match(p.found.error, /advance/);
  p.api = async () => { p.found.abort.abort(); return { hits: [item] }; };
  await p.loadOutput();
  assert.equal(p.found.hits.length, 0);
});

test("a failed lookup does not strand the final page that arrived while it waited", async () => {
  const detail = Promise.withResolvers();
  let pages = 0;
  const p = search(async url => {
    if (url.startsWith("/api/search?")) {
      const first = ++pages === 1;
      return { hits: [{ command_id: first ? "missing" : item.id, recording: item.recording }], next: first ? "more" : null };
    }
    if (url.includes("missing")) return detail.promise;
    return item;
  });
  await p.loadOutput();
  await p.loadOutput();
  detail.reject(new Error("busy"));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(p.found.lookupError, true);
  assert.equal(p.found.details.get(p.invocation(item)), item);
});

test("an exec clip preserves real output matching the command and never needs a prompt lookup", async () => {
  const paths = [];
  const p = page("loadFullOutput replayPath showOutput revealTranscript", {
    whole: {}, showPrompt: false, outputLimit: 4096, plainText: text => text, showFacts() {},
    castEvents: async path => { paths.push(path); return { events: [[0, "o", "hello"]] }; },
  });
  const panel = { item: { ...item, method: "exec-argv", command: "hello", ended: true }, fold: { open: true }, element: { querySelector: p.byId } };
  p.outputPanels.set(panel.fold, panel);
  await p.loadFullOutput(panel);
  assert.deepEqual(paths, ["/api/replay/session?command=" + item.id]);
  assert.equal(panel.shown, "hello");
});

test("expired exact output never falls back to a neighbour's text", async () => {
  const paths = [];
  const p = page("loadFullOutput replayPath showOutput revealTranscript", {
    whole: {}, showPrompt: false, showFacts() {},
    castEvents: async path => { paths.push(path); throw Object.assign(new Error("Recording expired."), { status: 410 }); },
  });
  const panel = { item: { ...item, method: "osc133" }, text: "surviving index preview", fold: { open: true }, element: { querySelector: p.byId } };
  p.outputPanels.set(panel.fold, panel);
  await p.loadFullOutput(panel);
  assert.deepEqual(paths, ["/api/replay/session?command=" + item.id]);
  assert.match(p.byId(".command-status").textContent, /indexed preview.*expired/i);
});

test("piped expiry notices are not passed off as retained command bytes", async () => {
  const p = page("loadPiped replayPath showOutput", {
    castEvents: async () => ({ events: [[0, "o", "[its output expired]"]], streams: { stdout: { state: "expired" } } }),
    outputLimit: 4096, plainText: text => text, showPrompt: false, showFacts() {}, size: String,
  });
  const panel = { item: { ...item, output_bytes: 12288 }, fold: { open: true }, element: { querySelector: p.byId } };
  p.outputPanels.set(panel.fold, panel);
  await p.loadPiped(panel);
  const status = p.byId(".command-status").textContent;
  assert.match(status, /stdout expired/i);
  assert.doesNotMatch(status, /shown in full|wrote nothing/);
  assert.ok(!panel.raw);
});

test("visible text does not hide loss or privacy markers in the same recording", async () => {
  const events = [{}, [0, "m", "paused"], [1, "m", "private"], [2, "m", "gap: 3 events lost"], [3, "o", "back"]];
  const p = page("loadWhole drawWhole castEvents replayPath", {
    key: "", Response, TextDecoderStream, fetch: async () => new Response(events.map(e => JSON.stringify(e)).join("\n")),
    document: { querySelectorAll: () => [] }, castLive: () => false, castKept: () => null,
    whole: { recording: item.recording }, outputLimit: 4096, plainText: text => text, size: String,
  });
  await p.loadWhole();
  assert.equal(p.byId("whole-text").textContent, "back");
  for (const why of [/paused/i, /private/i, /3 events lost/]) assert.match(p.byId("whole-status").textContent, why);
});

test("a change in retained segments invalidates a cached replay", async () => {
  let loads = 0;
  const row = { recording: item.recording, bytes: 12288, ended_ms: 1 };
  const p = page("castText castKept replayPath", {
    key: "test", casts: new Map(), castRoom: 4096, recordingRows: [row],
    castFinal: () => true, castLive: () => false,
    fetch: async () => ++loads === 1 ? new Response("cached replay") : new Response("expired", { status: 410 }),
  });
  await p.castText(item.recording);
  assert.equal((await p.castText(item.recording)).text, "cached replay");
  row.bytes = 200;
  await assert.rejects(p.castText(item.recording), { status: 410 });
  assert.equal(loads, 2);
});

test("a loaded player is replaced when retention changes the log size", () => {
  const recording = item.recording;
  const state = { player: {}, fetched: 1000, bytes: 12288, ended_ms: 1 };
  const row = { recording, bytes: 12288, ended_ms: 1 };
  const p = page("showInReplay", {
    replays: new Map([[recording, state]]), replayDock: { open: true }, activeRecording: () => false,
    focusReplay() {}, seekReplay: () => "seek", loadReplay: () => "reload",
  });
  p.listedSessions.set(recording, row);
  assert.equal(p.showInReplay(recording, 0, true), "seek");
  row.bytes = 200;
  assert.equal(p.showInReplay(recording, 0, true), "reload");
});

test("an expired live command keeps only its indexed preview across refresh", async () => {
  const detail = { ...item, ended: true, output: "indexed", method: "exec-argv" };
  const p = page("refreshCommand commandPath loadFullOutput replayPath showOutput revealTranscript", {
    whole: {}, showPrompt: false, showFacts() {}, loadInputs() {}, tail: null, api: async () => detail,
    castEvents: async () => { throw Object.assign(new Error("Recording expired."), { status: 410 }); },
  });
  const panel = { item, raw: "stale live tail", view: "raw", fold: { open: true }, element: { querySelector: p.byId } };
  p.outputPanels.set(panel.fold, panel);
  await p.refreshCommand(panel);
  await p.refreshCommand(panel);
  assert.match(p.byId(".command-status").textContent, /indexed preview.*expired/i);
  assert.equal(p.byId(".command-output").textContent, "indexed");
  assert.ok(p.byId(".hex-view").hidden);
  assert.ok(p.byId(".unicode-view").hidden);
});

test("an interrupted response does not look like a complete or empty recording", async () => {
  const p = page("castEvents", {
    key: "", TextDecoderStream, fetch: async () => new Response(new ReadableStream({
      start(controller) { controller.error(new Error("internal error")); },
    })),
  });
  await assert.rejects(p.castEvents("/fixture"), /stream ended before the preview was complete/i);
});

test("a confirmed zero stays distinct from unavailable stdout and stderr", async () => {
  const p = page("loadPiped replayPath showOutput", {
    castEvents: async () => { throw Object.assign(new Error("No retained stdout or stderr."), { status: 404 }); },
    showPrompt: false, showFacts() {},
  });
  const panel = { item: { ...item, output_bytes: 0 }, fold: { open: true }, element: { querySelector: p.byId } };
  p.outputPanels.set(panel.fold, panel);
  await p.loadPiped(panel);
  assert.match(p.byId(".command-status").textContent, /wrote nothing.*stdout/i);
});

test("a command ttx started itself says so, and does not ask who sent it", () => {
  const shown = method => {
    const added = [];
    const p = page("showFacts", {
      document: { createElement: () => ({ append(value) { this.textContent = value; } }) },
      showPath() {}, replays: new Map(), isSent: () => false, size: String, timestamp: String, span: String, exitOf: () => "Exit 0",
    });
    p.byId(".facts").replaceChildren = (...nodes) => added.push(...nodes.map(node => node.textContent));
    p.showFacts({ item: { ...item, method, output_bytes: 10 }, element: { querySelector: p.byId } });
    return [p.byId(".output-evidence").textContent, added.includes("Sent by")];
  };
  assert.deepEqual(shown("exec-argv"), ["10 written · Started by ttx", false]);
  assert.deepEqual(shown("osc133"), ["10 written · Shell markers", true]);
});
