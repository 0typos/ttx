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
    clip: require("./terminal.js").clip,
    URLSearchParams, AbortController, TextEncoder, byId, listedSessions: new Map(), listingWindowed: false, watched: [], outputPanels: new Map(),
    label(id, text) { byId(id).textContent = text; },
    ...overrides,
  });
  for (const name of names.split(" ")) {
    const fn = source.match(new RegExp("^(?:async )?function " + name + "\\([\\s\\S]*?^}", "m"));
    assert.ok(fn, name);
    vm.runInContext(fn[0], context);
  }
  return context;
}

const item = { recording: "session", id: "018c256f-0000-7567-8201-410123458920", started_ns: "9000000000" };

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
    whole: { initial: fold }, showPrompt: false, showFacts() {}, tail: null,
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
    plainText: text => text, noOutput: () => "empty", size: String,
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
