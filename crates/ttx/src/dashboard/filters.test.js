"use strict";
// Run with `node --test crates/ttx/src/dashboard/`. The rules asserted here are the ones the
// filter folds promise the viewer: merge order, what is reported as not applied, and the typed line.
const test = require("node:test");
const assert = require("node:assert/strict");
const { resolve, parse, format, slug, range, hasWords } = require("./filters.js");

const HOUR = 3600e3;
const NOW = new Date(2026, 10, 25, 15).getTime();
const fields = {
  origin: { type: "text", get: item => item.origin },
  directory: { type: "text", loose: true, get: item => item.directory },
  label: { type: "text", loose: true, get: item => item.label },
  tag: { type: "text", many: true, get: item => item.tags },
  started: { type: "time", get: item => item.started },
  cmds: { type: "number", get: item => item.cmds },
  size: { type: "bytes", get: item => item.size },
  length: { type: "span", get: item => item.length },
  env: { type: "text", get: () => null, missing: "environment variables are not indexed yet" },
};
const shell = { origin: "ttx shell", label: "deploy-staging", tags: ["release", "staging"], started: NOW - 2 * HOUR, cmds: 38, size: 41 << 20, length: 38 * 60e3 };
const exec = { origin: "ttx exec", label: "scratch build", tags: [], started: NOW - 30 * HOUR, cmds: 1, size: 2048, length: 4e3 };
const show = (field, op, value) => ({ hide: false, field, op, value });
const hide = (field, op, value) => ({ hide: true, field, op, value });
const run = (...conditions) => resolve(conditions, fields, NOW);
const lost = result => result.dropped.map(({ at, by, reason }) => [at, by, reason.split(/[ :,.]/)[0]]);

test("an or starts an alternative, and an item passes if any alternative does", () => {
  const or = { or: true };
  const result = run(show("origin", "is", "ttx shell"), show("cmds", "over", "100"), or, show("origin", "is", "ttx exec"), hide("label", "contains", "scratch"));
  assert.equal(result.alternatives, 2);
  assert.deepEqual(lost(result), [], "two pins of one field in different alternatives both stand");
  assert.equal(result.pass({ ...shell, cmds: 200 }), true, "the first alternative");
  assert.equal(result.pass(shell), false, "half of the first, none of the second");
  assert.equal(result.pass({ ...exec, label: "nightly" }), true, "the second alternative");
  assert.equal(result.pass(exec), false, "the second alternative's hide");
  const idle = run(or, show("origin", "is", "ttx shell"), or, or, show("env", "is", "x"));
  assert.equal(idle.alternatives, 1, "an alternative with nothing in effect is none");
  assert.equal(idle.pass(exec), false);
  assert.deepEqual(parse("origin:ttx-shell OR cmds:>5", fields).conditions.map(cond => format(cond, fields)), ["origin:ttx-shell", "or", "cmds:>5"]);
});

test("an item passes only when every show matches and no hide does", () => {
  const { pass } = run(show("origin", "is", "ttx shell"), show("tag", "is", "release"), hide("label", "contains", "scratch"));
  assert.equal(pass(shell), true, "matches both shows and no hide");
  assert.equal(pass({ ...shell, tags: ["staging"] }), false, "misses one show");
  assert.equal(pass({ ...shell, label: "scratch" }), false, "caught by the hide");
});

test("an item can be passed through only the conditions that apply to it", () => {
  const { pass } = run(show("origin", "is", "ttx shell"), show("cmds", "over", "5"));
  const uncounted = { origin: "ttx shell" };
  assert.equal(pass(uncounted), false, "a field the item lacks matches no show");
  assert.equal(pass(uncounted, cond => cond.field !== "cmds"), true);
  assert.equal(pass({ origin: "ttx exec" }, cond => cond.field !== "cmds"), false, "the rest still apply");
});

test("exact directory filters keep case and punctuation through alternatives and exclusions", () => {
  const paths = ["/src/foo-bar", "/src/Foo-Bar", "/src/foo_bar", "/src/foo bar"];
  const pick = show("directory", "is", paths[0]);
  const result = run(pick, { or: true }, show("origin", "is", "ttx shell"));
  assert.deepEqual(paths.filter(directory => result.pass({ directory })), [paths[0]]);
  assert.equal(result.pass(shell), true);
  const exclude = run(...paths.slice(1).map(path => hide("directory", "is", path)));
  assert.deepEqual(paths.filter(directory => exclude.pass({ directory })), [paths[0]]);
  assert.equal(run(show("origin", "is", "TTX-SHELL")).pass(shell), true);
});

test("no conditions let everything through", () => {
  assert.equal(run().pass(exec), true);
});

test("a later condition with the opposite sense wins, and the earlier one is reported", () => {
  const result = run(hide("tag", "is", "release"), show("tag", "is", "release"));
  assert.deepEqual(lost(result), [[1, 2, "Opposed"]]);
  assert.equal(result.pass(shell), true, "the later show is what applies");
});

test("a later show replaces an earlier one that pins the same single-valued field", () => {
  const result = run(show("origin", "is", "ttx shell"), show("started", "within", "24h"), show("origin", "is", "ttx exec"), show("started", "between", "2026-11-20..2026-11-25"));
  assert.deepEqual(lost(result), [[1, 3, "Replaced"], [2, 4, "Replaced"]]);
  assert.equal(result.pass(exec), true, "the later origin and the later range apply");
  assert.equal(result.pass(shell), false);
});

test("two values of a many-valued field both apply", () => {
  const result = run(show("tag", "is", "release"), show("tag", "is", "staging"));
  assert.deepEqual(result.dropped, []);
  assert.equal(result.pass(shell), true);
  assert.equal(result.pass({ ...shell, tags: ["release"] }), false);
});

test("conditions that do not pin a value add up instead of replacing each other", () => {
  const result = run(show("cmds", "over", "5"), show("cmds", "under", "100"), show("label", "matches", "^dep"), show("label", "matches", "ing$"));
  assert.deepEqual(result.dropped, []);
  assert.equal(result.pass(shell), true);
  assert.equal(result.pass({ ...shell, cmds: 500 }), false);
});

test("a hide is not replaced by a later show of another value", () => {
  const result = run(hide("origin", "is", "ttx exec"), show("origin", "is", "ttx shell"));
  assert.deepEqual(result.dropped, []);
});

test("a repeated condition is kept once", () => {
  assert.deepEqual(lost(run(show("tag", "is", "release"), show("tag", "is", "Release"))), [[1, 2, "Same"]]);
});

test("what cannot be read is reported and changes nothing", () => {
  const result = run(show("origin", "is", "ttx shell"), show("nonsense", "is", "x"), show("env", "is", "RUSTFLAGS"),
    show("label", "matches", "("), show("started", "within", "soon"), show("origin", "over", "3"), show("size", "over", "big"), show("tag", "is", " "));
  assert.deepEqual(lost(result), [2, 3, 4, 5, 6, 7, 8].map(at => [at, null, "Not"]));
  assert.match(result.dropped[1].reason, /not indexed yet/);
  assert.equal(result.pass(shell), true, "the one readable condition still applies");
  assert.equal(result.pass(exec), false);
});

test("a condition that cannot be read does not displace an earlier one", () => {
  const result = run(show("started", "within", "24h"), show("started", "within", "soon"));
  assert.deepEqual(lost(result), [[2, null, "Not"]]);
  assert.equal(result.pass(exec), false, "the earlier window still applies");
});

test("within counts back from now, and a range runs to the end of its last day", () => {
  assert.equal(run(show("started", "within", "24h")).pass(shell), true);
  assert.equal(run(show("started", "within", "24h")).pass(exec), false);
  const lastMinute = { started: new Date(2026, 10, 25, 23, 59).getTime() };
  const nextDay = { started: new Date(2026, 10, 26, 0, 0).getTime() };
  const range = run(show("started", "between", "2026-11-24..2026-11-25"));
  assert.equal(range.pass(lastMinute), true);
  assert.equal(range.pass(nextDay), false);
  assert.equal(run(show("started", "between", "2026-11-26..")).pass(nextDay), true, "an open end has no bound");
});

test("a time condition's span is given as its first and last moment", () => {
  assert.deepEqual(range("within", "24h", NOW), [NOW - 24 * HOUR, Infinity]);
  assert.deepEqual(range("between", "2026-11-24..2026-11-25", NOW), [new Date(2026, 10, 24).getTime(), new Date(2026, 10, 26).getTime() - 1]);
});

test("sizes and lengths are read with their units", () => {
  assert.equal(run(show("size", "over", "10M")).pass(shell), true);
  assert.equal(run(show("size", "over", "10M")).pass(exec), false);
  assert.equal(run(show("size", "is", "2K")).pass(exec), true);
  assert.equal(run(show("size", "under", "3000")).pass(exec), true);
  assert.equal(run(show("length", "over", "5m")).pass(shell), true);
  assert.equal(run(show("length", "under", "5s")).pass(exec), true);
});

test("text is compared without regard to case or to how words are divided", () => {
  assert.equal(run(show("origin", "is", "TTX-shell")).pass(shell), true);
  assert.equal(run(show("label", "contains", "Deploy Staging")).pass(shell), true);
  assert.equal(run(show("origin", "is", "ttx")).pass(shell), false, "is means the whole value");
  assert.equal(run(show("origin", "contains", "ttx")).pass(shell), true);
});

test("contains finds what was typed as whole words, not inside a longer word", () => {
  for (const [text, want, held] of [
    ["sudo ps aux", "ps", true], ["/usr/bin/ps", "ps", true], ["ps", "ps", true], ["watch -n1 ps|grep x", "ps", true],
    ["git push upstream main", "ps", false], ["pstree", "ps", false], ["cups", "ps", false],
    ["cargo test -p ttx-log", "cargo test", true], ["cargo testing", "cargo test", false],
    ["cargo build --release", "--release", true], ["g++ a.c", "g++", true], ["x", "", false],
  ]) assert.equal(hasWords(text, want), held, `${JSON.stringify(want)} in ${JSON.stringify(text)}`);
  const piece = run(show("label", "contains", "stag"));
  assert.equal(piece.pass(shell), false, "a piece of a word is not the word");
  assert.equal(run(show("label", "matches", "stag")).pass(shell), true, "an expression still finds pieces");
});

test("a typed line becomes conditions and profile names in the order typed, and what was not understood", () => {
  const read = parse(String.raw`origin:ttx-shell -label:/^scratch \d/ tag:"two words" started:7d started:2026-11-20.. cmds:>5 size:<10M label:=exact profile:release-work origin:~exec loose words`, fields);
  assert.deepEqual(read.conditions, [
    show("origin", "is", "ttx-shell"), hide("label", "matches", String.raw`^scratch \d`), show("tag", "is", "two words"),
    show("started", "within", "7d"), show("started", "between", "2026-11-20.."), show("cmds", "over", "5"), show("size", "under", "10M"),
    show("label", "is", "exact"), { profile: "release-work" }, show("origin", "contains", "exec"),
  ]);
  assert.deepEqual(read.stray, ["loose", "words"]);
});

test("old session output filters still measure the log, including their size operators", () => {
  const cabinet = { log: { type: "bytes", get: item => item.bytes } };
  const { conditions } = parse("output:>1K", cabinet);
  assert.equal(format(conditions[0], cabinet), "log:>1K");
  const { pass } = resolve(conditions, cabinet, NOW);
  assert.ok(pass({ bytes: 2048 }));
  assert.ok(!pass({ bytes: 512 }));
  assert.equal(parse("output:0", { output: cabinet.log }).conditions[0].field, "output");
});

test("a typed path is text, not an expression", () => {
  assert.deepEqual(parse("label:/usr/local/bin", fields).conditions, [show("label", "contains", "/usr/local/bin")]);
});

test("a typed word for a field this place does not have is still a condition, for the report", () => {
  const { conditions } = parse("nonsense:x", fields);
  assert.deepEqual(lost(resolve(conditions, fields, NOW)), [[1, null, "Not"]]);
});

for (const cond of [
  show("origin", "is", "ttx shell"), hide("origin", "contains", "exec"), show("label", "contains", "deploy"), show("label", "is", "deploy staging"),
  hide("label", "matches", String.raw`^scratch \d`), show("label", "contains", "/tmp/"), show("label", "contains", ">out"), show("tag", "is", "release"),
  show("started", "within", "7d"), show("started", "between", "2026-11-20..2026-11-25"), show("cmds", "is", "0"), show("cmds", "over", "5"), hide("size", "under", "10M"),
]) {
  test(`a condition typed as ${format(cond, fields)} reads back as itself`, () => {
    assert.deepEqual(parse(format(cond, fields), fields), { conditions: [cond], stray: [] });
  });
}

test("a profile is asked for by its name with hyphens for spaces", () => {
  assert.equal(slug("Release  Work"), "release-work");
});
