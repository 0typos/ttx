"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { plainText, styledText, unicodePage, pictured, hexDump, clip, visible, blankReason, interruptions, pipeSummary, isRelay, isConversation, showsSession, sessionBegun, commandsGiven, inputPath, inputSource, inputSources, isSent, inputText } = require("./terminal.js");

test("a fragmented control cannot make replay pause on its payload", () => {
  const scan = { prefix: "" };
  for (const part of ["\x1b", "]0;", "a".repeat(65536), "\x1b", "\\", "\x1b[3", "2m", "\u200b"]) {
    const frame = scan.prefix + part;
    assert.equal(visible(plainText(frame)), false);
    scan.blank = blankReason(frame, scan);
    assert.ok(scan.prefix.length < 40);
  }
  assert.match(scan.blank, /Only controls/);
  assert.equal(plainText(scan.prefix + "東"), "東");
});

test("interruption summaries keep the scope of a loss estimate", () => {
  const notes = interruptions();
  notes.add("gap: 3 events lost — " + "x".repeat(8192) + " — at least 42 output bytes lost host-wide");
  for (let i = 0; i < 1000; i++) notes.add("gap: unreadable frame");
  assert.match(notes.summary(), /1001 recording gaps.*3 events lost.*42 output bytes lost host-wide/);
  assert.ok(notes.summary().length < 300);
});

test("kept bytes include file snapshots, never inserted notices", () => {
  const evidence = pipeSummary({
    stdout: { state: "cut", kept: 40, snapshot: 12, missing: 8 },
    stderr: { state: "removed" },
  }, String);
  assert.equal(evidence.kept, 40);
  assert.match(evidence.note, /stdout 40 retained.*8 missing.*12 from file snapshots.*end unconfirmed.*stderr removed/);
});

// The same visible transcript must result with colour on or off.
const doc = {
  createElement: () => ({ style: {} }),
  createDocumentFragment: () => ({
    textContent: "", children: [],
    append(part) {
      this.children.push(part);
      this.textContent += part.textContent ?? part;
    },
  }),
};
const styled = (s, from, to) => styledText(s, from, to, doc);
function renders(raw, expected) {
  assert.equal(plainText(raw), expected, "text " + JSON.stringify(raw));
  assert.equal(styled(raw).textContent, expected, "ANSI " + JSON.stringify(raw));
}

test("overwriting either half clears the rest of the wide glyph", () => {
  renders("界A\r12", "12A");
  renders("界A\r1", "1 A");
  renders("A界B\b\bZ", "A ZB");
  renders("a界Z\r\x1b[2CX", "a XZ");
  renders("界x\r\x1b[C\x1b[K", "");
});

test("one combining sequence occupies one cell, even across SGR changes", () => {
  renders("e\u0301\bX", "X");
  renders("e\x1b[31m\u0301\bX", "X");
  renders("e\u0301Z\rQ", "QZ");
  renders("\r❤\x1b[31m\ufe0fQ\r12", "12Q");
  renders("\r👩\x1b[31m‍💻Q\r12", "12Q");
  renders("A \x1b[31m   ", "A");
  renders("a\x1b[31m❤\x1b[0m️!\r12", "12 !");
});

test("emoji, flags, presentation selectors and joiners keep the next column intact", () => {
  for (const glyph of ["👩‍💻", "🏳️‍🌈", "❤️", "🇯🇵", "👍🏽", "1️⃣", "👨‍👩‍👧"]) {
    renders(glyph + "Q\r12", "12Q");
    renders(glyph + "Q\r1", "1 Q");
  }
  renders("❤Q\r1", "1Q");
  renders("☝🏽Q\r1", "1Q");
  renders("✍🏻Q\r1", "1Q");
  renders("old\x1b[?2027l\x1bc👩‍💻Q\r12", "12Q");
  renders("\x1b[?2027l👩‍💻Q\r12", "12💻Q");
});

test("tabs and cursor commands operate on columns", () => {
  renders("A\tB\r12", "12      B");
  renders("界\tA", "界      A");
  renders("abc\x1b[2K1", "   1");
  renders("abc\b\x1b[1K!", "  !");
  renders("abc\x1b[1DX", "abX");
  renders("abcdef\r\x1b[2C\x1b[2P", "abef");
  renders("ab\x1b[2D\x1b[2@X", "X ab");
  renders("abc\r\x1b[6GC", "abc  C");
  renders("a\r\nb\x1b[1A\rz", "z\nb");
  renders("one\r\ntwo\x1b[1A\x1b[2K\r1", "1\ntwo");
  renders("L1\r\nL2\x1b[1;2H!", "L!\nL2");
  renders("a\x1b7xy\x1b8!", "a!y");
});

test("control payloads never become transcript text", () => {
  renders("A\x1b]8;;https://example.invalid\x1b\\link\x1b]8;;\x07", "Alink");
  renders("before\x1bP6;7|HIDDEN\x1b\\after", "beforeafter");
  renders("a\x1b]52;c;incomplete", "a");
  renders("a\x1b[32;", "a");
  renders("a\x1b(0lqqk\x1b(B", "a┌──┐");
  renders("x\0y\x7f", "xy");
});

test("text and colour use the same cursor edits and line range", () => {
  const log = "prompt\r\n\x1b[31m界ABC\x1b[0m\r\x1b[1m12\x1b[0m\r\nprompt";
  renders(log, "prompt\n12ABC\nprompt");
  const part = styled(log, 1, 2);
  assert.equal(part.textContent, "12ABC");
  assert.equal(part.children[0].style.fontWeight, "700");
  assert.equal(part.children.at(-1).style.color, "#ff6b81");
});

test("control pictures and Unicode expose the decoded stream without normalization", () => {
  const raw = "e\u0301👩‍💻界\u200b\r\n\x1b\u202e";
  const { rows, next } = unicodePage(raw);
  assert.equal(next, raw.length);
  assert.deepEqual(rows.map(r => r.size), [1, 2, 2, 0, "–", "–", 0]);
  assert.deepEqual(rows.map(r => r.display), ["e\u0301", "👩‍💻", "界", "ZERO WIDTH SPACE", "CR LF", "ESC", "RLO"]);
  assert.equal(rows[0].codes, "U+0065 U+0301");
  assert.equal(rows[1].codes, "U+1F469 U+200D U+1F4BB");
  assert.equal(pictured(raw), "e\u0301👩‍💻界⟨U+200B⟩␍\n␛⟨U+202E⟩");
  renders("A\u200bB", "AB");
  const log = "👩‍💻".repeat(256) + "é";
  const page = unicodePage(log);
  assert.equal(page.rows.length, 256);
  assert.equal(unicodePage(log, page.next).rows[0].codes, "U+00E9");
});

test("Unicode pages preserve a cluster spanning the lookahead and resume on non-Latin text", () => {
  const cluster = "e" + "\u0301".repeat(16382) + "\u{E0100}";
  const log = cluster + "界".repeat(20000);
  const page = unicodePage(log);
  assert.equal(page.next, cluster.length);
  assert.equal(page.rows.length, 1);
  const next = unicodePage(log, page.next);
  assert.equal(next.next, page.next + 256);
  assert.ok(next.rows.every(row => row.codes === "U+754C"));
});

test("head and tail boundaries do not manufacture a partial grapheme", () => {
  for (const glyph of ["👩‍💻", "👩🏾", "e\u0301", "🇯🇵", "\r\n"]) {
    for (let i = 1; i < glyph.length; i++) {
      assert.equal(clip("a" + glyph + "b", i + 1), "a");
      assert.equal(clip("a" + glyph + "b", i + 1, true), "b");
    }
    assert.equal(clip("a" + glyph + "b", glyph.length + 1, true), glyph + "b");
  }
});

test("hex reports original bytes with gaps and offsets in retained data", () => {
  const preview = { schema: "ttx.bytes/1", data: btoa("\xff\0X\n"), marks: [[1, "gap"]] };
  const dump = hexDump(preview);
  assert.equal(dump.bytes, 4);
  assert.match(dump.text, /^0000  ff .* \.\n── gap\n0001  00 58 0a .* \.X\.$/);
  assert.throws(() => hexDump({ ...preview, marks: [[9, "gap"]] }), /range/);
  assert.throws(() => hexDump({ version: 2 }), /support/);
});

test("ordinary long rows and tabbed logs stay readable within the preview budget", () => {
  const line = "x".repeat(70000);
  renders(line + "\x1b[K", line);
  const log = "name\tvalue\tmore info text\r\n".repeat(44000);
  assert.equal(plainText(log), "name    value   more info text\n".repeat(44000).trimEnd());
  assert.match(plainText("\x1b[4096B".repeat(100)), /too complex/);
  assert.match(plainText("\x1b[4000C!\n".repeat(300)), /too complex/);
  assert.equal(plainText("ok\x1b]" + "x".repeat(4 << 20)), "ok");
});

test("colon-form foreground and underline styles have independent parameters", () => {
  const part = styled("\x1b[4:3;38:2::7:8:9mblue\x1b[4:0mend");
  assert.equal(part.children[0].style.color, "rgb(7,8,9)");
  assert.equal(part.children[0].style.textDecoration, "underline");
  assert.equal(part.children[1].style.textDecoration, undefined);
});

test("a relay is told from a command that only talks to a cluster", () => {
  for (const line of ["ssh box", "TERM=xterm sudo /usr/bin/ssh box uptime", "sudo -n -u bob ssh box", "kubectl exec -it web -- sh", "docker attach web"]) {
    assert.equal(isRelay(line), true, line);
  }
  for (const line of ["kubectl get pods", "ssh-keygen -t ed25519", "sudo -u ssh ls", "grep ssh notes", "", null]) assert.equal(isRelay(line), false, line);
});

test("a program that is talked to is told from one that is run", () => {
  for (const line of ["ssh box", "psql shop", "python3", "python3.13 -i", "/usr/bin/bash --norc", "node", "psql -h db -U app shop", "mysql -uroot -p shop", "sqlite3 a.db", "redis-cli -h cache -p 6379", "sftp box"]) assert.equal(isConversation(line), true, line);
  for (const line of ["python3 build.py", "bash -c ls", "bash -lc ls", "node -e 1", "node --eval=1", "python3 -V", "psql -c 'select 1'", "psql -f up.sql shop", "mysql -e 'show tables'", "mysql -Ne 'select 1' shop", "mysql shop < up.sql", "sqlite3 a.db .dump", "redis-cli get k", "redis-cli -h cache get k", "mongosh --eval 1", "sftp -b batch box", "constructor", "make", "", null]) assert.equal(isConversation(line), false, line);
});

test("the path of a command names who gave it and what held the terminal, and marks what is inferred", () => {
  const path = (item, holders) => inputPath({ method: "osc133", ...item }, holders).map(step => step.text + (step.inferred ? "?" : "")).join(" > ");
  assert.equal(path({ sender: "keyboard" }), "keyboard > ttx shell > its shell");
  assert.equal(path({ sender: "uid1000/bot", ppid: 9 }, [{ command: "bash" }, { command: "ssh far" }]), "uid1000/bot, sent > this terminal > bash > ssh far > the shell inside it?");
  assert.equal(path({ sender: "via sshd", ppid: 9 }), "via sshd > this terminal > process group 9 > the shell inside it?");
  assert.equal(path({ sender: null }), "sender not recorded > this terminal > its shell");
  assert.deepEqual(inputPath({ method: "kernel-argv", ppid: 9 }), []);
});

test("a command that shows a session leads to that session, and to none where it is not certain", () => {
  for (const line of ["ttx shell", "exec ttx shell --name ops", "sudo ttx replay x", "A=1 /usr/bin/ttx exec make", "ttx attach ops", "ttx shell --fixed bash -l"]) assert.ok(showsSession(line), line);
  for (const line of ["ttx send ops ls", "ttx status", "echo ttx shell", "ttx shellfish", "ssh box ttx shell", "ttx shell list", "ttx shell stop ops", "ttx shell --help", "ttx shell -d --name ops", "ttx exec --session bot make", "ttx exec make | tee log", "", null]) assert.equal(showsSession(line), null, line);
  const shell = { command: "ttx shell", started_ms: 1000, ended_ms: 60000 };
  const row = (recording, created_ms) => ({ recording, created_ms });
  const own = row("owned/1000/a", 1200);
  assert.equal(sessionBegun(shell, [row("h/b/3/1", 1100), own, row("owned/1000/b", 9000), row("owned/1000/c", 900)]), own);
  assert.equal(sessionBegun(shell, [own, row("owned/1000/b", 1300)]), null);
  assert.equal(sessionBegun({ ...shell, ended_ms: 1100 }, [own]), null);
  assert.equal(sessionBegun({ ...shell, command: "ttx attach a" }, [own]), null);
});

test("a group counts its commands by who gave them", () => {
  assert.equal(commandsGiven([{ sender: "uid1000/bot" }, { sender: "keyboard" }, { sender: "keyboard" }, { sender: null }]),
    "4 commands: 2 keyboard, 1 from uid1000/bot, 1 sender not recorded");
});

test("an input says what it was and who gave it without inventing either", () => {
  const typed = { source: "keyboard", principal: null, mixed: false, bytes: 3, returns: 1, withheld: false, overlap: false, sent: null, sent_shown: null, line: "ls" };
  const queued = { ...typed, source: "queue", principal: "uid1000/bot", sent: "ls\r", sent_shown: true };
  const unshown = { ...queued, line: null, bytes: null, sent: null, sent_shown: false };
  assert.equal(inputSource(typed), "keyboard");
  assert.equal(inputSource(queued), "from uid1000/bot");
  assert.equal(inputSource({ ...queued, mixed: true }), "from uid1000/bot, and another before it");
  assert.equal(inputSource({ source: "unknown", principal: null }), "source not recorded");
  assert.equal(inputSource({ source: "unknown", principal: null, through: "tmux: server" }), "via tmux: server");
  assert.equal(inputSources([{ source: null }, queued, typed, { ...typed, mixed: true }]), "2 keyboard, 1 from uid1000/bot");
  assert.deepEqual(["uid1000/bot", "root pid 7 (ttx)", "keyboard", "via kitty", "", null].map(isSent),
    [true, true, false, false, false, false]);
  assert.deepEqual(inputText(typed), { text: "ls" });
  assert.deepEqual(inputText({ ...unshown, line: "cd /tmp", returns: 3 }), { text: "cd /tmp", note: "+2 more lines" });
  assert.deepEqual(inputText({ ...queued, sent: "\x03", line: null, returns: 0 }), { text: "␃" });
  assert.deepEqual(inputText({ ...queued, sent: "\r", line: null, bytes: 1 }), { text: "⏎" });
  assert.deepEqual(inputText({ ...typed, line: null, bytes: 1 }), { text: "⏎" });
  assert.match(inputText({ ...typed, line: null, bytes: null }).note, /Typed, but .* not show/);
  assert.match(inputText(unshown).note, /Sent, but/);
  assert.match(inputText({ ...unshown, returns: 0 }).note, /Sent without a return/);
  assert.match(inputText({ ...unshown, overlap: true }).note, /before the terminal had answered/);
  assert.match(inputText({ ...typed, withheld: true, bytes: null }).note, /neither text nor length/);
  assert.match(inputText({ source: null }).note, /Before any input/);
  assert.match(inputText({ source: null }, true).note, /Before the first input read/);
});
