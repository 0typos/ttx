"use strict";
// Line previews share cursor and colour handling. Full-screen playback uses
// the recording's dimensions and timing in the separate replay player.
const Transcript = (() => {
  // xterm's colours: the sixteen named ones in this page's palette, then its colour cube and greys.
  const named16 = ["#1b2430", "#ff6b81", "#7ee787", "#ffe168", "#6cb6ff", "#ff83db", "#63e9f0", "#d5dfea",
    "#5c6b7d", "#ff8fa0", "#a5f3b0", "#fff0a0", "#9ccfff", "#ffb0e8", "#a0f4f8", "#ffffff"];
  function colour256(n) {
    if (n < 16) return named16[n];
    if (n > 231) return `rgb(${[0, 0, 0].fill(8 + (n - 232) * 10)})`;
    const level = value => value ? 55 + value * 40 : 0;
    return `rgb(${level(Math.floor((n - 16) / 36))},${level(Math.floor((n - 16) / 6) % 6)},${level((n - 16) % 6)})`;
  }

  // One "select graphic rendition" sequence applied to the pen that draws the cells after it.
  function rendition(pen, params) {
    // Colon-form true colour may carry a colour-space field (often empty).
    const codes = (params || "0").replace(/(^|;)([34]8):2:\d*:(\d+):(\d+):(\d+)(?=;|$)/g, "$1$2;2;$3;$4;$5")
      .replace(/(^|;)4:(\d+)/g, (_, sep, style) => sep + (Number(style) ? "4" : "24")).split(/[;:]/).map(Number);
    pen = { ...pen };
    for (let at = 0; at < codes.length; at++) {
      const code = codes[at];
      const wide = () => {
        // 38 and 48 take a colour from the cube (5;n) or in full (2;r;g;b).
        if (codes[at + 1] === 5) return colour256((at += 2, codes[at] ?? 0) & 255);
        if (codes[at + 1] === 2) return `rgb(${[codes[at + 2], codes[at + 3], codes[(at += 4)]].map(part => (part ?? 0) & 255)})`;
      };
      if (code === 0) pen = {};
      else if (code === 1) pen.bold = true;
      else if (code === 2) pen.dim = true;
      else if (code === 3) pen.italic = true;
      else if (code === 4) pen.underline = true;
      else if (code === 7) pen.inverse = true;
      else if (code === 9) pen.strike = true;
      else if (code === 22) pen.bold = pen.dim = false;
      else if (code === 23) pen.italic = false;
      else if (code === 24) pen.underline = false;
      else if (code === 27) pen.inverse = false;
      else if (code === 29) pen.strike = false;
      else if (code >= 30 && code <= 37) pen.fg = named16[code - 30];
      else if (code === 38) pen.fg = wide();
      else if (code === 39) pen.fg = undefined;
      else if (code >= 40 && code <= 47) pen.bg = named16[code - 40];
      else if (code === 48) pen.bg = wide();
      else if (code === 49) pen.bg = undefined;
      else if (code >= 90 && code <= 97) pen.fg = named16[code - 82];
      else if (code >= 100 && code <= 107) pen.bg = named16[code - 92];
    }
    return pen.fg || pen.bg || pen.bold || pen.dim || pen.italic || pen.underline || pen.inverse || pen.strike
      ? pen : null;
  }

  // Transcript rows do not wrap at the viewer's window edge. Ordinary rows
  // stay in runs. Only rows edited by the cursor need individual display cells.
  const widths = typeof module === "undefined" ? TerminalWidths : require("./widths.js");
  const graphemes = new Intl.Segmenter(undefined, { granularity: "grapheme" });
  const special = /[\x00-\x09\x0b-\x1f\x7f-\x9f]/;
  const tokens = /(?:\x1b\[|\x9b)([0-?]*[ -\/]*)([@-~]?)|(?:\x1b[\]P^_X]|[\x90\x98\x9d-\x9f])(?:[^\x07\x18\x1a\x1b\x9c]|\x1b(?!\\))*(?:\x1b\\|[\x07\x18\x1a\x9c])?|\x1b[ -\/]*[0-~]?|[^\x00-\x1f\x7f-\x9f]+|[^]/gu;
  const drawing = " ◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·";
  const limit = Symbol("preview complexity");
  const tooComplex = "Transcript too complex for a line preview. Use Raw or Replay.";
  const MAX_COLUMN = 65536;
  const MAX_ROWS = 131072;
  const MAX_RUNS = 65536;

  function width(glyph) {
    let cells = widths.wide.test(glyph) ? 2 : widths.zero.test(glyph) ? 0 : 1;
    if (glyph.length === 1) return cells;
    let prev;
    for (const ch of glyph) {
      if (prev && (ch === "\ufe0f" || ch === "\ufe0e")) {
        if (widths.variants.test(prev)) cells = ch === "\ufe0f" ? 2 : 1;
      } else if (prev && !widths.zero.test(ch) && !/\p{Emoji_Modifier}/u.test(ch)) cells = 2;
      prev = ch;
    }
    return cells;
  }

  // A null slot is the second column of a wide glyph. An absent slot
  // is blank. Writing or erasing half a glyph clears the other half.
  function splitWide(row, x) {
    if (row[x] === null) row[x - 1] = row[x] = undefined;
  }

  function layout(raw, styled) {
    const lines = [[]];
    let y = 0, x = 0, pen = null, saved = [0, 0], graphics = false, join = true;
    // Cursor parameters are untrusted. Bound both expanded output and
    // repeated shifts of a long row, independently of the input byte limit.
    let work = 8 << 20, expanded = 0, runs = 0;
    function charge(n) {
      work -= n;
      if (work < 0) throw limit;
    }
    function at(row) {
      if (row >= MAX_ROWS) throw limit;
      y = Math.max(0, row);
      return lines[y] ??= [];
    }
    function put(row, glyph, style, size) {
      if (!size) {
        const i = row[x - 1] === null ? x - 2 : x - 1;
        if (row[i]) row[i].text += glyph;
        return;
      }
      if (x + size > MAX_COLUMN) throw limit;
      if (x + size > row.length) {
        expanded += x + size - row.length;
        if (expanded > 1 << 20) throw limit;
      }
      splitWide(row, x);
      splitWide(row, x + size);
      row[x++] = { text: glyph, pen: style };
      if (size === 2) row[x++] = null;
    }
    function write(row, text, style, styles = null) {
      charge(text.length);
      const single = !/[^ -~\u2500-\u259f]/.test(text);
      if (single || !join) {
        let index = 0;
        for (const char of text) {
          put(row, char, styles ? styles[index] : style, single ? 1 : width(char));
          index += char.length;
        }
      } else {
        for (const { segment, index } of graphemes.segment(text)) {
          put(row, segment, styles ? styles[index] : style, width(segment));
        }
      }
    }
    function add(line, text) {
      const last = line.at(-1);
      if (last && last.pen === pen) last.text += text;
      else {
        if (++runs > MAX_RUNS * 2) throw limit;
        line.push({ text, pen });
      }
      // On an unedited ASCII row a tab stop needs no grid allocation.
      if (!line.cells) line.columns = /[^\x20-\x7e]/.test(text) ? NaN : (line.columns ?? 0) + text.length;
    }

    function edit() {
      const line = lines[y];
      if (!line.cells) {
        line.cells = [];
        x = 0;
      }
      const row = line.cells;
      if (!line.length) return row;

      // Buffer until the cursor moves, even after an earlier edit. A change
      // of colour can occur between the code points of a single grapheme.
      const text = line.length === 1 ? line[0].text : line.map(run => run.text).join("");
      if (text.length > MAX_COLUMN * 4) throw limit;
      let styles;
      if (styled && line.length > 1) {
        styles = new Array(text.length);
        let i = 0;
        for (const run of line) {
          styles.fill(run.pen, i, i + run.text.length);
          i += run.text.length;
        }
      }
      write(row, text, line[0].pen, styles);
      line.length = 0;
      return row;
    }
    function move(row, column) {
      at(row);
      edit();
      x = Math.max(0, Math.min(MAX_COLUMN - 1, column));
    }
    function erase(row, start, end) {
      end = Math.min(end, row.length);
      if (end <= start) return;
      charge(end - start);
      splitWide(row, start);
      splitWide(row, end);
      row.fill(undefined, start, end);
    }
    function control(params, op) {
      if (op === "m") {
        if (styled && params.length < 256) pen = rendition(pen ?? {}, params);
        return;
      }
      if (params === "?2027" && (op === "h" || op === "l")) {
        edit();
        join = op === "h";
        return;
      }
      if (!/^[\d;]*$/.test(params) || params.length > 32 || !"ABCDEFGHJKPX@dfsua`".includes(op)) return;
      const [first, second] = params.split(";").map(Number);
      if (op === "K" && !first && !lines[y].cells) return;
      const n = Math.min(first || 1, 4096);
      const row = edit();
      switch (op) {
        case "A": move(y - n, x); break;
        case "B": move(y + n, x); break;
        case "C": case "a": move(y, x + n); break;
        case "D": move(y, x - n); break;
        case "E": move(y + n, 0); break;
        case "F": move(y - n, 0); break;
        case "G": case "`": move(y, n - 1); break;
        case "H": case "f": move(n - 1, Math.min(second || 1, 4096) - 1); break;
        case "d": move(n - 1, x); break;
        case "s": saved = [y, x]; break;
        case "u": move(...saved); break;
        case "K": case "J": {
          if (first > 2) break;
          if (op === "J") {
            if (first !== 1) lines.length = y + 1;
            if (first !== 0) {
              charge(y);
              lines.fill(undefined, 0, y);
            }
          }
          erase(row, first === 0 ? x : 0, first === 1 ? x + 1 : row.length);
          break;
        }
        case "X": erase(row, x, x + n); break;
        case "P": case "@":
          if (x >= row.length) break;
          charge(row.length - x + n);
          splitWide(row, x);
          if (op === "P") {
            splitWide(row, x + n);
            row.splice(x, n);
          } else {
            if (row.length + n > MAX_COLUMN || (expanded += n) > 1 << 20) throw limit;
            row.splice(x, 0, ...new Array(n));
          }
          break;
      }
    }

    // Consume control strings, including incomplete ones at a preview boundary.
    // Only printable text and locally constructed style properties reach the DOM.
    for (const [token, params, op] of raw.matchAll(tokens)) {
      const line = lines[y];
      if (params !== undefined) {
        if (op) control(params, op);
      } else if (token === "\n") {
        if (line.cells) edit();
        const next = at(y + 1);
        if (next.length || next.cells) move(y, 0);
      } else if (token === "\t" && !line.cells && !Number.isNaN(line.columns)) {
        const spaces = 8 - (line.columns ?? 0) % 8;
        charge(spaces);
        add(line, " ".repeat(spaces));
      } else if (token === "\r" || token === "\b" || token === "\t") {
        edit();
        x = token === "\r" ? 0 : token === "\t" ? x + 8 - x % 8 : Math.max(0, x - 1);
      } else if (token === "\x1bc") {
        lines.length = 0;
        at(0);
        x = 0;
        saved = [0, 0];
        pen = null;
        graphics = false;
        join = true;
      } else if (token === "\x1b7") {
        edit();
        saved = [y, x];
      } else if (token === "\x1b8") {
        if (line.cells) edit();
        move(...saved);
      } else if (token.startsWith("\x1b(")) graphics = token[2] === "0";
      else if (token[0] >= " " && !special.test(token[0])) {
        const text = graphics ? token.replace(/[_-\x7e]/g, c => drawing[c.charCodeAt(0) - 95]) : token;
        add(line, text);
      }
    }
    if (lines[y].cells) edit();
    return lines;
  }

  // Adjacent cells drawn with one pen are emitted as a single text run.
  function render(raw, styled, from, to, append) {
    const source = raw.replace(/\r\n/g, "\n").replace(hidden, "");
    const colours = /\x1b\[([0-9:;]*)m/g;
    const bare = source.replace(colours, "");
    if ((!styled || bare === source) && !/[^\x20-\x7e\t\n]/.test(bare)) {
      const part = from || to !== Infinity ? bare.split("\n").slice(from, to).join("\n") : bare;
      if (!part.includes("\t")) {
        append(part.trimEnd(), null);
        return;
      }
      const tabs = ["", " ", "  ", "   ", "    ", "     ", "      ", "       ", "        "];
      let out = "", pos = 0, col = 0, budget = 8 << 20;
      for (let i = 0; i < part.length; i++) {
        const ch = part.charCodeAt(i);
        if (ch === 10) {
          col = 0;
        } else if (ch === 9) {
          if (i > pos) out += part.slice(pos, i);
          const spaces = 8 - (col & 7);
          if ((budget -= spaces) < 0) throw limit;
          out += tabs[spaces];
          col += spaces;
          pos = i + 1;
        } else {
          col++;
        }
      }
      if (pos < part.length) out += part.slice(pos);
      append(out.trimEnd(), null);
      return;
    }
    if (!special.test(bare)) {
      if (!styled || bare === source) {
        const part = from || to !== Infinity ? bare.split("\n").slice(from, to).join("\n") : bare;
        append(part.trimEnd(), null);
        return;
      }

      // A coloured log with no cursor movement needs neither rows nor cells, even for a line slice.
      if (to <= from) return;
      let pen = null;
      let segment = source;
      if (from || to !== Infinity) {
        let line = 0, lineStart = 0;
        if (from > 0) {
          let pos = -1;
          while (line < from) {
            pos = source.indexOf("\n", pos + 1);
            if (pos === -1) return;
            line++;
          }
          lineStart = pos + 1;
        }
        let lineEnd = source.length;
        if (to !== Infinity) {
          let pos = lineStart - 1;
          while (line < to) {
            pos = source.indexOf("\n", pos + 1);
            if (pos === -1) break;
            line++;
          }
          if (pos !== -1) lineEnd = pos;
        }
        if (lineStart > 0) {
          for (const match of source.slice(0, lineStart).matchAll(colours)) {
            if (match[1].length < 256) pen = rendition(pen ?? {}, match[1]);
          }
        }
        segment = source.slice(lineStart, lineEnd);
      }
      const segmentBare = segment === source ? bare : segment.replace(colours, "");
      let left = segmentBare.trimEnd().length, start = 0, count = 0;
      for (const match of segment.matchAll(colours)) {
        if (!left) return;
        const n = Math.min(match.index - start, left);
        if (n) {
          if (++count > MAX_RUNS) throw limit;
          append(segment.slice(start, start + n), pen);
          left -= n;
        }
        if (match[1].length < 256) pen = rendition(pen ?? {}, match[1]);
        start = match.index + match[0].length;
      }
      if (left) append(segment.slice(start, start + left), pen);
      return;
    }
    const lines = layout(styled ? source : bare, styled);
    const runs = [];
    let blanks = "";
    function emit(text, pen) {
      const last = runs.at(-1);
      if (last && last.pen === pen) last.text += text;
      else {
        if (runs.length >= MAX_RUNS) throw limit;
        runs.push({ text, pen });
      }
    }
    for (let row = from; row < Math.min(to, lines.length); row++) {
      if (row > from) blanks += "\n";
      const line = lines[row];
      if (!line) continue;
      const cells = line.cells ?? line;
      let end = cells.length;
      if (line.cells) while (end && cells[end - 1] == null) end--;
      for (let col = 0; col < end; col++) {
        const cell = cells[col];
        if (cell === null) continue;
        if (!cell) { blanks += " "; continue; }
        if (blanks) { emit(blanks, null); blanks = ""; }
        emit(cell.text, cell.pen);
      }
    }
    while (runs.length) {
      const last = runs.at(-1);
      last.text = last.text.trimEnd();
      if (last.text) break;
      runs.pop();
    }
    for (const run of runs) append(run.text, run.pen);
  }

  function plainText(raw) {
    let text = "";
    try {
      render(raw, false, 0, Infinity, run => text += run);
      return text;
    } catch (error) {
      if (error !== limit) throw error;
      return tooComplex;
    }
  }

  function styledText(raw, from = 0, to = Infinity, document = globalThis.document) {
    const shown = document.createDocumentFragment();
    try {
      render(raw, true, from, to, (text, pen) => {
        if (!pen) return shown.append(text);
        const run = Object.assign(document.createElement("span"), { textContent: text });
        let [fg, bg] = [pen.fg, pen.bg];
        if (pen.inverse) [fg, bg] = [bg ?? "var(--surface)", fg ?? "var(--ink)"];
        if (fg) run.style.color = fg;
        if (bg) run.style.backgroundColor = bg;
        if (pen.bold) run.style.fontWeight = "700";
        if (pen.dim) run.style.opacity = ".6";
        if (pen.italic) run.style.fontStyle = "italic";
        if (pen.underline || pen.strike) run.style.textDecoration = [pen.underline && "underline", pen.strike && "line-through"].filter(Boolean).join(" ");
        shown.append(run);
      });
      return shown;
    } catch (error) {
      if (error !== limit) throw error;
      return tooComplex;
    }
  }

  // Trim both head and tail previews between complete graphemes. The common
  // case (ASCII on either side) does not need a segmentation pass.
  function clip(raw, size, tail = false) {
    if (size <= 0) return "";
    if (raw.length <= size) return raw;
    let at = tail ? raw.length - size : size;
    if (/[^\x00-\x7f]|\r\n/.test(raw.slice(at - 1, at + 1))) {
      const cluster = graphemes.segment(raw).containing(at);
      if (cluster.index < at) at = cluster.index + (tail ? cluster.segment.length : 0);
    }
    return tail ? raw.slice(at) : raw.slice(0, at);
  }

  const labels = new Map([
    [0, "NUL"], [7, "BEL"], [8, "BS"], [9, "TAB"], [10, "LF"], [13, "CR"], [27, "ESC"],
    [32, "SPACE"], [127, "DEL"], [160, "NBSP"], [0xad, "SOFT HYPHEN"], [0x200b, "ZERO WIDTH SPACE"],
    [0x200c, "ZWNJ"], [0x200d, "ZWJ"], [0x200e, "LRM"], [0x200f, "RLM"], [0x202a, "LRE"],
    [0x202b, "RLE"], [0x202c, "PDF"], [0x202d, "LRO"], [0x202e, "RLO"], [0x2060, "WORD JOINER"],
    [0x2066, "LRI"], [0x2067, "RLI"], [0x2068, "FSI"], [0x2069, "PDI"], [0xfeff, "BOM"],
  ]);
  const code = char => "U+" + char.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
  const hidden = /[\u061c\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

  function pictured(raw) {
    return raw.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/g, ch => {
      const n = ch.charCodeAt(0);
      return n < 127 ? String.fromCharCode(0x2400 + n) : n === 127 ? "␡" : "⟨" + code(ch) + "⟩";
    }).replace(hidden, ch => "⟨" + code(ch) + "⟩");
  }

  // One row per grapheme, preserving the original normalization. Keep the
  // diagnostic text separate from the terminal and never execute a control.
  function unicodePage(raw, start = 0) {
    const rows = [];
    let next = start;
    // Only a cluster beginning in the first 8192 code units can be shown.
    // Grow the lookahead for a long cluster, without scanning the entire log
    // for an ASCII break on every page of a non-Latin transcript.
    let window = 16384, segments;
    for (;;) {
      let end = start + window;
      if (/[\uD800-\uDBFF]/.test(raw.charAt(end - 1))) end++;
      segments = graphemes.segment(raw.slice(start, end));
      if (end >= raw.length) break;
      const last = segments.containing(8191);
      if (last.index + last.segment.length < end - start) break;
      window *= 2;
    }
    for (const { segment } of segments) {
      if (rows.length >= 256 || next - start >= 8192) break;
      const chars = [...clipCodes(segment, 64)];
      const name = segment === "\r\n" ? "CR LF" : labels.get(segment.codePointAt(0));
      const control = /^\p{Cc}/u.test(segment);
      const display = name ?? (control ? "CONTROL" : /^\p{Cf}/u.test(segment) ? "FORMAT"
        : (/^\p{M}/u.test(segment) ? "◌" : "") + chars.join(""));
      const size = control ? "–" : width(segment);
      const cut = chars.join("").length < segment.length ? " …" : "";
      rows.push({ display, size, codes: chars.map(code).join(" ") + cut });
      next += segment.length;
    }
    return { rows, next };
  }

  function clipCodes(text, max) {
    if (text.length <= max) return text;
    return text.slice(0, max).replace(/[\uD800-\uDBFF]$/, "");
  }

  function hexDump(preview) {
    if (preview.schema !== "ttx.bytes/1") throw new Error("This exporter does not support byte inspection.");
    const data = atob(preview.data);
    const rows = [];
    let offset = 0;
    for (const [end, label] of [...preview.marks, [data.length, null]]) {
      if (!Number.isInteger(end) || end < offset || end > data.length) throw new Error("Invalid byte range.");
      while (offset < end) {
        const part = data.slice(offset, Math.min(end, offset + 8));
        const bytes = [...part].map(ch => ch.charCodeAt(0).toString(16).padStart(2, "0"));
        rows.push(offset.toString(16).padStart(4, "0") + "  " + bytes.join(" ").padEnd(23) + "  " + part.replace(/[^\x20-\x7e]/g, "."));
        offset += part.length;
      }
      if (label) rows.push("── " + label);
    }
    return { text: rows.join("\n"), bytes: data.length };
  }

  // Blank after rendering can mean the program erased what it printed.
  // Inspect printable tokens only. An OSC title or hyperlink is not text.
  const erased = "Text was written, then cleared or overwritten.";
  function blankReason(raw, scan) {
    if (!raw.trim()) return scan?.blank || "Only whitespace and line breaks.";
    let printed = scan?.blank === erased;
    for (const match of raw.matchAll(tokens)) {
      const [token, params, op] = match;
      if (!special.test(token[0]) && visible(token)) printed = true;
      if (!scan && printed) return erased;
      if (!scan || match.index + token.length < raw.length) continue;

      // A replay write can end inside a control. Carry just its parser
      // state into the next write, never a growing OSC or DCS payload.
      scan.prefix = "";
      if (params !== undefined && !op) scan.prefix = "\x1b[" + params.slice(-32);
      else if (/^\x1b[ -\/]*$/.test(token)) scan.prefix = token.slice(0, 3);
      else if (/^(?:\x1b[\]P^_X]|[\x90\x98\x9d-\x9f])/.test(token) && !/(?:\x1b\\|[\x07\x18\x1a\x9c])$/.test(token)) {
        scan.prefix = token.endsWith("\x1b") ? "\x1b]\x1b" : "\x1b]";
      }
    }
    return printed ? erased : "Only controls, whitespace or invisible characters.";
  }

  function visible(text) {
    return /[^\s\p{Default_Ignorable_Code_Point}]/u.test(text);
  }

  function noOutput(live) {
    return live ? "No output events yet in the retained log. Refresh while recording continues."
      : "No output events in the retained recording. Log size includes session metadata.";
  }

  // Keep a bounded summary of markers actually seen. Silence by itself
  // establishes neither uninterrupted coverage nor capture loss.
  function interruptions() {
    const reasons = new Set();
    let gaps = 0, first = "";
    return {
      add(marker) {
        if (marker === "paused") reasons.add("Capture paused");
        if (marker === "private") reasons.add("Private interval");
        if (marker === "untracked") reasons.add("Tracking off");
        if (marker.startsWith("gap:")) {
          if (!gaps) {
            // A loss estimate ends with its scope (for example, host-wide).
            const reason = marker.length > 244 ? marker.slice(4, 144) + "…" + marker.slice(-96) : marker.slice(4);
            first = pictured(reason.trim());
          }
          gaps++;
        }
      },
      summary() {
        const notes = [...reasons];
        if (gaps) notes.push((gaps === 1 ? "Recording gap" : gaps + " recording gaps") + (first ? " · " + first : ""));
        return notes.join(" · ");
      },
    };
  }

  // Pipe counts come from the export header. Text printed by a program
  // can look exactly like a notice inserted by the exporter.
  function pipeSummary(streams, size) {
    const notes = [];
    let kept = 0;
    for (const name of ["stdout", "stderr"]) {
      const stream = streams[name];
      if (!stream) continue;
      if (stream.state === "expired" || stream.state === "removed") {
        notes.push(name + " " + stream.state);
        continue;
      }
      kept += stream.kept;
      const facts = [name + " " + size(stream.kept) + " retained"];
      if (stream.missing) facts.push(size(stream.missing) + " missing");
      if (stream.snapshot) facts.push(size(stream.snapshot) + " from file snapshots (writer unknown)");
      if (stream.state === "cut" || stream.state === "pending") facts.push("end unconfirmed");
      notes.push(facts.join(", "));
    }
    return { kept, note: notes.join(" · ") };
  }

  // Whether a command line hands its terminal to another machine or container, where its output
  // is a conversation and not one result.
  function isRelay(command) {
    const words = (command ?? "").trim().split(/\s+/);
    while (/^\w+=/.test(words[0]) || words[0] === "sudo" || words[0] === "exec") {
      if (words.shift() !== "sudo") continue;
      // These options take the next word: `sudo -u bob ssh box`.
      while (words[0]?.startsWith("-")) if (/^-[CDghpRTUu]$/.test(words.shift())) words.shift();
    }
    const program = (words[0] ?? "").split("/").at(-1);
    if (["ssh", "mosh", "mosh-client", "telnet", "et"].includes(program)) return true;
    return ["kubectl", "docker", "podman"].includes(program) && words.some(word => word === "exec" || word === "attach");
  }

  // Clients with a prompt of their own, and how many operands leave them at it: with one more,
  // a statement or a script, they do that and exit.
  const CLIENTS = { psql: 2, mysql: 1, mariadb: 1, sqlite3: 1, "redis-cli": 0, mongosh: 1, sftp: 1, ftp: 2, gdb: 2, lldb: 1, bc: Infinity, irb: 0, ghci: Infinity };

  // Whether a client's arguments leave it at its prompt.
  function atPrompt(rest, operands) {
    let given = 0;
    for (let i = 0; i < rest.length; i++) {
      if (/^(-[cefbV]|-[ABNrst]+e|--?(command|execute|eval|file|batch|version|help|list)\b)/.test(rest[i]) || /^\d*[<|]/.test(rest[i])) return false;
      // These take the next word.
      if (/^(-[hpPuUanSsd]|-(cmd|init|separator|nullvalue)|--(host|port|user|username|pass|dbname))$/.test(rest[i])) i++;
      else if (!rest[i].startsWith("-")) given++;
    }
    return given <= operands;
  }

  // Whether a command line starts something that is talked to line by line: a relay, a client
  // with a prompt of its own, or an interpreter given nothing to run. A guess from the line
  // alone, by which its inputs are opened unasked.
  function isConversation(command) {
    if (isRelay(command)) return true;
    const [program = "", ...rest] = (command ?? "").trim().split(/\s+/);
    const name = program.split("/").at(-1);
    if (Object.hasOwn(CLIENTS, name)) return atPrompt(rest, CLIENTS[name]);
    return /^(python[\d.]*|node|bash|zsh|fish|sh)$/.test(name) && rest.every(word => word.startsWith("-") && !/^-\w*[cemphV]/.test(word) && !/^--(eval|print|version|help|command)/.test(word));
  }

  // Whether a command line has ttx show a session on its terminal, and how. That session's own
  // recording has the commands given in it, so the terminal it was shown on lists none of them.
  // `null` for what only manages sessions, or has its output or its session elsewhere.
  function showsSession(command) {
    const [, verb, rest] = /^\s*(?:(?:\w+=\S*|exec|sudo)\s+)*(?:\S*\/)?ttx\s+(shell|attach|exec|replay)(?:\s+(.*))?$/s.exec(command ?? "") ?? [];
    if (!verb || /(^|\s)(-h|--help|-d|--detach|--agent|--session\b\S*|--no-pty)(\s|$)/.test(rest ?? "")) return null;
    if (verb === "shell" && /^(list|stop|group|help)(\s|$)/.test(rest ?? "")) return null;
    return verb === "exec" && /[|>&]/.test(rest ?? "") ? null : verb;
  }

  // The session that a `ttx shell` or `ttx exec` command began: the only one recorded of its own
  // that began in the command's first seconds. `null` where none is listed, or more than one.
  function sessionBegun({ command, started_ms, ended_ms }, rows) {
    if (!["shell", "exec"].includes(showsSession(command))) return null;
    const until = Math.min(ended_ms ?? Infinity, started_ms + 5000);
    const begun = rows.filter(row => row.recording.startsWith("owned/") && row.created_ms >= started_ms && row.created_ms <= until);
    return begun.length === 1 ? begun[0] : null;
  }

  // Who gave the commands a process was given, the most first: "3 commands: 2 keyboard, 1 from uid1000/bot".
  function commandsGiven(commands) {
    const counts = new Map();
    for (const { sender } of commands) {
      const who = isSent(sender) ? `from ${sender}` : sender || "sender not recorded";
      counts.set(who, (counts.get(who) ?? 0) + 1);
    }
    const givers = [...counts].sort((a, b) => b[1] - a[1]).map(([who, n]) => `${n} ${who}`).join(", ");
    return `${commands.length} ${commands.length === 1 ? "command" : "commands"}: ${givers}`;
  }

  // The steps a terminal's command went through to what ran it. `holders` are the commands it was
  // given through, outermost first, where they are listed. The recording states every step but what is `inferred`.
  function inputPath({ method, sender, ppid }, holders = []) {
    if (method === "kernel-argv") return [];
    const steps = [sender === "keyboard" ? { text: "keyboard" }
      : isSent(sender) ? { text: `${sender}, sent` }
      : sender ? { text: sender, title: "This terminal cannot tell typed from sent" }
      : { text: "sender not recorded" }];
    // Only a terminal ttx runs has a keyboard of its own to tell from a sender.
    steps.push({ text: sender === "keyboard" ? "ttx shell" : "this terminal" });
    if (ppid != null) {
      for (const { command } of holders) steps.push({ text: command ?? "a command without its text" });
      if (!holders.length) steps.push({ text: `process group ${ppid}`, title: "The command that held the terminal is not listed here" });
      steps.push({ text: "the shell inside it", inferred: true, title: "Told by the marks it wrote: what ran there was not seen" });
    } else if (method === "osc133") steps.push({ text: "its shell" });
    return steps;
  }

  // Who gave a command one input of the ttx.inputs/1 document.
  function inputSource({ source, principal, through, mixed }) {
    const who = source === "keyboard" ? "keyboard"
      : principal ? "from " + principal
      : source === "queue" || source === "api" ? "sent, sender not recorded"
      : through ? `via ${through}` : "source not recorded";
    return mixed ? `${who}, and another before it` : who;
  }

  // How many inputs each gave, the most first: "2 keyboard, 1 from uid1000/bot".
  function inputSources(inputs) {
    const counts = new Map();
    for (const input of inputs.filter(input => input.source)) {
      const who = inputSource({ ...input, mixed: false });
      counts.set(who, (counts.get(who) ?? 0) + 1);
    }
    return [...counts].sort((a, b) => b[1] - a[1]).map(([who, n]) => `${n} ${who}`).join(", ");
  }

  // Whether a command's sender is someone who sent it, and not the keyboard or the program
  // that an observed terminal's input came through.
  const isSent = sender => Boolean(sender) && sender !== "keyboard" && !sender.startsWith("via ");

  // What one input was: its text, a note on what is not shown, or both. Typed keys are only
  // counted, so a typed line is the one the terminal showed.
  function inputText({ source, line, sent, sent_shown, returns, bytes, withheld, overlap }, late = false) {
    if (!source) return { note: late ? "Before the first input read" : "Before any input" };
    if (withheld) return { note: "Typed while the terminal hid it: neither text nor length recorded" };
    if (line) return returns > 1 ? { text: line, note: `+${returns - 1} more ${returns === 2 ? "line" : "lines"}` } : { text: line };
    if (sent != null) return { text: pictured(sent.replace(/[\r\n]+$/, "")) || "⏎".repeat(Math.min(returns, 8)) };
    if (bytes != null && bytes === returns) return { text: "⏎" };
    const given = sent_shown == null ? "Typed" : "Sent";
    if (overlap) return { note: `${given} before the terminal had answered the input before it` };
    if (!returns) return { note: `${given} without a return` };
    return { note: `${given}, but the terminal did not show the same text` };
  }

  return { plainText, styledText, clip, pictured, unicodePage, hexDump, visible, blankReason, noOutput, interruptions, pipeSummary, isRelay, isConversation, showsSession, sessionBegun, commandsGiven, inputPath, inputSource, inputSources, isSent, inputText };
})();
if (typeof module !== "undefined") module.exports = Transcript;
