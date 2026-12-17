"use strict";
// Filters for the dashboard's lists: what a condition is, how a list of them merges, and the
// typed form of one. No page and no storage here, so the rules are tested on their own
// (filters.test.js).
//
// A condition is { hide, field, op, value }: show only what matches, or hide what matches.
// Conditions are kept in the order they were added, and the list is read top to bottom:
//   - a later condition that says the opposite of an earlier one (same field, operator and
//     value) wins, and so does a later copy of the same condition;
//   - where an item has one value for a field, a later "show" that pins it (is, within,
//     between) replaces an earlier one, since both could never hold;
//   - anything else adds up: every "show" must match and no "hide" may.
// An entry { or: true } starts an alternative: the conditions between two of them hold
// together as above, each alternative on its own, and an item passes if any alternative does.
// What loses, and what could not be read at all, is reported with the reason.
//
// A place that filters describes its fields as { name: { type, get, many, loose, missing } }:
//   type     "text", "time", "number", "bytes" or "span": its operators, and how a value is read
//   get      item => its value: a string, a number (milliseconds for time and span), or an array
//   many     an item can hold several values at once (tags), so two "is" conditions can both hold
//   loose    typed bare, a value means "contains" rather than "is" (free text such as a command);
//            "contains" finds the value as whole words, not as part of a longer one
//   missing  why the field cannot be answered yet; its conditions are reported, not obeyed
// Each field is evaluated in the browser. One the server learns to answer keeps its name and
// operators, so saved profiles do not change (docs/dashboard-backend-deferred.md).
const Filters = (() => {
  const OPS = { text: ["is", "contains", "matches"], time: ["within", "between"], number: ["is", "over", "under"] };
  OPS.bytes = OPS.span = OPS.number;
  // The operators that pin a field to one value or one range.
  const PINS = new Set(["is", "within", "between"]);
  // Text is compared without regard to case, or to which of space, hyphen and underscore divides
  // its words: `ttx-shell` typed on a line is the origin "ttx shell".
  const norm = text => String(text).trim().toLowerCase().replace(/[\s_-]+/g, " ");
  const slug = text => norm(text).replaceAll(" ", "-");
  // Compile a whole-word matcher once per filter condition: `ps` is in `sudo ps aux` and
  // `/usr/bin/ps`, and not in `git push upstream`.
  function wordPattern(want) {
    const words = norm(want).trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return words ? new RegExp(`(?<![\\p{L}\\p{N}])${words}(?![\\p{L}\\p{N}])`, "u") : null;
  }
  function hasWords(text, want) {
    const pattern = wordPattern(want);
    return Boolean(pattern) && pattern.test(norm(text));
  }

  const UNITS = { s: 1e3, m: 6e4, h: 36e5, d: 864e5, w: 6048e5 };
  function span(text) {
    const found = /^(\d+(?:\.\d+)?)\s*([smhdw])$/i.exec(text);
    return found ? found[1] * UNITS[found[2].toLowerCase()] : NaN;
  }
  function bytes(text) {
    const found = /^(\d+(?:\.\d+)?)\s*([KMGT]?)(?:i?B)?$/i.exec(text);
    return found ? found[1] * 1024 ** " KMGT".indexOf(found[2].toUpperCase() || " ") : NaN;
  }
  // One end of a range. A bare date is the viewer's own day, and as the far end it runs to
  // that day's last moment; nothing means no bound on that side.
  function moment(text, last) {
    if (!text) return last ? Infinity : -Infinity;
    const day = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
    return day ? new Date(day[1], day[2] - 1, Number(day[3]) + Number(last)).getTime() - Number(last) : Date.parse(text);
  }

  // The moments a time condition spans, first to last; NaN where its value cannot be read.
  function range(op, text, now) {
    const ends = text.split("..");
    return op === "within" ? [now - span(text), Infinity]
      : ends.length === 2 ? [moment(ends[0].trim(), false), moment(ends[1].trim(), true)] : [NaN, NaN];
  }

  // What a condition asks of an item, or the reason it cannot be read.
  function compile({ field: name, op, value }, field, now) {
    const text = String(value ?? "").trim();
    if (!OPS[field.type].includes(op)) throw new Error(`"${op}" does not apply to this field`);
    if (!text) throw new Error("it has no value");
    const any = check => item => {
      const held = field.get(item);
      if (held == null) return false;
      if (Array.isArray(held)) {
        for (let i = 0; i < held.length; i++) if (held[i] != null && check(held[i])) return true;
        return false;
      }
      return check(held);
    };
    if (field.type === "text") {
      if (op === "matches") {
        let pattern;
        try { pattern = new RegExp(text, "i"); } catch { throw new Error("its value is not a regular expression"); }
        return any(held => pattern.test(held));
      }
      // The daemon compares directory paths literally, even in a filter with alternatives.
      if (name === "directory" && op === "is") return any(held => held === text);
      const want = norm(text);
      if (op === "is") return any(held => norm(held) === want);
      const pattern = wordPattern(text);
      return any(held => Boolean(pattern) && pattern.test(norm(held)));
    }
    if (field.type === "time") {
      const [from, to] = range(op, text, now);
      if (Number.isNaN(from) || Number.isNaN(to)) {
        throw new Error(op === "within" ? "its value is not a length of time such as 7d or 12h" : "its value is not a range such as 2026-11-20..2026-11-25");
      }
      return any(held => held >= from && held <= to);
    }
    const want = { number: Number, bytes, span }[field.type](text);
    if (Number.isNaN(want)) throw new Error({ number: "its value is not a number", bytes: "its value is not a size such as 10M", span: "its value is not a length of time such as 5m" }[field.type]);
    return any(op === "is" ? held => held === want : op === "over" ? held => held > want : held => held < want);
  }

  // Read a list of conditions in order. `kept` are those in effect, `dropped` those that are not,
  // each numbered `at` as the list shows it, with the reason and the number `by` which it lost.
  // `pass` says whether an item gets through what is kept; given `applies`, only through the
  // conditions it accepts, for an item that something else has already answered the rest for.
  function resolve(conditions, fields, now = Date.now()) {
    const sets = [[]];
    const dropped = [];
    conditions.forEach((cond, index) => {
      const at = index + 1;
      if (cond.or) return void sets.push([]);
      const kept = sets.at(-1);
      const field = Object.hasOwn(fields, cond.field) ? fields[cond.field] : null;
      const unread = reason => dropped.push({ at, cond, reason: `Not interpreted: ${reason}.`, by: null });
      if (!field) return unread(`there is no "${cond.field}" to filter by here`);
      if (field.missing) return unread(field.missing);
      let test;
      try { test = compile(cond, field, now); } catch (error) { return unread(error.message); }
      for (let i = kept.length - 1; i >= 0; i--) {
        const old = kept[i].cond;
        if (old.field !== cond.field) continue;
        const literal = cond.op === "matches" || (cond.field === "directory" && cond.op === "is");
        const same = old.op === cond.op && (literal ? old.value === cond.value : norm(old.value) === norm(cond.value));
        const reason = same ? (Boolean(old.hide) === Boolean(cond.hide) ? `Same as #${at}.` : `Opposed by #${at}, added later.`)
          : !field.many && !old.hide && !cond.hide && PINS.has(old.op) && PINS.has(cond.op) ? `Replaced by #${at}: same field, added later.` : null;
        if (!reason) continue;
        dropped.push({ at: kept[i].at, cond: old, reason, by: at });
        kept.splice(i, 1);
      }
      kept.push({ at, cond, test });
    });
    dropped.sort((a, b) => a.at - b.at);
    // An alternative with nothing in effect is no alternative: it would let everything through.
    const held = sets.filter(set => set.length);
    const pass = (item, applies = () => true) => !held.length
      || held.some(set => set.every(({ cond, test }) => !applies(cond) || test(item) !== Boolean(cond.hide)));
    return { kept: held.flat(), dropped, pass, alternatives: held.length };
  }

  // A typed line: `field:value` words, a leading `-` to hide. `/…/` matches, `"…"` holds spaces,
  // `>n` and `<n` are over and under, `a..b` is a range, `=` and `~` force "is" and "contains".
  // `profile:name` asks for a saved profile by name, and is handed back as { profile } in its
  // place among the conditions, since order decides what wins. The word `or` starts an alternative.
// What is not such a word is `stray`.
  // Only a single `/…/` is an expression, so a path such as /usr/bin is read as the text it is.
  const WORD = /(-?)([A-Za-z_]+):([=~<>]?)(?:"([^"]*)"|\/((?:\\.|[^/\\])+)\/(?=\s|$)|(\S+))|(\S+)/g;
  // Stored conditions, profiles and typed conditions all accept previous column names.
  function fieldName(name, fields) {
    if (name === "label" && fields.name && !fields.label) return "name";
    if (name === "output" && fields.log && !fields.output) return "log";
    return name;
  }

  function parse(line, fields) {
    const out = { conditions: [], stray: [] };
    for (const [, minus, word, mark, quoted, pattern, bare, other] of line.matchAll(WORD)) {
      const name = fieldName(word, fields);
      if (other?.toLowerCase() === "or") out.conditions.push({ or: true });
      else if (other !== undefined) out.stray.push(other);
      else if (name === "profile" && !minus) out.conditions.push({ profile: quoted ?? bare ?? pattern });
      else out.conditions.push({ hide: minus === "-", field: name, ...typed(Object.hasOwn(fields, name) ? fields[name] : null, mark, quoted ?? bare, pattern) });
    }
    return out;
  }
  function typed(field, mark, text, pattern) {
    if (pattern !== undefined) return { op: "matches", value: pattern };
    const type = field?.type ?? "text";
    const sized = mark === ">" || mark === "<";
    if (type === "time") return { op: text.includes("..") ? "between" : "within", value: text };
    if (type !== "text") return { op: sized ? (mark === ">" ? "over" : "under") : "is", value: text };
    if (sized) return { op: field?.loose ? "contains" : "is", value: mark + text };
    return { op: mark === "=" ? "is" : mark === "~" ? "contains" : field?.loose ? "contains" : "is", value: text };
  }

  // A condition as it would be typed: what `parse` reads back as the same condition.
  // shortcut: a value holding a double quote cannot be typed, add an escape when one is wanted.
  function format({ or, hide, field, op, value }, fields) {
    if (or) return "or";
    const known = Object.hasOwn(fields, field) ? fields[field] : null;
    const text = !value || /^[=~<>/]|\s/.test(value) ? `"${value}"` : value;
    const usual = (known?.type ?? "text") !== "text" || op === (known?.loose ? "contains" : "is");
    const body = op === "matches" ? `/${value}/` : op === "over" ? `>${text}` : op === "under" ? `<${text}` : usual ? text : `${op === "is" ? "=" : "~"}${text}`;
    return `${hide ? "-" : ""}${field}:${body}`;
  }

  return { OPS, norm, slug, hasWords, span, range, resolve, fieldName, parse, format };
})();

if (typeof module !== "undefined") module.exports = Filters;
