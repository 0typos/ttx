//! Derive searchable text and command boundaries from one recording's frames.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_index::{COMMAND_SCREEN, Derived, Seen};
use ttx_log::Reader;
use ttx_log::unsearchable::{self, Unsearchable};
use ttx_model::{Command, Coord, Deriver, Fact, Mark, Scanner};
use ttx_render::{Checkpoint, Ghostty, Kind, Render, Text};

use super::derivation::Derivation;
use super::screens;
use crate::inputs::sent_by;
use crate::stops_capture;

/// Lines per chunk: small enough that a hit points somewhere useful, large
/// enough that a screenful of identical output hashes the same.
const CHUNK_LINES: usize = 32;

/// One terminal's rendering in progress (decision 30): each frame is fed
/// once, from where the last feed stopped, and what it amounts to can be
/// read at any point without ending it.
pub(crate) struct Session {
    r: Ghostty,
    chunks: Chunks,
    scanner: Scanner,
    deriver: Derivation,
    texts: Vec<Text>,
    last: u64,
    /// The segment last read ended torn: a gap, if anything follows it (a
    /// live segment's tail is torn as a matter of course).
    torn: bool,
    size: (u16, u16),
    screen_start: Option<ScreenStart>,
    last_segment: Option<Id>,
    /// The segment being read and the offset of its next frame; segments
    /// sorted before it are done.
    at: Option<(PathBuf, u64)>,
    /// A run, which the daemon alone writes: only there is an argument frame a command.
    /// A proxy's spool is its user's to shape, and what it says the kernel saw is not taken.
    run: bool,
    /// A run's commands whose output may be kept, waiting for its files to be finished.
    piped: Vec<Waiting>,
    /// Fast membership set mirroring `piped` command IDs (avoids O(C^2) replay scan).
    piped_cids: HashSet<u64>,
    /// How much each command wrote, as far as can be told.
    sizes: Sizes,
    /// What root's rules keep out of search here: a run's commands, as their argument frames
    /// and the daemon's note beside them say; a terminal's spans, as its marker frames say.
    unsearchable: Unsearchable,
    /// Where the screens at the ends of its segments are kept, for a terminal's: without
    /// it none are taken.
    screens: Option<PathBuf>,
    /// The screens taken and not yet handed over, by the segment that ended.
    taken: Vec<(Id, v1::Screen)>,
    /// The last segment whose end was dealt with: a pass that finds nothing after it meets
    /// that end again.
    ended_segment: Option<Id>,

    /// A terminal the daemon observed, by its key: its recording alone says what was a relay.
    observed: bool,

    /// The segment read now states its relay commands.
    relays_stated: bool,
}

/// The longest name the kernel has for a program: a longer relay command matches none.
const COMM_BYTES: usize = 15;

/// The most relay commands taken from a segment.
const RELAYS_MAX: usize = 1024;

/// A run's command whose output is kept in its run's directory (decision 33).
#[derive(Clone)]
struct Waiting {
    cid: u64,
    /// Its argument frame: where its command starts.
    from: ([u8; 16], u64),
    start_ns: u64,
    /// Its destinations: 0 its standard output, 1 its error where that was another.
    slots: Vec<u8>,
    /// Bytes its finished destinations were written; None once one cannot be told.
    bytes: Option<u64>,
}

/// What tells how many bytes each command wrote: for a terminal's, the output read before
/// the frames its bounds name; for a run's, what its destinations' files say.
#[derive(Default)]
struct Sizes {
    /// Output bytes read so far.
    seen: u64,
    /// The latest output frames and the output before each: a marker's opening can lie in one
    /// before the frame its end is in.
    recent: VecDeque<((Id, u64), u64)>,
    /// The output before each frame a command's bounds can name: one holding a marker, an
    /// exec or an exit. Commands' worth, not frames'.
    // shortcut: never pruned, so a terminal open for months keeps one entry per command in
    // memory; prune entries older than the oldest open command if that ever shows in a profile.
    before: HashMap<(Id, u64), u64>,
    /// A run's commands' bytes written, by kernel id, once every destination is finished.
    piped: HashMap<u64, u64>,
}

impl Sizes {
    /// Output frames remembered for an opening marker's frame.
    const RECENT: usize = 8;

    /// Keep the output before `at`'s frame, when it is one of the latest.
    fn mark(&mut self, at: Coord) {
        let frame = (at.segment, at.offset);
        if let Some(&(_, before)) = self.recent.iter().find(|(f, _)| *f == frame) {
            self.before.insert(frame, before);
        }
    }

    /// Output bytes read before `at`.
    fn at(&self, at: Coord) -> Option<u64> {
        let before = self.before.get(&(at.segment, at.offset))?;
        Some(before + u64::from(at.byte))
    }

    /// How many bytes `c` wrote, where that is known.
    fn of(&self, c: &Command) -> Option<u64> {
        match c.output {
            Some(b) => self.at(b.to)?.checked_sub(self.at(b.from)?),
            None => self.piped.get(&c.cid?).copied(),
        }
    }
}

/// How long a command's output is waited for: its files are finished at its end.
const PIPED_WAIT_NS: u64 = 24 * 3600 * 1_000_000_000;

/// The text of what a command wrote: its kept bytes with a line for each run not kept,
/// escapes and carriage returns taken out. None for what reads as binary.
fn piped_text(p: &ttx_log::piped::Piped) -> Option<String> {
    // A file snapshot may include another writer. Only attribute observed bytes.
    let (parts, after) = p.observed_parts();
    if parts.is_empty() || parts.iter().any(|(_, bytes, _)| bytes.contains(&0)) {
        return None;
    }
    let gap = |n: u64| format!("\n[… {n} bytes not kept …]\n");
    let mut out = String::new();
    let (mut chars, mut bad) = (0usize, 0usize);
    // Contiguous writes can split a character or escape sequence. Only a real
    // gap resets decoding, so an unfinished escape cannot swallow a gap marker.
    let mut parts = parts.into_iter().peekable();
    let mut joined = Vec::new();
    while let Some((_, bytes, missing)) = parts.next() {
        if missing > 0 {
            out.push_str(&gap(missing));
        }
        let mut run = bytes;
        if matches!(parts.peek(), Some((_, _, 0))) {
            joined.clear();
            joined.extend_from_slice(bytes);
            while let Some((_, more, _)) = parts.next_if(|p| p.2 == 0) {
                joined.extend_from_slice(more);
            }
            run = &joined;
        }
        let text = String::from_utf8_lossy(run);
        let (c, b) = plain_into(&text, &mut out);
        chars += c;
        bad += b;
    }
    if after > 0 {
        out.push_str(&gap(after));
    }
    if bad * 20 > chars.max(1) {
        return None;
    }
    out.truncate(out.trim_end().len());
    Some(out)
}

/// Append `text` with terminal escapes stripped, carriage returns normalized to line feeds,
/// and other controls dropped, returning `(char_count, replacement_char_count)` in a single pass.
fn plain_into(text: &str, out: &mut String) -> (usize, usize) {
    let Some(prefix_end) = text
        .bytes()
        .position(|b| !matches!(b, b'\t' | b'\n' | b' '..=b'~'))
    else {
        out.push_str(text);
        return (text.len(), 0);
    };
    // The prefix is ASCII, so its end is a UTF-8 character boundary and byte len == char len.
    let (prefix, rest) = text.split_at(prefix_end);
    out.reserve(text.len());
    out.push_str(prefix);
    let mut chars_count = prefix_end;
    let mut bad = 0usize;
    let mut iter = rest.chars().peekable();
    while let Some(c) = iter.next() {
        chars_count += 1;
        if c == '\u{FFFD}' {
            bad += 1;
        }
        match c {
            '\x1b' => {
                if let Some(n) = iter.next() {
                    chars_count += 1;
                    if n == '\u{FFFD}' {
                        bad += 1;
                    }
                    match n {
                        // CSI: parameters and intermediates, then one final byte.
                        '[' => {
                            for ch in iter.by_ref() {
                                chars_count += 1;
                                if ch == '\u{FFFD}' {
                                    bad += 1;
                                }
                                if ('@'..='~').contains(&ch) {
                                    break;
                                }
                            }
                        }
                        // OSC and the like: up to BEL or ST.
                        ']' | 'P' | '_' | '^' => {
                            while let Some(ch) = iter.next() {
                                chars_count += 1;
                                if ch == '\u{FFFD}' {
                                    bad += 1;
                                }
                                if ch == '\x07' {
                                    break;
                                }
                                if ch == '\x1b' && iter.next_if_eq(&'\\').is_some() {
                                    chars_count += 1;
                                    break;
                                }
                            }
                        }
                        // Intermediates (`ESC ( B`), then a final byte.
                        ' '..='/' => {
                            while iter.next_if(|ch| (' '..='/').contains(ch)).is_some() {
                                chars_count += 1;
                            }
                            if let Some(ch) = iter.next() {
                                chars_count += 1;
                                if ch == '\u{FFFD}' {
                                    bad += 1;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            '\r' if iter.peek() == Some(&'\n') => {}
            '\r' => out.push('\n'),
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    (chars_count, bad)
}

/// Where a run's command sent its output, in words: `stdout: file "/tmp/out" (appending) ·
/// stderr: same`. Nothing where the record does not say.
pub(crate) fn stdio_words(stdio: &[v1::Stdio]) -> Option<String> {
    use v1::stdio::Kind;
    let told: Vec<String> = stdio
        .iter()
        .map(|one| {
            let name = if one.fd == 2 { "stderr" } else { "stdout" };
            let to = match one.kind() {
                _ if one.same_as_fd1 => "same".to_owned(),
                Kind::File if one.path.is_empty() => "file".to_owned(),
                // Quoted: a name is its owner's to choose, and is not to read as the rest of the line.
                Kind::File => format!("file {:?}", one.path),
                Kind::Pipe => "pipe".to_owned(),
                Kind::Socket => "socket".to_owned(),
                Kind::Char => "device".to_owned(),
                Kind::Closed => "closed".to_owned(),
                Kind::Other => "other".to_owned(),
            };
            let appending = one.append && !one.same_as_fd1 && one.kind() == Kind::File;
            format!(
                "{name}: {to}{}",
                if appending { " (appending)" } else { "" }
            )
        })
        .collect();
    (!told.is_empty()).then(|| told.join(" · "))
}

impl Session {
    pub(crate) fn new(terminal: &str) -> anyhow::Result<Session> {
        Session::keyed(terminal, terminal)
    }

    /// A session whose text is filed under `key` (the index's name for the
    /// recording) for terminal `id`.
    pub(crate) fn keyed(key: &str, id: &str) -> anyhow::Result<Session> {
        let terminal_id: Id = id
            .parse()
            .with_context(|| format!("terminal directory {id} is not an id"))?;
        let run = key.starts_with("runs/");
        Ok(Session {
            r: Ghostty::new(80, 24)?,
            chunks: Chunks::new(key),
            scanner: Scanner::default(),
            deriver: Derivation::new(terminal_id, !run),
            texts: Vec::new(),
            last: 0,
            torn: false,
            size: (80, 24),
            screen_start: None,
            last_segment: None,
            at: None,
            run,
            piped: Vec::new(),
            piped_cids: HashSet::new(),
            sizes: Sizes::default(),
            unsearchable: Unsearchable::default(),
            screens: None,
            taken: Vec::new(),
            ended_segment: None,
            observed: !key.contains('/'),
            relays_stated: false,
        })
    }

    /// Go on from the screens kept in `text` where raw has expired, and take one at the end
    /// of every segment another follows.
    pub(crate) fn with_screens(&mut self, text: &Path) {
        self.screens = Some(text.to_owned());
    }

    /// The screens taken since the last call, by the segment that ended.
    pub(crate) fn take_screens(&mut self) -> Vec<(Id, v1::Screen)> {
        std::mem::take(&mut self.taken)
    }

    /// `segment` was read to its end, and another follows it.
    fn segment_ended(&mut self, segment: Id) -> anyhow::Result<()> {
        if self.screens.is_none() || self.ended_segment == Some(segment) {
            return Ok(());
        }
        let screen = if self.unsearchable.is_open() {
            // Kept out of search, and the screen starts afresh after it: a blank one says so.
            v1::Screen {
                cols: self.size.0.into(),
                rows: self.size.1.into(),
                ..Default::default()
            }
        } else {
            let at = self.r.checkpoint(&mut self.texts)?;
            self.chunks
                .rendered(&mut self.texts, &mut self.screen_start, self.last);
            self.chunks.screen(at, self.last)
        };
        self.ended_segment = Some(segment);
        self.taken.push((segment, screen));
        Ok(())
    }

    /// Before the first frame of `segment`: when the raw just before it went unread, go on
    /// from the screen kept for its end.
    fn resume(&mut self, segment: Id, expired: &[Id]) -> anyhow::Result<()> {
        let unread = expired
            .iter()
            .filter(|&&id| id < segment && self.last_segment.is_none_or(|read| read < id))
            .max();
        let Some(screen) = self
            .screens
            .as_deref()
            .zip(unread)
            .filter(|_| !self.unsearchable.is_open())
            .and_then(|(text, &unread)| screens::load(text, unread))
        else {
            return Ok(());
        };
        let narrow = |n: u32| u16::try_from(n).unwrap_or(u16::MAX);
        let checkpoint = Checkpoint {
            cols: narrow(screen.cols),
            rows: narrow(screen.rows),
            state: screen.state,
            carry: screen.carry,
            pending: screen.pending,
            screen: screen.shown,
        };
        self.r = match Ghostty::restore(&checkpoint) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("ttx indexd: a kept screen of {}: {e}", self.chunks.terminal);
                return Ok(());
            }
        };
        self.size = (checkpoint.cols, checkpoint.rows);
        self.texts.clear();
        self.screen_start = None;
        self.last = screen.unix_ns;
        let chunks = &mut self.chunks;
        chunks.kind = Kind::Committed;
        chunks.buf = screen.lines;
        chunks.line_count = screen.line_count as usize;
        chunks.first = screen.first_unix_ns;
        chunks.last = screen.last_unix_ns;
        chunks.from = screen.from.as_ref().and_then(frame_at);
        chunks.current = screen.current.as_ref().and_then(frame_at);
        Ok(())
    }

    /// Feed every frame of `segments` (sorted) not fed before, with the
    /// process facts (in time order) up to each. The list only grows, but not at its end
    /// alone: a fact can come after the frames it precedes.
    pub(crate) fn feed(
        &mut self,
        segments: &[PathBuf],
        expired: &[Id],
        facts: &[(u64, Fact)],
    ) -> anyhow::Result<()> {
        self.feed_some(segments, expired, facts, u64::MAX)
            .map(|_| ())
    }

    /// Feed frames as `feed` does until their payloads reach `budget` bytes, and say
    /// whether it stopped there with frames perhaps still unread. The next call
    /// carries on after the last frame fed.
    pub(crate) fn feed_some(
        &mut self,
        segments: &[PathBuf],
        expired: &[Id],
        facts: &[(u64, Fact)],
        budget: u64,
    ) -> anyhow::Result<bool> {
        self.deriver.merge(facts);
        let mut fed = 0_u64;
        let (first, mut offset) = match &self.at {
            // The segment last read, or the first after it if it went.
            Some((p, off)) => match segments.iter().position(|s| s == p) {
                Some(i) => (i, *off),
                None => (segments.partition_point(|s| s < p), 0),
            },
            None => (0, 0),
        };
        if let (Some(start), Some(last)) = (&self.screen_start, self.last_segment)
            && expired
                .iter()
                .any(|id| (Id::from_bytes(start.from.0)..=last).contains(id))
        {
            // Nothing was lost to this session, which read them: the command runs on. Only
            // its screen could no longer be replayed.
            self.screen_start = None;
        }
        let mut payload = Vec::new();
        for seg in &segments[first..] {
            if fs::metadata(seg).is_ok_and(|m| m.len() == 0) {
                // A live header may be buffered. An older empty file was abandoned.
                if Some(seg) == segments.last() {
                    self.torn = true;
                    break;
                }
                self.torn = true;
                offset = 0;
                if let Some(segment) = ttx_log::segment_id(seg) {
                    self.segment_ended(segment)?;
                }
                continue;
            }
            let mut reader =
                Reader::open_at(seg, offset).with_context(|| format!("open {}", seg.display()))?;
            offset = 0;
            let segment = reader.stream();
            // A torn tail is a gap only once another segment follows it. Read
            // again where it tore, the writer may have finished the frame.
            let retried = self.at.as_ref().is_some_and(|(at, _)| at == seg);
            if (self.torn && !retried)
                || self.last_segment.is_some_and(|previous| {
                    expired.iter().any(|id| (previous..segment).contains(id))
                })
            {
                self.evidence_gap();
            }
            if self.last_segment != Some(segment) {
                self.resume(segment, expired)?;
                // Each segment speaks for itself, so that one read after others expired is
                // read as it was with them.
                if std::mem::take(&mut self.relays_stated) {
                    self.deriver.relay_commands(None);
                }
            }
            self.torn = false;
            self.last_segment = Some(segment);
            self.at = Some((seg.clone(), reader.offset()));
            loop {
                let frame_at = reader.offset();
                let Some(read) = reader.next_into(&mut payload) else {
                    break;
                };
                // A torn tail (a writer still running, or a crash) ends this
                // segment's usable frames, not the run; what follows starts
                // with no marker half-read. The next feed retries it.
                match read {
                    Ok(()) => {}
                    Err(ttx_log::ReadError::Truncated { .. }) => {
                        self.torn = true;
                        break;
                    }
                    Err(error) => {
                        return Err(error).with_context(|| format!("read {}", seg.display()));
                    }
                }
                let (_, next_offset) = self.at.as_mut().expect("the segment cursor is set");
                *next_offset = reader.offset();
                let frame = ttx_frame::decode(&payload)
                    .with_context(|| format!("decode {} at {frame_at}", seg.display()))?;
                self.frame(segment, frame_at, frame, facts)?;
                fed = fed.saturating_add(payload.len() as u64);
                if fed >= budget {
                    return Ok(true);
                }
            }
            if Some(seg) != segments.last() {
                self.segment_ended(segment)?;
            }
        }
        Ok(false)
    }

    /// The process facts given from here on were read at `unix_ns`.
    pub(crate) fn facts_read(&mut self, unix_ns: u64) {
        self.deriver.facts_read(unix_ns);
    }

    /// Whether a process fact came too late to be put in its place: a replay would derive
    /// other commands.
    pub(crate) fn missed_fact(&self) -> bool {
        self.deriver.missed()
    }

    /// The segment the last frame fed came from.
    pub(crate) fn fed_segment(&self) -> Option<[u8; 16]> {
        self.last_segment.map(Id::to_bytes)
    }

    /// What a run's commands wrote, from their destinations' files in the run's directory
    /// `dir`: a chunk each, once a file is finished. One that expired, or never came, is let go.
    pub(crate) fn piped(&mut self, dir: &Path) -> anyhow::Result<()> {
        if self.piped.is_empty() {
            return Ok(());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        self.piped_at(dir, now)
    }

    /// Before the first frame from `first` (an id of a segment of `dir`, the recording): spans
    /// the daemon's note says began before it, their markers gone with what retention took,
    /// and were still open there, hide what follows until their close.
    pub(crate) fn seed(&mut self, dir: &Path, first: Id) {
        self.unsearchable
            .seed_spans(&Unsearchable::read(dir), (first, 0));
        self.chunks.hidden = self.unsearchable.is_open();
    }

    /// What root's rules keep out of search here, so far.
    pub(crate) fn unsearchable(&self) -> &Unsearchable {
        &self.unsearchable
    }

    /// Index finished destinations and discard waits whose deadline has elapsed.
    fn piped_at(&mut self, dir: &Path, now: u64) -> anyhow::Result<()> {
        let mut unreadable = None;
        use ttx_log::piped::{self, Found};
        // The daemon's note: a command marked after its first frame was read, or one whose
        // marking frame has expired.
        self.unsearchable.merge_commands(Unsearchable::read(dir));
        let hidden = &self.unsearchable;
        // Its own kernel id, or the start of the command it is part of (an exec in place).
        let piped_cids = &mut self.piped_cids;
        self.piped.retain(|w| {
            let keep =
                !hidden.hides_command(w.cid) && !hidden.hides((Id::from_bytes(w.from.0), w.from.1));
            if !keep {
                piped_cids.remove(&w.cid);
            }
            keep
        });
        let (chunks, sizes) = (&mut self.chunks, &mut self.sizes);
        // Read once for every command waiting: most ended with nothing kept, and are there.
        let ends = piped::Ends::read(dir);
        self.piped.retain_mut(|command| {
            let still_waiting = now.saturating_sub(command.start_ns) < PIPED_WAIT_NS;
            let bytes = &mut command.bytes;
            command.slots.retain(|&slot| {
                let output = match ends.find_finished(dir, command.cid, slot) {
                    Found::Piped(output) => output,
                    // Expired, or removed on purpose: nothing of it is indexed, and how much
                    // it wrote is not told from here.
                    Found::Expired | Found::Removed => {
                        *bytes = None;
                        return false;
                    }
                    Found::None => {
                        *bytes = bytes.filter(|_| still_waiting);
                        return still_waiting;
                    }
                    // Its pack cannot be read now: it waits, however long it has, and is
                    // never given up as having written nothing.
                    Found::Unreadable => {
                        unreadable = Some((command.cid, slot));
                        return true;
                    }
                };
                let Some(end) = &output.end else {
                    *bytes = bytes.filter(|_| still_waiting);
                    return still_waiting;
                };
                // A cut destination's offset is only what arrived before following stopped.
                *bytes = bytes
                    .filter(|_| end.kind != piped::Kind::Cut)
                    .zip(output.seen())
                    .map(|(b, seen)| b + seen);
                // An empty replacement retires text previously derived from a
                // snapshot or bytes that the new decoder recognizes as binary.
                if !output.records.is_empty() {
                    let text = piped_text(&output).unwrap_or_default();
                    chunks.out.push((
                        Seen {
                            terminal: chunks.terminal.clone(),
                            kind: ttx_index::PIPED.into(),
                            first_unix_ns: command.start_ns,
                            last_unix_ns: end.ts_unix_ns,
                            from: Some(command.from),
                            // One coordinate per destination.
                            to: Some((command.from.0, command.from.1 + u64::from(slot))),
                        },
                        text,
                    ));
                }
                false
            });
            if command.slots.is_empty() {
                if let Some(bytes) = command.bytes {
                    sizes.piped.insert(command.cid, bytes);
                }
                piped_cids.remove(&command.cid);
            }
            !command.slots.is_empty()
        });
        if let Some((cid, slot)) = unreadable {
            anyhow::bail!("unreadable destination {cid}-{slot} in {}", dir.display());
        }
        Ok(())
    }

    pub(crate) fn unresolved(&self, last: Option<Id>) -> Option<[u8; 16]> {
        self.piped
            .iter()
            .map(|w| w.from.0)
            .chain(last.filter(|_| self.torn).map(Id::to_bytes))
            .min()
    }

    /// End inference at a gap in the retained evidence.
    fn evidence_gap(&mut self) {
        self.scanner.reset();
        self.deriver.gap(self.last);
        self.screen_start = None;
    }

    fn frame(
        &mut self,
        segment: Id,
        offset: u64,
        frame: v1::Frame,
        facts: &[(u64, Fact)],
    ) -> anyhow::Result<()> {
        let (r, chunks, scanner, deriver, texts, screen_start) = (
            &mut self.r,
            &mut self.chunks,
            &mut self.scanner,
            &mut self.deriver,
            &mut self.texts,
            &mut self.screen_start,
        );
        let at = frame.time.map_or(self.last, |t| t.unix_ns);
        // Process facts up to this frame's time come first.
        if deriver.frame(at, facts) {
            *screen_start = None;
            scanner.reset();
        }
        let coord = |byte: usize| Coord {
            segment,
            offset,
            byte: u32::try_from(byte).unwrap_or(u32::MAX),
        };
        match frame.body {
            Some(Body::State(s)) if s.cols > 0 && s.rows > 0 => {
                let size = (
                    u16::try_from(s.cols).unwrap_or(u16::MAX),
                    u16::try_from(s.rows).unwrap_or(u16::MAX),
                );
                match r.resize(size.0, size.1) {
                    Ok(()) => {}
                    Err(ttx_render::Error::GridLimit { .. }) => {
                        // The raw state is still available for replay. Keep the last workable
                        // grid for search and drop any command boundary crossing this resize.
                        *screen_start = None;
                        scanner.reset();
                        deriver.gap(at);
                        return Ok(());
                    }
                    Err(error) => return Err(error.into()),
                }
                if size != self.size {
                    *screen_start = None;
                    self.size = size;
                }
            }
            Some(Body::Output(o)) => {
                self.last = at;
                chunks.frame(segment, offset);
                let sizes = &mut self.sizes;
                if sizes.recent.len() == Sizes::RECENT {
                    sizes.recent.pop_front();
                }
                sizes.recent.push_back(((segment, offset), sizes.seen));
                // Keys and their return often arrive in one read, before
                // the echo: the submitted line is read just before the
                // first line feed that leaves it.
                let mut from = 0;
                while from < o.data.len() {
                    let end = if deriver.awaiting_line() {
                        o.data[from..]
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|i| from + i)
                    } else {
                        None
                    };
                    let part = &o.data[from..end.unwrap_or(o.data.len())];
                    let mut marks = Vec::new();
                    scanner.feed_at(part, coord(from), |byte, opening, mark| {
                        marks.push((byte, opening, mark));
                    });
                    let mut fed = 0;
                    for (byte, opening, mark) in marks {
                        r.feed(&part[fed..=byte], texts)?;
                        fed = byte + 1;
                        match &mark {
                            Mark::Executed { cmdline: Some(_) } => {
                                let nested = screen_start.take().is_some();
                                if !nested && !r.on_alternate()? {
                                    let before = r.peek(texts)?;
                                    chunks.rendered(texts, screen_start, at);
                                    *screen_start = Some(ScreenStart {
                                        front: deriver.front(),
                                        lines: screen_lines(&before).map(str::to_owned).collect(),
                                        at,
                                        from: (segment.to_bytes(), offset),
                                    });
                                }
                            }
                            Mark::Finished { .. } if screen_start.is_some() => {
                                if !r.on_alternate()? {
                                    let after = r.peek(texts)?;
                                    chunks.rendered(texts, screen_start, at);
                                    // The far side's last command never said it ended: this
                                    // is the end of the `ssh` it ran in.
                                    let front = deriver.front();
                                    if let Some(start) =
                                        screen_start.take().filter(|start| start.front == front)
                                    {
                                        chunks.command_screen(start, &after, at);
                                    }
                                }
                                *screen_start = None;
                            }
                            Mark::Executed { .. } | Mark::PromptStart => *screen_start = None,
                            _ => {}
                        }
                        let input_start = mark == Mark::InputStart;
                        sizes.mark(coord(from + byte));
                        if let Some(opening) = opening {
                            sizes.mark(opening);
                        }
                        deriver.mark_at(coord(from + byte), opening, at, mark);
                        if input_start && let Some(prompt) = r.line_before_cursor()? {
                            deriver.prompt(prompt);
                        }
                    }
                    r.feed(&part[fed..], texts)?;
                    match end {
                        Some(lf) => {
                            // The alternate screen has no command line to attribute.
                            let line = r.cursor_line()?;
                            deriver.submitted_line(line.unwrap_or_default());
                            from = lf;
                        }
                        None => break,
                    }
                }
                chunks.rendered(texts, screen_start, at);
                sizes.seen += o.data.len() as u64;
            }
            // An agent-owned terminal's spool: the recorder started a
            // submitted argv, and it ended.
            Some(Body::Exec(e)) if !e.argv.is_empty() => {
                self.sizes.before.insert((segment, offset), self.sizes.seen);
                deriver.executed(coord(0), at, e.argv, e.cwd);
            }
            Some(Body::Exit(e)) => {
                self.sizes.before.insert((segment, offset), self.sizes.seen);
                deriver.exited_at(coord(0), at, e.exit_code);
                // In a run, the exit of the command that process was.
                if let Some(process) = e.process.as_ref().filter(|_| self.run) {
                    deriver.run().launch_exited(process.tgid, at, e.exit_code);
                }
            }
            // A `ttx shell` saying what holds its terminal. The daemon's facts of the terminals
            // it observes are in the host's log, never here.
            Some(Body::Ctty(v1::Ctty {
                process: Some(p), ..
            })) if !self.run => {
                let fact = Fact::Exec {
                    pid: p.tgid,
                    ppid: p.ppid,
                    pgid: p.pgid,
                    sid: p.sid,
                    comm: p.comm,
                    reads_terminal: false,
                };
                deriver.stated(at, fact);
            }
            Some(Body::Relays(stated)) if self.observed => {
                self.relays_stated = true;
                let names = stated.commands.into_iter();
                let names = names.filter(|name| name.len() <= COMM_BYTES);
                deriver.relay_commands(Some(names.take(RELAYS_MAX).collect()));
            }
            Some(Body::Handoff(h)) if !self.run && h.ret == 0 && h.target_pgrp > 0 => {
                let pgrp = h.target_pgrp.unsigned_abs();
                deriver.stated(at, Fact::Handoff { pgrp });
            }
            // A run: a command started without a terminal, as the kernel saw it started.
            Some(Body::Args(a)) if self.run => {
                // Its destinations the daemon follows: a file, a pipe or a socket, and its
                // standard error only where that is another.
                use v1::stdio::Kind as K;
                let slots: Vec<u8> = a
                    .stdio
                    .iter()
                    .filter(|one| matches!(one.kind(), K::File | K::Pipe | K::Socket))
                    .filter_map(|one| match one.fd {
                        1 => Some(0),
                        2 if !one.same_as_fd1 => Some(1),
                        _ => None,
                    })
                    .collect();
                // Its byte count covers all it wrote only when its output and its error each
                // go to a followed destination or nowhere: a device or an unknown one is not
                // counted, and would make "wrote nothing" a lie.
                let counted = [1, 2].iter().all(|&fd| {
                    a.stdio.iter().any(|one| {
                        one.fd == fd
                            && matches!(one.kind(), K::File | K::Pipe | K::Socket | K::Closed)
                    })
                });
                // Kept out of search by root's rules: the command from its first frame (an exec
                // in place is the command it was), and its output.
                if a.not_searchable {
                    let start = deriver.run().launch_start(a.tgid).unwrap_or(coord(0));
                    self.unsearchable
                        .commands
                        .push((a.cid, (start.segment, start.offset)));
                    if self.piped_cids.remove(&a.cid) {
                        self.piped.retain(|w| w.cid != a.cid);
                    }
                } else if a.cid != 0 && slots.is_empty() && counted {
                    // Both destinations closed: it wrote nothing, and nothing is left to wait on.
                    self.sizes.piped.insert(a.cid, 0);
                } else if a.cid != 0 && !slots.is_empty() && self.piped_cids.insert(a.cid) {
                    self.piped.push(Waiting {
                        cid: a.cid,
                        from: (segment.to_bytes(), offset),
                        start_ns: at,
                        slots,
                        bytes: counted.then_some(0),
                    });
                }
                deriver.run().launched(
                    coord(0),
                    at,
                    (a.tgid, a.ppid),
                    &a.argv,
                    &a.cwd,
                    (
                        stdio_words(&a.stdio),
                        a.cid,
                        a.container.filter(|id| ttx_frame::valid_container(id)),
                    ),
                );
            }
            Some(Body::Input(i)) => {
                // Typed for someone by a proxy's queue or by the daemon: theirs, not the keyboard's.
                let queued = i.source == i32::from(v1::Source::Queue)
                    || i.source == i32::from(v1::Source::Api);
                if i.enters > 0 {
                    // Inside a full-screen program a return is not a
                    // submission to the shell. A line names who gave it on
                    // its own submission and nowhere else.
                    if !i.withheld && !r.on_alternate()? {
                        deriver.enter(coord(0), at, sent_by(&i));
                    }
                } else if queued && !i.raw {
                    // An agent's argv: the exec frame comes next.
                    deriver.queued(i.principal);
                }
            }
            // Nothing captured in between: a gap to the marks and the
            // commands as much as lost evidence is.
            Some(Body::Gap(_)) => {
                *screen_start = None;
                scanner.reset();
                deriver.gap(at);
            }
            // Root's rules: what the terminal shows while a held program runs is kept out of
            // search. Rendering goes on; the text is not cut into chunks, and where the last
            // span closes the screen starts afresh, so none of it is cut later either.
            Some(Body::Marker(m))
                if m.kind == unsearchable::MARK_OPEN || m.kind == unsearchable::MARK_CLOSE =>
            {
                let tgid = m
                    .reason
                    .split(' ')
                    .next()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0);
                if m.kind == unsearchable::MARK_OPEN {
                    if !self.unsearchable.is_open() {
                        // A short session may still be entirely on the primary screen.
                        let before = chunks.out.len();
                        r.finish(texts)?;
                        chunks.rendered(texts, screen_start, at);
                        chunks.flush();
                        for (seen, _) in &mut chunks.out[before..] {
                            if seen.kind == "screen" {
                                seen.kind = crate::textlog::PRE_HOLD.into();
                            }
                        }
                    }
                    self.unsearchable.open(tgid, (segment, offset), at);
                } else if self.unsearchable.is_open() {
                    self.unsearchable.close(tgid, (segment, offset), at);
                    if !self.unsearchable.is_open() {
                        chunks.hidden = true;
                        chunks.flush();
                        texts.clear();
                        chunks.current = None;
                        chunks.from = None;
                        *r = Ghostty::new(self.size.0, self.size.1)?;
                        scanner.reset();
                    }
                }
                *screen_start = None;
                chunks.hidden = self.unsearchable.is_open();
            }
            Some(Body::Marker(m)) if stops_capture(&m) => {
                *screen_start = None;
                scanner.reset();
                deriver.gap(at);
            }
            _ => {}
        }
        Ok(())
    }

    /// What it amounts to so far, as if it ended now, before assertions:
    /// the screen showing is provisional, and the session goes on.
    pub(crate) fn snapshot(
        &mut self,
        facts: &[(u64, Fact)],
        first_chunk: usize,
    ) -> anyhow::Result<Derived> {
        anyhow::ensure!(
            first_chunk >= self.chunks.released,
            "final chunks from {first_chunk} were let go of, up to {}",
            self.chunks.released
        );
        let now = self.r.peek(&mut self.texts)?;
        self.chunks
            .rendered(&mut self.texts, &mut self.screen_start, self.last);
        let mut chunks = self.chunks.tail(first_chunk);
        for t in &now {
            chunks.add(t, self.last);
        }
        Ok(derive(
            self.deriver.so_far(facts),
            chunks,
            &self.sizes,
            None,
        ))
    }

    /// The segment where text not yet in a final chunk began: nothing from
    /// it on is fully logged.
    pub(crate) fn pending_segment(&self) -> Option<[u8; 16]> {
        self.chunks
            .from
            .map(|(s, _)| s)
            .into_iter()
            .chain(self.screen_start.as_ref().map(|start| start.from.0))
            .min()
    }

    /// The chunks final so far and not let go of, from final chunk number `released`: they
    /// will not change.
    pub(crate) fn final_chunks(&self) -> &[(Seen, String)] {
        &self.chunks.out
    }

    /// How many final chunks were let go of: the first of `final_chunks` is this number.
    pub(crate) fn released(&self) -> usize {
        self.chunks.released
    }

    /// How many chunks are final so far, counting those let go of.
    pub(crate) fn finals(&self) -> usize {
        self.chunks.released + self.chunks.out.len()
    }

    /// Let go of the final chunks before number `upto`: the index and the text log hold
    /// them, and a terminal that writes for days need not keep them all.
    pub(crate) fn release(&mut self, upto: usize) {
        let held = upto
            .saturating_sub(self.chunks.released)
            .min(self.chunks.out.len());
        self.chunks.out.drain(..held);
        self.chunks.released += held;
    }

    /// The stream has ended; before assertions. Its chunks start at final chunk number
    /// `released`.
    pub(crate) fn finish(self, facts: &[(u64, Fact)]) -> anyhow::Result<Derived> {
        self.finished(facts, None)
    }

    /// The stream has ended and its recording is closed, at `closed_ns` where the store
    /// says when: no command in it is left open. Its chunks start at final chunk number
    /// `released`.
    pub(crate) fn finish_closed(
        self,
        facts: &[(u64, Fact)],
        closed_ns: Option<u64>,
    ) -> anyhow::Result<Derived> {
        let last = self.last;
        self.finished(facts, Some(closed_ns.map_or(last, |at| at.max(last))))
    }

    fn finished(mut self, facts: &[(u64, Fact)], ended_ns: Option<u64>) -> anyhow::Result<Derived> {
        self.r.finish(&mut self.texts)?;
        for t in self.texts.drain(..) {
            self.chunks.add(&t, self.last);
        }
        Ok(derive(
            self.deriver.end(facts),
            self.chunks,
            &self.sizes,
            ended_ns,
        ))
    }
}

/// The records.
fn derive(mut deriver: Deriver, chunks: Chunks, sizes: &Sizes, ended_ns: Option<u64>) -> Derived {
    if let Some(at) = ended_ns {
        deriver.ended(at);
    }
    let (submissions, mut commands) = deriver.finish();
    for c in &mut commands {
        c.output_bytes = sizes.of(c);
    }
    Derived {
        chunks: chunks.finish(),
        submissions,
        commands,
    }
}

/// Primary-screen lines present when an explicit shell command began.
struct ScreenStart {
    /// The process group it was given to, where that was not the terminal's shell.
    front: Option<u32>,
    lines: VecDeque<String>,
    at: u64,
    from: ([u8; 16], u64),
}

impl ScreenStart {
    /// Account for old lines that the renderer actually saw scroll away.
    fn scrolled(&mut self, text: &Text) -> bool {
        text.kind == Kind::Committed
            && text
                .text
                .lines()
                .filter(|line| !line.is_empty())
                .all(|line| self.lines.pop_front().is_none_or(|old| old == line))
    }
}

/// Nonblank logical lines for comparing primary screens across a command.
fn screen_lines(texts: &[Text]) -> impl Iterator<Item = &str> {
    texts
        .iter()
        .filter(|text| text.kind == Kind::Screen)
        .flat_map(|text| text.text.lines())
        .filter(|line| !line.is_empty())
}

/// The output frame a kept screen names.
fn frame_at(at: &v1::Coord) -> Option<([u8; 16], u64)> {
    Some((at.segment.as_slice().try_into().ok()?, at.offset))
}

/// Lines gathered into chunks of [`CHUNK_LINES`], one kind per chunk.
struct Chunks {
    terminal: String,
    kind: Kind,
    buf: String,
    line_count: usize,
    first: u64,
    last: u64,
    /// Where the next chunk's lines began: the first output frame after the
    /// last chunk was cut, and the frame being read now.
    from: Option<([u8; 16], u64)>,
    current: Option<([u8; 16], u64)>,
    /// The final chunks not let go of: `out[0]` is final chunk number `released`.
    out: Vec<(Seen, String)>,
    /// How many final chunks were let go of, once both the index and the text log held them.
    released: usize,
    /// Inside a span root's rules keep out of search: lines cut are dropped.
    hidden: bool,
}

impl Chunks {
    fn new(terminal: &str) -> Chunks {
        Chunks {
            terminal: terminal.to_owned(),
            kind: Kind::Committed,
            buf: String::new(),
            line_count: 0,
            first: 0,
            last: 0,
            from: None,
            current: None,
            out: Vec::new(),
            released: 0,
            hidden: false,
        }
    }

    /// Snapshot the pending state and the final text from final chunk number `first`, which
    /// must not have been let go of.
    fn tail(&self, first: usize) -> Chunks {
        Chunks {
            terminal: self.terminal.clone(),
            kind: self.kind,
            buf: self.buf.clone(),
            line_count: self.line_count,
            first: self.first,
            last: self.last,
            from: self.from,
            current: self.current,
            out: self.out[first - self.released..].to_vec(),
            released: first,
            hidden: self.hidden,
        }
    }

    /// The renderer's state `at` the end of a segment, with the lines not yet in a chunk.
    /// Only lines that scrolled off wait for one.
    fn screen(&self, at: Checkpoint, unix_ns: u64) -> v1::Screen {
        let coord = |(segment, offset): ([u8; 16], u64)| v1::Coord {
            segment: segment.to_vec(),
            offset,
            byte: 0,
        };
        v1::Screen {
            cols: at.cols.into(),
            rows: at.rows.into(),
            state: at.state,
            carry: at.carry,
            pending: at.pending,
            shown: at.screen,
            lines: self.buf.clone(),
            line_count: u32::try_from(self.line_count).unwrap_or(u32::MAX),
            first_unix_ns: self.first,
            last_unix_ns: self.last,
            from: self.from.map(coord),
            current: self.current.map(coord),
            unix_ns,
        }
    }

    /// An output frame at (segment, offset) is about to be rendered.
    fn frame(&mut self, segment: Id, offset: u64) {
        let at = (segment.to_bytes(), offset);
        self.current = Some(at);
        if self.from.is_none() {
            self.from = Some(at);
        }
    }

    /// Preserve ordinary rendered text and verify any older rows scrolled off.
    fn rendered(&mut self, texts: &mut Vec<Text>, start: &mut Option<ScreenStart>, at: u64) {
        for text in texts.drain(..) {
            if start.as_mut().is_some_and(|start| !start.scrolled(&text)) {
                *start = None;
            }
            self.add(&text, at);
        }
    }

    /// Add new rows only when all the earlier ones are accounted for.
    fn command_screen(&mut self, start: ScreenStart, after: &[Text], at: u64) {
        let mut lines = screen_lines(after);
        if start.at >= at
            || !start
                .lines
                .iter()
                .all(|old| lines.next() == Some(old.as_str()))
        {
            return;
        }
        let text = lines.collect::<Vec<_>>().join("\n");
        if !text.is_empty() && !self.hidden {
            self.out.push((
                Seen {
                    terminal: self.terminal.clone(),
                    kind: COMMAND_SCREEN.into(),
                    first_unix_ns: start.at,
                    last_unix_ns: at,
                    from: Some(start.from),
                    to: self.current,
                },
                text,
            ));
        }
    }

    fn add(&mut self, t: &Text, at: u64) {
        if t.kind != self.kind {
            self.flush();
            self.kind = t.kind;
        }
        for line in t.text.lines() {
            if self.line_count == 0 {
                self.first = at;
            } else {
                self.buf.push('\n');
            }
            self.buf.push_str(line);
            self.line_count += 1;
            self.last = at;
            if self.line_count >= CHUNK_LINES {
                self.flush();
            }
        }
        // A snapshot is a whole screen: it never shares a chunk.
        if t.kind != Kind::Committed {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if self.line_count == 0 {
            return;
        }
        self.line_count = 0;
        if self.hidden {
            self.buf.clear();
            self.from = self.current;
            return;
        }
        if self.buf.trim().is_empty() {
            self.buf.clear();
            return;
        }

        // A copy holds the text exactly. The buffer doubled as it grew, and held whole it
        // nearly doubled what a terminal's final chunks take: 153 MiB for 78 MiB of text.
        let text = self.buf.clone();
        self.buf.clear();
        let kind = match self.kind {
            Kind::Committed => "committed",
            Kind::AlternateScreen => crate::textlog::ALTERNATE_SCREEN,
            Kind::Screen => "screen",
        };
        self.out.push((
            Seen {
                terminal: self.terminal.clone(),
                kind: kind.to_owned(),
                first_unix_ns: self.first,
                last_unix_ns: self.last,
                from: self.from,
                to: self.current,
            },
            text,
        ));
        // Lines still to come may have been printed by the current frame.
        self.from = self.current;
    }

    fn finish(mut self) -> Vec<(Seen, String)> {
        self.flush();
        self.out
    }
}
#[cfg(test)]
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    plain_into(text, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recordings_storage_key_is_separate_from_its_terminal_id() {
        let id = Id::from_u128(1).to_string();
        let key = format!("owned/1000/{id}");
        let local = Session::new(&id).expect("local recording");
        let managed = Session::keyed(&key, &id).expect("managed recording");
        assert_eq!(local.chunks.terminal, id);
        assert_eq!(managed.chunks.terminal, key);
        assert!(Session::keyed(&key, "invalid").is_err());
    }

    #[test]
    fn piped_text_reports_each_missing_range_and_keeps_the_surrounding_text() {
        use ttx_log::piped::{Kind, Piped, Record};

        let piped = Piped {
            records: vec![
                Record {
                    ts_unix_ns: 0,
                    kind: Kind::Data,
                    offset: 0,
                    data: b"x".to_vec(),
                },
                Record {
                    ts_unix_ns: 1,
                    kind: Kind::Data,
                    offset: 3,
                    data: b"line\r\n".to_vec(),
                },
            ],
            end: Some(Record {
                ts_unix_ns: 2,
                kind: Kind::End,
                offset: 12,
                data: Vec::new(),
            }),
        };
        assert_eq!(
            piped_text(&piped).as_deref(),
            Some("x\n[… 2 bytes not kept …]\nline\n\n[… 3 bytes not kept …]")
        );
    }

    #[test]
    fn piped_text_survives_every_contiguous_record_split() {
        use ttx_log::piped::{Kind, Piped, Record};
        let line = "needlex 東京\x1b[32m green\x1b[0m\r\nnext".as_bytes();
        let record = |offset, bytes: &[u8]| Record {
            ts_unix_ns: 0,
            kind: Kind::Data,
            offset,
            data: bytes.to_vec(),
        };
        for at in 0..=line.len() {
            let p = Piped {
                records: vec![record(0, &line[..at]), record(at as u64, &line[at..])],
                end: None,
            };
            assert_eq!(
                piped_text(&p).as_deref(),
                Some("needlex 東京 green\nnext"),
                "split {at}"
            );
        }
    }

    #[test]
    fn piped_text_rejects_nuls_and_more_than_five_percent_invalid_characters() {
        use ttx_log::piped::{Kind, Piped, Record};

        let data = |offset, bytes: &[u8]| Record {
            ts_unix_ns: 0,
            kind: Kind::Data,
            offset,
            data: bytes.to_vec(),
        };
        let mut piped = Piped {
            records: vec![data(0, b"\xff"), data(1, &[b'a'; 19])],
            end: None,
        };
        assert_eq!(piped_text(&piped), Some(format!("�{}", "a".repeat(19))));
        piped.records[1].data.pop();
        assert_eq!(piped_text(&piped), None);
        piped.records[0].data[0] = b'\0';
        assert_eq!(piped_text(&piped), None);
    }

    #[test]
    fn stdio_words_describes_an_unnamed_file_and_a_shared_destination() {
        let output = v1::Stdio {
            fd: 1,
            kind: v1::stdio::Kind::File.into(),
            append: true,
            ..v1::Stdio::default()
        };
        let error = v1::Stdio {
            fd: 2,
            same_as_fd1: true,
            ..output.clone()
        };
        assert_eq!(
            stdio_words(&[output, error]).as_deref(),
            Some("stdout: file (appending) · stderr: same")
        );
    }

    #[test]
    fn each_segment_is_read_by_the_relay_commands_it_states() {
        let root = tempfile::tempdir().expect("recording directory");
        // Two returns typed to `autossh` in each.
        let segment = |id: u64, stated: Option<&[&str]>| {
            let path = root.path().join(format!("{id}.seg"));
            let mut writer =
                ttx_log::Writer::create(&path, Id::from_u128(id.into())).expect("segment");
            let enter = |line: u8| {
                [
                    Body::Input(v1::Input {
                        enters: 1,
                        ..v1::Input::default()
                    }),
                    Body::Output(v1::Output {
                        data: vec![b'0' + line, b'\r', b'\n'],
                        ..v1::Output::default()
                    }),
                ]
            };
            let relays = stated.map(|commands| {
                Body::Relays(v1::Relays {
                    commands: commands.iter().map(|&c| c.to_owned()).collect(),
                })
            });
            let bodies = relays.into_iter().chain(enter(1)).chain(enter(2));
            for (n, body) in (10 * id..).zip(bodies) {
                let frame = v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: n,
                        unix_ns: n,
                    }),
                    body: Some(body),
                };
                writer.append(&ttx_frame::encode(&frame)).expect("frame");
            }
            writer.sync().expect("sync");
            path
        };
        let exec = |pid, comm: &str| Fact::Exec {
            pid,
            ppid: 1,
            pgid: pid,
            sid: 100,
            comm: comm.into(),
            reads_terminal: false,
        };
        let facts = [
            (1, exec(100, "bash")),
            (2, exec(200, "autossh")),
            (3, Fact::Handoff { pgrp: 200 }),
        ];
        let all = [
            segment(1, Some(&["autossh"])),
            segment(2, None),
            segment(3, Some(&["ssh", "autossh"])),
            segment(4, Some(&[])),
        ];
        let segments_of = |derived: Derived| -> Vec<u128> {
            let starts = derived.commands.iter().map(|c| c.start.segment.as_u128());
            starts.collect()
        };
        let read = |from: usize| {
            let mut session = Session::new(&Id::from_u128(1).to_string()).expect("session");
            session.feed(&all[from..], &[], &facts).expect("feed");
            segments_of(session.finish(&facts).expect("derive"))
        };
        assert_eq!(read(0), [1, 1, 3, 3]);
        // A rebuild after the first ones expired reads the rest alike.
        assert_eq!(read(1), [3, 3]);
        assert_eq!(read(2), [3, 3]);

        // A session's own recording is its user's to shape, and is not asked.
        let id = Id::from_u128(1).to_string();
        let mut owned = Session::keyed(&format!("owned/1000/{id}"), &id).expect("session");
        owned.feed(&all, &[], &facts).expect("feed");
        assert!(segments_of(owned.finish(&facts).expect("derive")).is_empty());

        // So does a session that follows the recording, whose facts come after the frames.
        let mut live = Session::new(&Id::from_u128(1).to_string()).expect("session");
        live.feed(&all[..1], &[], &[]).expect("feed");
        live.feed(&all[..2], &[], &facts[..2]).expect("feed");
        live.feed(&all, &[], &facts).expect("feed");
        live.feed(&all, &[], &facts).expect("feed");
        assert!(!live.missed_fact());
        assert_eq!(
            segments_of(live.finish(&facts).expect("derive")),
            [1, 1, 3, 3]
        );
    }

    #[test]
    fn a_missing_resume_segment_does_not_replay_retained_older_bytes() {
        let root = tempfile::tempdir().expect("recording directory");
        let segment = |id, bytes: &[u8]| {
            let path = root.path().join(format!("{id}.seg"));
            let mut writer = ttx_log::Writer::create(&path, Id::from_u128(id)).expect("segment");
            let output = v1::Frame {
                body: Some(Body::Output(v1::Output {
                    data: bytes.to_vec(),
                    ..v1::Output::default()
                })),
                ..v1::Frame::default()
            };
            writer.append(&ttx_frame::encode(&output)).expect("output");
            writer.sync().expect("sync");
            path
        };
        let first = segment(1, b"earlier\r\n");
        let expired = segment(2, b"expiring\r\n");
        let next = segment(3, b"newer\r\n");
        let mut session = Session::new(&Id::from_u128(1).to_string()).expect("session");
        session
            .feed(&[first.clone(), expired.clone()], &[], &[])
            .expect("first pass");
        fs::remove_file(expired).expect("expire the last read segment");
        session
            .feed(&[first, next], &[Id::from_u128(2)], &[])
            .expect("expired resume point");

        let text = session.finish(&[]).expect("finish").chunks;
        for word in ["earlier", "newer"] {
            let count: usize = text
                .iter()
                .map(|(_, text)| text.matches(word).count())
                .sum();
            assert_eq!(count, 1, "{word}");
        }
    }

    #[test]
    fn only_verified_run_launches_supply_container_evidence() {
        let id = Id::from_u128(1).to_string();
        let label = format!("docker:{}", "b".repeat(64));
        for (key, value, expected) in [
            (
                format!("runs/1000/{id}"),
                label.as_str(),
                Some(label.as_str()),
            ),
            (format!("runs/1000/{id}"), "docker:short", None),
            (format!("owned/1000/{id}"), label.as_str(), None),
        ] {
            let mut session = Session::keyed(&key, &id).unwrap();
            let args = v1::Frame {
                time: None,
                body: Some(Body::Args(v1::Args {
                    argv: vec!["ls".into()],
                    container: Some(value.to_owned()),
                    ..v1::Args::default()
                })),
            };
            session.frame(Id::from_u128(2), 48, args, &[]).unwrap();
            let commands = session.finish(&[]).unwrap().commands;
            assert_eq!(commands.len(), usize::from(key.starts_with("runs/")));
            assert_eq!(
                commands.first().and_then(|c| c.container.as_deref()),
                expected,
                "{key} {value}"
            );
        }
    }

    #[test]
    fn a_run_indexes_each_destination_once_it_has_ended() {
        use std::io::Write;
        use ttx_log::piped::{self, Kind, Record};

        let run = tempfile::tempdir().expect("run directory");
        let id = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let mut session = Session::keyed(&format!("runs/{id}"), &id).expect("run session");
        let at = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .expect("time")
            .as_nanos() as u64;
        let stdio = [1, 2]
            .into_iter()
            .map(|fd| v1::Stdio {
                fd,
                kind: v1::stdio::Kind::Pipe.into(),
                ..v1::Stdio::default()
            })
            .collect();
        let args = v1::Frame {
            time: Some(v1::Time {
                mono_ns: 0,
                unix_ns: at,
            }),
            body: Some(Body::Args(v1::Args {
                cid: 3,
                argv: vec!["example".into()],
                stdio,
                ..v1::Args::default()
            })),
        };
        session
            .frame(segment, 48, args.clone(), &[])
            .expect("arguments");
        session
            .frame(segment, 48, args.clone(), &[])
            .expect("repeated arguments");
        assert_eq!(session.piped.len(), 1);

        let mut shared = args.clone();
        let Some(Body::Args(shared_args)) = shared.body.as_mut() else {
            panic!("arguments frame");
        };
        shared_args.stdio[1].same_as_fd1 = true;
        let mut shared_session = Session::keyed(&format!("runs/{id}"), &id).expect("shared run");
        shared_session
            .frame(segment, 48, shared, &[])
            .expect("shared destination");
        assert_eq!(shared_session.piped[0].slots, [0]);

        let streams = [(0, b"stdout"), (1, b"stderr")];
        for (slot, bytes) in streams {
            let data = Record {
                ts_unix_ns: at + 1,
                offset: 0,
                kind: Kind::Data,
                data: bytes.to_vec(),
            };
            fs::write(piped::path(run.path(), 3, slot), data.encode()).expect("output");
        }
        session.piped(run.path()).unwrap();
        assert!(session.final_chunks().is_empty());

        for (slot, bytes) in streams {
            let end = Record {
                ts_unix_ns: at + 2,
                offset: bytes.len() as u64,
                kind: Kind::End,
                data: Vec::new(),
            };
            fs::OpenOptions::new()
                .append(true)
                .open(piped::path(run.path(), 3, slot))
                .expect("destination")
                .write_all(&end.encode())
                .expect("end");
        }
        session.piped(run.path()).unwrap();
        session.piped(run.path()).unwrap();
        let [(out, stdout), (err, stderr)] = session.final_chunks() else {
            panic!("exactly two indexed destinations");
        };
        assert_eq!((stdout.as_str(), stderr.as_str()), ("stdout", "stderr"));
        assert_eq!(out.to, Some((segment.to_bytes(), 48)));
        assert_eq!(err.to, Some((segment.to_bytes(), 49)));
        assert_eq!(
            session.sizes.piped.get(&3),
            Some(&12),
            "both destinations' bytes"
        );

        let stdout_path = piped::path(run.path(), 3, 0);
        fs::write(ttx_log::tombstone::expired_marker(&stdout_path), b"").expect("expiry marker");
        fs::remove_file(stdout_path).expect("expire stdout");
        let mut rebuilt = Session::keyed(&format!("runs/{id}"), &id).expect("rebuild the run");
        rebuilt.frame(segment, 48, args, &[]).expect("arguments");
        rebuilt.piped(run.path()).unwrap();
        let [(_, text)] = rebuilt.final_chunks() else {
            panic!("one destination remains after expiry");
        };
        assert_eq!(text, "stderr");
        assert!(rebuilt.piped.is_empty());
    }

    #[test]
    fn missing_and_unfinished_destinations_stop_waiting_at_the_deadline() {
        use ttx_log::piped::{self, Kind, Record};

        let run = tempfile::tempdir().expect("run directory");
        let id = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2).to_bytes();
        let mut session = Session::keyed(&format!("runs/{id}"), &id).expect("run session");
        let start_ns = 100;
        session.piped = vec![
            Waiting {
                cid: 3,
                from: (segment, 48),
                start_ns,
                slots: vec![0, 1],
                bytes: Some(0),
            },
            Waiting {
                cid: 4,
                from: (segment, 96),
                start_ns,
                slots: vec![0],
                bytes: Some(0),
            },
        ];
        let data = Record {
            ts_unix_ns: start_ns + 1,
            offset: 0,
            kind: Kind::Data,
            data: b"kept output".to_vec(),
        };
        let end = Record {
            ts_unix_ns: start_ns + 2,
            offset: data.data.len() as u64,
            kind: Kind::End,
            data: Vec::new(),
        };
        fs::write(piped::path(run.path(), 3, 0), data.encode()).expect("unfinished destination");
        // Slot 1 has no file. The second command finishes after the first pass.
        let deadline = start_ns + PIPED_WAIT_NS;
        session.piped_at(run.path(), deadline - 1).unwrap();
        assert_eq!(session.piped[0].slots, [0, 1]);
        assert_eq!(session.piped[1].slots, [0]);
        assert!(session.final_chunks().is_empty());

        // A premature end followed by data does not finish the first destination.
        let malformed: Vec<u8> = [&data, &end, &data]
            .into_iter()
            .flat_map(Record::encode)
            .collect();
        fs::write(piped::path(run.path(), 3, 0), malformed).expect("unfinished destination");
        let complete: Vec<u8> = [data, end].iter().flat_map(Record::encode).collect();
        fs::write(piped::path(run.path(), 4, 0), complete).expect("finished destination");
        session.piped_at(run.path(), deadline).unwrap();
        assert!(session.piped.is_empty());
        let [(seen, output)] = session.final_chunks() else {
            panic!("only the finished destination is indexed");
        };
        assert_eq!(output, "kept output");
        assert_eq!(seen.from, Some((segment, 96)));
        assert_eq!(session.sizes.piped.get(&4), Some(&11));
        assert_eq!(
            session.sizes.piped.get(&3),
            None,
            "one that never finished is not known"
        );
        assert_eq!(seen.last_unix_ns, start_ns + 2);
    }

    #[test]
    fn a_command_whose_ends_alone_are_kept_is_known_to_have_written_nothing() {
        use ttx_log::piped::{Ends, Kind, Record};

        let run = tempfile::tempdir().expect("run directory");
        let id = Id::from_u128(1).to_string();
        let mut session = Session::keyed(&format!("runs/{id}"), &id).expect("run session");
        session.piped = vec![Waiting {
            cid: 5,
            from: (Id::from_u128(2).to_bytes(), 48),
            start_ns: 100,
            slots: vec![0, 1],
            bytes: Some(0),
        }];
        let end = Record {
            ts_unix_ns: 101,
            offset: 0,
            kind: Kind::End,
            data: Vec::new(),
        };
        Ends::append(run.path(), 5, 0, &end).expect("end");
        session.piped_at(run.path(), 102).unwrap();
        assert_eq!(session.piped[0].slots, [1], "its error has not ended");
        Ends::append(run.path(), 5, 1, &end).expect("end");
        session.piped_at(run.path(), 103).unwrap();
        assert!(session.piped.is_empty());
        assert_eq!(session.sizes.piped.get(&5), Some(&0), "wrote nothing");
        assert!(session.final_chunks().is_empty(), "and nothing to search");
    }

    #[test]
    fn a_cut_destination_or_an_uncounted_one_leaves_the_bytes_unknown() {
        use ttx_log::piped::{self, Kind, Record};

        let run = tempfile::tempdir().expect("run directory");
        let id = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let mut session = Session::keyed(&format!("runs/{id}"), &id).expect("run session");
        session.piped = vec![Waiting {
            cid: 5,
            from: (segment.to_bytes(), 48),
            start_ns: 100,
            slots: vec![0],
            bytes: Some(0),
        }];
        let records = [
            Record {
                ts_unix_ns: 101,
                offset: 0,
                kind: Kind::Data,
                data: b"partial".to_vec(),
            },
            Record {
                ts_unix_ns: 102,
                offset: 7,
                kind: Kind::Cut,
                data: Vec::new(),
            },
        ];
        let cut: Vec<u8> = records.iter().flat_map(Record::encode).collect();
        fs::write(piped::path(run.path(), 5, 0), cut).expect("cut destination");
        session.piped_at(run.path(), 103).unwrap();
        assert!(session.piped.is_empty(), "a cut destination has ended");
        assert_eq!(session.sizes.piped.get(&5), None, "cut: not all it wrote");

        // Its output followed, its error to a terminal: what it wrote there is not counted.
        let stdio = [(1, v1::stdio::Kind::Pipe), (2, v1::stdio::Kind::Char)]
            .into_iter()
            .map(|(fd, kind)| v1::Stdio {
                fd,
                kind: kind.into(),
                ..v1::Stdio::default()
            })
            .collect();
        let args = |cid, stdio| v1::Frame {
            time: Some(v1::Time {
                mono_ns: 0,
                unix_ns: 100,
            }),
            body: Some(Body::Args(v1::Args {
                cid,
                argv: vec!["example".into()],
                stdio,
                ..v1::Args::default()
            })),
        };
        session
            .frame(segment, 96, args(6, stdio), &[])
            .expect("arguments");
        assert_eq!(session.piped[0].slots, [0]);
        assert_eq!(session.piped[0].bytes, None);
        let closed = [(1, v1::stdio::Kind::Pipe), (2, v1::stdio::Kind::Closed)]
            .into_iter()
            .map(|(fd, kind)| v1::Stdio {
                fd,
                kind: kind.into(),
                ..v1::Stdio::default()
            })
            .collect();
        session
            .frame(segment, 144, args(7, closed), &[])
            .expect("arguments");
        assert_eq!(
            session.piped[1].bytes,
            Some(0),
            "a closed error writes nothing"
        );
    }

    #[test]
    fn plain_output_keeps_tabs_newlines_and_unicode_and_removes_controls() {
        assert_eq!(plain("path\tvalue\n"), "path\tvalue\n");
        assert_eq!(
            plain("path\t\x1b[1mvalue\x1b[0m\r\nleft\rright\x7f\nUnicode: é終"),
            "path\tvalue\nleft\nright\nUnicode: é終"
        );
        assert_eq!(plain("value: é\x1b]0;title\x07\n"), "value: é\n");
        assert_eq!(plain("\x1b]title\\hidden\x1b\\text\x1b(B\n"), "text\n");
    }

    #[test]
    fn an_oversized_resize_keeps_the_last_grid_and_later_output_searchable() {
        let recording = Id::from_u128(1);
        let segment = Id::from_u128(2);
        let mut session =
            Session::keyed(&recording.to_string(), &recording.to_string()).expect("render session");
        let resize = |cols, rows| v1::Frame {
            body: Some(Body::State(v1::State {
                cols,
                rows,
                ..Default::default()
            })),
            ..Default::default()
        };
        session
            .frame(segment, 24, resize(u32::MAX, u32::MAX), &[])
            .expect("oversized state");
        assert_eq!(session.size, (80, 24));
        for (cols, rows) in [(0, 40), (100, 0)] {
            session
                .frame(segment, 36, resize(cols, rows), &[])
                .expect("incomplete state");
            assert_eq!(session.size, (80, 24));
        }
        session
            .frame(segment, 60, resize(100, 40), &[])
            .expect("valid state");
        assert_eq!(session.size, (100, 40));
        session
            .frame(
                segment,
                90,
                v1::Frame {
                    body: Some(Body::Output(v1::Output {
                        data: b"after resize".to_vec(),
                        ..Default::default()
                    })),
                    ..Default::default()
                },
                &[],
            )
            .expect("later output");
        let derived = session.finish(&[]).expect("derived text");
        assert!(
            derived
                .chunks
                .iter()
                .any(|(_, text)| text == "after resize")
        );
    }

    #[test]
    fn entering_the_alternate_screen_leaves_the_pending_submission_text_unknown() {
        let recording = Id::from_u128(1);
        let segment = Id::from_u128(2);
        let mut session = Session::new(&recording.to_string()).expect("session");
        let enter = Body::Input(v1::Input {
            enters: 1,
            ..v1::Input::default()
        });
        let withheld = Body::Input(v1::Input {
            enters: 1,
            withheld: true,
            ..v1::Input::default()
        });
        let output = |data: &[u8]| {
            Body::Output(v1::Output {
                data: data.to_vec(),
                ..v1::Output::default()
            })
        };
        for (offset, body) in [
            (1, enter.clone()),
            (2, output(b"\x1b[?1049halternate screen\r\n")),
            (3, output(b"\x1b[?1049l")),
            (4, withheld),
            (5, enter),
            (6, output(b"next command\r\n")),
        ] {
            let frame = v1::Frame {
                time: Some(v1::Time {
                    unix_ns: offset,
                    mono_ns: offset,
                }),
                body: Some(body),
            };
            session.frame(segment, offset, frame, &[]).expect("frame");
        }

        let derived = session.finish(&[]).expect("complete rendering");
        assert_eq!(derived.submissions.len(), 2);
        assert_eq!(
            (
                derived.submissions[0].at.offset,
                derived.submissions[1].at.offset
            ),
            (1, 5)
        );
        assert_eq!(derived.submissions[0].text, None);
        assert_eq!(derived.submissions[1].text.as_deref(), Some("next command"));
    }

    #[test]
    fn a_nested_execution_or_new_prompt_invalidates_the_pending_command_screen() {
        let recording = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let boundaries: [&[u8]; 4] = [
            b"",
            b"\x1b]133;C;cmdline=nested\x07",
            b"\x1b]133;C\x07",
            b"\x1b]133;A\x07",
        ];
        for boundary in boundaries {
            let mut session = Session::new(&recording).expect("session");
            let timeline = [
                b"\x1b]133;C;cmdline=first\x07".as_slice(),
                boundary,
                b"new terminal row\r\n",
                b"\x1b]133;D;0\x07",
            ];
            for (at, data) in (1..).zip(timeline) {
                let frame = v1::Frame {
                    time: Some(v1::Time {
                        unix_ns: at,
                        mono_ns: at,
                    }),
                    body: Some(Body::Output(v1::Output {
                        data: data.to_vec(),
                        ..Default::default()
                    })),
                };
                session.frame(segment, at, frame, &[]).expect("frame");
            }
            let derived = session.finish(&[]).expect("derive command screens");
            let screen = derived
                .chunks
                .iter()
                .find(|(seen, _)| seen.kind == COMMAND_SCREEN)
                .map(|(_, text)| text.as_str());
            assert_eq!(screen, boundary.is_empty().then_some("new terminal row"));
        }
    }

    #[test]
    fn a_marked_command_says_how_many_bytes_it_wrote_between_its_markers() {
        let recording = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let mut session = Session::new(&recording).expect("session");
        // The D marker's opening is a frame before its end.
        let timeline: [&[u8]; 5] = [
            b"\x1b]133;C\x07",
            b"hello\r\n",
            b"world",
            b"\x1b]13",
            b"3;D;0\x07",
        ];
        for (at, data) in (1..).zip(timeline) {
            let frame = v1::Frame {
                time: Some(v1::Time {
                    unix_ns: at,
                    mono_ns: at,
                }),
                body: Some(Body::Output(v1::Output {
                    data: data.to_vec(),
                    ..Default::default()
                })),
            };
            session.frame(segment, at * 100, frame, &[]).expect("frame");
        }
        let derived = session.finish(&[]).expect("derive");
        let [command] = derived.commands.as_slice() else {
            panic!("one command: {:?}", derived.commands);
        };
        assert!(command.output.is_some(), "bounded");
        assert_eq!(command.output_bytes, Some(12));
    }

    #[test]
    fn a_program_the_recorder_ran_says_how_many_bytes_it_wrote_between_exec_and_exit() {
        let recording = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let mut session = Session::new(&recording).expect("session");
        let output = |data: &[u8]| {
            Body::Output(v1::Output {
                data: data.to_vec(),
                ..Default::default()
            })
        };
        let timeline = [
            output(b"before\r\n"),
            Body::Exec(v1::Exec {
                argv: vec!["make".into()],
                ..v1::Exec::default()
            }),
            output(b"hello\r\n"),
            output(b"world"),
            Body::Exit(v1::Exit::default()),
            output(b"after"),
        ];
        for (at, body) in (1..).zip(timeline) {
            let frame = v1::Frame {
                time: Some(v1::Time {
                    unix_ns: at,
                    mono_ns: at,
                }),
                body: Some(body),
            };
            session.frame(segment, at * 100, frame, &[]).expect("frame");
        }
        let derived = session.finish(&[]).expect("derive");
        let [command] = derived.commands.as_slice() else {
            panic!("one command: {:?}", derived.commands);
        };
        assert!(command.output.is_some(), "bounded by exec and exit");
        assert_eq!(command.output_bytes, Some(12));
    }

    #[test]
    fn capture_gaps_and_pause_markers_end_pending_attribution() {
        let recording = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let marker = |kind: &str| {
            Body::Marker(v1::Marker {
                kind: kind.into(),
                ..v1::Marker::default()
            })
        };
        for (boundary, expected) in [
            (Body::Gap(v1::Gap::default()), None),
            (marker("paused"), None),
            (marker("label"), Some("unrelated output")),
        ] {
            let mut session = Session::new(&recording).expect("session");
            let timeline = [
                Body::Input(v1::Input {
                    enters: 1,
                    ..Default::default()
                }),
                boundary,
                Body::Output(v1::Output {
                    data: b"unrelated output\r\n".to_vec(),
                    ..Default::default()
                }),
            ];
            for (offset, body) in (1..).zip(timeline) {
                let frame = v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: offset,
                        unix_ns: offset,
                    }),
                    body: Some(body),
                };
                session.frame(segment, offset, frame, &[]).expect("frame");
            }

            let derived = session.finish(&[]).expect("finish");
            assert_eq!(derived.submissions.len(), 1);
            assert_eq!(derived.submissions[0].text.as_deref(), expected);
            assert!(
                derived
                    .chunks
                    .iter()
                    .any(|(_, text)| text.contains("unrelated output"))
            );
        }
    }

    #[test]
    fn a_process_gap_at_the_output_timestamp_precedes_that_output() {
        let recording = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        let mut session = Session::new(&recording).expect("session");
        let facts = [(2, Fact::Gap), (3, Fact::Gap)];
        let enter = Body::Input(v1::Input {
            enters: 1,
            ..v1::Input::default()
        });
        let output = Body::Output(v1::Output {
            data: b"\x1b]133;A\x1b\\output after process evidence was lost\r\n".to_vec(),
            ..v1::Output::default()
        });
        for (at, body) in [(1, enter), (2, output)] {
            session
                .frame(
                    segment,
                    at,
                    v1::Frame {
                        time: Some(v1::Time {
                            mono_ns: at,
                            unix_ns: at,
                        }),
                        body: Some(body),
                    },
                    &facts,
                )
                .expect("process frame");
        }

        let derived = session.finish(&facts).expect("finish");
        assert_eq!(derived.submissions.len(), 1);
        assert_eq!(derived.submissions[0].text, None);
        assert!(
            derived
                .chunks
                .iter()
                .any(|(_, text)| text == "output after process evidence was lost")
        );
    }

    #[test]
    fn admitted_argv_carries_its_queue_principal_into_the_command() {
        let recording = Id::from_u128(1).to_string();
        let segment = Id::from_u128(2);
        for (source, raw, principal) in [
            (v1::Source::Queue, false, Some("agent")),
            (v1::Source::Api, false, Some("agent")),
            (v1::Source::Queue, true, None),
            (v1::Source::Keyboard, false, None),
        ] {
            let mut session = Session::new(&recording).expect("session");
            let timeline = [
                Body::Input(v1::Input {
                    source: source.into(),
                    raw,
                    principal: "agent".into(),
                    ..v1::Input::default()
                }),
                Body::Exec(v1::Exec::default()),
                Body::Exec(v1::Exec {
                    argv: vec!["example".into()],
                    ..v1::Exec::default()
                }),
            ];
            for (offset, body) in (1..).zip(timeline) {
                let frame = v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: offset,
                        unix_ns: offset,
                    }),
                    body: Some(body),
                };
                session.frame(segment, offset, frame, &[]).expect("frame");
            }
            let derived = session.finish(&[]).expect("finish");
            assert!(derived.submissions.is_empty());
            assert_eq!(derived.commands.len(), 1);
            assert_eq!(derived.commands[0].principal.as_deref(), principal);
        }
    }

    /// The commands say it, not only the lines.
    #[test]
    fn a_line_says_who_gave_it() {
        let from = |source: v1::Source, principal: &str, program: &str| v1::Input {
            source: source.into(),
            principal: principal.into(),
            writer: Some(v1::Writer {
                comm: program.into(),
                ..v1::Writer::default()
            }),
            enters: 1,
            ..v1::Input::default()
        };
        let mut session = Session::new(&Id::from_u128(1).to_string()).expect("session");
        let inputs = [
            from(v1::Source::Keyboard, "", ""),
            from(v1::Source::Queue, "uid1000/bot", ""),
            from(v1::Source::Api, "uid1000/ci", ""),
            from(v1::Source::Unknown, "", "tmux: server"),
            from(v1::Source::Unknown, "", ""),
        ];
        let ran = || {
            Body::Output(v1::Output {
                data: b"\r\n\x1b]133;C\x07\x1b]133;D;0\x07\x1b]133;A\x07".to_vec(),
                ..v1::Output::default()
            })
        };
        let timeline = inputs.into_iter().flat_map(|i| [Body::Input(i), ran()]);
        for (offset, body) in (1..).zip(timeline) {
            let frame = v1::Frame {
                time: Some(v1::Time {
                    mono_ns: offset,
                    unix_ns: offset,
                }),
                body: Some(body),
            };
            session
                .frame(Id::from_u128(2), offset, frame, &[])
                .expect("frame");
        }
        let derived = session.finish(&[]).expect("finish");
        let who: Vec<_> = derived
            .commands
            .iter()
            .map(|c| c.principal.as_deref())
            .collect();
        assert_eq!(
            who,
            [
                Some("keyboard"),
                Some("uid1000/bot"),
                Some("uid1000/ci"),
                Some("via tmux: server"),
                None,
            ]
        );
    }

    #[test]
    fn committed_scrolls_account_for_old_rows_in_order() {
        let mut chunks = Chunks::new("terminal");
        let mut start = Some(ScreenStart {
            front: None,
            lines: ["first", "second"].map(str::to_owned).into(),
            at: 1,
            from: ([0; 16], 0),
        });
        let mut text = vec![Text {
            kind: Kind::Committed,
            text: "first\n\nsecond\nlater".into(),
        }];
        chunks.rendered(&mut text, &mut start, 2);
        assert!(start.as_ref().expect("matching rows").lines.is_empty());
        let mut snapshot = vec![Text {
            kind: Kind::Screen,
            text: "later".into(),
        }];
        chunks.rendered(&mut snapshot, &mut start, 3);
        assert!(start.is_none());
    }

    /// A chunk held until the terminal ends must not keep the spare room its buffer grew.
    #[test]
    fn a_final_chunk_holds_no_more_than_its_text() {
        let mut c = Chunks::new("t");
        for i in 0..CHUNK_LINES * 3 {
            let text = Text {
                kind: Kind::Committed,
                text: format!("/usr/share/locale/l{i}/LC_MESSAGES/file-{i}.mo"),
            };
            c.add(&text, 1);
        }
        assert_eq!(c.out.len(), 3);
        for (_, text) in &c.out {
            assert_eq!(
                text.capacity(),
                text.len(),
                "a final chunk keeps spare room"
            );
        }
    }

    #[test]
    fn committed_lines_fill_chunks_across_harvests_and_snapshots_stand_alone() {
        let mut c = Chunks::new("t");
        let line = |k, s: &str| Text {
            kind: k,
            text: s.to_owned(),
        };
        for i in 0..40 {
            c.add(&line(Kind::Committed, &format!("l{i}")), i);
        }
        c.add(&line(Kind::AlternateScreen, "vim"), 50);
        c.add(&line(Kind::Committed, "after"), 60);
        let out = c.finish();
        let shape: Vec<(&str, usize, u64, u64)> = out
            .iter()
            .map(|(s, t)| {
                (
                    s.kind.as_str(),
                    t.lines().count(),
                    s.first_unix_ns,
                    s.last_unix_ns,
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                ("committed", 32, 0, 31),
                ("committed", 8, 32, 39),
                ("alternate-screen", 1, 50, 50),
                ("committed", 1, 60, 60),
            ]
        );
    }
}
