//! `ttx index`, `ttx search`, `ttx commands`: replay each terminal's
//! evidence through the renderer and the deriver, and load text chunks,
//! submissions, and commands into the index (build steps 4 and 5).
//!
//!   ttx index [--db PATH] <dir>...   each dir holds terminal directories:
//!                                    /var/lib/ttx/terminals, ~/.local/state/ttx/owned
//!   ttx search [--db PATH] <word>... chunks holding every word; `word*`
//!                                    matches a prefix
//!   ttx commands [--db PATH]         the latest derived commands
//!
//! The index lives at `$XDG_STATE_HOME/ttx/index.sqlite` unless `--db`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ttx_frame::v1::frame::Body;
use ttx_id::Id;
use ttx_index::{Derived, Index, Seen};
use ttx_log::Reader;
use ttx_model::{Coord, Deriver, Scanner};
use ttx_render::{Ghostty, Kind, Render, Text};

/// Lines per chunk: small enough that a hit points somewhere useful, large
/// enough that a screenful of identical output hashes the same.
const CHUNK_LINES: usize = 32;

pub fn index(args: &[String]) -> anyhow::Result<()> {
    let (db, dirs) = db_arg(args)?;
    anyhow::ensure!(!dirs.is_empty(), "usage: ttx index [--db PATH] <dir>...");
    let mut idx = open(&db)?;
    let (mut done, mut skipped, mut failed) = (0, 0, 0);
    for dir in dirs {
        let entries =
            fs::read_dir(&dir).with_context(|| format!("read {}", Path::new(&dir).display()))?;
        let mut terminals: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        terminals.sort();
        for t in terminals {
            // One unreadable terminal must not keep the rest out of the
            // index; it is retried on the next run.
            match ingest(&mut idx, &t) {
                Ok(true) => done += 1,
                Ok(false) => skipped += 1,
                Err(e) => {
                    failed += 1;
                    eprintln!("ttx: skipping {}: {e:#}", t.display());
                }
            }
        }
    }
    idx.vacuum().context("vacuum index")?;
    eprintln!(
        "ttx: indexed {done} terminals, {skipped} unchanged, {failed} failed, into {}",
        db.display()
    );
    anyhow::ensure!(failed == 0, "{failed} terminals could not be indexed");
    Ok(())
}

pub fn search(args: &[String]) -> anyhow::Result<()> {
    let (db, words) = db_arg(args)?;
    anyhow::ensure!(!words.is_empty(), "usage: ttx search [--db PATH] <query>");
    let idx = open(&db)?;
    let hits = idx.search(&fts_query(&words), 50).context("search")?;
    let out = std::io::stdout();
    let mut out = out.lock();
    for h in hits {
        writeln!(
            out,
            "{}  {}  {:<16} {}",
            crate::time(h.seen.last_unix_ns),
            crate::client::clean(&h.seen.terminal),
            h.seen.kind,
            crate::client::clean(&h.snippet.replace('\n', " ⏎ "))
        )?;
        if let Some(cmd) = &h.command {
            writeln!(out, "    under: {}", crate::client::clean(cmd))?;
        }
    }
    Ok(())
}

/// `ttx commands`: the newest derived commands, oldest of them first.
pub fn commands(args: &[String]) -> anyhow::Result<()> {
    let (db, rest) = db_arg(args)?;
    anyhow::ensure!(rest.is_empty(), "usage: ttx commands [--db PATH]");
    let idx = open(&db)?;
    let out = std::io::stdout();
    let mut out = out.lock();
    for c in idx.commands(50)?.iter().rev() {
        let took = c.end_ns.map_or_else(
            || "running".to_owned(),
            |e| format!("{:.1}s", e.saturating_sub(c.start_ns) as f64 / 1e9),
        );
        let exit = c.exit.map_or_else(|| "-".to_owned(), |e| e.to_string());
        writeln!(
            out,
            "{}  {:>8}  {:>4}  {}  {}",
            crate::time(c.start_ns),
            took,
            exit,
            crate::client::clean(c.cwd.as_deref().unwrap_or("?")),
            crate::client::clean(&c.text.as_deref().unwrap_or("?").replace('\n', " ⏎ "))
        )?;
    }
    Ok(())
}

/// Each word as a literal FTS5 string, so punctuation (`-`, `:`, `.`)
/// in an error message or a path means itself; a trailing `*` stays a
/// prefix match.
fn fts_query(words: &[String]) -> String {
    words
        .iter()
        .map(|w| {
            let (w, prefix) = w.strip_suffix('*').map_or((w.as_str(), ""), |w| (w, "*"));
            format!("\"{}\"{prefix}", w.replace('"', "\"\""))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn db_arg(args: &[String]) -> anyhow::Result<(PathBuf, Vec<String>)> {
    match args {
        [flag, path, rest @ ..] if flag == "--db" => Ok((PathBuf::from(path), rest.to_vec())),
        rest => Ok((default_db()?, rest.to_vec())),
    }
}

fn default_db() -> anyhow::Result<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .context("neither XDG_STATE_HOME nor HOME is set; pass --db")?;
    Ok(state.join("ttx/index.sqlite"))
}

fn open(db: &Path) -> anyhow::Result<Index> {
    if let Some(dir) = db.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    Index::open(db).with_context(|| format!("open index {}", db.display()))
}

/// Re-render one terminal if its segments changed since the last run.
// shortcut: a changed terminal is re-rendered from its first segment, since
// emulator state cannot be saved between runs; checkpoint the emulator (or
// index from the daemon as segments are written) if long-lived terminals
// make this slow.
fn ingest(idx: &mut Index, dir: &Path) -> anyhow::Result<bool> {
    let terminal = dir
        .file_name()
        .and_then(|n| n.to_str())
        .context("terminal directory name")?
        .to_owned();
    let mut segments: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segments.sort();
    // The rule version is part of the key: new rules re-derive everything.
    let source = std::iter::once(format!("rules {}", ttx_model::RULE_VERSION))
        .chain(segments.iter().map(|p| {
            let len = fs::metadata(p).map_or(0, |m| m.len());
            format!(
                "{}:{len}",
                p.file_name().unwrap_or_default().to_string_lossy()
            )
        }))
        .collect::<Vec<_>>()
        .join(",");
    if idx.ingested(&terminal)?.as_deref() == Some(source.as_str()) {
        return Ok(false);
    }
    let derived = render(&terminal, &segments)
        .with_context(|| format!("render terminal {}", dir.display()))?;
    idx.replace(&terminal, &source, &derived)
        .with_context(|| format!("index terminal {terminal}"))?;
    Ok(true)
}

/// Replay a terminal's frames in order: output through the renderer (text
/// chunks) and the marker scanner (boundaries), carriage returns on input
/// as submissions with the line the screen showed, all derived into
/// commands (ttx-model).
fn render(terminal: &str, segments: &[PathBuf]) -> anyhow::Result<Derived> {
    let terminal_id: Id = terminal
        .parse()
        .with_context(|| format!("terminal directory {terminal} is not an id"))?;
    let mut r = Ghostty::new(80, 24)?;
    let mut chunks = Chunks::new(terminal);
    let mut scanner = Scanner::default();
    let mut deriver = Deriver::new(terminal_id);
    let mut texts: Vec<Text> = Vec::new();
    let mut last = 0u64;
    // The previous segment ended torn: a gap, if anything follows it (a
    // live segment's tail is torn as a matter of course).
    let mut torn = false;
    for seg in segments {
        if torn {
            scanner.reset();
            deriver.gap(last);
            torn = false;
        }
        let mut reader = Reader::open(seg).with_context(|| format!("open {}", seg.display()))?;
        let segment = reader.stream();
        loop {
            let offset = reader.offset();
            let Some(payload) = reader.next() else { break };
            // A torn tail (a writer still running, or a crash) ends this
            // segment's usable frames, not the run; what follows starts
            // with no marker half-read.
            let Ok(payload) = payload else {
                torn = true;
                break;
            };
            let Ok(frame) = ttx_frame::decode(&payload) else {
                continue;
            };
            let at = frame.time.map_or(last, |t| t.unix_ns);
            let coord = |byte: usize| Coord {
                segment,
                offset,
                byte: u32::try_from(byte).unwrap_or(u32::MAX),
            };
            match frame.body {
                Some(Body::State(s)) if s.cols > 0 && s.rows > 0 => {
                    r.resize(
                        u16::try_from(s.cols).unwrap_or(u16::MAX),
                        u16::try_from(s.rows).unwrap_or(u16::MAX),
                    )?;
                }
                Some(Body::Output(o)) => {
                    last = at;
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
                        scanner.feed(part, |byte, mark| {
                            deriver.mark(coord(from + byte), at, mark);
                        });
                        r.feed(part, &mut texts)?;
                        match end {
                            Some(lf) => {
                                if let Some(line) = r.cursor_line()? {
                                    deriver.submitted_line(&line);
                                }
                                from = lf;
                            }
                            None => break,
                        }
                    }
                    for t in texts.drain(..) {
                        chunks.add(&t, at);
                    }
                }
                Some(Body::Input(i)) if i.enters > 0 && !i.withheld => {
                    // Inside a full-screen program a return is not a
                    // submission to the shell.
                    if r.cursor_line()?.is_some() {
                        deriver.enter(coord(0), at);
                    }
                }
                Some(Body::Gap(_)) => {
                    scanner.reset();
                    deriver.gap(at);
                }
                _ => {}
            }
        }
    }
    r.finish(&mut texts)?;
    for t in texts.drain(..) {
        chunks.add(&t, last);
    }
    let (submissions, commands) = deriver.finish();
    Ok(Derived {
        chunks: chunks.finish(),
        submissions,
        commands,
    })
}

/// Lines gathered into chunks of [`CHUNK_LINES`], one kind per chunk.
struct Chunks<'a> {
    terminal: &'a str,
    kind: Kind,
    lines: Vec<String>,
    first: u64,
    last: u64,
    out: Vec<(Seen, String)>,
}

impl<'a> Chunks<'a> {
    fn new(terminal: &'a str) -> Chunks<'a> {
        Chunks {
            terminal,
            kind: Kind::Committed,
            lines: Vec::new(),
            first: 0,
            last: 0,
            out: Vec::new(),
        }
    }

    fn add(&mut self, t: &Text, at: u64) {
        if t.kind != self.kind {
            self.flush(self.lines.len());
            self.kind = t.kind;
        }
        for line in t.text.lines() {
            if self.lines.is_empty() {
                self.first = at;
            }
            self.lines.push(line.to_owned());
            self.last = at;
            if self.lines.len() == CHUNK_LINES {
                self.flush(CHUNK_LINES);
            }
        }
        // A snapshot is a whole screen: it never shares a chunk.
        if t.kind != Kind::Committed {
            self.flush(self.lines.len());
        }
    }

    fn flush(&mut self, n: usize) {
        let part: Vec<String> = self.lines.drain(..n).collect();
        let text = part.join("\n");
        if text.trim().is_empty() {
            return;
        }
        let kind = match self.kind {
            Kind::Committed => "committed",
            Kind::AlternateScreen => "alternate-screen",
            Kind::Screen => "screen",
        };
        self.out.push((
            Seen {
                terminal: self.terminal.to_owned(),
                kind: kind.to_owned(),
                first_unix_ns: self.first,
                last_unix_ns: self.last,
            },
            text,
        ));
    }

    fn finish(mut self) -> Vec<(Seen, String)> {
        self.flush(self.lines.len());
        self.out
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_literal_and_a_trailing_star_is_a_prefix() {
        let q = fts_query(&["needle-alpha".into(), "ca\"t".into(), "row-2*".into()]);
        assert_eq!(q, "\"needle-alpha\" \"ca\"\"t\" \"row-2\"*");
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
