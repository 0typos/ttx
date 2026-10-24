//! `ttx index` and `ttx search`: replay each terminal's output through the
//! renderer, chunk the text it commits, and load the chunks into the index
//! (build step 4).
//!
//!   ttx index [--db PATH] <dir>...   each dir holds terminal directories:
//!                                    /var/lib/ttx/terminals, ~/.local/state/ttx/owned
//!   ttx search [--db PATH] <word>... chunks holding every word; `word*`
//!                                    matches a prefix
//!
//! The index lives at `$XDG_STATE_HOME/ttx/index.sqlite` unless `--db`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ttx_frame::v1::frame::Body;
use ttx_index::{Index, Seen};
use ttx_log::Reader;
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
    let source = segments
        .iter()
        .map(|p| {
            let len = fs::metadata(p).map_or(0, |m| m.len());
            format!(
                "{}:{len}",
                p.file_name().unwrap_or_default().to_string_lossy()
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    if idx.ingested(&terminal)?.as_deref() == Some(source.as_str()) {
        return Ok(false);
    }
    let chunks = render(&terminal, &segments)
        .with_context(|| format!("render terminal {}", dir.display()))?;
    idx.replace(&terminal, &source, &chunks)
        .with_context(|| format!("index terminal {terminal}"))?;
    Ok(true)
}

/// Replay output frames in order and chunk the text the renderer emits,
/// each chunk dated by the output frames that produced its lines.
fn render(terminal: &str, segments: &[PathBuf]) -> anyhow::Result<Vec<(Seen, String)>> {
    let mut r = Ghostty::new(80, 24)?;
    let mut chunks = Chunks::new(terminal);
    let mut texts: Vec<Text> = Vec::new();
    let mut last = 0u64;
    for seg in segments {
        let reader = Reader::open(seg).with_context(|| format!("open {}", seg.display()))?;
        for payload in reader {
            // A torn tail (a writer still running, or a crash) ends this
            // segment's usable frames, not the run.
            let Ok(payload) = payload else { break };
            let Ok(frame) = ttx_frame::decode(&payload) else {
                continue;
            };
            let at = frame.time.map_or(last, |t| t.unix_ns);
            match frame.body {
                Some(Body::State(s)) if s.cols > 0 && s.rows > 0 => {
                    r.resize(
                        u16::try_from(s.cols).unwrap_or(u16::MAX),
                        u16::try_from(s.rows).unwrap_or(u16::MAX),
                    )?;
                }
                Some(Body::Output(o)) => {
                    last = at;
                    r.feed(&o.data, &mut texts)?;
                    for t in texts.drain(..) {
                        chunks.add(&t, at);
                    }
                }
                _ => {}
            }
        }
    }
    r.finish(&mut texts)?;
    for t in texts.drain(..) {
        chunks.add(&t, last);
    }
    Ok(chunks.finish())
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
