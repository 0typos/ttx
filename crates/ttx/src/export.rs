//! `ttx export <terminal dir>`: a terminal's output as an asciicast v2 on
//! stdout, playable by asciinema 2.4 and renderable by agg (E7). Output
//! frames become `o` events, coalesced within a frame interval (one event
//! per driver write made a cast five times the size of its bytes, E7);
//! size changes become `r` events; evidence gaps become `m` markers, so a
//! loss shows as a marker rather than a silent jump (acceptance criterion
//! 4). Each event's text is valid UTF-8: a character split across driver
//! writes waits for the rest, and bytes that are not UTF-8 are replaced.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use ttx_frame::v1::{Time, frame::Body};
use ttx_log::{ReadError, Reader};

/// Writes closer together than this share an event.
const COALESCE_NS: u64 = 1_000_000;
/// Bound the pending event even when capture timestamps stop advancing.
const COALESCE_BYTES: usize = 64 * 1024;

pub fn export(args: &[String]) -> anyhow::Result<()> {
    let [dir] = args else {
        anyhow::bail!("usage: ttx export <terminal dir> > recording.cast");
    };
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    cast(Path::new(dir), &mut out)?;
    out.flush()?;
    Ok(())
}

fn cast(dir: &Path, out: &mut impl Write) -> anyhow::Result<()> {
    let entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<_>>()?;
    // A recording with a hole would play back wrong, not partly.
    if entries
        .iter()
        .any(|p| p.extension().is_some_and(|e| e == "expired"))
    {
        anyhow::bail!(
            "{}: raw expired for part of this recording; export needs all of it",
            dir.display()
        );
    }
    let mut segments: Vec<PathBuf> = entries
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segments.sort();
    anyhow::ensure!(
        !segments.is_empty(),
        "{}: no recording segments",
        dir.display()
    );
    let mut c = Cast::default();
    for (i, seg) in segments.iter().enumerate() {
        // A just-opened successor may still have its header in the writer's buffer.
        if i == segments.len() - 1 && fs::metadata(seg)?.len() == 0 {
            continue;
        }
        let reader = match Reader::open(seg) {
            Ok(reader) => reader,
            Err(ReadError::BadMagic | ReadError::Truncated { .. }) => {
                c.gap(out, c.last_frame, "gap: unreadable segment header")?;
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("open {}", seg.display())),
        };
        for payload in reader {
            let payload = match payload {
                Ok(payload) => payload,
                Err(ReadError::Truncated { .. } | ReadError::Corrupt { .. }) => {
                    c.gap(out, c.last_frame, "gap: unreadable segment tail")?;
                    break;
                }
                Err(e) => return Err(e).with_context(|| format!("read {}", seg.display())),
            };
            let Ok(f) = ttx_frame::decode(&payload) else {
                c.gap(out, c.last_frame, "gap: unreadable frame")?;
                continue;
            };
            let at = c.frame_time(f.time);
            match f.body {
                Some(Body::State(s)) if s.cols > 0 && s.rows > 0 => {
                    c.size(out, at, s.cols, s.rows)?
                }
                Some(Body::Output(o)) => c.output(out, at, &o.data)?,
                Some(Body::Gap(g)) => {
                    let mut label = if g.dropped == 0 {
                        String::from("gap: recording interrupted")
                    } else {
                        format!("gap: {} events lost", g.dropped)
                    };
                    if !g.reason.is_empty() {
                        label.push_str(" — ");
                        label.push_str(&g.reason);
                    }
                    if let Some(bytes) = g.lost_output_bytes {
                        label.push_str(&format!(" — at least {bytes} output bytes lost host-wide"));
                    }
                    c.gap(out, at, &label)?;
                }
                Some(Body::Marker(m)) => c.marker(out, at, &m.kind)?,
                _ => {}
            }
        }
    }
    c.flush(out, true)?;
    if !c.started {
        c.header(out, 0)?;
    }
    Ok(())
}

#[derive(Default)]
struct Cast {
    started: bool,
    start_ns: u64,
    last_event: u64,
    last_frame: u64,
    monotonic: Option<bool>,
    timestamp: u64,
    size: (u32, u32),
    /// Output waiting to become one event, and when it began.
    pending: Vec<u8>,
    pending_at: u64,
}

impl Cast {
    /// Use one clock for elapsed time. Older frames may only have wall time.
    fn frame_time(&mut self, time: Option<Time>) -> u64 {
        if let Some(t) = time.filter(|t| t.mono_ns != 0 || t.unix_ns != 0) {
            if self.timestamp == 0 {
                self.timestamp = t.unix_ns;
            }
            let at = if *self.monotonic.get_or_insert(t.mono_ns != 0) {
                t.mono_ns
            } else {
                t.unix_ns
            };
            self.last_frame = self.last_frame.max(at);
        }
        self.last_frame
    }

    fn header(&mut self, out: &mut impl Write, at: u64) -> anyhow::Result<()> {
        let (cols, rows) = if self.size == (0, 0) {
            (80, 24)
        } else {
            self.size
        };
        write!(
            out,
            "{{\"version\": 2, \"width\": {cols}, \"height\": {rows}"
        )?;
        if self.timestamp != 0 {
            write!(out, ", \"timestamp\": {}", self.timestamp / 1_000_000_000)?;
        }
        writeln!(out, "}}")?;
        self.started = true;
        self.start_ns = at;
        Ok(())
    }

    fn secs(&self, at: u64) -> f64 {
        at.saturating_sub(self.start_ns) as f64 / 1e9
    }

    fn size(&mut self, out: &mut impl Write, at: u64, cols: u32, rows: u32) -> anyhow::Result<()> {
        if self.size == (cols, rows) {
            return Ok(());
        }
        // The first size before any output is the header's.
        if !self.started && self.size == (0, 0) {
            self.size = (cols, rows);
            return Ok(());
        }
        if !self.started {
            self.header(out, at)?;
        }
        self.size = (cols, rows);
        self.flush(out, false)?;
        self.event(out, at, "r", &format!("{cols}x{rows}"))
    }

    fn output(&mut self, out: &mut impl Write, at: u64, data: &[u8]) -> anyhow::Result<()> {
        if !self.started {
            self.header(out, at)?;
        }
        if !self.pending.is_empty()
            && (at.saturating_sub(self.pending_at) >= COALESCE_NS
                || self.pending.len() >= COALESCE_BYTES)
        {
            self.flush(out, false)?;
            // A retained UTF-8 prefix becomes visible with the next bytes.
            self.pending_at = at;
        }
        if self.pending.is_empty() {
            self.pending_at = at;
        }
        self.pending.extend_from_slice(data);
        Ok(())
    }

    fn marker(&mut self, out: &mut impl Write, at: u64, label: &str) -> anyhow::Result<()> {
        if !self.started {
            self.header(out, at)?;
        }
        self.flush(out, false)?;
        self.event(out, at, "m", label)
    }

    /// A loss breaks UTF-8 continuity even if bytes resume later.
    fn gap(&mut self, out: &mut impl Write, at: u64, label: &str) -> anyhow::Result<()> {
        self.flush(out, true)?;
        self.marker(out, at, label)
    }

    /// Write the pending output as one event. Unless `all`, an incomplete
    /// character at the end stays for the next.
    fn flush(&mut self, out: &mut impl Write, all: bool) -> anyhow::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let keep = if all {
            0
        } else {
            incomplete_tail(&self.pending)
        };
        let cut = self.pending.len() - keep;
        let text = String::from_utf8_lossy(&self.pending[..cut]).into_owned();
        let tail = self.pending.split_off(cut);
        self.pending = tail;
        if !text.is_empty() {
            self.event(out, self.pending_at, "o", &text)?;
        }
        Ok(())
    }

    fn event(
        &mut self,
        out: &mut impl Write,
        at: u64,
        kind: &str,
        text: &str,
    ) -> anyhow::Result<()> {
        self.last_event = at.max(self.last_event);
        if self.start_ns == 0 {
            self.start_ns = self.last_event;
        }
        writeln!(
            out,
            "[{:.6}, \"{kind}\", {}]",
            self.secs(self.last_event),
            json(text)
        )?;
        Ok(())
    }
}

/// Bytes at the end of `b` that begin a UTF-8 character not yet complete.
fn incomplete_tail(b: &[u8]) -> usize {
    for back in 1..=3.min(b.len()) {
        let byte = b[b.len() - back];
        if byte & 0xc0 == 0x80 {
            continue;
        }
        let need = match byte {
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => return 0,
        };
        return if need > back { back } else { 0 };
    }
    0
}

fn json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_character_split_across_writes_waits_for_its_rest() {
        let e = "é".as_bytes();
        assert_eq!(incomplete_tail(&[b'a', e[0]]), 1);
        assert_eq!(incomplete_tail(e), 0);
        assert_eq!(incomplete_tail(&"✓".as_bytes()[..2]), 2);
        assert_eq!(incomplete_tail(b"abc"), 0);
    }

    #[test]
    fn json_strings_escape_controls() {
        assert_eq!(json("a\"\\\x1b[0m\r\n"), "\"a\\\"\\\\\\u001b[0m\\r\\n\"");
    }

    #[test]
    fn an_initial_untimed_gap_does_not_start_the_clock_at_the_epoch() {
        let mut out = Vec::new();
        let mut c = Cast::default();
        c.gap(&mut out, 0, "gap").expect("gap");
        c.output(&mut out, 1_700_000_000_000_000_000, b"text")
            .expect("output");
        c.flush(&mut out, true).expect("flush");
        let out = String::from_utf8(out).expect("utf-8");
        assert!(out.ends_with("[0.000000, \"m\", \"gap\"]\n[0.000000, \"o\", \"text\"]\n"));
    }

    #[test]
    fn output_coalesces_and_sizes_and_gaps_become_events() {
        let mut out = Vec::new();
        let mut c = Cast::default();
        c.frame_time(Some(Time {
            mono_ns: 1_000_000_000,
            unix_ns: 1_000_000_000,
        }));
        c.size(&mut out, 0, 100, 30).expect("size");
        c.output(&mut out, 1_000_000_000, b"a").expect("o");
        c.output(&mut out, 1_000_100_000, "\u{e9}".as_bytes())
            .expect("o");
        c.output(&mut out, 1_500_000_000, b"b").expect("o");
        c.size(&mut out, 2_000_000_000, 120, 40).expect("r");
        c.marker(&mut out, 2_500_000_000, "gap: 3 events lost")
            .expect("m");
        c.flush(&mut out, true).expect("flush");
        let text = String::from_utf8(out).expect("utf-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            vec![
                "{\"version\": 2, \"width\": 100, \"height\": 30, \"timestamp\": 1}",
                "[0.000000, \"o\", \"a\u{e9}\"]",
                "[0.500000, \"o\", \"b\"]",
                "[1.000000, \"r\", \"120x40\"]",
                "[1.500000, \"m\", \"gap: 3 events lost\"]",
            ]
        );
    }
}
