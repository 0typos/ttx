//! Spike E6: feed a captured output stream through libghostty-vt and
//! extract the text a human would have seen, scrollback included.
//!
//!   e6-render <stream> [cols] [rows] [oracle]
//!
//! Prints the extracted text to stdout when no oracle is given. With an
//! oracle file (expected text, one line per line), prints a line-level
//! comparison instead.

use std::{fs, path::PathBuf};

use anyhow::{Context, bail};

#[allow(
    non_upper_case_globals,
    non_camel_case_types,
    non_snake_case,
    dead_code
)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

struct Terminal(ffi::GhosttyTerminal);

impl Terminal {
    fn new(cols: u16, rows: u16) -> anyhow::Result<Terminal> {
        let mut t: ffi::GhosttyTerminal = std::ptr::null_mut();
        // SAFETY: NULL allocator selects the library default; t is a valid out pointer.
        let r = unsafe { ffi::ghostty_terminal_new(std::ptr::null(), &mut t, cols, rows) };
        if r != ffi::GHOSTTY_SUCCESS {
            bail!("ghostty_terminal_new: {r}");
        }
        let t = Terminal(t);
        // Unlimited scrollback for the spike: NULL removes the line limit.
        // SAFETY: valid handle; NULL is documented to clear the limit.
        let r = unsafe {
            ffi::ghostty_terminal_set(
                t.0,
                ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES,
                std::ptr::null(),
            )
        };
        if r != ffi::GHOSTTY_SUCCESS {
            bail!("clear scrollback line limit: {r}");
        }
        let r = unsafe {
            ffi::ghostty_terminal_set(
                t.0,
                ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES,
                std::ptr::null(),
            )
        };
        if r != ffi::GHOSTTY_SUCCESS {
            bail!("clear scrollback byte limit: {r}");
        }
        Ok(t)
    }

    fn write(&mut self, bytes: &[u8]) {
        // SAFETY: valid handle; slice is valid for len bytes.
        unsafe { ffi::ghostty_terminal_vt_write(self.0, bytes.as_ptr(), bytes.len()) }
    }

    /// Plain text of the active screen including scrollback, soft wraps
    /// unwrapped, trailing whitespace trimmed.
    fn text(&self) -> anyhow::Result<String> {
        let mut opts: ffi::GhosttyFormatterTerminalOptions = unsafe { std::mem::zeroed() };
        opts.size = size_of::<ffi::GhosttyFormatterTerminalOptions>();
        opts.emit = ffi::GHOSTTY_FORMATTER_FORMAT_PLAIN;
        opts.unwrap = true;
        opts.trim = true;
        opts.extra.size = size_of::<ffi::GhosttyFormatterTerminalExtra>();
        opts.extra.screen.size = size_of::<ffi::GhosttyFormatterScreenExtra>();
        opts.selection = std::ptr::null();
        let mut f: ffi::GhosttyFormatter = std::ptr::null_mut();
        // SAFETY: valid terminal handle outlives the formatter (freed below).
        let r =
            unsafe { ffi::ghostty_formatter_terminal_new(std::ptr::null(), &mut f, self.0, opts) };
        if r != ffi::GHOSTTY_SUCCESS {
            bail!("ghostty_formatter_terminal_new: {r}");
        }
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        // SAFETY: valid formatter; out pointers valid.
        let r =
            unsafe { ffi::ghostty_formatter_format_alloc(f, std::ptr::null(), &mut ptr, &mut len) };
        let text = if r == ffi::GHOSTTY_SUCCESS && !ptr.is_null() {
            // SAFETY: library returned a buffer of len bytes.
            let s = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
            unsafe { ffi::ghostty_free(std::ptr::null(), ptr.cast(), len) };
            String::from_utf8_lossy(&s).into_owned()
        } else {
            unsafe { ffi::ghostty_formatter_free(f) };
            bail!("ghostty_formatter_format_alloc: {r}");
        };
        unsafe { ffi::ghostty_formatter_free(f) };
        Ok(text)
    }
}

impl Terminal {
    /// One line per screen row (scrollback first): the row's OSC 133 prompt
    /// state and a run-length string of per-cell semantic content
    /// (P prompt, I input, O output) across the row.
    fn rows(&self, cols: u16) -> Vec<String> {
        let mut out = Vec::new();
        for y in 0u16.. {
            let mut point: ffi::GhosttyPoint = unsafe { std::mem::zeroed() };
            point.tag = ffi::GHOSTTY_POINT_TAG_SCREEN;
            point.value.coordinate.x = 0;
            point.value.coordinate.y = u32::from(y);
            let mut gref: ffi::GhosttyGridRef = unsafe { std::mem::zeroed() };
            gref.size = size_of::<ffi::GhosttyGridRef>();
            // SAFETY: valid handle; out pointer valid.
            if unsafe { ffi::ghostty_terminal_grid_ref(self.0, point, &mut gref) }
                != ffi::GHOSTTY_SUCCESS
            {
                break;
            }
            let mut row: ffi::GhosttyRow = 0;
            let mut prompt: ffi::GhosttyRowSemanticPrompt = 0;
            unsafe {
                ffi::ghostty_grid_ref_row(&gref, &mut row);
                ffi::ghostty_row_get(
                    row,
                    ffi::GHOSTTY_ROW_DATA_SEMANTIC_PROMPT,
                    (&raw mut prompt).cast(),
                );
            }
            let mut runs: Vec<(char, u16)> = Vec::new();
            for x in 0..cols {
                point.value.coordinate.x = x;
                let mut cref: ffi::GhosttyGridRef = unsafe { std::mem::zeroed() };
                cref.size = size_of::<ffi::GhosttyGridRef>();
                let mut cell: ffi::GhosttyCell = 0;
                let mut sem: ffi::GhosttyCellSemanticContent = 0;
                let mut has_text = false;
                unsafe {
                    if ffi::ghostty_terminal_grid_ref(self.0, point, &mut cref)
                        != ffi::GHOSTTY_SUCCESS
                    {
                        break;
                    }
                    ffi::ghostty_grid_ref_cell(&cref, &mut cell);
                    ffi::ghostty_cell_get(
                        cell,
                        ffi::GHOSTTY_CELL_DATA_SEMANTIC_CONTENT,
                        (&raw mut sem).cast(),
                    );
                    ffi::ghostty_cell_get(
                        cell,
                        ffi::GHOSTTY_CELL_DATA_HAS_TEXT,
                        (&raw mut has_text).cast(),
                    );
                }
                let c = if !has_text {
                    '.'
                } else {
                    match sem {
                        ffi::GHOSTTY_CELL_SEMANTIC_PROMPT => 'P',
                        ffi::GHOSTTY_CELL_SEMANTIC_INPUT => 'I',
                        _ => 'O',
                    }
                };
                match runs.last_mut() {
                    Some((lc, n)) if *lc == c => *n += 1,
                    _ => runs.push((c, 1)),
                }
            }
            let rle: String = runs
                .iter()
                .map(|(c, n)| format!("{c}{n}"))
                .collect::<Vec<_>>()
                .join(" ");
            let state = match prompt {
                ffi::GHOSTTY_ROW_SEMANTIC_PROMPT => "prompt",
                ffi::GHOSTTY_ROW_SEMANTIC_PROMPT_CONTINUATION => "prompt-cont",
                _ => "-",
            };
            out.push(format!("{y:>5} {state:<12} {rle}"));
        }
        out
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // SAFETY: handle from ghostty_terminal_new, freed once.
        unsafe { ffi::ghostty_terminal_free(self.0) }
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let stream = args
        .get(1)
        .map(PathBuf::from)
        .context("usage: e6-render <stream> [cols] [rows] [oracle]")?;
    let cols: u16 = args.get(2).map_or(Ok(138), |s| s.parse())?;
    let rows: u16 = args.get(3).map_or(Ok(64), |s| s.parse())?;
    let bytes = fs::read(&stream)?;
    let mut term = Terminal::new(cols, rows)?;
    let t0 = std::time::Instant::now();
    for chunk in bytes.chunks(64 * 1024) {
        term.write(chunk);
    }
    let fed = t0.elapsed();
    let t1 = std::time::Instant::now();
    let text = term.text()?;
    let formatted = t1.elapsed();
    eprintln!(
        "fed {} bytes in {:?} ({:.1} MB/s); formatted {} bytes of text in {:?}",
        bytes.len(),
        fed,
        bytes.len() as f64 / fed.as_secs_f64() / 1e6,
        text.len(),
        formatted
    );

    let Some(oracle) = args.get(4) else {
        print!("{text}");
        return Ok(());
    };
    if oracle == "rows" {
        for line in term.rows(cols) {
            println!("{line}");
        }
        return Ok(());
    }
    let expected = fs::read_to_string(oracle)?;
    let got: Vec<&str> = text
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .collect();
    let want: Vec<&str> = expected
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .collect();
    let mut i = 0;
    let mut first_diff = None;
    while i < got.len() && i < want.len() {
        if got[i] != want[i] {
            first_diff = Some(i);
            break;
        }
        i += 1;
    }
    println!(
        "extracted lines {}  oracle lines {}  matching prefix {}",
        got.len(),
        want.len(),
        i
    );
    if let Some(d) = first_diff {
        println!(
            "first difference at line {d}:\n  got:  {:?}\n  want: {:?}",
            got[d], want[d]
        );
    } else if got.len() == want.len() {
        println!("IDENTICAL");
    } else {
        println!("one side has extra lines; extracted tail: {:?}", got.last());
    }
    Ok(())
}
