//! [`Render`] over libghostty-vt's C ABI.

use crate::{Checkpoint, Error, Kind, Render, Text};

#[allow(
    non_upper_case_globals,
    non_camel_case_types,
    non_snake_case,
    dead_code,
    unsafe_op_in_unsafe_fn,
    clippy::all,
    clippy::pedantic
)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

/// Bytes fed between harvests. Each newline can push one row into
/// scrollback, and scrollback is harvested and cleared after every slice,
/// so this bounds the emulator's memory.
const SLICE: usize = 4096;
/// The maximum emulator grid and the maximum uncommitted wrapped line.
const MAX_CELLS: u32 = 1 << 20;
const MAX_CARRY: usize = 64 << 10;
/// The longest unfinished escape sequence kept so that a checkpoint can carry it.
static MAX_CONTINUATION: usize = 1 << 20;
/// Leaving the alternate screen: DECSET 1049, 1047, and 47 resets.
const ALT_LEAVE: [&[u8]; 3] = [b"\x1b[?1049l", b"\x1b[?1047l", b"\x1b[?47l"];
/// CAN aborts any sequence in progress, so a stream cut mid-sequence can be
/// followed by our own; then back to the primary screen.
const CANCEL_TO_PRIMARY: &[u8] = b"\x18\x1b[?1049l";

pub struct Ghostty {
    term: ffi::GhosttyTerminal,
    cols: u16,
    /// The start of a line whose last harvested row soft-wrapped into the
    /// screen: it is joined to the next text instead of standing alone.
    carry: String,
    alt_tail: Vec<u8>,
}

// SAFETY: the handle is owned and used from one thread at a time.
unsafe impl Send for Ghostty {}

fn check(call: &'static str, code: ffi::GhosttyResult) -> Result<(), Error> {
    if code == ffi::GHOSTTY_SUCCESS {
        Ok(())
    } else {
        Err(Error::Ghostty { call, code })
    }
}

/// Check the screen allocation before creating or resizing the emulator.
fn grid_size(cols: u16, rows: u16) -> Result<(u16, u16), Error> {
    let (cols, rows) = (cols.max(1), rows.max(1));
    if u32::from(cols) * u32::from(rows) > MAX_CELLS {
        return Err(Error::GridLimit {
            cols,
            rows,
            max_cells: MAX_CELLS,
        });
    }
    Ok((cols, rows))
}

impl Ghostty {
    pub fn new(cols: u16, rows: u16) -> Result<Ghostty, Error> {
        let (cols, rows) = grid_size(cols, rows)?;
        let mut term: ffi::GhosttyTerminal = std::ptr::null_mut();
        // SAFETY: NULL selects the default allocator; term is a valid out
        // pointer.
        check("ghostty_terminal_new", unsafe {
            ffi::ghostty_terminal_new(std::ptr::null(), &mut term, cols, rows)
        })?;
        let g = Ghostty {
            term,
            cols,
            carry: String::new(),
            alt_tail: Vec::new(),
        };
        g.lift_scrollback_limits()?;
        // SAFETY: valid handle; CONTINUATION_MAX_BYTES takes a size_t pointer.
        check("ghostty_terminal_set", unsafe {
            ffi::ghostty_terminal_set(
                g.term,
                ffi::GHOSTTY_TERMINAL_OPT_CONTINUATION_MAX_BYTES,
                (&raw const MAX_CONTINUATION).cast(),
            )
        })?;

        // Set the reset default too. Applications can still disable grapheme
        // mode via DECRST until the next full terminal reset (RIS).
        let graphemes = ffi::GhosttyTerminalModeConfig {
            mode: 2027,
            value: true,
        };

        // SAFETY: MODE_DEFAULT copies this mode configuration on the call.
        check("ghostty_terminal_set", unsafe {
            ffi::ghostty_terminal_set(
                g.term,
                ffi::GHOSTTY_TERMINAL_OPT_MODE_DEFAULT,
                (&raw const graphemes).cast(),
            )
        })?;
        Ok(g)
    }

    /// Scrollback is harvested and cleared after every slice, so no limit may
    /// evict a row before it is read.
    fn lift_scrollback_limits(&self) -> Result<(), Error> {
        for opt in [
            ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES,
            ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES,
        ] {
            // SAFETY: valid handle; NULL clears the limit.
            check("ghostty_terminal_set", unsafe {
                ffi::ghostty_terminal_set(self.term, opt, std::ptr::null())
            })?;
        }
        Ok(())
    }

    /// The emulator `checkpoint` was taken from, to go on where it stood. A state this
    /// library cannot read, from another version of it, gives a fresh emulator showing
    /// the checkpoint's text.
    pub fn restore(checkpoint: &Checkpoint) -> Result<Ghostty, Error> {
        match Ghostty::decode(checkpoint) {
            Ok(g) => Ok(g),
            Err(_) => {
                let mut g = Ghostty::new(checkpoint.cols, checkpoint.rows)?;
                g.write(checkpoint.screen.replace('\n', "\r\n").as_bytes());
                g.alt_tail = checkpoint.pending.clone();
                Ok(g)
            }
        }
    }

    fn decode(checkpoint: &Checkpoint) -> Result<Ghostty, Error> {
        let (cols, rows) = grid_size(checkpoint.cols, checkpoint.rows)?;
        let state = &checkpoint.state;
        let mut decoder: ffi::GhosttySnapshotDecoder = std::ptr::null_mut();
        // SAFETY: NULL selects the default allocator; the bytes outlive the decoder, freed
        // below.
        check("ghostty_snapshot_decoder_new_buf", unsafe {
            ffi::ghostty_snapshot_decoder_new_buf(
                std::ptr::null(),
                &mut decoder,
                state.as_ptr(),
                state.len(),
            )
        })?;
        let mut term: ffi::GhosttyTerminal = std::ptr::null_mut();
        let retain = true;
        // SAFETY: a valid decoder, options of the types the header gives, and a valid out
        // pointer. The decoder is freed once and does not own the terminal.
        let decoded = unsafe {
            let decoded = check(
                "ghostty_snapshot_decoder_set",
                ffi::ghostty_snapshot_decoder_set(
                    decoder,
                    ffi::GHOSTTY_SNAPSHOT_DECODER_OPT_MAX_CONTINUATION_BYTES,
                    (&raw const MAX_CONTINUATION).cast(),
                ),
            )
            .and_then(|()| {
                check(
                    "ghostty_snapshot_decoder_set",
                    ffi::ghostty_snapshot_decoder_set(
                        decoder,
                        ffi::GHOSTTY_SNAPSHOT_DECODER_OPT_RETAIN_CONTINUATION,
                        (&raw const retain).cast(),
                    ),
                )
            })
            .and_then(|()| {
                check(
                    "ghostty_snapshot_decoder_decode",
                    ffi::ghostty_snapshot_decoder_decode(decoder, &mut term),
                )
            });
            ffi::ghostty_snapshot_decoder_free(decoder);
            decoded
        };
        decoded?;
        let g = Ghostty {
            term,
            cols,
            carry: checkpoint.carry.clone(),
            alt_tail: checkpoint.pending.clone(),
        };
        g.lift_scrollback_limits()?;
        // SAFETY: COLS and ROWS write a uint16_t.
        let size: (u16, u16) = unsafe {
            (
                g.get(ffi::GHOSTTY_TERMINAL_DATA_COLS)?,
                g.get(ffi::GHOSTTY_TERMINAL_DATA_ROWS)?,
            )
        };
        if size != (cols, rows) {
            return Err(Error::Checkpoint);
        }
        Ok(g)
    }

    /// The emulator's whole state, in the library's own form.
    fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        // SAFETY: valid handle and out pointers; NULL selects the default allocator.
        check("ghostty_snapshot_encode_alloc", unsafe {
            ffi::ghostty_snapshot_encode_alloc(self.term, std::ptr::null(), &mut ptr, &mut len)
        })?;
        if ptr.is_null() {
            return Ok(Vec::new());
        }
        // SAFETY: the library returned a buffer of len bytes, freed with the same (default)
        // allocator.
        unsafe {
            let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
            ffi::ghostty_free(std::ptr::null(), ptr.cast(), len);
            Ok(bytes)
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        // SAFETY: valid handle; the slice is valid for its length.
        unsafe { ffi::ghostty_terminal_vt_write(self.term, bytes.as_ptr(), bytes.len()) }
    }

    /// # Safety
    /// `T` must be the output type the header documents for `data`.
    unsafe fn get<T: Default>(&self, data: ffi::GhosttyTerminalData) -> Result<T, Error> {
        let mut v = T::default();
        // SAFETY: valid handle; the caller guarantees `T`.
        check("ghostty_terminal_get", unsafe {
            ffi::ghostty_terminal_get(self.term, data, (&raw mut v).cast())
        })?;
        Ok(v)
    }

    fn on_alternate(&self) -> Result<bool, Error> {
        // SAFETY: ACTIVE_SCREEN writes a GhosttyTerminalScreen.
        let screen: ffi::GhosttyTerminalScreen =
            unsafe { self.get(ffi::GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN)? };
        Ok(screen == ffi::GHOSTTY_TERMINAL_SCREEN_ALTERNATE)
    }

    /// Rows that scrolled off the primary screen since the last harvest,
    /// then erased out of band (never by writing into the stream, which may
    /// be mid-sequence).
    fn harvest(&mut self, out: &mut Vec<Text>) -> Result<(), Error> {
        // SAFETY: SCROLLBACK_ROWS writes a size_t.
        let rows: usize = unsafe { self.get(ffi::GHOSTTY_TERMINAL_DATA_SCROLLBACK_ROWS)? };
        if rows == 0 || self.on_alternate()? {
            return Ok(());
        }
        let last = u32::try_from(rows - 1).unwrap_or(u32::MAX);
        let start = self.grid_ref(ffi::GHOSTTY_POINT_TAG_HISTORY, 0, 0)?;
        let end = self.grid_ref(ffi::GHOSTTY_POINT_TAG_HISTORY, self.cols - 1, last)?;
        let wrapped = row_wraps(&end);
        let selection = ffi::GhosttySelection {
            size: size_of::<ffi::GhosttySelection>(),
            start,
            end,
            rectangle: false,
        };
        let mut text = if self.carry.is_empty() {
            self.format(Some(&selection), false)?
        } else {
            let mut text = std::mem::take(&mut self.carry);
            text.push_str(&self.format(Some(&selection), false)?);
            text
        };
        self.clear_scrollback()?;
        if wrapped {
            // The last line goes on in the screen: hold it back, spaces and
            // all, for whatever text comes next.
            let at = text.rfind('\n').map_or(0, |i| i + 1);
            self.carry = text.split_off(at);
        }
        push(out, Kind::Committed, &text);
        // A single wrapped logical line can be longer than any screen. Commit it in
        // fixed-size pieces while retaining the live tail for the next harvest.
        while self.carry.len() > MAX_CARRY {
            let mut boundary = MAX_CARRY;
            while !self.carry.is_char_boundary(boundary) {
                boundary -= 1;
            }
            // These are interior bytes of a logical line, so retain spaces
            // at the cut. Completed lines still use the normal trimming.
            out.push(Text {
                kind: Kind::Committed,
                text: self.carry.drain(..boundary).collect(),
            });
        }
        Ok(())
    }

    fn clear_scrollback(&mut self) -> Result<(), Error> {
        let zero: usize = 0;
        // SAFETY: valid handle; MAX_BYTES takes a size_t pointer, 0 erases
        // the history and NULL lifts the limit again.
        check("ghostty_terminal_set", unsafe {
            ffi::ghostty_terminal_set(
                self.term,
                ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES,
                (&raw const zero).cast(),
            )
        })?;
        check("ghostty_terminal_set", unsafe {
            ffi::ghostty_terminal_set(
                self.term,
                ffi::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES,
                std::ptr::null(),
            )
        })
    }

    fn grid_ref(
        &self,
        tag: ffi::GhosttyPointTag,
        x: u16,
        y: u32,
    ) -> Result<ffi::GhosttyGridRef, Error> {
        // SAFETY: GhosttyPoint is plain data; zeroed is a valid value.
        let mut point: ffi::GhosttyPoint = unsafe { std::mem::zeroed() };
        point.tag = tag;
        point.value.coordinate.x = x;
        point.value.coordinate.y = y;
        // SAFETY: as above.
        let mut gref: ffi::GhosttyGridRef = unsafe { std::mem::zeroed() };
        gref.size = size_of::<ffi::GhosttyGridRef>();
        // SAFETY: valid handle and out pointer.
        check("ghostty_terminal_grid_ref", unsafe {
            ffi::ghostty_terminal_grid_ref(self.term, point, &mut gref)
        })?;
        Ok(gref)
    }

    /// The logical line the cursor is on, with only the first `cells` of the cursor's own
    /// row; `None` on the alternate screen.
    fn line_through(&self, cells: u16) -> Result<Option<String>, Error> {
        if self.on_alternate()? {
            return Ok(None);
        }
        // SAFETY: CURSOR_Y writes a uint16_t.
        let y: u16 = unsafe { self.get(ffi::GHOSTTY_TERMINAL_DATA_CURSOR_Y)? };
        let active = ffi::GHOSTTY_POINT_TAG_ACTIVE;
        let mut top = u32::from(y);
        while top > 0 && row_wraps(&self.grid_ref(active, 0, top - 1)?) {
            top -= 1;
        }
        let end = match cells.checked_sub(1) {
            Some(last) => self.grid_ref(active, last, u32::from(y))?,
            None if top < u32::from(y) => {
                let above = u32::from(y) - 1;
                let last = self.grid_ref(active, self.cols - 1, above)?;
                // The formatter follows this blank to the wide cell on the cursor's row.
                if wide_did_not_fit(&last) {
                    self.grid_ref(active, self.cols - 2, above)?
                } else {
                    last
                }
            }
            None => return Ok(Some(String::new())),
        };
        let selection = ffi::GhosttySelection {
            size: size_of::<ffi::GhosttySelection>(),
            start: self.grid_ref(active, 0, top)?,
            end,
            rectangle: false,
        };
        let mut text = self.format(Some(&selection), true)?;
        text.truncate(text.trim_end().len());
        Ok(Some(text))
    }

    /// Plain text of the active screen (scrollback included), or of a
    /// selection in it, trailing blanks trimmed per line when `trim`.
    fn format(
        &self,
        selection: Option<&ffi::GhosttySelection>,
        trim: bool,
    ) -> Result<String, Error> {
        // SAFETY: plain C struct; zeroed then filled as the header requires.
        let mut opts: ffi::GhosttyFormatterTerminalOptions = unsafe { std::mem::zeroed() };
        opts.size = size_of::<ffi::GhosttyFormatterTerminalOptions>();
        opts.emit = ffi::GHOSTTY_FORMATTER_FORMAT_PLAIN;
        opts.unwrap = true;
        opts.trim = trim;
        opts.extra.size = size_of::<ffi::GhosttyFormatterTerminalExtra>();
        opts.extra.screen.size = size_of::<ffi::GhosttyFormatterScreenExtra>();
        opts.selection = selection.map_or(std::ptr::null(), std::ptr::from_ref);
        let mut f: ffi::GhosttyFormatter = std::ptr::null_mut();
        // SAFETY: the terminal outlives the formatter, freed below.
        check("ghostty_formatter_terminal_new", unsafe {
            ffi::ghostty_formatter_terminal_new(std::ptr::null(), &mut f, self.term, opts)
        })?;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        // SAFETY: valid formatter and out pointers.
        let result =
            unsafe { ffi::ghostty_formatter_format_alloc(f, std::ptr::null(), &mut ptr, &mut len) };
        let text = check("ghostty_formatter_format_alloc", result).map(|()| {
            if ptr.is_null() {
                return String::new();
            }
            // SAFETY: the library returned a buffer of len bytes, freed with
            // the same (default) allocator.
            let text = String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
                .into_owned();
            unsafe { ffi::ghostty_free(std::ptr::null(), ptr.cast(), len) };
            text
        });
        // SAFETY: f came from ghostty_formatter_terminal_new, freed once.
        unsafe { ffi::ghostty_formatter_free(f) };
        text
    }
}

/// Whether the row under `gref` soft-wraps into the next.
fn row_wraps(gref: &ffi::GhosttyGridRef) -> bool {
    let mut row: ffi::GhosttyRow = 0;
    let mut wrap = false;
    // SAFETY: gref is fresh (no terminal call since it was taken); WRAP
    // writes a bool.
    unsafe {
        ffi::ghostty_grid_ref_row(gref, &mut row) == ffi::GHOSTTY_SUCCESS
            && ffi::ghostty_row_get(row, ffi::GHOSTTY_ROW_DATA_WRAP, (&raw mut wrap).cast())
                == ffi::GHOSTTY_SUCCESS
            && wrap
    }
}

/// Whether the cell is the blank a wide character left at a row's end when it did not fit.
fn wide_did_not_fit(gref: &ffi::GhosttyGridRef) -> bool {
    let mut cell: ffi::GhosttyCell = 0;
    let mut wide: ffi::GhosttyCellWide = 0;
    // SAFETY: gref is fresh (no terminal call since it was taken); WIDE writes a
    // GhosttyCellWide.
    unsafe {
        ffi::ghostty_grid_ref_cell(gref, &mut cell) == ffi::GHOSTTY_SUCCESS
            && ffi::ghostty_cell_get(cell, ffi::GHOSTTY_CELL_DATA_WIDE, (&raw mut wide).cast())
                == ffi::GHOSTTY_SUCCESS
            && wide == ffi::GHOSTTY_CELL_WIDE_SPACER_HEAD
    }
}

/// Trailing blanks off every line, blank tail lines dropped.
fn push(out: &mut Vec<Text>, kind: Kind, text: &str) {
    let mut joined = String::with_capacity(text.len());
    for (i, line) in text.lines().enumerate() {
        if i > 0 {
            joined.push('\n');
        }
        joined.push_str(line.trim_end());
    }
    let trimmed_len = joined.trim_end_matches('\n').len();
    joined.truncate(trimmed_len);
    if !joined.trim().is_empty() {
        out.push(Text { kind, text: joined });
    }
}

/// The earliest alternate-screen leave sequence in `bytes`.
fn alt_leave(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while let Some(rel) = bytes[i..].iter().position(|&b| b == b'\x1b') {
        let at = i + rel;
        let rest = &bytes[at..];
        if ALT_LEAVE.iter().any(|seq| rest.starts_with(seq)) {
            return Some(at);
        }
        i = at + 1;
    }
    None
}

impl Render for Ghostty {
    fn feed(&mut self, bytes: &[u8], out: &mut Vec<Text>) -> Result<(), Error> {
        let joined;
        let mut bytes = if self.alt_tail.is_empty() {
            bytes
        } else {
            joined = [self.alt_tail.as_slice(), bytes].concat();
            self.alt_tail.clear();
            &joined
        };
        // Hold an incomplete leave until we can snapshot before writing it.
        let tail_start = bytes.len().saturating_sub(ALT_LEAVE[0].len() - 1);
        if let Some(at) = bytes[tail_start..].iter().rposition(|&b| b == b'\x1b') {
            let (head, tail) = bytes.split_at(tail_start + at);
            if ALT_LEAVE
                .iter()
                .any(|seq| tail.len() < seq.len() && seq.starts_with(tail))
            {
                self.alt_tail.extend_from_slice(tail);
                bytes = head;
            }
        }
        while !bytes.is_empty() {
            let mut n = bytes.len().min(SLICE);
            match alt_leave(&bytes[..bytes.len().min(SLICE + ALT_LEAVE[0].len())]) {
                Some(0) => {
                    if self.on_alternate()? {
                        let text = self.format(None, true)?;
                        push(out, Kind::AlternateScreen, &text);
                    }
                    n = ALT_LEAVE
                        .iter()
                        .find(|s| bytes.starts_with(s))
                        .map_or(1, |s| s.len());
                }
                Some(at) => n = n.min(at),
                None => {}
            }
            self.write(&bytes[..n]);
            self.harvest(out)?;
            bytes = &bytes[n..];
        }
        Ok(())
    }

    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), Error> {
        let (cols, rows) = grid_size(cols, rows)?;
        // SAFETY: valid handle.
        check("ghostty_terminal_resize", unsafe {
            ffi::ghostty_terminal_resize(self.term, cols, rows, 1, 1)
        })?;
        self.cols = cols;
        Ok(())
    }

    fn cursor_line(&self) -> Result<Option<String>, Error> {
        self.line_through(self.cols)
    }

    fn line_before_cursor(&self) -> Result<Option<String>, Error> {
        // SAFETY: CURSOR_X writes a uint16_t.
        let x: u16 = unsafe { self.get(ffi::GHOSTTY_TERMINAL_DATA_CURSOR_X)? };
        // SAFETY: CURSOR_PENDING_WRAP writes a bool.
        let row_full: bool = unsafe { self.get(ffi::GHOSTTY_TERMINAL_DATA_CURSOR_PENDING_WRAP)? };
        self.line_through(if row_full { self.cols } else { x })
    }

    fn on_alternate(&self) -> Result<bool, Error> {
        Ghostty::on_alternate(self)
    }

    fn finish(&mut self, out: &mut Vec<Text>) -> Result<(), Error> {
        if !self.alt_tail.is_empty() {
            let tail = std::mem::take(&mut self.alt_tail);
            self.write(&tail);
        }
        if self.on_alternate()? {
            let text = self.format(None, true)?;
            push(out, Kind::AlternateScreen, &text);
            // The primary screen and its unharvested rows are still there.
            self.write(CANCEL_TO_PRIMARY);
        }
        self.harvest(out)?;
        let text = if self.carry.is_empty() {
            self.format(None, false)?
        } else {
            let mut text = std::mem::take(&mut self.carry);
            text.push_str(&self.format(None, false)?);
            text
        };
        push(out, Kind::Screen, &text);
        Ok(())
    }

    fn peek(&mut self, out: &mut Vec<Text>) -> Result<Vec<Text>, Error> {
        let mut now = Vec::new();
        if self.on_alternate()? {
            push(&mut now, Kind::AlternateScreen, &self.format(None, true)?);
            return Ok(now);
        }
        self.harvest(out)?;
        let text = if self.carry.is_empty() {
            self.format(None, false)?
        } else {
            let mut text = self.carry.clone();
            text.push_str(&self.format(None, false)?);
            text
        };
        push(&mut now, Kind::Screen, &text);
        Ok(now)
    }

    fn checkpoint(&mut self, out: &mut Vec<Text>) -> Result<Checkpoint, Error> {
        // On the primary screen this leaves no scrollback to carry.
        self.harvest(out)?;
        // SAFETY: ROWS writes a uint16_t.
        let rows = unsafe { self.get(ffi::GHOSTTY_TERMINAL_DATA_ROWS)? };
        let mut checkpoint = Checkpoint {
            cols: self.cols,
            rows,
            // An unfinished sequence over the limit cannot be encoded: the text stands alone.
            state: self.encode().unwrap_or_default(),
            carry: self.carry.clone(),
            pending: self.alt_tail.clone(),
            screen: String::new(),
        };
        // Finishing a copy reads the primary screen under an alternate one, and shows that
        // the state can be read back.
        let shown = match Ghostty::decode(&checkpoint) {
            Ok(mut copy) => {
                let mut shown = Vec::new();
                copy.finish(&mut shown)?;
                shown.retain(|text| text.kind != Kind::AlternateScreen);
                shown
            }
            Err(_) => {
                checkpoint.state.clear();
                if self.on_alternate()? {
                    Vec::new()
                } else {
                    self.peek(out)?
                }
            }
        };
        checkpoint.screen = shown
            .into_iter()
            .map(|text| text.text)
            .collect::<Vec<_>>()
            .join("\n");
        Ok(checkpoint)
    }
}

impl Drop for Ghostty {
    fn drop(&mut self) {
        // SAFETY: handle from ghostty_terminal_new, freed once.
        unsafe { ffi::ghostty_terminal_free(self.term) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_over_budget_grid_is_refused_before_ffi() {
        assert!(matches!(
            grid_size(u16::MAX, u16::MAX),
            Err(Error::GridLimit { .. })
        ));
        assert!(matches!(
            Ghostty::new(1025, 1024),
            Err(Error::GridLimit { .. })
        ));
        let mut renderer = Ghostty::new(80, 24).expect("terminal");
        assert!(matches!(
            renderer.resize(1025, 1024),
            Err(Error::GridLimit { .. })
        ));
        renderer
            .feed(b"still usable", &mut Vec::new())
            .expect("valid screen remains");
    }

    #[test]
    fn grid_size_clamps_each_zero_dimension_and_accepts_the_limit() {
        assert_eq!(grid_size(0, 80).expect("one column"), (1, 80));
        assert_eq!(grid_size(24, 0).expect("one row"), (24, 1));
        assert_eq!(grid_size(1024, 1024).expect("grid at limit"), (1024, 1024));
    }

    #[test]
    fn ghostty_error_codes_keep_the_call_and_result() {
        let code = ffi::GHOSTTY_INVALID_VALUE;
        assert!(matches!(
            check("formatter", code),
            Err(Error::Ghostty { call: "formatter", code: result }) if result == code
        ));
    }

    #[test]
    fn dropping_a_terminal_releases_its_ffi_allocations() {
        use std::alloc::{Layout, alloc, dealloc};
        use std::cell::Cell;
        use std::ffi::c_void;

        unsafe extern "C" fn allocate(
            context: *mut c_void,
            bytes: usize,
            alignment_log2: u8,
            _return_address: usize,
        ) -> *mut c_void {
            // The linked Ghostty Zig allocator adapter passes the alignment exponent.
            let layout = Layout::from_size_align(bytes, 1 << alignment_log2).expect("FFI layout");
            // SAFETY: Ghostty supplies a nonzero allocation and the live test counter.
            let ptr = unsafe { alloc(layout) };
            if !ptr.is_null() {
                let live = unsafe { &*context.cast::<Cell<usize>>() };
                live.set(live.get() + 1);
            }
            ptr.cast()
        }

        unsafe extern "C" fn release(
            context: *mut c_void,
            memory: *mut c_void,
            bytes: usize,
            alignment_log2: u8,
            _return_address: usize,
        ) {
            let layout = Layout::from_size_align(bytes, 1 << alignment_log2).expect("FFI layout");
            // SAFETY: Ghostty returns the original memory and layout for deallocation.
            let live = unsafe { &*context.cast::<Cell<usize>>() };
            live.set(live.get() - 1);
            unsafe { dealloc(memory.cast(), layout) };
        }

        extern "C" fn cannot_resize(
            _: *mut c_void,
            _: *mut c_void,
            _: usize,
            _: u8,
            _: usize,
            _: usize,
        ) -> bool {
            false
        }

        extern "C" fn cannot_remap(
            _: *mut c_void,
            _: *mut c_void,
            _: usize,
            _: u8,
            _: usize,
            _: usize,
        ) -> *mut c_void {
            std::ptr::null_mut()
        }

        let mut live = Cell::new(0usize);
        let vtable = ffi::GhosttyAllocatorVtable {
            alloc: Some(allocate),
            resize: Some(cannot_resize),
            remap: Some(cannot_remap),
            free: Some(release),
        };
        let allocator = ffi::GhosttyAllocator {
            ctx: (&raw mut live).cast(),
            vtable: &raw const vtable,
        };
        let mut term = std::ptr::null_mut();
        // SAFETY: the allocator, callbacks, and counter outlive this terminal.
        let result = unsafe { ffi::ghostty_terminal_new(&allocator, &mut term, 1, 1) };
        assert_eq!(result, ffi::GHOSTTY_SUCCESS);
        assert!(live.get() > 0);
        drop(Ghostty {
            term,
            cols: 1,
            carry: String::new(),
            alt_tail: Vec::new(),
        });
        assert_eq!(live.get(), 0);
    }

    #[test]
    fn the_cursor_on_an_empty_first_row_has_no_text() {
        let renderer = Ghostty::new(1, 1).expect("terminal");
        assert_eq!(
            renderer.cursor_line().expect("first row"),
            Some(String::new())
        );
    }

    #[test]
    fn a_wrapped_line_at_the_carry_limit_is_not_committed_early() {
        let mut renderer = Ghostty::new(64, 2).expect("terminal");
        let mut text = Vec::new();
        renderer
            .feed(&vec![b'x'; MAX_CARRY + 65], &mut text)
            .expect("carry exactly at the limit");
        assert!(text.is_empty());
        assert_eq!(renderer.carry.len(), MAX_CARRY);
    }

    #[test]
    fn a_wrapped_line_keeps_its_text_with_bounded_uncommitted_carry() {
        let mut renderer = Ghostty::new(80, 4).expect("terminal");
        let mut line = "x".repeat(MAX_CARRY - 1);
        line.push_str("  ");
        line.push_str(&"x".repeat(MAX_CARRY - 2));
        line.push('é');
        line.push_str(&"x".repeat(SLICE));
        let mut text = Vec::new();
        renderer
            .feed(line.as_bytes(), &mut text)
            .expect("write long line");
        assert!(renderer.carry.len() <= MAX_CARRY);
        assert!(text.len() >= 2);
        assert!(text.iter().all(|fragment| fragment.text.len() <= MAX_CARRY));
        renderer.finish(&mut text).expect("finish long line");
        let rendered = text
            .into_iter()
            .map(|record| record.text)
            .collect::<String>();
        assert_eq!(rendered.get(MAX_CARRY - 2..MAX_CARRY + 2), Some("x  x"));
        assert!(rendered == line, "wrapped line must be preserved");
    }

    #[test]
    fn alternate_screen_leave_is_published_during_the_feed_that_completes_it() {
        let mut renderer = Ghostty::new(40, 2).expect("terminal");
        let mut out = Vec::new();
        renderer
            .feed(b"\x1b[?1049hfirst editor contents\x1b[?", &mut out)
            .expect("begin split leave");
        assert!(out.is_empty());
        renderer.feed(b"1049l", &mut out).expect("complete leave");
        assert_eq!(all(&out, Kind::AlternateScreen), "first editor contents");

        out.clear();
        renderer
            .feed(b"\x1b[?47h\x1b[2J\x1b[Hsecond editor", &mut out)
            .expect("enter alternate");
        renderer.feed(b"\x1b[?47l", &mut out).expect("short leave");
        assert_eq!(all(&out, Kind::AlternateScreen), "second editor");
    }

    #[test]
    fn alternate_screen_leave_can_straddle_an_internal_write_boundary() {
        let mut renderer = Ghostty::new(40, 2).expect("terminal");
        let mut out = Vec::new();
        renderer
            .feed(b"\x1b[?1049heditor", &mut out)
            .expect("enter alternate");
        let mut input = vec![b'\x07'; SLICE - 4];
        input.extend_from_slice(b"\x1b[?1049l");
        renderer.feed(&input, &mut out).expect("leave");
        assert_eq!(all(&out, Kind::AlternateScreen), "editor");
    }

    #[test]
    fn completed_escapes_apply_immediately_and_finish_consumes_a_partial_leave() {
        let mut renderer = Ghostty::new(40, 2).expect("terminal");
        let mut out = Vec::new();
        renderer.feed(b"text", &mut out).expect("add text");
        renderer.feed(b"\x1b[2J", &mut out).expect("clear");
        assert!(renderer.peek(&mut out).expect("empty screen").is_empty());
        renderer.feed(b"\x1b[?", &mut out).expect("partial leave");
        assert!(!renderer.alt_tail.is_empty());
        renderer.finish(&mut out).expect("finish");
        assert!(renderer.alt_tail.is_empty());
    }

    fn render(cols: u16, rows: u16, bytes: &[u8]) -> Vec<Text> {
        let mut g = Ghostty::new(cols, rows).expect("new");
        let mut out = Vec::new();
        g.feed(bytes, &mut out).expect("feed");
        g.finish(&mut out).expect("finish");
        out
    }

    fn all(out: &[Text], kind: Kind) -> String {
        out.iter()
            .filter(|t| t.kind == kind)
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn editing_preserves_columns_after_split_graphemes() {
        for (glyph, over, expected) in [
            ("e\u{301}", "\u{8}X", "X"),
            ("界A", "\r12", "12A"),
            ("👩‍💻Q", "\r12", "12Q"),
            ("❤️Q", "\r12", "12Q"),
            ("🇯🇵Q", "\r12", "12Q"),
            ("👍🏽Q", "\r12", "12Q"),
            ("\x1b[?2027l👩‍💻Q", "\r12", "12💻Q"),
            ("\x1b[?2027l\x1bc👩‍💻Q", "\r12", "12Q"),
        ] {
            let mut terminal = Ghostty::new(80, 24).expect("terminal");
            let mut out = Vec::new();
            for byte in glyph.bytes().chain(over.bytes()) {
                terminal
                    .feed(&[byte], &mut out)
                    .expect("one byte per frame");
            }
            terminal.finish(&mut out).expect("finish");
            assert_eq!(all(&out, Kind::Screen), expected, "{glyph:?}");
        }
    }

    #[test]
    fn a_peek_shows_the_screen_and_the_stream_goes_on() {
        let mut g = Ghostty::new(20, 3).expect("new");
        let mut out = Vec::new();
        g.feed(b"one\r\ntwo\r\nthree\r\nfour", &mut out)
            .expect("feed");
        let now = g.peek(&mut out).expect("peek");
        assert_eq!(now.len(), 1);
        assert_eq!(now[0].kind, Kind::Screen);
        assert!(now[0].text.contains("four"), "{:?}", now[0].text);
        // Peeking again changes nothing, and the end still has it all.
        let mut again = Vec::new();
        assert_eq!(g.peek(&mut again).expect("again"), now);
        assert!(again.is_empty());
        g.feed(b"\r\nfive", &mut out).expect("more");
        g.finish(&mut out).expect("finish");
        let all: String = out
            .iter()
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for w in ["one", "two", "three", "four", "five"] {
            assert_eq!(all.matches(w).count(), 1, "{w} in {all:?}");
        }
    }

    #[test]
    fn lines_that_scroll_off_are_committed_once_and_the_rest_is_the_screen() {
        let bytes: Vec<u8> = (1..=10)
            .flat_map(|i| format!("line {i}\r\n").into_bytes())
            .collect();
        let out = render(20, 4, &bytes);
        let committed = all(&out, Kind::Committed);
        let want: Vec<String> = (1..=7).map(|i| format!("line {i}")).collect();
        assert_eq!(committed, want.join("\n"));
        assert_eq!(all(&out, Kind::Screen), "line 8\nline 9\nline 10");
    }

    #[test]
    fn a_long_stream_commits_every_line_in_order() {
        let bytes: Vec<u8> = (0..20_000)
            .flat_map(|i| format!("{i}\r\n").into_bytes())
            .collect();
        let out = render(80, 24, &bytes);
        let mut text = all(&out, Kind::Committed);
        text.push('\n');
        text.push_str(&all(&out, Kind::Screen));
        let got: Vec<&str> = text.lines().collect();
        let want: Vec<String> = (0..20_000).map(|i| i.to_string()).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_progress_bar_leaves_only_its_last_state() {
        let out = render(40, 5, b"10%\r50%\r100%\r\ndone\r\n");
        assert_eq!(all(&out, Kind::Screen), "100%\ndone");
    }

    #[test]
    fn the_alternate_screen_is_snapshotted_before_it_is_left() {
        let out = render(
            40,
            5,
            b"before\r\n\x1b[?1049h\x1b[2J\x1b[Hin the editor\x1b[?1049lafter\r\n",
        );
        assert_eq!(all(&out, Kind::AlternateScreen), "in the editor");
        assert_eq!(all(&out, Kind::Screen), "before\nafter");
    }

    #[test]
    fn an_alternate_screen_close_can_span_any_feed_boundary() {
        let mut g = Ghostty::new(40, 5).expect("new");
        let mut out = Vec::new();
        g.feed(b"before\r\n\x1b[?1049h\x1b[2J\x1b[Hin the editor", &mut out)
            .expect("enter");
        for byte in b"\x1b[?1049l" {
            g.feed(std::slice::from_ref(byte), &mut out).expect("leave");
        }
        g.feed(b"after\r\n", &mut out).expect("feed primary");
        g.finish(&mut out).expect("finish");
        assert_eq!(all(&out, Kind::AlternateScreen), "in the editor");
        assert_eq!(all(&out, Kind::Screen), "before\nafter");
    }

    /// All text, kinds ignored, in order.
    fn joined(out: &[Text]) -> String {
        out.iter()
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn splitting_the_stream_anywhere_changes_nothing() {
        // Scrolled lines first, so every cut below lands with scrollback
        // to harvest.
        let stream: &[u8] = "l1\r\nl2\r\nl3\r\nl4\r\nplain \x1b[31mred\x1b[0m é ✓\r\n\x1b]0;title\x07after title\r\n\
            aaaa bbbbb ccccc ddddd eeeee\r\nline\r\nline\r\nline\r\nlast"
            .as_bytes();
        let whole = joined(&render(10, 3, stream));
        assert!(whole.contains("aaaa bbbbb ccccc ddddd eeeee"), "{whole}");
        for cut in 1..stream.len() {
            let mut g = Ghostty::new(10, 3).expect("new");
            let mut out = Vec::new();
            g.feed(&stream[..cut], &mut out).expect("feed");
            g.feed(&stream[cut..], &mut out).expect("feed");
            g.finish(&mut out).expect("finish");
            assert_eq!(joined(&out), whole, "split at byte {cut}");
        }
    }

    #[test]
    fn a_stream_ending_on_the_alternate_screen_keeps_the_primary_text() {
        let mut bytes: Vec<u8> = b"before1\r\nbefore2\r\n".to_vec();
        bytes.extend((1..=5).flat_map(|i| format!("s{i}\r\n").into_bytes()));
        bytes.extend_from_slice(b"\x1b[?1049h\x1b[2J\x1b[Hin vim");
        let out = render(20, 3, &bytes);
        assert_eq!(all(&out, Kind::AlternateScreen), "in vim");
        let primary = format!(
            "{}\n{}",
            all(&out, Kind::Committed),
            all(&out, Kind::Screen)
        );
        for want in ["before1", "before2", "s1", "s5"] {
            assert!(primary.contains(want), "{want} lost: {primary}");
        }
    }

    #[test]
    fn the_cursor_line_joins_soft_wraps() {
        let mut g = Ghostty::new(10, 4).expect("new");
        let mut out = Vec::new();
        g.feed(b"old\r\n$ echo abcdefghij", &mut out).expect("feed");
        assert_eq!(
            g.cursor_line().expect("line").as_deref(),
            Some("$ echo abcdefghij")
        );
        g.feed(b"\x1b[?1049h", &mut out).expect("feed");
        assert_eq!(g.cursor_line().expect("line"), None);
    }

    #[test]
    fn the_line_before_the_cursor_leaves_out_what_a_repaint_has_yet_to_cover() {
        for (stream, want) in [
            ("old\r\n$ ", Some("$")),
            // The first key's echo, then the prompt again over it.
            ("$ f\r$ ", Some("$")),
            ("$ f\r", Some("")),
            // Wrapped, and a prompt of exactly the width.
            ("a long prompt> x\x08", Some("a long prompt>")),
            ("012345678>", Some("012345678>")),
            ("012345678> x\x08\x08", Some("012345678>")),
            // A wide cell last.
            ("$ 界f\x08", Some("$ 界")),
            // At the start of a wrapped row, and one a wide cell that did not fit began.
            ("0123456789x\r", Some("0123456789")),
            ("012345678界\r", Some("012345678")),
            ("\x1b[?1049h$ ", None),
        ] {
            let mut g = Ghostty::new(10, 4).expect("new");
            g.feed(stream.as_bytes(), &mut Vec::new()).expect("feed");
            let line = g.line_before_cursor().expect("line");
            assert_eq!(line.as_deref(), want, "{stream:?}");
        }
    }

    /// Everything a stream shows, when its emulator is replaced at `cut` by one restored
    /// from a checkpoint.
    fn resumed(
        cols: u16,
        rows: u16,
        stream: &[u8],
        cut: usize,
        size: Option<(u16, u16)>,
        through: impl Fn(Checkpoint) -> Checkpoint,
    ) -> (Vec<Text>, Option<String>) {
        let mut out = Vec::new();
        let mut g = Ghostty::new(cols, rows).expect("new");
        g.feed(&stream[..cut], &mut out).expect("feed");
        let checkpoint = through(g.checkpoint(&mut out).expect("checkpoint"));
        drop(g);
        let mut g = Ghostty::restore(&checkpoint).expect("restore");
        if let Some((cols, rows)) = size {
            g.resize(cols, rows).expect("resize");
        }
        g.feed(&stream[cut..], &mut out).expect("feed");
        let line = g.cursor_line().expect("line");
        g.finish(&mut out).expect("finish");
        (out, line)
    }

    #[test]
    fn a_restored_checkpoint_goes_on_as_the_emulator_it_was_taken_from() {
        let streams: &[&[u8]] = &[
            // Wraps, a line of exactly the width, wide cells, clusters, an unfinished title.
            "l1\r\nl2\r\nl3\r\nplain \x1b[31mred\x1b[0m é ✓\r\n\x1b]0;title\x07after\r\n\
             0123456789\r\n0123456789ab\r\n界界界界界界\r\n👩‍💻Q\r12\r\naaaa bbbbb ccccc ddddd eeeee\r\nlast"
                .as_bytes(),
            // The saved cursor, margins, origin mode, insert mode, no wrapping.
            b"one\r\ntwo\x1b7\r\nthree\x1b8 more\r\n\x1b[2;3r\x1b[?6h\x1b[Hin\r\nthe\r\nregion\r\nnow\
              \x1b[?6l\x1b[r\x1b[4;1H\x1b[4habc\rxyz\x1b[4l\r\n\x1b[?7l0123456789abcdef\x1b[?7h\r\nend",
            // Each way onto the alternate screen and back, with the primary under it.
            b"a\r\nb\r\nc\r\nd\r\ne\x1b[?1049h\x1b[2J\x1b[Heditor\r\nx\r\ny\r\nz\r\nw\x1b[?1049l f\r\n\
              \x1b[?1047h\x1b[Hpager\x1b[?1047lg\r\n\x1b[?47h\x1b[Hold\x1b[?47lh\r\ni",
            // Tab stops, line drawing, a style and a link left open.
            b"\x1b[3g\x1b[4G\x1bH\r\tx\r\n\x1b(0lqqk\x1b(B ok\r\n\x1b]8;;http://a/\x1b\\ln\x1b]8;;\x1b\\\r\n\x1b[1mb\r\n\
              c\r\nd\x1b[m\r\ne",
        ];
        for (n, stream) in streams.iter().enumerate() {
            for (cols, rows) in [(10, 4), (7, 2), (40, 12)] {
                for size in [None, Some((13, 5)), Some((5, 3))] {
                    for cut in 0..=stream.len() {
                        let mut want = Vec::new();
                        let mut g = Ghostty::new(cols, rows).expect("new");
                        g.feed(&stream[..cut], &mut want).expect("feed");
                        if let Some((cols, rows)) = size {
                            g.resize(cols, rows).expect("resize");
                        }
                        g.feed(&stream[cut..], &mut want).expect("feed");
                        let line = g.cursor_line().expect("line");
                        g.finish(&mut want).expect("finish");
                        let (got, got_line) = resumed(cols, rows, stream, cut, size, |c| c);
                        assert_eq!(
                            (joined(&got), got_line),
                            (joined(&want), line),
                            "stream {n}, {cols}x{rows}, then {size:?}, cut at {cut}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_checkpoint_from_another_library_version_still_shows_its_text() {
        let stream = b"one\r\ntwo\r\nthree\r\n\x1b[?1049heditor";
        let (out, _) = resumed(20, 10, stream, stream.len(), None, |mut c| {
            assert_eq!(c.screen, "one\ntwo\nthree");
            c.state[8] ^= 0xff;
            c
        });
        assert_eq!(all(&out, Kind::Screen), "one\ntwo\nthree");
    }

    #[test]
    fn a_sequence_too_long_to_carry_leaves_the_text() {
        let mut g = Ghostty::new(20, 4).expect("new");
        let mut out = Vec::new();
        g.feed(b"shown\r\n\x1b]0;", &mut out).expect("feed");
        g.feed(&vec![b'x'; MAX_CONTINUATION + 1], &mut out)
            .expect("feed");
        let checkpoint = g.checkpoint(&mut out).expect("checkpoint");
        assert!(checkpoint.state.is_empty());
        assert_eq!(checkpoint.screen, "shown");
        // The emulator itself is unharmed.
        g.feed(b"\x07more", &mut out).expect("feed");
        g.finish(&mut out).expect("finish");
        assert_eq!(all(&out, Kind::Screen), "shown\nmore");
    }
}
