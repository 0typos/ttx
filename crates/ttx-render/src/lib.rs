//! Rendered text: the lines a human saw, recovered by replaying a
//! terminal's output through a headless emulator (DISCOVERY, rendered text
//! is the search surface; E6).
//!
//! A line is committed when it scrolls off the top of the primary screen:
//! nothing can redraw it after that. Full-screen programs draw on the
//! alternate screen and commit nothing, so the alternate screen is
//! snapshotted as its own text just before the program leaves it (E6
//! policy). At the end of a stream the screen still showing is the last
//! text.
//!
//! The emulator is libghostty-vt (IMPLEMENTATION, technology choices),
//! behind [`Render`] so ingest does not depend on it.

mod ghostty;

pub use ghostty::Ghostty;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Lines that scrolled off the primary screen, including fragments of overlong lines.
    Committed,
    /// The alternate screen just before a program left it.
    AlternateScreen,
    /// What the screen showed when the stream ended.
    Screen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub kind: Kind,
    /// Lines joined by `\n`, soft wraps unwrapped, trailing blanks trimmed.
    /// A fragment of an overlong line retains its whitespace at the split.
    pub text: String,
}

/// An emulator's state between two bytes of its stream, from which [`Ghostty::restore`]
/// goes on. The text beside it outlives a library that no longer reads `state`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Checkpoint {
    pub cols: u16,

    pub rows: u16,

    /// The library's own form of the whole terminal; empty when it could not be taken.
    pub state: Vec<u8>,

    /// The start of a line whose end is still on the screen.
    pub carry: String,

    /// Bytes received and not yet given to the emulator.
    pub pending: Vec<u8>,

    /// What the primary screen showed, `carry` included.
    pub screen: String,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the checkpoint's state has another size than it says")]
    Checkpoint,
    #[error("{call} failed with {code}")]
    Ghostty { call: &'static str, code: i32 },
    #[error("terminal grid {cols} by {rows} exceeds the renderer's {max_cells}-cell limit")]
    GridLimit {
        cols: u16,
        rows: u16,
        max_cells: u32,
    },
}

pub trait Render {
    /// Feed output bytes; text that became final is appended to `out`.
    fn feed(&mut self, bytes: &[u8], out: &mut Vec<Text>) -> Result<(), Error>;
    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), Error>;
    /// The end of the stream: everything still on screen.
    fn finish(&mut self, out: &mut Vec<Text>) -> Result<(), Error>;
    /// Mid-stream: lines already scrolled off go to `out` (final, as from
    /// `feed`), and what the screen shows now is returned as provisional
    /// text, which later output may change. The stream goes on.
    fn peek(&mut self, out: &mut Vec<Text>) -> Result<Vec<Text>, Error>;
    /// The state to go on from later. Lines already scrolled off go to `out`, as from
    /// `feed`. The stream goes on.
    fn checkpoint(&mut self, out: &mut Vec<Text>) -> Result<Checkpoint, Error>;
    /// The logical line the cursor is on (soft wraps joined, trailing
    /// blanks trimmed), or `None` on the alternate screen, where a line is
    /// not a command line.
    fn cursor_line(&self) -> Result<Option<String>, Error>;
    /// [`Self::cursor_line`] up to the cursor only: where input starts, the prompt, without
    /// what a shell painting its prompt again has left after it.
    fn line_before_cursor(&self) -> Result<Option<String>, Error>;
    /// Whether the alternate screen is currently active.
    fn on_alternate(&self) -> Result<bool, Error>;
}
