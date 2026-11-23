//! Read-only terminal browser over the daemon's history APIs.

use std::io::{self, IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::style::{Color, Print, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{execute, queue};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use ttx_api::v1::{ListStoreCommandsRequest, StoreCommand};
use ttx_id::Id;
use unicode_width::UnicodeWidthChar;

use crate::ingest::{SearchResult, list_store, search_store};
use crate::time;

/// History browser entry point. All I/O stays in this process for keyboard attestation.
pub fn run() -> anyhow::Result<()> {
    anyhow::ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "ttx browse needs an interactive terminal"
    );
    let mut app = Browser::new(Screen::load(View::Sessions, None, String::new())?);
    let stopped = Arc::new(AtomicBool::new(false));
    for signal in [SIGHUP, SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stopped))?;
    }
    let mut terminal = Terminal::enter()?;
    loop {
        app.draw(&mut terminal)?;
        while !stopped.load(Ordering::Relaxed) && !event::poll(Duration::from_millis(100))? {}
        if stopped.load(Ordering::Relaxed) {
            return Ok(());
        }
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                    return Ok(());
                }
                match app.key(key) {
                    Ok(false) => return Ok(()),
                    Err(error) => app.status = format!("{error:#}"),
                    Ok(true) => {}
                }
            }
            Event::Paste(text) => {
                if let Some(query) = &mut app.edit {
                    for c in text.chars().filter(|c| !c.is_control()) {
                        extend_query(query, c);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Raw screen lifetime. Restore the terminal even when a draw or RPC fails.
struct Terminal {
    out: io::Stdout,
    color: bool,
}

impl Terminal {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        let mut state = Self {
            out: io::stdout(),
            color: std::env::var_os("NO_COLOR").is_none(),
        };
        execute!(state.out, EnterAlternateScreen, EnableBracketedPaste, Hide)?;
        Ok(state)
    }

    fn line(&mut self, x: u16, y: u16, width: u16, color: Color, text: &str) -> io::Result<()> {
        queue!(
            self.out,
            MoveTo(x, y),
            SetForegroundColor(if self.color { color } else { Color::Reset }),
            Print(wrap(text, width).into_iter().next().unwrap_or_default())
        )
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = execute!(
            self.out,
            SetForegroundColor(Color::Reset),
            DisableBracketedPaste,
            Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

/// Each tab queries its own field, within a recording when one is open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Sessions,
    Commands,
    Output,
}

const LIST_LIMIT: u32 = 100;
const OUTPUT_LIMIT: usize = 50;
const INPUT: Color = Color::Cyan;
const OUTPUT: Color = Color::Magenta;
const METADATA: Color = Color::Yellow;
const TEXT: Color = Color::Reset;

/// Managed recordings come from a proxy, observed recordings from the daemon, and a run is
/// the commands a launcher started without a terminal.
fn recording_kind(key: &str) -> &'static str {
    if key.starts_with("runs/") {
        "Run"
    } else if key.starts_with("owned/") {
        "Managed"
    } else {
        "Observed"
    }
}

enum Rows {
    Sessions(Vec<String>),
    Commands(Vec<StoreCommand>),
    Output(Vec<SearchResult>),
}

/// A query and its selection, saved when opening a recording from results.
struct Screen {
    view: View,
    recording: Option<String>,
    query: String,
    rows: Rows,
    selected: usize,
}

impl Screen {
    fn load(view: View, recording: Option<String>, query: String) -> anyhow::Result<Self> {
        let rows = match view {
            View::Sessions | View::Commands => {
                let reply = list_store(ListStoreCommandsRequest {
                    limit: LIST_LIMIT,
                    recording: recording.clone(),
                    query: query.clone(),
                    recordings_only: view == View::Sessions,
                    ..Default::default()
                })?;
                if view == View::Sessions {
                    Rows::Sessions(
                        reply
                            .recordings
                            .context("update ttxd to use ttx browse")?
                            .keys,
                    )
                } else {
                    Rows::Commands(reply.commands)
                }
            }
            View::Output if query.is_empty() => Rows::Output(Vec::new()),
            View::Output => Rows::Output(
                search_store(std::slice::from_ref(&query), recording.clone(), None)?
                    .into_iter()
                    .map(SearchResult::from)
                    .collect(),
            ),
        };
        Ok(Self {
            view,
            recording,
            query,
            rows,
            selected: 0,
        })
    }

    fn len(&self) -> usize {
        match &self.rows {
            Rows::Sessions(keys) => keys.len(),
            Rows::Commands(rows) => rows.len(),
            Rows::Output(hits) => hits.len(),
        }
    }

    fn selected_recording(&self) -> Option<&str> {
        match &self.rows {
            Rows::Sessions(keys) => keys.get(self.selected).map(String::as_str),
            Rows::Commands(rows) => rows.get(self.selected).map(|row| row.recording.as_str()),
            Rows::Output(hits) => hits.get(self.selected).map(|hit| hit.recording.as_str()),
        }
    }

    fn row_label(&self, number: usize) -> String {
        match &self.rows {
            Rows::Sessions(keys) => {
                let key = &keys[number];
                let kind = recording_kind(key);
                let id = key.rsplit('/').next().unwrap_or(key);
                let suffix = id.get(id.len().saturating_sub(8)..).unwrap_or(id);
                let date = id
                    .parse::<Id>()
                    .ok()
                    .map(|id| time(id.unix_millis().saturating_mul(1_000_000)));
                format!(
                    "{kind:<8}  {}  …{suffix}",
                    date.as_deref().unwrap_or("unknown time")
                )
            }
            Rows::Commands(rows) => {
                let row = &rows[number];
                let exit = row.exit.map_or_else(|| " –".into(), |n| format!("{n:>2}"));
                let input = row.text.as_deref().unwrap_or("(command text unavailable)");
                format!(
                    "{exit}  {:<8}  {}",
                    recording_kind(&row.recording),
                    input.replace('\n', " ⏎ ")
                )
            }
            Rows::Output(hits) => {
                let hit = &hits[number];
                let first_line = hit
                    .snippet
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .unwrap_or("");
                format!(
                    "{:<8}  {}  {first_line}",
                    recording_kind(&hit.recording),
                    hit.command
                        .as_deref()
                        .unwrap_or(&hit.kind)
                        .replace('\n', " ⏎ ")
                )
            }
        }
    }

    fn empty(&self) -> &'static str {
        match self.view {
            View::Sessions => "No recordings. Press r to refresh.",
            View::Commands => "No indexed commands. Press 3 to search output.",
            View::Output if self.query.is_empty() => "Press / to search recorded terminal output.",
            View::Output => "No matching output.",
        }
    }
}

/// The current scope and the detail pane's scroll position.
struct Browser {
    screen: Screen,
    back: Option<Screen>,
    command: Option<StoreCommand>,
    details: bool,
    scroll: usize,
    edit: Option<String>,
    status: String,
}

impl Browser {
    fn new(screen: Screen) -> Self {
        Self {
            screen,
            back: None,
            command: None,
            details: false,
            scroll: 0,
            edit: None,
            status: String::new(),
        }
    }

    /// Keep the last result on RPC errors so that another query can be tried.
    fn key(&mut self, key: KeyEvent) -> anyhow::Result<bool> {
        self.status.clear();
        if let Some(query) = &mut self.edit {
            match key.code {
                KeyCode::Esc => self.edit = None,
                KeyCode::Enter => {
                    let query = query.trim().to_owned();
                    self.edit = None;
                    self.switch(self.screen.view, self.screen.recording.clone(), query)?;
                }
                KeyCode::Backspace => {
                    query.pop();
                }
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    extend_query(query, c);
                }
                _ => {}
            }
            return Ok(true);
        }
        match key.code {
            KeyCode::Char('q') => return Ok(false),
            KeyCode::Esc if self.details => self.close_details(),
            KeyCode::Esc => {
                if let Some(parent) = self.back.take() {
                    self.screen = parent;
                    self.close_details();
                } else {
                    return Ok(false);
                }
            }
            KeyCode::Char('1') => {
                self.switch(View::Sessions, None, String::new())?;
                self.back = None;
            }
            KeyCode::Char('2') | KeyCode::Char('3') => {
                let view = if key.code == KeyCode::Char('2') {
                    View::Commands
                } else {
                    View::Output
                };
                self.switch(view, self.screen.recording.clone(), String::new())?;
                if view == View::Output {
                    self.edit = Some(String::new());
                }
            }
            KeyCode::Char('/') => self.edit = Some(self.screen.query.clone()),
            KeyCode::Char('r') => self.switch(
                self.screen.view,
                self.screen.recording.clone(),
                self.screen.query.clone(),
            )?,
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-10),
            KeyCode::PageDown => self.move_by(10),
            KeyCode::Enter if !self.details => self.open()?,
            KeyCode::Char('s') => self.open_session()?,
            _ => {}
        }
        Ok(true)
    }

    fn move_by(&mut self, steps: isize) {
        if self.details {
            self.scroll = self.scroll.saturating_add_signed(steps);
        } else {
            self.screen.selected = self
                .screen
                .selected
                .saturating_add_signed(steps)
                .min(self.screen.len().saturating_sub(1));
        }
    }

    fn switch(
        &mut self,
        view: View,
        recording: Option<String>,
        query: String,
    ) -> anyhow::Result<()> {
        self.screen = Screen::load(view, recording, query)?;
        self.close_details();
        Ok(())
    }

    fn close_details(&mut self) {
        self.command = None;
        self.details = false;
        self.scroll = 0;
    }

    fn open_session(&mut self) -> anyhow::Result<()> {
        let Some(recording) = self.screen.selected_recording() else {
            return Ok(());
        };
        if self.screen.recording.as_deref() == Some(recording) && self.screen.view == View::Commands
        {
            return Ok(());
        }
        let next = Screen::load(View::Commands, Some(recording.to_owned()), String::new())?;
        if self.screen.recording.is_none() {
            self.back = Some(std::mem::replace(&mut self.screen, next));
        } else {
            self.screen = next;
        }
        self.close_details();
        Ok(())
    }

    fn open(&mut self) -> anyhow::Result<()> {
        match &self.screen.rows {
            Rows::Sessions(_) => return self.open_session(),
            Rows::Commands(rows) => {
                let Some(row) = rows.get(self.screen.selected) else {
                    return Ok(());
                };
                self.command = list_store(ListStoreCommandsRequest {
                    limit: 1,
                    recording: Some(row.recording.clone()),
                    command_id: Some(row.id.clone()),
                    ..Default::default()
                })?
                .commands
                .into_iter()
                .find(|detail| detail.id == row.id && detail.recording == row.recording);
                anyhow::ensure!(
                    self.command.is_some(),
                    "Command is no longer available. Press r to refresh."
                );
            }
            Rows::Output(hits) if hits.is_empty() => return Ok(()),
            Rows::Output(_) => {}
        }
        self.details = true;
        Ok(())
    }

    fn preview(&self) -> Vec<(Color, String)> {
        let recording = self
            .screen
            .recording
            .as_deref()
            .or_else(|| self.screen.selected_recording());
        let mut lines = Vec::new();
        if let Some(key) = recording {
            lines.push((METADATA, format!("{} recording", recording_kind(key))));
            lines.push((TEXT, key.into()));
        }
        let selected = self.screen.selected;
        if let Rows::Commands(rows) = &self.screen.rows
            && let Some(row) = self.command.as_ref().or_else(|| rows.get(selected))
        {
            lines.push((INPUT, "\nCommand input".into()));
            lines.push((
                TEXT,
                row.text.clone().unwrap_or_else(|| "(unavailable)".into()),
            ));
            lines.push((METADATA, "\nMetadata".into()));
            let id = <[u8; 16]>::try_from(row.id.as_slice())
                .ok()
                .map(Id::from_bytes);
            if let Some(id) = id {
                lines.push((TEXT, format!("Command ID   {id}")));
            }
            lines.push((TEXT, format!("Started      {}", time(row.start_ns))));
            let duration = row.end_ns.map_or_else(
                || "unknown".into(),
                |end| format!("{:.3}s", end.saturating_sub(row.start_ns) as f64 / 1e9),
            );
            lines.push((TEXT, format!("Duration     {duration}")));
            lines.push((
                TEXT,
                format!(
                    "Exit status  {}",
                    row.exit.map_or("unknown".into(), |n| n.to_string())
                ),
            ));
            if let Some(directory) = &row.cwd {
                lines.push((TEXT, format!("Directory    {directory}")));
            }
            lines.push((TEXT, format!("Attribution  {}", row.method)));
            if let Some(principal) = &row.principal {
                lines.push((TEXT, format!("Principal    {principal}")));
            }
            lines.push((OUTPUT, "\nCommand output preview".into()));
            lines.push((
                TEXT,
                match &self.command {
                    Some(command) => command
                        .output
                        .clone()
                        .unwrap_or_else(|| "No output was attributed to this command.".into()),
                    None => "Press Enter to load attributed output.".into(),
                },
            ));
        }
        if let Rows::Output(hits) = &self.screen.rows
            && let Some(hit) = hits.get(selected)
        {
            lines.push((OUTPUT, format!("\nMatched output  ·  {}", hit.kind)));
            lines.push((TEXT, hit.snippet.clone()));
            lines.push((METADATA, "\nMetadata".into()));
            lines.push((TEXT, format!("Matched at   {}", time(hit.unix_ns))));
            if let Some(command) = &hit.command {
                lines.push((INPUT, format!("Command      {command}")));
            }
            if let Some(directory) = &hit.directory {
                lines.push((TEXT, format!("Directory    {directory}")));
            }
            if let Some(attribution) = &hit.attribution {
                lines.push((TEXT, format!("Attribution  {attribution}")));
            }
            if let Some(replay) = hit.replay_hint() {
                lines.push((METADATA, "\nReplay".into()));
                lines.push((TEXT, replay.into()));
            }
        } else if let Some(key) = recording {
            lines.push((METADATA, "\nReplay recording".into()));
            lines.push((TEXT, format!("ttx export --store {key} > recording.cast")));
        }
        lines
    }

    fn draw(&mut self, terminal: &mut Terminal) -> io::Result<()> {
        let (cols, rows) = terminal::size()?;
        queue!(terminal.out, Clear(ClearType::All))?;
        if cols < 38 || rows < 10 {
            terminal.line(
                0,
                0,
                cols.saturating_sub(1),
                TEXT,
                "Resize to at least 38 × 10.",
            )?;
            return terminal.out.flush();
        }
        let width = cols - 2;
        let tabs = match (cols < 51, self.screen.view) {
            (true, View::Sessions) => ("[1 Sessions]  2 Input  3 Output", METADATA),
            (true, View::Commands) => (" 1 Sessions  [2 Input] 3 Output", INPUT),
            (true, View::Output) => (" 1 Sessions   2 Input [3 Output]", OUTPUT),
            (false, View::Sessions) => {
                ("[1 Sessions]   2 Command input   3 Output search", METADATA)
            }
            (false, View::Commands) => (" 1 Sessions   [2 Command input]  3 Output search", INPUT),
            (false, View::Output) => (" 1 Sessions    2 Command input  [3 Output search]", OUTPUT),
        };
        let title = self.screen.recording.as_deref().map_or_else(
            || "ttx history  /  All authorized recordings".to_owned(),
            |key| format!("ttx history  /  {key}"),
        );
        terminal.line(1, 0, width, TEXT, &title)?;
        terminal.line(1, 1, width, tabs.1, tabs.0)?;
        let limit = if self.screen.view == View::Output {
            OUTPUT_LIMIT
        } else {
            LIST_LIMIT as usize
        };
        let total = self.screen.len();
        let label = if self.screen.query.is_empty() {
            String::new()
        } else {
            format!("  ·  {}", self.screen.query)
        };
        let more = if total >= limit { "+" } else { "" };
        terminal.line(1, 2, width, TEXT, &format!("{total}{more} results{label}"))?;

        let wide = cols >= 94;
        let list_width = if wide { (cols / 2).min(72) - 2 } else { width };
        let height = usize::from(rows - 7);
        let divider = "─".repeat(usize::from(width));
        terminal.line(1, 3, width, Color::DarkGrey, &divider)?;
        terminal.line(1, rows - 3, width, Color::DarkGrey, &divider)?;
        if wide {
            for i in 0..height {
                terminal.line(list_width + 2, 4 + i as u16, 1, Color::DarkGrey, "│")?;
            }
        }
        if !self.details || wide {
            let first = self.screen.selected.saturating_sub(height - 1);
            for i in 0..height.min(total.saturating_sub(first)) {
                let number = i + first;
                let active = number == self.screen.selected;
                let symbol = if active { "› " } else { "  " };
                let color = if active { tabs.1 } else { TEXT };
                terminal.line(
                    1,
                    4 + i as u16,
                    list_width,
                    color,
                    &format!("{symbol}{}", self.screen.row_label(number)),
                )?;
            }
            if total == 0 {
                terminal.line(1, 4, list_width, TEXT, self.screen.empty())?;
            }
        }
        if wide || self.details {
            let x = if wide { list_width + 4 } else { 1 };
            let pane_width = cols - x - 1;
            let lines: Vec<_> = self
                .preview()
                .into_iter()
                .flat_map(|(color, text)| {
                    wrap(&text, pane_width)
                        .into_iter()
                        .map(move |line| (color, line))
                })
                .collect();
            self.scroll = self.scroll.min(lines.len().saturating_sub(height));
            for (i, (color, text)) in lines.iter().skip(self.scroll).take(height).enumerate() {
                terminal.line(x, 4 + i as u16, pane_width, *color, text)?;
            }
        }

        let help = if let Some(query) = &self.edit {
            terminal.line(1, rows - 2, width, INPUT, "Enter Apply    Esc Cancel")?;
            let tail = wrap(query, width - 3).pop().unwrap_or_default();
            format!("/ {tail}▏")
        } else if !self.status.is_empty() {
            self.status.clone()
        } else if self.details {
            terminal.line(1, rows - 2, width, TEXT, "↑↓ Scroll    PgUp/PgDn Page")?;
            "s Recording    Esc Back    q Quit".into()
        } else {
            terminal.line(
                1,
                rows - 2,
                width,
                TEXT,
                "↑↓ Move    Enter Open    / Filter",
            )?;
            "s Session    r Refresh    Esc Back    q Quit".into()
        };
        terminal.line(
            1,
            rows - 1,
            width,
            if self.status.is_empty() {
                TEXT
            } else {
                METADATA
            },
            &help,
        )?;
        terminal.out.flush()
    }
}

/// Bound each search field before sending it to the daemon.
fn extend_query(query: &mut String, c: char) {
    if query.len() + c.len_utf8() <= 2048 {
        query.push(c);
    }
}

/// Wrap at terminal-cell boundaries and keep stored control bytes out of the UI.
fn wrap(text: &str, width: u16) -> Vec<String> {
    let width = usize::from(width).max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut columns = 0;
    for c in text.chars() {
        if c == '\n' {
            lines.push(std::mem::take(&mut line));
            columns = 0;
            continue;
        }
        let c = if c == '\t' {
            ' '
        } else if c.is_control() {
            '?'
        } else {
            c
        };
        let cells = c.width().unwrap_or(0).min(width);
        if columns + cells > width {
            lines.push(std::mem::take(&mut line));
            columns = 0;
        }
        line.push(c);
        columns += cells;
    }
    lines.push(line);
    lines
}

#[cfg(test)]
mod tests {
    use super::wrap;

    #[test]
    fn stored_text_cannot_emit_terminal_controls() {
        assert_eq!(
            wrap("界界!\n\x1b]52;\u{9c}", 4),
            ["界界", "!", "?]52", ";?"]
        );
    }
}
