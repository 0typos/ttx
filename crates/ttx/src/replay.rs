//! `ttx replay <recording>`: play a recording in this terminal at its own pace. It plays
//! the asciicast `ttx store export --store` writes, fetched by the same code, so the
//! daemon authorizes it as it does an export and it shows nothing an export would not.

use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

use crate::termfilter::Filter;

/// `ttx replay`'s arguments: export's daemon selectors, and how to play.
#[derive(clap::Args, Debug)]
pub struct ReplayArgs {
    /// The recording, as search and browse name it.
    pub recording: String,
    /// Only these segments: FIRST or FIRST..LAST.
    #[arg(long, value_name = "FIRST[..LAST]")]
    pub segment: Option<String>,
    /// Start at this byte offset in the first segment.
    #[arg(long, value_name = "OFFSET", requires = "segment")]
    pub from: Option<u64>,
    /// Only one command's output.
    #[arg(long, value_name = "ID", conflicts_with = "segment")]
    pub command: Option<String>,
    /// Play this many times as fast as recorded.
    #[arg(long, value_name = "N", default_value_t = 1.0)]
    pub speed: f64,
    /// Shorten any longer pause to this many seconds.
    #[arg(long, value_name = "SECS", default_value_t = 2.0)]
    pub max_idle: f64,
}

/// What a recording may have left set when playback stops: a soft reset (DECSTR:
/// attributes, scroll region, cursor-key and keypad modes) with autowrap back on, as the
/// VT220's DECSTR turns it off; the cursor shown; mouse reporting, bracketed paste and
/// focus reporting off; kitty keyboard flags and modifyOtherKeys back to none; the default
/// cursor shape; and ASCII as G0.
const RESET: &str = concat!(
    "\x1b[!p\x1b[?7h\x1b[?25h",
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l",
    "\x1b[?2004l\x1b[?1004l\x1b[=0u\x1b[>4m\x1b[0 q\x1b(B",
);
/// How often a wait looks for a signal to stop.
const SLICE: Duration = Duration::from_millis(100);

/// `ttx replay <recording> [--segment FIRST[..LAST] [--from OFFSET] | --command ID]`.
pub fn replay(args: ReplayArgs) -> anyhow::Result<()> {
    anyhow::ensure!(
        args.speed.is_finite() && args.speed > 0.0,
        "--speed must be a positive number"
    );
    anyhow::ensure!(
        args.max_idle.is_finite() && args.max_idle >= 0.0,
        "--max-idle must be zero or more seconds"
    );
    anyhow::ensure!(
        io::stdout().is_terminal(),
        "ttx replay plays into a terminal; to write a recording to a file or pipe, use `ttx store export --store`"
    );
    // shortcut: the whole cast is fetched before playing; stream it if recordings outgrow memory.
    let mut cast = Vec::new();
    crate::export::daemon_cast(
        &args.recording,
        args.segment.as_deref(),
        args.from,
        args.command.as_deref(),
        &mut cast,
    )?;
    let Cast { size, events } =
        parse(std::str::from_utf8(&cast).context("the cast is not UTF-8")?)?;
    drop(cast);
    if let Ok(here) = terminal::size()
        && here != size
    {
        eprintln!(
            "ttx: recorded at {}x{}, this terminal is {}x{}; the replay may wrap",
            size.0, size.1, here.0, here.1
        );
    }
    eprintln!("ttx: replaying (space pauses, → skips a pause, q quits)");
    let delays = delays(events.iter().map(|(at, _)| *at), args.speed, args.max_idle);
    // Registered only now: until the terminal is raw, an interrupt may end ttx as usual.
    let stopped = Arc::new(AtomicBool::new(false));
    for signal in [SIGHUP, SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stopped))?;
    }
    let mut raw = Raw::enter()?;
    let mut safe = Vec::new();
    for ((_, data), delay) in events.iter().zip(delays) {
        if !wait(delay, &stopped)? {
            break;
        }
        safe.clear();
        raw.filter.push(data.as_bytes(), &mut safe);
        raw.out.write_all(&safe)?;
        raw.out.flush()?;
    }
    Ok(())
}

/// What of an asciicast v2 replay plays. Markers and resizes are not played: the terminal
/// cannot be resized, and a gap plays as a jump.
#[derive(Debug, PartialEq)]
struct Cast {
    /// The header's columns and rows.
    size: (u16, u16),
    /// Each output event's time in seconds and its text.
    events: Vec<(f64, String)>,
}

/// Read an asciicast v2 as the daemon exports it.
fn parse(cast: &str) -> anyhow::Result<Cast> {
    let mut lines = cast.lines();
    let header: serde_json::Value =
        serde_json::from_str(lines.next().context("the cast is empty")?)
            .context("the cast's header is not JSON")?;
    let dim = |key| {
        header[key]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(0)
    };
    let mut events = Vec::new();
    for line in lines {
        let (at, kind, data): (f64, String, String) =
            serde_json::from_str(line).context("a malformed cast event")?;
        if kind == "o" {
            events.push((at, data));
        }
    }
    Ok(Cast {
        size: (dim("width"), dim("height")),
        events,
    })
}

/// How long to wait before each event: the recorded pause, at most `max_idle`, divided by
/// `speed`. A clock that steps back is no pause.
fn delays(times: impl IntoIterator<Item = f64>, speed: f64, max_idle: f64) -> Vec<Duration> {
    let mut last = 0.0_f64;
    times
        .into_iter()
        .map(|at| {
            let pause = (at - last).clamp(0.0, max_idle);
            last = last.max(at);
            // At most a day: no one waits that out, and the wait's deadline cannot overflow.
            Duration::from_secs_f64((pause / speed).min(86_400.0))
        })
        .collect()
}

/// What a key does while playing.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    Pause,
    Skip,
    Quit,
}

/// The playback key an event is, if any.
fn action(event: &Event) -> Option<Action> {
    let Event::Key(key) = event else {
        return None;
    };
    if key.kind == KeyEventKind::Release {
        return None;
    }
    match key.code {
        KeyCode::Char(' ') => Some(Action::Pause),
        KeyCode::Right => Some(Action::Skip),
        KeyCode::Char('q') => Some(Action::Quit),
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Some(Action::Quit),
        _ => None,
    }
}

/// Wait out one pause, answering keys meanwhile; false when the viewer quits or a signal
/// stops playback. Paused, the pause's remainder stands still; → ends the pause, and a
/// pause by space too.
fn wait(delay: Duration, stopped: &AtomicBool) -> io::Result<bool> {
    let mut left = delay;
    let mut paused = false;
    loop {
        if stopped.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let start = Instant::now();
        // Polled even with nothing left, so a burst of output cannot hold off q.
        let ready = event::poll(if paused { SLICE } else { left.min(SLICE) })?;
        if !paused {
            left = left.saturating_sub(start.elapsed());
        }
        if ready {
            match action(&event::read()?) {
                Some(Action::Quit) => return Ok(false),
                Some(Action::Pause) => paused = !paused,
                Some(Action::Skip) => return Ok(true),
                None => {}
            }
        } else if !paused && left.is_zero() {
            return Ok(true);
        }
    }
}

/// Raw mode for playback's keys. Dropped on every exit, a panic's unwinding included, it
/// puts the terminal back as the recording found it.
struct Raw {
    out: io::Stdout,
    /// What of the recording reaches the terminal, and which alternate screen it is on.
    filter: Filter,
}

impl Raw {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self {
            out: io::stdout(),
            filter: Filter::default(),
        })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let leave = self.filter.leave_alternate();
        let _ = write!(self.out, "{leave}{RESET}\r\n");
        let _ = self.out.flush();
        // Any answer the terminal still sends is not typed into the shell after ttx.
        if let Ok(tty) = File::open("/dev/tty") {
            // SAFETY: the descriptor is open for the call's length; tcflush only discards input.
            unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) };
        }
        let _ = terminal::disable_raw_mode();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEvent, KeyEventState};

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn pauses_are_the_recorded_gaps_capped_then_scaled() {
        let times = [0.0, 0.5, 1.0, 11.0, 11.25, 10.0, 10.5];
        assert_eq!(
            delays(times, 1.0, 2.0),
            [ms(0), ms(500), ms(500), ms(2000), ms(250), ms(0), ms(0)]
        );
        assert_eq!(
            delays(times, 2.0, 2.0),
            [ms(0), ms(250), ms(250), ms(1000), ms(125), ms(0), ms(0)]
        );
        assert_eq!(
            delays(times, 0.5, 1.0),
            [ms(0), ms(1000), ms(1000), ms(2000), ms(500), ms(0), ms(0)]
        );
    }

    #[test]
    fn a_slow_speed_without_a_cap_waits_a_day_at_most() {
        assert_eq!(delays([1e9], 1e-9, f64::MAX), [Duration::from_secs(86_400)]);
    }

    #[test]
    fn a_cast_plays_its_output_and_names_its_size() {
        let cast = concat!(
            "{\"version\": 2, \"width\": 100, \"height\": 30}\n",
            "[0.000000, \"o\", \"$ \"]\n",
            "[0.250000, \"r\", \"80x24\"]\n",
            "[0.500000, \"m\", \"gap\"]\n",
            "[1.500000, \"o\", \"ls\\r\\n\\u001b[0m\"]\n",
        );
        assert_eq!(
            parse(cast).expect("cast"),
            Cast {
                size: (100, 30),
                events: vec![(0.0, "$ ".to_owned()), (1.5, "ls\r\n\x1b[0m".to_owned())],
            }
        );
        assert!(parse("").is_err());
        assert!(parse("{\"version\": 2}\n[1, \"o\"]\n").is_err());
    }

    #[test]
    fn space_pauses_right_skips_and_q_or_ctrl_c_quits() {
        let key = |code, modifiers, kind| {
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind,
                state: KeyEventState::NONE,
            })
        };
        let press = |code| key(code, KeyModifiers::NONE, KeyEventKind::Press);
        assert_eq!(action(&press(KeyCode::Char(' '))), Some(Action::Pause));
        assert_eq!(action(&press(KeyCode::Right)), Some(Action::Skip));
        assert_eq!(action(&press(KeyCode::Char('q'))), Some(Action::Quit));
        assert_eq!(
            action(&key(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL,
                KeyEventKind::Press
            )),
            Some(Action::Quit)
        );
        assert_eq!(action(&press(KeyCode::Char('c'))), None);
        assert_eq!(
            action(&key(
                KeyCode::Char('q'),
                KeyModifiers::NONE,
                KeyEventKind::Release
            )),
            None
        );
        assert_eq!(action(&Event::FocusGained), None);
    }
}
