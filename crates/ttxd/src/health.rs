//! Capture-health notices (DISCOVERY: capture-health problems reach a
//! human immediately): a bounded ring the API streams to `ttx capture notify`, which
//! shows them on the user's desktop. Notices name kinds and counts only,
//! never a terminal or a uid (the losses are host-wide; whose they were is
//! in each recording's own gap frames). Each kind is limited to one notice
//! a minute; what that holds back is counted and always told: when the
//! minute is up (on a timer), or before the kind's next notice. Every
//! notice is also logged, for root.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::bell::Rung;

/// The drain loop's channel for markers, which rings its bell.
pub type Recorder = Rung<std::sync::mpsc::Sender<ttx_frame::v1::Marker>>;

const KEEP: usize = 256;
const WINDOW: Duration = Duration::from_secs(60);
/// Streams at once: in all, and per uid (the stream needs no grant).
/// Every `ttx shell` holds one, and `ttx capture notify` one.
const STREAMS: usize = 512;
const STREAMS_PER_UID: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub seq: u64,
    pub unix_ns: u64,
    pub kind: String,
    pub text: String,
}

#[derive(Default)]
struct Ring {
    next: u64,
    entries: VecDeque<Notice>,
    /// Per kind: when its window opened, and what it held back since.
    windows: HashMap<String, (Instant, u64)>,
}

pub struct Health {
    /// This daemon run: a client holding another run's cursor starts over.
    pub run: String,
    /// When this run began, for its uptime.
    pub started_unix_ns: u64,
    ring: Mutex<Ring>,
    pub changed: tokio::sync::Notify,
    streams: Arc<Mutex<HashMap<u32, usize>>>,
    /// Each notice is also a `notice` marker on the host segment (DISCOVERY:
    /// "system notice marker attributed to ttx"): sent to the drain loop,
    /// held until it is listening.
    record: Mutex<(Option<Recorder>, Vec<ttx_frame::v1::Marker>)>,

    /// What was lost, by cause, over every run.
    pub(crate) losses: crate::losses::Losses,
}

/// A stream's place under the caps, given back when it ends.
pub struct Stream {
    streams: Arc<Mutex<HashMap<u32, usize>>>,
    uid: u32,
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut s = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = s.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                s.remove(&self.uid);
            }
        }
    }
}

impl Health {
    pub fn new(run: String) -> Health {
        Health {
            run,
            started_unix_ns: unix_ns(),
            ring: Mutex::new(Ring {
                next: 1,
                ..Ring::default()
            }),
            changed: tokio::sync::Notify::new(),
            streams: Arc::default(),
            record: Mutex::default(),
            losses: crate::losses::Losses::default(),
        }
    }

    /// A clean stop timestamps the end. After a crash the last known
    /// check-in only bounds the interruption, even if hooks stayed attached.
    pub fn restarted(
        &self,
        clean: bool,
        previous: Option<u64>,
        ready: u64,
        uptime: u64,
        took_over: bool,
        (resumed, offered): (usize, usize),
    ) {
        let kind = if clean {
            "recorder-restarted"
        } else {
            "unclean-start"
        };
        let mut text = if let Some(start) = previous.filter(|&t| t > 0 && t <= ready) {
            let (label, bound) = if clean {
                ("Stopped", "")
            } else {
                ("Last confirmed", "at most ")
            };
            let elapsed = ready - start;
            let mut interval = format!(
                "{label} at {}. Ready at {}. Recorder offline for {bound}{}.",
                utc(start),
                utc(ready),
                elapsed_text(elapsed),
            );
            if uptime > 0 && elapsed > uptime {
                interval.push_str(&format!(" Ready {} after boot.", elapsed_text(uptime)));
            }
            interval
        } else {
            format!(
                "Ready at {}. Previous stop time and duration unknown.",
                utc(ready)
            )
        };
        if !clean {
            text.insert_str(0, "Recorder stopped unexpectedly. ");
        }
        if took_over {
            text.push_str(" Pinned hooks stayed attached and may have buffered events.");
        }
        if offered > 0 {
            text.push_str(&format!(
                " Resumed output for {resumed} of {offered} active commands."
            ));
        }
        self.emit(kind, 1, &text);
    }

    /// Where notice markers go from now on; those held go first.
    pub fn record_to(&self, tx: Recorder) {
        let mut r = self
            .record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for m in r.1.drain(..) {
            let _ = tx.send(m);
        }
        r.0 = Some(tx);
    }

    fn mark(&self, lines: &[(String, String)]) {
        let mut r = self
            .record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (kind, text) in lines {
            let m = ttx_frame::v1::Marker {
                kind: "notice".into(),
                tty: None,
                uid: 0,
                reason: format!("{kind}: {text}"),
                private: false,
            };
            match &r.0 {
                Some(tx) => {
                    let _ = tx.send(m);
                }
                None if r.1.len() < KEEP => r.1.push(m),
                None => {}
            }
        }
    }

    /// A place for one more stream of `uid`, if the caps allow.
    pub fn open_stream(&self, uid: u32) -> Option<Stream> {
        let mut s = self
            .streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let total: usize = s.values().sum();
        let mine = s.get(&uid).copied().unwrap_or(0);
        if total >= STREAMS || mine >= STREAMS_PER_UID {
            return None;
        }
        s.insert(uid, mine + 1);
        Some(Stream {
            streams: Arc::clone(&self.streams),
            uid,
        })
    }

    /// A notice of `kind` with `count` occurrences (1 for a single event),
    /// limited to one a minute per kind.
    pub fn emit(&self, kind: &str, count: u64, text: &str) {
        self.emit_at(kind, count, text, Instant::now());
    }

    fn emit_at(&self, kind: &str, count: u64, text: &str, now: Instant) {
        let mut logged = Vec::new();
        {
            let mut r = self.lock();
            match r.windows.get_mut(kind) {
                Some((opened, held)) if now.duration_since(*opened) < WINDOW => {
                    *held += count;
                    return;
                }
                // The minute is up: what it held back is told first.
                Some((_, held)) if *held > 0 => {
                    let held = std::mem::take(held);
                    logged.push(Self::push(&mut r, kind, more(held)));
                }
                _ => {}
            }
            r.windows.insert(kind.to_owned(), (now, 0));
            logged.push(Self::push(&mut r, kind, text.to_owned()));
        }
        log(&logged);
        self.mark(&logged);
        self.changed.notify_waiters();
    }

    /// Tell what each kind held back once its minute is up. Called on a
    /// timer, so a burst that stops is still told.
    pub fn flush(&self) {
        self.flush_at(Instant::now());
    }

    /// Notify users without exposing the recording or its owner.
    pub(crate) fn proxy_interrupted(&self) {
        self.emit(
            "proxy-interrupted",
            1,
            "An owned recording ended before its proxy confirmed completion. Its uncommitted tail may be missing.",
        );
    }

    fn flush_at(&self, now: Instant) {
        let mut logged = Vec::new();
        {
            let mut r = self.lock();
            let due: Vec<(String, u64)> = r
                .windows
                .iter()
                .filter(|(_, (opened, held))| *held > 0 && now.duration_since(*opened) >= WINDOW)
                .map(|(k, (_, held))| (k.clone(), *held))
                .collect();
            for (kind, held) in due {
                r.windows.insert(kind.clone(), (now, 0));
                logged.push(Self::push(&mut r, &kind, more(held)));
            }
        }
        if !logged.is_empty() {
            log(&logged);
            self.mark(&logged);
            self.changed.notify_waiters();
        }
    }

    /// The notices after `seq`, with how many past it the ring no longer
    /// holds.
    pub fn after(&self, seq: u64) -> (Vec<Notice>, u64) {
        let r = self.lock();
        let oldest = r.entries.front().map_or(r.next, |n| n.seq);
        let lost = oldest.saturating_sub(seq.saturating_add(1));
        let out = r.entries.iter().filter(|n| n.seq > seq).cloned().collect();
        (out, lost)
    }

    fn push(r: &mut Ring, kind: &str, text: String) -> (String, String) {
        let line = (kind.to_owned(), text.clone());
        let n = Notice {
            seq: r.next,
            unix_ns: unix_ns(),
            kind: kind.to_owned(),
            text,
        };
        r.next += 1;
        r.entries.push_back(n);
        while r.entries.len() > KEEP {
            r.entries.pop_front();
        }
        line
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ring> {
        self.ring
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn more(held: u64) -> String {
    format!("{held} more of the above in the last minute")
}

/// Outside the ring's lock: a stalled stderr must not stall its readers.
fn log(lines: &[(String, String)]) {
    for (kind, text) in lines {
        eprintln!("ttxd: notice: {kind}: {text}");
    }
}

/// Timestamps in operator notices are UTC to the millisecond.
fn utc(ns: u64) -> String {
    let mut text = ttx_api::rfc3339(ns);
    text.truncate(23);
    text.push('Z');
    text
}

/// Round up so a reported upper bound never understates the interval.
fn elapsed_text(ns: u64) -> String {
    let ms = ns.div_ceil(1_000_000);
    if ms < 60_000 {
        format!("{}.{:03} s", ms / 1000, ms % 1000)
    } else {
        let secs = ms.div_ceil(1000);
        format!("{} min {} s", secs / 60, secs % 60)
    }
}

pub fn unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(h: &Health) -> Vec<String> {
        h.after(0).0.into_iter().map(|n| n.text).collect()
    }

    #[test]
    fn a_restart_across_boot_separates_total_downtime_from_startup_delay() {
        let h = Health::new("new".into());
        h.restarted(
            true,
            Some(1_000_000_000),
            301_000_000_000,
            7_000_000_000,
            false,
            (0, 0),
        );
        let notices = h.after(0).0;
        assert_eq!(notices[0].kind, "recorder-restarted");
        assert_eq!(
            notices[0].text,
            "Stopped at 1970-01-01T00:00:01.000Z. Ready at 1970-01-01T00:05:01.000Z. Recorder offline for 5 min 0 s. Ready 7.000 s after boot."
        );
    }

    #[test]
    fn a_crash_only_bounds_the_gap_and_never_claims_lost_output() {
        let h = Health::new("new".into());
        h.restarted(
            false,
            Some(1_000_000_000),
            4_000_000_001,
            5_000_000_000,
            true,
            (0, 0),
        );
        let notices = h.after(0).0;
        assert_eq!(notices[0].kind, "unclean-start");
        assert!(notices[0].text.contains("at most 3.001 s. Pinned hooks"));
        assert!(!notices[0].text.contains("after boot"));
    }

    #[test]
    fn a_partial_handoff_reports_both_counts() {
        let h = Health::new("new".into());
        h.restarted(true, Some(1), 400, 1000, true, (2, 3));
        assert!(texts(&h)[0].contains("Resumed output for 2 of 3 active commands."));
    }

    #[test]
    fn a_missing_or_future_check_in_cannot_establish_duration() {
        for previous in [None, Some(500)] {
            let h = Health::new("new".into());
            h.restarted(false, previous, 400, 100, false, (0, 0));
            assert!(texts(&h)[0].contains("duration unknown"));
        }
    }

    #[test]
    fn a_kind_is_limited_and_what_it_held_back_is_told_on_the_timer() {
        let h = Health::new("run".into());
        let t0 = Instant::now();
        h.emit_at("byte-drop", 3, "3 lost", t0);
        h.emit_at("byte-drop", 5, "5 lost", t0);
        h.emit_at("unclean-start", 1, "unclean", t0);
        assert_eq!(texts(&h), ["3 lost", "unclean"]);
        h.flush_at(t0 + WINDOW);
        assert_eq!(texts(&h).last().map(String::as_str), Some(more(5).as_str()));
        h.flush_at(t0 + WINDOW * 2);
        assert_eq!(texts(&h).len(), 3, "told once");
    }

    #[test]
    fn a_notice_after_the_minute_tells_what_was_held_back_first() {
        let h = Health::new("run".into());
        let t0 = Instant::now();
        h.emit_at("byte-drop", 3, "3 lost", t0);
        h.emit_at("byte-drop", 5, "5 lost", t0);
        // No timer ran in between.
        h.emit_at("byte-drop", 2, "2 lost", t0 + WINDOW);
        assert_eq!(
            texts(&h),
            ["3 lost".to_owned(), more(5), "2 lost".to_owned()]
        );
    }

    #[test]
    fn a_cursor_past_what_the_ring_keeps_is_told_how_many_it_missed() {
        let h = Health::new("run".into());
        for i in 0..300 {
            h.emit(&format!("k{i}"), 1, "x");
        }
        let (got, lost) = h.after(0);
        assert_eq!(got.len(), KEEP);
        assert_eq!(lost, 300 - KEEP as u64);
        assert_eq!(got[0].seq, 300 - KEEP as u64 + 1);
    }

    #[test]
    fn a_future_cursor_does_not_lose_or_replay_notices() {
        let h = Health::new("run".into());
        h.emit("indexer", 1, "offline");
        let (got, lost) = h.after(u64::MAX);
        assert!(got.is_empty());
        assert_eq!(lost, 0);
    }

    #[test]
    fn streams_are_capped_per_uid_and_given_back() {
        let h = Health::new("run".into());
        let held: Vec<Stream> = (0..STREAMS_PER_UID)
            .map(|_| h.open_stream(1000).expect("within the cap"))
            .collect();
        assert!(h.open_stream(1000).is_none());
        assert!(h.open_stream(1001).is_some(), "another uid's own cap");
        drop(held);
        assert!(h.open_stream(1000).is_some());
    }

    #[test]
    fn every_notice_is_a_marker_even_one_from_before_the_record_listens() {
        let h = Health::new("run".into());
        h.emit("unclean-start", 1, "early");
        let (tx, rx) = std::sync::mpsc::channel();
        h.record_to(Rung::new(tx, &crate::bell::Bell::new().expect("eventfd")));
        h.emit("byte-drop", 3, "3 lost");
        let got: Vec<String> = rx
            .try_iter()
            .map(|m| format!("{} {}", m.kind, m.reason))
            .collect();
        assert_eq!(
            got,
            ["notice unclean-start: early", "notice byte-drop: 3 lost"]
        );
    }
}
