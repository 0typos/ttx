//! Closed runs that are indexed and whose text the disk may not hold yet (P147).
//!
//! A sync for each run cost the disk more than all the run had written. The kernel writes
//! what it holds within its own time, many runs at once, and a sync after that costs next to
//! nothing. So a run waits here for that long, and only then gets its `rendered` marker.
//! Until then its raw may not expire, and after a power cut or a restart it is read again.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fs, io};

use ttx_log::tombstone::{self, RENDERED};

use super::write_visible;
use crate::textlog::Unsynced;

/// By when the kernel has written what it was given, by itself: by default it takes what is
/// 30 seconds old, looks every 5, and file systems commit at least as often. Where it is set
/// to wait longer, a sync writes what is left.
const WRITTEN_BY: Duration = Duration::from_secs(45);

/// How many runs may wait. The oldest is settled early to make room.
const MOST: usize = 4096;

/// How long one call may settle runs, past its first: a burst of them comes due together,
/// and what is new is not to wait for them all.
const WITHIN: Duration = Duration::from_millis(200);

/// A run's log and the marker it is to have.
pub(super) struct Waiting {
    since: Instant,
    text: PathBuf,
    log: Unsynced,

    /// The last segment the log covers, as the marker names it.
    through: String,
}

impl Waiting {
    pub(super) fn new(text: &Path, log: Unsynced, through: String) -> Waiting {
        Waiting {
            since: Instant::now(),
            text: text.to_owned(),
            log,
            through,
        }
    }

    /// Have the disk hold the text, and then say that the raw may expire. The marker itself
    /// is not synced: retention does that before it lets raw go on its word, and until then a
    /// run without it is only read again.
    fn settle(&self, data: &Path) -> io::Result<()> {
        if !tombstone::no_links(data, &self.text) {
            return Ok(());
        }
        self.log.settle()?;
        write_visible(&self.text.join(RENDERED), self.through.as_bytes())
    }
}

/// The runs that wait, by their directories.
#[derive(Default)]
pub(super) struct Unsettled {
    runs: HashMap<PathBuf, Waiting>,

    /// When each began to wait. One taken out leaves its line here, which then finds no run
    /// or a younger one.
    order: VecDeque<(Instant, PathBuf)>,
}

impl Unsettled {
    pub(super) fn wait(&mut self, dir: &Path, run: Waiting) {
        self.order.push_back((run.since, dir.to_owned()));
        self.runs.insert(dir.to_owned(), run);
    }

    /// Take a run out for a visit, which may find it changed or deleted.
    pub(super) fn take(&mut self, dir: &Path) -> Option<Waiting> {
        self.runs.remove(dir)
    }

    /// Put back a run a visit found as it was, in its old place.
    pub(super) fn put_back(&mut self, dir: &Path, run: Waiting) {
        self.runs.insert(dir.to_owned(), run);
    }

    /// The oldest run that has waited long enough by `now`, or has to make room.
    fn due(&mut self, now: Instant) -> Option<(PathBuf, Waiting)> {
        while let Some((since, _)) = self.order.front()
            && (now.saturating_duration_since(*since) >= WRITTEN_BY || self.order.len() > MOST)
            && let Some((since, dir)) = self.order.pop_front()
        {
            if self.runs.get(&dir).is_some_and(|run| run.since == since)
                && let Some(run) = self.runs.remove(&dir)
            {
                return Some((dir, run));
            }
        }
        None
    }

    /// Settle every run, as once the wait is over.
    #[cfg(test)]
    pub(super) fn settle_all(&mut self, data: &Path) {
        while !self.order.is_empty() {
            self.settle(data, Instant::now() + WRITTEN_BY);
        }
    }

    /// Settle runs that have waited long enough by `now`: at least one, so that the queue
    /// does not outgrow its bound, and no more once [`WITHIN`] has passed. One that fails
    /// gets no marker, so the next sweep reads it again.
    pub(super) fn settle(&mut self, data: &Path, now: Instant) {
        let until = Instant::now() + WITHIN;
        while let Some((dir, run)) = self.due(now) {
            match run.settle(data) {
                Ok(()) => {}
                // Deleted or expired since, and its text with it.
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && (tombstone::is_tombstoned(&dir) || fs::metadata(&dir).is_err()) => {}
                Err(e) => eprintln!("ttx indexd: settle the text of {}: {e}", dir.display()),
            }
            if Instant::now() >= until {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Have a run called `name` wait from `since` on.
    fn wait(queue: &mut Unsettled, name: &str, since: Instant) {
        let run = Waiting {
            since,
            text: PathBuf::new(),
            log: Unsynced::default(),
            through: String::new(),
        };
        queue.wait(Path::new(name), run);
    }

    fn all_due(queue: &mut Unsettled, now: Instant) -> Vec<PathBuf> {
        std::iter::from_fn(|| queue.due(now).map(|(dir, _)| dir)).collect()
    }

    #[test]
    fn a_run_is_due_once_the_kernel_has_written_it_and_not_before() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let mut queue = Unsettled::default();
        wait(&mut queue, "first", start);
        wait(&mut queue, "second", start + second);
        assert!(all_due(&mut queue, start + WRITTEN_BY - second).is_empty());
        assert_eq!(
            all_due(&mut queue, start + WRITTEN_BY),
            [Path::new("first")]
        );
        assert_eq!(
            all_due(&mut queue, start + WRITTEN_BY + second),
            [Path::new("second")]
        );
    }

    #[test]
    fn the_oldest_make_room_and_no_more_than_that() {
        let start = Instant::now();
        let mut queue = Unsettled::default();
        for n in 0..MOST + 2 {
            wait(&mut queue, &n.to_string(), start);
        }
        assert_eq!(all_due(&mut queue, start), [Path::new("0"), Path::new("1")]);
        assert_eq!(queue.runs.len(), MOST);
    }

    #[test]
    fn a_run_indexed_again_waits_from_then_on() {
        let start = Instant::now();
        let later = start + Duration::from_secs(10);
        let mut queue = Unsettled::default();
        wait(&mut queue, "run", start);
        assert!(queue.take(Path::new("run")).is_some());
        wait(&mut queue, "run", later);
        assert!(all_due(&mut queue, start + WRITTEN_BY).is_empty());
        assert_eq!(all_due(&mut queue, later + WRITTEN_BY), [Path::new("run")]);
    }
}
