//! Whether a relay that starts on a terminal reads that terminal (POSITIONS P127): what is
//! typed while a script runs `ssh` goes to the far side only then. Which file its standard
//! input is, and never what goes through it.

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::aside::Aside;
use crate::{live, script};

/// How long capture waits for these looks, all of them together, until a second passes with no
/// wait: never more than this in any one second. One takes microseconds, unless the process
/// makes it slow.
pub(crate) const WAIT: Duration = Duration::from_millis(20);

/// A relay the kernel saw start on a terminal.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Relay {
    pub(crate) tgid: u32,

    /// When, on the kernel's monotonic clock.
    pub(crate) ts_ns: u64,

    /// Its terminal's number.
    pub(crate) index: i32,
}

/// Looks at relays as they start.
pub(crate) struct RelayInputs {
    aside: Aside<Relay, bool>,

    /// The most that is waited before a second passes with no wait.
    wait: Duration,
    waited: Waited,
}

impl RelayInputs {
    pub(crate) fn start(wait: Duration) -> io::Result<RelayInputs> {
        Ok(RelayInputs {
            aside: Aside::start("ttxd-relay-in", reads_terminal)?,
            wait,
            waited: Waited::default(),
        })
    }

    /// Whether the relay's standard input was seen to be its terminal. One that could not be
    /// looked at in time was not.
    pub(crate) fn is_terminal(&mut self, relay: Relay) -> bool {
        let asked = Instant::now();
        let left = self.wait.saturating_sub(self.waited.by(asked));
        if left.is_zero() {
            return false;
        }
        let answer = self.aside.ask(relay, left);
        let now = Instant::now();
        self.waited.add(now, now - asked);
        answer.unwrap_or(false)
    }
}

/// What was waited since a second last passed with no wait.
#[derive(Default)]
struct Waited {
    /// When the last wait ended.
    last: Option<Instant>,
    spent: Duration,
}

impl Waited {
    /// What still counts at `now`.
    fn by(&self, now: Instant) -> Duration {
        let counts = self
            .last
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(1));
        if counts { self.spent } else { Duration::ZERO }
    }

    /// A wait of `spent` ended at `now`.
    fn add(&mut self, now: Instant, spent: Duration) {
        self.spent = self.by(now) + spent;
        self.last = Some(now);
    }
}

/// Reading the link holds the file for a moment. A process that closes it in that moment
/// leaves the last close to this thread, and closing a socket can wait on another machine.
fn reads_terminal(relay: &Relay) -> bool {
    let Ok(input) = fs::read_link(format!("/proc/{}/fd/0", relay.tgid)) else {
        return false;
    };

    // After the link: the number was not another process's by then.
    let same =
        live::start_ticks(relay.tgid).is_some_and(|start| script::is_the_one(relay.ts_ns, start));
    same && names_terminal(&input, relay.index)
}

/// Whether a descriptor's link names the terminal numbered `index`, for a process that has it
/// as its controlling one.
fn names_terminal(link: &Path, index: i32) -> bool {
    link == Path::new("/dev/tty") || link == Path::new(&format!("/dev/pts/{index}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_input_is_the_terminal_only_by_its_number_or_as_the_controlling_one() {
        for (link, is) in [
            ("/dev/pts/3", true),
            ("/dev/tty", true),
            ("/dev/pts/33", false),
            ("/dev/pts/3 (deleted)", false),
            ("pipe:[3]", false),
            ("/dev/null", false),
        ] {
            assert_eq!(names_terminal(Path::new(link), 3), is, "{link}");
        }
    }

    #[test]
    fn slow_looks_share_one_wait_in_any_second() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut waited = Waited::default();
        assert_eq!(waited.by(start), Duration::ZERO);
        waited.add(start, WAIT / 2);
        waited.add(at(970), WAIT / 2);

        // Not anew a second after the first, which would be twice the wait within 30 ms.
        assert_eq!(waited.by(at(1000)), WAIT);
        assert_eq!(waited.by(at(1969)), WAIT);
        assert_eq!(waited.by(at(1970)), Duration::ZERO);
        waited.add(at(1970), WAIT / 2);
        assert_eq!(waited.by(at(1971)), WAIT / 2);
    }
}
