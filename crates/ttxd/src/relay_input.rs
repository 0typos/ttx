//! Whether a relay that starts on a terminal reads that terminal (POSITIONS P127): what is
//! typed while a script runs `ssh` goes to the far side only then. Which file its standard
//! input is, and never what goes through it.

use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::aside::Shortly;
use crate::{live, script};

/// How long capture waits for slow looks at once, and again in each second: no more than 20 ms
/// in any one.
pub(crate) const WAIT: Duration = Duration::from_millis(10);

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
pub(crate) struct RelayInputs(Shortly<Relay, bool>);

impl RelayInputs {
    pub(crate) fn new(wait: Duration) -> RelayInputs {
        RelayInputs(Shortly::new("the input of a relay", reads_terminal, wait))
    }

    /// Whether the relay's standard input was seen to be its terminal. One that could not be
    /// looked at in time was not.
    pub(crate) fn is_terminal(&mut self, relay: Relay) -> bool {
        self.0.ask(relay).unwrap_or(false)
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
}
