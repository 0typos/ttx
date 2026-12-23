//! Who holds a `ttx shell`'s terminal, for its recording (P116): the shell, or the process
//! group of a program it runs. [`Front`] is told what the proxy saw and says what to record,
//! and where in the output it goes. It makes no calls of its own.
//!
//! The proxy looks before and after it reads, and the shell's own markers settle the order:
//! a shell gives its terminal away only after it said a command runs (OSC 133 C), and has it
//! back before it says one ended (D).

use ttx_id::Id;
use ttx_model::{Coord, Mark, Scanner};

/// The most groups kept beneath the holder.
const BENEATH: usize = 8;

/// A new holder of the terminal, found as output was read, with how much of that output came
/// before it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Turn {
    /// How much came before the shell said a command ended: where whoever held the terminal
    /// between the last holder and this one ([`Front::between`]) had it back. `at` where the
    /// output does not say.
    pub(crate) back: usize,

    pub(crate) at: usize,

    pub(crate) group: u32,
}

/// The process group last recorded as holding the terminal.
pub(crate) struct Front {
    /// The shell's own group.
    shell: u32,

    /// `None` where the recording does not say, as after a pause.
    holder: Option<u32>,

    /// The groups between the shell and the holder, the shell's end first: those that handed
    /// the terminal on and may have it back, or have ended.
    beneath: Vec<u32>,

    /// The name recorded for the holder's leader; empty before one is.
    name: String,

    /// The holder may have been named as it took the terminal, before it became its program.
    early: bool,

    scanner: Scanner,

    /// Which chunk of output is scanned: tells a marker that began in an earlier one.
    chunk: u64,
}

impl Front {
    /// A terminal that `shell` holds, whose name is recorded.
    pub(crate) fn new(shell: u32) -> Self {
        Self {
            shell,
            holder: Some(shell),
            beneath: Vec::new(),
            name: String::new(),
            early: false,
            scanner: Scanner::default(),
            chunk: 0,
        }
    }

    /// The recording was paused or goes on: nothing is known of what came between.
    pub(crate) fn forget(&mut self) {
        self.holder = None;
        self.beneath.clear();
        self.name.clear();
        self.scanner.reset();
    }

    /// `data` was read, and these groups held the terminal just before and just after.
    /// Answers the new holder.
    pub(crate) fn output(
        &mut self,
        data: &[u8],
        before: Option<u32>,
        after: Option<u32>,
    ) -> Option<Turn> {
        self.chunk += 1;
        let chunk = self.chunk;
        let start = Coord {
            segment: Id::from_u128(0),
            offset: chunk,
            byte: 0,
        };
        // Just past the last command said to run; where the first that ended says so.
        let (mut ran, mut ended) = (None, None);
        self.scanner
            .feed_at(data, start, |end, opening, mark| match mark {
                Mark::Executed { .. } => ran = Some(end + 1),
                Mark::Finished { .. } | Mark::PromptStart if ended.is_none() => {
                    let here = opening.filter(|at| at.offset == chunk);
                    ended = Some(here.map_or(0, |at| at.byte as usize));
                }
                _ => {}
            });
        let group = after?;
        let at = if group == self.shell {
            ended.or(ran)
        } else if ran.is_some() || before == after {
            ran
        } else {
            // It took the terminal since: the shell's word that it runs may still be unread.
            return None;
        };
        let at = at.unwrap_or(0);
        let back = ended.map_or(at, |ended| at.min(ended));
        self.take(group).then_some(Turn { back, at, group })
    }

    /// `group` holds the terminal as something is typed: whether that is news to record.
    pub(crate) fn take(&mut self, group: u32) -> bool {
        let news = self.holder != Some(group);
        if news {
            if let Some(last) = self.holder.filter(|last| *last != self.shell) {
                self.beneath.push(last);
            }
            if group == self.shell {
                self.beneath.clear();
            } else if let Some(at) = self.beneath.iter().position(|below| *below == group) {
                self.beneath.truncate(at);
            }
            if self.beneath.len() > BENEATH {
                self.beneath.remove(0);
            }
            self.holder = Some(group);
            self.name.clear();
            self.early = group != self.shell;
        }
        news
    }

    /// Whoever had the terminal back between the last holder and this one, unseen: the last
    /// holder ended (`ssh a; ssh b`), so it did not hand the terminal to this one. `None`
    /// where it still runs, and this one runs in it.
    pub(crate) fn between(&mut self, runs: impl Fn(u32) -> bool) -> Option<u32> {
        let last = self.beneath.len();
        while self.beneath.last().is_some_and(|group| !runs(*group)) {
            self.beneath.pop();
        }
        let ended = self.beneath.len() < last;
        ended.then(|| self.beneath.last().copied().unwrap_or(self.shell))
    }

    /// The holder to name once more, as it wrote again since it was first named.
    pub(crate) fn renamed(&mut self) -> Option<u32> {
        self.holder
            .filter(|_| std::mem::replace(&mut self.early, false))
    }

    /// The holder's leader is now called `comm`: whether to record that. The shell was named
    /// as the recording began.
    pub(crate) fn named(&mut self, comm: &str) -> bool {
        let news = self.holder != Some(self.shell) && self.name != comm;
        if news {
            comm.clone_into(&mut self.name);
        }
        news
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHELL: Option<u32> = Some(10);
    const SSH: Option<u32> = Some(20);
    const RUNS: &[u8] = b"ssh far\r\n\x1b]133;C\x07";
    const PROMPT: &[u8] = b"\x1b]133;D;0\x07\x1b]133;A\x07$ \x1b]133;B\x07";

    fn turn(at: usize, group: u32) -> Option<Turn> {
        Some(Turn {
            back: at,
            at,
            group,
        })
    }

    fn held_by_ssh() -> Front {
        let mut front = Front::new(10);
        assert!(front.take(20));
        front
    }

    #[test]
    fn a_program_takes_the_terminal_after_the_shell_said_it_runs() {
        // The far prompt came with the same read, or with the next one.
        let mut front = Front::new(10);
        let both = [RUNS, PROMPT].concat();
        assert_eq!(front.output(&both, SSH, SSH), turn(RUNS.len(), 20));
        let mut front = Front::new(10);
        assert_eq!(front.output(RUNS, SHELL, SHELL), None);
        assert_eq!(front.output(PROMPT, SSH, SSH), turn(0, 20));
        assert_eq!(front.output(PROMPT, SSH, SSH), None, "said once");
    }

    #[test]
    fn a_program_that_took_the_terminal_since_the_read_waits_for_the_shells_word() {
        let mut front = Front::new(10);
        assert_eq!(front.output(b"ssh far\r\n", SHELL, SSH), None);
        let mark = b"\x1b]133;C\x07";
        assert_eq!(front.output(mark, SSH, SSH), turn(mark.len(), 20));
    }

    #[test]
    fn the_shell_has_the_terminal_back_before_it_says_the_command_ended() {
        assert_eq!(held_by_ssh().output(PROMPT, SSH, SHELL), turn(0, 10));
        // The far side's last command ran and never said it ended.
        let mark: &[u8] = b"\x1b]133;C\x07";
        let last = [mark, b"exit\r\n", PROMPT].concat();
        let at = mark.len() + 6;
        assert_eq!(held_by_ssh().output(&last, SSH, SHELL), turn(at, 10));
        // A line typed ahead runs at once: both markers are the shell's.
        let ahead = [PROMPT, RUNS].concat();
        assert_eq!(held_by_ssh().output(&ahead, SHELL, SHELL), turn(0, 10));
        // A marker that began in an earlier read.
        let mut front = held_by_ssh();
        assert_eq!(front.output(b"bye\x1b]133", SSH, SSH), None);
        assert_eq!(front.output(b";D;0\x07", SHELL, SHELL), turn(0, 10));
    }

    /// The next command was typed ahead, so one read has the end of the last, the prompt and
    /// the start of the next: what the shell says there is not the last holder's.
    #[test]
    fn a_line_typed_ahead_leaves_the_shell_its_markers_between_two_programs() {
        let mut front = held_by_ssh();
        let bye = b"bye\r\n";
        let data = [bye, PROMPT, RUNS].concat();
        let turn = front.output(&data, Some(30), Some(30));
        let (back, at, group) = (bye.len(), data.len(), 30);
        assert_eq!(turn, Some(Turn { back, at, group }));
        assert_eq!(front.between(|_| false), Some(10));
    }

    #[test]
    fn a_holder_that_ended_did_not_hand_the_terminal_on() {
        // `ssh a; ssh b`: the shell had it between them.
        let mut front = held_by_ssh();
        assert!(front.take(30));
        assert_eq!(front.between(|_| false), Some(10));
        assert_eq!(front.between(|_| false), None, "said once");
        // A nested shell runs one program, then another.
        let mut front = held_by_ssh();
        assert!(front.take(30));
        assert_eq!(front.between(|_| true), None);
        assert!(front.take(40));
        assert_eq!(front.between(|group| group == 20), Some(20));
        // Back with the nested shell itself, then with the terminal's.
        assert!(front.take(20));
        assert_eq!(front.between(|_| false), None);
        assert!(front.take(10));
        assert_eq!(front.between(|_| false), None);
    }

    #[test]
    fn a_name_is_news_once_for_each_holder_and_never_the_shells() {
        let mut front = Front::new(10);
        assert!(!front.named("bash"));
        assert!(front.take(20) && front.named("bash"));
        assert!(!front.take(20) && !front.named("bash"));
        assert!(front.named("ssh"), "it became its program");
        assert_eq!((front.renamed(), front.renamed()), (SSH, None));
        front.forget();
        assert!(front.take(20) && front.named("ssh"));
    }
}
