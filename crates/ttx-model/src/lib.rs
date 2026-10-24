//! Derived records (build step 5): boundaries read from shell markers in a
//! terminal's output, submissions from carriage returns on its input, and
//! commands derived from both. Pure: the caller walks the evidence and
//! feeds it in order; nothing here reads a file.
//!
//! Ids follow DISCOVERY decision 16: a command's id comes from its start
//! boundary's evidence coordinate alone, and a submission's from its
//! carriage-return input frame (decision 25a), so neither moves when an end
//! arrives or a rule changes. The rule version is provenance only.
//!
//! This slice derives commands from OSC 133 only (`osc133`, the strongest
//! method in decision 25f) with text from the marker's own command line
//! (fish's `cmdline_url`) or else the line rendered at the submission.
//! Every carriage return outside a full-screen program is a submission,
//! with the rendered line as its text; the weaker command methods that
//! would build on them (`fg-shell+CR`, `quiet-after-CR`) need the host's
//! foreground facts and come next.

mod osc;

pub use osc::{Mark, Scanner};
use ttx_id::Id;

/// Bump when derivation changes what it produces from the same evidence.
pub const RULE_VERSION: u32 = 1;

/// Where a piece of evidence sits: the segment (its header id), the byte
/// offset of the frame within it (resolvable through the seek index), and
/// the byte within an output frame's data (0 otherwise).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Coord {
    pub segment: Id,
    pub offset: u64,
    pub byte: u32,
}

/// Derivation method, weakest first (decision 25f's vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    Osc133,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::Osc133 => "osc133",
        }
    }
}

/// A return on the input path: a request to the shell (decision 25a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub id: Id,
    pub at: Coord,
    pub unix_ns: u64,
    /// The line on screen when the carriage return arrived.
    pub text: Option<String>,
}

/// A derived command: from its start boundary to its end, if seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub id: Id,
    pub start: Coord,
    pub start_ns: u64,
    /// `None` while running, or when the end was never seen.
    pub end_ns: Option<u64>,
    pub text: Option<String>,
    /// As the shell reported it (OSC 133 D), not a wait status.
    pub exit: Option<i32>,
    pub cwd: Option<String>,
    pub method: Method,
    pub submission: Option<Id>,
}

/// Feed one terminal's evidence in order; take the records at the end.
pub struct Deriver {
    terminal: Id,
    cwd: Option<String>,
    open: Option<Command>,
    /// Submissions not yet claimed by a command, oldest first (indices
    /// into `submissions`).
    unclaimed: std::collections::VecDeque<usize>,
    /// The submission whose line is still on screen, waiting for the
    /// cursor to leave it.
    awaiting: Option<usize>,
    /// Each command's claimed submission (index), for text that arrives
    /// after the command starts.
    claims: Vec<Option<usize>>,
    /// How many submissions existed when the last command started.
    before_last_start: usize,
    submissions: Vec<Submission>,
    commands: Vec<Command>,
}

impl Deriver {
    pub fn new(terminal: Id) -> Deriver {
        Deriver {
            terminal,
            cwd: None,
            open: None,
            unclaimed: std::collections::VecDeque::new(),
            awaiting: None,
            claims: Vec::new(),
            before_last_start: 0,
            submissions: Vec::new(),
            commands: Vec::new(),
        }
    }

    pub fn mark(&mut self, at: Coord, unix_ns: u64, mark: Mark) {
        match mark {
            Mark::Executed { cmdline } => {
                self.close(unix_ns, None);
                let claim = self.unclaimed.pop_front();
                self.before_last_start = self.submissions.len();
                self.claims.push(claim);
                let sub = claim.map(|i| &self.submissions[i]);
                let text = cmdline.or_else(|| sub.and_then(|s| s.text.clone()));
                self.open = Some(Command {
                    id: id(self.terminal, at, unix_ns),
                    start: at,
                    start_ns: unix_ns,
                    end_ns: None,
                    text,
                    exit: None,
                    cwd: self.cwd.clone(),
                    method: Method::Osc133,
                    submission: sub.map(|s| s.id),
                });
            }
            Mark::Finished { exit } => self.close(unix_ns, exit),
            // A new prompt without a D: the command ended unreported.
            // Returns from before the last command started that it did not
            // claim were its continuation lines (PS2, heredoc) or typeahead
            // that cannot be told apart from them: linked to nothing rather
            // than to the wrong command.
            Mark::PromptStart => {
                self.close(unix_ns, None);
                let before = self.before_last_start;
                self.unclaimed.retain(|&i| i >= before);
            }
            Mark::InputStart => {}
            Mark::Cwd(path) => self.cwd = Some(path),
        }
    }

    /// A carriage return on the input path. Its text usually arrives
    /// after it (the echo follows the keys): see [`Deriver::submitted_line`].
    /// A return typed while an earlier one still waits for its line is
    /// typeahead: its echo comes after output nobody can tell apart from
    /// it, so its text stays unknown.
    pub fn enter(&mut self, at: Coord, unix_ns: u64) {
        self.submissions.push(Submission {
            id: id(self.terminal, at, unix_ns),
            at,
            unix_ns,
            text: None,
        });
        let i = self.submissions.len() - 1;
        self.unclaimed.push_back(i);
        if self.awaiting.is_none() {
            self.awaiting = Some(i);
        }
    }

    /// Whether a submission is waiting for the cursor to leave its line.
    pub fn awaiting_line(&self) -> bool {
        self.awaiting.is_some()
    }

    /// The line the waiting submission left on screen, once the cursor
    /// left it.
    pub fn submitted_line(&mut self, line: &str) {
        let Some(i) = self.awaiting.take() else {
            return;
        };
        let line = line.trim_end();
        if !line.trim().is_empty() {
            self.submissions[i].text = Some(line.to_owned());
        }
    }

    /// Evidence was lost: whatever was open ends without an outcome.
    pub fn gap(&mut self, unix_ns: u64) {
        self.close(unix_ns, None);
        self.unclaimed.clear();
        self.awaiting = None;
    }

    /// The records, a command still open last with no end.
    pub fn finish(mut self) -> (Vec<Submission>, Vec<Command>) {
        if let Some(c) = self.open.take() {
            self.commands.push(c);
        }
        // A command that started before its submission's line was read
        // takes the line now.
        for (c, claim) in self.commands.iter_mut().zip(&self.claims) {
            if c.text.is_none()
                && let Some(i) = claim
            {
                c.text.clone_from(&self.submissions[*i].text);
            }
        }
        (self.submissions, self.commands)
    }

    fn close(&mut self, unix_ns: u64, exit: Option<i32>) {
        if let Some(mut c) = self.open.take() {
            c.end_ns = Some(unix_ns);
            c.exit = exit;
            self.commands.push(c);
        }
    }
}

/// Time-sortable by the evidence's wall clock, the rest a hash of the
/// terminal and the coordinate: the same evidence always gives the same id.
fn id(terminal: Id, at: Coord, unix_ns: u64) -> Id {
    let mut h = blake3::Hasher::new();
    h.update(&terminal.to_bytes());
    h.update(&at.segment.to_bytes());
    h.update(&at.offset.to_le_bytes());
    h.update(&at.byte.to_le_bytes());
    let mut r = [0u8; 16];
    r.copy_from_slice(&h.finalize().as_bytes()[..16]);
    Id::from_parts(unix_ns / 1_000_000, u128::from_le_bytes(r))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(offset: u64) -> Coord {
        Coord {
            segment: Id::from_u128(7),
            offset,
            byte: 0,
        }
    }

    #[test]
    fn a_marked_command_takes_its_text_exit_cwd_and_submission() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 10, Mark::Cwd("/src".into()));
        d.mark(at(2), 20, Mark::PromptStart);
        d.enter(at(3), 30);
        d.submitted_line("$ make");
        d.mark(
            at(4),
            40,
            Mark::Executed {
                cmdline: Some("make".into()),
            },
        );
        d.mark(at(5), 50, Mark::Finished { exit: Some(2) });
        let (subs, cmds) = d.finish();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].text.as_deref(), Some("$ make"));
        assert_eq!(cmds.len(), 1);
        let c = &cmds[0];
        assert_eq!(c.text.as_deref(), Some("make"));
        assert_eq!((c.start_ns, c.end_ns, c.exit), (40, Some(50), Some(2)));
        assert_eq!(c.cwd.as_deref(), Some("/src"));
        assert_eq!(c.submission, Some(subs[0].id));
    }

    #[test]
    fn without_a_marker_command_line_the_submitted_line_is_the_text() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.enter(at(3), 30);
        d.submitted_line("$ ls -l   ");
        d.mark(at(4), 40, Mark::Executed { cmdline: None });
        let (_, cmds) = d.finish();
        assert_eq!(cmds[0].text.as_deref(), Some("$ ls -l"));
        assert_eq!(cmds[0].end_ns, None, "still running");
    }

    #[test]
    fn a_prompt_or_a_gap_ends_an_unreported_command_without_an_exit() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 10, Mark::Executed { cmdline: None });
        d.mark(at(2), 20, Mark::PromptStart);
        d.mark(at(3), 30, Mark::Executed { cmdline: None });
        d.gap(40);
        let (_, cmds) = d.finish();
        let ends: Vec<_> = cmds.iter().map(|c| (c.end_ns, c.exit)).collect();
        assert_eq!(ends, vec![(Some(20), None), (Some(40), None)]);
    }

    #[test]
    fn ids_depend_on_the_start_evidence_only() {
        let run = |end: u64| {
            let mut d = Deriver::new(Id::from_u128(1));
            d.mark(at(4), 40, Mark::Executed { cmdline: None });
            d.mark(at(end), end, Mark::Finished { exit: Some(0) });
            d.finish().1[0].id
        };
        assert_eq!(run(50), run(90));
        let other = {
            let mut d = Deriver::new(Id::from_u128(2));
            d.mark(at(4), 40, Mark::Executed { cmdline: None });
            d.finish().1[0].id
        };
        assert_ne!(run(50), other, "another terminal, another id");
        assert_eq!(run(50).unix_millis(), 0, "dated by the start's clock");
    }

    #[test]
    fn typeahead_never_links_a_command_to_another_commands_return() {
        let mut d = Deriver::new(Id::from_u128(1));
        // `ls⏎pwd⏎` typed before any echo.
        d.enter(at(1), 10);
        d.enter(at(2), 11);
        d.submitted_line("$ ls");
        d.mark(at(3), 20, Mark::Executed { cmdline: None });
        d.mark(at(4), 30, Mark::Finished { exit: Some(0) });
        d.submitted_line("file-a");
        d.mark(at(5), 35, Mark::PromptStart);
        d.mark(at(6), 40, Mark::Executed { cmdline: None });
        let (subs, cmds) = d.finish();
        assert_eq!(subs[0].text.as_deref(), Some("$ ls"));
        assert_eq!(subs[1].text, None, "typeahead line unknown");
        assert_eq!(cmds[0].submission, Some(subs[0].id));
        // pwd's return came before ls started, like a continuation line:
        // unlinked, never linked wrong.
        assert_eq!(cmds[1].submission, None);
        assert_eq!(cmds[0].text.as_deref(), Some("$ ls"));
    }

    #[test]
    fn a_command_started_before_its_line_was_read_still_gets_it() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.enter(at(1), 10);
        d.mark(at(2), 20, Mark::Executed { cmdline: None });
        d.submitted_line("$ make");
        let (_, cmds) = d.finish();
        assert_eq!(cmds[0].text.as_deref(), Some("$ make"));
    }

    #[test]
    fn a_continuation_line_does_not_attach_to_the_next_command() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 1, Mark::PromptStart);
        d.enter(at(2), 10);
        d.submitted_line("$ echo 'one");
        d.enter(at(3), 11);
        d.submitted_line("> two'");
        d.mark(at(4), 20, Mark::Executed { cmdline: None });
        d.mark(at(5), 30, Mark::Finished { exit: Some(0) });
        d.mark(at(6), 31, Mark::PromptStart);
        d.enter(at(7), 40);
        d.submitted_line("$ pwd");
        d.mark(at(8), 50, Mark::Executed { cmdline: None });
        let (subs, cmds) = d.finish();
        assert_eq!(cmds[0].submission, Some(subs[0].id));
        assert_eq!(cmds[1].submission, Some(subs[2].id));
        assert_eq!(cmds[1].text.as_deref(), Some("$ pwd"));
    }
}
