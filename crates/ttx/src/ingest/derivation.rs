//! Command derivation from frames and process facts that reach the reader apart: the facts
//! come through another log, a little behind the frames, and are merged here by time (P110).

use std::collections::VecDeque;

use ttx_id::Id;
use ttx_model::{Coord, Deriver, Fact, Mark};

/// How far behind the newest frame a fact may be timed and still be merged from memory.
/// On the test host they reached the disk at most 0.11 s after they happened, and stood
/// there at most 3.6 s out of order. A later one asks for a replay.
const HORIZON_NS: u64 = 10_000_000_000;

/// Steps kept to merge late facts among, whatever time they span, and the bytes they may
/// hold: a stream of shell markers must not choose how much memory it takes.
const STEPS: usize = 4096;
const STEP_BYTES: usize = 1 << 20;

/// What a frame told the deriver.
enum Step {
    /// A `ttx shell`'s own word on what holds its terminal, in its place among its frames.
    Fact(u64, Fact),

    /// The relay commands the segment states, or that it states none.
    Relays(Option<Vec<String>>),

    Gap(u64),
    Mark {
        at: Coord,
        opening: Option<Coord>,
        unix_ns: u64,
        mark: Mark,
    },
    Prompt(String),
    Line(String),
    Queued(String),
    Enter(Coord, u64, Option<String>),
    Executed {
        at: Coord,
        unix_ns: u64,
        argv: Vec<String>,
        cwd: String,
    },
    Exited(Coord, u64, i32),
}

impl Step {
    fn apply(&self, deriver: &mut Deriver) {
        match self {
            Step::Fact(unix_ns, fact) => deriver.stated(*unix_ns, fact.clone()),
            Step::Relays(commands) => deriver.relay_commands(commands.clone()),
            Step::Gap(unix_ns) => deriver.gap(*unix_ns),
            Step::Mark {
                at,
                opening,
                unix_ns,
                mark,
            } => deriver.mark_at(*at, *opening, *unix_ns, mark.clone()),
            Step::Prompt(line) => deriver.prompt(line),
            Step::Line(line) => deriver.submitted_line(line),
            Step::Queued(principal) => deriver.queued(principal),
            Step::Enter(at, unix_ns, sender) => deriver.enter(*at, *unix_ns, sender.clone()),
            Step::Executed {
                at,
                unix_ns,
                argv,
                cwd,
            } => deriver.executed(*at, *unix_ns, argv, cwd),
            Step::Exited(at, unix_ns, status) => deriver.exited_at(Some(*at), *unix_ns, *status),
        }
    }

    /// The bytes of text it holds.
    fn bytes(&self) -> usize {
        match self {
            Step::Mark { mark, .. } => match mark {
                Mark::Cwd(text)
                | Mark::Executed {
                    cmdline: Some(text),
                } => text.len(),
                _ => 0,
            },
            Step::Prompt(text) | Step::Line(text) | Step::Queued(text) => text.len(),
            Step::Enter(_, _, sender) => sender.as_ref().map_or(0, String::len),
            Step::Executed { argv, cwd, .. } => {
                cwd.len() + argv.iter().map(String::len).sum::<usize>()
            }
            Step::Relays(commands) => commands.iter().flatten().map(String::len).sum(),
            Step::Fact(_, Fact::Exec { comm, .. }) => comm.len(),
            Step::Fact(..) | Step::Gap(_) | Step::Exited(..) => 0,
        }
    }
}

/// A deriver, and the facts it has been told: every one up to the time it reached.
#[derive(Clone)]
struct Point {
    deriver: Deriver,

    /// The latest time reached, once any was.
    reached: Option<u64>,

    /// How many of the facts, which are in time order, it was told.
    told: usize,
}

impl Point {
    /// Tell it the facts up to `at`, and say whether evidence was lost at one of them.
    fn reach(&mut self, at: u64, facts: &[(u64, Fact)]) -> bool {
        let mut gap = false;
        while let Some((t, fact)) = facts.get(self.told).filter(|(t, _)| *t <= at) {
            gap |= matches!(fact, Fact::Gap);
            self.deriver.fact(*t, fact.clone());
            self.told += 1;
        }
        self.reached = self.reached.max(Some(at));
        gap
    }

    /// Tell it the facts up to `at`, which it has reached only as far as they go: one that
    /// comes later, yet after the last of them, is still in its order.
    fn settle(&mut self, at: u64, facts: &[(u64, Fact)]) {
        let due = facts.partition_point(|(t, _)| *t <= at);
        if due > self.told {
            self.reach(facts[due - 1].0, facts);
        }
    }

    /// How many of the facts belong before what it has been told.
    fn due(&self, facts: &[(u64, Fact)]) -> usize {
        self.reached
            .map_or(0, |at| facts.partition_point(|(t, _)| *t <= at))
    }
}

/// One terminal's command derivation, right at any point for the facts known by then.
pub(super) struct Derivation {
    now: Point,

    /// As it stood before `steps`, to derive those again when a fact comes late.
    early: Point,

    /// The latest steps, each with the time reached at it.
    steps: VecDeque<(u64, Step)>,

    /// The bytes of text in `steps`.
    held: usize,

    /// When the facts were read: none that happened much before is still to come.
    facts_read: u64,

    /// Whether facts can come late: a run's commands are told by its own frames.
    late_facts: bool,

    /// How many losses of evidence `now` was told of.
    gaps: usize,

    /// A fact came that could not be merged: only a replay puts it in its place.
    missed: bool,
}

impl Derivation {
    pub(super) fn new(terminal: Id, late_facts: bool) -> Self {
        let start = Point {
            deriver: Deriver::new(terminal),
            reached: None,
            told: 0,
        };
        Self {
            now: start.clone(),
            early: start,
            steps: VecDeque::new(),
            held: 0,
            facts_read: u64::MAX,
            late_facts,
            gaps: 0,
            missed: false,
        }
    }

    /// The facts given from here on were read at `unix_ns`. Frames are read later, and may
    /// be of a later time by as long as that took.
    pub(super) fn facts_read(&mut self, unix_ns: u64) {
        self.facts_read = unix_ns;
    }

    /// Whether a fact came too late to be merged, so that this is not what a replay gives.
    pub(super) fn missed(&self) -> bool {
        self.missed
    }

    /// Put facts that came late in their place among the latest steps. `facts` holds all of
    /// them so far, in time order.
    pub(super) fn merge(&mut self, facts: &[(u64, Fact)]) {
        let due = self.now.due(facts);
        if due == self.now.told {
            return;
        }
        let early = self.early.due(facts);
        if early != self.early.told {
            self.missed = true;
            self.early.told = early;
        }
        let mut now = self.early.clone();
        for (at, step) in &self.steps {
            now.reach(*at, facts);
            step.apply(&mut now.deriver);
        }
        if let Some(at) = self.now.reached {
            now.reach(at, facts);
        }
        self.now = now;

        // A loss of evidence also ends what the reader of the frames was halfway through.
        let gaps = count_gaps(&facts[..due]);
        self.missed |= gaps != self.gaps;
        self.gaps = gaps;
    }

    /// A frame of time `at` comes next: the facts up to it come first. Says whether evidence
    /// was lost at one of them.
    pub(super) fn frame(&mut self, at: u64, facts: &[(u64, Fact)]) -> bool {
        let before = self.now.told;
        let gap = self.now.reach(at, facts);
        if gap {
            self.gaps += count_gaps(&facts[before..self.now.told]);
        }
        let settled = at.min(self.facts_read).saturating_sub(HORIZON_NS);
        while let Some((t, step)) = self.steps.pop_front() {
            if t >= settled && self.steps.len() < STEPS && self.held <= STEP_BYTES {
                self.steps.push_front((t, step));
                break;
            }
            self.held -= step.bytes();
            self.early.reach(t, facts);
            step.apply(&mut self.early.deriver);
        }
        // What is left is of no earlier time than `settled`, or there is nothing left.
        self.early.settle(settled, facts);
        gap
    }

    fn step(&mut self, step: Step) {
        step.apply(&mut self.now.deriver);
        if self.late_facts {
            self.held += step.bytes();
            self.steps
                .push_back((self.now.reached.unwrap_or_default(), step));
        }
    }

    /// A fact the recording's own frame states, unlike those that come from the host's log.
    pub(super) fn stated(&mut self, unix_ns: u64, fact: Fact) {
        self.step(Step::Fact(unix_ns, fact));
    }

    /// The segment read now states these relay commands, or none.
    pub(super) fn relay_commands(&mut self, stated: Option<Vec<String>>) {
        self.step(Step::Relays(stated));
    }

    /// The process group in front of the terminal's shell, for the facts known by now.
    pub(super) fn front(&self) -> Option<u32> {
        self.now.deriver.front()
    }

    pub(super) fn gap(&mut self, unix_ns: u64) {
        self.step(Step::Gap(unix_ns));
    }

    pub(super) fn mark_at(&mut self, at: Coord, opening: Option<Coord>, unix_ns: u64, mark: Mark) {
        self.step(Step::Mark {
            at,
            opening,
            unix_ns,
            mark,
        });
    }

    pub(super) fn prompt(&mut self, line: String) {
        self.step(Step::Prompt(line));
    }

    pub(super) fn submitted_line(&mut self, line: String) {
        self.step(Step::Line(line));
    }

    pub(super) fn queued(&mut self, principal: String) {
        self.step(Step::Queued(principal));
    }

    pub(super) fn enter(&mut self, at: Coord, unix_ns: u64, sender: Option<String>) {
        self.step(Step::Enter(at, unix_ns, sender));
    }

    pub(super) fn executed(&mut self, at: Coord, unix_ns: u64, argv: Vec<String>, cwd: String) {
        self.step(Step::Executed {
            at,
            unix_ns,
            argv,
            cwd,
        });
    }

    pub(super) fn exited_at(&mut self, at: Coord, unix_ns: u64, status: i32) {
        self.step(Step::Exited(at, unix_ns, status));
    }

    /// Whether a submission waits for its line. Of the facts only a loss of evidence
    /// changes it, and one that comes late asks for a replay.
    pub(super) fn awaiting_line(&self) -> bool {
        self.now.deriver.awaiting_line()
    }

    /// A run's own deriver: its commands are told by its frames alone, in order.
    pub(super) fn run(&mut self) -> &mut Deriver {
        &mut self.now.deriver
    }

    /// The deriver told every fact so far, as this goes on.
    pub(super) fn so_far(&self, facts: &[(u64, Fact)]) -> Deriver {
        let mut now = self.now.clone();
        now.reach(u64::MAX, facts);
        now.deriver
    }

    /// The deriver told every fact, at the end.
    pub(super) fn end(mut self, facts: &[(u64, Fact)]) -> Deriver {
        self.now.reach(u64::MAX, facts);
        self.now.deriver
    }
}

fn count_gaps(facts: &[(u64, Fact)]) -> usize {
    facts
        .iter()
        .filter(|(_, fact)| matches!(fact, Fact::Gap))
        .count()
}

#[cfg(test)]
mod tests {
    use ttx_model::{Command, Submission};

    use super::*;

    const SECOND: u64 = 1_000_000_000;

    /// A fixed sequence of numbers below what is asked (xorshift).
    struct Rolls(u64);

    impl Rolls {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    fn coord(n: u64) -> Coord {
        Coord {
            segment: Id::from_u128(1),
            offset: n,
            byte: 0,
        }
    }

    fn exec(pid: u32, sid: u32) -> Fact {
        Fact::Exec {
            pid,
            ppid: 1,
            pgid: pid,
            sid,
            comm: "sh".into(),
            reads_terminal: false,
        }
    }

    /// Feed the frame `n` of time `at`: a return, its echo, and now and then a marker.
    fn frame(d: &mut Derivation, n: u64, at: u64, facts: &[(u64, Fact)]) {
        d.frame(at, facts);
        match n % 7 {
            0 | 3 => d.enter(coord(n), at, Some(format!("uid{n}/bot"))),
            1 | 4 => d.submitted_line(format!("$ line {n}")),
            5 if n.is_multiple_of(5) => d.mark_at(coord(n), None, at, Mark::Cwd(format!("/{n}"))),
            _ => {}
        }
    }

    type Records = (Vec<Submission>, Vec<Command>);

    fn whole(frames: &[u64], facts: &[(u64, Fact)]) -> Records {
        let mut d = Derivation::new(Id::from_u128(9), true);
        for (n, at) in frames.iter().enumerate() {
            frame(&mut d, n as u64, *at, facts);
        }
        d.end(facts).finish()
    }

    /// Frames a tenth of a second apart, and a shell whose children take the terminal and
    /// give it back.
    fn evidence(rolls: &mut Rolls) -> (Vec<u64>, Vec<(u64, Fact)>) {
        let frames: Vec<u64> = (1..400).map(|n| 20 * SECOND + n * SECOND / 10).collect();
        let mut facts = vec![(20 * SECOND, exec(5, 5))];
        for pid in 100..200 {
            // Half of them at the very time of a frame.
            let at = match rolls.below(2) {
                0 => 20 * SECOND + rolls.below(400) * SECOND / 10,
                _ => 20 * SECOND + rolls.below(40 * SECOND),
            };
            facts.push((at, exec(pid, 5)));
            facts.push((at, Fact::Handoff { pgrp: pid }));
            let back = at + rolls.below(SECOND);
            facts.push((back, Fact::Exit { pid, status: 256 }));
            facts.push((back, Fact::Handoff { pgrp: 5 }));
        }
        facts.sort_by_key(|(at, _)| *at);
        (frames, facts)
    }

    #[test]
    fn facts_that_come_late_leave_what_a_replay_gives_at_every_point() {
        let mut rolls = Rolls(0x9e37_79b9_7f4a_7c15);
        for round in 0..4 {
            let (frames, facts) = evidence(&mut rolls);
            let come: Vec<u64> = facts
                .iter()
                .map(|(at, _)| at + rolls.below(5 * SECOND))
                .collect();
            let mut live = Derivation::new(Id::from_u128(9), true);
            for (n, at) in frames.iter().enumerate() {
                let known: Vec<_> = facts
                    .iter()
                    .zip(&come)
                    .filter(|(_, come)| *come <= at)
                    .map(|(fact, _)| fact.clone())
                    .collect();
                live.merge(&known);
                frame(&mut live, n as u64, *at, &known);
                assert_eq!(
                    live.so_far(&known).finish(),
                    whole(&frames[..=n], &known),
                    "round {round}, frame {n}"
                );
            }
            assert!(!live.missed(), "round {round}");
            live.merge(&facts);
            let replay = whole(&frames, &facts);
            assert!(!replay.1.is_empty(), "round {round}");
            assert_eq!(live.end(&facts).finish(), replay, "round {round}");
        }
    }

    #[test]
    fn a_fact_that_cannot_be_merged_is_said_to_be_missed() {
        let frames: Vec<u64> = (1..400).map(|n| 20 * SECOND + n * SECOND / 10).collect();
        for (late, missed) in [
            // The last frame is 59.9 s in.
            ((51 * SECOND, exec(5, 5)), false),
            ((49 * SECOND, exec(5, 5)), true),
            // A loss of evidence ends more than the commands.
            ((59 * SECOND, Fact::Gap), true),
        ] {
            let mut live = Derivation::new(Id::from_u128(9), true);
            for (n, at) in frames.iter().enumerate() {
                frame(&mut live, n as u64, *at, &[]);
            }
            let facts = [late];
            live.merge(&facts);
            assert_eq!(live.missed(), missed, "{facts:?}");
            live.merge(&facts);
            assert_eq!(live.missed(), missed, "{facts:?} again");
        }
    }

    #[test]
    fn a_flood_of_markers_keeps_a_bounded_number_of_steps() {
        let mut live = Derivation::new(Id::from_u128(9), true);
        for n in 0..3 * STEPS as u64 {
            live.frame(20 * SECOND, &[]);
            live.mark_at(coord(n), None, 20 * SECOND, Mark::PromptStart);
        }
        assert!(live.steps.len() <= STEPS + 1);
        for n in 0..100 {
            live.frame(20 * SECOND, &[]);
            live.mark_at(coord(n), None, 20 * SECOND, Mark::Cwd("x".repeat(1 << 16)));
        }
        assert!(live.held <= STEP_BYTES + (1 << 16), "{}", live.held);
        let held: usize = live.steps.iter().map(|(_, step)| step.bytes()).sum();
        assert_eq!(live.held, held);

        // Its time is among those let go of.
        live.merge(&[(20 * SECOND, exec(5, 5))]);
        assert!(live.missed());
    }

    #[test]
    fn frames_read_long_after_the_facts_leave_room_for_those_still_to_come() {
        let frames: Vec<u64> = (1..400).map(|n| 20 * SECOND + n * SECOND / 10).collect();
        let mut live = Derivation::new(Id::from_u128(9), true);
        live.facts_read(25 * SECOND);
        for (n, at) in frames.iter().enumerate() {
            frame(&mut live, n as u64, *at, &[]);
        }
        let facts = [
            (24 * SECOND, exec(5, 5)),
            (25 * SECOND, exec(100, 5)),
            (25 * SECOND, Fact::Handoff { pgrp: 100 }),
        ];
        live.merge(&facts);
        assert!(!live.missed());
        assert_eq!(live.end(&facts).finish(), whole(&frames, &facts));
    }

    #[test]
    fn a_fact_after_the_last_one_told_is_in_its_order_while_no_step_was_let_go() {
        let mut live = Derivation::new(Id::from_u128(9), true);
        live.frame(115 * SECOND, &[]);
        live.merge(&[(100 * SECOND, exec(5, 5))]);
        assert!(!live.missed());
    }
}
