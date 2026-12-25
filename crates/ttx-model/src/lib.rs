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
//! Commands come from OSC 133 where the shell sends it (`osc133`, the
//! strongest method in decision 25f), with text from the marker's own
//! command line (fish's `cmdline_url`) or else the submitted line. On a
//! terminal with no markers, the host's process facts (exec, exit, and
//! foreground handoffs on that tty, from the daemon) give the weaker
//! methods: a return while the shell holds the foreground starts a
//! `fg-shell+CR` command, which ends when the foreground comes back to the
//! shell (or at the next such return) and takes the exit status of the
//! shell's first child; a return while a listed relay client (ssh) holds
//! the foreground starts a `quiet-after-CR` command, the far side's
//! commands seen only as lines. Every return outside a full-screen program
//! is a submission, with the line it left on screen as its text.

mod osc;

pub use osc::{Mark, Scanner};
use std::collections::VecDeque;
use ttx_id::Id;

/// Bump when derivation changes what it produces from the same evidence: every recording is
/// then read again.
// Still 8 though the prompt is read only up to the cursor since 2026-12-23: a closed
// recording indexed before keeps a command text that lost its first key (`ree -h`) until it
// is read again, which was not worth reading every store again for. Nor was who gave each
// line (P115), nor a return at an empty prompt no longer taken for the next command's.
pub const RULE_VERSION: u32 = 8;

/// Foreground commands whose far side is across a network hop: a return
/// while one holds the foreground is a remote command (DISCOVERY, Relay
/// rule 3; the daemon's default list, and a recording's that states no other).
pub const RELAY_COMMANDS: &[&str] = &["ssh", "mosh-client", "telnet", "et", "kubectl"];

/// The recorder's own program: a session it runs or shows has a recording of its own.
const RECORDER: &str = "ttx";

/// A process fact from the host's evidence, about this terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// A process with this terminal as its controlling tty exec'd, or a
    /// session leader took the terminal.
    Exec {
        pid: u32,
        ppid: u32,
        pgid: u32,
        sid: u32,
        comm: String,

        /// A relay whose standard input was seen to be this terminal.
        reads_terminal: bool,
    },
    /// A process ended with this wait status.
    Exit { pid: u32, status: i32 },
    /// The foreground process group became `pgrp`.
    Handoff { pgrp: u32 },
    /// The host lost process evidence here.
    Gap,
}

/// A correction to the derived commands, at an evidence coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assert {
    /// No command starts here.
    Reject(Coord),
    /// A command starts at this submission's return.
    Split(Coord),
    /// The command starting here is part of the one before it.
    Merge(Coord),
}

/// A wait status as a shell reports it: the code, or 128 plus the signal.
pub fn exit_code(status: i32) -> i32 {
    if status & 0x7f == 0 {
        (status >> 8) & 0xff
    } else {
        128 + (status & 0x7f)
    }
}

/// Where a piece of evidence sits: the segment (its header id), the byte
/// offset of the frame within it (resolvable through the seek index), and
/// the byte within an output frame's data (0 otherwise).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Coord {
    pub segment: Id,
    pub offset: u64,
    pub byte: u32,
}

/// The exact half-open byte range for the output of a completed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputBounds {
    pub from: Coord,
    pub to: Coord,
    /// Segments containing the beginning and confirmation of the boundary evidence.
    pub first_witness: Id,
    pub last_witness: Id,
}

impl OutputBounds {
    /// Keep a range only if its coordinates are ordered in the recording.
    pub fn new(from: Coord, to: Coord, first_witness: Id, last_witness: Id) -> Option<Self> {
        (first_witness <= from.segment && from <= to && to.segment <= last_witness).then_some(
            Self {
                from,
                to,
                first_witness,
                last_witness,
            },
        )
    }
}

/// Derivation method, weakest first (decision 25f's vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    QuietAfterCr,
    /// The recorder started the program itself, from a submitted argv (an
    /// agent-owned terminal): text, start, and exit are exact.
    ExecArgv,
    /// The kernel saw the program started, with what it was started with (a run: a command
    /// with no terminal): arguments and start are observed. Exit and output can arrive later.
    KernelArgv,
    FgShellCr,
    Osc133,
    /// A human changed the boundaries with `ttx index assert`.
    Asserted,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::QuietAfterCr => "quiet-after-CR",
            Method::ExecArgv => "exec-argv",
            Method::KernelArgv => "kernel-argv",
            Method::FgShellCr => "fg-shell+CR",
            Method::Osc133 => "osc133",
            Method::Asserted => "asserted",
        }
    }

    pub fn from_name(name: &str) -> Option<Method> {
        [
            Method::QuietAfterCr,
            Method::ExecArgv,
            Method::KernelArgv,
            Method::FgShellCr,
            Method::Osc133,
            Method::Asserted,
        ]
        .into_iter()
        .find(|m| m.name() == name)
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
    /// Who submitted it, where the recording says: a sender's name, `keyboard`, or `via` the
    /// program that wrote it to an observed terminal.
    pub principal: Option<String>,
}

/// A derived command: from its start boundary to its end, if seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub id: Id,
    pub start: Coord,
    pub start_ns: u64,
    /// `None` while running, or when the end was never seen.
    pub end_ns: Option<u64>,
    /// Present when raw evidence established both output endpoints.
    pub output: Option<OutputBounds>,
    pub text: Option<String>,
    /// As the shell reported it (OSC 133 D), not a wait status.
    pub exit: Option<i32>,
    pub cwd: Option<String>,
    pub method: Method,
    pub submission: Option<Id>,
    /// Who submitted it, where the recording says (decision 25c), as in [`Submission`].
    pub principal: Option<String>,
    /// For a run's command: the process it was, and the process that started it. What one
    /// source program started, directly or through a shell it ran, is told by these.
    /// For a terminal's command that was given to a program another command ran (the far
    /// side of `ssh`, a nested shell), `ppid` is the process group that held the terminal,
    /// and `pid` of the command that ran it is the same number (P116).
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    /// For a run's command: where its standard output and error pointed as it started,
    /// in words (`stdout: file "/tmp/out" · stderr: same`).
    pub stdio: Option<String>,
    /// For a run's command: which it was to the kernel, by which what it wrote is found.
    pub cid: Option<u64>,
    /// The runtime-qualified container ID of the initial launch, when observed.
    pub container: Option<String>,
    /// Bytes it wrote: a terminal's command, between its output bounds; a run's, to the
    /// destinations followed. None where that is not known.
    pub output_bytes: Option<u64>,
}

/// The most levels kept apart. A program can hand its terminal round as often as it likes.
const LEVELS: usize = 8;

/// The commands given to one holder of the terminal: the session's own shell, or a process
/// group in front of it, whose prompts, lines and markers are its own and not the shell's
/// (P116). A command here says nothing of when the one that runs beneath it began or ended.
#[derive(Clone, Default)]
struct Level {
    /// The process group that holds the terminal; `None` for the session's shell, and for
    /// everything where the holder is not known.
    group: Option<u32>,

    cwd: Option<String>,

    /// The command running at this level, an index into `commands`.
    open: Option<usize>,

    open_witness: Option<Id>,

    /// Submissions not yet claimed by a command, oldest first (indices
    /// into `submissions`).
    unclaimed: VecDeque<usize>,

    /// Those of them given at a prompt with nothing after it. The next prompt drops them: a
    /// shell runs nothing for one, so no later command is theirs.
    blank: Vec<usize>,

    /// Any OSC 133 marker seen: the shell reports its own commands.
    marked: bool,

    /// The open weak command's job: its process group (the first one
    /// other than the shell's to exec), how many processes exec'd in it,
    /// the first one's exit, and whether the foreground left the shell.
    job: Option<u32>,

    job_execs: u32,

    lead: Option<u32>,

    lead_exit: Option<i32>,

    left_shell: bool,

    /// The prompt's text up to the input start (OSC 133 B), cut from the
    /// front of a submitted line (decision 25e: the command is what was
    /// typed, not the prompt).
    prompt: Option<String>,

    /// Submissions that existed at the last B, and whether no command ran
    /// since: a prompt repainted before the command ran (zsh reset-prompt,
    /// transient prompts) keeps the return typed at it.
    at_b: usize,

    at_prompt: bool,

    /// Its group had the terminal back from another in front of it, as a shell has from its
    /// jobs.
    had_back: bool,
}

impl Level {
    /// A new command is to run: its job is not known yet.
    fn no_job(&mut self) {
        self.job = None;
        self.job_execs = 0;
        self.lead = None;
        self.lead_exit = None;
    }
}

/// Feed one terminal's evidence in order; take the records at the end.
#[derive(Clone)]
pub struct Deriver {
    terminal: Id,

    /// The session's shell first, then who it handed the terminal to, and so on. Never empty.
    levels: Vec<Level>,

    /// The submission whose line is still on screen, waiting for the
    /// cursor to leave it.
    awaiting: Option<usize>,

    /// Each command's claimed submission (index), for text that arrives
    /// after the command starts.
    claims: Vec<Option<usize>>,

    submissions: Vec<Submission>,

    /// In the order they started, the ones still running among them.
    commands: Vec<Command>,

    /// A run's commands, which overlap: kept apart from a terminal's
    /// until the end, with the processes still running by tgid.
    launches: Vec<Command>,

    running: std::collections::HashMap<u32, usize>,

    procs: std::collections::HashMap<u32, Fact>,

    /// The relay commands the recording states; [`RELAY_COMMANDS`] where it states none.
    relay_commands: Option<Vec<String>>,

    /// The session leader on this terminal.
    shell: Option<u32>,

    /// The group in the foreground; `None` again once its leader ended.
    foreground: Option<u32>,

    /// The group the terminal was last handed to, whether or not its leader still runs: the
    /// rest of a pipeline (`true | ssh host`) goes on holding it.
    held: Option<u32>,

    /// The groups in front of the shell that marked their commands: a level is dropped when
    /// its group gives the terminal up, and the group can have it back (`fg`).
    marking: std::collections::HashSet<u32>,

    /// The recording itself says who holds the terminal, as a `ttx shell`'s does. Its
    /// commands come from marks alone: such a recording never had any by guess.
    stated: bool,

    asserts: Vec<Assert>,

    /// The principal of the last queue submission not yet executed.
    queued_by: Option<String>,

    /// The command a `ttx shell` was started with (an index into `commands`), and the segment
    /// it began in while its output is known whole. It is no level's: none of the marks of the
    /// commands given in the session says that it ended.
    session: Option<(usize, Option<Id>)>,
}

impl Deriver {
    pub fn new(terminal: Id) -> Deriver {
        Deriver {
            terminal,
            levels: vec![Level::default()],
            awaiting: None,
            claims: Vec::new(),
            submissions: Vec::new(),
            commands: Vec::new(),
            launches: Vec::new(),
            running: std::collections::HashMap::new(),
            procs: std::collections::HashMap::new(),
            relay_commands: None,
            shell: None,
            foreground: None,
            held: None,
            marking: std::collections::HashSet::new(),
            stated: false,
            asserts: Vec::new(),
            queued_by: None,
            session: None,
        }
    }

    /// The process group in front of the session's shell, where that is known.
    pub fn front(&self) -> Option<u32> {
        let shell = self.shell?;
        self.held.filter(|group| *group != shell)
    }

    /// The group that reads what is typed, or `None` where that is the shell's as far as anyone
    /// can tell. A relay seen to read the terminal does so also once its group's leader ended
    /// (`echo host | xargs -o ssh`).
    fn reader(&self) -> Option<u32> {
        let left = || self.held.filter(|group| self.relayed(*group));
        self.foreground.or_else(left)
    }

    /// The level of whoever holds the terminal now.
    fn level(&mut self) -> &mut Level {
        let front = self.front();
        let known = self.levels.last().is_some_and(|top| top.group == front);
        if front.is_some() && !known && self.levels.len() < LEVELS {
            self.levels.push(Level {
                group: front,
                marked: front.is_some_and(|group| self.marking.contains(&group)),
                ..Level::default()
            });
        }
        self.top()
    }

    /// The last level, whoever holds the terminal.
    fn top(&mut self) -> &mut Level {
        self.levels
            .last_mut()
            .expect("invariant: the shell's level is never dropped")
    }

    /// Where a command given now runs. A nested shell that has not said starts where it was
    /// run; a far side that has not is another host's, and not known.
    fn cwd(&self) -> Option<String> {
        for level in self.levels.iter().rev() {
            if level.cwd.is_some() || level.group.is_some_and(|group| self.relayed(group)) {
                return level.cwd.clone();
            }
        }
        None
    }

    /// Whether process `pid` is a relay client.
    fn relays(&self, pid: u32) -> bool {
        let Some(Fact::Exec { comm, .. }) = self.procs.get(&pid) else {
            return false;
        };
        match &self.relay_commands {
            Some(stated) => stated.contains(comm),
            None => RELAY_COMMANDS.contains(&comm.as_str()),
        }
    }

    /// Whether what is typed with `group` in the foreground goes to a relay's far side: its
    /// leader is one, or a member that was seen to read the terminal, as where a script runs
    /// `ssh`. Any other member reads something else (`git push` gives its `ssh` a pipe).
    fn relayed(&self, group: u32) -> bool {
        let reads = |(pid, fact): (&u32, &Fact)| {
            matches!(fact, Fact::Exec { pgid, reads_terminal: true, .. } if *pgid == group)
                && self.relays(*pid)
        };
        self.relays(group) || self.procs.iter().any(reads)
    }

    /// What is a relay from here on: the commands the recording states, or with `None` the
    /// built-in ones.
    pub fn relay_commands(&mut self, stated: Option<Vec<String>>) {
        self.relay_commands = stated;
    }

    /// Whether ttx holds the terminal: `ttx shell`, `attach`, `exec` or `replay`. The marks that
    /// pass through are another session's, whose own recording has its commands, with who gave
    /// them. Here they are what ttx wrote (P117).
    fn shows_session(&self) -> bool {
        let is_ttx = |pid: u32| {
            matches!(self.procs.get(&pid), Some(Fact::Exec { comm, .. })
                if comm.as_str() == RECORDER)
        };
        // `exec ttx shell` keeps the session leader's pid.
        let Some(group) = self.front() else {
            return self.shell.is_some_and(is_ttx);
        };
        // Also behind another program that leads the group: `sudo ttx shell`, or a script that
        // ends in it. Not beside a relay or a shell with marks of its own, for which a `ttx`
        // is something else that runs there.
        let within = || {
            let mut members = self.procs.iter().filter_map(|(pid, fact)| {
                matches!(fact, Fact::Exec { pgid, .. } if *pgid == group).then_some(*pid)
            });
            members.clone().any(is_ttx) && !members.any(|pid| self.relays(pid))
        };
        is_ttx(group) || (!self.marking.contains(&group) && within())
    }

    /// Whoever held the terminal above level `keep` holds it no more: what still ran there
    /// ended, with no exit seen.
    fn drop_above(&mut self, keep: usize, unix_ns: u64) {
        while self.levels.len() > keep + 1 {
            self.close(unix_ns, None);
            self.levels.pop();
        }
    }

    /// Whether the group of an exec is a shell's own, whose relays it runs beneath itself
    /// (`x=$(ssh host ls)`, a completion): the session leader's, one that had the terminal back
    /// from a job, or one that marked its commands or said where it is before the relay started.
    /// A script does none of these, but the far side of a relay it runs may do the last two.
    fn is_a_shells(&self, pgid: u32, sid: u32) -> bool {
        let says = self.marking.contains(&pgid)
            || self
                .levels
                .iter()
                .any(|level| level.group == Some(pgid) && level.cwd.is_some());
        let ran_jobs = self
            .levels
            .iter()
            .any(|level| level.group == Some(pgid) && level.had_back);
        pgid == sid || ran_jobs || (says && !self.relayed(pgid))
    }

    /// The far side is gone when the relay a script ran ends (`exited`) and its group has no
    /// other: what still ran there ended too, and the next one's says anew where it is and what
    /// it marks. A relay that leads its group is left to the handoff that follows.
    fn far_side_ended(&mut self, unix_ns: u64, exited: Option<Fact>) {
        let Some(Fact::Exec {
            pid,
            pgid,
            reads_terminal: true,
            ..
        }) = exited
        else {
            return;
        };
        if pid == pgid || self.relayed(pgid) {
            return;
        }
        self.marking.remove(&pgid);
        if let Some(i) = self.levels.iter().position(|l| l.group == Some(pgid)) {
            self.close_at(i, unix_ns, None);
            self.levels.remove(i);
        }
    }

    /// The line as it stood when input started: the prompt.
    pub fn prompt(&mut self, line: &str) {
        let p = line.trim_end();
        self.level().prompt = (!p.is_empty()).then(|| p.to_owned());
    }

    /// A correction, applied in order after derivation.
    pub fn assert(&mut self, a: Assert) {
        self.asserts.push(a);
    }

    /// A fact the recording itself states. The first of them can be lost with the segment it
    /// was in, so each names the shell anew.
    pub fn stated(&mut self, unix_ns: u64, fact: Fact) {
        self.stated = true;
        if let Fact::Exec { sid, .. } = fact {
            self.shell.get_or_insert(sid);
        }
        self.fact(unix_ns, fact);
    }

    /// A process fact about this terminal, in time order with the rest.
    pub fn fact(&mut self, unix_ns: u64, mut fact: Fact) {
        if let Fact::Exec {
            pgid,
            sid,
            reads_terminal: reads @ true,
            ..
        } = &mut fact
        {
            *reads = !self.is_a_shells(*pgid, *sid);
        }
        match &fact {
            Fact::Exec {
                pid,
                pgid,
                sid,
                comm,
                ..
            } => {
                if pid == sid {
                    self.shell = Some(*pid);
                }
                // Another program, or another process of that number, has yet to mark.
                let same = matches!(self.procs.get(pid), Some(Fact::Exec { comm: was, .. })
                    if was == comm);
                if !same {
                    self.marking.remove(pid);
                }
                // A process in the group that holds a level is the prompt's or a
                // substitution's, or one more of the job that runs beneath it.
                let above = self
                    .levels
                    .iter()
                    .position(|level| level.group == Some(*pgid))
                    .unwrap_or(self.levels.len());
                let own = Some(*pgid) == self.shell;
                let runs = self.levels[..above]
                    .iter_mut()
                    .rfind(|level| level.open.is_some())
                    .filter(|_| !own);
                if let Some(level) = runs {
                    match level.job {
                        None => {
                            level.job = Some(*pgid);
                            level.lead = Some(*pid);
                            level.job_execs = 1;
                        }
                        Some(j) if j == *pgid => level.job_execs += 1,
                        Some(_) => {}
                    }
                }
                self.procs.insert(*pid, fact);
            }
            Fact::Exit { pid, status } => {
                for level in &mut self.levels {
                    if level.lead == Some(*pid) {
                        level.lead_exit = Some(exit_code(*status));
                    }
                }
                if self.shell == Some(*pid) {
                    self.drop_above(0, unix_ns);
                    self.close(unix_ns, None);
                    self.shell = None;
                }
                // The foreground group's leader ended and nobody took the
                // terminal back (E10): the foreground is the shell's again
                // as far as anyone can tell.
                // The command itself ends at the reclaim or the next return:
                // a pipeline's other members may still run.
                if self.foreground == Some(*pid) {
                    self.foreground = None;
                }
                let gone = self.procs.remove(pid);
                self.far_side_ended(unix_ns, gone);
            }
            Fact::Handoff { pgrp } => {
                self.foreground = Some(*pgrp);
                self.held = Some(*pgrp);
                if Some(*pgrp) == self.shell {
                    self.drop_above(0, unix_ns);
                    if self.weak_open() && self.levels[0].left_shell {
                        self.close(unix_ns, None);
                    }
                } else {
                    // Back with a nested shell: its own job gave the terminal up.
                    let back = self.levels.iter().position(|l| l.group == Some(*pgrp));
                    if let Some(level) = back {
                        self.levels[level].had_back |= self.levels.len() > level + 1;
                        self.drop_above(level, unix_ns);
                    }
                    self.levels[0].left_shell = true;
                    self.level();
                }
            }
            Fact::Gap => {
                // Its end can be among what was lost, and nothing else would tell: rather a
                // session's commands here too than the shell's own nowhere.
                self.procs.retain(
                    |_, fact| !matches!(fact, Fact::Exec { comm, .. } if comm.as_str() == RECORDER),
                );
                // Nor would anything tell that a relay beneath a script ended, and what the
                // script then asks is no command.
                for fact in self.procs.values_mut() {
                    if let Fact::Exec { reads_terminal, .. } = fact {
                        *reads_terminal = false;
                    }
                }
                self.gap(unix_ns);
            }
        }
    }

    /// Whether the session's shell runs a command its markers did not tell of.
    fn weak_open(&self) -> bool {
        self.levels[0]
            .open
            .is_some_and(|i| self.commands[i].method < Method::Osc133)
    }

    /// The method a return starts a command with, on an unmarked terminal.
    fn weak_method(&self) -> Option<Method> {
        let shell = self.shell.filter(|_| !self.shows_session())?;
        // No handoff seen: the shell has held the foreground throughout.
        let fg = self.reader().unwrap_or(shell);
        if self.relayed(fg) {
            // Also `exec ssh host`, which keeps the session leader's pid.
            Some(Method::QuietAfterCr)
        } else {
            (fg == shell).then_some(Method::FgShellCr)
        }
    }

    /// Start a command at the level of whoever holds the terminal, after the one before it
    /// there; `claim` is the submission it is linked to.
    fn begin(&mut self, mut command: Command, claim: Option<usize>, witness: Option<Id>) {
        self.close(command.start_ns, None);
        let i = self.commands.len();
        let top = self.levels.len() - 1;
        if let Some(group) = self.levels[top].group {
            // One line can run several (`ssh a; ssh b`): it goes by the first one's number,
            // and so does all that was given to any of them.
            let runs = self.levels[top - 1].open;
            command.ppid = Some(runs.map_or(group, |i| *self.commands[i].pid.get_or_insert(group)));
        } else if let Some((i, _)) = self.session {
            // Given to an `ssh` the session was started with. Any other program there is the
            // session's own shell, and a command given to that has no holder.
            command.ppid = self.commands[i].pid.filter(|pid| self.relays(*pid));
        }
        let level = &mut self.levels[top];
        level.no_job();
        level.open_witness = witness;
        level.open = Some(i);
        self.claims.push(claim);
        self.commands.push(command);
    }

    pub fn mark(&mut self, at: Coord, unix_ns: u64, mark: Mark) {
        self.mark_at(at, None, unix_ns, mark);
    }

    /// Derive a marker using its terminal byte for identity and opening for clipping.
    pub fn mark_at(&mut self, at: Coord, opening: Option<Coord>, unix_ns: u64, mark: Mark) {
        if self.shows_session() {
            return;
        }
        let cwd = self.cwd();
        let level = self.level();
        if !matches!(mark, Mark::Cwd(_)) {
            level.marked = true;
            if let Some(group) = level.group {
                self.marking.insert(group);
            }
        }
        let level = self.top();
        match mark {
            Mark::Executed { cmdline } => {
                level.at_prompt = false;
                let unclaimed = level.unclaimed.clone();
                let claim = level.unclaimed.pop_front();
                // The command is linked to its first line, but any of the returns not
                // claimed yet may be the one that ran it, so who gave it is known only
                // where they agree.
                let mut givers = unclaimed
                    .iter()
                    .map(|&i| self.submissions[i].principal.as_ref());
                let first = givers.next().flatten();
                let principal = first.filter(|p| givers.all(|g| g == Some(p))).cloned();
                let sub = claim.map(|i| &self.submissions[i]);
                let command = Command {
                    container: None,
                    output_bytes: None,
                    id: command_id(self.terminal, at, unix_ns),
                    start: at,
                    start_ns: unix_ns,
                    end_ns: None,
                    output: None,
                    text: cmdline.or_else(|| sub.and_then(|s| s.text.clone())),
                    exit: None,
                    cwd,
                    method: Method::Osc133,
                    submission: sub.map(|s| s.id),
                    principal,
                    pid: None,
                    ppid: None,
                    stdio: None,
                    cid: None,
                };
                self.begin(command, claim, opening.map(|opening| opening.segment));
            }
            Mark::Finished { exit } => {
                if let (Some(_), Some(opening)) = (exit, opening) {
                    self.set_output_bounds(Method::Osc133, opening, at.segment);
                }
                self.close(unix_ns, exit);
            }
            // A new prompt without a D: the command ended unreported.
            // Returns still unclaimed were continuation lines (PS2,
            // heredoc), input to the command that ran, or typeahead, which
            // cannot be told apart: linked to nothing rather than to the
            // wrong command. Returns at this prompt come after it.
            Mark::PromptStart => {
                self.close(unix_ns, None);
                let level = self.level();
                if level.at_prompt {
                    let (at_b, blank) = (level.at_b, &level.blank);
                    level.unclaimed.retain(|i| *i >= at_b && !blank.contains(i));
                } else {
                    level.unclaimed.clear();
                }
                level.blank.clear();
            }
            // Only the first B after a command (or the start) opens a new
            // input: a repainted prompt's B must not move past the return
            // already typed at it.
            Mark::InputStart => {
                let given = self.submissions.len();
                let level = self.level();
                if !level.at_prompt {
                    level.at_b = given;
                    level.at_prompt = true;
                }
            }
            Mark::Cwd(path) => level.cwd = Some(path),
        }
    }

    /// An argv the proxy's queue admitted for `principal`; the next exec the recorder starts
    /// is that submission's.
    pub fn queued(&mut self, principal: &str) {
        self.queued_by = Some(principal.to_owned());
    }

    /// The recorder started `argv` in `cwd` (an agent-owned terminal's
    /// direct execution, or what a `ttx shell` was given to run): a command, exact from its
    /// start.
    pub fn executed(&mut self, at: Coord, unix_ns: u64, argv: &[String], cwd: &str) {
        // Only a `ttx shell` states who holds its terminal, and it does so before this.
        let session = self.shell.filter(|_| self.stated && self.session.is_none());
        let command = Command {
            container: None,
            output_bytes: None,
            id: command_id(self.terminal, at, unix_ns),
            start: at,
            start_ns: unix_ns,
            end_ns: None,
            output: None,
            text: Some(shell_words(argv)),
            exit: None,
            cwd: (!cwd.is_empty()).then(|| cwd.to_owned()),
            method: Method::ExecArgv,
            submission: None,
            principal: self.queued_by.take(),
            pid: session,
            ppid: None,
            stdio: None,
            cid: None,
        };
        if session.is_some() {
            self.session = Some((self.commands.len(), Some(at.segment)));
            self.claims.push(None);
            self.commands.push(command);
        } else {
            self.begin(command, None, Some(at.segment));
        }
    }

    /// A run's argument frame: a launcher started `argv` in `cwd` as process `tgid`. A
    /// command, exact from its start, that may run beside others: each is told by its
    /// process, and a process that goes on to exec another program is still that command.
    pub fn launched(
        &mut self,
        at: Coord,
        unix_ns: u64,
        (tgid, ppid): (u32, u32),
        argv: &[String],
        cwd: &str,
        (stdio, cid, container): (Option<String>, u64, Option<String>),
    ) {
        if argv.is_empty() || self.running.contains_key(&tgid) {
            return;
        }
        self.running.insert(tgid, self.launches.len());
        self.launches.push(Command {
            container,
            output_bytes: None,
            id: command_id(self.terminal, at, unix_ns),
            start: at,
            start_ns: unix_ns,
            end_ns: None,
            output: None,
            text: Some(shell_words(argv)),
            exit: None,
            cwd: (!cwd.is_empty()).then(|| cwd.to_owned()),
            method: Method::KernelArgv,
            submission: None,
            principal: None,
            pid: Some(tgid),
            ppid: Some(ppid),
            stdio,
            cid: (cid != 0).then_some(cid),
        });
    }

    /// Where the command process `tgid` is, still running, began: an exec in place is the
    /// command it was.
    pub fn launch_start(&self, tgid: u32) -> Option<Coord> {
        self.running
            .get(&tgid)
            .and_then(|i| self.launches.get(*i))
            .map(|command| command.start)
    }

    /// The process a run recorded as a command ended with this wait status.
    pub fn launch_exited(&mut self, tgid: u32, unix_ns: u64, status: i32) {
        if let Some(command) = self
            .running
            .remove(&tgid)
            .and_then(|i| self.launches.get_mut(i))
        {
            command.end_ns = Some(unix_ns);
            command.exit = Some(exit_code(status));
        }
    }

    /// The program the recorder started ended with this wait status.
    pub fn exited(&mut self, unix_ns: u64, status: i32) {
        self.exited_at(None, unix_ns, status);
    }

    /// Close a direct execution at its exit frame, when that coordinate is known.
    pub fn exited_at(&mut self, at: Option<Coord>, unix_ns: u64, status: i32) {
        self.drop_above(0, unix_ns);
        if let Some((i, witness)) = self.session.take() {
            // What was given to it ends with it.
            self.close(unix_ns, None);
            let command = &mut self.commands[i];
            command.end_ns = Some(unix_ns.max(command.start_ns));
            command.exit = Some(exit_code(status));
            command.output = at.zip(witness).and_then(|(at, witness)| {
                OutputBounds::new(command.start, at, witness, at.segment)
            });
        } else if self.levels[0]
            .open
            .is_some_and(|i| self.commands[i].method == Method::ExecArgv)
        {
            if let Some(at) = at {
                self.set_output_bounds(Method::ExecArgv, at, at.segment);
            }
            self.close(unix_ns, Some(exit_code(status)));
        }
    }

    /// A carriage return on the input path. Its text usually arrives
    /// after it (the echo follows the keys): see [`Deriver::submitted_line`].
    /// A return typed while an earlier one still waits for its line is
    /// typeahead: its echo comes after output nobody can tell apart from
    /// it, so its text stays unknown. `principal` is who gave it, where the recording says.
    pub fn enter(&mut self, at: Coord, unix_ns: u64, principal: Option<String>) {
        self.submissions.push(Submission {
            id: id(b's', self.terminal, at, unix_ns),
            at,
            unix_ns,
            text: None,
            principal,
        });
        let i = self.submissions.len() - 1;
        if self.awaiting.is_none() {
            self.awaiting = Some(i);
        }
        // The foreground's leader ended and nobody took the terminal back: it is the shell's
        // again as far as anyone can tell, unless what still holds it marks its prompts or is ttx.
        let top = &self.levels[self.levels.len() - 1];
        let marks = top.group.is_some() && top.marked;
        if self.reader().is_none() && !marks && !self.shows_session() {
            self.drop_above(0, unix_ns);
            self.held = None;
        }
        let known = self.shell.is_some();
        self.level();
        // A shell that marks says what it runs: a far side in front of it that marks nothing
        // has no commands told apart.
        let marked = self.stated || self.levels.iter().any(|level| level.marked);
        let method = if marked { None } else { self.weak_method() };
        let Some(method) = method else {
            // On an unmarked terminal whose shell is known, a return that
            // starts no command was typed to a child (a REPL, `read`): no
            // later marker may claim it.
            if marked || !known {
                self.level().unclaimed.push_back(i);
            }
            return;
        };
        let cwd = self.cwd();
        let level = self.level();
        // Returns typed to children before this command belong to nothing.
        level.unclaimed.clear();
        level.left_shell = false;
        let command = Command {
            cwd,
            container: None,
            output_bytes: None,
            id: command_id(self.terminal, at, unix_ns),
            start: at,
            start_ns: unix_ns,
            end_ns: None,
            output: None,
            text: None,
            exit: None,
            method,
            submission: Some(self.submissions[i].id),
            principal: self.submissions[i].principal.clone(),
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        };
        self.begin(command, Some(i), None);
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
        let mut line = line.trim_end();
        let level = self.level();
        if let Some(rest) = level.prompt.as_deref().and_then(|p| line.strip_prefix(p)) {
            line = rest.trim_start();
            if line.is_empty() {
                level.blank.push(i);
            }
        }
        if !line.trim().is_empty() {
            self.submissions[i].text = Some(line.to_owned());
        }
    }

    /// Evidence was lost: whatever was open ends without an outcome.
    pub fn gap(&mut self, unix_ns: u64) {
        self.drop_above(0, unix_ns);
        self.close(unix_ns, None);
        self.queued_by = None;
        self.awaiting = None;
        // The session's own command runs on, and its exit is stated; its output has a hole.
        if let Some((_, witness)) = &mut self.session {
            *witness = None;
        }
        let shell = &mut self.levels[0];
        shell.blank.clear();
        shell.unclaimed.clear();
        shell.at_prompt = false;
    }

    /// The recording is closed, so nothing more will be read: what still ran ended unseen,
    /// and is ended at `unix_ns` (when the recording closed, not when the command did) with
    /// no exit known. Without this such a command stays open for good (its launcher left
    /// first, say, or the exit event was lost).
    pub fn ended(&mut self, unix_ns: u64) {
        self.drop_above(0, unix_ns);
        self.close(unix_ns, None);
        if let Some((i, _)) = self.session.take() {
            let command = &mut self.commands[i];
            command.end_ns = Some(unix_ns.max(command.start_ns));
        }
        for i in std::mem::take(&mut self.running).into_values() {
            if let Some(c) = self.launches.get_mut(i) {
                c.end_ns = Some(unix_ns.max(c.start_ns));
            }
        }
    }

    /// The records in the order they started, those still open with no end.
    pub fn finish(mut self) -> (Vec<Submission>, Vec<Command>) {
        for level in &self.levels {
            if let Some(i) = level.open
                && level.job_execs == 1
            {
                let c = &mut self.commands[i];
                c.exit = c.exit.or(level.lead_exit);
            }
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
        // A run's commands, in the order they were started: a run has no others.
        self.commands.append(&mut self.launches);
        for a in std::mem::take(&mut self.asserts) {
            self.apply(a);
        }
        (self.submissions, self.commands)
    }

    /// Apply assertions to records derived earlier, without the evidence:
    /// records from raw that has expired stand as logged, and assertions
    /// still hold over them (decision 30). `commands` in start order.
    pub fn asserted(
        terminal: Id,
        submissions: Vec<Submission>,
        commands: Vec<Command>,
        asserts: &[Assert],
    ) -> (Vec<Submission>, Vec<Command>) {
        let mut d = Deriver::new(terminal);
        d.submissions = submissions;
        d.commands = commands;
        for a in asserts {
            d.apply(*a);
        }
        (d.submissions, d.commands)
    }

    fn apply(&mut self, a: Assert) {
        match a {
            Assert::Reject(at) => self.commands.retain(|c| c.start != at),
            Assert::Merge(at) => {
                let Some(i) = self.commands.iter().position(|c| c.start == at) else {
                    return;
                };
                // The one before it that was given to the same program: a command may have
                // others inside it, and those are not before it. A run's are told apart
                // by their processes and stand as they started.
                let c = &self.commands[i];
                let run = c.method == Method::KernelArgv;
                let Some(before) = self.commands[..i]
                    .iter()
                    .rposition(|prev| run || prev.ppid == c.ppid)
                else {
                    return;
                };
                let c = self.commands.remove(i);
                let prev = &mut self.commands[before];
                if !run {
                    prev.pid = prev.pid.or(c.pid);
                }
                prev.end_ns = c.end_ns;
                prev.output = None;
                prev.output_bytes = None;
                prev.method = Method::Asserted;
                prev.exit = c.exit;
                if let Some(t) = c.text {
                    let joined = prev.text.take().map_or(t.clone(), |p| format!("{p}\n{t}"));
                    prev.text = Some(joined);
                }
            }
            Assert::Split(at) => {
                let Some(sub) = self.submissions.iter().find(|s| s.at == at).cloned() else {
                    return;
                };
                // A command already starts at this return, or claimed it.
                if self
                    .commands
                    .iter()
                    .any(|c| c.start == at || c.submission == Some(sub.id))
                {
                    return;
                }
                // The command the return fell inside ends there; the new one
                // takes the rest of it, or runs to the next command. Of commands
                // one inside the other it fell in the innermost, which started last.
                // Not what a session was started with, which goes on around both.
                let session = |c: &Command| c.method == Method::ExecArgv && c.pid.is_some();
                let inside = self.commands.iter().rposition(|c| {
                    !session(c)
                        && c.start_ns <= sub.unix_ns
                        && c.end_ns.is_none_or(|e| sub.unix_ns < e)
                });
                let next_start = self
                    .commands
                    .iter()
                    .map(|c| c.start_ns)
                    .filter(|&t| t > sub.unix_ns)
                    .min()
                    .or_else(|| self.commands.iter().find(|c| session(c))?.end_ns);
                let (end_ns, exit, cwd, pid, ppid) = match inside {
                    Some(i) => {
                        let c = &mut self.commands[i];
                        let taken = (c.end_ns, c.exit, c.cwd.clone(), c.pid, c.ppid);
                        c.end_ns = Some(sub.unix_ns);
                        c.output = None;
                        c.output_bytes = None;
                        c.method = Method::Asserted;
                        c.exit = None;
                        taken
                    }
                    None => (next_start, None, None, None, None),
                };
                let new = Command {
                    container: None,
                    output_bytes: None,
                    id: command_id(self.terminal, at, sub.unix_ns),
                    start: at,
                    start_ns: sub.unix_ns,
                    end_ns,
                    output: None,
                    text: sub.text.clone(),
                    exit,
                    cwd,
                    method: Method::Asserted,
                    submission: Some(sub.id),
                    principal: sub.principal.clone(),
                    pid,
                    ppid,
                    stdio: None,
                    cid: None,
                };
                let pos = self
                    .commands
                    .iter()
                    .position(|c| c.start_ns > sub.unix_ns)
                    .unwrap_or(self.commands.len());
                self.commands.insert(pos, new);
            }
        }
    }

    /// Capture output between matching explicit boundaries. Keep the command ID anchored
    /// on the terminator of C, while output starts immediately after that byte.
    fn set_output_bounds(&mut self, method: Method, to: Coord, last_witness: Id) {
        let level = self.top();
        let (Some(open), Some(first_witness)) = (level.open, level.open_witness) else {
            return;
        };
        let command = &mut self.commands[open];
        if command.method != method {
            return;
        }
        let mut from = command.start;
        if method == Method::Osc133 {
            let Some(byte) = from.byte.checked_add(1) else {
                return;
            };
            from.byte = byte;
        }
        command.output = OutputBounds::new(from, to, first_witness, last_witness);
    }

    /// End the command open at the top level; `exit` overrides one already known. A weak
    /// command takes its job's exit only when the job was one process: a
    /// pipeline's status is its last member's, which exec order cannot
    /// tell.
    fn close(&mut self, unix_ns: u64, exit: Option<i32>) {
        self.close_at(self.levels.len() - 1, unix_ns, exit);
    }

    /// End the command that runs at level `index`.
    fn close_at(&mut self, index: usize, unix_ns: u64, exit: Option<i32>) {
        let level = &mut self.levels[index];
        level.open_witness = None;
        if let Some(i) = level.open.take() {
            let lead = level.lead_exit.filter(|_| level.job_execs == 1);
            let c = &mut self.commands[i];
            c.end_ns = Some(unix_ns.max(c.start_ns));
            // A shell's own report wins; without one, the exit frames.
            c.exit = exit.or(c.exit).or(lead);
        }
    }
}

/// An argv as a shell would need it typed: words with anything special
/// single-quoted.
pub fn shell_words(argv: &[String]) -> String {
    let cap: usize = argv.iter().map(|a| a.len() + 3).sum();
    let mut out = String::with_capacity(cap);
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        // A first word with `=` would read as an assignment, and a
        // leading `=` expands in zsh.
        let assignment = a.as_bytes().contains(&b'=') && (i == 0 || a.starts_with('='));
        let plain = !a.is_empty()
            && !assignment
            && a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./=:,@+%".contains(&b));
        if plain {
            out.push_str(a);
        } else {
            out.push('\'');
            let mut rest = a.as_str();
            while let Some(at) = rest.find('\'') {
                out.push_str(&rest[..at]);
                out.push_str(r"'\''");
                rest = &rest[at + 1..];
            }
            out.push_str(rest);
            out.push('\'');
        }
    }
    out
}

/// The id a command of `terminal` started at `at` is given, for a store that keeps the
/// coordinate and makes the id again from it.
pub fn command_id(terminal: Id, at: Coord, unix_ns: u64) -> Id {
    id(b'c', terminal, at, unix_ns)
}

/// A UUIDv7, time-sortable by the evidence's wall clock, its random bits a
/// hash of the record kind, the terminal, and the coordinate: the same
/// evidence always gives the same id, and a command started by a return
/// differs from the return's submission.
fn id(kind: u8, terminal: Id, at: Coord, unix_ns: u64) -> Id {
    let mut buf = [0u8; 45];
    buf[0] = kind;
    buf[1..17].copy_from_slice(&terminal.to_bytes());
    buf[17..33].copy_from_slice(&at.segment.to_bytes());
    buf[33..41].copy_from_slice(&at.offset.to_le_bytes());
    buf[41..45].copy_from_slice(&at.byte.to_le_bytes());
    let digest = blake3::hash(&buf);
    let r: [u8; 16] = digest.as_bytes()[..16]
        .try_into()
        .expect("blake3 produces 32 bytes");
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
    fn a_command_id_is_a_v7_uuid_fixed_by_its_evidence() {
        let made = id(b'c', Id::from_u128(1), at(3), 1_700_000_000_123_456_789);
        assert_eq!((made.as_u128() >> 76) & 0xf, 7, "version");
        assert_eq!((made.as_u128() >> 62) & 0b11, 0b10, "variant");
        assert_eq!(made.unix_millis(), 1_700_000_000_123);
        assert_eq!(
            made,
            id(b'c', Id::from_u128(1), at(3), 1_700_000_000_123_456_789)
        );
        assert_ne!(
            made,
            id(b's', Id::from_u128(1), at(3), 1_700_000_000_123_456_789)
        );
    }

    #[test]
    fn a_marked_command_takes_its_text_exit_cwd_and_submission() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 10, Mark::Cwd("/src".into()));
        d.mark(at(2), 20, Mark::PromptStart);
        d.enter(at(3), 30, None);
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
    fn launch_container_survives_reexec_but_not_pid_reuse() {
        let mut d = Deriver::new(Id::from_u128(1));
        let argv = ["ls".to_owned()];
        let first = format!("docker:{}", "a".repeat(64));
        let next = format!("podman:{}", "b".repeat(64));
        d.launched(
            at(1),
            10,
            (7, 1),
            &argv,
            "/",
            (None, 1, Some(first.clone())),
        );
        d.launched(at(2), 20, (7, 1), &argv, "/", (None, 2, Some(next)));
        d.launch_exited(7, 30, 0);
        d.launched(at(3), 40, (7, 1), &argv, "/", (None, 3, None));
        let (_, commands) = d.finish();
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0].container, Some(first));
        assert_eq!(commands[1].container, None);
    }

    /// `ttx shell CMD`: its shell stated, then what it was given to run.
    fn started_session(argv: &[&str]) -> Deriver {
        let mut d = Deriver::new(Id::from_u128(1));
        let fact = Fact::Exec {
            pid: 50,
            ppid: 0,
            pgid: 50,
            sid: 50,
            comm: argv[0].into(),
            reads_terminal: false,
        };
        d.stated(5, fact);
        let argv: Vec<String> = argv.iter().map(|&word| word.to_owned()).collect();
        d.executed(at(1), 10, &argv, "/src");
        d
    }

    #[test]
    fn what_a_session_was_started_with_ends_with_the_session() {
        let mut d = started_session(&["bash", "-l"]);
        d.mark(at(2), 20, Mark::PromptStart);
        d.enter(at(3), 30, Some("bot".into()));
        d.mark(
            at(4),
            40,
            Mark::Executed {
                cmdline: Some("ls".into()),
            },
        );
        d.mark(at(5), 50, Mark::Finished { exit: Some(0) });
        d.mark(at(6), 60, Mark::PromptStart);
        d.mark(
            at(7),
            70,
            Mark::Executed {
                cmdline: Some("exit 3".into()),
            },
        );
        d.exited_at(Some(at(8)), 80, 3 << 8);
        d.ended(90);
        let (_, commands) = d.finish();
        let rows: Vec<_> = commands
            .iter()
            .map(|c| (c.text.as_deref(), c.pid, c.ppid, c.end_ns, c.exit))
            .collect();
        assert_eq!(
            rows,
            [
                (Some("bash -l"), Some(50), None, Some(80), Some(3)),
                (Some("ls"), None, None, Some(50), Some(0)),
                (Some("exit 3"), None, None, Some(80), None),
            ]
        );
        assert_eq!(commands[0].cwd.as_deref(), Some("/src"));
        assert_eq!(commands[0].principal, None, "no one sent it");
        assert_eq!(commands[1].principal.as_deref(), Some("bot"));
        assert!(commands[0].output.is_some(), "all it wrote");
    }

    #[test]
    fn commands_given_to_a_relay_a_session_was_started_with_are_held_by_it() {
        let mut d = started_session(&["ssh", "box"]);
        d.mark(
            at(4),
            40,
            Mark::Executed {
                cmdline: Some("ls".into()),
            },
        );
        d.mark(at(5), 50, Mark::Finished { exit: Some(0) });
        d.exited_at(Some(at(8)), 80, 0);
        let (_, commands) = d.finish();
        assert_eq!((commands[0].pid, commands[0].ppid), (Some(50), None));
        assert_eq!(commands[1].ppid, Some(50));
    }

    #[test]
    fn a_split_leaves_what_a_session_was_started_with_whole() {
        for (next, end) in [(None, 80), (Some(60), 60)] {
            let mut d = started_session(&["sh"]);
            d.enter(at(3), 30, None);
            if let Some(next) = next {
                d.mark(at(5), 45, Mark::PromptStart);
                d.mark(at(6), next, Mark::Executed { cmdline: None });
            }
            d.assert(Assert::Split(at(3)));
            d.exited_at(Some(at(8)), 80, 3 << 8);
            let (_, commands) = d.finish();
            let row = |c: &Command| (c.end_ns, c.exit, c.pid, c.method);
            assert_eq!(
                row(&commands[0]),
                (Some(80), Some(3), Some(50), Method::ExecArgv)
            );
            assert_eq!(row(&commands[1]), (Some(end), None, None, Method::Asserted));
        }
    }

    #[test]
    fn a_gap_ends_no_session_but_its_output_is_not_whole() {
        let mut d = started_session(&["make", "-j8"]);
        d.gap(20);
        d.exited_at(Some(at(8)), 80, 0);
        let (_, commands) = d.finish();
        assert_eq!(commands.len(), 1);
        assert_eq!((commands[0].end_ns, commands[0].exit), (Some(80), Some(0)));
        assert!(commands[0].output.is_none());
    }

    #[test]
    fn a_session_whose_end_was_not_recorded_is_closed_with_no_exit() {
        let mut d = started_session(&["make"]);
        d.ended(90);
        let (_, commands) = d.finish();
        assert_eq!((commands[0].end_ns, commands[0].exit), (Some(90), None));
    }

    #[test]
    fn a_closed_recording_leaves_no_command_open() {
        let mut d = Deriver::new(Id::from_u128(1));
        let argv = ["sleep".to_owned(), "30".to_owned()];
        d.launched(at(1), 10, (7, 1), &argv, "/", (None, 0, None));
        d.launched(at(2), 20, (8, 1), &argv, "/", (None, 0, None));
        d.launch_exited(8, 25, 0);
        d.mark(at(3), 30, Mark::Executed { cmdline: None });
        d.ended(40);
        let (_, cmds) = d.finish();
        let ends: Vec<_> = cmds.iter().map(|c| (c.end_ns, c.exit)).collect();
        // The shell's, then the run's two: only the exit that was seen is known.
        assert_eq!(
            ends,
            [(Some(40), None), (Some(40), None), (Some(25), Some(0))]
        );
    }

    #[test]
    fn without_a_marker_command_line_the_submitted_line_is_the_text() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.enter(at(3), 30, None);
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
        d.enter(at(1), 10, None);
        d.enter(at(2), 11, None);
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
        d.enter(at(1), 10, None);
        d.mark(at(2), 20, Mark::Executed { cmdline: None });
        d.submitted_line("$ make");
        let (_, cmds) = d.finish();
        assert_eq!(cmds[0].text.as_deref(), Some("$ make"));
    }

    #[test]
    fn a_continuation_line_does_not_attach_to_the_next_command() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 1, Mark::PromptStart);
        d.enter(at(2), 10, None);
        d.submitted_line("$ echo 'one");
        d.enter(at(3), 11, None);
        d.submitted_line("> two'");
        d.mark(at(4), 20, Mark::Executed { cmdline: None });
        d.mark(at(5), 30, Mark::Finished { exit: Some(0) });
        d.mark(at(6), 31, Mark::PromptStart);
        d.enter(at(7), 40, None);
        d.submitted_line("$ pwd");
        d.mark(at(8), 50, Mark::Executed { cmdline: None });
        let (subs, cmds) = d.finish();
        assert_eq!(cmds[0].submission, Some(subs[0].id));
        assert_eq!(cmds[1].submission, Some(subs[2].id));
        assert_eq!(cmds[1].text.as_deref(), Some("$ pwd"));
    }

    /// A shell with bash's markers: no command mark for a return at an empty prompt.
    #[test]
    fn a_return_at_an_empty_prompt_is_not_the_next_commands() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 1, Mark::PromptStart);
        d.mark(at(2), 2, Mark::InputStart);
        d.prompt("$ ");
        d.enter(at(3), 10, Some("keyboard".into()));
        d.submitted_line("$ ");
        d.mark(at(4), 11, Mark::PromptStart);
        d.mark(at(5), 12, Mark::InputStart);
        d.enter(at(6), 20, Some("uid1000/bot".into()));
        d.submitted_line("$ make");
        d.mark(at(7), 21, Mark::Executed { cmdline: None });
        let (subs, cmds) = d.finish();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].submission, Some(subs[1].id));
        assert_eq!(cmds[0].text.as_deref(), Some("make"));
        assert_eq!(cmds[0].principal.as_deref(), Some("uid1000/bot"));
    }

    #[test]
    fn a_command_of_lines_two_gave_names_neither() {
        for (last, principal) in [("keyboard", Some("keyboard")), ("uid1000/bot", None)] {
            let mut d = Deriver::new(Id::from_u128(1));
            d.mark(at(1), 1, Mark::PromptStart);
            d.enter(at(2), 10, Some("keyboard".into()));
            d.submitted_line("$ echo 'one");
            d.enter(at(3), 11, Some(last.into()));
            d.submitted_line("> two'");
            d.mark(at(4), 20, Mark::Executed { cmdline: None });
            let (subs, cmds) = d.finish();
            assert_eq!(cmds[0].submission, Some(subs[0].id));
            assert_eq!(cmds[0].principal.as_deref(), principal, "then {last}");
        }
    }

    fn exec(pid: u32, ppid: u32, sid: u32, comm: &str) -> Fact {
        Fact::Exec {
            pid,
            ppid,
            pgid: pid,
            sid,
            comm: comm.into(),
            reads_terminal: false,
        }
    }

    #[test]
    fn without_markers_a_return_to_the_shell_starts_a_command_ended_by_the_handoff_back() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.enter(at(1), 10, None);
        d.submitted_line("$ false");
        // bash's child takes the foreground, execs, exits 1; bash takes it back.
        d.fact(11, Fact::Handoff { pgrp: 200 });
        d.fact(12, exec(200, 100, 100, "false"));
        d.fact(
            13,
            Fact::Exit {
                pid: 200,
                status: 0x100,
            },
        );
        d.fact(14, Fact::Handoff { pgrp: 100 });
        // A builtin: no handoff, ends at the next return.
        d.enter(at(2), 20, None);
        d.submitted_line("$ cd /");
        d.enter(at(3), 30, None);
        let (subs, cmds) = d.finish();
        let got: Vec<_> = cmds
            .iter()
            .map(|c| (c.text.as_deref(), c.method, c.end_ns, c.exit))
            .collect();
        assert_eq!(
            got,
            vec![
                (Some("$ false"), Method::FgShellCr, Some(14), Some(1)),
                (Some("$ cd /"), Method::FgShellCr, Some(30), None),
                (None, Method::FgShellCr, None, None),
            ]
        );
        assert_ne!(cmds[0].id, subs[0].id, "command and submission ids differ");
    }

    #[test]
    fn a_return_typed_to_a_foreground_child_is_only_a_submission() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.fact(2, exec(200, 100, 100, "python3"));
        d.fact(3, Fact::Handoff { pgrp: 200 });
        d.enter(at(1), 10, None);
        let (subs, cmds) = d.finish();
        assert_eq!((subs.len(), cmds.len()), (1, 0));
    }

    #[test]
    fn returns_under_ssh_are_weak_remote_commands() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.fact(2, exec(200, 100, 100, "ssh"));
        d.fact(3, Fact::Handoff { pgrp: 200 });
        d.enter(at(1), 10, None);
        d.submitted_line("remote$ uptime");
        d.enter(at(2), 20, None);
        let (_, cmds) = d.finish();
        assert_eq!(cmds.len(), 2);
        assert!(cmds.iter().all(|c| c.method == Method::QuietAfterCr));
        assert_eq!(cmds[0].text.as_deref(), Some("remote$ uptime"));
    }

    #[test]
    fn markers_outrank_process_facts() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "fish"));
        d.mark(at(1), 5, Mark::PromptStart);
        d.enter(at(2), 10, None);
        d.mark(
            at(3),
            11,
            Mark::Executed {
                cmdline: Some("ls".into()),
            },
        );
        d.mark(at(4), 12, Mark::Finished { exit: Some(0) });
        let (_, cmds) = d.finish();
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].method, Method::Osc133);
    }

    #[test]
    fn wait_statuses_read_as_a_shell_reports_them() {
        assert_eq!(exit_code(0x300), 3);
        assert_eq!(exit_code(9), 137);
        assert_eq!(exit_code(0), 0);
    }

    #[test]
    fn assertions_reject_merge_and_split_by_coordinate() {
        let run = |asserts: &[Assert]| {
            let mut d = Deriver::new(Id::from_u128(1));
            d.enter(at(1), 10, None);
            d.submitted_line("$ make");
            d.mark(
                at(2),
                11,
                Mark::Executed {
                    cmdline: Some("make".into()),
                },
            );
            d.enter(at(3), 15, None);
            d.submitted_line("y");
            d.mark(at(4), 20, Mark::Finished { exit: Some(0) });
            d.mark(at(4), 25, Mark::PromptStart);
            d.mark(
                at(5),
                30,
                Mark::Executed {
                    cmdline: Some("ls".into()),
                },
            );
            d.mark(at(6), 40, Mark::Finished { exit: Some(1) });
            let (subs, mut cmds) = d.finish();
            for c in &mut cmds {
                c.output_bytes = Some(0);
            }
            Deriver::asserted(Id::from_u128(1), subs, cmds, asserts).1
        };
        let texts = |cmds: &[Command]| -> Vec<String> {
            cmds.iter()
                .map(|c| c.text.clone().unwrap_or_default())
                .collect()
        };
        assert_eq!(texts(&run(&[])), vec!["make", "ls"]);
        assert_eq!(texts(&run(&[Assert::Reject(at(5))])), vec!["make"]);
        let merged = run(&[Assert::Merge(at(5))]);
        assert_eq!(texts(&merged), vec!["make\nls"]);
        assert_eq!((merged[0].end_ns, merged[0].exit), (Some(40), Some(1)));
        let split = run(&[Assert::Split(at(3))]);
        assert_eq!(texts(&split), vec!["make", "y", "ls"]);
        assert_eq!(split[0].end_ns, Some(15));
        for c in [&merged[0], &split[0], &split[1]] {
            assert_eq!(c.output_bytes, None);
            assert_eq!(c.method, Method::Asserted);
        }
        assert_eq!(split[2].output_bytes, Some(0));
        assert_eq!(
            (split[1].method, split[1].end_ns),
            (Method::Asserted, Some(20))
        );
    }

    #[test]
    fn a_prompt_substitution_or_a_pipeline_gives_no_exit_code() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        // A builtin, while PROMPT_COMMAND's $(starship) runs in the shell's
        // own group and fails.
        d.enter(at(1), 10, None);
        d.fact(
            11,
            Fact::Exec {
                pid: 150,
                ppid: 100,
                pgid: 100,
                sid: 100,
                comm: "starship".into(),
                reads_terminal: false,
            },
        );
        d.fact(
            12,
            Fact::Exit {
                pid: 150,
                status: 0x100,
            },
        );
        // `false | true`: two processes in one job group.
        d.enter(at(2), 20, None);
        d.fact(21, Fact::Handoff { pgrp: 200 });
        for (pid, comm) in [(200, "false"), (201, "true")] {
            d.fact(
                22,
                Fact::Exec {
                    pid,
                    ppid: 100,
                    pgid: 200,
                    sid: 100,
                    comm: comm.into(),
                    reads_terminal: false,
                },
            );
        }
        d.fact(
            23,
            Fact::Exit {
                pid: 200,
                status: 0x100,
            },
        );
        d.fact(24, Fact::Handoff { pgrp: 100 });
        let (_, cmds) = d.finish();
        assert_eq!(
            cmds.iter().map(|c| c.exit).collect::<Vec<_>>(),
            vec![None, None]
        );
    }

    #[test]
    fn markers_from_a_nested_shell_stop_counting_when_it_exits() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.fact(2, exec(200, 100, 100, "fish"));
        d.fact(3, Fact::Handoff { pgrp: 200 });
        // A return typed to a REPL-like child before fish drew anything.
        d.enter(at(0), 5, None);
        d.mark(at(1), 8, Mark::InputStart);
        d.enter(at(1), 10, None);
        d.mark(
            at(2),
            11,
            Mark::Executed {
                cmdline: Some("ls".into()),
            },
        );
        d.mark(at(3), 12, Mark::Finished { exit: Some(0) });
        d.fact(13, Fact::Handoff { pgrp: 100 });
        d.enter(at(4), 20, None);
        let (subs, cmds) = d.finish();
        let methods: Vec<_> = cmds.iter().map(|c| c.method).collect();
        assert_eq!(methods, vec![Method::Osc133, Method::FgShellCr]);
        assert_eq!(cmds[0].submission, Some(subs[1].id), "fish's own return");
    }

    #[test]
    fn a_line_goes_to_the_far_side_of_an_ssh_a_script_runs_only_where_it_reads_the_terminal() {
        for reads_terminal in [true, false] {
            let mut d = Deriver::new(Id::from_u128(1));
            d.fact(1, exec(100, 1, 100, "bash"));
            d.mark(at(1), 1, Mark::Cwd("/here".into()));
            d.enter(at(2), 2, None);
            d.submitted_line("$ wrap");
            d.fact(3, Fact::Handoff { pgrp: 200 });
            d.fact(4, exec(200, 100, 100, "wrap"));
            // The script's own question, before and after.
            d.enter(at(5), 5, None);
            let ssh = Fact::Exec {
                pid: 201,
                ppid: 200,
                pgid: 200,
                sid: 100,
                comm: "ssh".into(),
                reads_terminal,
            };
            d.fact(6, ssh);
            d.enter(at(7), 7, None);
            d.submitted_line("far$ uptime");
            d.fact(
                8,
                Fact::Exit {
                    pid: 201,
                    status: 0,
                },
            );
            d.enter(at(9), 9, None);
            d.fact(10, Fact::Handoff { pgrp: 100 });
            let (_, commands) = d.finish();
            let found: Vec<_> = commands
                .iter()
                .map(|c| (c.start.offset, c.method, c.end_ns, c.ppid, c.cwd.as_deref()))
                .collect();
            let own = (2, Method::FgShellCr, Some(10), None, Some("/here"));

            // It ends with its `ssh`, not with the script.
            let far = (7, Method::QuietAfterCr, Some(8), Some(200), None);
            let want = if reads_terminal {
                vec![own, far]
            } else {
                vec![own]
            };
            assert_eq!(found, want, "reads the terminal: {reads_terminal}");
        }
    }

    #[test]
    fn what_the_far_side_of_one_ssh_of_a_script_said_does_not_hold_for_the_next() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.fact(2, Fact::Handoff { pgrp: 200 });
        d.fact(3, exec(200, 100, 100, "wrap"));
        let status = 0;
        d.fact(4, ssh_within(200, 201));
        d.mark(at(5), 5, Mark::Cwd("/on/a".into()));
        d.mark(at(5), 5, Mark::PromptStart);
        d.prompt("a$ ");
        d.mark(at(6), 6, Mark::InputStart);
        d.enter(at(7), 7, None);
        d.submitted_line("a$ exit");
        d.mark(at(8), 8, Mark::Executed { cmdline: None });
        d.fact(9, Fact::Exit { pid: 201, status });

        d.fact(10, ssh_within(200, 202));
        d.enter(at(11), 11, None);
        d.submitted_line("a$ uptime");
        d.fact(12, Fact::Exit { pid: 202, status });
        let (_, commands) = d.finish();
        let found: Vec<_> = commands
            .iter()
            .map(|c| {
                (
                    c.start.offset,
                    c.end_ns,
                    c.cwd.as_deref(),
                    c.text.as_deref(),
                )
            })
            .collect();
        let on_a = (8, Some(9), Some("/on/a"), Some("exit"));
        let on_b = (11, Some(12), None, Some("a$ uptime"));
        assert_eq!(found, [on_a, on_b]);
    }

    #[test]
    fn an_ssh_that_outlives_its_groups_leader_still_has_the_lines_typed_to_it() {
        // `echo host | xargs -o ssh`
        let mut d = Deriver::new(Id::from_u128(1));
        let status = 0;
        d.fact(1, exec(100, 1, 100, "bash"));
        d.mark(at(1), 1, Mark::Cwd("/here".into()));
        d.enter(at(2), 2, None);
        d.fact(3, Fact::Handoff { pgrp: 200 });
        d.fact(4, exec(200, 100, 100, "echo"));
        d.fact(5, Fact::Exit { pid: 200, status });
        d.fact(6, ssh_within(200, 201));
        d.enter(at(7), 7, None);
        d.fact(8, Fact::Exit { pid: 201, status });

        // Nobody took the terminal back, so this is the shell's again.
        d.enter(at(9), 9, None);
        d.fact(10, Fact::Handoff { pgrp: 100 });
        let (_, commands) = d.finish();
        let found: Vec<_> = commands
            .iter()
            .map(|c| (c.start.offset, c.method, c.ppid, c.cwd.as_deref()))
            .collect();
        let far = (7, Method::QuietAfterCr, Some(200), None);
        let own = |offset| (offset, Method::FgShellCr, None, Some("/here"));
        assert_eq!(found, [own(2), far, own(9)]);
    }

    #[test]
    fn typeahead_during_a_substitution_of_a_nested_shell_is_no_command_of_the_far_side() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.fact(2, Fact::Handoff { pgrp: 200 });
        d.fact(2, exec(200, 100, 100, "bash"));

        // A job of its own is what tells it from a script: it marks nothing.
        d.fact(3, Fact::Handoff { pgrp: 300 });
        d.fact(4, Fact::Handoff { pgrp: 200 });
        d.fact(5, ssh_within(200, 201));
        d.enter(at(6), 6, None);
        assert_eq!(d.finish().1, []);
    }

    #[test]
    fn after_a_gap_what_a_script_asks_is_not_taken_for_its_ssh() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.fact(2, Fact::Handoff { pgrp: 200 });
        d.fact(3, exec(200, 100, 100, "wrap"));
        d.fact(4, ssh_within(200, 201));

        // The end of the `ssh` is among what was lost.
        d.fact(5, Fact::Gap);
        d.enter(at(6), 6, None);
        assert_eq!(d.finish().1, []);
    }

    /// An `ssh` that reads the terminal, in the group of the shell or script that runs it.
    fn ssh_within(group: u32, pid: u32) -> Fact {
        Fact::Exec {
            pid,
            ppid: group,
            pgid: group,
            sid: 100,
            comm: "ssh".into(),
            reads_terminal: true,
        }
    }

    #[test]
    fn an_ssh_that_a_shell_runs_beneath_itself_leaves_the_shells_commands_as_they_are() {
        // The session's shell, and one nested in it; at the prompt (a completion), and in a
        // command (`x=$(ssh host ls)`).
        for (group, completes) in [(100, true), (100, false), (200, true), (200, false)] {
            let mut d = Deriver::new(Id::from_u128(1));
            d.fact(1, exec(100, 1, 100, "bash"));
            if group == 200 {
                d.fact(2, Fact::Handoff { pgrp: 200 });
                d.fact(2, exec(200, 100, 100, "bash"));
            }
            d.mark(at(3), 3, Mark::Cwd("/src".into()));
            d.mark(at(3), 3, Mark::PromptStart);
            d.prompt("$ ");
            d.mark(at(4), 4, Mark::InputStart);
            let ssh = |d: &mut Deriver, at_ns| {
                d.fact(at_ns, ssh_within(group, 300));
                let status = 0;
                d.fact(at_ns + 1, Fact::Exit { pid: 300, status });
            };
            if completes {
                ssh(&mut d, 5);
            }
            d.enter(at(7), 7, None);
            d.submitted_line("$ make");
            d.mark(at(8), 8, Mark::Executed { cmdline: None });
            if !completes {
                ssh(&mut d, 9);
            }
            d.mark(at(20), 20, Mark::Finished { exit: Some(3) });
            let (_, commands) = d.finish();
            let found: Vec<_> = commands
                .iter()
                .map(|c| {
                    (
                        c.start.offset,
                        c.end_ns,
                        c.exit,
                        c.cwd.as_deref(),
                        c.text.as_deref(),
                    )
                })
                .collect();
            let want = [(8, Some(20), Some(3), Some("/src"), Some("make"))];
            assert_eq!(found, want, "group {group}, completes: {completes}");
        }
    }

    /// A local shell that ran `ssh` (pid 200), which holds the terminal.
    fn in_ssh(marked: bool) -> Deriver {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.mark(at(1), 1, Mark::Cwd("/here".into()));
        if marked {
            d.mark(at(1), 1, Mark::PromptStart);
            d.mark(at(2), 2, Mark::InputStart);
        }
        d.enter(at(3), 3, Some("keyboard".into()));
        d.submitted_line("ssh staging");
        if marked {
            d.mark_at(at(4), Some(at(4)), 4, Mark::Executed { cmdline: None });
        }
        d.fact(5, Fact::Handoff { pgrp: 200 });
        d.fact(6, exec(200, 100, 100, "ssh"));
        d
    }

    /// A line `text` given at offset and time `n`, by a shell that marks: run, and ended
    /// with `exit` where that is given.
    fn marked_line(d: &mut Deriver, n: u64, text: &str, exit: Option<i32>) {
        d.mark(at(n), n, Mark::PromptStart);
        d.mark(at(n + 1), n + 1, Mark::InputStart);
        d.enter(at(n + 2), n + 2, Some("uid1000/bot".into()));
        d.submitted_line(text);
        d.mark(at(n + 3), n + 3, Mark::Executed { cmdline: None });
        if exit.is_some() {
            d.mark(at(n + 4), n + 4, Mark::Finished { exit });
        }
    }

    /// What tells commands inside another from it: text, when it ended, exit, and the two
    /// process numbers.
    type Shape<'a> = (&'a str, Option<u64>, Option<i32>, Option<u32>, Option<u32>);

    fn shape(commands: &[Command]) -> Vec<Shape<'_>> {
        commands
            .iter()
            .map(|c| {
                let text = c.text.as_deref().unwrap_or_default();
                (text, c.end_ns, c.exit, c.pid, c.ppid)
            })
            .collect()
    }

    #[test]
    fn a_far_side_that_marks_its_commands_does_not_end_the_ssh_they_run_in() {
        let mut d = in_ssh(true);
        d.mark(at(9), 9, Mark::Cwd("/far".into()));
        marked_line(&mut d, 10, "hostname", Some(0));
        marked_line(&mut d, 20, "exit", None);
        d.fact(
            30,
            Fact::Exit {
                pid: 200,
                status: 0x300,
            },
        );
        d.fact(31, Fact::Handoff { pgrp: 100 });
        d.mark_at(at(32), Some(at(32)), 32, Mark::Finished { exit: Some(3) });
        marked_line(&mut d, 40, "ls", Some(0));
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("ssh staging", Some(32), Some(3), Some(200), None),
                ("hostname", Some(14), Some(0), None, Some(200)),
                ("exit", Some(31), None, None, Some(200)),
                ("ls", Some(44), Some(0), None, None),
            ]
        );
        assert_eq!(cmds[0].principal.as_deref(), Some("keyboard"));
        assert_eq!(cmds[1].principal.as_deref(), Some("uid1000/bot"));
        let cwds: Vec<_> = cmds.iter().map(|c| c.cwd.as_deref()).collect();
        assert_eq!(
            cwds,
            [Some("/here"), Some("/far"), Some("/far"), Some("/here")]
        );
        assert!(cmds[0].output.is_some(), "all that ssh wrote is its output");
    }

    #[test]
    fn a_shell_that_marks_nothing_keeps_its_ssh_open_over_the_lines_given_to_it() {
        let mut d = in_ssh(false);
        d.enter(at(10), 10, None);
        d.submitted_line("remote$ uptime");
        d.enter(at(20), 20, None);
        d.submitted_line("remote$ exit");
        d.fact(30, Fact::Handoff { pgrp: 100 });
        d.enter(at(40), 40, None);
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("ssh staging", Some(30), None, Some(200), None),
                ("remote$ uptime", Some(20), None, None, Some(200)),
                ("remote$ exit", Some(30), None, None, Some(200)),
                ("", None, None, None, None),
            ]
        );
        assert_eq!(cmds[1].cwd, None, "the far side's directory is not known");
    }

    /// The evidence of the `ssh` itself is lost: what it runs is still told apart.
    #[test]
    fn after_a_gap_inside_ssh_its_commands_end_by_their_own_marks() {
        let mut d = in_ssh(true);
        d.fact(8, Fact::Gap);
        marked_line(&mut d, 10, "hostname", Some(0));
        marked_line(&mut d, 20, "uptime", Some(1));
        d.fact(31, Fact::Handoff { pgrp: 100 });
        d.mark(at(32), 32, Mark::Finished { exit: Some(3) });
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("ssh staging", Some(8), None, None, None),
                ("hostname", Some(14), Some(0), None, Some(200)),
                ("uptime", Some(24), Some(1), None, Some(200)),
            ]
        );
    }

    #[test]
    fn a_pipeline_whose_leader_ended_still_holds_the_terminal() {
        let mut d = in_ssh(true);
        d.fact(
            9,
            Fact::Exit {
                pid: 200,
                status: 0,
            },
        );
        marked_line(&mut d, 10, "hostname", Some(0));
        d.fact(31, Fact::Handoff { pgrp: 100 });
        d.mark(at(32), 32, Mark::Finished { exit: Some(3) });
        let (_, cmds) = d.finish();
        assert_eq!(cmds.len(), 2);
        assert_eq!((cmds[0].end_ns, cmds[0].exit), (Some(32), Some(3)));
        assert_eq!((cmds[1].end_ns, cmds[1].exit), (Some(14), Some(0)));
    }

    #[test]
    fn a_stopped_ssh_ends_and_goes_on_under_the_fg_that_resumed_it() {
        let mut d = in_ssh(true);
        marked_line(&mut d, 10, "make", None);
        d.fact(20, Fact::Handoff { pgrp: 100 });
        d.mark(at(21), 21, Mark::Finished { exit: Some(148) });
        marked_line(&mut d, 30, "fg", None);
        d.fact(35, Fact::Handoff { pgrp: 200 });
        // The end of the far side's `make`, which nothing here is open for.
        d.mark(at(36), 36, Mark::Finished { exit: Some(0) });
        marked_line(&mut d, 40, "uptime", Some(0));
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("ssh staging", Some(21), Some(148), Some(200), None),
                ("make", Some(20), None, None, Some(200)),
                ("fg", None, None, Some(200), None),
                ("uptime", Some(44), Some(0), None, Some(200)),
            ]
        );
    }

    #[test]
    fn lines_given_to_a_far_side_that_marks_nothing_are_no_commands_under_a_shell_that_marks() {
        let mut d = in_ssh(true);
        d.enter(at(10), 10, None);
        d.submitted_line("remote$ uptime");
        d.enter(at(20), 20, None);
        d.submitted_line("remote$ exit");
        d.fact(30, Fact::Handoff { pgrp: 100 });
        d.mark(at(31), 31, Mark::Finished { exit: Some(0) });
        marked_line(&mut d, 40, "ls", Some(0));
        let (subs, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("ssh staging", Some(31), Some(0), None, None),
                ("ls", Some(44), Some(0), None, None),
            ]
        );
        assert_eq!(cmds[1].submission, Some(subs[3].id), "its own return");
    }

    /// The local shell marks nothing, so only what the far side did before says that it does.
    #[test]
    fn a_far_side_known_to_mark_has_each_command_once_after_fg_and_after_a_gap() {
        for gap in [false, true] {
            let mut d = in_ssh(false);
            marked_line(&mut d, 10, "hostname", Some(0));
            if gap {
                d.fact(20, Fact::Gap);
            } else {
                d.fact(20, Fact::Handoff { pgrp: 100 });
                d.enter(at(30), 30, None);
                d.submitted_line("fg");
                d.fact(35, Fact::Handoff { pgrp: 200 });
            }
            // Resumed at its prompt, which it does not draw again.
            d.enter(at(42), 42, None);
            d.submitted_line("uptime");
            d.mark(at(43), 43, Mark::Executed { cmdline: None });
            d.mark(at(44), 44, Mark::Finished { exit: Some(0) });
            let (_, cmds) = d.finish();
            let far: Vec<_> = cmds
                .iter()
                .filter(|c| c.ppid.is_some())
                .map(|c| (c.text.as_deref(), c.method))
                .collect();
            assert_eq!(
                far,
                [
                    (Some("hostname"), Method::Osc133),
                    (Some("uptime"), Method::Osc133)
                ],
                "gap: {gap}"
            );
        }
    }

    #[test]
    fn a_line_that_runs_two_holds_what_was_given_to_either() {
        let mut d = in_ssh(true);
        marked_line(&mut d, 10, "hostname", Some(0));
        d.fact(20, Fact::Handoff { pgrp: 100 });
        d.fact(21, Fact::Handoff { pgrp: 300 });
        marked_line(&mut d, 30, "uptime", Some(0));
        d.fact(40, Fact::Handoff { pgrp: 100 });
        d.mark(at(41), 41, Mark::Finished { exit: Some(0) });
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("ssh staging", Some(41), Some(0), Some(200), None),
                ("hostname", Some(14), Some(0), None, Some(200)),
                ("uptime", Some(34), Some(0), None, Some(200)),
            ]
        );
    }

    #[test]
    fn a_stated_holder_names_the_shell_and_starts_no_guessed_command() {
        let mut d = Deriver::new(Id::from_u128(1));
        // The segment that named the shell expired.
        d.stated(1, Fact::Handoff { pgrp: 200 });
        d.stated(1, exec(200, 0, 100, "ssh"));
        marked_line(&mut d, 10, "hostname", Some(0));
        d.stated(20, Fact::Handoff { pgrp: 100 });
        // `ttx shell python3`, say: nothing marks, and nothing did before.
        d.enter(at(30), 30, None);
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [("hostname", Some(14), Some(0), None, Some(200))]
        );
    }

    #[test]
    fn an_ssh_run_in_a_nested_shell_is_inside_both() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        marked_line(&mut d, 1, "fish", None);
        d.fact(5, Fact::Handoff { pgrp: 200 });
        marked_line(&mut d, 10, "ssh staging", None);
        d.fact(15, Fact::Handoff { pgrp: 300 });
        marked_line(&mut d, 20, "uptime", Some(0));
        d.fact(30, Fact::Handoff { pgrp: 200 });
        d.mark(at(31), 31, Mark::Finished { exit: Some(255) });
        d.fact(40, Fact::Handoff { pgrp: 100 });
        d.mark(at(41), 41, Mark::Finished { exit: Some(0) });
        let (_, cmds) = d.finish();
        assert_eq!(
            shape(&cmds),
            [
                ("fish", Some(41), Some(0), Some(200), None),
                ("ssh staging", Some(31), Some(255), Some(300), Some(200)),
                ("uptime", Some(24), Some(0), None, Some(300)),
            ]
        );
    }

    #[test]
    fn corrections_keep_to_the_level_of_the_command_they_name() {
        let run = |assert: Assert| {
            let mut d = in_ssh(true);
            marked_line(&mut d, 10, "hostname", Some(0));
            marked_line(&mut d, 20, "uptime", None);
            d.enter(at(25), 25, None);
            d.submitted_line("y");
            d.fact(31, Fact::Handoff { pgrp: 100 });
            d.mark(at(32), 32, Mark::Finished { exit: Some(3) });
            marked_line(&mut d, 40, "ls", Some(0));
            d.assert(assert);
            d.finish().1
        };
        let ssh = ("ssh staging", Some(32), Some(3), Some(200), None);
        let hostname = ("hostname", Some(14), Some(0), None, Some(200));
        let uptime = ("uptime", Some(31), None, None, Some(200));
        let ls = ("ls", Some(44), Some(0), None, None);
        // The first of its level has nothing before it to be part of.
        assert_eq!(
            shape(&run(Assert::Merge(at(13)))),
            [ssh, hostname, uptime, ls]
        );
        assert_eq!(
            shape(&run(Assert::Merge(at(43)))),
            [
                ("ssh staging\nls", Some(44), Some(0), Some(200), None),
                hostname,
                uptime
            ]
        );
        assert_eq!(
            shape(&run(Assert::Split(at(25)))),
            [
                ssh,
                hostname,
                ("uptime", Some(25), None, None, Some(200)),
                ("y", Some(31), None, None, Some(200)),
                ls
            ]
        );
    }

    /// The session has a recording of its own, with who gave each command. Here they would be
    /// the same commands again, with this terminal's directory and no sender (P117).
    #[test]
    fn commands_of_a_session_that_ttx_shows_are_not_this_terminals() {
        for leader in ["ttx", "sudo"] {
            let mut d = Deriver::new(Id::from_u128(1));
            d.fact(1, exec(100, 1, 100, "bash"));
            d.mark(at(0), 1, Mark::Cwd("/here".into()));
            marked_line(&mut d, 1, "ttx shell --name ops", None);
            d.fact(5, exec(200, 100, 100, leader));
            d.fact(
                6,
                Fact::Exec {
                    pid: 201,
                    ppid: 200,
                    pgid: 200,
                    sid: 100,
                    comm: "ttx".into(),
                    reads_terminal: false,
                },
            );
            d.fact(7, Fact::Handoff { pgrp: 200 });
            d.mark(at(8), 8, Mark::Cwd("/there".into()));
            marked_line(&mut d, 10, "make", Some(0));
            marked_line(&mut d, 20, "exit", None);
            d.fact(31, Fact::Handoff { pgrp: 100 });
            d.mark(at(32), 32, Mark::Finished { exit: Some(3) });
            marked_line(&mut d, 40, "ls", Some(0));
            let (_, cmds) = d.finish();
            assert_eq!(
                shape(&cmds),
                [
                    ("ttx shell --name ops", Some(32), Some(3), None, None),
                    ("ls", Some(44), Some(0), None, None),
                ],
                "{leader}"
            );
            assert_eq!(cmds[1].cwd.as_deref(), Some("/here"), "{leader}");
        }
    }

    #[test]
    fn a_ttx_whose_end_was_lost_does_not_keep_the_shells_commands_from_it() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        marked_line(&mut d, 1, "ttx shell", None);
        d.fact(5, exec(200, 100, 100, "ttx"));
        d.fact(6, Fact::Handoff { pgrp: 200 });
        d.fact(7, Fact::Gap);
        marked_line(&mut d, 10, "cd /x", Some(0));
        marked_line(&mut d, 20, "pwd", Some(0));
        let (_, cmds) = d.finish();
        let texts: Vec<_> = cmds.iter().map(|c| c.text.as_deref().unwrap()).collect();
        assert_eq!(texts, ["ttx shell", "cd /x", "pwd"]);
    }

    /// A script leaves some `ttx` running, then goes to another host.
    #[test]
    fn a_ttx_beside_a_relay_does_not_take_the_far_sides_commands() {
        let mut d = Deriver::new(Id::from_u128(1));
        let member = |pid, comm: &str| Fact::Exec {
            pid,
            ppid: 200,
            pgid: 200,
            sid: 100,
            comm: comm.into(),
            reads_terminal: false,
        };
        d.fact(1, exec(100, 1, 100, "bash"));
        marked_line(&mut d, 1, "./work.sh", None);
        d.fact(5, Fact::Handoff { pgrp: 200 });
        d.fact(6, exec(200, 100, 100, "work.sh"));
        d.fact(7, member(201, "ttx"));
        d.fact(8, member(202, "ssh"));
        marked_line(&mut d, 10, "hostname", Some(0));
        let (_, cmds) = d.finish();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[1].text.as_deref(), Some("hostname"));
    }

    /// `echo x | ttx exec ssh box`: the group goes on without its leader.
    #[test]
    fn a_return_after_the_leader_of_ttxs_pipeline_ended_is_still_the_sessions() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        marked_line(&mut d, 1, "echo x | ttx exec ssh box", None);
        d.fact(5, Fact::Handoff { pgrp: 200 });
        d.fact(6, exec(200, 100, 100, "echo"));
        let ttx = Fact::Exec {
            pid: 201,
            ppid: 100,
            pgid: 200,
            sid: 100,
            comm: "ttx".into(),
            reads_terminal: false,
        };
        d.fact(7, ttx);
        let status = 0;
        d.fact(8, Fact::Exit { pid: 200, status });
        marked_line(&mut d, 10, "hostname", Some(0));
        d.fact(20, Fact::Exit { pid: 201, status });
        d.fact(21, Fact::Handoff { pgrp: 100 });
        d.mark(at(22), 22, Mark::Finished { exit: Some(3) });
        let (_, cmds) = d.finish();
        let whole = ("echo x | ttx exec ssh box", Some(22), Some(3), None, None);
        assert_eq!(shape(&cmds), [whole]);
    }

    #[test]
    fn exec_ttx_in_place_of_the_shell_leaves_the_session_its_commands() {
        for marks in [true, false] {
            let mut d = Deriver::new(Id::from_u128(1));
            d.fact(1, exec(100, 1, 100, "bash"));
            if marks {
                marked_line(&mut d, 1, "exec ttx shell", None);
            } else {
                d.enter(at(3), 3, None);
                d.submitted_line("exec ttx shell");
            }
            d.fact(5, exec(100, 1, 100, "ttx"));
            if marks {
                marked_line(&mut d, 10, "make", Some(0));
            } else {
                d.enter(at(10), 10, None);
                d.submitted_line("$ make");
            }
            let (_, cmds) = d.finish();
            assert_eq!(
                shape(&cmds),
                [("exec ttx shell", None, None, None, None)],
                "marks: {marks}"
            );
        }
    }

    #[test]
    fn exec_ssh_in_place_of_the_shell_is_a_relay() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "ssh"));
        d.enter(at(1), 10, None);
        let (_, cmds) = d.finish();
        assert_eq!(cmds[0].method, Method::QuietAfterCr);
    }

    #[test]
    fn the_prompt_is_cut_from_a_submitted_line_when_it_leads_it() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.prompt("me@host /tmp> ");
        d.enter(at(1), 10, None);
        d.submitted_line("me@host /tmp> make check");
        // A line that does not start with it is kept whole.
        d.enter(at(2), 20, None);
        d.submitted_line("> continuation");
        let (subs, _) = d.finish();
        assert_eq!(subs[0].text.as_deref(), Some("make check"));
        assert_eq!(subs[1].text.as_deref(), Some("> continuation"));
    }

    #[test]
    fn a_marked_command_with_no_d_takes_its_jobs_exit_frame() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "fish"));
        d.mark(
            at(1),
            5,
            Mark::Executed {
                cmdline: Some("make".into()),
            },
        );
        d.fact(6, exec(200, 100, 100, "make"));
        d.fact(
            7,
            Fact::Exit {
                pid: 200,
                status: 0x200,
            },
        );
        d.mark(at(2), 8, Mark::PromptStart);
        let (_, cmds) = d.finish();
        assert_eq!(cmds[0].exit, Some(2));
    }

    #[test]
    fn a_foreground_leader_ending_unreclaimed_hands_the_line_back() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.fact(1, exec(100, 1, 100, "bash"));
        d.enter(at(1), 10, None);
        d.fact(11, Fact::Handoff { pgrp: 200 });
        d.fact(12, exec(200, 100, 100, "vim"));
        d.fact(
            13,
            Fact::Exit {
                pid: 200,
                status: 0,
            },
        );
        // No reclaim seen: the next return is the shell's again.
        d.enter(at(2), 20, None);
        let (_, cmds) = d.finish();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].end_ns, Some(20));
    }

    #[test]
    fn a_prompt_repainted_before_the_command_runs_keeps_its_return() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.mark(at(1), 1, Mark::PromptStart);
        d.mark(at(2), 2, Mark::InputStart);
        d.enter(at(3), 10, None);
        d.submitted_line("make");
        // zsh reset-prompt in zle-line-finish, twice: A and B again, then C.
        d.mark(at(4), 11, Mark::PromptStart);
        d.mark(at(5), 12, Mark::InputStart);
        d.mark(at(4), 11, Mark::PromptStart);
        d.mark(at(5), 12, Mark::InputStart);
        d.mark(at(6), 13, Mark::Executed { cmdline: None });
        let (subs, cmds) = d.finish();
        assert_eq!(cmds[0].submission, Some(subs[0].id));
        assert_eq!(cmds[0].text.as_deref(), Some("make"));
    }
    #[test]
    fn a_directly_executed_argv_is_an_exact_command_of_its_principal() {
        let mut d = Deriver::new(Id::from_u128(1));
        d.queued("agent-9");
        d.executed(
            at(1),
            10,
            &["sh".into(), "-c".into(), "echo hi".into()],
            "/srv",
        );
        d.exited(20, 0x300);
        let (_, cmds) = d.finish();
        let c = &cmds[0];
        assert_eq!(c.text.as_deref(), Some("sh -c 'echo hi'"));
        assert_eq!(
            (c.method, c.exit, c.end_ns),
            (Method::ExecArgv, Some(3), Some(20))
        );
        assert_eq!(c.principal.as_deref(), Some("agent-9"));
        assert_eq!(c.cwd.as_deref(), Some("/srv"));
        assert_eq!(shell_words(&["it's".into()]), r"'it'\''s'");
        assert_eq!(shell_words(&["A=1".into(), "x=y".into()]), "'A=1' x=y");
    }
}
