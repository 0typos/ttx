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
/// rule 3; the daemon's default list).
pub const RELAY_COMMANDS: &[&str] = &["ssh", "mosh-client", "telnet", "et", "kubectl"];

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

/// Feed one terminal's evidence in order; take the records at the end.
#[derive(Clone)]
pub struct Deriver {
    terminal: Id,
    cwd: Option<String>,
    open: Option<Command>,
    open_witness: Option<Id>,
    /// Submissions not yet claimed by a command, oldest first (indices
    /// into `submissions`).
    unclaimed: std::collections::VecDeque<usize>,
    /// Those of them given at a prompt with nothing after it. The next prompt drops them: a
    /// shell runs nothing for one, so no later command is theirs.
    blank: Vec<usize>,
    /// The submission whose line is still on screen, waiting for the
    /// cursor to leave it.
    awaiting: Option<usize>,
    /// Each command's claimed submission (index), for text that arrives
    /// after the command starts.
    claims: Vec<Option<usize>>,
    submissions: Vec<Submission>,
    commands: Vec<Command>,
    /// A run's commands, which overlap: kept apart from a terminal's one-at-a-time list
    /// until the end, with the processes still running by tgid.
    launches: Vec<Command>,
    running: std::collections::HashMap<u32, usize>,
    /// Any OSC 133 marker seen: the shell reports its own commands.
    marked: bool,
    procs: std::collections::HashMap<u32, Fact>,
    /// The session leader on this terminal.
    shell: Option<u32>,
    foreground: Option<u32>,
    /// The open weak command's job: its process group (the first one
    /// other than the shell's to exec), how many processes exec'd in it,
    /// the first one's exit, and whether the foreground left the shell.
    job: Option<u32>,
    job_execs: u32,
    lead: Option<u32>,
    lead_exit: Option<i32>,
    left_shell: bool,
    /// The markers came from a program under the session shell (a nested
    /// shell, ssh to an integrated host): they stop counting once the
    /// foreground is back with the session shell.
    marked_by_child: bool,
    asserts: Vec<Assert>,
    /// The principal of the last queue submission not yet executed.
    queued_by: Option<String>,
    /// The prompt's text up to the input start (OSC 133 B), cut from the
    /// front of a submitted line (decision 25e: the command is what was
    /// typed, not the prompt).
    prompt: Option<String>,
    /// Submissions that existed at the last B, and whether a command ran
    /// since: a prompt repainted before the command ran (zsh reset-prompt,
    /// transient prompts) keeps the return typed at it.
    at_b: usize,
    ran_since_b: bool,
}

impl Deriver {
    pub fn new(terminal: Id) -> Deriver {
        Deriver {
            terminal,
            cwd: None,
            open: None,
            open_witness: None,
            unclaimed: std::collections::VecDeque::new(),
            blank: Vec::new(),
            awaiting: None,
            claims: Vec::new(),
            submissions: Vec::new(),
            commands: Vec::new(),
            launches: Vec::new(),
            running: std::collections::HashMap::new(),
            marked: false,
            procs: std::collections::HashMap::new(),
            shell: None,
            foreground: None,
            job: None,
            job_execs: 0,
            lead: None,
            lead_exit: None,
            left_shell: false,
            marked_by_child: false,
            asserts: Vec::new(),
            queued_by: None,
            prompt: None,
            at_b: 0,
            // As if a command had just ended: the first B opens an input.
            ran_since_b: true,
        }
    }

    /// The line as it stood when input started: the prompt.
    pub fn prompt(&mut self, line: &str) {
        let p = line.trim_end();
        self.prompt = (!p.is_empty()).then(|| p.to_owned());
    }

    /// A correction, applied in order after derivation.
    pub fn assert(&mut self, a: Assert) {
        self.asserts.push(a);
    }

    /// A process fact about this terminal, in time order with the rest.
    pub fn fact(&mut self, unix_ns: u64, fact: Fact) {
        match &fact {
            Fact::Exec { pid, pgid, sid, .. } => {
                if pid == sid {
                    self.shell = Some(*pid);
                }
                // A process in the shell's own group is the prompt's or a
                // substitution's, not the job's.
                if self.open.is_some() && Some(*pgid) != self.shell {
                    match self.job {
                        None => {
                            self.job = Some(*pgid);
                            self.lead = Some(*pid);
                            self.job_execs = 1;
                        }
                        Some(j) if j == *pgid => self.job_execs += 1,
                        Some(_) => {}
                    }
                }
                self.procs.insert(*pid, fact);
            }
            Fact::Exit { pid, status } => {
                if self.lead == Some(*pid) {
                    self.lead_exit = Some(exit_code(*status));
                }
                if self.shell == Some(*pid) {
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
                self.procs.remove(pid);
            }
            Fact::Handoff { pgrp } => {
                self.foreground = Some(*pgrp);
                if Some(*pgrp) == self.shell {
                    if self.weak_open() && self.left_shell {
                        self.close(unix_ns, None);
                    }
                    if self.marked_by_child {
                        self.marked = false;
                        self.marked_by_child = false;
                        self.unclaimed.clear();
                    }
                } else {
                    self.left_shell = true;
                }
            }
            Fact::Gap => self.gap(unix_ns),
        }
    }

    fn weak_open(&self) -> bool {
        self.open
            .as_ref()
            .is_some_and(|c| c.method < Method::Osc133)
    }

    /// The method a return starts a command with, on an unmarked terminal.
    fn weak_method(&self) -> Option<Method> {
        let shell = self.shell?;
        // No handoff seen: the shell has held the foreground throughout.
        let fg = self.foreground.unwrap_or(shell);
        if fg == shell {
            // `exec ssh host` keeps the session leader's pid.
            return match self.procs.get(&shell) {
                Some(Fact::Exec { comm, .. }) if RELAY_COMMANDS.contains(&comm.as_str()) => {
                    Some(Method::QuietAfterCr)
                }
                _ => Some(Method::FgShellCr),
            };
        }
        match self.procs.get(&fg) {
            Some(Fact::Exec { comm, .. }) if RELAY_COMMANDS.contains(&comm.as_str()) => {
                Some(Method::QuietAfterCr)
            }
            _ => None,
        }
    }

    pub fn mark(&mut self, at: Coord, unix_ns: u64, mark: Mark) {
        self.mark_at(at, None, unix_ns, mark);
    }

    /// Derive a marker using its terminal byte for identity and opening for clipping.
    pub fn mark_at(&mut self, at: Coord, opening: Option<Coord>, unix_ns: u64, mark: Mark) {
        if !matches!(mark, Mark::Cwd(_)) {
            if !self.marked {
                self.marked_by_child = self
                    .shell
                    .is_some_and(|s| self.foreground.is_some_and(|f| f != s));
            }
            self.marked = true;
        }
        match mark {
            Mark::Executed { cmdline } => {
                self.ran_since_b = true;
                self.close(unix_ns, None);
                self.open_witness = opening.map(|opening| opening.segment);
                self.job = None;
                self.job_execs = 0;
                self.lead = None;
                self.lead_exit = None;
                // The command is linked to its first line, but any of the returns not
                // claimed yet may be the one that ran it, so who gave it is known only
                // where they agree.
                let mut givers = self
                    .unclaimed
                    .iter()
                    .map(|&i| self.submissions[i].principal.as_ref());
                let first = givers.next().flatten();
                let principal = first.filter(|p| givers.all(|g| g == Some(p))).cloned();
                let claim = self.unclaimed.pop_front();
                self.claims.push(claim);
                let sub = claim.map(|i| &self.submissions[i]);
                let text = cmdline.or_else(|| sub.and_then(|s| s.text.clone()));
                self.open = Some(Command {
                    container: None,
                    output_bytes: None,
                    id: command_id(self.terminal, at, unix_ns),
                    start: at,
                    start_ns: unix_ns,
                    end_ns: None,
                    output: None,
                    text,
                    exit: None,
                    cwd: self.cwd.clone(),
                    method: Method::Osc133,
                    submission: sub.map(|s| s.id),
                    principal,
                    pid: None,
                    ppid: None,
                    stdio: None,
                    cid: None,
                });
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
                if self.ran_since_b {
                    self.unclaimed.clear();
                } else {
                    let (at_b, blank) = (self.at_b, &self.blank);
                    self.unclaimed.retain(|i| *i >= at_b && !blank.contains(i));
                }
                self.blank.clear();
            }
            // Only the first B after a command (or the start) opens a new
            // input: a repainted prompt's B must not move past the return
            // already typed at it.
            Mark::InputStart => {
                if self.ran_since_b {
                    self.at_b = self.submissions.len();
                    self.ran_since_b = false;
                }
            }
            Mark::Cwd(path) => self.cwd = Some(path),
        }
    }

    /// An argv the proxy's queue admitted for `principal`; the next exec the recorder starts
    /// is that submission's.
    pub fn queued(&mut self, principal: &str) {
        self.queued_by = Some(principal.to_owned());
    }

    /// The recorder started `argv` in `cwd` (an agent-owned terminal's
    /// direct execution): a command, exact from its start.
    pub fn executed(&mut self, at: Coord, unix_ns: u64, argv: &[String], cwd: &str) {
        self.close(unix_ns, None);
        self.open_witness = Some(at.segment);
        self.claims.push(None);
        self.open = Some(Command {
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
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        });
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
        if self
            .open
            .as_ref()
            .is_some_and(|c| c.method == Method::ExecArgv)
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
        let method = if self.marked {
            None
        } else {
            self.weak_method()
        };
        let Some(method) = method else {
            // On an unmarked terminal whose shell is known, a return that
            // starts no command was typed to a child (a REPL, `read`): no
            // later marker may claim it.
            if self.marked || self.shell.is_none() {
                self.unclaimed.push_back(i);
            }
            return;
        };
        self.close(unix_ns, None);
        self.claims.push(Some(i));
        // Returns typed to children before this command belong to nothing.
        self.unclaimed.clear();
        self.job = None;
        self.job_execs = 0;
        self.lead = None;
        self.lead_exit = None;
        self.left_shell = false;
        self.open = Some(Command {
            container: None,
            output_bytes: None,
            id: command_id(self.terminal, at, unix_ns),
            start: at,
            start_ns: unix_ns,
            end_ns: None,
            output: None,
            text: None,
            exit: None,
            cwd: self.cwd.clone(),
            method,
            submission: Some(self.submissions[i].id),
            principal: self.submissions[i].principal.clone(),
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        });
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
        if let Some(rest) = self.prompt.as_deref().and_then(|p| line.strip_prefix(p)) {
            line = rest.trim_start();
            if line.is_empty() {
                self.blank.push(i);
            }
        }
        if !line.trim().is_empty() {
            self.submissions[i].text = Some(line.to_owned());
        }
    }

    /// Evidence was lost: whatever was open ends without an outcome.
    pub fn gap(&mut self, unix_ns: u64) {
        self.close(unix_ns, None);
        self.queued_by = None;
        self.blank.clear();
        self.unclaimed.clear();
        self.awaiting = None;
        self.ran_since_b = true;
    }

    /// The recording is closed, so nothing more will be read: what still ran ended unseen,
    /// and is ended at `unix_ns` (when the recording closed, not when the command did) with
    /// no exit known. Without this such a command stays open for good (its launcher left
    /// first, say, or the exit event was lost).
    pub fn ended(&mut self, unix_ns: u64) {
        let open_from = self.open.as_ref().map_or(unix_ns, |c| c.start_ns);
        self.close(unix_ns.max(open_from), None);
        for i in std::mem::take(&mut self.running).into_values() {
            if let Some(c) = self.launches.get_mut(i) {
                c.end_ns = Some(unix_ns.max(c.start_ns));
            }
        }
    }

    /// The records, a command still open last with no end.
    pub fn finish(mut self) -> (Vec<Submission>, Vec<Command>) {
        if let Some(mut c) = self.open.take() {
            if c.exit.is_none() && self.job_execs == 1 {
                c.exit = self.lead_exit;
            }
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
                if i == 0 {
                    return;
                }
                let c = self.commands.remove(i);
                let prev = &mut self.commands[i - 1];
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
                // takes the rest of it, or runs to the next command.
                let inside = self.commands.iter().position(|c| {
                    c.start_ns <= sub.unix_ns && c.end_ns.is_none_or(|e| sub.unix_ns < e)
                });
                let next_start = self
                    .commands
                    .iter()
                    .map(|c| c.start_ns)
                    .filter(|&t| t > sub.unix_ns)
                    .min();
                let (end_ns, exit, cwd) = match inside {
                    Some(i) => {
                        let c = &mut self.commands[i];
                        let taken = (c.end_ns, c.exit, c.cwd.clone());
                        c.end_ns = Some(sub.unix_ns);
                        c.output = None;
                        c.output_bytes = None;
                        c.method = Method::Asserted;
                        c.exit = None;
                        taken
                    }
                    None => (next_start, None, None),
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
                    pid: None,
                    ppid: None,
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
        let (Some(command), Some(first_witness)) = (self.open.as_mut(), self.open_witness) else {
            return;
        };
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

    /// End the open command; `exit` overrides one already known. A weak
    /// command takes its job's exit only when the job was one process: a
    /// pipeline's status is its last member's, which exec order cannot
    /// tell.
    fn close(&mut self, unix_ns: u64, exit: Option<i32>) {
        self.open_witness = None;
        if let Some(mut c) = self.open.take() {
            c.end_ns = Some(unix_ns);
            // A shell's own report wins; without one, the exit frames.
            if c.exit.is_none() && self.job_execs == 1 {
                c.exit = self.lead_exit;
            }
            if exit.is_some() {
                c.exit = exit;
            }
            self.commands.push(c);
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
