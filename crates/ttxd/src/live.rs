//! The live picture: which terminals exist right now, which processes sit
//! on them, who is in the foreground, and who relays whom. Fed by the same
//! kernel events the store records, seeded from /proc at start for the
//! processes that predate the daemon.
//!
//! Terminals are keyed by kernel tty object; processes by pid. A process
//! learned from /proc knows its terminal only by pts index (the object
//! address is not visible there), so it is matched to a terminal by index
//! until an event names the object.
//!
//! Relay (DISCOVERY, Relay), derived at listing time in rule order:
//! 1. `ctty`: a process writing B's master has A as its controlling tty.
//! 2. `socket`: the foreground on A holds a unix socket whose peer has no
//!    controlling tty and whose nearest master-writing ancestor (itself
//!    included) writes B's master and not A's (tmux and zellij servers,
//!    conmon). An emulator holding both terminals, or a server started
//!    under it, is refused; so is a server with clients on two terminals.
//! 3. A's foreground command is on the configured list (ssh and the like):
//!    a weak relay of an unknown far side, marked on A, never used to
//!    suppress observation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use tokio::sync::watch;
pub(crate) use ttx_api::procfs::pts_index;
use ttx_api::v1::{self as api, PauseReason};
use ttx_bpf_event::{ByteHeader, MetaEvent, PTY_TYPE_MASTER, PTY_TYPE_SLAVE};
use ttx_id::Id;

use crate::addr_map::AddrMap;
use crate::sockets::Sockets;

/// The default of `interactive_programs`: programs someone sits at, by the names the kernel has for them (15 bytes, as at exec or
/// as they have since called themselves): a terminal held in the end by one of these is
/// interactive. Emulators, multiplexers, and sshd, which holds a terminal only where its
/// client asked for one.
// shortcut: a multiplexer counts whether or not a client is attached to it; follow its socket to the client's terminal if panes a script drives are found to matter.
pub const INTERACTIVE: &[&str] = &[
    "kitty",
    "alacritty",
    "foot",
    "ghostty",
    "wezterm-gui",
    "konsole",
    "xterm",
    "urxvt",
    "st",
    "gnome-terminal-",
    "kgx",
    "ptyxis",
    "ptyxis-agent",
    "xfce4-terminal",
    "terminator",
    "tilix",
    "cosmic-term",
    "rio",
    "contour",
    "tmux",
    "tmux: server",
    "zellij",
    "screen",
    "sshd-session",
    "sshd",
    "mosh-server",
];

/// The configured list in place of [`INTERACTIVE`] (`interactive_programs`), set once at
/// start.
static INTERACTIVE_SET: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// Take the configured programs someone sits at. Once: a second call changes nothing.
pub fn set_interactive(programs: Vec<String>) {
    let _ = INTERACTIVE_SET.set(programs);
}

/// Whether what held a terminal ends at a program someone sits at: one of the configured
/// list, else of [`INTERACTIVE`]. One whose walk did not reach the end is not judged.
pub fn interactive(held: &ttx_frame::v1::Held) -> bool {
    let sat_at = |root: &String| match INTERACTIVE_SET.get() {
        Some(set) => set.contains(root),
        None => INTERACTIVE.contains(&root.as_str()),
    };
    held.whole && held.by.last().is_some_and(sat_at)
}

/// Rule 3's default list, shared with command derivation.
pub use ttx_model::RELAY_COMMANDS;

/// A PID is reusable. The command and metadata rings share an exec
/// timestamp. A validated handoff can instead match a census lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Image {
    Exec(u64),
    Census(u64),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    image: Image,
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub comm: String,
    /// Real UID observed at exec, terminal acquisition or the census.
    uid: Option<u32>,
    /// Controlling tty as a kernel object when an event told us, else 0.
    pub tty_ptr: u64,
    /// Controlling pts index, or -1.
    pub tty_index: i32,
    /// Foreground group of the controlling tty as /proc reported it at the
    /// census, else 0; stands in until a handoff is seen.
    pub tpgid: u32,
    /// Where it was started from, seen at its exec: the pts index of its own
    /// terminal, else of the process that started it (else where that one
    /// was started from); -1 for none. `None` when the daemon saw neither it
    /// nor what started it start: it ran before the daemon did. A detached `ttx shell` proxy has no terminal of its own, so this
    /// is how a key's owner learns where a session came from.
    pub started_from: Option<i32>,
}

impl Process {
    pub(crate) fn census_ticks(&self) -> Option<u64> {
        match self.image {
            Image::Census(ticks) => Some(ticks),
            _ => None,
        }
    }

    fn membership(&self) -> (bool, u32) {
        (self.pid == self.sid, self.pid)
    }

    /// Check one identity against one open proc directory. Terminal
    /// processes must still have the same real uid as well.
    pub(super) fn verified_start(&self, proc_dir: &Path, require_foreground: bool) -> Option<u64> {
        let dir = fs::File::open(proc_dir.join(self.pid.to_string())).ok()?;
        let root = format!("/proc/self/fd/{}", dir.as_raw_fd());
        let current = parse_stat(self.pid, &fs::read(format!("{root}/stat")).ok()?)?;
        let start = current.census_ticks()?;
        if current.sid != self.sid
            || current.ppid != self.ppid
            || current.tty_index != self.tty_index
            || current.comm != self.comm
            || (require_foreground && (current.tpgid == 0 || current.pgid != current.tpgid))
            || !crate::container::same_lifetime(self.image, start)
            || (self.tty_index >= 0 && read_uid(&Path::new(&root).join("status"))? != self.uid?)
        {
            return None;
        }
        Some(start)
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(super) struct PrivateRoute {
    /// Each outward terminal and the process bridging it, once.
    pub hops: Vec<(u64, u32)>,
    /// (Display, source PTY, forwarding PID). Several writers can
    /// forward the same PTY to the same display.
    pub relays: Vec<(u64, u64, u32)>,
}

/// A private route can depend on an existing session's leader and parent
/// before the first write to its master. Pin both process lifetimes.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct DisplayProof {
    bridge_start: Option<u64>,
    leader: (u32, u64),
    parent: (u32, u64),
    parent_tty: u64,
}

impl DisplayProof {
    /// A parent or a helper can hold a relay socket before writing
    /// the master. Do not cross another terminal or a distinct writer.
    pub fn socket_relayed(&self, live: &Live, sockets: &Sockets) -> bool {
        sockets.connections().any(|(clients, peers)| {
            clients
                .iter()
                .any(|&pid| live.terminal_process(pid).is_some())
                && peers
                    .iter()
                    .any(|&pid| live.relay_helper(pid, self.parent.0))
        })
    }
}

#[derive(Debug, Default, Clone)]
pub struct Terminal {
    pub id: Option<Id>,
    recording_proxy: Option<crate::grants::Proxy>,
    pub index: i32,
    /// A restart hint can contradict a new index, never supply a live one.
    /// Keep the number even if a private claim clears the display hint.
    prior_index: Option<i32>,
    pub foreground_pgrp: u32,
    pub last_output_unix_ns: u64,
    /// Earliest kernel observation for this live row.
    first_seen_ns: u64,
    /// Pids seen writing the master side.
    pub master_writers: Vec<u32>,
    /// (session leader, pid) sorted so leader lookups skip other jobs.
    /// Only kernel evidence can associate a process with this object.
    members: BTreeSet<(bool, u32)>,
}

impl Terminal {
    /// Retire affiliations without resuming any relay or lifting a
    /// privacy pause. Only a real release can do that.
    #[cold]
    fn reset(
        &mut self,
        ptr: u64,
        processes: &mut HashMap<u32, Process>,
        written_by: &mut HashMap<u32, AddrMap<()>>,
        paused: bool,
    ) {
        let old = std::mem::take(self);
        for writer in old.master_writers {
            if let Some(written) = written_by.get_mut(&writer) {
                written.remove(&ptr);
                if written.is_empty() {
                    written_by.remove(&writer);
                }
            }
        }

        // A surviving process can have relinquished its
        // terminal. It must never own the address's next use.
        for (_, pid) in old.members {
            if let Some(p) = processes.get_mut(&pid)
                && p.tty_ptr == ptr
            {
                p.tty_ptr = 0;
                p.tty_index = -1;
                p.tpgid = 0;

                // Detaching from an untracked pointer must not make this
                // image eligible for a live run join again.
                if paused {
                    p.image = Image::Unknown;
                }
            }
        }
    }
}

/// The process snapshot and its generation travel together while the
/// kernel's creation evidence is checked outside the capture lock.
pub(crate) struct Listed {
    pub terminal: api::Terminal,
    pub first_seen: u64,
    /// A display match by pts number alone cannot establish membership.
    pub can_label_containers: bool,
    login: bool,
}

impl Listed {
    pub fn visible(mut self, uid: u32, creator: Option<u32>) -> Option<api::Terminal> {
        let t = &mut self.terminal;
        t.owner_uid = creator.filter(|&owner| uid == 0 || uid == owner);
        if uid != 0 && t.owner_uid.is_none() && !self.login {
            // A participant can see their own processes. A pts number
            // alone never authorizes a link to the observed recording.
            if t.processes.is_empty() {
                return None;
            }
            t.tty_ptr = 0;
            t.id.clear();
            t.last_output_unix_ns = 0;
            t.relay_foreground.clear();
        }
        Some(self.terminal)
    }
}

/// A listing hint, never used for authorization. A manual pause or
/// recovery can outlast a private shell, an attachment or a timer.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PauseStatus {
    pub(super) base: PauseReason,
    pub(super) blocker: Option<PauseReason>,
    pub(super) until_ms: Option<u64>,
}

impl PauseStatus {
    pub(super) fn new(base: PauseReason) -> Self {
        Self {
            base,
            ..Self::default()
        }
    }

    pub(super) fn reason(self) -> PauseReason {
        use PauseReason::{Manual, Private, Resume, Timed, Untracked};
        match (self.base, self.blocker, self.until_ms) {
            (Private, ..) => Private,
            (base @ (Manual | Untracked), Some(Resume), _) => base,
            (_, Some(reason), _) => reason,
            (_, None, Some(_)) => Timed,
            (base, ..) => base,
        }
    }

    pub(super) fn until_ms(self) -> Option<u64> {
        self.until_ms
            .filter(|_| self.reason() == PauseReason::Timed)
    }
}

pub(crate) fn mask_processes(row: &mut api::Terminal, pause: PauseStatus) {
    row.untracked = true;
    row.set_pause_reason(pause.reason());
    row.pause_until_unix_ms = pause.until_ms();
    row.processes.clear();
    row.session_leader = None;
    row.foreground_pgrp = 0;
    row.master_writers.clear();
    row.relayed_by_index = -1;
    row.relay_rule.clear();
    row.relay_foreground.clear();
}

#[derive(Debug)]
pub struct Live {
    /// Process events strictly before this time have reached the model.
    pub(crate) applied_before: watch::Sender<u64>,
    /// Process events read but not yet applied: they wait for the bytes
    /// written before them (the drain loop merges the rings by time).
    pub held: std::collections::VecDeque<MetaEvent>,
    /// Bytes and process evidence no newer than this cannot be joined safely.
    pub uncertain_through: u64,
    /// Changes with the terminal itself, including an inherited private
    /// claim followed by a release or address reuse in the same pass.
    pub untracked: HashSet<u64>,
    /// Display hints have the lifetime of the exact paused kernel object.
    pub(super) pause_status: HashMap<u64, PauseStatus>,
    /// Pins identify which terminals were private, but not which other
    /// paused terminals were displaying them before a restart or gap.
    recovered: HashMap<u64, bool>,
    /// Clean takeover hints for status only. Input and proxy authorization
    /// still require a recording observed in this daemon's lifetime.
    pub(super) resumable_ids: AddrMap<(i32, Id)>,
    processes: HashMap<u32, Process>,
    terminals: AddrMap<Terminal>,
    relay_commands: Vec<String>,
    /// tty objects released since the daemon last asked.
    released: Vec<u64>,
    /// Reverse of Terminal::master_writers. A writer can be the shared
    /// emulator of many terminals. Keep the forward list in original order.
    written_by: HashMap<u32, AddrMap<()>>,
}

impl Default for Live {
    fn default() -> Live {
        Live::new(RELAY_COMMANDS.iter().map(|&c| c.to_owned()).collect())
    }
}

impl Live {
    pub fn new(relay_commands: Vec<String>) -> Live {
        Live {
            applied_before: watch::Sender::new(0),
            held: std::collections::VecDeque::new(),
            uncertain_through: 0,
            untracked: HashSet::new(),
            pause_status: HashMap::new(),
            recovered: HashMap::new(),
            resumable_ids: Default::default(),
            processes: HashMap::new(),
            terminals: Default::default(),
            relay_commands,
            released: Vec::new(),
            written_by: HashMap::new(),
        }
    }

    /// A busy PTY need not go quiet for status. Once metadata is read and
    /// sorted, only the oldest unapplied event can hold back a reader.
    pub(super) fn publish_progress(&self, frontier: u64) {
        if !self.applied_before.is_closed() {
            let before = self
                .held
                .front()
                .map_or(frontier, |e| e.ts_ns.min(frontier));
            let _ = self.applied_before.send(before);
        }
    }

    pub fn lose_metadata(&mut self, through: u64) {
        self.uncertain_through = through;
        self.processes.clear();
        self.terminals.clear();
        self.resumable_ids.clear();
        self.written_by.clear();
        self.released.clear();
        self.held.retain(|event| event.ts_ns > through);
    }

    pub(crate) fn restore_pauses(&mut self, mut recovered: HashMap<u64, bool>) {
        self.pause_status.clear();
        self.untracked = recovered.keys().copied().collect();
        if !recovered.values().any(|&private| private) {
            recovered.clear();
        }
        self.recovered = recovered;
    }

    pub(super) fn forget_pause(&mut self, ptr: u64) {
        self.untracked.remove(&ptr);
        self.pause_status.remove(&ptr);
        self.resumable_ids.remove(&ptr);
    }

    pub(crate) fn may_display_private(&self, ptr: u64) -> bool {
        self.recovered.contains_key(&ptr)
    }

    /// Seed from `/proc` (or a directory shaped like it): every process's
    /// parent, group, session, comm, and controlling pts index.
    pub fn census(&mut self, proc_dir: &Path) {
        let Ok(entries) = fs::read_dir(proc_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            // Both reads refer to this process directory even if the PID is reused.
            let Ok(dir) = fs::File::open(entry.path()) else {
                continue;
            };
            let proc_entry = format!("/proc/self/fd/{}", dir.as_raw_fd());
            let proc_entry = Path::new(&proc_entry);
            let Ok(stat) = fs::read(proc_entry.join("stat")) else {
                continue;
            };
            if let Some(mut p) = parse_stat(pid, &stat) {
                if p.tty_index >= 0 {
                    p.uid = read_uid(&proc_entry.join("status"));
                }
                self.replace_process(p, 0);
            }
        }
    }

    fn detach(&mut self, process: &Process) {
        if process.tty_ptr != 0
            && let Some(t) = self.terminals.get_mut(&process.tty_ptr)
        {
            t.members.remove(&process.membership());
        }
    }

    fn replace_process(&mut self, process: Process, seen_ns: u64) {
        let ptr = process.tty_ptr;
        let member = process.membership();
        if ptr != 0 {
            self.terminal(ptr, process.tty_index, seen_ns)
                .members
                .insert(member);
        }
        if let Some(old) = self.processes.insert(process.pid, process)
            && (old.tty_ptr != ptr || old.membership() != member)
        {
            self.detach(&old);
        }
    }

    fn inherit_private(&mut self, tty_ptr: u64) {
        self.untracked.insert(tty_ptr);
        self.pause_status
            .insert(tty_ptr, PauseStatus::new(PauseReason::Private));
    }

    /// A stale terminal reference can still end an earlier process image.
    /// Do not attach the process to the replacement terminal.
    pub(super) fn late_process(&mut self, ev: &MetaEvent) {
        if ev.kind == ttx_bpf_event::KIND_CTTY && ev.ret == 1 {
            self.inherit_private(ev.tty_ptr);
            self.resumable_ids.remove(&ev.tty_ptr);
        } else if ev.kind != ttx_bpf_event::KIND_EXEC {
            return;
        }
        if let Some(p) = self.processes.get_mut(&ev.tgid)
            && !matches!(p.image, Image::Exec(at) if at > ev.ts_ns)
        {
            p.image = Image::Unknown;
        }
    }

    pub fn meta(&mut self, ev: &MetaEvent) {
        match ev.kind {
            // A ctty event describes its caller the way an exec does, with
            // the tty it has just taken.
            ttx_bpf_event::KIND_EXEC | ttx_bpf_event::KIND_CTTY => {
                let private = ev.kind == ttx_bpf_event::KIND_CTTY && ev.ret == 1 && ev.tty_ptr != 0;
                if private {
                    self.inherit_private(ev.tty_ptr);
                }

                // Exec leaves the leader as the only thread; a ctty ioctl
                // can come from any, and only leaders report an exit.
                let pid = if ev.kind == ttx_bpf_event::KIND_CTTY {
                    ev.tgid
                } else {
                    ev.pid
                };
                let started_from = if ev.kind == ttx_bpf_event::KIND_CTTY {
                    // Taking a terminal later does not change where it came from.
                    self.processes.get(&pid).and_then(|p| p.started_from)
                } else if ev.tty_ptr != 0 {
                    Some(ev.tty_index)
                } else {
                    // A starter seen without a terminal, itself of unknown origin,
                    // counts as none: a service's sessions read `detached`.
                    self.processes.get(&ev.ppid).map(|parent| {
                        if parent.tty_ptr != 0 || parent.tty_index >= 0 {
                            parent.tty_index
                        } else {
                            parent.started_from.unwrap_or(-1)
                        }
                    })
                };
                let image = if ev.kind == ttx_bpf_event::KIND_EXEC {
                    Image::Exec(ev.ts_ns)
                } else if ev.ret == 1 {
                    // Taking a private controlling terminal also ends
                    // visibility through the previous command's run.
                    Image::Unknown
                } else {
                    self.processes.get(&pid).map_or(Image::Unknown, |p| p.image)
                };
                self.replace_process(
                    Process {
                        image,
                        pid,
                        ppid: ev.ppid,
                        pgid: ev.pgid,
                        sid: ev.sid,
                        comm: comm(&ev.comm),
                        uid: Some(ev.uid),
                        tty_ptr: ev.tty_ptr,
                        tty_index: ev.tty_index,
                        tpgid: 0,
                        started_from,
                    },
                    ev.ts_ns,
                );
                if private {
                    // The saved index was needed to detect a replacement.
                    self.resumable_ids.remove(&ev.tty_ptr);
                }
            }
            ttx_bpf_event::KIND_EXIT => {
                if let Some(process) = self.processes.remove(&ev.pid) {
                    self.detach(&process);
                }

                // A reused pid must not inherit the master.
                if let Some(written) = self.written_by.remove(&ev.pid) {
                    for ptr in written.keys() {
                        if let Some(t) = self.terminals.get_mut(ptr) {
                            t.master_writers.retain(|&w| w != ev.pid);
                        }
                    }
                }
            }
            ttx_bpf_event::KIND_HANDOFF => {
                if ev.tty_ptr != 0 && ev.ret == 0 {
                    let t = self.terminal(ev.tty_ptr, ev.tty_index, ev.ts_ns);
                    t.foreground_pgrp = u32::try_from(ev.target_pgrp).unwrap_or(0);
                }
            }
            ttx_bpf_event::KIND_RELEASE => {
                self.forget_pause(ev.tty_ptr);
                if self.recovered.remove(&ev.tty_ptr) == Some(true)
                    && !self.recovered.values().any(|&private| private)
                {
                    self.recovered.clear();
                }
                if let Some(mut old) = self.terminals.remove(&ev.tty_ptr) {
                    old.reset(ev.tty_ptr, &mut self.processes, &mut self.written_by, false);
                }
                self.released.push(ev.tty_ptr);
            }
            _ => {}
        }
    }

    pub fn bytes(&mut self, h: &ByteHeader, unix_ns: u64, id: Option<Id>) {
        let t = self.terminal(h.tty_ptr, h.tty_index, h.ts_ns);
        if let Some(id) = id
            && t.id != Some(id)
        {
            t.id = Some(id);
            t.recording_proxy = None;
        }
        match h.subtype {
            PTY_TYPE_SLAVE => t.last_output_unix_ns = t.last_output_unix_ns.max(unix_ns),
            PTY_TYPE_MASTER if !t.master_writers.contains(&h.tgid) => {
                t.master_writers.push(h.tgid);
                self.written_by
                    .entry(h.tgid)
                    .or_default()
                    .insert(h.tty_ptr, ());
            }
            _ => {}
        }
    }

    // Keep the common case to one address lookup per event. The cold
    // reset also runs on the first evidence of a missed release.
    #[inline(always)]
    fn terminal(&mut self, tty_ptr: u64, index: i32, seen_ns: u64) -> &mut Terminal {
        let t = self.terminals.entry(tty_ptr).or_insert_with(|| Terminal {
            index: -1,
            prior_index: self
                .resumable_ids
                .get(&tty_ptr)
                .map(|&(index, _)| index)
                .filter(|&i| i >= 0),
            ..Terminal::default()
        });
        if index >= 0 && index != t.index {
            if t.index >= 0 || t.prior_index.take().is_some_and(|prior| prior != index) {
                t.reset(
                    tty_ptr,
                    &mut self.processes,
                    &mut self.written_by,
                    self.untracked.contains(&tty_ptr),
                );
                self.resumable_ids.remove(&tty_ptr);
            }
            t.index = index;
        }
        if t.first_seen_ns == 0 || (seen_ns != 0 && seen_ns < t.first_seen_ns) {
            t.first_seen_ns = seen_ns;
        }
        t
    }

    /// Both sides must name the same image, even when an exec or exit is
    /// still queued and has not reached the other ring's snapshot yet.
    pub(crate) fn matches_image(&self, pid: u32, image: Image) -> bool {
        image != Image::Unknown
            && self.processes.get(&pid).is_some_and(|p| {
                p.image == image && (p.tty_ptr == 0 || !self.untracked.contains(&p.tty_ptr))
            })
    }

    /// What the model knows of process `pid`.
    pub fn process(&self, pid: u32) -> Option<api::Process> {
        self.processes.get(&pid).map(to_api)
    }

    /// Copy only reusable process identity while the model is locked.
    /// The listing worker checks procfs after releasing the lock.
    pub(crate) fn container_identity(
        &self,
        pid: u32,
        scope: crate::container::Scope,
    ) -> Option<(Image, u32, i32)> {
        let p = self.processes.get(&pid)?;
        // A recovered run's display digest authorizes its saved process
        // fields only. Do not augment it with post-restart membership.
        match scope {
            crate::container::Scope::Run
                if p.tty_index >= 0 || !matches!(p.image, Image::Exec(_)) =>
            {
                return None;
            }
            crate::container::Scope::Terminal if p.tty_index < 0 => return None,
            _ => {}
        }
        if !self.matches_image(pid, p.image) {
            return None;
        }
        Some((p.image, p.uid?, p.tty_index))
    }

    /// First kernel sighting of a terminal, or zero for census-only rows.
    pub fn first_seen(&self, tty_ptr: u64) -> u64 {
        self.terminals.get(&tty_ptr).map_or(0, |t| t.first_seen_ns)
    }

    pub(super) fn sighting(&self, ptr: u64) -> Option<(i32, u64)> {
        self.terminals.get(&ptr).map(|t| (t.index, t.first_seen_ns))
    }

    /// A late release between the old claim and the new recording rules
    /// out the old affiliations, even if both terminals had the same index.
    pub(super) fn late_release(&mut self, ptr: u64, at: u64, bound: u64, retired: bool) {
        // A new claim followed a clean takeover, before the first byte.
        // The saved ID belongs to the closed lifetime.
        if retired {
            self.resumable_ids.remove(&ptr);
            if let Some(t) = self.terminals.get_mut(&ptr) {
                t.id = None;
                t.prior_index = None;
                t.recording_proxy = None;
                t.last_output_unix_ns = 0;
            }
        }
        if let Some(t) = self.terminals.get_mut(&ptr)
            && t.first_seen_ns < at
        {
            let (id, index, output) = (t.id, t.index, t.last_output_unix_ns);
            t.reset(
                ptr,
                &mut self.processes,
                &mut self.written_by,
                self.untracked.contains(&ptr),
            );
            t.id = id;
            t.index = index;
            t.last_output_unix_ns = output;
            t.first_seen_ns = bound;
            self.resumable_ids.remove(&ptr);
        }
    }

    /// A queued release or private claim invalidates an earlier view of a PTY.
    fn invalidates_terminal(ev: &MetaEvent) -> bool {
        ev.kind == ttx_bpf_event::KIND_RELEASE
            || (ev.kind == ttx_bpf_event::KIND_CTTY && ev.ret == 1)
    }

    /// Every target must still name the object we authorized before a drain.
    pub fn same_terminals(&self, targets: &[(u64, i32)], seen: &[u64]) -> bool {
        targets.len() == seen.len()
            && !self.held.iter().any(|ev| {
                Self::invalidates_terminal(ev) && targets.iter().any(|&(ptr, _)| ptr == ev.tty_ptr)
            })
            && targets.iter().zip(seen).all(|(&(ptr, index), &then)| {
                self.terminals
                    .get(&ptr)
                    .is_some_and(|t| t.index == index && t.first_seen_ns == then)
            })
    }

    /// Verify a recording is still bound to the tty after a blocking lookup.
    pub fn has_recording(&self, tty_ptr: u64, id: Id) -> bool {
        self.terminals
            .get(&tty_ptr)
            .is_some_and(|terminal| terminal.id == Some(id))
    }

    /// The live tty a recording is bound to.
    pub fn tty_of(&self, id: Id) -> Option<u64> {
        self.terminals
            .iter()
            .find(|(_, terminal)| terminal.id == Some(id))
            .map(|(ptr, _)| *ptr)
    }

    /// The processes whose controlling terminal is `tty`, and its pts index.
    pub fn on_terminal(&self, tty: u64) -> Option<(i32, Vec<u32>)> {
        let t = self.terminals.get(&tty)?;
        let pids = t
            .members
            .iter()
            .map(|&(_, pid)| pid)
            .filter(|pid| self.ctty_of(*pid) == Some((tty, t.index)))
            .collect();
        Some((t.index, pids))
    }

    /// Remember the proxy lifetime established when raw capture binds the recording.
    pub fn note_recording_proxy(&mut self, tty_ptr: u64, pid: u32, start: u64) {
        if let Some(terminal) = self.terminals.get_mut(&tty_ptr) {
            terminal
                .recording_proxy
                .get_or_insert(crate::grants::Proxy { pid, start });
        }
    }

    /// The pinned proxy lifetime for the recording bound to a live tty.
    pub fn recording_proxy(&self, tty_ptr: u64) -> Option<crate::grants::Proxy> {
        self.terminals.get(&tty_ptr)?.recording_proxy
    }

    /// Resolve an owner without the pts-index fallback used for display.
    pub fn recording_owner(&self, tty_ptr: u64) -> Option<u32> {
        let leader = self.session_leader(tty_ptr)?;
        let parent = self.processes.get(&leader)?.ppid;
        self.is_proxy(parent).then_some(parent)
    }

    /// Whether capture has seen the named process run as ttx.
    pub fn is_proxy(&self, pid: u32) -> bool {
        self.processes.get(&pid).is_some_and(|p| p.comm == "ttx")
    }

    /// Either observed or known by pts number from the census.
    fn terminal_process(&self, pid: u32) -> Option<&Process> {
        self.processes
            .get(&pid)
            .filter(|p| p.tty_ptr != 0 || p.tty_index >= 0)
    }

    #[cfg(test)]
    fn list(&self, sockets: &Sockets, uid: u32) -> Vec<api::Terminal> {
        self.listing(sockets, uid)
            .into_iter()
            .filter_map(|t| t.visible(uid, None))
            .collect()
    }

    /// Include private claims already read from the kernel but still
    /// waiting for their turn in timestamp order.
    pub(crate) fn hidden_terminals(&self) -> HashMap<u64, PauseStatus> {
        let private = PauseStatus::new(PauseReason::Private);
        let mut dark: HashMap<_, _> = self
            .untracked
            .iter()
            .map(|&ptr| (ptr, self.pause_hint(ptr)))
            .collect();
        dark.extend(
            self.held
                .iter()
                .filter(|ev| ev.kind == ttx_bpf_event::KIND_CTTY && ev.ret == 1 && ev.tty_ptr != 0)
                .map(|ev| (ev.tty_ptr, private)),
        );
        // A queued claim can belong to the next use of this address.
        // Keep masking, but never attribute its cause to the old recording.
        if !dark.is_empty() {
            for ev in &self.held {
                if ev.kind == ttx_bpf_event::KIND_RELEASE
                    && let Some(hint) = dark.get_mut(&ev.tty_ptr)
                {
                    *hint = PauseStatus::default();
                }
            }
        }
        dark
    }

    /// Recovered displays keep their privacy hold ahead of any lesser pause.
    fn pause_hint(&self, ptr: u64) -> PauseStatus {
        if self.may_display_private(ptr) {
            PauseStatus::new(PauseReason::Private)
        } else {
            self.pause_status.get(&ptr).copied().unwrap_or_default()
        }
    }

    /// Snapshot one process and its exact controlling PTY. No census match
    /// by number, process list, socket scan or relay resolution is needed.
    pub(crate) fn caller_terminal(
        &self,
        pid: u32,
        index: i32,
        uid: u32,
    ) -> Option<(Process, Listed)> {
        use ttx_bpf_event::{KIND_CTTY, KIND_EXEC, KIND_EXIT};

        let process = self.processes.get(&pid)?;
        let ptr = process.tty_ptr;
        let t = self.terminals.get(&ptr)?;
        if ptr == 0
            || process.tty_index != index
            || t.index != index
            || self.held.iter().any(|ev| {
                (ev.tty_ptr == ptr && Self::invalidates_terminal(ev))
                    || (ev.kind == KIND_CTTY && ev.tgid == pid)
                    || (matches!(ev.kind, KIND_EXEC | KIND_EXIT) && ev.pid == pid)
            })
        {
            return None;
        }
        let login = self
            .session_leader(ptr)
            .and_then(|leader| self.processes.get(&leader)?.uid)
            == Some(uid);
        let pause = self.untracked.contains(&ptr).then(|| self.pause_hint(ptr));
        let id = t.id.or_else(|| {
            let &(saved_index, id) = self.resumable_ids.get(&ptr)?;
            (saved_index == index
                && t.first_seen_ns != 0
                && pause.is_none_or(|p| p.reason() == PauseReason::Resume))
            .then_some(id)
        });
        let mut terminal = api::Terminal {
            index,
            tty_ptr: ptr,
            id: id.map(|id| id.to_bytes().to_vec()).unwrap_or_default(),
            last_output_unix_ns: t.last_output_unix_ns,
            relayed_by_index: -1,
            ..Default::default()
        };
        if let Some(pause) = pause {
            mask_processes(&mut terminal, pause);
        }
        Some((
            process.clone(),
            Listed {
                terminal,
                first_seen: t.first_seen_ns,
                can_label_containers: false,
                login,
            },
        ))
    }

    /// The listing, sorted by pts index, including unresolved startup sessions.
    pub(crate) fn listing(&self, sockets: &Sockets, uid: u32) -> Vec<Listed> {
        let dark = self.hidden_terminals();
        let claiming: HashSet<_> = self
            .held
            .iter()
            .filter(|ev| ev.kind == ttx_bpf_event::KIND_CTTY && ev.ret == 1)
            .map(|ev| ev.tgid)
            .collect();
        let unresolved_dark = dark.keys().any(|ptr| !self.terminals.contains_key(ptr));
        let dark_indices: HashSet<i32> = dark
            .keys()
            .filter_map(|ptr| self.terminals.get(ptr).map(|t| t.index))
            .collect();
        let mut unique = HashMap::new();
        for (&ptr, t) in &self.terminals {
            unique.entry(t.index).and_modify(|p| *p = 0).or_insert(ptr);
        }
        let mut sessions = HashMap::new();
        let mut confirmed = HashMap::new();
        let mut logins = HashMap::new();
        for p in self
            .processes
            .values()
            .filter(|p| p.tty_index >= 0 && p.sid != 0)
        {
            sessions
                .entry(p.tty_index)
                .and_modify(|sid| {
                    if *sid != p.sid {
                        *sid = 0;
                    }
                })
                .or_insert(p.sid);
            if self
                .terminals
                .get(&p.tty_ptr)
                .is_some_and(|t| t.index == p.tty_index)
            {
                // Check ambiguity before filtering by caller. Two different
                // leaders on the same object cannot each attest ownership.
                if uid != 0 && p.pid == p.sid && p.tty_ptr != 0 {
                    logins
                        .entry(p.tty_ptr)
                        .and_modify(|owner| *owner = None)
                        .or_insert(p.uid);
                }
                confirmed
                    .entry((p.tty_index, p.sid))
                    .and_modify(|ptr| {
                        if *ptr != p.tty_ptr {
                            *ptr = 0;
                        }
                    })
                    .or_insert(p.tty_ptr);
            }
        }

        let mut rows: BTreeMap<_, Vec<&Process>> = self
            .terminals
            .iter()
            .map(|(&ptr, t)| ((t.index, ptr, 0), Vec::new()))
            .collect();
        for p in self.processes.values() {
            if (uid != 0 && p.uid != Some(uid)) || claiming.contains(&p.pid) {
                continue;
            }
            let key = if p.tty_ptr != 0 {
                let Some(t) = self.terminals.get(&p.tty_ptr) else {
                    continue;
                };
                (t.index, p.tty_ptr, 0)
            } else {
                if p.tty_index < 0 || p.sid == 0 {
                    continue;
                }

                // A census session without an exact peer may itself be
                // the paused session, including after a pinned restart.
                let ptr = confirmed.get(&(p.tty_index, p.sid)).copied().unwrap_or(0);
                if ptr == 0 && (unresolved_dark || dark_indices.contains(&p.tty_index)) {
                    continue;
                }
                let ptr = if ptr == 0 && sessions.get(&p.tty_index) == Some(&p.sid) {
                    unique.get(&p.tty_index).copied().unwrap_or(0)
                } else {
                    ptr
                };
                (p.tty_index, ptr, if ptr == 0 { p.sid } else { 0 })
            };
            rows.entry(key).or_default().push(p);
        }
        // Relays use a pts number on the wire. Count actual display rows,
        // including separate census sessions without a kernel object.
        let mut displays = HashMap::new();
        for (&(index, _, _), procs) in &mut rows {
            if uid == 0 && index >= 0 && !dark_indices.contains(&index) {
                *displays.entry(index).or_insert(0usize) += 1;
            }
            procs.sort_by_key(|p| p.pid);
        }

        let sources = if uid == 0 {
            self.socket_sources(sockets, &rows)
        } else {
            HashMap::new()
        };
        rows.into_iter()
            .map(|((index, ptr, _), procs)| {
                let t = self.terminals.get(&ptr);
                let mut pgid = foreground_pgrp(t, &procs);
                if (uid != 0 || claiming.contains(&pgid)) && !procs.iter().any(|p| p.pgid == pgid) {
                    pgid = 0;
                }
                let leader = procs.iter().find(|p| p.pid == p.sid);
                let login = logins.get(&ptr) == Some(&Some(uid));
                let mut row = api::Terminal {
                    index,
                    tty_ptr: ptr,
                    session_leader: leader.map(|p| to_api(p)),
                    foreground_pgrp: pgid,
                    processes: procs.iter().map(|p| to_api(p)).collect(),
                    relayed_by_index: -1,
                    ..Default::default()
                };
                if let Some(t) = t {
                    if uid == 0 && !dark.contains_key(&ptr) {
                        row.master_writers
                            .extend(t.master_writers.iter().copied().filter(|pid| {
                                !claiming.contains(pid)
                                    && !self.processes.get(pid).is_some_and(|p| {
                                        dark.contains_key(&p.tty_ptr)
                                            || (p.tty_ptr == 0
                                                && p.tty_index >= 0
                                                && (unresolved_dark
                                                    || dark_indices.contains(&p.tty_index)))
                                    })
                            }));

                        // A hidden writer can determine either the display
                        // itself or whether two candidates conflict.
                        if row.master_writers.len() == t.master_writers.len()
                            && let Some((by, rule)) = self.relay(t, &sources)
                            && displays.get(&by) == Some(&1)
                        {
                            row.relayed_by_index = by;
                            row.relay_rule = rule.into();
                        }
                    }
                    row.id = t.id.map(|i| i.to_bytes().to_vec()).unwrap_or_default();
                    row.last_output_unix_ns = t.last_output_unix_ns;
                    row.relay_foreground = procs
                        .iter()
                        .find(|p| {
                            pgid != 0 && p.pgid == pgid && self.relay_commands.contains(&p.comm)
                        })
                        .map(|p| p.comm.clone())
                        .unwrap_or_default();
                }
                if let Some(&pause) = dark.get(&ptr) {
                    mask_processes(&mut row, pause);
                }
                // After a restart the leader may be known only from the census.
                // A peer in its session can confirm the exact kernel terminal.
                let can_label_containers = !row.untracked
                    && !row.id.is_empty()
                    && ptr != 0
                    && procs.iter().all(|p| {
                        p.tty_index == index
                            && (p.tty_ptr == ptr || confirmed.get(&(index, p.sid)) == Some(&ptr))
                    });
                Listed {
                    terminal: row,
                    first_seen: t.map_or(0, |t| t.first_seen_ns),
                    can_label_containers,
                    login,
                }
            })
            .collect()
    }

    /// Resolve each foreground peer once. An entry names the single
    /// display of a writer, or None if several displays claimed it.
    fn socket_sources(
        &self,
        sockets: &Sockets,
        rows: &BTreeMap<(i32, u64, u32), Vec<&Process>>,
    ) -> HashMap<u32, Option<u64>> {
        let mut sources = HashMap::new();
        if sockets.peer.is_empty() || self.written_by.is_empty() {
            return sources;
        }
        let mut foreground = HashMap::new();
        for (&(_, ptr, _), procs) in rows {
            let Some(t) = self.terminals.get(&ptr) else {
                continue;
            };
            let pgid = foreground_pgrp(Some(t), procs);
            if pgid != 0 {
                for p in procs.iter().filter(|p| p.pgid == pgid) {
                    foreground.insert(p.pid, ptr);
                }
            }
        }

        let mut displays = Vec::new();
        for (clients, peers) in sockets.connections() {
            displays.clear();
            displays.extend(
                clients
                    .iter()
                    .filter_map(|pid| foreground.get(pid).copied()),
            );
            if displays.is_empty() {
                continue;
            }
            displays.sort_unstable();
            displays.dedup();
            let mut seen = HashSet::new();
            for &peer in peers {
                let Some((writer, written)) = self.socket_writer(peer) else {
                    continue;
                };
                if peers.len() > 1 && !seen.insert(writer) {
                    continue;
                }

                // Ignore an emulator holding both sides. Two different
                // displays suffice to make this writer ambiguous.
                for &ptr in displays
                    .iter()
                    .filter(|p| !written.contains_key(*p))
                    .take(2)
                {
                    sources
                        .entry(writer)
                        .and_modify(|source| {
                            if *source != Some(ptr) {
                                *source = None;
                            }
                        })
                        .or_insert(Some(ptr));
                }
            }
        }
        sources
    }

    fn relay(
        &self,
        t: &Terminal,
        sources: &HashMap<u32, Option<u64>>,
    ) -> Option<(i32, &'static str)> {
        // Rule 1.
        for pid in &t.master_writers {
            if let Some(p) = self.processes.get(pid)
                && p.tty_index >= 0
                && p.tty_index != t.index
            {
                return Some((p.tty_index, "ctty"));
            }
        }
        // Rule 2. Every writer with socket evidence must point to the
        // same kernel object, even across devpts namespaces.
        let mut found = None;
        for writer in &t.master_writers {
            let Some(&source) = sources.get(writer) else {
                continue;
            };
            let ptr = source?;
            if found.is_some_and(|other| other != ptr) {
                return None;
            }
            found = Some(ptr);
        }
        Some((self.index_of(found?)?, "socket"))
    }

    /// Keep this walk bounded like socket_writer. An ordinary command
    /// on a child terminal is not a helper of the terminal emulator.
    fn relay_helper(&self, mut pid: u32, parent: u32) -> bool {
        for _ in 0..64 {
            if pid == parent {
                return true;
            }
            if pid <= 1
                || self.terminal_process(pid).is_some()
                || self.written_by.contains_key(&pid)
            {
                return false;
            }
            let Some(p) = self.processes.get(&pid) else {
                return false;
            };
            pid = p.ppid;
        }
        false
    }

    /// The nearest writer to a socket endpoint without its own tty.
    fn socket_writer(&self, mut pid: u32) -> Option<(u32, &AddrMap<()>)> {
        if self.terminal_process(pid).is_some() {
            return None;
        }

        // Bounded: ancestry from /proc and events can disagree into a loop.
        for _ in 0..64 {
            if let Some(written) = self.written_by.get(&pid) {
                return Some((pid, written));
            }
            pid = self.processes.get(&pid)?.ppid;
            if pid <= 1 {
                return None;
            }
        }
        None
    }

    /// What holds the terminal: the program seen writing its master, then, while that one is
    /// itself on a terminal, the program writing that terminal's master, and outward. Whole
    /// where it ends at a program on no terminal; not where it ends at a terminal nothing was
    /// seen writing to. `None` while nothing has written this one's master.
    pub fn held_by(&self, tty_ptr: u64) -> Option<ttx_frame::v1::Held> {
        // Bounded: a terminal is not nested deep, and what was seen can disagree into a loop.
        const HOPS: usize = 8;
        let mut held = ttx_frame::v1::Held::default();
        let (mut at, mut been) = (tty_ptr, Vec::new());
        while held.by.len() < HOPS && !been.contains(&at) {
            let Some(holder) = self.terminals.get(&at).and_then(|t| {
                let mut writers = t.master_writers.iter();
                writers.find_map(|pid| self.processes.get(pid))
            }) else {
                break;
            };
            held.by.push(holder.comm.clone());
            if holder.tty_ptr == 0 && holder.tty_index < 0 {
                held.whole = true;
                break;
            }
            // One known only from /proc is on a terminal by its number: followed where one
            // terminal alone has it, else the walk ends here, short.
            let outer = match holder.tty_ptr {
                0 => self.unique(holder.tty_index),
                ptr => Some(ptr),
            };
            let Some(outer) = outer else {
                break;
            };
            been.push(at);
            at = outer;
        }
        (!held.by.is_empty()).then_some(held)
    }

    /// Whether the model has `pid`: one that forked after the daemon started and has not
    /// exec'd since (sshd's child for a login, a multiplexer's server) it does not.
    pub fn knows(&self, pid: u32) -> bool {
        self.processes.contains_key(&pid)
    }

    /// Take `pid` from its `/proc/<pid>/stat` line, as the census does, where the model has
    /// not seen it: what holds a terminal is asked of it ([`Live::held_by`]).
    pub fn learn(&mut self, pid: u32, stat: &[u8]) {
        if let Some(process) = parse_stat(pid, stat) {
            self.processes.entry(pid).or_insert(process);
        }
    }

    /// Where `pid` was started from (see [`Process::started_from`]).
    pub fn started_from(&self, pid: u32) -> Option<i32> {
        self.processes.get(&pid)?.started_from
    }

    /// The controlling terminal of `pid` as a kernel object and pts index,
    /// when an event told us.
    pub fn ctty_of(&self, pid: u32) -> Option<(u64, i32)> {
        let p = self.processes.get(&pid)?;
        (p.tty_ptr != 0).then_some((p.tty_ptr, p.tty_index))
    }

    /// The `ttx` proxy owning this terminal, if it is owned: the parent of
    /// its session leader (the proxy forks every command it runs there),
    /// else a proxy seen writing its master. Known from the moment the
    /// command starts, before anyone types.
    pub fn owner_proxy(&self, tty_ptr: u64) -> Option<u32> {
        if let Some(owner) = self.recording_owner(tty_ptr) {
            return Some(owner);
        }
        self.terminals
            .get(&tty_ptr)?
            .master_writers
            .iter()
            .copied()
            .find(|pid| self.is_proxy(*pid))
    }

    /// Every live `ttx` proxy owning a terminal.
    pub fn all_proxies(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .terminals
            .keys()
            .filter_map(|&p| self.owner_proxy(p))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The session leader on this terminal, if the model knows it.
    pub fn session_leader(&self, tty_ptr: u64) -> Option<u32> {
        let t = self.terminals.get(&tty_ptr)?;
        let mut leaders = t
            .members
            .range((true, 0)..)
            .map(|&(_, pid)| pid)
            .filter(|&pid| self.ctty_of(pid) == Some((tty_ptr, t.index)));
        let pid = leaders.next()?;
        leaders.next().is_none().then_some(pid)
    }

    /// Only for darkening an outward display of a private terminal. A
    /// kernel-observed bridge ties this exact tty to its session. Never
    /// promote a census match to a leader for recording or access.
    pub(super) fn census_display(
        &self,
        tty: u64,
        by: u32,
        uid: u32,
        proc_dir: &Path,
    ) -> Option<DisplayProof> {
        let t = self.terminals.get(&tty)?;
        let bridge = self.processes.get(&by)?;
        let leader = self.processes.get(&bridge.sid)?;
        let parent = self.processes.get(&leader.ppid)?;
        if t.index < 0
            || !t.members.contains(&(false, by))
            || self.ctty_of(by) != Some((tty, t.index))
            || (uid != 0 && bridge.uid != Some(uid))
            || bridge.sid == 0
            || t.members.iter().any(|&(is_leader, pid)| {
                is_leader || self.processes.get(&pid).is_none_or(|p| p.sid != bridge.sid)
            })
            || leader.sid != leader.pid
            || leader.tty_ptr != 0
            || leader.tty_index != t.index
            || (uid != 0 && leader.uid != Some(uid))
            || leader.census_ticks().is_none()
        {
            return None;
        }

        // A proxy would need a keyboard attestation and a spool pause.
        // A parent on another terminal could itself be an unseen relay.
        if t.recording_proxy.is_some()
            || self.is_proxy(parent.pid)
            || parent.tty_ptr != 0
            || parent.tty_index >= 0
            || t.master_writers.iter().any(|&pid| pid != parent.pid)
        {
            return None;
        }
        Some(DisplayProof {
            bridge_start: Some(bridge.verified_start(proc_dir, false)?),
            leader: (leader.pid, leader.verified_start(proc_dir, false)?),
            parent: (parent.pid, parent.verified_start(proc_dir, false)?),
            parent_tty: 0,
        })
    }

    /// Resolve the leader against a single open proc directory. A display-only
    /// guess by pts number must never supply another recording's environment.
    pub fn leader_context(
        &self,
        tty: u64,
        index: i32,
        proc_dir: &Path,
    ) -> Option<(fs::File, Option<String>)> {
        let pid = self.session_leader(tty)?;
        let p = self.processes.get(&pid)?;

        // A replacement character in a display name cannot distinguish
        // literal text from a different byte sequence decoded lossily.
        if index < 0
            || index != p.tty_index
            || !self.matches_image(pid, p.image)
            || p.comm.contains(char::REPLACEMENT_CHARACTER)
        {
            return None;
        }
        let dir = fs::File::open(proc_dir.join(pid.to_string())).ok()?;
        let root = format!("/proc/self/fd/{}", dir.as_raw_fd());
        let stat = fs::read(format!("{root}/stat")).ok()?;
        let current = parse_stat(pid, &stat)?;
        if current.sid != pid
            || current.tty_index != p.tty_index
            || current.comm != p.comm
            || !crate::container::same_lifetime(p.image, current.census_ticks()?)
            || read_uid(&Path::new(&root).join("status"))? != p.uid?
        {
            return None;
        }
        let container = crate::container::from_directory(&dir);
        Some((dir, container))
    }

    pub fn has(&self, tty_ptr: u64) -> bool {
        self.terminals.contains_key(&tty_ptr)
    }

    pub fn master_writers(&self, tty_ptr: u64) -> &[u32] {
        self.terminals
            .get(&tty_ptr)
            .map_or(&[], |t| t.master_writers.as_slice())
    }

    /// Terminals on the other side of a rule-1 relay from `tty_ptr`: those
    /// whose master is written from it, and the one its master writer runs
    /// on.
    pub fn relay_partners(&self, tty_ptr: u64) -> Vec<(u64, i32)> {
        let Some(t) = self.terminals.get(&tty_ptr) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (_, pid) in &t.members {
            if let Some(written) = self.written_by.get(pid) {
                for &inner in written.keys() {
                    if inner != tty_ptr
                        && let Some(child) = self.terminals.get(&inner)
                    {
                        out.push((inner, child.index));
                    }
                }
            }
        }
        for pid in &t.master_writers {
            if let Some((outer, _)) = self.ctty_of(*pid)
                && outer != tty_ptr
                && let Some(parent) = self.terminals.get(&outer)
            {
                out.push((outer, parent.index));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The terminal the proxy owning this one runs on, and that proxy: the
    /// terminal it was started from.
    pub fn creator_terminal(&self, tty_ptr: u64) -> Option<(u64, u32)> {
        let proxy = self.owner_proxy(tty_ptr)?;
        let (outer, _) = self.ctty_of(proxy)?;
        (outer != tty_ptr && self.terminals.contains_key(&outer)).then_some((outer, proxy))
    }

    /// A session leader can be a child of a relay such as script.
    /// Its parent may already be forwarding output before the first
    /// input write. Known ttx proxies follow their own attestation path.
    fn display_parent(&self, tty: u64) -> Option<(&Process, &Process)> {
        let leader = self.processes.get(&self.session_leader(tty)?)?;
        let parent = self.processes.get(&leader.ppid)?;
        (!self.is_proxy(parent.pid) && parent.tty_ptr != tty).then_some((leader, parent))
    }

    pub(super) fn verify_display_parent(
        &self,
        tty: u64,
        uid: u32,
        proc_dir: &Path,
    ) -> Result<Option<DisplayProof>, String> {
        let Some((leader, parent)) = self.display_parent(tty) else {
            return Ok(None);
        };
        let invalid = "cannot verify the parent of a private display";
        let require_foreground = parent.tty_index >= 0 && uid != 0;
        if parent.tty_index >= 0
            && (self.index_of(parent.tty_ptr) != Some(parent.tty_index)
                || (uid != 0 && parent.uid != Some(uid)))
        {
            return Err(invalid.into());
        }
        Ok(Some(DisplayProof {
            bridge_start: None,
            leader: (
                leader.pid,
                leader.verified_start(proc_dir, false).ok_or(invalid)?,
            ),
            parent: (
                parent.pid,
                parent
                    .verified_start(proc_dir, require_foreground)
                    .ok_or(invalid)?,
            ),
            parent_tty: parent.tty_ptr,
        }))
    }

    /// `ttx private`'s walk outward from a fresh terminal: each terminal
    /// showing one already found, by relaying it (rule 1) or by running its
    /// proxy, with the process bridging the two, the terminal it was typed
    /// in first. Refuse a display we cannot identify by its kernel object.
    pub(super) fn private_route(&self, ptr: u64) -> Result<PrivateRoute, String> {
        let first = self.creator_terminal(ptr).ok_or(
            "the daemon cannot find the terminal `ttx private` was typed in \
             (it needs one, and a `ttx` it recognises)",
        )?;
        let mut hops = vec![first];
        let mut relays = Vec::new();
        let mut next = 0;
        while let Some(&(t, _)) = hops.get(next) {
            next += 1;
            let proxy = self.owner_proxy(t);

            // A census-only controlling terminal cannot be followed by
            // object. Do not silently skip the display or guess by index.
            if self
                .master_writers(t)
                .iter()
                .copied()
                .chain(proxy)
                .any(|pid| {
                    self.terminal_process(pid).is_some_and(|p| {
                        p.tty_ptr == 0 || self.index_of(p.tty_ptr) != Some(p.tty_index)
                    })
                })
            {
                let index = self
                    .index_of(t)
                    .ok_or("a terminal showing this one has ended")?;
                return Err(format!(
                    "cannot verify the session and relays of pts{index}. Run `ttx private` directly in the outer terminal"
                ));
            }

            // A parent may forward output before any input is written.
            // Visit it first so the first write does not reorder the route.
            let parent = self
                .display_parent(t)
                .filter(|(_, parent)| parent.tty_ptr != 0)
                .map(|(_, parent)| (parent.tty_ptr, parent.pid));
            for (o, by) in parent
                .into_iter()
                .chain(self.outer_relays(t))
                .chain(self.creator_terminal(t))
            {
                if o == ptr {
                    continue;
                }
                if proxy != Some(by) && !relays.contains(&(o, t, by)) {
                    relays.push((o, t, by));
                }
                if !hops.iter().any(|(h, _)| *h == o) {
                    hops.push((o, by));
                }
            }
        }
        Ok(PrivateRoute { hops, relays })
    }

    /// Only a process that still owns the observed lifetime may stand
    /// in for a missed PTY release during recovery.
    pub(super) fn relay_start(&self, pid: u32) -> Option<u64> {
        let start = start_ticks(pid)?;
        crate::container::same_lifetime(self.processes.get(&pid)?.image, start).then_some(start)
    }

    /// A private request must account for background clients and
    /// conflicting displays too. Any one of them could show the session.
    pub fn socket_relayed(
        &self,
        tty_ptr: u64,
        sockets: &Sockets,
        configured: &dyn Fn(u32) -> bool,
    ) -> bool {
        if self
            .terminals
            .get(&tty_ptr)
            .is_none_or(|t| t.master_writers.is_empty())
        {
            return false;
        }
        for (clients, peers) in sockets.connections() {
            let clients = clients.iter().filter_map(|&pid| self.terminal_process(pid));
            if clients.clone().next().is_none() {
                continue;
            }
            let mut displays = None;
            let mut ancestors = HashSet::new();
            for &peer in peers {
                let Some((writer, written)) = self.socket_writer(peer) else {
                    continue;
                };
                if !written.contains_key(&tty_ptr) || self.terminal_process(writer).is_some() {
                    continue;
                }

                if peer == writer {
                    // Only the detachable proxy itself can vouch that its
                    // own ttx attach clients will hold their displays dark.
                    if peers.len() != 1
                        || self.owner_proxy(tty_ptr) != Some(writer)
                        || !self.processes.get(&writer).is_some_and(|p| p.sid == writer)
                        || !configured(writer)
                        || !clients.clone().all(|p| configured(p.pid))
                    {
                        return true;
                    }
                } else if ancestors.insert(writer) {
                    // A child holding the socket is outside that promise.
                    // Check each display once even if thousands of clients
                    // inherited the same descriptor on that terminal.
                    let displays = displays.get_or_insert_with(|| {
                        clients.clone().map(|p| p.tty_ptr).collect::<HashSet<_>>()
                    });
                    if displays
                        .iter()
                        .any(|&ptr| ptr == 0 || !written.contains_key(&ptr))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// The pts index of a live terminal.
    pub fn index_of(&self, tty_ptr: u64) -> Option<i32> {
        self.terminals.get(&tty_ptr).map(|t| t.index)
    }

    /// Whether what happens on `inner` is drawn on `outer`: the same terminal, or one
    /// reached outward through any of the terminals writing each master on the way.
    pub fn shown_on(&self, inner: u64, outer: u64) -> bool {
        let mut seen = vec![inner];
        let mut next = 0;
        while let Some(&at) = seen.get(next) {
            if at == outer {
                return true;
            }
            next += 1;
            for (relay, _) in self.outer_relays(at) {
                if !seen.contains(&relay) {
                    seen.push(relay);
                }
            }
        }
        false
    }

    /// The terminals relaying this one (rule 1), each with the relay
    /// process: the writer of this terminal's master that runs on it.
    pub fn outer_relays(&self, tty_ptr: u64) -> Vec<(u64, u32)> {
        let Some(t) = self.terminals.get(&tty_ptr) else {
            return Vec::new();
        };
        t.master_writers
            .iter()
            .filter_map(|pid| {
                let p = self.processes.get(pid)?;
                (p.tty_ptr != 0 && p.tty_ptr != tty_ptr && self.terminals.contains_key(&p.tty_ptr))
                    .then_some((p.tty_ptr, *pid))
            })
            .collect()
    }

    /// tty objects released since the last call.
    pub fn take_released(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.released)
    }

    /// The tty object of the one terminal at pts `index`, if exactly one.
    pub fn unique(&self, index: i32) -> Option<u64> {
        let mut found = self.terminals.iter().filter(|(_, t)| t.index == index);
        let (&ptr, _) = found.next()?;
        found.next().is_none().then_some(ptr)
    }
}

/// From the last handoff, else from the census.
fn foreground_pgrp(t: Option<&Terminal>, procs: &[&Process]) -> u32 {
    t.map(|t| t.foreground_pgrp)
        .filter(|&pgid| pgid != 0)
        .or_else(|| procs.iter().map(|p| p.tpgid).find(|&pgid| pgid != 0))
        .unwrap_or(0)
}

fn to_api(p: &Process) -> api::Process {
    api::Process {
        container: None,
        pid: p.pid,
        ppid: p.ppid,
        pgid: p.pgid,
        sid: p.sid,
        comm: p.comm.clone(),
    }
}

/// Whether `pid` runs in the foreground process group of its controlling
/// terminal.
pub fn in_foreground(pid: u32) -> bool {
    let Ok(stat) = fs::read(format!("/proc/{pid}/stat")) else {
        return false;
    };
    parse_stat(pid, &stat).is_some_and(|p| p.tpgid != 0 && p.tpgid == p.pgid)
}

/// When `pid` started, in clock ticks since boot: with the pid, which
/// process it is (a reused pid starts later).
pub fn start_ticks(pid: u32) -> Option<u64> {
    read_start_ticks(Path::new(&format!("/proc/{pid}/stat")))
}

/// Read the process lifetime from a proc status path.
pub(crate) fn read_start_ticks(path: &Path) -> Option<u64> {
    ttx_api::procfs::start_ticks(&fs::read(path).ok()?)
}

/// Prove that a same-boot process lifetime has ended. An unreadable or
/// malformed entry leaves the lifetime unknown.
pub(crate) fn lifetime_ended(pid: u32, start: u64) -> io::Result<bool> {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => ttx_api::procfs::start_ticks(&stat)
            .map(|actual| actual != start)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing process start time")
            }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}

/// The real uid of `pid`.
pub fn uid_of(pid: u32) -> Option<u32> {
    read_uid(Path::new(&format!("/proc/{pid}/status")))
}

/// Read real UID evidence from a proc status file.
pub(crate) fn read_uid(path: &Path) -> Option<u32> {
    ttx_api::procfs::real_uid(&fs::read(path).ok()?)
}

/// Kernel time in nanoseconds. Only the boot clock includes suspended time.
pub(crate) fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the timespec it is given.
    unsafe { libc::clock_gettime(clock, &mut ts) };
    u64::try_from(ts.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(ts.tv_nsec).unwrap_or(0)
}

/// `/proc/<pid>/stat`: `pid (comm) state ppid pgrp session tty_nr ...`.
/// The comm may contain spaces and parentheses, so split after the last
/// `)`. `tty_nr` encodes major and minor; devpts is major 136..143 and the
/// index is the minor spread across those majors.
pub(crate) fn parse_stat(pid: u32, stat: &[u8]) -> Option<Process> {
    let (comm, mut fields) = ttx_api::procfs::stat_parts(stat)?;

    // rest[0] = state, [1] = ppid, [2] = pgrp, [3] = session, [4] = tty_nr,
    // [5] = tpgid (-1 without a tty)
    let ppid = fields.nth(1)?.parse().ok()?;
    let pgid = fields.next()?.parse().ok()?;
    let sid = fields.next()?.parse().ok()?;
    let tty_nr: u32 = fields.next()?.parse().ok()?;
    let tpgid = fields
        .next()
        .and_then(|g| g.parse::<i64>().ok())
        .and_then(|g| u32::try_from(g).ok())
        .unwrap_or(0);
    let tty_index = pts_index(tty_nr).unwrap_or(-1);
    Some(Process {
        // Start time is field 22, thirteen fields after tpgid to skip.
        image: fields
            .nth(13)
            .and_then(|v| v.parse().ok())
            .map_or(Image::Unknown, Image::Census),
        pid,
        ppid,
        pgid,
        sid,
        comm: String::from_utf8_lossy(comm).into_owned(),
        uid: None,
        tty_ptr: 0,
        tty_index,
        tpgid,
        // Running before the daemon looked: where it came from is unknown.
        started_from: None,
    })
}

/// The programs that read a terminal for commands: what "typing into a
/// shell" may type into.
pub const SHELLS: &[&str] = &[
    "bash", "zsh", "fish", "sh", "dash", "ksh", "mksh", "tcsh", "csh", "nu", "xonsh", "elvish",
    "pwsh", "ash",
];

/// Why keys typed into pts `index` would not simply be read by a shell
/// waiting there, or `None` if they would. Judged from `proc_dir` as it is
/// now, so it holds where the daemon's own picture of processes has gaps.
///
/// The terminal's foreground must be a shell: any other program (an editor,
/// `ssh`, a `tmux` or `screen` client, `sudo`, a `ttx shell`) would take the
/// keys for itself or pass them somewhere else. And no `ttx` proxy may be
/// on the terminal, descend from a process on it, or be an ancestor of one:
/// the shell inside a `ttx shell` is typed into through its proxy, and a
/// proxy must never take such keys for its keyboard. `is_ttx` says whether a
/// process is a `ttx` by more than its name. Terminals in other devpts
/// instances share numbers, which can only add refusals.
pub fn not_for_a_shell(
    proc_dir: &Path,
    index: i32,
    is_ttx: &dyn Fn(u32) -> bool,
) -> Option<String> {
    let all: HashMap<u32, Process> = std::fs::read_dir(proc_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            let stat = std::fs::read(entry.path().join("stat")).ok()?;
            Some((pid, parse_stat(pid, &stat)?))
        })
        .collect();
    let here = |p: &Process| p.tty_index == index;
    let ttx = |p: &Process| p.comm == "ttx" || is_ttx(p.pid);
    // Whether a process or one of its ancestors is such a one, to a depth no real tree has.
    let reaches = |from: &Process, such: &dyn Fn(&Process) -> bool| {
        let mut at = Some(from);
        for _ in 0..64 {
            let Some(process) = at else {
                return false;
            };
            if such(process) {
                return true;
            }
            at = (process.ppid != 0 && process.ppid != process.pid)
                .then(|| all.get(&process.ppid))
                .flatten();
        }
        false
    };
    if all
        .values()
        .any(|p| (here(p) && reaches(p, &ttx)) || (ttx(p) && reaches(p, &here)))
    {
        return Some("a ttx shell is involved with that terminal: send to the shell itself".into());
    }
    let mut groups = all.values().filter(|p| here(p)).map(|p| p.tpgid);
    let Some(foreground) = groups.next() else {
        return Some("no process has that terminal: nothing would read the keys".into());
    };

    // A handoff during the scan or two devpts instances can produce
    // conflicting readings. Never pick a recipient by hash table order.
    if foreground == 0 || groups.any(|group| group != foreground) {
        return Some("cannot confirm which program would receive the keys".into());
    }
    let mut front = all
        .values()
        .filter(|p| here(p) && p.pgid == foreground)
        .peekable();
    if front.peek().is_none() {
        return Some(
            "that terminal's foreground has no process: nothing would read the keys".into(),
        );
    }
    front.find(|p| !SHELLS.contains(&p.comm.as_str())).map(|p| {
        let name = if !p.comm.is_empty() && p.comm.bytes().all(|b| b.is_ascii_graphic()) {
            p.comm.clone()
        } else {
            format!("PID {}", p.pid)
        };
        format!(
            "the terminal's foreground is {name}, not a shell: the keys would go to that program, or wherever it sends them"
        )
    })
}

fn comm(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    /// A fake `/proc` of `(pid, comm, parent, group, pts index, foreground group)`.
    fn procs(list: &[(u32, &str, u32, u32, i32, u32)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for (pid, comm, parent, group, index, foreground) in list {
            let tty = if *index < 0 { 0 } else { (136 << 8) | *index };
            std::fs::create_dir(dir.path().join(pid.to_string())).expect("pid");
            std::fs::write(
                dir.path().join(pid.to_string()).join("stat"),
                format!("{pid} ({comm}) S {parent} {group} 100 {tty} {foreground} 0 0\n"),
            )
            .expect("stat");
        }
        dir
    }

    #[test]
    fn keys_are_for_a_shell_at_its_prompt_and_never_near_a_ttx_shell() {
        let why = |list: &[(u32, &str, u32, u32, i32, u32)], index| {
            super::not_for_a_shell(procs(list).path(), index, &|pid| pid == 77)
        };
        // A shell in the foreground of its terminal, alone or under a terminal emulator.
        assert_eq!(
            why(
                &[
                    (1, "systemd", 0, 1, -1, 0),
                    (10, "kitty", 1, 10, -1, 0),
                    (100, "fish", 10, 100, 7, 100)
                ],
                7
            ),
            None
        );
        // Something else in the foreground takes the keys, or sends them on.
        for program in ["vim", "ssh", "tmux: client", "sudo", "python3"] {
            let said = why(
                &[
                    (100, "bash", 1, 100, 7, 200),
                    (200, program, 100, 200, 7, 200),
                ],
                7,
            );
            assert!(
                said.is_some_and(|said| said.contains("not a shell")),
                "{program}"
            );
        }
        // Nobody there, or nobody in front.
        assert!(why(&[(100, "bash", 1, 100, 8, 100)], 7).is_some());
        assert!(why(&[(100, "bash", 1, 100, 7, 999)], 7).is_some());
        // A ttx shell run from the terminal: the proxy is in front, and its shell is on another pts.
        let run_here = [
            (100, "bash", 1, 100, 7, 200),
            (200, "ttx", 100, 200, 7, 200),
            (300, "bash", 200, 300, 9, 300),
        ];
        assert!(why(&run_here, 7).is_some_and(|said| said.contains("ttx shell")));
        // The shell inside it has a shell in front, and is still the proxy's.
        assert!(why(&run_here, 9).is_some_and(|said| said.contains("ttx shell")));
        // Under sudo's own pty or `script`: the proxy descends from a process on the terminal named.
        let under = [
            (100, "bash", 1, 100, 7, 200),
            (200, "sudo", 100, 200, 7, 200),
            (210, "sudo", 200, 210, 8, 220),
            (220, "ttx", 210, 220, 8, 220),
        ];
        assert!(why(&under, 7).is_some());
        // A proxy that does not go by its name is known by what it runs.
        assert!(
            why(
                &[
                    (100, "bash", 1, 100, 7, 100),
                    (77, "renamed", 100, 77, 7, 100)
                ],
                7
            )
            .is_some_and(|said| said.contains("ttx shell"))
        );
        // A client of a terminal multiplexer passes keys to panes the tree does not show.
        let pane = [
            (100, "bash", 1, 100, 7, 200),
            (200, "tmux: client", 100, 200, 7, 200),
            (300, "tmux: server", 1, 300, -1, 0),
            (400, "bash", 300, 400, 9, 500),
            (500, "ttx", 400, 500, 9, 500),
        ];
        assert!(why(&pane, 7).is_some_and(|said| said.contains("not a shell")));
    }

    use super::*;
    use ttx_bpf_event::{EVENT_VERSION, KIND_EXEC, KIND_EXIT, KIND_HANDOFF, KIND_RELEASE};

    #[test]
    fn a_recording_pins_the_first_proxy_lifetime_and_drops_it_on_rebind() {
        let mut live = Live::default();
        let header = bytes(41, 3, PTY_TYPE_SLAVE, 100);
        let original = Id::from_u128(1);
        live.bytes(&header, 1, Some(original));
        live.note_recording_proxy(41, 90, 400);
        live.note_recording_proxy(41, 90, 500);
        assert_eq!(
            live.recording_proxy(41),
            Some(crate::grants::Proxy {
                pid: 90,
                start: 400
            })
        );
        let next = Id::from_u128(2);
        live.bytes(&header, 2, Some(next));
        assert!(!live.has_recording(41, original));
        assert!(live.has_recording(41, next));
        assert_eq!(live.recording_proxy(41), None);
    }

    #[test]
    fn a_recording_owner_requires_kernel_evidence_for_its_exact_terminal() {
        let mut live = Live::default();
        let mut proxy = meta(KIND_EXEC, 90, 1, 90, 90, 0, -1);
        proxy.comm = *b"ttx\0\0\0\0\0\0\0\0\0\0\0\0\0";
        live.meta(&proxy);
        live.meta(&meta(KIND_EXEC, 100, 90, 100, 100, 0, 3));
        live.bytes(
            &bytes(41, 3, PTY_TYPE_SLAVE, 100),
            1,
            Some(Id::from_u128(1)),
        );
        assert_eq!(live.recording_owner(41), None);
        live.meta(&meta(KIND_EXEC, 100, 90, 100, 100, 41, 3));
        assert_eq!(live.recording_owner(41), Some(90));

        // A second leader makes the owner ambiguous even when only one
        // of the two parents is a proxy.
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 41, 3));
        assert_eq!(live.recording_owner(41), None);
        assert_eq!(live.owner_proxy(41), None);
        live.meta(&meta(KIND_EXIT, 200, 1, 200, 200, 0, -1));
        assert_eq!(live.recording_owner(41), Some(90));
    }

    #[test]
    fn a_private_replacement_cannot_expose_the_image_it_detaches() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 10, 1, 10, 10, 40, 3));
        live.meta(&MetaEvent {
            ts_ns: 2,
            ret: 1,
            ..meta(ttx_bpf_event::KIND_CTTY, 11, 1, 11, 11, 40, 9)
        });
        assert_eq!(live.ctty_of(10), None);
        assert!(!live.matches_image(10, Image::Exec(1)));
    }

    #[test]
    fn changing_pts_number_detaches_members_and_writers_but_preserves_pauses() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 10, 1, 10, 10, 40, 3));
        live.bytes(
            &bytes(40, 3, PTY_TYPE_MASTER, 90),
            2,
            Some(Id::from_u128(1)),
        );
        live.bytes(&bytes(40, 3, PTY_TYPE_SLAVE, 10), 3, None);
        live.bytes(&bytes(41, 4, PTY_TYPE_MASTER, 90), 2, None);
        live.note_recording_proxy(40, 90, 100);
        live.resumable_ids.insert(40, (3, Id::from_u128(1)));
        live.untracked.insert(40);
        live.pause_status
            .insert(40, PauseStatus::new(PauseReason::Private));
        assert!(!live.matches_image(10, Image::Exec(1)));
        live.meta(&MetaEvent {
            ts_ns: 20,
            ..meta(ttx_bpf_event::KIND_CTTY, 11, 1, 11, 11, 40, 0)
        });
        assert_eq!(live.on_terminal(40), Some((0, vec![11])));
        assert_eq!(live.ctty_of(10), None);
        assert!(!live.matches_image(10, Image::Exec(1)));
        assert_eq!(live.first_seen(40), 20);
        assert_eq!(live.terminals[&40].id, None);
        assert_eq!(live.terminals[&40].last_output_unix_ns, 0);
        assert!(live.recording_proxy(40).is_none());
        assert!(live.master_writers(40).is_empty());
        assert!(!live.written_by[&90].contains_key(&40));
        assert_eq!(live.master_writers(41), &[90]);
        assert!(live.written_by[&90].contains_key(&41));
        assert!(!live.resumable_ids.contains_key(&40));
        assert!(live.untracked.contains(&40));
        assert_eq!(live.pause_status[&40].reason(), PauseReason::Private);
        assert!(live.take_released().is_empty());
    }

    #[test]
    fn a_byte_or_handoff_can_be_the_first_evidence_of_replacement() {
        let mut live = Live::default();
        live.resumable_ids.insert(40, (3, Id::from_u128(1)));
        live.bytes(&bytes(40, 0, PTY_TYPE_MASTER, 8), 1, None);
        assert!(!live.resumable_ids.contains_key(&40));
        live.meta(&MetaEvent {
            ts_ns: 5,
            target_pgrp: 60,
            ..meta(ttx_bpf_event::KIND_HANDOFF, 60, 1, 60, 60, 40, 9)
        });
        assert_eq!(live.terminals[&40].foreground_pgrp, 60);
        assert!(!live.written_by.contains_key(&8));
        assert_eq!(live.first_seen(40), 5);
        let mut h = bytes(40, 3, PTY_TYPE_SLAVE, 9);
        h.ts_ns = 8;
        live.bytes(&h, 100, Some(Id::from_u128(3)));
        assert_eq!(live.first_seen(40), 8);
        assert_eq!(live.terminals[&40].foreground_pgrp, 0);
        assert!(live.take_released().is_empty());
    }

    #[test]
    fn a_resumed_recording_with_no_live_index_still_checks_the_saved_one() {
        for kind in [ttx_bpf_event::KIND_CTTY, ttx_bpf_event::KIND_HANDOFF] {
            let mut live = Live::default();
            let id = Id::from_u128(1);
            live.resumable_ids.insert(40, (3, id));
            live.bytes(&bytes(40, -1, PTY_TYPE_MASTER, 8), 1, Some(id));
            live.note_recording_proxy(40, 8, 100);
            assert_eq!(live.terminals[&40].id, Some(id));
            live.meta(&MetaEvent {
                ts_ns: 8,
                ret: i64::from(kind == ttx_bpf_event::KIND_CTTY),
                ..meta(kind, 60, 1, 60, 60, 40, 9)
            });
            assert_eq!(live.terminals[&40].id, None);
            assert!(live.recording_proxy(40).is_none());
            assert!(!live.written_by.contains_key(&8));
            assert_eq!(live.first_seen(40), 8);
            assert!(!live.resumable_ids.contains_key(&40));
        }
    }

    #[test]
    fn a_private_claim_with_an_unknown_index_keeps_only_the_comparison_evidence() {
        let mut live = Live::default();
        let id = Id::from_u128(1);
        live.resumable_ids.insert(40, (3, id));
        live.bytes(&bytes(40, -1, PTY_TYPE_MASTER, 8), 1, Some(id));
        live.meta(&MetaEvent {
            ts_ns: 4,
            ret: 1,
            ..meta(ttx_bpf_event::KIND_CTTY, 60, 1, 60, 60, 40, -1)
        });
        assert_eq!(live.index_of(40), Some(-1));
        assert!(!live.resumable_ids.contains_key(&40));
        live.meta(&MetaEvent {
            ts_ns: 8,
            ..meta(ttx_bpf_event::KIND_HANDOFF, 61, 1, 61, 61, 40, 9)
        });
        assert_eq!(live.terminals[&40].id, None);
        assert!(!live.written_by.contains_key(&8));
        assert_eq!(live.first_seen(40), 8);
        assert!(live.untracked.contains(&40));
    }

    #[test]
    fn a_failed_index_read_preserves_an_existing_pts_number() {
        let mut live = Live::default();
        assert_eq!(live.terminal(1, -1, 1).index, -1);
        assert_eq!(live.terminal(1, 3, 2).index, 3);
        assert_eq!(live.terminal(1, -1, 3).index, 3);
    }

    #[test]
    fn terminal_members_follow_processes_across_moves_exits_and_reuse() {
        let mut live = Live::default();
        let exec = meta(KIND_EXEC, 50, 1, 50, 50, 40, 3);
        live.meta(&exec);
        live.meta(&exec);
        assert_eq!(live.on_terminal(40), Some((3, vec![50])));
        let mut moved = meta(ttx_bpf_event::KIND_CTTY, 51, 1, 50, 50, 41, 4);
        moved.tgid = 50;
        live.meta(&moved);
        assert_eq!(live.on_terminal(40), Some((3, vec![])));
        assert_eq!(live.session_leader(41), Some(50));
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 40, 3));
        assert_eq!(live.ctty_of(50), Some((41, 4)));
        live.meta(&meta(KIND_EXEC, 50, 1, 50, 60, 41, 4));
        assert_eq!(live.session_leader(41), None);
        assert_eq!(live.on_terminal(41), Some((4, vec![50])));
        live.meta(&meta(KIND_EXIT, 50, 1, 50, 60, 0, -1));
        assert_eq!(live.on_terminal(41), Some((4, vec![])));
        live.meta(&exec);
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 41, 4));
        assert_eq!(live.ctty_of(50), Some((40, 3)));
        live.meta(&meta(KIND_EXEC, 50, 1, 50, 50, 0, -1));
        assert_eq!(live.on_terminal(40), Some((3, vec![])));
        live.meta(&exec);
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 40, 3));
        assert_eq!(live.ctty_of(50), None);
        live.bytes(&bytes(40, 3, PTY_TYPE_SLAVE, 100), 2, None);
        assert_eq!(live.on_terminal(40), Some((3, vec![])));
    }

    #[test]
    fn a_detached_proxy_is_known_to_have_started_from_its_starters_terminal() {
        let mut live = Live::default();
        // `ttx shell` typed at pts/3 starts its proxy in a session of its own, no terminal.
        live.meta(&meta(KIND_EXEC, 50, 40, 50, 40, 0x3, 3));
        live.meta(&meta(KIND_EXEC, 60, 50, 60, 60, 0, -1));
        assert_eq!(live.started_from(60), Some(3));
        // What that proxy starts in turn came from pts/3 too.
        live.meta(&meta(KIND_EXEC, 61, 60, 61, 61, 0, -1));
        assert_eq!(live.started_from(61), Some(3));
        // Started by something the daemon knows has no terminal: none.
        live.meta(&meta(KIND_EXEC, 70, 1, 70, 70, 0, -1));
        live.meta(&meta(KIND_EXEC, 71, 70, 71, 71, 0, -1));
        assert_eq!(live.started_from(71), Some(-1));
        // Started by one the daemon never saw start: unknown, not none.
        live.meta(&meta(KIND_EXEC, 80, 999, 80, 80, 0, -1));
        assert_eq!(live.started_from(80), None);
        // A terminal taken later does not change where it came from.
        live.meta(&meta(ttx_bpf_event::KIND_CTTY, 60, 50, 60, 60, 0x9, 9));
        assert_eq!(live.started_from(60), Some(3));
    }

    fn meta(kind: u32, pid: u32, ppid: u32, pgid: u32, sid: u32, tty: u64, idx: i32) -> MetaEvent {
        MetaEvent {
            version: EVENT_VERSION,
            kind,
            ts_ns: 1,
            pid,
            tgid: pid,
            ppid,
            pgid,
            sid,
            tty_index: idx,
            target_pgrp: -1,
            exit_code: 0,
            ret: 0,
            tty_ptr: tty,
            comm: *b"proc\0\0\0\0\0\0\0\0\0\0\0\0",
            uid: 0,
            gid: 0,
        }
    }

    fn bytes(tty: u64, idx: i32, subtype: u16, tgid: u32) -> ByteHeader {
        ByteHeader {
            version: EVENT_VERSION,
            pid: tgid,
            tgid,
            fd: 1,
            ts_ns: 1,
            tty_ptr: tty,
            tty_index: idx,
            subtype,
            seq: 0,
            len: 1,
            total: 1,
            lflag: 0,
            rows: 0,
            cols: 0,
            comm: *b"w\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    #[test]
    fn shell_input_requires_one_positive_foreground_group() {
        let bash = (100, "bash", 1, 100, 7, 100);
        let check = |list: &[(u32, &str, u32, u32, i32, u32)]| {
            super::not_for_a_shell(procs(list).path(), 7, &|_| false)
        };
        assert_eq!(check(&[bash, (200, "sleep", 100, 200, 7, 100)]), None);
        assert!(check(&[bash, (200, "fish", 1, 200, 7, 200)]).is_some());
        assert!(check(&[(100, "bash", 1, 0, 7, 0)]).is_some());
        assert!(check(&[bash, (200, "sleep", 100, 200, 7, 0)]).is_some());
    }

    #[test]
    fn invalid_comm_cannot_hide_a_foreground_helper_from_a_shell_check() {
        let root = procs(&[(100, "bash", 1, 100, 7, 100)]);
        assert_eq!(not_for_a_shell(root.path(), 7, &|_| false), None);
        let helper = root.path().join("101");
        fs::create_dir(&helper).unwrap();
        fs::write(
            helper.join("stat"),
            b"101 (bash\xff) S 100 100 100 34823 100\n",
        )
        .unwrap();
        let reason = not_for_a_shell(root.path(), 7, &|_| false).unwrap();
        assert!(reason.contains("PID 101"));
        assert!(!reason.contains("bash"));
    }

    #[test]
    fn invalid_comm_preserves_census_membership_and_lifetime() {
        let root = tempfile::tempdir().unwrap();
        let process = root.path().join("91");
        fs::create_dir(&process).unwrap();
        fs::write(
            process.join("stat"),
            b"91 (a)\n\xff) S 1 91 91 34817 91 0 0 0 0 0 0 0 0 0 0 0 0 88 99 111\n",
        )
        .unwrap();
        fs::write(
            process.join("status"),
            b"Name:\ta)\xff\nUid:\t1001\t1002\t1002\t1002\n",
        )
        .unwrap();
        let mut live = Live::default();
        live.census(root.path());
        let p = &live.processes[&91];
        assert_eq!(
            (p.uid, p.tty_index, p.pgid, p.tpgid),
            (Some(1001), 1, 91, 91)
        );
        assert_eq!(p.image, Image::Census(99));
        assert_eq!(read_start_ticks(&process.join("stat")), Some(99));
    }

    #[test]
    fn stat_line_parses_a_comm_with_spaces_and_a_pts() {
        // tty_nr 34817 = major 136, minor 1 -> pts1
        let p = parse_stat(7, b"7 (my prog (x)) S 1 7 7 34817 0 0").expect("parse");
        assert_eq!(p.comm, "my prog (x)");
        assert_eq!((p.ppid, p.pgid, p.sid, p.tty_index), (1, 7, 7, 1));
        // tty_nr 0: no controlling terminal
        let q = parse_stat(8, b"8 (d) S 1 8 8 0 0").expect("parse");
        assert_eq!(q.tty_index, -1);
    }

    #[test]
    fn container_lookup_requires_known_credentials_and_excludes_recovered_runs() {
        use crate::container::Scope::{Run, Terminal};

        let mut live = Live::default();
        live.learn(7, b"7 (sh) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 99");
        assert_eq!(live.container_identity(7, Run), None);
        let process = live.processes.get_mut(&7).unwrap();
        process.uid = Some(1234);
        assert_eq!(live.container_identity(7, Run), None);
        live.processes.get_mut(&7).unwrap().tty_index = 3;
        assert_eq!(
            live.container_identity(7, Terminal),
            Some((Image::Census(99), 1234, 3))
        );
        assert_eq!(live.container_identity(7, Run), None);
        live.processes.get_mut(&7).unwrap().uid = None;
        assert_eq!(live.container_identity(7, Terminal), None);
    }

    #[test]
    fn a_census_lifetime_must_match_the_saved_start_even_after_taking_a_tty() {
        let stat = b"7 (my ) name\n(x)) S 1 7 7 34817 -1 0 0 0 0 0 0 0 0 0 0 0 0 88 99 111";
        let mut live = Live::default();
        live.learn(7, stat);
        assert_eq!(ttx_api::procfs::start_ticks(stat), Some(99));
        assert_eq!(live.processes[&7].comm, "my ) name\n(x)");
        assert_eq!(live.processes[&7].tpgid, 0);
        assert!(live.matches_image(7, Image::Census(99)));
        assert!(!live.matches_image(7, Image::Census(88)));
        assert!(!live.matches_image(7, Image::Exec(99)));
        live.meta(&meta(ttx_bpf_event::KIND_CTTY, 7, 1, 7, 7, 1, 0));
        assert!(live.matches_image(7, Image::Census(99)));
        live.learn(8, b"8 (short) R 1 8 8 0");
        assert!(!live.matches_image(8, Image::Unknown));
        assert!(!live.matches_image(8, Image::Census(0)));
        assert!(parse_stat(9, b"9 (bad) S 1 xx 9 0").is_none());
    }

    #[test]
    fn census_reads_a_proc_shaped_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("42")).expect("mkdir");
        fs::write(dir.path().join("42/stat"), "42 (fish) S 1 42 42 34827 0").expect("write");
        fs::write(
            dir.path().join("42/status"),
            "Uid:\t1001\t1001\t1001\t1001\n",
        )
        .expect("status");
        fs::create_dir(dir.path().join("self")).expect("mkdir");
        let mut live = Live::default();
        live.census(dir.path());
        assert_eq!(live.processes.len(), 1);
        assert_eq!(live.processes[&42].tty_index, 11);
        let rows = live.list(&Sockets::default(), 1001);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].session_leader.as_ref().map(|p| p.pid), Some(42));
        assert_eq!(rows[0].owner_uid, None);
        assert!(live.list(&Sockets::default(), 1002).is_empty());
        assert_eq!(live.list(&Sockets::default(), 0), rows);

        live.bytes(&bytes(0xa, 11, PTY_TYPE_SLAVE, 42), 1, None);
        let rows = live.list(&Sockets::default(), 1001);
        assert_eq!(rows.len(), 1);
        // A pts-number guess alone cannot grant another recording's identity.
        assert_eq!(rows[0].tty_ptr, 0);
        assert_eq!(rows[0].session_leader.as_ref().map(|p| p.pid), Some(42));
        assert!(live.list(&Sockets::default(), 1002).is_empty());
    }

    #[test]
    fn status_waits_for_earlier_metadata_but_not_for_later_output() {
        let mut live = Live::default();
        let progress = live.applied_before.subscribe();
        live.held.push_back(MetaEvent {
            ts_ns: 30,
            ..meta(KIND_EXEC, 10, 1, 10, 10, 40, 3)
        });
        live.publish_progress(20);
        assert_eq!(*progress.borrow(), 20);
        live.publish_progress(40);
        assert_eq!(*progress.borrow(), 30);
        live.held.clear();
        live.publish_progress(50);
        assert_eq!(*progress.borrow(), 50);
    }

    #[test]
    fn caller_status_needs_an_exact_visible_terminal_and_a_stable_process() {
        let mut live = Live::default();
        for (pid, ptr) in [(10, 40), (20, 41)] {
            live.meta(&MetaEvent {
                uid: 101,
                ..meta(KIND_EXEC, pid, 1, pid, pid, ptr, 3)
            });
            live.bytes(
                &bytes(ptr, 3, PTY_TYPE_SLAVE, pid),
                123,
                Some(Id::from_u128(ptr.into())),
            );
        }
        let status =
            |live: &Live, uid, creator| live.caller_terminal(10, 3, uid)?.1.visible(uid, creator);
        let row = status(&live, 101, None).unwrap();
        assert_eq!(row.id, Id::from_u128(40).to_bytes());
        assert!(row.processes.is_empty() && row.session_leader.is_none());
        assert!(live.caller_terminal(10, 4, 101).is_none());
        assert!(live.caller_terminal(11, 3, 101).is_none());
        assert!(status(&live, 202, Some(101)).is_none());
        assert_eq!(status(&live, 202, Some(202)).unwrap().tty_ptr, 40);

        // A new claim by this same PID can name a different pts3.
        live.held
            .push_back(meta(ttx_bpf_event::KIND_CTTY, 10, 1, 10, 10, 41, 3));
        assert!(status(&live, 0, None).is_none());
        live.held.clear();
        live.restore_pauses(HashMap::from([(40, false), (41, true)]));
        let row = status(&live, 101, None).unwrap();
        assert!(row.untracked);
        assert_eq!(row.pause_reason(), PauseReason::Private);
        live.held
            .push_back(meta(KIND_RELEASE, 99, 1, 99, 99, 40, 3));
        assert!(status(&live, 101, None).is_none());
        live.lose_metadata(2);
        assert!(status(&live, 0, None).is_none());
    }

    #[test]
    fn a_takeover_hint_can_identify_a_quiet_pty_but_cannot_target_input() {
        let mut live = Live::default();
        let id = Id::from_u128(123);
        let exec = meta(KIND_EXEC, 10, 1, 10, 10, 40, 3);
        let displayed = |live: &Live| {
            let (_, row) = live.caller_terminal(10, 3, 0)?;
            let bytes = row.terminal.id.as_slice().try_into().ok()?;
            Some(Id::from_bytes(bytes))
        };
        live.resumable_ids.insert(40, (3, id));
        assert_eq!(displayed(&live), None);
        live.meta(&exec);
        assert_eq!(displayed(&live), Some(id));
        assert!(!live.has_recording(40, id));
        assert_eq!(live.tty_of(id), None);
        assert!(
            live.caller_terminal(10, 3, 101)
                .unwrap()
                .1
                .visible(101, Some(0))
                .is_none()
        );

        live.resumable_ids.insert(40, (4, id));
        assert_eq!(displayed(&live), None);
        live.resumable_ids.insert(40, (3, id));
        live.untracked.insert(40);
        live.pause_status
            .insert(40, PauseStatus::new(PauseReason::Resume));
        assert_eq!(displayed(&live), Some(id));
        live.pause_status.get_mut(&40).unwrap().blocker = Some(PauseReason::Private);
        assert_eq!(displayed(&live), None);

        live.meta(&meta(KIND_RELEASE, 10, 1, 10, 10, 40, 3));
        live.meta(&exec);
        assert_eq!(displayed(&live), None);
        live.resumable_ids.insert(40, (3, id));
        live.lose_metadata(2);
        live.meta(&MetaEvent { ts_ns: 3, ..exec });
        assert_eq!(displayed(&live), None);
    }

    #[test]
    fn an_observed_terminal_only_shows_the_callers_processes() {
        let mut live = Live::default();
        let id = Id::from_u128(5);
        live.meta(&MetaEvent {
            uid: 101,
            ..meta(KIND_EXEC, 10, 1, 10, 10, 40, 3)
        });
        live.meta(&MetaEvent {
            uid: 202,
            ..meta(KIND_EXEC, 11, 10, 11, 10, 40, 3)
        });
        live.bytes(&bytes(40, 3, PTY_TYPE_SLAVE, 10), 123, Some(id));
        live.bytes(&bytes(40, 3, PTY_TYPE_MASTER, 55), 124, Some(id));
        live.terminals.get_mut(&40).unwrap().foreground_pgrp = 11;
        let list = |uid| live.list(&Sockets::default(), uid);
        assert!(list(303).is_empty());
        let owner = &list(101)[0];
        assert_eq!(owner.id, id.to_bytes());
        assert_eq!(owner.processes.len(), 1);
        assert_eq!(owner.session_leader.as_ref().unwrap().pid, 10);
        assert_eq!(owner.foreground_pgrp, 0);
        assert!(owner.master_writers.is_empty());
        let participant = &list(202)[0];
        assert_eq!(participant.processes.len(), 1);
        assert_eq!(participant.processes[0].pid, 11);
        assert!(participant.session_leader.is_none());
        assert_eq!(participant.foreground_pgrp, 11);
        assert!(participant.id.is_empty());
        assert_eq!(participant.tty_ptr, 0);
        assert_eq!(participant.last_output_unix_ns, 0);
        let root = &list(0)[0];
        assert_eq!(root.processes.len(), 2);
        assert_eq!(root.master_writers, [55]);
        assert_eq!(root.last_output_unix_ns, 123);
    }

    #[test]
    fn only_a_unique_observed_leader_or_creator_can_see_a_shared_recording() {
        let mut live = Live::default();
        let id = Id::from_u128(42);
        live.bytes(&bytes(40, 3, PTY_TYPE_SLAVE, 1), 123, Some(id));
        let listing = |l: &Live, uid, creator| {
            l.listing(&Sockets::default(), uid)
                .into_iter()
                .filter_map(|row| row.visible(uid, Some(creator)))
                .collect::<Vec<_>>()
        };
        assert!(listing(&live, 1001, 1000).is_empty());
        let owned = listing(&live, 1000, 1000);
        assert!(owned[0].processes.is_empty());
        assert_eq!(owned[0].id, id.to_bytes());
        live.meta(&MetaEvent {
            uid: 1001,
            ..meta(KIND_EXEC, 7, 1, 7, 7, 40, 3)
        });
        let login = listing(&live, 1001, 0);
        assert_eq!(login[0].id, id.to_bytes());
        assert_eq!(login[0].owner_uid, None);
        live.meta(&MetaEvent {
            uid: 1002,
            ..meta(KIND_EXEC, 9, 1, 9, 9, 40, 3)
        });
        for uid in [1001, 1002] {
            let row = &listing(&live, uid, 0)[0];
            assert_eq!(row.processes.len(), 1);
            assert!(row.id.is_empty());
            assert_eq!(row.tty_ptr, 0);
            assert_eq!(row.last_output_unix_ns, 0);
        }
        live.untracked.insert(40);
        assert!(listing(&live, 1001, 0).is_empty());
        assert!(listing(&live, 1000, 1000)[0].untracked);
    }

    #[test]
    fn recovery_only_protects_prior_displays_until_the_last_private_terminal_ends() {
        let mut live = Live::default();
        live.restore_pauses(HashMap::from([(1, false)]));
        assert!(!live.may_display_private(1));
        live.restore_pauses(HashMap::from([
            (1, false),
            (2, true),
            (3, true),
            (4, false),
        ]));
        assert!(live.may_display_private(1));
        live.untracked.insert(5);
        assert!(!live.may_display_private(5));
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 2, 2));
        assert!(live.may_display_private(1));
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 4, 4));
        live.untracked.insert(4);
        assert!(!live.may_display_private(4));
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 3, 3));
        assert!(!live.may_display_private(1));
        assert!(live.untracked.contains(&1));
    }

    #[test]
    fn an_unresolved_pinned_pause_cannot_expose_a_census_session_by_index() {
        let mut live = Live::default();
        live.learn(10, b"10 (sh) S 1 10 10 34819 10");
        live.learn(20, b"20 (sh) S 1 20 20 34820 20");
        live.untracked.insert(40);
        let list = |l: &Live| l.list(&Sockets::default(), 0);
        assert!(list(&live).is_empty());
        live.bytes(&bytes(40, 3, PTY_TYPE_SLAVE, 10), 10, None);
        let rows = list(&live);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].untracked && rows[0].processes.is_empty());
        assert_eq!(rows[1].processes[0].pid, 20);

        // Even another object with the same pts number must not pick up
        // the hidden shell. An exact session match still works.
        live.meta(&meta(KIND_EXEC, 30, 1, 30, 30, 50, 3));
        live.learn(31, b"31 (job) S 30 31 30 34819 31");
        let rows = list(&live);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[1].processes.iter().map(|p| p.pid).collect::<Vec<_>>(),
            [30, 31]
        );
    }

    #[test]
    fn a_replacement_at_the_same_address_is_not_an_authorized_partner() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 1, 1, 1, 1, 40, 3));
        live.meta(&meta(KIND_EXEC, 2, 1, 2, 2, 41, 4));
        let targets = [(40, 3), (41, 4)];
        assert!(live.same_terminals(&targets, &[1, 1]));
        let release = meta(KIND_RELEASE, 2, 1, 2, 2, 41, 4);
        let claim = MetaEvent {
            ts_ns: 2,
            ret: 1,
            ..meta(ttx_bpf_event::KIND_CTTY, 3, 1, 3, 3, 41, 4)
        };
        for pending in [release, claim] {
            live.held.push_back(pending);
            assert!(!live.same_terminals(&targets, &[1, 1]));
            live.held.clear();
        }
        live.held.extend([release, claim]);
        let row = &live.list(&Sockets::default(), 0)[1];
        assert!(row.untracked && row.processes.is_empty());
        assert_eq!(row.pause_reason(), PauseReason::Unspecified);
        live.held.clear();
        live.meta(&release);
        assert!(!live.same_terminals(&targets, &[1, 1]));
        live.meta(&claim);
        assert!(!live.same_terminals(&targets, &[1, 1]));
        assert!(live.same_terminals(&targets, &[1, 2]));
        assert!(live.list(&Sockets::default(), 0)[1].untracked);
        assert_eq!(live.ctty_of(2), None);
    }

    #[test]
    fn a_private_claim_hides_process_details_even_before_the_marker_is_applied() {
        let mut live = Live::default();
        let id = Id::from_u128(5);
        live.bytes(&bytes(40, 3, PTY_TYPE_SLAVE, 10), 123, Some(id));
        live.meta(&MetaEvent {
            uid: 101,
            ..meta(KIND_EXEC, 10, 1, 10, 10, 40, 3)
        });
        let claim = MetaEvent {
            ret: 1,
            uid: 101,
            ..meta(ttx_bpf_event::KIND_CTTY, 10, 1, 10, 10, 40, 3)
        };
        live.held.push_back(claim);
        for applied in [false, true] {
            if applied {
                live.held.clear();
                live.meta(&claim);
            }
            for uid in [0, 101] {
                let row = &live.list(&Sockets::default(), uid)[0];
                assert!(row.untracked);
                assert_eq!(row.pause_reason(), PauseReason::Private);
                assert_eq!(row.pause_until_unix_ms, None);
                assert_eq!(row.id, id.to_bytes());
                assert!(row.processes.is_empty());
                assert!(row.session_leader.is_none());
                assert_eq!(row.foreground_pgrp, 0);
            }
            assert!(live.list(&Sockets::default(), 202).is_empty());
        }
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 40, 3));
        live.bytes(
            &bytes(40, 3, PTY_TYPE_SLAVE, 12),
            126,
            Some(Id::from_u128(6)),
        );
        assert!(!live.list(&Sockets::default(), 0)[0].untracked);
        assert!(live.list(&Sockets::default(), 101).is_empty());
    }

    #[test]
    fn exec_exit_handoff_and_release_shape_the_listing() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 100, 1, 100, 100, 0xa, 3));
        live.meta(&meta(KIND_EXEC, 101, 100, 101, 100, 0xa, 3));
        let mut h = meta(KIND_HANDOFF, 100, 1, 100, 100, 0xa, 3);
        h.target_pgrp = 101;
        live.meta(&h);
        live.bytes(
            &bytes(0xa, 3, PTY_TYPE_SLAVE, 101),
            500,
            Some(Id::from_u128(9)),
        );

        let list = live.list(&Sockets::default(), 0);
        assert_eq!(list.len(), 1);
        let t = &list[0];
        assert_eq!(t.index, 3);
        assert_eq!(t.session_leader.as_ref().map(|p| p.pid), Some(100));
        assert_eq!(t.foreground_pgrp, 101);
        assert_eq!(t.last_output_unix_ns, 500);
        assert_eq!(t.processes.len(), 2);
        assert_eq!(t.id, Id::from_u128(9).to_bytes().to_vec());

        live.meta(&meta(KIND_EXIT, 101, 100, 101, 100, 0xa, 3));
        assert_eq!(live.list(&Sockets::default(), 0)[0].processes.len(), 1);
        live.meta(&meta(KIND_RELEASE, 100, 1, 100, 100, 0xa, 3));
        assert!(live.list(&Sockets::default(), 0).is_empty());
    }

    #[test]
    fn census_sessions_with_a_shared_index_need_a_confirmed_peer() {
        let mut live = Live::default();
        for pid in [5, 8] {
            let stat = format!("{pid} (fish) S 1 {pid} {pid} 34819 {pid}");
            live.processes
                .insert(pid, parse_stat(pid, stat.as_bytes()).expect("stat"));
        }
        live.bytes(&bytes(0xa, 3, PTY_TYPE_SLAVE, 5), 1, None);
        let rows = live.list(&Sockets::default(), 0);
        assert_eq!(
            rows.iter().map(|t| t.tty_ptr).collect::<Vec<_>>(),
            [0, 0, 0xa]
        );
        assert!(rows[2].processes.is_empty());

        live.bytes(&bytes(0xb, 3, PTY_TYPE_SLAVE, 8), 1, None);
        live.meta(&meta(KIND_EXEC, 6, 5, 6, 5, 0xa, 3));
        let rows = live.list(&Sockets::default(), 0);
        assert_eq!(
            rows.iter().map(|t| t.tty_ptr).collect::<Vec<_>>(),
            [0, 0xa, 0xb]
        );
        assert_eq!(rows[0].session_leader.as_ref().map(|p| p.pid), Some(8));
        assert_eq!(rows[1].session_leader.as_ref().map(|p| p.pid), Some(5));
        assert_eq!(rows[1].processes.len(), 2);
        assert!(rows[2].processes.is_empty());
    }

    #[test]
    fn the_master_writers_terminal_relays_this_one() {
        let mut live = Live::default();
        // kitty on no tty writes the master of pts11; script on pts11 writes
        // the master of pts16.
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 0, -1));
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11));
        live.bytes(&bytes(0xa, 11, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 300), 1, None);
        let list = live.list(&Sockets::default(), 0);
        let outer = list.iter().find(|t| t.index == 11).expect("pts11");
        let inner = list.iter().find(|t| t.index == 16).expect("pts16");
        assert_eq!(outer.relayed_by_index, -1);
        assert_eq!(inner.relayed_by_index, 11);
        assert_eq!(inner.relay_rule, "ctty");
        assert_eq!(inner.master_writers, vec![300]);

        // A sibling listing must not reveal the hidden display by PID.
        live.untracked.insert(0xa);
        let list = live.list(&Sockets::default(), 0);
        let inner = list.iter().find(|t| t.index == 16).unwrap();
        assert!(inner.master_writers.is_empty());
        assert_eq!(inner.relayed_by_index, -1);
        assert!(inner.relay_rule.is_empty());
        assert_eq!(live.outer_relays(0xb), [(0xa, 300)]);
    }
    /// tmux: emulator 200 (no tty) holds pts11 and pts12; server 400 (no
    /// tty) holds pts16 with shell 401 on it; client 300 is on pts11 and
    /// connected to the server over socket 1 <-> 2.
    fn tmux() -> (Live, Sockets) {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 0, -1));
        live.meta(&meta(KIND_EXEC, 100, 200, 100, 100, 0xa, 11));
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11));
        live.meta(&meta(KIND_EXEC, 110, 200, 110, 110, 0xc, 12));
        live.meta(&meta(KIND_EXEC, 400, 1, 400, 400, 0, -1));
        live.meta(&meta(KIND_EXEC, 401, 400, 401, 401, 0xb, 16));
        live.bytes(&bytes(0xa, 11, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xc, 12, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 400), 1, None);
        handoff(&mut live, 100, 0xa, 11, 300);
        handoff(&mut live, 110, 0xc, 12, 110);
        let mut s = Sockets::default();
        s.add(300, 1);
        s.add(400, 2);
        s.peer.insert(1, 2);
        (live, s)
    }

    fn handoff(live: &mut Live, caller: u32, tty: u64, idx: i32, pgrp: u32) {
        let mut h = meta(KIND_HANDOFF, caller, 1, caller, caller, tty, idx);
        h.target_pgrp = i32::try_from(pgrp).expect("pgrp");
        live.meta(&h);
    }

    fn relayed_by(list: &[api::Terminal], index: i32) -> (i32, String) {
        let t = list.iter().find(|t| t.index == index).expect("terminal");
        (t.relayed_by_index, t.relay_rule.clone())
    }

    #[test]
    fn a_foreground_client_talking_to_the_master_holder_relays_by_socket() {
        let (live, s) = tmux();
        let list = live.list(&s, 0);
        assert_eq!(relayed_by(&list, 16), (11, "socket".into()));
        assert_eq!(relayed_by(&list, 11).0, -1);
        assert_eq!(relayed_by(&list, 12).0, -1);
    }

    #[test]
    fn shared_pts_numbers_do_not_collapse_separate_displays_into_one_relay() {
        let (mut live, mut s) = tmux();
        live.meta(&meta(KIND_EXEC, 310, 1, 310, 310, 0xd, 11));
        handoff(&mut live, 310, 0xd, 11, 310);
        s.add(310, 3);
        s.add(400, 4);
        s.peer.insert(3, 4);
        assert_eq!(relayed_by(&live.list(&s, 0), 16).0, -1);

        // Even with only one client, the wire format cannot tell a
        // consumer which of the two pts11 rows displays the session.
        s.peer.remove(&3);
        assert_eq!(relayed_by(&live.list(&s, 0), 16).0, -1);
        live.meta(&meta(KIND_RELEASE, 310, 1, 310, 310, 0xd, 11));
        assert_eq!(relayed_by(&live.list(&s, 0), 16), (11, "socket".into()));

        // A census-only session can also occupy a separate display row.
        live.learn(900, b"900 (sh) S 1 900 900 34827 900");
        let rows = live.list(&s, 0);
        assert_eq!(rows.iter().filter(|r| r.index == 11).count(), 2);
        assert_eq!(relayed_by(&rows, 16), (-1, String::new()));
    }

    #[test]
    fn a_display_without_a_known_pts_cannot_be_named_as_a_relay() {
        let (mut live, s) = tmux();
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 0xa, 11));
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xd, -1));
        handoff(&mut live, 300, 0xd, -1, 300);
        assert_eq!(relayed_by(&live.list(&s, 0), 16), (-1, String::new()));
    }

    #[test]
    fn a_hidden_census_display_cannot_be_named_as_a_relay() {
        let mut live = Live::default();
        live.learn(900, b"900 (sh) S 1 900 900 34827 900");
        live.bytes(&bytes(41, 16, PTY_TYPE_MASTER, 900), 1, None);
        let sockets = Sockets::default();
        assert_eq!(relayed_by(&live.list(&sockets, 0), 16), (11, "ctty".into()));
        live.restore_pauses(HashMap::from([(999, true)]));
        let rows = live.list(&sockets, 0);
        assert_eq!(rows.len(), 1);
        assert_eq!(relayed_by(&rows, 16), (-1, String::new()));

        // Even if a different session at the same number is visible,
        // the hidden writer must not be used to name it.
        live.meta(&meta(KIND_EXEC, 850, 1, 850, 850, 42, 11));
        let rows = live.list(&sockets, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(relayed_by(&rows, 16), (-1, String::new()));
    }

    #[test]
    fn socket_evidence_is_unique_across_writers_and_never_overrides_direct_evidence() {
        let (mut live, mut s) = tmux();
        live.meta(&meta(KIND_EXEC, 500, 1, 500, 500, 0, -1));
        live.meta(&meta(KIND_EXEC, 501, 500, 501, 500, 0, -1));
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 500), 1, None);
        s.add(300, 3);
        s.add(501, 4);
        s.peer.insert(3, 4);
        assert_eq!(relayed_by(&live.list(&s, 0), 16), (11, "socket".into()));
        s.add(110, 5);
        s.add(501, 6);
        s.peer.insert(5, 6);
        assert_eq!(relayed_by(&live.list(&s, 0), 16).0, -1);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 110), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 300), 2, None);
        assert_eq!(relayed_by(&live.list(&s, 0), 16), (12, "ctty".into()));
    }

    #[test]
    fn releasing_a_shared_master_removes_only_its_own_relations() {
        let (mut live, mut s) = tmux();
        live.bytes(&bytes(0xd, 18, PTY_TYPE_MASTER, 400), 1, None);
        live.bytes(&bytes(0xd, 18, PTY_TYPE_MASTER, 400), 2, None);
        assert_eq!(live.terminals[&0xd].master_writers, [400]);
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 0xb, 16));
        assert_eq!(live.written_by[&400].len(), 1);
        assert_eq!(relayed_by(&live.list(&s, 0), 18), (11, "socket".into()));
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 450), 3, None);
        live.meta(&meta(KIND_EXIT, 400, 1, 400, 400, 0, -1));
        assert!(live.terminals[&0xd].master_writers.is_empty());
        assert_eq!(live.terminals[&0xb].master_writers, [450]);
        s.add(450, 2);
        assert_eq!(relayed_by(&live.list(&s, 0), 16), (11, "socket".into()));
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 0xb, 16));
        assert!(!live.written_by.contains_key(&400));
        assert!(!live.written_by.contains_key(&450));
        assert_eq!(live.written_by[&200].len(), 2);
        live.lose_metadata(10);
        assert!(live.written_by.is_empty());
        assert!(live.list(&s, 0).is_empty());
    }

    #[test]
    fn a_client_in_the_background_relays_nothing() {
        let (mut live, s) = tmux();
        handoff(&mut live, 100, 0xa, 11, 100);
        assert_eq!(relayed_by(&live.list(&s, 0), 16).0, -1);
    }

    #[test]
    fn two_attached_clients_are_no_answer() {
        let (mut live, mut s) = tmux();
        live.meta(&meta(KIND_EXEC, 310, 110, 310, 110, 0xc, 12));
        handoff(&mut live, 110, 0xc, 12, 310);
        s.add(310, 3);
        s.add(400, 4);
        s.peer.insert(3, 4);
        assert_eq!(relayed_by(&live.list(&s, 0), 16).0, -1);
    }

    #[test]
    fn talking_to_the_emulator_holding_both_terminals_is_not_a_relay() {
        let (live, mut s) = tmux();
        // `kitty @` on pts11 talks to the emulator, which holds pts12 too.
        s.add(300, 5);
        s.add(200, 6);
        s.peer.insert(5, 6);
        let list = live.list(&s, 0);
        assert_eq!(relayed_by(&list, 12).0, -1);
        assert_eq!(relayed_by(&list, 16), (11, "socket".into()));
    }

    #[test]
    fn a_server_started_under_the_emulator_is_not_a_relay() {
        let (mut live, mut s) = tmux();
        // An editor server setsid'd from pts12's shell, with no tty: its
        // nearest master writer is the emulator, which also holds pts11.
        live.meta(&meta(KIND_EXEC, 500, 110, 500, 500, 0, -1));
        s.add(300, 7);
        s.add(500, 8);
        s.peer.insert(7, 8);
        assert_eq!(relayed_by(&live.list(&s, 0), 12).0, -1);
    }

    #[test]
    fn a_socket_to_a_process_with_a_tty_is_not_a_relay() {
        let (live, mut s) = tmux();
        s.add(300, 9);
        s.add(110, 10);
        s.peer.insert(9, 10);
        assert_eq!(relayed_by(&live.list(&s, 0), 12).0, -1);
    }

    #[test]
    fn an_exited_writer_no_longer_holds_the_master() {
        let (mut live, s) = tmux();
        live.meta(&meta(KIND_EXIT, 400, 1, 400, 400, 0, -1));
        let list = live.list(&s, 0);
        let inner = list.iter().find(|t| t.index == 16).expect("pts16");
        assert!(inner.master_writers.is_empty());
        assert_eq!(inner.relayed_by_index, -1);
    }

    #[test]
    fn a_listed_foreground_command_is_a_weak_relay() {
        let mut live = Live::new(vec!["ssh".into()]);
        let mut ssh = meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11);
        ssh.comm = *b"ssh\0\0\0\0\0\0\0\0\0\0\0\0\0";
        live.meta(&ssh);
        live.bytes(&bytes(0xa, 11, PTY_TYPE_SLAVE, 300), 1, None);
        assert_eq!(live.list(&Sockets::default(), 0)[0].relay_foreground, "");
        let mut h = meta(KIND_HANDOFF, 100, 1, 100, 100, 0xa, 11);
        h.target_pgrp = 300;
        live.meta(&h);
        assert_eq!(live.list(&Sockets::default(), 0)[0].relay_foreground, "ssh");
    }

    #[test]
    fn the_census_foreground_stands_in_until_a_handoff() {
        let p = parse_stat(9, b"9 (vim) S 5 9 5 34819 9 0").expect("parse");
        assert_eq!(p.tpgid, 9);
        let none = parse_stat(8, b"8 (d) S 1 8 8 0 -1 0").expect("parse");
        assert_eq!(none.tpgid, 0);

        let dir = tempfile::tempdir().expect("tempdir");
        for (pid, stat) in [
            ("5", "5 (fish) S 1 5 5 34819 9 0"),
            ("9", "9 (vim) S 5 9 5 34819 9 0"),
        ] {
            fs::create_dir(dir.path().join(pid)).expect("mkdir");
            fs::write(dir.path().join(pid).join("stat"), stat).expect("write");
        }
        let mut live = Live::default();
        live.census(dir.path());
        live.bytes(&bytes(0xa, 3, PTY_TYPE_SLAVE, 9), 1, None);
        assert_eq!(live.list(&Sockets::default(), 0)[0].foreground_pgrp, 9);
        handoff(&mut live, 5, 0xa, 3, 5);
        assert_eq!(live.list(&Sockets::default(), 0)[0].foreground_pgrp, 5);
    }

    #[test]
    fn a_pts_index_names_a_terminal_only_when_unique_and_releases_are_reported_once() {
        let mut live = Live::default();
        live.bytes(&bytes(0xa, 3, PTY_TYPE_SLAVE, 1), 1, None);
        assert_eq!(live.unique(3), Some(0xa));
        live.bytes(&bytes(0xb, 3, PTY_TYPE_SLAVE, 2), 1, None);
        assert_eq!(live.unique(3), None, "two devpts instances");
        live.meta(&meta(KIND_RELEASE, 1, 1, 1, 1, 0xb, 3));
        assert_eq!(live.take_released(), vec![0xb]);
        assert!(live.take_released().is_empty());
        assert_eq!(live.unique(3), Some(0xa));
    }

    #[test]
    fn a_terminal_is_shown_on_every_terminal_writing_its_master_not_only_the_first() {
        let mut live = Live::default();
        // Two programs write pts16's master: one on pts11, one on pts12, itself drawn on pts13.
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11));
        live.meta(&meta(KIND_EXEC, 400, 100, 400, 100, 0xc, 12));
        live.meta(&meta(KIND_EXEC, 500, 100, 500, 100, 0xd, 13));
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 300), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 400), 1, None);
        live.bytes(&bytes(0xc, 12, PTY_TYPE_MASTER, 500), 1, None);
        for outer in [0xb, 0xa, 0xc, 0xd] {
            assert!(live.shown_on(0xb, outer), "{outer:#x}");
        }
        assert!(!live.shown_on(0xa, 0xb), "a relay does not run inward");
        assert!(!live.shown_on(0xb, 0xe));
    }

    #[test]
    fn what_holds_a_terminal_is_followed_out_to_a_program_on_no_terminal() {
        let named = |mut ev: MetaEvent, comm: &str| {
            ev.comm = [0; 16];
            ev.comm[..comm.len()].copy_from_slice(comm.as_bytes());
            ev
        };
        let mut live = Live::default();
        // kitty 200, on no terminal, writes pts11's master; script 300 on pts11 writes
        // pts16's; a test 400 on pts30, which nothing was seen writing to, writes pts31's.
        live.meta(&named(meta(KIND_EXEC, 200, 1, 200, 200, 0, -1), "kitty"));
        live.meta(&named(
            meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11),
            "script",
        ));
        live.meta(&named(
            meta(KIND_EXEC, 400, 100, 400, 100, 0xc, 30),
            "harness",
        ));
        live.bytes(&bytes(0xa, 11, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 300), 1, None);
        live.bytes(&bytes(0xd, 31, PTY_TYPE_MASTER, 400), 1, None);
        live.bytes(&bytes(0xe, 40, PTY_TYPE_SLAVE, 500), 1, None);
        // And node 600, on no terminal and nothing someone sits at, writes pts50's.
        live.meta(&named(meta(KIND_EXEC, 600, 1, 600, 600, 0, -1), "node"));
        live.bytes(&bytes(0xf, 50, PTY_TYPE_MASTER, 600), 1, None);
        let held = |tty| {
            live.held_by(tty)
                .map(|held| (held.by.join(" < "), held.whole))
        };
        assert_eq!(held(0xa), Some(("kitty".into(), true)));
        assert_eq!(held(0xb), Some(("script < kitty".into(), true)));
        assert_eq!(
            held(0xd),
            Some(("harness".into(), false)),
            "what holds the terminal the harness is on was never seen"
        );
        assert_eq!(held(0xe), None, "nothing wrote its master");
        assert!(interactive(&live.held_by(0xb).expect("held")));
        assert!(
            !interactive(&live.held_by(0xd).expect("held")),
            "a walk that did not reach the end is not judged"
        );
        assert_eq!(held(0xf), Some(("node".into(), true)));
        assert!(!interactive(&live.held_by(0xf).expect("held")));
    }

    #[test]
    fn a_holder_that_never_execd_is_taken_from_proc_and_one_on_a_numbered_terminal_followed() {
        let mut live = Live::default();
        // sshd's child for a login forked and never exec'd: no event named it.
        live.bytes(&bytes(0xa, 3, PTY_TYPE_MASTER, 700), 1, None);
        assert!(!live.knows(700));
        assert_eq!(live.held_by(0xa), None);
        live.learn(700, b"700 (sshd-session) S 600 600 600 0 -1");
        let held = live.held_by(0xa).expect("held");
        assert_eq!(
            (held.by.join(" < "), held.whole),
            ("sshd-session".into(), true)
        );
        assert!(interactive(&held));
        // script, known from /proc alone as on pts3 (34819), writes pts16's master.
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 800), 1, None);
        live.learn(800, b"800 (script) S 750 800 750 34819 800");
        let held = live.held_by(0xb).expect("held");
        assert_eq!(
            (held.by.join(" < "), held.whole),
            ("script < sshd-session".into(), true)
        );
        // Two terminals numbered 3 (one gone, its number given again): which is not known.
        live.bytes(&bytes(0xc, 3, PTY_TYPE_SLAVE, 900), 1, None);
        let held = live.held_by(0xb).expect("held");
        assert_eq!((held.by.join(" < "), held.whole), ("script".into(), false));
    }

    #[test]
    fn relay_partners_are_both_sides_of_a_rule_one_relay() {
        let mut live = Live::default();
        // script 300 on pts11 writes pts16's master; kitty 200 writes pts11's.
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 0, -1));
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11));
        live.bytes(&bytes(0xa, 11, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 300), 1, None);
        assert_eq!(live.relay_partners(0xb), vec![(0xa, 11)]);
        // pts16's outer terminal is pts11, bridged by script 300 running there.
        assert_eq!(live.outer_relays(0xb), vec![(0xa, 300)]);
        assert!(
            live.outer_relays(0xa).is_empty(),
            "kitty runs on no terminal"
        );
        assert_eq!(live.relay_partners(0xa), vec![(0xb, 16)]);
        assert_eq!(live.ctty_of(300), Some((0xa, 11)));
        assert_eq!(live.ctty_of(200), None);

        // Follow a writer that takes a new terminal, including when
        // multiple writers and a loop point back to the same partner.
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xc, 12));
        live.meta(&meta(KIND_EXEC, 301, 100, 300, 100, 0xc, 12));
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 301), 1, None);
        live.bytes(&bytes(0xc, 12, PTY_TYPE_MASTER, 301), 1, None);
        assert!(live.relay_partners(0xa).is_empty());
        assert_eq!(live.relay_partners(0xb), [(0xc, 12)]);
        assert_eq!(live.relay_partners(0xc), [(0xb, 16)]);
    }

    fn preexisting_display(parent: &str) -> (Live, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut live = Live::default();
        let add = |pid, comm: &str, ppid, sid, tty, foreground| {
            let root = dir.path().join(format!("{pid}"));
            fs::create_dir(&root).unwrap();
            let stat = format!(
                "{pid} ({comm}) S {ppid} {pid} {sid} {tty} {foreground} {} 10\n",
                "0 ".repeat(13)
            );
            fs::write(root.join("stat"), stat).unwrap();
            fs::write(root.join("status"), "Uid:\t1000\t1000\t1000\t1000\n").unwrap();
        };
        add(50, parent, 1, 50, 0, 0);
        add(100, "bash", 50, 100, 34819, 200);
        live.census(dir.path());
        add(200, "proc", 100, 100, 34819, 200);
        live.meta(&MetaEvent {
            ts_ns: clock_ns(libc::CLOCK_MONOTONIC),
            uid: 1000,
            ..meta(KIND_EXEC, 200, 100, 200, 100, 0xa, 3)
        });
        (live, dir)
    }

    #[test]
    fn a_census_display_needs_one_kernel_session_and_grants_no_leader_access() {
        let (mut live, dir) = preexisting_display("emulator");
        let proof = live.census_display(0xa, 200, 1000, dir.path()).unwrap();
        assert_eq!(proof.leader, (100, 10));
        assert_eq!(live.session_leader(0xa), None);
        assert!(live.leader_context(0xa, 3, dir.path()).is_none());
        assert!(live.census_display(0xa, 200, 1001, dir.path()).is_none());
        assert!(live.census_display(0xa, 200, 0, dir.path()).is_some());

        // A matching pts in another session cannot supply the bridge.
        live.meta(&meta(KIND_EXEC, 301, 300, 301, 300, 0xb, 3));
        assert!(live.census_display(0xb, 200, 1000, dir.path()).is_none());
        assert_eq!(live.census_display(0xa, 200, 1000, dir.path()), Some(proof));
        live.meta(&meta(KIND_EXEC, 302, 300, 302, 300, 0xa, 3));
        assert!(live.census_display(0xa, 200, 1000, dir.path()).is_none());
        assert!(live.census_display(0xa, 200, 0, dir.path()).is_none());
    }

    #[test]
    fn leader_context_requires_the_same_terminal_and_process_lifetime_even_without_a_label() {
        let (mut live, dir) = preexisting_display("term");
        let mut leader = meta(ttx_bpf_event::KIND_CTTY, 100, 50, 100, 100, 0xa, 3);
        leader.uid = 1000;
        leader.comm[..4].copy_from_slice(b"bash");
        live.meta(&leader);
        let context = |live: &Live, index| live.leader_context(0xa, index, dir.path());
        assert!(context(&live, 3).unwrap().1.is_none());
        assert!(context(&live, 4).is_none());
        assert!(context(&live, -1).is_none());

        // Even a shell with the same uid, sid, comm and pts can be a new process.
        let proc = dir.path().join("100");
        let stat = fs::read_to_string(proc.join("stat")).unwrap();
        fs::write(proc.join("stat"), stat.replace(" 10\n", " 11\n")).unwrap();
        assert!(context(&live, 3).is_none());
        fs::write(proc.join("stat"), "100 (bash) S 50 100 100 34819 200").unwrap();
        assert!(context(&live, 3).is_none());
        fs::write(proc.join("stat"), stat).unwrap();
        live.processes.get_mut(&100).unwrap().image = Image::Unknown;
        assert!(context(&live, 3).is_none());

        // A later exec supplies evidence missing when the leader took the PTY.
        leader.kind = KIND_EXEC;
        leader.ts_ns = clock_ns(libc::CLOCK_MONOTONIC);
        live.meta(&leader);
        let id = "a".repeat(64);
        fs::write(proc.join("cgroup"), format!("0::/libpod/{id}\n")).unwrap();
        assert_eq!(context(&live, 3).unwrap().1, Some(format!("podman:{id}")));
    }

    #[test]
    fn a_census_display_rechecks_lifetimes_and_ownership() {
        let (live, dir) = preexisting_display("emulator");
        let check = || live.census_display(0xa, 200, 1000, dir.path());
        assert!(check().is_some());
        for (file, before, after) in [
            ("100/stat", " 10\n", " 11\n"),
            ("50/stat", " 10\n", " 11\n"),
            ("200/stat", " 100 34819", " 101 34819"),
            ("100/stat", " 34819 ", " 34820 "),
            ("100/status", "1000", "1001"),
            ("200/status", "1000", "1001"),
        ] {
            let path = dir.path().join(file);
            let original = fs::read_to_string(&path).unwrap();
            fs::write(&path, original.replace(before, after)).unwrap();
            assert!(check().is_none(), "accepted changed {file}: {before}");
            fs::write(path, original).unwrap();
        }
        fs::remove_file(dir.path().join("50/stat")).unwrap();
        assert!(check().is_none());
    }

    #[test]
    fn a_census_display_cannot_hide_a_proxy_or_relay() {
        let (live, dir) = preexisting_display("ttx");
        assert!(live.census_display(0xa, 200, 1000, dir.path()).is_none());
        assert!(live.census_display(0xa, 200, 0, dir.path()).is_none());

        let (mut live, dir) = preexisting_display("emulator");
        let proof = live.census_display(0xa, 200, 1000, dir.path()).unwrap();
        let mut sockets = Sockets::default();
        assert!(!proof.socket_relayed(&live, &sockets));
        live.meta(&meta(KIND_EXEC, 301, 300, 301, 300, 0xb, 4));
        sockets.add(301, 1);
        sockets.add(50, 2);
        sockets.peer.insert(1, 2);
        assert!(proof.socket_relayed(&live, &sockets));
        live.bytes(&bytes(0xa, 3, PTY_TYPE_MASTER, 301), 2, None);
        assert!(live.census_display(0xa, 200, 1000, dir.path()).is_none());
    }

    #[test]
    fn a_display_parent_can_relay_through_a_helper_before_its_first_write() {
        let (mut live, dir) = preexisting_display("emulator");
        let proof = live.census_display(0xa, 200, 1000, dir.path()).unwrap();
        live.meta(&meta(KIND_EXEC, 51, 50, 51, 50, 0, -1));
        live.meta(&meta(KIND_EXEC, 52, 51, 52, 50, 0, -1));
        live.meta(&meta(KIND_EXEC, 301, 300, 301, 300, 0xb, 4));
        let mut sockets = Sockets::default();
        sockets.add(301, 1);
        sockets.add(52, 2);
        sockets.peer.insert(1, 2);
        assert!(proof.socket_relayed(&live, &sockets));

        // A helper below a separate terminal or writer belongs to that
        // terminal. Do not blame its sockets on an earlier ancestor.
        live.meta(&meta(KIND_EXEC, 51, 50, 51, 51, 0xc, 5));
        assert!(!proof.socket_relayed(&live, &sockets));
        live.meta(&meta(KIND_EXEC, 51, 50, 51, 50, 0, -1));
        live.bytes(&bytes(0xc, 5, PTY_TYPE_MASTER, 51), 2, None);
        assert!(!proof.socket_relayed(&live, &sockets));
    }

    #[test]
    fn a_parent_display_must_be_owned_and_in_the_foreground() {
        let (mut live, dir) = preexisting_display("emulator");
        let child = dir.path().join("201");
        fs::create_dir(&child).unwrap();
        let stat = format!(
            "201 (proc) S 200 201 201 34820 201 {} 10\n",
            "0 ".repeat(13)
        );
        fs::write(child.join("stat"), stat).unwrap();
        fs::write(child.join("status"), "Uid:\t1000\t1000\t1000\t1000\n").unwrap();
        live.meta(&MetaEvent {
            ts_ns: clock_ns(libc::CLOCK_MONOTONIC),
            uid: 1000,
            ..meta(KIND_EXEC, 201, 200, 201, 201, 0xb, 4)
        });
        let verify = |uid| live.verify_display_parent(0xb, uid, dir.path());
        assert_eq!(verify(1000).unwrap().unwrap().parent_tty, 0xa);
        assert!(verify(1001).is_err());

        let path = dir.path().join("200/stat");
        let stat = fs::read_to_string(&path).unwrap();
        fs::write(&path, stat.replace(" 34819 200 ", " 34819 100 ")).unwrap();
        assert!(verify(1000).is_err());
        assert!(verify(0).unwrap().is_some());
        fs::write(&path, stat.replace(" 34819 ", " 34821 ")).unwrap();
        assert!(verify(0).is_err());
    }

    #[test]
    fn a_private_route_includes_the_parent_terminal_before_the_first_write() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 100, 1, 100, 100, 0xa, 3));
        live.meta(&meta(KIND_EXEC, 200, 100, 200, 100, 0xa, 3));
        live.meta(&meta(KIND_EXEC, 201, 200, 201, 201, 0xb, 4));
        let mut proxy = meta(KIND_EXEC, 300, 201, 300, 201, 0xb, 4);
        proxy.comm[..4].copy_from_slice(b"ttx\0");
        live.meta(&proxy);
        live.meta(&meta(KIND_EXEC, 301, 300, 301, 301, 0xc, 5));
        let displays = vec![(0xb, 300), (0xa, 200)];
        let route = live.private_route(0xc).unwrap();
        assert_eq!(route.hops, displays);
        assert_eq!(route.relays, [(0xa, 0xb, 200)]);
        assert!(live.relay_partners(0xb).is_empty());
        assert!(live.outer_relays(0xb).is_empty());
        live.bytes(&bytes(0xb, 4, PTY_TYPE_MASTER, 200), 2, None);
        let route = live.private_route(0xc).unwrap();
        assert_eq!(route.hops, displays);
        assert_eq!(route.relays, [(0xa, 0xb, 200)]);

        // Only one display to pause, but either process can still write.
        live.meta(&meta(KIND_EXEC, 202, 100, 202, 100, 0xa, 3));
        live.bytes(&bytes(0xb, 4, PTY_TYPE_MASTER, 202), 3, None);
        let route = live.private_route(0xc).unwrap();
        assert_eq!(route.hops, displays);
        assert_eq!(route.relays, [(0xa, 0xb, 200), (0xa, 0xb, 202)]);

        // An additional writer with the same pts number may be on a
        // completely different terminal in a different devpts instance.
        live.learn(400, b"400 (script) S 1 400 400 34819 400");
        live.bytes(&bytes(0xb, 4, PTY_TYPE_MASTER, 400), 3, None);
        assert!(
            live.private_route(0xc)
                .unwrap_err()
                .contains("cannot verify the session and relays of pts4")
        );
    }

    #[test]
    fn a_census_match_by_index_is_not_an_observed_leader() {
        let mut live = Live::default();
        live.learn(101, b"101 (bash) S 1 101 101 34819 101");
        live.meta(&meta(KIND_EXEC, 202, 1, 200, 200, 0xba, 3));
        assert_eq!(live.session_leader(0xba), None);
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 0xba, 3));
        assert_eq!(live.session_leader(0xba), Some(200));
        live.meta(&meta(KIND_EXEC, 300, 1, 300, 300, 0xba, 3));
        assert_eq!(live.session_leader(0xba), None);
    }

    #[test]
    fn a_terminals_session_leader_is_the_process_leading_its_session() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 100, 1, 100, 100, 0xa, 3));
        live.meta(&meta(KIND_EXEC, 101, 100, 101, 100, 0xa, 3));
        assert_eq!(live.session_leader(0xa), Some(100));
        assert_eq!(live.session_leader(0xb), None);
        assert_eq!(uid_of(std::process::id()), Some(unsafe { libc::getuid() }));
    }

    #[test]
    fn a_fresh_owned_terminal_knows_the_terminal_its_proxy_runs_on() {
        let mut live = Live::default();
        // The human's shell on pts3; `ttx private` (proxy 300, comm ttx)
        // runs on pts3 and leads a session on pts9 with nothing written.
        live.meta(&meta(KIND_EXEC, 100, 1, 100, 100, 0xa, 3));
        let mut proxy = meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 3);
        proxy.comm = *b"ttx\0\0\0\0\0\0\0\0\0\0\0\0\0";
        live.meta(&proxy);
        live.meta(&meta(KIND_EXEC, 301, 300, 301, 301, 0xb, 9));
        assert_eq!(live.owner_proxy(0xb), Some(300));
        assert_eq!(live.creator_terminal(0xb), Some((0xa, 300)));
        assert_eq!(live.creator_terminal(0xa), None);
        assert_eq!(live.index_of(0xb), Some(9));
    }

    #[test]
    fn a_private_terminal_walks_out_through_each_proxy_to_the_keyboard() {
        let mut live = Live::default();
        let ttx = *b"ttx\0\0\0\0\0\0\0\0\0\0\0\0\0";
        // kitty (no tty) on pts2's master; `ttx shell` proxy 300 on pts2
        // owning pts3; `ttx private` proxy 500 on pts3 owning pts9.
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 0, -1));
        live.meta(&meta(KIND_EXEC, 100, 200, 100, 100, 0xa, 2));
        let mut shell = meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 2);
        shell.comm = ttx;
        live.meta(&shell);
        live.meta(&meta(KIND_EXEC, 301, 300, 301, 301, 0xb, 3));
        let mut private = meta(KIND_EXEC, 500, 301, 500, 301, 0xb, 3);
        private.comm = ttx;
        live.meta(&private);
        live.meta(&meta(KIND_EXEC, 501, 500, 501, 501, 0xc, 9));
        live.bytes(&bytes(0xa, 2, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xb, 3, PTY_TYPE_MASTER, 300), 1, None);
        // pts3's proxy writes pts2 as a relay too (rule 1): no loop, no
        // repeat, and the private terminal itself is never a hop.
        live.bytes(&bytes(0xc, 9, PTY_TYPE_MASTER, 500), 1, None);
        let route = live.private_route(0xc).unwrap();
        assert_eq!(route.hops, [(0xb, 500), (0xa, 300)]);
        assert!(route.relays.is_empty());
        assert!(live.private_route(0xa).is_err());
        assert!(!live.socket_relayed(0xb, &Sockets::default(), &|_| false));
    }

    #[test]
    fn a_terminal_drawn_by_a_tmux_server_is_socket_relayed() {
        let (live, s) = tmux();
        assert!(live.socket_relayed(0xb, &s, &|_| false));
        assert!(!live.socket_relayed(0xa, &s, &|_| false));
        assert!(!live.socket_relayed(0xb, &Sockets::default(), &|_| false));
    }

    #[test]
    fn a_ttyless_socket_helper_is_a_relay_even_for_a_background_client() {
        let (mut live, _) = tmux();
        live.meta(&meta(KIND_EXEC, 402, 400, 402, 400, 0, -1));
        for (from, to) in [(1, 2), (2, 1)] {
            let mut s = Sockets::default();
            s.add(300, 1);
            s.add(402, 2);
            s.peer.insert(from, to);
            handoff(&mut live, 100, 0xa, 11, 300);
            assert_eq!(relayed_by(&live.list(&s, 0), 16), (11, "socket".into()));
            handoff(&mut live, 100, 0xa, 11, 100);
            assert_eq!(relayed_by(&live.list(&s, 0), 16).0, -1);
            assert!(live.socket_relayed(0xb, &s, &|_| false));
        }

        // Stop at the nearest writer, even when an ancestor writes
        // a different terminal's master.
        live.bytes(&bytes(0xd, 14, PTY_TYPE_MASTER, 402), 1, None);
        let mut s = Sockets::default();
        s.add(300, 1);
        s.add(402, 2);
        s.peer.insert(1, 2);
        assert!(!live.socket_relayed(0xb, &s, &|_| false));
        assert!(live.socket_relayed(0xd, &s, &|_| false));
    }

    #[test]
    fn a_shared_emulators_descendant_is_not_a_relay_between_its_displays() {
        let (mut live, _) = tmux();
        live.meta(&meta(KIND_EXEC, 500, 110, 500, 500, 0, -1));
        let mut s = Sockets::default();
        s.add(300, 1);
        s.add(110, 1);
        s.add(500, 2);
        s.peer.insert(1, 2);
        assert!(!live.socket_relayed(0xc, &s, &|_| false));

        // A census-only pts number does not prove the emulator owns it.
        live.learn(900, b"900 (sh) S 1 900 900 34827 900");
        s.add(900, 1);
        assert!(live.socket_relayed(0xc, &s, &|_| false));
    }

    #[test]
    fn a_proxy_cannot_vouch_for_a_socket_held_by_another_process() {
        let (mut live, _) = tmux();
        let mut proxy = meta(KIND_EXEC, 400, 1, 400, 400, 0, -1);
        proxy.comm = *b"ttx\0\0\0\0\0\0\0\0\0\0\0\0\0";
        live.meta(&proxy);
        live.meta(&meta(KIND_EXEC, 402, 400, 402, 400, 0, -1));
        let verified = |p| p == 400 || p == 300;
        let mut s = Sockets::default();
        s.add(300, 1);
        s.add(402, 2);
        s.peer.insert(2, 1);
        assert!(live.socket_relayed(0xb, &s, &verified));

        let mut direct = Sockets::default();
        direct.add(300, 1);
        direct.add(400, 2);
        direct.peer.insert(2, 1);
        assert!(!live.socket_relayed(0xb, &direct, &verified));
        direct.add(999, 2);
        assert!(live.socket_relayed(0xb, &direct, &verified));
    }

    #[test]
    fn only_the_terminals_own_detachable_proxy_can_vouch_for_its_clients() {
        let (mut live, mut s) = tmux();
        let mut proxy = meta(KIND_EXEC, 400, 1, 400, 400, 0, -1);
        proxy.comm = *b"ttx\0\0\0\0\0\0\0\0\0\0\0\0\0";
        live.meta(&proxy);
        let both = |p| p == 400 || p == 300;
        assert!(!live.socket_relayed(0xb, &s, &both));
        assert!(live.socket_relayed(0xb, &s, &|p| p == 400));
        assert!(live.socket_relayed(0xb, &s, &|p| p == 300));

        // Every client of a shared socket needs to be a ttx client.
        s.add(110, 1);
        assert!(live.socket_relayed(0xb, &s, &both));
        assert!(!live.socket_relayed(0xb, &s, &|_| true));
        proxy.sid = 101;
        live.meta(&proxy);
        assert!(live.socket_relayed(0xb, &s, &|_| true));
    }

    #[test]
    fn listing_limits_apply_after_omitting_exited_and_unresolved_commands() {
        use crate::server::run_activity::{Member, RunKey, Shared, join};
        let shared = Shared::default();
        let run = RunKey {
            uid: 1000,
            id: ttx_id::Id::from_u128(123),
        };
        let mut live = Live::default();
        {
            let mut state = shared.lock().unwrap();
            state.open.insert(run, 9);
            for pid in (1..=300).rev() {
                live.meta(&meta(KIND_EXEC, pid, 999, 999, 999, 0, -1));
                let image = if pid == 2 {
                    Image::Unknown
                } else {
                    Image::Exec(1)
                };
                state.members.insert(
                    pid,
                    Member {
                        run,
                        image,
                        last: u64::from(pid != 3),
                        preview: Some(format!("cmd-{pid}").into()),
                    },
                );
            }
        }
        live.held
            .push_back(meta(KIND_EXIT, 1, 999, 999, 999, 0, -1));
        let found = vec![crate::mute::Launcher {
            run,
            key: "runs/1000/example".into(),
            pid: 999,
            comm: "launch".into(),
            start_ticks: 7,
        }];
        let (row, _) = join(&shared, &live, found, true).pop().unwrap();
        assert_eq!(row.preview_by_pid.len(), 32);
        assert_eq!(row.preview_by_pid[&3], "cmd-3");
        assert!(row.preview_by_pid.keys().all(|p| (3..=34).contains(p)));
        let listed: Vec<_> = row.commands.iter().map(|p| p.pid).collect();
        assert_eq!(listed, (3..=258).collect::<Vec<_>>());
        assert_eq!(row.output_by_pid_unix_ns.len(), 255);
        assert!(
            row.output_by_pid_unix_ns
                .keys()
                .all(|pid| (4..=258).contains(pid))
        );
    }

    #[test]
    fn a_run_listing_binds_activity_only_to_current_processes() {
        use crate::mute::Launcher;
        use crate::server::run_activity::{Member, RunKey, Shared, join, verify_launchers};
        use ttx_id::Id;

        let list = |shared: &Shared, live: &Live, found| {
            verify_launchers(join(shared, live, found, false), |_| Some(17))
        };
        let shared = Shared::default();
        let run = RunKey {
            uid: 1000,
            id: Id::from_u128(1),
        };
        let launcher = RunKey {
            uid: 1000,
            id: Id::from_u128(2),
        };
        let found = || {
            vec![Launcher {
                start_ticks: 17,
                key: format!("runs/1000/{}", run.id),
                run,
                pid: 500,
                comm: "launcher".into(),
            }]
        };
        let member = |run, last| Member {
            run,
            last,
            image: Image::Exec(1),
            preview: Some("withheld".into()),
        };
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 500, 1, 500, 500, 0, -1));
        live.meta(&meta(KIND_EXEC, 501, 500, 500, 500, 0, -1));
        {
            let mut state = shared.lock().unwrap();
            state.open.extend([(run, 9), (launcher, 12)]);
            state
                .members
                .extend([(500, member(launcher, 12)), (501, member(run, 7))]);
        }
        let row = list(&shared, &live, found()).pop().unwrap();
        assert_eq!(row.last_output_unix_ns, 9);
        assert_eq!(row.output_by_pid_unix_ns, [(500, 12), (501, 7)].into());
        assert_eq!(row.commands.len(), 1);
        assert!(row.preview_by_pid.is_empty());

        // The new exec can already be in the live model while its ARG
        // record is still outside the last snapshot.
        let mut newer = meta(KIND_EXEC, 501, 500, 500, 500, 0, -1);
        newer.ts_ns = 2;
        live.meta(&newer);
        assert!(list(&shared, &live, found())[0].commands.is_empty());
        // Conversely, newer arguments can arrive before the model sees
        // the old exit or the next exec. Neither direction can use bare PID.
        shared.lock().unwrap().members.get_mut(&501).unwrap().image = Image::Exec(3);
        assert!(list(&shared, &live, found())[0].commands.is_empty());
        newer.ts_ns = 3;
        live.meta(&newer);
        assert_eq!(list(&shared, &live, found())[0].commands.len(), 1);

        // Even matching rows may have a queued exit.
        let exit = meta(KIND_EXIT, 501, 500, 500, 500, 0, -1);
        live.held.push_back(exit);
        let row = list(&shared, &live, found()).pop().unwrap();
        assert!(row.commands.is_empty());
        assert_eq!(row.output_by_pid_unix_ns, [(500, 12)].into());
        live.held.clear();
        live.meta(&exit);

        // Reassign the launcher and child during the filesystem checks.
        let stale = found();
        {
            let mut state = shared.lock().unwrap();
            let other = RunKey { uid: 1001, ..run };
            state.open.insert(other, 19);
            state
                .members
                .extend([(500, member(other, 19)), (501, member(other, 18))]);
            assert_eq!(state.keys(Some(1001)), [other]);
        }
        live.meta(&meta(KIND_EXEC, 501, 1, 501, 501, 0, -1));
        let row = list(&shared, &live, stale).pop().unwrap();
        assert_eq!(row.last_output_unix_ns, 9);
        assert!(row.commands.is_empty());
        assert!(row.output_by_pid_unix_ns.is_empty());
        shared.lock().unwrap().open.remove(&run);
        assert!(list(&shared, &live, found()).is_empty());
    }

    #[test]
    fn taking_a_private_terminal_withholds_the_command_even_while_queued() {
        use crate::mute::Launcher;
        use crate::server::run_activity::{Member, RunKey, Shared, join};
        let mut live = Live::default();
        let run = RunKey {
            uid: 42,
            id: Id::from_u128(1),
        };
        let activity = Shared::default();
        activity.lock().unwrap().open.insert(run, 9);
        activity.lock().unwrap().members.insert(
            7,
            Member {
                run,
                image: Image::Exec(1),
                last: 9,
                preview: Some("withheld".into()),
            },
        );
        let listed = |live: &Live| {
            join(
                &activity,
                live,
                vec![Launcher {
                    run,
                    key: "runs/42/example".into(),
                    pid: 1,
                    comm: "launcher".into(),
                    start_ticks: 5,
                }],
                true,
            )
            .pop()
            .unwrap()
            .0
        };
        live.meta(&meta(KIND_EXEC, 7, 1, 7, 7, 0, -1));
        assert_eq!(listed(&live).commands.len(), 1);
        let mut private = meta(ttx_bpf_event::KIND_CTTY, 7, 1, 7, 7, 12, 3);
        private.ret = 1;
        live.held.push_back(private);
        assert!(listed(&live).commands.is_empty());
        live.held.clear();
        live.meta(&private);
        let row = listed(&live);
        assert!(row.commands.is_empty());
        assert!(row.output_by_pid_unix_ns.is_empty());
        assert!(row.preview_by_pid.is_empty());
        assert_eq!(row.last_output_unix_ns, 9);
    }
}
