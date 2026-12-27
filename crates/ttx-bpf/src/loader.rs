//! Load the observed-capture eBPF object, attach the validated hook set, and
//! expose the ring buffers and counters.
//!
//! Field offsets, variable read widths and PTY codes are resolved from BTF
//! and patched into the object's read-only globals before load. Two ways
//! to get a [`Capture`]:
//!
//! - [`Capture::attach`] loads and attaches fresh. With a pin directory on
//!   bpffs it pins every map and link there, so the programs and rings
//!   outlive the process (E3): a daemon restart loses nothing the ring held.
//! - [`Capture::open`] takes over a pinned set without loading anything.
//!
//! [`Capture::unload`] removes the pins, which detaches the programs once
//! no process holds them. [`object_id`] fingerprints an object so a restart
//! can tell whether the pinned programs came from the same build; the
//! caller records it outside bpffs, which holds only BPF objects.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, Map, MapData, MapError, MapInfo, PerCpuArray};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{Program, ProgramError};
use aya::{Btf as AyaBtf, Ebpf};
use rsl_ebpf::globals::{Conflict, Globals};
use rsl_ebpf::image::{self, Image, Inventory};
use rsl_ebpf::loader::{RingMap, TakeError, take};
use rsl_ebpf::maps::{Capacity, Mismatch, Spec};
use rsl_ebpf::program::Hook;

use crate::btf::{BtfError, VMLINUX_BTF};
use layout::KernelBtf;

mod coverage;
pub mod ends;
mod hooks;
mod layout;
pub mod live;

pub use coverage::Coverage;
pub use layout::CaptureLayout;

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("resolving kernel field layouts from BTF")]
    Btf(#[from] BtfError),
    #[error("reading kernel BTF for the loader")]
    KernelBtf(#[source] aya::BtfError),
    #[error("incompatible live capture: {0}")]
    Live(&'static str),
    #[error(transparent)]
    Global(#[from] Conflict<'static>),
    #[error(transparent)]
    Image(#[from] image::Error),
    #[error("loading the eBPF object")]
    Ebpf(#[from] aya::EbpfError),
    #[error("program {0} missing from the object")]
    MissingProgram(&'static str),
    #[error("program {0}")]
    Program(&'static str, #[source] ProgramError),
    #[error("map {0} missing from the object")]
    MissingMap(&'static str),
    #[error("map {0} has an unexpected type")]
    WrongMapType(&'static str),
    #[error("rings {0} and {1} refer to the same kernel map")]
    RingAlias(&'static str, &'static str),
    #[error("the pin for {0} refers to a map with a different name")]
    WrongMapName(&'static str),
    #[error("invalid capture level in the kernel: {0}")]
    InvalidLevel(u64),
    #[error("map {0}")]
    Map(&'static str, #[source] aya::maps::MapError),
    #[error("polling capture ring {0}")]
    Poll(&'static str, #[source] io::Error),
    #[error("pinning {0}")]
    Pin(PathBuf, #[source] aya::pin::PinError),
    #[error("link for program {0}")]
    Link(&'static str, #[source] aya::programs::links::LinkError),
    #[error("pin directory {0}")]
    PinDir(PathBuf, #[source] io::Error),
    #[error("root's rules name {0} files; the kernel's table holds at most {RULE_FILES_MAX}")]
    RulesFull(usize),
}

impl From<TakeError<'static>> for LoadError {
    fn from(error: TakeError<'static>) -> Self {
        match error {
            TakeError::Missing(name) => Self::MissingMap(name),
            TakeError::Invalid(name, cause) => Self::Map(name, cause),
        }
    }
}

/// Read-only globals in the eBPF object and the kernel struct member whose
/// byte offset each one carries: `(global, struct, member)`.
pub const OFFSETS: [(&str, &str, &str); 31] = [
    ("OFF_TTY_INDEX", "tty_struct", "index"),
    ("OFF_TTY_DRIVER", "tty_struct", "driver"),
    ("OFF_DRV_SUBTYPE", "tty_driver", "subtype"),
    ("OFF_DRV_TYPE", "tty_driver", "type"),
    ("OFF_TTY_LINK", "tty_struct", "link"),
    ("OFF_TTY_TERMIOS", "tty_struct", "termios"),
    ("OFF_TTY_WINSIZE", "tty_struct", "winsize"),
    ("OFF_TERMIOS_LFLAG", "ktermios", "c_lflag"),
    ("OFF_TASK_REAL_PARENT", "task_struct", "real_parent"),
    ("OFF_TASK_TGID", "task_struct", "tgid"),
    ("OFF_TASK_PID", "task_struct", "pid"),
    ("OFF_TASK_START_BOOTTIME", "task_struct", "start_boottime"),
    ("OFF_TASK_GROUP_LEADER", "task_struct", "group_leader"),
    ("OFF_TASK_FLAGS", "task_struct", "flags"),
    ("OFF_TASK_MM", "task_struct", "mm"),
    ("OFF_MM_ARG_START", "mm_struct", "arg_start"),
    ("OFF_MM_ARG_END", "mm_struct", "arg_end"),
    ("OFF_MM_EXE_FILE", "mm_struct", "exe_file"),
    ("OFF_TASK_SIGNAL", "task_struct", "signal"),
    ("OFF_TASK_EXIT_CODE", "task_struct", "exit_code"),
    ("OFF_TASK_COMM", "task_struct", "comm"),
    ("OFF_TASK_EXEC_ID", "task_struct", "self_exec_id"),
    ("OFF_TASK_REAL_CRED", "task_struct", "real_cred"),
    ("OFF_CRED_UID", "cred", "uid"),
    ("OFF_CRED_GID", "cred", "gid"),
    ("OFF_SIG_FLAGS", "signal_struct", "flags"),
    ("OFF_SIG_EXIT_CODE", "signal_struct", "group_exit_code"),
    ("OFF_SIG_PIDS", "signal_struct", "pids"),
    ("OFF_SIG_TTY", "signal_struct", "tty"),
    ("OFF_PID_NUMBERS", "pid", "numbers"),
    ("OFF_UPID_NR", "upid", "nr"),
];
/// Where a command's descriptors point: optional as a set, since the object reads none of
/// them while `OFF_TASK_FILES` is left at 0.
const STDIO_OFFSETS: [(&str, &str, &str); 12] = [
    ("OFF_TASK_FILES", "task_struct", "files"),
    ("OFF_FILES_FDT", "files_struct", "fdt"),
    ("OFF_FDT_MAX", "fdtable", "max_fds"),
    ("OFF_FDT_FD", "fdtable", "fd"),
    ("OFF_FILE_INODE", "file", "f_inode"),
    ("OFF_FILE_FLAGS", "file", "f_flags"),
    ("OFF_FILE_POS", "file", "f_pos"),
    ("OFF_INODE_MODE", "inode", "i_mode"),
    ("OFF_INODE_SB", "inode", "i_sb"),
    ("OFF_INODE_INO", "inode", "i_ino"),
    ("OFF_INODE_SIZE", "inode", "i_size"),
    ("OFF_SB_MAGIC", "super_block", "s_magic"),
];

/// What a splice leaves in a pipe: optional as a set, with the sizes and kernel addresses
/// [`splice_globals`] adds.
const SPLICE_OFFSETS: [(&str, &str, &str); 9] = [
    ("OFF_FILE_PRIVATE", "file", "private_data"),
    ("OFF_TASK_SPLICE_PIPE", "task_struct", "splice_pipe"),
    ("OFF_PIPE_HEAD", "pipe_inode_info", "head"),
    ("OFF_PIPE_TAIL", "pipe_inode_info", "tail"),
    ("OFF_PIPE_RING", "pipe_inode_info", "ring_size"),
    ("OFF_PIPE_BUFS", "pipe_inode_info", "bufs"),
    ("OFF_PBUF_PAGE", "pipe_buffer", "page"),
    ("OFF_PBUF_OFFSET", "pipe_buffer", "offset"),
    ("OFF_PBUF_LEN", "pipe_buffer", "len"),
];

/// What a rule's file is to the kernel beside its inode number: needed, with the stdio set,
/// for any rule to hold a process.
const RULE_OFFSETS: [(&str, &str, &str); 2] = [
    ("OFF_SB_DEV", "super_block", "s_dev"),
    ("OFF_INODE_GEN", "inode", "i_generation"),
];

/// One file root's rules name, as the kernel matches it: `[device, inode]` (the superblock's
/// device as the kernel numbers it, major << 20 | minor) and `[bits, generation, whether the
/// generation is known]`.
pub type RuleFile = ([u64; 2], [u32; 3]);
/// The most files the kernel's table of rules holds.
pub const RULE_FILES_MAX: usize = 1024;

/// The most processes there can be at once: the fewer of the pid space and the threads the
/// kernel allows. The task-keyed maps are sized to it, so they are never full, and no larger:
/// a hash map's buckets are allocated whole when it is made, entries or not.
fn tasks_max() -> u32 {
    let read = |name: &str| -> Option<u32> {
        fs::read_to_string(format!("/proc/sys/kernel/{name}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    // The kernel rounds the buckets up to a power of two: so is the bound, or the room is lost.
    match (read("pid_max"), read("threads-max")) {
        (Some(pids), Some(threads)) => pids.min(threads.next_power_of_two()),
        (Some(n), None) | (None, Some(n)) => n,
        (None, None) => 1 << 16,
    }
    .max(1 << 16)
}

/// Where a task's saved registers keep its system call's number and first three arguments, and
/// the native calls whose first argument is a descriptor written (write, writev, pwritev2): the
/// programs read them there. Elsewhere none is known.
struct SyscallFrame {
    nr: &'static str,

    /// Each argument's member of `pt_regs`, and its bytes into it.
    args: [(&'static str, u32); 3],

    calls: [u32; 3],
}

#[cfg(target_arch = "x86_64")]
const SYSCALL_FRAME: Option<SyscallFrame> = Some(SyscallFrame {
    nr: "orig_ax",
    args: [("di", 0), ("si", 0), ("dx", 0)],
    calls: [1, 20, 328],
});
#[cfg(target_arch = "aarch64")]
const SYSCALL_FRAME: Option<SyscallFrame> = Some(SyscallFrame {
    nr: "syscallno",
    args: [("regs", 0), ("regs", 8), ("regs", 16)],
    calls: [64, 66, 287],
});
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYSCALL_FRAME: Option<SyscallFrame> = None;

const OWNER_OFFSETS: [(&str, &str, &str); 2] = [
    ("OFF_DENTRY_INODE", "dentry", "d_inode"),
    ("OFF_INODE_UID", "inode", "i_uid"),
];

const TRACEPOINTS: [(&str, &str, &str); 2] = [
    ("on_exec", "sched", "sched_process_exec"),
    ("on_exit", "sched", "sched_process_exit"),
];
/// The second programs at a process's exec and exit, in the order of [`TRACEPOINTS`]. The kernel
/// skips the two kinds for different reasons, so one that skips both is rare.
const LIFETIMES_AGAIN: [(&str, &str); 2] = [
    ("on_exec_again", "sched_process_exec"),
    ("on_exit_again", "sched_process_exit"),
];
const FENTRIES: [(&str, &str); 3] = [
    ("on_pty_write", "pty_write"),
    ("on_release", "release_tty"),
    ("on_ctty", "__proc_set_tty"),
];
const FEXITS: [(&str, &str); 3] = [
    ("on_ksys_write_ret", "ksys_write"),
    ("on_do_writev_ret", "do_writev"),
    ("on_jobctrl", "tty_jobctrl_ioctl"),
];
const MAPS: [&str; 3] = ["BYTES", "META", "STATS"];
/// Pinned too, but not part of a complete set: a set pinned by a build
/// from before untracking existed is still drained and replaced properly.
const UNTRACKED_MAP: &str = "UNTRACKED";
const OWNERS_MAP: &str = "PTY_OWNERS";
const PROBE_MAP: &str = "PROBE";
/// What programs were started with. Added after the core set.
const ARGS_MAP: &str = "ARGS";
/// The cgroup every login user's processes are under.
const USER_SLICE: &str = "/sys/fs/cgroup/user.slice";
/// What is recorded: the kernel's part of it, set while the programs run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Only `ttx shell` sessions, which record themselves: the recording hooks are detached.
    Shells = 0,
    /// Every terminal's output.
    Ptys = 1,
    /// That, and what commands without a terminal in login users' sessions are started with
    /// and write.
    Pipes = 2,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Shells => "shells",
            Level::Ptys => "ptys",
            Level::Pipes => "pipes",
        }
    }

    pub fn parse(name: &str) -> Option<Level> {
        [Level::Shells, Level::Ptys, Level::Pipes]
            .into_iter()
            .find(|l| l.name() == name)
    }
}

/// The level the programs start at when they are next loaded.
static START: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(Level::Ptys as u8);

/// Have the programs loaded from here on start at `level`.
pub fn start_at(level: Level) {
    START.store(level as u8, std::sync::atomic::Ordering::Relaxed);
}

/// The level the programs start at when they are next loaded.
pub fn starts_at() -> Level {
    match START.load(std::sync::atomic::Ordering::Relaxed) {
        0 => Level::Shells,
        2 => Level::Pipes,
        _ => Level::Ptys,
    }
}

/// The cgroup id the programs read arguments beneath: 0 where there is no such slice. A
/// cgroup's id is its directory's inode number. Fixed in the programs when they are loaded,
/// so a daemon taking over a pinned set compares it with the one that set was loaded with.
pub fn user_slice_id() -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(USER_SLICE).map_or(0, |meta| meta.ino())
}

/// The level, as the programs read it. Pinned with the set, so a daemon taking it over can set it.
const SETTINGS_MAP: &str = "SETTINGS";
const LIVE_MAP: &str = "OUT_LIVE";
const WRITES: [&str; 2] = ["on_ksys_write_ret", "on_do_writev_ret"];
/// The second programs at a command's write, in the order of [`WRITES`]: return probes, attached
/// with them where the kernel has such probes.
const WRITES_AGAIN: [(&str, &str); 2] = [
    ("on_write_again", "vfs_write"),
    ("on_writev_again", "do_writev"),
];

/// The pin a write program is attached again from.
fn write_program(dir: &Path, name: &str) -> PathBuf {
    match name {
        _ if name == WRITES_AGAIN[0].0 => live::table(dir, "on_pty_write"),
        _ if name == WRITES_AGAIN[1].0 => live::table(dir, "on_pty_output"),
        _ => dir.join(format!("prog-{name}")),
    }
}
/// What records, by program: detached at [`Level::Shells`] and attached again above it. The
/// rest keep private and dark processes marked, and terminals' owners known, whatever the
/// level, so a level raised again finds them right.
/// Exec and exit stay attached so terminal-rule lifetimes are continuous while resuming.
/// Neither sends events at a steady [`Level::Shells`]. The daemon keeps
/// the verified programs while their links are detached. A pinned takeover
/// independently controls the two write links by their program pins.
const PTY: (&str, &str) = ("on_pty_write", OUTPUT_HOOK.0);
/// The processes of private terminals' trees: kept wherever the untracked set is.
const PRIVATE_TASKS_MAP: &str = "PRIVATE_TASKS";
/// The processes begun under dark terminals: kept with it too.
const DARK_TASKS_MAP: &str = "DARK_TASKS";
/// Root's rules by program file, and the processes they hold: kept with the dark set.
pub const RULE_FILES_MAP: &str = "RULE_FILES";
const RULE_TASKS_MAP: &str = "RULE_TASKS";
/// A privacy mark failed. Preserve the stop across pinned replacements.
const PRIVACY_STOP_MAP: &str = "PRIVACY_STOP";
/// What recorded commands write. Added after the core set.
const OUT_MAP: &str = "OUT";
/// Mark a private tree's new children, and unmark a process when it is reaped. Added after
/// the core set, like the hooks below.
const TASK_HOOKS: [(&str, &str); 3] = [
    ("on_new_task", "wake_up_new_task"),
    ("on_task_reaped", "release_task"),
    NEW_TASK_AGAIN,
];
/// The second program at a process's making, for those the kernel skips the first at.
const NEW_TASK_AGAIN: (&str, &str) = ("on_new_task_again", "wake_up_new_task");
/// The pin of its link: see [`OUTPUT_AGAIN_PIN`].
const NEW_TASK_AGAIN_PIN: &str = "link-on_ksys_write";
/// Mark a process at its exec a second time, for those the kernel skips `on_exec` at.
const EXEC_MARKS: (&str, &str) = ("on_exec_marks", "begin_new_exec");
/// The pin of its link: see [`OUTPUT_AGAIN_PIN`].
const EXEC_MARKS_PIN: &str = "FDS";
const OWNER_HOOK: (&str, &str) = ("on_pty_owner", "devpts_pty_new");
/// What recorded commands splice, `sendfile` or `copy_file_range` to their output: attached
/// when output is recorded and the kernel has them, else those bytes are not kept.
/// Each an entry and its exit, the exit attached first: an entry without its exit would
/// leave its mark behind.
const SPLICE_HOOKS: [(&str, &str, &str); 4] = [
    ("on_splice_read_entry", "on_splice_read", "do_splice_read"),
    (
        "on_vfs_splice_read_entry",
        "on_vfs_splice_read",
        "vfs_splice_read",
    ),
    (
        "on_splice_direct",
        "on_splice_direct_ret",
        "do_splice_direct",
    ),
    (
        "on_splice_range",
        "on_splice_range_ret",
        "splice_file_range",
    ),
];
const OUTPUT_HOOK: (&str, &str) = ("on_pty_output", "pty_write");
/// The second program at that exit, for the writes the kernel skips the first at.
const OUTPUT_AGAIN: (&str, &str) = ("on_pty_output_again", "pty_write");
/// The pin of its link. Builds from before 2026-11-27 had something of their own under this name,
/// [`NEW_TASK_AGAIN_PIN`] and [`EXEC_MARKS_PIN`], and every later one removes all three with the
/// set: so one put back takes the hook with it instead of leaving it attached for good.
///
/// The hooks added after these have the names of a live upgrade's tables ([`live::table`]), which
/// every build since 2026-12-16 removes with its set. A set with such tables is without those
/// hooks ([`live::installed`]).
const OUTPUT_AGAIN_PIN: &str = "link-on_do_writev";

/// Every program name, for link pins.
fn programs() -> impl Iterator<Item = &'static str> {
    TRACEPOINTS
        .iter()
        .map(|(p, _, _)| *p)
        .chain(FENTRIES.iter().map(|(p, _)| *p))
        .chain(FEXITS.iter().map(|(p, _)| *p))
}

fn link_pin(dir: &Path, prog: &str) -> PathBuf {
    match prog {
        _ if prog == OUTPUT_AGAIN.0 => dir.join(OUTPUT_AGAIN_PIN),
        _ if prog == NEW_TASK_AGAIN.0 => dir.join(NEW_TASK_AGAIN_PIN),
        _ if prog == EXEC_MARKS.0 => dir.join(EXEC_MARKS_PIN),
        _ if prog == LIFETIMES_AGAIN[0].0 => live::table(dir, "on_jobctrl"),
        _ if prog == LIFETIMES_AGAIN[1].0 => live::table(dir, "on_exit"),
        _ if prog == WRITES_AGAIN[0].0 => live::table(dir, "on_ksys_write_ret"),
        _ if prog == WRITES_AGAIN[1].0 => live::table(dir, "on_do_writev_ret"),
        _ => dir.join(format!("link-{prog}")),
    }
}

/// An absent policy clears the map. A configured policy must be enforceable
/// even if none of its paths currently resolves to a file.
fn checked_rules(reads_files: bool, policy: Option<&[RuleFile]>) -> Result<&[RuleFile], LoadError> {
    let Some(files) = policy else { return Ok(&[]) };
    if !reads_files {
        return Err(BtfError::Layout("cannot verify file rule layout".into(), None).into());
    }
    if files.len() > RULE_FILES_MAX {
        return Err(LoadError::RulesFull(files.len()));
    }
    Ok(files)
}

/// Write the kernel's table of rules to hold `files` alone. Stale entries go first, so the table
/// never holds more than the cap. Report enumeration and removal failures,
/// and make a best effort to clear a partially written set on insertion failure.
fn fill_rules(
    map: &mut HashMap<MapData, [u64; 2], [u32; 3]>,
    files: &[RuleFile],
) -> Result<(), LoadError> {
    let keys = map
        .keys()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| LoadError::Map(RULE_FILES_MAP, e))?;
    for key in keys {
        if !files.iter().any(|(f, _)| *f == key) {
            map.remove(&key)
                .map_err(|e| LoadError::Map(RULE_FILES_MAP, e))?;
        }
    }
    let written = files
        .iter()
        .try_for_each(|(key, rule)| map.insert(key, rule, 0));
    if let Err(e) = written {
        let all: Vec<[u64; 2]> = map.keys().filter_map(Result::ok).collect();
        for key in all {
            let _ = map.remove(&key);
        }
        return Err(LoadError::Map(RULE_FILES_MAP, e));
    }
    Ok(())
}

/// FNV-1a fingerprint of an object, for a restart to tell whether the
/// pinned programs came from this build.
pub fn object_id(object: &[u8]) -> u64 {
    object.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A running capture: the loaded programs plus the drained maps.
pub struct Capture {
    /// Held only when this process loaded the object; pinned sets need no
    /// owner.
    _ebpf: Option<Ebpf>,
    _dispatch_maps: Vec<Map>,
    bytes: RingMap,
    meta: RingMap,
    args: Option<RingMap>,
    out: Option<RingMap>,
    ends: Option<ends::Ends>,
    dark: Option<HashMap<MapData, u32, u8>>,
    /// Root's rules, by each program file's device and inode number.
    rules: Option<HashMap<MapData, [u64; 2], [u32; 3]>>,
    /// A pinned table can be emptied even when BTF cannot prove the
    /// installed programs can read the files named in it.
    reads_files: bool,
    /// The processes root's rules hold, by tgid.
    rule_tasks: Option<HashMap<MapData, u32, u32>>,
    stats: PerCpuArray<MapData, u64>,
    untracked: Option<Untracked>,
    owners: Option<PtyOwners>,
    probe: Option<Probe>,
    /// The level the programs read.
    settings: Option<Array<MapData, u64>>,
    privacy_stop: Option<Array<MapData, u32>>,
    /// The budget counter and program pins share the lifetime of this object generation.
    out_live: Option<Array<MapData, u64>>,
    draining_writes: bool,
    links: hooks::Links,
    /// Available splice pairs, in entry-before-exit order.
    spliced: Vec<(&'static str, &'static str)>,
    /// The recording hooks are detached ([`Level::Shells`]).
    detached: bool,
}

/// Asks the kernel which tty object a descriptor is.
pub struct Probe(HashMap<MapData, u64, u64>);

impl Probe {
    /// The slave tty object, by the pointer capture events carry, on which
    /// the thread `asker` (its `pid_tgid` as the kernel packs it: the
    /// process id in the high half, the thread id in the low) performs
    /// `TIOCGPGRP` during `ask`. `None` if the kernel saw no such call.
    pub fn tty_seen(&mut self, asker: u64, ask: impl FnOnce()) -> Option<u64> {
        self.0.insert(asker, 0, 0).ok()?;
        ask();
        let seen = self.0.get(&asker, 0).ok();
        let _ = self.0.remove(&asker);
        seen.filter(|tty| *tty != 0)
    }
}

/// Creation UID evidence for live slave tty objects.
pub struct PtyOwners(HashMap<MapData, u64, [u64; 2]>);

impl PtyOwners {
    /// A row can predate a new owner at the same pointer after a missed release.
    pub fn observed(&self, tty_ptr: u64, first_seen_ns: u64) -> Option<u32> {
        let [created, uid] = self.0.get(&tty_ptr, 0).ok()?;
        if created >= first_seen_ns {
            return None;
        }
        u32::try_from(uid).ok()
    }
}

/// The untracked set: slave tty objects whose bytes the kernel drops.
pub struct Untracked(HashMap<MapData, u64, u8>);

impl Untracked {
    /// Never overwrite a private claim that arrived after the caller's lookup.
    pub fn insert(&mut self, tty_ptr: u64) -> Result<(), aya::maps::MapError> {
        self.0
            .insert(tty_ptr, 1, u64::from(aya_obj::generated::BPF_NOEXIST))
    }

    /// Untracked for `ttx private`: the kernel makes a terminal opened and
    /// led from it private too.
    pub fn insert_private(&mut self, tty_ptr: u64) -> Result<(), aya::maps::MapError> {
        self.0
            .insert(tty_ptr, 2, u64::from(aya_obj::generated::BPF_NOEXIST))
    }

    /// Remove a terminal's untracked entry if it is present.
    pub fn remove(&mut self, tty_ptr: u64) -> Result<(), MapError> {
        match self.0.remove(&tty_ptr) {
            Err(MapError::KeyNotFound) => Ok(()),
            Err(MapError::SyscallError(error))
                if error.io_error.kind() == io::ErrorKind::NotFound =>
            {
                Ok(())
            }
            other => other,
        }
    }

    pub fn contains(&self, tty_ptr: u64) -> bool {
        // A failed lookup must not authorize typing into a private tty.
        self.try_contains(tty_ptr).unwrap_or(true)
    }

    pub fn try_contains(&self, tty_ptr: u64) -> Result<bool, MapError> {
        Ok(self.state(tty_ptr)?.is_some())
    }

    /// A terminal that passes privacy on to its children cannot be
    /// restored as though it were merely paused.
    pub fn is_private(&self, tty_ptr: u64) -> Result<bool, MapError> {
        Ok(self.state(tty_ptr)?.is_some_and(|value| value != 1))
    }

    /// Recheck the kernel mark after marker I/O. An absent or changed
    /// entry cannot be restored on the strength of a previous lookup.
    pub fn remove_matching(&mut self, tty_ptr: u64, private: bool) -> Result<bool, MapError> {
        if self.state(tty_ptr)? != Some(if private { 2 } else { 1 }) {
            return Ok(false);
        }
        self.remove(tty_ptr)?;
        Ok(true)
    }

    fn state(&self, tty_ptr: u64) -> Result<Option<u8>, MapError> {
        match self.0.get(&tty_ptr, 0) {
            Ok(value) => Ok(Some(value)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Never restore a partial privacy mask after a failed map walk.
    pub fn all(&self) -> Result<Vec<u64>, MapError> {
        self.0.keys().collect()
    }
}

/// The ends of outputs ([`ends::Ends`]). Not part of a set with stable entry points.
const ENDS_MAP: &str = "ENDS";

/// Where the ends are pinned: under a name that every release since stable entry points removes,
/// so that a build put back leaves none of their memory behind. A set that has the ends has no
/// such table.
fn ends_pin(dir: &Path) -> PathBuf {
    live::table(dir, "on_splice_range")
}

const PINNED_MAPS: [&str; 15] = [
    "BYTES",
    "META",
    "STATS",
    UNTRACKED_MAP,
    OWNERS_MAP,
    PROBE_MAP,
    PRIVATE_TASKS_MAP,
    DARK_TASKS_MAP,
    RULE_FILES_MAP,
    RULE_TASKS_MAP,
    ARGS_MAP,
    OUT_MAP,
    LIVE_MAP,
    SETTINGS_MAP,
    PRIVACY_STOP_MAP,
];

// The replacement inherits these pins. Match the existing maps against
// the candidate before detaching the old set, even on a partial install.
const RETAINED_MAPS: [&str; 5] = [
    UNTRACKED_MAP,
    PRIVATE_TASKS_MAP,
    DARK_TASKS_MAP,
    RULE_TASKS_MAP,
    PRIVACY_STOP_MAP,
];

fn check_replacement(dir: &Path, image: &Image<'_>, dispatched: bool) -> Result<(), LoadError> {
    let mut elf = image.inventory()?;
    let extra = if dispatched {
        &live::EXTRA_MAPS[..]
    } else {
        &[ENDS_MAP][..]
    };
    for name in PINNED_MAPS.into_iter().chain(extra.iter().copied()) {
        let spec = elf.maps.get(name).ok_or(LoadError::MissingMap(name))?;
        if RETAINED_MAPS.contains(&name) {
            let path = dir.join(name);
            if pin_exists(&path)? {
                check_layout(&path, name, spec)?;
            }
        }
    }
    live::check_payload(&mut elf, dispatched)
}

/// Verify this build's map layout without mapping rings, consuming records
/// or clearing probe requests. Use only for a matching object fingerprint.
pub fn check_pinned_maps(dir: &Path, object: &[u8], dispatch: bool) -> Result<(), LoadError> {
    let mut elf = Image::parse(object)?.inventory()?;
    let extra = dispatch.then_some(live::EXTRA_MAPS).into_iter().flatten();
    for name in PINNED_MAPS.into_iter().chain(extra) {
        checked_map(&dir.join(name), name, &mut elf)?;
    }
    if !dispatch {
        checked_map(&ends_pin(dir), ENDS_MAP, &mut elf)?;
    }
    Ok(())
}

fn checked_map(pin: &Path, name: &'static str, elf: &mut Inventory) -> Result<MapInfo, LoadError> {
    let spec = elf.maps.remove(name).ok_or(LoadError::MissingMap(name))?;
    check_layout(pin, name, &spec)
}

fn check_layout(pin: &Path, name: &'static str, spec: &image::Map) -> Result<MapInfo, LoadError> {
    let info = MapInfo::from_pin(pin).map_err(|e| LoadError::Map(name, e))?;
    let expected = Spec {
        name: name.as_bytes(),
        layout: spec.layout,
    };

    // Task tables survive even cold replacement. Only new tables are
    // sized from the kernel task limits in effect at startup.
    let capacity = match name {
        PRIVATE_TASKS_MAP | DARK_TASKS_MAP | RULE_TASKS_MAP => Capacity::Existing,
        _ => Capacity::Exact,
    };
    let actual = Spec::try_from(&info).map_err(|e| LoadError::Map(name, e))?;
    expected.check(actual, capacity).map_err(|why| match why {
        Mismatch::Name => LoadError::WrongMapName(name),
        _ => LoadError::WrongMapType(name),
    })?;
    Ok(info)
}

/// Relocation and map binding only. Staging a replacement must never write
/// settings, refresh rules, consume rings or attach a second copy of a hook.
struct Loaded {
    ebpf: Ebpf,
    kbtf: AyaBtf,
    reads_files: bool,
    owner: bool,
    splice: bool,

    /// A write's second program can read the call's arguments, and tell whether the first ran.
    writes_again: bool,
}

/// Bound the read at the borrowed reader's input limit plus one byte, so
/// oversize sections fail instead of being silently truncated.
fn kernel_btf() -> Result<Vec<u8>, BtfError> {
    const LIMIT: u64 = 32 * 1024 * 1024 + 1;
    let file = fs::File::open(VMLINUX_BTF)?;
    let mut bytes = Vec::with_capacity(file.metadata()?.len().min(LIMIT) as usize);
    file.take(LIMIT).read_to_end(&mut bytes)?;
    Ok(bytes)
}

impl Loaded {
    fn new(
        object: &[u8],
        pins: Option<&Path>,
        live: bool,
        before_load: impl FnOnce(&Image<'_>) -> Result<(), LoadError>,
    ) -> Result<Self, LoadError> {
        let image = Image::parse(object)?;
        let raw = kernel_btf()?;
        let resolver = KernelBtf::parse(&raw)?;
        let layout = resolver.capture_layout()?;
        let mut globals = Globals::default();
        globals.extend(layout.reads)?;
        globals.extend(layout.required)?;

        // Tells a write whose entry the kernel skipped from the one before it. Without it the
        // programs go by the buffer and the length alone.
        let writes_at = resolver.write_counter().unwrap_or(0);
        globals.set("OFF_TASK_WRITES", writes_at)?;
        match resolver.member_offset("trace_event_raw_sched_process_exit", "group_dead") {
            Ok(offset) if offset != 0 => globals.set("OFF_EXIT_GROUP_DEAD", offset)?,
            _ => {
                // signal.live is an atomic_t with its integer counter at byte zero.
                globals.set(
                    "OFF_SIGNAL_LIVE",
                    resolver.member_offset("signal_struct", "live")?,
                )?;
            }
        }
        let owner = layout.owner.is_ok();
        if let Ok(offsets) = layout.owner {
            globals.extend(offsets)?;
        }

        // The descriptor is checked to be one of the tty written, through the task's table of
        // open files: the registers name the last call the task entered, which an io_uring
        // worker or work run at a call's exit did not make for this write.
        let frame = SYSCALL_FRAME.filter(|_| layout.stdio.is_ok()).and_then(
            |SyscallFrame { nr, args, calls }| {
                let register = |name| resolver.member_offset("pt_regs", name).ok();
                let [arg0, arg1, arg2] = args.map(|(name, into)| register(name)?.checked_add(into));
                Some((
                    register(nr).filter(|at| *at != 0)?,
                    [arg0?, arg1?, arg2?],
                    resolver.tty_file()?,
                    calls,
                ))
            },
        );
        if let Some((nr, [arg0, arg1, arg2], tty_file, [write, writev, pwritev2])) = frame {
            globals.extend(tty_file)?;
            globals.extend([
                ("OFF_REGS_NR", nr),
                ("OFF_REGS_ARG0", arg0),
                ("OFF_REGS_ARG1", arg1),
                ("OFF_REGS_ARG2", arg2),
                ("NR_WRITE", write),
                ("NR_WRITEV", writev),
                ("NR_PWRITEV2", pwritev2),
            ])?;
        }

        // The programs read a process's file through these: without them no rule can hold one.
        let reads_files = layout.rules.is_ok();
        if let Ok(offsets) = layout.rules {
            globals.extend(offsets)?;
        }
        if let Ok(offsets) = layout.stdio {
            globals.extend(offsets)?;
        }
        globals.set("USER_SLICE", user_slice_id())?;
        let splice = layout
            .splice
            .map_err(|e| e.to_string())
            .and_then(|offsets| Ok((offsets, splice_globals(&resolver)?)))
            .inspect_err(|why| eprintln!("ttxd: what commands splice is not kept: {why}"))
            .ok();
        drop(resolver);
        if let Some((offsets, g)) = &splice {
            globals.extend(*offsets)?;
            globals.set("PBUF_SIZE", g.pipe_buffer)?;
            globals.set("PAGE_STRUCT_SIZE", g.page)?;
            globals.set("PAGE_OFFSET_BASE_AT", g.direct_at)?;
            globals.set("VMEMMAP_BASE_AT", g.vmemmap_at)?;
        }

        let kbtf = AyaBtf::parse(&raw, aya::Endianness::default()).map_err(LoadError::KernelBtf)?;
        drop(raw);
        let mut loader = image.bind(&globals)?;
        loader.btf(Some(&kbtf));

        // The programs' per-task storage, which aya creates but has no userspace type for.
        loader.allow_unsupported_maps();
        let tasks = tasks_max();
        for map in [PRIVATE_TASKS_MAP, DARK_TASKS_MAP, RULE_TASKS_MAP] {
            loader.map_max_entries(map, tasks);
        }
        if let Some(dir) = pins {
            fs::create_dir_all(dir).map_err(|e| LoadError::PinDir(dir.to_path_buf(), e))?;
            for name in PINNED_MAPS {
                loader.map_pin_path(name, dir.join(name));
            }
            if live {
                for name in live::EXTRA_MAPS {
                    loader.map_pin_path(name, dir.join(name));
                }
            } else {
                loader.map_pin_path(ENDS_MAP, ends_pin(dir));
            }
        }
        if live {
            // Never offered: two builds of such a set run side by side, each with its own.
            loader.map_max_entries(ENDS_MAP, 1);
        }

        // Only a cold replacement retires old pins. Finish all layout
        // and binding checks while their programs are still running.
        before_load(&image)?;
        drop(image);
        Ok(Self {
            ebpf: loader.load()?,
            kbtf,
            reads_files,
            owner,
            splice: splice.is_some(),
            writes_again: frame.is_some() && writes_at != 0,
        })
    }
}

enum Reopen {
    Drain,
    Takeover { reads_files: bool },
}

impl Reopen {
    fn takeover(raw: Result<Vec<u8>, BtfError>) -> Self {
        // The pin exists even if the object could not bind the optional
        // descriptor and inode fields. Pins cannot outlive this kernel.
        // Apply the same checks as a fresh load. If the proof is missing,
        // keep the stop map available so nonempty policy fails closed.
        let reads_files = raw
            .and_then(|raw| CaptureLayout::resolve(&raw)?.rules)
            .inspect_err(|e| eprintln!("ttxd: cannot verify pinned file rules: {e}"))
            .is_ok();
        Self::Takeover { reads_files }
    }
}

impl Capture {
    /// Loads `object`, patches the BTF-resolved offsets, attaches every
    /// hook, and takes the ring buffers and counters. With `pins`, every map
    /// and link is pinned under that bpffs directory (created if needed);
    /// maps already pinned there are reused rather than recreated. `object` is the compiled eBPF
    /// ELF (`ttx-bpf-object` embeds it).
    pub fn attach(object: &[u8], pins: Option<&Path>) -> Result<Capture, LoadError> {
        Self::attach_with_policy(object, pins, None)
    }

    /// [`attach`](Self::attach), with root's rules in the kernel's table before any program
    /// is attached. An empty list means no configured policy. Use
    /// [`Self::attach_with_policy`] when paths can be unresolved.
    pub fn attach_with_rules(
        object: &[u8],
        pins: Option<&Path>,
        rules: &[RuleFile],
    ) -> Result<Capture, LoadError> {
        Self::attach_with_policy(object, pins, (!rules.is_empty()).then_some(rules))
    }

    /// Attach with a policy resolved before the first hook. Pass `None` only
    /// if no rules were configured. `Some(&[])` still requires kernel support.
    pub fn attach_with_policy(
        object: &[u8],
        pins: Option<&Path>,
        policy: Option<&[RuleFile]>,
    ) -> Result<Capture, LoadError> {
        Self::install(object, pins, policy, None, |_| Ok(()))
    }

    fn install(
        object: &[u8],
        pins: Option<&Path>,
        policy: Option<&[RuleFile]>,
        dispatcher: Option<&[u8]>,
        before_load: impl FnOnce(&Image<'_>) -> Result<(), LoadError>,
    ) -> Result<Capture, LoadError> {
        let globals = Globals::default();
        let front = if let Some(bytes) = dispatcher {
            let image = Image::parse(bytes)?;
            live::dispatcher_inventory(&image)?;
            Some(image.bind(&globals)?)
        } else {
            None
        };
        let mut loaded = Loaded::new(object, pins, dispatcher.is_some(), before_load)?;
        let dispatch_maps = if let (Some(dir), Some(front)) = (pins, front) {
            live::install(&mut loaded, dir, front)?
        } else {
            Vec::new()
        };
        let Loaded {
            mut ebpf,
            kbtf,
            reads_files,
            owner,
            splice,
            writes_again,
        } = loaded;
        let bytes = byte_ring(take_map(&mut ebpf, "BYTES")?)?;
        let meta = take(&mut ebpf, "META")?;
        let args = take(&mut ebpf, ARGS_MAP)?;
        let out = take(&mut ebpf, OUT_MAP)?;
        distinct_rings(&bytes, &meta, Some(&args), Some(&out))?;
        let mut settings: Array<MapData, u64> = take(&mut ebpf, SETTINGS_MAP)?;
        let mut privacy_stop: Array<MapData, u32> = take(&mut ebpf, PRIVACY_STOP_MAP)?;

        // Latch the stop before attaching any hook if this policy cannot
        // be enforced. When the daemon reapplies it, it reports the cause.
        let mut rule_map: HashMap<MapData, [u64; 2], [u32; 3]> = take(&mut ebpf, RULE_FILES_MAP)?;
        if checked_rules(reads_files, policy)
            .and_then(|files| fill_rules(&mut rule_map, files))
            .is_err()
        {
            privacy_stop
                .set(0, 1, 0)
                .map_err(|e| LoadError::Map(PRIVACY_STOP_MAP, e))?;
        }
        let level = starts_at();
        settings
            .set(0, level as u64, 0)
            .map_err(|e| LoadError::Map(SETTINGS_MAP, e))?;

        let mut links = hooks::Links::new(pins);
        for (name, category, event) in TRACEPOINTS {
            links.load(&mut ebpf, name, Hook::TracePoint { category, event })?;
        }

        // Before the entry of the same write: one with no exit yet would be counted as lost.
        for hook in [OUTPUT_AGAIN, OUTPUT_HOOK, EXEC_MARKS] {
            links.load_exit(&mut ebpf, &kbtf, hook)?;
        }
        for hook in FENTRIES.into_iter().chain(TASK_HOOKS) {
            links.load_entry(&mut ebpf, &kbtf, hook)?;
        }
        for hook in FEXITS {
            links.load_exit(&mut ebpf, &kbtf, hook)?;
        }
        // A set with stable entry points goes without: its tables have the pins' names.
        if dispatcher.is_none() {
            for (name, event) in LIFETIMES_AGAIN {
                links.load(&mut ebpf, name, Hook::BtfTracePoint(event, &kbtf))?;
            }
            if writes_again {
                links.load_writes_again(&mut ebpf);
            }
        }
        let mut spliced = Vec::new();
        if splice {
            // Best effort: without them spliced bytes are not kept, and nothing else changes.
            for (entry, exit, func) in SPLICE_HOOKS {
                if dispatcher.is_some()
                    && pins.is_some_and(|dir| {
                        !live::table(dir, entry).exists() || !live::table(dir, exit).exists()
                    })
                {
                    continue;
                }
                let attached = match links.load_exit(&mut ebpf, &kbtf, (exit, func)) {
                    Ok(()) => {
                        let attached = links.load_entry(&mut ebpf, &kbtf, (entry, func));
                        if attached.is_err() {
                            links.detach(exit)?;
                            unload(&mut ebpf, exit)?;
                            unload_if_loaded(&mut ebpf, entry)?;
                        }
                        attached
                    }
                    Err(error) => {
                        unload_if_loaded(&mut ebpf, exit)?;
                        Err(error)
                    }
                };
                match attached {
                    Ok(()) => spliced.push((entry, exit)),
                    Err(e) => {
                        eprintln!("ttxd: what commands splice through {func} is not kept: {e}")
                    }
                }
            }
        }
        let owner_available = owner
            && (dispatcher.is_none()
                || pins.is_some_and(|dir| live::table(dir, OWNER_HOOK.0).exists()))
            && links.load_exit(&mut ebpf, &kbtf, OWNER_HOOK).is_ok();
        if let (Some(dir), Some(_)) = (pins, dispatcher) {
            live::initialize(dir, object_id(object))?;
        }
        let dark = take(&mut ebpf, DARK_TASKS_MAP)?;
        let rule_tasks = take(&mut ebpf, RULE_TASKS_MAP)?;
        let stats = take(&mut ebpf, "STATS")?;
        let untracked = take(&mut ebpf, "UNTRACKED")?;
        let owners = take(&mut ebpf, OWNERS_MAP)?;
        let probe = take(&mut ebpf, PROBE_MAP).ok();

        let ends = if dispatcher.is_none() {
            offer_ends(take_map(&mut ebpf, ENDS_MAP)?)
        } else {
            None
        };
        let out_live = take(&mut ebpf, LIVE_MAP)?;
        let mut capture = Capture {
            out_live: Some(out_live),
            draining_writes: false,
            _ebpf: Some(ebpf),
            _dispatch_maps: dispatch_maps,
            bytes,
            meta,
            args: Some(args),
            out: Some(out),
            ends,
            dark: Some(dark),
            rules: Some(rule_map),
            reads_files,
            rule_tasks: Some(rule_tasks),
            stats,
            untracked: Some(Untracked(untracked)),
            owners: owner_available.then_some(PtyOwners(owners)),
            probe: probe.map(Probe),
            settings: Some(settings),
            privacy_stop: Some(privacy_stop),
            links,
            spliced,
            detached: false,
        };
        if level != Level::Pipes
            && let Err(e) = capture.set_level(level)
        {
            // The map says it: what is still attached records nothing.
            eprintln!("ttxd: detach the recording hooks: {e}");
        }
        Ok(capture)
    }

    /// Whether the recording hooks are detached.
    pub fn detached(&self) -> bool {
        self.detached
    }

    /// Set what is recorded, while the programs run. Between [`Level::Ptys`] and
    /// [`Level::Pipes`] it is one value the programs read; at [`Level::Shells`] the recording
    /// hooks are detached as well, and attached again on the way back up. Programs taken over
    /// from an earlier start keep their lifecycle hooks. Write links can be shed independently. Returns
    /// whether the recording hooks are now detached.
    pub fn set_level(&mut self, level: Level) -> Result<bool, LoadError> {
        let result = self.switch_level(level);
        if result.is_err()
            && let Ok(actual) = self.configured_level()
        {
            // A failed raise may have attached only one of the two write
            // links. Retire it once any older writers have drained.
            self.draining_writes = actual != Level::Pipes && self.out_live.is_some();
            if actual == Level::Shells && level != Level::Shells {
                if let Err(error) = self.recording_hooks(Level::Shells, Instant::now()) {
                    eprintln!("ttxd: detach hooks after a failed level change: {error}");
                }
                if let Err(error) = self.finish_writes() {
                    eprintln!("ttxd: detach writes after a failed level change: {error}");
                }
            }
        }
        result
    }

    fn switch_level(&mut self, level: Level) -> Result<bool, LoadError> {
        if level == Level::Shells {
            self.write_level(Level::Shells)?;
        }
        let deadline = Instant::now() + Duration::from_millis(150);
        self.recording_hooks(level, deadline)?;

        // A recently unpinned link may still be retiring. Load the other
        // hooks first, then require both write links before admitting work.
        if level == Level::Pipes
            && self.out_live.is_some()
            && let Err(error) = self.links.writes(self._ebpf.as_mut(), true, deadline)
        {
            // An inherited setting can already say pipes with an incomplete
            // link set. Stop admitting commands until both hooks are ready.
            if self.configured_level()? == Level::Pipes {
                self.write_level(Level::Ptys)?;
            }
            return Err(error);
        }
        if level != Level::Shells {
            self.write_level(level)?;
        }
        self.draining_writes = level != Level::Pipes && self.out_live.is_some();
        if self.draining_writes {
            // At ptys a takeover can still have active pipe destinations
            // even if a link disappeared while the daemon was stopped.
            let active = level == Level::Ptys && self.writers_active()?;
            self.links.writes(self._ebpf.as_mut(), active, deadline)?;
            self.draining_writes = active;
        }
        Ok(self.detached)
    }

    fn write_level(&mut self, level: Level) -> Result<(), LoadError> {
        self.settings
            .as_mut()
            .ok_or(LoadError::MissingMap(SETTINGS_MAP))?
            .set(0, level as u64, 0)
            .map_err(|error| LoadError::Map(SETTINGS_MAP, error))
    }

    fn recording_hooks(&mut self, level: Level, deadline: Instant) -> Result<(), LoadError> {
        let Some(ebpf) = self._ebpf.as_mut() else {
            return Ok(());
        };
        let pairs = std::iter::once(PTY).chain(self.spliced.iter().copied());
        let mut hooks = pairs
            .clone()
            .flat_map(|(entry, exit)| [entry, exit])
            .chain([OUTPUT_AGAIN.0]);

        // Retire each entry before its exit. Restore the earliest detached
        // pairs first so later links can finish retiring in parallel.
        let result = if level == Level::Shells {
            hooks.clone().try_for_each(|name| self.links.detach(name))
        } else if hooks.clone().all(|name| self.links.attached(name)) {
            Ok(())
        } else {
            // Discard per-thread marks left when an exit was detached.
            for name in STASHES {
                clear_keys(ebpf, name);
            }
            std::iter::once(OUTPUT_AGAIN.0)
                .chain(pairs.flat_map(|(entry, exit)| [exit, entry]))
                .try_for_each(|name| self.links.attach(ebpf, name, deadline))
        };
        self.detached = !hooks.any(|name| self.links.attached(name));
        result
    }

    fn writers_active(&self) -> Result<bool, LoadError> {
        let Some(live) = &self.out_live else {
            return Ok(false);
        };
        Ok(live.get(&0, 0).map_err(|e| LoadError::Map(LIVE_MAP, e))? != 0)
    }

    /// A downgrade stops starting commands. Keep following existing destinations until
    /// the last budget retires. No map reads in steady state.
    pub fn finish_writes(&mut self) -> Result<(), LoadError> {
        if self.draining_writes
            && (self.configured_level()? == Level::Shells || !self.writers_active()?)
        {
            self.links
                .writes(self._ebpf.as_mut(), false, Instant::now())?;
            self.draining_writes = false;
        }
        Ok(())
    }

    /// Queue terminal-rule lifetime events across the gap between taking
    /// the rule snapshot and attaching all recording hooks.
    pub fn arm_resume(&mut self, armed: bool) -> Result<(), LoadError> {
        self.settings
            .as_mut()
            .ok_or(LoadError::MissingMap(SETTINGS_MAP))?
            .set(1, u64::from(armed), 0)
            .map_err(|error| LoadError::Map(SETTINGS_MAP, error))
    }

    /// Read the configured level after a partially completed hook transition.
    pub fn configured_level(&self) -> Result<Level, LoadError> {
        let level = self
            .settings
            .as_ref()
            .ok_or(LoadError::MissingMap(SETTINGS_MAP))?
            .get(&0, 0)
            .map_err(|error| LoadError::Map(SETTINGS_MAP, error))?;
        match level {
            0 => Ok(Level::Shells),
            1 => Ok(Level::Ptys),
            2 => Ok(Level::Pipes),
            _ => Err(LoadError::InvalidLevel(level)),
        }
    }

    /// Takes over the maps of a set pinned by [`attach`](Self::attach). The
    /// programs stay attached through their pinned links; nothing is loaded.
    pub fn open(pins: &Path) -> Result<Capture, LoadError> {
        Self::open_pins(pins, Reopen::takeover(kernel_btf()))
    }

    /// A legacy drain can lack newer rings and task maps. Do not open
    /// build-specific control tables (e.g. the old rule-file layout).
    pub fn open_for_drain(pins: &Path) -> Result<Capture, LoadError> {
        Self::open_pins(pins, Reopen::Drain)
    }

    fn open_pins(pins: &Path, mode: Reopen) -> Result<Capture, LoadError> {
        let takeover = matches!(mode, Reopen::Takeover { .. });
        let bytes = byte_ring(pinned_map(pins, "BYTES")?)?;
        let meta = typed_pin(pins, "META")?;
        let args = added_pin(pins, ARGS_MAP, takeover)?;
        let out = added_pin(pins, OUT_MAP, takeover)?;
        distinct_rings(&bytes, &meta, args.as_ref(), out.as_ref())?;
        let stats = typed_pin(pins, "STATS")?;
        let untracked = if takeover {
            Some(Untracked(typed_pin(pins, UNTRACKED_MAP)?))
        } else {
            Self::pinned_untracked(pins)?
        };
        Ok(Capture {
            out_live: added_pin(pins, LIVE_MAP, takeover)?,
            draining_writes: false,
            settings: takeover
                .then(|| typed_pin(pins, SETTINGS_MAP))
                .transpose()?,
            privacy_stop: added_pin(pins, PRIVACY_STOP_MAP, takeover)?,
            links: hooks::Links::new(Some(pins)),
            spliced: Vec::new(),
            detached: false,
            _ebpf: None,
            _dispatch_maps: Vec::new(),
            bytes,
            meta,
            args,
            out,
            ends: if takeover && !live::installed(pins) && ends_pin(pins).exists() {
                let map = rsl_ebpf::loader::pinned_map(ends_pin(pins))
                    .map_err(|e| LoadError::Map(ENDS_MAP, e))?;
                offer_ends(map)
            } else {
                None
            },
            dark: added_pin(pins, DARK_TASKS_MAP, takeover)?,
            rules: takeover
                .then(|| typed_pin(pins, RULE_FILES_MAP))
                .transpose()?,
            reads_files: matches!(mode, Reopen::Takeover { reads_files: true }),
            rule_tasks: added_pin(pins, RULE_TASKS_MAP, takeover)?,
            stats,
            untracked,
            owners: (takeover && link_pin(pins, OWNER_HOOK.0).exists())
                .then(|| typed_pin(pins, OWNERS_MAP).map(PtyOwners))
                .transpose()?,

            // Only this daemon holds the pin lock. Discard requests left by a
            // killed daemon before serving any probe under a reused thread id.
            probe: if takeover {
                let mut probe = Probe(typed_pin(pins, PROBE_MAP)?);
                let stale = probe
                    .0
                    .keys()
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| LoadError::Map(PROBE_MAP, e))?;
                for key in stale {
                    probe
                        .0
                        .remove(&key)
                        .map_err(|e| LoadError::Map(PROBE_MAP, e))?;
                }
                Some(probe)
            } else {
                None
            },
        })
    }

    /// This identity survives hook and ring replacement while the same
    /// held processes are tracked. Older installations may have no table.
    pub fn pinned_rule_map_id(pins: &Path) -> Result<Option<u32>, LoadError> {
        let path = pins.join(RULE_TASKS_MAP);
        if !pin_exists(&path)? {
            return Ok(None);
        }
        aya::maps::MapInfo::from_pin(path)
            .map(|info| Some(info.id()))
            .map_err(|e| LoadError::Map(RULE_TASKS_MAP, e))
    }

    /// Identify the running byte ring without mapping it or claiming a reader.
    pub fn pinned_byte_map_id(pins: &Path) -> Result<u32, LoadError> {
        let Map::RingBuf(data) = pinned_map(pins, "BYTES")? else {
            return Err(LoadError::WrongMapType("BYTES"));
        };
        Ok(data.info().map_err(|e| LoadError::Map("BYTES", e))?.id())
    }

    /// Count followed destinations, including those draining after a level change.
    /// Never open a second capture for this check: opening clears stale probe requests.
    pub fn pinned_destinations(pins: &Path) -> Result<u64, LoadError> {
        Array::<MapData, u64>::try_from(pinned_map(pins, LIVE_MAP)?)
            .and_then(|live| live.get(&0, 0))
            .map_err(|e| LoadError::Map(LIVE_MAP, e))
    }

    /// An entire command can start and exit during a stop. Sample both
    /// rings after OUT_LIVE, without opening a second consumer.
    pub fn pinned_commands_pending(pins: &Path) -> Result<bool, LoadError> {
        for name in [ARGS_MAP, OUT_MAP] {
            let Map::RingBuf(data) = pinned_map(pins, name)? else {
                return Err(LoadError::WrongMapType(name));
            };
            if ring_pending(data.fd()).map_err(|e| LoadError::Poll(name, e))? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Only a capture that predates untracking can safely lack this pin.
    /// A running hook can still have private terminals in an unpinned map.
    pub fn pinned_untracked(pins: &Path) -> Result<Option<Untracked>, LoadError> {
        let path = pins.join(UNTRACKED_MAP);
        if !pin_exists(&path)? {
            for name in [
                PROBE_MAP,
                PRIVATE_TASKS_MAP,
                DARK_TASKS_MAP,
                PRIVACY_STOP_MAP,
                RULE_TASKS_MAP,
            ] {
                let path = pins.join(name);
                if pin_exists(&path)? {
                    return Err(LoadError::MissingMap(UNTRACKED_MAP));
                }
            }
            return Ok(None);
        }
        HashMap::try_from(pinned_map(pins, UNTRACKED_MAP)?)
            .map(|map| Some(Untracked(map)))
            .map_err(|e| LoadError::Map(UNTRACKED_MAP, e))
    }

    /// Whether the core pins are complete enough to drain, including legacy builds.
    pub fn pins_complete(pins: &Path) -> bool {
        MAPS.iter().all(|m| pins.join(m).exists()) && Self::programs_pinned(pins)
    }

    /// An installed set can still be running with a missing map pin.
    pub fn programs_pinned(pins: &Path) -> bool {
        programs().all(|p| {
            link_pin(pins, p).exists() || (WRITES.contains(&p) && write_program(pins, p).exists())
        })
    }

    /// Pins added after the core set, with optional splice hooks installed in pairs.
    pub fn current_pins(pins: &Path) -> bool {
        pins.join(UNTRACKED_MAP).exists()
            && pins.join(OWNERS_MAP).exists()
            && pins.join(PROBE_MAP).exists()
            && pins.join(ARGS_MAP).exists()
            && pins.join(OUT_MAP).exists()
            && pins.join(SETTINGS_MAP).exists()
            && pins.join(PRIVACY_STOP_MAP).exists()
            && pins.join(RULE_TASKS_MAP).exists()
            && pins.join(LIVE_MAP).exists()
            && WRITES.iter().all(|name| write_program(pins, name).exists())
            && link_pin(pins, OUTPUT_HOOK.0).exists()
            && link_pin(pins, OUTPUT_AGAIN.0).exists()
            && link_pin(pins, EXEC_MARKS.0).exists()
            && TASK_HOOKS.iter().all(|(p, _)| link_pin(pins, p).exists())
            && LIFETIMES_AGAIN
                .iter()
                .all(|(p, _)| link_pin(pins, p).exists())
            && SPLICE_HOOKS.iter().all(|(entry, exit, _)| {
                link_pin(pins, entry).exists() == link_pin(pins, exit).exists()
            })
    }

    /// Removes every pin under `pins`, detaching the programs once no
    /// process holds them. Missing pins are not an error, so a partial set
    /// from an interrupted `attach` is cleaned the same way.
    pub fn unload(pins: &Path) -> Result<(), LoadError> {
        Self::remove_pins(pins, false)
    }

    /// Replace the capture hooks while keeping untracked and private PTYs
    /// dark from the first event collected by the new hooks.
    pub fn replace(object: &[u8], pins: &Path, rules: &[RuleFile]) -> Result<Capture, LoadError> {
        Self::replace_with_dispatcher(object, pins, rules, None)
    }

    /// As for [`Self::replace`], optionally installing stable entry points.
    /// An empty list means no policy. Use [`Self::replace_with_policy`] for
    /// a configured policy whose paths may all be unresolved.
    pub fn replace_with_dispatcher(
        object: &[u8],
        pins: &Path,
        rules: &[RuleFile],
        dispatcher: Option<&[u8]>,
    ) -> Result<Capture, LoadError> {
        Self::replace_with_policy(
            object,
            pins,
            (!rules.is_empty()).then_some(rules),
            dispatcher,
        )
    }

    /// Replace pinned hooks, preserving the distinction between no policy
    /// and a configured policy as in [`Self::attach_with_policy`].
    /// An invalid ELF, missing binding or incompatible dispatcher is
    /// rejected before unpinning. Kernel map creation, verification and
    /// attachment can still fail after that point.
    pub fn replace_with_policy(
        object: &[u8],
        pins: &Path,
        policy: Option<&[RuleFile]>,
        dispatcher: Option<&[u8]>,
    ) -> Result<Capture, LoadError> {
        // Check even a partial set before removing any of its evidence.
        Self::pinned_untracked(pins)?;
        let _retiring = Self::hold_for_replacement(pins)?;
        Self::install(object, Some(pins), policy, dispatcher, |image| {
            check_replacement(pins, image, dispatcher.is_some())?;
            Self::remove_pins(pins, true)
        })
    }

    /// Keep the old privacy hooks and dispatch targets until installation
    /// returns. Drop the links before the tables they call through.
    fn hold_for_replacement(pins: &Path) -> Result<(Vec<PinnedLink>, Vec<MapData>), LoadError> {
        let tables = live::retiring_tables(pins)?;
        let mut lifecycle = Vec::new();
        let marking = TASK_HOOKS.map(|(name, _)| name);
        let first = ["on_exec", EXEC_MARKS.0, "on_ctty", "on_release"];
        for name in first.into_iter().chain(marking) {
            let path = link_pin(pins, name);
            if pin_exists(&path)? {
                lifecycle.push(PinnedLink::from_pin(path).map_err(|e| LoadError::Link(name, e))?);
            }
        }
        Ok((lifecycle, tables))
    }

    fn remove_pins(pins: &Path, keep_untracked: bool) -> Result<(), LoadError> {
        // The table of rules is written again by each start, and its layout is a build's.
        let mut paths: Vec<PathBuf> = MAPS
            .iter()
            .chain([
                &OWNERS_MAP,
                &PROBE_MAP,
                &ARGS_MAP,
                &OUT_MAP,
                &LIVE_MAP,
                &SETTINGS_MAP,
                &RULE_FILES_MAP,
            ])
            .map(|m| pins.join(m))
            .collect();
        if !keep_untracked {
            paths.extend(RETAINED_MAPS.map(|name| pins.join(name)));
        }
        paths.extend(TASK_HOOKS.iter().map(|(p, _)| link_pin(pins, p)));
        paths.extend(programs().map(|p| link_pin(pins, p)));
        paths.extend(WRITES.map(|p| write_program(pins, p)));
        paths.push(link_pin(pins, OWNER_HOOK.0));
        paths.extend([OUTPUT_HOOK, OUTPUT_AGAIN, EXEC_MARKS].map(|(p, _)| link_pin(pins, p)));
        for (entry, exit, _) in SPLICE_HOOKS {
            paths.extend([link_pin(pins, entry), link_pin(pins, exit)]);
        }
        paths.extend(live::pins(pins));
        for path in paths {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(LoadError::PinDir(path, e)),
            }
        }
        Ok(())
    }

    /// The ends of commands' outputs, once, for whoever keeps those.
    ///
    /// # Safety
    /// The caller must own the only consumer of these slots, including
    /// through other descriptors or pins, until the returned ends are dropped.
    /// The attached programs must uphold the `OutEndSlot` writer protocol.
    pub unsafe fn take_ends(&mut self) -> Option<ends::Ends> {
        self.ends.take()
    }

    /// The untracked set, once: the daemon hands it to whoever changes it.
    pub fn take_untracked(&mut self) -> Option<Untracked> {
        self.untracked.take()
    }

    /// The tty identity probe, once, if these programs provide it.
    pub fn take_probe(&mut self) -> Option<Probe> {
        self.probe.take()
    }

    /// Hand the creation UID map to the terminal listing service.
    pub fn take_owners(&mut self) -> Option<PtyOwners> {
        self.owners.take()
    }

    /// What the attached hooks leave out, for whoever reports it.
    pub fn coverage(&self) -> Result<Coverage, LoadError> {
        match (&self._ebpf, self.links.pins()) {
            (Some(ebpf), _) => Coverage::loaded(ebpf, &self.spliced, self.links.pins()),
            (None, Some(dir)) => Coverage::pinned(dir, &self.links),
            (None, None) => Err(LoadError::Live("no capture programs are attached")),
        }
    }

    pub fn put_untracked(&mut self, set: Untracked) {
        self.untracked = Some(set);
    }

    /// Whether a privacy failure has stopped host capture for this set of pins.
    pub fn privacy_stopped(&self) -> Result<bool, aya::maps::MapError> {
        self.privacy_stop
            .as_ref()
            .map(|map| map.get(&0, 0).map(|value| value != 0))
            .transpose()
            .map(|stopped| stopped.unwrap_or(false))
    }

    /// Stop publishing host evidence if a userspace privacy mark failed.
    pub fn stop_for_privacy(&mut self) -> Result<(), LoadError> {
        self.privacy_stop
            .as_mut()
            .ok_or(LoadError::MissingMap(PRIVACY_STOP_MAP))?
            .set(0, 1, 0)
            .map_err(|error| LoadError::Map(PRIVACY_STOP_MAP, error))
    }

    /// The byte-event ring (pty_write output and input). Retain one
    /// [`rsl_ebpf::ring::Reader`] across passes. A record's drop does
    /// nothing. Consume each processed record and publish only after the
    /// destination has accepted that prefix, including any receipts.
    ///
    /// ```no_run
    /// use ttx_bpf::Capture;
    /// use std::error::Error;
    ///
    /// fn count_one_pass(object: &[u8]) -> Result<usize, Box<dyn Error>> {
    ///     let capture = Capture::attach(object, None)?;
    ///
    ///     // SAFETY: This new unpinned capture has no other consumer.
    ///     let mut ring = unsafe { capture.bytes().reader()? };
    ///     let mut bytes = 0;
    ///     for _ in 0..1024 {
    ///         let Some(record) = ring.read()? else { break };
    ///         bytes += record.data().len();
    ///         record.consume();
    ///     }
    ///     ring.publish();
    ///     Ok(bytes)
    /// }
    /// ```
    pub fn bytes(&self) -> &RingMap {
        &self.bytes
    }

    /// Kernel identity of this byte ring within the current boot.
    pub fn byte_map_id(&self) -> u32 {
        self.bytes.id()
    }

    /// The byte ring's data bytes, for a reader that maps it.
    pub fn byte_ring_size(&self) -> u32 {
        self.bytes.capacity()
    }

    /// Kernel output loss total, if this pinned build counted it.
    pub fn output_loss(&self) -> Result<Option<u64>, aya::maps::MapError> {
        let index = ttx_bpf_event::STAT_LOST_OUTPUT_BYTES;
        (index < self.stats.len())
            .then(|| self.stat(index))
            .transpose()
    }

    /// The meta-event ring (exec, exit, handoff). As with [bytes](Self::bytes),
    /// the reader must own the consumer, including across pinned handles.
    pub fn meta(&self) -> &RingMap {
        &self.meta
    }

    /// The ring of what recorded commands write; none on a set pinned before there was one.
    pub fn out(&self) -> Option<&RingMap> {
        self.out.as_ref()
    }

    /// A legacy drain can predate process mutes. Leave its pending marks for
    /// the new programs when there is no map to carry them over.
    pub fn supports_mutes(&self) -> bool {
        self.dark.is_some()
    }

    /// Mark a process dark, as one begun under a dark terminal is: nothing it or what it goes on
    /// to start runs with is read, and nothing it writes is followed. Lasts its life.
    pub fn darken(&mut self, tgid: u32) -> Result<(), aya::maps::MapError> {
        match self.dark.as_mut() {
            Some(dark) => dark.insert(tgid, 1, 0),
            None => Err(aya::maps::MapError::KeyNotFound),
        }
    }

    /// Hold the processes that exec one of `files` (inode number, rule bits) to its rules from
    /// here: the set is replaced. Processes already held stay so until they exit.
    /// The caller must stop recording on failure. Even an empty list of
    /// currently resolved files requires a usable layout if rules exist.
    pub fn set_rules(&mut self, files: &[RuleFile]) -> Result<(), LoadError> {
        let Some(map) = self.rules.as_mut() else {
            return Err(LoadError::MissingMap(RULE_FILES_MAP));
        };
        fill_rules(map, checked_rules(self.reads_files, Some(files))?)
    }

    /// Remove an explicitly empty policy, including stale pins after a
    /// restart without BTF. Existing process holds and privacy stops remain.
    /// Use [`Self::set_rules`] when configured paths are only unresolved.
    pub fn clear_rules(&mut self) -> Result<(), LoadError> {
        let map = self
            .rules
            .as_mut()
            .ok_or(LoadError::MissingMap(RULE_FILES_MAP))?;
        fill_rules(map, &[])
    }

    /// The processes root's rules hold now, with their bits.
    pub fn rule_tasks(&self) -> Result<Vec<(u32, u32)>, LoadError> {
        let Some(map) = &self.rule_tasks else {
            return Ok(Vec::new());
        };
        map.iter()
            .collect::<Result<_, _>>()
            .map_err(|e| LoadError::Map(RULE_TASKS_MAP, e))
    }

    /// The ring of what programs were started with; none on a set pinned before there was one.
    pub fn args(&self) -> Option<&RingMap> {
        self.args.as_ref()
    }

    /// The byte ring together with the counters, for a reader that must
    /// consult a counter while it still holds a ring item.
    pub fn bytes_and_counters(&self) -> (&RingMap, Counters<'_>) {
        (&self.bytes, Counters(&self.stats))
    }

    pub fn counters(&self) -> Counters<'_> {
        Counters(&self.stats)
    }

    /// Sum of a kernel counter across CPUs. Index one of the `STAT_*` values
    /// from [`ttx_bpf_event`].
    pub fn stat(&self, index: u32) -> Result<u64, aya::maps::MapError> {
        self.counters().stat(index)
    }
}

/// A view of the kernel counters.
#[derive(Clone, Copy)]
pub struct Counters<'a>(&'a PerCpuArray<MapData, u64>);

impl Counters<'_> {
    /// Sum of a kernel counter across CPUs, capped at `u64::MAX`.
    pub fn stat(&self, index: u32) -> Result<u64, aya::maps::MapError> {
        rsl_ebpf::loader::counter(self.0, index)
    }
}

fn program<'a>(ebpf: &'a mut Ebpf, name: &'static str) -> Result<&'a mut Program, LoadError> {
    ebpf.program_mut(name)
        .ok_or(LoadError::MissingProgram(name))
}

/// The maps an entry leaves a mark in for its exit, by thread; their values are 8 bytes.
const STASHES: [&str; 2] = ["SPLICE_AT", "SPLICE_TO"];

/// Remove every entry of a map keyed by thread.
fn clear_keys(ebpf: &mut Ebpf, name: &str) {
    let Some(map) = ebpf.map_mut(name) else {
        return;
    };
    match HashMap::<&mut MapData, u64, [u8; 8]>::try_from(map) {
        Ok(mut map) => {
            let keys: Vec<u64> = map.keys().filter_map(Result::ok).collect();
            for key in keys {
                let _ = map.remove(&key);
            }
        }
        Err(e) => eprintln!("ttxd: clear {name}: {e}"),
    }
}

fn loaded(ebpf: &Ebpf, name: &str) -> bool {
    ebpf.program(name).is_some_and(|p| p.fd().is_ok())
}

/// Optional setup may have failed during load or during attachment.
fn unload_if_loaded(ebpf: &mut Ebpf, name: &'static str) -> Result<(), LoadError> {
    if loaded(ebpf, name) {
        unload(ebpf, name)?;
    }
    Ok(())
}

/// Release a program that could not be installed as part of a splice pair.
fn unload(ebpf: &mut Ebpf, name: &'static str) -> Result<(), LoadError> {
    rsl_ebpf::program::unload(program(ebpf, name)?).map_err(|e| LoadError::Program(name, e))
}

/// The sizes of a pipe buffer and a page's struct and where the
/// kernel keeps the direct map's base and the page array's: x86-64 alone, where both are
/// variables (`CONFIG_RANDOMIZE_MEMORY`) whose addresses root reads in `/proc/kallsyms`.
fn splice_globals(btf: &KernelBtf<'_>) -> Result<SpliceGlobals, String> {
    if !cfg!(target_arch = "x86_64") {
        return Err("not x86-64".into());
    }
    let syms = fs::read_to_string("/proc/kallsyms").map_err(|e| format!("/proc/kallsyms: {e}"))?;
    let (direct_at, vmemmap_at) =
        kallsyms(&syms).ok_or("/proc/kallsyms does not show page_offset_base and vmemmap_base")?;
    Ok(SpliceGlobals {
        pipe_buffer: btf.struct_size("pipe_buffer").map_err(|e| e.to_string())?,
        page: u64::from(btf.struct_size("page").map_err(|e| e.to_string())?),
        direct_at,
        vmemmap_at,
    })
}

struct SpliceGlobals {
    pipe_buffer: u32,
    page: u64,
    direct_at: u64,
    vmemmap_at: u64,
}

/// The addresses of `page_offset_base` and `vmemmap_base`, where both are given (a reader
/// without the right to see addresses is shown zeros).
fn kallsyms(text: &str) -> Option<(u64, u64)> {
    let find = |name: &str| {
        text.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            let addr = u64::from_str_radix(words.next()?, 16).ok()?;
            (words.nth(1)? == name && addr != 0).then_some(addr)
        })
    };
    Some((find("page_offset_base")?, find("vmemmap_base")?))
}

fn take_map(ebpf: &mut Ebpf, name: &'static str) -> Result<aya::maps::Map, LoadError> {
    ebpf.take_map(name).ok_or(LoadError::MissingMap(name))
}

/// Validate before takeover, leaving the single mapping to the consumer.
fn byte_ring(map: Map) -> Result<RingMap, LoadError> {
    if !matches!(map, Map::RingBuf(_)) {
        return Err(LoadError::WrongMapType("BYTES"));
    }
    RingMap::try_from(map).map_err(|e| LoadError::Map("BYTES", e))
}

/// Different pin names can refer to one consumer page, even when the
/// caller holds the pin lock. Check the actual descriptors before use.
fn distinct_rings(
    bytes: &RingMap,
    meta: &RingMap,
    args: Option<&RingMap>,
    out: Option<&RingMap>,
) -> Result<(), LoadError> {
    let rings = [
        ("BYTES", Some(bytes)),
        ("META", Some(meta)),
        (ARGS_MAP, args),
        (OUT_MAP, out),
    ];
    for (index, (name, ring)) in rings.iter().copied().enumerate() {
        let Some(ring) = ring else { continue };
        for &(other, previous) in &rings[..index] {
            if previous.is_some_and(|p| p.id() == ring.id()) {
                return Err(LoadError::RingAlias(other, name));
            }
        }
    }
    Ok(())
}

/// Best effort: without them an output is kept at the ring's rate, end and all.
fn offer_ends(map: Map) -> Option<ends::Ends> {
    let Map::Array(data) = map else {
        eprintln!("ttxd: the ends of outputs are not kept apart: not an array");
        return None;
    };
    ends::Ends::from_map(&data)
        .inspect_err(|e| eprintln!("ttxd: the ends of outputs are not kept apart: {e}"))
        .ok()
}

/// Only a missing pin may be skipped when taking over an existing set.
fn pin_exists(path: &Path) -> Result<bool, LoadError> {
    path.try_exists()
        .map_err(|e| LoadError::PinDir(path.to_owned(), e))
}

fn pin_link(link: FdLink, path: &Path) -> Result<(), LoadError> {
    link.pin(path)
        .map(|_| ())
        .map_err(|e| LoadError::Pin(path.to_path_buf(), e))
}

pub use rsl_ebpf::ring::pending as ring_pending;

fn pinned_map(pins: &Path, name: &'static str) -> Result<Map, LoadError> {
    rsl_ebpf::loader::pinned_map(pins.join(name)).map_err(|error| LoadError::Map(name, error))
}

fn typed_pin<T: TryFrom<Map, Error = MapError>>(
    pins: &Path,
    name: &'static str,
) -> Result<T, LoadError> {
    rsl_ebpf::loader::typed_pin(pins.join(name)).map_err(|e| LoadError::Map(name, e))
}

/// Only absence on a legacy set is optional. Never report a successful
/// handoff after a failed map open or ring mapping.
fn added_pin<T: TryFrom<Map, Error = MapError>>(
    pins: &Path,
    name: &'static str,
    required: bool,
) -> Result<Option<T>, LoadError> {
    let path = pins.join(name);
    if !required && !pin_exists(&path)? {
        return Ok(None);
    }
    typed_pin(pins, name).map(Some)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::process::Command;

    use super::*;

    #[test]
    fn a_policy_is_configured_even_when_no_files_resolve() {
        let files = [([1, 2], [1, 0, 0])];
        for readable in [true, false] {
            assert!(checked_rules(readable, None).unwrap().is_empty());
            for table in [&[][..], &files[..]] {
                let result = checked_rules(readable, Some(table));
                if readable {
                    assert_eq!(result.unwrap(), table);
                } else {
                    assert!(matches!(result, Err(LoadError::Btf(_))));
                }
            }
        }
        let full = vec![files[0]; RULE_FILES_MAX + 1];
        assert!(checked_rules(true, Some(&full[..RULE_FILES_MAX])).is_ok());
        assert!(matches!(
            checked_rules(true, Some(&full)),
            Err(LoadError::RulesFull(n)) if n == full.len()
        ));
    }

    #[test]
    fn capture_levels_use_the_configured_names() {
        for (name, level) in [
            ("shells", Level::Shells),
            ("ptys", Level::Ptys),
            ("pipes", Level::Pipes),
        ] {
            assert_eq!(level.name(), name);
            assert_eq!(Level::parse(name), Some(level));
        }
        assert_eq!(Level::parse("PTYs"), None);
        assert_eq!(Level::parse(""), None);
    }

    #[test]
    fn capture_starts_at_the_requested_level() {
        let original = starts_at();
        for level in [Level::Shells, Level::Ptys, Level::Pipes] {
            start_at(level);
            assert_eq!(starts_at(), level);
        }
        start_at(original);
    }

    #[test]
    fn every_recording_hook_can_be_attached_again() {
        let known: Vec<&str> = FENTRIES
            .iter()
            .chain(&FEXITS)
            .chain([&OUTPUT_HOOK, &OUTPUT_AGAIN])
            .map(|(p, _)| *p)
            .collect();
        let recording = [PTY.0, PTY.1, OUTPUT_AGAIN.0, WRITES[0], WRITES[1]];
        for name in recording {
            assert!(known.contains(&name), "{name} cannot be attached again");
        }
        assert!(
            !recording.contains(&"on_exec"),
            "exec marks private processes at every level"
        );
        let expected: Vec<_> = TRACEPOINTS
            .iter()
            .map(|(name, _, _)| *name)
            .chain(FENTRIES.iter().chain(&FEXITS).map(|(name, _)| *name))
            .collect();
        assert_eq!(programs().collect::<Vec<_>>(), expected);
        assert_eq!(
            link_pin(Path::new("/pins"), "on_exec"),
            Path::new("/pins/link-on_exec")
        );
    }

    #[test]
    fn kernel_addresses_are_read_only_where_shown() {
        let shown = "ffffffff8a000000 T _text\nffffffff8c4b1a28 D page_offset_base\n\
                     ffffffff8c4b1a18 D vmemmap_base\n";
        assert_eq!(
            kallsyms(shown),
            Some((0xffff_ffff_8c4b_1a28, 0xffff_ffff_8c4b_1a18))
        );
        assert_eq!(
            kallsyms("0000000000000000 D page_offset_base\n0000000000000000 D vmemmap_base\n"),
            None
        );
        assert_eq!(kallsyms("100 D page_offset_base\n"), None);
        assert_eq!(
            kallsyms(
                "bad-address D page_offset_base\n0 D page_offset_base\n\
                      100 D page_offset_base\n200 D page_offset_base\n300 D vmemmap_base\n"
            ),
            Some((0x100, 0x300))
        );
    }

    #[test]
    fn object_id_distinguishes_objects_and_is_stable() {
        assert_eq!(object_id(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(object_id(b"abc"), 0xe71f_a219_0541_574b);
    }

    #[test]
    #[ignore = "requires permission to create and pin BPF maps in /sys/fs/bpf"]
    fn a_pinned_array_is_rejected_before_opening_the_byte_ring() {
        let pins = tempfile::Builder::new()
            .prefix("ttx_test_")
            .tempdir_in("/sys/fs/bpf")
            .expect("test pin directory");
        let array = Array::<MapData, u64>::create(1, 0).expect("fixture array");
        array.pin(pins.path().join("BYTES")).expect("pin array");
        assert!(matches!(
            Capture::open(pins.path()),
            Err(LoadError::WrongMapType("BYTES"))
        ));
    }

    #[test]
    #[ignore = "requires TTX_TEST_BPF_OBJECT in an isolated guest"]
    fn an_unenforceable_policy_stops_capture_before_the_daemon_reapplies_it() {
        let object = fs::read(std::env::var_os("TTX_TEST_BPF_OBJECT").unwrap()).unwrap();
        let unsupported = std::env::var_os("TTX_TEST_NO_FILE_LAYOUT").is_some();
        for policy in [None, Some(&[][..])] {
            let cap = Capture::attach_with_policy(&object, None, policy).unwrap();
            assert_eq!(
                cap.privacy_stopped().unwrap(),
                unsupported && policy.is_some()
            );
        }
    }

    #[test]
    #[ignore = "requires bpffs and TTX_TEST_BPF_OBJECT in an isolated guest"]
    fn each_event_ring_has_one_distinct_consumer_even_on_legacy_pins() {
        let object = fs::read(std::env::var_os("TTX_TEST_BPF_OBJECT").unwrap()).unwrap();
        let pins = tempfile::Builder::new()
            .prefix("ttx_test_")
            .tempdir_in("/sys/fs/bpf")
            .unwrap();
        let dir = pins.path();
        drop(Capture::attach(&object, Some(dir)).unwrap());
        let names = ["BYTES", "META", ARGS_MAP, OUT_MAP];
        for (i, &to) in names.iter().enumerate().skip(1) {
            let path = dir.join(to);
            let original = MapData::from_pin(&path).unwrap();
            fs::remove_file(&path).unwrap();
            for &from in &names[..i] {
                MapData::from_pin(dir.join(from))
                    .unwrap()
                    .pin(&path)
                    .unwrap();
                assert!(matches!(
                    Capture::open_for_drain(dir),
                    Err(LoadError::RingAlias(a, b)) if (a, b) == (from, to)
                ));
                fs::remove_file(&path).unwrap();
            }
            original.pin(&path).unwrap();
        }

        // A legacy drain may omit both command rings. A takeover may not.
        fs::remove_file(dir.join(ARGS_MAP)).unwrap();
        fs::remove_file(dir.join(OUT_MAP)).unwrap();
        let old = Capture::open_for_drain(dir).unwrap();
        assert!(old.args().is_none() && old.out().is_none());
        assert!(matches!(
            Capture::open(dir),
            Err(LoadError::Map(ARGS_MAP, _))
        ));
    }

    #[test]
    #[ignore = "requires both BPF objects and bpffs in an isolated guest"]
    fn retiring_dispatchers_keep_their_targets_until_replacement() {
        let object = fs::read(std::env::var_os("TTX_TEST_BPF_OBJECT").unwrap()).unwrap();
        let dispatcher = fs::read(std::env::var_os("TTX_TEST_BPF_DISPATCHER").unwrap()).unwrap();
        let pins = tempfile::Builder::new()
            .prefix("ttx_test_")
            .tempdir_in("/sys/fs/bpf")
            .unwrap();
        let dir = pins.path();
        drop(Capture::replace_with_dispatcher(&object, dir, &[], Some(&dispatcher)).unwrap());
        let stop: Array<MapData, u32> = typed_pin(dir, PRIVACY_STOP_MAP).unwrap();
        assert_eq!(stop.get(&0, 0).unwrap(), 0);

        // An existing target that cannot be opened must abort before unpinning.
        let ring = Capture::pinned_byte_map_id(dir).unwrap();
        let table = live::table(dir, "on_exit");
        let saved = dir.join("saved");
        fs::rename(&table, &saved).unwrap();
        fs::create_dir(&table).unwrap();
        assert!(matches!(
            Capture::replace(&object, dir, &[]),
            Err(LoadError::Map("on_exit", _))
        ));
        assert_eq!(Capture::pinned_byte_map_id(dir).unwrap(), ring);
        fs::remove_dir(&table).unwrap();
        fs::rename(saved, &table).unwrap();

        let installed: BTreeSet<_> = fs::read_dir(dir)
            .unwrap()
            .map(Result::unwrap)
            .filter(|pin| pin.file_name().as_encoded_bytes().starts_with(b"targets-"))
            .map(|pin| MapInfo::from_pin(pin.path()).unwrap().id())
            .collect();
        let held = |tables: &[MapData]| -> BTreeSet<_> {
            tables.iter().map(|map| map.info().unwrap().id()).collect()
        };
        assert_eq!(
            held(&Capture::hold_for_replacement(dir).unwrap().1),
            installed
        );

        // Older releases removed the selector before the tables. A retry
        // after interruption must keep the remaining targets alive too.
        fs::remove_file(dir.join("ACTIVE")).unwrap();

        // A link observer can outlive its pin. Force an exit during the
        // overlap, without the original loader's map handles keeping it safe.
        let exit = PinnedLink::from_pin(link_pin(dir, "on_exit")).unwrap();
        let retiring = Capture::hold_for_replacement(dir).unwrap();
        Capture::remove_pins(dir, true).unwrap();
        assert!(!table.try_exists().unwrap());
        assert_eq!(held(&retiring.1), installed);
        assert!(
            Command::new("/bin/bash")
                .args(["-c", "exit 0"])
                .status()
                .unwrap()
                .success()
        );
        drop(exit);
        drop(retiring);
        assert_eq!(stop.get(&0, 0).unwrap(), 0);
    }

    #[test]
    #[ignore = "requires both BPF objects and bpffs in an isolated guest"]
    fn invalid_replacements_preserve_the_running_hooks_and_rings() {
        fn rename(bytes: &[u8], name: &[u8], prefix: &[u8]) -> Vec<u8> {
            assert!(prefix.len() <= name.len());
            let mut other = bytes.to_vec();
            for (at, part) in bytes.windows(name.len()).enumerate() {
                if part == name {
                    other[at..at + prefix.len()].copy_from_slice(prefix);
                }
            }
            other
        }

        let object = fs::read(std::env::var_os("TTX_TEST_BPF_OBJECT").unwrap()).unwrap();
        let dispatcher = fs::read(std::env::var_os("TTX_TEST_BPF_DISPATCHER").unwrap()).unwrap();
        let pins = tempfile::Builder::new()
            .prefix("ttx_test_")
            .tempdir_in("/sys/fs/bpf")
            .unwrap();
        let dir = pins.path();
        drop(Capture::attach(&object, Some(dir)).unwrap());
        assert!(live::retiring_tables(dir).unwrap().is_empty());
        let identities = || {
            let bytes = Capture::pinned_byte_map_id(dir).unwrap();
            let exec = rsl_ebpf::inspect::Observer::from_link(link_pin(dir, "on_exec")).unwrap();
            (bytes, exec.stats().unwrap().id)
        };
        let original = identities();

        // Reject a malformed dispatcher and a valid ELF for the wrong role.
        for front in [&[][..], object.as_slice()] {
            assert!(Capture::replace_with_dispatcher(&object, dir, &[], Some(front)).is_err());
            assert_eq!(identities(), original);
        }

        // The dispatcher's empty binding plan cannot satisfy the payload's globals.
        assert!(matches!(
            Capture::replace(&dispatcher, dir, &[]),
            Err(LoadError::Image(image::Error::Missing(_)))
        ));
        assert_eq!(identities(), original);

        // These hooks and maps are not in the legacy completeness check.
        for name in ["on_exec_marks", "on_exec_again"] {
            let broken = rename(&object, name.as_bytes(), b"X");
            assert!(matches!(
                Capture::replace(&broken, dir, &[]),
                Err(LoadError::MissingProgram(missing)) if missing == name
            ));
            assert_eq!(identities(), original);
        }
        let broken = rename(&object, b"fexit/begin_new_exec", b"fentry/");
        assert!(matches!(
            Capture::replace(&broken, dir, &[]),
            Err(LoadError::Program(
                "on_exec_marks",
                ProgramError::UnexpectedProgramType
            ))
        ));
        assert_eq!(identities(), original);
        let broken = rename(&object, b"CMD_OF", b"X");
        assert!(matches!(
            Capture::replace_with_dispatcher(&broken, dir, &[], Some(&dispatcher)),
            Err(LoadError::MissingMap("CMD_OF"))
        ));
        assert_eq!(identities(), original);

        // A stale map under a preserved name must not retire unrelated pins.
        let path = dir.join(PRIVACY_STOP_MAP);
        let stop = MapData::from_pin(&path).unwrap();
        fs::remove_file(&path).unwrap();
        MapData::from_pin(dir.join(SETTINGS_MAP))
            .unwrap()
            .pin(&path)
            .unwrap();
        assert!(matches!(
            Capture::replace(&object, dir, &[]),
            Err(LoadError::WrongMapName(PRIVACY_STOP_MAP))
        ));
        assert_eq!(identities(), original);
        fs::remove_file(&path).unwrap();
        stop.pin(&path).unwrap();
        assert!(Capture::open(dir).is_ok());
    }

    #[test]
    #[ignore = "requires bpffs and TTX_TEST_BPF_OBJECT in an isolated guest"]
    fn pinned_rule_table_requires_the_same_field_proof_as_a_fresh_load() {
        let object = fs::read(std::env::var_os("TTX_TEST_BPF_OBJECT").unwrap()).unwrap();
        let pins = tempfile::Builder::new()
            .prefix("ttx_test_")
            .tempdir_in("/sys/fs/bpf")
            .unwrap();
        let dir = pins.path();
        let mut fresh = Capture::attach(&object, Some(dir)).unwrap();
        fresh.set_rules(&[]).unwrap();
        drop(fresh);
        let files = [([1, 2], [1, 0, 0])];

        // Change only the layout supplied at takeover. A configured but
        // unresolved policy must not be mistaken for explicit removal.
        let mut raw = kernel_btf().unwrap();
        let name = b"i_generation\0";
        let at = raw.windows(name.len()).position(|s| s == name).unwrap();
        raw[at] = b'X';
        assert!(CaptureLayout::resolve(&raw).unwrap().rules.is_err());
        for btf in [Ok(raw), Err(BtfError::BadMagic(0))] {
            Capture::open(dir).unwrap().set_rules(&files).unwrap();
            let mut cap = Capture::open_pins(dir, Reopen::takeover(btf)).unwrap();
            assert!(cap.set_rules(&files).is_err());
            assert!(cap.set_rules(&[]).is_err());
            let map: HashMap<MapData, [u64; 2], [u32; 3]> = typed_pin(dir, RULE_FILES_MAP).unwrap();
            assert_eq!(map.get(&files[0].0, 0).unwrap(), files[0].1);
            cap.stop_for_privacy().unwrap();
            cap.clear_rules().unwrap();
            assert!(map.iter().next().is_none());
            assert!(cap.privacy_stopped().unwrap());
            assert!(cap.set_rules(&files).is_err());
            assert!(map.iter().next().is_none());
        }
    }

    #[test]
    #[ignore = "requires permission to create BPF maps and at least two possible CPUs"]
    fn per_cpu_counter_totals_saturate_instead_of_overflowing() {
        let cpu_count = aya::util::nr_cpus().expect("possible CPUs");
        assert!(cpu_count >= 2);
        let mut stats = PerCpuArray::<MapData, u64>::create(1, 0).expect("counter map");
        for (first, second, expected) in [(3, 4, 7), (u64::MAX, 1, u64::MAX)] {
            let mut values = vec![0; cpu_count];
            values[0] = first;
            values[1] = second;
            stats
                .set(
                    0,
                    aya::maps::PerCpuValues::try_from(values).expect("one value per CPU"),
                    0,
                )
                .expect("write counter entries");
            assert_eq!(Counters(&stats).stat(0).expect("sum counter"), expected);
        }
        assert!(Counters(&stats).stat(1).is_err());
    }

    #[test]
    fn missing_privacy_pin_is_only_valid_for_a_legacy_capture() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(Capture::pinned_untracked(dir.path()), Ok(None)));
        for map in [
            PROBE_MAP,
            PRIVATE_TASKS_MAP,
            PRIVACY_STOP_MAP,
            UNTRACKED_MAP,
        ] {
            let path = dir.path().join(map);
            fs::write(&path, b"").unwrap();
            assert!(Capture::pinned_untracked(dir.path()).is_err(), "{map}");
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    #[ignore = "requires permission to create BPF maps"]
    fn removing_an_untracked_terminal_is_idempotent() {
        let mut set = Untracked(HashMap::create(1, 0).expect("untracked map"));
        let terminal = 42;
        set.insert_private(terminal).expect("mark the terminal");
        assert!(set.contains(terminal));
        assert!(
            set.insert(terminal).is_err(),
            "cannot replace a private claim"
        );
        assert!(set.is_private(terminal).unwrap());
        assert!(!set.remove_matching(terminal, false).unwrap());
        assert_eq!(set.all().unwrap(), [terminal]);
        assert!(set.remove_matching(terminal, true).unwrap());
        assert!(!set.contains(terminal));
        assert!(!set.is_private(terminal).unwrap());
        set.insert(terminal).unwrap();
        assert!(!set.is_private(terminal).unwrap());
        assert!(!set.remove_matching(terminal, true).unwrap());
        assert!(set.remove_matching(terminal, false).unwrap());
        assert!(!set.remove_matching(terminal, false).unwrap());
        set.remove(terminal)
            .expect("remove an already absent terminal");

        const BPF_F_RDONLY: u32 = 1 << 3;
        let mut readonly = Untracked(HashMap::create(1, BPF_F_RDONLY).expect("read-only map"));
        assert!(matches!(
            readonly.remove(terminal),
            Err(MapError::SyscallError(error))
                if error.io_error.kind() == io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    #[ignore = "requires a privileged splice-capable kernel and TTX_TEST_BPF_OBJECT"]
    fn an_optional_splice_pair_is_released_when_either_pin_fails() {
        let object = std::env::var_os("TTX_TEST_BPF_OBJECT").expect("path to the BPF object");
        let object = fs::read(object).expect("read BPF object");
        let (entry, exit, _) = SPLICE_HOOKS[0];
        for blocked in [None, Some(entry), Some(exit)] {
            let pins = tempfile::Builder::new()
                .prefix("ttx_test_")
                .tempdir_in("/sys/fs/bpf")
                .expect("test pin directory");
            if let Some(program) = blocked {
                fs::create_dir(link_pin(pins.path(), program)).expect("block the link pin");
            }
            let mut capture =
                Capture::attach(&object, Some(pins.path())).expect("other hooks attach");
            assert_eq!(
                capture.spliced.iter().any(|pair| pair.0 == entry),
                blocked.is_none(),
            );
            if let Some(blocked) = blocked {
                assert!(capture.spliced.iter().any(|pair| pair.0 != entry));
                assert!(link_pin(pins.path(), blocked).is_dir());
                for program in [entry, exit] {
                    assert!(!capture.links.attached(program));
                    assert!(!loaded(capture._ebpf.as_ref().unwrap(), program));
                    if program != blocked {
                        assert!(!link_pin(pins.path(), program).exists());
                    }
                }
            }
            assert!(
                capture
                    .set_level(Level::Shells)
                    .expect("detach other hooks")
            );
        }
    }

    #[test]
    fn an_incomplete_pin_set_is_not_complete_and_unloads_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!Capture::pins_complete(dir.path()));
        fs::write(dir.path().join("BYTES"), b"").expect("touch");
        // Replacement keeps privacy state while removing the old hooks.
        let privacy = [
            UNTRACKED_MAP,
            PRIVATE_TASKS_MAP,
            DARK_TASKS_MAP,
            PRIVACY_STOP_MAP,
        ];
        for name in privacy {
            fs::write(dir.path().join(name), name).expect("privacy state");
        }
        let hooks: Vec<_> = TASK_HOOKS
            .map(|(name, _)| name)
            .into_iter()
            .chain(
                SPLICE_HOOKS
                    .into_iter()
                    .flat_map(|(entry, exit, _)| [entry, exit]),
            )
            .map(|name| link_pin(dir.path(), name))
            .collect();
        for hook in &hooks {
            fs::write(hook, b"").expect("task hook");
        }
        // An earlier build's write-entry stash goes with its set.
        let retired: Vec<_> = [OUTPUT_AGAIN, NEW_TASK_AGAIN, EXEC_MARKS]
            .iter()
            .chain(&LIFETIMES_AGAIN)
            .chain(&WRITES_AGAIN)
            .map(|(hook, _)| link_pin(dir.path(), hook))
            .chain(WRITES_AGAIN.map(|(hook, _)| write_program(dir.path(), hook)))
            .collect();
        for pin in &retired {
            fs::write(pin, b"").expect("retired pin");
        }
        assert!(!Capture::pins_complete(dir.path()));
        Capture::remove_pins(dir.path(), true).expect("prepare replacement");
        assert!(!dir.path().join("BYTES").exists());
        for name in privacy {
            assert_eq!(
                fs::read(dir.path().join(name)).expect("privacy pin"),
                name.as_bytes()
            );
        }
        assert!(hooks.iter().all(|hook| !hook.exists()));
        assert!(retired.iter().all(|pin| !pin.exists()));
        Capture::unload(dir.path()).expect("unload");
        assert!(privacy.iter().all(|name| !dir.path().join(name).exists()));
    }

    #[test]
    fn a_build_put_back_finds_every_hook_added_since_under_a_name_it_removes() {
        // What the releases before each hook remove: their list, not this build's.
        let removed = [
            "FDS",
            "link-on_do_writev",
            "link-on_ksys_write",
            "targets-on_do_writev_ret",
            "targets-on_exit",
            "targets-on_jobctrl",
            "targets-on_ksys_write_ret",
            "targets-on_pty_output",
            "targets-on_pty_write",
            "targets-on_splice_range",
        ];
        let dir = Path::new("");
        let mut pins: Vec<_> = [OUTPUT_AGAIN, NEW_TASK_AGAIN, EXEC_MARKS]
            .iter()
            .chain(&LIFETIMES_AGAIN)
            .chain(&WRITES_AGAIN)
            .map(|(hook, _)| link_pin(dir, hook))
            .chain(WRITES_AGAIN.map(|(hook, _)| write_program(dir, hook)))
            .chain([ends_pin(dir)])
            .collect();
        pins.sort();
        assert_eq!(pins, removed.map(PathBuf::from));

        // Those releases, and this one, open the tables of these hooks before removing them.
        for hook in ["on_exec", EXEC_MARKS.0, "on_ctty", "on_release"]
            .into_iter()
            .chain(TASK_HOOKS.map(|(hook, _)| hook))
        {
            assert!(!pins.contains(&live::table(dir, hook)), "{hook}");
        }
    }

    #[test]
    fn a_set_with_stable_entry_points_has_no_second_write_hooks_to_remove() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("ACTIVE"), b"").expect("selector");
        for (hook, _) in WRITES_AGAIN {
            fs::write(link_pin(dir.path(), hook), b"").expect("table");
        }
        hooks::Links::new(Some(dir.path()))
            .writes(None, false, Instant::now())
            .expect("detach the write hooks");
        for (hook, _) in WRITES_AGAIN {
            assert!(link_pin(dir.path(), hook).exists(), "{hook}");
        }
        fs::remove_file(dir.path().join("ACTIVE")).expect("no selector");
        hooks::Links::new(Some(dir.path()))
            .writes(None, false, Instant::now())
            .expect("detach the write hooks");
        for (hook, _) in WRITES_AGAIN {
            assert!(!link_pin(dir.path(), hook).exists(), "{hook}");
        }
    }

    #[test]
    fn unloading_reports_the_first_pin_it_cannot_remove() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bytes = dir.path().join("BYTES");
        fs::create_dir(&bytes).expect("invalid pin");
        assert!(matches!(
            Capture::unload(dir.path()),
            Err(LoadError::PinDir(path, error))
                if path == bytes && error.kind() == io::ErrorKind::IsADirectory
        ));
    }

    #[test]
    fn every_map_and_link_present_is_a_complete_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        for m in MAPS {
            fs::write(dir.path().join(m), b"").expect("touch map");
        }
        for p in programs() {
            fs::write(link_pin(dir.path(), p), b"").expect("touch link");
        }
        assert!(Capture::pins_complete(dir.path()));
        let link = link_pin(dir.path(), "on_exec");
        fs::remove_file(&link).expect("remove link");
        assert!(!Capture::pins_complete(dir.path()));
        fs::write(link, b"").expect("restore link");
        // A set from before private processes were marked is complete, and not current.
        fs::write(dir.path().join(OWNERS_MAP), b"").expect("owners");
        fs::write(dir.path().join(ARGS_MAP), b"").expect("args");
        for (hook, _) in [OUTPUT_HOOK, OUTPUT_AGAIN, EXEC_MARKS] {
            fs::write(link_pin(dir.path(), hook), b"").expect("output hook");
        }
        assert!(!Capture::current_pins(dir.path()));
        for (hook, _) in TASK_HOOKS {
            fs::write(link_pin(dir.path(), hook), b"").expect("task hook");
        }
        // Nor one from before each exec and exit had a second program.
        assert!(!Capture::current_pins(dir.path()));
        for (hook, _) in LIFETIMES_AGAIN {
            fs::write(link_pin(dir.path(), hook), b"").expect("lifetime hook");
        }
        // Nor one from before commands' output was followed.
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(OUT_MAP), b"").expect("out");
        // Nor one from before the level could change.
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(SETTINGS_MAP), b"").expect("settings");
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(PRIVACY_STOP_MAP), b"").expect("privacy stop");
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(LIVE_MAP), b"").unwrap();
        for name in WRITES {
            fs::write(write_program(dir.path(), name), b"").unwrap();
            fs::remove_file(link_pin(dir.path(), name)).unwrap();
        }
        assert!(Capture::pins_complete(dir.path()));
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(RULE_TASKS_MAP), b"").unwrap();
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(PROBE_MAP), b"").unwrap();
        assert!(!Capture::current_pins(dir.path()));
        fs::write(dir.path().join(UNTRACKED_MAP), b"").unwrap();
        assert!(Capture::current_pins(dir.path()));
        for (entry, exit, _) in SPLICE_HOOKS {
            let entry = link_pin(dir.path(), entry);
            let exit = link_pin(dir.path(), exit);
            fs::write(&exit, b"").expect("exit pin alone");
            assert!(!Capture::current_pins(dir.path()));
            fs::write(&entry, b"").expect("complete pair");
            assert!(Capture::current_pins(dir.path()));
            fs::remove_file(&exit).expect("leave entry pin alone");
            assert!(!Capture::current_pins(dir.path()));
            fs::remove_file(&entry).expect("remove optional pair");
            assert!(Capture::current_pins(dir.path()));
        }
        for path in [
            UNTRACKED_MAP,
            OWNERS_MAP,
            PROBE_MAP,
            ARGS_MAP,
            OUT_MAP,
            SETTINGS_MAP,
            PRIVACY_STOP_MAP,
        ]
        .map(|name| dir.path().join(name))
        .into_iter()
        .chain([OUTPUT_HOOK, OUTPUT_AGAIN, EXEC_MARKS].map(|(hook, _)| link_pin(dir.path(), hook)))
        .chain(TASK_HOOKS.map(|(hook, _)| link_pin(dir.path(), hook)))
        .chain(LIFETIMES_AGAIN.map(|(hook, _)| link_pin(dir.path(), hook)))
        {
            fs::remove_file(&path).expect("remove a current pin");
            assert!(!Capture::current_pins(dir.path()), "missing {path:?}");
            fs::write(path, b"").expect("restore pin");
        }
    }
}
