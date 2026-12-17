//! Load the observed-capture eBPF object, attach the validated hook set, and
//! expose the ring buffers and counters.
//!
//! The offsets the programs read from kernel structs are resolved here from
//! BTF and patched into the object's read-only globals before load
//! ([`crate::btf`]). Two ways to get a [`Capture`]:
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
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, Map, MapData, MapError, PerCpuArray, RingBuf};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{FEntry, FExit, Program, ProgramError, TracePoint};
use aya::{Btf as AyaBtf, Ebpf, EbpfLoader};

use crate::btf::{Btf, BtfError};

pub mod live;

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("resolving kernel struct offsets from BTF")]
    Btf(#[from] BtfError),
    #[error("reading kernel BTF for the loader")]
    KernelBtf(#[source] aya::BtfError),
    #[error("incompatible live capture: {0}")]
    Live(&'static str),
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
    #[error("invalid capture level in the kernel: {0}")]
    InvalidLevel(u64),
    #[error("map {0}")]
    Map(&'static str, #[source] aya::maps::MapError),
    #[error("pinning {0}")]
    Pin(PathBuf, #[source] aya::pin::PinError),
    #[error("link for program {0}")]
    Link(&'static str, #[source] aya::programs::links::LinkError),
    #[error("pin directory {0}")]
    PinDir(PathBuf, #[source] io::Error),
    #[error("root's rules name {0} files; the kernel's table holds at most {RULE_FILES_MAX}")]
    RulesFull(usize),
}

/// Read-only globals in the eBPF object and the kernel struct member whose
/// byte offset each one carries: `(global, struct, member)`.
pub const OFFSETS: [(&str, &str, &str); 29] = [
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
    ("OFF_TASK_MM", "task_struct", "mm"),
    ("OFF_MM_ARG_START", "mm_struct", "arg_start"),
    ("OFF_MM_ARG_END", "mm_struct", "arg_end"),
    ("OFF_MM_EXE_FILE", "mm_struct", "exe_file"),
    ("OFF_TASK_SIGNAL", "task_struct", "signal"),
    ("OFF_TASK_EXIT_CODE", "task_struct", "exit_code"),
    ("OFF_TASK_COMM", "task_struct", "comm"),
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
const SPLICE_OFFSETS: [(&str, &str, &str); 8] = [
    ("OFF_FILE_PRIVATE", "file", "private_data"),
    ("OFF_TASK_SPLICE_PIPE", "task_struct", "splice_pipe"),
    ("OFF_PIPE_HEAD", "pipe_inode_info", "head"),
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

/// Where a task's saved registers keep its system call's number and first argument, and the
/// native calls a pty write's descriptor is the first argument of (write, writev, pwritev2):
/// the programs read the descriptor there. Elsewhere none is known.
#[cfg(target_arch = "x86_64")]
const SYSCALL_FRAME: Option<(&str, &str, [u32; 3])> = Some(("orig_ax", "di", [1, 20, 328]));
#[cfg(target_arch = "aarch64")]
const SYSCALL_FRAME: Option<(&str, &str, [u32; 3])> = Some(("syscallno", "orig_x0", [64, 66, 287]));
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYSCALL_FRAME: Option<(&str, &str, [u32; 3])> = None;

const OWNER_OFFSETS: [(&str, &str, &str); 2] = [
    ("OFF_DENTRY_INODE", "dentry", "d_inode"),
    ("OFF_INODE_UID", "inode", "i_uid"),
];

const TRACEPOINTS: [(&str, &str, &str); 2] = [
    ("on_exec", "sched", "sched_process_exec"),
    ("on_exit", "sched", "sched_process_exit"),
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
/// Pins of earlier builds that no program or map here has: removed with the set, or a hook
/// an upgrade replaced would stay attached. The fd stash ran at the entry of every write.
const RETIRED: [&str; 3] = ["link-on_ksys_write", "link-on_do_writev", "FDS"];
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

fn write_program(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("prog-{name}"))
}
/// What records, by program: detached at [`Level::Shells`] and attached again above it. The
/// rest keep private and dark processes marked, and terminals' owners known, whatever the
/// level, so a level raised again finds them right.
/// Exec and exit stay attached so terminal-rule lifetimes are continuous while resuming.
/// Neither sends events at a steady [`Level::Shells`]. Loaded again, a program
/// finds its maps by the descriptors fixed when the object was loaded: every map these use
/// must stay open in the object or in [`Capture`] (the rings, the counters, the level, the
/// dark and untracked sets, the followed commands' `CMD_OF`, `OUT_BUDGET` and `OUT_LIVE`),
/// which `PROBE` and `PTY_OWNERS`, used only by hooks that stay, need not.
const RECORDING: [&str; 4] = [
    "on_ksys_write_ret",
    "on_do_writev_ret",
    "on_pty_write",
    "on_pty_output",
];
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
const TASK_HOOKS: [(&str, &str); 2] = [
    ("on_new_task", "wake_up_new_task"),
    ("on_task_reaped", "release_task"),
];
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

/// Every program name, for link pins.
fn programs() -> impl Iterator<Item = &'static str> {
    TRACEPOINTS
        .iter()
        .map(|(p, _, _)| *p)
        .chain(FENTRIES.iter().map(|(p, _)| *p))
        .chain(FEXITS.iter().map(|(p, _)| *p))
}

fn link_pin(dir: &Path, prog: &str) -> PathBuf {
    dir.join(format!("link-{prog}"))
}

/// Write the kernel's table of rules to hold `files` alone. Stale entries go first, so the table
/// never holds more than the cap; a failure empties it.
fn fill_rules(
    map: &mut HashMap<MapData, [u64; 2], [u32; 3]>,
    files: &[RuleFile],
) -> Result<(), LoadError> {
    let stale: Vec<[u64; 2]> = map
        .keys()
        .filter_map(Result::ok)
        .filter(|key| !files.iter().any(|(f, _)| f == key))
        .collect();
    for key in stale {
        let _ = map.remove(&key);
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
    bytes: RingBuf<MapData>,
    byte_map_id: u32,
    /// The byte ring's data bytes.
    byte_ring_size: u32,
    meta: RingBuf<MapData>,
    args: Option<RingBuf<MapData>>,
    out: Option<RingBuf<MapData>>,
    dark: Option<HashMap<MapData, u32, u8>>,
    /// Root's rules, by each program file's device and inode number.
    rules: Option<HashMap<MapData, [u64; 2], [u32; 3]>>,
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
    pins: Option<PathBuf>,
    /// The splice hooks attached: (entry, exit, function).
    spliced: Vec<(&'static str, &'static str, &'static str)>,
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

/// Relocation and map binding only. Staging a replacement must never write
/// settings, refresh rules, consume rings or attach a second copy of a hook.
struct Loaded {
    ebpf: Ebpf,
    kbtf: AyaBtf,
    reads_files: bool,
    owner: bool,
    splice: bool,
}

impl Loaded {
    fn new(object: &[u8], pins: Option<&Path>, live: bool) -> Result<Self, LoadError> {
        let resolver = Btf::from_sys_fs()?;
        let mut offsets = [0u32; OFFSETS.len()];
        for (slot, (_, st, member)) in offsets.iter_mut().zip(OFFSETS) {
            *slot = resolver.member_offset(st, member)?;
        }

        let kbtf = AyaBtf::from_sys_fs().map_err(LoadError::KernelBtf)?;
        let mut loader = EbpfLoader::new();
        loader.btf(Some(&kbtf));
        // The programs' per-task storage, which aya creates but has no userspace type for.
        loader.allow_unsupported_maps();
        for ((global, _, _), off) in OFFSETS.iter().zip(&offsets) {
            loader.override_global(global, off, true);
        }
        let exit_group_dead =
            resolver.member_offset("trace_event_raw_sched_process_exit", "group_dead");
        let signal_live;
        if let Ok(offset) = &exit_group_dead {
            loader.override_global("OFF_EXIT_GROUP_DEAD", offset, true);
        } else {
            // signal.live is an atomic_t with its integer counter at byte zero.
            signal_live = resolver.member_offset("signal_struct", "live")?;
            loader.override_global("OFF_SIGNAL_LIVE", &signal_live, true);
        }
        let owner_offsets = OWNER_OFFSETS.map(|(_, ty, field)| resolver.member_offset(ty, field));
        for ((global, _, _), off) in OWNER_OFFSETS.iter().zip(&owner_offsets) {
            if let Ok(off) = off {
                loader.override_global(global, off, true);
            }
        }
        let stdio_offsets = STDIO_OFFSETS.map(|(_, ty, field)| resolver.member_offset(ty, field));
        // The descriptor is checked to be one of the tty written, through the task's table of
        // open files: the registers name the last call the task entered, which an io_uring
        // worker or work run at a call's exit did not make for this write.
        let frame = SYSCALL_FRAME
            .filter(|_| stdio_offsets.iter().all(Result::is_ok))
            .and_then(|(nr, arg0, calls)| {
                Some((
                    resolver.member_offset("pt_regs", nr).ok()?,
                    resolver.member_offset("pt_regs", arg0).ok()?,
                    resolver.member_offset("file", "private_data").ok()?,
                    resolver.member_offset("tty_file_private", "tty").ok()?,
                    resolver.member_offset("task_struct", "flags").ok()?,
                    calls,
                ))
            });
        if let Some((nr, arg0, private, tty, flags, [write, writev, pwritev2])) = &frame {
            loader.override_global("OFF_REGS_NR", nr, true);
            loader.override_global("OFF_REGS_ARG0", arg0, true);
            loader.override_global("OFF_FILE_PRIVATE", private, true);
            loader.override_global("OFF_TFP_TTY", tty, true);
            loader.override_global("OFF_TASK_FLAGS", flags, true);
            loader.override_global("NR_WRITE", write, true);
            loader.override_global("NR_WRITEV", writev, true);
            loader.override_global("NR_PWRITEV2", pwritev2, true);
        }
        // The programs read a process's file through these: without them no rule can hold one.
        let rule_offsets = RULE_OFFSETS.map(|(_, ty, field)| resolver.member_offset(ty, field));
        let reads_files =
            stdio_offsets.iter().all(Result::is_ok) && rule_offsets.iter().all(Result::is_ok);
        if reads_files {
            for ((global, _, _), off) in RULE_OFFSETS.iter().zip(&rule_offsets) {
                if let Ok(off) = off {
                    loader.override_global(global, off, true);
                }
            }
        }
        let tasks = tasks_max();
        for map in [PRIVATE_TASKS_MAP, DARK_TASKS_MAP, RULE_TASKS_MAP] {
            loader.map_max_entries(map, tasks);
        }
        if stdio_offsets.iter().all(Result::is_ok) {
            for ((global, _, _), off) in STDIO_OFFSETS.iter().zip(&stdio_offsets) {
                if let Ok(off) = off {
                    loader.override_global(global, off, true);
                }
            }
        }
        let user_slice = user_slice_id();
        let splice = splice_globals(&resolver)
            .inspect_err(|why| eprintln!("ttxd: what commands splice is not kept: {why}"))
            .ok();
        if let Some(g) = &splice {
            for ((global, _, _), off) in SPLICE_OFFSETS.iter().zip(&g.offsets) {
                loader.override_global(global, off, true);
            }
            loader.override_global("PBUF_SIZE", &g.pipe_buffer, true);
            loader.override_global("PAGE_STRUCT_SIZE", &g.page, true);
            loader.override_global("PAGE_OFFSET_BASE_AT", &g.direct_at, true);
            loader.override_global("VMEMMAP_BASE_AT", &g.vmemmap_at, true);
        }
        loader.override_global("USER_SLICE", &user_slice, true);
        let pty_type = resolver.tty_driver_pty_type();
        loader.override_global("TTY_DRIVER_TYPE_PTY", &pty_type, true);
        if let Some(dir) = pins {
            fs::create_dir_all(dir).map_err(|e| LoadError::PinDir(dir.to_path_buf(), e))?;
            for name in PINNED_MAPS {
                loader.map_pin_path(name, dir.join(name));
            }
            if live {
                for name in live::EXTRA_MAPS {
                    loader.map_pin_path(name, dir.join(name));
                }
            }
        }
        Ok(Self {
            ebpf: loader.load(object)?,
            kbtf,
            reads_files,
            owner: owner_offsets.into_iter().all(|off| off.is_ok()),
            splice: splice.is_some(),
        })
    }
}

impl Capture {
    /// Loads `object`, patches the BTF-resolved offsets, attaches every
    /// hook, and takes the ring buffers and counters. With `pins`, every map
    /// and link is pinned under that bpffs directory (created if needed);
    /// maps already pinned there are reused rather than recreated. `object` is the compiled eBPF
    /// ELF (`ttx-bpf-object` embeds it).
    pub fn attach(object: &[u8], pins: Option<&Path>) -> Result<Capture, LoadError> {
        Capture::attach_with_rules(object, pins, &[])
    }

    /// [`attach`](Self::attach), with root's rules in the kernel's table before any program
    /// is attached: no exec goes unheld in between.
    pub fn attach_with_rules(
        object: &[u8],
        pins: Option<&Path>,
        rules: &[RuleFile],
    ) -> Result<Capture, LoadError> {
        Self::install(object, pins, rules, None)
    }

    fn install(
        object: &[u8],
        pins: Option<&Path>,
        rules: &[RuleFile],
        dispatcher: Option<&[u8]>,
    ) -> Result<Capture, LoadError> {
        let mut loaded = Loaded::new(object, pins, dispatcher.is_some())?;
        let dispatch_maps = if let (Some(dir), Some(dispatcher)) = (pins, dispatcher) {
            live::install(&mut loaded, dir, dispatcher)?
        } else {
            Vec::new()
        };
        let Loaded {
            mut ebpf,
            kbtf,
            reads_files,
            owner,
            splice,
        } = loaded;
        let mut settings: Array<MapData, u64> = Array::try_from(take_map(&mut ebpf, SETTINGS_MAP)?)
            .map_err(|e| LoadError::Map(SETTINGS_MAP, e))?;
        let mut privacy_stop: Array<MapData, u32> =
            Array::try_from(take_map(&mut ebpf, PRIVACY_STOP_MAP)?)
                .map_err(|e| LoadError::Map(PRIVACY_STOP_MAP, e))?;
        // Root's rules are in place before anything is attached. A table that cannot be
        // written (fill_rules empties it) or read (no file offsets) holds no one: recording is
        // stopped before the programs attach, as for a failed privacy mark, and the daemon,
        // setting the table again, says why (rather than exiting and starting again and again).
        let mut rule_map: HashMap<MapData, [u64; 2], [u32; 3]> =
            HashMap::try_from(take_map(&mut ebpf, RULE_FILES_MAP)?)
                .map_err(|e| LoadError::Map(RULE_FILES_MAP, e))?;
        let filled = if reads_files && rules.len() <= RULE_FILES_MAX {
            fill_rules(&mut rule_map, rules).is_ok()
        } else {
            rules.is_empty()
        };
        if !filled {
            privacy_stop
                .set(0, 1, 0)
                .map_err(|e| LoadError::Map(PRIVACY_STOP_MAP, e))?;
        }
        let level = starts_at();
        settings
            .set(0, level as u64, 0)
            .map_err(|e| LoadError::Map(SETTINGS_MAP, e))?;

        for hook in TRACEPOINTS {
            attach_tracepoint(&mut ebpf, pins, hook)?;
        }
        for hook in FENTRIES.into_iter().chain(TASK_HOOKS) {
            attach_fentry(&mut ebpf, &kbtf, pins, hook)?;
        }
        for hook in FEXITS {
            attach_fexit(&mut ebpf, &kbtf, pins, hook)?;
        }
        attach_fexit(&mut ebpf, &kbtf, pins, OUTPUT_HOOK)?;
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
                let attached = match attach_fexit(&mut ebpf, &kbtf, pins, (exit, func)) {
                    Ok(()) => {
                        let attached = attach_fentry(&mut ebpf, &kbtf, pins, (entry, func));
                        if attached.is_err() {
                            detach(&mut ebpf, pins, exit)?;
                            detach(&mut ebpf, None, entry)?;
                        }
                        attached
                    }
                    Err(error) => {
                        detach(&mut ebpf, None, exit)?;
                        Err(error)
                    }
                };
                match attached {
                    Ok(()) => spliced.push((entry, exit, func)),
                    Err(e) => {
                        eprintln!("ttxd: what commands splice through {func} is not kept: {e}")
                    }
                }
            }
        }
        let owner_available = owner
            && (dispatcher.is_none()
                || pins.is_some_and(|dir| live::table(dir, OWNER_HOOK.0).exists()))
            && attach_fexit(&mut ebpf, &kbtf, pins, OWNER_HOOK).is_ok();
        if let (Some(dir), Some(_)) = (pins, dispatcher) {
            live::initialize(dir, object_id(object))?;
        }
        let (bytes, byte_map_id, byte_ring_size) = byte_ring(take_map(&mut ebpf, "BYTES")?)?;
        let meta = ring(&mut ebpf, "META")?;
        let args = ring(&mut ebpf, ARGS_MAP)?;
        let out = ring(&mut ebpf, OUT_MAP)?;
        let dark = HashMap::try_from(take_map(&mut ebpf, DARK_TASKS_MAP)?)
            .map_err(|e| LoadError::Map(DARK_TASKS_MAP, e))?;
        let rule_tasks = HashMap::try_from(take_map(&mut ebpf, RULE_TASKS_MAP)?)
            .map_err(|e| LoadError::Map(RULE_TASKS_MAP, e))?;
        let stats = PerCpuArray::try_from(take_map(&mut ebpf, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;
        let untracked = HashMap::try_from(take_map(&mut ebpf, "UNTRACKED")?)
            .map_err(|e| LoadError::Map("UNTRACKED", e))?;
        let owners = HashMap::try_from(take_map(&mut ebpf, OWNERS_MAP)?)
            .map_err(|e| LoadError::Map(OWNERS_MAP, e))?;
        let probe = take_map(&mut ebpf, PROBE_MAP)
            .ok()
            .and_then(|map| HashMap::try_from(map).ok());

        let out_live = Array::try_from(take_map(&mut ebpf, LIVE_MAP)?)
            .map_err(|e| LoadError::Map(LIVE_MAP, e))?;
        let mut capture = Capture {
            out_live: Some(out_live),
            draining_writes: false,
            _ebpf: Some(ebpf),
            _dispatch_maps: dispatch_maps,
            bytes,
            byte_map_id,
            byte_ring_size,
            meta,
            args: Some(args),
            out: Some(out),
            dark: Some(dark),
            rules: reads_files.then_some(rule_map),
            rule_tasks: Some(rule_tasks),
            stats,
            untracked: Some(Untracked(untracked)),
            owners: owner_available.then_some(PtyOwners(owners)),
            probe: probe.map(Probe),
            settings: Some(settings),
            privacy_stop: Some(privacy_stop),
            pins: pins.map(Path::to_path_buf),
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
            if actual == Level::Shells
                && level != Level::Shells
                && let Err(error) = self.recording_hooks(Level::Shells)
            {
                eprintln!("ttxd: detach hooks after a failed level change: {error}");
            }
        }
        result
    }

    fn switch_level(&mut self, level: Level) -> Result<bool, LoadError> {
        if level == Level::Shells {
            self.write_level(Level::Shells)?;
        }
        self.recording_hooks(level)?;

        // A recently unpinned link may still be retiring. Load the other
        // hooks first, then require both write links before admitting work.
        if level == Level::Pipes {
            self.write_links(true)?;
        }
        if level != Level::Shells {
            self.write_level(level)?;
        }
        self.draining_writes = level != Level::Pipes && self.out_live.is_some();
        self.finish_writes()?;
        Ok(self.detached)
    }

    fn write_level(&mut self, level: Level) -> Result<(), LoadError> {
        self.settings
            .as_mut()
            .ok_or(LoadError::MissingMap(SETTINGS_MAP))?
            .set(0, level as u64, 0)
            .map_err(|error| LoadError::Map(SETTINGS_MAP, error))
    }

    fn recording_hooks(&mut self, level: Level) -> Result<(), LoadError> {
        let Some(ebpf) = self._ebpf.as_ref() else {
            return Ok(());
        };
        let mut hooks: Vec<_> = RECORDING
            .into_iter()
            .filter(|name| !WRITES.contains(name))
            .collect();
        for (entry, exit, _) in &self.spliced {
            hooks.extend([*entry, *exit]);
        }
        if level != Level::Shells {
            if hooks.iter().all(|&name| loaded(ebpf, name)) {
                return Ok(());
            }
            self.write_level(Level::Shells)?;
        }
        let ebpf = self._ebpf.as_mut().expect("checked above");
        let pins = self.pins.as_deref();

        // Each hook is taken to where it should be from where it is, so a switch that failed
        // part way is finished by asking again. Entries before their exits on the way down,
        // exits first on the way up.
        let result = if level == Level::Shells {
            hooks.iter().try_for_each(|&name| detach(ebpf, pins, name))
        } else {
            // A call under way as its exit went keeps its entry's mark: they go before the
            // exits can meet them.
            for name in STASHES {
                clear_keys(ebpf, name);
            }
            AyaBtf::from_sys_fs()
                .map_err(LoadError::KernelBtf)
                .and_then(|kbtf| {
                    hooks.iter().rev().try_for_each(|&name| {
                        if loaded(ebpf, name) {
                            return Ok(());
                        }
                        // Loaded is attached: one whose attaching failed is taken off again.
                        reattach(ebpf, &kbtf, pins, name, &self.spliced).inspect_err(|_| {
                            if loaded(ebpf, name) {
                                let _ = unload(ebpf, name);
                            }
                        })
                    })
                })
        };
        self.detached = !hooks.iter().any(|&name| loaded(ebpf, name));
        result
    }

    /// A downgrade stops starting commands. Keep following existing destinations until
    /// the last budget retires. No map reads in steady state.
    pub fn finish_writes(&mut self) -> Result<(), LoadError> {
        if self.draining_writes
            && let Some(live) = &self.out_live
            && live.get(&0, 0).map_err(|e| LoadError::Map(LIVE_MAP, e))? == 0
        {
            self.write_links(false)?;
            self.draining_writes = false;
        }
        Ok(())
    }

    /// Keep a loaded program separate from the attachment. A daemon taking over
    /// the pins can attach the very same program with the very same maps.
    fn write_links(&mut self, enable: bool) -> Result<(), LoadError> {
        if self.out_live.is_none() {
            return Ok(());
        }
        let Some(dir) = self.pins.as_deref() else {
            let Some(ebpf) = self._ebpf.as_mut() else {
                return Ok(());
            };
            let mut btf = None;
            for name in WRITES {
                if enable && !loaded(ebpf, name) {
                    let btf = match btf.as_ref() {
                        Some(btf) => btf,
                        None => btf.insert(AyaBtf::from_sys_fs().map_err(LoadError::KernelBtf)?),
                    };
                    reattach(ebpf, btf, None, name, &self.spliced).inspect_err(|_| {
                        if loaded(ebpf, name) {
                            let _ = unload(ebpf, name);
                        }
                    })?;
                } else if !enable {
                    detach(ebpf, None, name)?;
                }
            }
            return Ok(());
        };
        let deadline = Instant::now() + Duration::from_millis(150);
        for name in WRITES {
            let path = link_pin(dir, name);
            if enable {
                if !path
                    .try_exists()
                    .map_err(|e| LoadError::PinDir(path.clone(), e))?
                {
                    let mut prog = FExit::from_pin(write_program(dir, name))
                        .map_err(|e| LoadError::Program(name, e))?;
                    let id = attach_pinned(deadline, || prog.attach())
                        .map_err(|e| LoadError::Program(name, e))?;
                    let link = prog
                        .take_link(id)
                        .map_err(|e| LoadError::Program(name, e))?;
                    pin_link(link.into(), &path)?;
                }
            } else if let Err(e) = fs::remove_file(&path)
                && e.kind() != io::ErrorKind::NotFound
            {
                return Err(LoadError::PinDir(path, e));
            }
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
        let (bytes, byte_map_id, byte_ring_size) = byte_ring(pinned_map(pins, "BYTES")?)?;
        let meta = pinned_ring(pins, "META")?;
        let stats = PerCpuArray::try_from(pinned_map(pins, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;
        Ok(Capture {
            out_live: if pins.join(LIVE_MAP).exists() {
                Some(
                    Array::try_from(pinned_map(pins, LIVE_MAP)?)
                        .map_err(|e| LoadError::Map(LIVE_MAP, e))?,
                )
            } else {
                None
            },
            draining_writes: false,
            settings: pinned_map(pins, SETTINGS_MAP)
                .ok()
                .and_then(|map| Array::try_from(map).ok()),
            privacy_stop: if pins
                .join(PRIVACY_STOP_MAP)
                .try_exists()
                .map_err(|error| LoadError::PinDir(pins.join(PRIVACY_STOP_MAP), error))?
            {
                Some(
                    Array::try_from(pinned_map(pins, PRIVACY_STOP_MAP)?)
                        .map_err(|error| LoadError::Map(PRIVACY_STOP_MAP, error))?,
                )
            } else {
                None
            },
            pins: Some(pins.to_path_buf()),
            spliced: Vec::new(),
            detached: false,
            _ebpf: None,
            _dispatch_maps: Vec::new(),
            bytes,
            byte_map_id,
            byte_ring_size,
            meta,
            args: pinned_ring(pins, ARGS_MAP).ok(),
            out: pinned_ring(pins, OUT_MAP).ok(),
            dark: pinned_map(pins, DARK_TASKS_MAP)
                .ok()
                .and_then(|map| HashMap::try_from(map).ok()),
            rules: pinned_map(pins, RULE_FILES_MAP)
                .ok()
                .and_then(|map| HashMap::try_from(map).ok()),
            rule_tasks: if pins
                .join(RULE_TASKS_MAP)
                .try_exists()
                .map_err(|error| LoadError::PinDir(pins.join(RULE_TASKS_MAP), error))?
            {
                Some(
                    HashMap::try_from(pinned_map(pins, RULE_TASKS_MAP)?)
                        .map_err(|error| LoadError::Map(RULE_TASKS_MAP, error))?,
                )
            } else {
                None
            },
            stats,
            untracked: Capture::pinned_untracked(pins)?,
            owners: link_pin(pins, OWNER_HOOK.0)
                .exists()
                .then(|| pinned_map(pins, OWNERS_MAP).ok())
                .flatten()
                .and_then(|m| HashMap::try_from(m).ok())
                .map(PtyOwners),
            // Only this daemon holds the pin lock. Discard requests left by a
            // killed daemon before serving any probe under a reused thread id.
            probe: pinned_map(pins, PROBE_MAP).ok().and_then(|map| {
                let mut probe = Probe(HashMap::try_from(map).ok()?);
                let stale = probe.0.keys().collect::<Result<Vec<_>, _>>().ok()?;
                for key in stale {
                    probe.0.remove(&key).ok()?;
                }
                Some(probe)
            }),
        })
    }

    /// This identity survives hook and ring replacement while the same
    /// held processes are tracked. Older installations may have no table.
    pub fn pinned_rule_map_id(pins: &Path) -> Result<Option<u32>, LoadError> {
        let path = pins.join(RULE_TASKS_MAP);
        if !path
            .try_exists()
            .map_err(|e| LoadError::PinDir(path.clone(), e))?
        {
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

    /// Only a capture that predates untracking can safely lack this pin.
    /// A running hook can still have private terminals in an unpinned map.
    pub fn pinned_untracked(pins: &Path) -> Result<Option<Untracked>, LoadError> {
        let path = pins.join(UNTRACKED_MAP);
        if !path.try_exists().map_err(|e| LoadError::PinDir(path, e))? {
            for name in [
                PROBE_MAP,
                PRIVATE_TASKS_MAP,
                DARK_TASKS_MAP,
                PRIVACY_STOP_MAP,
                RULE_TASKS_MAP,
            ] {
                let path = pins.join(name);
                if path.try_exists().map_err(|e| LoadError::PinDir(path, e))? {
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
        MAPS.iter().all(|m| pins.join(m).exists())
            && programs().all(|p| {
                link_pin(pins, p).exists()
                    || (WRITES.contains(&p) && write_program(pins, p).exists())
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
            && TASK_HOOKS.iter().all(|(p, _)| link_pin(pins, p).exists())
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
    pub fn replace_with_dispatcher(
        object: &[u8],
        pins: &Path,
        rules: &[RuleFile],
        dispatcher: Option<&[u8]>,
    ) -> Result<Capture, LoadError> {
        // Check even a partial set before removing any of its evidence.
        Self::pinned_untracked(pins)?;

        // Keep inheriting privacy and retiring released keys while the
        // old programs are unpinned and their replacements attach.
        let mut tables = Vec::new();
        let mut lifecycle = Vec::new();

        // Exec also marks held programs and their descendants. Keep the
        // old rules effective until the new exec hook is attached.
        for name in [
            "on_exec",
            "on_ctty",
            "on_release",
            TASK_HOOKS[0].0,
            TASK_HOOKS[1].0,
        ] {
            let path = link_pin(pins, name);
            if path.exists() {
                // Removing the last userspace reference empties a program array.
                let table = live::table(pins, name);
                if table.exists() {
                    tables.push(MapData::from_pin(table).map_err(|e| LoadError::Map(name, e))?);
                }
                lifecycle.push(PinnedLink::from_pin(path).map_err(|e| LoadError::Link(name, e))?);
            }
        }
        Self::remove_pins(pins, true)?;
        let capture = Self::install(object, Some(pins), rules, dispatcher);
        drop(lifecycle);
        capture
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
            paths.push(pins.join(UNTRACKED_MAP));
            paths.push(pins.join(PRIVATE_TASKS_MAP));
            paths.push(pins.join(DARK_TASKS_MAP));
            paths.push(pins.join(RULE_TASKS_MAP));
            paths.push(pins.join(PRIVACY_STOP_MAP));
        }
        paths.extend(TASK_HOOKS.iter().map(|(p, _)| link_pin(pins, p)));
        paths.extend(programs().map(|p| link_pin(pins, p)));
        paths.extend(WRITES.map(|p| write_program(pins, p)));
        paths.extend(RETIRED.iter().map(|name| pins.join(name)));
        paths.push(link_pin(pins, OWNER_HOOK.0));
        paths.push(link_pin(pins, OUTPUT_HOOK.0));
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

    /// The byte-event ring (pty_write output and input).
    pub fn bytes(&mut self) -> &mut RingBuf<MapData> {
        &mut self.bytes
    }

    /// Kernel identity of this byte ring within the current boot.
    pub fn byte_map_id(&self) -> u32 {
        self.byte_map_id
    }

    /// The byte ring's data bytes, for a reader that maps it.
    pub fn byte_ring_size(&self) -> u32 {
        self.byte_ring_size
    }

    /// Kernel output loss total, if this pinned build counted it.
    pub fn output_loss(&self) -> Result<Option<u64>, aya::maps::MapError> {
        let index = ttx_bpf_event::STAT_LOST_OUTPUT_BYTES;
        (index < self.stats.len())
            .then(|| self.stat(index))
            .transpose()
    }

    /// The meta-event ring (exec, exit, handoff).
    pub fn meta(&mut self) -> &mut RingBuf<MapData> {
        &mut self.meta
    }

    /// The ring of what recorded commands write; none on a set pinned before there was one.
    pub fn out(&mut self) -> Option<&mut RingBuf<MapData>> {
        self.out.as_mut()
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
    /// Whole or not at all: a table that could not be written is emptied (and the caller,
    /// told, stops recording).
    pub fn set_rules(&mut self, files: &[RuleFile]) -> Result<(), LoadError> {
        let Some(map) = self.rules.as_mut() else {
            return Err(LoadError::MissingMap(RULE_FILES_MAP));
        };
        if files.len() > RULE_FILES_MAX {
            return Err(LoadError::RulesFull(files.len()));
        }
        fill_rules(map, files)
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
    pub fn args(&mut self) -> Option<&mut RingBuf<MapData>> {
        self.args.as_mut()
    }

    /// The byte ring together with the counters, for a reader that must
    /// consult a counter while it still holds a ring item.
    pub fn bytes_and_counters(&mut self) -> (&mut RingBuf<MapData>, Counters<'_>) {
        (&mut self.bytes, Counters(&self.stats))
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

/// The old link can outlive its pin briefly. Only retry that syscall
/// error, sharing one wait budget across both return hooks.
fn attach_pinned<T>(
    deadline: Instant,
    mut attach: impl FnMut() -> Result<T, ProgramError>,
) -> Result<T, ProgramError> {
    let mut delay = Duration::from_millis(1);
    loop {
        match attach() {
            Err(ProgramError::SyscallError(e))
                if e.io_error.kind() == io::ErrorKind::ResourceBusy =>
            {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(ProgramError::SyscallError(e));
                }
                std::thread::sleep(delay.min(left));
                delay = (delay * 2).min(Duration::from_millis(8));
            }
            result => return result,
        }
    }
}

/// A view of the kernel counters.
#[derive(Clone, Copy)]
pub struct Counters<'a>(&'a PerCpuArray<MapData, u64>);

impl Counters<'_> {
    /// Sum of a kernel counter across CPUs, capped at `u64::MAX`.
    pub fn stat(&self, index: u32) -> Result<u64, aya::maps::MapError> {
        let values = self.0.get(&index, 0)?;
        Ok(values.iter().copied().fold(0, u64::saturating_add))
    }
}

/// Take a program by name and coerce it to its concrete type.
fn program<'a, T>(ebpf: &'a mut Ebpf, name: &'static str) -> Result<&'a mut T, LoadError>
where
    &'a mut T: TryFrom<&'a mut aya::programs::Program, Error = aya::programs::ProgramError>,
{
    let prog = ebpf
        .program_mut(name)
        .ok_or(LoadError::MissingProgram(name))?;
    prog.try_into().map_err(|e| LoadError::Program(name, e))
}

/// Load, attach, and optionally pin one tracepoint.
fn attach_tracepoint(
    ebpf: &mut Ebpf,
    pins: Option<&Path>,
    (prog, category, name): (&'static str, &str, &str),
) -> Result<(), LoadError> {
    let tp: &mut TracePoint = program(ebpf, prog)?;
    tp.load().map_err(|e| LoadError::Program(prog, e))?;
    let id = tp
        .attach(category, name)
        .map_err(|e| LoadError::Program(prog, e))?;
    if let Some(dir) = pins {
        let link: FdLink = tp
            .take_link(id)
            .map_err(|e| LoadError::Program(prog, e))?
            .try_into()
            .map_err(|e| LoadError::Link(prog, e))?;
        pin_link(link, &link_pin(dir, prog))?;
    }
    Ok(())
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

/// Release one program. Pass the pin directory only when this attachment owns the link pin.
fn detach(ebpf: &mut Ebpf, pins: Option<&Path>, name: &'static str) -> Result<(), LoadError> {
    if let Some(dir) = pins {
        let path = link_pin(dir, name);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(LoadError::PinDir(path, error));
            }
            _ => {}
        }
    }
    if loaded(ebpf, name) {
        unload(ebpf, name)?;
    }
    Ok(())
}

/// Detach and unload one program, which stays in the object to be loaded again.
fn unload(ebpf: &mut Ebpf, name: &'static str) -> Result<(), LoadError> {
    let unloaded = match ebpf.program_mut(name) {
        Some(Program::TracePoint(p)) => p.unload(),
        Some(Program::FEntry(p)) => p.unload(),
        Some(Program::FExit(p)) => p.unload(),
        _ => return Err(LoadError::MissingProgram(name)),
    };
    unloaded.map_err(|e| LoadError::Program(name, e))
}

/// Load and attach again one program [`unload`] took off, where it was before.
fn reattach(
    ebpf: &mut Ebpf,
    btf: &AyaBtf,
    pins: Option<&Path>,
    name: &'static str,
    spliced: &[(&'static str, &'static str, &'static str)],
) -> Result<(), LoadError> {
    if let Some(&hook) = TRACEPOINTS.iter().find(|(p, _, _)| *p == name) {
        return attach_tracepoint(ebpf, pins, hook);
    }
    if let Some(&hook) = FENTRIES.iter().find(|(p, _)| *p == name) {
        return attach_fentry(ebpf, btf, pins, hook);
    }
    if let Some(&hook) = FEXITS
        .iter()
        .chain([&OUTPUT_HOOK])
        .find(|(p, _)| *p == name)
    {
        return attach_fexit(ebpf, btf, pins, hook);
    }
    match spliced
        .iter()
        .find(|(entry, exit, _)| *entry == name || *exit == name)
    {
        Some(&(entry, _, func)) if entry == name => attach_fentry(ebpf, btf, pins, (name, func)),
        Some(&(_, _, func)) => attach_fexit(ebpf, btf, pins, (name, func)),
        None => Err(LoadError::MissingProgram(name)),
    }
}

/// Load, attach, and optionally pin one entry trampoline.
fn attach_fentry(
    ebpf: &mut Ebpf,
    btf: &AyaBtf,
    pins: Option<&Path>,
    (prog, func): (&'static str, &str),
) -> Result<(), LoadError> {
    let f: &mut FEntry = program(ebpf, prog)?;
    f.load(func, btf).map_err(|e| LoadError::Program(prog, e))?;
    let id = f.attach().map_err(|e| LoadError::Program(prog, e))?;
    if let Some(dir) = pins {
        let link: FdLink = f
            .take_link(id)
            .map_err(|e| LoadError::Program(prog, e))?
            .into();
        pin_link(link, &link_pin(dir, prog))?;
    }
    Ok(())
}

/// [`SPLICE_OFFSETS`], then the sizes of a pipe buffer and a page's struct and where the
/// kernel keeps the direct map's base and the page array's: x86-64 alone, where both are
/// variables (`CONFIG_RANDOMIZE_MEMORY`) whose addresses root reads in `/proc/kallsyms`.
fn splice_globals(btf: &Btf) -> Result<SpliceGlobals, String> {
    if !cfg!(target_arch = "x86_64") {
        return Err("not x86-64".into());
    }
    let mut offsets = [0u32; SPLICE_OFFSETS.len()];
    for (slot, (_, ty, field)) in offsets.iter_mut().zip(SPLICE_OFFSETS) {
        *slot = btf.member_offset(ty, field).map_err(|e| e.to_string())?;
    }
    let syms = fs::read_to_string("/proc/kallsyms").map_err(|e| format!("/proc/kallsyms: {e}"))?;
    let (direct_at, vmemmap_at) =
        kallsyms(&syms).ok_or("/proc/kallsyms does not show page_offset_base and vmemmap_base")?;
    Ok(SpliceGlobals {
        offsets,
        pipe_buffer: btf.struct_size("pipe_buffer").map_err(|e| e.to_string())?,
        page: u64::from(btf.struct_size("page").map_err(|e| e.to_string())?),
        direct_at,
        vmemmap_at,
    })
}

struct SpliceGlobals {
    offsets: [u32; SPLICE_OFFSETS.len()],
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

/// Load, attach, and optionally pin one exit trampoline.
fn attach_fexit(
    ebpf: &mut Ebpf,
    btf: &AyaBtf,
    pins: Option<&Path>,
    (prog, func): (&'static str, &str),
) -> Result<(), LoadError> {
    let f: &mut FExit = program(ebpf, prog)?;
    f.load(func, btf).map_err(|e| LoadError::Program(prog, e))?;
    if let Some(dir) = pins
        && WRITES.contains(&prog)
    {
        let path = write_program(dir, prog);
        f.pin(&path).map_err(|e| LoadError::Pin(path, e))?;
    }
    let id = f.attach().map_err(|e| LoadError::Program(prog, e))?;
    if let Some(dir) = pins {
        let link: FdLink = f
            .take_link(id)
            .map_err(|e| LoadError::Program(prog, e))?
            .into();
        pin_link(link, &link_pin(dir, prog))?;
    }
    Ok(())
}

fn take_map(ebpf: &mut Ebpf, name: &'static str) -> Result<aya::maps::Map, LoadError> {
    ebpf.take_map(name).ok_or(LoadError::MissingMap(name))
}

fn ring(ebpf: &mut Ebpf, name: &'static str) -> Result<RingBuf<MapData>, LoadError> {
    RingBuf::try_from(take_map(ebpf, name)?).map_err(|e| LoadError::Map(name, e))
}

/// The byte ring, its kernel id, and its data bytes.
fn byte_ring(map: Map) -> Result<(RingBuf<MapData>, u32, u32), LoadError> {
    let Map::RingBuf(data) = map else {
        return Err(LoadError::WrongMapType("BYTES"));
    };
    let info = data.info().map_err(|e| LoadError::Map("BYTES", e))?;
    let ring = RingBuf::try_from(Map::RingBuf(data)).map_err(|e| LoadError::Map("BYTES", e))?;
    Ok((ring, info.id(), info.max_entries()))
}

fn pin_link(link: FdLink, path: &Path) -> Result<(), LoadError> {
    link.pin(path)
        .map(|_| ())
        .map_err(|e| LoadError::Pin(path.to_path_buf(), e))
}

fn pinned_map(pins: &Path, name: &'static str) -> Result<Map, LoadError> {
    MapData::from_pin(pins.join(name))
        .and_then(Map::from_map_data)
        .map_err(|error| LoadError::Map(name, error))
}

fn pinned_ring(pins: &Path, name: &'static str) -> Result<RingBuf<MapData>, LoadError> {
    RingBuf::try_from(pinned_map(pins, name)?).map_err(|e| LoadError::Map(name, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_retiring_link_can_delay_attachment() {
        let failed = |kind| {
            Err(ProgramError::SyscallError(aya::sys::SyscallError {
                call: "bpf_raw_tracepoint_open",
                io_error: io::Error::from(kind),
            }))
        };
        let busy = io::ErrorKind::ResourceBusy;
        let later = Instant::now() + Duration::from_secs(5);
        let mut transient = [failed(busy), Ok(7)].into_iter();
        assert_eq!(
            attach_pinned(later, || transient.next().unwrap()).unwrap(),
            7
        );
        for (deadline, kind) in [
            (Instant::now(), busy),
            (later, io::ErrorKind::PermissionDenied),
        ] {
            let mut permanent = [failed(kind)].into_iter();
            assert!(matches!(
                attach_pinned(deadline, || permanent.next().unwrap()),
                Err(ProgramError::SyscallError(e)) if e.io_error.kind() == kind
            ));
        }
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
        let known: Vec<&str> = TRACEPOINTS
            .iter()
            .map(|(p, _, _)| *p)
            .chain(
                FENTRIES
                    .iter()
                    .chain(FEXITS.iter())
                    .chain([&OUTPUT_HOOK])
                    .map(|(p, _)| *p),
            )
            .collect();
        for name in RECORDING {
            assert!(known.contains(&name), "{name} cannot be attached again");
        }
        assert!(
            !RECORDING.contains(&"on_exec"),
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
        let retired: Vec<_> = RETIRED.iter().map(|name| dir.path().join(name)).collect();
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
        fs::write(link_pin(dir.path(), OUTPUT_HOOK.0), b"").expect("output hook");
        assert!(!Capture::current_pins(dir.path()));
        for (hook, _) in TASK_HOOKS {
            fs::write(link_pin(dir.path(), hook), b"").expect("task hook");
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
        .chain([link_pin(dir.path(), OUTPUT_HOOK.0)])
        .chain(TASK_HOOKS.map(|(hook, _)| link_pin(dir.path(), hook)))
        {
            fs::remove_file(&path).expect("remove a current pin");
            assert!(!Capture::current_pins(dir.path()), "missing {path:?}");
            fs::write(path, b"").expect("restore pin");
        }
    }
}
