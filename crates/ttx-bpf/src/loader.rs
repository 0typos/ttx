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

use aya::maps::{HashMap, Map, MapData, PerCpuArray, RingBuf};
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{FEntry, FExit, TracePoint};
use aya::{Btf as AyaBtf, Ebpf, EbpfLoader};

use crate::btf::{Btf, BtfError};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("resolving kernel struct offsets from BTF")]
    Btf(#[from] BtfError),
    #[error("reading kernel BTF for the loader")]
    KernelBtf(#[source] aya::BtfError),
    #[error("loading the eBPF object")]
    Ebpf(#[from] aya::EbpfError),
    #[error("program {0} missing from the object")]
    MissingProgram(&'static str),
    #[error("program {0}")]
    Program(&'static str, #[source] aya::programs::ProgramError),
    #[error("map {0} missing from the object")]
    MissingMap(&'static str),
    #[error("map {0} has an unexpected type")]
    WrongMapType(&'static str),
    #[error("map {0}")]
    Map(&'static str, #[source] aya::maps::MapError),
    #[error("pinning {0}")]
    Pin(PathBuf, #[source] aya::pin::PinError),
    #[error("link for program {0}")]
    Link(&'static str, #[source] aya::programs::links::LinkError),
    #[error("pin directory {0}")]
    PinDir(PathBuf, #[source] io::Error),
}

/// Read-only globals in the eBPF object and the kernel struct member whose
/// byte offset each one carries: `(global, struct, member)`.
pub const OFFSETS: [(&str, &str, &str); 22] = [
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
    ("OFF_TASK_SIGNAL", "task_struct", "signal"),
    ("OFF_TASK_EXIT_CODE", "task_struct", "exit_code"),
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

const OWNER_OFFSETS: [(&str, &str, &str); 2] = [
    ("OFF_DENTRY_INODE", "dentry", "d_inode"),
    ("OFF_INODE_UID", "inode", "i_uid"),
];

const TRACEPOINTS: [(&str, &str, &str); 2] = [
    ("on_exec", "sched", "sched_process_exec"),
    ("on_exit", "sched", "sched_process_exit"),
];
const FENTRIES: [(&str, &str); 5] = [
    ("on_ksys_write", "ksys_write"),
    ("on_do_writev", "do_writev"),
    ("on_pty_write", "pty_write"),
    ("on_release", "release_tty"),
    ("on_ctty", "__proc_set_tty"),
];
const FEXITS: [(&str, &str); 3] = [
    ("on_ksys_write_ret", "ksys_write"),
    ("on_do_writev_ret", "do_writev"),
    ("on_jobctrl", "tty_jobctrl_ioctl"),
];
const MAPS: [&str; 4] = ["BYTES", "META", "STATS", "FDS"];
/// Pinned too, but not part of a complete set: a set pinned by a build
/// from before untracking existed is still drained and replaced properly.
const UNTRACKED_MAP: &str = "UNTRACKED";
const OWNERS_MAP: &str = "PTY_OWNERS";
/// What programs were started with. Added after the core set.
const ARGS_MAP: &str = "ARGS";
/// The cgroup every login user's processes are under.
const USER_SLICE: &str = "/sys/fs/cgroup/user.slice";
/// Whether what commands are started with is read at all: off unless the daemon was asked
/// to record commands. With no slice named, the kernel programs read none.
static ARGUMENTS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether what recorded commands write to their standard output and error is followed:
/// off unless asked for. Fixed in the programs when they are loaded.
static OUTPUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Have the programs attached from here on follow what recorded commands write.
pub fn record_output(on: bool) {
    OUTPUT.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the programs attached from here on follow what recorded commands write.
pub fn output_recorded() -> bool {
    OUTPUT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Have the programs attached from here on read what commands in login users' sessions are
/// started with.
pub fn record_arguments(on: bool) {
    ARGUMENTS.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// The cgroup id the programs are told to read arguments beneath: 0 when recording is off
/// or there is no such slice. A cgroup's id is its directory's inode number. Fixed in the
/// programs when they are loaded, so a daemon taking over a pinned set compares it with the
/// one that set was loaded with.
pub fn user_slice_id() -> u64 {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(USER_SLICE)
        .ok()
        .filter(|_| ARGUMENTS.load(std::sync::atomic::Ordering::Relaxed))
        .map_or(0, |meta| meta.ino())
}
/// The processes of private terminals' trees: kept wherever the untracked set is.
const PRIVATE_TASKS_MAP: &str = "PRIVATE_TASKS";
/// The processes begun under dark terminals: kept with it too.
const DARK_TASKS_MAP: &str = "DARK_TASKS";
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
    bytes: RingBuf<MapData>,
    byte_map_id: u32,
    meta: RingBuf<MapData>,
    args: Option<RingBuf<MapData>>,
    out: Option<RingBuf<MapData>>,
    dark: Option<HashMap<MapData, u32, u8>>,
    stats: PerCpuArray<MapData, u64>,
    untracked: Option<Untracked>,
    owners: Option<PtyOwners>,
    probe: Option<Probe>,
}

/// Asks the kernel which tty object a descriptor is. Only the process that
/// loaded the programs has it: a daemon that took over pinned programs
/// cannot ask.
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
    pub fn insert(&mut self, tty_ptr: u64) -> Result<(), aya::maps::MapError> {
        self.0.insert(tty_ptr, 1, 0)
    }

    /// Untracked for `ttx private`: the kernel makes a terminal opened and
    /// led from it private too.
    pub fn insert_private(&mut self, tty_ptr: u64) -> Result<(), aya::maps::MapError> {
        self.0.insert(tty_ptr, 2, 0)
    }

    pub fn remove(&mut self, tty_ptr: u64) -> Result<(), aya::maps::MapError> {
        match self.0.remove(&tty_ptr) {
            Err(aya::maps::MapError::KeyNotFound) => Ok(()),
            other => other,
        }
    }

    pub fn contains(&self, tty_ptr: u64) -> bool {
        self.0.get(&tty_ptr, 0).is_ok()
    }

    pub fn all(&self) -> Vec<u64> {
        self.0.keys().filter_map(Result::ok).collect()
    }
}

impl Capture {
    /// Loads `object`, patches the BTF-resolved offsets, attaches every
    /// hook, and takes the ring buffers and counters. With `pins`, every map
    /// and link is pinned under that bpffs directory (created if needed);
    /// maps already pinned there are reused rather than recreated. `object` is the compiled eBPF
    /// ELF (`ttx-bpf-object` embeds it).
    pub fn attach(object: &[u8], pins: Option<&Path>) -> Result<Capture, LoadError> {
        let resolver = Btf::from_sys_fs()?;
        let mut offsets = [0u32; OFFSETS.len()];
        for (slot, (_, st, member)) in offsets.iter_mut().zip(OFFSETS) {
            *slot = resolver.member_offset(st, member)?;
        }

        let kbtf = AyaBtf::from_sys_fs().map_err(LoadError::KernelBtf)?;
        let mut loader = EbpfLoader::new();
        loader.btf(Some(&kbtf));
        for ((global, _, _), off) in OFFSETS.iter().zip(&offsets) {
            loader.override_global(global, off, true);
        }
        let owner_offsets = OWNER_OFFSETS.map(|(_, ty, field)| resolver.member_offset(ty, field));
        for ((global, _, _), off) in OWNER_OFFSETS.iter().zip(&owner_offsets) {
            if let Ok(off) = off {
                loader.override_global(global, off, true);
            }
        }
        let stdio_offsets = STDIO_OFFSETS.map(|(_, ty, field)| resolver.member_offset(ty, field));
        if stdio_offsets.iter().all(Result::is_ok) {
            for ((global, _, _), off) in STDIO_OFFSETS.iter().zip(&stdio_offsets) {
                if let Ok(off) = off {
                    loader.override_global(global, off, true);
                }
            }
        }
        let user_slice = user_slice_id();
        let output = u8::from(output_recorded() && user_slice != 0);
        let splice = (output == 1)
            .then(|| {
                splice_globals(&resolver)
                    .inspect_err(|why| eprintln!("ttxd: what commands splice is not kept: {why}"))
                    .ok()
            })
            .flatten();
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
        loader.override_global("CAPTURE_OUTPUT", &output, true);
        let pty_type = resolver.tty_driver_pty_type();
        loader.override_global("TTY_DRIVER_TYPE_PTY", &pty_type, true);
        if let Some(dir) = pins {
            fs::create_dir_all(dir).map_err(|e| LoadError::PinDir(dir.to_path_buf(), e))?;
            for name in MAPS.into_iter().chain([
                UNTRACKED_MAP,
                OWNERS_MAP,
                PRIVATE_TASKS_MAP,
                DARK_TASKS_MAP,
                ARGS_MAP,
                OUT_MAP,
            ]) {
                loader.map_pin_path(name, dir.join(name));
            }
        }
        let mut ebpf = loader.load(object)?;

        for (prog, category, name) in TRACEPOINTS {
            let tp: &mut TracePoint = program(&mut ebpf, prog)?;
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
        }
        for hook in FENTRIES.into_iter().chain(TASK_HOOKS) {
            attach_fentry(&mut ebpf, &kbtf, pins, hook)?;
        }
        for hook in FEXITS {
            attach_fexit(&mut ebpf, &kbtf, pins, hook)?;
        }
        attach_fexit(&mut ebpf, &kbtf, pins, OUTPUT_HOOK)?;
        if splice.is_some() {
            // Best effort: without them spliced bytes are not kept, and nothing else changes.
            for (entry, exit, func) in SPLICE_HOOKS {
                let attached = attach_fexit(&mut ebpf, &kbtf, pins, (exit, func))
                    .and_then(|()| attach_fentry(&mut ebpf, &kbtf, pins, (entry, func)));
                if let Err(e) = attached {
                    eprintln!("ttxd: what commands splice through {func} is not kept: {e}");
                }
            }
        }
        let owner_available = owner_offsets.into_iter().all(|off| off.is_ok())
            && attach_fexit(&mut ebpf, &kbtf, pins, OWNER_HOOK).is_ok();
        let (bytes, byte_map_id) = byte_ring(take_map(&mut ebpf, "BYTES")?)?;
        let meta = ring(&mut ebpf, "META")?;
        let args = ring(&mut ebpf, ARGS_MAP)?;
        let out = ring(&mut ebpf, OUT_MAP)?;
        let dark = HashMap::try_from(take_map(&mut ebpf, DARK_TASKS_MAP)?)
            .map_err(|e| LoadError::Map(DARK_TASKS_MAP, e))?;
        let stats = PerCpuArray::try_from(take_map(&mut ebpf, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;
        let untracked = HashMap::try_from(take_map(&mut ebpf, "UNTRACKED")?)
            .map_err(|e| LoadError::Map("UNTRACKED", e))?;
        let owners = HashMap::try_from(take_map(&mut ebpf, OWNERS_MAP)?)
            .map_err(|e| LoadError::Map(OWNERS_MAP, e))?;
        let probe = take_map(&mut ebpf, "PROBE")
            .ok()
            .and_then(|map| HashMap::try_from(map).ok());

        Ok(Capture {
            _ebpf: Some(ebpf),
            bytes,
            byte_map_id,
            meta,
            args: Some(args),
            out: Some(out),
            dark: Some(dark),
            stats,
            untracked: Some(Untracked(untracked)),
            owners: owner_available.then_some(PtyOwners(owners)),
            probe: probe.map(Probe),
        })
    }

    /// Takes over the maps of a set pinned by [`attach`](Self::attach). The
    /// programs stay attached through their pinned links; nothing is loaded.
    pub fn open(pins: &Path) -> Result<Capture, LoadError> {
        let (bytes, byte_map_id) = byte_ring(pinned_map(pins, "BYTES")?)?;
        let meta = pinned_ring(pins, "META")?;
        let stats = PerCpuArray::try_from(pinned_map(pins, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;
        Ok(Capture {
            _ebpf: None,
            bytes,
            byte_map_id,
            meta,
            args: pinned_ring(pins, ARGS_MAP).ok(),
            out: pinned_ring(pins, OUT_MAP).ok(),
            dark: pinned_map(pins, DARK_TASKS_MAP)
                .ok()
                .and_then(|map| HashMap::try_from(map).ok()),
            stats,
            untracked: Capture::pinned_untracked(pins),
            owners: link_pin(pins, OWNER_HOOK.0)
                .exists()
                .then(|| pinned_map(pins, OWNERS_MAP).ok())
                .flatten()
                .and_then(|m| HashMap::try_from(m).ok())
                .map(PtyOwners),
            probe: None,
        })
    }

    /// The untracked set pinned under `pins`, if there is one (a set from
    /// an older build has none).
    pub fn pinned_untracked(pins: &Path) -> Option<Untracked> {
        let map = pinned_map(pins, UNTRACKED_MAP).ok()?;
        HashMap::try_from(map).ok().map(Untracked)
    }

    /// Whether the core pins are complete enough to drain, including legacy builds.
    pub fn pins_complete(pins: &Path) -> bool {
        MAPS.iter().all(|m| pins.join(m).exists()) && programs().all(|p| link_pin(pins, p).exists())
    }

    /// Pins added after the core set, needed to take over the current build.
    pub fn current_pins(pins: &Path) -> bool {
        pins.join(OWNERS_MAP).exists()
            && pins.join(ARGS_MAP).exists()
            && pins.join(OUT_MAP).exists()
            && link_pin(pins, OUTPUT_HOOK.0).exists()
            && TASK_HOOKS.iter().all(|(p, _)| link_pin(pins, p).exists())
    }

    /// Removes every pin under `pins`, detaching the programs once no
    /// process holds them. Missing pins are not an error, so a partial set
    /// from an interrupted `attach` is cleaned the same way.
    pub fn unload(pins: &Path) -> Result<(), LoadError> {
        Self::remove_pins(pins, false)
    }

    /// Replace the capture hooks while keeping untracked and private PTYs
    /// dark from the first event collected by the new hooks.
    pub fn replace(object: &[u8], pins: &Path) -> Result<Capture, LoadError> {
        // Keep inheriting privacy and retiring released keys while the
        // old programs are unpinned and their replacements attach.
        let mut lifecycle = Vec::new();
        for name in ["on_ctty", "on_release", TASK_HOOKS[0].0, TASK_HOOKS[1].0] {
            let path = link_pin(pins, name);
            if path.exists() {
                lifecycle.push(PinnedLink::from_pin(path).map_err(|e| LoadError::Link(name, e))?);
            }
        }
        Self::remove_pins(pins, true)?;
        let capture = Self::attach(object, Some(pins));
        drop(lifecycle);
        capture
    }

    fn remove_pins(pins: &Path, keep_untracked: bool) -> Result<(), LoadError> {
        let mut paths: Vec<PathBuf> = MAPS
            .iter()
            .chain([&OWNERS_MAP, &ARGS_MAP, &OUT_MAP])
            .map(|m| pins.join(m))
            .collect();
        if !keep_untracked {
            paths.push(pins.join(UNTRACKED_MAP));
            paths.push(pins.join(PRIVATE_TASKS_MAP));
            paths.push(pins.join(DARK_TASKS_MAP));
        }
        paths.extend(TASK_HOOKS.iter().map(|(p, _)| link_pin(pins, p)));
        paths.extend(programs().map(|p| link_pin(pins, p)));
        paths.push(link_pin(pins, OWNER_HOOK.0));
        paths.push(link_pin(pins, OUTPUT_HOOK.0));
        for (entry, exit, _) in SPLICE_HOOKS {
            paths.extend([link_pin(pins, entry), link_pin(pins, exit)]);
        }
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

    /// The tty identity probe, once, if this process loaded the programs.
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

    /// The byte-event ring (pty_write output and input).
    pub fn bytes(&mut self) -> &mut RingBuf<MapData> {
        &mut self.bytes
    }

    /// Kernel identity of this byte ring within the current boot.
    pub fn byte_map_id(&self) -> u32 {
        self.byte_map_id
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

/// A view of the kernel counters.
#[derive(Clone, Copy)]
pub struct Counters<'a>(&'a PerCpuArray<MapData, u64>);

impl Counters<'_> {
    /// Sum of a kernel counter across CPUs.
    pub fn stat(&self, index: u32) -> Result<u64, aya::maps::MapError> {
        Ok(self.0.get(&index, 0)?.iter().sum())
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

fn byte_ring(map: Map) -> Result<(RingBuf<MapData>, u32), LoadError> {
    let Map::RingBuf(data) = map else {
        return Err(LoadError::WrongMapType("BYTES"));
    };
    let id = data.info().map_err(|e| LoadError::Map("BYTES", e))?.id();
    let ring = RingBuf::try_from(Map::RingBuf(data)).map_err(|e| LoadError::Map("BYTES", e))?;
    Ok((ring, id))
}

fn pin_link(link: FdLink, path: &Path) -> Result<(), LoadError> {
    link.pin(path)
        .map(|_| ())
        .map_err(|e| LoadError::Pin(path.to_path_buf(), e))
}

fn pinned_map(pins: &Path, name: &'static str) -> Result<Map, LoadError> {
    let data = MapData::from_pin(pins.join(name)).map_err(|e| LoadError::Map(name, e))?;
    Ok(match name {
        "STATS" => Map::PerCpuArray(data),
        UNTRACKED_MAP | OWNERS_MAP => Map::HashMap(data),
        _ => Map::RingBuf(data),
    })
}

fn pinned_ring(pins: &Path, name: &'static str) -> Result<RingBuf<MapData>, LoadError> {
    RingBuf::try_from(pinned_map(pins, name)?).map_err(|e| LoadError::Map(name, e))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }

    #[test]
    fn object_id_distinguishes_objects_and_is_stable() {
        assert_eq!(object_id(b"abc"), object_id(b"abc"));
        assert_ne!(object_id(b"abc"), object_id(b"abd"));
        assert_ne!(object_id(b""), object_id(b"\0"));
    }

    #[test]
    fn an_incomplete_pin_set_is_not_complete_and_unloads_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!Capture::pins_complete(dir.path()));
        fs::write(dir.path().join("BYTES"), b"").expect("touch");
        let untracked = dir.path().join(UNTRACKED_MAP);
        fs::write(&untracked, b"private").expect("untracked state");
        // The private processes are kept with the private terminals; their hooks are not.
        let tasks = dir.path().join(PRIVATE_TASKS_MAP);
        fs::write(&tasks, b"tree").expect("private tasks");
        let hooks = TASK_HOOKS.map(|(p, _)| link_pin(dir.path(), p));
        for hook in &hooks {
            fs::write(hook, b"").expect("task hook");
        }
        assert!(!Capture::pins_complete(dir.path()));
        Capture::remove_pins(dir.path(), true).expect("prepare replacement");
        assert!(!dir.path().join("BYTES").exists());
        assert_eq!(fs::read(&untracked).expect("untracked pin"), b"private");
        assert_eq!(fs::read(&tasks).expect("private tasks pin"), b"tree");
        assert!(hooks.iter().all(|hook| !hook.exists()));
        Capture::unload(dir.path()).expect("unload");
        assert!(!untracked.exists() && !tasks.exists());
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
        assert!(Capture::current_pins(dir.path()));
    }
}
