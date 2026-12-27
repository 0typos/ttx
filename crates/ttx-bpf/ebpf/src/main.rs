#![no_std]
#![no_main]
#![feature(asm_experimental_arch)]

//! ttx observed-capture programs, merged from the phase-0 spikes:
//!   - fentry/fexit `pty_write`     TTY input and accepted output (E2)
//!   - fexit `tty_jobctrl_ioctl`     foreground handoff, TIOCSPGRP (E8)
//!   - fentry `release_tty`          tty object freed; ends a terminal
//!   - fentry `__proc_set_tty`       controlling tty acquired
//!   - tracepoint sched exec/exit    process lifetime (E3); each has a second program (tp_btf)
//!   - fexit `ksys_write`,
//!     `do_writev`                   what a recorded command writes to the standard output
//!                                    and error it was started with; each has a second program
//!                                    (kretprobe)
//!
//! Struct field offsets, variable read widths and PTY codes are resolved from BTF by
//! userspace and patched into the globals below; Rust BPF objects carry no
//! CO-RE relocations. The syscall `sys_enter_*` tracepoints are deliberately
//! not used: their BPF programs skip most calls on this kernel (E2).

mod reads;

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

use aya_ebpf::{
    EbpfContext as _,
    bindings::{
        BPF_F_MMAPABLE, BPF_F_NO_PREALLOC, BPF_LOCAL_STORAGE_GET_F_CREATE, BPF_NOEXIST,
        BPF_RB_AVAIL_DATA, BPF_RB_FORCE_WAKEUP, BPF_RB_NO_WAKEUP,
    },
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf, bpf_probe_read_user, generated,
    },
    macros::{btf_tracepoint, fentry, fexit, kretprobe, map, tracepoint},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{
        BtfTracePointContext, FEntryContext, FExitContext, RetProbeContext, TracePointContext,
    },
};
use reads::Taken;
use ttx_bpf_event::{
    ARGS_LARGE, ARGS_VERSION, ArgsEvent, BULK, ByteEvent, EVENT_VERSION, FD_UNKNOWN, KIND_CTTY,
    KIND_EXEC, KIND_EXIT, KIND_HANDOFF, KIND_RELEASE, LARGE, MAX_CHUNKS, MID, MetaEvent, OUT_END,
    OUT_END_BYTES, OUT_END_FREE, OUT_ENDS, OUT_HELD, OUT_SEEN_BITS, OUT_VERSION, OUT_WHOLE,
    OutBudget, OutCmd, OutEndSlot, OutEvent, OutHeader, PTY_TYPE_MASTER, PTY_TYPE_SLAVE,
    RULE_DESCENDANTS, RULE_NO_OUTPUT, RULE_RUN, SMALL, STAT_ARGS_DROP, STAT_BYTE_DROP,
    STAT_BYTE_READ_ERR, STAT_COUNT, STAT_CTTY, STAT_EXEC, STAT_EXIT, STAT_FD_HIT, STAT_FD_MISS,
    STAT_HANDOFF, STAT_LOST_OUTPUT_BYTES, STAT_META_DROP, STAT_OUT_DROP, STAT_OUT_LOST_BYTES,
    STAT_OUT_UNFOLLOWED, STAT_PRIVATE_FULL, STAT_PTY_CALLS, STAT_RELEASE, STAT_UNTRACKED,
    STDIO_APPEND, StdioFact, TIOCGPGRP, TIOCSPGRP, out_end_key, out_seen, out_tag,
};

// Resolved from BTF by userspace, patched into .rodata before load. Read
// volatile so the zero initialiser is not constant-folded.
#[unsafe(no_mangle)]
static OFF_TTY_INDEX: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TTY_DRIVER: u32 = 0;
#[unsafe(no_mangle)]
static OFF_DRV_SUBTYPE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_DRV_TYPE: u32 = 0;
#[unsafe(no_mangle)]
static DRV_TYPE_SIZE: u32 = 0;
#[unsafe(no_mangle)]
static DRV_SUBTYPE_SIZE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TTY_LINK: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TTY_TERMIOS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TTY_WINSIZE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TERMIOS_LFLAG: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_REAL_PARENT: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_TGID: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_PID: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_START_BOOTTIME: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_GROUP_LEADER: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_MM: u32 = 0;
// Where a command's descriptors point. Optional as a set: with `OFF_TASK_FILES` left at 0
// (a kernel without one of these members) nothing is read and every fact is zero.
#[unsafe(no_mangle)]
static OFF_TASK_FILES: u32 = 0;
#[unsafe(no_mangle)]
static OFF_FILES_FDT: u32 = 0;
#[unsafe(no_mangle)]
static OFF_FDT_MAX: u32 = 0;
#[unsafe(no_mangle)]
static OFF_FDT_FD: u32 = 0;
#[unsafe(no_mangle)]
static OFF_FILE_INODE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_FILE_FLAGS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_FILE_POS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_MODE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_SB: u32 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_INO: u32 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_SIZE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SB_MAGIC: u32 = 0;
#[unsafe(no_mangle)]
static OFF_MM_ARG_START: u32 = 0;
#[unsafe(no_mangle)]
static OFF_MM_ARG_END: u32 = 0;
#[unsafe(no_mangle)]
static OFF_MM_EXE_FILE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SB_DEV: u32 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_GEN: u32 = 0;
/// The cgroup id of `user.slice`, the parent of every login user's processes; 0 where the
/// daemon found none, and then no argument is read.
#[unsafe(no_mangle)]
static USER_SLICE: u64 = 0;

/// What is recorded, as the daemon sets it while the programs run ([`LEVEL_PTYS`],
/// [`LEVEL_PIPES`]; 0, only `ttx shell` sessions, which the kernel takes no part in).
#[map]
// Slot 1 arms terminal-rule events before enabling any output on resume.
static SETTINGS: Array<u64> = Array::with_max_entries(2, 0);
/// Set once when a privacy mark fails. Pinned with the marks across upgrades.
#[map]
static PRIVACY_STOP: Array<u32> = Array::with_max_entries(1, 0);
/// Every terminal's output.
const LEVEL_PTYS: u64 = 1;
/// That, and what commands without a terminal are started with and write.
const LEVEL_PIPES: u64 = 2;

#[inline(always)]
fn level() -> u64 {
    if privacy_stopped() {
        return 0;
    }
    SETTINGS.get(0).copied().unwrap_or(0)
}

/// Whether publishing any host evidence would be unsafe.
#[inline(always)]
fn privacy_stopped() -> bool {
    PRIVACY_STOP
        .get_ptr(0)
        .is_none_or(|flag| unsafe { read_volatile(flag) } != 0)
}

/// Stop host capture before the unmarked task or terminal can emit evidence.
#[inline(always)]
fn privacy_mark_failed() {
    // Slot zero already exists in this preallocated array.
    let _ = PRIVACY_STOP.set(0, 1, 0);
    stat(STAT_PRIVATE_FULL);
}

#[unsafe(no_mangle)]
static OFF_TASK_SIGNAL: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_EXIT_CODE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_COMM: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_REAL_CRED: u32 = 0;
#[unsafe(no_mangle)]
static OFF_CRED_UID: u32 = 0;
#[unsafe(no_mangle)]
static OFF_CRED_GID: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIG_FLAGS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIG_EXIT_CODE: u32 = 0;
/// Zero on kernels whose scheduler exit tracepoint has no group-dead flag.
#[unsafe(no_mangle)]
static OFF_EXIT_GROUP_DEAD: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIGNAL_LIVE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIG_PIDS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIG_TTY: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PID_NUMBERS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_UPID_NR: u32 = 0;
/// `task_struct.ioac.syscw`, the write calls the task has finished. Zero where the kernel does
/// not count them.
#[unsafe(no_mangle)]
static OFF_TASK_WRITES: u32 = 0;
/// `task_struct.self_exec_id`, raised by each exec before its tracepoint.
#[unsafe(no_mangle)]
static OFF_TASK_EXEC_ID: u32 = 0;
#[unsafe(no_mangle)]
static TASK_EXEC_ID_SIZE: u32 = 0;

/// Index into `signal_struct.pids[]` (enum pid_type).
const PIDTYPE_PGID: usize = 2;
const PIDTYPE_SID: usize = 3;

fn patched(global: &u32) -> u32 {
    // SAFETY: the loader patches these aligned globals before the program runs.
    unsafe { read_volatile(global) }
}

fn off(global: &u32) -> usize {
    patched(global) as usize
}

/// Read a scalar where a fault must stay distinct from every valid value.
fn kread_opt<T: Copy>(base: *const u8, offset: usize) -> Option<T> {
    if base.is_null() {
        return None;
    }

    let address = base.wrapping_add(offset).cast::<T>();

    // SAFETY: the helper checks the address. Callers read integers with no invalid bit patterns.
    unsafe { bpf_probe_read_kernel(address) }.ok()
}

/// Read a kernel value at `base + offset`, or `default` on fault.
fn kread<T: Copy>(base: *const u8, offset: usize, default: T) -> T {
    if base.is_null() {
        return default;
    }

    // Keep the direct Result path. Converting the winsize pair through Option
    // makes LLVM use an uninitialized register on the helper's error path.
    let address = base.wrapping_add(offset).cast::<T>();
    unsafe { bpf_probe_read_kernel(address) }.unwrap_or(default)
}

/// Read the kernel pointer at `base + off(offset)`, or null on fault.
#[inline(always)]
fn kptr(base: *const u8, offset: &u32) -> *const u8 {
    kread(base, off(offset), 0u64) as usize as *const u8
}

/// The current task's `task_struct`.
#[inline(always)]
fn current_task() -> *const u8 {
    (unsafe { generated::bpf_get_current_task() }) as usize as *const u8
}

/// Init-namespace number of `signal_struct.pids[which]`: the `struct pid`
/// pointer, then `numbers[0].nr` (level 0 is the root namespace, matching
/// `bpf_get_current_pid_tgid`).
fn signal_pid_nr(signal: *const u8, which: usize) -> u32 {
    let pid: *const u8 = kread(signal, off(&OFF_SIG_PIDS) + which * 8, 0u64) as usize as *const u8;
    kread(pid, off(&OFF_PID_NUMBERS) + off(&OFF_UPID_NR), 0u32)
}

/// Kernel codes, translated to the event ABI in `pty`.
#[unsafe(no_mangle)]
static TTY_DRIVER_TYPE_PTY: u32 = 0;
#[unsafe(no_mangle)]
static PTY_MASTER_CODE: u32 = 0;
#[unsafe(no_mangle)]
static PTY_SLAVE_CODE: u32 = 0;

#[unsafe(no_mangle)]
static OFF_DENTRY_INODE: u32 = 0;

// What a splice leaves in a pipe: page-cache pages, read through the kernel's direct map.
// Optional as a set: with `PAGE_OFFSET_BASE_AT` left at 0, spliced bytes are counted, not read.
#[unsafe(no_mangle)]
static OFF_FILE_PRIVATE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_SPLICE_PIPE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PIPE_HEAD: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PIPE_TAIL: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PIPE_RING: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PIPE_BUFS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PBUF_PAGE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PBUF_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PBUF_LEN: u32 = 0;
#[unsafe(no_mangle)]
static PBUF_SIZE: u32 = 40;
#[unsafe(no_mangle)]
static PAGE_STRUCT_SIZE: u64 = 64;
/// Where the kernel keeps the direct map's base and the page array's (x86-64, randomised at
/// boot), from `/proc/kallsyms`.
#[unsafe(no_mangle)]
static PAGE_OFFSET_BASE_AT: u64 = 0;
#[unsafe(no_mangle)]
static VMEMMAP_BASE_AT: u64 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_UID: u32 = 0;

// The writer's system call, from its saved registers (`struct pt_regs`): the number and the
// first three arguments (x86-64 `orig_ax`, `di`, `si` and `dx`, arm64 `syscallno`, `orig_x0` and
// `regs`). With the number offset left at 0 (another architecture) no descriptor is known.
#[unsafe(no_mangle)]
static OFF_REGS_NR: u32 = 0;
#[unsafe(no_mangle)]
static OFF_REGS_ARG0: u32 = 0;
#[unsafe(no_mangle)]
static OFF_REGS_ARG1: u32 = 0;
#[unsafe(no_mangle)]
static OFF_REGS_ARG2: u32 = 0;
/// `tty_file_private.tty`, what an open tty file's `private_data` leads to, and
/// `task_struct.flags`.
#[unsafe(no_mangle)]
static OFF_TFP_TTY: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_FLAGS: u32 = 0;
/// The native calls whose first argument is the descriptor a pty write came through.
#[unsafe(no_mangle)]
static NR_WRITE: u32 = u32::MAX;
#[unsafe(no_mangle)]
static NR_WRITEV: u32 = u32::MAX;
#[unsafe(no_mangle)]
static NR_PWRITEV2: u32 = u32::MAX;

/// A pty side and the slave object that names its terminal.
struct Pty {
    /// 0 when `tty` is not a pty.
    subtype: u16,
    slave: *const u8,
}

/// Adjacent shorts on older kernels, separate 32-bit enums on newer ones.
/// Each helper call has a constant size the verifier can check.
fn driver_value(driver: *const u8, offset: &u32, size: &u32) -> Option<u32> {
    match patched(size) {
        2 => kread_opt::<i16>(driver, off(offset)).and_then(|n| u32::try_from(n).ok()),
        4 => kread_opt(driver, off(offset)),
        _ => None,
    }
}

fn pty(tty: *const u8) -> Pty {
    let driver = kptr(tty, &OFF_TTY_DRIVER);
    let kind = driver_value(driver, &OFF_DRV_TYPE, &DRV_TYPE_SIZE);
    if kind != Some(patched(&TTY_DRIVER_TYPE_PTY)) {
        return Pty {
            subtype: 0,
            slave: tty,
        };
    }
    let value = driver_value(driver, &OFF_DRV_SUBTYPE, &DRV_SUBTYPE_SIZE);
    let subtype = reads::pty_side(value, patched(&PTY_MASTER_CODE), patched(&PTY_SLAVE_CODE));
    let slave = if subtype == PTY_TYPE_MASTER {
        kptr(tty, &OFF_TTY_LINK)
    } else {
        tty
    };
    Pty { subtype, slave }
}

/// Process ids and controlling tty of the current task, from task_struct.
struct TaskInfo {
    ppid: u32,
    pgid: u32,
    sid: u32,
    tty_ptr: u64,
    tty_index: i32,
}

fn current_task_info() -> TaskInfo {
    let task = current_task();
    let parent: *const u8 = kptr(task, &OFF_TASK_REAL_PARENT);
    let signal: *const u8 = kptr(task, &OFF_TASK_SIGNAL);
    let tty_ptr: u64 = kread(signal, off(&OFF_SIG_TTY), 0u64);
    let tty = tty_ptr as usize as *const u8;
    TaskInfo {
        ppid: kread(parent, off(&OFF_TASK_TGID), 0u32),
        pgid: signal_pid_nr(signal, PIDTYPE_PGID),
        sid: signal_pid_nr(signal, PIDTYPE_SID),
        tty_ptr,
        tty_index: kread(tty, off(&OFF_TTY_INDEX), -1i32),
    }
}

/// `task`'s controlling tty object, 0 where it has none.
#[inline(always)]
fn task_tty(task: *const u8) -> u64 {
    kread(kptr(task, &OFF_TASK_SIGNAL), off(&OFF_SIG_TTY), 0u64)
}

#[map]
static BYTES: RingBuf = RingBuf::with_byte_size(64 << 20, 0);

#[map]
static META: RingBuf = RingBuf::with_byte_size(4 << 20, 0);

/// What programs were started with. Apart from [`META`]: an argument list is fifty times an
/// event there, and a build's worth of them must not push a terminal's handoff out.
#[map]
static ARGS: RingBuf = RingBuf::with_byte_size(8 << 20, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STAT_COUNT, 0);

/// Submit flags for the rings the daemon reads in its passes but never waits on (arguments,
/// command output): a wakeup there is an interrupt that wakes nobody.
const UNWATCHED: u64 = BPF_RB_NO_WAKEUP as u64;

/// When a process event last woke the daemon. Not pinned: a new set starts by waking it.
#[map]
static PROCESS_WOKE: Array<u64> = Array::with_max_entries(1, 0);

/// How often an exec or an exit may wake the daemon. Those between are read on its next pass,
/// which comes within this while process events keep arriving (it polls that often then): a
/// build's thousands of processes cost a pass every 10 ms, not one each.
const PROCESS_WAKE_NS: u64 = 10_000_000;

/// The submit flags for an exec or exit event: a wakeup if the last was [`PROCESS_WAKE_NS`]
/// ago (the kernel then wakes the daemon only if it has read everything), else none.
#[inline(always)]
fn process_event_wakeup() -> u64 {
    let now = unsafe { bpf_ktime_get_ns() };
    match PROCESS_WOKE.get_ptr_mut(0) {
        // SAFETY: the preallocated slot lives as long as the map. Racing CPUs at worst both wake.
        Some(woke) if now.wrapping_sub(unsafe { *woke }) < PROCESS_WAKE_NS => UNWATCHED,
        Some(woke) => {
            unsafe { *woke = now };
            0
        }
        None => 0,
    }
}

/// A task's own storage (`BPF_MAP_TYPE_TASK_STORAGE`), laid out as a BTF map definition is
/// read: each parameter is the length of the array a field points to. aya-ebpf has no type
/// for it.
#[repr(C)]
struct TaskStorage<V> {
    r#type: *const [i32; 29],
    key: *const i32,
    value: *const V,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
}

// SAFETY: placeholders the loader replaces; never dereferenced here.
unsafe impl<V> Sync for TaskStorage<V> {}

impl<V> TaskStorage<V> {
    const fn new() -> Self {
        Self {
            r#type: core::ptr::null(),
            key: core::ptr::null(),
            value: core::ptr::null(),
            max_entries: core::ptr::null(),
            map_flags: core::ptr::null(),
        }
    }

    /// The current task's value, made (zeroed) if `create` and it has none; null if it has
    /// none, or this CPU's storage lock is held by a program already running (then a creation
    /// fails; before 6.2 a lookup too, and an output write in flight is lost uncounted).
    #[inline(always)]
    fn current(&self, create: bool) -> *mut V {
        let flags = if create {
            u64::from(BPF_LOCAL_STORAGE_GET_F_CREATE)
        } else {
            0
        };
        // SAFETY: the map is this static; the task is the current one, a trusted pointer.
        unsafe {
            generated::bpf_task_storage_get(
                core::ptr::from_ref(self).cast_mut().cast(),
                generated::bpf_get_current_task_btf(),
                core::ptr::null_mut(),
                flags,
            )
        }
        .cast()
    }
}

/// An output write between its entry and its exit: eligibility and terminal state sampled
/// before the write wakes the reader.
#[repr(C)]
#[derive(Clone, Copy)]
struct OutputWrite {
    meta: Meta,
    /// Which write: see [`OutputWrite::is`].
    tty: u64,
    buf: u64,
    asked: u64,
    calls: u64,
    /// 1 from the entry of a write to be captured until an exit takes it. A task writes one pty
    /// at a time, under the port lock, so one still set at the next write was taken by no exit:
    /// see [`count_untaken`].
    live: u32,
    /// The exits ([`EXIT_FIRST`], [`EXIT_AGAIN`]) that ran for this write. An exit that finds its
    /// own bit set is in a later one, whose entry was skipped.
    exits: u32,
    /// The descriptor [`syscall_fd`] last found open on `fd_tty`, through the open file
    /// `fd_file`, once `fd_live`: a later pty write through the same descriptor, while it still
    /// leads to that file, is given it without the rest of the walk.
    fd_tty: u64,
    fd_file: u64,
    fd: u32,
    fd_live: u32,
    /// When `meta` was last read whole, and the written side's driver then: see
    /// [`reuse_snapshot`].
    snap_ns: u64,
    driver: u64,
}

impl OutputWrite {
    /// Note the write now in flight, which no exit has seen.
    #[inline(always)]
    fn begin(&mut self, tty: *const u8, buf: *const u8, asked: u64) {
        self.tty = tty as u64;
        self.buf = buf as u64;
        self.asked = asked;
        self.calls = calls_finished();
        self.exits = 0;
    }

    /// Whether the write noted is this one, for an exit: its entry may have been skipped, and
    /// what is noted is then an earlier write. A terminal hands every write over in the same
    /// buffer, so the calls the task has finished tell two of the same length apart. Two of them
    /// within one call (a long write's equal pieces), by calls the kernel does not count (splice,
    /// io_uring), or by a kernel worker, are not told apart: one of the two is missed uncounted
    /// if three of the programs are skipped on the way. A write made from a softirq in the middle
    /// of this one (PPP or SLIP on a pty) notes itself in the same slot, and this one can then
    /// be recorded twice or counted as lost.
    #[inline(always)]
    fn is(&self, tty: *const u8, buf: *const u8, asked: u64) -> bool {
        self.tty == tty as u64
            && self.buf == buf as u64
            && self.asked == asked
            && self.calls == calls_finished()
    }
}

/// The write calls the current task has finished: the same from a write's entry to its exits.
#[inline(always)]
fn calls_finished() -> u64 {
    match off(&OFF_TASK_WRITES) {
        0 => 0,
        offset => kread(current_task(), offset, 0),
    }
}

/// Each task's output write in flight. Its own storage: a write takes no shared lock and
/// allocates nothing, as a hash keyed by thread did.
#[unsafe(link_section = ".maps")]
#[unsafe(no_mangle)]
static OUTPUT_WRITE: TaskStorage<OutputWrite> = TaskStorage::new();

/// Slave tty objects whose bytes are not captured (`ttx capture untrack`); the
/// daemon fills and empties it. Pinned, so an untrack outlives a restart.
/// A value of [`PRIVATE`] (`ttx private`) is inherited: a terminal a
/// process on it opens and leads (sudo's pty, `script`) is private too.
#[map]
static UNTRACKED: HashMap<u64, u8> = HashMap::with_max_entries(4096, 0);

/// A thread of the daemon asking which tty object a descriptor of its own
/// is: it puts its pid_tgid here, calls `TIOCGPGRP` on the descriptor, and
/// reads back the slave pointer. Only a key already present is written, so
/// nobody else's calls leave anything here.
#[map]
static PROBE: HashMap<u64, u64> = HashMap::with_max_entries(16, 0);

/// Slave tty pointer to [creation monotonic nanoseconds, inode UID].
#[map]
static PTY_OWNERS: HashMap<u64, [u64; 2]> = HashMap::with_max_entries(32768, 0);

/// Processes begun in a private terminal's tree, by tgid: a child is put here as it is made,
/// so one that leaves the terminal (`setsid`, as an agent's commands do) is private still.
/// Pinned with [`UNTRACKED`]. Sized to `pid_max` at load, and allocated as used: never full.
#[map]
static PRIVATE_TASKS: HashMap<u32, u8> = HashMap::with_max_entries(65536, BPF_F_NO_PREALLOC);

/// Processes begun under a terminal that was dark (untracked, paused or private) when they
/// were made, by tgid, and their descendants: what they are started with is not read, however
/// far they have moved from the terminal by then. Unlike [`PRIVATE_TASKS`] their process
/// events are kept. The mark lasts the process's life, past the terminal's being tracked
/// again. Pinned with [`UNTRACKED`]. Sized to `pid_max` at load, and allocated as used.
#[map]
static DARK_TASKS: HashMap<u32, u8> = HashMap::with_max_entries(65536, BPF_F_NO_PREALLOC);

const PRIVATE: u8 = 2;

/// Root's rules (`[[rules]]` in ttxd.toml), by the program file each names: its
/// superblock's device as the kernel numbers it and its inode number. The value: the rule's
/// bits ([`ttx_bpf_event::RULE_RUN`] and the rest), the file's generation, and whether that is
/// known (1) and must match: a file another filesystem, or another file at a reused number,
/// is never held. Written by the daemon, which resolves each path, before the programs attach.
#[map]
static RULE_FILES: HashMap<[u64; 2], [u32; 3]> = HashMap::with_max_entries(1024, 0);

/// Processes a rule holds, by tgid, with its bits: set at the exec of a matched file, and given
/// to each process one makes when the rule covers [`RULE_DESCENDANTS`]. Pinned with
/// [`UNTRACKED`], so a restart keeps them. Sized to `pid_max` at load: never full.
#[map]
static RULE_TASKS: HashMap<u32, u32> = HashMap::with_max_entries(65536, BPF_F_NO_PREALLOC);

const OUT_SIZE: u32 = 32 << 20;
/// Leave room for end offsets and privacy notices under backpressure.
/// A snapshot, not a reservation: concurrent producers can still race.
/// 64 KiB fits over 1,300 headers including ring framing, for 0.2% of the ring.
const OUT_HEADROOM: u32 = 64 << 10;

/// What a recorded command writes, as it writes it, apart from the terminals' ring.
#[map]
static OUT: RingBuf = RingBuf::with_byte_size(OUT_SIZE, 0);

/// Processes whose writes may be a recorded command's output, by tgid: the command, and each
/// process it starts, which inherits the entry as it is made. Full, a command's output is
/// not followed (counted).
#[map]
static CMD_OF: HashMap<u32, OutCmd> = HashMap::with_max_entries(65536, BPF_F_NO_PREALLOC);

/// pid_tgid -> the file a `sendfile` or `copy_file_range` in flight copies to, by way of the
/// task's own pipe: what is spliced into that pipe is bound for it.
#[map]
static SPLICE_TO: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);

/// pid_tgid -> the pipe head at the start of the `do_splice_read` in flight, whose bytes
/// are the buffers added since. One can run inside another on the same pipe (overlayfs, FUSE passthrough):
/// both begin at the same head, and the first to end takes the bytes and the entry. No depth
/// is kept: the kernel can skip a hook here, and a count that missed one end would hold back
/// every later splice of the thread.
#[map]
static SPLICE_AT: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);

/// Buffers of one splice looked at: what a pipe of the size an unprivileged user may ask for
/// (1 MiB) holds.
const SPLICE_BUFS: u32 = 256;

/// Each live destination's budget, by (cid, slot). RCU keeps a value that
/// a probe has looked up alive until that probe returns. Entered and removed only through
/// [`add_budget`] and [`drop_budget`], which keep [`OUT_LIVE`], and reached only through a
/// [`CMD_OF`] entry.
#[map]
static OUT_BUDGET: HashMap<[u64; 2], OutBudget> =
    HashMap::with_max_entries(16384, BPF_F_NO_PREALLOC);

/// The ends of outputs written faster than the ring may be filled. The daemon offers them, and
/// maps their memory (`BPF_F_MMAPABLE`).
#[map]
static ENDS: Array<OutEndSlot> = Array::with_max_entries(OUT_ENDS, BPF_F_MMAPABLE);

/// How many budgets [`OUT_BUDGET`] holds. While none, no write is a followed command's,
/// whatever [`CMD_OF`] still holds, and the write hooks return before looking. Pinned only for the lifetime
/// of the loaded programs, so a successor knows when the write hooks can detach.
#[map]
static OUT_LIVE: Array<u64> = Array::with_max_entries(1, 0);
/// A single exit witness per group on kernels without the tracepoint's group-dead flag.
#[map]
static EXITED_GROUPS: HashMap<u32, u8> = HashMap::with_max_entries(65536, 0);

/// Bytes a destination may send at once past [`OUT_WHOLE`], and after that at a rate: about a
/// MiB a second for a command's first ten minutes ([`RATE_SHIFT`]), then about 15 KiB a second.
const OUT_BURST: u64 = 1 << 20;
const RATE_SHIFT: u64 = 10;
const SLOW_SHIFT: u64 = 16;
const SLOW_AFTER_NS: u64 = 600_000_000_000;
/// What one destination sends in all past [`OUT_WHOLE`].
const OUT_CEILING: u64 = 1 << 30;
/// Buffers of one writev looked at: every one the kernel takes (`UIO_MAXIOV`).
const OUT_IOVECS: u32 = 1024;
/// Pieces one write is sent in at most: each holds [`LARGE`] bytes or more, but the last of
/// each of its buffers, and those that end where the start of an output does or its end's memory.
/// A [`BULK`] one that cannot be read is tried again in smaller ones.
const OUT_PIECES: u32 = ((OUT_WHOLE + OUT_END_BYTES) / LARGE as u64) as u32 + OUT_IOVECS + 8;
/// The daemon looks at the ring on a timer. From here on a piece wakes it, so that what is left
/// holds what arrives until it runs.
const OUT_WAKE: u64 = OUT_SIZE as u64 / 4;

fn private_tty(tty_ptr: u64) -> bool {
    unsafe { UNTRACKED.get(&tty_ptr) }.is_some_and(|value| *value == PRIVATE)
}

fn private_task(tgid: u32) -> bool {
    unsafe { PRIVATE_TASKS.get(&tgid) }.is_some()
}

fn dark_task(tgid: u32) -> bool {
    unsafe { DARK_TASKS.get(&tgid) }.is_some()
}

fn stat(index: u32) {
    add_stat(index, 1);
}

fn add_stat(index: u32, value: u64) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        unsafe { *slot += value };
    }
}

/// The descriptor `tty` is being written through: the first argument of the write(2),
/// writev(2) or pwritev2(2) the current task is in, from its saved registers, when that
/// descriptor is open on `tty`. Else [`FD_UNKNOWN`]: kernel echo, io_uring, a 32-bit or x32
/// caller, or registers that name a call made for another file (an io_uring worker inherits
/// its maker's; work run at a call's exit sees that call's). Two gaps are left, each needing
/// io_uring work run at a write's exit, or a console redirect: a write to the same tty through
/// another descriptor is given that one, and so is a descriptor closed and opened again on a
/// file that reuses the cached one's address.
///
/// Read only where a pty is written. It was once stashed at every write's entry, which put a
/// hash insert and delete on every write on the system. Kept while the descriptor leads to the
/// file it was found through (see [`OutputWrite::fd`]).
#[inline(always)]
fn syscall_fd(tty: *const u8, slot: *mut OutputWrite) -> u32 {
    const PF_IO_WORKER: u32 = 0x10;
    const PF_KTHREAD: u32 = 0x0020_0000;
    let nr_at = off(&OFF_REGS_NR);
    if nr_at == 0 {
        return FD_UNKNOWN;
    }
    // SAFETY: helpers for tracing programs; the registers are read with the probe helper.
    let regs = unsafe { generated::bpf_task_pt_regs(generated::bpf_get_current_task_btf()) }
        as usize as *const u8;
    let nr: u32 = kread(regs, nr_at, u32::MAX);
    let fd_call = unsafe {
        nr == read_volatile(&NR_WRITE)
            || nr == read_volatile(&NR_WRITEV)
            || nr == read_volatile(&NR_PWRITEV2)
    };
    if !fd_call {
        return FD_UNKNOWN;
    }
    let fd: u32 = kread(regs, off(&OFF_REGS_ARG0), FD_UNKNOWN);
    let task = current_task();
    let fdt: *const u8 = kptr(kptr(task, &OFF_TASK_FILES), &OFF_FILES_FDT);
    if fd >= kread(fdt, off(&OFF_FDT_MAX), 0u32) {
        return FD_UNKNOWN;
    }
    let file: u64 = kread(kptr(fdt, &OFF_FDT_FD), fd as usize * 8, 0u64);
    // SAFETY: the task's storage, or null; no other reference to it is live here.
    let slot = unsafe { slot.as_mut() };
    // The same descriptor, still to the same open file, of the same tty: the rest of the walk
    // would find what it found. Only a task's own storage is found here, so an io_uring
    // worker's or a kernel thread's was never filled.
    if let Some(slot) = &slot
        && slot.fd_live != 0
        && slot.fd_tty == tty as u64
        && slot.fd == fd
        && slot.fd_file == file
        && file != 0
    {
        return fd;
    }
    if kread(task, off(&OFF_TASK_FLAGS), PF_KTHREAD) & (PF_IO_WORKER | PF_KTHREAD) != 0 {
        return FD_UNKNOWN;
    }
    let private: *const u8 = kptr(file as usize as *const u8, &OFF_FILE_PRIVATE);
    if kread(private, off(&OFF_TFP_TTY), 0u64) != tty as u64 {
        return FD_UNKNOWN;
    }
    if let Some(slot) = slot {
        slot.fd_tty = tty as u64;
        slot.fd_file = file;
        slot.fd = fd;
        slot.fd_live = 1;
    }
    fd
}

// ssize_t ksys_write(unsigned int fd, const char __user *buf, size_t count)
//
// The kernel skips a tracing program on a CPU where a preempted task is still inside it, and on
// a busy one that is several writes in a hundred. So a second program runs at each write, of a
// kind skipped for other reasons (while a program that holds `bpf_prog_active` runs, or with no
// return probe instance free), and the first of the two to run takes the write ([`take_write`]).
// A second tracing program was not enough: two CPUs under load still lost up to 2 writes in 100.
#[fexit(function = "ksys_write")]
pub fn on_ksys_write_ret(ctx: FExitContext) -> u32 {
    write_done(ctx.arg(0), ctx.arg(1), ctx.arg(3), Program::First)
}

// ssize_t vfs_write(struct file *file, const char __user *buf, size_t count, loff_t *pos)
//
// The second program at a write: see [`on_ksys_write_ret`]. Not on `ksys_write` itself, where a
// return probe beside the exit program costs every write on the host more.
#[kretprobe]
pub fn on_write_again(ctx: RetProbeContext) -> u32 {
    let ret: i64 = ctx.ret();
    if ret > 0
        && !none_followed()
        && let Some([fd, buf, _]) = write_call([&NR_WRITE, &NR_WRITE])
    {
        write_done(fd as u32, buf as usize as *const u8, ret, Program::Second);
    }
    0
}

/// Which of the two programs that run at one event.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Program {
    First,

    Second,
}

/// The first three arguments of the system call the current task is in, if it is one of `calls`:
/// a return probe is not given its function's. A 32-bit or x32 caller's number is another call's,
/// and is left to the first program.
#[inline(always)]
fn write_call(calls: [&u32; 2]) -> Option<[u64; 3]> {
    let nr_at = off(&OFF_REGS_NR);
    if nr_at == 0 {
        return None;
    }
    // SAFETY: helpers for tracing programs; the registers are read with the probe helper.
    let regs = unsafe { generated::bpf_task_pt_regs(generated::bpf_get_current_task_btf()) }
        as usize as *const u8;
    let nr: u32 = kread(regs, nr_at, u32::MAX);
    // SAFETY: globals set before the load.
    let named = unsafe { nr == read_volatile(calls[0]) || nr == read_volatile(calls[1]) };
    named.then(|| {
        [&OFF_REGS_ARG0, &OFF_REGS_ARG1, &OFF_REGS_ARG2].map(|arg| kread(regs, off(arg), 0u64))
    })
}

#[inline(always)]
fn write_done(fd: u32, buf: *const u8, ret: i64, program: Program) -> u32 {
    if ret > 0
        && let Some(out) = followed(fd, ret as u64, program)
    {
        let mut pieces = Pieces::new(out, true);
        pieces.src = buf;
        pieces.here = pieces.left;
        if pieces.here <= LARGE as u64 {
            pieces.send_next();
        }
        if pieces.here > 0 {
            // SAFETY: a synchronous callback; its context lives on this stack for the whole loop.
            unsafe {
                generated::bpf_loop(
                    OUT_PIECES,
                    write_piece as *mut _,
                    (&raw mut pieces).cast(),
                    0,
                );
            }
        }
        pieces.finish();
    }
    0
}

// ssize_t do_writev(unsigned long fd, const struct iovec __user *vec, unsigned long vlen,
//                   rwf_t flags)
#[fexit(function = "do_writev")]
pub fn on_do_writev_ret(ctx: FExitContext) -> u32 {
    let fd: u64 = ctx.arg(0);
    writev_done([fd, ctx.arg(1), ctx.arg(2)], ctx.arg(4), Program::First)
}

/// The second program at a writev: see [`on_ksys_write_ret`].
#[kretprobe]
pub fn on_writev_again(ctx: RetProbeContext) -> u32 {
    let ret: i64 = ctx.ret();
    if ret > 0
        && !none_followed()
        && let Some(args) = write_call([&NR_WRITEV, &NR_PWRITEV2])
    {
        writev_done(args, ret, Program::Second);
    }
    0
}

#[inline(always)]
fn writev_done([fd, vec, vlen]: [u64; 3], ret: i64, program: Program) -> u32 {
    if ret > 0
        && let Some(out) = followed(fd as u32, ret as u64, program)
    {
        let vec = unknown(vec);
        let mut buffers = Vectors {
            pieces: Pieces::new(out, true),
            vec,
            rest: vlen,
            unseen: ret as u64,
        };
        // SAFETY: synchronous callbacks; their context lives on this stack for both loops.
        unsafe {
            let ctx = (&raw mut buffers).cast();
            // A 32-bit caller's buffers are described in half the space. Read as these are, one's
            // address can pass for another's length, and memory that was never written be sent.
            if wide_vectors() {
                generated::bpf_loop(OUT_IOVECS, vector_length as *mut _, ctx, 0);
            }
            // Lengths that do not add up to what was written were changed since.
            if buffers.unseen == 0 {
                (buffers.vec, buffers.rest) = (vec, vlen);
                generated::bpf_loop(OUT_PIECES, vector_piece as *mut _, ctx, 0);
            }
        }
        buffers.pieces.finish();
    }
    0
}

/// Whether the writev the current task is in was called with 64-bit buffers. Where the kernel's
/// saved registers cannot be found, it is taken to be.
#[inline(always)]
fn wide_vectors() -> bool {
    off(&OFF_REGS_NR) == 0 || write_call([&NR_WRITEV, &NR_PWRITEV2]).is_some()
}

/// `n`, of which the verifier no longer knows anything. It checks a loop's body again for each
/// range (or pointer) that a number carried through it may have, and gives up on a program whose
/// loop starts with many.
#[inline(always)]
fn unknown(n: u64) -> u64 {
    kread((&raw const n).cast(), 0, 0)
}

/// The buffers of a writev, on their way out: [`vector_length`] adds their lengths up, then
/// [`vector_piece`] sends them.
struct Vectors {
    pieces: Pieces,
    /// The buffers not looked at yet: where the first is described, and how many there are.
    vec: u64,
    rest: u64,
    /// Bytes written that no length seen so far accounts for.
    unseen: u64,
}

impl Vectors {
    /// The next buffer's address and length. A length that cannot be read is `None`.
    #[inline(always)]
    fn next(&mut self) -> Option<(u64, u64)> {
        let at = self.vec as usize as *const u64;
        self.vec += 16;
        self.rest -= 1;
        // SAFETY: the writer's own memory, read with the probe helper.
        unsafe {
            let base = bpf_probe_read_user(at).unwrap_or(0);
            let len = bpf_probe_read_user(at.wrapping_add(1)).ok()?;
            Some((base, len))
        }
    }
}

extern "C" fn vector_length(_: u32, v: &mut Vectors) -> i64 {
    if v.unseen == 0 || v.rest == 0 {
        return 1;
    }
    // One that cannot be read counts as enough: those before it can still be sent.
    let len = v.next().map_or(u64::MAX, |(_, len)| len);
    v.unseen = v.unseen.saturating_sub(len);
    0
}

extern "C" fn vector_piece(_: u32, v: &mut Vectors) -> i64 {
    if v.pieces.here > 0 {
        v.pieces.send_next();
    }
    if v.pieces.here > 0 {
        return 0;
    }
    if v.rest == 0 || v.pieces.left == 0 {
        return 1;
    }
    // Where the later buffers fall is unknown without this one's length: lost.
    let Some((base, len)) = v.next() else {
        return 1;
    };
    v.pieces.src = base as usize as *const u8;
    v.pieces.here = len.min(v.pieces.left);
    0
}

// ---- a recorded command's output ----

/// A write to a followed destination: what of it may be sent, and where it falls.
struct Out {
    ts_ns: u64,
    cid: u64,
    tgid: u32,
    slot: u8,
    /// The write's place in all the command wrote there.
    offset: u64,
    /// Bytes of it to send.
    n: u64,
    /// The tag of the entry of [`ENDS`] that takes those past [`OUT_WHOLE`], entered, or 0.
    end: u64,
    /// The destination's [`OutBudget::seen`]; null where nothing is sent.
    seen: *const u64,
}

impl Out {
    /// How often the place of the byte at `at` in the output's end has been given to a later one.
    #[inline(always)]
    fn laps(&self, at: u64) -> u64 {
        // SAFETY: the budget's value lives for this probe, and the field is only accessed
        // atomically.
        let seen = out_seen(unsafe { read_volatile(self.seen) });
        seen.saturating_sub(at + 1) / OUT_END_BYTES
    }
}

/// Whether the current process's descriptor `fd`, just written `ret` bytes to, is the
/// standard output or error a recorded command was started with: by the open file behind
/// the descriptor now, so a `2>&1` or a descriptor it was copied to is the same, and a file
/// opened since is not. Charges the write to that destination's budget.
#[inline(always)]
fn followed(fd: u32, ret: u64, program: Program) -> Option<Out> {
    // Below `ptys` nothing is followed (programs taken over cannot be detached); between it
    // and `pipes`, what was followed already is, to its end. With no budget live, nothing is.
    if none_followed() || level() < LEVEL_PTYS {
        return None;
    }
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let cmd = unsafe { CMD_OF.get(&tgid) }.copied()?;
    if !take_write(program) {
        return None;
    }
    let task = current_task();
    let files: *const u8 = kptr(task, &OFF_TASK_FILES);
    let fdt: *const u8 = kptr(files, &OFF_FILES_FDT);
    if fd >= kread(fdt, off(&OFF_FDT_MAX), 0u32) {
        return None;
    }
    let table: *const u8 = kptr(fdt, &OFF_FDT_FD);
    let file: u64 = kread(table, fd as usize * 8, 0u64);
    followed_file(tgid, &cmd, file, ret)
}

/// A write being sent, a piece of the buffer at hand at a time.
struct Pieces {
    out: Out,
    /// What is left of the buffer at hand, and how many bytes that is.
    src: *const u8,
    here: u64,
    /// Its place in the stream.
    at: u64,
    /// Bytes of the write still to go, this buffer's among them.
    left: u64,
    /// The bytes are the writer's own memory, not the kernel's.
    user: bool,
    /// No [`BULK`] piece: one could not be sent.
    small: bool,
}

impl Pieces {
    /// `out`, with no buffer at hand yet.
    #[inline(always)]
    fn new(out: Out, user: bool) -> Pieces {
        let mut pieces = Pieces {
            src: core::ptr::null(),
            here: 0,
            at: out.offset,
            left: out.n,
            user,
            small: false,
            out,
        };
        pieces.forget();
        pieces.out.n = pieces.left;
        pieces
    }

    /// Send the next piece of the buffer at hand. One that cannot be sent is passed over: a gap,
    /// unless it can be sent in smaller ones.
    #[inline(always)]
    fn send_next(&mut self) {
        if self.out.end != 0 {
            self.send_apart();
            return;
        }
        // What will be left is worked out in each arm, not from the length after: the verifier
        // cannot tell that they agree, and would follow every length they might not.
        let (len, rest) = if self.here >= BULK as u64 && !self.small {
            (BULK as u32, self.here - BULK as u64)
        } else if self.here > LARGE as u64 {
            (LARGE as u32, self.here - LARGE as u64)
        } else {
            (self.here as u32, 0)
        };
        let sent = self.emit(len);
        self.pass(len, rest, sent);
    }

    /// [`Self::send_next`] for an output whose end has a place: the ring takes its start, its end
    /// what is past that, but for bytes that later ones of the same write would replace.
    #[inline(always)]
    fn send_apart(&mut self) {
        let (at, here) = (self.at, self.here);
        let ring = at < OUT_WHOLE;
        let room = if ring {
            OUT_WHOLE - at
        } else {
            let kept_from = (self.out.offset + self.out.n).saturating_sub(OUT_END_BYTES);
            if at < kept_from {
                let skipped = (kept_from - at).min(here);
                self.go_on(skipped, here - skipped);
                self.forget();
                return;
            }
            OUT_END_BYTES - at % OUT_END_BYTES
        };
        let most = here.min(room);
        let len = if most >= BULK as u64 && !self.small {
            BULK as u32
        } else if most > LARGE as u64 {
            LARGE as u32
        } else {
            most as u32
        };
        let rest = here.saturating_sub(u64::from(len));
        let sent = if ring {
            self.emit(len)
        } else {
            self.copy_end(at, len)
        };
        if !sent && !ring && len < BULK as u32 {
            raise_end(self.out.end, at + u64::from(len), true);
        }
        self.pass(len, rest, sent);
        self.forget();
    }

    /// Have the verifier know nothing of what the next step starts from: it follows the loop's
    /// body again for each range that these may have.
    #[inline(always)]
    fn forget(&mut self) {
        let step = (self.src, self.here, self.at, self.left);
        let none = (core::ptr::null(), 0, 0, 0);
        (self.src, self.here, self.at, self.left) = kread((&raw const step).cast(), 0, none);
    }

    /// Send the next `len` bytes to the ring, in the smallest class that holds them.
    #[inline(always)]
    fn emit(&self, len: u32) -> bool {
        if len <= SMALL as u32 {
            emit_out::<SMALL>(&self.out, self.src, self.at, len, self.user)
        } else if len <= MID as u32 {
            emit_out::<MID>(&self.out, self.src, self.at, len, self.user)
        } else if len <= LARGE as u32 {
            emit_out::<LARGE>(&self.out, self.src, self.at, len, self.user)
        } else {
            emit_out::<BULK>(&self.out, self.src, self.at, len, self.user)
        }
    }

    /// Go on past the next `len` bytes, after which `rest` are left of the buffer. If they could
    /// not be `sent`, they are lost, but a [`BULK`] of them is tried again in smaller pieces.
    #[inline(always)]
    fn pass(&mut self, len: u32, rest: u64, sent: bool) {
        if !sent {
            if len == BULK as u32 {
                self.small = true;
                return;
            }
            stat(STAT_OUT_DROP);
            add_stat(STAT_OUT_LOST_BYTES, u64::from(len));
        }
        self.go_on(u64::from(len), rest);
    }

    /// Copy the next `len` bytes, at `at`, into the output's end. False if they could not be read.
    ///
    /// A writer held up while others write [`OUT_END_BYTES`] more finds its place taken by later
    /// bytes: it leaves them alone, or, where it only finds out after, says that they cannot be
    /// read. Nor can its own, whether or not the later ones are there yet.
    #[inline(always)]
    fn copy_end(&self, at: u64, len: u32) -> bool {
        let past = at + u64::from(len);
        if self.out.laps(at) > 0 {
            raise_end(self.out.end, past, true);
            return true;
        }
        let copied = copy_end(self.out.end, self.src, at, len, self.user);
        let laps = self.out.laps(at);
        if laps > 0 {
            raise_end(self.out.end, past + laps * OUT_END_BYTES, true);
        }
        copied
    }

    #[inline(always)]
    fn go_on(&mut self, len: u64, rest: u64) {
        self.src = self.src.wrapping_add(len as usize);
        self.here = rest;
        self.at += len;
        // Never more than is left, which the verifier cannot tell: a range that reached below
        // nothing would be a new one at every step.
        self.left = self.left.saturating_sub(len);
    }

    /// Count what no buffer was found for, and leave the output's end.
    #[inline(always)]
    fn finish(&self) {
        if self.left > 0 {
            add_stat(STAT_OUT_LOST_BYTES, self.left);
        }
        if self.out.end != 0 {
            leave(&self.out, self.left > 0);
        }
    }
}

extern "C" fn write_piece(_: u32, pieces: &mut Pieces) -> i64 {
    pieces.send_next();
    i64::from(pieces.here == 0)
}

/// Filled where a followed command writes, and at every exec and process exit.
#[unsafe(link_section = ".maps")]
#[unsafe(no_mangle)]
static TAKEN: TaskStorage<Taken> = TaskStorage::new();

/// The current task's [`TAKEN`]. None if it could not be made: the kernel is out of memory, or a
/// preempted program on this CPU holds the storage's lock.
#[inline(always)]
fn taken() -> Option<&'static mut Taken> {
    // SAFETY: the task's storage, or null; each program holds one reference to it, and the two
    // run one after the other in the task.
    unsafe { TAKEN.current(true).as_mut() }
}

/// Whether this program is to handle the write call that is ending. Where the two cannot tell
/// what the other did, the first does.
#[inline(always)]
fn take_write(program: Program) -> bool {
    let calls = calls_finished();
    if calls == 0 {
        return program == Program::First;
    }
    match taken() {
        Some(taken) => core::mem::replace(&mut taken.write, calls) != calls,
        None => program == Program::First,
    }
}

/// Whether this program is to handle the exec that is ending. Where the two cannot tell what the
/// other did, both do: the daemon takes the second for an exec in place.
#[inline(always)]
fn take_exec() -> bool {
    let task = current_task();
    let offset = off(&OFF_TASK_EXEC_ID);
    let exec = match patched(&TASK_EXEC_ID_SIZE) {
        4 => kread_opt::<u32>(task, offset).map(u64::from),
        8 => kread_opt::<u64>(task, offset),
        _ => None,
    };
    reads::take_exec(taken(), exec)
}

/// Whether this program is to handle the exit of the current thread, its group's last. Where the
/// two cannot tell what the other did, both do: an exit told twice is one to the daemon.
#[inline(always)]
fn take_exit() -> bool {
    match taken() {
        Some(taken) => core::mem::replace(&mut taken.exit, 1) == 0,
        None => true,
    }
}

/// [`followed`], for the open file written.
#[inline(always)]
fn followed_file(tgid: u32, cmd: &OutCmd, file: u64, ret: u64) -> Option<Out> {
    if privacy_stopped() {
        return None;
    }
    let slot: usize = if file != 0 && file == cmd.files[0] {
        0
    } else if file != 0 && file == cmd.files[1] {
        1
    } else {
        return None;
    };
    // A freed file's address is another file's soon enough.
    if kread(file as usize as *const u8, off(&OFF_FILE_INODE), 0u64) != cmd.inodes[slot] {
        return None;
    }
    if private_task(tgid) || dark_task(tgid) {
        return None;
    }
    // Held to a rule that keeps its output out: whatever command it writes as, by writer.
    if unsafe { RULE_TASKS.get(&tgid) }.is_some_and(|rules| *rules & RULE_NO_OUTPUT != 0) {
        return None;
    }
    let budget = OUT_BUDGET.get_ptr_mut(&[cmd.cid, slot as u64])?;
    let now = unsafe { bpf_ktime_get_ns() };
    let key = out_end_key(cmd.cid, slot as u8);

    // What is past the start of an output goes to its end's place if it has one, and to the ring
    // while its rate allows. One that is over it is given a place.
    // SAFETY: the map value lives for this probe, and the field is only accessed atomically.
    let before = unsafe { read_volatile(&raw const (*budget).seen) };
    let mut end = before >> OUT_SEEN_BITS;
    if !enter(end, key) {
        end = 0;
    }
    let mut refused = Refused::default();
    let asked = (out_seen(before) + ret).saturating_sub(OUT_WHOLE).min(ret);
    if end == 0 && asked > 0 {
        refused = spend(budget, now, cmd.cid, asked);
        // A ring that is filling is no place for it either.
        if refused.any() || OUT.query(BPF_RB_AVAIL_DATA as u64) > u64::from(OUT_SIZE) / 2 {
            end = claim(budget, key, before >> OUT_SEEN_BITS);
        }
    }
    // SAFETY: as above.
    let word = unsafe { fetch_add(&raw mut (*budget).seen, ret) };
    let offset = out_seen(word);
    if word >> OUT_SEEN_BITS != end {
        // Another writer has given it one since.
        if end != 0 {
            leave_unwritten(end);
        }
        end = word >> OUT_SEEN_BITS;
        if !enter(end, key) {
            end = 0;
        }
    }
    let mut n = ret;
    if end == 0 && refused.any() {
        n -= refused.count();
    }
    (n > 0).then_some(Out {
        ts_ns: now,
        cid: cmd.cid,
        tgid,
        slot: slot as u8,
        offset,
        n,
        end,
        // SAFETY: a field of the budget found above.
        seen: unsafe { &raw const (*budget).seen },
    })
}

/// The entry of [`ENDS`] a tag names.
#[inline(always)]
fn end_slot(tag: u64) -> Option<*mut OutEndSlot> {
    ENDS.get_ptr_mut(((tag & 31) as u32).wrapping_sub(1))
}

/// Enter the end that `tag` names, if it is still that of the output `key`. Whoever does leaves it
/// by [`leave`] or [`leave_unwritten`].
#[inline(never)]
fn enter(tag: u64, key: u64) -> bool {
    if tag == 0 {
        return false;
    }
    let Some(slot) = end_slot(tag) else {
        return false;
    };
    // SAFETY: the array's memory lives as long as the programs, and is only accessed atomically.
    unsafe {
        let end = &raw mut (*slot).end;
        // Before the look at the owner: the daemon changes that, then looks for writers.
        fetch_add(&raw mut (*end).writers, 1);
        let index = ((tag & 31) as u32).wrapping_sub(1);
        if read_volatile(&raw const (*end).owner) == key
            && out_tag(read_volatile(&raw const (*end).turn), index) == tag
        {
            return true;
        }
        fetch_add(&raw mut (*end).writers, u64::MAX);
    }
    false
}

/// Leave an end that nothing was written to.
#[inline(always)]
fn leave_unwritten(tag: u64) {
    if let Some(slot) = end_slot(tag) {
        // SAFETY: as in [`enter`].
        unsafe { fetch_add(&raw mut (*slot).end.writers, u64::MAX) };
    }
}

/// Take a free end for the output `key` and enter it: what is written there from now on goes to
/// it. Returns its tag, or 0 where none is free, or `tried` is no longer the output's tag, which
/// is another writer's doing.
#[inline(never)]
fn claim(budget: *mut OutBudget, key: u64, tried: u64) -> u64 {
    let mut index = OUT_ENDS;
    for i in 0..OUT_ENDS {
        let Some(slot) = ENDS.get_ptr_mut(i) else {
            return 0;
        };
        // SAFETY: as in [`enter`].
        unsafe {
            let end = &raw mut (*slot).end;
            let owner = &raw mut (*end).owner;
            if read_volatile(owner) != OUT_END_FREE {
                continue;
            }
            // Entered before it is taken: the daemon can then not free it under this writer.
            fetch_add(&raw mut (*end).writers, 1);
            if cmpxchg(owner, OUT_END_FREE, key) == OUT_END_FREE {
                index = i;
                break;
            }
            fetch_add(&raw mut (*end).writers, u64::MAX);
        }
    }
    let Some(slot) = ENDS.get_ptr_mut(index) else {
        return 0;
    };
    // SAFETY: as in [`enter`]. The fields are this writer's until the tag is in `seen`.
    unsafe {
        let end = &raw mut (*slot).end;
        let tag = out_tag(read_volatile(&raw const (*end).turn), index);
        let seen = &raw mut (*budget).seen;
        let mut word = read_volatile(seen);
        for _ in 0..CLAIM_TRIES {
            if word >> OUT_SEEN_BITS != tried {
                break;
            }
            let start = out_seen(word).max(OUT_WHOLE);
            write_volatile(&raw mut (*end).start, start);
            write_volatile(&raw mut (*end).through, start);
            write_volatile(&raw mut (*end).valid_from, start);
            let found = cmpxchg(seen, word, tag << OUT_SEEN_BITS | out_seen(word));
            if found == word {
                return tag;
            }
            word = found;
        }
        // As it was found, for whichever output it is next.
        write_volatile(&raw mut (*end).start, 0);
        write_volatile(&raw mut (*end).through, 0);
        write_volatile(&raw mut (*end).valid_from, 0);
        cmpxchg(&raw mut (*end).owner, key, OUT_END_FREE);
        fetch_add(&raw mut (*end).writers, u64::MAX);
    }
    0
}

/// How often [`claim`] is passed by another writer of the output before it leaves it at that: the
/// next write tries again.
const CLAIM_TRIES: u32 = 8;

/// Raise how far an end reaches, or (`from`) where what it holds begins, to at least `to`.
///
/// By its symbol, a function the verifier checks once and by itself. Any other it would follow
/// again from every call, with all that the caller knows.
#[inline(never)]
#[unsafe(no_mangle)]
extern "C" fn raise_end(tag: u64, to: u64, from: bool) {
    let Some(slot) = end_slot(tag) else {
        return;
    };
    // SAFETY: as in [`enter`].
    unsafe {
        let end = &raw mut (*slot).end;
        let word = if from {
            &raw mut (*end).valid_from
        } else {
            &raw mut (*end).through
        };
        let mut at = read_volatile(word);
        for _ in 0..RAISE_TRIES {
            if at >= to {
                return;
            }
            let found = cmpxchg(word, at, to);
            if found == at {
                return;
            }
            at = found;
        }
        write_volatile(&raw mut (*end).broken, 1);
    }
}

/// Every try lost to another writer's, which raised it too.
const RAISE_TRIES: u32 = 32;

/// Say what of an end was written, and leave it. `short`: not all of it was found.
#[inline(never)]
fn leave(out: &Out, short: bool) {
    let through = out.offset + out.n;
    if through > OUT_WHOLE {
        if short {
            raise_end(out.end, through, true);
        }
        raise_end(out.end, through, false);
    }
    let Some(slot) = end_slot(out.end) else {
        return;
    };
    // SAFETY: as in [`enter`].
    unsafe {
        let end = &raw mut (*slot).end;
        if through > OUT_WHOLE {
            write_volatile(&raw mut (*end).ts_ns, out.ts_ns);
            fetch_add(&raw mut (*end).bytes, through - out.offset.max(OUT_WHOLE));
        }
        fetch_add(&raw mut (*end).writers, u64::MAX);
    }
}

/// Copy `len` bytes, at `at` in the output, into the end `tag` names, which this writer entered.
/// False if they could not be read. Each field by itself: a program passes five at most.
#[inline(never)]
fn copy_end(tag: u64, src: *const u8, at: u64, len: u32, user: bool) -> bool {
    let place = unknown(at % OUT_END_BYTES);
    let len = unsafe { read_volatile(&len) };
    if len == 0 || len > BULK as u32 || place > OUT_END_BYTES - u64::from(len) {
        return false;
    }
    let Some(slot) = end_slot(tag) else {
        return false;
    };
    // SAFETY: `place + len` is within the entry's bytes.
    let read = unsafe {
        let dst = (&raw mut (*slot).data)
            .cast::<u8>()
            .add(place as usize)
            .cast();
        if user {
            generated::bpf_probe_read_user(dst, len, src.cast())
        } else {
            generated::bpf_probe_read_kernel(dst, len, src.cast())
        }
    };
    read == 0
}

/// Bytes of a write past [`OUT_WHOLE`] that may not go to the ring, by why.
#[derive(Clone, Copy, Default)]
struct Refused {
    ceiling: u64,
    rate: u64,
    contention: u64,
}

impl Refused {
    #[inline(always)]
    fn any(&self) -> bool {
        self.ceiling | self.rate | self.contention != 0
    }

    /// Count them lost, and return how many they are.
    #[inline(always)]
    fn count(&self) -> u64 {
        let all = self.ceiling + self.rate + self.contention;
        add_stat(STAT_OUT_LOST_BYTES, all);
        add_stat(ttx_bpf_event::STAT_OUT_LIMIT_BYTES, all);
        if self.ceiling != 0 {
            add_stat(ttx_bpf_event::STAT_OUT_CEILING_BYTES, self.ceiling);
        }
        if self.rate != 0 {
            add_stat(ttx_bpf_event::STAT_OUT_RATE_BYTES, self.rate);
        }
        if self.contention != 0 {
            add_stat(ttx_bpf_event::STAT_OUT_CONTENTION_BYTES, self.contention);
        }
        all
    }
}

/// Charge a destination for `asked` bytes past [`OUT_WHOLE`], and say how many of them it may not
/// send to the ring now: they are held to a rate and a ceiling, and all are refused while another
/// writer is being charged.
#[inline(always)]
fn spend(budget: *mut OutBudget, now: u64, cid: u64, asked: u64) -> Refused {
    // SAFETY: the map value lives for this probe. `busy` is only accessed atomically, and the
    // fields under it only by its holder.
    unsafe {
        let busy = &raw mut (*budget).busy;
        if !try_lock(busy) {
            return Refused {
                contention: asked,
                ..Refused::default()
            };
        }
        let shift = if now.saturating_sub(cid) < SLOW_AFTER_NS {
            RATE_SHIFT
        } else {
            SLOW_SHIFT
        };
        // Whole tokens only: the time short of the next one stays on the clock, or a
        // destination written faster than a token comes would never earn one.
        let earned = now.saturating_sub((*budget).last_ns) >> shift;
        let tokens = ((*budget).tokens + earned).min(OUT_BURST);
        let remaining = OUT_CEILING.saturating_sub((*budget).sent);
        let (n, [ceiling, rate]) = ttx_bpf_event::output_allowance(asked, remaining, tokens);
        (*budget).last_ns += earned << shift;
        (*budget).tokens = tokens - n;
        (*budget).sent += n;
        unlock(busy);
        Refused {
            ceiling,
            rate,
            contention: 0,
        }
    }
}

/// No destination has a budget: no write is followed output. A missing slot reads as followed.
#[inline(always)]
fn none_followed() -> bool {
    // SAFETY: the preallocated slot lives as long as the map.
    OUT_LIVE
        .get_ptr(0)
        .is_some_and(|live| unsafe { read_volatile(live) } == 0)
}

/// Give a destination its budget, counted live first: a write that can find the budget, through
/// the [`CMD_OF`] entry published after, finds the count above 0. A key already there (two
/// commands of one id, should [`command_id`] have given up) is refused, so each budget is counted
/// once.
#[inline(always)]
fn add_budget(key: &[u64; 2], budget: &OutBudget) -> bool {
    let Some(live) = OUT_LIVE.get_ptr_mut(0) else {
        return false;
    };
    // SAFETY: the preallocated slot lives as long as the map.
    unsafe { fetch_add(live, 1) };
    if OUT_BUDGET
        .insert(key, budget, u64::from(BPF_NOEXIST))
        .is_ok()
    {
        return true;
    }
    // SAFETY: as above; adding all ones takes the one back.
    unsafe { fetch_add(live, u64::MAX) };
    false
}

/// Take a destination's budget away, and its count with it. False if it was gone already (an
/// exit and a reap racing to end the command).
#[inline(always)]
fn drop_budget(key: &[u64; 2]) -> bool {
    if OUT_BUDGET.remove(key).is_err() {
        return false;
    }
    if let Some(live) = OUT_LIVE.get_ptr_mut(0) {
        // SAFETY: the preallocated slot lives as long as the map.
        unsafe { fetch_add(live, u64::MAX) };
    }
    true
}

/// Atomically reserve bytes on a live, aligned map value and return the old position.
#[inline(always)]
unsafe fn fetch_add(word: *mut u64, mut value: u64) -> u64 {
    // SAFETY: the caller supplies a live, aligned u64 in a map value.
    unsafe {
        asm!(
            "{value} = atomic_fetch_add((u64 *)({word} + 0), {value})",
            word = in(reg) word,
            value = inout(reg) value,
            options(nostack),
        );
    }
    value
}

/// Put `new` in a live, aligned map value if it holds `old`, and return what it held.
#[inline(always)]
unsafe fn cmpxchg(word: *mut u64, old: u64, new: u64) -> u64 {
    let previous: u64;
    // SAFETY: the caller supplies a live, aligned u64 in a map value.
    unsafe {
        asm!(
            "r0 = cmpxchg_64({word} + 0, r0, {new})",
            word = in(reg) word,
            new = in(reg) new,
            inout("r0") old => previous,
            options(nostack),
        );
    }
    previous
}

/// Try once to acquire the budget guard. A probe never waits for another CPU.
#[inline(always)]
unsafe fn try_lock(word: *mut u64) -> bool {
    // SAFETY: as the caller's.
    unsafe { cmpxchg(word, 0, 1) == 0 }
}

/// Release the budget guard, publishing the fields updated while holding it.
#[inline(always)]
unsafe fn unlock(word: *mut u64) {
    // SAFETY: the caller owns this guard and supplies its live, aligned map word.
    unsafe {
        asm!(
            "{unlocked} = xchg_64({word} + 0, {unlocked})",
            word = in(reg) word,
            unlocked = inout(reg) 0u64 => _,
            options(nostack),
        );
    }
}

/// Reserve an output event of class `N` and fill it from the writer's own memory; the
/// length re-read and re-checked here, as [`emit`] does.
#[inline(never)]
fn emit_out<const N: usize>(out: &Out, src: *const u8, offset: u64, len: u32, user: bool) -> bool {
    let len = unsafe { read_volatile(&len) };
    if len == 0 || len > N as u32 {
        return false;
    }
    // Only payloads yield. The caller counts the unsent range exactly as
    // for a failed reservation. End and held notices can use the whole ring.
    let unread = OUT.query(BPF_RB_AVAIL_DATA as u64);
    if unread + size_of::<OutEvent<N>>() as u64 > u64::from(OUT_SIZE - OUT_HEADROOM) {
        return false;
    }
    let Some(mut entry) = OUT.reserve::<OutEvent<N>>(0) else {
        return false;
    };
    let slot: *mut OutEvent<N> = entry.as_mut_ptr();
    let read = unsafe {
        out_header(&raw mut (*slot).header, out, offset, len, 0);
        // The helper initializes the reserved bytes. Their storage is still raw.
        let dst = (&raw mut (*slot).data).cast();
        if user {
            generated::bpf_probe_read_user(dst, len, src.cast())
        } else {
            generated::bpf_probe_read_kernel(dst, len, src.cast())
        }
    };
    if read == 0 {
        entry.submit(if unread < OUT_WAKE {
            UNWATCHED
        } else {
            BPF_RB_FORCE_WAKEUP as u64
        });
        true
    } else {
        entry.discard(0);
        false
    }
}

/// Every field of an output event's header.
#[inline(always)]
unsafe fn out_header(h: *mut OutHeader, out: &Out, offset: u64, len: u32, flags: u8) {
    unsafe {
        (&raw mut (*h).version).write(OUT_VERSION);
        (&raw mut (*h).len).write(len);
        (&raw mut (*h).ts_ns).write(out.ts_ns);
        (&raw mut (*h).cid).write(out.cid);
        (&raw mut (*h).offset).write(offset);
        (&raw mut (*h).tgid).write(out.tgid);
        (&raw mut (*h).slot).write(out.slot);
        (&raw mut (*h).flags).write(flags);
        (&raw mut (*h).reserved).write(0);
    }
}

/// A zero the compiler cannot see through: a run of known zeros in a value is lowered to a
/// `memset`, which BPF has no call for.
#[unsafe(no_mangle)]
static ZERO: u64 = 0;

/// The open file `file` as a destination to follow, if it is a regular file, a pipe or a
/// socket (not a terminal or any other device): it and its inode, else zeros.
#[inline(always)]
fn destination(file: u64) -> (u64, u64) {
    const S_IFMT: u32 = 0o170000;
    let zero = unsafe { read_volatile(&ZERO) };
    if file == 0 {
        return (zero, zero);
    }
    let inode: u64 = kread(file as usize as *const u8, off(&OFF_FILE_INODE), 0u64);
    let mode = u32::from(kread(
        inode as usize as *const u8,
        off(&OFF_INODE_MODE),
        0u16,
    )) & S_IFMT;
    if mode == 0o100000 || mode == 0o010000 || mode == 0o140000 {
        (file, inode)
    } else {
        (zero, zero)
    }
}

// ssize_t do_splice_read(struct file *in, loff_t *ppos, struct pipe_inode_info *pipe,
//                        size_t len, unsigned int flags)
// Every splice into a pipe fills it here, with the pipe locked: `splice` and `sendfile` into
// a followed pipe, and the task's own pipe on the way to the file a `sendfile` or
// `copy_file_range` writes ([`SPLICE_TO`]). Writes never see these bytes.
// `do_splice_read` serves `splice(2)`; `vfs_splice_read`, the same in all but name, serves
// `sendfile` and the task's own pipe. One may call the other: the inner one, which ends first
// with every byte in the pipe, is taken ([`SPLICE_AT`]).
#[fentry(function = "do_splice_read")]
pub fn on_splice_read_entry(ctx: FEntryContext) -> u32 {
    splice_read_entry(ctx.arg(2))
}

#[fexit(function = "do_splice_read")]
pub fn on_splice_read(ctx: FExitContext) -> u32 {
    splice_read_exit(ctx.arg(2), ctx.arg(5))
}

#[fentry(function = "vfs_splice_read")]
pub fn on_vfs_splice_read_entry(ctx: FEntryContext) -> u32 {
    splice_read_entry(ctx.arg(2))
}

#[fexit(function = "vfs_splice_read")]
pub fn on_vfs_splice_read(ctx: FExitContext) -> u32 {
    splice_read_exit(ctx.arg(2), ctx.arg(5))
}

#[inline(always)]
fn splice_read_entry(pipe: *const u8) -> u32 {
    if none_followed() || level() < LEVEL_PTYS {
        return 0;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    if unsafe { CMD_OF.get(&((pid_tgid >> 32) as u32)) }.is_none() {
        return 0;
    }
    let head = kread(pipe, off(&OFF_PIPE_HEAD), 0u32);
    let _ = SPLICE_AT.insert(&pid_tgid, &u64::from(head), 0);
    0
}

#[inline(always)]
fn splice_read_exit(pipe: *const u8, ret: i64) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let Some(from) = unsafe { SPLICE_AT.get(&pid_tgid) }.copied() else {
        return 0;
    };
    let _ = SPLICE_AT.remove(&pid_tgid);
    if ret <= 0 {
        return 0;
    }
    let tgid = (pid_tgid >> 32) as u32;
    let Some(cmd) = unsafe { CMD_OF.get(&tgid) }.copied() else {
        return 0;
    };
    let into = |file: u64| {
        file != 0 && kread(file as usize as *const u8, off(&OFF_FILE_PRIVATE), 0u64) == pipe as u64
    };
    // Only the task's own pipe is bound for that file: an entry left behind says nothing of
    // a plain splice into another.
    let own = kread(current_task(), off(&OFF_TASK_SPLICE_PIPE), 0u64) == pipe as u64;
    let bound = if own {
        unsafe { SPLICE_TO.get(&pid_tgid) }.copied()
    } else {
        None
    };
    let file = match bound {
        Some(file) => file,
        None if into(cmd.files[0]) => cmd.files[0],
        None if into(cmd.files[1]) => cmd.files[1],
        None => return 0,
    };
    // shortcut: bytes are charged as they are read into the task's pipe on the way to a file,
    // not as the file takes them; a short write there and a retry puts them in twice. Charge
    // at do_splice_direct's exit if that shows up.
    if let Some(out) = followed_file(tgid, &cmd, file, ret as u64) {
        send_spliced(out, pipe, from as u32, ret as u64);
    }
    0
}

/// Send what the buffers `pipe` gained since its head was `from` hold, up to `out.n` bytes:
/// [`SPLICE_BUFS`] buffers at most, read through the direct map. Where
/// this splice's start and the end of one before it were both skipped, `from` is that one's: its
/// buffers may have left the pipe, and their pages be anyone's by now, or be followed by another
/// writer's. So nothing is read (counted) unless they are all in the pipe and hold the `spliced`
/// bytes and no more.
#[inline(always)]
fn send_spliced(out: Out, pipe: *const u8, from: u32, spliced: u64) {
    let head: u32 = kread(pipe, off(&OFF_PIPE_HEAD), 0u32);
    let tail: u32 = kread(pipe, off(&OFF_PIPE_TAIL), 0u32);
    let gained = head.wrapping_sub(from);
    let looked_at = unknown(u64::from(gained.min(SPLICE_BUFS))) as u32;
    // SAFETY: globals set before the load.
    let (base, vmemmap) = unsafe {
        (
            read_volatile(&PAGE_OFFSET_BASE_AT) as usize as *const u8,
            read_volatile(&VMEMMAP_BASE_AT) as usize as *const u8,
        )
    };
    let mut buffers = Spliced {
        pieces: Pieces::new(out, false),
        bufs: kptr(pipe, &OFF_PIPE_BUFS),
        mask: kread(pipe, off(&OFF_PIPE_RING), 0u32).wrapping_sub(1),
        next: from,
        rest: looked_at,
        held: unknown(0),
        direct: kread(base, 0, 0u64),
        vmemmap: kread(vmemmap, 0, 0u64),
        page_struct: unsafe { read_volatile(&PAGE_STRUCT_SIZE) },
    };
    // SAFETY: synchronous callbacks; their context lives on this stack for both loops.
    unsafe {
        let ctx = (&raw mut buffers).cast();
        generated::bpf_loop(SPLICE_BUFS, spliced_length as *mut _, ctx, 0);
        let whole = gained == looked_at;
        let ours = gained <= head.wrapping_sub(tail)
            && (buffers.held == spliced || (!whole && buffers.held < spliced));
        if buffers.direct != 0 && buffers.vmemmap != 0 && buffers.page_struct != 0 && ours {
            (buffers.next, buffers.rest) = (from, looked_at);
            generated::bpf_loop(OUT_PIECES, spliced_piece as *mut _, ctx, 0);
        }
    }
    buffers.pieces.finish();
}

/// The buffers a splice put in a pipe, on their way out: [`spliced_length`] adds up what they
/// hold, then [`spliced_piece`] sends it.
struct Spliced {
    pieces: Pieces,
    /// The pipe's ring of buffers.
    bufs: *const u8,
    mask: u32,
    /// The buffer to look at next, and how many are left to.
    next: u32,
    rest: u32,
    held: u64,
    /// Where the kernel maps all memory, and where it keeps its pages' descriptions.
    direct: u64,
    vmemmap: u64,
    page_struct: u64,
}

impl Spliced {
    #[inline(always)]
    fn next(&mut self) -> *const u8 {
        // SAFETY: a global set before the load.
        let size = unsafe { read_volatile(&PBUF_SIZE) } as usize;
        let at = (self.next & self.mask) as usize * size;
        self.next = self.next.wrapping_add(1);
        self.rest -= 1;
        self.bufs.wrapping_add(at)
    }
}

extern "C" fn spliced_length(_: u32, s: &mut Spliced) -> i64 {
    if s.rest == 0 {
        return 1;
    }
    let buffer = s.next();
    s.held += u64::from(kread(buffer, off(&OFF_PBUF_LEN), 0u32));
    0
}

extern "C" fn spliced_piece(_: u32, s: &mut Spliced) -> i64 {
    const PAGE_SIZE: u64 = 4096;
    if s.pieces.here > 0 {
        s.pieces.send_next();
    }
    if s.pieces.here > 0 {
        return 0;
    }
    if s.rest == 0 || s.pieces.left == 0 {
        return 1;
    }
    let buffer = s.next();
    let len = u64::from(kread(buffer, off(&OFF_PBUF_LEN), 0u32)).min(s.pieces.left);
    let page: u64 = kread(buffer, off(&OFF_PBUF_PAGE), 0u64);
    let within: u32 = kread(buffer, off(&OFF_PBUF_OFFSET), 0u32);
    if page >= s.vmemmap && s.page_struct != 0 {
        let address = s.direct + (page - s.vmemmap) / s.page_struct * PAGE_SIZE + u64::from(within);
        s.pieces.src = address as usize as *const u8;
        s.pieces.here = len;
    } else {
        // Not memory the kernel maps: its bytes are a gap.
        add_stat(STAT_OUT_LOST_BYTES, len);
        if s.pieces.out.end != 0 {
            raise_end(s.pieces.out.end, s.pieces.at + len, true);
        }
        s.pieces.at += len;
        s.pieces.left = s.pieces.left.saturating_sub(len);
    }
    0
}

/// The file a `sendfile` (`do_splice_direct`) or `copy_file_range` (`splice_file_range`) in
/// flight writes, for [`on_splice_read`], when its task is a recorded command's.
#[inline(always)]
fn splice_to(out: u64) {
    if none_followed() || level() < LEVEL_PTYS {
        return;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    if unsafe { CMD_OF.get(&((pid_tgid >> 32) as u32)) }.is_some() {
        let _ = SPLICE_TO.insert(&pid_tgid, &out, 0);
    }
}

fn splice_done() {
    let _ = SPLICE_TO.remove(&bpf_get_current_pid_tgid());
}

// ssize_t do_splice_direct(struct file *in, loff_t *ppos, struct file *out, loff_t *opos,
//                          size_t len, unsigned int flags)
#[fentry(function = "do_splice_direct")]
pub fn on_splice_direct(ctx: FEntryContext) -> u32 {
    splice_to(ctx.arg(2));
    0
}

#[fexit(function = "do_splice_direct")]
pub fn on_splice_direct_ret(_ctx: FExitContext) -> u32 {
    splice_done();
    0
}

// ssize_t splice_file_range(struct file *in, loff_t *ppos, struct file *out, loff_t *opos,
//                           size_t len)
#[fentry(function = "splice_file_range")]
pub fn on_splice_range(ctx: FEntryContext) -> u32 {
    splice_to(ctx.arg(2));
    0
}

#[fexit(function = "splice_file_range")]
pub fn on_splice_range_ret(_ctx: FExitContext) -> u32 {
    splice_done();
    0
}

/// Follow what the command just started as `tgid` writes to its standard output and error,
/// where each is a file, a pipe or a socket; its error only where that is another file.
/// `cid` is the exec's own stamp or barely above it ([`command_id`]), so it also dates the
/// destination's rate budget.
#[inline(never)]
fn follow(tgid: u32, cid: u64, stdio: &[u64; 2]) {
    let zero = unsafe { read_volatile(&ZERO) };
    let out = destination(stdio[0]);
    let err = if stdio[1] == stdio[0] {
        (zero, zero)
    } else {
        destination(stdio[1])
    };
    if out.0 == 0 && err.0 == 0 {
        return;
    }
    let budget = OutBudget {
        busy: zero,
        tokens: OUT_BURST,
        // A new command's id is its start time, or barely above it.
        last_ns: cid,
        seen: zero,
        sent: zero,
    };
    let ok_out = out.0 != 0 && add_budget(&[cid, 0], &budget);
    let ok_err = err.0 != 0 && add_budget(&[cid, 1], &budget);
    // Counted once a command, whichever of the inserts failed.
    let mut unfollowed = (out.0 != 0 && !ok_out) || (err.0 != 0 && !ok_err);
    let cmd = OutCmd {
        cid,
        files: [
            if ok_out { out.0 } else { zero },
            if ok_err { err.0 } else { zero },
        ],
        inodes: [out.1, err.1],
        owner: tgid,
        reserved: zero as u32,
    };
    if (ok_out || ok_err) && CMD_OF.insert(&tgid, &cmd, 0).is_err() {
        if ok_out {
            drop_budget(&[cid, 0]);
        }
        if ok_err {
            drop_budget(&[cid, 1]);
        }
        unfollowed = true;
    }
    if unfollowed {
        stat(STAT_OUT_UNFOLLOWED);
    }
}

/// The command `tgid` registered has ended: say how much each destination saw, and stop
/// following them. What it started and left running writes on unfollowed.
#[inline(never)]
fn end_out(tgid: u32, flags: u8) {
    let Some(cmd) = unsafe { CMD_OF.get(&tgid) }.copied() else {
        return;
    };
    if cmd.owner != tgid {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    for slot in 0..2u64 {
        if cmd.files[slot as usize] == 0 {
            continue;
        }
        let key = [cmd.cid, slot];
        let Some(budget) = OUT_BUDGET.get_ptr_mut(&key) else {
            continue;
        };
        if !drop_budget(&key) || level() < LEVEL_PTYS {
            continue;
        }
        // SAFETY: the non-preallocated map value lives for this probe.
        let seen = out_seen(unsafe { fetch_add(&raw mut (*budget).seen, 0) });
        let out = Out {
            ts_ns: now,
            cid: cmd.cid,
            tgid,
            slot: slot as u8,
            offset: seen,
            n: 0,
            end: 0,
            seen: core::ptr::null(),
        };
        match OUT.reserve::<OutHeader>(0) {
            Some(mut entry) => {
                unsafe { out_header(entry.as_mut_ptr(), &out, seen, 0, OUT_END | flags) };
                entry.submit(UNWATCHED);
            }
            None => stat(STAT_OUT_DROP),
        }
    }
}

/// Tell the daemon a held program, `tgid`, was started on command `cmd`'s destinations: what
/// lands in them from here is not all the command's, so a file there is not read back.
#[inline(never)]
fn held_out(cmd: &OutCmd, tgid: u32) {
    if level() < LEVEL_PTYS {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    for slot in 0..2u64 {
        if cmd.files[slot as usize] == 0 {
            continue;
        }
        let out = Out {
            ts_ns: now,
            cid: cmd.cid,
            tgid,
            slot: slot as u8,
            offset: 0,
            n: 0,
            end: 0,
            seen: core::ptr::null(),
        };
        match OUT.reserve::<OutHeader>(0) {
            Some(mut entry) => {
                unsafe { out_header(entry.as_mut_ptr(), &out, 0, 0, OUT_HELD) };
                entry.submit(UNWATCHED);
            }
            // The daemon reads no file back after a drop it is told of.
            None => stat(STAT_OUT_DROP),
        }
    }
}

// ---- TTY bytes: fentry and fexit on pty_write ----

/// Per-write scalars gathered once, then copied into each chunk's header.
#[repr(C)]
#[derive(Clone, Copy)]
struct Meta {
    pid_tgid: u64,
    ts_ns: u64,
    tty_ptr: u64,
    fd: u32,
    tty_index: i32,
    total: u32,
    lflag: u32,
    subtype: u16,
    rows: u16,
    cols: u16,
    reserved: u16,
}

/// Preserve the length and line breaks the daemon counts without putting
/// raw keyboard data in the ring. A withheld input is just a marker.
#[inline(always)]
fn mask_input(dst: *mut u8, src: *const u8, len: u32, lflag: u32) -> bool {
    use ttx_bpf_event::{ECHO, ICANON};
    let withheld = lflag & (ICANON | ECHO) == ICANON;
    let mut keys = core::mem::MaybeUninit::<[u64; 8]>::uninit();
    // SAFETY: initialize all eight lanes including the padding of a short final
    // piece. Volatile keeps this a fixed series of stores instead of a memset loop.
    unsafe {
        let ptr = keys.as_mut_ptr().cast::<u64>();
        for i in 0..8 {
            ptr.add(i).write_volatile(0);
        }
        if !withheld && generated::bpf_probe_read_kernel(ptr.cast(), len, src.cast()) != 0 {
            return false;
        }
        for i in 0..8 {
            dst.cast::<u64>()
                .add(i)
                .write(ttx_bpf_event::masked_keys(ptr.add(i).read()));
        }
    }
    true
}

/// Reserve a byte event of payload class `N`, fill it in place, submit it.
///
/// Never inlined and carrying its own length guard: the compiler proved the
/// guard redundant from the call sites and deleted it, and the verifier then
/// saw an unbounded copy into the reservation. A volatile read hides the
/// call-site knowledge so the compare survives right before the copy (E2).
#[inline(never)]
fn emit<const N: usize, const INPUT: bool>(m: &Meta, src: *const u8, seq: u32, len: u32) -> bool {
    let len = unsafe { read_volatile(&len) };
    if len == 0 || len > N as u32 {
        return false;
    }
    let Some(mut entry) = BYTES.reserve::<ByteEvent<N>>(0) else {
        return false;
    };
    let slot: *mut ByteEvent<N> = entry.as_mut_ptr();
    unsafe {
        let h = &raw mut (*slot).header;
        (&raw mut (*h).version).write(EVENT_VERSION);
        (&raw mut (*h).pid).write(m.pid_tgid as u32);
        (&raw mut (*h).tgid).write((m.pid_tgid >> 32) as u32);
        (&raw mut (*h).fd).write(m.fd);
        (&raw mut (*h).ts_ns).write(m.ts_ns);
        (&raw mut (*h).tty_ptr).write(m.tty_ptr);
        (&raw mut (*h).tty_index).write(m.tty_index);
        (&raw mut (*h).subtype).write(m.subtype);
        (&raw mut (*h).seq).write(seq as u16);
        (&raw mut (*h).len).write(len);
        (&raw mut (*h).total).write(m.total);
        (&raw mut (*h).lflag).write(m.lflag);
        (&raw mut (*h).rows).write(m.rows);
        (&raw mut (*h).cols).write(m.cols);
        generated::bpf_get_current_comm((&raw mut (*h).comm).cast(), 16);

        let dst = (&raw mut (*slot).data).cast::<u8>();
        let ok = if INPUT {
            N == SMALL && mask_input(dst, src, len, m.lflag)
        } else {
            generated::bpf_probe_read_kernel(dst.cast(), len, src.cast()) == 0
        };
        if !ok {
            stat(STAT_BYTE_READ_ERR);
            entry.discard(0);
            return false;
        }
    }
    entry.submit(0);
    true
}

// ssize_t pty_write(struct tty_struct *tty, const u8 *buf, size_t c)
#[fentry(function = "pty_write")]
pub fn on_pty_write(ctx: FEntryContext) -> u32 {
    if level() < LEVEL_PTYS {
        return 0;
    }
    stat(STAT_PTY_CALLS);
    let tty: *const u8 = ctx.arg(0);
    let buf: *const u8 = ctx.arg(1);
    let total: u64 = ctx.arg(2);
    // The task's storage, looked up once for the write. Without it the exits have the write as
    // one whose entry was skipped, and count it if they get none either.
    let slot = OUTPUT_WRITE.current(true);
    // SAFETY: the task's storage, or null; no other reference to it is live.
    if let Some(slot) = unsafe { slot.as_mut() } {
        count_untaken(slot);
    }
    if total != 0 && reuse_snapshot(tty, buf, total, slot) {
        return 0;
    }
    let side = pty(tty);
    let pid_tgid = bpf_get_current_pid_tgid();
    // The input modes are read here, before these keys wake the reader.
    let meta = write_meta(tty, total, side, pid_tgid, slot);
    // SAFETY: the task's storage, or null; no other reference to it is live.
    let Some(slot) = (unsafe { slot.as_mut() }) else {
        return 0;
    };
    // A write that is not captured is noted too, or an exit would take its entry for skipped.
    slot.begin(tty, buf, total);
    if let Some(meta) = meta {
        slot.meta = meta;
        slot.snap_ns = meta.ts_ns;
        slot.driver = kptr(tty, &OFF_TTY_DRIVER) as u64;
        slot.live = 1;
    } else {
        slot.snap_ns = 0;
    }
    0
}

/// Count a write the last entry left for the exits and neither took: both were skipped. Its
/// bytes are gone, and the counters are what makes the daemon say so.
#[inline(always)]
fn count_untaken(slot: &mut OutputWrite) {
    if slot.live != 0 {
        slot.live = 0;
        if slot.meta.subtype == PTY_TYPE_SLAVE {
            add_stat(STAT_LOST_OUTPUT_BYTES, u64::from(slot.meta.total));
        }
        stat(STAT_BYTE_DROP);
    }
}

/// How old a thread's last whole snapshot may be for its next output piece to take it.
const SNAPSHOT_NS: u64 = 1_000_000;

/// The second piece of a line (its line end, a tab) written by the thread that just wrote the
/// first to the same slave: it takes the snapshot last read whole (the pair's sides, the index,
/// the window size and line flags) with a new time and its own descriptor, instead of reading
/// them again. Whether its bytes are kept is still the exit's decision, made against the
/// untracked set and the private processes for every piece. The snapshot is read whole again
/// once it is [`SNAPSHOT_NS`] old, however often the thread writes: a resize or an `stty` (echo
/// off at a password prompt) shows within that. The same address, index and driver (a slave's
/// is not its master's) is the same side of a terminal. True if it was taken.
#[inline(always)]
fn reuse_snapshot(tty: *const u8, buf: *const u8, total: u64, slot: *mut OutputWrite) -> bool {
    let now = unsafe { bpf_ktime_get_ns() };
    {
        // SAFETY: the task's storage, or null; this shared view ends before it is written.
        let Some(last) = (unsafe { slot.as_ref() }) else {
            return false;
        };
        if last.live != 0
            || last.tty != tty as u64
            || last.meta.subtype != PTY_TYPE_SLAVE
            || now.wrapping_sub(last.snap_ns) >= SNAPSHOT_NS
            || last.meta.pid_tgid != bpf_get_current_pid_tgid()
            || kptr(tty, &OFF_TTY_DRIVER) as u64 != last.driver
            || kread(tty, off(&OFF_TTY_INDEX), -1i32) != last.meta.tty_index
        {
            return false;
        }
    }
    let fd = syscall_fd(tty, slot);
    stat(if fd == FD_UNKNOWN {
        STAT_FD_MISS
    } else {
        STAT_FD_HIT
    });
    // SAFETY: as above; no other reference to it is live.
    let Some(slot) = (unsafe { slot.as_mut() }) else {
        return false;
    };
    slot.meta.ts_ns = now;
    slot.meta.fd = fd;
    slot.meta.total = total.min(u64::from(u32::MAX)) as u32;
    slot.begin(tty, buf, total);
    slot.live = 1;
    true
}

/// The bits of [`OutputWrite::exits`].
const EXIT_FIRST: u32 = 1;
const EXIT_AGAIN: u32 = 2;

/// The kernel skips a program that is already running on the CPU, as when a task preempted
/// inside it is still there, and says so only in the program's own `recursion_misses`. So two
/// programs run at a pty write's exit, and either does for the other: the first to run takes the
/// write, and its bytes are lost only when both are skipped. An exit whose entry was skipped
/// does the entry's work too.
#[fexit(function = "pty_write")]
pub fn on_pty_output(ctx: FExitContext) -> u32 {
    pty_output(&ctx, EXIT_FIRST)
}

/// The second program at the exit: see [`on_pty_output`].
#[fexit(function = "pty_write")]
pub fn on_pty_output_again(ctx: FExitContext) -> u32 {
    pty_output(&ctx, EXIT_AGAIN)
}

#[inline(always)]
fn pty_output(ctx: &FExitContext, exit: u32) -> u32 {
    let tty: *const u8 = ctx.arg(0);
    let buf: *const u8 = ctx.arg(1);
    let asked: u64 = ctx.arg(2);
    let accepted: i64 = ctx.arg(3);
    let storage = OUTPUT_WRITE.current(true);
    // SAFETY: the task's storage, or null; no other reference to it is live.
    let Some(slot) = (unsafe { storage.as_mut() }) else {
        // Each exit counts it, though the other may take it: said too often, not too seldom.
        if accepted > 0 && level() >= LEVEL_PTYS {
            stat(STAT_BYTE_DROP);
        }
        return 0;
    };
    let entered = slot.is(tty, buf, asked) && slot.exits & exit == 0;
    let mut meta = if entered {
        slot.exits |= exit;
        if slot.live == 0 {
            // Taken by the other exit, or not to be captured.
            return 0;
        }
        slot.live = 0;
        slot.meta
    } else {
        count_untaken(slot);
        slot.begin(tty, buf, asked);
        slot.exits = exit;
        slot.snap_ns = 0;
        if accepted <= 0 || level() < LEVEL_PTYS {
            return 0;
        }
        stat(STAT_PTY_CALLS);
        let pid_tgid = bpf_get_current_pid_tgid();
        let Some(mut meta) = write_meta(tty, accepted as u64, pty(tty), pid_tgid, storage) else {
            return 0;
        };
        if meta.subtype == PTY_TYPE_MASTER {
            // The keys may have woken a reader that has changed the modes since, so whether they
            // were typed at a password prompt is not known: withheld, as if they were.
            meta.lflag = (meta.lflag | ttx_bpf_event::ICANON) & !ttx_bpf_event::ECHO;
        }
        meta
    };
    if accepted <= 0 || level() < LEVEL_PTYS {
        return 0;
    }
    if UNTRACKED.get_ptr(&meta.tty_ptr).is_some() || private_task((meta.pid_tgid >> 32) as u32) {
        // Untracked or made private since its entry (or since the snapshot it took).
        stat(STAT_UNTRACKED);
        return 0;
    }
    // Short writes can be retried in either direction. Record the accepted prefix.
    let accepted = (accepted as u64).min(asked);
    meta.total = accepted.min(u64::from(u32::MAX)) as u32;
    capture_write(meta, buf, accepted);
    0
}

#[inline(always)]
fn write_meta(
    tty: *const u8,
    total: u64,
    side: Pty,
    pid_tgid: u64,
    slot: *mut OutputWrite,
) -> Option<Meta> {
    let Pty { subtype, slave } = side;
    if total == 0 || slave.is_null() || !matches!(subtype, PTY_TYPE_MASTER | PTY_TYPE_SLAVE) {
        return None;
    }

    let tty_index: i32 = kread(tty, off(&OFF_TTY_INDEX), -1);
    // Untracked: neither direction leaves the kernel.
    if unsafe { UNTRACKED.get(&(slave as u64)) }.is_some() || private_task((pid_tgid >> 32) as u32)
    {
        stat(STAT_UNTRACKED);
        return None;
    }
    // struct winsize opens with ws_row, ws_col (uapi, fixed).
    let winsize: [u16; 2] = kread(slave, off(&OFF_TTY_WINSIZE), [0; 2]);

    let fd = syscall_fd(tty, slot);
    stat(if fd == FD_UNKNOWN {
        STAT_FD_MISS
    } else {
        STAT_FD_HIT
    });
    Some(Meta {
        pid_tgid,
        ts_ns: unsafe { bpf_ktime_get_ns() },
        tty_ptr: slave as u64,
        fd,
        tty_index,
        subtype,
        total: total.min(u64::from(u32::MAX)) as u32,
        lflag: kread(slave, off(&OFF_TTY_TERMIOS) + off(&OFF_TERMIOS_LFLAG), 0u32),
        rows: winsize[0],
        cols: winsize[1],
        reserved: 0,
    })
}

struct Input {
    meta: Meta,
    buf: *const u8,
    offset: u32,
}

extern "C" fn input_piece(seq: u32, ctx: &mut Input) -> i64 {
    let at = seq * SMALL as u32;
    let len = ctx.meta.total.saturating_sub(at).min(SMALL as u32);
    if !emit::<SMALL, true>(&ctx.meta, ctx.buf.wrapping_add(at as usize), seq, len) {
        return 1;
    }
    ctx.offset = at + len;
    i64::from(len < SMALL as u32)
}

#[inline(always)]
fn capture_write(m: Meta, buf: *const u8, total: u64) {
    let mut offset: u32 = 0;
    // A bounded stack scratch area is enough for one masked input piece.
    // Keep the same maximum accepted write size for input and output.
    if m.subtype == PTY_TYPE_MASTER {
        let mut ctx = Input {
            meta: m,
            buf,
            offset: 0,
        };
        if total <= SMALL as u64 {
            input_piece(0, &mut ctx);
        } else {
            // SAFETY: synchronous callback, private stack context lives for the entire loop.
            unsafe {
                generated::bpf_loop(
                    MAX_CHUNKS * (LARGE / SMALL) as u32,
                    input_piece as *mut _,
                    (&raw mut ctx).cast(),
                    0,
                );
            }
        }
        if u64::from(ctx.offset) < total {
            stat(STAT_BYTE_DROP);
        }
        return;
    }
    for seq in 0..MAX_CHUNKS {
        if offset >= m.total {
            break;
        }
        let remaining = m.total - offset;
        let len = if remaining > LARGE as u32 {
            LARGE as u32
        } else {
            remaining
        };
        let src = buf.wrapping_add(offset as usize);
        let ok = if len <= SMALL as u32 {
            emit::<SMALL, false>(&m, src, seq, len)
        } else if len <= MID as u32 {
            emit::<MID, false>(&m, src, seq, len)
        } else {
            emit::<LARGE, false>(&m, src, seq, len)
        };
        if !ok {
            break;
        }
        offset += len;
    }
    if u64::from(offset) < total {
        if m.subtype == PTY_TYPE_SLAVE {
            add_stat(STAT_LOST_OUTPUT_BYTES, total - u64::from(offset));
        }
        stat(STAT_BYTE_DROP);
    }
}

// ---- meta events: exec, exit, handoff ----

/// Reserve a meta event, write every field to defaults for `kind`, and return
/// the reserved entry for the caller to overwrite the variant fields and
/// submit. Every field is written because a reserved slot is uninitialised
/// and the whole struct is read back by userspace.
///
/// The process ids and controlling tty come from task_struct through the
/// BTF-resolved offsets; the handoff overwrites the tty fields with the
/// affected tty.
macro_rules! meta_init {
    ($map:expr, $kind:expr) => {
        meta_init!($map, $kind, current_task_info())
    };
    ($map:expr, $kind:expr, $info:expr) => {{
        let pid_tgid = bpf_get_current_pid_tgid();
        let ts_ns = unsafe { bpf_ktime_get_ns() };
        let info: &TaskInfo = &$info;
        // Keep PID invalidation for private exits, with no command name.
        let tgid = (pid_tgid >> 32) as u32;
        // A process of a private tree names itself in no event, whatever the event is about.
        let tainted = private_task(tgid);
        let private =
            matches!($kind, KIND_EXEC | KIND_EXIT) && (private_tty(info.tty_ptr) || tainted);
        if privacy_stopped() || ($kind == KIND_EXEC && private) {
            None
        } else {
            match $map.reserve::<MetaEvent>(0) {
                Some(mut entry) => {
                    let slot: *mut MetaEvent = entry.as_mut_ptr();
                    unsafe {
                        (&raw mut (*slot).version).write(EVENT_VERSION);
                        (&raw mut (*slot).kind).write($kind);
                        (&raw mut (*slot).ts_ns).write(ts_ns);
                        (&raw mut (*slot).pid).write(pid_tgid as u32);
                        (&raw mut (*slot).tgid).write((pid_tgid >> 32) as u32);
                        (&raw mut (*slot).ppid).write(info.ppid);
                        (&raw mut (*slot).pgid).write(info.pgid);
                        (&raw mut (*slot).sid).write(info.sid);
                        (&raw mut (*slot).tty_index).write(info.tty_index);
                        (&raw mut (*slot).target_pgrp).write(-1);
                        // Only an exit has one, and `fill_group_exit` writes it.
                        (&raw mut (*slot).exit_code).write(0);
                        (&raw mut (*slot).ret).write(i64::from(private));
                        (&raw mut (*slot).tty_ptr).write(info.tty_ptr);
                        if private || tainted {
                            let comm = (&raw mut (*slot).comm).cast::<u64>();
                            // Keep LLVM from lowering the pair to memset on BPF.
                            comm.write_volatile(0);
                            comm.add(1).write_volatile(0);
                        } else {
                            generated::bpf_get_current_comm((&raw mut (*slot).comm).cast(), 16);
                        }
                        let uid_gid = bpf_get_current_uid_gid();
                        (&raw mut (*slot).uid).write(uid_gid as u32);
                        (&raw mut (*slot).gid).write((uid_gid >> 32) as u32);
                    }
                    Some((entry, slot))
                }
                None => {
                    stat(STAT_META_DROP);
                    None
                }
            }
        }
    }};
}

#[inline(always)]
fn resuming_rule(rules: u32) -> bool {
    rules & ttx_bpf_event::RULE_TERMINAL != 0
        && SETTINGS.get(1).copied() == Some(1)
        && !privacy_stopped()
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn on_exec(_ctx: TracePointContext) -> u32 {
    execed()
}

/// The second program at an exec. The kernel skips a tracepoint program on a CPU where a program
/// that holds `bpf_prog_active` was preempted, and this kind only where this program itself was.
#[btf_tracepoint(function = "sched_process_exec")]
pub fn on_exec_again(_ctx: BtfTracePointContext) -> u32 {
    execed()
}

#[inline(always)]
fn execed() -> u32 {
    if !take_exec() {
        return 0;
    }
    // Track privacy even if recording is disabled or the metadata ring is full.
    mark_at_exec();
    let rules = rules_at_exec();
    if level() < LEVEL_PTYS && !resuming_rule(rules) {
        return 0;
    }
    stat(STAT_EXEC);
    let info = current_task_info();
    // No event for a private process, and then no arguments either.
    if let Some((entry, slot)) = meta_init!(META, KIND_EXEC, info) {
        let ts_ns = unsafe {
            // An exec's `ret` is the rules its process is held to.
            (&raw mut (*slot).ret).write(i64::from(rules));
            (*slot).ts_ns
        };
        entry.submit(process_event_wakeup());
        arguments(ts_ns, &info, rules);
    }
    0
}

// int begin_new_exec(struct linux_binprm *bprm)
//
// The new program is in place, and has not run: what [`on_exec`] marks, marked here too. The
// kernel runs no tracepoint program on a CPU where a preempted task is changing a BPF map, and a
// program held to a rule would have written as the command that started it. An exec that fails
// from here on ends its process.
#[fexit(function = "begin_new_exec")]
pub fn on_exec_marks(ctx: FExitContext) -> u32 {
    let ret: i32 = ctx.arg(1);
    if ret == 0 {
        mark_at_exec();
        rules_at_exec();
    }
    0
}

/// The rules the process that just exec'd is held to, whatever the level: those of the file it
/// now runs (`mm->exe_file`, which a process cannot set the way it sets its name), and those it
/// was given at its making. A process a run rule holds by its own file no longer writes as the
/// command that started it: what it writes cannot be told apart there, so it is not kept.
#[inline(always)]
fn rules_at_exec() -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let inherited = unsafe { RULE_TASKS.get(&tgid) }.copied().unwrap_or(0);
    // Without the file offsets (`OFF_TASK_FILES` unresolved) an inode cannot be read; the
    // loader then gives the daemon no table of rules, and it stops recording.
    let own = if off(&OFF_TASK_FILES) == 0 || off(&OFF_SB_DEV) == 0 {
        0
    } else {
        let mm: *const u8 = kptr(current_task(), &OFF_TASK_MM);
        let exe: *const u8 = kptr(mm, &OFF_MM_EXE_FILE);
        let inode: *const u8 = kptr(exe, &OFF_FILE_INODE);
        let ino: u64 = kread(inode, off(&OFF_INODE_INO), 0u64);
        let sb: *const u8 = kptr(inode, &OFF_INODE_SB);
        let dev = u64::from(kread(sb, off(&OFF_SB_DEV), 0u32));
        let generation: u32 = kread(inode, off(&OFF_INODE_GEN), 0u32);
        match unsafe { RULE_FILES.get(&[dev, ino]) } {
            Some(rule) if ino != 0 && (rule[2] == 0 || rule[1] == generation) => rule[0],
            _ => 0,
        }
    };
    let rules = own | inherited;
    // Unheld, what it writes would be kept: a full map stops recording, as a failed privacy
    // mark does.
    if rules != 0 && RULE_TASKS.insert(&tgid, &rules, 0).is_err() {
        privacy_mark_failed();
    }
    // A held program is never the command that started it, nor the one it was before an exec
    // in place: that one ends here, and what the held program writes is its own command's,
    // registered at its arguments, or not kept.
    if own & RULE_RUN != 0
        && let Some(cmd) = unsafe { CMD_OF.get(&tgid) }.copied()
    {
        if cmd.owner == tgid {
            end_out(tgid, OUT_HELD);
        } else {
            held_out(&cmd, tgid);
        }
        let _ = CMD_OF.remove(&tgid);
    }
    rules
}

/// Give the current process the marks it lacks and was to be given at its making, where the
/// kernel skipped both programs ([`on_new_task`]). Asked before it is a command and before it
/// makes a process of its own, while its parent is most likely still there. A parent that has run
/// no program of its own may have missed them too, so its own parent is asked as well.
///
/// A running command (`running`) takes the private mark alone: a mute or a rule its parent came
/// under since is for what is started after it.
#[inline(always)]
fn take_missed_marks(tgid: u32, running: bool) {
    let mut task = current_task();
    for _ in 0..MAKERS {
        let parent: *const u8 = kptr(task, &OFF_TASK_REAL_PARENT);
        let maker: u32 = kread(parent, off(&OFF_TASK_TGID), 0u32);
        let missed_private = private_task(maker) && !private_task(tgid);
        if missed_private && PRIVATE_TASKS.insert(&tgid, &1, 0).is_err() {
            privacy_mark_failed();
        }
        let missed_dark = !running && dark_task(maker) && !dark_task(tgid);
        if missed_dark && DARK_TASKS.insert(&tgid, &1, 0).is_err() {
            privacy_mark_failed();
        }
        if !running
            && let Some(given) = rules_given(maker)
            && unsafe { RULE_TASKS.get(&tgid) }.is_none()
            && RULE_TASKS.insert(&tgid, &given, 0).is_err()
        {
            privacy_mark_failed();
        }
        task = kptr(parent, &OFF_TASK_GROUP_LEADER);
        if !runs_its_makers_program(task) {
            break;
        }
    }
}

/// Processes [`take_missed_marks`] asks, from the nearest: each beyond the first was made by one
/// that never ran a program, and lacks the marks only if both programs were skipped there too.
const MAKERS: u32 = 8;

/// Whether the process led by `leader` has run no program since it was made.
#[inline(always)]
fn runs_its_makers_program(leader: *const u8) -> bool {
    const PF_FORKNOEXEC: u32 = 0x40;
    kread(leader, off(&OFF_TASK_FLAGS), 0u32) & PF_FORKNOEXEC != 0
}

/// The rules a process `tgid` makes is held to by `tgid`'s own, if any.
#[inline(always)]
fn rules_given(tgid: u32) -> Option<u32> {
    let rules = unsafe { RULE_TASKS.get(&tgid) }.copied()?;
    (rules & RULE_DESCENDANTS != 0).then_some(rules & (RULE_RUN | RULE_DESCENDANTS))
}

/// What an exec marks whatever the level: a private tree's first process private, as the
/// exec event does (it execs in place, private by its terminal alone until now), and one on a
/// dark terminal dark, as reading its arguments does.
#[inline(always)]
fn mark_at_exec() {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    // An exec in place is the command it was.
    let running = unsafe { CMD_OF.get(&tgid) }.is_some_and(|cmd| cmd.owner == tgid);
    take_missed_marks(tgid, running);
    let tty = task_tty(current_task());
    let mark = unsafe { UNTRACKED.get(&tty) }.copied();
    if mark == Some(PRIVATE) && PRIVATE_TASKS.insert(&tgid, &1, 0).is_err() {
        privacy_mark_failed();
    }
    if tty != 0 && mark.is_some() && DARK_TASKS.insert(&tgid, &1, 0).is_err() {
        privacy_mark_failed();
    }
}

/// The id last given to a command. Not pinned: ids start from the time, so the programs of an
/// upgrade begin above every id given before them.
#[map]
static LAST_CID: Array<u64> = Array::with_max_entries(1, 0);

/// An id for the command whose exec was stamped `ts_ns`, that no other command has. The stamp alone
/// is not one: a clock that moves in steps of 10 ns gives two CPUs the same reading so often that
/// a day of 900,000 commands had 13 pairs with one id, and both of a pair showed one's output.
#[inline(always)]
fn command_id(ts_ns: u64) -> u64 {
    let Some(last) = LAST_CID.get_ptr_mut(0) else {
        return ts_ns;
    };
    // SAFETY: the preallocated slot lives as long as the map.
    unsafe {
        let mut seen = read_volatile(last);
        for _ in 0..CLAIM_TRIES {
            let id = reads::next_id(seen, ts_ns);
            let found = cmpxchg(last, seen, id);
            if found == seen {
                return id;
            }
            seen = found;
        }
    }

    // Passed by eight other commands since: the stamp, and a tie is counted as not followed.
    ts_ns
}

/// Send what the current process, in a user's session, was just started with.
fn arguments(ts_ns: u64, info: &TaskInfo, rules: u32) {
    if level() < LEVEL_PIPES {
        return;
    }
    let slice = unsafe { read_volatile(&USER_SLICE) };
    // Level 1 of the hierarchy: `user.slice` itself, for everything beneath it.
    if slice == 0 || unsafe { generated::bpf_get_current_ancestor_cgroup_id(1) } != slice {
        return;
    }
    let task = current_task();
    let mm: *const u8 = kptr(task, &OFF_TASK_MM);
    let start: u64 = kread(mm, off(&OFF_MM_ARG_START), 0u64);
    let end: u64 = kread(mm, off(&OFF_MM_ARG_END), 0u64);
    if start == 0 || end <= start {
        return;
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    // Begun under a dark terminal, at any remove, or on one now: not read, and from here
    // marked for what it goes on to start.
    if info.tty_ptr != 0 && unsafe { UNTRACKED.get(&info.tty_ptr) }.is_some() {
        if DARK_TASKS.insert(&tgid, &1, 0).is_err() {
            privacy_mark_failed();
        }
        return;
    }
    if dark_task(tgid) {
        return;
    }
    // Only a command something other than a person at a terminal started: it has no terminal
    // and leads its session or its group. What a build starts beneath it is not read.
    if info.tty_ptr != 0 || (info.sid != tgid && info.pgid != tgid) {
        return;
    }
    // Launched from a terminal that is dark for any reason (untracked, paused, private, or
    // outward of one that is), it is not recorded either.
    let parent: *const u8 = kptr(task, &OFF_TASK_REAL_PARENT);
    let parent_tty = task_tty(parent);
    if parent_tty != 0 && unsafe { UNTRACKED.get(&parent_tty) }.is_some() {
        return;
    }
    let leader: *const u8 = kptr(parent, &OFF_TASK_GROUP_LEADER);
    // The launcher is a process, not whichever of its threads did the starting.
    let parent_start_ns: u64 = kread(leader, off(&OFF_TASK_START_BOOTTIME), 0u64);
    // Where its output goes: the open files behind descriptors 1 and 2 as it starts.
    let zero = unsafe { read_volatile(&ZERO) };
    let mut stdio = [zero, zero];
    if off(&OFF_TASK_FILES) != 0 {
        let files: *const u8 = kptr(task, &OFF_TASK_FILES);
        let fdt: *const u8 = kptr(files, &OFF_FILES_FDT);
        if kread(fdt, off(&OFF_FDT_MAX), 0u32) > 2 {
            let fd: *const u8 = kptr(fdt, &OFF_FDT_FD);
            stdio = [kread(fd, 8, 0u64), kread(fd, 16, 0u64)];
        }
    }
    let total = (end - start).min(u64::from(u32::MAX)) as u32;
    // Which command: an exec in place is the command it was, and keeps what it registered.
    let (own, cid) = match unsafe { CMD_OF.get(&tgid) } {
        Some(cmd) if cmd.owner == tgid => (true, cmd.cid),
        _ => (false, command_id(ts_ns)),
    };
    let m = ArgsMeta {
        cid,
        stdio,
        ts_ns,
        pid_tgid,
        total,
        ppid: info.ppid,
        pgid: info.pgid,
        sid: info.sid,
        parent_start_ns,
        parent_tty,
        session_slice: unsafe { generated::bpf_get_current_ancestor_cgroup_id(2) },
        rules,
    };
    if !emit_args::<ARGS_LARGE>(&m, start as *const u8, total.min(ARGS_LARGE as u32)) {
        stat(STAT_ARGS_DROP);
        return;
    }
    // Output a rule keeps out is not followed (the daemon decides the same at the arguments).
    if !own && rules & RULE_NO_OUTPUT == 0 {
        follow(tgid, cid, &stdio);
    }
}

/// Say where one open file leads, straight into the event: every byte of the fact is
/// written, zero where the file is none or a read faults.
#[inline(never)]
fn fill_fact(file: *const u8, out: *mut StdioFact) {
    // `O_APPEND`, the same on every architecture this is built for.
    const O_APPEND: u32 = 0o2000;
    let inode: *const u8 = kptr(file, &OFF_FILE_INODE);
    let sb: *const u8 = kptr(inode, &OFF_INODE_SB);
    let append = kread(file, off(&OFF_FILE_FLAGS), 0u32) & O_APPEND != 0;
    let start: u64 = if append {
        kread(inode, off(&OFF_INODE_SIZE), 0u64)
    } else {
        kread(file, off(&OFF_FILE_POS), 0u64)
    };
    unsafe {
        (&raw mut (*out).file).write(file as u64);
        (&raw mut (*out).ino).write(kread(inode, off(&OFF_INODE_INO), 0u64));
        (&raw mut (*out).start).write(start);
        (&raw mut (*out).magic).write(kread(sb, off(&OFF_SB_MAGIC), 0u64) as u32);
        (&raw mut (*out).mode).write(kread(inode, off(&OFF_INODE_MODE), 0u16));
        (&raw mut (*out).flags).write(if append { STDIO_APPEND } else { 0 });
    }
}

/// What an argument event says besides the arguments.
struct ArgsMeta {
    cid: u64,
    stdio: [u64; 2],
    ts_ns: u64,
    pid_tgid: u64,
    total: u32,
    ppid: u32,
    pgid: u32,
    sid: u32,
    parent_start_ns: u64,
    parent_tty: u64,
    session_slice: u64,
    rules: u32,
}

/// Reserve an argument event of payload class `N` and fill it from the process's own memory.
/// The length is re-read and re-checked here, as [`emit`] does, so the bound is in sight of
/// the copy.
#[inline(never)]
fn emit_args<const N: usize>(m: &ArgsMeta, src: *const u8, len: u32) -> bool {
    let len = unsafe { read_volatile(&len) };
    if len == 0 || len > N as u32 {
        return false;
    }
    let Some(mut entry) = ARGS.reserve::<ArgsEvent<N>>(0) else {
        return false;
    };
    let slot: *mut ArgsEvent<N> = entry.as_mut_ptr();
    unsafe {
        let h = &raw mut (*slot).header;
        (&raw mut (*h).version).write(ARGS_VERSION);
        (&raw mut (*h).len).write(len);
        (&raw mut (*h).ts_ns).write(m.ts_ns);
        (&raw mut (*h).pid).write(m.pid_tgid as u32);
        (&raw mut (*h).tgid).write((m.pid_tgid >> 32) as u32);
        (&raw mut (*h).total).write(m.total);
        (&raw mut (*h).uid).write(bpf_get_current_uid_gid() as u32);
        (&raw mut (*h).ppid).write(m.ppid);
        (&raw mut (*h).pgid).write(m.pgid);
        (&raw mut (*h).sid).write(m.sid);
        (&raw mut (*h).rules).write(m.rules);
        (&raw mut (*h).parent_start_ns).write(m.parent_start_ns);
        (&raw mut (*h).parent_tty).write(m.parent_tty);
        (&raw mut (*h).session_slice).write(m.session_slice);
        (&raw mut (*h).cid).write(m.cid);
        let facts = (&raw mut (*h).stdio).cast::<StdioFact>();
        fill_fact(m.stdio[0] as usize as *const u8, facts);
        fill_fact(m.stdio[1] as usize as *const u8, facts.add(1));
        let dst = (&raw mut (*slot).data).cast();
        if generated::bpf_probe_read_user(dst, len, src.cast()) != 0 {
            entry.discard(0);
            return false;
        }
    }
    entry.submit(UNWATCHED);
    true
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn on_exit(ctx: TracePointContext) -> u32 {
    let flag = match off(&OFF_EXIT_GROUP_DEAD) {
        0 => None,
        // SAFETY: userspace resolved the flag's byte offset in this tracepoint's BTF.
        offset => Some(unsafe { ctx.read_at::<u8>(offset) }.is_ok_and(|value| value != 0)),
    };
    exited(flag)
}

// sched_process_exit(struct task_struct *p, bool group_dead)
//
// The second program at an exit: see [`on_exec_again`]. The kernels with the flag in the
// tracepoint's record pass it as this argument, which is read as memory: a verifier refuses a
// program that names an argument the tracepoint lacks.
#[btf_tracepoint(function = "sched_process_exit")]
pub fn on_exit_again(ctx: BtfTracePointContext) -> u32 {
    let flag = (off(&OFF_EXIT_GROUP_DEAD) != 0)
        .then(|| kread(ctx.as_ptr().cast_const().cast::<u8>(), 8, 0u8) != 0);
    exited(flag)
}

/// `last`: whether this thread is its group's last, where the kernel says.
#[inline(always)]
fn exited(last: Option<bool>) -> u32 {
    // A thread's last write has no later one to count it.
    // SAFETY: the task's storage, or null; no other reference to it is live.
    if let Some(slot) = unsafe { OUTPUT_WRITE.current(false).as_mut() } {
        count_untaken(slot);
    }
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let leader_exiting = pid_tgid as u32 == tgid;
    if !group_exited(last, tgid) {
        return 0;
    }
    end_out(tgid, 0);
    stat(STAT_EXIT);
    if level() < LEVEL_PTYS
        && !resuming_rule(unsafe { RULE_TASKS.get(&tgid) }.copied().unwrap_or(0))
    {
        return 0;
    }
    if let Some((entry, slot)) = meta_init!(META, KIND_EXIT) {
        // SAFETY: meta_init initialized the reserved event and the probe owns it.
        unsafe { fill_group_exit(slot, tgid, leader_exiting) };
        entry.submit(process_event_wakeup());
    }
    0
}

/// Describe the process that a waiter reaps, using the group status when present.
#[inline(always)]
unsafe fn fill_group_exit(slot: *mut MetaEvent, tgid: u32, leader_exiting: bool) {
    // linux/sched/signal.h
    const SIGNAL_GROUP_EXIT: u32 = 0x04;
    let task = unsafe { generated::bpf_get_current_task() } as usize as *const u8;
    let leader = if leader_exiting {
        task
    } else {
        kread(task, off(&OFF_TASK_GROUP_LEADER), 0u64) as usize as *const u8
    };
    let signal = kread(task, off(&OFF_TASK_SIGNAL), 0u64) as usize as *const u8;
    let flags = kread(signal, off(&OFF_SIG_FLAGS), 0u32);
    let status = if flags & SIGNAL_GROUP_EXIT != 0 {
        kread(signal, off(&OFF_SIG_EXIT_CODE), 0)
    } else {
        kread(leader, off(&OFF_TASK_EXIT_CODE), 0)
    };
    // SAFETY: the caller owns the initialized ring slot. Probe helpers check kernel addresses.
    unsafe {
        (*slot).pid = tgid;
        if (*slot).ret != 0 {
            // A private process's exit only retires its number: nothing else of it leaves.
            // Volatile, to keep LLVM from lowering the run to memset on BPF.
            (&raw mut (*slot).exit_code).write_volatile(0);
            (&raw mut (*slot).ppid).write_volatile(0);
            (&raw mut (*slot).pgid).write_volatile(0);
            (&raw mut (*slot).sid).write_volatile(0);
            (&raw mut (*slot).tty_index).write_volatile(-1);
            (&raw mut (*slot).tty_ptr).write_volatile(0);
            (&raw mut (*slot).uid).write_volatile(u32::MAX);
            (&raw mut (*slot).gid).write_volatile(u32::MAX);
            return;
        }
        (*slot).exit_code = status;
        if !leader_exiting {
            let comm = leader.wrapping_add(off(&OFF_TASK_COMM));
            let _ = bpf_probe_read_kernel_buf(comm, &mut (*slot).comm);
            let cred = kread(leader, off(&OFF_TASK_REAL_CRED), 0u64) as usize as *const u8;
            (*slot).uid = kread(cred, off(&OFF_CRED_UID), u32::MAX);
            (*slot).gid = kread(cred, off(&OFF_CRED_GID), u32::MAX);
        }
    }
}

/// Determine group completion once, for the first of the two programs, even if old kernels expose
/// only a per-thread event.
#[inline(always)]
fn group_exited(last: Option<bool>, tgid: u32) -> bool {
    if let Some(last) = last {
        return last && take_exit();
    }
    // do_exit decrements signal.live before emitting sched_process_exit. More than
    // one departing thread can observe zero, but only one can insert the witness.
    let task = current_task();
    let signal: u64 = kread(task, off(&OFF_TASK_SIGNAL), 0);
    if kread(signal as usize as *const u8, off(&OFF_SIGNAL_LIVE), 1i32) != 0 {
        return false;
    }
    if EXITED_GROUPS
        .insert(&tgid, &1, u64::from(BPF_NOEXIST))
        .is_ok()
    {
        return true;
    }
    if EXITED_GROUPS.get_ptr(&tgid).is_none() {
        stat(STAT_META_DROP);
    }
    false
}

// void release_task(struct task_struct *p)
//
// `p` is reaped. A thread group's leader goes last, with its pid still the group's: when a
// thread other than the leader execs, the old leader is reaped under the thread's pid, and
// the process, which lives on, keeps its mark.
#[fentry(function = "release_task")]
pub fn on_task_reaped(ctx: FEntryContext) -> u32 {
    let task: *const u8 = ctx.arg(0);
    let tgid: u32 = kread(task, off(&OFF_TASK_TGID), 0u32);
    if tgid != 0 && kread(task, off(&OFF_TASK_PID), 0u32) == tgid {
        end_out(tgid, 0);
        let _ = EXITED_GROUPS.remove(&tgid);
        let _ = PRIVATE_TASKS.remove(&tgid);
        let _ = DARK_TASKS.remove(&tgid);
        let _ = RULE_TASKS.remove(&tgid);
        let _ = CMD_OF.remove(&tgid);
    }
    0
}

// void wake_up_new_task(struct task_struct *p)
//
// The current task has made `p`, about to run for the first time. A child of a private
// terminal's tree is private before it can exec or leave the terminal.
//
// The kernel skips a program already running on the CPU ([`on_pty_output`]), and a child that went
// unmarked would be recorded. So two programs run here, each doing all of it: the child has not
// run yet, and marking it twice is marking it once.
#[fentry(function = "wake_up_new_task")]
pub fn on_new_task(ctx: FEntryContext) -> u32 {
    new_task(&ctx)
}

/// The second program at a process's making: see [`on_new_task`].
#[fentry(function = "wake_up_new_task")]
pub fn on_new_task_again(ctx: FEntryContext) -> u32 {
    new_task(&ctx)
}

#[inline(always)]
fn new_task(ctx: &FEntryContext) -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let child: *const u8 = ctx.arg(0);
    let made: u32 = kread(child, off(&OFF_TASK_TGID), 0u32);
    if made == 0 {
        return 0;
    }
    // One that has run a program took what it lacked as that began.
    let leader: *const u8 = kptr(current_task(), &OFF_TASK_GROUP_LEADER);
    take_missed_marks(tgid, !runs_its_makers_program(leader));
    let tty = task_tty(current_task());
    let mark = unsafe { UNTRACKED.get(&tty) }.copied();
    if private_task(tgid) || mark == Some(PRIVATE) {
        if PRIVATE_TASKS.insert(&made, &1, 0).is_err() {
            privacy_mark_failed();
        }
    } else if made != tgid {
        // A mark left by an earlier process of this number (its reaping went unseen while the
        // hooks were replaced) is not this one's.
        let _ = PRIVATE_TASKS.remove(&made);
    }
    // Dark is decided here, at the making, before the child can leave the terminal or lose
    // its parent.
    if dark_task(tgid) || (tty != 0 && mark.is_some()) {
        if DARK_TASKS.insert(&made, &1, 0).is_err() {
            privacy_mark_failed();
        }
    } else if made != tgid {
        let _ = DARK_TASKS.remove(&made);
    }
    // A run rule that covers what its program starts is given to each process it makes.
    if made != tgid {
        match rules_given(tgid) {
            Some(given) => {
                if RULE_TASKS.insert(&made, &given, 0).is_err() {
                    privacy_mark_failed();
                }
            }
            None => {
                let _ = RULE_TASKS.remove(&made);
            }
        }
    }
    // What a followed command starts writes as that command, until it is a command itself.
    if made != tgid {
        match unsafe { CMD_OF.get(&tgid) }.copied() {
            Some(cmd) => {
                if CMD_OF.insert(&made, &cmd, 0).is_err() {
                    stat(STAT_OUT_UNFOLLOWED);
                }
            }
            None => {
                let _ = CMD_OF.remove(&made);
            }
        }
    }
    0
}

// long tty_jobctrl_ioctl(tty, real_tty, file, cmd, arg)
#[fexit(function = "tty_jobctrl_ioctl")]
pub fn on_jobctrl(ctx: FExitContext) -> u32 {
    let cmd: u32 = ctx.arg(3);
    let real_tty: *const u8 = ctx.arg(1);
    if cmd == TIOCGPGRP {
        let asker = bpf_get_current_pid_tgid();
        if let Some(slot) = PROBE.get_ptr_mut(&asker) {
            // SAFETY: the map value is valid for a write while the program runs.
            unsafe { slot.write(pty(real_tty).slave as u64) };
        }
        return 0;
    }
    if cmd != TIOCSPGRP {
        return 0;
    }
    stat(STAT_HANDOFF);
    let slave = pty(real_tty).slave as u64;
    if private_tty(slave) {
        return 0;
    }
    let arg: u64 = ctx.arg(4);
    let ret: i64 = ctx.arg(5);
    let tty_index: i32 = kread(real_tty, off(&OFF_TTY_INDEX), -1);
    // TIOCSPGRP passes a user pointer to the pgrp.
    let target: i32 = unsafe { bpf_probe_read_user(arg as usize as *const i32) }.unwrap_or(-1);

    if let Some((entry, slot)) = meta_init!(META, KIND_HANDOFF) {
        unsafe {
            (&raw mut (*slot).tty_index).write(tty_index);
            (&raw mut (*slot).tty_ptr).write(slave);
            (&raw mut (*slot).target_pgrp).write(target);
            (&raw mut (*slot).ret).write(ret);
        }
        entry.submit(0);
    }
    0
}

// void release_tty(struct tty_struct *tty, int idx)
//
// The last close of a tty: the object is about to be freed and its address
// reused. Static in the kernel but present in BTF and kallsyms. For a pty it
// runs once for the pair, on whichever side closed last.
#[fentry(function = "release_tty")]
pub fn on_release(ctx: FEntryContext) -> u32 {
    stat(STAT_RELEASE);
    let tty: *const u8 = ctx.arg(0);
    let idx: i32 = ctx.arg(1);
    let slave = pty(tty).slave as u64;
    // Here, not in the daemon: a release the daemon misses (a meta-ring
    // loss, a restart) must not leave a reused address untracked.
    let _ = UNTRACKED.remove(&slave);
    let _ = PTY_OWNERS.remove(&slave);
    if let Some((entry, slot)) = meta_init!(META, KIND_RELEASE) {
        unsafe {
            (&raw mut (*slot).tty_index).write(idx);
            (&raw mut (*slot).tty_ptr).write(slave);
        }
        entry.submit(0);
    }
    0
}

/// devpts_pty_new receives the slave as its third argument and returns its dentry.
#[fexit(function = "devpts_pty_new")]
pub fn on_pty_owner(ctx: FExitContext) -> u32 {
    // The kernel's largest errno; the bound takes one address more than `IS_ERR` does.
    const MAX_ERRNO: usize = 4095;
    let slave: u64 = ctx.arg(2);
    let dentry: *const u8 = ctx.arg(3);
    if slave == 0 || dentry.is_null() || dentry as usize >= usize::MAX - MAX_ERRNO {
        return 0;
    }
    let inode = kptr(dentry, &OFF_DENTRY_INODE);
    let uid = kread(inode, off(&OFF_INODE_UID), u32::MAX);
    if uid != u32::MAX {
        let time = unsafe { bpf_ktime_get_ns() };
        let _ = PTY_OWNERS.insert(&slave, &[time, u64::from(uid)], 0);
    }
    0
}

// void __proc_set_tty(struct tty_struct *tty)
//
// The current task, a session leader, takes `tty` as its controlling
// terminal: both TIOCSCTTY and an open without O_NOCTTY end here. Static, as
// above. Other tty drivers are out of scope.
#[fentry(function = "__proc_set_tty")]
pub fn on_ctty(ctx: FEntryContext) -> u32 {
    let tty: *const u8 = ctx.arg(0);
    let Pty { subtype, slave } = pty(tty);
    if subtype == 0 || slave.is_null() {
        return 0;
    }
    stat(STAT_CTTY);
    // Opened from a private terminal: private too, before it shows a byte.
    let task = current_task();
    let parent_tty = task_tty(kptr(task, &OFF_TASK_REAL_PARENT));
    // Told to the daemon in the event (`ret` 1), ordered with it: the
    // kernel's decision, not one the daemon remakes from its own model.
    let already_private = private_tty(slave as u64);
    let inherits_privacy =
        private_tty(parent_tty) || private_task((bpf_get_current_pid_tgid() >> 32) as u32);
    if inherits_privacy
        && !already_private
        && UNTRACKED.insert(&(slave as u64), &PRIVATE, 0).is_err()
    {
        privacy_mark_failed();
        return 0;
    }
    let is_private = already_private || inherits_privacy;
    let tty_index: i32 = kread(tty, off(&OFF_TTY_INDEX), -1);
    if let Some((entry, slot)) = meta_init!(META, KIND_CTTY) {
        unsafe {
            (&raw mut (*slot).tty_index).write(tty_index);
            (&raw mut (*slot).tty_ptr).write(slave as u64);
            (&raw mut (*slot).ret).write(i64::from(is_private));
        }
        entry.submit(0);
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
