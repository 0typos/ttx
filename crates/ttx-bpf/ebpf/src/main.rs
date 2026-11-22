#![no_std]
#![no_main]

//! ttx observed-capture programs, merged from the phase-0 spikes:
//!   - fentry/fexit `pty_write`     TTY input and accepted output (E2)
//!   - fentry/fexit `ksys_write`,
//!     `do_writev`                   descriptor stash for the byte writer (E2)
//!   - fexit `tty_jobctrl_ioctl`     foreground handoff, TIOCSPGRP (E8)
//!   - fentry `release_tty`          tty object freed; ends a terminal
//!   - fentry `__proc_set_tty`       controlling tty acquired
//!   - tracepoint sched exec/exit    process lifetime (E3)
//!
//! Struct field offsets are resolved from the running kernel's BTF by
//! userspace and patched into the globals below; Rust BPF objects carry no
//! CO-RE relocations. The syscall `sys_enter_*` tracepoints are deliberately
//! not used: their BPF programs skip most calls on this kernel (E2).

use core::ptr::read_volatile;

use aya_ebpf::{
    bindings::{BPF_F_NO_PREALLOC, BPF_NOEXIST},
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf, bpf_probe_read_user, bpf_probe_read_user_buf, generated,
    },
    macros::{fentry, fexit, map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext, TracePointContext},
};
use ttx_bpf_event::{
    ARGS_LARGE, ARGS_VERSION, ArgsEvent, ByteEvent, EVENT_VERSION, FD_UNKNOWN, KIND_CTTY,
    KIND_EXEC, KIND_EXIT, KIND_HANDOFF, KIND_RELEASE, LARGE, MAX_CHUNKS, MID, MetaEvent,
    PTY_TYPE_MASTER, PTY_TYPE_SLAVE, SMALL, STAT_ARGS_DROP, STAT_BYTE_DROP, STAT_BYTE_READ_ERR,
    STAT_COUNT, STAT_CTTY, STAT_EXEC, STAT_EXIT, STAT_FD_HIT, STAT_FD_INSERT_ERR, STAT_FD_MISS,
    STAT_HANDOFF, STAT_LOST_OUTPUT_BYTES, STAT_META_DROP, STAT_PRIVATE_FULL, STAT_PTY_CALLS,
    STAT_RELEASE, STAT_UNTRACKED, STDIO_APPEND, StdioFact, TIOCGPGRP, TIOCSPGRP,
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
/// The cgroup id of `user.slice`, the parent of every login user's processes; 0 where the
/// daemon found none, and then no argument is read.
#[unsafe(no_mangle)]
static USER_SLICE: u64 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_SIGNAL: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TASK_EXIT_CODE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIG_PIDS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_SIG_TTY: u32 = 0;
#[unsafe(no_mangle)]
static OFF_PID_NUMBERS: u32 = 0;
#[unsafe(no_mangle)]
static OFF_UPID_NR: u32 = 0;

/// Index into `signal_struct.pids[]` (enum pid_type).
const PIDTYPE_PGID: usize = 2;
const PIDTYPE_SID: usize = 3;

fn off(global: &u32) -> usize {
    unsafe { read_volatile(global) as usize }
}

/// Read a kernel value at `base + offset`, or `default` on fault.
fn kread<T: Copy>(base: *const u8, offset: usize, default: T) -> T {
    if base.is_null() {
        return default;
    }
    unsafe { bpf_probe_read_kernel(base.add(offset).cast::<T>()) }.unwrap_or(default)
}

/// Init-namespace number of `signal_struct.pids[which]`: the `struct pid`
/// pointer, then `numbers[0].nr` (level 0 is the root namespace, matching
/// `bpf_get_current_pid_tgid`).
fn signal_pid_nr(signal: *const u8, which: usize) -> u32 {
    let pid: *const u8 = kread(signal, off(&OFF_SIG_PIDS) + which * 8, 0u64) as usize as *const u8;
    kread(pid, off(&OFF_PID_NUMBERS) + off(&OFF_UPID_NR), 0u32)
}

/// `tty_driver.type` of the pty driver.
#[unsafe(no_mangle)]
static TTY_DRIVER_TYPE_PTY: u16 = 4;

#[unsafe(no_mangle)]
static OFF_DENTRY_INODE: u32 = 0;
#[unsafe(no_mangle)]
static OFF_INODE_UID: u32 = 0;

/// A pty side and the slave object that names its terminal.
struct Pty {
    /// 0 when `tty` is not a pty.
    subtype: u16,
    slave: *const u8,
}

fn pty(tty: *const u8) -> Pty {
    let driver = kread(tty, off(&OFF_TTY_DRIVER), 0u64) as usize as *const u8;
    if kread(driver, off(&OFF_DRV_TYPE), 0u16) != unsafe { read_volatile(&TTY_DRIVER_TYPE_PTY) } {
        return Pty {
            subtype: 0,
            slave: tty,
        };
    }
    let subtype: u16 = kread(driver, off(&OFF_DRV_SUBTYPE), 0);
    let slave = if subtype == PTY_TYPE_MASTER {
        kread(tty, off(&OFF_TTY_LINK), 0u64) as usize as *const u8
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
    exit_code: i32,
}

fn current_task_info() -> TaskInfo {
    let task = unsafe { generated::bpf_get_current_task() } as usize as *const u8;
    let parent: *const u8 = kread(task, off(&OFF_TASK_REAL_PARENT), 0u64) as usize as *const u8;
    let signal: *const u8 = kread(task, off(&OFF_TASK_SIGNAL), 0u64) as usize as *const u8;
    let tty_ptr: u64 = kread(signal, off(&OFF_SIG_TTY), 0u64);
    let tty = tty_ptr as usize as *const u8;
    TaskInfo {
        ppid: kread(parent, off(&OFF_TASK_TGID), 0u32),
        pgid: signal_pid_nr(signal, PIDTYPE_PGID),
        sid: signal_pid_nr(signal, PIDTYPE_SID),
        tty_ptr,
        tty_index: kread(tty, off(&OFF_TTY_INDEX), -1i32),
        exit_code: kread(task, off(&OFF_TASK_EXIT_CODE), 0i32),
    }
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

/// pid_tgid -> fd of the write-family syscall currently in flight.
#[map]
static FDS: HashMap<u64, u32> = HashMap::with_max_entries(65536, 0);

/// Eligibility and terminal state sampled before the write wakes the reader.
#[map]
static OUTPUT_WRITES: HashMap<[u64; 3], Meta> = HashMap::with_max_entries(65536, BPF_F_NO_PREALLOC);

/// Slave tty objects whose bytes are not captured (`ttx untrack`); the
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
/// Pinned with [`UNTRACKED`]. Full, a new child is not marked: 65536 private processes at once.
#[map]
static PRIVATE_TASKS: HashMap<u32, u8> = HashMap::with_max_entries(65536, 0);

/// Processes begun under a terminal that was dark (untracked, paused or private) when they
/// were made, by tgid, and their descendants: what they are started with is not read, however
/// far they have moved from the terminal by then. Unlike [`PRIVATE_TASKS`] their process
/// events are kept. The mark lasts the process's life, past the terminal's being tracked
/// again. Pinned with [`UNTRACKED`].
#[map]
static DARK_TASKS: HashMap<u32, u8> = HashMap::with_max_entries(65536, 0);

const PRIVATE: u8 = 2;

fn private_tty(tty_ptr: u64) -> bool {
    unsafe { UNTRACKED.get(&tty_ptr) }.is_some_and(|value| *value == PRIVATE)
}

fn private_task(tgid: u32) -> bool {
    unsafe { PRIVATE_TASKS.get(&tgid) }.is_some()
}

fn stat(index: u32) {
    add_stat(index, 1);
}

fn add_stat(index: u32, value: u64) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        unsafe { *slot += value };
    }
}

// ---- descriptor stash: fentry/fexit on the kernel write entry points ----
//
// ksys_write(fd, buf, count) serves write(2); do_writev(fd, vec, vlen, flags)
// serves writev(2). Both take fd first. The syscall tracepoints would be
// simpler but their BPF programs skip most calls on this kernel (E2).

fn stash_fd(fd: u32) {
    if FDS.insert(&bpf_get_current_pid_tgid(), &fd, 0).is_err() {
        stat(STAT_FD_INSERT_ERR);
    }
}

fn drop_fd() {
    let _ = FDS.remove(&bpf_get_current_pid_tgid());
}

#[fentry(function = "ksys_write")]
pub fn on_ksys_write(ctx: FEntryContext) -> u32 {
    let fd: u32 = ctx.arg(0);
    stash_fd(fd);
    0
}

#[fexit(function = "ksys_write")]
pub fn on_ksys_write_ret(_ctx: FExitContext) -> u32 {
    drop_fd();
    0
}

#[fentry(function = "do_writev")]
pub fn on_do_writev(ctx: FEntryContext) -> u32 {
    let fd: u32 = ctx.arg(0);
    stash_fd(fd);
    0
}

#[fexit(function = "do_writev")]
pub fn on_do_writev_ret(_ctx: FExitContext) -> u32 {
    drop_fd();
    0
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

/// Reserve a byte event of payload class `N`, fill it in place, submit it.
///
/// Never inlined and carrying its own length guard: the compiler proved the
/// guard redundant from the call sites and deleted it, and the verifier then
/// saw an unbounded copy into the reservation. A volatile read hides the
/// call-site knowledge so the compare survives right before the copy (E2).
#[inline(never)]
fn emit<const N: usize>(m: &Meta, src: *const u8, seq: u32, len: u32) -> bool {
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

        let data = (&raw mut (*slot).data).cast::<u8>();
        let dst = core::slice::from_raw_parts_mut(data, len as usize);
        if bpf_probe_read_kernel_buf(src, dst).is_err() {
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
    stat(STAT_PTY_CALLS);
    let tty: *const u8 = ctx.arg(0);
    let buf: *const u8 = ctx.arg(1);
    let side = pty(tty);
    let total: u64 = ctx.arg(2);
    let key = [bpf_get_current_pid_tgid(), tty as u64, buf as u64];
    let output = side.subtype == PTY_TYPE_SLAVE;
    let Some(meta) = write_meta(tty, total, side) else {
        if output {
            let _ = OUTPUT_WRITES.remove(key);
        }
        return 0;
    };
    match meta.subtype {
        // Snapshot the input modes before these keys wake the reader.
        PTY_TYPE_MASTER => capture_write(meta, buf, total),
        PTY_TYPE_SLAVE => {
            if OUTPUT_WRITES
                .insert(key, meta, u64::from(BPF_NOEXIST))
                .is_err()
            {
                // Neither call can claim a permit if their keys collide.
                let _ = OUTPUT_WRITES.remove(key);
                stat(STAT_BYTE_DROP);
            }
        }
        _ => {}
    }
    0
}

#[fexit(function = "pty_write")]
pub fn on_pty_output(ctx: FExitContext) -> u32 {
    let tty: *const u8 = ctx.arg(0);
    let buf: *const u8 = ctx.arg(1);
    let accepted: i64 = ctx.arg(3);
    let key = [bpf_get_current_pid_tgid(), tty as u64, buf as u64];
    let Some(mut meta) = (unsafe { OUTPUT_WRITES.get(key).copied() }) else {
        return 0;
    };
    if OUTPUT_WRITES.remove(key).is_ok()
        && accepted > 0
        && UNTRACKED.get_ptr(&meta.tty_ptr).is_none()
    {
        // Short writes can be retried. Record only what reached the master.
        let accepted = (accepted as u64).min(ctx.arg(2));
        meta.total = accepted.min(u64::from(u32::MAX)) as u32;
        capture_write(meta, buf, accepted);
    }
    0
}

#[inline(always)]
fn write_meta(tty: *const u8, total: u64, side: Pty) -> Option<Meta> {
    let Pty { subtype, slave } = side;
    if total == 0 || slave.is_null() {
        return None;
    }

    let tty_index: i32 = kread(tty, off(&OFF_TTY_INDEX), -1);
    // Untracked: neither direction leaves the kernel.
    if unsafe { UNTRACKED.get(&(slave as u64)) }.is_some() {
        stat(STAT_UNTRACKED);
        return None;
    }
    // struct winsize opens with ws_row, ws_col (uapi, fixed).
    let winsize: [u16; 2] = kread(slave, off(&OFF_TTY_WINSIZE), [0; 2]);

    let pid_tgid = bpf_get_current_pid_tgid();
    let fd = match unsafe { FDS.get(&pid_tgid) } {
        Some(fd) => {
            stat(STAT_FD_HIT);
            *fd
        }
        None => {
            stat(STAT_FD_MISS);
            FD_UNKNOWN
        }
    };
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

#[inline(always)]
fn capture_write(m: Meta, buf: *const u8, total: u64) {
    let mut offset: u32 = 0;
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
        let src = unsafe { buf.add(offset as usize) };
        let ok = if len <= SMALL as u32 {
            emit::<SMALL>(&m, src, seq, len)
        } else if len <= MID as u32 {
            emit::<MID>(&m, src, seq, len)
        } else {
            emit::<LARGE>(&m, src, seq, len)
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
    ($map:expr, $kind:expr) => {{
        let ts_ns = unsafe { bpf_ktime_get_ns() };
        let info = current_task_info();
        // Keep PID invalidation for private exits, with no command name.
        let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
        // A process of a private tree names itself in no event, whatever the event is about.
        let tainted = private_task(tgid);
        let private =
            matches!($kind, KIND_EXEC | KIND_EXIT) && (private_tty(info.tty_ptr) || tainted);
        if $kind == KIND_EXEC && private {
            // Private by its terminal alone until now (the tree's first process execs in
            // place): by itself from here, for when the terminal hangs up under it.
            let _ = PRIVATE_TASKS.insert(&tgid, &1, 0);
            None
        } else {
            match $map.reserve::<MetaEvent>(0) {
                Some(mut entry) => {
                    let slot: *mut MetaEvent = entry.as_mut_ptr();
                    let pid_tgid = bpf_get_current_pid_tgid();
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
                        (&raw mut (*slot).exit_code).write(info.exit_code);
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

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn on_exec(_ctx: TracePointContext) -> u32 {
    stat(STAT_EXEC);
    // No event for a private process, and then no arguments either.
    if let Some((entry, slot)) = meta_init!(META, KIND_EXEC) {
        let ts_ns = unsafe { (*slot).ts_ns };
        entry.submit(0);
        arguments(ts_ns);
    }
    0
}

/// Send what the current process, in a user's session, was just started with.
fn arguments(ts_ns: u64) {
    let slice = unsafe { read_volatile(&USER_SLICE) };
    // Level 1 of the hierarchy: `user.slice` itself, for everything beneath it.
    if slice == 0 || unsafe { generated::bpf_get_current_ancestor_cgroup_id(1) } != slice {
        return;
    }
    let task = unsafe { generated::bpf_get_current_task() } as usize as *const u8;
    let mm: *const u8 = kread(task, off(&OFF_TASK_MM), 0u64) as usize as *const u8;
    let start: u64 = kread(mm, off(&OFF_MM_ARG_START), 0u64);
    let end: u64 = kread(mm, off(&OFF_MM_ARG_END), 0u64);
    if start == 0 || end <= start {
        return;
    }
    let info = current_task_info();
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    // Begun under a dark terminal, at any remove, or on one now: not read, and from here
    // marked for what it goes on to start.
    if info.tty_ptr != 0 && unsafe { UNTRACKED.get(&info.tty_ptr) }.is_some() {
        let _ = DARK_TASKS.insert(&tgid, &1, 0);
        return;
    }
    if unsafe { DARK_TASKS.get(&tgid) }.is_some() {
        return;
    }
    // Only a command something other than a person at a terminal started: it has no terminal
    // and leads its session or its group. What a build starts beneath it is not read.
    if info.tty_ptr != 0 || (info.sid != tgid && info.pgid != tgid) {
        return;
    }
    // Launched from a terminal that is dark for any reason (untracked, paused, private, or
    // outward of one that is), it is not recorded either.
    let parent: *const u8 = kread(task, off(&OFF_TASK_REAL_PARENT), 0u64) as usize as *const u8;
    let parent_signal: *const u8 = kread(parent, off(&OFF_TASK_SIGNAL), 0u64) as usize as *const u8;
    let parent_tty: u64 = kread(parent_signal, off(&OFF_SIG_TTY), 0u64);
    if parent_tty != 0 && unsafe { UNTRACKED.get(&parent_tty) }.is_some() {
        return;
    }
    // Where its output goes: the open files behind descriptors 1 and 2 as it starts.
    let mut stdio = [0u64; 2];
    if off(&OFF_TASK_FILES) != 0 {
        let files: *const u8 = kread(task, off(&OFF_TASK_FILES), 0u64) as usize as *const u8;
        let fdt: *const u8 = kread(files, off(&OFF_FILES_FDT), 0u64) as usize as *const u8;
        if kread(fdt, off(&OFF_FDT_MAX), 0u32) > 2 {
            let fd: *const u8 = kread(fdt, off(&OFF_FDT_FD), 0u64) as usize as *const u8;
            stdio = [kread(fd, 8, 0u64), kread(fd, 16, 0u64)];
        }
    }
    let total = (end - start).min(u64::from(u32::MAX)) as u32;
    let m = ArgsMeta {
        stdio,
        ts_ns,
        pid_tgid,
        total,
        ppid: info.ppid,
        pgid: info.pgid,
        sid: info.sid,
        // The launcher is a process, not whichever of its threads did the starting.
        parent_start_ns: kread(
            kread(parent, off(&OFF_TASK_GROUP_LEADER), 0u64) as usize as *const u8,
            off(&OFF_TASK_START_BOOTTIME),
            0u64,
        ),
        parent_tty,
        session_slice: unsafe { generated::bpf_get_current_ancestor_cgroup_id(2) },
    };
    if !emit_args::<ARGS_LARGE>(&m, start as *const u8, total.min(ARGS_LARGE as u32)) {
        stat(STAT_ARGS_DROP);
    }
}

/// Say where one open file leads, straight into the event: every byte of the fact is
/// written, zero where the file is none or a read faults.
#[inline(never)]
fn fill_fact(file: *const u8, out: *mut StdioFact) {
    // `O_APPEND`, the same on every architecture this is built for.
    const O_APPEND: u32 = 0o2000;
    let inode: *const u8 = kread(file, off(&OFF_FILE_INODE), 0u64) as usize as *const u8;
    let sb: *const u8 = kread(inode, off(&OFF_INODE_SB), 0u64) as usize as *const u8;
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
        (&raw mut (*h).reserved).write(0);
        (&raw mut (*h).parent_start_ns).write(m.parent_start_ns);
        (&raw mut (*h).parent_tty).write(m.parent_tty);
        (&raw mut (*h).session_slice).write(m.session_slice);
        (&raw mut (*h).cid).write(m.ts_ns);
        let facts = (&raw mut (*h).stdio).cast::<StdioFact>();
        fill_fact(m.stdio[0] as usize as *const u8, facts);
        fill_fact(m.stdio[1] as usize as *const u8, facts.add(1));
        let data = (&raw mut (*slot).data).cast::<u8>();
        let dst = core::slice::from_raw_parts_mut(data, len as usize);
        if bpf_probe_read_user_buf(src, dst).is_err() {
            entry.discard(0);
            return false;
        }
    }
    entry.submit(0);
    true
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn on_exit(_ctx: TracePointContext) -> u32 {
    // Fires per thread; only the group leader's exit ends the process.
    let pid_tgid = bpf_get_current_pid_tgid();
    if pid_tgid as u32 != (pid_tgid >> 32) as u32 {
        return 0;
    }
    stat(STAT_EXIT);
    if let Some((entry, _slot)) = meta_init!(META, KIND_EXIT) {
        entry.submit(0);
    }
    0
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
        let _ = PRIVATE_TASKS.remove(&tgid);
        let _ = DARK_TASKS.remove(&tgid);
    }
    0
}

// void wake_up_new_task(struct task_struct *p)
//
// The current task has made `p`, about to run for the first time. A child of a private
// terminal's tree is private before it can exec or leave the terminal.
#[fentry(function = "wake_up_new_task")]
pub fn on_new_task(ctx: FEntryContext) -> u32 {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let child: *const u8 = ctx.arg(0);
    let made: u32 = kread(child, off(&OFF_TASK_TGID), 0u32);
    if made == 0 {
        return 0;
    }
    let tty = current_task_info().tty_ptr;
    if private_task(tgid) || private_tty(tty) {
        if PRIVATE_TASKS.insert(&made, &1, 0).is_err() {
            stat(STAT_PRIVATE_FULL);
        }
    } else if made != tgid {
        // A mark left by an earlier process of this number (its reaping went unseen while the
        // hooks were replaced) is not this one's.
        let _ = PRIVATE_TASKS.remove(&made);
    }
    // Dark is decided here, at the making, before the child can leave the terminal or lose
    // its parent.
    if unsafe { DARK_TASKS.get(&tgid) }.is_some()
        || (tty != 0 && unsafe { UNTRACKED.get(&tty) }.is_some())
    {
        if DARK_TASKS.insert(&made, &1, 0).is_err() {
            stat(STAT_PRIVATE_FULL);
        }
    } else if made != tgid {
        let _ = DARK_TASKS.remove(&made);
    }
    0
}

// long tty_jobctrl_ioctl(tty, real_tty, file, cmd, arg)
#[fexit(function = "tty_jobctrl_ioctl")]
pub fn on_jobctrl(ctx: FExitContext) -> u32 {
    let cmd: u32 = ctx.arg(3);
    if cmd == TIOCGPGRP {
        let asker = bpf_get_current_pid_tgid();
        if let Some(slot) = PROBE.get_ptr_mut(&asker) {
            let real_tty: *const u8 = ctx.arg(1);
            // SAFETY: the map value is valid for a write while the program runs.
            unsafe { slot.write(pty(real_tty).slave as u64) };
        }
        return 0;
    }
    if cmd != TIOCSPGRP {
        return 0;
    }
    stat(STAT_HANDOFF);
    let real_tty: *const u8 = ctx.arg(1);
    if private_tty(pty(real_tty).slave as u64) {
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
            (&raw mut (*slot).tty_ptr).write(real_tty as u64);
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
    let slave: u64 = ctx.arg(2);
    let dentry: *const u8 = ctx.arg(3);
    if slave == 0 || dentry.is_null() || dentry as usize >= usize::MAX - 4095 {
        return 0;
    }
    let inode = kread(dentry, off(&OFF_DENTRY_INODE), 0u64) as usize as *const u8;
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
    let task = unsafe { generated::bpf_get_current_task() } as usize as *const u8;
    let parent: *const u8 = kread(task, off(&OFF_TASK_REAL_PARENT), 0u64) as usize as *const u8;
    let parent_signal: *const u8 = kread(parent, off(&OFF_TASK_SIGNAL), 0u64) as usize as *const u8;
    let parent_tty: u64 = kread(parent_signal, off(&OFF_SIG_TTY), 0u64);
    // Told to the daemon in the event (`ret` 1), ordered with it: the
    // kernel's decision, not one the daemon remakes from its own model.
    let is_private = private_tty(slave as u64)
        || (((parent_tty != 0 && private_tty(parent_tty))
            || private_task((bpf_get_current_pid_tgid() >> 32) as u32))
            && UNTRACKED.insert(&(slave as u64), &PRIVATE, 0).is_ok());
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
