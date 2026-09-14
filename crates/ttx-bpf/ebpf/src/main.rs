#![no_std]
#![no_main]

//! ttx observed-capture programs, merged from the phase-0 spikes:
//!   - fentry `pty_write`            TTY bytes, both directions (E2)
//!   - fentry/fexit `ksys_write`,
//!     `do_writev`                   descriptor stash for the byte writer (E2)
//!   - fexit `tty_jobctrl_ioctl`     foreground handoff, TIOCSPGRP (E8)
//!   - tracepoint sched exec/exit    process lifetime (E3)
//!
//! Struct field offsets are resolved from the running kernel's BTF by
//! userspace and patched into the globals below; Rust BPF objects carry no
//! CO-RE relocations. The syscall `sys_enter_*` tracepoints are deliberately
//! not used: their BPF programs skip most calls on this kernel (E2).

use core::ptr::read_volatile;

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf, bpf_probe_read_user, generated,
    },
    macros::{fentry, fexit, map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext, TracePointContext},
};
use ttx_bpf_event::{
    ByteEvent, EVENT_VERSION, FD_UNKNOWN, KIND_EXEC, KIND_EXIT, KIND_HANDOFF, LARGE, MAX_CHUNKS,
    MID, MetaEvent, SMALL, STAT_BYTE_DROP, STAT_BYTE_READ_ERR, STAT_COUNT, STAT_EXEC, STAT_EXIT,
    STAT_FD_HIT, STAT_FD_INSERT_ERR, STAT_FD_MISS, STAT_HANDOFF, STAT_META_DROP, STAT_PTY_CALLS,
    TIOCSPGRP,
};

// Resolved from BTF by userspace, patched into .rodata before load. Read
// volatile so the zero initialiser is not constant-folded.
#[unsafe(no_mangle)]
static OFF_TTY_INDEX: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TTY_DRIVER: u32 = 0;
#[unsafe(no_mangle)]
static OFF_DRV_SUBTYPE: u32 = 0;

#[map]
static BYTES: RingBuf = RingBuf::with_byte_size(64 << 20, 0);

#[map]
static META: RingBuf = RingBuf::with_byte_size(4 << 20, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STAT_COUNT, 0);

/// pid_tgid -> fd of the write-family syscall currently in flight.
#[map]
static FDS: HashMap<u64, u32> = HashMap::with_max_entries(65536, 0);

fn stat(index: u32) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        unsafe { *slot += 1 };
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

// ---- TTY bytes: fentry on pty_write ----

/// Per-write scalars gathered once, then copied into each chunk's header.
struct Meta {
    pid_tgid: u64,
    ts_ns: u64,
    tty_ptr: u64,
    fd: u32,
    tty_index: i32,
    subtype: u16,
    total: u32,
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
        stat(STAT_BYTE_DROP);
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
//
// Runs in the writer's task context. `tty` is the side written: the slave
// when a process produces output, the master when the emulator sends input.
#[fentry(function = "pty_write")]
pub fn on_pty_write(ctx: FEntryContext) -> u32 {
    stat(STAT_PTY_CALLS);
    let tty: *const u8 = ctx.arg(0);
    let buf: *const u8 = ctx.arg(1);
    let total: u64 = ctx.arg(2);
    if total == 0 {
        return 0;
    }

    let off_index = unsafe { read_volatile(&raw const OFF_TTY_INDEX) } as usize;
    let off_driver = unsafe { read_volatile(&raw const OFF_TTY_DRIVER) } as usize;
    let off_subtype = unsafe { read_volatile(&raw const OFF_DRV_SUBTYPE) } as usize;

    let tty_index: i32 = unsafe { bpf_probe_read_kernel(tty.add(off_index).cast()) }.unwrap_or(-1);
    let driver: u64 = unsafe { bpf_probe_read_kernel(tty.add(off_driver).cast()) }.unwrap_or(0);
    let subtype: u16 = if driver == 0 {
        0
    } else {
        unsafe { bpf_probe_read_kernel((driver as usize as *const u8).add(off_subtype).cast()) }
            .unwrap_or(0)
    };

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
    let m = Meta {
        pid_tgid,
        ts_ns: unsafe { bpf_ktime_get_ns() },
        tty_ptr: tty as u64,
        fd,
        tty_index,
        subtype,
        total: total.min(u64::from(u32::MAX)) as u32,
    };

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
            return 0;
        }
        offset += len;
    }
    0
}

// ---- meta events: exec, exit, handoff ----

/// Reserve a meta event, write every field to defaults for `kind`, and return
/// the reserved entry for the caller to overwrite the variant fields and
/// submit. Every field is written because a reserved slot is uninitialised
/// and the whole struct is read back by userspace.
///
/// Note: ppid/pgid/sid are stubbed to 0 here; reading them needs task_struct
/// offsets, which land with the daemon's attribution work, not this smoke.
macro_rules! meta_init {
    ($map:expr, $kind:expr) => {{
        match $map.reserve::<MetaEvent>(0) {
            Some(mut entry) => {
                let slot: *mut MetaEvent = entry.as_mut_ptr();
                let pid_tgid = bpf_get_current_pid_tgid();
                unsafe {
                    (&raw mut (*slot).version).write(EVENT_VERSION);
                    (&raw mut (*slot).kind).write($kind);
                    (&raw mut (*slot).ts_ns).write(bpf_ktime_get_ns());
                    (&raw mut (*slot).pid).write(pid_tgid as u32);
                    (&raw mut (*slot).tgid).write((pid_tgid >> 32) as u32);
                    (&raw mut (*slot).ppid).write(0);
                    (&raw mut (*slot).pgid).write(0);
                    (&raw mut (*slot).sid).write(0);
                    (&raw mut (*slot).tty_index).write(-1);
                    (&raw mut (*slot).target_pgrp).write(-1);
                    (&raw mut (*slot).exit_code).write(0);
                    (&raw mut (*slot).ret).write(0);
                    generated::bpf_get_current_comm((&raw mut (*slot).comm).cast(), 16);
                }
                Some((entry, slot))
            }
            None => {
                stat(STAT_META_DROP);
                None
            }
        }
    }};
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn on_exec(_ctx: TracePointContext) -> u32 {
    stat(STAT_EXEC);
    if let Some((entry, _slot)) = meta_init!(META, KIND_EXEC) {
        entry.submit(0);
    }
    0
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn on_exit(_ctx: TracePointContext) -> u32 {
    stat(STAT_EXIT);
    if let Some((entry, _slot)) = meta_init!(META, KIND_EXIT) {
        entry.submit(0);
    }
    0
}

// long tty_jobctrl_ioctl(tty, real_tty, file, cmd, arg)
#[fexit(function = "tty_jobctrl_ioctl")]
pub fn on_jobctrl(ctx: FExitContext) -> u32 {
    let cmd: u32 = ctx.arg(3);
    if cmd != TIOCSPGRP {
        return 0;
    }
    stat(STAT_HANDOFF);
    let real_tty: *const u8 = ctx.arg(1);
    let arg: u64 = ctx.arg(4);
    let ret: i64 = ctx.arg(5);
    let off_index = unsafe { read_volatile(&raw const OFF_TTY_INDEX) } as usize;
    let tty_index: i32 =
        unsafe { bpf_probe_read_kernel(real_tty.add(off_index).cast()) }.unwrap_or(-1);
    // TIOCSPGRP passes a user pointer to the pgrp.
    let target: i32 = unsafe { bpf_probe_read_user(arg as usize as *const i32) }.unwrap_or(-1);

    if let Some((entry, slot)) = meta_init!(META, KIND_HANDOFF) {
        unsafe {
            (&raw mut (*slot).tty_index).write(tty_index);
            (&raw mut (*slot).target_pgrp).write(target);
            (&raw mut (*slot).ret).write(ret);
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
