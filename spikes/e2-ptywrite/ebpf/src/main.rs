#![no_std]
#![no_main]

use core::ptr::read_volatile;

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf, generated,
    },
    macros::{fentry, map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, TracePointContext},
};

#[path = "../../common.rs"]
mod common;
use common::{
    EVENT_VERSION, Event, FD_UNKNOWN, LARGE, MAX_CHUNKS, MID, SMALL, STAT_COUNT, STAT_DROP,
    STAT_ENTER, STAT_ENTER_READ_ERR, STAT_EXIT, STAT_INSERT_ERR, STAT_LOOKUP_HIT, STAT_LOOKUP_MISS,
    STAT_MARK_ERR, STAT_READ_ERR, STAT_REMOVE_ERR, STAT_TRUNCATED,
};

// Struct member offsets resolved from the running kernel's BTF by userspace
// and patched into .rodata before load. Read volatile so the zero initialiser
// is not constant-folded.
#[unsafe(no_mangle)]
static OFF_TTY_INDEX: u32 = 0;
#[unsafe(no_mangle)]
static OFF_TTY_DRIVER: u32 = 0;
#[unsafe(no_mangle)]
static OFF_DRV_SUBTYPE: u32 = 0;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 << 20, 0);

#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(STAT_COUNT, 0);

/// pid_tgid -> fd of the write-family syscall currently in flight.
#[map]
static FDS: HashMap<u64, u32> = HashMap::with_max_entries(65536, 0);

/// pid_tgid -> timestamp of the last write-family enter / exit. Never
/// removed; diagnostic only.
#[map]
static LAST_ENTER: HashMap<u64, u64> = HashMap::with_max_entries(65536, 0);
#[map]
static LAST_EXIT: HashMap<u64, u64> = HashMap::with_max_entries(65536, 0);

fn stat(index: u32) {
    if let Some(slot) = STATS.get_ptr_mut(index) {
        unsafe { *slot += 1 };
    }
}

// Syscall tracepoint layout: 8 bytes common header, i32 syscall nr, pad, then
// 8-byte argument slots starting at offset 16. fd is the first argument of
// write and writev.
const ARG0: usize = 16;

fn stash_fd(ctx: &TracePointContext) -> u32 {
    stat(STAT_ENTER);
    let key = bpf_get_current_pid_tgid();
    if LAST_ENTER
        .insert(&key, &unsafe { bpf_ktime_get_ns() }, 0)
        .is_err()
    {
        stat(STAT_MARK_ERR);
    }
    let Ok(fd) = (unsafe { ctx.read_at::<u64>(ARG0) }) else {
        stat(STAT_ENTER_READ_ERR);
        return 0;
    };
    if FDS.insert(&key, &(fd as u32), 0).is_err() {
        stat(STAT_INSERT_ERR);
    }
    0
}

fn drop_fd() -> u32 {
    stat(STAT_EXIT);
    let key = bpf_get_current_pid_tgid();
    if LAST_EXIT
        .insert(&key, &unsafe { bpf_ktime_get_ns() }, 0)
        .is_err()
    {
        stat(STAT_MARK_ERR);
    }
    if FDS.remove(&key).is_err() {
        stat(STAT_REMOVE_ERR);
    }
    0
}

#[tracepoint(category = "syscalls", name = "sys_enter_write")]
pub fn on_enter_write(ctx: TracePointContext) -> u32 {
    stash_fd(&ctx)
}

#[tracepoint(category = "syscalls", name = "sys_enter_writev")]
pub fn on_enter_writev(ctx: TracePointContext) -> u32 {
    stash_fd(&ctx)
}

#[tracepoint(category = "syscalls", name = "sys_exit_write")]
pub fn on_exit_write(_ctx: TracePointContext) -> u32 {
    drop_fd()
}

#[tracepoint(category = "syscalls", name = "sys_exit_writev")]
pub fn on_exit_writev(_ctx: TracePointContext) -> u32 {
    drop_fd()
}

/// Per-write scalars gathered once, then copied into each chunk's header.
struct Meta {
    pid_tgid: u64,
    ts_ns: u64,
    tty_ptr: u64,
    fd: u32,
    tty_index: i32,
    subtype: u16,
    total: u32,
    last_enter_ns: u64,
    last_exit_ns: u64,
}

/// Reserve an event of payload class `N`, fill it in place, submit it.
/// Returns false when the ring is full or the source is unreadable.
///
/// Never inlined: each class must stay a separate function so the verifier
/// sees one reservation size paired with one bounded copy. Inlined, the
/// compiler merged the three copy calls and the verifier rejected a
/// 4096-byte copy into the 512-byte slot.
#[inline(never)]
fn emit<const N: usize>(m: &Meta, src: *const u8, seq: u32, len: u32) -> bool {
    // The compiler can prove this check redundant from the call sites and
    // delete it, which it did; the verifier then cannot tie the copy length
    // to the reservation. A volatile read hides the call-site knowledge so
    // the compare survives and sits right before the copy.
    let len = unsafe { core::ptr::read_volatile(&len) };
    if len == 0 || len > N as u32 {
        return false;
    }
    let Some(mut entry) = EVENTS.reserve::<Event<N>>(0) else {
        stat(STAT_DROP);
        return false;
    };
    let slot: *mut Event<N> = entry.as_mut_ptr();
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
        (&raw mut (*h).last_enter_ns).write(m.last_enter_ns);
        (&raw mut (*h).last_exit_ns).write(m.last_exit_ns);

        let data = (&raw mut (*slot).data).cast::<u8>();
        let dst = core::slice::from_raw_parts_mut(data, len as usize);
        if bpf_probe_read_kernel_buf(src, dst).is_err() {
            stat(STAT_READ_ERR);
            entry.discard(0);
            return false;
        }
    }
    entry.submit(0);
    true
}

// ssize_t pty_write(struct tty_struct *tty, const u8 *buf, size_t c)
//
// Runs in the writer's task context. `tty` is the side being written: the
// slave when a process produces output, the master when the emulator sends
// input. The bytes are what the other side will read, after line-discipline
// output processing.
#[fentry(function = "pty_write")]
pub fn on_pty_write(ctx: FEntryContext) -> u32 {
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
            stat(STAT_LOOKUP_HIT);
            *fd
        }
        None => {
            stat(STAT_LOOKUP_MISS);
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
        last_enter_ns: unsafe { LAST_ENTER.get(&pid_tgid) }.copied().unwrap_or(0),
        last_exit_ns: unsafe { LAST_EXIT.get(&pid_tgid) }.copied().unwrap_or(0),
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
    if offset < m.total {
        stat(STAT_TRUNCATED);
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
