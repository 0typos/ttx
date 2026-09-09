#![no_std]
#![no_main]

use core::ptr::read_volatile;

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf,
    },
    macros::{fentry, map, tracepoint},
    maps::{HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, TracePointContext},
};

#[path = "../../common.rs"]
mod common;
use common::{CHUNK, EVENT_VERSION, Event, FD_UNKNOWN, MAX_CHUNKS};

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
static EVENTS: RingBuf = RingBuf::with_byte_size(8 << 20, 0);

/// Failed reservations, kept kernel-side.
#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// pid_tgid -> fd of the write-family syscall currently in flight.
#[map]
static FDS: HashMap<u64, u32> = HashMap::with_max_entries(4096, 0);

fn bump_drops() {
    if let Some(slot) = DROPS.get_ptr_mut(0) {
        unsafe { *slot += 1 };
    }
}

// Syscall tracepoint layout: 8 bytes common header, i32 syscall nr, pad, then
// 8-byte argument slots starting at offset 16. fd is the first argument of
// write, writev, pwrite64 and pwritev.
const ARG0: usize = 16;

fn stash_fd(ctx: &TracePointContext) -> u32 {
    let fd: u64 = unsafe { ctx.read_at(ARG0) }.unwrap_or(u64::from(FD_UNKNOWN));
    let _ = FDS.insert(&bpf_get_current_pid_tgid(), &(fd as u32), 0);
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
    let _ = FDS.remove(&bpf_get_current_pid_tgid());
    0
}

#[tracepoint(category = "syscalls", name = "sys_exit_writev")]
pub fn on_exit_writev(_ctx: TracePointContext) -> u32 {
    let _ = FDS.remove(&bpf_get_current_pid_tgid());
    0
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

    let index: i32 = unsafe { bpf_probe_read_kernel(tty.add(off_index).cast()) }.unwrap_or(-1);
    let driver: u64 = unsafe { bpf_probe_read_kernel(tty.add(off_driver).cast()) }.unwrap_or(0);
    let subtype: u16 = if driver == 0 {
        0
    } else {
        unsafe { bpf_probe_read_kernel((driver as usize as *const u8).add(off_subtype).cast()) }
            .unwrap_or(0)
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let fd = unsafe { FDS.get(&pid_tgid) }.copied().unwrap_or(FD_UNKNOWN);
    let ts_ns = unsafe { bpf_ktime_get_ns() };

    let total_u32 = total.min(u64::from(u32::MAX)) as u32;
    let mut offset: u32 = 0;
    for seq in 0..MAX_CHUNKS {
        if offset >= total_u32 {
            break;
        }
        let remaining = total_u32 - offset;
        let len = if remaining > CHUNK as u32 {
            CHUNK as u32
        } else {
            remaining
        };

        let Some(mut entry) = EVENTS.reserve::<Event>(0) else {
            bump_drops();
            return 0;
        };
        let slot: *mut Event = entry.as_mut_ptr();
        unsafe {
            let h = &raw mut (*slot).header;
            (&raw mut (*h).version).write(EVENT_VERSION);
            (&raw mut (*h).pid).write(pid_tgid as u32);
            (&raw mut (*h).tgid).write((pid_tgid >> 32) as u32);
            (&raw mut (*h).fd).write(fd);
            (&raw mut (*h).ts_ns).write(ts_ns);
            (&raw mut (*h).tty_index).write(index);
            (&raw mut (*h).subtype).write(subtype);
            (&raw mut (*h).seq).write(seq as u16);
            (&raw mut (*h).len).write(len);
            (&raw mut (*h).total).write(total_u32);

            let data = (&raw mut (*slot).data).cast::<u8>();
            // len is bounded by CHUNK above; the slice length is what the
            // verifier checks against the destination size.
            let dst = core::slice::from_raw_parts_mut(data, len as usize);
            if bpf_probe_read_kernel_buf(buf.add(offset as usize), dst).is_err() {
                entry.discard(0);
                return 0;
            }
        }
        entry.submit(0);
        offset += len;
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
