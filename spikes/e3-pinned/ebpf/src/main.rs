#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns, generated},
    macros::{fentry, map, tracepoint},
    maps::{PerCpuArray, RingBuf},
    programs::{FEntryContext, TracePointContext},
};

#[path = "../../common.rs"]
mod common;
use common::{EVENT_VERSION, ExecEvent, PTY_BYTES, PTY_CALLS};

// 1 MiB on purpose: small enough that a burst of execs with no consumer
// overflows it, so the drop counter can be shown to work.
#[map]
static EVENTS: RingBuf = RingBuf::pinned(1 << 20, 0);

#[map]
static DROPS: PerCpuArray<u64> = PerCpuArray::pinned(1, 0);

#[map]
static PTY: PerCpuArray<u64> = PerCpuArray::pinned(2, 0);

fn bump(map: &PerCpuArray<u64>, index: u32, by: u64) {
    if let Some(slot) = map.get_ptr_mut(index) {
        // Per-CPU slot; preemption is disabled in BPF, so a plain add is safe.
        unsafe { *slot += by };
    }
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn on_exec(_ctx: TracePointContext) -> u32 {
    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
        bump(&DROPS, 0, 1);
        return 0;
    };
    // Fill the reserved slot in place. Building an ExecEvent on the stack and
    // copying it, or zero-initialising the comm array, makes LLVM emit a
    // memset/memcpy call that the BPF backend rejects.
    let slot: *mut ExecEvent = entry.as_mut_ptr();
    unsafe {
        (&raw mut (*slot).version).write(EVENT_VERSION);
        (&raw mut (*slot).pid).write((bpf_get_current_pid_tgid() >> 32) as u32);
        (&raw mut (*slot).ts_ns).write(bpf_ktime_get_ns());
        generated::bpf_get_current_comm((&raw mut (*slot).comm).cast(), 16);
    }
    entry.submit(0);
    0
}

// ssize_t pty_write(struct tty_struct *tty, const u8 *buf, size_t c)
#[fentry(function = "pty_write")]
pub fn on_pty_write(ctx: FEntryContext) -> u32 {
    let count: u64 = ctx.arg(2);
    bump(&PTY, PTY_CALLS, 1);
    bump(&PTY, PTY_BYTES, count);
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
