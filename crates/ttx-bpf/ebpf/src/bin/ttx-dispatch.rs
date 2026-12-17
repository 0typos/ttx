#![no_std]
#![no_main]

//! One instance per hook. The two targets are private to that hook, but every
//! hook reads the same selector. An upgrade never detaches a link.

use aya_ebpf::{
    EbpfContext,
    macros::{fentry, fexit, map, tracepoint},
    maps::{Array, ProgramArray},
    programs::{FEntryContext, FExitContext, TracePointContext},
};

#[map]
static TARGETS: ProgramArray = ProgramArray::with_max_entries(2, 0);
#[map]
static ACTIVE: Array<u64> = Array::with_max_entries(5, 0);
#[map]
static PRIVACY_STOP: Array<u32> = Array::with_max_entries(1, 0);

#[inline(always)]
fn dispatch(ctx: impl EbpfContext) -> u32 {
    if let Some(&slot) = ACTIVE.get(0) {
        // SAFETY: no live resources. The loader installs a verified target
        // of the same kind and attach point before publishing either slot.
        unsafe { TARGETS.tail_call(&ctx, slot as u32) }
    }

    // A lost lifecycle event could let a private descendant escape.
    let _ = PRIVACY_STOP.set(0, 1, 0);
    0
}

#[tracepoint]
pub fn dispatch_tp(ctx: TracePointContext) -> u32 {
    dispatch(ctx)
}

#[fentry]
pub fn dispatch_entry(ctx: FEntryContext) -> u32 {
    dispatch(ctx)
}

#[fexit]
pub fn dispatch_exit(ctx: FExitContext) -> u32 {
    dispatch(ctx)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
