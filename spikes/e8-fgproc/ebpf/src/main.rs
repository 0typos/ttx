#![no_std]
#![no_main]

use core::ptr::read_volatile;

use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, generated},
    macros::{fexit, map},
    maps::RingBuf,
    programs::FExitContext,
};

#[path = "../../common.rs"]
mod common;
use common::{EVENT_VERSION, Event, TIOCSCTTY, TIOCSPGRP};

// tty_struct.index, resolved from the running kernel's BTF by userspace and
// patched into .rodata before load.
#[unsafe(no_mangle)]
static OFF_TTY_INDEX: u32 = 0;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

// long tty_jobctrl_ioctl(struct tty_struct *tty, struct tty_struct *real_tty,
//                        struct file *file, unsigned int cmd, unsigned long arg)
//
// Runs in the caller's task context after the ioctl completed, so `ret` says
// whether the handoff took effect. tiocspgrp() itself is inlined out of BTF.
#[fexit(function = "tty_jobctrl_ioctl")]
pub fn on_tty_jobctrl_ioctl(ctx: FExitContext) -> u32 {
    let cmd: u32 = ctx.arg(3);
    if cmd != TIOCSPGRP && cmd != TIOCSCTTY {
        return 0;
    }
    let real_tty: *const u8 = ctx.arg(1);
    let arg: u64 = ctx.arg(4);
    let ret: i64 = ctx.arg(5);

    let off_index = unsafe { read_volatile(&raw const OFF_TTY_INDEX) } as usize;
    let tty_index: i32 =
        unsafe { bpf_probe_read_kernel(real_tty.add(off_index).cast()) }.unwrap_or(-1);
    // TIOCSPGRP passes a user pointer to the pgrp; TIOCSCTTY passes a flag.
    let arg_value: i32 = if cmd == TIOCSPGRP {
        unsafe { aya_ebpf::helpers::bpf_probe_read_user::<i32>(arg as usize as *const i32) }
            .unwrap_or(-1)
    } else {
        arg as i32
    };
    let pid_tgid = bpf_get_current_pid_tgid();

    let Some(mut entry) = EVENTS.reserve::<Event>(0) else {
        return 0;
    };
    let e: *mut Event = entry.as_mut_ptr();
    unsafe {
        (&raw mut (*e).version).write(EVENT_VERSION);
        (&raw mut (*e).cmd).write(cmd);
        (&raw mut (*e).ts_ns).write(bpf_ktime_get_ns());
        (&raw mut (*e).tty_ptr).write(real_tty as u64);
        (&raw mut (*e).ret).write(ret);
        (&raw mut (*e).pid).write(pid_tgid as u32);
        (&raw mut (*e).tgid).write((pid_tgid >> 32) as u32);
        (&raw mut (*e).tty_index).write(tty_index);
        (&raw mut (*e).arg).write(arg_value);
        generated::bpf_get_current_comm((&raw mut (*e).comm).cast(), 16);
    }
    entry.submit(0);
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
