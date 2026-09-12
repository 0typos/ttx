// Shared between the eBPF program and userspace via #[path] include.

pub const EVENT_VERSION: u32 = 1;

/// ioctl request numbers (asm-generic, x86-64).
pub const TIOCSPGRP: u32 = 0x5410;
pub const TIOCSCTTY: u32 = 0x540E;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub version: u32,
    pub cmd: u32,
    pub ts_ns: u64,
    /// Kernel object of the real (slave-side) tty the ioctl applies to.
    pub tty_ptr: u64,
    pub ret: i64,
    pub pid: u32,
    pub tgid: u32,
    pub tty_index: i32,
    /// TIOCSPGRP: the process group being made foreground. TIOCSCTTY: the
    /// `arg` flag (1 steals the tty).
    pub arg: i32,
    pub comm: [u8; 16],
}
