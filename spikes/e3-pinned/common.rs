// Shared between the eBPF program and userspace via #[path] include.
// Versioned so a newer drainer can recognise events written by an older
// program that is still pinned in the kernel.

pub const EVENT_VERSION: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub version: u32,
    pub pid: u32,
    pub ts_ns: u64,
    pub comm: [u8; 16],
}

// Index layout of the PTY counter map.
pub const PTY_CALLS: u32 = 0;
pub const PTY_BYTES: u32 = 1;
