// Shared between the eBPF program and userspace via #[path] include.

pub const EVENT_VERSION: u32 = 1;

/// Bytes carried per event. A write larger than this is emitted as several
/// events with increasing `seq` and the same `total`.
pub const CHUNK: usize = 4096;

/// Upper bound on chunks per write; the verifier needs a constant loop bound.
pub const MAX_CHUNKS: u32 = 16;

/// tty_driver.subtype values for the pty driver (include/linux/tty_driver.h).
pub const PTY_TYPE_MASTER: u16 = 1;
pub const PTY_TYPE_SLAVE: u16 = 2;

/// Descriptor value when no write-family syscall was in flight for the task.
pub const FD_UNKNOWN: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    pub version: u32,
    pub pid: u32,
    pub tgid: u32,
    pub fd: u32,
    pub ts_ns: u64,
    pub tty_index: i32,
    pub subtype: u16,
    pub seq: u16,
    pub len: u32,
    pub total: u32,
}

#[repr(C)]
pub struct Event {
    pub header: Header,
    pub data: [u8; CHUNK],
}
