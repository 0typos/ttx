// Shared between the eBPF program and userspace via #[path] include.

pub const EVENT_VERSION: u32 = 3;

/// Payload size classes. The pty driver is called once per line and once per
/// `\r\n`, so most events carry a handful of bytes; reserving a fixed 4 KiB
/// per event starved the ring in the first run.
pub const SMALL: usize = 64;
pub const MID: usize = 512;
pub const LARGE: usize = 4096;

/// Upper bound on chunks per write; the verifier needs a constant loop bound
/// and explores every size class on every iteration, so keep it small. The
/// tty core splits userspace writes at 2 KiB before the driver sees them
/// (observed max 2048 in the first run); anything past MAX_CHUNKS * LARGE is
/// counted as truncated.
pub const MAX_CHUNKS: u32 = 2;

/// tty_driver.subtype values for the pty driver (include/linux/tty_driver.h).
pub const PTY_TYPE_MASTER: u16 = 1;
pub const PTY_TYPE_SLAVE: u16 = 2;

/// Descriptor value when no write-family syscall was in flight for the task.
pub const FD_UNKNOWN: u32 = u32::MAX;

/// Kernel-side counters, one slot each in the STATS per-CPU array.
pub const STAT_ENTER: u32 = 0;
pub const STAT_ENTER_READ_ERR: u32 = 1;
pub const STAT_INSERT_ERR: u32 = 2;
pub const STAT_EXIT: u32 = 3;
pub const STAT_REMOVE_ERR: u32 = 4;
pub const STAT_LOOKUP_HIT: u32 = 5;
pub const STAT_LOOKUP_MISS: u32 = 6;
pub const STAT_DROP: u32 = 7;
pub const STAT_READ_ERR: u32 = 8;
pub const STAT_TRUNCATED: u32 = 9;
pub const STAT_MARK_ERR: u32 = 10;
pub const STAT_FENTRY: u32 = 11;
pub const STAT_FEXIT: u32 = 12;
pub const STAT_COUNT: u32 = 13;
pub const STAT_NAMES: [&str; STAT_COUNT as usize] = [
    "tp write enter",
    "enter arg read err",
    "stash insert err",
    "tp write exit",
    "stash remove err",
    "fd lookup hit",
    "fd lookup miss",
    "ring drop",
    "probe read err",
    "write truncated",
    "mark insert err",
    "fentry ksys_write+",
    "fexit ksys_write+",
];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    pub version: u32,
    pub pid: u32,
    pub tgid: u32,
    pub fd: u32,
    pub ts_ns: u64,
    /// Address of the kernel tty object: distinguishes lifetimes of a reused
    /// pts index within one boot.
    pub tty_ptr: u64,
    pub tty_index: i32,
    pub subtype: u16,
    pub seq: u16,
    pub len: u32,
    pub total: u32,
    pub comm: [u8; 16],
    /// Timestamps of the task's most recent write-family syscall enter and
    /// exit as seen by the tracepoints, 0 if none. Diagnoses fd misses:
    /// enter > exit means the tracepoints believe the task is inside a
    /// write, so an absent stash is a map problem; exit > enter means the
    /// driver write happened outside any write syscall the tracepoints saw.
    pub last_enter_ns: u64,
    pub last_exit_ns: u64,
}

#[repr(C)]
pub struct Event<const N: usize> {
    pub header: Header,
    pub data: [u8; N],
}
