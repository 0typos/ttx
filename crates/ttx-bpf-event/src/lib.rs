//! Wire types shared between ttx's eBPF programs and the daemon.
//!
//! `no_std` and dependency-free so the same definitions compile for the BPF
//! target and for the userspace loader. Every type is `repr(C)` plain data
//! read out of a ring buffer with an unaligned load, so field order and size
//! are the contract; bump [`EVENT_VERSION`] on any change.
//!
//! Four independent rings carry accepted PTY bytes, lifecycle metadata, exec
//! arguments and followed command output. Byte events ([`ByteEvent`]) hold
//! output or masked input, size-classed because the driver is called
//! once per line and would otherwise starve the ring (E1, E2). Meta events
//! ([`MetaEvent`]) carry the low-rate kernel facts: exec, exit, and the
//! foreground handoff (E3, E8).

#![no_std]

/// Bump on any layout or meaning change to either event type.
pub const EVENT_VERSION: u32 = 3;

// ---- Meta event kinds ----

pub const KIND_EXEC: u32 = 1;
pub const KIND_EXIT: u32 = 2;
pub const KIND_HANDOFF: u32 = 3;
/// A tty object is being freed (`release_tty`); its address may be reused.
pub const KIND_RELEASE: u32 = 4;
/// The current task, a session leader, acquired a controlling tty
/// (`__proc_set_tty`: TIOCSCTTY, or an open without O_NOCTTY).
pub const KIND_CTTY: u32 = 5;

// ---- Byte event size classes ----
//
// The pty driver is called once per line segment and once per `\r\n`, so most
// events are a handful of bytes; a reservation is the smallest class that
// holds the chunk. The chunk loop is bounded because the tty core never hands
// the driver more than 2 KiB at once (E2).

pub const SMALL: usize = 64;
pub const MID: usize = 512;
pub const LARGE: usize = 4096;
/// The largest class, of a command's output alone ([`OutEvent`]).
pub const BULK: usize = 65536;
pub const MAX_CHUNKS: u32 = 2;

/// Stable event codes for the side written, translated from the kernel's
/// `tty_driver.subtype`. Master means input the shell will read.
pub const PTY_TYPE_MASTER: u16 = 1;
/// Slave means output the emulator will read.
pub const PTY_TYPE_SLAVE: u16 = 2;

/// `c_lflag` bits (asm-generic termbits; the same on x86 and arm64).
pub const ICANON: u32 = 0o2;
pub const ECHO: u32 = 0o10;

/// Reduce each byte to a newline or zero. Eight lanes in parallel keep the
/// verifier from exploring a pair of branches for every pasted byte.
#[inline(always)]
pub fn masked_keys(word: u64) -> u64 {
    const LOW: u64 = 0x7f7f_7f7f_7f7f_7f7f;
    // Adding 127 after clearing the high bit cannot carry into the next lane.
    // Only a zero lane leaves its high bit clear after OR with the original.
    let zero = |x: u64| !((x & LOW).wrapping_add(LOW) | x | LOW);
    let matched =
        zero(word ^ u64::from_ne_bytes([b'\r'; 8])) | zero(word ^ u64::from_ne_bytes([b'\n'; 8]));
    (matched >> 4) | (matched >> 6)
}

#[test]
fn masked_input_preserves_only_line_endings() {
    for byte in 0..=255 {
        let input = [byte, 13, 10, byte, 0xff, byte, 0, byte];
        let expected = input.map(|c| if matches!(c, 10 | 13) { 10 } else { 0 });
        assert_eq!(
            masked_keys(u64::from_ne_bytes(input)).to_ne_bytes(),
            expected
        );
    }
}

/// Descriptor value when no write-family syscall was in flight for the task.
pub const FD_UNKNOWN: u32 = u32::MAX;

/// `TIOCSPGRP`: set the tty's foreground process group. `TIOCSCTTY`: acquire
/// the tty as controlling.
pub const TIOCSPGRP: u32 = 0x5410;
/// `TIOCGPGRP`: read the tty's foreground process group. The daemon asks it
/// of a descriptor to learn which tty object the descriptor is.
pub const TIOCGPGRP: u32 = 0x540f;
pub const TIOCSCTTY: u32 = 0x540e;

// ---- Kernel-side counters (one slot each in the STATS per-CPU array) ----

pub const STAT_PTY_CALLS: u32 = 0;
/// Terminal writes only partially captured or wholly missed.
pub const STAT_BYTE_DROP: u32 = 1;
pub const STAT_BYTE_READ_ERR: u32 = 2;
pub const STAT_FD_HIT: u32 = 3;
pub const STAT_FD_MISS: u32 = 4;
/// Retired with the fd stash, always 0; the slot stays, as pinned counters are by position.
pub const STAT_FD_INSERT_ERR: u32 = 5;
pub const STAT_META_DROP: u32 = 6;
pub const STAT_EXEC: u32 = 7;
pub const STAT_EXIT: u32 = 8;
pub const STAT_HANDOFF: u32 = 9;
pub const STAT_RELEASE: u32 = 10;
pub const STAT_CTTY: u32 = 11;
/// pty writes skipped because their terminal is untracked.
pub const STAT_UNTRACKED: u32 = 12;
/// Tracked PTY output bytes accepted by the driver but not enqueued.
pub const STAT_LOST_OUTPUT_BYTES: u32 = 13;
/// Argument lists not sent: the ring was full, or the process's memory could not be read.
pub const STAT_ARGS_DROP: u32 = 14;
/// Children of a private tree that could not be marked: the set was full.
pub const STAT_PRIVATE_FULL: u32 = 15;
/// Chunks of a command's output not sent: the ring was full, or its memory could not be read.
pub const STAT_OUT_DROP: u32 = 16;
/// Bytes a command wrote that were not sent: past its rate or its ceiling, or in a chunk
/// that was dropped.
pub const STAT_OUT_LOST_BYTES: u32 = 17;
/// Commands whose output could not be followed: the table of them was full.
pub const STAT_OUT_UNFOLLOWED: u32 = 18;
/// Bytes past [`OUT_WHOLE`] refused before enqueue by the follow budget or contention.
/// Included in STAT_OUT_LOST_BYTES. Appended to preserve older counter slots.
pub const STAT_OUT_LIMIT_BYTES: u32 = 19;
/// Disjoint parts of STAT_OUT_LIMIT_BYTES. Contention refuses all of the write that is past
/// [`OUT_WHOLE`].
pub const STAT_OUT_CEILING_BYTES: u32 = 20;
pub const STAT_OUT_RATE_BYTES: u32 = 21;
/// Retired with the cap on each write, always 0; the slot stays.
pub const STAT_OUT_WRITE_BYTES: u32 = 22;
pub const STAT_OUT_CONTENTION_BYTES: u32 = 23;
pub const STAT_COUNT: u32 = 24;

pub const STAT_NAMES: [&str; STAT_COUNT as usize] = [
    "pty_write calls",
    "incomplete tty writes",
    "byte probe read err",
    "fd stash hit",
    "fd stash miss",
    "fd stash insert err",
    "meta ring drop",
    "exec",
    "exit",
    "handoff",
    "tty release",
    "ctty acquired",
    "untracked skip",
    "output bytes lost before enqueue",
    "argument lists dropped",
    "private children unmarked",
    "command output chunks dropped",
    "command output bytes not sent",
    "commands whose output was not followed",
    "command output bytes outside budget",
    "command output bytes past lifetime ceiling",
    "command output bytes past rate budget",
    "command output bytes past write cap",
    "command output bytes skipped on budget contention",
];

/// Bytes to send, and bytes refused by the lifetime ceiling and by the rate.
#[inline(always)]
pub fn output_allowance(written: u64, remaining: u64, tokens: u64) -> (u64, [u64; 2]) {
    let within_lifetime = written.min(remaining);
    let send = within_lifetime.min(tokens);
    (send, [written - within_lifetime, within_lifetime - send])
}

#[test]
fn overlapping_output_limits_charge_each_byte_once() {
    assert_eq!(output_allowance(100, 80, 50), (50, [20, 30]));
    assert_eq!(output_allowance(100, 0, 0), (0, [100, 0]));
    assert_eq!(output_allowance(100, 120, 10), (10, [0, 90]));
    assert_eq!(output_allowance(32, 32, 32), (32, [0; 2]));
}

/// Header on every byte event; the payload follows in [`ByteEvent::data`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ByteHeader {
    pub version: u32,
    pub pid: u32,
    pub tgid: u32,
    /// Writer's descriptor for this write, or [`FD_UNKNOWN`] (kernel echo has
    /// no syscall behind it).
    pub fd: u32,
    pub ts_ns: u64,
    /// Kernel address of the pair's slave tty object, whichever side was
    /// written: distinguishes lifetimes of a reused pts index within one
    /// boot (E2).
    pub tty_ptr: u64,
    pub tty_index: i32,
    /// [`PTY_TYPE_MASTER`] or [`PTY_TYPE_SLAVE`].
    pub subtype: u16,
    /// Chunk ordinal within one driver call.
    pub seq: u16,
    /// Bytes in this chunk's [`ByteEvent::data`].
    pub len: u32,
    /// Bytes the driver was handed in the whole call.
    pub total: u32,
    /// The slave's `termios.c_lflag` at the write ([`ECHO`], [`ICANON`]).
    pub lflag: u32,
    /// The slave's window size at the write.
    pub rows: u16,
    pub cols: u16,
    pub comm: [u8; 16],
}

// The layout is the contract: no padding, so no uninitialised bytes either.
const _: () = assert!(size_of::<ByteHeader>() == 72);

/// A byte event of payload class `N` (`SMALL`, `MID`, or `LARGE`).
#[repr(C)]
pub struct ByteEvent<const N: usize> {
    pub header: ByteHeader,
    pub data: [u8; N],
}

/// The payload class of an argument event: room for the line an agent hands a shell.
pub const ARGS_LARGE: usize = 4096;

/// The layout of [`ArgsHeader`], which is this ring's alone and changes apart from the rest.
pub const ARGS_VERSION: u32 = 3;

/// Where a descriptor of a command pointed as it started: the open file behind it. All
/// zero where the descriptor was closed or could not be read.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StdioFact {
    /// The kernel's open-file object: two descriptors with the same one are one open file
    /// (`2>&1`).
    pub file: u64,
    pub ino: u64,
    /// Where the next write lands: the file's size if it appends, else its position.
    pub start: u64,
    /// The filesystem's magic number.
    pub magic: u32,
    /// The inode's mode: its type bits say file, pipe, socket or device.
    pub mode: u16,
    /// [`STDIO_APPEND`].
    pub flags: u16,
}

/// A rule (root's `[[rules]]`) on a command run without a terminal: its output is not kept.
pub const RULE_NO_OUTPUT: u32 = 1;
/// A rule on a command run without a terminal: it is recorded, and never searchable.
pub const RULE_NOT_SEARCHABLE: u32 = 2;
/// The run rules a process is held to cover what it starts, too.
pub const RULE_DESCENDANTS: u32 = 4;
/// A rule on observed terminals: what is shown while the program runs is never searchable.
pub const RULE_TERMINAL: u32 = 8;
/// Every rule on a command run without a terminal.
pub const RULE_RUN: u32 = RULE_NO_OUTPUT | RULE_NOT_SEARCHABLE;

/// [`StdioFact::flags`]: the file was opened to append.
pub const STDIO_APPEND: u16 = 1;

/// What a command was started with: the head of its argument area, the arguments as the
/// kernel laid them out, each ended by a NUL. Sent beside the exec event of a process in a
/// user's session that leads its session or its process group and has no terminal (a command
/// something other than a person at a terminal started), never for a private one, and not
/// when the process that launched it is on a terminal that is dark.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ArgsHeader {
    /// [`ARGS_VERSION`].
    pub version: u32,
    /// Bytes of the argument area that follow.
    pub len: u32,
    /// The exec event's own time: with `tgid`, which exec this is.
    pub ts_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    /// The whole argument area's length: more than `len` where it was cut.
    pub total: u32,
    /// The process's real uid as it was started.
    pub uid: u32,
    /// Its launcher: the parent at the exec.
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    /// The rules the process is held to ([`RULE_RUN`] and the rest), as at its exec.
    pub rules: u32,
    /// When the launcher itself was started, in nanoseconds since boot: with `ppid` and the
    /// boot, which process it is (a pid is reused).
    pub parent_start_ns: u64,
    /// The launcher's controlling tty object, or 0: the terminal its commands belong under.
    pub parent_tty: u64,
    /// The cgroup two levels down (`user-<uid>.slice`): whose login session it ran in, which
    /// a `sudo` inside it does not change.
    pub session_slice: u64,
    /// Which command, for telling one's output from another's: the time of its first exec, or
    /// barely above it where another command took that id. Never below it, and no two alike.
    pub cid: u64,
    /// Where descriptors 1 and 2 pointed.
    pub stdio: [StdioFact; 2],
}

// The ring carries it as bytes: no hole, and a size the daemon and the object agree on.
const _: () = assert!(size_of::<ArgsHeader>() == 144 && size_of::<StdioFact>() == 32);

/// An argument event of payload class `N` ([`ARGS_LARGE`]).
#[repr(C)]
pub struct ArgsEvent<const N: usize> {
    pub header: ArgsHeader,
    pub data: [u8; N],
}

/// A low-rate kernel fact. `kind` says which fields are meaningful:
/// exec sets `ppid`/`pgid`/`sid`/`tty_index`; exit sets `exit_code`; handoff
/// sets `tty_index`/`target_pgrp`/`ret`; release and ctty set `tty_index`/
/// `tty_ptr` to the affected tty. A tty is always named by its slave object.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MetaEvent {
    pub version: u32,
    pub kind: u32,
    pub ts_ns: u64,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    /// Exec/exit: the controlling tty's index; handoff: the affected tty's
    /// index. -1 when there is none.
    pub tty_index: i32,
    /// Handoff: the process group being made foreground.
    pub target_pgrp: i32,
    /// Exit: the process exit code.
    pub exit_code: i32,
    /// Handoff: the ioctl's return value. Ctty: 1 for a private terminal.
    /// Exit: 1 for a redacted private exit, for live PID invalidation only.
    /// Exec: the rules the process is held to ([`RULE_RUN`] and the rest).
    pub ret: i64,
    /// Kernel address of the tty object behind `tty_index` (0 when none);
    /// with the boot id this is the terminal identity, since a pts index is
    /// reused across devpts instances.
    pub tty_ptr: u64,
    pub comm: [u8; 16],
    /// The task's real uid and gid when it happened (version 3): who a
    /// terminal belongs to is read here, not later from /proc, where a pid
    /// may already be another process's.
    pub uid: u32,
    pub gid: u32,
}

const _: () = assert!(size_of::<MetaEvent>() == 88);

mod sealed {
    pub trait RingRecord {}

    impl RingRecord for super::ByteHeader {}
    impl RingRecord for super::MetaEvent {}
    impl RingRecord for super::ArgsHeader {}
    impl RingRecord for super::OutHeader {}
}

/// A ring record whose integer fields accept every bit pattern.
pub trait RingRecord: Copy + sealed::RingRecord {}

impl RingRecord for ByteHeader {}
impl RingRecord for MetaEvent {}
impl RingRecord for ArgsHeader {}
impl RingRecord for OutHeader {}

/// Read a `repr(C)` event from the front of a ring item, if the item is long
/// enough. Extra trailing bytes (the payload after a [`ByteHeader`]) are
/// ignored. The caller checks `version`.
pub fn decode<T: RingRecord>(item: &[u8]) -> Option<T> {
    if item.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: length checked; the sealed record types accept every bit pattern,
    // and read_unaligned tolerates any alignment.
    Some(unsafe { core::ptr::read_unaligned(item.as_ptr().cast::<T>()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_reads_an_unaligned_header_prefix_and_rejects_short_items() {
        let mut item = [0; size_of::<ByteHeader>() + 2];
        item[1..5].copy_from_slice(&EVENT_VERSION.to_ne_bytes());
        item[5..9].copy_from_slice(&123u32.to_ne_bytes());
        let header = decode::<ByteHeader>(&item[1..]).expect("header with a trailing byte");
        assert_eq!(header.version, EVENT_VERSION);
        assert_eq!(header.pid, 123);
        let end = 1 + size_of::<ByteHeader>();
        let exact = decode::<ByteHeader>(&item[1..end]).expect("exact header");
        assert_eq!(exact.pid, header.pid);
        assert!(decode::<ByteHeader>(&item[1..size_of::<ByteHeader>()]).is_none());
    }
}

/// How much of what is written to one destination is sent whatever its rate, from its start.
pub const OUT_WHOLE: u64 = 5 << 20;

/// The layout of [`OutHeader`], which is its ring's alone.
pub const OUT_VERSION: u32 = 1;

/// [`OutHeader::flags`]: the command's thread group exited; `offset` is every byte the kernel saw
/// written to this destination, and no data follows.
pub const OUT_END: u8 = 1;
/// [`OutHeader::flags`]: a program root's rules hold wrote, or may write, to this destination
/// as this command (an exec in place of it, or one it started): what the file holds there is
/// not all the command's, so it is never read back, only what the kernel sent is kept.
pub const OUT_HELD: u8 = 2;

/// What a command wrote to the standard output or error it was started with, in a chunk of
/// payload class `N` ([`SMALL`], [`MID`], [`LARGE`], [`BULK`]), or the end of it ([`OUT_END`]).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OutHeader {
    /// [`OUT_VERSION`].
    pub version: u32,
    /// Bytes in [`OutEvent::data`].
    pub len: u32,
    pub ts_ns: u64,
    /// The command: [`ArgsHeader::cid`] of its argument event.
    pub cid: u64,
    /// Where `data[0]` falls in all the command wrote there, as the kernel counted it: past
    /// the previous chunk's end where bytes went unsent.
    pub offset: u64,
    /// The process that wrote: the command or one it started.
    pub tgid: u32,
    /// 0 for the open file that was its standard output, 1 for its standard error where
    /// that was another.
    pub slot: u8,
    /// [`OUT_END`].
    pub flags: u8,
    /// Zero.
    pub reserved: u16,
}

const _: () = assert!(size_of::<OutHeader>() == 40);

/// An output event of payload class `N`.
#[repr(C)]
pub struct OutEvent<const N: usize> {
    pub header: OutHeader,
    pub data: [u8; N],
}

/// A command whose output is followed: what the kernel registered at its exec, by process.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OutCmd {
    pub cid: u64,
    /// The open files of its standard output and error, 0 where not followed; the second
    /// is 0 too where it is the first (`2>&1`).
    pub files: [u64; 2],
    /// Their inodes, checked again at each write: a freed file's address is reused.
    pub inodes: [u64; 2],
    /// The process that registered it: a child carries its parent's, and an exec in place
    /// keeps the first registration.
    pub owner: u32,
    pub reserved: u32,
}

/// A destination's sending budget, by (cid, slot).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OutBudget {
    /// Atomic guard for the rate limiter. A contending probe records a gap.
    pub busy: u64,
    /// Bytes that may be sent now.
    pub tokens: u64,
    /// When `tokens` was last refilled.
    pub last_ns: u64,
    /// Bytes seen written, in the low [`OUT_SEEN_BITS`] bits, and above them the tag of the
    /// [`OutEnd`] that holds what is written from then on, if one does ([`out_tag`]): a writer
    /// that adds its bytes learns in the same step where they go.
    pub seen: u64,
    /// Bytes sent past [`OUT_WHOLE`].
    pub sent: u64,
}

/// How many outputs can have an [`OutEnd`] at once.
pub const OUT_ENDS: u32 = 16;

/// How much of an output's end an [`OutEnd`] holds.
pub const OUT_END_BYTES: u64 = 5 << 19;

/// Bits of [`OutBudget::seen`] that count bytes: 4 PiB.
pub const OUT_SEEN_BITS: u32 = 52;

/// The bytes counted by a value of [`OutBudget::seen`].
#[inline(always)]
pub const fn out_seen(word: u64) -> u64 {
    word & ((1 << OUT_SEEN_BITS) - 1)
}

/// What [`OutBudget::seen`] says of the [`OutEnd`] at `index` while its turn is `turn`: never 0.
#[inline(always)]
pub const fn out_tag(turn: u64, index: u32) -> u64 {
    (turn & 0x7f) << 5 | (index as u64 + 1)
}

/// The [`OutEnd::owner`] of the end of what command `cid` writes to its destination `slot`.
#[inline(always)]
pub const fn out_end_key(cid: u64, slot: u8) -> u64 {
    cid << 1 | slot as u64
}

/// [`OutEnd::owner`]: any output may take it. One that was never offered has 0.
pub const OUT_END_FREE: u64 = 1;

/// [`OutEnd::owner`]: the daemon is taking what it holds. No writer enters it.
pub const OUT_END_CLOSED: u64 = 2;

/// The latest [`OUT_END_BYTES`] of one output, in memory the daemon maps: an output written faster
/// than the ring may be filled goes here past [`OUT_WHOLE`], each byte over the one written there
/// that many bytes before. A writer enters it (`writers`), then checks that it is still its
/// output's; the daemon closes it, then waits for the writers in it to leave.
///
/// What it holds is `start..through`, all of it if `bytes` is as many: each writer adds its own.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OutEnd {
    /// The output it is for ([`out_end_key`]), [`OUT_END_FREE`], [`OUT_END_CLOSED`] or 0.
    pub owner: u64,

    /// Writers in it now.
    pub writers: u64,

    /// Raised by the daemon each time it is freed: part of its tag ([`out_tag`]).
    pub turn: u64,

    /// Where in the output it starts.
    pub start: u64,

    /// Bytes written to it by those who have left.
    pub bytes: u64,

    /// Past the last of them.
    pub through: u64,

    /// Nothing before this is to be read: some of it could not be copied, or a slow writer's
    /// bytes were put over later ones.
    pub valid_from: u64,

    /// 1 once `through` or `valid_from` could not be raised.
    pub broken: u64,

    /// When it was last written to.
    pub ts_ns: u64,
}

/// An [`OutEnd`] and its bytes, as they lie in the map: each part can be mapped by itself with
/// pages of up to 64 KiB.
#[repr(C)]
pub struct OutEndSlot {
    pub end: OutEnd,
    pub head_rest: [u8; OUT_END_AT - size_of::<OutEnd>()],
    pub data: [u8; OUT_END_BYTES as usize],

    /// Never written. The kernel's verifier checks a copy's place and its length apart, so the
    /// longest one must fit after the last place.
    pub past: [u8; OUT_END_AT],
}

/// Where in an [`OutEndSlot`] its bytes begin.
pub const OUT_END_AT: usize = 64 << 10;

const _: () = assert!(OUT_END_BYTES % OUT_END_AT as u64 == 0);
