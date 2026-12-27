#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod shape;

use rsl_ebpf::btf::{Aggregate, Btf, Error, Field, PointerSize};
pub use shape::{Array, Driver, ExecId, Pointer, Termios, Window};
use shape::{
    comm, driver as driver_field, exec_counter, file_table, id, integer, numbers, opaque, pids,
    pointer, termios, window,
};
use std::fmt;

/// One row in the loader, in declaration order within its table.
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub table: &'static str,
    pub global: &'static str,
    pub owner: &'static str,
    pub member: &'static str,
}

/// A lookup error, an incompatible declaration or a reserved offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Btf(Error),
    Expected(&'static str),
    ZeroSentinel,
}

impl From<Error> for Problem {
    fn from(error: Error) -> Self {
        Self::Btf(error)
    }
}

/// First rejection of a group. A failed group supplies no usable offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Issue {
    Require64BitTarget,
    Field(&'static Row, Problem),
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Field(row, why) = self else {
            return f.write_str("ttx requires an explicit 64-bit pointer ABI");
        };
        write!(
            f,
            "cannot resolve {} on {}.{}",
            row.global, row.owner, row.member
        )?;
        match why {
            Problem::Btf(_) => Ok(()),
            Problem::Expected(ty) => write!(f, ", expected {ty}"),
            Problem::ZeroSentinel => f.write_str(", zero disables this group"),
        }
    }
}

impl std::error::Error for Issue {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Field(_, Problem::Btf(cause)) => Some(cause),
            _ => None,
        }
    }
}

/// One field read only in part by the original E10 object at `e5bd4f06`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NarrowRead {
    pub global: &'static str,
    pub read_bytes: usize,
    pub field_bytes: usize,
}

/// The two mandatory sets and four independently diagnosed extensions.
/// Rules also need stdio. Splice here describes only the fixed fields.
#[derive(Debug)]
pub struct TtxLayout {
    pub tty: Tty,
    pub process: Process,
    pub stdio: Result<Stdio, Issue>,
    pub splice: Result<Splice, Issue>,
    pub rules: Result<Rules, Issue>,
    pub owner: Result<Owner, Issue>,
}

impl TtxLayout {
    /// Emit metadata in table declaration order after the BTF is gone.
    /// Skip incomplete optional groups. See [`Self::read_widths`] for the three
    /// variable-width reads.
    pub fn for_each_offset(&self, mut emit: impl FnMut(&'static Row, u32)) {
        self.tty.emit(&mut emit);
        self.process.emit(&mut emit);
        if let Ok(stdio) = &self.stdio {
            stdio.emit(&mut emit);
        }
        if let Ok(splice) = &self.splice {
            splice.emit(&mut emit);
        }
        if let Ok(rules) = &self.rules {
            rules.emit(&mut emit);
        }
        if let Ok(owner) = &self.owner {
            owner.emit(&mut emit);
        }
    }

    /// Expected size globals in bytes, independently derived from the checked fields.
    pub fn read_widths(&self) -> [(&'static str, usize); 3] {
        fn width<T>(_: Field<T>) -> usize {
            size_of::<T>()
        }
        let driver = |field| match field {
            Driver::Short(f) => width(f),
            Driver::Enum(f) => width(f),
        };
        let exec = match self.process.exec_id {
            ExecId::U32(f) => width(f),
            ExecId::U64(f) => width(f),
        };
        [
            ("TASK_EXEC_ID_SIZE", exec),
            ("DRV_TYPE_SIZE", driver(self.tty.kind)),
            ("DRV_SUBTYPE_SIZE", driver(self.tty.subtype)),
        ]
    }

    /// Reproduce the original E10 comparison against the fixed 2/2/4-byte
    /// reads at `e5bd4f06`. For the current loader use [`Self::read_widths`].
    pub fn narrower_reads(&self) -> impl Iterator<Item = NarrowRead> {
        let [(_, exec), (_, kind), (_, subtype)] = self.read_widths();
        [
            (Tty::OFF_DRV_SUBTYPE.global, 2, subtype),
            (Tty::OFF_DRV_TYPE.global, 2, kind),
            (Process::OFF_TASK_EXEC_ID.global, 4, exec),
        ]
        .into_iter()
        .filter_map(|(global, read_bytes, field_bytes)| {
            (read_bytes < field_bytes).then_some(NarrowRead {
                global,
                read_bytes,
                field_bytes,
            })
        })
    }

    /// Resolve once, requiring an explicit 64-bit pointer ABI.
    pub fn resolve(btf: &Btf<'_>) -> Result<Self, Issue> {
        Self::inspect(btf, |_, _| {})
    }

    /// Report each of the 56 checks, including failures after the first.
    /// Individual successes are diagnostics. Only complete groups are usable.
    pub fn inspect(
        btf: &Btf<'_>,
        mut visit: impl FnMut(&'static Row, Result<u32, Problem>),
    ) -> Result<Self, Issue> {
        if btf.pointer_size() != Some(PointerSize::Bits64) {
            return Err(Issue::Require64BitTarget);
        }
        let roots = Roots::resolve(btf);
        let tty = Tty::resolve(&roots, &mut visit);
        let process = Process::resolve(&roots, &mut visit);
        let stdio = Stdio::resolve(&roots, &mut visit);
        let splice = Splice::resolve(&roots, &mut visit);
        let rules = Rules::resolve(&roots, &mut visit);
        let owner = Owner::resolve(&roots, &mut visit);
        Ok(Self {
            tty: tty?,
            process: process?,
            rules: stdio.as_ref().map_err(|e| *e).and(rules),
            stdio,
            splice,
            owner,
        })
    }
}

// Retain lookup failures too. An ambiguous optional owner must not disable a required set.
macro_rules! roots {
    ($($name:ident),+ $(,)?) => {
        /// One lookup per distinct owner, shared by every table in this resolution.
        struct Roots<'a> {
            $($name: Result<Aggregate<'a>, Error>,)+
        }

        impl<'a> Roots<'a> {
            fn resolve(btf: &'a Btf<'_>) -> Self {
                Self { $($name: btf.unique_struct(stringify!($name)),)+ }
            }
        }
    };
}

roots!(
    tty_struct,
    tty_driver,
    ktermios,
    task_struct,
    mm_struct,
    cred,
    signal_struct,
    pid,
    upid,
    files_struct,
    fdtable,
    file,
    inode,
    super_block,
    pipe_inode_info,
    pipe_buffer,
    dentry,
);

// A single declaration drives the typed struct and its audit trail. Check every
// entry before propagating the first error. Keep just the field values on success.
macro_rules! group {
    ($name:ident $table:ident {
        $($slot:ident: $ty:ty = $global:ident $owner:ident.$member:ident => $check:expr;)+
    }) => {
        #[doc = concat!("Checked ", stringify!($name), " fields from `", stringify!($table), "`.")]
        #[derive(Debug)]
        pub struct $name {
            $(
                #[doc = concat!("`", stringify!($owner), ".", stringify!($member), "` for `", stringify!($global), "`.")]
                pub $slot: $ty,
            )+
        }

        impl $name {
            $(const $global: Row = Row {
                table: stringify!($table),
                global: stringify!($global),
                owner: stringify!($owner),
                member: stringify!($member),
            };)+

            fn emit(&self, emit: &mut impl FnMut(&'static Row, u32)) {
                $(emit(&Self::$global, self.$slot.byte_offset());)+
            }

            fn resolve(
                roots: &Roots<'_>,
                visit: &mut impl FnMut(&'static Row, Result<u32, Problem>),
            ) -> Result<Self, Issue> {
                $(let $slot: Result<$ty, Issue> = {
                    let row = &Self::$global;
                    let checked: Result<$ty, Problem> = roots.$owner
                        .and_then(|s| s.member(row.member))
                        .map_err(Problem::Btf)
                        .and_then($check);
                    let offset = checked.map(|v| v.byte_offset());
                    visit(row, offset);
                    checked.map_err(|e| Issue::Field(row, e))
                };)+
                Ok(Self { $($slot: $slot?,)+ })
            }
        }
    };
}

group! { Tty OFFSETS {
    index: Field<i32> = OFF_TTY_INDEX tty_struct.index => integer;
    driver: Pointer = OFF_TTY_DRIVER tty_struct.driver => pointer("tty_driver");
    subtype: Driver = OFF_DRV_SUBTYPE tty_driver.subtype => driver_field("tty_driver_subtype");
    kind: Driver = OFF_DRV_TYPE tty_driver.type => driver_field("tty_driver_type");
    link: Pointer = OFF_TTY_LINK tty_struct.link => pointer("tty_struct");
    termios: Termios = OFF_TTY_TERMIOS tty_struct.termios => termios;
    window: Window = OFF_TTY_WINSIZE tty_struct.winsize => window;
    local_flags: Field<u32> = OFF_TERMIOS_LFLAG ktermios.c_lflag => integer;
}}

group! { Process OFFSETS {
    parent: Pointer = OFF_TASK_REAL_PARENT task_struct.real_parent => pointer("task_struct");
    tgid: Field<i32> = OFF_TASK_TGID task_struct.tgid => integer;
    pid: Field<i32> = OFF_TASK_PID task_struct.pid => integer;
    start_boottime: Field<u64> = OFF_TASK_START_BOOTTIME task_struct.start_boottime => integer;
    leader: Pointer = OFF_TASK_GROUP_LEADER task_struct.group_leader => pointer("task_struct");
    flags: Field<u32> = OFF_TASK_FLAGS task_struct.flags => integer;
    mm: Pointer = OFF_TASK_MM task_struct.mm => pointer("mm_struct");
    arg_start: Field<u64> = OFF_MM_ARG_START mm_struct.arg_start => integer;
    arg_end: Field<u64> = OFF_MM_ARG_END mm_struct.arg_end => integer;
    executable: Pointer = OFF_MM_EXE_FILE mm_struct.exe_file => pointer("file");
    signal: Pointer = OFF_TASK_SIGNAL task_struct.signal => pointer("signal_struct");
    exit_code: Field<i32> = OFF_TASK_EXIT_CODE task_struct.exit_code => integer;
    command: Array = OFF_TASK_COMM task_struct.comm => comm;
    exec_id: ExecId = OFF_TASK_EXEC_ID task_struct.self_exec_id => exec_counter;
    credentials: Pointer = OFF_TASK_REAL_CRED task_struct.real_cred => pointer("cred");
    uid: Field<u32> = OFF_CRED_UID cred.uid => id;
    gid: Field<u32> = OFF_CRED_GID cred.gid => id;
    signal_flags: Field<u32> = OFF_SIG_FLAGS signal_struct.flags => integer;
    group_exit_code: Field<i32> = OFF_SIG_EXIT_CODE signal_struct.group_exit_code => integer;
    pid_slots: Array = OFF_SIG_PIDS signal_struct.pids => pids;
    tty: Pointer = OFF_SIG_TTY signal_struct.tty => pointer("tty_struct");
    numbers: Array = OFF_PID_NUMBERS pid.numbers => numbers;
    nr: Field<i32> = OFF_UPID_NR upid.nr => integer;
}}

group! { Stdio STDIO_OFFSETS {
    files: Pointer = OFF_TASK_FILES task_struct.files => |m| {
        let files = pointer("files_struct")(m)?;
        (files.byte_offset() != 0).then_some(files).ok_or(Problem::ZeroSentinel)
    };
    table: Pointer = OFF_FILES_FDT files_struct.fdt => pointer("fdtable");
    max_fds: Field<u32> = OFF_FDT_MAX fdtable.max_fds => integer;
    descriptors: Pointer = OFF_FDT_FD fdtable.fd => file_table;
    inode: Pointer = OFF_FILE_INODE file.f_inode => pointer("inode");
    flags: Field<u32> = OFF_FILE_FLAGS file.f_flags => integer;
    position: Field<i64> = OFF_FILE_POS file.f_pos => integer;
    mode: Field<u16> = OFF_INODE_MODE inode.i_mode => integer;
    superblock: Pointer = OFF_INODE_SB inode.i_sb => pointer("super_block");
    number: Field<u64> = OFF_INODE_INO inode.i_ino => integer;
    size: Field<i64> = OFF_INODE_SIZE inode.i_size => integer;
    magic: Field<u64> = OFF_SB_MAGIC super_block.s_magic => integer;
}}

group! { Splice SPLICE_OFFSETS {
    private: Pointer = OFF_FILE_PRIVATE file.private_data => opaque;
    pipe: Pointer = OFF_TASK_SPLICE_PIPE task_struct.splice_pipe => pointer("pipe_inode_info");
    head: Field<u32> = OFF_PIPE_HEAD pipe_inode_info.head => integer;
    tail: Field<u32> = OFF_PIPE_TAIL pipe_inode_info.tail => integer;
    ring_size: Field<u32> = OFF_PIPE_RING pipe_inode_info.ring_size => integer;
    buffers: Pointer = OFF_PIPE_BUFS pipe_inode_info.bufs => pointer("pipe_buffer");
    page: Pointer = OFF_PBUF_PAGE pipe_buffer.page => pointer("page");
    offset: Field<u32> = OFF_PBUF_OFFSET pipe_buffer.offset => integer;
    length: Field<u32> = OFF_PBUF_LEN pipe_buffer.len => integer;
}}

group! { Rules RULE_OFFSETS {
    device: Field<u32> = OFF_SB_DEV super_block.s_dev => |m| {
        let device = integer(m)?;
        (device.byte_offset() != 0).then_some(device).ok_or(Problem::ZeroSentinel)
    };
    generation: Field<u32> = OFF_INODE_GEN inode.i_generation => integer;
}}

group! { Owner OWNER_OFFSETS {
    inode: Pointer = OFF_DENTRY_INODE dentry.d_inode => pointer("inode");
    uid: Field<u32> = OFF_INODE_UID inode.i_uid => id;
}}
