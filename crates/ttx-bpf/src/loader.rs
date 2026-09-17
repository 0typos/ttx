//! Load the observed-capture eBPF object, attach the validated hook set, and
//! expose the ring buffers and counters.
//!
//! The offsets the programs read from `tty_struct` and `tty_driver` are
//! resolved here from BTF and patched into the object's read-only globals
//! before load ([`crate::btf`]). The programs and maps are kept alive by the
//! returned [`Capture`]; dropping it detaches everything.

use aya::maps::{MapData, PerCpuArray, RingBuf};
use aya::programs::{FEntry, FExit, TracePoint};
use aya::{Btf as AyaBtf, Ebpf, EbpfLoader};

use crate::btf::{Btf, BtfError};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("resolving kernel struct offsets from BTF")]
    Btf(#[from] BtfError),
    #[error("reading kernel BTF for the loader")]
    KernelBtf(#[source] aya::BtfError),
    #[error("loading the eBPF object")]
    Ebpf(#[from] aya::EbpfError),
    #[error("program {0} missing from the object")]
    MissingProgram(&'static str),
    #[error("program {0}")]
    Program(&'static str, #[source] aya::programs::ProgramError),
    #[error("map {0} missing from the object")]
    MissingMap(&'static str),
    #[error("map {0}")]
    Map(&'static str, #[source] aya::maps::MapError),
}

/// Read-only globals in the eBPF object and the kernel struct member whose
/// byte offset each one carries: `(global, struct, member)`.
pub const OFFSETS: [(&str, &str, &str); 11] = [
    ("OFF_TTY_INDEX", "tty_struct", "index"),
    ("OFF_TTY_DRIVER", "tty_struct", "driver"),
    ("OFF_DRV_SUBTYPE", "tty_driver", "subtype"),
    ("OFF_TASK_REAL_PARENT", "task_struct", "real_parent"),
    ("OFF_TASK_TGID", "task_struct", "tgid"),
    ("OFF_TASK_SIGNAL", "task_struct", "signal"),
    ("OFF_TASK_EXIT_CODE", "task_struct", "exit_code"),
    ("OFF_SIG_PIDS", "signal_struct", "pids"),
    ("OFF_SIG_TTY", "signal_struct", "tty"),
    ("OFF_PID_NUMBERS", "pid", "numbers"),
    ("OFF_UPID_NR", "upid", "nr"),
];

const TRACEPOINTS: [(&str, &str, &str); 2] = [
    ("on_exec", "sched", "sched_process_exec"),
    ("on_exit", "sched", "sched_process_exit"),
];
const FENTRIES: [(&str, &str); 3] = [
    ("on_ksys_write", "ksys_write"),
    ("on_do_writev", "do_writev"),
    ("on_pty_write", "pty_write"),
];
const FEXITS: [(&str, &str); 3] = [
    ("on_ksys_write_ret", "ksys_write"),
    ("on_do_writev_ret", "do_writev"),
    ("on_jobctrl", "tty_jobctrl_ioctl"),
];

/// A running capture: the loaded programs plus the drained maps.
pub struct Capture {
    // Keeps the programs and links attached; dropping it detaches them.
    _ebpf: Ebpf,
    bytes: RingBuf<MapData>,
    meta: RingBuf<MapData>,
    stats: PerCpuArray<MapData, u64>,
}

impl Capture {
    /// Loads `object`, patches the BTF-resolved offsets, attaches every hook,
    /// and takes the ring buffers and counters. `object` is the compiled
    /// eBPF ELF (a binary includes it with `aya::include_bytes_aligned!`).
    pub fn load(object: &[u8]) -> Result<Capture, LoadError> {
        let resolver = Btf::from_sys_fs()?;
        let mut offsets = [0u32; OFFSETS.len()];
        for (slot, (_, st, member)) in offsets.iter_mut().zip(OFFSETS) {
            *slot = resolver.member_offset(st, member)?;
        }

        let kbtf = AyaBtf::from_sys_fs().map_err(LoadError::KernelBtf)?;
        let mut loader = EbpfLoader::new();
        loader.btf(Some(&kbtf));
        for ((global, _, _), off) in OFFSETS.iter().zip(&offsets) {
            loader.override_global(global, off, true);
        }
        let mut ebpf = loader.load(object)?;

        for (prog, category, name) in TRACEPOINTS {
            let tp: &mut TracePoint = program(&mut ebpf, prog)?;
            tp.load().map_err(|e| LoadError::Program(prog, e))?;
            tp.attach(category, name)
                .map_err(|e| LoadError::Program(prog, e))?;
        }
        for (prog, func) in FENTRIES {
            let f: &mut FEntry = program(&mut ebpf, prog)?;
            f.load(func, &kbtf)
                .map_err(|e| LoadError::Program(prog, e))?;
            f.attach().map_err(|e| LoadError::Program(prog, e))?;
        }
        for (prog, func) in FEXITS {
            let f: &mut FExit = program(&mut ebpf, prog)?;
            f.load(func, &kbtf)
                .map_err(|e| LoadError::Program(prog, e))?;
            f.attach().map_err(|e| LoadError::Program(prog, e))?;
        }

        let bytes = ring(&mut ebpf, "BYTES")?;
        let meta = ring(&mut ebpf, "META")?;
        let stats = PerCpuArray::try_from(take_map(&mut ebpf, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;

        Ok(Capture {
            _ebpf: ebpf,
            bytes,
            meta,
            stats,
        })
    }

    /// The byte-event ring (pty_write output and input).
    pub fn bytes(&mut self) -> &mut RingBuf<MapData> {
        &mut self.bytes
    }

    /// The meta-event ring (exec, exit, handoff).
    pub fn meta(&mut self) -> &mut RingBuf<MapData> {
        &mut self.meta
    }

    /// Sum of a kernel counter across CPUs. Index one of the `STAT_*` values
    /// from [`ttx_bpf_event`].
    pub fn stat(&self, index: u32) -> Result<u64, aya::maps::MapError> {
        Ok(self.stats.get(&index, 0)?.iter().sum())
    }
}

/// Take a program by name and coerce it to its concrete type.
fn program<'a, T>(ebpf: &'a mut Ebpf, name: &'static str) -> Result<&'a mut T, LoadError>
where
    &'a mut T: TryFrom<&'a mut aya::programs::Program, Error = aya::programs::ProgramError>,
{
    let prog = ebpf
        .program_mut(name)
        .ok_or(LoadError::MissingProgram(name))?;
    prog.try_into().map_err(|e| LoadError::Program(name, e))
}

fn take_map(ebpf: &mut Ebpf, name: &'static str) -> Result<aya::maps::Map, LoadError> {
    ebpf.take_map(name).ok_or(LoadError::MissingMap(name))
}

fn ring(ebpf: &mut Ebpf, name: &'static str) -> Result<RingBuf<MapData>, LoadError> {
    RingBuf::try_from(take_map(ebpf, name)?).map_err(|e| LoadError::Map(name, e))
}
