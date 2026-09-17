//! Load the observed-capture eBPF object, attach the validated hook set, and
//! expose the ring buffers and counters.
//!
//! The offsets the programs read from kernel structs are resolved here from
//! BTF and patched into the object's read-only globals before load
//! ([`crate::btf`]). Two ways to get a [`Capture`]:
//!
//! - [`Capture::attach`] loads and attaches fresh. With a pin directory on
//!   bpffs it pins every map and link there, so the programs and rings
//!   outlive the process (E3): a daemon restart loses nothing the ring held.
//! - [`Capture::open`] takes over a pinned set without loading anything.
//!
//! [`Capture::unload`] removes the pins, which detaches the programs once
//! no process holds them. [`object_id`] fingerprints an object so a restart
//! can tell whether the pinned programs came from the same build.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use aya::maps::{Map, MapData, PerCpuArray, RingBuf};
use aya::programs::links::FdLink;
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
    #[error("pinning {0}")]
    Pin(PathBuf, #[source] aya::pin::PinError),
    #[error("link for program {0}")]
    Link(&'static str, #[source] aya::programs::links::LinkError),
    #[error("pin directory {0}")]
    PinDir(PathBuf, #[source] io::Error),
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
const FENTRIES: [(&str, &str); 4] = [
    ("on_ksys_write", "ksys_write"),
    ("on_do_writev", "do_writev"),
    ("on_pty_write", "pty_write"),
    ("on_release", "release_tty"),
];
const FEXITS: [(&str, &str); 3] = [
    ("on_ksys_write_ret", "ksys_write"),
    ("on_do_writev_ret", "do_writev"),
    ("on_jobctrl", "tty_jobctrl_ioctl"),
];
const MAPS: [&str; 4] = ["BYTES", "META", "STATS", "FDS"];
const OBJECT_ID_FILE: &str = "object-id";

/// Every program name, for link pins.
fn programs() -> impl Iterator<Item = &'static str> {
    TRACEPOINTS
        .iter()
        .map(|(p, _, _)| *p)
        .chain(FENTRIES.iter().map(|(p, _)| *p))
        .chain(FEXITS.iter().map(|(p, _)| *p))
}

fn link_pin(dir: &Path, prog: &str) -> PathBuf {
    dir.join(format!("link-{prog}"))
}

/// FNV-1a fingerprint of an object, stored in the pin directory so a
/// restart can tell whether the pinned programs came from this build.
pub fn object_id(object: &[u8]) -> u64 {
    object.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A running capture: the loaded programs plus the drained maps.
pub struct Capture {
    /// Held only when this process loaded the object; pinned sets need no
    /// owner.
    _ebpf: Option<Ebpf>,
    bytes: RingBuf<MapData>,
    meta: RingBuf<MapData>,
    stats: PerCpuArray<MapData, u64>,
}

impl Capture {
    /// Loads `object`, patches the BTF-resolved offsets, attaches every
    /// hook, and takes the ring buffers and counters. With `pins`, every map
    /// and link is pinned under that bpffs directory (created if needed) and
    /// the object's [`object_id`] is recorded there; maps already pinned
    /// there are reused rather than recreated. `object` is the compiled eBPF
    /// ELF (`ttx-bpf-object` embeds it).
    pub fn attach(object: &[u8], pins: Option<&Path>) -> Result<Capture, LoadError> {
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
        if let Some(dir) = pins {
            fs::create_dir_all(dir).map_err(|e| LoadError::PinDir(dir.to_path_buf(), e))?;
            for name in MAPS {
                loader.map_pin_path(name, dir.join(name));
            }
        }
        let mut ebpf = loader.load(object)?;

        for (prog, category, name) in TRACEPOINTS {
            let tp: &mut TracePoint = program(&mut ebpf, prog)?;
            tp.load().map_err(|e| LoadError::Program(prog, e))?;
            let id = tp
                .attach(category, name)
                .map_err(|e| LoadError::Program(prog, e))?;
            if let Some(dir) = pins {
                let link: FdLink = tp
                    .take_link(id)
                    .map_err(|e| LoadError::Program(prog, e))?
                    .try_into()
                    .map_err(|e| LoadError::Link(prog, e))?;
                pin_link(link, &link_pin(dir, prog))?;
            }
        }
        for (prog, func) in FENTRIES {
            let f: &mut FEntry = program(&mut ebpf, prog)?;
            f.load(func, &kbtf)
                .map_err(|e| LoadError::Program(prog, e))?;
            let id = f.attach().map_err(|e| LoadError::Program(prog, e))?;
            if let Some(dir) = pins {
                let link: FdLink = f
                    .take_link(id)
                    .map_err(|e| LoadError::Program(prog, e))?
                    .into();
                pin_link(link, &link_pin(dir, prog))?;
            }
        }
        for (prog, func) in FEXITS {
            let f: &mut FExit = program(&mut ebpf, prog)?;
            f.load(func, &kbtf)
                .map_err(|e| LoadError::Program(prog, e))?;
            let id = f.attach().map_err(|e| LoadError::Program(prog, e))?;
            if let Some(dir) = pins {
                let link: FdLink = f
                    .take_link(id)
                    .map_err(|e| LoadError::Program(prog, e))?
                    .into();
                pin_link(link, &link_pin(dir, prog))?;
            }
        }
        if let Some(dir) = pins {
            let path = dir.join(OBJECT_ID_FILE);
            fs::write(&path, object_id(object).to_string())
                .map_err(|e| LoadError::PinDir(path, e))?;
        }

        let bytes = ring(&mut ebpf, "BYTES")?;
        let meta = ring(&mut ebpf, "META")?;
        let stats = PerCpuArray::try_from(take_map(&mut ebpf, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;

        Ok(Capture {
            _ebpf: Some(ebpf),
            bytes,
            meta,
            stats,
        })
    }

    /// Takes over the maps of a set pinned by [`attach`](Self::attach). The
    /// programs stay attached through their pinned links; nothing is loaded.
    pub fn open(pins: &Path) -> Result<Capture, LoadError> {
        let bytes = pinned_ring(pins, "BYTES")?;
        let meta = pinned_ring(pins, "META")?;
        let stats = PerCpuArray::try_from(pinned_map(pins, "STATS")?)
            .map_err(|e| LoadError::Map("STATS", e))?;
        Ok(Capture {
            _ebpf: None,
            bytes,
            meta,
            stats,
        })
    }

    /// The [`object_id`] recorded by the `attach` that pinned `pins`, if
    /// the set is complete (every map and link present).
    pub fn pinned_object_id(pins: &Path) -> Option<u64> {
        let complete = MAPS.iter().all(|m| pins.join(m).exists())
            && programs().all(|p| link_pin(pins, p).exists());
        if !complete {
            return None;
        }
        fs::read_to_string(pins.join(OBJECT_ID_FILE))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// Removes every pin under `pins`, detaching the programs once no
    /// process holds them. Missing pins are not an error, so a partial set
    /// from an interrupted `attach` is cleaned the same way.
    pub fn unload(pins: &Path) -> Result<(), LoadError> {
        let mut paths: Vec<PathBuf> = MAPS.iter().map(|m| pins.join(m)).collect();
        paths.extend(programs().map(|p| link_pin(pins, p)));
        paths.push(pins.join(OBJECT_ID_FILE));
        for path in paths {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(LoadError::PinDir(path, e)),
            }
        }
        Ok(())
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

fn pin_link(link: FdLink, path: &Path) -> Result<(), LoadError> {
    link.pin(path)
        .map(|_| ())
        .map_err(|e| LoadError::Pin(path.to_path_buf(), e))
}

fn pinned_map(pins: &Path, name: &'static str) -> Result<Map, LoadError> {
    let data = MapData::from_pin(pins.join(name)).map_err(|e| LoadError::Map(name, e))?;
    Ok(match name {
        "STATS" => Map::PerCpuArray(data),
        _ => Map::RingBuf(data),
    })
}

fn pinned_ring(pins: &Path, name: &'static str) -> Result<RingBuf<MapData>, LoadError> {
    RingBuf::try_from(pinned_map(pins, name)?).map_err(|e| LoadError::Map(name, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_id_distinguishes_objects_and_is_stable() {
        assert_eq!(object_id(b"abc"), object_id(b"abc"));
        assert_ne!(object_id(b"abc"), object_id(b"abd"));
        assert_ne!(object_id(b""), object_id(b"\0"));
    }

    #[test]
    fn an_incomplete_pin_set_has_no_object_id_and_unloads_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(Capture::pinned_object_id(dir.path()), None);
        fs::write(dir.path().join("BYTES"), b"").expect("touch");
        fs::write(dir.path().join(OBJECT_ID_FILE), b"42").expect("write id");
        assert_eq!(Capture::pinned_object_id(dir.path()), None);
        Capture::unload(dir.path()).expect("unload");
        assert!(!dir.path().join("BYTES").exists());
        assert!(!dir.path().join(OBJECT_ID_FILE).exists());
    }

    #[test]
    fn a_complete_pin_set_reports_its_object_id() {
        let dir = tempfile::tempdir().expect("tempdir");
        for m in MAPS {
            fs::write(dir.path().join(m), b"").expect("touch map");
        }
        for p in programs() {
            fs::write(link_pin(dir.path(), p), b"").expect("touch link");
        }
        fs::write(dir.path().join(OBJECT_ID_FILE), b"42\n").expect("write id");
        assert_eq!(Capture::pinned_object_id(dir.path()), Some(42));
    }
}
