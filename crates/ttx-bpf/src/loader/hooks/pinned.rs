//! Reconnect the two write hooks after a daemon restart. Aya's FExit::from_pin
//! also looks up the program's BTF object by ID. That operation needs extra
//! privileges. The already loaded program has its attachment target, so the
//! kernel needs only the program FD to create the tracing link.
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Instant;

use aya::programs::ProgramError;
use aya::programs::links::{FdLink, LinkType, PinnedLink};
use aya::sys::SyscallError;
use aya_obj::btf::BtfKind;
use aya_obj::generated::{bpf_attr, bpf_cmd, bpf_link_info, bpf_prog_info, bpf_prog_type};

use super::super::{AyaBtf, FEXITS, LoadError, WRITES, link_pin, write_program};
use super::retry_busy;

pub(super) enum State {
    Missing(OwnedFd),
    Attached,
    Conflict,
}

/// A takeover has no original program FDs. Match each program to its
/// actual kernel target even when both have the same dispatcher name.
/// Keep only the two function IDs for subsequent switches.
#[derive(Default)]
pub(super) struct Targets(Option<[u32; WRITES.len()]>);

impl Targets {
    fn id(&mut self, name: &'static str) -> Result<u32, LoadError> {
        let index = WRITES
            .iter()
            .position(|&n| n == name)
            .ok_or(LoadError::MissingProgram(name))?;
        if let Some(ids) = self.0 {
            return Ok(ids[index]);
        }
        let btf = AyaBtf::from_sys_fs().map_err(LoadError::KernelBtf)?;
        let mut ids = [0; WRITES.len()];
        for (n, id) in WRITES.into_iter().zip(&mut ids) {
            let (_, func) = FEXITS
                .iter()
                .find(|(prog, _)| *prog == n)
                .ok_or(LoadError::MissingProgram(n))?;
            *id = btf
                .id_by_type_name_kind(func, BtfKind::Func)
                .map_err(LoadError::KernelBtf)?;
        }
        self.0 = Some(ids);
        Ok(ids[index])
    }

    /// Only an installed program and its own tracing link count. Leave
    /// unrelated pins alone during rollback.
    pub(super) fn state(
        &mut self,
        dir: &Path,
        name: &'static str,
        loaded: Option<&aya::Ebpf>,
    ) -> Result<State, LoadError> {
        let source = write_program(dir, name);
        match source.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::Conflict),
            Err(e) => return Err(LoadError::PinDir(source, e)),
            Ok(meta) if !meta.is_file() => return Ok(State::Conflict),
            Ok(_) => {}
        }
        let (fd, info) = open(&source).map_err(|e| LoadError::Program(name, e))?;
        if info.type_ != bpf_prog_type::BPF_PROG_TYPE_TRACING as u32 {
            return Ok(State::Conflict);
        }
        if let Some(loaded) = loaded {
            let expected = loaded
                .program(name)
                .ok_or(LoadError::MissingProgram(name))?
                .info()
                .map_err(|e| LoadError::Program(name, e))?;
            if expected.id() != info.id {
                return Ok(State::Conflict);
            }
        } else if self.id(name)? != info.attach_btf_id {
            return Ok(State::Conflict);
        }

        let path = link_pin(dir, name);
        match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::Missing(fd)),
            Err(e) => return Err(LoadError::PinDir(path, e)),
            Ok(meta) if !meta.is_file() => return Ok(State::Conflict),
            Ok(_) => {}
        }
        let link = PinnedLink::from_pin(&path)
            .map(FdLink::from)
            .and_then(|link| link.info())
            .map_err(|e| LoadError::Link(name, e))?;
        if link.link_type().ok() == Some(LinkType::Tracing) && link.program_id() == info.id {
            Ok(State::Attached)
        } else {
            Ok(State::Conflict)
        }
    }
}

fn c_path(path: &Path) -> Result<CString, SyscallError> {
    CString::new(path.as_os_str().as_bytes()).map_err(|e| SyscallError {
        call: "pin path",
        io_error: e.into(),
    })
}

/// Inspect the same FD we may later attach.
fn open(program: &Path) -> Result<(OwnedFd, bpf_prog_info), ProgramError> {
    let prog = get(program)?;
    let info = program_info(prog.as_fd())?;
    Ok((prog, info))
}

/// The object behind a pin.
fn get(path: &Path) -> Result<OwnedFd, SyscallError> {
    let source = c_path(path)?;

    // SAFETY: bpf_attr is the kernel's plain union. All unused bytes must
    // be zero, including the extension fields of each operation.
    let mut get: bpf_attr = unsafe { std::mem::zeroed() };
    get.__bindgen_anon_4.pathname = source.as_ptr() as u64;

    // SAFETY: source stays live for OBJ_GET, which returns a new FD.
    Ok(unsafe { OwnedFd::from_raw_fd(call(bpf_cmd::BPF_OBJ_GET, &mut get, "bpf_obj_get")?) })
}

/// The kernel's own record of a program: Aya's ProgramInfo exposes neither the tracing target
/// nor the runs the kernel skipped.
pub(in crate::loader) fn program_info(prog: BorrowedFd<'_>) -> Result<bpf_prog_info, ProgramError> {
    // SAFETY: a zeroed record is one whose optional output buffers and their lengths are empty.
    let mut info = unsafe { std::mem::zeroed::<bpf_prog_info>() };
    // SAFETY: a program's record is what the kernel writes for a program's descriptor.
    unsafe { object_info(prog, &mut info)? };
    Ok(info)
}

/// How often the kernel had no instance free for the return probe of a pinned link. None where it
/// does not say (before Linux 6.7).
pub(in crate::loader) fn probe_missed(pin: &Path) -> Result<Option<u64>, SyscallError> {
    let link = get(pin)?;

    // SAFETY: a zeroed record asks for no name.
    let mut info = unsafe { std::mem::zeroed::<bpf_link_info>() };
    // SAFETY: a link's record is what the kernel writes for a link's descriptor.
    let written = unsafe { object_info(link.as_fd(), &mut info)? };
    // SAFETY: the record was zeroed, and every member of its union is made of plain integers.
    let missed = unsafe {
        &info
            .__bindgen_anon_1
            .perf_event
            .__bindgen_anon_1
            .kprobe
            .missed
    };
    let end = (&raw const *missed).addr() + size_of::<u64>() - (&raw const info).addr();
    Ok((written as usize >= end).then_some(*missed))
}

/// Read the kernel's record of a BPF object, and return the bytes of it that it wrote.
///
/// # Safety
/// `T` is the zeroed record of the kind of object `fd` is.
unsafe fn object_info<T>(fd: BorrowedFd<'_>, info: &mut T) -> Result<u32, SyscallError> {
    // SAFETY: bpf_attr is a plain union whose unused bytes must be zero.
    let mut query = unsafe { std::mem::zeroed::<bpf_attr>() };
    query.info.bpf_fd = fd.as_raw_fd() as u32;
    query.info.info_len = size_of::<T>() as u32;
    query.info.info = (&raw mut *info) as u64;

    // SAFETY: the kernel writes at most the advertised size, with exclusive
    // access to info throughout this synchronous call.
    unsafe {
        call(
            bpf_cmd::BPF_OBJ_GET_INFO_BY_FD,
            &mut query,
            "bpf_obj_get_info_by_fd",
        )?;
        Ok(query.info.info_len)
    }
}

pub(super) fn reconnect(prog: OwnedFd, link: &Path, deadline: Instant) -> Result<(), ProgramError> {
    let target = c_path(link)?;
    let attached = retry_busy(deadline, || {
        // SAFETY: zero sets the tracepoint name to NULL for a typed exit.
        let mut open: bpf_attr = unsafe { std::mem::zeroed() };
        open.raw_tracepoint.prog_fd = prog.as_raw_fd() as u32;

        // SAFETY: prog remains open. Success returns a new link FD.
        Ok(unsafe {
            OwnedFd::from_raw_fd(call(
                bpf_cmd::BPF_RAW_TRACEPOINT_OPEN,
                &mut open,
                "bpf_raw_tracepoint_open",
            )?)
        })
    })?;

    // SAFETY: zero initializes the kernel union including all flags.
    let mut pin: bpf_attr = unsafe { std::mem::zeroed() };
    pin.__bindgen_anon_4.pathname = target.as_ptr() as u64;
    pin.__bindgen_anon_4.bpf_fd = attached.as_raw_fd() as u32;

    // SAFETY: target and attached remain valid through OBJ_PIN. On error
    // dropping the only link FD detaches this attempt.
    unsafe { call(bpf_cmd::BPF_OBJ_PIN, &mut pin, "bpf_obj_pin")? };
    Ok(())
}

/// The attributes must match the command and all referenced memory must
/// remain valid through the syscall.
unsafe fn call(cmd: bpf_cmd, attr: &mut bpf_attr, name: &'static str) -> Result<i32, SyscallError> {
    // SAFETY: callers supply the generated kernel layout, with valid
    // buffers for this command.
    let result = unsafe { libc::syscall(libc::SYS_bpf, cmd as u32, attr, size_of::<bpf_attr>()) };
    if result < 0 {
        return Err(SyscallError {
            call: name,
            io_error: io::Error::last_os_error(),
        });
    }
    Ok(result as i32)
}
