//! The program stays loaded for the daemon's lifetime. Its link controls
//! whether it runs. Unpinned links live here, pinned links live in bpffs.
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aya::Ebpf;
use aya::programs::links::FdLink;
use aya::programs::{BtfTracePoint, FEntry, FExit, KProbe, ProbeKind, Program, ProgramError};

mod pinned;

pub(super) use pinned::{probe_missed, program_info};

use super::{
    AyaBtf, LoadError, WRITES, WRITES_AGAIN, link_pin, live, pin_link, program, unload_if_loaded,
    write_program,
};

pub(super) struct Links {
    pins: Option<PathBuf>,
    targets: pinned::Targets,
    // An entry means attached. Only unpinned links need an owned FD.
    // The write pins are managed independently across daemon takeovers.
    active: BTreeMap<&'static str, Option<FdLink>>,
}

impl Links {
    pub(super) fn new(pins: Option<&Path>) -> Self {
        Self {
            pins: pins.map(Path::to_path_buf),
            targets: pinned::Targets::default(),
            active: BTreeMap::new(),
        }
    }

    pub(super) fn load_entry(
        &mut self,
        ebpf: &mut Ebpf,
        btf: &AyaBtf,
        (name, func): (&'static str, &str),
    ) -> Result<(), LoadError> {
        let f: &mut FEntry = program(ebpf, name)?;
        f.load(func, btf).map_err(|e| LoadError::Program(name, e))?;
        self.attach(ebpf, name, Instant::now())
    }

    pub(super) fn load_exit(
        &mut self,
        ebpf: &mut Ebpf,
        btf: &AyaBtf,
        (name, func): (&'static str, &str),
    ) -> Result<(), LoadError> {
        let f: &mut FExit = program(ebpf, name)?;
        f.load(func, btf).map_err(|e| LoadError::Program(name, e))?;
        if let Some(dir) = &self.pins
            && WRITES.contains(&name)
        {
            let path = write_program(dir, name);
            f.pin(&path).map_err(|e| LoadError::Pin(path, e))?;
        }
        self.attach(ebpf, name, Instant::now())
    }

    pub(super) fn load_tracepoint(
        &mut self,
        ebpf: &mut Ebpf,
        btf: &AyaBtf,
        (name, event): (&'static str, &str),
    ) -> Result<(), LoadError> {
        let tp: &mut BtfTracePoint = program(ebpf, name)?;
        tp.load(event, btf)
            .map_err(|e| LoadError::Program(name, e))?;
        self.attach(ebpf, name, Instant::now())
    }

    /// Load and attach the second program at each write. Best effort: without one, the writes the
    /// kernel skips the first at are lost, and [`super::Coverage`] counts them.
    pub(super) fn load_writes_again(&mut self, ebpf: &mut Ebpf) {
        for hook in WRITES_AGAIN {
            if let Err(e) = self.load_write_again(ebpf, hook) {
                eprintln!("ttxd: no second hook at {}: {e}", hook.1);
            }
        }
    }

    fn load_write_again(
        &mut self,
        ebpf: &mut Ebpf,
        hook @ (name, _): (&'static str, &str),
    ) -> Result<(), LoadError> {
        let probe: &mut KProbe = program(ebpf, name)?;
        probe.load().map_err(|e| LoadError::Program(name, e))?;
        let pin = self.pins.as_deref().map(|dir| write_program(dir, name));
        if let Some(path) = &pin {
            probe
                .pin(path)
                .map_err(|e| LoadError::Pin(path.clone(), e))?;
        }
        let attached = self.probe_write(Some(ebpf), hook);
        if attached.is_err() {
            // Without its pin and unloaded, it is not attached again, or counted on.
            if let Some(path) = &pin {
                unlink(path)?;
            }
            unload_if_loaded(ebpf, name)?;
        }
        attached
    }

    /// Attach a write's second program, if this set has it. A return probe can be attached beside
    /// one that is still being retired: the write that both see is taken once.
    fn probe_write(
        &mut self,
        ebpf: Option<&mut Ebpf>,
        (name, func): (&'static str, &str),
    ) -> Result<(), LoadError> {
        match (&self.pins, ebpf) {
            (Some(dir), _) => {
                let (path, pin) = (write_program(dir, name), link_pin(dir, name));
                if live::installed(dir) || !path.exists() || pin.exists() {
                    return Ok(());
                }
                let mut probe = KProbe::from_pin(path, ProbeKind::Return)
                    .map_err(|e| LoadError::Program(name, e))?;
                pin_link(return_probe(&mut probe, name, func)?, &pin)
            }
            (None, Some(ebpf)) if !self.attached(name) => {
                let probe: &mut KProbe = program(ebpf, name)?;
                if probe.fd().is_ok() {
                    let link = return_probe(probe, name, func)?;
                    self.active.insert(name, Some(link));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Where the links are pinned, if they are.
    pub(super) fn pins(&self) -> Option<&Path> {
        self.pins.as_deref()
    }

    pub(super) fn attached(&self, name: &str) -> bool {
        self.active.contains_key(name)
    }

    pub(super) fn attach(
        &mut self,
        ebpf: &mut Ebpf,
        name: &'static str,
        deadline: Instant,
    ) -> Result<(), LoadError> {
        if self.attached(name) {
            return Ok(());
        }
        let link: FdLink = match ebpf.program_mut(name) {
            Some(Program::FEntry(f)) => retry_busy(deadline, || f.attach())
                .and_then(|id| f.take_link(id))
                .map(Into::into),
            Some(Program::FExit(f)) => retry_busy(deadline, || f.attach())
                .and_then(|id| f.take_link(id))
                .map(Into::into),
            Some(Program::BtfTracePoint(tp)) => retry_busy(deadline, || tp.attach())
                .and_then(|id| tp.take_link(id))
                .map(Into::into),
            _ => return Err(LoadError::MissingProgram(name)),
        }
        .map_err(|e| LoadError::Program(name, e))?;
        if let Some(dir) = &self.pins {
            pin_link(link, &link_pin(dir, name))?;
            if !WRITES.contains(&name) {
                self.active.insert(name, None);
            }
        } else {
            self.active.insert(name, Some(link));
        }
        Ok(())
    }

    pub(super) fn detach(&mut self, name: &'static str) -> Result<(), LoadError> {
        if self.attached(name) {
            if let Some(dir) = &self.pins {
                unlink(&link_pin(dir, name))?;
            }
            self.active.remove(name);
        }
        Ok(())
    }

    pub(super) fn writes(
        &mut self,
        mut ebpf: Option<&mut Ebpf>,
        enable: bool,
        deadline: Instant,
    ) -> Result<(), LoadError> {
        for name in WRITES {
            if let Some(dir) = &self.pins {
                let path = link_pin(dir, name);
                if !enable
                    && !path
                        .try_exists()
                        .map_err(|e| LoadError::PinDir(path.clone(), e))?
                {
                    continue;
                }
                match (enable, self.targets.state(dir, name, ebpf.as_deref())?) {
                    (false, pinned::State::Attached) => unlink(&path)?,
                    (true, pinned::State::Missing(program)) => {
                        if let Some(ebpf) = ebpf.as_deref_mut() {
                            self.attach(ebpf, name, deadline)?;
                        } else {
                            pinned::reconnect(program, &path, deadline)
                                .map_err(|e| LoadError::Program(name, e))?;
                        }
                    }
                    (true, pinned::State::Conflict) => {
                        return Err(LoadError::Link(
                            name,
                            aya::programs::links::LinkError::InvalidLink,
                        ));
                    }
                    _ => {}
                }
            } else if !enable {
                self.detach(name)?;
            } else if let Some(ebpf) = ebpf.as_deref_mut() {
                self.attach(ebpf, name, deadline)?;
            }
        }
        for hook @ (name, func) in WRITES_AGAIN {
            if enable {
                if let Err(e) = self.probe_write(ebpf.as_deref_mut(), hook) {
                    eprintln!("ttxd: no second hook at {func}: {e}");
                }
            } else if let Some(dir) = &self.pins {
                if !live::installed(dir) {
                    unlink(&link_pin(dir, name))?;
                }
            } else {
                self.detach(name)?;
            }
        }
        Ok(())
    }
}

/// Attach at a kernel function's return, by a link that can be pinned (Linux 5.15).
fn return_probe(probe: &mut KProbe, name: &'static str, func: &str) -> Result<FdLink, LoadError> {
    probe
        .attach(func, 0)
        .and_then(|id| probe.take_link(id))
        .map_err(|e| LoadError::Program(name, e))?
        .try_into()
        .map_err(|e| LoadError::Link(name, e))
}

fn unlink(path: &Path) -> Result<(), LoadError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(LoadError::PinDir(path.to_path_buf(), e))
        }
        _ => Ok(()),
    }
}

/// The old link can outlive its pin briefly. Only retry that syscall
/// error, sharing one wait budget across the level change.
fn retry_busy<T>(
    deadline: Instant,
    mut attach: impl FnMut() -> Result<T, ProgramError>,
) -> Result<T, ProgramError> {
    let mut delay = Duration::from_millis(1);
    loop {
        match attach() {
            Err(ProgramError::SyscallError(e))
                if e.io_error.kind() == io::ErrorKind::ResourceBusy =>
            {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(ProgramError::SyscallError(e));
                }
                std::thread::sleep(delay.min(left));
                delay = (delay * 2).min(Duration::from_millis(8));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_retiring_link_can_delay_attachment() {
        let failed = |kind| {
            Err(ProgramError::SyscallError(aya::sys::SyscallError {
                call: "bpf_raw_tracepoint_open",
                io_error: io::Error::from(kind),
            }))
        };
        let busy = io::ErrorKind::ResourceBusy;
        let later = Instant::now() + Duration::from_secs(5);
        let mut transient = [failed(busy), Ok(7)].into_iter();
        assert_eq!(retry_busy(later, || transient.next().unwrap()).unwrap(), 7);
        for (deadline, kind) in [
            (Instant::now(), busy),
            (later, io::ErrorKind::PermissionDenied),
        ] {
            let mut permanent = [failed(kind)].into_iter();
            assert!(matches!(
                retry_busy(deadline, || permanent.next().unwrap()),
                Err(ProgramError::SyscallError(e)) if e.io_error.kind() == kind
            ));
        }
    }
}
