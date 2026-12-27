//! The program stays loaded for the daemon's lifetime. Its link controls
//! whether it runs. Unpinned links live here, pinned links live in bpffs.
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use aya::Ebpf;
use aya::programs::{KProbe, ProbeKind};
use rsl_ebpf::inspect::Observer;
use rsl_ebpf::program::{Hook, Link, attach_probe, attach_tracing};

mod pinned;

use super::{
    AyaBtf, LoadError, WRITES, WRITES_AGAIN, link_pin, live, pin_link, program, unload_if_loaded,
    write_program,
};

pub(super) struct Links {
    pins: Option<PathBuf>,
    targets: pinned::Targets,
    // An entry means attached. Only unpinned links need an owned FD.
    // The write pins are managed independently across daemon takeovers.
    active: BTreeMap<&'static str, Option<Link>>,
}

impl Links {
    pub(super) fn new(pins: Option<&Path>) -> Self {
        Self {
            pins: pins.map(Path::to_path_buf),
            targets: pinned::Targets::default(),
            active: BTreeMap::new(),
        }
    }

    pub(super) fn load(
        &mut self,
        ebpf: &mut Ebpf,
        name: &'static str,
        hook: Hook<'_>,
    ) -> Result<(), LoadError> {
        let program = program(ebpf, name)?;
        hook.load(program)
            .map_err(|e| LoadError::Program(name, e))?;
        if let Some(dir) = &self.pins
            && WRITES.contains(&name)
        {
            let path = write_program(dir, name);
            program.pin(&path).map_err(|e| LoadError::Pin(path, e))?;
        }
        let link = hook
            .attach(program)
            .map_err(|e| LoadError::Program(name, e))?;
        self.keep(name, link)
    }

    pub(super) fn load_entry(
        &mut self,
        ebpf: &mut Ebpf,
        btf: &AyaBtf,
        (name, func): (&'static str, &str),
    ) -> Result<(), LoadError> {
        self.load(ebpf, name, Hook::FEntry(func, btf))
    }

    pub(super) fn load_exit(
        &mut self,
        ebpf: &mut Ebpf,
        btf: &AyaBtf,
        (name, func): (&'static str, &str),
    ) -> Result<(), LoadError> {
        self.load(ebpf, name, Hook::FExit(func, btf))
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
        let probe = program(ebpf, name)?;
        Hook::KRetProbe(hook.1)
            .load(probe)
            .map_err(|e| LoadError::Program(name, e))?;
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
                let link = attach_probe(&mut probe, func)
                    .map_err(|e| LoadError::Program(name, e))?
                    .into_fd()
                    .map_err(|e| LoadError::Link(name, e))?;
                pin_link(link, &pin)
            }
            (None, Some(ebpf)) if !self.attached(name) => {
                let probe = program(ebpf, name)?;
                if probe.fd().is_ok() {
                    let link = Hook::KRetProbe(func)
                        .attach(probe)
                        .map_err(|e| LoadError::Program(name, e))?;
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

    /// Keep counters for a detached write program without keeping a link
    /// alive. Use the same target check and cache as a later reattachment.
    pub(super) fn retained_write(
        &self,
        dir: &Path,
        name: &'static str,
    ) -> Result<Observer, LoadError> {
        if WRITES.contains(&name) {
            return match self.targets.state(dir, name, None)? {
                pinned::State::Missing(program) => Ok(program.into()),
                _ => Err(LoadError::Link(
                    name,
                    aya::programs::links::LinkError::InvalidLink,
                )),
            };
        }
        if !WRITES_AGAIN.iter().any(|&(probe, _)| probe == name) || live::installed(dir) {
            return Err(LoadError::MissingProgram(name));
        }
        let probe = KProbe::from_pin(write_program(dir, name), ProbeKind::Return)
            .map_err(|e| LoadError::Program(name, e))?;
        probe
            .fd()
            .and_then(Observer::new)
            .map_err(|e| LoadError::Program(name, e))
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
        let link = attach_tracing(program(ebpf, name)?, deadline)
            .map_err(|e| LoadError::Program(name, e))?;
        self.keep(name, Link::Fd(link))
    }

    fn keep(&mut self, name: &'static str, link: Link) -> Result<(), LoadError> {
        if let Some(dir) = &self.pins {
            let link = link.into_fd().map_err(|e| LoadError::Link(name, e))?;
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
                            program
                                .reconnect(&path, deadline)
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

fn unlink(path: &Path) -> Result<(), LoadError> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(LoadError::PinDir(path.to_path_buf(), e))
        }
        _ => Ok(()),
    }
}
