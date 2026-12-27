//! Reconnect the two write hooks after a daemon restart. Aya's FExit::from_pin
//! also looks up the program's BTF object by ID. That operation needs extra
//! privileges. The already loaded program has its attachment target, so the
//! kernel needs only the program FD to create the tracing link.
use std::io;
use std::path::Path;
use std::sync::OnceLock;

use aya_obj::btf::BtfKind;
pub(super) use rsl_ebpf::inspect::State;
use rsl_ebpf::inspect::{Expected, TracingProgram};

use super::super::{AyaBtf, FEXITS, LoadError, WRITES, link_pin, write_program};

/// A takeover has no original program FDs. Match each program to its
/// actual kernel target even when both have the same dispatcher name.
/// Keep only the two function IDs for subsequent switches.
#[derive(Default)]
pub(super) struct Targets(OnceLock<[u32; WRITES.len()]>);

impl Targets {
    fn id(&self, name: &'static str) -> Result<u32, LoadError> {
        let index = WRITES
            .iter()
            .position(|&n| n == name)
            .ok_or(LoadError::MissingProgram(name))?;
        if let Some(ids) = self.0.get() {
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
        Ok(self.0.get_or_init(|| ids)[index])
    }

    /// Only an installed program and its own tracing link count. Leave
    /// unrelated pins alone during rollback.
    pub(super) fn state(
        &self,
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
        let expected = if let Some(loaded) = loaded {
            let info = loaded
                .program(name)
                .ok_or(LoadError::MissingProgram(name))?
                .info()
                .map_err(|e| LoadError::Program(name, e))?;
            Expected::Program(info.id())
        } else {
            Expected::Target(self.id(name)?)
        };
        let Some(program) =
            TracingProgram::open(&source, expected).map_err(|e| LoadError::Program(name, e))?
        else {
            return Ok(State::Conflict);
        };
        program
            .state(&link_pin(dir, name))
            .map_err(|e| LoadError::Link(name, e))
    }
}
