//! What the attached hooks leave out without a trace in the recordings, for `ttx status`.
use std::os::fd::AsFd;
use std::path::Path;

use aya::Ebpf;
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{ProgramError, ProgramFd, loaded_programs};

use super::hooks::program_info;
use super::{LoadError, SPLICE_HOOKS, TRACEPOINTS, WRITES, link_pin};

/// Read by the server beside the capture loop: it holds descriptors of its own.
pub struct Coverage {
    /// Every attached program whose skip loses something that nothing else counts or makes up
    /// for.
    programs: Vec<ProgramFd>,

    splices: bool,
}

impl Coverage {
    /// The programs this process loaded and attached.
    pub(super) fn loaded(
        ebpf: &Ebpf,
        spliced: &[(&'static str, &'static str)],
    ) -> Result<Self, LoadError> {
        let programs = uncounted()
            .chain(spliced.iter().flat_map(|&(entry, exit)| [entry, exit]))
            .map(|name| {
                ebpf.program(name)
                    .ok_or(LoadError::MissingProgram(name))?
                    .fd()
                    .and_then(|fd| Ok(fd.try_clone()?))
                    .map_err(|e| LoadError::Program(name, e))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            programs,
            splices: !spliced.is_empty(),
        })
    }

    /// The programs an earlier daemon left attached: those behind their pinned links.
    pub(super) fn pinned(dir: &Path) -> Result<Self, LoadError> {
        let splices = SPLICE_HOOKS
            .iter()
            .flat_map(|&(entry, exit, _)| [entry, exit]);
        let mut splices = splices
            .filter(|name| link_pin(dir, name).exists())
            .peekable();
        let kept = splices.peek().is_some();
        let ids = uncounted()
            .filter(|name| link_pin(dir, name).exists())
            .chain(splices)
            .map(|name| {
                PinnedLink::from_pin(link_pin(dir, name))
                    .map(FdLink::from)
                    .and_then(|link| link.info())
                    .map(|info| info.program_id())
                    .map_err(|e| LoadError::Link(name, e))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let programs = loaded_programs()
            .filter_map(Result::ok)
            .filter(|info| ids.contains(&info.id()))
            .map(|info| info.fd())
            .collect::<Result<_, _>>()
            .map_err(|e| LoadError::Program("behind a pinned link", e))?;
        Ok(Self {
            programs,
            splices: kept,
        })
    }

    /// Whether what commands splice, `sendfile` or `copy_file_range` is recorded.
    pub fn splices(&self) -> bool {
        self.splices
    }

    /// How often the kernel skipped one of the programs since it was loaded.
    pub fn skipped(&self) -> Result<u64, ProgramError> {
        self.programs.iter().try_fold(0, |sum: u64, program| {
            Ok(sum.saturating_add(program_info(program.as_fd())?.recursion_misses))
        })
    }
}

/// Command starts and ends, and writes without a terminal. Terminal writes, process making and
/// the marks at an exec have a second program or a counter.
fn uncounted() -> impl Iterator<Item = &'static str> {
    TRACEPOINTS.iter().map(|&(name, _, _)| name).chain(WRITES)
}
