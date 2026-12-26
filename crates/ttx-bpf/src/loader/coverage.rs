//! What the attached hooks leave out without a trace in the recordings, for `ttx status`.
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use aya::Ebpf;
use aya::programs::links::{FdLink, PinnedLink};
use aya::programs::{ProgramError, ProgramFd, loaded_programs};

use super::hooks::{probe_missed, program_info};
use super::{
    LIFETIMES_AGAIN, LoadError, SPLICE_HOOKS, TRACEPOINTS, WRITES, WRITES_AGAIN, link_pin, live,
};

/// Read by the server beside the capture loop: it holds descriptors of its own.
pub struct Coverage {
    /// Every hook whose skip loses something that nothing else counts or makes up for.
    hooks: Vec<Hook>,

    splices: bool,
}

/// What runs at one event: one program, or two that the kernel skips for different reasons.
struct Hook {
    first: ProgramFd,

    second: Option<Second>,
}

struct Second {
    program: ProgramFd,

    /// The pin of a return probe's link, which counts skips of its own; empty if it has none.
    /// Not held open: the probe would stay attached after a level change.
    probe: Option<PathBuf>,
}

impl Coverage {
    /// The programs this process loaded and attached.
    pub(super) fn loaded(
        ebpf: &Ebpf,
        spliced: &[(&'static str, &'static str)],
        pins: Option<&Path>,
    ) -> Result<Self, LoadError> {
        let open = |name| {
            ebpf.program(name)
                .ok_or(LoadError::MissingProgram(name))?
                .fd()
                .and_then(|fd| Ok(fd.try_clone()?))
                .map_err(|e| LoadError::Program(name, e))
        };
        let alone = spliced.iter().flat_map(|&(entry, exit)| [entry, exit]);
        let hooks = pairs()
            .map(|(first, second)| (first, super::loaded(ebpf, second).then_some(second)))
            .chain(alone.map(|name| (name, None)))
            .map(|(first, second)| Hook::new(first, second, pins, open))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            hooks,
            splices: !spliced.is_empty(),
        })
    }

    /// The programs an earlier daemon left attached: those behind their pinned links.
    pub(super) fn pinned(dir: &Path) -> Result<Self, LoadError> {
        let attached = |name: &&str| link_pin(dir, name).exists();
        let spliced: Vec<_> = SPLICE_HOOKS
            .iter()
            .flat_map(|&(entry, exit, _)| [entry, exit])
            .filter(attached)
            .collect();
        let splices = !spliced.is_empty();

        // With stable entry points the pins of the second programs are those of tables.
        let paired = !live::installed(dir);
        let programs: Vec<_> = loaded_programs().filter_map(Result::ok).collect();
        let open = |name| {
            let id = PinnedLink::from_pin(link_pin(dir, name))
                .map(FdLink::from)
                .and_then(|link| link.info())
                .map_err(|e| LoadError::Link(name, e))?
                .program_id();
            programs
                .iter()
                .find(|info| info.id() == id)
                .ok_or(LoadError::MissingProgram(name))?
                .fd()
                .map_err(|e| LoadError::Program(name, e))
        };
        let hooks = pairs()
            .filter(|(first, _)| attached(first))
            .map(|(first, second)| (first, (paired && attached(&second)).then_some(second)))
            .chain(spliced.into_iter().map(|name| (name, None)))
            .map(|(first, second)| Hook::new(first, second, Some(dir), open))
            .collect::<Result<_, _>>()?;
        Ok(Self { hooks, splices })
    }

    /// Whether what commands splice, `sendfile` or `copy_file_range` is recorded.
    pub fn splices(&self) -> bool {
        self.splices
    }

    /// The most events the kernel can have run nothing of ours at since the programs were loaded,
    /// but for a 32-bit command's writes: the second program leaves those to the first.
    pub fn skipped(&self) -> Result<u64, ProgramError> {
        self.hooks
            .iter()
            .try_fold(0, |sum: u64, hook| Ok(sum.saturating_add(hook.skipped()?)))
    }
}

impl Hook {
    fn new(
        first: &'static str,
        second: Option<&'static str>,
        pins: Option<&Path>,
        open: impl Fn(&'static str) -> Result<ProgramFd, LoadError>,
    ) -> Result<Self, LoadError> {
        let second = match second {
            Some(name) => Some(Second {
                program: open(name)?,
                probe: WRITES_AGAIN
                    .iter()
                    .any(|(probe, _)| *probe == name)
                    .then(|| pins.map(|dir| link_pin(dir, name)).unwrap_or_default()),
            }),
            None => None,
        };
        Ok(Self {
            first: open(first)?,
            second,
        })
    }

    /// An event is lost only when both programs are skipped at it: at most as often as the one
    /// skipped less.
    fn skipped(&self) -> Result<u64, ProgramError> {
        let first = program_info(self.first.as_fd())?.recursion_misses;
        let second = match &self.second {
            Some(second) => second.skipped()?,
            None => None,
        };
        Ok(second.map_or(first, |second| first.min(second)))
    }
}

impl Second {
    /// None where the kernel does not say how often its probe had no instance free, or the probe
    /// is not attached. A probe attached again starts at 0, so a level change forgets those of
    /// before it.
    fn skipped(&self) -> Result<Option<u64>, ProgramError> {
        let missed = match &self.probe {
            None => Some(0),
            Some(pin) => probe_missed(pin).ok().flatten(),
        };
        let Some(missed) = missed else {
            return Ok(None);
        };
        let program = program_info(self.program.as_fd())?.recursion_misses;
        Ok(Some(program.saturating_add(missed)))
    }
}

/// Command starts and ends, and writes without a terminal, each with its second program.
/// Terminal writes, process making and the marks at an exec have a second program of the same
/// kind, or a counter.
fn pairs() -> impl Iterator<Item = (&'static str, &'static str)> {
    let first = TRACEPOINTS.iter().map(|&(name, ..)| name).chain(WRITES);
    let second = LIFETIMES_AGAIN.into_iter().chain(WRITES_AGAIN);
    first.zip(second.map(|(name, _)| name))
}
