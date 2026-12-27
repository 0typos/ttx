//! What the attached hooks leave out without a trace in the recordings, for `ttx status`.
use std::path::{Path, PathBuf};

use aya::Ebpf;
use aya::programs::ProgramError;
use rsl_ebpf::counters::{missed_by_all, probe};
use rsl_ebpf::inspect::{Observer, probe_missed};

use super::{
    LIFETIMES_AGAIN, LoadError, SPLICE_HOOKS, TRACEPOINTS, WRITES, WRITES_AGAIN, hooks::Links,
    link_pin, live, write_program,
};

/// Read by the server beside the capture loop: it holds descriptors of its own.
pub struct Coverage {
    /// Every hook whose skip loses something that nothing else counts or makes up for.
    hooks: Vec<Hook>,

    splices: bool,
}

/// What runs at one event: one program, or two that the kernel skips for different reasons.
struct Hook {
    first: Observer,

    second: Option<Second>,
}

struct Second {
    program: Observer,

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
                .and_then(Observer::new)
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

    /// A takeover at PTYs can raise the level later. Retain the write
    /// programs even if their links are currently detached.
    pub(super) fn pinned(dir: &Path, links: &Links) -> Result<Self, LoadError> {
        let attached = |name: &&str| link_pin(dir, name).exists();
        let spliced: Vec<_> = SPLICE_HOOKS
            .iter()
            .flat_map(|&(entry, exit, _)| [entry, exit])
            .filter(attached)
            .collect();
        let splices = !spliced.is_empty();

        // With stable entry points the pins of the second programs are those of tables.
        let paired = !live::installed(dir);
        let open = |name| {
            if attached(&name) {
                Observer::from_link(link_pin(dir, name)).map_err(|e| LoadError::Link(name, e))
            } else {
                links.retained_write(dir, name)
            }
        };
        let hooks = pairs()
            .filter(|(first, _)| WRITES.contains(first) || attached(first))
            .map(|(first, second)| {
                let available = paired
                    && (attached(&second)
                        || (WRITES.contains(&first) && write_program(dir, second).exists()));
                (first, available.then_some(second))
            })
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
        open: impl Fn(&'static str) -> Result<Observer, LoadError>,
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
        let first = self.first.stats()?.recursion_misses;
        let second = match &self.second {
            Some(second) => second.skipped()?,
            None => None,
        };
        missed_by_all([first, second]).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Unsupported, "missing recursion counter").into()
        })
    }
}

impl Second {
    /// None where the kernel does not say how often its probe had no instance free, or the probe
    /// is not attached. A probe attached again starts at 0, so a level change forgets those of
    /// before it.
    fn skipped(&self) -> Result<Option<u64>, ProgramError> {
        let stats = self.program.stats()?;
        Ok(match &self.probe {
            None => stats.recursion_misses,
            Some(pin) => probe(
                stats.recursion_misses,
                probe_missed(pin, stats.id).ok().flatten(),
            ),
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Capture, Level};
    use std::fs;

    #[test]
    #[ignore = "requires the two BPF objects and bpffs in an isolated guest"]
    fn takeover_without_write_links_observes_both_writes_after_raising_the_level() {
        let object = fs::read(std::env::var_os("TTX_TEST_BPF_OBJECT").unwrap()).unwrap();
        let front = fs::read(std::env::var_os("TTX_TEST_BPF_DISPATCHER").unwrap()).unwrap();
        for dispatcher in [None, Some(front.as_slice())] {
            let pins = tempfile::Builder::new()
                .prefix("ttx_test_")
                .tempdir_in("/sys/fs/bpf")
                .unwrap();
            let dir = pins.path();
            let mut first =
                Capture::install(&object, Some(dir), None, dispatcher, |_| Ok(())).unwrap();
            first.set_level(Level::Ptys).unwrap();
            first.finish_writes().unwrap();
            drop(first);
            let mut cap = Capture::open(dir).unwrap();
            let coverage = cap.coverage().unwrap();
            assert!(WRITES.iter().all(|name| !link_pin(dir, name).exists()));

            cap.set_level(Level::Pipes).unwrap();
            for (name, (other, _)) in WRITES.into_iter().zip(WRITES_AGAIN) {
                let id = |name| {
                    Observer::from_link(link_pin(dir, name))
                        .unwrap()
                        .stats()
                        .unwrap()
                        .id
                };
                let primary = id(name);
                let hook = coverage
                    .hooks
                    .iter()
                    .find(|h| h.first.stats().unwrap().id == primary)
                    .unwrap_or_else(|| panic!("unobserved {name}"));
                let paired = dispatcher.is_none() && link_pin(dir, other).exists();
                assert_eq!(
                    hook.second.as_ref().map(|s| s.program.stats().unwrap().id),
                    paired.then(|| id(other))
                );
            }
            cap.set_level(Level::Ptys).unwrap();
            cap.finish_writes().unwrap();
            assert!(WRITES.iter().all(|name| !link_pin(dir, name).exists()));
            coverage.skipped().unwrap();
        }
    }
}
