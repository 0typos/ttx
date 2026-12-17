//! Launch decisions for arguments that drain ahead of held process events.

use std::cell::{Cell, OnceCell};
use std::io;

use ttx_bpf_event::{
    ArgsHeader, KIND_CTTY, KIND_EXEC, KIND_EXIT, KIND_HANDOFF, KIND_RELEASE, MetaEvent,
};
use ttx_frame::v1;

use super::{Known, Store, Written, event_process};
use crate::addr_map::AddrMap;

/// A read-only view for one pass. The terminal drain still owns these events.
#[derive(Default)]
pub(crate) struct Queued<'a> {
    held: &'a [MetaEvent],
    exits: OnceCell<Vec<&'a MetaEvent>>,
    cuts: OnceCell<AddrMap<u64>>,
    exit_scans: Cell<u8>,
    tty_scans: Cell<u8>,
}

impl<'a> Queued<'a> {
    /// Do the terminal drain's stable sort before resolving launches.
    pub(crate) fn ordered(held: &'a mut [MetaEvent]) -> Self {
        held.sort_by_key(|ev| ev.ts_ns);
        Self {
            held,
            ..Self::default()
        }
    }

    /// A short queue or a single lookup is cheaper to scan directly.
    /// Grouping exits by PID costs about eight scans on a full ring.
    fn scan(&self, scans: &Cell<u8>, limit: u8) -> bool {
        if self.held.len() <= 128 {
            return true;
        }
        if scans.get() >= limit {
            return false;
        }
        scans.set(scans.get() + 1);
        true
    }

    pub(super) fn exit(&self, tgid: u32, first: u64, until: u64) -> Option<&MetaEvent> {
        if self.scan(&self.exit_scans, 8) {
            return self.held.iter().find(|ev| {
                ev.kind == KIND_EXIT && ev.tgid == tgid && (first..until).contains(&ev.ts_ns)
            });
        }
        let exits = self.exits.get_or_init(|| {
            let mut exits: Vec<_> = self.held.iter().filter(|ev| ev.kind == KIND_EXIT).collect();
            exits.sort_by_key(|ev| ev.tgid);
            exits
        });
        let i = exits.partition_point(|ev| (ev.tgid, ev.ts_ns) < (tgid, first));
        exits
            .get(i)
            .copied()
            .filter(|ev| ev.tgid == tgid && ev.ts_ns < until)
    }

    pub(crate) fn same_parent(&self, h: &ArgsHeader, first: u64) -> bool {
        first <= h.ts_ns && self.exit(h.ppid, first, h.ts_ns).is_none()
    }

    /// Only a strictly intervening exit separates two muted lifetimes.
    pub(crate) fn exited_between(&self, tgid: u32, after: u64, before: u64) -> bool {
        self.exit(tgid, after.saturating_add(1), before).is_some()
    }

    pub(super) fn launcher(&self, store: &Store, h: &ArgsHeader) -> Option<Known> {
        let ptr = h.parent_tty;
        let k = store.recorded(ptr)?;
        if k.bound_ns > h.ts_ns || store.is_private(ptr) {
            return None;
        }
        let cut = if self.scan(&self.tty_scans, 1) {
            self.held
                .iter()
                .find(|ev| ev.tty_ptr == ptr && invalidates(ev, k))
                .map(|ev| ev.ts_ns)
        } else {
            // Bindings stay fixed while arguments drain. An outage
            // prevents further store operations in this pass.
            let cuts = self.cuts.get_or_init(|| {
                let mut cuts = AddrMap::default();
                for ev in self.held {
                    if ev.tty_ptr != 0
                        && store
                            .recorded(ev.tty_ptr)
                            .is_some_and(|k| invalidates(ev, k))
                    {
                        cuts.entry(ev.tty_ptr).or_insert(ev.ts_ns);
                    }
                }
                cuts
            });
            cuts.get(&ptr).copied()
        };
        cut.is_none_or(|at| h.ts_ns < at).then_some(k)
    }
}

/// Releases and private claims cut the entire lifetime, even across an
/// idle reopen. A conflicting number must contradict the latest reading.
fn invalidates(ev: &MetaEvent, k: Known) -> bool {
    if ev.kind == KIND_RELEASE || (ev.kind == KIND_CTTY && ev.ret == 1) {
        return ev.ts_ns >= k.first_bound_ns;
    }
    ev.ts_ns >= k.bound_ns
        && ev.tty_index >= 0
        && ev.tty_index != k.index
        && (matches!(ev.kind, KIND_CTTY | KIND_EXEC) || (ev.kind == KIND_HANDOFF && ev.ret == 0))
}

impl Store {
    /// Arguments drain before terminal metadata. A PID may have been
    /// recycled while stopped, even twice. Split at a queued exit, never at
    /// a changed command id alone (a stricter exec can also change it).
    pub(super) fn before_args(
        &mut self,
        h: &ArgsHeader,
        queued: &Queued<'_>,
        w: &mut Written,
    ) -> io::Result<()> {
        let Some(first) = self.runs.first_command(h.tgid) else {
            return Ok(());
        };
        if first != h.cid
            && let Some(exit) = queued.exit(h.tgid, first, h.ts_ns)
        {
            if exit.ret == 1 || self.private.contains(&exit.tty_ptr) {
                self.runs.gone(exit.tgid, exit.ts_ns)?;
            } else {
                w.frames += self.runs.exit(
                    self.clock.time(exit.ts_ns),
                    &event_process(exit),
                    exit.exit_code,
                )?;
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn args(
        &mut self,
        h: &ArgsHeader,
        area: &[u8],
        fresh: bool,
        w: &mut Written,
    ) -> io::Result<()> {
        self.args_with_held(h, area, fresh, &Queued::ordered(&mut []), w)
    }

    /// Finish an earlier command before admitting a new one at its PID.
    pub(crate) fn args_with_held(
        &mut self,
        h: &ArgsHeader,
        area: &[u8],
        fresh: bool,
        queued: &Queued<'_>,
        w: &mut Written,
    ) -> io::Result<()> {
        self.before_args(h, queued, w)?;
        if self.legacy_metadata || !self.record_commands {
            w.skipped += 1;
            return Ok(());
        }
        // The terminal its launcher is on, and the recording that terminal has, if any.
        let launcher = (h.parent_tty != 0).then(|| {
            let bound = queued.launcher(self, h);
            (
                v1::TtyRef {
                    tty_ptr: h.parent_tty,
                    index: bound.map_or(-1, |k| k.index),
                },
                bound.map(|k| k.id),
            )
        });
        let time = self.clock.time(h.ts_ns);
        w.frames += self
            .runs
            .record_args(time, h, area, fresh, launcher, queued)?;
        Ok(())
    }
}
