//! Launch decisions for arguments that drain ahead of held process events.

use std::collections::VecDeque;
use std::io;

use ttx_bpf_event::{ArgsHeader, MetaEvent};
use ttx_frame::v1;

use super::{Store, Written, event_process};

/// A read-only view for one pass. The terminal drain still owns these events.
pub(crate) struct Queued<'a> {
    held: &'a VecDeque<MetaEvent>,
}

impl<'a> Queued<'a> {
    pub(crate) fn new(held: &'a VecDeque<MetaEvent>) -> Self {
        Self { held }
    }

    fn exit(&self, tgid: u32, first: u64, until: u64) -> Option<&MetaEvent> {
        self.held.iter().find(|ev| {
            ev.kind == ttx_bpf_event::KIND_EXIT
                && ev.tgid == tgid
                && (first..until).contains(&ev.ts_ns)
        })
    }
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
        self.args_with_held(h, area, fresh, &Queued::new(&VecDeque::new()), w)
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
            let bound = self.recorded(h.parent_tty);
            (
                v1::TtyRef {
                    tty_ptr: h.parent_tty,
                    index: bound.map_or(-1, |k| k.index),
                },
                bound.map(|k| k.id),
            )
        });
        let time = self.clock.time(h.ts_ns);
        w.frames += self.runs.args(time, h, area, fresh, launcher)?;
        Ok(())
    }
}
