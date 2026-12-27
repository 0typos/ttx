//! Terminal identity across the metadata and byte rings. A number alone
//! never links terminals. At a single kernel address, two different
//! nonnegative numbers prove the lifetime changed.

use std::io;

use tonic::Status;
use ttx_bpf_event::MetaEvent;
use ttx_frame::v1::{self, frame::Body};

use super::{Known, Store, Written};

impl Store {
    pub(super) fn recorded(&self, ptr: u64) -> Option<Known> {
        self.terminals
            .get(&ptr)
            .map(|t| t.binding)
            .or_else(|| self.known.get(&ptr).copied())
    }

    /// A claim supplies evidence only until the recording starts.
    pub(crate) fn binding(&self, ptr: u64) -> Option<(i32, u64)> {
        self.recorded(ptr)
            .map(|k| (k.index, k.bound_ns))
            .or_else(|| self.owners.get(&ptr)?.before_bytes)
    }

    /// A late release cannot close a newer recording, even if the PTY
    /// number was also reused. Earlier same-index process facts are valid.
    pub(crate) fn superseded(&self, ev: &MetaEvent, live: Option<(i32, u64)>) -> bool {
        if ev.ts_ns == 0 || ev.tty_ptr == 0 {
            return false;
        }
        let release = ev.kind == ttx_bpf_event::KIND_RELEASE;
        if !release
            && !matches!(
                ev.kind,
                ttx_bpf_event::KIND_EXEC | ttx_bpf_event::KIND_CTTY | ttx_bpf_event::KIND_HANDOFF
            )
        {
            return false;
        }
        let earlier = |(index, since)| {
            ev.ts_ns < since
                && (release || (ev.tty_index >= 0 && index >= 0 && ev.tty_index != index))
        };
        live.is_some_and(earlier) || self.binding(ev.tty_ptr).is_some_and(earlier)
    }

    /// A delayed release can fall between a replayed binding and a
    /// newer live claim. Only the earlier evidence becomes invalid.
    pub(crate) fn late_release(
        &mut self,
        ev: &MetaEvent,
        first_seen: u64,
        w: &mut Written,
    ) -> io::Result<Option<(u64, bool)>> {
        let Some((index, bound)) = self.binding(ev.tty_ptr) else {
            return Ok(None);
        };
        let retired = self
            .recorded(ev.tty_ptr)
            .map_or(bound, |k| k.first_bound_ns)
            <= ev.ts_ns;
        if retired {
            // Replay sorts by kernel time. Close this ID after its last
            // refinement, even if the release arrived out of order.
            self.retire_binding(ev.tty_ptr, index, ev.ts_ns.max(bound), w)?;
        } else if (first_seen != 0 && first_seen < ev.ts_ns)
            || self
                .owners
                .get(&ev.tty_ptr)
                .and_then(|o| o.before_bytes)
                .is_some_and(|(_, at)| at < ev.ts_ns)
        {
            self.ownerless.insert(ev.tty_ptr);
            self.owners.remove(&ev.tty_ptr);
        }
        Ok(Some((bound, retired)))
    }

    /// Close the old host timeline without assigning an owner, lifting
    /// a pause or dropping search exclusions.
    fn retire_binding(&mut self, ptr: u64, index: i32, at: u64, w: &mut Written) -> io::Result<()> {
        if let Some(old) = self.terminals.get_mut(&ptr) {
            old.segment.hand_over(&mut self.durable.round.files)?;
            let id = old.binding.id;
            self.leave(Some(id))?;
        }
        self.host.append(&v1::Frame {
            time: Some(self.clock.time(at)),
            body: Some(Body::Release(v1::Release {
                tty: Some(v1::TtyRef {
                    tty_ptr: ptr,
                    index,
                }),
            })),
        })?;
        w.frames += 1;
        self.owners.remove(&ptr);
        let id = self
            .terminals
            .remove(&ptr)
            .map(|t| t.binding.id)
            .or_else(|| self.known.remove(&ptr).map(|k| k.id));
        if let Some(id) = id {
            self.open_dirty = true;
            if let Some(viewers) = self.observed.remove(&id) {
                viewers.stop(Status::data_loss("the terminal was replaced"));
            }
        }
        Ok(())
    }

    /// Resolve a missed release before appending the next fact. Private
    /// events can disprove a public binding but never supply a new one.
    pub(super) fn observe_index(
        &mut self,
        ptr: u64,
        index: i32,
        at: u64,
        remember: bool,
        w: &mut Written,
    ) -> io::Result<()> {
        if ptr == 0 || index < 0 {
            return Ok(());
        }
        if let Some((previous, since)) = self.binding(ptr)
            && previous >= 0
        {
            if previous == index || (at != 0 && at < since) {
                return Ok(());
            }
            self.retire_binding(ptr, previous, at, w)?;
        } else if remember && let Some(mut known) = self.recorded(ptr) {
            // A good reading after a failed one must survive takeover
            // even if the terminal never writes another byte.
            known.index = index;
            known.bound_ns = known.bound_ns.max(at);
            self.host
                .append(&known.frame(ptr, &self.clock, &self.boot_id, &self.origin))?;
            w.frames += 1;
            if let Some(t) = self.terminals.get_mut(&ptr) {
                t.binding = known;
            } else {
                self.known.insert(ptr, known);
            }
        }
        if remember {
            self.owners.entry(ptr).or_default().before_bytes = Some((index, at));
        }
        Ok(())
    }
}
