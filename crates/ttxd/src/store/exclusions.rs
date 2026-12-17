//! Search exclusions for observed terminals. Live and recovered events
//! share the same per-process markers. A recovered pts number can match
//! multiple terminals until a kernel event identifies the object.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::PathBuf;

use ttx_bpf_event::MetaEvent;
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;

use super::{Known, Segment, Store, Written, holds, injected};

impl Store {
    fn terminal_rule(ev: &MetaEvent) -> bool {
        ev.kind == ttx_bpf_event::KIND_EXEC
            && ev.ret & i64::from(ttx_bpf_event::RULE_TERMINAL) != 0
            && ev.tty_ptr != 0
    }

    /// Update search exclusions even while recording is interrupted.
    /// The first write to a new recording opens any surviving spans.
    pub(super) fn update_exclusions(&mut self, ev: &MetaEvent, w: &mut Written) -> io::Result<()> {
        match ev.kind {
            ttx_bpf_event::KIND_EXEC if Self::terminal_rule(ev) => {
                if let Some(holds) = &mut self.pinned_holds {
                    holds.retire(ev.tgid, ev.ts_ns.saturating_sub(1));
                }

                // Re-exec in place keeps its marker. A move to another
                // terminal ends the old one, just as PID reuse would.
                if self
                    .spans
                    .get(&ev.tgid)
                    .is_some_and(|(tty, _)| *tty == ev.tty_ptr)
                {
                    return Ok(());
                }
                let time = self.clock.time(ev.ts_ns);
                let opened = self.tentative.remove(&(ev.tgid, ev.tty_ptr));
                let previous = self.spans.insert(ev.tgid, (ev.tty_ptr, opened));

                // Keep the matching marker. Establish the new binding
                // before any close can encounter a full disk.
                if let Some((tty, Some(id))) = previous
                    && self.recording(tty) == Some(id)
                {
                    self.mark_span(tty, ev.tgid, false, time, w)?;
                }
                if self.spans_by_index.remove(&ev.tgid).is_some() {
                    self.close_candidates(ev.tgid, time, w)?;
                }
                self.open_bound(ev.tgid, ev.tty_ptr, time, w)?;
            }
            // Sent once the whole process has exited, by whichever thread was last.
            ttx_bpf_event::KIND_EXIT => {
                self.close_spans(ev.tgid, self.clock.time(ev.ts_ns), w)?;
            }
            ttx_bpf_event::KIND_RELEASE => {
                self.spans.retain(|_, (tty, _)| *tty != ev.tty_ptr);
                self.tentative.retain(|(_, tty), _| *tty != ev.tty_ptr);
            }
            _ => {}
        }
        Ok(())
    }

    /// Take over only the receipts belonging to the current task table.
    pub fn pin_holds(&mut self, dir: PathBuf, map: u32) -> io::Result<()> {
        let holds = holds::Holds::open(dir, map)?;
        self.held_starts = holds.pending().collect();
        self.held_starts.sort_unstable_by(|a, b| b.cmp(a));
        self.pinned_holds = Some(holds);
        Ok(())
    }

    /// Save the exec before acknowledging it, even if the terminal hasn't
    /// written anything yet or the data filesystem is out of space.
    pub fn remember_held_exec(&mut self, ev: &MetaEvent) -> io::Result<()> {
        if Self::terminal_rule(ev)
            && let Some(holds) = &mut self.pinned_holds
        {
            holds.remember(ev.tgid, ev.ts_ns, ev.tty_index)?;
        }
        Ok(())
    }

    pub fn publish_holds(&mut self) -> io::Result<()> {
        if let Some(holds) = &mut self.pinned_holds {
            holds.publish()?;
        }
        Ok(())
    }

    /// At shells level the rule table follows PID reuse but no exec is
    /// queued. An old receipt must still cover bytes before the pause.
    /// Queue the current PTY at the resume boundary, even if this process
    /// exits before the first drain or the daemon crashes again.
    pub fn snapshot_resume_holds(&mut self, tasks: &[(u32, u32)], at: u64) -> io::Result<()> {
        let mut starts = Vec::new();
        for &(pid, bits) in tasks {
            if bits & ttx_bpf_event::RULE_TERMINAL != 0
                && let Some(index) = pts_of(pid)
            {
                if let Some(holds) = &mut self.pinned_holds {
                    holds.remember(pid, at, index)?;
                }
                starts.push((at, pid, index));
            }
        }
        if !starts.is_empty() {
            self.held_starts.extend(starts);
            self.held_starts.sort_unstable_by(|a, b| b.cmp(a));
        }
        Ok(())
    }

    fn inherit_index(&mut self, pid: u32, index: i32) {
        let previous = self.spans_by_index.entry(pid).or_insert(index);
        if *previous != index {
            *previous = -1;
        }
    }

    /// A lost release invalidates pointer matches. The same loss can
    /// erase a queued exec or exit before it ever reaches the store.
    pub fn lose_exclusion_bindings(&mut self, through: u64) {
        for (pid, (tty, _)) in std::mem::take(&mut self.spans) {
            if let Some(index) = self
                .terminals
                .get(&tty)
                .map(|t| t.index)
                .or_else(|| self.known.get(&tty).map(|k| k.index))
            {
                self.inherit_index(pid, index);
            }
        }
        self.held_starts.retain(|&(at, _, _)| at > through);
        if let Some(holds) = self.pinned_holds.take() {
            for (at, pid, index) in holds.pending() {
                if at <= through {
                    self.inherit_index(pid, index);
                }
            }
            self.pinned_holds = Some(holds);
        }
    }

    /// The kernel forgets a held process when reaped, even if its last
    /// output and exit are still waiting in the pinned rings. Recover the
    /// open markers before a crash invalidates the old recording IDs.
    pub fn inherit_exclusions(&mut self) -> io::Result<()> {
        let known = std::mem::take(&mut self.known);
        let result = self.inherit_notes(&known);
        self.known = known;
        result
    }

    pub(super) fn inherit_notes(&mut self, bindings: &HashMap<u64, Known>) -> io::Result<()> {
        for (&tty, &Known { id, index }) in bindings {
            let dir = self.root.join("terminals").join(id.to_string());
            for pid in ttx_log::unsearchable::open_processes(&dir)? {
                if let Some(holds) = &mut self.pinned_holds {
                    holds.ensure(pid, index)?;
                }
                self.tentative.insert((pid, tty), id);
                self.inherit_index(pid, index);
            }
        }
        Ok(())
    }

    /// A missing process's exit may have been taken off the ring before
    /// a crash. If it never arrives, close only unresolved markers after
    /// the last possible output from before the kernel snapshot.
    pub fn expect_missing_exits(&mut self, tasks: &[(u32, u32)], cutoff: u64) {
        let mut missing: HashSet<_> = self.spans_by_index.keys().copied().collect();
        missing.extend(self.held_starts.iter().map(|&(_, pid, _)| pid));
        for &(pid, bits) in tasks {
            if bits & ttx_bpf_event::RULE_TERMINAL != 0 {
                missing.remove(&pid);
            }
        }
        self.missing_exits = (!missing.is_empty()).then_some((cutoff, missing));
    }

    /// Do not coalesce adjacent writes across an inherited rule change.
    pub fn exclusion_boundary(&self) -> u64 {
        self.held_starts.last().map_or_else(
            || self.missing_exits.as_ref().map_or(u64::MAX, |(at, _)| *at),
            |&(at, _, _)| at,
        )
    }

    /// Apply inherited starts and missing exits in order with captured
    /// events, before the next terminal write or at an idle frontier.
    pub fn advance_exclusions(&mut self, through: u64, w: &mut Written) -> io::Result<()> {
        if through < self.exclusion_boundary() {
            return Ok(());
        }
        while let Some(&(start, pid, index)) = self.held_starts.last()
            && start <= through
        {
            self.held_starts.pop();

            // An old pointer cannot identify a later process, even at
            // the same pts number in a different devpts instance. Retire
            // the earlier receipt only once its bytes have been handled.
            if start != 0 {
                let old = self.spans_by_index.get(&pid);
                if index >= 0
                    && (self.spans.contains_key(&pid)
                        || old.is_some_and(|&old| old >= 0 && old != index))
                {
                    let closed = self.close_spans(pid, self.clock.time(start - 1), w);

                    // Keep the replacement even if closing filled the disk.
                    self.inherit_index(pid, index);
                    closed?;
                } else if let Some(holds) = &mut self.pinned_holds {
                    holds.retire(pid, start - 1);
                }
            }
            if !self.spans.contains_key(&pid) {
                self.inherit_index(pid, index);
                self.mark_candidates(pid, self.clock.time(start), w)?;
            }
        }
        if self
            .missing_exits
            .as_ref()
            .is_some_and(|(at, _)| *at <= through)
            && let Some((cutoff, missing)) = self.missing_exits.take()
        {
            let time = self.clock.time(cutoff);
            let mut result = Ok(());
            for pid in missing {
                // A queued held exec establishes an exact binding and
                // supersedes the provisional match from the old note.
                if self.spans_by_index.contains_key(&pid) {
                    // Retire every missing pid even if a marker fails.
                    result = result.and(self.close_spans(pid, time, w));
                }
            }
            return result;
        }
        Ok(())
    }

    /// Processes the kernel holds to a terminal rule (`rule_tasks`: tgid and bits, from its
    /// pinned map), whose exec this daemon did not see (it started since, or the event was
    /// lost): a span opens for each on its terminal, by the pts /proc says it is on.
    pub fn reopen_spans(&mut self, rule_tasks: &[(u32, u32)], w: &mut Written) -> io::Result<()> {
        let timed: HashSet<_> = self.held_starts.iter().map(|&(_, pid, _)| pid).collect();
        for &(tgid, bits) in rule_tasks {
            if bits & ttx_bpf_event::RULE_TERMINAL == 0 {
                continue;
            }
            if let Some((_, missing)) = &mut self.missing_exits {
                missing.remove(&tgid);
            }
            if self.spans.contains_key(&tgid) || timed.contains(&tgid) {
                continue;
            }
            let Some(index) = pts_of(tgid) else {
                continue;
            };
            if let Some(old) = self.spans_by_index.get_mut(&tgid) {
                if *old != index {
                    *old = -1;
                }
                continue;
            }
            self.hold_index(tgid, index, w)?;
        }
        Ok(())
    }

    pub(super) fn hold_index(&mut self, pid: u32, index: i32, w: &mut Written) -> io::Result<()> {
        if let Some(holds) = &mut self.pinned_holds {
            holds.ensure(pid, index)?;
        }
        self.spans_by_index.insert(pid, index);
        self.mark_candidates(pid, self.clock.current(), w)
    }

    fn mark_candidates(&mut self, pid: u32, time: v1::Time, w: &mut Written) -> io::Result<()> {
        let index = self.spans_by_index[&pid];
        let candidates: Vec<_> = self
            .terminals
            .iter()
            .filter(|(_, terminal)| index < 0 || terminal.index < 0 || terminal.index == index)
            .map(|(&tty, terminal)| (tty, terminal.id))
            .collect();
        for (tty, id) in candidates {
            if self.tentative.get(&(pid, tty)) == Some(&id) {
                continue;
            }
            self.mark_span(tty, pid, true, time, w)?;
            self.tentative.insert((pid, tty), id);
        }
        Ok(())
    }

    /// End exclusions whose exit was missed at the lower level, and start
    /// those created meanwhile. Only a complete kernel snapshot can end one.
    pub fn resume_spans(&mut self, tasks: &[(u32, u32)], w: &mut Written) -> io::Result<()> {
        let held: HashSet<_> = tasks
            .iter()
            .filter(|(_, bits)| bits & ttx_bpf_event::RULE_TERMINAL != 0)
            .map(|&(pid, _)| pid)
            .collect();
        let gone: Vec<_> = self
            .spans
            .keys()
            .chain(self.spans_by_index.keys())
            .filter(|pid| !held.contains(*pid))
            .copied()
            .collect();
        for pid in gone {
            self.close_spans(pid, self.clock.current(), w)?;
        }
        self.reopen_spans(tasks, w)
    }

    /// Close only markers belonging to the same recording generation.
    fn close_spans(&mut self, pid: u32, time: v1::Time, w: &mut Written) -> io::Result<()> {
        if let Some(holds) = &mut self.pinned_holds {
            holds.retire(pid, time.mono_ns);
        }
        if self.spans_by_index.remove(&pid).is_some() {
            self.close_candidates(pid, time, w)?;
        }
        if let Some((tty, Some(id))) = self.spans.remove(&pid)
            && self.recording(tty) == Some(id)
        {
            self.mark_span(tty, pid, false, time, w)?;
        }
        Ok(())
    }

    fn close_candidates(&mut self, pid: u32, time: v1::Time, w: &mut Written) -> io::Result<()> {
        if !self.tentative.is_empty() {
            let candidates: Vec<_> = self
                .tentative
                .iter()
                .filter_map(|(&(p, tty), &id)| (p == pid).then_some((tty, id)))
                .collect();
            for (tty, id) in candidates {
                if self.recording(tty) == Some(id) {
                    self.mark_span(tty, pid, false, time, w)?;
                }
                self.tentative.remove(&(pid, tty));
            }
        }
        Ok(())
    }

    /// A new recording may be the first sighting of a held terminal,
    /// or a replacement for its previous segment after an outage.
    pub(super) fn open_spans(
        &mut self,
        tty: u64,
        time: v1::Time,
        w: &mut Written,
    ) -> io::Result<()> {
        if !self.spans_by_index.is_empty() {
            let terminal = &self.terminals[&tty];
            let id = terminal.id;
            // Keep a resumed segment independently readable. The note
            // still represents one continuous interval for the PID.
            let fresh = terminal.segment.is_fresh();
            let due: Vec<_> = self
                .spans_by_index
                .iter()
                .filter(|(_, index)| **index < 0 || terminal.index < 0 || **index == terminal.index)
                .map(|(&pid, _)| pid)
                .collect();
            for pid in due {
                if fresh || self.tentative.get(&(pid, tty)) != Some(&id) {
                    self.mark_span(tty, pid, true, time, w)?;
                    self.tentative.insert((pid, tty), id);
                }
            }
        }
        if !self.spans.is_empty() {
            let held: Vec<_> = self
                .spans
                .iter()
                .filter(|(_, (bound, _))| *bound == tty)
                .map(|(&pid, _)| pid)
                .collect();
            for pid in held {
                self.open_bound(pid, tty, time, w)?;
            }
        }
        Ok(())
    }

    fn open_bound(
        &mut self,
        pid: u32,
        tty: u64,
        time: v1::Time,
        w: &mut Written,
    ) -> io::Result<()> {
        if let Some(id) = self.terminals.get(&tty).map(|t| t.id)
            && self.spans[&pid].1 != Some(id)
        {
            self.mark_span(tty, pid, true, time, w)?;
            self.spans.insert(pid, (tty, Some(id)));
        }
        Ok(())
    }

    fn recording(&self, tty: u64) -> Option<Id> {
        self.terminals
            .get(&tty)
            .map(|t| t.id)
            .or_else(|| self.known.get(&tty).map(|k| k.id))
    }

    /// Write where process `tgid`'s span opens or closes into the recording of `tty`:
    /// a marker frame, which the indexer obeys, and a line of the recording's
    /// [`ttx_log::unsearchable`] note, which search obeys as well.
    fn mark_span(
        &mut self,
        tty: u64,
        tgid: u32,
        open: bool,
        time: v1::Time,
        w: &mut Written,
    ) -> io::Result<()> {
        use ttx_log::unsearchable;
        let mut idle = None;
        let (id, index, segment) = if let Some(t) = self.terminals.get_mut(&tty) {
            (t.id, t.index, &mut t.segment)
        } else {
            // An exit can precede the first byte after a restart. An
            // idle recording must get the close before it resumes.
            let Some(&Known { id, index }) = self.known.get(&tty) else {
                return Ok(());
            };
            let dir = self.root.join("terminals").join(id.to_string());
            if !dir.is_dir() || ttx_log::tombstone::is_tombstoned(&dir) {
                return Ok(());
            }
            (id, index, idle.insert(Segment::open(&dir)?))
        };
        let frame = v1::Frame {
            time: Some(time),
            body: Some(Body::Marker(v1::Marker {
                kind: if open {
                    unsearchable::MARK_OPEN
                } else {
                    unsearchable::MARK_CLOSE
                }
                .into(),
                tty: Some(v1::TtyRef {
                    tty_ptr: tty,
                    index,
                }),
                uid: 0,
                reason: tgid.to_string(),
                private: false,
            })),
        };
        injected()?;
        let mut at = None;
        segment.inner.append_with(
            Some(time.unix_ns / 1_000_000),
            &ttx_frame::encode(&frame),
            |segment, offset| {
                at = Some((segment, offset));
                Ok(())
            },
        )?;
        segment.last = Some(time);
        if let Some(mut segment) = idle {
            segment.sync()?;
        }
        w.frames += 1;
        let dir = self.root.join("terminals").join(id.to_string());
        unsearchable::span(
            &dir,
            open,
            tgid,
            at.expect("an appended frame has a place"),
            time.unix_ns,
        )?;
        // A span's opening is synced at once (they are few); its close with the segment.
        if open {
            unsearchable::sync(&dir)
        } else {
            self.noted.insert(dir);
            Ok(())
        }
    }
}

/// The pts process `tgid` has as its terminal, from `/proc/<tgid>/stat` (pty slaves are
/// majors 136 to 143).
fn pts_of(tgid: u32) -> Option<i32> {
    let stat = fs::read(format!("/proc/{tgid}/stat")).ok()?;
    let (_, mut fields) = ttx_api::procfs::stat_parts(&stat)?;
    crate::live::pts_index(fields.nth(4)?.parse().ok()?)
}
