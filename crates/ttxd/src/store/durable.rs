//! When what the store wrote is on disk. A thread writes it ([`Scribe`]), and each second it is
//! flushed and handed over as a round to another, which syncs it ([`Syncer`]): capture goes on
//! while both wait for the disk. One round runs at a time, and what it holds counts as kept only
//! once it ended well.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ttx_frame::v1;
use ttx_id::Id;
use ttx_log::{Queue, tombstone};

use super::{IDLE_CLOSE, Status, Store};
use crate::disk::{Filesystem, Round, Scribe, Syncer};
use crate::piped::Piped;
use crate::receipts::Receipts;

/// Files that may wait for the next round: past it capture waits for the disk, or a flood of
/// terminals or runs would use every descriptor the daemon may have. A pass adds those that are
/// open.
pub(super) const WAITING: usize = if cfg!(test) { 64 } else { 4096 };

/// Bytes of commands' output that may wait for a stop's last sync.
const OUTPUT_LEFT: u64 = 1 << 20;

/// What a round holds, to be counted once it is known how that went.
#[derive(Default)]
struct Window {
    /// All written before it is on disk, or is in the round before.
    began: v1::Time,

    /// Terminal output in it, by its receipts.
    output: u64,

    /// Discards that its gaps tell of: writes and bytes.
    discarded: (u64, u64),

    /// Recordings that files were handed over of between two passes. They may be closed by now:
    /// nothing else says that they were written to.
    recordings: HashSet<Id>,
}

impl Window {
    fn since(began: v1::Time) -> Window {
        Window {
            began,
            ..Window::default()
        }
    }

    /// This one and a later one, as one.
    fn and(mut self, later: Window) -> Window {
        self.output += later.output;
        self.discarded.0 += later.discarded.0;
        self.discarded.1 += later.discarded.1;
        self.recordings.extend(later.recordings);
        self
    }
}

/// How the store's writes get on disk.
#[derive(Default)]
pub(super) struct Durable {
    /// What waits for the next round.
    pub(super) round: Round,

    /// What of the store that is.
    window: Window,

    /// What the round that runs now holds.
    running: Option<Window>,

    /// What rounds that failed held, until the outage they began has told of it.
    failed: Option<Window>,

    /// Runs the rounds. Without it each is run where it is collected.
    syncer: Option<Syncer>,

    /// Writes the segments. Without it each is written where it is appended to.
    scribe: Option<Scribe>,

    /// For the rounds run here.
    filesystem: Option<Filesystem>,

    /// Held by a deletion while it empties directories.
    deletions: Option<Arc<Mutex<()>>>,
}

impl Durable {
    pub(super) fn since(began: v1::Time) -> Durable {
        Durable {
            window: Window::since(began),
            ..Durable::default()
        }
    }

    /// What segments are written through, where another thread writes them.
    pub(super) fn queue(&self) -> Option<&Arc<Queue>> {
        self.scribe.as_ref().map(Scribe::queue)
    }
}

impl Store {
    /// From here on do not wait for the disk on this thread, but in an outage and in
    /// [`sync`](Self::sync). `deletions` is held by a deletion as it runs.
    pub(crate) fn defer_syncs(&mut self, deletions: Arc<Mutex<()>>) {
        self.durable.filesystem = Filesystem::of(&self.root).ok();
        match Syncer::start(&self.root, Arc::clone(&deletions)) {
            Ok(syncer) => {
                self.durable.syncer = Some(syncer);
                self.durable.deletions = Some(deletions);
                self.runs.deferred = true;
            }
            Err(e) => eprintln!(
                "ttxd: no thread to wait for the disk ({e}): capture waits for it itself, and \
                 can lose commands on a slow one"
            ),
        }
        match Scribe::start() {
            Ok(scribe) => {
                self.host.inner.set_queue(scribe.queue());
                self.runs.queue = Some(Arc::clone(scribe.queue()));
                self.durable.scribe = Some(scribe);
            }
            Err(e) => eprintln!(
                "ttxd: no thread to write the recordings ({e}): capture writes them itself, and \
                 can lose output on a slow disk"
            ),
        }
    }

    /// Have the small file at `path` hold `bytes`, once all recorded before is written: a daemon
    /// killed before that finds what it held.
    pub(crate) fn write_after(&self, path: &Path, bytes: Vec<u8>) -> io::Result<()> {
        match self.durable.queue() {
            Some(queue) => queue.replace(path, bytes),
            None => fs::write(path, bytes),
        }
    }

    /// Whether a file that [`write_after`](Self::write_after) was to replace still holds what it
    /// held: it is to be asked for again.
    pub(crate) fn take_unreplaced(&self) -> bool {
        self.durable
            .queue()
            .is_some_and(|queue| queue.take_unreplaced())
    }

    /// Wait until all recorded before is with the kernel: it outlives this process then.
    pub(super) fn settle_writes(&self) -> io::Result<()> {
        self.durable
            .queue()
            .map_or(Ok(()), |queue| queue.settle(queue.mark()))
    }

    /// Wait for what is queued, and forget a write that failed: an outage tells of it.
    pub(super) fn reset_writes(&self) {
        if let Some(queue) = self.durable.queue() {
            queue.reset();
        }
    }

    #[cfg(test)]
    pub(super) fn hooks(&self) -> Arc<crate::disk::Hooks> {
        Arc::clone(&self.durable.syncer.as_ref().expect("deferring").hooks)
    }

    /// Those of the thread that writes.
    #[cfg(test)]
    pub(super) fn write_hooks(&self) -> Arc<crate::disk::Hooks> {
        Arc::clone(&self.durable.scribe.as_ref().expect("deferring").hooks)
    }

    /// All recorded before this is on disk: none is while the store fails.
    pub(crate) fn synced_ms(&self) -> Option<u64> {
        let oldest = self
            .durable
            .running
            .as_ref()
            .unwrap_or(&self.durable.window);
        (!self.in_outage()).then_some(oldest.began.unix_ns / 1_000_000)
    }

    /// Before a stop, begin a round as soon as the disk is done with the last, beside those of
    /// [`pass`](Self::pass) and without what is done each second there. True once a last
    /// [`sync`](Self::sync) has little to wait for: what was recorded within `left`, and
    /// [`OUTPUT_LEFT`] of commands' output. An error is of either round.
    pub(crate) fn catch_up(&mut self, left: Duration) -> io::Result<bool> {
        if self.durable.syncer.is_none() {
            return Ok(true);
        }
        if !self.end_round(false)? {
            return Ok(false);
        }
        let now = self.clock.current();
        let since = self.durable.window.began.mono_ns;
        let age = Duration::from_nanos(now.mono_ns.saturating_sub(since));
        if age <= left {
            let output = self.runs.piped.as_ref().map_or(0, Piped::waiting);
            return Ok(output <= OUTPUT_LEFT);
        }
        self.collect()?;
        self.runs.hand_over()?;
        self.begin_round(now)?;
        Ok(false)
    }

    /// Files of `recordings` were handed over for the next round.
    pub(super) fn leave(&mut self, recordings: impl IntoIterator<Item = Id>) -> io::Result<()> {
        self.durable.window.recordings.extend(recordings);
        let waiting = self.durable.round.files.len() + self.runs.round.files.len();
        if self.durable.syncer.is_some() && waiting < WAITING {
            return Ok(());
        }
        self.end_round(true)?;
        self.run_here()
    }

    /// Each second: hand over what was written since the last time, unless the disk is still at
    /// that. An error is of either.
    pub(crate) fn pass(&mut self) -> io::Result<()> {
        if self.durable.syncer.is_none() {
            return self.sync();
        }
        if !self.end_round(false)? {
            self.runs.flush()?;
            self.flush()?;
            return self.leave(None);
        }
        let began = self.clock.current();
        self.collect()?;
        self.runs.sync()?;
        self.begin_round(began)
    }

    /// Hand over what was collected, all of it recorded before `began`.
    fn begin_round(&mut self, began: v1::Time) -> io::Result<()> {
        let round = self.take_round();
        let window = std::mem::replace(&mut self.durable.window, Window::since(began));
        match &self.durable.syncer {
            Some(syncer) if !round.is_empty() => {
                syncer.hand(round);
                self.durable.running = Some(window);
                Ok(())
            }
            _ => self.settle_window(window, Ok(())),
        }
    }

    /// Put all that was written on disk before this returns.
    pub fn sync(&mut self) -> io::Result<()> {
        self.end_round(true)?;
        let began = self.clock.current();
        self.collect()?;
        self.runs.sync()?;
        self.run_here()?;
        self.durable.window.began = began;
        Ok(())
    }

    /// The last tries before an outage: what is on its way to the disk, and what waits. Returns
    /// since when what was recorded may not be there, with the output bytes in that: none if all
    /// is.
    pub(super) fn end_rounds(&mut self) -> Option<(v1::Time, u64)> {
        // Their errors are why there is an outage, or are told of by it.
        let _ = self.end_round(true);
        if self.durable.failed.is_some() {
            // Closed since the round that failed was handed over, a recording may have been in it.
            let since = &self.durable.window.recordings;
            self.interrupted.extend(since);
        }
        let _ = self.run_here();
        let failed = self.durable.failed.take()?;
        self.interrupted.extend(failed.recordings);
        // The disk may not hold the end of the host's segment: no more goes after it.
        let _ = self.host.sync();
        self.host.inner.abandon();
        Some((failed.began, failed.output))
    }

    /// An outage has ended: all before it is on disk or in its gap.
    pub(super) fn begin_window(&mut self) {
        self.durable.window = Window::since(self.clock.current());
    }

    /// Flush all but the commands into the round, and close terminals idle past [`IDLE_CLOSE`].
    fn collect(&mut self) -> io::Result<()> {
        self.observed.retain(|_, fanout| fanout.has_viewers());
        self.forget_deleted();
        let now = Instant::now();
        let mut idle = Vec::new();
        for (ptr, terminal) in &mut self.terminals {
            terminal.segment.hand_over(&mut self.durable.round.files)?;
            // A close marker must go into this same recording even if
            // the held program has been quiet for the entire idle interval.
            if now.duration_since(terminal.last_seen) >= IDLE_CLOSE
                && !self
                    .spans
                    .values()
                    .any(|(_, id)| *id == Some(terminal.binding.id))
                && !self.tentative.values().any(|id| *id == terminal.binding.id)
            {
                idle.push(*ptr);
            }
        }
        for ptr in idle {
            if let Some(t) = self.terminals.remove(&ptr) {
                self.known.insert(ptr, t.binding);
            }
        }
        let discarded = self.persist_discards()?;
        // After the terminals' frames that it speaks of.
        self.host.hand_over(&mut self.durable.round.files)?;
        self.turn_window(discarded)
    }

    /// The receipts so far are of bytes in the round, which a daemon killed from here on leaves
    /// with the kernel: begin new ones. `discarded` says that a gap of discards is in it too.
    fn turn_window(&mut self, discarded: bool) -> io::Result<()> {
        if discarded {
            self.committed_discard = self.receipts.as_ref().map(Receipts::window);
        }
        let window = &mut self.durable.window;
        window.output += self
            .receipts
            .as_mut()
            .map_or(self.discarded_output, Receipts::take_bytes);
        window.discarded.0 += std::mem::take(&mut self.discarded_writes);
        window.discarded.1 += std::mem::take(&mut self.discarded_output);
        self.discard_terminals.clear();
        // An idle store writes nothing: a window advances only past receipts it holds, or
        // past a discard gap, which names it as reported.
        match self.receipts.as_mut() {
            Some(receipts) if discarded || !receipts.is_settled() => receipts.checkpoint(),
            _ => Ok(()),
        }
    }

    /// Run what waits as a round on this thread.
    fn run_here(&mut self) -> io::Result<()> {
        let mut round = self.take_round();
        let durable = &mut self.durable;
        let result = round.run(durable.filesystem.as_ref(), durable.deletions.as_deref());
        durable.round = round;
        let rest = Window::since(durable.window.began);
        let mut window = std::mem::replace(&mut durable.window, rest);
        if result.is_err()
            && let Some(receipts) = &mut self.receipts
        {
            // Outside a pass their window still runs. They would find what they are of in the
            // kernel's cache, and call it kept.
            window.output += receipts.take_bytes();
            let _ = receipts.checkpoint();
        }
        self.settle_window(window, result)
    }

    /// What waits for the next round, of the commands too.
    fn take_round(&mut self) -> Round {
        let mut round = std::mem::take(&mut self.durable.round);
        round.absorb(std::mem::take(&mut self.runs.round));
        let queue = self.durable.queue();
        round.queued = queue.map(|queue| (Arc::clone(queue), queue.mark()));
        round
    }

    /// Take how the round went that runs now, where one does: false while it still runs, unless
    /// told to `wait`.
    pub(super) fn end_round(&mut self, wait: bool) -> io::Result<bool> {
        let (Some(syncer), Some(_)) = (&self.durable.syncer, &self.durable.running) else {
            return Ok(true);
        };
        let Some((left, result)) = syncer.ended(wait) else {
            return Ok(false);
        };
        self.durable.round.absorb(left);
        let window = self.durable.running.take().expect("seen above");
        self.settle_window(window, result)?;
        Ok(true)
    }

    /// Count what the round of `window` held, now that it ended with `result`.
    fn settle_window(&mut self, window: Window, result: io::Result<()>) -> io::Result<()> {
        if result.is_err() {
            self.durable.failed = Some(match self.durable.failed.take() {
                Some(earlier) => earlier.and(window),
                None => window,
            });
            return result;
        }
        self.missed.uncertain.0 += window.discarded.0;
        self.missed.uncertain.1 += window.discarded.1;
        match &self.receipts {
            // Receipts of a round that failed stay until an outage has told of it.
            Some(receipts) if self.durable.failed.is_none() => receipts.retire(),
            _ => Ok(()),
        }
    }

    /// A recording deleted while open is not written to again: its tty's next bytes start
    /// another.
    fn forget_deleted(&mut self) {
        let dir = |id: Id| self.root.join("terminals").join(id.to_string());
        let deleted = |id: Id| tombstone::is_tombstoned(&dir(id));
        let open = self.terminals.iter().map(|(ptr, t)| (*ptr, t.binding.id));
        let known = self.known.iter().map(|(ptr, k)| (*ptr, k.id));
        let gone: Vec<_> = open.chain(known).filter(|(_, id)| deleted(*id)).collect();
        for (ptr, id) in gone {
            self.terminals.remove(&ptr);
            self.known.remove(&ptr);
            self.open_dirty = true;
            self.ownerless.insert(ptr);
            if let Some(viewers) = self.observed.remove(&id) {
                viewers.stop(Status::not_found("the recording was deleted"));
            }
        }
    }
}
