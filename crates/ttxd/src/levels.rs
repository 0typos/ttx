//! Live capture level transitions. Stop kernel admissions before closing
//! existing runs, and restore exclusions before accepting new events.
use std::path::Path;

use anyhow::Context;
use ttx_bpf::{Capture, Level};

use super::{
    Daemon, Drain, Loop, health, lock, monotonic_ns, recover_pauses, restore_exclusions, server,
};

const STOPPED: &str = "host capture is stopped after a privacy mark failed";

/// Queue exec and exit events across the snapshot and hook attachment.
/// Only a successful preparation leaves the flag armed for set_level.
pub(super) fn arm_resume(
    cap: &mut Capture,
    prepare: impl FnOnce(&[(u32, u32)]) -> anyhow::Result<()>,
) -> anyhow::Result<bool> {
    cap.arm_resume(true)?;
    let prepared = (|| -> anyhow::Result<bool> {
        prepare(&cap.rule_tasks()?)?;
        Ok(!cap.privacy_stopped()?)
    })();
    if !matches!(prepared, Ok(true)) {
        cap.arm_resume(false)?;
    }
    prepared
}

impl Daemon {
    /// Drain at most one queue's worth. Any refill since we answered
    /// the bell has already rung it again, or is about to.
    pub(super) fn apply_levels(&mut self) -> anyhow::Result<()> {
        for _ in 0..server::CONTROL_QUEUE {
            let Ok(req) = self.levels.try_recv() else {
                break;
            };
            self.notice_privacy_stop()?;
            if self.privacy_stopped {
                let _ = req.done.send(Err(STOPPED.into()));
                continue;
            }
            let was = self.run.input.cap.configured_level()?;
            let resuming = was == Level::Shells && req.level.is_some_and(|l| l != was);
            if resuming {
                // Never retire a hold while its old bytes could still be unread.
                if !self.run.drain_lowered(Level::Shells)? {
                    let _ = req.done.send(Err(
                        "capture queues still busy, recording remains at shells".into(),
                    ));
                    continue;
                }
                if !self.run.prepare_resume()? {
                    self.notice_privacy_stop()?;
                    let _ = req.done.send(Err(STOPPED.into()));
                    continue;
                }
            }
            let result = req
                .level
                .map(|level| self.run.input.cap.set_level(level))
                .transpose();
            if resuming {
                self.run.input.cap.arm_resume(false)?;

                // A missing task may still have bytes queued before its exit.
                // Open any new spans now, but let the ordered exit close them.
                let held = self.run.input.cap.rule_tasks()?;
                restore_exclusions(&mut self.run.store, &held, &mut self.run.totals)
                    .context("recheck terminal exclusions on resume")?;
            }

            // Attachment can fail partway. Keep userspace aligned with the
            // effective level even if the request itself will report an error.
            let level = if result.is_ok() {
                req.level.unwrap_or(was)
            } else {
                self.run.input.cap.configured_level()?
            };
            if level < was {
                self.run.finish_lowering(level, &self.health)?;
            } else if level > was {
                self.run.store.record_commands = level == Level::Pipes;
                if was == Level::Shells {
                    lock(&self.run.live)?.census(Path::new("/proc"));
                }
            }

            // A privacy mark can fail during the drain or hook change.
            self.notice_privacy_stop()?;
            if self.privacy_stopped {
                let _ = req.done.send(Err(STOPPED.into()));
                continue;
            }
            let answer = self.save_level(
                level,
                req.input,
                result.context("set the level in the kernel").map(|_| ()),
            );
            let _ = req.done.send(answer.map_err(|e| format!("{e:#}")));
        }
        Ok(())
    }

    /// Only the capture loop writes settings. Readers can see the change
    /// while the file and its parent directory are being synced.
    fn save_level(
        &self,
        level: Level,
        input: Option<bool>,
        applied: anyhow::Result<()>,
    ) -> anyhow::Result<server::LevelState> {
        let saved = {
            let mut settings = self
                .settings
                .lock()
                .map_err(|_| anyhow::anyhow!("settings poisoned"))?;
            settings.detached = self.run.input.cap.detached();
            settings.level = level;
            applied?;
            if let Some(input) = input {
                settings.input = input;
            }
            settings.clone()
        };
        saved
            .save()
            .context("in force, but not saved past a restart")?;
        Ok(server::LevelState {
            level,
            input: saved.input,
            detached: saved.detached,
        })
    }
}

impl Loop {
    /// The kernel has already stopped new admissions. At ptys only the
    /// old arguments must catch up. Existing writers and terminals may
    /// continue indefinitely. At shells, drain their queued output too.
    fn drain_lowered(&mut self, level: Level) -> anyhow::Result<bool> {
        let pending = self.drain_until(|run, work| {
            if level == Level::Ptys {
                run.input
                    .args
                    .as_ref()
                    .is_none_or(|ring| ring.published() == ring.producer())
            } else {
                work == Drain::Quiet
            }
        })?;
        Ok(pending.is_none())
    }

    pub(super) fn finish_lowering(
        &mut self,
        level: Level,
        health: &health::Health,
    ) -> anyhow::Result<()> {
        if !self.drain_lowered(level)? {
            health.emit(
                "capture-level-backlog",
                1,
                "Capture was reduced while the queues were busy. Earlier commands may be incomplete.",
            );
        }
        self.store.record_commands = false;
        if level == Level::Shells {
            if let Some(piped) = self.store.runs.piped.as_mut() {
                // At this level the kernel sends no ends, and that was asked for.
                piped.stop(health::unix_ns(), false);
            }
            self.store.runs.interrupt();
        }
        Ok(())
    }

    fn prepare_resume(&mut self) -> anyhow::Result<bool> {
        {
            let mut live = lock(&self.live)?;
            live.lose_metadata(monotonic_ns());
            if let Some(set) = &self.untracked {
                recover_pauses(&mut live, &mut self.store, set)?;
            }
            self.pauses.reset(&live.untracked);
            self.pauses.recovered_status(&mut live);
        }

        let boundary = monotonic_ns();
        arm_resume(&mut self.input.cap, |held| {
            self.store.snapshot_resume_holds(held, boundary)?;
            self.store
                .resume_spans(held, &mut self.totals)
                .context("restore terminal exclusions before resuming recording")
        })
    }
}
