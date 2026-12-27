//! Which recording a script file given to `ssh` goes to, and whether it may (POSITIONS P120).
//! The file is read by [`Scripts::read`](crate::script::Scripts::read), once its recording is known to take it.

use std::io;

use ttx_bpf_event::{KIND_EXEC, MetaEvent, RULE_NO_OUTPUT};
use ttx_frame::v1::{self, frame::Body};
use ttx_log::tombstone::is_tombstoned;

use super::{Store, Written, comm};
use crate::live::{self, Live};
use crate::monotonic_ns;
use crate::script::{Place, Started};

impl Store {
    /// Note an `ssh` the kernel saw start, unless a rule of root's keeps its output out.
    pub(crate) fn note_script(&mut self, ev: &MetaEvent) {
        let Some(scripts) = &mut self.scripts else {
            return;
        };
        if ev.kind == KIND_EXEC && comm(&ev.comm) == "ssh" && ev.ret & RULE_NO_OUTPUT as i64 == 0 {
            let started = Started {
                tgid: ev.tgid,
                uid: ev.uid,
                ts_ns: ev.ts_ns,
                tty_ptr: ev.tty_ptr,
            };
            scripts.note(started, monotonic_ns());
        }
    }

    /// The commands noted since the last call, each with the recording it belongs to.
    pub(crate) fn scripts_noted(&mut self, live: &Live) -> Vec<(Started, Place)> {
        let started = self.scripts.as_mut().map(|scripts| scripts.take());
        started
            .into_iter()
            .flatten()
            .filter_map(|started| Some((started, place(&started, live)?)))
            .collect()
    }

    /// Keep the script `started` was given where its recording takes one: capture is on there,
    /// and it is that user's alone. All of it is asked before the file is touched, and what a
    /// pause can change again after.
    pub(crate) fn keep_script(
        &mut self,
        started: &Started,
        place: Place,
        untracked: Option<&ttx_bpf::Untracked>,
        w: &mut Written,
    ) -> io::Result<()> {
        let tty = started.tty_ptr;
        let paused = |store: &Store| {
            tty != 0
                && (store.private.contains(&tty) || untracked.is_some_and(|set| set.contains(tty)))
        };
        if self.in_outage() || paused(self) {
            return Ok(());
        }
        let command = match place {
            Place::Terminal(tty) if !self.is_of_one(tty, started.uid) => return Ok(()),
            Place::Proxy(proxy) if live::uid_of(proxy.pid) != Some(started.uid) => return Ok(()),
            Place::Run => match self.runs.script_command(started.uid, started.tgid) {
                Some(command) => Some(command),
                None => return Ok(()),
            },
            Place::Terminal(_) | Place::Proxy(_) => None,
        };
        let read = self
            .scripts
            .as_mut()
            .and_then(|scripts| scripts.read(started));
        let Some(mut script) = read else {
            return Ok(());
        };
        if paused(self) {
            return Ok(());
        }
        match (place, command) {
            (Place::Terminal(tty), _) => self.terminal_script(tty, script, untracked, w),
            (Place::Proxy(proxy), _) => {
                if let Some(scripts) = &mut self.scripts {
                    scripts.send(proxy, script);
                }
                Ok(())
            }
            (Place::Run, Some((tgid, cid))) => {
                script.cid = cid;
                w.frames += self.runs.script(self.clock.current(), tgid, script)?;
                Ok(())
            }
            (Place::Run, None) => Ok(()),
        }
    }

    /// Whether every process that led a session on this terminal was seen, and was `uid`'s.
    fn is_of_one(&self, tty: u64, uid: u32) -> bool {
        !self.ownerless.contains(&tty)
            && self
                .owners
                .get(&tty)
                .is_some_and(|owners| owners.complete() && owners.uids().0 == [uid])
    }

    fn terminal_script(
        &mut self,
        tty: u64,
        script: v1::Script,
        untracked: Option<&ttx_bpf::Untracked>,
        w: &mut Written,
    ) -> io::Result<()> {
        // What keys typed for someone need holds here too: capture is on, the store is writing,
        // and the recording is open or opened again.
        let Some(id) = self.recorded(tty).map(|known| known.id) else {
            return Ok(());
        };
        if is_tombstoned(&self.root.join("terminals").join(id.to_string())) {
            return Ok(());
        }
        let Ok(time) = self.may_type(tty, id, untracked, w)? else {
            return Ok(());
        };
        let Some(terminal) = self.terminals.get_mut(&tty) else {
            return Ok(());
        };
        terminal.segment.append(&v1::Frame {
            time: Some(time),
            body: Some(Body::Script(script)),
        })?;
        w.frames += 1;
        terminal.segment.inner.flush()
    }
}

/// The recording of the terminal `started` is on, or of the command it was started under.
fn place(started: &Started, live: &Live) -> Option<Place> {
    let tty = started.tty_ptr;
    if tty == 0 {
        return Some(Place::Run);
    }
    if let Some(proxy) = live.recording_proxy(tty) {
        return Some(Place::Proxy(proxy));
    }
    let Some(pid) = live.owner_proxy(tty) else {
        return Some(Place::Terminal(tty));
    };
    let start = live::start_ticks(pid)?;
    Some(Place::Proxy(crate::grants::Proxy { pid, start }))
}
