//! The capture loop's open runs and their current commands. Activity has
//! the same lifetime as its owner, including a run still draining at seal.
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use ttx_api::v1::{Process, Run};
use ttx_bpf_event::{KIND_CTTY, KIND_EXEC, KIND_EXIT};
use ttx_id::Id;

use crate::live::{Image, Live};
use crate::mute::Launcher;

const MAX_COMMANDS: usize = 256;
const MAX_PREVIEWS_PER_RUN: usize = 32;
const REPLY_PREVIEW_BYTES: usize = 512 << 10;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub(crate) struct RunKey {
    pub uid: u32,
    pub id: Id,
}

pub(crate) type Shared = Arc<Mutex<Activity>>;

pub(crate) struct Member {
    pub run: RunKey,
    pub image: Image,
    pub last: u64,
    /// The same first, filtered argument frame the run's index uses.
    pub preview: Option<Arc<str>>,
}

#[derive(Default)]
pub(crate) struct Activity {
    /// Latest Unix output timestamp, zero before the first write.
    pub open: HashMap<RunKey, u64>,
    /// Current run and latest output timestamp by process.
    pub members: HashMap<u32, Member>,
}

struct Snapshot {
    last: u64,
    launcher: u64,
    members: Vec<Command>,
}

struct Command {
    pid: u32,
    last: u64,
    preview: Option<Arc<str>>,
}

impl Activity {
    pub fn keys(&self, owner: Option<u32>) -> Vec<RunKey> {
        self.open
            .keys()
            .filter(|run| owner.is_none_or(|uid| run.uid == uid))
            .copied()
            .collect()
    }

    /// Filesystem checks ran without either lock. Recheck membership and
    /// closure together before joining process details from the live model.
    fn snapshot(
        &self,
        live: &Live,
        found: &[Launcher],
        previews: bool,
    ) -> HashMap<RunKey, Snapshot> {
        let mut visible: HashMap<_, _> = found
            .iter()
            .filter_map(|r| {
                let last = *self.open.get(&r.run)?;

                // A launcher can be a command in a different run of the same owner.
                let launcher = self
                    .members
                    .get(&r.pid)
                    .filter(|m| m.run.uid == r.run.uid && live.matches_image(r.pid, m.image))
                    .map_or(0, |m| m.last);
                Some((
                    r.run,
                    Snapshot {
                        last,
                        launcher,
                        members: Vec::new(),
                    },
                ))
            })
            .collect();
        for (&pid, m) in &self.members {
            if let Some(row) = visible.get_mut(&m.run)
                && live.matches_image(pid, m.image)
            {
                row.members.push(Command {
                    pid,
                    last: m.last,
                    preview: if previews { m.preview.clone() } else { None },
                });
            }
        }
        visible
    }
}

/// The caller holds Live first, as the capture loop does. Release the
/// activity lock before sorting commands and building the API response.
pub(crate) fn join(
    shared: &Shared,
    live: &Live,
    found: Vec<Launcher>,
    previews: bool,
) -> Vec<(Run, u64)> {
    if found.is_empty() {
        return Vec::new();
    }
    let mut snapshot = shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .snapshot(live, &found, previews);

    // Arguments can cross a queued exit before terminal metadata catches
    // up. Withhold that PID until the live image agrees with membership.
    let changing: HashSet<_> = live
        .held
        .iter()
        .filter(|ev| {
            matches!(ev.kind, KIND_EXEC | KIND_EXIT) || (ev.kind == KIND_CTTY && ev.ret == 1)
        })
        .map(|ev| ev.tgid)
        .collect();
    let mut preview_bytes = REPLY_PREVIEW_BYTES;
    found
        .into_iter()
        .filter_map(|r| {
            let mut row = snapshot.remove(&r.run)?;
            if !changing.is_empty() {
                row.members
                    .retain(|command| !changing.contains(&command.pid));
            }

            // Return the lowest eligible PIDs in order, sorting only those
            // the protocol can carry.
            if row.members.len() > MAX_COMMANDS {
                row.members
                    .select_nth_unstable_by_key(MAX_COMMANDS, |command| command.pid);
                row.members.truncate(MAX_COMMANDS);
            }
            row.members.sort_unstable_by_key(|command| command.pid);
            let mut output = HashMap::new();
            if row.launcher != 0 && !changing.contains(&r.pid) {
                output.insert(r.pid, row.launcher);
            }
            let mut commands = Vec::with_capacity(row.members.len());
            let mut preview_by_pid = HashMap::new();
            for Command { pid, last, preview } in row.members {
                if let Some(process) = live.process(pid) {
                    if commands.len() < MAX_PREVIEWS_PER_RUN
                        && let Some(line) = preview
                        && line.len() <= preview_bytes
                    {
                        preview_bytes -= line.len();
                        preview_by_pid.insert(pid, line.to_string());
                    }
                    if last != 0 {
                        output.insert(pid, last);
                    }
                    commands.push(process);
                }
            }
            Some((
                Run {
                    last_output_unix_ns: row.last,
                    output_by_pid_unix_ns: output,
                    preview_by_pid,
                    recording: r.key,
                    uid: r.run.uid,
                    launcher: Some(Process {
                        pid: r.pid,
                        comm: r.comm,
                        ..Default::default()
                    }),
                    commands,
                },
                r.start_ticks,
            ))
        })
        .collect()
}

/// Resolve each PID once per request, outside both locks. Rotated runs
/// can have the same launcher PID but name different process lifetimes.
pub(crate) fn verify_launchers(
    rows: Vec<(Run, u64)>,
    mut observe: impl FnMut(u32) -> Option<u64>,
) -> Vec<Run> {
    let mut starts = HashMap::new();
    rows.into_iter()
        .filter_map(|(row, expected)| {
            let pid = row.launcher.as_ref()?.pid;
            let actual = *starts.entry(pid).or_insert_with(|| observe(pid));
            (actual == Some(expected)).then_some(row)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reused_launcher_is_accepted_only_for_its_current_lifetime() {
        let row = |pid, expected| {
            (
                Run {
                    launcher: Some(Process {
                        pid,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                expected,
            )
        };
        let mut calls = Vec::new();
        let runs = verify_launchers(
            vec![row(10, 1), row(20, 2), row(10, 3), row(20, 4)],
            |pid| {
                calls.push(pid);
                (pid == 10).then_some(3)
            },
        );
        assert_eq!(calls, [10, 20]);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].launcher.as_ref().unwrap().pid, 10);
    }
}
