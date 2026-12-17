//! Pause ownership lives for a terminal, a client process or a private shell.
//! The kernel only knows whether to capture. A recovered hold can prevent
//! recording but can never authorize automatically resuming a display.
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::Context;
use ttx_api::v1::PauseReason;

use crate::{
    grants::Proxy,
    live::{self, PauseStatus},
    server::TrackRequest,
};

/// Bound advisory procfs work even when many displays share clients.
const EXIT_CHECKS_PER_SYNC: usize = 64;

#[derive(Default)]
pub(super) struct Pauses {
    holds: HashMap<u64, Hold>,
    /// Display evidence only. A listing never releases or edits a hold.
    ended: HashSet<Proxy>,
    pending_checks: Vec<Proxy>,
    /// Each untracked target's relay partners, to bring back with it.
    pub(super) groups: HashMap<u64, Vec<(u64, i32)>>,
    pub(super) timed: Vec<TimedPause>,
    /// Beside the lock for this pin set, in the boot's runtime directory.
    path: Option<PathBuf>,
}

/// Older readers see a relay as another client that can only block
/// tracking. Existing client rows have no source PTY.
#[derive(serde::Serialize, serde::Deserialize)]
struct SavedHold {
    tty: u64,
    pid: u32,
    start: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<u64>,
}

impl Pauses {
    pub(super) fn is_empty(&self) -> bool {
        self.holds.is_empty() && self.groups.is_empty() && self.timed.is_empty()
    }

    pub(super) fn note_manual(&self, live: &mut live::Live, targets: &[(u64, i32)], pause: bool) {
        // Superseding a timer also stops the timer on its original partners.
        let partners = self.groups.get(&targets[0].0).into_iter().flatten();
        for &(ptr, _) in targets.iter().chain(partners) {
            let hint = live.pause_status.entry(ptr).or_default();
            if hint.base != PauseReason::Private {
                hint.base = if pause {
                    PauseReason::Manual
                } else {
                    PauseReason::Untracked
                };
            }
        }
    }

    /// A recovered pause needs an explicit track even after its last veto
    /// ends. Only publish that advice after checking the saved holds.
    pub(super) fn recovered_status(&self, live: &mut live::Live) {
        for &ptr in &live.untracked {
            live.pause_status
                .entry(ptr)
                .or_insert(PauseStatus::new(PauseReason::Resume));
        }
        self.refresh_status(live);
    }

    /// A client can disappear without detaching, or a recovered relay
    /// without a close event. Check a batch of lifetimes per sync, outside
    /// the live lock. Never shorten a fresh private hold on this evidence.
    pub(super) fn check_exits(&mut self) -> bool {
        if self.holds.is_empty() {
            self.pending_checks.clear();
            self.ended.clear();
            return false;
        }
        if self.pending_checks.is_empty() {
            let mut clients = HashSet::new();
            for hold in self.holds.values() {
                clients.extend(
                    hold.holders
                        .iter()
                        .map(|&(pid, start)| Proxy { pid, start }),
                );
                clients.extend(hold.private.iter().filter_map(|p| match p {
                    Private::Relay {
                        writer,
                        recovered: true,
                        ..
                    } => Some(*writer),
                    _ => None,
                }));
            }
            self.ended.retain(|p| clients.contains(p));
            self.pending_checks.extend(clients.difference(&self.ended));
        }
        let mut changed = false;
        let first = self
            .pending_checks
            .len()
            .saturating_sub(EXIT_CHECKS_PER_SYNC);
        for p in self.pending_checks.drain(first..) {
            if matches!(live::lifetime_ended(p.pid, p.start), Ok(true)) {
                changed |= self.ended.insert(p);
            }
        }
        changed
    }

    /// Project only on changes. Listings never read the saved roster
    /// or probe processes. The owner must be able to resume every partner.
    pub(super) fn refresh_status(&self, live: &mut live::Live) {
        let status = &mut live.pause_status;
        for hint in status.values_mut() {
            hint.blocker = None;
            hint.until_ms = None;
        }
        for (&ptr, hold) in &self.holds {
            if live.untracked.contains(&ptr) {
                status.entry(ptr).or_default().blocker = Some(hold.reason(&self.ended));
            }
        }
        for (&owner, partners) in &self.groups {
            if !live.untracked.contains(&owner) {
                continue;
            }
            let blocker = std::iter::once(owner)
                .chain(partners.iter().map(|&(p, _)| p))
                .filter_map(|ptr| self.holds.get(&ptr))
                .map(|hold| hold.reason(&self.ended))
                .max_by_key(|reason| match reason {
                    PauseReason::Private => 3,
                    PauseReason::Relay => 2,
                    PauseReason::Attached => 1,
                    _ => 0,
                });
            status.entry(owner).or_default().blocker = blocker;
        }
        for timer in &self.timed {
            let blocker = status.get(&timer.tty).and_then(|s| s.blocker);
            let mut set = |ptr| {
                if live.untracked.contains(&ptr) {
                    let hint = status.entry(ptr).or_default();
                    hint.until_ms = Some(timer.until_ms);
                    hint.blocker = hint.blocker.or(blocker);
                }
            };
            set(timer.tty);
            if let Some(partners) = self.groups.get(&timer.tty) {
                for &(ptr, _) in partners {
                    set(ptr);
                }
            }
        }
    }

    pub(super) fn open(path: Option<PathBuf>, dark: &HashSet<u64>) -> anyhow::Result<Self> {
        let mut pauses = Self {
            path,
            ..Self::default()
        };
        let Some(path) = &pauses.path else {
            return Ok(pauses);
        };
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(pauses),
            Err(e) => return Err(e).context("read attached display holds"),
        };
        let saved: Vec<SavedHold> =
            serde_json::from_slice(&bytes).context("decode attached display holds")?;
        for SavedHold {
            tty,
            pid,
            start,
            relay,
        } in saved
        {
            let hold = pauses.holds.entry(tty).or_default();
            if let Some(source) = relay {
                hold.protect(Private::Relay {
                    source,
                    writer: Proxy { pid, start },
                    recovered: true,
                });
            } else if !hold.holders.contains(&(pid, start)) {
                hold.holders.push((pid, start));
            }
        }
        pauses.reset(dark);
        Ok(pauses)
    }

    /// A successful hold lets the proxy show sensitive bytes. Publish its
    /// identity before acknowledging it. A rename on /run survives a daemon
    /// crash, and the identities have no meaning across machine boots.
    fn publish(&self) -> anyhow::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut rows = Vec::new();
        for (&tty, h) in &self.holds {
            for &(pid, start) in &h.holders {
                rows.push(SavedHold {
                    tty,
                    pid,
                    start,
                    relay: None,
                });
            }
            for &child in &h.private {
                if let Private::Relay {
                    source,
                    writer: Proxy { pid, start },
                    ..
                } = child
                {
                    rows.push(SavedHold {
                        tty,
                        pid,
                        start,
                        relay: Some(source),
                    });
                }
            }
        }
        let next = path.with_extension("holds.next");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&next)?;
        file.write_all(&serde_json::to_vec(&rows)?)?;
        fs::rename(next, path)?;
        Ok(())
    }

    /// Only the display needs a surviving pin. Its source can already
    /// be recording again. The kernel separately protects private shells.
    /// A gap loses the evidence needed to restore any display automatically.
    pub(super) fn reset(&mut self, dark: &HashSet<u64>) {
        self.ended.clear();
        self.pending_checks.clear();
        self.timed.clear();
        self.groups.clear();
        self.holds.retain(|ptr, hold| {
            hold.restore = false;
            hold.private.retain_mut(|child| match child {
                Private::Shell(_) => false,
                Private::Relay { recovered, .. } => {
                    *recovered = true;
                    true
                }
            });
            dark.contains(ptr) && hold.live()
        });
    }

    /// After a restart there may be no controlling-tty event for this
    /// already-running client. It can still withdraw its own holds. Leave
    /// every kernel mark in place for an explicit track.
    pub(super) fn release_restored(&mut self, client: (u32, u64)) -> anyhow::Result<bool> {
        let mut found = false;
        for h in self.holds.values().filter(|h| h.holders.contains(&client)) {
            if h.restore {
                return Ok(false);
            }
            found = true;
        }
        if found {
            self.commit(&HoldStep::LetGo, client, &[], &[])?;
        }
        Ok(found)
    }

    pub(super) fn step(
        &mut self,
        req: &TrackRequest,
        caller: (u32, u64),
        targets: &[(u64, i32)],
        dark: bool,
    ) -> HoldStep {
        if req.private {
            return HoldStep::Private;
        }
        hold_step(
            &mut self.holds,
            req.hold,
            req.tracked,
            req.expected_terminal.is_some(),
            caller,
            targets,
            dark,
        )
    }

    pub(super) fn commit(
        &mut self,
        step: &HoldStep,
        caller: (u32, u64),
        targets: &[(u64, i32)],
        dark: &[bool],
    ) -> anyhow::Result<()> {
        hold_done(&mut self.holds, step, caller, targets, dark);
        if matches!(step, HoldStep::Take | HoldStep::Release | HoldStep::LetGo) {
            self.publish()
                .context("preserve attached displays across restart")?;
        }
        Ok(())
    }

    /// Publish all forwarding lifetimes together before the private
    /// command can run. A failed write leaves the previous roster intact.
    pub(super) fn hold_relays(&mut self, relays: &[(u64, u64, Proxy)]) -> anyhow::Result<()> {
        for &(display, _, writer) in relays {
            anyhow::ensure!(
                self.holds.contains_key(&display),
                "missing private display hold"
            );
            anyhow::ensure!(
                live::start_ticks(writer.pid) == Some(writer.start),
                "private relay changed while pausing capture"
            );
        }

        // A failed admission must not strand an unused relay or erase a
        // hold from an earlier private command on the same display.
        let mut added = Vec::new();
        for &(display, source, writer) in relays {
            let child = Private::Relay {
                source,
                writer,
                recovered: false,
            };
            if self.holds.entry(display).or_default().protect(child) {
                added.push((display, child));
            }
        }
        if !added.is_empty()
            && let Err(error) = self.publish()
        {
            for (display, child) in added {
                if let Some(h) = self.holds.get_mut(&display) {
                    h.private.retain(|&p| p != child);
                }
            }
            return Err(error).context("preserve private relays across restart");
        }
        Ok(())
    }

    pub(super) fn retire(&mut self, released: Vec<u64>) -> Vec<u64> {
        let (ready, changed) =
            retired_displays(&mut self.holds, &mut self.groups, &mut self.timed, released);
        if changed && let Err(error) = self.publish() {
            // A stale veto can only keep a display paused on a later restart.
            eprintln!("ttxd: could not retire saved private relay: {error:#}");
        }
        ready
    }

    pub(super) fn supersede(&mut self, targets: &[(u64, i32)]) {
        supersede(&mut self.timed, &mut self.groups, targets);
    }
}

/// Both holds end on PTY release. Only external relays need a process
/// lifetime to distinguish a missed close from a still-buffering relay.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Private {
    Shell(u64),
    Relay {
        source: u64,
        writer: Proxy,
        recovered: bool,
    },
}

/// No request may track a display until its last private shell or client
/// has let go. The first hold remembers if the display was already dark.
#[derive(Default)]
struct Hold {
    /// Each holder by pid and start: one that has exited holds nothing.
    holders: Vec<(u32, u64)>,
    /// Private shells and buffering relays by kernel object. These end
    /// at release, even if the initial shell has already exited.
    private: Vec<Private>,
    /// Losing the last client without a release cancels automatic
    /// restoration, including a timer or relay that predated the hold.
    abandoned: bool,
    /// Track it again when the last lets go: the first hold darkened it, and nothing has
    /// asked for it dark since.
    restore: bool,
}

/// What holds make of a tracking request, decided before it changes anything; what it
/// does to the holds is done only once the change is (see [`hold_done`]), so a request
/// that fails (busy capture, a refused attestation) can be asked again.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HoldStep {
    /// No hold is involved: change the terminals as asked.
    Proceed,
    /// Take a hold on every target, once they are dark.
    Take,
    /// Hold every display for the lifetime of a private terminal.
    Private,
    /// A holder letting go, and the last: track the targets again, then forget its holds.
    Release,
    /// A holder letting go that leaves them dark: forget its holds, change nothing.
    LetGo,
    /// Someone else asked for them dark: once they are, the holds leave them dark.
    Darkened,
    Refused(String),
}

/// Holds and a tracking request on `targets` (the caller's terminal first, then the
/// terminals relaying it). A holder letting go tracks them again only as the last on
/// every one, and only if every one of its holds darkened its terminal; anyone else's
/// track waits for every live holder (a timed pause's end is deferred to it); anyone
/// else's untrack means they stay dark. `first_dark`: whether the caller's terminal is
/// untracked now. Only exited holders are dropped here.
fn hold_step(
    holds: &mut HashMap<u64, Hold>,
    hold: bool,
    tracked: bool,
    timed: bool,
    caller: (u32, u64),
    targets: &[(u64, i32)],
    first_dark: bool,
) -> HoldStep {
    let mut any_held = false;
    for &(p, index) in targets {
        let Some(h) = holds.get_mut(&p) else { continue };
        let live = h.live();
        if timed && h.abandoned {
            return HoldStep::Refused(format!(
                "the client on pts{index} exited; use `ttx capture track`"
            ));
        }
        if live {
            any_held = true;
        } else if !h.abandoned || (tracked && !hold && !timed) {
            holds.remove(&p);
        }
    }
    if hold && tracked {
        let first = targets[0].0;
        if !holds
            .get(&first)
            .is_some_and(|h| h.holders.contains(&caller))
        {
            return if first_dark {
                HoldStep::Refused(
                    "the daemon holds nothing of this client here (it restarted, or lost track \
                     of terminals): `ttx capture track` records this terminal again"
                        .into(),
                )
            } else {
                HoldStep::LetGo
            };
        }
        let last = targets.iter().all(|&(p, _)| {
            holds.get(&p).is_none_or(|h| {
                h.restore && h.private.is_empty() && h.holders.iter().all(|c| *c == caller)
            })
        });
        return if last {
            HoldStep::Release
        } else {
            HoldStep::LetGo
        };
    }
    if hold {
        return HoldStep::Take;
    }

    // Retry a timer for its entire relay group after the last hold.
    // Transferring just one partner to a hold strands the other displays.
    match (tracked, any_held) {
        (_, false) => HoldStep::Proceed,
        (false, true) => HoldStep::Darkened,
        (true, true) if timed => HoldStep::Refused(crate::BUSY.into()),
        (true, true) => {
            if let Some((p, i)) = targets
                .iter()
                .find(|(p, _)| holds.get(p).is_some_and(|h| !h.private.is_empty()))
            {
                if holds[p]
                    .private
                    .iter()
                    .all(|v| matches!(v, Private::Relay { .. }))
                {
                    return HoldStep::Refused(format!(
                        "pts{i} may still forward private output. Close the nested terminal first"
                    ));
                }
                return HoldStep::Refused(format!(
                    "pts{i} is showing a private session; wait for it to end"
                ));
            }
            let i = targets
                .iter()
                .find(|&&(p, _)| holds.contains_key(&p))
                .map_or(-1, |&(_, i)| i);
            HoldStep::Refused(format!(
                "pts{i} is held dark by a `ttx attach` on it while its session is not \
                 recorded: it is tracked again when that session is, or when it leaves"
            ))
        }
    }
}

/// What `step` does to the holds on `targets`, once its change (if any) is done.
/// `was_dark`: each target's state before a [`HoldStep::Take`]'s untrack.
fn hold_done(
    holds: &mut HashMap<u64, Hold>,
    step: &HoldStep,
    caller: (u32, u64),
    targets: &[(u64, i32)],
    was_dark: &[bool],
) {
    // Letting go is of every hold the caller has, those on terminals this request does not
    // name (a relay partner dark before the hold) among them.
    if matches!(step, HoldStep::Release | HoldStep::LetGo) {
        // When a private shell still covers a relay partner, defer the
        // whole group's restoration until its last private shell exits.
        let children: HashSet<_> = targets
            .iter()
            .filter_map(|(p, _)| holds.get(p))
            .flat_map(|h| h.private.iter().copied())
            .collect();
        if !children.is_empty() {
            for &(ptr, _) in targets {
                if let Some(h) = holds.get_mut(&ptr)
                    && h.holders.contains(&caller)
                {
                    h.private = children.iter().copied().collect();
                }
            }
        }
        holds.retain(|_, h| {
            h.holders.retain(|c| *c != caller);
            h.abandoned || !h.holders.is_empty() || !h.private.is_empty()
        });
        return;
    }
    for (n, &(p, _)) in targets.iter().enumerate() {
        match step {
            HoldStep::Take | HoldStep::Private => {
                let h = holds.entry(p).or_insert_with(|| Hold {
                    restore: !was_dark.get(n).copied().unwrap_or(true),
                    ..Default::default()
                });
                if *step == HoldStep::Private {
                    h.live();
                    h.protect(Private::Shell(targets[0].0));
                } else if !h.holders.contains(&caller) {
                    h.holders.push(caller);
                }
            }
            HoldStep::Darkened => {
                if let Some(h) = holds.get_mut(&p) {
                    h.restore = false;
                }
            }
            HoldStep::Release | HoldStep::LetGo | HoldStep::Proceed | HoldStep::Refused(_) => {}
        }
    }
}

impl Hold {
    fn reason(&self, ended: &HashSet<Proxy>) -> PauseReason {
        if self.private.iter().any(|p| matches!(p, Private::Shell(_))) {
            PauseReason::Private
        } else if self.private.iter().any(|p| !matches!(p, Private::Relay { writer, recovered: true, .. } if ended.contains(writer))) {
            PauseReason::Relay
        } else if self.holders.iter().any(|&(pid, start)| !ended.contains(&Proxy { pid, start })) {
            PauseReason::Attached
        } else {
            PauseReason::Resume
        }
    }

    /// Register a new veto once, even if another command shares its relay.
    fn protect(&mut self, child: Private) -> bool {
        if self.private.contains(&child) {
            return false;
        }
        self.private.push(child);
        true
    }

    /// Whether a holder still runs.
    fn live(&mut self) -> bool {
        // A missed close can precede the writer's exit. Keep unknown
        // lifetimes and never shorten a fresh hold on this evidence.
        self.private.retain(|child| match child {
            Private::Relay {
                writer,
                recovered: true,
                ..
            } => !matches!(live::lifetime_ended(writer.pid, writer.start), Ok(true)),
            _ => true,
        });
        let had_clients = !self.holders.is_empty();
        self.holders
            .retain(|&(pid, start)| !matches!(live::lifetime_ended(pid, start), Ok(true)));
        if had_clients && self.holders.is_empty() {
            // A vanished client never acknowledged the end of its dark
            // interval. Only an explicit track may lift it now.
            self.restore = false;
            self.abandoned = true;
        }
        !self.holders.is_empty() || !self.private.is_empty()
    }
}

/// A later manual request takes priority over old timers and over the
/// restoration of a partner when its former relay ends.
fn supersede(
    timed: &mut Vec<TimedPause>,
    groups: &mut HashMap<u64, Vec<(u64, i32)>>,
    targets: &[(u64, i32)],
) {
    let changed = |ptr| targets.iter().any(|&(p, _)| p == ptr);
    timed.retain(|t| !changed(t.tty));
    for (&owner, partners) in groups {
        if owner != targets[0].0 {
            partners.retain(|(p, _)| !changed(*p));
        }
    }
}

/// Retire an entire batch before offering any surviving display for
/// restoration. A released address may already name a new private tty.
fn retired_displays(
    holds: &mut HashMap<u64, Hold>,
    groups: &mut HashMap<u64, Vec<(u64, i32)>>,
    timed: &mut Vec<TimedPause>,
    released: Vec<u64>,
) -> (Vec<u64>, bool) {
    let gone: HashSet<_> = released.iter().copied().collect();
    timed.retain(|t| !gone.contains(&t.tty));
    for partners in groups.values_mut() {
        partners.retain(|(p, _)| !gone.contains(p));
    }
    let mut ready = Vec::new();
    let mut changed = false;
    for ptr in released {
        if let Some(h) = holds.remove(&ptr) {
            changed |= h.private.iter().any(|p| matches!(p, Private::Relay { .. }));
        }
        for (p, _) in groups.remove(&ptr).unwrap_or_default() {
            if let Some(hold) = holds.get_mut(&p) {
                if hold.live() && !hold.abandoned {
                    hold.restore = true;
                }
            } else {
                ready.push(p);
            }
        }
    }

    holds.retain(|&ptr, h| {
        if h.private.is_empty() {
            return h.abandoned || !h.holders.is_empty();
        }
        h.private.retain(|child| match child {
            Private::Shell(tty) => !gone.contains(tty),
            Private::Relay { source, .. } => {
                let closed = gone.contains(source);
                changed |= closed;
                !closed
            }
        });
        if !h.private.is_empty() || h.live() || h.abandoned {
            return true;
        }
        if h.restore {
            groups.remove(&ptr);
            ready.push(ptr);
        }
        false
    });
    (ready, changed)
}

/// A timed pause: the terminal paused (by kernel object), when it resumes, and who paused it.
#[derive(Clone, Copy)]
pub(super) struct TimedPause {
    pub(super) tty: u64,
    pub(super) index: i32,
    pub(super) due: Instant,
    /// Stable display estimate. Retries never restart the user's countdown.
    pub(super) until_ms: u64,
    pub(super) uid: u32,
    pub(super) first_seen: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> (u32, u64) {
        let pid = std::process::id();
        (pid, crate::live::start_ticks(pid).expect("start"))
    }

    /// Take a hold as the daemon would: decided, then done.
    fn take(
        holds: &mut HashMap<u64, super::Hold>,
        who: (u32, u64),
        t: &[(u64, i32)],
        dark: &[bool],
    ) {
        let step = hold_step(holds, true, false, false, who, t, dark[0]);
        assert_eq!(step, HoldStep::Take);
        hold_done(holds, &step, who, t, dark);
    }

    #[test]
    fn recovered_client_holds_can_only_inhibit_recording() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.holds");
        let who = me();
        let mut first = Pauses::open(Some(path.clone()), &HashSet::new()).unwrap();
        let targets = [(10, 1), (11, 2)];
        first
            .commit(&HoldStep::Take, who, &targets, &[false, false])
            .unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let dark = HashSet::from([10]);
        let mut next = Pauses::open(Some(path.clone()), &dark).unwrap();
        assert_eq!(next.holds.len(), 1);
        assert_eq!(next.holds[&10].holders, [who]);
        assert!(!next.holds[&10].restore);
        assert!(!next.release_restored((who.0, who.1 + 1)).unwrap());
        assert!(next.release_restored(who).unwrap());
        assert!(
            Pauses::open(Some(path.clone()), &dark)
                .unwrap()
                .holds
                .is_empty()
        );
        fs::write(&path, b"[{").unwrap();
        assert!(Pauses::open(Some(path), &dark).is_err());
    }

    #[test]
    fn a_recovered_relay_waits_for_its_source_even_after_client_release_and_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.holds");
        let screen = [(10, 1)];
        let dark = HashSet::from([10]);
        let (pid, start) = me();
        let mut state = Pauses::open(Some(path.clone()), &dark).unwrap();
        state
            .commit(&HoldStep::Take, me(), &screen, &[true])
            .unwrap();
        state
            .hold_relays(&[(10, 20, Proxy { pid, start })])
            .unwrap();

        // An attach client and a writer can have the same identity.
        // Letting go of the client cannot withdraw the relay's hold.
        let mut state = Pauses::open(Some(path.clone()), &dark).unwrap();
        assert!(state.release_restored(me()).unwrap());
        let track =
            |s: &mut Pauses| hold_step(&mut s.holds, false, true, false, (0, 0), &screen, true);
        state.reset(&dark);
        assert!(matches!(track(&mut state), HoldStep::Refused(why) if why.contains("private")));
        let mut state = Pauses::open(Some(path.clone()), &dark).unwrap();
        assert!(!state.release_restored(me()).unwrap());
        assert!(matches!(track(&mut state), HoldStep::Refused(why) if why.contains("private")));

        // The writer still exists. Closing the PTY ends the veto without
        // automatically resuming capture or reviving the veto on restart.
        assert!(state.retire(vec![20]).is_empty());
        assert_eq!(track(&mut state), HoldStep::Proceed);
        let mut state = Pauses::open(Some(path), &dark).unwrap();
        assert_eq!(track(&mut state), HoldStep::Proceed);
    }

    #[test]
    fn a_reused_writer_pid_or_an_absent_display_cannot_recover_a_relay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.holds");
        let (pid, start) = me();
        let saved = serde_json::json!([
            {"tty":10, "relay":20, "pid":pid, "start":start + 1},
            {"tty":11, "relay":21, "pid":pid, "start":start},
            {"tty":12, "pid":pid, "start":start}
        ]);
        fs::write(&path, saved.to_string()).unwrap();
        let mut state = Pauses::open(Some(path), &HashSet::from([10, 12])).unwrap();
        assert_eq!(
            hold_step(
                &mut state.holds,
                false,
                true,
                false,
                (0, 0),
                &[(10, 1), (11, 2)],
                true
            ),
            HoldStep::Proceed
        );
        assert!(state.release_restored(me()).unwrap(), "legacy client row");
    }

    #[test]
    fn a_missed_close_can_be_resolved_by_the_recovered_writer_exiting() {
        let mut child = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let start = live::start_ticks(pid).unwrap();
        let mut state = Pauses::default();
        let screen = [(10, 1)];
        state
            .commit(&HoldStep::Private, (0, 0), &[(30, 3), (10, 1)], &[false; 2])
            .unwrap();
        state
            .hold_relays(&[(10, 20, Proxy { pid, start })])
            .unwrap();
        state.reset(&HashSet::from([10]));
        let mut live = live::Live::default();
        live.untracked.insert(10);
        state.recovered_status(&mut live);
        assert_eq!(live.pause_status[&10].reason(), PauseReason::Relay);
        let track =
            |s: &mut Pauses| hold_step(&mut s.holds, false, true, false, (0, 0), &screen, true);
        assert!(matches!(track(&mut state), HoldStep::Refused(_)));
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(state.check_exits());
        state.refresh_status(&mut live);
        assert_eq!(live.pause_status[&10].reason(), PauseReason::Resume);
        assert!(!state.holds[&10].private.is_empty());
        assert!(!state.check_exits());
        assert_eq!(track(&mut state), HoldStep::Proceed);
    }

    #[test]
    fn exit_checks_share_work_across_displays_and_finish_a_large_batch() {
        let mut state = Pauses::default();
        // The same clients vanished from both displays between two syncs.
        for ptr in [10, 11] {
            state.holds.entry(ptr).or_default().holders = (0..=EXIT_CHECKS_PER_SYNC)
                .map(|start| (u32::MAX, start as u64))
                .collect();
        }
        assert!(state.check_exits());
        assert_eq!(state.ended.len(), EXIT_CHECKS_PER_SYNC);
        assert_eq!(state.pending_checks.len(), 1);
        assert!(state.check_exits());
        assert_eq!(state.ended.len(), EXIT_CHECKS_PER_SYNC + 1);
        assert!(!state.check_exits());
        state.retire(vec![10, 11]);
        assert!(!state.check_exits());
        assert!(state.ended.is_empty());
    }

    #[test]
    fn a_vanished_attachment_needs_explicit_tracking_but_cannot_override_a_manual_pause() {
        let mut state = Pauses::default();
        let mut live = live::Live::default();
        live.untracked.insert(10);
        let group = [(10, 1)];
        take(&mut state.holds, (u32::MAX, 1), &group, &[false]);
        assert!(state.check_exits());
        state.refresh_status(&mut live);
        assert_eq!(live.pause_status[&10].reason(), PauseReason::Resume);
        assert_eq!(state.holds[&10].holders.len(), 1);
        state.note_manual(&mut live, &group, true);
        state.refresh_status(&mut live);
        assert_eq!(live.pause_status[&10].reason(), PauseReason::Manual);
    }

    #[test]
    fn a_failed_relay_save_keeps_only_the_already_acknowledged_relay() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.holds");
        let (pid, start) = me();
        let writer = Proxy { pid, start };
        let mut state = Pauses::open(Some(path.clone()), &HashSet::new()).unwrap();
        state
            .commit(&HoldStep::Private, (0, 0), &[(30, 3), (10, 1)], &[false; 2])
            .unwrap();
        state.hold_relays(&[(10, 20, writer)]).unwrap();
        let saved = fs::read(&path).unwrap();
        fs::create_dir(path.with_extension("holds.next")).unwrap();
        assert!(
            state
                .hold_relays(&[(10, 20, writer), (10, 21, writer)])
                .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), saved);
        fs::remove_dir(dir.path().join("pins.holds.next")).unwrap();
        assert!(state.retire(vec![30]).is_empty());
        assert_eq!(state.retire(vec![20]), [10]);
    }

    #[test]
    fn a_failed_save_cannot_acknowledge_a_hold_or_overwrite_the_previous_roster() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pins.holds");
        let mut state = Pauses::open(Some(path.clone()), &HashSet::new()).unwrap();
        state
            .commit(&HoldStep::Take, me(), &[(10, 1)], &[false])
            .unwrap();
        let saved = fs::read(&path).unwrap();
        fs::create_dir(path.with_extension("holds.next")).unwrap();
        assert!(
            state
                .commit(&HoldStep::Take, me(), &[(11, 2)], &[false])
                .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), saved);
    }

    #[test]
    fn a_timed_group_waits_for_a_held_partner_then_resumes_as_one_group() {
        let mut state = Pauses::default();
        let mut live = live::Live::default();
        live.untracked.extend([10, 11]);
        let group = [(10, 1), (11, 2)];
        state.groups.insert(10, group[1..].to_vec());
        state.timed.push(TimedPause {
            tty: 10,
            index: 1,
            due: Instant::now(),
            until_ms: 123,
            uid: 0,
            first_seen: 1,
        });
        let who = me();
        take(&mut state.holds, who, &group[1..], &[true]);
        let expire = |h: &mut HashMap<_, _>| hold_step(h, false, true, true, (0, 0), &group, true);
        assert_eq!(
            expire(&mut state.holds),
            HoldStep::Refused(crate::BUSY.into())
        );
        state.refresh_status(&mut live);
        for ptr in [10, 11] {
            assert_eq!(live.pause_status[&ptr].reason(), PauseReason::Attached);
            assert_eq!(live.pause_status[&ptr].until_ms(), None);
        }
        hold_done(&mut state.holds, &HoldStep::LetGo, who, &group[1..], &[]);
        assert_eq!(expire(&mut state.holds), HoldStep::Proceed);
        state.refresh_status(&mut live);
        for ptr in [10, 11] {
            assert_eq!(live.pause_status[&ptr].reason(), PauseReason::Timed);
            assert_eq!(live.pause_status[&ptr].until_ms(), Some(123));
        }
    }

    #[test]
    fn a_dead_client_vetoes_automatic_relay_and_timer_resumption() {
        for releases in [
            vec![vec![1, 20]],
            vec![vec![1], vec![20]],
            vec![vec![20], vec![1]],
        ] {
            let mut state = Pauses::default();
            let screen = [(10, 1)];
            state.groups.insert(1, screen.to_vec());
            take(&mut state.holds, (u32::MAX, 1), &screen, &[true]);
            state
                .commit(
                    &HoldStep::Private,
                    (0, 0),
                    &[(20, 2), (10, 1)],
                    &[false, true],
                )
                .unwrap();
            for released in releases {
                assert!(state.retire(released).is_empty());
            }
            assert!(
                matches!(hold_step(&mut state.holds, false, true, true, (0,0), &screen, true),
                HoldStep::Refused(reason) if reason != crate::BUSY)
            );
            assert_eq!(
                hold_step(&mut state.holds, false, true, false, (0, 0), &screen, true),
                HoldStep::Proceed
            );
        }
    }

    #[test]
    fn a_killed_client_leaves_its_display_dark_when_a_private_shell_ends() {
        let mut state = Pauses::default();
        take(&mut state.holds, (u32::MAX, 1), &[(10, 1)], &[false]);
        state
            .commit(
                &HoldStep::Private,
                (0, 0),
                &[(20, 2), (10, 1)],
                &[false, true],
            )
            .unwrap();
        assert!(state.retire(vec![20]).is_empty());
    }

    #[test]
    fn a_buffered_display_waits_for_the_relay_and_keeps_an_earlier_pause() {
        for paused in [false, true] {
            let mut state = Pauses::default();
            state
                .commit(
                    &HoldStep::Private,
                    (0, 0),
                    &[(30, 3), (20, 2), (10, 1)],
                    &[false, false, paused],
                )
                .unwrap();
            let (pid, start) = me();
            state
                .hold_relays(&[(10, 20, Proxy { pid, start })])
                .unwrap();
            assert_eq!(state.retire(vec![30]), [20]);
            assert!(matches!(
                hold_step(&mut state.holds, false, true, false, (0, 0), &[(10, 1)], true),
                HoldStep::Refused(reason) if reason.contains("private")
            ));
            let ready = state.retire(vec![20]);
            if paused {
                assert!(ready.is_empty());
            } else {
                assert_eq!(ready, [10]);
            }
            assert!(state.holds.is_empty());
        }
    }

    #[test]
    fn a_client_with_a_private_relay_restores_both_displays_when_the_last_hold_ends() {
        let mut state = Pauses::default();
        let who = me();
        let group = [(10, 1), (11, 2)];
        take(&mut state.holds, who, &group, &[false, false]);
        state.groups.insert(10, vec![(11, 2)]);
        state
            .commit(
                &HoldStep::Private,
                (0, 0),
                &[(20, 3), (11, 2)],
                &[false, true],
            )
            .unwrap();
        let step = hold_step(&mut state.holds, true, true, false, who, &group, true);
        assert_eq!(step, HoldStep::LetGo);
        state.commit(&step, who, &group, &[]).unwrap();
        let mut ready = state.retire(vec![20]);
        ready.sort_unstable();
        assert_eq!(ready, [10, 11]);
        assert!(state.groups.is_empty());
    }

    #[test]
    fn a_display_waits_for_its_last_private_shell_or_client_in_either_order() {
        let display = [(10, 1)];
        let private = [(20, 2), (10, 1)];
        let who = me();
        for client_first in [false, true] {
            let mut holds = HashMap::new();
            take(&mut holds, who, &display, &[false]);
            take(&mut holds, who, &display, &[true]);
            assert_eq!(holds[&10].holders, [who]);
            hold_done(
                &mut holds,
                &HoldStep::Private,
                (0, 0),
                &private,
                &[false, true],
            );
            let release = |h: &mut HashMap<_, _>| {
                super::retired_displays(h, &mut HashMap::new(), &mut Vec::new(), vec![20]).0
            };
            if client_first {
                let step = hold_step(&mut holds, true, true, false, who, &display, true);
                assert_eq!(step, HoldStep::LetGo);
                hold_done(&mut holds, &step, who, &display, &[]);
                assert!(matches!(
                    hold_step(&mut holds, false, true, false, (0, 0), &display, true),
                    HoldStep::Refused(_)
                ));
                assert_eq!(release(&mut holds), [10]);
            } else {
                assert!(release(&mut holds).is_empty());
                let step = hold_step(&mut holds, true, true, false, who, &display, true);
                assert_eq!(step, HoldStep::Release);
                hold_done(&mut holds, &step, who, &display, &[]);
            }
            assert!(holds.is_empty());
        }
    }

    #[test]
    fn an_older_relay_cannot_lift_a_new_pause_or_a_private_claim() {
        for manual in [false, true] {
            let mut holds = HashMap::new();
            let mut groups = HashMap::from([(1, vec![(10, 1), (11, 2)])]);
            let mut timed = Vec::new();
            let screens = [(20, 3), (10, 1)];
            hold_done(
                &mut holds,
                &HoldStep::Private,
                (0, 0),
                &screens,
                &[false, true],
            );
            if manual {
                let secondary = [(10, 1)];
                hold_done(&mut holds, &HoldStep::Darkened, (0, 0), &secondary, &[]);
                super::supersede(&mut timed, &mut groups, &secondary);
            }

            // A different address in the group is released in the same
            // pass. Never include it in the restoration, even if reused.
            assert!(
                super::retired_displays(&mut holds, &mut groups, &mut timed, vec![1, 11])
                    .0
                    .is_empty()
            );
            let (ready, _) = super::retired_displays(&mut holds, &mut groups, &mut timed, vec![20]);
            assert_eq!(ready, if manual { vec![] } else { vec![10] });
            assert!(groups.is_empty() && holds.is_empty());
        }
    }

    #[test]
    fn private_siblings_release_a_shared_display_only_once() {
        let mut holds = HashMap::new();
        for p in [20, 30] {
            hold_done(
                &mut holds,
                &HoldStep::Private,
                (0, 0),
                &[(p, 2), (10, 1)],
                &[false, p == 30],
            );
        }
        let mut release = |p| {
            super::retired_displays(&mut holds, &mut HashMap::new(), &mut Vec::new(), vec![p]).0
        };
        assert!(release(20).is_empty());
        assert_eq!(release(30), [10]);
        assert!(release(30).is_empty());
    }

    #[test]
    fn a_held_terminal_is_tracked_again_only_by_its_last_holder_and_only_if_it_darkened_it() {
        // The client's terminal and the one relaying it, both darkened by the hold.
        let t = [(0xa, 3), (0xb, 4)];
        let mut holds = HashMap::new();
        let a = me();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a second holder");
        let b = (
            child.id(),
            crate::live::start_ticks(child.id()).expect("start"),
        );
        take(&mut holds, a, &t, &[false, false]);
        take(&mut holds, b, &t, &[true, true]);
        // Root's track of either, the relay partner too: refused while anyone holds it.
        assert!(matches!(
            hold_step(&mut holds, false, true, false, (0, 0), &t[1..], true),
            HoldStep::Refused(_)
        ));
        // A timed pause ending meanwhile is deferred to the holds' end.
        assert_eq!(
            hold_step(&mut holds, false, true, true, (0, 0), &t, true),
            HoldStep::Refused(crate::BUSY.into())
        );
        // One letting go while another holds: nothing changes.
        assert_eq!(
            hold_step(&mut holds, true, true, false, b, &t, true),
            HoldStep::LetGo
        );
        hold_done(&mut holds, &HoldStep::LetGo, b, &t, &[]);
        // The last lets go: the first hold darkened them, so they are tracked again.
        assert_eq!(
            hold_step(&mut holds, true, true, false, a, &t, true),
            HoldStep::Release
        );
        hold_done(&mut holds, &HoldStep::Release, a, &t, &[]);
        assert!(holds.is_empty());
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn a_terminal_dark_before_its_hold_or_asked_dark_meanwhile_stays_dark() {
        let t = [(0xa, 3)];
        let a = me();
        let mut holds = HashMap::new();
        take(&mut holds, a, &t, &[true]);
        assert_eq!(
            hold_step(&mut holds, true, true, false, a, &t, true),
            HoldStep::LetGo
        );
        hold_done(&mut holds, &HoldStep::LetGo, a, &t, &[]);
        take(&mut holds, a, &t, &[false]);
        // The person pauses it while it is held: the hold's end leaves it paused.
        let step = hold_step(&mut holds, false, false, false, (1000, 1), &t, true);
        assert_eq!(step, HoldStep::Darkened);
        hold_done(&mut holds, &step, (1000, 1), &t, &[]);
        assert_eq!(
            hold_step(&mut holds, true, true, false, a, &t, true),
            HoldStep::LetGo
        );
    }

    #[test]
    fn a_failed_release_keeps_the_hold_to_be_asked_again() {
        let t = [(0xa, 3)];
        let a = me();
        let mut holds = HashMap::new();
        take(&mut holds, a, &t, &[false]);
        // Decided, but the track failed (busy capture): nothing was done to the holds.
        for _ in 0..2 {
            assert_eq!(
                hold_step(&mut holds, true, true, false, a, &t, true),
                HoldStep::Release
            );
        }
    }

    #[test]
    fn a_release_the_daemon_has_no_hold_for_says_so_while_the_terminal_is_dark() {
        let t = [(0xa, 3)];
        let mut holds = HashMap::new();
        assert!(matches!(
            hold_step(&mut holds, true, true, false, me(), &t, true),
            HoldStep::Refused(_)
        ));
        assert_eq!(
            hold_step(&mut holds, true, true, false, me(), &t, false),
            HoldStep::LetGo
        );
    }

    #[test]
    fn a_holder_that_has_exited_holds_nothing() {
        let t = [(0xa, 3)];
        let mut holds = HashMap::new();
        take(&mut holds, (u32::MAX, 1), &t, &[false]);
        assert_eq!(
            hold_step(&mut holds, false, true, false, (0, 0), &t, true),
            HoldStep::Proceed
        );
        assert!(
            holds.is_empty(),
            "the dead hold is gone; the terminal is left as it is"
        );
    }
}
