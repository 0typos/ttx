//! Assign host events to the observed terminal that owned an address
//! during this boot. The reader handles segment order and decoding.

use std::collections::{HashMap, HashSet};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_model::Fact;

use super::{Host, TerminalOwner};

#[derive(Default)]
pub(super) struct Bindings {
    bound: HashMap<u64, Bound>,
    orphans: HashMap<u64, Vec<Pending>>,
}

struct Bound {
    id: String,
    since: u64,
    index: i32,
    /// First contradictory claim awaiting its own recording. Avoid a
    /// second map lookup for every process on an undisputed terminal.
    displaced_at: Option<u64>,
}

/// A delayed release can split the events waiting for their first byte.
struct Pending {
    mono: u64,
    at: u64,
    index: i32,
    fact: Fact,
}

impl Pending {
    // An exit describes an earlier process and cannot establish a new lifetime.
    fn claims(&self) -> bool {
        self.index >= 0 && !matches!(self.fact, Fact::Exit { .. })
    }
}

/// Earlier writers could drain metadata before bytes. Of the claims
/// preceding these bytes, only the last continuous one can own them.
/// Afterwards, the first conflicting claim starts another lifetime,
/// even if the index later cycles back. Zero stamps keep file order.
fn owned(events: &mut [Pending], mono: u64, index: &mut i32) -> std::ops::Range<usize> {
    let before = if mono != 0 && events.iter().all(|p| p.mono != 0) {
        events.sort_by_key(|p| p.mono);
        events.partition_point(|p| p.mono <= mono)
    } else {
        events.len()
    };

    let (mut claim, mut start) = (-1, 0);
    for (i, p) in events[..before].iter().enumerate() {
        if p.claims() {
            if conflicts(claim, p.index) {
                start = i;
            }
            claim = p.index;
        }
    }
    if conflicts(claim, *index) {
        start = before;
    } else {
        *index = (*index).max(claim);
    }

    for (i, p) in events.iter().enumerate().skip(before) {
        if p.claims() {
            if conflicts(*index, p.index) {
                return start..i;
            }
            *index = p.index;
        }
    }
    start..events.len()
}

fn keep_after(events: &mut Vec<Pending>, boundary: u64) -> bool {
    events.retain(|p| predates(boundary, p.mono));
    !events.is_empty()
}

fn conflicts(a: i32, b: i32) -> bool {
    a >= 0 && b >= 0 && a != b
}

fn predates(at: u64, since: u64) -> bool {
    at != 0 && at < since
}

impl Bindings {
    pub(super) fn clear(&mut self) {
        self.bound.clear();
        self.orphans.clear();
    }

    pub(super) fn has_legacy_zero(&self) -> bool {
        self.bound.contains_key(&0)
    }

    fn process(
        &mut self,
        host: &mut Host,
        touched: &mut HashSet<String>,
        (at, mono): (u64, u64),
        (ptr, index): (u64, i32),
        fact: Fact,
    ) {
        let exit = matches!(fact, Fact::Exit { .. });
        if let Some(current) = self.bound.get_mut(&ptr)
            && current
                .displaced_at
                .is_none_or(|since| predates(mono, since))
        {
            if !conflicts(current.index, index) {
                if !exit && current.index < 0 {
                    current.index = index;
                }
                let terminal = &current.id;
                if !touched.contains(terminal) {
                    touched.insert(terminal.clone());
                }
                if let Some(facts) = host.facts.get_mut(terminal) {
                    facts.push((at, fact));
                } else {
                    host.facts.insert(terminal.clone(), vec![(at, fact)]);
                }
                return;
            }

            // An old log may omit a release. Keep the old ID for an
            // actual close, without attributing the new claim to it.
            if exit || ptr == 0 || predates(mono, current.since) {
                return;
            }
            current.displaced_at = Some(mono);
        }
        if ptr == 0 {
            return;
        }
        self.orphans.entry(ptr).or_default().push(Pending {
            at,
            mono,
            index,
            fact,
        });
    }

    pub(super) fn apply(
        &mut self,
        frame: v1::Frame,
        host: &mut Host,
        touched: &mut HashSet<String>,
    ) {
        let Host {
            facts: out,
            boots,
            released,
            owners,
            read_ns: _,
        } = host;
        let (bound, orphans) = (&mut self.bound, &mut self.orphans);
        let (at, mono) = frame.time.map_or((0, 0), |t| (t.unix_ns, t.mono_ns));

        // The byte and metadata rings can reach disk out of order.
        // Legacy frames without a kernel timestamp keep file order.
        let tty = |t: Option<v1::TtyRef>| t.map_or((0, -1), |t| (t.tty_ptr, t.index));
        let exec = |p: v1::Process| Fact::Exec {
            pid: p.tgid,
            ppid: p.ppid,
            pgid: p.pgid,
            sid: p.sid,
            comm: p.comm,
            reads_terminal: false,
        };
        let (tty, fact) = match frame.body {
            Some(Body::Terminal(t)) => {
                if let Ok(id) = <[u8; 16]>::try_from(t.id.as_slice()) {
                    let (ptr, mut index) = tty(t.tty);
                    let id = Id::from_bytes(id).to_string();
                    if index < 0
                        && let Some(prior) = bound.get(&ptr).filter(|b| b.id == id)
                    {
                        index = prior.index;
                    }
                    boots.insert(id.clone(), t.boot_id);
                    touched.insert(id.clone());
                    let mut displaced_at = None;
                    if let Some(mut pending) = orphans.remove(&ptr) {
                        let owned = owned(&mut pending, mono, &mut index);
                        let facts = out.entry(id.clone()).or_default();
                        for event in pending.drain(..owned.end).skip(owned.start) {
                            if !conflicts(index, event.index) {
                                facts.push((event.at, event.fact));
                            }
                        }
                        if let Some(next) = pending.first() {
                            displaced_at = Some(next.mono);
                            orphans.insert(ptr, pending);
                        }
                    }
                    released.remove(&id);
                    bound.insert(
                        ptr,
                        Bound {
                            id,
                            since: mono,
                            index,
                            displaced_at,
                        },
                    );
                }
                return;
            }
            // Written just before the release, once all that ran there is known.
            Some(Body::Owner(o)) => {
                if let Ok(id) = <[u8; 16]>::try_from(o.id.as_slice()) {
                    let id = Id::from_bytes(id).to_string();
                    touched.insert(id.clone());
                    let said = TerminalOwner {
                        pid: o.proxy_pid,
                        start: o.proxy_start,
                        uid: match o.uids[..] {
                            [uid] => Some(uid),
                            _ => None,
                        },
                    };
                    // One record that names a proxy outweighs any that do not.
                    let owner = owners.entry(id).or_insert(said);
                    if *owner != said {
                        if said.pid != 0 {
                            *owner = said;
                        }
                        owner.uid = None;
                    }
                }
                return;
            }
            Some(Body::Release(r)) => {
                let (ptr, _) = tty(r.tty);
                if bound.get(&ptr).is_some_and(|b| !predates(mono, b.since))
                    && let Some(b) = bound.remove(&ptr)
                {
                    touched.insert(b.id.clone());
                    released.insert(b.id);
                }
                if orphans.get_mut(&ptr).is_some_and(|p| !keep_after(p, mono)) {
                    orphans.remove(&ptr);
                }
                return;
            }
            Some(Body::Exec(e)) => match e.process {
                Some(p) => {
                    let mut fact = exec(p);
                    if let Fact::Exec { reads_terminal, .. } = &mut fact {
                        *reads_terminal = e.reads_terminal;
                    }
                    (tty(e.ctty), fact)
                }
                None => return,
            },
            Some(Body::Ctty(c)) => match c.process {
                Some(p) => (tty(c.tty), exec(p)),
                None => return,
            },
            Some(Body::Exit(e)) => match &e.process {
                Some(p) => (
                    tty(e.ctty),
                    Fact::Exit {
                        pid: p.tgid,
                        status: e.exit_code,
                    },
                ),
                None => return,
            },
            // The counted discard summary follows its own earlier
            // boundary and must not affect new commands.
            Some(Body::Gap(g)) if g.reason == ttx_frame::OUTPUT_DISCARD_REASON => return,
            // Lost process events concern every bound terminal.
            Some(Body::Gap(g)) => {
                // A crash or storage reset is a physical boundary, even
                // when pinned events on either side have older stamps.
                let ordered = g.reason == "process events lost" && g.crash_window.is_empty();
                let reset = ordered
                    || !g.crash_window.is_empty()
                    || matches!(
                        g.reason.as_str(),
                        "storage unavailable"
                            | "unclean daemon stop (loss count unknown)"
                            | "unclean daemon stop (measured output loss)"
                    );
                bound.retain(|_, b| {
                    let terminal = &b.id;
                    if ordered && predates(mono, b.since) {
                        return true;
                    }
                    touched.insert(terminal.clone());
                    out.entry(terminal.clone())
                        .or_default()
                        .push((at, Fact::Gap));
                    if reset {
                        released.insert(terminal.clone());
                    }
                    !reset
                });
                if ordered {
                    orphans.retain(|_, p| keep_after(p, mono));
                } else if reset {
                    orphans.clear();
                }
                return;
            }
            Some(Body::Handoff(h)) if h.ret == 0 && h.target_pgrp > 0 => (
                tty(h.tty),
                Fact::Handoff {
                    pgrp: h.target_pgrp.unsigned_abs(),
                },
            ),
            _ => return,
        };
        self.process(host, touched, (at, mono), tty, fact);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tty(index: i32) -> Option<v1::TtyRef> {
        Some(v1::TtyRef { tty_ptr: 17, index })
    }

    fn terminal(id: u128, index: i32) -> Body {
        Body::Terminal(v1::Terminal {
            id: Id::from_u128(id).to_bytes().to_vec(),
            tty: tty(index),
            ..Default::default()
        })
    }

    fn claim(index: i32) -> Body {
        Body::Ctty(v1::Ctty {
            tty: tty(index),
            process: Some(v1::Process::default()),
        })
    }

    fn release(index: i32) -> Body {
        Body::Release(v1::Release { tty: tty(index) })
    }

    fn apply(
        bindings: &mut Bindings,
        host: &mut Host,
        events: impl IntoIterator<Item = (u64, Body)>,
    ) -> HashSet<String> {
        let mut touched = HashSet::new();
        for (at, body) in events {
            bindings.apply(
                v1::Frame {
                    time: Some(v1::Time {
                        mono_ns: at,
                        unix_ns: at,
                    }),
                    body: Some(body),
                },
                host,
                &mut touched,
            );
        }
        touched
    }

    fn times(host: &Host, id: u128) -> Vec<u64> {
        host.facts
            .get(&Id::from_u128(id).to_string())
            .into_iter()
            .flatten()
            .map(|(at, _)| *at)
            .collect()
    }

    fn exit(index: i32) -> Body {
        Body::Exit(v1::Exit {
            ctty: tty(index),
            process: Some(v1::Process::default()),
            ..Default::default()
        })
    }

    fn gap(reason: &str) -> Body {
        Body::Gap(v1::Gap {
            reason: reason.into(),
            ..Default::default()
        })
    }

    #[test]
    fn a_failed_read_cannot_erase_the_latest_confirmed_index_for_this_id() {
        for (first, initial) in [(claim(9), -1), (claim(-1), 9)] {
            let mut bindings = Bindings::default();
            let mut host = Host::default();
            apply(
                &mut bindings,
                &mut host,
                [
                    (1, first),
                    (10, terminal(1, initial)),
                    (15, terminal(1, -1)),
                    (5, exit(3)),
                    (6, exit(9)),
                    (7, exit(-1)),
                    (16, exit(3)),
                ],
            );
            assert_eq!(times(&host, 1), [1, 6, 7]);
            assert!(host.released.is_empty());
        }
    }

    #[test]
    fn a_pending_replacement_takes_its_own_exits_and_handoffs() {
        for (last, index, expected) in [
            (exit(9), 9, vec![15, 16]),
            (
                Body::Handoff(v1::Handoff {
                    tty: tty(-1),
                    target_pgrp: 8,
                    ..Default::default()
                }),
                9,
                vec![15, 16],
            ),
            (claim(3), 3, vec![16]),
            (exit(3), 9, vec![15]),
        ] {
            let mut bindings = Bindings::default();
            let mut host = Host::default();
            apply(
                &mut bindings,
                &mut host,
                [
                    (10, terminal(1, 3)),
                    (9, claim(9)),
                    (11, claim(3)),
                    (15, claim(9)),
                    (16, last),
                    (17, terminal(2, index)),
                ],
            );
            assert_eq!(times(&host, 1), [11]);
            assert_eq!(times(&host, 2), expected);
            assert!(
                host.released.is_empty(),
                "a contradiction does not authorize archival"
            );
        }
    }

    #[test]
    fn only_a_boundary_after_the_claim_or_a_physical_reset_discards_pending_facts() {
        for (at, boundary, kept) in [
            (12, release(3), true),
            (12, gap("process events lost"), true),
            (12, gap("storage unavailable"), false),
            (0, release(3), false),
            (15, release(9), false),
            (16, gap("process events lost"), false),
        ] {
            let mut bindings = Bindings::default();
            let mut host = Host::default();
            apply(
                &mut bindings,
                &mut host,
                [
                    (10, terminal(1, 3)),
                    (15, claim(9)),
                    (at, boundary),
                    (17, terminal(2, 9)),
                ],
            );
            assert!(host.released.contains(&Id::from_u128(1).to_string()));
            assert_eq!(times(&host, 2), if kept { vec![15] } else { vec![] });
        }
    }

    #[test]
    fn a_past_claim_cannot_turn_a_future_exit_into_a_displacement() {
        let mut host = Host::default();
        let mut bindings = Bindings::default();
        apply(
            &mut bindings,
            &mut host,
            [
                (11, claim(9)),
                (15, exit(3)),
                (12, terminal(1, 3)),
                (16, claim(3)),
            ],
        );
        assert_eq!(times(&host, 1), [15, 16]);
    }

    #[test]
    fn infer_a_missing_byte_index_from_the_claim_at_that_time() {
        for first in [11, 13] {
            let mut host = Host::default();
            let mut bindings = Bindings::default();
            apply(
                &mut bindings,
                &mut host,
                [
                    (first, claim(3)),
                    (15, claim(9)),
                    (12, terminal(1, -1)),
                    (16, terminal(2, 9)),
                ],
            );
            assert_eq!(times(&host, 1), [first]);
            assert_eq!(times(&host, 2), [15]);
        }
    }

    #[test]
    fn delayed_first_bytes_split_a_cycle_of_reused_indices() {
        for initial in [None, Some((10, terminal(1, 3)))] {
            let mut bindings = Bindings::default();
            let mut host = Host::default();
            apply(
                &mut bindings,
                &mut host,
                initial.into_iter().chain([
                    (11, claim(3)),
                    (15, claim(9)),
                    (19, claim(3)),
                    (12, terminal(1, 3)),
                    (16, terminal(2, 9)),
                    (21, terminal(3, 3)),
                ]),
            );
            assert_eq!(times(&host, 1), [11]);
            assert_eq!(times(&host, 2), [15]);
            assert_eq!(times(&host, 3), [19]);
            assert!(host.released.is_empty());
        }
    }

    #[test]
    fn a_delayed_claim_cannot_replace_a_more_recent_pending_group() {
        let mut bindings = Bindings::default();
        let mut host = Host::default();
        apply(
            &mut bindings,
            &mut host,
            [
                (10, terminal(1, 3)),
                (15, claim(9)),
                (11, claim(3)),
                (12, claim(7)),
                (17, terminal(2, 9)),
            ],
        );
        assert_eq!(times(&host, 1), [11]);
        assert_eq!(times(&host, 2), [15]);
    }

    #[test]
    fn delayed_boundaries_split_pending_facts_in_either_arrival_order() {
        for ordered in [true, false] {
            for first in [claim(9), claim(-1), exit(3)] {
                for boundary in [release(3), gap("process events lost")] {
                    let mut host = Host::default();
                    let mut bindings = Bindings::default();
                    let mut facts = [(11, first.clone()), (15, claim(9))];
                    if !ordered {
                        facts.reverse();
                    }
                    apply(&mut bindings, &mut host, facts);
                    apply(
                        &mut bindings,
                        &mut host,
                        [(12, boundary), (17, terminal(2, 9))],
                    );
                    assert_eq!(times(&host, 2), [15]);
                }
            }
        }
    }

    #[test]
    fn keep_only_the_last_confirmed_claim_when_arrival_order_differs() {
        let mut host = Host::default();
        let mut bindings = Bindings::default();
        apply(
            &mut bindings,
            &mut host,
            [
                (10, claim(-1)),
                (15, claim(9)),
                (11, claim(3)),
                (13, exit(3)),
                (16, exit(9)),
                (17, terminal(2, 9)),
            ],
        );
        assert_eq!(times(&host, 2), [15, 16]);
    }

    #[test]
    fn an_older_refresh_of_the_previous_id_does_not_consume_a_replacement_claim() {
        let mut host = Host::default();
        let mut bindings = Bindings::default();
        apply(
            &mut bindings,
            &mut host,
            [
                (10, terminal(1, 3)),
                (15, claim(9)),
                (12, terminal(1, 3)),
                (17, terminal(2, 9)),
            ],
        );
        assert!(times(&host, 1).is_empty());
        assert_eq!(times(&host, 2), [15]);
    }

    #[test]
    fn claims_wait_for_the_first_byte_and_addresses_are_local_to_one_boot() {
        let mut bindings = Bindings::default();
        let mut host = Host::default();
        let old = Id::from_u128(1).to_string();
        assert!(apply(&mut bindings, &mut host, [(1, claim(3))]).is_empty());
        assert_eq!(
            apply(
                &mut bindings,
                &mut host,
                [
                    (2, terminal(1, 3)),
                    (3, claim(3)),
                    (4, release(3)),
                    (5, claim(3))
                ]
            ),
            HashSet::from([old.clone()])
        );
        assert!(host.released.contains(&old));
        bindings.clear();
        apply(&mut bindings, &mut host, [(6, terminal(2, 3))]);
        assert_eq!(times(&host, 1), [1, 3]);
        assert!(times(&host, 2).is_empty());
    }

    #[test]
    fn who_held_a_terminal_is_kept_from_its_owner_frame() {
        let (mut bindings, mut host) = (Bindings::default(), Host::default());
        let owner = |id: u128, proxy_pid, proxy_start| {
            Body::Owner(v1::Owner {
                id: Id::from_u128(id).to_bytes().to_vec(),
                proxy_pid,
                proxy_start,
                ..Default::default()
            })
        };
        let touched = apply(
            &mut bindings,
            &mut host,
            [
                (1, owner(1, 0, 0)),
                (2, owner(2, 91, 7)),
                (3, owner(2, 0, 0)),
            ],
        );
        let [none, held, unsaid] = [1, 2, 3].map(|id| Id::from_u128(id).to_string());
        assert!(host.names_no_owner(&none));
        assert!(!host.names_no_owner(&held) && !host.names_no_owner(&unsaid));
        assert_eq!(
            [&held, &unsaid].map(|id| host.owner_start(id)),
            [Some(7), None]
        );
        assert_eq!(touched, HashSet::from([none, held.clone()]));

        // Its one user, unless the records differ, however often it is said again.
        assert_eq!(host.owners[&held].uid, None);
        let said = |uids: &[u32]| {
            Body::Owner(v1::Owner {
                id: Id::from_u128(4).to_bytes().to_vec(),
                uids: uids.to_vec(),
                proxy_pid: 91,
                proxy_start: 7,
                ..Default::default()
            })
        };
        let fourth = Id::from_u128(4).to_string();
        for (uids, one) in [
            (&[8][..], Some(8)),
            (&[8], Some(8)),
            (&[8, 9], None),
            (&[8], None),
        ] {
            apply(&mut bindings, &mut host, [(4, said(uids))]);
            assert_eq!(host.owners[&fourth].uid, one, "{uids:?}");
        }
    }
}
