//! Assign host events to the observed terminal that owned an address
//! during this boot. The reader handles segment order and decoding.

use std::collections::{HashMap, HashSet};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_model::Fact;

use super::Host;

#[derive(Default)]
pub(super) struct Bindings {
    /// Kernel tty address to terminal id and monotonic time of binding in this boot.
    bound: HashMap<u64, (String, u64)>,
    /// Facts about a tty not yet bound: the daemon writes a terminal frame
    /// at the terminal's first byte, after the session leader's exec and
    /// ctty facts, so those wait here for the binding (and are dropped by a
    /// release first).
    orphans: HashMap<u64, Vec<(u64, Fact)>>,
}

impl Bindings {
    pub(super) fn clear(&mut self) {
        self.bound.clear();
        self.orphans.clear();
    }

    pub(super) fn has_legacy_zero(&self) -> bool {
        self.bound.contains_key(&0)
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
        } = host;
        let (bound, orphans) = (&mut self.bound, &mut self.orphans);
        let (at, mono) = frame.time.map_or((0, 0), |t| (t.unix_ns, t.mono_ns));

        // The byte and metadata rings can reach disk out of order.
        // Legacy frames without a kernel timestamp keep file order.
        let predates = |since: u64| mono != 0 && mono < since;
        let tty = |t: Option<&v1::TtyRef>| t.map_or(0, |t| t.tty_ptr);
        let exec = |p: &v1::Process| Fact::Exec {
            pid: p.tgid,
            ppid: p.ppid,
            pgid: p.pgid,
            sid: p.sid,
            comm: p.comm.clone(),
        };
        let (ptr, fact) = match frame.body {
            Some(Body::Terminal(t)) => {
                if let Ok(id) = <[u8; 16]>::try_from(t.id.as_slice()) {
                    let ptr = tty(t.tty.as_ref());
                    let id = Id::from_bytes(id).to_string();
                    boots.insert(id.clone(), t.boot_id.clone());
                    touched.insert(id.clone());
                    if let Some(early) = orphans.remove(&ptr) {
                        out.entry(id.clone()).or_default().extend(early);
                    }
                    released.remove(&id);
                    bound.insert(ptr, (id, mono));
                }
                return;
            }
            Some(Body::Release(r)) => {
                let ptr = tty(r.tty.as_ref());
                if bound.get(&ptr).is_some_and(|&(_, since)| predates(since)) {
                    return;
                }
                if let Some((id, _)) = bound.remove(&ptr) {
                    touched.insert(id.clone());
                    released.insert(id);
                }
                orphans.remove(&ptr);
                return;
            }
            Some(Body::Exec(e)) => match &e.process {
                Some(p) => (tty(e.ctty.as_ref()), exec(p)),
                None => return,
            },
            Some(Body::Ctty(c)) => match &c.process {
                Some(p) => (tty(c.tty.as_ref()), exec(p)),
                None => return,
            },
            Some(Body::Exit(e)) => match &e.process {
                Some(p) => (
                    tty(e.ctty.as_ref()),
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
                bound.retain(|_, (terminal, since)| {
                    if ordered && predates(*since) {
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
                if reset {
                    orphans.clear();
                }
                return;
            }
            Some(Body::Handoff(h)) if h.ret == 0 && h.target_pgrp > 0 => (
                tty(h.tty.as_ref()),
                Fact::Handoff {
                    pgrp: h.target_pgrp.unsigned_abs(),
                },
            ),
            _ => return,
        };
        if let Some((terminal, _)) = bound.get(&ptr) {
            if !touched.contains(terminal) {
                touched.insert(terminal.clone());
            }
            if let Some(facts) = out.get_mut(terminal) {
                facts.push((at, fact));
            } else {
                out.insert(terminal.clone(), vec![(at, fact)]);
            }
        } else if ptr != 0 {
            orphans.entry(ptr).or_default().push((at, fact));
        }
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
}
