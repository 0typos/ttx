//! Resolve the terminals, displays and proxy lifetimes for one tracking
//! request. The recorder can recompute the evidence after blocking work
//! without consuming a proxy's one-time keyboard attestation twice.

use std::path::Path;

use crate::grants::Proxy;
use crate::live::{self, Live};
use crate::pauses::Pauses;
use crate::server::{self, TrackRequest};
use crate::sockets::Sockets;

const ROUTE_CHANGED: &str = "terminal identity changed during tracking authorization";

#[derive(Debug, Eq, PartialEq)]
pub(super) struct TrackingPlan {
    pub targets: Vec<(u64, i32)>,
    pub seen: Vec<u64>,
    /// Proxy, pts number and position in targets.
    pub owned: Vec<(Proxy, i32, usize)>,
    /// Proxy PID, operation, caller PID and pts number.
    pub attest: Vec<(u32, u8, u32, i32)>,
    pub route: live::PrivateRoute,
    /// Target positions and verified lifetimes for private displays.
    displays: Vec<(usize, live::DisplayProof)>,
    /// A new writer could be using sockets newer than our snapshot.
    writers: Option<Vec<Vec<u32>>>,
}

impl TrackingPlan {
    pub fn resolve(live: &Live, pauses: &Pauses, req: &TrackRequest) -> Result<Self, String> {
        let (ptr, index) = if let Some((ptr, first_seen, owner)) = req.expected_terminal {
            // Only the daemon can supply a timer's saved kernel identity.
            // Another devpts can use the same number throughout the pause.
            if !live.same_terminals(&[(ptr, req.index)], &[first_seen])
                || (owner != 0 && live.session_leader(ptr).and_then(live::uid_of) != Some(owner))
            {
                return Err("the paused terminal has ended".into());
            }
            (ptr, req.index)
        } else if req.uid == 0 && req.index >= 0 {
            let ptr = live
                .unique(req.index)
                .ok_or_else(|| format!("no single terminal pts{}", req.index))?;
            (ptr, req.index)
        } else {
            let Some((ptr, index)) = live.ctty_of(req.pid) else {
                return Err("the daemon has not seen your terminal".into());
            };
            if req.index >= 0 && req.index != index {
                return Err("only the terminal you run in can be changed (or ask as root)".into());
            }
            (ptr, index)
        };
        if !live.has(ptr) {
            return Err("the terminal has ended".into());
        }
        let mut targets = vec![(ptr, index)];

        // `ttx private`: each terminal outward that shows a dark one, by
        // relaying it or by running its proxy, with the process bridging
        // the two; the first such hop is the terminal it was typed in.
        let mut route = live::PrivateRoute::default();
        if req.tracked {
            if let Some(partners) = pauses.groups.get(&ptr) {
                targets.extend_from_slice(partners);
            }
            if let Some((_, i)) = targets.iter().find(|(p, _)| live.may_display_private(*p)) {
                return Err(format!(
                    "pts{i} may still display a private session from before recovery; wait for it to end"
                ));
            }
        } else {
            targets.extend(live.relay_partners(ptr));
            if req.private {
                route = live.private_route(ptr)?;
                for &(t, _) in &route.hops {
                    let Some(i) = live.index_of(t) else {
                        return Err("a terminal showing this one has ended".into());
                    };
                    if !targets.iter().any(|(p, _)| *p == t) {
                        targets.push((t, i));
                    }
                }
            }
        }
        let hops = &route.hops;
        let mut displays = Vec::new();
        if req.uid != 0 {
            if !live::in_foreground(req.pid) {
                return Err(format!("run it in the foreground of pts{index}"));
            }

            // Started by the keyboard of the terminal it was typed in, not
            // from that terminal's background.
            if let Some(&(_, proxy)) = hops.first()
                && !live::in_foreground(proxy)
            {
                return Err("run `ttx private` in the foreground".into());
            }
        }
        for (n, &(p, i)) in targets.iter().enumerate() {
            let leader = live.session_leader(p);
            if req.private
                && let Some(&(_, by)) = hops.iter().find(|&&(t, _)| t == p)
            {
                if leader.is_none() {
                    // Root can override ownership, never an unknown relay.
                    let display = live
                        .census_display(p, by, req.uid, Path::new("/proc"))
                        .ok_or_else(|| format!("cannot verify the session and relays of pts{i}"))?;
                    displays.push((n, display));
                    continue;
                }
                if let Some(display) = live.verify_display_parent(p, req.uid, Path::new("/proc"))? {
                    displays.push((n, display));
                }
            }
            if req.uid != 0 {
                let owner = leader.and_then(live::uid_of);
                if owner != Some(req.uid) {
                    return Err(format!(
                        "pts{i} is not your session (its leader runs as {})",
                        owner.map_or_else(|| "unknown".into(), |u| format!("uid {u}"))
                    ));
                }
            }
        }

        let owned = Self::owners(live, &targets)?;

        // Who each owned terminal's proxy must vouch for: the caller on the
        // target, and on a terminal relaying it, the relay process bridging
        // the two (that terminal's foreground, not the caller). Terminals
        // the target relays only follow along.
        let mut attest: Vec<(u32, u8, u32, i32)> = Vec::new();
        if let Some(proxy) = live.owner_proxy(ptr) {
            attest.push((proxy, ttx_api::proxy::ATTEST, req.pid, index));
        }
        for (outer, relay) in live.outer_relays(ptr) {
            if let Some(&(_, i)) = targets.iter().find(|(p, _)| *p == outer)
                && let Some(proxy) = live.owner_proxy(outer)
            {
                attest.push((proxy, ttx_api::proxy::ATTEST, relay, i));
            }
        }

        // The fresh terminal's own proxy vouches only for its first
        // command; the terminal it was typed in must vouch, strictly, that
        // its proxy was typed there, and each further one that the process
        // bridging it is its foreground.
        for (n, &(outer, by)) in hops.iter().enumerate() {
            if let Some(&(_, i)) = targets.iter().find(|(p, _)| *p == outer)
                && let Some(proxy) = live.owner_proxy(outer)
            {
                let op = if n == 0 {
                    ttx_api::proxy::ATTEST_STRICT
                } else {
                    ttx_api::proxy::ATTEST
                };
                attest.push((proxy, op, by, i));
            }
        }
        let seen: Vec<_> = targets
            .iter()
            .map(|&(ptr, _)| live.first_seen(ptr))
            .collect();
        let writers = (!req.tracked && (req.private || req.hold)).then(|| {
            targets
                .iter()
                .map(|&(t, _)| live.master_writers(t).to_vec())
                .collect()
        });
        Ok(Self {
            targets,
            seen,
            owned,
            attest,
            route,
            displays,
            writers,
        })
    }

    pub fn needs_sockets(&self) -> bool {
        self.writers.is_some()
    }

    /// Compare the process lifetime too, since a PID can be reused during a scan.
    fn owners(live: &Live, targets: &[(u64, i32)]) -> Result<Vec<(Proxy, i32, usize)>, String> {
        let mut owned = Vec::new();
        for (n, &(ptr, index)) in targets.iter().enumerate() {
            if let Some(pid) = live.owner_proxy(ptr) {
                let start = live::start_ticks(pid)
                    .ok_or_else(|| format!("cannot confirm the lifetime of pts{index}'s proxy"))?;
                owned.push((Proxy { pid, start }, index, n));
            }
        }
        Ok(owned)
    }

    /// Revalidate the caller and original terminals before resolving again.
    /// Pending releases and private claims may not have changed the live rows yet.
    fn resolve_again(
        &self,
        live: &Live,
        pauses: &Pauses,
        req: &TrackRequest,
        caller: (u32, u64),
    ) -> Result<Self, String> {
        if req.uid != 0 || req.hold || req.private {
            req.peer
                .require_live()
                .map_err(|e| e.message().to_owned())?;
        }
        if (req.hold && live::start_ticks(caller.0) != Some(caller.1))
            || !live.same_terminals(&self.targets, &self.seen)
        {
            return Err(ROUTE_CHANGED.into());
        }
        Self::resolve(live, pauses, req)
    }

    /// Only before PAUSE. A master's first write during the scan can
    /// reveal another terminal displaying a private session. Keep all
    /// original displays and approvals, then rescan the complete route.
    pub fn refresh_writers(
        &mut self,
        live: &Live,
        pauses: &Pauses,
        req: &TrackRequest,
        caller: (u32, u64),
    ) -> Result<bool, String> {
        let Some(writers) = &self.writers else {
            return Ok(false);
        };
        if self
            .targets
            .iter()
            .zip(writers)
            .all(|(&(tty, _), old)| live.master_writers(tty) == old)
        {
            return Ok(false);
        }
        let next = self.resolve_again(live, pauses, req, caller)?;

        // Only outward private hops can add targets. A hold has no hops.
        // A new proxy would need its own keyboard attestation before PAUSE.
        let added = next
            .targets
            .strip_prefix(&self.targets[..])
            .ok_or(ROUTE_CHANGED)?;
        let hops = next
            .route
            .hops
            .strip_prefix(&self.route.hops[..])
            .ok_or(ROUTE_CHANGED)?;
        if next.owned != self.owned
            || next.attest != self.attest
            || !next.route.relays.starts_with(&self.route.relays)
            || next
                .displays
                .iter()
                .take_while(|(n, _)| *n < self.targets.len())
                .ne(&self.displays)
            || !added.iter().map(|t| t.0).eq(hops.iter().map(|h| h.0))
        {
            return Err(ROUTE_CHANGED.into());
        }
        *self = next;
        Ok(true)
    }

    pub fn recheck(
        &self,
        live: &Live,
        pauses: &Pauses,
        req: &TrackRequest,
        caller: (u32, u64),
        sockets: Option<&Sockets>,
    ) -> Result<(), String> {
        if self.resolve_again(live, pauses, req, caller)? != *self {
            return Err(ROUTE_CHANGED.into());
        }
        if self.needs_sockets() {
            let sockets = sockets.ok_or("cannot verify socket relays without a fresh snapshot")?;
            let configured = |pid: u32| {
                req.binary
                    .as_deref()
                    .is_some_and(|b| server::same_file(Path::new(&format!("/proc/{pid}/exe")), b))
            };
            let relayed = self
                .targets
                .iter()
                .find(|&&(t, _)| live.socket_relayed(t, sockets, &configured))
                .or_else(|| {
                    self.displays
                        .iter()
                        .find(|(_, display)| display.socket_relayed(live, sockets))
                        .map(|(n, _)| &self.targets[*n])
                });
            if let Some(&(_, i)) = relayed {
                let why = if req.hold {
                    "this terminal cannot be held dark with the session, which stays hidden here"
                } else {
                    "`ttx private` cannot follow it to the keyboard; run it outside"
                };
                return Err(format!(
                    "pts{i} is drawn through a socket (tmux, screen, zellij, a container): {why}"
                ));
            }
        }
        Ok(())
    }

    /// A caller can lose foreground status while the original spools
    /// still need to resume. A replacement proxy cannot inherit that action.
    pub fn same_spools(&self, live: &Live) -> bool {
        live.same_terminals(&self.targets, &self.seen)
            && Self::owners(live, &self.targets).is_ok_and(|proxies| proxies == self.owned)
    }
}
