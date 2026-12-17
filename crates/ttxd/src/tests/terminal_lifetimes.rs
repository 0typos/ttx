use super::*;

#[test]
fn a_delayed_release_cannot_clear_the_replacement_or_its_pause() {
    let mut f = Fixture::new();
    for (at, index) in [(1, 3), (5, 9), (10, 3)] {
        f.apply(&MetaEvent {
            ts_ns: at,
            tty_index: index,
            ..event(KIND_CTTY, 5, 1, 50, "sh")
        });
        f.write(&byte(50, index, PTY_TYPE_SLAVE, at + 1, 5), b"a");
    }
    f.store.set_private(50, true);
    f.live.untracked.insert(50);
    for (at, index) in [(4, 3), (9, 9)] {
        f.apply(&MetaEvent {
            ts_ns: at,
            tty_index: index,
            ..event(KIND_RELEASE, 5, 1, 50, "sh")
        });
        assert!(f.store.is_private(50));
        assert!(f.live.untracked.contains(&50));
        assert_eq!(f.live.first_seen(50), 10);
        assert!(f.live.take_released().is_empty());
    }
    f.apply(&MetaEvent {
        ts_ns: 12,
        ..event(KIND_RELEASE, 5, 1, 50, "sh")
    });
    assert!(!f.store.is_private(50));
    assert!(!f.live.untracked.contains(&50));
    assert_eq!(f.live.take_released(), [50]);
}

#[test]
fn an_older_release_cannot_cancel_a_replayed_binding() {
    let mut f = Fixture::new();
    f.write(&byte(50, 3, PTY_TYPE_SLAVE, 10, 5), b"a");
    f.store.sync().unwrap();
    drop(f.store);
    f.store = Store::open(f.root.path(), "boot".into(), store::Clock::now()).unwrap();
    f.live = Live::default();
    f.live.resumable_ids = f.store.resumable_ids();
    assert_eq!(f.store.bindings(), 1);
    f.apply(&MetaEvent {
        ts_ns: 9,
        ..event(KIND_RELEASE, 5, 1, 50, "sh")
    });
    assert_eq!(f.store.bindings(), 1);
    assert!(f.live.resumable_ids.contains_key(&50));
    f.write(&byte(50, 3, PTY_TYPE_SLAVE, 11, 5), b"b");
    assert_eq!(f.totals.terminals_resumed, 1);
}

#[test]
fn an_older_conflicting_claim_does_not_displace_the_new_terminal() {
    let mut f = Fixture::new();
    f.apply(&MetaEvent {
        ts_ns: 8,
        ..event(KIND_CTTY, 5, 1, 50, "sh")
    });
    f.write(&byte(50, 3, PTY_TYPE_SLAVE, 9, 5), b"a");
    f.apply(&MetaEvent {
        ts_ns: 7,
        tty_index: 9,
        uid: 2000,
        ..event(KIND_CTTY, 6, 1, 50, "sh")
    });
    assert_eq!(f.live.on_terminal(50), Some((3, vec![5])));
    f.apply(&MetaEvent {
        ts_ns: 11,
        ..event(KIND_RELEASE, 5, 1, 50, "sh")
    });
    let owners: Vec<_> = f
        .host()
        .into_iter()
        .filter_map(|frame| match frame.body {
            Some(Body::Owner(owner)) => Some(owner.uids),
            _ => None,
        })
        .collect();
    assert_eq!(owners, [vec![1000]]);
}

#[test]
fn a_release_between_takeover_and_a_new_identical_index_retires_only_the_saved_id() {
    for first in [3, -1] {
        let mut f = Fixture::new();
        f.write(&byte(50, first, PTY_TYPE_SLAVE, 10, 5), b"old");
        f.store.sync().unwrap();
        drop(f.store);
        f.store = Store::open(f.root.path(), "boot".into(), store::Clock::now()).unwrap();
        f.live = Live::default();
        f.live.resumable_ids = f.store.resumable_ids();
        f.apply(&MetaEvent {
            ts_ns: 30,
            ..event(KIND_CTTY, 6, 1, 50, "new")
        });
        f.live.untracked.insert(50);
        f.apply(&MetaEvent {
            ts_ns: 20,
            ..event(KIND_RELEASE, 5, 1, 50, "old")
        });
        assert_eq!(f.store.bindings(), 0);
        assert!(!f.live.resumable_ids.contains_key(&50));
        assert_eq!(f.live.on_terminal(50), Some((3, vec![6])));
        assert!(f.live.untracked.remove(&50));
        assert!(f.live.take_released().is_empty());
        f.write(&byte(50, 3, PTY_TYPE_SLAVE, 31, 6), b"new");
        assert_eq!(f.totals.terminals_resumed, 0);
        let host = f.host();
        let ids: Vec<_> = host
            .into_iter()
            .filter_map(|frame| match frame.body {
                Some(Body::Terminal(t)) => Some(t.id),
                _ => None,
            })
            .collect();
        assert_eq!(ids.len(), if first < 0 { 3 } else { 2 });
        assert_ne!(ids.first(), ids.last());
    }
}

#[test]
fn a_superseded_exec_or_private_claim_still_invalidates_the_earlier_image() {
    for (kind, ret) in [(KIND_CTTY, 1), (KIND_EXEC, 0)] {
        for started in [1, 5] {
            let mut f = Fixture::new();
            f.apply(&MetaEvent {
                ts_ns: started,
                tty_index: -1,
                ..event(KIND_EXEC, 7, 1, 0, "sh")
            });
            f.write(&byte(50, 9, PTY_TYPE_SLAVE, 4, 6), b"public");
            f.apply(&MetaEvent {
                ts_ns: 2,
                ret,
                ..event(kind, 7, 1, 50, "sh")
            });
            assert_eq!(
                f.live.matches_image(7, live::Image::Exec(started)),
                started == 5
            );
            assert_eq!(f.store.is_private(50), kind == KIND_CTTY);
            assert_eq!(f.live.index_of(50), Some(9));
        }
    }
}

#[test]
fn a_late_release_disqualifies_an_earlier_leader_even_if_the_index_was_unknown() {
    let mut f = Fixture::new();
    f.apply(&MetaEvent {
        tty_index: -1,
        ..event(KIND_CTTY, 5, 1, 50, "sh")
    });
    f.apply(&MetaEvent {
        ts_ns: 3,
        ..event(ttx_bpf_event::KIND_HANDOFF, 6, 1, 50, "sh")
    });
    f.write(&byte(50, 3, PTY_TYPE_SLAVE, 4, 6), b"x");
    f.apply(&MetaEvent {
        ts_ns: 2,
        ..event(KIND_RELEASE, 5, 1, 50, "sh")
    });
    f.apply(&MetaEvent {
        ts_ns: 6,
        ..event(KIND_RELEASE, 6, 1, 50, "sh")
    });
    assert!(
        !f.host()
            .iter()
            .any(|frame| matches!(frame.body, Some(Body::Owner(_))))
    );
}

#[test]
fn private_replacement_closes_only_the_old_public_binding() {
    for witness in [KIND_CTTY, KIND_EXEC, ttx_bpf_event::KIND_HANDOFF] {
        let mut f = Fixture::new();
        f.write(&byte(50, 3, PTY_TYPE_SLAVE, 2, 5), b"a");
        f.apply(&MetaEvent {
            ts_ns: 4,
            tty_index: if witness == KIND_CTTY { 9 } else { -1 },
            ret: 1,
            ..event(KIND_CTTY, 6, 1, 50, "sh")
        });
        if witness != KIND_CTTY {
            f.apply(&MetaEvent {
                ts_ns: 5,
                tty_index: 9,
                ..event(witness, 6, 1, 50, "private")
            });
        }
        assert!(f.store.is_private(50));
        assert!(f.live.untracked.contains(&50));
        assert!(f.live.take_released().is_empty());
        let host = f.host();
        assert!(matches!(host.last().and_then(|f| f.body.as_ref()),
        Some(Body::Release(r)) if r.tty.as_ref().unwrap().index == 3));
        assert!(!host.iter().any(|f| matches!(
            f.body,
            Some(Body::Owner(_) | Body::Ctty(_) | Body::Exec(_) | Body::Handoff(_))
        )));
        drop(f.store);
        f.store = Store::open(f.root.path(), "boot".into(), store::Clock::now()).unwrap();
        assert_eq!(f.store.bindings(), 0);
    }
}

#[test]
fn a_late_release_between_a_claim_and_new_bytes_invalidates_only_the_old_evidence() {
    for index in [3, -1] {
        let mut f = Fixture::new();
        f.apply(&MetaEvent {
            tty_index: index,
            ..event(KIND_CTTY, 5, 1, 50, "sh")
        });
        f.write(&byte(50, index, PTY_TYPE_SLAVE, 3, 6), b"x");
        f.live.untracked.insert(50);
        f.apply(&MetaEvent {
            ts_ns: 2,
            ..event(KIND_RELEASE, 5, 1, 50, "sh")
        });
        assert!(f.live.take_released().is_empty());
        assert!(f.live.untracked.remove(&50));
        assert!(f.live.session_leader(50).is_none());
        f.write(&byte(50, 3, PTY_TYPE_SLAVE, 4, 6), b"y");
        assert_eq!(f.totals.terminals_seen, 1);
        f.apply(&MetaEvent {
            ts_ns: 6,
            ..event(KIND_RELEASE, 6, 1, 50, "sh")
        });
        assert!(
            !f.host()
                .iter()
                .any(|frame| matches!(frame.body, Some(Body::Owner(_))))
        );
    }
}

#[test]
fn earlier_writes_are_preserved_unless_the_index_proves_a_different_terminal() {
    let mut f = Fixture::new();
    f.write(&byte(50, 3, PTY_TYPE_SLAVE, 10, 5), b"x");
    f.write(&byte(50, -1, PTY_TYPE_SLAVE, 9, 5), b"y");
    f.write(&byte(50, 3, PTY_TYPE_SLAVE, 8, 5), b"z");
    f.write(&byte(50, 9, PTY_TYPE_SLAVE, 7, 6), b"late");
    assert_eq!(f.totals.terminals_seen, 1);
    assert_eq!(f.totals.skipped, 1);
    assert_eq!(f.live.index_of(50), Some(3));
    assert!(
        f.host()
            .iter()
            .any(|frame| matches!(&frame.body, Some(Body::Gap(g)) if g.lost_output_bytes==Some(4)))
    );
}

#[test]
fn contradictory_old_bytes_cannot_rebind_a_terminal_during_or_after_an_outage() {
    let mut f = Fixture::new();
    f.apply(&MetaEvent {
        ts_ns: 30,
        tty_index: 9,
        ..event(KIND_CTTY, 5, 1, 50, "sh")
    });
    f.write(&byte(50, 9, PTY_TYPE_SLAVE, 31, 5), b"start");
    f.fail_storage();
    for outage in [true, false] {
        if !outage {
            f.recover();
        }
        f.write(&byte(50, 3, PTY_TYPE_SLAVE, 20, 6), b"old");
        f.write(&byte(50, 3, PTY_TYPE_MASTER, 21, 6), b"x");
        assert_eq!(f.live.on_terminal(50), Some((9, vec![5])));
        assert!(f.live.master_writers(50).is_empty());
        assert!(f.store.opens(50));
    }
    let gaps: Vec<_> = f
        .host()
        .into_iter()
        .filter_map(|frame| match frame.body {
            Some(Body::Gap(g)) => g.lost_output_bytes,
            _ => None,
        })
        .collect();
    assert_eq!(gaps, [3, 3]);
}
