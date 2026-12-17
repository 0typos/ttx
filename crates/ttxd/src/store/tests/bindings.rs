use super::*;

#[test]
fn old_terminal_claims_cannot_own_new_bytes_at_the_same_address() {
    for state in ["before first byte", "active", "idle"] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        store.meta(&claim(10, 3, 1, 1000), &mut w).unwrap();
        if state != "before first byte" {
            store
                .bytes(&header(10, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
                .unwrap();
            store.note_proxy_start(10, 77, Some(1234));
        }
        if state == "idle" {
            store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
            store.sync().unwrap();
            assert!(store.known.contains_key(&10));
        }
        store
            .bytes(&header(10, 9, PTY_TYPE_SLAVE, 4, 1), b"b", &mut w)
            .unwrap();
        store
            .meta(
                &MetaEvent {
                    ts_ns: 5,
                    ..release(10, 9)
                },
                &mut w,
            )
            .unwrap();
        store.sync().unwrap();
        assert!(owners(root.path()).is_empty(), "{state}");
    }
}

#[test]
fn a_fresh_terminal_claim_retires_the_previous_binding_before_its_first_byte() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.meta(&claim(10, 3, 1, 1000), &mut w).unwrap();
    let first = store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
        .unwrap()
        .unwrap();
    store.note_proxy_start(10, 77, Some(1234));
    store.meta(&claim(10, 0, 3, 2000), &mut w).unwrap();
    store.sync().unwrap();
    assert!(store.opens(10));
    assert_eq!(store.bindings(), 0);
    assert!(bindings(&root.path().join("host/boot"), "boot").is_empty());
    let seen = host(root.path());
    assert!(seen.windows(2).any(|pair| matches!(
        (&pair[0].body, &pair[1].body),
        (Some(Body::Release(_)), Some(Body::Ctty(_)))
    )));
    let second = store
        .bytes(&header(10, 0, PTY_TYPE_SLAVE, 4, 1), b"b", &mut w)
        .unwrap()
        .unwrap();
    assert_ne!(first, second);
    store
        .meta(
            &MetaEvent {
                ts_ns: 5,
                ..release(10, 0)
            },
            &mut w,
        )
        .unwrap();
    store.sync().unwrap();
    let got = owners(root.path());
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].id, second.to_bytes());
    assert_eq!(got[0].uids, [2000]);
    assert_eq!((got[0].proxy_pid, got[0].proxy_start), (0, 0));
}

#[test]
fn an_idle_tombstone_keeps_the_reopened_terminal_ownerless() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.meta(&claim(10, 3, 1, 1000), &mut w).unwrap();
    let id = store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
        .unwrap()
        .unwrap();
    store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
    store.sync().unwrap();
    ttx_log::tombstone::bury(
        &root.path().join("terminals").join(id.to_string()),
        "deleted",
    )
    .unwrap();
    store.sync().unwrap();
    let next = store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 4, 1), b"b", &mut w)
        .unwrap()
        .unwrap();
    assert_ne!(id, next);
    store
        .meta(
            &MetaEvent {
                ts_ns: 5,
                ..release(10, 3)
            },
            &mut w,
        )
        .unwrap();
    store.sync().unwrap();
    assert!(owners(root.path()).is_empty());
}

#[test]
fn a_contradictory_release_never_establishes_ownership() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.meta(&claim(10, 3, 1, 1000), &mut w).unwrap();
    store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
        .unwrap();
    store
        .meta(
            &MetaEvent {
                ts_ns: 5,
                ..release(10, 9)
            },
            &mut w,
        )
        .unwrap();
    store.sync().unwrap();
    assert!(owners(root.path()).is_empty());
    assert!(bindings(&root.path().join("host/boot"), "boot").is_empty());
}

#[test]
fn a_replaced_terminal_reopens_exclusions_before_the_first_new_byte() {
    use ttx_log::unsearchable::MARK_OPEN;
    for claimed_before in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let held = |index, at| MetaEvent {
            ts_ns: at,
            ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
            ..exec(7, 10, index)
        };
        if claimed_before {
            store.meta(&held(3, 1), &mut w).unwrap();
        }
        store
            .bytes(&header(10, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
            .unwrap();
        if !claimed_before {
            store.meta(&held(9, 3), &mut w).unwrap();
        }
        let id = store
            .bytes(&header(10, 9, PTY_TYPE_SLAVE, 4, 1), b"b", &mut w)
            .unwrap()
            .unwrap();
        store.sync().unwrap();
        let recorded = frames(&root.path().join("terminals").join(id.to_string()));
        assert!(matches!(&recorded[0].body, Some(Body::Marker(m)) if m.kind==MARK_OPEN));
        assert!(matches!(&recorded[1].body,Some(Body::Output(o)) if o.data == b"b"));
    }
}

#[test]
fn a_late_first_write_never_moves_the_replacement_before_its_boundary() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 10, 1), b"a", &mut w)
        .unwrap();
    store.meta(&claim(10, 9, 30, 1000), &mut w).unwrap();
    let id = store
        .bytes(&header(10, 9, PTY_TYPE_SLAVE, 25, 1), b"b", &mut w)
        .unwrap()
        .unwrap();
    store.sync().unwrap();
    let restored = bindings(&root.path().join("host/boot"), "boot");
    assert_eq!(restored.get(&10).map(|k| k.id), Some(id));
    let output = frames(&root.path().join("terminals").join(id.to_string()));
    assert_eq!(output[0].time.unwrap().mono_ns, 25);
}

#[test]
fn a_failed_first_index_read_does_not_split_the_first_confirmed_terminal() {
    for idle in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let start = store
            .bytes(&header(10, -1, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .unwrap();
        if idle {
            store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
            store.sync().unwrap();
        }
        assert_eq!(
            store
                .bytes(&header(10, 3, PTY_TYPE_SLAVE, 2, 1), b"b", &mut w)
                .unwrap(),
            start
        );
        store.sync().unwrap();
        drop(store);
        let mut store = opened(root.path());
        assert_eq!(store.known[&10].index, 3);
        assert_eq!(store.known[&10].subtype, u32::from(PTY_TYPE_SLAVE));
        assert_eq!(
            store
                .bytes(&header(10, -1, PTY_TYPE_SLAVE, 3, 1), b"c", &mut w)
                .unwrap(),
            start
        );
        assert_ne!(
            store
                .bytes(&header(10, 9, PTY_TYPE_SLAVE, 4, 1), b"d", &mut w)
                .unwrap(),
            start
        );
    }
}

#[test]
fn a_confirmed_claim_refines_an_unknown_binding_durably_before_another_byte() {
    for idle in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let first = store
            .bytes(&header(10, -1, PTY_TYPE_MASTER, 1, 1), b"a", &mut w)
            .unwrap()
            .unwrap();
        if idle {
            store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
            store.sync().unwrap();
        }
        store.meta(&claim(10, 3, 2, 1000), &mut w).unwrap();
        store.sync().unwrap();
        drop(store);
        let mut store = opened(root.path());
        assert_eq!(store.known[&10].id, first);
        assert_eq!(store.known[&10].index, 3);
        assert_eq!(store.known[&10].subtype, u32::from(PTY_TYPE_MASTER));
        let next = store
            .bytes(&header(10, 9, PTY_TYPE_SLAVE, 3, 1), b"b", &mut w)
            .unwrap()
            .unwrap();
        assert_ne!(next, first);
    }
}

#[tokio::test]
async fn a_replacement_disconnects_existing_observers_before_new_bytes() {
    for idle in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        let old = store
            .bytes(&header(10, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
            .unwrap()
            .unwrap();
        if idle {
            store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
            store.sync().unwrap();
        }
        let mut viewer = store.subscribe_observed(old, None, None, (0, 0)).unwrap();
        store.meta(&claim(10, 9, 2, 1000), &mut w).unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(2), viewer.next())
            .await
            .expect("closed on claim");
        assert_eq!(closed.unwrap_err().code(), tonic::Code::DataLoss);
        assert!(store.subscribe_observed(old, None, None, (0, 0)).is_err());
        assert!(store.may_type(10, old, None, &mut w).unwrap().is_err());
        store.sync().unwrap();
        drop(store);

        // A clean restart leaves prior host segments eligible for
        // sidecar replay. Neither path may resurrect a retired ID.
        for _ in 0..2 {
            let mut store = opened(root.path());
            assert!(!store.resumable_ids().contains_key(&10));
            store.marker(&v1::Marker::default(), &mut w).unwrap();
            store.sync().unwrap();
        }
    }
}

#[test]
fn a_release_between_two_bindings_of_the_same_id_retires_it_on_replay() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store
        .bytes(&header(10, -1, PTY_TYPE_SLAVE, 10, 1), b"x", &mut w)
        .unwrap();
    store.meta(&claim(10, 3, 30, 1000), &mut w).unwrap();
    store.sync().unwrap();
    drop(store);
    let mut store = opened(root.path());
    let delayed = MetaEvent {
        ts_ns: 20,
        ..release(10, 3)
    };
    assert!(store.superseded(&delayed, None));
    store.late_release(&delayed, 0, &mut w).unwrap();
    assert_eq!(store.bindings(), 0);
    store.sync().unwrap();
    drop(store);
    let store = opened(root.path());
    assert_eq!(store.bindings(), 0);
}
