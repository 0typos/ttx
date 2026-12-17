use super::*;

#[test]
fn a_terminal_rules_program_is_kept_out_of_search_from_its_exec_to_its_exit() {
    use ttx_log::unsearchable::{self, Unsearchable};
    let root = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
    let mut w = Written::default();
    // Held by its file, at its exec, before the terminal has a recording open.
    let held = MetaEvent {
        ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
        ts_ns: 2,
        ..exec(7, 0xabc, 3)
    };
    store.meta(&held, &mut w).expect("exec");
    // Another exec on it, not held, opens nothing more.
    store.meta(&exec(8, 0xabc, 3), &mut w).expect("exec");
    let id = store
        .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 3, 6), b"select", &mut w)
        .expect("bytes")
        .expect("recorded");
    let exit = |pid| MetaEvent {
        kind: ttx_bpf_event::KIND_EXIT,
        pid,
        tgid: pid,
        ts_ns: 4,
        ..release(0xabc, 3)
    };
    // Another process's exit closes nothing.
    store.meta(&exit(8), &mut w).expect("exit");
    store.meta(&exit(7), &mut w).expect("exit");
    store
        .bytes(&header(0xabc, 3, PTY_TYPE_SLAVE, 5, 2), b"$ ", &mut w)
        .expect("bytes");
    store.sync().expect("sync");
    let dir = root.path().join("terminals").join(id.to_string());
    let kinds: Vec<String> = frames(&dir)
        .into_iter()
        .map(|f| match f.body {
            Some(Body::Marker(m)) => format!("{} {}", m.kind, m.reason),
            Some(Body::Output(o)) => String::from_utf8_lossy(&o.data).into_owned(),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(
        kinds,
        [
            format!("{} 7", unsearchable::MARK_OPEN),
            "select".into(),
            format!("{} 7", unsearchable::MARK_CLOSE),
            "$ ".into(),
        ]
    );
    let note = Unsearchable::read(&dir);
    let [(_, from, Some((_, to)))] = note.spans[..] else {
        panic!("one span, closed at the exit: {note:?}");
    };
    assert!(note.hides_time(from) && note.hides_time(to) && !note.hides_time(to + 1));
}

/// The span markers in the recording `id`, as `kind reason`.
fn span_marks(root: &Path, id: Id) -> Vec<String> {
    frames(&root.join("terminals").join(id.to_string()))
        .into_iter()
        .filter_map(|f| match f.body {
            Some(Body::Marker(m)) => Some(format!("{} {}", m.kind, m.reason)),
            _ => None,
        })
        .collect()
}

fn restart_during_exclusion(root: &Path) -> (Id, Store) {
    let mut store = opened(root);
    let mut w = Written::default();
    let id = store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 1, 1), b"a", &mut w)
        .unwrap()
        .unwrap();
    let held = MetaEvent {
        ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
        ..exec(7, 10, 3)
    };
    store.meta(&held, &mut w).unwrap();
    store.sync().unwrap();
    // Keep one wall-clock correlation for these nanosecond test events.
    let clock = store.clock;
    drop(store);
    (id, Store::open(root, "boot".into(), clock).unwrap())
}

#[test]
fn inherited_exclusion_ends_on_a_queued_exit_even_before_the_first_write() {
    use ttx_log::unsearchable::{MARK_CLOSE, MARK_OPEN, Unsearchable};
    for wrote_before_exit in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let (id, mut store) = restart_during_exclusion(root.path());
        let mut w = Written::default();
        store.inherit_exclusions().unwrap();
        store.expect_missing_exits(&[], 200);
        if wrote_before_exit {
            assert_eq!(
                store
                    .bytes(&header(10, 3, PTY_TYPE_SLAVE, 50, 1), b"b", &mut w)
                    .unwrap(),
                Some(id)
            );
        }
        store.meta(&exit(7), &mut w).unwrap();
        assert_eq!(
            store
                .bytes(&header(10, 3, PTY_TYPE_SLAVE, 101, 1), b"c", &mut w)
                .unwrap(),
            Some(id)
        );
        store.sync().unwrap();
        let mut expected = vec![format!("{MARK_OPEN} 7")];
        if wrote_before_exit {
            expected.push(format!("{MARK_OPEN} 7"));
        }
        expected.push(format!("{MARK_CLOSE} 7"));
        assert_eq!(span_marks(root.path(), id), expected);
        let note = Unsearchable::read(&root.path().join("terminals").join(id.to_string()));
        assert_eq!(note.spans.len(), 1);
        assert!(note.hides_time(store.time(50).unix_ns));
        assert!(!note.hides_time(store.time(101).unix_ns));
    }
}

#[test]
fn inherited_exclusion_survives_the_loss_of_a_binding_but_not_a_lost_exit() {
    use ttx_log::unsearchable::{MARK_CLOSE, MARK_OPEN, Unsearchable};
    let root = tempfile::tempdir().unwrap();
    let (old, mut store) = restart_during_exclusion(root.path());
    let mut w = Written::default();
    store.inherit_exclusions().unwrap();
    store.forget_all().unwrap();
    store.expect_missing_exits(&[], 200);
    let id = store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 50, 1), b"b", &mut w)
        .unwrap()
        .unwrap();
    assert_ne!(id, old);
    assert_eq!(
        store
            .bytes(&header(10, 3, PTY_TYPE_SLAVE, 201, 1), b"c", &mut w)
            .unwrap(),
        Some(id)
    );
    store.sync().unwrap();
    assert_eq!(span_marks(root.path(), old), [format!("{MARK_OPEN} 7")]);
    assert_eq!(
        span_marks(root.path(), id),
        [format!("{MARK_OPEN} 7"), format!("{MARK_CLOSE} 7")]
    );
    let note = Unsearchable::read(&root.path().join("terminals").join(id.to_string()));
    assert!(note.hides_time(store.time(50).unix_ns));
    assert!(!note.hides_time(store.time(201).unix_ns));
}

#[test]
fn inherited_exclusion_reconfirmed_by_an_exec_ignores_a_stale_snapshot() {
    use ttx_log::unsearchable::{MARK_CLOSE, MARK_OPEN};
    let root = tempfile::tempdir().unwrap();
    let (id, mut store) = restart_during_exclusion(root.path());
    let mut w = Written::default();
    store.inherit_exclusions().unwrap();
    store.expect_missing_exits(&[], 200);
    let held = MetaEvent {
        ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
        ts_ns: 150,
        ..exec(7, 10, 3)
    };
    store.meta(&held, &mut w).unwrap();
    store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 210, 1), b"c", &mut w)
        .unwrap();
    store
        .meta(
            &MetaEvent {
                ts_ns: 230,
                ..exit(7)
            },
            &mut w,
        )
        .unwrap();
    store.sync().unwrap();
    assert_eq!(
        span_marks(root.path(), id),
        [format!("{MARK_OPEN} 7"), format!("{MARK_CLOSE} 7")]
    );
    let note = ttx_log::unsearchable::Unsearchable::read(
        &root.path().join("terminals").join(id.to_string()),
    );
    assert!(note.hides_time(store.time(210).unix_ns));
    assert!(!note.hides_time(store.time(231).unix_ns));
}

#[test]
fn inherited_exclusion_respects_queued_ordinary_bytes_and_pid_reuse() {
    use ttx_log::unsearchable::Unsearchable;
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let runtime = root.path().join("runtime");
    store.pin_holds(runtime.clone(), 5).unwrap();
    for ts_ns in [40, 120] {
        let held = MetaEvent {
            ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
            ts_ns,
            ..exec(7, 10, 3)
        };
        store.remember_held_exec(&held).unwrap();
    }
    drop(store);
    let mut store = opened(root.path());
    store.pin_holds(runtime.clone(), 5).unwrap();
    store.expect_missing_exits(&[], 200);
    let mut w = Written::default();
    let mut id = None;
    for ts in [10, 50, 100, 110, 130, 160, 170] {
        if matches!(ts, 100 | 160) {
            store
                .meta(
                    &MetaEvent {
                        ts_ns: ts,
                        ..exit(7)
                    },
                    &mut w,
                )
                .unwrap();
        } else {
            let next = store
                .bytes(&header(10, 3, PTY_TYPE_SLAVE, ts, 1), b"a", &mut w)
                .unwrap();
            assert!(id.is_none() || next == id);
            id = next;
        }
    }
    store.publish_holds().unwrap();
    store.sync().unwrap();
    let note = Unsearchable::read(&root.path().join("terminals").join(id.unwrap().to_string()));
    for ts in [10, 50, 110, 130, 170] {
        assert_eq!(
            note.hides_time(store.time(ts).unix_ns),
            matches!(ts, 50 | 130),
            "at {ts}"
        );
    }
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
}

#[test]
fn inherited_exclusion_survives_a_torn_host_and_two_crashes() {
    use std::io::Write;
    let root = tempfile::tempdir().unwrap();
    let (old, store) = restart_during_exclusion(root.path());
    drop(store);
    let seg = fs::read_dir(root.path().join("host/boot"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .min()
        .unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(seg)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    let mut store = opened(root.path());
    assert_eq!(store.bindings(), 0);
    let runtime = root.path().join("runtime");
    store.pin_holds(runtime.clone(), 5).unwrap();
    store.end_unclean(receipts::Loss::default()).unwrap();
    drop(store);
    let mut store = opened(root.path());
    store.pin_holds(runtime, 5).unwrap();
    store.end_unclean(receipts::Loss::default()).unwrap();
    store.expect_missing_exits(&[], 200);
    let mut w = Written::default();
    let new = store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 50, 1), b"b", &mut w)
        .unwrap()
        .unwrap();
    store.meta(&exit(7), &mut w).unwrap();
    store.sync().unwrap();
    assert_ne!(new, old);
    assert_eq!(
        span_marks(root.path(), new),
        ["unsearchable 7", "searchable 7"]
    );
}

#[test]
fn inherited_exclusion_cannot_close_a_new_kernel_hold() {
    let root = tempfile::tempdir().unwrap();
    let (_, mut store) = restart_during_exclusion(root.path());
    store.inherit_exclusions().unwrap();
    store.expect_missing_exits(&[], 200);
    let mut w = Written::default();
    store
        .reopen_spans(&[(7, ttx_bpf_event::RULE_TERMINAL)], &mut w)
        .unwrap();
    store.advance_exclusions(201, &mut w).unwrap();
    assert!(store.spans_by_index.contains_key(&7));
}

#[test]
fn a_resume_receipt_cannot_inherit_an_exact_pointer_before_the_first_write() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store
        .meta(
            &MetaEvent {
                ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                ts_ns: 10,
                ..exec(7, 10, 3)
            },
            &mut w,
        )
        .unwrap();
    assert!(store.spans.contains_key(&7));
    store.held_starts.push((20, 7, 3));
    let id = store
        .bytes(&header(11, 3, PTY_TYPE_SLAVE, 30, 1), b"a", &mut w)
        .unwrap()
        .unwrap();
    store.sync().unwrap();
    assert_eq!(span_marks(root.path(), id).len(), 1);
    assert!(!store.spans.contains_key(&7));
}

#[test]
fn a_resume_receipt_replaces_the_old_pty_even_if_closing_its_marker_fails() {
    for exact in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let mut w = Written::default();
        store
            .bytes(&header(10, 3, PTY_TYPE_SLAVE, 10, 1), b"a", &mut w)
            .unwrap();
        if exact {
            store
                .meta(
                    &MetaEvent {
                        ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                        ts_ns: 20,
                        ..exec(7, 10, 3)
                    },
                    &mut w,
                )
                .unwrap();
        } else {
            store.hold_index(7, 3, &mut w).unwrap();
        }
        store.held_starts.push((40, 7, 5));
        FAIL.set(true);
        let result = store.advance_exclusions(40, &mut w);
        FAIL.set(false);
        assert!(result.is_err());
        assert_eq!(store.spans_by_index.get(&7), Some(&5));
        assert!(!store.spans.contains_key(&7));
    }
}

#[test]
fn inherited_exclusion_retires_all_missing_pids_on_a_write_failure() {
    let root = tempfile::tempdir().unwrap();
    let (_, mut store) = restart_during_exclusion(root.path());
    store.inherit_exclusions().unwrap();
    let mut w = Written::default();
    store
        .bytes(&header(10, 3, PTY_TYPE_SLAVE, 40, 1), b"b", &mut w)
        .unwrap()
        .unwrap();
    store.hold_index(8, 3, &mut w).unwrap();
    store.expect_missing_exits(&[], 200);
    FAIL.set(true);
    let result = store.advance_exclusions(201, &mut w);
    FAIL.set(false);
    assert!(result.is_err());
    assert!(store.spans_by_index.is_empty());
}

#[test]
fn inherited_exclusion_does_not_bind_a_new_generation_to_an_old_pointer() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.set_legacy_metadata(true);
    store
        .meta(
            &MetaEvent {
                ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                ..exec(7, 10, 3)
            },
            &mut w,
        )
        .unwrap();
    assert!(store.spans.contains_key(&7));
    store.reset_rings();
    assert!(store.spans.is_empty());
}

#[test]
fn inherited_exclusion_moving_to_another_terminal_closes_the_previous_marker() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    let mut ids = Vec::new();
    for tty in [10, 11] {
        ids.push(
            store
                .bytes(&header(tty, 3, PTY_TYPE_SLAVE, tty, 1), b"b", &mut w)
                .unwrap()
                .unwrap(),
        );
        store
            .meta(
                &MetaEvent {
                    ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                    ts_ns: tty,
                    ..exec(7, tty, 3)
                },
                &mut w,
            )
            .unwrap();
    }
    store.meta(&exit(7), &mut w).unwrap();
    store.sync().unwrap();
    for id in ids {
        assert_eq!(
            span_marks(root.path(), id),
            ["unsearchable 7", "searchable 7"]
        );
    }
}

#[test]
fn the_first_writer_after_recovery_cannot_claim_a_shared_pts_number() {
    use ttx_log::unsearchable::{MARK_CLOSE, MARK_OPEN};
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();

    // A recovered snapshot only knows the pts number. The unrelated
    // terminal in another devpts instance happens to speak first.
    store.hold_index(7, 3, &mut w).unwrap();
    let mut speak = |tty, ts| {
        store
            .bytes(&header(tty, 3, PTY_TYPE_SLAVE, ts, 1), b"x", &mut w)
            .unwrap()
            .unwrap()
    };
    let other = speak(0xa, 1);
    let held = speak(0xb, 2);
    assert_eq!(speak(0xa, 3), other);
    store.sync().unwrap();
    for id in [other, held] {
        assert_eq!(span_marks(root.path(), id), [format!("{MARK_OPEN} 7")]);
    }

    // Only the exec event identifies the exact kernel object.
    store
        .meta(
            &MetaEvent {
                ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
                ts_ns: 4,
                ..exec(7, 0xb, 3)
            },
            &mut w,
        )
        .unwrap();
    store.sync().unwrap();
    let closed = [format!("{MARK_OPEN} 7"), format!("{MARK_CLOSE} 7")];
    assert_eq!(span_marks(root.path(), other), closed);
    assert_eq!(span_marks(root.path(), held), [format!("{MARK_OPEN} 7")]);
    store
        .meta(
            &MetaEvent {
                kind: ttx_bpf_event::KIND_EXIT,
                ts_ns: 5,
                ..exec(7, 0xb, 3)
            },
            &mut w,
        )
        .unwrap();
    store.sync().unwrap();
    assert_eq!(span_marks(root.path(), held), closed);
}

#[test]
fn an_incomplete_exclusion_on_reopen_is_retried_before_accepting_output() {
    use ttx_log::unsearchable::{FILE, Unsearchable};
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    let h = header(10, 3, PTY_TYPE_SLAVE, 1, 1);
    let id = store.bytes(&h, b"a", &mut w).unwrap().unwrap();
    store.terminals.get_mut(&10).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
    store.sync().unwrap();
    store.hold_index(7, 3, &mut w).unwrap();

    // A failed typing request leaves the daemon running. Repair
    // the note path before the terminal's next real write.
    let dir = root.path().join("terminals").join(id.to_string());
    fs::create_dir(dir.join(FILE)).unwrap();
    assert!(store.may_type(10, id, None, &mut w).is_err());
    fs::remove_dir(dir.join(FILE)).unwrap();
    let h = header(10, 3, PTY_TYPE_SLAVE, 3, 1);
    assert_eq!(store.bytes(&h, b"b", &mut w).unwrap(), Some(id));
    store.sync().unwrap();
    assert!(Unsearchable::read(&dir).hides_time(store.time(3).unix_ns));
}

#[test]
fn a_missing_pts_index_is_not_evidence_against_a_search_exclusion() {
    use ttx_log::unsearchable::MARK_OPEN;
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    let write = |store: &mut Store, ptr, index, ts| {
        store
            .bytes(
                &header(ptr, index, PTY_TYPE_SLAVE, ts, 1),
                b"x",
                &mut Written::default(),
            )
            .unwrap()
            .unwrap()
    };
    let known = write(&mut store, 10, 3, 1);
    let unknown = write(&mut store, 11, -1, 2);
    store.hold_index(7, 3, &mut w).unwrap();
    assert_eq!(write(&mut store, 10, -1, 3), known);
    let late = write(&mut store, 12, -1, 4);
    let unrelated = write(&mut store, 13, 4, 5);
    store.sync().unwrap();
    for id in [known, unknown, late] {
        assert_eq!(span_marks(root.path(), id), [format!("{MARK_OPEN} 7")]);
    }
    assert!(span_marks(root.path(), unrelated).is_empty());
}

#[test]
fn a_failed_candidate_close_cannot_lose_the_confirmed_binding() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.hold_index(7, 3, &mut w).unwrap();
    for tty in [0xa, 0xb] {
        store
            .bytes(&header(tty, 3, PTY_TYPE_SLAVE, 2, 1), b"a", &mut w)
            .unwrap();
    }
    FAIL.set(true);
    let result = store.meta(
        &MetaEvent {
            ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
            ts_ns: 3,
            ..exec(7, 0xb, 3)
        },
        &mut w,
    );
    FAIL.set(false);
    assert!(storage_trouble(&result.unwrap_err()));
    store.enter_outage();
    store.try_recover(&mut w).unwrap().unwrap();
    for tty in [0xa, 0xb, 0xc] {
        let id = store
            .bytes(&header(tty, 3, PTY_TYPE_SLAVE, 4, 1), b"z", &mut w)
            .unwrap()
            .unwrap();
        store.sync().unwrap();
        assert_eq!(span_marks(root.path(), id).len(), usize::from(tty == 0xb));
    }
}

#[test]
fn a_held_process_waits_for_its_pts_while_two_terminals_have_it_and_is_never_let_go() {
    use ttx_log::unsearchable::MARK_OPEN;
    let root = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
    let mut w = Written::default();
    // Two terminals of pts 3: another devpts's, or an old one not yet released.
    let old = store
        .bytes(&header(0xa, 3, PTY_TYPE_SLAVE, 1, 1), b"o", &mut w)
        .expect("bytes")
        .expect("old");
    let new = store
        .bytes(&header(0xb, 3, PTY_TYPE_SLAVE, 1, 1), b"n", &mut w)
        .expect("bytes")
        .expect("new");
    // Held on pts 3, its exec unseen: which terminal cannot be told.
    store.hold_index(7, 3, &mut w).unwrap();
    store
        .bytes(&header(0xa, 3, PTY_TYPE_SLAVE, 2, 1), b"o", &mut w)
        .expect("bytes");
    assert!(
        store.spans_by_index.contains_key(&7),
        "an ambiguous index waits"
    );
    // Seeing one candidate released cannot identify the other.
    store.meta(&release(0xa, 3), &mut w).expect("release");
    assert_eq!(store.spans_by_index.get(&7), Some(&3));
    store
        .bytes(&header(0xb, 3, PTY_TYPE_SLAVE, 3, 1), b"s", &mut w)
        .expect("bytes");
    store.sync().expect("sync");
    assert_eq!(span_marks(root.path(), new), [format!("{MARK_OPEN} 7")]);
    assert_eq!(span_marks(root.path(), old), [format!("{MARK_OPEN} 7")]);
    store.terminals.get_mut(&0xb).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
    store.sync().unwrap();
    store.resume_spans(&[], &mut w).unwrap();
    store.sync().unwrap();
    assert_eq!(
        span_marks(root.path(), new).len(),
        2,
        "end while detached closes the hold"
    );
}

#[test]
fn a_held_process_whose_only_terminal_is_released_still_waits() {
    let root = tempfile::tempdir().expect("tempdir");
    let mut store = Store::open(root.path(), "boot".into(), Clock::now()).expect("open");
    let mut w = Written::default();
    store
        .bytes(&header(0xa, 4, PTY_TYPE_SLAVE, 1, 1), b"o", &mut w)
        .expect("bytes");
    // Waiting for pts 5, which no terminal has yet: pts 4's release lets nothing go.
    store.hold_index(9, 5, &mut w).unwrap();
    store.meta(&release(0xa, 4), &mut w).expect("release");
    assert_eq!(store.spans_by_index.get(&9), Some(&5));
    // The first known pts 5 is covered before its first byte.
    let id = store
        .bytes(&header(0xc, 5, PTY_TYPE_SLAVE, 2, 1), b"x", &mut w)
        .expect("bytes")
        .expect("recorded");
    store.sync().expect("sync");
    assert_eq!(store.spans_by_index.get(&9), Some(&5));
    assert_eq!(span_marks(root.path(), id).len(), 1);
    // Its exit closes it.
    let exit = MetaEvent {
        kind: ttx_bpf_event::KIND_EXIT,
        pid: 9,
        tgid: 9,
        ..release(0xc, 5)
    };
    store.meta(&exit, &mut w).expect("exit");
    store.sync().expect("sync");
    assert_eq!(span_marks(root.path(), id).len(), 2);
}

#[test]
fn lost_metadata_retires_a_queued_hold_only_after_the_byte_frontier() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime");
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.pin_holds(runtime.clone(), 8).unwrap();
    let held = MetaEvent {
        ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
        ts_ns: 50,
        ..exec(7, 10, 3)
    };
    store.remember_held_exec(&held).unwrap();
    // A drop erased the queued exec and exit before Store::meta saw either.
    store.lose_exclusion_bindings(100);
    store.meta_gap(1, 100, &mut w).unwrap();
    store.expect_missing_exits(&[], 130);
    store.advance_exclusions(120, &mut w).unwrap();
    store.publish_holds().unwrap();
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 1);
    store.advance_exclusions(130, &mut w).unwrap();
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 1);
    store.publish_holds().unwrap();
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
    assert!(store.spans_by_index.is_empty());
}

#[test]
fn a_queued_exit_cannot_reopen_a_deleted_recording() {
    let root = tempfile::tempdir().unwrap();
    let (id, mut store) = restart_during_exclusion(root.path());
    store.inherit_exclusions().unwrap();
    let dir = root.path().join("terminals").join(id.to_string());
    ttx_log::tombstone::bury(&dir, "test").unwrap();
    store.meta(&exit(7), &mut Written::default()).unwrap();
    store.sync().unwrap();
    assert!(ttx_log::tombstone::is_tombstoned(&dir));
    assert!(!dir.join(ttx_log::unsearchable::FILE).exists());
    assert!(all_frames(&dir).is_empty());
}

#[test]
fn replaced_rings_keep_the_active_rule_table_without_reusing_the_old_pointer() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime");
    let mut store = opened(root.path());
    let mut w = Written::default();
    store.pin_holds(runtime.clone(), 5).unwrap();
    store.set_legacy_metadata(true);
    let ev = MetaEvent {
        ret: i64::from(ttx_bpf_event::RULE_TERMINAL),
        ts_ns: 40,
        ..exec(7, 10, 3)
    };
    store.remember_held_exec(&ev).unwrap();
    store.meta(&ev, &mut w).unwrap();
    store.set_legacy_metadata(false);
    store.reset_rings();
    store.forget_all().unwrap();
    store.pin_holds(runtime.clone(), 5).unwrap();
    store.expect_missing_exits(&[], 200);
    let id = store
        .bytes(&header(11, 3, PTY_TYPE_SLAVE, 50, 1), b"a", &mut w)
        .unwrap()
        .unwrap();
    store.meta(&exit(7), &mut w).unwrap();
    store.publish_holds().unwrap();
    store.sync().unwrap();
    assert_eq!(
        span_marks(root.path(), id),
        ["unsearchable 7", "searchable 7"]
    );
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
}
