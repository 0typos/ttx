use super::*;

fn install_mute(store: &mut Store) -> (u32, u64) {
    let launcher = u32::MAX;
    let start = 1_000_000_000;
    fs::write(
        store.root.as_path().join("muted"),
        format!(
            "process boot {launcher} {} fixture\n",
            crate::mute::ticks(start)
        ),
    )
    .unwrap();
    let mutes = crate::mute::Mutes::load(store.root.as_path(), "boot");
    mutes.check_loaded().unwrap();
    store.runs.mutes = Some(std::sync::Arc::new(std::sync::Mutex::new(mutes)));
    (launcher, start)
}

#[test]
fn an_older_exit_cannot_unmute_a_new_command_at_the_same_pid() {
    for private in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let (launcher, start) = install_mute(&mut store);
        let mut w = Written::default();
        let launch = |pid, ppid, at| ttx_bpf_event::ArgsHeader {
            ts_ns: at,
            cid: at,
            ppid,
            parent_start_ns: start,
            ..command(pid, 0)
        };
        let send = |s: &mut Store, w: &mut Written, h| {
            wrote(s, w, |s, w| s.args(&h, b"true", false, w).unwrap())
        };
        assert!(send(&mut store, &mut w, launch(7, 4, 5)) > 0);
        let old = MetaEvent {
            ts_ns: 19,
            ret: i64::from(private),
            ..exit(7)
        };
        let next = launch(7, launcher, 22);
        store
            .before_args(&next, &Queued::ordered(&mut [old]), &mut w)
            .unwrap();
        assert_eq!(send(&mut store, &mut w, next), 0);
        store.meta(&old, &mut w).unwrap();

        // The child forked before the kernel received the dark mark.
        assert_eq!(send(&mut store, &mut w, launch(8, 7, 23)), 0);
        store.meta(&exit(7), &mut w).unwrap();
        assert!(send(&mut store, &mut w, launch(9, 7, 101)) > 0);
    }
}

#[test]
fn an_exit_queued_before_pid_reuse_cannot_retire_the_new_command() {
    for private in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        let first = command(7, 0);
        store.args(&first, b"last", false, &mut w).unwrap();
        let old = MetaEvent {
            ts_ns: 19,
            ret: i64::from(private),
            ..exit(7)
        };
        let next = ttx_bpf_event::ArgsHeader {
            ts_ns: 20,
            cid: 20,
            ..first
        };
        store
            .before_args(&next, &Queued::ordered(&mut [old]), &mut w)
            .unwrap();
        assert!(store.runs.first_command(7).is_none());
        store.args(&next, b"next", false, &mut w).unwrap();
        store.meta(&old, &mut w).unwrap();
        assert_eq!(store.runs.first_command(7), Some(20));
        store.meta(&exit(7), &mut w).unwrap();
        assert!(store.runs.first_command(7).is_none());
    }
}

/// The argument pass runs ahead of metadata held for earlier terminal bytes.
fn queued_start(
    store: &mut Store,
    h: ttx_bpf_event::ArgsHeader,
    held: &[MetaEvent],
    w: &mut Written,
) -> Id {
    let mut held = held.to_vec();
    store
        .args_with_held(&h, b"true", false, &Queued::ordered(&mut held), w)
        .unwrap();
    store.runs.activity().lock().unwrap().members[&h.tgid]
        .run
        .id
}

fn launch(tgid: u32, ppid: u32, parent_start_ns: u64, ts_ns: u64) -> ttx_bpf_event::ArgsHeader {
    ttx_bpf_event::ArgsHeader {
        ts_ns,
        cid: ts_ns,
        ppid,
        parent_start_ns,
        ..command(tgid, 0)
    }
}

#[test]
fn queued_reuse_cannot_link_a_run_to_the_previous_terminal() {
    let handoff = MetaEvent {
        kind: ttx_bpf_event::KIND_HANDOFF,
        ts_ns: 19,
        ..release(50, 9)
    };
    let ended = MetaEvent {
        ts_ns: 19,
        ..release(50, 3)
    };
    for (name, ev, linked) in [
        ("release", ended, false),
        (
            "private",
            MetaEvent {
                ret: 1,
                ..claim(50, 3, 19, 1000)
            },
            false,
        ),
        ("at binding", MetaEvent { ts_ns: 10, ..ended }, false),
        ("at command", MetaEvent { ts_ns: 22, ..ended }, false),
        (
            "old exit",
            MetaEvent {
                tty_ptr: 50,
                tty_index: 9,
                ts_ns: 19,
                ..exit(12)
            },
            true,
        ),
        ("new controlling tty", claim(50, 9, 19, 1000), false),
        (
            "new exec",
            MetaEvent {
                ts_ns: 19,
                ..exec(6, 50, 9)
            },
            false,
        ),
        ("handoff", handoff, false),
        ("failed handoff", MetaEvent { ret: -1, ..handoff }, true),
        ("unknown", claim(50, -1, 19, 1000), true),
        ("same", claim(50, 3, 19, 1000), true),
        (
            "other pointer",
            MetaEvent {
                tty_ptr: 51,
                ..ended
            },
            true,
        ),
        ("before binding", MetaEvent { ts_ns: 9, ..ended }, true),
        ("after command", MetaEvent { ts_ns: 23, ..ended }, true),
    ] {
        for idle in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut store = opened(root.path());
            store.record_commands = true;
            let mut w = Written::default();
            let old = store
                .bytes(&header(50, 3, PTY_TYPE_SLAVE, 10, 1), b"a", &mut w)
                .unwrap()
                .unwrap();
            if idle {
                store.terminals.get_mut(&50).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
                store.sync().unwrap();
            }
            let h = ttx_bpf_event::ArgsHeader {
                parent_tty: 50,
                ..launch(8, 7, 500, 22)
            };
            let id = queued_start(&mut store, h, &[ev], &mut w);
            store.sync().unwrap();
            let dir = root.path().join("runs/1000").join(id.to_string());
            let Some(Body::Run(run)) = frames(&dir).remove(0).body else {
                panic!("missing launch for {name}, idle={idle}");
            };
            let tty = run.launcher_tty.unwrap();
            let expected = if linked {
                old.to_bytes().to_vec()
            } else {
                Vec::new()
            };
            assert_eq!(run.terminal, expected, "{name}, idle={idle}");
            assert_eq!(
                (tty.tty_ptr, tty.index),
                (50, if linked { 3 } else { -1 }),
                "{name}, idle={idle}"
            );
        }
    }
}

#[test]
fn a_queued_parent_exit_blocks_only_inheritance_by_the_reused_pid() {
    for private in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        let old = queued_start(&mut store, launch(7, 3, 99, 10), &[], &mut w);
        let ended = MetaEvent {
            ts_ns: 19,
            ret: i64::from(private),
            ..exit(7)
        };
        let before = queued_start(&mut store, launch(8, 7, 200, 15), &[ended], &mut w);
        assert_eq!(before, old, "child before exit, private={private}");
        let after = queued_start(&mut store, launch(9, 7, 300, 22), &[ended], &mut w);
        assert_ne!(
            after, old,
            "new parent inherited old command, private={private}"
        );
        store.meta(&ended, &mut w).unwrap();
        let sibling = queued_start(&mut store, launch(10, 7, 300, 24), &[], &mut w);
        assert_eq!(
            sibling, after,
            "old exit sealed new parent, private={private}"
        );
    }
}

#[test]
fn a_queued_launcher_exit_does_not_seal_a_newer_direct_launch() {
    for private in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        let old = queued_start(&mut store, launch(8, 7, 200, 10), &[], &mut w);
        store
            .meta(
                &MetaEvent {
                    ts_ns: 18,
                    ..exit(8)
                },
                &mut w,
            )
            .unwrap();
        let ended = MetaEvent {
            ts_ns: 19,
            ret: i64::from(private),
            ..exit(7)
        };
        let first = queued_start(&mut store, launch(9, 7, 300, 22), &[ended], &mut w);
        store.meta(&ended, &mut w).unwrap();
        let next = queued_start(&mut store, launch(10, 7, 300, 24), &[], &mut w);
        assert_ne!(
            old, first,
            "different launcher lifetimes, private={private}"
        );
        assert_eq!(next, first, "one new launcher, private={private}");
        store.sync().unwrap();
        let dir = root.path().join("runs/1000").join(old.to_string());
        assert!(
            dir.join(crate::runs::CLOSED).is_file(),
            "old launcher stayed open, private={private}"
        );
    }
}

#[test]
fn a_queued_exit_seals_older_launchers_even_if_the_pid_is_now_a_command() {
    for private in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        let old = queued_start(&mut store, launch(8, 7, 200, 10), &[], &mut w);
        store
            .meta(
                &MetaEvent {
                    ts_ns: 18,
                    ..exit(8)
                },
                &mut w,
            )
            .unwrap();
        let ended = MetaEvent {
            ts_ns: 19,
            ret: i64::from(private),
            ..exit(7)
        };
        queued_start(&mut store, launch(7, 3, 99, 22), &[ended], &mut w);
        store.meta(&ended, &mut w).unwrap();
        store.sync().unwrap();
        assert_eq!(
            store.runs.first_command(7),
            Some(22),
            "current command lost, private={private}"
        );
        let dir = root.path().join("runs/1000").join(old.to_string());
        assert!(
            dir.join(crate::runs::CLOSED).is_file(),
            "old launcher stayed open, private={private}"
        );
    }
}

#[test]
fn an_inherited_launch_after_the_launcher_exits_does_not_keep_its_run_open() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    store.record_commands = true;
    let mut w = Written::default();
    let old = queued_start(&mut store, launch(8, 7, 200, 10), &[], &mut w);
    let ended = MetaEvent {
        ts_ns: 19,
        ..exit(7)
    };
    let descendant = queued_start(&mut store, launch(9, 8, 300, 22), &[ended], &mut w);
    assert_eq!(descendant, old);
    store.meta(&ended, &mut w).unwrap();
    for tgid in [8, 9] {
        store.meta(&exit(tgid), &mut w).unwrap();
    }
    store.sync().unwrap();
    let dir = root.path().join("runs/1000").join(old.to_string());
    assert!(dir.join(crate::runs::CLOSED).is_file());
}

#[test]
fn a_command_cannot_inherit_a_parent_first_recorded_in_its_future() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    store.record_commands = true;
    let mut w = Written::default();
    let later = queued_start(&mut store, launch(7, 3, 99, 30), &[], &mut w);
    let earlier = queued_start(&mut store, launch(8, 7, 200, 22), &[], &mut w);
    assert_ne!(earlier, later);
}

#[test]
fn a_later_binding_cannot_describe_an_earlier_launch() {
    for (at, event) in [
        (18, None),
        (
            22,
            Some(MetaEvent {
                ts_ns: 15,
                ..release(50, 3)
            }),
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let mut w = Written::default();
        let byte = |at| header(50, 3, PTY_TYPE_SLAVE, at, 1);
        let old = store.bytes(&byte(10), b"a", &mut w).unwrap().unwrap();
        store.terminals.get_mut(&50).unwrap().last_seen = Instant::now() - IDLE_CLOSE;
        store.sync().unwrap();
        assert_eq!(store.bytes(&byte(20), b"b", &mut w).unwrap(), Some(old));
        let h = ttx_bpf_event::ArgsHeader {
            parent_tty: 50,
            ..launch(8, 7, 500, at)
        };
        let id = queued_start(&mut store, h, event.as_slice(), &mut w);
        store.sync().unwrap();
        let dir = root.path().join("runs/1000").join(id.to_string());
        let Some(Body::Run(run)) = frames(&dir).remove(0).body else {
            panic!("no launch")
        };
        assert!(run.terminal.is_empty());
        assert_eq!(run.launcher_tty.unwrap().index, -1);
    }
}

#[test]
fn the_first_exit_in_time_order_is_recorded_on_reuse() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    store.record_commands = true;
    let mut w = Written::default();
    let id = queued_start(&mut store, launch(7, 3, 99, 10), &[], &mut w);
    let held = [25, 9, 19].map(|ts_ns| MetaEvent {
        ts_ns,
        exit_code: ts_ns as i32,
        ..exit(7)
    });
    queued_start(&mut store, launch(7, 4, 100, 30), &held, &mut w);
    store.sync().unwrap();
    let dir = root.path().join("runs/1000").join(id.to_string());
    let statuses: Vec<_> = frames(&dir)
        .into_iter()
        .filter_map(|f| match f.body {
            Some(Body::Exit(e)) => Some(e.exit_code),
            _ => None,
        })
        .collect();
    assert_eq!(statuses, [19]);
}

#[test]
fn repeated_large_queue_lookups_match_the_initial_scan_without_consuming_events() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    let old = store
        .bytes(&header(50, 3, PTY_TYPE_SLAVE, 10, 1), b"x", &mut w)
        .unwrap()
        .unwrap();
    let mut held = vec![exit(17); 1024];
    held.extend([25, 9, 19].map(|ts_ns| MetaEvent { ts_ns, ..exit(7) }));
    held.extend([
        release(50, 3),
        claim(50, 9, 22, 1000),
        claim(50, 4, 21, 1000),
    ]);
    let queued = Queued::ordered(&mut held);
    for _ in 0..4 {
        for (first, until, expected) in [
            (10, 19, None),
            (10, 26, Some(19)),
            (19, 20, Some(19)),
            (20, 26, Some(25)),
            (26, 30, None),
        ] {
            assert_eq!(queued.exit(7, first, until).map(|e| e.ts_ns), expected);
        }
        assert!(queued.exit(8, 0, 200).is_none());
        for (ts_ns, expected) in [(22, None), (20, Some(old)), (21, None)] {
            let h = ttx_bpf_event::ArgsHeader {
                ts_ns,
                ..command(8, 50)
            };
            assert_eq!(queued.launcher(&store, &h).map(|k| k.id), expected);
        }
    }
    assert_eq!(held.len(), 1030);
    assert!(held.is_sorted_by_key(|ev| ev.ts_ns));
}

#[test]
fn an_already_private_launcher_never_links_to_an_earlier_public_recording() {
    let root = tempfile::tempdir().unwrap();
    let mut store = opened(root.path());
    let mut w = Written::default();
    store
        .bytes(&header(50, 3, PTY_TYPE_SLAVE, 1, 1), b"x", &mut w)
        .unwrap();
    store.set_private(50, true);
    let queued = Queued::ordered(&mut []);
    assert!(queued.launcher(&store, &command(8, 50)).is_none());
}

#[test]
fn a_muted_command_stays_muted_after_reparenting_even_if_its_id_changes() {
    for cid in [5, 12] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        let (launcher, start) = install_mute(&mut store);
        store.record_commands = true;
        let mut w = Written::default();
        let mut held = [MetaEvent {
            ts_ns: 19,
            ..exit(7)
        }];
        let queued = Queued::ordered(&mut held);
        let mut next = launch(7, 1, 100, 12);
        next.cid = cid;
        for h in [launch(7, launcher, start, 5), next] {
            store
                .args_with_held(&h, b"true", false, &queued, &mut w)
                .unwrap();
            assert_eq!(w.frames, 0);
            assert!(store.runs.first_command(7).is_none());
        }

        // No delayed automatic mark may darken a new holder of the PID.
        assert!(
            store
                .runs
                .mutes
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .darken
                .is_empty()
        );
    }
}

#[test]
fn a_delayed_child_stays_muted_until_the_exit_is_applied() {
    for private in [false, true] {
        for recorded in [true, false] {
            let root = tempfile::tempdir().unwrap();
            let mut store = opened(root.path());
            let (launcher, start) = install_mute(&mut store);
            store.record_commands = true;
            let mut w = Written::default();
            let old = MetaEvent {
                ts_ns: 19,
                ret: i64::from(private),
                ..exit(7)
            };
            let mut events = [old];
            let queued = Queued::ordered(&mut events);
            let mut send = |s: &mut Store, h| {
                wrote(s, &mut w, |s, w| {
                    s.args_with_held(&h, b"true", false, &queued, w).unwrap()
                })
            };
            if recorded {
                assert!(send(&mut store, launch(7, 4, 200, 3)) > 0);
            }
            assert_eq!(send(&mut store, launch(7, launcher, start, 5)), 0);
            assert!(send(&mut store, launch(7, 4, 200, 22)) > 0);
            assert_eq!(store.runs.first_command(7), Some(22));
            assert_eq!(send(&mut store, launch(8, 7, 300, 12)), 0);

            store.meta(&old, &mut w).unwrap();
            let h = launch(9, 7, 400, 23);
            assert!(
                wrote(&mut store, &mut w, |s, w| s
                    .args(&h, b"true", false, w)
                    .unwrap())
                    > 0
            );
        }
    }
}
