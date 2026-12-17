use super::*;

#[test]
fn an_older_exit_cannot_unmute_a_new_command_at_the_same_pid() {
    for private in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let mut store = opened(root.path());
        store.record_commands = true;
        let launcher = u32::MAX;
        let start = 1_000_000_000;
        fs::write(
            root.path().join("muted"),
            format!(
                "process boot {launcher} {} fixture\n",
                crate::mute::ticks(start)
            ),
        )
        .unwrap();
        let mutes = crate::mute::Mutes::load(root.path(), "boot");
        mutes.check_loaded().unwrap();
        store.runs.mutes = Some(std::sync::Arc::new(std::sync::Mutex::new(mutes)));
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
            .before_args(&next, &Queued::new(&[old].into()), &mut w)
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
            .before_args(&next, &Queued::new(&[old].into()), &mut w)
            .unwrap();
        assert!(store.runs.first_command(7).is_none());
        store.args(&next, b"next", false, &mut w).unwrap();
        store.meta(&old, &mut w).unwrap();
        assert_eq!(store.runs.first_command(7), Some(20));
        store.meta(&exit(7), &mut w).unwrap();
        assert!(store.runs.first_command(7).is_none());
    }
}
