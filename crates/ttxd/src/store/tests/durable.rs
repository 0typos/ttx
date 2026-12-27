//! Rounds put on disk by a thread, and what is said of one that failed.

use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;

use super::*;

/// A store that hands its rounds over, with receipts, whose ring has read 64 bytes.
fn deferring(root: &Path) -> Store {
    let mut store = opened(root);
    let cursor_file = tempfile::tempfile().expect("cursor backing file");
    cursor_file
        .write_all_at(&64usize.to_ne_bytes(), 0)
        .expect("cursor");
    let cursor = receipts::cursor(&cursor_file).expect("mapped cursor");
    let receipts =
        Receipts::start(&root.join("receipts"), 7, cursor, 0, store.journal()).expect("receipts");
    store.set_receipts(receipts, 7).expect("receipts");
    store.defer_syncs(Default::default());
    store
}

fn wrote_at(store: &mut Store, at: u64, tty: u64, text: &[u8], w: &mut Written) -> Id {
    store.at_ring(at);
    let index = i32::try_from(tty).expect("pts");
    let len = u32::try_from(text.len()).expect("length");
    store
        .bytes(&header(tty, index, PTY_TYPE_SLAVE, at, len), text, w)
        .expect("output")
        .expect("id")
}

fn lost_in(frames: &[v1::Frame]) -> Vec<Option<u64>> {
    let gaps = frames.iter().filter_map(|frame| match &frame.body {
        Some(Body::Gap(gap)) if gap.reason.starts_with(STORAGE_GAP) => Some(gap.lost_output_bytes),
        _ => None,
    });
    gaps.collect()
}

#[test]
fn a_round_the_disk_refused_is_told_of_once_in_every_recording_it_held() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    store.pass().expect("on disk");
    store.end_round(true).expect("on disk");
    let begun = store.clock.current();

    let hooks = store.hooks();
    hooks.fails.store(true, Ordering::Relaxed);
    let ended = wrote_at(&mut store, 8, 1, b"abcde", &mut w);
    store.meta(&release(1, 1), &mut w).expect("release");
    let open = wrote_at(&mut store, 16, 2, b"fg", &mut w);
    let ends_later = wrote_at(&mut store, 20, 3, b"k", &mut w);
    store.pass().expect("handed over");
    store.meta(&release(3, 3), &mut w).expect("release");
    // Written after that round: still in the kernel's cache, whose receipt is still there.
    wrote_at(&mut store, 24, 2, b"hij", &mut w);
    let e = store.sync().expect_err("the round's failure");
    assert!(storage_trouble(&e));
    store.enter_outage();
    assert_eq!(store.synced_ms(), None);
    assert_eq!(store.missed.storage, (0, 8));
    let (since, ..) = store.outage.expect("an outage");
    assert!(since.mono_ns <= begun.mono_ns);

    hooks.fails.store(false, Ordering::Relaxed);
    assert_eq!(store.try_recover(&mut w).expect("recover"), Some(0));
    assert_eq!(store.missed.storage, (0, 8));
    assert_eq!(lost_in(&all_host(root.path())), [Some(8)]);
    for id in [ended, open, ends_later] {
        let dir = root.path().join("terminals").join(id.to_string());
        assert_eq!(lost_in(&all_frames(&dir)), [Some(8)]);
    }
    store.sync().expect("nothing is left of it");
    assert_eq!(store.missed.storage, (0, 8));
}

#[test]
fn a_round_refused_outside_a_pass_counts_what_its_receipts_tell_of() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    wrote_at(&mut store, 8, 1, b"abcde", &mut w);
    store.meta(&release(1, 1), &mut w).expect("release");
    // Nothing syncs a pipe.
    let (pipe, _writer) = io::pipe().expect("pipe");
    let pipe = fs::File::from(std::os::fd::OwnedFd::from(pipe));
    store.durable.round.files.push(pipe.into());
    store.enter_outage();
    assert_eq!(store.missed.storage, (0, 5));
    store.try_recover(&mut w).expect("recover");
    assert_eq!(store.missed.storage, (0, 5));
    assert_eq!(lost_in(&all_host(root.path())), [Some(5)]);
}

#[test]
fn receipts_are_kept_until_what_they_are_of_is_on_disk_or_told_of() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let windows = || {
        receipts::recover(&root.path().join("receipts"), root.path(), 7, 64)
            .expect("receipts")
            .windows
            .len()
    };
    let hooks = store.hooks();
    let disk = hooks.slow.lock().expect("disk");
    wrote_at(&mut store, 8, 1, b"a", &mut w);
    store.pass().expect("handed over");
    assert_eq!(windows(), 2, "one is on its way to the disk");
    drop(disk);
    store.end_round(true).expect("on disk");
    assert_eq!(windows(), 1);

    // A round that goes well after one that failed says nothing of that one.
    hooks.fails.store(true, Ordering::Relaxed);
    wrote_at(&mut store, 16, 1, b"b", &mut w);
    store.pass().expect("handed over");
    store.end_round(true).expect_err("refused");
    hooks.fails.store(false, Ordering::Relaxed);
    wrote_at(&mut store, 24, 1, b"c", &mut w);
    store.sync().expect("on disk");
    assert_eq!(windows(), 3);
    store.enter_outage();
    store.try_recover(&mut w).expect("recover");
    assert_eq!(windows(), 1, "the gap of the outage tells of it");
}

fn all_host(root: &Path) -> Vec<v1::Frame> {
    all_frames(&root.join("host").join("boot"))
}

#[test]
fn capture_goes_on_while_the_disk_does_not_answer() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    store.record_commands = true;
    let mut w = Written::default();
    let hooks = store.hooks();
    let disk = hooks.slow.lock().expect("disk");
    let id = wrote_at(&mut store, 8, 1, b"a", &mut w);
    store.at_ring(12);
    store.discard_uncertain_output(9, 13).expect("discarded");
    let begun = store.synced_ms();
    store.pass().expect("handed over");
    wrote_at(&mut store, 16, 1, b"b", &mut w);
    store
        .args(&command(7, 0), b"true", false, &mut w)
        .expect("command");
    store.pass().expect("the last round still runs");

    store.settle_writes().expect("written");
    let dir = root.path().join("terminals").join(id.to_string());
    let written = all_frames(&dir)
        .into_iter()
        .filter(|frame| matches!(frame.body, Some(Body::Output(_))))
        .count();
    assert_eq!(written, 2, "readers see both");
    let runs = root.path().join("runs").join("1000");
    let run = fs::read_dir(runs).expect("runs").map(|e| e.expect("run"));
    let run = run.map(|e| e.path()).find(|path| path.is_dir());
    assert!(
        !all_frames(&run.expect("a run")).is_empty(),
        "and the command"
    );
    assert_eq!(store.synced_ms(), begun);
    assert_eq!(store.missed.uncertain, (0, 0), "its gap may yet be lost");

    drop(disk);
    store.sync().expect("on disk");
    assert!(store.synced_ms() >= begun);
    assert_eq!(store.missed.uncertain, (1, 13));
    assert_eq!(store.missed.storage, (0, 0));
}

#[test]
fn a_flood_of_ended_terminals_holds_few_files() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    for tty in 1..200 {
        wrote_at(&mut store, tty * 8, tty, b"a", &mut w);
        let index = i32::try_from(tty).expect("pts");
        store.meta(&release(tty, index), &mut w).expect("release");
        assert!(store.durable.round.files.len() <= super::super::durable::WAITING);
    }
    store.sync().expect("on disk");
    assert_eq!(terminal_dirs(root.path()).len(), 199);
}

#[test]
fn a_write_the_disk_refused_is_told_of_once_with_all_queued_behind_it() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let whole = wrote_at(&mut store, 8, 1, b"abc", &mut w);
    store.sync().expect("on disk");

    let hooks = store.write_hooks();
    let disk = hooks.slow.lock().expect("disk");
    hooks.fails.store(true, Ordering::Relaxed);
    let cut = wrote_at(&mut store, 16, 1, b"defg", &mut w);
    assert_eq!(cut, whole);
    store.flush().expect("queued");
    let behind = wrote_at(&mut store, 24, 2, b"hi", &mut w);
    store.pass().expect("queued and handed over");
    drop(disk);
    let e = store.sync().expect_err("the write's failure");
    assert!(storage_trouble(&e), "{e}");
    store.enter_outage();
    assert_eq!(store.missed.storage, (0, 6), "not what was on disk before");

    // A disk that refuses the first try to go on is asked again.
    store.try_recover(&mut w).expect_err("still full");
    assert!(store.in_outage());
    hooks.fails.store(false, Ordering::Relaxed);
    assert_eq!(store.try_recover(&mut w).expect("recover"), Some(0));
    assert_eq!(store.missed.storage, (0, 6));
    assert_eq!(lost_in(&all_host(root.path())), [Some(6)]);
    let dir = |id: Id| root.path().join("terminals").join(id.to_string());
    let output = |frames: &[v1::Frame]| {
        let output = frames.iter();
        output
            .filter(|frame| matches!(frame.body, Some(Body::Output(_))))
            .count()
    };
    let frames = all_frames(&dir(whole));
    assert_eq!((output(&frames), lost_in(&frames)), (1, vec![Some(6)]));
    assert_eq!(output(&all_frames(&dir(behind))), 0);

    // What is recorded from here on is whole.
    let after = wrote_at(&mut store, 32, 3, b"later", &mut w);
    store.sync().expect("on disk");
    assert_eq!(output(&all_frames(&dir(after))), 1);
    assert_eq!(store.missed.storage, (0, 6));
}

#[test]
fn a_failed_write_and_a_pending_discard_each_count_once() {
    for leave_first in [false, true] {
        failed_write_with_discard(leave_first);
    }
}

fn failed_write_with_discard(leave_first: bool) {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    wrote_at(&mut store, 8, 1, b"safe", &mut w);
    store.sync().expect("on disk");
    let hooks = store.write_hooks();
    hooks.fails.store(true, Ordering::Relaxed);
    wrote_at(&mut store, 16, 1, b"abc", &mut w);
    store.flush().expect("queued");
    store.settle_writes().expect_err("write refused");

    // No further terminal write flushes this receipt before the outage.
    store.at_ring(24);
    store.discard_uncertain_output(0, 13).expect("discard");
    if leave_first {
        // Enough files can force a failed round before enter_outage runs the next one.
        store
            .durable
            .round
            .files
            .resize_with(super::super::durable::WAITING, || {
                tempfile::tempfile().expect("file").into()
            });
        store.leave(None).expect_err("round refused");
    }
    store.enter_outage();
    hooks.fails.store(false, Ordering::Relaxed);
    store.try_recover(&mut w).expect("recover");
    assert_eq!(store.missed.storage, (0, 16));
    assert_eq!(lost_in(&all_host(root.path())), [Some(16)]);
}

#[test]
fn a_spill_that_discovers_a_failed_write_counts_its_last_frame_once() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    wrote_at(&mut store, 8, 1, b"safe", &mut w);
    store.sync().expect("on disk");

    // Let the worker fail before the next spill tries to join the queue.
    let hooks = store.write_hooks();
    hooks.fails.store(true, Ordering::Relaxed);
    wrote_at(&mut store, 16, 1, b"abc", &mut w);
    store.flush().expect("queued");
    store.settle_writes().expect_err("write refused");
    let block = [0; 4096];
    wrote_at(&mut store, 24, 1, &block, &mut w);
    store.at_ring_run(&[(32, 2048), (40, 2048)]);
    crate::write_byte(
        &header(1, 1, PTY_TYPE_SLAVE, 40, 4096),
        &block,
        &mut store,
        &mut crate::Live::default(),
        &mut w,
    )
    .expect("outage");
    assert!(store.in_outage());
    hooks.fails.store(false, Ordering::Relaxed);
    store.try_recover(&mut w).expect("recover");
    assert_eq!(store.missed.storage, (1, 3 + 4096 + 4096));
    assert_eq!(lost_in(&all_host(root.path())), [Some(3 + 4096 + 4096)]);
}

#[test]
fn a_recording_that_ended_counts_as_open_until_its_last_frame_is_written() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let open = store.open_ids();
    let is_open = |id: Id| open.lock().expect("open").contains(&id);
    let hooks = store.write_hooks();
    let disk = hooks.slow.lock().expect("disk");
    let id = wrote_at(&mut store, 8, 1, b"a", &mut w);
    store.publish_open();
    store.meta(&release(1, 1), &mut w).expect("release");
    store.publish_open();
    assert!(is_open(id), "its last frames wait");
    store.publish_open();
    assert!(is_open(id));
    drop(disk);
    store.settle_writes().expect("written");
    store.publish_open();
    assert!(!is_open(id));
}

#[test]
fn a_store_dropped_writes_what_waits() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let counts = root.path().join("counts");
    let id = wrote_at(&mut store, 8, 1, b"a", &mut w);
    store
        .write_after(&counts, b"1 2 3".to_vec())
        .expect("queued");
    drop(store);
    let frames = all_frames(&root.path().join("terminals").join(id.to_string()));
    assert!(
        frames
            .iter()
            .any(|frame| matches!(frame.body, Some(Body::Output(_))))
    );
    assert_eq!(fs::read(counts).expect("counts"), b"1 2 3");
}

/// What a daemon killed with writes in its queue leaves: the receipts tell of all of them, in
/// whichever window they were.
#[test]
fn output_still_queued_when_the_daemon_is_killed_is_counted_lost() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let first = wrote_at(&mut store, 8, 1, b"abc", &mut w);
    store.sync().expect("on disk");
    let hooks = store.write_hooks();
    let disk = hooks.slow.lock().expect("disk");
    wrote_at(&mut store, 16, 1, b"defg", &mut w);
    store.pass().expect("handed over");
    wrote_at(&mut store, 24, 2, b"hi", &mut w);
    store.flush().expect("queued");

    let recovered = receipts::recover(&root.path().join("receipts"), root.path(), 7, 64);
    let loss = recovered.expect("receipts");
    let mut lost: Vec<_> = loss.windows.iter().map(|lost| lost.bytes).collect();
    lost.sort_unstable();
    assert_eq!(lost, [2, 4]);
    assert!(
        loss.windows
            .iter()
            .any(|lost| lost.terminals.contains(&first))
    );

    drop(disk);
    store.settle_writes().expect("written");
    let loss = receipts::recover(&root.path().join("receipts"), root.path(), 7, 64);
    let bytes: u64 = loss
        .expect("receipts")
        .windows
        .iter()
        .map(|lost| lost.bytes)
        .sum();
    assert_eq!(bytes, 0, "it outlives the daemon now");
}

#[test]
fn a_run_is_closed_only_once_its_last_frame_is_written() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    store.record_commands = true;
    let mut w = Written::default();
    let hooks = store.write_hooks();
    let disk = hooks.slow.lock().expect("disk");
    store
        .args(&command(7, 0), b"true", false, &mut w)
        .expect("command");
    store.runs.interrupt();
    store.pass().expect("handed over");
    let closed = || {
        let runs = fs::read_dir(root.path().join("runs").join("1000")).expect("runs");
        let runs = runs.map(|run| run.expect("run").path());
        runs.filter(|run| run.join(ttx_log::tombstone::RUN_CLOSED).exists())
            .count()
    };
    assert_eq!(closed(), 0);
    drop(disk);
    store.sync().expect("on disk");
    assert_eq!(closed(), 1);
}

#[test]
fn a_store_whose_writer_died_says_so_and_waits_for_nothing() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let hooks = store.write_hooks();
    let poison = std::thread::spawn(move || {
        let _disk = hooks.slow.lock().expect("disk");
        panic!("the writer finds this lock poisoned, and panics too");
    });
    poison.join().expect_err("a panic");
    wrote_at(&mut store, 8, 1, b"a", &mut w);
    let e = store.sync().expect_err("nobody writes");
    assert!(
        !storage_trouble(&e),
        "no end of an outage would come of it: {e}"
    );
}

/// Killed between the gap of an outage and new receipts, the next start finds the old ones:
/// the gap tells of all their windows, also where a gap of discards named the last already.
#[test]
fn a_kill_as_an_outage_ends_counts_nothing_again() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let hooks = store.hooks();
    hooks.fails.store(true, Ordering::Relaxed);
    wrote_at(&mut store, 8, 1, b"abc", &mut w);
    store.pass().expect("handed over");
    store.at_ring(12);
    store.discard_uncertain_output(9, 13).expect("discarded");
    store.sync().expect_err("refused");
    hooks.fails.store(false, Ordering::Relaxed);
    store.enter_outage();
    let old = root.path().join("old receipts");
    fs::copy(root.path().join("receipts"), &old).expect("as a kill leaves them");
    store.try_recover(&mut w).expect("recover");
    let told = format!("{:?}", store.missed);
    drop(store);

    // What was read back may as well have been lost with the cache.
    let mut loss = receipts::recover(&old, root.path(), 7, 64).expect("receipts");
    assert!(loss.windows.len() > 1);
    for lost in &mut loss.windows {
        lost.bytes = 5;
    }
    let mut store = opened(root.path());
    store.end_unclean(loss).expect("a start");
    assert_eq!(store.missed.crash.1, 0, "after {told}");
}

#[test]
fn a_stop_goes_on_recording_until_the_disk_has_caught_up() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    let mut w = Written::default();
    let any_age = Duration::MAX;
    let hooks = store.hooks();
    let disk = hooks.slow.lock().expect("disk");
    wrote_at(&mut store, 8, 1, b"abcde", &mut w);
    store.pass().expect("handed over");
    let later = store.clock.current().unix_ns / 1_000_000;
    wrote_at(&mut store, 16, 1, b"fg", &mut w);
    assert!(!store.catch_up(any_age).expect("the disk is at it"));

    // What was recorded during that round goes in one of its own.
    drop(disk);
    while store.synced_ms().expect("no outage") <= later {
        assert!(!store.catch_up(Duration::ZERO).expect("rounds"));
        std::thread::yield_now();
    }
    while !store.catch_up(any_age).expect("on disk") {
        std::thread::yield_now();
    }

    hooks.fails.store(true, Ordering::Relaxed);
    wrote_at(&mut store, 24, 1, b"hi", &mut w);
    let refused = loop {
        match store.catch_up(Duration::ZERO) {
            Ok(_) => std::thread::yield_now(),
            Err(e) => break e,
        }
    };
    assert!(storage_trouble(&refused));
}

#[test]
fn the_rounds_before_a_stop_leave_out_what_is_done_each_second() {
    let root = tempfile::tempdir().expect("store");
    let mut store = deferring(root.path());
    store.record_commands = true;
    let mut w = Written::default();
    let mut launch = |store: &mut Store, n: u32| {
        let launched = ttx_bpf_event::ArgsHeader {
            ppid: 1000 + n,
            parent_start_ns: u64::from(n),
            ..command(100 + n, 0)
        };
        store
            .args(&launched, b"true", false, &mut w)
            .expect("command");
        let runs = fs::read_dir(root.path().join("runs").join("1000"));
        runs.expect("runs").count()
    };
    // A user's launchers past so many in a second share one run.
    let shared = (1..=20).map(|n| launch(&mut store, n)).last();
    store.catch_up(Duration::ZERO).expect("a round");
    assert_eq!(Some(launch(&mut store, 21)), shared);
    store.pass().expect("the second's work");
    assert!(Some(launch(&mut store, 22)) > shared);
}
