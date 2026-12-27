//! Rounds put on disk by a thread, and what is said of one that failed.

use std::os::fd::AsRawFd;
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
    let cursor = receipts::Cursor::map(cursor_file.as_raw_fd()).expect("mapped cursor");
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
    store.durable.round.files.push(pipe);
    store.enter_outage();
    assert_eq!(store.missed.storage, (0, 5));
    store.try_recover(&mut w).expect("recover");
    assert_eq!(store.missed.storage, (0, 5));
    assert_eq!(lost_in(&all_host(root.path())), [Some(5)]);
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
