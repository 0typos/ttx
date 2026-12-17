//! Compaction must be invisible to readers, except for disk usage.

use super::tests::{records, run_at};
use super::*;

fn fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, Vec<u8>) {
    let first = run_at(root, 1, 1);
    let last = run_at(root, 1, 2);
    let (path, id) = place(&first).unwrap();
    let db = writer(&path).unwrap();
    let raw = records(&"file-1\nfile-2\nfile-3\n".repeat(4096));
    insert(&db, &id, 1, 0, 9, &raw).unwrap();
    let mut changed = raw.clone();
    changed[0] = 17;
    changed[30] = b'9';
    insert(&db, &place(&last).unwrap().1, 2, 1, 10, &changed).unwrap();
    insert(&db, &id, 3, 0, 11, &records("tiny")).unwrap();
    (first, last, path, raw)
}

fn rewrite(path: &Path, restore: bool) -> Rewrite {
    Rewrite::prepare(path, true, restore)
        .unwrap()
        .expect("eligible")
}

#[test]
fn a_hot_shared_pack_recovers_both_output_and_content_together() {
    use std::os::unix::ffi::OsStrExt;

    let data = tempfile::tempdir().unwrap();
    let (run, _, path, raw) = fixture(data.path());
    rewrite(&path, false).commit().unwrap();
    let db = writer(&path).unwrap();
    let id = place(&run).unwrap().1;
    db.execute_batch("PRAGMA cache_size=5; BEGIN IMMEDIATE")
        .unwrap();
    insert(&db, &id, 1, 0, 9, &records("uncommitted")).unwrap();
    for cid in 100..200 {
        insert(&db, &id, cid, 0, 9, &raw[..4096]).unwrap();
    }

    // A non-UTF8 store prefix does not change the ASCII hour name.
    let copy = data.path().join(std::ffi::OsStr::from_bytes(b"copy-\xff"));
    let other = run_at(&copy, 1, 1);
    let (dest, _) = place(&other).unwrap();
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::copy(&path, &dest).unwrap();
    fs::copy(
        path.with_extension("sqlite-journal"),
        dest.with_extension("sqlite-journal"),
    )
    .unwrap();
    assert_eq!(piped::find(&other, 1, 0), Found::Unreadable);
    recover(&copy).unwrap();
    assert!(piped::find(&other, 1, 0) == Found::Piped(piped::decode(&raw)));
    assert_eq!(piped::find(&other, 100, 0), Found::None);
    assert!(rewrite(&dest, true).sizes().0 > 0);
}

#[test]
fn version_two_survives_late_writes_and_round_trips_through_version_one() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path, raw) = fixture(root.path());
    let old = Pack::open(&a).unwrap().unwrap();
    let before = old.list().unwrap();
    let totals = live(&path).unwrap();
    let replay = piped::find(&b, 2, 1);
    let original = fs::read(&path).unwrap();
    let preview = Rewrite::prepare(&path, false, false)
        .unwrap()
        .unwrap()
        .sizes();
    assert_eq!(fs::read(&path).unwrap(), original);
    let change = rewrite(&path, false);
    assert_eq!(change.sizes(), preview);
    assert!(preview.1 < preview.0 / 2);
    change.commit().unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), preview.1);
    assert_eq!(before, old.list().unwrap());
    assert_eq!(totals, live(&path).unwrap());
    assert_eq!(old.find(1, 0), Found::Piped(piped::decode(&raw)));
    assert_eq!(
        old.find(3, 0),
        Found::Piped(piped::decode(&records("tiny")))
    );
    assert!(Rewrite::prepare(&path, true, false).unwrap().is_none());
    let db = writer(&path).unwrap();
    assert!(
        db.query_row("SELECT max(refs)>1 FROM content", [], |r| r
            .get::<_, bool>(0))
            .unwrap()
    );
    insert(&db, &place(&a).unwrap().1, 1, 0, 13, &records("later")).unwrap();
    assert_eq!(
        old.find(1, 0),
        Found::Piped(piped::decode(&records("later")))
    );
    assert_eq!(piped::find(&b, 2, 1), replay);
    expire(&a).unwrap();
    assert_eq!(old.find(1, 0), Found::Expired);
    rewrite(&path, true).commit().unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        VERSION
    );
    assert_eq!(piped::find(&b, 2, 1), replay);
    assert_eq!(old.find(3, 0), Found::Expired);
}

#[test]
fn obsolete_rewrite_and_busy_reader_cannot_replace_the_pack() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path, raw) = fixture(root.path());
    let change = rewrite(&path, false);
    remove(&b, None).unwrap();
    assert_eq!(
        change.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(piped::find(&b, 2, 1), Found::None);
    let change = rewrite(&path, false);
    let db = writer(&path).unwrap();
    db.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let blocked = Rewrite::prepare(&path, false, false).err().unwrap();
    assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);
    db.execute_batch("ROLLBACK; BEGIN; SELECT run FROM output")
        .unwrap();
    assert_eq!(
        change.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(piped::find(&a, 1, 0), Found::Piped(piped::decode(&raw)));
    assert!(Rewrite::prepare(&path, true, true).unwrap().is_none());
}

#[test]
fn removal_and_expiry_collect_only_the_last_reference() {
    for mode in ["expire", "marker", "replace", "delete"] {
        let root = tempfile::tempdir().unwrap();
        let (a, b, path, _) = fixture(root.path());
        let second = piped::find(&b, 2, 1);
        let old = Pack::open(&a).unwrap().unwrap();
        rewrite(&path, false).commit().unwrap();
        remove(&a, Some(1)).unwrap();
        assert_eq!(old.find(1, 0), Found::None);
        assert_eq!(piped::find(&b, 2, 1), second);
        let db = writer(&path).unwrap();
        let id = place(&b).unwrap().1;
        match mode {
            "expire" => expire(&b).unwrap(),
            "marker" => {
                let marker = b.join("2-1.expired");
                fs::write(&marker, b"expired").unwrap();
                let meta = fs::metadata(&marker).unwrap();
                take_markers(&db, &id, &[(2, 1, marker, meta)]).unwrap();
            }
            "replace" => insert(&db, &id, 2, 1, 12, &records("later")).unwrap(),
            _ => remove(&b, None).unwrap(),
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM content", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0,
            "{mode}"
        );
    }
}

#[test]
fn missing_or_corrupt_chunks_are_never_expired_or_replayed() {
    for sql in [
        "DELETE FROM content",
        "UPDATE content SET data=x'ff'",
        "UPDATE output SET records=x'54545832'",
    ] {
        let root = tempfile::tempdir().unwrap();
        let (a, _, path, _) = fixture(root.path());
        rewrite(&path, false).commit().unwrap();
        writer(&path).unwrap().execute_batch(sql).unwrap();
        assert_eq!(piped::find(&a, 1, 0), Found::Unreadable);
        assert!(Rewrite::prepare(&path, true, true).is_err());
    }
}

#[test]
fn file_gaps_timing_and_distinct_write_boundaries_survive() {
    use crate::piped::{Kind, encode_into};
    let root = tempfile::tempdir().unwrap();
    let (a, _, path, _) = fixture(root.path());
    let mut raw = Vec::new();
    encode_into(&mut raw, 1, 0, Kind::Data, &[0xff; 300]);
    encode_into(&mut raw, 3, 1900, Kind::File, &[0; 3000]);
    encode_into(&mut raw, 2, 105, Kind::Data, &[1; 400]);
    encode_into(&mut raw, 4, 5100, Kind::Cut, &[]);
    insert(
        &writer(&path).unwrap(),
        &place(&a).unwrap().1,
        9,
        1,
        4,
        &raw,
    )
    .unwrap();
    rewrite(&path, false).commit().unwrap();
    assert_eq!(piped::find(&a, 9, 1), Found::Piped(piped::decode(&raw)));
}

#[test]
fn an_unrecognized_column_is_never_discarded() {
    let root = tempfile::tempdir().unwrap();
    let (_, _, path, _) = fixture(root.path());
    writer(&path)
        .unwrap()
        .execute_batch("ALTER TABLE output ADD COLUMN more BLOB; UPDATE output SET more=x'1234'")
        .unwrap();
    let original = fs::read(&path).unwrap();
    assert!(Rewrite::prepare(&path, true, false).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn damaged_count_rolls_back_collection_instead_of_losing_a_survivor() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path, _) = fixture(root.path());
    let kept = piped::find(&b, 2, 1);
    rewrite(&path, false).commit().unwrap();
    writer(&path)
        .unwrap()
        .execute_batch("PRAGMA ignore_check_constraints=ON; UPDATE content SET refs=1 WHERE refs>1")
        .unwrap();
    assert!(remove(&a, None).is_err());
    assert_eq!(piped::find(&b, 2, 1), kept);
}

#[test]
fn staged_restore_preserves_late_rows_and_obeys_reader_and_writer_locks() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path, raw) = fixture(root.path());
    rewrite(&path, false).commit().unwrap();
    let old = Pack::open(&a).unwrap().unwrap();
    let db = writer(&path).unwrap();
    let id = place(&a).unwrap().1;
    let stale = rewrite(&path, true);
    let late = records("arrived after compaction");
    insert(&db, &id, 4, 0, 12, &late).unwrap();
    expire(&b).unwrap();
    assert_eq!(
        stale.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    let original = fs::read(&path).unwrap();
    let preview = Rewrite::prepare(&path, false, true)
        .unwrap()
        .unwrap()
        .sizes();
    let ready = rewrite(&path, true);
    assert_eq!(ready.sizes(), preview);
    db.execute_batch("BEGIN; SELECT run FROM output").unwrap();
    assert_eq!(
        ready.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    db.execute_batch("ROLLBACK").unwrap();
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(shared::enabled(&db).unwrap());

    assert_eq!(rewrite(&path, true).commit().unwrap(), preview.1);
    assert_eq!(fs::metadata(&path).unwrap().len(), preview.1);
    assert!(!shared::enabled(&db).unwrap());
    assert_eq!(old.find(1, 0), Found::Piped(piped::decode(&raw)));
    assert_eq!(old.find(4, 0), Found::Piped(piped::decode(&late)));
    assert_eq!(piped::find(&b, 2, 1), Found::Expired);
    remove(&a, Some(1)).unwrap();
    assert_eq!(old.find(1, 0), Found::None);
}

/// Create a compact pack whose links expand to rows of the same size.
fn repeated_pack(path: &Path, count: u64, payload: usize) -> Vec<u8> {
    let mut db = writer(path).unwrap();
    let mut raw = Vec::new();
    piped::encode_into(&mut raw, 1, 0, piped::Kind::Data, &vec![b'a'; payload]);
    let tx = db.transaction().unwrap();
    for cid in 0..count {
        insert(&tx, &[3; 16], cid, 0, 2, &raw).unwrap();
    }
    tx.commit().unwrap();
    rewrite(path, false).commit().unwrap();
    raw
}

#[test]
fn restore_preview_tracks_overflow_page_boundaries() {
    for (page, payload) in [
        (1024, 192),
        (4096, 940),
        (4096, 945),
        (4096, 1024),
        (4096, 5040),
        (8192, 2048),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("pack.sqlite");
        let raw = repeated_pack(&path, 128, payload);
        let db = writer(&path).unwrap();
        if page != 4096 {
            db.pragma_update(None, "page_size", page as i64).unwrap();
            db.execute_batch("VACUUM").unwrap();
        }
        assert_eq!(
            db.pragma_query_value(None, "page_size", |r| r.get::<_, i64>(0))
                .unwrap(),
            page as i64
        );

        // A larger late raw row forces the links-only path even on small fixtures.
        let late = records(&"b".repeat(128 * raw.len()));
        insert(&db, &[1; 16], 0, 0, 2, &late).unwrap();
        let preview = Rewrite::prepare(&path, false, true)
            .unwrap()
            .unwrap()
            .sizes();
        let ready = rewrite(&path, true);
        assert_eq!(preview, ready.sizes());
        let actual = ready.commit().unwrap();
        assert_eq!(actual, fs::metadata(&path).unwrap().len());
        assert!(
            preview.1 >= actual,
            "underestimated {payload} B on {page} B pages"
        );
        assert!(
            preview.1 - actual < 128 * page / 2,
            "charged an extra overflow page per {payload} B row"
        );
    }
}

#[test]
#[ignore = "restores over 128 MiB with overflow pages, run in release mode"]
fn restore_after_staging_fills_counts_every_link_and_rolls_back_at_the_disk_limit() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("pack.sqlite");
    let raw = repeated_pack(&path, 34_500, 1024);
    let original = fs::read(&path).unwrap();
    let ready = rewrite(&path, true);
    let estimate = ready.sizes().1;
    ready.limit_restore(128 << 20).unwrap();
    assert_eq!(
        ready.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read(&path).unwrap(), original);

    let retry = rewrite(&path, true);
    retry.limit_restore(estimate).unwrap();
    let actual = retry.commit().unwrap();
    assert!(actual > 128 << 20 && actual <= estimate);
    let db = writer(&path).unwrap();
    let matched: i64 = db
        .query_row("SELECT count(*) FROM output WHERE records=?", [raw], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(matched, 34_500);
}

#[test]
fn restore_that_exhausts_its_page_budget_rolls_back_and_can_retry() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path, raw) = fixture(root.path());
    rewrite(&path, false).commit().unwrap();
    let db = writer(&path).unwrap();
    let late = records(&"late".repeat(65536));
    insert(&db, &place(&a).unwrap().1, 4, 0, 12, &late).unwrap();
    let original = fs::read(&path).unwrap();
    let ready = rewrite(&path, true);
    let (before, after) = ready.sizes();
    assert!(
        after - before < late.len() as u64,
        "late raw row charged again"
    );
    for budget in [0, before - 1] {
        assert_eq!(
            ready.limit_restore(budget).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    ready.limit_restore(before + 4095).unwrap();
    assert_eq!(
        ready.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(shared::enabled(&db).unwrap());
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(piped::find(&a, 1, 0), Found::Piped(piped::decode(&raw)));

    let retry = rewrite(&path, true);
    retry.limit_restore(after).unwrap();
    assert!(retry.commit().unwrap() <= after);
    assert!(!shared::enabled(&db).unwrap());
    assert_eq!(piped::find(&a, 1, 0), Found::Piped(piped::decode(&raw)));
    assert_eq!(piped::find(&a, 4, 0), Found::Piped(piped::decode(&late)));
}

#[test]
fn restore_accepts_late_growth_and_skips_large_v1() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path, raw) = fixture(root.path());
    rewrite(&path, false).commit().unwrap();
    let db = writer(&path).unwrap();
    // Stand in for a large late write without a large fixture on disk.
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let len = file.metadata().unwrap().len();
    file.set_len(Rewrite::MAX_BYTES + 4096).unwrap();
    let restore = rewrite(&path, true);
    restore.commit().unwrap();
    assert_eq!(piped::find(&a, 1, 0), Found::Piped(piped::decode(&raw)));
    file.set_len(Rewrite::MAX_BYTES + 4096).unwrap();
    assert!(Rewrite::prepare(&path, true, true).unwrap().is_none());
    assert!(len < Rewrite::MAX_BYTES);
    drop(db);
}

#[test]
fn incompressible_output_skips_the_rewrite() {
    let root = tempfile::tempdir().unwrap();
    let run = run_at(root.path(), 1, 1);
    let (path, id) = place(&run).unwrap();
    let mut state = 42u64;
    let mut raw = vec![0; 96 * 1024];
    for b in &mut raw {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = state.to_be_bytes()[0];
    }
    let records = piped::Record {
        ts_unix_ns: 1,
        offset: 0,
        kind: piped::Kind::Data,
        data: raw,
    }
    .encode();
    insert(&writer(&path).unwrap(), &id, 1, 0, 1, &records).unwrap();
    assert!(Rewrite::prepare(&path, true, false).unwrap().is_none());
    assert_eq!(
        piped::find(&run, 1, 0),
        Found::Piped(piped::decode(&records))
    );
}

#[test]
fn data_version_catches_a_same_size_change_with_the_same_timestamp() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path, _) = fixture(root.path());
    let stamp = fs::metadata(&path).unwrap();
    let prepared = rewrite(&path, false);
    let db = writer(&path).unwrap();
    insert(&db, &place(&a).unwrap().1, 3, 0, 11, &records("more")).unwrap();
    fs::File::open(&path)
        .unwrap()
        .set_modified(stamp.modified().unwrap())
        .unwrap();
    assert_eq!(stamp.len(), fs::metadata(&path).unwrap().len());
    assert_eq!(
        prepared.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        piped::find(&a, 3, 0),
        Found::Piped(piped::decode(&records("more")))
    );
}

#[test]
fn inserted_bytes_resynchronize_in_long_lines_and_binary_output() {
    for binary in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let run = run_at(root.path(), 1, 1);
        let (path, id) = place(&run).unwrap();
        let db = writer(&path).unwrap();
        let mut state = 42_u64;
        let mut data = vec![0; 256 * 1024];
        for byte in &mut data {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let next = state.to_be_bytes()[0];
            *byte = if binary { next } else { b' ' + next % 95 };
        }
        for cid in 1..=2 {
            if cid == 2 {
                data.splice(1024..1024, *b"inserted");
            }
            let mut raw = Vec::new();
            piped::encode_into(&mut raw, cid, 0, piped::Kind::Data, &data);
            insert(&db, &id, cid, 0, cid, &raw).unwrap();
        }
        rewrite(&path, false).commit().unwrap();
        let shared: i64 = db
            .query_row("SELECT sum(bytes) FROM content WHERE refs=2", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(
            shared > data.len() as i64 * 9 / 10,
            "{shared} shared, binary={binary}"
        );
        remove(&run, Some(1)).unwrap();
        let Found::Piped(saved) = piped::find(&run, 2, 0) else {
            panic!("surviving output unreadable");
        };
        assert_eq!(saved.records[0].data, data);
    }
}

#[test]
fn pagination_preserves_both_slots_across_signed_keys_and_expired_rows() {
    let root = tempfile::tempdir().unwrap();
    let run = run_at(root.path(), 1, 1);
    let (path, id) = place(&run).unwrap();
    let mut db = writer(&path).unwrap();
    let tx = db.transaction().unwrap();
    let raw = records(&"entry\n".repeat(100));
    for cid in -257_i64..257 {
        for slot in 0..=1 {
            insert(&tx, &id, cid as u64, slot, 1, &raw).unwrap();
        }
    }
    tx.execute("UPDATE output SET records=NULL WHERE cid=-1 AND slot=1", [])
        .unwrap();
    tx.commit().unwrap();
    let pack = Pack::open(&run).unwrap().unwrap();
    let before = pack.list().unwrap();
    for restore in [false, true] {
        rewrite(&path, restore).commit().unwrap();
        assert_eq!(pack.list().unwrap(), before);
        assert_eq!(pack.find(u64::MAX, 1), Found::Expired);
        for cid in [u64::MAX, 0, 255, 256] {
            assert_eq!(pack.find(cid, 0), Found::Piped(piped::decode(&raw)));
        }
    }
}

#[test]
#[ignore = "writes and restores a 65 MiB pack, run in release mode"]
fn multiple_dictionary_windows_restore_after_late_writes() {
    let root = tempfile::tempdir().unwrap();
    let run = run_at(root.path(), 1, 1);
    let (path, id) = place(&run).unwrap();
    let mut db = writer(&path).unwrap();
    let tx = db.transaction().unwrap();
    let output = |cid: u64| {
        let mut data = vec![0; 256 * 1024];
        for (i, block) in data.chunks_mut(128).enumerate() {
            block[..8].copy_from_slice(&(cid * 2048 + i as u64).to_le_bytes());
        }
        let mut raw = Vec::new();
        piped::encode_into(&mut raw, cid, 0, piped::Kind::Data, &data);
        raw
    };
    for cid in 0..260 {
        insert(&tx, &id, cid, 0, 1, &output(cid)).unwrap();
    }
    tx.commit().unwrap();
    let preview = Rewrite::prepare(&path, false, false)
        .unwrap()
        .unwrap()
        .sizes();
    assert!(preview.0 > 64 << 20);
    assert_eq!(rewrite(&path, false).commit().unwrap(), preview.1);
    insert(&db, &id, 260, 0, 1, &output(260)).unwrap();
    remove(&run, Some(1)).unwrap();
    rewrite(&path, true).commit().unwrap();
    assert!(!shared::enabled(&db).unwrap());
    assert_eq!(piped::find(&run, 1, 0), Found::None);
    for cid in 0..=260 {
        if cid != 1 {
            let actual: Vec<u8> = db
                .query_row(
                    "SELECT records FROM output WHERE cid=?",
                    [cid as i64],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(actual, output(cid));
        }
    }
}
