//! Version 3: what a reader is told, and what every writer leaves, must be what version 1
//! would have had.

use std::time::Instant;

use super::spent::{MAX_ROWS, Row, decode, encode};
use super::tests::{pack, records, run_at};
use super::*;

/// Two runs of one pack, `rows` expired commands each.
fn expired(root: &Path, rows: u64) -> (PathBuf, PathBuf, PathBuf) {
    let runs = [run_at(root, 1, 1), run_at(root, 1, 2)];
    let path = place(&runs[0]).unwrap().0;
    let db = writer(&path).unwrap();
    for run in &runs {
        let id = place(run).unwrap().1;
        let tx = db.unchecked_transaction().unwrap();
        for cid in 0..rows {
            let slot = (cid % 2) as u8;
            insert(&tx, &id, cid, slot, 1000 + cid, &records("gone")).unwrap();
        }
        tx.commit().unwrap();
        expire(run).unwrap();
    }
    let [a, b] = runs;
    (a, b, path)
}

fn freeze(path: &Path) {
    let frozen = Rewrite::freeze(path).unwrap().expect("worth it");
    let (_, after) = frozen.sizes();
    assert_eq!(frozen.commit().unwrap(), after);
    assert_eq!(fs::metadata(path).unwrap().len(), after);
    assert_eq!(version(path), spent::VERSION);
}

fn version(path: &Path) -> i64 {
    reader(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}

fn count(path: &Path, table: &str) -> i64 {
    reader(path)
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// Every column but the checksum, of all rows in key order.
type Kept = (Vec<u8>, i64, u8, i64, i64, Option<i64>, Option<i64>, bool);
fn kept(path: &Path) -> Vec<Kept> {
    reader(path)
        .unwrap()
        .prepare(
            "SELECT run,cid,slot,bytes,ended_ns,seen,kind,records IS NULL
             FROM output ORDER BY run,cid,slot",
        )
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn rows_of_any_value_come_back_and_unknown_is_not_zero() {
    let row = |cid, slot, bytes, ended_ns, seen, kind| Row {
        cid,
        slot,
        bytes,
        ended_ns,
        seen,
        kind,
    };
    let rows = [
        row(i64::MIN, 0, 0, i64::MAX, None, None),
        row(-1, 255, i64::MAX, i64::MIN, Some(0), None),
        row(0, 0, 1, 0, None, Some(0)),
        row(0, 1, i64::MIN, -1, Some(-1), Some(255)),
        row(i64::MAX, 7, 9, 5, Some(i64::MAX), Some(2)),
    ];
    let data = encode(&rows).unwrap();
    assert_eq!(decode(5, &data).unwrap(), rows);

    // A number that is not the blob's, cut short, or a byte changed: damage, never rows.
    for count in [i64::MIN, -1, 0, 1, 4, 6, MAX_ROWS as i64 + 1, i64::MAX] {
        assert!(decode(count, &data).is_err(), "{count}");
    }
    for at in 0..data.len() {
        assert!(decode(5, &data[..at]).is_err(), "cut at {at}");
        let mut bad = data.clone();
        bad[at] = !bad[at];
        assert!(
            decode(5, &bad).map_or(true, |read| read == rows),
            "byte {at} changed"
        );
    }
}

#[test]
fn a_frozen_pack_reads_the_same_and_goes_back_to_version_one() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path) = expired(root.path(), 1215);
    let open = Pack::open(&a).unwrap().unwrap();
    let (rows, listed) = (kept(&path), open.list().unwrap());
    let before = fs::metadata(&path).unwrap().len();

    freeze(&path);
    let after = fs::metadata(&path).unwrap().len();
    assert!(after < before / 4, "{after} of {before}");
    assert_eq!((count(&path, "output"), count(&path, "spent")), (0, 2));

    // Through a connection opened before, and a new one.
    for pack in [&open, &Pack::open(&a).unwrap().unwrap()] {
        assert_eq!(pack.list().unwrap(), listed);
        assert_eq!(pack.find(7, 1), Found::Expired);
        assert_eq!(pack.find(7, 0), Found::None);
        assert_eq!(pack.find(5000, 0), Found::None);
        assert!(pack.may_contain(7, 1) && !pack.may_contain(7, 0));
    }
    let rows_now = |run: &Path| Pack::open(run).unwrap().unwrap().has_rows_now();
    let absent = run_at(root.path(), 1, 3);
    assert!(rows_now(&a).unwrap() && !rows_now(&absent).unwrap());
    assert!(packed(&absent).unwrap().is_empty());
    assert_eq!(packed(&b).unwrap(), listed);
    assert!(live(&path).unwrap().is_empty());
    recover(root.path()).unwrap();

    // Neither compaction takes it for a pack of rows it knows.
    assert!(Rewrite::prepare(&path, true, false).unwrap().is_none());
    assert!(Rewrite::freeze(&path).unwrap().is_none());
    assert!(!compact(&path, fs::metadata(&path).unwrap().len()).unwrap());
    assert_eq!(open.list().unwrap(), listed);

    // A preview has to count it, or a downgrade would leave it unreadable.
    let preview = Rewrite::prepare(&path, false, true).unwrap().unwrap();
    let room = preview.sizes().1;
    drop(preview);
    let restore = Rewrite::prepare(&path, true, true).unwrap().unwrap();
    assert!(restore.commit().unwrap() <= room);
    assert_eq!((version(&path), kept(&path)), (VERSION, rows));
    assert_eq!(open.list().unwrap(), listed);
}

#[test]
fn a_restore_out_of_room_leaves_the_pack_as_it_was() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path) = expired(root.path(), 1215);
    freeze(&path);
    let listed = packed(&a).unwrap();
    let restore = Rewrite::prepare(&path, true, true).unwrap().unwrap();
    restore
        .limit_restore(fs::metadata(&path).unwrap().len() + 8192)
        .unwrap();
    assert_eq!(
        restore.commit().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(version(&path), spent::VERSION);
    assert_eq!(packed(&a).unwrap(), listed);
}

#[test]
fn a_run_that_goes_leaves_the_other_and_the_last_takes_the_pack() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path) = expired(root.path(), 600);
    freeze(&path);
    let (ida, idb) = (place(&a).unwrap().1, place(&b).unwrap().1);
    let listed = packed(&b).unwrap();
    assert!(!retire(&path, &[ida]).unwrap());
    assert!(packed(&a).unwrap().is_empty());
    assert_eq!(packed(&b).unwrap(), listed);
    assert_eq!(count(&path, "output"), 0, "nothing thawed to delete it");
    assert!(retire(&path, &[idb]).unwrap() && !path.exists());
}

/// Each writer, on a frozen pack and on one that never was.
#[test]
fn every_write_leaves_what_it_would_have_left_in_version_one() {
    type Step = fn(&Path);
    let steps: [(&str, Step); 6] = [
        ("remove one", |run| remove(run, Some(5)).unwrap()),
        ("remove an absent one", |run| {
            remove(run, Some(9999)).unwrap();
        }),
        ("remove the run", |run| remove(run, None).unwrap()),
        ("write over one", |run| {
            let (path, id) = place(run).unwrap();
            insert(&writer(&path).unwrap(), &id, 4, 0, 77, &records("again")).unwrap();
        }),
        ("pack a file and a marker", |run| {
            fs::write(piped::path(run, 4000, 0), records("late")).unwrap();
            for cid in [4, 4001] {
                let marker = crate::tombstone::expired_marker(&piped::path(run, cid, 0));
                fs::write(&marker, "over the cap\n").unwrap();
                let at = std::time::UNIX_EPOCH + Duration::from_secs(9);
                File::options()
                    .write(true)
                    .open(marker)
                    .unwrap()
                    .set_modified(at)
                    .unwrap();
            }
            let until = Instant::now() + Duration::from_secs(60);
            assert_eq!(pack(run, until, &mut Levelling::default()), (3, None));
        }),
        ("expire late output", |run| {
            let (path, id) = place(run).unwrap();
            insert(&writer(&path).unwrap(), &id, 4000, 0, 77, &records("late")).unwrap();
            expire(run).unwrap();
        }),
    ];
    for (name, step) in steps {
        let (plain, frozen) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, _, raw) = expired(plain.path(), 600);
        step(&a);
        let (a, b, path) = expired(frozen.path(), 600);
        freeze(&path);
        let open = Pack::open(&a).unwrap().unwrap();
        assert_eq!(open.find(5, 1), Found::Expired);
        step(&a);
        let (id, other) = (place(&a).unwrap().1, place(&b).unwrap().1);
        let db = reader(&path).unwrap();
        assert!(
            !spent::holds(&db, &id).unwrap()
                || kept(&path).iter().all(|row| row.0 != id.as_slice()),
            "{name}: the run is in both tables"
        );
        assert!(spent::holds(&db, &other).unwrap(), "{name}");
        assert_eq!(packed(&b).unwrap().len(), 600, "{name}");
        drop(db);
        assert_eq!(
            open.list().unwrap(),
            Pack::open(&run_at(plain.path(), 1, 1))
                .unwrap()
                .unwrap()
                .list()
                .unwrap(),
            "{name}"
        );
        Rewrite::prepare(&path, true, true)
            .unwrap()
            .unwrap()
            .commit()
            .unwrap();
        assert_eq!(kept(&path), kept(&raw), "{name}");
    }
}

#[test]
fn an_absent_removal_writes_nothing_and_late_output_stays_readable() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path) = expired(root.path(), 600);
    freeze(&path);
    let bytes = fs::read(&path).unwrap();
    remove(&a, Some(9999)).unwrap();
    remove(&run_at(root.path(), 1, 3), None).unwrap();
    assert!(fs::read(&path).unwrap() == bytes);

    let (_, id) = place(&a).unwrap();
    let late = records("late");
    insert(&writer(&path).unwrap(), &id, 4000, 0, 5, &late).unwrap();
    assert_eq!(piped::find(&a, 4000, 0), Found::Piped(piped::decode(&late)));
    assert_eq!(piped::find(&a, 5, 1), Found::Expired);
    assert_eq!(live(&path).unwrap().len(), 1);

    // Something is live, so it is not frozen, nor shared: that would lose the blobs.
    assert!(Rewrite::freeze(&path).unwrap().is_none());
    assert!(Rewrite::prepare(&path, true, false).unwrap().is_none());

    // Once it has expired too the run goes back beside the one that stayed.
    expire(&a).unwrap();
    let listed = packed(&a).unwrap();
    freeze(&path);
    assert_eq!(packed(&a).unwrap(), listed);
    assert_eq!((count(&path, "output"), count(&path, "spent")), (0, 2));
}

#[test]
fn a_run_thawed_between_two_reads_is_never_missed() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path) = expired(root.path(), 600);
    freeze(&path);
    let pack = Pack::open(&a).unwrap().unwrap();
    let asked = std::cell::Cell::new(0);
    let found = pack.missed(
        || {
            // The snapshot is taken by this read. A commit cannot come between it and the
            // blob's, which is what the second look is for.
            let found = pack.lookup(5, 1)?;
            let db = writer(&path)?;
            db.busy_timeout(Duration::ZERO).map_err(other)?;
            let id = place(&a).unwrap().1;
            assert!(insert(&db, &id, 4000, 0, 5, &records("late")).is_err());
            asked.set(asked.get() + 1);
            Ok(found)
        },
        5,
        1,
    );
    assert_eq!((found.unwrap(), asked.get()), (Found::Expired, 1));
    insert(
        &writer(&path).unwrap(),
        &place(&a).unwrap().1,
        4000,
        0,
        5,
        &records("late"),
    )
    .unwrap();
    assert_eq!(pack.find(5, 1), Found::Expired);
    assert_eq!(pack.list().unwrap().len(), 601);
}

#[test]
fn a_damaged_blob_harms_only_its_run() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, path) = expired(root.path(), 600);
    freeze(&path);
    let id = place(&a).unwrap().1;
    let db = writer(&path).unwrap();
    let mut data: Vec<u8> = db
        .query_row("SELECT data FROM spent WHERE run=?", [id], |r| r.get(0))
        .unwrap();
    let middle = data.len() / 2;
    data[middle] = !data[middle];
    db.execute("UPDATE spent SET data=? WHERE run=?", params![data, id])
        .unwrap();
    let pack = Pack::open(&a).unwrap().unwrap();
    assert_eq!(pack.find(5, 1), Found::Unreadable);
    assert!(pack.list().is_err() && pack.may_contain(5000, 0));
    assert_eq!(packed(&b).unwrap().len(), 600);
    assert_eq!(piped::find(&b, 5, 1), Found::Expired);

    // Nothing is written over what cannot be read, and the run can still go.
    assert!(insert(&db, &id, 4000, 0, 5, &records("late")).is_err());
    assert_eq!(count(&path, "output"), 0);
    assert!(!retire(&path, &[id]).unwrap());
    assert_eq!(packed(&b).unwrap().len(), 600);
}

fn restored(path: &Path) -> io::Result<u64> {
    let result = Rewrite::prepare(path, true, true)
        .unwrap()
        .unwrap()
        .commit();
    if let Err(e) = &result {
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert_eq!(version(path), spent::VERSION);
    }
    result
}

/// A scan of a damaged index meets a key that a search does not find: that has to end.
#[test]
fn a_restore_ends_where_the_index_lists_a_run_it_cannot_find() {
    let root = tempfile::tempdir().unwrap();
    let ids: Vec<[u8; 16]> = (1..=40)
        .map(|n| place(&run_at(root.path(), 1, n)).unwrap().1)
        .collect();
    let path = place(&run_at(root.path(), 1, 1)).unwrap().0;
    let db = writer(&path).unwrap();
    let tx = db.unchecked_transaction().unwrap();
    for id in &ids {
        for cid in 0..50 {
            insert(&tx, id, cid, 0, 9, &records("gone")).unwrap();
        }
    }
    tx.execute("UPDATE output SET records=NULL", []).unwrap();
    tx.commit().unwrap();
    drop(db);
    freeze(&path);

    // The first run's key, in the table and in its index, made the greatest where it lies.
    let whole = fs::read(&path).unwrap();
    let copies: Vec<usize> = (0..=whole.len() - 16)
        .filter(|&at| whole[at..at + 16] == ids[0])
        .collect();
    assert_eq!(copies.len(), 2);
    let failed = copies.iter().filter(|&&at| {
        let mut bad = whole.clone();
        bad[at] = 0xff;
        fs::write(&path, &bad).unwrap();
        restored(&path).is_err()
    });
    assert_eq!(failed.count(), 1, "the index's copy");
}

#[test]
fn a_restore_names_the_damaged_run_and_goes_on_once_that_is_deleted() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path) = expired(root.path(), 600);
    freeze(&path);
    writer(&path)
        .unwrap()
        .execute(
            "UPDATE spent SET rows=?,data=zeroblob(100000) WHERE run=?",
            params![i64::MAX, place(&a).unwrap().1],
        )
        .unwrap();
    assert_eq!(piped::find(&a, 5, 1), Found::Unreadable);
    let preview = Rewrite::prepare(&path, false, true).unwrap().unwrap();
    assert!(preview.sizes().1 < 1 << 30, "a damaged number is bounded");
    drop(preview);
    let name = a.file_name().unwrap().to_str().unwrap();
    assert!(restored(&path).unwrap_err().to_string().contains(name));

    // Late rows that have expired wait for it too, and say why.
    let late = run_at(root.path(), 1, 3);
    let id = place(&late).unwrap().1;
    insert(&writer(&path).unwrap(), &id, 1, 0, 5, &records("late")).unwrap();
    expire(&late).unwrap();
    let error = Rewrite::freeze(&path).err().unwrap();
    assert!(error.to_string().contains(name), "{error}");

    remove(&a, None).unwrap();
    restored(&path).unwrap();
    assert_eq!(count(&path, "output"), 601);
}

#[test]
fn a_pack_of_a_later_form_is_unreadable_and_not_empty() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, path) = expired(root.path(), 4);
    let open = Pack::open(&a).unwrap().unwrap();
    writer(&path)
        .unwrap()
        .pragma_update(None, "user_version", 4)
        .unwrap();
    assert_eq!(open.find(5000, 0), Found::Unreadable);
    assert!(open.list().is_err() && open.may_contain(5000, 0));
    assert!(open.has_rows_now().is_err());
    assert!(writer(&path).is_err() && live(&path).is_err());
}

#[test]
fn a_run_whose_rows_are_damaged_keeps_no_other_of_its_batch_out_of_the_pack() {
    let data = tempfile::tempdir().unwrap();
    let (a, b, path) = expired(data.path(), 600);
    freeze(&path);
    let id = place(&a).unwrap().1;
    let db = writer(&path).unwrap();
    db.execute("UPDATE spent SET data=x'ff' WHERE run=?", [id])
        .unwrap();
    drop(db);
    let loose = [&a, &b].map(|run| piped::path(run, 4000, 0));
    for file in &loose {
        fs::write(file, records("late")).unwrap();
    }
    let mut owed = Levelling::default();
    let mut packer = Packer::new(Instant::now() + Duration::from_secs(60), &mut owed);
    packer.add(&a);
    packer.add(&b);
    let (moved, failed) = packer.finish();
    assert_eq!(moved, 1);
    assert!(failed.is_some_and(|said| said.contains(a.to_str().unwrap())));
    assert!(loose[0].exists() && !loose[1].exists());
    assert!(matches!(piped::find(&b, 4000, 0), Found::Piped(_)));
}
