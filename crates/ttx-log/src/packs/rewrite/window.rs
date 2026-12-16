//! Offline experiment only. A merged pack cannot be routed by the live store.

use std::env;
use std::time::SystemTime;

use rusqlite::MAIN_DB;
use ttx_id::Id;

use super::*;

const HOURS: usize = 6;

/// Count all decoded data for memory, but only links for the restore limits.
#[derive(Clone, Copy, Default)]
struct Load {
    rows: u64,
    bytes: u64,
}

impl Load {
    fn fits_restore(self) -> bool {
        self.rows <= 65_536 && self.bytes <= 16 << 20
    }

    fn fits_input(self) -> bool {
        self.rows <= 262_144 && self.bytes <= 64 << 20
    }

    fn plus(self, other: Self) -> Self {
        Self {
            rows: self.rows + other.rows,
            bytes: self.bytes + other.bytes,
        }
    }

    fn measure(db: &Connection, predicate: &str) -> io::Result<Self> {
        let sql = format!(
            "SELECT count(*), coalesce(sum(bytes) FILTER (WHERE records IS NOT NULL), 0)
             FROM output WHERE {predicate}"
        );
        db.query_row(&sql, [], |row| {
            Ok(Self {
                rows: row.get::<_, i64>(0)? as u64,
                bytes: row.get::<_, i64>(1)? as u64,
            })
        })
        .map_err(sql_error)
    }
}

/// The estimated cost uses the same block compressor for all three layouts.
#[derive(Default, Clone, Copy)]
struct Size {
    file: u64,
    compressed: u64,
}

impl Size {
    fn measure(db: &mut Connection) -> io::Result<Self> {
        let image = db.serialize(MAIN_DB).map_err(sql_error)?;
        let mut cost = Cost::new()?;
        cost.push(&image)?;
        Ok(Self {
            file: image.len() as u64,
            compressed: cost.finish()?,
        })
    }
}

/// One immutable hour, including records skipped by ordinary compaction.
struct Hour {
    number: u64,
    input: Load,
    full: Load,
    small: Load,
    original: u64,
    hourly: Size,
    rows: Vec<Output>,
}

impl Hour {
    fn read(path: &Path, number: u64, now: SystemTime) -> io::Result<Option<Self>> {
        let stamp = fs::symlink_metadata(path)?;
        if !stamp.is_file() || stamp.nlink() != 1 {
            return Err(io::Error::other("expected a single regular pack"));
        }
        if stamp.len() > 128 << 20
            || now.duration_since(stamp.modified()?).unwrap_or_default() < Duration::from_secs(3600)
        {
            return Ok(None);
        }

        // Hold a read lock only for the snapshot. All subsequent work is in RAM.
        let mut db = memory()?;
        {
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
            let src = Connection::open_with_flags(path, flags).map_err(sql_error)?;
            src.busy_timeout(Duration::ZERO).map_err(sql_error)?;
            src.execute_batch("PRAGMA trusted_schema=OFF;")
                .map_err(sql_error)?;
            if !recognized(&src).map_err(sql_error)? {
                return Err(io::Error::other("unrecognized source pack"));
            }
            copy(&src, &mut db)?;
        }
        let input = Load::measure(&db, "1")?;
        if !input.fits_input() || input.bytes == 0 {
            return Ok(None);
        }
        let version = generation(&db)?;

        // Let the encoder decide which payloads stay inline, including short
        // writes with many headers. Both policies use exactly these boundaries.
        let (full, small) = {
            let Some(all) = rebuild(&db, version, shared::MAX_RECORDS)? else {
                return Ok(None);
            };
            let full = Load::measure(&all, "length(records)<bytes")?;
            let small = Load::measure(&all, &format!("length(records)<bytes AND bytes<={SMALL}"))?;
            (full, small)
        };
        if full.rows == 0 || !small.fits_restore() {
            return Ok(None);
        }
        let mut rows = Vec::new();
        batches(&db, version, Scan::All, |batch, _| {
            if batch
                .iter()
                .any(|row| Id::from_bytes(row.run).unix_millis() / 3_600_000 != number)
            {
                return Err(io::Error::other("run stored in the wrong hour"));
            }
            rows.extend(batch);
            Ok(())
        })?;
        let original = Size::measure(&mut db)?;
        let hourly = match compact(&db, version, &stamp)? {
            Some((mut candidate, _)) => Size::measure(&mut candidate)?,
            None => original,
        };
        Ok(Some(Self {
            number,
            input,
            full,
            small,
            original: original.compressed,
            hourly,
            rows,
        }))
    }
}

/// Sum a particular resource over at most six hours.
fn total(hours: &[Hour], load: fn(&Hour) -> Load) -> Load {
    hours.iter().map(load).fold(Load::default(), Load::plus)
}

/// Compare the same rows and inline policy, changing only the dictionary lifetime.
fn build(hours: &[Hour], limit: usize, share: bool) -> io::Result<Connection> {
    let mut db = memory()?;
    initialize(&db)?;
    let tx = db.transaction().map_err(sql_error)?;
    tx.execute_batch(shared::SCHEMA).map_err(sql_error)?;
    let mut chunks = shared::Dictionary::default();
    {
        let mut put = tx
            .prepare("INSERT INTO output VALUES (?,?,?,?,?,?,?,?,?)")
            .map_err(sql_error)?;
        for hour in hours {
            for row in &hour.rows {
                let encoded = match &row.records {
                    Some(raw) if raw.len() <= limit => chunks.encode(&tx, raw)?,
                    _ => None,
                };
                put.execute(params![
                    row.run,
                    row.cid,
                    row.slot,
                    row.bytes,
                    row.ended_ns,
                    row.crc,
                    row.seen,
                    row.kind,
                    encoded.as_ref().or(row.records.as_ref())
                ])
                .map_err(sql_error)?;
            }
            if !share {
                chunks.store(&tx)?;
            }
        }
    }
    chunks.store(&tx)?;
    tx.commit().map_err(sql_error)?;

    // Normalize page layout after interleaved writes in the control.
    db.execute_batch("VACUUM").map_err(sql_error)?;
    Ok(db)
}

/// Include signed command IDs, end metadata and expiry markers in both comparisons.
fn compare(db: &Connection, hours: &[Hour]) -> io::Result<()> {
    let mut expected = hours.iter().flat_map(|hour| &hour.rows);
    batches(db, generation(db)?, Scan::All, |batch, _| {
        for row in batch {
            if expected.next() != Some(&row) {
                return Err(io::Error::other("window changed a destination"));
            }
        }
        Ok(())
    })?;
    if expected.next().is_some() {
        return Err(io::Error::other("window lost a destination"));
    }
    Ok(())
}

/// A completed comparison after a checked round trip through the decoder.
struct Trial {
    hours: usize,
    original: u64,
    hourly: Size,
    separate: Size,
    shared: Size,
}

impl Trial {
    fn selected(&self) -> bool {
        self.shared.compressed * 10 <= self.separate.compressed * 9
            && self.shared.compressed < self.original
            && self.shared.compressed < self.hourly.compressed
            && self.hourly.file.saturating_sub(self.shared.file)
                >= (self.hourly.file / 20).max(16384)
    }

    fn run(hours: &[Hour]) -> io::Result<Self> {
        let mut hourly = Size::default();
        for hour in hours {
            hourly.file += hour.hourly.file;
            hourly.compressed += hour.hourly.compressed;
        }
        let limit = if total(hours, |h| h.full).fits_restore() {
            shared::MAX_RECORDS
        } else {
            SMALL
        };
        let separate = Size::measure(&mut build(hours, limit, false)?)?;
        let mut db = build(hours, limit, true)?;
        let shared = Size::measure(&mut db)?;
        compare(&db, hours)?;

        // Exercise the real downgrade. A two-pass restore would decode again
        // under the writer lock and is outside this experiment's budget.
        let version = generation(&db)?;
        let (rows, _) = originals(&db, version)?;
        if rows.is_none() {
            return Err(io::Error::other("window exceeded the small restore budget"));
        }
        restore(&mut db, version, rows)?;
        compare(&db, hours)?;
        Ok(Self {
            hours: hours.len(),
            original: hours.iter().map(|h| h.original).sum(),
            hourly,
            separate,
            shared,
        })
    }
}

/// Paths always come from a single owner directory. A missing, recent or
/// oversized hour closes the window even when its neighbors would fit.
fn preview(dir: &Path, now: SystemTime) -> io::Result<Vec<Trial>> {
    if dir.canonicalize()? != dir {
        return Err(io::Error::other(
            "use an absolute directory without symlinks",
        ));
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(s) = name.strip_suffix(".sqlite")
            && s.len() == 8
            && s.bytes().all(|b| b.is_ascii_digit())
        {
            files.push((s.parse::<u64>().expect("eight digits"), path));
        }
    }
    if files.is_empty() {
        return Err(io::Error::other("no hourly packs in this directory"));
    }
    files.sort_unstable();
    let mut group: Vec<Hour> = Vec::new();
    let mut trials = Vec::new();
    for (number, path) in files {
        let Some(hour) = Hour::read(&path, number, now)? else {
            continue;
        };
        if group.len() == HOURS
            || group.last().is_some_and(|h| h.number + 1 != number)
            || !total(&group, |h| h.input).plus(hour.input).fits_input()
            || !total(&group, |h| h.small).plus(hour.small).fits_restore()
        {
            if group.len() > 1 {
                trials.push(Trial::run(&group)?);
            }
            group.clear();
        }
        group.push(hour);
    }
    if group.len() > 1 {
        trials.push(Trial::run(&group)?);
    }
    Ok(trials)
}

#[test]
#[ignore = "explicit offline experiment on one owner's hourly pack copies"]
fn six_hour_preview() -> io::Result<()> {
    let dir = env::var_os("TTX_PACK_DIR")
        .ok_or_else(|| io::Error::other("set TTX_PACK_DIR to one owner's pack snapshot"))?;
    let trials = preview(Path::new(&dir), SystemTime::now())?;
    if trials.is_empty() {
        println!(
            "No eligible adjacent hours. Check the input limits and preserve timestamps when copying. Packs must be idle for an hour."
        );
        return Ok(());
    }
    let hours: usize = trials.iter().map(|trial| trial.hours).sum();
    let mut selected = 0;
    let mut saved = 0;
    let mut original = 0;
    let mut hourly = 0;
    let mut control = 0;
    let mut shared = 0;
    for trial in &trials {
        original += trial.original;
        hourly += trial.hourly.compressed;
        control += trial.separate.compressed;
        shared += trial.shared.compressed;
        if trial.selected() {
            selected += 1;
            saved += trial.hourly.compressed - trial.shared.compressed;
        }
    }
    let mib = |bytes: u64| bytes as f64 / 1_048_576.0;
    println!(
        "Hourly packs compared {hours} · Windows tested {} · Passed {selected}",
        trials.len()
    );
    println!(
        "Estimated compressed size across all windows\n\
         Original files                   {:>10.2} MiB\n\
         Hourly compaction                {:>10.2} MiB\n\
         Grouped, sharing within hours    {:>10.2} MiB\n\
         Grouped, sharing across hours    {:>10.2} MiB",
        mib(original),
        mib(hourly),
        mib(control),
        mib(shared)
    );
    println!(
        "Estimated savings over hourly compaction for passing windows {:.2} MiB",
        mib(saved)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::{
        expire, insert, place,
        tests::{records, run_at},
        writer,
    };
    use std::fmt::Write;

    /// Change one line while keeping enough distinct data to exercise chunk sharing.
    fn listing(mut seed: u64, edit: u64) -> Vec<u8> {
        let mut text = String::new();
        for i in 0..2048 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let size = if i == 42 { edit } else { seed };
            writeln!(text, "-rw-r--r-- user {size:20} project/file-{i:04}.txt").unwrap();
        }
        records(&text)
    }

    fn record(root: &Path, hour: u64, seed: u64) -> PathBuf {
        let (path, run) = place(&run_at(root, hour, 1)).unwrap();
        let db = writer(&path).unwrap();
        insert(&db, &run, u64::MAX, 1, 9, &listing(seed, hour)).unwrap();
        path
    }

    #[test]
    fn repeated_listings_pass_and_fresh_ones_gain_nothing() {
        let root = tempfile::tempdir().unwrap();
        let first = record(root.path(), 10, 1);
        for hour in 11..=15 {
            record(root.path(), hour, 1);
        }
        record(root.path(), 16, 2);
        record(root.path(), 17, 3);
        let original = fs::read(&first).unwrap();
        let trials = preview(
            first.parent().unwrap(),
            SystemTime::now() + Duration::from_secs(3700),
        )
        .unwrap();
        assert_eq!(trials.len(), 2);
        assert!(trials[0].selected());
        assert_eq!(trials[1].separate.compressed, trials[1].shared.compressed);
        assert!(!trials[1].selected());
        assert!(fs::read(&first).unwrap() == original);
    }

    #[test]
    fn gaps_recent_files_and_different_owners_split_windows() {
        let root = tempfile::tempdir().unwrap();
        let first = record(root.path(), 10, 1);
        let last = record(root.path(), 12, 1);
        let other = first.parent().unwrap().with_file_name("1001");
        fs::create_dir(&other).unwrap();
        let middle = record(root.path(), 11, 1);
        let second = other.join(middle.file_name().unwrap());
        fs::rename(&middle, &second).unwrap();
        let now = SystemTime::now();
        let later = now + Duration::from_secs(3700);
        assert!(preview(first.parent().unwrap(), later).unwrap().is_empty());
        assert!(preview(&other, later).unwrap().is_empty());
        fs::rename(&second, &middle).unwrap();
        fs::File::open(&middle)
            .unwrap()
            .set_modified(later)
            .unwrap();
        assert!(preview(last.parent().unwrap(), later).unwrap().is_empty());
        fs::rename(&middle, middle.with_file_name("00000013.sqlite")).unwrap();
        assert!(preview(first.parent().unwrap(), later + Duration::from_secs(3700)).is_err());
    }

    #[test]
    fn mixed_versions_keep_expiry_and_release_only_the_last_reference() {
        let root = tempfile::tempdir().unwrap();
        let path = record(root.path(), 10, 1);
        let run = run_at(root.path(), 10, 1);
        let db = writer(&path).unwrap();
        let id = place(&run).unwrap().1;
        for cid in 0..4 {
            insert(&db, &id, cid, 0, 10, &listing(1, cid)).unwrap();
        }
        let old = run_at(root.path(), 10, 2);
        insert(&db, &place(&old).unwrap().1, 1, 0, 10, &records("expired")).unwrap();
        expire(&old).unwrap();
        drop(db);
        Rewrite::prepare(&path, true, false)
            .unwrap()
            .unwrap()
            .commit()
            .unwrap();
        let next = record(root.path(), 11, 1);
        let now = SystemTime::now() + Duration::from_secs(3700);
        let hours = [
            Hour::read(&path, 10, now).unwrap().unwrap(),
            Hour::read(&next, 11, now).unwrap().unwrap(),
        ];
        Trial::run(&hours).unwrap();
        let mut db = build(&hours, shared::MAX_RECORDS, true).unwrap();
        for rollback in [true, false] {
            let tx = db.transaction().unwrap();
            shared::release(&tx, "run=?", params![id]).unwrap();
            tx.execute("DELETE FROM output WHERE run=?", [id]).unwrap();
            if rollback {
                tx.rollback().unwrap();
                compare(&db, &hours).unwrap();
            } else {
                tx.commit().unwrap();
            }
        }
        let mut survivors = Vec::new();
        batches(&db, generation(&db).unwrap(), Scan::All, |batch, _| {
            survivors.extend(batch.into_iter().filter(|row| row.records.is_some()));
            Ok(())
        })
        .unwrap();
        assert!(survivors == hours[1].rows);

        let tx = db.transaction().unwrap();
        shared::release(&tx, "1", params![]).unwrap();
        tx.execute("UPDATE output SET records=NULL", []).unwrap();
        assert_eq!(
            tx.query_row("SELECT count(*) FROM content", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        tx.commit().unwrap();
    }

    #[test]
    fn excess_linked_bytes_keep_large_records_inline() {
        let root = tempfile::tempdir().unwrap();
        let now = SystemTime::now() + Duration::from_secs(3700);
        let mut hours = Vec::new();
        for hour in 1..=2 {
            let (path, id) = place(&run_at(root.path(), hour, 1)).unwrap();
            let db = writer(&path).unwrap();
            insert(&db, &id, 1, 0, 0, &records(&"x".repeat(8 << 20))).unwrap();
            insert(&db, &id, 2, 0, 0, &records(&"y".repeat(512))).unwrap();
            hours.push(Hour::read(&path, hour, now).unwrap().unwrap());
        }
        assert!(!total(&hours, |h| h.full).fits_restore());
        assert!(total(&hours, |h| h.small).fits_restore());
        assert!(!Trial::run(&hours).unwrap().selected());
    }

    #[test]
    fn restore_and_savings_boundaries_are_inclusive() {
        let cap = Load {
            rows: 65536,
            bytes: 16 << 20,
        };
        assert!(cap.fits_restore());
        assert!(!cap.plus(Load { rows: 1, bytes: 0 }).fits_restore());
        assert!(!cap.plus(Load { rows: 0, bytes: 1 }).fits_restore());
        let mut trial = Trial {
            hours: 2,
            original: 12000,
            hourly: Size {
                file: 65536,
                compressed: 11000,
            },
            separate: Size {
                file: 65536,
                compressed: 10000,
            },
            shared: Size {
                file: 49152,
                compressed: 9000,
            },
        };
        assert!(trial.selected());
        trial.shared.compressed += 1;
        assert!(!trial.selected());
        trial.shared.compressed -= 1;
        trial.hourly.compressed = trial.shared.compressed;
        assert!(!trial.selected());
        trial.hourly.compressed = 11000;
        trial.original = 8999;
        assert!(!trial.selected());
    }
}
