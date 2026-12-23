//! What the whole store takes on disk, by what it is for (P112). The caps count what they
//! can take away; this counts every file and directory, so it adds up to what `du` says.

use std::fs::{self, DirEntry};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use ttx_api::v1::DiskUsage;

/// A part is measured again once this many times as long as its measuring took has gone by:
/// the few files of the index each minute, a million files of recordings about once an hour.
const REST: u32 = 1000;

/// The longest a part rests: a walk that took minutes, on a cold cache or a slow disk, must
/// not leave its figure standing for days.
const LONGEST_REST: Duration = Duration::from_secs(3600);

/// What a part of the store is for. Whatever has no part of its own is `Other`, so a new
/// kind of file is counted before anyone thinks of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Recordings,
    Text,
    Output,
    Index,
    HostLog,
    Other,
}

impl Part {
    /// In the order they are measured: those of few files first, so they wait for no walk.
    pub(super) const ALL: [Part; 6] = [
        Part::Index,
        Part::HostLog,
        Part::Output,
        Part::Other,
        Part::Text,
        Part::Recordings,
    ];

    /// The part an entry of the data directory belongs to.
    fn of(name: &str) -> Self {
        match name {
            "terminals" | "runs" | "owned" => Part::Recordings,
            "text" => Part::Text,
            "packs" => Part::Output,
            "index" => Part::Index,
            "host" => Part::HostLog,
            _ => Part::Other,
        }
    }
}

/// One part's last measurement.
#[derive(Debug)]
struct Measured {
    /// What it takes, or why it could not be read whole.
    bytes: Result<u64, String>,

    at: Instant,

    unix_ns: u64,

    took: Duration,
}

impl Measured {
    fn is_due(&self, now: Instant) -> bool {
        now.duration_since(self.at) >= (self.took * REST).min(LONGEST_REST)
    }
}

/// Measures the parts, each as often as its size allows.
#[derive(Debug, Default)]
pub(super) struct Sampler {
    parts: [Option<Measured>; Part::ALL.len()],
}

impl Sampler {
    /// Measure `part` if it is due, and whether it was. A failure is said in the journal once,
    /// until it changes. It walks the store, so it is called with no lock held.
    pub(super) fn measure(&mut self, data: &Path, part: Part) -> bool {
        let held = &mut self.parts[part as usize];
        let started = Instant::now();
        let due = held.as_ref().is_none_or(|held| held.is_due(started));
        if due {
            let bytes = part_bytes(data, part).map_err(|e| e.to_string());
            let before = held.as_ref().and_then(|held| held.bytes.as_ref().err());
            if let Err(e) = &bytes
                && before != Some(e)
            {
                eprintln!("ttxd: what the store takes on disk: {e}");
            }
            *held = Some(Measured {
                bytes,
                at: started,
                unix_ns: crate::health::unix_ns(),
                took: started.elapsed(),
            });
        }
        due
    }

    /// What each part took when last measured, none where it was not or could not be.
    pub(super) fn usage(&self) -> DiskUsage {
        let bytes = |part: Part| {
            let held = self.parts[part as usize].as_ref()?;
            held.bytes.as_ref().ok().copied()
        };
        DiskUsage {
            recordings_bytes: bytes(Part::Recordings),
            text_bytes: bytes(Part::Text),
            output_bytes: bytes(Part::Output),
            index_bytes: bytes(Part::Index),
            host_log_bytes: bytes(Part::HostLog),
            other_bytes: bytes(Part::Other),
            oldest_unix_ns: self
                .parts
                .iter()
                .flatten()
                .map(|held| held.unix_ns)
                .min()
                .unwrap_or_default(),
        }
    }
}

/// `e` with the path it happened at.
fn at(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// What the entries of `data` that are `part` take. The directory itself is `Other`.
pub(super) fn part_bytes(data: &Path, part: Part) -> io::Result<u64> {
    let mut bytes = match part {
        Part::Other => allocated(&fs::symlink_metadata(data).map_err(|e| at(data, &e))?),
        _ => 0,
    };
    for entry in fs::read_dir(data).map_err(|e| at(data, &e))? {
        let entry = entry.map_err(|e| at(data, &e))?;
        if Part::of(&entry.file_name().to_string_lossy()) == part {
            bytes += tree_bytes(&entry)?;
        }
    }
    Ok(bytes)
}

/// What an entry takes with all beneath it, following no link. What goes away meanwhile
/// takes nothing.
fn tree_bytes(entry: &DirEntry) -> io::Result<u64> {
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let metadata = match entry.metadata() {
        Err(e) if gone(&e) => return Ok(0),
        metadata => metadata.map_err(|e| at(&entry.path(), &e))?,
    };
    let mut bytes = allocated(&metadata);
    if metadata.is_dir() {
        let path = entry.path();
        let entries = match fs::read_dir(&path) {
            Err(e) if gone(&e) => return Ok(bytes),
            entries => entries.map_err(|e| at(&path, &e))?,
        };
        for entry in entries {
            bytes += tree_bytes(&entry.map_err(|e| at(&path, &e))?)?;
        }
    }
    Ok(bytes)
}

/// The blocks a file is given, which is what a filesystem that does not compress spends.
pub(super) fn allocated(metadata: &fs::Metadata) -> u64 {
    // `st_blocks` counts 512 bytes, whatever the filesystem's own block is.
    metadata.blocks() * 512
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// One pass over the parts, as the daemon makes it.
    fn pass(sampler: &mut Sampler, data: &Path) -> DiskUsage {
        for part in Part::ALL {
            sampler.measure(data, part);
        }
        sampler.usage()
    }

    fn write(path: &Path, bytes: usize) -> u64 {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7; bytes]).unwrap();
        fs::File::open(path).unwrap().sync_all().unwrap();
        allocated(&fs::metadata(path).unwrap())
    }

    /// Every file is in one part and none is left out, a kind nobody named included.
    #[test]
    fn the_parts_hold_every_file_once() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let sizes = [
            write(&data.join("terminals/a/1.seg"), 9_000)
                + write(&data.join("runs/1000/b/1.seg"), 20_000)
                + write(&data.join("owned/1000/c/1.seg"), 70_000),
            write(&data.join("text/terminals/a/1.seg"), 40_000),
            write(&data.join("packs/output/1.sqlite"), 50_000),
            write(&data.join("index/index.sqlite"), 60_000)
                + write(&data.join("index/index.sqlite-wal"), 5_000),
            write(&data.join("host/1.seg"), 80_000),
            write(&data.join("machine-id"), 37) + write(&data.join("new-kind/x"), 30_000),
        ];
        std::os::unix::fs::symlink("/", data.join("runs/elsewhere")).unwrap();

        let directories = |part: &[&str]| -> u64 {
            part.iter()
                .map(|path| allocated(&fs::symlink_metadata(data.join(path)).unwrap()))
                .sum()
        };
        let beside = [
            directories(&[
                "terminals",
                "terminals/a",
                "runs",
                "runs/1000",
                "runs/1000/b",
                "runs/elsewhere",
                "owned",
                "owned/1000",
                "owned/1000/c",
            ]),
            directories(&["text", "text/terminals", "text/terminals/a"]),
            directories(&["packs", "packs/output"]),
            directories(&["index"]),
            directories(&["host"]),
            directories(&["", "new-kind"]),
        ];
        let usage = pass(&mut Sampler::default(), data);
        let told = [
            usage.recordings_bytes,
            usage.text_bytes,
            usage.output_bytes,
            usage.index_bytes,
            usage.host_log_bytes,
            usage.other_bytes,
        ];
        for ((told, size), beside) in told.into_iter().zip(sizes).zip(beside) {
            assert_eq!(told, Some(size + beside));
        }
        assert_ne!(usage.oldest_unix_ns, 0);
    }

    #[test]
    fn a_part_rests_a_thousand_times_as_long_as_it_took_but_an_hour_at_most() {
        let now = Instant::now();
        let is_due = |took, after| {
            let held = Measured {
                bytes: Ok(1),
                at: now,
                unix_ns: 1,
                took,
            };
            held.is_due(now + after)
        };
        let secs = Duration::from_secs;
        assert!(is_due(Duration::from_millis(20), secs(20)));
        assert!(!is_due(secs(3), secs(2_999)));
        assert!(is_due(secs(3), secs(3_000)));
        assert!(!is_due(secs(300), secs(3_599)));
        assert!(is_due(secs(300), secs(3_600)));
    }

    /// A part at rest is not walked: its figure and the time of it stay as they were.
    #[test]
    fn a_part_at_rest_keeps_its_figure() {
        let dir = tempfile::tempdir().unwrap();
        let mut sampler = Sampler::default();
        sampler.parts[Part::Text as usize] = Some(Measured {
            bytes: Ok(7),
            at: Instant::now(),
            unix_ns: 5,
            took: Duration::from_secs(300),
        });
        write(&dir.path().join("text/1.seg"), 40_000);
        assert!(!sampler.measure(dir.path(), Part::Text));
        assert!(sampler.measure(dir.path(), Part::Index));
        let usage = sampler.usage();
        assert_eq!(usage.text_bytes, Some(7));
        assert_eq!(usage.oldest_unix_ns, 5);
        assert_eq!(usage.index_bytes, Some(0));
        assert_eq!(usage.recordings_bytes, None);
    }

    /// What cannot be read is unknown, not nothing, says where, and costs no other part its
    /// figure.
    #[test]
    fn a_part_with_an_unreadable_directory_has_no_figure() {
        if rustix::process::geteuid().is_root() {
            return; // root reads it anyway
        }
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        write(&data.join("index/index.sqlite"), 60_000);
        let shut = data.join("runs/1000/b");
        fs::create_dir_all(&shut).unwrap();
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
        let mut sampler = Sampler::default();
        let usage = pass(&mut sampler, data);
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(usage.recordings_bytes, None);
        assert!(usage.index_bytes.is_some());
        let held = sampler.parts[Part::Recordings as usize].as_ref().unwrap();
        let why = held.bytes.as_ref().unwrap_err();
        assert!(why.contains(shut.to_str().unwrap()), "{why}");
    }
}
