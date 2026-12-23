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

/// What a part of the store is for. Whatever has no part of its own is `Other`, so a new
/// kind of file is counted before anyone thinks of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Recordings,
    Text,
    Output,
    Index,
    HostLog,
    Other,
}

impl Part {
    const ALL: [Part; 6] = [
        Part::Recordings,
        Part::Text,
        Part::Output,
        Part::Index,
        Part::HostLog,
        Part::Other,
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
#[derive(Debug, Clone, Copy)]
struct Measured {
    /// None where it could not be read whole.
    bytes: Option<u64>,

    at: Instant,

    unix_ns: u64,

    took: Duration,
}

impl Measured {
    fn is_due(&self, now: Instant) -> bool {
        now.duration_since(self.at) >= self.took * REST
    }
}

/// Measures the parts, each as often as its size allows.
#[derive(Debug, Default)]
pub(super) struct Sampler {
    parts: [Option<Measured>; Part::ALL.len()],
}

impl Sampler {
    /// What each part takes, measured now where it is due. It walks the store, so it is
    /// called with no lock held.
    pub(super) fn sample(&mut self, data: &Path) -> DiskUsage {
        for (part, held) in Part::ALL.into_iter().zip(&mut self.parts) {
            let started = Instant::now();
            if held.is_none_or(|held| held.is_due(started)) {
                let bytes = part_bytes(data, part).ok();
                *held = Some(Measured {
                    bytes,
                    at: started,
                    unix_ns: crate::health::unix_ns(),
                    took: started.elapsed(),
                });
            }
        }
        let [recordings, text, output, index, host_log, other] =
            self.parts.map(|held| held.and_then(|held| held.bytes));
        DiskUsage {
            recordings_bytes: recordings,
            text_bytes: text,
            output_bytes: output,
            index_bytes: index,
            host_log_bytes: host_log,
            other_bytes: other,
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

/// What the entries of `data` that are `part` take. The directory itself is `Other`.
fn part_bytes(data: &Path, part: Part) -> io::Result<u64> {
    let mut bytes = match part {
        Part::Other => allocated(&fs::symlink_metadata(data)?),
        _ => 0,
    };
    for entry in fs::read_dir(data)? {
        let entry = entry?;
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
        metadata => metadata?,
    };
    let mut bytes = allocated(&metadata);
    if metadata.is_dir() {
        let entries = match fs::read_dir(entry.path()) {
            Err(e) if gone(&e) => return Ok(bytes),
            entries => entries?,
        };
        for entry in entries {
            bytes += tree_bytes(&entry?)?;
        }
    }
    Ok(bytes)
}

/// The blocks a file is given, which is what a filesystem that does not compress spends.
fn allocated(metadata: &fs::Metadata) -> u64 {
    // `st_blocks` counts 512 bytes, whatever the filesystem's own block is.
    metadata.blocks() * 512
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let usage = Sampler::default().sample(data);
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
    fn a_part_rests_a_thousand_times_as_long_as_it_took() {
        let now = Instant::now();
        let held = |took| Measured {
            bytes: Some(1),
            at: now,
            unix_ns: 1,
            took,
        };
        let large = held(Duration::from_secs(3));
        assert!(!large.is_due(now + Duration::from_secs(2_999)));
        assert!(large.is_due(now + Duration::from_secs(3_000)));
        assert!(held(Duration::from_millis(20)).is_due(now + Duration::from_secs(20)));
    }

    /// What cannot be read is unknown, not nothing.
    #[test]
    fn a_store_that_cannot_be_read_has_no_figures() {
        let dir = tempfile::tempdir().unwrap();
        let usage = Sampler::default().sample(&dir.path().join("none"));
        assert_eq!(usage.index_bytes, None);
        assert_eq!(usage.other_bytes, None);
    }
}
