//! One-shot: take the argument records an earlier build wrote out of the host log (DISCOVERY
//! decision 32). The host log is never expired and carries no user-authored text; those
//! records lack the launcher identity a run needs, so they are removed, not moved.
//!
//! Run as root with the daemon stopped: `strip_args <data dir>` counts, `--apply` rewrites.
//! Each host segment that holds any is rewritten without them beside itself, checked, and
//! renamed over the original with its seek index; a marker at its end says how many went.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::{IndexWriter, ReadError, Reader, Writer};

/// The spacing of seek checkpoints the daemon's own writer keeps.
const CHECKPOINT_STRIDE: u64 = 1 << 20;

/// A segment's readable frames. A tail the writer never finished ends it, as it does for every
/// reader; a frame that fails its checksum or cannot be read is an error, and the segment is
/// then left as it is: what follows such a frame is not this tool's to drop.
fn frames(seg: &Path) -> io::Result<(ttx_id::Id, Vec<Vec<u8>>)> {
    let wrong = |e: ReadError| io::Error::other(format!("{}: {e}", seg.display()));
    let reader = Reader::open(seg).map_err(wrong)?;
    let stream = reader.stream();
    let mut out = Vec::new();
    for payload in reader {
        match payload {
            Ok(payload) => out.push(payload),
            Err(ReadError::Truncated { .. }) => break,
            Err(e) => return Err(wrong(e)),
        }
    }
    Ok((stream, out))
}

fn is_args(payload: &[u8]) -> bool {
    matches!(
        ttx_frame::decode(payload).ok().and_then(|f| f.body),
        Some(Body::Args(_))
    )
}

/// How many frames a segment holds, and how many of them are argument records.
fn count(seg: &Path) -> io::Result<(u64, u64)> {
    let (_, all) = frames(seg)?;
    let args = all.iter().filter(|p| is_args(p)).count();
    Ok((all.len() as u64, args as u64))
}

/// Rewrite `seg` without its argument records. Returns how many were removed.
fn strip(seg: &Path) -> io::Result<u64> {
    let (stream, all) = frames(seg)?;
    let args = all.iter().filter(|p| is_args(p)).count() as u64;
    if args == 0 {
        return Ok(0);
    }
    let kept = all.len() as u64 - args;
    let (new, new_idx) = (
        seg.with_extension("seg.strip"),
        seg.with_extension("idx.strip"),
    );
    for stale in [&new, &new_idx] {
        match fs::remove_file(stale) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    let mut writer = Writer::create(&new, stream)?;
    let mut index = IndexWriter::create(&new_idx)?;
    let (mut checkpoint, mut last_key, mut last_time) = (0u64, 0u64, None);
    let mut put = |writer: &mut Writer, frame: &v1::Frame, payload: &[u8]| -> io::Result<()> {
        let position = writer.position();
        if let Some(time) = frame.time
            && (checkpoint == 0 || position - checkpoint >= CHECKPOINT_STRIDE)
        {
            last_key = last_key.max(time.unix_ns / 1_000_000);
            index.push(last_key, position)?;
            checkpoint = position;
        }
        writer.append(payload)
    };
    for payload in all.iter().filter(|p| !is_args(p)) {
        // A frame this build cannot decode is kept as it is.
        let frame = ttx_frame::decode(payload).unwrap_or_default();
        last_time = frame.time.or(last_time);
        put(&mut writer, &frame, payload)?;
    }
    // A marker with no time would void the daemon's replay of this boot: with nothing kept to
    // date it by, the segment goes without one.
    let marked = u64::from(last_time.is_some());
    if marked == 1 {
        let marker = v1::Frame {
            time: last_time,
            body: Some(Body::Marker(v1::Marker {
                kind: "arguments-stripped".into(),
                reason: format!("{args} argument records removed from this segment"),
                ..Default::default()
            })),
        };
        put(&mut writer, &marker, &ttx_frame::encode(&marker))?;
    }
    writer.sync()?;
    index.sync()?;
    drop((writer, index));
    // The copy holds every other frame, and the marker, before it takes the original's place.
    if count(&new)? != (kept + marked, 0) {
        return Err(io::Error::other(format!(
            "{}: the copy does not check",
            seg.display()
        )));
    }
    let mode = fs::metadata(seg)?.permissions();
    fs::set_permissions(&new, mode.clone())?;
    fs::set_permissions(&new_idx, mode)?;
    fs::rename(&new, seg)?;
    fs::rename(&new_idx, seg.with_extension("idx"))?;
    if let Some(dir) = seg.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(args)
}

/// Every host segment under `data`, oldest first.
fn host_segments(data: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut dirs = vec![data.join("host")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "seg") {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(data) = args.next() else {
        eprintln!("usage: strip_args <data dir> [--apply]");
        std::process::exit(2);
    };
    let apply = args.next().as_deref() == Some("--apply");
    let (mut removed, mut touched, mut skipped) = (0, 0, 0);
    for seg in host_segments(Path::new(&data)) {
        // A segment that cannot be read through is left alone and named; the rest go on.
        let result = if apply {
            strip(&seg)
        } else {
            count(&seg).map(|(_, args)| args)
        };
        match result {
            Ok(0) => {}
            Ok(n) => {
                touched += 1;
                removed += n;
            }
            Err(error) => {
                skipped += 1;
                eprintln!("left as it is: {error}");
            }
        }
    }
    let verb = if apply { "removed" } else { "found" };
    println!(
        "{verb} {removed} argument records in {touched} host segments; {skipped} segments unreadable and left alone"
    );
    if skipped != 0 {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_id::Id;

    #[test]
    fn a_segment_loses_its_argument_records_and_keeps_the_rest_in_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let boot = dir.path().join("host/boot");
        fs::create_dir_all(&boot).expect("host");
        let seg = boot.join(format!("{}.seg", Id::now()));
        let stream = Id::now();
        let mut writer = Writer::create(&seg, stream).expect("segment");
        let exec = |pid| v1::Frame {
            time: Some(v1::Time {
                mono_ns: 1,
                unix_ns: u64::from(pid) * 1_000_000,
            }),
            body: Some(Body::Exec(v1::Exec {
                process: Some(v1::Process {
                    pid,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        };
        let args = v1::Frame {
            time: None,
            body: Some(Body::Args(v1::Args {
                argv: vec!["secret".into()],
                ..Default::default()
            })),
        };
        for frame in [exec(1), args.clone(), exec(2), args] {
            writer.append(&ttx_frame::encode(&frame)).expect("append");
        }
        writer.sync().expect("sync");
        drop(writer);
        let untouched = boot.join(format!("{}.seg", Id::now()));
        let mut plain = Writer::create(&untouched, stream).expect("segment");
        plain.append(&ttx_frame::encode(&exec(3))).expect("append");
        plain.sync().expect("sync");
        drop(plain);
        let before = fs::read(&untouched).expect("read");

        assert_eq!(count(&seg).expect("count"), (4, 2));
        assert_eq!(host_segments(dir.path()).len(), 2);
        assert_eq!(strip(&seg).expect("strip"), 2);
        assert_eq!(strip(&untouched).expect("strip"), 0);
        assert_eq!(
            fs::read(&untouched).expect("read"),
            before,
            "a segment with none is left alone"
        );

        let reader = Reader::open(&seg).expect("open");
        assert_eq!(reader.stream(), stream);
        let kept: Vec<v1::Frame> = reader
            .map(|p| ttx_frame::decode(&p.expect("frame")).expect("decode"))
            .collect();
        let pids: Vec<u32> = kept
            .iter()
            .filter_map(|f| match &f.body {
                Some(Body::Exec(e)) => e.process.as_ref().map(|p| p.pid),
                _ => None,
            })
            .collect();
        assert_eq!(pids, [1, 2]);
        let Some(Body::Marker(marker)) = &kept[2].body else {
            panic!("marker")
        };
        assert_eq!(
            (marker.kind.as_str(), marker.reason.as_str()),
            (
                "arguments-stripped",
                "2 argument records removed from this segment"
            )
        );
        assert!(
            !fs::read(&seg)
                .expect("read")
                .windows(6)
                .any(|w| w == b"secret")
        );
        assert!(
            ttx_log::Index::open(&seg.with_extension("idx"))
                .expect("index")
                .len()
                >= 1
        );
        assert!(
            !seg.with_extension("seg.strip").exists() && !seg.with_extension("idx.strip").exists()
        );
    }
    #[test]
    fn a_damaged_segment_is_left_as_it_is_and_a_torn_tail_is_not_damage() {
        let dir = tempfile::tempdir().expect("tempdir");
        let args = v1::Frame {
            time: None,
            body: Some(Body::Args(v1::Args {
                argv: vec!["x".into()],
                ..Default::default()
            })),
        };
        let exec = v1::Frame {
            time: Some(v1::Time {
                mono_ns: 1,
                unix_ns: 5_000_000,
            }),
            body: Some(Body::Exec(v1::Exec::default())),
        };
        let write = |name: &str| {
            let seg = dir.path().join(name);
            let mut writer = Writer::create(&seg, Id::now()).expect("segment");
            for frame in [&exec, &args, &exec, &exec] {
                writer.append(&ttx_frame::encode(frame)).expect("append");
            }
            writer.sync().expect("sync");
            seg
        };
        // A byte in the middle flipped: a frame fails its checksum, with frames after it.
        let damaged = write("damaged.seg");
        let mut bytes = fs::read(&damaged).expect("read");
        let at = bytes.len() / 2;
        bytes[at] ^= 0xff;
        fs::write(&damaged, &bytes).expect("write");
        assert!(count(&damaged).is_err() && strip(&damaged).is_err());
        assert_eq!(fs::read(&damaged).expect("read"), bytes, "untouched");
        assert!(!damaged.with_extension("seg.strip").exists());
        // The last frame cut short, as a kill leaves it: read up to there, and stripped.
        let torn = write("torn.seg");
        let whole = fs::read(&torn).expect("read");
        fs::write(&torn, &whole[..whole.len() - 3]).expect("write");
        assert_eq!(count(&torn).expect("count"), (3, 1));
        assert_eq!(strip(&torn).expect("strip"), 1);
        assert_eq!(
            count(&torn).expect("count"),
            (3, 0),
            "two execs and the marker"
        );
    }
}
