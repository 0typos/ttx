//! Requested, single-worker maintenance, never on the capture thread. The retention
//! thread compacts finished packs by itself (P106), and leaves off while a request runs.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::SystemTime;

use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::Status;
use ttx_api::v1::{CompactProgress, CompactStoreRequest};
use ttx_log::packs::{DIR, Rewrite};
use ttx_log::tombstone::no_links;

use super::{Tracking, mark};
use crate::delete::Deleter;
use crate::retention_policy::{PACK_IDLE, filesystem_bytes};

static WORKER: Semaphore = Semaphore::const_new(1);
/// Whether a request is compacting or previewing now.
pub(crate) fn requested() -> bool {
    WORKER.available_permits() == 0
}

type Progress = Result<CompactProgress, Status>;

fn owner(uid: u32, requested: Option<u32>) -> Result<u32, Status> {
    let selected = requested.unwrap_or(uid);
    if uid != 0 && selected != uid {
        return Err(Status::permission_denied(
            "only root can compact another user's output",
        ));
    }
    Ok(selected)
}

/// Use a dedicated thread so lowering priority never affects a pooled worker.
pub(super) fn start(
    tracking: &Tracking,
    uid: u32,
    request: CompactStoreRequest,
) -> Result<ReceiverStream<Progress>, Status> {
    let owner_uid = owner(uid, request.owner_uid)?;
    let permit = WORKER
        .try_acquire()
        .map_err(|_| Status::resource_exhausted("another compaction or preview is running"))?;
    let deleter = Arc::clone(&tracking.deleter);
    let audit = tracking.audit.clone();
    let (tx, rx) = mpsc::channel(2);
    thread::Builder::new()
        .name("ttx-compact".into())
        .spawn(move || {
            let _permit = permit;

            // SAFETY: nice has no pointer arguments and affects only this Linux thread.
            unsafe {
                libc::nice(10);
            }
            let mut report = CompactProgress {
                owner_uid,
                ..Default::default()
            };
            let result = walk(&deleter, request, &mut report, &tx);
            if request.apply {
                mark(
                    &audit,
                    "store-compact",
                    uid,
                    format!(
                        "owner {owner_uid} restore={} changed={} deferred={} failed={} done={}",
                        request.restore,
                        report.changed,
                        report.deferred,
                        report.failed,
                        report.done
                    ),
                );
            }
            let _ = tx.try_send(
                result
                    .map(|()| report)
                    .map_err(|e| Status::internal(format!("compact output: {e}"))),
            );
        })
        .map_err(|e| Status::internal(format!("start compaction: {e}")))?;
    Ok(ReceiverStream::new(rx))
}

/// Stream totals without retaining the directory listing or holding a writer lock.
fn walk(
    deleter: &Deleter,
    request: CompactStoreRequest,
    report: &mut CompactProgress,
    tx: &mpsc::Sender<Progress>,
) -> io::Result<()> {
    let data = deleter.data_dir();
    let dir = data.join(DIR).join(report.owner_uid.to_string());
    if !no_links(data, &dir) {
        return Err(io::Error::other("linked pack directory"));
    }
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            report.done = true;
            return Ok(());
        }
        other => other?,
    };
    let now = SystemTime::now();
    for entry in entries {
        if tx.is_closed() {
            return Ok(());
        }
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if ttx_log::packs::hour(name).is_none() {
            continue;
        }
        report.checked += 1;
        match one(deleter, &path, request, now, report) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::FileTooLarge
                ) =>
            {
                report.deferred += 1;
                report.last_error = format!("{name}: {e}");
            }
            Err(e) => {
                report.failed += 1;
                report.last_error = format!("{name}: {e}");
            }
        }

        // Reports are cumulative. Reserve the final slot for completion
        // even when a stalled reader never drains an earlier snapshot.
        if tx.capacity() > 1 {
            let _ = tx.try_send(Ok(report.clone()));
        }
        thread::yield_now();
    }
    report.done = true;
    Ok(())
}

/// Prepare without blocking deletions or capture. Recheck identity and generation
/// inside the same critical section as packing, deletion and eviction.
fn one(
    deleter: &Deleter,
    path: &Path,
    request: CompactStoreRequest,
    now: SystemTime,
    report: &mut CompactProgress,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || !no_links(deleter.data_dir(), path) {
        return Err(io::Error::other("not a regular output pack"));
    }
    if !request.restore && now.duration_since(meta.modified()?).unwrap_or_default() < PACK_IDLE {
        return Ok(());
    }
    let Some(candidate) = Rewrite::prepare(path, request.apply, request.restore)? else {
        return Ok(());
    };
    let (before, mut after) = candidate.sizes();
    let reserve = before + (256 << 20);
    let required = reserve + after;
    // A downgrade consumes space as it goes. Include previous expansion
    // in the preview, while checking actual available space at every commit.
    let growth = report.after_bytes.saturating_sub(report.before_bytes);
    report.workspace_bytes = report.workspace_bytes.max(required.saturating_add(growth));
    if request.apply {
        let Some((free, _)) = filesystem_bytes(path.parent().expect("pack directory"))
            .filter(|(free, _)| *free >= required)
        else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "insufficient free space for journal and capture reserve",
            ));
        };
        candidate.limit_restore(free - reserve)?;
        let _guard = deleter
            .mirror
            .try_lock()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "store busy"))?;
        if !no_links(deleter.data_dir(), path) {
            return Err(io::Error::other("linked output pack"));
        }
        after = candidate.commit()?;
    }
    report.changed += 1;
    report.before_bytes += before;
    report.after_bytes += after;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_log::{packs, piped};

    #[test]
    fn owner_scope_does_not_expand_for_root_or_accept_a_user_override() {
        assert_eq!(owner(1000, None).unwrap(), 1000);
        assert_eq!(owner(0, None).unwrap(), 0);
        assert_eq!(owner(0, Some(1000)).unwrap(), 1000);
        assert_eq!(
            owner(1000, Some(1001)).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn preview_apply_and_restore_touch_only_one_owners_idle_packs() {
        let root = tempfile::tempdir().unwrap();
        let deleter = Deleter::new(root.path().to_owned());
        let output = piped::Record {
            ts_unix_ns: 1,
            offset: 0,
            kind: piped::Kind::Data,
            data: vec![1; 96 * 1024],
        }
        .encode();
        let seed = |uid: u32, hour: u64, idle: bool| {
            let run = root
                .path()
                .join("runs")
                .join(uid.to_string())
                .join(ttx_id::Id::from_parts(hour * 3_600_000, 1).to_string());
            let (path, id) = packs::place(&run).unwrap();
            packs::insert(&packs::writer(&path).unwrap(), &id, 1, 0, 1, &output).unwrap();
            if idle {
                fs::File::open(&path)
                    .unwrap()
                    .set_modified(SystemTime::UNIX_EPOCH)
                    .unwrap();
            }
            path
        };
        let old = seed(1000, 1, true);
        let recent = seed(1000, 2, false);
        let other = seed(1001, 1, true);
        let original = fs::read(&old).unwrap();
        let size = |path: &Path| fs::metadata(path).unwrap().len();
        let run = |apply: bool, restore: bool| {
            let (tx, _rx) = mpsc::channel(2);
            let mut p = CompactProgress {
                owner_uid: 1000,
                ..Default::default()
            };
            walk(
                &deleter,
                CompactStoreRequest {
                    apply,
                    restore,
                    owner_uid: None,
                },
                &mut p,
                &tx,
            )
            .unwrap();
            assert!(p.done && p.checked == 2 && p.failed == 0, "{p:?}");
            p
        };
        let (tx, rx) = mpsc::channel(2);
        drop(rx);
        let mut canceled = CompactProgress {
            owner_uid: 1000,
            ..Default::default()
        };
        walk(
            &deleter,
            CompactStoreRequest {
                apply: true,
                ..Default::default()
            },
            &mut canceled,
            &tx,
        )
        .unwrap();
        assert!(!canceled.done);
        assert_eq!(canceled.checked, 0);
        let preview = run(false, false);
        assert_eq!(preview.changed, 1);
        assert_eq!(fs::read(&old).unwrap(), original);
        let lock = deleter.mirror.lock().unwrap();
        assert_eq!(run(true, false).deferred, 1);
        drop(lock);
        let applied = run(true, false);
        assert_eq!(applied, preview);
        assert_eq!(size(&old), preview.after_bytes);
        assert_eq!(size(&other), preview.before_bytes);
        assert_eq!(size(&recent), preview.before_bytes);
        assert_eq!(run(true, true).changed, 1);
        assert_eq!(size(&old), preview.before_bytes);
    }
}
