//! Keep anonymous segment descriptors until the daemon durably acknowledges them.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::Context;
use tonic::{Code, Status};
use ttx_api::v1::{CommitPrivateSegmentReply, CommitPrivateSegmentRequest};
use ttx_id::Id;
use ttx_log::{IndexWriter, Rotating, Writer};
use ttx_proxy::{Spool, control::Control};

use crate::{client, notify, shell::Wake};

const RETRY: Duration = Duration::from_millis(250);

/// Keep notification delivery off the keyboard and disk writer threads.
pub(crate) fn start_writer(segment: Rotating) -> io::Result<Spool> {
    let mut notices: Option<(Arc<AtomicBool>, SyncSender<()>)> = None;
    Spool::start_with_health(segment, move |failing| {
        if notices.is_none() {
            let (tx, rx) = mpsc::sync_channel(1);
            let status = Arc::new(AtomicBool::new(failing));
            let latest = Arc::clone(&status);
            let started = thread::Builder::new()
                .name("ttx-storage-notice".into())
                .spawn(move || {
                    let mut reported = failing;
                    notify::spool_health(reported);
                    while rx.recv().is_ok() {
                        let current = latest.load(Ordering::Acquire);
                        if current != reported {
                            notify::spool_health(current);
                            reported = current;
                        }
                    }
                });
            if started.is_ok() {
                notices = Some((status, tx));
            }
        }
        if let Some((status, tx)) = &notices {
            // One wake is enough even when the desktop worker is behind.
            status.store(failing, Ordering::Release);
            let _ = tx.try_send(());
        }
    })
}

/// Delivery of a live or closing owned recording.
pub(crate) enum Delivery {
    Named(Option<File>),
    Private(PrivateDelivery),
}

impl Delivery {
    /// Open the usual managed spool or an explicitly requested local spool.
    pub(crate) fn open(id: Id, root: &Path, named: bool) -> io::Result<(Rotating, Self)> {
        if named {
            let segment = Rotating::open(&root.join(id.to_string()))?;
            let root = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(root)
                .ok();
            return Ok((segment, Self::Named(root)));
        }
        fs::create_dir_all(root)?;
        let (segment, delivery) = PrivateDelivery::open(id, root)?;
        Ok((segment, Self::Private(delivery)))
    }

    /// Whether the first commit requires the recording's Control socket.
    pub(crate) fn needs_control(&self) -> bool {
        matches!(self, Self::Private(_))
    }

    /// Start the uploader after the proxy has forked its terminal child.
    pub(crate) fn start(&mut self) -> io::Result<()> {
        if let Self::Private(recording) = self {
            recording.start()?;
        }
        Ok(())
    }

    /// Seal the writer and finish sending after the terminal has closed.
    pub(crate) fn finish(
        self,
        spool: Spool,
        control: Option<&Control>,
        wake: &Wake,
    ) -> anyhow::Result<()> {
        let flushed = spool
            .finish_checked()
            .context("sync the final recording data");
        match self {
            Self::Named(root) => {
                if let Some(root) = root {
                    client::hand_off_spool(&root);
                }
                flushed
            }
            Self::Private(mut recording) => {
                let delivered = recording.finish(control, wake, flushed.is_ok());
                delivered.and(flushed)
            }
        }
    }
}

/// Anonymous files for one segment, tracked with paired durable offsets.
struct Segment {
    id: Id,
    data: File,
    index: File,
    flushed: (u64, u64),
    saved: (u64, u64),
}

/// The producer appends to the back. The uploader only retires the front.
#[derive(Default)]
struct Pending {
    segments: VecDeque<Segment>,
    closed: bool,
    writer_synced: bool,
    cancelled: bool,
    last_error: Option<String>,
}

impl Pending {
    /// Keep the newest lease for appends until rotation or shutdown seals it.
    fn retire_saved(&mut self) {
        while (self.closed || self.segments.len() > 1)
            && self.segments.front().is_some_and(|s| s.saved == s.flushed)
        {
            self.segments.pop_front();
        }
    }

    /// Request the oldest unsaved bytes, holding the file leases in the queue.
    fn request(&mut self, recording: Id) -> Option<CommitPrivateSegmentRequest> {
        self.retire_saved();
        let segment = self.segments.front().filter(|s| s.flushed != s.saved)?;
        Some(CommitPrivateSegmentRequest {
            recording: recording.to_bytes().into(),
            segment: segment.id.to_bytes().into(),
            segment_fd: Some(segment.data.as_raw_fd() as u32),
            index_fd: Some(segment.index.as_raw_fd() as u32),
            segment_bytes: segment.flushed.0,
            index_bytes: segment.flushed.1,
        })
    }

    /// Apply only a durable acknowledgement of the exact in-flight request.
    fn acknowledge(
        &mut self,
        request: &CommitPrivateSegmentRequest,
        reply: CommitPrivateSegmentReply,
    ) -> anyhow::Result<()> {
        let sealed = self.closed || self.segments.len() > 1;
        let segment = self
            .segments
            .front_mut()
            .context("missing private segment")?;
        if reply.expired {
            anyhow::ensure!(sealed, "daemon retired the active private segment");
            self.segments.pop_front();
            return Ok(());
        }
        let saved = (reply.segment_bytes, reply.index_bytes);
        anyhow::ensure!(
            (segment.saved.0..=request.segment_bytes).contains(&saved.0)
                && (segment.saved.1..=request.index_bytes).contains(&saved.1)
                && saved != segment.saved,
            "daemon returned an invalid private spool acknowledgement"
        );
        segment.saved = saved;
        Ok(())
    }
}

/// Shared writer state and wakeup for the uploader.
#[derive(Default)]
struct Outbox {
    pending: Mutex<Pending>,
    changed: Condvar,
}

impl Outbox {
    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cancel(&self) {
        self.pending().cancelled = true;
        self.changed.notify_one();
    }

    /// Run disk and network work on separate threads so a delayed daemon cannot stall the writer.
    fn upload(&self, id: Id) -> anyhow::Result<()> {
        let mut bound = false;
        // Reuse one Tokio runtime and one lazy-reconnecting HTTP/2 Unix socket channel
        // across all uploads instead of building a fresh runtime + handshake every 50ms.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut client = rt.block_on(async { client::connect_lazy() })?;
        loop {
            let mut pending = self.pending();
            let request = loop {
                if pending.cancelled {
                    anyhow::bail!("private recording {id} stopped before delivery");
                }
                if let Some(request) = pending.request(id) {
                    break Some(request);
                }
                if pending.closed {
                    if pending.writer_synced && bound {
                        break None;
                    }
                    return Ok(());
                }
                pending = self
                    .changed
                    .wait(pending)
                    .unwrap_or_else(PoisonError::into_inner);
            };
            drop(pending);
            let began = std::time::Instant::now();
            let result: anyhow::Result<
                Option<(
                    CommitPrivateSegmentRequest,
                    ttx_api::v1::CommitPrivateSegmentReply,
                )>,
            > = rt.block_on(async {
                if let Some(request) = request {
                    let req = request.clone();
                    let reply = tokio::time::timeout(RETRY, client.commit_private_segment(req))
                        .await??
                        .into_inner();
                    Ok(Some((request, reply)))
                } else {
                    tokio::time::timeout(
                        RETRY,
                        client.finish_private_recording(
                            ttx_api::v1::FinishPrivateRecordingRequest {
                                recording: id.to_bytes().into(),
                            },
                        ),
                    )
                    .await??;
                    Ok(None)
                }
            });
            match result {
                Ok(None) => return Ok(()),
                Ok(Some((request, reply))) => {
                    let mut pending = self.pending();
                    pending.acknowledge(&request, reply)?;
                    bound = true;
                    pending.last_error = None;
                    drop(pending);
                    // The spool now syncs many times a second while a terminal speaks. Rest
                    // ten times what a commit took, so a chatty terminal asks a tenth of
                    // the daemon's time at most; what was synced meanwhile goes as one.
                    thread::sleep((began.elapsed() * 10).min(RETRY));
                }
                Err(error) if permanently_refused(&error) => return Err(error),
                Err(error) => {
                    self.pending().last_error = Some(format!("{error:#}"));
                    thread::sleep(RETRY);
                }
            }
        }
    }
}

/// The binary owns the transport and the terminal owns the recording's lifetime.
pub(crate) struct PrivateDelivery {
    id: Id,
    outbox: Arc<Outbox>,
    uploader: Option<JoinHandle<anyhow::Result<()>>>,
}

impl PrivateDelivery {
    fn open(id: Id, root: &Path) -> io::Result<(Rotating, Self)> {
        let limit = pending_limit()?;
        let outbox = Arc::new(Outbox::default());
        let register = Arc::clone(&outbox);
        let root = root.to_owned();
        let mut segment = Rotating::open_with(None, move |id| {
            {
                let mut pending = register.pending();
                pending.retire_saved();
                if pending.segments.len() >= limit {
                    return Err(io::Error::other("private spool descriptors exhausted"));
                }
            }
            let file = || {
                OpenOptions::new()
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
                    .open(&root)
            };
            let (data, index) = (file()?, file()?);
            let writer = Writer::from_file(data.try_clone()?, id)?;
            let seek = IndexWriter::from_file(index.try_clone()?)?;
            register.pending().segments.push_back(Segment {
                id,
                data,
                index,
                flushed: (0, 0),
                saved: (0, 0),
            });
            register.changed.notify_one();
            Ok((writer, seek))
        })?;
        let report = Arc::clone(&outbox);
        segment.on_sync(move |id, data, index| {
            if let Some(segment) = report.pending().segments.back_mut().filter(|s| s.id == id) {
                segment.flushed = (data, index);
            }
            report.changed.notify_one();
        });
        Ok((
            segment,
            Self {
                id,
                outbox,
                uploader: None,
            },
        ))
    }

    fn start(&mut self) -> io::Result<()> {
        let id = self.id;
        let outbox = Arc::clone(&self.outbox);
        self.uploader = Some(
            thread::Builder::new()
                .name("ttx-upload".into())
                .spawn(move || outbox.upload(id))?,
        );
        Ok(())
    }

    fn finish(
        &mut self,
        control: Option<&Control>,
        wake: &Wake,
        writer_synced: bool,
    ) -> anyhow::Result<()> {
        {
            let mut pending = self.outbox.pending();
            pending.closed = true;
            pending.writer_synced = writer_synced;
        }
        self.outbox.changed.notify_one();
        let uploader = self
            .uploader
            .take()
            .context("private uploader did not start")?;
        let start = Instant::now();
        let mut warned = false;
        while !uploader.is_finished() {
            if let Some(control) = control {
                control.serve(|_, _| false);
            }
            if wake.take().interrupted && warned {
                self.outbox.cancel();
                break;
            }
            if !warned && start.elapsed() >= Duration::from_secs(1) {
                let reason = self.outbox.pending().last_error.clone();
                let _ = writeln!(
                    io::stderr().lock(),
                    "ttx: waiting to save private recording {} ({}); Ctrl-C discards uncommitted bytes",
                    self.id,
                    reason.as_deref().unwrap_or("upload in progress"),
                );
                warned = true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        uploader
            .join()
            .map_err(|_| anyhow::anyhow!("private spool uploader failed"))?
            .with_context(|| format!("private recording {} did not confirm completion", self.id))
    }
}

impl Drop for PrivateDelivery {
    fn drop(&mut self) {
        self.outbox.cancel();
    }
}

/// Keep descriptor headroom for Control, rotation and a fresh daemon connection.
fn pending_limit() -> io::Result<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit points to a writable rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The submission queue alone admits sixteen connections. Allow room
    // for its verification workers, live observers, PTYs and runtimes.
    let used = fs::read_dir("/proc/self/fd")?.count() + 64;
    let available = usize::try_from(limit.rlim_cur)
        .unwrap_or(usize::MAX)
        .saturating_sub(used)
        / 2;
    if available < 2 {
        return Err(io::Error::other("too few descriptors for private spool"));
    }
    Ok(available)
}

/// Fail closed when the peer rejects the descriptor protocol.
fn permanently_refused(error: &anyhow::Error) -> bool {
    error.downcast_ref::<Status>().is_some_and(|status| {
        matches!(
            status.code(),
            Code::InvalidArgument
                | Code::PermissionDenied
                | Code::Unimplemented
                | Code::FailedPrecondition
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivery_keeps_the_oldest_files_until_both_prefixes_are_acknowledged() {
        let mut pending = Pending::default();
        let recording = Id::from_u128(9);
        for n in [1, 2] {
            pending.segments.push_back(Segment {
                id: Id::from_u128(n),
                data: tempfile::tempfile().expect("segment"),
                index: tempfile::tempfile().expect("index"),
                flushed: (32, 8),
                saved: (0, 0),
            });
        }
        let first = pending.request(recording).expect("first segment");
        let first_id = Id::from_u128(1).to_bytes();
        assert_eq!(first.segment, first_id);
        let ack = |data, index| CommitPrivateSegmentReply {
            segment_bytes: data,
            index_bytes: index,
            expired: false,
        };
        pending
            .acknowledge(&first, ack(32, 0))
            .expect("partial reply");
        let retry = pending.request(recording).expect("index still outstanding");
        assert_eq!(retry, first);
        pending.acknowledge(&retry, ack(32, 8)).expect("full reply");
        let second = pending.request(recording).expect("successor");
        assert_eq!(second.segment, Id::from_u128(2).to_bytes());
        pending
            .acknowledge(&second, ack(32, 8))
            .expect("full reply");
        assert!(pending.request(recording).is_none());
        assert_eq!(pending.segments.len(), 1, "keep the active pair to append");
        pending.closed = true;
        assert!(pending.request(recording).is_none());
        assert!(pending.segments.is_empty());
    }
}
