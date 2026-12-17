//! The owned recording's spool: frames go to a writer thread through a
//! bounded queue so the proxy never blocks on the disk. A full queue or a
//! failed write costs frames, never keystrokes, and the loss is recorded as
//! a gap frame once writing works again (DELIVERABLES, recovery matrix:
//! disk full).

use std::io;
use std::mem::take;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Rotating;

const QUEUE: usize = 4096;
const SYNC_EVERY: Duration = Duration::from_secs(1);
/// How soon frames waiting in the buffer are synced, so the daemon (which
/// takes only what is on disk) hears of a command while it is still new. A
/// slow disk waits ten times its last sync instead, never past [`SYNC_EVERY`].
const SYNC_SOON: Duration = Duration::from_millis(50);

pub struct Spool {
    tx: Option<SyncSender<(u64, v1::Frame)>>,

    /// Total refusals, sampled at enqueue so a gap follows the frames ahead of it.
    refused: Arc<AtomicU64>,

    /// The last write failed (a full disk): the proxy tells the human.
    failing: Arc<AtomicBool>,

    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Spool {
    /// A spool that keeps nothing (a private session).
    pub fn discard() -> Spool {
        Spool {
            tx: None,
            refused: Arc::new(AtomicU64::new(0)),
            failing: Arc::default(),
            thread: None,
        }
    }

    /// Whether the spool cannot be written now.
    pub fn failing(&self) -> bool {
        self.failing.load(Ordering::Relaxed)
    }

    /// Start the writer on an open segment.
    pub fn start(segment: Rotating) -> std::io::Result<Spool> {
        Self::start_with_health(segment, |_| {})
    }

    /// Start the writer and report storage failure or recovery on its thread.
    /// The callback must return promptly. Recovery follows a successful sync.
    pub fn start_with_health(
        segment: Rotating,
        on_change: impl FnMut(bool) + Send + 'static,
    ) -> io::Result<Spool> {
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let refused = Arc::new(AtomicU64::new(0));
        let failing: Arc<AtomicBool> = Arc::default();
        let thread = {
            let (refused, failing) = (Arc::clone(&refused), Arc::clone(&failing));
            std::thread::Builder::new()
                .name("ttx-spool".into())
                .spawn(move || write(segment, &rx, &refused, &failing, on_change))?
        };
        Ok(Spool {
            tx: Some(tx),
            refused,
            failing,
            thread: Some(thread),
        })
    }

    /// Queue a frame; never blocks.
    pub fn record(&self, frame: v1::Frame) {
        let Some(tx) = &self.tx else { return };
        let before = self.refused.load(Ordering::Relaxed);
        if tx.try_send((before, frame)).is_err() {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Write out what is queued and stop the writer.
    pub fn finish(mut self) {
        let _ = self.stop();
    }

    /// Write out the queue and report if the final data or gap could not be synced.
    pub fn finish_checked(mut self) -> io::Result<()> {
        self.stop()
    }

    fn stop(&mut self) -> io::Result<()> {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            return t
                .join()
                .map_err(|_| io::Error::other("spool writer panicked"))?;
        }
        Ok(())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn write(
    mut segment: Rotating,
    rx: &mpsc::Receiver<(u64, v1::Frame)>,
    refused: &AtomicU64,
    failing: &AtomicBool,
    mut on_change: impl FnMut(bool),
) -> io::Result<()> {
    let mut set_failing = |state| {
        if failing.swap(state, Ordering::Relaxed) != state {
            on_change(state);
        }
    };
    let mut last = None;
    let mut at = None;
    let mut pending_at = None;
    // A write may be in the buffer, including a gap for previously lost frames.
    // After a failure, conservatively report everything not yet confirmed.
    let mut pending = 0u64;
    let mut failed = 0u64;
    let mut reported = 0u64;
    let mut synced = Instant::now();
    let mut cost = Duration::ZERO;
    let mut scratch = Vec::new();
    loop {
        // Sync on a deadline, busy or idle; sooner while frames wait.
        let every = if pending == 0 {
            SYNC_EVERY
        } else {
            SYNC_SOON.max(cost * 10).min(SYNC_EVERY)
        };
        let wait = every.saturating_sub(synced.elapsed());

        // On timeout only this earlier count is safe: another burst may already be queued.
        let before_wait = refused.load(Ordering::Relaxed);
        let received = rx.recv_timeout(wait);
        // Written means on disk: only a sync that succeeds with nothing
        // owed says the recording works again (appends are buffered).
        let closing = matches!(received, Err(RecvTimeoutError::Disconnected));
        if closing || synced.elapsed() >= every {
            let began = Instant::now();
            let done = segment.sync();
            cost = began.elapsed();
            if done.is_ok() {
                if pending != 0 {
                    set_failing(failed != 0);
                }
                pending = 0;
                last = pending_at.take().or(last);
            } else {
                failed += take(&mut pending);
                pending_at = None;
                set_failing(true);
            }
            synced = Instant::now();
        }
        // A tick also retries the gap while the terminal is idle.
        let (total, frame) = match received {
            Ok((total, frame)) => (total, Some(frame)),
            Err(RecvTimeoutError::Timeout) => (before_wait, None),
            Err(RecvTimeoutError::Disconnected) => (refused.load(Ordering::Relaxed), None),
        };
        at = frame.as_ref().and_then(|f| f.time).or(at);
        let backlog = total.saturating_sub(reported);
        reported += backlog;
        let owed = [
            (backlog, "spool backlog"),
            (take(&mut failed), "storage unavailable (possible loss)"),
        ];
        for (dropped, reason) in owed {
            if dropped == 0 {
                continue;
            }
            let gap = v1::Frame {
                time: at,
                body: Some(Body::Gap(v1::Gap {
                    dropped,
                    last,
                    reason: reason.into(),
                    ..Default::default()
                })),
            };
            if append(&mut segment, &gap, &mut scratch).is_ok() {
                pending += dropped;
            } else {
                failed += take(&mut pending) + dropped;
                pending_at = None;
            }
        }
        if let Some(frame) = frame {
            if append(&mut segment, &frame, &mut scratch).is_ok() {
                pending += 1;
                pending_at = frame.time.or(pending_at);
            } else {
                failed += take(&mut pending) + 1;
                pending_at = None;
            }
        }
        if failed > 0 {
            set_failing(true);
        }
        if closing {
            if let Err(error) = segment.sync() {
                set_failing(true);
                return Err(error);
            }
            if failed > 0 {
                return Err(io::Error::other("could not write the final spool gap"));
            }
            if pending != 0 {
                set_failing(false);
            }
            return Ok(());
        }
    }
}

fn append(segment: &mut Rotating, frame: &v1::Frame, scratch: &mut Vec<u8>) -> std::io::Result<()> {
    let key = frame.time.map(|t| t.unix_ns / 1_000_000);
    ttx_frame::encode_into(frame, scratch);
    segment.append(key, scratch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::path::Path;
    use ttx_log::{IndexWriter, Reader, Writer};

    fn read(dir: &Path) -> Vec<v1::Frame> {
        let mut segs: Vec<_> = std::fs::read_dir(dir)
            .expect("dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|e| e == "seg"))
            .collect();
        segs.sort();
        segs.iter()
            .flat_map(|p| Reader::open(p).expect("open"))
            .map(|f| ttx_frame::decode(&f.expect("frame")).expect("decode"))
            .collect()
    }

    fn output(n: u64) -> v1::Frame {
        v1::Frame {
            time: Some(v1::Time {
                mono_ns: n,
                unix_ns: n,
            }),
            body: Some(Body::Output(v1::Output {
                data: vec![b'x'],
                ..v1::Output::default()
            })),
        }
    }

    #[test]
    fn the_spool_commits_a_storage_gap_without_more_terminal_output() {
        let dir = tempfile::tempdir().expect("spool directory");
        let path = dir.path().to_owned();
        let space = Arc::new(AtomicBool::new(false));
        let writable = Arc::clone(&space);
        let mut first = true;
        let segment = Rotating::open_with(None, move |id| {
            let index = path.join(format!("{id}.idx"));
            if take(&mut first) {
                // SAFETY: a static C string and memfd creation flags.
                let fd = unsafe {
                    libc::memfd_create(
                        c"ttx-spool-test".as_ptr(),
                        libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC,
                    )
                };
                assert!(fd >= 0);
                // SAFETY: fd is a new open file, owned here.
                let sealed = unsafe { File::from_raw_fd(fd) };
                let writer = Writer::from_file(sealed.try_clone()?, id)?;
                // The next sync cannot grow this file past its header.
                // SAFETY: a valid memfd that supports sealing.
                assert_eq!(
                    unsafe {
                        libc::fcntl(sealed.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_GROW)
                    },
                    0
                );
                return Ok((writer, IndexWriter::create(&index)?));
            }
            if !writable.load(Ordering::Relaxed) {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            Ok((
                Writer::create(&path.join(format!("{id}.seg")), id)?,
                IndexWriter::create(&index)?,
            ))
        })
        .expect("open");
        let (tx, rx) = mpsc::sync_channel(2);
        let spool = Spool::start_with_health(segment, move |failing| {
            let _ = tx.try_send(failing);
        })
        .expect("start");
        spool.record(output(1));
        assert!(rx.recv_timeout(Duration::from_secs(5)).expect("failure"));
        space.store(true, Ordering::Relaxed);
        assert!(
            !rx.recv_timeout(Duration::from_secs(5))
                .expect("idle recovery")
        );
        assert!(
            read(dir.path())
                .iter()
                .any(|frame| { matches!(&frame.body, Some(Body::Gap(gap)) if gap.dropped == 1) })
        );
        spool.finish_checked().expect("finish");
    }

    #[test]
    fn frames_arrive_in_order_after_finish() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = Spool::start(Rotating::open(dir.path()).expect("open")).expect("start");
        for n in 1..=100 {
            spool.record(output(n));
        }
        spool.finish();
        let got = read(dir.path());
        assert_eq!(got.len(), 100);
        let times: Vec<u64> = got
            .iter()
            .filter_map(|f| f.time.map(|t| t.mono_ns))
            .collect();
        assert!(times.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn a_backlog_gap_follows_every_frame_already_queued() {
        use std::sync::Barrier;

        let dir = tempfile::tempdir().expect("spool directory");
        let mut segment = Rotating::open(dir.path()).expect("open");
        segment.sync().expect("write header");

        // Stop the first write until the next QUEUE frames and three refusals are in.
        let gate = Arc::new(Barrier::new(2));
        let writer = Arc::clone(&gate);
        let first = AtomicBool::new(true);
        segment.set_gate(Arc::new(move || {
            if first.swap(false, Ordering::Relaxed) {
                writer.wait();
                writer.wait();
            }
            Ok(())
        }));
        let spool = Spool::start(segment).expect("start");
        spool.record(output(0));
        gate.wait();
        for n in 1..=QUEUE + 3 {
            spool.record(output(n as u64));
        }
        gate.wait();
        spool.finish_checked().expect("finish");
        let got = read(dir.path());
        assert_eq!(got.len(), QUEUE + 2);
        assert!(matches!(&got[QUEUE + 1].body, Some(Body::Gap(g)) if g.dropped == 3));
    }

    #[test]
    fn refused_frames_become_a_gap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let spool = Spool::start(Rotating::open(dir.path()).expect("open")).expect("start");
        spool.refused.fetch_add(7, Ordering::Relaxed);
        spool.record(output(5));
        spool.finish();
        let got = read(dir.path());
        let Some(Body::Gap(g)) = &got[0].body else {
            panic!("expected a gap first, got {:?}", got[0]);
        };
        assert_eq!((g.dropped, g.reason.as_str()), (7, "spool backlog"));
        assert!(matches!(got[1].body, Some(Body::Output(_))));
    }
}
