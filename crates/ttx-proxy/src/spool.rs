//! The owned recording's spool: frames go to a writer thread through a
//! bounded queue so the proxy never blocks on the disk. A full queue or a
//! failed write costs frames, never keystrokes, and the loss is recorded as
//! a gap frame once writing works again (DELIVERABLES, recovery matrix:
//! disk full).

use std::io;
use std::mem::take;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::Rotating;

const QUEUE: usize = 4096;
const SYNC_EVERY: Duration = Duration::from_secs(1);

pub struct Spool {
    tx: Option<SyncSender<v1::Frame>>,
    /// Frames the queue refused since the writer last reported.
    refused: Arc<AtomicU64>,
    /// The last write failed (a full disk): the proxy tells the human.
    failing: Arc<std::sync::atomic::AtomicBool>,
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
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        let refused = Arc::new(AtomicU64::new(0));
        let failing: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let thread = {
            let (refused, failing) = (Arc::clone(&refused), Arc::clone(&failing));
            std::thread::Builder::new()
                .name("ttx-spool".into())
                .spawn(move || write(segment, &rx, &refused, &failing))?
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
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = tx.try_send(frame) {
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
    rx: &mpsc::Receiver<v1::Frame>,
    refused: &AtomicU64,
    failing: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    let mut last = None;
    let mut at = None;
    let mut pending_at = None;
    // A write may be in the buffer, including a gap for previously lost frames.
    // After a failure, conservatively report everything not yet confirmed.
    let mut pending = 0u64;
    let mut failed = 0u64;
    let mut synced = Instant::now();
    loop {
        // Sync on a deadline, busy or idle.
        let wait = SYNC_EVERY.saturating_sub(synced.elapsed());
        let received = rx.recv_timeout(wait);
        // Written means on disk: only a sync that succeeds with nothing
        // owed says the recording works again (appends are buffered).
        let closing = matches!(received, Err(RecvTimeoutError::Disconnected));
        if closing || synced.elapsed() >= SYNC_EVERY {
            if segment.sync().is_ok() {
                if pending != 0 {
                    failing.store(failed != 0, Ordering::Relaxed);
                }
                pending = 0;
                last = pending_at.take().or(last);
            } else {
                failed += take(&mut pending);
                pending_at = None;
                failing.store(true, Ordering::Relaxed);
            }
            synced = Instant::now();
        }
        if matches!(received, Err(RecvTimeoutError::Timeout)) {
            continue;
        }
        let frame = received.ok();
        at = frame.as_ref().and_then(|f| f.time).or(at);
        let backlog = refused.swap(0, Ordering::Relaxed);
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
            if append(&mut segment, &gap).is_ok() {
                pending += dropped;
            } else {
                failed += take(&mut pending) + dropped;
                pending_at = None;
            }
        }
        if let Some(frame) = frame {
            if append(&mut segment, &frame).is_ok() {
                pending += 1;
                pending_at = frame.time.or(pending_at);
            } else {
                failed += take(&mut pending) + 1;
                pending_at = None;
            }
        }
        if failed > 0 {
            failing.store(true, Ordering::Relaxed);
        }
        if closing {
            segment.sync()?;
            if failed > 0 {
                return Err(io::Error::other("could not write the final spool gap"));
            }
            return Ok(());
        }
    }
}

fn append(segment: &mut Rotating, frame: &v1::Frame) -> std::io::Result<()> {
    let key = frame.time.map(|t| t.unix_ns / 1_000_000);
    segment.append(key, &ttx_frame::encode(frame))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use ttx_log::Reader;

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
