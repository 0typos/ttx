//! The owned recording's spool: frames go to a writer thread through a
//! bounded queue so the proxy never blocks on the disk. A full queue or a
//! failed write costs frames, never keystrokes, and the loss is recorded as
//! a gap frame once writing works again (DELIVERABLES, recovery matrix:
//! disk full).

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
    thread: Option<JoinHandle<()>>,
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
        self.stop();
    }

    fn stop(&mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write(
    mut segment: Rotating,
    rx: &mpsc::Receiver<v1::Frame>,
    refused: &AtomicU64,
    failing: &std::sync::atomic::AtomicBool,
) {
    let mut last: Option<v1::Time> = None;
    let mut failed = 0u64;
    let mut synced = Instant::now();
    loop {
        // Sync on a deadline, busy or idle.
        let wait = SYNC_EVERY.saturating_sub(synced.elapsed());
        let received = rx.recv_timeout(wait);
        // Written means on disk: only a sync that succeeds with nothing
        // owed says the recording works again (appends are buffered).
        if synced.elapsed() >= SYNC_EVERY {
            let ok = segment.sync().is_ok();
            failing.store(!ok || failed > 0, Ordering::Relaxed);
            synced = Instant::now();
        }
        let frame = match received {
            Ok(frame) => frame,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let backlog = refused.swap(0, Ordering::Relaxed);
        let owed = [(backlog, "spool backlog"), (failed, "storage unavailable")];
        failed = 0;
        for (dropped, reason) in owed {
            if dropped == 0 {
                continue;
            }
            let gap = v1::Frame {
                time: frame.time,
                body: Some(Body::Gap(v1::Gap {
                    dropped,
                    last,
                    reason: reason.into(),
                })),
            };
            // A gap that cannot be written is owed again with the next one.
            if append(&mut segment, &gap).is_err() {
                failed += dropped;
            }
        }
        if append(&mut segment, &frame).is_ok() {
            last = frame.time.or(last);
        } else {
            failed += 1;
        }
        if failed > 0 {
            failing.store(true, Ordering::Relaxed);
        }
    }
    // What the queue refused after the last frame is reported too.
    let backlog = refused.swap(0, Ordering::Relaxed) + failed;
    if backlog > 0 {
        let _ = append(
            &mut segment,
            &v1::Frame {
                time: last,
                body: Some(Body::Gap(v1::Gap {
                    dropped: backlog,
                    last,
                    reason: "lost at close".into(),
                })),
            },
        );
    }
    let _ = segment.sync();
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
