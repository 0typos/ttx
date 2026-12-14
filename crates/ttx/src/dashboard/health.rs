//! One subscription for all viewers and a bounded event log for this dashboard host.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use ttx_api::v1::{HealthNotice, WatchHealthRequest};

/// The same number of reports as the daemon's ring, across daemon restarts.
const KEEP: usize = 256;
const MAX_BYTES: u64 = 4 << 20;
static FEED: LazyLock<Mutex<Feed>> = LazyLock::new(Mutex::default);

/// The daemon's identity for a report survives clock changes and stream reconnections.
#[derive(Clone, Serialize, Deserialize)]
struct Notice {
    run: String,
    seq: u64,
    time_ms: u64,
    kind: String,
    message: String,
}

/// The log is oldest first on disk. Connection and save errors are current status only.
#[derive(Clone, Default)]
struct Feed {
    notices: VecDeque<Notice>,
    revision: u64,
    stream_error: Option<String>,
    log_error: Option<String>,
}

/// Hold the lock only for memory operations, never across IO.
fn feed() -> MutexGuard<'static, Feed> {
    FEED.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Feed {
    /// Leave an unreadable log intact. Its absence is normal on first use.
    fn load(path: &Path) -> io::Result<Self> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > MAX_BYTES {
            return Err(io::Error::other("invalid health log"));
        }
        let notices: VecDeque<Notice> =
            serde_json::from_reader(BufReader::new(file.take(MAX_BYTES)))?;
        if notices.len() > KEEP + 1 {
            return Err(io::Error::other("too many health reports"));
        }
        Ok(Self {
            notices,
            ..Self::default()
        })
    }

    /// The host's private directory is verified at dashboard startup.
    fn save(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("no health directory"))?;
        if fs::symlink_metadata(parent)?.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::other("health directory is not private"));
        }
        let bytes = serde_json::to_vec(&self.notices)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::Error::other("health log too large"));
        }
        crate::indexd::write_atomic(path, &bytes)
    }

    /// A new daemon ignores the old run's cursor and supplies its backlog.
    fn resume(&self) -> WatchHealthRequest {
        let mut request = WatchHealthRequest::default();
        if let Some(last) = self.notices.back() {
            request.run.clone_from(&last.run);
            request.after_seq = last.seq;
        }
        request
    }

    /// A synthetic loss report shares the prior cursor. Reconnecting may replay
    /// that report with a different wall-clock time, before the next real event.
    fn keep(&mut self, event: HealthNotice) -> bool {
        if let Some(last) = self.notices.back()
            && event.run == last.run
            && (event.seq < last.seq
                || (event.seq == last.seq && (event.kind != "lost" || last.kind == "lost")))
        {
            return false;
        }
        self.notices.push_back(Notice {
            run: event.run,
            seq: event.seq,
            time_ms: event.unix_ns / 1_000_000,
            kind: event.kind,
            message: event.text,
        });

        // A backlog of KEEP real reports can be preceded by a gap marker.
        // Keep that marker until the first report after the gap ages out.
        while self.notices.len() > KEEP {
            if self.notices.len() == KEEP + 1 && self.notices[0].kind == "lost" {
                break;
            }
            self.notices.pop_front();
        }
        self.revision += 1;
        true
    }

    /// Skip the entire log on ordinary status ticks before making any JSON copies.
    fn include(&self, report: &mut Value, known: Option<u64>) -> u64 {
        if known != Some(self.revision) {
            report["notices"] = Value::Array(self.notices.iter().rev().map(|n| json!(n)).collect());
            let errors = [&self.stream_error, &self.log_error]
                .into_iter()
                .flatten()
                .cloned()
                .collect::<Vec<_>>();
            report["health_error"] = json!((!errors.is_empty()).then(|| errors.join(" ")));
        }
        self.revision
    }
}

/// Add health to a status response or a changed events section.
pub(super) fn include(report: &mut Value, known: Option<u64>) -> u64 {
    feed().include(report, known)
}

/// Restore the log before the first snapshot, then follow the daemon independently of viewers.
pub(super) fn start(path: Option<PathBuf>) {
    let (save, mut dirty) = mpsc::channel(1);
    if let Some(path) = path {
        match Feed::load(&path) {
            Ok(saved) => {
                *feed() = saved;

                // One writer. A burst of reports while saving needs just one more snapshot.
                tokio::spawn(async move {
                    while dirty.recv().await.is_some() {
                        let target = path.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let snapshot = feed().clone();
                            snapshot.save(&target)
                        })
                        .await;
                        let error = (!matches!(result, Ok(Ok(())))).then(|| {
                            "Could not save the health log. Recent events are in memory only."
                                .to_owned()
                        });
                        let mut feed = feed();
                        if feed.log_error != error {
                            feed.log_error = error;
                            feed.revision += 1;
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("ttx: open health log: {e}");
                feed().log_error = Some(
                    "Could not read the saved health log. New events are in memory only.".into(),
                );
            }
        }
    } else {
        feed().log_error =
            Some("This dashboard keeps its health log in memory until restart.".into());
    }
    tokio::spawn(watch(save));
}

/// A single subscription serves all viewers. Retain prior events during an outage.
async fn watch(save: mpsc::Sender<()>) {
    loop {
        let request = feed().resume();
        let stream = tokio::time::timeout(Duration::from_secs(3), async {
            let mut daemon = crate::client::connect()
                .await
                .map_err(|_| "ttxd is not running".to_owned())?;
            daemon
                .watch_health(request)
                .await
                .map(tonic::Response::into_inner)
                .map_err(|status| status.message().to_owned())
        })
        .await
        .unwrap_or_else(|_| Err("ttxd did not respond".to_owned()));
        let ended = match stream {
            Ok(mut stream) => {
                {
                    let mut feed = feed();
                    if feed.stream_error.take().is_some() {
                        feed.revision += 1;
                    }
                }
                loop {
                    match stream.message().await {
                        Ok(Some(event)) => {
                            if feed().keep(event) {
                                let _ = save.try_send(());
                            }
                        }
                        Ok(None) => break "ttxd closed the health stream".to_owned(),
                        Err(status) => break status.message().to_owned(),
                    }
                }
            }
            Err(error) => error,
        };
        {
            let mut feed = feed();
            feed.stream_error = Some(format!("Updates paused. {ended}. Retrying in 10 seconds."));
            feed.revision += 1;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report in the order the daemon sent it, including equal wall-clock times.
    fn event(run: &str, seq: u64, kind: &str) -> HealthNotice {
        HealthNotice {
            run: run.into(),
            seq,
            kind: kind.into(),
            unix_ns: 123_000_000,
            text: "test report".into(),
        }
    }

    #[test]
    fn a_reconnect_or_restart_keeps_the_log_without_repeating_old_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let path = super::super::passkey::Store::open(dir.path(), "test.example")
            .unwrap()
            .health_log();
        let mut feed = Feed::load(&path).unwrap();
        assert!(feed.keep(event("a", 1, "byte-drop")));
        assert!(feed.keep(event("a", 1, "lost")));
        feed.save(&path).unwrap();
        let mut feed = Feed::load(&path).unwrap();
        assert_eq!(feed.resume().run, "a");
        assert_eq!(feed.resume().after_seq, 1);
        assert!(!feed.keep(event("a", 1, "lost")));
        assert!(!feed.keep(event("a", 1, "byte-drop")));
        assert!(feed.keep(event("a", 5, "byte-drop")));
        assert!(feed.keep(event("b", 1, "byte-drop")));
        assert_eq!(feed.resume().run, "b");
        assert_eq!(feed.resume().after_seq, 1);
        assert_eq!(feed.notices.len(), 4);
        let mut report = json!({});
        let revision = feed.include(&mut report, None);
        assert_eq!(report["notices"][0]["run"], "b");
        assert_eq!(report["notices"][3]["time_ms"], 123);
        let mut unchanged = json!({});
        feed.include(&mut unchanged, Some(revision));
        assert!(unchanged.get("notices").is_none());
    }

    #[test]
    fn replaying_a_full_ring_keeps_the_warning_about_missing_reports() {
        let mut feed = Feed::default();
        feed.keep(event("a", 0, "lost"));
        for seq in 100..100 + KEEP as u64 {
            feed.keep(event("a", seq, "meta-drop"));
        }
        assert_eq!(feed.notices.front().unwrap().kind, "lost");
        feed.keep(event("a", 100 + KEEP as u64, "meta-drop"));
        assert_eq!(feed.notices.len(), KEEP);
        assert_eq!(feed.notices.front().unwrap().seq, 101);
    }

    #[test]
    fn the_health_feed_keeps_only_the_newest_notices() {
        let mut feed = Feed::default();
        for seq in 1..=KEEP as u64 + 3 {
            feed.keep(event("a", seq, "indexer"));
        }
        assert_eq!(feed.notices.len(), KEEP);
        assert_eq!(feed.notices.front().unwrap().seq, 4);
        assert_eq!(feed.notices.back().unwrap().seq, KEEP as u64 + 3);
    }
}
