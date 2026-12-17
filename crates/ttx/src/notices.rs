//! Capture-health notices in the terminal (DISCOVERY: the desktop is the
//! default channel; a terminal notice only when the foreground is a shell
//! at a prompt, so it never lands mid-program). A thread streams the
//! daemon's notices from the proxy's start on and wakes the proxy's loop
//! through a pipe; the proxy prints them when its line is clear.

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::mpsc;
use std::time::Duration;

use ttx_api::v1::{HealthNotice, WatchHealthRequest};

use crate::client::with_daemon;

/// The notices a proxy has to show, and the pipe that wakes it for them.
pub struct Notices {
    rx: mpsc::Receiver<String>,
    wake: OwnedFd,
    pending: std::collections::VecDeque<String>,
}

impl Notices {
    /// Start watching; `None` if no pipe could be made.
    pub fn start() -> Option<Notices> {
        let mut fds = [0; 2];
        // SAFETY: pipe2 fills two descriptors we then own.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return None;
        }
        // SAFETY: fresh descriptors from pipe2.
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let (tx, rx) = mpsc::channel();
        let since = crate::now_unix_ns();
        std::thread::Builder::new()
            .name("ttx-notices".into())
            .spawn(move || {
                follow(History::Terminal(since), String::new(), |_, text| {
                    if tx.send(text.to_owned()).is_err() {
                        return false;
                    }
                    // SAFETY: one byte to our own pipe; a full pipe already wakes the reader.
                    unsafe { libc::write(w.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
                    true
                });
            })
            .ok()?;
        Some(Notices {
            rx,
            wake: r,
            pending: Default::default(),
        })
    }

    /// The pipe to poll.
    pub fn fd(&self) -> RawFd {
        self.wake.as_raw_fd()
    }

    /// Take what arrived; a long absence from the prompt keeps the last
    /// few, and how many more there were.
    pub fn collect(&mut self) {
        let mut buf = [0u8; 64];
        // SAFETY: reading our own nonblocking pipe into a local buffer.
        while unsafe { libc::read(self.wake.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {
        }
        self.pending.extend(self.rx.try_iter());
        if self.pending.len() > KEEP {
            let more = self.pending.len() - KEEP + 1;
            self.pending.drain(..more);
            self.pending
                .push_front(format!("{more} earlier notices not shown"));
        }
    }

    /// A notice of the proxy's own (its spool failing), shown like the
    /// daemon's.
    pub fn local(&mut self, text: String) {
        self.pending.push_back(text);
        if self.pending.len() > KEEP {
            self.pending.pop_front();
        }
    }

    /// Whether any notice waits to be shown.
    pub fn waiting(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Write the waiting notices with `out` (the terminal the proxy runs on, or a
    /// detachable session's writer); the texts shown.
    pub fn show(&mut self, out: &mut dyn FnMut(&[u8])) -> Vec<String> {
        let shown: Vec<String> = self.pending.drain(..).collect();
        // One write: the terminal sees the notices whole.
        let mut text = Vec::new();
        for t in &shown {
            let _ = write!(
                text,
                "\r\n\x1b[1m[ttx] {}\x1b[0m\r\n",
                crate::client::clean(t)
            );
        }
        out(&text);
        shown
    }
}

/// At most this many notices wait; older ones are counted instead.
const KEEP: usize = 5;

/// Show desktop history or only notices that arrived after the terminal opened.
#[derive(Clone, Copy)]
pub(crate) enum History {
    Desktop,
    Terminal(u64),
}

impl History {
    /// A reconnect uses its cursor. The terminal also skips old notices on a new run.
    fn includes(self, notice: &HealthNotice, first_since: Option<u64>) -> bool {
        if notice.kind == "recorder-restarted" {
            return false;
        }
        match self {
            Self::Desktop => {
                first_since.is_none_or(|since| notice.unix_ns >= since && notice.kind != "lost")
            }
            Self::Terminal(since) => notice.unix_ns >= since && notice.kind != "lost",
        }
    }
}

/// Whether the transport dropped or the daemon refused a new health subscription.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Issue {
    Connection,
    Subscription,
}

impl Issue {
    /// Describe what the health watcher can establish about the capture outage.
    fn text(self) -> &'static str {
        match self {
            Self::Connection => {
                "Cannot reach ttxd. Owned terminals can still spool locally. Observed capture may have gaps."
            }
            Self::Subscription => "ttxd could not start a health notice stream.",
        }
    }

    /// Describe the part of the service that recovered.
    fn restored(self) -> &'static str {
        match self {
            Self::Connection => "Connection to ttxd restored.",
            Self::Subscription => "ttxd health notices restored.",
        }
    }
}

/// Follow the daemon across reconnects. The sink returns false once it has closed.
pub(crate) fn follow(
    history: History,
    mut grant: String,
    mut emit: impl FnMut(&str, &str) -> bool,
) {
    const RECENT_NS: u64 = 10 * 60 * 1_000_000_000;
    const RETRY: Duration = Duration::from_secs(1);
    let (mut run, mut after) = (String::new(), 0u64);
    let mut pause = RETRY;
    let mut joined = false;
    let mut reported: Option<Issue> = None;
    loop {
        let first_since = run
            .is_empty()
            .then(|| crate::now_unix_ns().saturating_sub(RECENT_NS));
        let mut issue = Issue::Connection;
        let stream = with_daemon(async |mut client| {
            issue = Issue::Subscription;
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                client.watch_health(WatchHealthRequest {
                    run: run.clone(),
                    after_seq: after,
                    grant_token: grant.clone(),
                    snapshot_only: false,
                }),
            )
            .await??;
            issue = Issue::Connection;
            joined = true;
            pause = RETRY;
            if let Some(previous) = reported.take()
                && !emit("", previous.restored())
            {
                return Ok(false);
            }
            let mut stream = response.into_inner();
            while let Some(n) = stream.message().await? {
                if n.kind == "lock-preempted" {
                    if !grant.is_empty() && !emit("lock", &n.text) {
                        return Ok(false);
                    }
                    grant.clear();
                    continue;
                }
                run.clone_from(&n.run);
                after = n.seq;
                if history.includes(&n, first_since) && !emit(&n.kind, &n.text) {
                    return Ok(false);
                }
            }
            Ok(true)
        });
        if matches!(stream, Ok(false)) {
            return;
        }
        // A terminal that has always been standalone stays quiet. EOF on a live
        // subscription counts as a disconnect even when the RPC returns Ok.
        if (joined || matches!(history, History::Desktop)) && reported != Some(issue) {
            if !emit("", issue.text()) {
                return;
            }
            reported = Some(issue);
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clean_restart_is_logged_without_interrupting_the_terminal_or_desktop() {
        let n = HealthNotice {
            kind: "recorder-restarted".into(),
            ..Default::default()
        };
        assert!(!History::Desktop.includes(&n, None));
        assert!(!History::Terminal(0).includes(&n, None));
    }

    #[test]
    fn desktop_replays_missed_notices_while_the_terminal_keeps_its_start_boundary() {
        let mut n = HealthNotice {
            unix_ns: 7,
            kind: "storage-failing".into(),
            ..Default::default()
        };
        assert!(History::Desktop.includes(&n, None));
        assert!(!History::Desktop.includes(&n, Some(8)));
        assert!(!History::Terminal(8).includes(&n, None));
        assert!(History::Terminal(7).includes(&n, None));
        n.kind = "lost".into();
        assert!(History::Desktop.includes(&n, None));
        assert!(!History::Terminal(7).includes(&n, None));
    }
}
