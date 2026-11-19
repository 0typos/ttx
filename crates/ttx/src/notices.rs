//! Capture-health notices in the terminal (DISCOVERY: the desktop is the
//! default channel; a terminal notice only when the foreground is a shell
//! at a prompt, so it never lands mid-program). A thread streams the
//! daemon's notices from the proxy's start on and wakes the proxy's loop
//! through a pipe; the proxy prints them when its line is clear.

use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::mpsc;
use std::time::Duration;

use ttx_api::v1::WatchHealthRequest;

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
            .spawn(move || watch(&tx, &w, since))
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

    /// Print the waiting notices on the terminal the proxy runs on; the
    /// texts shown.
    pub fn show(&mut self) -> Vec<String> {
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
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(&text).and_then(|()| out.flush());
        shown
    }
}

/// At most this many notices wait; older ones are counted instead.
const KEEP: usize = 5;

/// Stream the daemon's notices from `since` to the proxy, reconnecting,
/// until the proxy is gone.
fn watch(tx: &mpsc::Sender<String>, wake: &OwnedFd, since: u64) {
    let (mut run, mut after) = (String::new(), 0u64);
    loop {
        let r = crate::client::with_daemon(async |mut c| {
            let mut stream = c
                .watch_health(WatchHealthRequest {
                    run: run.clone(),
                    after_seq: after,
                    grant_token: String::new(),
                })
                .await
                .map_err(|s| anyhow::anyhow!("{}", s.message()))?
                .into_inner();
            while let Some(n) = stream
                .message()
                .await
                .map_err(|s| anyhow::anyhow!("{}", s.message()))?
            {
                run.clone_from(&n.run);
                after = n.seq;
                if n.unix_ns < since || n.kind == "lost" {
                    continue;
                }
                if tx.send(n.text).is_err() {
                    // The proxy is gone.
                    return Ok(true);
                }
                // SAFETY: one byte to our own pipe; a full pipe is a wake
                // already pending.
                unsafe { libc::write(wake.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
            }
            Ok(false)
        });
        if matches!(r, Ok(true)) {
            return;
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}
