//! `ttx notify`: show the daemon's capture-health notices on this user's
//! desktop, through `notify-send` (libnotify's command), or on stderr where
//! there is none. Meant to run as a user service (`systemctl --user`), so
//! the root daemon never touches a user's session bus. Reconnects when the
//! daemon goes, and says so once. With TTX_GRANT, also report whether
//! preemption has barred that grant from taking another lock.

use std::time::Duration;

use ttx_api::v1::WatchHealthRequest;

use crate::client::with_daemon;

/// On a first connection, notices older than this are history, not news.
const FRESH_NS: u64 = 10 * 60 * 1_000_000_000;

pub fn run(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(args.is_empty(), "usage: ttx notify");
    let (mut run, mut after) = (String::new(), 0u64);
    let mut told_down = false;
    let mut pause = Duration::from_secs(1);
    let mut grant = std::env::var("TTX_GRANT").unwrap_or_default();
    loop {
        let started = now_ns();
        // Until a stream has said which run this is, old notices are
        // history, not news.
        let fresh_only = run.is_empty();
        let result = with_daemon(async |mut c| {
            let mut stream = c
                .watch_health(WatchHealthRequest {
                    run: run.clone(),
                    after_seq: after,
                    grant_token: grant.clone(),
                })
                .await
                .map_err(|s| anyhow::anyhow!("{}", s.message()))?
                .into_inner();
            if told_down {
                show("ttx", "ttxd is running again");
                told_down = false;
            }
            pause = Duration::from_secs(1);
            while let Some(n) = stream
                .message()
                .await
                .map_err(|s| anyhow::anyhow!("{}", s.message()))?
            {
                if n.kind == "lock-preempted" {
                    if !grant.is_empty() {
                        show("ttx: lock", &n.text);
                        grant.clear();
                    }
                    continue;
                }
                if n.run != run {
                    run.clone_from(&n.run);
                }
                after = n.seq;
                if fresh_only && (n.kind == "lost" || n.unix_ns + FRESH_NS < started) {
                    continue;
                }
                show(&format!("ttx: {}", n.kind), &n.text);
            }
            Ok(())
        });
        if let Err(e) = result
            && !told_down
        {
            // Only a failed connection means the daemon is gone.
            if format!("{e:#}").contains("connect to ttxd") {
                show(
                    "ttx",
                    &format!("ttxd is not running: nothing is being recorded ({e:#})"),
                );
            } else {
                show("ttx", &format!("health notices unavailable: {e:#}"));
            }
            told_down = true;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

fn show(title: &str, text: &str) {
    let shown = std::process::Command::new("notify-send")
        .env_remove("TTX_GRANT")
        .args(["--app-name=ttx", "--urgency=critical", title, text])
        .status()
        .is_ok_and(|s| s.success());
    if !shown {
        eprintln!("{title}: {text}");
    }
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}
