//! `ttx notify`: show the daemon's capture-health notices on this user's
//! desktop, through `notify-send` (libnotify's command), or on stderr where
//! there is none. Meant to run as a user service (`systemctl --user`), so
//! the root daemon never touches a user's session bus. Reconnects when the
//! daemon goes, and says so once. With TTX_GRANT, also report whether
//! preemption has barred that grant from taking another lock.

use std::time::Duration;

use ttx_api::v1::{WatchHealthRequest, WhoHoldsRequest};

use crate::client::with_daemon;

/// On a first connection, notices older than this are history, not news.
const FRESH_NS: u64 = 10 * 60 * 1_000_000_000;

pub fn run(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(args.is_empty(), "usage: ttx notify");
    let (mut run, mut after) = (String::new(), 0u64);
    let mut told_down = false;
    let mut pause = Duration::from_secs(1);
    let mut grant = std::env::var("TTX_GRANT").ok().filter(|s| !s.is_empty());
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
                })
                .await
                .map_err(|s| anyhow::anyhow!("{}", s.message()))?
                .into_inner();
            if told_down {
                show("ttx", "ttxd is running again");
                told_down = false;
            }
            pause = Duration::from_secs(1);
            let watched = grant.clone();
            let preempted = async move {
                let Some(token) = watched else { return false };
                let mut check = tokio::time::interval(Duration::from_secs(1));
                check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    check.tick().await;
                    let request = WhoHoldsRequest {
                        token: token.clone(),
                    };
                    match c.who_holds(request).await {
                        Ok(reply) if reply.get_ref().lock_preempted => return true,
                        Err(e) if e.code() == tonic::Code::PermissionDenied => return false,
                        _ => {}
                    }
                }
            };
            tokio::pin!(preempted);
            loop {
                let next = tokio::select! {
                    next = stream.message() => next,
                    barred = &mut preempted, if grant.is_some() => {
                        if barred {
                            show("ttx: lock", "Your grant can no longer lock after preemption");
                        }
                        grant = None;
                        continue;
                    }
                };
                let Some(n) = next.map_err(|s| anyhow::anyhow!("{}", s.message()))? else {
                    break;
                };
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
