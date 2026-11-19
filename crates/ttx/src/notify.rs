//! `ttx notify`: show the daemon's capture-health notices on this user's
//! desktop, through `notify-send` (libnotify's command), or on stderr where
//! there is none. Meant to run as a user service (`systemctl --user`), so
//! the root daemon never touches a user's session bus. Reconnects when the
//! daemon goes, and says so once. With TTX_GRANT, also report whether
//! preemption has barred that grant from taking another lock.

use crate::notices::{History, follow};

pub fn run(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(args.is_empty(), "usage: ttx notify");
    let grant = std::env::var("TTX_GRANT").unwrap_or_default();
    follow(History::Desktop, grant, |kind, text| {
        let title = if kind.is_empty() {
            "ttx".to_owned()
        } else {
            format!("ttx: {kind}")
        };
        show(&title, text);
        true
    });
    Ok(())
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
