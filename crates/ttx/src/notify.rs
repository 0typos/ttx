//! `ttx capture notify`: show the daemon's capture-health notices on this user's
//! desktop, through `notify-send` (libnotify's command), or on stderr where
//! there is none. Meant to run as a user service (`systemctl --user`), so
//! the root daemon never touches a user's session bus. Reconnects when the
//! daemon goes, and says so once. With TTX_TOKEN, also report whether
//! preemption has barred that token from taking another lock.

use std::io::{self, IsTerminal, Write};
use std::process::{Command, Stdio};

use crate::notices::{History, follow};

/// `ttx capture notify`: follow the notices until the process is stopped.
pub fn run() -> anyhow::Result<()> {
    let grant = crate::client::optional_grant()?.unwrap_or_default();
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
    let shown = notification(title, text)
        .status()
        .is_ok_and(|s| s.success());
    if !shown {
        eprintln!("{title}: {text}");
    }
}

/// Report a local spool failure without writing into an active terminal.
pub(crate) fn spool_health(failing: bool) {
    let title = if failing {
        "ttx: owned storage failing"
    } else {
        "ttx: owned storage recovered"
    };
    let text = spool_health_text(failing);
    let shown = notification(title, text)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    if !shown && !io::stderr().is_terminal() {
        let _ = writeln!(io::stderr().lock(), "{title}: {text}");
    }
}

/// The same storage message is available at the next clear shell prompt.
pub(crate) fn spool_health_text(failing: bool) -> &'static str {
    if failing {
        "This terminal's recording cannot be written. Some frames may be lost."
    } else {
        "This terminal's recording has resumed."
    }
}

/// Build the desktop notification command without exposing a grant.
fn notification(title: &str, text: &str) -> Command {
    let mut cmd = Command::new("notify-send");
    for (new, old) in crate::key::SECRET_ENV {
        cmd.env_remove(new).env_remove(old);
    }
    cmd.env_remove("TTX_TOKEN").env_remove("TTX_GRANT").args([
        "--app-name=ttx",
        "--urgency=critical",
        title,
        text,
    ]);
    cmd
}
