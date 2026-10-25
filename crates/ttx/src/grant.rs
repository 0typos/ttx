//! Grants from the command line, and the daemon-backed check a proxy runs
//! before it types or runs anything for a holder (decision 19).
//!
//!   ttx grant [--bits x] [--ttl 1h] [--proxy PID] <name>
//!   ttx grants
//!   ttx revoke <grant id>

use std::time::Duration;

use anyhow::Context;
use ttx_api::v1::{CheckGrantRequest, IssueGrantRequest, ListGrantsRequest, RevokeGrantRequest};
use ttx_id::Id;
use ttx_proxy::queue::{Checked, Verifier};

use crate::client::with_daemon;

/// The proxy's check: the daemon, asked from the proxy's own process (it
/// is the caller the grant names), within a time limit; no answer is a
/// refusal.
pub struct Daemon;

impl Verifier for Daemon {
    fn check(&self, token: &str, bit: char) -> Result<Checked, String> {
        let token = token.to_owned();
        let reply = with_daemon(async move |mut c| {
            let call = c.check_grant(CheckGrantRequest {
                token,
                bit: bit.to_string(),
            });
            match tokio::time::timeout(Duration::from_secs(2), call).await {
                Ok(Ok(r)) => Ok(Ok(r.into_inner())),
                Ok(Err(s)) => Ok(Err(s.message().to_owned())),
                Err(_) => Ok(Err("the daemon did not answer".to_owned())),
            }
        });
        match reply {
            Ok(Ok(r)) => Ok(Checked {
                principal: r.principal,
                expires_unix_ns: r.expires_unix_ns,
            }),
            Ok(Err(why)) => Err(why),
            Err(e) => Err(format!("no daemon to check the grant: {e:#}")),
        }
    }
}

/// `ttx grant`: prints the grant's id, its principal, and the token to set
/// as TTX_GRANT for the holder.
pub fn grant(args: &[String]) -> anyhow::Result<()> {
    let usage = "usage: ttx grant [--bits x] [--ttl 1h] [--proxy PID] <name>";
    let (mut bits, mut ttl, mut proxy) = ("x".to_owned(), 3600u32, 0u32);
    let mut rest = args;
    let name = loop {
        match rest {
            [f, v, more @ ..] if f == "--bits" => {
                bits.clone_from(v);
                rest = more;
            }
            [f, v, more @ ..] if f == "--ttl" => {
                ttl = parse_ttl(v).context("--ttl takes 90s, 10m, 1h, or seconds")?;
                rest = more;
            }
            [f, v, more @ ..] if f == "--proxy" => {
                proxy = v.parse().context("--proxy takes a pid")?;
                rest = more;
            }
            [name] => break name.clone(),
            _ => anyhow::bail!(usage),
        }
    };
    // The token on a terminal would be in that terminal's recording.
    // SAFETY: isatty only queries the descriptor.
    if unsafe { libc::isatty(1) } == 1 {
        anyhow::bail!(
            "the token would be shown, and recorded: run `export TTX_GRANT=$(ttx grant ...)` \
             or redirect it to a file only the holder reads"
        );
    }
    let g = with_daemon(async move |mut c| {
        let r = c
            .issue_grant(IssueGrantRequest {
                name,
                bits,
                ttl_secs: ttl,
                proxy_pid: proxy,
            })
            .await
            .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        Ok(r.into_inner())
    })?;
    eprintln!(
        "ttx: grant {} for {}: {} on proxy {} for {ttl} s",
        id(&g.id),
        g.principal,
        g.bits,
        g.proxy_pid
    );
    // The token alone on stdout, so `export TTX_GRANT=$(ttx grant ...)`.
    println!("{}", g.token);
    Ok(())
}

pub fn grants(args: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(args.is_empty(), "usage: ttx grants");
    let list = with_daemon(async |mut c| {
        let r = c
            .list_grants(ListGrantsRequest {})
            .await
            .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        Ok(r.into_inner().grants)
    })?;
    for g in list {
        let state = if g.revoked {
            "revoked".to_owned()
        } else {
            format!("until {}", crate::time(g.expires_unix_ns))
        };
        println!(
            "{}  {:<24} {:<3} proxy {:<7} {}  ({})",
            id(&g.id),
            crate::client::clean(&g.principal),
            g.bits,
            g.proxy_pid,
            state,
            crate::client::clean(&g.issuer)
        );
    }
    Ok(())
}

pub fn revoke(args: &[String]) -> anyhow::Result<()> {
    let [grant] = args else {
        anyhow::bail!("usage: ttx revoke <grant id>");
    };
    let grant: Id = grant
        .parse()
        .map_err(|e| anyhow::anyhow!("{grant}: {e:?}"))?;
    with_daemon(async move |mut c| {
        c.revoke_grant(RevokeGrantRequest {
            id: grant.to_bytes().to_vec(),
        })
        .await
        .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        Ok(())
    })?;
    eprintln!("ttx: grant {grant} revoked");
    Ok(())
}

fn id(b: &[u8]) -> String {
    <[u8; 16]>::try_from(b).map_or_else(|_| "?".into(), |b| Id::from_bytes(b).to_string())
}

fn parse_ttl(s: &str) -> Option<u32> {
    let (n, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, "s"),
    };
    let n: u32 = n.parse().ok()?;
    n.checked_mul(match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetimes_read_with_units() {
        assert_eq!(parse_ttl("90"), Some(90));
        assert_eq!(parse_ttl("1m"), Some(60));
        assert_eq!(parse_ttl("2h"), Some(7200));
        assert_eq!(parse_ttl("1x"), None);
        assert_eq!(parse_ttl(""), None);
    }
}
