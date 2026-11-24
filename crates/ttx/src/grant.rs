//! Grants from the command line, and the daemon-backed check a proxy runs
//! before it types or runs anything for a holder (decision 19).
//!
//!   ttx grant issue [--bits x] [--ttl 1h] [--proxy PID] <name>
//!   ttx grant issue --from-env [--bits x] [--ttl 1h] <name>   (narrow TTX_GRANT)
//!   ttx grant list
//!   ttx grant revoke <grant id>
//!   ttx grant lock [--ttl 10m]     (with TTX_GRANT: hold the terminal's x)
//!   ttx grant unlock [--proxy PID] (release it; with --proxy, preempt as owner)

use std::time::Duration;

use anyhow::Context;
use ttx_api::v1::{
    AcquireLockRequest, CheckGrantRequest, IssueGrantRequest, ListGrantsRequest,
    PreemptLockRequest, ReleaseLockRequest, RevokeGrantRequest,
};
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

/// Issue a grant `name` with `bits` for `ttl` seconds on the proxy at
/// `proxy` (0: the caller's own terminal's).
pub fn issue(
    name: String,
    bits: String,
    ttl: u32,
    proxy: u32,
) -> anyhow::Result<ttx_api::v1::Grant> {
    with_daemon(async move |mut c| {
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
    })
}

/// `ttx grant issue`'s arguments, also the old `ttx grant NAME` form's.
#[derive(clap::Args, Debug)]
pub struct IssueArgs {
    /// Narrow the grant in TTX_GRANT instead: same terminal, fewer bits, less time.
    #[arg(long)]
    pub from_env: bool,
    /// What the holder may do: x (submit and run), w (raw input).
    #[arg(long, default_value = "x")]
    pub bits: String,
    /// How long it lasts: 90s, 10m, 1h, or seconds.
    #[arg(long, default_value = "1h", value_parser = ttl)]
    pub ttl: u32,
    /// The proxy whose terminal it is for (default: your own terminal's).
    #[arg(long, value_name = "PID", default_value_t = 0)]
    pub proxy: u32,
    /// The holder's name. Optional to the type only: as the old form's, it
    /// must not be built from a line that names a subcommand instead.
    #[arg(required = true)]
    pub name: Option<String>,
}

/// `ttx grant issue`: prints the grant's id, its principal, and the token
/// to set as TTX_GRANT for the holder.
pub fn grant(args: IssueArgs) -> anyhow::Result<()> {
    let IssueArgs {
        from_env,
        bits,
        ttl,
        proxy,
        name,
    } = args;
    let Some(name) = name else {
        anyhow::bail!("a grant needs a name");
    };
    // The token on a terminal would be in that terminal's recording.
    // SAFETY: isatty only queries the descriptor.
    if unsafe { libc::isatty(1) } == 1 {
        anyhow::bail!(
            "the token would be shown, and recorded: run `export TTX_GRANT=$(ttx grant issue ...)` \
             or redirect it to a file only the holder reads"
        );
    }
    let parent = if from_env {
        anyhow::ensure!(proxy == 0, "a narrowed grant keeps its parent's terminal");
        Some(token()?)
    } else {
        None
    };
    let g = with_daemon(async move |mut c| {
        let r = match parent {
            Some(token) => {
                c.attenuate_grant(ttx_api::v1::AttenuateGrantRequest {
                    token,
                    name,
                    bits,
                    ttl_secs: ttl,
                })
                .await
            }
            None => {
                c.issue_grant(IssueGrantRequest {
                    name,
                    bits,
                    ttl_secs: ttl,
                    proxy_pid: proxy,
                })
                .await
            }
        }
        .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        Ok(r.into_inner())
    })?;
    // The lifetime granted, which a narrowing may have cut to its parent's.
    let left = g.expires_unix_ns.saturating_sub(crate::now_unix_ns()) / 1_000_000_000;
    eprintln!(
        "ttx: grant {} for {}: {} on proxy {} for {left} s",
        id(&g.id),
        g.principal,
        g.bits,
        g.proxy_pid
    );
    // The token alone on stdout, so `export TTX_GRANT=$(ttx grant issue ...)`.
    println!("{}", g.token);
    Ok(())
}

/// `ttx grant list`: the grants issued, with their state.
pub fn grants() -> anyhow::Result<()> {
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

/// `ttx grant revoke <grant id>`.
pub fn revoke(grant: &str) -> anyhow::Result<()> {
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

/// `ttx grant lock [--ttl 10m]`: take or renew the lock, for `ttl`
/// seconds, on the terminal the grant in `TTX_GRANT` is for.
pub fn lock(ttl: u32) -> anyhow::Result<()> {
    let token = token()?;
    let l = with_daemon(async move |mut c| {
        let r = c
            .acquire_lock(AcquireLockRequest {
                token,
                ttl_secs: ttl,
            })
            .await
            .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        Ok(r.into_inner())
    })?;
    eprintln!(
        "ttx: {} holds proxy {} until {}",
        crate::client::clean(&l.principal),
        l.proxy_pid,
        crate::time(l.expires_unix_ns)
    );
    Ok(())
}

/// `ttx grant unlock`: release the lock `TTX_GRANT` holds; with `proxy`,
/// preempt whatever lock that terminal has (its owner, typed by hand, or
/// root); with `below`, one held by a grant narrowed from TTX_GRANT.
pub fn unlock(proxy: Option<u32>, below: bool) -> anyhow::Result<()> {
    match (proxy, below) {
        (None, false) => {
            let token = token()?;
            let released = with_daemon(async move |mut c| {
                let r = c
                    .release_lock(ReleaseLockRequest { token })
                    .await
                    .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
                Ok(r.into_inner().released)
            })?;
            eprintln!(
                "ttx: {}",
                if released {
                    "lock released"
                } else {
                    "this grant held no lock"
                }
            );
        }
        (Some(proxy_pid), _) => {
            let l = with_daemon(async move |mut c| {
                let r = c
                    .preempt_lock(PreemptLockRequest {
                        proxy_pid,
                        token: String::new(),
                    })
                    .await
                    .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
                Ok(r.into_inner())
            })?;
            if l.principal.is_empty() {
                eprintln!("ttx: proxy {proxy_pid} was not locked");
            } else {
                eprintln!(
                    "ttx: {}'s lock on proxy {proxy_pid} preempted",
                    crate::client::clean(&l.principal)
                );
            }
        }
        // By trust: TTX_GRANT's holder over a grant narrowed from it.
        (None, true) => {
            let token = token()?;
            let l = with_daemon(async move |mut c| {
                let r = c
                    .preempt_lock(PreemptLockRequest {
                        proxy_pid: 0,
                        token,
                    })
                    .await
                    .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
                Ok(r.into_inner())
            })?;
            if l.principal.is_empty() {
                eprintln!("ttx: the terminal was not locked");
            } else {
                eprintln!(
                    "ttx: {}'s lock preempted",
                    crate::client::clean(&l.principal)
                );
            }
        }
    }
    Ok(())
}

/// The grant, from the environment only: an argument would be
/// world-readable and recorded.
fn token() -> anyhow::Result<String> {
    std::env::var("TTX_GRANT").context("set TTX_GRANT to the grant `ttx grant issue` gave you")
}

fn id(b: &[u8]) -> String {
    <[u8; 16]>::try_from(b).map_or_else(|_| "?".into(), |b| Id::from_bytes(b).to_string())
}

/// A lifetime option's value: 90s, 10m, 1h, or seconds.
pub(crate) fn ttl(s: &str) -> Result<u32, String> {
    parse_ttl(s).ok_or_else(|| "takes 90s, 10m, 1h, or seconds".to_owned())
}

/// A period that must be some time: `ttx capture pause --for`.
pub(crate) fn period(s: &str) -> Result<u32, String> {
    parse_ttl(s)
        .filter(|&s| s > 0)
        .ok_or_else(|| "takes 90s, 10m, 1h, or seconds, more than none".to_owned())
}

/// Seconds from a number with an optional s, m, h or d unit.
pub(crate) fn parse_ttl(s: &str) -> Option<u32> {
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
