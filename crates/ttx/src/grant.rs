//! Tokens from the command line, and the daemon-backed check a proxy runs
//! before it types or runs anything for a holder (decision 19). A token is
//! what the code, the API and the decisions call a grant: the user-facing
//! name changed, the internal one did not.
//!
//!   ttx token issue [--bits rx] [--ttl 1h] [--session S | --proxy PID] <name>
//!   ttx token issue --from-env [--bits x] [--ttl 1h] <name>   (narrow TTX_TOKEN)
//!   ttx token list | ttx token show <token id | name>
//!   ttx token revoke <token id>
//!   ttx token lock [--ttl 10m]     (with TTX_TOKEN: hold the terminal's x)
//!   ttx token unlock [--proxy PID] (release it; with --proxy, preempt as owner)

use std::time::Duration;

use anyhow::Context;
use ttx_api::caps;
use ttx_api::v1::{
    AcquireLockRequest, CheckGrantRequest, Grant, IssueGrantRequest, ListGrantsRequest,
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
            Err(e) => Err(format!("no daemon to check the token: {e:#}")),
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
            .map_err(crate::json::status)?;
        Ok(r.into_inner())
    })
}

/// `ttx token issue`'s arguments.
#[derive(clap::Args, Debug)]
pub struct IssueArgs {
    /// Narrow the token in TTX_TOKEN instead: same terminal, no more than it allows, less time.
    #[arg(long)]
    pub from_env: bool,
    /// What the holder may do, as letters (default rx; with --from-env, as much of rx as
    /// TTX_TOKEN holds):
    ///   l  live observation: output as it arrives
    ///   r  read: the session's history, replay and search
    ///   w  write: raw keystrokes, at any time
    ///   x  execute: a whole line at a clear prompt, or an exact argv on an agent's terminal
    /// w does not include x, and neither deletes anything: w is raw keystrokes only.
    #[arg(long, value_name = "BITS", value_parser = bits, verbatim_doc_comment)]
    pub bits: Option<String>,
    /// Hidden alias of --bits, in words: read, read:live, run, input.
    #[arg(long, hide = true, value_parser = bits, conflicts_with = "bits")]
    pub allow: Option<String>,
    /// How long it lasts: 90s, 10m, 1h, or seconds.
    #[arg(long, default_value = "1h", value_parser = ttl)]
    pub ttl: u32,
    /// The session it is for, by name, id or the start of its id. sudo asks that it is
    /// you (a password or a touch, as this host has it).
    #[arg(long, value_name = "ID|NAME", conflicts_with_all = ["proxy", "from_env"])]
    pub session: Option<String>,
    /// The proxy whose terminal it is for, by pid (--session names it instead).
    #[arg(long, value_name = "PID", default_value_t = 0)]
    pub proxy: u32,
    /// The holder's name.
    pub name: String,
}

/// `ttx token issue`: prints the token's id, its principal, and the secret
/// to set as TTX_TOKEN for the holder.
pub fn grant(args: IssueArgs) -> anyhow::Result<()> {
    let IssueArgs {
        from_env,
        allow,
        bits,
        ttl,
        session,
        proxy,
        name,
    } = args;
    refuse_terminal("export TTX_TOKEN=$(ttx token issue ...)")?;
    // shortcut: the pid is read from the registry and the daemon checks it is the
    // owner's proxy, not that it is still this session's; pass the id through if that bites.
    let proxy = match session {
        Some(s) => crate::session::require(&s)?.entry.proxy_pid,
        None => proxy,
    };
    // Narrowed with nothing named: as much of the default as the parent
    // allows, tried widest first (the client cannot read the parent's).
    let tries: Vec<String> = match (bits.is_some() || allow.is_some(), from_env) {
        (false, true) => caps::DEFAULT_NARROWINGS.map(String::from).to_vec(),
        _ => vec![caps::named(bits, allow, caps::DEFAULT)],
    };
    let parent = if from_env {
        anyhow::ensure!(proxy == 0, "a narrowed token keeps its parent's terminal");
        Some(token()?)
    } else {
        None
    };
    let g = with_daemon(async move |mut c| {
        let Some(token) = parent else {
            let r = c
                .issue_grant(IssueGrantRequest {
                    name,
                    bits: tries[0].clone(),
                    ttl_secs: ttl,
                    proxy_pid: proxy,
                })
                .await
                .map_err(crate::json::status)?;
            return Ok(r.into_inner());
        };
        let mut first = None;
        for bits in tries {
            let r = c
                .attenuate_grant(ttx_api::v1::AttenuateGrantRequest {
                    token: token.clone(),
                    name: name.clone(),
                    bits,
                    ttl_secs: ttl,
                })
                .await;
            match r {
                Ok(r) => return Ok(r.into_inner()),
                Err(s)
                    if s.message().starts_with(caps::OUTSIDE_PARENT)
                        || s.message().starts_with(caps::OUTSIDE_PARENT_WORDS) =>
                {
                    first = first.or(Some(s.message().to_owned()));
                }
                Err(s) => return Err(crate::json::status(s)),
            }
        }
        anyhow::bail!("{}", first.unwrap_or_default())
    })?;
    // The lifetime granted, which a narrowing may have cut to its parent's.
    let left = g.expires_unix_ns.saturating_sub(crate::now_unix_ns()) / 1_000_000_000;
    eprintln!(
        "ttx: token {} for {}: {} on proxy {} for {left} s",
        id(&g.id),
        g.principal,
        caps::show(&g.bits),
        g.proxy_pid
    );
    // The secret alone on stdout, so `export TTX_TOKEN=$(ttx token issue ...)`.
    println!("{}", g.token);
    Ok(())
}

/// Refuse to write a secret to a terminal, where it would be shown and
/// recorded; `instead` is how to run it.
pub(crate) fn refuse_terminal(instead: &str) -> anyhow::Result<()> {
    // SAFETY: isatty only queries the descriptor.
    if unsafe { libc::isatty(1) } == 1 {
        anyhow::bail!(
            "the secret would be shown, and recorded: run `{instead}` or redirect it to a file \
             only the holder reads"
        );
    }
    Ok(())
}

/// The tokens the caller may list.
fn listed() -> anyhow::Result<Vec<Grant>> {
    with_daemon(async |mut c| {
        let r = c
            .list_grants(ListGrantsRequest {})
            .await
            .map_err(crate::json::status)?;
        Ok(r.into_inner().grants)
    })
}

/// `ttx token list`: the tokens issued, with their state.
pub fn grants(json: bool) -> anyhow::Result<()> {
    let list = listed()?;
    let now = crate::now_unix_ns();
    if json {
        let items = list.iter().map(|g| grant_json(g, now)).collect();
        return crate::json::print_items("ttx.token.list/1", items);
    }
    for g in list {
        let state = match grant_state(&g, now) {
            "revoked" => "revoked".to_owned(),
            _ => format!("until {}", crate::time(g.expires_unix_ns)),
        };
        println!(
            "{}  {:<24} {:<4} proxy {:<7} {}  ({})",
            id(&g.id),
            crate::client::clean(&g.principal),
            caps::show(&g.bits),
            g.proxy_pid,
            state,
            crate::client::clean(&g.issuer)
        );
    }
    Ok(())
}

/// `ttx token show ID|NAME`: one token, by its id or its holder's name.
pub fn show(target: &str, json: bool) -> anyhow::Result<()> {
    let g = pick(listed()?, target)?;
    let now = crate::now_unix_ns();
    if json {
        return crate::json::print("ttx.token.show/1", grant_json(&g, now));
    }
    let state = grant_state(&g, now);
    let until = match state {
        "revoked" => String::new(),
        _ => format!(" until {}", crate::time(g.expires_unix_ns)),
    };
    let holder = g
        .holder_uid
        .map_or_else(String::new, |uid| format!("\n  held by uid {uid}"));
    let minted = proof(&g).map_or_else(String::new, |proof| {
        format!(
            "\n  minted by {} ({proof})",
            crate::client::clean(&g.minted_by)
        )
    });
    println!(
        "token {}\n  principal {}\n  bits {}\n  proxy {}\n  {state}{until}\n  issued by {}{minted}{holder}",
        id(&g.id),
        crate::client::clean(&g.principal),
        caps::show(&g.bits),
        g.proxy_pid,
        crate::client::clean(&g.issuer),
    );
    Ok(())
}

/// The one token `target` names: its id, else its principal or the name after its `/`. Of
/// several of a name, the live one alone; otherwise the choice is refused with their ids.
fn pick(list: Vec<Grant>, target: &str) -> anyhow::Result<Grant> {
    if let Ok(want) = target.parse::<Id>() {
        return list
            .into_iter()
            .find(|g| g.id == want.to_bytes())
            .ok_or_else(|| crate::json::refused("not_found", format!("no token {want}")));
    }
    let now = crate::now_unix_ns();
    let mut named: Vec<Grant> = list
        .into_iter()
        .filter(|g| {
            g.principal == target
                || g.principal
                    .rsplit_once('/')
                    .is_some_and(|(_, n)| n == target)
        })
        .collect();
    // Of several, the live ones; when none is live, the choice is still the caller's.
    if named.len() > 1 && named.iter().any(|g| grant_state(g, now) == "live") {
        named.retain(|g| grant_state(g, now) == "live");
    }
    match named.len() {
        1 => Ok(named.remove(0)),
        0 => Err(crate::json::refused(
            "not_found",
            format!("no token named {target}: see `ttx token list`"),
        )),
        _ => {
            let ids: Vec<String> = named.iter().map(|g| id(&g.id)).collect();
            Err(crate::json::refused(
                "invalid",
                format!(
                    "several tokens are named {target}: name one by id ({})",
                    ids.join(", ")
                ),
            ))
        }
    }
}

/// `live`, `expired` or `revoked`.
fn grant_state(g: &Grant, now: u64) -> &'static str {
    if g.revoked {
        "revoked"
    } else if now >= g.expires_unix_ns {
        "expired"
    } else {
        "live"
    }
}

/// What showed the right to mint `g`, as the JSON and the listings spell it; None on a
/// token from before it was kept.
pub(crate) fn proof(g: &Grant) -> Option<&'static str> {
    use ttx_api::v1::Proof;
    match g.proof() {
        Proof::Unspecified => None,
        Proof::Typed => Some("typed"),
        Proof::Root => Some("root"),
        Proof::Secret => Some("secret"),
        Proof::Sudo => Some("sudo"),
    }
}

/// A token for `--json`: `ttx token list`'s items and `ttx token show`'s object. Never the
/// secret, which only its issue prints.
fn grant_json(g: &Grant, now: u64) -> serde_json::Value {
    serde_json::json!({
        "id": crate::json::id(&g.id),
        "principal": g.principal,
        "bits": crate::json::bits(&g.bits),
        "state": grant_state(g, now),
        "proxy_pid": (g.proxy_pid != 0).then_some(g.proxy_pid),
        "expires": crate::json::time(g.expires_unix_ns),
        "issuer": crate::json::text(&g.issuer),
        "minted_by": (!g.minted_by.is_empty()).then(|| crate::json::text(&g.minted_by)),
        "proof": proof(g),
        "holder_uid": g.holder_uid,
    })
}

/// `ttx token revoke <token id>`.
pub fn revoke(grant: &str) -> anyhow::Result<()> {
    let grant: Id = grant
        .parse()
        .map_err(|e| anyhow::anyhow!("{grant}: {e:?}"))?;
    let barred = revoke_id(grant.to_bytes().to_vec())?;
    eprintln!("ttx: token {grant} revoked");
    if !barred {
        eprintln!(
            "ttx: its issuer is not barred from the session and may be exchanged for another: \
             `sudo ttx token revoke {grant}` bars it"
        );
    }
    Ok(())
}

/// Revoke the token whose id is `id`: false where it was an issuer's and the issuer was
/// not barred from the session with it (only root's word, or a person's, does that).
pub(crate) fn revoke_id(id: Vec<u8>) -> anyhow::Result<bool> {
    with_daemon(async move |mut c| {
        let reply = c
            .revoke_grant(RevokeGrantRequest { id })
            .await
            .map_err(crate::json::status)?;
        Ok(!reply.into_inner().issuer_not_barred)
    })
}

/// `ttx token lock [--ttl 10m]`: take or renew the lock, for `ttl`
/// seconds, on the terminal the token in `TTX_TOKEN` is for.
pub fn lock(ttl: u32) -> anyhow::Result<()> {
    let token = token()?;
    let l = with_daemon(async move |mut c| {
        let r = c
            .acquire_lock(AcquireLockRequest {
                token,
                ttl_secs: ttl,
            })
            .await
            .map_err(crate::json::status)?;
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

/// `ttx token unlock`: release the lock `TTX_TOKEN` holds; with `proxy`,
/// preempt whatever lock that terminal has (its owner, typed by hand, or
/// root); with `below`, one held by a token narrowed from TTX_TOKEN.
pub fn unlock(proxy: Option<u32>, below: bool) -> anyhow::Result<()> {
    match (proxy, below) {
        (None, false) => {
            let token = token()?;
            let released = with_daemon(async move |mut c| {
                let r = c
                    .release_lock(ReleaseLockRequest { token })
                    .await
                    .map_err(crate::json::status)?;
                Ok(r.into_inner().released)
            })?;
            eprintln!(
                "ttx: {}",
                if released {
                    "lock released"
                } else {
                    "this token held no lock"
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
                    .map_err(crate::json::status)?;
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
        // By trust: TTX_TOKEN's holder over a token narrowed from it.
        (None, true) => {
            let token = token()?;
            let l = with_daemon(async move |mut c| {
                let r = c
                    .preempt_lock(PreemptLockRequest {
                        proxy_pid: 0,
                        token,
                    })
                    .await
                    .map_err(crate::json::status)?;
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

/// The token, from the environment only: an argument would be
/// world-readable and recorded.
fn token() -> anyhow::Result<String> {
    std::env::var("TTX_TOKEN").context("set TTX_TOKEN to the token `ttx token issue` gave you")
}

fn id(b: &[u8]) -> String {
    <[u8; 16]>::try_from(b).map_or_else(|_| "?".into(), |b| Id::from_bytes(b).to_string())
}

/// A `--bits` (or `--allow`) value: letters, or the word alias, as letters.
pub(crate) fn bits(s: &str) -> Result<String, String> {
    caps::parse(s)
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
    ttx_log::parse_age(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(id: u128, principal: &str, expires_unix_ns: u64, revoked: bool) -> Grant {
        Grant {
            id: Id::from_u128(id).to_bytes().to_vec(),
            principal: principal.into(),
            bits: "xr".into(),
            proxy_pid: 900,
            expires_unix_ns,
            issuer: "uid 1000 on pts3".into(),
            revoked,
            ..Grant::default()
        }
    }

    #[test]
    fn a_token_is_shown_as_documented_and_never_its_secret() {
        let now = crate::now_unix_ns();
        let mut live = grant(1, "uid1000/claude", now + 1_000_000_000_000, false);
        live.token = "ttxg_secret".into();
        let json = crate::json::object("ttx.token.show/1", grant_json(&live, now));
        crate::contract::assert_documented(&json);
        assert_eq!(json["bits"], "rx");
        assert_eq!(json["state"], "live");
        assert_eq!(json["proxy_pid"], 900);
        live.proxy_pid = 0;
        assert_eq!(grant_json(&live, now)["proxy_pid"], serde_json::Value::Null);
        assert!(!json.to_string().contains("ttxg_secret"));
        let items = vec![
            grant_json(&live, now),
            grant_json(&grant(2, "uid1000/old", 1, false), now),
        ];
        let list = crate::json::object("ttx.token.list/1", serde_json::json!({ "items": items }));
        crate::contract::assert_documented(&list);
        assert_eq!(list["items"][1]["state"], "expired");
    }

    #[test]
    fn a_token_is_picked_by_id_or_by_name_its_live_one_first() {
        let now = crate::now_unix_ns();
        let later = now + 1_000_000_000_000;
        let list = || {
            vec![
                grant(1, "uid1000/claude", 1, false),
                grant(2, "uid1000/claude", later, false),
                grant(3, "uid1000/ci", later, false),
                grant(4, "uid1000/ci", later, false),
                grant(5, "uid1000/gone", 1, false),
                grant(6, "uid1000/gone", later, true),
            ]
        };
        let id = |g: Grant| Id::from_bytes(g.id.try_into().expect("16 bytes"));
        assert_eq!(
            id(pick(list(), "claude").expect("live one")),
            Id::from_u128(2)
        );
        assert_eq!(
            id(pick(list(), "uid1000/claude").expect("principal")),
            Id::from_u128(2)
        );
        let one = Id::from_u128(1).to_string();
        assert_eq!(id(pick(list(), &one).expect("by id")), Id::from_u128(1));
        let several = pick(list(), "ci").expect_err("two live");
        assert_eq!(crate::json::kind(&several), "invalid");
        assert!(several.to_string().contains(&Id::from_u128(4).to_string()));
        let dead = pick(list(), "gone").expect_err("none live");
        assert_eq!(crate::json::kind(&dead), "invalid");
        assert!(dead.to_string().contains(&Id::from_u128(6).to_string()));
        let none = pick(list(), "nobody").expect_err("none");
        assert_eq!(crate::json::kind(&none), "not_found");
        let gone = pick(list(), &Id::from_u128(9).to_string()).expect_err("none");
        assert_eq!(crate::json::kind(&gone), "not_found");
    }

    #[test]
    fn lifetimes_read_with_units() {
        assert_eq!(parse_ttl("90"), Some(90));
        assert_eq!(parse_ttl("1m"), Some(60));
        assert_eq!(parse_ttl("2h"), Some(7200));
        assert_eq!(parse_ttl("1x"), None);
        assert_eq!(parse_ttl(""), None);
    }
}
