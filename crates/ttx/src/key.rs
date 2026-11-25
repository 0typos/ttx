//! Service keys from the command line (docs/operator.md, "Service keys and
//! session groups"): the owner makes, widens and revokes them and decides
//! requests, typed at their own `ttx shell` (or root, naming the owner);
//! a holder sets TTX_KEY_FILE (or TTX_KEY) and `ttx agent submit --session`
//! and `ttx agent watch` exchange it for a token on the session they name.
//!
//!   ttx key create NAME [--session S[:bits]]... [--group G[:bits]]... [--follow]
//!       [--bits x] [--expires 90d] [--holder-uid U] [--may-request] [--out PATH]
//!   ttx key add NAME [--session S[:bits]]... [--group G[:bits]]... [--bits r]
//!   ttx key extend NAME --expires 90d
//!   ttx key revoke NAME
//!   ttx key list | ttx key show NAME
//!   ttx key request --session S --bits x REASON   (the holder)
//!   ttx key requests | ttx key approve ID | ttx key deny ID

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use anyhow::Context;
use ttx_api::v1::{
    AddSessionGroupRequest, AddToKeyRequest, CreateKeyRequest, DecideKeyRequestRequest,
    ExchangeKeyRequest, ExtendKeyRequest, KeyAccessRequest, KeyInfo, KeyRequestInfo, KeyScope,
    ListKeyRequestsRequest, ListKeysRequest, RelaySubmitRequest, RevokeKeyRequest,
};
use ttx_id::Id;

use crate::client::{clean, with_daemon};

/// What a key covers, as given to `create` and `add`.
#[derive(clap::Args, Debug)]
pub struct ScopeArgs {
    /// A running session by id or name, with the bits it gives there (r, x).
    #[arg(long, value_name = "S[:BITS]")]
    pub session: Vec<String>,
    /// A group's running members now, by id, with the bits (and with --follow, later ones);
    /// never an agent's session, which --session names.
    #[arg(long, value_name = "G[:BITS]")]
    pub group: Vec<String>,
    /// Root: the owner whose sessions these are, when they (or the key's name) are not one user's.
    #[arg(long, value_name = "UID")]
    pub uid: Option<u32>,
}

/// `ttx key create`'s arguments.
#[derive(clap::Args, Debug)]
pub struct CreateArgs {
    /// The key's name, unique among your live keys.
    pub name: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Groups also cover sessions that join later: agent-owned ones, and ones joined by hand.
    #[arg(long)]
    pub follow: bool,
    /// The bits for sessions and groups that name none: r (history and live output), x;
    /// kept as the key's own, for what `ttx key add` names without bits.
    #[arg(long, default_value = "x")]
    pub bits: String,
    /// How long the key lives: 90d, 12h, or seconds.
    #[arg(long, default_value = "90d", value_parser = lifetime)]
    pub expires: u64,
    /// The only uid that may exchange it (default: yours, the owner's).
    #[arg(long, value_name = "UID")]
    pub holder_uid: Option<u32>,
    /// Let the holder ask for an exchange outside the scope, for you to approve.
    #[arg(long)]
    pub may_request: bool,
    /// Where to write the secret (mode 0600; default ./NAME.key); `-` for stdout, never a terminal.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

/// The key commands.
#[derive(clap::Subcommand, Debug)]
pub enum Key {
    /// Make a key from your keyboard; writes its secret to a file only you read.
    Create(CreateArgs),
    /// Add sessions or groups to a key; a session added again is no longer barred.
    Add {
        /// The key's name.
        name: String,
        #[command(flatten)]
        scope: ScopeArgs,
        /// The bits for new sessions and groups that name none (default: the key's own).
        #[arg(long, default_value = "")]
        bits: String,
    },
    /// Move a key's expiry to a time from now, earlier or later; its scope is unchanged.
    Extend {
        /// The key's name.
        name: String,
        /// How long from now it lives: 90d, 12h, or seconds; at most 366d.
        #[arg(long, value_parser = lifetime)]
        expires: u64,
        /// Root: the key's owner, when more than one user has a key of that name.
        #[arg(long, value_name = "UID")]
        uid: Option<u32>,
    },
    /// Revoke a key, ending every token it was exchanged for.
    Revoke {
        /// The key's name.
        name: String,
        /// Root: the key's owner, when more than one user has a key of that name.
        #[arg(long, value_name = "UID")]
        uid: Option<u32>,
    },
    /// Your keys, with their scope and state.
    List,
    /// One key in full: its scope, holder, and recent uses.
    Show {
        /// The key's name.
        name: String,
    },
    /// The holder (TTX_KEY_FILE or TTX_KEY): ask the owner for one exchange outside the scope.
    Request {
        /// The session, by id.
        #[arg(long, value_name = "ID")]
        session: String,
        /// The bits wanted there: r, x.
        #[arg(long)]
        bits: String,
        /// Why, for the owner to read.
        #[arg(required = true, trailing_var_arg = true)]
        reason: Vec<String>,
    },
    /// Requests made of your keys.
    Requests,
    /// Approve a request from your keyboard: one exchange, within a day.
    Approve {
        /// The request id.
        id: String,
    },
    /// Deny a request.
    Deny {
        /// The request id.
        id: String,
    },
}

pub fn run(command: Key) -> anyhow::Result<()> {
    match command {
        Key::Create(args) => create(args),
        Key::Add { name, scope, bits } => {
            let groups = !scope.group.is_empty();
            let (entries, uid) = entries(scope)?;
            let key = call(async move |mut c| {
                c.add_to_key(AddToKeyRequest {
                    name,
                    scope: entries,
                    uid,
                    bits,
                })
                .await
            })?;
            print!("{}", show(&key, false));
            eprint!("{}", captured(&key, groups));
            Ok(())
        }
        Key::Extend { name, expires, uid } => {
            let key = call(async move |mut c| {
                c.extend_key(ExtendKeyRequest {
                    name,
                    ttl_secs: expires,
                    uid,
                })
                .await
            })?;
            eprintln!(
                "ttx: key {} lives until {}",
                key.name,
                crate::time(key.expires_unix_ns)
            );
            Ok(())
        }
        Key::Revoke { name, uid } => {
            let key = call(async move |mut c| c.revoke_key(RevokeKeyRequest { name, uid }).await)?;
            eprintln!("ttx: key {} revoked; its tokens ended", key.name);
            Ok(())
        }
        Key::List => {
            let keys = list(String::new())?;
            for k in keys {
                println!("{}", line(&k));
            }
            Ok(())
        }
        Key::Show { name } => {
            let keys = list(name.clone())?;
            anyhow::ensure!(!keys.is_empty(), "no key named {name}");
            for k in keys {
                print!("{}", show(&k, true));
            }
            Ok(())
        }
        Key::Request {
            session,
            bits,
            reason,
        } => {
            let key = secret()?.context("set TTX_KEY_FILE (or TTX_KEY) to the key")?;
            let session = session_id(&session)?;
            let r = call(async move |mut c| {
                c.request_key_access(KeyAccessRequest {
                    key,
                    session: session.to_bytes().to_vec(),
                    bits,
                    reason: reason.join(" "),
                })
                .await
            })?;
            eprintln!(
                "ttx: request {} waits for uid {} (`ttx key requests`)",
                id(&r.id),
                r.owner_uid
            );
            Ok(())
        }
        Key::Requests => {
            let requests =
                call(async |mut c| c.list_key_requests(ListKeyRequestsRequest {}).await)?.requests;
            for r in requests {
                println!("{}", request_line(&r));
            }
            Ok(())
        }
        Key::Approve { id } => decide(&id, true),
        Key::Deny { id } => decide(&id, false),
    }
}

/// `ttx key create`: the key's secret goes to a 0600 file (or a stdout
/// that is not a terminal), never the screen, where it would be recorded.
fn create(args: CreateArgs) -> anyhow::Result<()> {
    let CreateArgs {
        name,
        scope,
        follow,
        bits,
        expires,
        holder_uid,
        may_request,
        out,
    } = args;
    let out = out.unwrap_or_else(|| PathBuf::from(format!("{name}.key")));
    let to_stdout = out.as_os_str() == "-";
    if to_stdout {
        crate::grant::refuse_terminal("ttx key create --out - > FILE")?;
    }
    // Made before the key, so a path that cannot be written costs nothing.
    let mut file = if to_stdout {
        None
    } else {
        Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&out)
                .with_context(|| format!("create {} for the key's secret", out.display()))?,
        )
    };
    let groups = !scope.group.is_empty();
    let (entries, uid) = entries(scope)?;
    let made = call(async move |mut c| {
        c.create_key(CreateKeyRequest {
            name,
            scope: entries,
            follow,
            bits,
            ttl_secs: expires,
            holder_uid,
            may_request,
            uid,
        })
        .await
    });
    let reply = match made {
        Ok(reply) => reply,
        Err(e) => {
            if file.take().is_some() {
                let _ = std::fs::remove_file(&out);
            }
            return Err(e);
        }
    };
    let key = reply.key.unwrap_or_default();
    match file.as_mut() {
        Some(f) => {
            writeln!(f, "{}", reply.secret)
                .and_then(|()| f.sync_all())
                .with_context(|| format!("write {}", out.display()))?;
        }
        None => println!("{}", reply.secret),
    }
    eprint!("{}", show(&key, false));
    eprint!("{}", captured(&key, groups));
    if holder_uid.is_none() {
        eprintln!(
            "ttx: only uid {} (you) may exchange it: --holder-uid names another",
            key.holder_uid
        );
    }
    if !to_stdout {
        eprintln!(
            "ttx: the secret is in {}: hand it to the holder as TTX_KEY_FILE",
            out.display()
        );
    }
    Ok(())
}

fn decide(request: &str, approve: bool) -> anyhow::Result<()> {
    let request: Id = request
        .parse()
        .map_err(|e| anyhow::anyhow!("{request}: {e:?}"))?;
    let r = call(async move |mut c| {
        c.decide_key_request(DecideKeyRequestRequest {
            id: request.to_bytes().to_vec(),
            approve,
        })
        .await
    })?;
    println!("{}", request_line(&r));
    Ok(())
}

/// `ttx shell group add SESSION GROUP`.
pub fn join(session: &str, group: String) -> anyhow::Result<()> {
    let id = session_id(session)?;
    call(async move |mut c| {
        c.add_session_group(AddSessionGroupRequest {
            session: id.to_bytes().to_vec(),
            group,
        })
        .await
    })?;
    eprintln!("ttx: session {id} joined");
    Ok(())
}

/// A grant on `session` for the key in TTX_KEY_FILE or TTX_KEY, with
/// `bits` (empty: all the key gives there); `None` without a key set.
pub fn exchange(session: &str, bits: &str) -> anyhow::Result<Option<String>> {
    let Some(key) = secret()? else {
        return Ok(None);
    };
    let session = session_id(session)?;
    let bits = bits.to_owned();
    let g = call(async move |mut c| {
        c.exchange_key(ExchangeKeyRequest {
            key,
            session: session.to_bytes().to_vec(),
            bits,
        })
        .await
    })?;
    Ok(Some(g.token))
}

/// `ttx agent submit --session S`: the daemon exchanges the key (or uses
/// again the grant it last did there) and hands the line to the session's
/// proxy, which checks the grant and the line as from any client. No token
/// reaches this process.
pub fn submit(session: &str, text: String, wait_ms: u32) -> anyhow::Result<()> {
    let key =
        secret()?.context("--session submits with a service key: set TTX_KEY_FILE (or TTX_KEY)")?;
    let session = session_id(session)?;
    let r = call(async move |mut c| {
        c.relay_submit(RelaySubmitRequest {
            key,
            session: session.to_bytes().to_vec(),
            text,
            wait_ms,
        })
        .await
    })?;
    if r.typed {
        Ok(())
    } else {
        anyhow::bail!("refused: {}", clean(&r.refused))
    }
}

/// The key's secret: from the file TTX_KEY_FILE names (systemd's
/// LoadCredential puts one there), else TTX_KEY; never an argument, which
/// any user could read.
fn secret() -> anyhow::Result<Option<String>> {
    if let Some(path) = std::env::var_os("TTX_KEY_FILE") {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read TTX_KEY_FILE {}", PathBuf::from(&path).display()))?;
        return Ok(Some(text.trim().to_owned()));
    }
    std::env::var_os("TTX_KEY")
        .map(|k| {
            k.into_string()
                .map_err(|_| anyhow::anyhow!("TTX_KEY is not valid UTF-8"))
        })
        .transpose()
}

/// A session by id, or by name among the sessions this user may see.
fn session_id(session: &str) -> anyhow::Result<Id> {
    if let Ok(id) = session.parse::<Id>() {
        return Ok(id);
    }
    let found = crate::session::find(session)?
        .with_context(|| format!("no running session {session}: give its id"))?;
    found
        .entry
        .id
        .parse()
        .map_err(|e| anyhow::anyhow!("{}: {e:?}", found.entry.id))
}

/// `--session S[:bits]` and `--group G[:bits]` as scope entries.
fn entries(scope: ScopeArgs) -> anyhow::Result<(Vec<KeyScope>, Option<u32>)> {
    let mut out = Vec::new();
    for s in &scope.session {
        let (name, bits) = s.split_once(':').unwrap_or((s, ""));
        out.push(KeyScope {
            session: session_id(name)?.to_bytes().to_vec(),
            bits: bits.into(),
            ..KeyScope::default()
        });
    }
    for g in &scope.group {
        let (group, bits) = g.split_once(':').unwrap_or((g, ""));
        out.push(KeyScope {
            group: group.into(),
            bits: bits.into(),
            ..KeyScope::default()
        });
    }
    Ok((out, scope.uid))
}

fn list(name: String) -> anyhow::Result<Vec<KeyInfo>> {
    Ok(call(async move |mut c| c.list_keys(ListKeysRequest { name }).await)?.keys)
}

/// One call to the daemon, its refusal said plainly.
fn call<T>(
    f: impl AsyncFnOnce(
        ttx_api::v1::ttxd_client::TtxdClient<tonic::transport::Channel>,
    ) -> Result<tonic::Response<T>, tonic::Status>,
) -> anyhow::Result<T> {
    with_daemon(async move |c| {
        f(c).await
            .map(tonic::Response::into_inner)
            .map_err(|s| anyhow::anyhow!("{}", s.message()))
    })
}

fn state(k: &KeyInfo) -> String {
    if k.revoked {
        format!("revoked {}", crate::time(k.revoked_unix_ns))
    } else if crate::now_unix_ns() >= k.expires_unix_ns {
        "expired".into()
    } else {
        format!("until {}", crate::time(k.expires_unix_ns))
    }
}

/// A key on one line, for `ttx key list`.
fn line(k: &KeyInfo) -> String {
    format!(
        "{:<20} uid {:<6} holder {:<6} {:>2} sessions {:>2} groups{}  {}",
        k.name,
        k.owner_uid,
        k.holder_uid,
        k.sessions.len(),
        k.groups.len(),
        if k.follow { " followed" } else { "" },
        state(k)
    )
}

/// A key in full; with `uses`, its recent uses.
fn show(k: &KeyInfo, uses: bool) -> String {
    let mut out = format!(
        "key {} ({})\n  owner uid {}, holder uid {}\n  created {} by {}\n  {}, giving {} where \
         nothing else is named\n",
        k.name,
        id(&k.id),
        k.owner_uid,
        k.holder_uid,
        crate::time(k.created_unix_ns),
        clean(&k.created_by),
        state(k),
        if k.bits.is_empty() { "x" } else { &k.bits }
    );
    for s in &k.sessions {
        let barred = k.barred.contains(&s.id);
        out += &format!(
            "  session {} {:<2} {}{}\n",
            id(&s.id),
            s.bits,
            clean(&s.name),
            if barred { " (barred)" } else { "" }
        );
    }
    for g in &k.groups {
        out += &format!(
            "  group {} {}{}\n",
            g.group,
            g.bits,
            if k.follow { " (followed)" } else { "" }
        );
    }
    if k.may_request {
        out += "  the holder may request more\n";
    }
    if uses {
        if k.last_used_unix_ns == 0 {
            out += "  never used\n";
        } else {
            out += &format!("  last used {}\n", crate::time(k.last_used_unix_ns));
        }
        for u in k.uses.iter().rev() {
            out += &format!(
                "    {} uid {} pid {} {} session {} {}\n",
                crate::time(u.unix_ns),
                u.holder_uid,
                u.pid,
                clean(&u.exe),
                id(&u.session),
                u.bits
            );
        }
    }
    out
}

/// What a create or add's groups took in, for the owner to check: every
/// session the key now reaches through them, by name and id.
fn captured(k: &KeyInfo, groups: bool) -> String {
    if !groups {
        return String::new();
    }
    if k.captured.is_empty() {
        return "ttx: the groups took in no running session (never an agent's: name one with \
                --session)\n"
            .into();
    }
    let mut out = "ttx: the groups took in, for this key:\n".to_owned();
    for s in &k.captured {
        out += &format!("  {} {} {}\n", id(&s.id), s.bits, clean(&s.name));
    }
    out
}

fn request_line(r: &KeyRequestInfo) -> String {
    format!(
        "{}  {:<8} key {} (uid {}) by uid {}: {} on session {} {}  \"{}\"",
        id(&r.id),
        r.state,
        r.key_name,
        r.owner_uid,
        r.holder_uid,
        r.bits,
        id(&r.session),
        clean(&r.session_name),
        clean(&r.reason)
    )
}

fn id(b: &[u8]) -> String {
    <[u8; 16]>::try_from(b).map_or_else(|_| "?".into(), |b| Id::from_bytes(b).to_string())
}

/// A key's lifetime: 90d, 12h, 10m, or seconds.
fn lifetime(s: &str) -> Result<u64, String> {
    ttx_log::parse_age(s)
        .filter(|&s| s > 0)
        .ok_or_else(|| "takes 90d, 12h, 10m, or seconds".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_is_told_what_a_group_took_in_and_when_it_took_in_nothing() {
        let mut k = KeyInfo::default();
        assert_eq!(captured(&k, false), "", "no group named");
        assert!(captured(&k, true).contains("never an agent's"));
        k.captured.push(ttx_api::v1::KeySession {
            id: Id::from_bytes([1; 16]).to_bytes().to_vec(),
            bits: "x".into(),
            name: "build\x1b".into(),
        });
        let said = captured(&k, true);
        assert!(
            said.contains(&Id::from_bytes([1; 16]).to_string()),
            "{said}"
        );
        assert!(
            said.contains(" x build") && !said.contains('\x1b'),
            "{said}"
        );
    }
}
