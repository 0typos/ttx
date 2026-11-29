//! Issuers from the command line (docs/operator.md, "Issuers and
//! session groups"): the owner makes, widens and revokes them and decides
//! requests, typed at their own `ttx shell` (or root, naming the owner);
//! a holder sets TTX_ISSUER_FILE (or TTX_ISSUER) and `ttx send`
//! and `ttx attach --view` exchange it for a token on the session they name.
//!
//!   ttx issuer create NAME [--session S[:BITS]]... [--group G[:BITS]]... [--follow]
//!       [--bits rx] [--expires 90d] [--holder-uid U] [--may-request] [--out PATH]
//!   ttx issuer add NAME [--session S[:BITS]]... [--group G[:BITS]]... [--bits r]
//!   ttx issuer extend NAME --expires 90d
//!   ttx issuer revoke NAME
//!   ttx issuer list | ttx issuer show NAME
//!   ttx issuer request --session S --bits x REASON   (the holder)
//!   ttx issuer requests | ttx issuer approve ID | ttx issuer deny ID
//!
//! BITS are some of `lrx` (the hidden word alias `read+read:live+run` too):
//! `ttx attach --view` needs l, `ttx send` x.

use std::fs::DirBuilder;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

use anyhow::Context;
use serde_json::{Value, json};
use ttx_api::caps;
use ttx_api::v1::{
    AddSessionGroupRequest, AddToKeyRequest, CreateKeyRequest, DecideKeyRequestRequest,
    ExchangeKeyRequest, ExtendKeyRequest, GroupMember, KeyAccessRequest, KeyInfo, KeyRequestInfo,
    KeyScope, ListKeyRequestsRequest, ListKeysRequest, RelaySubmitRequest, RevokeKeyRequest,
};
use ttx_id::Id;

use crate::client::{clean, with_daemon};
use crate::json::refused;

/// What an issuer covers, as given to `create` and `add`.
#[derive(clap::Args, Debug)]
pub struct ScopeArgs {
    /// A running session by name, id or the start of its id, with the bits the issuer gives
    /// there: some of l, r, x (as --bits).
    #[arg(long, value_name = "S[:BITS]")]
    pub session: Vec<String>,
    /// A group's running members now, by id, with the bits (and with --follow, later
    /// ones); never an agent's session, which --session names.
    #[arg(long, value_name = "G[:BITS]")]
    pub group: Vec<String>,
    /// Root: the owner whose sessions these are, when they (or the issuer's name) are not one user's.
    #[arg(long, value_name = "UID")]
    pub uid: Option<u32>,
}

/// `ttx issuer create`'s arguments.
#[derive(clap::Args, Debug)]
pub struct CreateArgs {
    /// The issuer's name, unique among your live issuers.
    pub name: String,
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Groups also cover sessions that join later: agent-owned ones, and ones joined by hand.
    #[arg(long)]
    pub follow: bool,
    /// The bits for sessions and groups that name none (default rx), kept as the issuer's own
    /// for what `ttx issuer add` names without bits:
    ///   l  live observation: output as it arrives (`ttx attach --view`)
    ///   r  read: the session's history, replay and search
    ///   x  execute: a whole line at a clear prompt (`ttx send`)
    /// An issuer never gives w (raw keystrokes, which do not include x); none of these bits deletes anything.
    #[arg(long, value_name = "BITS", value_parser = bits, verbatim_doc_comment)]
    pub bits: Option<String>,
    /// Hidden alias of --bits, in words: read, read:live, run.
    #[arg(long, hide = true, value_parser = bits, conflicts_with = "bits")]
    pub allow: Option<String>,
    /// How long the issuer lives: 90d, 12h, or seconds.
    #[arg(long, default_value = "90d", value_parser = lifetime)]
    pub expires: u64,
    /// The only uid that may exchange it (default: yours, the owner's).
    #[arg(long, value_name = "UID")]
    pub holder_uid: Option<u32>,
    /// Let the holder ask for an exchange outside the scope, for you to approve.
    #[arg(long)]
    pub may_request: bool,
    /// Where to write the secret (mode 0600; default ./NAME.issuer); `-` for stdout, never a terminal.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
    /// Root: take the groups' members in without asking (an owner confirms them at a terminal).
    #[arg(short, long)]
    pub yes: bool,
}

/// The issuer commands.
#[derive(clap::Subcommand, Debug)]
pub enum Key {
    /// Make an issuer from your keyboard; writes its secret to a file only you read.
    Create(CreateArgs),
    /// Add sessions or groups to an issuer; a session added again is no longer barred.
    Add {
        /// The issuer's name.
        name: String,
        #[command(flatten)]
        scope: ScopeArgs,
        /// The bits for new sessions and groups that name none (default: the issuer's own):
        ///   l  live observation: output as it arrives
        ///   r  read: the session's history, replay and search
        ///   x  execute: a whole line at a clear prompt
        /// An issuer never gives w (raw keystrokes, which do not include x); none of these bits deletes anything.
        #[arg(long, value_name = "BITS", value_parser = bits, verbatim_doc_comment)]
        bits: Option<String>,
        /// Hidden alias of --bits, in words: read, read:live, run.
        #[arg(long, hide = true, value_parser = bits, conflicts_with = "bits")]
        allow: Option<String>,
        /// Root: take the groups' members in without asking (an owner confirms them at a
        /// terminal).
        #[arg(short, long)]
        yes: bool,
    },
    /// Move an issuer's expiry to a time from now, earlier or later; its scope is unchanged.
    Extend {
        /// The issuer's name.
        name: String,
        /// How long from now it lives: 90d, 12h, or seconds; at most 366d.
        #[arg(long, value_parser = lifetime)]
        expires: u64,
        /// Root: the issuer's owner, when more than one user has an issuer of that name.
        #[arg(long, value_name = "UID")]
        uid: Option<u32>,
        /// Refuse, changing nothing, unless the new expiry is later than the issuer's.
        #[arg(long)]
        later_only: bool,
    },
    /// Revoke an issuer, ending every token it was exchanged for.
    Revoke {
        /// The issuer's name.
        name: String,
        /// Root: the issuer's owner, when more than one user has an issuer of that name.
        #[arg(long, value_name = "UID")]
        uid: Option<u32>,
    },
    /// Your issuers, with their scope and state.
    List {
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
    },
    /// One issuer in full: its scope, holder, and recent uses.
    Show {
        /// The issuer's name.
        name: String,
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
    },
    /// The holder (TTX_ISSUER_FILE or TTX_ISSUER): ask the owner for one exchange outside the scope.
    Request {
        /// The session, by id.
        #[arg(long, value_name = "ID")]
        session: String,
        /// The bits wanted there:
        ///   l  live observation: output as it arrives
        ///   r  read: the session's history, replay and search
        ///   x  execute: a whole line at a clear prompt
        /// An issuer never gives w (raw keystrokes, which do not include x); none of these bits deletes anything.
        #[arg(
            long,
            value_name = "BITS",
            value_parser = bits,
            required_unless_present = "allow",
            verbatim_doc_comment
        )]
        bits: Option<String>,
        /// Hidden alias of --bits, in words: read, read:live, run.
        #[arg(long, hide = true, value_parser = bits, conflicts_with = "bits")]
        allow: Option<String>,
        /// Why, for the owner to read.
        #[arg(required = true, trailing_var_arg = true)]
        reason: Vec<String>,
    },
    /// Requests made of your issuers.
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
        Key::Add {
            name,
            scope,
            allow,
            bits,
            yes,
        } => {
            let bits = caps::named(bits, allow, "");
            let groups = !scope.group.is_empty();
            let (entries, uid) = entries(scope)?;
            let mut req = AddToKeyRequest {
                name,
                scope: entries,
                uid,
                bits,
                ..AddToKeyRequest::default()
            };
            if groups {
                let dry = AddToKeyRequest {
                    dry_run: true,
                    ..req.clone()
                };
                req.members = confirm(yes, "Add them?", || {
                    call(async move |mut c| c.add_to_key(dry).await)
                })?;
                req.confirmed = true;
            } else {
                refuse_yes(yes)?;
            }
            let key = call(async move |mut c| c.add_to_key(req).await)?;
            print!("{}", show(&key, false));
            eprint!("{}", captured(&key, groups));
            Ok(())
        }
        Key::Extend {
            name,
            expires,
            uid,
            later_only,
        } => {
            // A ttxd from before `later_only` ignores it: refuse here too, so it cannot bring
            // the issuer earlier.
            let now = crate::now_unix_ns();
            let until = now.saturating_add(expires.saturating_mul(1_000_000_000));
            if later_only && lives_until(&list(name.clone())?, uid, until, now) {
                return Err(refused(
                    "invalid",
                    format!("issuer {name} already lives that long or longer"),
                ));
            }
            let key = call(async move |mut c| {
                c.extend_key(ExtendKeyRequest {
                    name,
                    ttl_secs: expires,
                    uid,
                    later_only,
                    ..ExtendKeyRequest::default()
                })
                .await
            })?;
            eprintln!(
                "ttx: issuer {} lives until {}",
                key.name,
                crate::time(key.expires_unix_ns)
            );
            Ok(())
        }
        Key::Revoke { name, uid } => {
            let key = call(async move |mut c| c.revoke_key(RevokeKeyRequest { name, uid }).await)?;
            eprintln!("ttx: issuer {} revoked; its tokens ended", key.name);
            Ok(())
        }
        Key::List { json } => {
            let keys = list(String::new())?;
            if json {
                let now = crate::now_unix_ns();
                let items = keys.iter().map(|k| key_json(k, now)).collect();
                return crate::json::print_items("ttx.issuer.list/1", items);
            }
            for k in keys {
                println!("{}", line(&k));
            }
            Ok(())
        }
        Key::Show { name, json } => {
            let keys = list(name.clone())?;
            if keys.is_empty() {
                return Err(refused("not_found", format!("no issuer named {name}")));
            }
            if json {
                // Root may see one of the name for each of several owners.
                let [k] = keys.as_slice() else {
                    let owners: Vec<String> =
                        keys.iter().map(|k| k.owner_uid.to_string()).collect();
                    let why = format!(
                        "issuers named {name} are uids {}'s: show one owner's as that user",
                        owners.join(", ")
                    );
                    return Err(refused("invalid", why));
                };
                return crate::json::print("ttx.issuer.show/1", key_json(k, crate::now_unix_ns()));
            }
            for k in keys {
                print!("{}", show(&k, true));
            }
            Ok(())
        }
        Key::Request {
            session,
            allow,
            bits,
            reason,
        } => {
            let bits = caps::named(bits, allow, "");
            let key = secret()?.context("set TTX_ISSUER_FILE (or TTX_ISSUER) to the issuer")?;
            let session = crate::session::id_of(&session)?;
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
                "ttx: request {} waits for uid {} (`ttx issuer requests`)",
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

/// `ttx issuer create`: the issuer's secret goes to a 0600 file (or a stdout
/// that is not a terminal), never the screen, where it would be recorded.
fn create(args: CreateArgs) -> anyhow::Result<()> {
    let CreateArgs {
        name,
        scope,
        follow,
        allow,
        bits,
        expires,
        holder_uid,
        may_request,
        out,
        yes,
    } = args;
    let bits = caps::named(bits, allow, caps::KEY_DEFAULT);
    let out = out.unwrap_or_else(|| PathBuf::from(format!("{name}.issuer")));
    let to_stdout = out.as_os_str() == "-";
    if to_stdout {
        crate::grant::refuse_terminal("ttx issuer create --out - > FILE")?;
    }
    let groups = !scope.group.is_empty();
    let (entries, uid) = entries(scope)?;
    let mut req = CreateKeyRequest {
        name,
        scope: entries,
        follow,
        bits,
        ttl_secs: expires,
        holder_uid,
        may_request,
        uid,
        ..CreateKeyRequest::default()
    };
    // Confirmed before the file is made, so a no leaves nothing behind.
    if groups {
        let dry = CreateKeyRequest {
            dry_run: true,
            ..req.clone()
        };
        req.members = confirm(yes, "Create it?", || {
            call(async move |mut c| c.create_key(dry).await).map(|r| r.key.unwrap_or_default())
        })?;
        req.confirmed = true;
    } else {
        refuse_yes(yes)?;
    }
    // A directory the secret's path names and that is not there is made, for the owner alone.
    if let Some(dir) = out.parent().filter(|_| !to_stdout) {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| {
                format!(
                    "make the directory {} for the issuer's secret",
                    dir.display()
                )
            })?;
    }
    // Made before the issuer, so a path that cannot be written costs nothing.
    let mut file = if to_stdout {
        None
    } else {
        Some(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&out)
                .with_context(|| format!("create {} for the issuer's secret", out.display()))?,
        )
    };
    let made = call(async move |mut c| c.create_key(req).await);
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
            "ttx: the secret is in {}: hand it to the holder as TTX_ISSUER_FILE",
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
    let id = crate::session::id_of(session)?;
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

/// The session `session` names, and a token on it for the issuer in TTX_ISSUER_FILE
/// or TTX_ISSUER, with `bits` (empty: all the issuer gives there); `None` without a
/// issuer set.
pub fn exchange(session: &str, bits: &str) -> anyhow::Result<Option<(Id, String)>> {
    let Some(key) = secret()? else {
        return Ok(None);
    };
    let session = crate::session::id_of(session)?;
    let bits = bits.to_owned();
    let g = call(async move |mut c| {
        c.exchange_key(ExchangeKeyRequest {
            key,
            session: session.to_bytes().to_vec(),
            bits,
        })
        .await
    })?;
    Ok(Some((session, g.token)))
}

/// `ttx send S`: the daemon exchanges the issuer (or uses
/// again the grant it last did there) and hands the line to the session's
/// proxy, which checks the grant and the line as from any client. No token
/// reaches this process. The session it went to.
pub fn submit(session: &str, text: String, wait_ms: u32) -> anyhow::Result<Id> {
    let key = secret()?
        .context("--session submits with an issuer: set TTX_ISSUER_FILE (or TTX_ISSUER)")?;
    let session = crate::session::id_of(session)?;
    let r = call(async move |mut c| {
        c.relay_submit(RelaySubmitRequest {
            key,
            session: session.to_bytes().to_vec(),
            text,
            wait_ms,
        })
        .await
    })?;
    if !r.typed {
        let why = format!("refused: {}", clean(&r.refused));
        return Err(crate::json::refused("refused", why));
    }
    Ok(session)
}

/// The variables an issuer's secret is read from, each with the name it had before.
pub(crate) const SECRET_ENV: [(&str, &str); 2] = [
    ("TTX_ISSUER_FILE", "TTX_KEY_FILE"),
    ("TTX_ISSUER", "TTX_KEY"),
];

/// Every name an issuer's secret has been set under: what `ttx shell` and a notification
/// keep from the programs they start.
pub(crate) fn secret_env(name: &std::ffi::OsStr) -> bool {
    SECRET_ENV
        .iter()
        .any(|(new, old)| name == *new || name == *old)
}

/// Whether the caller selected issuer authorization: under an old name too, which
/// [`secret`] then refuses, so that a send never goes out as the owner's instead.
pub(crate) fn configured() -> bool {
    std::env::vars_os().any(|(k, _)| secret_env(&k))
}

/// The issuer's secret: from the file TTX_ISSUER_FILE names (systemd's
/// LoadCredential puts one there), else TTX_ISSUER; never an argument, which
/// any user could read. A variable set under its old name alone is refused.
fn secret() -> anyhow::Result<Option<String>> {
    let set = |name: &str| std::env::var_os(name).is_some();
    for (new, old) in SECRET_ENV {
        anyhow::ensure!(
            set(new) || !set(old),
            "{old} is now {new}: set that instead"
        );
    }
    if let Some(path) = std::env::var_os("TTX_ISSUER_FILE") {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read TTX_ISSUER_FILE {}", PathBuf::from(&path).display()))?;
        return Ok(Some(text.trim().to_owned()));
    }
    std::env::var_os("TTX_ISSUER")
        .map(|k| {
            k.into_string()
                .map_err(|_| anyhow::anyhow!("TTX_ISSUER is not valid UTF-8"))
        })
        .transpose()
}

/// `--session S[:BITS]` and `--group G[:BITS]` as scope entries.
fn entries(scope: ScopeArgs) -> anyhow::Result<(Vec<KeyScope>, Option<u32>)> {
    let mut out = Vec::new();
    for s in &scope.session {
        let (name, bits) = target(s)?;
        out.push(KeyScope {
            session: crate::session::id_of(name)?.to_bytes().to_vec(),
            bits,
            ..KeyScope::default()
        });
    }
    for g in &scope.group {
        let (group, bits) = target(g)?;
        out.push(KeyScope {
            group: group.into(),
            bits,
            ..KeyScope::default()
        });
    }
    Ok((out, scope.uid))
}

/// A `NAME[:BITS]` value: the name, and its letters (empty: none named).
fn target(s: &str) -> anyhow::Result<(&str, String)> {
    let (name, bits) = s.split_once(':').unwrap_or((s, ""));
    let bits = caps::parse_suffix(bits).map_err(|e| anyhow::anyhow!("{s}: {e}"))?;
    Ok((name, bits))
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
            .map_err(crate::json::status)
    })
}

/// An issuer's state as the listing says it: since when revoked, expired, or until when live.
fn state(k: &KeyInfo) -> String {
    match key_state(k, crate::now_unix_ns()) {
        "revoked" => format!("revoked {}", crate::time(k.revoked_unix_ns)),
        "expired" => "expired".into(),
        _ => format!("until {}", crate::time(k.expires_unix_ns)),
    }
}

/// Whether a live issuer among `keys` (of owner `uid`, any owner's for `None`)
/// already expires at or after `until`: a revoked or expired one of the same
/// name, which a new issuer may reuse, is not the one an extension moves.
fn lives_until(keys: &[KeyInfo], uid: Option<u32>, until: u64, now: u64) -> bool {
    keys.iter()
        .filter(|k| key_state(k, now) == "live")
        .filter(|k| uid.is_none_or(|u| k.owner_uid == u))
        .any(|k| k.expires_unix_ns >= until)
}

/// `live`, `expired` or `revoked`, as `--json` says it.
fn key_state(k: &KeyInfo, now: u64) -> &'static str {
    if k.revoked {
        "revoked"
    } else if now >= k.expires_unix_ns {
        "expired"
    } else {
        "live"
    }
}

/// An issuer for `--json`: `ttx issuer list`'s items and `ttx issuer show`'s object.
fn key_json(k: &KeyInfo, now: u64) -> Value {
    use crate::json::{bits as bits_json, id, text, time};
    let state = key_state(k, now);
    let sessions: Vec<Value> = k
        .sessions
        .iter()
        .map(|s| {
            json!({
                "id": id(&s.id),
                "name": text(&s.name),
                "bits": bits_json(&s.bits),
                "barred": k.barred.contains(&s.id),
            })
        })
        .collect();
    let groups: Vec<Value> = k
        .groups
        .iter()
        .map(|g| json!({ "group": g.group, "bits": bits_json(&g.bits) }))
        .collect();
    let uses: Vec<Value> = k
        .uses
        .iter()
        .map(|u| {
            json!({
                "time": time(u.unix_ns),
                "holder_uid": u.holder_uid,
                "pid": u.pid,
                "exe": text(&u.exe),
                "session": id(&u.session),
                // Recorded before uses held the bits given: all the issuer gave.
                "bits": (!u.bits.is_empty()).then(|| caps::show(&u.bits)),
            })
        })
        .collect();
    json!({
        "id": id(&k.id),
        "name": k.name,
        "state": state,
        "owner_uid": k.owner_uid,
        "holder_uid": k.holder_uid,
        // An older daemon's key made before its own bits were kept gives x.
        "bits": caps::show(if k.bits.is_empty() { "x" } else { &k.bits }),
        "follow": k.follow,
        "may_request": k.may_request,
        "created": time(k.created_unix_ns),
        "created_by": text(&k.created_by),
        "expires": time(k.expires_unix_ns),
        "last_used": time(k.last_used_unix_ns),
        "revoked_at": time(k.revoked_unix_ns),
        "sessions": sessions,
        "groups": groups,
        "uses": uses,
    })
}

/// An issuer on one line, for `ttx issuer list`.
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

/// An issuer in full; with `uses`, its recent uses.
fn show(k: &KeyInfo, uses: bool) -> String {
    let mut out = format!(
        "issuer {} ({})\n  owner uid {}, holder uid {}\n  created {} by {}\n  {}, giving {} where \
         nothing else is named\n",
        k.name,
        id(&k.id),
        k.owner_uid,
        k.holder_uid,
        crate::time(k.created_unix_ns),
        clean(&k.created_by),
        state(k),
        // An older daemon's key made before its own bits were kept gives x.
        caps::show(if k.bits.is_empty() { "x" } else { &k.bits })
    );
    for s in &k.sessions {
        let barred = k.barred.contains(&s.id);
        out += &format!(
            "  session {} {:<3} {}{}\n",
            id(&s.id),
            caps::show(&s.bits),
            clean(&s.name),
            if barred { " (barred)" } else { "" }
        );
    }
    for g in &k.groups {
        out += &format!(
            "  group {} {}{}\n",
            g.group,
            caps::show(&g.bits),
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
                // Recorded before uses held the bits given: all the issuer gave.
                if u.bits.is_empty() {
                    "all".into()
                } else {
                    caps::show(&u.bits)
                }
            );
        }
    }
    out
}

/// `--yes` is root's: an owner confirms a group's members by hand.
fn refuse_yes(yes: bool) -> anyhow::Result<()> {
    // SAFETY: geteuid cannot fail.
    anyhow::ensure!(
        !yes || unsafe { libc::geteuid() } == 0,
        "--yes is root's: confirm a group's members at your terminal"
    );
    Ok(())
}

/// Have the owner confirm what a create or add's groups would take in: the
/// daemon's dry run (`dry`) shown, then `question` answered by hand at a
/// terminal, or root's `yes`. The session ids shown, for the daemon to take
/// in exactly those (one that joined since is not; one that ended, skipped).
fn confirm(
    yes: bool,
    question: &str,
    dry: impl FnOnce() -> anyhow::Result<KeyInfo>,
) -> anyhow::Result<Vec<Vec<u8>>> {
    refuse_yes(yes)?;
    // SAFETY: isatty only queries the descriptor.
    let tty = unsafe { libc::isatty(0) } == 1;
    anyhow::ensure!(
        yes || tty,
        "a group's members are confirmed at a terminal: run it at yours{}",
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            ", or add --yes"
        } else {
            ""
        }
    );
    // SAFETY: getpgrp, getpid and tcgetpgrp only query.
    let own_job = unsafe {
        libc::getpgrp() == libc::getpid() as libc::pid_t && libc::tcgetpgrp(0) == libc::getpgrp()
    };
    // SAFETY: geteuid cannot fail.
    anyhow::ensure!(
        yes || own_job || unsafe { libc::geteuid() } == 0,
        "run `ttx issuer` as a command of its own at your shell's prompt, not inside $(...): \
         its confirmation is attested as typed by you"
    );
    let shown = dry()?;
    eprint!("{}", members(&shown.captured, crate::now_unix_ns(), true));
    if !yes {
        eprint!("{question} [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        anyhow::ensure!(
            matches!(answer.trim(), "y" | "Y" | "yes"),
            "nothing changed"
        );
    }
    Ok(shown.captured.into_iter().map(|m| m.id).collect())
}

/// A session started this recently is flagged: it may have been put in the
/// group to be taken in.
const RECENT_NS: u64 = 5 * 60 * 1_000_000_000;

/// The sessions a create or add's groups take in (`before`: would take in),
/// one a line: name, id, its terminal, when and where from it was started.
fn members(captured: &[GroupMember], now: u64, before: bool) -> String {
    let takes = if before { "would take in" } else { "took in" };
    if captured.is_empty() {
        return format!(
            "ttx: the groups {takes} no running session (never an agent's: name one with \
             --session)\n"
        );
    }
    let mut out = format!("ttx: the groups {takes}:\n");
    let shown = |s: &str| {
        if s.is_empty() {
            "-".to_owned()
        } else {
            clean(s)
        }
    };
    for m in captured {
        let unknown = m.started_unix_ns == 0 || m.started_from.is_empty();
        out += &format!(
            "  {} {} {:<3} on {} started {} from {}{}\n",
            shown(&m.name),
            id(&m.id),
            caps::show(&m.bits),
            shown(&m.terminal),
            if m.started_unix_ns == 0 {
                "at an unknown time".to_owned()
            } else {
                crate::time(m.started_unix_ns)
            },
            if m.started_from.is_empty() {
                "somewhere unknown".to_owned()
            } else {
                clean(&m.started_from)
            },
            // Missing evidence is shown as a warning, never as an old, safe start.
            if unknown {
                "  <- where or when it started is unknown"
            } else if now.saturating_sub(m.started_unix_ns) < RECENT_NS {
                "  <- started in the last 5 minutes"
            } else {
                ""
            }
        );
    }
    out
}

/// What a create or add's groups took in, for the owner to check.
fn captured(k: &KeyInfo, groups: bool) -> String {
    if groups {
        members(&k.captured, crate::now_unix_ns(), false)
    } else {
        String::new()
    }
}

fn request_line(r: &KeyRequestInfo) -> String {
    format!(
        "{}  {:<8} issuer {} (uid {}) by uid {}: {} on session {} {}  \"{}\"",
        id(&r.id),
        r.state,
        r.key_name,
        r.owner_uid,
        r.holder_uid,
        caps::show(&r.bits),
        id(&r.session),
        clean(&r.session_name),
        clean(&r.reason)
    )
}

fn id(b: &[u8]) -> String {
    <[u8; 16]>::try_from(b).map_or_else(|_| "?".into(), |b| Id::from_bytes(b).to_string())
}

/// An issuer's `--bits` (or `--allow`) value: some of `lrx`, or the word alias, as letters.
fn bits(s: &str) -> Result<String, String> {
    caps::parse_key(s)
}

/// An issuer's lifetime: 90d, 12h, 10m, or seconds.
fn lifetime(s: &str) -> Result<u64, String> {
    ttx_log::parse_age(s)
        .filter(|&s| s > 0)
        .ok_or_else(|| "takes 90d, 12h, 10m, or seconds".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_only_check_counts_only_the_live_key_of_that_name() {
        let now = 1_000;
        let key = |owner_uid, expires_unix_ns, revoked| KeyInfo {
            name: "ci".into(),
            owner_uid,
            expires_unix_ns,
            revoked,
            ..KeyInfo::default()
        };
        // `ci` made for 30 days and revoked, made again for an hour, asked for 7 days.
        let keys = [key(1000, 30_000, true), key(1000, 2_000, false)];
        assert!(
            !lives_until(&keys, Some(1000), 8_000, now),
            "revoked one ignored"
        );
        assert!(!lives_until(&keys, None, 8_000, now));
        assert!(
            lives_until(&keys, Some(1000), 1_500, now),
            "the live one counts"
        );
        let expired = [key(1000, 999, false)];
        assert!(
            !lives_until(&expired, Some(1000), 500, now),
            "expired ignored"
        );
        let others = [key(1001, 30_000, false), key(1000, 2_000, false)];
        assert!(
            !lives_until(&others, Some(1000), 8_000, now),
            "another owner's"
        );
        assert!(
            lives_until(&others, None, 8_000, now),
            "root, no --uid: any owner's"
        );
    }

    #[test]
    fn the_owner_is_shown_each_member_and_a_recent_one_is_flagged() {
        let mut k = KeyInfo::default();
        assert_eq!(captured(&k, false), "", "no group named");
        assert!(captured(&k, true).contains("never an agent's"));
        let now = 10_000 * 1_000_000_000;
        let member = |name: &str, started_unix_ns, from: &str| GroupMember {
            id: Id::from_bytes([1; 16]).to_bytes().to_vec(),
            name: name.into(),
            bits: "x".into(),
            terminal: "pts/9".into(),
            started_unix_ns,
            started_from: from.into(),
        };
        k.captured = vec![
            member("build\x1b", now - 3600 * 1_000_000_000, "pts/3"),
            member("", now - 60 * 1_000_000_000, "detached"),
            member("old", 0, "pts/3"),
            member("old", now - 3600 * 1_000_000_000, ""),
        ];
        let said = members(&k.captured, now, true);
        let lines: Vec<&str> = said.lines().collect();
        assert!(lines[0].contains("would take in"), "{said}");
        let id = Id::from_bytes([1; 16]).to_string();
        assert!(
            lines[1].starts_with(&format!("  build? {id} x   on pts/9 started "))
                && lines[1].ends_with("from pts/3"),
            "{said}"
        );
        assert!(
            lines[2].starts_with(&format!("  - {id}"))
                && lines[2].ends_with("from detached  <- started in the last 5 minutes"),
            "{said}"
        );
        assert!(
            lines[3].contains("started at an unknown time from pts/3  <- where or when")
                && lines[4]
                    .ends_with("from somewhere unknown  <- where or when it started is unknown"),
            "{said}"
        );
    }

    #[test]
    fn a_target_names_its_bits_in_letters_or_the_word_alias() {
        let read = |s| target(s).map_err(|e| e.to_string());
        assert_eq!(read("build").unwrap(), ("build", String::new()));
        assert_eq!(read("build:rx").unwrap(), ("build", "rx".into()));
        assert_eq!(read("ci:xl").unwrap(), ("ci", "lx".into()));
        assert_eq!(read("ci:read+run").unwrap(), ("ci", "rx".into()));
        assert_eq!(read("ci:read:live").unwrap(), ("ci", "l".into()));
        let w = read("ci:w").unwrap_err();
        assert!(
            w.contains("w (write raw keystrokes)") && w.contains("an issuer gives"),
            "{w}"
        );
        assert!(read("ci:input").is_err());
        assert_eq!(bits("rl"), Ok("lr".into()));
        assert_eq!(bits("read,read:live"), Ok("lr".into()));
        assert!(bits("rw").is_err());
        assert!(
            read("ci:read:since-issue")
                .unwrap_err()
                .contains("not yet supported")
        );
    }

    #[test]
    fn a_key_is_shown_as_documented() {
        use ttx_api::v1::{KeySession, KeyUse};
        let session = Id::from_u128(5).to_bytes().to_vec();
        let key = KeyInfo {
            id: Id::from_u128(6).to_bytes().to_vec(),
            name: "ci".into(),
            owner_uid: 1000,
            holder_uid: 1001,
            sessions: vec![KeySession {
                id: session.clone(),
                bits: "xr".into(),
                name: "build".into(),
            }],
            groups: vec![KeyScope {
                group: "deploy".into(),
                bits: "x".into(),
                ..KeyScope::default()
            }],
            expires_unix_ns: 2_000_000_000_000_000_000,
            created_unix_ns: 1_000_000_000_000_000_000,
            uses: vec![KeyUse {
                unix_ns: 1_500_000_000_000_000_000,
                holder_uid: 1001,
                pid: 42,
                exe: "/usr/bin/ttx".into(),
                session: session.clone(),
                bits: String::new(),
            }],
            barred: vec![session],
            ..KeyInfo::default()
        };
        let shown = key_json(&key, 1_600_000_000_000_000_000);
        let json = crate::json::object("ttx.issuer.show/1", shown.clone());
        crate::contract::assert_documented(&json);
        assert_eq!(json["state"], "live");
        assert_eq!(
            json["bits"], "x",
            "an issuer from before its bits were kept"
        );
        assert_eq!(json["sessions"][0]["bits"], "rx");
        assert_eq!(json["sessions"][0]["barred"], true);
        assert_eq!(json["uses"][0]["bits"], Value::Null);
        assert_eq!(json["last_used"], Value::Null);
        let list = crate::json::object("ttx.issuer.list/1", json!({ "items": [shown] }));
        crate::contract::assert_documented(&list);
        assert_eq!(
            key_json(&key, 2_000_000_000_000_000_000)["state"],
            "expired"
        );
    }

    #[test]
    fn yes_is_roots_alone() {
        // SAFETY: geteuid cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        assert!(refuse_yes(false).is_ok());
        assert_eq!(refuse_yes(true).is_ok(), root);
        if !root {
            let refused = confirm(true, "Create it?", || panic!("no dry run once refused"));
            assert!(refused.unwrap_err().to_string().contains("--yes is root's"));
        }
    }
}
