//! The service-key handlers (`crate::keys`): keys are made, widened,
//! revoked and requests decided by the sessions' owner typed by hand, or
//! root; a holder exchanges one for an ordinary grant on one live session
//! and, of another uid, has the daemon hand its lines to that session's
//! proxy, whose own checks decide them.

use super::*;
use crate::keys::{Keys, NewKey, Session, id_of};
use ttx_api::v1::{
    AddSessionGroupReply, AddSessionGroupRequest, AddToKeyRequest, CreateKeyReply,
    CreateKeyRequest, DecideKeyRequestRequest, ExchangeKeyRequest, ExtendKeyRequest,
    KeyAccessRequest, KeyInfo, KeyRequestInfo, KeyScope, KeyUse, ListKeyRequestsReply,
    ListKeysReply, ListKeysRequest, ListSessionGroupsReply, ListSessionGroupsRequest,
    RelaySubmitReply, RelaySubmitRequest, RevokeKeyRequest, SessionGroups,
};

/// A key's scope from a request.
#[derive(Debug, Default)]
struct Scope {
    /// Sessions by id, each with the bits it gives.
    sessions: Vec<(Id, String)>,
    /// Groups by name, each with its bits.
    groups: Vec<(String, String)>,
    /// The sessions named by hand (not as a group's members).
    named: Vec<Id>,
    /// The sessions a group took in, each once: shown to the owner.
    captured: Vec<Id>,
}

/// Relayed lines waiting on a proxy at once: each holds a blocking thread
/// for as long as it waits for a clear prompt.
static RELAYS_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
const RELAYS_PER_UID: usize = 4;
const RELAYS: usize = 32;
/// Scans of `/proc` for sessions running at once: each asks every proxy.
static SCANS_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
const SCANS_PER_UID: usize = 2;
const SCANS: usize = 8;
/// A grant given again has at least this long left.
const REUSE_LEFT_NS: u64 = 60_000_000_000;

/// A place for one `/proc` scan of `uid`'s.
fn scan_slot(uid: u32) -> Result<UserSlot, Status> {
    UserSlot::take(&SCANS_RUNNING, uid, SCANS_PER_UID, SCANS)
        .ok_or_else(|| Status::resource_exhausted("too many session lookups running: try again"))
}

/// What an exchange gave: the grant, its token, and the decision when it
/// was made just now (`None`: the last one's grant, given again).
#[derive(Debug)]
struct Exchanged {
    grant: crate::grants::Grant,
    token: String,
    fresh: Option<crate::keys::Exchange>,
}

/// Exchange `secret` for a grant with `bits` on `session` at `proxy`, or
/// give again the one it last got there while it lives (a minute at
/// least, on the same proxy, unbarred): a holder's every line or watch
/// would otherwise take one of the key's few places for an hour. An
/// approved request's grant is given again so, for its life.
#[expect(clippy::too_many_arguments, reason = "one exchange's parties")]
fn exchange_or_reuse(
    keys: &mut Keys,
    grants: &mut crate::grants::Grants,
    secret: &str,
    uid: u32,
    session: &Session,
    proxy: Proxy,
    bits: &str,
    used: KeyUse,
    now: u64,
) -> Result<Exchanged, Status> {
    let key = keys
        .held(secret, uid, now)
        .map_err(Status::permission_denied)?;
    let (key_id, owner) = (id_of(&key.id), key.owner_uid);
    if keys.is_barred(key_id, session.id) {
        return Err(Status::permission_denied(crate::keys::BARRED));
    }
    if let Some(token) = keys.cached(key_id, session.id, bits)
        && let Ok(g) = grants.usable(token, uid, now)
        && g.proxy == proxy
        && g.expires_unix_ns.saturating_sub(now) >= REUSE_LEFT_NS
    {
        return Ok(Exchanged {
            grant: g.clone(),
            token: token.clone(),
            fresh: None,
        });
    }
    let ex = keys
        .authorize(secret, uid, session, bits, now)
        .map_err(Status::permission_denied)?;
    let left = ex.expires_unix_ns.saturating_sub(now) / 1_000_000_000;
    let ttl = crate::keys::GRANT_SECS.min(u32::try_from(left).unwrap_or(u32::MAX));
    if ttl == 0 {
        return Err(Status::permission_denied("the key ends within the second"));
    }
    // `r` is history and live output alike for a key's holder.
    let grant_bits = ex.bits.replace('r', "lr");
    let link = crate::grants::KeyLink {
        key: ex.key,
        session: session.id,
    };
    let (grant, token) = grants
        .issue_for_key(owner, &ex.name, &grant_bits, ttl, proxy, uid, link, now)
        .map_err(Status::resource_exhausted)?;
    if let Err(why) = keys.exchanged(&ex, used, now) {
        grants.forget(grant.id);
        return Err(Status::unavailable(why));
    }
    keys.cache(key_id, session.id, bits, token.clone());
    Ok(Exchanged {
        grant,
        token,
        fresh: Some(ex),
    })
}
/// The longest a relayed line waits for a clear prompt.
const RELAY_WAIT_MS: u32 = 60_000;

/// Who acts on keys, and as which owner: root names the owner, or means
/// the one uid `meant` gives (see [`one_owner`]); anyone else is the owner,
/// from a `ttx` typed at their own `ttx shell` (a key, like a token, is never
/// made by an agent the human started).
fn owner_of(
    live: &SharedLive,
    uid: u32,
    pid: u32,
    peer: &PeerPin,
    named: Option<u32>,
    what: &str,
    meant: impl FnOnce() -> Result<u32, Status>,
) -> Result<(u32, String), Status> {
    if uid == 0 {
        let owner = match named {
            Some(owner) => owner,
            None => meant()?,
        };
        return Ok((owner, "root".into()));
    }
    if named.is_some_and(|n| n != uid) {
        return Err(Status::permission_denied(
            "only root acts on another user's keys",
        ));
    }
    Ok((uid, by_hand_or_root(live, uid, pid, peer, what)?))
}

/// The one owner of `uids` (what root's request names: a key's name, its
/// sessions), so root need not say `--uid` when only one user could be
/// meant; refused, naming them, when several could, and when none does.
fn one_owner(mut uids: Vec<u32>, subject: &str) -> Result<u32, Status> {
    uids.sort_unstable();
    uids.dedup();
    match uids.as_slice() {
        [one] => Ok(*one),
        [] => Err(Status::invalid_argument(format!(
            "no user has {subject}: name the owner with --uid"
        ))),
        many => Err(Status::failed_precondition(format!(
            "{subject} is more than one user's (uid {}): name the owner with --uid",
            many.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", uid ")
        ))),
    }
}

/// The owner a root request naming none means: when `widening` a key,
/// whoever has a live key called `name`; for a new key, whoever runs the
/// sessions it names by id. Never a group's members: any user can start a
/// session in any group, so root's key would be whoever's did; a key that
/// names only groups needs `--uid`.
fn owner_meant(
    keys: &Keys,
    (name, widening): (&str, bool),
    entries: &[KeyScope],
    live: &[(Proxy, u32, Session)],
    now: u64,
) -> Result<u32, Status> {
    if widening {
        return one_owner(keys.owners(name, now), &format!("a live key named {name}"));
    }
    if entries.iter().all(|e| e.session.is_empty()) {
        let mut members: Vec<String> = live
            .iter()
            .filter(|(_, _, s)| entries.iter().any(|e| s.groups.contains(&e.group)))
            .map(|(_, uid, _)| format!("uid {uid}"))
            .collect();
        members.sort_unstable();
        members.dedup();
        return Err(Status::invalid_argument(format!(
            "a key that names only groups is made for the owner --uid names{}",
            if members.is_empty() {
                String::new()
            } else {
                format!(
                    " (the groups' running members are {}'s)",
                    members.join(", ")
                )
            }
        )));
    }
    let named = live
        .iter()
        .filter(|(_, _, s)| entries.iter().any(|e| e.session == s.id.to_bytes()))
        .map(|(_, uid, _)| *uid)
        .collect();
    one_owner(named, "the sessions named")
}

/// Root, or a `ttx` typed at the caller's own `ttx shell`: who, for the record.
fn by_hand_or_root(
    live: &SharedLive,
    uid: u32,
    pid: u32,
    peer: &PeerPin,
    what: &str,
) -> Result<String, Status> {
    if uid == 0 {
        return Ok("root".into());
    }
    let (_, index) = typed_by_hand(live, pid, peer, what)?;
    Ok(format!("uid {uid} on pts{index}"))
}

/// Every live session of `owner` (every user's for `None`): each process
/// of that uid running the configured `ttx` that answers as a proxy, checked
/// as a grant's proxy is before and after it is asked.
fn live_sessions(owner: Option<u32>, binary: &Path) -> Vec<(Proxy, u32, Session)> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let (Some(uid), Some(start)) = (crate::live::uid_of(pid), crate::live::start_ticks(pid))
        else {
            continue;
        };
        let proxy = Proxy { pid, start };
        if owner.is_some_and(|o| o != uid) || require_configured_proxy(proxy, binary).is_err() {
            continue;
        }
        let Some((id, agent, groups)) = crate::proxyctl::session_info(pid) else {
            continue;
        };
        if require_read_proxy(proxy, uid).is_ok() && require_configured_proxy(proxy, binary).is_ok()
        {
            out.push((proxy, uid, Session { id, agent, groups }));
        }
    }
    out
}

/// The one live session `id`; refused when none or two proxies claim it.
fn live_session(
    owner: Option<u32>,
    id: Id,
    binary: &Path,
) -> Result<(Proxy, u32, Session), Status> {
    let all = live_sessions(owner, binary);
    one_claim(&all, id).cloned()
}

/// The one of `all` that is session `id`; refused when none or two claim it.
fn one_claim(all: &[(Proxy, u32, Session)], id: Id) -> Result<&(Proxy, u32, Session), Status> {
    let mut found = all.iter().filter(|(_, _, s)| s.id == id);
    match (found.next(), found.next()) {
        (Some(one), None) => Ok(one),
        (None, _) => Err(Status::not_found(format!(
            "no live session {id} of the key's owner"
        ))),
        (Some(_), Some(_)) => Err(Status::failed_precondition(format!(
            "two proxies claim session {id}: refused"
        ))),
    }
}

/// A key's scope from a request: each session as named (one of `live`, the
/// owner's), each group with its live members now, by id; bits from the
/// entry, else `default`. A group never takes in a session an agent owns:
/// any program of the owner's can start one in the group just before the key
/// is made. The owner names one with `--session` to have it. That narrows
/// planting, it does not stop it (such a program can start a plain `ttx shell
/// --group` too): the reply lists what was taken in, for the owner to check.
fn scope_of(
    owner: u32,
    entries: &[KeyScope],
    default: &str,
    joined: &HashMap<Id, Vec<String>>,
    live: &[(Proxy, u32, Session)],
) -> Result<Scope, Status> {
    let mut scope = Scope::default();
    for e in entries {
        let bits = if e.bits.is_empty() { default } else { &e.bits }.to_owned();
        if e.session.is_empty() {
            let members = live.iter().filter(|(_, _, s)| {
                !s.agent
                    && (s.groups.contains(&e.group)
                        || joined.get(&s.id).is_some_and(|j| j.contains(&e.group)))
            });
            for (_, _, s) in members {
                scope.sessions.push((s.id, bits.clone()));
                if !scope.captured.contains(&s.id) {
                    scope.captured.push(s.id);
                }
            }
            scope.groups.push((e.group.clone(), bits));
        } else {
            let id = id_arg(&e.session, "a session id is 16 bytes")?;
            match live.iter().filter(|(_, _, s)| s.id == id).count() {
                1 => {
                    scope.sessions.push((id, bits));
                    scope.named.push(id);
                }
                0 => {
                    return Err(Status::not_found(format!(
                        "no live session {id} of uid {owner}"
                    )));
                }
                _ => {
                    return Err(Status::failed_precondition(format!(
                        "two proxies claim session {id}: refused"
                    )));
                }
            }
        }
    }
    Ok(scope)
}

impl Service {
    /// The keys, with what an earlier write could not save written again.
    fn keys(&self) -> Result<std::sync::MutexGuard<'_, Keys>, Status> {
        let mut keys = self
            .keys
            .lock()
            .map_err(|_| Status::internal("keys poisoned"))?;
        keys.retry_save();
        Ok(keys)
    }

    /// A key as shown: its sessions named from the daemon's own labels.
    fn shown(&self, mut key: KeyInfo) -> KeyInfo {
        if let Ok(labels) = self.labels.lock() {
            for s in &mut key.sessions {
                if let Ok(id) = <[u8; 16]>::try_from(s.id.as_slice()) {
                    let at = format!("owned/{}/{}", key.owner_uid, Id::from_bytes(id));
                    s.name = labels.get(&at).cloned().unwrap_or_default();
                }
            }
        }
        key
    }

    /// A create's or add's reply: the key as shown, with the sessions its
    /// groups took in just now.
    fn shown_with(&self, key: KeyInfo, captured: &[Id]) -> KeyInfo {
        let mut key = self.shown(key);
        // Each is one of the key's sessions now: `widen` put it there.
        key.captured = captured
            .iter()
            .filter_map(|id| key.sessions.iter().find(|s| s.id == id.to_bytes()))
            .cloned()
            .collect();
        key
    }

    /// The owner and scope of a create or add, decided off the async thread.
    async fn key_change(
        &self,
        (uid, pid): (u32, u32),
        peer: PeerPin,
        named: Option<u32>,
        (name, mut entries): (String, Vec<KeyScope>),
        bits: String,
        (what, widening): (&'static str, bool),
    ) -> Result<(u32, String, Scope), Status> {
        let live = Arc::clone(&self.live);
        let binary = self.tracking()?.proxy_binary()?;
        let keys = Arc::clone(&self.keys);
        let slot = scan_slot(uid)?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            // Root's view is everyone's, from which the owner may be inferred.
            let all = (uid == 0 && named.is_none()).then(|| live_sessions(None, &binary));
            let (owner, by) = owner_of(&live, uid, pid, &peer, named, what, || {
                let keys = keys.lock().map_err(|_| Status::internal("keys poisoned"))?;
                owner_meant(
                    &keys,
                    (&name, widening),
                    &entries,
                    all.as_deref().unwrap_or_default(),
                    now_unix_ns(),
                )
            })?;
            let running = match all {
                Some(all) => all.into_iter().filter(|(_, u, _)| *u == owner).collect(),
                None => live_sessions(Some(owner), &binary),
            };
            let joined = {
                let mut keys = keys.lock().map_err(|_| Status::internal("keys poisoned"))?;
                // What the key names already, named again without bits, keeps
                // its bits; anything new gets `bits`, else the key's own.
                keys.fill_bits(owner, &name, &mut entries, &bits, now_unix_ns());
                let ids: Vec<Id> = running.iter().map(|(_, _, s)| s.id).collect();
                keys.prune_joins(owner, &ids);
                keys.joined(owner)
            };
            Ok((
                owner,
                by,
                scope_of(owner, &entries, &bits, &joined, &running)?,
            ))
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
    }

    pub(super) async fn create_key_rpc(
        &self,
        request: Request<CreateKeyRequest>,
    ) -> Result<Response<CreateKeyReply>, Status> {
        let (uid, peer) = (caller(&request)?, peer_handle(&request));
        let req = request.into_inner();
        let bits = if req.bits.is_empty() {
            "x".into()
        } else {
            req.bits.clone()
        };
        let (owner, by, scope) = self
            .key_change(
                uid,
                peer,
                req.uid,
                (req.name.clone(), req.scope),
                bits.clone(),
                ("keys are made", false),
            )
            .await?;
        let uid = uid.0;
        let new = NewKey {
            owner,
            name: req.name,
            sessions: scope.sessions,
            groups: scope.groups,
            follow: req.follow,
            bits,
            ttl_secs: req.ttl_secs,
            holder: req.holder_uid.unwrap_or(owner),
            may_request: req.may_request,
            created_by: by,
        };
        let (key, secret) = self
            .keys()?
            .create(new, now_unix_ns())
            .map_err(Status::invalid_argument)?;
        self.audit(
            "key",
            uid,
            &format!("{} created: {}", describe(&key), scope_text(&key)),
        );
        Ok(Response::new(CreateKeyReply {
            key: Some(self.shown_with(key, &scope.captured)),
            secret,
        }))
    }

    pub(super) async fn add_to_key_rpc(
        &self,
        request: Request<AddToKeyRequest>,
    ) -> Result<Response<KeyInfo>, Status> {
        let (uid, peer) = (caller(&request)?, peer_handle(&request));
        let req = request.into_inner();
        let (owner, _, scope) = self
            .key_change(
                uid,
                peer,
                req.uid,
                (req.name.clone(), req.scope),
                // Empty: what the key gives there already, else its own bits.
                req.bits,
                ("keys are widened", true),
            )
            .await?;
        let uid = uid.0;
        let key = self
            .keys()?
            .add(
                owner,
                &req.name,
                scope.sessions,
                scope.groups,
                &scope.named,
                now_unix_ns(),
            )
            .map_err(Status::failed_precondition)?;
        self.audit(
            "key",
            uid,
            &format!("{} widened: {}", describe(&key), scope_text(&key)),
        );
        Ok(Response::new(self.shown_with(key, &scope.captured)))
    }

    pub(super) async fn extend_key_rpc(
        &self,
        request: Request<ExtendKeyRequest>,
    ) -> Result<Response<KeyInfo>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let live = Arc::clone(&self.live);
        let keys = Arc::clone(&self.keys);
        let name = req.name.clone();
        let (owner, by) = tokio::task::spawn_blocking(move || {
            owner_of(&live, uid, pid, &peer, req.uid, "keys are extended", || {
                let keys = keys.lock().map_err(|_| Status::internal("keys poisoned"))?;
                one_owner(
                    keys.owners(&name, now_unix_ns()),
                    &format!("a live key named {name}"),
                )
            })
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let (key, ended, unsaved) = extend(
            &mut *self.keys()?,
            &mut *self.grants()?,
            owner,
            (&req.name, req.ttl_secs),
            now_unix_ns(),
        )?;
        self.audit(
            "key",
            uid,
            &format!(
                "{} extended by {by} until {}{}",
                describe(&key),
                key.expires_unix_ns,
                ended.map_or_else(String::new, |n| format!(", earlier: {n} tokens ended"))
            ),
        );
        if let Some(why) = unsaved {
            return Err(Status::internal(format!(
                "the key ends earlier now and its tokens ended, but {why}: a daemon restart \
                 would bring the later expiry back; extend it again once the store is writable"
            )));
        }
        Ok(Response::new(self.shown(key)))
    }

    pub(super) async fn revoke_key_rpc(
        &self,
        request: Request<RevokeKeyRequest>,
    ) -> Result<Response<KeyInfo>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let live = Arc::clone(&self.live);
        let keys = Arc::clone(&self.keys);
        let name = req.name.clone();
        let (owner, by) = tokio::task::spawn_blocking(move || {
            owner_of(&live, uid, pid, &peer, req.uid, "keys are revoked", || {
                let keys = keys.lock().map_err(|_| Status::internal("keys poisoned"))?;
                one_owner(
                    keys.owners(&name, now_unix_ns()),
                    &format!("a live key named {name}"),
                )
            })
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        // Held while the grants go, so no exchange lands between the two.
        let mut keys = self.keys()?;
        let (key, unsaved) = keys
            .revoke(owner, &req.name, now_unix_ns())
            .map_err(Status::failed_precondition)?;
        let ended = self.grants()?.revoke_key(id_of(&key.id));
        drop(keys);
        self.audit(
            "key",
            uid,
            &format!(
                "{} revoked by {by}; {} tokens ended",
                describe(&key),
                ended.len()
            ),
        );
        if let Some(why) = unsaved {
            return Err(Status::internal(format!(
                "the key is revoked and its tokens ended, but {why}: a daemon restart would bring \
                 it back; revoke it again once the store is writable"
            )));
        }
        Ok(Response::new(self.shown(key)))
    }

    pub(super) async fn list_keys_rpc(
        &self,
        request: Request<ListKeysRequest>,
    ) -> Result<Response<ListKeysReply>, Status> {
        let (uid, _) = caller(&request)?;
        let name = request.into_inner().name;
        let keys = self.keys()?.list(uid, &name);
        Ok(Response::new(ListKeysReply {
            keys: keys.into_iter().map(|k| self.shown(k)).collect(),
        }))
    }

    pub(super) async fn exchange_key_rpc(
        &self,
        request: Request<ExchangeKeyRequest>,
    ) -> Result<Response<ttx_api::v1::Grant>, Status> {
        let (uid, pid) = caller(&request)?;
        let req = request.into_inner();
        let id = id_arg(&req.session, "a session id is 16 bytes")?;
        let (g, token) = self.key_grant(uid, pid, &req.key, id, &req.bits).await?;
        let mut reply = to_api(&g);
        reply.token = token;
        Ok(Response::new(reply))
    }

    /// A grant for the key `secret` on live session `id`, exchanged or given
    /// again (see [`exchange_or_reuse`]); an exchange is marked on the host
    /// segment.
    async fn key_grant(
        &self,
        uid: u32,
        pid: u32,
        secret: &str,
        id: Id,
        bits: &str,
    ) -> Result<(crate::grants::Grant, String), Status> {
        let owner = self
            .keys()?
            .held(secret, uid, now_unix_ns())
            .map_err(Status::permission_denied)?
            .owner_uid;
        let binary = self.tracking()?.proxy_binary()?;
        let slot = scan_slot(uid)?;
        let (proxy, _, session) = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            live_session(Some(owner), id, &binary)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map_or_else(|_| "?".into(), |p| p.to_string_lossy().into_owned());
        let now = now_unix_ns();
        let used = KeyUse {
            unix_ns: now,
            holder_uid: uid,
            pid,
            exe: exe.clone(),
            session: id.to_bytes().to_vec(),
            bits: bits.to_owned(),
        };
        // Keys held from the decision to the grant, so a revocation is
        // wholly before this or wholly after.
        let mut keys = self.keys()?;
        let out = exchange_or_reuse(
            &mut keys,
            &mut *self.grants()?,
            secret,
            uid,
            &session,
            proxy,
            bits,
            used,
            now,
        )?;
        drop(keys);
        if let Some(ex) = &out.fresh {
            self.audit(
                "key",
                uid,
                &format!(
                    "key {} (uid {owner}) exchanged by uid {uid} pid {pid} ({exe}) for token {}: \
                     {} on session {id}, proxy {}{}",
                    ex.name,
                    out.grant.id,
                    ex.bits,
                    proxy.pid,
                    ex.approval
                        .map_or_else(String::new, |a| format!(", by approval {a}"))
                ),
            );
        }
        Ok((out.grant, out.token))
    }

    pub(super) async fn relay_submit_rpc(
        &self,
        request: Request<RelaySubmitRequest>,
    ) -> Result<Response<RelaySubmitReply>, Status> {
        let (uid, pid) = caller(&request)?;
        let req = request.into_inner();
        let id = id_arg(&req.session, "a session id is 16 bytes")?;
        let (g, token) = self.key_grant(uid, pid, &req.key, id, "x").await?;
        let (proxy, owner, principal) = (g.proxy, g.owner_uid, g.principal);
        let binary = self.tracking()?.proxy_binary()?;
        let slot = UserSlot::take(&RELAYS_RUNNING, uid, RELAYS_PER_UID, RELAYS)
            .ok_or_else(|| Status::resource_exhausted("too many relayed lines waiting"))?;
        let wait_ms = req.wait_ms.min(RELAY_WAIT_MS);
        // The grant goes with the line: the proxy checks it, as from any client.
        let submit = ttx_frame::queue::Submit {
            text: req.text,
            grant: token,
            // For the proxy's record of a refusal; the grant names who typed.
            principal: principal.clone(),
            wait_ms,
            ..Default::default()
        }
        .encode_to_vec();
        let answer = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            require_read_proxy(proxy, owner)?;
            require_configured_proxy(proxy, &binary)?;
            Ok::<_, Status>(
                crate::proxyctl::inject(proxy.pid, &submit, Duration::from_millis(wait_ms.into()))
                    .and_then(|a| ttx_frame::queue::Reply::decode(a.as_slice()).ok()),
            )
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let reply = answer.ok_or_else(|| {
            Status::unavailable(
                "the session's proxy did not answer; the line may or may not have been typed",
            )
        })?;
        if !reply.typed {
            self.audit(
                "key",
                uid,
                &format!(
                    "a line relayed for {principal} to proxy {} was refused",
                    proxy.pid
                ),
            );
        }
        Ok(Response::new(RelaySubmitReply {
            typed: reply.typed,
            refused: reply
                .refused
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect(),
        }))
    }

    pub(super) async fn request_key_access_rpc(
        &self,
        request: Request<KeyAccessRequest>,
    ) -> Result<Response<KeyRequestInfo>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let id = id_arg(&req.session, "a session id is 16 bytes")?;
        let owner = {
            let keys = self.keys()?;
            let key = keys
                .held(&req.key, uid, now_unix_ns())
                .map_err(Status::permission_denied)?;
            if !key.may_request {
                return Err(Status::permission_denied(
                    "the key was not made with --may-request",
                ));
            }
            key.owner_uid
        };
        crate::keys::valid_reason(&req.reason).map_err(Status::invalid_argument)?;
        let binary = self.tracking()?.proxy_binary()?;
        let slot = scan_slot(uid)?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            live_session(Some(owner), id, &binary)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let r = self
            .keys()?
            .request(&req.key, uid, id, &req.bits, &req.reason, now_unix_ns())
            .map_err(Status::failed_precondition)?;
        // The reason is the holder's text: the owner reads it from the
        // daemon, and the host log never carries it.
        self.audit(
            "key",
            uid,
            &format!(
                "request {} on key {} (uid {owner}) by uid {uid}: {} on session {id}",
                id_of(&r.id),
                r.key_name,
                r.bits
            ),
        );
        Ok(Response::new(self.shown_request(r)))
    }

    pub(super) async fn list_key_requests_rpc(
        &self,
        request: Request<ttx_api::v1::ListKeyRequestsRequest>,
    ) -> Result<Response<ListKeyRequestsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let requests = self.keys()?.requests(uid, now_unix_ns());
        Ok(Response::new(ListKeyRequestsReply {
            requests: requests
                .into_iter()
                .map(|r| self.shown_request(r))
                .collect(),
        }))
    }

    pub(super) async fn decide_key_request_rpc(
        &self,
        request: Request<DecideKeyRequestRequest>,
    ) -> Result<Response<KeyRequestInfo>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let id = id_arg(&req.id, "a request id is 16 bytes")?;
        let live = Arc::clone(&self.live);
        let by = tokio::task::spawn_blocking(move || {
            by_hand_or_root(&live, uid, pid, &peer, "key requests are decided")
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let r = self
            .keys()?
            .decide(uid, id, req.approve, now_unix_ns())
            .map_err(Status::failed_precondition)?;
        self.audit(
            "key",
            uid,
            &format!(
                "request {id} on key {} (uid {}) {} by {by}: {} on session {}",
                r.key_name,
                r.owner_uid,
                r.state,
                r.bits,
                id_of(&r.session)
            ),
        );
        Ok(Response::new(self.shown_request(r)))
    }

    pub(super) async fn add_session_group_rpc(
        &self,
        request: Request<AddSessionGroupRequest>,
    ) -> Result<Response<AddSessionGroupReply>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let id = id_arg(&req.session, "a session id is 16 bytes")?;
        let live = Arc::clone(&self.live);
        let binary = self.tracking()?.proxy_binary()?;
        let slot = scan_slot(uid)?;
        let (owner, running) = tokio::task::spawn_blocking(move || {
            let _slot = slot;
            by_hand_or_root(&live, uid, pid, &peer, "sessions join groups")?;
            // Root's join reaches any user's session; a user's, their own.
            let all = live_sessions((uid != 0).then_some(uid), &binary);
            let owner = one_claim(&all, id)?.1;
            let running: Vec<Id> = all
                .iter()
                .filter(|(_, u, _)| *u == owner)
                .map(|(_, _, s)| s.id)
                .collect();
            Ok::<_, Status>((owner, running))
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let mut keys = self.keys()?;
        // Joins of sessions that have ended are forgotten as the next is made.
        keys.prune_joins(owner, &running);
        keys.join(owner, id, &req.group)
            .map_err(Status::invalid_argument)?;
        drop(keys);
        self.audit(
            "key",
            uid,
            &format!("session {id} joined group {} by hand", req.group),
        );
        Ok(Response::new(AddSessionGroupReply {}))
    }

    pub(super) async fn list_session_groups_rpc(
        &self,
        request: Request<ListSessionGroupsRequest>,
    ) -> Result<Response<ListSessionGroupsReply>, Status> {
        let (uid, _) = caller(&request)?;
        let sessions = self
            .keys()?
            .joins(uid)
            .into_iter()
            .map(|(owner_uid, id, groups)| SessionGroups {
                session: id.to_bytes().to_vec(),
                owner_uid,
                groups,
            })
            .collect();
        Ok(Response::new(ListSessionGroupsReply { sessions }))
    }

    /// A request as shown: its session named from the daemon's own labels.
    fn shown_request(&self, mut r: KeyRequestInfo) -> KeyRequestInfo {
        if let Ok(labels) = self.labels.lock() {
            let at = format!("owned/{}/{}", r.owner_uid, id_of(&r.session));
            r.session_name = labels.get(&at).cloned().unwrap_or_default();
        }
        r
    }

    /// A grant a key was exchanged for was preempted or revoked: bar the key
    /// on that session until its owner adds it back.
    /// Every other grant the key holds there is revoked too (`revoke`), or
    /// barred from locking: a holder can hold several. Keys, then grants,
    /// as an exchange takes them, so none lands in between.
    pub(super) fn bar_key_of(&self, grant: Id, uid: u32, revoke: bool) -> Result<(), Status> {
        let mut keys = self.keys()?;
        let Some(link) = self
            .grants
            .lock()
            .map_err(|_| Status::internal("grants poisoned"))?
            .key_of(grant)
        else {
            return Ok(());
        };
        let unsaved = keys.bar(link.key, link.session);
        let ended = self.grants()?.end_key_session(link, revoke);
        drop(keys);
        self.audit(
            "key",
            uid,
            &format!(
                "key {} barred from session {}; {ended} more of its tokens there {}",
                link.key,
                link.session,
                if revoke {
                    "revoked"
                } else {
                    "barred from locking"
                }
            ),
        );
        match unsaved {
            Some(why) => Err(Status::internal(format!(
                "the key is barred from that session, but {why}: a daemon restart would lift \
                 the bar"
            ))),
            None => Ok(()),
        }
    }
}

/// Move `owner`'s key `name` to end `ttl_secs` from `now`: brought earlier,
/// every token it was exchanged for ends (how many: `Some`), so none outlives
/// it, and that holds in memory even when it cannot be written (why, if not).
/// Keys, then grants, as an exchange takes them, so none lands in between.
fn extend(
    keys: &mut Keys,
    grants: &mut crate::grants::Grants,
    owner: u32,
    (name, ttl_secs): (&str, u64),
    now: u64,
) -> Result<(KeyInfo, Option<usize>, Option<String>), Status> {
    let (key, earlier, unsaved) = keys
        .extend(owner, name, ttl_secs, now)
        .map_err(Status::failed_precondition)?;
    let ended = earlier.then(|| grants.revoke_key(id_of(&key.id)).len());
    Ok((key, ended, unsaved))
}

/// A key for the record: its name, id, owner and holder.
fn describe(key: &KeyInfo) -> String {
    format!(
        "key {} ({}) of uid {}, held by uid {}",
        key.name,
        id_of(&key.id),
        key.owner_uid,
        key.holder_uid
    )
}

/// A key's scope for the record: sessions by id, groups, follow, expiry.
fn scope_text(key: &KeyInfo) -> String {
    let sessions: Vec<String> = key
        .sessions
        .iter()
        .map(|s| format!("{}:{}", id_of(&s.id), s.bits))
        .collect();
    let groups: Vec<String> = key
        .groups
        .iter()
        .map(|g| format!("{}:{}", g.group, g.bits))
        .collect();
    format!(
        "sessions [{}], groups [{}]{}, until {}",
        sessions.join(" "),
        groups.join(" "),
        if key.follow { " followed" } else { "" },
        key.expires_unix_ns
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grants::Grants;

    const NOW: u64 = 1_000_000_000_000;

    fn me() -> (Proxy, u32) {
        let pid = std::process::id();
        let proxy = Proxy {
            pid,
            start: crate::live::start_ticks(pid).expect("own start"),
        };
        (proxy, crate::live::uid_of(pid).expect("own uid"))
    }

    fn new_key(owner: u32, name: &str, session: Id, bits: &str, may_request: bool) -> NewKey {
        NewKey {
            owner,
            name: name.into(),
            sessions: vec![(session, bits.into())],
            groups: Vec::new(),
            follow: false,
            bits: "x".into(),
            ttl_secs: 86_400,
            holder: owner + 1,
            may_request,
            created_by: "test".into(),
        }
    }

    #[test]
    fn root_means_the_one_owner_a_request_names_and_lists_them_when_several() {
        let (proxy, _) = me();
        let in_group = |agent, group: &str| Session {
            id: Id::try_now().expect("id"),
            agent,
            groups: vec![group.into()],
        };
        let (a, b, planted) = (
            in_group(false, "ci"),
            in_group(false, "cd"),
            in_group(true, "cd"),
        );
        let live = vec![
            (proxy, 1000, a.clone()),
            (proxy, 1001, b.clone()),
            (proxy, 1002, planted.clone()),
        ];
        let keys = Keys::default();
        let session = |s: &Session| KeyScope {
            session: s.id.to_bytes().to_vec(),
            ..KeyScope::default()
        };
        let group = |g: &str| KeyScope {
            group: g.into(),
            ..KeyScope::default()
        };
        let meant = |entries: &[KeyScope]| owner_meant(&keys, ("k", false), entries, &live, NOW);
        assert_eq!(
            meant(&[session(&a), group("cd")]).ok(),
            Some(1000),
            "a session decides"
        );
        // Any user can start a session in a group: its members are never the owner's word.
        let groups = meant(&[group("cd")]).expect_err("only groups");
        assert!(
            groups.message().contains("--uid") && groups.message().contains("uid 1001"),
            "{}",
            groups.message()
        );
        assert!(
            meant(&[group("ci")]).is_err(),
            "one user's members are not enough either"
        );
        let both = meant(&[session(&a), session(&b)]).expect_err("two owners");
        assert!(
            both.message().contains("uid 1000, uid 1001") && both.message().contains("--uid"),
            "{}",
            both.message()
        );
        let none = meant(&[session(&in_group(false, "ci"))]).expect_err("no such session");
        assert!(none.message().contains("--uid"), "{}", none.message());
        // A change to a key means whoever has a live key of that name.
        let mut keys = Keys::default();
        for owner in [1000, 1001] {
            keys.create(
                NewKey {
                    owner,
                    ..new_key(owner, "ci", a.id, "x", false)
                },
                NOW,
            )
            .expect("create");
        }
        keys.create(new_key(1002, "cd", a.id, "x", false), NOW)
            .expect("create");
        let widened = |keys: &Keys, name: &str| owner_meant(keys, (name, true), &[], &live, NOW);
        assert_eq!(widened(&keys, "cd").ok(), Some(1002));
        let two = widened(&keys, "ci").expect_err("two users' ci");
        assert!(
            two.message().contains("uid 1000, uid 1001"),
            "{}",
            two.message()
        );
        keys.revoke(1000, "ci", NOW).expect("revoke");
        assert_eq!(widened(&keys, "ci").ok(), Some(1001));
    }

    #[test]
    fn a_key_brought_earlier_ends_its_tokens_and_one_extended_later_keeps_them() {
        let (proxy, owner) = me();
        let holder = owner + 1;
        let (mut keys, mut grants) = (Keys::default(), Grants::default());
        let session = Session {
            id: Id::try_now().expect("id"),
            agent: false,
            groups: Vec::new(),
        };
        let (_, secret) = keys
            .create(new_key(owner, "ci", session.id, "x", false), NOW)
            .expect("create");
        let token = |keys: &mut Keys, grants: &mut Grants| {
            exchange_or_reuse(
                keys,
                grants,
                &secret,
                holder,
                &session,
                proxy,
                "x",
                KeyUse::default(),
                NOW,
            )
            .expect("exchange")
            .token
        };
        let first = token(&mut keys, &mut grants);
        let (_, ended, _) =
            extend(&mut keys, &mut grants, owner, ("ci", 30 * 86_400), NOW).expect("later");
        assert_eq!(ended, None);
        assert!(grants.usable(&first, holder, NOW).is_ok(), "kept");
        let (key, ended, unsaved) =
            extend(&mut keys, &mut grants, owner, ("ci", 600), NOW).expect("earlier");
        assert_eq!((ended, unsaved), (Some(1), None));
        assert_eq!(key.expires_unix_ns, NOW + 600 * 1_000_000_000);
        assert!(grants.usable(&first, holder, NOW).is_err(), "ended with it");
        // The next is fresh, and lasts no longer than the key.
        let next = token(&mut keys, &mut grants);
        let g = grants.usable(&next, holder, NOW).expect("fresh").clone();
        assert!(next != first && g.expires_unix_ns <= key.expires_unix_ns);
    }

    #[test]
    fn a_group_never_takes_in_an_agents_session_but_naming_it_does() {
        let (proxy, owner) = me();
        let in_ci = |agent| Session {
            id: Id::try_now().expect("id"),
            agent,
            groups: vec!["ci".into()],
        };
        let (planted, build) = (in_ci(true), in_ci(false));
        let live = vec![
            (proxy, owner, planted.clone()),
            (proxy, owner, build.clone()),
        ];
        let group = KeyScope {
            group: "ci".into(),
            ..KeyScope::default()
        };
        let scope = scope_of(
            owner,
            std::slice::from_ref(&group),
            "x",
            &HashMap::new(),
            &live,
        )
        .expect("scope");
        assert_eq!(scope.sessions, [(build.id, "x".to_owned())]);
        assert_eq!(scope.captured, [build.id], "shown to the owner");
        assert_eq!(scope.groups, [("ci".to_owned(), "x".to_owned())]);
        // Joined by hand or not, an agent's session is the owner's to name.
        let joined = HashMap::from([(planted.id, vec!["ci".to_owned()])]);
        let scope =
            scope_of(owner, std::slice::from_ref(&group), "x", &joined, &live).expect("scope");
        assert_eq!(scope.captured, [build.id]);
        let named = KeyScope {
            session: planted.id.to_bytes().to_vec(),
            bits: "r".into(),
            ..KeyScope::default()
        };
        let scope = scope_of(owner, &[named, group], "x", &HashMap::new(), &live).expect("scope");
        assert_eq!(scope.named, [planted.id]);
        assert_eq!(scope.captured, [build.id]);
        assert!(scope.sessions.contains(&(planted.id, "r".to_owned())));
    }

    #[test]
    fn a_holder_relays_many_lines_an_hour_on_one_grant_given_again() {
        let (proxy, owner) = me();
        let holder = owner + 1;
        let (mut keys, mut grants) = (Keys::default(), Grants::default());
        let session = Session {
            id: Id::try_now().expect("id"),
            agent: false,
            groups: Vec::new(),
        };
        let (_, secret) = keys
            .create(new_key(owner, "ci", session.id, "rx", false), NOW)
            .expect("create");
        let mut exchanged = 0;
        let mut first = None;
        for line in 0..20u64 {
            let now = NOW + line * 60_000_000_000;
            let out = exchange_or_reuse(
                &mut keys,
                &mut grants,
                &secret,
                holder,
                &session,
                proxy,
                "x",
                KeyUse::default(),
                now,
            )
            .unwrap_or_else(|e| panic!("line {line}: {}", e.message()));
            exchanged += usize::from(out.fresh.is_some());
            first.get_or_insert(out.grant.id);
        }
        // Twenty lines over twenty minutes: one grant, the key's places untouched.
        assert_eq!(exchanged, 1);
        // A watch is its own kind (r), and given again too.
        for _ in 0..3 {
            exchange_or_reuse(
                &mut keys,
                &mut grants,
                &secret,
                holder,
                &session,
                proxy,
                "r",
                KeyUse::default(),
                NOW,
            )
            .expect("watch");
        }
        assert_eq!(keys.list(owner, "ci")[0].uses.len(), 2, "two exchanges");
        // Near its end a fresh one is exchanged; once the key is revoked, none.
        let late = NOW + 3_550_000_000_000;
        let renewed = exchange_or_reuse(
            &mut keys,
            &mut grants,
            &secret,
            holder,
            &session,
            proxy,
            "x",
            KeyUse::default(),
            late,
        )
        .expect("renewed");
        assert!(renewed.fresh.is_some() && Some(renewed.grant.id) != first);
        let (key, _) = keys.revoke(owner, "ci", late).expect("revoke");
        grants.revoke_key(id_of(&key.id));
        assert!(
            exchange_or_reuse(
                &mut keys,
                &mut grants,
                &secret,
                holder,
                &session,
                proxy,
                "x",
                KeyUse::default(),
                late,
            )
            .is_err()
        );
    }

    #[test]
    fn an_approved_request_covers_its_grant_for_its_life_and_a_bar_ends_reuse() {
        let (proxy, owner) = me();
        let holder = owner + 1;
        let (mut keys, mut grants) = (Keys::default(), Grants::default());
        let session = Session {
            id: Id::try_now().expect("id"),
            agent: false,
            groups: Vec::new(),
        };
        let (key, secret) = keys
            .create(new_key(owner, "ci", session.id, "r", true), NOW)
            .expect("create");
        let r = keys
            .request(&secret, holder, session.id, "x", "deploy", NOW)
            .expect("request");
        keys.decide(owner, id_of(&r.id), true, NOW)
            .expect("approve");
        for line in 0..10u64 {
            let out = exchange_or_reuse(
                &mut keys,
                &mut grants,
                &secret,
                holder,
                &session,
                proxy,
                "x",
                KeyUse::default(),
                NOW + line,
            )
            .expect("the approved grant, again");
            assert_eq!(out.fresh.is_some(), line == 0);
        }
        // The owner preempts: the bar ends reuse at once.
        keys.bar(id_of(&key.id), session.id);
        let err = exchange_or_reuse(
            &mut keys,
            &mut grants,
            &secret,
            holder,
            &session,
            proxy,
            "x",
            KeyUse::default(),
            NOW,
        )
        .expect_err("barred");
        assert!(err.message().contains("--session"), "{}", err.message());
    }
}
