//! The service-key handlers (`crate::keys`): keys are made, widened,
//! revoked and requests decided by the sessions' owner typed by hand, or
//! root; a holder exchanges one for an ordinary grant on one live session
//! and, of another uid, has the daemon hand its lines to that session's
//! proxy, whose own checks decide them.

use super::*;
use crate::keys::{Keys, NewKey, Session, id_of};
use ttx_api::v1::{
    AddSessionGroupReply, AddSessionGroupRequest, AddToKeyRequest, CreateKeyReply,
    CreateKeyRequest, DecideKeyRequestRequest, ExchangeKeyRequest, KeyAccessRequest, KeyInfo,
    KeyRequestInfo, KeyScope, KeyUse, ListKeyRequestsReply, ListKeysReply, ListKeysRequest,
    RelaySubmitReply, RelaySubmitRequest, RevokeKeyRequest,
};

/// Sessions by id and groups by name, each with the bits it gives.
type Scope = (Vec<(Id, String)>, Vec<(String, String)>);

/// Relayed lines waiting on a proxy at once: each holds a blocking thread
/// for as long as it waits.
static RELAYS_RUNNING: LazyLock<Mutex<HashMap<u32, usize>>> = LazyLock::new(Default::default);
const RELAYS_PER_UID: usize = 2;
const RELAYS: usize = 8;
/// The longest a relayed line waits for a clear prompt.
const RELAY_WAIT_MS: u32 = 60_000;

/// Who acts on keys, and as which owner: root names the owner; anyone else
/// is the owner, from a `ttx` typed at their own `ttx shell` (a key, like a
/// grant, is never made by an agent the human started).
fn owner_of(
    live: &SharedLive,
    uid: u32,
    pid: u32,
    peer: &PeerPin,
    named: Option<u32>,
    what: &str,
) -> Result<(u32, String), Status> {
    if uid == 0 {
        let owner =
            named.ok_or_else(|| Status::invalid_argument("root names the owner (--uid)"))?;
        return Ok((owner, "root".into()));
    }
    if named.is_some_and(|n| n != uid) {
        return Err(Status::permission_denied(
            "only root acts on another user's keys",
        ));
    }
    Ok((uid, by_hand_or_root(live, uid, pid, peer, what)?))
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
    let mut found = live_sessions(owner, binary)
        .into_iter()
        .filter(|(_, _, s)| s.id == id);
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

/// A key's scope from a request: each session as named (live, the
/// owner's), each group with its live members now, by id; bits from the
/// entry, else `default`.
fn scope_of(
    owner: u32,
    entries: &[KeyScope],
    default: &str,
    joined: &HashMap<Id, Vec<String>>,
    binary: &Path,
) -> Result<Scope, Status> {
    let live = live_sessions(Some(owner), binary);
    let (mut sessions, mut groups) = (Vec::new(), Vec::new());
    for e in entries {
        let bits = if e.bits.is_empty() { default } else { &e.bits }.to_owned();
        if e.session.is_empty() {
            let members = live.iter().filter(|(_, _, s)| {
                s.groups.contains(&e.group)
                    || joined.get(&s.id).is_some_and(|j| j.contains(&e.group))
            });
            sessions.extend(members.map(|(_, _, s)| (s.id, bits.clone())));
            groups.push((e.group.clone(), bits));
        } else {
            let id = id_arg(&e.session, "a session id is 16 bytes")?;
            match live.iter().filter(|(_, _, s)| s.id == id).count() {
                1 => sessions.push((id, bits)),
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
    Ok((sessions, groups))
}

impl Service {
    fn keys(&self) -> Result<std::sync::MutexGuard<'_, Keys>, Status> {
        self.keys
            .lock()
            .map_err(|_| Status::internal("keys poisoned"))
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

    /// The owner and scope of a create or add, decided off the async thread.
    async fn key_change(
        &self,
        (uid, pid): (u32, u32),
        peer: PeerPin,
        named: Option<u32>,
        (name, mut entries): (String, Vec<KeyScope>),
        bits: String,
        what: &'static str,
    ) -> Result<(u32, String, Scope), Status> {
        let live = Arc::clone(&self.live);
        let binary = self.tracking()?.proxy_binary()?;
        let keys = Arc::clone(&self.keys);
        tokio::task::spawn_blocking(move || {
            let (owner, by) = owner_of(&live, uid, pid, &peer, named, what)?;
            let joined = {
                let keys = keys.lock().map_err(|_| Status::internal("keys poisoned"))?;
                // A group the key has, named again without bits, gives its
                // members now what it gives already.
                keys.fill_group_bits(owner, &name, &mut entries);
                keys.joined(owner)
            };
            Ok((
                owner,
                by,
                scope_of(owner, &entries, &bits, &joined, &binary)?,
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
        let (owner, by, (sessions, groups)) = self
            .key_change(
                uid,
                peer,
                req.uid,
                (req.name.clone(), req.scope),
                bits,
                "keys are made",
            )
            .await?;
        let uid = uid.0;
        let new = NewKey {
            owner,
            name: req.name,
            sessions,
            groups,
            follow: req.follow,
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
            key: Some(self.shown(key)),
            secret,
        }))
    }

    pub(super) async fn add_to_key_rpc(
        &self,
        request: Request<AddToKeyRequest>,
    ) -> Result<Response<KeyInfo>, Status> {
        let (uid, peer) = (caller(&request)?, peer_handle(&request));
        let req = request.into_inner();
        let (owner, _, (sessions, groups)) = self
            .key_change(
                uid,
                peer,
                req.uid,
                (req.name.clone(), req.scope),
                // No bits: what the key gives there already (`x` if new).
                String::new(),
                "keys are widened",
            )
            .await?;
        let uid = uid.0;
        let key = self
            .keys()?
            .add(owner, &req.name, sessions, groups, now_unix_ns())
            .map_err(Status::failed_precondition)?;
        self.audit(
            "key",
            uid,
            &format!("{} widened: {}", describe(&key), scope_text(&key)),
        );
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
        let (owner, by) = tokio::task::spawn_blocking(move || {
            owner_of(&live, uid, pid, &peer, req.uid, "keys are revoked")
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
                "{} revoked by {by}; {} grants ended",
                describe(&key),
                ended.len()
            ),
        );
        if let Some(why) = unsaved {
            return Err(Status::internal(format!(
                "the key is revoked and its grants ended, but {why}: a daemon restart would bring \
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
        let owner = self
            .keys()?
            .held(&req.key, uid, now_unix_ns())
            .map_err(Status::permission_denied)?
            .owner_uid;
        let binary = self.tracking()?.proxy_binary()?;
        let (proxy, _, session) =
            tokio::task::spawn_blocking(move || live_session(Some(owner), id, &binary))
                .await
                .map_err(|e| Status::internal(e.to_string()))??;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map_or_else(|_| "?".into(), |p| p.to_string_lossy().into_owned());
        let now = now_unix_ns();
        // Held from the decision to the grant, so a revocation is wholly
        // before this or wholly after.
        let mut keys = self.keys()?;
        let ex = keys
            .authorize(&req.key, uid, &session, &req.bits, now)
            .map_err(Status::permission_denied)?;
        let left = ex.expires_unix_ns.saturating_sub(now) / 1_000_000_000;
        let ttl = crate::keys::GRANT_SECS.min(u32::try_from(left).unwrap_or(u32::MAX));
        if ttl == 0 {
            return Err(Status::permission_denied("the key ends within the second"));
        }
        // `r` is history and live output alike for a key's holder.
        let bits: String = ex.bits.replace('r', "lr");
        let link = crate::grants::KeyLink {
            key: ex.key,
            session: id,
        };
        let (g, token) = self
            .grants()?
            .issue_for_key(owner, &ex.name, &bits, ttl, proxy, uid, link, now)
            .map_err(Status::resource_exhausted)?;
        let used = KeyUse {
            unix_ns: now,
            holder_uid: uid,
            pid,
            exe: exe.clone(),
            session: id.to_bytes().to_vec(),
            bits: ex.bits.clone(),
        };
        if let Err(why) = keys.exchanged(&ex, used, now) {
            self.grants()?.forget(g.id);
            return Err(Status::unavailable(why));
        }
        drop(keys);
        self.audit(
            "key",
            uid,
            &format!(
                "key {} (uid {owner}) exchanged by uid {uid} pid {pid} ({exe}) for grant {}: {} on \
                 session {id}, proxy {}{}",
                ex.name,
                g.id,
                ex.bits,
                proxy.pid,
                ex.approval
                    .map_or_else(String::new, |a| format!(", by approval {a}"))
            ),
        );
        let mut reply = to_api(&g);
        reply.token = token;
        Ok(Response::new(reply))
    }

    pub(super) async fn relay_submit_rpc(
        &self,
        request: Request<RelaySubmitRequest>,
    ) -> Result<Response<RelaySubmitReply>, Status> {
        let (uid, _) = caller(&request)?;
        let req = request.into_inner();
        let (proxy, owner, principal) = {
            let grants = self
                .grants
                .lock()
                .map_err(|_| Status::internal("grants poisoned"))?;
            let g = grants
                .usable(&req.token, uid, now_unix_ns())
                .map_err(Status::permission_denied)?;
            // Any other grant's holder reaches its proxy's queue itself.
            if g.key.is_none() || !g.bits.contains('x') {
                return Err(Status::permission_denied(
                    "only a grant a key was exchanged for, holding x, is relayed",
                ));
            }
            (g.proxy, g.owner_uid, g.principal.clone())
        };
        let binary = self.tracking()?.proxy_binary()?;
        let slot = UserSlot::take(&RELAYS_RUNNING, uid, RELAYS_PER_UID, RELAYS)
            .ok_or_else(|| Status::resource_exhausted("too many relayed lines waiting"))?;
        let wait_ms = req.wait_ms.min(RELAY_WAIT_MS);
        // The grant goes with the line: the proxy checks it, as from any client.
        let submit = ttx_frame::queue::Submit {
            text: req.text,
            grant: req.token,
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
        tokio::task::spawn_blocking(move || live_session(Some(owner), id, &binary))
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
        let (_, owner, _) = tokio::task::spawn_blocking(move || {
            by_hand_or_root(&live, uid, pid, &peer, "sessions join groups")?;
            // Root's join reaches any user's session; a user's, their own.
            live_session((uid != 0).then_some(uid), id, &binary)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        self.keys()?
            .join(owner, id, &req.group)
            .map_err(Status::invalid_argument)?;
        self.audit(
            "key",
            uid,
            &format!("session {id} joined group {} by hand", req.group),
        );
        Ok(Response::new(AddSessionGroupReply {}))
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
                "key {} barred from session {}; {ended} more of its grants there {}",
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
