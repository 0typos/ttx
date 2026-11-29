//! Service keys (docs/operator.md, "Issuers and session groups"): a
//! long-lived secret a service holds and exchanges, one session at a time,
//! for an ordinary grant (decision 19) of at most an hour. A key is a way to
//! obtain grants, never an authority of its own: what a holder does goes
//! through the grant, the proxy's check, its line-clear and lock rules.
//!
//! A key names its sessions by id, so a later session that takes a name
//! (or a group) is never covered by accident. With `follow`, a group also
//! covers sessions that join later, but only those an agent owns or that
//! joined by their owner's hand (or root's): a script that starts a
//! `ttx shell --group` cannot widen a key. A program running as the owner
//! can start a `ttx shell --agent --group`, which is covered for the group's
//! `r` and `l` only (never its `x`): the key reads what such a program runs,
//! history and live output as the group names them, and that does not rest
//! on the proxy refusing lines.
//! A join is kept under the uid whose session it is: a proxy of another
//! user's that claims the same id joins nothing of the owner's.
//!
//! Kept in one root-only file in the store (hashes only), across reboots,
//! with revoked keys as records. A change that cannot be written is
//! refused, except a revocation or a bar, which hold in memory regardless;
//! a file that cannot be read loads no keys and is never overwritten. A file
//! from before keys held `l` is read with each `r` as `lr`, and written back.

use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use ttx_api::v1::{KeyInfo, KeyRequestInfo, KeyScope, KeySession, KeyUse, KeysFile, StoredKey};
use ttx_frame::Message;
use ttx_id::Id;

/// The bits a key may give, in their stored order: live output (`l`),
/// history (`r`) and execute (`x`). Never raw keystrokes (`w`).
const BITS: &str = ttx_api::caps::KEY_ALLOWS;
/// The refusal of anything else.
const ONLY: &str = "an issuer gives some of lrx, never w (write raw keystrokes)";
/// [`KeysFile::format`] as written now; below it, a key's `r` meant `lr`.
const FORMAT: u32 = 1;
/// The longest a key lives.
const MAX_TTL_SECS: u64 = 366 * 86_400;
/// Live keys per owner, and records (live, revoked or expired) kept per
/// owner: the table is a root daemon's memory.
const MAX_LIVE: usize = 32;
const MAX_RECORDS: usize = 128;
/// Sessions and groups one key names.
const MAX_SCOPE: usize = 64;
/// The longest grant an exchange gives.
pub const GRANT_SECS: u32 = 3600;
/// Exchanges remembered per key for `ttx key show`.
const MAX_USES: usize = 32;
/// Requests pending per key, and kept per key once decided.
const MAX_PENDING: usize = 3;
const MAX_DECIDED: usize = 16;
/// The longest reason a holder may give, in characters.
const MAX_REASON: usize = 200;
/// How long a request waits, and how long an approval is good for.
const REQUEST_SECS: u64 = 24 * 3600;
/// A key's uses are written at most this often; the host segment has each.
const USE_SAVE_NS: u64 = 60_000_000_000;
/// Sessions of one uid remembered as having joined a group after they started.
const MAX_JOINED: usize = 256;
/// Grant tokens kept for reuse (a few per key and session).
const MAX_TOKENS: usize = 4096;

const NS: u64 = 1_000_000_000;

/// What a key is made with.
pub struct NewKey {
    pub owner: u32,
    pub name: String,
    pub sessions: Vec<(Id, String)>,
    pub groups: Vec<(String, String)>,
    pub follow: bool,
    /// The bits for entries that name none, kept for `ttx key add`.
    pub bits: String,
    pub ttl_secs: u64,
    pub holder: u32,
    pub may_request: bool,
    pub created_by: String,
}

/// What the daemon knows of one live session, from its proxy.
#[derive(Clone)]
pub struct Session {
    pub id: Id,
    /// A `ttx shell --agent`.
    pub agent: bool,
    /// The groups the proxy says it was started in.
    pub groups: Vec<String>,
}

/// A key's holder may have a grant: what for.
#[derive(Debug, PartialEq, Eq)]
pub struct Exchange {
    pub key: Id,
    pub name: String,
    pub owner: u32,
    pub holder: u32,
    /// Some of `lrx`, in that order: the grant's bits as they are.
    pub bits: String,
    /// The approval this exchange uses up, when the scope alone does not cover it.
    pub approval: Option<Id>,
    /// The key ends before an hour is up.
    pub expires_unix_ns: u64,
}

#[derive(Default)]
pub struct Keys {
    keys: Vec<(Vec<u8>, KeyInfo)>,
    requests: Vec<KeyRequestInfo>,
    /// Groups sessions joined after they started (`ttx shell group add`),
    /// by session id: until the daemon restarts. shortcut: not saved, so a
    /// restart leaves a followed session to its start groups; save it with
    /// the keys if that bites. Keyed by the session's owner too: any user's
    /// proxy can claim any id.
    joined: HashMap<(u32, Id), Vec<String>>,
    path: Option<PathBuf>,
    /// The file is there and could not be read: no keys, and no writes over it.
    unread: bool,
    /// When uses were last written, and whether some are not yet.
    uses_saved_ns: u64,
    uses_dirty: bool,
    /// A revocation, bar or use is in memory and not yet in the file: every
    /// later key operation, and a timer, writes it again.
    dirty: bool,
    /// The token of the grant each (key, session, bits) was last exchanged
    /// for, in memory only: a holder's next line or watch uses it again while
    /// it lives, rather than taking another of the key's few places.
    tokens: HashMap<(Id, Id, String), String>,
}

impl Keys {
    /// The keys kept at `path`: none when it is absent; none, and no
    /// writes, when it cannot be read.
    pub fn load(path: PathBuf) -> Keys {
        let mut k = Keys::default();
        let mut legacy = false;
        match std::fs::read(&path) {
            Ok(bytes) => match KeysFile::decode(bytes.as_slice()) {
                // A newer ttxd's bits may mean more than this one reads.
                Ok(f) if f.format > FORMAT => {
                    eprintln!(
                        "ttxd: issuers in {} are format {}, newer than {FORMAT}; none load",
                        path.display(),
                        f.format
                    );
                    k.unread = true;
                }
                Ok(f) => {
                    k.keys = f
                        .keys
                        .into_iter()
                        .filter_map(|s| Some((s.hash, s.key?)))
                        .collect();
                    k.requests = f.requests;
                    // An older ttxd drops `format` when it writes: a downgrade
                    // and upgrade migrate again (docs/operator.md says so).
                    legacy = f.format < FORMAT;
                }
                Err(e) => {
                    eprintln!("ttxd: issuers in {}: {e}; none load", path.display());
                    k.unread = true;
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("ttxd: issuers in {}: {e}; none load", path.display());
                k.unread = true;
            }
        }
        k.path = Some(path);
        if legacy {
            k.read_legacy();
            // Unwritten, it is migrated again from the same file next load.
            if let Err(e) = k.save() {
                eprintln!("ttxd: {e}");
            }
        }
        k
    }

    /// Write every key and request: to a temporary file, synced, renamed
    /// over the file, and the directory synced, so a crash leaves the old
    /// file or the new one.
    fn save(&mut self) -> Result<(), String> {
        if self.unread {
            return Err(
                "the issuer file could not be read at startup: nothing is written over it".into(),
            );
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = KeysFile {
            keys: self
                .keys
                .iter()
                .map(|(hash, key)| StoredKey {
                    hash: hash.clone(),
                    key: Some(key.clone()),
                })
                .collect(),
            requests: self.requests.clone(),
            format: FORMAT,
        };
        if let Err(e) = write_atomically(path, &file.encode_to_vec()) {
            self.dirty = true;
            return Err(format!(
                "keep issuers in {}: {e} (written again at every issuer operation and every minute)",
                path.display()
            ));
        }
        self.uses_dirty = false;
        self.dirty = false;
        Ok(())
    }

    /// Keys and requests written before keys held `l`, whose `r` gave history
    /// and live output: each `r` is `lr`, so no key loses what it gave, and a
    /// key with no bits of its own gets the `x` it gave then.
    fn read_legacy(&mut self) {
        let lr = |bits: &mut String| {
            if bits.contains('r') {
                *bits = canonical(&format!("l{bits}"));
            }
        };
        for (_, key) in &mut self.keys {
            if key.bits.is_empty() {
                key.bits = "x".into();
            }
            lr(&mut key.bits);
            key.sessions.iter_mut().for_each(|s| lr(&mut s.bits));
            key.groups.iter_mut().for_each(|g| lr(&mut g.bits));
            key.uses.iter_mut().for_each(|u| lr(&mut u.bits));
        }
        self.requests.iter_mut().for_each(|r| lr(&mut r.bits));
    }

    /// Whether `key` may not be exchanged on `session` again.
    pub fn is_barred(&self, key: Id, session: Id) -> bool {
        self.keys
            .iter()
            .any(|(_, k)| k.id == key.to_bytes() && barred(k, session))
    }

    /// Write what an earlier write could not, if anything.
    pub fn retry_save(&mut self) {
        if self.dirty
            && let Err(e) = self.save()
        {
            eprintln!("ttxd: {e}");
        }
    }

    /// The token last exchanged for `key` on `session` with `bits`.
    pub fn cached(&self, key: Id, session: Id, bits: &str) -> Option<&String> {
        self.tokens.get(&(key, session, bits.to_owned()))
    }

    /// Keep `token` for reuse by the next exchange of the same kind.
    pub fn cache(&mut self, key: Id, session: Id, bits: &str, token: String) {
        if self.tokens.len() >= MAX_TOKENS {
            // Dropping them costs holders only a fresh exchange each.
            self.tokens.clear();
        }
        self.tokens.insert((key, session, bits.to_owned()), token);
    }

    /// Run `change`, then write; when the write fails, put everything back
    /// as it was and refuse.
    fn saved<T>(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let (keys, requests) = (self.keys.clone(), self.requests.clone());
        let out = change(self)?;
        if let Err(e) = self.save() {
            self.keys = keys;
            self.requests = requests;
            return Err(e);
        }
        Ok(out)
    }

    /// Make a key; returns it and its secret, which is not kept.
    pub fn create(&mut self, new: NewKey, now: u64) -> Result<(KeyInfo, String), String> {
        if !valid_name(&new.name) {
            return Err("an issuer name is 1 to 64 of A-Z a-z 0-9 . _ -".into());
        }
        // Tokens say which issuer minted them: these two are the user and root.
        if new.name == crate::grants::ADMIN || new.name == "root" {
            return Err(format!("{} is not a name an issuer may take", new.name));
        }
        if new.ttl_secs == 0 || new.ttl_secs > MAX_TTL_SECS {
            return Err(format!(
                "an issuer lives 1 s to {} days",
                MAX_TTL_SECS / 86_400
            ));
        }
        if new.sessions.is_empty() && new.groups.is_empty() {
            return Err("name a session or a group".into());
        }
        if new.follow && new.groups.is_empty() {
            return Err("--follow follows a group: name one".into());
        }
        if new.bits.is_empty() || !new.bits.chars().all(|b| BITS.contains(b)) {
            return Err(ONLY.into());
        }
        let live = |k: &KeyInfo| k.owner_uid == new.owner && !k.revoked && now < k.expires_unix_ns;
        if self.keys.iter().any(|(_, k)| live(k) && k.name == new.name) {
            return Err(format!("you have an issuer named {} already", new.name));
        }
        if self.keys.iter().filter(|(_, k)| live(k)).count() >= MAX_LIVE {
            return Err(format!(
                "uid {} has {MAX_LIVE} live issuers already",
                new.owner
            ));
        }
        let mut key = KeyInfo {
            id: Id::try_now()
                .map_err(|e| format!("no randomness for the issuer id: {e}"))?
                .to_bytes()
                .to_vec(),
            name: new.name,
            owner_uid: new.owner,
            holder_uid: new.holder,
            follow: new.follow,
            expires_unix_ns: now.saturating_add(new.ttl_secs.saturating_mul(NS)),
            created_by: new.created_by,
            created_unix_ns: now,
            may_request: new.may_request,
            bits: canonical(&new.bits),
            ..KeyInfo::default()
        };
        widen(&mut key, new.sessions, new.groups)?;
        let id = Id::from_bytes(key.id.as_slice().try_into().unwrap_or_default());
        let secret = format!(
            "ttxk_{id}_{}",
            crate::grants::random_token().map_err(|e| format!("no randomness: {e}"))?
        );
        let hash = blake3::hash(secret.as_bytes()).as_bytes().to_vec();
        let owner = key.owner_uid;
        self.saved(|k| {
            k.keys.push((hash, key.clone()));
            k.forget_old(owner, now);
            Ok(())
        })?;
        Ok((key, secret))
    }

    /// Add sessions and groups to `owner`'s key `name`, or more bits where
    /// it has them; a session added again is no longer barred.
    pub fn add(
        &mut self,
        owner: u32,
        name: &str,
        sessions: Vec<(Id, String)>,
        groups: Vec<(String, String)>,
        unbar: &[Id],
        now: u64,
    ) -> Result<KeyInfo, String> {
        self.saved(|k| {
            let key = k.live_mut(owner, name, now)?;
            // Only sessions named by hand: a group's members are not.
            for id in unbar {
                key.barred.retain(|b| b.as_slice() != id.to_bytes());
            }
            widen(key, sessions, groups)?;
            Ok(key.clone())
        })
    }

    /// Move `owner`'s live key `name` to expire `ttl_secs` from now, earlier
    /// or later; says whether that is earlier. Brought earlier, it holds in
    /// memory whether or not it can be written (why, in the third value), as a
    /// revocation does, and the tokens it was given are forgotten here and are
    /// the caller's to end, so none outlives it. Later, a write that fails
    /// refuses it. With `later_only`, an expiry not later than the key's is
    /// refused and nothing changes.
    pub fn extend(
        &mut self,
        owner: u32,
        name: &str,
        ttl_secs: u64,
        later_only: bool,
        now: u64,
    ) -> Result<(KeyInfo, bool, Option<String>), String> {
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err(format!(
                "an issuer lives 1 s to {} days from now",
                MAX_TTL_SECS / 86_400
            ));
        }
        let until = now.saturating_add(ttl_secs.saturating_mul(NS));
        let key = self.live_mut(owner, name, now)?;
        if later_only && until <= key.expires_unix_ns {
            return Err(format!(
                "issuer {name} already lives that long or longer: only a later expiry was asked for"
            ));
        }
        if until >= key.expires_unix_ns {
            let key = self.saved(|k| {
                let key = k.live_mut(owner, name, now)?;
                key.expires_unix_ns = until;
                Ok(key.clone())
            })?;
            return Ok((key, false, None));
        }
        key.expires_unix_ns = until;
        let key = key.clone();
        self.tokens
            .retain(|(k, _, _), _| k.to_bytes() != key.id.as_slice());
        Ok((key, true, self.save().err()))
    }

    /// Revoke `owner`'s key `name`: at once, in memory, whether or not that
    /// can be written (said in the second value). Its grants are the
    /// caller's to end.
    pub fn revoke(
        &mut self,
        owner: u32,
        name: &str,
        now: u64,
    ) -> Result<(KeyInfo, Option<String>), String> {
        let key = self.live_mut(owner, name, now)?;
        key.revoked = true;
        key.revoked_unix_ns = now;
        let key = key.clone();
        let id = key.id.clone();
        self.tokens
            .retain(|(k, _, _), _| k.to_bytes() != id.as_slice());
        for r in self
            .requests
            .iter_mut()
            .filter(|r| r.key_id == id && r.state != "used")
        {
            r.state = "denied".into();
        }
        Ok((key, self.save().err()))
    }

    /// `uid`'s keys (every key for root), named `name` when it is not empty.
    pub fn list(&self, uid: u32, name: &str) -> Vec<KeyInfo> {
        self.keys
            .iter()
            .map(|(_, k)| k)
            .filter(|k| uid == 0 || k.owner_uid == uid)
            .filter(|k| name.is_empty() || k.name == name)
            .cloned()
            .collect()
    }

    /// Every uid with a live key called `name`: whom root, naming no owner, means.
    pub fn owners(&self, name: &str, now: u64) -> Vec<u32> {
        self.keys
            .iter()
            .map(|(_, k)| k)
            .filter(|k| k.name == name && !k.revoked && now < k.expires_unix_ns)
            .map(|k| k.owner_uid)
            .collect()
    }

    /// The live key `secret` names, if a process of `uid` may use it now.
    pub fn held(&self, secret: &str, uid: u32, now: u64) -> Result<&KeyInfo, String> {
        let hash = blake3::hash(secret.as_bytes());
        let key = self
            .keys
            .iter()
            .find(|(h, _)| h.as_slice() == hash.as_bytes())
            .map(|(_, k)| k)
            .ok_or("no such issuer")?;
        if key.revoked {
            return Err("the issuer was revoked".into());
        }
        if now >= key.expires_unix_ns {
            return Err("the issuer has expired".into());
        }
        if uid != key.holder_uid {
            return Err(format!("the issuer is for uid {}'s use", key.holder_uid));
        }
        Ok(key)
    }

    /// Whether `secret`'s holder may have a grant with `bits` (empty: all
    /// the key gives there) on `session`: in the key's scope, or by an
    /// approval of those bits or more (a `read` approved before keys held `l`
    /// is `lr`, and `attach --view` asks `l`); never on a barred session.
    pub fn authorize(
        &self,
        secret: &str,
        uid: u32,
        session: &Session,
        bits: &str,
        now: u64,
    ) -> Result<Exchange, String> {
        let key = self.held(secret, uid, now)?;
        if barred(key, session.id) {
            return Err(BARRED.into());
        }
        if !bits.chars().all(|b| BITS.contains(b)) {
            return Err(ONLY.into());
        }
        let joined = self
            .joined
            .get(&(key.owner_uid, session.id))
            .map_or(&[][..], Vec::as_slice);
        let scope = scope_bits(key, session, joined);
        let wanted = if bits.is_empty() {
            scope.clone()
        } else {
            canonical(bits)
        };
        let mut exchange = Exchange {
            key: id_of(&key.id),
            name: key.name.clone(),
            owner: key.owner_uid,
            holder: key.holder_uid,
            bits: wanted.clone(),
            approval: None,
            expires_unix_ns: key.expires_unix_ns,
        };
        if !wanted.is_empty() && wanted.chars().all(|b| scope.contains(b)) {
            return Ok(exchange);
        }
        // The narrowest covering approval, so a wider one is not used up
        // for fewer letters.
        let approval = self
            .requests
            .iter()
            .filter(|r| {
                r.key_id == key.id
                    && r.session == session.id.to_bytes()
                    && !wanted.is_empty()
                    && wanted.chars().all(|b| r.bits.contains(b))
                    && r.state == "approved"
                    && now < r.expires_unix_ns
            })
            .min_by_key(|r| r.bits.len());
        match approval {
            Some(r) => {
                exchange.approval = Some(id_of(&r.id));
                Ok(exchange)
            }
            _ if scope.is_empty() => Err("the issuer does not cover that session".into()),
            _ => {
                let missing: String = wanted.chars().filter(|b| !scope.contains(*b)).collect();
                Err(format!(
                    "the issuer gives {} on that session, not {}",
                    ttx_api::caps::show(&scope),
                    ttx_api::caps::explain(&missing)
                ))
            }
        }
    }

    /// An exchange happened: use up its approval (written first; a failed
    /// write refuses the exchange) and remember the use, with the bits given.
    pub fn exchanged(&mut self, ex: &Exchange, mut used: KeyUse, now: u64) -> Result<(), String> {
        used.bits.clone_from(&ex.bits);
        if let Some(approval) = ex.approval {
            self.saved(|k| {
                let r = k
                    .requests
                    .iter_mut()
                    .find(|r| r.id == approval.to_bytes() && r.state == "approved")
                    .ok_or("the approval was used already")?;
                r.state = "used".into();
                Ok(())
            })?;
        }
        if let Some((_, key)) = self
            .keys
            .iter_mut()
            .find(|(_, k)| k.id == ex.key.to_bytes())
        {
            key.last_used_unix_ns = now;
            key.uses.push(used);
            let over = key.uses.len().saturating_sub(MAX_USES);
            key.uses.drain(..over);
            self.uses_dirty = true;
        }
        if self.uses_dirty && now.saturating_sub(self.uses_saved_ns) >= USE_SAVE_NS {
            self.uses_saved_ns = now;
            if let Err(e) = self.save() {
                eprintln!("ttxd: {e}");
            }
        }
        Ok(())
    }

    /// A grant from `key` on `session` was preempted or revoked: the key may
    /// not be exchanged there again until its owner adds the session back.
    /// Holds in memory whether or not it can be written; why it was not, if not.
    pub fn bar(&mut self, key: Id, session: Id) -> Option<String> {
        let (_, k) = self.keys.iter_mut().find(|(_, k)| k.id == key.to_bytes())?;
        if k.barred.iter().any(|b| b.as_slice() == session.to_bytes()) {
            return None;
        }
        k.barred.push(session.to_bytes().to_vec());
        self.save().err()
    }

    /// The holder of `secret` asks for `bits` on `session`, for `reason`.
    pub fn request(
        &mut self,
        secret: &str,
        uid: u32,
        session: Id,
        bits: &str,
        reason: &str,
        now: u64,
    ) -> Result<KeyRequestInfo, String> {
        let key = self.held(secret, uid, now)?.clone();
        if !key.may_request {
            return Err("the issuer was not made with --may-request".into());
        }
        if barred(&key, session) {
            return Err(BARRED.into());
        }
        if bits.is_empty() || !bits.chars().all(|b| BITS.contains(b)) {
            return Err(ONLY.into());
        }
        valid_reason(reason)?;
        self.lapse(now);
        let pending = self
            .requests
            .iter()
            .filter(|r| r.key_id == key.id && r.state == "pending")
            .count();
        if pending >= MAX_PENDING {
            return Err(format!(
                "the issuer has {MAX_PENDING} requests pending already"
            ));
        }
        let request = KeyRequestInfo {
            id: Id::try_now()
                .map_err(|e| format!("no randomness for the request id: {e}"))?
                .to_bytes()
                .to_vec(),
            key_id: key.id.clone(),
            key_name: key.name.clone(),
            owner_uid: key.owner_uid,
            session: session.to_bytes().to_vec(),
            bits: canonical(bits),
            reason: reason.to_owned(),
            created_unix_ns: now,
            state: "pending".into(),
            expires_unix_ns: now.saturating_add(REQUEST_SECS * NS),
            holder_uid: uid,
            ..KeyRequestInfo::default()
        };
        self.saved(|k| {
            k.requests.push(request.clone());
            Ok(())
        })?;
        Ok(request)
    }

    /// `uid`'s keys' requests (every one for root), newest last.
    pub fn requests(&mut self, uid: u32, now: u64) -> Vec<KeyRequestInfo> {
        self.lapse(now);
        self.requests
            .iter()
            .filter(|r| uid == 0 || r.owner_uid == uid)
            .cloned()
            .collect()
    }

    /// Approve or deny pending request `id`, as `uid` (its key's owner, or
    /// root). An approval is good for one exchange within a day, whose grant
    /// is then used again for its life (an hour at most). Never for a
    /// session the key is barred from.
    pub fn decide(
        &mut self,
        uid: u32,
        id: Id,
        approve: bool,
        now: u64,
    ) -> Result<KeyRequestInfo, String> {
        self.lapse(now);
        self.saved(|k| {
            let r = k
                .requests
                .iter_mut()
                .find(|r| r.id == id.to_bytes())
                .filter(|r| uid == 0 || r.owner_uid == uid)
                .ok_or("no such request of your issuers")?;
            if r.state != "pending" {
                return Err(format!("the request is {} already", r.state));
            }
            let session = id_of(&r.session);
            let barred_there = k
                .keys
                .iter()
                .any(|(_, key)| key.id == r.key_id && barred(key, session));
            if approve && barred_there {
                return Err(BARRED.into());
            }
            if approve {
                r.state = "approved".into();
                r.expires_unix_ns = now.saturating_add(REQUEST_SECS * NS);
            } else {
                r.state = "denied".into();
            }
            Ok(r.clone())
        })
    }

    /// Fill the bits of `ttx key add`'s entries that name none: a group or
    /// session `owner`'s live key `name` names already keeps what it gives
    /// there (so `--group G` captures G's members at G's bits); anything new
    /// gets `bits` when given, else the bits the key was made with (a key
    /// older than those was given `x` on load), never more.
    pub fn fill_bits(
        &self,
        owner: u32,
        name: &str,
        entries: &mut [KeyScope],
        bits: &str,
        now: u64,
    ) {
        let Some(key) = self.keys.iter().map(|(_, k)| k).find(|k| {
            k.owner_uid == owner && k.name == name && !k.revoked && now < k.expires_unix_ns
        }) else {
            return;
        };
        let default = [bits, &key.bits]
            .into_iter()
            .find(|b| !b.is_empty())
            // A stored key never has empty bits (create refuses them, a
            // legacy load fills them); this guards in-memory keys only.
            .unwrap_or(ttx_api::caps::KEY_DEFAULT);
        for e in entries.iter_mut().filter(|e| e.bits.is_empty()) {
            let held = if e.session.is_empty() {
                key.groups
                    .iter()
                    .find(|g| g.group == e.group)
                    .map(|g| &g.bits)
            } else {
                key.sessions
                    .iter()
                    .find(|s| s.id == e.session)
                    .map(|s| &s.bits)
            };
            e.bits = held.map_or(default, String::as_str).to_owned();
        }
    }

    /// Groups `owner`'s sessions joined by hand since the daemon started, by session.
    pub fn joined(&self, owner: u32) -> HashMap<Id, Vec<String>> {
        self.joined
            .iter()
            .filter(|((uid, _), _)| *uid == owner)
            .map(|((_, id), groups)| (*id, groups.clone()))
            .collect()
    }

    /// Every join by hand: `uid`'s sessions' (every user's for root), with their owner.
    pub fn joins(&self, uid: u32) -> Vec<(u32, Id, Vec<String>)> {
        self.joined
            .iter()
            .filter(|((owner, _), _)| uid == 0 || *owner == uid)
            .map(|((owner, id), groups)| (*owner, *id, groups.clone()))
            .collect()
    }

    /// `owner`'s running session joined `group` by its owner's hand, or root's.
    pub fn join(&mut self, owner: u32, session: Id, group: &str) -> Result<(), String> {
        if !ttx_api::group_name(group) {
            return Err("a group is 1 to 32 of a-z 0-9 . _ -".into());
        }
        let at = (owner, session);
        let of_owner = self.joined.keys().filter(|(uid, _)| *uid == owner).count();
        if of_owner >= MAX_JOINED && !self.joined.contains_key(&at) {
            return Err(format!(
                "{MAX_JOINED} of uid {owner}'s running sessions have joined groups already"
            ));
        }
        let groups = self.joined.entry(at).or_default();
        if groups.len() >= ttx_api::MAX_GROUPS && !groups.iter().any(|g| g == group) {
            return Err(format!(
                "a session is in at most {} groups",
                ttx_api::MAX_GROUPS
            ));
        }
        if !groups.iter().any(|g| g == group) {
            groups.push(group.to_owned());
        }
        Ok(())
    }

    /// Forget joins of `owner`'s sessions that no longer run (`live` are those that do).
    pub fn prune_joins(&mut self, owner: u32, live: &[Id]) {
        self.joined
            .retain(|(uid, id), _| *uid != owner || live.contains(id));
    }

    /// Pending requests past their day lapse, as do approvals; a key's
    /// decided requests beyond the last few are forgotten.
    fn lapse(&mut self, now: u64) {
        for r in &mut self.requests {
            if matches!(r.state.as_str(), "pending" | "approved") && now >= r.expires_unix_ns {
                r.state = "lapsed".into();
            }
        }
        let mut seen: HashMap<Vec<u8>, usize> = HashMap::new();
        for i in (0..self.requests.len()).rev() {
            let r = &self.requests[i];
            if !matches!(r.state.as_str(), "pending" | "approved") {
                let n = seen.entry(r.key_id.clone()).or_default();
                *n += 1;
                if *n > MAX_DECIDED {
                    self.requests.remove(i);
                }
            }
        }
    }

    /// `owner`'s live key `name`.
    fn live_mut(&mut self, owner: u32, name: &str, now: u64) -> Result<&mut KeyInfo, String> {
        if self.unread {
            return Err("the issuer file could not be read at startup".into());
        }
        self.keys
            .iter_mut()
            .map(|(_, k)| k)
            .find(|k| {
                k.owner_uid == owner && k.name == name && !k.revoked && now < k.expires_unix_ns
            })
            .ok_or_else(|| format!("uid {owner} has no live issuer named {name}"))
    }

    /// Keep at most [`MAX_RECORDS`] of `owner`'s keys: the oldest revoked
    /// or expired go first, with their requests.
    fn forget_old(&mut self, owner: u32, now: u64) {
        while self
            .keys
            .iter()
            .filter(|(_, k)| k.owner_uid == owner)
            .count()
            > MAX_RECORDS
        {
            let Some(i) = self
                .keys
                .iter()
                .position(|(_, k)| k.owner_uid == owner && (k.revoked || now >= k.expires_unix_ns))
            else {
                break;
            };
            let (_, gone) = self.keys.remove(i);
            self.requests.retain(|r| r.key_id != gone.id);
        }
    }
}

/// Add sessions and groups to a key's scope, joining bits where it has them.
fn widen(
    key: &mut KeyInfo,
    sessions: Vec<(Id, String)>,
    groups: Vec<(String, String)>,
) -> Result<(), String> {
    let all_bits = sessions
        .iter()
        .map(|(_, b)| b)
        .chain(groups.iter().map(|(_, b)| b));
    for bits in all_bits {
        if !bits.chars().all(|b| BITS.contains(b)) {
            return Err(ONLY.into());
        }
    }
    // No bits: the key's own. The default guards only in-memory keys that
    // never went through create, which refuses empty bits.
    let own = if key.bits.is_empty() {
        ttx_api::caps::KEY_DEFAULT.to_owned()
    } else {
        key.bits.clone()
    };
    let new_bits = |bits: &str| {
        if bits.is_empty() {
            own.clone()
        } else {
            canonical(bits)
        }
    };
    for (id, bits) in sessions {
        match key.sessions.iter_mut().find(|s| s.id == id.to_bytes()) {
            Some(s) => s.bits = canonical(&(s.bits.clone() + &bits)),
            None => key.sessions.push(KeySession {
                id: id.to_bytes().to_vec(),
                bits: new_bits(&bits),
                name: String::new(),
            }),
        }
    }
    for (group, bits) in groups {
        if !ttx_api::group_name(&group) {
            return Err(format!("{group:?}: a group is 1 to 32 of a-z 0-9 . _ -"));
        }
        match key.groups.iter_mut().find(|g| g.group == group) {
            Some(g) => g.bits = canonical(&(g.bits.clone() + &bits)),
            None => key.groups.push(KeyScope {
                group,
                bits: new_bits(&bits),
                ..KeyScope::default()
            }),
        }
    }
    if key.sessions.len() + key.groups.len() > MAX_SCOPE {
        return Err(format!(
            "an issuer names at most {MAX_SCOPE} sessions and groups"
        ));
    }
    Ok(())
}

/// The bits `key` gives on `session` by its scope alone: as named by id;
/// by a followed group only for a session an agent owns that started in
/// it, or one that `joined` it by hand. An agent's session, however it came
/// into the group, is read (the group's `r` and `l`) and never typed into
/// through it, as a group never takes one in at create or add: only
/// `--session` gives it `x`.
fn scope_bits(key: &KeyInfo, session: &Session, joined: &[String]) -> String {
    let mut bits: String = key
        .sessions
        .iter()
        .filter(|s| s.id == session.id.to_bytes())
        .map(|s| s.bits.as_str())
        .collect();
    if key.follow {
        for g in &key.groups {
            let member =
                joined.contains(&g.group) || (session.agent && session.groups.contains(&g.group));
            if !member {
                continue;
            }
            if session.agent {
                // Any program of the owner's can start one: read, never typed
                // into, whatever its proxy would take.
                bits += &g.bits.replace('x', "");
            } else {
                bits += &g.bits;
            }
        }
    }
    canonical(&bits)
}

/// Why a barred session is refused, and how it is cleared.
pub(crate) const BARRED: &str = "a token from this issuer on that session was preempted or revoked: its owner \
                      clears that with `ttx issuer add NAME --session S`";

fn barred(key: &KeyInfo, session: Id) -> bool {
    key.barred
        .iter()
        .any(|b| b.as_slice() == session.to_bytes())
}

/// Some of `lrx`, each once, in that order.
fn canonical(bits: &str) -> String {
    BITS.chars().filter(|b| bits.contains(*b)).collect()
}

/// A holder's reason, shown to the owner as plain text: one line, nothing
/// a terminal would act on or a reader could not see, and short.
pub fn valid_reason(reason: &str) -> Result<(), String> {
    if reason.trim().is_empty() {
        return Err("give a reason".into());
    }
    if reason.chars().count() > MAX_REASON {
        return Err(format!("a reason is at most {MAX_REASON} characters"));
    }
    if reason.chars().any(ttx_api::hidden) {
        return Err("a reason is plain text: no control or invisible format characters".into());
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

pub(crate) fn id_of(bytes: &[u8]) -> Id {
    Id::from_bytes(bytes.try_into().unwrap_or_default())
}

/// Replace `path` with `bytes` so that a crash at any point leaves either
/// the old file or the new one, readable by root alone.
fn write_atomically(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000_000_000;
    const OWNER: u32 = 1000;

    fn new_key(name: &str, sessions: &[(Id, &str)], groups: &[(&str, &str)]) -> NewKey {
        NewKey {
            owner: OWNER,
            name: name.into(),
            sessions: sessions.iter().map(|(i, b)| (*i, (*b).into())).collect(),
            groups: groups
                .iter()
                .map(|(g, b)| ((*g).into(), (*b).into()))
                .collect(),
            follow: false,
            bits: "x".into(),
            ttl_secs: 30 * 86_400,
            holder: OWNER,
            may_request: false,
            created_by: "uid 1000 on pts3".into(),
        }
    }

    fn session(agent: bool, groups: &[&str]) -> Session {
        Session {
            id: Id::try_now().expect("id"),
            agent,
            groups: groups.iter().map(|g| (*g).into()).collect(),
        }
    }

    fn bits(k: &Keys, secret: &str, s: &Session) -> Result<String, String> {
        k.authorize(secret, OWNER, s, "", NOW).map(|e| e.bits)
    }

    #[test]
    fn a_key_covers_its_sessions_by_id_and_never_a_later_one_that_takes_the_name() {
        let mut k = Keys::default();
        let build = session(false, &[]);
        let (key, secret) = k
            .create(new_key("ci", &[(build.id, "x")], &[]), NOW)
            .expect("create");
        assert!(secret.starts_with(&format!("ttxk_{}_", id_of(&key.id))));
        assert_eq!(secret.len(), "ttxk_".len() + 36 + 1 + 32);
        assert_eq!(bits(&k, &secret, &build), Ok("x".into()));
        // A new session named `build` (or anything else) is another id.
        let renamed = session(false, &[]);
        assert!(bits(&k, &secret, &renamed).is_err());
        assert!(
            k.authorize(&secret, OWNER, &build, "r", NOW).is_err(),
            "no more than the scope gives"
        );
        // `ttx attach --view` asks for live output: the refusal names it.
        let live = k.authorize(&secret, OWNER, &build, "l", NOW).unwrap_err();
        assert_eq!(
            live,
            "the issuer gives x on that session, not l (live observation)"
        );
    }

    #[test]
    fn a_followed_group_covers_only_agent_sessions_started_in_it_and_sessions_joined_by_hand() {
        let mut k = Keys::default();
        let mut follow = new_key("deploy", &[], &[("prod", "rx")]);
        follow.follow = true;
        let (_, followed) = k.create(follow, NOW).expect("create");
        let (_, captured) = k
            .create(new_key("snapshot", &[], &[("prod", "x")]), NOW)
            .expect("create");
        // A script can start `ttx shell --group prod`: that is not enough.
        let started = session(false, &["prod"]);
        let agent = session(true, &["prod"]);
        let other_group = session(true, &["staging"]);
        let joined = session(false, &[]);
        k.join(OWNER, joined.id, "prod").expect("join");
        // Another user's proxy can claim the same id: its join is its own.
        let claimed = session(false, &[]);
        k.join(OWNER + 1, claimed.id, "prod").expect("their join");
        assert!(bits(&k, &followed, &started).is_err());
        // An agent's terminal started in the group is read, never typed
        // into, whatever its proxy would take.
        assert_eq!(bits(&k, &followed, &agent), Ok("r".into()));
        assert!(k.authorize(&followed, OWNER, &agent, "x", NOW).is_err());
        assert!(bits(&k, &followed, &other_group).is_err());
        assert_eq!(bits(&k, &followed, &joined), Ok("rx".into()));
        // An agent's session joined by hand is still an agent's: read only, as a
        // group never takes one in at create.
        let agent_joined = session(true, &[]);
        k.join(OWNER, agent_joined.id, "prod").expect("join");
        assert_eq!(bits(&k, &followed, &agent_joined), Ok("r".into()));
        // A group's l reaches an agent's session too; its x never does.
        let mut live = new_key("watch", &[], &[("prod", "lrx")]);
        live.follow = true;
        let (_, watching) = k.create(live, NOW).expect("create");
        assert_eq!(bits(&k, &watching, &agent), Ok("lr".into()));
        assert_eq!(bits(&k, &watching, &joined), Ok("lrx".into()));
        assert!(
            bits(&k, &followed, &claimed).is_err(),
            "not the owner's join"
        );
        // Without --follow a group is what it held at creation (the server
        // passes those as sessions): later members are never covered.
        for s in [&started, &agent, &joined] {
            assert!(bits(&k, &captured, s).is_err());
        }
        assert!(
            k.join(OWNER, joined.id, "Prod").is_err(),
            "not a group name"
        );
    }

    #[test]
    fn a_key_gives_l_r_and_x_only_and_needs_a_scope_and_a_name() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        assert!(k.create(new_key("a", &[(s.id, "w")], &[]), NOW).is_err());
        // Tokens name the issuer that minted them: a key is neither the user nor root.
        for taken in ["admin", "root"] {
            let why = k.create(new_key(taken, &[(s.id, "x")], &[]), NOW);
            assert!(why.is_err_and(|why| why.contains("not a name an issuer may take")));
        }
        let mut plain = new_key("plain", &[(s.id, "")], &[]);
        plain.bits = "lr".into();
        let (none_given, _) = k.create(plain, NOW).expect("no bits");
        assert_eq!(
            none_given.sessions[0].bits, "lr",
            "the key's own when none are given, never more"
        );
        assert!(k.create(new_key("a", &[], &[]), NOW).is_err());
        assert!(k.create(new_key("a b", &[(s.id, "x")], &[]), NOW).is_err());
        let mut follow = new_key("a", &[(s.id, "x")], &[]);
        follow.follow = true;
        assert!(k.create(follow, NOW).is_err(), "follow needs a group");
        let mut forever = new_key("a", &[(s.id, "x")], &[]);
        forever.ttl_secs = MAX_TTL_SECS + 1;
        assert!(k.create(forever, NOW).is_err());
        let (key, secret) = k
            .create(new_key("a", &[(s.id, "xrxl")], &[]), NOW)
            .expect("ok");
        assert_eq!(key.sessions[0].bits, "lrx");
        assert!(
            k.create(new_key("a", &[(s.id, "x")], &[]), NOW).is_err(),
            "taken"
        );
        assert!(k.authorize(&secret, OWNER, &s, "w", NOW).is_err());
        assert_eq!(
            k.authorize(&secret, OWNER, &s, "x", NOW).map(|e| e.bits),
            Ok("x".into())
        );
    }

    #[test]
    fn only_the_holder_uid_exchanges_a_live_key() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let mut held = new_key("ci", &[(s.id, "x")], &[]);
        held.holder = 2000;
        let (key, secret) = k.create(held, NOW).expect("create");
        let err = k
            .authorize(&secret, OWNER, &s, "", NOW)
            .expect_err("the owner");
        assert!(err.contains("uid 2000"), "{err}");
        assert!(k.authorize(&secret, 2000, &s, "", NOW).is_ok());
        assert!(k.authorize("ttxk_nope", 2000, &s, "", NOW).is_err());
        assert!(
            k.authorize(&secret, 2000, &s, "", key.expires_unix_ns)
                .is_err(),
            "expired"
        );
        k.revoke(OWNER, "ci", NOW).expect("revoke");
        assert_eq!(
            k.authorize(&secret, 2000, &s, "", NOW).err(),
            Some("the issuer was revoked".into())
        );
        assert!(k.revoke(OWNER, "ci", NOW).is_err(), "once");
        // The name is free again, and the record stays.
        k.create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("again");
        assert_eq!(k.list(OWNER, "ci").len(), 2);
        assert!(k.list(OWNER + 1, "").is_empty(), "another uid's");
        assert_eq!(k.list(0, "").len(), 2, "root sees all");
    }

    #[test]
    fn a_barred_session_waits_for_its_owner_to_add_it_back_with_no_more_bits() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let mut ci = new_key("ci", &[(s.id, "r")], &[]);
        ci.bits = "lr".into();
        let (key, secret) = k.create(ci, NOW).expect("create");
        assert_eq!(k.bar(id_of(&key.id), s.id), None, "saved");
        let err = k
            .authorize(&secret, OWNER, &s, "", NOW)
            .expect_err("barred");
        assert!(err.contains("ttx issuer add"), "{err}");
        // Added back with no bits: what it gave before, not the key's own `l` besides.
        k.add(
            OWNER,
            "ci",
            vec![(s.id, String::new())],
            Vec::new(),
            &[s.id],
            NOW,
        )
        .expect("add back");
        assert_eq!(bits(&k, &secret, &s), Ok("r".into()));
        let new = session(false, &[]);
        k.add(
            OWNER,
            "ci",
            vec![(new.id, String::new())],
            Vec::new(),
            &[new.id],
            NOW,
        )
        .expect("add a session");
        assert_eq!(
            bits(&k, &secret, &new),
            Ok("lr".into()),
            "a new one: the key's own"
        );
    }

    #[test]
    fn a_group_added_again_without_bits_captures_its_members_at_the_groups_bits() {
        let mut k = Keys::default();
        k.create(new_key("ci", &[], &[("ci", "r")]), NOW)
            .expect("create");
        let mut entries = vec![
            KeyScope {
                group: "ci".into(),
                ..KeyScope::default()
            },
            KeyScope {
                group: "new".into(),
                ..KeyScope::default()
            },
        ];
        k.fill_bits(OWNER + 1, "ci", &mut entries, "", NOW);
        assert_eq!(entries[0].bits, "", "another owner's key of that name");
        // An expired key of that name gives nothing either.
        let mut expired = Keys::default();
        let mut old = new_key("ci", &[], &[("ci", "rx")]);
        old.ttl_secs = 1;
        expired.create(old, NOW).expect("create");
        expired.fill_bits(OWNER, "ci", &mut entries, "", NOW + 2 * NS);
        assert_eq!(entries[0].bits, "", "expired");
        k.fill_bits(OWNER, "ci", &mut entries, "", NOW);
        assert_eq!(
            (entries[0].bits.as_str(), entries[1].bits.as_str()),
            ("r", "x"),
            "the group's own bits; a new group the key's"
        );
        // As the server then passes them: the members at `r`, the new group at `x`.
        let member = session(false, &[]);
        let sessions = vec![(member.id, entries[0].bits.clone())];
        let groups = entries
            .iter()
            .map(|e| (e.group.clone(), e.bits.clone()))
            .collect();
        let key = k.add(OWNER, "ci", sessions, groups, &[], NOW).expect("add");
        assert_eq!(key.sessions[0].bits, "r");
        assert_eq!(key.groups[1].bits, "x");
    }

    #[test]
    fn an_entry_added_without_bits_gets_the_keys_own_bits_and_never_more() {
        let mut k = Keys::default();
        let (old, new) = (session(false, &[]), session(false, &[]));
        let mut made = new_key("ci", &[(old.id, "x")], &[]);
        made.bits = "r".into();
        let (key, _) = k.create(made, NOW).expect("create");
        assert_eq!(key.bits, "r");
        let entry = |s: &Session| KeyScope {
            session: s.id.to_bytes().to_vec(),
            ..KeyScope::default()
        };
        let group = KeyScope {
            group: "ci".into(),
            ..KeyScope::default()
        };
        let mut entries = vec![entry(&old), entry(&new), group.clone()];
        k.fill_bits(OWNER, "ci", &mut entries, "", NOW);
        let filled: Vec<&str> = entries.iter().map(|e| e.bits.as_str()).collect();
        assert_eq!(
            filled,
            ["x", "r", "r"],
            "kept where named; else the key's r, not x"
        );
        // `--bits` given to the add is for what is new only.
        let mut entries = vec![entry(&old), group];
        k.fill_bits(OWNER, "ci", &mut entries, "rx", NOW);
        let filled: Vec<&str> = entries.iter().map(|e| e.bits.as_str()).collect();
        assert_eq!(filled, ["x", "rx"]);
        // A key with no bits of its own gives the default (one older than
        // them is given `x` on load).
        k.keys[0].1.bits.clear();
        let mut entries = vec![entry(&new)];
        k.fill_bits(OWNER, "ci", &mut entries, "", NOW);
        assert_eq!(entries[0].bits, ttx_api::caps::KEY_DEFAULT);
        assert!(
            k.create(
                NewKey {
                    bits: "w".into(),
                    ..new_key("raw", &[(new.id, "")], &[])
                },
                NOW
            )
            .is_err(),
            "never w"
        );
    }

    #[test]
    fn joins_are_listed_to_their_owner_and_root_alone() {
        let mut k = Keys::default();
        let (mine, theirs) = (session(false, &[]), session(false, &[]));
        k.join(OWNER, mine.id, "ci").expect("join");
        k.join(OWNER + 1, theirs.id, "ci").expect("join");
        assert_eq!(k.joins(OWNER), [(OWNER, mine.id, vec!["ci".to_owned()])]);
        assert_eq!(k.joins(0).len(), 2);
    }

    #[test]
    fn a_key_is_extended_from_now_within_a_year_and_only_while_it_lives() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let (_, secret) = k
            .create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        let (key, earlier, _) = k
            .extend(OWNER, "ci", 90 * 86_400, false, NOW)
            .expect("longer");
        assert!(!earlier);
        assert_eq!(key.expires_unix_ns, NOW + 90 * 86_400 * NS);
        assert_eq!(key.sessions.len(), 1, "the scope unchanged");
        k.cache(id_of(&key.id), s.id, "x", "tok".into());
        let (key, earlier, _) = k.extend(OWNER, "ci", 60, false, NOW).expect("shorter");
        assert!(earlier && key.expires_unix_ns == NOW + 60 * NS);
        assert!(
            k.cached(id_of(&key.id), s.id, "x").is_none(),
            "no token given again past the new end"
        );
        assert!(
            k.extend(OWNER, "ci", 0, false, NOW).is_err(),
            "now is not a life"
        );
        assert!(k.extend(OWNER, "ci", MAX_TTL_SECS + 1, false, NOW).is_err());
        assert!(
            k.extend(OWNER + 1, "ci", 60, false, NOW).is_err(),
            "another's"
        );
        // Once it has expired, or is revoked, it stays so.
        assert!(k.extend(OWNER, "ci", 60, false, NOW + 61 * NS).is_err());
        assert!(k.authorize(&secret, OWNER, &s, "", NOW + 61 * NS).is_err());
        let (_, second) = k
            .create(new_key("cd", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        k.revoke(OWNER, "cd", NOW).expect("revoke");
        assert!(k.extend(OWNER, "cd", 60, false, NOW).is_err());
        assert!(k.authorize(&second, OWNER, &s, "", NOW).is_err());
    }

    #[test]
    fn a_later_only_extension_refuses_an_expiry_no_later_and_changes_nothing() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        k.create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        let (key, ..) = k
            .extend(OWNER, "ci", 90 * 86_400, true, NOW)
            .expect("later");
        let until = key.expires_unix_ns;
        assert!(k.extend(OWNER, "ci", 60, true, NOW).is_err(), "earlier");
        assert!(
            k.extend(OWNER, "ci", 90 * 86_400, true, NOW).is_err(),
            "the same expiry is not later"
        );
        assert_eq!(
            k.list(OWNER, "ci")[0].expires_unix_ns,
            until,
            "a refusal moved nothing"
        );
    }

    #[test]
    fn a_group_added_again_never_unbars_its_members_and_a_session_named_does() {
        let mut k = Keys::default();
        let member = session(false, &["ci"]);
        let (key, secret) = k
            .create(new_key("ci", &[(member.id, "x")], &[("ci", "x")]), NOW)
            .expect("create");
        assert_eq!(k.bar(id_of(&key.id), member.id), None);
        // `ttx key add ci --group ci` captures the member again, by id.
        k.add(
            OWNER,
            "ci",
            vec![(member.id, "x".into())],
            vec![("ci".into(), "x".into())],
            &[],
            NOW,
        )
        .expect("add the group");
        assert!(
            k.authorize(&secret, OWNER, &member, "", NOW).is_err(),
            "still barred"
        );
        k.add(
            OWNER,
            "ci",
            vec![(member.id, String::new())],
            Vec::new(),
            &[member.id],
            NOW,
        )
        .expect("add the session");
        assert!(k.authorize(&secret, OWNER, &member, "", NOW).is_ok());
    }

    #[test]
    fn nothing_is_asked_or_approved_for_a_session_the_key_is_barred_from() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let mut asking = new_key("ci", &[(s.id, "r")], &[]);
        asking.may_request = true;
        let (key, secret) = k.create(asking, NOW).expect("create");
        let r = k
            .request(&secret, OWNER, s.id, "x", "deploy", NOW)
            .expect("request");
        k.bar(id_of(&key.id), s.id);
        let err = k
            .request(&secret, OWNER, s.id, "x", "again", NOW)
            .expect_err("barred");
        assert!(err.contains("--session"), "{err}");
        assert!(
            k.decide(OWNER, id_of(&r.id), true, NOW).is_err(),
            "no approval"
        );
        assert!(
            k.decide(OWNER, id_of(&r.id), false, NOW).is_ok(),
            "a denial is fine"
        );
    }

    #[test]
    fn a_request_is_plain_short_text_and_at_most_three_wait() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let (_, plain) = k
            .create(new_key("plain", &[(s.id, "r")], &[]), NOW)
            .expect("create");
        assert!(
            k.request(&plain, OWNER, s.id, "x", "deploy", NOW).is_err(),
            "no --may-request"
        );
        let mut asking = new_key("ci", &[(s.id, "r")], &[]);
        asking.may_request = true;
        let (_, secret) = k.create(asking, NOW).expect("create");
        let ask = |k: &mut Keys, reason: &str| k.request(&secret, OWNER, s.id, "x", reason, NOW);
        for bad in [
            "",
            "  ",
            "run \x1b]0;pwned\x07",
            "a\u{202e}b",
            "two\nlines",
            &"x".repeat(201),
        ] {
            assert!(ask(&mut k, bad).is_err(), "{bad:?}");
        }
        assert!(k.request(&secret, OWNER, s.id, "w", "keys", NOW).is_err());
        assert!(
            k.request(&secret, OWNER + 1, s.id, "x", "not mine", NOW)
                .is_err()
        );
        for _ in 0..MAX_PENDING {
            ask(&mut k, &"ü".repeat(200)).expect("within the cap");
        }
        assert!(ask(&mut k, "one more").is_err());
        let shown = k.requests(OWNER, NOW);
        assert_eq!(shown.len(), MAX_PENDING);
        assert!(k.requests(OWNER + 1, NOW).is_empty());
        // A day later they lapse, and make room.
        assert!(
            k.request(&secret, OWNER, s.id, "x", "again", NOW + REQUEST_SECS * NS)
                .is_ok()
        );
    }

    #[test]
    fn an_approval_is_one_exchange_of_that_key_session_and_bits_within_a_day() {
        let mut k = Keys::default();
        let (s, other) = (session(false, &[]), session(false, &[]));
        let mut asking = new_key("ci", &[(s.id, "r")], &[]);
        asking.may_request = true;
        let (_, secret) = k.create(asking.clone_for_test(), NOW).expect("create");
        let r = k
            .request(&secret, OWNER, s.id, "x", "deploy", NOW)
            .expect("request");
        let id = id_of(&r.id);
        assert!(
            k.authorize(&secret, OWNER, &s, "x", NOW).is_err(),
            "not yet"
        );
        assert!(k.decide(OWNER + 1, id, true, NOW).is_err(), "not their key");
        k.decide(OWNER, id, true, NOW).expect("approve");
        assert!(k.decide(OWNER, id, false, NOW).is_err(), "decided");
        assert!(
            k.authorize(&secret, OWNER, &other, "x", NOW).is_err(),
            "another session"
        );
        assert!(
            k.authorize(&secret, OWNER, &s, "rx", NOW).is_err(),
            "other bits"
        );
        let later = NOW + REQUEST_SECS * NS;
        assert!(
            k.authorize(&secret, OWNER, &s, "x", later).is_err(),
            "a day on"
        );
        let ex = k.authorize(&secret, OWNER, &s, "x", NOW).expect("approved");
        assert_eq!(ex.approval, Some(id));
        k.exchanged(&ex, KeyUse::default(), NOW).expect("used");
        assert!(k.authorize(&secret, OWNER, &s, "x", NOW).is_err(), "once");
        assert!(
            k.exchanged(&ex, KeyUse::default(), NOW).is_err(),
            "not twice"
        );
        // Another key with the same name never inherits it.
        k.revoke(OWNER, "ci", NOW).expect("revoke");
        let r = k.request(&secret, OWNER, s.id, "x", "x", NOW);
        assert!(r.is_err(), "revoked");
        let (_, renamed) = k.create(asking, NOW).expect("create");
        assert!(k.authorize(&renamed, OWNER, &s, "x", NOW).is_err());
        // A denial gives nothing.
        let r = k
            .request(&renamed, OWNER, s.id, "x", "deploy", NOW)
            .expect("request");
        k.decide(0, id_of(&r.id), false, NOW).expect("root denies");
        assert!(k.authorize(&renamed, OWNER, &s, "x", NOW).is_err());
    }

    #[test]
    fn an_exchange_uses_the_narrowest_approval_that_covers_it() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let mut asking = new_key("ci", &[(s.id, "r")], &[]);
        asking.may_request = true;
        let (_, secret) = k.create(asking, NOW).expect("create");
        // The wider one first, so stored order alone would pick it.
        for bits in ["lrx", "l"] {
            let r = k
                .request(&secret, OWNER, s.id, bits, "deploy", NOW)
                .expect("request");
            k.decide(OWNER, id_of(&r.id), true, NOW).expect("approve");
        }
        let ex = k.authorize(&secret, OWNER, &s, "l", NOW).expect("approved");
        k.exchanged(&ex, KeyUse::default(), NOW).expect("used");
        assert_eq!(
            k.authorize(&secret, OWNER, &s, "lrx", NOW).map(|e| e.bits),
            Ok("lrx".into()),
            "the wider one is left"
        );
    }

    #[test]
    fn uses_are_kept_bounded_and_newest_last() {
        let mut k = Keys::default();
        let s = session(false, &[]);
        let (_, secret) = k
            .create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        for pid in 0..40 {
            let ex = k.authorize(&secret, OWNER, &s, "", NOW).expect("ok");
            let used = KeyUse {
                pid,
                exe: "/usr/bin/deployer".into(),
                ..KeyUse::default()
            };
            k.exchanged(&ex, used, NOW + u64::from(pid)).expect("used");
        }
        let key = &k.list(OWNER, "ci")[0];
        assert_eq!(key.uses.len(), MAX_USES);
        assert_eq!(key.uses.last().map(|u| u.pid), Some(39));
        assert_eq!(key.last_used_unix_ns, NOW + 39);
    }

    #[test]
    fn keys_and_their_revocations_are_kept_across_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("keys.pb");
        let s = session(false, &[]);
        let mut k = Keys::load(path.clone());
        let (_, kept) = k
            .create(new_key("kept", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        let (_, gone) = k
            .create(new_key("gone", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        k.revoke(OWNER, "gone", NOW).expect("revoke");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).expect("written").permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        let again = Keys::load(path);
        assert!(again.authorize(&kept, OWNER, &s, "", NOW).is_ok());
        assert!(again.authorize(&gone, OWNER, &s, "", NOW).is_err());
        assert!(again.list(OWNER, "gone")[0].revoked, "the record stays");
    }

    /// A store as a daemon before `l` wrote it: no format, a key `old` with
    /// `r` (scope, group, a use and a pending request), and a key `bare` with
    /// no bits of its own. Returns the file, the session and both secrets.
    fn legacy_store(dir: &std::path::Path) -> (std::path::PathBuf, Session, String, String) {
        let path = dir.join("keys.pb");
        let s = session(false, &[]);
        let mut k = Keys::load(path.clone());
        let mut made = new_key("old", &[(s.id, "r")], &[("ci", "rx")]);
        made.bits = "r".into();
        made.may_request = true;
        let (_, old) = k.create(made, NOW).expect("create");
        let (_, bare) = k
            .create(new_key("bare", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        k.request(&old, OWNER, s.id, "rx", "deploy", NOW)
            .expect("request");
        let mut file =
            KeysFile::decode(std::fs::read(&path).expect("read").as_slice()).expect("decode");
        file.format = 0;
        file.keys[0].key.as_mut().expect("key").uses.push(KeyUse {
            bits: "r".into(),
            ..KeyUse::default()
        });
        file.keys[1].key.as_mut().expect("key").bits.clear();
        std::fs::write(&path, file.encode_to_vec()).expect("write");
        (path, s, old, bare)
    }

    #[test]
    fn a_legacy_keys_read_keeps_its_live_output_and_is_written_back_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, s, old, bare) = legacy_store(dir.path());
        let mut k = Keys::load(path.clone());
        let key = &k.list(OWNER, "old")[0];
        assert_eq!(key.bits, "lr");
        assert_eq!(key.sessions[0].bits, "lr");
        assert_eq!(key.groups[0].bits, "lrx");
        assert_eq!(key.uses[0].bits, "lr");
        assert_eq!(k.list(OWNER, "bare")[0].bits, "x", "what it gave then");
        assert_eq!(k.requests(OWNER, NOW)[0].bits, "lrx");
        assert_eq!(bits(&k, &old, &s), Ok("lr".into()));
        assert_eq!(bits(&k, &bare, &s), Ok("x".into()));
        let written =
            KeysFile::decode(std::fs::read(&path).expect("read").as_slice()).expect("decode");
        assert_eq!(written.format, FORMAT, "written back");
    }

    #[test]
    fn a_new_keys_read_alone_stays_history_alone_across_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, s, old, _) = legacy_store(dir.path());
        let mut k = Keys::load(path.clone());
        let (_, new) = k
            .create(new_key("new", &[(s.id, "r")], &[]), NOW)
            .expect("create");
        for _ in 0..2 {
            let again = Keys::load(path.clone());
            assert_eq!(bits(&again, &new, &s), Ok("r".into()));
            assert_eq!(bits(&again, &old, &s), Ok("lr".into()), "migrated once");
            assert_eq!(again.list(OWNER, "old")[0].uses[0].bits, "lr");
        }
    }

    #[test]
    fn a_live_bit_already_in_a_legacy_store_is_left_as_it_is() {
        // A store that was upgraded, then written by an older daemon, then
        // upgraded again: its `l` must not be doubled or dropped.
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, _, _, _) = legacy_store(dir.path());
        let mut file =
            KeysFile::decode(std::fs::read(&path).expect("read").as_slice()).expect("decode");
        let bare = file.keys[1].key.as_mut().expect("key");
        bare.bits = "l".into();
        bare.sessions[0].bits = "lx".into();
        std::fs::write(&path, file.encode_to_vec()).expect("write");
        let k = Keys::load(path);
        assert_eq!(k.list(OWNER, "bare")[0].bits, "l");
        assert_eq!(k.list(OWNER, "bare")[0].sessions[0].bits, "lx");
    }

    #[test]
    fn a_read_approved_before_keys_held_l_still_lets_a_watch_through_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("keys.pb");
        let s = session(false, &[]);
        let mut k = Keys::load(path.clone());
        let mut asking = new_key("ci", &[(s.id, "x")], &[]);
        asking.may_request = true;
        let (_, secret) = k.create(asking, NOW).expect("create");
        let r = k
            .request(&secret, OWNER, s.id, "r", "watch", NOW)
            .expect("request");
        k.decide(OWNER, id_of(&r.id), true, NOW).expect("approve");
        let mut file =
            KeysFile::decode(std::fs::read(&path).expect("read").as_slice()).expect("decode");
        file.format = 0;
        std::fs::write(&path, file.encode_to_vec()).expect("write");

        let mut k = Keys::load(path.clone());
        let ex = k
            .authorize(&secret, OWNER, &s, "l", NOW)
            .expect("the migrated lr approval covers l");
        assert_eq!(ex.bits, "l", "never more than asked");
        k.exchanged(&ex, KeyUse::default(), NOW).expect("used");
        assert!(k.authorize(&secret, OWNER, &s, "l", NOW).is_err(), "once");
    }

    #[test]
    fn a_newer_key_file_loads_nothing_and_is_never_written_over() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("keys.pb");
        let s = session(false, &[]);
        Keys::load(path.clone())
            .create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        let mut file =
            KeysFile::decode(std::fs::read(&path).expect("read").as_slice()).expect("decode");
        file.format = FORMAT + 1;
        let newer = file.encode_to_vec();
        std::fs::write(&path, &newer).expect("write");
        let mut k = Keys::load(path.clone());
        assert!(k.list(OWNER, "").is_empty());
        assert!(k.create(new_key("b", &[(s.id, "x")], &[]), NOW).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), newer);
    }

    #[test]
    fn a_crash_mid_write_leaves_the_old_keys_and_a_bad_file_is_never_written_over() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("keys.pb");
        let s = session(false, &[]);
        let mut k = Keys::load(path.clone());
        let (_, secret) = k
            .create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        // A write cut short leaves its temporary file, never a torn keys.pb.
        std::fs::write(path.with_extension("tmp"), b"\x0a\xff partial").expect("tmp");
        assert!(
            Keys::load(path.clone())
                .authorize(&secret, OWNER, &s, "", NOW)
                .is_ok()
        );
        // A file that does not read loads no keys and refuses every change.
        std::fs::write(&path, b"\x0a\xff torn").expect("corrupt");
        let mut bad = Keys::load(path.clone());
        assert!(bad.authorize(&secret, OWNER, &s, "", NOW).is_err());
        assert!(
            bad.create(new_key("new", &[(s.id, "x")], &[]), NOW)
                .is_err()
        );
        assert_eq!(std::fs::read(&path).expect("kept"), b"\x0a\xff torn");
    }

    #[test]
    fn a_change_that_cannot_be_written_is_refused_but_a_revocation_holds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(false, &[]);
        let mut k = Keys::load(dir.path().join("keys.pb"));
        let (_, secret) = k
            .create(new_key("ci", &[(s.id, "x")], &[]), NOW)
            .expect("create");
        // The store goes away: nothing more can be written.
        k.path = Some(dir.path().join("gone").join("keys.pb"));
        assert!(k.create(new_key("more", &[(s.id, "x")], &[]), NOW).is_err());
        assert!(k.list(OWNER, "more").is_empty(), "put back");
        assert!(
            k.add(OWNER, "ci", vec![(s.id, "r".into())], Vec::new(), &[], NOW)
                .is_err()
        );
        assert_eq!(bits(&k, &secret, &s), Ok("x".into()), "put back");
        let end = k.list(OWNER, "ci")[0].expires_unix_ns;
        assert!(
            k.extend(OWNER, "ci", 60 * 86_400, false, NOW).is_err(),
            "later: refused"
        );
        assert_eq!(k.list(OWNER, "ci")[0].expires_unix_ns, end, "put back");
        let (_, earlier, unsaved) = k
            .extend(OWNER, "ci", 3600, false, NOW)
            .expect("earlier: held");
        assert!(earlier && unsaved.is_some(), "said");
        assert_eq!(k.list(OWNER, "ci")[0].expires_unix_ns, NOW + 3600 * NS);
        let (_, unsaved) = k.revoke(OWNER, "ci", NOW).expect("revoked");
        assert!(
            unsaved.is_some_and(|why| why.contains("written again")),
            "said"
        );
        assert!(
            k.authorize(&secret, OWNER, &s, "", NOW).is_err(),
            "and held"
        );
        // The store comes back: the next try writes the revocation.
        k.path = Some(dir.path().join("keys.pb"));
        k.retry_save();
        let again = Keys::load(dir.path().join("keys.pb"));
        assert!(
            again.authorize(&secret, OWNER, &s, "", NOW).is_err(),
            "kept"
        );
        assert!(again.list(OWNER, "ci")[0].revoked);
    }

    impl NewKey {
        fn clone_for_test(&self) -> NewKey {
            NewKey {
                owner: self.owner,
                name: self.name.clone(),
                sessions: self.sessions.clone(),
                groups: self.groups.clone(),
                follow: self.follow,
                bits: self.bits.clone(),
                ttl_secs: self.ttl_secs,
                holder: self.holder,
                may_request: self.may_request,
                created_by: self.created_by.clone(),
            }
        }
    }
}
