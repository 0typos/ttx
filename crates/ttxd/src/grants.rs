//! Grants (DISCOVERY decision 19): a bearer token naming a principal and
//! the bits it holds on one owned terminal, until it expires or is revoked.
//! Kept in memory and in the store for a restart on the same boot (token
//! hashes only); a file that cannot be written is removed, which fails closed
//! (holders ask again); issues and revocations are audited in the host
//! segment. Only the token's hash is kept.
//!
//! The principal is derived under the issuer (`uid1000/claude`), so a
//! holder cannot pass for another actor or another user. A grant binds to a
//! proxy pid, the process that will check it: it holds for that owned
//! terminal and no other.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;

use tokio::sync::watch;
use ttx_api::caps;
use ttx_api::v1::Proof;
use ttx_id::Id;

/// Bits a grant may hold in canonical order. The proxy queue enforces
/// raw input (`w`). Live observation uses `l`.
const BITS: &str = ttx_api::caps::ALL;
/// The longest a grant lives, and how many live grants one uid may hold:
/// the table is a root daemon's memory.
const MAX_TTL_SECS: u32 = 24 * 3600;
const MAX_PER_UID: usize = 64;

/// The process a grant is for: a pid alone could be reused by another
/// process (another user's `ttx shell`), so its start time comes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Proxy {
    pub pid: u32,
    /// Start time since boot, in clock ticks (`/proc/<pid>/stat`).
    pub start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: Id,
    pub principal: String,
    pub bits: String,
    pub proxy: Proxy,
    /// A test server's grant, good for any proxy (ttxd-apitest only).
    pub any_proxy: bool,
    pub expires_unix_ns: u64,
    /// Who and where, as text for a person: "uid N on ptsM", "root", "key NAME".
    pub issuer: String,
    /// The issuer that minted it, and what showed its right to (P70).
    pub minted: Minted,
    pub revoked: bool,
    /// A lock of its was preempted: it may not lock again.
    pub no_lock: bool,
    /// The grant this one was narrowed from: revoked or expired, it takes
    /// this one with it.
    pub parent: Option<Id>,
    /// The uid the grant was issued by and for.
    pub owner_uid: u32,
    /// The uid that uses it, when not the owner's: a service key's holder.
    /// The proxy (the owner's) still checks it as its own.
    pub holder_uid: Option<u32>,
    /// The service key it was exchanged for, and the session: revoking the
    /// key ends it, and preempting or revoking it bars the key there.
    pub key: Option<KeyLink>,
}

/// What ties a grant to the service key it was exchanged for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLink {
    pub key: Id,
    pub session: Id,
}

/// Live grants one service key may have out at once, apart from its owner's
/// own cap: a leaked key cannot fill the owner's table.
pub const MAX_PER_KEY: usize = 8;

/// A timed exclusive hold on a terminal's `x` (decision 11): while it
/// lasts, no other grant may submit there. Never the keyboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    /// The grant holding it: names are the issuer's choice, so two grants
    /// can share a principal, and only the grant is the holder.
    pub holder: Id,
    pub principal: String,
    pub expires_unix_ns: u64,
}

/// How deep grants narrow (`uid1000/a/b/c/d`).
const MAX_DEPTH: usize = 4;

/// The longest a lock is held without renewal: a dead holder frees the
/// terminal by then.
const MAX_LOCK_SECS: u32 = 3600;

/// How long a lock is held when the request names no length.
pub(crate) const DEFAULT_LOCK_SECS: u32 = 600;

#[derive(Debug, Default)]
pub struct Grants {
    by_hash: HashMap<[u8; 32], Grant>,
    locks: HashMap<Proxy, Lock>,
    preemption_watchers: HashMap<Id, watch::Sender<bool>>,
    /// Where they are kept across a restart, and for which boot; what was
    /// last written there.
    file: Option<(std::path::PathBuf, String)>,
    saved: Vec<u8>,
}

/// The issuer every user has without making it: the user (P69).
pub const ADMIN: &str = "admin";

/// The issuer that minted a grant, and what showed its right to (P70).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Minted {
    /// [`ADMIN`], "root", or a key's name; empty on a grant from before this was kept.
    pub by: String,
    pub proof: Proof,
}

impl Minted {
    /// The owner, let through by sudo (P71).
    pub fn sudo() -> Minted {
        Minted {
            by: ADMIN.into(),
            proof: Proof::Sudo,
        }
    }

    pub fn root() -> Minted {
        Minted {
            by: "root".into(),
            proof: Proof::Root,
        }
    }
}

/// Whether a token may bear `name` and live `ttl_secs`: asked when one is minted, and
/// when one is asked for, so that what waits to be approved can be.
pub fn named(name: &str, ttl_secs: u32) -> Result<(), String> {
    let valid_name = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !valid_name {
        return Err("a token name is 1 to 64 of A-Z a-z 0-9 . _ -".into());
    }
    if name == ADMIN {
        return Err(format!(
            "{ADMIN} is every user's own issuer, not a name to take"
        ));
    }
    if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
        return Err(format!("a token lives 1 s to {MAX_TTL_SECS} s"));
    }
    Ok(())
}

impl Grants {
    /// The grants kept at `path` for this boot, or none (another boot's
    /// name dead proxies; an unreadable file fails closed, to no grants).
    pub fn persisted(path: std::path::PathBuf, boot: String) -> Grants {
        let mut g = Grants::default();
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(f) = <ttx_api::v1::GrantsFile as ttx_frame::Message>::decode(bytes.as_slice())
            && f.boot_id == boot
        {
            let id = |b: &[u8]| <[u8; 16]>::try_from(b).ok().map(Id::from_bytes);
            for s in f.grants {
                let (Ok(hash), Some(gid)) = (<[u8; 32]>::try_from(s.hash.as_slice()), id(&s.id))
                else {
                    continue;
                };
                g.by_hash.insert(
                    hash,
                    Grant {
                        id: gid,
                        principal: s.principal,
                        bits: s.bits,
                        proxy: Proxy {
                            pid: s.proxy_pid,
                            start: s.proxy_start,
                        },
                        any_proxy: s.any_proxy,
                        expires_unix_ns: s.expires_unix_ns,
                        issuer: s.issuer,
                        minted: Minted {
                            proof: Proof::try_from(s.proof).unwrap_or_default(),
                            by: s.minted_by,
                        },
                        revoked: s.revoked,
                        no_lock: s.no_lock,
                        parent: id(&s.parent),
                        owner_uid: s.owner_uid,
                        holder_uid: s.holder_uid,
                        key: id(&s.key)
                            .zip(id(&s.key_session))
                            .map(|(key, session)| KeyLink { key, session }),
                    },
                );
            }
            for l in f.locks {
                let Some(holder) = id(&l.holder) else {
                    continue;
                };
                g.locks.insert(
                    Proxy {
                        pid: l.proxy_pid,
                        start: l.proxy_start,
                    },
                    Lock {
                        holder,
                        principal: l.principal,
                        expires_unix_ns: l.expires_unix_ns,
                    },
                );
            }
            g.saved = bytes;
            // Proxies that ended while the daemon was down: their grants
            // authorise nothing and would hold places in the cap.
            let alive = |p: &Proxy| p.pid == 0 || crate::live::start_ticks(p.pid) == Some(p.start);
            g.by_hash.retain(|_, x| x.any_proxy || alive(&x.proxy));
            g.locks.retain(|p, _| alive(p));
        }
        g.file = Some((path, boot));
        g
    }

    /// Write them out if they changed since: atomically, readable by root
    /// alone. A failure is logged; the grants in memory still hold.
    pub fn save(&mut self) {
        let Some((path, boot)) = &self.file else {
            return;
        };
        let file = ttx_api::v1::GrantsFile {
            boot_id: boot.clone(),
            grants: {
                let mut all: Vec<_> = self
                    .by_hash
                    .iter()
                    .map(|(h, g)| ttx_api::v1::StoredGrant {
                        hash: h.to_vec(),
                        id: g.id.to_bytes().to_vec(),
                        principal: g.principal.clone(),
                        bits: g.bits.clone(),
                        proxy_pid: g.proxy.pid,
                        proxy_start: g.proxy.start,
                        any_proxy: g.any_proxy,
                        expires_unix_ns: g.expires_unix_ns,
                        issuer: g.issuer.clone(),
                        minted_by: g.minted.by.clone(),
                        proof: g.minted.proof.into(),
                        revoked: g.revoked,
                        no_lock: g.no_lock,
                        owner_uid: g.owner_uid,
                        parent: g.parent.map(|p| p.to_bytes().to_vec()).unwrap_or_default(),
                        holder_uid: g.holder_uid,
                        key: g.key.map(|k| k.key.to_bytes().to_vec()).unwrap_or_default(),
                        key_session: g
                            .key
                            .map(|k| k.session.to_bytes().to_vec())
                            .unwrap_or_default(),
                    })
                    .collect();
                all.sort_by(|a, b| a.id.cmp(&b.id));
                all
            },
            locks: {
                let mut all: Vec<_> = self
                    .locks
                    .iter()
                    .map(|(p, l)| ttx_api::v1::StoredLock {
                        proxy_pid: p.pid,
                        proxy_start: p.start,
                        holder: l.holder.to_bytes().to_vec(),
                        principal: l.principal.clone(),
                        expires_unix_ns: l.expires_unix_ns,
                    })
                    .collect();
                all.sort_by_key(|l| (l.proxy_pid, l.proxy_start));
                all
            },
        };
        let bytes = ttx_frame::Message::encode_to_vec(&file);
        if bytes == self.saved {
            return;
        }
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let tmp = path.with_extension("tmp");
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            // No fsync: only a reboot loses the page cache, and a reboot
            // makes the file another boot's anyway.
            f.write_all(&bytes)?;
            std::fs::rename(&tmp, path)
        };
        if let Err(e) = write() {
            // An old file could bring back what was revoked: none at all
            // fails closed (a restart loads no grants).
            eprintln!(
                "ttxd: keep tokens in {}: {e}; dropping the file",
                path.display()
            );
            let _ = std::fs::remove_file(path);
            self.saved.clear();
        } else {
            self.saved = bytes;
        }
    }
}

impl Grants {
    /// Issue a grant; returns it with its token, which is not kept.
    #[expect(clippy::too_many_arguments, reason = "one grant's fields")]
    pub fn issue(
        &mut self,
        owner_uid: u32,
        name: &str,
        bits: &str,
        ttl_secs: u32,
        proxy: Proxy,
        issuer: String,
        minted: Minted,
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        if proxy.pid == 0 {
            return Err("a token is for one proxy".into());
        }
        self.issue_inner(
            owner_uid,
            name,
            bits,
            ttl_secs,
            proxy,
            false,
            issuer,
            minted,
            now_unix_ns,
            None,
        )
    }

    /// A grant any proxy of `owner_uid` may check: for a test server with
    /// no proxies to name. `bits`: the grant's bits (the apitest server's `--bits`,
    /// default rx).
    #[allow(dead_code, reason = "used by ttxd-apitest, not ttxd")]
    pub fn issue_for_tests(
        &mut self,
        owner_uid: u32,
        name: &str,
        bits: &str,
        ttl_secs: u32,
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        let any = Proxy { pid: 0, start: 0 };
        self.issue_inner(
            owner_uid,
            name,
            bits,
            ttl_secs,
            any,
            true,
            "test".into(),
            Minted::default(),
            now_unix_ns,
            None,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "one grant's fields")]
    fn issue_inner(
        &mut self,
        owner_uid: u32,
        name: &str,
        bits: &str,
        ttl_secs: u32,
        proxy: Proxy,
        any_proxy: bool,
        issuer: String,
        minted: Minted,
        now_unix_ns: u64,
        key: Option<KeyLink>,
    ) -> Result<(Grant, String), String> {
        named(name, ttl_secs)?;
        if bits.is_empty() || !bits.chars().all(|b| BITS.contains(b)) {
            return Err(format!(
                "a token holds some of {BITS}: {}",
                caps::explain(BITS)
            ));
        }
        self.prune(now_unix_ns);
        // Revoked ones too, until pruned: a holder narrowing and revoking
        // in a loop must meet the cap. A service key's grants, and what they
        // narrowed, count against that key alone: its holder cannot use up
        // the owner's own. Its holder (of another uid) cannot revoke them, so
        // a revoked one frees its place; a looser bound on all of them keeps
        // the table bounded.
        let live = self
            .by_hash
            .values()
            .filter(|g| now_unix_ns < g.expires_unix_ns);
        if let Some(link) = key {
            let of_key: Vec<_> = live
                .filter(|g| g.key.is_some_and(|k| k.key == link.key))
                .collect();
            if of_key.iter().filter(|g| !g.revoked).count() >= MAX_PER_KEY
                || of_key.len() >= MAX_PER_KEY * 8
            {
                return Err(format!(
                    "the issuer has {MAX_PER_KEY} live tokens out already"
                ));
            }
        } else if live
            .filter(|g| g.owner_uid == owner_uid && g.key.is_none())
            .count()
            >= MAX_PER_UID
        {
            return Err(format!(
                "uid {owner_uid} holds {MAX_PER_UID} live tokens already"
            ));
        }
        let token = random_token().map_err(|e| format!("no randomness: {e}"))?;
        let bits = BITS.chars().filter(|&bit| bits.contains(bit)).collect();
        let grant = Grant {
            id: Id::try_now().map_err(|e| format!("no randomness for the token id: {e}"))?,
            principal: format!("uid{owner_uid}/{name}"),
            bits,
            proxy,
            any_proxy,
            expires_unix_ns: now_unix_ns.saturating_add(u64::from(ttl_secs) * 1_000_000_000),
            issuer,
            minted,
            revoked: false,
            no_lock: false,
            parent: None,
            owner_uid,
            holder_uid: None,
            key,
        };
        self.by_hash.insert(hash(&token), grant.clone());
        Ok((grant, token))
    }

    /// The grant `token` names, if `caller` (a process of `uid`) may use
    /// `bit` with it now.
    pub fn check(
        &self,
        token: &str,
        bit: char,
        caller: Proxy,
        uid: u32,
        now_unix_ns: u64,
    ) -> Result<&Grant, String> {
        let g = self.by_hash.get(&hash(token)).ok_or("no such token")?;
        if g.revoked {
            return Err("the token was revoked".into());
        }
        if now_unix_ns >= g.expires_unix_ns {
            return Err("the token has expired".into());
        }
        if uid != g.owner_uid {
            return Err("the token is another user's".into());
        }
        if !g.any_proxy && g.proxy != caller {
            return Err("the token is for another terminal".into());
        }
        if !g.bits.contains(bit) {
            return Err(format!(
                "the token does not hold {}",
                caps::explain(&bit.to_string())
            ));
        }
        Ok(g)
    }

    /// A narrower grant from the one `token` names, for its holder (a
    /// process of `uid`) to pass on: some of its bits, for no longer than it
    /// lives, on the same terminal, named under it (`uid1000/claude/tests`).
    /// Revoking or the expiry of the one it came from ends it too.
    pub fn attenuate(
        &mut self,
        token: &str,
        uid: u32,
        name: &str,
        bits: &str,
        ttl_secs: u32,
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        let parent = self.usable(token, uid, now_unix_ns)?.clone();
        if self.depth(&parent) >= MAX_DEPTH {
            return Err(format!("tokens narrow at most {MAX_DEPTH} deep"));
        }
        if bits.is_empty() || !bits.chars().all(|b| parent.bits.contains(b)) {
            return Err(format!(
                "{} ({})",
                caps::OUTSIDE_PARENT,
                caps::show(&parent.bits)
            ));
        }
        let left = (parent.expires_unix_ns - now_unix_ns) / 1_000_000_000;
        let ttl = ttl_secs.min(u32::try_from(left).unwrap_or(u32::MAX));
        if ttl == 0 {
            return Err("the token ends within the second".into());
        }
        let (mut g, token) = self.issue_inner(
            parent.owner_uid,
            name,
            bits,
            ttl,
            parent.proxy,
            parent.any_proxy,
            parent.principal.clone(),
            parent.minted.clone(),
            now_unix_ns,
            // Still the key's to end, and within its cap.
            parent.key,
        )?;
        g.principal = format!("{}/{name}", parent.principal);
        g.parent = Some(parent.id);
        // Still the key holder's.
        g.holder_uid = parent.holder_uid;
        // A holder barred from locking passes the bar on.
        g.no_lock = parent.no_lock;
        if let Some(stored) = self.by_hash.get_mut(&hash(&token)) {
            stored.clone_from(&g);
        }
        Ok((g, token))
    }

    /// How many grants this one was narrowed from.
    fn depth(&self, g: &Grant) -> usize {
        let mut n = 0;
        let mut at = g.parent;
        while let Some(id) = at {
            n += 1;
            if n > MAX_DEPTH {
                break;
            }
            at = self
                .by_hash
                .values()
                .find(|p| p.id == id)
                .and_then(|p| p.parent);
        }
        n
    }

    /// Ids of every grant narrowed, at any depth, from `id`.
    fn descendants(&self, id: Id) -> Vec<Id> {
        let mut visited = HashSet::from([id]);
        let mut out = vec![id];
        let mut next = 0;
        while next < out.len() {
            let at = out[next];
            next += 1;
            out.extend(
                self.by_hash
                    .values()
                    .filter(|g| g.parent == Some(at) && visited.insert(g.id))
                    .map(|g| g.id),
            );
        }
        out.remove(0);
        out
    }

    /// Take or renew the lock on the terminal of the grant `token` names,
    /// for `ttl_secs` (at most an hour), as a process of `uid`. A lock held
    /// by another grant is refused until it lapses or is preempted.
    pub fn lock(
        &mut self,
        token: &str,
        uid: u32,
        ttl_secs: u32,
        now_unix_ns: u64,
    ) -> Result<(Proxy, Lock), String> {
        let g = self.usable(token, uid, now_unix_ns)?;
        if !g.bits.contains('x') && !g.bits.contains('w') {
            return Err("a lock needs a token holding x or w".into());
        }
        if g.any_proxy {
            return Err("a test token names no terminal to lock".into());
        }
        if g.no_lock {
            return Err("a lock of this token's was preempted: it may not lock again".into());
        }
        if let Some(l) = self.live_lock(g.proxy, now_unix_ns)
            && l.holder != g.id
        {
            return Err(format!("the terminal is locked by {}", l.principal));
        }
        let ttl = u64::from(ttl_secs.clamp(1, MAX_LOCK_SECS)) * 1_000_000_000;
        let lock = Lock {
            holder: g.id,
            principal: g.principal.clone(),
            // Never past the grant: a lock is only as good as its holder.
            expires_unix_ns: now_unix_ns.saturating_add(ttl).min(g.expires_unix_ns),
        };
        let proxy = g.proxy;
        self.locks.insert(proxy, lock.clone());
        Ok((proxy, lock))
    }

    /// Release the lock the grant `token` holds on its terminal; whether
    /// there was one.
    pub fn unlock(&mut self, token: &str, uid: u32, now_unix_ns: u64) -> Result<bool, String> {
        let g = self.usable(token, uid, now_unix_ns)?;
        let (proxy, id) = (g.proxy, g.id);
        let held = self
            .live_lock(proxy, now_unix_ns)
            .is_some_and(|l| l.holder == id);
        if held {
            self.locks.remove(&proxy);
        }
        Ok(held)
    }

    /// Drop the lock on the proxy at `pid`, whoever holds it, and bar its
    /// holder from locking again: the caller (the terminal's owner,
    /// attested, or root) is checked before.
    pub fn preempt(&mut self, proxy: Proxy, now_unix_ns: u64) -> Option<(Proxy, Lock)> {
        let lock = self.live_lock(proxy, now_unix_ns).cloned();
        self.locks.remove(&proxy);
        let lock = lock?;
        // The holder, and what it narrowed, may not lock again.
        let mut barred = self.descendants(lock.holder);
        barred.push(lock.holder);
        for g in self.by_hash.values_mut().filter(|g| barred.contains(&g.id)) {
            g.no_lock = true;
            if let Some(watcher) = self.preemption_watchers.remove(&g.id)
                && !g.revoked
                && now_unix_ns < g.expires_unix_ns
            {
                watcher.send_replace(true);
            }
        }
        Some((proxy, lock))
    }

    /// Subscribe to preemption of a live grant held by this caller.
    pub(crate) fn watch_preemption(
        &mut self,
        token: &str,
        uid: u32,
        now_unix_ns: u64,
    ) -> Option<watch::Receiver<bool>> {
        let grant = self.usable(token, uid, now_unix_ns).ok()?;
        let (id, barred) = (grant.id, grant.no_lock);
        self.preemption_watchers
            .retain(|_, watcher| watcher.receiver_count() > 0);
        Some(
            self.preemption_watchers
                .entry(id)
                .or_insert_with(|| watch::channel(barred).0)
                .subscribe(),
        )
    }

    /// Preempt by trust: the holder of `token` drops a lock on its
    /// terminal held by a grant narrowed from its own (which outranks
    /// them), not its own or a peer's.
    pub fn preempt_by(
        &mut self,
        token: &str,
        uid: u32,
        now_unix_ns: u64,
    ) -> Result<Option<(Proxy, Lock)>, String> {
        let g = self.usable(token, uid, now_unix_ns)?;
        let (proxy, id) = (g.proxy, g.id);
        let Some(holder) = self.live_lock(proxy, now_unix_ns).map(|l| l.holder) else {
            return Ok(None);
        };
        if holder == id {
            return Err("the lock is this token's own: `ttx token unlock` releases it".into());
        }
        if !self.descendants(id).contains(&holder) {
            return Err("only a lock held by a token narrowed from this one".into());
        }
        Ok(self.preempt(proxy, now_unix_ns))
    }

    /// The live lock on this grant's terminal held by another grant: a
    /// submission under this one is refused while it lasts.
    pub fn locked_against(&self, g: &Grant, now_unix_ns: u64) -> Option<&Lock> {
        self.live_lock(g.proxy, now_unix_ns)
            .filter(|l| l.holder != g.id)
    }

    /// Revoke grant `id` on behalf of `uid` (0 for root).
    pub fn revoke(&mut self, id: Id, uid: u32) -> Result<Grant, &'static str> {
        let g = self
            .by_hash
            .values_mut()
            .find(|g| g.id == id)
            .ok_or("no such token")?;
        if uid != 0 && uid != g.owner_uid {
            return Err("not your token");
        }
        g.revoked = true;
        let revoked = g.clone();
        // Everything narrowed from it goes with it (and frees any lock).
        let below = self.descendants(id);
        for g in self.by_hash.values_mut().filter(|g| below.contains(&g.id)) {
            g.revoked = true;
        }
        Ok(revoked)
    }

    /// A grant exchanged for service key `link.key` (named `key:NAME`
    /// under its owner), for `holder_uid` to use on `proxy`: at most
    /// [`MAX_PER_KEY`] live at once, narrowed ones too, apart from the
    /// owner's own cap. The key's own checks come before.
    #[expect(clippy::too_many_arguments, reason = "one grant's fields")]
    pub fn issue_for_key(
        &mut self,
        owner_uid: u32,
        key_name: &str,
        bits: &str,
        ttl_secs: u32,
        proxy: Proxy,
        holder_uid: u32,
        link: KeyLink,
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        if proxy.pid == 0 {
            return Err("a token is for one proxy".into());
        }
        let (mut g, token) = self.issue_inner(
            owner_uid,
            key_name,
            bits,
            ttl_secs,
            proxy,
            false,
            format!("key {key_name}"),
            Minted {
                by: key_name.into(),
                proof: Proof::Secret,
            },
            now_unix_ns,
            Some(link),
        )?;
        g.principal = format!("uid{owner_uid}/key:{key_name}");
        g.holder_uid = (holder_uid != owner_uid).then_some(holder_uid);
        if let Some(stored) = self.by_hash.get_mut(&hash(&token)) {
            stored.clone_from(&g);
        }
        Ok((g, token))
    }

    /// Revoke every grant service key `key` was exchanged for, and what
    /// they narrowed (which carries the link too); returns them.
    pub fn revoke_key(&mut self, key: Id) -> Vec<Grant> {
        let mut out = Vec::new();
        for g in self
            .by_hash
            .values_mut()
            .filter(|g| !g.revoked && g.key.is_some_and(|k| k.key == key))
        {
            g.revoked = true;
            out.push(g.clone());
        }
        out
    }

    /// Every live grant service key `link.key` has on `link.session` (and
    /// what they narrowed): revoked, or barred from locking. A key holder
    /// can hold several, and the owner's word reaches them all.
    pub fn end_key_session(&mut self, link: KeyLink, revoke: bool) -> usize {
        let mut n = 0;
        for g in self
            .by_hash
            .values_mut()
            .filter(|g| g.key == Some(link) && !g.revoked)
        {
            if revoke {
                g.revoked = true;
            } else {
                g.no_lock = true;
            }
            n += 1;
        }
        // A lock one of them still holds goes too.
        let held: Vec<Proxy> = self
            .locks
            .iter()
            .filter(|(_, l)| {
                self.by_hash
                    .values()
                    .any(|g| g.id == l.holder && g.key == Some(link))
            })
            .map(|(p, _)| *p)
            .collect();
        for p in held {
            self.locks.remove(&p);
        }
        n
    }

    /// Forget grant `id` as if it had never been issued: an exchange that
    /// could not be completed holds no place in its key's cap.
    pub fn forget(&mut self, id: Id) {
        self.by_hash.retain(|_, g| g.id != id);
    }

    /// The service key and session grant `id` was exchanged under.
    pub fn key_of(&self, id: Id) -> Option<KeyLink> {
        self.by_hash.values().find(|g| g.id == id)?.key
    }

    /// `uid`'s grants (every grant for root), and drops long-dead ones.
    pub fn list(&mut self, uid: u32, now_unix_ns: u64) -> Vec<Grant> {
        self.prune(now_unix_ns);
        let mut out: Vec<Grant> = self
            .by_hash
            .values()
            .filter(|g| uid == 0 || g.owner_uid == uid)
            .cloned()
            .collect();
        out.sort_by_key(|g| g.id);
        out
    }
}

impl Grants {
    /// A lock still in force: unexpired, and its holder grant neither
    /// revoked nor expired.
    fn live_lock(&self, proxy: Proxy, now_unix_ns: u64) -> Option<&Lock> {
        self.locks.get(&proxy).filter(|l| {
            now_unix_ns < l.expires_unix_ns
                && self
                    .by_hash
                    .values()
                    .any(|g| g.id == l.holder && !g.revoked && now_unix_ns < g.expires_unix_ns)
        })
    }

    /// A grant its holder may still use, from a process of its uid.
    pub(crate) fn usable(&self, token: &str, uid: u32, now_unix_ns: u64) -> Result<&Grant, String> {
        let g = self.by_hash.get(&hash(token)).ok_or("no such token")?;
        if g.revoked || now_unix_ns >= g.expires_unix_ns {
            return Err("the token is revoked or expired".into());
        }
        if uid != g.holder_uid.unwrap_or(g.owner_uid) {
            return Err("the token is another user's".into());
        }
        Ok(g)
    }

    /// Forget grants an hour past expiry: nobody needs to see them.
    fn prune(&mut self, now_unix_ns: u64) {
        self.locks.retain(|_, l| now_unix_ns < l.expires_unix_ns);
        let hour = 3_600_000_000_000;
        self.by_hash
            .retain(|_, g| now_unix_ns < g.expires_unix_ns.saturating_add(hour));
    }
}

fn hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// 128 random bits, hex: the bearer secret.
pub(crate) fn random_token() -> std::io::Result<String> {
    let mut b = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000_000_000;
    /// A proxy that has ended: past the largest PID a kernel gives (`PID_MAX_LIMIT`).
    const P: Proxy = Proxy {
        pid: (4 << 20) + 1,
        start: 7,
    };

    fn issue(g: &mut Grants, name: &str, bits: &str) -> Result<(Grant, String), String> {
        g.issue(
            1000,
            name,
            bits,
            60,
            P,
            "uid 1000 on pts3".into(),
            Minted::default(),
            NOW,
        )
    }

    #[test]
    fn a_grant_checks_for_its_proxy_and_bit_until_it_expires() {
        let mut g = Grants::default();
        let (grant, token) = issue(&mut g, "claude", "xrxr").expect("issue");
        assert_eq!(grant.principal, "uid1000/claude");
        assert_eq!(grant.bits, "rx");
        let ok = |g: &Grants, p: Proxy, uid: u32, bit: char, now: u64| {
            g.check(&token, bit, p, uid, now).map(|g| g.id)
        };
        assert_eq!(ok(&g, P, 1000, 'x', NOW), Ok(grant.id));
        let other = Proxy { pid: 43, start: 7 };
        assert_eq!(
            ok(&g, other, 1000, 'x', NOW),
            Err("the token is for another terminal".into())
        );
        // The same pid, reused by a later process.
        let reused = Proxy { start: 8, ..P };
        assert_eq!(
            ok(&g, reused, 1000, 'x', NOW),
            Err("the token is for another terminal".into())
        );
        assert_eq!(
            ok(&g, P, 1001, 'x', NOW),
            Err("the token is another user's".into())
        );
        assert_eq!(
            ok(&g, P, 1000, 'w', NOW),
            Err("the token does not hold w (write raw keystrokes)".into())
        );
        assert_eq!(
            g.check("nope", 'x', P, 1000, NOW).err().as_deref(),
            Some("no such token")
        );
        assert_eq!(
            ok(&g, P, 1000, 'x', grant.expires_unix_ns),
            Err("the token has expired".into())
        );
    }

    #[test]
    fn a_revoked_grant_stops_checking_and_only_its_owner_or_root_revokes() {
        let mut g = Grants::default();
        let (grant, token) = issue(&mut g, "a", "x").expect("issue");
        assert_eq!(g.revoke(grant.id, 1001).err(), Some("not your token"));
        assert!(g.revoke(grant.id, 1000).expect("revoke").revoked);
        assert_eq!(
            g.check(&token, 'x', P, 1000, NOW).err().as_deref(),
            Some("the token was revoked")
        );
        let (other, _) = issue(&mut g, "b", "x").expect("issue");
        assert!(g.revoke(other.id, 0).is_ok(), "root may");
    }

    #[test]
    fn grant_ancestry_is_bounded_when_a_snapshot_contains_duplicates_or_cycles() {
        let mut grants = Grants::default();
        let (parent, token) = issue(&mut grants, "parent", "x").expect("parent");
        let (child, child_token) = grants
            .attenuate(&token, 1000, "child", "x", 30, NOW)
            .expect("child");
        let (_, duplicate) = grants
            .attenuate(&token, 1000, "duplicate", "x", 30, NOW)
            .expect("duplicate");
        // A damaged snapshot can load the same ID under different token hashes.
        grants.by_hash.get_mut(&hash(&duplicate)).unwrap().id = child.id;
        assert_eq!(grants.descendants(parent.id), [child.id]);
        let stored = grants.by_hash.get_mut(&hash(&token)).unwrap();
        stored.parent = Some(parent.id);
        let error = grants
            .attenuate(&child_token, 1000, "below-cycle", "x", 10, NOW)
            .expect_err("cyclic ancestry cannot narrow again");
        assert!(error.starts_with("tokens narrow at most "));
        assert_eq!(grants.descendants(parent.id), [child.id]);
    }

    #[test]
    fn names_and_bits_are_checked_and_principals_cannot_be_borrowed() {
        let mut g = Grants::default();
        assert!(
            issue(&mut g, "uid0/root", "x").is_err(),
            "no slash: no other uid's name"
        );
        assert!(issue(&mut g, "", "x").is_err());
        assert!(
            issue(&mut g, "a", "l").is_ok(),
            "live may be granted by itself"
        );
        assert!(issue(&mut g, "a", "").is_err());
        assert!(
            g.issue(1000, "a", "x", 0, P, String::new(), Minted::default(), NOW)
                .is_err()
        );
        assert!(
            g.issue(
                1000,
                "a",
                "x",
                MAX_TTL_SECS,
                P,
                String::new(),
                Minted::default(),
                NOW
            )
            .is_ok()
        );
        assert!(
            g.issue(
                1000,
                "a",
                "x",
                90_000,
                P,
                String::new(),
                Minted::default(),
                NOW
            )
            .is_err(),
            "over a day"
        );
        let none = Proxy { pid: 0, start: 0 };
        assert!(
            g.issue(
                1000,
                "a",
                "x",
                60,
                none,
                String::new(),
                Minted::default(),
                NOW
            )
            .is_err(),
            "pid 0 is a test wildcard"
        );
        let (a, ta) = issue(&mut g, "a", "x").expect("a");
        let (_, tb) = issue(&mut g, "a", "x").expect("again");
        assert_ne!(ta, tb, "every grant its own token");
        assert_eq!(a.principal, "uid1000/a");
    }

    #[test]
    fn listing_shows_a_users_own_grants_and_forgets_the_long_dead() {
        let mut g = Grants::default();
        let (own, _) = issue(&mut g, "a", "x").expect("a");
        g.issue(1001, "b", "x", 60, P, String::new(), Minted::default(), NOW)
            .expect("b");
        let forget_at = own.expires_unix_ns + 3_600_000_000_000;
        assert_eq!(g.list(1000, NOW), [own]);
        assert_eq!(g.list(0, NOW).len(), 2);
        assert_eq!(g.list(0, forget_at - 1).len(), 2);
        assert!(g.list(0, forget_at).is_empty());
    }

    #[test]
    fn one_uid_holds_a_bounded_number_of_live_grants() {
        let mut g = Grants::default();
        for i in 0..MAX_PER_UID {
            issue(&mut g, &format!("a{i}"), "x").expect("within the cap");
        }
        assert!(issue(&mut g, "one-more", "x").is_err());
        assert!(
            g.issue(1001, "b", "x", 60, P, String::new(), Minted::default(), NOW)
                .is_ok(),
            "another uid's own cap"
        );
        assert!(
            g.issue(
                1000,
                "renewed",
                "x",
                60,
                P,
                String::new(),
                Minted::default(),
                NOW + 60_000_000_000
            )
            .is_ok()
        );
    }

    #[test]
    fn no_token_takes_the_name_of_the_issuer_every_user_has() {
        let mut g = Grants::default();
        let why = g
            .issue(1000, ADMIN, "x", 60, P, String::new(), Minted::sudo(), NOW)
            .expect_err("admin is not a token's name");
        assert!(why.contains("every user's own issuer"), "{why}");
        let (_, token) = issue(&mut g, "claude", "x").expect("issue");
        assert!(g.attenuate(&token, 1000, ADMIN, "x", 30, NOW).is_err());
    }

    #[test]
    fn a_grant_root_issues_for_a_users_proxy_is_that_users() {
        let mut g = Grants::default();
        // The daemon issues it under the proxy's uid, with root as issuer.
        let (grant, token) = g
            .issue(1000, "ops", "x", 60, P, "root".into(), Minted::root(), NOW)
            .expect("issue");
        assert_eq!(grant.principal, "uid1000/ops");
        assert_eq!(
            (grant.minted.by.as_str(), grant.minted.proof),
            ("root", Proof::Root)
        );
        assert!(g.check(&token, 'x', P, 1000, NOW).is_ok());
        assert!(g.revoke(grant.id, 1000).is_ok(), "the user may revoke it");
    }

    #[test]
    fn a_lock_keeps_other_principals_out_until_it_ends() {
        let mut g = Grants::default();
        let (a, ta) = issue(&mut g, "a", "x").expect("a");
        let (b, tb) = issue(&mut g, "b", "x").expect("b");
        let (_, tr) = issue(&mut g, "reader", "r").expect("reader");
        assert!(g.lock(&tr, 1000, 60, NOW).is_err(), "needs x");
        assert!(g.lock(&ta, 1001, 60, NOW).is_err(), "another uid");
        let (proxy, lock) = g.lock(&ta, 1000, 60, NOW).expect("lock");
        assert_eq!((proxy, lock.principal.as_str()), (P, "uid1000/a"));
        assert!(
            g.locked_against(&a, NOW).is_none(),
            "not against its holder"
        );
        assert_eq!(
            g.locked_against(&b, NOW).map(|l| l.principal.as_str()),
            Some("uid1000/a")
        );
        let err = g.lock(&tb, 1000, 60, NOW).expect_err("held");
        assert!(err.contains("uid1000/a"), "{err}");
        // Renewed by its holder, never past its grant (60 s here).
        let (_, renewed) = g.lock(&ta, 1000, 99_999, NOW).expect("renew");
        assert_eq!(renewed.expires_unix_ns, a.expires_unix_ns);
        // Expired, it binds nobody.
        assert!(g.locked_against(&b, a.expires_unix_ns).is_none());
        // Released only by its holder; preempted by the owner or root.
        g.lock(&ta, 1000, 60, NOW).expect("again");
        assert_eq!(g.unlock(&tb, 1000, NOW), Ok(false));
        assert!(g.locked_against(&b, NOW).is_some());
        assert_eq!(g.unlock(&ta, 1000, NOW), Ok(true));
        assert!(g.locked_against(&b, NOW).is_none());
        g.lock(&ta, 1000, 60, NOW).expect("once more");
        assert_eq!(
            g.preempt(P, NOW).map(|(_, l)| l.principal),
            Some("uid1000/a".into())
        );
        assert!(g.locked_against(&b, NOW).is_none());
        assert!(g.preempt(P, NOW).is_none());
        // Preempted, its holder may not take it back.
        assert!(g.lock(&ta, 1000, 60, NOW).is_err());
        assert!(g.lock(&tb, 1000, 60, NOW).is_ok());
    }

    #[test]
    fn a_lock_holds_by_grant_not_by_name_and_lapses_with_its_grant() {
        let mut g = Grants::default();
        let (a, ta) = issue(&mut g, "claude", "x").expect("a");
        let (b, tb) = issue(&mut g, "claude", "x").expect("b, same name");
        g.lock(&ta, 1000, 60, NOW).expect("lock");
        assert!(
            g.locked_against(&b, NOW).is_some(),
            "the same name is not the holder"
        );
        assert!(g.lock(&tb, 1000, 60, NOW).is_err());
        assert_eq!(g.unlock(&tb, 1000, NOW), Ok(false));
        // Revoking the holder's grant frees the terminal at once.
        g.revoke(a.id, 1000).expect("revoke");
        assert!(g.locked_against(&b, NOW).is_none());
    }

    #[test]
    fn a_narrowed_grant_holds_less_and_ends_with_its_parent() {
        let mut g = Grants::default();
        let (parent, token) = issue(&mut g, "claude", "rx").expect("issue");
        assert!(
            g.attenuate(&token, 1001, "t", "x", 30, NOW).is_err(),
            "another uid"
        );
        assert!(
            g.attenuate(&token, 1000, "t", "w", 30, NOW).is_err(),
            "a bit it lacks"
        );
        assert!(
            g.attenuate(&token, 1000, "all", "", 30, NOW).is_err(),
            "nothing named is refused, never the parent's all"
        );
        let (_, wide) = issue(&mut g, "wide", "lrwx").expect("issue");
        let (child, _) = g
            .attenuate(&wide, 1000, "c", caps::DEFAULT, 30, NOW)
            .expect("the default");
        assert_eq!(child.bits, "rx", "no l or w unless named");
        let (child, ct) = g
            .attenuate(&token, 1000, "tests", "x", 9_999, NOW)
            .expect("narrow");
        assert_eq!(child.principal, "uid1000/claude/tests");
        assert_eq!(child.bits, "x");
        assert_eq!(
            child.expires_unix_ns, parent.expires_unix_ns,
            "no longer than its parent"
        );
        assert!(g.check(&ct, 'x', P, 1000, NOW).is_ok());
        assert!(g.check(&ct, 'r', P, 1000, NOW).is_err());
        // Narrowed again, then the first revoked: both below it end.
        let (_, gt) = g.attenuate(&ct, 1000, "one", "x", 10, NOW).expect("again");
        g.revoke(parent.id, 1000).expect("revoke");
        assert!(g.check(&ct, 'x', P, 1000, NOW).is_err());
        assert!(g.check(&gt, 'x', P, 1000, NOW).is_err());
    }

    #[test]
    fn revoking_or_preempting_reaches_everything_narrowed_from_it() {
        let mut g = Grants::default();
        let (parent, token) = issue(&mut g, "claude", "x").expect("issue");
        let (_, ct) = g
            .attenuate(&token, 1000, "tests", "x", 30, NOW)
            .expect("narrow");
        let (sibling, _) = issue(&mut g, "other", "x").expect("sibling");
        // The child's lock is freed when its parent is revoked.
        g.lock(&ct, 1000, 60, NOW).expect("child locks");
        assert!(g.locked_against(&sibling, NOW).is_some());
        g.revoke(parent.id, 1000).expect("revoke");
        assert!(g.locked_against(&sibling, NOW).is_none());
        // Preempted, a holder's children made before or after may not lock.
        let (_, t2) = issue(&mut g, "b", "x").expect("issue");
        let (_, c2) = g
            .attenuate(&t2, 1000, "early", "x", 30, NOW)
            .expect("narrow");
        g.lock(&t2, 1000, 60, NOW).expect("lock");
        g.preempt(P, NOW).expect("preempt");
        assert!(g.lock(&c2, 1000, 60, NOW).is_err(), "made before");
        let (_, c3) = g
            .attenuate(&t2, 1000, "late", "x", 30, NOW)
            .expect("narrow");
        assert!(g.lock(&c3, 1000, 60, NOW).is_err(), "made after");
    }

    #[test]
    fn narrowing_is_bounded_in_depth_and_by_the_cap() {
        let mut g = Grants::default();
        let (_, mut t) = issue(&mut g, "a", "x").expect("issue");
        for i in 0..MAX_DEPTH {
            t = g
                .attenuate(&t, 1000, &format!("d{i}"), "x", 30, NOW)
                .expect("narrow")
                .1;
        }
        assert!(g.attenuate(&t, 1000, "deeper", "x", 30, NOW).is_err());
        // Revoked ones still count until pruned.
        let (root, rt) = issue(&mut g, "b", "x").expect("issue");
        let mut n = 0;
        while let Ok((c, _)) = g.attenuate(&rt, 1000, &format!("c{n}"), "x", 30, NOW) {
            g.revoke(c.id, 1000).expect("revoke");
            n += 1;
            assert!(n < 100, "the cap holds");
        }
        let _ = root;
    }

    #[test]
    fn grants_and_locks_are_kept_across_a_restart_on_one_boot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("grants.pb");
        // A proxy alive across the restart: this test process.
        let me = Proxy {
            pid: std::process::id(),
            start: crate::live::start_ticks(std::process::id()).expect("own start"),
        };
        let mut g = Grants::persisted(path.clone(), "b1".into());
        let (parent, token) = g
            .issue(
                1000,
                "claude",
                "x",
                60,
                me,
                "uid 1000 on pts3".into(),
                Minted::sudo(),
                NOW,
            )
            .expect("issue");
        let (child, ct) = g
            .attenuate(&token, 1000, "tests", "x", 30, NOW)
            .expect("narrow");
        // Narrowed, it was minted by the same issuer on the same proof.
        assert_eq!(
            (&parent.minted, &child.minted),
            (&Minted::sudo(), &Minted::sudo())
        );
        g.lock(&ct, 1000, 60, NOW).expect("lock");
        // One for a proxy gone by the restart: not kept.
        let (_, dead) = issue(&mut g, "gone", "x").expect("issue");
        g.save();
        let mut again = Grants::persisted(path.clone(), "b1".into());
        assert!(again.check(&token, 'x', me, 1000, NOW).is_ok());
        assert!(again.check(&ct, 'x', me, 1000, NOW).is_ok());
        for kept in [&token, &ct] {
            let kept = again.usable(kept, 1000, NOW).expect("kept");
            assert_eq!(kept.minted, Minted::sudo(), "who minted it is kept");
        }
        assert!(
            again.check(&dead, 'x', P, 1000, NOW).is_err(),
            "its proxy ended"
        );
        let (other, _) = again
            .issue(
                1000,
                "other",
                "x",
                60,
                me,
                "uid 1000 on pts3".into(),
                Minted::default(),
                NOW,
            )
            .expect("issue");
        assert!(again.locked_against(&other, NOW).is_some(), "the lock too");
        // A revocation holds across a restart, the tree's with it.
        again.revoke(parent.id, 1000).expect("revoke");
        again.save();
        let after = Grants::persisted(path.clone(), "b1".into());
        assert!(after.check(&token, 'x', me, 1000, NOW).is_err());
        assert!(
            after.check(&ct, 'x', me, 1000, NOW).is_err(),
            "and the tree"
        );
        // A corrupt file loads none.
        std::fs::write(&path, b"not a grants file").expect("corrupt");
        let none = Grants::persisted(path.clone(), "b1".into());
        assert!(none.check(&ct, 'x', me, 1000, NOW).is_err());
        // Another boot's grants name dead proxies.
        let fresh = Grants::persisted(path, "b2".into());
        assert!(fresh.check(&token, 'x', me, 1000, NOW).is_err());
    }

    #[test]
    fn a_holder_learns_its_principal_and_nobody_else_does() {
        let mut g = Grants::default();
        let (grant, token) = issue(&mut g, "claude", "x").expect("issue");
        let live = g.usable(&token, 1000, NOW).expect("holder");
        assert_eq!(live.principal, "uid1000/claude");
        assert!(!live.no_lock);
        g.lock(&token, 1000, 60, NOW).expect("lock");
        g.preempt(grant.proxy, NOW).expect("preempt");
        assert!(
            g.usable(&token, 1000, NOW)
                .expect("preempted holder")
                .no_lock
        );
        assert!(g.usable(&token, 1001, NOW).is_err(), "another uid");
        g.revoke(grant.id, 1000).expect("revoke");
        assert!(g.usable(&token, 1000, NOW).is_err(), "revoked");
    }

    #[tokio::test]
    async fn a_registered_holder_can_read_the_notice_after_its_grant_expires() {
        let mut g = Grants::default();
        let (grant, token) = issue(&mut g, "holder", "x").expect("grant");
        let (_, peer) = issue(&mut g, "peer", "x").expect("peer");
        let expires = grant.expires_unix_ns;
        assert!(g.watch_preemption(&token, 1001, NOW).is_none());
        let mut watcher = g.watch_preemption(&token, 1000, NOW).expect("watch");
        let other = g.watch_preemption(&peer, 1000, NOW).expect("peer watch");
        assert!(!*watcher.borrow());
        g.lock(&token, 1000, 60, expires - 2).expect("lock");
        g.preempt(grant.proxy, expires - 1).expect("preempt");
        assert!(g.watch_preemption(&token, 1000, expires).is_none());
        assert!(watcher.wait_for(|&barred| barred).await.is_ok());
        assert!(!*other.borrow());
    }

    #[test]
    fn a_revoked_or_expired_descendant_does_not_receive_a_later_preemption() {
        for revoked in [true, false] {
            let mut g = Grants::default();
            let (grant, token) = issue(&mut g, "holder", "x").expect("grant");
            let (child, narrower) = g
                .attenuate(&token, 1000, "child", "x", 10, NOW)
                .expect("child");
            let watcher = g.watch_preemption(&narrower, 1000, NOW).expect("watch");
            let at = if revoked {
                g.revoke(child.id, 1000).expect("revoke child");
                NOW
            } else {
                child.expires_unix_ns
            };
            g.lock(&token, 1000, 60, NOW).expect("lock");
            g.preempt(grant.proxy, at).expect("preempt");
            assert!(!*watcher.borrow());
        }
    }

    #[test]
    fn a_new_watcher_prunes_disconnected_watchers() {
        let mut g = Grants::default();
        let (ended, old_token) = issue(&mut g, "ended-watch", "x").expect("old grant");
        let (active, new_token) = issue(&mut g, "active-watch", "x").expect("new grant");
        drop(
            g.watch_preemption(&old_token, 1000, NOW)
                .expect("old watch"),
        );
        let _watch = g
            .watch_preemption(&new_token, 1000, NOW)
            .expect("new watch");
        assert!(!g.preemption_watchers.contains_key(&ended.id));
        assert!(g.preemption_watchers.contains_key(&active.id));
    }

    #[test]
    fn a_lock_and_its_holders_grant_expire_at_their_deadlines() {
        let mut g = Grants::default();
        let (holder, token) = issue(&mut g, "holder", "x").expect("grant");
        let (_, lock) = g.lock(&token, 1000, 1, NOW).expect("lock");
        assert!(g.live_lock(P, lock.expires_unix_ns - 1).is_some());
        assert!(g.live_lock(P, lock.expires_unix_ns).is_none());
        g.prune(lock.expires_unix_ns);
        assert!(!g.locks.contains_key(&P));

        g.lock(&token, 1000, 60, lock.expires_unix_ns)
            .expect("lock again");
        // A restored lock may outlast its holder in an inconsistent snapshot.
        g.locks.get_mut(&P).unwrap().expires_unix_ns = holder.expires_unix_ns + 1;
        assert!(g.live_lock(P, holder.expires_unix_ns).is_none());
    }

    fn key_grant(g: &mut Grants, link: KeyLink, holder: u32) -> Result<(Grant, String), String> {
        g.issue_for_key(1000, "ci", "lrx", 60, P, holder, link, NOW)
    }

    #[test]
    fn a_key_grant_is_its_holders_to_use_and_the_proxys_to_check() {
        let mut g = Grants::default();
        let link = KeyLink {
            key: Id::try_now().expect("id"),
            session: Id::try_now().expect("id"),
        };
        let (grant, token) = key_grant(&mut g, link, 2000).expect("issue");
        assert_eq!(grant.principal, "uid1000/key:ci");
        assert_eq!(grant.issuer, "key ci");
        assert_eq!(
            (grant.minted.by.as_str(), grant.minted.proof),
            ("ci", Proof::Secret)
        );
        assert_eq!(grant.holder_uid, Some(2000));
        assert!(g.usable(&token, 2000, NOW).is_ok(), "the holder");
        assert!(g.usable(&token, 1000, NOW).is_err(), "not the owner");
        // The owner's proxy checks it, as for any grant on its terminal.
        assert!(g.check(&token, 'x', P, 1000, NOW).is_ok());
        assert!(g.check(&token, 'x', P, 2000, NOW).is_err());
        assert_eq!(g.key_of(grant.id), Some(link));
        // The owner's own key grant names no other holder.
        let (own, _) = key_grant(&mut g, link, 1000).expect("issue");
        assert_eq!(own.holder_uid, None);
    }

    #[test]
    fn a_key_has_a_few_grants_out_at_once_narrowings_too_and_never_the_owners_places() {
        let mut g = Grants::default();
        let link = KeyLink {
            key: Id::try_now().expect("id"),
            session: Id::try_now().expect("id"),
        };
        let (_, first) = key_grant(&mut g, link, 2000).expect("issue");
        let (child, narrowed) = g
            .attenuate(&first, 2000, "tests", "x", 30, NOW)
            .expect("the holder narrows");
        assert_eq!((child.holder_uid, child.key), (Some(2000), Some(link)));
        let mut tokens = vec![first, narrowed];
        while let Ok((_, t)) = key_grant(&mut g, link, 2000) {
            tokens.push(t);
        }
        assert_eq!(tokens.len(), MAX_PER_KEY, "the narrowing took a place");
        assert!(g.attenuate(&tokens[0], 2000, "more", "x", 30, NOW).is_err());
        let other = KeyLink {
            key: Id::try_now().expect("id"),
            ..link
        };
        let (_, other_token) = key_grant(&mut g, other, 2000).expect("another key's own cap");
        for i in 0..MAX_PER_UID {
            issue(&mut g, &format!("own{i}"), "x").expect("the owner's own places");
        }
        let ended = g.revoke_key(link.key);
        assert_eq!(ended.len(), MAX_PER_KEY);
        for t in &tokens {
            assert!(g.check(t, 'x', P, 1000, NOW).is_err());
        }
        assert!(
            g.check(&other_token, 'x', P, 1000, NOW).is_ok(),
            "another key's"
        );
        // Revoked, they free their places: a holder of another uid cannot
        // revoke its own, so only the owner's word frees them early.
        for _ in 0..MAX_PER_KEY {
            key_grant(&mut g, link, 2000).expect("a revoked grant frees its place");
        }
        assert!(key_grant(&mut g, link, 2000).is_err());
    }

    #[test]
    fn the_owners_word_on_one_key_grant_reaches_the_keys_other_grants_on_that_session() {
        let mut g = Grants::default();
        let link = KeyLink {
            key: Id::try_now().expect("id"),
            session: Id::try_now().expect("id"),
        };
        let elsewhere = KeyLink {
            session: Id::try_now().expect("id"),
            ..link
        };
        let (_, first) = key_grant(&mut g, link, 2000).expect("issue");
        let (_, second) = key_grant(&mut g, link, 2000).expect("issue");
        let (_, other) = key_grant(&mut g, elsewhere, 2000).expect("issue");
        g.lock(&first, 2000, 60, NOW).expect("lock");
        let (_, l) = g.preempt(P, NOW).expect("preempt");
        assert_eq!(g.key_of(l.holder), Some(link));
        // Preempted: no other grant of the key there relocks.
        g.lock(&second, 2000, 60, NOW)
            .expect("before the bar reaches it");
        assert_eq!(g.end_key_session(link, false), 2);
        assert!(
            g.locked_against(&g.usable(&other, 2000, NOW).expect("live").clone(), NOW)
                .is_none(),
            "its lock went"
        );
        assert!(g.lock(&second, 2000, 60, NOW).is_err());
        assert!(
            g.check(&second, 'x', P, 1000, NOW).is_ok(),
            "it still submits"
        );
        // Revoked: they all end; the key's grant on another session stays.
        assert_eq!(g.end_key_session(link, true), 2);
        assert!(g.check(&second, 'x', P, 1000, NOW).is_err());
        assert!(g.check(&other, 'x', P, 1000, NOW).is_ok());
    }

    #[test]
    fn a_key_grant_and_its_link_are_kept_across_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("grants.pb");
        let me = Proxy {
            pid: std::process::id(),
            start: crate::live::start_ticks(std::process::id()).expect("own start"),
        };
        let link = KeyLink {
            key: Id::try_now().expect("id"),
            session: Id::try_now().expect("id"),
        };
        let mut g = Grants::persisted(path.clone(), "b1".into());
        let (grant, token) = g
            .issue_for_key(1000, "ci", "x", 60, me, 2000, link, NOW)
            .expect("issue");
        g.save();
        let again = Grants::persisted(path, "b1".into());
        assert!(again.usable(&token, 2000, NOW).is_ok());
        assert_eq!(again.key_of(grant.id), Some(link));
    }

    #[test]
    fn a_grant_preempts_the_locks_of_what_it_narrowed_and_nothing_else() {
        let mut g = Grants::default();
        let (_, parent) = issue(&mut g, "claude", "x").expect("issue");
        let (_, child) = g
            .attenuate(&parent, 1000, "tests", "x", 30, NOW)
            .expect("narrow");
        let (_, peer) = issue(&mut g, "other", "x").expect("peer");
        g.lock(&child, 1000, 60, NOW).expect("child locks");
        assert!(
            g.preempt_by(&peer, 1000, NOW).is_err(),
            "a peer does not outrank"
        );
        assert!(g.preempt_by(&child, 1000, NOW).is_err(), "its own: unlock");
        let gone = g.preempt_by(&parent, 1000, NOW).expect("parent outranks");
        assert_eq!(
            gone.map(|(_, l)| l.principal),
            Some("uid1000/claude/tests".into())
        );
        assert!(
            g.lock(&child, 1000, 60, NOW).is_err(),
            "preempted: may not relock"
        );
        assert_eq!(g.preempt_by(&parent, 1000, NOW), Ok(None), "nothing held");
        g.lock(&peer, 1000, 60, NOW).expect("peer locks");
        assert!(g.preempt_by(&parent, 1000, NOW).is_err(), "not below it");
    }
}
