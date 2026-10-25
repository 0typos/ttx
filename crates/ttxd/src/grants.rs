//! Grants (DISCOVERY decision 19): a bearer token naming a principal and
//! the bits it holds on one owned terminal, until it expires or is revoked.
//! Kept in memory only: a restart forgets every grant, which fails closed
//! (holders ask again); issues and revocations are audited in the host
//! segment. Only the token's hash is kept.
//!
//! The principal is derived under the issuer (`uid1000/claude`), so a
//! holder cannot pass for another actor or another user. A grant binds to a
//! proxy pid, the process that will check it: it holds for that owned
//! terminal and no other.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;

use ttx_id::Id;

/// Bits a grant may hold now; `w` (raw input) and `l` (live observation)
/// are reserved until something enforces them.
const BITS: &str = "rx";
/// The longest a grant lives, and how many live grants one uid may hold:
/// the table is a root daemon's memory.
const MAX_TTL_SECS: u32 = 24 * 3600;
const MAX_PER_UID: usize = 64;

/// The process a grant is for: a pid alone could be reused by another
/// process (another user's `ttx shell`), so its start time comes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub issuer: String,
    pub revoked: bool,
    /// The uid the grant was issued by and for.
    pub owner_uid: u32,
}

#[derive(Debug, Default)]
pub struct Grants {
    by_hash: HashMap<[u8; 32], Grant>,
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
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        if proxy.pid == 0 {
            return Err("a grant is for one proxy".into());
        }
        self.issue_inner(
            owner_uid,
            name,
            bits,
            ttl_secs,
            proxy,
            false,
            issuer,
            now_unix_ns,
        )
    }

    /// A grant any proxy of `owner_uid` may check: for a test server with
    /// no proxies to name.
    #[allow(dead_code, reason = "used by ttxd-apitest, not ttxd")]
    pub fn issue_for_tests(
        &mut self,
        owner_uid: u32,
        name: &str,
        ttl_secs: u32,
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        let any = Proxy { pid: 0, start: 0 };
        self.issue_inner(
            owner_uid,
            name,
            "rx",
            ttl_secs,
            any,
            true,
            "test".into(),
            now_unix_ns,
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
        now_unix_ns: u64,
    ) -> Result<(Grant, String), String> {
        let valid_name = !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if !valid_name {
            return Err("a grant name is 1 to 64 of A-Z a-z 0-9 . _ -".into());
        }
        if bits.is_empty() || !bits.chars().all(|b| BITS.contains(b)) {
            return Err(format!(
                "bits are some of {BITS:?} (w and l are not issued yet)"
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
            return Err(format!("a grant lives 1 s to {MAX_TTL_SECS} s"));
        }
        self.prune(now_unix_ns);
        let held = self
            .by_hash
            .values()
            .filter(|g| g.owner_uid == owner_uid && !g.revoked && now_unix_ns < g.expires_unix_ns)
            .count();
        if held >= MAX_PER_UID {
            return Err(format!(
                "uid {owner_uid} holds {MAX_PER_UID} live grants already"
            ));
        }
        let token = random_token().map_err(|e| format!("no randomness: {e}"))?;
        let mut sorted: Vec<char> = bits.chars().collect();
        sorted.sort_unstable();
        sorted.dedup();
        let grant = Grant {
            id: Id::now(),
            principal: format!("uid{owner_uid}/{name}"),
            bits: sorted.into_iter().collect(),
            proxy,
            any_proxy,
            expires_unix_ns: now_unix_ns.saturating_add(u64::from(ttl_secs) * 1_000_000_000),
            issuer,
            revoked: false,
            owner_uid,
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
    ) -> Result<&Grant, &'static str> {
        let g = self.by_hash.get(&hash(token)).ok_or("no such grant")?;
        if g.revoked {
            return Err("the grant was revoked");
        }
        if now_unix_ns >= g.expires_unix_ns {
            return Err("the grant has expired");
        }
        if uid != g.owner_uid {
            return Err("the grant is another user's");
        }
        if !g.any_proxy && g.proxy != caller {
            return Err("the grant is for another terminal");
        }
        if !g.bits.contains(bit) {
            return Err("the grant does not hold that bit");
        }
        Ok(g)
    }

    /// Revoke grant `id` on behalf of `uid` (0 for root).
    pub fn revoke(&mut self, id: Id, uid: u32) -> Result<Grant, &'static str> {
        let g = self
            .by_hash
            .values_mut()
            .find(|g| g.id == id)
            .ok_or("no such grant")?;
        if uid != 0 && uid != g.owner_uid {
            return Err("not your grant");
        }
        g.revoked = true;
        Ok(g.clone())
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
    /// Forget grants an hour past expiry: nobody needs to see them.
    fn prune(&mut self, now_unix_ns: u64) {
        let hour = 3_600_000_000_000;
        self.by_hash
            .retain(|_, g| now_unix_ns < g.expires_unix_ns.saturating_add(hour));
    }
}

fn hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// 128 random bits, hex: the bearer secret.
fn random_token() -> std::io::Result<String> {
    let mut b = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000_000_000;
    const P: Proxy = Proxy { pid: 42, start: 7 };

    fn issue(g: &mut Grants, name: &str, bits: &str) -> Result<(Grant, String), String> {
        g.issue(1000, name, bits, 60, P, "uid 1000 on pts3".into(), NOW)
    }

    #[test]
    fn a_grant_checks_for_its_proxy_and_bit_until_it_expires() {
        let mut g = Grants::default();
        let (grant, token) = issue(&mut g, "claude", "xr").expect("issue");
        assert_eq!(grant.principal, "uid1000/claude");
        assert_eq!(grant.bits, "rx");
        let ok = |g: &Grants, p: Proxy, uid: u32, bit: char, now: u64| {
            g.check(&token, bit, p, uid, now).map(|g| g.id)
        };
        assert_eq!(ok(&g, P, 1000, 'x', NOW), Ok(grant.id));
        let other = Proxy { pid: 43, start: 7 };
        assert_eq!(
            ok(&g, other, 1000, 'x', NOW),
            Err("the grant is for another terminal")
        );
        // The same pid, reused by a later process.
        let reused = Proxy { pid: 42, start: 8 };
        assert_eq!(
            ok(&g, reused, 1000, 'x', NOW),
            Err("the grant is for another terminal")
        );
        assert_eq!(
            ok(&g, P, 1001, 'x', NOW),
            Err("the grant is another user's")
        );
        assert_eq!(
            ok(&g, P, 1000, 'w', NOW),
            Err("the grant does not hold that bit")
        );
        assert_eq!(
            g.check("nope", 'x', P, 1000, NOW).err(),
            Some("no such grant")
        );
        let later = NOW + 61_000_000_000;
        assert_eq!(ok(&g, P, 1000, 'x', later), Err("the grant has expired"));
    }

    #[test]
    fn a_revoked_grant_stops_checking_and_only_its_owner_or_root_revokes() {
        let mut g = Grants::default();
        let (grant, token) = issue(&mut g, "a", "x").expect("issue");
        assert_eq!(g.revoke(grant.id, 1001).err(), Some("not your grant"));
        assert!(g.revoke(grant.id, 1000).expect("revoke").revoked);
        assert_eq!(
            g.check(&token, 'x', P, 1000, NOW).err(),
            Some("the grant was revoked")
        );
        let (other, _) = issue(&mut g, "b", "x").expect("issue");
        assert!(g.revoke(other.id, 0).is_ok(), "root may");
    }

    #[test]
    fn names_and_bits_are_checked_and_principals_cannot_be_borrowed() {
        let mut g = Grants::default();
        assert!(
            issue(&mut g, "uid0/root", "x").is_err(),
            "no slash: no other uid's name"
        );
        assert!(issue(&mut g, "", "x").is_err());
        assert!(issue(&mut g, "a", "w").is_err(), "w is reserved");
        assert!(issue(&mut g, "a", "").is_err());
        assert!(g.issue(1000, "a", "x", 0, P, String::new(), NOW).is_err());
        assert!(
            g.issue(1000, "a", "x", 90_000, P, String::new(), NOW)
                .is_err(),
            "over a day"
        );
        let none = Proxy { pid: 0, start: 0 };
        assert!(
            g.issue(1000, "a", "x", 60, none, String::new(), NOW)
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
        issue(&mut g, "a", "x").expect("a");
        g.issue(1001, "b", "x", 60, P, String::new(), NOW)
            .expect("b");
        assert_eq!(g.list(1000, NOW).len(), 1);
        assert_eq!(g.list(0, NOW).len(), 2);
        assert!(g.list(0, NOW + 2 * 3_600_000_000_000).is_empty());
    }

    #[test]
    fn one_uid_holds_a_bounded_number_of_live_grants() {
        let mut g = Grants::default();
        for i in 0..MAX_PER_UID {
            issue(&mut g, &format!("a{i}"), "x").expect("within the cap");
        }
        assert!(issue(&mut g, "one-more", "x").is_err());
        assert!(
            g.issue(1001, "b", "x", 60, P, String::new(), NOW).is_ok(),
            "another uid's own cap"
        );
    }

    #[test]
    fn a_grant_root_issues_for_a_users_proxy_is_that_users() {
        let mut g = Grants::default();
        // The daemon issues it under the proxy's uid, with root as issuer.
        let (grant, token) = g
            .issue(1000, "ops", "x", 60, P, "root".into(), NOW)
            .expect("issue");
        assert_eq!(grant.principal, "uid1000/ops");
        assert!(g.check(&token, 'x', P, 1000, NOW).is_ok());
        assert!(g.revoke(grant.id, 1000).is_ok(), "the user may revoke it");
    }
}
