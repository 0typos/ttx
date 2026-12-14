//! Sign-in with a security key, and the sessions that outlive a restart.
//!
//! Only what this dashboard needs of WebAuthn: one origin, ES256 keys,
//! no attestation. The browser hands over the authenticator's own bytes
//! (`getAuthenticatorData()`), so nothing here parses CBOR beyond matching
//! the one shape a P-256 public key has.
//!
//! State is one small root-only file per passkey and per session, under a
//! directory named for the origin's host. A permission change replaces the
//! key file atomically while holding the same lock used to begin a sign-in.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SecureRandom;
use ring::{digest, hmac, rand, signature};

use super::health::Event;
use super::login::Scope;

/// Where every dashboard's passkeys and sessions live, one directory a host.
pub const STATE: &str = "/var/lib/ttx-dashboard";
/// How long a challenge may wait for the key to be touched.
const CHALLENGE: u64 = 120;
/// A session ends this long after it began, or this long after its last use.
const LONGEST: u64 = 7 * 24 * 3600;
const IDLE: u64 = 24 * 3600;

/// User present, user verified, backup eligible, attested credential data, extension data.
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

pub(super) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";

    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0xf);
        text.push(char::from(DIGITS[high]));
        text.push(char::from(DIGITS[low]));
    }
    text
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// A registered security key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passkey {
    pub name: String,
    pub id: Vec<u8>,
    /// The P-256 public key as an uncompressed point: 4, x, y.
    pub key: Vec<u8>,
    /// What a sign-in that also verified its user (a PIN or fingerprint) may do.
    pub scope: Scope,
    /// Whether such a sign-in may also delete recordings: only with managing.
    pub delete: bool,
    pub created: u64,
}

impl Passkey {
    fn text(&self, revision: ttx_id::Id) -> String {
        let scope = self.scope.as_str();
        let delete = leave(self.delete && self.scope == Scope::Manage);

        // A pending approval cannot revive when permissions change back or a name is reused.
        format!(
            "id {}\nkey {}\nscope {scope}\n{delete}created {}\nrevision {revision}\n",
            hex(&self.id),
            hex(&self.key),
            self.created
        )
    }

    fn parse(name: &str, text: &str) -> Option<Self> {
        let field = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
        Some(Self {
            name: name.into(),
            id: unhex(field("id ")?)?,
            key: unhex(field("key ")?).filter(|key| key.len() == 65)?,
            scope: Scope::named(field("scope ")?),
            delete: field("delete ") == Some("yes"),
            created: field("created ")?.parse().ok()?,
        })
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Monitor,
    Manage,
    Delete,
    Revoke,
}

#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
pub struct Change {
    pub name: String,
    pub action: Action,
    pub version: String,
}

/// A name for a passkey that is also a safe file name.
pub fn named(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

/// Checks ceremonies for one origin. The key that signs challenges is made
/// at start: a challenge does not outlive the process, and none is stored,
/// so no flood of requests can push out a sign-in that is under way.
pub struct Verifier {
    origin: String,
    host: String,
    key: hmac::Key,
    random: rand::SystemRandom,
    /// Challenges are timed from here, so a stepped wall clock changes nothing.
    started: std::time::Instant,
    /// Challenges that have signed someone in, until their time is up: one
    /// answer signs in once. Only a valid signature adds one.
    used: std::sync::Mutex<Vec<(Vec<u8>, u64)>>,
    /// Whether a key a password manager syncs between devices is taken too.
    synced: bool,
}

/// Which ceremony a challenge was issued for: one is no good for the other.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum For {
    Enrolling = 1,
    SigningIn = 2,
}

impl Verifier {
    /// `synced`: take keys marked backup-eligible, which a password manager copies between
    /// devices, as well as the ones that stay on the owner's keyring.
    pub fn new(origin: &str, synced: bool) -> Option<Verifier> {
        let host = origin.strip_prefix("https://")?;
        let random = rand::SystemRandom::new();
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &random).ok()?;
        Some(Verifier {
            origin: origin.to_owned(),
            host: host.to_owned(),
            key,
            random,
            started: std::time::Instant::now(),
            used: std::sync::Mutex::default(),
            synced,
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    /// Whether keys that sync between devices are taken.
    pub fn synced(&self) -> bool {
        self.synced
    }

    /// Seconds since this verifier was made.
    fn clock(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Random bytes, as a secret or a user handle.
    pub fn random<const N: usize>(&self) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        self.random.fill(&mut bytes).ok()?;
        Some(bytes)
    }

    /// A challenge for the browser: a nonce and its last moment, signed.
    pub fn challenge(&self, purpose: For) -> Option<String> {
        self.challenge_at(purpose, self.clock())
    }

    fn challenge_at(&self, purpose: For, now: u64) -> Option<String> {
        let mut body = self.random::<16>()?.to_vec();
        body.extend((now + CHALLENGE).to_be_bytes());
        let tag = hmac::sign(&self.key, &[&[purpose as u8][..], &body].concat());
        body.extend(tag.as_ref());
        Some(encode(&body))
    }

    /// Whether this process issued `challenge` for `purpose` and it has time left.
    fn issued(&self, challenge: &str, purpose: For, now: u64) -> bool {
        let Some(bytes) = decode(challenge) else {
            return false;
        };
        let Some((body, tag)) = bytes.split_at_checked(24) else {
            return false;
        };
        let until = u64::from_be_bytes(body[16..].try_into().unwrap_or_default());
        now < until && hmac::verify(&self.key, &[&[purpose as u8][..], body].concat(), tag).is_ok()
    }

    /// What the browser says it did: the right kind of ceremony, for a
    /// challenge of ours, on this origin and no other. The bytes are
    /// hashed as they came; this only reads them.
    fn client(&self, client_data: &[u8], kind: &str, purpose: For, now: u64) -> bool {
        let Ok(data) = serde_json::from_slice::<serde_json::Value>(client_data) else {
            return false;
        };
        data["type"] == kind
            && data["origin"] == self.origin.as_str()
            && data["crossOrigin"].as_bool() != Some(true)
            && data["challenge"]
                .as_str()
                .is_some_and(|challenge| self.issued(challenge, purpose, now))
    }

    /// The flags of authenticator data made for this site with its user
    /// present, and what follows the fixed part.
    fn authenticator<'a>(&self, data: &'a [u8]) -> Option<(u8, &'a [u8])> {
        let (fixed, rest) = data.split_at_checked(37)?;
        let site = digest::digest(&digest::SHA256, self.host.as_bytes());
        (fixed[..32] == *site.as_ref() && fixed[32] & UP != 0).then_some((fixed[32], rest))
    }

    /// Take a new credential from an enrolment: the browser's account of the
    /// ceremony and the authenticator's data. `None` for anything amiss,
    /// and, unless synced keys are taken, for a key that syncs to other
    /// devices, which is not the thing on the owner's keyring.
    pub fn enrolled(
        &self,
        name: &str,
        scope: Scope,
        client_data: &[u8],
        authenticator_data: &[u8],
    ) -> Option<Passkey> {
        self.enrolled_at(name, scope, client_data, authenticator_data, self.clock())
    }

    fn enrolled_at(
        &self,
        name: &str,
        scope: Scope,
        client_data: &[u8],
        authenticator_data: &[u8],
        now: u64,
    ) -> Option<Passkey> {
        if !named(name) || !self.client(client_data, "webauthn.create", For::Enrolling, now) {
            return None;
        }
        let (flags, rest) = self.authenticator(authenticator_data)?;
        if flags & AT == 0 || (flags & BE != 0 && !self.synced) {
            return None;
        }
        // The authenticator's model (16 bytes), the credential id's length, the id, the key.
        let (_, rest) = rest.split_at_checked(16)?;
        let (length, rest) = rest.split_at_checked(2)?;
        let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
        if !(1..=1023).contains(&length) {
            return None;
        }
        let (id, rest) = rest.split_at_checked(length)?;
        // A P-256 signing key in its one canonical form: a map of five,
        // kty EC2, alg ES256, crv P-256, then x and y of 32 bytes each.
        let (key, after) = rest.split_at_checked(77)?;
        if key[..10] != [0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]
            || key[42..45] != [0x22, 0x58, 0x20]
            || (!after.is_empty() && flags & ED == 0)
        {
            return None;
        }
        Some(Passkey {
            name: name.to_owned(),
            id: id.to_vec(),
            key: [&[4][..], &key[10..42], &key[45..77]].concat(),
            scope,
            delete: false,
            created: self::now(),
        })
    }

    /// Check a sign-in made with `passkey`. Says whether the key also
    /// verified its user, or `None` if the sign-in does not hold.
    pub fn signed_in(
        &self,
        passkey: &Passkey,
        client_data: &[u8],
        authenticator_data: &[u8],
        signed: &[u8],
    ) -> Option<bool> {
        self.signed_in_at(
            passkey,
            client_data,
            authenticator_data,
            signed,
            self.clock(),
        )
    }

    fn signed_in_at(
        &self,
        passkey: &Passkey,
        client_data: &[u8],
        authenticator_data: &[u8],
        signed: &[u8],
        now: u64,
    ) -> Option<bool> {
        if !self.client(client_data, "webauthn.get", For::SigningIn, now) {
            return None;
        }
        let (flags, rest) = self.authenticator(authenticator_data)?;
        if flags & AT != 0
            || (flags & BE != 0 && !self.synced)
            || (!rest.is_empty() && flags & ED == 0)
        {
            return None;
        }
        // The key signs its own data followed by the hash of the browser's account.
        let said = digest::digest(&digest::SHA256, client_data);
        let message = [authenticator_data, said.as_ref()].concat();
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &passkey.key)
            .verify(&message, signed)
            .ok()?;
        // The answer held: its challenge is spent.
        let challenge = serde_json::from_slice::<serde_json::Value>(client_data).ok()?["challenge"]
            .as_str()
            .and_then(decode)?;
        let mut used = self.used.lock().ok()?;
        used.retain(|(_, until)| now < *until);
        if used.iter().any(|(spent, _)| *spent == challenge) {
            return None;
        }
        used.push((challenge, now + CHALLENGE));
        Some(flags & UV != 0)
    }
}

/// The line a key's or session's file has when it may delete: none when it may not, so a
/// file from before reads as it did. Placed before a line the holder words (`how`), so the
/// first `delete ` line is this one.
fn leave(delete: bool) -> &'static str {
    if delete { "delete yes\n" } else { "" }
}

/// How a session begun by the key `name` says it began.
pub fn how(name: &str) -> String {
    format!("security key {name}")
}

/// What a key or session may do, as it is listed.
pub fn may(scope: Scope, delete: bool) -> &'static str {
    if delete && scope == Scope::Manage {
        "manage, delete"
    } else {
        scope.as_str()
    }
}

/// A session as it is kept and listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The start of the secret's hash: what the file is called and what revokes it.
    pub id: String,
    pub scope: Scope,
    /// Leave to delete recordings, for as long as the session lasts: only with managing.
    pub delete: bool,
    /// The passkey's name, or who approved a code.
    pub how: String,
    pub created: u64,
    pub last_seen: u64,
}

/// The passkeys and sessions of one host's dashboard.
#[derive(Clone)]
pub struct Store(PathBuf);

impl Store {
    /// Open the state of the dashboard served at `host`, making its
    /// directories for root alone. Refuses a directory that is not root's.
    pub fn open(state: &Path, host: &str) -> io::Result<Store> {
        let store = Store(state.join(host));
        for dir in [state, &store.0, &store.passkeys(), &store.sessions()] {
            match DirBuilder::new().mode(0o700).create(dir) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
                _ => {}
            }
            let meta = fs::symlink_metadata(dir)?;
            // Ours, and nobody else may put a file there: a file there is a session.
            // SAFETY: geteuid has no preconditions.
            if !meta.is_dir()
                || meta.uid() != unsafe { libc::geteuid() }
                || meta.mode() & 0o022 != 0
            {
                return Err(io::Error::other(format!(
                    "{} is not a directory of ours",
                    dir.display()
                )));
            }
        }
        // Sessions nobody came back to are only found by looking.
        store.sessions_now();
        Ok(store)
    }

    /// Every host's store under `state`, for the command line.
    pub fn all(state: &Path) -> io::Result<Vec<(String, Store)>> {
        let entries = match fs::read_dir(state) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            result => result?,
        };
        let mut hosts = Vec::new();
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                continue;
            }
            let host = entry
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("invalid dashboard host"))?;
            let store = Store::open(state, &host)?;
            hosts.push((host, store));
        }
        hosts.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(hosts)
    }

    /// The dashboard's event log shares its host's private directory.
    pub(super) fn health_log(&self) -> PathBuf {
        self.0.join("health.json")
    }

    pub(super) fn directory(&self) -> &Path {
        &self.0
    }

    pub(super) fn lock_keys(&self) -> io::Result<File> {
        let guard = File::open(self.passkeys())?;
        guard.lock()?;
        Ok(guard)
    }

    fn passkeys(&self) -> PathBuf {
        self.0.join("passkeys")
    }

    fn sessions(&self) -> PathBuf {
        self.0.join("sessions")
    }

    /// Write a file once, whole, for root alone. Fails if it is there already. A file that
    /// could not be written whole is removed: left, it would pass for the session or key.
    fn create(path: &Path, text: &str) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        if written.is_err() {
            let _ = fs::remove_file(path);
        }
        written
    }

    /// Keep a new passkey. Fails if one has that name or that credential already.
    pub fn enrol(&self, passkey: &Passkey) -> io::Result<()> {
        let _guard = self.lock_keys()?;
        if !named(&passkey.name) {
            return Err(io::Error::other("invalid key name"));
        }
        if self.list().iter().any(|known| known.id == passkey.id) {
            return Err(io::Error::other("that key is already registered"));
        }
        Self::create(
            &self.passkeys().join(&passkey.name),
            &passkey.text(ttx_id::Id::try_now()?),
        )
    }

    /// Hash the exact file read, including its revision. Pre-revision keys work unchanged.
    pub fn key(&self, name: &str) -> io::Result<(Passkey, String)> {
        if !named(name) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let text = fs::read_to_string(self.passkeys().join(name))?;
        let key = Passkey::parse(name, &text)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let version = hex(digest::digest(&digest::SHA256, text.as_bytes()).as_ref());
        Ok((key, version))
    }

    pub fn versioned(&self) -> Vec<(Passkey, String)> {
        let mut keys: Vec<_> = fs::read_dir(self.passkeys())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| self.key(entry.file_name().to_str()?).ok())
            .collect();
        keys.sort_by(|(a, _), (b, _)| a.name.cmp(&b.name));
        keys
    }

    pub fn list(&self) -> Vec<Passkey> {
        self.versioned().into_iter().map(|(key, _)| key).collect()
    }

    pub fn remove(&self, name: &str) -> io::Result<()> {
        self.change(name, Action::Revoke, None, "root (CLI)")
            .map(|_| ())
    }

    /// No sign-in may observe the old permissions and create a session after this sweep.
    pub fn change(
        &self,
        name: &str,
        action: Action,
        version: Option<&str>,
        actor: &str,
    ) -> io::Result<usize> {
        let guard = self.lock_keys()?;
        let (mut key, current) = self.key(name)?;
        if version.is_some_and(|v| v != current) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let before = may(key.scope, key.delete);
        let after = match action {
            Action::Revoke => "revoked",
            _ => {
                key.scope = if action == Action::Monitor {
                    Scope::Monitor
                } else {
                    Scope::Manage
                };
                key.delete = action == Action::Delete;
                may(key.scope, key.delete)
            }
        };
        if before == after {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }

        // Abort on an unreadable session or failed unlink. A concurrent logout is harmless.
        let marker = format!("how {}", how(name));
        let mut ended = 0;
        for entry in fs::read_dir(self.sessions())? {
            let path = entry?.path();
            let text = match fs::read_to_string(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                result => result?,
            };
            if text.lines().any(|line| line == marker) {
                match fs::remove_file(path) {
                    Ok(()) => ended += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
        }
        if ended > 0 {
            File::open(self.sessions())?.sync_all()?;
        }
        let path = self.passkeys().join(name);
        let kind = if action == Action::Revoke {
            fs::remove_file(path)?;
            "passkey-revoked"
        } else {
            let revision = ttx_id::Id::try_now()?;
            let temp = self.passkeys().join(format!(".change-{revision}"));
            Self::create(&temp, &key.text(revision))?;
            fs::rename(&temp, path).inspect_err(|_| {
                let _ = fs::remove_file(temp);
            })?;
            "passkey-changed"
        };
        Event::new(kind, actor, name)
            .permissions(before, after)
            .detail(format!("Sign-ins ended: {ended}"))
            .record(Some(self));
        guard.sync_all()?;
        Ok(ended)
    }

    fn file(&self, secret: &[u8]) -> (PathBuf, String) {
        let hash = hex(digest::digest(&digest::SHA256, secret).as_ref());
        (self.sessions().join(&hash[..32]), hash)
    }

    /// The id the session of the browser that holds `secret` is listed and revoked by.
    pub fn id_of(&self, secret: &[u8]) -> String {
        self.file(secret).1[..32].to_owned()
    }

    /// Begin a session for the browser that holds `secret`.
    pub fn begin(&self, secret: &[u8], scope: Scope, how: &str) -> io::Result<()> {
        self.begin_with(secret, scope, false, how)
    }

    /// Begin a session that may also delete recordings where `delete` and it manages.
    pub fn begin_with(
        &self,
        secret: &[u8],
        scope: Scope,
        delete: bool,
        how: &str,
    ) -> io::Result<()> {
        let (path, hash) = self.file(secret);
        let delete = leave(delete && scope == Scope::Manage);
        let scope = scope.as_str();
        let how: String = how.chars().filter(|c| !c.is_control()).take(80).collect();
        match Self::create(
            &path,
            &format!(
                "hash {hash}\nscope {scope}\n{delete}how {how}\ncreated {}\n",
                now()
            ),
        ) {
            // The same browser, told twice.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            done => done,
        }
    }

    fn read(path: &Path, now: u64) -> Option<(Session, String)> {
        let meta = fs::symlink_metadata(path)
            .ok()
            .filter(|meta| meta.is_file())?;
        let text = fs::read_to_string(path).ok()?;
        let field = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
        let created: u64 = field("created ")?.parse().ok()?;
        let last_seen = u64::try_from(meta.mtime()).ok()?.max(created);
        // Begun in a future this clock has not reached is as good as expired.
        if now.saturating_sub(created) >= LONGEST
            || now.saturating_sub(last_seen) >= IDLE
            || created.saturating_sub(now) > 300
        {
            // Its time is up: nothing may come of it again.
            let _ = fs::remove_file(path);
            return None;
        }
        let session = Session {
            id: path.file_name()?.to_str()?.to_owned(),
            scope: Scope::named(field("scope ")?),
            delete: field("delete ") == Some("yes"),
            how: field("how ").unwrap_or_default().to_owned(),
            created,
            last_seen,
        };
        Some((session, field("hash ")?.to_owned()))
    }

    /// What the holder of `secret` may do, if its session stands. Using a
    /// session keeps it from going idle; the note of that is made at most
    /// once a minute.
    pub fn scope(&self, secret: &[u8]) -> Option<Scope> {
        Some(self.session(secret)?.scope)
    }

    /// The id of the session of the browser that holds `secret`, if it stands and may
    /// delete recordings.
    pub fn deleting(&self, secret: &[u8]) -> Option<String> {
        let session = self.session(secret)?;
        (session.delete && session.scope == Scope::Manage).then_some(session.id)
    }

    pub(super) fn session(&self, secret: &[u8]) -> Option<Session> {
        let (path, hash) = self.file(secret);
        let now = now();
        let (session, kept) = Self::read(&path, now)?;
        // The file is named by part of the hash: all of it must match.
        if kept != hash {
            return None;
        }
        if now >= session.last_seen + 60
            && let Ok(file) = File::options().write(true).open(&path)
        {
            let _ = file.set_modified(UNIX_EPOCH + Duration::from_secs(now));
        }
        Some(session)
    }

    /// End the session of the browser that holds `secret`.
    pub fn end(&self, secret: &[u8]) {
        let _ = fs::remove_file(self.file(secret).0);
    }

    pub fn sessions_now(&self) -> Vec<Session> {
        let now = now();
        let mut sessions: Vec<Session> = fs::read_dir(self.sessions())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| Some(Self::read(&entry.path(), now)?.0))
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.last_seen));
        sessions
    }

    /// End the session listed as `id`, or with `all` every one. Says how many ended.
    pub fn revoke(&self, id: &str) -> usize {
        let ended = self
            .sessions_now()
            .iter()
            .filter(|session| id == "all" || session.id == id)
            .filter(|session| fs::remove_file(self.sessions().join(&session.id)).is_ok())
            .count();
        if ended > 0 {
            Event::new(
                "sessions-revoked",
                "root (CLI)",
                if id == "all" {
                    "All sign-ins"
                } else {
                    "One sign-in"
                },
            )
            .detail(format!("Sign-ins ended: {ended}"))
            .record(Some(self));
        }
        ended
    }
}

/// A security key in software, for tests here and of the handlers.
#[cfg(test)]
pub mod testing {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    pub const UP: u8 = super::UP;
    pub const UV: u8 = super::UV;
    pub const AT: u8 = super::AT;

    /// It holds one P-256 key and signs as an authenticator does.
    pub struct Key {
        pair: EcdsaKeyPair,
        random: rand::SystemRandom,
        pub id: Vec<u8>,
    }

    impl Key {
        pub fn new() -> Key {
            let random = rand::SystemRandom::new();
            let made = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random)
                .expect("key");
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, made.as_ref(), &random)
                    .expect("pair");
            Key {
                pair,
                random,
                id: vec![7; 48],
            }
        }

        pub fn point(&self) -> &[u8] {
            self.pair.public_key().as_ref()
        }

        pub fn data(&self, host: &str, flags: u8) -> Vec<u8> {
            let mut data = digest::digest(&digest::SHA256, host.as_bytes())
                .as_ref()
                .to_vec();
            data.push(flags);
            data.extend([0, 0, 0, 0]);
            data
        }

        /// Authenticator data for a registration: the fixed part, then the new credential.
        pub fn created(&self, host: &str, flags: u8) -> Vec<u8> {
            let point = self.point();
            let mut data = self.data(host, flags);
            data.extend([0; 16]);
            data.extend(u16::try_from(self.id.len()).expect("length").to_be_bytes());
            data.extend(&self.id);
            data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
            data.extend(&point[1..33]);
            data.extend([0x22, 0x58, 0x20]);
            data.extend(&point[33..]);
            data
        }

        pub fn sign(&self, data: &[u8], client: &[u8]) -> Vec<u8> {
            let said = digest::digest(&digest::SHA256, client);
            self.pair
                .sign(&self.random, &[data, said.as_ref()].concat())
                .expect("signature")
                .as_ref()
                .to_vec()
        }
    }

    pub fn client(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        )
        .into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Key, client};
    use super::*;

    const ORIGIN: &str = "https://ttx.example.net";

    #[test]
    fn hexadecimal_storage_uses_two_lowercase_digits_per_byte() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        let stored = hex(&bytes);
        assert_eq!(
            stored,
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert_eq!(unhex(&stored), Some(bytes));
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex("é"), None);
    }

    #[test]
    fn passkey_names_allow_digits_and_nonleading_dashes() {
        assert!(named("key-2"));
        assert!(named("2"));
        assert!(!named("-key2"));
    }

    #[test]
    fn ceremony_clock_uses_elapsed_time_since_start() {
        let mut site = Verifier::new(ORIGIN, false).expect("verifier");
        let elapsed = Duration::from_secs(750);
        site.started = std::time::Instant::now() - elapsed;
        assert!(site.clock() >= elapsed.as_secs());
    }

    #[test]
    fn a_key_enrols_and_signs_in_only_for_this_site_and_a_fresh_challenge_of_the_right_kind() {
        let site = Verifier::new(ORIGIN, false).expect("verifier");
        let key = Key::new();
        let enrol = |challenge: &str, origin: &str, host: &str, flags: u8| {
            site.enrolled(
                "yubikey",
                Scope::Manage,
                &client("webauthn.create", challenge, origin),
                &key.created(host, flags),
            )
        };
        let made = site.challenge(For::Enrolling).expect("challenge");
        let passkey = enrol(&made, ORIGIN, site.host(), UP | AT).expect("enrolled");
        assert_eq!(passkey.id, key.id);
        assert_eq!(passkey.key, key.point());

        let said = client("webauthn.create", &made, ORIGIN);
        let whole = key.created(site.host(), UP | AT);
        let cose = whole.len() - 77;
        for at in [cose, cose + 42] {
            let mut malformed = whole.clone();
            malformed[at] ^= 1;
            assert!(
                site.enrolled("yubikey", Scope::Manage, &said, &malformed)
                    .is_none()
            );
        }
        let mut extended = whole;
        extended.push(0xa0); // An empty extension map.
        assert!(
            site.enrolled("yubikey", Scope::Manage, &said, &extended)
                .is_none()
        );
        extended[32] |= ED;
        assert!(
            site.enrolled("yubikey", Scope::Manage, &said, &extended)
                .is_some()
        );

        // Another site's page, another site's key data, a challenge for signing in, no
        // user present, a key that syncs elsewhere, and a name that is no file name.
        let other = site.challenge(For::SigningIn).expect("challenge");
        assert!(enrol(&made, "https://evil.example.net", site.host(), UP | AT).is_none());
        assert!(enrol(&made, ORIGIN, "evil.example.net", UP | AT).is_none());
        assert!(enrol(&other, ORIGIN, site.host(), UP | AT).is_none());
        assert!(enrol(&made, ORIGIN, site.host(), AT).is_none());
        assert!(enrol(&made, ORIGIN, site.host(), UP | AT | BE).is_none());
        assert!(enrol(&made, ORIGIN, site.host(), UP).is_none());
        let named_badly = site.enrolled(
            "../x",
            Scope::Manage,
            &client("webauthn.create", &made, ORIGIN),
            &key.created(site.host(), UP | AT),
        );
        assert!(named_badly.is_none());

        let sign = |challenge: &str, origin: &str, flags: u8, kind: &str| {
            let said = client(kind, challenge, origin);
            let data = key.data(site.host(), flags);
            let signed = key.sign(&data, &said);
            site.signed_in(&passkey, &said, &data, &signed)
        };
        // Each answer spends its challenge, so each try here has its own.
        let fresh = || site.challenge(For::SigningIn).expect("challenge");
        let ask = site.challenge(For::SigningIn).expect("challenge");
        // A touch signs in; a touch with the key's PIN says so.
        assert_eq!(sign(&fresh(), ORIGIN, UP, "webauthn.get"), Some(false));
        assert_eq!(sign(&fresh(), ORIGIN, UP | UV, "webauthn.get"), Some(true));
        assert_eq!(
            sign(&fresh(), "https://evil.example.net", UP, "webauthn.get"),
            None
        );
        assert_eq!(sign(&made, ORIGIN, UP, "webauthn.get"), None);
        assert_eq!(sign(&fresh(), ORIGIN, 0, "webauthn.get"), None);
        assert_eq!(sign(&fresh(), ORIGIN, UP, "webauthn.create"), None);
        assert_eq!(sign("AAAA", ORIGIN, UP, "webauthn.get"), None);
        // A key that says it syncs, data that carries a new credential, a page framed by another site.
        assert_eq!(sign(&fresh(), ORIGIN, UP | BE, "webauthn.get"), None);
        assert_eq!(sign(&fresh(), ORIGIN, UP | AT, "webauthn.get"), None);
        let framed = String::from_utf8(client("webauthn.get", &ask, ORIGIN))
            .expect("text")
            .replace("\"crossOrigin\":false", "\"crossOrigin\":true")
            .into_bytes();
        let data = key.data(site.host(), UP);
        assert_eq!(
            site.signed_in(&passkey, &framed, &data, &key.sign(&data, &framed)),
            None
        );
        // Cut short anywhere, a registration is refused and nothing is read past its end.
        let whole = key.created(site.host(), UP | AT);
        for length in 0..whole.len() {
            let cut = client("webauthn.create", &made, ORIGIN);
            assert!(
                site.enrolled("yubikey", Scope::Manage, &cut, &whole[..length])
                    .is_none()
            );
        }

        // A signature over other data, another key's signature, and a challenge whose time is up.
        let said = client("webauthn.get", &ask, ORIGIN);
        let data = key.data(site.host(), UP);
        let signed = key.sign(&data, &said);
        let tampered = key.data(site.host(), UP | UV);
        assert_eq!(site.signed_in(&passkey, &said, &tampered, &signed), None);
        let stranger = Key::new().sign(&data, &said);
        assert_eq!(site.signed_in(&passkey, &said, &data, &stranger), None);
        let mut extended = key.data(site.host(), UP);
        extended.push(0xa0);
        assert_eq!(
            site.signed_in(&passkey, &said, &extended, &key.sign(&extended, &said)),
            None
        );
        extended[32] |= ED;
        let extended_client = client("webauthn.get", &fresh(), ORIGIN);
        let extended_signature = key.sign(&extended, &extended_client);
        assert_eq!(
            site.signed_in(&passkey, &extended_client, &extended, &extended_signature),
            Some(false)
        );
        let later = site.clock() + CHALLENGE;
        assert_eq!(
            site.signed_in_at(&passkey, &said, &data, &signed, later),
            None
        );
        // An answer signs in once: seen again, by whoever saw it pass, it is refused.
        assert_eq!(site.signed_in(&passkey, &said, &data, &signed), Some(false));
        assert_eq!(site.signed_in(&passkey, &said, &data, &signed), None);
        // Another dashboard, or this one after a restart, did not issue it.
        let restarted = Verifier::new(ORIGIN, false).expect("verifier");
        assert_eq!(restarted.signed_in(&passkey, &said, &data, &signed), None);
    }

    #[test]
    fn successful_sign_in_discards_spent_challenges_at_expiration() {
        let site = Verifier::new(ORIGIN, false).expect("verifier");
        let key = Key::new();
        let passkey = Passkey {
            name: "key".into(),
            id: key.id.clone(),
            key: key.point().to_vec(),
            scope: Scope::Monitor,
            delete: false,
            created: 0,
        };
        let sign_at = |at| {
            let challenge = site.challenge_at(For::SigningIn, at).expect("challenge");
            let said = client("webauthn.get", &challenge, ORIGIN);
            let auth = key.data(site.host(), UP);
            site.signed_in_at(&passkey, &said, &auth, &key.sign(&auth, &said), at)
        };
        assert_eq!(sign_at(0), Some(false));
        assert_eq!(sign_at(CHALLENGE), Some(false));
        assert_eq!(site.used.lock().expect("spent challenges").len(), 1);
    }

    #[test]
    fn a_session_respects_absolute_age_and_future_skew() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("session");
        let now = LONGEST + 1_000;
        for (created, valid) in [
            (now - LONGEST, false),
            (now - LONGEST + 1, true),
            (now + 300, true),
            (now + 301, false),
            (u64::MAX, false),
        ] {
            let mut file = File::create(&path).expect("session");
            writeln!(file, "hash test\nscope monitor\ncreated {created}").expect("write session");
            file.set_modified(UNIX_EPOCH + Duration::from_secs(now))
                .expect("session mtime");
            assert_eq!(Store::read(&path, now).is_some(), valid, "{created}");
            assert_eq!(path.exists(), valid, "{created}");
        }
    }

    #[test]
    fn a_store_requires_directories_owned_and_writable_only_by_the_daemon() {
        use std::os::unix::fs::PermissionsExt;

        let state = tempfile::tempdir().expect("state");
        let host = state.path().join("unsafe");
        fs::write(&host, "existing file").expect("file in place of host directory");
        assert!(Store::open(state.path(), "unsafe").is_err());
        fs::remove_file(&host).expect("remove file");
        fs::create_dir(&host).expect("host directory");
        fs::set_permissions(&host, fs::Permissions::from_mode(0o770)).expect("permissions");
        assert!(Store::open(state.path(), "unsafe").is_err());
    }

    #[test]
    fn a_store_rejects_a_directory_owned_by_another_uid() {
        let proc = Path::new("/proc");
        let owner = proc.metadata().expect("proc directory").uid();
        // SAFETY: geteuid has no preconditions.
        if owner != unsafe { libc::geteuid() } {
            let error = Store::open(proc, "self").err().expect("foreign owner");
            assert_eq!(error.to_string(), "/proc is not a directory of ours");
        }
    }

    #[test]
    fn a_store_reports_failure_to_create_its_host_directory() {
        use std::os::unix::fs::PermissionsExt;

        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let state = tempfile::tempdir().expect("state");
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let error = Store::open(state.path(), "blocked")
            .err()
            .expect("parent denies writes");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn beginning_an_existing_session_preserves_its_scope_and_label() {
        let state = tempfile::tempdir().expect("state");
        let store = Store::open(state.path(), "site").expect("store");
        let label = format!("name\n{}", "é".repeat(80));
        store
            .begin(b"token", Scope::Monitor, &label)
            .expect("begin");
        store
            .begin(b"token", Scope::Manage, "new label")
            .expect("repeat begin");
        let session = store.sessions_now().pop().expect("session");
        assert_eq!(session.scope, Scope::Monitor);
        assert_eq!(session.how, format!("name{}", "é".repeat(76)));

        store.end(b"token");
        fs::remove_dir(store.sessions()).expect("remove session directory");
        let error = store
            .begin(b"other", Scope::Monitor, "new label")
            .expect_err("missing session directory");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn only_a_managing_session_begun_with_the_leave_may_delete_and_it_ends_with_its_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(dir.path(), "ttx.example.net").expect("open");
        store
            .begin(b"plain", Scope::Manage, &how("a"))
            .expect("begin");
        store
            .begin_with(b"reads", Scope::Monitor, true, &how("a"))
            .expect("begin");
        store
            .begin_with(b"deletes", Scope::Manage, true, &how("b"))
            .expect("begin");
        assert_eq!(store.deleting(b"plain"), None);
        assert_eq!(store.deleting(b"reads"), None);
        assert_eq!(store.deleting(b"deletes"), Some(store.id_of(b"deletes")));
        // A key that is removed takes the sessions it began with it, and no others.
        let key = |name: &str, id: u8| Passkey {
            name: name.into(),
            id: vec![id],
            key: vec![4; 65],
            scope: Scope::Manage,
            delete: true,
            created: 1,
        };
        store.enrol(&key("a", 1)).expect("enrol");
        store.enrol(&key("b", 2)).expect("enrol");
        assert!(store.list().iter().all(|key| key.delete));
        store.remove("b").expect("remove");
        assert_eq!(store.deleting(b"deletes"), None);
        assert_eq!(store.scope(b"plain"), Some(Scope::Manage));
    }

    #[test]
    fn session_use_updates_last_seen_after_a_minute() {
        let state = tempfile::tempdir().expect("state");
        let store = Store::open(state.path(), "site").expect("store");
        let (path, hash) = store.file(b"token");
        let at = now();
        let file = File::create(&path).expect("session");
        writeln!(&file, "hash {hash}\nscope monitor\ncreated {}", at - 120).expect("write session");
        let recent = UNIX_EPOCH + Duration::from_secs(at - 10);
        file.set_modified(recent)
            .expect("set fresh modification time");
        assert_eq!(store.scope(b"token"), Some(Scope::Monitor));
        assert_eq!(
            file.metadata()
                .expect("session")
                .modified()
                .expect("modified"),
            recent
        );

        let old = UNIX_EPOCH + Duration::from_secs(at - 90);
        file.set_modified(old).expect("set old modification time");
        assert_eq!(store.scope(b"token"), Some(Scope::Monitor));
        assert!(
            file.metadata()
                .expect("session")
                .modified()
                .expect("modified")
                >= UNIX_EPOCH + Duration::from_secs(at)
        );
    }

    #[test]
    fn old_keys_keep_working_but_an_approval_never_comes_back() {
        let state = tempfile::tempdir().unwrap();
        let store = Store::open(state.path(), "ttx.example.net").unwrap();
        let file = store.passkeys().join("old");
        Store::create(
            &file,
            &format!("id 01\nkey {}\nscope monitor\ncreated 5\n", "04".repeat(65)),
        )
        .unwrap();
        let (key, initial) = store.key("old").unwrap();
        store
            .change("old", Action::Manage, Some(&initial), "root")
            .unwrap();
        let (_, changed) = store.key("old").unwrap();
        store
            .change("old", Action::Monitor, Some(&changed), "root")
            .unwrap();
        assert_eq!(store.list(), [key]);
        assert_ne!(store.key("old").unwrap().1, initial);
        assert!(
            store
                .change("old", Action::Delete, Some(&initial), "root")
                .is_err()
        );
        assert!(!store.list()[0].delete);
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn passkeys_and_sessions_are_kept_one_file_each_and_end_by_removal_or_time() {
        let state = tempfile::tempdir().expect("tempdir");
        let store = Store::open(state.path(), "ttx.example.net").expect("store");
        let passkey = Passkey {
            name: "yubikey".into(),
            id: vec![1, 2, 3],
            key: vec![4; 65],
            scope: Scope::Manage,
            delete: false,
            created: 5,
        };
        store.enrol(&passkey).expect("enrol");
        // The same key under another name, and another key under the same name.
        assert!(
            store
                .enrol(&Passkey {
                    name: "again".into(),
                    ..passkey.clone()
                })
                .is_err()
        );
        assert!(
            store
                .enrol(&Passkey {
                    id: vec![9],
                    ..passkey.clone()
                })
                .is_err()
        );
        assert_eq!(store.list(), [passkey]);
        assert!(store.remove("../sessions").is_err());

        store
            .begin(b"one", Scope::Manage, "passkey yubikey")
            .expect("begin");
        store
            .begin(b"two", Scope::Monitor, "approved by login uid 1000")
            .expect("begin");
        assert_eq!(store.scope(b"one"), Some(Scope::Manage));
        assert_eq!(store.scope(b"two"), Some(Scope::Monitor));
        assert_eq!(store.scope(b"three"), None);
        let listed = store.sessions_now();
        assert_eq!(listed.len(), 2);

        // Revoked by the id it is listed under, while the holder is using it: it stays ended.
        let id = store
            .file(b"one")
            .0
            .file_name()
            .expect("name")
            .to_str()
            .expect("text")
            .to_owned();
        assert_eq!(store.revoke(&id), 1);
        assert_eq!(store.scope(b"one"), None);
        assert_eq!(store.scope(b"two"), Some(Scope::Monitor));
        store.end(b"two");
        assert_eq!(store.scope(b"two"), None);

        // A session left alone a day, or a week old, is over.
        store.begin(b"idle", Scope::Monitor, "test").expect("begin");
        let path = store.file(b"idle").0;
        assert!(Store::read(&path, now() + IDLE - 5).is_some());
        assert!(Store::read(&path, now() + IDLE).is_none());
        assert_eq!(store.scope(b"idle"), None);
        assert_eq!(Store::all(state.path()).unwrap().len(), 1);
        assert_eq!(store.remove("yubikey").ok(), Some(()));
        assert!(store.list().is_empty());
    }
    #[test]
    fn a_synced_key_is_taken_only_where_the_dashboard_allows_it() {
        let key = Key::new();
        for synced in [false, true] {
            let site = Verifier::new(ORIGIN, synced).expect("verifier");
            let made = site.challenge(For::Enrolling).expect("challenge");
            let passkey = site.enrolled(
                "bitwarden",
                Scope::Monitor,
                &client("webauthn.create", &made, ORIGIN),
                &key.created(site.host(), UP | AT | BE),
            );
            assert_eq!(
                passkey.is_some(),
                synced,
                "a synced key enrols exactly when synced keys are taken"
            );
            let passkey = passkey.unwrap_or_else(|| {
                site.enrolled(
                    "bitwarden",
                    Scope::Monitor,
                    &client("webauthn.create", &made, ORIGIN),
                    &key.created(site.host(), UP | AT),
                )
                .expect("a device-bound enrolment")
            });
            let ask = site.challenge(For::SigningIn).expect("challenge");
            let said = client("webauthn.get", &ask, ORIGIN);
            let data = key.data(site.host(), UP | BE);
            let signed = key.sign(&data, &said);
            let signed_in = site.signed_in(&passkey, &said, &data, &signed);
            assert_eq!(signed_in.is_some(), synced, "synced keys taken: {synced}");
        }
    }
}
