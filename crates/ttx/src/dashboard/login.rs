//! Browser challenges and the local root-only approval socket.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const PENDING: Duration = Duration::from_secs(120);
const SESSION: Duration = Duration::from_secs(8 * 60 * 60);
const IO_LIMIT: Duration = Duration::from_secs(3);
const MAX_LOGINS: usize = 24;
const CODE_BYTES: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Monitor,
    Manage,
}

struct Login {
    secret: String,
    expires: Instant,
    scope: Option<Scope>,
}

/// The bounded, in-memory login records for one loopback listener.
#[derive(Default)]
pub struct Logins(HashMap<String, Login>);

impl Logins {
    pub fn begin(&mut self, port: u16, now: Instant) -> anyhow::Result<(String, String)> {
        self.0.retain(|_, login| login.expires > now);
        anyhow::ensure!(self.0.len() < MAX_LOGINS, "too many dashboard logins");
        let code = format!("{port}-{}", random_hex::<6>()?);
        anyhow::ensure!(!self.0.contains_key(&code), "retry dashboard login");
        let secret = random_hex::<32>()?;
        self.0.insert(
            code.clone(),
            Login {
                secret: secret.clone(),
                expires: now + PENDING,
                scope: None,
            },
        );
        Ok((code, secret))
    }

    pub fn approve(&mut self, code: &str, scope: Scope, now: Instant) -> bool {
        let Some(login) = self.0.get_mut(code) else {
            return false;
        };
        if login.expires <= now || login.scope.is_some() {
            return false;
        }
        login.scope = Some(scope);
        login.expires = now + SESSION;
        true
    }

    pub fn pending(&self, code: &str, presented: &[u8], now: Instant) -> Option<Option<Scope>> {
        let login = self.0.get(code)?;
        (login.expires > now && matches_secret(&login.secret, presented)).then_some(login.scope)
    }

    pub fn authorized(&self, presented: &[u8], now: Instant) -> Option<Scope> {
        self.0.values().find_map(|login| {
            let scope = login.scope?;
            (login.expires > now && matches_secret(&login.secret, presented)).then_some(scope)
        })
    }
    pub fn end(&mut self, presented: &[u8]) {
        self.0
            .retain(|_, login| !matches_secret(&login.secret, presented));
    }
}

fn random_hex<const N: usize>() -> io::Result<String> {
    let mut data = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut data)?;
    Ok(data.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn matches_secret(secret: &str, presented: &[u8]) -> bool {
    secret.len() == presented.len()
        && presented
            .iter()
            .zip(secret.bytes())
            .fold(0, |diff, (&a, b)| diff | (a ^ b))
            == 0
}

fn socket_dir(port: u16) -> PathBuf {
    PathBuf::from(format!("/run/ttx-dashboard-{port}"))
}

/// Delete only the uniquely created private directory and its socket.
pub struct SocketDir(PathBuf);

impl SocketDir {
    pub fn bind(port: u16) -> io::Result<(Self, UnixListener)> {
        let directory = socket_dir(port);
        // The caller holds the port, so a directory left by a killed launcher has no owner.
        clear(&directory);
        DirBuilder::new().mode(0o700).create(&directory)?;
        let owned = Self(directory);
        let socket = UnixListener::bind(owned.0.join("approve.sock"))?;
        Ok((owned, socket))
    }

    /// Shorten checkout approval without trusting the working directory of sudo.
    pub fn launcher(&self, executable: &Path) -> io::Result<PathBuf> {
        let path = self.0.join("ttx");
        symlink(executable, &path)?;
        Ok(path)
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        clear(&self.0);
    }
}

/// Remove the launcher link, the socket and the directory, leaving anything else in place.
fn clear(directory: &Path) {
    let _ = fs::remove_file(directory.join("ttx"));
    let _ = fs::remove_file(directory.join("approve.sock"));
    let _ = fs::remove_dir(directory);
}

fn split_code(code: &str) -> anyhow::Result<(u16, &str)> {
    let (port, nonce) = code
        .split_once('-')
        .context("invalid dashboard approval code")?;
    let port_num: u16 = port.parse().context("invalid dashboard port")?;
    anyhow::ensure!(
        port_num > 0
            && port_num.to_string() == port
            && nonce.len() == CODE_BYTES
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid dashboard approval code"
    );
    Ok((port_num, nonce))
}

/// Send an explicit scope over the private socket of the browser's launcher.
pub async fn confirm(code: &str, scope: Scope) -> anyhow::Result<()> {
    let (port, nonce) = split_code(code)?;
    tokio::time::timeout(IO_LIMIT, async {
        let mut stream = UnixStream::connect(socket_dir(port).join("approve.sock"))
            .await
            .context("connect to dashboard approval socket")?;
        anyhow::ensure!(
            stream.peer_cred()?.uid() == 0,
            "dashboard approval listener is not root"
        );
        let mut request = [0; CODE_BYTES + 1];
        request[0] = match scope {
            Scope::Monitor => b'r',
            Scope::Manage => b'w',
        };
        request[1..].copy_from_slice(nonce.as_bytes());
        stream.write_all(&request).await?;
        let mut result = [0];
        stream.read_exact(&mut result).await?;
        anyhow::ensure!(
            result == [1],
            "approval code is unknown, expired, or already used"
        );
        Ok(())
    })
    .await
    .context("dashboard approval timed out")?
}

/// Accept bounded approval messages from local root credentials only.
pub async fn serve(
    listener: UnixListener,
    port: u16,
    logins: std::sync::Arc<std::sync::Mutex<Logins>>,
) {
    while let Ok((mut stream, _)) = listener.accept().await {
        if stream.peer_cred().ok().map(|cred| cred.uid()) != Some(0) {
            continue;
        }
        let _ = tokio::time::timeout(IO_LIMIT, async {
            let mut message = [0; CODE_BYTES + 1];
            stream.read_exact(&mut message).await?;
            let scope = match message[0] {
                b'r' => Scope::Monitor,
                b'w' => Scope::Manage,
                _ => return Ok(()),
            };
            let approved = std::str::from_utf8(&message[1..])
                .ok()
                .is_some_and(|nonce| {
                    let code = format!("{port}-{nonce}");
                    logins
                        .lock()
                        .ok()
                        .is_some_and(|mut logins| logins.approve(&code, scope, Instant::now()))
                });
            stream.write_all(&[u8::from(approved)]).await
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_are_single_use_scoped_and_bound_to_the_initiating_secret() {
        let now = Instant::now();
        let mut logins = Logins::default();
        let (one, one_secret) = logins.begin(3000, now).unwrap();
        let (two, two_secret) = logins.begin(3000, now).unwrap();
        assert_eq!(logins.pending(&one, two_secret.as_bytes(), now), None);
        assert_eq!(logins.pending(&one, one_secret.as_bytes(), now), Some(None));
        assert_eq!(logins.authorized(one_secret.as_bytes(), now), None);
        assert!(logins.approve(&one, Scope::Monitor, now));
        assert!(!logins.approve(&one, Scope::Manage, now));
        assert_eq!(
            logins.authorized(one_secret.as_bytes(), now),
            Some(Scope::Monitor)
        );
        assert_eq!(logins.authorized(two_secret.as_bytes(), now), None);
        assert!(!logins.approve(&two, Scope::Manage, now + PENDING));
        assert_eq!(
            logins.authorized(one_secret.as_bytes(), now + SESSION),
            None
        );
        logins.end(one_secret.as_bytes());
        assert_eq!(logins.authorized(one_secret.as_bytes(), now), None);
    }
}
