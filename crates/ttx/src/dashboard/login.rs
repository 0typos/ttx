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
/// How long an approval to type into a terminal lasts. The session then
/// reads on, and typing again takes a new sign-in.
const CONTROL: Duration = Duration::from_secs(15 * 60);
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
    control: Option<Control>,
}

/// Leave to type into one terminal, for a while.
struct Control {
    until: Instant,
    terminal: [u8; 16],
    /// The login uid of whoever ran the approval, for the record.
    approver: Option<u32>,
    /// Sends so far: each must name this number, so none is taken twice.
    sends: u64,
}

/// What a session may type into now, for the page and for one send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controlling {
    pub code: String,
    pub terminal: [u8; 16],
    pub approver: Option<u32>,
    pub sends: u64,
    pub left: Duration,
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
                control: None,
            },
        );
        Ok((code, secret))
    }

    /// Approve a pending login, with leave to type into `control`'s
    /// terminal if one is named (and who approved it).
    pub fn approve(
        &mut self,
        code: &str,
        scope: Scope,
        control: Option<([u8; 16], Option<u32>)>,
        now: Instant,
    ) -> bool {
        let Some(login) = self.0.get_mut(code) else {
            return false;
        };
        if login.expires <= now || login.scope.is_some() {
            return false;
        }
        login.scope = Some(scope);
        login.expires = now + SESSION;
        login.control = control.map(|(terminal, approver)| Control {
            until: now + CONTROL,
            terminal,
            approver,
            sends: 0,
        });
        true
    }

    /// The terminal a session may type into now, if any.
    pub fn controlling(&self, presented: &[u8], now: Instant) -> Option<Controlling> {
        self.0.iter().find_map(|(code, login)| {
            login.scope?;
            let control = login.control.as_ref()?;
            (login.expires > now && control.until > now && matches_secret(&login.secret, presented))
                .then(|| Controlling {
                    code: code.clone(),
                    terminal: control.terminal,
                    approver: control.approver,
                    sends: control.sends,
                    left: control.until - now,
                })
        })
    }

    /// Take one send for a session that may type now and names the send it
    /// is making. Counted whether or not the keys then arrive, so a request
    /// seen twice types once.
    pub fn take_send(&mut self, presented: &[u8], send: u64, now: Instant) -> Option<Controlling> {
        let controlling = self.controlling(presented, now)?;
        if controlling.sends != send {
            return None;
        }
        self.0.get_mut(&controlling.code)?.control.as_mut()?.sends += 1;
        Some(controlling)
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

/// Send an explicit scope over the private socket of the browser's launcher,
/// and with `control` the terminal the session may type into.
pub async fn confirm(code: &str, scope: Scope, control: Option<[u8; 16]>) -> anyhow::Result<()> {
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
        // A capital letter says a terminal's id follows the code.
        request[0] = match (scope, control) {
            (Scope::Monitor, None) => b'r',
            (Scope::Manage, None) => b'w',
            (Scope::Monitor, Some(_)) => b'R',
            (Scope::Manage, Some(_)) => b'W',
        };
        request[1..].copy_from_slice(nonce.as_bytes());
        stream.write_all(&request).await?;
        if let Some(terminal) = control {
            stream.write_all(&terminal).await?;
        }
        let mut result = [0];
        stream
            .read_exact(&mut result)
            .await
            .context("the dashboard did not answer: restart it if it predates this ttx")?;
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
                b'r' | b'R' => Scope::Monitor,
                b'w' | b'W' => Scope::Manage,
                _ => return Ok(()),
            };
            let control = if message[0].is_ascii_uppercase() {
                let mut terminal = [0; 16];
                stream.read_exact(&mut terminal).await?;
                // Who ran the approval: the user who logged in, whatever they became since.
                let approver = stream
                    .peer_cred()
                    .ok()
                    .and_then(|cred| cred.pid())
                    .and_then(|pid| fs::read_to_string(format!("/proc/{pid}/loginuid")).ok())
                    .and_then(|uid| uid.trim().parse::<u32>().ok())
                    .filter(|uid| *uid != u32::MAX);
                Some((terminal, approver))
            } else {
                None
            };
            let approved = std::str::from_utf8(&message[1..])
                .ok()
                .is_some_and(|nonce| {
                    let code = format!("{port}-{nonce}");
                    logins.lock().ok().is_some_and(|mut logins| {
                        logins.approve(&code, scope, control, Instant::now())
                    })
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
        assert!(logins.approve(&one, Scope::Monitor, None, now));
        assert!(!logins.approve(&one, Scope::Manage, None, now));
        assert_eq!(
            logins.authorized(one_secret.as_bytes(), now),
            Some(Scope::Monitor)
        );
        assert_eq!(logins.authorized(two_secret.as_bytes(), now), None);
        assert!(!logins.approve(&two, Scope::Manage, None, now + PENDING));
        assert_eq!(
            logins.authorized(one_secret.as_bytes(), now + SESSION),
            None
        );
        logins.end(one_secret.as_bytes());
        assert_eq!(logins.authorized(one_secret.as_bytes(), now), None);
    }

    #[test]
    fn leave_to_type_is_for_one_terminal_a_quarter_hour_and_each_send_once() {
        let now = Instant::now();
        let mut logins = Logins::default();
        let (reader, reading) = logins.begin(3000, now).unwrap();
        let (typist, typing) = logins.begin(3000, now).unwrap();
        // Managing retention is not leave to type, and leave is only what the approval named.
        assert!(logins.approve(&reader, Scope::Manage, None, now));
        assert!(logins.approve(&typist, Scope::Monitor, Some(([7; 16], Some(1000))), now));
        assert_eq!(logins.controlling(reading.as_bytes(), now), None);
        let leave = logins.controlling(typing.as_bytes(), now).expect("leave");
        assert_eq!(
            (leave.terminal, leave.approver, leave.sends),
            ([7; 16], Some(1000), 0)
        );
        assert_eq!(leave.code, typist);

        // A send names its number and is taken once; a repeat or a guess is not.
        assert!(logins.take_send(typing.as_bytes(), 1, now).is_none());
        assert!(logins.take_send(typing.as_bytes(), 0, now).is_some());
        assert!(logins.take_send(typing.as_bytes(), 0, now).is_none());
        assert!(logins.take_send(reading.as_bytes(), 0, now).is_none());
        assert_eq!(
            logins
                .controlling(typing.as_bytes(), now)
                .map(|leave| leave.sends),
            Some(1)
        );

        // Leave is given with the sign-in and not added later, and ends with it.
        assert!(!logins.approve(&reader, Scope::Manage, Some(([9; 16], None)), now));
        assert_eq!(logins.controlling(reading.as_bytes(), now), None);
        let (third, leaving) = logins.begin(3000, now).unwrap();
        assert!(logins.approve(&third, Scope::Monitor, Some(([8; 16], None)), now));
        logins.end(leaving.as_bytes());
        assert_eq!(logins.controlling(leaving.as_bytes(), now), None);

        // It lapses on its own, and the session reads on.
        let later = now + CONTROL;
        assert_eq!(logins.controlling(typing.as_bytes(), later), None);
        assert!(logins.take_send(typing.as_bytes(), 1, later).is_none());
        assert_eq!(
            logins.authorized(typing.as_bytes(), later),
            Some(Scope::Monitor)
        );
    }
}
