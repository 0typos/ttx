//! One-time sign-in codes, minted over the local root-only socket.

use std::collections::HashMap;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::passkey::{Action, Change, Store};
use anyhow::Context;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// How long a minted code may be typed in.
const PENDING: Duration = Duration::from_secs(5 * 60);
const SESSION: Duration = Duration::from_secs(8 * 60 * 60);
/// How long an approval to type into a terminal lasts. The session then
/// reads on, and typing again takes a new sign-in.
const CONTROL: Duration = Duration::from_secs(15 * 60);
/// How long an approval to register a security key waits for the key.
const ENROL: Duration = Duration::from_secs(5 * 60);
const IO_LIMIT: Duration = Duration::from_secs(3);
const MAX_LOGINS: usize = 24;
/// Wrong codes a dashboard takes in a minute before it takes none.
const FAILURES: usize = 5;
const MINUTE: Duration = Duration::from_secs(60);
/// Crockford's base32: no I, L, O or U to misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// A code's characters, printed `XXXX-XXXX`: 40 bits, against five guesses a minute.
const CODE_CHARS: usize = 8;
/// The hex digits of a sign-in's record name, `<port>-<these>`, as the daemon takes it.
const RECORD_HEX: usize = 12;
const SOCKET: &str = "code.sock";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    Monitor,
    Manage,
}

/// What root gives a code to sign a browser in with.
#[derive(Debug, Default)]
pub struct Grant {
    pub scope: Scope,
    /// Leave to delete recordings: only given with managing.
    pub delete: bool,
    /// The terminal the session may type into, for a while.
    pub control: Option<[u8; 16]>,
    /// The login uid of whoever minted the code, for the record.
    pub approver: Option<u32>,
    /// The name a key the session registers gets; `None`: the first free default.
    pub enrol: Option<String>,
    /// Approve exactly one key change instead of a sign-in.
    pub change: Option<Change>,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Monitor => "monitor",
            Scope::Manage => "manage",
        }
    }

    /// The scope a kept record names: anything but `manage` only reads.
    pub fn named(text: &str) -> Scope {
        if text == "manage" {
            Scope::Manage
        } else {
            Scope::Monitor
        }
    }
}

struct Login {
    /// The code root was given, until it is typed in: then `None`, and the
    /// secret is the signed-in browser's.
    code: Option<String>,
    change: Option<Change>,
    secret: String,
    expires: Instant,
    scope: Scope,
    control: Option<Control>,
    /// The login uid of whoever minted the code, for the record.
    approver: Option<u32>,
    /// Leave to register one security key, under this name or else the first
    /// free default, until then.
    enrol: Option<(Option<String>, Instant)>,
    /// Leave to delete recordings, for as long as the sign-in lasts.
    delete: bool,
}

impl Login {
    /// Signed in, not expired, and held by whoever presents `presented`.
    fn held(&self, presented: &[u8], now: Instant) -> bool {
        self.change.is_none()
            && self.code.is_none()
            && self.expires > now
            && matches_secret(&self.secret, presented)
    }
}

/// Leave to type into one terminal, for a while.
struct Control {
    until: Instant,
    terminal: [u8; 16],
    /// Sends so far: each must name this number, so none is taken twice.
    sends: u64,
}

/// What a session may type into now, for the page and for one send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controlling {
    /// The sign-in's record name.
    pub login: String,
    pub terminal: [u8; 16],
    pub approver: Option<u32>,
    pub sends: u64,
    pub left: Duration,
}

/// The bounded, in-memory login records for one loopback listener, by record name.
#[derive(Default)]
pub struct Logins {
    logins: HashMap<String, Login>,
    /// When each recent wrong code was typed.
    failed: Vec<Instant>,
}

impl Logins {
    /// Mint a code that signs one browser in with what `grant` gives: the
    /// code, dashed, and the sign-in's record name; or `None` while too many
    /// codes wait to be typed in.
    pub fn mint(
        &mut self,
        port: u16,
        grant: Grant,
        now: Instant,
    ) -> anyhow::Result<Option<(String, String)>> {
        self.logins.retain(|_, login| login.expires > now);
        // Only codes waiting count: who signed in cannot be crowded out by minting.
        let waiting = self
            .logins
            .values()
            .filter(|login| login.code.is_some())
            .count();
        if waiting >= MAX_LOGINS {
            return Ok(None);
        }
        let record = format!("{port}-{}", random_hex::<{ RECORD_HEX / 2 }>()?);
        let code: String = random::<CODE_CHARS>()?
            .iter()
            // 32 divides 256, so every character is as likely.
            .map(|byte| char::from(ALPHABET[usize::from(byte % 32)]))
            .collect();
        anyhow::ensure!(
            !self.logins.contains_key(&record)
                && !self
                    .logins
                    .values()
                    .any(|login| login.code.as_ref() == Some(&code)),
            "a new code matched one in use: try again"
        );
        let dashed = format!("{}-{}", &code[..4], &code[4..]);
        self.logins.insert(
            record.clone(),
            Login {
                code: Some(code),
                change: grant.change,
                secret: random_hex::<32>()?,
                expires: now + PENDING,
                scope: grant.scope,
                control: grant.control.map(|terminal| Control {
                    until: now + CONTROL,
                    terminal,
                    sends: 0,
                }),
                approver: grant.approver,
                enrol: Some((grant.enrol, now + ENROL)),
                delete: grant.delete && grant.scope == Scope::Manage,
            },
        );
        Ok(Some((dashed, record)))
    }

    /// Sign in with a code as typed: the session's secret, scope and approver,
    /// once. Every wrong code is told the same; past [`FAILURES`] a minute,
    /// none is taken until the minute is out.
    pub fn claim(
        &mut self,
        typed: &str,
        now: Instant,
    ) -> anyhow::Result<Option<(String, Scope, Option<u32>)>> {
        let Some(login) = self.pending(typed, None, now)? else {
            return Ok(None);
        };
        // Spent, and every leave runs from the sign-in, not from the minting.
        login.code = None;
        login.expires = now + SESSION;
        if let Some(control) = &mut login.control {
            control.until = now + CONTROL;
        }
        if let Some((_, until)) = &mut login.enrol {
            *until = now + ENROL;
        }
        Ok(Some((login.secret.clone(), login.scope, login.approver)))
    }

    /// An approval never opens a session, even if typed into the sign-in form.
    pub fn approve(
        &mut self,
        typed: &str,
        change: &Change,
        now: Instant,
    ) -> anyhow::Result<Option<String>> {
        let Some(login) = self.pending(typed, Some(change), now)? else {
            return Ok(None);
        };
        login.code = None;
        login.expires = now;
        Ok(Some(login.approver.map_or_else(
            || "root".into(),
            |uid| format!("Login UID {uid}"),
        )))
    }

    fn pending(
        &mut self,
        typed: &str,
        change: Option<&Change>,
        now: Instant,
    ) -> anyhow::Result<Option<&mut Login>> {
        self.failed.retain(|at| now.duration_since(*at) < MINUTE);
        anyhow::ensure!(
            self.failed.len() < FAILURES,
            "too many wrong codes: try again in a minute"
        );
        let typed = normal(typed);
        let Some(login) = self.logins.values_mut().find(|login| {
            login.expires > now
                && login.change.as_ref() == change
                && login
                    .code
                    .as_ref()
                    .is_some_and(|code| matches_secret(code, typed.as_bytes()))
        }) else {
            self.failed.push(now);
            return Ok(None);
        };
        Ok(Some(login))
    }

    /// The record name and approver of a session that may delete recordings now, if it may.
    pub fn deleting(&self, presented: &[u8], now: Instant) -> Option<(String, Option<u32>)> {
        self.logins.iter().find_map(|(record, login)| {
            (login.delete && login.held(presented, now)).then(|| (record.clone(), login.approver))
        })
    }

    /// The name a session may register a security key under now (`None`: the
    /// first free default), and the scope that key gets.
    pub fn enrolling(&self, presented: &[u8], now: Instant) -> Option<(Option<String>, Scope)> {
        self.logins.values().find_map(|login| {
            let (name, until) = login.enrol.as_ref()?;
            (*until > now && login.held(presented, now)).then(|| (name.clone(), login.scope))
        })
    }

    /// Use up a session's leave to register a key.
    pub fn take_enrol(
        &mut self,
        presented: &[u8],
        now: Instant,
    ) -> Option<(Option<String>, Scope)> {
        let leave = self.enrolling(presented, now)?;
        for login in self.logins.values_mut() {
            if matches_secret(&login.secret, presented) {
                login.enrol = None;
            }
        }
        Some(leave)
    }

    /// The terminal a session may type into now, if any.
    pub fn controlling(&self, presented: &[u8], now: Instant) -> Option<Controlling> {
        self.logins.iter().find_map(|(record, login)| {
            let control = login.control.as_ref()?;
            (control.until > now && login.held(presented, now)).then(|| Controlling {
                login: record.clone(),
                terminal: control.terminal,
                approver: login.approver,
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
        self.logins
            .get_mut(&controlling.login)?
            .control
            .as_mut()?
            .sends += 1;
        Some(controlling)
    }

    pub fn authorized(&self, presented: &[u8], now: Instant) -> Option<Scope> {
        self.logins
            .values()
            .find_map(|login| login.held(presented, now).then_some(login.scope))
    }

    pub fn end(&mut self, presented: &[u8]) {
        self.logins
            .retain(|_, login| !matches_secret(&login.secret, presented));
    }
}

/// A code as typed, read as Crockford reads it: in any case, dashes and
/// spaces ignored, O as 0 and I or L as 1.
fn normal(typed: &str) -> String {
    typed
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut data = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut data)?;
    Ok(data)
}

fn random_hex<const N: usize>() -> io::Result<String> {
    Ok(random::<N>()?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

fn matches_secret(secret: &str, presented: &[u8]) -> bool {
    secret.len() == presented.len()
        && presented
            .iter()
            .zip(secret.bytes())
            .fold(0, |diff, (&a, b)| diff | (a ^ b))
            == 0
}

const RUN: &str = "/run";
const PREFIX: &str = "ttx-dashboard-";

fn socket_dir(port: u16) -> PathBuf {
    Path::new(RUN).join(format!("{PREFIX}{port}"))
}

/// The socket the dashboard on `port` mints codes on.
pub fn code_socket(port: u16) -> PathBuf {
    socket_dir(port).join(SOCKET)
}

/// The private sign-in socket directory for one bound port.
pub struct SocketDir(PathBuf);

impl SocketDir {
    pub fn bind(port: u16) -> io::Result<(Self, UnixListener)> {
        let directory = socket_dir(port);
        // The caller holds the port. A managed runtime directory is a
        // writable mount under ProtectSystem=strict and cannot be replaced.
        if std::env::var_os("RUNTIME_DIRECTORY").as_deref() == Some(directory.as_os_str()) {
            let meta = fs::symlink_metadata(&directory)?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                return Err(io::Error::other(
                    "dashboard runtime directory is not private to root",
                ));
            }
            let _ = fs::remove_file(directory.join(SOCKET));
        } else {
            clear(&directory);
            DirBuilder::new().mode(0o700).create(&directory)?;
        }
        let owned = Self(directory);
        let socket = UnixListener::bind(owned.0.join(SOCKET))?;
        Ok((owned, socket))
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        clear(&self.0);
    }
}

/// Remove the socket and the directory, leaving anything else in place.
fn clear(directory: &Path) {
    let _ = fs::remove_file(directory.join(SOCKET));
    // What a dashboard from before `ttx dashboard code` left.
    let _ = fs::remove_file(directory.join("ttx"));
    let _ = fs::remove_file(directory.join("approve.sock"));
    let _ = fs::remove_dir(directory);
}

/// The port of the one dashboard whose socket directory is in `run`.
fn only_port(run: &Path) -> anyhow::Result<u16> {
    let mut ports: Vec<u16> = fs::read_dir(run)
        .with_context(|| format!("read {}", run.display()))?
        .flatten()
        .filter_map(|entry| {
            entry
                .file_name()
                .to_str()?
                .strip_prefix(PREFIX)?
                .parse()
                .ok()
        })
        .collect();
    ports.sort_unstable();
    match ports[..] {
        [port] => Ok(port),
        [] => anyhow::bail!("no dashboard is running here"),
        _ => anyhow::bail!(
            "dashboards run on ports {}: name one with --port",
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// A code a dashboard minted.
#[derive(Debug, PartialEq, Eq)]
pub struct Minted {
    /// The code, dashed.
    pub code: String,
    /// The name the sign-in goes on record under.
    pub record: String,
    /// Where the browser opens the dashboard.
    pub origin: String,
}

impl Minted {
    /// The address that signs a browser in with the code. The code rides in
    /// the fragment, which a browser sends to no server or proxy.
    pub fn url(&self) -> String {
        format!("{}/#code={}", self.origin, self.code)
    }
}

/// Have the dashboard on `port` (or the only one running) mint a code with
/// what `grant` gives, over its private socket: through sudo where this is not
/// root. Whoever runs this is the approver.
pub async fn mint(port: Option<u16>, grant: &Grant) -> anyhow::Result<Minted> {
    anyhow::ensure!(
        !grant.delete || grant.scope == Scope::Manage,
        "leave to delete is given with managing"
    );
    let port = match port {
        Some(port) => port,
        None => only_port(Path::new(RUN))?,
    };
    if crate::relay::wanted() {
        // No time limit while the user answers sudo; the relay asks root's socket alone.
        let mut relay = crate::relay::spawn(&crate::relay::Target::Dashboard(port))?;
        relay.ready().await?;
        return match ask(&mut relay.io, grant, port).await {
            Ok(minted) => Ok(minted),
            // Not an I/O error, which `main` would take for a closed stdout and hide.
            Err(error) => Err(match crate::relay::failure(&mut relay.sudo).await {
                Some(failed) => failed,
                None => anyhow::anyhow!("no code through sudo: {error:#}"),
            }),
        };
    }
    tokio::time::timeout(IO_LIMIT, async {
        let mut stream = connect(&code_socket(port)).await?;
        ask(&mut stream, grant, port).await
    })
    .await
    .context("the dashboard did not answer in time")?
}

/// Connect to a dashboard's socket, if root listens on it.
async fn connect(path: &Path) -> anyhow::Result<UnixStream> {
    let stream = match UnixStream::connect(path).await {
        Ok(stream) => stream,
        // A dashboard from before `ttx dashboard code` listens on another socket.
        Err(_) if path.with_file_name("approve.sock").exists() => {
            anyhow::bail!("this dashboard predates `ttx dashboard code`: restart it")
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("connect to the dashboard at {}", path.display()));
        }
    };
    anyhow::ensure!(
        stream.peer_cred()?.uid() == 0,
        "the dashboard's socket is not root's"
    );
    Ok(stream)
}

/// The first byte of a mint's answer: what follows is the dashed code and the record name's hex.
const MINTED: u8 = 1;
/// The first byte of a mint's answer while too many codes wait to be typed in.
const CROWDED: u8 = 0;
/// The first byte of a mint's answer when no code could be made.
const FAILED: u8 = 2;

/// The most of a dashboard's origin read from its answer: a host name is at most 253 bytes.
const ORIGIN_MAX: u64 = 512;

/// One mint request: a letter, then the terminal's id if its letter is a
/// capital, then the length of a key's name and the name (none: the default).
async fn ask(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    grant: &Grant,
    port: u16,
) -> anyhow::Result<Minted> {
    let (mut request, name) = if let Some(change) = &grant.change {
        let byte = ACTIONS
            .iter()
            .find(|(_, action)| *action == change.action)
            .expect("every action has a byte")
            .0;
        (vec![byte], change.name.as_str())
    } else {
        let mut request = vec![letter(grant.scope, grant.control.is_some(), grant.delete)];
        request.extend(grant.control.iter().flatten());
        (request, grant.enrol.as_deref().unwrap_or_default())
    };
    request.push(u8::try_from(name.len()).context("the name is too long")?);
    request.extend(name.as_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 1 + CODE_CHARS + 1 + RECORD_HEX];
    stream
        .read_exact(&mut reply[..1])
        .await
        .context("the dashboard did not answer")?;
    match reply[0] {
        MINTED => {}
        CROWDED => anyhow::bail!(
            "the dashboard minted no code: {MAX_LOGINS} wait to be typed in; try again within 5 minutes"
        ),
        _ => anyhow::bail!("the dashboard could not mint a code: see its log, and try again"),
    }
    stream.read_exact(&mut reply[1..]).await?;
    let (code, nonce) = std::str::from_utf8(&reply[1..])
        .context("the dashboard's answer is not text")?
        .split_at(CODE_CHARS + 1);
    // The rest, to the end, is the dashboard's origin.
    let mut sent = Vec::new();
    (&mut *stream)
        .take(ORIGIN_MAX)
        .read_to_end(&mut sent)
        .await?;
    Ok(Minted {
        code: code.to_owned(),
        record: format!("{port}-{nonce}"),
        origin: origin(&sent, port)?,
    })
}

/// The origin a dashboard sent with its code; a dashboard from before it did
/// is on loopback.
fn origin(sent: &[u8], port: u16) -> anyhow::Result<String> {
    if sent.is_empty() {
        return Ok(format!("http://127.0.0.1:{port}"));
    }
    // It goes into a page that opens it: a web address in characters that
    // need no escaping there, and no option or path.
    std::str::from_utf8(sent)
        .ok()
        .filter(|origin| {
            (origin.starts_with("http://") || origin.starts_with("https://"))
                && origin
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b":/.-[]".contains(&b))
        })
        .map(str::to_owned)
        .context("the dashboard's origin is not a web address")
}

// `r` monitors, `w` manages, `d` manages and may delete. A capital letter says a
// terminal's id follows.
const LETTERS: [(u8, Scope, bool); 3] = [
    (b'r', Scope::Monitor, false),
    (b'w', Scope::Manage, false),
    (b'd', Scope::Manage, true),
];

/// The first byte of a mint request: its scope, and whether a terminal and leave to
/// delete come with it. Leave to delete is only given with managing.
fn letter(scope: Scope, control: bool, delete: bool) -> u8 {
    let delete = delete && scope == Scope::Manage;
    let (letter, ..) = LETTERS
        .iter()
        .find(|row| (row.1, row.2) == (scope, delete))
        .expect("every scope and leave has a letter");
    if control {
        letter.to_ascii_uppercase()
    } else {
        *letter
    }
}

/// What [`letter`] put in a request's first byte, for any byte it can make.
fn read_letter(byte: u8) -> Option<(Scope, bool, bool)> {
    let (_, scope, delete) = LETTERS
        .iter()
        .find(|row| row.0 == byte.to_ascii_lowercase())?;
    Some((*scope, byte.is_ascii_uppercase(), *delete))
}

// Action bytes have no sign-in meaning, including on older dashboards.
const ACTIONS: [(u8, Action); 4] = [
    (b'1', Action::Monitor),
    (b'2', Action::Manage),
    (b'3', Action::Delete),
    (b'4', Action::Revoke),
];

/// Accept bounded mint requests from local root credentials only.
/// Each code is answered with the dashboard's `origin`, for the browser to open.
pub async fn serve(
    listener: UnixListener,
    port: u16,
    origin: String,
    logins: std::sync::Arc<std::sync::Mutex<Logins>>,
    store: Option<Store>,
) {
    while let Ok((mut stream, _)) = listener.accept().await {
        if stream.peer_cred().ok().map(|cred| cred.uid()) != Some(0) {
            continue;
        }
        let _ = tokio::time::timeout(
            IO_LIMIT,
            answer(&mut stream, port, &origin, &logins, store.as_ref()),
        )
        .await;
    }
}

/// Mint a code for one request [`ask`] made.
async fn answer(
    stream: &mut UnixStream,
    port: u16,
    origin: &str,
    logins: &std::sync::Mutex<Logins>,
    store: Option<&Store>,
) -> io::Result<()> {
    let mut first = [0];
    stream.read_exact(&mut first).await?;
    let action = ACTIONS
        .iter()
        .find(|(byte, _)| *byte == first[0])
        .map(|(_, action)| *action);
    let Some((scope, control, delete)) =
        read_letter(first[0]).or_else(|| action.map(|_| (Scope::Monitor, false, false)))
    else {
        return Ok(());
    };
    // Who minted the code: the user who logged in, whatever they became since.
    let approver = stream
        .peer_cred()
        .ok()
        .and_then(|cred| cred.pid())
        .and_then(|pid| fs::read_to_string(format!("/proc/{pid}/loginuid")).ok())
        .and_then(|uid| uid.trim().parse::<u32>().ok())
        .filter(|uid| *uid != u32::MAX);
    let control = if control {
        let mut terminal = [0; 16];
        stream.read_exact(&mut terminal).await?;
        Some(terminal)
    } else {
        None
    };
    let mut length = [0];
    stream.read_exact(&mut length).await?;
    let mut name = vec![0; usize::from(length[0])];
    stream.read_exact(&mut name).await?;
    let mut enrol = match String::from_utf8(name) {
        Ok(name) if name.is_empty() => None,
        Ok(name) if super::passkey::named(&name) => Some(name),
        _ => return Ok(()),
    };
    let change = if let Some(action) = action {
        let Some((key, version)) = store.and_then(|store| store.key(enrol.as_deref()?).ok()) else {
            return stream.write_all(&[FAILED]).await;
        };
        enrol = None;
        Some(Change {
            action,
            version,
            name: key.name,
        })
    } else {
        None
    };
    let grant = Grant {
        change,
        scope,
        delete,
        control,
        approver,
        enrol,
    };
    let minted = match logins.lock() {
        Ok(mut logins) => logins.mint(port, grant, Instant::now()),
        Err(_) => Err(anyhow::anyhow!("the dashboard's sign-ins are poisoned")),
    };
    let reply = match minted {
        Ok(Some((code, record))) => {
            let mut reply = vec![MINTED];
            reply.extend(code.bytes());
            reply.extend(record[record.len() - RECORD_HEX..].bytes());
            reply.extend(origin.bytes());
            reply
        }
        Ok(None) => vec![CROWDED],
        Err(error) => {
            eprintln!("ttx: no dashboard code: {error:#}");
            vec![FAILED]
        }
    };
    stream.write_all(&reply).await
}

#[cfg(test)]
impl Logins {
    /// A browser signed in by a code minted by login uid 1000 with what `grant`
    /// gives: its record name and secret.
    pub fn signed_in(&mut self, grant: Grant, now: Instant) -> (String, String) {
        let grant = Grant {
            approver: Some(1000),
            ..grant
        };
        let (code, record) = self.mint(3000, grant, now).unwrap().unwrap();
        let (secret, ..) = self.claim(&code, now).unwrap().unwrap();
        (record, secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mint_letter_reads_back_as_it_was_written() {
        for scope in [Scope::Monitor, Scope::Manage] {
            for (control, delete) in [(false, false), (true, false), (false, true), (true, true)] {
                let delete_given = delete && scope == Scope::Manage;
                assert_eq!(
                    read_letter(letter(scope, control, delete)),
                    Some((scope, control, delete_given))
                );
            }
        }
        assert_eq!(read_letter(b'x'), None);
    }

    #[test]
    fn a_code_is_eight_unambiguous_characters_typed_in_any_case_with_or_without_its_dash() {
        let now = Instant::now();
        let mut logins = Logins::default();
        for _ in 0..20 {
            let (code, record) = logins.mint(3000, Grant::default(), now).unwrap().unwrap();
            let (left, right) = code.split_once('-').expect("dashed");
            assert_eq!((left.len(), right.len()), (4, 4), "{code}");
            assert!(
                code.bytes()
                    .filter(|b| *b != b'-')
                    .all(|b| ALPHABET.contains(&b) && !b"ILOU".contains(&b)),
                "{code}"
            );
            assert!(record.starts_with("3000-") && record.len() == 5 + RECORD_HEX);
        }
        assert_eq!(normal(" ab1o-iL 9z\t"), "AB10119Z");
        let (code, _) = logins.mint(3000, Grant::default(), now).unwrap().unwrap();
        let typed = format!(" {} ", code.to_lowercase().replace('-', " "));
        assert!(logins.claim(&typed, now).unwrap().is_some());
    }

    #[test]
    fn a_code_signs_in_once_within_five_minutes_with_what_root_gave() {
        let now = Instant::now();
        let mut logins = Logins::default();
        let grant = Grant {
            scope: Scope::Manage,
            delete: true,
            control: Some([7; 16]),
            approver: Some(1000),
            enrol: Some("yubikey".into()),
            change: None,
        };
        let (code, record) = logins.mint(3000, grant, now).unwrap().unwrap();
        // Nobody holds the session before the code is typed in.
        assert_eq!(logins.authorized(b"", now), None);
        let later = now + Duration::from_secs(60);
        let (secret, scope, approver) = logins.claim(&code, later).unwrap().unwrap();
        assert_eq!((scope, approver), (Scope::Manage, Some(1000)));
        let secret = secret.as_bytes();
        assert_eq!(logins.authorized(secret, later), Some(Scope::Manage));
        assert_eq!(
            logins.deleting(secret, later),
            Some((record.clone(), Some(1000)))
        );
        // Leave to type and to register a key runs from the sign-in.
        let leave = logins.controlling(secret, later).expect("leave");
        assert_eq!((leave.terminal, leave.left), ([7; 16], CONTROL));
        assert_eq!(leave.login, record);
        assert_eq!(
            logins.enrolling(secret, later + ENROL - Duration::from_secs(1)),
            Some((Some("yubikey".into()), Scope::Manage))
        );
        // Spent: the same code again is a wrong one.
        assert_eq!(logins.claim(&code, later).unwrap(), None);

        // A code nobody typed in for five minutes signs nobody in.
        let (stale, _) = logins.mint(3000, Grant::default(), now).unwrap().unwrap();
        assert_eq!(logins.claim(&stale, now + PENDING).unwrap(), None);

        // Monitoring is the default, and leave to delete comes only with managing.
        let (_, reader) = logins.signed_in(
            Grant {
                delete: true,
                ..Grant::default()
            },
            now,
        );
        assert_eq!(logins.deleting(reader.as_bytes(), now), None);
    }

    #[test]
    fn five_wrong_codes_in_a_minute_stop_every_code_until_it_is_out() {
        let now = Instant::now();
        let mut logins = Logins::default();
        let (code, _) = logins.mint(3000, Grant::default(), now).unwrap().unwrap();
        for _ in 0..FAILURES {
            assert_eq!(logins.claim("0000-0000", now).unwrap(), None);
        }
        assert!(logins.claim(&code, now).is_err());
        assert!(logins.claim(&code, now + MINUTE / 2).is_err());
        assert!(logins.claim(&code, now + MINUTE).unwrap().is_some());
    }

    #[test]
    fn leave_to_type_is_for_one_terminal_a_quarter_hour_and_each_send_once() {
        let now = Instant::now();
        let mut logins = Logins::default();
        // Managing retention is not leave to type, and leave is only what the code named.
        let (_, reading) = logins.signed_in(
            Grant {
                scope: Scope::Manage,
                ..Grant::default()
            },
            now,
        );
        let (typist, typing) = logins.signed_in(
            Grant {
                control: Some([7; 16]),
                ..Grant::default()
            },
            now,
        );
        assert_eq!(logins.controlling(reading.as_bytes(), now), None);
        let leave = logins.controlling(typing.as_bytes(), now).expect("leave");
        assert_eq!(
            (leave.terminal, leave.approver, leave.sends),
            ([7; 16], Some(1000), 0)
        );
        assert_eq!(leave.login, typist);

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

        // Leave ends with the sign-in.
        let (_, leaving) = logins.signed_in(
            Grant {
                control: Some([8; 16]),
                ..Grant::default()
            },
            now,
        );
        logins.end(leaving.as_bytes());
        assert_eq!(logins.controlling(leaving.as_bytes(), now), None);

        // Leave to register a key is for one key, under the name the code gave, for a while.
        let (_, enrolling) = logins.signed_in(
            Grant {
                scope: Scope::Manage,
                enrol: Some("yubikey".into()),
                ..Grant::default()
            },
            now,
        );
        assert_eq!(
            logins.enrolling(typing.as_bytes(), now),
            Some((None, Scope::Monitor))
        );
        assert_eq!(logins.enrolling(enrolling.as_bytes(), now + ENROL), None);
        let leave = Some((Some("yubikey".to_owned()), Scope::Manage));
        assert_eq!(logins.take_enrol(enrolling.as_bytes(), now), leave);
        assert_eq!(logins.take_enrol(enrolling.as_bytes(), now), None);

        // Leave to delete is only what the code said, for this sign-in, and ends with it.
        assert_eq!(logins.deleting(enrolling.as_bytes(), now), None);
        let (fifth, deleting) = logins.signed_in(
            Grant {
                scope: Scope::Manage,
                delete: true,
                ..Grant::default()
            },
            now,
        );
        assert_eq!(
            logins.deleting(deleting.as_bytes(), now),
            Some((fifth.clone(), Some(1000)))
        );
        assert_eq!(logins.deleting(deleting.as_bytes(), now + SESSION), None);
        logins.end(deleting.as_bytes());
        assert_eq!(logins.deleting(deleting.as_bytes(), now), None);

        // Codes waiting to be typed in cannot crowd out those who signed in.
        for _ in 0..MAX_LOGINS {
            logins.mint(3000, Grant::default(), now).unwrap().unwrap();
        }
        assert_eq!(logins.mint(3000, Grant::default(), now).unwrap(), None);
        assert_eq!(
            logins.authorized(typing.as_bytes(), now),
            Some(Scope::Monitor)
        );

        // It lapses on its own, and the session reads on.
        let later = now + CONTROL;
        assert_eq!(logins.controlling(typing.as_bytes(), later), None);
        assert!(logins.take_send(typing.as_bytes(), 1, later).is_none());
        assert_eq!(
            logins.authorized(typing.as_bytes(), later),
            Some(Scope::Monitor)
        );
        assert_eq!(logins.authorized(typing.as_bytes(), now + SESSION), None);
    }

    #[tokio::test]
    async fn approval_socket_binds_the_stored_key_and_action_and_never_grants_a_session() {
        let kept = tempfile::tempdir().unwrap();
        let store = Store::open(kept.path(), "ttx.example.net").unwrap();
        let key = super::super::passkey::Passkey {
            name: "laptop".into(),
            id: vec![1],
            key: vec![2; 65],
            scope: Scope::Monitor,
            delete: false,
            created: 1,
        };
        store.enrol(&key).unwrap();
        let logins = std::sync::Mutex::new(Logins::default());
        for (_, action) in ACTIONS {
            let grant = Grant {
                change: Some(Change {
                    name: key.name.clone(),
                    action,
                    version: String::new(),
                }),
                ..Default::default()
            };
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let (asked, answered) = tokio::join!(ask(&mut client, &grant, 3000), async {
                let reply = answer(
                    &mut server,
                    3000,
                    "https://ttx.example.net",
                    &logins,
                    Some(&store),
                )
                .await;
                drop(server);
                reply
            });
            answered.unwrap();
            let code = asked.unwrap().code;
            let now = Instant::now();
            let mut logins = logins.lock().unwrap();
            assert!(logins.claim(&code, now).unwrap().is_none());
            let change = Change {
                name: key.name.clone(),
                action,
                version: store.key(&key.name).unwrap().1,
            };
            assert!(logins.approve(&code, &change, now).unwrap().is_some());
            assert!(
                logins
                    .logins
                    .values()
                    .all(|entry| !entry.held(entry.secret.as_bytes(), now))
            );
        }
    }

    #[tokio::test]
    async fn a_mint_request_carries_its_scope_terminal_and_key_name() {
        let logins = std::sync::Mutex::new(Logins::default());
        let grant = Grant {
            scope: Scope::Manage,
            delete: true,
            control: Some([7; 16]),
            approver: None,
            enrol: Some("yubikey".into()),
            change: None,
        };
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let (asked, answered) = tokio::join!(ask(&mut client, &grant, 3000), async {
            let answered =
                answer(&mut server, 3000, "https://ttx.example.net", &logins, None).await;
            drop(server);
            answered
        });
        answered.unwrap();
        let minted = asked.unwrap();
        assert_eq!(minted.origin, "https://ttx.example.net");
        let nonce = minted.record.strip_prefix("3000-").unwrap();
        assert_eq!(nonce.len(), RECORD_HEX);
        let now = Instant::now();
        let mut logins = logins.into_inner().unwrap();
        let (secret, scope, _) = logins.claim(&minted.code, now).unwrap().unwrap();
        assert_eq!(scope, Scope::Manage);
        let secret = secret.as_bytes();
        assert_eq!(
            logins.controlling(secret, now).map(|leave| leave.login),
            Some(format!("3000-{nonce}"))
        );
        assert!(logins.deleting(secret, now).is_some());
        assert_eq!(
            logins.enrolling(secret, now),
            Some((Some("yubikey".into()), Scope::Manage))
        );

        // A name a key may not have mints nothing.
        let bad = Grant {
            enrol: Some("Bad Name".into()),
            ..Grant::default()
        };
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let (asked, _) = tokio::join!(ask(&mut client, &bad, 3000), async {
            let answered = answer(&mut server, 3000, "", &std::sync::Mutex::default(), None).await;
            drop(server);
            answered
        },);
        assert!(asked.is_err());

        // Root is told when too many codes wait, apart from a code that could not be made.
        let crowded = std::sync::Mutex::new(Logins::default());
        for _ in 0..MAX_LOGINS {
            let grant = Grant::default();
            crowded
                .lock()
                .unwrap()
                .mint(3000, grant, Instant::now())
                .unwrap()
                .unwrap();
        }
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let (asked, _) = tokio::join!(
            ask(&mut client, &grant, 3000),
            answer(&mut server, 3000, "", &crowded, None),
        );
        let refused = asked.unwrap_err().to_string();
        assert!(refused.contains("wait to be typed in"), "{refused}");
    }

    #[tokio::test]
    async fn a_dashboard_from_before_codes_is_named_as_such() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("approve.sock"), "").unwrap();
        let refused = connect(&directory.path().join(SOCKET)).await.unwrap_err();
        assert!(refused.to_string().contains("restart it"), "{refused}");
    }

    #[tokio::test]
    async fn only_root_mints_and_only_roots_socket_is_asked() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SOCKET);
        let listener = UnixListener::bind(&path).unwrap();
        // A socket that is not root's is not asked for a code.
        let refused = connect(&path).await.unwrap_err();
        assert!(refused.to_string().contains("not root's"), "{refused}");
        let logins = std::sync::Arc::new(std::sync::Mutex::new(Logins::default()));
        let server = tokio::spawn(serve(
            listener,
            3000,
            String::new(),
            std::sync::Arc::clone(&logins),
            None,
        ));
        // A caller that is not root is dropped unanswered, and nothing is minted.
        let mut stream = UnixStream::connect(&path).await.unwrap();
        // The write may already find the socket closed.
        let _ = stream.write_all(b"r\0").await;
        assert!(!matches!(stream.read(&mut [0]).await, Ok(1)));
        assert!(logins.lock().unwrap().logins.is_empty());
        server.abort();
    }

    #[test]
    fn the_browser_opens_the_dashboard_s_origin_with_the_code_in_the_fragment() {
        let minted = |sent: &[u8]| Minted {
            code: "ABCD-EFGH".into(),
            record: "3000-0123456789ab".into(),
            origin: origin(sent, 3000).unwrap(),
        };
        assert_eq!(
            minted(b"https://ttx.example.net").url(),
            "https://ttx.example.net/#code=ABCD-EFGH"
        );
        assert_eq!(
            minted(b"http://127.0.0.1:3000").url(),
            "http://127.0.0.1:3000/#code=ABCD-EFGH"
        );
        // A dashboard from before origins were sent is on loopback.
        assert_eq!(minted(b"").url(), "http://127.0.0.1:3000/#code=ABCD-EFGH");
        for sent in [
            &b"--help"[..],
            b"/etc/passwd",
            b"file:///etc/passwd",
            b"https://a b",
            b"https://\xff",
            b"https://a\"><script>",
            b"https://a'b",
            b"https://a&b",
        ] {
            assert!(origin(sent, 3000).is_err(), "{sent:?}");
        }
    }

    #[test]
    fn without_a_port_the_only_dashboard_running_is_asked() {
        let run = tempfile::tempdir().unwrap();
        assert!(only_port(run.path()).is_err());
        fs::create_dir(run.path().join("ttx-dashboard-18792")).unwrap();
        fs::create_dir(run.path().join("ttx-other-1")).unwrap();
        assert_eq!(only_port(run.path()).unwrap(), 18792);
        fs::create_dir(run.path().join("ttx-dashboard-3000")).unwrap();
        let many = only_port(run.path()).unwrap_err().to_string();
        assert!(many.contains("3000, 18792"), "{many}");
    }
}
