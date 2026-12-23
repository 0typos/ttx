//! Loopback operator dashboard. The daemon retains authority over Unix credentials.

mod access;
mod health;
mod history;
mod login;
mod passkey;

pub use login::code_socket;

use std::future::IntoFuture;
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use std::collections::HashMap;

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tonic::transport::Channel;
use ttx_api::v1::ttxd_client::TtxdClient;
use ttx_api::v1::{
    DeleteRecordingRequest, GetStorageRequest, ListRunsRequest, ListStoreCommandsRequest,
    ListTerminalsRequest, PruneRecordingsRequest, ResetStoreRequest, SendInputRequest,
    SetLabelRequest, SetLevelRequest, SetRetentionRequest, StoreCommand, WatchCommandsRequest,
    WatchObservedLiveRequest, prune_event,
};
use ttx_id::Id;

type Reply = Result<Json<Value>, (StatusCode, String)>;

struct Dashboard {
    /// The loopback port, which sign-ins are recorded under.
    port: u16,
    host: String,
    origin: String,
    logins: Arc<Mutex<login::Logins>>,
    /// Security keys and the sessions kept on disk, where the dashboard has
    /// one public origin for them to belong to.
    keys: Option<(passkey::Verifier, passkey::Store)>,
    requests: tokio::sync::Semaphore,
    command_epoch: AtomicU64,
    sockets: Arc<tokio::sync::Semaphore>,
    lives: Arc<tokio::sync::Semaphore>,
    replays: Arc<tokio::sync::Semaphore>,
}

/// `ttx dashboard code`'s arguments.
#[derive(clap::Args, Debug)]
pub struct CodeArgs {
    /// The dashboard's port (default: the only one running).
    #[arg(long)]
    pub port: Option<u16>,
    /// Allow retention changes too.
    #[arg(long)]
    pub manage_retention: bool,
    /// Allow deleting recordings too (and managing).
    #[arg(long)]
    pub delete: bool,
    /// Allow typing into this terminal for 15 minutes.
    #[arg(long, value_name = "ptsN | TERMINAL ID")]
    pub control: Option<String>,
    /// The name a passkey the browser registers in its first 5 minutes gets
    /// (default: the first free of passkey, passkey-2, ...).
    #[arg(long, value_name = "KEY-NAME")]
    pub enroll: Option<String>,
    /// Approve a change to this passkey in Access. This code cannot sign in.
    #[arg(long, requires="set_access", conflicts_with_all=["enroll","manage_retention","control","delete","qr"])]
    pub passkey: Option<String>,
    /// New access for --passkey. Delete includes managing. Revoke removes the key.
    #[arg(long, requires = "passkey")]
    pub set_access: Option<passkey::Action>,
    /// Print the code and the address, without opening a browser.
    #[arg(long)]
    pub no_open: bool,
    /// Also print the address as a QR code, for a phone (a dashboard with --origin).
    #[arg(long)]
    pub qr: bool,
}

/// `ttx dashboard sessions | revoke <id | all> | passkeys [remove NAME]`:
/// list and end what is kept on disk, for every origin a dashboard has served.
#[derive(clap::Subcommand, Debug)]
pub enum Kept {
    /// Root: the sign-in sessions kept on disk.
    Sessions,
    /// Root: end a kept session, or all of them.
    Revoke {
        /// The session id, or `all`.
        id: String,
    },
    /// Root: the security keys registered, or remove one.
    Passkeys {
        /// What to do with them; none lists them.
        #[command(subcommand)]
        action: Option<Passkeys>,
    },
}

/// `ttx dashboard passkeys`'s one action.
#[derive(clap::Subcommand, Debug)]
pub enum Passkeys {
    /// Remove a security key, and end the sessions it began.
    Remove {
        /// The key's name.
        name: String,
    },
}

/// `ttx dashboard serve`'s arguments, also the old bare `ttx dashboard` form's.
#[derive(clap::Args, Debug)]
pub struct ServeArgs {
    /// A fixed loopback port (default: any free one).
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// The public origin a reverse proxy serves it under: https:// and a lowercase host name.
    #[arg(long, value_name = "https://NAME", value_parser = public_origin, requires = "port")]
    pub origin: Option<String>,
    /// Take security keys a password manager syncs between devices (Bitwarden, iCloud,
    /// Google) as well: whoever can open that vault can then sign in.
    #[arg(long, requires = "origin")]
    pub allow_synced_keys: bool,
}

/// An origin only TLS may carry the session capability beyond this host on.
fn public_origin(value: &str) -> Result<String, String> {
    value
        .strip_prefix("https://")
        .is_some_and(|name| {
            // Browsers send the name lowercase and without the default port.
            !name.is_empty()
                && !name.ends_with('.')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
        })
        .then(|| value.to_owned())
        .ok_or_else(|| "an origin is https:// and a lowercase host name, without a port".to_owned())
}

/// `ttx dashboard code`: have a running dashboard mint a one-time sign-in
/// code through its root-only local socket (through sudo, for a user), print
/// it, and open the user's browser signed in with it.
pub fn code(args: CodeArgs) -> anyhow::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let root = unsafe { libc::geteuid() } == 0;
    anyhow::ensure!(
        root || crate::relay::wanted(),
        "usage: sudo ttx dashboard code [--port PORT] [--manage-retention] [--delete] [--control <ptsN | terminal id>] [--enroll KEY-NAME] [--qr]"
    );
    // Leave to delete recordings, for this sign-in: it manages too.
    let (scope, delete) = match (args.manage_retention, args.delete) {
        (_, true) => (login::Scope::Manage, true),
        (true, false) => (login::Scope::Manage, false),
        (false, false) => (login::Scope::Monitor, false),
    };
    // Leave to type is for one terminal, named here by whoever mints the code.
    let control = match &args.control {
        Some(terminal) => {
            let id = crate::client::terminal_id(terminal)?;
            Some((
                terminal,
                <[u8; 16]>::try_from(id).map_err(|_| anyhow::anyhow!("invalid terminal id"))?,
            ))
        }
        None => None,
    };
    // The name of the one security key the browser may register, which then signs in with this scope.
    let enrol = args.enroll;
    if let Some(name) = enrol.as_ref().or(args.passkey.as_ref()) {
        anyhow::ensure!(
            passkey::named(name),
            "a key's name is 1 to 32 lowercase letters, digits and hyphens"
        );
    }
    let minted = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(login::mint(
            args.port,
            &login::Grant {
                scope,
                delete,
                control: control.map(|(_, id)| id),
                approver: None,
                enrol: enrol.clone(),
                change: args
                    .passkey
                    .clone()
                    .zip(args.set_access)
                    .map(|(name, action)| passkey::Change {
                        name,
                        action,
                        version: String::new(),
                    }),
            },
        ))?;
    // Refused before the code is shown: it then goes unused, and expires.
    anyhow::ensure!(
        !args.qr || minted.origin.starts_with("https://"),
        "--qr is for a phone, which cannot reach a dashboard on {}: serve it with --origin",
        minted.origin
    );
    println!("{}", minted.code);
    if let (Some(name), Some(action)) = (args.passkey, args.set_access) {
        println!(
            "Approve {action:?} for passkey {name} at {} in Access within 5 minutes. This ends its sign-ins.",
            minted.origin
        );
        return Ok(());
    }
    println!(
        "Type it into the dashboard within 5 minutes; it signs in once, as {}, for {}{}.",
        minted.record,
        if delete {
            "monitoring, managing (retention, what is recorded, typing allowed, extending issuers) and deleting recordings"
        } else if scope == login::Scope::Manage {
            "monitoring and managing (retention, what is recorded, typing allowed, extending issuers)"
        } else {
            "read-only monitoring"
        },
        control.map_or_else(String::new, |(terminal, _)| format!(
            ", and for 15 minutes to type into {terminal}"
        ))
    );
    println!(
        "Under --origin it may also register one passkey with that scope in its first 5 minutes, named {}.",
        enrol
            .as_deref()
            .unwrap_or("passkey (or the first free passkey-2, passkey-3, ...)")
    );
    let url = minted.url();
    println!("{url}");
    if args.qr {
        let qr = qrcode::QrCode::new(url.as_bytes())?;
        print!(
            "{}",
            qr.render::<qrcode::render::unicode::Dense1x2>().build()
        );
        println!();
    }
    if root {
        // Root's browser is not the user's.
        println!("Run `ttx dashboard code` without sudo to have your browser open it.");
    } else if !args.no_open {
        open(&url);
    }
    Ok(())
}

/// Open `url` in the user's browser without waiting, where there is a display;
/// it is printed either way. The code is in no command line, where any local
/// user could read it and sign in first: the browser is given a page that
/// only this user can read, which sends it on.
fn open(url: &str) {
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return;
    }
    // Under $HOME: a browser in a snap or flatpak cannot read $XDG_RUNTIME_DIR.
    let directory = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .filter(|cache| cache.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| std::path::Path::new(&home).join(".cache")))
        .map(|cache| cache.join("ttx"));
    let page = match directory {
        Some(directory) => redirect_page(&directory, url),
        None => Err(std::io::Error::other(
            "neither XDG_CACHE_HOME nor HOME is set",
        )),
    };
    let opened = page.and_then(|page| {
        let opened = std::process::Command::new("xdg-open")
            .arg(&page)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match opened {
            Ok(_) => remove_later(&page),
            Err(_) => {
                let _ = std::fs::remove_file(&page);
            }
        }
        opened
    });
    if let Err(error) = opened {
        eprintln!("ttx: no browser opened ({error}): open the address above");
    }
}

/// Write a page, readable by this user alone, that sends a browser on to `url`
/// without leaving itself in its history; pages older than a minute go first.
fn redirect_page(directory: &std::path::Path, url: &str) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    // Written into the page as it is: characters that need no escaping there.
    if !url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":/.-[]#=".contains(&b))
    {
        return Err(std::io::Error::other("the address is not plain"));
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    // One made before keeps its mode: make it this user's alone.
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    for entry in std::fs::read_dir(directory)?.flatten() {
        let stale = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > Duration::from_secs(60)));
        if stale && entry.file_name().to_string_lossy().starts_with("code-") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let path = directory.join(format!(
        "code-{}-{}.html",
        std::process::id(),
        crate::now_unix_ns()
    ));
    let mut page = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    write!(
        page,
        "<!doctype html>\n<meta charset=\"utf-8\">\n<meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta http-equiv=\"refresh\" content=\"0; url={url}\">\n<title>ttx dashboard</title>\n\
         <script>location.replace(\"{url}\")</script>\n"
    )?;
    Ok(path)
}

/// Remove `page` once a browser has had time to read it, without holding up
/// this process's exit; a page left behind goes at the next run.
fn remove_later(page: &std::path::Path) {
    use std::os::unix::process::CommandExt;
    let _ = std::process::Command::new("sh")
        .args(["-c", "sleep 30 && rm -f -- \"$1\"", "ttx"])
        .arg(page)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // Out of the terminal's process group: Ctrl-C there leaves it be.
        .process_group(0)
        .spawn();
}

/// `ttx dashboard sessions | revoke <id | all> | passkeys [remove NAME]`:
/// list and end what is kept on disk, for every origin a dashboard has served.
pub fn kept(kept: Kept) -> anyhow::Result<()> {
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "usage: sudo ttx dashboard sessions | revoke <id | all> | passkeys [remove NAME]"
    );
    let stores = passkey::Store::all(std::path::Path::new(passkey::STATE))?;
    let ago = |then: u64| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        match now.saturating_sub(then) {
            secs if secs < 120 => format!("{secs} s ago"),
            secs if secs < 7200 => format!("{} min ago", secs / 60),
            secs => format!("{} h ago", secs / 3600),
        }
    };
    match kept {
        Kept::Sessions => {
            for (host, store) in &stores {
                for session in store.sessions_now() {
                    println!(
                        "{host}  {}  {:<14}  used {:<10}  begun {:<10}  {}",
                        session.id,
                        passkey::may(session.scope, session.delete),
                        ago(session.last_seen),
                        ago(session.created),
                        session.how
                    );
                }
            }
        }
        Kept::Revoke { id } => {
            let ended: usize = stores.iter().map(|(_, store)| store.revoke(&id)).sum();
            anyhow::ensure!(ended > 0 || id == "all", "no session {id}");
            println!("ended {ended} sessions");
        }
        Kept::Passkeys { action: None } => {
            for (host, store) in &stores {
                for key in store.list() {
                    println!(
                        "{host}  {:<32}  {:<14}  registered {}",
                        key.name,
                        passkey::may(key.scope, key.delete),
                        ago(key.created)
                    );
                }
            }
        }
        Kept::Passkeys {
            action: Some(Passkeys::Remove { name }),
        } => {
            anyhow::ensure!(passkey::named(&name), "invalid passkey name");
            let mut removed = 0;
            let mut failures = Vec::new();
            for (host, store) in &stores {
                match store.remove(&name) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                    Err(e) => failures.push(format!("{host}: {e}")),
                }
            }
            anyhow::ensure!(
                failures.is_empty(),
                "removed {name} on {removed} hosts. Check remaining hosts: {}",
                failures.join(", ")
            );
            anyhow::ensure!(removed > 0, "no security key {name}");
            println!("removed {name}, and ended the sessions it began");
        }
    }
    Ok(())
}

/// The fixed port and the public origin a reverse proxy serves the dashboard under.
fn listen(args: ServeArgs) -> anyhow::Result<(u16, Option<String>)> {
    // The proxy needs a port it can be told in advance.
    anyhow::ensure!(
        args.origin.is_none() || args.port != 0,
        "--origin needs a fixed --port"
    );
    Ok((args.port, args.origin))
}

/// `ttx dashboard serve`: start the loopback dashboard.
pub fn run(args: ServeArgs) -> anyhow::Result<()> {
    let synced = args.allow_synced_keys;
    let (port, public) = listen(args)?;
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "usage: sudo ttx dashboard serve"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
        let address = listener.local_addr()?;
        // Behind a proxy the browser names the public origin, and only that one is served.
        let origin = public.unwrap_or_else(|| format!("http://{address}"));
        let host = origin
            .split_once("://")
            .map_or("", |(_, host)| host)
            .to_owned();
        let port = address.port();
        let (_directory, codes) = login::SocketDir::bind(port)?;
        let logins = Arc::new(Mutex::new(login::Logins::default()));
        eprintln!("Open {origin}");
        // A security key signs in to one origin, and a session kept on disk
        // belongs to one: a dashboard on a loopback port of the day has neither.
        let keys = passkey::Verifier::new(&origin, synced).and_then(|site| {
            match passkey::Store::open(std::path::Path::new(passkey::STATE), site.host()) {
                Ok(store) => Some((site, store)),
                Err(error) => {
                    eprintln!("ttx: no security keys or lasting sessions: {error}");
                    None
                }
            }
        });
        tokio::spawn(login::serve(
            codes,
            port,
            origin.clone(),
            Arc::clone(&logins),
            keys.as_ref().map(|(_, store)| store.clone()),
        ));
        let state = Arc::new(Dashboard {
            port,
            host,
            origin,
            logins,
            keys,
            command_epoch: AtomicU64::new(0),
            // Room for requests waiting their turn at history; the work itself is bounded there.
            requests: tokio::sync::Semaphore::new(32),
            sockets: Arc::new(tokio::sync::Semaphore::new(4)),
            // The daemon lets root follow two terminals at once.
            lives: Arc::new(tokio::sync::Semaphore::new(2)),
            replays: Arc::new(tokio::sync::Semaphore::new(2)),
        });
        tokio::spawn(watch_command_index(Arc::clone(&state)));
        health::start(state.keys.as_ref().map(|(_, store)| store.health_log()));
        health::Event::new("dashboard-started", "System", &state.host)
            .publish(state.store())
            .await;
        tokio::select! {
            result = axum::serve(listener, router(state)).into_future() => result?,
            _ = shutdown_signal() => {},
        }
        Ok(())
    })
}

/// End the launcher and all open streams on either operator shutdown signal.
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    if let Ok(mut terminate) = signal(SignalKind::terminate()) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn router(state: Arc<Dashboard>) -> Router {
    let csp = HeaderValue::from_str(&format!("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self' {}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", state.origin.replacen("http", "ws", 1))).unwrap();
    Router::new()
        .route(
            "/",
            asset(
                "text/html; charset=utf-8",
                include_str!("dashboard/index.html"),
            ),
        )
        .route(
            "/dashboard.css",
            asset(
                "text/css; charset=utf-8",
                include_str!("dashboard/dashboard.css"),
            ),
        )
        .route(
            "/dashboard.js",
            asset(
                "text/javascript; charset=utf-8",
                include_str!("dashboard/dashboard.js"),
            ),
        )
        .route(
            "/widths.js",
            asset(
                "text/javascript; charset=utf-8",
                include_str!("dashboard/widths.js"),
            ),
        )
        .route(
            "/terminal.js",
            asset(
                "text/javascript; charset=utf-8",
                include_str!("dashboard/terminal.js"),
            ),
        )
        .route(
            "/filters.js",
            asset(
                "text/javascript; charset=utf-8",
                include_str!("dashboard/filters.js"),
            ),
        )
        .route(
            "/player.js",
            asset(
                "text/javascript; charset=utf-8",
                include_str!("dashboard/player/asciinema-player.min.js"),
            ),
        )
        .route(
            "/favicon.svg",
            asset("image/svg+xml", include_str!("dashboard/favicon.svg")),
        )
        .route(
            "/player.css",
            asset(
                "text/css; charset=utf-8",
                include_str!("dashboard/player/asciinema-player.css"),
            ),
        )
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/live/{id}", get(live))
        .route("/api/history", get(history::commands))
        .route("/api/recordings", get(history::recordings))
        .route("/api/sessions", get(history::sessions))
        .route("/api/search", get(history::search))
        .route("/api/sizes/{*recording}", get(history::sizes))
        .route("/api/replay/{*recording}", get(history::replay))
        .route("/api/terminals/{id}", get(terminal))
        .route("/api/commands/{id}/{*recording}", get(command))
        .route("/api/access", get(access::listing))
        .route("/api/groups", get(access::groups))
        .route("/api/keys/extend", post(access::extend))
        .route("/api/login", post(claim_login))
        .route("/api/activity", get(activity))
        .route("/api/passkey/change", post(change_passkey))
        .route("/api/passkey/begin", post(passkey_begin))
        .route("/api/passkey/finish", post(passkey_finish))
        .route("/api/passkey/enrol/begin", post(enrol_begin))
        .route("/api/passkey/enrol", post(enrol_finish))
        .route("/api/logout", post(end_login))
        .route("/api/retention", post(retention))
        .route("/api/level", post(level))
        .route("/api/label", post(label))
        .route("/api/send", post(send))
        .route("/api/delete", post(delete))
        .route("/api/prune", post(prune))
        .route("/api/compact", post(compact))
        .route("/api/reset", post(reset))
        .route("/api/config", get(config).post(apply_config))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            authorize,
        ))
        .layer(middleware::map_response_with_state(
            Arc::clone(&state),
            move |State(state): State<Arc<Dashboard>>, mut response: Response| {
                let csp = csp.clone();
                async move {
                    let headers = response.headers_mut();
                    // Only the built-in files say otherwise: they are kept, and asked after.
                    headers
                        .entry(header::CACHE_CONTROL)
                        .or_insert(HeaderValue::from_static("no-store"));
                    headers.insert(
                        header::REFERRER_POLICY,
                        HeaderValue::from_static("no-referrer"),
                    );
                    headers.insert(
                        header::X_CONTENT_TYPE_OPTIONS,
                        HeaderValue::from_static("nosniff"),
                    );
                    if state.origin.starts_with("https://") {
                        headers.insert(
                            header::STRICT_TRANSPORT_SECURITY,
                            HeaderValue::from_static("max-age=31536000"),
                        );
                    }
                    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
                    response
                }
            },
        ))
        .with_state(state)
}

/// Whether `Accept-Encoding` advertises `zstd` with non-zero quality.
fn accepts_zstd(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|list| {
            list.split(',').any(|entry| {
                let mut parts = entry.split(';');
                let Some(coding) = parts.next().map(str::trim) else {
                    return false;
                };
                if !coding.eq_ignore_ascii_case("zstd") {
                    return false;
                }
                !parts.any(|param| {
                    param
                        .trim()
                        .strip_prefix("q=")
                        .or_else(|| param.trim().strip_prefix("Q="))
                        .is_some_and(|q| q.trim().parse::<f32>().ok() == Some(0.0))
                })
            })
        })
}

/// A file built into the dashboard. The browser keeps it and asks on each load whether it
/// changed; the answer is by a hash of its text, so the same build answers the same.
fn asset(kind: &'static str, body: &'static str) -> axum::routing::MethodRouter<Arc<Dashboard>> {
    let mut hasher = std::hash::DefaultHasher::new();
    body.hash(&mut hasher);
    let digest = hasher.finish();
    let tag = HeaderValue::from_str(&format!("\"{digest:016x}\""))
        .expect("a quoted hex hash is a header value");
    let compressed = zstd::bulk::compress(body.as_bytes(), 9)
        .ok()
        .filter(|bytes| bytes.len() + 64 < body.len())
        .map(|bytes| {
            let ztag = HeaderValue::from_str(&format!("\"{digest:016x}-z\""))
                .expect("a quoted hex hash is a header value");
            (axum::body::Bytes::from(bytes), ztag)
        });
    get(move |headers: HeaderMap| {
        let tag = tag.clone();
        let compressed = compressed.clone();
        async move {
            let use_zstd = compressed.is_some() && accepts_zstd(&headers);
            let active_tag = match &compressed {
                Some((_, ztag)) if use_zstd => ztag.clone(),
                _ => tag,
            };
            let held = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|tags| {
                    tags.split(',').map(str::trim).any(|held| {
                        held == "*"
                            || held.strip_prefix("W/").unwrap_or(held).as_bytes()
                                == active_tag.as_bytes()
                    })
                });
            let common = [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
                (header::ETAG, active_tag),
                (header::VARY, HeaderValue::from_static("Accept-Encoding")),
            ];
            if held {
                (StatusCode::NOT_MODIFIED, common).into_response()
            } else if let Some((bytes, _)) = compressed.filter(|_| use_zstd) {
                (
                    common,
                    [
                        (header::CONTENT_TYPE, HeaderValue::from_static(kind)),
                        (header::CONTENT_ENCODING, HeaderValue::from_static("zstd")),
                    ],
                    bytes,
                )
                    .into_response()
            } else {
                (common, [(header::CONTENT_TYPE, kind)], body).into_response()
            }
        }
    })
}

async fn authorize(State(state): State<Arc<Dashboard>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    if headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        != Some(&state.host)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !request.uri().path().starts_with("/api/") {
        return next.run(request).await;
    }
    let path = request.uri().path();
    // A browser cannot put the capability in a WebSocket's headers: it is the first message.
    let socket = path == "/api/events" || path.starts_with("/api/live/");
    if (request.method() != Method::GET || socket)
        && headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            != Some(&state.origin)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    if socket {
        return next.run(request).await;
    }
    let Ok(_request) = state.requests.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    // Signing in, by a code or a key, is what one does before having a session.
    if path == "/api/login" || path == "/api/passkey/begin" || path == "/api/passkey/finish" {
        return next.run(request).await;
    }
    let scope = state.scope(access(headers));
    // Typing into a terminal is its own leave, which neither scope implies.
    if scope.is_some() && path == "/api/send" {
        return match state.controlling(access(headers)) {
            Some(_) => next.run(request).await,
            None => StatusCode::FORBIDDEN.into_response(),
        };
    }
    // So does deleting: the dashboard is root, and what it deletes does not come back.
    if scope.is_some() && matches!(path, "/api/delete" | "/api/prune" | "/api/reset") {
        return match state.deleting(access(headers)) {
            Some(_) => next.run(request).await,
            None => StatusCode::FORBIDDEN.into_response(),
        };
    }
    // A signed-in viewer may submit a separate root-issued, action-specific approval.
    if scope.is_some() && path == "/api/passkey/change" {
        return next.run(request).await;
    }
    // Registering a key takes its own leave too, given with the code.
    if scope.is_some() && path.starts_with("/api/passkey/enrol") {
        return match state.enrolling(access(headers)) {
            Some(_) => next.run(request).await,
            None => StatusCode::FORBIDDEN.into_response(),
        };
    }
    match scope {
        None => StatusCode::UNAUTHORIZED.into_response(),
        // Monitoring reads. Whatever changes something is managing, bar ending the session itself
        // and naming a session: a name any viewer may replace or remove, and no recorded byte.
        Some(login::Scope::Monitor)
            if request.method() != Method::GET && !matches!(path, "/api/logout" | "/api/label") =>
        {
            StatusCode::FORBIDDEN.into_response()
        }
        Some(_) => next.run(request).await,
    }
}

fn access(headers: &axum::http::HeaderMap) -> &[u8] {
    headers
        .get("x-ttx-access")
        .map_or(&[][..], |value| value.as_bytes())
}

/// Sign in with a code `ttx dashboard code` printed. Every wrong,
/// spent or expired code is told the same.
async fn claim_login(State(state): State<Arc<Dashboard>>, Json(form): Json<Value>) -> Reply {
    let (secret, scope, approver) = state
        .logins()?
        .claim(form["code"].as_str().unwrap_or_default(), Instant::now())
        .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e.to_string()))?
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "that code was not accepted".to_owned(),
            )
        })?;
    // Where sessions are kept on disk, this one begins there. Move file creation + fsync off
    // the single-threaded reactor so live streams are not stalled.
    let offer = if let Some((_, store)) = &state.keys {
        let store = store.clone();
        let secret_bytes = secret.as_bytes().to_vec();
        let how = approver.map_or_else(
            || "approved by root".to_owned(),
            |uid| format!("approved by login uid {uid}"),
        );
        tokio::task::spawn_blocking(move || {
            // The code is spent by now, so the browser needs another.
            store.begin(&secret_bytes, scope, &how).map_err(|_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the session could not be kept: run ttx dashboard code for a new code"
                        .to_owned(),
                )
            })?;
            // The first sign-in to a dashboard with no key yet is offered one for next time.
            Ok(store.list().is_empty())
        })
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "dashboard worker failed".to_owned(),
            )
        })??
    } else {
        false
    };
    let synced = state.keys.as_ref().is_some_and(|(site, _)| site.synced());
    Ok(Json(json!({
        "secret": secret, "manage": scope == login::Scope::Manage, "offer": offer,
        "synced": synced,
    })))
}

async fn end_login(State(state): State<Arc<Dashboard>>, headers: axum::http::HeaderMap) -> Reply {
    // First, so a poisoned lock below cannot leave the kept session standing.
    if let Some((_, store)) = &state.keys {
        store.end(access(&headers));
    }
    state.logins()?.end(access(&headers));
    Ok(Json(json!({})))
}

/// The encoded ids of every registered security key.
fn key_ids(store: &passkey::Store) -> Vec<String> {
    store
        .list()
        .iter()
        .map(|key| passkey::encode(&key.id))
        .collect()
}

/// The name a key registers under: the one its code gave, or else the first of
/// `passkey`, `passkey-2`, ... that no key has.
fn key_name(store: &passkey::Store, given: Option<String>) -> String {
    if let Some(given) = given {
        return given;
    }
    let taken: Vec<String> = store.list().into_iter().map(|key| key.name).collect();
    (1..)
        .map(|n| match n {
            1 => "passkey".to_owned(),
            n => format!("passkey-{n}"),
        })
        .find(|name| !taken.contains(name))
        .expect("fewer keys than names")
}

/// Start a sign-in with a security key: a challenge, and the keys that may answer it.
async fn passkey_begin(State(state): State<Arc<Dashboard>>) -> Reply {
    let Some((site, store)) = &state.keys else {
        return Ok(Json(json!({ "credentials": [] })));
    };
    let challenge = site
        .challenge(passkey::For::SigningIn)
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "no challenge".to_owned()))?;
    let credentials = key_ids(store);
    Ok(Json(
        json!({ "challenge": challenge, "host": site.host(), "credentials": credentials }),
    ))
}

// A key operation can wait for the CLI or a disk sync. Never hold up live streams.
async fn on_disk(work: impl FnOnce() -> Reply + Send + 'static) -> Reply {
    tokio::task::spawn_blocking(work).await.map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not complete the dashboard operation.".into(),
        )
    })?
}

/// Finish a sign-in with a security key. One answer for every way it can fail.
async fn passkey_finish(State(state): State<Arc<Dashboard>>, Json(form): Json<Value>) -> Reply {
    let refused = || {
        (
            StatusCode::UNAUTHORIZED,
            "the security key was not accepted".to_owned(),
        )
    };
    let signed_in = move || {
        let part = |name: &str| form[name].as_str().and_then(passkey::decode);
        let (site, store) = state.keys.as_ref()?;
        let id = part("id")?;
        let _guard = store.lock_keys().ok()?;
        let key = store.list().into_iter().find(|key| key.id == id)?;
        let verified = site.signed_in(
            &key,
            &part("client")?,
            &part("authenticator")?,
            &part("signature")?,
        )?;
        // A touch alone monitors. A touch with the key's own PIN or fingerprint
        // may do what the key was registered for.
        let scope = if verified {
            key.scope
        } else {
            login::Scope::Monitor
        };
        let secret = passkey::hex(&site.random::<32>()?);
        store
            .begin_with(
                secret.as_bytes(),
                scope,
                verified && key.delete,
                &passkey::how(&key.name),
            )
            .ok()?;
        // The daemon records a deletion by the session alone: the journal says whose it is.
        if verified && key.delete {
            eprintln!(
                "ttx: security key {} signed in with leave to delete, as {}-{}",
                key.name,
                state.port,
                &store.id_of(secret.as_bytes())[..12]
            );
        }
        Some(json!({ "secret": secret, "manage": scope == login::Scope::Manage }))
    };
    on_disk(move || signed_in().map(Json).ok_or_else(refused)).await
}

/// Start registering a security key, for a session approved to.
async fn enrol_begin(State(state): State<Arc<Dashboard>>, headers: axum::http::HeaderMap) -> Reply {
    let unavailable = || {
        (
            StatusCode::CONFLICT,
            "security keys need a public origin".to_owned(),
        )
    };
    let (site, store) = state.keys.as_ref().ok_or_else(unavailable)?;
    let (name, _) = state.enrolling(access(&headers)).ok_or((
        StatusCode::FORBIDDEN,
        "no leave to register a key".to_owned(),
    ))?;
    let (challenge, user) = site
        .challenge(passkey::For::Enrolling)
        .zip(site.random::<16>())
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "no challenge".to_owned()))?;
    Ok(Json(json!({
        "challenge": challenge, "host": site.host(), "name": name,
        "user": passkey::encode(&user), "exclude": key_ids(store), "synced": site.synced(),
    })))
}

/// Keep the security key a session was approved to register.
async fn enrol_finish(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    on_disk(move || register_passkey(&state, &headers, &form)).await
}

fn register_passkey(state: &Dashboard, headers: &HeaderMap, form: &Value) -> Reply {
    let refused = |why: &str| (StatusCode::BAD_REQUEST, why.to_owned());
    let (site, store) = state
        .keys
        .as_ref()
        .ok_or_else(|| refused("security keys need a public origin"))?;
    // Held until the leave is used up, so one leave registers one key.
    let mut logins = state.logins()?;
    let secret = access(headers);
    let (name, scope) = logins.enrolling(secret, Instant::now()).ok_or((
        StatusCode::FORBIDDEN,
        "no leave to register a key".to_owned(),
    ))?;
    // A key registered by a sign-in that may delete may delete too, once it verifies its user.
    let delete = logins.deleting(secret, Instant::now()).is_some();
    let name = key_name(store, name);
    let part = |name: &str| form[name].as_str().and_then(passkey::decode);
    let key = part("client")
        .zip(part("authenticator"))
        .and_then(|(client, authenticator)| site.enrolled(&name, scope, &client, &authenticator))
        .map(|key| passkey::Passkey { delete, ..key })
        .ok_or_else(|| {
            refused(
                "that credential was not accepted: it must be eligible for use on one device only",
            )
        })?;
    store.enrol(&key).map_err(|error| {
        refused(if error.kind() == std::io::ErrorKind::AlreadyExists {
            "a key is registered under that name already"
        } else {
            "that key could not be registered: it may be registered already"
        })
    })?;
    // Used up only once a key is kept, so a slip with the key can be tried again.
    logins.take_enrol(secret, Instant::now());
    drop(logins);
    state
        .event(headers, "passkey-added", &name)
        .permissions("", passkey::may(scope, delete))
        .record(Some(store));
    Ok(Json(json!({ "name": name })))
}

async fn activity(State(state): State<Arc<Dashboard>>) -> Reply {
    on_disk(move || {
        let events = health::activity(state.store()).map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not read dashboard activity. Check the dashboard service log.".to_owned(),
            )
        })?;
        Ok(Json(json!({
            "events": events.iter().rev().collect::<Vec<_>>(),
            "missed": health::missed(),
            "persistent": state.store().is_some(),
        })))
    })
    .await
}

async fn change_passkey(
    State(state): State<Arc<Dashboard>>,
    headers: HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let store = state.store().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "Passkeys need a public origin.".into(),
        )
    })?;
    let code = &form["code"];
    let change: passkey::Change = serde::Deserialize::deserialize(&form).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "Choose a key and permission.".to_owned(),
        )
    })?;
    let actor = state
        .logins()?
        .approve(code.as_str().unwrap_or_default(), &change, Instant::now())
        .map_err(|e| (StatusCode::TOO_MANY_REQUESTS, e.to_string()))?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                "Use a fresh approval for this key and action. Refresh if the key changed."
                    .to_owned(),
            )
        })?;
    let store = store.clone();
    on_disk(move || {
        let ended = store
            .change(&change.name, change.action, Some(&change.version), &actor)
            .map_err(|err| match err.kind() {
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::NotFound => (
                    StatusCode::CONFLICT,
                    "The key changed or already has this access. Refresh and try again.".into(),
                ),
                _ => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not finish the change. Refresh to check permissions and sign-ins."
                        .into(),
                ),
            })?;
        Ok(Json(
            json!({"ended":ended,"signed_out":store.scope(access(&headers)).is_none()}),
        ))
    })
    .await
}

impl Dashboard {
    fn store(&self) -> Option<&passkey::Store> {
        self.keys.as_ref().map(|(_, store)| store)
    }

    fn event(&self, headers: &HeaderMap, kind: &str, target: &str) -> health::Event {
        let actor = self
            .store()
            .and_then(|store| store.session(access(headers)))
            .map(|s| s.how);
        health::Event::new(
            kind,
            actor.as_deref().unwrap_or("Dashboard operator"),
            target,
        )
    }

    /// The minted codes and sign-ins, or the reply for a poisoned lock.
    fn logins(&self) -> Result<MutexGuard<'_, login::Logins>, (StatusCode, String)> {
        self.logins.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "dashboard login unavailable".to_owned(),
            )
        })
    }

    /// The terminal this session may type into now, if any.
    fn controlling(&self, secret: &[u8]) -> Option<login::Controlling> {
        self.logins.lock().ok()?.controlling(secret, Instant::now())
    }

    /// The sign-in's record name and approver, if this session may delete recordings now.
    fn deleting(&self, secret: &[u8]) -> Option<(String, Option<u32>)> {
        // The lock is let go before the kept session is read.
        let by_code = self.logins.lock().ok()?.deleting(secret, Instant::now());
        by_code.or_else(|| {
            // A security key registered to delete, that verified its user: on record by the
            // head of its session's id, in the shape a code's record name has.
            let (_, store) = self.keys.as_ref()?;
            let id = store.deleting(secret)?;
            Some((format!("{}-{}", self.port, id.get(..12)?), None))
        })
    }

    /// The name this session may register a security key under now, if any:
    /// only a dashboard with a public origin keeps keys.
    fn enrolling(&self, secret: &[u8]) -> Option<(String, login::Scope)> {
        let (_, store) = self.keys.as_ref()?;
        let (name, scope) = self.logins.lock().ok()?.enrolling(secret, Instant::now())?;
        Some((key_name(store, name), scope))
    }

    /// What the holder of `secret` may do now. Where sessions are kept on
    /// disk that record is what stands, so one revoked there is over at once.
    fn scope(&self, secret: &[u8]) -> Option<login::Scope> {
        match &self.keys {
            Some((_, store)) => store.scope(secret),
            None => self.logins.lock().ok()?.authorized(secret, Instant::now()),
        }
    }
}

/// Accept a bounded connection after middleware verifies its Host and Origin.
async fn events(
    State(state): State<Arc<Dashboard>>,
    Query(asked): Query<HashMap<String, String>>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let commands = (feed_size(&asked), feed_runs(&asked));
    let Ok(slot) = Arc::clone(&state.sockets).try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    upgrade
        .max_message_size(128)
        .max_frame_size(128)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            stream_events(state, socket, commands).await;
        })
}

/// Push changes in capture and storage snapshots, with indexed queries at a lower cadence.
async fn stream_events(state: Arc<Dashboard>, mut socket: WebSocket, commands: (u32, bool)) {
    let secret = match tokio::time::timeout(Duration::from_secs(5), socket.recv()).await {
        Ok(Some(Ok(Message::Text(secret)))) => secret,
        _ => return,
    };
    // A new command is sent within a tick; status alone is sampled once a second.
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut history_at = Instant::now();
    let mut status = 0u8;
    // After sending history, wait five times as long as it took to gather: a
    // storm of commands is then sent in batches and the daemon is not hammered.
    let mut history_ready = Instant::now();
    let mut epoch = state.command_epoch.load(Ordering::Relaxed);
    let mut sent = Sent::default();
    loop {
        tokio::select! {
            frame = socket.recv() => match frame {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                // The page drew an answer of its own over what was sent: all of it goes again.
                Some(Ok(Message::Text(text))) if text == "whole" => {
                    sent.sections.clear();
                    continue;
                }
                _ => break,
            },
            _ = ticks.tick() => {}
        }
        let current = state.command_epoch.load(Ordering::Relaxed);
        status = (status + 1) % 10;
        let changed = epoch != current && Instant::now() >= history_ready;
        if !changed && status != 1 {
            continue;
        }
        // Asked only when something is to be sent: it reads the session's file.
        let Some(scope) = state.scope(secret.as_bytes()) else {
            let _ = send_event(
                &mut socket,
                Message::Close(Some(CloseFrame {
                    code: close_code::POLICY,
                    reason: "Dashboard session expired".into(),
                })),
            )
            .await;
            break;
        };
        let include_history = changed || Instant::now() >= history_at;
        if include_history {
            history_at = Instant::now() + Duration::from_secs(10);
        }
        let gathering = Instant::now();
        let manage = scope == login::Scope::Manage;
        let mut report = snapshot(include_history, commands)
            .await
            .map(|Json(report)| json!({ "manage": manage, "report": report }))
            .unwrap_or_else(|(_, error)| json!({ "manage": manage, "error": error }));
        // The terminal this session may type into, how long for, and its next send's number.
        report["enrol"] = json!(state.enrolling(secret.as_bytes()).map(|(name, _)| name));
        report["delete"] = json!(state.deleting(secret.as_bytes()).is_some());
        report["control"] = state
            .controlling(secret.as_bytes())
            .map_or(Value::Null, |leave| {
                json!({
                    "terminal": Id::from_bytes(leave.terminal).to_string(),
                    "seconds": leave.left.as_secs(),
                    "send": leave.sends,
                })
            });
        if include_history {
            history_ready = Instant::now() + gathering.elapsed() * 5;
            // A change the daemon could not list yet is asked for again.
            if report["report"].is_object() && report["report"]["history_error"].is_null() {
                epoch = current;
            }
        }
        if state.scope(secret.as_bytes()) != Some(scope) {
            continue;
        }
        // A history sample goes even when nothing in it changed, marked as one, so open command
        // details refresh.
        if sent.prepare(&mut report, include_history)
            && !send_event(&mut socket, Message::Text(report.to_string().into())).await
        {
            break;
        }
    }
}

/// What one events connection has sent its browser, which keeps every section of a report
/// until another comes: a section that has not changed is left out.
#[derive(Default)]
struct Sent {
    sections: HashMap<&'static str, Value>,
    /// Version of the event log already sent to this browser.
    health_revision: Option<u64>,
    /// The rest of the last message: who the sign-in is, and what it may do.
    rest: Option<Value>,
    /// Each live terminal's managed recording, as the last history sample resolved it. The
    /// samples between do not ask, and would otherwise differ from it in that alone.
    managed: HashMap<String, Value>,
}

/// The sections of a report, each sent whole or left out: a list read with its error is one.
const SECTIONS: [&[&str]; 5] = [
    &["storage"],
    &["sessions"],
    &["running"],
    &["notices", "health_error"],
    &["commands", "history_error"],
];

impl Sent {
    /// The log remains readable during a daemon outage. Resume with a full
    /// live snapshot when the daemon comes back, without resending the log each tick.
    fn prepare(&mut self, message: &mut Value, history: bool) -> bool {
        let live = message["report"].is_object();
        if !live {
            message["report"] = json!({});
            self.sections.retain(|name, _| *name == "notices");
        }
        if !self.sections.contains_key("notices") {
            self.health_revision = None;
        }
        self.health_revision = Some(health::include(
            &mut message["report"],
            self.health_revision,
        ));
        self.leave_out(message, live && history)
    }

    /// Leave out of `message` the sections this browser already has, and say whether what is
    /// left is worth sending: a history sample always is.
    fn leave_out(&mut self, message: &mut Value, history: bool) -> bool {
        let rest: Value = match message.as_object() {
            Some(fields) => fields
                .iter()
                .filter(|(name, _)| *name != "report")
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            None => Value::Null,
        };
        // A sign-in's scope decides what the page shows of a section: a change sends them all.
        if self.rest.as_ref().map(|rest| &rest["manage"]) != Some(&rest["manage"]) {
            self.sections.clear();
        }
        let mut send = self.rest.as_ref() != Some(&rest);
        self.rest = Some(rest);
        // A report that failed is shown as an error over what the page had: the next one is
        // sent whole, so all of it is put back.
        let Some(report) = message.get_mut("report").and_then(Value::as_object_mut) else {
            self.sections.clear();
            return send;
        };
        if let Some(Value::Array(sessions)) = report.get_mut("sessions") {
            if history {
                self.managed = sessions
                    .iter()
                    .filter(|session| !session["managed"].is_null())
                    .filter_map(|session| {
                        Some((
                            session["recording"].as_str()?.to_owned(),
                            session["managed"].clone(),
                        ))
                    })
                    .collect();
            } else {
                for session in sessions
                    .iter_mut()
                    .filter(|session| session["managed"].is_null())
                {
                    if let Some(managed) = session["recording"]
                        .as_str()
                        .and_then(|recording| self.managed.get(recording))
                    {
                        session["managed"] = managed.clone();
                    }
                }
            }
        }
        for names in SECTIONS {
            if !report.contains_key(names[0]) {
                continue;
            }
            let same = matches!(
                self.sections.get(names[0]),
                Some(Value::Array(prev))
                    if prev.len() == names.len()
                        && prev.iter().zip(names).all(|(old, name)| match report.get(*name) {
                            Some(val) => old == val,
                            None => old.is_null(),
                        })
            );
            if same {
                for name in names {
                    report.remove(*name);
                }
            } else {
                let now = Value::Array(
                    names
                        .iter()
                        .map(|name| report.get(*name).cloned().unwrap_or(Value::Null))
                        .collect(),
                );
                self.sections.insert(names[0], now);
                send = true;
            }
        }
        if history {
            report.insert("history".into(), Value::Bool(true));
        }
        send || history
    }
}

/// Follow a running terminal's output after middleware verifies its Host and Origin.
async fn live(
    State(state): State<Arc<Dashboard>>,
    Path(id): Path<String>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let Ok(id) = id.parse::<Id>() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(slot) = Arc::clone(&state.lives).try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    upgrade
        .max_message_size(128)
        .max_frame_size(128)
        .on_upgrade(move |mut socket| async move {
            let _slot = slot;
            let reason = stream_live(&state, &mut socket, id).await;
            let _ = send_event(
                &mut socket,
                Message::Close(Some(CloseFrame {
                    code: close_code::NORMAL,
                    reason: live_close_reason(reason).into(),
                })),
            )
            .await;
        })
}

fn live_close_reason(mut reason: String) -> String {
    // RFC 6455 §§5.5 and 5.5.1 leave 123 bytes after the status code.
    const MAX_REASON_BYTES: usize = 125 - 2;
    let mut end = reason
        .char_indices()
        .nth(100)
        .map_or(reason.len(), |(byte, _)| byte)
        .min(MAX_REASON_BYTES);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.truncate(end);
    reason
}

/// Pass the daemon's live output to the browser until either side ends. The
/// daemon drops a watcher that falls behind, so a slow browser holds nothing back.
async fn stream_live(state: &Dashboard, socket: &mut WebSocket, id: Id) -> String {
    let secret = match tokio::time::timeout(Duration::from_secs(5), socket.recv()).await {
        Ok(Some(Ok(Message::Text(secret)))) => secret,
        _ => return "Sign in to watch live".into(),
    };
    let expired = || state.scope(secret.as_bytes()).is_none();
    if expired() {
        return "Dashboard session expired".into();
    }
    let opened = tokio::time::timeout(Duration::from_secs(3), async {
        let mut daemon = crate::client::connect().await?;
        let request = WatchObservedLiveRequest {
            recording: id.to_bytes().to_vec(),
        };
        Ok::<_, anyhow::Error>(daemon.watch_observed_live(request).await?.into_inner())
    })
    .await;
    let mut output = match opened {
        Ok(Ok(output)) => output,
        // Not the transport's error, which names the daemon's socket.
        Ok(Err(error)) => {
            return error.downcast_ref::<tonic::Status>().map_or_else(
                || "ttxd is not running".to_owned(),
                |status| status.message().to_owned(),
            );
        }
        Err(_) => return "ttxd did not respond".into(),
    };
    // From here on nothing the terminal writes is missed: the browser joins its history to this.
    if !send_event(socket, Message::Text("following".into())).await {
        return String::new();
    }
    // A quiet terminal still has its viewer's approval and connection checked.
    let mut ticks = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            frame = socket.recv() => match frame {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return String::new(),
            },
            _ = ticks.tick() => {
                if expired() {
                    return "Dashboard session expired".into();
                }
                if !send_event(socket, Message::Ping(Vec::new().into())).await {
                    return String::new();
                }
            }
            chunk = output.message() => match chunk {
                Ok(Some(_)) if expired() => return "Dashboard session expired".into(),
                Ok(Some(chunk)) => {
                    if !send_event(socket, Message::Binary(chunk.data.into())).await {
                        return String::new();
                    }
                }
                Ok(None) => return "The terminal has ended".into(),
                Err(status) => return status.message().to_owned(),
            },
        }
    }
}

/// Share one daemon journal subscription across the dashboard's browser connections.
async fn watch_command_index(state: Arc<Dashboard>) {
    loop {
        if let Ok(Some(mut watch)) = tokio::time::timeout(Duration::from_secs(3), async {
            let mut daemon = crate::client::connect().await.ok()?;
            Some(
                daemon
                    .watch_commands(WatchCommandsRequest::default())
                    .await
                    .ok()?
                    .into_inner(),
            )
        })
        .await
        {
            // Commands indexed while the subscription was down are news too.
            state.command_epoch.fetch_add(1, Ordering::Relaxed);
            while let Ok(Some(notice)) = watch.message().await {
                if !notice.command_id.is_empty() {
                    state.command_epoch.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Bound writes so a stalled browser cannot hold a stream indefinitely.
async fn send_event(socket: &mut WebSocket, message: Message) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(3), socket.send(message)).await,
        Ok(Ok(()))
    )
}

async fn status(Query(asked): Query<HashMap<String, String>>) -> Reply {
    let Json(mut report) = snapshot(true, (feed_size(&asked), feed_runs(&asked))).await?;
    health::include(&mut report, None);
    Ok(Json(report))
}

/// How many of the latest commands a viewer asked to see: 25 unless said, 250 at most.
fn feed_size(asked: &HashMap<String, String>) -> u32 {
    asked
        .get("commands")
        .and_then(|commands| commands.parse::<u32>().ok())
        .map_or(25, |commands| commands.clamp(1, 250))
}

/// Whether the latest commands include those that had no terminal: yes unless told `runs=0`.
fn feed_runs(asked: &HashMap<String, String>) -> bool {
    asked.get("runs").is_none_or(|runs| runs != "0")
}

/// Sample live daemon data and optionally the latest batch from the index: that many
/// commands, with or without those of runs.
async fn snapshot(include_history: bool, (commands, runs): (u32, bool)) -> Reply {
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let mut sessions_client = daemon.clone();
        let mut history_client = daemon.clone();
        let mut runs_client = daemon.clone();
        let (store, sessions, running, history) = tokio::join!(
            daemon.get_storage(GetStorageRequest {}),
            sessions_client.list_terminals(ListTerminalsRequest {
                // Managed recordings matter only to the history the page then shows.
                resolve_managed: include_history,
                ..Default::default()
            }),
            runs_client.list_runs(ListRunsRequest {
                include_previews: true
            }),
            async {
                if include_history {
                    let _turn = history::turn().await;
                    Some(
                        history_client
                            .list_store_commands(ListStoreCommandsRequest {
                                limit: commands,
                                terminals_only: !runs,
                                ..Default::default()
                            })
                            .await,
                    )
                } else {
                    None
                }
            },
        );
        let storage = crate::client::storage_json(store?.into_inner());
        let terminals = sessions?.into_inner().terminals;
        // The runs still going: a run's launcher, and those of its commands that have not ended.
        // A daemon that cannot list them leaves the page saying of none that it is running.
        let runs = running
            .map(|reply| reply.into_inner().runs)
            .unwrap_or_default();
        let sessions: Vec<_> = terminals.iter().map(terminal_json).collect();
        let running: Vec<_> = runs.iter().map(run_json).collect();
        let mut report = json!({ "storage": storage, "sessions": sessions, "running": running });
        // Keep the changing clock outside the deduplicated sessions array.
        // The browser may be on a different clock from this host.
        if terminals
            .iter()
            .any(|t| t.id.len() == 16 && crate::client::pause_until_ms(t).is_some())
        {
            report["pause_sample_ms"] = json!(crate::now_unix_ns() / 1_000_000);
        }
        if let Some(history) = history {
            let (commands, history_error) = match history {
                Ok(history) => (
                    history
                        .into_inner()
                        .commands
                        .iter()
                        .map(command_json)
                        .collect::<Vec<_>>(),
                    None,
                ),
                Err(error) => (Vec::new(), Some(error.message().to_owned())),
            };
            report["commands"] = json!(commands);
            report["history_error"] = json!(history_error);
        }
        Ok(report)
    })
    .await
}

fn id_string(bytes: &[u8]) -> Option<String> {
    Some(Id::from_bytes(bytes.try_into().ok()?).to_string())
}

fn parse_id(id: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    Id::parse_canonical(id)
        .map(|parsed| parsed.to_bytes().to_vec())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid recording or command ID".into(),
            )
        })
}

/// Only send a validated runtime and ID. Keep rows without evidence unchanged.
fn with_container(mut row: Value, container: Option<&str>) -> Value {
    if let Some(id) = container
        && let Some(label) = ttx_frame::container_label(id)
    {
        row["container"] = id.into();
        row["container_label"] = label.into();
    }
    row
}

fn command_json(command: &StoreCommand) -> Value {
    let piped = command.method == "kernel-argv";
    // A closure timestamp alone says nothing about the process exit.
    let end_reason = match (command.end_ns, command.exit) {
        (None, _) => "open",
        (Some(_), None) => "unknown",
        (_, Some(_)) if piped => "process-exit",
        (_, Some(_)) if command.method == "osc133" => "shell-status",
        _ => "status-recorded",
    };
    let availability = if command.output.as_deref().is_some_and(|s| !s.is_empty()) {
        "indexed-preview"
    } else if command.output_bytes == Some(0) {
        "empty"
    } else if command.end_ns.is_none() {
        "open"
    } else {
        "unknown"
    };
    let row = json!({
        "id": id_string(&command.id), "recording": command.recording,
        "command": command.text, "directory": command.cwd, "sender": command.principal, "exit": command.exit,
        "started_ms": command.start_ns / 1_000_000,
        "started_ns": command.start_ns.to_string(),
        "ended_ms": command.end_ns.map(|ns| ns / 1_000_000),
        "ended": command.end_ns.is_some(), "method": command.method, "output": command.output,
        "pid": command.pid, "ppid": command.ppid, "stdio": command.stdio, "cid": command.cid.map(|cid| cid.to_string()),
        "output_bytes": command.output_bytes,
        "end_reason": end_reason, "availability": availability,
        "output_count_source": command.output_bytes.map(|_| if piped { "destination-ends" } else { "terminal-bounds" }),
    });
    with_container(row, command.container.as_deref())
}

/// Inspect an exact live generation and return its canonical recording.
async fn terminal(Path(id): Path<String>) -> Reply {
    let recording_id = parse_id(&id)?;
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let reply = daemon
            .list_terminals(ListTerminalsRequest {
                recording_id: Some(recording_id.clone()),
                ..Default::default()
            })
            .await?;
        let terminal = reply
            .into_inner()
            .terminals
            .into_iter()
            .find(|t| t.id == recording_id)
            .ok_or_else(|| tonic::Status::not_found("This terminal is no longer active."))?;
        let key = terminal.managed_recording.as_deref().unwrap_or(&id);
        Ok(json!({
            "tty": terminal.index, "recording": key,
            "foreground": visible_foreground(&terminal),
        }))
    })
    .await
}

// Process IDs can be reused or exec into a private program between the
// daemon snapshot and the page refresh. Use only the snapshot's evidence.
fn process_json(role: &str, p: &ttx_api::v1::Process, preview: Option<&String>) -> Value {
    let row = json!({
        "role": role, "pid": p.pid, "ppid": (p.ppid != 0).then_some(p.ppid),
        "name": (!p.comm.is_empty()).then_some(&p.comm),
        "command": preview.map(|line| crate::client::clean(line))
    });
    with_container(row, p.container.as_deref())
}

fn run_json(run: &ttx_api::v1::Run) -> Value {
    let procs = run
        .launcher
        .iter()
        .map(|p| process_json("launcher", p, None))
        .chain(
            run.commands
                .iter()
                .take(32)
                .map(|p| process_json("command", p, run.preview_by_pid.get(&p.pid))),
        )
        .collect::<Vec<_>>();
    json!({
        "recording": run.recording,
        "launcher": run.launcher.as_ref().map(|p| &p.comm),
        "commands": run.commands.iter().map(|p| &p.comm).collect::<Vec<_>>(),
        "last_output_ms": run.last_output_unix_ns / 1_000_000,
        "procs": procs,
    })
}

fn visible_foreground(t: &ttx_api::v1::Terminal) -> Option<&str> {
    if t.untracked || t.id.len() != 16 {
        return None;
    }
    crate::client::foreground(t).map(|p| p.comm.as_str())
}

fn terminal_json(t: &ttx_api::v1::Terminal) -> Value {
    let recording = id_string(&t.id);
    let visible = !t.untracked && recording.is_some();
    let mut row = json!({
        "tty": t.index, "foreground": visible_foreground(t),
        "recording": recording, "managed": t.managed_recording,
        "session": t.session_leader.as_ref().filter(|_| visible).map(|p| &p.comm),
        "owner": t.owner_uid, "processes": if visible { t.processes.len() } else { 0 },
        "paused": t.untracked, "label": t.label, "procs": terminal_processes(t),
    });
    if recording.is_some()
        && let Some(reason) = crate::client::pause_reason(t)
    {
        row["pause_reason"] = json!(reason);
        if let Some(until) = crate::client::pause_until_ms(t) {
            row["pause_until_ms"] = json!(until);
        }
    }
    row
}

/// Only the daemon can connect a live process to this terminal. A parent
/// outside the listing is known by the leader's recorded parent PID alone.
fn terminal_processes(t: &ttx_api::v1::Terminal) -> Vec<Value> {
    if t.untracked || t.id.len() != 16 {
        return Vec::new();
    }
    let leader = t.session_leader.as_ref();
    let mut rows = Vec::with_capacity(3);
    if let Some(leader) = leader {
        if leader.ppid != 0 && leader.ppid != leader.pid {
            let parent = ttx_api::v1::Process {
                pid: leader.ppid,
                ..Default::default()
            };
            rows.push(process_json("parent", &parent, None));
        }
        rows.push(process_json("session", leader, None));
    }
    if let Some(front) = crate::client::foreground(t)
        && leader.is_none_or(|p| p.pid != front.pid)
    {
        rows.push(process_json("foreground", front, None));
    }
    rows
}

/// Retrieve one invocation, with the daemon's indexed output preview.
async fn command(Path((id, recording)): Path<(String, String)>) -> Reply {
    let id = parse_id(&id)?;
    let _turn = history::turn().await;
    dashboard_call(async {
        let mut daemon = connect_shared()?;
        let row = daemon
            .list_store_commands(ListStoreCommandsRequest {
                recording: Some(recording.clone()),
                command_id: Some(id.clone()),
                limit: 1,
                ..Default::default()
            })
            .await?
            .into_inner()
            .commands
            .into_iter()
            .find(|row| row.recording == recording && row.id == id)
            .ok_or_else(|| tonic::Status::not_found("This invocation is no longer indexed."))?;
        Ok(command_json(&row))
    })
    .await
}

/// Bound one daemon call: a daemon that never answers must not keep the request's permit.
/// The call may still take effect after the wait ends, so the page is told to look.
async fn answered<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<Result<T, tonic::Status>, (StatusCode, String)> {
    tokio::time::timeout(limit, call).await.map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            "ttxd has not answered: the change may still take effect; refresh to see".into(),
        )
    })
}

async fn dashboard_call(call: impl Future<Output = anyhow::Result<Value>>) -> Reply {
    match tokio::time::timeout(Duration::from_secs(5), call).await {
        Ok(Ok(value)) => Ok(Json(value)),
        Ok(Err(error)) => {
            let status = error.downcast_ref::<tonic::Status>();
            let code = match status.map(tonic::Status::code) {
                Some(tonic::Code::NotFound) => StatusCode::NOT_FOUND,
                Some(tonic::Code::InvalidArgument) => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_GATEWAY,
            };
            // The daemon's own words, not the transport's account of them.
            let said =
                status.map_or_else(|| error.to_string(), |status| status.message().to_owned());
            Err((code, said))
        }
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "ttxd did not respond".into())),
    }
}

/// Reuse a lazy-reconnecting tonic client per Tokio runtime and daemon socket path so
/// dashboard RPCs multiplex over a single HTTP/2 Unix socket without leaking dead worker
/// tasks across runtime lifetimes.
pub(super) fn connect_shared() -> anyhow::Result<TtxdClient<Channel>> {
    type SharedClient = (tokio::runtime::Id, std::path::PathBuf, TtxdClient<Channel>);
    static SHARED: Mutex<Option<SharedClient>> = Mutex::new(None);
    let runtime = tokio::runtime::Handle::current().id();
    let path = ttx_api::socket_path();
    let mut guard = SHARED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((cached_rt, cached_path, client)) = guard.as_ref()
        && *cached_rt == runtime
        && *cached_path == path
    {
        return Ok(client.clone());
    }
    let client = crate::client::connect_lazy()?;
    *guard = Some((runtime, path, client.clone()));
    Ok(client)
}

/// Connect to the daemon, reusing the shared multiplexed channel.
async fn daemon() -> Result<TtxdClient<Channel>, (StatusCode, String)> {
    connect_shared().map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))
}

/// Only management sign-ins pass the POST middleware. A dashboard runs
/// as root, so require an explicit numeric owner even for a dry run.
async fn compact(
    State(state): State<Arc<Dashboard>>,
    headers: HeaderMap,
    Json(form): Json<Value>,
) -> Response {
    use axum::body::Body;
    use futures_util::stream;
    use std::io;

    let Some(owner) = form["uid"].as_u64().and_then(|uid| u32::try_from(uid).ok()) else {
        return (StatusCode::BAD_REQUEST, "Choose a numeric owner UID.").into_response();
    };
    let apply = form["apply"].as_bool() == Some(true);
    let request = ttx_api::v1::CompactStoreRequest {
        owner_uid: Some(owner),
        apply,
        restore: false,
    };
    let Ok(mut client) = daemon().await else {
        return (StatusCode::BAD_GATEWAY, "Daemon unavailable").into_response();
    };
    let secret = access(&headers).to_vec();
    if state.scope(&secret) != Some(login::Scope::Manage) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let events =
        match tokio::time::timeout(Duration::from_secs(5), client.compact_store(request)).await {
            Ok(Ok(events)) => events.into_inner(),
            Ok(Err(e)) => return (StatusCode::BAD_GATEWAY, e.message().to_owned()).into_response(),
            Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
        };
    if apply {
        state
            .event(
                &headers,
                "compact-requested",
                &format!("Pipe output for UID {owner}"),
            )
            .publish(state.store())
            .await;
    }
    let body = stream::try_unfold(events, move |mut events| {
        let state = Arc::clone(&state);
        let secret = secret.clone();
        async move {
            let Some(p) = tokio::time::timeout(Duration::from_secs(60), events.message())
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?
            else {
                return Ok::<_, io::Error>(None);
            };
            if state.scope(&secret) != Some(login::Scope::Manage) {
                return Err(io::Error::other("dashboard management access ended"));
            }
            let update = json!({"checked":p.checked, "changed":p.changed, "deferred":p.deferred,
                "failed":p.failed, "before":p.before_bytes, "after":p.after_bytes,
                "workspace":p.workspace_bytes, "done":p.done, "error":p.last_error});
            Ok(Some((format!("{update}\n"), events)))
        }
    });
    (
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(body),
    )
        .into_response()
}

async fn retention(
    State(state): State<Arc<Dashboard>>,
    headers: HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let bytes = |name: &str| {
        form[name]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("invalid {name}")))
    };
    let request = SetRetentionRequest {
        expected_raw_cap_bytes: bytes("expected_raw_cap_bytes")?,
        expected_text_cap_bytes: bytes("expected_text_cap_bytes")?,
        raw_cap_bytes: bytes("raw_cap_bytes")?,
        text_cap_bytes: bytes("text_cap_bytes")?,
        expected_shells_cap_bytes: bytes("expected_shells_cap_bytes")?,
        expected_ptys_cap_bytes: bytes("expected_ptys_cap_bytes")?,
        expected_pipes_cap_bytes: bytes("expected_pipes_cap_bytes")?,
        expected_shells_max_age_secs: bytes("expected_shells_max_age_secs")?,
        expected_ptys_max_age_secs: bytes("expected_ptys_max_age_secs")?,
        expected_pipes_max_age_secs: bytes("expected_pipes_max_age_secs")?,
        shells_cap_bytes: bytes("shells_cap_bytes")?,
        ptys_cap_bytes: bytes("ptys_cap_bytes")?,
        pipes_cap_bytes: bytes("pipes_cap_bytes")?,
        shells_max_age_secs: bytes("shells_max_age_secs")?,
        ptys_max_age_secs: bytes("ptys_max_age_secs")?,
        pipes_max_age_secs: bytes("pipes_max_age_secs")?,
        confirm_lower_caps: form["confirm_lower_caps"].as_bool().unwrap_or(false),
    };
    let mut daemon = daemon().await?;
    let res = answered(Duration::from_secs(5), daemon.set_retention(request))
        .await?
        .map_err(|e| {
            let status = match e.code() {
                tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
                tonic::Code::Aborted | tonic::Code::FailedPrecondition => StatusCode::CONFLICT,
                tonic::Code::PermissionDenied => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_GATEWAY,
            };
            (status, e.message().to_owned())
        })?;
    state
        .event(&headers, "retention-changed", "Storage limits and expiry")
        .publish(state.store())
        .await;
    Ok(Json(crate::client::storage_json(res.into_inner())))
}

/// Set what is recorded, and whether terminals may be typed into: a managing sign-in's to do,
/// as retention is.
async fn level(
    State(state): State<Arc<Dashboard>>,
    headers: HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let request = SetLevelRequest {
        level: Some(
            form["level"]
                .as_str()
                .ok_or_else(|| (StatusCode::BAD_REQUEST, "invalid level".to_owned()))?
                .to_owned(),
        ),
        input: form["input"].as_bool(),
    };
    let mut daemon = daemon().await?;
    let reply = answered(Duration::from_secs(5), daemon.set_level(request))
        .await?
        .map_err(|e| {
            let status = match e.code() {
                tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
                tonic::Code::FailedPrecondition => StatusCode::CONFLICT,
                tonic::Code::PermissionDenied => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_GATEWAY,
            };
            (status, e.message().to_owned())
        })?
        .into_inner();
    state
        .event(&headers, "capture-changed", "Recording settings")
        .detail(format!(
            "Level {} · typing {}",
            reply.level,
            if reply.input { "allowed" } else { "off" }
        ))
        .publish(state.store())
        .await;
    Ok(Json(json!({
        "level": reply.level, "input": reply.input, "detached": reply.detached, "notes": reply.notes,
    })))
}

/// Type one line, or part of one, into the terminal this session has leave
/// to type into. Plain text only: the page offers return as its own choice.
async fn send(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let bad = |what: &str| (StatusCode::BAD_REQUEST, what.to_owned());
    let keys = form["keys"].as_str().ok_or_else(|| bad("invalid keys"))?;
    let enter = form["enter"].as_bool().unwrap_or(false);
    let number = form["send"].as_u64().ok_or_else(|| bad("invalid send"))?;
    // Nothing a reader of the line, there or in its replay, could not see.
    if keys.len() > 1000 || keys.chars().any(ttx_api::hidden) || (keys.is_empty() && !enter) {
        return Err(bad("keys are up to 1000 bytes of plain text on one line"));
    }
    // Taken before anything is typed, so a request seen twice types once.
    let leave = state
        .logins
        .lock()
        .ok()
        .and_then(|mut logins| logins.take_send(access(&headers), number, Instant::now()))
        .ok_or_else(|| {
            (
                StatusCode::CONFLICT,
                "that send was already made, or leave to type has ended".to_owned(),
            )
        })?;
    let mut data = keys.as_bytes().to_vec();
    if enter {
        data.push(b'\r');
    }
    let sent = data.len();
    let request = SendInputRequest {
        terminal: leave.terminal.to_vec(),
        data,
        wait_ms: 5000,
        dashboard_login: Some(leave.login),
        approver_login_uid: leave.approver,
    };
    let mut daemon = daemon().await?;
    // Longer than the daemon waits for the terminal to take the keys.
    let reply = answered(Duration::from_secs(10), daemon.send_input(request))
        .await?
        .map_err(|e| {
            let status = match e.code() {
                tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
                // The terminal, not the request, is why not: the page shows the reason.
                tonic::Code::FailedPrecondition | tonic::Code::NotFound => StatusCode::CONFLICT,
                _ => StatusCode::BAD_GATEWAY,
            };
            (status, e.message().to_owned())
        })?;
    // The kernel can stop taking a line partway: say so, or its start runs at the next return.
    match reply.into_inner().queued {
        Some(queued) if queued as usize != sent => Err((
            StatusCode::BAD_GATEWAY,
            format!("only {queued} of {sent} bytes were handed to the terminal"),
        )),
        _ => Ok(Json(json!({}))),
    }
}

/// Delete a whole recording, a session or a run, as `ttx store delete` does, once whoever confirms
/// has typed the end of its id.
async fn delete(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let id = form["id"]
        .as_str()
        .filter(|id| confirmed(id, form["confirm"].as_str()))
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "type the last 6 characters of the id to confirm".to_owned(),
            )
        })?;
    let (login, approver) = state.deleting(access(&headers)).ok_or_else(|| {
        (
            StatusCode::FORBIDDEN,
            "leave to delete has ended".to_owned(),
        )
    })?;
    let request = DeleteRecordingRequest {
        id: id.to_owned(),
        dashboard_login: Some(login),
        approver_login_uid: approver,
    };
    // Longer than other calls: a deletion the page gave up on would go on regardless.
    let reply = tokio::time::timeout(Duration::from_secs(60), async {
        connect_shared()
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
            .delete_recording(request)
            .await
            .map_err(|e| {
                let status = match e.code() {
                    tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
                    // The store, not the request, is why not: the page shows the reason.
                    tonic::Code::FailedPrecondition | tonic::Code::NotFound => StatusCode::CONFLICT,
                    _ => StatusCode::BAD_GATEWAY,
                };
                (status, e.message().to_owned())
            })
    })
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            "ttxd has not answered: it may still be deleting; refresh to see".to_owned(),
        )
    })??;
    let removed = reply.into_inner().removed;
    if !removed.is_empty() {
        state
            .event(&headers, "recording-deleted", "Recording")
            .detail(format!("Recordings removed: {}", removed.len()))
            .publish(state.store())
            .await;
    }
    Ok(Json(json!({ "removed": removed })))
}

/// The daemon's configuration as it would start with now, beside what it runs with.
async fn config() -> Reply {
    dashboard_call(async {
        let reply = connect_shared()?
            .get_config(ttx_api::v1::GetConfigRequest {})
            .await?
            .into_inner();
        let rows: Vec<Value> = reply
            .rows
            .iter()
            .map(|row| {
                json!({
                    "key": row.key, "value": row.value, "source": row.source, "doc": row.doc,
                    "settable": row.settable, "running": row.running,
                })
            })
            .collect();
        Ok(json!({ "rows": rows, "error": reply.error }))
    })
    .await
}

/// Save the settings the page may set, for a managing sign-in, and with `restart` (and the
/// word typed) start the daemon again by them. `set` is an object of key to a line of text,
/// or null to leave the key to the file and the flags.
async fn apply_config(
    State(state): State<Arc<Dashboard>>,
    headers: HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let restart = form["restart"].as_bool() == Some(true);
    if restart && form["confirm"].as_str() != Some("restart") {
        return Err((
            StatusCode::BAD_REQUEST,
            "type `restart` to confirm".to_owned(),
        ));
    }
    let set = form["set"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, value)| match value {
            Value::Null => Some(ttx_api::v1::ConfigSet {
                key: key.clone(),
                value: None,
            }),
            Value::String(text) if text.len() <= 4096 => Some(ttx_api::v1::ConfigSet {
                key: key.clone(),
                value: Some(text.clone()),
            }),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "a setting is a line of text, or null".to_owned(),
            )
        })?;
    let count = set.len();
    let request = ttx_api::v1::ApplyConfigRequest { set, restart };
    tokio::time::timeout(Duration::from_secs(30), async {
        connect_shared()
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
            .apply_config(request)
            .await
            .map_err(|e| match e.code() {
                tonic::Code::InvalidArgument | tonic::Code::FailedPrecondition => {
                    (StatusCode::BAD_REQUEST, e.message().to_owned())
                }
                _ => (StatusCode::BAD_GATEWAY, e.message().to_owned()),
            })
    })
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            "ttxd has not answered: refresh to see what it runs with".to_owned(),
        )
    })??;
    state
        .event(
            &headers,
            if restart {
                "restart-requested"
            } else {
                "configuration-saved"
            },
            "ttxd",
        )
        .detail(format!("Settings submitted: {count}"))
        .publish(state.store())
        .await;
    Ok(Json(json!({ "restart": restart })))
}

/// Do not send a destructive request without a selection from a compatible daemon.
fn preview_selection(form: &Value) -> Result<String, (StatusCode, String)> {
    form["selection"]
        .as_str()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_owned)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "Preview this selection again before deleting.".into(),
            )
        })
}

/// Reset the daemon's store, once `reset the store` is typed: everything recorded goes and
/// the daemon starts itself again. It answers before it stops.
async fn reset(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    if form["confirm"].as_str() != Some("reset the store") {
        return Err((
            StatusCode::BAD_REQUEST,
            "type `reset the store` to confirm".to_owned(),
        ));
    }
    let (login, approver) = state.deleting(access(&headers)).ok_or_else(|| {
        (
            StatusCode::FORBIDDEN,
            "leave to delete has ended".to_owned(),
        )
    })?;
    let request = ResetStoreRequest {
        preview_selection: preview_selection(&form)?,
        dashboard_login: Some(login),
        approver_login_uid: approver,
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        connect_shared()
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
            .reset_store(request)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.message().to_owned()))
    })
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            "ttxd has not answered: refresh to see whether the store was reset".to_owned(),
        )
    })??;
    state
        .event(&headers, "store-reset", "Recording store")
        .publish(state.store())
        .await;
    Ok(Json(json!({ "reset": true })))
}

/// The longest a day is, with the hour a clock going back adds, in milliseconds.
const DAY_MS: u64 = 25 * 3_600_000;

/// When the recordings a prune form asks to delete started, since and before, in Unix
/// milliseconds: every one before `now_ms` where it says `all` and was confirmed by the words
/// `delete everything`, else those of the day it names, confirmed by typing that day. The
/// day's ends are the browser's, whose midnight it is. None where it was not confirmed or
/// asks for more than a day.
fn prune_window(form: &Value, now_ms: u64) -> Option<(Option<u64>, u64)> {
    // Asking what would go deletes nothing, so nothing is typed for it.
    let preview = form["preview"].as_bool() == Some(true);
    let confirm = form["confirm"].as_str().unwrap_or_default();
    if form["all"].as_bool() == Some(true) {
        return (preview || confirm == "delete everything").then_some((None, now_ms));
    }
    let (since, before) = (form["since_ms"].as_u64()?, form["before_ms"].as_u64()?);
    let day = form["day"].as_str().filter(|day| !day.is_empty())?;
    ((preview || confirm == day) && since < before && before - since <= DAY_MS)
        .then_some((Some(since), before))
}

/// Delete every recording that started on a day, or every one there is, as the daemon's
/// prune does: those still being written are left, and counted.
async fn prune(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX));
    let (since, before) = prune_window(&form, now_ms).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "type the day, or `delete everything`, to confirm".to_owned(),
        )
    })?;
    let (login, approver) = state.deleting(access(&headers)).ok_or_else(|| {
        (
            StatusCode::FORBIDDEN,
            "leave to delete has ended".to_owned(),
        )
    })?;
    // A preview lists what would go, by the same choosing, and deletes nothing.
    let preview = form["preview"].as_bool() == Some(true);
    let request = PruneRecordingsRequest {
        delete: !preview,
        preview_reset: preview && form["reset"].as_bool() == Some(true),
        preview_selection: if preview {
            String::new()
        } else {
            preview_selection(&form)?
        },
        filters: Some(Default::default()),
        started_since_ms: since,
        started_before_ms: Some(before),
        dashboard_login: Some(login),
        approver_login_uid: approver,
        ..Default::default()
    };
    let gateway = |e: tonic::Status| (StatusCode::BAD_GATEWAY, e.message().to_owned());
    // Long: a store's every recording is deleted a batch at a time. A page that gives up
    // stops it; what was deleted by then stays deleted.
    tokio::time::timeout(Duration::from_secs(600), async {
        let mut events = connect_shared()
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
            .prune_recordings(request)
            .await
            .map_err(gateway)?
            .into_inner();
        let mut selection = String::new();
        let (mut deleted, mut refused, mut still_written) = (0u64, 0u64, 0usize);
        // Of what went or would go: its size, and how many of each kind by where it is kept.
        let (mut bytes, mut shells, mut runs) = (0u64, 0u64, 0u64);
        while let Some(event) = events.message().await.map_err(gateway)? {
            match event.event {
                Some(prune_event::Event::Recording(r)) if r.refused.is_empty() => {
                    deleted += 1;
                    bytes += r.bytes;
                    shells += u64::from(r.key.starts_with("owned/"));
                    runs += u64::from(r.key.starts_with("runs/"));
                }
                Some(prune_event::Event::Recording(_)) => refused += 1,
                Some(prune_event::Event::Summary(summary)) => {
                    still_written = summary.still_written.len();
                    selection = summary.selection;
                }
                _ => {}
            }
        }
        if !preview {
            state.event(&headers,"recordings-pruned","Recording store")
                .detail(format!("Deleted: {deleted} · refused: {refused} · still being written: {still_written}")).publish(state.store()).await;
        }
        Ok(Json(json!({
            "deleted": deleted, "refused": refused, "still_written": still_written,
            "preview": preview, "selection": selection, "bytes": bytes.to_string(), "shells": shells, "runs": runs,
            "terminals": deleted - shells - runs,
        })))
    })
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            "stopped after ten minutes: what was deleted by then is gone; run it again for the rest"
                .to_owned(),
        )
    })?
}

/// Whether `confirm` is the last six bytes of an id longer than six.
fn confirmed(id: &str, confirm: Option<&str>) -> bool {
    id.len() > 6
        && id
            .get(id.len() - 6..)
            .is_some_and(|tail| confirm == Some(tail))
}

/// Name a session, or with an empty label take its name away.
async fn label(Json(form): Json<Value>) -> Reply {
    let text = |name: &str| {
        form[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("invalid {name}")))
    };
    let request = SetLabelRequest {
        recording: text("recording")?,
        label: text("label")?,
    };
    dashboard_call(async {
        connect_shared()?.set_label(request).await?;
        Ok(json!({}))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_is_sent_on_by_a_page_only_its_user_reads() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let directory = home.path().join(".cache/ttx");
        let url = "https://ttx.example.net/#code=ABCD-EFGH";
        let page = redirect_page(&directory, url).unwrap();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&directory), 0o700);
        assert_eq!(mode(&page), 0o600);
        let text = std::fs::read_to_string(&page).unwrap();
        assert!(
            text.contains(&format!("location.replace(\"{url}\")")),
            "{text}"
        );
        assert!(
            text.contains(&format!("content=\"0; url={url}\"")),
            "{text}"
        );
        // A second run's page is its own, and the first is left to its timer.
        let second = redirect_page(&directory, url).unwrap();
        assert_ne!(page, second);
        assert!(page.exists());
        // Nothing that would need escaping is written into a page.
        assert!(redirect_page(&directory, "https://a\"><script>").is_err());
    }

    #[test]
    fn a_day_or_everything_is_deleted_only_when_typed_and_never_more_than_a_day_by_its_name() {
        let day = |confirm: &str, since: u64, before: u64| json!({"day": "2026-12-05", "confirm": confirm, "since_ms": since, "before_ms": before});
        let hour = 3_600_000;
        assert_eq!(
            prune_window(&day("2026-12-05", 1000, 1000 + 24 * hour), 9),
            Some((Some(1000), 1000 + 24 * hour))
        );
        assert_eq!(prune_window(&day("2026-12-04", 1000, 2000), 9), None);
        assert_eq!(prune_window(&day("", 1000, 2000), 9), None);
        assert_eq!(
            prune_window(&day("2026-12-05", 1000, 1000 + 26 * hour), 9),
            None,
            "a day's name does not delete two days"
        );
        assert_eq!(prune_window(&day("2026-12-05", 2000, 1000), 9), None);
        let all = |confirm: &str| json!({"all": true, "confirm": confirm});
        assert_eq!(prune_window(&all("delete everything"), 9), Some((None, 9)));
        assert_eq!(prune_window(&all("everything"), 9), None);
        assert_eq!(prune_window(&json!({"all": true}), 9), None);
        // What would go is asked without the words; the day's bounds are held to all the same.
        assert_eq!(
            prune_window(&json!({"all": true, "preview": true}), 9),
            Some((None, 9))
        );
        assert_eq!(
            prune_window(
                &json!({"day": "2026-12-05", "since_ms": 1000, "before_ms": 2000, "preview": true}),
                9
            ),
            Some((Some(1000), 2000))
        );
        assert_eq!(
            prune_window(
                &json!({"day": "2026-12-05", "since_ms": 2000, "before_ms": 1000, "preview": true}),
                9
            ),
            None
        );
        // Everything is never asked for by a day's form.
        assert_eq!(
            prune_window(
                &json!({"day": "delete everything", "confirm": "delete everything"}),
                9
            ),
            None
        );
    }

    #[test]
    fn deleting_needs_the_typed_tail_even_where_it_splits_a_character() {
        assert!(confirmed("abcdefgh", Some("cdefgh")));
        assert!(!confirmed("abcdefgh", None));
        assert!(!confirmed("abcdef", Some("abcdef")));
        // The last six bytes begin inside the crab: no tail, so nothing confirms.
        assert!(!confirmed("🦀abcde", None));
    }

    #[test]
    fn live_close_reason_respects_the_wire_limit_and_character_boundary() {
        assert_eq!(live_close_reason("x".repeat(150)), "x".repeat(100));
        let prefix = "🦀".repeat(30);
        let exact = format!("{prefix}abc");
        assert_eq!(live_close_reason(exact.clone()), exact);
        let valid = format!("{prefix}é");
        assert_eq!(live_close_reason(format!("{valid}🦀")), valid);
    }

    #[test]
    fn the_feed_is_25_commands_unless_asked_and_250_at_most() {
        let asked = |n: &str| HashMap::from([("commands".to_owned(), n.to_owned())]);
        assert_eq!(feed_size(&HashMap::new()), 25);
        assert_eq!(feed_size(&asked("100")), 100);
        assert_eq!(feed_size(&asked("9999")), 250);
        assert_eq!(feed_size(&asked("0")), 1);
        assert_eq!(feed_size(&asked("many")), 25);
        // Commands that had no terminal are in the feed unless it is asked without them.
        let runs = |v: &str| feed_runs(&HashMap::from([("runs".to_owned(), v.to_owned())]));
        assert!(feed_runs(&HashMap::new()) && runs("1") && !runs("0"));
    }

    #[test]
    fn dashboard_ids_have_one_wire_spelling_and_require_sixteen_bytes() {
        const ID: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
        let bytes = ID.parse::<Id>().unwrap().to_bytes();
        assert_eq!(id_string(&bytes).as_deref(), Some(ID));
        assert_eq!(id_string(&bytes[..15]), None);
        assert_eq!(parse_id(ID).unwrap(), bytes);
        for invalid in [
            ID.to_ascii_uppercase(),
            ID.replace('-', ""),
            Id::from_bytes(bytes).to_legacy(),
        ] {
            assert_eq!(parse_id(&invalid).unwrap_err().0, StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn dashboard_commands_keep_precise_timestamps_and_open_state() {
        let start_ns = 1_762_345_678_901_234_567;
        let mut command = StoreCommand {
            start_ns,
            ..Default::default()
        };
        let running = command_json(&command);
        assert_eq!(running["started_ns"], "1762345678901234567");
        assert_eq!(running["started_ms"], 1_762_345_678_901u64);
        assert_eq!(running["ended"], false);
        assert_eq!(running["end_reason"], "open");
        assert!(running["output_count_source"].is_null());
        assert!(running["ended_ms"].is_null());
        assert!(running["output_bytes"].is_null(), "not known");

        command.end_ns = Some(start_ns + 1_000_000);
        command.output_bytes = Some(0);
        let finished = command_json(&command);
        assert_eq!(finished["ended"], true);
        assert_eq!(finished["end_reason"], "unknown");
        assert_eq!(finished["availability"], "empty");
        assert_eq!(finished["output_count_source"], "terminal-bounds");
        assert_eq!(finished["output_bytes"], 0, "wrote nothing");
        assert_eq!(finished["ended_ms"], 1_762_345_678_902u64);
    }

    #[test]
    fn command_container_is_distinct_from_the_output_key() {
        let id = format!("podman:{}", "abcd".repeat(16));
        let mut command = StoreCommand {
            cid: Some(7),
            container: Some(id.clone()),
            ..Default::default()
        };
        let row = command_json(&command);
        assert_eq!(row["cid"], "7");
        assert_eq!(row["container"], id);
        assert_eq!(row["container_label"], "podman · abcdabcdabcd");
        command.container = Some("/private/cgroup/path".into());
        assert!(command_json(&command)["container"].is_null());
    }

    #[test]
    fn live_process_details_use_only_filtered_evidence_from_the_daemon() {
        let pid = std::process::id();
        let mut run = ttx_api::v1::Run {
            launcher: Some(ttx_api::v1::Process {
                pid: 1,
                comm: "launcher".into(),
                ..Default::default()
            }),
            commands: vec![ttx_api::v1::Process {
                pid,
                comm: "cmd".into(),
                container: Some(format!("docker:{}", "f".repeat(64))),
                ..Default::default()
            }],
            ..Default::default()
        };
        let old = run_json(&run);
        assert!(
            old["procs"][1]["command"].is_null(),
            "never read the current PID"
        );
        run.preview_by_pid
            .insert(pid, "tool --key (hidden)\nx".into());
        let json = run_json(&run);
        assert!(json["procs"][0]["command"].is_null());
        assert!(json["procs"][0]["container"].is_null());
        assert_eq!(json["procs"][1]["container_label"], "docker · ffffffffffff");
        assert_eq!(json["procs"][1]["command"], "tool --key (hidden)?x");
        assert_eq!(json["procs"][1]["name"], "cmd");
    }

    #[test]
    fn only_a_bound_paused_session_sends_a_timer_and_clock_updates_do_not_resend_sessions() {
        let mut t = ttx_api::v1::Terminal {
            id: vec![1; 16],
            untracked: true,
            pause_reason: ttx_api::v1::PauseReason::Timed.into(),
            pause_until_unix_ms: Some(12_000),
            ..Default::default()
        };
        let row = terminal_json(&t);
        assert_eq!(row["pause_reason"], "timed");
        assert_eq!(row["pause_until_ms"], 12_000);
        let mut sent = Sent::default();
        let message = |now: u64| json!({"report": {"sessions": [row], "pause_sample_ms": now}});
        assert!(sent.leave_out(&mut message(1000), false));
        let mut next = message(2000);
        assert!(!sent.leave_out(&mut next, false));
        assert!(next["report"].get("sessions").is_none());
        t.set_pause_reason(ttx_api::v1::PauseReason::Relay);
        assert!(terminal_json(&t)["pause_until_ms"].is_null());
        t.id.truncate(1);
        assert!(terminal_json(&t)["pause_reason"].is_null());
        assert!(terminal_json(&t)["recording"].is_null());
        t.id.clear();
        assert!(terminal_json(&t)["pause_reason"].is_null());
    }

    #[test]
    fn a_paused_or_unbound_terminal_lists_no_processes() {
        let leader = ttx_api::v1::Process {
            pid: 2,
            ppid: 1,
            pgid: 2,
            comm: "fish".into(),
            container: Some(format!("docker:{}", "1".repeat(64))),
            ..Default::default()
        };
        let mut terminal = ttx_api::v1::Terminal {
            id: vec![1; 16],
            session_leader: Some(leader.clone()),
            foreground_pgrp: 2,
            processes: vec![leader],
            ..Default::default()
        };
        let listed = terminal_json(&terminal);
        assert_eq!(listed["procs"][0]["role"], "parent");
        assert!(listed["procs"][0]["name"].is_null());
        assert_eq!(listed["procs"][1]["name"], "fish");
        assert_eq!(
            listed["procs"][1]["container_label"],
            "docker · 111111111111"
        );
        assert_eq!(listed["foreground"], "fish");
        for paused in [true, false] {
            terminal.untracked = paused;
            if !paused {
                terminal.id.clear();
            }
            let hidden = terminal_json(&terminal);
            assert_eq!(hidden["procs"], json!([]));
            assert_eq!(hidden["processes"], 0);
            assert!(hidden["foreground"].is_null());
            assert!(hidden["session"].is_null());
            assert!(!hidden.to_string().contains("docker"));
        }
    }

    #[test]
    fn a_visible_foreground_container_needs_no_guess_about_its_session_leader() {
        let id = format!("cri-o:{}", "7".repeat(64));
        let terminal = ttx_api::v1::Terminal {
            id: vec![1; 16],
            foreground_pgrp: 5,
            processes: vec![ttx_api::v1::Process {
                pid: 5,
                container: Some(id.clone()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let row = terminal_json(&terminal);
        assert!(row["session"].is_null());
        assert_eq!(row["procs"][0]["role"], "foreground");
        assert_eq!(row["procs"][0]["container"], id);
    }

    use axum::body::Body;
    use tower::ServiceExt;

    #[test]
    fn a_public_origin_must_be_a_bare_https_name() {
        use crate::cli::{Cli, Command, Dashboard};
        use clap::Parser;
        let listen = |list: &[&str]| {
            let line = ["ttx", "dashboard", "serve"].iter().chain(list);
            let Command::Dashboard {
                command: Dashboard::Serve(serve),
            } = Cli::try_parse_from(line)?.command
            else {
                anyhow::bail!("not `ttx dashboard serve`");
            };
            listen(serve)
        };
        assert_eq!(listen(&[]).unwrap(), (0, None));
        assert_eq!(
            listen(&["--origin", "https://a-1.example", "--port", "9"]).unwrap(),
            (9, Some("https://a-1.example".into()))
        );
        for bad in [
            &["--origin", "http://a.example", "--port", "9"][..],
            &["--origin", "https://", "--port", "9"],
            &["--origin", "https://a.example/x", "--port", "9"],
            &["--origin", "https://a b", "--port", "9"],
            &["--origin", "https://A.example", "--port", "9"],
            &["--origin", "https://a.example:443", "--port", "9"],
            &["--origin", "https://a.example.", "--port", "9"],
            &["--origin", "https://a.example", "--port", "0"],
            &["--origin", "https://a.example"],
            &["--port", "x"],
            &["--port"],
            &["extra"],
        ] {
            assert!(listen(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn access_needs_the_capability_exact_host_and_mutation_origin() {
        let mut logins = login::Logins::default();
        let now = Instant::now();
        let (_, monitor) = logins.signed_in(login::Grant::default(), now);
        let (_, manage) = logins.signed_in(
            login::Grant {
                scope: login::Scope::Manage,
                ..login::Grant::default()
            },
            now,
        );
        let (_, typist) = logins.signed_in(
            login::Grant {
                control: Some([7; 16]),
                ..login::Grant::default()
            },
            now,
        );
        let (_, deleter) = logins.signed_in(
            login::Grant {
                scope: login::Scope::Manage,
                delete: true,
                ..login::Grant::default()
            },
            now,
        );
        let app = router(Arc::new(Dashboard {
            port: 8080,
            host: "127.0.0.1:3000".into(),
            origin: "http://127.0.0.1:3000".into(),
            logins: Arc::new(Mutex::new(logins)),
            keys: None,
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(1),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        }));
        for (host, uri, token, origin, expected) in [
            ("other.test", "/api/status", "", None, StatusCode::FORBIDDEN),
            (
                "127.0.0.1:3000",
                "/api/recordings",
                "",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                "/api/sizes/owned/1000/id",
                "",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                "/api/status",
                "",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                "/api/activity",
                "",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                "/api/activity",
                &monitor,
                None,
                StatusCode::OK,
            ),
            (
                "127.0.0.1:3000",
                "/api/passkey/change",
                &manage,
                Some("http://other.test"),
                StatusCode::FORBIDDEN,
            ),
            // Typing a code in is what one does before having a session.
            (
                "127.0.0.1:3000",
                "/api/login",
                "",
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "127.0.0.1:3000",
                "/api/login",
                "",
                Some("http://other.test"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/retention",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/compact",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/compact",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // So is how long a key lives.
            (
                "127.0.0.1:3000",
                "/api/keys/extend",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            // A managing sign-in reaches it, as far as its empty body.
            (
                "127.0.0.1:3000",
                "/api/keys/extend",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // What is recorded is a managing sign-in's to change, as retention is.
            (
                "127.0.0.1:3000",
                "/api/level",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            // Naming a session is open to every signed-in viewer: each gets as far as its empty body.
            (
                "127.0.0.1:3000",
                "/api/label",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "127.0.0.1:3000",
                "/api/label",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // Only the naming route itself is open to it, not what lies beneath.
            (
                "127.0.0.1:3000",
                "/api/label/x",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            // A security key sign-in starts with no session; registering one takes leave.
            (
                "127.0.0.1:3000",
                "/api/passkey/begin",
                "",
                Some("http://127.0.0.1:3000"),
                StatusCode::OK,
            ),
            (
                "127.0.0.1:3000",
                "/api/passkey/finish",
                "",
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "127.0.0.1:3000",
                "/api/passkey/enrol/begin",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/passkey/enrol",
                "",
                Some("http://127.0.0.1:3000"),
                StatusCode::UNAUTHORIZED,
            ),
            // Typing into a terminal takes its own leave, which managing does not give
            // and a monitoring viewer may hold.
            (
                "127.0.0.1:3000",
                "/api/send",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/send",
                &typist,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                "127.0.0.1:3000",
                "/api/label",
                &typist,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // Deleting takes its own leave, which managing alone does not give.
            (
                "127.0.0.1:3000",
                "/api/delete",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/delete",
                &deleter,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // And resetting the store.
            (
                "127.0.0.1:3000",
                "/api/reset",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/reset",
                &deleter,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // So does deleting a day's recordings, or every one.
            (
                "127.0.0.1:3000",
                "/api/prune",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/prune",
                &deleter,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            // Ending its own session is open to a monitoring viewer too.
            (
                "127.0.0.1:3000",
                "/api/logout",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::OK,
            ),
        ] {
            let mut request = Request::builder()
                .uri(uri)
                .header(header::HOST, host)
                .header("x-ttx-access", token);
            if let Some(origin) = origin {
                request = request.method(Method::POST).header(header::ORIGIN, origin);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        // Typing a code in takes this origin, as every change does.
        let request = Request::builder()
            .uri("/api/login")
            .method(Method::POST)
            .header(header::HOST, "127.0.0.1:3000")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        // A send that is not plain text, or not the one this sign-in makes next, types nothing.
        for (body, expected) in [
            (
                r#"{"keys":"a\tb","enter":true,"send":0}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"keys":"a\u202eb","enter":true,"send":0}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"keys":"make","enter":true,"send":5}"#,
                StatusCode::CONFLICT,
            ),
            (r#"{"keys":"make","enter":true}"#, StatusCode::BAD_REQUEST),
        ] {
            let request = Request::builder()
                .uri("/api/send")
                .method(Method::POST)
                .header(header::HOST, "127.0.0.1:3000")
                .header(header::ORIGIN, "http://127.0.0.1:3000")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-ttx-access", &typist);
            let response = app
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{body}");
        }
    }

    /// Post JSON to a dashboard served at its public origin, as a browser there would.
    async fn post(app: &Router, path: &str, secret: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .uri(path)
            .method(Method::POST)
            .header(header::HOST, "ttx.example.net")
            .header(header::ORIGIN, "https://ttx.example.net")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-ttx-access", secret)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn a_change_needs_its_own_approval_and_ends_only_the_affected_sign_ins() {
        use passkey::{Action, Change};
        const ORIGIN: &str = "https://ttx.example.net";
        let kept = tempfile::tempdir().unwrap();
        let site = passkey::Verifier::new(ORIGIN, false).unwrap();
        let store = passkey::Store::open(kept.path(), site.host()).unwrap();
        let now = Instant::now();
        let mut logins = login::Logins::default();
        let (code, _) = logins
            .mint(3000, login::Grant::default(), now)
            .unwrap()
            .unwrap();
        let state = Arc::new(Dashboard {
            port: 8080,
            host: "ttx.example.net".into(),
            origin: ORIGIN.into(),
            logins: Arc::new(Mutex::new(logins)),
            keys: Some((site, store)),
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(4),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        let app = router(Arc::clone(&state));
        let store = &state.keys.as_ref().unwrap().1;
        let key = passkey::Passkey {
            name: "laptop".into(),
            id: vec![1],
            key: vec![2; 65],
            scope: login::Scope::Monitor,
            delete: false,
            created: 1,
        };
        store.enrol(&key).unwrap();
        store
            .begin(b"mine", login::Scope::Monitor, "security key laptop")
            .unwrap();
        store
            .begin(b"other", login::Scope::Monitor, "security key spare")
            .unwrap();
        let mint = |action| {
            let version = store.key("laptop").unwrap().1;
            let change = Change {
                name: "laptop".into(),
                version: version.clone(),
                action,
            };
            let approval = state
                .logins()
                .unwrap()
                .mint(
                    8080,
                    login::Grant {
                        change: Some(change),
                        ..Default::default()
                    },
                    Instant::now(),
                )
                .unwrap()
                .unwrap()
                .0;
            json!({"code":approval,"name":"laptop","version":version,"action":action})
        };
        let path = "/api/passkey/change";
        let stale = mint(Action::Revoke);
        let form = mint(Action::Delete);
        let mut wrong = form.clone();
        wrong["name"] = json!("another-key");
        assert_eq!(
            post(&app, path, "mine", wrong).await.0,
            StatusCode::FORBIDDEN
        );
        let mut wrong = form.clone();
        wrong["code"] = json!(code);
        assert_eq!(
            post(&app, path, "mine", wrong).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(&app, path, "", form.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let mut wrong = form.clone();
        wrong["action"] = json!("revoke");
        assert_eq!(
            post(&app, path, "mine", wrong).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(&app, "/api/login", "", form.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (status, result) = post(&app, path, "mine", form.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["signed_out"], true);
        assert_eq!(result["ended"], 1);
        assert_eq!(state.scope(b"mine"), None);
        assert_eq!(state.scope(b"other"), Some(login::Scope::Monitor));
        let reopened = passkey::Store::open(kept.path(), "ttx.example.net").unwrap();
        assert!(reopened.list()[0].delete);
        assert_eq!(
            post(&app, path, "other", stale).await.0,
            StatusCode::CONFLICT
        );
        for action in [Action::Manage, Action::Monitor, Action::Revoke] {
            store
                .begin_with(b"mine", login::Scope::Manage, true, "security key laptop")
                .unwrap();
            assert_eq!(
                post(&app, path, "other", mint(action)).await.0,
                StatusCode::OK
            );
            assert!(store.deleting(b"mine").is_none());
            assert!(store.list().iter().all(|k| !k.delete));
        }
        assert!(reopened.list().is_empty());

        // Reusing an approval is the fifth failed attempt. Sign-ins share the same limit.
        assert_eq!(
            post(&app, path, "other", form).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(&app, "/api/login", "", json!({"code":code})).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
        let events = health::activity(Some(&reopened)).unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events.front().unwrap().before, "monitor");
        assert_eq!(events.front().unwrap().after, "manage, delete");
        assert_eq!(events.back().unwrap().kind, "passkey-revoked");
        assert!(!serde_json::to_string(&events).unwrap().contains(&code));
    }

    #[tokio::test]
    async fn a_security_key_signs_in_by_what_it_proved_and_kept_sessions_end_when_revoked() {
        use passkey::testing::{AT, Key, UP, UV, client};
        const ORIGIN: &str = "https://ttx.example.net";
        let kept = tempfile::tempdir().unwrap();
        let site = passkey::Verifier::new(ORIGIN, false).unwrap();
        let store = passkey::Store::open(kept.path(), site.host()).unwrap();
        let now = Instant::now();
        let mut logins = login::Logins::default();
        let (code, _) = logins
            .mint(3000, login::Grant::default(), now)
            .unwrap()
            .unwrap();
        let state = Arc::new(Dashboard {
            port: 8080,
            host: "ttx.example.net".into(),
            origin: ORIGIN.into(),
            logins: Arc::new(Mutex::new(logins)),
            keys: Some((site, store)),
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(4),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        let app = router(Arc::clone(&state));
        let store = &state.keys.as_ref().unwrap().1;
        // A monitoring session is told no on a change; none at all is not let in.
        let may_change = |secret: String| {
            let app = app.clone();
            async move { post(&app, "/api/retention", &secret, json!({})).await.0 }
        };

        // The code root minted begins a session on disk when typed in, once,
        // and is offered a key while the dashboard has none.
        let (status, typed) = post(
            &app,
            "/api/login",
            "",
            json!({ "code": code.to_lowercase() }),
        )
        .await;
        assert_eq!(
            (status, &typed["manage"], &typed["offer"]),
            (StatusCode::OK, &json!(false), &json!(true))
        );
        let by_code = typed["secret"].as_str().unwrap().to_owned();
        assert_eq!(may_change(by_code.clone()).await, StatusCode::FORBIDDEN);
        assert_eq!(
            post(&app, "/api/login", "", json!({ "code": code }))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        // That session may register one key, under the first free default name.
        let key = Key::new();
        let begin = post(&app, "/api/passkey/enrol/begin", &by_code, json!({}))
            .await
            .1;
        assert_eq!(begin["name"], "passkey");
        let said = client(
            "webauthn.create",
            begin["challenge"].as_str().unwrap(),
            ORIGIN,
        );
        let made = json!({
            "client": passkey::encode(&said),
            "authenticator": passkey::encode(&key.created("ttx.example.net", UP | AT)),
        });
        assert_eq!(
            post(&app, "/api/passkey/enrol", &by_code, made.clone())
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            post(&app, "/api/passkey/enrol", &by_code, made).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(store.list().len(), 1);
        // A key has leave to delete only where the sign-in that registered it had.
        assert!(!store.list()[0].delete);
        // The key was registered by a monitoring code: make it one that may manage and delete.
        let events = health::activity(Some(store)).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "passkey-added");
        assert_eq!(events[0].after, "monitor");
        store.remove("passkey").unwrap();
        assert_eq!(
            health::activity(Some(store)).unwrap().back().unwrap().kind,
            "passkey-revoked"
        );
        let mut managing = passkey::Passkey {
            name: "yubikey".into(),
            id: key.id.clone(),
            key: key.point().to_vec(),
            scope: login::Scope::Manage,
            delete: true,
            created: 1,
        };
        store.enrol(&managing).unwrap();
        managing.name = "other".into();

        let sign_in = |flags: u8| {
            let app = app.clone();
            let key = &key;
            async move {
                let begin = post(&app, "/api/passkey/begin", "", json!({})).await.1;
                assert_eq!(begin["credentials"][0], passkey::encode(&key.id));
                let said = client("webauthn.get", begin["challenge"].as_str().unwrap(), ORIGIN);
                let data = key.data("ttx.example.net", flags);
                let answer = json!({
                    "id": passkey::encode(&key.id), "client": passkey::encode(&said),
                    "authenticator": passkey::encode(&data),
                    "signature": passkey::encode(&key.sign(&data, &said)),
                });
                (
                    post(&app, "/api/passkey/finish", "", answer.clone()).await,
                    answer,
                )
            }
        };
        // A touch alone reads, whatever the key was registered for.
        let ((status, touched), answer) = sign_in(UP).await;
        assert_eq!(
            (status, &touched["manage"]),
            (StatusCode::OK, &json!(false))
        );
        let touched = touched["secret"].as_str().unwrap().to_owned();
        assert_eq!(may_change(touched.clone()).await, StatusCode::FORBIDDEN);
        // The same answer again signs nobody in.
        assert_eq!(
            post(&app, "/api/passkey/finish", "", answer).await.0,
            StatusCode::UNAUTHORIZED
        );
        // A touch with the key's own check of its user may manage.
        let ((status, verified), _) = sign_in(UP | UV).await;
        assert_eq!(
            (status, &verified["manage"]),
            (StatusCode::OK, &json!(true))
        );
        let verified = verified["secret"].as_str().unwrap().to_owned();
        assert_eq!(may_change(verified.clone()).await, StatusCode::BAD_REQUEST);
        // The key was registered to delete too, and verified its user: it may, on record
        // by the head of its session's id. The touch alone may not.
        assert_eq!(state.deleting(touched.as_bytes()), None);
        let (record, approver) = state.deleting(verified.as_bytes()).expect("may delete");
        let session = store
            .sessions_now()
            .into_iter()
            .find(|session| session.delete)
            .expect("one session may delete");
        assert_eq!(record, format!("8080-{}", &session.id[..12]));
        assert_eq!(approver, None);
        // No user present, and a key nobody registered, are refused the same way.
        assert_eq!(sign_in(0).await.0.0, StatusCode::UNAUTHORIZED);
        let bad = json!({"id": passkey::encode(b"unknown"), "client": "", "authenticator": "", "signature": ""});
        assert_eq!(
            post(&app, "/api/passkey/finish", "", bad).await.0,
            StatusCode::UNAUTHORIZED
        );

        // Revoked on disk, every session is over at its next request, and typing
        // the spent code again does not bring one back.
        assert_eq!(store.revoke("all"), 3);
        for secret in [touched, verified, by_code.clone()] {
            assert_eq!(may_change(secret).await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            post(&app, "/api/login", "", json!({ "code": code }))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(may_change(by_code).await, StatusCode::UNAUTHORIZED);

        // A key registered by a sign-in that may delete is kept as one that may.
        store.remove("yubikey").unwrap();
        let grant = login::Grant {
            scope: login::Scope::Manage,
            delete: true,
            enrol: Some("deleter".into()),
            ..Default::default()
        };
        let (code, _) = state
            .logins
            .lock()
            .unwrap()
            .mint(8080, grant, Instant::now())
            .unwrap()
            .unwrap();
        let typed = post(&app, "/api/login", "", json!({ "code": code }))
            .await
            .1;
        let deleter = typed["secret"].as_str().unwrap().to_owned();
        let begin = post(&app, "/api/passkey/enrol/begin", &deleter, json!({}))
            .await
            .1;
        let said = client(
            "webauthn.create",
            begin["challenge"].as_str().unwrap(),
            ORIGIN,
        );
        let made = json!({
            "client": passkey::encode(&said),
            "authenticator": passkey::encode(&key.created("ttx.example.net", UP | AT)),
        });
        assert_eq!(
            post(&app, "/api/passkey/enrol", &deleter, made).await.0,
            StatusCode::OK
        );
        let kept = store.list();
        let kept = kept.iter().find(|key| key.name == "deleter").unwrap();
        assert!(kept.delete && kept.scope == login::Scope::Manage);
    }

    #[tokio::test]
    async fn a_typed_code_signs_in_with_the_leave_root_gave_and_wrong_ones_are_held_off() {
        let now = Instant::now();
        let mut logins = login::Logins::default();
        let grant = login::Grant {
            scope: login::Scope::Manage,
            delete: true,
            control: Some([7; 16]),
            approver: Some(1000),
            enrol: Some("yubikey".into()),
            change: None,
        };
        let (code, record) = logins.mint(3000, grant, now).unwrap().unwrap();
        let (other, _) = logins
            .mint(3000, login::Grant::default(), now)
            .unwrap()
            .unwrap();
        let state = Arc::new(Dashboard {
            port: 8080,
            host: "ttx.example.net".into(),
            origin: "https://ttx.example.net".into(),
            logins: Arc::new(Mutex::new(logins)),
            keys: None,
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(1),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        let app = router(Arc::clone(&state));
        let typed = json!({ "code": code.replace('-', "") });
        let (status, typed) = post(&app, "/api/login", "", typed).await;
        assert_eq!(
            (status, &typed["manage"], &typed["offer"]),
            (StatusCode::OK, &json!(true), &json!(false))
        );
        let secret = typed["secret"].as_str().unwrap().as_bytes();
        assert_eq!(
            state
                .controlling(secret)
                .map(|leave| (leave.login, leave.terminal, leave.approver)),
            Some((record.clone(), [7; 16], Some(1000)))
        );
        assert_eq!(state.deleting(secret), Some((record, Some(1000))));
        // Without a public origin no key is kept, so none may be registered.
        assert_eq!(state.enrolling(secret), None);

        // Five wrong codes, and the next is refused whatever it is.
        for _ in 0..5 {
            let wrong = post(&app, "/api/login", "", json!({ "code": "0000-0000" })).await;
            assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(
            post(&app, "/api/login", "", json!({ "code": other }))
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn one_leave_registers_one_key_however_many_arrive_at_once() {
        use passkey::testing::{AT, Key, UP, client};
        const ORIGIN: &str = "https://ttx.example.net";
        let kept = tempfile::tempdir().unwrap();
        let site = passkey::Verifier::new(ORIGIN, false).unwrap();
        let store = passkey::Store::open(kept.path(), site.host()).unwrap();
        let now = Instant::now();
        let mut logins = login::Logins::default();
        let (code, _) = logins
            .mint(3000, login::Grant::default(), now)
            .unwrap()
            .unwrap();
        let app = router(Arc::new(Dashboard {
            port: 8080,
            host: "ttx.example.net".into(),
            origin: ORIGIN.into(),
            logins: Arc::new(Mutex::new(logins)),
            keys: Some((site, store)),
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(4),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        }));
        // Signed in over HTTP, so the session is kept on disk as the middleware asks.
        let secret = post(&app, "/api/login", "", json!({ "code": code }))
            .await
            .1["secret"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut made = Vec::new();
        for _ in 0..2 {
            let begin = post(&app, "/api/passkey/enrol/begin", &secret, json!({}))
                .await
                .1;
            let said = client(
                "webauthn.create",
                begin["challenge"].as_str().unwrap(),
                ORIGIN,
            );
            made.push(json!({
                "client": passkey::encode(&said),
                "authenticator": passkey::encode(&Key::new().created("ttx.example.net", UP | AT)),
            }));
        }
        // Each on its own thread and runtime, so the two can truly overlap.
        let finishes: Vec<_> = made
            .into_iter()
            .map(|made| {
                let (app, secret) = (app.clone(), secret.clone());
                std::thread::spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap()
                        .block_on(post(&app, "/api/passkey/enrol", &secret, made))
                })
            })
            .collect();
        let mut statuses = Vec::new();
        for finish in finishes {
            let (status, kept) = finish.join().unwrap();
            if status == StatusCode::OK {
                assert_eq!(kept["name"], "passkey");
            }
            statuses.push(status);
        }
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::FORBIDDEN]);
        let store = passkey::Store::open(kept.path(), "ttx.example.net").unwrap();
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn a_key_takes_the_name_its_code_gave_or_the_first_free_default() {
        let kept = tempfile::tempdir().unwrap();
        let store = passkey::Store::open(kept.path(), "ttx.example.net").unwrap();
        assert_eq!(key_name(&store, Some("yubikey".into())), "yubikey");
        assert_eq!(key_name(&store, None), "passkey");
        for (id, name) in [(1, "passkey"), (3, "passkey-3")] {
            let key = passkey::Passkey {
                name: name.into(),
                id: vec![id],
                key: vec![4; 65],
                scope: login::Scope::Monitor,
                delete: false,
                created: 1,
            };
            store.enrol(&key).unwrap();
        }
        assert_eq!(key_name(&store, None), "passkey-2");
    }

    #[tokio::test]
    async fn event_stream_requires_origin_and_live_approval() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{Message as ClientMessage, client::IntoClientRequest};

        let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = tcp.local_addr().unwrap();
        let now = Instant::now();
        let mut logins = login::Logins::default();
        // A secret no sign-in holds.
        let pending = "0".repeat(64);
        let (_, approved) = logins.signed_in(login::Grant::default(), now);
        let state = Arc::new(Dashboard {
            port: 8080,
            host: addr.to_string(),
            origin: format!("http://{addr}"),
            logins: Arc::new(Mutex::new(logins)),
            keys: None,
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(1),
            sockets: Arc::new(tokio::sync::Semaphore::new(2)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        let app = router(Arc::clone(&state));
        let server = tokio::spawn(async { axum::serve(tcp, app).await });
        let endpoint = format!("ws://{addr}/api/events");
        let live = format!("ws://{addr}/api/live/{}", Id::now());
        for (endpoint, origin) in [
            (&endpoint, None),
            (&endpoint, Some("http://example.test")),
            (&live, None),
            (&live, Some("http://example.test")),
        ] {
            let mut request = endpoint.as_str().into_client_request().unwrap();
            if let Some(origin) = origin {
                request
                    .headers_mut()
                    .insert(header::ORIGIN, origin.parse().unwrap());
            }
            let result = tokio_tungstenite::connect_async(request).await;
            assert!(
                matches!(result, Err(tokio_tungstenite::tungstenite::Error::Http(response))
                if response.status() == StatusCode::FORBIDDEN)
            );
        }
        // A login nobody approved is told so before the daemon is asked for anything.
        let mut request = live.into_client_request().unwrap();
        request
            .headers_mut()
            .insert(header::ORIGIN, state.origin.parse().unwrap());
        let (mut refused, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        refused
            .send(ClientMessage::Text(pending.clone().into()))
            .await
            .unwrap();
        assert!(
            matches!(refused.next().await.unwrap().unwrap(), ClientMessage::Close(Some(frame))
            if frame.reason == "Dashboard session expired")
        );
        let mut request = endpoint.into_client_request().unwrap();
        request
            .headers_mut()
            .insert(header::ORIGIN, state.origin.parse().unwrap());
        let (mut blocked, _) = tokio_tungstenite::connect_async(request.clone())
            .await
            .unwrap();
        blocked
            .send(ClientMessage::Text(pending.into()))
            .await
            .unwrap();
        assert!(
            matches!(blocked.next().await.unwrap().unwrap(), ClientMessage::Close(Some(frame))
            if frame.code == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy)
        );

        let (mut viewer, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        viewer
            .send(ClientMessage::Text(approved.clone().into()))
            .await
            .unwrap();
        let first = viewer.next().await.unwrap().unwrap().into_text().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&first).unwrap()["manage"],
            false
        );
        // Asking for all of it again keeps the stream open: it ends only by the sign-in below.
        viewer
            .send(ClientMessage::Text("whole".into()))
            .await
            .unwrap();
        state.logins.lock().unwrap().end(approved.as_bytes());
        assert!(
            matches!(viewer.next().await.unwrap().unwrap(), ClientMessage::Close(Some(frame))
            if frame.code == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy)
        );
        server.abort();
    }

    #[tokio::test]
    async fn a_built_in_file_is_kept_and_asked_after_by_its_hash_and_an_answer_is_not() {
        let app = router(Arc::new(Dashboard {
            port: 8080,
            host: "127.0.0.1:3000".into(),
            origin: "http://127.0.0.1:3000".into(),
            logins: Arc::new(Mutex::new(login::Logins::default())),
            keys: None,
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(1),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        }));
        let encoded = |uri: &str, held: Option<&str>, encoding: &str| {
            let mut request = Request::builder()
                .uri(uri)
                .header(header::ACCEPT_ENCODING, encoding)
                .header(header::HOST, "127.0.0.1:3000");
            if let Some(held) = held {
                request = request.header(header::IF_NONE_MATCH, held);
            }
            app.clone().oneshot(request.body(Body::empty()).unwrap())
        };
        let ask = |uri: &str, held: Option<&str>| encoded(uri, held, "identity");
        let first = ask("/dashboard.js", None).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(
            first.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        let tag = first.headers()[header::ETAG].to_str().unwrap().to_owned();
        assert_eq!(first.headers()[header::VARY], "Accept-Encoding");
        let compressed = encoded("/dashboard.js", Some(&tag), "gzip, Zstd;q=0.8")
            .await
            .unwrap();
        assert_eq!(compressed.status(), StatusCode::OK);
        assert_eq!(compressed.headers()[header::CONTENT_ENCODING], "zstd");
        let compressed_tag = compressed.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_owned();
        assert_ne!(compressed_tag, tag);
        let raw = axum::body::to_bytes(first.into_body(), usize::MAX)
            .await
            .unwrap();
        let bytes = axum::body::to_bytes(compressed.into_body(), raw.len())
            .await
            .unwrap();
        assert_eq!(zstd::bulk::decompress(&bytes, raw.len()).unwrap(), raw);
        let cached = encoded("/dashboard.js", Some(&compressed_tag), "zstd")
            .await
            .unwrap();
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers()[header::VARY], "Accept-Encoding");
        let declined = encoded("/dashboard.js", Some(&compressed_tag), "zstd;q=0, *")
            .await
            .unwrap();
        assert_eq!(declined.status(), StatusCode::OK);
        assert_eq!(declined.headers()[header::ETAG], tag);
        assert!(!declined.headers().contains_key(header::CONTENT_ENCODING));
        for held in [tag.clone(), format!("\"other\", W/{tag}"), "*".into()] {
            let again = ask("/dashboard.js", Some(&held)).await.unwrap();
            assert_eq!(again.status(), StatusCode::NOT_MODIFIED, "{held}");
            assert!(
                axum::body::to_bytes(again.into_body(), 64)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(
            ask("/dashboard.js", Some("\"other\""))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        // Each file has its own tag, and the page itself is kept the same way.
        let page = ask("/", Some(&tag)).await.unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        assert_ne!(page.headers()[header::ETAG], tag.as_str());
        // What the API answers is never kept.
        let status = ask("/api/status", None).await.unwrap();
        assert_eq!(status.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[test]
    fn an_outage_still_serves_the_health_log_once_without_claiming_a_history_update() {
        let mut sent = Sent::default();
        let down = json!({"manage":false,"error":"daemon down"});
        let mut first = down.clone();
        assert!(sent.prepare(&mut first, true));
        assert!(first["report"]["notices"].is_array());
        assert!(first["report"].get("history").is_none());
        assert!(!sent.prepare(&mut down.clone(), true));
        let mut live = json!({"manage":false,"report":{"storage":{"raw_bytes":17}}});
        assert!(sent.prepare(&mut live, false));
        assert!(sent.prepare(&mut down.clone(), false));
        assert!(sent.prepare(&mut live, false));
        assert_eq!(live["report"]["storage"]["raw_bytes"], 17);
    }

    #[test]
    fn a_report_leaves_out_what_the_browser_already_has() {
        let mut sent = Sent::default();
        let message = |manage: bool, bytes: u64, managed: Option<&str>, history: bool| {
            let mut report = json!({
                "storage": {"raw_bytes": bytes},
                "sessions": [{"recording": "a", "managed": managed}],
                "running": [], "notices": [], "health_error": null,
            });
            if history {
                report["commands"] = json!([{"command": "ls"}]);
                report["history_error"] = Value::Null;
            }
            json!({"manage": manage, "report": report, "enrol": null})
        };
        let fields = |message: &Value| {
            let mut fields: Vec<_> = message["report"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
            fields.sort();
            fields
        };
        // The first report is whole, and says it is a history sample.
        let mut first = message(false, 1, Some("m"), true);
        assert!(sent.leave_out(&mut first, true));
        assert_eq!(
            fields(&first),
            [
                "commands",
                "health_error",
                "history",
                "history_error",
                "notices",
                "running",
                "sessions",
                "storage"
            ]
        );
        // Between samples the managed recording is not asked: as remembered, nothing changed.
        let mut quiet = message(false, 1, None, false);
        assert!(!sent.leave_out(&mut quiet, false));
        // A section that changed is sent alone.
        let mut grown = message(false, 2, None, false);
        assert!(sent.leave_out(&mut grown, false));
        assert_eq!(fields(&grown), ["storage"]);
        // A history sample with nothing new still goes, marked as one.
        let mut sample = message(false, 2, Some("m"), true);
        assert!(sent.leave_out(&mut sample, true));
        assert_eq!(fields(&sample), ["history"]);
        // A sign-in given more is sent every section again.
        let mut managing = message(true, 2, None, false);
        assert!(sent.leave_out(&mut managing, false));
        assert_eq!(
            fields(&managing),
            ["health_error", "notices", "running", "sessions", "storage"]
        );
        assert_eq!(managing["report"]["sessions"][0]["managed"], "m");
        // A report that failed is sent when it is news, and the one after it is whole.
        let mut failed = json!({"manage": true, "error": "daemon down", "enrol": null});
        assert!(sent.leave_out(&mut failed, false));
        assert!(!sent.leave_out(&mut failed.clone(), false));
        let mut back = message(true, 2, None, false);
        assert!(sent.leave_out(&mut back, false));
        assert_eq!(
            fields(&back),
            ["health_error", "notices", "running", "sessions", "storage"]
        );
    }
}
