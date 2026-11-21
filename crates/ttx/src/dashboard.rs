//! Loopback operator dashboard. The daemon retains authority over Unix credentials.

mod history;
mod login;

use std::future::IntoFuture;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use axum::extract::{DefaultBodyLimit, Path, Request, State, WebSocketUpgrade};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use ttx_api::v1::{
    GetStorageRequest, ListStoreCommandsRequest, ListTerminalsRequest, SetLabelRequest,
    SetRetentionRequest, StoreCommand, WatchCommandsRequest, WatchHealthRequest,
    WatchObservedLiveRequest, ttxd_client::TtxdClient,
};
use ttx_id::Id;

type Reply = Result<Json<Value>, (StatusCode, String)>;

struct Dashboard {
    host: String,
    origin: String,
    port: u16,
    launcher: String,
    logins: Arc<Mutex<login::Logins>>,
    requests: tokio::sync::Semaphore,
    command_epoch: AtomicU64,
    sockets: Arc<tokio::sync::Semaphore>,
    lives: Arc<tokio::sync::Semaphore>,
    replays: Arc<tokio::sync::Semaphore>,
}

/// Approve a browser session through its root-only local socket.
pub fn approve(args: &[String]) -> anyhow::Result<()> {
    const USAGE: &str =
        "usage: sudo ttx approve CODE [--manage-retention] [--control <ptsN | terminal id>]";
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "{USAGE}");
    let [code, rest @ ..] = args else {
        anyhow::bail!(USAGE);
    };
    let mut options = rest;
    let (mut scope, mut control) = (login::Scope::Monitor, None);
    loop {
        match options {
            [] => break,
            [option, rest @ ..] if option == "--manage-retention" => {
                scope = login::Scope::Manage;
                options = rest;
            }
            // Leave to type is for one terminal, named here by whoever approves.
            [option, terminal, rest @ ..] if option == "--control" && control.is_none() => {
                let id = crate::client::terminal_id(terminal)?;
                control = Some((
                    terminal,
                    <[u8; 16]>::try_from(id).map_err(|_| anyhow::anyhow!("invalid terminal id"))?,
                ));
                options = rest;
            }
            _ => anyhow::bail!(USAGE),
        }
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(login::confirm(code, scope, control.map(|(_, id)| id)))?;
    println!(
        "Approved dashboard login {code} for {}{}.",
        if scope == login::Scope::Manage {
            "monitoring and retention changes"
        } else {
            "read-only monitoring"
        },
        control.map_or_else(String::new, |(terminal, _)| format!(
            ", and for 15 minutes to type into {terminal}"
        ))
    );
    Ok(())
}

/// Read the fixed port and the public origin a reverse proxy serves the dashboard under.
fn listen(mut args: &[String]) -> anyhow::Result<(u16, Option<String>)> {
    const USAGE: &str = "usage: sudo ttx dashboard [--port PORT] [--origin https://NAME]";
    let (mut port, mut origin) = (0, None);
    while let [flag, value, rest @ ..] = args {
        match flag.as_str() {
            "--port" => port = value.parse().map_err(|_| anyhow::anyhow!(USAGE))?,
            // Only TLS may carry the session capability beyond this host.
            "--origin"
                if value.strip_prefix("https://").is_some_and(|name| {
                    // Browsers send the name lowercase and without the default port.
                    !name.is_empty()
                        && !name.ends_with('.')
                        && name.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b)
                        })
                }) =>
            {
                origin = Some(value.clone());
            }
            _ => anyhow::bail!(USAGE),
        }
        args = rest;
    }
    // The proxy needs a port it can be told in advance.
    anyhow::ensure!(args.is_empty() && (origin.is_none() || port != 0), USAGE);
    Ok((port, origin))
}

/// Start the loopback dashboard, preserving the original approval subcommand.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    match args {
        [verb, rest @ ..] if verb == "approve" => return approve(rest),
        [help] if help == "--help" => {
            println!(
                "usage: sudo ttx dashboard [--port PORT] [--origin https://NAME] | sudo ttx approve CODE [--manage-retention] [--control <ptsN | terminal id>]"
            );
            return Ok(());
        }
        _ => {}
    }
    let (port, public) = listen(args)?;
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "usage: sudo ttx dashboard");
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
        let (directory, approvals) = login::SocketDir::bind(port)?;
        let executable = std::env::current_exe()?;
        let launcher = match executable.to_str() {
            Some("/usr/bin/ttx" | "/usr/local/bin/ttx") => executable,
            _ => directory.launcher(&executable)?,
        };
        let launcher = format!("sudo {} approve", launcher.display());
        let logins = Arc::new(Mutex::new(login::Logins::default()));
        tokio::spawn(login::serve(approvals, port, Arc::clone(&logins)));
        eprintln!("Open {origin}");
        let state = Arc::new(Dashboard {
            host,
            origin,
            port,
            launcher,
            logins,
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(4),
            sockets: Arc::new(tokio::sync::Semaphore::new(4)),
            // The daemon lets root follow two terminals at once.
            lives: Arc::new(tokio::sync::Semaphore::new(2)),
            replays: Arc::new(tokio::sync::Semaphore::new(2)),
        });
        tokio::spawn(watch_command_index(Arc::clone(&state)));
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
    Router::new()
        .route("/", get(|| async { Html(include_str!("dashboard/index.html")) }))
        .route("/dashboard.css", get(|| async {
            ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], include_str!("dashboard/dashboard.css"))
        }))
        .route("/dashboard.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("dashboard/dashboard.js"))
        }))
        .route("/player.js", get(|| async {
            ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], include_str!("dashboard/player/asciinema-player.min.js"))
        }))
        .route("/player.css", get(|| async {
            ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], include_str!("dashboard/player/asciinema-player.css"))
        }))
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/live/{id}", get(live))
        .route("/api/history", get(history::commands))
        .route("/api/recordings", get(history::recordings))
        .route("/api/sessions", get(history::sessions))
        .route("/api/search", get(history::search))
        .route("/api/replay/{*recording}", get(history::replay))
        .route("/api/terminals/{id}", get(terminal))
        .route("/api/commands/{id}/{*recording}", get(command))
        .route("/api/login", post(begin_login))
        .route("/api/login/{code}", post(check_login))
        .route("/api/logout", post(end_login))
        .route("/api/retention", post(retention))
        .route("/api/label", post(label))
        .route("/api/send", post(send))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), authorize))
        .layer(middleware::map_response_with_state(Arc::clone(&state), |State(state): State<Arc<Dashboard>>, mut response: Response| async move {
            let headers = response.headers_mut();
            headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
            headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
            if state.origin.starts_with("https://") {
                headers.insert(header::STRICT_TRANSPORT_SECURITY, "max-age=31536000".parse().unwrap());
            }
            headers.insert(header::CONTENT_SECURITY_POLICY,
                format!("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' {}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", state.origin.replacen("http", "ws", 1)).parse().unwrap());
            response
        }))
        .with_state(state)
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
    if path == "/api/login" || path.starts_with("/api/login/") {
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
    match scope {
        None => StatusCode::UNAUTHORIZED.into_response(),
        // Monitoring reads. Whatever changes something, bar ending the session itself, is managing.
        Some(login::Scope::Monitor) if request.method() != Method::GET && path != "/api/logout" => {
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

async fn begin_login(State(state): State<Arc<Dashboard>>) -> Reply {
    let (code, secret) = state
        .logins
        .lock()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "dashboard login unavailable".into(),
            )
        })?
        .begin(state.port, Instant::now())
        .map_err(|e| (StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    let approval = format!("{} {}", state.launcher, code);
    Ok(Json(
        json!({"code": code, "secret": secret, "approval": approval}),
    ))
}

async fn check_login(
    State(state): State<Arc<Dashboard>>,
    Path(code): Path<String>,
    headers: axum::http::HeaderMap,
) -> Reply {
    let scope = state
        .logins
        .lock()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "dashboard login unavailable".into(),
            )
        })?
        .pending(&code, access(&headers), Instant::now())
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                "dashboard login expired or invalid".into(),
            )
        })?;
    Ok(Json(
        json!({"approved": scope.is_some(), "manage": scope == Some(login::Scope::Manage)}),
    ))
}

async fn end_login(State(state): State<Arc<Dashboard>>, headers: axum::http::HeaderMap) -> Reply {
    state
        .logins
        .lock()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "dashboard login unavailable".into(),
            )
        })?
        .end(access(&headers));
    Ok(Json(json!({})))
}

impl Dashboard {
    /// The terminal this session may type into now, if any.
    fn controlling(&self, secret: &[u8]) -> Option<login::Controlling> {
        self.logins.lock().ok()?.controlling(secret, Instant::now())
    }

    /// Recheck the capability against the launcher’s current login records.
    fn scope(&self, secret: &[u8]) -> Option<login::Scope> {
        self.logins.lock().ok()?.authorized(secret, Instant::now())
    }
}

/// Accept a bounded connection after middleware verifies its Host and Origin.
async fn events(State(state): State<Arc<Dashboard>>, upgrade: WebSocketUpgrade) -> Response {
    let Ok(slot) = Arc::clone(&state.sockets).try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    upgrade
        .max_message_size(128)
        .max_frame_size(128)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            stream_events(state, socket).await;
        })
}

/// Push changes in capture and storage snapshots, with indexed queries at a lower cadence.
async fn stream_events(state: Arc<Dashboard>, mut socket: WebSocket) {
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
    let mut last = None;
    loop {
        tokio::select! {
            frame = socket.recv() => match frame {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                _ => break,
            },
            _ = ticks.tick() => {}
        }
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
        let current = state.command_epoch.load(Ordering::Relaxed);
        status = (status + 1) % 10;
        let changed = epoch != current && Instant::now() >= history_ready;
        if !changed && status != 1 {
            continue;
        }
        let include_history = changed || Instant::now() >= history_at;
        if include_history {
            history_at = Instant::now() + Duration::from_secs(10);
        }
        let gathering = Instant::now();
        let report = snapshot(include_history)
            .await
            .map(
                |Json(report)| json!({ "manage": scope == login::Scope::Manage, "report": report }),
            )
            .unwrap_or_else(
                |(_, error)| json!({ "manage": scope == login::Scope::Manage, "error": error }),
            );
        // The terminal this session may type into, how long for, and its next send's number.
        let mut report = report;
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
        // Send history samples even if unchanged so open command details can refresh.
        if include_history || last.as_ref() != Some(&report) {
            if !send_event(&mut socket, Message::Text(report.to_string().into())).await {
                break;
            }
            last = Some(report);
        }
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
            // A close reason holds 123 bytes at most.
            let reason: String = reason.chars().take(100).collect();
            let _ = send_event(
                &mut socket,
                Message::Close(Some(CloseFrame {
                    code: close_code::NORMAL,
                    reason: reason.into(),
                })),
            )
            .await;
        })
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
        Ok(Err(error)) => {
            return error
                .downcast_ref::<tonic::Status>()
                .map_or_else(|| error.to_string(), |status| status.message().to_owned());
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

async fn status() -> Reply {
    snapshot(true).await
}

/// Sample live daemon data and optionally the latest batch from the index.
async fn snapshot(include_history: bool) -> Reply {
    dashboard_call(async {
        let mut daemon = crate::client::connect().await?;
        let mut sessions_client = daemon.clone();
        let mut history_client = daemon.clone();
        let mut health_client = daemon.clone();
        let (store, sessions, history, health) = tokio::join!(
            daemon.get_storage(GetStorageRequest {}),
            sessions_client.list_terminals(ListTerminalsRequest {
                resolve_managed: include_history,
                ..Default::default()
            }),
            async {
                if include_history {
                    Some(
                        history_client
                            .list_store_commands(ListStoreCommandsRequest {
                                limit: 8,
                                ..Default::default()
                            })
                            .await,
                    )
                } else {
                    None
                }
            },
            recent_health(&mut health_client),
        );
        let storage = crate::client::storage_json(store?.into_inner());
        let sessions: Vec<_> = sessions?
            .into_inner()
            .terminals
            .into_iter()
            .map(|t| {
                json!({
                    "tty": t.index, "foreground": crate::client::foreground(&t).map(|p| &p.comm),
                    "recording": id_string(&t.id), "managed": t.managed_recording,
                    "session": t.session_leader.as_ref().map(|p| &p.comm),
                    "owner": t.owner_uid, "processes": t.processes.len(), "paused": t.untracked,
                    "label": t.label,
                })
            })
            .collect();
        let (notices, health_error) = match health {
            Ok(notices) => (notices, None),
            Err(error) => (Vec::new(), Some(error.message().to_owned())),
        };
        let mut report = json!({ "storage": storage, "sessions": sessions,
            "notices": notices, "health_error": health_error });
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
    id.parse::<Id>()
        .ok()
        .filter(|parsed| parsed.to_string() == id)
        .map(|parsed| parsed.to_bytes().to_vec())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "invalid recording or command ID".into(),
            )
        })
}

fn command_json(command: &StoreCommand) -> Value {
    json!({
        "id": id_string(&command.id), "recording": command.recording,
        "command": command.text, "directory": command.cwd, "exit": command.exit,
        "started_ms": command.start_ns / 1_000_000,
        "started_ns": command.start_ns.to_string(),
        "ended_ms": command.end_ns.map(|ns| ns / 1_000_000),
        "ended": command.end_ns.is_some(), "method": command.method, "output": command.output,
    })
}

/// Inspect an exact live generation and return its canonical recording.
async fn terminal(Path(id): Path<String>) -> Reply {
    let recording_id = parse_id(&id)?;
    dashboard_call(async {
        let mut daemon = crate::client::connect().await?;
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
            "foreground": crate::client::foreground(&terminal).map(|p| &p.comm),
        }))
    })
    .await
}

/// Retrieve one invocation, with the daemon's indexed output preview.
async fn command(Path((id, recording)): Path<(String, String)>) -> Reply {
    let id = parse_id(&id)?;
    dashboard_call(async {
        let mut daemon = crate::client::connect().await?;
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

async fn dashboard_call(call: impl Future<Output = anyhow::Result<Value>>) -> Reply {
    match tokio::time::timeout(Duration::from_secs(5), call).await {
        Ok(Ok(value)) => Ok(Json(value)),
        Ok(Err(error)) => {
            let code = match error
                .downcast_ref::<tonic::Status>()
                .map(tonic::Status::code)
            {
                Some(tonic::Code::NotFound) => StatusCode::NOT_FOUND,
                Some(tonic::Code::InvalidArgument) => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_GATEWAY,
            };
            Err((code, error.to_string()))
        }
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "ttxd did not respond".into())),
    }
}

async fn recent_health(
    client: &mut TtxdClient<tonic::transport::Channel>,
) -> Result<Vec<Value>, tonic::Status> {
    let mut stream = client
        .watch_health(WatchHealthRequest::default())
        .await?
        .into_inner();
    let mut notices = Vec::new();
    let collected = tokio::time::timeout(Duration::from_millis(100), async {
        while let Some(event) = stream.message().await? {
            notices.push(json!({
                "kind": event.kind, "message": event.text, "time_ms": event.unix_ns / 1_000_000,
            }));
        }
        Ok::<_, tonic::Status>(())
    })
    .await;
    if let Ok(result) = collected {
        result?;
    }
    notices.reverse();
    notices.truncate(12);
    Ok(notices)
}

async fn retention(Json(form): Json<Value>) -> Reply {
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
        confirm_lower_caps: form["confirm_lower_caps"].as_bool().unwrap_or(false),
    };
    let mut daemon = tokio::time::timeout(Duration::from_secs(3), crate::client::connect())
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "ttxd did not respond".into()))?
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let res = daemon.set_retention(request).await.map_err(|e| {
        let status = match e.code() {
            tonic::Code::InvalidArgument => StatusCode::BAD_REQUEST,
            tonic::Code::Aborted | tonic::Code::FailedPrecondition => StatusCode::CONFLICT,
            tonic::Code::PermissionDenied => StatusCode::FORBIDDEN,
            _ => StatusCode::BAD_GATEWAY,
        };
        (status, e.message().to_owned())
    })?;
    Ok(Json(crate::client::storage_json(res.into_inner())))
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
    let request = ttx_api::v1::SendInputRequest {
        terminal: leave.terminal.to_vec(),
        data,
        wait_ms: 5000,
        dashboard_login: Some(leave.code),
        approver_login_uid: leave.approver,
    };
    let mut daemon = tokio::time::timeout(Duration::from_secs(3), crate::client::connect())
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "ttxd did not respond".into()))?
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let reply = daemon.send_input(request).await.map_err(|e| {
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
        crate::client::connect().await?.set_label(request).await?;
        Ok(json!({}))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[test]
    fn a_public_origin_must_be_a_bare_https_name() {
        let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(listen(&[]).unwrap(), (0, None));
        assert_eq!(
            listen(&args(&["--origin", "https://a-1.example", "--port", "9"])).unwrap(),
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
            &["--origin", "https://a.example"],
            &["--port", "x"],
            &["--port"],
            &["extra"],
        ] {
            assert!(listen(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn access_needs_the_capability_exact_host_and_mutation_origin() {
        let mut logins = login::Logins::default();
        let now = Instant::now();
        let (pending, pending_secret) = logins.begin(3000, now).unwrap();
        let (approved, monitor) = logins.begin(3000, now).unwrap();
        assert!(logins.approve(&approved, login::Scope::Monitor, None, now));
        let (managing, manage) = logins.begin(3000, now).unwrap();
        assert!(logins.approve(&managing, login::Scope::Manage, None, now));
        let (typing, typist) = logins.begin(3000, now).unwrap();
        assert!(logins.approve(&typing, login::Scope::Monitor, Some(([7; 16], None)), now));
        let app = router(Arc::new(Dashboard {
            host: "127.0.0.1:3000".into(),
            origin: "http://127.0.0.1:3000".into(),
            port: 3000,
            launcher: "sudo ttx approve".into(),
            logins: Arc::new(Mutex::new(logins)),
            command_epoch: AtomicU64::new(0),
            requests: tokio::sync::Semaphore::new(1),
            sockets: Arc::new(tokio::sync::Semaphore::new(1)),
            lives: Arc::new(tokio::sync::Semaphore::new(1)),
            replays: Arc::new(tokio::sync::Semaphore::new(1)),
        }));
        let pending_path = format!("/api/login/{pending}");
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
                "/api/status",
                "",
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                "/api/status",
                &pending_secret,
                None,
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                &pending_path,
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "127.0.0.1:3000",
                &pending_path,
                &pending_secret,
                Some("http://127.0.0.1:3000"),
                StatusCode::OK,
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
            // Naming a session is a change too; a managing viewer gets as far as its empty body.
            (
                "127.0.0.1:3000",
                "/api/label",
                &monitor,
                Some("http://127.0.0.1:3000"),
                StatusCode::FORBIDDEN,
            ),
            (
                "127.0.0.1:3000",
                "/api/label",
                &manage,
                Some("http://127.0.0.1:3000"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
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
                StatusCode::FORBIDDEN,
            ),
            // Ending its own session is the one thing a monitoring viewer may post.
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
        let (_, pending) = logins.begin(addr.port(), now).unwrap();
        let (code, approved) = logins.begin(addr.port(), now).unwrap();
        assert!(logins.approve(&code, login::Scope::Monitor, None, now));
        let state = Arc::new(Dashboard {
            host: addr.to_string(),
            origin: format!("http://{addr}"),
            port: addr.port(),
            launcher: "sudo ttx approve".into(),
            logins: Arc::new(Mutex::new(logins)),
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
        state.logins.lock().unwrap().end(approved.as_bytes());
        assert!(
            matches!(viewer.next().await.unwrap().unwrap(), ClientMessage::Close(Some(frame))
            if frame.code == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Policy)
        );
        server.abort();
    }
}
