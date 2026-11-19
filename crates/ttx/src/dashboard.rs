//! Loopback operator dashboard. The daemon retains authority over Unix credentials.

mod login;

use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use ttx_api::v1::{
    GetStorageRequest, ListStoreCommandsRequest, ListTerminalsRequest, SetRetentionRequest,
    StoreCommand, WatchHealthRequest, ttxd_client::TtxdClient,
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
}

/// Start the loopback dashboard or approve a browser session from the local CLI.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    const USAGE: &str =
        "usage: sudo ttx dashboard | sudo ttx dashboard approve CODE [--manage-retention]";
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    // SAFETY: geteuid has no preconditions.
    anyhow::ensure!(unsafe { libc::geteuid() } == 0, "{USAGE}");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let approval = match args {
        [] => None,
        [verb, code] if verb == "approve" => Some((code, login::Scope::Monitor)),
        [verb, code, option] if verb == "approve" && option == "--manage-retention" => {
            Some((code, login::Scope::Manage))
        }
        _ => anyhow::bail!(USAGE),
    };
    if let Some((code, scope)) = approval {
        runtime.block_on(login::confirm(code, scope))?;
        println!(
            "Approved dashboard login {code} for {}.",
            if scope == login::Scope::Manage {
                "monitoring and retention changes"
            } else {
                "read-only monitoring"
            }
        );
        return Ok(());
    }
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let host = address.to_string();
        let origin = format!("http://{host}");
        let port = address.port();
        let executable = std::env::current_exe()?;
        let executable = executable
            .to_str()
            .context("dashboard executable path is not UTF-8")?;
        let launcher = format!(
            "sudo '{}' dashboard approve",
            executable.replace('\'', "'\\''")
        );
        let (_directory, approvals) = login::SocketDir::bind(port)?;
        let logins = Arc::new(Mutex::new(login::Logins::default()));
        tokio::spawn(login::serve(approvals, port, Arc::clone(&logins)));
        eprintln!("Open {origin}");
        let state = Arc::new(Dashboard {
            host,
            origin,
            port,
            launcher,
            logins,
            requests: tokio::sync::Semaphore::new(4),
        });
        axum::serve(listener, router(state))
            .with_graceful_shutdown(async {
                use tokio::signal::unix::{SignalKind, signal};
                if let Ok(mut terminate) = signal(SignalKind::terminate()) {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {},
                        _ = terminate.recv() => {},
                    }
                } else {
                    let _ = tokio::signal::ctrl_c().await;
                }
            })
            .await?;
        Ok(())
    })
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
        .route("/api/status", get(status))
        .route("/api/terminals/{id}", get(terminal))
        .route("/api/commands/{id}/{*recording}", get(command))
        .route("/api/login", post(begin_login))
        .route("/api/login/{code}", post(check_login))
        .route("/api/logout", post(end_login))
        .route("/api/retention", post(retention))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), authorize))
        .layer(middleware::map_response(|mut response: Response| async move {
            let headers = response.headers_mut();
            headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
            headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
            headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
            headers.insert(header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'".parse().unwrap());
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
    if request.method() != Method::GET
        && headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            != Some(&state.origin)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(_request) = state.requests.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let path = request.uri().path();
    if path == "/api/login" || path.starts_with("/api/login/") {
        return next.run(request).await;
    }
    let scope = state
        .logins
        .lock()
        .ok()
        .and_then(|logins| logins.authorized(access(headers), Instant::now()));
    match scope {
        None => StatusCode::UNAUTHORIZED.into_response(),
        Some(login::Scope::Monitor) if path == "/api/retention" => {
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

async fn status() -> Reply {
    let report = tokio::time::timeout(Duration::from_secs(5), async {
        let mut daemon = crate::client::connect().await?;
        let mut sessions_client = daemon.clone();
        let mut history_client = daemon.clone();
        let mut health_client = daemon.clone();
        let (store, sessions, history, health) = tokio::join!(
            daemon.get_storage(GetStorageRequest {}),
            sessions_client.list_terminals(ListTerminalsRequest::default()),
            history_client.list_store_commands(ListStoreCommandsRequest {
                limit: 12,
                ..Default::default()
            }),
            recent_health(&mut health_client),
        );
        let storage = crate::client::storage_json(store?.into_inner());
        let sessions: Vec<_> = sessions?.into_inner().terminals.into_iter().map(|t| json!({
            "tty": t.index, "foreground": crate::client::foreground(&t).map(|p| &p.comm),
            "recording": id_string(&t.id), "session": t.session_leader.as_ref().map(|p| &p.comm),
            "owner": t.owner_uid, "processes": t.processes.len(), "paused": t.untracked,
        })).collect();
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
        let (notices, health_error) = match health {
            Ok(notices) => (notices, None),
            Err(error) => (Vec::new(), Some(error.message().to_owned())),
        };
        Ok::<_, anyhow::Error>(
            json!({ "storage": storage, "sessions": sessions, "commands": commands,
            "history_error": history_error, "notices": notices, "health_error": health_error }),
        )
    })
    .await;
    match report {
        Ok(Ok(report)) => Ok(Json(report)),
        Ok(Err(error)) => Err((StatusCode::BAD_GATEWAY, error.to_string())),
        Err(_) => Err((StatusCode::GATEWAY_TIMEOUT, "ttxd did not respond".into())),
    }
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
        "ended": command.end_ns.is_some(), "method": command.method, "output": command.output,
    })
}

/// Inspect an exact live generation then query only its canonical recording.
async fn terminal(Path(id): Path<String>) -> Reply {
    let recording_id = parse_id(&id)?;
    dashboard_call(async {
        let mut daemon = crate::client::connect().await?;
        let reply = daemon
            .list_terminals(ListTerminalsRequest {
                recording_id: Some(recording_id.clone()),
            })
            .await?;
        let terminal = reply
            .into_inner()
            .terminals
            .into_iter()
            .find(|t| t.id == recording_id)
            .ok_or_else(|| tonic::Status::not_found("This terminal is no longer active."))?;
        let key = terminal.managed_recording.as_deref().unwrap_or(&id);
        let history = daemon
            .list_store_commands(ListStoreCommandsRequest {
                recording: Some(key.to_string()),
                limit: 40,
                ..Default::default()
            })
            .await;
        let (commands, history_error) = match history {
            Ok(reply) => (
                reply
                    .into_inner()
                    .commands
                    .iter()
                    .filter(|row| row.recording == key)
                    .map(command_json)
                    .collect(),
                None,
            ),
            Err(error) => (Vec::new(), Some(error.message().to_string())),
        };
        Ok(json!({
            "tty": terminal.index, "recording": key, "commands": commands,
            "foreground": crate::client::foreground(&terminal).map(|p| &p.comm),
            "history_error": history_error,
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use tower::ServiceExt;

    #[tokio::test]
    async fn access_needs_the_capability_exact_host_and_mutation_origin() {
        let mut logins = login::Logins::default();
        let now = Instant::now();
        let (pending, pending_secret) = logins.begin(3000, now).unwrap();
        let (approved, monitor) = logins.begin(3000, now).unwrap();
        assert!(logins.approve(&approved, login::Scope::Monitor, now));
        let app = router(Arc::new(Dashboard {
            host: "127.0.0.1:3000".into(),
            origin: "http://127.0.0.1:3000".into(),
            port: 3000,
            launcher: "sudo ttx dashboard approve".into(),
            logins: Arc::new(Mutex::new(logins)),
            requests: tokio::sync::Semaphore::new(1),
        }));
        let pending_path = format!("/api/login/{pending}");
        for (host, uri, token, origin, expected) in [
            ("other.test", "/api/status", "", None, StatusCode::FORBIDDEN),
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
    }
}
