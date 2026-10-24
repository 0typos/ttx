//! The control API server: tonic over a Unix socket on its own thread with
//! its own tokio runtime, so the drain loop stays a plain blocking loop.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use ttx_api::v1::ttxd_server::{Ttxd, TtxdServer};
use ttx_api::v1::{ListTerminalsReply, ListTerminalsRequest, SetTrackingReply, SetTrackingRequest};

use crate::live::Live;
use crate::sockets::Sockets;

pub type SharedLive = Arc<Mutex<Live>>;

/// A tracking change for the drain loop, which alone touches the kernel's
/// untracked set: there it is ordered against the bytes around it.
pub struct TrackRequest {
    /// The caller, from its socket credentials.
    pub pid: u32,
    pub uid: u32,
    /// The pts index asked for, or -1 for the caller's own terminal.
    pub index: i32,
    pub tracked: bool,
    pub reason: String,
    /// The pts indexes changed, target first, or why not.
    pub done: tokio::sync::oneshot::Sender<Result<Vec<i32>, String>>,
}

/// What `SetTracking` reaches: the drain loop, and a mirror of the set for
/// listings.
pub struct Tracking {
    pub untracked: Arc<Mutex<std::collections::HashSet<u64>>>,
    pub requests: std::sync::mpsc::Sender<TrackRequest>,
}

/// Reuse a socket snapshot this young: every listing costs root a walk of
/// every process's descriptors, and the socket is open to every user.
const SNAPSHOT_TTL: Duration = Duration::from_secs(1);

struct Service {
    live: SharedLive,
    /// The last snapshot; the async lock makes callers queue for one
    /// snapshot at a time instead of each taking a blocking thread.
    sockets: tokio::sync::Mutex<Option<(Instant, Arc<Sockets>)>>,
    tracking: Option<Tracking>,
}

impl Service {
    async fn sockets(&self) -> Result<Arc<Sockets>, Status> {
        let mut cached = self.sockets.lock().await;
        if let Some((at, s)) = cached.as_ref()
            && at.elapsed() < SNAPSHOT_TTL
        {
            return Ok(Arc::clone(s));
        }
        let fresh = tokio::task::spawn_blocking(|| Arc::new(Sockets::snapshot()))
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        *cached = Some((Instant::now(), Arc::clone(&fresh)));
        Ok(fresh)
    }
}

#[tonic::async_trait]
impl Ttxd for Service {
    async fn list_terminals(
        &self,
        _request: Request<ListTerminalsRequest>,
    ) -> Result<Response<ListTerminalsReply>, Status> {
        // Read /proc and the socket dump before taking the lock the drain
        // loop needs.
        let sockets = self.sockets().await?;
        let untracked = self.untracked_set();
        let mut terminals = self
            .live
            .lock()
            .map_err(|_| Status::internal("live model poisoned"))?
            .list(&sockets);
        for t in &mut terminals {
            t.untracked = untracked.contains(&t.tty_ptr);
        }
        Ok(Response::new(ListTerminalsReply { terminals }))
    }

    async fn set_tracking(
        &self,
        request: Request<SetTrackingRequest>,
    ) -> Result<Response<SetTrackingReply>, Status> {
        let tracking = self
            .tracking
            .as_ref()
            .ok_or_else(|| Status::unavailable("this daemon captures nothing"))?;
        let cred = request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()
            .and_then(|i| i.peer_cred)
            .ok_or_else(|| Status::permission_denied("no peer credentials"))?;
        let req = request.into_inner();
        let pid = cred
            .pid()
            .and_then(|p| u32::try_from(p).ok())
            .ok_or_else(|| Status::permission_denied("no peer pid"))?;
        // Authorization happens in the drain loop, after it has seen the
        // caller's own exec, and with the live model it changes.
        let (done, result) = tokio::sync::oneshot::channel();
        tracking
            .requests
            .send(TrackRequest {
                pid,
                uid: cred.uid(),
                index: req.index,
                tracked: req.tracked,
                reason: req.reason,
                done,
            })
            .map_err(|_| Status::unavailable("the capture loop has stopped"))?;
        let changed = result
            .await
            .map_err(|_| Status::unavailable("the capture loop has stopped"))?
            .map_err(Status::failed_precondition)?;
        let index = changed.first().copied().unwrap_or(-1);
        Ok(Response::new(SetTrackingReply { index, changed }))
    }
}

impl Service {
    fn untracked_set(&self) -> std::collections::HashSet<u64> {
        self.tracking
            .as_ref()
            .and_then(|t| t.untracked.lock().ok().map(|s| s.clone()))
            .unwrap_or_default()
    }
}

/// Bind `path` (replacing a stale socket), make it connectable by every
/// local user, and serve until the process exits.
pub fn spawn(path: &Path, live: SharedLive, tracking: Option<Tracking>) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("remove stale {}", path.display())),
    }
    let std_listener = std::os::unix::net::UnixListener::bind(path)
        .with_context(|| format!("bind {}", path.display()))?;
    std_listener.set_nonblocking(true)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
        .with_context(|| format!("chmod {}", path.display()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build tokio runtime")?;
    std::thread::Builder::new()
        .name("ttxd-api".into())
        .spawn(move || {
            runtime.block_on(async move {
                let listener = match UnixListener::from_std(std_listener) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("ttxd: api listener: {e}");
                        return;
                    }
                };
                let result = tonic::transport::Server::builder()
                    .add_service(TtxdServer::new(Service {
                        live,
                        sockets: tokio::sync::Mutex::new(None),
                        tracking,
                    }))
                    .serve_with_incoming(UnixListenerStream::new(listener))
                    .await;
                if let Err(e) = result {
                    eprintln!("ttxd: api server stopped: {e}");
                }
            });
        })
        .context("spawn api thread")?;
    Ok(())
}
