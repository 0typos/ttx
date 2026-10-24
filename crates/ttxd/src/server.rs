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
use ttx_api::v1::{ListTerminalsReply, ListTerminalsRequest};

use crate::live::Live;
use crate::sockets::Sockets;

pub type SharedLive = Arc<Mutex<Live>>;

/// Reuse a socket snapshot this young: every listing costs root a walk of
/// every process's descriptors, and the socket is open to every user.
const SNAPSHOT_TTL: Duration = Duration::from_secs(1);

struct Service {
    live: SharedLive,
    /// The last snapshot; the async lock makes callers queue for one
    /// snapshot at a time instead of each taking a blocking thread.
    sockets: tokio::sync::Mutex<Option<(Instant, Arc<Sockets>)>>,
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
        let terminals = self
            .live
            .lock()
            .map_err(|_| Status::internal("live model poisoned"))?
            .list(&sockets);
        Ok(Response::new(ListTerminalsReply { terminals }))
    }
}

/// Bind `path` (replacing a stale socket), make it connectable by every
/// local user, and serve until the process exits.
pub fn spawn(path: &Path, live: SharedLive) -> anyhow::Result<()> {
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
