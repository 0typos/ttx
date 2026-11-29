//! Asking and approving (POSITIONS P60): a waiting form of token issue, for a program
//! with no person at it. A request lives in memory on its asker's open stream; the owner,
//! shown to be there, decides it, and the token goes to the waiting asker alone.

use std::collections::HashMap;

use tokio::sync::{mpsc, oneshot};
use ttx_api::v1::{
    AccessEvent, AccessRequest, DecideAccessRequestReply, DecideAccessRequestRequest,
    ListAccessRequestsReply, ListAccessRequestsRequest, RequestAccessRequest,
};

use super::*;

/// How long a request waits to be decided.
const WAIT: Duration = Duration::from_secs(600);
/// How many of one user's requests wait at once.
const PER_USER: usize = 8;
/// The longest reason kept, in characters.
const REASON: usize = 200;

/// How a request ended: the token for its asker, or why there is none.
type Decision = Result<ttx_api::v1::Grant, String>;

/// A waiting request, the session's proxy as it was when asked (its pid may come to
/// name another process), and the way to its asker.
struct Waiting {
    request: AccessRequest,
    proxy: crate::grants::Proxy,
    decided: oneshot::Sender<Decision>,
}

/// The requests waiting to be decided, by id. In memory only: one that outlived its
/// asker could be collected by any process of the user.
#[derive(Default)]
pub(super) struct Asks(Mutex<HashMap<Id, Waiting>>);

impl Asks {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<Id, Waiting>>, Status> {
        self.0
            .lock()
            .map_err(|_| Status::internal("requests poisoned"))
    }

    /// Keep `request` waiting, unless its user already has [`PER_USER`].
    fn wait(
        &self,
        request: AccessRequest,
        proxy: crate::grants::Proxy,
    ) -> Result<oneshot::Receiver<Decision>, Status> {
        let mut asks = self.lock()?;
        let theirs = asks
            .values()
            .filter(|w| w.request.owner_uid == request.owner_uid)
            .count();
        if theirs >= PER_USER {
            return Err(Status::resource_exhausted(format!(
                "{PER_USER} requests of yours wait already: decide or end one"
            )));
        }
        let (decided, decision) = oneshot::channel();
        let id = id_arg(&request.id, "a request id is 16 bytes")?;
        asks.insert(
            id,
            Waiting {
                request,
                proxy,
                decided,
            },
        );
        Ok(decision)
    }

    /// Take the request `id` out, for `uid` to decide: its owner's or root's.
    fn take(&self, id: Id, uid: u32) -> Result<Waiting, Status> {
        let mut asks = self.lock()?;
        match asks.get(&id) {
            Some(w) if uid == 0 || w.request.owner_uid == uid => {}
            _ => return Err(Status::not_found("no such request waits")),
        }
        asks.remove(&id)
            .ok_or_else(|| Status::not_found("no such request waits"))
    }

    /// Put back a request whose approval failed, to wait on while its asker does.
    fn wait_on(&self, id: Id, waiting: Waiting) {
        // Under the lock: the asker's leaving takes its entry out under it too.
        if let Ok(mut asks) = self.lock()
            && !waiting.decided.is_closed()
        {
            asks.insert(id, waiting);
        }
    }

    fn end(&self, id: Id) {
        if let Ok(mut asks) = self.lock() {
            asks.remove(&id);
        }
    }

    /// The requests `uid` may decide, oldest first.
    fn list(&self, uid: u32) -> Result<Vec<AccessRequest>, Status> {
        let mut out: Vec<AccessRequest> = self
            .lock()?
            .values()
            .filter(|w| uid == 0 || w.request.owner_uid == uid)
            .map(|w| w.request.clone())
            .collect();
        out.sort_by_key(|r| r.asked_unix_ns);
        Ok(out)
    }
}

/// The asker's words as a person may be shown them: no control characters (they would
/// write to the terminal of whoever decides), and no longer than [`REASON`].
fn shown(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| !c.is_control())
        .take(REASON)
        .collect()
}

impl Service {
    pub(super) async fn request_access_rpc(
        &self,
        request: Request<RequestAccessRequest>,
    ) -> Result<Response<ReceiverStream<Result<AccessEvent, Status>>>, Status> {
        let (uid, pid) = caller(&request)?;
        let req = request.into_inner();
        let ask = req
            .ask
            .ok_or_else(|| Status::invalid_argument("nothing is asked for"))?;
        if uid == 0 {
            return Err(Status::invalid_argument(
                "root issues a token, and asks no one",
            ));
        }
        // What only the passkey's touch is to approve (P63) is not asked for this way.
        if ask.bits.is_empty() || !ask.bits.chars().all(|b| caps::KEY_ALLOWS.contains(b)) {
            return Err(Status::invalid_argument(format!(
                "a request asks for some of `{}`",
                caps::KEY_ALLOWS
            )));
        }
        // As a token's are when it is minted: what waits can be approved.
        crate::grants::named(&ask.name, ask.ttl_secs).map_err(Status::invalid_argument)?;
        let name = ask.name;
        let proxy_pid = ask.proxy_pid;
        // The session is the asker's own, and its proxy says which it is: off the async thread.
        let (proxy, session) = tokio::task::spawn_blocking(move || {
            let (proxy, _) = grant_target(Path::new("/proc"), proxy_pid, Some(uid))?;
            let (session, ..) = crate::proxyctl::session_info(proxy_pid)
                .ok_or_else(|| Status::unavailable("the session's proxy does not answer"))?;
            Ok::<_, Status>((proxy, session))
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))??;
        let id = Id::now();
        let asked = AccessRequest {
            id: id.to_bytes().to_vec(),
            owner_uid: uid,
            name,
            bits: ask.bits,
            ttl_secs: ask.ttl_secs,
            proxy_pid,
            session: session.to_bytes().to_vec(),
            reason: shown(&req.reason),
            asker_pid: pid,
            asker_exe: std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|exe| shown(&exe.to_string_lossy()))
                .unwrap_or_default(),
            asked_unix_ns: now_unix_ns(),
        };
        let decision = self.asks.wait(asked, proxy)?;
        self.audit(
            "token",
            uid,
            &format!("request {id} waits: a token on proxy {proxy_pid}, asked by pid {pid}"),
        );
        let (events, stream) = mpsc::channel(2);
        let asks = Arc::clone(&self.asks);
        let grants = Arc::clone(&self.grants);
        tokio::spawn(async move {
            let waiting = AccessEvent {
                waiting: id.to_bytes().to_vec(),
                ..Default::default()
            };
            let end = if events.send(Ok(waiting)).await.is_err() {
                None
            } else {
                tokio::select! {
                    // A decision made is not lost to an asker leaving just then.
                    biased;
                    decision = decision => decision.ok(),
                    // The asker has gone: nothing is left for anyone to collect.
                    () = events.closed() => None,
                    () = tokio::time::sleep(WAIT) => Some(Err("no one decided it in time".into())),
                }
            };
            asks.end(id);
            let event = match end {
                Some(Ok(granted)) => AccessEvent {
                    granted: Some(granted),
                    ..Default::default()
                },
                Some(Err(denied)) => AccessEvent {
                    denied,
                    ..Default::default()
                },
                None => return,
            };
            let granted = event.granted.as_ref().map(|g| g.id.clone());
            if events.send(Ok(event)).await.is_err()
                && let Some(token) = granted.and_then(|id| <[u8; 16]>::try_from(id).ok())
                && let Ok(mut grants) = grants.lock()
            {
                // The asker left with the token on its way: no one holds its secret.
                let _ = grants.revoke(Id::from_bytes(token), 0);
                grants.save();
            }
        });
        Ok(Response::new(ReceiverStream::new(stream)))
    }

    pub(super) async fn list_access_requests_rpc(
        &self,
        request: Request<ListAccessRequestsRequest>,
    ) -> Result<Response<ListAccessRequestsReply>, Status> {
        let (uid, _) = caller(&request)?;
        Ok(Response::new(ListAccessRequestsReply {
            requests: self.asks.list(uid)?,
        }))
    }

    pub(super) async fn decide_access_request_rpc(
        &self,
        request: Request<DecideAccessRequestRequest>,
    ) -> Result<Response<DecideAccessRequestReply>, Status> {
        let (uid, pid) = caller(&request)?;
        let peer = peer_handle(&request);
        let req = request.into_inner();
        let id = id_arg(&req.id, "a request id is 16 bytes")?;
        // A program of the user's is not to approve what it asked for, nor refuse another's.
        if uid != 0 {
            person(&peer, "requests are decided")?;
        }
        let waiting = self.asks.take(id, uid)?;
        let asked = waiting.request.clone();
        let decision = if req.approve {
            let ask = IssueGrantRequest {
                name: asked.name.clone(),
                bits: asked.bits.clone(),
                ttl_secs: asked.ttl_secs,
                proxy_pid: asked.proxy_pid,
            };
            // The approver's own mint, on the approver's proof, for the very session asked for.
            let bound = Some((waiting.proxy, asked.owner_uid));
            match self.mint(uid, pid, peer, ask, bound).await {
                Ok(granted) => Ok(granted),
                Err(refusal) => {
                    // Not decided: it waits on, for a denial or another try.
                    self.asks.wait_on(id, waiting);
                    return Err(refusal);
                }
            }
        } else {
            Err("the owner refused it".into())
        };
        let granted = decision.as_ref().ok().map(|g| g.id.clone());
        if waiting.decided.send(decision).is_err() {
            // The asker left as it was decided: the token it will never hold is ended.
            if let Some(token) = granted {
                let token = id_arg(&token, "a token id is 16 bytes")?;
                let _ = self.grants()?.revoke(token, 0);
            }
            return Err(Status::failed_precondition(
                "the asker has gone: nothing was granted",
            ));
        }
        self.audit(
            "token",
            uid,
            &format!(
                "request {id} {}",
                if req.approve { "approved" } else { "refused" }
            ),
        );
        Ok(Response::new(DecideAccessRequestReply {
            request: Some(asked),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No session's proxy: a request for it can wait, and never be approved.
    const NONE: crate::grants::Proxy = crate::grants::Proxy { pid: 0, start: 0 };

    fn request(id: Id, owner_uid: u32, asked_unix_ns: u64) -> AccessRequest {
        AccessRequest {
            id: id.to_bytes().to_vec(),
            owner_uid,
            asked_unix_ns,
            ..Default::default()
        }
    }

    #[test]
    fn a_request_is_its_owners_or_roots_to_see_and_take_and_is_taken_once() {
        let asks = Asks::default();
        let (mine, theirs) = (Id::from_u128(1), Id::from_u128(2));
        let _a = asks.wait(request(mine, 1000, 2), NONE).expect("waits");
        let _b = asks.wait(request(theirs, 1001, 1), NONE).expect("waits");
        let ids =
            |uid| -> Vec<Vec<u8>> { asks.list(uid).unwrap().into_iter().map(|r| r.id).collect() };
        assert_eq!(ids(1000), [mine.to_bytes().to_vec()]);
        assert_eq!(ids(0).len(), 2, "root sees every user's, oldest first");
        assert_eq!(ids(0)[0], theirs.to_bytes().to_vec());
        assert!(
            asks.take(theirs, 1000).is_err(),
            "another user's is not found"
        );
        assert!(asks.take(mine, 1000).is_ok());
        assert!(asks.take(mine, 1000).is_err(), "decided once");
        assert!(asks.take(theirs, 0).is_ok(), "root decides anyone's");
    }

    fn service() -> Service {
        Service {
            live: Arc::new(Mutex::new(crate::live::Live::default())),
            sockets: tokio::sync::Mutex::new(None),
            tracking: None,
            grants: Arc::new(Mutex::new(crate::grants::Grants::default())),
            labels: Arc::new(Mutex::new(crate::labels::Labels::default())),
            keys: Arc::new(Mutex::new(crate::keys::Keys::default())),
            asks: Arc::default(),
            history: None,
        }
    }

    /// A decision on `id` from this test's process, let through by sudo for `asker` or not.
    fn decision(id: Id, approve: bool, asker: Option<u32>) -> Request<DecideAccessRequestRequest> {
        let (server, _client) = UnixStream::pair().expect("peer socket");
        // SAFETY: pidfd_open takes a process ID and flags, and returns a fresh descriptor.
        let me = unsafe {
            let fd = libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0u32);
            assert!(fd >= 0, "pidfd_open: {}", io::Error::last_os_error());
            OwnedFd::from_raw_fd(i32::try_from(fd).unwrap())
        };
        let mut request = Request::new(DecideAccessRequestRequest {
            id: id.to_bytes().to_vec(),
            approve,
        });
        request.extensions_mut().insert(Peer {
            cred: server.peer_cred().ok(),
            pid: Some(Arc::new(me)),
            no_pidfds: false,
            asker,
        });
        request
    }

    #[tokio::test]
    async fn only_a_person_decides_a_request_and_the_asker_hears_of_a_refusal() {
        let service = service();
        let uid = crate::live::uid_of(std::process::id()).expect("current uid");
        if uid == 0 {
            return;
        }
        let id = Id::from_u128(7);
        let mut asker = service.asks.wait(request(id, uid, 0), NONE).expect("waits");
        // A program of the user's, the asker itself say, approves nothing: it still waits.
        let refusal = service
            .decide_access_request_rpc(decision(id, true, None))
            .await
            .expect_err("no person was shown");
        assert_eq!(refusal.code(), tonic::Code::PermissionDenied);
        assert!(refusal.metadata().get(ttx_api::PERSON).is_some());
        assert!(asker.try_recv().is_err(), "nothing was decided");
        assert_eq!(service.asks.list(uid).unwrap().len(), 1);
        // An approval that cannot be made (no session is named) leaves it waiting.
        let failed = service
            .decide_access_request_rpc(decision(id, true, Some(uid)))
            .await
            .expect_err("nothing to mint for");
        assert_eq!(failed.code(), tonic::Code::InvalidArgument);
        assert!(asker.try_recv().is_err(), "nothing was decided");
        assert_eq!(service.asks.list(uid).unwrap().len(), 1);
        // Another user, shown to be there, does not find it.
        let other = service
            .decide_access_request_rpc(decision(id, false, Some(uid + 1)))
            .await
            .expect_err("not theirs");
        assert_eq!(other.code(), tonic::Code::NotFound);
        // Its owner, shown to be there, refuses it, and the asker is told.
        service
            .decide_access_request_rpc(decision(id, false, Some(uid)))
            .await
            .expect("refused");
        assert_eq!(
            asker.try_recv().expect("decided"),
            Err("the owner refused it".into())
        );
        assert!(service.asks.list(uid).unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_request_asks_for_no_more_than_an_issuer_may_hold_and_a_name_a_token_may_bear() {
        let service = service();
        let ask = |name: &str, bits: &str, ttl_secs| {
            let (server, _client) = UnixStream::pair().expect("peer socket");
            let mut request = Request::new(RequestAccessRequest {
                ask: Some(IssueGrantRequest {
                    name: name.into(),
                    bits: bits.into(),
                    ttl_secs,
                    proxy_pid: 0,
                }),
                reason: String::new(),
            });
            request.extensions_mut().insert(Peer {
                cred: server.peer_cred().ok(),
                pid: None,
                no_pidfds: true,
                asker: Some(4242),
            });
            request
        };
        for (name, bits, ttl, why) in [
            ("claude", "w", 60, "raw keys wait for the touch"),
            ("claude", "rwx", 60, "raw keys among others"),
            ("claude", "", 60, "nothing asked"),
            ("a name", "rx", 60, "a name no token bears"),
            ("claude", "rx", 0, "no lifetime"),
        ] {
            let refused = service
                .request_access_rpc(ask(name, bits, ttl))
                .await
                .expect_err(why);
            assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{why}");
        }
        assert!(
            service.asks.list(0).unwrap().is_empty(),
            "none of them waits"
        );
    }

    #[test]
    fn a_user_has_only_so_many_requests_waiting() {
        let asks = Asks::default();
        let held: Vec<_> = (0..PER_USER)
            .map(|n| {
                asks.wait(request(Id::from_u128(n as u128), 1000, 0), NONE)
                    .expect("waits")
            })
            .collect();
        let over = asks
            .wait(request(Id::from_u128(99), 1000, 0), NONE)
            .unwrap_err();
        assert_eq!(over.code(), tonic::Code::ResourceExhausted);
        assert!(
            asks.wait(request(Id::from_u128(100), 1001, 0), NONE)
                .is_ok(),
            "another user's own count"
        );
        drop(held);
    }

    #[test]
    fn what_an_asker_says_cannot_write_to_the_deciders_terminal() {
        assert_eq!(shown("run\x1b[2J the\ttests\r\n"), "run[2J thetests");
        assert_eq!(shown(&"x".repeat(REASON + 50)).len(), REASON);
    }
}
