//! `ttx access`: asking for a token on a session and approving it (POSITIONS P60). A
//! program with no person at it asks and waits; the session's owner, shown to be there by
//! sudo's prompt, decides the request by its id, and the token goes to the asker alone.

use anyhow::Context;
use ttx_api::caps;
use ttx_api::v1::{
    AccessRequest, DecideAccessRequestRequest, IssueGrantRequest, ListAccessRequestsRequest,
    RequestAccessRequest,
};
use ttx_id::Id;

use crate::client::{clean, with_daemon};

/// The access commands.
#[derive(clap::Subcommand, Debug)]
pub enum Access {
    /// Ask for a token on a session of yours and wait; prints the secret once approved.
    Request {
        /// The session, by name, id or the start of its id.
        session: String,
        /// The holder's name.
        #[arg(long)]
        name: String,
        /// What it may do, some of: l (output as it arrives), r (history), x (whole lines).
        #[arg(long, default_value = caps::KEY_DEFAULT, value_parser = caps::parse_key)]
        bits: String,
        /// How long the token lasts: 90s, 10m, 1h, or seconds.
        #[arg(long, default_value = "1h", value_parser = crate::grant::ttl)]
        ttl: u32,
        /// Why, for the person who decides.
        #[arg(required = true)]
        reason: Vec<String>,
    },
    /// The requests waiting for you to decide.
    Requests {
        /// Print `ttx.access.requests/1`.
        #[arg(long)]
        json: bool,
    },
    /// Approve a waiting request, by its id or six digits of it; sudo asks that it is you.
    Approve {
        /// The request's id.
        id: String,
    },
    /// Refuse a waiting request; sudo asks that it is you.
    Deny {
        /// The request's id.
        id: String,
    },
}

/// Run an access command.
pub fn run(command: Access) -> anyhow::Result<()> {
    match command {
        Access::Request {
            session,
            name,
            bits,
            ttl,
            reason,
        } => request(&session, name, bits, ttl, reason.join(" ")),
        Access::Requests { json } => {
            let waiting = waiting()?;
            if json {
                return crate::json::print_items(
                    "ttx.access.requests/1",
                    waiting.iter().map(row).collect(),
                );
            }
            for r in &waiting {
                println!("{}", line(r));
            }
            Ok(())
        }
        Access::Approve { id } => decide(&id, true),
        Access::Deny { id } => decide(&id, false),
    }
}

/// `ttx access request`: ask, say on stderr what waits, and print the token's secret alone
/// on a stdout that is no terminal.
fn request(
    session: &str,
    name: String,
    bits: String,
    ttl_secs: u32,
    reason: String,
) -> anyhow::Result<()> {
    crate::grant::refuse_terminal("export TTX_TOKEN=$(ttx access request ...)")?;
    let proxy_pid = crate::session::require(session)?.entry.proxy_pid;
    let token = with_daemon(async move |mut c| {
        let mut events = c
            .request_access(RequestAccessRequest {
                ask: Some(IssueGrantRequest {
                    name,
                    bits,
                    ttl_secs,
                    proxy_pid,
                }),
                reason,
            })
            .await
            .map_err(crate::json::status)?
            .into_inner();
        while let Some(event) = events.message().await.map_err(crate::json::status)? {
            if let Some(granted) = event.granted {
                return Ok(granted.token);
            }
            anyhow::ensure!(
                event.denied.is_empty(),
                "not granted: {}",
                clean(&event.denied)
            );
            if !event.waiting.is_empty() {
                let id = id(&event.waiting);
                eprintln!("ttx: request {id} waits for you: `ttx access approve {id}`");
            }
        }
        anyhow::bail!("the daemon ended the request undecided")
    })?;
    println!("{token}");
    Ok(())
}

fn waiting() -> anyhow::Result<Vec<AccessRequest>> {
    with_daemon(async |mut c| {
        Ok(c.list_access_requests(ListAccessRequestsRequest {})
            .await
            .map_err(crate::json::status)?
            .into_inner()
            .requests)
    })
}

/// `ttx access approve|deny ID`: show the daemon's record of the request, then decide it.
/// An approval is agreed to at the terminal first; sudo's prompt follows.
fn decide(wanted: &str, approve: bool) -> anyhow::Result<()> {
    let waiting = waiting()?;
    let mut matching = waiting.iter().filter(|r| {
        id(&r.id) == wanted || parsed(&r.id).is_some_and(|i| i.is_abbreviated_by(wanted))
    });
    let request = matching
        .next()
        .with_context(|| format!("no request {wanted} waits (`ttx access requests`)"))?;
    anyhow::ensure!(
        matching.next().is_none(),
        "{wanted} is part of more than one request's id: give more of it"
    );
    // Once, before sudo asks: not on the first try, which is refused and run again. The
    // id came from the asking program: what it is for is read and agreed to here, since
    // sudo may let it through without asking.
    if !crate::relay::asks_again() {
        eprintln!("{}", line(request));
        anyhow::ensure!(!approve || agreed()?, "not approved");
    }
    let id = request.id.clone();
    with_daemon(async move |mut c| {
        c.decide_access_request(DecideAccessRequestRequest { id, approve })
            .await
            .map_err(crate::json::status)?;
        Ok(())
    })?;
    eprintln!(
        "ttx: request {} {}",
        self::id(&request.id),
        if approve { "approved" } else { "refused" }
    );
    Ok(())
}

/// Whether the person at this terminal says yes to the request just shown.
fn agreed() -> anyhow::Result<bool> {
    use std::io::IsTerminal;
    anyhow::ensure!(
        std::io::stdin().is_terminal(),
        "a request is approved at a terminal: run it at yours"
    );
    eprint!("Approve it? [y/N] ");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

fn parsed(id: &[u8]) -> Option<Id> {
    <[u8; 16]>::try_from(id).ok().map(Id::from_bytes)
}

fn id(id: &[u8]) -> String {
    parsed(id).map_or_else(|| "?".into(), |id| id.to_string())
}

/// The session a request is for, as this user's own list names it.
fn session_name(r: &AccessRequest) -> Option<String> {
    let session = crate::session::require(&parsed(&r.session)?.to_string()).ok()?;
    Some(session.entry.name)
}

/// A waiting request on one line, as the daemon has it: the asker's words are quoted,
/// and are the asker's.
fn line(r: &AccessRequest) -> String {
    format!(
        "{}  {} asks {} on session {} {} for {} s, from pid {} ({})  \"{}\"",
        id(&r.id),
        clean(&r.name),
        caps::show(&r.bits),
        session_name(r).map_or_else(|| "?".into(), |name| clean(&name)),
        id(&r.session),
        r.ttl_secs,
        r.asker_pid,
        clean(&r.asker_exe),
        clean(&r.reason)
    )
}

fn row(r: &AccessRequest) -> serde_json::Value {
    serde_json::json!({
        "id": id(&r.id),
        "owner_uid": r.owner_uid,
        "name": r.name,
        "bits": r.bits,
        "ttl_secs": r.ttl_secs,
        "session": parsed(&r.session).map(|s| s.to_string()),
        "session_name": session_name(r),
        "proxy_pid": r.proxy_pid,
        "reason": r.reason,
        "asker_pid": r.asker_pid,
        "asker_exe": r.asker_exe,
        "asked": crate::json::time(r.asked_unix_ns),
    })
}
