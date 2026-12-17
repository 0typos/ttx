//! What the dashboard shows of access: tokens, service keys, root's capture rules, its own
//! sign-ins and the groups running sessions have joined, read from the daemon and from its own
//! state; and one change, moving a key's expiry.
//!
//! Nothing here returns a secret. The daemon lists a token without its string, and what is
//! built for the browser names each field it sends, so a secret added to a listing later is
//! not passed on by default.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tonic::{Code, Status};
use ttx_api::caps;
use ttx_api::v1::{
    ExtendKeyRequest, Grant, KeyInfo, ListGrantsRequest, ListKeysRequest, ListRulesRequest,
    ListSessionGroupsRequest, SessionGroups,
};

use super::history::{passwd_map, user_name};
use super::passkey::{Passkey, Session};
use super::{Dashboard, Reply, answered, connect_shared, daemon, dashboard_call, id_string};

/// Everything the Access page lists. Each part is asked for on its own: a daemon that refuses
/// or does not know one leaves the others to be shown, with what it said in that part's place.
pub(super) async fn listing(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
) -> Reply {
    // Sign-ins are listed only where they are kept on disk: with one public origin.
    let signins = state.keys.as_ref().map(|(_, store)| {
        json!({
            "port": state.port, "current": store.id_of(super::access(&headers)),
            "sessions": store.sessions_now().iter().map(session_json).collect::<Vec<_>>(),
            "passkeys": store.versioned().iter().map(|(key, version)| passkey_json(key, version)).collect::<Vec<_>>(),
        })
    });
    let reply = dashboard_call(async {
        let mut tokens_client = connect_shared()?;
        let mut keys_client = tokens_client.clone();
        let mut rules_client = tokens_client.clone();
        // The dashboard runs on the host it shows: its own account names serve.
        let users = passwd_map();
        let (tokens, keys, rules) = tokio::join!(
            tokens_client.list_grants(ListGrantsRequest {}),
            keys_client.list_keys(ListKeysRequest::default()),
            rules_client.list_rules(ListRulesRequest {}),
        );
        Ok(json!({
            "tokens": part(tokens.map(|reply| reply.into_inner().grants.iter().map(token_json).collect())),
            "keys": part(keys.map(|reply| reply.into_inner().keys.iter().map(|key| key_json(key, &users)).collect())),
            "rules": part(rules.map(|reply| reply.into_inner().rules.into_iter().map(Value::String).collect())),
        }))
    })
    .await;

    // A daemon outage must not prevent revoking access to the dashboard itself.
    let mut listing = match reply {
        Ok(Json(listing)) => listing,
        Err((_, error)) if signins.is_some() => {
            let unavailable = json!({"error":error});
            json!({"keys":unavailable,"tokens":unavailable,"rules":unavailable})
        }
        Err(e) => return Err(e),
    };
    listing["signins"] = json!(signins);
    Ok(Json(listing))
}

/// The groups each running `ttx shell` session has joined since it started, for a session's own
/// page. The groups a session started in are in its user's own registry, not the daemon's list.
pub(super) async fn groups() -> Reply {
    dashboard_call(async {
        let reply = connect_shared()?
            .list_session_groups(ListSessionGroupsRequest {})
            .await?
            .into_inner();
        Ok(json!({ "groups": reply.sessions.iter().map(groups_json).collect::<Vec<_>>() }))
    })
    .await
}

/// Move a key's expiry later, to a time from now. It changes something, so the middleware lets
/// only a managing sign-in reach it. `ttx issuer extend` can also move an expiry earlier, which ends
/// the tokens the key was exchanged for: that is revoking by another name, and stays with the CLI.
pub(super) async fn extend(
    State(state): State<Arc<Dashboard>>,
    headers: axum::http::HeaderMap,
    Json(form): Json<Value>,
) -> Reply {
    let request = extension(&form)?;
    let wait = Duration::from_secs(5);
    let mut daemon = daemon().await?;
    let named = ListKeysRequest {
        name: request.name.clone(),
    };
    let listed = answered(wait, daemon.list_keys(named))
        .await?
        .map_err(refused)?
        .into_inner()
        .keys;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
        });
    let key = listed
        .iter()
        .find(|key| {
            key.name == request.name
                && !key.revoked
                && key.expires_unix_ns > now
                && request.uid.is_none_or(|uid| key.owner_uid == uid)
        })
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "no live issuer of that name".to_owned(),
            )
        })?;
    let until = now.saturating_add(request.ttl_secs.saturating_mul(1_000_000_000));
    if until <= key.expires_unix_ns {
        return Err((
            StatusCode::CONFLICT,
            "the issuer already lives at least that long: the dashboard only extends an issuer"
                .into(),
        ));
    }
    let key = answered(wait, daemon.extend_key(request))
        .await?
        .map_err(refused)?
        .into_inner();
    state
        .event(&headers, "issuer-extended", &key.name)
        .detail(format!("Owner UID {}", key.owner_uid))
        .publish(state.store())
        .await;
    Ok(Json(
        json!({ "name": key.name, "expires_ms": key.expires_unix_ns / 1_000_000 }),
    ))
}

/// What a request to extend a key asks for, checked before the daemon hears of it: the key's
/// name, how long from now in seconds, and whose key it is.
fn extension(form: &Value) -> Result<ExtendKeyRequest, (StatusCode, String)> {
    let bad = |what: &str| (StatusCode::BAD_REQUEST, format!("invalid {what}"));
    let name = form["name"].as_str().filter(|name| !name.is_empty());
    let ttl_secs = form["expires"]
        .as_str()
        .and_then(ttx_log::parse_age)
        .filter(|&secs| secs > 0)
        .ok_or_else(|| bad("expires: it takes 90d, 12h, 10m, or seconds"))?;
    // Root sees every user's keys: the owner says which key of that name is meant.
    let uid = match &form["uid"] {
        Value::Null => None,
        uid => Some(
            uid.as_u64()
                .and_then(|uid| u32::try_from(uid).ok())
                .ok_or_else(|| bad("uid"))?,
        ),
    };
    Ok(ExtendKeyRequest {
        name: name.ok_or_else(|| bad("name"))?.to_owned(),
        ttl_secs,
        uid,
        // A daemon that knows it refuses an earlier expiry itself; the look-up here stays for one that does not.
        later_only: true,
        ..Default::default()
    })
}

/// A refusal from the daemon, in its own words and as the browser should take it.
fn refused(status: Status) -> (StatusCode, String) {
    let code = match status.code() {
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::InvalidArgument => StatusCode::BAD_REQUEST,
        Code::PermissionDenied => StatusCode::FORBIDDEN,
        Code::FailedPrecondition => StatusCode::CONFLICT,
        _ => StatusCode::BAD_GATEWAY,
    };
    (code, status.message().to_owned())
}

/// One part of the listing, or what the daemon said in refusing it.
fn part(listed: Result<Vec<Value>, Status>) -> Value {
    match listed {
        Ok(rows) => Value::Array(rows),
        Err(status) => json!({ "error": status.message() }),
    }
}

/// A token as the page lists it: who holds it and what it allows, never its string.
fn token_json(grant: &Grant) -> Value {
    json!({
        "id": id_string(&grant.id), "holder": grant.principal, "may": caps::show(&grant.bits),
        "proxy_pid": grant.proxy_pid, "issuer": grant.issuer,
        "minted_by": grant.minted_by, "proof": crate::grant::proof(grant),
        "expires_ms": grant.expires_unix_ns / 1_000_000, "revoked": grant.revoked,
    })
}

/// A service key as the page lists it, with the recent uses the daemon keeps of it.
fn key_json(key: &KeyInfo, users: &HashMap<u32, String>) -> Value {
    // An entry that names no letters of its own allows what the key was made with.
    let may = |bits: &str| caps::show(if bits.is_empty() { &key.bits } else { bits });
    let sessions = key.sessions.iter().map(|session| {
        json!({ "id": id_string(&session.id), "name": session.name, "may": may(&session.bits) })
    });
    let groups = key
        .groups
        .iter()
        .map(|scope| json!({ "group": scope.group, "may": may(&scope.bits) }));
    let uses = key.uses.iter().map(|used| {
        json!({
            "at_ms": used.unix_ns / 1_000_000, "holder": user_name(users, used.holder_uid),
            "pid": used.pid, "exe": used.exe, "session": id_string(&used.session),
            "may": may(&used.bits),
        })
    });
    json!({
        "id": id_string(&key.id), "name": key.name, "owner_uid": key.owner_uid, "owner": user_name(users, key.owner_uid),
        "holder": user_name(users, key.holder_uid), "may": caps::show(&key.bits),
        "sessions": sessions.collect::<Vec<_>>(), "groups": groups.collect::<Vec<_>>(),
        "follow": key.follow, "may_request": key.may_request, "barred": key.barred.len(),
        "created_by": key.created_by, "created_ms": key.created_unix_ns / 1_000_000,
        "last_used_ms": key.last_used_unix_ns / 1_000_000,
        "expires_ms": key.expires_unix_ns / 1_000_000,
        "revoked": key.revoked, "revoked_ms": key.revoked_unix_ns / 1_000_000,
        "uses": uses.collect::<Vec<_>>(),
    })
}

/// The groups one running session is in.
fn groups_json(session: &SessionGroups) -> Value {
    json!({ "session": id_string(&session.session), "owner_uid": session.owner_uid, "groups": session.groups })
}

/// A dashboard sign-in as it is kept: how it was made and what it may do, not its secret.
fn session_json(session: &Session) -> Value {
    json!({
        "id": session.id, "may": super::passkey::may(session.scope, session.delete), "how": session.how,
        "created_ms": session.created.saturating_mul(1000),
        "last_seen_ms": session.last_seen.saturating_mul(1000),
    })
}

/// A registered passkey: its name and what signing in with it allows, not its key.
fn passkey_json(passkey: &Passkey, version: &str) -> Value {
    json!({
        "version": version, "name": passkey.name, "may": super::passkey::may(passkey.scope, passkey.delete),
        "created_ms": passkey.created.saturating_mul(1000),
    })
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;
    use ttx_api::v1::{ExtendKeyRequest, Grant, KeyInfo, KeySession};

    use super::{extension, key_json, token_json};

    #[test]
    fn a_request_to_extend_names_the_key_its_owner_and_seconds_from_now() {
        let asked = extension(&json!({ "name": "ci", "uid": 1000, "expires": "90d" }));
        let wanted = ExtendKeyRequest {
            name: "ci".into(),
            ttl_secs: 90 * 86400,
            uid: Some(1000),
            later_only: true,
            ..Default::default()
        };
        assert_eq!(asked.unwrap(), wanted);
        let unowned = extension(&json!({ "name": "ci", "expires": "3600" })).unwrap();
        assert_eq!((unowned.ttl_secs, unowned.uid), (3600, None));
    }

    #[test]
    fn a_malformed_request_to_extend_is_refused_before_the_daemon_hears_of_it() {
        for (why, form) in [
            ("no name", json!({ "expires": "90d" })),
            ("empty name", json!({ "name": "", "expires": "90d" })),
            ("no expiry", json!({ "name": "ci" })),
            ("zero", json!({ "name": "ci", "expires": "0" })),
            ("a number", json!({ "name": "ci", "expires": 90 })),
            (
                "not a length of time",
                json!({ "name": "ci", "expires": "soon" }),
            ),
            ("a week", json!({ "name": "ci", "expires": "2w" })),
            (
                "a negative owner",
                json!({ "name": "ci", "expires": "90d", "uid": -1 }),
            ),
            (
                "an owner as text",
                json!({ "name": "ci", "expires": "90d", "uid": "1000" }),
            ),
            (
                "an owner too large",
                json!({ "name": "ci", "expires": "90d", "uid": 4294967296u64 }),
            ),
            ("not an object", json!("ci")),
        ] {
            let refused = extension(&form).expect_err(why);
            assert_eq!(refused.0, StatusCode::BAD_REQUEST, "{why}");
        }
    }

    #[test]
    fn a_listed_token_never_carries_its_secret() {
        let grant = Grant {
            token: "ttx_secret_string".into(),
            principal: "uid1000/claude".into(),
            bits: "xr".into(),
            ..Default::default()
        };
        let listed = token_json(&grant);
        assert!(!listed.to_string().contains("ttx_secret_string"));
        assert_eq!(listed["holder"], "uid1000/claude");
        assert_eq!(
            listed["may"], "rx",
            "letters in the order the CLI shows them"
        );
    }

    #[test]
    fn a_keys_session_without_letters_of_its_own_allows_what_the_key_does() {
        let key = KeyInfo {
            bits: "r".into(),
            sessions: vec![
                KeySession {
                    name: "build".into(),
                    ..Default::default()
                },
                KeySession {
                    name: "deploy".into(),
                    bits: "x".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let listed = key_json(&key, &std::collections::HashMap::new());
        assert_eq!(listed["sessions"][0]["may"], "r");
        assert_eq!(listed["sessions"][1]["may"], "x");
    }
}
