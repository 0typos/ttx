//! The CLI's `--json` contract (docs/api.md): one compact object on stdout, its `schema`
//! first; ids as UUID text, times as RFC 3339 UTC to the nanosecond, unknowns null.

use std::io::Write;

use serde_json::{Map, Value, json};

/// The object `schema` names: `schema` first, then `body`'s fields.
pub(crate) fn object(schema: &str, body: Value) -> Value {
    let mut map = Map::new();
    map.insert("schema".into(), schema.into());
    if let Value::Object(fields) = body {
        map.extend(fields);
    }
    Value::Object(map)
}

/// Print [`object`] as one line.
pub(crate) fn print(schema: &str, body: Value) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", object(schema, body))?;
    out.flush()?;
    Ok(())
}

/// Print `items` wrapped, as every list is: an object can grow, an array cannot.
pub(crate) fn print_items(schema: &str, items: Vec<Value>) -> anyhow::Result<()> {
    print(schema, json!({ "items": items }))
}

/// A refusal that keeps its class for `ttx.error/1`; it reads as its message alone.
#[derive(Debug)]
pub(crate) struct Refused {
    pub kind: &'static str,
    pub message: String,
    /// The daemon refused for want of a person, which sudo's prompt would show (P71).
    pub person: bool,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

/// A refusal of `kind` saying `message`.
pub(crate) fn refused(kind: &'static str, message: impl Into<String>) -> anyhow::Error {
    Refused {
        kind,
        message: message.into(),
        person: false,
    }
    .into()
}

/// Whether the daemon refused for want of a person, which sudo's prompt would show (P71).
pub(crate) fn for_want_of_a_person(status: &tonic::Status) -> bool {
    status.metadata().get(ttx_api::PERSON).is_some()
}

/// The daemon's refusal, its message as people read it and its code kept as a kind.
pub(crate) fn status(s: tonic::Status) -> anyhow::Error {
    Refused {
        kind: code_kind(s.code()),
        message: s.message().to_owned(),
        person: for_want_of_a_person(&s),
    }
    .into()
}

fn code_kind(code: tonic::Code) -> &'static str {
    use tonic::Code;
    match code {
        Code::PermissionDenied | Code::Unauthenticated => "denied",
        Code::NotFound => "not_found",
        Code::Unavailable | Code::DeadlineExceeded => "unavailable",
        Code::InvalidArgument | Code::OutOfRange => "invalid",
        Code::FailedPrecondition
        | Code::AlreadyExists
        | Code::Aborted
        | Code::ResourceExhausted => "refused",
        Code::Unimplemented => "unsupported",
        _ => "error",
    }
}

/// The class of a failure, from the first cause that says one.
pub(crate) fn kind(e: &anyhow::Error) -> &'static str {
    for cause in e.chain() {
        if let Some(r) = cause.downcast_ref::<Refused>() {
            return r.kind;
        }
        if let Some(s) = cause.downcast_ref::<tonic::Status>() {
            return code_kind(s.code());
        }
        if cause.is::<tonic::transport::Error>() || cause.is::<tokio::time::error::Elapsed>() {
            return "unavailable";
        }
    }
    "error"
}

/// `ttx.error/1` on stdout, for a command run with `--json` that failed.
pub(crate) fn print_error(e: &anyhow::Error) {
    print_error_kind(&format!("{e:#}"), kind(e));
}

/// [`print_error`] from its parts.
pub(crate) fn print_error_kind(message: &str, kind: &str) {
    // Nothing more can be said if stdout is gone; stderr has the message.
    let _ = print(
        "ttx.error/1",
        json!({ "error": { "message": message, "kind": kind } }),
    );
}

/// A wall-clock time, null for 0 (unknown).
pub(crate) fn time(unix_ns: u64) -> Value {
    if unix_ns == 0 {
        Value::Null
    } else {
        rfc3339(unix_ns).into()
    }
}

/// RFC 3339 UTC to the nanosecond: `2026-11-25T22:33:11.123456789Z`.
pub(crate) fn rfc3339(unix_ns: u64) -> String {
    let secs = unix_ns / 1_000_000_000;
    let nanos = unix_ns % 1_000_000_000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01 (never negative here).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// An id's UUID text, null unless it is 16 bytes.
pub(crate) fn id(bytes: &[u8]) -> Value {
    <[u8; 16]>::try_from(bytes).map_or(Value::Null, |b| {
        ttx_id::Id::from_bytes(b).to_string().into()
    })
}

/// A store key's recording id (`owned/<uid>/<id>`, `runs/<uid>/<id>` or an observed id
/// alone) as UUID text, null when it names none.
pub(crate) fn recording(store: &str) -> Value {
    store
        .rsplit('/')
        .next()
        .and_then(|id| id.parse::<ttx_id::Id>().ok())
        .map_or(Value::Null, |id| id.to_string().into())
}

/// A string, null when empty.
pub(crate) fn text(s: &str) -> Value {
    if s.is_empty() { Value::Null } else { s.into() }
}

/// Bits as their letters in `lrwx` order, `""` for none.
pub(crate) fn bits(bits: &str) -> String {
    if bits.is_empty() {
        String::new()
    } else {
        ttx_api::caps::show(bits)
    }
}

/// A process as `{pid, ppid, pgid, sid, comm}`.
pub(crate) fn process(p: &ttx_api::v1::Process) -> Value {
    json!({ "pid": p.pid, "ppid": p.ppid, "pgid": p.pgid, "sid": p.sid, "comm": p.comm })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_read_as_rfc3339_utc_to_the_nanosecond() {
        for (ns, text) in [
            (1, "1970-01-01T00:00:00.000000001Z"),
            (951_782_400_000_000_000, "2000-02-29T00:00:00.000000000Z"),
            (1_000_000_000_123_456_789, "2001-09-09T01:46:40.123456789Z"),
            (4_102_444_799_999_999_999, "2099-12-31T23:59:59.999999999Z"),
            (u64::MAX, "2554-07-21T23:34:33.709551615Z"),
        ] {
            assert_eq!(rfc3339(ns), text, "{ns}");
            crate::contract::assert_time(&time(ns));
        }
        assert_eq!(time(0), Value::Null);
    }

    #[test]
    fn a_recording_is_its_store_keys_id() {
        let id = ttx_id::Id::from_u128(7).to_string();
        for key in [
            format!("owned/1000/{id}"),
            format!("runs/0/{id}"),
            id.clone(),
        ] {
            assert_eq!(recording(&key), id.as_str(), "{key}");
        }
        assert_eq!(recording(""), Value::Null);
        assert_eq!(recording("runs/1000/x"), Value::Null);
    }

    #[test]
    fn a_refusal_keeps_its_kind_and_reads_as_its_message() {
        let e = status(tonic::Status::permission_denied("root only"));
        assert_eq!(e.to_string(), "root only");
        assert_eq!(kind(&e), "denied");
        assert_eq!(kind(&e.context("store status")), "denied");
        assert_eq!(kind(&anyhow::anyhow!("plain")), "error");
        let shown = object(
            "ttx.error/1",
            json!({ "error": { "message": "m", "kind": "denied" } }),
        );
        crate::contract::assert_documented(&shown);
    }
}
