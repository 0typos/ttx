//! `ttx send`, `ttx send --raw` and `ttx exec --session`: the clients of an
//! owned terminal's submission queue (`ttx_proxy::queue`).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::Context;
use ttx_frame::Message;
use ttx_frame::queue::{Reply, Submit};
use ttx_proxy::queue::socket_path;

/// What `ttx send` handed over, for `--json`.
pub(crate) struct Sent {
    /// The session, or for root's keys the terminal.
    pub target: ttx_id::Id,
    pub bytes: usize,
    /// `token`, `issuer`, `owner` (on sudo's prompt, POSITIONS P71) or `root`.
    pub via: &'static str,
}

impl Sent {
    /// `ttx.send/2`'s fields, `mode` being `line`, `raw` or `keys`.
    pub(crate) fn json(&self, mode: &str) -> serde_json::Value {
        serde_json::json!({
            "mode": mode,
            "target": self.target.to_string(),
            "bytes": self.bytes,
            "via": self.via,
        })
    }
}

/// Submit prompt-aware input to a shell by name or id.
pub(crate) fn send_line(target: &str, words: &[String], wait: Option<f64>) -> anyhow::Result<Sent> {
    if crate::key::configured() {
        let wait_ms = wait.map_or(10_000, |secs| (secs * 1000.0) as u32);
        let text = words.join(" ");
        let bytes = text.len();
        let target = crate::key::submit(target, text, wait_ms)?;
        return Ok(Sent {
            target,
            bytes,
            via: "issuer",
        });
    }
    submit(target, words, wait, false)
}

/// Send raw keys to a shell by name or id: the owner's typed by hand, or a TTX_TOKEN's
/// holding `w`.
pub(crate) fn send_raw(target: &str, words: &[String], wait: Option<f64>) -> anyhow::Result<Sent> {
    anyhow::ensure!(
        !crate::key::configured(),
        "send --raw needs a TTX_TOKEN holding w (write raw keystrokes); an issuer sends lines"
    );
    submit(target, words, wait, true)
}

/// With TTX_TOKEN, through the queue with it; without, the owner's own send (decision 56).
fn submit(target: &str, words: &[String], wait: Option<f64>, raw: bool) -> anyhow::Result<Sent> {
    // `ttx send pts7 KEYS` was root's before a line was the default (decision 54).
    let pts = target
        .strip_prefix("pts")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let hint = |e: anyhow::Error| {
        if pts && crate::json::kind(&e) == "not_found" {
            crate::json::refused(
                "not_found",
                format!(
                    "{e}; root types keys into a terminal with `sudo ttx send --keys {target} KEYS`"
                ),
            )
        } else {
            e
        }
    };
    if let Some(token) = crate::client::optional_grant()? {
        let terminal = crate::session::id_of(target).map_err(hint)?;
        return submit_to(terminal, words, wait, raw, token, "token");
    }
    // The owner's own: the daemon issues a token for this one send only where sudo's
    // prompt showed a person (POSITIONS P71), so a script or agent of the
    // same user is refused and must carry its own.
    let live = crate::session::require(target).map_err(hint)?;
    let terminal: ttx_id::Id = live
        .entry
        .id
        .parse()
        .map_err(|e| anyhow::anyhow!("{}: {e}", live.entry.id))?;
    // The proxy checks the token again as it types, up to its own cap on --wait.
    let ttl = (wait.unwrap_or(10.0).clamp(0.0, 600.0).ceil() as u32) + 10;
    let bits = if raw { "w" } else { "x" };
    let grant = crate::grant::issue("send".into(), bits.into(), ttl, live.entry.proxy_pid)
        // As context: the refusal under it still says whether sudo would do.
        .context(
            "send without TTX_TOKEN or an issuer is the owner's, on sudo's prompt (an agent or \
             script needs an issuer, from `ttx issuer create`, or a token)",
        )?;
    // The person is shown: the send, by its token, and the revoke ask sudo nothing.
    crate::relay::shown();
    let sent = submit_to(terminal, words, wait, raw, grant.token, "owner");
    // It would lapse with the wait; revoked now so that it holds for this send only.
    if let Err(e) = crate::grant::revoke_id(grant.id) {
        eprintln!("ttx: the send's token was not revoked (it lapses in {ttl} s): {e:#}");
    }
    sent
}

/// Send a line or raw keys through the terminal's queue with `grant`.
fn submit_to(
    terminal: ttx_id::Id,
    words: &[String],
    wait: Option<f64>,
    raw: bool,
    grant: String,
    via: &'static str,
) -> anyhow::Result<Sent> {
    let mut req = request(wait, Vec::new())?;
    req.grant = grant;
    if raw {
        // Raw input (the grant's `w`): escapes for what a key sends,
        // `\r`, `\n`, `\t`, `\e`, `\\`, and `\xNN`.
        req.raw = unescape(&words.join(" "))?;
        anyhow::ensure!(!req.raw.is_empty(), "no keys to send");
    } else {
        req.text = words.join(" ");
    }
    let r = ask(&terminal.to_string(), &req)?;
    if !r.typed {
        return Err(crate::json::refused(
            "refused",
            format!("refused: {}", r.refused),
        ));
    }
    Ok(Sent {
        target: terminal,
        bytes: if raw { req.raw.len() } else { req.text.len() },
        via,
    })
}

/// `ttx exec --session S [--wait SECS] [--env NAME=value]... -- <argv...>`:
/// execute an exact argv on an agent-owned terminal, wait for it, and
/// leave with its exit code; with `json`, say it as `ttx.exec/1` first.
pub fn run(
    session: &str,
    wait: Option<f64>,
    env: Vec<String>,
    argv: Vec<String>,
    json: bool,
) -> anyhow::Result<i32> {
    let mut req = request(wait, env)?;
    // Only the JSON's `store` needs the owner, so only it lists the sessions for a whole id.
    // That id needs no session the caller may list (a key's holder of another uid names its
    // owner's so), as in `id_of`.
    let (id, owner) = if json {
        match crate::session::require(session) {
            Ok(l) => {
                let id = l
                    .entry
                    .id
                    .parse()
                    .map_err(|e| anyhow::anyhow!("{}: {e}", l.entry.id))?;
                (id, Some(l.owner))
            }
            Err(e) => (session.parse::<ttx_id::Id>().map_err(|_| e)?, None),
        }
    } else {
        (crate::session::id_of(session)?, None)
    };
    req.argv = argv;
    req.cwd = std::env::current_dir()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    let started = crate::now_unix_ns();
    let r = ask(&id.to_string(), &req)?;
    let ended = crate::now_unix_ns();
    if r.typed {
        if json {
            // The queue's reply holds the exit alone: the output is in the session's recording.
            let store = owner.map(|owner| format!("owned/{owner}/{id}"));
            let ran = crate::exec::Ran {
                exit: Some(r.exit_code),
                signal: None,
                started,
                ended,
                session: Some(id),
                store,
                stdout: None,
                stderr: None,
            };
            ran.print()?;
        }
        return Ok(r.exit_code);
    }
    // Not run: 127 when there was nothing to run, 125 otherwise, so a
    // caller can tell these from the command's own failures (as env(1)).
    eprintln!("ttx: refused: {}", r.refused);
    let not_found = r.refused.contains("not found");
    if json {
        let kind = if not_found { "not_found" } else { "refused" };
        crate::json::print_error_kind(&format!("refused: {}", r.refused), kind);
    }
    Ok(if not_found { 127 } else { 125 })
}

/// A queue request with the bearer grant, `wait` seconds (default 10), and
/// `env` for a run.
fn request(wait: Option<f64>, env: Vec<String>) -> anyhow::Result<Submit> {
    // `send` holds its own to 30 s; exec's wait the proxy caps at 600.
    anyhow::ensure!(
        wait.is_none_or(|secs| secs >= 0.0),
        "--wait takes 0 or more seconds"
    );
    anyhow::ensure!(
        env.iter().all(|v| v.contains('=')),
        "--env takes NAME=value"
    );
    Ok(Submit {
        // The bearer grant, from the environment only (an argument would be
        // world-readable and recorded); the principal is the grant's.
        grant: crate::client::optional_grant()?.unwrap_or_default(),
        wait_ms: wait.map_or(10_000, |secs| (secs * 1000.0) as u32),
        env,
        ..Submit::default()
    })
}

fn ask(terminal: &str, req: &Submit) -> anyhow::Result<Reply> {
    let mut path = socket_path(terminal);
    // A proxy started before the UUID ids bound its queue under the old spelling.
    if let Ok(id) = terminal.parse::<ttx_id::Id>()
        && !path.exists()
        && socket_path(&id.to_legacy()).exists()
    {
        path = socket_path(&id.to_legacy());
    }
    let mut s = UnixStream::connect(&path).with_context(|| {
        format!(
            "connect to {} (is the terminal owned and open?)",
            path.display()
        )
    })?;
    let msg = req.encode_to_vec();
    s.write_all(
        &u32::try_from(msg.len())
            .context("request too long")?
            .to_le_bytes(),
    )?;
    s.write_all(&msg)?;
    read_reply(&mut s)
}

/// A proxy's answer: a little-endian length and a queue `Reply`.
pub(crate) fn read_reply(s: &mut UnixStream) -> anyhow::Result<Reply> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).context("no reply")?;
    let len = u32::from_le_bytes(len) as usize;
    // A reply is a flag, a reason and a code: more is not a proxy's.
    anyhow::ensure!(len <= 64 * 1024, "a reply of {len} bytes");
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Reply::decode(body.as_slice()).context("bad reply")
}

/// `\r`, `\n`, `\t`, `\e`, `\\`, `\xNN` to bytes.
pub(crate) fn unescape(s: &str) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match bytes.next() {
            Some(b'r') => out.push(b'\r'),
            Some(b'n') => out.push(b'\n'),
            Some(b't') => out.push(b'\t'),
            Some(b'e') => out.push(0x1b),
            Some(b'\\') => out.push(b'\\'),
            Some(b'x') => {
                let hex: Vec<u8> = bytes.by_ref().take(2).collect();
                anyhow::ensure!(
                    hex.len() == 2 && hex.iter().all(u8::is_ascii_hexdigit),
                    "\\x takes two hex digits"
                );
                let text = std::str::from_utf8(&hex).context("\\x takes two hex digits")?;
                out.push(u8::from_str_radix(text, 16).context("\\x takes two hex digits")?);
            }
            other => anyhow::bail!(
                "unknown escape \\{}",
                other.map_or(String::new(), |c| (c as char).to_string())
            ),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_negative_or_nan_wait_is_refused_and_a_long_one_kept() {
        for secs in [-1.0, f64::NAN] {
            assert!(request(Some(secs), Vec::new()).is_err(), "{secs}");
        }
        for (secs, ms) in [(0.0, 0), (120.0, 120_000)] {
            assert_eq!(
                request(Some(secs), Vec::new()).expect("request").wait_ms,
                ms
            );
        }
    }

    #[test]
    fn raw_and_wait_options_work_in_either_order() {
        use crate::cli::{Cli, Command};
        use clap::Parser;
        for order in [["--raw", "--wait", "1.5"], ["--wait", "1.5", "--raw"]] {
            let line = ["ttx", "send"]
                .into_iter()
                .chain(order)
                .chain(["build", "keys"]);
            let Command::Send(args) = Cli::try_parse_from(line).expect("valid flags").command
            else {
                panic!("not `ttx send`");
            };
            assert!(args.raw && !args.line);
            assert_eq!(
                request(args.wait, Vec::new()).expect("request").wait_ms,
                1500
            );
            assert_eq!(args.words, ["build", "keys"]);
        }
    }

    #[test]
    fn what_was_sent_is_as_documented() {
        let sent = Sent {
            target: ttx_id::Id::from_u128(7),
            bytes: 10,
            via: "token",
        };
        let json = crate::json::object("ttx.send/2", sent.json("line"));
        crate::contract::assert_documented(&json);
        assert_eq!(json["target"], ttx_id::Id::from_u128(7).to_string());
        assert_eq!(json["bytes"], 10);
    }

    #[test]
    fn raw_escapes_read_as_keys_send_them() {
        assert_eq!(unescape("y\\r").expect("ok"), b"y\r");
        assert_eq!(unescape("\\x03").expect("ok"), [3]);
        assert_eq!(unescape("\\e[A\\\\").expect("ok"), b"\x1b[A\\");
        assert!(unescape("\\q").is_err());
        assert!(unescape("\\xZZ").is_err());
        assert!(unescape("\\x+1").is_err());
        assert!(unescape("\\xA").is_err());
    }
}
