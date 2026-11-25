//! `ttx agent submit` and `ttx agent run`: the clients of an owned terminal's
//! submission queue (`ttx_proxy::queue`).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::Context;
use ttx_frame::Message;
use ttx_frame::queue::{Reply, Submit};
use ttx_proxy::queue::socket_path;

/// `ttx agent submit`'s arguments.
#[derive(clap::Args, Debug)]
pub struct SubmitArgs {
    /// How long to wait for the prompt to be clear, in seconds.
    #[arg(long, value_name = "SECS")]
    pub wait: Option<f64>,
    /// Send keys rather than a line: \r, \n, \t, \e, \\ and \xNN escapes (the token's w bit).
    #[arg(long)]
    pub raw: bool,
    /// With a service key (TTX_KEY_FILE or TTX_KEY): the session to type into, by id (its
    /// name or the start of its id where it is yours to see); the daemon hands the line
    /// to it, and no terminal id is given.
    #[arg(long, value_name = "ID|NAME", conflicts_with = "raw")]
    pub session: Option<String>,
    /// The owned terminal's id, then the line to type; with --session, the line alone.
    /// After `--`, a line may start with '-'.
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "TERMINAL LINE"
    )]
    pub words: Vec<String>,
}

impl SubmitArgs {
    /// The terminal (none with --session) and the line's words.
    pub fn split(&self) -> anyhow::Result<(Option<&str>, &[String])> {
        if self.session.is_some() {
            return Ok((None, &self.words));
        }
        match self.words.split_first() {
            Some((terminal, text)) if !text.is_empty() => Ok((Some(terminal), text)),
            _ => anyhow::bail!("give the terminal's id, then the line"),
        }
    }
}

/// `ttx agent run`'s arguments.
#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// How long to wait for the terminal to be free, in seconds.
    #[arg(long, value_name = "SECS")]
    pub wait: Option<f64>,
    /// Set a variable for the command; the last value of a name wins.
    #[arg(long, value_name = "NAME=value")]
    pub env: Vec<String>,
    /// The agent-owned terminal's id.
    pub terminal: String,
    /// The exact argv to execute, after `--`.
    #[arg(last = true, required = true)]
    pub argv: Vec<String>,
}

/// `ttx agent submit [--wait SECS] [--raw] <terminal id> <text...>`.
pub fn submit(args: SubmitArgs) -> anyhow::Result<()> {
    let (terminal, words) = args.split()?;
    let Some(terminal) = terminal else {
        let wait = args.wait.map_or(10_000, |secs| (secs * 1000.0) as u32);
        let session = args.session.as_deref().unwrap_or_default();
        return crate::key::submit(session, words.join(" "), wait);
    };
    submit_to(terminal, words, args.wait, args.raw)
}

/// Submit prompt-aware input to a shell by name or id.
pub(crate) fn send_line(target: &str, words: &[String], wait: Option<f64>) -> anyhow::Result<()> {
    anyhow::ensure!(
        crate::key::configured() || crate::client::optional_grant()?.is_some(),
        "send --line needs TTX_TOKEN, or a service key in TTX_KEY_FILE or TTX_KEY"
    );
    if crate::key::configured() {
        let wait_ms = wait.map_or(10_000, |secs| (secs * 1000.0) as u32);
        return crate::key::submit(target, words.join(" "), wait_ms);
    }
    let terminal = crate::session::id_of(target)?;
    submit_to(&terminal.to_string(), words, wait, false)
}

/// Send a line or raw keys through the terminal's queue.
fn submit_to(terminal: &str, words: &[String], wait: Option<f64>, raw: bool) -> anyhow::Result<()> {
    let mut req = request(wait, Vec::new())?;
    if raw {
        // Raw input (the grant's `w` bit): escapes for what a key sends,
        // `\r`, `\n`, `\t`, `\e`, `\\`, and `\xNN`.
        req.raw = unescape(&words.join(" "))?;
        anyhow::ensure!(!req.raw.is_empty(), "no keys to send");
    } else {
        req.text = words.join(" ");
    }
    let r = ask(terminal, &req)?;
    if r.typed {
        Ok(())
    } else {
        anyhow::bail!("refused: {}", r.refused)
    }
}

/// `ttx agent run [--wait SECS] [--env NAME=value]... <terminal id> -- <argv...>`:
/// execute an exact argv on an agent-owned terminal, wait for it, and
/// leave with its exit code.
pub fn run(args: RunArgs) -> anyhow::Result<i32> {
    let mut req = request(args.wait, args.env)?;
    let terminal = &args.terminal;
    req.argv = args.argv;
    req.cwd = std::env::current_dir()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    let r = ask(terminal, &req)?;
    if r.typed {
        return Ok(r.exit_code);
    }
    // Not run: 127 when there was nothing to run, 125 otherwise, so a
    // caller can tell these from the command's own failures (as env(1)).
    eprintln!("ttx: refused: {}", r.refused);
    Ok(if r.refused.contains("not found") {
        127
    } else {
        125
    })
}

/// A queue request with the bearer grant, `wait` seconds (default 10), and
/// `env` for a run.
fn request(wait: Option<f64>, env: Vec<String>) -> anyhow::Result<Submit> {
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
    let path = socket_path(terminal);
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
    fn raw_and_wait_options_work_in_either_order() {
        use crate::cli::{Agent, Cli, Command};
        use clap::Parser;
        for order in [["--raw", "--wait", "1.5"], ["--wait", "1.5", "--raw"]] {
            let line = ["ttx", "agent", "submit"]
                .into_iter()
                .chain(order)
                .chain(["terminal", "keys"]);
            let Command::Agent {
                command: Agent::Submit(args),
            } = Cli::try_parse_from(line).expect("valid flags").command
            else {
                panic!("not `ttx agent submit`");
            };
            assert!(args.raw);
            assert_eq!(
                request(args.wait, Vec::new()).expect("request").wait_ms,
                1500
            );
            assert_eq!(
                args.split().expect("split"),
                (Some("terminal"), &["keys".to_owned()][..])
            );
        }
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
