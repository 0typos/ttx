//! `ttx submit` and `ttx run`: the clients of an owned terminal's
//! submission queue (`ttx_proxy::queue`).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use anyhow::Context;
use ttx_frame::Message;
use ttx_frame::queue::{Reply, Submit};
use ttx_proxy::queue::socket_path;

/// `ttx submit`.
pub fn submit(args: &[String]) -> anyhow::Result<()> {
    let usage = "usage: ttx submit [--wait SECS] [--raw] <terminal id> <text...>";
    let (mut req, rest, raw) = flags(args)?;
    let [terminal, words @ ..] = rest else {
        anyhow::bail!(usage);
    };
    anyhow::ensure!(!words.is_empty(), usage);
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

/// `ttx run [--wait SECS] <terminal id> -- <argv...>`:
/// execute an exact argv on an agent-owned terminal, wait for it, and
/// leave with its exit code.
pub fn run(args: &[String]) -> anyhow::Result<i32> {
    let usage = "usage: ttx run [--wait SECS] [--env NAME=value]... <terminal id> -- <argv...>";
    let (mut req, rest, raw) = flags(args)?;
    let [terminal, sep, argv @ ..] = rest else {
        anyhow::bail!(usage);
    };
    anyhow::ensure!(!raw && sep == "--" && !argv.is_empty(), usage);
    req.argv = argv.to_vec();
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

fn flags(args: &[String]) -> anyhow::Result<(Submit, &[String], bool)> {
    let mut req = Submit {
        // The bearer grant, from the environment only (an argument would be
        // world-readable and recorded); the principal is the grant's.
        grant: crate::client::optional_grant()?.unwrap_or_default(),
        wait_ms: 10_000,
        ..Submit::default()
    };
    let mut rest = args;
    let mut raw = false;
    loop {
        match rest {
            [flag, v, more @ ..] if flag == "--env" => {
                anyhow::ensure!(v.contains('='), "--env takes NAME=value");
                req.env.push(v.clone());
                rest = more;
            }
            [flag, v, more @ ..] if flag == "--wait" => {
                let secs: f64 = v.parse().context("--wait takes seconds")?;
                req.wait_ms = (secs * 1000.0) as u32;
                rest = more;
            }
            [flag, more @ ..] if flag == "--raw" => {
                raw = true;
                rest = more;
            }
            _ => return Ok((req, rest, raw)),
        }
    }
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
    let mut len = [0u8; 4];
    s.read_exact(&mut len).context("no reply")?;
    let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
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
        for order in [["--raw", "--wait", "1.5"], ["--wait", "1.5", "--raw"]] {
            let args: Vec<_> = order
                .into_iter()
                .chain(["terminal", "keys"])
                .map(str::to_owned)
                .collect();
            let (req, rest, raw) = flags(&args).expect("valid flags");
            assert!(raw);
            assert_eq!(req.wait_ms, 1500);
            assert_eq!(rest, &args[3..]);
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
