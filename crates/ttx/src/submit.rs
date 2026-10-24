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
    let usage = "usage: ttx submit [--principal NAME] [--wait SECS] <terminal id> <text...>";
    let (mut req, rest) = flags(args)?;
    let [terminal, words @ ..] = rest else {
        anyhow::bail!(usage);
    };
    anyhow::ensure!(!words.is_empty(), usage);
    req.text = words.join(" ");
    let r = ask(terminal, &req)?;
    if r.typed {
        Ok(())
    } else {
        anyhow::bail!("refused: {}", r.refused)
    }
}

/// `ttx run [--principal NAME] [--wait SECS] <terminal id> -- <argv...>`:
/// execute an exact argv on an agent-owned terminal, wait for it, and
/// leave with its exit code.
pub fn run(args: &[String]) -> anyhow::Result<i32> {
    let usage = "usage: ttx run [--principal NAME] [--wait SECS] [--env NAME=value]... <terminal id> -- <argv...>";
    let (mut req, rest) = flags(args)?;
    let [terminal, sep, argv @ ..] = rest else {
        anyhow::bail!(usage);
    };
    anyhow::ensure!(sep == "--" && !argv.is_empty(), usage);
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

fn flags(args: &[String]) -> anyhow::Result<(Submit, &[String])> {
    let mut req = Submit {
        principal: std::env::var("TTX_PRINCIPAL").unwrap_or_else(|_| "local".into()),
        wait_ms: 10_000,
        ..Submit::default()
    };
    let mut rest = args;
    loop {
        match rest {
            [flag, v, more @ ..] if flag == "--principal" => {
                req.principal.clone_from(v);
                rest = more;
            }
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
            _ => return Ok((req, rest)),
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
