//! `ttx attach <terminal id>`: watch one of your owned terminals as it
//! runs, observe only (nothing typed here reaches it). It follows the
//! proxy's spool from its current end, across rotations, and leaves when
//! the proxy has ended and everything it wrote is shown.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

pub fn attach(args: &[String]) -> anyhow::Result<()> {
    let [id] = args else {
        anyhow::bail!("usage: ttx attach <terminal id>   (a terminal of yours under ttx shell)");
    };
    let id = id
        .parse::<ttx_id::Id>()
        .map_err(|e| anyhow::anyhow!("{id}: {e:?}"))?
        .to_string();
    let dir = crate::shell::spool_dir()?.join(&id);
    let found = segments(&dir);
    anyhow::ensure!(!found.is_empty(), "no recording {id} in {}", dir.display());
    let proxy = proxy_of(&found[0]);
    let mut seg = found.last().cloned().context("a segment")?;
    let mut offset = std::fs::metadata(&seg).map_or(0, |m| m.len());
    eprintln!("ttx: attached to {id}, from now on (observe only; Ctrl-C leaves)");
    let out = std::io::stdout();
    loop {
        let mut shown = false;
        if let Ok(reader) = Reader::open_at(&seg, offset) {
            let mut reader = reader;
            // A torn tail is a frame still being written: tried again.
            while let Some(Ok(payload)) = reader.next() {
                offset = reader.offset();
                if let Ok(v1::Frame {
                    body: Some(Body::Output(o)),
                    ..
                }) = ttx_frame::decode(&payload)
                {
                    out.lock().write_all(&o.data)?;
                    shown = true;
                }
            }
        }
        if shown {
            out.lock().flush()?;
            continue;
        }
        // Rotated: the next segment, from its start.
        if let Some(next) = segments(&dir).into_iter().find(|s| *s > seg) {
            seg = next;
            offset = 0;
            continue;
        }
        if proxy.is_none_or(|pid| !Path::new(&format!("/proc/{pid}")).exists()) {
            eprintln!("\r\nttx: {id} has ended");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn segments(dir: &Path) -> Vec<PathBuf> {
    let mut s: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    s.sort();
    s
}

/// The proxy recording it, from its terminal frame.
fn proxy_of(first: &Path) -> Option<u32> {
    let payload = Reader::open(first).ok()?.next()?.ok()?;
    match ttx_frame::decode(&payload).ok()?.body? {
        Body::Terminal(t) => Some(t.proxy_pid).filter(|&p| p != 0),
        _ => None,
    }
}
