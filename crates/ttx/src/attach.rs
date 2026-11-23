//! `ttx attach <terminal id>`: watch one of your owned terminals as it
//! runs, observe only (nothing typed here reaches it). It follows the
//! proxy's spool from its current end, across rotations, and leaves when
//! the proxy has ended and everything it wrote is shown.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use ttx_api::v1::{LiveOutput, WatchLiveRequest, WatchObservedLiveRequest};
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::{Index, ReadError, Reader};

pub fn attach(args: &[String]) -> anyhow::Result<()> {
    let (id, observed) = match args {
        [id] => (id, false),
        [flag, id] if flag == "--observed" => (id, true),
        _ => anyhow::bail!("usage: ttx attach [--observed] <recording id>"),
    };
    let id = id
        .parse::<Id>()
        .map_err(|e| anyhow::anyhow!("{id}: {e:?}"))?;
    let grant = crate::client::optional_grant()?;
    if observed {
        anyhow::ensure!(
            grant.is_none(),
            "TTX_GRANT only applies to managed recordings"
        );
        return attach_observed(id);
    }
    if let Some(token) = grant {
        return attach_granted(id, token);
    }
    let id = id.to_string();
    let dir = crate::shell::spool_dir()?.join(&id);
    let found = segments(&dir);
    anyhow::ensure!(
        !found.is_empty(),
        "no local recording {id} in {}; managed live observation requires an l grant",
        dir.display()
    );
    let proxy = proxy_of(&found[0]);
    let mut seg = found.last().cloned().context("a segment")?;
    let mut offset = complete_tail(&seg)?;
    eprintln!("ttx: attached to {id}, from now on (observe only; Ctrl-C leaves)");
    let out = std::io::stdout();
    loop {
        let mut shown = false;
        if let Ok(reader) = Reader::open_at(&seg, offset) {
            let mut reader = reader;
            // A torn tail is a frame still being written: tried again.
            while let Some(payload) = reader.next() {
                let payload = match payload {
                    Ok(payload) => payload,
                    Err(ReadError::Truncated { .. }) => break,
                    Err(error) => {
                        return Err(error).with_context(|| format!("read {}", seg.display()));
                    }
                };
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

/// Locate the last complete frame in a snapshot of the active spool segment.
fn complete_tail(segment: &Path) -> Result<u64, ReadError> {
    let end = std::fs::metadata(segment)?.len();
    if end == 0 {
        return Ok(0);
    }
    let checkpoint = Index::last_offset(&segment.with_extension("idx"))
        .ok()
        .filter(|&offset| offset < end);
    if let Some(offset) = checkpoint {
        let mut reader = Reader::open_bounded_at(segment, offset, end)?;
        if matches!(reader.next(), Some(Ok(_))) {
            return read_to_complete_tail(reader);
        }
    }
    let reader = Reader::open_bounded(segment, end)?;
    read_to_complete_tail(reader)
}

/// Advance the reader through valid frames, leaving a partial frame for the live loop.
fn read_to_complete_tail(mut reader: Reader) -> Result<u64, ReadError> {
    loop {
        match reader.next() {
            Some(Ok(_)) => {}
            None | Some(Err(ReadError::Truncated { .. })) => return Ok(reader.offset()),
            Some(Err(error)) => return Err(error),
        }
    }
}

/// Print the authorized proxy stream. Only the observer's stdout is used.
fn attach_granted(id: Id, token: String) -> anyhow::Result<()> {
    crate::client::with_daemon(async move |mut daemon| {
        let response = daemon
            .watch_live(WatchLiveRequest {
                recording: id.to_bytes().to_vec(),
                token,
            })
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.message()))?;
        print_stream(id, response.into_inner()).await
    })
}

fn attach_observed(id: Id) -> anyhow::Result<()> {
    crate::client::with_daemon(async move |mut daemon| {
        let response = daemon
            .watch_observed_live(WatchObservedLiveRequest {
                recording: id.to_bytes().to_vec(),
            })
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.message()))?;
        print_stream(id, response.into_inner()).await
    })
}

async fn print_stream(id: Id, mut stream: tonic::Streaming<LiveOutput>) -> anyhow::Result<()> {
    eprintln!("ttx: attached to {id}, from now on (observe only; Ctrl-C leaves)");
    let out = std::io::stdout();
    let mut out = out.lock();
    while let Some(chunk) = stream
        .message()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.message()))?
    {
        out.write_all(&chunk.data)?;
        out.flush()?;
    }
    eprintln!("\r\nttx: {id} has ended");
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use ttx_log::{Writer, crc32c};

    #[test]
    fn attach_skips_complete_frames_and_retries_the_active_frame() {
        let temp = tempfile::tempdir().expect("temporary spool");
        let path = temp.path().join("active.seg");
        let mut writer = Writer::create(&path, Id::from_u128(1)).expect("create segment");
        writer.append(b"previous").expect("append previous frame");
        writer.flush().expect("flush previous frame");
        let frame_start = writer.position();
        drop(writer);
        let mut spool = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open spool");
        spool.write_all(&4u32.to_le_bytes()).expect("start frame");
        assert_eq!(
            complete_tail(&path).expect("partial frame prefix"),
            frame_start
        );
        spool
            .write_all(&crc32c(b"next").to_le_bytes())
            .expect("write checksum");
        spool.write_all(b"ne").expect("write half frame");
        let offset = complete_tail(&path).expect("partial frame payload");
        assert_eq!(offset, frame_start);
        spool.write_all(b"xt").expect("complete frame");
        assert_eq!(
            Reader::open_at(&path, offset)
                .expect("read live")
                .next()
                .expect("frame")
                .expect("valid"),
            b"next"
        );
    }
}
