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

/// `ttx attach [--observed | --view] ID|NAME`: a running detachable session (owner or
/// root), else a recording, watched.
pub fn attach(target: &str, observed: bool, view: bool) -> anyhow::Result<()> {
    let mut id = target.to_owned();
    // The caller's own session is theirs to watch, whatever key is configured.
    let mut own = false;
    if !observed && let Some(live) = crate::session::resolve(target)? {
        own = true;
        if live.entry.detachable {
            std::process::exit(crate::detach::attach(&live, view)?);
        }
        // A session that stays with its terminal is only watched, as its recording; from
        // no terminal nothing is typed, so that is what was asked.
        // SAFETY: isatty only queries the descriptor.
        let typing = !view && unsafe { libc::isatty(0) } == 1;
        anyhow::ensure!(
            !typing,
            "not detachable: it stays with its terminal (--fixed, nested in another ttx shell, \
             or on pipes); --view watches it"
        );
        id = live.entry.id;
    }
    let id = id
        .parse::<Id>()
        .map_err(|e| anyhow::anyhow!("{id}: {e:?}"))?;
    let grant = crate::client::optional_grant()?;
    if observed {
        anyhow::ensure!(
            grant.is_none(),
            "TTX_TOKEN only applies to managed recordings"
        );
        return attach_observed(id);
    }
    // A key, where configured, before a token: it is what the holder was given.
    // The view follows live output from now on and replays no history: l
    // alone, which the daemon's refusal names when the key lacks it.
    if view
        && !own
        && let Some((id, token)) = crate::key::exchange(&id.to_string(), "l")?
    {
        return attach_granted(id, token);
    }
    if let Some(token) = grant {
        return attach_granted(id, token);
    }
    let id = id.to_string();
    let dir = crate::shell::spool_dir()?.join(&id);
    let mut segments_at_start = segments(&dir);
    let Some(segment) = segments_at_start.pop() else {
        anyhow::bail!(
            "no local recording {id} in {}; managed live observation requires a token holding l (live observation)",
            dir.display()
        );
    };
    let first = segments_at_start.first().unwrap_or(&segment);
    let proxy = proxy_of(first).map(|pid| PathBuf::from(format!("/proc/{pid}")));
    let offset = complete_tail(&segment)?;
    eprintln!("ttx: attached to {id}, from now on (observe only; Ctrl-C leaves)");
    follow_local(
        segment,
        offset,
        &mut std::io::stdout(),
        || proxy.as_ref().is_some_and(|path| path.exists()),
        || segments(&dir),
    )?;
    eprintln!("\r\nttx: {id} has ended");
    Ok(())
}

/// Read new frames from the active segment and any successor until the proxy exits.
fn follow_local(
    mut segment: PathBuf,
    mut offset: u64,
    out: &mut impl Write,
    mut proxy_running: impl FnMut() -> bool,
    mut list_segments: impl FnMut() -> Vec<PathBuf>,
) -> anyhow::Result<()> {
    let mut successor = None;
    loop {
        // A proxy that exits during this pass may publish more bytes before
        // it disappears. Start the last pass after observing its exit.
        let running = proxy_running();
        let mut shown = false;
        if let Ok(mut reader) = Reader::open_at(&segment, offset) {
            // Retry a partial frame on the next pass.
            while let Some(payload) = reader.next() {
                let payload = match payload {
                    Ok(payload) => payload,
                    Err(ReadError::Truncated { .. }) => break,
                    Err(error) => {
                        return Err(error).with_context(|| format!("read {}", segment.display()));
                    }
                };
                offset = reader.offset();
                if let Ok(v1::Frame {
                    body: Some(Body::Output(o)),
                    ..
                }) = ttx_frame::decode(&payload)
                {
                    out.write_all(&o.data)?;
                    shown = true;
                }
            }
        }
        if shown {
            out.flush()?;
            continue;
        }
        if let Some(next) = successor.take() {
            segment = next;
            offset = 0;
            continue;
        }
        // The successor seals the current segment. Reopen the sealed file
        // once to read any bytes written after the last pass reached EOF.
        successor = list_segments().into_iter().find(|path| *path > segment);
        if successor.is_some() {
            continue;
        }
        if !running {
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
pub(crate) fn attach_granted(id: Id, token: String) -> anyhow::Result<()> {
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
    use std::io::{Seek, SeekFrom};
    use ttx_log::{IndexWriter, Writer, crc32c};

    #[tokio::test]
    async fn attach_surfaces_an_error_from_the_live_stream() {
        struct FailedChunk;

        impl tonic::codec::Decoder for FailedChunk {
            type Item = LiveOutput;
            type Error = tonic::Status;

            fn decode(
                &mut self,
                _body: &mut tonic::codec::DecodeBuf<'_>,
            ) -> Result<Option<LiveOutput>, tonic::Status> {
                Err(tonic::Status::data_loss("live output was lost"))
            }
        }

        let body = axum::body::Body::from([0, 0, 0, 0, 1, 0].as_slice());
        let stream = tonic::Streaming::new_response(
            FailedChunk,
            body,
            axum::http::StatusCode::OK,
            None,
            None,
        );
        let err = print_stream(Id::from_u128(1), stream)
            .await
            .expect_err("stream error");
        assert_eq!(err.to_string(), "live output was lost");
    }

    #[test]
    fn attach_drains_the_last_bytes_and_a_rotation_after_the_proxy_has_ended() {
        let temp = tempfile::tempdir().expect("temporary spool");
        let first = temp.path().join("a.seg");
        let mut writer = Writer::create(&first, Id::from_u128(1)).expect("segment");
        writer.flush().expect("header");
        let offset = writer.position();
        let output = |data: &[u8]| {
            ttx_frame::encode(&v1::Frame {
                time: None,
                body: Some(Body::Output(v1::Output {
                    data: data.to_vec(),
                    ..Default::default()
                })),
            })
        };
        let mut writer = Some(writer);
        let stopped = || {
            if let Some(mut writer) = writer.take() {
                writer.append(&output(b"last frame")).expect("last frame");
                writer.flush().expect("flush last frame");
                let next = temp.path().join("b.seg");
                let mut writer = Writer::create(&next, Id::from_u128(2)).expect("rotation");
                writer
                    .append(&output(b" and rotation"))
                    .expect("next frame");
                writer.flush().expect("flush next frame");
            }
            false
        };
        let mut seen = Vec::new();
        follow_local(first, offset, &mut seen, stopped, || segments(temp.path()))
            .expect("finish attach");
        assert_eq!(seen, b"last frame and rotation");
    }

    #[test]
    fn a_rotation_published_after_eof_still_yields_the_preceding_frames() {
        let temp = tempfile::tempdir().expect("temporary spool");
        let first = temp.path().join("a.seg");
        let mut writer = Writer::create(&first, Id::from_u128(1)).expect("segment");
        writer.flush().expect("header");
        let offset = writer.position();
        let mut writer = Some(writer);
        let mut seen = Vec::new();
        follow_local(
            first,
            offset,
            &mut seen,
            || false,
            || {
                if let Some(mut writer) = writer.take() {
                    let frame = v1::Frame {
                        time: None,
                        body: Some(Body::Output(v1::Output {
                            data: b"tail before rotation".to_vec(),
                            ..Default::default()
                        })),
                    };
                    writer
                        .append(&ttx_frame::encode(&frame))
                        .expect("final frame");
                    writer.sync().expect("finish segment");
                    Writer::create(&temp.path().join("b.seg"), Id::from_u128(2)).expect("rotate");
                }
                segments(temp.path())
            },
        )
        .expect("finish attach");
        assert_eq!(seen, b"tail before rotation");
    }

    #[test]
    fn proxy_identity_rejects_pid_zero() {
        let temp = tempfile::tempdir().expect("temporary spool");
        for (pid, expected) in [(42, Some(42)), (0, None)] {
            let path = temp.path().join(format!("{pid}.seg"));
            let mut writer = Writer::create(&path, Id::from_u128(1)).expect("segment");
            let frame = v1::Frame {
                time: None,
                body: Some(Body::Terminal(v1::Terminal {
                    proxy_pid: pid,
                    ..Default::default()
                })),
            };
            writer
                .append(&ttx_frame::encode(&frame))
                .expect("terminal frame");
            writer.flush().expect("flush");
            assert_eq!(proxy_of(&path), expected);
        }
    }

    #[test]
    fn attach_uses_the_last_complete_checkpoint() {
        let temp = tempfile::tempdir().expect("temporary spool");
        let path = temp.path().join("active.seg");
        let mut writer = Writer::create(&path, Id::from_u128(1)).expect("segment");
        let previous = b"previous";
        writer.append(previous).expect("first frame");
        let checkpoint = writer.position();
        writer.append(b"checkpoint").expect("checkpoint frame");
        writer.flush().expect("flush segment");
        let mut file = OpenOptions::new().write(true).open(&path).expect("segment");
        file.seek(SeekFrom::Start(checkpoint - previous.len() as u64))
            .expect("locate previous payload");
        file.write_all(b"x").expect("damage previous payload");

        let mut index = IndexWriter::create(&path.with_extension("idx")).expect("index");
        index.push(1, checkpoint).expect("checkpoint");
        index.sync().expect("sync index");
        assert_eq!(complete_tail(&path).expect("tail"), writer.position());
    }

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
