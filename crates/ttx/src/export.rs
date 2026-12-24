//! `ttx store export <terminal dir>`: a terminal's output as an asciicast v2 on
//! stdout, playable by asciinema 2.4 and renderable by agg (E7). Output
//! frames become `o` events, coalesced within a frame interval (one event
//! per driver write made a cast five times the size of its bytes, E7);
//! size changes become `r` events; evidence gaps become `m` markers, so a
//! loss shows as a marker rather than a silent jump (acceptance criterion
//! 4). Each event's text is valid UTF-8: a character split across driver
//! writes waits for the rest, and bytes that are not UTF-8 are replaced.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::RangeInclusive;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::Context;
use ttx_api::ExportFailure;
use ttx_api::v1::{ExportCommandRequest, ExportStoreChunk, ExportStoreRequest};
use ttx_frame::v1::{self, Time, frame::Body};
use ttx_id::Id;
use ttx_index::CommandSpan;
use ttx_log::tombstone::{PRIVATE_CLOSED, PRIVATE_INTERRUPTED, is_tombstoned};
use ttx_log::{ReadError, Reader, parse_segment_selection, retained_segments, segment_id};
use ttx_model::OutputBounds;

use crate::inputs::{Inputs, Scripts};
use crate::termfilter::Filter;
use crate::{marker_label, stops_capture};

/// Writes closer together than this share an event.
const COALESCE_NS: u64 = 1_000_000;
/// Bound the pending event even when capture timestamps stop advancing.
const COALESCE_BYTES: usize = 64 * 1024;

/// `ttx store export`'s arguments: a terminal directory, or with `--store`
/// a recording the daemon exports.
#[derive(clap::Args, Debug)]
pub struct ExportArgs {
    /// Ask the daemon for a recording in its store, rather than read a directory.
    #[arg(long)]
    pub store: bool,
    /// The terminal directory, or with --store the recording.
    pub recording: String,
    /// Only these segments: FIRST or FIRST..LAST.
    #[arg(long, value_name = "FIRST[..LAST]")]
    pub segment: Option<String>,
    /// Start at this byte offset in the first segment.
    #[arg(long, value_name = "OFFSET", requires = "segment")]
    pub from: Option<u64>,
    /// With --store: only one command's output.
    #[arg(
        long,
        value_name = "ID",
        requires = "store",
        conflicts_with = "segment"
    )]
    pub command: Option<String>,
}

/// `ttx store export [--store] <recording> [--segment FIRST[..LAST] [--from
/// OFFSET]]` and `ttx store export --store <recording> --command ID`.
pub fn export(args: ExportArgs) -> anyhow::Result<()> {
    let ExportArgs {
        store,
        recording: key,
        segment,
        from: offset,
        command,
    } = args;
    let segment = segment.as_deref();
    if store {
        daemon_cast(
            &key,
            segment,
            offset,
            command.as_deref(),
            &mut io::stdout().lock(),
        )
    } else {
        export_local(&key, segment, offset, false)
    }
}

/// The daemon's asciicast of a recording, a range of it, or one of its commands, into
/// `out`: `ttx replay` plays what this exports, so it can read nothing export could not.
pub(crate) fn daemon_cast(
    recording: &str,
    segment: Option<&str>,
    offset: Option<u64>,
    command: Option<&str>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    match command {
        Some(id) => export_command(recording, id.parse().context("invalid command ID")?, out),
        None => export_store(recording, segment, offset, out),
    }
}

/// The sandboxed export child receives a directory and optional segment or size request.
pub fn export_child(args: &[String]) -> anyhow::Result<()> {
    match args {
        [dir] => export_local(dir, None, None, true),
        [dir, mode] if mode == "sizes" => {
            let sizes = recording_sizes(Path::new(dir))?;
            serde_json::to_writer(io::stdout().lock(), &sizes)?;
            Ok(())
        }
        [dir, segment] => export_local(dir, Some(segment), None, true),
        [dir, segment, offset] => export_local(dir, Some(segment), Some(offset.parse()?), true),
        _ => anyhow::bail!("usage: ttx __export <directory> [segment ID [offset]]"),
    }
}

/// Write the daemon's asciicast stream to `out`.
fn export_store(
    recording: &str,
    segment: Option<&str>,
    offset: Option<u64>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let request = ExportStoreRequest {
        recording: recording.to_owned(),
        segment: segment.map(str::to_owned),
        token: crate::client::optional_grant()?,
        offset,
        environment: false,
        inspect_bytes: false,
        sizes: false,
    };
    crate::client::with_daemon(async move |mut client| {
        copy_cast(client.export_store(request).await?.into_inner(), out).await
    })
}

/// Request the separately negotiated bounded export method.
fn export_command(recording: &str, id: Id, out: &mut impl Write) -> anyhow::Result<()> {
    let request = ExportCommandRequest {
        recording: recording.to_owned(),
        command_id: id.to_bytes().into(),
        inspect_bytes: false,
        inputs: false,
        token: crate::client::optional_grant()?,
    };
    crate::client::with_daemon(async move |mut client| {
        copy_cast(client.export_command(request).await?.into_inner(), out).await
    })
}

/// Copy a daemon export as an asciicast without rewriting its events.
async fn copy_cast(
    mut stream: tonic::Streaming<ExportStoreChunk>,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    while let Some(chunk) = stream.message().await? {
        out.write_all(&chunk.data)?;
    }
    out.flush()?;
    Ok(())
}

/// Resolve a command's coordinates inside the authorized recording in the sandbox.
pub fn command_child(args: &[String]) -> anyhow::Result<()> {
    let [db, recording, dir, id] = args else {
        anyhow::bail!(
            "the command export worker needs an index, recording, directory and command ID"
        );
    };
    let index = crate::ingest::open_for_worker(Path::new(db))?;
    let id = id.parse()?;
    if std::env::var_os("TTX_EXPORT_INPUTS").is_some() {
        let span = index
            .command_span(recording, id)?
            .ok_or(ExportFailure::Missing)?;
        let document = if span.piped {
            // A run's command had no terminal to be given input at. A script file it gave to
            // `ssh` is all there can be.
            let cid = index.command_cid(recording, id)?;
            drop(index);
            run_scripts(Path::new(dir), &span, cid.ok_or(ExportFailure::NoStreams)?)?
        } else {
            let bounds = index.command_output_bounds(recording, id)?;
            drop(index);
            command_inputs(Path::new(dir), &span, bounds)?
        };
        serde_json::to_writer(io::stdout().lock(), &document)?;
        return Ok(());
    }
    let bounds = index.command_output_bounds(recording, id)?;
    // A run's command has no bounds in a terminal's output: what it wrote, where kept, is
    // in its own files.
    let cid = match bounds {
        Some(_) => None,
        None => index.command_cid(recording, id)?,
    };
    drop(index);
    let out = std::io::stdout();
    let mut out = io::BufWriter::new(out.lock());
    match (bounds, cid) {
        (Some(bounds), _) => {
            cast_command(Path::new(dir), bounds, BytePreview::requested(), &mut out)?
        }
        (None, Some(cid)) if BytePreview::requested() => {
            BytePreview::piped(Path::new(dir), cid, &mut out)?
        }
        (None, Some(cid)) => cast_piped(Path::new(dir), cid, &mut out)?,
        (None, None) => return Err(ExportFailure::NoBounds.into()),
    }
    out.flush()?;
    Ok(())
}

/// Convert the specified recording or segment without involving the daemon.
fn export_local(
    dir: &str,
    segment: Option<&str>,
    offset: Option<u64>,
    store: bool,
) -> anyhow::Result<()> {
    let selection = segment
        .map(|text| parse_segment_selection(text).context("invalid segment selection"))
        .transpose()?;
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    cast(Path::new(dir), selection, offset, store, &mut out)?;
    out.flush()?;
    Ok(())
}

/// Capture the segment list before writing the cast.
fn segments(dir: &Path, selection: Option<&RangeInclusive<Id>>) -> anyhow::Result<Vec<PathBuf>> {
    if let Some(selection) = selection {
        return retained_segments(dir, selection)
            .map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => {
                    anyhow::Error::new(error).context(ExportFailure::Missing)
                }
                _ => anyhow::Error::new(error).context(ExportFailure::Unreadable),
            })?
            .context(ExportFailure::Expired);
    }
    let entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("read {}", dir.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<_>>()?;
    // A recording with a hole would play back wrong, not partly.
    for path in &entries {
        if path.extension().is_none_or(|e| e != "expired") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if matches!(stem.split_once('-'), Some((cid, "0" | "1")) if cid.parse::<u64>().is_ok()) {
            continue;
        }
        if !fs::symlink_metadata(path)?.is_file()
            || (segment_id(path).is_none() && Id::from_legacy(stem).is_none())
        {
            return Err(ExportFailure::Unreadable.into());
        }
        return Err(ExportFailure::Expired)
            .with_context(|| format!("{}: raw expired for part of this recording", dir.display()));
    }
    let mut paths: Vec<PathBuf> = entries
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    paths.sort();
    anyhow::ensure!(!paths.is_empty(), ExportFailure::Missing);
    Ok(paths)
}

/// Read bounded closure metadata in a caller-supplied directory.
fn recording_interrupted(dir: &Path) -> io::Result<bool> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(PRIVATE_CLOSED))
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    let mut marker = Vec::new();
    file.take(PRIVATE_INTERRUPTED.len() as u64 + 1)
        .read_to_end(&mut marker)?;
    Ok(marker == PRIVATE_INTERRUPTED)
}

/// Snapshot each path, its logical read limit and its stored file length.
fn snapshot(
    dir: &Path,
    selection: Option<&RangeInclusive<Id>>,
    store: bool,
) -> anyhow::Result<Vec<(PathBuf, u64, u64)>> {
    let files = segments(dir, selection)?
        .into_iter()
        .map(|path| {
            let meta = if store {
                fs::symlink_metadata(&path)
            } else {
                fs::metadata(&path)
            }
            .with_context(|| format!("snapshot {}", path.display()))?;
            anyhow::ensure!(
                meta.is_file(),
                "{} is not a regular segment",
                path.display()
            );
            // The bound is an offset into the segment, not the size of a sealed file;
            // only the store seals, and its names are never followed.
            let len = if store {
                ttx_log::logical_len(&path)
                    .with_context(|| format!("snapshot {}", path.display()))?
            } else {
                meta.len()
            };
            Ok((path, len, meta.len()))
        })
        .collect::<anyhow::Result<_>>()?;
    anyhow::ensure!(!is_tombstoned(dir), "recording is deleted");
    Ok(files)
}

/// Count original payloads before replay coalesces writes or replaces invalid UTF-8.
/// Input lengths describe traffic. Only admitted bytes occupy payload space in the log.
fn recording_sizes(dir: &Path) -> anyhow::Result<serde_json::Value> {
    let mut log = 0u64;
    let mut stored = 0u64;
    let mut output = 0u64;
    let mut input = 0u64;
    let mut input_metadata = 0u64;
    let mut input_events = 0u64;
    for (path, len, file_len) in snapshot(dir, None, true)? {
        log = log.checked_add(len).context("log size overflow")?;
        stored = stored.checked_add(file_len).context("file size overflow")?;
        if len == 0 {
            continue;
        }
        let mut reader = Reader::open_bounded(&path, len)?;
        let mut start = reader.offset();
        let mut payload = Vec::new();
        while let Some(read) = reader.next_into(&mut payload) {
            read?;
            match ttx_frame::decode(&payload)?.body {
                Some(Body::Output(o)) => output += o.data.len() as u64,
                Some(Body::Input(i)) => {
                    let retained = i.admitted.len() as u64;
                    input += retained;
                    input_metadata += reader.offset() - start - retained;
                    input_events += 1;
                }
                _ => {}
            }
            start = reader.offset();
        }
        anyhow::ensure!(reader.offset() == len, "segment shortened after snapshot");
    }
    Ok(serde_json::json!({
        "schema": "ttx.sizes/1", "log": log, "stored": stored, "output": output,
        "input": input, "metadata": log - output - input,
        "input_metadata": input_metadata, "input_events": input_events,
    }))
}

/// What a run's command wrote to its standard output and error (decision 33), as a cast:
/// each destination's kept bytes at the times they came, a line where bytes were not kept,
/// and a last line where it was not followed to its end. A pipe's line feeds are a
/// terminal's line ends here.
fn cast_piped(dir: &Path, cid: u64, out: &mut impl Write) -> anyhow::Result<()> {
    use ttx_log::piped::{self, Found, Kind};
    let gap = |n: u64| format!("\r\n[… {n} bytes not kept …]\r\n").into_bytes();
    // Never join a partial character across streams, gaps or snapshot markers.
    let finish_prefix = |prefix: &mut Vec<u8>, at, events: &mut Vec<(u64, Vec<u8>)>| {
        if !prefix.is_empty() {
            events.push((
                at,
                String::from_utf8_lossy(prefix).into_owned().into_bytes(),
            ));
            prefix.clear();
        }
    };
    let mut events: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut notes = Vec::new();
    let mut streams = serde_json::Map::new();
    let mut pending_output = false;
    let ends = piped::Ends::read(dir);
    for (slot, name, stream) in [(0u8, "its output", "stdout"), (1, "its error", "stderr")] {
        match ends.find(dir, cid, slot) {
            Found::Piped(p) => {
                let (parts, after) = p.parts();
                let mut retained = 0u64;
                let mut lost = after;
                let mut snapshots = 0u64;
                let mut at = 0;
                let mut prefix = Vec::new();
                let mut cr = false;
                for (r, bytes, missing) in parts {
                    retained += bytes.len() as u64;
                    lost = lost.saturating_add(missing);
                    if r.kind == Kind::File {
                        snapshots += bytes.len() as u64;
                    }

                    // File repairs are timestamped at the end. Preserve offset
                    // order within each destination when merging both streams.
                    at = at.max(r.ts_unix_ns);
                    if missing > 0 || r.kind == Kind::File {
                        finish_prefix(&mut prefix, at, &mut events);
                        cr = false;
                    }
                    if missing > 0 {
                        events.push((at, gap(missing)));
                    }
                    if r.kind == Kind::File {
                        events.push((
                            at,
                            format!(
                                "\r\n[… file snapshot, {} bytes, writer unknown …]\r\n",
                                bytes.len()
                            )
                            .into_bytes(),
                        ));
                    }

                    // Complete UTF-8 in each destination before merging by time.
                    let mut data = std::mem::take(&mut prefix);
                    data.reserve(bytes.len());
                    for &byte in bytes {
                        if byte == b'\n' && !cr {
                            data.push(b'\r');
                        }
                        cr = byte == b'\r';
                        data.push(byte);
                    }
                    prefix = data.split_off(data.len() - incomplete_tail(&data));
                    if !data.is_empty() {
                        events.push((at, data));
                    }
                    if r.kind == Kind::File {
                        finish_prefix(&mut prefix, at, &mut events);
                        cr = false;
                        events.push((at, b"\r\n[... end file snapshot ...]\r\n".to_vec()));
                    }
                }
                finish_prefix(&mut prefix, at, &mut events);
                let state = match &p.end {
                    None => "pending",
                    Some(end) if end.kind == Kind::Cut => "cut",
                    Some(_) => "ended",
                };
                streams.insert(
                    stream.to_owned(),
                    serde_json::json!({
                        "kept": retained, "missing": lost, "snapshot": snapshots, "state": state
                    }),
                );
                match &p.end {
                    Some(end) => {
                        if after > 0 {
                            events.push((at.max(end.ts_unix_ns), gap(after)));
                        }
                        if end.kind == Kind::Cut {
                            notes.push(format!("{name} was not followed to its end"));
                        }
                    }
                    None => {
                        pending_output = true;
                        notes.push(format!("the end of {name} is unconfirmed"));
                    }
                }
            }
            Found::Expired => {
                streams.insert(stream.to_owned(), serde_json::json!({"state":"expired"}));
                notes.push(format!(
                    "{name} expired, past the age or its user's cap for kept output"
                ));
            }
            Found::Removed => {
                streams.insert(stream.to_owned(), serde_json::json!({"state":"removed"}));
                notes.push(format!("{name} was removed on purpose"));
            }
            Found::None => {}
            Found::Unreadable => return Err(ExportFailure::Unreadable.into()),
        }
    }
    anyhow::ensure!(!streams.is_empty(), ExportFailure::NoStreams);
    events.sort_by_key(|(at, _)| *at);
    let last = events.last().map_or(0, |(at, _)| *at);
    if !notes.is_empty() {
        events.push((last, format!("\r\n[{}]\r\n", notes.join("; ")).into_bytes()));
    }
    let mut cast = Cast {
        pending_output,
        streams: Some(streams),
        partial: Some("partial recording: what a command without a terminal wrote"),
        ..Cast::default()
    };
    for (unix_ns, data) in events {
        let at = cast.frame_time(Some(Time {
            mono_ns: 0,
            unix_ns,
        }));
        if !data.is_empty() {
            cast.output(out, at, &data)?;
        }
    }
    cast.finish(out)
}

/// Emit a strict clip. Offsets are frame boundaries and bytes are half-open
/// positions inside the decoded output payloads at those boundaries.
fn cast_command(
    dir: &Path,
    bounds: OutputBounds,
    inspect_bytes: bool,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    let from = (bounds.from.segment, bounds.from.offset);
    let to = (bounds.to.segment, bounds.to.offset);
    let selection = bounds.from.segment..=bounds.to.segment;
    let files = snapshot(dir, Some(&selection), true)?;
    let mut cast = Cast {
        preview: inspect_bytes.then(BytePreview::default),
        partial: Some("partial recording: selected command output"),
        ..Cast::default()
    };
    let mut started = false;
    for (path, len, _) in files {
        let mut reader = Reader::open_bounded(&path, len)?;
        let segment = reader.stream();
        anyhow::ensure!(
            segment_id(&path) == Some(segment),
            "segment header disagrees with filename"
        );
        let mut payload = Vec::new();
        loop {
            let here = (segment, reader.offset());
            let Some(read) = reader.next_into(&mut payload) else {
                break;
            };
            read?;
            let frame = ttx_frame::decode(&payload)?;
            if here < from {
                if let Some(Body::State(state)) = frame.body
                    && state.cols > 0
                    && state.rows > 0
                {
                    cast.size = (state.cols, state.rows);
                }
                continue;
            }
            anyhow::ensure!(
                started || here == from,
                "command start is not a retained frame"
            );
            started = true;
            anyhow::ensure!(here <= to, "command end is not a retained frame");
            let end = here == to;
            let first_byte = if here == from {
                bounds.from.byte as usize
            } else {
                0
            };
            let last_byte = end.then_some(bounds.to.byte as usize);
            let time = cast.frame_time(frame.time);
            match frame.body {
                Some(Body::Output(output)) => {
                    let bytes = output
                        .data
                        .get(first_byte..last_byte.unwrap_or(output.data.len()))
                        .context("command byte bound is outside its output frame")?;
                    if !bytes.is_empty() {
                        cast.output(out, time, bytes)?;
                    }
                }
                _ if first_byte != 0 || last_byte.is_some_and(|byte| byte != 0) => {
                    anyhow::bail!("command byte bounds need an output frame");
                }
                _ if end => {}
                Some(Body::State(state)) if state.cols > 0 && state.rows > 0 => {
                    cast.size(out, time, state.cols, state.rows)?;
                }
                Some(Body::Gap(_)) => return Err(ExportFailure::Interrupted.into()),
                Some(Body::Marker(marker)) if stops_capture(&marker) => {
                    return Err(ExportFailure::Interrupted.into());
                }
                _ => {}
            }
            if end {
                return cast.finish(out);
            }
        }
        anyhow::ensure!(
            reader.offset() == len,
            "command segment shortened after snapshot"
        );
    }
    Err(ExportFailure::Missing.into())
}

/// The most of a command's recording read for its inputs, in bytes of the log: its end. Each
/// is drawn on a terminal again, at 20 to 50 MB/s where writes are small.
const INPUTS_READ: u64 = 32 << 20;

/// The retained segments a command can be in, oldest first: from the one it started in, or
/// from the first since the newest that expired, to `last` or the newest there is.
fn command_segments(
    dir: &Path,
    start: Id,
    last: impl Fn(Id) -> bool,
) -> anyhow::Result<RangeInclusive<Id>> {
    let mut segments = Vec::new();
    let mut expired = None;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(id) = segment_id(&path).filter(|&id| id >= start && last(id)) else {
            continue;
        };
        match path.extension().and_then(|e| e.to_str()) {
            Some("expired") => expired = expired.max(Some(id)),
            // One just opened may still have its header in the writer's buffer.
            Some("seg") if fs::symlink_metadata(&path)?.len() > 0 => segments.push(id),
            _ => {}
        }
    }
    segments.retain(|&id| Some(id) > expired);
    match (segments.iter().min(), segments.iter().max()) {
        (Some(&first), Some(&last)) => Ok(first..=last),
        _ if expired.is_some() => Err(ExportFailure::Expired.into()),
        _ => Err(ExportFailure::Missing.into()),
    }
}

/// Where in a segment the frames of a command that ended at `ended` stop. Without exact
/// bounds its end is a time, and often that of the next return, which is not its own.
/// Times are compared only from `start` on: a clock can be set back.
fn ended_at(path: &Path, len: u64, start: u64, ended: u64) -> anyhow::Result<u64> {
    let mut reader = Reader::open_bounded(path, len)?;
    let mut payload = Vec::new();
    loop {
        let here = reader.offset();
        let Some(read) = reader.next_into(&mut payload) else {
            return Ok(here);
        };
        match read {
            Ok(()) => {}
            // The newest segment of a live recording may end within a frame.
            Err(ReadError::Truncated { .. }) => return Ok(here),
            Err(error) => return Err(error.into()),
        }
        if here < start {
            continue;
        }
        let frame = ttx_frame::decode(&payload)?;
        let at = frame.time.map_or(0, |time| time.unix_ns);
        if at > ended || (at == ended && matches!(frame.body, Some(Body::Input(_)))) {
            return Ok(here);
        }
    }
}

/// The scripts the run's command `cid` gave to `ssh`: their frames name it. A run is bounded in
/// size, and only its frames are read, not what its commands wrote.
fn run_scripts(dir: &Path, span: &CommandSpan, cid: u64) -> anyhow::Result<serde_json::Value> {
    let selection = command_segments(dir, span.start.segment, |id| {
        span.end_ns
            .is_none_or(|ended| id.unix_millis() <= ended / 1_000_000)
    })?;
    let files = snapshot(dir, Some(&selection), true)?;
    let last_file = files.len() - 1;
    let mut scripts = Scripts::default();
    for (i, (path, len, _)) in files.iter().enumerate() {
        scripts_in(path, *len, i == last_file, &mut scripts, |_, script| {
            script.cid == cid
        })?;
    }
    anyhow::ensure!(!scripts.is_empty(), ExportFailure::NoStreams);
    Ok(scripts.alone(span.end_ns.is_none()))
}

/// Add to `scripts` those of one segment that `take` accepts, given where each one's frame is.
/// The newest segment of an open recording may end within a frame.
fn scripts_in(
    path: &Path,
    len: u64,
    newest: bool,
    scripts: &mut Scripts,
    take: impl Fn(u64, &v1::Script) -> bool,
) -> anyhow::Result<()> {
    let mut reader = Reader::open_bounded(path, len)?;
    let mut payload = Vec::new();
    loop {
        let here = reader.offset();
        match reader.next_into(&mut payload) {
            None => return Ok(()),
            Some(Ok(())) => {}
            Some(Err(ReadError::Truncated { .. })) if newest => return Ok(()),
            Some(Err(error)) => return Err(error.into()),
        }
        let frame = ttx_frame::decode(&payload)?;
        if let Some(Body::Script(script)) = frame.body
            && take(here, &script)
        {
            scripts.add(frame.time.map_or(0, |time| time.unix_ns), script);
        }
    }
}

/// One command's inputs and what each brought, from its start to its end, or to where the
/// recording ends for one still running. Of a long one, the end.
fn command_inputs(
    dir: &Path,
    span: &CommandSpan,
    bounds: Option<OutputBounds>,
) -> anyhow::Result<serde_json::Value> {
    let start = (span.start.segment, span.start.offset);
    let selection = command_segments(dir, span.start.segment, |id| match (bounds, span.end_ns) {
        (Some(bounds), _) => id <= bounds.to.segment,
        (None, Some(ended)) => id.unix_millis() <= ended / 1_000_000,
        (None, None) => true,
    })?;
    let mut files = snapshot(dir, Some(&selection), true)?;
    let (path, len, _) = files.last_mut().context(ExportFailure::Missing)?;
    match (bounds, span.end_ns) {
        (Some(bounds), _) => {
            anyhow::ensure!(
                segment_id(path) == Some(bounds.to.segment),
                ExportFailure::Missing
            );
        }
        (None, Some(ended)) => {
            let from = (segment_id(path) == Some(start.0)).then_some(start.1);
            *len = ended_at(path, *len, from.unwrap_or(0), ended)?;
        }
        (None, None) => {}
    }
    let end = bounds.map(|b| (b.to.segment, b.to.offset));

    // Read back from the end as far as is allowed: whole segments, then part of one.
    let mut left = INPUTS_READ;
    let mut from = start;
    let mut first = 0;
    for (i, (path, len, _)) in files.iter().enumerate().rev() {
        let segment = segment_id(path).context("segment without an id")?;
        let to = end.filter(|end| end.0 == segment).map_or(*len, |end| end.1);
        if to > left {
            (first, from) = (i, start.max((segment, to - left)));
            break;
        }
        left -= to;
    }
    let late = from > start || *selection.start() > start.0;

    let mut size = (80, 24);
    let mut inputs: Option<Inputs> = None;
    let mut scripts = Scripts::default();
    // A script is given as a command starts, which may be long before what is read of it.
    if let Some((path, len, _)) = files.first().filter(|_| first > 0)
        && segment_id(path) == Some(start.0)
    {
        scripts_in(path, *len, false, &mut scripts, |at, _| at >= start.1)?;
    }
    // Follows the screen up to a cut, which can come within a full-screen program.
    let mut skipped = Filter::default();
    let last_file = files.len() - 1;
    let mut ended = end.is_none();
    'files: for (i, (path, len, _)) in files.iter().enumerate().skip(first) {
        let mut reader = Reader::open_bounded(path, *len)?;
        let segment = reader.stream();
        anyhow::ensure!(
            segment_id(path) == Some(segment),
            "segment header disagrees with filename"
        );
        let mut payload = Vec::new();
        loop {
            let here = (segment, reader.offset());
            if end.is_some_and(|end| here > end) {
                break 'files;
            }
            let Some(read) = reader.next_into(&mut payload) else {
                break;
            };
            match read {
                Ok(()) => {}
                // As above, and where the snapshot was cut at the command's end.
                Err(ReadError::Truncated { .. }) if i == last_file && end.is_none() => break 'files,
                Err(error) => return Err(error.into()),
            }
            let frame = ttx_frame::decode(&payload)?;
            if let Some(Body::State(state)) = &frame.body
                && let (Ok(cols @ 1..), Ok(rows @ 1..)) =
                    (u16::try_from(state.cols), u16::try_from(state.rows))
            {
                match &mut inputs {
                    Some(inputs) => inputs.resize(cols, rows)?,
                    None => size = (cols, rows),
                }
            }
            if here < from {
                match frame.body {
                    Some(Body::Output(output)) if late => {
                        skipped.push(&output.data, &mut Vec::new());
                    }
                    // Given at the start of what then wrote more than is read.
                    Some(Body::Script(script)) if here >= start => {
                        scripts.add(frame.time.map_or(0, |time| time.unix_ns), script);
                    }
                    _ => {}
                }
                continue;
            }
            let inputs = match &mut inputs {
                Some(inputs) => inputs,
                None => {
                    anyhow::ensure!(late || here == start, "command start is not a frame");
                    let inputs = inputs.insert(Inputs::new(size, late)?);
                    let modes = skipped.leave_alternate().replace('l', "h");
                    inputs.restore(modes.as_bytes())?;
                    inputs
                }
            };
            ended |= Some(here) == end;
            match frame.body {
                Some(Body::Output(output)) => {
                    let from = match bounds {
                        Some(b) if here == start => b.from.byte as usize,
                        None if here == start => span.start.byte as usize + 1,
                        _ => 0,
                    };
                    let to = match bounds {
                        Some(b) if Some(here) == end => b.to.byte as usize,
                        _ => output.data.len(),
                    };
                    let data = output.data.get(from..to);
                    inputs.output(data.context("command bound is outside its output frame")?)?;
                }
                // The return that started a command is its line's, not input to it.
                Some(Body::Input(_)) if here == start => {}
                Some(Body::Input(input)) => {
                    let at = frame.time.map_or(0, |time| time.unix_ns);
                    inputs.input(at, input)?;
                }
                Some(Body::Script(script)) => {
                    scripts.add(frame.time.map_or(0, |time| time.unix_ns), script);
                }
                Some(Body::Gap(_)) => inputs.gap(),
                Some(Body::Marker(marker)) if stops_capture(&marker) => inputs.gap(),
                _ => {}
            }
        }
        anyhow::ensure!(
            reader.offset() == *len,
            "command segment shortened after snapshot"
        );
    }
    anyhow::ensure!(ended, ExportFailure::Missing);
    let inputs = inputs.ok_or(ExportFailure::Missing)?;
    Ok(inputs.finish(span.end_ns.is_none(), scripts))
}

fn cast(
    dir: &Path,
    selection: Option<RangeInclusive<Id>>,
    start: Option<u64>,
    store: bool,
    out: &mut impl Write,
) -> anyhow::Result<()> {
    // Once closed, the daemon can no longer add raw segments to this snapshot.
    let interrupted = selection.is_none() && recording_interrupted(dir)?;
    let snapshot = snapshot(dir, selection.as_ref(), store)?;
    let mut c = Cast {
        preview: (store && BytePreview::requested()).then(BytePreview::default),
        // Only for a reader who asked (the daemon says so for the dashboard).
        env_wanted: std::env::var_os("TTX_EXPORT_ENVIRONMENT").is_some(),
        partial: selection.as_ref().map(|range| {
            if range.start() == range.end() {
                "partial recording: selected segment"
            } else {
                "partial recording: selected segment range"
            }
        }),
        ..Cast::default()
    };
    let mut found_start = start.is_none();
    for (i, (seg, len, _)) in snapshot.iter().enumerate() {
        anyhow::ensure!(i == 0 || found_start, "offset is not a retained frame");
        // A just-opened successor may still have its header in the writer's buffer.
        if i == snapshot.len() - 1 && *len == 0 {
            continue;
        }
        let mut reader = match Reader::open_bounded(seg, *len) {
            Ok(reader) => reader,
            Err(ReadError::BadMagic | ReadError::Truncated { .. }) if found_start => {
                c.gap(out, c.last_frame, "gap: unreadable segment header")?;
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("open {}", seg.display())),
        };
        let mut payload = Vec::new();
        loop {
            if c.preview.as_ref().is_some_and(|bytes| bytes.cut) {
                return c.finish(out);
            }
            let offset = reader.offset();
            let Some(read) = reader.next_into(&mut payload) else {
                break;
            };
            match read {
                Ok(()) => {}
                Err(ReadError::Truncated { .. } | ReadError::Corrupt { .. }) if found_start => {
                    c.gap(out, c.last_frame, "gap: unreadable segment tail")?;
                    break;
                }
                Err(e) => return Err(e).with_context(|| format!("read {}", seg.display())),
            }
            let Ok(f) = ttx_frame::decode(&payload) else {
                if found_start {
                    c.gap(out, c.last_frame, "gap: unreadable frame")?;
                }
                continue;
            };
            if let Some(start) = start.filter(|_| !found_start) {
                if offset < start {
                    if let Some(Body::State(state)) = f.body
                        && state.cols > 0
                        && state.rows > 0
                    {
                        c.size = (state.cols, state.rows);
                    }
                    continue;
                }
                anyhow::ensure!(offset == start, "offset is not a frame boundary");
                found_start = true;
            }
            let at = c.frame_time(f.time);
            match f.body {
                Some(Body::State(s)) if s.cols > 0 && s.rows > 0 => {
                    c.size(out, at, s.cols, s.rows)?
                }
                Some(Body::Output(o)) => c.output(out, at, &o.data)?,
                Some(Body::Gap(g)) => {
                    let mut label = if g.dropped == 0 {
                        String::from("gap: recording interrupted")
                    } else {
                        format!("gap: {} events lost", g.dropped)
                    };
                    if !g.reason.is_empty() {
                        label.push_str(" — ");
                        label.push_str(&g.reason);
                    }
                    if let Some(bytes) = g.lost_output_bytes {
                        label.push_str(&format!(" — at least {bytes} output bytes lost host-wide"));
                    }
                    c.gap(out, at, &label)?;
                }

                // Runtime identifiers are recording metadata. Do not
                // publish them as captions in a shared terminal export.
                Some(Body::Marker(m)) if m.kind == ttx_frame::CONTAINER => {}

                // The environment belongs in the header if it is still to come.
                Some(Body::Marker(m)) if m.kind == ttx_api::ENVIRONMENT => {
                    // Only for a reader who asked (the daemon says so for the dashboard).
                    c.environment(out, at, m.reason)?;
                }
                Some(Body::Marker(m)) if stops_capture(&m) => c.gap(out, at, marker_label(&m))?,
                Some(Body::Marker(m)) => c.marker(out, at, marker_label(&m))?,
                _ => {}
            }
        }
    }
    anyhow::ensure!(found_start, "offset is not a retained frame");
    if interrupted {
        c.gap(
            out,
            c.last_frame,
            "gap: recording interrupted — proxy exited before confirming completion",
        )?;
    }
    c.finish(out)
}

/// An output-only prefix for byte inspection. Offsets count retained bytes
/// in the preview. Missing bytes and provenance changes never invent data.
#[derive(Default)]
struct BytePreview {
    data: Vec<u8>,
    marks: Vec<(usize, String)>,
    cut: bool,
}

impl BytePreview {
    fn requested() -> bool {
        std::env::var_os("TTX_EXPORT_BYTES").is_some()
    }

    fn append(&mut self, bytes: &[u8]) {
        if self.cut {
            return;
        }
        let take = bytes.len().min((64 << 10) - self.data.len());
        self.data.extend_from_slice(&bytes[..take]);
        self.cut = take < bytes.len();
    }

    fn mark(&mut self, label: &str) {
        if self.marks.len() == 1024 {
            self.cut = true;
        }
        if !self.cut {
            self.marks.push((self.data.len(), label.to_owned()));
        }
    }

    fn finish(&self, out: &mut impl Write) -> anyhow::Result<()> {
        use base64::Engine;
        serde_json::to_writer(
            out,
            &serde_json::json!({
                "schema": "ttx.bytes/1",
                "data": base64::engine::general_purpose::STANDARD.encode(&self.data),
                "marks": self.marks,
                "cut": self.cut,
            }),
        )?;
        Ok(())
    }

    // Keep each destination in offset order, before cast newline conversion.
    fn piped(dir: &Path, cid: u64, out: &mut impl Write) -> anyhow::Result<()> {
        use ttx_log::piped::{self, Found, Kind};
        let mut preview = Self::default();
        let mut found = false;
        let ends = piped::Ends::read(dir);
        for (slot, name) in [(0, "stdout"), (1, "stderr")] {
            if preview.cut {
                break;
            }
            let stream = match ends.find(dir, cid, slot) {
                Found::Piped(stream) => stream,
                Found::Unreadable => return Err(ExportFailure::Unreadable.into()),
                Found::Removed | Found::Expired => {
                    preview.mark(&format!("{name} unavailable"));
                    continue;
                }
                Found::None => continue,
            };
            found = true;
            preview.mark(name);
            let (parts, after) = stream.parts();
            let mut snapshot = false;
            for (record, bytes, missing) in parts {
                if preview.cut {
                    break;
                }
                if missing > 0 {
                    preview.mark(&format!("{missing} bytes missing"));
                }
                if !bytes.is_empty() && snapshot != (record.kind == Kind::File) {
                    snapshot = !snapshot;
                    preview.mark(if snapshot {
                        "File snapshot · writer unknown"
                    } else {
                        name
                    });
                }
                preview.append(bytes);
            }
            if after > 0 {
                preview.mark(&format!("{after} bytes missing"));
            }
            if stream.end.as_ref().is_none_or(|e| e.kind == Kind::Cut) {
                preview.mark("Stream end unconfirmed");
            }
        }
        anyhow::ensure!(found, ExportFailure::NoStreams);
        preview.finish(out)
    }
}

#[derive(Default)]
struct Cast {
    preview: Option<BytePreview>,
    /// Whether the session's starting environment is to be in the cast.
    env_wanted: bool,
    pending_output: bool,
    /// Per-destination counts before newline conversion and synthetic notices.
    streams: Option<serde_json::Map<String, serde_json::Value>>,
    started: bool,
    partial: Option<&'static str>,
    start_ns: u64,
    last_event: u64,
    last_frame: u64,
    monotonic: Option<bool>,
    timestamp: u64,
    /// The session's starting environment, a `NAME=value` a line, for the header.
    env: Option<String>,
    size: (u32, u32),
    /// Output waiting to become one event, and when it began.
    pending: Vec<u8>,
    pending_at: u64,
}

impl Cast {
    /// Flush the last event and leave a valid header even for empty output.
    fn finish(&mut self, out: &mut impl Write) -> anyhow::Result<()> {
        if let Some(preview) = &self.preview {
            return preview.finish(out);
        }
        self.flush(out, true)?;
        if !self.started {
            self.header(out, 0)?;
        }
        Ok(())
    }
    /// Use one clock for elapsed time. Older frames may only have wall time.
    fn frame_time(&mut self, time: Option<Time>) -> u64 {
        if let Some(t) = time.filter(|t| t.mono_ns != 0 || t.unix_ns != 0) {
            if !self.started && t.unix_ns != 0 {
                self.timestamp = t.unix_ns;
            }
            let at = if *self.monotonic.get_or_insert(t.mono_ns != 0) {
                t.mono_ns
            } else {
                t.unix_ns
            };
            self.last_frame = self.last_frame.max(at);
        }
        self.last_frame
    }

    fn header(&mut self, out: &mut impl Write, at: u64) -> anyhow::Result<()> {
        let (cols, rows) = if self.size == (0, 0) {
            (80, 24)
        } else {
            self.size
        };
        write!(
            out,
            "{{\"version\": 2, \"width\": {cols}, \"height\": {rows}"
        )?;
        if self.timestamp != 0 {
            write!(
                out,
                ", \"timestamp\": {}, \"ttx_start_ms\": {}",
                self.timestamp / 1_000_000_000,
                self.timestamp / 1_000_000
            )?;
        }
        if let Some(streams) = &self.streams {
            write!(out, ", \"ttx_streams\": ")?;
            serde_json::to_writer(&mut *out, streams)?;
        }
        if self.pending_output {
            write!(out, ", \"ttx_pending\": true")?;
        }
        if let Some(env) = &self.env {
            let pairs: Vec<String> = env
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(name, value)| format!("{}: {}", json(name), json(value)))
                .collect();
            write!(out, ", \"env\": {{{}}}", pairs.join(", "))?;
        }
        writeln!(out, "}}")?;
        self.started = true;
        self.start_ns = at;
        if let Some(marker) = self.partial {
            self.event(out, at, "m", marker)?;
        }
        Ok(())
    }

    fn secs(&self, at: u64) -> f64 {
        at.saturating_sub(self.start_ns) as f64 / 1e9
    }

    fn size(&mut self, out: &mut impl Write, at: u64, cols: u32, rows: u32) -> anyhow::Result<()> {
        if self.preview.is_some() || self.size == (cols, rows) {
            return Ok(());
        }
        // The first size before any output is the header's.
        if !self.started && self.size == (0, 0) {
            self.size = (cols, rows);
            return Ok(());
        }
        if !self.started {
            self.header(out, at)?;
        }
        self.size = (cols, rows);
        self.flush(out, false)?;
        self.event(out, at, "r", &format!("{cols}x{rows}"))
    }

    fn output(&mut self, out: &mut impl Write, at: u64, data: &[u8]) -> anyhow::Result<()> {
        if let Some(preview) = &mut self.preview {
            preview.append(data);
            return Ok(());
        }
        if !self.started {
            self.header(out, at)?;
        }
        if !self.pending.is_empty()
            && (at.saturating_sub(self.pending_at) >= COALESCE_NS
                || self.pending.len() >= COALESCE_BYTES)
        {
            self.flush(out, false)?;
            // A retained UTF-8 prefix becomes visible with the next bytes.
            self.pending_at = at;
        }
        if self.pending.is_empty() {
            self.pending_at = at;
        }
        self.pending.extend_from_slice(data);
        Ok(())
    }

    /// The session's starting environment, once: in the header where that is still to come.
    /// Learnt after the terminal first spoke, it is an event of a kind asciicast does not
    /// have, which the dashboard takes out again before playing the cast.
    fn environment(&mut self, out: &mut impl Write, at: u64, kept: String) -> anyhow::Result<()> {
        if self.preview.is_some() || !self.env_wanted || self.env.is_some() {
            return Ok(());
        }
        if self.started {
            self.flush(out, false)?;
            self.event(out, at, "e", &kept)?;
        }
        self.env = Some(kept);
        Ok(())
    }

    fn marker(&mut self, out: &mut impl Write, at: u64, label: &str) -> anyhow::Result<()> {
        if self.preview.is_some() {
            return Ok(());
        }
        if !self.started {
            self.header(out, at)?;
        }
        self.flush(out, false)?;
        self.event(out, at, "m", label)
    }

    /// A loss breaks UTF-8 continuity even if bytes resume later.
    fn gap(&mut self, out: &mut impl Write, at: u64, label: &str) -> anyhow::Result<()> {
        if let Some(preview) = &mut self.preview {
            preview.mark(if label.starts_with("gap:") {
                "Recording gap"
            } else {
                label
            });
            return Ok(());
        }
        self.flush(out, true)?;
        self.marker(out, at, label)
    }

    /// Write the pending output as one event. Unless `all`, an incomplete
    /// character at the end stays for the next.
    fn flush(&mut self, out: &mut impl Write, all: bool) -> anyhow::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let keep = if all {
            0
        } else {
            incomplete_tail(&self.pending)
        };
        let cut = self.pending.len() - keep;
        if cut > 0 {
            let at = self.pending_at;
            self.last_event = at.max(self.last_event);
            if self.start_ns == 0 {
                self.start_ns = self.last_event;
            }
            let secs = self.secs(self.last_event);
            let text = String::from_utf8_lossy(&self.pending[..cut]);
            write!(out, "[{secs:.6}, \"o\", ")?;
            write_json(out, &text)?;
            out.write_all(b"]\n")?;
        }
        if keep > 0 {
            self.pending.copy_within(cut.., 0);
        }
        self.pending.truncate(keep);
        Ok(())
    }

    fn event(
        &mut self,
        out: &mut impl Write,
        at: u64,
        kind: &str,
        text: &str,
    ) -> anyhow::Result<()> {
        self.last_event = at.max(self.last_event);
        if self.start_ns == 0 {
            self.start_ns = self.last_event;
        }
        write!(out, "[{:.6}, \"{kind}\", ", self.secs(self.last_event))?;
        write_json(out, text)?;
        out.write_all(b"]\n")?;
        Ok(())
    }
}

/// Bytes at the end of `b` that begin a UTF-8 character not yet complete.
fn incomplete_tail(b: &[u8]) -> usize {
    for back in 1..=3.min(b.len()) {
        let byte = b[b.len() - back];
        if byte & 0xc0 == 0x80 {
            continue;
        }
        let need = match byte {
            0xc0..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf7 => 4,
            _ => return 0,
        };
        return if need > back { back } else { 0 };
    }
    0
}

fn write_json(out: &mut impl Write, s: &str) -> std::io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.write_all(b"\"")?;
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: &[u8] = match b {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0x00..=0x1f | 0x7f => {
                if start < i {
                    out.write_all(&bytes[start..i])?;
                }
                let buf = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ];
                out.write_all(&buf)?;
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.write_all(&bytes[start..i])?;
        }
        out.write_all(esc)?;
        start = i + 1;
    }
    if start < bytes.len() {
        out.write_all(&bytes[start..])?;
    }
    out.write_all(b"\"")
}

fn json(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len() + 2);
    write_json(&mut out, s).expect("Vec write never fails");
    String::from_utf8(out).expect("JSON escaping preserves UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_model::Coord;

    #[test]
    fn recording_sizes_count_retained_bytes_before_decoding_or_compression() {
        use ttx_frame::v1::{Input, Output};

        let dir = tempfile::tempdir().expect("recording");
        let id = Id::from_u128(1);
        let path = dir.path().join(format!("{id}.seg"));
        let mut writer = ttx_log::Writer::create(&path, id).expect("segment");
        let start = writer.position();
        for _ in 0..100 {
            let input = Input {
                len: 64,
                ..Default::default()
            };
            writer
                .append(&ttx_frame::encode(&crate::shell::frame(Body::Input(input))))
                .expect("count only");
        }
        let events = writer.position() - start;
        let data = b"\xff\x1b[32mhello\r\n".to_vec();
        writer
            .append(&ttx_frame::encode(&crate::shell::frame(Body::Output(
                Output {
                    data,
                    total: 1024,
                    ..Default::default()
                },
            ))))
            .expect("output");
        writer.sync().expect("sync");
        drop(writer);
        let log = path.metadata().unwrap().len();
        let sizes = recording_sizes(dir.path()).expect("plain segment");
        assert_eq!(sizes["output"], 13);
        assert_eq!(sizes["input"], 0);
        assert_eq!(sizes["input_metadata"], events);
        assert_eq!(sizes["metadata"], log - 13);
        assert_eq!(sizes["stored"], log);

        let temp = tempfile::tempdir().expect("sealing scratch");
        let sealing = ttx_log::Sealing::prepare(&path, temp.path())
            .expect("prepare")
            .expect("compressible segment");
        assert!(sealing.commit().expect("seal"));
        let next = Id::from_u128(2);
        let tail = dir.path().join(format!("{next}.seg"));
        let mut writer = ttx_log::Writer::create(&tail, next).expect("next segment");
        writer
            .append(&ttx_frame::encode(&crate::shell::frame(Body::Input(
                Input {
                    admitted: b"abc".to_vec(),
                    ..Default::default()
                },
            ))))
            .expect("retained input");
        writer.sync().expect("sync");
        let len = writer.position();
        drop(writer);
        let sizes = recording_sizes(dir.path()).expect("sealed and plain segments");
        assert_eq!(sizes["input"], 3);
        assert_eq!(sizes["output"], 13);
        assert_eq!(sizes["metadata"], log + len - 16);
        assert_eq!(sizes["stored"], path.metadata().unwrap().len() + len);

        fs::OpenOptions::new()
            .append(true)
            .open(tail)
            .unwrap()
            .write_all(&[0])
            .unwrap();
        assert!(recording_sizes(dir.path()).is_err());
    }

    #[test]
    fn command_clip_excludes_neighbors_and_allows_an_empty_interval() {
        use ttx_frame::v1::Output;

        let dir = tempfile::tempdir().expect("recording");
        let segment = Id::from_u128(1);
        let mut writer =
            ttx_log::Writer::create(&dir.path().join(format!("{segment}.seg")), segment)
                .expect("segment");
        let offset = writer.position();
        writer
            .append(&ttx_frame::encode(&crate::shell::frame(Body::Output(
                Output {
                    data: b"prior|command result|next".to_vec(),
                    ..Default::default()
                },
            ))))
            .expect("output");
        writer.flush().expect("flush");
        let from = Coord {
            segment,
            offset,
            byte: 6,
        };
        let to = Coord { byte: 20, ..from };
        for (end, expected) in [(to, "command result"), (from, "")] {
            let bounds = OutputBounds::new(from, end, segment, segment).expect("bounds");
            let mut bytes = Vec::new();
            cast_command(dir.path(), bounds, false, &mut bytes).expect("clip");
            let text = String::from_utf8(bytes).expect("cast");
            let played: String = text
                .lines()
                .skip(1)
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("event"))
                .filter(|event| event[1] == "o")
                .map(|event| event[2].as_str().expect("data").to_owned())
                .collect();
            assert_eq!(played, expected);

            use base64::Engine;
            let mut preview = Vec::new();
            cast_command(dir.path(), bounds, true, &mut preview).expect("inspect");
            let doc: serde_json::Value = serde_json::from_slice(&preview).unwrap();
            assert_eq!(
                doc["data"],
                base64::engine::general_purpose::STANDARD.encode(expected)
            );
            assert_eq!(doc["cut"], false);
        }
    }

    #[test]
    fn command_clip_preserves_rotated_output_and_rejects_interior_expiry() {
        use ttx_frame::v1::Output;
        let dir = tempfile::tempdir().expect("recording");
        let [first, middle, last] = [1, 2, 3].map(Id::from_u128);
        let path = |id| dir.path().join(format!("{id}.seg"));
        let write = |id, data: &[u8]| {
            let mut writer = ttx_log::Writer::create(&path(id), id).expect("segment");
            let offset = writer.position();
            writer
                .append(&ttx_frame::encode(&crate::shell::frame(Body::Output(
                    Output {
                        data: data.to_vec(),
                        ..Default::default()
                    },
                ))))
                .expect("output");
            writer.flush().expect("flush");
            offset
        };
        let from = Coord {
            segment: first,
            offset: write(first, b"[one"),
            byte: 1,
        };
        write(middle, b"two");
        let to = Coord {
            segment: last,
            offset: write(last, b"three]"),
            byte: 5,
        };
        let bounds = OutputBounds::new(from, to, first, last).expect("bounds");
        let mut bytes = Vec::new();
        cast_command(dir.path(), bounds, false, &mut bytes).expect("clip");
        let played: String = String::from_utf8(bytes)
            .expect("cast")
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("event"))
            .filter(|event| event[1] == "o")
            .map(|event| event[2].as_str().expect("text").to_owned())
            .collect();
        assert_eq!(played, "onetwothree");
        fs::remove_file(path(middle)).expect("evict");
        fs::write(dir.path().join(format!("{middle}.expired")), "retention").expect("marker");
        let mut bytes = Vec::new();
        assert!(cast_command(dir.path(), bounds, false, &mut bytes).is_err());
        assert!(bytes.is_empty());
    }

    #[test]
    fn private_intervals_have_their_own_label_and_break_utf8_continuity() {
        use ttx_api::proxy::PRIVATE_INTERVAL;
        use ttx_frame::v1::Output;

        use crate::shell::{frame, tracking_marker};

        let dir = tempfile::tempdir().expect("recording");
        let id = Id::from_u128(1);
        let mut writer =
            ttx_log::Writer::create(&dir.path().join(format!("{id}.seg")), id).expect("segment");
        let output = |data: &[u8]| {
            frame(Body::Output(Output {
                data: data.to_vec(),
                ..Default::default()
            }))
        };
        for frame in [
            tracking_marker(true, 0),
            tracking_marker(true, 1),
            output(&[0xe2]),
            tracking_marker(true, PRIVATE_INTERVAL),
            tracking_marker(false, 0),
            output(&[0x82, 0xac]),
        ] {
            writer.append(&ttx_frame::encode(&frame)).expect("frame");
        }
        writer.sync().expect("tracking frames saved");

        let mut out = Vec::new();
        cast(dir.path(), None, None, true, &mut out).expect("replay");
        let cast = String::from_utf8(out).expect("cast");
        let events: Vec<_> = cast
            .lines()
            .skip(1)
            .map(|line| line.split_once(", ").expect("event").1)
            .collect();
        assert_eq!(
            events,
            [
                "\"m\", \"untracked\"]",
                "\"m\", \"paused\"]",
                "\"o\", \"�\"]",
                "\"m\", \"private\"]",
                "\"m\", \"tracked\"]",
                "\"o\", \"��\"]",
            ]
        );
    }

    #[test]
    fn only_whole_replay_marks_an_unconfirmed_tail() {
        use ttx_frame::v1::{Frame, Output};

        let dir = tempfile::tempdir().expect("recording");
        let id = Id::from_u128(1);
        let mut writer =
            ttx_log::Writer::create(&dir.path().join(format!("{id}.seg")), id).expect("segment");
        writer
            .append(&ttx_frame::encode(&Frame {
                time: None,
                body: Some(Body::Output(Output {
                    data: b"acknowledged".to_vec(),
                    ..Default::default()
                })),
            }))
            .expect("frame");
        writer.sync().expect("durable prefix");
        let closed = dir.path().join(PRIVATE_CLOSED);
        fs::write(&closed, PRIVATE_INTERRUPTED).expect("interrupted");
        let mut out = Vec::new();
        cast(dir.path(), None, None, true, &mut out).expect("whole replay");
        let whole = String::from_utf8(out).expect("cast");
        let events: Vec<_> = whole.lines().skip(1).collect();
        assert_eq!(events.len(), 2);
        assert!(events[0].contains("\"o\", \"acknowledged\""));
        assert!(events[1].contains("\"m\", \"gap: recording interrupted"));

        let mut out = Vec::new();
        cast(dir.path(), Some(id..=id), None, true, &mut out).expect("segment replay");
        let partial = String::from_utf8(out).expect("cast");
        assert!(partial.contains("partial recording: selected segment"));
        assert!(!partial.contains("proxy exited before confirming completion"));
        fs::write(closed, b"").expect("ordinary completion");
        let mut out = Vec::new();
        cast(dir.path(), None, None, true, &mut out).expect("completed replay");
        assert_eq!(String::from_utf8(out).expect("cast").lines().count(), 2);
    }

    #[test]
    fn a_retained_hit_replays_from_its_frame_with_the_known_size() {
        use ttx_frame::v1 as frame;

        let dir = tempfile::tempdir().expect("recording");
        let expired = Id::from_u128(1);
        fs::write(dir.path().join(format!("{expired}.expired")), "expired").expect("marker");
        let segment = Id::from_u128(2);
        let path = dir.path().join(format!("{segment}.seg"));
        let mut writer = ttx_log::Writer::create(&path, Id::now()).expect("segment");
        let append = |w: &mut ttx_log::Writer, body| {
            w.append(&ttx_frame::encode(&frame::Frame {
                time: None,
                body: Some(body),
            }))
            .expect("frame");
        };
        append(
            &mut writer,
            Body::State(frame::State {
                cols: 42,
                rows: 12,
                ..Default::default()
            }),
        );
        append(
            &mut writer,
            Body::Output(frame::Output {
                data: b"earlier".to_vec(),
                ..Default::default()
            }),
        );
        let offset = writer.position();
        append(
            &mut writer,
            Body::Output(frame::Output {
                data: b"hit".to_vec(),
                ..Default::default()
            }),
        );
        writer.flush().expect("flush");

        let mut out = Vec::new();
        cast(
            dir.path(),
            Some(segment..=segment),
            Some(offset),
            true,
            &mut out,
        )
        .expect("replay the hit");
        let out = String::from_utf8(out).expect("cast");
        assert!(out.contains("\"width\": 42, \"height\": 12"));
        assert!(out.contains("\"m\", \"partial recording: selected segment\""));
        assert!(out.contains("\"o\", \"hit\""));
        assert!(!out.contains("earlier"));
        assert!(
            cast(
                dir.path(),
                Some(segment..=segment),
                Some(offset + 1),
                true,
                &mut Vec::new()
            )
            .is_err()
        );
    }

    #[test]
    fn a_segment_range_uses_only_its_first_offset_and_refuses_interior_expiry() {
        use ttx_frame::v1::Output;

        let dir = tempfile::tempdir().expect("recording");
        let [outside, first, middle, last] = [1, 2, 3, 4].map(Id::from_u128);
        fs::write(dir.path().join(format!("{outside}.expired")), "retention").expect("outside");
        let mut first_offset = 0;
        let mut later_offset = 0;
        for (id, prefix, text) in [
            (first, "skipped", "open"),
            (
                middle,
                "padding long enough to put this frame beyond the first segment",
                "match",
            ),
            (last, "", "close"),
        ] {
            let mut writer = ttx_log::Writer::create(&dir.path().join(format!("{id}.seg")), id)
                .expect("segment");
            for data in [prefix, text].into_iter().filter(|s| !s.is_empty()) {
                if data == text {
                    match id {
                        id if id == first => first_offset = writer.position(),
                        id if id == middle => later_offset = writer.position(),
                        _ => {}
                    }
                }
                writer
                    .append(&ttx_frame::encode(&crate::shell::frame(Body::Output(
                        Output {
                            data: data.as_bytes().to_vec(),
                            ..Default::default()
                        },
                    ))))
                    .expect("output");
            }
            writer.sync().expect("sync");
        }
        let mut out = Vec::new();
        cast(
            dir.path(),
            Some(first..=last),
            Some(first_offset),
            true,
            &mut out,
        )
        .expect("range");
        let text = String::from_utf8(out).expect("cast");
        assert!(
            text.contains("selected segment range")
                && text.contains("match")
                && text.contains("close")
        );
        assert!(!text.contains("skipped"));
        let mut out = Vec::new();
        assert!(
            cast(
                dir.path(),
                Some(first..=last),
                Some(later_offset),
                true,
                &mut out
            )
            .is_err()
        );
        assert!(out.is_empty());
        let expiry = dir.path().join(format!("{middle}.expired"));
        fs::write(&expiry, "retention").expect("middle expiry");
        let error =
            cast(dir.path(), Some(first..=last), None, true, &mut out).expect_err("expired");
        assert!(error.to_string().contains("expired") && out.is_empty());
        fs::remove_file(expiry).expect("clear fixture expiry");
        let tombstone = dir.path().join(ttx_log::tombstone::TOMBSTONE);
        fs::write(&tombstone, "deleted").expect("interrupted whole-recording deletion");
        assert!(cast(dir.path(), Some(first..=last), None, true, &mut out).is_err());
        assert!(out.is_empty());
        fs::remove_file(tombstone).expect("clear fixture deletion");
        fs::write(dir.path().join(format!("{last}.seg")), b"").expect("buffered endpoint");
        assert!(cast(dir.path(), Some(first..=last), None, true, &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn a_character_split_across_writes_waits_for_its_rest() {
        let e = "é".as_bytes();
        assert_eq!(incomplete_tail(&[b'a', e[0]]), 1);
        assert_eq!(incomplete_tail(e), 0);
        assert_eq!(incomplete_tail(&"✓".as_bytes()[..2]), 2);
        assert_eq!(incomplete_tail(b"abc"), 0);
    }

    #[test]
    fn an_environment_learnt_late_is_one_event_after_the_output_before_it() {
        let mut out = Vec::new();
        let mut c = Cast {
            env_wanted: true,
            ..Cast::default()
        };
        c.output(&mut out, 1_000_000_000, b"banner")
            .expect("output");
        c.environment(&mut out, 1_000_000_000, "SHELL=/bin/fish".into())
            .expect("late");
        c.environment(&mut out, 2_000_000_000, "AGAIN=1".into())
            .expect("again");
        c.finish(&mut out).expect("finish");
        let out = String::from_utf8(out).expect("utf8");
        let events: Vec<&str> = out.lines().skip(1).collect();
        assert_eq!(events.len(), 2, "{out}");
        assert!(events[0].contains("\"o\", \"banner\""));
        assert!(events[1].contains("\"e\", \"SHELL=/bin/fish\""));
        // Unasked, it is nowhere in the cast.
        let (mut quiet, mut out) = (Cast::default(), Vec::new());
        quiet.output(&mut out, 1, b"banner").expect("output");
        quiet
            .environment(&mut out, 1, "SHELL=/bin/fish".into())
            .expect("late");
        quiet.finish(&mut out).expect("finish");
        assert!(!String::from_utf8(out).expect("utf8").contains("SHELL"));
    }

    #[test]
    fn a_sessions_environment_goes_in_the_cast_header() {
        let mut cast = Cast {
            env: Some("EDITOR=nvim\nGREETING=say \"hi\"\nTOKEN=(hidden)".into()),
            ..Cast::default()
        };
        let mut out = Vec::new();
        cast.header(&mut out, 0).expect("header");
        let header: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(header["env"]["EDITOR"], "nvim");
        assert_eq!(header["env"]["GREETING"], "say \"hi\"");
        assert_eq!(header["env"]["TOKEN"], "(hidden)");
        assert_eq!(header["version"], 2);
    }

    #[test]
    fn json_strings_escape_controls() {
        assert_eq!(json("a\"\\\x1b[0m\r\n"), "\"a\\\"\\\\\\u001b[0m\\r\\n\"");
    }

    #[test]
    fn an_initial_untimed_gap_does_not_start_the_clock_at_the_epoch() {
        let mut out = Vec::new();
        let mut c = Cast::default();
        c.gap(&mut out, 0, "gap").expect("gap");
        c.output(&mut out, 1_700_000_000_000_000_000, b"text")
            .expect("output");
        c.flush(&mut out, true).expect("flush");
        let out = String::from_utf8(out).expect("utf-8");
        assert!(out.ends_with("[0.000000, \"m\", \"gap\"]\n[0.000000, \"o\", \"text\"]\n"));
    }

    #[test]
    fn output_coalesces_and_sizes_and_gaps_become_events() {
        let mut out = Vec::new();
        let mut c = Cast::default();
        c.frame_time(Some(Time {
            mono_ns: 1_000_000_000,
            unix_ns: 1_000_000_000,
        }));
        c.size(&mut out, 0, 100, 30).expect("size");
        c.output(&mut out, 1_000_000_000, b"a").expect("o");
        c.output(&mut out, 1_000_100_000, "\u{e9}".as_bytes())
            .expect("o");
        c.output(&mut out, 1_500_000_000, b"b").expect("o");
        c.size(&mut out, 2_000_000_000, 120, 40).expect("r");
        c.marker(&mut out, 2_500_000_000, "gap: 3 events lost")
            .expect("m");
        c.flush(&mut out, true).expect("flush");
        let text = String::from_utf8(out).expect("utf-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            vec![
                "{\"version\": 2, \"width\": 100, \"height\": 30, \"timestamp\": 1, \"ttx_start_ms\": 1000}",
                "[0.000000, \"o\", \"a\u{e9}\"]",
                "[0.500000, \"o\", \"b\"]",
                "[1.000000, \"r\", \"120x40\"]",
                "[1.500000, \"m\", \"gap: 3 events lost\"]",
            ]
        );
    }

    #[test]
    fn byte_preview_bounds_data_and_markers_independently() {
        let mut preview = BytePreview::default();
        preview.append(&vec![b'A'; 64 << 10]);
        assert!(!preview.cut);
        preview.append(b"B");
        assert!(preview.cut);
        assert_eq!(preview.data.len(), 64 << 10);

        let mut gaps = BytePreview::default();
        for _ in 0..1100 {
            gaps.mark("Recording gap");
        }
        gaps.append(b"after");
        assert!(gaps.cut && gaps.data.is_empty());
        assert_eq!(gaps.marks.len(), 1024);
    }

    #[test]
    fn piped_cast_preserves_split_characters_and_crlf_across_writes() {
        use ttx_log::piped::{self, Kind, Record};
        let dir = tempfile::tempdir().unwrap();
        let record = |time, offset, bytes: &[u8]| {
            Record {
                ts_unix_ns: time * 1_000_000u64,
                offset,
                kind: Kind::Data,
                data: bytes.into(),
            }
            .encode()
        };
        let stdout = [
            record(1, 0, b"start \xe6"),
            record(3, 7, b"\x9d\xb1\r"),
            record(4, 10, b"\nend"),
        ]
        .concat();
        fs::write(piped::path(dir.path(), 9, 0), stdout).unwrap();
        fs::write(piped::path(dir.path(), 9, 1), record(2, 0, b"!")).unwrap();
        let mut out = Vec::new();
        cast_piped(dir.path(), 9, &mut out).unwrap();
        let text: String = String::from_utf8(out)
            .unwrap()
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event[1] == "o")
            .map(|event| event[2].as_str().unwrap().to_owned())
            .collect();
        assert!(text.starts_with("start !東\r\nend"), "{text:?}");
    }

    #[test]
    fn truncated_byte_preview_never_needs_the_other_stream() {
        use ttx_log::piped::{self, Kind, Record};
        let dir = tempfile::tempdir().unwrap();
        let stdout: Vec<_> = (0..17)
            .flat_map(|part| {
                Record {
                    ts_unix_ns: 1,
                    offset: part * 4096,
                    kind: Kind::Data,
                    data: vec![b'A'; 4096],
                }
                .encode()
            })
            .collect();
        fs::write(piped::path(dir.path(), 9, 0), stdout).unwrap();
        fs::create_dir(piped::path(dir.path(), 9, 1)).unwrap();
        assert!(matches!(
            piped::find(dir.path(), 9, 1),
            piped::Found::Unreadable
        ));
        let mut out = Vec::new();
        BytePreview::piped(dir.path(), 9, &mut out).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(doc["cut"], true);
        assert_eq!(doc["marks"], serde_json::json!([[0, "stdout"]]));
    }

    #[test]
    fn an_expiry_notice_is_not_retained_stdout() {
        let dir = tempfile::tempdir().unwrap();
        let file = ttx_log::piped::path(dir.path(), 9, 0);
        fs::write(ttx_log::tombstone::expired_marker(&file), "retention").unwrap();
        let mut out = Vec::new();
        cast_piped(dir.path(), 9, &mut out).unwrap();
        let cast = String::from_utf8(out).unwrap();
        let header: serde_json::Value = serde_json::from_str(cast.lines().next().unwrap()).unwrap();
        assert_eq!(header["ttx_streams"]["stdout"]["state"], "expired");
        assert!(cast.contains("its output expired"));
    }

    #[test]
    fn a_run_commands_kept_output_is_a_cast_with_its_gaps_said() {
        use ttx_log::piped::{self, Kind, Record};
        let dir = tempfile::tempdir().expect("tempdir");
        let at = 1_700_000_000_000_000_000u64;
        let records = [
            Record {
                ts_unix_ns: at,
                offset: 0,
                kind: Kind::Data,
                data: b"one\n".to_vec(),
            },
            Record {
                ts_unix_ns: at + 1_000_000_000,
                offset: 100,
                kind: Kind::Data,
                data: b"two\n".to_vec(),
            },
            Record {
                ts_unix_ns: at + 2_000_000_000,
                offset: 104,
                kind: Kind::End,
                data: Vec::new(),
            },
        ];
        let bytes: Vec<u8> = records.iter().flat_map(Record::encode).collect();
        fs::write(piped::path(dir.path(), 9, 0), bytes).expect("write");
        let mut out = Vec::new();
        cast_piped(dir.path(), 9, &mut out).expect("cast");
        let cast = String::from_utf8(out).expect("utf-8");
        let text: String = cast
            .lines()
            .skip(1)
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("event"))
            .filter(|event| event[1] == "o")
            .map(|event| event[2].as_str().expect("data").to_owned())
            .collect();
        assert_eq!(text, "one\r\n\r\n[… 96 bytes not kept …]\r\ntwo\r\n");
        let header: serde_json::Value = serde_json::from_str(cast.lines().next().unwrap()).unwrap();
        assert_eq!(header["ttx_streams"]["stdout"]["kept"], 8);
        assert_eq!(header["ttx_streams"]["stdout"]["missing"], 96);
        assert!(header["ttx_streams"]["stderr"].is_null());
        assert!(cast_piped(dir.path(), 10, &mut Vec::new()).is_err());

        // Inspection preserves LF and stream boundaries, even for non-UTF-8 output.
        let stderr = Record {
            ts_unix_ns: at,
            offset: 0,
            kind: Kind::Data,
            data: vec![0xff],
        };
        fs::write(piped::path(dir.path(), 9, 1), stderr.encode()).unwrap();
        let mut preview = Vec::new();
        BytePreview::piped(dir.path(), 9, &mut preview).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&preview).unwrap();
        assert_eq!(
            doc["marks"],
            serde_json::json!([
                [0, "stdout"],
                [4, "96 bytes missing"],
                [8, "stderr"],
                [9, "Stream end unconfirmed"]
            ])
        );
        use base64::Engine;
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(doc["data"].as_str().unwrap())
                .unwrap(),
            b"one\ntwo\n\xff"
        );
    }
}
