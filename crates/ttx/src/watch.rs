//! Watch command history as newline-delimited JSON and serve journal pages in the sandbox.

use std::io::{self, Write};

use anyhow::Context;
use serde_json::json;
use ttx_api::v1::{CommandChangesChildReply, CommandNotice, WatchCommandsRequest};
use ttx_frame::Message;
use ttx_id::Id;

use crate::{client, ingest};

/// Print a checkpoint and then command invalidations until the stream ends.
pub fn run(mut args: &[String]) -> anyhow::Result<()> {
    const USAGE: &str = "usage: ttx watch-commands [--recording KEY] [--after CURSOR]";
    let mut request = WatchCommandsRequest {
        token: client::optional_grant()?,
        ..Default::default()
    };
    while let [flag, value, rest @ ..] = args {
        match flag.as_str() {
            "--recording" if request.recording.is_none() => request.recording = Some(value.clone()),
            "--after" if request.after.is_none() => request.after = Some(value.clone()),
            _ => anyhow::bail!(USAGE),
        }
        args = rest;
    }
    anyhow::ensure!(args.is_empty(), USAGE);
    client::with_daemon(async move |mut daemon| {
        let mut stream = daemon.watch_commands(request).await?.into_inner();
        let mut out = io::stdout().lock();
        while let Some(notice) = stream.message().await? {
            let value = if notice.command_id.is_empty() {
                json!({"kind": "checkpoint", "cursor": notice.cursor})
            } else {
                let id = <[u8; 16]>::try_from(notice.command_id.as_slice())
                    .context("invalid command ID")?;
                json!({
                    "kind": if notice.removed { "removed" } else { "changed" },
                    "cursor": notice.cursor,
                    "recording": notice.recording,
                    "command_id": Id::from_bytes(id).to_string(),
                })
            };
            serde_json::to_writer(&mut out, &value).map_err(io::Error::from)?;
            writeln!(out)?;
            out.flush()?;
        }
        Ok(())
    })
}

/// Read one authorized page, with an explicit resync result for expired cursors.
pub fn child(args: &[String]) -> anyhow::Result<()> {
    let (mut index, request) = ingest::history_request(args)?;
    anyhow::ensure!(
        !request.cursor_scope.is_empty() && request.cursor_scope.len() <= 256,
        "invalid command cursor scope"
    );
    let keys = (!request.all).then_some(request.keys.as_slice());
    let reply = match index.scoped_command_changes(
        request.command_cursor.as_deref(),
        &request.cursor_scope,
        keys,
        request.limit as usize,
    ) {
        Ok(page) => CommandChangesChildReply {
            cursor: page.cursor,
            changes: page
                .changes
                .into_iter()
                .map(|(cursor, change)| CommandNotice {
                    cursor,
                    recording: change.recording,
                    command_id: change.command.to_bytes().into(),
                    removed: change.removed,
                })
                .collect(),
            resync: false,
        },
        Err(ttx_index::Error::CommandCursorExpired) => CommandChangesChildReply {
            resync: true,
            ..Default::default()
        },
        Err(error) => return Err(error.into()),
    };
    io::stdout().write_all(&reply.encode_to_vec())?;
    Ok(())
}
