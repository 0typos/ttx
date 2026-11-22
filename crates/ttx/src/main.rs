//! ttx command line.
//!
//!   ttx shell [command...]      run a shell (or command) in an owned,
//!                               recorded terminal
//!   ttx exec -- <command...>  one command in an owned terminal, its exit code passed on
//!   ttx private [command...]    a terminal nothing records (needs the daemon)
//!   ttx shell --agent           an agent-owned terminal: no shell, `ttx run`
//!                               executes exact argv on it
//!   ttx run <terminal> -- <argv...>
//!                               execute on an agent-owned terminal, leave
//!                               with its exit code
//!   ttx index [--db P] <dir>... render terminals' output into the search index
//!   ttx search [--db P] <query> rendered text across every indexed terminal
//!   ttx commands [--db P | --store]       the latest derived commands, with ids
//!   ttx submissions [--db P]    the latest returns, with ids
//!   ttx assert [--db P] reject|merge <command> | split <submission> [reason]
//!                               correct a derived command; re-index to apply
//!   ttx assert [--db P] retract <assertion> [reason]
//!                               withdraw a correction (it stays on record)
//!   ttx assertions [--db P]     every correction made, with ids
//!   ttx submit [--wait S] <terminal> <text...>
//!                               type a line into an owned terminal when clear
//!   ttx grant [--bits x] [--ttl 1h] [--proxy PID] <name>
//!                               issue a grant from your keyboard; prints the
//!                               token an agent sets as TTX_GRANT
//!   ttx grants | ttx revoke <id>
//!   ttx untrack [ptsN] [why]    stop capturing a terminal (your own by default)
//!   ttx track [ptsN]            resume it
//!   ttx delete <terminal id>    delete a whole owned recording, tombstoned
//!   ttx label <recording> [text]  name a recording, or with no text unname it
//!   ttx send <terminal> <keys>  root: have a running ttx shell type keys
//!   ttx pause [ptsN] [why]      stop recording for a while (a pause, not an untrack)
//!   ttx resume [ptsN]           end the pause
//!   ttx export <terminal dir>   the recording as an asciicast v2, to stdout
//!   ttx list                    terminals the daemon sees right now
//!   ttx tree                    the same, with each terminal's processes
//!   ttx dump <segment.seg>...   one line per frame
//!   ttx cat  <segment.seg>...   the output bytes, raw, to stdout
//!   ttx cat --from <offset> <segment.seg>
//!                               the same from one frame on (a search hit's)
//!
//! Several segments are read in the order given (segment ids sort by time,
//! so a shell glob gives the right order).
//!
//! `cat` is the oracle check: a terminal segment's output should equal what
//! `script(1)` recorded of the same session.

mod agent;
mod attach;
mod browse;
mod client;
mod dashboard;
mod export;
mod grant;
mod indexd;
mod ingest;
mod notices;
mod notify;
mod shell;
mod spool;
mod submit;
mod textlog;
mod watch;

use std::io::Write;
use std::path::Path;

use anyhow::Context;
use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // A terminal opened inside a private one would be tracked, and a
    // nested proxy would keep a spool.
    if args
        .first()
        .is_some_and(|a| a == "shell" || a == "private" || a == "exec")
        && std::env::var_os("TTX_PRIVATE").is_some()
    {
        anyhow::bail!(
            "this is a private terminal: leave it to start a recorded or another private one"
        );
    }
    if args.first().is_some_and(|a| a == "shell") {
        let code = if args.get(1).is_some_and(|a| a == "--agent") {
            match &args[2..] {
                [] => agent::run(None)?,
                [f, name] if f == "--grant" => agent::run(Some(name))?,
                _ => anyhow::bail!("usage: ttx shell --agent [--grant NAME]"),
            }
        } else if args.get(1).is_some_and(|a| a == "--label") {
            match &args[2..] {
                [label, command @ ..] => shell::run_labelled(label, command)?,
                [] => anyhow::bail!("usage: ttx shell --label NAME [command...]"),
            }
        } else {
            shell::run(&args[1..])?
        };
        std::process::exit(code);
    }
    // `ttx exec -- cmd...`: one command under a proxy, its exit code ours.
    if args.first().is_some_and(|a| a == "exec") {
        let cmd = match args.get(1) {
            Some(d) if d == "--" => &args[2..],
            _ => &args[1..],
        };
        anyhow::ensure!(!cmd.is_empty(), "usage: ttx exec -- <command...>");
        let code = shell::run(cmd)?;
        std::process::exit(code);
    }
    if args.first().is_some_and(|a| a == "private") {
        let code = shell::private(&args[1..])?;
        std::process::exit(code);
    }
    // The first process of a private terminal: untrack it, or stop.
    if args.first().is_some_and(|a| a == "__private") {
        if let Err(e) = client::set_tracking(client::Change::Private, &["ttx private".to_owned()]) {
            eprintln!("ttx: private: {e:#}; no shell started");
            std::process::exit(1);
        }
        // SAFETY: termios is plain data; tcgetattr fills it and tcsetattr
        // reads it, both on our own stdin.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut t) == 0 {
                t.c_lflag |= libc::ECHO;
                libc::tcsetattr(0, libc::TCSANOW, &t);
            }
        }
        let shell = match args.get(1) {
            Some(_) => args[1..].to_vec(),
            None => vec![std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())],
        };
        let err = std::os::unix::process::CommandExt::exec(
            std::process::Command::new(&shell[0]).args(&shell[1..]),
        );
        eprintln!("ttx: private: {}: {err}", shell[0]);
        std::process::exit(127);
    }
    // The daemon store's indexer, run by ttxd.
    if args.first().is_some_and(|a| a == "__indexd") {
        return indexd::run(&args[1..]);
    }
    // The daemon's search child, in the same sandbox.
    if args.first().is_some_and(|a| a == "__search") {
        return ingest::search_child(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "__watch-commands") {
        return watch::child(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "__commands") {
        return ingest::commands_child(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "__export") {
        return export::export_child(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "__export-command") {
        return export::command_child(&args[1..]);
    }
    if args.first().is_some_and(|a| a == "run") {
        let code = submit::run(&args[1..])?;
        std::process::exit(code);
    }
    let result = match args.as_slice() {
        [cmd, rest @ ..] if cmd == "index" => ingest::index(rest),
        [cmd, rest @ ..] if cmd == "search" => ingest::search(rest),
        [cmd, rest @ ..] if cmd == "commands" => ingest::commands(rest),
        [cmd] if cmd == "browse" => browse::run(),
        [cmd] if cmd == "storage" => client::storage(),
        [cmd, rest @ ..] if cmd == "dashboard" => dashboard::run(rest),
        [cmd, rest @ ..] if cmd == "approve" => dashboard::approve(rest),
        [cmd, flag] if cmd == "browse" && flag == "--help" => {
            println!("usage: ttx browse\nBrowse authorized session history in the terminal.");
            Ok(())
        }
        [cmd, rest @ ..] if cmd == "submissions" => ingest::submissions(rest),
        [cmd, rest @ ..] if cmd == "assert" => ingest::assert(rest),
        [cmd, rest @ ..] if cmd == "assertions" => ingest::assertions(rest),
        [cmd, rest @ ..] if cmd == "submit" => submit::submit(rest),
        [cmd, rest @ ..] if cmd == "grant" => grant::grant(rest),
        [cmd, rest @ ..] if cmd == "grants" => grant::grants(rest),
        [cmd, rest @ ..] if cmd == "revoke" => grant::revoke(rest),
        [cmd, rest @ ..] if cmd == "lock" => grant::lock(rest),
        [cmd, rest @ ..] if cmd == "unlock" => grant::unlock(rest),
        [cmd, rest @ ..] if cmd == "untrack" => client::set_tracking(client::Change::Untrack, rest),
        [cmd, rest @ ..] if cmd == "track" => client::set_tracking(client::Change::Track, rest),
        [cmd, rest @ ..] if cmd == "delete" => client::delete(rest),
        [cmd, rest @ ..] if cmd == "mute" => client::mute(rest),
        [cmd, rest @ ..] if cmd == "level" => client::level(rest),
        [cmd, rest @ ..] if cmd == "label" => client::label(rest),
        [cmd, rest @ ..] if cmd == "send" => client::send(rest),
        [cmd, rest @ ..] if cmd == "watch-commands" => watch::run(rest),
        [cmd, rest @ ..] if cmd == "notify" => notify::run(rest),
        [cmd, rest @ ..] if cmd == "attach" => attach::attach(rest),
        [cmd, rest @ ..] if cmd == "pause" => client::set_tracking(client::Change::Pause, rest),
        [cmd, rest @ ..] if cmd == "resume" => client::set_tracking(client::Change::Resume, rest),
        [cmd, rest @ ..] if cmd == "export" => export::export(rest),
        [cmd] if cmd == "list" => client::list(),
        [cmd] if cmd == "tree" => client::tree(),
        [cmd, paths @ ..] if cmd == "dump" && !paths.is_empty() => {
            paths.iter().try_for_each(|p| dump(Path::new(p)))
        }
        [cmd, flag, offset, path] if cmd == "cat" && flag == "--from" => {
            let offset: u64 = offset.parse().context("--from takes a byte offset")?;
            cat_from(Path::new(path), offset)
        }
        [cmd, paths @ ..] if cmd == "cat" && !paths.is_empty() => {
            paths.iter().try_for_each(|p| cat(Path::new(p)))
        }
        _ => anyhow::bail!(
            "usage: ttx shell [--agent | --label NAME] [command...] | ttx exec -- <command...> | ttx private [command...] | ttx run <terminal> -- <argv...> | ttx index [--db PATH] <dir>... | ttx search [--db PATH | --store [--recording KEY]] [--pretty] <query> | ttx browse | ttx commands [--db PATH | --store [--recording KEY] [--match TEXT | --id ID] [--json]] | ttx submissions [--db PATH] | ttx assert [--db PATH] reject|merge|split <id> [reason] | ttx submit [--wait SECS] <terminal> <text...> | ttx grant [--bits x] [--ttl 1h] [--proxy PID] <name> | ttx grants | ttx revoke <id> | ttx lock [--ttl 10m] | ttx unlock [--proxy PID | --below] | ttx delete <terminal id> | ttx label <recording | .> [text...] | ttx send [--wait SECS] <ptsN | terminal id> <keys...> | ttx send --wrap <ptsN | terminal id> | ttx watch-commands [--recording KEY] [--after CURSOR] | ttx notify | ttx attach [--observed] <recording id> | ttx untrack|pause [--for 10m] [ptsN] [reason] | ttx track|resume [ptsN] | ttx export <terminal dir> | ttx export --store <recording> [--segment ID [--from OFFSET]] | ttx dashboard [--port PORT] [--origin https://NAME] | ttx dashboard sessions | revoke <id | all> | passkeys [remove NAME] | ttx approve CODE [--manage-retention] [--control <ptsN | terminal id>] [--enroll KEY-NAME] | ttx storage | ttx mute [--delete] <pid> | ttx mute [--delete] --program <path> | ttx mute --unmute <pid> | ttx mute --list | ttx level [pipes|ptys|shells] [--input on|off] | ttx list | ttx tree | ttx dump <segment.seg>... | ttx cat [--from OFFSET] <segment.seg>..."
        ),
    };
    // A reader that stops early (`| head`) is not an error.
    match result {
        Err(e) if is_broken_pipe(&e) => Ok(()),
        other => other,
    }
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
}

/// A segment retention took says so, rather than "not found".
fn expired(path: &Path) -> anyhow::Result<()> {
    if !path.exists()
        && let Some(why) = ttx_log::tombstone::expiry(path)
    {
        anyhow::bail!("{}: raw expired ({why})", path.display());
    }
    Ok(())
}

fn frames(path: &Path) -> anyhow::Result<impl Iterator<Item = anyhow::Result<v1::Frame>>> {
    expired(path)?;
    let reader = Reader::open(path).with_context(|| format!("open {}", path.display()))?;
    Ok(reader.map(|payload| {
        let payload = payload.context("read frame")?;
        ttx_frame::decode(&payload).context("decode frame")
    }))
}

fn dump(path: &Path) -> anyhow::Result<()> {
    let out = std::io::stdout();
    let mut out = out.lock();
    for frame in frames(path)? {
        let frame = frame?;
        let time = frame.time.as_ref().map_or(0, |t| t.unix_ns);
        writeln!(
            out,
            "{time} {:<8} {}",
            ttx_frame::kind(&frame),
            describe(&frame)
        )?;
    }
    Ok(())
}

/// Output from the frame at `offset` on: where a search hit's text was
/// printed (`ttx search` names the segment and offset).
fn cat_from(path: &Path, offset: u64) -> anyhow::Result<()> {
    expired(path)?;
    let reader =
        Reader::open_at(path, offset).with_context(|| format!("open {}", path.display()))?;
    let out = std::io::stdout();
    let mut out = out.lock();
    for payload in reader {
        let payload = payload.context("read frame")?;
        if let Some(Body::Output(o)) = ttx_frame::decode(&payload).context("decode frame")?.body {
            out.write_all(&o.data)?;
        }
    }
    Ok(())
}

fn cat(path: &Path) -> anyhow::Result<()> {
    let out = std::io::stdout();
    let mut out = out.lock();
    for frame in frames(path)? {
        if let Some(Body::Output(o)) = frame?.body {
            out.write_all(&o.data)?;
        }
    }
    Ok(())
}

fn clean_opt(s: Option<&str>) -> String {
    s.map_or_else(|| "-".into(), client::clean)
}

/// A tracking marker after which earlier output cannot be continued.
fn stops_capture(marker: &v1::Marker) -> bool {
    matches!(marker.kind.as_str(), "untracked" | "paused")
}

/// Show private gaps distinctly while leaving their stored kind intact.
fn marker_label(marker: &v1::Marker) -> &str {
    if marker.kind == "untracked" && marker.private {
        "private"
    } else {
        &marker.kind
    }
}

fn describe(frame: &v1::Frame) -> String {
    match &frame.body {
        Some(Body::Output(o)) => format!("{} {}", writer(o.writer.as_ref()), preview(&o.data)),
        Some(Body::Input(i)) if i.withheld => {
            format!("{} withheld (no echo)", writer(i.writer.as_ref()))
        }
        Some(Body::Input(i)) => format!(
            "{} {} bytes, {} enter{}",
            writer(i.writer.as_ref()),
            i.len,
            i.enters,
            if i.source == 0 {
                String::new()
            } else {
                format!(", {}", source(i.source))
            }
        ),
        Some(Body::Gap(g)) => {
            let mut text = format!(
                "dropped {} since {} ({})",
                g.dropped,
                g.last.as_ref().map_or(0, |t| t.unix_ns),
                g.reason
            );
            if let Some(bytes) = g.lost_output_bytes {
                text.push_str(&format!(" — at least {bytes} output bytes lost host-wide"));
            }
            text
        }
        Some(Body::Exec(e)) => format!("{} {}", process(e.process.as_ref()), tty(e.ctty.as_ref())),
        Some(Body::Run(r)) => format!(
            "uid {} launcher {} {}[{}] started {} ns after boot",
            r.uid,
            if r.launcher_pid == 0 { "(any)" } else { "" },
            client::clean(&r.launcher_comm),
            r.launcher_pid,
            r.launcher_start_ns
        ),
        Some(Body::Args(a)) => format!(
            "pid {}{} {:?}{}{}{}",
            a.tgid,
            if a.leader { " leader" } else { "" },
            a.argv,
            if a.cut { " (cut)" } else { "" },
            if a.cwd.is_empty() {
                String::new()
            } else {
                format!(" in {}", client::clean(&a.cwd))
            },
            ingest::stdio_words(&a.stdio).map_or_else(String::new, |to| format!(
                " [{} · inodes {:?}]",
                client::clean(&to),
                a.stdio.iter().map(|one| one.ino).collect::<Vec<_>>()
            ))
        ),
        Some(Body::Exit(e)) => format!(
            "{} code {:#x} {}",
            process(e.process.as_ref()),
            e.exit_code,
            tty(e.ctty.as_ref())
        ),
        Some(Body::Handoff(h)) => format!(
            "{} -> pgrp {} {} ret {}",
            process(h.caller.as_ref()),
            h.target_pgrp,
            tty(h.tty.as_ref()),
            h.ret
        ),
        Some(Body::Terminal(t)) => {
            let id = <[u8; 16]>::try_from(t.id.as_slice())
                .map(|b| ttx_id::Id::from_bytes(b).to_string())
                .unwrap_or_else(|_| "?".into());
            let proxy = if t.proxy_pid != 0 {
                format!(" proxy {}", t.proxy_pid)
            } else {
                String::new()
            };
            format!(
                "{id} boot {} {} subtype {}{proxy}",
                t.boot_id,
                tty(t.tty.as_ref()),
                t.subtype
            )
        }
        Some(Body::Release(r)) => tty(r.tty.as_ref()),
        Some(Body::State(s)) => format!("lflag {:#o} {}x{}", s.lflag, s.cols, s.rows),
        Some(Body::Ctty(c)) => format!("{} {}", process(c.process.as_ref()), tty(c.tty.as_ref())),
        Some(Body::Marker(m)) if m.kind == ttx_api::ENVIRONMENT => {
            format!("environment: {} variables", m.reason.lines().count())
        }
        Some(Body::Marker(m)) => format!(
            "{} {} by uid {} {}",
            marker_label(m),
            tty(m.tty.as_ref()),
            m.uid,
            m.reason
        ),
        Some(Body::Assertion(a)) => format!(
            "{:?} at {}+{}:{} by uid {} {}",
            a.kind(),
            ttx_id::Id::from_bytes(a.segment.as_slice().try_into().unwrap_or([0; 16])),
            a.offset,
            a.byte,
            a.uid,
            a.reason
        ),
        Some(Body::Chunk(c)) => format!("{} {}", c.kind, preview(c.text.as_bytes())),
        Some(Body::Submission(s)) => clean_opt(s.text.as_deref()),
        Some(Body::Owner(o)) => format!(
            "{} uids {:?} by {} proxy {}",
            ttx_id::Id::from_bytes(o.id.as_slice().try_into().unwrap_or([0; 16])),
            o.uids,
            o.how,
            o.proxy_pid
        ),
        Some(Body::Command(c)) => format!(
            "{} exit {:?} {}",
            c.method,
            c.exit,
            clean_opt(c.text.as_deref())
        ),
        None => String::new(),
    }
}

/// Wall-clock nanoseconds now.
fn now_unix_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Local wall-clock time, to the second.
fn time(unix_ns: u64) -> String {
    let secs = libc::time_t::try_from(unix_ns / 1_000_000_000).unwrap_or(0);
    // SAFETY: tm is plain data; localtime_r fills it from a valid time_t.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return unix_ns.to_string();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

fn writer(w: Option<&v1::Writer>) -> String {
    w.map_or_else(String::new, |w| {
        format!("{}[{}] fd {}", w.comm, w.pid, w.fd)
    })
}

fn source(s: i32) -> &'static str {
    v1::Source::try_from(s).map_or("?", |s| match s {
        v1::Source::Unknown => "unknown",
        v1::Source::Keyboard => "keyboard",
        v1::Source::Queue => "queue",
        v1::Source::Api => "api",
    })
}

fn process(p: Option<&v1::Process>) -> String {
    p.map_or_else(String::new, |p| {
        format!(
            "{}[{}] ppid {} pgid {} sid {}",
            p.comm, p.pid, p.ppid, p.pgid, p.sid
        )
    })
}

fn tty(t: Option<&v1::TtyRef>) -> String {
    t.map_or_else(
        || "no tty".into(),
        |t| format!("pts{} ({:#x})", t.index, t.tty_ptr),
    )
}

fn preview(data: &[u8]) -> String {
    let shown: String = data.iter().take(48).map(|&b| escape(b)).collect();
    if data.len() > 48 {
        format!("{} bytes {shown}…", data.len())
    } else {
        format!("{} bytes {shown}", data.len())
    }
}

fn escape(b: u8) -> String {
    match b {
        b'\\' => "\\\\".into(),
        0x20..=0x7e => (b as char).to_string(),
        b'\n' => "\\n".into(),
        b'\r' => "\\r".into(),
        0x1b => "\\e".into(),
        _ => format!("\\x{b:02x}"),
    }
}
