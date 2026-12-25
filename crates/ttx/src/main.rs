//! ttx command line: `ttx --help` lists the commands, and `cli` holds
//! their tree.
//!
//! Several segments given to `ttx debug dump` or `cat` are read in the
//! order given (segment ids sort by time, so a shell glob gives the right
//! order).
//!
//! `cat` is the oracle check: a terminal segment's output should equal what
//! `script(1)` recorded of the same session.

mod access;
mod agent;
mod attach;
mod browse;
mod cli;
mod client;
mod dashboard;
mod detach;
mod exec;
mod export;
mod front;
mod grant;
mod indexd;
mod ingest;
mod inputs;
mod json;
mod key;
mod notices;
mod notify;
mod relay;
mod replay;
mod session;
mod shell;
mod spool;
mod status;
mod submit;
mod termfilter;
mod textlog;
mod watch;

/// The `--json` contract's checks, shared with the integration tests.
#[cfg(test)]
#[allow(dead_code, reason = "the unit tests use part of the shared checks")]
#[path = "../tests/it/common/contract.rs"]
mod contract;

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use cli::{Capture, Cli, Command, Dashboard, Debug, Index, Raw, Rule, Session, Store, Token};
use client::Change;
use ttx_frame::v1::{self, frame::Body};
use ttx_log::Reader;

/// Why no recorded terminal starts inside a private one (`ttx exec` decides once parsed).
const IN_PRIVATE: &str =
    "this is a private terminal: leave it to start a recorded or another private one";

fn main() -> anyhow::Result<()> {
    let args: Vec<OsString> = std::env::args_os().collect();
    // A terminal opened inside a private one would be tracked, and a
    // nested proxy would keep a spool.
    let word = |i: usize| args.get(i).and_then(|a| a.to_str());
    let starts_terminal = match (word(1), word(2)) {
        // `ttx shell list` and `stop` start nothing.
        (Some("shell"), Some("list" | "stop" | "group")) => false,
        (Some("shell" | "private" | "__session"), _) => true,
        _ => false,
    };
    if starts_terminal && std::env::var_os("TTX_PRIVATE").is_some() {
        anyhow::bail!(IN_PRIVATE);
    }
    let internal = word(1).is_some_and(|w| w.starts_with("__"));
    // After parsing, so `--help`, `--version` and a usage error touch no files.
    let command = Cli::parse_grouped(args.clone()).command;
    // Internal commands (`__indexd`, a session's proxy) leave this to the one the user ran.
    if !internal {
        migrate_ids();
    }
    if command.needs_root() {
        relay::enable();
    }
    let json = command.json();
    let exporting = matches!(
        command,
        Command::ExportChild(_) | Command::ExportCommandChild(_)
    );
    let mut result = dispatch(command);
    // Refused for want of a person: sudo's prompt shows one (P71). Not for a command
    // that starts a terminal, which has made one by the time it is refused.
    if !internal
        && !starts_terminal
        && result.as_ref().is_err_and(relay::wants_person)
        && relay::again_as_user()
    {
        let Err(refusal) = result else {
            unreachable!("a refusal was just matched")
        };
        // Before sudo's prompt, what it is for.
        eprintln!("ttx: {refusal:#}: asking through sudo");
        result = dispatch(Cli::parse_grouped(args.clone()).command).map_err(|again| {
            if relay::answered(&again) {
                return again;
            }
            // sudo made no connection: the refusal stands, and why sudo did not help.
            refusal.context(format!("asked again through sudo: {again:#}"))
        });
    }
    // Export workers report a fixed reason without exposing stderr to ttxd.
    if exporting
        && let Err(error) = &result
        && !is_broken_pipe(error)
    {
        let reason = error
            .downcast_ref::<ttx_api::ExportFailure>()
            .copied()
            .unwrap_or(ttx_api::ExportFailure::Unreadable);
        std::process::exit(reason as i32);
    }

    // A reader that stops early (`| head`) is not an error.
    match result {
        Err(e) if is_broken_pipe(&e) => Ok(()),
        // Said on both streams, the human's on one line as the JSON's message is.
        Err(e) if json => {
            json::print_error(&e);
            eprintln!("Error: {e:#}");
            std::process::exit(1)
        }
        ok => ok,
    }
}

/// This user's state directory and `$TTX_SPOOL` in UUID text (DISCOVERY decision 52), once.
/// A spool a session started before the upgrade still writes is left for a later run.
fn migrate_ids() {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid cannot fail.
    let me = unsafe { libc::geteuid() };
    let state = shell::state_home().map(|home| home.join("ttx"));
    let spool = std::env::var_os("TTX_SPOOL")
        .map(PathBuf::from)
        .filter(|spool| {
            state
                .as_ref()
                .is_none_or(|state| !spool_covered_by_state(spool, state))
        });
    // A spool is listed by others (and by the daemon): it gets no marker file.
    for (root, depth, marker, what) in [
        (spool, 2, false, "spool"),
        (state.clone(), 3, true, "state"),
    ] {
        let Some(root) = root else { continue };
        // Only one's own: `sudo -E` keeps the user's directories, and root's files go not there.
        if !std::fs::metadata(&root).is_ok_and(|m| m.uid() == me) {
            continue;
        }
        // Never waits: a slow migrator elsewhere must not stall every command.
        let message =
            match ttx_log::migrate::run(&root, depth, marker, false, session::writes_spool) {
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => format!(
                    "ttx: another ttx is renaming {} to UUID ids; skipped",
                    root.display()
                ),
                Err(e) => format!("ttx: rename {} to UUID ids: {e}", root.display()),
            };
        say_daily(
            state
                .as_ref()
                .map(|s| s.join(format!("ids-uuid-said-{what}"))),
            &message,
        );
    }
}

/// Whether the state walk covers `spool`, so it is not its own root: the state directory or
/// one of its entries (the default `owned/`), links resolved; two migrators, two locks, one
/// subtree. One deeper inside goes first, so that walk finds it done.
fn spool_covered_by_state(spool: &Path, state: &Path) -> bool {
    match (std::fs::canonicalize(spool), std::fs::canonicalize(state)) {
        (Ok(spool), Ok(state)) => spool
            .strip_prefix(&state)
            .is_ok_and(|rest| rest.components().count() <= 1),
        _ => false,
    }
}

/// Print `message` unless `stamp` says it was said in the last day: a failure that stays
/// would otherwise follow every command onto stderr, scripts' and `--json` ones' included.
/// Whether it was printed.
fn say_daily(stamp: Option<PathBuf>, message: &str) -> bool {
    let said = stamp.as_ref().is_some_and(|stamp| {
        std::fs::read_to_string(stamp).is_ok_and(|said| said == message)
            && std::fs::metadata(stamp)
                .and_then(|m| m.modified())
                .is_ok_and(|at| at.elapsed().is_ok_and(|age| age.as_secs() < 86_400))
    });
    if said {
        return false;
    }
    eprintln!("{message}");
    if let Some(stamp) = stamp {
        // Not said down, it is said again next time: no worse than before.
        let _ = std::fs::write(stamp, message);
    }
    true
}

/// Run one parsed command. Those that run a child leave with its exit code.
fn dispatch(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Shell {
            session: Some(Session::List { json, group }),
            ..
        } => session::list(json, group.as_deref()),
        Command::Shell {
            session:
                Some(Session::Stop {
                    target,
                    group,
                    yes,
                    force,
                    now,
                }),
            ..
        } => {
            // clap requires one of the two.
            let target = target
                .or(group.map(|g| format!("@{g}")))
                .unwrap_or_default();
            session::stop(&target, force, now, yes)
        }
        Command::Shell {
            session: Some(Session::Group(cli::Group::Add { session, group })),
            ..
        } => key::join(&session, group),
        Command::Shell {
            session: None,
            agent: true,
            token,
            group,
            ..
        } => {
            start_in(&group);
            std::process::exit(agent::run(token.as_deref())?)
        }
        Command::Shell {
            session: None,
            name,
            fixed,
            detach,
            group,
            command,
            ..
        } => {
            start_in(&group);
            // SAFETY: isatty only queries the descriptors.
            let tty = unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 };
            // The proxy stays in this process where there is no terminal to leave and come
            // back to (either stream on a pipe or file, as for a script), and nested in a
            // terminal a ttx shell owns, which relays it so the daemon can ask the outer
            // proxy to vouch for it. Nesting is told by TTX_TERMINAL, a heuristic: a window
            // opened from a ttx shell inherits it (fixed), `sudo` drops it (detachable).
            let nested = std::env::var_os("TTX_TERMINAL").is_some();
            let code = if detach || (tty && !fixed && !nested) {
                detach::start(&command, name.as_deref(), detach)?
            } else {
                shell::run(&command, name.as_deref())?
            };
            std::process::exit(code)
        }
        Command::SessionProxy(Raw { args }) => detach::proxy_main(&args),
        Command::Exec {
            session: Some(session),
            wait,
            env,
            command,
            json,
            ..
        } => std::process::exit(submit::run(&session, wait, env, command, json)?),
        Command::Exec {
            command,
            json: true,
            ..
        } => std::process::exit(exec::captured(&command)?),
        Command::Exec {
            pty,
            no_pty,
            command,
            ..
        } => {
            // `ttx exec --pty` runs a proxy too, in no group.
            start_in(&[]);
            std::process::exit(exec::run(&command, pty, no_pty)?)
        }
        Command::Private { command } => std::process::exit(shell::private(&command)?),
        Command::PrivateChild(Raw { args }) => private_child(&args),
        Command::Indexd(Raw { args }) => indexd::run(&args),
        Command::SearchChild(Raw { args }) => ingest::worked(ingest::search_child(&args)),
        Command::WatchChild(Raw { args }) => ingest::worked(watch::child(&args)),
        Command::CommandsChild(Raw { args }) => ingest::worked(ingest::commands_child(&args)),
        Command::ExportChild(Raw { args }) => export::export_child(&args),
        Command::ExportCommandChild(Raw { args }) => ingest::worked(export::command_child(&args)),
        Command::RootRelay(Raw { args }) => relay::child(&args),
        Command::List { json: true, .. } => client::list_json(),
        Command::List { tree: false, .. } => client::list(),
        Command::List { tree: true, .. } => client::tree(),
        Command::Attach {
            observed,
            view,
            recording,
        } => attach::attach(&recording, observed, view),
        Command::Status { json, storage } => status::run(json, storage),
        Command::Send(args) => client::send(args),
        Command::Search(args) => ingest::search(args),
        Command::Browse => browse::run(),
        Command::Replay(args) => replay::replay(args),
        Command::Key { command } => key::run(command),
        Command::Access { command } => access::run(command),
        Command::Token { command } => match command {
            Token::Issue(issue) => grant::grant(issue),
            Token::List { json } => grant::grants(json),
            Token::Show { target, json } => grant::show(&target, json),
            Token::Revoke { id } => grant::revoke(&id),
            Token::Lock { ttl } => grant::lock(ttl),
            Token::Unlock { proxy, below } => grant::unlock(proxy, below),
        },
        Command::Capture { command } => match command {
            Capture::Track(args) => client::set_tracking(Change::Track, 0, &args.words),
            Capture::Untrack(args) => client::set_tracking(Change::Untrack, 0, &args.words),
            Capture::Pause(args) => {
                client::set_tracking(Change::Pause, args.for_secs.unwrap_or(0), &args.words)
            }
            Capture::Resume(args) => client::set_tracking(Change::Resume, 0, &args.words),
            Capture::Level { level, input } => client::level(level, input),
            Capture::Mute(args) => client::mute(args),
            Capture::Notify => notify::run(),
        },
        Command::Rule { command } => match command {
            Rule::List => client::rules(),
        },
        Command::Store { command } => match command {
            Store::Status { json } => client::storage(json),
            Store::Export(args) => export::export(args),
            Store::Delete { id } => client::delete(&id),
            Store::RebuildIndex => client::rebuild_index(),
            Store::Prune(args) => client::prune(args),
            Store::Compact { yes, uid, restore } => client::compact(yes, uid, restore),
            Store::Label { recording, text } => client::label(&recording, &text),
            Store::Mark {
                recording,
                verb,
                level,
                command,
            } => client::mark(recording, &verb, level, command),
            Store::Marks => client::marks(),
            Store::Remove { recording, command } => client::remove(recording, &command),
        },
        Command::Index { command } => match command {
            Index::Build(build) => ingest::index(build),
            Index::Commands(args) => ingest::commands(args),
            Index::Submissions { db } => ingest::submissions(db),
            Index::Assert {
                db,
                verb,
                id,
                reason,
            } => ingest::assert(db, &verb, &id, &reason),
            Index::Assertions { db } => ingest::assertions(db),
            Index::Recheck { recording, .. } => client::recheck(recording),
            Index::Watch { recording, after } => watch::run(recording, after),
        },
        Command::Dashboard { command } => match command {
            Dashboard::Serve(serve) => dashboard::run(serve),
            Dashboard::Code(args) => dashboard::code(args),
            Dashboard::Kept(kept) => dashboard::kept(kept),
        },
        Command::Debug { command } => match command {
            Debug::Dump { segments } => segments.iter().try_for_each(|p| dump(p)),
            Debug::Unseal { store } => unseal(&store),
            Debug::Cat {
                from: Some(offset),
                segments,
            } => {
                let [path] = segments.as_slice() else {
                    anyhow::bail!("--from takes one segment");
                };
                cat_from(path, offset)
            }
            Debug::Cat {
                from: None,
                segments,
            } => segments.iter().try_for_each(|p| cat(p)),
        },
    }
}

/// `ttx __private [command...]`: the first process of a private terminal.
/// Untrack it, or stop; then run the command, or the user's shell.
fn private_child(args: &[String]) -> ! {
    if let Err(e) = client::set_tracking(Change::Private, 0, &["ttx private".to_owned()]) {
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
    let shell = match args.first() {
        Some(_) => args.to_vec(),
        None => vec![std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())],
    };
    let err = std::os::unix::process::CommandExt::exec(
        std::process::Command::new(&shell[0]).args(&shell[1..]),
    );
    eprintln!("ttx: private: {}: {err}", shell[0]);
    std::process::exit(127);
}

/// Whether `e` is a write to a reader that went away (`| head`).
pub(crate) fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|io| io.kind() == std::io::ErrorKind::BrokenPipe)
}

/// A segment retention took says so, rather than "not found".
fn expired(path: &Path) -> anyhow::Result<()> {
    if !path.exists()
        && let Some(why) = ttx_log::tombstone::expiry(path)
    {
        // A marker made on a full disk says no more than that (P96).
        let why = if why.is_empty() {
            why
        } else {
            format!(" ({why})")
        };
        anyhow::bail!("{}: raw expired{why}", path.display());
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

/// Write every sealed segment under `store` back as a plain one, through a scratch
/// directory inside it, and say how many. Links are not followed. Only what the daemon
/// seals is walked, the text log with it: a user's spool copies under `owned/` are never sealed, and a file
/// there that says it is, is not the daemon's to believe. One that will not unseal is
/// named and the rest go on.
fn unseal(store: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        std::os::unix::net::UnixStream::connect(ttx_api::socket_path()).is_err(),
        "ttxd is running: stop it first, or it seals them again and reads beside this"
    );

    // The daemon's own scratch directory, and this one's from a run that was cut off.
    let scratch = store.join("unsealing");
    for stale in [store.join("sealing"), scratch.clone()] {
        match std::fs::remove_dir_all(&stale) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("remove {}", stale.display()));
            }
            _ => {}
        }
    }
    std::fs::create_dir(&scratch).with_context(|| format!("create {}", scratch.display()))?;
    let (mut unsealed, mut failed) = (0usize, 0usize);
    let mut report = |path: &Path, error: std::io::Error| {
        failed += 1;
        eprintln!("ttx: could not unseal {}: {error}", path.display());
    };
    // Ends are a run's: the text log, which has none, is the indexer's to write.
    let runs = store.join("runs");
    let mut todo = vec![store.to_owned()];
    while let Some(dir) = todo.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                report(&dir, e);
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    report(&dir, e);
                    continue;
                }
            };
            if dir == store
                && !matches!(
                    entry.file_name().to_str(),
                    Some("terminals" | "host" | "runs" | "text")
                )
            {
                continue;
            }
            let path = entry.path();
            match entry.file_type() {
                Err(e) => report(&path, e),
                Ok(kind) if kind.is_dir() => todo.push(path),
                Ok(_) if dir == store => report(&path, std::io::ErrorKind::NotADirectory.into()),
                Ok(kind)
                    if kind.is_file()
                        && (path.extension().is_some_and(|ext| ext == "seg")
                            || (path.starts_with(&runs)
                                && path
                                    .file_name()
                                    .is_some_and(|n| n == ttx_log::piped::ENDS))) =>
                {
                    match ttx_log::unseal(&path, &scratch) {
                        Ok(done) => unsealed += usize::from(done),
                        Err(e) => report(&path, e),
                    }
                }
                Ok(_) => {}
            }
        }
    }
    std::fs::remove_dir(&scratch).with_context(|| format!("remove {}", scratch.display()))?;
    println!("{unsealed} files unsealed");
    anyhow::ensure!(failed == 0, "unseal incomplete (failures: {failed})");
    Ok(())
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

/// Input as its count, and with its bytes and sender where the recording keeps them:
/// a line or keys something sent. What a keyboard typed is only ever counted.
fn input(i: &v1::Input) -> String {
    let bytes = if i.admitted.is_empty() {
        format!("{} bytes", i.len)
    } else {
        preview(&i.admitted)
    };
    let mut text = format!("{} {bytes}, {} enter", writer(i.writer.as_ref()), i.enters);
    if i.source != 0 {
        text.push_str(&format!(", {}", source(i.source)));
    }
    if !i.principal.is_empty() {
        text.push_str(&format!(", from {}", client::clean(&i.principal)));
    }
    text
}

fn describe(frame: &v1::Frame) -> String {
    match &frame.body {
        Some(Body::Output(o)) => format!("{} {}", writer(o.writer.as_ref()), preview(&o.data)),
        Some(Body::Input(i)) if i.withheld => {
            format!("{} withheld (no echo)", writer(i.writer.as_ref()))
        }
        Some(Body::Input(i)) => input(i),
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
        Some(Body::Exec(e)) => format!(
            "{} {}{}",
            process(e.process.as_ref()),
            tty(e.ctty.as_ref()),
            if e.reads_terminal {
                " reads the terminal"
            } else {
                ""
            }
        ),
        Some(Body::Run(r)) => format!(
            "uid {} launcher {} {}[{}] started {} ns after boot{}",
            r.uid,
            if r.launcher_pid == 0 { "(any)" } else { "" },
            client::clean(&r.launcher_comm),
            r.launcher_pid,
            r.launcher_start_ns,
            origin(r.origin.as_ref())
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
                "{id} boot {} {} subtype {}{proxy}{}",
                t.boot_id,
                tty(t.tty.as_ref()),
                t.subtype,
                origin(t.origin.as_ref())
            )
        }
        Some(Body::Release(r)) => tty(r.tty.as_ref()),
        Some(Body::State(s)) => format!("lflag {:#o} {}x{}", s.lflag, s.cols, s.rows),
        Some(Body::Held(h)) => format!(
            "by {}{}",
            h.by.join(" < "),
            if h.whole { "" } else { " < ?" }
        ),
        Some(Body::Relays(r)) => client::clean(&r.commands.join(", ")),
        // Shown whole only with its command, on request.
        Some(Body::Script(s)) => format!(
            "pid {} {} {} bytes from {}{}",
            s.pid,
            client::clean(&s.name),
            s.size,
            s.offset,
            if s.cut { " (cut)" } else { "" }
        ),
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

/// Hand `ttx shell --group`'s groups to the proxy (and a detachable one's
/// `ttx __session`), which says them to the daemon; the shell it starts
/// never inherits them (`shell::env`).
fn start_in(groups: &[String]) {
    // Never groups this command was not given: one inherited from a login
    // environment would join a session to a followed key unasked.
    // SAFETY: called from dispatch before any thread is started.
    unsafe {
        if groups.is_empty() {
            std::env::remove_var(ttx_api::proxy::GROUPS_ENV);
        } else {
            std::env::set_var(ttx_api::proxy::GROUPS_ENV, groups.join(","));
        }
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

/// Where a frame says it was recorded, for a dump; nothing for a frame that says none.
fn origin(o: Option<&v1::Origin>) -> String {
    o.map_or_else(String::new, |o| {
        let machine = <[u8; 16]>::try_from(o.machine.as_slice())
            .map_or_else(|_| "?".into(), |b| ttx_id::Id::from_bytes(b).to_string());
        format!(
            " machine {machine} host {} user {}",
            client::clean(&o.host),
            client::clean(&o.user)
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

#[cfg(test)]
mod tests {
    use ttx_frame::v1;

    #[test]
    fn a_dump_shows_sent_bytes_and_only_counts_a_keyboards() {
        let sent = v1::Input {
            len: 7,
            total: 7,
            enters: 1,
            source: v1::Source::Queue.into(),
            principal: "deploy-bot".into(),
            admitted: b"uptime\r".to_vec(),
            ..Default::default()
        };
        let shown = super::input(&sent);
        assert!(
            shown.ends_with(" 7 bytes uptime\\r, 1 enter, queue, from deploy-bot"),
            "{shown}"
        );
        let typed = v1::Input {
            source: v1::Source::Keyboard.into(),
            principal: String::new(),
            admitted: Vec::new(),
            ..sent
        };
        let shown = super::input(&typed);
        assert!(shown.ends_with(" 7 bytes, 1 enter, keyboard"), "{shown}");
    }

    #[test]
    fn a_spool_is_covered_by_the_state_walk_only_at_or_one_below_it() {
        let tmp = tempfile::tempdir().expect("tmp");
        let state = tmp.path().join("state");
        for dir in ["state/owned", "state/a/b", "elsewhere"] {
            std::fs::create_dir_all(tmp.path().join(dir)).expect("mkdir");
        }
        std::os::unix::fs::symlink(state.join("owned"), tmp.path().join("link")).expect("link");
        for (spool, covered) in [
            ("state", true),
            ("state/owned", true),
            ("state/a/b", false),
            ("link", true),
            ("elsewhere", false),
        ] {
            assert_eq!(
                super::spool_covered_by_state(&tmp.path().join(spool), &state),
                covered,
                "{spool}"
            );
        }
    }

    #[test]
    fn a_migration_failure_is_said_once_a_day_while_it_stays_the_same() {
        let tmp = tempfile::tempdir().expect("tmp");
        let stamp = || Some(tmp.path().join("said"));
        assert!(super::say_daily(stamp(), "ttx: rename x: disk full"));
        assert!(!super::say_daily(stamp(), "ttx: rename x: disk full"));
        assert!(super::say_daily(stamp(), "ttx: rename x: denied"));
        assert!(super::say_daily(None, "ttx: no state directory"));
    }
}
