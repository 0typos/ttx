//! The `ttx` command tree, parsed by clap: everyday commands at the top,
//! the rest in groups, and the daemon's internal children hidden.

use std::path::PathBuf;

use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::{client, dashboard, export, grant, ingest, key, replay};

/// Record terminals, and inspect, search and export what ttxd recorded.
#[derive(Parser, Debug)]
#[command(name = "ttx", version, arg_required_else_help = true)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// The top-level commands under the heading `ttx --help` lists each by: what a person
/// does with them, not how they are built.
const HEADINGS: [(&str, &[&str]); 5] = [
    ("Run", &["shell", "exec", "private"]),
    ("View", &["list", "attach", "status"]),
    ("Find", &["search", "browse", "replay"]),
    ("Access", &["token", "access", "issuer", "send"]),
    (
        "Manage",
        &["capture", "rule", "store", "index", "dashboard", "debug"],
    ),
];

impl Cli {
    /// Parse a command line as [`Parser::parse_from`] does, with the help grouped.
    pub fn parse_grouped(mut args: Vec<std::ffi::OsString>) -> Cli {
        let cmd = Self::grouped();
        help_word(&cmd, &mut args);
        // A usage error under --json is said as `ttx.error/1` too; help and the version stay text.
        let json = asks_json(&cmd, &args);
        let refuse = |e: clap::Error| -> ! {
            if json && e.use_stderr() {
                let message = e.render().to_string();
                // The error and its details, without the usage and the hint that follow.
                let said: Vec<&str> = message
                    .lines()
                    .take_while(|l| !l.trim().is_empty() && !l.starts_with("Usage:"))
                    .map(str::trim)
                    .collect();
                let said = said.join(" ");
                crate::json::print_error_kind(said.trim_start_matches("error: "), "usage");
            }
            e.exit()
        };
        let matches = cmd.try_get_matches_from(args).unwrap_or_else(|e| refuse(e));
        Cli::from_arg_matches(&matches).unwrap_or_else(|e| refuse(e))
    }

    /// The command tree with its top-level commands listed under [`HEADINGS`]: clap lists
    /// subcommands under one heading only, so the listing is written into the template.
    pub fn grouped() -> clap::Command {
        let cmd = long_help(Cli::command());
        let width = HEADINGS
            .iter()
            .flat_map(|(_, names)| names.iter())
            .map(|name| name.len())
            .max()
            .unwrap_or(0);
        // Styled as clap styles its own `Usage:` and `Options:`; plain where colour is off.
        let style = cmd.get_styles().get_header();
        let literal = cmd.get_styles().get_literal();
        let mut listing = String::new();
        for (heading, names) in HEADINGS {
            listing += &format!("{}{heading}:{}\n", style.render(), style.render_reset());
            for name in names {
                let about = cmd
                    .find_subcommand(name)
                    .and_then(clap::Command::get_about)
                    .map(ToString::to_string)
                    .unwrap_or_default();
                let pad = width - name.len();
                listing += &format!(
                    "  {}{name}{}{:pad$}  {about}\n",
                    literal.render(),
                    literal.render_reset(),
                    ""
                );
            }
            listing += "\n";
        }
        cmd.help_template(format!(
            "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{listing}Options:\n{{options}}{{after-help}}"
        ))
    }
}

/// The commands that promise the `--json` contract (docs/api.md), by their path.
const PROMISED: [&str; 11] = [
    "list",
    "status",
    "search",
    "send",
    "exec",
    "shell list",
    "store status",
    "token list",
    "token show",
    "issuer list",
    "issuer show",
];

/// Whether a command line asks for JSON: a promised command given `--json` or `-j` as its own
/// option (`ttx search` without `--pretty`, too), not a word its command or keys take.
fn asks_json(cmd: &clap::Command, args: &[std::ffi::OsString]) -> bool {
    let mut words = args
        .iter()
        .skip(1)
        .map(|a| a.to_str().unwrap_or_default())
        .peekable();
    let mut at = cmd;
    let mut path = Vec::new();
    while let Some(sub) = words.peek().and_then(|w| at.find_subcommand(w)) {
        path.push(sub.get_name());
        at = sub;
        words.next();
    }
    let path = path.join(" ");
    if !PROMISED.contains(&path.as_str()) {
        return false;
    }
    // After the first word of `exec`'s command or `send`'s target, the words are theirs.
    let trailing = at.get_arguments().any(clap::Arg::is_trailing_var_arg_set);
    let (mut json, mut pretty) = (false, false);
    while let Some(word) = words.next() {
        // Each letter of a short group (`-jt`) is an option, until one takes a value: the
        // rest of the group is that value, or the next word when nothing is left of it.
        let (options, value_next): (Vec<&clap::Arg>, bool) =
            match (word.strip_prefix("--"), word.strip_prefix('-')) {
                (Some(""), _) => break,
                (Some(long), _) if !long.contains('=') => {
                    let option = at.get_arguments().find(|a| a.get_long() == Some(long));
                    let value_next = option.is_some_and(|a| a.get_action().takes_values());
                    (option.into_iter().collect(), value_next)
                }
                (None, Some(short)) => {
                    let (mut options, mut value_next) = (Vec::new(), false);
                    for (i, letter) in short.char_indices() {
                        let Some(a) = at.get_arguments().find(|a| a.get_short() == Some(letter))
                        else {
                            break;
                        };
                        options.push(a);
                        if a.get_action().takes_values() {
                            value_next = i + letter.len_utf8() == short.len();
                            break;
                        }
                    }
                    (options, value_next)
                }
                (Some(_), _) => (Vec::new(), false),
                (None, None) if trailing => break,
                (None, None) => continue,
            };
        json |= options.iter().any(|a| a.get_id() == "json");
        pretty |= options.iter().any(|a| a.get_id() == "pretty");
        if value_next {
            words.next();
        }
    }
    json || (path == "search" && !pretty)
}

/// `-h` prints what `--help` and `ttx help` do: the whole help, not a summary of it.
/// The daemon's children, which take no help flag, keep none: their arguments are data.
fn long_help(cmd: clap::Command) -> clap::Command {
    if cmd.is_disable_help_flag_set() {
        return cmd;
    }
    cmd.disable_help_flag(true)
        .arg(
            clap::Arg::new("help")
                .short('h')
                .long("help")
                .help("Print help")
                .action(clap::ArgAction::HelpLong),
        )
        .mut_subcommands(long_help)
}

/// `ttx P help` is `ttx P --help` where P names commands and switches only, even a
/// command that takes one to run: `ttx shell -- help` runs a program named help,
/// `ttx shell --name help` names a session help. Of switches only `--agent`, which
/// makes `shell` another command, is skipped: `ttx shell --agent help` asks for help,
/// `ttx shell --fixed help` and `ttx exec --pty help` run a program named help.
fn help_word(cmd: &clap::Command, args: &mut [std::ffi::OsString]) {
    let Some((last, [_, path @ ..])) = args.split_last_mut() else {
        return;
    };
    if last != "help" {
        return;
    }
    let mut at = cmd;
    for word in path.iter() {
        let Some(word) = word.to_str() else { return };
        if word == "--agent" && at.get_arguments().any(|a| a.get_long() == Some("agent")) {
            continue;
        }
        match at.find_subcommand(word) {
            Some(sub) => at = sub,
            None => return,
        }
    }
    *last = "--help".into();
}

/// Every top-level command.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a shell, or one command, in an owned, recorded terminal; leave with its exit code.
    ///
    /// At a terminal the session outlives it: Ctrl-] d, or closing the terminal,
    /// detaches, and `ttx attach NAME` comes back to it (--fixed: it ends with it).
    #[command(
        args_conflicts_with_subcommands = true,
        disable_help_subcommand = true,
        after_help = "`list`, `stop`, `group` and `help` are ttx's own: `ttx shell -- list` runs a program named list."
    )]
    Shell {
        /// List or stop running shells.
        #[command(subcommand)]
        session: Option<Session>,
        /// Name the session, and its recording: letters, digits, '.', '_', '-'; unique
        /// among your running sessions.
        #[arg(long, value_name = "NAME", value_parser = crate::session::name)]
        name: Option<String>,
        /// Keep the session on this terminal: it ends when the terminal closes, and
        /// cannot be attached to.
        #[arg(long, conflicts_with = "detach")]
        fixed: bool,
        /// Start it detached: `ttx attach` it later.
        #[arg(short, long)]
        detach: bool,
        /// Start it in a group, for issuers (repeatable): a-z 0-9 . _ -, up to 32.
        #[arg(long, value_name = "GROUP", value_parser = group)]
        group: Vec<String>,
        /// An agent-owned terminal: no shell; `ttx exec --session` executes exact argv on it.
        #[arg(long, conflicts_with_all = ["name", "fixed", "detach", "command"])]
        agent: bool,
        /// With --agent: issue the agent's terminal a token under this name.
        #[arg(
            long,
            value_name = "NAME",
            requires = "agent",
            conflicts_with_all = ["name", "fixed", "detach", "command"]
        )]
        token: Option<String>,
        /// The command to run instead of your shell.
        // Not `allow_hyphen_values`: an unknown option is refused rather than run as a
        // program; `--` still passes one through.
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Run one command, recorded; print its output and leave with its exit code.
    ///
    /// With --session it executes on an agent-owned terminal (`ttx shell --agent`), with
    /// TTX_TOKEN: that exact argv, one command at a time, recorded as the input that
    /// started it; 125 if refused, 127 if not found.
    Exec {
        /// Run it on a recorded pty even when stdout is not a terminal.
        #[arg(long, conflicts_with = "no_pty")]
        pty: bool,
        /// Run it on this process's own stdin, stdout and stderr even at a terminal.
        #[arg(long)]
        no_pty: bool,
        /// Execute it on this agent-owned session: its name, id or the start of its id.
        #[arg(long, value_name = "ID|NAME", conflicts_with_all = ["pty", "no_pty"])]
        session: Option<String>,
        /// With --session: how long to wait for the terminal to be free, in seconds (0: try
        /// once; the proxy waits 600 at most).
        #[arg(long, value_name = "SECS", requires = "session")]
        wait: Option<f64>,
        /// With --session: set a variable for the command; the last value of a name wins.
        #[arg(long, value_name = "NAME=value", requires = "session")]
        env: Vec<String>,
        /// One JSON object with the exit and, run here, the output (on pipes, never a pty).
        #[arg(short, long, conflicts_with = "pty")]
        json: bool,
        /// The command and its arguments.
        // As `shell`'s: an unknown option is refused; `--` passes one through.
        #[arg(required = true, trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Open a terminal nothing records (needs the daemon).
    Private {
        /// The command to run instead of your shell.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// The terminals the daemon sees right now.
    List {
        /// Each terminal's processes and recording id instead.
        #[arg(long)]
        tree: bool,
        /// One JSON object, processes included, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
    },
    /// Attach to a running `ttx shell` session, or watch one of your recordings as it runs.
    ///
    /// A detachable session (by name or id) is typed into, one writer at a time:
    /// attaching takes the keys over, and Ctrl-] d detaches. Any other session or
    /// recording is watched only, with --view.
    Attach {
        /// Follow the observed recording of a terminal rather than an owned one.
        #[arg(long)]
        observed: bool,
        /// Only watch the session; accepts an issuer (TTX_ISSUER_FILE or TTX_ISSUER).
        #[arg(long, conflicts_with = "observed")]
        view: bool,
        /// The session's name, id or the start or end of its id (6 hex digits at least), or a
        /// recording id.
        #[arg(value_name = "ID|NAME")]
        recording: String,
    },
    /// Whether ttxd is up and capturing, and whether this terminal is recorded.
    Status {
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
        /// Add the store's usage, which is root's: asks sudo for it.
        #[arg(long)]
        storage: bool,
    },
    /// Type a line (or --raw keys) into a session: yours on sudo's prompt, or with a token or an
    /// issuer; as root, --keys into a terminal.
    Send(client::SendArgs),
    /// Search rendered text across every indexed terminal.
    Search(ingest::SearchArgs),
    /// Browse authorized session history in the terminal.
    Browse,
    /// Play a recording in this terminal at its own pace.
    Replay(replay::ReplayArgs),
    /// Short-lived access to one session: issue, list, revoke, lock (an issuer mints its own).
    #[command(arg_required_else_help = true)]
    Token {
        /// The token command.
        #[command(subcommand)]
        command: Token,
    },
    /// Ask for a token on a session and wait, or decide what waits: for a program with no
    /// person at it.
    #[command(arg_required_else_help = true)]
    Access {
        /// The access command.
        #[command(subcommand)]
        command: crate::access::Access,
    },
    /// Issuers: a named holder of standing access that mints its own short-lived tokens, never
    /// wider than what you gave it.
    #[command(name = "issuer", arg_required_else_help = true)]
    Key {
        /// The issuer command.
        #[command(subcommand)]
        command: key::Key,
    },
    /// Change what is captured: stop, pause and resume a terminal, the level, mutes.
    #[command(arg_required_else_help = true)]
    Capture {
        /// The capture command.
        #[command(subcommand)]
        command: Capture,
    },
    /// Root's rules: what is recorded of a program, restricted.
    #[command(arg_required_else_help = true)]
    Rule {
        /// The rule command.
        #[command(subcommand)]
        command: Rule,
    },
    /// The store: its storage, exports, deletion and labels.
    #[command(arg_required_else_help = true)]
    Store {
        /// The store command.
        #[command(subcommand)]
        command: Store,
    },
    /// The local search index: build it, list and correct derived commands.
    #[command(arg_required_else_help = true)]
    Index {
        /// The index command.
        #[command(subcommand)]
        command: Index,
    },
    /// The loopback operator dashboard and its sign-ins.
    #[command(arg_required_else_help = true)]
    Dashboard {
        /// The dashboard command.
        #[command(subcommand)]
        command: Dashboard,
    },
    /// Read segment files directly.
    #[command(arg_required_else_help = true)]
    Debug {
        /// The debug command.
        #[command(subcommand)]
        command: Debug,
    },
    /// A detachable session's proxy, started by `ttx shell`.
    #[command(name = "__session", hide = true, disable_help_flag = true)]
    SessionProxy(Raw),
    /// The first process of a private terminal: untrack it, then run the shell.
    #[command(name = "__private", hide = true, disable_help_flag = true)]
    PrivateChild(Raw),
    /// The daemon store's indexer, run by ttxd.
    #[command(name = "__indexd", hide = true, disable_help_flag = true)]
    Indexd(Raw),
    /// The daemon's search child, in its sandbox.
    #[command(name = "__search", hide = true, disable_help_flag = true)]
    SearchChild(Raw),
    /// The daemon's command-change child, in its sandbox.
    #[command(name = "__watch-commands", hide = true, disable_help_flag = true)]
    WatchChild(Raw),
    /// The daemon's command-listing child, in its sandbox.
    #[command(name = "__commands", hide = true, disable_help_flag = true)]
    CommandsChild(Raw),
    /// The daemon's export child, in its sandbox.
    #[command(name = "__export", hide = true, disable_help_flag = true)]
    ExportChild(Raw),
    /// The daemon's command-export child, in its sandbox.
    #[command(name = "__export-command", hide = true, disable_help_flag = true)]
    ExportCommandChild(Raw),
    /// Root's end of a connection a user's ttx makes through sudo.
    #[command(name = "__root-relay", hide = true, disable_help_flag = true)]
    RootRelay(Raw),
}

impl Command {
    /// Whether this command was asked for the `--json` contract (docs/api.md): a failure is
    /// then also printed as `ttx.error/1`.
    pub fn json(&self) -> bool {
        match self {
            Command::List { json, .. }
            | Command::Status { json, .. }
            | Command::Exec { json, .. }
            | Command::Shell {
                session: Some(Session::List { json, .. }),
                ..
            }
            | Command::Store {
                command: Store::Status { json },
            }
            | Command::Token {
                command: Token::List { json } | Token::Show { json, .. },
            }
            | Command::Key {
                command: key::Key::List { json } | key::Key::Show { json, .. },
            }
            | Command::Access {
                command: crate::access::Access::Requests { json },
            } => *json,
            Command::Send(args) => args.json,
            Command::Search(args) => !args.pretty,
            _ => false,
        }
    }

    /// Whether this command's daemon connection must be root's: anyone else would
    /// just be refused, so `main` has it made through `sudo ttx __root-relay`
    /// while the rest of the command runs as the user. A command whose answer
    /// differs for root (a user's own recordings, terminals, index or tokens) is
    /// run as typed; so are the dashboard's server and its files on disk, which
    /// are root's work as a whole, not one connection.
    pub fn needs_root(&self) -> bool {
        match self {
            Command::Store {
                command: Store::Status { .. } | Store::RebuildIndex,
            } => true,
            // A line or raw keys go through the session's own rules, with the holder's
            // token or key, or typed by its owner.
            Command::Send(args) => args.keys || args.wrap,
            Command::Attach { observed, .. } => *observed,
            Command::Status { storage, .. } => *storage,
            // Showing the level is anyone's; setting it is root's.
            Command::Capture {
                command: Capture::Level { level, input },
            } => level.is_some() || input.is_some(),
            // A program is muted for every user; a process, by its owner.
            Command::Capture {
                command: Capture::Mute(mute),
            } => mute.program.is_some() && !mute.list,
            // `dashboard code` mints through sudo itself, then opens the user's
            // browser; any user may look a terminal up for `--control`.
            _ => false,
        }
    }
}

/// An internal command's arguments, passed on exactly as given.
#[derive(Args, Debug)]
pub struct Raw {
    /// The arguments, unparsed.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// The commands on running shells, yours (root: everyone's).
#[derive(Subcommand, Debug)]
pub enum Session {
    /// The running managed shells and agent terminals.
    List {
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
        /// Only the sessions in this group.
        #[arg(long, value_name = "GROUP", value_parser = group)]
        group: Option<String>,
    },
    /// End running shells as closing their terminals would, and say how each exited.
    Stop {
        /// The session's name, id or the start of its id; `@GROUP` for every session in a
        /// group, listed and asked first.
        #[arg(value_name = "ID|NAME|@GROUP", required_unless_present = "group")]
        target: Option<String>,
        /// Every session in this group, as `@GROUP`.
        #[arg(long, value_name = "GROUP", value_parser = group, conflicts_with = "target")]
        group: Option<String>,
        /// Stop a group's sessions without asking.
        #[arg(short, long)]
        yes: bool,
        /// Kill it if it is still running 5 s after the hangup.
        #[arg(long)]
        force: bool,
        /// With --force: kill it at once.
        #[arg(long, requires = "force")]
        now: bool,
    },
    /// Session groups, for issuers.
    #[command(subcommand)]
    Group(Group),
}

/// The session group commands.
#[derive(Subcommand, Debug)]
pub enum Group {
    /// Have a running session of yours join a group; sudo asks that it is you.
    Add {
        /// The session's name or id.
        #[arg(value_name = "ID|NAME")]
        session: String,
        /// The group.
        #[arg(value_parser = group)]
        group: String,
    },
}

/// A session group's name.
fn group(text: &str) -> Result<String, String> {
    if ttx_api::group_name(text) {
        Ok(text.to_owned())
    } else {
        Err("a group is 1 to 32 of a-z 0-9 . _ -".into())
    }
}

/// The token commands.
#[derive(Subcommand, Debug)]
pub enum Token {
    /// Issue a token from your keyboard; prints the secret an agent sets as TTX_TOKEN.
    Issue(grant::IssueArgs),
    /// The tokens issued, with their state.
    List {
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
    },
    /// One token's details.
    Show {
        /// The token's id, or its holder's name (the principal, or its part after the `/`).
        #[arg(value_name = "ID|NAME")]
        target: String,
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
    },
    /// Revoke a token.
    Revoke {
        /// The token id.
        id: String,
    },
    /// With TTX_TOKEN set: take or renew the lock on the token's terminal.
    Lock {
        /// How long the lock lasts: 90s, 10m, 1h, or seconds.
        #[arg(long, default_value = "10m", value_parser = grant::ttl)]
        ttl: u32,
    },
    /// Release TTX_TOKEN's lock, or preempt one.
    Unlock {
        /// Preempt whatever lock this proxy's terminal has, as its owner or root.
        #[arg(long, value_name = "PID", conflicts_with = "below")]
        proxy: Option<u32>,
        /// Preempt a lock held by a token narrowed from TTX_TOKEN.
        #[arg(long)]
        below: bool,
    },
}

/// The capture commands.
#[derive(Subcommand, Debug)]
pub enum Capture {
    /// Resume capturing a terminal (your own by default).
    Track(client::TrackArgs),
    /// Stop capturing a terminal (your own by default).
    Untrack(client::TrackArgs),
    /// Stop recording for a while: a pause, not an untrack.
    Pause(client::PauseArgs),
    /// End a pause.
    Resume(client::TrackArgs),
    /// Show or set what is recorded, and whether terminals may be typed into.
    Level {
        /// What to record.
        #[arg(value_parser = ["pipes", "ptys", "shells"])]
        level: Option<String>,
        /// Whether terminals that are not a ttx shell may be typed into.
        #[arg(long, value_parser = PossibleValuesParser::new(["on", "off"]).map(|v| v == "on"))]
        input: Option<bool>,
    },
    /// Stop recording what a launcher starts without a terminal.
    Mute(client::MuteArgs),
    /// Show the daemon's capture-health notices on the desktop.
    Notify,
}

/// The rule commands.
#[derive(Subcommand, Debug)]
pub enum Rule {
    /// The rules in force, from the daemon's configuration file, and the paths of them that
    /// match no program file now. They hold every user alike; root changes them in
    /// /etc/ttx/ttxd.toml, and the daemon reads them when it starts.
    List,
}

/// The store commands.
#[derive(Subcommand, Debug)]
pub enum Store {
    /// Effective retention targets and the daemon's last storage sample.
    Status {
        /// One JSON object, for scripts (docs/api.md).
        #[arg(short, long)]
        json: bool,
    },
    /// A recording as an asciicast v2, to stdout.
    Export(export::ExportArgs),
    /// List, or with --yes delete, whole recordings last written more than an age ago; with
    /// command filters, only those that hold commands, every one passing them.
    Prune(client::PruneArgs),
    /// Preview lossless compression and sharing of finished command output.
    Compact {
        /// Apply changes one pack at a time. Interrupt to stop after the current pack.
        #[arg(long)]
        yes: bool,
        /// One owner's numeric UID. Defaults to yours. Only root can select another.
        #[arg(long)]
        uid: Option<u32>,
        /// Expand compacted packs to version 1 before downgrading.
        #[arg(long)]
        restore: bool,
    },
    /// Delete a whole owned recording, tombstoned.
    Delete {
        /// The recording id (`ttx list --tree` shows them).
        id: String,
    },
    /// Remove the search index and build it again from the recordings, for an index the
    /// recorder reports as damaged. The recorder restarts. Asks first; root's.
    RebuildIndex,
    /// Remove what one command of a run wrote, and nothing else of it. Not undone.
    Remove {
        /// The run: runs/<uid>/<id>.
        recording: String,
        /// The command, by id (`ttx index commands --store --recording` shows them).
        #[arg(long, value_name = "ID")]
        command: String,
    },
    /// Mark a recording, or one of its commands, to keep or to remove; `clear` takes the
    /// mark away. A mark is a note: nothing is removed, hidden or kept by it yet.
    Mark {
        /// The recording.
        recording: String,
        /// keep, remove or clear.
        #[arg(value_parser = ["keep", "remove", "clear"])]
        verb: String,
        /// How much of it: output, input (and what was typed), command (and its command
        /// line, directory and environment) or all. Default: output to remove, all to keep.
        #[arg(long, value_parser = ["output", "input", "command", "all"])]
        level: Option<String>,
        /// One command of the recording, by id, instead of the whole of it.
        #[arg(long, value_name = "ID")]
        command: Option<String>,
    },
    /// The marks on your recordings and their commands (root's: all).
    Marks,
    /// Name a recording, or with no text take its name away.
    Label {
        /// The recording, or `.` for the ttx shell this is typed in.
        recording: String,
        /// The label; none removes it.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        text: Vec<String>,
    },
}

/// The index commands.
#[derive(Subcommand, Debug)]
pub enum Index {
    /// Render terminals' output into the search index.
    Build(ingest::BuildArgs),
    /// The latest derived commands, with ids.
    Commands(ingest::CommandsArgs),
    /// The latest returns, with ids.
    Submissions {
        /// The index (default: $XDG_STATE_HOME/ttx/index.sqlite).
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
    },
    /// Correct a derived command, or withdraw a correction; re-index to apply.
    Assert {
        /// The index (default: $XDG_STATE_HOME/ttx/index.sqlite).
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
        /// reject or merge a command, split a submission, or retract an assertion.
        #[arg(value_parser = ["reject", "merge", "split", "retract"])]
        verb: String,
        /// The command, submission or assertion id.
        id: String,
        /// Why.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        reason: Vec<String>,
    },
    /// Every correction made, with ids.
    Assertions {
        /// The index (default: $XDG_STATE_HOME/ttx/index.sqlite).
        #[arg(long, value_name = "PATH")]
        db: Option<PathBuf>,
    },
    /// Have the store's indexer list a recording's files again and index what it had
    /// missed: yours on sudo's prompt, or as root; --all is root's.
    Recheck {
        /// The recording, by its key as `ttx search --store` prints it.
        #[arg(
            required_unless_present = "all",
            conflicts_with = "all",
            value_parser = clap::builder::NonEmptyStringValueParser::new()
        )]
        recording: Option<String>,
        /// Root: every recording in the store, in one slow pass.
        #[arg(long)]
        all: bool,
    },
    /// Follow command history changes as newline-delimited JSON.
    Watch {
        /// Only this recording's commands.
        #[arg(long, value_name = "KEY")]
        recording: Option<String>,
        /// Resume after this cursor.
        #[arg(long, value_name = "CURSOR")]
        after: Option<String>,
    },
}

/// The dashboard commands.
#[derive(Subcommand, Debug)]
pub enum Dashboard {
    /// Root: serve the dashboard on loopback.
    Serve(dashboard::ServeArgs),
    /// Root: print a one-time code that signs a browser in.
    Code(dashboard::CodeArgs),
    /// Sessions and security keys kept on disk.
    #[command(flatten)]
    Kept(dashboard::Kept),
}

/// The debug commands.
#[derive(Subcommand, Debug)]
pub enum Debug {
    /// One line per frame.
    Dump {
        /// Segment files, read in the order given.
        #[arg(required = true)]
        segments: Vec<PathBuf>,
    },
    /// The output bytes, raw, to stdout.
    Cat {
        /// Start at this frame's byte offset (a search hit's); one segment only.
        #[arg(long, value_name = "OFFSET")]
        from: Option<u64>,
        /// Segment files, read in the order given.
        #[arg(required = true)]
        segments: Vec<PathBuf>,
    },
    /// Write every sealed segment and `ends` file under a store back as it was before
    /// `retention.compress`: the way back to a ttxd that reads no sealed segment. Only
    /// with ttxd stopped.
    Unseal {
        /// The store, or any directory of segments.
        store: PathBuf,
    },
}

#[cfg(test)]
mod tests {
    use std::iter;

    use clap::CommandFactory;

    use super::*;

    /// Parse a command line.
    fn parse(line: &[&str]) -> Cli {
        let args = iter::once("ttx").chain(line.iter().copied());
        Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{line:?}: {e}"))
    }

    /// The help a command line prints, or why it printed none.
    fn help(line: &[&str]) -> String {
        let mut args: Vec<std::ffi::OsString> = iter::once("ttx")
            .chain(line.iter().copied())
            .map(Into::into)
            .collect();
        let cmd = Cli::grouped();
        help_word(&cmd, &mut args);
        match cmd.try_get_matches_from(args) {
            Err(e) if e.kind() == clap::error::ErrorKind::DisplayHelp => e.render().to_string(),
            other => panic!("{line:?} printed no help: {other:?}"),
        }
    }

    #[test]
    fn only_a_promised_command_s_own_option_asks_for_json() {
        let asks = |line: &[&str]| {
            let args: Vec<std::ffi::OsString> = iter::once("ttx")
                .chain(line.iter().copied())
                .map(Into::into)
                .collect();
            asks_json(&Cli::grouped(), &args)
        };
        for line in [
            &["list", "-j"][..],
            &["list", "-jt"],
            &["status", "-js"],
            &["exec", "--session", "s", "-j", "make"],
            &["exec", "--env", "A=1", "--json", "true"],
            &["token", "show", "-j"],
            &["token", "show", "x", "--json", "--bogus"],
            &["send", "--line", "-j", "s", "x"],
            &["search", "x"],
        ] {
            assert!(asks(line), "{line:?}");
        }
        for line in [
            &["exec", "make", "-j", "4"][..],
            &["send", "pts1", "-j", "x"],
            &["send", "--line", "s", "--", "-j"],
            &["replay", "-j"],
            &["shell", "-j"],
            &["search", "--pretty", "x"],
            &["search", "x", "--pretty"],
        ] {
            assert!(!asks(line), "{line:?}");
        }
        // Each promised path names a command that takes --json.
        for path in PROMISED {
            let mut at = Cli::grouped();
            for word in path.split(' ') {
                at = at.find_subcommand(word).expect(path).clone();
            }
            assert!(at.get_arguments().any(|a| a.get_id() == "json"), "{path}");
            // And `Command::json` knows it for one.
            let rest: &[&str] = match path {
                "search" => &["x"],
                "send" => &["pts1", "x"],
                "exec" => &["true"],
                "token show" | "issuer show" => &["x"],
                _ => &[],
            };
            let line = iter::once("ttx")
                .chain(path.split(' '))
                .chain(["--json"])
                .chain(rest.iter().copied());
            let cli = Cli::try_parse_from(line).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert!(cli.command.json(), "{path}");
        }
    }

    #[test]
    fn every_way_of_asking_for_help_prints_the_same() {
        fn walk(cmd: &clap::Command, path: &mut Vec<String>) {
            let words: Vec<&str> = path.iter().map(String::as_str).collect();
            let long = help(&[&words[..], &["--help"]].concat());
            assert_eq!(help(&[&words[..], &["-h"]].concat()), long, "{words:?} -h");
            assert_eq!(
                help(&[&words[..], &["help"]].concat()),
                long,
                "{words:?} help"
            );
            for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
                path.push(sub.get_name().to_owned());
                walk(sub, path);
                path.pop();
            }
        }
        walk(&Cli::grouped(), &mut Vec::new());
        // Only a command's own words before `help`: a query, a value, or after `--`, it is not.
        for line in [
            &["shell", "--", "help"][..],
            &["exec", "ls", "help"],
            &["shell", "--name", "help"],
            &["shell", "--fixed", "help"],
            &["shell", "--detach", "help"],
            &["shell", "-d", "help"],
            &["exec", "--pty", "help"],
            &["exec", "--no-pty", "help"],
        ] {
            let mut args: Vec<std::ffi::OsString> = iter::once("ttx")
                .chain(line.iter().copied())
                .map(Into::into)
                .collect();
            help_word(&Cli::grouped(), &mut args);
            assert_eq!(args.last().unwrap(), "help", "{line:?}");
        }
        // `--agent` makes `shell` another command: `help` after it asks for help.
        assert_eq!(
            help(&["shell", "--agent", "help"]),
            help(&["shell", "--agent", "--help"])
        );
        // A child's arguments are data, `--help` among them.
        let relay = Cli::grouped().try_get_matches_from(["ttx", "__root-relay", "--help"]);
        assert!(relay.is_ok(), "{relay:?}");
    }

    #[test]
    fn the_command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn a_grouped_command_parses() {
        let cli = parse(&["capture", "pause", "--for", "10m", "pts3", "lunch"]);
        let Command::Capture {
            command: Capture::Pause(args),
        } = cli.command
        else {
            panic!("capture pause parsed as {cli:?}");
        };
        assert_eq!(args.for_secs, Some(600));
        assert_eq!(args.words, ["pts3", "lunch"]);
    }

    #[test]
    fn an_old_form_is_refused() {
        for line in [
            &["storage"][..],
            &["untrack", "pts1"],
            &["grant", "--bits", "w", "agent-1"],
            &["grant", "issue", "agent-1"],
            &["agent", "shell", "--grant", "a"],
            &["index", "/a"],
            &["dashboard", "--port", "1"],
            &["run", "abc", "--", "true"],
            &["submit", "abc", "ls"],
            &["notify"],
            &["shell", "--grant", "a", "--agent"],
            // The `agent` group: `shell --agent`, `exec --session`, `send [--line|--raw]`
            // and `attach --view` took its place.
            &["agent", "shell"],
            &["agent", "run", "abc", "--", "true"],
            &["agent", "submit", "abc", "ls"],
            &["agent", "watch", "abc"],
            &["tree"],
            // `ttx issuer` took its place: a key is a security key.
            &["key", "list"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn a_bare_group_shows_its_help() {
        for group in ["token", "capture", "store", "index", "dashboard", "debug"] {
            let error = Cli::try_parse_from(["ttx", group]).expect_err("help, not a command");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand,
                "{group}"
            );
        }
    }

    #[test]
    fn rebuilding_the_index_is_asked_over_roots_connection() {
        let cli = parse(&["store", "rebuild-index"]);
        assert!(matches!(
            cli.command,
            Command::Store {
                command: Store::RebuildIndex
            }
        ));
        assert!(cli.command.needs_root());
    }

    #[test]
    fn compact_defaults_to_an_owner_preview() {
        assert!(matches!(
            parse(&["store", "compact"]).command,
            Command::Store {
                command: Store::Compact {
                    yes: false,
                    restore: false,
                    uid: None
                }
            }
        ));
        assert!(matches!(
            parse(&["store", "compact", "--uid", "1024", "--restore", "--yes"]).command,
            Command::Store {
                command: Store::Compact {
                    yes: true,
                    restore: true,
                    uid: Some(1024)
                }
            }
        ));
    }

    #[test]
    fn prune_takes_an_age_and_kinds() {
        let cli = parse(&["store", "prune", "--older-than", "1h", "--kind", "pipes"]);
        assert!(
            matches!(&cli.command, Command::Store { command: Store::Prune(a) }
                if a.filters.older_than == Some(3600) && a.filters.kind == ["pipes"] && !a.yes),
            "{cli:?}"
        );
        let cli = parse(&[
            "store",
            "prune",
            "--older-than",
            "2d",
            "--smaller-than",
            "4K",
            "--command",
            "ls*",
            "--command",
            "cd *",
            "--exit",
            "-1",
            "--since",
            "7d",
            "--no-commands",
        ]);
        assert!(
            matches!(&cli.command, Command::Store { command: Store::Prune(a) }
                if a.filters.smaller_than == Some(4096) && a.filters.command == ["ls*", "cd *"]
                    && a.filters.exit == Some(-1) && a.filters.since.is_some() && a.no_commands),
            "{cli:?}"
        );
        for line in [
            &["store", "prune"][..],
            &["store", "prune", "--kind", "pipes"],
            &[
                "store",
                "prune",
                "--older-than",
                "1h",
                "--only-commands",
                "ls*",
            ],
            &[
                "store",
                "prune",
                "--older-than",
                "1h",
                "--smaller-than",
                "0",
            ],
            &["store", "prune", "--older-than", "0"],
            &["store", "prune", "--older-than", "1h", "--kind", "files"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn keys_and_session_groups_parse_and_bad_group_names_do_not() {
        let cli = parse(&[
            "issuer",
            "create",
            "ci",
            "--session",
            "build:rx",
            "--group",
            "prod",
            "--follow",
            "--expires",
            "30d",
            "--holder-uid",
            "998",
            "--may-request",
        ]);
        let Command::Key {
            command: key::Key::Create(a),
        } = cli.command
        else {
            panic!("{cli:?}");
        };
        assert_eq!(
            (
                a.name.as_str(),
                a.scope.session.as_slice(),
                a.scope.group.as_slice()
            ),
            ("ci", &["build:rx".to_owned()][..], &["prod".to_owned()][..])
        );
        assert!(a.follow && a.may_request);
        assert_eq!(
            (
                a.expires,
                a.holder_uid,
                a.bits.as_deref(),
                a.allow.as_deref()
            ),
            (30 * 86_400, Some(998), None, None),
            "nothing named: caps::named applies the key default, rx, when sent"
        );
        let cli = parse(&[
            "issuer",
            "request",
            "--session",
            "abc",
            "--bits",
            "x",
            "deploy",
            "v2",
        ]);
        assert!(
            matches!(&cli.command, Command::Key { command: key::Key::Request { reason, .. } } if reason == &["deploy", "v2"]),
            "{cli:?}"
        );
        let cli = parse(&[
            "issuer",
            "extend",
            "ci",
            "--expires",
            "30d",
            "--uid",
            "1000",
        ]);
        assert!(
            matches!(&cli.command, Command::Key { command: key::Key::Extend { name, expires, uid: Some(1000), later_only: false } } if name == "ci" && *expires == 30 * 86_400),
            "{cli:?}"
        );
        let cli = parse(&["issuer", "extend", "ci", "--expires", "1d", "--later-only"]);
        assert!(
            matches!(
                &cli.command,
                Command::Key {
                    command: key::Key::Extend {
                        later_only: true,
                        ..
                    }
                }
            ),
            "{cli:?}"
        );
        let cli = parse(&["issuer", "add", "ci", "--session", "build"]);
        assert!(
            matches!(
                &cli.command,
                Command::Key {
                    command: key::Key::Add {
                        bits: None,
                        allow: None,
                        ..
                    }
                }
            ),
            "nothing named: the key's own: {cli:?}"
        );
        // A key gives l by name, as `ttx attach --view` needs.
        let cli = parse(&["issuer", "create", "ci", "--session", "b", "--bits", "xl"]);
        assert!(
            matches!(&cli.command, Command::Key { command: key::Key::Create(a) } if a.bits.as_deref() == Some("lx")),
            "{cli:?}"
        );
        for line in [
            &["issuer", "add", "ci", "--bits", "l"][..],
            &[
                "issuer",
                "request",
                "--session",
                "s",
                "--bits",
                "l",
                "watch",
            ],
        ] {
            let cli = parse(line);
            let bits = match &cli.command {
                Command::Key {
                    command: key::Key::Add { bits, .. } | key::Key::Request { bits, .. },
                } => bits.as_deref(),
                _ => None,
            };
            assert_eq!(bits, Some("l"), "{line:?}");
        }
        for line in [
            &["issuer", "add", "ci", "--bits", "w"][..],
            &["issuer", "create", "ci", "--session", "b", "--bits", "rw"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(
                Cli::try_parse_from(args).is_err(),
                "a key never gives w: {line:?}"
            );
        }
        for sub in ["create", "add", "request"] {
            let shown = help(&["issuer", sub, "--help"]);
            assert!(
                shown.contains("l  live observation") && !shown.contains("--allow"),
                "{sub}: {shown}"
            );
        }
        let cli = parse(&["shell", "--group", "prod", "--group", "ci.1", "--", "make"]);
        assert!(
            matches!(&cli.command, Command::Shell { group, command, .. } if group == &["prod", "ci.1"] && command == &["make"]),
            "{cli:?}"
        );
        let cli = parse(&["shell", "group", "add", "build", "prod"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: Some(Session::Group(Group::Add { session, group })), .. } if session == "build" && group == "prod"),
            "{cli:?}"
        );
        for line in [
            &["shell", "--group", "Prod"][..],
            &["shell", "--group", ""],
            &["shell", "--group", "a,b"],
            &["issuer", "create", "ci", "--expires", "0"],
            &["issuer", "extend", "ci"],
            &["issuer", "extend", "ci", "--expires", "0"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn agent_forms_and_notify_parse_where_they_live() {
        let cli = parse(&["shell", "--agent", "--token", "ci", "--group", "prod"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: None, agent: true, token: Some(t), group, command, .. }
                if t == "ci" && group == &["prod"] && command.is_empty()),
            "{cli:?}"
        );
        let cli = parse(&["shell", "--agent"]);
        assert!(
            matches!(
                &cli.command,
                Command::Shell {
                    agent: true,
                    token: None,
                    ..
                }
            ),
            "{cli:?}"
        );
        let cli = parse(&[
            "exec",
            "--session",
            "abc",
            "--wait",
            "2",
            "--env",
            "A=1",
            "--",
            "ls",
            "-l",
        ]);
        assert!(
            matches!(&cli.command, Command::Exec { session: Some(s), wait: Some(w), env, command, pty: false, no_pty: false, json: false }
                if s == "abc" && *w == 2.0 && env == &["A=1"] && command == &["ls", "-l"]),
            "{cli:?}"
        );
        let cli = parse(&["exec", "--session", "abc", "--", "--odd"]);
        assert!(
            matches!(&cli.command, Command::Exec { session: Some(_), command, .. } if command == &["--odd"]),
            "{cli:?}"
        );
        let cli = parse(&["exec", "ls"]);
        assert!(
            matches!(&cli.command, Command::Exec { session: None, wait: None, env, .. } if env.is_empty()),
            "{cli:?}"
        );
        let cli = parse(&["send", "--raw", "abc", "q\\r"]);
        assert!(
            matches!(&cli.command, Command::Send(a) if a.raw && !a.line && a.words == ["abc", "q\\r"]),
            "{cli:?}"
        );
        for line in [
            &["shell", "--token", "a"][..],
            &["shell", "--agent", "--fixed"],
            &["shell", "--agent", "-d"],
            &["shell", "--agent", "--name", "x"],
            &["shell", "--token", "a", "--", "true"],
            &["shell", "--token", "a", "list"],
            &["shell", "--agent", "--", "sh"],
            &["shell", "--agent", "sh"],
            &["exec", "--session", "abc", "--pty", "--", "true"],
            &["exec", "--session", "abc", "--no-pty", "--", "true"],
            &["exec", "--wait", "1", "true"],
            &["exec", "--env", "A=1", "true"],
            &["exec", "--session", "abc"],
            &["send", "--raw", "--line", "abc", "q"],
            &["send", "--raw", "--wrap", "abc"],
            &["send", "--raw", "--keys", "abc", "q"],
            &["send", "--line", "--keys", "pts1", "q"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
        let cli = parse(&["capture", "notify"]);
        assert!(
            matches!(
                &cli.command,
                Command::Capture {
                    command: Capture::Notify
                }
            ),
            "{cli:?}"
        );
        let cli = parse(&["store", "status", "-j"]);
        assert!(
            matches!(
                &cli.command,
                Command::Store {
                    command: Store::Status { json: true }
                }
            ),
            "{cli:?}"
        );
    }

    #[test]
    fn list_takes_tree_and_status_takes_json_and_storage() {
        let cli = parse(&["list", "--tree"]);
        assert!(
            matches!(cli.command, Command::List { tree: true, .. }),
            "{cli:?}"
        );
        let cli = parse(&["status", "-j", "--storage"]);
        assert!(
            matches!(
                cli.command,
                Command::Status {
                    json: true,
                    storage: true
                }
            ),
            "{cli:?}"
        );
    }

    #[test]
    fn a_token_is_issued_for_a_session_by_name_or_a_proxy_but_not_both() {
        let cli = parse(&["token", "issue", "--session", "build", "ci"]);
        assert!(
            matches!(&cli.command, Command::Token { command: Token::Issue(a) } if a.session.as_deref() == Some("build") && a.proxy == 0 && a.name == "ci"),
            "{cli:?}"
        );
        for line in [
            &["token", "issue", "--session", "build", "--proxy", "1", "ci"][..],
            &["token", "issue", "--session", "build", "--from-env", "ci"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn bits_are_letters_and_the_hidden_words_parse_alike() {
        let issued = |line: &[&str]| match parse(line).command {
            Command::Token {
                command: Token::Issue(a),
            } => (a.bits, a.allow),
            c => panic!("{c:?}"),
        };
        assert_eq!(
            issued(&["token", "issue", "--bits", "xr", "ci"]),
            (Some("rx".into()), None)
        );
        assert_eq!(
            issued(&["token", "issue", "--bits", "lw", "ci"]),
            (Some("lw".into()), None)
        );
        assert_eq!(
            issued(&["token", "issue", "--allow", "read:live,input", "ci"]),
            (None, Some("lw".into()))
        );
        assert_eq!(
            issued(&["token", "issue", "--allow", "x", "ci"]),
            (None, Some("x".into()))
        );
        assert_eq!(issued(&["token", "issue", "ci"]), (None, None));
        for line in [
            &["token", "issue", "--allow", "run", "--bits", "x", "ci"][..],
            &["token", "issue", "--bits", "rq", "ci"],
            &["token", "issue", "--bits", "", "ci"],
            &["token", "issue", "--bits", "read:since-issue", "ci"],
            &["issuer", "request", "--session", "abc", "deploy"],
            &[
                "issuer",
                "create",
                "ci",
                "--session",
                "b",
                "--allow",
                "run",
                "--bits",
                "x",
            ],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
        let shown = help(&["token", "issue", "--help"]);
        assert!(
            shown.contains("--bits")
                && !shown.contains("--allow")
                && shown.contains("w  write: raw keystrokes")
                && shown.contains("w does not include x"),
            "{shown}"
        );
    }

    #[test]
    fn a_token_may_be_named_after_a_subcommand() {
        let cli = parse(&["token", "issue", "list"]);
        assert!(
            matches!(&cli.command, Command::Token { command: Token::Issue(a) } if a.name == "list"),
            "{cli:?}"
        );
    }

    #[test]
    fn trailing_commands_pass_through_verbatim() {
        let cli = parse(&["shell", "--", "sh", "-c", "exit 3", "--", "--help"]);
        assert!(
            matches!(&cli.command, Command::Shell { command, .. } if command == &["sh", "-c", "exit 3", "--", "--help"]),
            "{cli:?}"
        );
        let cli = parse(&["shell", "vim", "-u", "NONE", "--agent"]);
        assert!(
            matches!(&cli.command, Command::Shell { command, .. } if command == &["vim", "-u", "NONE", "--agent"]),
            "{cli:?}"
        );
        let cli = parse(&["shell", "--", "--odd", "-x"]);
        assert!(
            matches!(&cli.command, Command::Shell { command, .. } if command == &["--odd", "-x"]),
            "{cli:?}"
        );
    }

    #[test]
    fn shell_list_and_stop_are_ttxs_unless_after_a_separator_or_an_option() {
        let cli = parse(&["shell", "list", "--json"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: Some(Session::List { json: true, group: None }), command, .. } if command.is_empty()),
            "{cli:?}"
        );
        let cli = parse(&["shell", "list", "--group", "ci"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: Some(Session::List { group: Some(g), .. }), .. } if g == "ci"),
            "{cli:?}"
        );
        let cli = parse(&["shell", "stop", "--force", "--now", "build"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: Some(Session::Stop { target: Some(target), force: true, now: true, yes: false, group: None }), .. } if target == "build"),
            "{cli:?}"
        );
        let cli = parse(&["shell", "stop", "--group", "ci", "--yes"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: Some(Session::Stop { target: None, group: Some(g), yes: true, .. }), .. } if g == "ci"),
            "{cli:?}"
        );
        let cli = parse(&["shell", "stop", "@ci"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: Some(Session::Stop { target: Some(t), .. }), .. } if t == "@ci"),
            "{cli:?}"
        );
        for line in [
            &["shell", "--", "list"][..],
            &["shell", "--name", "x", "list"],
        ] {
            let cli = parse(line);
            assert!(
                matches!(&cli.command, Command::Shell { session: None, command, .. } if command == &["list"]),
                "{line:?}: {cli:?}"
            );
        }
        let cli = parse(&["shell", "help"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: None, command, .. } if command == &["help"]),
            "{cli:?}"
        );
        let cli = parse(&["shell", "--name", "release-night"]);
        assert!(
            matches!(&cli.command, Command::Shell { session: None, name: Some(n), command, .. } if n == "release-night" && command.is_empty()),
            "{cli:?}"
        );
        for line in [
            &["shell", "stop", "--now", "build"][..],
            &["shell", "stop"],
            &["shell", "stop", "build", "--group", "ci"],
            &["shell", "stop", "--group", "Bad"],
            &["shell", "list", "--group", "a,b"],
            &["shell", "--name", "two words"],
            &["shell", "--label", "x"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn exec_takes_a_mode_and_passes_its_command_through() {
        let cli = parse(&["exec", "--no-pty", "sh", "-c", "exit 3", "--pty"]);
        assert!(
            matches!(&cli.command, Command::Exec { pty: false, no_pty: true, session: None, command, .. }
                if command == &["sh", "-c", "exit 3", "--pty"]),
            "{cli:?}"
        );
        let cli = parse(&["exec", "--pty", "--", "--odd"]);
        assert!(
            matches!(&cli.command, Command::Exec { pty: true, no_pty: false, session: None, command, .. } if command == &["--odd"]),
            "{cli:?}"
        );
        for line in [
            &["exec"][..],
            &["exec", "--pty", "--no-pty", "true"],
            &["exec", "--odd"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn an_internal_command_keeps_its_arguments_raw() {
        let cli = parse(&["__search", "/data/index.sqlite", "--help", "-x"]);
        assert!(
            matches!(&cli.command, Command::SearchChild(Raw { args }) if args == &["/data/index.sqlite", "--help", "-x"]),
            "{cli:?}"
        );
    }

    #[test]
    fn search_takes_the_filters_prune_does() {
        let cli = parse(&[
            "search",
            "--store",
            "--kind",
            "shells",
            "--older-than",
            "1h",
            "--command",
            "cargo *",
            "--before",
            "1700000000",
            "--since",
            "2h",
            "word",
        ]);
        let Command::Search(a) = &cli.command else {
            panic!("{cli:?}");
        };
        let f = &a.filters;
        assert_eq!(
            (
                f.kind.as_slice(),
                f.older_than,
                f.command.as_slice(),
                f.before
            ),
            (
                &["shells".to_owned()][..],
                Some(3600),
                &["cargo *".to_owned()][..],
                Some(1_700_000_000)
            )
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs();
        assert!(
            f.since
                .is_some_and(|t| t <= now - 7200 && t + 60 > now - 7200),
            "{f:?}"
        );
        assert_eq!(a.query, ["word"]);
        for line in [
            &["search", "--store", "--since", "yesterday", "word"][..],
            &["search", "--store", "--kind", "files", "word"],
        ] {
            let args = iter::once("ttx").chain(line.iter().copied());
            assert!(Cli::try_parse_from(args).is_err(), "{line:?}");
        }
    }

    #[test]
    fn search_takes_its_options_after_the_words_too() {
        let cli = parse(&["search", "connection", "--store", "refused", "--exit", "2"]);
        let Command::Search(a) = &cli.command else {
            panic!("{cli:?}");
        };
        assert!(a.store);
        assert_eq!(a.filters.exit, Some(2));
        assert_eq!(a.query, ["connection", "refused"]);

        let cli = parse(&["search", "--store", "--", "--exit", "-x"]);
        let Command::Search(a) = &cli.command else {
            panic!("{cli:?}");
        };
        assert_eq!(a.query, ["--exit", "-x"]);
        // A misspelt option is refused, not searched for.
        assert!(Cli::try_parse_from(["ttx", "search", "word", "--exti", "2"]).is_err());
    }

    #[test]
    fn a_flag_is_not_a_database_path() {
        for line in [
            ["ttx", "search", "--db", "--exit", "0", "word"],
            [
                "ttx",
                "search",
                "--store",
                "--recording",
                "--pretty",
                "word",
            ],
        ] {
            assert!(Cli::try_parse_from(line).is_err(), "{line:?}");
        }
    }

    #[test]
    fn only_what_root_alone_may_do_connects_through_sudo() {
        let root = [
            &["send", "--keys", "pts1", "ls\\r"][..],
            &["send", "--wrap", "pts1"],
            &["store", "status"],
            &["store", "status", "--json"],
            &["attach", "--observed", "abc"],
            &["status", "--storage"],
            &["capture", "level", "pipes"],
            &["capture", "level", "--input", "on"],
            &["capture", "mute", "--program", "make"],
        ];
        for line in root {
            assert!(parse(line).command.needs_root(), "{line:?}");
        }
        let anyone = [
            &["list"][..],
            &["list", "--tree"],
            &["status"],
            &["status", "-j"],
            &["attach", "abc"],
            &["search", "--store", "word"],
            &["store", "prune", "--older-than", "1h"],
            &["store", "delete", "abc"],
            &["store", "label", ".", "name"],
            &["store", "mark", "abc", "remove", "--level", "command"],
            &["store", "mark", "abc", "keep", "--command", "def"],
            &["store", "mark", "abc", "clear"],
            &["store", "marks"],
            &["store", "remove", "runs/1000/abc", "--command", "def"],
            // Root sees and stops everyone's as typed; a user, their own.
            &["shell", "list"],
            &["shell", "stop", "--force", "build"],
            &["store", "export", "abc"],
            &["index", "commands", "--store"],
            &["capture", "level"],
            &["capture", "mute", "123"],
            &["capture", "mute", "--list", "--program", "make"],
            &["capture", "track"],
            &["capture", "untrack", "pts1"],
            &["capture", "pause"],
            &["capture", "resume"],
            &["capture", "notify"],
            &["shell", "--agent", "--token", "a"],
            &["exec", "--session", "abc", "--", "true"],
            &["send", "--raw", "abc", "q"],
            &["send", "--raw", "--wait", "1", "abc", "q"],
            &["send", "--line", "build", "make", "test"],
            &["send", "build", "make", "test"],
            &["attach", "--view", "build"],
            &["token", "unlock", "--proxy", "1"],
            // Mints through sudo, then opens the user's own browser.
            &["dashboard", "code", "--delete", "--control", "pts1"],
            &["debug", "cat", "a.seg"],
            // Root's as a whole: `sudo` them.
            &["dashboard", "serve"],
            &["dashboard", "sessions"],
            &["dashboard", "revoke", "all"],
            &["dashboard", "passkeys", "remove", "yubikey"],
        ];
        for line in anyone {
            assert!(!parse(line).command.needs_root(), "{line:?}");
        }
    }

    #[test]
    fn an_option_after_the_send_terminal_is_kept_for_the_refusal() {
        let cli = parse(&["send", "pts1", "--wait", "3", "x"]);
        assert!(
            matches!(&cli.command, Command::Send(a) if a.wait.is_none() && a.words == ["pts1", "--wait", "3", "x"]),
            "{cli:?}"
        );
        // --raw refuses it as --line does, before any credential or session is looked for.
        for words in [
            &["build", "--wait", "3", "x"][..],
            &["build", "--help"],
            &["build", "-h"],
            &["-x", "q"],
            &["build"],
            &["build", "--"],
        ] {
            let line = [&["ttx", "send", "--raw"][..], words].concat();
            let Command::Send(args) = Cli::try_parse_from(line).expect("parses").command else {
                panic!("not send");
            };
            let why = client::send(args).expect_err("refused").to_string();
            assert!(why.starts_with("usage: ttx send --raw"), "{words:?}: {why}");
        }
    }
    #[test]
    fn replay_takes_the_selectors_search_prints_and_its_pace() {
        let cli = parse(&[
            "replay",
            "owned/1000/r",
            "--segment",
            "a..b",
            "--from",
            "42",
            "--speed",
            "2.5",
            "--max-idle",
            "0.5",
        ]);
        let Command::Replay(a) = &cli.command else {
            panic!("{cli:?}");
        };
        assert_eq!(
            (
                a.recording.as_str(),
                a.segment.as_deref(),
                a.from,
                a.speed,
                a.max_idle
            ),
            ("owned/1000/r", Some("a..b"), Some(42), 2.5, 0.5)
        );
        let cli = parse(&["replay", "r"]);
        assert!(
            matches!(&cli.command, Command::Replay(a) if a.speed == 1.0 && a.max_idle == 2.0 && a.command.is_none()),
            "{cli:?}"
        );
        assert!(Cli::try_parse_from(["ttx", "replay", "r", "--from", "1"]).is_err());
        assert!(
            Cli::try_parse_from(["ttx", "replay", "r", "--command", "c", "--segment", "s"])
                .is_err()
        );
    }

    #[test]
    fn the_help_lists_every_command_under_exactly_one_heading() {
        let cmd = Cli::command();
        let mut listed: Vec<&str> = HEADINGS
            .iter()
            .flat_map(|(_, names)| names.iter().copied())
            .collect();
        listed.sort_unstable();
        let mut visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set())
            .map(clap::Command::get_name)
            .collect();
        visible.sort_unstable();
        assert_eq!(
            listed, visible,
            "a command missing from, or twice in, the headings"
        );
        // A brace in an about would be read as a template placeholder.
        assert!(
            cmd.get_subcommands()
                .all(|s| s.get_about().is_none_or(|a| !a.to_string().contains('{')))
        );
        let help = Cli::grouped().render_help().to_string();
        for (heading, names) in HEADINGS {
            assert!(help.contains(&format!("{heading}:")), "{help}");
            for name in names {
                assert!(help.contains(&format!("  {name} ")), "{name} in {help}");
            }
        }
    }
}
