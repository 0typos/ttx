//! The `ttx` command tree, parsed by clap: everyday commands at the top,
//! the rest in groups, and the daemon's internal children hidden.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{Args, Parser, Subcommand};

use crate::{client, dashboard, export, grant, ingest, submit};

/// Record terminals, and inspect, search and export what ttxd recorded.
#[derive(Parser, Debug)]
#[command(name = "ttx", arg_required_else_help = true)]
pub struct Cli {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Every top-level command.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a shell, or a command, in an owned, recorded terminal.
    Shell {
        /// An agent-owned terminal: no shell; `ttx run` executes exact argv on it.
        #[arg(long, conflicts_with_all = ["label", "command"])]
        agent: bool,
        /// With --agent: the grant the agent's terminal answers to.
        #[arg(long, requires = "agent", value_name = "NAME")]
        grant: Option<String>,
        /// Name the recording from the start.
        #[arg(long, value_name = "NAME")]
        label: Option<String>,
        /// The command to run instead of your shell.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Run one command in an owned terminal and leave with its exit code.
    Exec {
        /// The command and its arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Open a terminal nothing records (needs the daemon).
    Private {
        /// The command to run instead of your shell.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Execute an exact argv on an agent-owned terminal and leave with its exit code.
    Run(submit::RunArgs),
    /// The terminals the daemon sees right now.
    List,
    /// The same, with each terminal's processes and recording ids.
    Tree,
    /// Watch one of your recordings as it runs; nothing typed here reaches it.
    Attach {
        /// Follow the observed recording of a terminal rather than an owned one.
        #[arg(long)]
        observed: bool,
        /// The recording id.
        recording: String,
    },
    /// Root: have the daemon type keys into a running terminal.
    Send(client::SendArgs),
    /// Type a line into an owned terminal when its prompt is clear.
    Submit(submit::SubmitArgs),
    /// Search rendered text across every indexed terminal.
    Search(ingest::SearchArgs),
    /// Browse authorized session history in the terminal.
    Browse,
    /// Show the daemon's capture-health notices on the desktop.
    Notify,
    /// Issue, list and revoke grants, and lock a terminal under one.
    Grant(GrantGroup),
    /// Change what is captured: stop, pause and resume a terminal, the level, mutes.
    Capture {
        /// The capture command.
        #[command(subcommand)]
        command: Capture,
    },
    /// The store: its storage, exports, deletion and labels.
    Store {
        /// The store command.
        #[command(subcommand)]
        command: Store,
    },
    /// The local search index: build it, list and correct derived commands.
    Index(IndexGroup),
    /// The loopback operator dashboard and its sign-ins.
    Dashboard(DashboardGroup),
    /// Read segment files directly.
    Debug {
        /// The debug command.
        #[command(subcommand)]
        command: Debug,
    },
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
}

/// An internal command's arguments, passed on exactly as given.
#[derive(Args, Debug)]
pub struct Raw {
    /// The arguments, unparsed.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// `ttx grant`: a subcommand, or the old `ttx grant NAME` form.
#[derive(Args, Debug)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    arg_required_else_help = true
)]
pub struct GrantGroup {
    /// The grant command; none is the old form, which issues.
    #[command(subcommand)]
    pub command: Option<Grant>,
    /// The old form's arguments.
    #[command(flatten)]
    pub issue: grant::IssueArgs,
}

/// The grant commands.
#[derive(Subcommand, Debug)]
pub enum Grant {
    /// Issue a grant from your keyboard; prints the token an agent sets as TTX_GRANT.
    Issue(grant::IssueArgs),
    /// The grants issued, with their state.
    List,
    /// Revoke a grant.
    Revoke {
        /// The grant id.
        id: String,
    },
    /// With TTX_GRANT set: take or renew the lock on the grant's terminal.
    Lock {
        /// How long the lock lasts: 90s, 10m, 1h, or seconds.
        #[arg(long, default_value = "10m", value_parser = grant::ttl)]
        ttl: u32,
    },
    /// Release TTX_GRANT's lock, or preempt one.
    Unlock {
        /// Preempt whatever lock this proxy's terminal has, as its owner or root.
        #[arg(long, value_name = "PID", conflicts_with = "below")]
        proxy: Option<u32>,
        /// Preempt a lock held by a grant narrowed from TTX_GRANT.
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
}

/// The store commands.
#[derive(Subcommand, Debug)]
pub enum Store {
    /// Effective retention targets and the daemon's last storage sample, as JSON.
    Status,
    /// A recording as an asciicast v2, to stdout.
    Export(export::ExportArgs),
    /// Delete a whole owned recording, tombstoned.
    Delete {
        /// The recording id (`ttx tree` shows them).
        id: String,
    },
    /// Name a recording, or with no text take its name away.
    Label {
        /// The recording, or `.` for the ttx shell this is typed in.
        recording: String,
        /// The label; none removes it.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        text: Vec<String>,
    },
}

/// `ttx index`: a subcommand, or the old `ttx index DIR...` form.
#[derive(Args, Debug)]
#[command(
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
    arg_required_else_help = true
)]
pub struct IndexGroup {
    /// The index command; none is the old form, which builds.
    #[command(subcommand)]
    pub command: Option<Index>,
    /// The old form's arguments.
    #[command(flatten)]
    pub build: ingest::BuildArgs,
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

/// `ttx dashboard`: a subcommand, or the old `ttx dashboard [--port ..]` form.
#[derive(Args, Debug)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct DashboardGroup {
    /// The dashboard command; none is the old form, which serves.
    #[command(subcommand)]
    pub command: Option<Dashboard>,
    /// The old form's arguments.
    #[command(flatten)]
    pub serve: dashboard::ServeArgs,
}

/// The dashboard commands.
#[derive(Subcommand, Debug)]
pub enum Dashboard {
    /// Root: serve the dashboard on loopback.
    Serve(dashboard::ServeArgs),
    /// Root: approve a browser's sign-in by its code.
    Approve(dashboard::ApproveArgs),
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
}

/// Old top-level names that moved into a group, with where each lives now.
const MOVED: [(&str, &str); 22] = [
    ("grants", "grant list"),
    ("revoke", "grant revoke"),
    ("lock", "grant lock"),
    ("unlock", "grant unlock"),
    ("track", "capture track"),
    ("untrack", "capture untrack"),
    ("pause", "capture pause"),
    ("resume", "capture resume"),
    ("level", "capture level"),
    ("mute", "capture mute"),
    ("storage", "store status"),
    ("export", "store export"),
    ("delete", "store delete"),
    ("label", "store label"),
    ("commands", "index commands"),
    ("submissions", "index submissions"),
    ("assert", "index assert"),
    ("assertions", "index assertions"),
    ("watch-commands", "index watch"),
    ("approve", "dashboard approve"),
    ("dump", "debug dump"),
    ("cat", "debug cat"),
];

/// Rewrite a command line that starts with an old name into its new place,
/// with the note to print about the move; any other line comes back as it was.
pub fn upgrade(mut args: Vec<OsString>) -> (Vec<OsString>, Option<String>) {
    let Some(&(old, new)) = args
        .get(1)
        .and_then(|first| MOVED.iter().find(|(old, _)| first == old))
    else {
        return (args, None);
    };
    args.splice(1..2, new.split(' ').map(OsString::from));
    (args, Some(moved(old, new)))
}

/// The one-line note for a command that moved.
pub fn moved(old: &str, new: &str) -> String {
    format!("ttx: `ttx {old}` is now `ttx {new}`; the old name will go away in a later release")
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// Parse a command line, upgraded as `main` does.
    fn parse(line: &[&str]) -> Cli {
        let args = std::iter::once("ttx").chain(line.iter().copied());
        let (args, _) = upgrade(args.map(OsString::from).collect());
        Cli::try_parse_from(args).unwrap_or_else(|e| panic!("{line:?}: {e}"))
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
    fn an_old_name_runs_its_new_command_with_a_note() {
        let (args, note) = upgrade(["ttx", "storage"].map(OsString::from).to_vec());
        assert_eq!(args, ["ttx", "store", "status"]);
        assert_eq!(
            note.as_deref(),
            Some(
                "ttx: `ttx storage` is now `ttx store status`; the old name will go away in a later release"
            )
        );
        let cli = parse(&["untrack", "pts1", "why"]);
        assert!(
            matches!(&cli.command, Command::Capture { command: Capture::Untrack(a) } if a.words == ["pts1", "why"]),
            "{cli:?}"
        );
    }

    #[test]
    fn the_old_grant_form_issues() {
        let cli = parse(&["grant", "--bits", "w", "agent-1"]);
        let Command::Grant(GrantGroup {
            command: None,
            issue,
        }) = cli.command
        else {
            panic!("grant NAME parsed as {cli:?}");
        };
        assert_eq!(
            (issue.name.as_deref(), issue.bits.as_str()),
            (Some("agent-1"), "w")
        );
    }

    #[test]
    fn the_old_index_form_builds() {
        let cli = parse(&["index", "--db", "x.sqlite", "/a", "/b"]);
        assert!(
            matches!(&cli.command, Command::Index(IndexGroup { command: None, build }) if build.dirs == ["/a", "/b"]),
            "{cli:?}"
        );
    }

    #[test]
    fn the_old_dashboard_form_serves() {
        let cli = parse(&["dashboard", "--port", "1"]);
        assert!(
            matches!(&cli.command, Command::Dashboard(DashboardGroup { command: None, serve }) if serve.port == 1),
            "{cli:?}"
        );
    }

    #[test]
    fn a_bare_group_shows_its_help() {
        for group in ["grant", "index"] {
            let error = Cli::try_parse_from(["ttx", group]).expect_err("help, not a command");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand,
                "{group}"
            );
        }
        let cli = parse(&["dashboard"]);
        assert!(
            matches!(&cli.command, Command::Dashboard(DashboardGroup { command: None, serve }) if serve.port == 0),
            "bare dashboard serves as before: {cli:?}"
        );
    }

    #[test]
    fn a_known_subcommand_wins_over_the_old_form() {
        let cli = parse(&["grant", "list"]);
        assert!(
            matches!(
                cli.command,
                Command::Grant(GrantGroup {
                    command: Some(Grant::List),
                    ..
                })
            ),
            "{cli:?}"
        );
    }

    #[test]
    fn trailing_commands_pass_through_verbatim() {
        let cli = parse(&["exec", "--", "sh", "-c", "exit 3", "--", "--help"]);
        assert!(
            matches!(&cli.command, Command::Exec { command } if command == &["sh", "-c", "exit 3", "--", "--help"]),
            "{cli:?}"
        );
        let cli = parse(&["shell", "vim", "-u", "NONE", "--agent"]);
        assert!(
            matches!(&cli.command, Command::Shell { agent: false, command, .. } if command == &["vim", "-u", "NONE", "--agent"]),
            "{cli:?}"
        );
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
    fn an_option_after_the_send_terminal_is_kept_for_the_refusal() {
        let cli = parse(&["send", "pts1", "--wait", "3", "x"]);
        assert!(
            matches!(&cli.command, Command::Send(a) if a.wait.is_none() && a.words == ["pts1", "--wait", "3", "x"]),
            "{cli:?}"
        );
    }
}
