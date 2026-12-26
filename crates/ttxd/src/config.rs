//! ttxd's settings: built-in defaults, then the configuration file (`/etc/ttx/ttxd.toml`, or
//! `--config`), then flags. What root saves in the store (`ttx capture level`, the dashboard's
//! retention limits, and the settings its Configuration page may set, in
//! `start-config.toml`) wins over all three when the daemon starts; `--print-config` shows
//! each value with where it came from.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Parser;
use serde::{Deserialize, Deserializer, de::Error as _};
use ttx_bpf::Level;

use crate::retention_policy::{
    self, KIND_AGE_KEYS, KIND_CAP_KEYS, Kind, Policy, RAW_CAP_KEY, TEXT_CAP_KEY,
};
use crate::rules::{Rule, RuleFile};
use crate::{indexer, live, settings};

/// The configuration file read when `--config` names none; it need not exist.
pub const DEFAULT_FILE: &str = "/etc/ttx/ttxd.toml";
/// Where the eBPF programs are pinned unless the file or a flag says otherwise.
const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/ttx";

/// Observes every terminal on the host from the kernel and records it under the data directory.
#[derive(Parser)]
#[command(
    name = "ttxd",
    args_override_self = true,
    after_help = "Settings come from built-in defaults, then the configuration file, then these \
                  flags. A capture level, input permission or retention limit saved with `ttx` \
                  or the dashboard wins over all three. Sizes take bytes or K, M, G, T; ages \
                  take s, m, h, d; zero is no limit."
)]
struct Cli {
    /// Configuration file [default: /etc/ttx/ttxd.toml, if present]
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Print the effective configuration, with each value's source, and exit
    #[arg(long)]
    print_config: bool,
    /// With --print-config: document every key, its default, what it takes and its flag
    #[arg(long, requires = "print_config")]
    annotated: bool,
    /// Capture nothing: serve the store at --data-dir for reading only, to root, on $TTX_SOCKET
    #[arg(long, conflicts_with = "print_config")]
    view: bool,
    /// Inspect the proposed deployment without starting the recorder.
    #[arg(long, hide = true, conflicts_with_all = ["view", "print_config"])]
    check_deploy: bool,
    /// Verify new capture programs in the inactive slot, leaving the recorder running.
    #[arg(long, hide = true, conflicts_with_all = ["check_deploy", "print_config", "view", "no_pin"])]
    stage_upgrade: bool,
    /// Opt into stable pinned hooks for compatible eBPF upgrades (experimental)
    #[arg(long, conflicts_with_all = ["no_pin", "view"])]
    live_upgrades: bool,

    /// What is recorded at first: pipes, ptys or shells [default: ptys]
    #[arg(long, value_name = "LEVEL", value_parser = level, overrides_with = "record_commands",
          help_heading = "Capture")]
    level: Option<Level>,
    /// Same as --level pipes
    #[arg(
        long,
        visible_alias = "record-command-output",
        overrides_with = "level",
        help_heading = "Capture"
    )]
    record_commands: bool,
    /// Let administrators type into observed terminals, at first
    #[arg(long, help_heading = "Capture")]
    allow_input: bool,
    /// Keep the text of a script file given to ssh on its standard input
    #[arg(long, help_heading = "Capture")]
    ssh_scripts: bool,
    /// Commands taken as relays to another terminal [default: built-in list]
    #[arg(long, value_name = "A,B", help_heading = "Capture")]
    relay_commands: Option<String>,
    /// Programs a terminal held by is interactive [default: built-in list]
    #[arg(long, value_name = "A,B", help_heading = "Capture")]
    interactive_programs: Option<String>,

    /// Recorded terminal bytes kept [default: 20G]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    raw_cap: Option<u64>,
    /// Derived text kept [default: four times the raw cap]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    text_cap: Option<u64>,
    /// `ttx shell` recordings' share of the raw cap [default: none]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    shells_cap: Option<u64>,
    /// Other observed terminals' share of the raw cap [default: none]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    ptys_cap: Option<u64>,
    /// Runs' share of the raw cap, kept output included [default: none]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    pipes_cap: Option<u64>,
    /// How long after its last write a shell segment is kept [default: none]
    #[arg(long, value_name = "AGE", value_parser = age, help_heading = "Storage and retention")]
    shells_max_age: Option<u64>,
    /// How long after its last write a pty segment is kept [default: none]
    #[arg(long, value_name = "AGE", value_parser = age, help_heading = "Storage and retention")]
    ptys_max_age: Option<u64>,
    /// How long after its last write a run's segment is kept [default: none]
    #[arg(long, value_name = "AGE", value_parser = age, help_heading = "Storage and retention")]
    pipes_max_age: Option<u64>,
    /// Run records one user's runs may hold, kept output apart [default: 8G]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    runs_cap: Option<u64>,
    /// Free space the store's filesystem keeps: under it the oldest logged recordings go [default: 1G]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    min_free: Option<u64>,
    /// Bytes of the host log: past it the oldest forget processes with no terminal [default: 4G]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    host_log_cap: Option<u64>,
    /// How long everything is meant to be kept: say when a cap takes it sooner [default: 7d]
    #[arg(long, value_name = "AGE", value_parser = age, help_heading = "Storage and retention")]
    promised_age: Option<u64>,
    /// Kept output one user's runs may hold [default: 10G]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    output_cap: Option<u64>,
    /// How long after it ended a run's kept output is kept [default: 7d]
    #[arg(long, value_name = "AGE", value_parser = age, help_heading = "Storage and retention")]
    output_max_age: Option<u64>,
    /// Rewrite each finished segment once as zstd blocks: smaller, and read the same
    #[arg(long, help_heading = "Storage and retention")]
    compress: bool,
    /// Output kept per destination of a run, half its start and half its end [default: 5M]
    #[arg(long, value_name = "SIZE", value_parser = output_max,
          help_heading = "Storage and retention")]
    output_max: Option<u64>,

    /// The `ttx` binary whose indexer indexes the store [default: ttx beside ttxd]
    #[arg(
        long,
        value_name = "TTX",
        overrides_with = "no_indexer",
        help_heading = "Indexer"
    )]
    indexer: Option<PathBuf>,
    /// Run no indexer: no derived text or search
    #[arg(long, overrides_with = "indexer", help_heading = "Indexer")]
    no_indexer: bool,

    /// The recording store [default: /var/lib/ttx]
    #[arg(long, value_name = "DIR", help_heading = "Paths")]
    data_dir: Option<PathBuf>,
    /// Where the eBPF programs are pinned, so a restart loses nothing [default: /sys/fs/bpf/ttx]
    #[arg(
        long,
        value_name = "DIR",
        overrides_with = "no_pin",
        help_heading = "Paths"
    )]
    pin_dir: Option<PathBuf>,
    /// Pin nothing: a restart starts capture afresh
    #[arg(long, overrides_with = "pin_dir", help_heading = "Paths")]
    no_pin: bool,
}

/// A recording level, as `--level` and `level` take it.
fn level(s: &str) -> Result<Level, String> {
    Level::parse(s).ok_or_else(|| "expected pipes, ptys or shells".into())
}

/// A size with a binary unit or in bytes, as the caps take it.
fn size(s: &str) -> Result<u64, String> {
    ttx_log::parse_size(s).ok_or_else(|| "expected a size: 20G, 512M, 4K, or bytes".into())
}

/// A size of at least two bytes, as `--output-max` takes it.
fn output_max(s: &str) -> Result<u64, String> {
    // Half a destination's kept output is its start and half its end: two bytes at least.
    Some(size(s)?)
        .filter(|&n| n >= 2)
        .ok_or_else(|| "expected a size of at least 2 bytes".into())
}

/// An age with a unit or in seconds, as the maximum ages take it.
fn age(s: &str) -> Result<u64, String> {
    ttx_log::parse_age(s).ok_or_else(|| "expected an age: 30d, 12h, 90m, or seconds".into())
}

/// The configuration file. Every key is optional; an unknown one is refused.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    data_dir: Option<PathBuf>,
    pin_dir: Option<PathBuf>,
    pin: Option<bool>,
    live_upgrades: Option<bool>,
    #[serde(default, deserialize_with = "level_key")]
    level: Option<Level>,
    allow_input: Option<bool>,
    ssh_scripts: Option<bool>,
    relay_commands: Option<Vec<String>>,
    interactive_programs: Option<Vec<String>>,
    #[serde(default)]
    indexer: IndexerFile,
    #[serde(default)]
    #[expect(dead_code, reason = "read for an older ttxd.toml and not used")]
    attestation: AttestationFile,
    #[serde(default)]
    retention: RetentionFile,
    #[serde(default)]
    rules: Vec<RuleFile>,
}

/// The file's `[indexer]` table.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexerFile {
    path: Option<PathBuf>,
    enabled: Option<bool>,
}

/// The file's `[attestation]` table: read and not used since a person is shown by sudo's
/// prompt and not by the terminal a command was typed at (POSITIONS P71), so that a file
/// written before then still loads.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationFile {
    #[expect(dead_code, reason = "read for an older ttxd.toml and not used")]
    terminals: Option<Vec<String>>,
}

/// The file's `[retention]` table.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionFile {
    #[serde(default, deserialize_with = "size_key")]
    raw_cap: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    text_cap: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    runs_cap: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    min_free: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    host_log_cap: Option<u64>,
    #[serde(default, deserialize_with = "age_key")]
    promised_age: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    output_cap: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    output_max: Option<u64>,
    #[serde(default, deserialize_with = "age_key")]
    output_max_age: Option<u64>,
    compress: Option<bool>,
    #[serde(default)]
    pipes: KindFile,
    #[serde(default)]
    ptys: KindFile,
    #[serde(default)]
    shells: KindFile,
}

/// One kind's `[retention.<kind>]` table.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct KindFile {
    #[serde(default, deserialize_with = "size_key")]
    cap: Option<u64>,
    #[serde(default, deserialize_with = "age_key")]
    max_age: Option<u64>,
}

/// The file's `level`.
fn level_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Level>, D::Error> {
    level(&String::deserialize(d)?)
        .map(Some)
        .map_err(D::Error::custom)
}

/// A size key of the file.
fn size_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    unit_key(d, size)
}

/// An age key of the file.
fn age_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    unit_key(d, age)
}

/// A size or an age, as a string with its unit or a bare whole number.
fn unit_key<'de, D: Deserializer<'de>>(
    d: D,
    parse: fn(&str) -> Result<u64, String>,
) -> Result<Option<u64>, D::Error> {
    let text = match toml::Value::deserialize(d)? {
        toml::Value::String(s) => s,
        toml::Value::Integer(n) => n.to_string(),
        other => {
            return Err(D::Error::custom(format!(
                "expected a string or a whole number, not {}",
                other.type_str()
            )));
        }
    };
    parse(&text).map(Some).map_err(D::Error::custom)
}

/// Where a setting's value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Default,
    File,
    Flag,
    Saved,
}

impl Source {
    /// How `--print-config` names it.
    fn name(self) -> &'static str {
        match self {
            Source::Default => "default",
            Source::File => "file",
            Source::Flag => "flag",
            Source::Saved => "saved in store",
        }
    }
}

/// The daemon's settings from defaults, the file and flags, before what the store saved.
pub struct Options {
    pub data_dir: PathBuf,
    pub pin_dir: Option<PathBuf>,
    pub relay_commands: Vec<String>,
    /// Programs someone sits at: a terminal held in the end by one is interactive (P76).
    pub interactive_programs: Vec<String>,
    /// The `ttx` binary whose `__indexd` indexes the store, if any.
    pub indexer: Option<PathBuf>,
    /// Retention's limits before a saved policy.
    pub retention: Policy,
    /// Whether administrators may have the daemon type into observed terminals, at first.
    pub allow_input: bool,
    /// Whether the text of a script file given to `ssh` is kept (P120).
    pub ssh_scripts: bool,
    /// What is recorded, at first.
    pub level: Level,
    /// Bytes kept of each destination's output: half its start, half its end.
    pub output_max: u64,
    /// Bytes one user's run records may hold, each charged a floor; zero is no cap.
    pub runs_cap: u64,
    /// Bytes the store's filesystem keeps free: under it logged raw expires, oldest first,
    /// whatever the caps (P102); zero is no floor.
    pub min_free: u64,
    /// Bytes of disk the host log may take before its oldest segments lose the starts and
    /// ends of processes with no terminal (P113); zero is no cap.
    pub host_log_cap: u64,
    /// Seconds everything is meant to be kept (P144): it removes nothing, and says when a limit
    /// on size did sooner; zero promises nothing.
    pub promised_age: u64,
    /// Bytes of kept output one user's runs may hold.
    pub output_cap: u64,
    /// Seconds after it ended that kept output is kept; zero is no limit.
    pub output_max_age: u64,
    /// Whether finished segments are sealed as zstd blocks (P86).
    pub compress: bool,
    /// Root's rules, from the file alone.
    pub rules: Vec<Rule>,
    /// Print the configuration instead of starting: `Some(annotated)`.
    pub print_only: Option<bool>,
    /// Capture nothing and serve the store for reading only.
    pub view: bool,
    /// Print the read-only deployment assessment and exit.
    pub check_deploy: bool,
    pub stage_upgrade: bool,
    pub live_upgrades: bool,
    /// The configuration file read, if one was.
    file: Option<PathBuf>,
    /// Each file key's source, before the level and limits the store saved; the settings
    /// saved in [`SAVED_FILE`] are marked here.
    sources: Vec<(&'static str, Source)>,
    /// What to tell whoever starts the daemon: said once at a start, not each time the
    /// running daemon reads its configuration again.
    pub notes: Vec<String>,
}

impl Options {
    /// The daemon's command line, and the configuration file it names or the default one.
    pub fn from_env() -> anyhow::Result<Options> {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        // `ttxd help` is `ttxd --help`, as `ttx help` is.
        if let [_, word] = &mut args[..]
            && word == "help"
        {
            *word = "--help".into();
        }
        let mut options = Options::new(Cli::parse_from(args), Path::new(DEFAULT_FILE), root)?;
        // What was set from the dashboard is the store's, and wins as its other settings do.
        // One that cannot be read is told and left out: the daemon starts by the rest.
        if let Err(e) = options.apply_saved() {
            options.notes.push(format!(
                "settings saved in {} are not used: {e:#}",
                options.data_dir.join(SAVED_FILE).display()
            ));
        }
        Ok(options)
    }

    /// Whether a start would get past what it reads before it stops anything: the limits,
    /// with any the store saved. Asked before the daemon is stopped to start again.
    pub fn check_start(&self) -> anyhow::Result<()> {
        let mut policy = self.retention;
        retention_policy::load(&self.data_dir, &mut policy)
            .context("read saved retention policy")?;
        policy
            .check()
            .map_err(anyhow::Error::msg)
            .context("retention limits, from the configuration, flags and any saved policy")
    }

    /// Take the settings saved in the store ([`SAVED_FILE`]) over the file's and the flags'.
    fn apply_saved(&mut self) -> anyhow::Result<()> {
        let text = match fs::read_to_string(self.data_dir.join(SAVED_FILE)) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let saved = saved_file(&text)?;
        let mut took = |key: &'static str| {
            for (held, source) in &mut self.sources {
                if *held == key {
                    *source = Source::Saved;
                }
            }
        };
        if let Some(list) = saved.relay_commands {
            self.relay_commands = list;
            took("relay_commands");
        }
        if let Some(list) = saved.interactive_programs {
            self.interactive_programs = list;
            took("interactive_programs");
        }
        if let Some(cap) = saved.retention.runs_cap {
            self.runs_cap = cap;
            took("retention.runs_cap");
        }
        if let Some(cap) = saved.retention.output_cap {
            self.output_cap = cap;
            took("retention.output_cap");
        }
        if let Some(max) = saved.retention.output_max {
            self.output_max = max;
            took("retention.output_max");
        }
        if let Some(age) = saved.retention.output_max_age {
            self.output_max_age = age;
            took("retention.output_max_age");
        }
        Ok(())
    }

    /// Each setting the daemon would start with now: its key, its value as a line of text (a
    /// list joined by commas), where that came from, and what it is for.
    pub fn listing(&self) -> Vec<Listed> {
        let capture = settings::Settings::saved(&self.data_dir).ok().flatten();
        let mut policy = self.retention;
        let saved = retention_policy::load(&self.data_dir, &mut policy)
            .unwrap_or(retention_policy::Saved::Nothing);
        let doc = |key: &str| {
            SETTINGS
                .iter()
                .find(|setting| setting.key == key)
                .map_or("", |setting| setting.doc)
                .to_owned()
        };
        let mut listed: Vec<Listed> = self
            .rows(&policy, capture, &saved)
            .into_iter()
            .map(|row| {
                let value = match row.value {
                    toml::Value::Array(list) => list
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .collect::<Vec<_>>()
                        .join(","),
                    toml::Value::String(text) => text,
                    other => other.to_string(),
                };
                Listed {
                    key: row.key.to_owned(),
                    value,
                    source: row.note,
                    doc: doc(row.key),
                }
            })
            .collect();
        // `rows` has one key of each pair, as the file would be written; the page shows both.
        for (on, path) in [("pin", "pin_dir"), ("indexer.enabled", "indexer.path")] {
            let has = listed
                .iter()
                .position(|row| row.key == on || row.key == path)
                .expect("rows has one of each pair");
            let source = listed[has].source.clone();
            let (key, value, at) = if listed[has].key == on {
                (path, "", has + 1)
            } else {
                (on, "true", has)
            };
            listed.insert(
                at,
                Listed {
                    key: key.to_owned(),
                    value: value.to_owned(),
                    source,
                    doc: doc(key),
                },
            );
        }
        // Root's rules are the file's alone: `rules.<n>.<key>`, counted from one.
        let mut rule = |n: usize, key: &str, value: String| {
            listed.push(Listed {
                key: format!("rules.{n}.{key}"),
                value,
                source: Source::File.name().to_owned(),
                doc: doc(&format!("rules.{key}")),
            });
        };
        for (i, held) in self.rules.iter().enumerate() {
            let programs: Vec<_> = held
                .program
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            rule(i + 1, "on", held.on.name().to_owned());
            rule(i + 1, "program", programs.join(","));
            rule(i + 1, "descendants", held.descendants.to_string());
            rule(i + 1, "no_output", held.no_output.to_string());
            rule(i + 1, "not_searchable", held.not_searchable.to_string());
        }
        if self.rules.is_empty() {
            listed.push(Listed {
                key: "rules".to_owned(),
                value: String::new(),
                source: Source::Default.name().to_owned(),
                doc: RULES_DOC.to_owned(),
            });
        }
        listed
    }

    /// Options from `cli` and the file it names, else `default_file` if that exists. `strict`
    /// (root) refuses a file anyone but root could have changed.
    fn new(cli: Cli, default_file: &Path, strict: bool) -> anyhow::Result<Options> {
        let given = cli.config.as_deref();
        let (path, text) = match read(given.unwrap_or(default_file), strict) {
            Ok(text) => (Some(given.unwrap_or(default_file).to_owned()), text),
            Err(e) if given.is_none() && e.kind() == io::ErrorKind::NotFound => {
                (None, String::new())
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "read configuration {}",
                        given.unwrap_or(default_file).display()
                    )
                });
            }
        };
        let shown = path.as_deref().unwrap_or(default_file).display();
        let file: File = toml::from_str(&text).with_context(|| format!("configuration {shown}"))?;
        let rules = file
            .rules
            .iter()
            .enumerate()
            .map(|(i, rule)| {
                rule.clone()
                    .check()
                    .map_err(|why| anyhow::anyhow!("rules[{i}] in {shown}: {why}"))
            })
            .collect::<anyhow::Result<Vec<Rule>>>()?;
        if file.retention.output_max.is_some_and(|max| max < 2) {
            anyhow::bail!("retention.output_max in {shown}: expected a size of at least 2 bytes");
        }
        let file_pin = match (file.pin, file.pin_dir) {
            (Some(false), Some(_)) => {
                anyhow::bail!("pin in {shown}: pin_dir is set but pin = false")
            }
            (Some(false), None) => Some(None),
            (_, Some(dir)) => Some(Some(dir)),
            (Some(true), None) => Some(Some(PathBuf::from(DEFAULT_PIN_DIR))),
            (None, None) => None,
        };
        let file_indexer = match (file.indexer.enabled, file.indexer.path) {
            (Some(false), Some(_)) => {
                anyhow::bail!("indexer.enabled in {shown}: path is set but enabled = false")
            }
            (Some(false), None) => Some(None),
            (_, Some(path)) => Some(Some(path)),
            (Some(true), None) => Some(Some(indexer::default_binary().with_context(|| {
                format!("indexer.enabled in {shown}: true but no ttx beside ttxd; set indexer.path")
            })?)),
            (None, None) => None,
        };
        let mut notes = Vec::new();
        if cli.record_commands {
            notes.push(
                "--record-commands and --record-command-output mean --level pipes, which keeps \
                 commands' output too"
                    .to_owned(),
            );
        }

        let s = &mut Vec::new();
        let r = &file.retention;
        let mut retention = Policy {
            raw_cap: pick(s, RAW_CAP_KEY, 20 << 30, r.raw_cap, cli.raw_cap),
            ..Policy::default()
        };
        // Unset, the text cap follows the raw cap from wherever that came.
        retention.text_cap = pick(
            s,
            TEXT_CAP_KEY,
            None,
            r.text_cap.map(Some),
            cli.text_cap.map(Some),
        )
        .unwrap_or(retention.raw_cap.saturating_mul(4));
        let kinds = [&r.pipes, &r.ptys, &r.shells];
        let flag_caps = [cli.pipes_cap, cli.ptys_cap, cli.shells_cap];
        let flag_ages = [cli.pipes_max_age, cli.ptys_max_age, cli.shells_max_age];
        for kind in Kind::ALL {
            let k = kind as usize;
            retention.kind_caps[k] = pick(s, KIND_CAP_KEYS[k], 0, kinds[k].cap, flag_caps[k]);
            retention.kind_max_ages[k] =
                pick(s, KIND_AGE_KEYS[k], 0, kinds[k].max_age, flag_ages[k]);
        }
        let listed = |list: String| {
            list.split(',')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let relay_commands = cli.relay_commands.map(listed);
        let interactive_programs = cli.interactive_programs.map(listed);
        let live_upgrades = pick(
            s,
            "live_upgrades",
            false,
            file.live_upgrades,
            cli.no_pin
                .then_some(false)
                .or(cli.live_upgrades.then_some(true)),
        );
        anyhow::ensure!(
            !live_upgrades || cli.pin_dir.is_some() || file_pin != Some(None),
            "live_upgrades requires pinning"
        );
        anyhow::ensure!(
            !cli.stage_upgrade || live_upgrades,
            "stable capture hooks are disabled"
        );
        Ok(Options {
            data_dir: pick(
                s,
                "data_dir",
                "/var/lib/ttx".into(),
                file.data_dir,
                cli.data_dir,
            ),
            pin_dir: pick(
                s,
                "pin_dir",
                Some(DEFAULT_PIN_DIR.into()),
                file_pin,
                cli.no_pin.then_some(None).or(cli.pin_dir.map(Some)),
            ),
            level: pick(
                s,
                "level",
                Level::Ptys,
                file.level,
                cli.record_commands.then_some(Level::Pipes).or(cli.level),
            ),
            allow_input: pick(
                s,
                "allow_input",
                false,
                file.allow_input,
                cli.allow_input.then_some(true),
            ),
            ssh_scripts: pick(
                s,
                "ssh_scripts",
                false,
                file.ssh_scripts,
                cli.ssh_scripts.then_some(true),
            ),
            relay_commands: pick(
                s,
                "relay_commands",
                live::RELAY_COMMANDS.iter().map(|&c| c.to_owned()).collect(),
                file.relay_commands,
                relay_commands,
            ),
            interactive_programs: pick(
                s,
                "interactive_programs",
                live::INTERACTIVE.iter().map(|&c| c.to_owned()).collect(),
                file.interactive_programs,
                interactive_programs,
            ),
            indexer: pick(
                s,
                "indexer",
                indexer::default_binary(),
                file_indexer,
                cli.no_indexer.then_some(None).or(cli.indexer.map(Some)),
            ),
            runs_cap: pick(s, "retention.runs_cap", 8 << 30, r.runs_cap, cli.runs_cap),
            min_free: pick(s, "retention.min_free", 1 << 30, r.min_free, cli.min_free),
            host_log_cap: pick(
                s,
                "retention.host_log_cap",
                4 << 30,
                r.host_log_cap,
                cli.host_log_cap,
            ),
            promised_age: pick(
                s,
                "retention.promised_age",
                7 * 86400,
                r.promised_age,
                cli.promised_age,
            ),
            output_cap: pick(
                s,
                "retention.output_cap",
                10 << 30,
                r.output_cap,
                cli.output_cap,
            ),
            output_max_age: pick(
                s,
                "retention.output_max_age",
                7 * 86400,
                r.output_max_age,
                cli.output_max_age,
            ),
            compress: pick(
                s,
                "retention.compress",
                false,
                r.compress,
                cli.compress.then_some(true),
            ),
            output_max: pick(
                s,
                "retention.output_max",
                5 << 20,
                r.output_max,
                cli.output_max,
            ),
            retention,
            rules,
            print_only: cli.print_config.then_some(cli.annotated),
            view: cli.view,
            check_deploy: cli.check_deploy,
            stage_upgrade: cli.stage_upgrade,
            live_upgrades,
            file: path,
            sources: std::mem::take(s),
            notes,
        })
    }

    /// Where the value under configuration key `key` came from.
    fn source(&self, key: &str) -> Source {
        self.sources
            .iter()
            .find(|(k, _)| *k == key)
            .map_or(Source::Default, |&(_, source)| source)
    }
}

/// The settings the dashboard may set, kept in the store beside what else root saves there
/// (the level, the retention limits) and winning over the file and the flags at a start. No
/// path is among them: what names a program root runs or a directory root writes is the
/// file's alone (P79).
pub const SAVED_FILE: &str = "start-config.toml";
pub const SETTABLE: [&str; 6] = [
    "relay_commands",
    "interactive_programs",
    "retention.runs_cap",
    "retention.output_cap",
    "retention.output_max",
    "retention.output_max_age",
];

/// One setting as it is listed: its key, its value as a line of text, where that came
/// from, and what it is for.
#[derive(Clone, Debug)]
pub struct Listed {
    pub key: String,
    pub value: String,
    pub source: String,
    pub doc: String,
}

/// Overlay only settings that can change without starting a new process.
pub(crate) fn effective(rows: &mut [Listed], status: &ttx_api::v1::StorageStatus) {
    let policy = retention_policy::Policy::of(status);
    for row in rows {
        let value = match row.key.as_str() {
            "level" => {
                row.value.clone_from(&status.level);
                continue;
            }
            "allow_input" => {
                row.value = status.input.to_string();
                continue;
            }
            RAW_CAP_KEY => show_size(policy.raw_cap),
            TEXT_CAP_KEY => show_size(policy.text_cap),
            key => {
                if let Some(k) = KIND_CAP_KEYS.iter().position(|&s| s == key) {
                    show_size(policy.kind_caps[k])
                } else if let Some(k) = KIND_AGE_KEYS.iter().position(|&s| s == key) {
                    show_age(policy.kind_max_ages[k])
                } else {
                    continue;
                }
            }
        };
        row.value = value.as_str().expect("formatted value").to_owned();
    }
}

/// What this process started with, as [`Options::listing`] had it then.
static RUNNING: std::sync::OnceLock<Vec<Listed>> = std::sync::OnceLock::new();

/// Note what the daemon starts with, once.
pub fn started(options: &Options) {
    let _ = RUNNING.set(options.listing());
}

/// What the daemon started with; nothing where it was not noted.
pub fn running() -> Vec<Listed> {
    RUNNING.get().cloned().unwrap_or_default()
}

/// The saved settings in `text`, which may hold only [`SETTABLE`] keys.
fn saved_file(text: &str) -> anyhow::Result<File> {
    let table: toml::Table = toml::from_str(text)?;
    for (key, value) in &table {
        let keys: Vec<String> = match value {
            toml::Value::Table(inner) => inner.keys().map(|k| format!("{key}.{k}")).collect(),
            _ => vec![key.clone()],
        };
        if let Some(other) = keys.iter().find(|key| !SETTABLE.contains(&key.as_str())) {
            anyhow::bail!("{other} is not a setting saved in the store");
        }
    }
    let file: File = toml::from_str(text)?;
    if file.retention.output_max.is_some_and(|max| max < 2) {
        anyhow::bail!("retention.output_max: expected a size of at least 2 bytes");
    }
    Ok(file)
}

/// Save settings in the store at `data` for the next start: each of `set` is a [`SETTABLE`]
/// key and its value as a line of text (a list's names joined by commas, a size as the file
/// takes one), or `None` to leave it to the file and the flags again. All are checked before
/// any is kept, and the file is replaced whole.
pub fn save(data: &Path, set: &[(String, Option<String>)]) -> anyhow::Result<()> {
    let path = data.join(SAVED_FILE);
    let before = match fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).context("read the saved settings"),
    };
    // What was saved and no longer reads is replaced, not built on.
    let mut table: toml::Table = before
        .as_deref()
        .filter(|text| saved_file(text).is_ok())
        .and_then(|text| toml::from_str(text).ok())
        .unwrap_or_default();
    for (key, value) in set {
        anyhow::ensure!(
            SETTABLE.contains(&key.as_str()),
            "{key} is not set from the dashboard"
        );
        let (group, name) = match key.split_once('.') {
            Some((group, name)) => (Some(group), name),
            None => (None, key.as_str()),
        };
        let into = match group {
            Some(group) => table
                .entry(group)
                .or_insert_with(|| toml::Value::Table(toml::Table::new()))
                .as_table_mut()
                .context("a saved table is not a table")?,
            None => &mut table,
        };
        match value {
            None => {
                into.remove(name);
            }
            Some(text) if group.is_none() => {
                let names: Vec<toml::Value> = text
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(|name| name.to_owned().into())
                    .collect();
                into.insert(name.to_owned(), names.into());
            }
            Some(text) => {
                into.insert(name.to_owned(), text.trim().to_owned().into());
            }
        }
    }
    table.retain(|_, value| value.as_table().is_none_or(|inner| !inner.is_empty()));
    let text = toml::to_string(&table).context("write the saved settings")?;
    saved_file(&text)?;
    // Whole or not at all: written beside, made durable, then put in place.
    let beside = data.join(format!("{SAVED_FILE}.new"));
    let kept = fs::write(&beside, &text)
        .and_then(|()| fs::File::open(&beside)?.sync_all())
        .and_then(|()| fs::rename(&beside, &path))
        .and_then(|()| fs::File::open(data)?.sync_all());
    if kept.is_err() {
        let _ = fs::remove_file(&beside);
    }
    kept.context("keep the saved settings")
}

/// The text of the configuration file at `path`, read from one descriptor. `strict` refuses
/// it unless it and its directory are root's and written by no one else (as sshd's
/// StrictModes): it names binaries root runs and directories root writes.
fn read(path: &Path, strict: bool) -> io::Result<String> {
    let mut text = String::new();
    if !strict {
        fs::File::open(path)?.read_to_string(&mut text)?;
        return Ok(text);
    }
    // The directory checked is the file's own, so a link elsewhere is followed first.
    let path = fs::canonicalize(path)?;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let dir = path.parent().unwrap_or(Path::new("/"));
    for (what, meta) in [(&*path, file.metadata()?), (dir, fs::metadata(dir)?)] {
        trusted(meta.uid(), meta.mode()).map_err(|why| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} {why}", what.display()),
            )
        })?;
    }
    file.read_to_string(&mut text)?;
    Ok(text)
}

/// Refuse a file or directory not owned by root or writable by its group or others.
fn trusted(uid: u32, mode: u32) -> Result<(), &'static str> {
    if uid != 0 {
        return Err("is not owned by root");
    }
    if mode & 0o022 != 0 {
        return Err("is writable by group or others");
    }
    Ok(())
}

/// The flag's value, else the file's, else the default, noting which in `sources`.
fn pick<T>(
    sources: &mut Vec<(&'static str, Source)>,
    key: &'static str,
    default: T,
    file: Option<T>,
    flag: Option<T>,
) -> T {
    let (value, source) = match (flag, file) {
        (Some(v), _) => (v, Source::Flag),
        (None, Some(v)) => (v, Source::File),
        (None, None) => (default, Source::Default),
    };
    sources.push((key, source));
    value
}

/// One key of the configuration file. `--print-config`, `--print-config --annotated` and the
/// shipped example are all written from [`SETTINGS`], so none of them drifts from the others.
pub(crate) struct Setting {
    /// Its dotted path, as `--print-config` and error messages name it: `retention.ptys.cap`.
    pub(crate) key: &'static str,
    /// What it takes.
    takes: &'static str,
    /// The flag that overrides it, if there is one.
    flag: &'static str,
    /// What it is for.
    doc: &'static str,
    /// For a key the defaults leave unset, or whose default depends on the host: a value to
    /// show it with, commented out, in the example.
    example: Option<&'static str>,
}

/// The file's tables in the order they are written, each with what it is for.
const TABLES: [(&str, &str); 7] = [
    ("", ""),
    (
        "indexer",
        "The indexer derives text and commands from the store and answers searches.",
    ),
    (
        "attestation",
        "Once what counted as typed by hand. A person is now shown by sudo's prompt.",
    ),
    (
        "retention",
        "How much is kept. Each kind's table below gives its share of raw_cap (cap, no more \
         than raw_cap) and how long after its last write a segment of it is kept (max_age).",
    ),
    (
        "retention.pipes",
        "Runs: commands started without a terminal, with their kept output.",
    ),
    ("retention.ptys", "Observed terminals but a `ttx shell`'s."),
    ("retention.shells", "`ttx shell` recordings."),
];

const SIZE: &str = "a size: a string with a binary unit (\"20G\", \"512M\", \"4K\") or whole bytes";
const AGE: &str = "an age: a string with a unit (\"30d\", \"12h\", \"90m\", \"45s\") or whole \
                   seconds; zero is no limit";

const PROMISE: &str = "an age: a string with a unit (\"30d\", \"12h\", \"90m\", \"45s\") or \
                       whole seconds; zero promises nothing";

/// Every key of the file. A test holds this to the file's parser, and to the flags.
pub(crate) const SETTINGS: &[Setting] = &[
    Setting {
        key: "data_dir",
        takes: "a directory",
        flag: "--data-dir",
        doc: "The root-only recording store.",
        example: None,
    },
    Setting {
        key: "pin_dir",
        takes: "a directory on bpffs",
        flag: "--pin-dir",
        doc: "Where the eBPF programs are pinned, so a restart loses nothing the kernel held.",
        example: None,
    },
    Setting {
        key: "pin",
        takes: "false",
        flag: "--no-pin",
        doc: "Pin nothing: a restart starts capture afresh. It cannot be set with pin_dir.",
        example: Some("false"),
    },
    Setting {
        key: "live_upgrades",
        takes: "true or false",
        flag: "--live-upgrades",
        doc: "Keep stable hooks for compatible eBPF updates (experimental). Requires pinning. \
              Enable or disable only when command output is idle.",
        example: None,
    },
    Setting {
        key: "level",
        takes: "\"pipes\", \"ptys\" or \"shells\"",
        flag: "--level",
        doc: "What is recorded at first: every terminal and the commands run without one \
              (pipes), every terminal (ptys), or only `ttx shell` (shells). `ttx capture level` \
              changes it while the daemon runs, and what it sets is saved ahead of this.",
        example: None,
    },
    Setting {
        key: "allow_input",
        takes: "true or false",
        flag: "--allow-input",
        doc: "Whether administrators may type into observed terminals, at first.",
        example: None,
    },
    Setting {
        key: "ssh_scripts",
        takes: "true or false",
        flag: "--ssh-scripts",
        doc: "Keep the text of a script file given to ssh for a shell on the far side \
              (`ssh host < deploy.sh`), with the command that sent it: at most 64 KiB, less \
              what reads as a password. A script in a pipe is not kept, and a kept one goes \
              only with its recording. Needs level pipes or ptys.",
        example: None,
    },
    Setting {
        key: "relay_commands",
        takes: "a list of command names",
        flag: "--relay-commands",
        doc: "Commands taken as relays to another terminal: a line typed to one is a command \
              of its own, live and in the index. A list that is not the built-in one is \
              stated in each recording of an observed terminal from the next start on.",
        example: None,
    },
    Setting {
        key: "interactive_programs",
        takes: "a list of program names, as the kernel has them (15 bytes)",
        flag: "--interactive-programs",
        doc: "Programs someone sits at: a terminal held in the end by one is listed as interactive.",
        example: None,
    },
    Setting {
        key: "indexer.path",
        takes: "a path to a `ttx` binary",
        flag: "--indexer",
        doc: "The `ttx` binary whose indexer gives derived text and search. The default is the \
              `ttx` beside `ttxd`, when there is one.",
        example: Some("\"/usr/local/bin/ttx\""),
    },
    Setting {
        key: "indexer.enabled",
        takes: "true or false",
        flag: "--no-indexer",
        doc: "false runs no indexer: no derived text, no search. It cannot be set with path.",
        example: Some("false"),
    },
    Setting {
        key: "attestation.terminals",
        takes: "a list of executable file names",
        flag: "",
        doc: "Not used: a person is shown by sudo's prompt, not by the terminal a command \
              was typed at. Read so that an older file still loads.",
        example: Some("[]"),
    },
    Setting {
        key: "retention.raw_cap",
        takes: SIZE,
        flag: "--raw-cap",
        doc: "Recorded terminal bytes and their segment indexes.",
        example: None,
    },
    Setting {
        key: "retention.text_cap",
        takes: SIZE,
        flag: "--text-cap",
        doc: "Derived text and its segment indexes. Unset, four times raw_cap.",
        example: Some("\"80G\""),
    },
    Setting {
        key: "retention.runs_cap",
        takes: SIZE,
        flag: "--runs-cap",
        doc: "Run records (what ran, and what it read and wrote) one user's runs may hold, \
              each run charged at least 16K; kept output is apart, under output_cap. Past \
              it that user's oldest ended runs expire; zero is no cap.",
        example: None,
    },
    Setting {
        key: "retention.min_free",
        takes: SIZE,
        flag: "--min-free",
        doc: "Free space the store's filesystem keeps, whoever fills it. Under it the oldest \
              recorded terminal bytes whose text is logged expire, whatever room raw_cap has \
              left, so the recorder can go on writing; search keeps their text. Zero is no \
              floor.",
        example: None,
    },
    Setting {
        key: "retention.host_log_cap",
        takes: SIZE,
        flag: "--host-log-cap",
        doc: "Disk the host log may take: every process's start and end, and whose each \
              recording is. Past it the oldest starts and ends of processes with no terminal \
              are removed for good, and nothing else, so it can stay over a very small cap. \
              Zero is no cap.",
        example: None,
    },
    Setting {
        key: "retention.promised_age",
        takes: PROMISE,
        flag: "--promised-age",
        doc: "How long everything is meant to be kept. It removes nothing: the caps are safety \
              limits, and where one takes data younger than this, or than that kind's own \
              maximum age if less, `ttx status` and a notice say how far back the kind now \
              reaches.",
        example: None,
    },
    Setting {
        key: "retention.output_cap",
        takes: SIZE,
        flag: "--output-cap",
        doc: "Kept output one user's runs may hold.",
        example: None,
    },
    Setting {
        key: "retention.output_max_age",
        takes: AGE,
        flag: "--output-max-age",
        doc: "How long after it ended a run's kept output is kept, whatever room the cap has \
              left: the two are checked apart, and either takes it.",
        example: None,
    },
    Setting {
        key: "retention.compress",
        takes: "true or false",
        flag: "--compress",
        doc: "true rewrites each segment nothing writes to any more as zstd blocks, once: \
              about a fifth of the size, on any filesystem, read and searched as before. A \
              ttxd older than this cannot read such a segment; `ttx debug unseal` over the \
              store, with ttxd stopped, writes them back. Finished packs of kept output are \
              compacted too, and the rows left of expired output: `ttx store compact --restore \
              --yes` undoes that, once ttxd runs without this.",
        example: Some("true"),
    },
    Setting {
        key: "retention.output_max",
        takes: "a size of at least 2 bytes",
        flag: "--output-max",
        doc: "Output kept per destination of a run, half its start and half its end.",
        example: None,
    },
    Setting {
        key: "retention.pipes.cap",
        takes: SIZE,
        flag: "--pipes-cap",
        doc: "Runs' share of raw_cap, kept output included; zero is none.",
        example: None,
    },
    Setting {
        key: "retention.pipes.max_age",
        takes: AGE,
        flag: "--pipes-max-age",
        doc: "How long after its last write a run's segment is kept.",
        example: None,
    },
    Setting {
        key: "retention.ptys.cap",
        takes: SIZE,
        flag: "--ptys-cap",
        doc: "Observed terminals' share of raw_cap; zero is none.",
        example: None,
    },
    Setting {
        key: "retention.ptys.max_age",
        takes: AGE,
        flag: "--ptys-max-age",
        doc: "How long after its last write an observed terminal's segment is kept.",
        example: None,
    },
    Setting {
        key: "retention.shells.cap",
        takes: SIZE,
        flag: "--shells-cap",
        doc: "`ttx shell` recordings' share of raw_cap; zero is none.",
        example: None,
    },
    Setting {
        key: "retention.shells.max_age",
        takes: AGE,
        flag: "--shells-max-age",
        doc: "How long after its last write a shell segment is kept.",
        example: None,
    },
    Setting {
        key: "rules.on",
        takes: "\"run\" or \"terminal\"",
        flag: "",
        doc: "Where the rule applies: commands run without a terminal (run), or observed \
              terminals (terminal; not a `ttx shell`'s own recording, which its proxy writes).",
        example: Some("\"run\""),
    },
    Setting {
        key: "rules.program",
        takes: "a list of absolute paths to program files",
        flag: "",
        doc: "The programs it holds, matched by the file the kernel runs (as /proc/<pid>/exe \
              shows it: its filesystem's device, inode number and generation), never by a \
              process's name, which a process sets itself. Each path is resolved when the \
              daemon starts, when its directory changes, and each minute, so a program an \
              upgrade replaced is matched too; a path that names no file is warned of and \
              matches nothing until it does. A script is run by its interpreter, and a rule \
              naming an interpreter is refused unless allow_interpreter says otherwise.",
        example: Some("[\"/usr/bin/aws\", \"/usr/bin/vault\"]"),
    },
    Setting {
        key: "rules.descendants",
        takes: "true or false; on = \"run\" only",
        flag: "",
        doc: "Hold what the program starts too, and what that starts: each process it \
              makes is given the rule as it is made, from the program's exec on. Default \
              true.",
        example: Some("true"),
    },
    Setting {
        key: "rules.no_output",
        takes: "true or false; on = \"run\" only",
        flag: "",
        doc: "Its arguments are recorded; its output is never kept. A held program started \
              inside another command without leading its process group (as in `sh -c \
              'vault read x; echo done'`) writes as that command, which cannot be told apart: \
              its output is not kept at all, whichever restriction the rule names. What \
              another program makes of a held one's output (`aws ... | jq`) is that program's \
              output, and kept.",
        example: Some("true"),
    },
    Setting {
        key: "rules.allow_interpreter",
        takes: "true or false",
        flag: "",
        doc: "Let the rule name an interpreter (a shell, python, perl, node, env and the like), \
              which a rule otherwise refuses: it holds every script and command that \
              interpreter runs, for every user, so anyone could keep their own work out of \
              capture by running it through it. Default false.",
        example: Some("false"),
    },
    Setting {
        key: "rules.not_searchable",
        takes: "true or false",
        flag: "",
        doc: "Recorded, and never in search or command listings: a run's commands and their \
              kept output, or what a terminal shows while the program runs there. Not \
              searchable is not unrecorded: replay and export still show the bytes.",
        example: Some("true"),
    },
];

/// What the `[[rules]]` tables are for, in the example and the annotated configuration.
const RULES_DOC: &str = "Root's rules: what is recorded of a program, restricted, never \
    widened. Read from this file only, when the daemon starts: a change needs a restart. \
    `ttx rule list` shows them, and which paths match nothing now.";

/// The table a dotted key is in, and its name there.
fn split(key: &str) -> (&str, &str) {
    key.rsplit_once('.').unwrap_or(("", key))
}

/// `text` as comment lines of at most 92 columns.
fn comment(out: &mut String, text: &str) {
    let mut line = String::from("#");
    for word in text.split_whitespace() {
        if line.len() + 1 + word.len() > 92 && line.len() > 1 {
            out.push_str(&line);
            out.push('\n');
            line = String::from("#");
        }
        line.push(' ');
        line.push_str(word);
    }
    out.push_str(&line);
    out.push('\n');
}

/// One key's value as the configuration would have it, and where that came from.
struct Row {
    key: &'static str,
    value: toml::Value,
    note: String,
}

/// How the configuration is written out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Each value set, with its source.
    Plain,
    /// Every key, each with what it is for, what it takes, its flag and its default.
    Annotated,
    /// The shipped example: every key at its default, documented, with no sources.
    Example,
}

impl Options {
    /// The configuration the daemon would start with, as TOML with each value's source, after
    /// what the store saved (when it can be read). `annotated` documents every key as well.
    pub fn print(&self, annotated: bool) -> String {
        let mut out = String::from("# ttxd configuration: each value is followed by its source\n");
        match &self.file {
            Some(path) => writeln!(out, "# configuration file: {}", path.display()),
            None => writeln!(
                out,
                "# no configuration file at {DEFAULT_FILE}: built-in defaults"
            ),
        }
        .expect("write to a string");
        let data = self.data_dir.display();
        let mut capture = None;
        match settings::Settings::saved(&self.data_dir) {
            Ok(saved) => capture = saved,
            Err(e) => {
                out += &format!(
                    "# could not read capture settings saved in {data} ({e}): shown without them; \
                 the daemon starts with capture off when it cannot read them\n"
                )
            }
        }
        let mut policy = self.retention;
        let mut saved = retention_policy::Saved::Nothing;
        match retention_policy::load(&self.data_dir, &mut policy) {
            Ok(held) => saved = held,
            Err(e) => {
                out += &format!(
                    "# could not read the retention policy saved in {data} ({e}): shown without it\n"
                )
            }
        }
        if let Err(e) = policy.check() {
            out += &format!("# the daemon would refuse these retention limits: {e}\n");
        }
        let rows = self.rows(&policy, capture, &saved);
        if annotated {
            let defaults = Options::defaults();
            let defaults =
                defaults.rows(&defaults.retention, None, &retention_policy::Saved::Nothing);
            write(&mut out, &rows, &defaults, Shape::Annotated);
            write_rules(&mut out, &self.rules, Shape::Annotated);
        } else {
            write(&mut out, &rows, &[], Shape::Plain);
            write_rules(&mut out, &self.rules, Shape::Plain);
        }
        out
    }

    /// The built-in defaults: no file, no flags.
    fn defaults() -> Options {
        Options::new(
            Cli::parse_from(["ttxd"]),
            Path::new("/nonexistent/ttxd.toml"),
            false,
        )
        .expect("the built-in defaults")
    }

    /// Each key set, with its value and source after `policy` and the `capture` settings the
    /// store saved; a key left unset (`pin` where pin_dir is) has no row.
    fn rows(
        &self,
        policy: &Policy,
        capture: Option<(Level, bool)>,
        saved: &retention_policy::Saved,
    ) -> Vec<Row> {
        let mut rows = Vec::new();
        let mut row = |key: &'static str, source: &str, value: toml::Value| {
            let held = match source {
                "level" | "allow_input" => capture.is_some(),
                _ => saved.holds(source),
            };
            let mut note = if held {
                Source::Saved
            } else {
                self.source(source)
            }
            .name()
            .to_owned();
            if key == TEXT_CAP_KEY && note == "default" {
                note += ": four times raw_cap";
            }
            rows.push(Row { key, value, note });
        };
        let path = |p: &Path| toml::Value::String(p.display().to_string());
        let (level, input) = capture.unwrap_or((self.level, self.allow_input));
        row("data_dir", "data_dir", path(&self.data_dir));
        match &self.pin_dir {
            Some(dir) => row("pin_dir", "pin_dir", path(dir)),
            None => row("pin", "pin_dir", false.into()),
        }
        row("live_upgrades", "live_upgrades", self.live_upgrades.into());
        row("level", "level", level.name().into());
        row("allow_input", "allow_input", input.into());
        row("ssh_scripts", "ssh_scripts", self.ssh_scripts.into());
        row(
            "relay_commands",
            "relay_commands",
            self.relay_commands.clone().into(),
        );
        row(
            "interactive_programs",
            "interactive_programs",
            self.interactive_programs.clone().into(),
        );
        match &self.indexer {
            Some(binary) => row("indexer.path", "indexer", path(binary)),
            None => row("indexer.enabled", "indexer", false.into()),
        }
        row(RAW_CAP_KEY, RAW_CAP_KEY, show_size(policy.raw_cap));
        row(TEXT_CAP_KEY, TEXT_CAP_KEY, show_size(policy.text_cap));
        row(
            "retention.runs_cap",
            "retention.runs_cap",
            show_size(self.runs_cap),
        );
        row(
            "retention.min_free",
            "retention.min_free",
            show_size(self.min_free),
        );
        row(
            "retention.host_log_cap",
            "retention.host_log_cap",
            show_size(self.host_log_cap),
        );
        row(
            "retention.promised_age",
            "retention.promised_age",
            show_age(self.promised_age),
        );
        row(
            "retention.output_cap",
            "retention.output_cap",
            show_size(self.output_cap),
        );
        row(
            "retention.output_max_age",
            "retention.output_max_age",
            show_age(self.output_max_age),
        );
        row(
            "retention.compress",
            "retention.compress",
            self.compress.into(),
        );
        row(
            "retention.output_max",
            "retention.output_max",
            show_size(self.output_max),
        );
        for kind in Kind::ALL {
            let k = kind as usize;
            row(
                KIND_CAP_KEYS[k],
                KIND_CAP_KEYS[k],
                show_size(policy.kind_caps[k]),
            );
            row(
                KIND_AGE_KEYS[k],
                KIND_AGE_KEYS[k],
                show_age(policy.kind_max_ages[k]),
            );
        }
        rows
    }
}

/// The shipped example configuration (`crates/ttxd/systemd/ttxd.toml.example`): every key,
/// documented, at its built-in default. `just config-example` writes it; a test fails when the
/// file differs.
#[cfg(test)]
fn example() -> String {
    let mut out = String::new();
    comment(
        &mut out,
        "ttxd's configuration: copy to /etc/ttx/ttxd.toml (or start ttxd with --config PATH). \
         Written by `just config-example` from the daemon's own table of settings: do not edit \
         it by hand.",
    );
    out.push_str("#\n");
    comment(
        &mut out,
        "Every key is optional; the values shown are the built-in defaults, and a key shown \
         commented out is unset by default. An unknown key is refused. A flag (`ttxd --help`) \
         overrides the file, and a capture level, input permission or retention limit saved \
         with `ttx` or the dashboard overrides both. `ttxd --print-config` shows what the \
         daemon would start with and where each value came from; `ttxd --print-config \
         --annotated` shows this documentation beside it.",
    );
    let defaults = Options::defaults();
    let rows = defaults.rows(&defaults.retention, None, &retention_policy::Saved::Nothing);
    write(&mut out, &rows, &[], Shape::Example);
    write_rules(&mut out, &[], Shape::Example);
    out
}

/// Root's rules in `shape`: those in force, or, where there are none, documented examples
/// commented out (the example file's are always those).
fn write_rules(out: &mut String, rules: &[Rule], shape: Shape) {
    let keys = || SETTINGS.iter().filter(|s| split(s.key).0 == "rules");
    if shape != Shape::Plain {
        out.push('\n');
        comment(out, RULES_DOC);
        for setting in keys() {
            out.push_str("#\n");
            comment(out, &format!("{}: {}", split(setting.key).1, setting.doc));
            comment(out, &format!("Takes {}.", setting.takes));
        }
    }
    if rules.is_empty() {
        if shape == Shape::Plain {
            return;
        }
        // An example of each kind, for root to take up.
        let examples: [&[(&str, &str)]; 2] = [
            &[
                ("on", "\"run\""),
                ("program", "[\"/usr/bin/aws\", \"/usr/bin/vault\"]"),
                ("descendants", "true"),
                ("no_output", "true"),
                ("not_searchable", "true"),
                ("allow_interpreter", "false"),
            ],
            &[
                ("on", "\"terminal\""),
                ("program", "[\"/usr/bin/psql\"]"),
                ("not_searchable", "true"),
            ],
        ];
        for example in examples {
            out.push_str("\n# [[rules]]\n");
            for (key, value) in example {
                writeln!(out, "# {key} = {value}").expect("write to a string");
            }
        }
        return;
    }
    let note = match shape {
        Shape::Example => "",
        _ => "  # file",
    };
    for rule in rules {
        let program: Vec<String> = rule
            .program
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str("\n[[rules]]\n");
        writeln!(out, "on = {}{note}", toml::Value::from(rule.on.name()))
            .and_then(|()| writeln!(out, "program = {}{note}", toml::Value::from(program)))
            .expect("write to a string");
        if rule.on == crate::rules::On::Run {
            writeln!(out, "descendants = {}{note}", rule.descendants)
                .and_then(|()| writeln!(out, "no_output = {}{note}", rule.no_output))
                .expect("write to a string");
        }
        writeln!(out, "not_searchable = {}{note}", rule.not_searchable).expect("write to a string");
    }
}

/// The tables and keys of the file, in `shape`; `defaults` are the built-in values, which an
/// annotated print names beside the ones in force.
fn write(out: &mut String, rows: &[Row], defaults: &[Row], shape: Shape) {
    let documented = shape != Shape::Plain;
    for (table, doc) in TABLES {
        if !table.is_empty() {
            out.push('\n');
            if documented && !doc.is_empty() {
                comment(out, doc);
            }
            writeln!(out, "[{table}]").expect("write to a string");
        }
        for setting in SETTINGS.iter().filter(|s| split(s.key).0 == table) {
            let name = split(setting.key).1;
            // The host's own `ttx`, found beside ttxd, is no default to ship.
            let row = rows
                .iter()
                .find(|r| r.key == setting.key)
                .filter(|_| shape != Shape::Example || setting.example.is_none());
            if documented {
                out.push('\n');
                comment(out, setting.doc);
                comment(out, &format!("Takes {}.", setting.takes));
                let mut said = Vec::new();
                if !setting.flag.is_empty() {
                    said.push(format!("Flag: {}.", setting.flag));
                }
                if shape == Shape::Annotated {
                    said.push(match defaults.iter().find(|r| r.key == setting.key) {
                        Some(d) => format!("Default: {}.", d.value),
                        None => "Default: unset.".into(),
                    });
                }
                if !said.is_empty() {
                    writeln!(out, "# {}", said.join(" ")).expect("write to a string");
                }
            }
            match (row, shape) {
                (Some(row), Shape::Example) => {
                    writeln!(out, "{name} = {}", row.value).expect("write to a string");
                }
                (Some(row), _) => {
                    writeln!(out, "{name} = {}  # {}", row.value, row.note)
                        .expect("write to a string");
                }
                (None, Shape::Plain) => {}
                (None, _) => match setting.example {
                    Some(example) => writeln!(out, "# {name} = {example}"),
                    None => writeln!(out, "# {name} is unset"),
                }
                .expect("write to a string"),
            }
        }
    }
}

/// A size in the largest binary unit that holds it exactly, as `--raw-cap` takes it.
fn show_size(n: u64) -> toml::Value {
    show(
        n,
        &[
            ("T", 1 << 40),
            ("G", 1 << 30),
            ("M", 1 << 20),
            ("K", 1 << 10),
        ],
    )
}

/// An age in the largest unit that holds it exactly, as `--ptys-max-age` takes it.
fn show_age(n: u64) -> toml::Value {
    show(n, &[("d", 86400), ("h", 3600), ("m", 60)])
}

/// `n` in the largest of `units` that holds it exactly, else bare.
fn show(n: u64, units: &[(&str, u64)]) -> toml::Value {
    units
        .iter()
        .find(|&&(_, unit)| n != 0 && n.is_multiple_of(unit))
        .map_or_else(
            || n.to_string(),
            |(name, unit)| format!("{}{name}", n / unit),
        )
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Options from `args`, with `file` as the default configuration file.
    fn parse(args: &[&str], file: &str) -> anyhow::Result<Options> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ttxd.toml");
        std::fs::write(&path, file)?;
        Options::new(
            Cli::try_parse_from(["ttxd"].iter().chain(args))?,
            &path,
            false,
        )
    }

    #[test]
    fn every_key_is_read_with_sizes_and_ages_as_strings_or_numbers() {
        let opts = parse(
            &[],
            r#"
            data_dir = "/srv/ttx"
            pin_dir = "/sys/fs/bpf/other"
            level = "pipes"
            allow_input = true
            relay_commands = ["tmux"]
            [indexer]
            path = "/opt/ttx"
            [attestation]
            terminals = ["foot", "sshd-session"]
            [retention]
            raw_cap = "10G"
            text_cap = 1000
            output_cap = "512M"
            output_max = "4K"
            [retention.pipes]
            max_age = "90m"
            [retention.ptys]
            cap = "2G"
            max_age = 3600
            [retention.shells]
            cap = "6G"
            max_age = "30d"
            "#,
        )
        .expect("configuration");
        assert_eq!(opts.data_dir, Path::new("/srv/ttx"));
        assert_eq!(
            opts.pin_dir.as_deref(),
            Some(Path::new("/sys/fs/bpf/other"))
        );
        assert_eq!((opts.level, opts.allow_input), (Level::Pipes, true));
        assert_eq!(opts.relay_commands, ["tmux"]);
        assert_eq!(opts.indexer.as_deref(), Some(Path::new("/opt/ttx")));
        // `[attestation]`, above, is read and not used: a file from before P71 loads.
        assert_eq!((opts.output_cap, opts.output_max), (512 << 20, 4 << 10));
        assert_eq!(
            opts.retention,
            Policy {
                raw_cap: 10 << 30,
                text_cap: 1000,
                kind_caps: [0, 2 << 30, 6 << 30],
                kind_max_ages: [90 * 60, 3600, 30 * 86400],
                runs_cap: 0,
                short: 0,
            }
        );
        assert!(opts.sources.iter().all(|&(_, s)| s != Source::Flag));

        let off = parse(&[], "pin = false\n[indexer]\nenabled = false\n").expect("off");
        assert_eq!((off.pin_dir, off.indexer), (None, None));
    }

    /// The shipped example, as the crate has it.
    const EXAMPLE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/systemd/ttxd.toml.example");

    #[test]
    fn the_example_file_is_written_from_the_settings() {
        let written = example();
        // `just config-example` rewrites it.
        if std::env::var_os("TTX_WRITE_EXAMPLE").is_some() {
            fs::write(EXAMPLE_PATH, &written).expect("write the example");
        }
        let shipped = fs::read_to_string(EXAMPLE_PATH).expect("read the example");
        assert!(
            shipped == written,
            "{EXAMPLE_PATH} is stale: run `just config-example`"
        );
    }

    #[test]
    fn the_example_file_parses_to_the_defaults_and_names_every_key() {
        let text = fs::read_to_string(EXAMPLE_PATH).expect("read the example");
        let example = parse(&[], &text).expect("example");
        let defaults = parse(&[], "").expect("defaults");
        assert_eq!(example.retention, defaults.retention);
        assert_eq!(
            (
                &example.data_dir,
                &example.pin_dir,
                example.level,
                example.allow_input
            ),
            (
                &defaults.data_dir,
                &defaults.pin_dir,
                defaults.level,
                defaults.allow_input
            )
        );
        assert_eq!(example.ssh_scripts, defaults.ssh_scripts);
        assert_eq!(example.relay_commands, defaults.relay_commands);
        assert_eq!(example.interactive_programs, defaults.interactive_programs);
        assert_eq!(
            (
                example.runs_cap,
                example.min_free,
                example.host_log_cap,
                example.promised_age,
                example.output_cap,
                example.output_max,
                example.output_max_age
            ),
            (
                defaults.runs_cap,
                defaults.min_free,
                defaults.host_log_cap,
                defaults.promised_age,
                defaults.output_cap,
                defaults.output_max,
                defaults.output_max_age
            )
        );
        for setting in SETTINGS {
            let (table, name) = split(setting.key);
            let header = match table {
                "" => 0,
                "rules" => text.find("\n# [[rules]]\n").expect(setting.key),
                table => text.find(&format!("\n[{table}]\n")).expect(setting.key),
            };
            let after = &text[header..];
            let section = &after[..after[1..].find("\n[").map_or(after.len(), |n| n + 1)];
            assert!(
                section.contains(&format!("\n{name} = "))
                    || section.contains(&format!("\n# {name} = ")),
                "{} is not in the example",
                setting.key
            );
        }
    }

    #[test]
    fn every_key_the_file_takes_is_a_documented_setting_and_each_is_taken() {
        // What the parser takes, from its own refusal of an unknown key in each table.
        for table in TABLES.iter().map(|(t, _)| *t).chain(["rules"]) {
            let file = match table {
                "" => "unknown_key = 1\n".to_owned(),
                "rules" => "[[rules]]\nunknown_key = 1\n".to_owned(),
                table => format!("[{table}]\nunknown_key = 1\n"),
            };
            let error = format!("{:#}", parse(&[], &file).err().expect("refused"));
            // serde says `a`, `a` or `b`, or one of `a`, `b`, `c`.
            let expected = error
                .split("expected ")
                .nth(1)
                .unwrap_or_else(|| panic!("{error}"));
            let expected = expected.trim_start_matches("one of ").replace(" or ", ", ");
            for field in expected.split(", ").map(|f| f.trim().trim_matches('`')) {
                let key = match table {
                    "" => field.to_owned(),
                    table => format!("{table}.{field}"),
                };
                let is_table = key == "rules" || TABLES.iter().any(|(t, _)| *t == key);
                assert!(
                    is_table || SETTINGS.iter().any(|s| s.key == key),
                    "{key} is taken but not documented"
                );
            }
        }
        // And each documented one, alone in its table, is taken (a rule's are taken together,
        // as the example's rules, below).
        for setting in SETTINGS.iter().filter(|s| split(s.key).0 != "rules") {
            let (table, name) = split(setting.key);
            let value = setting.example.unwrap_or(match setting.takes {
                SIZE => "\"1G\"",
                AGE | PROMISE => "\"1d\"",
                _ => "",
            });
            let value = match (setting.key, value) {
                (_, v) if !v.is_empty() => v,
                ("level", _) => "\"pipes\"",
                ("allow_input" | "live_upgrades" | "ssh_scripts", _) => "true",
                ("relay_commands", _) => "[\"tmux\"]",
                ("interactive_programs", _) => "[\"kitty\"]",
                ("attestation.terminals", _) => "[\"kitty\"]",
                ("retention.output_max", _) => "\"4K\"",
                _ => "\"/srv/x\"",
            };
            let file = match table {
                "" => format!("{name} = {value}\n"),
                table => format!("[{table}]\n{name} = {value}\n"),
            };
            if let Err(e) = parse(&[], &file) {
                // Only the host's lack of a `ttx` beside ttxd may refuse one.
                assert!(
                    format!("{e:#}").contains("no ttx beside ttxd"),
                    "{}: {e:#}",
                    setting.key
                );
            }
        }
    }

    #[test]
    fn running_settings_report_live_overrides_without_changing_startup_values() {
        let mut rows = parse(&[], "").unwrap().listing();
        effective(
            &mut rows,
            &ttx_api::v1::StorageStatus {
                level: "shells".into(),
                input: true,
                raw_cap_bytes: 1 << 30,
                ..Default::default()
            },
        );
        let value = |key| rows.iter().find(|r| r.key == key).unwrap().value.clone();
        assert_eq!(value("level"), "shells");
        assert_eq!(value("allow_input"), "true");
        assert_eq!(value(RAW_CAP_KEY), show_size(1 << 30).as_str().unwrap());
    }

    #[test]
    fn the_listing_has_every_key_and_each_rule() {
        let keys = |opts: &Options| -> Vec<String> {
            opts.listing().into_iter().map(|row| row.key).collect()
        };
        let none = keys(&parse(&[], "pin = false\n").expect("no rules"));
        for setting in SETTINGS {
            let key = setting.key;
            if split(key).0 != "rules" && key != "attestation.terminals" {
                assert!(none.iter().any(|k| k == key), "{key} is not listed");
            }
        }
        assert_eq!(none.last().map(String::as_str), Some("rules"));
        let opts = parse(
            &[],
            "[[rules]]\non = \"run\"\nprogram = [\"/usr/bin/true\"]\nno_output = true\n",
        )
        .expect("a rule");
        let listed = opts.listing();
        let program = listed
            .iter()
            .find(|row| row.key == "rules.1.program")
            .expect("the rule's program");
        assert_eq!(
            (program.value.as_str(), program.source.as_str()),
            ("/usr/bin/true", "file")
        );
        assert!(!program.doc.is_empty());
        assert!(
            listed
                .iter()
                .any(|row| row.key == "pin" && row.value == "true")
        );
    }

    #[test]
    fn the_examples_rules_taken_up_are_rules_and_print_back() {
        let text = fs::read_to_string(EXAMPLE_PATH).expect("read the example");
        let rules = &text[text.find("\n# [[rules]]\n").expect("rules")..];
        let taken: String = rules
            .lines()
            .filter_map(|line| line.strip_prefix("# "))
            .filter(|line| line.starts_with("[[rules]]") || line.contains(" = "))
            .map(|line| format!("{line}\n"))
            .collect();
        let opts = parse(&[], &taken).expect("the example's rules");
        assert_eq!(opts.rules.len(), 2);
        assert_eq!(
            opts.rules[0].program,
            [Path::new("/usr/bin/aws"), Path::new("/usr/bin/vault")]
        );
        assert!(opts.rules[0].no_output && opts.rules[0].descendants);
        assert_eq!(opts.rules[1].on, crate::rules::On::Terminal);
        // Printed, they read back the same.
        let data = tempfile::tempdir().expect("store");
        let store = data.path().to_str().expect("utf-8 path");
        let printed = parse(&["--data-dir", store], &taken)
            .expect("options")
            .print(false);
        assert!(
            printed.contains("[[rules]]\non = \"run\"  # file\n"),
            "{printed}"
        );
        assert_eq!(parse(&[], &printed).expect("printed").rules, opts.rules);
        let error = format!(
            "{:#}",
            parse(&[], "[[rules]]\non = \"run\"\nprogram = [\"/a\"]\n")
                .err()
                .expect("refused")
        );
        assert!(error.contains("rules[0] in "), "{error}");
    }

    #[test]
    fn each_settings_flag_is_one_ttxd_takes() {
        use clap::CommandFactory;
        let cli = Cli::command();
        for setting in SETTINGS.iter().filter(|s| !s.flag.is_empty()) {
            let long = setting.flag.trim_start_matches("--");
            assert!(
                cli.get_arguments().any(|a| a.get_long() == Some(long)),
                "{}: no flag {}",
                setting.key,
                setting.flag
            );
        }
    }

    #[test]
    fn the_annotated_configuration_documents_every_key_beside_its_value() {
        let data = tempfile::tempdir().expect("store");
        let store = data.path().to_str().expect("utf-8 path");
        let printed = parse(&["--data-dir", store, "--no-pin"], "level = \"pipes\"\n")
            .expect("options")
            .print(true);
        for line in [
            "# What is recorded at first",
            "# Flag: --level. Default: \"ptys\".\nlevel = \"pipes\"  # file\n",
            "# Flag: --pin-dir. Default: \"/sys/fs/bpf/ttx\".\n# pin_dir is unset\n",
            "pin = false  # flag\n",
            "# Flag: --text-cap. Default: \"80G\".\ntext_cap = \"80G\"  # default: four times",
        ] {
            assert!(printed.contains(line), "{line:?} in\n{printed}");
        }
    }

    #[test]
    fn stable_hooks_require_pinning_and_are_opt_in() {
        let enabled = "live_upgrades = true";
        assert!(!parse(&[], "").unwrap().live_upgrades);
        assert!(parse(&["--live-upgrades"], "").unwrap().live_upgrades);
        let file = parse(&["--stage-upgrade"], enabled).unwrap();
        assert!(file.live_upgrades && file.stage_upgrade);
        assert!(file.print(false).contains("live_upgrades = true"));
        assert!(parse(&["--stage-upgrade"], "").is_err());
        assert!(parse(&[], "pin = false\nlive_upgrades = true").is_err());
        assert!(!parse(&["--no-pin"], enabled).unwrap().live_upgrades);
    }

    #[test]
    fn unknown_keys_and_bad_values_are_refused_with_their_line() {
        for (file, said) in [
            ("bogus = 1\n", "unknown field `bogus`"),
            (
                "[retention.ptys]\nmax_size = \"1G\"\n",
                "unknown field `max_size`",
            ),
            ("[retention]\nraw_cap = \"lots\"\n", "line 2"),
            ("[retention.shells]\nmax_age = \"1w\"\n", "expected an age"),
            ("[retention]\nraw_cap = -1\n", "expected a size"),
            ("level = \"all\"\n", "expected pipes, ptys or shells"),
            ("[retention]\noutput_max = 1\n", "retention.output_max"),
            (
                "pin = false\npin_dir = \"/x\"\n",
                "pin_dir is set but pin = false",
            ),
            (
                "[indexer]\nenabled = false\npath = \"/x\"\n",
                "indexer.enabled",
            ),
        ] {
            let error = format!("{:#}", parse(&[], file).err().expect(file));
            assert!(error.contains(said), "{file}: {error}");
        }
    }

    #[test]
    fn a_missing_default_file_is_defaults_and_a_missing_given_one_is_an_error() {
        let cli = |args: &[&str]| Cli::try_parse_from(["ttxd"].iter().chain(args)).unwrap();
        let none = Path::new("/nonexistent/ttxd.toml");
        let opts = Options::new(cli(&[]), none, false).expect("defaults");
        assert_eq!(opts.file, None);
        assert!(opts.sources.iter().all(|&(_, s)| s == Source::Default));
        assert_eq!(opts.retention.raw_cap, 20 << 30);
        assert!(Options::new(cli(&["--config", "/nonexistent/given.toml"]), none, false).is_err());
    }

    #[test]
    fn root_reads_only_a_file_root_alone_could_have_written() {
        assert_eq!(trusted(0, 0o100644), Ok(()));
        assert_eq!(trusted(0, 0o40755), Ok(()));
        assert!(trusted(1000, 0o100644).is_err());
        assert!(trusted(0, 0o100664).is_err());
        assert!(trusted(0, 0o41777).is_err());
        // A temporary file is either another user's or in a directory anyone may write.
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("ttxd.toml");
        fs::write(&path, "level = \"pipes\"\n").unwrap();
        assert_eq!(read(&path, false).expect("lax read"), "level = \"pipes\"\n");
        let refused = read(&path, true).expect_err("strict read");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
    }

    #[test]
    fn an_indexer_enabled_without_one_beside_ttxd_is_an_error() {
        if indexer::default_binary().is_none() {
            let error = parse(&[], "[indexer]\nenabled = true\n")
                .err()
                .expect("refused");
            assert!(
                format!("{error:#}").contains("set indexer.path"),
                "{error:#}"
            );
        }
    }

    #[test]
    fn what_the_store_saved_wins_and_only_what_the_dashboard_may_set_is_saved() {
        let data = tempfile::tempdir().expect("tempdir");
        let set = |key: &str, value: Option<&str>| {
            save(data.path(), &[(key.to_owned(), value.map(str::to_owned))])
        };
        // No path, and nothing that does not read, is kept.
        assert!(set("indexer.path", Some("/bin/sh")).is_err());
        assert!(set("data_dir", Some("/tmp")).is_err());
        assert!(set("retention.output_cap", Some("lots")).is_err());
        assert!(set("retention.output_max", Some("1")).is_err());
        assert!(!data.path().join(SAVED_FILE).exists());
        set("interactive_programs", Some("kitty, tmux: server")).expect("save");
        set("retention.output_cap", Some("2G")).expect("save");
        assert!(set("retention.output_max_age", Some("soon")).is_err());
        set("retention.output_max_age", Some("3d")).expect("save an age");
        set("retention.runs_cap", Some("3G")).expect("save a cap for runs");
        let started = || {
            let mut options = parse(
                &["--interactive-programs", "foot"],
                "relay_commands = [\"ssh\"]",
            )
            .expect("parse");
            options.data_dir = data.path().to_owned();
            options.apply_saved().map(|()| options)
        };
        let options = started().expect("saved settings read");
        assert_eq!(options.interactive_programs, ["kitty", "tmux: server"]);
        assert_eq!(options.output_cap, 2 << 30);
        assert_eq!(options.output_max_age, 3 * 86400);
        assert_eq!(options.runs_cap, 3 << 30);
        assert_eq!(options.relay_commands, ["ssh"]);
        assert_eq!(options.source("interactive_programs"), Source::Saved);
        assert_eq!(options.source("relay_commands"), Source::File);
        // Unset, a key is the flag's again.
        set("interactive_programs", None).expect("unset");
        assert_eq!(started().expect("read").interactive_programs, ["foot"]);
        assert!(!data.path().join(format!("{SAVED_FILE}.new")).exists());
        // A saved file written by hand that names anything else is not used at all: no path
        // reaches a start from the store, however it is spelt.
        for other in [
            "data_dir = \"/elsewhere\"\n",
            "[indexer]\npath = \"/bin/sh\"\n",
            "indexer.path = \"/bin/sh\"\n",
            "indexer = { path = \"/bin/sh\" }\n",
            "\"retention.output_cap\" = \"2G\"\n",
            "[[rules]]\nprogram = \"/bin/sh\"\n",
            "[retention]\nraw_cap = \"1G\"\n",
            "[retention.pipes]\ncap = \"1G\"\n",
            "pin_dir = \"/elsewhere\"\n",
        ] {
            fs::write(data.path().join(SAVED_FILE), other).expect("write");
            assert!(started().is_err(), "{other}");
        }
        // And saving over it replaces it.
        set("relay_commands", Some("")).expect("save");
        assert!(started().expect("read").relay_commands.is_empty());
    }

    #[test]
    fn a_flag_beats_the_file_and_the_file_beats_the_default() {
        let file = "level = \"shells\"\ndata_dir = \"/srv/ttx\"\n[retention]\nraw_cap = \"8G\"\n\
                    [retention.ptys]\ncap = \"1G\"\n";
        let opts = parse(&["--level", "pipes", "--raw-cap", "4G"], file).expect("options");
        assert_eq!(opts.level, Level::Pipes);
        assert_eq!(opts.data_dir, Path::new("/srv/ttx"));
        assert_eq!(opts.retention.raw_cap, 4 << 30);
        // An unset text cap follows the raw cap wherever that was set.
        assert_eq!(opts.retention.text_cap, 16 << 30);
        assert_eq!(opts.retention.kind_caps, [0, 1 << 30, 0]);
        let source = |key| opts.source(key);
        assert_eq!(source("level"), Source::Flag);
        assert_eq!(source("data_dir"), Source::File);
        assert_eq!(source("retention.ptys.cap"), Source::File);
        assert_eq!(source("retention.output_cap"), Source::Default);
        // Flags that only switch something off or on still beat the file.
        let flags = parse(
            &["--no-pin", "--no-indexer"],
            "pin_dir = \"/x\"\n[indexer]\npath = \"/y\"\n",
        )
        .expect("options");
        assert_eq!((flags.pin_dir, flags.indexer), (None, None));
    }

    #[test]
    fn the_flags_scripts_start_the_daemon_with_still_parse() {
        // The installed daemon's, which `scripts/deploy.sh` restarts it with.
        let installed = parse(
            &[
                "--no-pin",
                "--allow-input",
                "--record-commands",
                "--record-command-output",
            ],
            "",
        )
        .expect("installed flags");
        assert_eq!(installed.pin_dir, None);
        assert_eq!(
            (installed.level, installed.allow_input),
            (Level::Pipes, true)
        );
        // scripts/kvm/*.sh and `just root-smoke`.
        for args in [
            &[
                "--data-dir",
                "/var/lib/ttx",
                "--pin-dir",
                "/sys/fs/bpf/ttx",
                "--no-indexer",
                "--level",
                "pipes",
            ][..],
            &[
                "--data-dir",
                "/tmp/other",
                "--pin-dir",
                "/sys/fs/bpf/ttx",
                "--no-indexer",
            ],
            &[
                "--data-dir",
                "/var/lib/ttx",
                "--no-pin",
                "--indexer",
                "/bin/ttx",
            ],
            &["--data-dir", "/var/lib/ttx", "--no-pin", "--no-indexer"],
            &[
                "--data-dir",
                "/var/lib/ttx",
                "--pin-dir",
                "/sys/fs/bpf/ttx",
                "--no-indexer",
                "--level",
                "shells",
            ],
            &[
                "--data-dir",
                "/var/lib/ttx",
                "--pin-dir",
                "/sys/fs/bpf/ttx",
                "--no-indexer",
                "--level",
                "pipes",
                "--allow-input",
                "--relay-commands",
                "tmux,,screen",
            ],
            &[
                "--data-dir",
                "/tmp/run/store",
                "--no-pin",
                "--level",
                "pipes",
                "--raw-cap",
                "64M",
            ],
        ] {
            parse(args, "").unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
        // The last of two flags that set one thing wins, and a flag may repeat (TTXD_EXTRA).
        let last = |args: &[&str]| parse(args, "").expect("flags");
        assert_eq!(
            last(&["--record-commands", "--level", "ptys"]).level,
            Level::Ptys
        );
        assert_eq!(
            last(&["--level", "ptys", "--record-commands"]).level,
            Level::Pipes
        );
        assert_eq!(
            last(&["--no-pin", "--pin-dir", "/p"]).pin_dir.as_deref(),
            Some(Path::new("/p"))
        );
        assert_eq!(last(&["--pin-dir", "/p", "--no-pin"]).pin_dir, None);
        assert_eq!(last(&["--indexer", "/i", "--no-indexer"]).indexer, None);
        assert_eq!(
            last(&["--raw-cap", "1G", "--raw-cap", "2G"])
                .retention
                .raw_cap,
            2 << 30
        );
        assert!(last(&["--allow-input", "--allow-input"]).allow_input);
    }

    #[test]
    fn per_kind_limits_are_read_from_flags_and_absent_ones_are_none() {
        let opts = parse(
            &[
                "--raw-cap",
                "10G",
                "--shells-cap",
                "6G",
                "--pipes-cap",
                "0",
                "--ptys-max-age",
                "30d",
                "--pipes-max-age",
                "90m",
                "--relay-commands",
                "tmux,,screen",
            ],
            "",
        )
        .expect("flags");
        assert_eq!(opts.relay_commands, ["tmux", "screen"]);
        assert_eq!(
            opts.retention,
            Policy {
                raw_cap: 10 << 30,
                text_cap: 40 << 30,
                kind_caps: [0, 0, 6 << 30],
                kind_max_ages: [90 * 60, 30 * 86400, 0],
                runs_cap: 0,
                short: 0,
            }
        );
        assert_eq!(
            parse(&[], "").expect("defaults").retention.kind_caps,
            [0; 3]
        );
        for wrong in [
            &["--shells-cap"][..],
            &["--ptys-cap", "lots"],
            &["--pipes-max-age", "1w"],
            &["--files-cap", "1G"],
            &["--shells-size", "1G"],
            &["--output-max", "1"],
            &["--level", "all"],
        ] {
            assert!(parse(wrong, "").is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn the_printed_configuration_names_each_source_and_reads_back() {
        let data = tempfile::tempdir().expect("store");
        let store = data.path().to_str().expect("utf-8 path");
        let file = "[retention]\noutput_max = \"4K\"\n[retention.ptys]\nmax_age = \"30d\"\n";
        let print_with = |args: &[&str]| {
            let mut all = vec!["--data-dir", store];
            all.extend(args);
            parse(&all, file).expect("options").print(false)
        };
        let printed = print_with(&["--raw-cap", "5G", "--shells-cap", "1G"]);
        for line in [
            "data_dir = \"",
            "level = \"ptys\"  # default\n",
            "raw_cap = \"5G\"  # flag\n",
            "text_cap = \"20G\"  # default: four times raw_cap\n",
            "output_max = \"4K\"  # file\n",
            "[retention.ptys]\ncap = \"0\"  # default\nmax_age = \"30d\"  # file\n",
            "[retention.shells]\ncap = \"1G\"  # flag\n",
        ] {
            assert!(printed.contains(line), "{line:?} in\n{printed}");
        }
        // What `print` writes is a configuration file that gives the same options.
        let again = parse(&[], &printed).expect("printed configuration");
        let first = parse(
            &["--data-dir", store, "--raw-cap", "5G", "--shells-cap", "1G"],
            file,
        )
        .expect("options");
        assert_eq!(again.retention, first.retention);
        assert_eq!(
            (again.level, again.output_max),
            (first.level, first.output_max)
        );

        // What the store saved wins, and says so.
        std::fs::write(data.path().join("settings"), "level shells\ninput on\n").unwrap();
        std::fs::write(data.path().join("retention-policy"), "v1\n7\n8\n").unwrap();
        let printed = print_with(&["--level", "pipes"]);
        for line in [
            "level = \"shells\"  # saved in store\n",
            "allow_input = true  # saved in store\n",
            "raw_cap = \"7\"  # saved in store\n",
            "text_cap = \"8\"  # saved in store\n",
            "max_age = \"30d\"  # file\n",
        ] {
            assert!(printed.contains(line), "{line:?} in\n{printed}");
        }
        std::fs::write(data.path().join("settings"), "nonsense").unwrap();
        assert!(print_with(&[]).contains("# could not read capture settings saved in"));
    }
}
