//! ttxd's settings: built-in defaults, then the configuration file (`/etc/ttx/ttxd.toml`, or
//! `--config`), then flags. What root saves in the store (`ttx capture level`, the dashboard's
//! retention limits) wins over all three when the daemon starts; `--print-config` shows each
//! value with where it came from.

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
    /// Commands taken as relays to another terminal [default: built-in list]
    #[arg(long, value_name = "A,B", help_heading = "Capture")]
    relay_commands: Option<String>,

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
    /// Kept output one user's runs may hold [default: 1G]
    #[arg(long, value_name = "SIZE", value_parser = size, help_heading = "Storage and retention")]
    output_cap: Option<u64>,
    /// Output kept per destination of a run, half its start and half its end [default: 256K]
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
    #[serde(default, deserialize_with = "level_key")]
    level: Option<Level>,
    allow_input: Option<bool>,
    relay_commands: Option<Vec<String>>,
    #[serde(default)]
    indexer: IndexerFile,
    #[serde(default)]
    retention: RetentionFile,
}

/// The file's `[indexer]` table.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexerFile {
    path: Option<PathBuf>,
    enabled: Option<bool>,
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
    output_cap: Option<u64>,
    #[serde(default, deserialize_with = "size_key")]
    output_max: Option<u64>,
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
    /// The `ttx` binary whose `__indexd` indexes the store, if any.
    pub indexer: Option<PathBuf>,
    /// Retention's limits before a saved policy.
    pub retention: Policy,
    /// Whether administrators may have the daemon type into observed terminals, at first.
    pub allow_input: bool,
    /// What is recorded, at first.
    pub level: Level,
    /// Bytes kept of each destination's output: half its start, half its end.
    pub output_max: u64,
    /// Bytes of kept output one user's runs may hold.
    pub output_cap: u64,
    /// Print the configuration instead of starting.
    pub print_only: bool,
    /// The configuration file read, if one was.
    file: Option<PathBuf>,
    /// Each file key's source, before what the store saved.
    sources: Vec<(&'static str, Source)>,
}

impl Options {
    /// The daemon's command line, and the configuration file it names or the default one.
    pub fn from_env() -> anyhow::Result<Options> {
        // SAFETY: geteuid has no preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        Options::new(Cli::parse(), Path::new(DEFAULT_FILE), root)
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
        if cli.record_commands {
            eprintln!(
                "ttxd: --record-commands and --record-command-output mean --level pipes, which \
                 keeps commands' output too"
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
        let relay_commands = cli.relay_commands.map(|list| {
            list.split(',')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect()
        });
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
            relay_commands: pick(
                s,
                "relay_commands",
                live::RELAY_COMMANDS.iter().map(|&c| c.to_owned()).collect(),
                file.relay_commands,
                relay_commands,
            ),
            indexer: pick(
                s,
                "indexer",
                indexer::default_binary(),
                file_indexer,
                cli.no_indexer.then_some(None).or(cli.indexer.map(Some)),
            ),
            output_cap: pick(
                s,
                "retention.output_cap",
                1 << 30,
                r.output_cap,
                cli.output_cap,
            ),
            output_max: pick(
                s,
                "retention.output_max",
                256 << 10,
                r.output_max,
                cli.output_max,
            ),
            retention,
            print_only: cli.print_config,
            file: path,
            sources: std::mem::take(s),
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

impl Options {
    /// The configuration the daemon would start with, as TOML with each value's source, after
    /// what the store saved (when it can be read).
    pub fn print(&self) -> String {
        let opts = self;
        let mut out = String::from("# ttxd configuration: each value is followed by its source\n");
        match &opts.file {
            Some(path) => writeln!(out, "# configuration file: {}", path.display()),
            None => writeln!(
                out,
                "# no configuration file at {DEFAULT_FILE}: built-in defaults"
            ),
        }
        .expect("write to a string");
        let data = opts.data_dir.display();
        let mut capture = None;
        match settings::Settings::saved(&opts.data_dir) {
            Ok(saved) => capture = saved,
            Err(e) => {
                out += &format!(
                    "# could not read capture settings saved in {data} ({e}): shown without them; \
                 the daemon starts with capture off when it cannot read them\n"
                )
            }
        }
        let mut policy = opts.retention;
        let mut saved = retention_policy::Saved::Nothing;
        match retention_policy::load(&opts.data_dir, &mut policy) {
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
        let source = |key: &str| {
            let saved = match key {
                "level" | "allow_input" => capture.is_some(),
                _ => saved.holds(key),
            };
            if saved {
                Source::Saved
            } else {
                opts.source(key)
            }
        };
        let line = |out: &mut String, key: &str, short: &str, value: toml::Value| {
            let mut note = source(key).name().to_owned();
            if key == TEXT_CAP_KEY && note == "default" {
                note += ": four times raw_cap";
            }
            writeln!(out, "{short} = {value}  # {note}").expect("write to a string");
        };
        let path = |p: &Path| toml::Value::String(p.display().to_string());
        let (level, input) = capture.unwrap_or((opts.level, opts.allow_input));
        let o = &mut out;
        line(o, "data_dir", "data_dir", path(&opts.data_dir));
        match &opts.pin_dir {
            Some(dir) => line(o, "pin_dir", "pin_dir", path(dir)),
            None => line(o, "pin_dir", "pin", false.into()),
        }
        line(o, "level", "level", level.name().into());
        line(o, "allow_input", "allow_input", input.into());
        line(
            o,
            "relay_commands",
            "relay_commands",
            opts.relay_commands.clone().into(),
        );
        o.push_str("\n[indexer]\n");
        match &opts.indexer {
            Some(binary) => line(o, "indexer", "path", path(binary)),
            None => line(o, "indexer", "enabled", false.into()),
        }
        o.push_str("\n[retention]\n");
        line(o, RAW_CAP_KEY, "raw_cap", show_size(policy.raw_cap));
        line(o, TEXT_CAP_KEY, "text_cap", show_size(policy.text_cap));
        line(
            o,
            "retention.output_cap",
            "output_cap",
            show_size(opts.output_cap),
        );
        line(
            o,
            "retention.output_max",
            "output_max",
            show_size(opts.output_max),
        );
        for kind in Kind::ALL {
            let k = kind as usize;
            writeln!(o, "\n[retention.{}]", kind.name()).expect("write to a string");
            line(o, KIND_CAP_KEYS[k], "cap", show_size(policy.kind_caps[k]));
            line(
                o,
                KIND_AGE_KEYS[k],
                "max_age",
                show_age(policy.kind_max_ages[k]),
            );
        }
        out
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
        assert_eq!((opts.output_cap, opts.output_max), (512 << 20, 4 << 10));
        assert_eq!(
            opts.retention,
            Policy {
                raw_cap: 10 << 30,
                text_cap: 1000,
                kind_caps: [0, 2 << 30, 6 << 30],
                kind_max_ages: [90 * 60, 3600, 30 * 86400],
            }
        );
        assert!(opts.sources.iter().all(|&(_, s)| s != Source::Flag));

        let off = parse(&[], "pin = false\n[indexer]\nenabled = false\n").expect("off");
        assert_eq!((off.pin_dir, off.indexer), (None, None));
    }

    #[test]
    fn the_example_file_parses_to_the_defaults() {
        let example = parse(&[], include_str!("../systemd/ttxd.toml.example")).expect("example");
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
        assert_eq!(example.relay_commands, defaults.relay_commands);
        assert_eq!(
            (example.output_cap, example.output_max),
            (defaults.output_cap, defaults.output_max)
        );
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
            parse(&all, file).expect("options").print()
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
