//! The same pin decision at deployment and at startup. Only startup may take
//! the pin lock, consume a handoff or open a reader on the rings.
use std::fs;
use std::ops::BitXor;
use std::path::Path;

use anyhow::Context;
use ttx_bpf::{Capture, Level, loader};

use crate::{PINNED_OBJECT_ID, config::Options, rebuild, reset, runs::Runs, settings::Settings};

/// The loaded object and the user slice it was told to follow.
pub(super) fn pin_id(object_id: u64) -> u64 {
    object_id.bitxor(loader::user_slice_id().rotate_left(17))
}

pub(super) enum Pins {
    Incomplete,
    Drain(&'static str),
    Reuse,
    Upgrade(String),
    KeepMode,
}

pub(super) struct Plan<'a> {
    pub dir: &'a Path,
    pub action: Pins,
    pub dispatcher: Option<&'static [u8]>,
}

struct Commands {
    active_destinations: Option<u64>,
    handoff_pending: bool,
    queued_commands: Option<bool>,
}

impl Commands {
    fn sample(dir: Option<&Path>, data: &Path) -> std::io::Result<Self> {
        Ok(Self {
            active_destinations: dir.and_then(|d| Capture::pinned_destinations(d).ok()),
            handoff_pending: Runs::handoff_pending(data)?,
            queued_commands: dir.and_then(|d| Capture::pinned_commands_pending(d).ok()),
        })
    }

    fn idle(&self) -> bool {
        self.active_destinations == Some(0)
            && !self.handoff_pending
            && self.queued_commands == Some(false)
    }
}

impl<'a> Plan<'a> {
    pub fn new(dir: &'a Path, data: &Path, level: Level, enabled: bool) -> anyhow::Result<Self> {
        Self::select(dir, data, level, enabled, || {
            Commands::sample(Some(dir), data).is_ok_and(|work| work.idle())
        })
    }

    fn select(
        dir: &'a Path,
        data: &Path,
        level: Level,
        enabled: bool,
        idle: impl FnOnce() -> bool,
    ) -> anyhow::Result<Self> {
        let dispatcher = (enabled && level != Level::Shells).then(ttx_bpf_object::dispatcher);
        if !Capture::programs_pinned(dir) {
            return Ok(Self {
                dir,
                action: Pins::Incomplete,
                dispatcher,
            });
        }
        let marker = match fs::read_to_string(data.join(PINNED_OBJECT_ID)) {
            Ok(marker) => Some(marker),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).context("read installed capture identity"),
        };
        let marker = marker.as_deref().map(str::trim);
        let object = ttx_bpf_object::object();
        let id = loader::object_id(object);
        let live = marker.is_some_and(|s| s.starts_with("live-"));
        let same = if live {
            loader::live::current(dir).context("verify installed capture selector")? == id
        } else {
            marker.and_then(|s| s.parse().ok()) == Some(pin_id(id))
        };
        let decide = |front| pins(dir, marker, same, level, front);
        let mut action = decide(dispatcher);

        // A bad current map is a repairable open error. Treating it as
        // an older build could discard the very rings we want to resume.
        // A matching live seal has already verified every shared map.
        if same && !(live && matches!(action, Pins::Reuse)) {
            loader::check_pinned_maps(dir, object, live)
                .context("verify installed capture maps")?;
        }

        // A managed service reads the edited configuration even on
        // rollback. If a writer arrived or completed after preflight,
        // resume the installed mode so its queues can drain.
        if level != Level::Shells
            && matches!(action, Pins::Drain(_))
            && !idle()
            && matches!(
                decide((!enabled).then(ttx_bpf_object::dispatcher)),
                Pins::Reuse
            )
        {
            action = Pins::KeepMode;
        }
        Ok(Self {
            dir,
            action,
            dispatcher,
        })
    }

    fn stage(&self) -> anyhow::Result<()> {
        let Pins::Upgrade(marker) = &self.action else {
            anyhow::bail!("no compatible capture upgrade to stage");
        };
        loader::live::stage(
            self.dir,
            ttx_bpf_object::object(),
            ttx_bpf_object::dispatcher(),
            marker,
        )
        .context("stage compatible capture programs")
    }

    /// Only under the pin lock. The previous daemon's clean stop is still
    /// intact, so a rejected program can be retried or rolled back.
    pub fn prepare(&mut self) -> anyhow::Result<()> {
        if matches!(self.action, Pins::KeepMode) {
            eprintln!(
                "ttxd: keeping the current hooks until command capture is idle, retry the mode change later"
            );
            self.action = Pins::Reuse;
        }
        if matches!(self.action, Pins::Upgrade(_)) {
            self.stage()?;
            loader::live::activate(self.dir, loader::object_id(ttx_bpf_object::object()))
                .context("switch capture programs")?;
            eprintln!("ttxd: switched capture programs on the existing rings");
            self.action = Pins::Reuse;
        }
        Ok(())
    }
}

/// Decide with the effective level, including root's persisted override.
fn pins(
    dir: &Path,
    marker: Option<&str>,
    same: bool,
    level: Level,
    dispatcher: Option<&[u8]>,
) -> Pins {
    if !Capture::pins_complete(dir) {
        return Pins::Incomplete;
    }
    if !Capture::current_pins(dir) || !dir.join(loader::RULE_FILES_MAP).exists() {
        return Pins::Drain("required maps or links are missing");
    }
    if level == Level::Shells {
        return Pins::Drain("shells level requires detached hooks");
    }
    let Some(text) = marker else {
        return Pins::Drain("missing or invalid pin fingerprint");
    };
    let object = ttx_bpf_object::object();
    if let Some(front) = dispatcher {
        if !text.starts_with("live-") {
            return Pins::Drain("install stable capture hooks");
        }
        if !loader::live::fingerprint(dir, object, front).is_ok_and(|seal| seal == text) {
            return Pins::Drain("capture ABI, user slice or pinned maps changed");
        }
        return if same {
            Pins::Reuse
        } else {
            Pins::Upgrade(text.to_owned())
        };
    }
    match text.parse::<u64>() {
        Ok(_) if same => Pins::Reuse,
        Ok(_) => Pins::Drain("eBPF object or user slice changed"),
        Err(_) if text.starts_with("live-") => Pins::Drain("remove stable capture hooks"),
        Err(_) => Pins::Drain("missing or invalid pin fingerprint"),
    }
}

/// A staging process can run beside a recorder but never beside another
/// stager or a startup that might change the selector or replace the pins.
pub(super) fn stage_lock(dir: &Path) -> anyhow::Result<super::PinsLock> {
    super::lock_pins(&Path::new(super::PIN_LOCK_DIR).join("upgrade"), dir)
}

pub(super) fn stage(opts: &Options) -> anyhow::Result<()> {
    let dir = opts.pin_dir.as_deref().context("missing pin directory")?;
    let _lock = stage_lock(dir)?;
    let level = Settings::load(&opts.data_dir, opts.level, opts.allow_input)?.level;
    Plan::new(dir, &opts.data_dir, level, opts.live_upgrades)?.stage()
}

/// Report facts from the candidate binary and live maps. A missing count
/// (including a legacy map) must never be interpreted as an idle recorder.
pub(super) fn check(opts: &Options) -> anyhow::Result<()> {
    let data = &opts.data_dir;
    anyhow::ensure!(data.is_dir(), "recording store is missing");
    anyhow::ensure!(!reset::due(data), "store reset pending");
    anyhow::ensure!(!rebuild::due(data), "index rebuild pending");
    opts.check_start()?;
    let level = Settings::load(data, opts.level, opts.allow_input)
        .context("read saved capture settings")?
        .level;
    let object = loader::object_id(ttx_bpf_object::object());
    let dir = opts.pin_dir.as_deref();
    let work = Commands::sample(dir, data)?;
    let mut upgrade = false;
    let mut keep_mode = false;
    let replacement = match dir {
        None => Some("pinning disabled"),
        Some(dir) => {
            match Plan::select(dir, data, level, opts.live_upgrades, || work.idle())?.action {
                Pins::Incomplete => Some("incomplete pin set"),
                Pins::Drain(reason) => Some(reason),
                Pins::Reuse => None,
                Pins::KeepMode => {
                    keep_mode = true;
                    None
                }
                Pins::Upgrade(_) => {
                    upgrade = true;
                    None
                }
            }
        }
    };
    let plan = serde_json::json!({
        "data_dir": data,
        "pin_dir": dir,
        "level": level.name(),
        "output_max_bytes": opts.output_max,
        "object": format!("{object:016x}"),
        "replacement": replacement,
        "live_upgrade": upgrade,
        "mode_deferred": keep_mode,
        "byte_map": dir.and_then(|d| Capture::pinned_byte_map_id(d).ok()),
        "active_destinations": work.active_destinations,
        "handoff_pending": work.handoff_pending,
        "queued_commands": work.queued_commands,
    });
    println!("{plan}");
    Ok(())
}
