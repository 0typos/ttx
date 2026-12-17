//! The same pin decision at deployment and at startup. Only startup may take
//! the pin lock, consume a handoff or open a reader on the rings.
use std::fs;
use std::ops::BitXor;
use std::path::Path;

use anyhow::Context;
use ttx_bpf::{Capture, Level, loader};

use crate::{PINNED_OBJECT_ID, config::Options, reset, runs::Runs, settings::Settings};

/// The loaded object and the user slice it was told to follow.
pub(super) fn pin_id(object_id: u64) -> u64 {
    object_id.bitxor(loader::user_slice_id().rotate_left(17))
}

/// Only a complete old set can be drained before replacement.
pub(super) enum Pins {
    Incomplete,
    Drain(&'static str),
    Reuse,
}

/// Decide with the effective level, including root's persisted override.
pub(super) fn pins(dir: &Path, marker: &Path, id: u64, level: Level) -> Pins {
    if !Capture::pins_complete(dir) {
        return Pins::Incomplete;
    }
    let recorded = fs::read_to_string(marker)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    match recorded {
        None => Pins::Drain("missing or invalid pin fingerprint"),
        Some(old) if old != id => Pins::Drain("eBPF object or user slice changed"),
        _ if !Capture::current_pins(dir) || !dir.join(loader::RULE_FILES_MAP).exists() => {
            Pins::Drain("required maps or links are missing")
        }

        // At shells the recording hooks must detach, which requires loading them here.
        _ if level == Level::Shells => Pins::Drain("shells level requires detached hooks"),
        _ => Pins::Reuse,
    }
}

/// Report facts from the candidate binary and live maps. A missing count
/// (including a legacy map) must never be interpreted as an idle recorder.
pub(super) fn check(opts: &Options) -> anyhow::Result<()> {
    let data = &opts.data_dir;
    anyhow::ensure!(data.is_dir(), "recording store is missing");
    anyhow::ensure!(!reset::due(data), "store reset pending");
    opts.check_start()?;
    let level = Settings::load(data, opts.level, opts.allow_input)
        .context("read saved capture settings")?
        .level;
    let object = loader::object_id(ttx_bpf_object::object());
    let dir = opts.pin_dir.as_deref();
    let replacement = match dir {
        None => Some("pinning disabled"),
        Some(dir) => match pins(dir, &data.join(PINNED_OBJECT_ID), pin_id(object), level) {
            Pins::Incomplete => Some("incomplete pin set"),
            Pins::Drain(reason) => Some(reason),
            Pins::Reuse => None,
        },
    };
    let plan = serde_json::json!({
        "data_dir": data,
        "pin_dir": dir,
        "level": level.name(),
        "output_max_bytes": opts.output_max,
        "object": format!("{object:016x}"),
        "replacement": replacement,
        "byte_map": dir.and_then(|d| Capture::pinned_byte_map_id(d).ok()),
        "active_destinations": dir.and_then(|d| Capture::pinned_destinations(d).ok()),
        "handoff_pending": Runs::handoff_pending(data)?,
    });
    println!("{plan}");
    Ok(())
}
