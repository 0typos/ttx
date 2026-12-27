//! Sample the programs behind explicitly named link pins. No map contents
//! or events are read. Kernel runtime accounting may be off.

use rsl_ebpf::inspect::Observer;
use std::error::Error;
use std::io::{self, Write};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn Error>> {
    let pins = std::env::args_os().skip(1).map(PathBuf::from);
    if pins.len() == 0 {
        return Err("expected at least one pinned BPF link".into());
    }
    let mut out = io::stdout().lock();
    for pin in pins {
        let observer =
            Observer::from_link(&pin).map_err(|e| format!("opening link {pin:?}: {e}"))?;
        let s = observer
            .stats()
            .map_err(|e| format!("sampling {pin:?}: {e}"))?;
        write!(out, "id={} misses=", s.id)?;
        match s.recursion_misses {
            Some(n) => write!(out, "{n}")?,
            None => write!(out, "unknown")?,
        }
        writeln!(
            out,
            " runs={} runtime_ns={} pin={pin:?}",
            s.runs,
            s.runtime.as_nanos()
        )?;
    }
    Ok(())
}
