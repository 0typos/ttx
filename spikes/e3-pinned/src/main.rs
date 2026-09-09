//! Spike E3: do pinned programs, links, and a pinned ring buffer keep
//! collecting after the loading process is gone, and is loss accounted?
//!
//! Protocol (as root):
//!   e3 load      load, attach, pin maps and links, then EXIT
//!   <generate execs with no consumer alive, e.g. 20k `true` invocations>
//!   e3 drain     open the pinned ring buffer and count what accumulated
//!   e3 unload    remove the pins, which detaches the programs
//!
//! Loss accounting: DROPS counts failed reservations, kept in the kernel by
//! the program itself. The ring buffer is 1 MiB, so a burst larger than
//! ~32k events without a consumer must show drops > 0.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use aya::{
    Btf, EbpfLoader,
    maps::{Map, MapData, PerCpuArray, RingBuf},
    programs::{FEntry, TracePoint, links::FdLink},
};

#[path = "../common.rs"]
mod common;
use common::{EVENT_VERSION, ExecEvent, PTY_BYTES, PTY_CALLS};

const PIN_DIR: &str = "/sys/fs/bpf/ttx-e3";
const MAPS: [&str; 3] = ["EVENTS", "DROPS", "PTY"];
const LINKS: [&str; 2] = ["link-exec", "link-pty"];

fn pin(name: &str) -> PathBuf {
    Path::new(PIN_DIR).join(name)
}

fn load() -> anyhow::Result<()> {
    fs::create_dir_all(PIN_DIR)?;
    let btf = Btf::from_sys_fs().context("kernel BTF")?;
    let mut loader = EbpfLoader::new();
    loader.btf(Some(&btf));
    for name in MAPS {
        loader.map_pin_path(name, pin(name));
    }
    let mut ebpf = loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/e3-pinned-ebpf"
        )))
        .context("load object")?;

    let exec: &mut TracePoint = ebpf
        .program_mut("on_exec")
        .context("program on_exec")?
        .try_into()?;
    exec.load()?;
    let id = exec.attach("sched", "sched_process_exec")?;
    let link: FdLink = exec.take_link(id)?.try_into()?;
    link.pin(pin(LINKS[0]))?;

    let pty: &mut FEntry = ebpf
        .program_mut("on_pty_write")
        .context("program on_pty_write")?
        .try_into()?;
    pty.load("pty_write", &btf)?;
    let id = pty.attach()?;
    let link: FdLink = pty.take_link(id)?.try_into()?;
    link.pin(pin(LINKS[1]))?;

    println!("loaded; maps and links pinned under {PIN_DIR}; exiting now");
    Ok(())
}

fn sum_per_cpu(name: &str, index: u32) -> anyhow::Result<u64> {
    let map = Map::PerCpuArray(MapData::from_pin(pin(name))?);
    let arr: PerCpuArray<_, u64> = PerCpuArray::try_from(map)?;
    Ok(arr.get(&index, 0)?.iter().sum())
}

fn drain(quiet_for: Duration) -> anyhow::Result<()> {
    let map = Map::RingBuf(MapData::from_pin(pin("EVENTS"))?);
    let mut ring = RingBuf::try_from(map)?;
    let mut total = 0u64;
    let mut wrong_version = 0u64;
    let mut wrong_size = 0u64;
    let mut first_ts = None;
    let mut last_ts = 0u64;
    let mut last_seen = Instant::now();
    loop {
        match ring.next() {
            Some(item) => {
                last_seen = Instant::now();
                if item.len() != size_of::<ExecEvent>() {
                    wrong_size += 1;
                    continue;
                }
                // SAFETY: length checked; ExecEvent is repr(C) plain data.
                let ev: ExecEvent = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                if ev.version != EVENT_VERSION {
                    wrong_version += 1;
                }
                first_ts.get_or_insert(ev.ts_ns);
                last_ts = ev.ts_ns;
                total += 1;
            }
            None => {
                if last_seen.elapsed() > quiet_for {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    let drops = sum_per_cpu("DROPS", 0)?;
    let pty_calls = sum_per_cpu("PTY", PTY_CALLS)?;
    let pty_bytes = sum_per_cpu("PTY", PTY_BYTES)?;
    println!("events drained      {total}");
    println!("  wrong version     {wrong_version}");
    println!("  wrong size        {wrong_size}");
    if let Some(first) = first_ts {
        println!(
            "  span              {:.3}s",
            (last_ts.saturating_sub(first)) as f64 / 1e9
        );
    }
    println!("drops (kernel count) {drops}");
    println!("pty_write calls      {pty_calls}");
    println!("pty_write bytes      {pty_bytes}");
    Ok(())
}

fn unload() -> anyhow::Result<()> {
    for name in LINKS.iter().chain(MAPS.iter()) {
        match fs::remove_file(pin(name)) {
            Ok(()) => println!("removed {name}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => bail!("remove {name}: {e}"),
        }
    }
    let _ = fs::remove_dir(PIN_DIR);
    Ok(())
}

fn status() -> anyhow::Result<()> {
    match fs::read_dir(PIN_DIR) {
        Ok(entries) => {
            for e in entries {
                println!("{}", e?.file_name().to_string_lossy());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("nothing pinned"),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    match cmd.as_str() {
        "load" => load(),
        "drain" => drain(Duration::from_millis(500)),
        "unload" => unload(),
        "status" => status(),
        _ => bail!("usage: e3-pinned load|drain|unload|status"),
    }
}
