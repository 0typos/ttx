//! Spike E2: capture TTY bytes at the pty driver's write operation.
//!
//!   e2-ptywrite offsets          print the BTF-resolved struct offsets
//!   e2-ptywrite run <outdir>     capture until Ctrl-C, writing per-PTY streams
//!
//! Output files: <outdir>/pts<index>.slave (output as the emulator reads it),
//! <outdir>/pts<index>.master (input as the shell reads it), and
//! <outdir>/events.tsv with one line per event.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, bail};
use aya::{
    EbpfLoader,
    maps::{PerCpuArray, RingBuf},
    programs::{FEntry, TracePoint},
};

mod btf;

// Shared with the eBPF crate; the chunking constants and Event are used only
// on the kernel side.
#[allow(dead_code)]
#[path = "../common.rs"]
mod common;
use common::{EVENT_VERSION, FD_UNKNOWN, Header, PTY_TYPE_MASTER, PTY_TYPE_SLAVE};

struct Offsets {
    tty_index: u32,
    tty_driver: u32,
    drv_subtype: u32,
}

fn resolve_offsets() -> anyhow::Result<Offsets> {
    let btf = btf::Btf::from_sys_fs()?;
    Ok(Offsets {
        tty_index: btf.member_offset("tty_struct", "index")?,
        tty_driver: btf.member_offset("tty_struct", "driver")?,
        drv_subtype: btf.member_offset("tty_driver", "subtype")?,
    })
}

fn run(outdir: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(outdir)?;
    let off = resolve_offsets()?;
    let kbtf = aya::Btf::from_sys_fs().context("kernel BTF")?;
    let mut loader = EbpfLoader::new();
    loader
        .btf(Some(&kbtf))
        .override_global("OFF_TTY_INDEX", &off.tty_index, true)
        .override_global("OFF_TTY_DRIVER", &off.tty_driver, true)
        .override_global("OFF_DRV_SUBTYPE", &off.drv_subtype, true);
    let mut ebpf = loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/e2-ptywrite-ebpf"
        )))
        .context("load object")?;

    for (prog, category, name) in [
        ("on_enter_write", "syscalls", "sys_enter_write"),
        ("on_enter_writev", "syscalls", "sys_enter_writev"),
        ("on_exit_write", "syscalls", "sys_exit_write"),
        ("on_exit_writev", "syscalls", "sys_exit_writev"),
    ] {
        let tp: &mut TracePoint = ebpf.program_mut(prog).context(prog)?.try_into()?;
        tp.load()?;
        tp.attach(category, name)?;
    }
    let pty: &mut FEntry = ebpf
        .program_mut("on_pty_write")
        .context("on_pty_write")?
        .try_into()?;
    pty.load("pty_write", &kbtf)?;
    pty.attach()?;

    let mut ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS")?)?;
    let drops: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("DROPS").context("DROPS")?)?;

    install_sigint();

    let mut streams: HashMap<(i32, u16), File> = HashMap::new();
    let mut index = File::create(outdir.join("events.tsv"))?;
    writeln!(index, "ts_ns\ttgid\tpid\tfd\tpts\tside\tseq\tlen\ttotal")?;
    let mut events = 0u64;
    let mut bytes = 0u64;
    println!("capturing to {}; Ctrl-C to stop", outdir.display());
    while !STOP.load(Ordering::SeqCst) {
        let Some(item) = ring.next() else {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        };
        if item.len() < size_of::<Header>() {
            continue;
        }
        // SAFETY: length checked; Header is repr(C) plain data.
        let h: Header = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
        if h.version != EVENT_VERSION {
            continue;
        }
        let data = &item[size_of::<Header>()..size_of::<Header>() + h.len as usize];
        let side = match h.subtype {
            PTY_TYPE_MASTER => "master",
            PTY_TYPE_SLAVE => "slave",
            _ => "other",
        };
        let fd = if h.fd == FD_UNKNOWN {
            -1
        } else {
            i64::from(h.fd)
        };
        writeln!(
            index,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            h.ts_ns, h.tgid, h.pid, fd, h.tty_index, side, h.seq, h.len, h.total
        )?;
        let file = match streams.entry((h.tty_index, h.subtype)) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let name = format!("pts{}.{side}", h.tty_index);
                e.insert(File::create(outdir.join(name))?)
            }
        };
        file.write_all(data)?;
        events += 1;
        bytes += u64::from(h.len);
    }
    let dropped: u64 = drops.get(&0, 0)?.iter().sum();
    println!("events {events}  bytes {bytes}  drops {dropped}");
    Ok(())
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_sigint() {
    let handler: extern "C" fn(libc::c_int) = on_sigint;
    // SAFETY: on_sigint only touches an atomic.
    unsafe { libc::signal(libc::SIGINT, handler as libc::sighandler_t) };
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("offsets") => {
            let off = resolve_offsets()?;
            println!("tty_struct.index   {}", off.tty_index);
            println!("tty_struct.driver  {}", off.tty_driver);
            println!("tty_driver.subtype {}", off.drv_subtype);
            Ok(())
        }
        Some("run") => {
            let outdir = args.get(2).map(PathBuf::from).context("run <outdir>")?;
            run(&outdir)
        }
        _ => bail!("usage: e2-ptywrite offsets | run <outdir>"),
    }
}
