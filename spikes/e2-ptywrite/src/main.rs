//! Spike E2: capture TTY bytes at the pty driver's write operation.
//!
//!   e2-ptywrite offsets          print the BTF-resolved struct offsets
//!   e2-ptywrite run <outdir>     capture until Ctrl-C, writing per-PTY streams
//!
//! Output files: <outdir>/pts<index>-<n>.slave (output as the emulator reads
//! it), <outdir>/pts<index>-<n>.master (input as the shell reads it), where
//! <n> counts lifetimes of a reused index, and <outdir>/events.tsv with one
//! line per event. Kernel-side counters are printed at exit.

use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufWriter, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, bail};
use aya::{
    EbpfLoader,
    maps::{PerCpuArray, RingBuf},
    programs::{FEntry, FExit, TracePoint},
};

mod btf;

// Shared with the eBPF crate; the size classes and Event are used only on
// the kernel side.
#[allow(dead_code)]
#[path = "../common.rs"]
mod common;
use common::{
    EVENT_VERSION, FD_UNKNOWN, Header, PTY_TYPE_MASTER, PTY_TYPE_SLAVE, STAT_COUNT, STAT_NAMES,
};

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

/// One output file per (pts index, side, kernel tty object). Buffered: the
/// first full run lost the race against `cat` with two write syscalls per
/// event, and the ring filled.
struct Streams {
    outdir: PathBuf,
    files: HashMap<(i32, u16, u64), BufWriter<File>>,
    lifetimes: HashMap<(i32, u16), u32>,
}

impl Streams {
    fn file_for(&mut self, h: &Header, side: &str) -> anyhow::Result<&mut BufWriter<File>> {
        let key = (h.tty_index, h.subtype, h.tty_ptr);
        if !self.files.contains_key(&key) {
            let n = self.lifetimes.entry((h.tty_index, h.subtype)).or_insert(0);
            *n += 1;
            let name = format!("pts{}-{}.{side}", h.tty_index, *n);
            let file = File::create(self.outdir.join(name))?;
            self.files
                .insert(key, BufWriter::with_capacity(1 << 20, file));
        }
        Ok(self.files.get_mut(&key).expect("invariant: inserted above"))
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        for f in self.files.values_mut() {
            f.flush()?;
        }
        Ok(())
    }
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
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/e2-ptywrite-ebpf"));
    let mut ebpf = match loader.load(object) {
        Ok(ebpf) => ebpf,
        Err(err) => return Err(report_load_failure(outdir, &err)),
    };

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
    for (prog, func) in [
        ("on_ksys_write", "ksys_write"),
        ("on_do_writev", "do_writev"),
        ("on_pty_write", "pty_write"),
    ] {
        let f: &mut FEntry = ebpf.program_mut(prog).context(prog)?.try_into()?;
        f.load(func, &kbtf)?;
        f.attach()?;
    }
    for (prog, func) in [
        ("on_ksys_write_ret", "ksys_write"),
        ("on_do_writev_ret", "do_writev"),
    ] {
        let f: &mut FExit = ebpf.program_mut(prog).context(prog)?.try_into()?;
        f.load(func, &kbtf)?;
        f.attach()?;
    }

    let mut ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS")?)?;
    let stats: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("STATS").context("STATS")?)?;

    install_sigint();

    let mut streams = Streams {
        outdir: outdir.to_path_buf(),
        files: HashMap::new(),
        lifetimes: HashMap::new(),
    };
    let mut index = BufWriter::with_capacity(1 << 20, File::create(outdir.join("events.tsv"))?);
    writeln!(
        index,
        "ts_ns\ttgid\tpid\tcomm\tfd\tpts\tside\tseq\tlen\ttotal\tlast_enter_ns\tlast_exit_ns"
    )?;
    let mut events = 0u64;
    let mut bytes = 0u64;
    let mut pollfd = libc::pollfd {
        fd: ring.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    println!("capturing to {}; Ctrl-C to stop", outdir.display());
    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: pollfd is a valid, initialised struct for the duration.
        let ready = unsafe { libc::poll(&mut pollfd, 1, 200) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll");
        }
        while let Some(item) = ring.next() {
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
            let comm_end = h.comm.iter().position(|&b| b == 0).unwrap_or(16);
            let comm = String::from_utf8_lossy(&h.comm[..comm_end]);
            writeln!(
                index,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                h.ts_ns,
                h.tgid,
                h.pid,
                comm,
                fd,
                h.tty_index,
                side,
                h.seq,
                h.len,
                h.total,
                h.last_enter_ns,
                h.last_exit_ns
            )?;
            streams.file_for(&h, side)?.write_all(data)?;
            events += 1;
            bytes += u64::from(h.len);
        }
    }
    index.flush()?;
    streams.flush()?;
    println!("events {events}  bytes {bytes}");
    for i in 0..STAT_COUNT {
        let total: u64 = stats.get(&i, 0)?.iter().sum();
        println!("  {:<20} {total}", STAT_NAMES[i as usize]);
    }
    Ok(())
}

/// Verifier logs run to tens of thousands of lines; keep the whole thing in a
/// file and show only the verdict.
fn report_load_failure(outdir: &Path, err: &aya::EbpfError) -> anyhow::Error {
    let text = format!("{err:?}");
    let path = outdir.join("load-error.txt");
    let _ = fs::write(&path, &text);
    let tail: Vec<&str> = text.lines().rev().take(12).collect();
    let mut tail: Vec<&str> = tail.into_iter().rev().collect();
    tail.retain(|l| !l.trim().is_empty());
    anyhow::anyhow!(
        "load failed; full verifier log in {}\n--- last lines ---\n{}",
        path.display(),
        tail.join("\n")
    )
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
