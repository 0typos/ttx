//! Spike E8: who hands the terminal's foreground to whom, and when.
//!
//!   e8-fgproc run <outfile>   print handoffs until Ctrl-C, also appending
//!                             them to <outfile> as TSV
//!
//! Each line is one TIOCSPGRP or TIOCSCTTY ioctl seen at tty_jobctrl_ioctl:
//! the caller (pid, tgid, comm, and its own pgrp/sid read from /proc at drain
//! time, best effort), the pts, the target process group with its leader's
//! comm, and the ioctl's return value.

use std::{
    fs::{self, File},
    io::Write,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, bail};
use aya::{EbpfLoader, maps::RingBuf, programs::FExit};

mod btf;

#[path = "../common.rs"]
mod common;
use common::{EVENT_VERSION, Event, TIOCSCTTY, TIOCSPGRP};

/// pgrp and session of a task from /proc/<pid>/stat fields 5 and 6.
fn proc_pgrp_sid(pid: u32) -> Option<(i32, i32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 2..];
    let mut f = rest.split_whitespace();
    let _state = f.next()?;
    let _ppid = f.next()?;
    let pgrp = f.next()?.parse().ok()?;
    let sid = f.next()?.parse().ok()?;
    Some((pgrp, sid))
}

fn proc_comm(pid: i32) -> String {
    if pid <= 0 {
        return "-".into();
    }
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "gone".into())
}

fn run(outfile: &Path) -> anyhow::Result<()> {
    let kbtf = aya::Btf::from_sys_fs().context("kernel BTF")?;
    let off_index = btf::Btf::from_sys_fs()?.member_offset("tty_struct", "index")?;
    let mut loader = EbpfLoader::new();
    loader
        .btf(Some(&kbtf))
        .override_global("OFF_TTY_INDEX", &off_index, true);
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/e8-fgproc-ebpf"));
    let mut ebpf = loader.load(object).context("load")?;
    let prog: &mut FExit = ebpf
        .program_mut("on_tty_jobctrl_ioctl")
        .context("on_tty_jobctrl_ioctl")?
        .try_into()?;
    prog.load("tty_jobctrl_ioctl", &kbtf)?;
    prog.attach()?;
    let mut ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS")?)?;

    install_sigint();
    let mut out = File::options().create(true).append(true).open(outfile)?;
    let header = "t_ms\tcmd\tpts\tcaller_comm\tpid\tcaller_pgrp\tcaller_sid\ttarget_pgrp\ttarget_comm\tret\tnote";
    println!("{header}");
    writeln!(out, "{header}")?;
    let mut t0 = None;
    let mut pollfd = libc::pollfd {
        fd: ring.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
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
            if item.len() < size_of::<Event>() {
                continue;
            }
            // SAFETY: length checked; Event is repr(C) plain data.
            let e: Event = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            if e.version != EVENT_VERSION {
                continue;
            }
            let t0 = *t0.get_or_insert(e.ts_ns);
            let comm_end = e.comm.iter().position(|&b| b == 0).unwrap_or(16);
            let comm = String::from_utf8_lossy(&e.comm[..comm_end]);
            let (cpgrp, csid) = proc_pgrp_sid(e.pid).unwrap_or((-1, -1));
            let cmd = match e.cmd {
                TIOCSPGRP => "SPGRP",
                TIOCSCTTY => "SCTTY",
                _ => "?",
            };
            let (target, target_comm) = if e.cmd == TIOCSPGRP {
                (e.arg.to_string(), proc_comm(e.arg))
            } else {
                (format!("flag={}", e.arg), "-".into())
            };
            let note = if e.cmd != TIOCSPGRP {
                ""
            } else if e.arg == e.pid as i32 {
                "target is caller's own pid"
            } else if e.arg == cpgrp {
                "target is caller's group"
            } else {
                "target is another group"
            };
            let line = format!(
                "{}\t{cmd}\t{}\t{comm}\t{}\t{cpgrp}\t{csid}\t{target}\t{target_comm}\t{}\t{note}",
                (e.ts_ns - t0) / 1_000_000,
                e.tty_index,
                e.pid,
                e.ret
            );
            println!("{line}");
            writeln!(out, "{line}")?;
        }
    }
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
        Some("run") => {
            let outfile = args.get(2).map(PathBuf::from).context("run <outfile>")?;
            run(&outfile)
        }
        _ => bail!("usage: e8-fgproc run <outfile>"),
    }
}
