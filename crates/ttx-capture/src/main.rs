//! Root smoke test for ttx observed capture.
//!
//! Loads the combined eBPF object (the E2 byte hook, the E2 descriptor stash,
//! the E8 foreground handoff, and the exec/exit tracepoints), attaches every
//! hook, and drains both rings until Ctrl-C, printing a summary and the
//! kernel counters. This proves the merged multi-program object verifies and
//! attaches on the real kernel; turning the drain into segment writes is the
//! next step.
//!
//!   sudo ttx-capture

use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use ttx_bpf::Capture;
use ttx_bpf_event::{
    ByteHeader, EVENT_VERSION, KIND_EXEC, KIND_EXIT, KIND_HANDOFF, MetaEvent, PTY_TYPE_MASTER,
    PTY_TYPE_SLAVE, STAT_COUNT, STAT_NAMES,
};

/// Read a `repr(C)` event from the front of a ring item, if it is long enough
/// and its version matches. Extra trailing bytes (the payload after a byte
/// header) are ignored.
fn decode<T: Copy>(item: &[u8]) -> Option<T> {
    if item.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: length checked; T is a repr(C) plain-data event.
    Some(unsafe { std::ptr::read_unaligned(item.as_ptr().cast::<T>()) })
}

fn side(subtype: u16) -> &'static str {
    match subtype {
        PTY_TYPE_MASTER => "master",
        PTY_TYPE_SLAVE => "slave",
        _ => "other",
    }
}

fn comm(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[derive(Default)]
struct Totals {
    byte_events: u64,
    byte_bytes: u64,
    per_tty: HashMap<(i32, u16), (u64, u64)>,
    exec: u64,
    exit: u64,
    handoff: u64,
    /// Samples of exec, exit, and handoff events on a controlling tty;
    /// background daemons with no tty would otherwise fill the slots.
    exec_samples: Vec<String>,
    exit_samples: Vec<String>,
    handoff_samples: Vec<String>,
    bad_version: u64,
}

fn main() -> anyhow::Result<()> {
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/ttx-bpf-ebpf"));
    let mut cap = Capture::load(object)?;
    install_sigint();

    let byte_fd = cap.bytes().as_raw_fd();
    let meta_fd = cap.meta().as_raw_fd();
    let mut fds = [
        libc::pollfd {
            fd: byte_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: meta_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let mut t = Totals::default();
    println!("capturing (pid {}); Ctrl-C to stop", std::process::id());
    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: fds is a valid, initialised array for the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 200) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err.into());
        }
        drain(&mut cap, &mut t);
    }
    // Events emitted since the last pass (the stop signal's own echo and the
    // shell around it) would otherwise be left in the rings and disagree with
    // the kernel counters.
    drain(&mut cap, &mut t);

    report(&cap, &t)?;
    Ok(())
}

/// One bounded pass over both rings.
fn drain(cap: &mut Capture, t: &mut Totals) {
    // Bounded passes: a busy ring must not starve the stop check.
    let mut budget = DRAIN_BUDGET;
    while let Some(item) = cap.meta().next() {
        budget -= 1;
        if budget == 0 {
            break;
        }
        let Some(ev) = decode::<MetaEvent>(&item) else {
            continue;
        };
        if ev.version != EVENT_VERSION {
            t.bad_version += 1;
            continue;
        }
        match ev.kind {
            KIND_EXEC => {
                t.exec += 1;
                if ev.tty_index < 0 {
                    continue;
                }
                push_sample(
                    &mut t.exec_samples,
                    format!(
                        "exec  {:<12} pid {} ppid {} pgid {} sid {} tty pts{} ({:#x})",
                        comm(&ev.comm),
                        ev.pid,
                        ev.ppid,
                        ev.pgid,
                        ev.sid,
                        ev.tty_index,
                        ev.tty_ptr
                    ),
                );
            }
            KIND_EXIT => {
                t.exit += 1;
                // Nonzero codes only: shell forks exiting 0 would fill the
                // slots, and the nonzero ones prove the wait status is read.
                if ev.tty_index < 0 || ev.exit_code == 0 {
                    continue;
                }
                push_sample(
                    &mut t.exit_samples,
                    format!(
                        "exit  {:<12} pid {} pgid {} code {:#x} tty pts{} ({:#x})",
                        comm(&ev.comm),
                        ev.pid,
                        ev.pgid,
                        ev.exit_code,
                        ev.tty_index,
                        ev.tty_ptr
                    ),
                );
            }
            KIND_HANDOFF => {
                t.handoff += 1;
                push_sample(
                    &mut t.handoff_samples,
                    format!(
                        "handoff pts{} ({:#x}) -> pgrp {} by {} pid {} pgid {} (ret {})",
                        ev.tty_index,
                        ev.tty_ptr,
                        ev.target_pgrp,
                        comm(&ev.comm),
                        ev.pid,
                        ev.pgid,
                        ev.ret
                    ),
                );
            }
            _ => {}
        }
    }
    let mut budget = DRAIN_BUDGET;
    while let Some(item) = cap.bytes().next() {
        budget -= 1;
        if budget == 0 {
            break;
        }
        let Some(h) = decode::<ByteHeader>(&item) else {
            continue;
        };
        if h.version != EVENT_VERSION {
            t.bad_version += 1;
            continue;
        }
        t.byte_events += 1;
        t.byte_bytes += u64::from(h.len);
        let slot = t.per_tty.entry((h.tty_index, h.subtype)).or_default();
        slot.0 += 1;
        slot.1 += u64::from(h.len);
    }
}

fn push_sample(samples: &mut Vec<String>, line: String) {
    if samples.len() < 24 {
        samples.push(line);
    }
}

fn report(cap: &Capture, t: &Totals) -> anyhow::Result<()> {
    for (what, samples) in [
        ("exec", &t.exec_samples),
        ("exit", &t.exit_samples),
        ("handoff", &t.handoff_samples),
    ] {
        println!("\n--- {what} events on a tty (first {}) ---", samples.len());
        for line in samples {
            println!("  {line}");
        }
    }
    println!("\n--- byte streams (pts, side): events, bytes ---");
    let mut rows: Vec<_> = t.per_tty.iter().collect();
    rows.sort_by_key(|(_, (_, bytes))| std::cmp::Reverse(*bytes));
    for ((index, subtype), (events, bytes)) in rows.into_iter().take(12) {
        println!(
            "  pts{index:<4} {:<7} {events:>8} events {bytes:>10} bytes",
            side(*subtype)
        );
    }
    println!(
        "\nexec {}  exit {}  handoff {}  byte events {}  byte bytes {}  bad version {}",
        t.exec, t.exit, t.handoff, t.byte_events, t.byte_bytes, t.bad_version
    );
    println!("--- kernel counters ---");
    for i in 0..STAT_COUNT {
        println!("  {:<20} {}", STAT_NAMES[i as usize], cap.stat(i)?);
    }
    Ok(())
}

static STOP: AtomicBool = AtomicBool::new(false);

/// Items drained from one ring per poll pass before re-checking `STOP`.
const DRAIN_BUDGET: u32 = 1 << 16;

extern "C" fn on_stop(signal: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
    // Async-signal-safe breadcrumb so a run that never reports still shows
    // whether the signal arrived.
    let msg: &[u8] = match signal {
        libc::SIGINT => b"\nSIGINT received, stopping\n",
        _ => b"\nSIGTERM received, stopping\n",
    };
    // SAFETY: write(2) on a static buffer is async-signal-safe.
    unsafe { libc::write(libc::STDERR_FILENO, msg.as_ptr().cast(), msg.len()) };
}

fn install_sigint() {
    let handler: extern "C" fn(libc::c_int) = on_stop;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: on_stop only touches an atomic and calls write(2).
        unsafe { libc::signal(signal, handler as libc::sighandler_t) };
    }
}
