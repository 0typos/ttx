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
    meta_samples: Vec<String>,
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
    println!("capturing; Ctrl-C to stop");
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
        while let Some(item) = cap.meta().next() {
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
                    push_sample(&mut t, format!("exec  {} pid {}", comm(&ev.comm), ev.pid));
                }
                KIND_EXIT => t.exit += 1,
                KIND_HANDOFF => {
                    t.handoff += 1;
                    push_sample(
                        &mut t,
                        format!(
                            "handoff pts{} -> pgrp {} by {} (ret {})",
                            ev.tty_index,
                            ev.target_pgrp,
                            comm(&ev.comm),
                            ev.ret
                        ),
                    );
                }
                _ => {}
            }
        }
        while let Some(item) = cap.bytes().next() {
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

    report(&cap, &t)?;
    Ok(())
}

fn push_sample(t: &mut Totals, line: String) {
    if t.meta_samples.len() < 20 {
        t.meta_samples.push(line);
    }
}

fn report(cap: &Capture, t: &Totals) -> anyhow::Result<()> {
    println!("\n--- meta events (first {}) ---", t.meta_samples.len());
    for line in &t.meta_samples {
        println!("  {line}");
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

extern "C" fn on_sigint(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_sigint() {
    let handler: extern "C" fn(libc::c_int) = on_sigint;
    // SAFETY: on_sigint only touches an atomic.
    unsafe { libc::signal(libc::SIGINT, handler as libc::sighandler_t) };
}
