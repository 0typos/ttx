//! ttxd: loads the observed-capture eBPF object, drains its rings, and
//! writes evidence segments under the data directory.
//!
//!   ttxd [--data-dir /var/lib/ttx]
//!
//! Runs as root (eBPF and host-wide observation). Stops on SIGINT or
//! SIGTERM after flushing every open segment.

mod store;

use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use ttx_bpf::Capture;
use ttx_bpf_event::{ByteHeader, EVENT_VERSION, MetaEvent, STAT_BYTE_DROP, STAT_META_DROP, decode};

use store::{Clock, Store, Written};

/// Items drained from one ring per poll pass before re-checking signals
/// and drop counters.
const DRAIN_BUDGET: u32 = 1 << 16;
const SYNC_EVERY: Duration = Duration::from_secs(1);

fn main() -> anyhow::Result<()> {
    let data_dir = data_dir_from_args().context("usage: ttxd [--data-dir DIR]")?;
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("read boot id")?
        .trim()
        .to_owned();
    let clock = Clock::now();
    let mut store = Store::open(&data_dir, boot_id, clock)
        .with_context(|| format!("open store at {}", data_dir.display()))?;
    let mut cap = Capture::load(ttx_bpf_object::object()).context("load eBPF object")?;
    install_signals();
    eprintln!(
        "ttxd: capturing into {} (pid {})",
        data_dir.display(),
        std::process::id()
    );

    let mut fds = [
        libc::pollfd {
            fd: cap.bytes().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: cap.meta().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut totals = Written::default();
    let mut bad_version = 0u64;
    let mut byte_drops = 0u64;
    let mut meta_drops = 0u64;
    let mut last_sync = Instant::now();

    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: fds is a valid, initialised array for the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 200) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err).context("poll");
            }
        }
        drain(&mut cap, &mut store, &mut totals, &mut bad_version)?;
        account_drops(
            &cap,
            &mut store,
            &mut totals,
            &mut byte_drops,
            &mut meta_drops,
        )?;
        if last_sync.elapsed() >= SYNC_EVERY {
            store.sync().context("sync segments")?;
            last_sync = Instant::now();
        }
    }
    // The rings are not pinned yet, so empty them completely before exit.
    while drain(&mut cap, &mut store, &mut totals, &mut bad_version)? {}
    account_drops(
        &cap,
        &mut store,
        &mut totals,
        &mut byte_drops,
        &mut meta_drops,
    )?;
    store.sync().context("final sync")?;
    eprintln!(
        "ttxd: stopped; {} frames, {} terminals, {} skipped, byte drops {}, meta drops {}, bad version {}",
        totals.frames, totals.terminals_seen, totals.skipped, byte_drops, meta_drops, bad_version
    );
    Ok(())
}

/// One bounded pass over both rings into the store. Returns whether a
/// budget ran out, i.e. a ring may still hold items. The budget is checked
/// before an item is taken: a ring item is consumed when it is dropped, so
/// stopping after `next()` would discard it unrecorded.
fn drain(
    cap: &mut Capture,
    store: &mut Store,
    totals: &mut Written,
    bad_version: &mut u64,
) -> anyhow::Result<bool> {
    let mut budget = DRAIN_BUDGET;
    while budget > 0
        && let Some(item) = cap.meta().next()
    {
        budget -= 1;
        let Some(ev) = decode::<MetaEvent>(&item) else {
            totals.skipped += 1;
            continue;
        };
        if ev.version != EVENT_VERSION {
            *bad_version += 1;
            continue;
        }
        store.meta(&ev, totals).context("write process frame")?;
    }
    let meta_exhausted = budget == 0;
    let mut budget = DRAIN_BUDGET;
    while budget > 0
        && let Some(item) = cap.bytes().next()
    {
        budget -= 1;
        let Some(h) = decode::<ByteHeader>(&item) else {
            totals.skipped += 1;
            continue;
        };
        if h.version != EVENT_VERSION {
            *bad_version += 1;
            continue;
        }
        let start = size_of::<ByteHeader>();
        let end = start + h.len as usize;
        let Some(data) = item.get(start..end) else {
            totals.skipped += 1;
            continue;
        };
        store.bytes(&h, data, totals).context("write byte frame")?;
    }
    Ok(meta_exhausted || budget == 0)
}

/// Sample the kernel drop counters; any advance since the last sample
/// becomes a gap frame.
fn account_drops(
    cap: &Capture,
    store: &mut Store,
    totals: &mut Written,
    byte_drops: &mut u64,
    meta_drops: &mut u64,
) -> anyhow::Result<()> {
    let bytes = cap.stat(STAT_BYTE_DROP).context("read byte drop counter")?;
    store.byte_drops(bytes.saturating_sub(*byte_drops), totals)?;
    *byte_drops = bytes;
    let meta = cap.stat(STAT_META_DROP).context("read meta drop counter")?;
    if meta > *meta_drops {
        store.meta_gap(meta - *meta_drops, totals)?;
        *meta_drops = meta;
    }
    Ok(())
}

fn data_dir_from_args() -> anyhow::Result<PathBuf> {
    let mut args = std::env::args().skip(1);
    let mut dir = PathBuf::from("/var/lib/ttx");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => dir = PathBuf::from(args.next().context("--data-dir needs a path")?),
            other => anyhow::bail!("unknown argument {other}"),
        }
    }
    Ok(dir)
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_signals() {
    let handler: extern "C" fn(libc::c_int) = on_stop;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: on_stop only touches an atomic.
        unsafe { libc::signal(signal, handler as libc::sighandler_t) };
    }
}
