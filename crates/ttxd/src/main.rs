//! ttxd: loads the observed-capture eBPF object, drains its rings, and
//! writes evidence segments under the data directory.
//!
//!   ttxd [--data-dir /var/lib/ttx] [--pin-dir /sys/fs/bpf/ttx | --no-pin]
//!        [--relay-commands ssh,mosh-client,...]
//!
//! Runs as root (eBPF and host-wide observation). Programs, links, and rings
//! are pinned on bpffs so a restart takes over the rings and loses nothing
//! they held (E3); a restart with a different build drains the old rings,
//! unloads the old set, and attaches its own. Stops on SIGINT or SIGTERM
//! after flushing every open segment; the pins stay.

mod live;
mod owned;
mod server;
mod sockets;
mod store;

use std::collections::{HashMap, HashSet};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use ttx_bpf::Capture;
use ttx_bpf::loader::Counters;
use ttx_bpf_event::{ByteHeader, EVENT_VERSION, MetaEvent, STAT_BYTE_DROP, STAT_META_DROP, decode};

use live::Live;
use server::SharedLive;
use store::{Clock, Store, Written};

/// Items drained from one ring per poll pass before re-checking signals
/// and drop counters.
const DRAIN_BUDGET: u32 = 1 << 16;
const SYNC_EVERY: Duration = Duration::from_secs(1);

fn main() -> anyhow::Result<()> {
    let opts = Options::from_args().context(
        "usage: ttxd [--data-dir DIR] [--pin-dir DIR | --no-pin] [--relay-commands A,B]",
    )?;
    let data_dir = opts.data_dir;
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("read boot id")?
        .trim()
        .to_owned();
    let clock = Clock::now();
    let mut store = Store::open(&data_dir, boot_id, clock)
        .with_context(|| format!("open store at {}", data_dir.display()))?;
    // Consumed here and rewritten at a clean stop: a run that died may have
    // taken a release off the ring without its frame reaching the disk.
    let clean_file = data_dir.join(CLEAN_STOP);
    let clean = read_counters(&clean_file);
    match std::fs::remove_file(&clean_file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("remove {}", clean_file.display()));
        }
        _ => {}
    }
    if clean.is_none() {
        store.forget_all().context("forget bindings")?;
    }
    let live: SharedLive = Arc::new(Mutex::new(Live::new(opts.relay_commands)));
    lock(&live)?.census(Path::new("/proc"));
    // Two daemons on one pin directory would drain each other's rings.
    let _pins_lock = match opts.pin_dir.as_deref() {
        Some(dir) => {
            Some(lock_pins(Path::new(PIN_LOCK_DIR), dir).context("lock the pin directory")?)
        }
        None => None,
    };
    let (mut cap, took_over) = capture(opts.pin_dir.as_deref(), &data_dir, &mut store, &live)?;
    // The drain loop alone changes the untracked set, so a change is
    // ordered against the bytes around it; the server sees a mirror.
    let mut untracked = cap.take_untracked();
    let mirror: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(
        untracked
            .as_ref()
            .map(|u| u.all())
            .unwrap_or_default()
            .into_iter()
            .collect(),
    ));
    let (request_tx, requests) = std::sync::mpsc::channel();
    // Each untracked target's relay partners, to bring back with it.
    let mut groups: HashMap<u64, Vec<(u64, i32)>> = HashMap::new();
    server::spawn(
        &ttx_api::socket_path(),
        Arc::clone(&live),
        Some(server::Tracking {
            untracked: Arc::clone(&mirror),
            requests: request_tx,
        }),
    )?;
    install_signals();
    {
        let live = Arc::clone(&live);
        owned::spawn(
            data_dir.clone(),
            move || live.lock().map(|l| l.all_proxies()).unwrap_or_default(),
            &STOP,
        )
        .context("start the owned-spool mirror")?;
    }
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
    // Pinned counters outlive the daemon, so a takeover continues from what
    // the last run had accounted for. Sample before the first drain: a meta
    // loss while the daemon was away ends the bindings before any is used.
    let (mut byte_drops, mut meta_drops) = clean.filter(|_| took_over).unwrap_or((0, 0));
    let mut last_sync = Instant::now();
    account_drops(
        &cap,
        &mut store,
        &mut totals,
        &mut byte_drops,
        &mut meta_drops,
    )?;
    eprintln!("ttxd: {} terminals to resume", store.bindings());

    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: fds is a valid, initialised array for the call.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, 200) };
        if ready < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err).context("poll");
            }
        }
        while let Ok(req) = requests.try_recv() {
            let result = set_tracking(
                &req,
                &mut untracked,
                &mirror,
                &mut groups,
                &mut cap,
                &mut store,
                &live,
                &mut totals,
                &mut bad_version,
                &mut meta_drops,
            );
            let reply = match result {
                Ok(r) => r,
                Err(e) => Err(format!("{e:#}")),
            };
            let _ = req.done.send(reply);
        }
        drain(
            &mut cap,
            &mut store,
            &live,
            &mut totals,
            &mut bad_version,
            &mut meta_drops,
        )?;
        // A freed tty object's address can come back as another terminal,
        // which must not start untracked.
        // The kernel drops a released tty object from the set itself; the
        // mirror follows, and partners a released target took dark come
        // back with a marker.
        for ptr in live_releases(&live)? {
            lock_mirror(&mirror)?.remove(&ptr);
            for (p, index) in groups.remove(&ptr).unwrap_or_default() {
                if lock_mirror(&mirror)?.remove(&p) {
                    let m = ttx_frame::v1::Marker {
                        kind: "tracked".into(),
                        tty: Some(ttx_frame::v1::TtyRef { tty_ptr: p, index }),
                        uid: 0,
                        reason: "the terminal it relayed ended".into(),
                    };
                    store.marker(&m, &mut totals).context("write marker")?;
                    if let Some(set) = untracked.as_mut()
                        && let Err(e) = set.remove(p)
                    {
                        eprintln!("ttxd: untracked set: remove {p:#x}: {e}");
                    }
                }
            }
        }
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
    while drain(
        &mut cap,
        &mut store,
        &live,
        &mut totals,
        &mut bad_version,
        &mut meta_drops,
    )? {}
    account_drops(
        &cap,
        &mut store,
        &mut totals,
        &mut byte_drops,
        &mut meta_drops,
    )?;
    store.sync().context("final sync")?;
    std::fs::write(&clean_file, format!("{byte_drops} {meta_drops}"))
        .with_context(|| format!("write {}", clean_file.display()))?;
    eprintln!(
        "ttxd: stopped; {} frames, {} terminals ({} resumed), {} skipped, byte drops {}, meta drops {}, bad version {}",
        totals.frames,
        totals.terminals_seen,
        totals.terminals_resumed,
        totals.skipped,
        byte_drops,
        meta_drops,
        bad_version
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
    live: &SharedLive,
    totals: &mut Written,
    bad_version: &mut u64,
    meta_drops: &mut u64,
) -> anyhow::Result<bool> {
    let mut live = lock(live)?;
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
        live.meta(&ev);
    }
    let meta_exhausted = budget == 0;
    let mut budget = DRAIN_BUDGET;
    let (ring, counters) = cap.bytes_and_counters();
    while budget > 0
        && let Some(item) = ring.next()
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
        // A resume is only sound if no release was lost up to now, and the
        // per-pass sample cannot see a loss later than its own reading.
        if store.would_resume(&h) {
            account_meta_drops(counters, store, totals, meta_drops)?;
        }
        let id = store.bytes(&h, data, totals).context("write byte frame")?;
        if id.is_some() {
            live.bytes(&h, store.time(h.ts_ns).unix_ns, id);
        }
    }
    Ok(meta_exhausted || budget == 0)
}

/// Apply one tracking change between drain passes. Untrack: owned spools
/// pause first, then the kernel stops, the rings are drained, then the
/// marker, so every byte recorded before it is from before. Track: the
/// marker first, then the kernel resumes, then the spools. A terminal
/// relayed by or relaying the target (rule 1) goes with it, or its other
/// side would record the same screen; it comes back when the target is
/// tracked again or ends.
///
/// Who may: root names any unambiguous pts. Anyone else changes only the
/// terminal it runs in (by kernel object, so a pts number never crosses
/// devpts namespaces), from its foreground, and only terminals whose
/// session leader runs as the caller's uid, partners included; and on an
/// owned terminal its proxy must attest keyboard-side input (decision 17).
#[expect(
    clippy::too_many_arguments,
    reason = "the drain loop's state, threaded through"
)]
fn set_tracking(
    req: &server::TrackRequest,
    untracked: &mut Option<ttx_bpf::Untracked>,
    mirror: &Mutex<HashSet<u64>>,
    groups: &mut HashMap<u64, Vec<(u64, i32)>>,
    cap: &mut Capture,
    store: &mut Store,
    live: &SharedLive,
    totals: &mut Written,
    bad_version: &mut u64,
    meta_drops: &mut u64,
) -> anyhow::Result<Result<Vec<i32>, String>> {
    if untracked.is_none() {
        return Ok(Err(
            "no untracked map (the eBPF set predates untracking)".into()
        ));
    }
    // What the caller's exec put on the rings is in the model first.
    while drain(cap, store, live, totals, bad_version, meta_drops)? {}
    // Decided under the live lock; the proxies are asked after it is
    // released, so a slow one cannot hold the model the drain loop needs.
    let (targets, owned, attest, index) = {
        let live = lock(live)?;
        let (ptr, index) = if req.uid == 0 && req.index >= 0 {
            match live.unique(req.index) {
                Some(ptr) => (ptr, req.index),
                None => return Ok(Err(format!("no single terminal pts{}", req.index))),
            }
        } else {
            let Some((ptr, index)) = live.ctty_of(req.pid) else {
                return Ok(Err("the daemon has not seen your terminal".into()));
            };
            if req.index >= 0 && req.index != index {
                return Ok(Err(
                    "only the terminal you run in can be changed (or ask as root)".into(),
                ));
            }
            (ptr, index)
        };
        if !live.has(ptr) {
            return Ok(Err("the terminal has ended".into()));
        }
        let mut targets = vec![(ptr, index)];
        if req.tracked {
            targets.extend(groups.get(&ptr).cloned().unwrap_or_default());
        } else {
            targets.extend(live.relay_partners(ptr));
        }
        if req.uid != 0 {
            if !live::in_foreground(req.pid) {
                return Ok(Err(format!("run it in the foreground of pts{index}")));
            }
            for &(p, i) in &targets {
                let owner = live.session_leader(p).and_then(live::uid_of);
                if owner != Some(req.uid) {
                    return Ok(Err(format!(
                        "pts{i} is not your session (its leader runs as {})",
                        owner.map_or_else(|| "unknown".into(), |u| format!("uid {u}"))
                    )));
                }
            }
        }
        let owned: Vec<(u32, i32)> = targets
            .iter()
            .filter_map(|&(p, i)| live.owner_proxy(p).map(|pid| (pid, i)))
            .collect();
        // Who each owned terminal's proxy must vouch for: the caller on the
        // target, and on a terminal relaying it, the relay process bridging
        // the two (that terminal's foreground, not the caller). Terminals
        // the target relays only follow along.
        let mut attest: Vec<(u32, u32, i32)> = Vec::new();
        if let Some(proxy) = live.owner_proxy(ptr) {
            attest.push((proxy, req.pid, index));
        }
        for (outer, relay) in live.outer_relays(ptr) {
            if let Some(&(_, i)) = targets.iter().find(|(p, _)| *p == outer)
                && let Some(proxy) = live.owner_proxy(outer)
            {
                attest.push((proxy, relay, i));
            }
        }
        (targets, owned, attest, index)
    };
    if req.uid != 0 {
        for &(proxy_pid, who, i) in &attest {
            if proxy(proxy_pid, ttx_api::proxy::ATTEST, who) != Some(true) {
                return Ok(Err(format!(
                    "pts{i}'s proxy does not attest that this was typed at pts{index}'s keyboard"
                )));
            }
        }
    }
    // Untrack: owned spools stop first, all of them or none.
    let mut paused = Vec::new();
    if !req.tracked {
        for &(pid, i) in &owned {
            if proxy(pid, ttx_api::proxy::PAUSE, 0) != Some(true) {
                resume(&paused);
                return Ok(Err(format!("pts{i}'s proxy did not stop its recording")));
            }
            paused.push(pid);
        }
    }
    let result = change(
        req,
        untracked,
        mirror,
        groups,
        cap,
        store,
        live,
        totals,
        bad_version,
        meta_drops,
        &targets,
    );
    // An untrack that did not happen leaves no spool dark.
    if !matches!(result, Ok(Ok(()))) {
        resume(&paused);
    }
    if let Err(why) = result? {
        return Ok(Err(why));
    }
    // Track: the kernel resumed; the owned spools follow. One that does not
    // answer stays paused, which fails closed.
    if req.tracked {
        for &(pid, i) in &owned {
            if proxy(pid, ttx_api::proxy::RESUME, 0) != Some(true) {
                eprintln!("ttxd: pts{i}'s proxy {pid} did not resume its recording");
            }
        }
    }
    Ok(Ok(targets.iter().map(|&(_, i)| i).collect()))
}

fn resume(proxies: &[u32]) {
    for &p in proxies {
        if proxy(p, ttx_api::proxy::RESUME, 0) != Some(true) {
            eprintln!("ttxd: proxy {p} did not resume after a failed untrack");
        }
    }
}

/// The kernel set, the drain, and the markers, once authorized.
#[expect(
    clippy::too_many_arguments,
    reason = "the drain loop's state, threaded through"
)]
fn change(
    req: &server::TrackRequest,
    untracked: &mut Option<ttx_bpf::Untracked>,
    mirror: &Mutex<HashSet<u64>>,
    groups: &mut HashMap<u64, Vec<(u64, i32)>>,
    cap: &mut Capture,
    store: &mut Store,
    live: &SharedLive,
    totals: &mut Written,
    bad_version: &mut u64,
    meta_drops: &mut u64,
    targets: &[(u64, i32)],
) -> anyhow::Result<Result<(), String>> {
    let Some(set) = untracked.as_mut() else {
        return Ok(Err("no untracked map".into()));
    };
    let marker = |ptr: u64, index: i32| ttx_frame::v1::Marker {
        kind: if req.tracked { "tracked" } else { "untracked" }.into(),
        tty: Some(ttx_frame::v1::TtyRef {
            tty_ptr: ptr,
            index,
        }),
        uid: req.uid,
        reason: req.reason.clone(),
    };
    if req.tracked {
        for &(ptr, index) in targets {
            if lock_mirror(mirror)?.contains(&ptr) {
                store.marker(&marker(ptr, index), totals)?;
                set.remove(ptr).context("remove from the untracked set")?;
                lock_mirror(mirror)?.remove(&ptr);
            }
        }
        groups.remove(&targets[0].0);
    } else {
        let mut done = Vec::new();
        for &(ptr, _) in targets {
            if let Err(e) = set.insert(ptr) {
                for p in done {
                    let _ = set.remove(p);
                }
                return Ok(Err(format!("untracked set full or failing: {e}")));
            }
            done.push(ptr);
        }
        while drain(cap, store, live, totals, bad_version, meta_drops)? {}
        for &(ptr, index) in targets {
            store.marker(&marker(ptr, index), totals)?;
            lock_mirror(mirror)?.insert(ptr);
        }
        groups.insert(targets[0].0, targets[1..].to_vec());
    }
    Ok(Ok(()))
}

/// Ask the `ttx` proxy `pid` over its control socket; `None` when nobody
/// answers in time or the answer is not from that process. The name is
/// abstract and anyone can bind it, so the listener's credentials must be
/// the proxy's own; the connect never blocks (a full backlog is no answer).
fn proxy(pid: u32, op: u8, arg: u32) -> Option<bool> {
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let name = ttx_api::proxy::name(pid);
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: sockaddr_un is plain data; zeroed is valid.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = name.as_bytes();
    if bytes.len() + 1 > addr.sun_path.len() {
        return None;
    }
    // Abstract: a leading NUL, then the name, no terminator.
    for (i, b) in bytes.iter().enumerate() {
        addr.sun_path[i + 1] = *b as libc::c_char;
    }
    let len = size_of::<libc::sa_family_t>() + 1 + bytes.len();
    // SAFETY: addr is valid for `len` bytes.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            libc::socklen_t::try_from(len).ok()?,
        )
    };
    if rc != 0 {
        return None;
    }
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut clen = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills a ucred of the stated length.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut clen,
        )
    };
    if rc != 0 || u32::try_from(cred.pid).ok() != Some(pid) {
        return None;
    }
    let mut s = std::os::unix::net::UnixStream::from(fd);
    s.set_nonblocking(false).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(150))).ok()?;
    s.set_write_timeout(Some(Duration::from_millis(150))).ok()?;
    let mut req = [op, 0, 0, 0, 0];
    req[1..].copy_from_slice(&arg.to_le_bytes());
    s.write_all(&req).ok()?;
    let mut answer = [0u8; 1];
    s.read_exact(&mut answer).ok()?;
    Some(answer[0] == 1)
}

fn lock_mirror(m: &Mutex<HashSet<u64>>) -> anyhow::Result<std::sync::MutexGuard<'_, HashSet<u64>>> {
    m.lock()
        .map_err(|_| anyhow::anyhow!("untracked mirror poisoned"))
}

fn live_releases(live: &SharedLive) -> anyhow::Result<Vec<u64>> {
    Ok(lock(live)?.take_released())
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
    account_meta_drops(cap.counters(), store, totals, meta_drops)
}

fn account_meta_drops(
    cap: Counters<'_>,
    store: &mut Store,
    totals: &mut Written,
    meta_drops: &mut u64,
) -> anyhow::Result<()> {
    let meta = cap.stat(STAT_META_DROP).context("read meta drop counter")?;
    if meta > *meta_drops {
        store.meta_gap(meta - *meta_drops, totals)?;
        *meta_drops = meta;
    }
    Ok(())
}

/// The byte and meta drop counts a clean stop recorded.
fn read_counters(path: &Path) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string(path).ok()?;
    let (bytes, meta) = text.trim().split_once(' ')?;
    Some((bytes.parse().ok()?, meta.parse().ok()?))
}

struct Options {
    data_dir: PathBuf,
    pin_dir: Option<PathBuf>,
    relay_commands: Vec<String>,
}

impl Options {
    fn from_args() -> anyhow::Result<Options> {
        let mut args = std::env::args().skip(1);
        let mut opts = Options {
            data_dir: PathBuf::from("/var/lib/ttx"),
            pin_dir: Some(PathBuf::from("/sys/fs/bpf/ttx")),
            relay_commands: live::RELAY_COMMANDS.iter().map(|&c| c.to_owned()).collect(),
        };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--data-dir" => {
                    opts.data_dir = PathBuf::from(args.next().context("--data-dir needs a path")?);
                }
                "--pin-dir" => {
                    opts.pin_dir = Some(PathBuf::from(
                        args.next().context("--pin-dir needs a path")?,
                    ));
                }
                "--no-pin" => opts.pin_dir = None,
                "--relay-commands" => {
                    opts.relay_commands = args
                        .next()
                        .context("--relay-commands needs a list")?
                        .split(',')
                        .filter(|c| !c.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                other => anyhow::bail!("unknown argument {other}"),
            }
        }
        Ok(opts)
    }
}

/// Name of the file in the data directory recording which build pinned the
/// current set (bpffs itself holds only BPF objects).
const PINNED_OBJECT_ID: &str = "pinned-object-id";
/// Written in the data directory after the final sync of a clean stop,
/// holding the drop counts accounted for so far.
const CLEAN_STOP: &str = "clean-stop";

/// Take over a complete pinned set from the same build, or replace whatever
/// is there. A set from another build (or of unknown origin) is drained
/// into the store first so its ring contents are not lost, then unloaded.
/// Returns whether the set was taken over; if not, there was a time with no
/// hooks attached, and the store has forgotten every terminal.
fn capture(
    pin_dir: Option<&Path>,
    data_dir: &Path,
    store: &mut Store,
    live: &SharedLive,
) -> anyhow::Result<(Capture, bool)> {
    let object = ttx_bpf_object::object();
    let Some(dir) = pin_dir else {
        store.forget_all().context("forget bindings")?;
        let cap = Capture::attach(object, None).context("load eBPF object")?;
        return Ok((cap, false));
    };
    let id = ttx_bpf::loader::object_id(object);
    let id_file = data_dir.join(PINNED_OBJECT_ID);
    let recorded: Option<u64> = std::fs::read_to_string(&id_file)
        .ok()
        .and_then(|s| s.trim().parse().ok());
    match (Capture::pins_complete(dir), recorded) {
        (true, Some(recorded)) if recorded == id => {
            eprintln!("ttxd: taking over pinned programs under {}", dir.display());
            return Ok((Capture::open(dir).context("open pinned maps")?, true));
        }
        (true, _) => {
            eprintln!("ttxd: pinned programs are from another build; draining and replacing");
            let mut old = Capture::open(dir).context("open old pinned maps")?;
            let mut totals = Written::default();
            let mut bad_version = 0;
            let mut meta_drops = old.stat(STAT_META_DROP).context("read meta drop counter")?;
            while drain(
                &mut old,
                store,
                live,
                &mut totals,
                &mut bad_version,
                &mut meta_drops,
            )? {}
            eprintln!(
                "ttxd: drained {} frames from the old rings ({} bad version)",
                totals.frames, bad_version
            );
        }
        (false, _) => {}
    }
    // From here until the new programs attach nothing is hooked, so a tty
    // object may be released and its address reused unseen.
    store.forget_all().context("forget bindings")?;
    // Untracked terminals stay untracked across a replace.
    let carried = Capture::pinned_untracked(dir)
        .map(|u| u.all())
        .unwrap_or_default();
    Capture::unload(dir).context("remove stale pins")?;
    let mut cap = Capture::attach(object, Some(dir)).context("load and pin eBPF object")?;
    if !carried.is_empty() {
        let mut set = cap
            .take_untracked()
            .context("new set has no untracked map")?;
        for ptr in &carried {
            // Fail closed: a daemon that cannot keep them dark does not run.
            set.insert(*ptr)
                .context("carry an untracked terminal over")?;
        }
        cap.put_untracked(set);
        eprintln!("ttxd: kept {} terminals untracked", carried.len());
    }
    std::fs::write(&id_file, id.to_string())
        .with_context(|| format!("write {}", id_file.display()))?;
    Ok((cap, false))
}

/// An exclusive lock, held for the daemon's life, on the pin directory
/// `pins`, kept as a file in `lock_dir` (bpffs holds only BPF objects).
/// Refuses when another daemon holds it.
/// Where pin-directory locks live, whatever socket path is in use.
const PIN_LOCK_DIR: &str = "/run/ttx";

fn lock_pins(lock_dir: &Path, pins: &Path) -> anyhow::Result<std::fs::File> {
    std::fs::create_dir_all(lock_dir).with_context(|| format!("create {}", lock_dir.display()))?;
    // `/sys/fs/bpf/ttx` and `/sys/fs/bpf/ttx/` are one directory.
    let pins: PathBuf = pins.components().collect();
    let key = ttx_bpf::loader::object_id(pins.as_os_str().as_encoded_bytes());
    let path = lock_dir.join(format!("pins-{key:016x}.lock"));
    // Root's alone: anyone able to open it could hold the lock and keep the
    // daemon from starting.
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;
    // SAFETY: flock on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        anyhow::bail!(
            "another ttxd is using the pin directory {} (lock {})",
            pins.display(),
            path.display()
        );
    }
    Ok(file)
}

fn lock(live: &SharedLive) -> anyhow::Result<std::sync::MutexGuard<'_, Live>> {
    live.lock()
        .map_err(|_| anyhow::anyhow!("live model poisoned"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_daemon_on_the_same_pin_directory_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pins = Path::new("/sys/fs/bpf/ttx");
        let first = lock_pins(tmp.path(), pins).expect("first");
        let err = lock_pins(tmp.path(), pins).expect_err("second");
        assert!(format!("{err:#}").contains("another ttxd"));
        // Another pin directory is another lock.
        lock_pins(tmp.path(), Path::new("/sys/fs/bpf/other")).expect("other");
        // The same directory spelled with a trailing slash is the same lock.
        assert!(lock_pins(tmp.path(), Path::new("/sys/fs/bpf/ttx/")).is_err());
        drop(first);
        lock_pins(tmp.path(), pins).expect("free again");
    }
}
