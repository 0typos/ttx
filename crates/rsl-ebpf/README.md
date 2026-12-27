# rsl-ebpf

Build Linux observability tools with typed kernel layouts, checked object
bindings, owned links and replayable ring reads. This workspace crate has
no dependency on ttx. Its default build uses only `core` and `alloc`.

| Feature | What it adds |
|---|---|
| Default | Scalar overrides, map contracts, ring framing, counter arithmetic and the two-slot switch protocol |
| `btf` | RSL's borrowed BTF reader and a resolver for typed field groups |
| `linux` | Mapped arrays, ring readers, position observers and readiness polling |
| `aya` | Linux support, ELF inspection, verification and attachment, typed maps, program inspection and pinned link recovery |

Use a path dependency on this directory. The portable core and Linux
mappings target Rust 1.85. Aya 0.14 requires at least Rust 1.87. The BTF
feature pins the RSL reader revision in [Cargo.toml](Cargo.toml).

## Start offline

Run the inspector against a relocatable BPF ELF built for either byte order.
It lists programs, maps and exported read-only symbols in name order without
loading the object or displaying bound values.

```sh
cargo run --locked -p rsl-ebpf --features aya --example inspect -- "$OBJECT"
```

1. Parse the target BTF and select its pointer size. Use
   `btf.unique_struct("tty_struct")?.member("index")?.integer::<i32>()?`
   for a single field. Use [`Resolver::checked`](src/layout.rs) to validate
   groups of fields against the same index. A rejected group returns the
   offending binding and the cause. Independent groups can still resolve.
2. Combine the successful groups with [`Globals::extend`](src/globals.rs).
   Matching values coalesce. A conflict in either width or value leaves the
   previous plan intact. A zero offset is valid unless the consumer reserves it.
3. Call `Image::parse(bytes)?.validate(&globals)?` before changing pins.
   Names, definition, section, extents, width, overlap and native byte order
   are checked. Request `inventory()` separately to decode the programs and
   the legacy, BTF-defined and internal maps.
4. Before reusing a map, compare its actual kernel metadata with `Spec::check`.
   `Capacity::Existing` relaxes only the entry count. The application still
   has to validate the schema and ownership of the contents.

With both `aya` and `btf`, `image.btf()?` reads the object's own type
layouts. Absent metadata yields `None`. Malformed, duplicated or incompatible
metadata returns an error. Use these layouts for event or map payloads
declared by the producer. Resolve kernel fields separately against vmlinux.
For example, `pulse` resolves a `Field<u64>` once from the C event definition
and calls `word.read(record.data())?` without an aligned cast or a copy of
the record. Keep the field only while that event ABI remains in use.

## Load and observe

This single-threaded observer needs only `rsl-ebpf` with the `aya` and
`btf` features. Pass the object compiled from [pulse.bpf.c](examples/pulse.bpf.c)
as the first argument in an isolated Linux guest. The tracepoint observes
the caller's own `getpid` and sends one constant word.

```rust
use rsl_ebpf::globals::Globals;
use rsl_ebpf::image::Image;
use rsl_ebpf::loader::{RingMap, take};
use rsl_ebpf::program::Hook;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(std::env::args_os().nth(1).ok_or("missing object")?)?;
    let image = Image::parse(&bytes)?;
    let cookie = image.btf()?.ok_or("missing BTF")?
        .unique_struct("pulse_event")?.member("cookie")?.integer::<u64>()?;
    let id = std::process::id();
    let mut globals = Globals::default();
    globals.set("OWNER", id)?;
    globals.set("COOKIE", 42u64)?;
    let mut object = image.bind(&globals)?.load()?;
    let events: RingMap = take(&mut object, "PULSES")?;

    // SAFETY: This process is the only consumer of this new, unpinned ring.
    let mut reader = unsafe { events.reader()? };
    let hook = Hook::TracePoint { category: "syscalls", event: "sys_enter_getpid" };
    let link = hook.install(&mut object, "at_trace")?;
    assert_eq!(std::process::id(), id);
    drop(link);

    let record = reader.read()?.ok_or("missing event")?;
    assert_eq!(cookie.read(record.data())?, 42);
    record.consume();
    reader.publish();
    assert!(reader.read()?.is_none());
    println!("one typed event acknowledged");
    Ok(())
}
```

[`pulse`](examples/pulse.rs) and its [BPF source](examples/pulse.bpf.c) form
an independent observer. It counts this thread's synthetic `getpid` calls
and emits one constant word per program version. It attaches seven hook
types, pins and removes each link, and replays every event before publishing.
It then interrupts a real tail-call update, verifies the old program still
responds, completes the switch and rolls back.

From the ttx workspace, `just kvm-toolkit` runs it in a disposable x86-64
Linux guest without a network, ttx or a daemon. It needs KVM, a bootable
kernel with BTF, Clang with the BPF target and the repository's guest tools.

- `image.bind(&globals)?.load()?` loads the exact bytes validated by
  `bind`. The [prepared loader](src/image.rs) borrows the ELF and overrides.
  Drop the symbol index when it is no longer needed. Set target BTF, map
  capacities and pin paths before loading. The dispatcher reuses one
  prepared loader with a different target table for each hook.
  Aya handles ELF relocation and submits programs to the kernel verifier.
  Keep a returned `Hook::install` link alive for as long as the attachment
  should last. Use `Hook::load` separately for staging.
- Use `take` to move a map out of the loaded object. A `ProgramTable` writes
  descriptors and reads back program IDs. `mapping::Array::from_map` checks
  the kernel ABI before mapping any part of an element. Its raw pointer
  still requires the application's access and synchronization protocol.
- `Observer::from_link` holds a program descriptor independently of its
  link. For a verified, detached `TracingProgram`, use
  `Observer::from(program)` to keep its counters across reattachment.
  Runtime and execution counts depend on kernel accounting.
  Unavailable skip counters stay unknown. A measured zero is distinct.
  Run `cargo run --locked -p rsl-ebpf --features aya --example link-stats -- "$LINK"`
  to sample specific pinned links without reading map contents. Pass
  multiple paths to distinguish dispatchers with the same ELF name.
  Compare samples only while the program ID and installation are stable.
- Serialize all pin changes. Reconnect a missing tracing link only after
  checking the expected program or BTF target and the containing set's
  identity. Keep a conflicting pin intact.

## Read and recover

An unsafe `RingMap::reader` call requires exclusive consumer ownership
across all descriptors and pins. Keep the reader for the life of that map.
Readiness and cursor views do not consume events.

- Use `ring::wait([Some(events.as_fd()), stop], timeout)?` to wait on a
  ring and an optional stop descriptor. It returns one flag per slot.
  A disabled slot is always false. A signal returns `Interrupted` so
  the caller can check for shutdown. A hangup fails the whole wait.
  For a single nonblocking check, `ring::pending(&events)?` treats
  interruption as possible work.
- For a timer-driven ring, create `let wake = Wakeup::new(events.as_fd())?;`
  once. Wait on `wake.as_fd()` and call `wake.acknowledge()?` before
  draining. Unread records can then stay queued without waking every
  pass. Keep the timer for producers that suppress notifications.
- `reader.read()?` borrows a committed record. An empty or busy ring
  returns `None`. Discards advance only the local cursor.
- To process a fixed prefix, save `let end = reader.producer();` once.
  Use `reader.read_before(end)?` throughout the pass. Discards and adjacent
  reads stop at that position even if the producer has moved on. A busy
  reservation can still stop the pass early.
- `record.data()` borrows the payload, including across a ring wrap.
  `record.adjacent()?` stops at a discard or a busy reservation.
- `record.consume()` advances locally through the selected record.
  Commit any required application state, then call `reader.publish()`
  once for the completed prefix. Publish even after a discard-only pass.
- `reader.rewind()` replays the unpublished prefix. Dropping a reader
  never acknowledges it. Durable consumers must handle a crash between
  storing an event and publishing its position.
- `reader.consumer()` shares a read-only cursor with an independent
  observer without another mapping. It can outlive the reader and
  observes only published positions.

For live replacement, the caller serializes writers and implements
[`switch::Control`](src/switch.rs) over a five-word selector and two slots
per target. Install the inactive targets, seal their actual IDs in stable
order, then activate with one selector write. Recheck the old slot before
rolling back. Never reuse a generation ID for different code or layouts.

## Verify the ttx integration

| Command | Coverage |
|---|---|
| `cargo test --locked -p rsl-ebpf --all-features` | Framing, lifetime checks, ELF failures, map compatibility and interrupted switches |
| `cargo test --locked -p ttx-bpf-object` | Both embedded ELFs, the producer's 16 fields in three shared structs, and kernel bindings where available |
| `cargo test --locked --manifest-path spikes/e10-btf/Cargo.toml` | Independent compiler-generated fixtures for all 56 fields and the allocation check |
| `just kvm-loader` | Privileged tests for rejected replacements, pin failures, policy takeover, saturated counters and observing programs across reattachment |
| `just kvm-acceptance` | End-to-end capture, loss accounting, privacy, restart and recovery |
| `just kvm-acceptance bench-ebpf` | Seven repetitions of 1,200 execs, 8 MiB of terminal output and 1 MiB of pipe writes, with exact decoded bytes, loss and exec-count checks |
| `TTX_KVM_PREVIOUS=/path/to/ttxd TTX_KVM_TIMEOUT=180 just kvm-acceptance soak` | Kill the previous daemon, queue output during the outage, then search and decode 80,000 lines after takeover |
| `just kvm-upgrade` | Live switch, rejection and rollback with 64 active streams. Set `TTX_KVM_PREVIOUS` to a prior daemon with a different compatible kernel object to test across releases |
| `just check-ebpf-repro` | Both kernel objects built under different checkout paths |

The upgrade test preloads each writer separately, then compares the entire
output of all 64 concurrent writers across five switches. It checks the
program IDs of the four exec, exit, write and writev dispatchers and
reports their counters even while the daemon is stopped. In live mode a single
missed hook can lose a write without leaving a gap in the stored offsets.
The byte comparison still fails in that case.

For release comparisons, keep the kernel, guest CPU set (`TTX_KVM_CPUS`)
and scenario fixed. Alternate builds across boots. Compare the medians of
`daemon cpu_ms` and `load wall_ns` separately for `spawn`, `tty` and `pipe`.
For `tty`, `load writer_cpu_ns` includes the kernel work on the writer's
thread and excludes time blocked on the terminal. The `bench` scenario
also runs without capture. Its summary shows `base_writer_cpu_ms` beside
`writer_cpu_ms` for line and block output.
Use `thread ttxd cpu_ms` for capture and `thread ttxd-write cpu_ms`
for the recording queue's worker. The daemon total already includes
workers visible at sampling. Where the kernel exposes per-thread I/O
counters, `main writes` and `storage writes` count their respective
write calls over the same interval. Compare these with `stat:pty_calls`
to see how much work is batched for the same input. The summary uses
`n/a` for missing or partial samples, including older guests that
only reported worker times above 1 ms. The sampler omits zero counter
deltas. When each repetition has kernel statistics, the summary includes
those zeros in loss medians and shows the sum in `*_total`. Check both
before comparing CPU cost. A single lossy run can have a median of zero.
The 8,421 expected execs include the three drivers in each repetition.
The pipe check compares 4,096 numbered 256-byte writes per stream with
the sink's copy and requires a clean end.

The ttx adapter owns hook selection, the event ABI, optional field groups,
privacy rules, retained output slots and durable receipts. The collector
and dispatcher still use `aya-ebpf`. All four event rings use the same
reader. The daemon maps them under its pin lock before consuming a clean
handoff. Two pins that alias the same ring are rejected even on legacy
drains.

| Ring | When the daemon acknowledges a record |
|---|---|
| META | After retaining any required terminal exclusion on disk |
| ARGS | After copying the arguments into a buffer reused within the pass, before storing them |
| OUT | After the output handler has finished with the borrowed payload |
| BYTES | After settling receipts for a batch, including accounted loss during an outage |

The daemon samples OUT before ARGS. It waits for those arguments before
processing output through the saved OUT position. A discarded reservation
at the end of that prefix cannot admit a later writer's data.

### Updating ttx callers

Replace `image.loader(&globals)?.load(bytes)?` with
`image.bind(&globals)?.load()?`. A binding failure is an `image::Error`.
Loading the prepared object can still return `aya::EbpfError`.

`Capture::bytes()`, `meta()` and the first value of `bytes_and_counters()`
return shared `RingMap` references. `args()` and `out()` return optional
references for older captures. Replace each Aya `.next()` loop with a
single reader as in the compile-tested [`Capture::bytes` example](../ttx-bpf/src/loader.rs).
Every successful record needs explicit consumption and publication.
`Capture::take_ends()` and `Ends::open()` require explicit exclusive
consumer and storage guarantees. `Ends::take` borrows the owner mutably
until the guard drops.

Use `Capture::attach_with_policy` or `Capture::replace_with_policy` when
configured paths can be missing. Pass `None` for no policy. Pass
`Some(&[])` when no configured paths resolve. The latter still requires a
working layout or capture stops before the first hook attaches. On reload,
use `clear_rules()` for removal and `set_rules()` for a configured policy.
Stop capture for privacy if the policy cannot be enforced.

Exhaustive `LoadError` matches must handle `Global`, `Image` and
`RingAlias`. A saved position behind the local cursor or ahead of the
producer now yields `ring::Fault::Frontier` from `read_before`.
The [BTF study](../../spikes/e10-btf/README.md)
describes the read-width and layout errors.
