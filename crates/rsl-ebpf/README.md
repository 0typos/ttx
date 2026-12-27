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

[`pulse`](examples/pulse.rs) and its [BPF source](examples/pulse.bpf.c) form
an independent observer. It counts this thread's synthetic `getpid` calls
and emits one constant word per program version. It attaches seven hook
types, pins and removes each link, and replays every event before publishing.
It then interrupts a real tail-call update, verifies the old program still
responds, completes the switch and rolls back.

From the ttx workspace, `just kvm-toolkit` runs it in a disposable x86-64
Linux guest without a network, ttx or a daemon. It needs KVM, a bootable
kernel with BTF, Clang with the BPF target and the repository's guest tools.

- `image.loader(&globals)?` prepares Aya overrides for the same bytes.
  Aya handles ELF relocation and submits programs to the kernel verifier.
  Keep a returned `Hook::install` link alive for as long as the attachment
  should last. Use `Hook::load` separately for staging.
- Use `take` to move a map out of the loaded object. A `ProgramTable` writes
  descriptors and reads back program IDs. `mapping::Array::from_map` checks
  the kernel ABI before mapping any part of an element. Its raw pointer
  still requires the application's access and synchronization protocol.
- `Observer::from_link` holds a program descriptor independently of its
  link. Runtime and execution counts depend on kernel accounting.
  Unavailable skip counters stay unknown. A measured zero is distinct.
- Serialize all pin changes. Reconnect a missing tracing link only after
  checking the expected program or BTF target and the containing set's
  identity. Keep a conflicting pin intact.

## Read and recover

An unsafe `RingMap::reader` call requires exclusive consumer ownership
across all descriptors and pins. Keep the reader for the life of that map.
Readiness and cursor views do not consume events.

- `reader.read()?` borrows a committed record. An empty or busy ring
  returns `None`. Discards advance only the local cursor.
- `record.data()` borrows the payload, including across a ring wrap.
  `record.adjacent()?` stops at a discard or a busy reservation.
- `record.consume()` advances locally through the selected record.
  Commit any required application state, then call `reader.publish()`
  once for the completed prefix. Publish even after a discard-only pass.
- `reader.rewind()` replays the unpublished prefix. Dropping a reader
  never acknowledges it. Durable consumers must handle a crash between
  storing an event and publishing its position.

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
| `just kvm-loader` | Privileged loader tests in a guest, including pin failures, policy takeover and saturated counters |
| `just kvm-acceptance` | End-to-end capture, loss accounting, privacy, restart and recovery |
| `just kvm-acceptance bench-ebpf` | Seven pairs of 1,200 execs and 8 MiB of terminal output, with exact decoded bytes, loss and exec-count checks |
| `TTX_KVM_PREVIOUS=/path/to/ttxd TTX_KVM_TIMEOUT=180 just kvm-acceptance soak` | Kill the previous daemon, queue output during the outage, then search and decode 80,000 lines after takeover |
| `just kvm-upgrade` | Live switch, rejection and rollback with 64 active streams. Set `TTX_KVM_PREVIOUS` to a prior daemon with a different compatible kernel object to test across releases |
| `just check-ebpf-repro` | Both kernel objects built under different checkout paths |

The upgrade test preloads each writer separately, then compares the entire
output of all 64 concurrent writers across five switches. It reports the
kernel's cumulative skip count around each transition. In live mode a single
missed hook can lose a write without leaving a gap in the stored offsets.
The byte comparison still fails in that case.

For release comparisons, keep the kernel, guest CPU set (`TTX_KVM_CPUS`)
and scenario fixed. Alternate builds across boots. Compare the medians of
`daemon cpu_ms` and `load wall_ns` separately for `spawn` and `tty`. The
8,414 expected execs include the two workload drivers in each pair.

The ttx adapter owns hook selection, the event ABI, optional field groups,
privacy rules, retained output slots and durable receipts. The collector
and dispatcher still use `aya-ebpf`. The metadata, argument and pipe rings
use Aya's immediate consumption. The byte ring needs deferred publication.

### Updating ttx callers

`Capture::bytes()` and the first value of `bytes_and_counters()` now expose
a `RingMap`. Replace `bytes().next()` with a single reader as in the
compile-tested [`Capture::bytes` example](../ttx-bpf/src/loader.rs).
`Capture::take_ends()` and `Ends::open()` require explicit exclusive
consumer and storage guarantees. `Ends::take` borrows the owner mutably
until the guard drops.

Use `Capture::attach_with_policy` or `Capture::replace_with_policy` when
configured paths can be missing. Pass `None` for no policy. Pass
`Some(&[])` when no configured paths resolve. The latter still requires a
working layout or capture stops before the first hook attaches. On reload,
use `clear_rules()` for removal and `set_rules()` for a configured policy.
Stop capture for privacy if the policy cannot be enforced.

Exhaustive `LoadError` matches must handle
`Global` and `Image`. The [BTF study](../../spikes/e10-btf/README.md)
describes the read-width and layout errors.
