# ttx eBPF integration

The [RSL eBPF toolkit](https://github.com/RawSocketLabs/rsl/tree/289838df15d25b3082010583336bec08e49a55b2/observability/ebpf) owns BTF layout resolution, object binding,
map and link lifetimes, ring consumption and switching. The [workspace
manifest](../../Cargo.toml) pins one RSL revision for all four consumers.
Keep the [standalone BTF study](../../spikes/e10-btf/Cargo.toml) on the
same revision. The kernel programs and application policy live in ttx.

## Exercise the toolkit

[`pulse`](examples/pulse.rs) and its [BPF source](examples/pulse.bpf.c) form
an independent observer. It counts this thread's synthetic `getpid` calls
and emits one constant word per program version. It attaches seven hook
types, pins and removes each link, and replays every event before publishing.
It then interrupts a real tail-call update, verifies the old program still
responds, completes the switch and rolls back.

From the ttx workspace, `just kvm-toolkit` runs it in a disposable x86-64
Linux guest without a network, ttx or a daemon. It needs KVM, a bootable
kernel with BTF, Clang with the BPF target and the repository's guest tools.

Run `cargo run --locked -p ttx-bpf --example link-stats -- "$LINK"`
to sample pinned links without reading map contents. Pass multiple paths
to distinguish dispatchers with the same ELF name. Compare samples only
while the program ID and installation are stable.

## Verify the ttx integration

| Command | Coverage |
|---|---|
| `just kvm-toolkit` | Synthetic events, link ownership, replay and live program replacement without the daemon |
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
single reader as in the compile-tested [`Capture::bytes` example](src/loader.rs).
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
