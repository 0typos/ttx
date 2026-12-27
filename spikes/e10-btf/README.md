# E10 · Typed BTF layouts for ttx

Resolve the [loader's five fixed tables](../../crates/ttx-bpf/src/loader.rs) once,
keep the fields and drop the reader. This standalone experiment uses the
[RSL reader](https://github.com/RawSocketLabs/rsl/tree/289838df15d25b3082010583336bec08e49a55b2/codecs/btf).
It reads raw BTF offline. It never loads an object, attaches a probe or
accesses memory through a pointer.

```rust
use rsl_ebpf::btf::{Btf, PointerSize};
use e10_btf::TtxLayout;

fn inspect(bytes: &[u8]) -> Result<u32, Box<dyn std::error::Error>> {
    let layout = {
        let btf = Btf::parse(bytes)?.with_pointer_size(PointerSize::Bits64);
        TtxLayout::resolve(&btf)?
    };
    Ok(layout.tty.index.byte_offset())
}
```

The caller supplies the target pointer width. This adapter requires 64-bit
pointers. Resolve again for a different kernel. The [schema](src/lib.rs)
keeps byte order and concrete integer types. For example,
`layout.tty.termios.flags` reads from a tty sample while `layout.tty.local_flags`
reads from a ktermios sample. Driver and exec counter reads preserve the
whole value, including high bits. [Shape checks](src/shape.rs) distinguish
`file **` from `file *`, verify the first two winsize members and require the
ID wrappers to contain a four-byte `val` at zero. A flexible array says
nothing about the availability of a runtime element.

| Table | Rows | Failure |
| --- | ---: | --- |
| Required tty and process | 31 | Reject the layout |
| Stdio | 12 | Withhold stdio and rules |
| Splice | 9 | Withhold splice |
| Rules | 2 | Withhold rules |
| Owner | 2 | Withhold owner |

`TtxLayout::inspect` reports every row, including errors after the first.
`layout.for_each_offset` emits only complete, enabled tables in declaration
order. Zero is valid except for the two disable switches `OFF_TASK_FILES`
and `OFF_SB_DEV`. The frame path's separate use of `OFF_FILE_PRIVATE` is
outside these tables.

## Run

Use this directory. Tests compile [synthetic C declarations](tests/layout.c)
with Clang's little- and big-endian BPF targets and extract metadata with
`llvm-objcopy`. The [contract tests](tests/contract.rs) check the order,
global, owner and member of every row against the loader source.

```bash
set -euo pipefail
cargo test --locked
cargo run --release --locked -- /sys/kernel/btf/vmlinux
```

Stdout is TSV with table, global, owner.member and byte offset or error.
Normal mode fails on an invalid section or required group. After the
required group resolves, stderr reports unavailable extensions and the
three expected size globals in bytes from `read_widths()`. Add
`--strict` before the file to require all 56 checked fields. Unknown
driver and exec counter representations fail even in normal mode.

Passing this check does not establish runtime compatibility. It excludes
dynamic register and exit fallbacks, write accounting, enum constants,
splice sizes and kernel symbols, and the meaning of signed values after
conversion. The [production loader](../../crates/ttx-bpf/src/loader/layout.rs)
uses the [RSL toolkit](../../crates/ttx-bpf/README.md) to check the
representations of all 56 fields and derives PTY constants from the driver
members. Required fields must validate. Each optional group succeeds or
fails as a unit. File rules also require the descriptor group on both
initial load and pinned takeover. The loader passes validated bindings
to Aya for relocation and attachment.

### Updating callers

Use `layout.read_widths()` for the three size globals. The original
`layout.narrower_reads()` remains available to reproduce the fixed-width
comparison at `e5bd4f06`. The CLI's strict mode now accepts both supported
widths of each field. Its TSV format is unchanged.

Exhaustive matches on `ttx_bpf::BtfError` need a `BtfError::Layout(context, cause)`
arm for loader failures. The optional cause preserves the reader's error.
The standalone owned index still uses its original errors.

## Snapshot results

2026-12-27 UTC, ttx `aff17f45`. On the [seven recorded inputs](https://github.com/RawSocketLabs/rsl/blob/01082770198db5e9a6c636c17a0b2fd521127631/codecs/btf/benches/external/RESULTS.md#inputs),
a traversal of libbpf 1.7.0 enumerated all matching structs and anonymous
paths before selecting a member. The adapter agreed on 247 offsets and 145
ambiguous queries. The 3.10, 4.19 and 5.3 snapshots had duplicate definitions.
The other four resolved all 56 offsets, also matching ttx's existing reader.

| Target BTF | Driver type and subtype | Exec ID | Declared pid numbers |
| --- | --- | --- | --- |
| 5.11 arm64 | signed 16-bit integers | u64 | one upid |
| 7.3.6, 7.3.8 and 7.3.9 x86-64 | unsigned 32-bit enums | u64 | flexible upid array |

At `e5bd4f06` the object read two bytes per driver field and four for the
exec ID. All four complete snapshots failed the original width check.
The loader now selects 2/2/8 bytes on the 5.11 snapshot and 4/4/8 on the
7.3 snapshots. Legacy shorts use the historical PTY code 4. The 7.3
enums supply code 3. The object translates the two sides to stable event
codes after comparing the full values. Only a repeated, successfully read
exec ID suppresses the second callback. An unreadable ID or unavailable
task storage can admit both callbacks.

## Cost of 56 fields

The `current_*` labels in the original experiment refer to the standalone
owned offset index. The measurements below predate loader integration.

On the same Linux 7.3.8 x86-64 host, CPU 18 of a Threadripper 7970X,
performance governor, Rust 1.100.0. Use a trusted little-endian section
with all five tables for the [timing](examples/measure.rs) and
[allocation](examples/allocations.rs) examples.

```bash
set -euo pipefail
cargo build --release --locked --examples
bin=$(cargo metadata --format-version=1 --no-deps --offline | jq -r .target_directory)/release/examples
raw=/sys/kernel/btf/vmlinux
taskset -c 18 "$bin/measure" "$raw" | python3 -c '
import collections, statistics, sys
groups = collections.defaultdict(list)
for line in sys.stdin:
    name, value = line.split()
    groups[name].append(float(value))
for name, values in groups.items():
    if name.endswith("_bytes"):
        print(name, int(values[0]))
    else:
        assert len(values) == 66
        print(name, statistics.quantiles(values, n=4, method="inclusive"))'
"$bin/allocations" "$raw"
```

| 7.3.8 host BTF | Owned offset index | Typed adapter |
| --- | ---: | ---: |
| Parse, resolve and drop reader, ms | 8.32 [7.84–8.38] | 1.85 [1.85–1.97] |
| Resolve on a parsed reader, µs | 2.62 [2.48–2.63] | 11.06 [10.80–11.53] |
| Visit saved offsets, ns | 8.23 [7.69–8.24] | 9.12 [8.57–9.13] |
| Kept layout, bytes | 224 | 440 |
| Heap allocation calls during parse | 113,033 | 33 |
| Peak requested heap bytes during parse | 5,575,847 | 1,261,400 |

Times are medians [middle 50%] of six rounds of eleven calibrated batches,
rotating operation order. Both reuse paths feed each offset to the same
`black_box` sink. The comparison excludes file I/O, global patching and
Aya's separate parse. The typed setup checks more than the offset reader.
Resolve once. Repeated resolution on an existing reader costs more.

A separate counting allocator measured requested heap bytes, excluding
the common input. The host reader retained 717,824 bytes of indexes until
dropped. Resolving and visiting the typed layout allocated nothing on each
complete input. These figures measure metadata work only.
