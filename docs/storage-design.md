# Storage design: cold format and delta history

Status: the owner approved the staged roadmap on 2026-11-25; the refinements
below (hints, star baselines, the owner boundary) were proposed after the
measurements and are not separately confirmed. Nothing is built yet. The
roadmap steps are ordered so each is useful alone, and each names the end
state it leads to (decision 44 in [Discovery](../DISCOVERY.md)).

## What ttx owns

ttx answers the storage question: store recorded bytes efficiently and
safely, reproduce any command's output exactly and quickly, and delete or
retract it immediately. Meaning (which entity a command belongs to) is a
higher system's job. ttx takes its associations only as **hints**: stable
ids with renamable names, attached to sessions or individual commands. A
hint never changes what is stored, only how it is encoded.

## Invariants

- Exact reconstruction: every command's output reads back byte for byte
  (`impl Read`), with each block's checksum verified, whatever the encoding.
- Deletion stays exact and synchronous. A requested delete may take seconds
  (it is rare); it returns only when the bytes are gone, including any
  re-encoding of outputs that used a deleted baseline.
- Retention stays per kind and per segment, and eviction frees bytes.
- Encoding is rebuildable layout: changing hints, or a better baseline,
  re-encodes in the background. Reads never wait on it.
- Deltas never cross an owner (uid), so one user's delete never rewrites
  another's history. Within an owner, a baseline may come from another hint
  or entity (same command, similar output): the encoding never carries
  provenance. Where an output came from is read from its own record and
  hints, never from its baseline. The owner raised that baselines shared
  across entities could blur provenance; this rule keeps the storage gain
  without that.

## Measured 2026-11-25

Read-only pass over the development host's store (`/var/lib/ttx`, 1.6 GB
of segments and output files plus a 287 MB index), zstd 19:

| Kind | On disk | Each file compressed | Best alternative measured |
|---|---|---|---|
| host process stream | 878.5 MB | 259.1 MB (3.4x) | (not output; no payload alternative) |
| pipes (runs + output) | 340.2 MB | 84.8 MB | output only: 47.6 MB; with a dictionary 40.0; delta against the previous output of the same argv 19.6; content-defined 8 KiB chunks 16.2 |
| shells, observed copy | 111.6 MB | 15.5 MB | output only: 0.9 MB |
| rendered-text archive | 247.0 MB | 31.3 MB | content-defined chunks are worse than whole-file (21.2 vs 14.0 MB of output) |
| ptys | 44.3 MB | 10.7 MB | output only: 3.4 MB |
| shells, proxy copy | 2.0 MB | 0.7 MB | |

- Compressing sealed files alone takes the store from 1.6 GB to about
  400 MB (4x). It is the largest, simplest win.
- Command-keyed deltas on pipe output (2.4x over compression) come within
  1.2x of store-wide content-defined chunking, under the 1.3x bar set for
  taking on chunking's purge and accounting costs. Chunking is dropped.
- The two copies of a managed shell share almost no chunks (0.1 MB at
  8 KiB), so collapsing them is not worth doing now.
- Dictionaries help little (16% on pipe output).
- The host process stream is half the raw store and compresses worst. It
  needs a columnar look of its own. The index (287 MB) is larger than the
  text it indexes; check it separately.

`find / -xdev` outputs (661k paths, 50 MB; with size and mtime, 66 MB),
delta = zstd 19 `--patch-from` the baseline:

| Baseline to target | Stored alone | As a delta | Decode |
|---|---|---|---|
| same host, 10 min later (names) | 3.40 MB | 5.6 KB (606x) | 69 ms |
| same host, 10 min later (with size, mtime) | 4.97 MB | 6.8 KB (730x) | 90 ms |
| two versions of one Ubuntu image (names) | 133 KB | 357 B (372x) | 5 ms |
| same, with size and mtime, rows | 220 KB | 35.9 KB (6.1x) | 6 ms |
| same, with size and mtime, columns split | 194 KB | 6.3 KB (31x) | |
| Fedora host to Ubuntu image | 133 KB | 127 KB (1.0x) | 31 ms |

- A baseline 20 minutes old does as well as the previous run (6.9 vs
  6.8 KB): a star around a baseline loses nothing to a chain here.
- Exact line overlap predicts the unrelated pair (Jaccard 0.004, no gain)
  but undersells the image pair with rebuilt mtimes (0.35, yet 6x). The
  trial encode, not the similarity estimate, must decide.
- Splitting tabular output into columns before the delta is worth 5.7x on
  output whose values change while its rows stay.
- Reconstruction runs at roughly 700 MB/s. Encoding at level 19 takes about
  8 s per 66 MB, acceptable only in the background compactor.

## Design

- **Hot tier:** the append-only segment log, unchanged. Capture, attach and
  live reads stay on it.
- **Cold tier:** a sealed segment becomes one immutable file: frame
  metadata and timestamps in their own column, output bytes in seekable,
  independently compressed zstd blocks with per-block checksums. Write to a
  temporary file, fsync, rename, then remove the segment. Deletion and
  retention remain unlinks.
- **Delta history:** each finished command's output is one logical object.
  The compactor may store it as a delta against a baseline in the same
  owner's domain:
  1. Candidates, cheapest first: same hint and same normalized command
     (program file, flags; paths and numbers masked; directory); same
     normalized command; same hint; similar output (MinHash over line
     hashes, looked up by LSH).
  2. Trial-encode the best two; keep the delta only if it beats storing
     alone by a margin (start at 50%).
  3. Star, not chain: outputs diff against a baseline, version order is
     metadata, and reading is one decode. A new baseline is chosen when
     savings fall off. Baselines roll forward so a baseline is never older
     than what depends on it, and oldest-first eviction removes a baseline
     with its dependents.
  4. Tabular output (paths, sizes, times; `ls`, `ps`, `find -printf`) may
     be split into columns before the delta.
- **Rehoming:** a continuous background pass may move outputs, and
  baselines themselves, onto a better baseline when hints change, a better
  candidate appears, or the history reads more clearly for the long term.
  Rehoming a baseline re-encodes its dependents against the new one, so a
  read stays one decode, unless a measured case justifies a depth of two.
- **Divergence tracking:** the catalog records, for each output, its
  baseline, delta size, stored-alone size and time. It can show when a
  series drifts from its baseline, when a new baseline was split off, and
  whether each split saved space.
- **Raw export:** any output can be materialized as an independent file on
  request. Each output's alone-size is recorded, so the saving is always
  reportable.
- **Catalog:** objects, baselines, hints and versions in a small table that
  can be rebuilt by scanning the self-describing cold files. It stays out
  of the search index, which is derived; the catalog is authoritative.
- **Cache:** in memory, keyed by object, view and deletion generation. No
  spill to disk until misses are measured as costly; rendered text is
  already stored, and the page cache serves repeated reads.
- **Recovery:** block checksums with a scrub that reports damage the way
  gaps are reported today, and an extra copy of baselines with many
  dependents (damage to a baseline reaches every dependent).

## Roadmap

| Step | What | Gate |
|---|---|---|
| 1 | Seal segments on age or idle (64 MiB rotation alone never seals a long-lived terminal); cold format v2 with seekable zstd blocks; readers take both | none |
| 2 | The same for the rendered-text archive | none |
| 3 | A columnar look at the host process stream | measure |
| 4 | Hints: stable ids with renamable names on sessions and commands, fed by the higher system | none |
| 5 | Delta history for pipe output: candidates, trial encode, star baselines, synchronous re-encode on delete | step 1 |
| 6 | Column split for tabular output; delta history for terminal command output | step 5 measured |
| 7 | Background rehoming and similarity candidates (MinHash/LSH) | step 5 measured |
| 8 | In-memory view cache keyed by object, view and deletion generation; measure hit rate and miss cost before any disk spill | step 5 |

Dropped unless new measurements say otherwise: store-wide content-defined
chunking, collapsing the two copies of a managed shell, a disk-spilling
cache, and per-pack parity.

## Open questions

- How a command's output is delimited for terminal recordings (pipe output
  already has a file per command and destination).
- Which compression level the compactor can afford under load.
- Whether hints arrive through the daemon API (service keys with a new
  bit) or only from root.
- The search index backend. The owner prefers a Rust-native store tuned to
  this workload over SQLite. SQLite stays while it is only the rebuildable
  index; revisit (Tantivy, or redb or fjall with an own inverted index) when
  search latency, indexer lag or index size calls for it. The index is
  already larger than the text it indexes. The fast in-memory layer with
  opportunistic, ordered writes the owner described is the hot segment log.
