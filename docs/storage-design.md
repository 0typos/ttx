# Storage design: cold format and delta history

Status: the owner approved the staged roadmap on 2026-11-25; the refinements
below (hints, star baselines, the owner boundary) were proposed after the
measurements and are not separately confirmed. For current segment sealing
and pack retention, see the [operator guide](operator.md). The original
roadmap steps are ordered so each is useful alone, and each names the end
state it leads to (decision 44 in [Discovery](../DISCOVERY.md)).

## What ttx owns

ttx answers the storage question: store recorded bytes efficiently and
safely, reproduce any command's output exactly and quickly, and delete or
retract it immediately. Meaning (which entity a command belongs to) is a
higher system's job. ttx takes its associations only as **tags** (decision 47
in [Discovery](../DISCOVERY.md)): stable ids with renamable names, attached
to any recording or command by anyone who can read it, retroactively. A tag
never changes what is stored or who may see it, only how it is encoded,
found and (within the caps) how long it is kept.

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
- **Catalog:** objects, baselines, tags and versions in redb (decision 46),
  rebuildable by scanning the self-describing cold files. It stays apart
  from the search index, which is derived (Tantivy over unique text chunks
  in the end state); the catalog is authoritative.
- **Terminal unit:** a command's derived range of raw bytes (decision 48);
  spans without a reliable boundary are cold-compressed only.
- **Cache:** in memory, keyed by object, view and deletion generation. No
  spill to disk until misses are measured as costly; rendered text is
  already stored, and the page cache serves repeated reads.
- **Recovery:** block checksums with a scrub that reports damage the way
  gaps are reported today, and an extra copy of baselines with many
  dependents (damage to a baseline reaches every dependent).

## Expired output packs

An hourly pack keeps one row per output destination. Expiry clears the
records and preserves the command identity, original length, end time
and end metadata. SQLite's full auto-vacuum returns whole free pages.
It can leave substantial unused space on pages that still hold short
expiry rows. A regular SQLite `VACUUM` packs those rows together without
changing the file format or the retention policy.

The daemon considers the oldest eligible pack after retention, under
the same lock as other pack writers. It tries at most one per pass.
Packs qualify after an idle hour, at 1–16 MiB, with no live records
and more than 128 B of file length per row. Dense rows averaged 55 B
including page overhead in the measurements below. The size limit
bounds the input, not lock duration. A concurrent reader can delay the
rewrite until another pass. The writer uses a zero busy timeout and
backs off for an hour on contention, unknown free space, or less than
256 MiB available. Late output can still join the same hour.

### Measurements on 2026-12-16

The test host used Btrfs with Zstandard level 1. The largest component
was the search index at about 6.1 GiB on disk. Btrfs reported 7.8 GiB
of the main database's logical extents shared. A bulk rewrite could
increase allocation while snapshots hold the old extents. The index
was left in place.

Of 410 hourly packs, 238 had no live output. The size and density
limits selected 201 for an isolated trial on the store filesystem.
Each trial used a private reflink copy of one expired pack. The test
checked SQLite integrity and compared a digest of every column in
primary key order across all 8,017,037 rows. All copies shrank.

| Across 201 packs | Before | After |
| --- | ---: | ---: |
| Disk usage measured by `compsize -b` | 881.31 MiB | 411.27 MiB |
| File lengths | 1,727.98 MiB | 418.56 MiB |
| Median time to scan for live runs | 3.31 ms | 1.29 ms |

The difference in compressed footprint was 470.04 MiB (53.3%). This
measures the files in isolation. Old extents shared with snapshots can
remain allocated, and the rollback journal temporarily needs space.
The scan used the retention query three times per file and averaged
those times. With the host SQLite library, the median rewrite took
33.7 ms, the 95th percentile 40.5 ms and the maximum 182.2 ms. Storage
latency and contention can push the daemon's lock time higher.

After deployment, the first three live packs went from 13.06 MiB to
6.18 MiB on disk. All 121,381 rows matched their pre-deployment digests.
The inodes were unchanged and each file passed SQLite's quick check.

### Avoiding a header write on every open

Setting `auto_vacuum=FULL` on an already configured pack committed a
header change even on an otherwise empty operation. That invalidated
the cached count and required a rollback journal. The writer now checks
the mode first. It keeps full auto-vacuum, secure deletion and the
extra directory sync on commit.

The following are medians of five alternating release-build trials
comparing the original writer with the header fix in `b839f3c2cb94`.
Each trial used a fresh pack with 150 runs and eight 180 B records per
run. Each timed operation opened the pack once per run. Writes are the
process's `syscw` delta from Linux I/O accounting, including journals.

| Operation repeated 150 times | Before | After | Write calls before | Write calls after |
| --- | ---: | ---: | ---: | ---: |
| Open and close | 1,719 ms | 10.9 ms | 900 | 0 |
| Remove an absent command | 1,657 ms | 14.4 ms | 900 | 0 |
| Insert one destination per run | 3,526 ms | 1,990 ms | 3,027 | 2,127 |
| Expire each run | 3,600 ms | 2,228 ms | 2,892 | 1,992 |

An interruption test stopped the release-built pack helper at three
rollback journal sizes and once after the main file began changing.
Normal startup recovery preserved all 48,000 synthetic expiry rows in
each trial. A retry compacted the pack, and a second pass skipped it.

### Publishing the first pack of an hour

Opening a new database directly at its final path let the indexer find
the file before the output table existed. In a test that opened the pack
as soon as its name appeared, 49 of 50 reads failed with a missing table.
All 50 succeeded with staged publication. In 30 alternating pairs, median
time to create the first pack, including helper startup and exit, went
from 37.52 ms to 14.64 ms on the test filesystem.

The writer initializes only an empty schema in a temporary file in the
same directory. It uses an in-memory journal for that step, closes SQLite,
syncs the file and publishes it without replacing any concurrent winner.
It syncs the directory before accepting output. A crash during setup may
leave an unused empty file. Only the published pack receives records,
using the original on-disk rollback journal and durability settings.

## Roadmap

| Step | What | Gate |
|---|---|---|
| 1 | Seal segments on age or idle (64 MiB rotation alone never seals a long-lived terminal); cold format v2 with seekable zstd blocks; readers take both | none |
| 2 | The same for the rendered-text archive | none |
| 3 | A columnar look at the host process stream | measure |
| 4 | Tags: stable ids with renamable names on any recording or command, audited, read right to attach (decision 47) | none |
| 5 | Delta history for pipe output: candidates, trial encode, star baselines, synchronous re-encode on delete | step 1 |
| 6 | Column split for tabular output; delta history for terminal command output | step 5 measured |
| 7 | Background rehoming and similarity candidates (MinHash/LSH) | step 5 measured |
| 8 | In-memory view cache keyed by object, view and deletion generation; measure hit rate and miss cost before any disk spill | step 5 |

Dropped unless new measurements say otherwise: store-wide content-defined
chunking, collapsing the two copies of a managed shell, a disk-spilling
cache, and per-pack parity.

## Open questions

- Which compression level the compactor can afford under load; measure.

Settled 2026-11-25: the terminal unit (decision 48), who may tag (decision
47), and the index and catalog end state (decision 46). The fast in-memory
layer with opportunistic, ordered writes the owner described is the hot
segment log, and Tantivy's in-memory writer with explicit commits.
