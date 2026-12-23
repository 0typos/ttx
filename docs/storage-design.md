# Storage design: cold format and delta history

Status: the owner approved the staged roadmap on 2026-11-25; the refinements
below (hints, star baselines, the owner boundary) were proposed after the
measurements and are not separately confirmed. The original delta history proposal for pipe output
was superseded by [manual output compaction](#manual-output-compaction).
For segment sealing and retention see the [operator guide](operator.md). The original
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

## Original design proposal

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

## Manual output compaction

The daemon runs the same rewrite by itself where `retention.compress` is
set (P106), from its retention thread and on the packs still in version 1.

The implemented format supersedes the baseline proposal above for pipe
output. It operates entirely within a single SQLite pack. No particular
filesystem, block sharing, mount option or external compression tool is
required. See [the operator guide](operator.md#compact-saved-command-output)
for the request, cancellation and downgrade procedures.

Each version 2 destination retains its original size, end metadata and
CRC-32C. A null blob still means expired. A full-length blob is raw. A
shorter blob contains `TTX2`, CRC-32C of its ID list, the number of IDs,
the IDs and all the original 24-byte record headers. Integers in the
manifest are little-endian u32. Concatenating payloads before splitting
allows reuse across different write boundaries. Payloads below 32 B stay
inline. From 256 B onward a complete line whose CRC-32C is divisible
by 16 closes a chunk. If none qualifies within 4 KiB, a rolling Gear
fingerprint chooses the first cut at or beyond 256 B whose low ten bits
are zero, with a hard stop at 4 KiB. Inserting bytes into a long line or
binary stream can then affect just the nearby chunks. The fingerprint
only chooses boundaries. Sharing always requires identical bytes.

A temporary dictionary assigns pack-local IDs. It flushes after 64 MiB
of distinct payload or 262,144 entries, before admitting another distinct
chunk. A chunk can recur in a later window with a new ID. Each chunk is
stored raw or as a level-3 Zstandard frame, whichever is shorter. Readers
need only the stored IDs, so existing version 2 files remain compatible.

A reader resolves only the destination requested in one SQLite snapshot,
reassembles the original bytes and checks the original CRC. The index
source still uses the same names and logical sizes. Deletion, expiry,
replacement and late expiry markers release links in the same transaction
as the row change. The last reference removes the chunk. An inverse count
guards against an isolated count error. Damage to a shared chunk can affect
several outputs. The reader reports them as unreadable. In a five-seed
prototype, removing a baseline while forbidding database growth failed
every time. Independent chunks removed that dependency. A rollback journal
can still require free space.

A single lower-priority worker, or the retention thread for the daemon's
own, reads in primary-key order. It closes
the cursor after 512 destinations or reaching 2 MiB, finishing the last
row. It encodes and compares batches outside the daemon writer lock.
Each pass checks SQLite's data version on the same open connection
between batches. Any intervening write invalidates the attempt.

The source file and total live records are each limited to 256 MiB.
Individual live records for one destination must fit in 64 MiB. SQLite
caps the in-memory replacement at 128 MiB. No plaintext scratch copy
is written. The candidate, dictionary, batch and decoding buffers can
coexist, so these limits are independent of peak process memory.

The replacement must save at least 16 KiB and 5% against the smaller
of the file length and its reported allocation (512-byte blocks). On
some filesystems that allocation includes bytes saved by transparent
compression. File length alone can also overstate the value of removing
a sparse tail.

During verification the worker estimates how well both representations
compress. It groups the stored records in key order into 128 KiB blocks,
compresses each at Zstandard level 1 and charges the shorter of raw and
compressed lengths. It measures the content table separately in ID order
so each stored chunk counts once. It omits unchanged metadata, SQLite
page layout and filesystem-specific details. The comparison uses bounded
buffers and the existing SQLite connections. Raw source blocks are
compressed after releasing each batch's read lock.

An estimated increase over 4 KiB rules out that candidate. The one-page
allowance covers rounding noise. If it linked both large and small
destinations, the worker tries once more, keeping destinations over 4 KiB
(including headers) raw. Both checks still apply. Otherwise it leaves the
pack alone. The same policy runs on all filesystems without a mount check
or external utility. Restore bypasses these savings checks.

The worker compares every field and reconstructed record, checks
space and tries the writer lock. It rejects a changed inode, timestamp,
length or SQLite data version. SQLite backup commits the whole pack in
place through the rollback journal. An open reader follows later deletions.
A busy reader can defer the commit. A slow disk can prolong the lock even
with a zero busy timeout.

A downgrade verifies only linked rows. For packs up to 64 MiB with 4 KiB
pages, the worker takes an in-memory copy in 2 MiB steps. It releases the
read lock between steps and checks for concurrent writes. On the copy it
measures how much output needs expansion. The expanded links must cover
at least half the file length and at least as many bytes as the raw rows.
If the file plus expanded links fits in 128 MiB, the worker tries to
restore the copy before taking the writer lock. It checks the source
generation again before reporting the exact restored length.

If the pack misses these thresholds or SQLite page overhead exhausts the
128 MiB limit, the worker updates just the links in the original pack.
This keeps restore available after large late writes. The preview then
[estimates growth in SQLite pages](#restore-space-estimates). The worker
retains up to 16 MiB and 65,536 linked rows. Above either limit it
decodes them again in batches inside the transaction. Both paths use a
32 MiB SQLite cache target on the restore writer only. Expansion and
removal of the content table still commit together.

### Release measurements on 2026-12-16

Five synthetic trials each packed 100 listings of 264 KiB with 4,096
entries and ten file size edits per run. Median SQLite length went from
25.88 MiB to 476 KiB. The two environments ran the same release code.

| Measurement | Before | After | Median publication |
|---|---:|---:|---:|
| Uncompressed tmpfs allocation, stat blocks | 25.88 MiB | 476 KiB | 3.4 ms |
| Compressed Btrfs allocation, compsize | 3.24 MiB | 368 KiB | 29.7 ms |

Median preparation took 72 ms in both environments. The median of five
95th-percentile warm replay times after compaction was below 0.4 ms in
both, measured over 500 lookups per trial. These timings exclude network,
search and browser rendering. The tmpfs test measures uncompressed
allocation and does not model persistent disk latency. A separate daemon
round trip checked all 500 outputs and metadata after downgrade.

### Rolling boundaries and larger packs, 2026-12-16

The release comparison used 100 seeds and a single 66 B insertion after
row 512 of a 4,096-row, 264 KiB listing. Median payload reuse stayed at
99.3% with line endings. Replacing line endings with spaces raised the
cost of fixed cuts. The new fallback reused 98.2% of the second flattened
output versus 12.1% before, at a median of 116.5 references versus 67.
These percentages count the bytes shared between outputs before compression.

Five larger synthetic packs each held 552 flattened listings, with ten
size edits and an insertion at a varying position per listing. Medians
from the same release binary on the test host follow.

| Allocation measurement | Before | After | Prepare | Publish | Restore commit |
|---|---:|---:|---:|---:|---:|
| tmpfs, allocated blocks | 142.80 MiB | 2.80 MiB | 550 ms | 16.5 ms | 355 ms |
| Btrfs with compression, compsize | 17.85 MiB | 2.52 MiB | 524 ms | 41.3 ms | 459 ms |

On Btrfs the median per-pack 95th percentile for 500 warm reads fell
from 0.57 ms to 0.33 ms. A separate read-only preview of the four
previously oversized packs on this host estimated 402.4 MiB to 204.9 MiB
in SQLite file lengths. The preview process peaked at 128 MiB resident.
Actual reclaimed blocks on those four packs are unknown.

An isolated daemon on the same host compacted 714 MiB of synthetic packs
and restored them. All 2,760 outputs and their metadata matched the
original digest. The CLI alternated newest and oldest first against an
indexed 2,304-line shell recording, checking direction and all 50 hits
each time. Timing included process startup through the first matching
line of streamed output. The last overlapping query was excluded.

| Warm search | Samples | Median | p95 | Slowest |
|---|---:|---:|---:|---:|
| Isolated daemon, idle | 100 | 20.4 ms | 22.4 ms | 24.2 ms |
| Same daemon, applying | 209 | 22.1 ms | 24.8 ms | 29.1 ms |
| Same daemon, restoring | 204 | 23.1 ms | 25.2 ms | 31.0 ms |
| Live index, idle | 100 | 46.3 ms | 57.9 ms | 68.3 ms |
| Live index, another daemon applying on the same disk | 60 | 47.0 ms | 54.1 ms | 65.7 ms |

The live-index comparison used a fixed 17-minute window and read-only
searches. Only the isolated daemon applied compaction. Warm indexed
search stayed under 100 ms in these trials. Cold reads, rare queries,
replay of the pack being committed and other maintenance waiting for
the writer lock can take longer.

### Testing the savings check on 2026-12-16

Each release trial used private, temporary copies of idle packs on the
store filesystem, one at a time. Each copy passed SQLite integrity checks.
For every rewrite the worker compared records before publication, then
the test restored version 1 and compared SHA-256 digests of all nine
columns in primary-key order, including nulls and expired destinations.
No live pack was compacted.

Both trials had 166 packs. One changed during normal use and a different
one became idle. The 165 common packs had matching source lengths, row
counts and allocations. Together they occupied 1,074.35 MiB, measured
with `compsize -b` on Btrfs with Zstandard level 1. The table includes
the original bytes of packs left unchanged. Preparation times include
both attempts when the first representation failed the compression
check. After moving compression of raw records outside the read lock,
a final preview reproduced all 166 decisions and candidate lengths.

| Decision on common packs | Rewritten | Grew on disk | After | Saved | Median preparation | p95 preparation |
|---|---:|---:|---:|---:|---:|---:|
| File length only | 165 | 1 | 511.84 MiB | 562.51 MiB | 185 ms | 394 ms |
| With compression check and retry | 157 | 0 | 514.86 MiB | 559.50 MiB | 201 ms | 627 ms |

The new rule kept 99.5% of the measured savings. On the pack that had
grown by 240 KiB, the retry saved 932 KiB. The eight successful retries
saved 45.17 MiB together. Eight packs stayed unchanged. Across the full
second trial the worker rewrote 158 packs and all 7,479,924 rows matched.
Their file lengths fell from 3,562.09 MiB to 1,283.35 MiB. Their measured
allocation fell from 1,016.36 MiB to 454.17 MiB. Snapshots may retain old
extents, so actual free space can change by a different amount.

In a separate stress test, repeated data changed every 192 bytes.
Thirteen of 20 packs passed the old length test. Those 13 grew from
3.37 MiB to 21.71 MiB on the compressed filesystem. The new rule skipped
all 13. On uncompressed tmpfs the same conservative choice gave up
33.65 MiB of possible savings. This estimate can miss profitable rewrites
and cannot guarantee a physical reduction on every deployment.

On the same host, an isolated daemon applied the new policy to the five
synthetic 142.8 MiB packs above. Alternating the search direction, 243
warm CLI searches during apply reached their first matching line in
25.2 ms at p95 and 55.7 ms at worst. During restore, 204 searches reached
25.5 ms at p95 and 28.3 ms at worst. All 2,760 outputs and metadata matched
after restore. Publishing a real pack copy took up to 756 ms in the
second trial. Requests waiting for the writer lock can still take longer
than indexed search.

### Sharing pipe output across hours, 2026-12-16

Keep hourly packs in production. If a representative store justifies a
trial, start with an explicit request covering at most six adjacent hours
of one owner. Require at least 10% extra space savings from sharing after
accounting for the file layout, and a net reduction against the existing
hourly files. Use a byte and row limit too. The proposed starting limits
of 16 MiB of linked records and 65,536 linked destinations keep restore
on its smaller, single-decode path. These are experimental criteria.

The test used isolated synthetic recordings and the release codec from
`e3b0acbf01fa`. Each run listed 4,096 files in 264 KiB, with random
file-size replacements between runs. Eight runs an hour for seven days
gave 1,344 outputs and 346.56 MiB of records per workload. Fixed windows
started at midnight UTC on Monday. The daily workload maintained 24
independent listings, revisiting each at the same hour every day. The
fresh workload reset every file size each hour. Both used ten edits per
run within each listing.

The prototype regrouped hourly compaction results into a single SQLite
file per owner and window. It kept inline records inline and remapped
chunk IDs and manifest checksums. Sharing required equal stored bytes
and equal uncompressed lengths in different hours. A control wrote the
same groups with separate IDs for each hour. The percentages compare
against that control, isolating the effect of sharing. The one-hour
column uses the same rewrite layout. All reconstructed records and
metadata matched the originals, with exact reference counts.

| Workload | 1 hour | 6 hours | 1 day | 1 week |
|---|---:|---:|---:|---:|
| 10 edits per run | 13.17 MiB | 5.11 MiB (56.5%) | 4.38 MiB (63.5%) | 4.11 MiB (65.9%) |
| 128 edits per run | 37.11 MiB | 33.63 MiB (9.9%) | 33.18 MiB (11.5%) | 33.11 MiB (11.9%) |
| Daily repeats | 11.89 MiB | 12.34 MiB (0%) | 11.95 MiB (0%) | 5.24 MiB (56.5%) |
| Fresh each hour | 11.65 MiB | 12.04 MiB (0%) | 12.05 MiB (0%) | 12.07 MiB (0%) |

These are estimates of physical data allocation. The test wrote five
independent sets of copies to a Btrfs scratch volume with Zstandard
level 1, alternating order and syncing each file. It took the median
change in used plus reserved data bytes from the filesystem counters.
Other writes and delayed frees can affect a sample. Zero-gain cases
also matched their controls byte for byte. Nine trials on the store
filesystem reproduced the first row within 4 KiB. With uncompressed
tmpfs, the same row used 17.01, 8.22, 6.91 and 6.53 MiB in allocated
blocks. The results exclude routing information and migration overhead.

The current hourly files for the first row took 13.87 MiB. Combining
six hours without sharing took 11.75 MiB. Sharing brought that to
5.11 MiB. A separate test grouped the raw inputs first, then used the
current compactor unchanged. It produced 5.14 MiB for six-hour windows
and 4.39 MiB for daily windows.

**The order matters for infrequent commands.** With just one listing
per hour and ten edits per run, all 168 hourly rewrites were skipped.
There were no chunks to share afterwards. Grouping the raw inputs
before the savings check let the compactor accept every group.

| One run per hour | 1 hour | 6 hours | 1 day | 1 week |
|---|---:|---:|---:|---:|
| Btrfs with compression | 5.91 MiB | 1.43 MiB | 0.84 MiB | 0.54 MiB |
| Uncompressed tmpfs | 45.28 MiB | 2.95 MiB | 1.65 MiB | 1.27 MiB |

#### Cost and failure isolation

For the eight-run, ten-edit workload, five alternating trials measured
the additional work of building new files from the same compacted
inputs. Fewer files required fewer durable commits. The prototype kept
the entire group's chunk lookup in memory. Peak RSS includes SQLite
and the lookup, and can grow with distinct content. These times exclude
the initial hourly compaction, verification and any live cutover.

| Window | Median CPU | Median elapsed | Median peak RSS | Warm replay p95 | Search p95 (queries) | Restore commit p95 |
|---|---:|---:|---:|---:|---:|---:|
| 1 hour | 458 ms | 6.41 s | 5.46 MiB | 0.53 ms | 25.8 ms (1,399) | 29.6 ms |
| 6 hours | 124 ms | 1.25 s | 5.80 MiB | 0.48 ms | 25.5 ms (250) | 45.6 ms |
| 1 day | 78 ms | 348 ms | 7.48 MiB | 0.37 ms | 25.3 ms (71) | 187.7 ms |
| 1 week | 70 ms | 118 ms | 14.70 MiB | 0.39 ms | 22.2 ms (28) | Deferred |

Replay timed 4,032 warm lookups and CRC-checked reconstructions per
window. Search ran concurrently with the rebuild against a separate
2,304-line local index. The CLI alternated newest and oldest first,
checked the first line and all 50 result headings, and timed startup
through the first matching line. Idle p95 was 14.5 ms over 100 queries.
An earlier run with competing writes saw a 172 ms outlier. This tests
resource contention only. Daemon authorization, cold reads, live writer
locks and broad filtered searches have separate costs.

All 168 hourly, 28 six-hour and seven daily restores matched every row.
One hourly and all seven daily commits exceeded 100 ms. Additional
restore trials put the p95 commit at 45.5 ms for seven hours (14.44 MiB
linked), 67.8 ms for eight (16.50 MiB), 94.5 ms for twelve and 130.8 ms
for sixteen. The current restore refused the weekly file because its
linked records exceeded 256 MiB, despite using only 4.11 MiB on disk.

In a copy of each layout, the test flipped one bit in the chunk shared
across the most hours. The reader rejected exactly 8, 48, 192 and 431
outputs, respectively. The weekly failure spanned 55 hours. Replacing
the damaged chunk from a good copy restored every affected output.
Checks also covered rollback, deleting one command and expiring the
rest of its hour. Every surviving output decoded and the last reference
released each chunk. The multi-hour files freed 82 chunks each on that
first expiry and returned no whole pages. A production design must also
handle late arrivals, atomic routing changes and independent recovery.

### Offline six-hour preview and store measurements, 2026-12-16

**Keep hourly compaction.** The largest measured saving attributable to
cross-hour sharing was 3.48% in any window on the test host. None met
the 10% threshold. The repeated listings above remain a useful positive
control, but they overstate the opportunity on this store.

Run `just preview-six-hour /absolute/path/to/copied/packs/1000` on a
private, consistent snapshot of **one** owner's numbered pack files.
Keep owners separate. A pack identifies its runs and carries no owner
ID of its own. Preserve modification times when copying a snapshot
(`cp -p`). New timestamps make files ineligible for one hour. The recipe
runs a release-mode test, opens its inputs read-only and builds the
alternatives in memory. It reports aggregate estimates and has no apply
operation. The daemon and `ttx store compact` keep their hourly routing.

The preview walks consecutive hours in order, stopping at a gap or six
hours. It skips files over 128 MiB and hours without eligible payload.
A window can contain up to 64 MiB of decoded records and 262,144 rows.
Only linked records count toward the smaller 16 MiB and 65,536-row
restore limits. When linking all eligible rows would exceed those limits,
the preview keeps records over 4 KiB inline. If the smaller records
would also overflow, it starts a new window. Skipped and single hours
contribute no estimated savings.

For the control the encoder flushes its dictionary between hours.
The candidate carries the dictionary across hours with the same inline
policy. Both use the same SQLite layout after vacuuming. The preview
prices complete SQLite images in 128 KiB blocks using Zstandard level 1.
It requires at least 10% lower estimated cost than the grouped control,
a lower estimate than both the original and independently compacted
hourly files, and at least 5% and 16 KiB less file length than hourly
compaction. It compares all fields and decoded records before and after
an in-memory downgrade, even for candidates it rejects.

#### Results on private copies

Of 426 pack files across two owners, 253 had no live output and five
were recent or busy. The 168 idle files with live output held 7,898,346
live destinations. Ordinary compaction rewrote 158 of those files on
isolated copies. Including ten unchanged files, compressed allocation
fell from 1,086.91 MiB to 526.00 MiB, saving 560.91 MiB (51.6%).

An instrumented run wrote both layouts to private scratch files and
measured them with `compsize -b` on the store filesystem, Btrfs with
Zstandard level 1. Each row compares the same input hours. The second
experiment closed a window earlier to keep large outputs eligible.
The sets of hours overlap and the savings cannot be added.

| Grouping policy | Windows | Hours | Hourly | Grouped control | Grouped with sharing | Saving from sharing alone |
|---|---:|---:|---:|---:|---:|---:|
| Allow large records inline | 57 | 143 | 372.88 MiB | 389.10 MiB | 386.50 MiB | 0.67% |
| Shorten windows instead | 20 | 49 | 100.73 MiB | 96.71 MiB | 95.23 MiB | 1.53% |

The first approach grew 46 of 57 groups relative to hourly compaction.
The second saved 5.50 MiB in total, of which sharing accounted for
1.48 MiB. File layout and the choice of which outputs to leave inline
can matter more than sharing. All 6,706,621 comparisons in the first
run and 2,172,997 in the second matched the original rows after an
on-disk downgrade.

A separate shuffled run timed one restore per scratch file. Median
commit time was 124 ms for the 158 compacted hourly files, 283 ms for
the 57 grouped files and 181 ms for the 20 shorter groups. The 95th
percentiles were 355, 444 and 278 ms respectively. The small restore
path bounds decoding work under the writer lock. It cannot guarantee
a commit under 100 ms.

The release preview of the 57 windows took 104.8 s elapsed and 104.2 s
of CPU, peaking at 346 MiB resident. SHA-256 digests and modification
times of all input copies were unchanged. Concurrent read-only CLI
searches on the live index alternated newest and oldest first in a
fixed 17-minute interval. Time to the first matching line was 55.2 ms
at p95 over 692 searches during the preview and 55.8 ms over 100 idle
searches. No search in this trial took 100 ms to return its first line.
This measures contention during preview and excludes any live cutover.

### Restore writer time on 2026-12-16

On a fresh snapshot, 158 of 168 idle hourly packs with live output
qualified for compaction. Each release build restored a private copy of
each compacted file on the store filesystem. The order of packs and the
order within each pair were shuffled. Commit time measures
`Rewrite::commit`, the work done under the daemon writer lock. It excludes
lock acquisition, free space checks and verification by the test harness.
Each test used a fresh process. Of the 158 packs, 149 fit the staging
thresholds and nine used the links-only path.

| Measure | Before (`8620154`) | Staged when dense |
| --- | ---: | ---: |
| Median preparation | 73.0 ms | 120.5 ms |
| Median commit | 132.4 ms | 74.8 ms |
| 95th percentile commit | 385.7 ms | 128.1 ms |
| Longest commit | 1.82 s | 1.15 s |
| Commits taking at least 100 ms | 126 | 18 |
| Total time inside commit | 26.96 s | 13.49 s |
| Total preparation and commit | 37.70 s | 31.59 s |
| Median peak resident memory | 19.2 MiB | 51.6 MiB |
| Highest peak resident memory | 38.8 MiB | 153.8 MiB |
| Compressed allocation after restore | 655.33 MiB | 654.87 MiB |

Allocation used `compsize -b` after sync on Btrfs with Zstandard level 1.
The disk footprint barely changed. The gain comes from doing more work
before taking the lock. The largest pack contained 131.8 MiB of linked
output and still needed a second decode during commit.

In a separate 24-pack trial, increasing the SQLite cache target alone
cut median commit time from 128 to 109 ms. Staging alone reached 89 ms
and both changes together reached 72 ms. Always staging penalized sparse
packs. With 32 MiB of synthetic raw output added to a pack containing
2.5 MiB of links, staging averaged 247 ms in commit and 102 MiB written
over two trials. Updating links with the same cache took 72 ms and wrote
10 MiB. Write counts use Linux `wchar` including the journal.

Both builds preserved all nine fields in all 7,608,258 destination rows,
including expired rows. Every restored pack passed SQLite `quick_check`.
Four forced process exits during rollback journal creation and main file
writes recovered the exact original SHA-256 and passed `integrity_check`.
Every retry matched all 60,093 rows in the interrupted pack.

### Restore space estimates

For a links-only restore the worker estimates growth during the existing
verification pass. SQLite stores the output table in an index b-tree
because it uses `WITHOUT ROWID`. On a 4 KiB pack page, a row larger
than 1,002 bytes needs an overflow page. Metadata counts toward this
threshold. The worker includes each key, encoded integer, header and
record in the calculation, using the pack's actual page size. It estimates
how many similar cells fit on a leaf and counts whole overflow pages.
Inline rows get credit for their existing metadata. Late raw rows and
expired destinations already contribute to the starting file length.

Page splits, reuse and mixed row sizes can change the result. On apply
the daemon rechecks free space, allowing the original pack length for
the rollback journal and 256 MiB for capture. It limits the restored
database to the remaining whole pages with `max_page_count` on the
writer connection. Exhaustion rolls back the transaction and defers the
pack. This limits database length only. Journal overhead, copy-on-write
allocation and concurrent writes can still affect available space.

In release tests on 2026-12-16, 34,500 repeated 1 KiB outputs grew a
3.02 MiB pack past the 128 MiB staging limit. The old preview in
`621057e` predicted 37.50 MiB by adding expanded bytes to the file.
The page estimate was 154.63 MiB and the restored length was 152.89 MiB.
A forced 128 MiB database limit rolled back to the byte-identical version
2 pack. Retrying at the estimated size recovered every row and passed
SQLite `integrity_check`.

Six alternating pairs on that fixture put median preview time at
269 ms before and 274 ms after. Median preparation plus commit took
709 ms and 714 ms respectively. Both differences were smaller than
the variation between runs.

| Synthetic packs | Mean absolute percentage error before | After | Low estimates before | After |
| --- | ---: | ---: | ---: | ---: |
| 66 fixed-size packs | 22.2% | 2.6% | 52 | 0 |
| 24 mixed-size packs | 21.5% | 3.8% | 20 | 0 |

Each pack counts once. Fixed payloads ranged from 64 B to 64 KiB across
1, 4 and 8 KiB pages. Mixed packs varied the keys, timestamps, record
sizes and end markers on 4 KiB pages. The tests compared logical file
lengths, independent of filesystem compression. The largest overestimate
was 16.9% on 64 B outputs. These measurements give no upper bound for
other workloads.

### Applied to the test host on 2026-12-19

`ttx store compact --uid 1000` previewed 155 of 481 packs as eligible,
4.1 GiB to 1.6 GiB, and `--yes` applied it in about two minutes. A pack
whose commit found a retention pass holding the store's mirror lock was
deferred ("store busy") and left as it was: 16 in the first pass, 4 in
the second, none in the third. None failed.

| Owner 1000's packs | Before | After |
|---|---:|---:|
| File sizes | 5,631,287,296 B | 2,977,394,688 B |
| Btrfs zstd, `compsize -b` disk usage | 2,002,079,744 B | 1,516,580,864 B |

Btrfs already held these packs at 32% of their size, so it gains 24%
where the format gains 47%. Packs written from now on stay version 1
until compacted again: nothing compacted them on its own until P106.

## Expired output packs

An hourly pack keeps one row per output destination. Expiry clears the
records and preserves the command identity, original length, end time
and end metadata. SQLite's full auto-vacuum returns whole free pages.
It can leave substantial unused space on pages that still hold short
expiry rows. A regular SQLite `VACUUM` packs those rows together without
changing the file format or the retention policy.

Where `retention.compress` is set, version 3 below takes the place of this.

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

### Version 3: expired rows in blobs

A pack with no live output can hold its rows compressed (P107):

    CREATE TABLE spent(run BLOB PRIMARY KEY NOT NULL,
                       rows INTEGER NOT NULL, data BLOB NOT NULL)

`output` stays beside it, and output that comes late goes there as in
version 1. `data` is one zstd frame with a checksum over 35 bytes a row,
in `(cid, slot)` order: `cid` and `ended_ns` as differences from the row
before, `bytes` and `seen`, each a little-endian i64 with the first bytes
of all rows together, then the second and so on; then `slot`, `kind` and
a byte of flags (1: `seen` is known, 2: `kind` is). `rows` is at
most 262,144, and with the length of `data`, which it also bounds, is
checked before anything is read into memory. `crc` is not kept.

A run's rows are in one of the two tables. Deleting a run
takes its blob by key. Any other write to a run in `spent` first moves
its rows back to `output`, in the same transaction.
Neither compaction rewrites such a pack; a restore does, to version 1.
The daemon makes them where `retention.compress` is set, after the packs
that hold live output, at most one a pass: in memory, read back and
compared, then put in place under the lock as a compaction is. Late
output keeps the pack from being done again until it has expired too.

## Search index measurements on 2026-12-16

The main SQLite file occupied 6.25 GiB on the test filesystem, excluding
the write-ahead log. Use the figures below to compare alternatives within
each experiment. They come from fresh tables and cannot be added together
as a forecast of free disk space. No live table was rebuilt.

### Keeping the execution keys

One read-only snapshot supplied 24,274,417 execution rows. We inserted
the same rows in ID order and built the indexes afterwards for each trial.
All three layouts kept the public 16-byte ID unique and retained the
(start time, ID) order used for command cursors. Each passed SQLite
`quick_check` and returned the same rows for all timed queries.

| Execution tables and indexes | File length | On disk | By place | By line and day | By line |
|---|---:|---:|---:|---:|---:|
| Current, WITHOUT ROWID | 5,066.69 MiB | 4,866.87 MiB | 2.47 ms | 0.074 ms | 0.072 ms |
| Integer rowid and unique public ID | 5,094.41 MiB | 4,709.36 MiB | 6.50 ms | 6.63 ms | 80.72 ms |
| Current keys, line only where present | 4,853.00 MiB | 4,653.17 MiB | 2.37 ms | 189.93 ms | 188.14 ms |

Disk measurements used `compsize -b` on Btrfs with Zstandard level 1.
Each query time is the median of five warm trials after one warmup. The
place test found the latest command at or before each of 2,500 starts.
The line tests requested the newest 50 executions among 50 lines with
100 to 3,000 executions each, with and without a one-day window.

An integer key shrank two secondary indexes, but required another tree
for the public ID. The place lookup needed an extra sort for ties. Removing
start time from the line index made time windows expensive. Only 26,919
executions lacked a command line, compared with every execution in the
synthetic six-month workload. Keep the existing schema and indexes.

### Compressing long output lists

A run's source stamp records the inputs used to build its index, including
every output name and size. The indexer now tries Zstandard level 1 with
a frame checksum and Base64 for stamps of 1–64 KiB. It keeps only shorter
encodings. This applies on normal writes to closed runs with no pending
work, expired inputs or recorded removals. No background conversion runs.

The indexer expands a stamp before comparing it with the next listing.
The command worker expands one stamp at a time for prune checks. A bad
frame stays stale. The daemon rejects incomplete replies, retries oversized
batches with fewer keys and fails the entire selection if a single key
cannot fit in 4 MiB. It keeps one batch of stamps at a time. Deletion
markers stay plain.

A second private snapshot held 55,271 source stamps. Applying the eligibility
rules and the Rust codec to these stamps shortened 10,949. Six fresh
builds of the source table in alternating order gave identical allocations.

| Source table including the terminal index | Plain | With eligible stamps encoded | Saved |
|---|---:|---:|---:|
| Uncompressed tmpfs, allocated blocks | 521.91 MiB | 376.38 MiB | 145.53 MiB |
| Btrfs with compression, `compsize -b` | 136.59 MiB | 133.36 MiB | 3.23 MiB |

Packing the eligible stamps took 418 ms in total. Expanding and checking
them took another 194 ms. The release command worker returned all 10,949
stamps byte for byte. Starting with 1,024 keys, the harness retried three
oversized replies and checked 86 successful batches of up to 128 keys.

Level 14 saved more on this host, but building the table in a separate
codec trial took 10.2 s versus 1.2 s at level 1. Keeping the extra cost
off the index writer matters more than those additional savings.

### Filtered prefix search

A prefix such as `result*` used to find a first hit in a bounded sample,
then expand the prefix over the whole history again on each continuation.
The time walk now tests the command as it goes. It starts with 4,096
references and allows another 4,096 per requested hit on continuation,
up to 65,536. A narrow scope sorts its references before looking up
commands. A sample still holds at most 1,000 eligible references and
2 MiB of text. If every eligible reference in a sparse sample matches,
the worker can return a short page. A miss still falls back to the full
inverted index. The cursor resumes after the last hit.

The release test built 1,036,800 commands with a failure every 4,096
starts, held a write open, and checked both directions. With `result*`
filtered to exit 1, 21 hits took 443 ms newest first and 418 ms oldest
first before the change. The same test took 73 ms and 66 ms afterwards.
The separate 20-million-reference test checked four streams under a writer.

For the worker test each page started a fresh release `ttx __search`
process and opened the same SQLite file. These times include launching
the worker and decoding replies, excluding daemon authorization and
replay checks. The harness alternated the binaries and compared every
returned hit in order. The table gives median milliseconds over five synthetic trials.

| Filtered prefix | First hit before | First hit after | Total before | Total after | Pages before / after |
|---|---:|---:|---:|---:|---:|
| 21 hits, newest first | 8.49 | 7.77 | 504.99 | 103.25 | 3 / 3 |
| 21 hits, oldest first | 8.22 | 7.11 | 469.38 | 92.17 | 3 / 3 |
| 50 hits, newest first | 8.57 | 8.20 | 440.80 | 232.39 | 2 / 5 |
| 50 hits, oldest first | 8.44 | 7.16 | 410.94 | 211.99 | 2 / 5 |

With command filters, 86,016 consecutive references without a candidate
trigger one more check. When the full set of matching texts is known
and they have fewer than 131,072 references in total, the worker can sort
the remaining matching references instead of scanning a long stretch of
ineligible history. This trades bounded temporary memory for time. A
truncated set of matching texts cannot drive this sort.

The private snapshot had 13,214,079 output references. Its oldest
2,606,846 predated the first reference eligible for exact command
attribution. With both binaries returning identical ordered hits, the
table gives median times for 50 `ttx*` results over three worker trials.

| Command exit and direction | First hit before | First hit after | Total before | Total after |
|---|---:|---:|---:|---:|
| 0 newest first | 11 ms | 10 ms | 29 ms | 30 ms |
| 0 oldest first | 502 ms | 247 ms | 502 ms | 247 ms |
| 1 newest first | 180 ms | 177 ms | 180 ms | 177 ms |
| 1 oldest first | 1,008 ms | 429 ms | 1,625 ms | 429 ms |

Queries that discard most hits can still take hundreds of milliseconds.
These tests used a local snapshot with warm filesystem caches. Cold
storage, concurrent writes and scope checks can add latency. The time
budget is checked between stretches. It does not bound a single sort.

## Compressed chunk text, 2026-12-18

A terminal's text is indexed as chunks, each stored once by hash. Until
schema 11 a chunk's text was a plain `TEXT` column; a `find /` that wrote
half a gigabyte, mostly the same leading directories, was held at full
size. Schema 11 keeps it in `text_store` as a zstd frame at level 3 with
a checksum, or as the raw bytes when the frame would not be smaller, and
reads it through the `text_chunks` view. The full-text index keeps reading
`text_chunks`, so a search unpacks only the chunks it shows.

The live index was measured read-only with the same codec settings,
counting totals only:

| Chunks | Kept raw | Text | Held | Ratio | Time |
|---:|---:|---:|---:|---:|---:|
| 333,214 | 17,298 | 1,876,970,931 B | 362,795,897 B | 5.17x | 12.7 s (148 MB/s) |

That is about 1.5 GB less of a 12 GB file on a filesystem that does not
compress. Btrfs with zstd already compresses the plain column, so the gain
there is smaller; measure it with `compsize` before and after migrating.

A release build carried 20,000 synthetic chunks of repeated paths (96 MiB)
to schema 11 and rebuilt the file in 1.17 s (28 MiB). Medians of seven
searches, 50 hits at most, on the two files:

| Query | Hits | v10 | v11 |
|---|---:|---:|---:|
| `needle5000` | 1 | 0.45 ms | 0.45 ms |
| `warning` | 50 | 5.08 ms | 5.22 ms |
| `needl*` | 20 | 14.72 ms | 15.28 ms |
| `pkg42` | 50 | 2.86 ms | 2.80 ms |
| `w99*` | 50 | 4.96 ms | 5.18 ms |

A second run gave 0.44/0.43, 5.19/5.77, 14.68/15.35, 2.66/2.79 and
4.66/5.24 ms. Schema 11 was up to 0.6 ms slower where hits are shown,
which fits the cost of unpacking them; nothing else in a search changed.

Indexing got faster, since less is written. One write of 80,443,569 bytes
of path listings in 16,000 chunks, three fresh indexes each, two rounds
alternating the builds: schema 10 took 1.90 and 1.92 s (medians), schema 11
1.66 and 1.69 s, and the file was 107 MiB against 44 MiB.

At the live index's text scale, a synthetic version 10 index of 333,000
chunks and 1,876,719,782 bytes of path listings (2.81 GB with its full-text
index, three references a chunk, nothing else) carried over in a release
build: the carry committed after 31.2 s, the scrub it owes was done at
49.0 s, and the file was 1.18 GB. The process peaked at 43 MiB. The live
file holds about 10 GB more in other tables, which the scrub's VACUUM copies
too, so its rebuild takes longer.

The test host's index was migrated on 2026-12-19 by `just deploy
--migrate-index` at fcd6682. The carry committed within 40 s of the daemon's
restart and the rebuild ended within 4 minutes, writing about 10 GB through
the log. Root's smoke check passed 27 of 27 afterwards.

| Live index | Before | After |
|---|---:|---:|
| File | 11,981,254,656 B | 9,568,657,408 B |
| Btrfs zstd, `compsize -b` disk usage | 9,585,586,176 B | 8,259,981,312 B |

The rebuild also compacted the other tables and merged the full-text
index's segments, so not all of the 2.4 GB is the format. On btrfs the
saving is 1.33 GB.

## Command blocks, 2026-12-23

Schema 12 keeps commands as compressed blocks of up to 1,024 in place of
a row each (P111). Measured on synthetic indexes with the build before it
(97c7f39) beside it, on btrfs; the live index is at the end.

The carry of 33,354,904 commands, in a release build:

| | |
|---|---:|
| Readers have the new index after | 105 s |
| Carry and rebuild of the file | 145 and 155 s (two runs) |
| Peak memory | 57 MB |
| Peak space beside the file | 5,492 MB |
| File | 8,873,099,264 -> 3,512,012,800 B |
| On disk, `compsize -b` | 8,535,142,400 -> 3,512,012,800 B |
| `Index::check` afterwards | 19.8 s |
| Back to schema 11, by hand | 167 s, 14.8 GB beside the file |

6,001 questions (listings with paging, searches, counts, lookups by id) over
284,424 commands had the same answers. Milliseconds, rows then blocks:

| | Median | 95th percentile | Slowest |
|---|---:|---:|---:|
| Listings | 3.61, 1.48 | 81.5, 14.2 | 291, 61 |
| Searches | 4.30, 3.91 | 240, 85 | 457, 155 |

Searches over the 33.4 million commands, same answers, milliseconds:

| Search | Rows | Blocks |
|---|---:|---:|
| a common line | 6.3 | 3.6 |
| a common line, a rare exit | 1,746 | 317 |
| a prefix, a rare exit | 1,842 | 722 |
| one line in 4,096, exit 1 | 27 | 57 |
| one line in 4,096, an exit nothing has | 40 | 110 |
| a rare line, exit 1 | 5.6 | 10.2 |
| a common line, a rare exit, cold cache | 4,015 | 1,127 |

Another 425 generated questions over the same two files had the same answers.
The slowest search took 49 s as rows and 15 s as blocks, with eight runs of
questions at once.

An open terminal of 50,000 commands: the first write 463 ms and 34.9 MB as
rows, 212 ms and 15.2 MB as blocks; ten more commands 92 and 70 KB; a replay
with nothing changed 398 and 116 ms, 4 KB each; one command put in at the
front 45 and 416 KB.

The test host's index was migrated on 2026-12-23 by `just deploy
--migrate-index` at ff7d7e6. Searches answered that the index was being
carried over for 77 s; the rebuild had ended within another 54 s. The
recorder was offline for 2.4 s and resumed all 14 active commands. The index
then held 31,975,517 commands in 67,357 blocks, 415 MB of them, and
`Index::check` found nothing wrong in 26.5 s.

| Live index | Before | After |
|---|---:|---:|
| File | 10,887,196,672 B | 4,555,169,792 B |
| Btrfs zstd, `compsize -b` disk usage | 11,247,587,328 B | 3,309,211,648 B |

The rebuild wrote the other tables anew too, so not all of that is the
format. Before it, 9.7 GB of the file lay uncompressed on btrfs.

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
