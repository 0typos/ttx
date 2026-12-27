# Command output across recorder restarts

Since P142 there is no write cap: the first 5 MiB of each destination are sent
whole. What follows was measured before it.

Measured on 2026-12-16. Keep the 256 KiB scalar write cap and 32 MiB
output ring. Use pinned capture where collection during a deliberate
daemon stop is acceptable. The tests below measure continuity and the
accuracy of reported gaps separately. A confirmed end gives the final
stream offset. It can still describe a stream with missing bytes.

## Clean restart

One guest ran 64 writers through five consecutive stops and takeovers.
Each wrote 192 KiB before the first stop and a unique final line after
the last start. A 256 KiB **test retention limit** forced 128 KiB of head
and 64 KiB of queued tail per writer (4 MiB of tails in total).
The normal retention limit is 5 MiB per destination. The kernel write
cap is independent of that setting.

| Build | Final lines / 64 | Confirmed ends / 64 | Median stop | Median start | Median stop + start | Median RSS | Open FDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Installed baseline `acad986f1bcb` | 0 | 0 | 6.32 ms | 21.44 ms | 27.67 ms | 355.0 MiB | 31 |
| Initial handoff, rewriting tails | 64 | 64 | 17.79 ms | 26.64 ms | 44.42 ms | 359.5 MiB | 96 |
| Reuse unchanged tails, buffered encoding | 64 | 64 | 7.63 ms | 26.31 ms | 33.94 ms | 359.4 MiB | 96 |
| Same with ring headroom | 64 | 64 | 7.47 ms | 26.43 ms | 33.59 ms | 359.4 MiB | 96 |

Each total is the median of paired stop and start measurements. The start
ends at the first successful CLI listing, polled with a 5 ms sleep. These
are guest process timings, without systemd, package installation or the
dashboard. RSS includes mapped rings. The extra descriptors include 64
active output files. The baseline abandoned the work at the first stop,
so later stops were cheaper. Its first stop took 19.74 ms. The final
build's first stop took 10.47 ms. Its checkpoint was 40.8 KiB and had no
output payload. All five samples had 96 open descriptors. With the final
build the stop/start pairs in milliseconds were 10.47/26.67, 7.17/26.43,
7.10/26.09, 7.58/26.51 and 7.47/25.92.

The original recorder also missed an explicit write while stopped. The
restart scenario checks stdout before, during and after takeover, an
initially empty stderr, a command exiting entirely during downtime, all
three final offsets, and search by a generated output marker with exit
code zero. The separate terminal soak decoded 80,000 lines in order across
an abrupt kill and takeover. Terminal recovery and command recovery have
different guarantees.

## Compatible program changes

The opt-in `--live-upgrades` path keeps the kernel links attached. In the
test guest, direct link updates returned EINVAL on the tracepoint, entry
and exit links tested. Each stable entry point instead makes one tail call
through its own two-slot program array. A single selector publishes the
same slot for every hook. In-flight calls can still finish on the prior
programs, so both versions must agree on shared state in **both** directions.
The first installation and genuinely incompatible replacements still need
an idle window.

Both generations share the pinned command table, output budgets, per-task
write state, splice state and privacy tables. The store marker
binds the dispatcher, hook definitions, user slice, event versions, map
identities and layouts. A task limit change does not resize existing
privacy maps. On a change to same-width field meanings, lifecycle rules or
in-flight entry/exit semantics, **bump `ABI` in the live loader**. Layout
checks alone cannot detect these changes.

Direct mode can pair two programs at each exec, exit and command write.
They share the per-task `TAKEN` map to suppress duplicates. Live mode has
one program at each of these events and a private `TAKEN` map per generation.
Adding a second hook across a switch would let each generation accept the
same event. It would require shared deduplication state and a new pin layout.

A separate lock serializes staging with startup. Each candidate loses its
old identity before the first write. It gets a new identity only after
the last hook passes verification. Reuse also requires matching kernel
program IDs. A rejected partial set cannot be selected on rollback. Only
the daemon holding the pin lock can switch, before removing the clean-stop
record. The selected slot identifies the running object even after a crash.
A missing tail-call target latches the kernel privacy stop.

### Measurements

Run `just kvm-upgrade` to build a second object with an 8 ms wake interval
and a third with an invalid fexit argument, entirely in a scratch workspace.
The guest alternates real objects across five restarts with 64 writers.
Each writes 192 KiB, then numbered lines every 25 ms, then a final marker.
The test checks the same ring ID and original streams, confirmed ends,
zero missing offsets, and exact line order against each writer's file.
A deliberately rejected candidate partially overwrites the standby set.
The previous recorder must still resume all 64 commands and rebuild the
damaged rollback set before switching.

Initial measurements on the x86-64 KVM guest showed about 1 s to load
and verify an uncached set. During a deployment the current recorder
continues to run for that interval. The two-slot design keeps one old
set of programs resident. Both sets use the same rings and map storage.
The timing below excludes systemd, binary installation and dashboard work.

On kernel `7.3.8-300.fc45.x86_64` all 64 commands resumed on every
switch. All 64 streams had confirmed ends, no gaps and no reordered or
duplicated numbered lines. The median interval from asking the old daemon
to stop until the first successful CLI listing was **46.0 ms**. A 5 ms
polling interval is included in the measurement.

| Switch | Preparation while recording | Stop | Start | Stop through ready |
| --- | ---: | ---: | ---: | ---: |
| First change | 1,006.0 ms | 11.1 ms | 35.0 ms | 46.1 ms |
| Rollback | 6.3 ms | 9.9 ms | 34.2 ms | 44.1 ms |
| Forward | 7.2 ms | 11.0 ms | 31.4 ms | 42.4 ms |
| Rollback | 6.2 ms | 10.4 ms | 35.7 ms | 46.0 ms |
| Forward | 5.9 ms | 15.1 ms | 32.8 ms | 47.9 ms |

The first rollback row times its cached preparation and the actual switch.
An intervening fault injection, restart of the previous binary and rebuild
of the damaged candidate are separate from those timings. The guest also
checked privacy inheritance during first installation, a hook change
deferred by a pending handoff, a changed kernel task limit and a missing
exec target. Ring capacity, configured limits and loss of metadata still
bound recovery. A successful test cannot guarantee continuity under
saturation.

A skipped write can leave every recorded offset contiguous. Under CPU
contention the byte comparison has caught differences even with 64 clean
ends. Check `capture.skipped_hooks` in `ttx status --json` alongside
the loss counters. The count covers the host and cannot identify a
particular stream. An unavailable count is unknown. In direct mode,
reattaching a return probe resets its link's missed-instance counter.
The second write hooks also omit 32-bit calls. In those cases the
reported count can understate the number of missed events.

The upgrade guest also samples the four stable exec, exit, write and
writev links before and after each switch, during the rejected load and
on resumption. It checks that their program IDs stay fixed. Use the
`TTX-BENCH dispatcher` lines to see which program's `misses` increased.
These are kernel recursion counters. Zero `runs` and `runtime_ns` can
also mean the kernel's runtime accounting was off.

To isolate the cost paid by other applications, the same guest alternated
direct and stable hooks twice with BPF statistics off. Each sample made
two million one-byte writes to `/dev/null` from an unrelated process.
Across eight samples per condition, median wall time per write rose from
456 ns to 473 ns with no followed command and from 471 ns to 485 ns with
one followed command. At one million writes per second that difference
amounts to roughly 14–17 ms per second. These are guest measurements of
a tiny syscall. They do not predict whole-application throughput. Keep
direct hooks where upgrades can wait for idle periods.

### Paired live hooks in a disposable guest

On Linux 7.3.8 x86-64, a two-vCPU guest ran the `beside` workload at a
fixed pipes level, with no restarts. Three bulk writers ran alongside
four writers of numbered lines, two using write and two using writev.
Each boot checked the sinks' line counts, then counted missing and repeated
identifiers across five rounds of 20,000 lines per writer. The order of
the three configurations varied across eight boots each.

| Configuration | Missing out of 3,200,000 | Missing per boot | Repeated |
| --- | ---: | ---: | ---: |
| Direct, the default | 0 | 0 | 0 |
| Live ABI 2 | 325,737 | 12,572–77,157 | 0 |
| Experimental paired dispatchers | 0 | 0 | 0 |

All three used byte-identical collector objects. The experiment routed
two BTF tracepoints and two return probes through their own dispatchers.
Both slots shared the task storage map `TAKEN`. The selector proof included
the four additional targets. In separate four-vCPU guests, all 64 streams
matched the writers across five switches per boot, four boots at 25 ms
between writes and four at 3 ms. Each boot also exercised a rejected load.

This is a pressure test, not a prediction of normal loss rates. A skip
before dispatch cannot be repaired by retrying a tail call. Even paired
hooks can both miss an event. The experimental pin names conflict with
rollback requirements. Older releases cannot retire the new links, and
their selector proof covers a different set of programs.

A separate guest tested a round trip between ABI 2 and experimental ABI 3
through direct mode. Each daemon rejected the other's selector. A command
queued after preflight deferred each transition and drained on the old
hooks. At idle, the installed daemon removed its own stable hooks before
the other build installed its set. The five privacy maps kept their pins,
all three test streams matched their sinks and the original pin names
returned on rollback. This required two controlled replacements in each
direction. It does not establish continuity for a writer arriving during
either replacement. ABI 3 remains a guest experiment.

## Saturation

The second comparison used the same optimized userspace in both builds.
Only the eBPF payload pressure check changed. When the 32 MiB command
output ring has about 64 KiB left, payload chunks yield space to end
offsets and privacy notices. This costs one occupancy query per attempted
payload chunk and at most about 0.2% of nominal ring capacity in the
absence of races. The threshold is advisory. Simultaneous producers or a
long backlog of notices can still exhaust it.

Each stopped-consumer guest established 40 streams, paused the recorder,
then wrote 1 MiB plus 64 small writes per stream. The writers exited
before the recorder could drain. Every stream had a recorded first byte.
The end records determine whether trailing gaps are measurable.

| Trial | Unreserved ends / 40 | Kernel loss | Gaps visible in files | With headroom, ends / 40 | Kernel loss and visible gaps |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 | 14 | 8.47 MiB | 12 KiB | 40 | 8.51 MiB |
| 2 | 28 | 8.45 MiB | 61 B | 40 | 8.49 MiB |
| 3 | 14 | 8.47 MiB | 16 KiB | 40 | 8.19 MiB |

With headroom all three byte totals agreed exactly with the kernel.
The workload intentionally exceeds the ring. Scheduling and record size
affect payload loss, so the improvement is reliable accounting in these
trials. Larger displayed gaps can mean previously invisible loss is now
counted.

Under 20 continuous pipe floods, an archive stall and an interrupted
poll, confirmed pipe ends were 11, 19 and 19 without headroom and 20,
20 and 20 with it. Each trial in both groups retained all 160 observed
and 160 managed terminal markers, with zero reported terminal or metadata
drops. Observed terminal p99 write latency ranged from 10.1 to 78.7 µs
without headroom and 9.7 to 111.4 µs with it. Managed terminal p99 ranged
from 83.4 to 123.0 µs and 11.9 to 120.8 µs respectively. Three trials
cannot establish a tail latency improvement.

### Writer cost

Median writer wall time for a 1 MiB burst, 15 samples per size and build
(three guest boots with five rounds each). Smaller times are better.

| Scalar write | Without headroom | With headroom | Missing per burst |
| ---: | ---: | ---: | ---: |
| 4 KiB | 601.9 µs | 600.8 µs | 0 B |
| 16 KiB | 412.7 µs | 403.5 µs | 0 B |
| 32 KiB | 364.2 µs | 359.2 µs | 0 B |
| 64 KiB | 336.9 µs | 335.8 µs | 0 B |
| 128 KiB | 328.3 µs | 332.7 µs | 0 B |
| 256 KiB | 333.0 µs | 329.9 µs | 0 B |
| 512 KiB | 306.0 µs | 293.1 µs | 512 KiB |

The medians moved in both directions and the ranges overlapped. At
256 KiB the ranges were 321–377 µs and 299–382 µs. A write one byte
over the cap lost one byte. In the sustained 32 MiB test the rate budget
discarded about 31 MiB in both builds. Increasing the single-write limit
cannot fix that. Every burst trial matched recorded gaps to kernel
counters across all 74 destinations.

## Building in another directory

The recorder fingerprints the complete eBPF ELF. A release built from a
benchmark checkout changed that fingerprint even though the program
instructions were identical. The restart replaced the maps and none of
eight active commands resumed.

The detached nightly build now trims paths in debug information and BTF.
Its link to the shared event crate keeps Cargo's package path relative to
the workspace. Trimming alone left different hashes in Rust symbol names.
The loader still compares the entire object, including maps and relocations.
Toolchain changes can still require replacement.

Run `just check-ebpf-repro` with the dependencies cached. It builds the
capture and dispatcher objects through Aya in independent source and target directories
and compares every byte. A shared target directory can mask the problem by
returning the first object twice. Use `just kvm-acceptance restart control
bench-restart` to check takeover, replacement and concurrent writers.

## Retrying a failed takeover

Deployment preflight checks the names and layouts of the installed maps
when the program identity matches. With live upgrades it also verifies the
active program tables. Preflight leaves the queues and typing probes alone.
At startup the recorder opens the maps and maps the rings before consuming
the clean-stop marker. It reuses those handles for receipt recovery and
the first drain. Older captures can lack newer rings and use an earlier
rule-file layout.

If opening an installed map fails, keep the pins and handoff in place.
Check the reported map, mount, permissions or address-space limit and
retry after repair. A newly created map with the same name cannot restore
the old contents. While the recorder is stopped, buffering remains bounded
by the kernel rings. A failure after draining starts still requires normal
crash recovery.

The restart guest tests exchanged argument and output rings, exchanged
task maps with identical layouts, missing pins and a failed ring mapping
under a 96 MiB address-space limit. Each repaired restart uses the original
files. The live-upgrade guest also checks a temporary loss of the selector
and the exec target table.

## Deployments that replace hooks

Before removing old pins, the loader binds the candidate's read widths
and offsets, checks required hook names and section types, and verifies
the five privacy maps it will retain wherever they already exist. Live
mode also checks the dispatcher and the target declarations used in its
fingerprint. A rejected binding leaves the old rings and links in place.
This check does not make a cold replacement atomic. The kernel can still
reject map creation, program verification or attachment after unpinning.

When retiring a live installation, the loader keeps every installed
dispatcher target table open until the replacement attempt finishes.
An observer can still hold a link after its pin disappears. Closing the
last userspace reference to its table can clear the targets and cause
that dispatcher to trigger the shared privacy stop. The loader releases
its old privacy links before the tables. A link held beyond replacement
can still trip the stop. The loader never clears a latched stop.

The restart guest exercises two commands with three output destinations.
A change to the object fingerprint or per-destination limit defers the
deployment. The compatible restart resumes both commands. In a second
case, a writer starts after an idle preview and exits during the stop.
The live count returns to zero, but its pending handoff still prevents
the limit change. Forcing that change in the guest resumes zero of one
commands and fails continuity verification.

A command can also start and exit entirely during the stop. The live
count and handoff are then both empty. Preflight polls the argument and
output rings without reading any records. A hook replacement or output
limit change waits when records are queued or readiness is unknown.
Compatible restarts can drain the queues as usual. During a change between
direct and stable hooks, startup rechecks the queues and keeps the installed
hooks if they can be reused. Retry the change after the queues drain.
Install this version in the current mode first so the rollback binary also
knows to do that. A poll cannot prevent a new writer arriving after it.

The `modes` guest exercises both directions, including an argument-only
command, a simultaneous reduction to `ptys` and an idle retry after each
takeover.

Reusing an old output stream across a genuine program replacement would
require preserving command identity, per-destination offsets and budgets,
and the queues carrying the final events. The current replacement keeps
privacy state but removes the output maps. The command and budget tables
are private to the loaded programs. Keeping the byte ring alone would
give the new recorder no reliable way to distinguish a resumed stream
from a reused process ID. Keep deferral as the default until an upgrade
can preserve that state and prove compatibility under concurrent writes.

## Boundaries and decisions

- A clean pinned handoff requires the same boot, kernel map generation,
  compatible hooks, output retention limit and uninterrupted process and
  argument metadata. Both recorders must be at `pipes` or `ptys`.
  After a crash or a program replacement,
  treat unfinished commands as partial. Never associate new output by PID
  alone. The first upgrade from an unpinned installation has no handoff.
- Reducing capture stops new kernel admissions first. At `ptys`, the recorder
  drains earlier command arguments and keeps following active writers,
  including across a clean pinned restart. At `shells`, it drains queued
  output before cutting unfinished commands. The drain checks a five-second
  deadline between passes. A timeout during a reduction leaves the lower
  level in force and emits a health notice. A timeout before resuming
  from `shells` leaves recording at `shells` until a retry.
- Checkpoints contain command identities and offsets. Output stays in the
  run's own files. Removed, expired, sealed or changed files are skipped.
  A restored command cannot use the previous daemon's file descriptor to
  fill in missed writes. The recorder never reopens the user's destination
  by name. New metadata opens a new segment lazily, preserving the current
  segment during output-only restarts.
- The existing 4,096 command limit, 64 MiB shared tail budget and 24-hour
  tracking deadline still apply. The checkpoint is capped at 64 MiB.
  Checkpoint decoding and suffix validation need temporary memory. This
  test exercised 64 writers, not the worst-case memory envelope.
- Keep pinning off where stopping the service must stop capture. Where
  pinning is on, kernel hooks keep buffering during intentional downtime.
  A full ring still loses payload. Prefer shorter outages when loss comes
  from backpressure. Consider more ring memory only if ordinary workloads
  repeatedly exhaust it without hitting the rate or per-write limits.
- A host reboot, disk failure mid-write, arbitrary kernel changes, and
  every possible producer interleaving are outside the measured guarantee.
  The next useful measurement is a distribution of stop-to-ready times
  and resumed counts over routine deployments under real load.

## Test host verification

The clean stop test kept the same pinned byte, output and input-probe
maps. The recorder reported 1.211 s offline and resumed 5 of 5 active
commands. A synthetic writer produced stdout before, during and after
the stop, then stderr after takeover. Output search found all four
markers under one command in one run with exit code zero. The command
listing reported 198 B.

Deploying `695f3e1b4d61` over `610d5a21ddd2` preserved the same pins and
resumed 7 of 7 active commands. A second synthetic writer's stdout on
both sides of the deployment and its final stderr again resolved to one
successful command. The capture sample after takeover showed zero
missing output and terminal bytes, lost output records and metadata drops.

Three timings answer different questions.

- The status API answered 0.6 s after the deployment requested a restart.
  Its socket can serve requests before the recorder drains events.
- The recorder's health notice measured 1.276 s between its clean stop
  and readiness to drain. Pinned hooks continued buffering.
- The first full index sweep took 38.243 s. Searches could already
  return the new test command during that sweep. A hit can lag capture
  while indexing catches up. Check index progress and the run itself
  before treating an empty search result as capture loss.

### Filtered command history

The test selected the same synthetic writer by command text, working
directory and a fixed ten-minute window with 15,129 indexed executions.
The owner had 37,127 run directories. Each successful lookup returned
the same command ID, exit code and byte count. Separate queries with
`--kind ptys`, `--kind shells` and `--smaller-than 1` each excluded it.

| Caller and recording filter | Before, one call | After, five calls in ms | Median |
| --- | ---: | --- | ---: |
| Root, no kind | 112 ms | 112.2, 116.4, 114.3, 111.3, 117.8 | 114.3 ms |
| Root, pipes | Timeout at 41.403 s | 108.9, 117.9, 113.7, 109.3, 119.8 | 113.7 ms |
| Owner, pipes | Timeout at 41.188 s | 353.4, 346.9, 362.0, 357.7, 344.9 | 353.4 ms |

Times include CLI startup and authorization. The baseline timed a shell
pipeline including JSON selection. The follow-up timed each subprocess
through receipt of JSON, then checked its contents. Small differences
between successful calls are within the observed variation. A timeout
is a failed lookup, so it cannot establish a precise speedup ratio.

Previously a kind filter could open every matching recording to measure
its files before searching the index. The scoped SQL plan then walked
executions by recording. For sparse text matches the revised plan seeks
by command line and time, then checks membership in the caller's allowed
keys. The daemon verifies visibility and measures eligible candidates,
caching the measurement across worker pages for that request.

### Paging an owner's commands

With about 40,200 run directories, a command lookup for an absent word
made roughly 108,700 `statx` calls on the daemon's worker threads in each
of two 1.1 s `perf stat` samples. The index now selects runs and managed
shells by UID before the page limit. The daemon sends only the eligible
observed terminal IDs. It checks the returned keys, live directories,
deletion markers and privacy rules. If a returned terminal loses proof
of sole ownership during the request, retry from the original cursor.

A release probe timed the daemon through the sandboxed worker, excluding
CLI and RPC startup. Each median covers five warm first-page requests
for up to 50 commands at a fixed cutoff. The ordered command IDs matched
the baseline through two pages in both directions.

| Selection | Before | Indexed owner scope and adaptive scan |
| --- | ---: | ---: |
| Newest first | 332.6 ms | 24.7 ms |
| Oldest first | 346.9 ms | 22.4 ms |
| `cargo`, newest first | 464.3 ms | 24.4 ms |
| `cargo`, oldest first | 468.7 ms | 42.5 ms |
| `cargo`, pipes only | 352.9 ms | 10.5 ms |
| Terminals only | 325.1 ms | 47.4 ms |
| Absent text | 405.3 ms | 54.0 ms |

A literal search tries 2,048 executions next to the cursor. If it finds
some matches but too few to fill the page, it tries up to 32,768. Going
straight to 32,768 cost 84.7 ms on a miss. Stopping at 12,288 cost
152.8 ms for oldest-first `cargo`. An incomplete probe falls back to
the distinct command lines in the same snapshot. Rare searches can
still scale with the number and length of those lines.

Upgrade the worker and daemon together. The daemon requires confirmation
of owner scoping on every worker page. No migration is needed. Named
recordings, grants and recording start windows still use explicit keys.
An explicit list that exceeds 8 MiB after filtering is refused.

A rare recording filter or expired recordings can span many pages.
Follow-up workers share a 1.5 s budget, with an exclusive timestamp and
command ID cursor for the next request. The CLI follows continuations
to fill its result, so total lookup time can be longer. The first worker
still has its own five-second timeout. Neither budget limits time spent
enumerating directories or waiting for filesystem reads.

### Searching an owner's output

On the test host with about 40,000 runs, even a search for an absent word
caused about 107,000 `statx` calls on the daemon's worker threads. This was
measured with per-thread `perf stat` over three 1.1 s intervals. Each
interval contained one query. Most of the work happened before the first
page could be returned.

For an owner searching across recordings, the sandboxed worker selects
`runs/<uid>/` and `owned/<uid>/` before the page limit. Broad searches use
the existing `places.key` index. When fewer than 20,000 matching references
can be sorted, the worker checks each candidate by place ID instead of
collecting every recording the user owns. In ten warm calls per direction
with the same `cargo` query, this reduced median first-page time in the
daemon from 48 to 37 ms newest first and from 45 to 32 ms oldest first.

Observed terminals still need explicit evidence of sole ownership.
The daemon checks returned keys, ownership, live directories,
deletion markers and privacy rules before showing results. A pipes-only
search skips the host ownership log. Upgrade the worker and daemon together.
An older worker cannot confirm that it honored the UID.

The first page of a filtered word search can also return early. A release
probe timed the daemon's search function including the sandboxed worker,
excluding CLI and RPC overhead. With `cargo`, pipes and exit code zero,
the median of five warm calls fell from 90 ms for 50 hits to 23 ms for
the first 20 hits after enabling the early return. A caller waiting for
all 50 pays for another worker. CLI `--pretty` prints pages as they arrive.
JSON waits for the full result.

A recording start window still uses explicit keys. A rejected
page can trigger enumeration to exclude entire recordings on refill.
If the expanded list exceeds 8 MiB, the search keeps its UID scope and
continues from the cursor. No index migration is required.

### Verifying terminal owners after a restart

The recorder's maintenance thread can leave a private `.owners` summary
beside a host segment after reading it completely. Searches and
`ttxd --view` never write these files. They are disposable and share
the host log's root-only trust boundary. No migration is needed.

On a cold lookup the daemon hashes every physical segment byte together
with the lengths and ordered owner records. This checks the source even
when its metadata is unchanged. BLAKE3 detects accidental damage. Anyone
who can rewrite both files can also rewrite the original host log.
Missing, oversized, stale or corrupt summaries fall back to frame decoding.
An unreadable segment or missing header withholds observed access. A
writer's unfinished final frame is retried from its previous boundary.
Appending to a live log still requires reading only the new frames once
the in-memory cache is warm.

On 2026-12-16 a release probe reset the daemon's owner cache before each
operation on the test host. The filesystem cache was warm. Across five
trials on 164 host segments (1.82 GiB), median ownership lookup fell from
1,766 ms to 59 ms. The first page of an unfiltered `cargo` search including
the sandboxed worker fell from 1,803 ms to 91 ms, excluding CLI and RPC.
The digest of all 16,820 recording IDs and their ordered owner records
matched a full scan. Warm ownership checks took about 0.6 ms either way.

The first build cost 1.85 s and wrote 1.14 MiB of summaries for 163 stable
segments. Verification still reads the log, so cold disk, changed segments
and a busy host can take longer. On this 64-CPU machine, 6, 12 and 24
verification threads gave median first-page times of about 133, 86 and
68 ms in a separate scaling run. Verification uses at most 12 threads,
full decoding at most 6, and both use at most half the available CPUs
rounded up. This leaves capacity for capture and bounds frame buffers.

### Indexing during startup

The test host found new command output 19.271 s earlier while rebuilding
its index. The indexer can now handle a small pipe recording using its
own command and exit records while it replays terminal process history.
It publishes command notifications during a sweep as well as at the end.

| Test host, one cold start per build | Recorder offline | Active commands resumed | First successful output search | Full sweep |
| --- | ---: | ---: | ---: | ---: |
| Restart of `695f3e1b4d61` | 1.213 s | 1 of 1 | 20.733 s | 39.938 s |
| Deployment of `26bc978bdf87` | 1.199 s | 1 of 1 | 1.462 s | 26.185 s |

In both runs a new process wrote a unique line 1.5 s after the probe
observed a sweep in progress. Timing started when the writer exited.
A privileged search for the output with `--kind pipes --exit 0` had to
return both the identifier and message in a pipe match. The probe slept
600 ms between attempts. Times include CLI, status and query overhead.
The full sweep is timed independently by the indexer. The store was
live, and the two builds saw different workloads. These are observations
of first successful reads, not a percentile estimate.

The three pinned maps kept their inodes. The capture counters after
deployment reported 0 B of missing output or terminal data, no lost
output records and no lost metadata. The earlier 198 B restart command
still returned all four markers. The same history lookup took 157 ms
as root without a kind, 113 ms as root with the pipe filter and 360 ms
as the owner with that filter, one invocation each including JSON selection.

Two 48 s profiles sampled the indexer at 191 Hz using `perf record`
with the CPU clock. Neither lost samples. Self time in protobuf
`Process::merge_field` fell from 3.13% to 0.22% and a fast memory copy
routine fell from 8.26% to 3.00%. A Zstandard decompression routine
accounted for 8.41% then 9.19%, and SQLite's virtual machine accounted
for 3.09% then 4.00%. These shares include work after the first sweep.
They cannot establish absolute increases in decompression or SQL cost.

### Controlled replay measurements

An isolated benchmark on CPUs 12–15 replayed four million exec/exit
pairs. Every 8,192 pairs a release cleared pending terminal facts.
The historical records were synthetic, with uncompressed segments and
a warm filesystem cache. In each fresh store, a completed pipe run with
18 B of output appeared by atomic directory rename 200 ms after the
indexer signalled the beginning of its sweep. A separate SQLite reader
checked every 10 ms for the output and successful exit. Each trial
required exactly one indexed command and one pipe chunk after the sweep.

Times below are milliseconds in trial order. Lookup and journal times
start at the rename. Sweep time starts at the beginning of the pass.
Each pair of builds ran in alternating order, original first in trials
one and three. The journal measurement observes the command notification
file, excluding any further subscriber polling or browser latency.

| Pairs with a terminal | Build | Searchable after | Journal visible after | Full sweep |
| --- | --- | --- | --- | --- |
| 0% | Original | 1093.0, 1044.7, 1109.3 | 1092.9, 1054.8, 1119.4 | 1293.2, 1245.0, 1309.6 |
| 0% | Revised | 30.8, 30.7, 30.7 | 40.9, 40.8, 40.8 | 332.2, 301.2, 312.8 |
| 50% | Original | 1262.6, 1263.9, 1193.0 | 1272.7, 1273.9, 1192.9 | 1462.9, 1464.1, 1393.2 |
| 50% | Revised | 30.7, 30.7, 30.7 | 40.8, 40.8, 40.8 | 975.4, 938.3, 912.6 |
| 100% | Original | 1260.1, 1320.5, 1286.0 | 1260.0, 1330.6, 1285.9 | 1460.4, 1520.8, 1486.2 |
| 100% | Revised | 30.8, 30.7, 30.8 | 40.9, 40.8, 40.9 | 1519.5, 1498.3, 1484.8 |

The 200 ms arrival is unusually favorable. Five additional trials of
the revised build on the 50% mix varied the delay across the 100 ms
polling interval. Each delay was tested once. These observations are
sensitive to scheduling and do not establish a latency bound.

| Arrival after sweep start (ms) | Searchable after (ms) | Journal visible after (ms) | Full sweep (ms) |
| ---: | ---: | ---: | ---: |
| 35 | 101.5 | 111.6 | 990.3 |
| 75 | 51.0 | 61.1 | 931.4 |
| 125 | 101.4 | 111.5 | 912.8 |
| 245 | 91.6 | 101.7 | 909.4 |
| 280 | 51.1 | 61.2 | 955.7 |

The common short exec and exit frames with only a process and no
controlling terminal cannot contribute terminal facts unless the
host has a binding at address zero. The indexer can skip decoding
those payloads after the normal length and checksum checks. Other
shapes still go through the full decoder. A 61-second differential
fuzz run checked 19,001,300 inputs against the protobuf decoder with
no case skipping a valid terminal event. With every event carrying
a terminal reference, the median full sweep moved from 1,486 ms to
1,498 ms. The ranges overlap. The benefit there is earlier availability
of new results, with no demonstrated improvement to total sweep time.

### Limits and failure handling

- Inotify must be available. Two queues each hold up to 256 different
  recording paths. The indexer alternates between terminals and runs.
  Every changed path also goes through ordinary reconciliation, including
  paths that do not fit in the queues.
- Only loose runs with at most 256 directory entries and 4 MiB of raw
  and derived data combined qualify. The archive presence check defers
  on lock contention. Runs with ledger removals wait for the usual pass,
  which invalidates stale renderers before reading remaining output.
- The indexer checks for changes every 100 ms during replay, at intervals
  of 16,384 frames. Each batch may start work for up to 100 ms. A single
  filesystem or database operation can exceed that budget. Rechecking
  small runs uses extra I/O, and heavier live traffic can extend the sweep.
- The indexer removes and syncs an old expiry marker before committing
  a replacement and publishes the new marker after both the log and
  index writes succeed. A failed write leaves the raw data protected.
  An interruption after commit leaves the marker absent, so the next
  pass retries publication. This adds a directory sync when replacing
  an existing marker. Retention can be delayed until the repair succeeds.

Keep the normal sweep as the correctness check. It remains the main
startup cost on terminal-heavy hosts. A persistent replay checkpoint
would trade that cost for disk writes and validation of terminal
bindings, retention and log replacement across restarts. Measure the
fraction of starts that delay user queries before adding that state.

## Reproduction

The disposable guests used Linux 7.3.8-300.fc45.x86_64, four virtual CPUs,
1.5 GiB RAM, no network, and an initramfs store. The first comparison ran
on CPUs 12–15. Additional pressure samples ran on CPUs 8–11. These numbers
are measurements on one host. They are not disk latency guarantees.

```bash
set -euo pipefail
TTX_KVM_CPUS=12-15 just kvm-acceptance restart bench-restart bench-pressure bench-output mix
TTX_KVM_TIMEOUT=195 just kvm-acceptance control rules levels hooks lowering bench-lowering loss soak
```

To compare a previous build, set `TTX_KVM_BIN` to the directory holding
both binaries and run `bash scripts/kvm/run.sh bench-restart bench-pressure`
from this checkout. A baseline missing final writes or exact gap accounting
fails the corresponding acceptance check by design.
