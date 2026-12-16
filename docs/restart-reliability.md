# Command output across recorder restarts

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
| Installed baseline `f301ddb58be1` | 0 | 0 | 6.32 ms | 21.44 ms | 27.67 ms | 355.0 MiB | 31 |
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

## Boundaries and decisions

- A clean pinned handoff requires the same boot, kernel map generation,
  compatible hooks, recording level, output retention limit and uninterrupted
  process and argument metadata. After a crash or a program replacement,
  treat unfinished commands as partial. Never associate new output by PID
  alone. The first upgrade from an unpinned installation has no handoff.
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

Deploying `9e69908c1708` over `97ca5d56e62c` preserved the same pins and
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

The owner still pays to enumerate authorized keys. A scope close to the
8 MiB worker input limit can require eager measurement to fit. An
oversized remaining scope is refused. A rare filter can span many pages.
Follow-up workers share a 1.5 s budget, with an exclusive timestamp and
command ID cursor for the next request. The CLI follows continuations
to fill its result, so total lookup time can be longer. The first worker
still has its own five-second timeout. Neither budget limits time spent
enumerating directories or waiting for filesystem reads.

## Reproduction

The disposable guests used Linux 7.3.8-300.fc45.x86_64, four virtual CPUs,
1.5 GiB RAM, no network, and an initramfs store. The first comparison ran
on CPUs 12–15. Additional pressure samples ran on CPUs 8–11. These numbers
are measurements on one host. They are not disk latency guarantees.

```bash
set -euo pipefail
TTX_KVM_CPUS=12-15 just kvm-acceptance restart bench-restart bench-pressure bench-output mix
TTX_KVM_TIMEOUT=195 just kvm-acceptance control rules levels loss soak
```

To compare a previous build, set `TTX_KVM_BIN` to the directory holding
both binaries and run `bash scripts/kvm/run.sh bench-restart bench-pressure`
from this checkout. A baseline missing final writes or exact gap accounting
fails the corresponding acceptance check by design.
