# Two events per output line: design

Status: proposed, for review (2026-11-27). Nothing here is built.

## The problem

A program that prints `hello\n` to a terminal makes one `write(2)`. The terminal layer
(`n_tty_write`, with the default `OPOST | ONLCR`) turns it into two calls to the pty driver:
`pty_write("hello")`, then `pty_write("\r\n")`. A tab is a third, one byte long. ttx records
every `pty_write` as one event, so `cat` of a 10,000-line log is 20,000 events.

What each event costs today (KVM bench, 32 MiB of 80-byte lines, `scripts/kvm/bench.sh`):

| Where | Per event | Per line (two events) |
|---|---|---|
| Kernel programs (`on_pty_write` + `on_pty_output`) | ~525 ns | ~1,050 ns |
| ttxd (decode, frame, receipt, write) | ~0.24 µs | ~0.49 µs |
| Ring space | 592 + 144 bytes | 736 bytes for 81 bytes of text |
| Disk, per frame | payload + ~55 bytes of framing | ~200 bytes for 81 bytes of text |

The `\r\n` event pays the full cost of an event to carry two bytes.

## Options

### A. Merge in the kernel: hold `hello`, send it with `\r\n` as one event

This saves the most: about 40% of kernel cost per line, and the daemon and disk savings of C
below. It is also wrong in ways that are hard to fix:

- `n_tty_write` can sleep between the two pieces: on the output mutex when another process
  writes the same terminal, or waiting for room when the reader is slow. `hello` is already on
  the screen by then. If another process's output is recorded while ours is held, the recording
  shows it first, the reverse of what the screen showed.
- Preventing that needs a staging buffer per terminal, which any writer to that terminal
  flushes first. Writers on different CPUs then race on it. BPF cannot hold its spin lock while
  it writes to the ring, so it would need a design of its own.
- Flushing at the end of each write needs a hook at the line discipline's exit. That brings back
  the hook I removed today because it broke upgrades of a pinned set; it can return as a hook
  "added after the core set", as `on_pty_output` was.

Not recommended.

### B. Kernel: the second piece reuses the first piece's snapshot

The `\r\n` piece is written by the same task, to the same terminal, a few hundred nanoseconds
after the first. Its entry program repeats the same work: work out the pair's sides, check that
the terminal is tracked and the process is not private, read the window size and `lflag`, find
the fd. The task's storage (`OUTPUT_WRITE`) already holds the first piece's snapshot.

The second piece would take the snapshot when the terminal object is the same, the descriptor
still leads to the same open file (the check the fd cache uses), and less than a short time has
passed (e.g. 1 ms). It still takes a fresh timestamp.

- Privacy is unchanged: the exit program still checks the untracked set and private processes
  for every piece. That check is the gate, and B does not touch it.
- The one difference: a `stty` or a window resize that lands between the two pieces of one line
  is recorded with the second piece's bytes one line late.
- Expected gain: about 150–200 ns of the second event's ~525 ns, so roughly 15–20% of kernel
  cost per line. No format change, no new hook.

### C. Daemon: merge adjacent pieces into one frame

ttxd reads events in ring order. When an output event comes from the same writer (pid and fd)
on the same terminal as the one just before it, with no process event between them, ttxd
appends its bytes to the pending frame instead of starting a new one. The pending frame is
written when anything else comes: another terminal, another writer, input, a held process event
to apply, a 4 KiB cap, or the end of a pass, before receipts are settled.

- **Receipts:** each ring item still gets its own receipt, but all of a frame's items point at
  that frame. Recovery's check becomes "the frame at this offset holds at least this item's
  bytes", not exactly them. A frame is written whole or not at all (it has a CRC), so every item
  in it is retained or none is. Duplicate detection stays per item.
- **Ordering:** only items already adjacent in ring order are merged, so nothing is reordered.
- **Replay:** the recording holds `hello\r\n` as one frame, with the same bytes, in the same
  order. Nothing reads the Output frame's `seq` or `total` today; a merged frame keeps the first
  piece's `seq` and the sum of the `total`s. Old recordings are untouched.
- **Live viewers** still receive each piece as it is read.
- **Expected gain:** about 35% of ttxd's per-line cost, 30% of disk per line (one frame's
  framing instead of two), and half the receipts. The kernel is not changed.

## Recommendation

Do C, then B. Together they come close to A's total gain without its ordering hazard:

| | Kernel per line | ttxd per line | Disk per line |
|---|---|---|---|
| Today | ~1,050 ns | ~0.49 µs | ~200 B |
| C | unchanged | ~0.32 µs | ~140 B |
| C + B | ~870 ns | ~0.32 µs | ~140 B |
| A (for comparison) | ~650 ns | ~0.32 µs | ~140 B |

## How each is checked

- **C:**
  - store tests: adjacent pieces become one frame;
  - a process event, another writer or input between pieces splits them;
  - receipts recover a merged frame whole or count it lost whole;
  - a crash with a merged frame half-acknowledged replays the rest once;
  - bench: ttxd CPU and segment bytes per MiB;
  - `ttx cat` of a recording matches `script(1)`'s output byte for byte.
- **B:**
  - `bench-fd` shows the same fds as before;
  - bench: `on_pty_write` per call;
  - the KVM scenarios that untrack or make a terminal private mid-output (control, rules) still
    record nothing from it.
