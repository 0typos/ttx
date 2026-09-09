# E3: pinned survival and loss accounting

Question: after the loading process exits (standing in for a daemon that was
SIGKILLed), do the programs keep running and does the pinned ring buffer keep
collecting? Is loss counted by the kernel side when nobody drains?

Also proves, incidentally: aya can attach `fentry` to `pty_write` on this
kernel (a prerequisite for E2), and tracepoints via aya.

Build (needs nightly with rust-src, and `bpf-linker`):

```sh
cargo build --release
```

Run as root, in this order, from this directory:

```sh
B=target/release/e3-pinned
sudo $B load                         # loads, pins, exits immediately
sudo $B status                       # EVENTS DROPS PTY link-exec link-pty
for i in $(seq 1 5000); do /bin/true; done      # events with no consumer
sudo $B drain                        # expect ~5000 events, drops 0
for i in $(seq 1 60000); do /bin/true; done     # overflow a 1 MiB ring
sudo $B drain                        # expect fewer than 60000, drops > 0
echo hello                           # any pty output
sudo $B drain                        # pty_write calls/bytes advanced
sudo $B unload
sudo $B status                       # nothing pinned
```

Pass criteria:

1. `drain` after the loader has exited reports events that were generated
   while no userspace process held the object: pinned links keep programs
   attached.
2. The overflow run reports `drops > 0` from the kernel-side counter and the
   drained count plus drops equals the number generated (within the events
   the shell itself adds).
3. `pty_write` counters advance: fentry on a driver function works via aya.
4. Every drained event has the expected version and size.

Record the numbers in DISCOVERY.md under E3.
