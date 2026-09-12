# E2: driver-level TTY byte capture

Question: does an `fentry` on `pty_write` see exactly the bytes the terminal
emulator reads, including line-discipline output processing and kernel echo,
with the writing process, descriptor, PTY identity, and direction attached?
And can struct offsets be resolved from the running kernel's BTF at load time
instead of compiled in, so the same object works across kernels?

Oracle: `script(1)` records exactly what it reads from the PTY master, so the
captured slave stream for that PTY must be byte-identical to script's output.

Build:

```sh
cargo build --release
```

Run. Terminal A:

```sh
sudo target/release/e2-ptywrite offsets       # sanity: 4, 16, 60 on kernel 7.1
sudo target/release/e2-ptywrite run /tmp/e2   # leave running
```

Terminal B, each on its own line. `-q` matters: without it script writes a
header into the file that the capture never sees.

```sh
script -q -c 'tty; cat /usr/share/dict/words' /tmp/script1.out   # prints the inner pts
script -q -c 'tty; cat' /tmp/script2.out      # type a few lines, then Ctrl-D
```

Then Ctrl-C in terminal A. The inner pty index is usually reused by the
second session, so the two captures are `ptsN-1.slave` and `ptsN-2.slave`:

```sh
ls -la /tmp/e2/
cmp /tmp/e2/ptsN-1.slave /tmp/script1.out && echo "output identical to script"
cmp /tmp/e2/ptsN-2.slave /tmp/script2.out && echo "echo identical to script"
strings /tmp/e2/ptsN-2.master | head           # the typed lines, as input
awk -F'\t' 'NR>1 && $7=="slave" {print $4, "fd="$5}' /tmp/e2/events.tsv | sort | uniq -c | sort -rn | head
```

Pass criteria:

1. Both `cmp` calls are silent: output and echo match script byte for byte,
   so the hook sees post-processing bytes and kernel echo.
2. The master stream for the `cat` session contains the typed text: input
   direction is distinguished by `tty_driver.subtype`.
3. In events.tsv, `cat` and `script` rows show fd 1 and kernel echo rows
   (comm is a kworker) show fd -1.
4. `offsets` matched BTF without any compiled-in kernel layout.
5. The counters printed at exit show `ring drop` 0 for a run of this size and
   `fd lookup miss` only for echo and other non-syscall writers.

First run (2026-09-09) failed criterion 1 for a spike defect: every event
reserved 4 KiB although the driver is called once per line, so an 8 MiB ring
held ~2000 events and dropped nearly all of a 5 MB burst. Events are now
size-classed and the ring is 64 MiB. The same run showed `cat` with fd -1
while `script` had fd 1; the counters exist to explain that.

Second run (2026-09-11) got past the memory checks but exceeded the verifier's
instruction budget: 16 chunk iterations times three size classes, with the
offset range widening each pass, is too many states. The driver never sees
more than the tty core's 2 KiB split (max 2048 in the first run's data), so
the bound is now 2 chunks and a `write truncated` counter reports anything
larger.
