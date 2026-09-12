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

Terminal B, each on its own line. util-linux script always writes a
"Script started" header line and a "Script done" trailer into the file (`-q`
only silences the terminal), so the comparison strips them.

```sh
script -q -c 'tty; cat /usr/share/dict/words' /tmp/script1.out   # prints the inner pts
script -q -c 'tty; cat' /tmp/script2.out      # type a few lines, then Ctrl-D
```

Then Ctrl-C in terminal A. The inner pty index is usually reused by the
second session, so the two captures are `ptsN-1.slave` and `ptsN-2.slave`:

```sh
ls -la /tmp/e2/
body() { sed '1d;$d' "$1" | head -c -1; }   # drop header and trailer lines
cmp /tmp/e2/ptsN-1.slave <(body /tmp/script1.out) && echo "output identical to script"
cmp /tmp/e2/ptsN-2.slave <(body /tmp/script2.out) && echo "echo identical to script"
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

Third run (2026-09-11) loaded and captured. The inner slave stream matched
script byte for byte for the first 2.37 MB (215k lines), then single events
went missing at random: the drain used two unbuffered write syscalls per
event and lost the race with `cat`, which pushed 5.4 MB through in under a
second; total events captured (499k) equalled the ring's capacity at the
small size class. The drain is now buffered. The same run showed `cat` fd
hits and misses in long alternating phases not aligned to 128 KiB syscall
boundaries; the header now carries the task's last write enter/exit
timestamps so misses can be classified.

Fourth run (2026-09-11) passed the byte comparison for both sessions with
zero drops. The counters showed the cause of the descriptor misses: the
`sys_enter_write` tracepoint program ran about one time in fourteen relative
to `sys_exit_write`, system-wide, in two runs. The stash now comes from
fentry/fexit on `ksys_write` and `do_writev`; the tracepoints stay attached
as counters (`tp write enter` / `tp write exit`) next to the fentry counters
so one run shows both.

Fifth run (2026-09-11), fentry stash: all five criteria pass. 1,093,355 of
1,093,366 driver writes carried a descriptor; the 11 without were kworker
echo. fentry/fexit counts matched `sys_exit_write` exactly while the
`sys_enter_write` BPF program ran 21,712 times, and `perf stat` without BPF
saw enter and exit equal, so the skip is specific to BPF on the enter
tracepoint. Spike complete.
