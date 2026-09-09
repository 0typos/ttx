# E2: driver-level TTY byte capture

Question: does an `fentry` on `pty_write` see exactly the bytes the terminal
emulator reads, including line-discipline output processing and kernel echo,
with the writing process, descriptor, PTY index, and direction attached?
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
sudo target/release/e2-ptywrite offsets       # sanity: three nonzero offsets
sudo target/release/e2-ptywrite run /tmp/e2   # leave running
```

Terminal B, each on its own line:

```sh
script -q -c 'tty; cat /usr/share/dict/words' /tmp/script1.out   # note the pts number
script -q -c 'tty; cat' /tmp/script2.out      # type a few lines, then Ctrl-D
```

Then Ctrl-C in terminal A and compare, replacing N with the pts number each
script printed:

```sh
cmp /tmp/e2/ptsN.slave /tmp/script1.out && echo "slave stream identical to script"
cmp /tmp/e2/ptsM.slave /tmp/script2.out && echo "echo captured identically"
strings /tmp/e2/ptsM.master | head              # the typed lines, as input
awk -F'\t' 'NR>1 && $6=="slave" {print $4}' /tmp/e2/events.tsv | sort | uniq -c   # fds seen
```

Pass criteria:

1. Both `cmp` calls are silent: output and echo match script byte for byte,
   so the hook sees post-processing bytes and kernel echo.
2. The master stream for the `cat` session contains the typed text: input
   direction is distinguished by `tty_driver.subtype`.
3. Descriptors in events.tsv are 1 and 2 for process output (not
   4294967295) and 4294967295 for kernel echo, which has no syscall.
4. `offsets` matched BTF without any compiled-in kernel layout.

Ctrl-C prints the event, byte, and kernel-side drop counts at exit.
