[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# Limits

- Linux only, with a root daemon that loads eBPF programs (`CAP_SYS_ADMIN`
  and a kernel with BTF). One host; there is no fleet view.
- Managed sessions record the proxy stream. A full writer queue can refuse
  frames and reports a gap. Kernel capture can lose events across terminals,
  most of all while one prints at full speed. Terminal output lost this way is
  counted and reported as a gap. What a command without a terminal writes is lost
  without a gap when the kernel skips both hooks that would record it. It skips them for
  different reasons, so that is very rare; a `splice` has one hook, and so has everything
  with `live_upgrades` on and what a 32-bit program writes. A command whose start is skipped that way is
  missing, or shown as part of the one that started it. `ttx status` says how often
  the kernel may have skipped both, for the host as a whole.
  A recording size alone cannot establish continuity or visible output.
- What a command writes to a socket with `send` or `sendmsg`, or anywhere through `io_uring`,
  is not seen. [Shared buffers](guarantees.md#limits-of-the-host) bound how much all commands
  together can write at once and still be kept whole.
- Without shell integration (OSC 133), command boundaries are inferred, and
  a command's output is cut from the session by its echoed line or by time.
- Output that commands `splice`, `sendfile` or `copy_file_range` is kept on
  x86-64 only, and only where the daemon may see the kernel's addresses when it
  loads the hooks, as `ttxd.service` lets it. `ttx status` says when it is not kept.
- What looks like a secret is hidden from command lines and environments by
  a guess. Command output is kept as written: mute or `ttx private` what
  should not be.
- What a pipe gives a command (`cat deploy.sh | ssh staging`) is not kept. A script file
  given to `ssh` is, with `ssh_scripts = true`.
- Raw segments are compressed only with `retention.compress = true`, which older binaries
  cannot read, and are not deduplicated.
- Typing into an ordinary terminal (`TIOCSTI`) can land in the middle of
  what someone is typing; prefer a `ttx shell`.
