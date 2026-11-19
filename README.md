# ttx

Always-on memory for a host's terminals. A root daemon (`ttxd`) observes every
PTY and process from the kernel with eBPF; a transparent proxy (`ttx shell`)
records terminals it owns losslessly and lets agents act in them under a
human's control. Bytes and kernel events are kept as evidence; commands and
results are derived from that evidence with their provenance attached. History
is searchable across every terminal, and any recording plays back through
asciinema.

Status: phase 2 is underway. MVP-0 root verification and the two-week dogfood exit are pending. The design is in `DISCOVERY.md` (living model, decisions),
`DELIVERABLES.md` (approved requirements), and `IMPLEMENTATION.md` (phases,
build order, technology choices).

```sh
just check          # workspace formatting, lint, tests, and eBPF formatting
just check-spikes   # detached spike workspaces, also required by repo-guard
```

The build needs a nightly toolchain with `rust-src` for the eBPF object, and
libghostty-vt for rendered text: a Ghostty checkout built with
`zig build -Demit-lib-vt=true -Doptimize=ReleaseFast`, its `zig-out` named by
`GHOSTTY_OUT` (default `~/work/sandbox/ghostty/zig-out`).
