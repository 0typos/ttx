# ttx

Always-on memory for a host's terminals. A root daemon (`ttxd`) observes every
PTY and process from the kernel with eBPF; a transparent proxy (`ttx shell`)
records terminals it owns losslessly and lets agents act in them under a
human's control. Bytes and kernel events are kept as evidence; commands and
results are derived from that evidence with their provenance attached. History
is searchable across every terminal, and any recording plays back through
asciinema.

Status: phase 1, MVP-0 build steps 1 to 4 (capture, proxy, search). The design is in `DISCOVERY.md` (living model, decisions),
`DELIVERABLES.md` (approved requirements), and `IMPLEMENTATION.md` (phases,
build order, technology choices).

```sh
just check   # fmt, clippy, tests: the same checks repo-guard runs
```

The build needs a nightly toolchain with `rust-src` for the eBPF object, and
libghostty-vt for rendered text: a Ghostty checkout built with
`zig build -Demit-lib-vt=true -Doptimize=ReleaseFast`, its `zig-out` named by
`GHOSTTY_OUT` (default `~/work/sandbox/ghostty/zig-out`).
