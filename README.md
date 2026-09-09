# ttx

Always-on memory for a host's terminals. A root daemon (`ttxd`) observes every
PTY and process from the kernel with eBPF; a transparent proxy (`ttx shell`)
records terminals it owns losslessly and lets agents act in them under a
human's control. Bytes and kernel events are kept as evidence; commands and
results are derived from that evidence with their provenance attached. History
is searchable across every terminal, and any recording plays back through
asciinema.

Status: phase 0. The design is in `DISCOVERY.md` (living model, decisions),
`DELIVERABLES.md` (approved requirements), and `IMPLEMENTATION.md` (phases,
build order, technology choices).

```sh
just check   # fmt, clippy, tests: the same checks repo-guard runs
```
