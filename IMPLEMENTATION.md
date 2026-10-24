# ttx / ttxd implementation proposal, draft 1

Status: approved by the user 2026-09-09 with three changes (0typos repository, aya, Ghostty terminal core). Builds on the approved model in DISCOVERY.md and DELIVERABLES.md. Anything here that contradicts those files is a mistake in this file.

## 1. Phases

| Phase | Goal | Exit |
|---|---|---|
| 0. Spikes | Answer E1 through E9 with disposable code | Results recorded in DISCOVERY.md; no decision contradicted, or the contradicted decision reopened |
| 1. MVP-0 | Decision 21: observed capture, proxy with input-source tags and arbiter, rendered text with crude search, marker and Enter boundaries, minimal derived commands with assertion-based correction, `untrack` | Two weeks of daily use by the user; DW-1 reviewed; acceptance criteria 1, 2 (untrack), 5, 6 (daemon crash), 9 |
| 2. Full MVP | Everything in DELIVERABLES.md section 14 | All nine acceptance criteria |
| 3. Fleet foundations | Shipper from the local logs, signed grants, cross-host ids exercised | Deferred; not planned in detail here |

Phase 0 and the first steps of phase 1 overlap: the log format and id scheme are needed by the spikes that keep their output, so they are built first and kept.

## 2. Build order inside phase 1

Each step is usable on its own and is the smallest thing that lets the next step be tested against real data.

1. **Ids and log format.** 128-bit time-sortable ids with host prefix. Segment files: header with format version and terminal id, length-prefixed frames with a CRC each, rotation by time or size, tombstone files. Reader tolerates a truncated final frame. Frames stay opaque bytes (the event encoding, including a distinct resize/termios frame kind, is tagged above this crate), and each segment has a companion sidecar seek index: sparse `(time, byte-offset)` checkpoints the writer records at a stride, letting a reader open a segment partway and replay from an arbitrary point into a fresh terminal, which the deferred muxd consumer needs for replay-as-cold-scrollback (DISCOVERY decision 26) and which asciinema v2 export already implies. Done: `Writer::position`, the `IndexWriter`/`Index` sidecar, and `Reader::open_at`; the sidecar is append-only and rebuildable, so a crash costs a coarser seek, never a wrong read. This is the foundation everything writes to, so it is first and it is tested hardest.
2. **Observed capture.** BPF programs for exec, exit, session change, TIOCSPGRP, termios and resize ioctls, driver-level TTY write with fd stash, master-side Enter timing gated on ECHO. Pinned programs, links, maps, ring buffer, map-based drop counter, versioned event struct. Daemon drains to per-terminal segments and a per-host process segment. `ttx list` and `ttx tree` read the daemon. Done: `ttx-bpf` resolves kernel struct offsets from BTF and loads one object carrying the E2 byte hook and descriptor stash, the E8 handoff hook, and the exec/exit tracepoints; `ttx-capture` is its root smoke test, passed 2026-09-16 (all seven programs attach, both byte directions and all three metadata kinds arrive, counters balance, zero drops). Exec and exit carry ppid, pgid, sid, exit code, and the controlling tty from task_struct (offsets resolved the same way). `ttxd` drains both rings into the store: one protobuf frame (`proto/frames.proto`) per ttx-log segment frame, per-terminal segments keyed by kernel tty object plus boot id, a per-host process segment, a gap frame on every open terminal whenever the kernel drop counter advances between batches, seek checkpoints every MiB, rotation at 64 MiB, flush and sync each second. `ttx dump` and `ttx cat` read segments back; `cat` against `script(1)` is the fidelity oracle. Maps and links are pinned under `/sys/fs/bpf/ttx` (E3 pattern): a restart of the same build takes the rings over, a restart of a different build drains the old rings into the store before replacing the set, and the pin directory carries the object fingerprint that tells the two apart. A fentry on `release_tty` ends a terminal when the kernel frees its tty object, so a reused address is never merged; exit events are emitted only for the thread-group leader. `ttx list` and `ttx tree` read a live model the daemon keeps beside the store (terminals by tty object, processes by pid, seeded from /proc at start, foreground from handoffs, relay rule 1 from the master writer's controlling tty) over tonic on `/run/ttx/ttxd.sock` (`proto/api.proto`, crate `ttx-api`; root-owned, mode 0666 for now, scoping arrives with grants). A terminal keeps its id for the life of its tty object, across an idle close and across a daemon restart: the store replays the host segments for this boot's bindings (terminal frames bind, release frames unbind) and resumes an id only when no release can have been missed. That requires a takeover of the pinned set, a `clean-stop` marker from the previous run (it also carries the drop counts already accounted for, so a takeover does not re-report them), fully readable host segments, and no meta-ring loss, checked again at the moment of each resume; any other case, including a replaced build, ends every terminal and mints fresh ids. Known limits: a torn host segment voids resumption until the next boot, replay reads every host segment at start (the boot id belongs in the segment header), and two daemons with different data directories sharing one pin directory are not detected. Event version 2 (built 2026-09-18, root run pending): a terminal is named by the pair's slave tty object on every path, so both directions of one pty land in one terminal (version 1 keyed master writes by the master object and split each pty in two); every byte header carries the slave's `c_lflag` and window size, from which the store writes a state frame when a segment opens and on each change, which covers resize and termios without hooking their ioctls and survives restarts with no kernel-side state; input frames keep byte and line-end counts only, withheld at a no-echo canonical prompt; a fentry on `__proc_set_tty` records a session leader acquiring its controlling terminal. Relay rules 2 and 3 (built 2026-10-24, root run pending) are derived at listing time: rule 2 (`socket`) when the foreground on A holds a unix socket whose kernel peer (sock_diag `UDIAG_SHOW_PEER` on a socket connected to the kernel, holders from `/proc/<pid>/fd`) has no controlling tty and whose nearest master-writing ancestor, itself included, writes B's master and not A's, which covers tmux, zellij, and conmon and refuses an emulator holding both terminals or a server started under it; two candidate terminals (two clients of one server) derive nothing, and the relation is per server, so panes of a detached tmux session read as relayed by whichever client is attached; the socket snapshot is taken one at a time and reused for a second, since the API socket is open to every user; rule 3 marks A's foreground command when it is on `--relay-commands` (default ssh, mosh-client, telnet, et, kubectl) as a weak relay with no far side; the foreground falls back to the census `tpgid` until a handoff is seen. Both see only the daemon's own pid and network namespaces.
3. **Proxy.** `ttx shell`: PTY pair, raw mode on the outer side, resize and signal forwarding, bidirectional capture with direction and source tags, local spool in the same segment format, non-dumpable, reconnects to the daemon. Relay relation recorded so the outer observed terminal is marked relayed. The queue, grant, and recording core is a library that does not own its process and returns errors rather than panicking, so the deferred muxd consumer can link it in-process for 300 sessions without inheriting the per-window blast radius decision 9's separate proxy process avoids (DISCOVERY decision 26); PTY ownership is the layer above, either this standalone process or an in-process task muxd drives. Built 2026-10-24 (unprivileged runs only): `ttx shell [command...]` opens the pair with the outer termios and size, runs the command (default `$SHELL`, with `TTX_TERMINAL` set to the owned terminal's id) as a session leader on the slave, puts the outer terminal in raw mode, forwards resizes, and on SIGTERM, SIGHUP, SIGINT, or SIGQUIT to itself, or a broken outer side, hangs the command up and closes the recording rather than dying; it leaves with the command's exit code (128 plus the signal). The spool is `$TTX_SPOOL/<terminal id>/`, default `$XDG_STATE_HOME/ttx/owned`, in the segment format: a terminal frame (inner pts index, boot id, proxy pid), output, input, state on each change of the slave's line flags or size, and the exit; a bounded queue and writer thread keep the keyboard off the disk path, and refused or failed frames become a gap once writing works again (`ttx_log::Rotating`, shared with the daemon, abandons a segment after a failed write so a torn frame never hides what follows). Input is recorded as counts and line ends with its source, never the bytes: the proxy reads keys before the program does, so it cannot tell a password typed ahead of `read -s`, or typed into a raw-mode no-echo prompt, from a command (DELIVERABLES section 8); the `admitted` field waits for a gate that can. PTY calls use libc, as the rest of the workspace does, rather than rustix. Deferred within this step: the recording core as a library that does not own its process (it is a module of the `ttx` binary today), the daemon connection and spool ingest, and the E5 sweep.
4. **Rendered text and index.** Ingest replays output through a terminal emulator, emits committed lines, chunks and hashes them into the derived-text log, and loads SQLite with FTS. `ttx search` over text. Built 2026-10-24 (unprivileged): `ttx-render` binds libghostty-vt (the E6 build, found through `GHOSTTY_OUT`, default `~/work/sandbox/ghostty/zig-out`; the workspace gate now needs it) behind a `Render` trait; a line is committed when it scrolls off the primary screen (scrollback is harvested every 4 KiB fed and erased out of band, never by writing into a stream that may be mid-sequence, so memory stays bounded; a row that soft-wraps into the screen is carried into the next text so a long line is never split, and feeding a stream in pieces cut at any byte gives the same text as feeding it whole), the alternate screen is snapshotted just before a program leaves it, and the screen left at the end is the last text (a stream ending on the alternate screen gives that screen and then the primary one). `ttx-index` holds BLAKE3-addressed chunks of up to 32 lines in SQLite with FTS5 (WAL), one chunk per distinct text and one reference per sighting (terminal, kind, time range). `ttx index <dir>...` re-renders each terminal whose segments changed (daemon `terminals/` and proxy `owned/` directories alike) and `ttx search <word>...` lists hits newest first with the match marked. Deferred: the derived-text log (the index holds the text until retention can expire raw bytes), incremental rendering (a changed terminal is replayed from its first segment), output-event ranges on references, and indexing from the daemon as segments are written.
5. **Boundaries and derived commands.** OSC 133 and OSC 7 parsing, kernel handoff boundaries, Enter-after-quiet with rendered-line text and the relay foreground list. Derivation function with precedence, provenance, start-boundary ids. `ttx commands`, `ttx assert` for merge, split, and reject boundary.
6. **Arbiter and `untrack`.** Input arbiter in the proxy with a harness-driven submitter; `ttx untrack` and re-track with markers and keyboard-side attestation in its simplest form (invoking execution is in the foreground of an owned terminal whose last input was keyboard side).

## 3. Technology choices

Each is a recommendation with the alternative that was considered. Nothing here is final until the user says so.

| Concern | Recommendation | Alternative and why not |
|---|---|---|
| Language | Rust for daemon, CLI, and proxy | Go: weaker fit for the proxy's byte-level hot path and for BPF skeleton tooling |
| BPF toolchain | aya: BPF programs and userspace both in Rust, CO-RE via kernel BTF, no clang or libbpf at build time. User's choice 2026-09-09. | libbpf-rs with C programs: more mileage for fentry on driver functions and link pinning. E3 and E2 are the spikes that verify aya covers fentry, link pinning, and ring buffer drop accounting on this kernel; if either fails in aya specifically, that is the trigger to revisit. |
| Kernel hook points | tracepoints for exec and exit (sched_*, verified in E3); fentry/fexit on kernel entry points for everything else: `tty_jobctrl_ioctl` for TIOCSPGRP and TIOCSCTTY (E8), `ksys_write` and `do_writev` for the fd stash (E2), `pty_write` for TTY bytes (E2); fentry on the flip-buffer insert as fallback. Syscall `sys_enter_*` tracepoints are excluded: E2 found their BPF programs running for about one call in fourteen on kernel 7.1.9 while `perf` saw every call. | kprobes on syscall wrappers: the E2 finding rules them out for bytes |
| Event transport from kernel | BPF ring buffer, pinned, sized in tens of MB, drained by a memory-locked high-priority thread | perf buffer: per-CPU, no ordering guarantee, more copies |
| Terminal emulator for rendered text | Ghostty's terminal core (libghostty-vt), bound from Rust over its C ABI. User's choice 2026-09-09: more modern and more compliant. Cost: a Zig toolchain in the build and an FFI boundary. Mitigation: the renderer sits behind one small trait so the emulator can be swapped without touching ingest. | `avt` (asciinema's own): pure Rust, and search text would agree with the player by construction. Kept as the fallback if the libghostty-vt binding proves unstable. Playback compliance is verified externally against asciinema 2.4 and agg regardless of which emulator produces search text. |
| Asciicast | Write v2, tested against asciinema 2.4 and agg on this host | v3: not readable by the installed player; can be added as a second exporter |
| Frame and API schema | Protocol Buffers via prost; one schema for log frames, daemon API, and later shipping | postcard: smaller and Rust-only, which fleet readers would regret; JSON: no binary bytes without encoding |
| Daemon API | gRPC via tonic over a Unix socket; peer credentials for uid eligibility; grants in request metadata | Hand-rolled framing: less code now, a second implementation when a network transport arrives, which decision 23 forbids |
| Index | SQLite via rusqlite with bundled FTS5, WAL mode, rebuildable from the logs | Tantivy: faster full text, one more moving part before search is proven necessary at scale |
| Hashing | BLAKE3 for raw events and text chunks | SHA-256: slower with no benefit under this threat model |
| PTY and terminal control | rustix for openpty, termios, ioctls | nix: equivalent; rustix has the narrower unsafe surface |
| Async runtime | tokio in the daemon; the proxy is a small blocking event loop on poll | Fully async proxy: more machinery in the one process that must never delay the keyboard |
| Grants | Opaque random tokens in a daemon table with expiry, revocation, and issuer chain | Signed tokens now: no second verifier exists until fleet; the schema records issuer chain so signing can be added without changing semantics |
| Notifications | D-Bus desktop notification via notify-rust; terminal notice only when the foreground is a shell at prompt | Terminal-only: the alternate-screen corruption problem from the critique |
| Service management | systemd unit for `ttxd` with hardening appropriate to a root eBPF daemon; proxy runs as the user | Socket activation: the daemon must be up before terminals appear, so it runs at boot |

## 4. Repository structure

Single Cargo workspace in the 0typos namespace, trunk-based, `just` for tasks, initialised through `repo-guard init` so identity and destination are explicit before the first push.

```
ttx/
  Cargo.toml            workspace
  justfile
  DISCOVERY.md          living model
  DELIVERABLES.md       approved model
  IMPLEMENTATION.md     this file
  proto/                protobuf schemas: frames.proto (evidence frames); API later
  crates/
    ttx-id/             128-bit ids, host prefix, ordering
    ttx-log/            segment writer and reader, rotation, tombstones, CRC
    ttx-bpf-event/      no_std event structs shared by the BPF programs and userspace
    ttx-bpf/            BTF offset resolver and loader; ebpf/ inside it is the detached no_std program crate
    ttx-bpf-object/     build script that compiles ebpf/ with the nightly toolchain and embeds the object
    ttx-frame/          prost types for proto/frames.proto, encode and decode
    ttx-capture/        root smoke test: attach everything and print counters
    ttx-model/          entities, boundaries, derivation, provenance
    ttx-render/         renderer trait, libghostty-vt binding, chunking, hashing
    ttx-index/          SQLite schema, FTS, rebuild
    ttx-api/            tonic service definitions and client
    ttxd/               daemon binary
    ttx/                CLI and proxy binary
  spikes/               phase 0 experiments, excluded from default workspace members
  tests/                acceptance harness: headless terminal that answers capability queries, asciinema and agg round trips, E5 sweep
```

The proxy and CLI share one binary so `ttx shell` needs no second executable, and the proxy code stays small enough to fuzz.

## 5. Spike plan for phase 0

Ordered so each result feeds the next.

1. E3 pinned survival, because everything about observed capture depends on it.
2. E2 driver-level write hook with fd stash, diffed against `script` output.
3. E8 handoff via ioctl tracepoint.
4. E1 burst loss with the drain thread privileged and the daemon starved.
5. E9 nested PTY census.
6. E5 proxy transparency sweep, including fish startup queries and the soak run.
7. E6 rendered text over line output, progress bars, and alternate screen with libghostty-vt, including the cost of building and binding it.
8. E4 rendered-line-at-Enter versus fish's command-line marker as ground truth.
9. E7 asciicast round trip through asciinema 2.4 and agg.

Spikes that produce a keeper, the log format and the harness, are written to keep. The rest are disposable.

## 6. Risks specific to this plan

- **Hook stability across kernels.** fentry on a driver function needs that function present in BTF on every target kernel. Mitigation: a fallback hook and a startup self-test that reports which facts are unavailable.
- **BPF verifier limits on variable-size copies.** TTY writes can be large; the program must copy in bounded loops. Mitigation: E2 measures the largest chunk the driver hands over.
- **Proxy defects kill terminals.** Mitigation: minimal code, non-dumpable, soak and fuzz in E5, and the proxy never blocks on the spool.
- **libghostty-vt binding.** The library is Zig with a C ABI that is still settling; the binding may need to track upstream. Mitigation: renderer trait, avt as fallback, E6 measures build and binding cost before ingest depends on it.
- **aya coverage.** fentry on driver functions and link pinning are the least-travelled aya paths this design needs. Mitigation: E3 and E2 run first and are the explicit revisit trigger.
- **tonic over a Unix socket in the proxy's path.** The proxy must not depend on the daemon; it spools locally and reconnects. Mitigation: the proxy's daemon client is optional at runtime by design.

## 7. What is not in this proposal

Fleet transport, signed grants, encryption, `ttx ignore`, pipe bytes, hide state, global locks, web UI, and any network transport. Each is in DISCOVERY.md under deferred.
