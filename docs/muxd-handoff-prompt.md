# Handoff: Multi-tenant terminal session daemon

Historical design input. See [implementation status](../IMPLEMENTATION.md)
for the current ttx baseline and deferred integration.

## Role

You are the lead engineer on a new Rust project: a single-process terminal session daemon that replaces a per-session stack of `ttyd + zellij server + proxy pty + bash` with one daemon hosting hundreds of sessions, served directly to browsers and native clients over WebSocket. Working name: `muxd` (rename freely; keep it short and CLI-friendly).

Your first deliverable is a written design and a phase plan, reviewed with me before code. Then implement phase by phase, with each phase ending in a runnable, benchmarked milestone. Ask questions when a decision below is marked OPEN or when you find a contradiction; do not silently pick.

## The problem being solved

Today each session is `ttyd -> zellij server -> ttxd (proxy pty) -> bash`. Every session pays for its own zellij server (wasmtime + default plugins) and its own ttyd. At hundreds of sessions the memory cost is untenable. Multiple people connect over HTTP and interact with the same session concurrently; zellij's per-client cursor/focus is the feature that must survive the migration. Input is currently sent to "whatever pane is focused", which is a bug class that must be designed out.

## Hard requirements

1. One daemon process hosts N sessions (target: 300 concurrent; design for 1000). No per-session OS processes other than the shells/programs the user runs.
2. Session = named environment tied to an external entity ID, containing tabs, each tab a tree of panes. Sessions live for days. No reboot survival required in v1, but the state model must not preclude it later.
3. Scrollback is owned by the daemon, per pane, capped and compressed. Idle sessions (no attached clients) must cost only their terminal model — no render state, no diff buffers, no timers.
4. Multi-client, per-client focus: any number of clients attached to one session, each with its own focused pane and cursor, each able to type into different panes simultaneously. Zellij's UX is the reference. Clients may also watch the same pane another client is typing into.
5. Two first-class clients, same protocol:
   - **Web**: browser connects over WebSocket directly to the daemon (or a thin HTTP front in the same binary). ttyd is eliminated. The HTTP surface also exposes the orchestration API (REST or JSON-over-WS mapping of the binary protocol).
   - **Native TTY client** (`mux attach <session>`): a Rust binary run inside any terminal emulator (primary target WezTerm/Ghostty/kitty; must degrade on a plain xterm). It connects over the Unix socket locally or WebSocket remotely and renders the daemon's grid model to the host terminal with damage tracking. It is a renderer of our model, not a VT re-encoder: it never sees raw pane bytes. It must query the host terminal's capabilities (kitty keyboard, graphics, sync output, true color) and forward what it can; features the host lacks are dropped, not faked.
   The protocol must not assume either client.
   Three transports carry one framed, versioned protocol: a **Unix socket** (default for everything on the host — native client, CLI, agents, rules engines; identity from `SO_PEERCRED`), **WebSocket over HTTP** (browsers and remote clients; identity asserted by a reverse proxy, mTLS, or session cookie), and **TCP** (optional, off by default, documented as "use `ssh -L` to the Unix socket instead"). At attach, muxd binds the arriving identity to a principal ID and records the **attester class** (`local-peer` vs `web-asserted`); the transport is forgotten after the handshake and only principals flow onward.
6. Input is addressed, never implicit: every write names a pane ID and carries a principal ID (the client identity muxd bound at attach, or the agent identity on the API). Principal IDs are opaque strings that may be hierarchical (`agent:42/sub:7`) so a harness can attribute subagents; muxd passes them through unchanged and never parses them. "Focused pane" is a client-side concept used to *choose* a target; it is never daemon-side ambient state. muxd forwards every write to the ttx input queue with the principal attached; muxd never writes to a pty master itself. ttx decides admission (grants, line ownership, human precedence) and records the injection with provenance.
7. Event bus: the daemon emits structured events (pane created/closed/resized, title change, bell, focus change per client, OSC 133 prompt-start/command-start/command-end with exit code, output-idle after N ms, regex/pattern match on output, client attach/detach, session created/destroyed). Subscribable over the same protocol.
8. Orchestration API: create/destroy sessions, spawn/split/kill panes, apply layouts, send text, read screen (text and styled), read scrollback ranges, resize, subscribe to events. Agents and external systems will drive the daemon through this; it must be complete enough that no operation requires a human client.
9. Permissions are split in two and muxd owns only the first: **view authorization** (who may attach to, see, lay out, or target a session) is a pluggable muxd hook with allow-all and static-config implementations. **Write authorization** (may this principal type into this terminal now) is ttx's per-terminal grant model and is not reimplemented in muxd. Identities arrive from the transport (auth is out of scope; assume a reverse proxy or the front-end asserts identity, and design the hook so a real auth system can be dropped in).
10. Protocol fidelity through the daemon: kitty keyboard protocol, kitty graphics and sixel state, OSC 52 clipboard, OSC 8 hyperlinks, OSC 133 semantic prompts, OSC 7 cwd, bracketed paste, all mouse modes, focus events, synchronized output. The daemon must model these correctly in the terminal state and expose them to clients; each client renderer decides what it can display.
11. Kitty-style remote control from inside a pane: a process running in a pane can ask the daemon to open splits, run commands, set titles, via an escape sequence or a Unix socket with pane identity attached.
12. Plugin/scripting: Lua for config-adjacent scripting and event handlers; WASM (component model preferred, or Extism-style if simpler) for isolated plugins. One Lua VM and one WASM runtime per daemon, not per session. Plugins are shared and scoped to sessions by ID.
13. Config: KDL for layouts and session templates, TOML for daemon config. Layouts are files; sessions can be created from a layout with parameters.
14. Pane backends are pluggable behind one trait, with two implementations from the start: `TtxLocal` — the `ttx` crate linked in-process (`ttx shell` semantics: PTY ownership, addressed input queue, grants, recording), which is the default backend for panes muxd spawns; and `TtxdObserved` — a read-only backend fed by ttxd's byte stream for any PTY on the host that muxd did not create (view-only, since there is no master fd). muxd must not require ttxd to function, and must not grow recording, command derivation, or grant logic of its own: OSC 133 / command events are consumed from ttx's derived-record stream and republished on muxd's bus with pane IDs attached. Read the ttx source and propose the crate boundary before implementing this.
15. Zig in the build is acceptable (for libghostty-vt). Rust is the daemon language. Single-user security posture is acceptable for v1 (socket permissions, no hardening against hostile local users), but do not make choices that make hardening later impossible.
16. **muxd is a context asserter, not a context interpreter.** ttx's derivation policy is driven by *context assertions* (see `TTX-HANDOFF.md` P4): opaque `kind` + `attrs` + a closed policy vocabulary, anchored to a command, process, submission, or time range, with provenance and `supersedes`. muxd must (a) let the orchestration API attach a context to a spawn or a send — `spawn(..., opens: context)`, `send_text(..., opens: context)` — and forward it to ttx unchanged; (b) surface the active context per pane in the clients (e.g. "this pane is under a `remote` context declared as `db.example`, confidence 0.7"); (c) let a human assert or correct a context from a client, which posts a superseding context with `method: human`; (d) never interpret `kind` — muxd, like ttx, does not know what ssh, nc, docker, or any transport is. Session/tab/pane tags remain a separate, simpler primitive; a rules engine outside both daemons may turn tags into contexts.
17. **Identity travels by environment.** Every process muxd spawns in a pane gets `MUXD_SESSION`, `MUXD_PANE`, `TTX_SESSION`, `TTX_PRINCIPAL` (the spawning principal) and the pane's tag set in its environment, so descendants — including transports a rules engine later marks as hops, and subagents a harness spawns — inherit identity without cooperation. muxd sets these; it does not configure transports to forward them (that is the launcher's or rules engine's job).
18. **The event bus republishes ttx, it does not compete with it.** Two streams from ttx are consumed and republished with pane IDs attached: derived records (injections, submissions with contributions, commands with method and confidence) and observed-signal facts (mode-2004 transitions, OSC 133/7/title occurrences, alt-screen transitions, echo-absence windows, `expect` matches, command open/close with argv). muxd adds its own events (attach/detach, focus per client, resize, layout) and nothing derived from terminal bytes. A rules engine subscribing to muxd's bus must be able to post context assertions back through the orchestration API — this closed loop is how transport awareness stays outside both daemons.

## Memory budget (pass/fail, not aspirational)

Host: 64 GB RAM, shared with the OS, the users' shells and programs, and a reverse proxy. The daemon gets **8 GB at the 1000-session design point**, i.e. ~8 MB per session all-in. Assume 3 panes per session average, 10k lines scrollback per pane, and 10% of sessions with at least one viewer at any time.

Hard thresholds phase 0 and phase 1 must meet, measured as RSS delta with `smaps_rollup`, after a full GC/drop of any startup buffers:

| Item | Limit |
|---|---|
| Daemon baseline (0 sessions, Lua VM + WASM runtime loaded) | ≤ 100 MB |
| Idle pane, empty | ≤ 256 KB |
| Idle pane, 10k lines of typical shell output in scrollback | ≤ 2 MB |
| Idle pane, 10k lines of worst-case (full-width, per-cell styled) output | ≤ 6 MB |
| Attached viewer, per pane visible | ≤ 512 KB |
| 300 sessions × 3 panes, idle, 10k lines each | ≤ 2.5 GB |
| Same, with 30 sessions viewed | ≤ 3 GB |

If libghostty's scrollback representation cannot meet the 10k-line numbers, the daemon-side cold tier (see OPEN) becomes mandatory, not optional. Report which case we are in at the end of phase 0. The numbers in this table may be renegotiated with evidence; they may not be quietly missed.

## Fixed decisions

- Terminal emulation: `libghostty-vt` via the `libghostty-vt` / `libghostty-vt-sys` crates (or direct FFI if the crates lag). Pin a Ghostty commit; vendor the build. Its handles are `!Send + !Sync`: design the threading model around that from day one.
- Render model for clients: the daemon ships **cell/state diffs**, not raw VT bytes, to viewing clients. Clients render from a grid model. Rationale: per-client focus, permissions, and multi-viewer fan-out all become trivial when the daemon owns the model. The native TTY client renders that model to a host terminal; it is the only place in the system that emits VT sequences, and it does so from a grid, not by re-parsing a stream. No raw-VT passthrough mode exists.
- Browser renderer for v1: evaluate `ghostty-web` (xterm.js-compatible API over a libghostty WASM build) vs. a custom canvas renderer fed by our diff protocol. Prefer whichever gets a working, correct multi-cursor viewer fastest; document the trade-off. Do not build a from-scratch GPU renderer in v1.
- Transport: WebSocket carrying a binary, versioned, length-prefixed protocol (postcard or a hand-rolled framing; no JSON on the hot path). A JSON mapping of the same protocol for the CLI and debugging is fine.
- Threading: a small pool of emulation threads, each owning a set of panes (pane pinned to thread for its lifetime); I/O on tokio; message passing between them. No shared-state locking around libghostty handles.
- Config: TOML (daemon), KDL (layouts, session templates). Lua (mlua) for scripting. WASM via wasmtime.
- Names: sessions and panes have stable string IDs (ULID or similar) plus optional human names. Never expose indices as identity.

## OPEN decisions — propose with reasoning, then ask

- Diff protocol granularity: per-cell, per-row-dirty, or damage rectangles with styled spans? Measure against the "300 sessions, 30 attached viewers, one pane running `yes`" case.
- Scrollback: rely on libghostty's page/compression, add a daemon-side cold tier, or lean on replay-from-ttx-recording (see Scrollback as cache below)? Define the per-pane memory budget and show the math.
- Kitty graphics fan-out: image data is large. Reference-count image blobs at the session level, ship to viewers once, and send placements as diffs? Decide and cap.
- Per-client focus representation: client state on the daemon (so other clients can see "who is where") vs. purely client-side with the daemon only routing addressed input. Zellij shows other users' cursors; that requires daemon-side client focus. Decide what is authoritative.
- Permissions granularity: session-level only in v1, or pane-level from the start?
- ttxd integration: does the daemon connect to ttxd's socket per pane, or does ttxd push into the daemon? Which side owns resize? Who owns the PTY lifetime? Sketch both; pick one; write the trait so the other is possible.
- Remote control channel from inside panes: escape sequence (kitty-style, needs a response path through the PTY) vs. Unix socket with `SO_PEERCRED` + a pane-ID env var. Recommend one.
- Lua's scope: config-time only, or a live scripting surface with access to the orchestration API? Live is more useful and more dangerous; propose a boundary.
- **Human attestation.** ttx honours pause/private/untrack and human-precedence only from keyboard-side input on an owned terminal. With muxd the keyboard is a browser or TTY client, so muxd becomes an attester ttx must trust: a new principal class in ttx's grant model where `ttx shell` under muxd accepts human-origin claims from muxd's socket, with muxd responsible for binding a client connection to a human identity. Propose the interface; this is the one place muxd and ttx interlock rather than layer.
- **Scrollback as cache.** Days-long scrollback does not need to be resident: keep a warm tail in libghostty and fetch cold history by replaying the ttx recording into a fresh terminal on demand. Decide the warm-tail size and the replay API; this may change the memory budget table.

- **Phase order: front door or session server?** Two valid orderings. *Front door to ttx*: browser client first, observed (read-only) panes over ttxd's byte stream and replay-from-recording early, per-client focus and addressed input through ttx as the first end-to-end milestone; native TTY client, layouts and status UI deferred by months. *Session server*: build the mux and its two clients, integrate ttx as you go. The other thread's assessment is that the value concentrates in the first ordering and the appetite in the second; the phase list below follows the second and should be re-sequenced if the first is chosen. Decide before phase 1.
- **Contribution rendering.** ttx's submission records carry per-principal byte ranges on the pending line. The clients could colour the pending line by principal (human vs agent contributions) and show the active context per pane. Cheap once the records exist; decide whether it is v1.

## Non-goals for v1

- Floating panes (design the pane tree so a float layer can be added; do not build it).
- Reboot survival / session serialization beyond layouts.
- A native GUI (windowed) client. The TTY client is in scope; a GPU-rendered window is not.
- Multi-host / clustering.
- Hardening against hostile local users.
- Auth (identity is asserted by the front).
- Transport awareness of any kind. muxd never recognises ssh, mosh, docker, kubectl, nc, or serial consoles; anything that needs to know about them lives in a rules engine or launcher outside muxd and ttx.

## Phases

**Phase 0 — spike (prove the risky parts before designing everything else)**
- Build libghostty-vt from a pinned Ghostty commit inside `cargo build` (build.rs invoking Zig, or a prebuilt static lib with a checked-in hash). Both Linux x86_64 and aarch64.
- One pane, one PTY, one WebSocket viewer in a browser rendering from a diff stream. Type, see output, resize, scrollback.
- Measure: RSS per idle pane at 10k lines scrollback, at 0 viewers and 1 viewer. Report the numbers. Everything downstream depends on these being good.

**Phase 1 — headless daemon core**
- Session/tab/pane model, IDs, stable across the process lifetime.
- Pane backend trait; local PTY backend.
- Addressed input; per-client attach with per-client focus.
- Orchestration API (create session, spawn, split, kill, send text, get text, resize, list, assert context) over the Unix socket and over HTTP/WebSocket, with `opens: context` on spawn and send. CLI binary wrapping it with JSON output.
- Event bus per requirement 18: consume and republish ttx's derived records and observed-signal facts with pane IDs; muxd's own attach/focus/resize/layout events; no byte-derived events of muxd's own.
- Benchmarks: 300 idle sessions; 300 sessions with 30 viewers; one pane at full throughput with 10 viewers. Publish a table in the repo.

**Phase 2 — clients and multi-user**
- Native TTY client: attach/detach, tabs, pane tree, per-client cursor, other clients' cursors, damage-tracked rendering with synchronized output, host capability probing (kitty keyboard, graphics, true color), correct wide-char and grapheme handling at pane borders. Must be usable as a daily driver from WezTerm at the end of this phase.
- Browser client: tabs, pane tree, per-client cursor, other clients' cursors shown, keyboard and mouse protocols encoded correctly (kitty keyboard, all mouse modes), clipboard via OSC 52 and browser clipboard, hyperlinks, images if the renderer supports them.
- Observed (read-only) panes over ttxd's byte stream for ptys muxd did not spawn; replay of a ttx recording into a fresh pane as cold scrollback.
- Active context shown per pane; human assert/correct posts a superseding context.
- Permissions hook wired to attach and to every mutating operation.
- Session picker and creation from KDL layouts with parameters.

**Phase 3 — extensibility and ttxd**
- Lua scripting surface and TOML/KDL config loading with hot reload.
- WASM plugin host; one example plugin (status line or output pattern watcher).
- ttxd pane backend.
- In-pane remote control channel.

**Phase 4 — hardening and polish**
- Pane sync (type to many), scrollback search, saved layouts, stacked panes if cheap.
- Fuzz the protocol decoder and the VT input path (the libghostty side is already fuzzed upstream; ours is not).
- Soak: 300 sessions for 72 hours; memory must be flat.

## Quality bar

- Every phase ends with: `cargo test` green, `cargo clippy -D warnings` clean, benchmarks re-run and numbers updated, a short `DESIGN.md` delta describing what changed and why.
- No `unsafe` outside the FFI boundary crate. The FFI crate has a safe wrapper with documented invariants.
- Protocol is versioned from the first commit. Breaking changes bump the version and keep one prior version decodable.
- Logging via `tracing`; metrics via a `/metrics`-style endpoint (session count, pane count, bytes in/out, RSS, per-thread emulation time). These are for capacity planning at hundreds of sessions and are not optional.
- Prefer boring, well-maintained crates. Justify any dependency with fewer than ~1k downloads/day or no release in the last year.

## Before you start

Ask me about anything marked OPEN that blocks phase 0 or 1, plus:
- Target host specs (cores, RAM) so the budget math is real.
- Which browsers matter for v1.
- Whether ttx's queue/grant socket protocol and derived-record stream are documented, or you should read the source — muxd is their first external consumer, and `ttx-handoff/TTX-HANDOFF.md` describes the model they are expected to follow.
- Whether there is an existing identity/auth front I should design the permission hook against.

Then produce the design doc: architecture, threading, data model, protocol sketch, memory budget, phase 0 plan. Keep it under ~3000 words; put detail in appendices. I will review before you write code.
