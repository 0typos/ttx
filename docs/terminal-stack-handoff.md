# Handoff to the ttx/ttxd thread: additive design input from the terminal-stack thread

Historical design input. See [implementation status](../IMPLEMENTATION.md)
for the current ttx baseline and deferred integration.

You are the engineer working on ttx/ttxd. This document comes from a parallel thread that started on multiplexers and ended up specifying (a) a companion daemon, `muxd`, that will be ttx's first external consumer, and (b) a refinement of ttx's own submission/command/attribution model. Nothing here overrides `DISCOVERY.md` or the approved design of 2026-09-09. Treat it as proposals to reconcile, each marked with what it assumes about your current design and what to check. Where a proposal conflicts with a decision you have already made and validated, your decision stands; say so and record why.

Read this first, then the resources in the order listed at the end.

## What the other thread already assumes about ttx

Stated by Michael in that thread; correct anything that has since changed:

- Always-on, host-wide terminal memory. Ranked goals: (1) cross-terminal search, (2, tied) attributable agent activity and never typing over a human, (3) faithful asciinema-compatible replay, (4) host audit, distant last.
- `ttxd`: single root daemon, eBPF, observes every PTY and process: fork/exec/exit, session and controlling-tty relationships, foreground handoffs, which execution wrote which bytes to which tty, termios changes. No shell cooperation required.
- `ttx shell`: transparent PTY proxy giving lossless owned recordings plus the control plane: agents submit through a queue, are typed only when the line is clear, under per-terminal `rwx` grants with attenuation and keyboard-side attestation of human authority.
- Evidence-first data model: raw bytes and kernel events are primary; commands are derived, recomputable, with provenance and confidence, using OSC 133 when present and Enter-after-quiet otherwise. This is DW-1.
- Human control: pause, resume, untrack, private and ignored commands, honoured only from keyboard-side input on an owned terminal. Echo-off input is never stored. Capture-health problems reach a human immediately.
- Deferred: fleet-wide shipping and cross-host correlation.
- Status: phase 0; spikes E1, E2, E3, E8, E9 done; validating foreground-handoff detection and nested-pty census.

## The companion system, in one paragraph

`muxd` is a single-process, multi-tenant terminal session daemon replacing `ttyd + zellij server + proxy pty + bash` per session with one daemon hosting hundreds of sessions, serving a browser client and a native TTY client from grid diffs (libghostty-vt per pane), with per-client focus, an orchestration API, an event bus, and permissions. It links the `ttx` crate in-process as its default pane backend and consumes ttx's derived-record stream. It never writes to a pty master itself, never records, never derives commands, and never holds write-authorization logic: all of that is ttx's. Its spec is `muxd-handoff-prompt.md`. The interlocks with ttx are listed under "What ttx must account for."

## Proposals, in priority order

### P1. Four records, kept separate: write, injection, submission, command

| Record | What | Who observes | Certainty |
|---|---|---|---|
| write | one `write()` to a pty master: tty, writer pid, bytes, time | ttxd | fact |
| injection | bytes admitted by the ttx queue: principal, seq, grant decision, time | ttx shell | fact |
| submission | a boundary on the *input* stream meaning "the shell will now act on what came before"; ordered **contributions**, each `(principal, byte range, time)` | derived | scored |
| command | text, execution, output range, exit; linked to submissions many-to-many | derived | scored |

Check against DW-1: this keeps your "commands are derived" decision and adds a submission layer under it so per-send attribution exists even when command derivation is uncertain. Submissions and commands are many-to-many on purpose (heredoc: many submissions, one command; `a; b`: one submission, several commands). Command *text* comes from echo between `133;B` and `133;C` or exec argv — never reconstructed from typed bytes, which contain editing keys and history recall.

### P2. The submission rule, stated as kernel facts only

A CR on a tty's input path is a submission iff **the tty's foreground pgrp equals the shell's own pgrp**. If a child owns the foreground, the CR is input to that program: record as a write, never as a boundary. Refinements: inside a bracketed paste (`CSI 200~ … 201~` on the input path) CRs are payload — one submission; a PS2 continuation (shell stays fg, no exec, prompts again) *reopens* the last submission rather than opening a new one. `ECHO` clear on the slave: drop the bytes, record that a sensitive send occurred with principal and length.

Check: this depends on exactly the `TIOCSPGRP` tracking E-spikes are validating. Add a spike for the continuation case if not present — it is where "fg == shell" alone gives the wrong answer and OSC 133 or prompt-shape has to break the tie. Add a light output-side scanner for two things only (OSC 133 and `?1049`); not a VT parser.

### P3. Principal IDs at the gates; entity mapping upstream

Record a **principal ID** (opaque, minted at source: ULID or `agent:42/sub:7`) at the point where it is a fact: the ttx queue for injections; the exec environment (`TTX_PRINCIPAL`, `TTX_SESSION`) for uncooperative writers observed by ttxd; failing that, "process P under user U." Evidence never stores a Datomic entity id; the knowledge layer maps principal → entity with history. Subagents inside one harness process are indistinguishable at the OS level; the fixes are env tagging per spawn, spawning through the control plane (`ttx exec --principal …`), or harness hooks. Without one of these, record "process P ran these" honestly rather than inferring subagent boundaries from timing.

### P4. Context assertions and a policy vocabulary — ttx stays tool-agnostic

Michael's explicit constraint: ttx/ttxd must not know what ssh, nc, docker, mosh, or any transport is. Instead, one generic record:

```
context {
  scope:      tty | session
  anchor:     command <id> | process <pid> | submission <id> | range [t0, t1) | [t0, open)
  kind:       opaque string          -- "remote", "line-protocol", … not interpreted by ttx
  attrs:      { … }                  -- declared target etc.; forwarded, not read
  policy: {
    boundary.sources:  [ fg-shell | canonical-line | cr | mode-2004 | osc133 | quiet ]  -- ordered allow-list
    boundary.promote:  auto | never
    echo.correlation:  on | off | absent-ok
    sensitive.default: store | drop
    interactive.modes: [ alt-screen | mouse | kbd-protocol ]
    nesting:           allow | deny
    expect:            [ { pattern, fields, meaning: command-end | host | exit } ]
    placement:         { executed-on, sent-to }   -- opaque entity refs, forwarded
  }
  provenance: { by, at, method: rule | launcher | human | agent }
  supersedes: <context id> | null
}
```

Derivation becomes `f(evidence, active policy per instant)`. Contexts are append-only; a correction is a new context with `supersedes`; affected ranges are marked dirty and re-derived; derived records list the context ids that shaped them. Precedence: human > launcher/agent > rule, then most recent. Anchoring to a *command* means the range is that command's foreground tenure and closes itself when the kernel hands the tty back — no timestamps to get right.

Asserters live outside ttx: a rules engine subscribing to command-open events (argv) and to ttx's observed-signal facts; the launcher/agent at send time (`send(bytes, opens: context)`); a human after the fact. For this to work, **ttx must publish its observed signals as facts**: mode-2004 transitions, OSC 133/7/title occurrences, alt-screen transitions, echo-absence windows, `expect` matches, command open/close with argv.

Default policy with no context asserted is kernel mode. A foreign session with no context is then recorded as one long command with input-to-child writes — correct and low-detail, which is what makes late correction safe.

### P5. Transport policy: deriving far-side commands from the local stream

When a context says the foreground command is a transport and no far-side ttxd exists, every sent CR is a submission *candidate* (fact: principal, ordinal, payload hash), promoted by the returning stream. The near-universal promoter is bracketed-paste mode from readline: `CSI ?2004h` = far shell reading, `?2004l` = it accepted the line and is about to execute; bash ≥ 5.1, zsh and fish emit it by default and it crosses transports untouched. OSC 133 upgrades confidence; alt-screen/mouse/keyboard modes mark program input; **echo correlation** (sent bytes not echoed back within RTT → far `ECHO` off → sensitive) replaces the termios signal you cannot see. `?2004h` still on after the CR = continuation. Nested hops are just nested contexts.

Floor case — `/bin/sh` over `nc`, no far tty: the local line discipline is canonical (nc does not go raw), so the kernel delivers a complete line per Enter: the submission boundary is a local kernel fact and the command text is verbatim. Echo never returns, so `echo.correlation: absent-ok` must be set by the context or everything is marked sensitive. Instrumentation (a sentinel appended to each line yielding exit and hostname) is done by the *sender* through the queue, with `policy.expect` telling ttx what marker to match — ttx never composes shell text.

### P6. Ordinals and hashes for later stitching

Number submissions per session and hash payloads on the local side; a far-side ttxd (if any) records the same independently. The join is `(session, ordinal, hash)`; an unmatched ordinal is a gap, not a misalignment. Fixed rule: **local is authoritative for who sent; far side is authoritative for what ran.** Session and principal identity cross a hop inside the transport (e.g. env forwarding) configured by the launcher or rules — never by ttx, and never as an in-band marker on the input path (it would reach the far shell as keystrokes). This keeps fleet correlation deferred while making it a join rather than a redesign.

### P7. Storage placement

Bytes are stored once, where witnessed (the local session), with `principal`, `ordinal`, `hash` as facts and the active context as derived. Placement (`:executed-on`, `:sent-to`) is an assertion made upstream from the context with its confidence; host and service entities are created by declared name and merged later in Datomic. Recordings never carry entity ids.

### P8. Confidence vocabulary as part of the record

`osc133` > `fg-shell+CR` > `2004-cycle` > `paste-bracket` > `exec-argv` (execution without submission) > `quiet-after-CR`; plus `echo-corr` as a rule, not a boundary. Method and confidence are fields on every derived record so consumers can filter and reprocessing can rewrite.

## What ttx must account for because of muxd

1. **muxd is the first external consumer of the queue and grant API.** Expose them over a socket with a stable, versioned protocol before muxd's phase 1. muxd forwards every write with a principal and expects an admission decision and an injection record id back.
2. **Human attestation is a new principal class.** Under muxd the keyboard is a browser or a TTY client; muxd must be able to assert "this write came from a human bound to identity H" and ttx must decide whether to trust that attester for keyboard-side-only controls (pause, private, untrack, precedence). Propose the interface and a DW entry; this is the one place the systems interlock.
3. **Derived-record stream.** muxd republishes ttx's submission/command events on its bus with pane IDs; it must never derive its own. Define the subscription API and event shapes.
4. **`ttx` as a crate.** muxd links `ttx shell` semantics in-process as its default pane backend; standalone `ttxd`/`ttx shell` keep working unchanged. Propose the crate boundary (PTY ownership, queue, grants, recording core) and what stays in the binaries.
5. **Replay as cold scrollback.** muxd wants to replay a ttx recording into a fresh libghostty terminal to reconstruct history it did not witness. Recording format needs resize markers and a seekable index; asciinema-compatible already implies most of this.
6. **Observed PTYs as read-only panes.** muxd will offer a viewer for any pty ttxd observes; it needs ttxd's byte stream per tty and the leaf/transit classification from the census (E9).
7. **ttxd should be optional to the product.** Everything must work with `ttx shell` alone; ttxd enriches with attribution and unowned terminals. Run it with the minimal capability set (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` for `/proc` env reads) rather than root if feasible.
8. **One VT parser on the host.** libghostty-vt lives in muxd. ttx keeps a byte matcher for OSC 133, OSC 7, titles, `?1049`, `?2004`, paste brackets — not a grid.

## Questions the other thread could not answer

- Does ttxd today parse anything on the output path, or is it purely bytes and kernel events? (Decides whether P4's signal publishing is new work or an exposure of existing state.)
- Is `ttx shell` one process per PTY today, or already a daemon? (Affects the crate boundary and the 300-session memory math.)
- Is the queue/grant socket protocol something you consider stable, or would muxd's arrival justify redoing it?
- How does E9's census classify a pty as leaf vs transit, and does it survive a hop where the far side has no ttxd?
- Is there an existing notion of "session" in ttx that `TTX_SESSION` should reuse, or is it new?
- Does the recording format already carry resize markers and an index suitable for seek-and-replay?

## Resources in this package, in reading order

1. `terminal-stack/index.html` — the learning site; chapter 15 ("Submissions: how and when") is the model above, drawn. Chapters 11–14 give the muxd/ttx/ttxd relationship. Diagrams are interactive: `P` steps guided views, `T` toggles theme.
2. `diagrams/*.json` — Archify sources for every diagram, editable with the Archify skill (`archify deliver <type> in.json out.html`). Most relevant to ttx:
   - `cr-decision.workflow` — the default kernel policy on a CR
   - `boundary.lifecycle` — the submission state machine, paste and continuation
   - `submission.sequence` — one line, two principals, gate → pty → shell → ttxd → records
   - `records.dataflow` — write / injection / submission / command / principal
   - `context.dataflow` — assertions, precedence, the observed-signal loop
   - `transport-mode.workflow` — far-side derivation under a transport policy
   - `placement.dataflow` — where bytes live, how placement is asserted
   - `remote.architecture`, `remote.sequence` — the ttxd-on-both-sides case and the ordinal/hash join
   - `agent-input.sequence`, `muxd.architecture`, `evidence.dataflow`, `command.lifecycle` — the muxd side
3. `muxd-handoff-prompt.md` — the muxd spec. Requirements 6, 9, 14 and the OPEN items "Human attestation" and "Scrollback as cache" are the ones that touch ttx.

## How to respond

Produce a reconciliation: for each of P1–P8 and items 1–8, one of *already covered* (cite where), *accept*, *accept with change* (say what), or *reject* (say why, with the validated evidence). Then list the DW entries and spikes you would add. Keep it under two pages; put detail in appendices.
