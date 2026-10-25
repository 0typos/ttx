# ttx / ttxd living requirements model

Status: model and implementation proposal approved by the user 2026-09-09. Repository in the 0typos namespace; aya for BPF; Ghostty terminal core for rendered text. Phase 0 spikes may begin.
Last updated: 2026-09-09 at approval. Corrections applied; items needing the user's decision are listed under 'Critique items awaiting decision'.

Provenance tags:

- `[REQ]` stated by the user as a firm requirement
- `[DEC]` decision made together, with rationale
- `[PROV]` provisional decision the user accepted without full confidence; listed in Divergence watch
- `[INF]` inferred by the assistant from the user's answers, awaiting challenge
- `[EXP]` still being explored
- `[OPT]` an implementation option, not a requirement
- `[DEF]` deferred, planned
- `[NG]` explicit non-goal

## Divergence watch

Points where the user has said "this makes sense but I am not fully confident." Revisit each before it becomes load-bearing.

- DW-1 test scheduled: MVP-0 dogfooding (decision 21) is the checkpoint.
- DW-1 `[PROV]` Commands are derived, recomputable records materialised from an evidence log and an assertion log, rather than primary objects created and edited at capture time. Accepted 2026-09-08. Risk: the model may feel indirect in practice, or the recompute machinery may be more than the first trials need. Test: when the first search UI exists, check whether correcting a boundary feels natural and whether the rebuild path was actually exercised.
- DW-2 `[PROV]` A submission layer sits under commands (decision 25, from the terminal-stack handoff): a submission is a derived, scored boundary on the input stream carrying ordered per-principal contributions, and submissions relate to commands many-to-many. Accepted 2026-09-13. Risk: the extra layer may be ceremony the first trials do not need, and the fg-pgrp submission rule has known gaps (PS2 continuation, and fish skipping the handoff for fast jobs, both found in E8). Test: during MVP-0, check whether per-send attribution is ever consulted separately from the command it rolls up into, and whether the continuation case actually arises. Folds into DW-1's checkpoint.

## Critique items awaiting decision

From the adversarial review of DELIVERABLES.md draft 1. All resolved 2026-09-09; kept for the record.

- C-3 Resolved 2026-09-08 by the grant model and keyboard-side attestation (decision 19). Residual: input arriving via `tmux send-keys`, `kitty @ send-text`, or `xdotool` is keyboard side and indistinguishable from the human; mitigated by making `ttx shell` tmux's default command and documented as a limitation. The record never labels input "human", only "keyboard side" or a grant principal.
- C-4 Resolved 2026-09-08: privacy controls (private, untrack, pause) are honoured only from keyboard-side input on an owned terminal, or from the owner uid with no submission pending on that terminal. A submitted privacy control is refused with a reason and the refusal is recorded. The same-uid path remains C-3.
- C-6 Resolved 2026-09-08: `ttx private` starts an untracked subshell on the same TTY (see decision 8). Hold window removed. `ttx ignore` deferred pending the user's confirmation.
- C-12 Resolved 2026-09-09: retention evicts oldest segments; deletion is per segment or per recording, tombstoned; no edits inside a committed segment. Segment rotation length is a tuning knob for the experiments.
- C-13 Resolved 2026-09-08: see decision 18.
- C-14 Resolved 2026-09-09: a bit set per grant, not per group; `r` split into history and live observation. Live split is Essential unless it proves difficult in the first design, in which case it may be deferred with the user's agreement.
- C-15 Resolved 2026-09-09: MVP-0 phase accepted (decision 21).
- C-store Resolved 2026-09-09: single root daemon (decision 22).

## Confirmed goals

Ranked by the user:

1. Search across all terminal history, especially "find the command whose output contained this error" without knowing which terminal, day, or host. `[REQ]`
1. Attributable agent activity: know afterwards exactly what an agent did, and never have it type over a human. `[REQ]` (tied with 1)
2. Faithful replay of what happened in a terminal, including full-screen programs. `[REQ]` close second
3. Audit of a host. `[REQ]` distant last

Product category `[INF]`: observability and agent coordination helper. Not a security product.

## User problems and jobs to be done

- Recover an error or output seen long ago with no memory of where it came from.
- Understand what an agent or automation actually did in a terminal, including descendant processes.
- Replay a terminal to show or re-examine what happened.
- Later: do the above across a fleet with central shipping. `[DEF]`

## Firm requirements

- eBPF is a core component observing shell creation and termination, fork, exec, exit, shell-to-descendant relationships, TTY input and output where appropriate, and process identity and timing. `[REQ]`
- All shells on the host are tracked by default with no wrapper required. `[REQ]`
- Asciinema-compatible playback, proven by acceptance tests against an existing player or format implementation. `[REQ]`
- Interactive and full-screen programs cannot defeat capture, and capture must not alter terminal behaviour, break programs, change signal handling, or require commands to be rewritten. `[REQ]`
- Historical commands and output are queryable across all recording and session boundaries. `[REQ]`
- The baseline must work with zero cooperation from any shell, local, nested, or remote. `[REQ]` (round 2)
- A human can pause and resume recording of a tracked session, untrack a session entirely, and run individual commands as private or ignored. `[REQ]` (round 2)
- Capture-health problems (gap, spool growth, disk full, eBPF load failure) reach a human immediately through a notification path. `[REQ]` (round 2)

## Actors and trust relationships

- Local human at the keyboard: ultimate source of control on their own terminal. `[REQ]`
- Local root: trusted, sees everything. `[REQ]`
- Other local users: must not see each other's terminals; ownership by uid. `[INF]` important once fleet arrives
- AI agent: authenticated principal; may inject into a human's terminal when the line is clear, or own a terminal of its own. `[DEC]`
- Remote human, script, API client: authenticated principals subject to the terminal permission model. `[DEC]`

Terminal permission model `[DEC]`: Unix-style `rwx` per terminal, with owner, admitted group, and others; root bypasses.

Grants and attestation `[DEC]` (decision 19):

- Every socket client presents a grant: principal, terminal scope, bits held, expiry, issuer chain. The daemon checks revocation on every request. Uid alone confers nothing except eligibility to be issued a grant. Actions are attributed to the grant's principal, never the uid, so two agents under one uid are two actors.
- Grants are attenuable: a holder may issue a narrower, shorter grant to a sub-agent, recorded in the issuer chain.
- The human's authority is attested by the proxy, not carried as a token: a privileged `ttx` command (untrack, pause, admit, delete, issue grant) is honoured when the invoking execution is in the foreground of an owned terminal whose most recent input was keyboard side. Agents in their own terminals and background agents fail this test and must hold a grant.
- Theft of a bearer grant by a same-uid process yields only that grant's scope and expiry, attributed to the victim principal and revocable.
- Representation: semantics fixed now; an opaque token table suffices while the daemon is the sole verifier. Signed tokens are the expected form once there is more than one verifier (fleet) or offline checking. `[OPT]`
- Residual: kernel.yama.ptrace_scope is 0 on this host (verified 2026-09-08), so a same-uid process can attach to the proxy and forge keyboard-side attestation. The proxy should set itself non-dumpable (PR_SET_DUMPABLE 0), which blocks same-uid ptrace regardless of Yama, and the deployment guide should recommend scope 1. Not an enforcement boundary against a determined same-uid process.

- `r`: replay, search, and read derived commands for the recording (history). Live observation of bytes as they arrive is a separate bit, spelling to be chosen, because it exposes what the human has not yet decided to pause or delete. Default admitted-agent grant is history plus submit; live and raw input are deliberate grants. `[DEC]` Live split may be deferred only if it proves difficult in the first design.
- `w`: send raw input as this actor (keystrokes, control characters, escape sequences). The dangerous bit; granted deliberately.
- `x`: submit commands through the queue. On an agent-owned terminal the proxy executes the submission directly as a child on the PTY with exact argv, cwd, and environment, giving an exact execution link. On a human's terminal the submission is typed only when the line is clear, and is refused with a recorded reason when the foreground is a relay or a non-shell, so nothing is typed blind. Shell constructs must be explicit (`sh -c "..."`). `x` without `w` is the normal agent grant. `[DEC]`
- Bits are held per grant, so two agents admitted to one terminal can differ. `[DEC]`
- Defaults `[INF]`: human-started terminal is owner `rwx` plus live, admitted actors `r-x` (history, submit), others `---`. Agent-owned terminal is owned by the human principal the agent acts for (`rwx`), agent admitted with `rwx`, others `---`. Every terminal on the host has a human owner.
- Session controls outside the bits (untrack, pause, resume, admit, preempt) are owner and root only.
- Privacy controls (private, untrack, pause) are honoured only from keyboard-side input on an owned terminal, or from the owner uid with no submission pending on that terminal. Submitted privacy controls are refused with a recorded reason. `[DEC]`
- Locks `[DEC]`: a temporary exclusive hold on `w` and `x` by one admitted actor. Never covers the human keyboard or observation. Named owner, timed expiry with renewal. Human owner and root always preempt; higher trust may preempt lower, recorded as a marker with the loser notified. No global locks in the first version.
- Central fleet collector: network trust boundary, transport authentication. `[DEF]`

## Candidate core entities

| Entity | Identity | Source |
|---|---|---|
| Host | stable host id across reboots | configured |
| Actor | local uid, agent principal, or remote principal, host-scoped. Humanness is an attribute of the actor, not of terminal ownership. | observed or authenticated |
| Process execution | host, boot id, pid, start time | observed (eBPF) |
| Session | root execution plus its TTY; the kernel session | observed |
| Terminal | host, boot id, kernel-opaque tty identity (devpts superblock plus index, or tty struct address plus boot). Device number alone collides across devpts mounts, so a container's `/dev/pts/0` and the host's share a number. | observed |
| Recording | one terminal's byte stream over its life, with capability class (owned or observed) and gap, pause, and excluded segments | captured |
| Output chunk | bytes, writer execution, file descriptor, terminal, time | observed |
| Input event | source actor, time, bytes or byte count only | observed on owned terminals |
| Boundary | demarcation point with source and confidence | observed, inferred, or asserted |
| Command | derived: boundary pair, text, associated executions, attributed output with provenance, confidence | derived `[PROV]` DW-1 |
| Submission | external request: submitter, execution mode, approval state, outcome, linked command | control layer |
| Assertion | append-only statement by an actor about other entities | asserted |
| Marker | pause, resume, untrack, private interval, gap, system notice | system |
| Relay | terminal A relays terminal B via execution X. Derived by three rules in order (E9): (1) the process holding B's master has A as its controlling terminal (script, sudo, the ttx proxy); (2) the foreground process on A holds a unix socket whose peer is the holder of B's master or a process in the holder's tree (tmux, zellij, podman via conmon); (3) an explicit, configurable list keyed on the foreground command name on A (ssh to localhost, anything else with a network hop between client and holder), which is a weak relay: marked, never used to suppress observation. | observed (master fd holder); rule 2 observed via socket peers; rule 3 asserted by configuration |

"Shell" is a role a process plays (owns a controlling TTY and performs foreground handoffs, or was started as the shell of a proxied terminal), not an entity. `[DEC]`

Terminal ownership: owner is the uid of the slave node at creation. Terminals created by systemd services, cron, CI runners, or `expect` have no human; their owner is whatever uid created them, usually root. `[DEC]` (corrected from "every terminal has a human owner")

Nested PTYs: every `ttx shell` produces an outer observed terminal (writer is the proxy), an inner observed terminal (writers are the real processes), and the proxy's owned recording of the inner terminal. The relay relation links them; eBPF observation of a terminal whose master is held by a ttx proxy is suppressed or marked relayed; the query default is innermost only; command derivation never runs on a relay's composite outer stream. `[DEC]`

There is no central object. Recording belongs to terminal; session belongs to process tree; commands relate to both, joined by terminal and time. `[DEC]`

## Directly observed relationships

- Process parent, session, controlling TTY, exec argv and cwd, exit status, timing.
- Which execution wrote which bytes to which descriptor on which terminal.
- Foreground process-group handoffs on local terminals.
- Termios changes, including echo off, and window resizes.
- A process leaving its session (setsid, daemonise, tmux server) and where it went.
- Input source on owned terminals: keyboard side versus authenticated actor. "Keyboard side" is not proof of a human; `tmux send-keys`, `kitty @ send-text`, and `xdotool` arrive there too.
- Input timing on observed terminals: eBPF sees master-side writes into the slave. Only Enter timestamps and byte counts are stored, never the bytes. The counts are withheld while the slave is in canonical mode with echo off, the password-prompt idiom. The gate is not ECHO alone (corrected 2026-09-18 while building step 2): fish, zsh, and readline all run with ECHO off and echo by hand, so an ECHO-only gate would withhold exactly the prompts the heuristic exists for; they also clear ICANON, which a password read through the line discipline does not. A withheld read is one marker frame, not one per keystroke. Residual exposure, accepted for now: a raw-mode no-echo prompt (systemd-ask-password, pinentry-curses) is indistinguishable from a line editor, so its key count and timing are recorded; master-side bytes still pass through the root-only BPF ring before the daemon discards them; segments written before 2026-09-18 hold input bytes in the retired field and should be deleted. This is what makes the Enter-after-quiet heuristic available on terminals not started via ttx.
- Which process holds a terminal's master (relay relation).
- Shell integration markers, where a shell emits them, attributed to the emitting process by writer pid. Ingested when present, never required. `[DEC]`
  - Verified 2026-09-08 on this host: fish 4.6.0 emits OSC 133 natively with no config: `A` prompt start, `B` prompt end, `C;cmdline_url=<url-encoded command line>` at command start, `D;<exit status>` at command end. User config adds OSC 7 directory reports; kitty's fish integration adds more. Ghostty not installed on this host, its integration unverified.
  - Harness finding: fish 4 sends terminal capability queries (DA, XTVERSION, OSC 11, XTGETTCAP) at startup and waits for replies before drawing a prompt. The transparent proxy passes replies through naturally; any headless acceptance harness must answer them.

## Inferred relationships

- Command boundary from Enter-after-quiet on the input stream, with approximate text from the rendered screen line at that moment. Weak confidence. Only signal available for remote and nested unmanaged shells. Enter is treated as a boundary when the local foreground is a shell or a known relay (ssh, tmux client, container exec, and similar), and not when it is any other program such as vim or a REPL; the relay list is explicit and configurable.
- Output attributed to a command by foreground interval.
- Cross-host ordering (unknown clock skew). `[DEF]`
- Link between a local ssh execution and a remote session, by peer address, port, and time. `[DEF]`

## Ambiguous or unknowable relationships

- Which command a background job's output "belongs to" from the user's point of view. Both relations are stored; the query layer applies a visible, overridable default policy.
- Whether an Enter keystroke inside a remote raw-mode program is a boundary. Confidence is lowered from byte-stream clues only.
- Content of input typed with echo off (deliberately not stored).
- Anything inside a remote host without a coordinating ttxd.

## Functional requirements

- Discover every session and terminal on the host at daemon start and live thereafter.
- Proxy path: `ttx shell`, `ttx exec -- cmd`, transparent PTY proxy that forwards bytes, resizes, and signals; records both directions losslessly with input source attribution.
- Observed path: eBPF capture of every PTY's output with writer attribution, loss accounted by gap events with byte counts.
- `ttx attach` on an observed terminal is observe-only and can never gain `w` or `x`; the CLI says so rather than failing silently.
- Session controls: untrack, re-track, pause, resume, each leaving a marker. Policy inherits to all descendants unless a node is explicitly granted its own state.
- `ttx private`: starts a subshell on the current TTY that the ttx machinery does not track. The daemon flags the subshell's process subtree as excluded in the BPF maps, so no process facts or TTY writes leave the kernel, and pauses the terminal's recording for the subshell's lifetime; on an owned terminal the proxy keeps forwarding bytes but records and spools nothing. Exit resumes recording and closes an opaque "private interval" marker. Fails closed: if exclusion cannot be confirmed, no shell is started. `[DEC]`
- `ttx ignore -- cmd` (command record kept, output bytes not stored): deferred pending user confirmation; see Deferred ideas.
- Output kinds: TTY output captured as bytes with descriptor number; non-TTY output (pipe, file, socket) recorded as fact only: process, descriptor, destination kind, byte count, file path for files, reading process for pipes. No pipe bytes in the first version. `[DEC]`
- Search: command text, output text, stderr, exit status, executable, argv, cwd, actor, session, terminal, host, pid, ancestry, time range, duration, interactive flag, tags, regex, full text, success or failure.
- Playback and export to asciicast.
- Control layer on owned terminals: submit, queue, review, remove, notify, locks. Two execution modes: inject into a human's terminal only when the line is clear; agent-owned tracked terminal.
- Human and agent assertions to correct boundaries, merge or split commands, tag and annotate.
- Notification path for capture-health events.

## Nonfunctional requirements

- Observed-terminal drop rate under burst load: target zero, measured, with privileged drain thread and large pinned ring buffer.
- Daemon restart within seconds loses nothing on observed terminals (pinned maps).
- Owned terminals lose nothing across any daemon outage while the proxy's spool is writable; on a slow or full disk the proxy never blocks the keyboard and records a storage gap instead.
- Globally unique identities; dual monotonic and wall-clock timestamps with boot id.
- Append-only local log shippable by cursor; index rebuildable from logs.
- Derivation rebuild path exists from the first version.

## Security and privacy requirements

- Bytes never stored for untracked sessions, paused intervals, private commands, or echo-off input.
- Private subshell: no argv, bytes, or descendant details for anything under it; only an opaque interval marker remains. Nothing sensitive is ever typed on a recorded line.
- Store is root-owned and laid out per uid; users and agents reach their history only through the daemon socket with a grant or keyboard-side attestation; root reads all; users can discover that root can. `[DEC]`
- Raw capture is immutable from the moment of write. No hold window.
- At-rest protection: file permissions in the first version. `[EXP]` encryption later
- No tamper resistance against local root. `[NG]`

## Failure-mode expectations

| Failure | Keyboard experience | Record |
|---|---|---|
| Daemon crash, observed terminal | none | pinned ring buffer holds events; long outage yields gap event with byte count |
| Daemon crash, owned terminal | none; shell continues | proxy spools locally, daemon ingests on return; complete |
| Disk full | none; terminal keeps running | "storage unavailable T1 to T2" gap; resume when space returns; eviction only as configured retention |
| Index or event backend failure | none | raw capture continues; index and shippers catch up from cursor |
| eBPF fails to load | none | owned terminals still recorded; observed terminals not; loud notification |
| Any of the above | notification sent to human immediately | system notice marker attributed to ttx, never as shell output |

## Storage and query model (conceptual)

Decided in round 3, card 1. `[DEC]`

- Evidence log: append-only, framed, per-terminal segment files rotated by time or size. One writer per file. The proxy writes its own segment in the same framing; the daemon adopts it. Immutable once committed. Retention and per-recording deletion are file-level operations.
- Assertion log: append-only, per host.
- Raw bytes are authoritative and stay inline in segments. Each output event carries a hash of its raw bytes, kept as the future content-address key rather than for integrity, which the threat model does not need. Asciicast is an export from the evidence log, lossless for what asciicast can express, proven by round-trip tests.
- Rendered text is the search surface. At ingest, output is rendered through a headless terminal emulator into the text a human would have seen, with redraws collapsed. That text is chunked and content-hashed and written to a third append-only log at ingest, alongside boundary evidence, so that raw expiry removes replay only and the index remains rebuildable after eviction. Full-text search, exact-output lookup, and the identical-output fact operate on rendered-text chunk hashes.
- Derived tables and full-text indexes live in SQLite (or equivalent) and are rebuildable from the two logs at any time.
- Retention is tiered `[DEC]`: raw segments age out by size cap (oldest segments first, across all terminals, so a long-lived window cannot pin the cap) or age cap; rendered text, command records, and process facts are kept much longer or indefinitely. A recording whose raw bytes expired is marked "raw expired": search works, replay is reported unavailable rather than silently absent. "Keep until shipped" is layered on when fleet arrives. `[DEF]`
- Deletion `[DEC]`: the owner may delete a whole recording. Files are removed and the identity is tombstoned in the index so derived records and hashes referencing it resolve to "deleted by owner at T". The owner may also delete any set of a recording's segments, each tombstoned, which removes a bounded time range without rewriting anything. No edits inside a committed segment. `[NG]` Segment rotation length (time or size, whichever first) is tuned in the experiments.
- Content-addressed storage of raw bytes is deferred until dedup rates are measured or fleet shipping arrives; the log record then changes from inline bytes to a hash reference with nothing above storage noticing. `[DEF]`

## Open questions

- Rendering rule for the search text: policy for alternate-screen content (sequence of screens versus committed lines). See E6.
- Confirm the default permission modes for human-started and agent-owned terminals (see Actors).
- From the May design's open questions, still unresolved: search scaling for very large histories; grant signature format, key rotation, and revocation list specification once signing arrives; how expired queued submissions are reauthorised; how exit status is obtained for builtins on unintegrated shells (currently: not available, recorded as unknown).

## Assumptions requiring validation

- Kernel struct field offsets are resolved at load time from the running kernel's BTF and patched into the BPF object's globals (E2 spike), since Rust-built BPF objects have no CO-RE relocations. Every struct read in ttx-bpf goes through this path; a missing member is a startup self-test failure with the hook reported unavailable, not a wrong read.
- Observed TTY output is captured at the terminal driver's write operation (`pty_write` or the master-side flip-buffer insert), not at the write syscall. The syscall sees the requested buffer, not accepted bytes (EAGAIN retries duplicate output), is pre-OPOST (no `\r\n` translation, so replay staircases), misses kernel-generated echo entirely, and misses `writev`, `splice`, and io_uring paths. The driver hook runs in the writer's task context so attribution survives and sees exactly what the emulator reads. Descriptor number is recovered by stashing the fd in a per-task map at the write-family syscall entry and reading it in the driver hook.
- Verified by E3 (2026-09-09): pinned links keep programs attached after the loader exits; a program-maintained drop counter accounts exactly; the versioned event struct drains correctly. Full ring buffers drop newest events, so gap events must carry both the last event time and the drain time.
- Foreground handoff is observed via the `sys_enter_ioctl` tracepoint filtered on `TIOCSPGRP`, which is more portable than a kprobe on the driver function. Builtins and the first command of a fresh shell produce no handoff; bash issues it from both parent and child.
- The rendered-line-at-Enter reconstruction is good enough to be useful as weak command text.
- A per-terminal proxy has no visible compatibility problems beyond `tty` reporting the inner device.
- Setting the proxy non-dumpable blocks same-uid ptrace on this kernel without breaking anything the proxy needs (core dumps for debugging become opt-in).

## Candidate features

Carried over from the May 2026 design at ~/work/unsorted/ttx (a prior attempt under the other identity; compared 2026-09-09). These were absent from, not rejected by, the approved model. None is decided.

- Queryable activity state per terminal (`idle`, `command_running`, `waiting_for_input`, `disconnected`) that agents consult before submitting; a natural companion to the arbiter and the relay-foreground refusal.
- Mutable human-friendly alias per terminal alongside the id.
- `ttx status`: spool usage, daemon connectivity, degraded paths in use (which hooks failed to load).
- Idempotency keys on mutating API calls and a response taxonomy (`accepted`, `queued`, `rejected`, `cancelled`, `already_applied`).
- One correlation id spanning grant, submission, resulting execution, and assertions.
- Durable record of every rejected mutating request, not only privacy-control refusals.
- Portable export bundle (evidence, derived text, asciicast, assertions) with replay fidelity modes and a complete-versus-filtered declaration.
- Subreaper fallback: `ttx shell` as child subreaper so exit statuses survive when eBPF is unavailable.
- Minimum capability set for `ttxd` instead of full root (CAP_BPF, CAP_PERFMON, CAP_SYS_ADMIN for some hooks, CAP_DAC_READ_SEARCH for spool ingest).
- Optional `prev_event_hash` chaining per segment for tamper evidence; not a guarantee under the threat model, cheap to add to the frame format later.

May decisions the approved model deliberately reverses, recorded so they are not re-proposed by accident: optional daemon and unprivileged edge sessions; eBPF limited to exit codes of registered sessions; recording only `ttx shell` terminals; NATS as the command plane; SurrealDB metadata store; content-addressed 16 KiB chunks as the base storage; roles with team scope instead of `rwx`; sessions visible by default to team role holders; indefinite retention until final storage; no deletion ever; redaction as a non-goal; `actor.kind: human` labelling.


- Live streaming of a terminal to an authorised observer.
- Annotations and tags.
- OSC 133 and OSC 7 marker ingestion as enrichment.
- Desktop notification channel.

## Explicit non-goals

- Keystroke injection into terminals the proxy does not own. `[NG]`
- Reconstructing exact command text from raw keystrokes. `[NG]`
- Tamper resistance against local root. `[NG]`
- Listing a remote shell as a shell without a coordinating ttxd on the far side. `[NG]`
- Editing inside a committed segment. `[NG]`
- Treating every `/bin/sh -c` under a build as a tracked shell with its own history. `[NG]`

## Deferred ideas

- Fleet with central shipping; host as the unit; retention "keep until shipped." Core but deferred. `[DEF]`
- Cross-host linking of ssh sessions, inferred by peer and time or observed via a marker carrying remote identifiers. `[DEF]`
- Remote command semantics. `[DEF]`
- Hide-but-keep-capturing session state. `[DEF]`
- Encryption at rest. `[DEF]`
- `ttx ignore -- cmd`: a normal command record (command line, exit status, duration, process facts) with output bytes not stored, marked as ignored noise. Deferred because per-segment retention and rendered-text dedup cover most noise, and a second similar command invites using the leaky form for secrets. `[DEF]` pending user confirmation
- Pipe byte capture between tracked processes, capped head-and-tail by default with per-command opt-in for full capture; never enters the asciicast. `[DEF]`

## Conflicts and tradeoffs

- "Never drop bytes" versus eBPF's inability to apply backpressure: resolved as "never drop without a recorded gap, never drop on owned terminals while the spool is writable."
- "Keyboard never delayed" versus "owned terminals never lose bytes": the proxy never blocks on spool writes, so a full or stalled disk produces a storage gap on owned terminals too.
- Capture-health notices on the terminal versus alternate-screen programs: a notice written mid-vim corrupts the screen until redraw and makes replay diverge from what was seen. Resolved: desktop notification is the default channel; the terminal notice is written only when the foreground is a shell at a prompt.
- "Immutable raw capture" versus "private command must not leave the echoed line on disk": resolved by making private a subshell so the sensitive line is never on a recorded terminal; immutability starts at write.
- "Declare gaps honestly" versus "private leaves no trace": resolved with an opaque interval marker.
- Capture-health notices written to the terminal versus "capture must not alter terminal behaviour": resolved by writing on the outer side of the proxy and recording it as a system message.

## Decisions and rationale

1. Hybrid capture: eBPF observation of every PTY, loss-accounted; lossless proxy for terminals started via ttx; capability recorded per recording. Rationale: coverage without wrappers, and lossless where control happens.
2. Output is a first-class searchable object; attribution to writer process is observed, to command is observed via ancestry or inferred via foreground interval, always labelled; no unqualified ownership in the core; default policy in the query layer. Rationale: background jobs and tmux make interval attribution wrong.
3. Fleet is core but deferred; identities global, host a core entity, storage shippable, event stream is the transport. Rationale: identities cannot be retrofitted.
4. Baseline independent of shell cooperation; integration is optional enrichment. Rationale: remote and nested unmanaged shells.
5. Evidence, inference, and assertion are separate layers; commands derived and materialised. `[PROV]` DW-1.
6. Control in the first version on owned terminals only, with injection-when-line-clear and agent-owned terminals.
7. Session is the kernel session anchored to a TTY; distinct from recording. Shell is a role.
8. Privacy controls with distinct markers: untrack session, pause and resume, and `ttx private` as an untracked subshell enforced by eBPF exclusion plus a scoped pause, failing closed. Revised 2026-09-08 after critique C-6; the earlier per-command `ttx private -- cmd` with a hold window is withdrawn because the command line leaked through exec argv, fish's command-line marker, fish history, and live observers.
9. Per-terminal proxy process with local spool; daemon ingests and indexes; pinned eBPF; stop-with-gap on disk full.
10. Capture-health events notify a human immediately.
11. `rwx` permission model per terminal with owner, admitted group, others; `x` is queued submission distinct from raw input `w`; locks are timed exclusive holds on `w` and `x`, always preemptable by the human owner and root. Rationale: keeps a human as ultimate owner of every terminal and makes the dangerous capability an explicit grant.
12. Storage: append-only per-terminal evidence segments with inline raw bytes as authority, assertion log, rebuildable SQLite-class index; rendered text chunks are content-hashed and are the search surface; content-addressed raw storage deferred. Rationale: keeps the hot path a sequential write, gives exact-output lookup and identical-output facts now, defers the garbage collector until dedup is measured.
13. Retention tiered (raw ages out by oldest segment across all terminals; search text and command records persist) and deletion by owner of whole recordings or individual segments, each tombstoned; revised 2026-09-09 after critique C-12. Rationale: search outranks replay; deletion is the escape hatch that makes always-on capture acceptable.
14. Shell integration in the first version is ingestion of standard markers (OSC 133, OSC 7) where a shell already emits them; no ttx snippet shipped. Rationale: free on the user's fish setup, and withholding the snippet forces the first trials to exercise the no-cooperation path that remote and nested shells depend on.
15. Non-TTY output is facts only in the first version. Rationale: pipes flow at memory speed and would overflow kernel buffers; facts answer "where did the output go" and byte capture can be added with a cap once terminal capture is proven.
16. Derived records carry derivation provenance (rule version, assertion cursor) and command ids are derived from the start boundary evidence only (a running command has no end boundary, and an id that changes when the end arrives breaks every live query). Assertions and submission links target evidence coordinates (terminal, time, input event id), never command ids, so they cannot dangle across rule changes. Unchanged commands keep identity across rebuilds; old generations are reproducible from the logs but not stored. Rationale: citations can explain their changes without paying for versioned history.
17. Privacy controls cannot be invoked through the submission queue; only keyboard-side input or the owner uid with no pending submission may go dark. Rationale: closes the path by which an agent with `x` erases its own record; the same-uid socket path stays a documented limitation.
18. `x` is direct execution on agent-owned terminals and typing-when-clear on a human's terminal, refused when the foreground is a relay or non-shell. Rationale: typing is lossy (keyboard protocol, abbreviations, paste modes, unknowable line state under ssh); direct execution gives an exact execution link, which is the point of an agent-owned terminal.
19. Permissions are enforced through daemon-issued grants (principal, scope, bits, expiry, revocation, attenuation) for socket clients, and through proxy attestation of keyboard-side input for the human's own privileged commands. Rationale: separates identity from authority so same-uid agents are bound by the model when they use the API; bounds bearer-token theft to the stolen grant's scope; leaves only keyboard-side spoofing via multiplexer remote control as a documented residual.
20. Permission bits are held per grant rather than per admitted group, and `r` is split into history and live observation, with history plus submit as the default agent grant. Rationale: two agents on one terminal can need different rights; live bytes are more sensitive than surviving history. Live split is Essential, deferrable only with the user's agreement if it proves difficult.
21. MVP-0 precedes the full MVP: observed capture with pinned buffers and loss accounting, proxy with input-source tags and submit-when-clear arbiter, rendered text with crude CLI search, marker ingestion and Enter-after-quiet boundaries, minimal derived commands with boundary corrections, and `untrack`. Dogfooded for a couple of weeks before privacy controls, export, grants, locks, retention, deletion, and notifications. Rationale: DW-1 gets tested in daily use before storage and permission code hardens around it.
22. Single root daemon owns a root-only store laid out per uid from day one; users and agents reach history only through the socket. Rationale: the grant and attestation model (decision 19) governs everything only if files are not reachable by uid alone; per-uid layout keeps a later split to per-user daemons a file move rather than a migration.
23. Ids are 128-bit time-sortable with a host prefix when printed; MVP transport is Unix socket only; the proxy-versus-daemon boundary is the real split, control is a daemon module, orchestration above it is out of scope. Approved with the model 2026-09-09.
24. Implementation proposal approved with aya for BPF (E2 and E3 are the revisit trigger if fentry, link pinning, or drop accounting fail there), Ghostty's terminal core behind a renderer trait with avt as fallback, and the repository in the 0typos namespace. 2026-09-09.
25. Attribution-model refinements from the terminal-stack thread accepted 2026-09-13 (handoff package P1-P8), as additions under DW-1, not replacements. (a) Four record kinds kept distinct: write (eBPF `pty_write` fact), injection (proxy admits bytes, fact), submission (derived input-stream boundary, scored, ordered per-principal contributions), command (derived, many-to-many with submissions). DW-2. Submission ids are minted from their opening evidence coordinate (the carriage-return input event id), exactly as decision 16 mints command ids from the start boundary, so a context that anchors to a submission (P4) cannot dangle when submissions are re-derived; a sequence number that renumbers on rebuild would reintroduce the dangle decision 16 forbids. (b) The submission rule is a kernel fact: a carriage return on a tty's input path is a submission only when the tty's foreground pgrp equals the shell's own pgrp (E8); otherwise it is input to a foreground child, recorded as a write. Refinements: bracketed paste is one submission, a PS2 continuation reopens the last submission, echo-off drops the bytes and records principal plus length only. (c) Principal IDs are recorded where they are facts (the queue for injections, the exec environment `TTX_PRINCIPAL`/`TTX_SESSION` for observed writers), the evidence log never stores an entity id, and subagents indistinguishable at the OS level are recorded honestly as "process P" rather than inferred from timing. (d) Derivation is `f(evidence, active context)`: contexts are append-only assertions with an opaque `kind`, forwarded `attrs`, a closed policy vocabulary, an anchor (command, process, submission, or range), provenance, and `supersedes`; ttx never interprets `kind` (it does not know what ssh, nc, or docker is), which is the general form of relay rule 3. Default policy with no context is kernel mode. (e) Command text comes from echo between OSC 133 B and C or from exec argv, never reconstructed from typed bytes. (f) Every derived record carries method and an ordered confidence vocabulary (`osc133` > `fg-shell+CR` > `2004-cycle` > `paste-bracket` > `exec-argv` > `quiet-after-CR`, with `echo-corr` as a rule not a boundary). Transport far-side derivation (bracketed-paste promotion, echo correlation) and ordinal/hash stitching are the deferred-fleet story (P5, P6) and stay deferred; they become a join, not a redesign. For this, ttx must publish its observed signals as facts (mode-2004, OSC 133/7/title, alt-screen transitions, echo-absence windows, `expect` matches, command open/close with argv), which the ingest layer largely already computes.
26. muxd (multi-tenant terminal session daemon from the handoff) is recorded as a planned external consumer, deferred, not built now; ttx designs its interlocks so muxd is a later join rather than a redesign, the same posture as the deferred fleet. Interlocks owed: a versioned queue/grant socket protocol (built once, at step 6, with muxd as its first consumer in mind); a human-attestation principal class where `ttx shell` under muxd trusts a human-origin claim carried by a daemon-issued, muxd-held grant (the CA-style signing the user described, decision 19), the one true interlock, pending a DW entry when muxd is scheduled; a derived-record and observed-signal subscription API; a crate boundary at the proxy core (addressed queue, grants, recording) so muxd can link it in-process while standalone `ttxd`/`ttx shell` are unchanged, with two constraints that reconcile decision 9's per-terminal process (a proxy crash kills one window, the E5 rationale) against muxd's single-process hosting (its first hard requirement, no per-session OS processes): the core must not assume it owns its process, so PTY ownership sits above it as either a standalone `ttx shell` process or an in-process task muxd drives; and the core must return errors rather than panic, so a bad terminal cannot unwind into muxd and take down the other sessions it hosts; resize/termios frames and a seekable index in the segment format (folded into build step 1) for replay as cold scrollback; and a read-only observed-byte stream per tty with the E9 leaf/transit classification. Two handoff items are resolved against ttx's design rather than adopted: ttx keeps its own embedded Ghostty for search text (E6), so "one VT parser on the host" is a muxd-time optimization and never a constraint that makes standalone ttx depend on muxd; and the daemon stays single-root for MVP-0 (decision 22, all spikes validated as root), with the minimal capability set (`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE`) queued as a later hardening spike rather than a starting assumption.
27. Owned terminals recorded twice (the proxy's spool and the daemon's observation of the inner pty): the spool is the recording; the index leaves the observed copy out, which stays on disk. 2026-10-25.
28. Phase 2 (grants, privacy controls, retention, locks, notifications) waits for MVP-0's root verification and two weeks of daily use, as decision 21 orders; reaffirmed by the user 2026-10-25 once every unprivileged MVP-0 item was built. Superseded the same day: the user said to start phase 2 before the root run and dogfooding (29).
29. Phase 2 starts 2026-10-25, ahead of MVP-0's root run and dogfooding, at the user's word; grants (decision 19) first, as the rest of phase 2's controls and acceptance criterion 7 rest on them. Rework is accepted if daily use changes the model (DW-1).

## Experiments queued

- E1 PASS 2026-09-11 (user, root, using the E2 spike). Burst-loss measurement on observed terminals with a starved daemon: `seq 1 10000000` through `script` into kitty (88.9 MB, about 2.5 million driver events per second across the inner and outer ptys) while the drain was SIGSTOPped for two seconds. Result: the inner stream lost exactly one contiguous run of 13,832,804 bytes and nothing else; the bytes before and after the hole matched `script`'s file byte for byte, and the tail was intact. The kernel counters balanced exactly: 22,732,966 driver writes seen, 19,325,279 drained plus 3,407,700 dropped. Event timestamps show the ring had a large backlog before the stall (it filled within 16k events of the stop), so the gap in timestamps (about 1.8 s) is shorter than the stall; the drain must sample the drop counter per batch to place a gap marker between the last drained event and the first after, and record the byte position on each affected stream. The loss is one hole per stream, never a scatter, so a recording with a marked gap reads honestly. Design note from the rate: ONLCR makes every output line two driver calls, so line-oriented floods are event-bound, not byte-bound; the daemon's per-event cost dominates and in-kernel coalescing of consecutive same-tty writes is the lever if it ever matters. Operational lesson: do not SIGSTOP a command under `sudo` (use_pty relays the stop to the shell and loses the command); signal the process directly. Disposable. Establishes whether observed recordings feel trustworthy; cannot establish worst-case behaviour under every scheduler configuration.
- E2 PASS 2026-09-11. Driver-level TTY write hook (`pty_write`) with fd recovered from a per-task map set by fentry/fexit on `ksys_write` and `do_writev`; destination kind for non-TTY writes from the syscall-level file type. Test: `ssh localhost 'cat /usr/share/dict/words'` and `cat` typed in canonical mode, diffed byte-for-byte against `script` output, including echo and OPOST translation. Disposable.
  - First run 2026-09-09 (user, root): fentry on `pty_write` attached and produced bytes, direction, index, and pids; the byte comparison failed for a spike defect. Findings that shape the daemon regardless: (1) the pty driver is called once per line segment and once per `\r\n` from ONLCR, so the median event is 2 to 12 bytes and any fixed-size event slot starves the ring; events must be size-classed or variable. (2) A pts index was reused three times during one short run (dnf, then two script sessions), so the kernel tty object address plus boot id is the working identity, exactly as decision-record critique item 9 predicted. (3) `script` writes carried descriptor 1 but `cat` writes under it carried none; kernel-side counters were added to explain the stash behaviour on the rerun. Spike fixed: 64/512/4096-byte event classes, 64 MiB ring, poll-driven drain, tty object in the header.
  - Runs 2026-09-11 (user, root, kernel 7.1.9). Verifier iterations first: the three size-class emitters must stay out of line and keep their own length guard (LLVM deleted it as redundant; a volatile read keeps it), and the chunk loop is bounded at 2 because the verifier explores every size class per iteration and the tty core never passes the driver more than 2 KiB per call (max observed 2048). Then two captures. Result: PASS on the byte-fidelity question. The inner slave stream matched `script(1)`'s file body byte for byte for 5.43 MB of `cat /usr/share/dict/words` output (OPOST `\r\n` translation included) and for the typed-lines session including kernel echo, which arrived from `kworker` context with no descriptor, as predicted. Input direction is distinguished by driver subtype: the master stream held the typed bytes and Ctrl-D. Zero ring drops once the drain was buffered.
  - Finding (drain): the first full run captured exactly the ring's capacity in events and then lost single events at random; two unbuffered writes per event could not keep pace with `cat` pushing 5.4 MB in under a second. The daemon's drain must be buffered and cheap per event; the ring is not a queue that tolerates a slow consumer.
  - Finding (syscall tracepoints, unresolved): the fd stash keyed on `syscalls:sys_enter_write` missed most writes because that tracepoint's BPF program ran about one time in fourteen relative to `sys_exit_write`, system-wide, in both runs (13024 vs 176350; 718124 vs 11072640). For `cat` the program ran for 1 of 19 write syscalls while the exit program ran for all 19. Insert never failed. The stash now uses fentry/fexit on `ksys_write` and `do_writev`, which exist in this kernel's symbol table, and the tracepoints stay attached as counters for a side-by-side on the next run. Until the cause is known (perf-side recursion guard, `bpf_prog_active`, or a 7.1 change to faultable syscall tracepoints are the candidates), no ttx hook may depend on `sys_enter_*` tracepoints firing reliably; E8 moves to fentry on `tty_jobctrl_ioctl`, which is present.
  - Final run 2026-09-11 with the fentry stash: PASS on every criterion. Both streams byte-identical again; descriptor resolved for 1,093,355 of 1,093,366 driver writes, the 11 misses all kernel echo from kworkers; `fentry ksys_write+do_writev` 197,985 and `fexit` 197,967 against `sys_exit_write` 197,987, so the trampoline path sees every write. `perf stat` without BPF showed `sys_enter_write` and `sys_exit_write` equal (14,109 each) while the BPF program on the enter tracepoint still ran 21,712 times against 197,987 exits in the same period, so the skip is specific to the BPF attach path on `sys_enter_*` (aya opens the perf event on cpu 0 with pid -1, the same as libbpf, so not an attach-scope difference). Left open as a kernel or aya question; ttx does not depend on it.
  - Keeper object 2026-09-16 (user, root): the merged `ttx-bpf` object (E2 byte hook and stash, E8 handoff, exec/exit tracepoints; seven programs, two rings, offsets patched from BTF) loaded, verified, and attached first time. A short interactive session in one terminal gave both sides of the inner pts (209 slave events, 41 master events carrying the keystrokes and Enter timing E4 needs), 1384 execs, 3691 exits, 13 handoffs, zero ring drops on either ring, zero stash misses, every event at the current version. Kernel and userspace counters agreed once the drain took a final pass after the stop signal. Operational note: Ctrl-C did not reach the process under `sudo` in this terminal setup (the same held for the spikes); SIGTERM from another shell stops it cleanly, so the smoke test handles both.
  - Attribution run 2026-09-16 (user, root): exec and exit now carry ppid, pgid, sid, exit code, and the controlling tty (index and kernel object) read from task_struct through eight more BTF-resolved offsets. A fish session showed `tty` in its own group with fish as parent and session on the right pts, bash's pre-exec child handoff, and one tty address shared by every exec, exit, and handoff on that terminal. Correction to the process model: fish ran `ls | wc -l` inside its own process group (no new pgrp, no forward handoff), so a new group id is not the signal that a foreground command began; the exec whose parent is the session shell on the shell's tty is, and the group id and handoff corroborate when present. Not yet proven: the exit code field (`false` is a fish builtin; the next root run samples nonzero codes only).
  - Daemon run 2026-09-16 (user, root): `ttxd` writing evidence segments passed the same oracle. A `script -q -c 'cat /usr/share/dict/words'` session drained through the store, the protobuf frames, and `ttx cat` matched `script(1)`'s file byte for byte (5,433,380 bytes; the oracle's one trailing newline is the leading newline of the "Script done" trailer). 1,088,137 frames, five terminals (the sudo pair, kitty's pts both directions, the inner pts), zero drops on either ring, zero skipped items. The review of the drain found and fixed a real loss path before the run: aya consumes a ring item on drop, so a budget check after `next()` discarded one event per saturated pass.
  - Exit codes and identity, same run: `grep -q zzz /dev/null` exited with wait status 0x100 and `bash -c 'exit 3'` with 0x300, so the exit_code field reads the wait status as expected. `script` exec'd on the shell's pts11 in its own group and its child `cat` appeared on pts16 as a new session (script calls setsid), the relay shape E9 predicted. Within this one run pts16 was held by two different tty objects (cat's, then a later sudo's), live confirmation that the index is not an identity even inside a boot. Also seen: exit events fire per thread (a `tokio-rt-worker` with pid != tgid, status 0x7f00), so the process model must treat only the thread-group leader's exit as the process ending.
  - Finding (util-linux 2.41 `script -q`): only silences the terminal; the file always carries the header and trailer lines, so the oracle comparison strips them.
  - Finding at build time: Rust-built BPF objects carry no CO-RE field relocations, and aya's BTF API does not expose struct member offsets, so the spike includes a ~100-line BTF reader that resolves `tty_struct.index`, `tty_struct.driver`, and `tty_driver.subtype` from /sys/kernel/btf/vmlinux at load and patches them into the object's read-only globals. Verified unprivileged on this kernel: offsets 4, 16, 60. This is the portability mechanism for every kernel-struct read in ttx-bpf and belongs in the keeper code.
- E3 Pinned programs, links, and ring buffer survive SIGKILL of the daemon with events accumulating; drop counter in a map; event struct version bump drained by a newer daemon. Disposable.
  - Keeper 2026-09-16 (user, root): `ttxd` pins all four maps and nine links under `/sys/fs/bpf/ttx`. A start that found a complete set of unknown origin drained 15,917 frames from its rings before replacing it; a restart of the same build took the set over, and output typed while no daemon ran (`echo two-while-stopped`, a `tail` write, a `bash -c 'exit 5'` exit with status 0x500) was all in the store afterwards with kernel timestamps and no gap frame. bpffs holds only BPF objects, so the build fingerprint that decides takeover versus replace lives in the data directory. The `release_tty` fentry verified and fired for every closed pts, including `script`'s inner one, so terminals end on the kernel's release rather than on a guessed reuse.
  - Result 2026-09-09, run by the user as root on kernel 7.1.9: PASS. After `load` exited, 5000 execs with no consumer alive drained as 6478 events (the rest are background execs over the 31 s span) with 0 drops. A 60000-exec burst drained 26239 events with a kernel-side drop count of 36208; 26239 is exactly the 1 MiB ring's capacity at 40 bytes per event, and drained plus dropped is 62447, matching the generated count plus background. `pty_write` fentry counters advanced across all three drains (53, 72, 92 calls). Every event had the expected version and size. `unload` detached cleanly.
  - Design consequence: a BPF ring buffer that fills keeps the oldest events and drops the newest until drained. During a daemon outage the gap is therefore at the end of the outage, not the beginning, and the drop counter alone says how many were lost, not when. The gap event must record the drain timestamp and the last event timestamp so the interval is honest. Sizing the ring in tens of MB buys minutes, not hours; the spool-and-restart story, not the ring, is the durability mechanism.
  - Build notes: built at spikes/e3-pinned. Established at build time: aya 0.14 with aya-build 0.2 compiles a BPF object carrying BTF, a `sched_process_exec` tracepoint, and an `fentry` on `pty_write` on this kernel, using nightly-2026-06-17 (has rust-src) and bpf-linker from crates.io. Gotcha recorded: building an event struct on the BPF stack or zero-initialising a byte array makes LLVM emit memset/memcpy calls the BPF backend rejects; fill the reserved ring buffer slot in place through raw pointers instead. Typed link wrappers pin only after conversion to `FdLink`.
- E8 PASS on mechanism, with a design correction, 2026-09-11 (user, root, fish 4.6, bash 5.3). fexit on `tty_jobctrl_ioctl` saw every TIOCSPGRP in caller context with the return value and a stable pts. Correction: fish makes no forward handoff for a job that completes before it gets there (`ls | wc -l` showed only the reclaim, twice; `sleep 1 | wc -l` and `cat words | wc -l`, a 4 ms job, both showed the handoff, so the gap is timing, not pipelines), so foreground intervals cannot be inferred from TIOCSPGRP alone; the exec event with the task's pgrp and controlling tty, plus process exit, is the primary evidence for a command's process interval, and TIOCSPGRP corroborates and dates the handoff when present. Shell shapes: fish hands off from the shell and reclaims twice; bash hands off from the pre-exec child (comm still `bash`, pid equal to the new group) and the parent skips when the child won, so "caller is the new group's leader" is as legitimate as "caller is the session shell". bash children call TIOCSPGRP into the shell's own group before every prompt (command substitution, starship), a usable prompt marker. Ctrl-Z and `fg` appear as leave and return. Dedupe rule: consecutive handoffs to the same group on the same tty collapse. Foreground handoff via fentry on `tty_jobctrl_ioctl` (`tty`, `real_tty`, `file`, `cmd`, `arg`) filtered on `cmd == TIOCSPGRP`, reading the pgrp through `arg`; `tiocspgrp` itself is inlined out of BTF and the `sys_enter_ioctl` tracepoint is off the table after the E2 tracepoint finding. Confirm process context and the bash parent-plus-child double issue. Part of the phase exit criterion, since kernel handoffs are Essential.
- E9 PASS with a design correction, 2026-09-13 (user, root; /proc census, no BPF). The ctty rule derived the relay for `script` (pts/14 relays pts/15) and `sudo -i` (pts/12 relays pts/16) and hid both outers from the innermost listing. It derived nothing for tmux, zellij, ssh, or podman: in all four the master is held by a daemon with no controlling terminal (tmux server, zellij server, sshd-session, conmon), so the outer terminal is a client process on the human's pty talking to the holder over a socket. The Relay entity now carries three derivation rules (ctty, unix-socket peer, explicit list); tmux, zellij, and podman fall under rule 2, ssh under rule 3. Second finding, live on this host: three processes held masters with `tty-index` 0 at once (two conmons in two container devpts instances and kitty on the host), so a pts index is not an identity even within one boot; the kernel tty object plus boot id stays the identity on the BPF side and the devpts mount id disambiguates on the /proc side. `ttx shell` was not in the census because the proxy does not exist yet; it falls under rule 1 by construction. Disposable.
- Step-2 list/tree run 2026-09-16 (user, root): `ttx list` and `ttx tree` over the socket showed the kitty terminals with fish as session, a `script` session as pts11 with `script` in the foreground and the inner pts16 with `sleep` in the foreground and "relayed by pts11, ctty" (E9 rule 1 live), the daemon's own sudo pts, and a codex process tree; socket root-owned 0666. Open, unreproduced: the terminal that ran `ttx tree` stopped accepting input afterwards and Ctrl-D freed it; a later `ps` showed only an idle fish in its foreground, and the client exits in milliseconds against a test server (round-trip test added). The user's terminal was misbehaving independently that evening (paste broken), so this is parked until it recurs; the diagnostic is `ps -o pid,stat,wchan:24,cmd -t <that pts>` from another terminal while stuck.
- E4 Rendered-line-at-Enter reconstruction quality across bash, zsh, fish, and a remote shell. Disposable. Local fish half PASS 2026-10-24 (unprivileged, `ttx shell` with fish 4.6 at 100x30 driven key by key through a pty that answers the startup queries, `ttx index` deriving): the submitted line rendered when the cursor leaves it matched fish's own `cmdline_url` exactly for 18 of 18 commands, the prompt cut automatically at OSC 133 B, including typos fixed with backspace, a 130-character line soft-wrapped across two rows, UTF-8, a history recall by up-arrow, and an accepted autosuggestion. Not measured: bash and zsh have no oracle here, and the remote-shell case needs ssh to a host with fish.
- E6 PASS 2026-09-13 (unprivileged; Ghostty main 1.3.2-dev built as libghostty-vt with zig 0.16, bound from Rust with bindgen, linked statically). Line-oriented output is exact: the 5.4 MB words capture from E2 extracted 479,824 lines identical to the dictionary, with scrollback limits removed; feed rate 14.6 MB/s single-threaded, formatting 5 MB of text in 57 ms. Progress bars leave only their final state in the text, which is what the human saw last; intermediate states live in the recording. Alternate-screen content is absent from the primary text, so the policy is: snapshot the alternate screen as its own text chunk when the program leaves it (mode 1049/47 transitions are observable), else full-screen programs contribute no search text. Ghostty exposes OSC 133 per cell (prompt, input, output) and a per-row prompt flag through the C ABI: a fish session gave the typed command cells and output rows directly from the grid, which is the ingest path for shells that emit OSC 133 and removes any need to parse the marks out of the byte stream. The technology choice holds: no CO-RE-style surprises, no runtime dependencies, 38 s library build. Rendered-text extraction quality: run captured streams through a headless terminal emulator and compare committed-line text against what a human saw, for line-oriented output, progress bars, and alternate-screen programs. Establishes whether search text is trustworthy and what the alternate-screen policy should be. Disposable.
- E7 PASS on the observed-capture half, 2026-09-13 (unprivileged). An asciicast v2 built from the E2 capture's driver-write bytes and kernel timestamps reproduced the 5,433,393-byte stream exactly through `asciinema cat` (2.4.0) and rendered with agg 1.9.0 to frames matching what kitty showed. One driver write per cast event made a 28 MB cast for 5.4 MB of bytes; the exporter coalesces writes inside a 1 ms frame interval. Proxy-capture half PASS 2026-10-24 (unprivileged): `ttx export` of a `ttx shell` spool (5,000 dictionary lines plus UTF-8 and SGR colour) played back through `asciinema cat` 2.4.0 to exactly the bytes `ttx cat` gives (54,530), and agg rendered it; the exporter coalesces within 1 ms, carries a character split across driver writes into the next event, and writes size changes as `r` and gaps and tracking markers as `m` events. Kept as `crates/ttx/tests/export.rs`.
- E5 Proxy transparency sweep: vim, less, htop, sudo, ssh, tmux, zellij, resize, alternate screen, Ctrl-Z and fg, kitty keyboard protocol, fish startup queries, plus a soak and fuzz run, since a proxy crash kills the window while a daemon crash kills nothing. Reusable as acceptance tests. Automated half, 2026-10-24 (unprivileged, `crates/ttx/tests/transparency.rs`): each scenario runs in a fresh 80x24 pty directly and under `ttx shell` with the same keystrokes at the same pace, and both runs are rendered through `ttx-render`; exit status, the final primary screen, and every alternate screen as the program left it matched for a bash session with a failing command, Ctrl-Z and `fg`, Ctrl-C (status 130), a resize to 100x30 (`stty size` saw it under the proxy), vim, less, htop (primary screen only, its own screen carries live load), tmux (primary only, its status line carries the clock), and zellij 0.44 (start, draw, quit; same exit status and goodbye screen); stable over repeated runs. Not covered: sudo (needs a password), ssh (localhost is not key-authenticated here), the kitty keyboard protocol and fish's startup queries (the harness emulator answers no queries, so those need kitty), the soak and fuzz run, and the human judgement half.
- E10 Submission continuation case (queued from decision 25b, terminal-stack handoff). On an owned proxy terminal, confirm the four cases where "foreground pgrp equals shell pgrp" alone gives the wrong submission boundary and something else must break the tie: a PS2 continuation (unclosed quote or trailing backslash reopens the last submission, shell stays foreground, no exec), a bracketed paste spanning several CRs (one submission), a heredoc (many CRs, one command), and `a; b` on one line (one submission, several commands). Oracle is OSC 133 from fish plus the observed exec/exit events. Establishes whether the submission layer (DW-2) needs OSC 133 or prompt-shape to be usable, or whether the kernel rule carries it. Also test the stuck-foreground failure mode that the submission rule depends on: the rule reads a running per-tty foreground pgrp, and E8 showed the reclaim to the shell's own group is reliable while the forward handoff can be skipped, so the value returns to the shell at carriage-return time; the risk is a forward handoff seen whose reclaim is missed, stranding the tracked foreground on an exited child. Confirm the backstop works, that observing the tracked foreground pgrp's leader exit with no reclaim drops the tty to "foreground unknown" rather than trusting a dead pgrp and misclassifying the next Enter as input-to-child. Runs when the proxy exists (build step 3); disposable. Result 2026-10-24 (unprivileged, `ttx shell` with fish 4.6 and bash 5.3, driven through a pty that answers the startup queries; oracle fish's OSC 133): a PS2 continuation (`echo 'one` Enter `two'` Enter) is two submissions and one command in both shells, the second submission's line being the continuation prompt (`  two'` in fish, `> two'` in bash); a heredoc in bash is three submissions and one command; a bracketed paste of two lines arrives as one input read with two returns and is one submission, and fish runs it as one command whose `cmdline_url` holds both lines; `echo x; echo y` is one submission and, in fish, one OSC 133 command for the whole line, so "one submission, several commands" is not visible through the markers either. So the fg-pgrp rule alone mis-bounds the continuation and heredoc cases (the shell stays foreground and nothing execs between the returns); OSC 133 C settles all four where present, and without it the continuation prompt's shape on the submitted line is the available tiebreak. DW-2 holds: submissions and commands are many-to-one in practice. Disposable.
- E11 Capability set instead of root (queued from decision 26). Establish whether the daemon runs with `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_PTRACE` (the last for `/proc/<pid>/environ` and fd reads) rather than full root: load the pinned programs, attach the fentry/fexit and tracepoint set, drain the ring, and read another uid's `/proc` environment, all without `CAP_SYS_ADMIN`. Later hardening, not a starting assumption; MVP-0 stays single-root (decision 22). Disposable.
