# ttx / ttxd discovery deliverables (approved by the user 2026-09-09)

Approved 2026-09-09 as the basis for implementation planning. Everything here derives from DISCOVERY.md; tags follow the same legend. Changes after this point go through DISCOVERY.md first.

This is the approved design and acceptance baseline. See the
[current implementation](IMPLEMENTATION.md#current-component-behavior)
and [hardening milestone](IMPLEMENTATION.md#hardening-before-feature-expansion)
for shipped behavior, known gaps, and planned verification.

## 1. Problem statement

Terminal work leaves no reliable memory. Output scrolls away, commands scatter across terminals, multiplexers, and hosts, and the tools that help (`script`, asciinema, shell history) only work when you remembered to use them and only record what the shell itself knew. Agents make it worse: they act in terminals on your behalf and afterwards nobody can say precisely what they typed, what ran under it, and whether it collided with a human's keystrokes.

`ttx`/`ttxd` gives a host an always-on memory of its terminals. Every shell is observed from the kernel without opting in. Terminals started through `ttx` are recorded losslessly and can accept input from agents under a human's control. Bytes and kernel events are kept as evidence; commands, results, and relationships are derived from that evidence with their provenance attached, correctable by people without touching what was observed. History is searchable across every terminal, session, and eventually host, and any recording plays back through asciinema.

It is an observability and agent-coordination helper. It is not a security product.

## 2. Primary user stories and operational scenarios

User stories, in priority order:

1. As a person who saw an error weeks ago, I search the text of the error and get the command that produced it, when, in which terminal and directory, and can replay that moment.
2. As a person who lets an agent work in my terminal, I see afterwards every keystroke it sent, every command it submitted, every process that ran under those, and I know it never typed into a line I was editing.
3. As a person who runs an agent on its own, I give it a tracked terminal of its own, watch it live if I want, and query its history like mine.
4. As a person who wants to show what happened, I export a terminal's recording as an asciicast and play it anywhere.
5. As a person handling something sensitive, I pause recording, untrack a terminal, or open a private subshell, and I can see afterwards that the gap was mine.
6. As a person with several machines, later, I search across all of them and follow an SSH session from one host to the next. `[DEF]`

Operational scenarios the design must handle, with the intended outcome:

| Scenario | Outcome |
|---|---|
| A shell starts in kitty with no `ttx` involved | Discovered by eBPF within its first syscalls; session created; recording starts loss-accounted; fish markers ingested if present |
| The user untracks that shell, then later re-tracks it | Bytes stop; marker recorded; process tracking continues; re-track resumes with a marker |
| `ttx shell` itself, `sudo`, tmux, `ssh localhost` | Nested PTYs produce relay relations; innermost terminal is the default listing; no derivation on the composite outer stream |
| A pipeline `make 2>&1 \| tee log` | One command (from marker or heuristic), several executions under it, TTY bytes attributed to `tee`, pipe and file writes recorded as facts |
| A shell builtin such as `cd` | No execution. Boundary from marker or heuristic; cwd change from OSC 7 if present, otherwise inferred from later exec cwd |
| `make &` prints after the prompt returns | Output attributed to `cc` under `make &` by ancestry; also recorded as appearing during whatever was foreground; both relations queryable |
| vim on the alternate screen | Raw bytes recorded for replay; rendered text policy per E6; Enter inside vim not treated as a boundary because the kernel foreground is not a shell |
| `sudo` disables echo | Input not stored; marker with byte count; output recorded |
| Output redirected to a file | Fact recorded: process, path, bytes; nothing on the TTY |
| A process calls `setsid` and detaches | New session recorded with a "spawned by execution X" link |
| tmux inside a terminal | Client in the outer session; server as its own session; each pane a terminal with its own recording; all linked by ancestry |
| `ssh box` then commands there | One local execution; remote commands as weak-boundary commands inside it with rendered-line text; observed markers if the remote fish emits them; not listed as shells |
| `ttxd` crashes mid-build | Owned terminals: proxy spools, nothing lost. Observed: pinned buffers hold events; gap event if the outage outlasts them. Human notified |
| Disk fills | Terminal keeps running; "storage unavailable" gap; resume when space returns; human notified |
| Search for an error from months ago | Rendered-text search over everything retained; replay available if raw not yet expired, otherwise reported as expired |
| Two commands in different shells print identical output | Same rendered-text chunk hash; the identical-output fact is stored; both commands returned |
| Agent submits while the human is mid-line | Submission waits until the line is clear; human keystrokes are never delayed; every input event carries its source. Refused with a reason if the foreground is ssh or another relay |
| Agent submits on its own terminal | Proxy executes it directly with exact argv; the record links the exact execution, exit status, and output by writer |

## 3. Glossary

- **Shell**: a role a process plays, detected from kernel facts: it owns a controlling TTY and hands the foreground to jobs, or it was started as the shell of a proxied terminal. Not an entity. A `/bin/sh -c` under `make` is not a shell; it is an execution.
- **TTY**: a kernel terminal device. Here almost always the slave side of a pseudo-terminal pair.
- **PTY**: a pseudo-terminal pair. The master is held by a terminal emulator, multiplexer, or the `ttx` proxy; the slave is the TTY the shell and its jobs see.
- **Terminal**: the entity for one TTY instance, identified by a kernel-opaque id plus boot id, because device numbers are reused over time and collide across devpts mounts (containers).
- **Terminal recording**: one terminal's byte stream over its life, with timing, resizes, capability class (owned or observed), and segments for gaps, pauses, and excluded intervals. Authoritative for playback.
- **Session**: the kernel session anchored to a TTY: the root execution and everything descended from it that has not left. Not a container for recordings.
- **Process execution**: one exec-to-exit lifetime of a process: host, boot, pid, start time, argv, cwd, parent, session, terminal, exit status.
- **Process tree**: executions related by parent, including those that left the session.
- **Interaction**: the pairing of input events and the output that followed on one terminal. Not an entity; a view.
- **Command**: a derived record between two boundaries on a terminal: text, executions, attributed output with provenance, exit status, confidence. Recomputable from evidence and assertions.
- **Result**: the exit status, duration, and attributed output of a command or execution. Not an entity; fields on command and execution.
- **Boundary**: a demarcation point on a terminal with a source (kernel handoff, marker, input heuristic, assertion) and confidence.
- **Submission**: an external request to run something on a terminal: submitter, mode, approval state, outcome, linked command.
- **Assertion**: an append-only statement by an actor about other entities.
- **Marker**: a system-recorded event in a recording's timeline: pause, resume, untrack, private interval, ignore, gap, system notice.
- **Actor**: a principal that can be attributed: local uid, agent, remote principal.
- **Owned terminal**: a terminal whose PTY master is held by the `ttx` proxy. Lossless while the spool is writable, input-attributable, controllable.
- **Relay**: a terminal whose master is held by a process running on another terminal: the proxy, tmux, sudo, script, ssh to localhost, container exec.
- **Observed terminal**: any other terminal, captured from the kernel. Loss-accounted, output-only, not controllable.

## 4. Core entities and relationships

Entities: Host, Actor, Process execution, Session, Terminal, Recording, Output event, Input event, Boundary, Command, Submission, Assertion, Marker, Text chunk.

Relationships, with the layer that establishes each:

| Relationship | Established by |
|---|---|
| Execution parent of execution | observed |
| Execution member of session | observed |
| Execution attached to terminal | observed |
| Execution left session, spawned by execution | observed |
| Output event written by execution to terminal on descriptor | observed |
| Output event part of recording at offset and time | captured |
| Input event on terminal from actor | observed on owned terminals; Enter timing only on observed terminals, gated on ECHO |
| Terminal relays terminal via execution | observed |
| Terminal owned by actor, admitted actors, mode bits | configured |
| Boundary on terminal at time, source, confidence | observed, inferred, or asserted |
| Command between boundaries on terminal | derived |
| Command includes execution | derived from observed ancestry and interval |
| Command attributed output event, kind = ancestry or interval | derived |
| Text chunk rendered from output events | derived |
| Command text from marker, rendered line, or assertion | derived, source recorded |
| Submission became command | derived |
| Assertion about any entity by actor at time | asserted |
| Marker on recording at time | system |

Identity rules: every entity id is globally unique and host-scoped. Execution id includes boot id and start time. Terminal id is kernel-opaque plus boot id. Command id is derived from terminal id and the start boundary evidence id only, so unchanged commands keep identity across rebuilds and a running command's id does not change when it ends. Assertions and submissions reference evidence coordinates, never command ids. Decided: ids are 128-bit, time-sortable, with a host prefix in their textual form for human use.

## 5. Directly observed versus inferred

Observed: process lifecycle and ancestry; session membership and departures; controlling terminal; which execution wrote which bytes to which descriptor; foreground process-group handoffs; termios changes and resizes; input source on owned terminals; shell markers where emitted, attributed to the writer.

Inferred: boundaries from Enter-after-quiet; command text from the rendered line at Enter; output-to-command by foreground interval; whether an Enter in a remote raw-mode program is a boundary; cross-host order and SSH linkage (deferred).

Unknowable: anything inside a remote host without `ttxd`; content of echo-off input (by design); which of two valid attributions the user "meant".

Every derived field records which of these produced it.

## 6. Confirmed invariants and non-goals

Invariants:

1. Bytes are never lost without a recorded gap, and never lost on owned terminals while the proxy's spool is writable.
2. Raw bytes are authoritative for playback and are immutable once committed.
3. Nothing is stored for untracked sessions, paused intervals, private commands, or echo-off input. A marker records that the gap was deliberate.
4. Evidence, inference, and assertion are distinct and labelled. No unqualified ownership claims in the core.
5. Assertions are append-only and attributed.
6. Derived records are rebuildable from the logs and carry their derivation provenance.
7. Capture continues when the index, event backend, or network is unavailable.
8. The human at the keyboard is never delayed or overridden by external input.
9. Every input event on an owned terminal carries its source.
10. Capture-health problems reach a human immediately.
11. Every terminal has an owner: the uid of its slave node at creation. Humanness is an actor attribute, not an ownership rule.

Non-goals: keystroke injection into unowned terminals by anyone but an administrator through a daemon where root allowed it (`ttx level --input on`, or `--allow-input` at first start) (added 2026-11-20 at the owner's request: root only, kernel-confirmed terminal, recorded with its sender, never near a `ttx shell`), and `ttx attach` can never gain `w` or `x`; exact command text from raw keystrokes; tamper resistance against local root; listing remote shells without a coordinating `ttxd`; treating every `/bin/sh -c` as a shell; editing inside a committed segment.

## 7. Requirements by priority

Essential:

- Host-wide discovery of sessions and terminals at start and live.
- eBPF process lifecycle, ancestry, session, terminal, foreground handoff, termios and resize, TTY write capture with writer and descriptor, loss accounting.
- Per-terminal proxy: transparent PTY, lossless bidirectional capture, input source attribution, local spool, survives daemon outage.
- Append-only per-terminal evidence segments; assertion log; rebuildable index.
- Boundary derivation from kernel handoffs, standard markers, and Enter-after-quiet; rendered-line text.
- Rendered-text extraction, chunking, hashing, full-text index.
- Search by text, output, exit status, executable, argv, cwd, actor, session, terminal, time, duration.
- Asciicast export with round-trip test.
- Untrack, re-track, pause, resume, `ttx private` subshell with eBPF exclusion and scoped pause, with markers.
- Agent-owned terminals with direct execution of submissions; typing-when-line-clear on human terminals; `rwx` per terminal carried in daemon-issued grants with expiry, revocation, and attenuation; keyboard-side attestation for the human's privileged commands; timed locks with human preemption.
- Notifications for capture health.
- Live observation of a terminal as a grant bit distinct from history, held per grant. Deferrable only with the user's agreement if it proves difficult.
- Recovery matrix in section 9.

Important:

- Submission queue with review and removal.
- Tiered retention evicting oldest segments, and deletion of whole recordings or individual segments with tombstones.
- Exact-output lookup and identical-output fact.
- Non-TTY output facts.

Optional:

- Annotations and tags.
- Desktop notification channel in addition to terminal notice.
- Query-layer default attribution policy configurable per user.

Deferred:

- Fleet shipping, keep-until-shipped, cross-host search, SSH linkage.
- Pipe byte capture.
- Encryption at rest.
- Hide-but-capture state.
- Global locks.
- TCP, HTTP, gRPC transports. Decided: MVP is Unix socket only.
- Content-addressed raw storage.

## 8. Threat model and trust boundary

Assets: raw recordings, rendered text, command records, input events, assertions, the daemon's control API, the eBPF programs.

Trust boundary: the host. Inside it, root is trusted and `ttxd` runs as root because eBPF and host-wide PTY observation require it. Users are isolated from one another by uid ownership of terminals and recordings enforced by the daemon, not by file permissions alone, since the daemon holds the files. Decided: the store is root-owned and laid out per uid; users and agents reach their own history only through the daemon's socket, presenting a grant or keyboard-side attestation.

Actors and what they may do: local human owner, `rwx` on own terminals, attested by keyboard-side input on an owned terminal rather than by uid; other local users, nothing on others' terminals; agents, whatever their grant holds, `r-x` by default on the terminal that admitted them and `rwx` on their own, attributed to the grant principal; remote principals, deferred until a network transport exists; root, everything.

Authority model: every socket client presents a daemon-issued grant with principal, scope, bits, expiry, and issuer chain, checked against a revocation list per request and attenuable to sub-agents. Uid confers eligibility only. The human's privileged commands are honoured when invoked from the foreground of an owned terminal whose last input was keyboard side.

Threats considered and how they are handled:

| Threat | Handling |
|---|---|
| Secret typed with echo off lands on disk | Never stored; marker only |
| Secret in a command line or its output | `ttx private` subshell, excluded in the kernel and paused in the proxy, failing closed; segment or recording deletion with tombstone as the escape hatch |
| Another local user reads my terminals | Daemon enforces uid ownership; store is root-owned |
| An agent types into my half-typed line | Arbiter releases external input only when the line is clear; keyboard never delayed |
| An agent sends Ctrl-C or escape sequences | Requires `w` in its grant; default is `r-x` |
| An agent running as the human's uid uses the API to untrack, delete, or preempt | Uid confers nothing; the agent holds only its grant, and privileged commands need keyboard-side attestation |
| A same-uid agent steals another agent's grant | Gains only that grant's scope and expiry; attributed to the victim principal; revocable |
| An agent types into the human's terminal via `tmux send-keys` or kitty remote control | Indistinguishable from the human; documented residual, mitigated by `ttx shell` as tmux's default command |
| A dead agent holds a lock forever | Locks expire unless renewed; human and root preempt |
| An agent submits `ttx private`, `untrack`, or `pause` to go dark | Refused for submissions with a recorded reason; honoured only from keyboard-side input or the owner uid with nothing pending |
| Daemon compromise | Equivalent to root compromise; out of scope |
| Recordings shipped off-host | Deferred; will need transport authentication and per-host read rights |

Threats explicitly not addressed: a hostile local root; tampering with the evidence logs by root; covert-channel concerns about nhi-style signals (not used).

## 9. Failure-mode and recovery matrix

This matrix describes expected behavior. The present daemon exits when
required eBPF setup fails. Managed proxies can spool locally during the
outage. Degraded startup that keeps daemon history and ingestion available
remains open. Rust-built capture objects patch offsets from runtime BTF.
The deletion API currently supports whole recordings, with selective
segment deletion still open.

| Failure | Detection | Keyboard effect | Data effect | Recovery | Notification |
|---|---|---|---|---|---|
| Daemon crash, observed terminal | supervisor | none | pinned buffers hold events; gap event if overrun | restart, drain, emit gap | yes if gap |
| Daemon crash, owned terminal | proxy loses socket | none | proxy spools locally | daemon ingests spool on return | yes |
| Proxy crash | shell gets hangup | shell dies | segment committed up to crash | none; recorded as terminated with reason | yes |
| Ring buffer overrun | kernel drop counter | none | gap event with byte count | none | yes |
| Disk full | write error | none; proxy never blocks the keyboard | "storage unavailable" gap on observed and owned terminals alike | resume when space returns | yes, immediately |
| Index corrupt or missing | open error | none | none; evidence intact | rebuild from logs | yes |
| Event backend down | connect error | none | none; events remain in local log | shipper resumes from cursor | no, unless prolonged |
| eBPF fails to load | load error | none | observed terminals not recorded; owned still are | retry; degrade with loud notice | yes, immediately |
| Kernel version incompatible with a hook | BTF lookup, program load, or attach failure | none | specific facts missing, recorded as unavailable | degrade per hook | yes |
| Clock jump | monotonic versus wall delta | none | events carry both clocks; ordering uses monotonic | none | no |
| Host reboot | boot id changes | n/a | sessions from the old boot marked terminated by reboot | none | no |

## 10. Conceptual data and query model

Logs (authoritative, append-only):

- Evidence segments, per terminal: output events (time, writer execution, descriptor, raw bytes, raw hash), input events (time, source actor, bytes or count), termios and resize events, markers. Process events (exec, exit, session change) in a per-host segment referencing terminals.
- Derived-text log, per terminal, written at ingest: rendered text chunks with hashes and boundary evidence, so raw expiry removes replay only.
- Assertion log, per host: actor, time, target evidence coordinates, statement.

Derived tables (rebuildable):

- hosts, actors, terminals, recordings, segments, executions, sessions.
- output_events index: terminal, time, execution, descriptor, segment offset, raw hash.
- text_chunks: chunk hash, rendered text, full-text index.
- chunk_refs: chunk hash, terminal, time range, output event range.
- boundaries: terminal, time, source, confidence, evidence or assertion ids.
- commands: id, terminal, session, start and end boundary, text, text source, exit status, exit source, cwd, cwd source, confidence, derivation version, assertion cursor.
- command_executions, command_output (command, chunk or event, relation kind).
- submissions, locks, permissions, markers, tombstones.

Query examples mapped to the model:

| Question | Path |
|---|---|
| Commands containing "cargo test" | commands.text full-text; fallback executions.argv for unintegrated shells, labelled |
| Output containing this error | text_chunks full-text, then chunk_refs, then command_output both kinds |
| Commands from this repository | commands.cwd prefix, with source labelled; executions.cwd for fallback |
| Failed commands in a range | commands.exit_status nonzero and time range |
| The command that produced this output | hash the rendered text, chunk_refs, command_output |
| Output from descendants of this execution | executions subtree, output_events by writer |
| Activity on this terminal or session | recordings by terminal; executions by session |
| Everything an agent did yesterday | input events and submissions by actor, then linked commands |

## 11. Viable architectural approaches

**A. Hybrid, independent proxies, one daemon (recommended, matches decisions).** `ttxd` as root: loads eBPF, discovers sessions and terminals, consumes the ring buffers, ingests proxy spools, renders text, derives commands, maintains the index, serves the Unix-socket API, sends notifications, ships events. `ttx` as the user CLI: `shell`, `exec`, `attach` (observe-only), `search`, `replay`, `export`, `pause`, `resume`, `untrack`, `private`, `ignore`, `submit`, `lock`. The per-terminal proxy is the `ttx shell` process itself: it owns the PTY, arbitrates input by source, spools evidence segments locally, and streams to the daemon when available. Control policy, permissions, queue, and locks live in the daemon; the input arbiter that enforces them lives in the proxy because that is where input passes.

**B. eBPF-first, everything in the daemon.** No proxy. Owned terminals are just terminals the daemon happens to have created via a thin client that forwards its descriptors. Simpler component list; single durability path; but the terminal dies with the daemon, injection requires the daemon to be up, and lossless capture depends on the daemon's scheduling.

**C. PTY-first, eBPF as enrichment.** Only proxied terminals are recorded; eBPF supplies process trees and attribution for them and process facts only for everything else. Smallest eBPF surface and no loss accounting to build, but "tracked by default" holds only for processes, not recordings, and the search-first job misses every terminal you did not start via `ttx`.

## 12. Tradeoffs and unresolved questions per approach

| | A | B | C |
|---|---|---|---|
| Coverage of unwrapped terminals | recordings, loss-accounted | recordings, loss-accounted | process facts only |
| Owned-terminal durability across daemon outage | complete | lost or hangup | complete |
| Component count | daemon, CLI-with-proxy | daemon, thin client | daemon, CLI-with-proxy |
| Loss accounting needed | yes | yes | no |
| Injection availability | proxy up | daemon up | proxy up |
| Fits decisions 1, 6, 9 | yes | no | partially |

Unresolved for A: whether the proxy and CLI are one binary or two; whether the proxy streams to the daemon live or the daemon tails the spool; rendering policy for alternate-screen text (E6); default permission modes (open question in DISCOVERY.md); how `ttx attach` presents its reduced capabilities. For B: none pursued. For C: none pursued.

## 13. Experimental validation phase

All disposable unless noted. Each states what it settles and what it cannot.

- E1 Burst loss on observed terminals: `cat` of a large file and a `yes`-style flood in kitty, with the daemon niced and under CPU load. Settles whether loss-accounted recordings are trustworthy in practice. Cannot settle worst-case under every scheduler.
- E2 Driver-level TTY write hook with fd recovered from a per-task map set at syscall entry; byte-for-byte diff against `script` for `ssh localhost 'cat words'` and canonical-mode typing, covering echo and OPOST. Settles the observed-output design. Cannot settle portability to kernels not tested.
- E3 Pinned programs, links, and ring buffer surviving SIGKILL of the daemon; map-based drop counter; versioned event struct drained by a newer daemon. Settles the crash story for observed terminals.
- E4 Rendered-line-at-Enter reconstruction on fish, bash, and a remote shell over ssh, compared against the marker-provided command line where fish emits one. Settles heuristic quality and gives a measured error rate.
- E5 Proxy transparency sweep: vim, less, htop, sudo, ssh, tmux, zellij, resize, alternate screen, Ctrl-Z and fg, kitty keyboard protocol, fish's startup queries. Reusable as acceptance tests. Settles compatibility. Cannot settle programs not in the sweep.
- E6 Rendered-text extraction over line output, progress bars, and alternate-screen programs. Settles the search-text policy.
- E7 Asciicast round trip: proxy capture, export, play in asciinema 2.4 and render with agg, compare frames. Reusable as acceptance test.
- E8 Foreground handoff via `sys_enter_ioctl` filtered on `TIOCSPGRP`, confirming process context and bash's parent-plus-child double issue. Part of the exit criterion.
- E9 Nested PTY census across `ttx shell`, `sudo`, tmux, `ssh localhost`, and `podman run -it`; confirms relay relations and innermost-only listing.

Exit criterion for the phase: E1 through E7 have results recorded in DISCOVERY.md and no result contradicts a decision, or the contradicted decision has been reopened.

## 14. Proposed MVP boundary

**MVP-0.** Observed capture of all PTYs with pinned buffers and loss accounting; `ttx shell` proxy with input-source tags and the submit-when-clear arbiter exercised by a test harness; rendered-text extraction with a crude full-text search from the CLI; standard marker ingestion and Enter-after-quiet boundaries; minimal derived commands with boundary correction by assertion; `untrack`. Exit: DW-1 verified through a focused correction and rebuild check, E1 through E9 results recorded, and the applicable acceptance criteria below met.

**Full MVP.** In: single host; root daemon; Unix-socket API; kitty and fish as the reference environment, bash as second; observed capture of all PTYs; owned capture via `ttx shell` and `ttx exec`; standard marker ingestion; kernel handoff and Enter-after-quiet boundaries; rendered-text search from the CLI; asciicast export; pause, resume, untrack, re-track, private subshell; agent-owned terminals and injection-when-clear with `rwx` and timed locks; notifications by terminal notice and desktop notification; tiered retention; whole-recording deletion; recovery matrix rows for daemon crash, disk full, index loss.

Out: fleet, network transports, remote linking, `ttx ignore`, pipe bytes, encryption, hide state, global locks, web UI, content-addressed raw storage, submission review UI beyond list and remove.

## 15. Acceptance criteria

MVP-0 exit uses criteria 1, 2 (untrack only), 5, 6 (daemon crash rows only), and 9. The full MVP uses all nine.

1. **System-wide discovery.** Start a shell in kitty without `ttx`. Within one second it appears in `ttx list` with its terminal, session, and owner. Start `ttxd` after ten shells already exist; all ten appear.
2. **Untrack and re-track.** Untrack a running shell; its recording shows a marker and no further bytes; its processes still appear in `ttx tree`. Re-track it; bytes resume and a marker records the resumption. Repeat for pause and resume with a visible interval.
3. **Interactive capture.** Under `ttx shell`, run the E5 sweep. Compare exit codes and screen state against an unproxied terminal in the automated E5 sweep. Interactive review is optional. The recording contains every byte and every resize.
4. **Asciinema compatibility.** Export any owned recording and any observed recording. asciinema 2.4 plays both; agg renders both; a frame comparison against a reference capture matches. Gaps in observed recordings appear as markers, not as silent jumps.
5. **Historical search.** Search for an error string from an earlier build run in a terminal not started via `ttx`. The result names the command, terminal, time, directory, and attribution kind, and offers replay if raw bytes are retained.
6. **Recovery without silent loss.** Kill `ttxd` during a build in an owned terminal and in an observed one. The shell survives in both. After restart, the owned recording is complete; the observed recording is complete or contains a gap event with a byte count. Fill the disk during capture; the terminal keeps working; the recording shows a storage gap; a notification was delivered.
7. **Agent control.** Issue an agent a `r-x` grant with a one-minute expiry. Its submissions are attributed to the grant principal. After expiry, or after revocation from the keyboard side, its next request is refused. From the agent's own terminal, run `ttx untrack` on the human's terminal; it is refused for lack of keyboard-side attestation. Submit `ttx private`; it is refused and the refusal appears in the terminal's timeline. Submit a command while a human is mid-line; the submission is queued, the human's keystrokes are unaffected, and the command is typed only after the line clears. Every input event in the recording carries its source. Give the agent its own terminal and submit a command; the proxy executes it directly, and the record links the submission to the exact execution, its exit status, and its output. The recording is searchable and attributed to the agent with the human as owner.
8. **Privacy controls.** Run `ttx private`, execute a command with a recognisable token in its arguments and output, and exit. The token appears nowhere in the store, including the process log and rendered text, and a private interval marker exists. Stop the daemon and run `ttx private`; it refuses to start a shell. Type a password to `sudo`; no input bytes for that interval exist.
9. **Rebuild.** Evict the oldest raw segment, delete the index, restart the daemon, and every search from criterion 5 returns the same results, with replay reported as expired for the evicted range.

## The `ttx` / `ttxd` split

The split makes sense with one correction to the tentative interpretation: the important boundary is not CLI versus daemon but proxy versus daemon. The proxy holds a terminal and must be durable on its own; the daemon holds everything host-wide. `ttx` as a CLI is a thin client for everything except `shell` and `exec`, where it becomes the proxy. Whether `ttx`/`ttxd` is the complete system: for the MVP, yes. The control layer is a module of the daemon with its own API surface, not a separate program, and anything above it, such as multi-agent orchestration or approval workflows, is a client of that API and out of scope. Decided.
