# ttx / ttxd implementation status and roadmap

The single-host beta follows the approved [requirements](DISCOVERY.md) and
[acceptance baseline](DELIVERABLES.md). The [operator manual](docs/operator.md#install-and-run)
documents installation and use. The build history below records earlier
implementation slices.

## Roadmap to a dependable single-host release

The endpoint is a daily-use Linux release that an operator can install,
configure, diagnose, upgrade, roll back, and remove. Capture, search, and
replay work within measured resource budgets and preserve terminal
responsiveness under load. Operators explicitly enable each component and
can see when capture, history, or replay is incomplete. The dashboard is
optional and supports session discovery, command inspection, replay, and
health.

| Order | Milestone | Status | Exit evidence |
|---|---|---|---|
| 0 | Single-host beta | Delivered | Observed and managed capture, indexed history, replay, and scoped agent use are implemented. Prior fidelity and correction/rebuild evidence is recorded in [Discovery](DISCOVERY.md#experiments-queued). |
| 0.5 | Safety and performance cleanup | Done 2026-11-24, `7736cf0` on `main` | Every function changed since `b3f07b0` was reviewed. The bugs found are fixed, the drop counters resume after a kill, and the CLI is a clap command tree. `just check`, `just root-smoke` and the three guest scenarios in `scripts/kvm/` (`just kvm-acceptance`) pass. The build runs on the development host. [Cleanup decisions](docs/cleanup-decisions.md) records what was decided and deferred. |
| 1 | Capture and spool | Started: latency, loss, search and restart limits are set and checked on a small host ([P122](docs/POSITIONS.md)) | Measure idle overhead and terminal latency under burst output, slow or full disks, and daemon restarts. Set budgets for representative Linux hosts. Verify bounded work, visible loss, and the documented response to unsupported eBPF startup. Apply the capture priority (managed shells, then observed PTYs, then piped output, shed in reverse) and show each source's load. Steps 1 to 4 of the [follow-up sequence](docs/cleanup-decisions.md#follow-up-sequence) belong here. |
| 2 | Storage, indexing, and history | Started: disk caps, compression and repair are built | Bound CPU, memory, and disk use with long sessions and concurrent queries. Verify expiry, rebuild, and backlog recovery. Expose index lag and incomplete results. Follow-up steps 5 and 6 belong here. |
| 3 | Explicit activation and operator tooling | Queued | Verify preflight, install, enable, status, upgrade, rollback, and uninstall on fresh and existing installs. Show effective configuration and degraded components. Preserve recordings unless removal is requested. `just deploy` covers upgrade and rollback on one host today. `ttxd` still parses its flags by hand. |
| 4 | Dashboard and session discovery | Queued | Verify navigation, command inspection, replay, and health with large histories, slow responses, and unavailable components. Paginate and filter by session before limiting results, and show when search is incomplete. `ttx list` and `ttx list --tree` show open runs and their writing commands; the dashboard does not yet. |

### Feature rollout

The following scope and rollout order are confirmed for the first release.

1. **Capture, recovery, and purge.** Establish terminal latency, capture loss,
   and query latency budgets on representative Linux hosts. Verify the capture
   shedding order under mixed load, recovery after storage failure, and purge
   across all three configurable retention tiers after restart and rebuild.
2. **Find and Inspect.** Ship the failed-build workflow with equivalent CLI
   text and JSON, output context, replay, and explicit lag and expiry. Verify
   the query latency budget under concurrent capture.
3. **Human-curated grouping.** Support grouping activity on one terminal and
   named groups of related commands. Verify retraction and rebuild for both.
4. **Expanded live input.** Develop keys and bytes for managed shells and
   unmanaged PTYs behind explicit opt-in. Keep that opt-in until both paths
   independently pass their acceptance gates below.

Work through one component boundary at a time. Record its current behavior,
measure a baseline, simplify or fix the highest-impact failure, and verify
the change before moving to the next slice. Update the milestone status
with the evidence and remaining limitations at each checkpoint.

### Operator configuration follow-ups

| Item | Status | Work to track |
|---|---|---|
| Daemon config file | Done | `/etc/ttx/ttxd.toml` is read by default and `--config PATH` names another. Precedence and the settings saved in the store are in [operator](docs/operator.md) and `docs/POSITIONS.md` P79. |
| Config discoverability | Done | `ttxd --print-config` shows the values in force, `--annotated` with what each key takes, its default and its flag. The shipped example is written from the same table. |
| Relay configuration | Done for observed terminals (P126) | `relay_commands` is in the config file and on the dashboard's Configuration page, and live matching and the command index both go by it. `ttx shell` keeps the built-in list. |
| Relay detection and defaults | Evaluate, milestone 2 | Live detection checks all members of the foreground process group. Indexing checks the group leader. Measured in a guest on 2026-12-24, two lines typed to each: the index lists both for `ssh h` and `ssh h \| cat`, and neither for `cat \| ssh h`, for a script that runs `ssh h`, or for `(ssh h; :)`, where the leader is another program. Taking any member of the group would list those, and also a line typed while `git push` or `rsync` runs an `ssh` that reads a pipe: a terminal's recording does not say what a program's stdin is. A wrapper that execs `ssh`, as `proxychains` does, is not run yet. Evaluate `tmux` and `screen`, and whether `kubectl` can be limited to interactive `exec` and `attach`. Keep current defaults pending evidence. |

- Document the daemon's Unix-socket API for direct clients in milestone 3.
  Link the protobuf schema and cover connection setup, peer credentials and
  grants, public versus internal RPCs, error and stream-resume behavior, and
  compatibility expectations. Include runnable read-only client examples.

### Recording immutability and throughput

- Preserve committed recording frames as append-only evidence. Corrections
  append assertions. Only purge, through operator deletion or configured
  retention, may remove recorded content. Audit recovery, mirroring, and
  retention against that invariant in milestones 1 and 2.
- SQLite search and history tables are rebuildable derived state and currently
  replace rows during re-indexing. Measure sustained capture and concurrent query
  throughput in milestone 2 before deciding whether derived-state writes need
  to change.

### Storage efficiency follow-ups

- Measured 2026-11-25 ([storage design](docs/storage-design.md)): compressing
  sealed files gives 4x; owner-scoped command deltas come within 1.2x of
  content-defined chunking, so chunking is dropped (decision 40). Repeat with
  repeated builds and test runs.
- Benchmark independently compressed blocks in newly sealed segments against
  the current format. Preserve logical frame coordinates and bounded seeks.
  Measure capture overhead, index catch-up, and p95 time to first replay frame.
  Keep raw content addressing deferred until measured savings justify shared
  blob lookup and purge costs. Preserve per-recording access and verify that
  purge removes shared content once its last retained reference expires.

### Layered retention

- Give raw replay the shortest retention horizon, searchable rendered text a
  longer one, and command metadata the longest. Make the three tiers
  configurable and report what remains available for each result.
- A tier's configured age sets its maximum lifetime. Its storage cap can
  expire data sooner. Show whether age or storage pressure caused expiry.
  Test age and cap independently for each tier, including early eviction.
- Keep command text, directory, timing, outcome, and capture coverage in the
  metadata tier. Expire all output excerpts with searchable text, including
  cached command previews. Test metadata-only results and verify that explicit
  purge also removes command arguments and paths.
- Explicit purge applies across all three tiers and all app-managed copies.
  Test each expiry independently, interrupt purge and restart, then rebuild
  the index and verify that purged content does not return.

### Capture and query contention

- On low-end hosts, measure output bytes and event rate, ring drops, disk
  write and sync latency, memory pressure, and index lag under concurrent
  capture, indexing, search, and replay (milestones 1 and 2).
- Use a repeatable mixed workload on a named low-end Linux host. Compare
  terminal latency with capture disabled and enabled. Set user-facing limits
  and an overhead budget after measuring the baseline. Record p95 terminal
  latency, loss by source, p95 short-query latency, and time to first replay
  frame for release acceptance.
- Prioritize capture and terminal responsiveness under contention. Throttle
  index catch-up and expensive searches and replays first, while reserving
  capacity for short indexed queries. If capture still overloads, shed pipe
  output first, then observed PTY output, with managed shells last. Support
  source-specific exclusions and make capture loss and index lag visible.
- Test tiny PTY writes alongside a pipe flood and concurrent search. Measure
  capture loss, terminal latency, p95 query latency, and time to first replay
  frame. Verify that shedding follows the configured source policy.

- Test bursts of tiny writes independently of byte throughput. Measure what
  more ring headroom and bounded same-terminal batching each buy. Preserve
  stream order and prompt delivery, then prefer dropping lower-priority
  sources over filtering by write size. Keep loss visible in recordings.

### Capture exclusions

- Preserve the PTY capture boundary at level `pipes`: a pipeline whose
  processes have a controlling terminal records only what reaches the PTY.
  Add a guest regression with a binary sentinel sent from `cat` to `grep`
  and verify only the visible result is recorded. Cover commands launched
  without a controlling terminal separately, where pipe capture can apply.
- Add daemon policy to exclude capture by executable name or path per source
  (`pipes`, `ptys`, `shells`), with pipe exclusions usable independently.
  For one-off process IDs, bind the exclusion to a process lifetime so PID
  reuse cannot inherit it. Define whether rules match the writer or the
  owning command, how descendants and mixed pipelines behave, and which
  command metadata remains. Apply exclusions before retaining output, and
  verify both copies of a managed terminal honor the configured scope.

### Dashboard process boundary

- Keep the dashboard optional and independently startable as
  `ttx dashboard serve`. It serves loopback HTTP and uses the daemon's scoped
  Unix socket APIs for history and replay. Revisit a dedicated executable if
  packaging, independent upgrades, or a narrower privilege boundary need it.

### Release acceptance gaps

- Keep fast component checks on routine changes. Gate releases on real PTY,
  crash, purge, and input scenarios in the guest suite. Use small fixtures
  with independently specified output, exit status, and excluded bytes.
  Check replay and search against those expectations both before and after
  an index rebuild.
- Show [capture coverage](GLOSSARY.md#language) for requested intervals in
  the CLI and dashboard. Report covered only with affirmative evidence, known
  loss when confirmed, and coverage unknown when evidence is insufficient.
  Report replay expiry and index lag separately.
- Exercise correction rebuilds and interrupted purges in the same recovery
  matrix as daemon crashes, disk-full events, and power loss.
- Verify purge across raw and derived archives, managed copies, and SQLite
  scrub. Document what remains in tombstones, exports, and backups.
- Measure attribution accuracy for marked and unmarked shells, pipelines,
  remote relays, and nested terminals. Verify rollback across recording,
  index, and pinned eBPF format changes on supported hosts.

### Human-curated grouping

Boundary assertions currently merge a command into its predecessor in the same
recording. Terminal ranges and related-command groups each have an explicit
name and type, plus a stable ID that can be queried directly. Test that lookup
by ID survives rename and index rebuild.

Allow duplicate names. Resolve names among groups the caller can see, with
optional type narrowing. If multiple visible matches remain, return their
names, types, and IDs and require a narrower selector. Test that a restricted
group with the same name does not affect lookup.

**Same-terminal activity**

- Anchor a [terminal range](GLOSSARY.md#language) to the recording and its
  start and end positions. Replay the full interval, including SSH or TUI
  output with uncertain command attribution. Show recognized commands as
  annotations. Test that changing command boundaries and rebuilding leaves
  the replay interval unchanged.
- Allow disjoint and fully nested ranges. Derive the hierarchy from their
  boundaries. Refuse a partial overlap and show both conflicting intervals.
  Test nesting, adjacent ranges, and a range that crosses another's end.
- Restore the screen at the range start from retained evidence when possible,
  then play the selected interval. If expiry or a gap prevents reconstruction,
  label the starting screen incomplete and play the retained interval. Compare
  a mid-Vim range with the same starting screen in a full replay.

**Related commands**

- Use retractable membership assertions for explicit named, flat groups. A
  command may belong to multiple groups. Preserve its identity, exit code,
  and output range. Allow commands from any recording or run in the same
  local store. Apply each member's existing access checks. Test a group with
  commands from a managed shell, an observed PTY, and a no-terminal run.
- Check access to the group name separately. Filter members by the reader's
  command permissions before computing counts, search results, or replay
  links. Membership grants no additional recording access. Test that CLI text,
  JSON, and the dashboard reveal neither restricted members nor their count.
- Require group edit permission and command read permission when adding a
  member. Record the actor in the assertion. Test that read-only callers
  cannot add members and that restricted and nonexistent command IDs produce
  the same response for an editor.
- Show one labeled output section per command, ordered by command start with
  a deterministic tie-breaker. Test overlapping commands from different
  terminals to verify that their output stays in separate sections.
- Summarize coverage with counts of covered commands, commands with known
  loss, and commands with unknown coverage. Count each member command
  once, show its status beside its output, and keep expiry and indexing lag
  separate. Test the counts through assertion retraction and rebuild.
- Explicit purge removes affected commands from groups and their output,
  search results, and counts. Preserve the named group even if it is empty.
  Raw replay expiry alone retains membership while command metadata remains.
  Test restart and rebuild with older assertions referring to purged members.
- If a boundary correction removes a command from the derived index, keep
  its membership assertion inactive. Restore membership if the same command
  returns. Test merge and retraction without transferring membership to the
  surviving command. Purge takes precedence over restoration.

The earlier single-parent, expected-parent move, and dependent-retraction
rules are open for same-terminal activity if its design calls for them.

### First-release acceptance scenarios

The [approved stories](DELIVERABLES.md#2-primary-user-stories-and-operational-scenarios)
cover history and managed agent work. The confirmed scenarios below extend
that baseline and follow the [feature rollout](#feature-rollout). Expanded
input stays opt-in until its target-specific gates pass.

| Actor and situation | What they need to do or answer | Current path and gap |
|---|---|---|
| Operator returning to a failed build | Find the right invocation, inspect the error and exit status, and replay the retained interval | Store search, command lookup, and export exist. Find and Inspect brings the evidence and freshness into one result. |
| Person and agent sharing a managed shell | Find the live terminal, follow its output, grant limited control, and hand control back | Managed grants, live follow, and submission exist. Clarify how users see who can type, how the human takes over, and what receipt shows the result of each send. |
| Operator assisting in an unmanaged PTY | Identify the live foreground, authorize control without restarting the program, send a key or bytes, and observe the result | Host-root input can target a foreground shell today. Scoped input to an existing editor or other foreground program is planned and needs its own delivery guarantees. |
| Tool author automating either terminal type | Resolve a stable target, tell which input is allowed, send a bounded request over the Unix socket, and follow output | Existing RPCs cover terminal listing and parts of input and follow. Document capability discovery, refusal and partial delivery, and which interface clients should use. |
| Operator handling a sensitive or expired recording | Tell whether capture missed output, replay expired, or indexing is behind. Purge when required. | Loss and expiry are reported in some paths. Consistent coverage and three-tier purge verification are planned. |

The end-to-end control scenario finds a running build, inspects the terminal's
capabilities, grants temporary control, follows output from a send receipt,
and takes back input while the build continues.

#### Managed human-to-agent handoff

As a person working in a managed shell, I want to let an agent run a build
in that terminal, follow what it does, and take back control without losing
the terminal or the work already done.

Ship the complete workflow in the CLI first. Expose state and takeback in a
shared daemon contract so the dashboard can use the same permissions and
show the same result.

1. Identify the live terminal by ID or visible label. Show its foreground
   activity and the permissions the agent would receive.
2. Default to time-limited shell submission and live follow in the selected
   terminal. Named keys, exact bytes, and retained history require explicit
   permission. Allow the person to limit how far back that history goes.
   Show the permissions and expiry before issuing the grant. The agent
   confirms the target, submits when the line is clear, and follows output.
   Show the send result separately from the build's outcome.
3. Let the person take control back with one action. Disable the agent's
   input and refuse queued sends. Preserve existing read access, running work,
   and history. Make interrupt a separate action, and require an explicit
   regrant before the agent can send again.

Use a guest test with a partially typed human command, a running agent build,
and a queued agent send during takeback. Verify that human input is preserved,
agent submissions and outcomes are attributable, and any rejected send has a
visible reason. Include an agent that holds a lock when takeback occurs.

Fix the retained-history cutoff when issuing the grant. A 15-minute lookback
issued at 10:00 keeps a 09:45 cutoff until expiry. Enforce it in search,
previews, group views, and replay. Test a command crossing the cutoff so
earlier command text or output cannot leak through a derived view.
Allow safely isolated output after the cutoff and label the result as clipped
by the grant. Omit earlier command details and screen state from before the
cutoff. Omit derived output when its sources cannot be safely separated.

#### Assist in an unmanaged PTY

As an operator helping in an existing terminal, I want to identify and
briefly control the foreground application without restarting it or wrapping
the shell. Resolve the live terminal by ID, show and authorize the foreground
target, send a named key or bounded payload, and inspect the receipt and
resulting output if permitted. Explain differences in input arbitration and
delivery guarantees from the managed flow.

Refuse a send when competing human input is detected. Report that unmanaged
input can interleave even when the send is accepted. Keep delivery status
separate from that limitation. Test pending human input at submission and
human input arriving during delivery.

#### Automate control over the Unix socket

As a tool author, I want to resolve a live terminal by stable ID, inspect
what I can do, and handle a send result in code. Use a shared daemon
capability query for direct clients, the CLI, and the dashboard. Report the
terminal type, permitted operations, grants needed, and current foreground
when visible to the caller. Recheck authority and identity at delivery.
Test a foreground change after inspection and verify that no input reaches
the replacement target.

Return a receipt with target, time, and delivery result. Include a follow
position and a link to the resulting command when each is available and the
caller may read it. Treat subsequent output as context unless the system can
verify its association with the send. Test a managed command link and an
unmanaged send followed by unrelated human or application output.

Accept a caller-provided request ID and allow read-only receipt lookup under
the same access checks. Lookup never submits input. If the receipt is
unavailable, report uncertain delivery. Test disconnect after input is
accepted, then reconnect and look up the receipt without another send.

#### Resume work on a host

As a person returning to a host, I want to find the terminal or run where
I left off, see whether work is still active, and inspect recent output
before deciding to follow it. Start from a project directory, terminal, or
run. Show a stable target ID, current activity when known, the latest
retained command and output context, and a way to follow live output.

Open details for one unambiguous match. For several matches, return a short
ranked list with stable IDs, match reasons, activity, and freshness, then let
the caller select a target. Test an active build alongside a more recently
noisy log tail and a finished test run.

`ttx list` and its `--tree` view show live terminals and runs. History lookup and
live follow are separate operations today. Present live observations and
latest indexed history in distinct sections, with the observation time and
index freshness. Show unknown when live evidence is missing. Show observed
background work even when the shell holds the foreground. Test a running
build while the index still reflects the previous invocation, and a shell
prompt with a background build still writing.

#### Investigate an incident across terminals

As an operator starting from a known failure, I want to find nearby activity
and collect relevant commands for later inspection. Pivot from a Find and
Inspect result to commands and terminal ranges within an explicit time
window and local scope. Show why each candidate matched and apply the usual
access checks before listing it. Add related commands to a named group by
explicit assertion. Test a relevant diagnostic on another terminal and an
unrelated backup at nearly the same time. Proximity alone creates no group
membership or causal claim.

#### Verify a purge

As an operator purging a sensitive recording, I want to verify what callers
can still retrieve and whether cleanup finished. Return a content-free,
queryable receipt that distinguishes removal from search, group views, and
replay from cleanup of app-managed copies and index scrubbing. Report cleanup
as pending, complete, or failed. Interrupt purge after the tombstone, then
restart, check the receipt, and verify that rebuild does not restore content.

### Addressable terminal input

- Support both send-keys and send-bytes for managed `ttx shell` sessions and
  unmanaged PTYs. Keep target resolution consistent and use separate delivery
  mechanisms and documented guarantees.
- Accept one bounded payload per send-bytes request. Use the same result
  contract for both paths. Report refusal, a verified accepted byte count
  (including partial acceptance), or uncertain delivery. Never retry a send
  automatically. Acceptance by the kernel or proxy conveys no guarantee that
  the foreground application consumed those bytes.
- Encode mode-dependent named keys only when the terminal mode is known.
  Identify the unsupported key on refusal. Allow callers to supply the exact
  sequence with send-bytes under the same target authorization. Test cursor
  keys in normal, application, and unknown modes on both target types.
- Require daemon-wide opt-in and an explicit, short-lived operator grant for
  unmanaged keys and bytes. Bind the grant to the live terminal identity and
  intended foreground target. Refuse delivery if either identity changes,
  including when a replacement terminal reuses the old PTY number.
- Audit the actor, target, time, request length, and delivery result. Keep
  normal terminal recording rules, including recording echoed output where
  applicable. Test that the audit trail contains no separate payload copy.
- Test both paths for byte and key delivery, target replacement, concurrent
  input, and permission failures. Distinguish bytes accepted by the input path
  from bytes consumed by the foreground application.
- Gate expanded input with `just check`, `just root-smoke`, and dedicated guest
  scenarios under `just kvm-acceptance`. Replace a PTY after authorization but
  before delivery and verify zero bytes reach the replacement. Verify partial
  delivery and concurrent human typing on the unmanaged path independently of
  the managed path, including what the caller sees and what is audited.

### Access workflow

- Follows expanded live input. The design is positions P59 to P66 in
  [`docs/POSITIONS.md`](docs/POSITIONS.md): another program asks for access and a
  person approves from the dashboard, with a touch of an enrolled security
  key in a terminal (also over SSH), or typed at a `ttx shell`; one view of
  what every key and token may do; one command to take a holder's back.
- Not built. It goes past the skeptic before any code.

### Find and Inspect

- Lead with inspecting the latest failed build. Return the matching command,
  directory, exit status, and a bounded verbatim excerpt with its source and
  replay entry point. Show matching lines and context for text searches and
  the retained output tail for command-only queries. Provide equivalent text
  and JSON results. Diagnosis and suggested fixes are outside this workflow.
- Start with explicit selectors for command identity, directory or group,
  failure, and recency. Show the selected scope and what matched. Test that
  a newer failure in another checkout and a command that merely mentions the
  requested invocation cannot silently replace the intended result.
- Return immediately when the index is behind. Label a result “latest indexed
  match,” or report “no indexed match yet” if none is available. Show the
  indexed-through point when known and explain that newer matches may exist.
  Test both outcomes with capture ahead of the index.
- Keep retained text useful when raw replay has expired. Show expiry
  explicitly and measure query latency under concurrent capture.

### Next action

Start milestone 1 on the capture-to-spool path: measure terminal latency
and loss under burst output with pipe output competing. The mixed-load
scenario now prints the kernel's two counts of commands it could not hand
over (argument lists, and commands whose output it could not follow) and
names them when it is short of pipe recordings, so its next failure
explains itself without a reproduction loop.

### Open risks

- The mixed-load guest scenario failed once in 18 runs with 19 of 20 pipe
  recordings, and has not been reproduced. The likeliest cause is a dropped
  argument event, so one command was never followed; a failed follow-map
  insert is the other. Before 2026-11-24 the daemon did not report the
  second at all.
- A caller that execs between its connect and the daemon's accept still
  passes the typed-by-hand check. Closing that needs the kernel to report
  the program at connect time, which it does not.
- Most cleanup bug fixes have no test that fails without them. The eBPF
  changes are verified only by the guest scenarios loading the rebuilt
  object.
- Five review proposals were left unapplied because they change behaviour,
  for example skipping the live-model lock in `issuer_of`, which would turn a
  poisoned-lock error into success.
- A run's listing comes from the daemon's own bookkeeping since it started:
  a command already running at start is in no listed run, and a command
  still running when its run is sealed is listed nowhere.
- Interactive latency, sustained resource budgets, and coverage across
  supported kernels are unmeasured beyond Linux 7.3.3.
- Service keys (2026-11-24) ran against the root daemon by hand on
  2026-11-25: a key exchanged for a token, `ttx send --line` relayed through
  it, `ttx key extend` ending a token that would outlive it, and the use log.
  Add them, and group reporting, to the root run.
- Root's rules (2026-11-25, `[[rules]]` in ttxd.toml; see the operator
  guide): the kernel side (programs held by the file they run, known by its
  superblock's device as the kernel numbers it, its inode number and its
  generation where the filesystem has one; the mark given to what they
  start; a held program's writes taken off the command that started it) is
  verified in a guest on this kernel (`just kvm-acceptance rules`, which
  also shows a same-numbered file on another tmpfs is not held); the
  daemon's markers, the indexer's and search's filters by unit tests. Not
  yet run as root against a real store with an indexer. On a filesystem
  without generations (tmpfs, FUSE), two files on one superblock can share
  a number only after the first is gone, which the minute's pass and the
  directory watch notice. Rules that cannot reach the kernel stop host
  capture (fail closed): the stop is the shared, pinned privacy stop, which
  is not cleared automatically since a fresh load cannot tell what set it;
  recovery is to fix the rules, stop ttxd, remove the pin directory (or
  reboot) and start it. After a program is replaced at its path, a run of
  the new file within the quarter second the directory watch is throttled
  to (plus a loop pass) is not held. Rules are root's, from the file, read at start (no
  reload of the file itself). A terminal span whose held process exits while
  the daemon is down is never closed (the kernel no longer holds it, so the
  next start cannot reopen or close it): the rest of that recording stays
  out of search, fail closed. The task maps (private, dark, held) are sized
  to the most processes there can be when the programs are loaded; a host
  upgraded from an earlier build keeps its pinned private and dark maps at
  their old 65,536 until the pin directory is cleared (a reboot clears it),
  and a full one still stops recording. Deferred: a user's own rules (`ttx rule add`,
  which would need typed-by-hand attestation as a mute does), matching
  scripts by their path (the kernel runs the interpreter; only interpreters
  can be named, with `allow_interpreter`), and keeping `WatchCommands`
  notices of hidden commands from a watcher (the index has none to show).
- Detachable `ttx shell` sessions (the default, see the decision below) take
  attached terminals dark through each client's own untrack; that, and the
  daemon admitting `ttx private` under such a proxy, have not been run as
  root against a real daemon.
- The daemon reports clean-up of deleted recordings' directories only when
  it fails. A deletion cut short by a crash leaves its bytes on disk until
  the next retention pass removes them, and nothing in the journal says
  that happened.

The [discovery backlog](DISCOVERY.md#session-discovery-backlog) holds
additional filters, directory search, launch attribution, and value ranking
for later iterations. Fleet and muxd remain deferred.

## Current component behavior

| Component | Activation and responsibility | Known limits and operator visibility |
|---|---|---|
| Kernel capture and daemon | Starting `ttxd` attaches eBPF hooks and drains terminal and process events into the root-owned store. The system service runs it at boot once enabled. | Ring overruns produce gaps and health notices. `ttx status` shows whether the daemon answers, its level, the past hour's notices, and whether the caller's terminal is recorded. Required capture setup failure aborts startup and is reported in the service log. Serving managed recordings and history through that failure is open. |
| PTY proxy and spool | Invoking `ttx shell` creates a managed terminal. The proxy forwards terminal I/O and hands frames to a bounded spool queue. At a terminal (or with `-d`) the proxy runs detached from it and terminals attach to it (`ttx attach`, one writer, any viewers); with `--fixed`, on pipes, nested in an owned terminal, and for `ttx private` and `ttx shell --agent`, it stays in the starting process. Every command names a running session one way (`session::resolve`): its name, recording id, or a start of its id of 6 characters or more that no other shares; several matches are refused and listed. | The spool can buffer locally during daemon outages. Queue and storage failures can leave recording gaps. A proxy crash can end its terminal. An attach shows output from then on, with no screen replay. When a detachable session goes dark, each attached terminal is shown nothing until its client has untracked it through the daemon. |
| Store and retention | The daemon owns segment commits, expiry and whole-recording deletion. The raw and derived-text targets are configurable, and each kind (shells, ptys, pipes) can have its own cap within the raw cap and a maximum age per segment. Over the raw cap pipes go first, then ptys, then shells. | Targets are eviction thresholds. Active segments, indexes and host logs can add disk usage. Emergency expiry can remove raw before indexing. Raw expiry can make replay unavailable while derived history survives. A managed terminal is stored twice, by its proxy and by kernel capture; once the proxy has closed with its final upload, the observed copy is the first raw to expire over the target, and under the target both stay. |
| Renderer, indexer and history | The daemon can start an adjacent `ttx` binary as its sandboxed indexer. `--indexer` selects it and `--no-indexer` disables it. The worker derives searchable history from recorded evidence. | Results lag capture. Retained evidence and derived archives govern rebuild coverage. The daemon reports indexer failures through health notices. |
| Runs and command output | At level `pipes` (`ttx capture level`), commands launched without a terminal in a login user's session are recorded per launcher under `runs/<uid>/`. What each writes to the file, pipe or socket it was started with is kept beside them, `--output-max` per destination and `--output-cap` per user. `ttx exec CMD` with stdout not at a terminal runs CMD this way, on its own descriptors in a new session, as its launcher (at a terminal it is `ttx shell CMD`). `ttx capture mute` stops recording a launcher. `ttx list` and `ttx list --tree` show the open runs whose launcher still runs, and their commands that wrote in the last ten seconds. | `splice`, `sendfile` and `copy_file_range` are read from the pipe they fill, through the kernel's direct map (x86-64 only; elsewhere those bytes are a gap); `sendmsg`, `vmsplice`, `tee`, pipe-to-pipe splices and io_uring writes are missed (an io_uring splice from a file is kept). A regular file on a local filesystem is also read back, when the command still runs as the daemon takes it up. Kept output is stored as written. Measured 2026-11-22 (1-byte `dd` writes, best of 3, kernel 7.3.3, a second daemon's hooks also loaded, so upper bounds): about +0.17 µs a write not followed, +0.63 µs a followed one. |
| Recording level | `ttx capture level pipes|ptys|shells` changes what the daemon records while it runs: one value in a kernel map between `pipes` and `ptys`; at `shells` the recording hooks are detached and attached again on the way back up, the bookkeeping hooks (new and reaped tasks, terminal release, controlling terminal, PTY owner, job control) staying. `--input on|off` turns typing into observed terminals on or off. Root only; saved in `<data>/settings` ahead of the startup flags; the dashboard's Storage tab sets both for a managing sign-in. | Programs taken over from an earlier pinned start cannot be detached: at `shells` they stay attached and do nothing. A terminal's replay has no mark across a time at `shells`. |
| API and dashboard | The daemon serves its Unix socket. `ttx dashboard serve` starts a separate loopback listener with browser approval. Observed-terminal input also requires typing allowed (`sudo ttx capture level --input on`, or `ttxd --allow-input` at first start). | Session discovery is bounded and can omit older matches. Operator signals include the service log, capture notices, and storage status. |
| Service keys and session groups | `ttx key create` (the sessions' owner typed by hand, or root) stores a key in `keys.pb` in the store, hashed; its holder exchanges it (`ExchangeKey`) for an ordinary token (what the API calls a grant) of at most an hour on one live session in scope, `uidN/key:NAME`, and a holder of another uid has its lines relayed (`RelaySubmit`) to the session's proxy, which checks them as any client's. `ttx shell --group` and `ttx shell --agent --group` set a session's groups; its proxy reports them to the daemon (control op `g`). A group named at create or add takes in its running members except agent-owned sessions, only as the owner confirmed them at a terminal from a dry run (`dry_run`, then `confirmed` with the ids shown; root may `--yes`). A key keeps the bits it was made with for what `ttx key add` names without bits; `ttx key extend` (`ExtendKey`) moves its expiry, at most 366 days from now. See [service keys](docs/operator.md#service-keys-and-session-groups). | Exchange and relay need a root daemon (proxies answer only to root), so tests reach them only in units; the root run has not exercised them. `ttx shell group add` joins last until the daemon restarts. `ttx shell stop @G` and `ttx shell list --group G` read a session's start groups from its registry entry and joins by hand from the daemon (`ListSessionGroups`); without the daemon they match start groups only, and say so. A relayed line reaches only a `ttx shell`, not an agent-owned terminal. `ttx key show` lists recent uses; the host log has every exchange. |

### Decision: detachable shell sessions

2026-11-24, the owner's decision (stage 3 of the terminal-stack work): a `ttx
shell` at a terminal (or `-d`, started detached) outlives it, tmux-style but
one terminal per session and still one proxy process per terminal (decision 9,
muxd still deferred per decision 26). It was opt-in the same day while pause,
untrack and private could not darken attached terminals, and became the
default once they could (below); `ttx shell --fixed`, a `ttx shell` on pipes
or nested in an owned terminal, `ttx exec --pty` and `ttx private` keep the
in-process proxy, listed as `attached (fixed)`, which interactive `ttx attach`
refuses. The proxy runs in a session of its own with no
controlling terminal and serves `<registry>/<id>.sock` (0600; owner, or root by
SO_PEERCRED). Clients relay bytes; the proxy never holds a client's terminal
beyond checking it. The keyboard attestation (decisions 17, 19) moves to the
one writing client and holds only when the proxy itself verified the client's
uid is the owner's, the hello came from the process that connected
(SCM_CREDENTIALS), its executable is the proxy's, and the descriptor it handed
over is its controlling terminal and not one another `ttx shell` owns (whose
proxy's queue could have typed the keys, and which the daemon, finding no
rule-1 relay, cannot ask to vouch); the client is pinned at accept (pidfd, start,
executable) and each read must come from it, and a traced client is never the
keyboard. A client on an agent's terminal (or under an unregistered proxy) may
only watch: agents type through the queue under a token; root types as root (with CAP_SYS_ADMIN,
recorded with bytes, never attested; the proxy cannot read a root peer's user
namespace, which the daemon's `administrator()` also checks). A plain `ttx
shell` nested inside an owned terminal stays in-process and keeps its relay
chain. `ttx private` stays undetachable. Residual, the same class as one
already open: a same-uid process can drive `script -qc 'ttx attach NAME'`
and be the keyboard, as it can type `ttx token issue --proxy PID` into a
`ttx shell` it starts under `script`; closing either needs the daemon to know
which terminal feeds a proxy, not only the proxy.

Privacy in detachable sessions: an attached client's terminal is not a rule-1
relay of the session's pty (the proxy has no terminal), so the daemon's pause,
untrack and private do not reach it. The proxy closes that itself. When the
daemon pauses it, it numbers the dark, tells every client, and passes it
nothing the session does not record until that client says (naming the dark)
that its own controlling terminal is held dark; then it passes it the dark
output and the program redraws. Only a client the proxy pinned, running its
`ttx` on its own controlling terminal, not an agent's, untraced, may say so;
others (root's watchers among them) see nothing until the session is recorded
again. The client holds its terminal dark through the daemon
(`SetTrackingRequest.hold`, authorised as any `ttx capture untrack` is: the
client's owner from that terminal's foreground, its proxy vouching if it is
owned, or root), from a thread of its own, asking again while capture is too
busy. A hold covers the client's terminal and every terminal relaying it, and
is refused for a terminal another program draws through a socket (tmux,
screen), whose client would record it: that client stays blind. While a hold
lasts nothing else tracks those terminals (root's `ttx capture track` and a
relay group's end are refused or left dark; a timed pause's end is deferred to
the hold's); the last holder to let go tracks them again only if the first
hold darkened them and nothing else asked for them dark meanwhile, so a
terminal the person paused before or during the dark stays paused. What a
hold does to the holds is done only once its change is, so a release capture
was too busy for is asked again. A holder that exits holds nothing; a client
killed mid-dark leaves its terminal dark until it is tracked. The daemon no longer refuses `ttx private` as "drawn through a
socket" when the socket's master writer is the proxy the request pauses (the
pty's owner), leads its own session, runs the configured `ttx`, and every
process on a terminal it talks to by socket runs the configured `ttx` too (all
by executable, as a grant's proxy is checked): nothing there shows the session
but `ttx attach` clients, which darken as above. No new party is trusted: the
daemon already trusts that proxy's word on the keyboard. tmux, screen,
containers, and a `ttx` proxy talking to any other program are refused as
before. Residuals: the owner's own client could claim a dark it does not hold
(the same uid can stop the recording anyway); a rule-2 partner of a client's
terminal (a tmux client showing it) keeps recording, as for `ttx capture
pause` in a tmux pane; holds do not survive a daemon restart or a loss of
terminal identity: the terminals stay dark, can be tracked by anyone
meanwhile, and the client's release says the daemon held nothing; none of
this has been run as root.

Prior acceptance runs covered fidelity, correction and rebuild, and selected
recovery paths. The [experiment record](DISCOVERY.md#experiments-queued)
contains that evidence. Interactive latency, sustained resource budgets, and
coverage across supported kernels remain hardening work.

## 1. Original delivery phases

| Phase | Goal | Exit |
|---|---|---|
| 0. Spikes | Answer E1 through E9 with disposable code | Results recorded in DISCOVERY.md; no decision contradicted, or the contradicted decision reopened |
| 1. MVP-0 | Decision 21: observed capture, proxy with input-source tags and arbiter, rendered text with crude search, marker and Enter boundaries, minimal derived commands with assertion-based correction, `untrack` | DW-1 correction and rebuild verified, acceptance criteria 1, 2 (untrack), 5, 6 (daemon crash), 9 |
| 2. Full MVP | Everything in DELIVERABLES.md section 14 | All nine acceptance criteria |
| 3. Fleet foundations | Shipper from the local logs, signed grants, cross-host ids exercised | Deferred; not planned in detail here |

Phase 0 and the first steps of phase 1 overlap: the log format and id scheme are needed by the spikes that keep their output, so they are built first and kept.

### Hardening before feature expansion

Review each component at its boundary with the next one. Record what owns the
state, how much work can accumulate, what happens when a dependency fails, what
the operator can see, and which configuration enables it. Keep a component
disabled until an explicit setting enables it under a documented design.

The current service starts host capture when enabled, and daemon startup
can discover an adjacent indexer binary. Document the migration for
existing installations before changing those defaults.

### Daily-use beta

- History inspection. `ttx browse` and the CLI cover cross-session input and
  output search, recording scope, and lookup by command ID with an indexed
  output preview. The command CLI filters by exit status, directory,
  principal, start time and duration. Output search uses the same filters
  on attributed command-screen snapshots. `ttx export --store KEY --command ID`
  produces a bounded asciicast using exact output coordinates from the index
  and derived archive. The added index table preserves existing
  search history, including rows whose raw segments have expired. Bounds
  identify a shell-marked interval with a reported exit status or a
  recorder-managed Exec/Exit pair. Assertion edits invalidate affected bounds.
  Earlier binaries still read the archive and index. Re-index retained
  evidence after upgrading again to recover bounds an older writer omitted.
  Command export uses a separate RPC and worker entry point. Older
  binaries cannot turn a clip request into a whole-recording export.
  Metadata filter fields are additive on the wire. Generated Rust struct
  literals and patterns can use `..Default::default()` and `..`.
  Requests with metadata filters require acknowledgment from both the daemon
  and its history worker. Existing unfiltered requests work across versions.
  The renderer keeps alternate-screen snapshots when their closing sequence
  spans recorded writes. The next index pass updates retained recordings.
- Live integration. The index keeps a bounded journal of command changes
  using command and recording IDs. It records corrections and removals
  alongside new commands, and invalidates older cursors after deletion,
  an unjournaled write, or pruning past the cursor. `WatchCommands` and
  `ttx watch-commands` expose scoped invalidations and authenticated opaque
  cursors. AES-GCM encrypts the global sequence with an OS-generated key in
  the private index and authenticates the journal epoch and caller scope.
  The daemon rechecks authorization before each delivery. Root can follow
  discovered shells with `ttx attach --observed` and the recording ID
  shown by `ttx list --tree`. The capture loop checks for drops before forwarding
  a batch of output.
- Acceptance. Exercise the install, upgrade, recording, search, and recovery
  workflows on retained data. The automated native-terminal fidelity and
  command-correction checks passed. Interactive reviews are optional, and
  no fixed trial duration applies.

The fleet phase and deferred features remain tracked below and in
`DISCOVERY.md`.

### Local operator dashboard

`ttx dashboard` uses the existing Unix socket and serves only loopback;
`--port` and `--origin` let a TLS reverse proxy publish it under one name. A
root operator approves a browser challenge over a private Unix socket.
Approved viewers can browse and label sessions, inspect command output,
watch activity, and replay recordings. Passkeys are available under a
configured origin. Retention management, deleting a whole session or run
(`--delete`, recorded with the sign-in), and time-limited control of a
specific terminal require separate approval. The dashboard displays capture
notices, effective startup options, and the last retention sample. The
daemon compares retention targets before applying a change, requires
confirmation for decreases, and persists the override under the sweep lock.

## 2. Build order inside phase 1

Each step is usable on its own and is the smallest thing that lets the next step be tested against real data.

1. **Ids and log format.** 128-bit time-sortable ids with host prefix. Segment files: header with format version and terminal id, length-prefixed frames with a CRC each, rotation by time or size, tombstone files. Reader tolerates a truncated final frame. Frames stay opaque bytes (the event encoding, including a distinct resize/termios frame kind, is tagged above this crate), and each segment has a companion sidecar seek index: sparse `(time, byte-offset)` checkpoints the writer records at a stride, letting a reader open a segment partway and replay from an arbitrary point into a fresh terminal, which the deferred muxd consumer needs for replay-as-cold-scrollback (DISCOVERY decision 26) and which asciinema v2 export already implies. Done: `Writer::position`, the `IndexWriter`/`Index` sidecar, and `Reader::open_at`; the sidecar is append-only and rebuildable, so a crash costs a coarser seek, never a wrong read. This is the foundation everything writes to, so it is first and it is tested hardest.
2. **Observed capture.** BPF programs for exec, exit, session change, TIOCSPGRP, termios and resize ioctls, driver-level TTY write with fd stash, master-side Enter timing gated on ECHO. Pinned programs, links, maps, ring buffer, map-based drop counter, versioned event struct. Daemon drains to per-terminal segments and a per-host process segment. `ttx list` and `ttx tree` read the daemon. Done: `ttx-bpf` resolves kernel struct offsets from BTF and loads one object carrying the E2 byte hook and descriptor stash, the E8 handoff hook, and the exec/exit tracepoints; `ttx-capture` is its root smoke test, passed 2026-09-16 (all seven programs attach, both byte directions and all three metadata kinds arrive, counters balance, zero drops). Exec and exit carry ppid, pgid, sid, exit code, and the controlling tty from task_struct (offsets resolved the same way). `ttxd` drains both rings into the store: one protobuf frame (`proto/frames.proto`) per ttx-log segment frame, per-terminal segments keyed by kernel tty object plus boot id, a per-host process segment, a gap frame on every open terminal whenever the kernel drop counter advances between batches, seek checkpoints every MiB, rotation at 64 MiB, flush and sync each second. `ttx dump` and `ttx cat` read segments back; `cat` against `script(1)` is the fidelity oracle. Maps and links are pinned under `/sys/fs/bpf/ttx` (E3 pattern): a restart of the same build takes the rings over, a restart of a different build drains the old rings into the store before replacing the set, and the pin directory carries the object fingerprint that tells the two apart. A fentry on `release_tty` ends a terminal when the kernel frees its tty object, so a reused address is never merged; exit events are emitted only for the thread-group leader. `ttx list` and `ttx tree` read a live model the daemon keeps beside the store (terminals by tty object, processes by pid, seeded from /proc at start, foreground from handoffs, relay rule 1 from the master writer's controlling tty) over tonic on `/run/ttx/ttxd.sock` (`proto/api.proto`, crate `ttx-api`; root-owned, mode 0666 for now, scoping arrives with grants). A terminal keeps its id for the life of its tty object, across an idle close and across a daemon restart: the store replays the host segments for this boot's bindings (terminal frames bind, release frames unbind) and resumes an id only when no release can have been missed. That requires a takeover of the pinned set, a `clean-stop` marker from the previous run (it also carries the drop counts already accounted for, so a takeover does not re-report them), fully readable host segments, and no meta-ring loss, checked again at the moment of each resume; any other case, including a replaced build, ends every terminal and mints fresh ids. Host segments are kept per boot (`host/<boot id>/`), so a restart replays only this boot's (an upgrade from the flat layout splits each live terminal into a new id once); a second daemon on the same pin directory is refused by a root-only lock in `/run/ttx`, keyed by the normalised pin path and held for the daemon's life. Known limit: a torn host segment voids resumption until the next boot. Event version 2 (built 2026-09-18, root run pending): a terminal is named by the pair's slave tty object on every path, so both directions of one pty land in one terminal (version 1 keyed master writes by the master object and split each pty in two); every byte header carries the slave's `c_lflag` and window size, from which the store writes a state frame when a segment opens and on each change, which covers resize and termios without hooking their ioctls and survives restarts with no kernel-side state; input frames keep byte and line-end counts only, withheld at a no-echo canonical prompt; a fentry on `__proc_set_tty` records a session leader acquiring its controlling terminal. Relay rules 2 and 3 (built 2026-10-24, root run pending) are derived at listing time: rule 2 (`socket`) when the foreground on A holds a unix socket whose kernel peer (sock_diag `UDIAG_SHOW_PEER` on a socket connected to the kernel, holders from `/proc/<pid>/fd`) has no controlling tty and whose nearest master-writing ancestor, itself included, writes B's master and not A's, which covers tmux, zellij, and conmon and refuses an emulator holding both terminals or a server started under it; two candidate terminals (two clients of one server) derive nothing, and the relation is per server, so panes of a detached tmux session read as relayed by whichever client is attached; the socket snapshot is taken one at a time and reused for a second, since the API socket is open to every user; rule 3 marks A's foreground command when it is on `--relay-commands` (default ssh, mosh-client, telnet, et, kubectl) as a weak relay with no far side; the foreground falls back to the census `tpgid` until a handoff is seen. Both see only the daemon's own pid and network namespaces.
3. **Proxy.** `ttx shell`: PTY pair, raw mode on the outer side, resize and signal forwarding, bidirectional capture with direction and source tags, local spool in the same segment format, non-dumpable, reconnects to the daemon. Relay relation recorded so the outer observed terminal is marked relayed. The queue, grant, and recording core is a library that does not own its process and returns errors rather than panicking, so the deferred muxd consumer can link it in-process for 300 sessions without inheriting the per-window blast radius decision 9's separate proxy process avoids (DISCOVERY decision 26); PTY ownership is the layer above, either this standalone process or an in-process task muxd drives. Built 2026-10-24 (unprivileged runs only): `ttx shell [command...]` opens the pair with the outer termios and size, runs the command (default `$SHELL`, with `TTX_TERMINAL` set to the owned terminal's id) as a session leader on the slave, puts the outer terminal in raw mode, forwards resizes, and on SIGTERM, SIGHUP, SIGINT, or SIGQUIT to itself, or a broken outer side, hangs the command up and closes the recording rather than dying; it leaves with the command's exit code (128 plus the signal). In local-file mode the spool is `$TTX_SPOOL/<terminal id>/`. Managed spools use anonymous files in the same segment format: a terminal frame (inner pts index, boot id, proxy pid), output, input, state on each change of the slave's line flags or size, and the exit; a bounded queue and writer thread keep the keyboard off the disk path, and refused or failed frames become a gap once writing works again (`ttx_log::Rotating`, shared with the daemon, abandons a segment after a failed write so a torn frame never hides what follows). Input is recorded as counts and line ends with its source, never the bytes: the proxy reads keys before the program does, so it cannot tell a password typed ahead of `read -s`, or typed into a raw-mode no-echo prompt, from a command (DELIVERABLES section 8); the `admitted` field waits for a gate that can. PTY calls use libc, as the rest of the workspace does, rather than rustix. The recording core is the `ttx-proxy` library (spool, submission queue and line tracking, the daemon's control socket), which owns no process and returns errors rather than panicking; `ttx shell` and `ttx shell --agent` are the PTY-owning layer above it (decision 26). The daemon takes owned recordings into its root-only store, per uid (decision 22; DELIVERABLES section 9, "daemon ingests spool on return"): on a thread of its own, so no spool can hold up the rings, every ten seconds it finds each live proxy's spool from the proxy's environment, read through the proxy's `/proc/<pid>/root`, and appends what has grown to `<data>/owned/<uid>/<terminal id>/`: at most 8 MiB a pass across all spools, a different spool first each pass, one walk per spool directory however many proxies share it, and nothing past 8 GiB of disk (blocks plus a charge per file, charged as each file is taken within a pass) or 100,000 files per uid, visiting at most 20,000 entries per directory level per pass; each distinct refusal is logged once, at most 32 per uid. It takes only terminal-id directories and regular files the proxy's uid owns (the final component opened with `O_NOFOLLOW`, ownership checked on the open file), never root's spools, and leaves alone, with a bounded report, a file that shrank or whose last-held bytes changed. What it takes is what the user's proxy wrote: user-asserted bytes, kept root-only. A spool written while the daemon was down is taken in once a proxy using it runs again. Index either the spool or the store copy, not both. The spool path is opened with `openat2(RESOLVE_IN_ROOT)` against the proxy's own root, so `..` and absolute symlinks cannot leave a container's root, and below it every directory and file is opened by descriptor relative to its parent with `O_NOFOLLOW`, so nothing renamed or swapped for a link after a check leads elsewhere. Known limit: a process named `ttx` is believed to be a proxy. The interactive E5 walkthrough is optional for beta acceptance.
   With an explicit `TTX_SPOOL`, a closing `ttx shell`, `ttx exec`, or agent terminal offers its spool directory descriptor to the daemon's `QueueOwnedSpool` RPC. The daemon opens it from the authenticated peer's process and queues it for the existing bounded mirror pass. The caller keeps the descriptor open through the reply and waits at most 250 ms. A pass can resume a queued copy after exhausting its byte budget or hitting a full disk. If the handoff is unavailable or the daemon restarts before copying, the recording stays in the local spool for the next proxy using it. The v1 wire addition needs a new method in generated Rust `Ttxd` server implementations.
   By default the proxy sends producer-synced anonymous files to the daemon through `CommitPrivateSegment`. It authenticates the socket peer with `SO_PEERPIDFD`, confirms the recording with the configured proxy on first commit, and persists that binding for same-boot daemon restarts. A reply acknowledges only durable data and index prefixes within the requested lengths. Each call shares the owned storage quota and copies at most 8 MiB. The uploader must keep its descriptors through acknowledgement or expiry, finish each sealed segment before sending the next, and serve Control during the first commit. This v1 addition requires a new method in generated Rust `Ttxd` implementations. The uploader runs independently of the writer and starts after the PTY fork. A closing proxy restores the terminal, closes the queue and observers, and waits for acknowledgement while still answering the commit-only Control request. Ctrl-C during the wait discards any uncommitted tail with a diagnostic. The proxy keeps the command's exit status. Once the writer has synced its final data and index and all commits are acknowledged, the proxy calls `FinishPrivateRecording`. The original bound producer can retry this call. It durably closes the recording under the same lock as segment commits, so later writes cannot change the completed prefix. The daemon watches authenticated producer pidfds and restores watches at startup after checking the boot ID, PID and process start time. Startup also closes recordings whose producers have already exited. The retention sweep checks for exits when a watch is unavailable. When an authenticated producer exits before confirming completion, the daemon stores an interruption status and emits a host-wide health notice. Whole-recording asciicasts place the interruption marker after the retained output without inventing a lost-byte count.
4. **Rendered text and index.** Ingest replays output through a terminal emulator, emits committed lines, chunks and hashes them into the derived-text log, and loads SQLite with FTS. `ttx search` over text. Built 2026-10-24 (unprivileged): `ttx-render` binds libghostty-vt (the E6 build, found through `GHOSTTY_OUT`, default `~/work/sandbox/ghostty/zig-out`; the workspace gate now needs it) behind a `Render` trait; a line is committed when it scrolls off the primary screen (scrollback is harvested every 4 KiB fed and erased out of band, never by writing into a stream that may be mid-sequence, so memory stays bounded; a row that soft-wraps into the screen is carried into the next text so a long line is never split, and feeding a stream in pieces cut at any byte gives the same text as feeding it whole), the alternate screen is snapshotted just before a program leaves it, and the screen left at the end is the last text (a stream ending on the alternate screen gives that screen and then the primary one). When retained evidence spans explicit OSC 133 boundaries without a gap, ingest can also index newly visible primary-screen lines under that command across raw rotations. It accounts for the earlier lines using the renderer's scrollback and the screen at each boundary. The derived-text log keys these chunks by both evidence frames so an upgraded archive can keep them through eviction and rebuild. `ttx-index` holds BLAKE3-addressed chunks of up to 32 lines in SQLite with FTS5 (WAL), one chunk per distinct text and one reference per sighting (terminal, kind, time range). `ttx index <dir>...` re-renders each terminal whose segments changed (daemon `terminals/` and proxy `owned/` directories alike) and `ttx search <word>...` lists hits newest first with the match marked. Each reference also names the output frame its lines began in (segment and byte offset), and `ttx search` prints `ttx cat --from <offset> <segment>` to replay from there (acceptance criterion 5's replay); the index's schema is versioned and an older one is rebuilt, never migrated. Deferred to phase 2, where retention makes them matter: the derived-text log (the index holds the text until raw bytes can expire), incremental rendering (a changed terminal is replayed from its first segment), and indexing from the daemon as segments are written.
5. **Boundaries and derived commands.** OSC 133 and OSC 7 parsing, kernel handoff boundaries, Enter-after-quiet with rendered-line text and the relay foreground list. Derivation function with precedence, provenance, start-boundary ids. `ttx commands`, `ttx assert` for merge, split, and reject boundary. First slice built 2026-10-24 (unprivileged), revised after a skeptic pass: `ttx-model` holds a streaming OSC 133/OSC 7 scanner and a pure deriver; `ttx index` runs both in the same replay as the renderer and materialises submissions and commands in the index beside the text, replaced per terminal. Evidence coordinates are (segment id, frame byte offset, byte within the frame), resolvable through the seek index; ids are the start coordinate's hash under its wall-clock millisecond (decision 16; the rule version is provenance only), and a submission's id comes from its carriage-return input frame (decision 25a). Every return outside a full-screen program is a submission whose text is the line the cursor leaves at the next line feed (keys and their return often arrive in one read, before their echo); commands come from OSC 133 C to D only (`osc133`), with text from the marker's own command line (fish 4.6 sends `cmdline_url`, checked) or else the submission's line, the exit the shell reported, and the OSC 7 directory. The scanner resets on a gap frame or on a torn segment that another follows (a live segment's tail is torn as a matter of course), which also ends an open command without an outcome; it skips DCS, SOS, PM, and APC payloads as the emulator does. A return typed while an earlier one still waits for its line (typeahead) gets no text, and returns from before a command started that it did not claim (continuation lines, heredocs, typeahead) are linked to nothing rather than to the next command. The index key includes the rule version, so new rules re-derive every terminal. Deviations, until the host's foreground facts arrive: every return outside a full-screen program is a submission, including input to a foreground child (decision 25b counts only returns while the shell holds the foreground, so these ids will thin out); the prompt (the line as it stood at OSC 133 B) is cut from the front of a submitted line, so without a marker command line the text is what was typed (decision 25e), though on an unmarked shell it still carries the prompt. `ttx commands` lists them; a `ttx search` hit on committed lines names the command running when they scrolled off (approximate: lines are dated by when they left the screen, not when printed). Weaker methods built the same day (rule version 2, unprivileged, synthetic host segments): `ttx index` on the daemon's `terminals/` also replays its `host/` segments, binding tty objects to terminal ids through terminal and release frames, and merges each terminal's exec, ctty, exit, and handoff facts into its replay by time; on a terminal with no markers a return while the session leader holds the foreground (or no handoff was ever seen) starts a `fg-shell+CR` command that ends when the foreground returns to the shell after leaving it, or at the next such return (builtins), and takes the decoded exit status of its job when the job was a single process (the first process group other than the shell's own to exec, so a prompt's `$(...)` never supplies it, and a pipeline gives none because its status is the last member's); `exec ssh` in place of the shell counts as a relay; a return while a listed relay client (ssh and the rest of the shared `RELAY_COMMANDS`) holds the foreground starts a `quiet-after-CR` command; a return typed to any other foreground child is only a submission, which narrows the 25b deviation to unmarked terminals with no host facts (owned spools). Host facts about a tty that arrive before its terminal frame (the session leader's exec and ctty always do: the store writes the binding at the first byte) wait for that binding. Markers that come from a child of the session shell (a nested fish, ssh to an integrated host) stop counting once the foreground is back with the session shell, and returns typed to a child of a known shell are never left for a later marker to claim. Known wrong commands of this slice, until prompt shape or OSC 133 settles them: on an unmarked shell a blank Enter is a command whose text is the prompt, each PS2 continuation or heredoc line is its own command (E10), and a `read` or a picker that does not hand the foreground over (fzf `--height`, Ctrl-R) reads as the shell's; a `fg-shell+CR` session leader that is not the shell (sudo's `use_pty` monitor) yields no commands; facts and frames are merged on wall-clock time, which a clock step between daemon runs can misorder (the merge should key on boot and monotonic time); a reboot that reuses a tty object address with no release in between can credit the new shell's first facts to the old terminal. The index key includes the terminal's fact count and last fact time, so late facts re-derive it. `ttx assert reject|merge <command>` and `ttx assert split <submission>` (ids from `ttx commands` and `ttx submissions`) append an assertion frame (kind, terminal, evidence coordinate, uid, reason) to an assertion log beside the index; derivation applies them in order after the rules (a rejected start yields no command, a merge folds a command into the one before, a split starts an `asserted` command at that return and ends the one it fell in), and the index key counts them, so a correction survives every re-derivation. Assertions carry ids; `ttx assertions` lists them and `ttx assert retract <id>` supersedes one (an assertion is never edited or deleted; a retraction is final, and assertions made before ids existed cannot be retracted), and the index key counts every assertion ever made about a terminal. An agent's assertions carry its principal (built 2026-10-25): with `TTX_GRANT` set, `ttx assert` asks the daemon (`WhoHolds`) for the grant's principal, which answers only a process of the grant's uid while it is live, and records it on the assertion (`ttx assertions` shows `as uid1000/claude`); an unusable grant is an error, never the human's name. For managed command history, root can point `ttx assert --db` at the store index. Its assertions use the full `owned/<uid>/<id>` key, and the daemon applies them on its next index pass. Observed and standalone assertions use the bare terminal ID. An `osc133` command closed by a new prompt without a D takes its job's exit from the exit frames; the foreground is forgotten when its group's leader exits with no reclaim (E10's backstop, so the next return is the shell's again); and host gap frames end every bound terminal's open command.  Owned terminals recorded twice (the daemon also observes each proxy's inner pty): `ttx index` treats the spool as the recording when both are indexed in one run, leaving out a daemon terminal whose first master writer is a proxy pid that some spool's terminal frame names under the same boot id; the observed copy stays on disk and in `ttx cat`, only the index skips it (confirmed by the user 2026-10-25: the spool is canonical).
6. **Arbiter and `untrack`.** Input arbiter in the proxy with a harness-driven submitter; `ttx untrack` and re-track with markers and keyboard-side attestation in its simplest form (invoking execution is in the foreground of an owned terminal whose last input was keyboard side). Submission queue built 2026-10-24 (unprivileged): each `ttx shell` listens on `$XDG_RUNTIME_DIR/ttx/<terminal id>.sock` (directory 0700, peers of another uid refused, one length-prefixed protobuf request and reply per connection, `proto/queue.proto`) and `ttx submit [--principal NAME] [--wait SECS] <terminal> <text...>` asks it to type one line. The proxy types it only when the line is clear: the slave's foreground (`tcgetpgrp` on the master) is the shell, its OSC 133 marks show a prompt waiting for input (B, no C since) with nothing typed at it, and the keyboard has been quiet 300 ms; a non-shell foreground is refused at once with its name (decision 18), a terminal whose shell sends no marks is refused (line state unknown), and a busy line is waited out up to the client's limit; the keyboard is never delayed, and the injection is recorded as input with source `queue`, the principal, and the bytes (a submitted line is the agent's, not a typed secret). `ttx untrack [ptsN] [reason]` and `ttx track [ptsN]` (built the same day, root run pending): a pinned `UNTRACKED` hash map of slave tty objects is checked first thing in the `pty_write` hook, so an untracked terminal's bytes in either direction never leave the kernel (counted as `untracked skip`). The drain loop alone changes the set, so a change is ordered against the bytes around it: untrack inserts, drains the rings, then writes the `untracked` marker; track writes `tracked`, then removes; a full map refuses the untrack rather than marking one that did not happen. A rule-1 relay partner goes with the target (the outer terminal of a `script`, `sudo`, or `ttx shell`, and the inner one), since its other side shows the same screen. Markers (kind, uid, reason) go to the terminal's segment when open and to the host segment always, and `ttx index` treats `untracked` as a gap. The set is carried across a daemon replace (another build, an incomplete pin set; a set from before untracking existed is still drained and replaced), failing closed if it cannot be; Who may: root names any unambiguous pts; anyone else changes only the terminal its own process runs in, taken by kernel object from the live model (so a pts number never crosses devpts namespaces), from its foreground, and only terminals whose session leader runs as the caller's uid, relay partners included (no device path is consulted, which a private devpts mount could fake); the authorization runs in the drain loop after the caller's own exec has been drained, the reply lists every pts changed, and partners come back with a `tracked` marker when the target is tracked again or ends; the kernel itself drops a released tty object from the set in the release hook, so a release the daemon misses cannot leave a reused address dark; the proxy's queue refuses lines that run `ttx untrack`, `track`, or `private` (a text check, best effort). Processes stay in `ttx tree`, which marks the terminal untracked. Keyboard-side attestation, simplest form (DISCOVERY, Actors): every `ttx` proxy serves an abstract control socket `ttx-proxy-<pid>` to root only (protocol in `ttx_api::proxy`); the daemon connects without blocking and believes an answer only when the listener's credentials are that proxy pid's, since anyone can bind an abstract name. A terminal is owned when its session leader's parent is a `ttx` proxy (known from the moment the command starts) or a proxy writes its master; for a non-root caller the target's proxy must attest that the caller is in its foreground and its last submitted line (a keyboard read carrying a return, so replies the outer terminal sends cannot count) came from the keyboard, and the proxy of each owned terminal relaying the target must attest the same of the relay process bridging the two (its foreground is that process, not the caller); terminals the target relays only follow along; an owned terminal whose proxy does not answer is refused. An agent's own terminal never attests (every command there came from `ttx run`), so an agent cannot untrack it, and the queue refuses privacy commands besides. On untrack every owned spool is paused first, all or none, before the kernel filter goes on; on track the filter comes off, then the spools resume (one that does not answer stays paused); while paused a proxy records markers and content-free facts only (a program's name, its exit, input counts without bytes); an untrack that fails after the pause resumes every spool it paused. The proxies are asked outside the live model's lock. Known limits: an agent CLI the human started in an owned terminal's foreground runs its children there after the human's typed line, so a `ttx untrack` it spawns passes; on a terminal with no proxy (an observed kitty window) the owner uid in its foreground stands in, so an agent running there unproxied, or a line typed into the human's foreground by other means than the queue (tmux send-keys, kitty remote control), passes; rule-2 partners (a tmux client's pts for an untracked pane) keep recording; an idle-closed terminal's marker lands only on the host segment; a daemon run with `--no-pin` keeps no set across restarts. Not yet: grants and daemon-issued principals (decision 19). Agent-owned terminals (built the same day, unprivileged): `ttx shell --agent` holds a pty with no shell, keeping its slave open between commands, and `ttx run [--principal NAME] <terminal> -- <argv...>` asks it to execute that exact argv (resolved to an absolute path before the fork, from the caller's directory, and run there with `execve`) as the session leader on the pty, one at a time, with `TTX_PRINCIPAL` set to the submitter (decision 25c); every step of the child's setup reports failure through an errno pipe, so a command that could not start is refused rather than reported as having run. The client leaves with the command's exit code (125 or 127 when it did not run, as env(1)), and the spool links the submission (source `queue`, principal), an exec frame with the exact argv, directory, and resolved path, the output, and the exit. Keys typed while nothing runs are dropped rather than left for the next agent command; a headless proxy writes stdout without blocking; on SIGTERM the running command's group is hung up and, after two seconds, killed, and its exit is still recorded and answered (decision 18; DELIVERABLES "agent submits on its own terminal"). A line submitted to an agent terminal, or argv to a human's, is refused. `ttx index` derives each agent run as an `exec-argv` command from the spool (text from the exact argv, start at the exec frame, exit from the exit frame) attributed to its principal, and a line the queue typed into a human's terminal gives its principal to the submission and so to the command that claims it; `ttx commands` shows the principal (acceptance criterion 7: "attributed to the agent"). `ttx run --env NAME=value` sets variables for the command, and a `ttx run` that goes away (Ctrl-C, a dead agent) hangs its command's group up. Not yet: the daemon's grant naming an agent terminal's owner (decision 19 defaults).

### Phase 2 (started 2026-10-25, decision 29)

1. **Grants (decision 19), first slice.** The daemon keeps grants in memory, and since later the same day in `<data>/grants.pb` too (root's alone, written atomically whenever they change, token hashes only), reloaded by a restart on the same boot with their locks (another boot's name dead proxies, as do grants of proxies that ended while the daemon was down, dropped at load; an unreadable file loads none, and a write that fails removes the file, both failing closed; a grant issued just before a crash can be kept without its audit marker;  every issue and revocation is audited as a `grant` marker in the host segment; only a token's BLAKE3 hash is kept; a grant lives at most a day, and a uid holds at most 64 live ones). A grant names a principal derived under the issuer (`uid1000/claude`: a holder cannot pass for another actor or user), bits from `l`, `r`, `w`, and `x`, an expiry, and the one proxy it is for, by pid and start time (a reused pid is another process). `ttx grant [--bits x] [--ttl 1h] [--proxy PID] <name>` issues one, its token on stdout only when that is not a terminal (`export TTX_GRANT=$(ttx grant ...)`: on a terminal it would be recorded): root names any proxy (the grant is that proxy's user's, issued by root); anyone else only from a terminal under `ttx shell`, running the same `ttx` binary as its proxy (an agent calling the API itself is refused), whose proxy attests strictly that the command was typed there (`ATTEST_STRICT`: its parent is the shell, it leads the foreground job or is the shell's own `$(...)`, and it started after the last return submitted to the shell from the keyboard; a return typed to a running program does not count, and a queued line clears it), and only for a proxy of their own uid. `ttx grants` lists a user's grants, `ttx revoke <id>` revokes one (its owner or root). The daemon's `CheckGrant` answers only the process the grant names (pid, start time, and uid). Every `ttx submit` and `ttx run` carries a grant, from `TTX_GRANT` only (an argument would be world-readable and recorded); the proxy has the daemon check it on a thread of its own, never on the keyboard's loop, and again the moment it would type or run, so a revocation or expiry in between holds (bar the last loop turn); no daemon means no injection; the principal recorded is the grant's, never the client's; every refusal is recorded as a `refused` marker with nothing of the token; and `TTX_GRANT` never reaches the shell's or a command's environment. What a grant does not stop: a same-uid process can still type into the human's terminal by other means (`tmux send-keys`, `kitty @ send-text`, its own processes); a queued line can leave shell state behind (`read; ttx grant ...`, a function, `PROMPT_COMMAND`) that runs `ttx grant` on the human's next return and passes the strict attestation (the queue refuses only the direct form); so a grant buys attribution and an honest channel, not containment; and the user's spool and local index remain readable by processes of that UID (decision 22's socket-only history requires a write-only spool). Attenuation (built later the same day): `ttx grant --from-env [--bits x] [--ttl 10m] <name>` narrows the grant in `TTX_GRANT` for its holder to pass on (a sub-agent): some of its bits, for no longer than it lives, on the same terminal, named under it (`uid1000/claude/tests`), audited; never deeper than four; revoking a grant revokes everything narrowed from it (freeing any lock they hold), a preemption bars the holder's whole subtree from locking, a child expires no later than its parent, and revoked grants count against the uid's cap until pruned (so narrowing and revoking in a loop meets the cap). Locks are per grant: a parent's lock refuses its own children too. The agent terminal's own grant at creation (built later the same day): `ttx shell --agent --grant NAME`, typed at a human's `ttx shell` (attested as any grant's issue), grants the new agent terminal `x` for a day and leaves the token in `$XDG_RUNTIME_DIR/ttx/<terminal id>.grant` (0600; never on the terminal, where it would be recorded), revoked and its file removed when the terminal ends (a same-uid process could read the file, as it could the agent's environment). Raw input, the `w` bit (built later the same day): `ttx submit --raw <terminal> <keys>` (escapes `\r`, `\e`, `\xNN`) types the bytes as they are once the keyboard is quiet, whatever the line shows (an answer to a program's prompt, a control key), for a grant holding `w`, checked and rechecked as `x` is, one answer a submission (nothing after its first return), refused while a password is read (canonical, no echo) and, best effort, for a privacy command's text; a line raw keys touched stays unattested (the human's return on it vouches for nothing) until it has run; an `x` line is not typed onto it; locks hold `w` as they do `x`, and a grant holding either may lock; an argv always needs `x`; recorded as queued raw input under the grant's principal, its bytes kept and its returns counted. It reaches whatever holds the terminal (a `sudo -i` shell, an `ssh` session), as same-uid `kitty @ send-text` could; tested in the queue. Existing local spool files remain readable to processes of the same UID. Decision 22's socket-only enforcement still needs a spool that the UID cannot read.
   With `TTX_GRANT` set, `ttx search --store` calls `SearchGrantedStore`. The daemon checks the read bit, holder UID, expiry, revocation, and the proxy's PID and start time. The proxy must run the configured `ttx` indexer executable. It identifies its owned recording over its root-only control socket, and the daemon searches only that recording. The daemon checks the grant again before returning results. Restart the daemon and proxy with the upgraded binaries. Older daemons return an unsupported RPC and older proxies do not advertise the recording ID. The v1 wire change is additive. Rust implementations of the generated `Ttxd` server trait need the new method.
   `ttx export --store <recording key>` streams asciicast v2 through `ExportStore` using the same grant or keyboard authority. Search advertises `--segment ID --from OFFSET` for a retained frame. If matching text spans raw rotation, it advertises an inclusive `FIRST..LAST` selector and applies the offset only in the first segment. Expiry anywhere inside the selection blocks replay. Earlier clients omit range links, and earlier daemons reject a range selector. The additive API and archive fields require updates to exhaustive Rust struct literals. That clip carries a partial-recording marker. When earlier size state is unavailable, the cast starts at the default 80×24 until a resize supplies the actual dimensions. The sandboxed child snapshots segment lengths before playback and can continue while bytes are flowing. The daemon stops stalled transfers after 60 seconds without progress. Older daemons keep the existing path-based replay hint. Rust implementations of the generated server trait need the new method.
   `ttx commands --store` lists the latest 50 commands with recording keys, in chronological order. `ListStoreCommands` uses the same live read grant, keyboard owner, or root authority as search. The sandbox queries a read-only SQLite handle and filters eligible recordings before the row limit. The daemon rechecks tombstones and grant lifetime before returning rows. Raw expiry preserves derived command history. The v1 wire addition needs a new method in generated Rust server implementations.
   With `TTX_GRANT` set, `ttx attach <terminal id>` calls `WatchLive` and requires `l` for that exact live owned proxy. It forwards new output only. The daemon checks the token before forwarding chunks and every 100 ms while idle. The proxy skips paused, untracked, and private output. Resuming capture withholds queued master output until it has drained. A slow reader or a cut stream receives an error while the terminal continues. Local attach without a grant still reads the existing user spool. The new RPC is wire-additive and generated Rust server implementations need its method and stream type.
2. **`ttx private` (acceptance 7; 8 in part).** `ttx private [command]` runs a shell (or the command) under a proxy that keeps nothing: no spool, no segment, no queue for submissions. Its terminal starts with echo off, and its first process is `ttx __private`, which asks the daemon to untrack it (`SetTracking` with `private`) and only then turns echo on and execs the shell; refused, or no daemon, and it exits with "no shell started" and nothing ran, so typeahead is neither echoed nor run before the terminal is dark. A private untrack takes, besides the terminal and its relay partners, every terminal outward that shows it (relaying it, or running its proxy) out to the keyboard: `ttx private` in a `ttx shell` in kitty darkens all three, since each proxy copies the screen it runs. The daemon refuses unless it finds the terminal `ttx private` was typed in (a proxy it does not recognise, or no terminal at all, fails closed), none on the walk is drawn through a socket (a tmux, screen, or zellij pane, a container: the walk cannot follow it to the keyboard, so run `ttx private` outside), the private proxy leads that terminal's foreground, every terminal is the caller's own session, and the proxies vouch: the private proxy once for its bootstrap, the terminal it was typed in strictly for the private proxy, and each further one for the process bridging it. Untracked, the kernel drops the terminals' bytes and the daemon their process events (a plain untrack keeps those; across a daemon restart every inherited untracked terminal is treated as private until it ends or is tracked, failing closed), bar the release that ends them; owned spools on the way pause, and when the private terminal ends the others are tracked again with a marker and their spools resume (a terminal already untracked on its own stays so). What is recorded: the `ttx private` command line in the outer terminal, the exec of `ttx __private` before the untrack lands, and an `untracked` marker per terminal with the reason `ttx private` and the private flag. Dumps and asciicasts label the flagged marker `private`. The stored tracking kind keeps the interval a gap for earlier indexers. A terminal opened inside the private one is private too (built later the same day, kernel side unverified until the root run): a private untrack marks the private terminal itself heritable in the kernel's set (the terminals outward that show it go dark plainly), and the controlling-terminal hook makes a terminal whose new session leader's direct parent sits on a heritable terminal private too (`sudo` with `use_pty`, `script`, a nested pty program), telling the daemon in the event, so the daemon keeps its process events off the record and its mirror of the set learns it on the kernel's word, not its own model's; its release clears it. From the moment its leader takes it: bytes on the new pty before then (typeahead `script` relays before its child takes the terminal) are captured, and a pty no session leader takes is never private. Since 2026-11-21 a private terminal's processes are marked in the kernel as they are made, and a child keeps the mark when it leaves the terminal: a `setsid` child, a `setsid script`, a `tmux` or `screen` server started there, and every terminal one of them goes on to lead are private, with no process event naming them. The mark lasts the process's life, so it outlives a later `ttx track` of the terminal, and a tree that had already left its terminal when this build first loaded is not marked. Still tracked: ptys systemd makes (`run0`, `systemd-run --pty`) and `ssh localhost` (sshd makes the pty), whose processes descend from a daemon and not from the private tree. `ttx shell` and `ttx private` refuse to start inside one (by `TTX_PRIVATE`, which a program started from the private shell and outliving it carries too). No private-interval marker yet beyond `untracked`/`tracked`. Verified without root: a missing or refusing daemon starts no shell and keeps no spool, and no proxy starts inside a private terminal (`crates/ttx/tests/it/private.rs`); the untracked path itself waits on the root run.
3. **Pause and resume (acceptance 2, second half).** `ttx pause [ptsN] [reason]` and `ttx resume [ptsN]` are `untrack` and `track` with their own markers, `paused` and `resumed`, so the interval reads as a pause: the same kernel filter, relay partners, authorization and attestation, owned spools paused and resumed, process events kept, and `ttx index` treats `paused` as a gap as it does `untracked`; the queue refuses both as privacy controls. One state underneath: `ttx track` ends a pause and `ttx resume` an untrack, each marked by the command that ended it. `ttx pause --for 10m` (built later the same day): the daemon ends the pause itself when the time is up, as root would, only if the terminal is still the same kernel object led by the same uid; any later change to the terminal (a resume, another pause, an untrack) or its release ends the timer; a terminal already dark (untracked, private) refuses a timed pause, whose end would lift that; timers do not survive a daemon restart (the pause then stands until resumed). An owned terminal's own spool marks a pause `paused` and its end `resumed` too (the daemon tells its proxy which it is); a pause local to the proxy alone, with no daemon (decision 21's sketch), is not built: the kernel would go on capturing the pty; the root run verifies it with untrack.
4. **Deleting an owned recording (decision 13, first slice; skeptic- and reviewer-checked 2026-10-25).** `ttx delete <terminal id>` deletes a whole owned recording's owned copies: the proxy's spool as the daemon mirrored it (`owned/<uid>/<id>/`), then the proxy's spool itself and the user's default index. Each directory keeps only a `TOMBSTONE` file (who, when), written and synced before anything is removed; a deletion an error or a crash interrupted is finished by the next `ttx delete` of it or at daemon start. The daemon deletes under the mirror's lock (a pass and a deletion wait for each other) and the mirror never copies into a tombstoned directory, so nothing comes back; only then does the client tombstone its spool and take the terminal out of its index, with SQLite `secure_delete`, an FTS `optimize`, a `VACUUM`, and a WAL truncate (an error, not a claim, when another process holds the index open), so the text is in no page of the database or its log; `ttx index` forgets any tombstoned terminal it meets. Who may: the owner, by hand, attested as a grant is issued (`ATTEST_STRICT` from their `ttx shell`'s proxy, the same `ttx` binary), or root (refused when two uids hold the id: a spool can name any id); refused while a process of the owner's runs at the recording's proxy pid. Every deletion, and every refusal past the attestation, is a marker in the host segment; a deletion a busy index stopped is scrubbed again by the next `ttx delete` of it; the queue refuses `ttx delete`. Not covered at first: observed recordings of the same screen (a spool's say-so cannot decide whose recording goes: the first design matched them by the spool's claims and a reviewer showed one uid could then delete another's); item 7 adds them by daemon-recorded ownership. Exports, other `--db` indexes, and the host segment's process facts stay; per-segment deletion and retention are later.
5. **Timed locks (decision 11; skeptic-checked 2026-10-25).** `ttx lock [--ttl 10m]`, run with a grant in `TTX_GRANT`, takes or renews an exclusive hold on raw input (`w`) and execution (`x`) for the terminal the grant is for: while it lasts the daemon's `CheckGrant` refuses `w` and `x` to every other grant on that terminal ("locked by uid1000/claude for N s more"), so the proxy refuses and records their submissions. The holder is the grant, not its name (two grants may share a principal); a lock needs a live grant with `w` or `x`, lasts at most an hour and never past its grant, and lapses at once when its grant is revoked or expires, so a dead agent frees the terminal by itself. `ttx unlock` releases it (its holder); `ttx unlock --proxy PID` preempts it, by the terminal's owner typed by hand (strict attestation, as for issuing a grant) or root, and a preempted grant may not lock again. Every lock, release, and preemption is a `lock` marker in the host segment. The keyboard is never locked: locks gate raw input, line submissions, and `ttx run`, which carry grants (the human's own queued submissions too, until they preempt). Grants and locks survive daemon restarts on the same boot. Trust (built later the same day): a grant outranks every grant narrowed from it, so its holder may preempt their locks on its terminal with `ttx unlock --below` (with `TTX_GRANT`; no human needed), never its own or a peer's; preempting bars that subtree from locking again, as an owner's preemption does. With `TTX_GRANT` set, `ttx notify` subscribes to preemption of that live grant on its health stream. A notice accepted while the grant was live can be read after expiry while the stream stays connected. It carries no public run or sequence. Rebuild `ttx` and `ttxd` together to use this delivery path. A newer notifier talking to an older daemon receives public health notices only. Protobuf field 3 of `WatchHealthRequest` opts into it. Field 2 of `WhoHoldsReply` still gives the current live grant's preemption status. Existing protobuf messages remain wire compatible. Rust struct literals and exhaustive patterns for these messages need the new fields or `..`. Global locks are deferred.
6. **Retention (decision 13; shape and ordering in decision 30). Built 2026-10-25 (unprivileged; the root run verifies it in place).** A segment retention took leaves `<segment id>.expired`; the mirror never copies it (or its index) back, `ttx cat` reports "raw expired" with the reason, and `ttx export` refuses a recording with a hole. Rendering is incremental: `ingest`'s loop is a `Session` (renderer, scanner, deriver, chunker) fed from a (segment, offset) watermark, each frame once, a torn tail retried on the next feed; `snapshot` reads it mid-stream (the renderer's `peek`: lines scrolled off are final, the screen showing is provisional), and fed in passes it derives exactly what one pass does (tested). `ttxd` runs the store's indexer as a child, `ttx __indexd <data>` (the `ttx` beside it, or `--indexer`, or `--no-indexer`), so the root daemon never runs the emulator on users' bytes: uid 0 with no capabilities (bounding, inheritable, and ambient sets emptied, so the exec grants none, and with none it cannot ptrace anything that has any), no new privileges, its own mount namespace with everything read-only, nodev, and nosuid (a disk's device node opens for writing on a read-only mount) but `<data>/text/` and `<data>/index/` and `/run` an empty read-only tmpfs (no systemd or bus socket), its own empty network namespace (no abstract sockets) and IPC namespace, none of the daemon's descriptors, dying with the daemon; any sandbox step failing fails the start, so it never runs unsandboxed; restarted after a crash with pauses growing to five minutes. As soon as the kernel reports a recording or the host facts changing (inotify, so a waiting indexer does no work; such a pass visits only the recordings named and the terminals the new host facts concern, and replays only the host frames added since the last; every recording is visited at least every minute and whenever the store's shape changes (a run or owned recording found indexed as it stands is then only asked when its directory and its text's last changed, its files listed again when one did, when the watch names it, and all of them at root's `ttx index recheck --all`; `ttx index recheck <key>` moves one recording's directory stamp); no sooner than a tenth of a second or ten times the last pass; the daemon flushes what it captured to its files every 50 ms while terminals speak, and the indexer rewrites `index/commands-head` when a pass changed a command, which is what wakes the daemon's command watchers) it feeds each terminal what it gained (sessions of terminals quiet ten minutes are dropped and replayed from retained raw if they speak again), logs to the derived-text log `<data>/text/<recording dir>/` (keyed by `terminals/<id>` or `owned/<uid>/<id>`, never by id alone: a spool names its own ids) the chunks that are final (each once per session; keyed by where it ends in the raw, the output frame rendering when it was cut, never by time; a session replaying retained raw skips chunks cut before the last logged one's cut frame and logs the rest, so the seam's lines may be there twice, never missing, tested) that are final and every submission and command that is new or changed (with its rule version; the last record of an id holds), writes the `rendered` watermark (every segment of an ended terminal; of a live one, those before its newest and before the chunk still being filled) by an atomic rename after the log is synced, and loads the root index `<data>/index/index.sqlite` (an owned recording keyed `owned/<uid>/<id>`). Once any of a terminal's raw has expired, its text is every logged chunk plus what the current render adds past them (a chunk's lines can come from segments before the one it names, so chunks are not split by segment), and its commands and submissions from expired segments stand as logged, frozen (decision 30), the rest derived again (the session's own records of expired segments give way), assertions applied to all; `ttx delete` removes the recording's text log with it, and the indexer forgets it from the root index on its next pass (a scrub a busy reader stopped is owed until it succeeds). One recording's error is logged and retried without stopping the pass. `ttxd --raw-cap 20G` (the default) evicts every minute, under the mirror's lock: oldest first by the daemon's own copy's mtime, across terminals and owned mirrors, protecting the newest segment of each open or resumable observed recording, each active managed recording, and each legacy mirror, and taking only segments at or below its watermark (an observed copy of an owned recording has no watermark) until the store passes the cap by a quarter, when the oldest go anyway, marked unrendered; if there are too few eligible segments to get below the hard limit, a health notice reports the overage; each expiry marker and its directory entry are synced before the segment and its index are removed, and an eviction a crash interrupted is finished at start; host segments are never taken. For managed recordings the daemon marks the store copy closed under the same lock that serializes commits, once the bound proxy's boot or exact process lifetime has ended. The indexer then finalizes the last screen and publishes the last segment's watermark even if the raw bytes are unchanged. A rebuild with some raw expired reuses the complete rendered log when the watermark covers the retained tail. Tested: expiring the oldest segments and rebuilding the index from nothing returns the same hits for their text (acceptance 9's search half). Limits: screen text that never scrolled off across an expired boundary can be lost; the derived text expires past `--text-cap` (default four raw caps; oldest by mtime, never a log's newest, `.expired` markers made and segments removed through a directory opened with no link anywhere on its path, since the indexer can write there); a text expiry refreshes the cached render and search rows on the next index pass, and an open terminal's history is held in memory whole (dropped after ten quiet minutes, then replayed from retained raw, which can lose screen text across an expired boundary each time); the index tags every command with the current rule version, not the one a frozen record was derived under; the child can still signal other uid-0 processes, ttxd included (a compromised indexer can stop capture; seccomp or a PID namespace is the upgrade), and the daemon reads its watermark and removes its text directories only through paths with no link (checked, not race-free); users search the root index with `ttx search --store <words>` (built later the same day), typed at a `ttx shell` (attested as a grant's issue: a uid confers nothing, and an agent runs as the human's) or as root: over their own recordings still in the store only (owned ones under their uid, observed ones every owner record names them alone; root's: all), filtered in SQL before the limit so others' hits cannot crowd theirs out, each search a fresh child of the `ttx` binary in the indexer's sandbox (the index directory writable, for WAL's shared memory, and opened read-only by the child; the text log read-only; 2 GiB of memory at most), killed after five seconds, at most two a uid and six in all at once, a query at most 4 KiB, hits' text cut to 2 KiB, the owner records read again only when the host segments change, its reply re-checked by key (that catches bugs, not a compromised child: the indexer reads every recording), so root never parses the database the indexer writes; no age cap.
7. **Observed ownership, and deleting observed recordings (skeptic-checked 2026-10-25).** Process events carry the task's real uid and gid from the kernel (`MetaEvent` version 3; never read later from /proc, where a pid may be another process's). The drain loop now merges the rings by time: process events are held until the bytes before them are written, and bytes later than the process events read so far (the meta ring's frontier: now, when it was emptied) wait for the next pass, so a release never lands before its terminal's last bytes nor after a reused tty's first ones (the queues live on the live model, which can lag a byte flood by a pass; checks against it fail closed). The store keeps, per live terminal and per session leader on it, the uid at each of the leader's execs (or, for a leader that never execs, its uid when it took the terminal), and at release writes an `Owner` frame to the host segment: the recording id, those uids, how they were learned, and the `ttx` proxy owning it if one did (from the live model) with the boot. So an ssh login is the user's (the leader's first exec is the user's shell), a `sudo` pty is root's (sudo's monitor leads it as root and never execs), and `exec su alice` in a root shell names both. An owner record is written only when every leader on the terminal was seen taking it: a terminal cut short by lost process events, one that predates the daemon's start, or one dark for a while (private, or untracked across a restart) has none. `ttx delete <recording id>` now takes observed recordings too: the caller must be every uid its owner record names (so a terminal that was ever root's is root's alone), root may delete any; never while the store may still write it (its own set of open and resumable recordings, refreshed every pass; a recording found tombstoned while open is dropped, its tty's next bytes starting another); tombstoned like owned ones, with its derived text. Deleting an owned recording also takes its pty's observed recording: the recording whose every owner record names the same proxy on the same boot and the same uid alone (the spool's claim of its proxy can only point at the caller's own recordings); the proxy is noted in the tombstone, so deleting it again looks again (the pty may still have been open), and the client says when none was found. `ttx tree` shows each terminal's recording id. Unverified: that sudo's monitor runs with real uid 0 (the BPF reads the real uid; if not, the invoking user owns a sudo pty's recording); without `use_pty` root's session shows only on the user's own pty, which the user may delete. The proxy's start time is in the match too (built later the same day): each proxy writes its own start into its spool's terminal frame, the daemon notes the proxy's start at the pty's first output into the owner record, and the twin must agree (records from before either kept it match by pid and boot, as before); the terminal `ttx shell` ran in is deleted by its own id (no link from the owned recording), users' search over the root index by owner, and the root run (the BPF field and the release-time records are unverified in the kernel).
8. **Capture-health notices (skeptic-checked 2026-10-25).** The daemon keeps a ring of the last 256 notices: byte and meta ring losses (gaps), a start after an unclean stop, the indexer exiting or failing to start, retention passing its hard limit before text was indexed or failing. Each kind is limited to one notice a minute; what that holds back is counted and always told, when the minute is up (on a timer, so a burst that stops is still told) or before the kind's next notice (tested). Every notice is logged too, for root. `WatchHealth` streams the notices after a cursor of one daemon run (another run's cursor gets all of this run's; a cursor older than the ring gets a "N notices were missed" notice first), then each as it comes, each stream reading the ring under its own cursor (none lost or doubled to a slow reader). Notices name kinds and counts, never a terminal or a uid, and the stream is open to every uid without a grant, bounded per uid and in all (4 and 64 at first; 64 and 512 once every `ttx shell` held one; the daemon raises its descriptor limit to the hard one): a recorded exception to the API's grant rule (the losses are host-wide in the kernel anyway). `ttx notify` shows them through `notify-send` (stderr where it is missing), only those of the last ten minutes until it has seen the run, reports health-stream loss and recovery once per transition and reconnects with backoff. An outage notice says owned terminals can still spool locally and observed capture may have gaps. The notifier is meant to run as a user service, e.g. `~/.config/systemd/user/ttx-notify.service` with `ExecStart=%h/.cargo/bin/ttx capture notify` and `Restart=always`, so the root daemon never touches a user's session bus. In the terminal too (built the same day): each interactive `ttx shell` proxy streams the notices from its own start, reports connection loss after the first successful subscription, and prints a notice on the terminal it runs on only when its shell holds the foreground at a clear prompt (OSC 133 prompt, nothing typed, keyboard quiet), with output quiet 300 ms (a prompt drawn in pieces is not cut into), the same foreground test the queue uses (`exec ssh` keeps the group and is not the shell), and stdout a terminal, then asks the shell to redraw (SIGWINCH; unverified on every shell's prompt style); at most five wait, older ones counted; each is a `notice` marker in its spool, never shell output; a terminal without a proxy gets the desktop only. Streams are capped at 64 a uid and 512 in all. Every notice is also a `notice` marker on the host segment (DISCOVERY's "system notice marker"; built later the same day, those from before the drain loop listens held until it does). The health stream was verified end to end against native Dunst over a private D-Bus session and a native Kitty proxy. See the storage-notification check in `DISCOVERY.md`.
9. **`ttx exec -- <command...>`** (DISCOVERY's proxy path): one command under a `ttx shell` proxy, owned and recorded like any, its exit code passed on (tested); refused inside a private terminal.
10. **Disk full (recovery matrix). Built 2026-10-25, on a second try** (the first judged recovery from a buffered append returning, and was withdrawn after review). A store write failing for want of storage (no space, over quota, an I/O error, read-only; a code bug's error still stops the daemon) starts an outage: every terminal ends there, as when process events are lost (what was buffered may be gone, a release may go unwritten), and nothing is written to the store until it has room again, every record meanwhile dropped and counted, by every store write alike (bytes, process events, markers, audits, gaps, syncs); the live model keeps following, so relays and owners are still found. On each sync tick the daemon tries to end it: the host segment synced, its "storage unavailable" gap (from when it began; the count a lower bound) appended and synced to disk, and only then the outage is over (a gap that reached the disk though its sync failed is written again with a larger count: take the largest per start, not the sum); the tty's next bytes start a new recording, opening with its state (a segment whose write failed starts fresh). A restart's replay treats that gap, and a lost-process-events gap, as ending every binding, so no recording from before it is resumed. Notices say when it starts, every ten minutes it lasts, and when it ends. Tested through a failing-writer seam: the outage drops records, a sync still failing keeps it, the gap is written once, the next recording opens with its state, and a restart resumes the one after the gap. A stop during an outage writes no clean-stop record. Limits: each failing probe can leave an empty or torn host segment, which voids the next start's replay for the boot (every recording starts afresh: the safe direction); the outage's start is dated at the failing write, not the last durable sync before it. A proxy whose spool cannot be written (a full user disk) says so on its terminal at the next clear prompt, and again when it records again; the loss is a gap in its spool, as before; an untrack during an outage stands with its marker lost (counted). Local owned spools retry a pending gap on the writer timer even when the PTY is idle. The proxy reports storage failure and confirmed recovery through a background desktop notification worker. The worker coalesces rapid changes and detaches the helper from the terminal and the grant environment. A clear shell prompt also shows the local storage state.
11. **`ttx attach`** (architecture A's observe-only attach). For owned terminals, follows the user's own spool from its current end, across rotations, and leaves when the proxy ends. A live grant uses the proxy stream described in item 1. For observed terminals, root uses `ttx attach --observed <recording id>`. The daemon registers observers in the capture loop and delivers recorded slave-side output for that recording's lifetime. Release closes the stream. Pause, untrack, private mode, identity loss, storage failure, and observer lag terminate it with an error. A paused terminal can be followed again after it resumes.

## 3. Technology choices

Each is a recommendation with the alternative that was considered. Nothing here is final until the user says so.

| Concern | Recommendation | Alternative and why not |
|---|---|---|
| Language | Rust for daemon, CLI, and proxy | Go: weaker fit for the proxy's byte-level hot path and for BPF skeleton tooling |
| BPF toolchain | aya: BPF programs and userspace both in Rust, CO-RE via kernel BTF, no clang or libbpf at build time. User's choice 2026-09-09. | libbpf-rs with C programs: more mileage for fentry on driver functions and link pinning. E3 and E2 are the spikes that verify aya covers fentry, link pinning, and ring buffer drop accounting on this kernel; if either fails in aya specifically, that is the trigger to revisit. |
| Kernel hook points | tracepoints for exec and exit (sched_*, verified in E3); fentry/fexit on kernel entry points for everything else: `tty_jobctrl_ioctl` for TIOCSPGRP and TIOCSCTTY (E8), `pty_write` for TTY bytes (E2), its writer's descriptor read from the syscall's saved registers (an fd stash at `ksys_write` and `do_writev` entry put a hash insert and delete on every write on the system, +220 ns each in the KVM bench), the `ksys_write` and `do_writev` exits for what a recorded command writes; fentry on the flip-buffer insert as fallback. Syscall `sys_enter_*` tracepoints are excluded: E2 found their BPF programs running for about one call in fourteen on kernel 7.1.9 while `perf` saw every call. | kprobes on syscall wrappers: the E2 finding rules them out for bytes |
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
    ttx-api/            tonic service definitions and client; the proxy control protocol
    ttx-proxy/          the owned terminal's recording core: spool, queue, control socket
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

Fleet transport, signed grants, encryption, `ttx ignore`, pipe bytes, hide
state, global locks, and daemon network transport remain deferred. Browser
access through a configured TLS reverse proxy is supported today. The
terminal stack and muxd handoffs, design inputs for that deferred
integration, were removed on 2026-11-24; git history keeps them.
