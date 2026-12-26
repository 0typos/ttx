[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# Roadmap

ttx is a beta: version 0.1.0, with no tagged release yet. 1.0 is a
single-host release an operator can install, configure, diagnose, upgrade,
roll back and remove, with capture, search and replay inside measured
resource budgets. The four numbered milestones below are what stands
between the beta and that.

| Area | Status | Notes |
|---|---|---|
| Capture of every terminal from the kernel | ✅ Done | Gaps from bursts are marked |
| Lossless managed shells, detach and attach | ✅ Done | `ttx shell`, `ttx exec`, `ttx private` |
| Commands started without a terminal | ✅ Done | Level `pipes`, with what they write |
| Store, retention per kind, delete and prune | ✅ Done | Caps by age and size, and a floor for free space |
| Ledger of removals, keep and remove marks, removing one run command's output | ✅ Done | A deleted recording keeps no directory; [positions](../POSITIONS.md) P11 to P21 |
| Search, derived commands, corrections | ✅ Done | Command detection method and evidence coordinates |
| Replay and asciicast export | ✅ Done | A whole recording, a range, or one command |
| Agent access: tokens, locks, issuers, groups | ✅ Done | |
| gRPC API and `--json` contract | ✅ Done | [docs/api.md](../api.md) |
| Dashboard: sign-in, sessions, search, replay, storage, access | ✅ Done | Loopback, or behind a TLS proxy |
| Input: who gave each command, grouped by the process it was given to, or input by input | ✅ Done | [Input and processes](input.md) |
| Input: the text of a script file given to `ssh` | ✅ Done | Off by default. [Input and processes](input.md#a-script-given-to-ssh) |
| Compression of finished recordings, command output and the search index's text | ✅ Done | The first two with `retention.compress`, off by default |
| Recovery: damaged segments, packs or index are set aside or rebuilt, and said | ✅ Done | |
| One client config file, keys that only work when typed by hand | 📋 Planned | Decisions 55 and 56 |
| 1. Capture and spool budgets | 🚧 In progress | Measured with `bench-budget` ([POSITIONS](../POSITIONS.md) P122). Limits for loss, latency, search and restart are set and checked; after a burst on a slow disk new text is searchable too late. What is shed first under load, and each source's share of it, are not built |
| 2. Storage, indexing and history bounds | 🚧 In progress | Disk caps and repair are built. Long sessions, concurrent queries, a cap for the index and visible index lag are not |
| 3. Install, upgrade, rollback and uninstall tooling | 📋 Planned | `just deploy` covers one host today |
| 4. Dashboard with large histories | 📋 Planned | Pagination, slow or unavailable components |
| Delta history: repeated output kept once | 📋 Planned | [Design](../storage-design.md) |
| Removing a command inside a terminal recording; the `input`, `command` and `all` levels | 📋 Planned | [Positions](../POSITIONS.md) P18 and P19 |
| Reviewing recordings: suggestions, keep and remove decisions | 🚧 In progress | Designed, not built |
| Archives, restoring to view, a daemon that serves a store without capturing | 🚧 In progress | `ttxd --view` is built; packing and unpacking an archive is not |
| Filtering commands by whether they wrote anything | ✅ Done | Known output counts distinguish zero from unknown |
| What metadata outlives content, planned clean-up, re-compaction commands | ⬜ Not started | |
| Shell history search with hints from what was recorded | ⬜ Not started | |
| Packages and prebuilt binaries | ⬜ Not started | Build from source today |
| Fleet view across hosts | ⬜ Not started | After 1.0 |
| Encryption at rest, signed tokens | ⬜ Not started | After 1.0 |

Each milestone's exit evidence, the open risks and the build history are in
[the implementation status](../../IMPLEMENTATION.md).
