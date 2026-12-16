<p align="center">
  <img src="assets/brand/ttx-mark.svg" width="168" alt="ttx: a terminal whose history is kept, with the playhead on the line being replayed">
</p>

<h1 align="center">ttx</h1>

<p align="center">
  <strong>Every terminal on the host, remembered.</strong><br>
  eBPF capture, managed proxy recording, searchable history and asciinema replay.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/capture-eBPF-FFB000?style=flat-square" alt="eBPF capture">
  <img src="https://img.shields.io/badge/replay-asciinema-00CFE8?style=flat-square" alt="asciinema replay">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-FF1688?style=flat-square" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#first-session">First session</a> ·
  <a href="#choose-what-is-recorded">Levels</a> ·
  <a href="#open-the-dashboard">Dashboard</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#documentation">Docs</a>
</p>

> **The shell you closed still has its scrollback.**

A root daemon, `ttxd`, watches every PTY and process on the host from the
kernel with eBPF. A transparent proxy, `ttx shell`, records the terminals it
runs and lets agents type into them under a human's control. Bytes
and kernel events are kept as evidence. Commands include their detection
method. Exit status and output size can be unknown. History is searchable across
every terminal, and any recording plays back through asciinema.

It is a single-host beta that supports daily capture, search, live viewing
and replay. The [roadmap](#roadmap) shows what is done and what 1.0 still
needs, and [how ttx works](docs/architecture.md) explains the parts.

## At a glance

| 🛰️ Capture it | 🔎 Find it | ▶️ Replay it |
|---|---|---|
| Every PTY from the kernel, no shell config needed | Full-text search over commands and output, across terminals | Any recording as an asciinema cast, or one command alone |
| Lossless `ttx shell` sessions for work that must be exact | Commands with exit, directory, duration and how they were found | Live follow of a running terminal, in the CLI or the browser |
| Commands agents start without a terminal, with what they print | Retention caps and ages you set per kind, oldest first within a kind and pipes first over the whole cap | A loopback dashboard approved by root, one sign-in at a time |

## See it work

<p align="center">
  <img src="docs/images/dashboard-replay.png" width="820" alt="The ttx dashboard: a session's commands with their exit states on the left, and its asciinema replay on the right">
</p>

<p align="center">
  <sub>A session's commands beside its replay, from the dashboard's test fixture. <a href="docs/operator.md#open-the-local-dashboard">Tour the dashboard</a>.</sub>
</p>

## Install

The build needs the pinned nightly toolchain with `rust-src`, `bpf-linker`
with its matching LLVM, and libghostty-vt
([build notes](docs/operator.md#build)). Then install the daemon as a service:

```sh
cargo build --release -p ttxd -p ttx
sudo install -m 0755 target/release/ttx target/release/ttxd /usr/local/bin/
sudo install -m 0644 crates/ttxd/systemd/ttxd.service /etc/systemd/system/
sudo mkdir -m 0700 /var/lib/ttx
sudo systemctl daemon-reload
sudo systemctl enable --now ttxd.service
ttx status
```

Recordings live in the root-only store at `/var/lib/ttx`. The daemon reads
its settings from `/etc/ttx/ttxd.toml` when present
([example](crates/ttxd/systemd/ttxd.toml.example)); its flags override the
file, and `ttxd --print-config` shows what it would start with. From a committed
checkout, `just deploy` upgrades both binaries in one step and puts the old
ones back if the daemon does not come up. Upgrading by hand, choosing a
storage budget, and running a foreground daemon to try it first are in the
[operator manual](docs/operator.md#install-and-run).

## First session

Ordinary terminals are recorded from the moment the daemon starts. For a
session recorded byte for byte, start a managed shell:

```sh
ttx shell --name release-night
```

`ttx shell list` shows your running shells, and `ttx shell stop release-night`
ends one from any terminal as closing its own would; `ttx shell stop @ci` ends
every session in group `ci`, once you confirm. A session is named by its name,
its id (UUID text, such as `019ab3c4-d5e6-7a00-8a3c-5d1f0c2e9b41`), or the start or end of
its id (six hex digits or more, dashes optional), in every command.

The session outlives its terminal, one terminal per session as in tmux but without
panes: Ctrl-] d detaches (closing the window does too), the shell keeps running and
recording, and `ttx attach release-night` takes it back from any terminal. `ttx shell
-d --name build make` starts one detached; `ttx shell --fixed` keeps one on its
terminal, ending with it. A second attach takes the keys over and the first only
watches; `--view` only watches. Pausing a session, or a `ttx private` inside it, takes
every attached terminal dark with it. Sessions survive logout only where systemd lets
your processes linger (`loginctl enable-linger`).

For one command, `ttx exec make test` prints its output and leaves with its exit
code: at a terminal on a recorded pty, and from a script or an agent on plain pipes,
recorded as a run at level `pipes`.

Find something later, from any managed shell:

```console
$ ttx search --store --pretty 'connection refused'
$ ttx index commands --store --exit 2 --directory /src --json
$ ttx replay "$key" --command "$command_id"
```

`ttx replay` plays a recording, a range of it, or one command in your terminal at its
own pace: space pauses, → skips a pause, q quits. `ttx store export --store` writes the
same asciicast to a file for asciinema or agg. `ttx browse` explores the same store in a terminal UI, and
`sudo ttx attach --observed <recording>` follows a terminal live. Every
selector and output format is in [the CLI guide](docs/operator.md#inspect-a-recording-from-the-cli).

## Choose what is recorded

`sudo ttx capture level <level>` changes what the daemon records while it runs, with
no restart. (Such root-only commands ask `sudo` themselves when you leave it out,
for their connection to the daemon alone; `TTX_NO_SUDO=1` has them refused instead.
See [the list](docs/operator.md#commands-only-root-may-run).)

| level | records |
|---|---|
| `pipes` | every terminal, and commands started without one (as coding agents start them) with their arguments and what they write |
| `ptys` | every terminal (the default) |
| `shells` | only `ttx shell` sessions; the kernel's recording hooks are detached |

`ttx private` runs a shell nothing records, `ttx capture pause` stops capture on a
terminal for a while, and `ttx capture mute <pid>` stops recording what a noisy
launcher starts. `ttx store delete <id>` removes a recording for good, by its owner
at the keyboard or by root. `ttx store prune --older-than 1h [--kind pipes]` lists
whole recordings last written longer ago than that, and deletes them with `--yes`;
`--smaller-than 4K`, `--command 'ls *'` (every command must match), `--no-commands`
and the rest of search's filters narrow it.

`ttx store compact` previews [lossless compaction of saved pipe output](docs/operator.md#compact-saved-command-output).
Add `--yes` to share repeated bytes and compress each hourly pack where it saves space.

## Open the dashboard

```sh
sudo ttx dashboard serve
```

Then run `ttx dashboard code` in a terminal on the host: it asks `sudo` for a
one-time code, prints it, and opens the dashboard in your browser signed in with
it (`--no-open` only prints; `--qr` adds a QR code for a phone, under `--origin`). Each code gives
only what it names:

| code | the browser may |
|---|---|
| `ttx dashboard code` | read everything, and name sessions |
| `… --manage-retention` | also change retention, the recording level and whether terminals may be typed into, and extend any user's issuer |
| `… --delete` | also delete whole sessions and runs, each deletion on record with the sign-in |
| `… --control pts7` | type into that one terminal for 15 minutes |
| `… --enroll yubikey` | name the passkey it may register for later sign-ins (every code allows one, under `--origin`) |

Behind a TLS reverse proxy, `--origin https://ttx.example.net` serves it under
one name and allows security-key sign-in. See
[the dashboard guide](docs/operator.md#open-the-local-dashboard).

## Hand a terminal to an agent

Make it a `ttx shell` (`sudo ttx send --wrap pts7` starts one in a running
terminal), issue a token for it with `ttx token issue --session NAME <name>`
(sudo asks that it is you), and the
holder sets it as `TTX_TOKEN` and types through the shell's own rules with
`ttx send SESSION LINE`. Your own `ttx send` needs no token: sudo asks that
it is you. A token holds `rx` (`r` history, `x` whole
lines) unless `--bits` names others: `l` for output as it arrives, `w` for raw
keystrokes (which is not `x`, and deletes nothing). The shell waits
for the keyboard to fall quiet, refuses while a password is being read, and
records every line with who sent it. There is deliberately no token for typing
straight into an ordinary terminal.

A service that should keep working on your sessions holds an issuer
(`ttx issuer create`, on sudo's prompt). It exchanges the issuer's secret for a token
of at most an hour on one session in the issuer's scope, set in a 0600 file it
reads as `TTX_ISSUER_FILE`. Sessions join groups with `ttx shell --group`. See
[issuers](docs/operator.md#issuers-and-session-groups).

## Honest boundaries

- Linux only, with a root daemon that loads eBPF programs (`CAP_SYS_ADMIN`
  and a kernel with BTF). One host; there is no fleet view.
- Managed sessions record the proxy stream. A full writer queue can refuse
  frames and reports a gap. Kernel capture can lose events across terminals.
  A recording size alone cannot establish continuity or visible output.
- Without shell integration (OSC 133), command boundaries are inferred, and
  a command's output is cut from the session by its echoed line or by time.
- Output that commands `splice`, `sendfile` or `copy_file_range` is kept on
  x86-64 only.
- What looks like a secret is hidden from command lines and environments by
  a guess. Command output is kept as written: mute or `ttx private` what
  should not be.
- Raw segments are uncompressed and not deduplicated.
- Typing into an ordinary terminal (`TIOCSTI`) can land in the middle of
  what someone is typing; prefer a `ttx shell`.

## Roadmap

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
| Store, retention per kind, delete and prune | ✅ Done | Raw segments are not compressed yet |
| Ledger of removals, keep and remove marks, removing one run command's output | ✅ Done | A deleted recording keeps no directory; [positions](docs/POSITIONS.md) P11 to P21 |
| Search, derived commands, corrections | ✅ Done | Command detection method and evidence coordinates |
| Replay and asciicast export | ✅ Done | A whole recording, a range, or one command |
| Agent access: tokens, locks, issuers, groups | ✅ Done | |
| gRPC API and `--json` contract | ✅ Done | [docs/api.md](docs/api.md) |
| Dashboard: sign-in, sessions, search, replay, storage, access | ✅ Done | Loopback, or behind a TLS proxy |
| `ttx send` defaults and one client config file | 🚧 In progress | Decisions 54 to 57 |
| 1. Capture and spool budgets | 🚧 In progress | Latency and loss under burst output, slow disks, restarts |
| 2. Storage, indexing and history bounds | 📋 Planned | Long sessions, concurrent queries, visible index lag |
| 3. Install, upgrade, rollback and uninstall tooling | 📋 Planned | `just deploy` covers one host today |
| 4. Dashboard with large histories | 📋 Planned | Pagination, slow or unavailable components |
| Compressed cold storage and delta history | 📋 Planned | [Design](docs/storage-design.md) |
| Removing a command inside a terminal recording; the `input`, `command` and `all` levels | 📋 Planned | After compressed cold storage |
| Reviewing recordings: suggestions, keep and remove decisions | 🚧 In progress | Designed, not built |
| Archives, restoring to view, a daemon that serves a store without capturing | 🚧 In progress | `ttxd --view` is built, not merged |
| Filtering commands by whether they wrote anything | ✅ Done | Known output counts distinguish zero from unknown |
| What metadata outlives content, planned clean-up, re-compaction commands | ⬜ Not started | |
| Shell history search with hints from what was recorded | ⬜ Not started | |
| Packages and prebuilt binaries | ⬜ Not started | Build from source today |
| Fleet view across hosts | ⬜ Not started | After 1.0 |
| Encryption at rest, signed tokens | ⬜ Not started | After 1.0 |

Each milestone's exit evidence, the open risks and the build history are in
[the implementation status](IMPLEMENTATION.md).

## Documentation

| Operate | Use | Design |
|---|---|---|
| [Install and run](docs/operator.md#install-and-run)<br>[Storage budget](docs/operator.md#choose-a-storage-budget)<br>[Upgrade](docs/operator.md#upgrade-an-existing-installation) | [Dashboard](docs/operator.md#open-the-local-dashboard)<br>[Search and export](docs/operator.md#find-a-recorded-build)<br>[CLI selectors](docs/operator.md#inspect-a-recording-from-the-cli)<br>[Live output](docs/operator.md#follow-live-output)<br>[API and `--json`](docs/api.md) | [How ttx works](docs/architecture.md)<br>[Decisions and evidence](DISCOVERY.md)<br>[Implementation status](IMPLEMENTATION.md)<br>[Acceptance baseline](DELIVERABLES.md) |

## Development

```console
just check         # fmt, clippy -D warnings, tests, eBPF formatting
just check-spikes  # the detached spike workspaces
just root-smoke    # a scratch daemon under sudo: capture, replay and indexer checks
```

ttx is licensed under the [MIT License](LICENSE).

Record only terminals you are entitled to record, and tell the people whose
sessions a shared host keeps.
