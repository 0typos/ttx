# Operating ttx

The full operator manual: installing and upgrading the daemon, choosing what
is recorded and how much is kept, the dashboard, typing into terminals, and
the CLI for search, export and live viewing. The [README](../README.md) is the
short tour. Programs use the gRPC API or the CLI's `--json`, whose contract is
[the interface reference](api.md).

## Build

The build needs the pinned nightly toolchain with `rust-src`, `bpf-linker`
with its matching LLVM runtime, and libghostty-vt for rendered text.
`just ghostty` fetches the Ghostty revision named in
`crates/ttx-render/ghostty.rev` and builds the library with zig 0.16 into
`~/.cache/ttx/ghostty-<revision>`, once for every checkout and worktree. To
use a Ghostty built elsewhere, name its `zig-out` in `GHOSTTY_OUT`.
After changing the pin, regenerate the dashboard's character widths with
`python3 -I scripts/terminal-widths.py > crates/ttx/src/dashboard/widths.js`
using the new shared library.

```sh
just ghostty        # once, and again after ghostty.rev changes
just check          # workspace formatting, lint, tests, and eBPF formatting
just check-sandbox  # the workers' sandbox, in a user namespace
just check-spikes   # detached spike workspaces, also required by repo-guard
```

Run integration tests from the workspace so Cargo builds both binaries in the
same profile. For package-only runs, set `TTX_TEST_DAEMON` to the built
`ttxd-apitest` for the CLI tests, or `TTX_TEST_CLI` to the built `ttx` for
the daemon API test.

Export an owned or observed recording directory while its raw segments are
retained. The `.cast` file includes terminal resize events and gap markers.
Individual evidence frames are limited to 64 MiB. Older recordings with a
larger frame are reported as incomplete. The original segment is retained
under the normal raw retention policy.

```sh
ttx store export /path/to/recording > recording.cast
asciinema play recording.cast
agg recording.cast recording.gif
```

### Tests on a machine that runs ttxd

The tests open terminals, and a daemon recording the machine records those
too: some 90 for each full run. Give cargo a runner on such a machine, in the
checkout's untracked `.cargo/config.toml`:

```toml
[target.x86_64-unknown-linux-gnu]
runner = "scripts/kvm/test-runner.sh"
```

The test binaries of `ttx` and `ttxd` then run in a disposable KVM guest on
the host's kernel, as you, with the host's files read-only and what they write
kept in memory. It takes `qemu-system-x86_64`, `cpio`, a `/dev/kvm` you may
write, a `/boot/vmlinuz` you may read for the running kernel, and its 9p and
overlay modules; no root. Where one is missing, the tests run on the host and
say so. A worktree elsewhere needs the same lines. `TTX_TEST_HOST=1 cargo test`
runs them on the host: to debug one, to measure this machine, or where a test
is to write to the checkout or is given another `TTX_` variable than
`TTX_TEST_*`, which the guest does not see. `TTX_KVM_SMP` (16) and `TTX_KVM_MEM`
(8192, in MiB) size the guest.

## Install and run

Run `just root-smoke` for a scratch daemon, managed and observed store replay,
and the indexer checks. The recipe uses `sudo`, asciinema 2.4, and agg.

Build both binaries together so the daemon finds its sibling indexer.
The daemon observes host PTYs and keeps recordings in the root-only
`/var/lib/ttx` store.

For daily use, install the system service so capture starts at boot.
Stop any foreground `ttxd` before starting the service.

```sh
cargo build --release -p ttxd -p ttx
sudo install -m 0755 target/release/ttx target/release/ttxd /usr/local/bin/
sudo install -m 0644 crates/ttxd/systemd/ttxd.service /etc/systemd/system/
```

Before the first start, create the store below if it is absent. An existing
store must already be trusted, root-owned and mode `0700`. The service uses
systemd's boot-time bpffs and tracefs mounts.

The recorder needs `openat2` to open text segments without following
symlinks and to keep spool lookups inside the managed shell's root.
On this system `RestrictSUIDSGID=yes` blocks that call, so the recorder
unit keeps the store, runtime directory and BPF mount non-executable
inside its mount namespace. This leaves set-ID file creation unrestricted
by that setting. Keep the store private. The dashboard has its own policy.

```sh
sudo mkdir -m 0700 /var/lib/ttx
```

The daemon's settings live in `/etc/ttx/ttxd.toml`, which is optional:
without it the built-in defaults apply. `ttxd --print-config --annotated`
documents every key: what it is for, what it takes, its flag, its default
and the value in force. Start from the example, which is written from the
same table (`just config-example`); `ttxd --config PATH` reads another
file, which must then exist. An unknown key or a bad value stops the daemon
with the file's line. The file names a binary the daemon runs as root, so a
root daemon refuses one, or one in a directory, that is not root's or that
its group or others can write.

```sh
sudo install -d -m 0755 /etc/ttx
sudo install -m 0644 crates/ttxd/systemd/ttxd.toml.example /etc/ttx/ttxd.toml
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ttxd.service
```

`ttx status` then shows, on one screen, whether the daemon answers (with its
version and uptime from a daemon that reports them), the recording level and
whether typing is allowed, indexer failures and other capture-health notices
of the past hour, and whether the terminal you run it in is recorded, under
which recording id. The store's usage, with what the whole of it takes on
disk, is root's: root sees it, and `ttx status --storage` asks `sudo` for it.
`--json` prints every section for scripts
([`ttx.status/1`](api.md#examples)), each with an `error` that is `null` when
it was read. At level `pipes` it also says when what commands `splice` is not
kept, and how often the kernel skipped a hook whose loss nothing else counts
(where a second hook stands beside it, how often it may have skipped both).
That number is for the host since the hooks were loaded, across daemon
restarts, and is the most that can be missing: most skipped writes were ones
nothing would have recorded. Notices cover the current daemon run. If the notice
ring filled and a gap could fall within the last hour, the report marks the
history incomplete. The JSON field `notices.truncated` is then `true`. It
is `null` when the query failed. The command exits 1 after the report when
the daemon does not answer.

### What runs on the host

Installation and upgrade currently use the manual commands on this page.
Installing the binaries and unit places files on disk. Enabling and
starting the unit runs host-wide capture. The daemon also starts an
adjacent `ttx` as the indexer when available, unless started with
`--no-indexer`. Managed recording begins when you invoke `ttx shell`.
The dashboard starts separately with `ttx dashboard serve` or its
[system service](#start-the-dashboard-at-boot). Typing into
observed terminals requires `sudo ttx capture level --input on` (or `ttxd
--allow-input` at first start) and terminal-specific approval.

### Commands only root may run

A command whose request only root may make asks `sudo` itself when a user
runs it, so `sudo` in front of it is optional: `ttx send`, `ttx store
status`, `ttx store rebuild-index`, `ttx status --storage`, `ttx attach --observed`, `ttx capture level <level>` or `--input`,
`ttx capture mute --program`, and the code `ttx dashboard code` mints. Only
the connection is root's: the command runs as you and starts `sudo ttx
__root-relay`, which, after your usual sudo prompt, connects to the
installed ttxd's socket (a root-owned process named `ttxd` must hold it) or
the dashboard's code socket and carries the bytes, nothing else. sudo runs
the ttx you ran only where root alone could have changed it (it, and every
directory above it, root's and written by no one else), else the installed
`/usr/local/bin/ttx` or `/usr/bin/ttx`: a build of your own gets the
installed relay. The daemon sees the relay, root started from your login,
as its caller, as it saw `sudo ttx` before. A refused or cancelled sudo is
reported as such (`sudo exited 1: no root connection`).

A command whose answer differs for root (`ttx list`, `shell list` and `stop`, `status`, `search
--store`, `store prune`, `store compact`, `delete` and `label`, `index ... --store`,
tracking and pausing your own terminal) runs as you unless you type `sudo`.
`ttx dashboard serve`, `sessions`, `revoke` and `passkeys` are root's work
as a whole and still need `sudo` in front. Set `TTX_NO_SUDO=1` to have
these commands refused instead of asking. Under `TTX_SOCKET` (a scratch
daemon) no sudo is asked, as sudo would not carry it: run `sudo
TTX_SOCKET=... ttx ...` instead.

A sudoers rule that lets someone run `ttx __root-relay ttxd` as root gives
them root's connection to the daemon, which types into any terminal: it is
as good as full root. Grant it only to those who could have root anyway.

### Commands that ask for a person

Some commands a user runs without a token only once a person is shown to be
there: `ttx token issue`, `ttx issuer create`, `add`, `extend`, `revoke` and
the decisions on issuer requests, `ttx shell group add`, `ttx store delete`,
`prune` and `compact`, `search --store`, store command listings, watches and export,
`ttx capture mute`, labelling a recording after it started, preempting a
lock, and `ttx send` with no token. An agent or script running as the user
is not to do these for itself.

A person is shown by sudo's prompt (docs/POSITIONS.md, P71). The daemon
refuses the command, saying sudo would do; `ttx` then runs it again with its
connection made through `sudo ttx __root-relay ttxd-as-user`, and sudo asks
as the host has it (a password, a touch). The daemon takes that connection
for the user sudo ran it for (`SUDO_UID`), under that user's own rules and
not root's: their sessions, their recordings, their 64 tokens. A token
minted so is recorded as `admin`'s, proof `sudo`. Where the daemon cannot
tell whose such a connection is (another `ttx` than the one it is
configured with, no `SUDO_UID`, a relay gone before it was read), every
call on it is refused.

Where a command was typed shows nothing: inside a `ttx shell` is the same
as outside. `[attestation] terminals` in `ttxd.toml` is read, so that an
older file loads, and not used.

What this does and does not stop:

- It is as strong as the host's sudo. Where sudo keeps a ticket for the
  terminal, or a rule asks for nothing (`NOPASSWD`), a program on that
  terminal passes with no person there.
- A user who may not use sudo can do none of these; an enrolled security
  key's touch is to come (P63). Root does them with `sudo ttx ...`, as root.
- A sudoers rule that lets a user set the environment of what sudo runs
  (`SETENV`) lets them name another user in `SUDO_UID`, as it lets them be
  root.
- Where sudo has to ask, a program with no terminal for it to ask on is
  refused, and needs a token or an issuer.
- Not under `TTX_SOCKET` or `TTX_NO_SUDO`, where `ttx` does not use sudo and
  the refusal stands, nor for a command that starts a terminal.
- The whole command runs again after the refusal, so one that asks a
  question after its first call to the daemon asks once, through sudo, and a
  later call of it goes through sudo too: a touch for each on a host that
  asks every time.

### Choose what is recorded

`ttx capture level` says what the daemon records, and `sudo ttx capture level <level>`
changes it while it runs, as does the dashboard's Storage tab for a sign-in
approved with `--manage-retention`:

- `pipes`: every terminal, and the commands started without one with what
  they write (below).
- `ptys`: every terminal. The default.
- `shells`: only `ttx shell` sessions, which record themselves. The kernel's
  recording hooks are detached; the few that keep private and paused
  terminals' processes marked stay, so a level raised again finds them right.

`--input on|off` says whether terminals that are not a `ttx shell` may be
typed into. What root sets outlasts a restart; `level` and `allow_input` in
`/etc/ttx/ttxd.toml`, and `ttxd --level`, `--record-commands` (the same as
`--level pipes`) and `--allow-input`, set only the first. A terminal recorded across a time at `shells` has no mark
where it was not; commands being followed when the level leaves `pipes`
are kept to their end, and cut where it goes to `shells`.

### Hold programs to rules

Root's rules restrict what is recorded of named programs, for every user
alike. They live in `/etc/ttx/ttxd.toml` as `[[rules]]` tables (`ttxd
--print-config --annotated` documents each key, and the shipped example
has one of each kind); the daemon reads them when it starts, so a change
needs `sudo systemctl restart ttxd`. `ttx rule list` shows them to anyone:
every user can see which programs are held, and so which are not.

```toml
[[rules]]
on = "run"                       # commands started without a terminal
program = ["/usr/bin/aws", "/usr/bin/vault"]
no_output = true                 # arguments recorded, output never kept
not_searchable = true            # recorded, never in search or command listings

[[rules]]
on = "terminal"                  # observed terminals
program = ["/usr/bin/psql"]
not_searchable = true
```

A rule holds a process by the file the kernel runs (what `/proc/<pid>/exe`
shows), never by its name, which a process sets itself: a held program
renamed (`exec -a`) is still held, and another program named like it is
not. The file is known by its filesystem's device as the kernel numbers it,
its inode number and, where the filesystem has one (ext4, btrfs, xfs), its
generation: a file of the same number on another filesystem, a user's
tmpfs or FUSE mount, or a number reused after the file is gone, is another
file and not held. Each path is resolved when the daemon starts, again as
soon as its directory changes, and each minute; a program an upgrade
replaced is held again at once. A path that names nothing is warned of (in
the journal, as a health notice, and in `ttx rule list`) and holds nothing
until it does. A script is run by its interpreter, so a rule naming one
would never hold anything: it is warned of and skipped.

A rule naming an interpreter (a shell, `env`, `python`, `perl`, `node` and
the like) is refused unless it says `allow_interpreter = true`: it holds
everything that interpreter runs, for every user, so anyone could keep
their own work out of capture by running it through that interpreter. The
check goes by name, the given one and the one a link leads to; a copy of
an interpreter under another name is not caught, and is root's to avoid.

The rules are given to the kernel before its programs attach. If they
cannot be (the kernel programs have no table for them, or more than 1,024
files are named), host capture stops, as it does when a privacy mark
fails: what the rules would keep out is never recorded unheld. The stop is
kept in the pinned programs and outlasts a restart, so it is not cleared
by itself (it cannot tell a rules failure from a failed privacy mark). To
recover, correct the rules, `sudo systemctl stop ttxd`, remove the pin
directory (`sudo rm -r /sys/fs/bpf/ttx`, or reboot) and start ttxd again.

A program replaced at its path (a package upgrade) is held again when the
daemon next looks: at most a quarter of a second after its directory
changes, and the daemon's loop takes as long as one pass more. A run of the
new file in that moment is not held.

A run rule holds the program from its exec and, unless `descendants =
false`, everything it starts from then on. With `no_output` its output is
not kept; with `not_searchable` its commands and their kept output are
recorded but never indexed, searched or listed. A held program started
inside another recorded command without leading its process group (`sh -c
'vault read x; echo done'`) writes as that command, and cannot be told
apart there, so its output is not kept at all, whichever restriction the
rule names. What a rule cannot see: the command line of the shell that
started a held program (`sh -c 'aws s3 cp ...'` is that shell's arguments,
recorded and searchable), and what another program makes of a held one's
output (`aws ... | jq`: jq's output is jq's, and kept).

A terminal rule keeps out of search what an observed terminal shows from
the held program's exec to its exit: the daemon writes a marker into the
recording at each, and the indexer leaves out the text and commands
between them (and what was still on the screen when the program ended).
It does not apply to a `ttx shell`'s own recording, which its proxy
writes, nor to the terminal a relay shows it on: run inside `tmux` or
`screen`, the held program's output is in the outer terminal's recording
too, with no span there.

With pinned capture, a protected program can finish while the recorder
is stopped. The daemon saves a small, root-only record in
`/run/ttx/pins-*.exclusions/` before acknowledging the program's start.
It contains only the kernel rule table ID, process ID, start timestamp
and terminal number. Leave this directory in place across restarts.
If the daemon cannot save a start, it stops with the event still queued.
Restore write access to the runtime directory before restarting it.
The rings can fill during a prolonged stop.

When the terminal number alone matches several terminals, searches
temporarily exclude all possible matches. An ordered exit ends the
exclusion. If a crash lost the exit, a complete kernel task snapshot
lets the daemon end it after processing the earlier output.

Not searchable is not unrecorded. The raw bytes stay in the recording, and
replay, `ttx attach` and `ttx store export` still show them. Beside the
indexer, the daemon checks each search hit and listed command against a
note it keeps in the recording's directory (`unsearchable`). Rules are
root's alone for now: a rule a user sets for their own commands would need
a person shown, as a mute does.

Use `systemctl status ttxd` and `journalctl -u ttxd` for service and
startup failures, and `sudo ttx store status` for retention status. If required
eBPF setup fails, the daemon exits. Existing managed proxies can spool
locally, and daemon history is unavailable until it starts successfully.
The [operator tooling plan](../IMPLEMENTATION.md#hardening-before-feature-expansion)
covers preflight, status, rollback, and uninstall.

### Upgrade an existing installation

Build the replacement binaries in the checkout. While the installed daemon
and binaries are still in place, exit active managed shells and agent
terminals and let them finish saving. The daemon authenticates managed
proxies against the installed `ttx` executable, so replacing it while an
older proxy is running can prevent that proxy from finishing its recording.
Ordinary shells can stay open.

```sh
cargo build --release -p ttxd -p ttx
sudo systemctl stop ttxd.service
sudo install -m 0755 target/release/ttx target/release/ttxd /usr/local/bin/
sudo install -m 0644 crates/ttxd/systemd/ttxd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start ttxd.service
ttx list
```

Preview a deployment with `just deploy --check`. It builds both binaries and
uses `sudo` to inspect the running recorder, the candidate configuration,
the index schema and the pinned maps. It leaves the services and pins alone.
The preview reports whether the hooks can stay attached and the number of
active output destinations. Separate stdout and stderr count twice. A
terminal-less launcher can itself have active output.

From a committed checkout, `just deploy` repeats the check, installs the
binaries and restarts the recorder and dashboard. It defers a disruptive
restart if output is active, its count is unknown (including `--no-pin`),
or a handoff is waiting. Replacing hooks or changing the output limit
also waits for the argument and output queues to be empty. A short command
can leave records there even after its last writer exits. Retry when idle or run
`just deploy --allow-interruption` to accept partial recordings. The
override applies only to that risk. It cannot authorize a reset, a changed
store or pin directory, or an incompatible index.

During the stop, the script checks the installed candidate against the
remaining pins and any pending handoff. A late deferral restores the old
release. Install the queue-aware recorder in the current hook mode before
changing `live_upgrades` so a rollback can also detect queued commands.
Commands can still start between this check and hook replacement.
When recording every command matters, pause new work for a disruptive upgrade.

A release that reads a newer index schema than the store holds is refused
until it is deployed with `just deploy --migrate-index`. That mode first
checks for twice the index file's size free beside it, and that every text
reference names text the index holds. The new indexer then
carries the index one schema forward as it starts, in one transaction, while
the recorder keeps recording. Until it commits, command listings and searches
answer that the index is being carried over. A carry that is refused or
interrupted leaves the old schema, and the script restores the old release.
Once the carry commits, the older `ttx` cannot read the index, so the script
no longer restores it, even if a later check fails. The
indexer then rebuilds the file to return the freed space, and indexing
resumes when that finishes; a rebuild that cannot finish is retried after
each indexing pass, as a deletion's scrub is. No copy of
the old index is kept: it would keep text deleted afterwards.

The way back from schema 12 is by hand, with `ttxd` stopped, from a checkout
of the release that carried it: `cargo run --release -p ttx-index --example
index-12-to-11 -- <index.sqlite>`. It refuses an index with a damaged command
block, and needs about twice the older index's size free beside it.

The script restores the old release on service failure. A failed continuity
check alone leaves the working release running and returns 3. Check the
`restart` field in `sudo ttx store status --json` for counts of commands
offered and resumed. Another restart cannot recover missing bytes.

Installed services keep their unit files and configuration. The deployment
checks the loaded start command with `busctl`. Update units separately.
For transient units
only, `TTXD_EXTRA` and `DASHBOARD_EXTRA` add flags without values to the
existing command lines. The old binaries are
kept under `/usr/local/libexec/ttx/<commit>-<time>/`. A daemon from before
`/etc/ttx/ttxd.toml` ignores the file, so a rollback to one runs on its
flags and defaults alone.

Start new managed shells with the installed `ttx`. The indexer refreshes
existing history in place. Allow one index pass before checking new search
features.

Large lists of output names and sizes in the search index can now be
compressed when a run closes. Existing entries stay readable, and no
migration is required. After a downgrade, the older indexer treats
compressed entries as stale and reads those runs again. Command-based
pruning skips them until that pass finishes.

The indexer reads a run or owned recording again only when the kernel reports
a change to it. A closed run is not watched: the next full scan (each minute,
later when scans are slow) reads it again when its directory's time has moved.
Nor is a terminal the daemon has recorded the end of: every full scan reads each
terminal, and one the daemon records to again is watched from then on. Each
other terminal, each owned recording and each open run takes one inotify watch
(`fs.inotify.max_user_watches`); with none left the indexer looks at the whole
store every second instead. A start watches every terminal until it has read
which have ended, then gives those watches up over the scans that follow,
4,096 a scan. If text you know was recorded is missing from
search, have it list that recording's files again, by its key as
`ttx search --store` prints it, or as root every recording's (one slow pass on
a large store). It indexes what it finds changed; a recording whose files are
as it last saw them stays as it is:

```sh
ttx index recheck runs/1000/01a23c67-6d29-7a53-8c8b-4c83aed06984
sudo ttx index recheck --all
```

Replace `ttx` and `ttxd` together. A newer `ttx` against an older daemon
silently ignores search filters the daemon does not know (`--kind`,
`--older-than`, `--smaller-than`, `--command`): results come back wider than
asked. Pruning across the two refuses rather than guesses, so nothing is
deleted.

#### Upgrading to UUID ids

Ids are UUIDv7 text (`019ab3c4-d5e6-7a00-8a3c-5d1f0c2e9b41`) everywhere: the CLI,
the API, `--json`, logs and file names. The old 26-character spelling is refused,
with the UUID text it now reads as. An id made before keeps its 128 bits, so its
version digit (the 13th) is not `7`. A command's id is derived again from its
evidence and changes once: saved `--json` or scripts that name command ids need the
new ones. A command whose raw bytes had already expired is kept from its derived text
alone, and its new id is made from its old one (the same time, with the v7 bits set).

- **The store.** The first start of the new `ttxd` renames every id-named file and
  directory under the data directory to UUID text, and rewrites the ids in `labels`,
  each run's `launcher`, `unsearchable` and the indexer's `rendered`, before it reads
  anything else. Every step is an atomic rename, so a crash or a stop part way is
  finished by the next start. `ids-uuid` in the data directory records that it ran.
  Any failure, such as a full disk or two files of one name (below), stops the start
  with the path it failed at; fix that and start it again, and the walk resumes. The
  daemon never runs on a half-renamed store: deletion and the spool mirror look only
  under UUID names, so a deleted recording would come back and a copied one be doubled.
  The search index is rebuilt by the indexer's first pass. A name in the old spelling
  found later (an older binary ran) is renamed at the next start and raised as an
  `ids-migrated` health notice. The walk runs before the daemon drains its capture
  rings, so a large store delays the first start: 8,000 recordings (5,000 terminals,
  3,000 runs, their text; 52,000 renames, 13,000 rewrites) took 3 s on btrfs on NVMe.
- **Your own files.** The first `ttx` command renames `~/.local/state/ttx` (assertion
  logs, older spools) and `$TTX_SPOOL` the same way. A spool a `ttx shell` or agent
  started before the upgrade still writes is left under its old name until that
  session has ended. The daemon copies a spool under either spelling, always into the
  store under UUID names, and `ttx store delete` removes it under either name. Such a session is found in the registry of the `ttx`
  run's `XDG_RUNTIME_DIR` and of `/tmp/ttx-<uid>`; one started under another runtime
  directory is not, so its spool is renamed under it and the old one recreated at its
  next segment, then merged into the renamed one by a later `ttx` run (nothing is
  lost). A `$TTX_SPOOL` set only in some shells is renamed by the first `ttx` run with
  it set. A run that finds another `ttx` renaming goes on without waiting. Either that
  or a failure is said once a day while it stays the same (`ids-uuid-said-*` in the
  state directory remembers it), so scripts' stderr stays clean. Only directories, and
  segment files and notes inside a recording's directory, are touched: another tool's
  files in a shared `$TTX_SPOOL` keep their names. A directory there it cannot read (root's, left by an older `sudo -E ttx`) is left
  under its old name.
- **Running sessions.** A session started before the upgrade is still listed (by its
  UUID text), stopped, attached, sent keys and given `ttx exec --session`, its
  recording still reaches the store, and `ttx store label .` in it works. Restarting
  `ttx shell`s and agents after upgrading lets their spools be renamed sooner.
- **Two names for one id** (a recording written under both spellings, after a
  downgrade and an upgrade again) are merged, directory by directory: a `TOMBSTONE` on
  either side deletes both, a segment whose `.expired` marker is on either side is
  dropped, and two `unsearchable` notes become one holding the lines of both.
  Two other files of one name (a segment under both spellings) stop `ttxd` with both
  paths: move one aside and start it again.
- **Downgrading** is not supported. An older `ttxd` or `ttx` ignores recordings under
  UUID names and writes new ones in the old spelling. An older
  indexer refuses the rebuilt index (schema 8), so search stops, and with it age
  retention for everything; size retention still runs but may evict out of time order
  while both spellings are present. Upgrading again renames what the older binaries
  wrote.

### Check search freshness and memory use

Open **Storage → Search and resources** for the latest successful full scan
and its duration. Changes between scans normally reach search sooner. If the
indexer is retrying or the last scan stays overdue, check the service journal
with `sudo journalctl -u ttxd.service --since "10 min ago"`. Check the free
space on the store before retrying an interrupted operation.

Service memory includes the indexer and searches. Compare anonymous memory
with file cache and reclaimable kernel memory before choosing a limit. To
test a soft limit on a host where 5 GiB leaves room for bursts, use
`sudo systemctl set-property --runtime ttxd.service MemoryHigh=5G`. This can
slow capture as well as search. Watch memory throttles, capture evidence
and time to first result under load. Restore the previous value on regression
(`MemoryHigh=infinity` for the default). A runtime setting lasts until reboot.

### Rebuild a damaged index

The indexer looks its index over for damage after its first full scan and
once a day after that (SQLite's quick check, which reads the whole file: 23
seconds for 10 GB on the test host, with indexing paused meanwhile). When it
finds damage, there or while indexing, it stops, and the recorder reports
**The search index is damaged** (`index-corrupt`). The service journal has
the detail. Recording goes on; search answers from what it can still read,
or says that the index is damaged and what mends it. The indexer is started again every five minutes, checks first, and
stops again. Nothing is removed for you.

The index is derived, so it can be built again. A rebuild reads the raw
recordings, the saved text and the saved screens (below) again. What is lost
for good is the command journal's position, so a subscriber starts over.
Where a version before 2026-12-22 let raw expire, text that was still on an
open terminal's screen at that moment is lost too. Deleted recordings stay deleted: their records are kept outside the
index. Expect search to lag for as long as a first indexing of the store.

Check the disk first (`dmesg`, SMART, the filesystem's own scrub): an index
rebuilt on a failing disk is damaged again. Then:

```console
ttx store rebuild-index
```

It says what is kept and lost, and does nothing until you type `rebuild the
index`. Only root may ask (the command asks `sudo` itself). The recorder
then checks that it would start by its configuration, stops as on a signal
and starts itself again, and removes `index.sqlite`, its `-wal` and `-shm`,
`index.scrub-owed` and `index.log-owed` from `<data>/index` before the
indexer is started.
Recordings, deletion records and corrections (`index/assertions/`) are not
touched. If the database cannot be removed, the journal says why, nothing
else is removed and the recorder starts all the same. A staged upgrade is
refused while a rebuild waits for its start.

This is a restart like any other: see
[Restart with active commands](#restart-with-active-commands). Deleted
recordings are marked deleted in the new index without a scrub of it: the
new file never held their text, so only its log is emptied. The
command works on a sound index too, and loses the same things. Do not
keep a copy of the old index: it would keep text deleted afterwards.

### See what was lost

`ttx status` ends its capture lines with what was lost on this host since
counting began: a total for each cause, and when it last happened. The totals
are kept over restarts and new kernel programs in `losses.json` in the data
directory. Anyone may read them. Only root is given bytes
(`sudo ttx status`). A store reset starts them anew.

| Cause in `--json` | What is counted |
|---|---|
| `terminal-writes` | terminal writes missed in whole or in part |
| `terminal-uncertain` | terminal writes dropped after process events were lost, when it was not certain whose they were |
| `process-events` | process events lost; the terminals open then end there |
| `commands` | commands without a terminal whose start was not recorded |
| `output-unfollowed` | commands, or processes they started, whose output was not followed |
| `output-cut-short` | outputs kept with less than [is promised](guide/guarantees.md) |
| `output-end-unknown` | outputs whose end never came, so that their last bytes may be missing: of commands that ended without it, and of those still running when new kernel programs or another `output_max` took over; an output that could not be followed may be here too |
| `output-unwritten` | outputs given up because the store could not take them |
| `run-limit` | command starts and ends left out because a user had too many at once |
| `scripts` | `ssh` commands not looked at for a script file, as those that started more than a second before the recorder was back, or whose script was not kept |
| `storage` | records dropped while the store's disk was full or failing, and those of the second before, some of which may be there |
| `crash` | times the daemon ended without a clean stop, a power cut among them |
| `takeover-cut` | times a deployment unloaded busy kernel programs with records still unread |
| `unindexed` | segments a hard limit removed before their text could be searched |

The middle of an output larger than `retention.output_max` is left out on
purpose and not counted, whether the recorder or the kernel left it out. Nor
is anything you mute, pause or delete, or the rest of a command whose output a
lower capture level stopped. Hooks the kernel skipped have a line of their
own, because what each one lost is not known.

### When a limit takes what was promised

`retention.promised_age` says how long everything is meant to be kept. A cap
is only a safety limit, so what it takes past that age is not worth a word.
Where it takes younger data, `ttx status` says how far back that kind now
reaches, of how long, and which setting took the rest:

```text
kept      command output reaches back 6d 0h of 30d: retention.output_cap took what is older
```

A `retention-reach` notice says the same, at most once a day for each kind,
and the daemon's journal has it too. The line goes once everything younger
than the promise is held again. Raise the setting named, or promise less.

`output_cap` and `runs_cap` hold for each user, and there is one line for the
host: it speaks of the user whose data reaches back least. What limits took is
known only since the daemon began to count it, and until that is as long ago
as the promise the line says when that was. *A user's room for uploads* is a
fixed 8G for each user's saved `ttx shell` recordings, and no setting.

The kinds are raw recordings (`pipes`, `ptys`, `shells`), command output,
searchable text and the host log. A command's text goes with its record, so a
limit that takes the record too soon is said of both. A kind with a maximum age of its own is
promised no more than that; kept output also no more than
`retention.output_max_age`. A copy of a terminal that its `ttx shell`
recording still holds is no loss when it goes, and is not counted. What you
delete is not either.

### Diagnose missing command output

Open **Storage → Health → Capture evidence**. Terminal loss covers PTY
writes. **Unsent output** covers followed command output across the host in
the displayed interval. **Why limited** explains the portion excluded by
capture limits when the counters agree.

The first 5 MiB of each destination are sent whatever the speed and size of
the writes. What comes after goes the same way up to the limits below. Past
them, the destination is given one of 16 places in kernel memory, which
always holds the latest 2.5 MiB written to it. The recorder reads the place
when the output ends, or once less than about 64 KiB a second is written.
What was written over before that is the middle, and not a loss. The places
take about 42 MiB of kernel memory for as long as the programs are loaded.
With `live_upgrades` on there are none.

Where no place is free, these limits cost bytes, and they are counted:

- **Rate limit**: bursts above 1 MiB per destination. The budget refills at
  about 1 MiB/s for ten minutes, then about 15 KiB/s.
- **Lifetime cap** stops capture after 1 GiB for that destination.
- **Concurrent writers** can skip a write while another writer updates
  the same budget. The hook never waits for that writer.
- **Per-write cap**: releases before P142 kept at most 256 KiB of one write.
  It is always 0 now.

With `retention.output_max` above 5 MiB more is asked for than a place holds.
The recorder then reads each place about once a second, so an output written
faster than about 2.5 MiB a second is kept with a hole after its first 5 MiB,
which counts as a loss.

Followed commands share a 32 MiB output ring, separate from terminal
capture. The recorder empties it five times a second, and at once when a
quarter of it is full. When roughly 64 KiB remains, payloads yield space to
final offsets and privacy notices. A confirmed end can still have gaps.
If more waits in the ring than it holds, bytes are lost at any offset.
Up to 64 MiB that was read waits in memory for the disk, for the whole
host. Both losses count under `output-cut-short`.
Increasing disk retention cannot restore skipped bytes.

While a command runs, all that is read of its output is appended to its
file and put on disk each second. The file of a long output can so reach
three times `retention.output_max` before its middle is dropped, and is
no longer than that setting at its end. A command that never stops
writing fast costs the disk about 3 MB a second. After a power cut the recorder
ends what was left without an end where it stops, and counts each such
output. A file damaged in its middle is left as it is, and said in the
journal.

### Restart with active commands

With pinned capture, the kernel keeps buffering even when the service
is deliberately stopped. A clean restart on the same boot can resume
command output when the same kernel rings and command state survive,
the output limit is unchanged and process and argument events were not
lost. The restart event reports how many active commands resumed when
a handoff was available. The recorder preserves the same output offsets
and retention budget. It cannot read back missed writes through a file
descriptor held by the previous process.

The recorder compares the complete eBPF object and the user slice it was
loaded for. With the same toolchain and inputs, moving a checkout now
preserves that object. The first upgrade from an older build can still
replace the hooks. Schedule it when interrupting active commands is safe.

For frequent kernel program updates, install a recorder that understands
the experimental `live_upgrades` setting first. Then set `live_upgrades = true`
at the top level of `ttxd.toml` or pass `--live-upgrades` on every start.
**Make this change during an idle window.** Enabling or disabling stable
entry points replaces the hooks. Pinning is required. Direct hooks remain
the default and cost less per write. If only the hook mode changes and the
same programs can resume active output, the recorder keeps its existing
mode until an idle restart, even on deployment rollback.

Going back from stable hooks to a release from before 2026-12-25 can leave
`targets-on_pty_output_again`, `targets-on_exec_marks` and
`targets-on_new_task_again` in the pin directory. Nothing runs through them, but
they keep up to 64 MiB of kernel memory until a newer release is installed or the
host restarts. Remove those files to free it sooner.

With stable hooks installed, `just deploy --check` reports **switch programs
on pinned hooks** for a compatible change. `just deploy` has the kernel verify
the candidate while the old recorder drains the rings. A failed verification
leaves the recorder running. After a clean stop the new recorder selects the
verified programs together, preserving command identity, output offsets,
remaining budgets and privacy marks. A manual restart performs any necessary
verification while stopped, so there is less headroom for a burst of output.

A change of user slice, incompatible state or different entry points still
requires replacement. The shells level needs detached recording hooks.
Check for a deferred deployment and the resumed command count as usual.
A crash, replaced hooks, a reboot or `--no-pin` can leave partial output.
Use `--no-pin` when stopping the daemon must also detach its hooks.
See the [restart and saturation measurements](restart-reliability.md) for
the measured costs and limits.

### Choose a storage budget

Run `sudo ttx store status` to see the effective retention targets, the last
retention sweep's raw and derived-text totals, and free space on the store
filesystem. The sweep runs about once a minute. Unavailable measurements
are shown as `-`; `--json` prints every field for scripts, with them as `null`
([`ttx.store.status/1`](api.md#examples)).

Under `ON DISK` is the whole store: recordings with their records, derived
text, packs of kept output, the index, the host log and the rest. No cap covers
the index; the host log has [its own](#the-host-logs-cap). The figures are the
blocks files are given, as `du` counts them; btrfs with compression on spends
less. Small parts are measured each minute, and a part that takes seconds to
walk about once an hour, so what was just deleted can still be counted: the
total says how old its oldest figure is. A part reads `-` until it is first
measured after a start, and while something in it cannot be read, which the
journal names.

The store needs three things of its filesystem beyond files and renames:
working SQLite locking (the index and saved output), read leases (a text
log's last segment expires only once a lease shows nothing writes it) and an
atomic exchange of two names (sealing text). Local Linux filesystems have
all three: btrfs, tmpfs, overlayfs and a FUSE overlay were checked on kernel
7.3, and ext4 and xfs have them too. Network filesystems (NFS, CIFS, 9p) are
not supported. ZFS before 2.2 has no exchange: there text is kept unsealed,
which costs space and nothing else. Where a lease or the exchange is
refused, the recorder reports **Recording cleanup failed**
(`retention-failed`) with the file and the reason; nothing is lost, and the
text it names is kept past its limit.

Each limit is set in `/etc/ttx/ttxd.toml` or by the daemon flag of the same
name; a flag overrides the file. Settings are taken in this order, each
overriding the one before: built-in defaults, the file, flags, then what root
saved while the daemon ran (`ttx capture level`, the dashboard's Storage tab).
`ttxd --print-config` prints the configuration the daemon would start with as
TOML, each value followed by its source (`default`, `file`, `flag`, `saved in
store`); it reads the store's saved settings when it can, so run it with
`sudo` to see them. With `--annotated` it documents each key beside its
value.

| Daemon option | File key | Default | What it controls |
|---|---|---|---|
| `--data-dir DIR` | `data_dir` | `/var/lib/ttx` | Root-only recording store and index location |
| `--raw-cap SIZE` | `retention.raw_cap` | `20G` | Recorded terminal bytes and their segment indexes |
| `--text-cap SIZE` | `retention.text_cap` | Four times the raw cap | Derived-text archive and its segment indexes (a run's text goes with its record first) |
| `--promised-age AGE` | `retention.promised_age` | `7d` | How long everything is meant to be kept. It removes nothing: a cap that takes younger data [is told of](#when-a-limit-takes-what-was-promised) |
| `--shells-cap`, `--ptys-cap`, `--pipes-cap SIZE` | `cap` in `[retention.shells]`, `.ptys`, `.pipes` | None | Each kind's share of the raw cap |
| `--shells-max-age`, `--ptys-max-age`, `--pipes-max-age AGE` | `max_age` in the same tables | None | How long after its last write a segment of that kind is kept |
| `--pin-dir DIR` / `--no-pin` | `pin_dir` / `pin = false` | `/sys/fs/bpf/ttx` | Kernel capture continuity across daemon restarts |
| `--indexer TTX` / `--no-indexer` | `indexer.path` / `indexer.enabled = false` | `ttx` beside `ttxd` when available | Derived history, search, and retained text |
| `--relay-commands A,B` | `relay_commands = ["a", "b"]` | Built-in remote-client list | [Relay commands](#relay-commands): programs whose far side reads what is typed, so that each line typed to one is a command of its own. The list given replaces the built-in one |
| `--ssh-scripts` | `ssh_scripts = true` | Off | Keep the text of [a script file given to `ssh`](#a-script-file-given-to-ssh) with the command that sent it |
| `--interactive-programs A,B` | `interactive_programs = ["a", "b"]` | Built-in list of emulators, multiplexers and sshd | Programs someone sits at: a terminal held in the end by one is listed as interactive. Names as the kernel has them (15 bytes); the list given replaces the built-in one, and what is already recorded is judged by it after a restart |

The dashboard's **Configuration** page lists every setting as the daemon would start with
it now, where each came from (default, file, flag, or saved in store), and what it is for,
beside what the daemon is running with (the Configured and Current columns), under the
heading of the table the file has it in (`[retention.pipes]`, each `[[rules]]`), those it
cannot change included. A list (`relay_commands`, `interactive_programs`, a rule's
`program`) is one item to a line under a count that folds it away; one the page can change
has **Add one…** and a × beside each item, and the change waits for **Save for the next
start** like any other. The level, typing and the retention limits the Storage page sets
are under a fold at the foot, **Set on the Storage page**, which says where each is
changed. **Capture rules in force** lists root's `[[rules]]` as the running daemon
holds them, as `ttx capture` does, with the paths that match nothing now. A sign-in that may manage can change
six of them there: `relay_commands`, `interactive_programs`, `retention.runs_cap`,
`retention.output_cap`, `retention.output_max_age` and
`retention.output_max`. They are saved in the store (`start-config.toml` in the data
directory, kept through a reset) and, like the level and the retention limits saved there,
win over the file and the flags at a start; **Unset** leaves a key to the file and the
flags again. No setting that names a program root runs or a directory root writes can be
set from the page: those are the file's. Nothing takes effect before a restart, and
**Restart the daemon**, once `restart` is typed, stops the daemon as on a signal and starts
it again in place by the same flags (about two seconds without capture; on a slow disk it
first records on for up to ten seconds). A configuration that would not read is refused
before anything is saved or stopped, and the daemon is left running. So is a restart while a user's recording directory does not answer, since the daemon
could not start again until it did; the refusal names the user. That settings were saved and a restart asked is in the daemon's journal, as root's:
which sign-in asked is not recorded. A lower `retention.output_cap` expires each user's oldest
kept command output past it at the first retention pass after the restart, and a lower
`retention.runs_cap` each user's oldest ended runs.

Sizes accept bytes or binary `K`, `M`, `G`, and `T` suffixes; in the file,
a size or age is a string (`"20G"`, `"30d"`) or a whole number of bytes or
seconds. `--output-max`, `--output-cap` and `--output-max-age` (below) are
`retention.output_max`, `retention.output_cap` and `retention.output_max_age`. With both
defaults, plan for 100 GiB of retention targets plus headroom. Active
segments, the SQLite index, host process logs, and recent writes can make
actual disk usage higher. Above 125% of the raw target, the daemon can
expire eligible raw segments before their text is indexed. Lowering a
target may permanently remove old history or replay data.

`retention.compress = true` (`--compress`) has the daemon rewrite each segment nothing
writes to any more as zstd blocks, once, a little each minute: about a fifth of the size
on any filesystem, with replay, export and search reading it as before. A recording
lists at the size it holds; the storage totals and the caps count what its files take.
It is one-way for the binaries: a ttxd or ttx older than this setting skips a sealed
segment it cannot read. To go back, stop ttxd, run `ttx debug unseal /var/lib/ttx`, and
take `compress` out of the file, which an older ttxd refuses as a key it does not know,
before starting the older one. Unsealing needs about five times the sealed bytes free,
and the caps count what files take: a store that filled to a cap while sealed loses its
oldest recordings at the first pass after it is unsealed, unless the cap is raised first.
The text log is sealed with the rest; anything under `owned/` is not. A closed run's
`ends` file (a line for each command that wrote nothing) is sealed too, where that saves
a disk block. A ttx or ttxd without that form shows those commands' output as not known
to have been followed until the store is unsealed, and its own `unseal` passes over them:
unseal with the ttx of the release you are leaving.

With `compress` set the daemon also [compacts finished packs of kept
output](#compact-saved-command-output), one a minute.

The daemon also [compacts sparse output packs](storage-design.md#expired-output-packs)
after every output in the pack has expired and the file has been idle for
an hour. With `compress` set it compresses the rows left in such a pack
instead: to about a sixth where runs have hundreds of commands, and to
less gain the fewer they have. That needs free space of twice the pack,
256 MiB and `min_free`. Either way it keeps each
command's expiry record and original byte count. The retention limits and
listed recording sizes stay the same. At most one pack is considered per
minute. Busy packs are retried later, and so are volumes without that
space (256 MiB without `compress`). On a volume with snapshots, old blocks may stay allocated until the
snapshots expire.

Raw recordings come in three kinds. Shells are `ttx shell` recordings,
with the daemon's observed copy of one once its terminal has closed (the
daemon's own owner record names the shell's proxy only then; until then
the copy counts as a pty). Ptys are the other observed terminals. Pipes
are runs, commands started without a terminal, with the output kept beside
them. Each kind can have a cap of its own and a maximum age; zero or
leaving the option out means none, which is the default. A kind's cap is
a share of the raw cap: the daemon refuses one larger than the raw cap, at
start and from the dashboard. A kind over its cap gives up its own oldest
segments whose text is indexed, and only its own; unindexed text waits.
Over the raw cap the order is by kind, not age: pipes go first, then ptys,
then shells, oldest first within each. Of these, only the raw cap has the hard
limit, 125%, past which segments go before their text is indexed. A user's cap for runs
(`retention.runs_cap`) does not wait for the indexer either. Whichever of the two took a
segment too soon, the `retention-unindexed` notice counts it. Ages take `s`,
`m`, `h` or `d` (`30d`, `12h`, `90m`) and apply to each segment by its
last write, so a terminal left open for weeks sheds its old segments while
it runs. An age never takes text the indexer has not logged, the newest
segment of a recording that may still grow, a run still being written, or
output not yet finished or indexed. Kept output counts against the pipes
cap and age, beside its own `--output-cap` and `--output-max-age`; it does not count against the
raw cap, so `pipes_bytes` in `ttx store status --json` is the runs' share of
`raw_bytes`, and the pipes cap is measured against that plus
`output_bytes`. Without an indexer (`--no-indexer`) no text is logged and
ages take only observed copies a `ttx shell` also saved; the daemon warns
at start. Retention's order applies to `ttx store prune --kind` too: a
closed shell's observed copy is pruned with shells.

The indexer records the last archived segment in a file named `rendered`
under the recording's text directory. A closed run is searchable at once,
but gets this marker about 45 seconds later, once its text is on disk: until
then its raw stays, and after a power cut it is indexed again. Retention
accepts the marker only
when it names a segment in that recording or its saved expiry marker.
For the pipes cap, a closed run's kept output requires confirmation
through its final segment, even if that segment has already expired.
An unreadable or invalid marker leaves the recording subject to the
unindexed limits above. Check indexer progress and storage health before
lowering a cap to force space reclamation.

The caps count what ttx holds, not what the disk has left. `--min-free`
(`retention.min_free`, default 1G; zero is none) is a floor under the free
space of the store's filesystem, whoever fills it. Each retention pass
reads the free space; while it is under the floor, raw segments whose text
is indexed expire in the raw cap's order (observed copies, then pipes,
ptys, shells, oldest first within each) until as many bytes have gone as
the filesystem was short, whatever room the caps have left. Their text
stays searchable; only replay of what went is lost. The floor never takes
a segment whose text is not indexed, the newest segment of a recording
that may still grow, derived text or kept output. The free space is read
again at the next pass rather than counted from what went, and a pass
spends at most a second on it, so a filesystem that compresses takes
several passes. Where a snapshot still holds the segments, expiring them
frees nothing, and the floor goes on until no indexed raw is left: set
`min_free = "0"` on a store kept under snapshots. A filesystem no larger
than the floor, or one that reports no size, has no floor, and the daemon
says so at start. A `retention-free-floor` notice says each pass how short
the filesystem is and how many segments went. When it says none was left
to expire, ttx can free no more by itself, and recording stops when the
disk is full.

A deletion needs a few kilobytes for its note, so with no byte free `ttx store
delete` fails with `No space left on device` and leaves the recording as it
was. Make a little room outside the store, then ask again. Before P131 such a
failed deletion of a `ttx shell` recording could be asked again and be called
done while the copy its terminal showed stayed: `ttx store prune --kind ptys
--older-than 1s` lists what is stored of terminals (it deletes nothing without
`--yes`), and `ttx store delete` removes that copy by its own id.

#### The host log's cap

The host log (`host/` in the data directory, readable by root only) holds the
start and end of every process on the machine, and beside them what the rest
of the store rests on: whose each recording is, which terminal a process was
on, and where events were lost. `--host-log-cap` (`retention.host_log_cap`,
default 4G; zero is no cap) bounds what it takes on disk, as `ON DISK` counts
it. Past the cap its oldest segments are rewritten without the starts and ends
of processes that had no terminal, until the log is a tenth under the cap. On
one busy workstation those were 99.4% of the frames, and a segment without
them took about half a percent of its room.

Nothing else is removed: ownership, what processes did while on a terminal,
lost-event marks and token marks stay for good, and so do recordings, runs,
their commands and search, which do not read what goes. What is lost is the
answer to "did this process run?" for a process with no terminal, once its run
has expired or been deleted, or where no run was recorded, and how a process
ended that outlived its terminal. It cannot be got back.
Each rewritten segment ends with a `processes-thinned` mark that says how many
went and from when to when, which `sudo ttx debug dump` prints.

The segment being written is never touched, nor one that does not read
whole, a torn end after a crash included: the journal names each. A
`retention-host-log` notice says what a pass removed.
`retention-host-log-protected` says once that the log is over its cap and
nothing more can go; what stays is small, so that takes a very small cap or
unreadable segments.

#### Copies that go first

A `ttx shell` is held twice: its own recording and the daemon's observed
copy of the same terminal. Once the shell has exited and the daemon has its
final upload, the observed copy is the first raw to expire when the store is
over its raw target. Under the target both are kept. A shell killed before
that, or one still running when its own recording was thinned, keeps its
observed copy to the hard limit. A shell that dropped output under load
marks the gap in its recording; the observed copy is not kept to fill it.

If your disk can spare about 30 GiB plus headroom, one starting point is
`--raw-cap 10G --text-cap 20G --runs-cap 2G`. Measure usage after normal work before
increasing either target. Larger raw limits retain more asciinema replay.
Larger text limits retain more searchable history after raw data expires.

The SQLite search index stores each identical rendered text chunk once,
with a reference for every occurrence. On replay, an intact recording
reuses the matching prefix of its confirmed text archive. Earlier expiry
can shift where chunks end, so the archive may retain overlapping lines
at that boundary. The raw recording segments and
derived-text archive are uncompressed unless `retention.compress` is set.
With it, or on request, finished pipe output also shares identical chunks.

### Compact saved command output

Run `ttx store compact` for a read-only preview of your finished pipe
output. Run `ttx store compact --yes` to apply it. Root can select one
owner with `--uid 1000`. Without that option even root sees only its own
packs. In the dashboard, a managing sign-in can open **Storage → Usage
and limits → Compact command output**, choose an owner UID, preview
savings and apply them. Changing the UID clears the preview.

With `retention.compress` set the daemon does the same by itself: at most
one pack a minute, the newest first, each once it has been idle for an
hour, and the journal says which. Output that comes late to a compacted
pack stays as it came until you compact on request. A busy pack is tried
again after an hour, and one over a limit not until it changes. After
those it takes the packs where all output has expired, and compresses the
rows that say so. Without the setting, compaction runs only on request.
It shares unchanged parts of similar
outputs within each owner's hour and compresses them with Zstandard.
It works on filesystems that support the store's SQLite locking and
durability requirements. Capture, search order, replay timing, command
history and retention charges stay the same. The savings shown are
reductions in pack file lengths. Filesystem compression, block allocation
and snapshots can change how much free space actually returns.

The preview screens out rewrites likely to grow on compressed storage.
When large outputs compress better together, the worker can keep those
raw and share only smaller outputs. This check can skip a useful rewrite
on an uncompressed filesystem. See the [measured tradeoffs](storage-design.md#testing-the-savings-check-on-2026-12-16).

Only one requested job runs at a time, and the daemon starts none of its own
meanwhile. A pack must have been idle for an hour.
The worker reads large packs in batches. The [rewrite limits](storage-design.md#manual-output-compaction)
are 256 MiB each for the pack file and live output, 64 MiB per destination
and 128 MiB for the replacement file. Apply checks eligibility again, so
the final totals can differ. The free space estimate includes a 256 MiB
capture reserve. Stop the command or use the dashboard stop button to
finish after the current pack. Completed packs stay committed. Retry busy
or changed packs later. A pack over the size budget remains readable in
its existing format.

**Before downgrading** to an earlier ttx or ttxd, take `compress` out of
the file and restart ttxd, or it compacts again what you restore. Then run
`ttx store compact --restore` to estimate the required space and
`ttx store compact --restore --yes` to expand the shared records. Do this
for each affected UID on the newer daemon. Resolve failures and deferred
packs, then verify another restore preview reports zero eligible packs.
Use this version or newer to restore packs with over 64 MiB of linked
output. Restore prepares densely shared packs in memory to shorten the
writer lock. Large packs and packs with mostly raw output can still delay
other store maintenance while the worker expands links in place. For those
packs the [preview estimates SQLite page use](storage-design.md#restore-space-estimates).
Apply checks free space again and caps database growth. If the pack hits
the cap, SQLite rolls back that pack and the worker reports it as deferred.
Free space and retry the restore. Allow extra room for other writers.

Restore also expands the compressed rows of expired output (version 3
packs). A client from before commit e74e0c9 (2026-12-22) shows those
outputs as never kept, not as expired, and a ttxd from before it refuses
the pack. If a restore names a run whose
expired rows are damaged, delete that run and restore again.

Older clients cannot reconstruct shared records and older daemons refuse
packs of a later version. Installing the new binaries alone never converts a pack.

### Open the local dashboard

With matching versions of `ttx` and `ttxd` installed and the daemon
running, start an operator session:

```sh
sudo ttx dashboard serve
```

Run `ttx dashboard code` in a terminal on the host, as yourself. It asks
`sudo` for the code alone (the dashboard mints it over its root-only
socket), prints the code and the address, and, where there is a display (`DISPLAY`
or `WAYLAND_DISPLAY`), opens the address in your default browser with
`xdg-open`, signed in: the code rides in the address's fragment
(`#code=XXXX-XXXX`), which a browser sends to no server or reverse proxy,
and the page takes it out of the address bar and history before it signs
in with it. The code is in no command line, where any local user could
read it and sign in first: `xdg-open` is given a page in
`~/.cache/ttx` (`$XDG_CACHE_HOME/ttx`; the directory 0700, the page 0600)
that sends the browser on, removed 30 seconds later, or at the next run.
The address is the dashboard's `--origin`, or its loopback one.
`--no-open` only prints; `--qr` also prints the address as a QR code, for a
phone, and is refused for a dashboard without `--origin`, which a phone
cannot reach. Run as root (`sudo ttx dashboard code`) it prints the
code and the address and opens nothing: root's browser is not yours. A
code can also be typed into the page (`XXXX-XXXX`, in any case, with or
without the dash). With more than one dashboard running, name its port
with `--port`. By default the code grants monitoring:
reading everything and naming sessions, which can replace or remove a name
another viewer or `ttx store label` gave. Add `--manage-retention` to allow
retention changes.
A code signs in one browser, once, and expires after five minutes. After
five wrong codes in a minute the dashboard takes none, right or wrong, until
the minute is out: so anyone who can reach `/api/login` can hold off code
sign-in with five wrong codes a minute, though passkey sign-in is unaffected.
The browser stores the session
for page reloads for up to eight hours (longer under `--origin`, below). Browser tab duplication or restore
can preserve that session. **Sign out** revokes it on the server. Ctrl-C in
the launcher ends all its sessions.

A recording opens with the environment its shell was started with: the
daemon reads it for an ordinary terminal's session leader as the terminal
first speaks, and a `ttx shell` records what it gave its command. It is
the starting environment only; what the shell exports later is not seen.
A shell whose environment cannot be read in time, for some ten seconds, is
recorded without it. The journal says so the first time a look is late, once
for each run of the daemon.
Variables whose names look like secrets (`TOKEN`, `SECRET`, `PASS`, `KEY`,
`AUTH`, `GRANT`, and the like), URLs that carry a password, and long random
values are kept by name with the value hidden; that is a guess, so treat
the rest as you would the recording. The dashboard shows it under
**Environment** on an open session; `ttx store export` leaves it out of the cast.
A terminal whose session leader is not yet a shell when it first speaks (an
ssh login that prints a banner, `su`, `sudo`) records none, and so do
private shells and recordings begun before this was built.

An open command has **Input by input**: each line it was given while it ran,
whether it was typed or who sent it, and what it brought. It opens by itself
for a relay (`ssh`, `mosh`, `telnet`, `kubectl exec`, `docker exec`), whose far
side is otherwise one stretch of output, and for a program with a prompt of its
own (`psql`, `python3` with nothing to run). Where the far side's shell marks its
commands, each is a command of its own instead, [listed under the
relay](#what-was-given-to-a-program), and one that was sent says **from** whom on
its row. Typed keys are counted, never kept: the line shown is
the one the terminal showed. Sent text is given only where the terminal showed
exactly that; anything else, such as a password for the far side, is said to
have been sent and not given. An input given before the last was answered is
marked, since the output could belong to either. Of a very long command only the
latest part is read. An observed terminal does not say who gave an input.

### Relay commands

What is typed while a relay holds the terminal goes to its far side, which nothing here
sees, so each line sent is listed as a command of its own. The built-in relays are `ssh`,
`mosh-client`, `telnet`, `et` and `kubectl`. To add one, give the whole list and restart:

```toml
relay_commands = ["ssh", "mosh-client", "telnet", "et", "kubectl", "autossh"]
```

- It holds for observed terminals, from that start on. What was recorded before keeps the
  list it was made under, and `ttx shell` always goes by the built-in one.
- A list that is not the built-in one is written into each such recording, where whoever
  may read the recording can see it.
- Install `ttx` before or with `ttxd`: an older indexer passes over the list, and over what
  is said below of scripts, and what it has indexed is not corrected later.
- A program that opens a terminal on this host, such as `docker exec` into a local
  container, has that terminal recorded as well. Listed as a relay, its lines appear twice,
  once for each terminal.
- A relay that a script or a subshell runs counts where its input is the terminal. The
  daemon looks at that as the relay starts, and never at what goes through it. An `ssh` that
  reads a pipe, as under `git push` or in `cat list | ssh staging`, lists nothing, and
  neither does one in `$(…)`, one that ended before the daemon looked, or one run by a
  script the terminal was opened with (`xterm -e ./script`). In a `ttx shell`, and in
  recordings made before this was built, only a relay that leads its job counts.
- One exception: in a nested shell with no prompt marks that has run nothing yet, a line
  typed ahead during `$(ssh …)` is listed as the far side's.

### A script file given to ssh

`ssh staging < deploy.sh` types nothing, so no terminal shows what the far side was told
to do. With `ssh_scripts = true` in `ttxd.toml` and a restart, the daemon keeps the
script's text with the command that sent it, on ordinary terminals, in a `ttx shell` or
`ttx exec`, and at level `pipes` in commands that have no terminal. It is off by default,
and the dashboard cannot turn it on.

Open the command: **Input by input** gives the script first, with its file name, its size
and when it was sent. The command's output is not divided by the script's lines, since
`ssh` sends them all at once.

A script is kept only when all of this holds:

- By the command line, the far side is a shell that reads it: no far command, or one such
  as `bash -s`. A `RemoteCommand` in `ssh_config` or a command the server forces is not
  seen, so what was sent to one is kept as if it were a script.
- Its input is a regular file on a local filesystem (not an overlay, as in a container), open for reading, still linked, and
  owned by the user who ran `ssh`.
- Its recording is that user's alone, and capture is on: not paused, private, muted, or under
  a rule that keeps output out.
- It is text and holds no private key.

At most the first 64 KiB is kept. What reads as a password or a token is replaced by
`(hidden)`, to the end of its line. That is a guess: a secret under a plain name is kept as
written. A script is not searched, a token is never given one, and `ttx debug dump` prints
only its name and size. It expires with the part of the recording it is in and cannot be
removed alone: `ttx store delete` removes both. Turning the setting off keeps no more, and leaves what was
kept.

Not kept, and not said to be missing:

- A script in a pipe (`cat deploy.sh | ssh staging`) or written in the command line
  (`<<EOF`, `<<<`).
- One sent under `sudo`, or on a terminal opened before the daemon started.
- One sent by a command that was already running when the daemon restarted, where the
  command has no terminal.
- One whose `ssh` ended at once, as when the connection is refused: it can be gone before
  the daemon reads its input.
- One sent in a `ttx shell` started with an older `ttx`.
- Those of other relays (`docker exec -i`, `kubectl exec -i`).

### What was given to a program

A command typed or sent while a program such as `ssh`, `sudo -s` or a second shell
held the terminal is kept with the process group of that program. The list has
**Newest first**, each command alone in time order, and **By process**, each under
the one it was given to; that one counts them by who gave them
(`3 commands: 2 keyboard, 1 from uid1000/bot`), of those that are listed. An open
command shows the path it took: `uid1000/bot, sent → this terminal → ssh staging →
the shell inside it`. All of it is what was recorded except the last step, marked
**inferred**: the far shell is known by the marks it writes (OSC 133), and what ran
there was not seen. `ttx index commands --by-process` lists the same in a terminal.

For this a `ttx shell` records in its own recording, each time the terminal
changes hands, the process group that has it, the time, and the name of the program
that leads the group: no arguments and no bytes. Nothing of it is written while the
session is paused or private. For other terminals the daemon has it from the kernel.

A session given a command (`ttx shell make -j8`) also records that command's arguments and
the directory it started in, once, whatever the capture level. They read as a run's do: what
looks like a secret is kept as `(hidden)`, and of very many or long ones the first 256,
4,096 characters of each and 64 KiB in all. It is listed as a command of the session, with
its exit unless the session's first segment expired before it ended. Where it is a relay
(`ttx shell ssh staging`), it holds the commands given in it. A private session records
neither. A mute does not reach it: that is for what is
started without a terminal.

The terminal a `ttx shell` was opened in lists that one command, not the commands given in
it. Those are in the session's own recording, with who gave each, and the open command
leads there. The same goes for `ttx attach` and `ttx replay`, and for `ttx exec` at a
terminal. What they wrote is still the outer command's output, and is still found by
search. Both list them where evidence of the terminal's programs was lost while the session
ran, where `sudo ttx shell` or `exec ttx shell` was run within another `ttx shell`, and in
terminals closed before this was built.

What it does not tell:

- One program is one level: an `ssh` started from within the far side is not seen
  here, so its commands stand beside the far side's own.
- A far shell without marks has no commands of its own. Read it by **Input by input**.
- A `ttx shell` looks as it reads output and input, so a program that neither writes
  nor is typed to is not named, and a very short one can be missed.
- Input that does not pass the terminal (a pipe, `ssh host < script`) is not an input to
  anything here. A script file can be kept [with its command](#a-script-file-given-to-ssh).
- One line that runs two programs (`ssh a; ssh b`) holds what was given to either.
- A `ttx shell` takes commands from marks alone. Where its own shell marks nothing, a far
  side's marked commands are listed, with no command to stand under.
- Recordings closed before this was built stay flat. A `ttx shell` open across the
  upgrade does too, since it goes on as the program it was started as. An observed
  terminal that is open is read again as far as its recording is kept, so its earlier
  commands are grouped as well.

At level `pipes` the daemon records
the commands that are started without a terminal in a login user's session,
as a coding agent starts its commands (a process with no controlling
terminal that leads its session or its process group). For each it keeps
what it was started with (its arguments), its user, the directory it ran
in, and its exit, with which process launched it. It also notes where the
command's standard output and standard error pointed as it started (a file
and its path, a pipe, a socket, a device, or closed, and whether the two
were one), which the dashboard shows as **Output went to**. The process
that holds a `ttx shell` session is left out where the daemon can tell it,
since the session is listed itself, with the command it was given.

`ttx exec CMD...` runs one command so that it is recorded, prints its output
and leaves with its exit code (128 plus the signal that ended it). With
standard output at a terminal it is `ttx shell CMD`: an owned, recorded
terminal. Anywhere else (a pipe, a file, a script, an agent) it runs the
command on the standard input, output and error it was given, stdout and
stderr apart and byte for byte, in a session of its own with no terminal,
so the daemon records it as a run launched by `ttx exec`, with what it
writes. That happens at level `pipes` only: at another level, or when the
daemon does not answer within a second, one line on stderr says the command
is not recorded, and it runs anyway. It is not recorded either, with no
line said, where any run would not be: outside `user.slice`, under a muted
launcher, or when the terminal `ttx exec` was started from is paused,
untracked or private. Past eight new runs a user opens within about a
second, the command goes to that user's catch-all run; and when `ttx
exec` is itself a recorded command (an agent ran it), the command joins the
agent's run. `--pty` and `--no-pty` choose the mode instead; `--no-pty` at a
terminal leaves what the command prints on the terminal's own recording,
not in the run.

Ctrl-C, Ctrl-\, SIGTERM and SIGHUP sent to `ttx exec` are passed to the
command's process group, and when the command dies of one, `ttx exec` dies
of it too, so a shell loop around it stops on Ctrl-C; a signal ignored when
`ttx exec` started (`nohup`) stays ignored for the command. Ctrl-Z stops the
command and then `ttx exec`, and `fg` or `bg` resumes both. A `ttx exec`
killed outright takes the command with it, but what the command started in
its group can outlive it.

What each such command writes there is kept as well, when it is a file, a pipe or a socket: the first and last halves
of `--output-max` bytes of each (default 5M), with a line where bytes in
between were not kept, beside the run as `<cid>-<slot>.out` while the
command can still write there. Within a minute or so of its end that file
moves into a row of its user's pack for the hour the run began,
`packs/<uid>/<hours since 1970>.sqlite`, which the daemon alone writes and
everything else reads: a store written by this version is not read whole by
a daemon from before packs. A file on a
local filesystem is read back at the command's end when the kernel did not
see every write to it, if the command was still running when the daemon took
it up. An overlay, as a container's own files are on, is not local: its layers can be a
user's own filesystem, which answers when that user likes. The files are looked at when the command starts, and read at its end, on threads of their own.
Capture waits for slow ones at most 100 ms and 200 ms in any second. What takes longer, or is
under another process's lease, keeps its gap, and a file not looked at in time has no path. It also
waits for a CPU to be free for them, on a busy host, at most 800 ms in any second for looks of
every kind together, and then does without them in the same way: with two busy threads for each CPU, 200 such commands a second lost nothing and 1000 lost
about half of their paths. The journal says so once for each kind (`took too long to look at`). Bytes a command `splice`s, `sendfile`s or `copy_file_range`s there
(GNU `cat` 9.x does) are kept too, on x86-64, where the daemon could read the
kernel's addresses in `/proc/kallsyms` when it loaded the hooks: with the
kernel's default `perf_event_paranoid` of 2 that takes `CAP_SYSLOG`, which
`ttxd.service` grants. The kernel log is hidden from the daemon's own view, but code that took the
daemon over could still open it through another process's root.
Hooks loaded under a unit without it stay as they are until they are loaded anew, as at
the next boot. Kept output expires by two checks, each on its own: what ended longer ago than
`--output-max-age` (default 7d), whatever room is left, and each user's oldest past
`--output-cap` (default 10G, over twice what a busy host's output takes in a week).
Either takes it, and the command says it expired. A run's packed output goes together,
by when the last of it ended, so the age can run up to a day over, never under. The
first pass after an age is set or shortened takes everything past it at once. An
hour's pack that the daemon cannot read (`retention-pack` names it) expires nothing
singly. It is left unread until it changes or 50 minutes pass, and removed whole once
it has failed for 50 minutes and its last write is older than the age; its commands
then show no output. With no age it stays until it is repaired or removed by hand.
Kept output's
text is searchable and names the command that wrote it; the dashboard shows
it in the command's fold, and `ttx store export --store <run> --command <id>`
gives it as a cast. It is kept as written, secrets included: mute what should not be, or
use `ttx private`. Standard input (but for [a script file given to
`ssh`](#a-script-file-given-to-ssh), where that is on), other descriptors, terminals, and
what a command's children write after it exits are not kept.

`ttx capture mute <pid>` stops recording what a running launcher starts, for its
life (yours, on sudo's prompt, or root's); `sudo ttx capture mute
--program <name or path>` does it for every process running that program,
now and later. `--delete` also deletes the runs it already left, `ttx capture mute
--unmute ...` takes a mute off, and `ttx capture mute --list` shows them. A mute
stops what is started after it: commands already running are recorded to
their end. A failed save leaves the previous mutes active. If the daemon
cannot read or parse an existing `<data>/muted` file at startup, it reports
`mutes-unavailable`, refuses mute changes and pauses recording new commands
outside terminals. Terminal capture continues. Restore the file from a
known good copy or repair the damaged record, restart `ttxd` and check
`ttx capture mute --list` before relying on command capture again.

Commands are kept per login user under `<data>/runs/<uid>/`, one recording (a run) per launcher for at
most a day, and never in the host log. `sudo ttx debug dump` prints a run's
segment; remove a run with `ttx store delete`, never by hand under `<data>/runs`. Each becomes a command in the index (found by `kernel-argv`, with
its line, directory, exit and duration, and nothing of what it printed), so
`ttx index commands`, search and the dashboard have them. A run holds at most
2,000 program launches. Serial workloads normally move to the next run
after 1,980 launches. With many commands running at once, the recorder
moves new commands earlier to leave room for one more `exec` per live
process. A wrapper, its replacement, output and exit stay in the same run.
This can produce smaller runs when many processes never replace themselves.
Longer chains of replacements can still exhaust the reserve. If a hard
limit prevents recording a launch, the recorder reports `run-capacity`
and continues to accept output and exits from existing commands.
In the dashboard a run is a row under **no
terminal** in the cabinet, in the day it started, with the program that launched its
commands (`claude`, `codex`, `make`) as its kind; a run `ttx exec` launched is under
**ttx exec** instead. A run's commands are listed as the
tree they were started in (**By process** in Sort: a command sits under the
one that started it, by process id). Its commands join the latest-commands feed when **No terminal** there
is switched on (off by default: an agent at work starts many a minute). Runs count against the
raw target like any recording, and a user's runs have a cap of their
own (`--runs-cap`, `retention.runs_cap`, default 8G, each run charged at least 16K; zero
is no cap): past it that user's oldest sealed runs expire first, so a storm of
commands cannot crowd out terminal history, as long as the users' caps together stay
well under the raw target. Kept output is not counted in it. A run's history goes
with its record: once all of a sealed run's raw has expired, by this cap, the raw target
or an age, its derived text expires at a following retention pass (a few hundred runs a
minute at most) and the indexer then drops its commands and text from search. Once its
kept output has expired too, nothing of the run can be read again, and a following pass
removes it whole: its directories, its rows in its hour's output pack (and the pack with
its last row) and its rows in the index. What stays is one 64-byte line in
`runs/<uid>/expired`, the ledger of expired runs, so `ttx store delete <run id>` answers
that the run expired, and when, where it would otherwise say there is no such recording,
and so does an export of it. The run is in no listing. A run with
anything unexpired keeps its directory and its expiry records as before. A
terminal's derived text outlives its raw, up to the text cap. While a terminal is open,
what it showed at the end of each finished segment is kept beside that text
(`text/…/<segment>.screen`, a few kilobytes each, readable by root only), so lines still
on its screen are not lost with the raw that drew them. Such a file goes once a later
segment's raw has expired, when the terminal ends, or with the recording. It can hold
text the terminal has erased since, an editor's screen included, for that long after the
raw itself went; search does not read it. The run cap is therefore what bounds the index's growth from
agents' and tools' commands: at about 0.17 GB of run records and 0.48 GB of
index a day (measured on a test host where an agent app polls git every few seconds, December 2026), 8G is about seven weeks of
runs and an index near 23 GB. Raise it for a longer history. `ttx store delete <run id>` removes
a run, open or sealed: as root, or as its user on sudo's prompt, as for any
recording (an agent cannot delete the record of
what it ran). That is how a command line that carried a secret is taken
out, at the cost of at most that launcher's day. `ttx store prune
--older-than AGE` deletes in bulk, under the same rules: every whole
recording you may delete (root: every one) last written longer ago than
AGE (`90s`, `10m`, `1h`, `2d`), only of each `--kind` given (`pipes` for
runs, `ptys` for observed terminals, `shells` for `ttx shell` recordings).
`--smaller-than SIZE` (`512`, `4K`, `1M`) takes only recordings whose
files, a run's command output included, hold less than that; a terminal
with no output still holds a few hundred bytes of its state.
It takes the filters `ttx search --store` does (see
[metadata filters](#inspect-a-recording-from-the-cli)), with the command
filters held to every command: a recording goes only if it holds a
command and every one, as the index found it, passes them all. So
`--command PATTERN`, repeated, takes only recordings whose every command
matches one of the patterns (`ls`, `ls *`, `cd *`: `*` and `?` as a shell
matches names), and `--exit 0 --command 'git status*'` only those whose
every command was a `git status` that succeeded. A command lacking a
field a filter reads (no exit status, no directory) does not pass it.
`--no-commands` takes those with none, alone or beside command filters.
Both need the daemon's indexer, and a recording it has not taken in as it
is now is left. Without `--yes` it lists them and deletes nothing. With it, a line
on the terminal counts them off as they go, a few hundred at a time,
Ctrl-C stops it before it takes another (a few marked just before may go
unshown: the daemon's audit names them), and at the end a summary gives
each kind's count and size, what was refused and why, and what was left;
every recording's outcome is in a log the summary names
(`/var/log/ttx/prune/` for root, `~/.local/state/ttx/prune/` for a user). A run or an
observed terminal still being written, and a `ttx shell` recording whose
shell still runs, is left whatever its age, and named. A shell an agent starts
and what that shell starts are one run, the agent's. A run belongs to the
login user of the session it ran in, so a command run through `sudo` stays
with its user, while one run through `pkexec` or a system service, which
get a session of their own, is filed under root.

Nothing is recorded for a private terminal's processes, nor for anything
begun under a terminal that was paused or untracked when it was made, at
any remove; that mark lasts the process's life, past the terminal's being
tracked again. What reads as a secret on a command line is kept as
`(hidden)`: the value of an option, assignment or `-H` header whose name
says secret, a URL carrying a password, and long random words. That is a
guess, so treat the rest as you would a recording. Commands started by a
user's service manager (`systemd --user` units) are recorded like any
other, whoever asked for them.

If the kernel cannot mark a private process or terminal, host capture and
observed typing stop and the daemon reports a health notice. The stop stays
with pinned capture across daemon restarts. Use `--no-pin` for isolated
capture runs, where a daemon restart drops its kernel maps.

Sessions can be named. `ttx shell --name NAME` names the session and its
recording as it starts: letters, digits, `.`, `_` and `-`, at most 64, and
not a name one of your running sessions has (that is refused before the
command starts). `ttx store label <recording> [text]` names or (with no text) unnames one
afterwards, and `ttx store label . text` names the `ttx shell` you are in. In the
dashboard any signed-in viewer can name a session, by a click on its name
on an open session or **⋯** beside it in the list; everyone sees the names, and the cabinet's search
finds sessions by them. A label is at most 64 characters of plain text. A
`ttx shell` has its own recording and the daemon's copy of it. They share
one label from the first time a signed-in dashboard lists the running
session; a shell that ran with no dashboard open keeps them apart.

A recording, or one command of it, can be marked to keep or to remove:
`ttx store mark <recording> keep|remove [--level output|input|command|all] [--command ID]`,
and `ttx store mark <recording> clear` takes the mark away. A mark is a note and no more:
nothing is removed, hidden or kept longer by it yet. `ttx store marks` lists them, and a
listing of recordings carries each one's mark. The level says how much: `output` (what it
wrote; the default to remove), `input` (and what was typed for it), `command` (and its
command line, directory and environment), `all` (the default to keep). Whoever owns a
recording may mark it, from their keyboard, and root any (a token or an issuer that reads a
session's history does not mark it yet); one mark stands per recording or command, each
change is in the audit trail, and a mark goes with a deleted recording: marks are kept
in the recording's own directory, so the store holds any number of them. The API's
listing of recordings carries the marks; the dashboard and `ttx browse` do not show them
yet.

What one command of a run wrote can be removed without the command or its run:
`ttx store remove runs/<uid>/<id> --command ID` (the id as `ttx index commands --store
--recording` shows it). Its kept output goes, and its text from search; the command, its
arguments and its run stay, and an export of it says its output was removed on purpose.
It is noted in the store's ledger of removals and in the audit trail, and is not undone.
Only the run's user, from their keyboard, or root; only once the command has ended; and
only while the run's recording is whole: where part of it has expired, delete the run
(`ttx store delete`). The further levels (`input`, `command`, `all`) are not built.

`ttx shell list` (`--json` for scripts) shows your running `ttx shell`s and
`ttx shell --agent`s: name, recording id, kind, the terminal typing into it (for
one that stays with its terminal, the one it was started on), the shell's pid,
when it started, its last output (to the second), its state (`attached` or
`detached` for a detachable session, `attached (fixed)` for one that stays with
its terminal, `running` for an agent's; in the JSON ([`ttx.shell.list/1`](api.md#examples))
`state` is one word, `fixed` for `attached (fixed)`) and how many
attached terminals only watch. `ttx shell stop ID|NAME` ends one from any terminal as closing
its own terminal would: the proxy sends SIGHUP and SIGCONT to the shell and
its foreground job, keeps recording while they exit, closes the recording,
and the stop prints the exit code (129 for a shell the hangup killed).
A command still running 5 s later is left running and the stop fails;
`--force` kills its process group then, and `--force --now` at once. The
terminal it was attached to sees the shell exit as usual. An agent's
terminal is stopped as when its proxy is hung up: its running command gets
SIGHUP and, 2 s later, SIGKILL, and the stop reports exit 0. `list` and `stop` are ttx's own words after `ttx shell`: run a
program of that name with `ttx shell -- list`. Each proxy keeps a file under
`$XDG_RUNTIME_DIR/ttx/sessions` while it runs; nothing there needs the
daemon. Root's `ttx shell list` shows every user's (with an OWNER column),
read from `/run/user/*/ttx/sessions` and `/tmp/ttx-*/sessions`, and root
with CAP_KILL may stop any of them: the owner is the file's, and a session
counts only while its proxy runs as that owner.

Every command that takes a running session (`ttx attach`, `ttx shell stop`,
`ttx shell group add`, `ttx token issue --session`, `ttx send` and
`--raw`, `ttx attach --view`, `ttx exec --session`, `ttx issuer create`, `add`
and `request --session`) names it
the same way: by its name, its recording id, or the start or end of its id, six
hex digits at least, in either case and with or without dashes, that no other
session's id shares. Ids are UUIDv7 text (`019ab3c4-d5e6-7a00-8a3c-5d1f0c2e9b41`):
the start is the time, so sessions started within hours of each other share it,
and the end (the last six digits, which the dashboard shows) tells them apart.
A name or a whole id is matched first, so a session's name keeps working
when another's id happens to start with it. When a name or a start matches
more than one session (root sees every user's, so two users' `build`), the
command is refused and lists each, with its owner; give the whole id. An issuer's
holder of another uid cannot see the owner's sessions and gives the whole id.

`ttx shell list --group ci` shows only the sessions in group `ci` (started
in it with `--group`, or joined by `ttx shell group add`; the JSON lists the
groups each started in). `ttx shell stop @ci`, or `--group ci`, stops each of
them: it lists them and asks first, at a terminal, and elsewhere stops
nothing without `--yes`. Groups joined by hand are known only to the daemon:
without it, `@ci` matches the groups sessions started in, and says so.

#### Detach and attach

`ttx shell [--name NAME] [CMD]` at a terminal starts its proxy as a process of its own (its own
session, no controlling terminal, standard streams on `/dev/null`, the working
directory it was started in) and attaches the terminal to it. The proxy holds
the shell's pty and records it whether or not a terminal is attached, so:

- Ctrl-] then `d` detaches and prints `detached from NAME (ttx attach NAME)`;
  closing the terminal detaches too. Ctrl-] then any other key sends both, and
  Ctrl-] Ctrl-] sends one Ctrl-].
- `ttx shell -d [--name NAME] [CMD]` (`--detach`) starts a session detached
  and prints its name (its id when unnamed).
- `ttx shell --fixed` keeps the proxy in the process you started, on your
  terminal: it ends when the terminal closes, and `ttx attach NAME` on it is
  refused (`--view` watches its recording). So do a `ttx shell` on pipes (a
  script), one nested in a terminal another `ttx shell` owns (which relays it,
  as before), `ttx exec`, and `ttx shell --agent`.
- `ttx attach NAME` (or its id) attaches; `ttx attach --view NAME` only
  watches. One terminal types at a time: a new attach takes the keys, and the
  terminal that had them is told and only watches from then on. The pty takes
  the typing terminal's size when it attaches and whenever it is resized, and
  the program in front is sent SIGWINCH to redraw. Nothing earlier is replayed:
  a shell at its prompt redraws the prompt, a full-screen program its screen,
  and other output shows from then on.
- When the shell exits, every attached terminal is told `NAME ended, exit N`
  and its `ttx attach` leaves with that code; a `ttx shell` still attached
  leaves with it silently, as before. Attaching, detaching and taking over are
  recorded as `attached`, `detached` and `view-only` markers, with the uid and
  terminal.
- Only the owner and root may attach (the socket is
  `$XDG_RUNTIME_DIR/ttx/sessions/<id>.sock`, mode 0600, and the proxy checks
  the peer's uid; the socket must be the owner's, not a link). Your attach
  types only when it handed the proxy its own controlling terminal, and not
  from an agent's terminal (`ttx shell --agent`, or a terminal one started, or
  under a proxy the registry does not know): an agent types into your session
  through the queue with a token, and its `ttx attach` only watches. What the
  typing terminal sends counts as your keyboard, for pausing, resuming and
  untracking the session's own recording, only when the proxy has checked for itself that the client is yours, is the
  process that connected (pinned by its pidfd, start time and executable, no
  exec since, no debugger attached), sent each read itself, runs the same `ttx`
  executable as the proxy (after an upgrade, start a new session), and is on a
  terminal no other `ttx shell` owns. From a
  terminal a human's `ttx shell` owns, `ttx attach` types but not as your
  keyboard (the daemon could not ask that shell's proxy to vouch for it). What
  is typed without counting as your keyboard is counted, never kept; while the
  session is paused or untracked it is refused, as `ttx send`'s keys are. Root
  may watch anyone's session, and with CAP_SYS_ADMIN type into it: root's keys
  are recorded with their bytes as root's (as `ttx send` records), never as
  the owner's keyboard, and a line they touch vouches for nothing until it
  has run.
- Pause, untrack and `ttx private` take attached terminals dark with the
  session. The daemon darkens the session's own pty (and the proxy stops its
  recording), but an attached terminal is not a relay it can see; so the
  proxy tells every attached client the session is dark and shows it nothing
  more until the client holds its own terminal dark through the daemon, as
  `ttx capture untrack` would. While it is held, nothing else tracks that
  terminal or the ones relaying it (`ttx capture track` on them is refused; a
  timed pause ending meanwhile ends with the hold); when the session is
  recorded again the client lets go, and the terminal is tracked again only
  if the hold darkened it: a terminal you paused before or during the dark
  stays paused. A client that cannot (no daemon, a refusal, output not on its
  own controlling terminal, a terminal tmux or screen draws, an agent's
  terminal, root's watcher) is shown
  nothing until the session is recorded again, and says why. A client killed
  while it holds leaves its terminal untracked until you track it. The daemon
  allows `ttx private` in an attached session when every process on a
  terminal the session's proxy talks to is a `ttx` (its attach clients); a
  terminal drawn by tmux, screen or a container is refused as before.
- `ttx private` never detaches: it ends with the terminal it was typed in.
  If a timed pause expires during a private shell, recording waits for the
  private shell to exit. A separate manual pause still needs a resume.
  Neither root nor a client can resume the display while it is showing
  the private shell.
  When a program such as `script` relays a nested terminal, the outer
  display can still receive buffered output after the private command
  exits. Recording can resume inside the nested terminal, but the outer
  display stays paused until the relay's PTY closes. If you started an
  interactive shell with `script`, exit that shell to close the relay.
  The daemon also treats the foreground terminal that launched a terminal
  emulator as a possible display. That terminal can stay paused until
  the nested terminal closes, even if the emulator uses a separate window.
  If the daemon cannot verify a display or its owner, the private command
  will refuse to start. Run it directly in the outer terminal instead.
- A session outlives your logout only if systemd keeps your processes and
  `$XDG_RUNTIME_DIR` (where it is found again): `loginctl enable-linger`, and
  `KillUserProcesses=no` in `logind.conf` (the default on most distributions).
  With the daemon down when a detached session's shell exits, its proxy waits
  to save the recording with nobody to tell; `kill -INT` its proxy (the
  `proxy_pid` in `ttx shell list --json`) to discard what is unsaved.

With pinned capture, the daemon keeps terminal identities, PIDs and process
start times for attached clients and private relays in a root-only file in
`/run/ttx`. After a restart or a gap in terminal events, these identities can
only keep a terminal paused. A relay such as `script` can still block
recording on the outer terminal after the private command exits. Close the
relay or detach the client, then use `ttx capture track ptsN` to record the
outer terminal again. If the daemon recovered a private shell, it cannot
tell which already-paused terminals displayed it. Those terminals must wait
until all recovered private shells exit.

Run `ttx status` in the affected terminal or `ttx list` to see what is
keeping capture paused. The dashboard shows the same reason for live
sessions with a recording. Open a session to see the next step.

Two containers can each have a `pts0`. Run `ttx status` or
`ttx capture resume` inside the terminal you mean. A timed pause follows
the original terminal even when another one has the same number. It cannot
resume a replacement terminal or override a privacy hold. Root's explicit
`ttx capture resume pts0` is refused while the number is ambiguous.

| Pause reason | What to do |
|---|---|
| Manual pause | Run `ttx capture resume` in that terminal when ready. |
| Tracking off | Run `ttx capture track` to undo an explicit untrack. |
| Timed pause | Wait for the countdown, then check that capture resumed. |
| Privacy protected | Wait for the private session to end. |
| Private relay | Close the nested terminal that can still forward private output. |
| Attachment paused | Resume the attached session or detach from it. |
| Ready to resume | Capture is still off. Run `ttx capture track` in that terminal. |

If several conditions apply, a privacy hold takes priority. Check again
after it clears. The reason never includes the text supplied with the
pause command. Older daemons can report a pause without a reason.

Root can type into a running `ttx shell` through the daemon:
`sudo ttx send --keys pts7 'make test\r'` (or a terminal id; `\r` is return,
and `\e`, `\t`, `\xNN` work as in `ttx send --raw`), one line at a
time. The shell's own proxy does the typing, by its own rules: it waits
for the keyboard to be quiet, refuses while the terminal reads a line
without echo (a `sudo` password; programs that read keys raw, such as a
curses passphrase box, are not recognised), refuses `ttx capture untrack`,
`track`, `pause`, `resume` and `private`, refuses while the terminal is
paused, and records the keys with the sending process and its login user.
The keys are also in your command line, so in `sudo`'s log and your shell
history: do not send secrets this way. The caller must be root with full
administrative capability on the host, and the proxy takes such input
only from the daemon's own process.

A terminal that is not a `ttx shell` is typed into by the daemon itself,
and only while root allows it (`sudo ttx capture level --input on`). The daemon opens the
terminal through a process that holds it, has the kernel confirm which
terminal that is before a byte is sent, refuses while a line is read
without echo or while earlier input is unread, and refuses a terminal
whose capture is paused. It types only where a shell is in the terminal's
foreground: not into an editor, `ssh`, a `tmux` or `screen` client, `sudo`
or any other program, which would take the keys or pass them on, and not
into a terminal a `ttx shell` runs in, was started from, or made. It hands
the keys to the kernel (`TIOCSTI`) and records them with their sender in
that terminal's recording before anything the terminal says in answer.
That is blunt next to a `ttx shell`: the keys can land in the middle of
what someone is typing, the kernel does not say whether a full line
buffer dropped any, and a shell is known by its name. Typing is off, with
a line in the daemon's log, when the daemon lacks `CAP_SYS_ADMIN` or the
kernel identity probe. After a pinned restart a terminal may need a fresh
shell exec to confirm its identity before typing is possible. Losing track
of process events disables typing until the daemon restarts.

To hand a terminal to an agent or another user, make it a `ttx shell`
issue a token for it: `sudo ttx send --wrap pts7` starts one in the terminal's
shell, and a token issued for it (`ttx token issue --session NAME`, on sudo's
prompt; or by root with `--proxy`) lets its holder, with the token in `TTX_TOKEN`, type
through the shell's own rules with `ttx send SESSION LINE` (as the
session's owner: a holder with another uid uses an issuer), or, with the
token's `w` bit, send keys with `ttx send --raw SESSION KEYS` (for both, the proxy caps
`--wait` at ten minutes). The owner's `ttx send` needs no token: the daemon issues one for that send
alone, on sudo's prompt (as `ttx token issue` is), and `ttx send` revokes it once the
send is answered. Until its wait is over it counts among your 64 live tokens, revoked
or not, so a typed loop of many sends can briefly hold `ttx token issue` off. A script or agent of the same user is refused and carries its own token or
issuer. `--line` is still accepted; a bare `sudo ttx send pts7 …` from before `--keys`
is refused with the new spelling.

`--bits` names what a token holds, as letters:

| Bit | Allows |
| --- | --- |
| `l` | live observation: output as it arrives |
| `r` | read: the session's history, replay and search |
| `w` | write: raw keystrokes at any time, recorded as no command, and able to type into a password prompt |
| `x` | execute: a whole line at a clear prompt, or an exact argv on an agent's terminal, each recorded as a command with its sender |

`w` does not include `x`, and neither deletes anything: `w` is raw
keystrokes only. Without `--bits`, a token holds `rx`; `l` and `w` are
always named. `ttx token issue --from-env` narrows the token in
`TTX_TOKEN` to some of its bits (when none are named, as much of `rx` as
it holds, and never `l` or `w`). `ttx token list`, `ttx issuer show` and the
host log show bits in the order `lrwx`. The words `read`, `read:live`,
`input` and `run` (joined by `,` or `+`) are accepted for `r`, `l`, `w`
and `x` wherever bits are, as is the hidden `--allow` for `--bits`, but
not together with it. Reads from a given time are not yet supported.
This reports whether the proxy accepted the line and returns without waiting
for the command to complete.
For both `send` and `attach --view`, a configured issuer takes
precedence over a session token. There is no token for typing straight into an ordinary
terminal: that would type blind into whatever was half typed, could ride
a recent `sudo`, and could switch recording off.

The dashboard can type into one terminal for a quarter of an hour:
sign in with a code from `ttx dashboard code --control pts7` (with or
without `--manage-retention`, which does not imply it). A **Type into
this terminal** box then shows on that terminal's session, and only
there; the limit is the server's, not the page's. Return in the box does
nothing: a line is sent with the button, with or without a return after
it. Each send is recorded with the sign-in's name, which `ttx dashboard
code` prints, and the login user who ran it. When the time is up the session reads on, and typing again
takes a new sign-in. Whatever applies to `ttx send` applies here, and
for an ordinary terminal that includes its dangers: a browser with this
leave types as the terminal's user, and with a recent `sudo` there can
become root. Give it for terminals you would hand your keyboard to.

The dashboard can also delete: sign in with a code from
`ttx dashboard code --delete`, which also gives what
`--manage-retention` does (retention, the recording level, typing allowed, extending issuers). A **Delete for
good** field then shows in the **About this session** fold of the open session or run; typing the last six
characters of its id deletes it as `sudo ttx store delete <id>` would, and it
does not come back. Each deletion is recorded with the sign-in's name and
the login user who ran `ttx dashboard code`. A code's leave lasts as long as the sign-in
and ends with a restart of the dashboard. A security key registered by a sign-in that had
the leave has it too, whenever it signs in with its PIN or fingerprint (below), for as long
as that session is kept: up to seven days, a day idle. What it deletes is recorded under
the dashboard's port and the first twelve characters of the session's id, as
`sudo ttx dashboard sessions` lists it; the dashboard's journal names the key when it
signs in so. `sudo ttx dashboard passkeys remove NAME` ends the sessions the key began.

The Storage page has a **Delete recordings** tab, its buttons shut for a sign-in without the leave.
A table sets the three ways side by side, a row for each thing and whether it is deleted or
kept. Each button opens a box that names what will be deleted and kept, with what the daemon
counts it would take (sessions, their size, how many of each kind, how many still being
written are left), and acts only once its words are typed there. **Delete this day** deletes
every session, of every kind, that started on the date picked (midnight to midnight by the
browser's clock), the words being that date; **Delete everything** deletes every recorded
session, the words being `delete everything`. Both go as `ttx store prune --yes` does: a session still
being written is left and counted, capture goes on, and labels of what went
are forgotten. A whole store can take minutes, and the page hears nothing
until it is done: a page closed meanwhile, or a proxy in front that cuts a
request idle for a minute, stops it where it is, and what was deleted stays
deleted. Run it again for the rest.

**Reset the store**, in the same fold, once `reset the store` is typed, is the
blunt one: the daemon stops as it does on a signal, starts itself again, and
before it opens the store removes everything in its data directory but
`keys.pb`, `grants.pb`, `machine-id`, `settings`, `retention-policy`, `muted`
and `ids-uuid`. Recordings (those being written too), packs, the index, the
host's own log with its record of who was granted and who deleted what, and
labels are gone at once; who may do what, and how the daemon was told to run,
stay. Nothing is captured for the few seconds between. A `ttx shell` still
running is copied in again whole from its user's spool, so it comes back with
all it had, and where that user's spool is kept on disk (`TTX_SPOOL`) every
session still in it comes back with it, those deleted or expired before too:
the store's record that they were is gone. A terminal still open is recorded
again from then on, as a new session. The daemon starts again by its
configuration as it is then: one that no longer reads stops it. An entry
that cannot be removed is named in the journal and left, and the daemon
starts all the same. That a reset was asked, and by whom, is in the daemon's journal
(`journalctl -u ttxd`), since the store's own record goes with the store.

A dashboard served under one public name (`--origin`) can be signed in to
with a security key, and keeps its sessions across a restart. A browser
signed in by code may register one key in its first five minutes, with the
code's scope (so add `--manage-retention` for a key that may also manage, or `--delete` for one that may also delete):
while the dashboard has no key, the page offers to save one at once, and
otherwise **Register a passkey** does it. The key is named by `--enroll
NAME`, or else the first free of `passkey`, `passkey-2`, and so on. After that **Sign in with security key** is a
touch of the key. A touch alone monitors (reads, and names sessions); a key that also checked its PIN or
fingerprint gets what it was registered for. Typing into a terminal is
never given by a key, only by `--control`. The browser requests an external
authenticator, and enrollment and sign-in refuse a credential marked
backup-eligible, which a password manager such as Bitwarden copies between
devices. `ttx dashboard serve --allow-synced-keys` drops both: whoever can
open that vault can then sign in, with what the key was registered for.
Started without the flag again, the dashboard refuses those keys. A deploy
keeps the flags the dashboard unit runs with, so to turn it off, restart the
unit by hand without it. Authenticated hardware provenance would require
attestation. Under `--origin` every session, by key or by
code, lasts a week, or a day without use, and outlives the launcher;
`sudo ttx dashboard sessions` lists them, `sudo ttx dashboard revoke
<id | all>` ends them at their next request, and `sudo ttx dashboard
passkeys [remove NAME]` lists keys or removes a named key and ends its sign-ins
across dashboard hosts. All of it is kept under `/var/lib/ttx-dashboard`, one
small root-only file each.

To reach it from another device, put a TLS reverse proxy in front and name
the address it serves: `sudo ttx dashboard serve --port 18792 --origin
https://ttx.example.net`. The dashboard still listens only on loopback and
then answers only requests that name that origin. Point the proxy at
`127.0.0.1`, not `localhost`, and keep the dashboard running as a service:
while it is stopped, any local user can take the port and be served under
that name. Sign-in is unchanged, so reading anything still needs a code
approved by root on this host. Anyone the proxy admits can, however, use up
the sign-in and live-update slots and keep others out, so admit only
networks you trust.

#### Start the dashboard at boot

For a dashboard behind a proxy, install the template alongside `ttxd.service`.
Use your existing origin and port. Each port has its own root-owned configuration.
Stop any temporary dashboard on that port before starting the service.

```bash
set -euo pipefail
sudo install -m 0644 crates/ttxd/systemd/ttx-dashboard@.service /etc/systemd/system/
sudo install -d -m 0755 /etc/ttx
printf '%s\n' 'TTX_DASHBOARD_ORIGIN=https://ttx.example.com' | sudo tee /etc/ttx/dashboard-18792.conf
sudo systemctl daemon-reload
sudo systemctl enable --now ttx-dashboard@18792.service
systemctl is-active ttxd.service ttx-dashboard@18792.service
```

Keep the origin unchanged to reuse its passkeys, sessions and event log.
If this dashboard already accepts synced passkeys, preserve that choice with
`TTX_DASHBOARD_FLAGS=--allow-synced-keys` in the same file. Both services
restart on failure. The dashboard can serve the saved log while the recorder
is unavailable and reconnects when it returns.

The disposable test `just kvm-acceptance services` boots both units, kills
both processes, verifies fresh terminal output and the crash report, then
boots again with the same store and checks capture and event history.

The dashboard shows active terminals, recent indexed commands and capture
notices, effective retention targets, and storage measurements. Open
**Daemon startup options** to see the configured capture pins, indexer, and
relay commands. An approved tab can view host-wide command metadata.
Open it in a browser session you trust.

**Sessions** opens with the latest 25 system commands (or 50, 100, 175 or
250, by the buttons above them) beside a cabinet on the left. The cabinet
has three folding sections: the sessions you are following, live terminals,
and recorded sessions. Recorded sessions fold under shared column headings by what they are, and
within that by the day they started: **ttx shell**, **ttx exec** (run without a terminal; at a terminal it is
kept as a `ttx shell` session is, and listed with them), **interactive
terminals** (what held it, traced outward, ends at a program someone sits
at: a terminal emulator such as `kitty` or `alacritty`, a multiplexer such
as `tmux` or `zellij`, or `sshd`, which holds a terminal only where its
client asked for one; the list is `interactive_programs` in `ttxd.toml`; so a terminal `script` opened inside `kitty` is
interactive, by `script < kitty`), **terminals** (held in the end by
anything else, as a test's or an agent's are; where the trace stopped
short; and every terminal recorded before the daemon recorded this, which
is not judged; folded, and listed here whether or not commands were
found; the `held` filter goes by any program in that trace, as in
`held:kitty`), **no terminal**, which starts folded and within a
day groups its runs under the program that launched them (`claude`, `codex`,
`make`), each with how many times it launched and how many commands those
ran, and **no commands**, also folded: typed at, with no command to list (a
shell where nothing was run), and each still replays. A kind with nothing in it is not listed; a click on a heading orders the sessions within each day by that
column, and a second click turns the order round. The columns show the name or
short id, kind, start, duration, command count and **Log** size. The log includes
metadata even for a silent session. Jobs without a terminal keep their output
separately. Kind is the shell seen writing to the terminal
(`fish`, `bash`), `ttx shell` for a managed one, and otherwise a guess from
whether commands were found; how a terminal was launched is not recorded.
The menu button, the **ttx** name or the backtick key folds the cabinet away
to the left and brings it back, and the browser remembers which. **?** lists
the keys. **Find** at the top of the cabinet searches every retained session for command
text, output, or a session label; the cabinet's **Filters** then narrow what is listed, and a filter on
`started` also narrows the window Find searches.
The window uses the session start, even when a matching command ran later.
Find applies it before reading up to 600 matching commands, 200 output
matches and, for labels, 200 terminals and 200 runs. Narrow the window
to reach older sessions when Find reports an incomplete search.

Each session in the cabinet ends in a **⋯** button for its actions, each with
a key: star it (**s**), hide it (**x**), name it (**n**), and follow it
(**+**) or stop following it (**-**); the **+** or **−** button before it does
the last directly. The same keys act without the menu on the row the keyboard
is on, or on the selected session: **x** hides it and, on a hidden one, shows
it again. Hiding the session being looked at moves on to the one that takes
its place in the list, and selects it. A live session's row says how many commands it has run so
far, its log size and when it began. A run that is still going
(a `ttx exec` without a terminal, or what an agent started) says **Running**
beside its name, with the commands of it that have not ended; one that says
nothing has finished. Clicking a session selects it: it opens on the
right and stays where it is in the list, so the list can be read on. A
followed session also stays in place, marked with a magenta diamond, and is
listed again under **Following**. **Selected** and **Following** above the
session, or the **f** key, go between the session selected and those followed;
each keeps what it has loaded, and with nothing followed **Following** shows
the latest commands.

The keyboard moves as in a pager. **h** and **l** go left and right between
the cabinet, the main view and the replay, those of them that are open; they
never open one. **j** and **k** go down and up where the keyboard is: the
cabinet's sessions, or the main view's commands, starting from the top where
nothing has been chosen. In the cabinet the keyboard is on each session at
once, and the one it comes to rest on is selected as a click would; pressed
fast, only that one is opened. **o** opens the command in focus and **c**
closes it; Enter does neither. A
starred session carries a star and leads its group; a hidden one waits in
a fold at the foot of its day. The two marks are the tags
`ttx_tagged_highlight` and `ttx_tagged_hide`. Tags are kept in the browser,
not by ttx: another browser, the CLI and retention do not see them, and
**Export** and **Import** in the cabinet's **Marks and tags** fold carry them between
browsers (`docs/dashboard-backend-deferred.md`).

#### Filters

The cabinet and an open session's commands each have two folds, **Profiles**
and **Filters**. A filter is a list of conditions, each showing only what
matches or hiding what matches: a field, how it is compared, and a value. Add
one with the **Builder** (pick each part) or **Type** it as `field:value`
words: a leading `-` hides, `/…/` is a regular expression, `"…"` holds spaces,
`>5` and `<10M` are over and under, `7d` is within the last seven days and
`2026-11-20..2026-11-25` a range of days with either end optional. The
cabinet filters by `name`, `tag`, `mark` (starred, hidden, none), `origin`,
`kind`, `by`, `held`, `started`, `ended`, `took`, `cmds` and `log`. Existing
cabinet filters named `output` still measure log size. Missing sizes no longer
count as zero. A session's commands
can be filtered by `command`, `directory`, `exit`, `session`, `any`, `started`,
`took` and `output`. Use `output:>0` for commands known to have written output
or `output:0` for silent commands. Unknown sizes match neither condition.
Both lists filter the rows already loaded.

Conditions are numbered in the order added and read in that order. Every
"show" must match and no "hide" may. A later condition wins over an earlier
one that says the opposite, and a later "show" replaces an earlier one that
pins the same single-valued field to another value or time window (a session
has one origin, but may have many tags). What lost, and what could not be
read, stays in its row struck through and is listed with the reason under
**Not applied**.

Conditions hold together (and). To have either of two sets hold, add an **Or**
between them: the builder's **Or: start an alternative**, or the word `or` on
the typed line (`exit:1 directory:/src or took:>5m`). Each alternative is read
on its own by the rules above, and what passes any of them is listed. With
more than one alternative the page checks every condition itself on what it
has loaded: none is sent to the server, so **Load older** is what reaches
further back.

**Save as profile** at the foot of Filters keeps the conditions in effect
under a name, and nothing else: a profile does not depend on the profiles it
was built from. **Add** beside a profile, the builder's **Add profile**, or
`profile:name` on the typed line (hyphens for spaces) copies its conditions
into the list, so later changes to the profile do not change lists it was
added to. Profiles are shared by every place that has filters, are kept in
the browser like tags, and travel in the same export file. Rules kept by an
earlier build for a session's commands become its filters.

The **Search** page has the same folds under its search box. Its text is
searched by the server across every retained session, and is looked for as
whole words: `ps` finds `sudo ps aux` and `/usr/bin/ps`, not
`git push upstream`. A filter's "contains" works the same way, and "matches"
with a regular expression finds a piece of a word; its filters are
`command`, `directory`, `exit`, `took`, `started`, `origin`, `session`, `tag`
and `mark`. Those the server can answer are sent with the search, so they
reach further back than what the page has loaded: `exit` with a whole number,
`directory` with "is" (compared exactly, case included), `took` over a length
of time, `started`, and an `origin` of `ttx shell`, `ttx exec` or
`no terminal`. Everything in effect is then checked again on the commands
that come back. Filters alone, with no text, list commands. A search goes on reading older
pages by itself until about 50 commands are shown or eight pages have been
read; **Load older commands** carries on from there.

What is found is one list in the style of a session's commands: a command
found by its text or by what it printed, each unfolding to its output, with
the session it ran in beside its time and the lines that matched under it.
The page shows excerpts as they arrive and looks up commands independently
by recording and command ID. It follows unfinished output pages for up to
eight requests or about 1.5 seconds, then **Load older output** continues the
search. A match it cannot place (output from before a command was recognised, from a
full-screen program, or of a command it could not find again) is listed in
the fold **Output outside a command**. A filter on exit, directory, time or
duration leaves out output that is not tied to a command, and a condition on
exit or duration the server was not sent cannot be checked on output outside
a command: the page says so when either applies.

The session cabinet is part of the **Sessions** page only.

#### Access

The **Access** page is a review of who can reach what. It shows no secret:
a token's string is never listed, nor a passkey's key.
It is five tabs, the one last open kept in the browser. **Overview** counts
the active issuers, those expiring within a week, the active tokens and the
sign-ins (each count leads to its tab), lists what needs attention (an issuer
about to expire, with **Extend**; a list the daemon would not give), and
shows the five most recent of each list. The other tabs are the lists in
full; Issuers and Tokens show what is active, with **Show ended** for the
rest.

- **Issuers**: name, what it may do, the sessions and groups it
  reaches, its holder and when it expires, marked when that is within a
  week. **History** opens the issuer in full: its owner, who made it and when,
  whether it follows its groups, sessions it is barred from, and the recent
  uses the daemon keeps (when, holder, the program's executable, session,
  what was given).
- **Tokens**: holder, what it may do, the proxy whose terminal it is for,
  who issued it, and when it lapses. `ttx token revoke ID` ends one.
- **Sign-ins** and **Passkeys**: how each sign-in was made, what it
  may do, and when it was last used. They are listed where the dashboard
  keeps them on disk; `sudo ttx dashboard revoke ID` ends one.

Under **Access → Passkeys**, choose **Edit permissions** or **Revoke**.
Pick **Monitor only**, **Manage**, or **Manage and delete recordings**.
Each change ends all sign-ins made with that key on this dashboard, including
your own if you used it. Revocation requires registering the key again to use it.

Run the command shown in an unrecorded terminal on the dashboard host.
For example, to downgrade `laptop` to monitoring, run
`sudo ttx dashboard code --port 18792 --passkey laptop --set-access monitor`.
Enter the resulting code in the change form within five minutes. It works once
for the selected key, revision and action. It cannot sign you in. A normal
sign-in code or managing access alone cannot approve the change.

What an issuer or token may do is in the letters the CLI uses: `l` watch live,
`r` read history, `w` write, `x` run.

A sign-in from `ttx dashboard code --manage-retention` may also **Extend**
an issuer from its History: a length of time from now such as `90d`, shown as
the date it gives and confirmed before it is sent. The dashboard only moves
an expiry later. Moving one earlier ends the tokens the issuer was exchanged
for, so that, like revoking, is done with `ttx issuer extend` and `ttx issuer
revoke`. The dashboard runs as root, so a managing sign-in can extend any
user's issuer; the daemon's record of it reads `extended by root`.

A running `ttx shell`'s page lists the groups it has joined since it
started. The groups it started in are not in the daemon's list, and a
session that has ended has none.

An open session is headed by its name, or unnamed by the last twelve
characters of its id (the random part, which tells ids apart) with
**unnamed** beside it. Click the name to change it: Enter keeps it, Escape
leaves it, and an empty name removes it. Beside the name are its kind
(**shell**, **exec**, **pty** or **piped**) and whether it is **live**,
**paused**, **running** or **ended**, then a button that copies its whole id. Under
the name you can see what started the session, the foreground program,
the start time or duration, the command count, log size and any estimated
expiry date. Open **Marks and tags** under the name to **Star** or
**Hide** the session, add a tag with **+ tag** or remove one by clicking
it. Press Escape in the main view or click the selected session again in
the list to close it.

**About this session** unfolds the rest in groups: Identity (name, id, the
key it is stored under, each copied by a click, owner, and its terminal or
the terminal session a run was launched from), Lifetime, Groups and tags,
Process, Retention and the environment it started with. Process shows a
table or tree of the live terminal's session leader, its recorded parent
PID and the foreground program. Pausing capture hides these details.
For a live run it shows the launcher and up to 32 commands still running.
Command previews use the filtered arguments recorded at launch, up to
400 bytes each. A dash means the field is unavailable. Previews are kept
in memory and disappear on restart. Once a session ends the dashboard
shows only the names the store kept.
Retention is by kind, so the date is an estimate from the kind's age limit;
storage pressure can remove a recording sooner. Several
sessions read as one stream in time order, each command tagged with its
session, and each session gets its own replay tab. Expanding a command
brings its session's replay to the front. **Play commands** plays the
listed commands oldest first, switching tabs as it goes: each plays until
that session's next command or a second past its own end. Where sessions
are loaded to different depths, the stream stops at the shallowest until
**Load older commands** brings the rest.

Select a session to read its commands as a tape in the middle of the
window, between the session cabinet on the left and its replay on the
right (below it in a narrow window). A command is cut to one line, except the one
the keyboard is on, which is shown whole; with the keyboard on none of a
session's commands, the first is. A session opens the first listed command
with a positive output byte count, or the first command when no such count
is available. A positive count appears beside the duration. Each line carries its exit state,
duration, and start time, and expands to show captured output up to 4 MiB,
including supported terminal colors. Use **Prompt** beside **Text** to show
or hide shell prompts across commands where available. **Filters** narrow
the commands already loaded in the tape. For a finished recording with
fewer than two commands, the sort and filter controls stay out of the way
unless there are filter rules or more pages to load.

A short indexed preview stands in while the output loads, and for full-screen
programs and commands still running. Commands found without shell
integration cannot be exported alone, so their output is cut from the
session recording after the command's echoed line. When that line is
missing or repeated the cut is by time, and may include neighbouring
commands. Multiple commands can stay open.
The timeline above the tape draws one bar per loaded command, taller for
longer runs and coloured by exit state. Click a bar to jump to its
command, or filter the tape to failed or still-open commands. An open
live session follows foreground activity over the WebSocket and refreshes
history when the index commits new entries: within about half a second
of a command starting in an observed terminal, and a second or two for a
`ttx shell`. Commands are listed by when they started, to the second,
and to the millisecond where neighbours share a second; those that started
within a millisecond of each other are marked `≈`, since their order
cannot be told. **Sort** reorders the loaded commands by start, end,
duration, failure, session or process. **Follow live** opens the newest command
still running, in a session or across the system, and shows what it writes
as it writes it, one command at a time; output from before it was noticed
appears when the command ends. **Live** in the replay pane follows a running session as
it is written: it draws the recent output, then each byte as the daemon
sees it. The terminal keeps the size it had when you joined, two
sessions can be followed at once (fewer while `ttx attach --observed` is
in use), and a session too large to replay in the browser cannot be
joined. A
reload reopens the session you were reading.

The daemon answers two history requests at a time for one user, and the
dashboard is root to it. The dashboard's own listings, searches and replays
take turns at those two, so a busy page fills in as each answer arrives. A
root `ttx search --store` or export running at the same moment can still
have one refused with "too many history requests running": try it again.

Press `j` and `k` to move between commands, `o` and `c` to open and close
one, and `/` to search. **Search** matches commands and output across sessions and can
open the session behind any match. **Storage** shows the store's volume
as one bar (ttx, other files, free space), ttx alone as a second (its parts,
as [`ttx store status`](#choose-a-storage-budget) has them under `ON DISK`)
and one table that is both what each kind uses and its retention limits: shells, terminals (ptys), commands without a terminal (pipes), the
searchable text, and all recordings together. **Change limits** turns the
limits and ages into fields in place, for a sign-in that may change them, and
asks for confirmation before lowering any. The page has four tabs, and the browser
remembers the one last open: **Usage and limits** (with the order in which recordings go
when the store fills, in a fold), **What is recorded**, **Delete recordings**, and
**Health**, with the daemon's notices and startup options.
The **Storage** and **Health** badges count issues awaiting review. Each issue
groups reports of the same kind and shows the impact, the time range and a
next step. Expand the report count for the daemon's original messages. For
example, two reports of 9 and 17 missed writes count as one issue affecting
26 writes. Host-wide counts cannot identify the affected terminals.

**Acknowledge** marks the reports in one issue as reviewed in this browser.
**Acknowledge all** covers all issues currently listed. Acknowledgement leaves
capture settings alone. A new report of the same kind raises the badge again.
Open **Event log** to review earlier reports and routine cleanup without
changing the badges. Expand a report to see its original message, impact,
next step, daemon run and report number. **Clear** hides only that report
in this browser and removes it from the issue count. **Show cleared** brings
it back into view without reopening the issue. Clearing leaves the host log
and the recordings intact.

**Event log** also opens from **Access** and **Configuration**. Filter by
**Dashboard activity** to review passkey registrations, permission changes,
revocations, issuer extensions, dashboard starts, settings changes, restart
requests and recording deletions. A key change shows who approved it, the
previous and new access, and how many sign-ins ended. These entries leave
health badges unchanged. Open the log or select **Refresh** to reload activity.

A dashboard with a public origin keeps the latest 256 health reports and
256 activity entries separately in its private host directory across restarts.
Dashboard activity includes CLI passkey and sign-in revocations. For other
changes made outside the dashboard, consult the daemon journal.
A temporary loopback dashboard keeps both logs in memory. A gap warning means the daemon no
longer held every report since the dashboard last connected.

On recovery the recorder reports its ready time and the interval since
its last clean stop. A clean restart is routine. An unexpected stop is an
issue to review. The last successful check-in (normally every ten seconds)
gives an upper bound on the interruption after a crash. If the timestamp
is missing or the wall clock moved behind it, the duration is unknown.
When the interval crosses a boot, the report also shows the time from boot
to readiness. Time offline can include a powered-off host, and pinned
hooks can buffer events during a restart. Check individual recordings for
actual gaps.

Above an open terminal's commands, **All output** reads a preview
from the recording, including output outside commands. It opens automatically
when there are no commands or the initial command has no visible text and no
command filters are active. The preview keeps up to 4,194,304 UTF-16 code
units and cuts between graphemes.

The session list counts **log** bytes, including metadata. A 12 KiB log can
have **0 B decoded output**. The preview counts the UTF-8 bytes of the decoded
text before cursor edits. It explains when the program sent only controls or
whitespace, or erased what it printed. The preview and replay flag pauses,
private intervals, tracking changes and recording gaps they encounter. A
host-wide loss count cannot say how much this particular terminal lost.

If raw segments expired, a command's indexed preview can still survive.
The dashboard labels that preview and any estimate based on timing or the
command echo. For commands without a terminal, stdout and stderr are stored
separately. Compare **written** with **retained** and check for missing
bytes, file snapshots or unconfirmed stream ends. Only a confirmed zero
means the command wrote nothing.

**Text** and **ANSI** show Unicode by default. Both apply cursor edits in
terminal columns, so a progress bar can overwrite itself and a wide character
can occupy two columns. **ANSI** keeps colours and styling. Scroll sideways to
read long lines. **Raw** shows the decoded stream before edits with visible
control characters, such as `␛` for Escape and `␍` for carriage return.

**Hex** and **Unicode** open below the same controls, for either one command
or the whole terminal. **Hex** reads up to the first 64 KiB of retained
output before UTF-8 decoding. Hex starts at the beginning even when viewing
a tail. Gaps are marked and offsets count retained bytes. For pipes, stdout
comes first, then stderr. If the command boundaries are approximate, choose
**Show terminal hex** to read bytes from the start of the session.

**Unicode** shows graphemes, their expected terminal widths and code points,
including invisible characters. It uses the decoded preview before cursor
edits. For an estimated command, Unicode still uses the command preview even
after viewing terminal hex. Switching between these two formats reuses the
loaded bytes until you select another format or close the output.

Use **Replay output** under the session name for full-screen programs, timing and
resizes. A paused replay skips initial silence to show the first text.

The replay takes the right third of an open session. Its **Size**
slider gives it more or less of the window, **Fit** puts it back, and the
browser remembers the size. The whole terminal stays in view at any size. Expanding a command
shows its output beneath it and moves the replay to just before that
command ran, so the prompt and what came before stay in view. **Replay
from here** plays from that point. Points on the replay bar are the
commands the shell marked and those loaded when the replay opened, and
the command the replay is on is highlighted in the list. The terminal is
stretched sideways to span the pane, so a taller pane distorts it less. Where the shell reports command
starts with OSC 133 the replay lands exactly on them. Otherwise it aims
about two seconds early, and can miss after the host was suspended. Each expanded command can copy its
text, its output, or the `ttx store export` command for its cast. For
recordings over 64 MiB, stream the cast using
`ttx store export --store RECORDING`.

Changes made through the dashboard apply at the next sweep and persist
across daemon restarts. Once saved, they override the startup
`--raw-cap`, `--text-cap` and per-kind cap and age defaults. The dashboard
requires confirmation before lowering any target, or setting a kind's cap
or age where it had none, because older recordings may expire.
To return to startup targets, stop the daemon, move its
`retention-policy` file out of the store, and restart it.

### Try a foreground daemon

To try the daemon in a dedicated terminal first, use the release binaries
directly:

```sh
cargo build --release -p ttxd -p ttx
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
mountpoint -q /sys/kernel/tracing || sudo mount -t tracefs tracefs /sys/kernel/tracing
sudo "$PWD/target/release/ttxd"
```

### View a store without capturing

`ttxd --view` serves a store for reading only: one copied from an earlier
period or from another machine. It loads no kernel programs and runs no
retention, indexer, spool mirror or repair of an unclean stop; grants and
issuers live in memory. It needs `TTX_SOCKET`, naming a socket other than the
capturing daemon's, and answers root only, since the store's uids may be
another machine's.

```sh
sudo TTX_SOCKET=/run/ttx/view.sock ttxd --view --data-dir /srv/ttx-copy
sudo TTX_SOCKET=/run/ttx/view.sock ttx search --store cargo
```

Search, history and export read the index the store holds; a store copied
without `index/` finds nothing. Labels, deletion and anything that needs
capture are refused. The store must be root's (mode 0700) and in UUID ids,
and every directory above it root's or world-searchable: history queries run
without root's capabilities, so a store under a home directory is refused.

### Review interactive fidelity

Open two Kitty tabs with the same Fish configuration and working directory.
Run `fish` in one and `TTX_SPOOL=$(mktemp -d) ttx shell fish` in the other.
Inside the proxied shell, print `$TTX_SPOOL` and save the path for the
boundary-correction review below. Type the same input in both tabs.

- Edit and submit a command with Unicode text, then resize and compare `stty size`.
- Try Ctrl-Z, `fg`, and Ctrl-C on a foreground job.
- Enter and leave Vim, less, htop, tmux, and Zellij. Check both the application
  screen and the prompt after exit.
- Compare the sudo password prompt and an SSH session to a test host.

Record any difference in editing, screen output, exit status, or job control
alongside the E5 results in `DISCOVERY.md`.

### Find a recorded build

Run a build in a regular Kitty shell with shell integration enabled, then close
that shell so the daemon can record its owner. From the checkout, use
`target/release/ttx list` to see your terminals and start
`target/release/ttx shell`. Inside that shell, type
`target/release/ttx search --store --pretty 'a phrase from the build error'`.
The first scan can take minutes on a large store. After startup the indexer
checks for changes after 100 ms. A watched store normally gets a full scan
every minute. A slow scheduled scan delays the next full scan while changed
recordings can still be indexed. To limit CPU use, event-driven passes pause
for ten times their duration, up to one minute. During a longer pause, a
recording that has not been written to for 3 seconds is indexed once the
pause has lasted as long as the pass before it, or 3 seconds if that is
less. If it is written to again, it must be quiet for twice as long the
next time in that pause. One that is written to all the time (a spinner,
`top`) waits for the end of the pause, and so does everything after a pass
that replayed a replaced host segment. After an event-driven
pass whose pause would be a second or more (a burst of closed terminals,
say), or one that replayed a replaced host segment, the indexer checks
for queued recordings after 100 ms instead. Further such passes keep
their normal delay until none has ended within twice its delay.
Use `target/release/ttx index commands --store`
for recent derived commands. With `TTX_TOKEN` set, both use the token's
`r` bit and cover its owned recording.

Search emits one JSON object by default for both `--store` and local indexes
([`ttx.search/1`](api.md#examples)), its hits in `items`.
Each hit groups the annotated snippet under `match`, recording and command
details under `metadata`, and replay information under `replay`. The hit's
`metadata.last_output` is the last time in the matched chunk, in RFC 3339 UTC
to the nanosecond. Replay is `null` when unavailable and
has status `expired` when raw bytes have expired. Use `--pretty` for labeled
sections with color on terminals. Set `NO_COLOR` to disable color. A local
replay command containing `<dir>` uses that placeholder for the spool directory.
For a store hit, `--pretty` and `ttx browse` show the command that plays from the hit,
`ttx replay <recording key> --segment FIRST[..LAST] --from OFFSET`; the JSON
`replay.command` is the same selection as a `ttx store export --store` to a file,
which needs no terminal.

`ttx replay <recording key>` plays the whole recording in your terminal, with
the recorded timing. It plays the asciicast `ttx store export --store` writes,
under the same permissions, and takes the same `--segment`, `--from` and
`--command` selectors. `--speed 2` plays twice as fast; `--max-idle SECS`
(default 2) shortens longer pauses. While it plays, space pauses and resumes,
→ skips the current pause, and q, Ctrl-C, SIGTERM or SIGHUP quits. Whenever it
stops it leaves the alternate screen if the recording is on it, sends a soft
reset (DECSTR: attributes, scroll region, cursor-key and keypad modes), turns
autowrap on, shows the cursor, turns off mouse reporting (modes 1000, 1002, 1003, 1005, 1006 and
1015), bracketed paste and focus reporting, sets the kitty keyboard flags and
modifyOtherKeys back to none, restores the default cursor shape and ASCII as
the G0 character set, and discards terminal input not yet read. The recording
is played without its queries (device attributes and status, mode, setting and
window reports, colour and other OSC queries, DCS and APC strings, ENQ) and
without OSC 52 clipboard writes, so the terminal does not answer into your
input or change your clipboard. A recording made at another size is played as
it is, after a one-line note. Replay refuses when its output is not a terminal.

Use `ttx store export --store <recording key> > recording.cast` to export
the whole recording with the same permissions, and play it with
`asciinema play recording.cast` or render it with agg.

Type `ttx browse` from a managed shell to explore the daemon store with the
same access rules as `ttx search --store`. Use `1` for sessions, `2` for command
input, and `3` to search for a phrase in terminal output. Press `/` to filter, Enter to open a
recording or load details, and `s` to open the recording from a result. Inside
a recording, the command and output tabs search just that recording.
Use `r` to refresh and Esc to go back. The command detail shows indexed
output where a command-screen snapshot was attributed to that invocation.
Use the replay instructions to inspect the retained terminal output.
Rebuild `ttx` and `ttxd` together for the browser.

### Identify a container

Look for a label such as `podman · 42ab…` beside a live process or a
recorded command. In the dashboard, open **About** for the terminal or
the command details for a launch. Select the full ID to copy the 64 hex
digits for use with the runtime. A terminal label describes its session
leader. Check each process when a host shell enters a container or one
launcher starts commands in several containers.

`ttx list --json` reports current membership in each visible process's
`container` field. `ttx index commands --store --json` reports the recorded
launch in `metadata.container`. The first launch supplies the historical
label even if a wrapper later replaces itself. A recovered live run
can have a recorded label and no current one.

The recorder recognizes Podman, Docker, containerd and CRI-O cgroup v2
names with a full ID. It reads process membership locally, without
contacting a runtime socket. The names are hints and grant no access.
Existing capture levels, privacy controls and the user slice still apply.
For example, a service outside the eligible slice can have an observed
PTY without its non-terminal commands being recorded.

Older recordings have no backfilled ID. A blank label can also mean
the task exited too quickly, the identity could not be verified, or the
runtime used an unfamiliar cgroup name. After a restart the live list
can show a shell before it can confirm its container. Two terminals in
different containers can share a pts number. A process observed on that
exact terminal in the same session can confirm the association.
Terminal history depends on
retained early recording metadata. A downgrade to index schema 9 drops
the optional command labels from the index.

### Inspect a recording from the CLI

Use the recording key from search metadata or from the session view.
The daemon applies the filter before limiting the result count.

```sh
ttx search --store --recording "$key" --pretty 'config unavailable'
ttx index commands --store --recording "$key"
ttx index commands --store --match 'make probe' --json
ttx index commands --store --id "$command_id" --json
ttx index commands --store --exit 2 --directory /src --min-duration-ms 100 --json
ttx search --store --exit 2 --directory /src 'config unavailable'
ttx search --store --kind shells --since 2d --command 'cargo *' 'error'
ttx search --store --oldest --pretty 'config unavailable'
```

A search prints its newest hits first, as it finds them, and reads further back
until it has 50 or history ends; `--oldest` starts from the oldest instead. A
word that is everywhere answers at once. A filter that few hits pass takes as
long as the history it has to read, and prints what it finds on the way.

Command listings keep the existing table format unless you pass `--json`.
`--by-process` puts each command, indented, under the one it was
[given to](#what-was-given-to-a-program) or that started it, of the 50 listed, and
names who gave it. `--match` filters on a literal command input substring. `--id` selects one
invocation and includes its indexed output preview when available. A missing
preview does not imply the command produced no output. Use the search hit's
replay command or export the recording to inspect its retained terminal bytes.
Use an updated daemon for these selectors.

A command with no end is still running. Once its recording is closed (a run
sealed because its launcher left, a `ttx shell` that ended, a released
terminal), a command whose exit was never seen is listed as ended when the
recording closed, with no exit code. That time is the recording's, not the
command's: after a crash or reboot it is when the daemon next started, so
such a command's duration can read far too long. Existing recordings are
corrected the first time the upgraded indexer runs. `ttx index build`, the
local index, does not apply this yet.

To play one command's recorded output, take its recording key and command ID
from the command list or detail view.

```sh
ttx replay "$key" --command "$command_id"
ttx store export --store "$key" --command "$command_id" > command.cast
```

Command export needs retained raw output and recorded start and end bounds.
Update both binaries and let the history index refresh after upgrading.

Watch indexed command changes from a managed shell:

```sh
ttx index watch --recording "$key"
ttx index watch --recording "$key" --after "$cursor"
```

The stream emits newline-delimited JSON. The first line is a checkpoint,
followed by `changed` and `removed` records carrying a recording key, command
ID, and cursor. Use `ttx index commands --store --id ID --json` to fetch the current
details of a changed command. Save each cursor after processing its line,
and resume in the same scope. With no cursor the stream starts at the
current head. If the cursor expires, as every cursor does when the host
restarts, or your recording access changes,
get a fresh checkpoint first, refresh your view from command history,
then consume notices buffered since that checkpoint or resume from it.
The stream follows index refreshes. Read tokens limit it to the granted
recording.

Metadata filters combine with each other and with recording and input
selectors, and `ttx store prune` takes the same ones. `--exit`,
`--directory`, and `--principal` take exact values. A command's principal is
who gave the return that submitted it: a sender's name, `keyboard`, or
`via PROGRAM` for what a program (a terminal emulator, `tmux: server`) wrote to
an observed terminal, which cannot tell typed from sent. `keyboard` is not
proof of a person: `tmux send-keys` or `xdotool` arrive there too. A command
whose lines different senders gave names none, and commands indexed before this
was kept have only senders' names. `--since` (inclusive)
and `--before` (exclusive) compare command start times, in Unix seconds or
as an age (`2h`, `7d`) meaning that long ago. `--min-duration-ms` matches
completed commands that ran at least that many milliseconds. `--command
PATTERN`, repeated, keeps commands whose text matches one of the patterns
(`*` and `?` as a shell matches names); a command line that strings
commands together or redirects (`;` `&` `|` `` ` `` `<` `>` `$(`) never
matches. `--kind` (`pipes`, `ptys`, `shells`, repeated), `--older-than AGE`
and `--smaller-than SIZE` choose the recordings looked in, by what the
store holds of them as pruning does. A command lacking a field a filter
reads does not pass it. Command-filtered output search matches
command-screen snapshots with command boundaries. It omits ordinary
scrollback chunks,
whose timestamps alone cannot reliably identify the command that wrote
them. Unfiltered search still covers both. Flags may come before or
after the words; use `--` to search for text that starts with a dash.

To reject a wrong boundary in the managed command history, take its command ID
from `ttx index commands --store`. Run the correction as root against the store
index. The daemon applies it on its next index pass.

```sh
sudo "$PWD/target/release/ttx" index assert --db /var/lib/ttx/index/index.sqlite reject COMMAND_ID
```

To undo it, use `retract ASSERTION_ID` with the same `--db` path and the
assertion ID printed by `reject`.

### Review boundary correction

Exit the proxied shell so it finishes writing. Set `spool` to the path
saved during the interactive comparison. Use a temporary directory for the
index and its assertion log. Run these commands as your user.

```sh
spool=/path/to/saved/spool
review=$(mktemp -d)
ttx index build --db "$review/original.sqlite" "$spool"
ttx index commands --db "$review/original.sqlite"
```

Pick a command boundary to reject and replace `COMMAND_ID` below. The first
command prints the assertion ID. The fresh index should omit the rejected
boundary.

```sh
ttx index assert --db "$review/original.sqlite" reject COMMAND_ID 'beta review'
ttx index build --db "$review/rejected.sqlite" "$spool"
ttx index commands --db "$review/rejected.sqlite"
```

Use that assertion ID to undo the correction, then check that the original
command ID returns in a fresh index.

```sh
ttx index assert --db "$review/original.sqlite" retract ASSERTION_ID
ttx index build --db "$review/restored.sqlite" "$spool"
ttx index commands --db "$review/restored.sqlite"
```

Record whether finding, correcting, and undoing the boundary felt natural.

### A program asks, you approve

A program with no person at it (an agent, a script) cannot answer sudo's
prompt, so it cannot issue itself a token. It asks, and waits:

```sh
# the program, holding nothing
export TTX_TOKEN=$(ttx access request testing --name claude --bits rx --ttl 1h "run the tests")
# ttx: request 019ac3... waits for you: `ttx access approve 019ac3...`

# you, in any terminal
ttx access requests            # what waits
ttx access approve 5c52fe      # prints the request, asks y/N, then sudo asks; or: ttx access deny 5c52fe
```

`approve` takes the request's id or six or more digits from either end of it
(the end tells requests of the same hours apart). It prints the daemon's
record of the request: the holder's name, the bits, the session by its name
in your own list and its id, how long, and the asking process and program.
It then asks `Approve it? [y/N]` at your terminal, and sudo's prompt follows.
The token is for that very session: if it has ended by then, nothing is
minted. The quoted reason is the asker's own words and proves nothing.
The token is minted as yours (`admin`, proof `sudo`), counts among your 64,
and is given to the waiting program over its connection: it is not printed
where you approve, and not written to a file. A request asks for some of
`l`, `r` and `x`, never `w`. It waits ten minutes at most, only while the
asking program does, and is gone if the daemon restarts; eight of yours wait
at once. Nothing tells you that a request is waiting: the program prints its
id, and `ttx access requests` lists them.

### Issuers and session groups

A token lasts at most a day and is issued for one terminal at a time. A
service that should keep working on your sessions (a CI runner, a deploy
bot) holds an issuer instead: a long-lived secret it exchanges, one
session at a time, for an ordinary token of at most an hour. The issuer gives
nothing by itself. Every line still goes through the token, the session's
proxy, its line-clear check, locks, and its refusal of privacy commands
and control characters.

Put sessions in groups when you start them, then make an issuer, on sudo's
prompt like `ttx token issue`:

```sh
ttx shell --name build --group ci        # later sessions can join too
ttx shell group add build deploy         # sudo asks that it is you
ttx issuer create ci-runner --session build:lrx --group ci:x --expires 30d \
    --holder-uid 980 --out /etc/ci/ttx.issuer
```

`--session S[:BITS]` names a running session by id or name and
`--group G[:BITS]` takes the group's running members now, except sessions
an agent owns (`ttx shell --agent --group G`); name one with `--session` to
have it. Any program running as you could put a session in the group just
before you make the issuer, so `ttx issuer create` and `ttx issuer add` with
`--group` first ask the daemon what the groups would take in, change
nothing, and show each session: its name (the label it was given, which any
program of yours could choose), id, terminal, when it started and where
from: the terminal it, or what started it, was on as the daemon saw it
start, or `detached` for none. The start and origin are the daemon's and
the kernel's records, not what the session says of itself. One started in
the last 5 minutes is flagged, as is one whose start the daemon did not see
(it ran before the daemon did). Run `ttx issuer` as a command of its own at your
prompt, not inside `$(...)`: its confirmation is asked at your terminal. They then ask
`Create it? [y/N]` (`Add them? [y/N]`) at your terminal; the daemon checks
the confirming request asks for a person like the first, and takes in exactly
the sessions shown: one that joined the group since is not taken in, and
one that ended is skipped. There is no `--yes` for a user, and nothing is
confirmed away from a terminal; root's `--yes` skips the question. Each is stored
by its session id, so a session started later under the same name is not
covered. Bits are `r` (history: replay and search), `l` (output as it
arrives, which `ttx attach --view` needs) and `x` (submit lines), each
meaning what it means on a token. Without bits, `--bits` applies (default
`rx`), and the issuer keeps it as its own. An issuer never gives `w`. With
`--follow`, a group also covers sessions that join it later. That covers
only `ttx shell --agent --group G` sessions and sessions added with
`ttx shell group add` by you or root. A plain `ttx shell --group G` started
later is not covered, because any program running as you could start one.
A program running as you can also start a `ttx shell --agent --group G`, and
that session is covered, but for reading only: the daemon gives a followed
group's `r` and `l` there and never its `x`, whatever bits the group has,
and so for an agent's session you join to the group by hand. (The
terminal's proxy would refuse a relayed line too; the daemon does not rely
on it.)
`ttx issuer add NAME --session S` widens an issuer. Without bits, a session or
group the issuer already names keeps its bits, and a new one gets the issuer's
own bits (those it was made with), never more; `ttx issuer add --bits` gives
new ones other bits. `ttx issuer extend NAME --expires 30d` moves the issuer's
expiry to 30 days from now, earlier or later, at most 366 days, and leaves
its scope alone. It asks for a person, like `create`, and is marked in the host
log. Brought earlier, it ends the tokens the issuer was exchanged for, so none
outlives it; a revoked or expired issuer cannot be extended: make a new one.
The tokens an issuer gives last an hour at most whatever its expiry.

Root acts on a user's issuers as that user would, with `sudo`. It names the
owner with `--uid 1000` only when the request could mean more than one
user: `create` belongs to whoever runs the sessions it names by id or name, and `add`, `extend` and `revoke` to whoever has a
live issuer of that name. When more than one user could be meant, the refusal
lists their uids; when none is, it says so. An issuer that names only groups
always needs `--uid`: any user can start a session in any group, so the
groups' members are no one's word for whose issuer it is. Root's `ttx token issue
--session S` is the session's owner's token, as with `--proxy`.

The secret (`ttxk_<id>_<random>`) is written once to a `0600` file,
`./NAME.issuer` by default. The daemon keeps only its hash. `--out -` prints
the secret to standard output, but `ttx` refuses when that is a terminal,
because the terminal would record it. Only the uid given by `--holder-uid`
may exchange the issuer. The default is your own uid, and `ttx issuer create`
says so. The holder passes the issuer's secret in a file, never as an argument:

```sh
# systemd: LoadCredential=ttx.issuer:/etc/ci/ttx.issuer
TTX_ISSUER_FILE=$CREDENTIALS_DIRECTORY/ttx.issuer ttx send SESSION_ID 'make test'
TTX_ISSUER_FILE=... ttx attach --view SESSION_ID
```

`TTX_ISSUER` holding the secret works too, and `ttx shell` keeps both out of the
shell it starts. These were `TTX_KEY_FILE` and `TTX_KEY`: one of those set
without its new name is refused, naming both, and never ignored. A holder of another uid cannot reach the session's queue
socket, so the daemon passes the line, with the token, to the session's
proxy, which checks it as it would any client's. The token's secret stays in
the daemon. An issuer's tokens type only lines at a session's clear prompt
(`ttx send`): never root's raw keys (`ttx send --keys`), and
never into observed terminals.

Each line, or watch, uses the token the issuer last got for that session (and
`x` or `l`) again while it has a minute left, and the issuer is exchanged
anew after that, about once an hour. An issuer has at most eight live tokens at
once; one the owner revokes frees its place. At most four relayed lines
wait for a clear prompt at once per holder uid, and 32 in all. More are
refused at once: send them again later.

`ttx issuer list` and `ttx issuer show NAME` show an issuer's bits, sessions (with
their names), groups, expiry, holder, creator and recent uses: when, the
holder's uid and pid, the executable it ran (from `/proc`, not the name a
process gives itself), session and bits. Only the issuer's owner and root see
them. The host log marks every exchange, as it marks token issues. That
mark is the audit record. The list of recent uses is a convenience, saved
at most once a minute.

`ttx issuer revoke NAME` ends the issuer and every token it was exchanged for at
once. Preempting an issuer token's lock (`ttx token unlock --proxy`), or revoking
the token as root (`sudo ttx token revoke ID`; your own `ttx token revoke` ends
the token and says the issuer is not barred), bars that issuer from that session until you add
the session back with `ttx issuer add NAME --session S`. The bar also reaches
the issuer's other tokens on that session: a preemption stops all of them from
locking, and a revocation ends all of them. A barred issuer is not exchanged
there and its last token there is not used again. A holder of another uid
cannot revoke its tokens at all. A holder of your uid can, and doing so
does not bar the issuer.

An issuer made with `--may-request` lets its holder ask for one exchange
outside its scope: `ttx issuer request --session S --bits x "deploy v2"`. The
reason must be plain text of at most 200 characters, with no escape
sequences or invisible characters, and at most three requests wait at a
time. `ttx issuer requests` lists them, with each session's name and owner from
the daemon's records rather than from the holder. `ttx issuer approve ID` or
`ttx issuer deny ID`, on sudo's prompt, decides one. An approval allows one
exchange for that issuer and session, of those bits or some of them,
within a day, and the token it gives serves the holder's later lines there
for its life (an hour at most). `ttx attach --view` exchanges for
`l` alone and `ttx send` for `x`, so ask for those; an `r`
approved or asked for before issuers carried `l` is `lr` now and still lets
a watch through.
It never widens the issuer. A request for, or an approval on, a session the
issuer is barred from is refused.

What this protects against, in plain words:

- **A leaked issuer's secret file** gives its thief nothing unless the thief runs as
  the holder uid. Even then it reaches only the issuer's sessions, for an
  hour at a time and up to eight tokens at once. It cannot use up your own
  tokens. Revoke the issuer, and every token from it ends.
- **An agent or script running as you** cannot make, widen or approve a
  issuer, because each of those needs sudo's prompt answered. It also
  cannot add a session to a followed group by starting a `ttx shell
  --group`. It can start a `ttx shell --agent --group` that a followed issuer
  then covers, but only to read what that program itself runs there.
- **Another user** cannot join your session to a group: a join counts only
  for the user whose session it is.
- **A holder asking for more** cannot word a request to look like
  something else, and it cannot leave a request lying around: an approval
  is used once and lapses after a day.
- **Not covered:** a root compromise; a holder's own machine account, if it
  is compromised, getting what the issuer gives; anything a submitted line does
  once the shell runs it. An issuer gives what a token with the same bits
  gives, for longer.

Issuers, their revocation records and requests are kept in `keys.pb` in the
store and survive reboots. Issuers made before issuers carried `l` gave it with
every `r`; the first daemon to load such a `keys.pb` rewrites each `r` in
it (the issuer's own, its sessions', groups', uses' and requests') as `lr` and
writes it back, once, so none loses what it gave; an issuer's `r` made since is
history alone. The file records its format, but an older `ttxd` reads every
`r` as `lr` and drops that mark when it writes the file. While an older
`ttxd` runs, an issuer made since with `r` alone (without `l`) gives `lr`; after
upgrading again, every issuer made with `r` alone before the downgrade holds
`lr` and must be recreated. An older `ttxd` refuses an issuer's own `l` when
`ttx issuer add` names no bits, so name them while it runs. Requests approved
before a downgrade cannot be used under the older daemon; ask for them
again. In an issuer, `r` (`--bits r`, `--session build:r`) now means history
alone, and `ttx attach --view` with an issuer needs `l`, so a client from before
this change, which asks for `r`, is refused by a newer daemon: upgrade both
together.
A `keys.pb` of a newer format than the daemon knows loads
no issuers and is never written over. A change that cannot be written is refused. A
revocation or bar that cannot be written still applies at once, and the
command fails with a message saying so. The daemon writes it again at
every issuer operation and every minute until it succeeds; a daemon restart
before then would undo it. A `keys.pb` that
cannot be read loads no issuers and is never written over. Groups joined with
`ttx shell group add` last until the daemon restarts. Groups given at start
are kept by the session's proxy.

### Follow live output

A token with the `l` bit authorizes `ttx attach <terminal id>` over the daemon socket.
Attach shows new terminal output as it arrives. Use `ttx replay` to play what
was recorded, and export for an asciicast.

For a shell opened in an ordinary terminal, run `sudo ttx list --tree` to find its
recording ID. From a separate terminal, run `sudo ttx attach --observed
RECORDING_ID`. The viewer shows new output from that recording and accepts
no input. Terminal echo can appear in the output. Pausing capture or detecting
kernel drops ends the stream with an error. After resuming, use `ttx list --tree`
again before attaching. An observed recording can be followed live by root.

By default `ttx shell`, with or without a command, and `ttx shell --agent` keep local spool
files anonymous until the daemon saves them. If the daemon is down when a
command ends, the proxy restores the terminal and waits to finish saving.
During that wait, Ctrl-C discards the uncommitted data. To save ordinary
files for daemonless use, set `TTX_SPOOL` to a directory. Those files are
readable by processes running as your UID.
Run matching versions of `ttx` and `ttxd` for managed spooling. An abrupt
proxy kill can lose bytes that the daemon has yet to acknowledge. The daemon
watches for proxy exit and checks unfinished recordings at startup. When a proxy
exits before confirming completion, the daemon issues a health notice and
whole-recording exports show an interruption marker. The retention sweep
checks for exits when a watch is unavailable.

Run `ttx capture notify` for capture-health notices. With a live `TTX_TOKEN` set, it
also reports when preemption bars that token from taking another lock.
**Storage → Health** groups reports by kind. Expand one for the individual
messages, newest first. A single report can cover many events. Host counters
alone cannot tell you which recording has a gap.

After a suspension or clock adjustment, the daemon updates its wall-time
projection when the offset changes by more than 10 ms. A `clock-offset`
marker in the host log records the signed adjustment and the monotonic
times bracketing its detection, in nanoseconds. Between samples the daemon
uses the later of the two projections to avoid premature age-based expiry.

`ttxd` creates its store with mode `0700`. An existing `--data-dir` must be
owned by root and accessible only to root before `ttxd` starts.
