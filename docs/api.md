# ttx interfaces

ttx has two interfaces for programs, and both are contracts: the gRPC API on
the daemon's socket, and the `--json` output of a named set of `ttx`
commands (DISCOVERY decision 45). Anything a program can do through the API,
a person can do from the CLI, and the CLI uses only the public RPCs listed
here. Other commands' output, JSON or not, is for people and may change.

## gRPC API

The service is `ttx.api.v1.Ttxd` in [`proto/api.proto`](../proto/api.proto),
served by `ttxd` over HTTP/2 on a Unix socket: `/run/ttx/ttxd.sock`, or the
path in `TTX_SOCKET`. There are no API keys or TLS. The daemon reads the
caller's uid and pid from the socket (`SO_PEERCRED`, and a pidfd where it is
available), and answers each call for that uid: a user sees their own
terminals, runs, tokens and issuers, and root sees everyone's.

`ListTerminals` shows a recording ID and last output time to root, the
terminal's creator and its single verified session leader's uid. A user on
someone else's terminal sees only their own processes. A pts number alone
cannot establish ownership. Only root sees the relay topology and master
writers. Paused, untracked and private terminals omit process details for
everyone. A paused terminal can report a coarse `pause_reason` and, for a
timer, its estimated `pause_until_unix_ms`. Only `untracked` tells you
whether the daemon still has the terminal paused.

`GetCallerTerminal` takes no arguments. The daemon identifies the socket
peer's controlling PTY from kernel events and verifies the process in procfs.
It returns at most one terminal, without process or relay details. The
recording visibility rules above apply. If the daemon cannot verify the
terminal or the caller can only see their own processes, the row is absent.
After a clean takeover of pinned capture, this lookup can show a still-open
recording ID before the next byte. The daemon needs fresh evidence of the
same terminal. The recovered ID alone cannot authorize sending input.

Each RPC needs one of the following. The comment on each RPC in the proto
file has the details.

| Needs | RPCs |
|---|---|
| Any caller (the answer is scoped to the caller's uid) | `ListTerminals`, `GetCallerTerminal`, `ListRuns`, `SetTracking` (a terminal the caller owns), `ListGrants`, `ListKeys`, `ListKeyRequests`, `ListAccessRequests`, `RequestAccess` (a session of the caller's own), `ListSessionGroups`, `ListRules`, `SetLevel` (reading), `Mute` (listing the caller's own mutes), `WatchHealth` |
| Root | `GetStorage`, `SetRetention`, `SendInput`, `WatchObservedLive`, `SetLevel` (setting), `RecheckIndex` (every recording), `Mute` (a program), `ListRuns` with `include_previews`, and the `recording_id` and `resolve_managed` selectors of `ListTerminals` |
| A person shown, or root | `IssueGrant`, `PreemptLock` (by pid), `DeleteRecording`, `PruneRecordings`, `Mute` (a process), `SetLabel`, `RecheckIndex` (one recording), `SearchStore`, and `ListStoreCommands`, `WatchCommands`, `ExportStore` and `ExportCommand` without a token; `CreateKey`, `AddToKey`, `ExtendKey`, `RevokeKey`, `DecideKeyRequest`, `DecideAccessRequest`, `AddSessionGroup` |
| A token (`TTX_TOKEN`) with a bit | `SearchGrantedStore` (`r`), `ListStoreCommands`, `WatchCommands`, `ExportStore`, `ExportCommand` with a token (`r`), `WatchLive` (`l`), `AcquireLock`, `ReleaseLock` (`x` or `w`), `AttenuateGrant`, `WhoHolds`, `PreemptLock` (by token), `CheckGrant` (a proxy checking a holder's bit) |
| An issuer's holder (the issuer's holder uid) | `ExchangeKey`, `RelaySubmit`, `RequestKeyAccess` |
| Internal (a `ttx` proxy or the daemon's own children) | `QueueOwnedSpool`, `CommitPrivateSegment`, `FinishPrivateRecording`, and `SetLabel` from a `ttx shell` at launch |

"A person shown" means that the connection is root's end of the caller's own
`ttx` through sudo (`sudo ttx __root-relay ttxd-as-user`): the daemon takes
it for the user in its `SUDO_UID`, under that user's own rules. Any other
non-root caller is refused with `permission_denied` and the metadata
`ttx-person: sudo`, on which `ttx` asks again through sudo. This is what
keeps tokens and issuers from being made by the agents they are for
(POSITIONS P71). `RevokeGrant` needs none for the caller's own token; shown
a person, it also bars an issuer's token's issuer from that session.

The streaming RPCs are `PruneRecordings` (one event for each recording, then
a summary), `WatchHealth` and `WatchCommands` (a backlog first, then events as
they happen; `WatchCommands` sends a cursor to resume from), `WatchLive` and
`WatchObservedLive` (output as it arrives), and `ExportStore` and
`ExportCommand` (chunks of one asciicast v2 stream by default).

`WatchHealth(snapshot_only = true)` returns one reading of the notice ring,
including any lost-count notice, then ends. It ignores `grant_token`. A
supporting daemon sends `ttx-health-snapshot: 1` in the response headers.
Wait for a clean end before treating that reading as complete. Older daemons
ignore the flag and keep following events. Only for those daemons does
`ttx status` infer the end of the backlog from 100 ms of silence. The whole
health query has a 500 ms deadline.

On either export RPC, `inspect_bytes = true` requests one JSON document
across the chunks. Check `schema` for `ttx.bytes/1` before decoding because
older daemons can ignore the flag. The standard base64 string `data` holds
up to 65,536 retained output bytes. `marks` contains up to 1,024 pairs
`[offset, label]` identifying discontinuities and sources. Offsets count
retained bytes from zero. `cut` is true when a limit truncated the preview.
Input frames and environment records are excluded even if `environment` is set.
A piped command returns stdout followed by stderr, each in offset order,
with file snapshots marked separately. No line endings are converted.

`ExportCommand` with `inputs = true` requests one `ttx.inputs/1` JSON document:
the inputs the command was given at its terminal, oldest first, each with what
was written from then until the next. It also answers for a command that is
still running or has no exact bounds. `source` is `keyboard`, `queue`, `api`
or `unknown` (an observed terminal), and null on a first entry that holds what
was written before any input. `principal` names a sender, `through` the program
that wrote to an observed terminal, and `mixed` says another gave part of the
same line. `line` is the line the terminal showed and
`prompt` what stood before it; typed keys themselves are only counted. `sent`
is the text of a send, given only where the terminal's line is exactly that
text, or for a control key alone. Otherwise it may be a password, so it is null
with `sent_shown` false, and `bytes` is null too. `returns` counts the returns
given; a send of several lines has only the first in `line`. `withheld` says
the terminal hid what was typed. `overlap` marks an input given before the last
was answered, and those after it until one is matched to its own line: it has
no `line`, and which of them brought the output is not known. Each `output` holds up to 16 KiB of `output_bytes`, with `output_cut`
when it is less and `gap` where part was not recorded. The last 200 inputs are
kept of `total`, `earlier` counting the ones left out. At most the last 32 MiB
of the command's recording is read, and nothing before a segment that expired;
`late` then says that inputs before these are not counted. `unsubmitted` says
keys were given since without a return. It cannot be combined with
`inspect_bytes`, and a token is refused. `scripts` holds the first 32 of
`scripts_total` script files the command gave to `ssh` on standard input, where
the daemon keeps them (`ssh_scripts`): `name`, `size`, `offset` (how much had
been read when it was recorded, by `ssh` or by a program before it), `text`
with secrets as `(hidden)`, and `cut` when that is only the start. With `late`,
they are those of the segment the command started in and of the part that was
read. A command of a run had no terminal, so it has scripts or no document at
all. Older daemons ignore the flag and send the cast, so check `schema`.

For a piped command, the asciicast header can include `ttx_streams` with
one entry per known destination (`stdout`, `stderr`). Each has a `state`.
For `ended`, `pending` (no end yet) or `cut` (tracking stopped), `kept` and
`missing` count retained bytes and known gaps before newline conversion or
inserted notices. `snapshot` counts the subset of `kept` from file snapshots.
An `expired` or `removed` entry carries no counts. An absent entry gives no
evidence of a zero byte count.

Export can report `not_found` for missing segments or streams, `out_of_range`
for expired segments, and `data_loss` for an interruption or read failure.
Only `failed_precondition` with `ttx-output-bounds: unavailable` indicates
that a command lacks exact bounds. Check the final RPC status even after
receiving chunks. A partial stream cannot establish completeness.

### Listings, search and issuers

- `SearchStore` and `SearchGrantedStore` can return the first matches
  before a page fills. Display them as they arrive. While `next_cursor`
  is nonempty, pass it as `cursor` with the same query, scope, filters and
  `oldest_first` setting. Even an empty page can have a successor. The
  cursor preserves the order of hits with identical timestamps. Each
  request reads a fresh snapshot, so concurrent indexing can affect later
  pages.
- A search hit (`StoreHit`) carries `command_id`, the id of the command
  whose output the match lies in, as `ListStoreCommands` gives it, so a
  client can place the match under that command. It is absent for a match
  outside any command, and for every match while the installed `ttx` (the
  index child the daemon runs) is from before it.
- A listed command (`StoreCommand`) carries `output_bytes`: how many bytes
  it wrote, `0` for none. A terminal's command has it where the shell's
  markers (OSC 133 C and D) bound its output, or the recorder ran it; a
  run's command, where its standard output and error each went to a file,
  pipe or socket that the daemon followed to its end, or were closed. It
  is absent where that is not known, so "wrote nothing" is
  `output_bytes == 0`, never absence.
- A listed command's `ppid` is what it came from: for a run's command the
  process that started it, for a terminal's the process group that held the
  terminal when it was given there, as an `ssh`'s. That one's own `pid` is the
  same number, set once a command was given to it. Numbers come round again,
  so take the newest command of that recording with that `pid` that started
  no later. Both are absent for a command given to the terminal's own shell,
  and for those indexed before this was kept.
- `ListStoreCommands` and `SearchStore` take a recording start window,
  `started_since_unix_ns` (inclusive) and `started_before_unix_ns`
  (exclusive): a recording's start is the time in its id, kept to the
  millisecond, so `since` is matched at that precision. The window is
  applied before `limit`, so it reaches recordings however old, and the
  reply's `filters_applied` acknowledges filtering. To detect older daemons,
  send the window alone without command filters. Command filters still
  require commands and cannot be used with `recordings_only`.
- `ExtendKey` takes `later_only`: the daemon refuses, changing nothing, an
  expiry that is not later than the issuer's current one, checked and moved
  under one lock, so a later extension made meanwhile is never undone by a
  shorter one. A daemon from before it ignores the field and moves the issuer
  either way: `ttx issuer extend --later-only` reads the issuer's expiry first
  and refuses itself, and a client should do the same. Root's `ExtendKey`,
  as `DeleteRecording` and `SendInput`, takes `dashboard_login` and
  `approver_login_uid`, which go on the daemon's record of the extension
  beside the caller.

`RequestAccess` is a waiting `IssueGrant` for a program with no person at it
(POSITIONS P60). Any process of a session's owner asks for some of `lrx` on
it; the stream's first event carries the request's id, its last the token
(`granted`) or why there is none (`denied`). `DecideAccessRequest`, from the
owner shown to be there or root, mints the token as `IssueGrant` would and
hands it to the waiting asker alone: the decider is never given the secret.
A request lives in the daemon's memory on the asker's open stream. It ends
when that closes, after ten minutes, or with the daemon, and eight of one
user's wait at once. `ttx.access.requests/1` items carry `id`, `owner_uid`,
`name`, `bits`, `ttl_secs`, `session`, `session_name`, `proxy_pid`,
`reason`, `asker_pid`, `asker_exe` and `asked`; `reason` is the asker's own
words.

### Compatibility

- Within `ttx.api.v1`, changes are additive only: new RPCs, new fields, and
  new values that a client which ignores them still reads correctly. A field
  that a newer client does not set keeps its old meaning.
- Field numbers are never reused. A field that is removed is `reserved` by
  number and name, as `PruneRecordingsRequest` and `SearchChildRequest`
  already show.
- A breaking change gets a new package, `ttx.api.v2`, served next to v1 for
  as long as v1 is supported. It is never made in place.
- Messages that ttxd only writes to its own files (`KeysFile`, `GrantsFile`
  and the stored records) are not part of the API.

## CLI `--json`

These commands are the contract. Each one takes `--json`, or `-j`:

| Command | Schema |
|---|---|
| `ttx list` (with or without `--tree`) | `ttx.list/1` |
| `ttx shell list` | `ttx.shell.list/1` |
| `ttx status` | `ttx.status/1` |
| `ttx search` (JSON unless `--pretty`) | `ttx.search/1` |
| `ttx store status` | `ttx.store.status/1` |
| `ttx token list`, `ttx token show ID\|NAME` | `ttx.token.list/1`, `ttx.token.show/1` |
| `ttx issuer list`, `ttx issuer show NAME` | `ttx.issuer.list/1`, `ttx.issuer.show/1` |
| `ttx access requests` | `ttx.access.requests/1` |
| `ttx send` (a line, `--raw`, `--keys`) | `ttx.send/2` |
| `ttx exec`, here or `--session` | `ttx.exec/1` |
| any of them, failing | `ttx.error/1` |

### Shape rules

The same rules hold for every command in the table:

- stdout gets exactly one JSON object, compact, on one line ending in a
  newline. Notes go to stderr.
- The first key is `"schema": "ttx.<command path with dots>/1"`.
- A list is wrapped in an object: `{"schema": ..., "items": [...]}`. An
  object can grow new keys, and an array cannot.
- Ids are UUID text (`019ab3c4-d5e6-7a00-8000-00000000aa01`). A key that
  names a recording (`recording`, `managed_recording`, `shell_recording`)
  holds its id alone. Beside `recording` and `managed_recording`, `store`
  and `managed_store` hold its store key, as `--store` options take it: the
  id alone for an observed recording, `owned/<uid>/<id>` or
  `runs/<uid>/<id>`, or `null` when there is none.
- Times are RFC 3339 UTC strings with nanoseconds
  (`2026-11-25T22:33:11.123456789Z`), and each key says what the time is:
  `started`, `ended`, `last_output`, `created`, `expires`, `last_used`,
  `revoked_at`, `sampled`, or `time`.
- Sizes and counts are JSON numbers (sizes in bytes, ages in seconds). A cap
  or an age of 0 means there is no limit, except `output_cap_bytes`, where 0
  means no output is kept.
- Bits are letter strings in `lrwx` order (`"rx"`). `""` means none.
- A value that is absent or unknown is `null`. A key is never left out.
- On failure, stdout gets one `ttx.error/1` object and the exit code is not
  zero. The message is also printed to stderr. `kind` is one of `usage`,
  `unavailable` (no daemon), `denied`, `not_found`, `invalid`, `refused`,
  `unsupported`, or `error` (anything else). A consumer must accept kinds
  that are not on this list. A usage error that clap finds (an unknown
  option, a missing argument) exits 2; one the command finds itself (such
  as `ttx send SESSION` with no line) exits 1. Both have kind `usage`.

Two commands report in their own shape and not with `ttx.error/1`.
`ttx status` reports a daemon that is down in `daemon.error` and then exits
1, because reporting that is its job. `ttx exec` prints `ttx.exec/1` and then
exits as the command did, because a command that failed is a result and not
an error. `ttx exec` uses `ttx.error/1` when the command could not be run:
127 when it is not found, 126 when it cannot start, and, with `--session`,
125 when the session refuses it. Any other failure (no such session, no
daemon) is `ttx.error/1` with exit 1.

### Versioning

A change that only adds keys, or new values of a field documented as open
(such as `kind`), keeps `/1`. A consumer must ignore keys it does not know.
Removing or renaming a key, or changing what a key holds or its type, bumps
the schema to `/2`.

### Examples

These are shown indented for reading; the real output is one line. Values
are illustrative. The tests check that each command's output has exactly
the keys of its example.

`ttx list --json`: the terminals (`items`) and the runs of commands that
have no terminal (`runs`). The `processes` array includes visible processes
and is empty while untracked. `--tree` changes only the text output.
`writing` lists the pids that wrote output in the last 10 s.
The open field `pause_reason` can be `manual` (an untimed pause), `untracked`
(an explicit untrack), `timed`, `private`, `relay`, `attached` or `resume`
(waiting for an explicit track). It is null when
capture is active or the reason is unknown. `pause_remaining_secs` is the
estimated time left on a visible timer, rounded up, or null. Zero means
that the timer expired. Check `untracked` again before assuming capture
resumed. A private session or attachment can extend a pause.

For a visible process, `container` is the detected runtime and full ID,
for example `podman:` followed by 64 lowercase hexadecimal digits. A null or
absent value means no reliable association. A single run can include several
containers. The label gives no additional access to the process or recording.

```json
{
  "schema": "ttx.list/1",
  "items": [
    {
      "tty": "pts3",
      "recording": "019ab3c4-d5e6-7a00-8000-00000000aa01",
      "store": "019ab3c4-d5e6-7a00-8000-00000000aa01",
      "managed_recording": "019ab3c4-d5e6-7a00-8000-00000000bb02",
      "managed_store": "owned/1000/019ab3c4-d5e6-7a00-8000-00000000bb02",
      "label": "build",
      "owner_uid": 1000,
      "untracked": false,
      "pause_reason": null,
      "pause_remaining_secs": null,
      "last_output": "2026-11-25T22:33:11.123456789Z",
      "session_leader": { "pid": 4100, "ppid": 4090, "pgid": 4100, "sid": 4100, "comm": "fish", "container": null },
      "foreground": { "pid": 4200, "ppid": 4100, "pgid": 4200, "sid": 4100, "comm": "make", "container": null },
      "relayed_by": null,
      "relay_rule": null,
      "relay_foreground": null,
      "processes": [
        { "pid": 4100, "ppid": 4090, "pgid": 4100, "sid": 4100, "comm": "fish", "container": null }
      ]
    }
  ],
  "runs": [
    {
      "recording": "019ab3c4-d5e6-7a00-8000-00000000cc03",
      "store": "runs/1000/019ab3c4-d5e6-7a00-8000-00000000cc03",
      "uid": 1000,
      "launcher": { "pid": 4242, "comm": "claude" },
      "last_output": "2026-11-25T22:33:10.000000000Z",
      "writing": [4300],
      "commands": [
        { "pid": 4300, "ppid": 4242, "pgid": 4300, "sid": 4300, "comm": "cargo", "container": null }
      ]
    }
  ]
}
```

`ttx shell list --json`: `state` is `running` for an agent's terminal, and
otherwise `attached`, `detached`, or `fixed` (a session that stays with its
terminal). `terminal` is the device's path, and `tty` its name as `ttx list`
and `ttx status` give it (`null` for a terminal that is not a pty).
`started` and `last_output` are exact to the second.

```json
{
  "schema": "ttx.shell.list/1",
  "items": [
    {
      "id": "019ab3c4-d5e6-7a00-8000-00000000aa01",
      "name": "release-night",
      "kind": "shell",
      "state": "attached",
      "attachment": "attached",
      "detachable": true,
      "terminal": "/dev/pts/3",
      "tty": "pts3",
      "pid": 901,
      "proxy_pid": 900,
      "owner_uid": 1000,
      "started": "2026-11-25T20:33:11.000000000Z",
      "last_output": "2026-11-25T22:33:06.000000000Z",
      "viewers": 1,
      "groups": ["ci"]
    }
  ]
}
```

`ttx status --json`: one section for each line of the text report. Each
section has an `error` key, which is `null` when the section was read.
`storage` holds the `ttx store status` fields, which root reads, or a user
reads with `--storage`. `terminal.seen` says whether the daemon sees this
terminal. `shell_recording` is the id of the owned recording of the
`ttx shell` this runs in (`TTX_TERMINAL`); `ttx list` gives its store key
as that terminal's `managed_store`. It is `null` in a `ttx private` terminal,
which has no recording. The terminal's pause fields have the
same meaning as in `ttx list --json`. Terminals in different containers can
share a pts number. Status uses `GetCallerTerminal` directly even with
`--storage`. If the daemon is too old or the lookup times out,
`terminal.error` explains why `seen` and `recording` are null. The other
sections still report independently.

`notices.past_hour` covers the current daemon run only. If a gap in
the notice ring could overlap this hour, `notices.truncated` is true and
the available entries are still included. A failed read leaves both
fields null and sets `notices.error`.

`capture.losses` has one entry for each cause that lost anything since
`losses_since`, over restarts of the daemon: an empty list says that
nothing was lost, null that the daemon is too old to count. Only root is
given `bytes`. [What was lost](operator.md#see-what-was-lost) lists the
causes; more may be added.

`capture.promised_secs` is how long everything is meant to be kept
(`retention.promised_age`, 0 for no promise). `capture.short_reaches` has
one entry for each kind of data that a size limit took sooner: all that was
written after `since` is held, `promised_secs` is what holds for that kind,
and `limit` names the setting, or says in words what took the rest where no
setting did. `since` is rounded up to the hour for anyone but root. `what` is
`pipes`, `ptys`, `shells`, `output`, `text` or `host-log`; more may be added.
`capture.reaches_since` is when this was first counted: an empty
`short_reaches` says nothing of what went before. All three are null where the
daemon is too old to tell, and until its first retention pass.

```json
{
  "schema": "ttx.status/1",
  "daemon": {
    "socket": "/run/ttx/ttxd.sock",
    "up": true,
    "version": "0.1.0",
    "started": "2026-11-25T19:21:11.000000000Z",
    "error": null
  },
  "capture": { "level": "ptys", "input": false, "detached": false, "skipped_hooks": 0, "splices": true,
    "losses_since": "2026-11-20T08:00:00.000000000Z",
    "losses": [ { "cause": "output-cut-short", "count": 2, "bytes": null, "last": "2026-11-24T10:02:07.000000000Z" } ],
    "promised_secs": 2592000,
    "reaches_since": "2026-11-20T08:00:00.000000000Z",
    "short_reaches": [ { "what": "output", "since": "2026-11-19T22:30:00.000000000Z", "promised_secs": 2592000, "limit": "retention.output_cap" } ],
    "error": null },
  "terminal": {
    "tty": "pts4",
    "shell_recording": null,
    "seen": true,
    "recording": "019ab3c4-d5e6-7a00-8000-00000000aa01",
    "store": "019ab3c4-d5e6-7a00-8000-00000000aa01",
    "untracked": false,
    "pause_reason": null,
    "pause_remaining_secs": null,
    "owner_uid": 1000,
    "label": "build",
    "error": null
  },
  "notices": {
    "truncated": false,
    "past_hour": [
      { "time": "2026-11-25T22:29:11.000000000Z", "kind": "indexer", "text": "the indexer exited (signal 9): search lags" }
    ],
    "error": null
  },
  "storage": {
    "data_dir": null,
    "level": null,
    "input": null,
    "indexer": null,
    "pin_dir": null,
    "relay_commands": null,
    "interactive_programs": null,
    "raw_bytes": null,
    "raw_cap_bytes": null,
    "text_bytes": null,
    "text_cap_bytes": null,
    "output_bytes": null,
    "output_cap_bytes": null,
    "output_max_bytes": null,
    "shells_bytes": null,
    "shells_cap_bytes": null,
    "shells_max_age_secs": null,
    "ptys_bytes": null,
    "ptys_cap_bytes": null,
    "ptys_max_age_secs": null,
    "pipes_bytes": null,
    "pipes_cap_bytes": null,
    "pipes_max_age_secs": null,
    "filesystem_available_bytes": null,
    "filesystem_total_bytes": null,
    "disk": null,
    "capture": null,
    "restart": null,
    "index_progress": null,
    "service": null,
    "sampled": null,
    "error": "root's: `ttx status --storage` asks sudo for it"
  }
}
```

`ttx search WORDS` (or with `--json`): `last_output` is the time of the
last output in the hit. `command_id` is the id of the command `command`
names, whose output the match lies in, and `null` for a match outside any
command. `replay` is `null` when the hit cannot be replayed.
Otherwise its `status` is `available`, with the command to run, or
`expired`, with the other keys `null`.

```json
{
  "schema": "ttx.search/1",
  "items": [
    {
      "match": { "text": "error: widget-frobnicator failed", "kind": "output" },
      "metadata": {
        "recording": "019ab3c4-d5e6-7a00-8000-00000000aa01",
        "store": "owned/1000/019ab3c4-d5e6-7a00-8000-00000000aa01",
        "last_output": "2026-11-25T22:33:11.123456789Z",
        "command": "make",
        "command_id": "019ab3c4-d5e6-7a00-8000-00000000ab07",
        "directory": "/src",
        "attribution": null
      },
      "replay": {
        "status": "available",
        "command": "ttx store export --store 'owned/1000/019ab3c4-d5e6-7a00-8000-00000000aa01' --segment 019ab3c4-d5e6-7a00-8000-00000000dd04 --from 42 > recording.cast",
        "offset": 42,
        "segment": "019ab3c4-d5e6-7a00-8000-00000000dd04"
      }
    }
  ]
}
```

`sudo ttx store status --json`: the retention targets and the last sample.
A retention `_bytes` key without a sample is `null`, and so is `sampled`.
`capture` is independently sampled every ten seconds and is null until
two readings agree on time order and counter continuity. Its deltas cover
the host for one boot and byte ring. Limited bytes are included in missing
output bytes. Acknowledgement is a decimal ring cursor on pinned captures.
A sync timestamp records the last successful store sync at sampling time.
Neither value establishes completeness for an individual recording.

The four output limit counters sum to `limited_output_bytes`. They are
all null for older daemons or when a write spans the individual counter
reads and the totals disagree. `output_contention_bytes` counts the
part of a write past the first 5 MiB that was skipped because a concurrent
writer held the destination budget.
Otherwise bytes are counted once, first against the destination's lifetime
ceiling (`output_ceiling_bytes`), then the available rate budget
(`output_rate_bytes`), then the per-write cap (`output_write_limit_bytes`,
always 0 since that cap was removed). None are counted while the destination
has a place in kernel memory for its latest bytes: what is written over there
is the middle of a long output, which is not promised.
Bytes lost during copying or enqueueing contribute to `missing_output_bytes`
separately.

`restart` identifies the running recorder and its byte ring. It is null
before the recorder is ready or on older daemons. `clean_stop` describes
the previous stop. `took_over` means the pinned programs stayed attached.
`offered` counts commands in the handoff and `resumed` counts commands
whose output recording resumed. Zero offered means there was no usable
command list. These counts cannot establish that every byte was recorded.

`index_progress` reports the start time of a full scan in progress and the
completion time and duration of the last successful full scan, in milliseconds.
The two timestamps use Unix time. Changes normally reach search between scans.
A failed recording or indexer exit sets `retrying` until a full scan succeeds.
Without a progress report this object is null.

`disk` is what the whole store takes: every file and directory under the data
directory, each in one part, in the blocks the filesystem gives them, as `du`
counts them (on btrfs, before its compression). `raw_bytes`, `text_bytes` and `output_bytes` above
it are what the caps count, which is less: `recordings_bytes` also holds the
records of what ran, and `output_bytes` there is the packs as files. A part is
measured at most once a minute, and rests a thousand times as long as measuring
it took, an hour at most; `oldest` is when the figure measured longest ago was
measured. A part not measured yet since the daemon started, or that could not be
read, is null, and then so is `total_bytes`; the journal says what could not be
read. The object is null before the first measurement and on older daemons.

`service` covers the dedicated `ttxd.service` cgroup, including its workers,
at the retention sample time. It is null outside that cgroup or without
memory accounting. CPU is averaged over the preceding interval, with 1000
millicores per core. The memory total includes file cache and reclaimable
kernel objects. A null `memory_high_bytes` means no known soft limit.
`high_events` counts throttling events over the cgroup's lifetime.

```json
{
  "schema": "ttx.store.status/1",
  "data_dir": "/var/lib/ttx",
  "level": "pipes",
  "input": false,
  "indexer": "/usr/bin/ttx",
  "pin_dir": null,
  "relay_commands": ["ssh", "mosh-client"],
  "interactive_programs": ["kitty", "tmux: server", "sshd-session"],
  "raw_bytes": 3758096384,
  "raw_cap_bytes": 8589934592,
  "text_bytes": 12345678,
  "text_cap_bytes": 1073741824,
  "output_bytes": 512,
  "output_cap_bytes": 2147483648,
  "output_max_bytes": 65536,
  "shells_bytes": 1073741824,
  "shells_cap_bytes": 4294967296,
  "shells_max_age_secs": 2592000,
  "ptys_bytes": 1536,
  "ptys_cap_bytes": 0,
  "ptys_max_age_secs": 43200,
  "pipes_bytes": null,
  "pipes_cap_bytes": 1073741824,
  "pipes_max_age_secs": 90,
  "filesystem_available_bytes": 128849018880,
  "filesystem_total_bytes": 536870912000,
  "disk": {
    "total_bytes": 8053063680,
    "recordings_bytes": 4294967296,
    "text_bytes": 21474836,
    "output_bytes": 1048576,
    "index_bytes": 2147483648,
    "host_log_bytes": 1588084736,
    "other_bytes": 4588,
    "oldest": "2026-11-25T22:19:37.000000000Z"
  },
  "index_progress": {
    "started_ms": null,
    "completed_ms": 1795645977000,
    "duration_ms": 320,
    "retrying": false
  },
  "service": {
    "cpu_millicores": 100,
    "memory_bytes": 734003200,
    "anon_bytes": 209715200,
    "file_bytes": 419430400,
    "reclaimable_slab_bytes": 52428800,
    "memory_high_bytes": null,
    "high_events": 0
  },
  "restart": {
    "pid": 1234,
    "byte_map": 45,
    "clean_stop": true,
    "took_over": true,
    "offered": 3,
    "resumed": 2
  },
  "capture": {
    "boot": "boot-id",
    "byte_map": 45,
    "object": "1234567890abcdef",
    "from_ms": 1795645970000,
    "to_ms": 1795645980000,
    "pty_calls": 12,
    "untracked_calls": 2,
    "incomplete_calls": 0,
    "missing_pty_bytes": 0,
    "lost_metadata": 0,
    "lost_arguments": 0,
    "unfollowed_commands": 0,
    "lost_output_records": 0,
    "missing_output_bytes": 24,
    "limited_output_bytes": 24,
    "output_ceiling_bytes": 0,
    "output_rate_bytes": 8,
    "output_write_limit_bytes": 16,
    "output_contention_bytes": 0,
    "skipped_records": 0,
    "acknowledged_cursor": null,
    "synced_ms": 1795645980000
  },
  "sampled": "2026-11-25T22:33:00.000000000Z"
}
```

`ttx token list --json`: `state` is `live`, `expired` or `revoked`. The
secret is never shown; only `ttx token issue` prints it. `holder_uid` is set
for a token that was exchanged for an issuer held by another uid.

```json
{
  "schema": "ttx.token.list/1",
  "items": [
    {
      "id": "019ab3c4-d5e6-7a00-8000-00000000ee05",
      "principal": "uid1000/claude",
      "bits": "rx",
      "state": "live",
      "proxy_pid": 900,
      "expires": "2026-11-25T23:33:11.000000000Z",
      "issuer": "uid 1000 on pts3",
      "minted_by": "admin",
      "proof": "typed",
      "holder_uid": null
    }
  ]
}
```

`minted_by` is the issuer that minted the token: `admin` (the owner), `root`,
or an issuer's name. `proof` is what showed its right to: `sudo` (the owner's `ttx`, let through by sudo's
prompt), `root`, or `secret` (the issuer's); `typed` (a command typed by hand
at a `ttx shell`) on a token minted before that stopped being a proof. A token narrowed
from another has that one's. Both are null on a token minted before they were
kept. `issuer` is text for a person: who issued it and where, or for a
narrowed token the principal it was narrowed from.

`ttx token show ID|NAME --json`: one token, with the same keys as a list
item. NAME is the principal, or the part of it after the `/`. If several
tokens have that name, the live one is shown; if more than one is live, or
none is, the command fails with `invalid` and lists their ids.

```json
{
  "schema": "ttx.token.show/1",
  "id": "019ab3c4-d5e6-7a00-8000-00000000ee05",
  "principal": "uid1000/claude",
  "bits": "rx",
  "state": "live",
  "proxy_pid": 900,
  "expires": "2026-11-25T23:33:11.000000000Z",
  "issuer": "uid 1000 on pts3",
  "minted_by": "admin",
  "proof": "typed",
  "holder_uid": null
}
```

`ttx issuer list --json`: `bits` is what the issuer gives where an entry names
none. A use whose `bits` is `null` was recorded before uses kept their bits,
and it got everything the issuer gave.

```json
{
  "schema": "ttx.issuer.list/1",
  "items": [
    {
      "id": "019ab3c4-d5e6-7a00-8000-00000000ff06",
      "name": "ci",
      "state": "live",
      "owner_uid": 1000,
      "holder_uid": 1000,
      "bits": "rx",
      "follow": false,
      "may_request": false,
      "created": "2026-11-01T09:00:00.000000000Z",
      "created_by": "uid 1000 on pts3",
      "expires": "2027-01-30T09:00:00.000000000Z",
      "last_used": "2026-11-25T22:00:00.000000000Z",
      "revoked_at": null,
      "sessions": [
        { "id": "019ab3c4-d5e6-7a00-8000-00000000aa01", "name": "build", "bits": "rx", "barred": false }
      ],
      "groups": [{ "group": "deploy", "bits": "x" }],
      "uses": [
        {
          "time": "2026-11-25T22:00:00.000000000Z",
          "holder_uid": 1000,
          "pid": 5100,
          "exe": "/usr/bin/ttx",
          "session": "019ab3c4-d5e6-7a00-8000-00000000aa01",
          "bits": "x"
        }
      ]
    }
  ]
}
```

`ttx issuer show NAME --json`: one issuer, with the same keys as a list item.
Root can see issuers with the same name from several owners. In that case the
command fails with `invalid`, and root runs it as the owner instead.

```json
{
  "schema": "ttx.issuer.show/1",
  "id": "019ab3c4-d5e6-7a00-8000-00000000ff06",
  "name": "ci",
  "state": "live",
  "owner_uid": 1000,
  "holder_uid": 1000,
  "bits": "rx",
  "follow": false,
  "may_request": false,
  "created": "2026-11-01T09:00:00.000000000Z",
  "created_by": "uid 1000 on pts3",
  "expires": "2027-01-30T09:00:00.000000000Z",
  "last_used": null,
  "revoked_at": null,
  "sessions": [],
  "groups": [],
  "uses": []
}
```

`ttx send --json`: `mode` is `line`, `raw`, or `keys` (root typing into a
terminal through the daemon). `target` is the session's id, or for `keys`
the terminal's. `via` is `token`, `issuer`, `owner` (on sudo's prompt, with no
credential) or `root`. `bytes` is the number of
bytes handed over: the line without its return, or the keys after their
escapes are read.

```json
{
  "schema": "ttx.send/2",
  "mode": "line",
  "target": "019ab3c4-d5e6-7a00-8000-00000000aa01",
  "bytes": 10,
  "via": "token"
}
```

`ttx exec --json CMD...`: the command runs on pipes, never on a pty, even at
a terminal (so `--pty` is refused). Its stdout and stderr are read
separately, up to 1 MiB of each. Past the cap the output is lost to the
JSON, and `stdout_truncated` or `stderr_truncated` is `true`. The recording
does not hold the rest either: it keeps what level `pipes` keeps, the first
and last halves of `--output-max` bytes of each destination (default 5M;
see [operator.md](operator.md)), so with the defaults the JSON holds more
than the recording. A stream that could not be read to its end is also
`truncated`; one whose reader failed outright is `null` in all three keys.
Output that is not UTF-8 is given in `stdout_base64` or `stderr_base64`, and
the text key is `null`. A cut through a character at the cap still counts as
text. `exit` is `null` when the command was killed, and `signal` then names
the signal (`SIGTERM`). `recording` is the run's id and `store` its store
key when the daemon records the command (level `pipes`) and lists its run,
and both are `null` otherwise. The object is printed when every writer to
the pipes has closed them, so a background process that keeps them open
delays it. A signal is passed on to the command's process group, while the
command runs and after, and once the command has exited it also stops the
wait, whether it came before or after the exit: what was already read is
printed, `truncated`, so a writer that left the group (`setsid`, `ssh -f`)
cannot hold `ttx exec` past a Ctrl-C or `timeout`.

With `--session S`, the command runs on the agent's terminal, and the reply
from that terminal's queue gives only the exit. In that case `exit` is the
code a shell reports (128 + N for a signal), so a command killed by SIGKILL
and one that exits 137 look the same; `signal` is `null`. `started` is when
`ttx exec` handed the command to the queue, so it includes any wait there.
`session` is the session's id, `recording` is that id and `store` is
`owned/<uid>/<id>` when the session is yours to list, and the output keys
are `null`: the output is in the session's recording. `command` is always
`null` for now, because command ids are assigned later by the index.

```json
{
  "schema": "ttx.exec/1",
  "exit": 0,
  "signal": null,
  "started": "2026-11-25T22:33:11.123456789Z",
  "ended": "2026-11-25T22:33:12.200000000Z",
  "session": null,
  "recording": "019ab3c4-d5e6-7a00-8000-00000000cc03",
  "store": "runs/1000/019ab3c4-d5e6-7a00-8000-00000000cc03",
  "command": null,
  "stdout": "ok\n",
  "stdout_base64": null,
  "stdout_truncated": false,
  "stderr": "",
  "stderr_base64": null,
  "stderr_truncated": false
}
```

A failure, from any command in the table:

```json
{
  "schema": "ttx.error/1",
  "error": { "message": "storage status requires root", "kind": "denied" }
}
```
