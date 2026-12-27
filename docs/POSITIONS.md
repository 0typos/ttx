# Positions

Live design positions and how firmly they are held. ADRs record why past
decisions were made; this file records where we stand now.

Confidence: exploring | leaning | firm

| id | position | confidence | revisions | last challenged | evidence |
|----|----------|------------|-----------|-----------------|----------|
| P1 | `ttx send SESSION [--] LINE` sends a whole line by default; `--raw` sends keys with a token holding `w`; root typing keys into a terminal moves to `--keys`. | leaning | 0 | 2026-11-25 | #p1-eye-test |
| P2 | A per-user config file names the user's own key and a default session, so `ttx send -- LINE` needs no setup in each shell. | leaning | 0 | 2026-11-25 | #p2-eye-test |
| P3 | That key is typed-only, and the daemon enforces it: it exchanges the key only for a command typed at a `ttx shell` (the strict attestation), however the secret reached the caller. | leaning | 1 | 2026-11-25 | #p3-eye-test |
| P4 | Anything not typed by hand (a script, make, an editor, an agent) sends only with a credential in its environment: `TTX_TOKEN`, or `TTX_KEY_FILE` / `TTX_KEY` for a service key. One in the environment is used before the config file, and a send never falls back from it to the typed-only key. | firm | 0 | 2026-11-25 | #p4-eye-test |
| P5 | ttx does not require agents to run under their own uid. A key bound to another uid (`--holder-uid`) stays available for whoever wants scripts to send without a token. | leaning | 1 | 2026-11-25 | #p5-eye-test |
| P6 | What `sudo ttx send pts7 KEYS` does once P1 lands: refused with the new spelling named, or kept working for a `ptsN` target for a time. | exploring | 0 | 2026-11-25 | #p6-open |
| P7 | Where the config file lives and what it may name: `~/.config/ttx/config.toml` with a `[send]` table; whether the default target may be a group as well as a session. The key is kept in a directory of its own, apart from the config, so that a container can be given the one and not the other. | exploring | 1 | 2026-11-25 | #p7-open |
| P8 | The threat the typed-only key answers is an overeager agent, not one turned against the user. The defence against the second is to run agents in restricted containers with shared mounts, each given its own config or a short-lived token and never the user's key. | leaning | 0 | 2026-11-25 | #p8-threat |
| P9 | A key and a token stay two things, and the key is renamed: a token acts on a session, an issuer mints tokens (P68). | leaning | 1 | 2026-11-29 | #p68-issuers |
| P10 | How agents are started is not ttx's or ttxd's job, and no launcher is built into either. ttx documents recipes for keeping a key from an agent and giving it its own config or token (podman, docker, bubblewrap, systemd), as a convention for systems that use ttx and ttxd as a resource. | firm | 0 | 2026-11-25 | #p10-recipes |
| P11 | A destination a command wrote nothing to gets no file of its own: that it was followed to its end and wrote nothing is one record in a file of ends the run holds, so a reader still shows 0 bytes and tells it from "not followed". Small outputs keep their files until the cold format packs them (P15). | leaning | 2 | 2026-11-27 | #p11-eye-test |
| P12 | One append-only ledger under the data root, written in batches off the capture path, is the record of removals: each with who, when, why, at what level, and the last summary of what was removed (who, when, kind, size, how it ended). Every guard that asks whether a directory is tombstoned asks it, and the indexer forgets by comparing its keys against it. It can be rewritten, since `all` and a private recording must leave it. A live recording's summary is read from its files, not kept twice. | leaning | 2 | 2026-11-27 | #p22-second-pass |
| P13 | Once P12 holds, a deleted recording under `terminals/` or `runs/` loses its directory. `owned/` keeps its tombstone directories, and a recording whose raw has expired keeps its directory (but a run with nothing unexpired left goes whole, P94). Amends the wording of decision 13. | leaning | 1 | 2026-12-20 | #p12-p16-storage-layout |
| P14 | A recording's metadata outlives its bytes when they are deleted, cleaned up or expired: the removal's record in the ledger of P12 carries it, to the level removed (P21), and decision 46's catalogue is where it is looked up. What was never recorded (a muted launcher, a private session) leaves none, as decided. A summary names the machine and the user, not only numbers. | leaning | 4 | 2026-11-27 | #p22-second-pass |
| P15 | A finished run's outputs become one file only as the cold format of storage step 1, addressed by command and destination, never as a format of its own, and not before its outputs can no longer be written. | leaning | 0 | 2026-11-27 | #p12-p16-storage-layout |
| P16 | Recordings are not laid out by day. Reopened when small sealed recordings are packed, where a day is the unit. | leaning | 1 | 2026-11-27 | #p12-p16-storage-layout |
| P17 | Files are the record and a database is how things are found: every command and output can be found through a database (decision 46's catalogue), and any database can be thrown away and rebuilt from the files. Whether small outputs' bytes live in the database instead is open. | exploring | 0 | 2026-11-27 | #p17-open |
| P18 | A recording or a command can be marked keep or remove, at a level, by a person or an agent in the same way, and unmarked without loss; an agent's mark, and anyone's who could not delete the thing, is a suggestion. Deleting stays immediate and exact. Clean-up of what is marked is lazy unless the store is against a limit, planned, then carried out in bounded pieces that capture never waits on, and never at start. Either way a note of what was removed, by whom, when and why stands where the data was. Whether a mark is a tag (decision 47) or an assertion in the assertion log, and whether a mark hides at once what is cleaned up later, are open. | leaning | 2 | 2026-11-27 | #p22-second-pass |
| P19 | A command can be removed from inside a recording: its frames are replaced by one of the same length saying so, so nothing after it moves, and a list of removed ranges keeps derivation and the text log from bringing it back. Sealed segments only. Amends the non-goal "no edits inside a committed segment" and decision 35. Arbitrary spans of time are not built. | leaning | 2 | 2026-11-27 | #p22-second-pass |
| P20 | A store can be read where it was not written. Now: a generated machine id, and the host's and the user's names, in the frame that opens a run or a terminal and in each removal's record. Later: what is imported lies under its origin with a ledger of its own, apart from what is being captured, so unpacking into a running store adds files and rewrites none; an archive is the store's own files and its ledger's slice. | leaning | 1 | 2026-11-27 | #p22-second-pass |
| P21 | Removal has levels, each taking what the one before took, named on the mark: `output` (the default: what was printed, its text and its search entries; the command line stays), `input` (what was typed for it), `context` (environment, working directory, launcher; a level of its own), `command` (command line, arguments, program path), `all` (everything but the note). Below them all, what retention already does: replay gone, text kept. A ladder, not separate choices. | leaning | 0 | 2026-11-27 | #p21-levels |
| P55 | An archive is a tar of the store's own files for a selection (recordings, cut by period, owner or kind), their `text/` records, and the slice of the removals ledger (P12) that names them, with a manifest first: format, origin machine id and host name (P20), the origin's uid to user-name map, the selection, and each file's size and checksum. No index: it is rebuilt (P17). Packing reads only sealed files and writes nothing in the store. | exploring | 0 | 2026-11-27 | #p40-archive |
| P56 | Unpacking makes a store of its own and never enters the capturing one: a new directory named by origin machine and archive id, staged under a temporary name and renamed into place whole, so it adds files, rewrites none, and a second unpack of one archive is refused, not merged. The capturing daemon never reads it; an imported store's uids grant nothing to local users until root maps them. | exploring | 0 | 2026-11-27 | #p41-unpack |
| P57 | Restoring to view is P56's unpack, one first pass of the existing indexer over the new store before its rename, then P58's daemon: no restore into the capturing store, no new index format, and the viewer still writes nothing. A rebuild from `text/` alone is refused: what root's rules hide is marked in the raw segments' frames, so it would make hidden text searchable. | leaning | 1 | 2026-11-27 | #p42-restore-to-view |
| P58 | `ttxd --view` serves a store for reading only: no kernel programs, retention, indexer, spool mirror, unclean-stop repair or settings; grants and keys in memory; `TTX_SOCKET` required and never the capturing daemon's path; root only. It reads the index the store has. Built. | leaning | 1 | 2026-11-27 | #p43-view |

## P1 eye test

Today, and the three shapes weighed (2026-11-25):

```
# today
TTX_TOKEN=<secret> ttx send --line deploy-staging cargo test -p ttx-log
TTX_TOKEN=<secret> ttx send --line deploy-staging -- ls -la
TTX_TOKEN=<secret> ttx send --raw  deploy-staging '\x03'
sudo ttx send pts7 'ls\r'

# A: a line unless told otherwise (chosen)
ttx send deploy-staging cargo test -p ttx-log
ttx send deploy-staging -- ls -la
ttx send --raw deploy-staging '\x03'
sudo ttx send --keys pts7 'ls\r'

# B: inferred from the target
ttx send deploy-staging cargo test      # a session name: a line
sudo ttx send pts7 'ls\r'               # ptsN: root's keys, as today

# C: send left alone, a new verb
ttx run deploy-staging cargo test -p ttx-log
```

A reads best: the common case is the short one, and nothing is inferred from
what a word looks like. B breaks nothing but makes one command mean two
things, and a terminal id and a session id are both UUIDs. C adds a verb
beside `send` and `exec --session`, which already overlap. `--` after the
session is accepted today and stays.

Challenged once: A changes what root's bare `sudo ttx send pts7 …` means, so
scripts and smoke recipes that type keys as root must add `--keys`. Not
answered directly; see P6.

## P2 eye test

```
ttx key create me --group work --bits x --expires 90d --out ~/.config/ttx/me.key   # once, typed by hand
ttx shell --group work --name build                                               # a shell to be reachable
ttx send build -- cargo test                                                      # no environment variables
```

```toml
# ~/.config/ttx/config.toml
[send]
key_file = "~/.config/ttx/me.key"
session  = "build"        # `ttx send -- cargo test` goes here
```

The friction it removes is the token: issued by hand, pasted, exported, gone
within the hour. The service key is the long-lived mechanism ttx already has.
The CLI reads no config file today, so this is a new one.

## P3 eye test

```
ttx send build -- cargo test          # typed at a ttx shell prompt: passes
alias tb='ttx send build --'; tb ls   # an alias or shell function: passes
./deploy.sh                           # a script that calls ttx send: refused
make release                          # refused
:!ttx send build -- ls                # from an editor: refused
```

"Typed by hand" is the strict attestation ttx has (`typed_command` in
`crates/ttx-proxy/src/control.rs`, asked for by the daemon as
`ATTEST_STRICT`): the caller is at a `ttx shell`, the `ttx` process was started
directly by that shell as the foreground job, and it started after the last
return typed at the keyboard. A send from a terminal that is not a
`ttx shell` is refused, as nothing there vouches for the keyboard.

Revision 1: the first statement had the CLI apply the rule when it read the
config file. Writing it down showed that is not enough. An agent running as
the same user can read the key file and present it itself as `TTX_KEY_FILE`,
which is the environment path of P4. The rule therefore belongs to the key:
it is created typed-only, and the daemon refuses to exchange it without the
attestation, whoever presents it and however. That is a new property of a
stored key, so it changes the key's data model and the create request.

What it is and is not a guard against (2026-11-25, asked by the user). It
is enforced where it should be, in the daemon, from facts a caller cannot
forge: the caller's pid and uid from the socket, its parent and process
group from the kernel, and the proxy's own record of when a return was typed.
It stops an agent that uses what is lying around: reading the key file,
calling `ttx send` from a tool or a script. It does not stop a process of the
same user that sets out to look typed:

- one that drives the terminal the user types in, as `tmux send-keys`, a
  terminal's remote control or a synthetic-input tool does: to the proxy that
  is the keyboard;
- one that edits the user's shell startup files or aliases, so that the
  user's own next return runs its `ttx send` as the shell's foreground child,
  or so that `ttx` is not the program the user thinks it is.

The kernel's own injection (TIOCSTI) and tracing the user's shell are closed
on this host (`dev.tty.legacy_tiocsti = 0`, `kernel.yama.ptrace_scope = 1`).
So the rule raises what it takes from reading a file to tampering with the
user's interactive environment, which leaves traces. It is not a boundary:
between processes of one user there is none, and the boundary against an
agent that is trying is another uid or a sandbox (P5).

It cannot be loosened to "anything I launched": a script and an agent the
user starts are both a foreground job with children, and look the same from
the terminal. Telling them apart is what a separate uid does (P5).

## P4 eye test

```
ttx send build -- cargo test                 # the user, typing: the typed-only key from the config file
TTX_TOKEN=<secret> ./deploy.sh               # a script: sends with the token it was handed
```

Stated by the user in their own words ("if a script is sending it should
have a token value present") after P3's limits were laid out, and it agrees
with the choice of P3 from a second angle. It is how `ttx send` works today,
so nothing new is built for it but the order of precedence.

A token is inherited by whatever is started from the shell that holds it:
exported, it reaches an agent started there later. Given on the one command
line, as above, it stays with that script.

## P5 eye test

```
sudo useradd --system --create-home agent-claude
sudo -u agent-claude -i claude
ttx key create claude --session agent-work --bits rx --holder-uid "$(id -u agent-claude)" --out /home/agent-claude/claude.key
```

Offered first as the way to keep agents from the user's key; set aside for
P3 when the typed-by-hand rule was put beside it (revision 1). ttx already
binds a key to its holder's uid and checks the caller's uid at exchange
(`crates/ttxd/src/keys.rs`, "the key is for uid N's use"). ttx cannot make an
agent run under another uid, and an agent that does cannot read the user's
checkout without a shared group, ACLs, or a container that maps it to
another host uid.

## P6 open

Not decided. Refusing with the new spelling in the message is the smaller
change; keeping `ptsN` working is kinder to scripts and reintroduces the
inference P1 chose against.

## P7 open

Revision 1 (2026-11-25): the key file is to sit in its own directory, apart
from the config; see P8.

Not decided. A key may be scoped to a group and follow the sessions that
join it, so a default of `@work` is possible where a single name is not
stable; what a line sent to a group of several sessions should do is then a
question of its own.

## P8 threat

Stated by the user (2026-11-25): "overeager for the most part, as a true
defense mechanism we will likely be placing agents in more restricted
containers that have shared mounts but this should make it easy to protect a
key." Their preferred way to launch an agent is one where it has either its
own config file, with its permissions set there, or a specific short-lived
token.

Keeping one file out of a container that is given a tree by bind mount:

```
# keep it where no shared tree reaches, and share only what the agent works on
podman run -v ~/work/proj:/work ...

# or mask it: a later mount over the path hides what is under it
podman run -v "$HOME:$HOME" -v /dev/null:"$HOME/.config/ttx/keys/me.key":ro ...
podman run -v "$HOME:$HOME" --tmpfs "$HOME/.config/ttx/keys" ...
bwrap --bind "$HOME" "$HOME" --tmpfs "$HOME/.config/ttx/keys" ...

# and give the agent its own config at the path ttx reads
podman run ... -v ~/.config/ttx/agents/claude.toml:"$HOME/.config/ttx/config.toml":ro
```

A mask is by path: a copy or a hard link of the key elsewhere in the shared
tree is still seen. Hence P7's revision: the key lives in a directory of its
own that holds nothing else, so the whole directory is masked or simply never
shared, and the config, which is safe to replace per container, is a
separate file.

A container that keeps the user's uid looks like the user to the daemon, so
a key bound to a uid (P5) tells nothing apart there: what the agent can do
is what its config or token allows.

## P10 recipes

Stated by the user (2026-11-25): "its also not ttx's job to manage how agents
are started ... we should provide good documentation but not make this a
feature that is integrated into ttx or ttxd. it should be more of a
convention." Several recipes are wanted, for different ways of launching:
podman, docker, bubblewrap and systemd to start with. They are written with
the config file and key directory of P2 and P7, so they wait for those; the
commands under P8 are their first draft.

## P9 open

The user may revisit the distinction between a key and a token. Not
discussed further.

## Before building

- Not started. It waits for the work in progress on `main` in the CLI and
  key files (`crates/ttx/src/cli.rs`, `client.rs`, `key.rs`, `crates/ttxd/src/keys.rs`).
- P3 adds a property to a stored key and P2 a config file to the CLI: both
  are new structure, to go past the skeptic before any code.

## P11 eye test

Measured 2026-11-27 on the development host: 951,422 output files under
`runs/`, of which 609,748 (64%) are 24 bytes, one closing record and no
data, and 94% are at most 256 bytes. The closing record is not nothing: with
it a reader knows the destination was followed to its end and wrote 0 bytes
(`Found::Piped`); without it, `Found::None`, "not followed, or not yet
written", the command's byte count is unknown and an export is refused.

A, the ends of empty destinations in one file per run:

```rust
// crates/ttxd/src/piped.rs, in finish()
if dest.out.is_none() && records.iter().all(|r| r.data.is_empty()) {
    // One line in the run's `ends`, not a file of its own.
    return self.note(piped::ended(dir, cid, slot, ts_unix_ns, kind));
}

// crates/ttx-log/src/piped.rs
pub fn find(run: &Path, cid: u64, slot: u8) -> Found {
    let file = path(run, cid, slot);
    match read(&file) {
        Ok(piped) => Found::Piped(piped),
        Err(_) if expired_marker(&file).exists() => Found::Expired,
        Err(_) => match ended(run, cid, slot) {
            Some(end) => Found::Piped(Piped::empty(end)),
            None => Found::None,
        },
    }
}
```

B, the fact is dropped:

```rust
// crates/ttxd/src/piped.rs, in finish()
if dest.out.is_none() && records.iter().all(|r| r.data.is_empty()) {
    return;
}

// crates/ttx-log/src/piped.rs: find() unchanged. A destination that wrote
// nothing reads as Found::None: bytes unknown, "nothing it wrote is kept".
```

A keeps what readers are told and adds a file with its own reader; B is two
lines and makes "wrote nothing" and "was not followed" the same answer. The
run's segment cannot hold the fact: outputs end up to 24 hours after a run
is sealed.

The user, 2026-11-27: wants to see that a command wrote nothing, and wants
no output file for one that did. That is A.

## P12 to P16, storage layout

Measured 2026-11-27 (read-only walks of the store): about 95,000 recording
directories, 71,352 of them tombstones; 25,466 live recordings in 1,005 MiB
with a median of 1,017 bytes; 8,000 to 12,500 new recordings a day.

- P12, P13: the skeptic's read of a draft that removed directories found
  that the indexer forgets a recording only on visiting its tombstone, that
  a store hit whose directory is missing is shown, and that writers
  (`Rotating`, `owned`) make a removed directory again; each guard is a
  tombstone in the directory. A ledger first, then the directories.
  `owned/` ids are named by the user and a spool can bring one back; a
  raw-expired directory holds `unsearchable`, `launcher`, the expiry
  markers and the close time.
- P14 (revised once): first proposed as an authoritative catalogue. Start,
  close, state and size are all read from the directories, so it would be a
  second record that can drift, and decision 46 already names the catalogue.
- P15: `closed` does not mean a run's outputs are finished, and eviction of
  kept output is per file today.
- P16 (revised once): first recommended. It does not remove the walks that
  cost (retention each minute, the indexer's sweep), which touch every
  recording wherever it lies.

Not measured: what retention and the indexer cost in steady state; the true
allocation of the output files (reported 4.1 GiB against 485 MiB apparent,
on btrfs, which may inline them).

## P17 open

The user, 2026-11-27: asks whether commands should live in a database in
the long run, is willing to adapt the design and to use other databases,
and does not mind files so long as they are fast. Proposed in answer: small
outputs and "wrote nothing" as records in one log per run (replacing P11's
file of ends), large outputs as files, the database holding where each is.
Not yet agreed.

## P18, P19 removal

The user, 2026-11-27: wants lookups and freshness both efficient; not "tons
of files for things that are not required"; to find sessions that can be
marked for deletion; metadata recorded and tracked "even for those that we
decide to abandon"; sections that can be marked for deletion; and a note
that "data was removed or purposefully forgotten" whenever data is removed.

- P14 reverses again on this: metadata that must outlive the bytes cannot be
  read back from the directories, so it needs a record of its own. The
  record is the ledger, a file, so P17 holds.
- With a recording's notes in the ledger, a directory holding nothing but
  notes (deleted, or raw expired) need not stay: the condition the skeptic
  set on P13.
- Section removal rewrites a file. Decision 13 and the storage model allow
  only whole segments, and a segment is 64 MiB against a median recording of
  1 KiB, so a segment is no use as the unit.
- New structure (the ledger, the catalogue brought forward, removal inside a
  segment): to go past the skeptic before any code.

## P20 notes

The user's notes of 2026-11-27, sixteen in all, read against the storage
question. Taken into P11 to P20:

- A filter that finds sessions and commands with no output: the count of
  bytes is metadata, and "wrote nothing" stays told apart from "not
  followed" and "removed" (P11, P14).
- A view for keep or remove; marking sessions and commands; an agent's
  ordered suggestions; the user marking as an agent does: one mark, a tag,
  with keep, remove and suggested, and an author (P18).
- What metadata is worth keeping after a time, and reducing a recording to
  minimal metadata: the levels of what is held (P14).
- Lazy clean-up unless against a limit; deliberate clean-up, planned and
  done in pieces: clean-up apart from deletion (P18). The empty output files
  already on disk are left to it, not converted at a start.
- An archive easy to pack and unpack that never conflicts with a running
  system; restoring to view; a daemon running but not capturing, over
  another period's or machine's data: origin in every record, imports apart
  (P20). These also weigh for P17 (files are the record) and reopen P16:
  an archive and a pack are both cut by period.

Left for other threads: filtering on content (the search index); the review
view itself and the agent's workflow (dashboard and API); commands to
re-compact and levels of review (storage steps 5 to 7); the archive tool,
the view-only restore and the daemon's not-capturing mode as features;
shell history in the manner of atuin; eBPF efficiency; frontend efficiency.

## P21 levels

The user, 2026-11-27: "There should be different levels of marked for
deletion." "By default deletion should really only mean output content.
Higher level deletion levels should include removing the command line or
environment variables and things like that."

Read from `proto/frames.proto`: keyboard bytes are never stored, only input
typed for someone (an agent's submitted line, keys the daemon typed);
arguments and working directory are in `Args` and `Exec` frames, which also
lie in the host's process stream, shared 64 MiB segments, so the level that
takes a command line has to reach there. Where a starting environment is
kept was not traced.

The user, 2026-11-27, asked whether environment and working directory go
with the command line: "own level".

The user, 2026-11-27, asked whether a command line would ever go while its
directory and environment stay: "no I don't believe so". A ladder.

## P22 second pass

The skeptic's read of P11 to P21 against the code, 2026-11-27 (nothing run):

- P11 back to the eye test's A. A size threshold cannot be decided as bytes
  arrive (the head is written as it comes), and a shared log breaks the
  read-back's truncation, a rule's later dropping of one output, and
  eviction by file.
- P21 was wrong about the host's stream: arguments go to the run, and the
  host's exec frames carry none, only the program's short name. No level
  needs the host's segments rewritten. `context` holds little per command:
  the environment is one marker per terminal recording, runs keep none, and
  a working directory shares its frame with the arguments.
- P19: command ids and assertions are a segment and an offset, so cutting
  bytes out would renumber what follows; a frozen text record cannot be
  rewritten today, and once raw has expired it is the only copy of a command
  line, so `command` and above wait for a rewrite of the text log. Copies a
  removal must also reach: the spool in the user's home, the observed twin
  of a managed shell, a run's `launcher`.
- P12: three things with three lifetimes were one file. Removals only.
- P18: a tag may be set by anyone who can read and never restricts access;
  a remove mark that acts would be more than a tag.
- P20: no machine identity is in any record today, and an import under a
  shared uid number would be readable by the local user of that number.

Build order, each shippable alone and before the catalogue: (1) P11; (2)
P20's fields; (3) the ledger, guards reading tombstone or ledger; (4) no
kept tombstone directories under `terminals/` and `runs/`, the 71,352 swept
in pieces; (5) marks, listed, not acted on; (6) `output` for a run's
command; (7) `output` inside a terminal recording, after storage step 1;
(8) `input`, `command`, `all`. After the catalogue: lookups by it, packing,
archives and imports.

Not settled: whether a keep mark outranks the caps.

Steps 1 to 6 are built (2026-11-28, `410ba06` on `main`; the live daemon
runs `eb5a9d2`, which lacks only the marks' move into their recordings).

Settled while building:

- P18: a mark is a tag (decision 47), and a remove mark hides nothing. A
  mark does not outlive its recording: a recording's marks are a file in
  its own directory, written under the lock deletions take, and the daemon
  holds no table of them. One recording holds at most 4,096.
- What clean-up may cost: a retention tick removes at most 2,000 deleted
  directories or spends 50 ms, whichever comes first, and always removes
  one. On the live store that was about 360 directories a minute, with the
  daemon's CPU unchanged.
- A ledger's last record that is full length and fails its checksum is cut
  as a torn tail. Stopping the daemon for it waits for a repair command.

Measured on the live store, 95 minutes after the deploy: of 10,998 output
files written since, none was an end alone (64% were before); 34,424 of
68,954 tombstone directories were gone; start to capturing took 2.2 s
against 6.9 s (the earlier after a reboot); one listing of the store's
commands took 1.4 s. Not counted: that `runs/` tombstones drain after
`terminals/`.

Owed, none built:

- An output removal cut short by a crash is finished by the sweep, inside
  its budget, and asking again is not refused for one already begun
  (decided 2026-11-28; skeptic before code). Today its files stay on disk,
  unserved, until someone asks again, and asking again is refused once
  anything else of the run has expired.
- A deleted run's derived text is removed only by the first delete; after
  a crash it waits for the indexer.
- The mark that says an index scrub is owed is written without a sync, so
  a power cut can lose the one scrub a removal asks for.
- Marking takes the deleter's lock with no bound per user: many callers at
  once could keep it busy (suspected, not measured).
- A command's mark names it by its derived id, which a re-derivation can
  move. The step that first acts on marks names it as the ledger does, by
  command number and where it starts.
- Labels are still a table in the daemon, forgotten after a deletion by a
  detached task: the race marks had.
- No test covers: the mark handlers end to end (the lock, a mark refused
  after a deletion, another user's recording), the search filter for
  removed output (`removed_output`), the indexer's watch on a ledger, a
  marked directory that is tombstoned.
- The fixes to the last review's two findings on marks (an expired
  recording, a move that failed) were not reviewed again.
- The daemon logs nothing when the sweep succeeds (see the open risks in
  `IMPLEMENTATION.md`).

## Review workflow (P30 onward)

What sits on top of the marks of P18 (the storage thread's step 5): the page
where recordings and commands are reviewed, the keys, and what an agent may
do. The mock is
[`docs/mocks/review-workflow.html`](mocks/review-workflow.html).

Step 5 merged on 2026-11-27 (`SetMark`, `ListMarks`, `ttx
store mark`, `crates/ttxd/src/marks.rs`), as P18 and P21 then stood: one mark
per recording or command, `keep` or `remove`, at a ladder level without
`context`, with a uid and a time and no reason; only the owner by hand, or
root, may set one, and a key or token none. P30 onward is therefore a change
to merged code, read 2026-11-28. Since then (`952ac24`) a recording's marks
are a file in its own directory, written under the lock deletions take, and
the daemon holds no table: P48 and P52 were written against the one table
and were read again against that.

These amend recorded positions, and the storage thread has to take them
before it fixes a mark's shape: P21 (a set of parts, not a ladder: P31), P18
(no keep mark, and an agent never decides: P30, P32), DISCOVERY decision 47
(a pin outranks the caps: P34).

| id | position | confidence | revisions | last challenged | evidence |
|----|----------|------------|-----------|-----------------|----------|
| P30 | Three things can be said of a recording or a command, each with an author, a time and a reason: remove (naming parts, P31), pin (P34), and no change (P36). There is no keep mark: what is not marked is kept as long as its kind's rule says. | firm | 2 | 2026-11-27 | #p30-to-p36-what-a-mark-is |
| P31 | A removal names a set of parts, in any combination: `output`, `input` (what was fed to the command through ttx; the keyboard is never recorded), `context`, `command`, `all`. `command` takes `input` and `context` with it, and `all` is everything but the note. Amends P21's ladder. | leaning | 1 | 2026-11-27 | #p30-to-p36-what-a-mark-is |
| P32 | Each of them is a suggestion or a decision. A person chooses which each time. An agent only ever suggests, and no API lets a token, a key or root decide: a decision is accepted only from the owner typing at their own `ttx shell`, or from a dashboard sign-in. Root's calls suggest; root keeps `DeleteRecording` and `PruneRecordings` as they are. Amends P18's "unless it could delete the thing". | firm | 1 | 2026-11-27 | #p32-p33-who-decides |
| P33 | A decision made in the dashboard is the signed-in person's: it carries their uid, the daemon applies the owner test to that uid and not to root, and someone who does not own the recording can only suggest. The approver, optional and record-only today, becomes required for a decision. | leaning | 0 | 2026-11-27 | #p32-p33-who-decides |
| P34 | A pin keeps a thing for good: no expiry, and no storage cap or clean-up touches it. What is pinned is counted in a storage category of its own, with no cap and no age. Parts of it can still be removed, short of `all`. Pinning a command pins its session for as long as the command's pin stands. Amends decision 47, where the caps win under disk pressure. | firm | 2 | 2026-11-27 | #p34-p35-pins |
| P35 | A pin covers the whole recording, what it writes later included. Each user has a ceiling on pinned bytes, set by root: nothing pinned is ever evicted, and past the ceiling a new pin is refused, with a warning as it nears. | leaning | 0 | 2026-11-27 | #p34-p35-pins |
| P36 | That nothing needs to change is a decision too, with a reason like the others. Agents can read it. It holds against the same suggestion from the same author, which is refused; a different suggestion, or another author's, puts the row back to be reviewed with the earlier decision beside it. Growth alone does not reopen it. | leaning | 1 | 2026-11-27 | #p30-to-p36-what-a-mark-is |
| P37 | "To review" holds what someone has suggested something for and what a rule flags (larger than a size, about to be evicted); the rest is never queued and stays markable under all sessions. "Decided" holds what has a decision, whichever way. A row stays on screen after it is decided, until the tab is changed. The rules are not defined. | leaning | 1 | 2026-11-27 | #p37-scale |
| P38 | A decided removal hides its parts at once, in search, listings, export and replay, for everyone but root, shown as removal pending; the bytes go at clean-up, which never acts on a decision younger than a window (a day unless root sets it), storage pressure or not. Undo works until then. Settles P18's open question of hiding at once. | leaning | 0 | 2026-11-27 | #p38-p39-what-is-removed |
| P39 | A mark on a command records the recording and the exact byte range the command had when the mark was made, and its id for display. Clean-up cuts that range and nothing else. Where the command has been re-derived since, the page says so. | leaning | 0 | 2026-11-27 | #p38-p39-what-is-removed |
| P40 | A decided removal or pin needs a reason, and so does every suggestion from an agent; no change and a person's own suggestion may go without. Deciding as someone suggested records "as suggested by" them and does not copy their words as the person's. A reason is one line of plain text with a length limit. | leaning | 1 | 2026-11-27 | #p40-to-p43-agents |
| P41 | Where an agent suggests removing its own activity (input it submitted, commands it ran), the row says so and is decided one row at a time: never in decide-all, a count or a selection. | leaning | 0 | 2026-11-27 | #p40-to-p43-agents |
| P42 | To suggest, a key may be given a scope of its own: it lists all of its user's recordings and commands with sizes, ages, kinds and exit codes, without output or command lines, and may suggest on any of them. A suggestion that depends on content comes only from where the key also reads. A new permission: past the skeptic before any code. Read there (P52): not a bit but a way in of its own, and the listing it is given leaves out labels, launchers, terminals and working directories, and other authors' reasons. | leaning | 1 | 2026-11-28 | #p40-to-p43-agents |
| P43 | A suggester submits a list: a name, an author, a note and its suggestions in order. The page shows one list in its own order, or everything in an order the person picks, and always says who or what made the order. A row shows every suggestion on it, one line for each author. | leaning | 1 | 2026-11-27 | #p40-to-p43-agents |
| P44 | The page is worked from the keyboard, with a button for each key. `j` `k` move. `d` then `o` `i` `x` `c` `a` suggests removing that part (`dd` is output); `p` suggests a pin; `n` decides no change. The same with Shift held decides that one mark, read from the Shift key and not from the letter's case. Enter decides whatever the row shows. `v` selects rows and a count takes that many; `.` repeats; `A` decides all, by kind, after showing what that is, and is undone in one step. `u` undoes, `i` writes the reason, `o` and `c` open and close a session's commands or a command's output. A session opens onto its commands, which are rows of the same kind. The instructions sit behind `?`. | leaning | 5 | 2026-11-27 | #p44-keys |
| P45 | Not designed: how P42's scope is spelled on a key (a bit of its own, and a key over all of a user's recordings), and the stored form of marks and lists. The rest of what stood here is P46 to P51. | exploring | 1 | 2026-11-28 | #p45-open |
| P46 | One command marks, for a person and an agent alike: `ttx store mark <recording> remove\|pin\|same\|clear`, with `--part` (a set of `output`, `input`, `context`, `command`) or `--all`, `--command ID`, `--reason TEXT`. Without `--decide` it is a suggestion, whoever runs it. `--decide` makes it a decision, and `--decide --as AUTHOR` decides what that author suggested. A `--decide` from a caller that may not decide (P32) is an error, never a suggestion in its place. `clear` takes the caller's own mark away and nobody else's. | leaning | 0 | 2026-11-28 | #p46-to-p51-cli-and-api |
| P47 | One RPC, as merged: `SetMark` takes the parts, the reason, whether it is to decide, the author being accepted, and a list; a `Mark` says its author (a uid and the key or token's id; its name is for show), whether it is a suggestion or a decision, its reason, and whose suggestion a decision took. A recording or command holds one decision and one suggestion for each author. `ListMarks` narrows to what waits, what is decided, or one list. The verb `keep` and the ladder `level` of step 5 go; a `keep` on disk is read as its setter's suggestion to pin. Parts are a type of the marks' own, not the removals ledger's `Level`. | leaning | 1 | 2026-11-28 | #p46-to-p51-cli-and-api |
| P48 | A list is sent whole, from a file named by a flag and not from a pipe: `ttx store review put NAME --note TEXT --file ROWS`, a line of JSON for each row in the order to show them. It is taken whole or refused with the first bad row named; the same name from the same author replaces it, and what was decided stays decided. `--list NAME` on a single mark adds that row at the end of the caller's list. `ttx store review` lists them, `show NAME` gives one in order, `drop NAME` takes it and its undecided suggestions away. A list is suggestions, also when a person sends it. Ceilings on rows and on lists for each author. | leaning | 0 | 2026-11-28 | #p46-to-p51-cli-and-api |
| P49 | Deleting a pinned recording is refused, with the pin's reason shown, unless `--pinned` is given: the same for its owner and for root. `ttx store prune` passes pinned recordings by and says how many. The pin is asked after where a recording is buried and where retention evicts, not in the two calls alone (P52). | leaning | 1 | 2026-11-28 | #p46-to-p51-cli-and-api |
| P50 | A rule is an author. `ttxd` flags nothing itself: a script on a timer, an agent, and later decision 47's rules each hold a key and send a list. To review is then what has a suggestion not yet decided. Settles the rules of P37. | leaning | 0 | 2026-11-28 | #p46-to-p51-cli-and-api |
| P51 | `ttx store marks`, `ttx store review` and `ttx store review show` join decision 45's contract as `ttx.store.marks/1`, `ttx.store.review/1` and `ttx.store.review.show/1`; a row there and a line of P48's file are the same object. | leaning | 0 | 2026-11-28 | #p46-to-p51-cli-and-api |
| P52 | Decisions and pins apart from suggestions, each where the recording is. A recording's decisions and pins stay in its own marks file, which gains a format number, is written only for a person's decision, and is never written over a line that could not be read. Suggestions are a second file beside it that can be thrown away, with a ceiling for each author, so an agent cannot use up the 4,096 a recording holds. A list (its name, note and order) is a file for each author. An author is an id, never a name: a name is free again once its key is revoked. Both go with the recording, as marks do. | leaning | 1 | 2026-11-28 | #p52-second-read |
| P53 | Built first: pins, and review of whole recordings and of a run's command output, which have something to carry them out. Removal of the other parts and inside a terminal recording is marked and listed, and waits for storage steps 7 and 8. | leaning | 0 | 2026-11-28 | #p52-second-read |
| P54 | A decision from the dashboard is taken on root's word and recorded so: "via dashboard, sign-in NAME, as root reported", against "typed by hand". P32 holds for keys and tokens; it does not hold against something given root, which can delete as it is. Amends P32 and P33. | leaning | 0 | 2026-11-28 | #p52-second-read |

## P30 to P36, what a mark is

Reached by the user working through the mock, 2026-11-27:

- P31: "the remove items should be indepedently selectable I think?" The
  ladder would have taken the output with a token in a command line that
  printed nothing, and with a password an agent sent to `psql`. `command`
  still takes `input` and `context`: the user had told the storage thread a
  command line never goes while its directory and environment stay, and a
  line an agent submits at a prompt is stored as input and is also the
  command line (read from P21's notes and `proto/frames.proto`, not traced).
- P30, keep: first a keep button, then "perhaps we don't even need a keep
  decision because that is the default", then an extension by a month, a
  year or for good, then: "there is only one reason I would ever want to
  flag something like this and its to state I want it forever and it should
  be immune to disk caps and other items. It should be a whole separate
  category of information about storage requirements". The word pin is from
  the pinned sessions of DISCOVERY's backlog (2026-11-25).
- P36: "Decided can mean that we decide nothing needs to change about the
  current storage decisions for a specific session or command."
- A reason on every mark: "There should be a reason associated with the
  reason it has been marked as such."

## P32, P33 who decides

The user, 2026-11-27: "Agents shouldn't have the ability to delete only
suggest. So they should never have the ability by api to decide on a
deletion."

Read in the code: a destructive call from a caller that is not root must be
typed by hand, and root's skips both that and the owner test
(`crates/ttxd/src/server.rs`, in the handler of `DeleteRecording`: `if uid
!= 0 { typed_by_hand(..) }`, `let owner = (uid != 0).then_some(uid)`). The
dashboard calls as root, so without P33 a row that is not the person's to
decide could not be refused there, and an agent given sudo could decide.
Hence a decision needs a person, root included.

## P34, P35 pins

The user, 2026-11-27: "extension should outrank storage caps"; "I should
still be able to delete specific information off the record but the normal
expiration (if it had one) should no longer apply"; "if we pin a command
inside a session. We automatically pin the session itself as well ( but we
can delete context about the session if we truly desire)".

The skeptic's read of the code (2026-11-27, nothing run): retention sees
segment files and their times, so only a whole recording can be exempt;
the one place an exemption fits is the list of recordings retention covers
(`recordings()` in `crates/ttxd/src/retention.rs`), and the eviction of
text, of kept output, the per-user cap on runs and the observed twin of a
managed shell each go round it. A pinned session still running grows
outside every cap, and a full disk stops capture for every user (decision
9): hence the ceiling of P35.

## P37 scale

The storage thread measured 8,000 to 12,500 new recordings a day with a
median near 1 KiB (its P12 to P16 notes). Every session waiting to be
decided is then thousands of rows a day, and deciding them in bulk becomes
a reflex, which is what P41 is there to keep an agent from using.

## P38, P39 what is removed

- The mock's examples are secrets. Until clean-up a decided removal would
  leave them in search, export and replay, and in the observed twin, which
  only a whole deletion reaches.
- A command's id is its terminal and where it starts
  (`crates/ttx-model/src/lib.rs`), so it survives a rebuild and the freezing
  of an expired range, and is lost when a command is merged, split, rejected
  or derived again under a new rule version (the skeptic's read, not
  re-checked). A mark that followed the id could come to cover bytes nobody
  looked at.
- Still the storage thread's to answer: derivation runs in a sandboxed
  child, so the range a mark carries is one root cuts without being able to
  check it.

## P40 to P43 agents

- Asked whether an agent may suggest removing its own input, since decision
  17 keeps an agent from erasing its own tracks: the user's answer is P32,
  and then P41 for deciding in bulk.
- A reason reaches a tombstone's note, which is read back by the start of a
  line (`proxy_noted` in `crates/ttxd/src/delete.rs`): one line of plain
  text, so that a reason cannot add a line of its own.
- P42: a read grant reaches one owned recording today, and reading the
  whole store needs a command typed by hand, or root (`docs/api.md`), so the
  agent the mock shows, suggesting across observed terminals and runs,
  cannot exist yet.
- P43: "I don't want it to be specific agent's order or not. I do like the
  idea of understanding who/what made the list order."

## P44 keys

The user, 2026-11-27, over six passes of the mock: `j` and `k` to move and
"vim motion style things for marking"; "i like d and D for suggesting
Delete and deciding Delete"; the count; `i` for the reason; `o` and `c` for
opening and closing; `u` for undo; "n is a good key for no change"; "a
visual highlight mode where we can do actions across blocks of cells"; "we
should be able to jump into sessions and also have this be the case"; and
not every key's instructions on the page. Dropped on the way: `y` for keep,
`e` for extending, `gg`, `G`, `K`.

The button says remove where the key is `d`: delete already names the
immediate, exact one (P18).

Two rules are the assistant's and were not challenged: a lower-case key on
a decision makes it a suggestion again, and a key only adds a part where a
click switches it.

## P45 open

The mock is behind these positions. It still queues every session, copies
a suggester's reason on Enter, lets a reason be left out, shows one list
and one suggestion a row, has no ceiling on pins, no window before
clean-up, and nothing marked as an agent's own activity.

The skeptic's alternative, not taken up: suggestions as tags of decision
47, acted on with the delete and prune there already are. It needs no
clean-up acting later and no new authority, and is the stronger for whole
sessions; this page earns its place for removal inside one.

Before building: P42 and the stored shape of a suggestion, a decision and a
list are new structure, to go past the skeptic.

## P46 to P51, CLI and API

Asked of the user one at a time, 2026-11-28, each with the calls written
out:

- P46: a flag, over two verbs (`ttx store suggest`, `ttx store decide`) and
  over deciding by default when typed by hand. It matches the keys: `d`
  suggests, `D` decides.
- P48: "I don't want it to be a pipe into I want it to be a file flag or
  something along those lines. Also we should have both options I think",
  of the whole list in one call and of a row added to a list by a single
  mark. The reason for one call, read in `crates/ttxd/src/marks.rs` and the
  handler of `SetMark`: every mark takes the lock deletions take, writes its
  recording's marks file again and syncs it, so a list of a thousand rows
  sent a row at a time is a thousand of those, and a list half arrived is
  seen meanwhile. The storage thread lists that lock, unbounded for a user,
  among what it owes.
- P49: a flag, over clearing the pin first (root cannot clear an owner's
  pin under P32, so root could not delete at all) and over going straight
  through.
- P50: over tests built into the daemon, and over waiting for decision 47.

P47 and P51 are the assistant's and were not challenged. A row, as
`ttx store marks --json` gives it and as a line of a list's file takes it
(`author`, `standing` and `time` are the daemon's to say and are refused in
a file):

```json
{"recording":"runs/1000/019ab3c4-d5e6-7a00-8000-00000000aa01","command":null,"verb":"remove","parts":["output"],"standing":"suggestion","author":{"uid":1000,"key":"claude-review"},"reason":"build log, 40 MB, nothing failed","list":"nov-cleanup","suggested_by":null,"time":"2026-11-28T09:12:44.000000000Z"}
```

What step 5 built and this changes: the verb `keep`, the ladder `level`,
one mark a target, no reason, and marking by the owner or root alone (`ttx
store mark`, `SetMark`, `Mark`, a recording's marks file of five
tab-separated fields, whose reader drops a line it cannot make sense of).

## P52 second read

The skeptic's read of P30 to P51 against `origin/main`, 2026-11-28 (nothing
run; the first three and the mute path re-read by the assistant):

- A daemon put back to step 5 reads the first fields of a line and drops
  what it cannot parse, then writes the file again on the next mark
  (`crates/ttxd/src/marks.rs`, `line` and `write`): pins and all but one
  mark a target would be lost without a word. Hence a format number. Still
  so with a file in each recording.
- A key's name is free again after it is revoked or expires
  (`crates/ttxd/src/keys.rs`, `create`), a token's holder names its own
  children, and an owner and a holder differ: an author told by uid and name
  can be made up, which would undo P36, P41, P48's replacing and `--as`.
- When read, one table: 50,000 marks in all and 1,024 a recording, none for
  a user, each mark copying and syncing all of it, so that one agent could
  fill it for everyone. No longer so: `952ac24` put a recording's marks in
  its own directory, 4,096 at most, with no ceiling across the store. What
  is left of it: an agent's suggestions could use up one recording's 4,096
  and leave no room for its owner's decision, hence the second file of P52.
- The ledger stops decoding at a level it does not know
  (`crates/ttx-log/src/removals.rs`), so parts cannot be new values of
  `Level`.
- What `--pinned` and a prune that passes pins by would not cover: a mute
  that deletes (`server.rs`, straight to `deleter.delete`), the observed
  twin buried with an unpinned shell, the eviction of text and of kept
  output (which walk the disk themselves), the cap on a user's runs, a
  marker of expiry left by a crash, and `RemoveOutput`. One place asks for
  all deleting: `Deleter::bury` in `crates/ttxd/src/delete.rs`.
- A key reaches the store only through a grant bound to a running proxy, so
  P42 is a new way in. A new bit would need a new keys format, which an
  older daemon loads as no keys; a field that says "may suggest" fails
  closed.
- `--as` has to name the suggestion as it was shown (its parts and time), or
  an agent changes it between the person's look and Enter. Inferred.
- Not enforced: P32's "root never decides". The dashboard's sign-in reaches
  the daemon as text from any root caller (`server.rs`). Asked of the user,
  2026-11-28: trust root and say so in the record (P54), over a dashboard
  that cannot decide and over the daemon checking a passkey.

Read again after `952ac24` and `5d1c4e2` (2026-11-28), by the assistant and
not by the skeptic:

- P52 was two stores beside the data (one file of pins and decisions, a
  file for each author's suggestions). The storage thread settled with the
  user that a mark does not outlive its recording and that the daemon holds
  no table, so P52 now keeps both where the recording is. Not challenged.
- Pins are then found by a look into every recording's directory
  (`marked` in `marks.rs`), which is what retention would do each pass to
  pass them by, and what the pinned figure of P34 would be summed from.
  Whether that is cheap enough at 25,000 recordings is the storage
  thread's to measure.
- P38 against "a remove mark hides nothing" in P22's notes: that line is of
  a mark as step 5 built it, which is a suggestion here. A decision hides at
  once (the user, 2026-11-27). The two sentences need one wording when the
  storage thread takes P38.
- P39 and the storage thread's owed list agree that a mark that is acted on
  names its command by number and where it starts, not by a derived id.
  P39 adds where it ends.
- P34 answers P22's "Not settled: whether a keep mark outranks the caps": a
  pin does.
- The live daemon has taken marks since the deploy, so `keep` marks may be
  on disk: P47's reading of them as suggestions to pin is no longer only
  about a test store.

## P55 archive

The user, 2026-11-27: "An archive format that is easy to pack and unpack.
Unpacking into a running system must never conflict with it." Already in
P20: "an archive is the store's own files and its ledger's slice".

Options, with what separates them:

- A, a tar of the store's files and a manifest. Packing is a walk and a
  copy; unpacking is `tar -x` into an empty directory, and the result is a
  store any reader of this version reads. The cost: the layout of the store
  is the format, so a change to the layout is a change to archives.
- B, a container of its own (one file per recording in the cold format of
  storage step 1, with an index of offsets). Smaller and seekable without
  unpacking, but a second format to keep, and nothing reads it until the
  cold format exists.
- Dropped: a database dump. Files are the record (P17).

Eye test, the manifest each way:

```text
# A: tar, manifest first, store paths beneath
manifest.pb      format 1; origin 7f3c…/hostname "typo"; uids {1000: "me"}
                 selection: ptys, shells; 2026-10-01..2026-11-01
                 files: [(path, size, crc32c)]
removals.pb      the ledger's records for the recordings selected
terminals/<id>/… as in the store
owned/1000/<id>/…
text/…           the frozen text records of those recordings
```

```text
# B: one container
header           format 1; origin; uids; selection
recordings[]     id, kind, owner, then cold-format blocks (frames, output)
removals[]
offsets          recording id -> offset
```

Leaning A, unconfirmed: it is what P20 says, `tar -t` lists it, and a
viewer (P58) reads it as soon as it is unpacked. B waits on step 1 and can
replace the inner files later without changing the manifest.

Not decided: which `text/` files a selection takes (the text log is laid
out by recording, not traced yet); whether shared host segments
(`host/<boot>/`) go in, since they hold every user's process stream and an
archive cut by owner must not carry other users' commands; compression
(zstd over the tar, or the cold format inside).

## P56 unpack

Where an unpacked archive lies decides whether it can conflict:

- A, its own store: `<dir>/<origin machine>/<archive id>/`, outside the
  capturing daemon's root, or under a root-owned `imports/` it never walks.
  Nothing the running system holds is touched, by construction. Reading it
  takes a viewer (P58), not the capturing daemon.
- B, merged into the capturing store under `imports/<origin>/`: one daemon
  serves both, but every walk (retention, the indexer's sweep, deletion's
  guards, listing) must learn to skip or scope it, and an import's uid
  1000 sits beside the local uid 1000.

Leaning A: B is every reader changed, and the uid rule (P20) is enforced
in each of them; A enforces it once, at the viewer's socket. B can come
later by serving several roots from one daemon.

The unpack itself: extract into `<target>.partial-<pid>`, check every
file against the manifest, fsync, rename to `<target>`; `<target>`
existing refuses. Rename is the commit, so a cut unpack leaves only a
`.partial` directory, and no reader ever sees half an archive.

## P57 restore to view

The user, 2026-11-27: "Restoring from captured content only to view it."
With P56 A this is `unpack` then `ttxd --view` on the result. The one gap:
the archive has no index (P55) and the viewer builds none (P58), so a
restored store finds nothing until an index is built. Either the unpack
runs the sandboxed indexer over the new store before its rename, or the
viewer takes `--reindex`. The first keeps the viewer writing nothing; the
second keeps unpack a copy.

Settled 2026-11-27, by measurement. The indexer on an empty index already is
the rebuild of P17: it renders what raw is kept, loads from `text/` what
expired, and honours the marks in the frames. Release build, one core,
under `nice`, as an ordinary user: the whole 12 GiB store (all but its
index, copied to `/var/tmp`) indexed in one first pass of 277 s. Against a
copy of the original index, taken moments before the store: commands
611,135 to 610,445, submissions 41,505 to 41,505, text chunks 53,601 to
53,566, recordings 100,242 to 100,306; the store went on recording between
the two copies, so the differences are as expected and no table came back
short. FTS's internal segment counts differ, as merges do. Not checked:
that each hit is the same, row by row. So no index needs to be built in
another way, and none travels in an archive.

## P58 view

Built 2026-11-27 behind `--view`. What `start` assumed of capture, from
`crates/ttxd/src/main.rs` `start` and `store.rs` `Store::open`: the pin
lock and kernel programs; the UUID rename (rewrites the store); saved
settings and the loader's level; retention's policy and thread (deletes);
`delete::finish_all` (finishes deletions); `Store::open` (creates
`host/<boot>/` and opens runs); the clean-stop file and an unclean stop's
repair (writes); `/proc` census; the owned-spool mirror (copies users'
spools in); `grants.pb` and `keys.pb` in the store; the indexer (writes
`index/` and `text/`); the drain loop and its stop.

The view keeps the root-owned 0700 check, refuses a missing store and one
still in the old id spelling, and serves the sandboxed history queries
through the existing `tracking: None` path of the server, which already
answered "this daemon captures nothing" to everything else.

Revised once, by the skeptic: the first draft ran the indexer and held a
lock on the data directory in both daemons. `text/` is the only copy of a
command line once raw expires, so another version's indexer must not
append to it; and a lock held by a viewer would have stopped the capturing
daemon's restart. No indexer, no lock, nothing in capture changed. Also
from that read: labels are written into the store, so `set_label` is
refused; `TTX_SOCKET` is required, since a viewer bound to the default
path during a restart would be taken for the daemon.

Run as root on 2026-11-27 against a 705 MiB copy of `index/`, `owned/` and
`labels` from `/var/lib/ttx`, in `/var/tmp`. Search found hits, and an
owned recording exported. Label was refused. Without `TTX_SOCKET`, at the
default path, or at a socket already answered, the start was refused. The
socket was root's 0600, and uid 1000 was refused at connect. The copy
gained `index/index.sqlite-shm` and an empty `text/`, nothing else, and the
capturing daemon stayed up. Not run: delete through the view (the CLI
refused the key's spelling first; the server answers "keeps no store").
Found on the way: history queries run without root's capabilities, so a
store under a home directory (0700) failed on every query; the view now
refuses such a place at start.

Open: whether a non-root user may read their own recordings in a view of
this machine's own earlier store (needs P20's machine id to tell it from
another machine's).


## Access workflow (P59 onward)

How a person gives, reviews and takes back what keys and tokens may do, from
the CLI and the dashboard. Talked through on 2026-11-29 after a first try of
the built commands on a fresh store: issuing a token for a session took three
steps, a file for the secret, and a terminal under `ttx shell`. Nothing here is
built. It adds daemon calls and stored state (requests, enrolled security
keys), so it goes past the skeptic before any code.

| id | position | confidence | revisions | last challenged | evidence |
|----|----------|------------|-----------|-----------------|----------|
| P59 | Five stories are first class, each one command or one click and each tested end to end: hand a session to another program for a while; see what every key and token can do; take everything back from one holder; a standing service on a group; a holder asks for one more session. | leaning | 0 | 2026-11-29 | #p59-stories |
| P60 | Handing over to a program with no person at it is asking and approving: `ttx access request SESSION --name NAME --bits BITS --ttl TTL REASON` waits and prints the secret alone on a stdout that is no terminal; `ttx access approve ID` prints the daemon's record of the request, then asks yes or no, on a proof of P71. The request waits in memory on the asker's open connection and is gone when that closes or the daemon restarts. `l`, `r` and `x` only. It is a waiting form of `ttx token issue`, minted by `admin` under the name asked; an issuer's `--may-request` path is as it was. | leaning | 1 | 2026-11-29 | #p60-skeptic |
| P61 | An approval is a person's when one of three things shows it: an enrolled security key was touched for it (P63), it came from a dashboard sign-in holding the permission of P62, or, with no key enrolled, sudo let it through (P71). Typed at a `ttx shell` shows nothing (P71, reversing the first draft). The record says which. A session's name or id is all that names the target. | leaning | 1 | 2026-11-29 | #p71-prompt |
| P62 | The dashboard approves and denies requests, revokes, and shows what each key and token may do. It never makes or shows a secret. Approving is a sign-in permission of its own, beside delete and control, and is recorded as P54 has it, with the sign-in named. | leaning | 0 | 2026-11-29 | #p62-dashboard |
| P63 | A touch in a terminal is a signature by an enrolled OpenSSH security-key key (`ed25519-sk`), asked of the SSH agent, so it works over `ssh -A` with the key plugged in where the person sits. A user enrols several. The terminal prints the request first, and the signature is over that request and no other: its id, holder, sessions, bits and expiry. Enrolled apart from the dashboard's passkeys, which are other credentials on the same device. | leaning | 0 | 2026-11-29 | #p63-touch |
| P64 | One view and one takeback: `ttx access` lists tokens, keys and waiting requests by holder with bits, sessions, expiry and last use, as text and JSON, matching the dashboard's page; `ttx access revoke HOLDER` revokes all of a holder's at once. | leaning | 0 | 2026-11-29 | #p64-view |
| P65 | Order: the rename to issuer, with the proof and the issuer on every token's record (P70), built; sudo's prompt in place of typed at a `ttx shell` for every command that asked it (P71); the touch as a proof; asking and approving; the dashboard as a proof; the view and takeback. | leaning | 3 | 2026-11-29 | #p71-prompt |
| P67 | ttx has no concept of an agent. No command, flag, help text, message, JSON field or RPC says the word or means it: there are people, and holders of keys and tokens, whatever they are. What is `ttx shell --agent` today (a session with no shell that runs exact commands, one at a time) keeps its behaviour and gets a name that says what it does. Extends P10. | firm | 0 | 2026-11-29 | #p67-no-agents |
| P68 | What `ttx key` makes is an issuer: a named holder of standing access that touches no session itself and mints its own tokens, each no wider than what it was given. `ttx issuer create|add|extend|revoke|list|show`, `TTX_ISSUER_FILE` and `TTX_ISSUER`. What an issuer does is mint; `issue` stays the person's word in `ttx token issue`. "Key" then means a security key only, enrolled with `ttx passkey add|list|remove`, one list for the dashboard and the terminal. A breaking rename, of the JSON contract too. | leaning | 0 | 2026-11-29 | #p68-issuers |
| P69 | Every user has an issuer named `admin`, listed first and never made or revoked: it is the user, and may mint a token for any session of theirs with any bits, `w` among them. It has no secret, in a file or anywhere. It mints only on one of P61's proofs. Root is `admin` over every user's sessions. Every other issuer keeps to `l`, `r` and `x`. Records say which issuer minted a token. | leaning | 0 | 2026-11-29 | #p68-issuers |
| P70 | Every token's record says which issuer minted it (`admin`, root, or a name) and on what proof, each a field of its own; a narrowed token inherits them. One function in the daemon answers "what shows a person is here" for every command that asks, minting or not, and P61's proofs are added there. The daemon's calls stay two, issue and exchange: they share one mint inside already and differ in everything a caller says. An issuer's approved request is that issuer minting on `admin`'s approval, so the token ends with that issuer and counts against it; anyone else's is `admin`'s mint (P60). Root is recorded as root, not as `admin`. `admin` is not a name an issuer or a token may take. | leaning | 1 | 2026-11-29 | #p70-skeptic |
| P71 | A person is shown by a prompt, never by where a command was typed: a touch of an enrolled security key (P63), or with none enrolled sudo's own prompt, the command then going to the daemon as root. This holds for every command that asked "typed by hand": issuing and revoking tokens, changes to issuers, approving, deleting, removing output, pruning, exporting, preempting a lock, muting, and the owner's `ttx send` with no token. Inside a `ttx shell` is no different from outside. To send without a prompt each time, mint a token once. Decision 57 and the keyboard attestation behind it go. | leaning | 0 | 2026-11-29 | #p71-prompt |
| P66 | Not designed: how an enrolment is itself shown to be a person's; whether the daemon checks an SSH signature with a crate or by running `ssh-keygen -Y verify`; how the owner hears of a new request; whether a passkey without a PIN may approve; whether P60 settles P9. | exploring | 0 | 2026-11-29 | #p66-open |
| P72 | What a command wrote is a loose file only while its command can still write to it. Once it has ended (an end or cut record, or a day abandoned) it is moved into a pack off the capture path and its file is taken away, so the loose files are those of running commands and of the last hour. Readers ask one function, by run, command and destination, and do not know which of the two holds it. Revises P15 (not tied to storage step 1) and answers P17's open question for outputs. | exploring | 0 | 2026-12-04 | #p72-to-p75-output-packs |
| P73 | The pack is one SQLite file per user per hour, `packs/<uid>/<hour>.sqlite`, the hour being that of the run's id, so a run's outputs are in one known pack however late they end. The daemon alone writes it, in place, a transaction at a time with a rollback journal; readers open it read-only. A row is a destination: run, command, slot, what was seen, when and how it ended, its records as the loose file had them, and their checksum. The user's choice (2026-12-04, over a file per run and over no packer at all). | leaning | 1 | 2026-12-04 | #p72-to-p75-output-packs |
| P74 | Expiry of packed output takes the oldest packs first and drops a row's bytes, never the row: its key, size and end stay, so "expired" still reads apart from "never kept", and no marker file is made. A loose file is not expired; it is packed first. Kept output counts as its records' bytes, in a pack or not, toward the user's cap and the pipes kind's cap and age. | leaning | 1 | 2026-12-04 | #p72-to-p75-output-packs |
| P75 | The indexer's word for a run's outputs is what they are (command, destination, bytes), not which files hold them, so packing changes nothing it has indexed. | exploring | 0 | 2026-12-04 | #p72-to-p75-output-packs |
| P76 | A terminal is interactive by what held it, never by what was written to it: the daemon follows who writes its master outward (the writer, then who writes the master of the terminal the writer is on) to a program on no terminal, records that as a `Held` frame on the terminal's own segment (when first known, when it changes, at the head of each later segment), and it is interactive where the last of them is a program someone sits at: a terminal emulator, a multiplexer, or sshd. A walk that stops short is recorded as such and not judged; a recording from before is not judged. | leaning | 2 | 2026-12-05 | #p76-what-held-a-terminal |
| P77 | The dashboard clears the store three ways, all under the leave to delete and each by typed words: a day (recordings that started in it) and everything, both by the daemon's prune, which deletes as any deletion does and leaves what is being written; and a reset, which removes everything in the data directory but a short named list (keys, grants, machine id, settings, retention policy, mutes) at the daemon's next start, the daemon stopping and starting itself again for it. | leaning | 0 | 2026-12-05 | #p77-clearing-the-store |
| P78 | A passkey carries the leave to delete where the code sign-in that registered it had it, and gives it only to a sign-in that verified its user (PIN or fingerprint); the kept session holds it for its life (seven days, a day idle), and removing the key ends its sessions. Typing is still never a key's. The Delete recordings fold is on the Storage page, not in the cabinet: deleting is managing the store (user, 2026-12-05, over "never given by a key") | firm | 0 | 2026-12-05 | user's direction; reviewer 2026-12-05 |
| P79 | The dashboard's Configuration page shows every setting and its source and changes four, five since P80, six since P81 (`relay_commands`, `interactive_programs`, `retention.output_cap`, `retention.output_max`), saved in the store (`start-config.toml`) and winning over the file and flags as the level and retention limits saved there do; never a path, so a managing sign-in is not root (user chose "safe fields" over editing the whole file or show-and-restart, 2026-12-05). The file is not edited: its comments are the operator's, and a flag would win over it. A restart is the reset's stop and exec without the wipe, refused where the configuration would not read | leaning | 0 | 2026-12-05 | user's choice of A; saved-in-store over editing ttxd.toml is mine |
| P80 | Kept output expires by two checks made apart: an age (`retention.output_max_age`, default 7d, from when it ended) and the user's cap (`retention.output_cap`). Either takes it; neither waits on the other. The defaults follow a measurement of the test host on 2026-12-06 (97 hours, one user: 1.42G written under a 256K per-output maximum, 1.68G under 5M, 1,393 of 3.7 million outputs over 256K): 5M per output, and a 4G cap, about a week at that rate with a third to spare. The user asked for both (2026-12-06). Derived text and index rows are not taken with the output (decision 13), which is open; a user's run records had their own fixed 2G cap, a setting since P81. Since P144 the cap is 10G and only a safety limit, told of where it takes what is promised. | leaning | 0 | 2026-12-06 | measurement in the row |
| P81 | A user's cap for run records is a setting, `retention.runs_cap` (`--runs-cap`, default 8G, zero is none), and a sixth the Configuration page may set; it was a fixed 2G. Measured on the test host on 2026-12-06, one user's records were at the 2G cap and reached back 65 hours, at about 0.8G a day charged (each run at least 16K), so kept output (7 days, P80) outlived the records of the commands that wrote it; 8G is a week at that rate with a third to spare. The user said go (2026-12-06). It is read at a start alone, so no status reports it and `SetRetention` does not change it. | leaning | 0 | 2026-12-06 | measurement in the row |
| P82 | What repeats is stored once and linked, and every execution keeps its own row ("linked"; the user's design, chosen 2026-12-07 over folding repeats into a count, which loses when each ran, and over a streak row that keeps the times, which changes the capture path and every reader for little: streaks measured 3 executions long). Measured on the test host on 2026-12-07 over 8 days: 9.73 million executions without a terminal have 47,544 distinct command lines (17.1M of 1.09G), 98.4% of them one tool's `env -C <repo> -- git …` status polls at about 16 a second; 3.9 million kept outputs hold 937M of written bytes in 26,064 distinct contents (175.5M). Built a place at a time, each alone, by what each holds on the disk: the store is on btrfs with zstd, and measured there (`compsize`, 2026-12-07) the index is 8.0G of the store's 13G and not compressed at all (pages written in place a block at a time do not compress, and 2.2G of it is extents no longer referenced), run text 1.9G, run records 1.6G, host logs 1.4G, packs 0.7G. So the index first, then the run record, then the packs (P83) if they still matter; the first two are not designed yet. A per-command environment, if wanted, is one more link and its own decision. | leaning | 0 | 2026-12-07 | measurement in the row |
| P83 | On explicit request (and, since P106, by the daemon itself where `retention.compress` is set), preview or compact idle pipe packs one owner and hour at a time. Prefer line endings and use a rolling fingerprint for long lines and binary data. Share byte-identical chunks within bounded windows and compress each where smaller. Read large packs in batches. Preserve record headers, timings, gaps, checksums, independent deletion, logical charges and search order. Require smaller files and screen for likely growth under compression. Retry with only small destinations shared when needed. Publish a verified result in a SQLite transaction. Keep a way back to version 1. Supersedes the whole-output hash proposal. | leaning | 3 | 2026-12-22 | User approved manual sharing after the deletion and replay trials. See [manual compaction](storage-design.md#manual-output-compaction). |
| P84 | The store is made smaller in four steps, in this order, none of which drops a fact or slows a search (the user's two conditions, 2026-12-07); each was measured on the test host that day, read-only, and the sizes are what a filesystem without compression would hold, with btrfs's own figure beside it where it differs. (1) Not taken: a command a run record holds was not to be written to the host log as well (99.5% of the host log's bytes are execs and exits without a terminal, which the run's `Args` and `Exit` frames repeat and nothing reads but `ttx debug dump`; 2.4G, 1.4G on btrfs, and 0.35G a day). Built and reviewed on 2026-12-07 and withdrawn the same day: the host log never expires and a run does, and its owner may delete it, so the host log's copy is the one trace that a process ran which outlives both, and the user chose to keep it whole over keeping the exit alone or neither. (P113 gives it a cap.) The host log is made smaller by step 3 instead, 2.8 times as measured. If it is ever taken up again, what the review found stands: one entry a process loses the first of two execs in place read in one pass, and a skipped frame must still move the time a gap names as the last recorded. (2) The index holds a command line once and an execution as a small row, and a run is indexed by what is new, not deleted and written again at every change: the `commands` table and its indexes go from 4.33G to 1.42G, or 1.73G with an index by line that takes a search for text no command has from 4.4 s to 31 ms; the feed goes from 28 ms to under one; a search for a common word goes from under 1 ms to 35 ms. The rewriting is why the file lay uncompressed and a third dead on btrfs (8.0G for 5.8G), and after a compressed defragment (1.4G) it grew 70M of uncompressed pages in 17 minutes. (3) A sealed segment of a run, of the text log or of the host log is rewritten once as seekable zstd blocks (`docs/storage-design.md` step 1, approved 2026-11-25 and not built): at level 3 in 256K blocks run records are 4.6 times smaller, run text 5.1 times and the host log 2.8 times, within a tenth of compressing each file whole; logical offsets stay addressable, which command ids, the text log's keys, the ledgers and receipts all hold. Linking repeated command lines inside a run record is not worth building beside it: stdio makes every `Args` frame distinct, and the argv and directory a repeat would share are what the compressor already folds. (4) Packs hold a content once (P83). Not chosen: folding repeats into a count (P82), an age on the host log (it holds who owns each recording), dropping the text log's copy of output (it is what an index is rebuilt from once raw has expired). | leaning | 0 | 2026-12-07 | measurements in the row |
| P85 | The index's commands are to be linked (P84 step 2), in two parts that can land apart. **Writes by difference** (no schema change): a recording is written by what changed, not deleted and written again; an execution is inserted or, where a column differs, updated, one no longer derived is deleted, and a recording's references are kept from the front for as long as they repeat in order, the rest replaced, so one that only grew writes only its new rows. An id another recording holds is still an error that undoes the pass, never a move. The journal's row is written only when it differs. Built 2026-12-07; what a pass still writes every time is the recording's source string, which is why the pass ran, and a terminal's typed submissions, which are few. A search hit's command at one instant is the later in the recording, by where it started and not by which row was written last. **The linked layout** (index schema 10): an execution is a row of `executions`, keyed by the id it has today, and what repeats is held once and named by number: its command line (`command_lines`), its recording (`places`), its directory (`dirs`) and where its output pointed (`stdios`); `chunk_refs` names its recording by the same number. Numbers are never reused (`AUTOINCREMENT`), so a dangling one reads as nothing, not as another command's text; a command line no execution names leaves as the last statement of the same transaction. A view named `commands` serves the listing, the journal's comparison and the lookups that measured as fast through it; search hits, the screen lookups, the text test and the count per recording are written against the tables (the view on the right of a left join is materialised whole). The text test collects the matching lines first: none ends the query, most of them reads by time, a few uses the index on (line, time). Built in memory from the test host's 9.8 million rows on 2026-12-07, commands and references are 2.39G where they are 5.21G; the listing runs through the view as fast as now, text that matches nothing in 31 ms where it is 4.6 s, the count per recording in 0.28 s where it is 0.46 s. Version 9 is carried over in place, in one transaction, by statements (reviewed a second time 2026-12-07): the new tables are filled before any trigger exists, so the journal's epoch and events are untouched, and that is asserted; before the old tables are dropped every command is read back through the new tables and compared column by column with the old row, and every reference likewise, any difference undoing the whole; the triggers that clear a command's output bounds are made again on `executions` with the journal's; `rule_version` is kept; references keep their row numbers as an explicit key; no vacuum follows (the freed pages are zeroed and reused, and a vacuum would hold the database in memory and stall indexing), only a truncating checkpoint; no copy of the version 9 file is kept, since it would hold what is deleted afterwards, and `scripts/index-10-to-9.sql`, tested to give back every row, makes version 9 again instead. Built 2026-12-08 with three things short of this row: free disk for the log is not checked first and the dropped pages are zeroed through memory (the test host has both to spare; a comment marks it for a smaller one); a reader that meets version 9 while it is carried over fails as any failed query, with no word that the index is upgrading; and a directory or a destination no execution names any more leaves at the next scrub, not in the transaction, there being no index to find its executions by. It is not dropped and rebuilt (a rebuild re-derives from the files, and what a recording's expired raw showed and never scrolled off is not in them); the journal's epoch and events are kept, its triggers made again on `executions`; the file is not made smaller, its freed pages being reused. Reviewed by the skeptic agent 2026-12-07, whose findings are folded in above; Measured again 2026-12-07 without planner statistics, at 11.0 million rows: the listing through the view is as fast as now; the text test wants the matching lines collected first (35 to 205 ms) and then one of two forms by how many executions name them, by time where they are many (0 ms; 13 s by the line index) and by the line index where they are few (1 to 3 ms; 0.3 to 2.7 s by time, 0.5 to 5 s today); search hits are about twice as slow written against the tables (1.1 s to 2.0 s, 0.42 s to 0.84 s scoped to 200 runs) and 20 s through the view, and a common word's hits take 21 to 42 s today and did not finish in 60 s on the layout. The cause, measured the same day: every matching reference had its command found by a walk of its recording's commands (629 on average) before the newest were chosen, and one word matched 1.2 million references. Two things answer it. A search with no command predicate picks its newest hits first and looks up only theirs (built on schema 9, live as 1dc25f5a6165: a search that failed at the 5 s limit takes 0.49 s). A search with one needs every hit's command; a piped hit now finds it by the instant the command started, through the index a recording's commands already have, and walks only where that finds none (measured over 5.6 million piped references: all but three found so, the walk kept for those; 42 s becomes 3.2 s and 21 s becomes 1.4 s, the same rows). So the layout needs no further index, and stays 2.39G where commands and references are 5.2G. The text test's form is chosen by counting the executions that name the collected lines, up to a bound: over it by time, under it by the line index. | exploring | 1 | 2026-12-07 | measurements in the row |
| P86 | A segment nothing writes to any more is sealed: rewritten once, under its own name, as the same bytes in zstd blocks, and every reader takes either form (the user, 2026-12-08: blocks over today's frames, not the columnar file of `docs/storage-design.md` step 1; and the saving must be the store's own, on any Linux filesystem, not btrfs's — a compressed defragment of sealed segments was measured that day at 106M to 35M on a sample and refused for depending on it). The file keeps the segment header with version 2, then the length of the bytes it stands for, a block size (256K), a count, a table of each block's compressed length and CRC-32C, and the blocks, each an independent zstd frame at level 19. The bytes are the whole version 1 file, header included, so an offset into a segment means the same before and after and nothing that holds one is rewritten: the search index, receipts, ledgers, `.idx` checkpoints, command ids. Measured read-only on the test host's 11,727 run segments: 3.14G becomes 0.55G (0.69G at level 3; a shared dictionary gains nothing; packed together in 64M packs, 0.51G); btrfs held them in 2.52G. `ttx_log::Reader` reads both; `ttx_log::logical_len` is the length offsets are held against, and the sites that held one against a file's size use it (a search hit's replay, the export bound and its request check, the owners resume, the host reader, the `.bind` cache, the keys the indexer knows a recording by); retention and the caps go on counting what a file takes. `Sealing::prepare` compresses beside the store, only a segment that reads clean to its end and comes out smaller, reads the result back against the bytes before anything is replaced, and gives the file the segment's mode, owner and time (retention orders by it); `commit` puts it in place only if the segment is still the file that was read. Damage in a sealed segment is `Corrupt`, never `Truncated`, which callers take for a writer still at work. Built: the format, the reader, the length sites, and the pass in ttxd that seals, which runs only where `retention.compress` is true (`--compress`; false until it is turned on for a store, which is the one-way part): each minute it compresses up to 64M of segments that cannot grow, outside the lock, and puts each in place under it; `ttx debug unseal <store>` writes every sealed segment back, with ttxd stopped. The text log is sealed by the same pass (2026-12-09; measured on the test host at 5.36G to 0.91G, 4.0G of it in each log's newest segment). The review (`skeptic`, 2026-12-08) bound the pass: the commit is taken under the `mirror` lock retention and delete hold, with no expiry marker and no tombstone, or an expiry between the check and the rename brings back removed bytes; temporary files go in one directory wiped at start; a pass has a byte budget, level 19 being about 8 s for 64M beside capture. What is sealed is what cannot grow, which retention's `protect_newest` already answers, not merely what is not the newest in its directory: an ended terminal and a closed run are one segment each. The text log's newest is known only to the indexer, so the kernel is asked: a log opened again starts a new segment, so a text segment nothing holds open for writing is final, and the commit takes a read lease on it, which is granted only then (`skeptic`, 2026-12-09, over a marker file the indexer would leave: no indexer change, an older or orphaned indexer is covered, root writes nothing new in the indexer's tree). That commit follows no link on the way, and exchanges the two files, so a segment the indexer removed meanwhile is not put back. A filesystem without leases or exchange leaves the text log unsealed and says so. An indexer that sealed its own would rename with no lock against a delete or an expiry. Never: anything under `owned/`, whose store copy grows by byte append. Going back is not a redeploy: an older binary skips a segment it cannot read in three places (the text log, the host reader, receipts) and so thins what it shows instead of failing; `unseal` over the whole store, with the daemon stopped, is the way back. A recording's listed size, and the size a filter goes by, is what it holds, sealed or not (the user, 2026-12-08: a recording is no smaller for having been sealed); the storage totals and the caps count what the files take. Not chosen: a new extension (some 400 sites name `.seg`, and an older binary still expires and deletes a file of that name); the columnar file, which would be smaller for the host log (2.8 times in blocks) and makes every stored offset wrong. | leaning | 0 | 2026-12-08 | measurements in the row |
| P87 | A search is read in the order it is shown, a page at a time, and says where the next page starts (the user, 2026-12-10: results newest to oldest quickly, older records may take longer, filters stream back, and oldest first is a mode of the same machinery). Before, every search read and sorted all its matching references by time before returning one, so its cost was the number of matches in all history and it ended at the daemon's 5 s limit with nothing. Now the matching text is found once; its references are read sorted where they, or the recordings searched, hold under 20,000 of them, and otherwise the references are walked by time over a new index `chunk_refs(last_unix_ns)`, a stretch at a time, the command filters applied to each stretch. A page ends when it is full, when nothing is left, or when the search child has walked for 1 s after finding the matching text, and carries `next_cursor` (a reference's last sighting and row, sealed with the index's cursor key as a command cursor is, since a walk may stop at a reference the caller cannot read; empty: nothing further), so a page may be short or empty and still have more behind it; `oldest_first` walks the same way up. The call stays one request and one reply: `ttx search --store` asks page after page and prints each as it arrives, `--oldest` reverses it, the daemon does not hand back a page all of whose hits are hidden while it has time to look further (1.5 s, then one more child), and the dashboard follows pages while they come within 1.5 s, inside the 5 s its replies have, and says when it stopped short. An older client that asks once gets the first page only, short where the search was slow. Not constant time: a filter that drops nearly every hit still reads back through history, now in pages that arrive. A page is not a snapshot: text indexed between two pages may be missed or seen twice at the join. A time window filters command starts. When fewer than 20,000 commands start in the window and their recordings together hold fewer than 20,000 references, search can read those recordings directly and sort the hits. Seeking by last sighting would lose output from commands that run past the cutoff. On the live index (2026-12-12), the same 50 hits for main in a one-minute window took 9 ms instead of 1.33 s newest first and 8 ms instead of 5.30 s oldest first in the search child. Broad windows still walk. Measured on 5 million synthetic references: the index costs 81M on 409M, 17 bytes a reference; a word in half the references, first 50 hits: 0.2 ms walked, 4.1 s sorted; a word in 500: 143 ms walked, 1.2 ms sorted; finding the matching text: 27 ms for a word in 250,000 texts, 1.5 to 3 s for a prefix that matches every text | leaning | 0 | 2026-12-10 | measurements in the row |
| P88 | A chunk's text is held compressed in the index (schema 11): `text_store(id, hash, len, z)` holds each chunk as a zstd frame (level 3, with a checksum) or, where the frame would not be smaller, as its raw bytes, and `text_chunks` becomes a view that unpacks through `ttx_unzip`, so the full-text index, its 'delete' and every query read the same text as before (the user, 2026-12-18, after a `find /` wrote 0.5 GB into one terminal: A, bounded ingestion, then this; one way, with no downgrade). An index at 9 or 10 is carried over in one transaction on its first open, row by row, every chunk compared after the copy, then rebuilt in a file; `just deploy` refuses a build of another schema unless given `--migrate-index`, which checks for twice the file's size free and keeps no copy (P85). A deletion completes past text that no longer unpacks; a search that would show it fails. Tools without `ttx_unzip` cannot read the view. Measured on the live index (2026-12-18, read-only, totals only): 333,214 chunks, 1.88 GB of text held in 0.36 GB (5.17x; 17,298 kept raw), about 1.5 GB of a 12 GB file on a filesystem that does not compress. On 20,000 synthetic chunks the file went from 96 MiB to 28 MiB in 1.17 s, five searches were at most 0.6 ms slower, and indexing 80 MB took 1.67 s instead of 1.91 s (a 44 MiB file, not 107 MiB); at the live text's scale (333,000 chunks, 1.88 GB) the carry committed in 31 s and its scrub ended at 49 s. The test host was migrated on 2026-12-19: file 11.98 GB to 9.57 GB, btrfs zstd disk usage 9.59 GB to 8.26 GB, part of it the rebuild's compaction | leaning | 0 | 2026-12-18 | measurements in the row; storage-design.md, "Compressed chunk text" |
| P89 | T3 Code's git status polls stay recorded in full, as every command without a terminal is (the user, 2026-12-19, choosing to make each command cheaper and bound how long derived history lasts over holding the polls). They were 97.8% of the 29.5 million commands recorded in 20 days, about 1.45 million a day, all `/usr/bin/env -C <dir> -- git …` started directly by `t3code`. Not taken: a rule on `/usr/bin/env` (needs `allow_interpreter`; anyone could hide a command by prefixing `env`); a rule on `/usr/bin/git` (every git command an agent runs without a terminal loses its output, and with `not_searchable` its listing, while each held command writes a line to its run's `unsearchable` file); a rule matching the parent and the arguments in ttxd (refused on review: arguments are the caller's to choose, the parent's file is an AppImage mount under the user's `$TMPDIR` whose name changes at every launch, and that binary runs as node with `ELECTRON_RUN_AS_NODE=1`, so no way of naming T3 cannot be forged); a launcher mute (drops the whole run). The poll rate is T3's own setting to change, outside ttx | leaning | 0 | 2026-12-19 | measurements in the row; skeptic review 2026-12-19 |
| P90 | Proposed: the index stores what repeats in a command row as a number, measured read-only on 2026-12-19 over 29.6 million rows: `start_segment` (16 bytes, 60,401 distinct) through a table of segments, about 385 MB; `method` (11 bytes, 4 distinct) as a small integer, about 320 MB; `end_ns` as the duration from `start_ns`, about 120 MB; and in `chunk_refs` `kind` (6 distinct) and `from_segment` (58,707 distinct), about 300 MB. About 1.1 GB of the 9.6 GB index and the same share of its growth, with no fact dropped; one-way, carried over as schema 10 was. `principal` is empty on nearly every row and saves nothing; making the row id an integer saves about 0.3 GB net after the index an id lookup would need, so it is not proposed. Held until P91 has bounded the index (skeptic, 2026-12-19): then built only if a sample measured in compressed bytes on btrfs and in bytes on ext4 supports it. Owed if built: `range_start` and `range_end` move to the segment table with `from_segment`, since search matches `coalesce(from_segment, range_start)` against a command's segment; the segment table numbers with `AUTOINCREMENT` so a stale number reads as nothing; methods and kinds go through lookup tables, not enum positions, since `Method` is ordered by strength; ties in listing order keep the segment id's order; the carry's version match takes 11. A smaller step that can be undone: `executions_line` on `(line)` alone, about 0.27 GB, at the cost of sorting a by-line page | exploring | 1 | 2026-12-19 | measurements in the row; skeptic review 2026-12-19 |
| P91 | A run's derived history goes with its record: once every raw segment of a closed run has expired (by `retention.runs_cap`, the raw cap or an age), retention expires the run's derived text too, at most 256 runs a pass, and the indexer's existing re-derivation drops its commands and chunk references, leaving a stamp of the run (the user, 2026-12-19, choosing this over an age setting or no change). Terminals keep derived text past their raw as before. Why: runs hold 99.7% of the index's command rows (29.50 of 29.60 million) and 98.5% of its chunk references, and nothing bounded the index: the run cap expired only raw segments (`crates/ttxd/src/retention.rs`), derived text went only past the 80 GiB text cap (`evict_text`), and the index counts against no cap. At the 20 days measured (index +0.48 GB a day, run records +0.165 GB a day) the run cap holds about 48 days, so the index levels near 23 GB instead of a projected 300 GB; a faster poll rate shortens the window, not the size. Not taken: `retention.run_history_age` (a new setting, size grows with the rate); no change. Raising `runs_cap` lengthens the history. Built 2026-12-19. Its first backlog on the test host: 8,154 runs whose raw went on 2026-12-03 to 06 under the run cap's earlier 2 GiB, holding 5.63 million commands (19% of the index's), 2.83 million chunk references and 416 MB of text log, from 2026-11-29 to 12-04 | leaning | 1 | 2026-12-19 | code read and counts in the row; reviewer 2026-12-19 |
| P92 | The indexer watches no closed run: a full scan's `Watch::cover` skips a run that has its `closed` marker and gives up the watch it had, and the minute's scan reads the run again when its directory's time has moved. Why: one inotify watch was held for every recording directory ever made and none was ever dropped; on 2026-12-19 the indexer held 78,698 (50,573 runs, 27,380 terminals, the rest owned recordings and parents) against `fs.inotify.max_user_watches` of 1,048,576, after 21 days, and past the limit it stats the whole store every second and holds nothing settled. A closed run is safe to leave unwatched because the daemon appends nothing to one (`runs.rs` `finish_run` syncs, then `close`), what is made or taken in it (expiry markers, packing, sealing) moves its directory's time, a deletion is read from its parent's ledger, and `ttx index recheck` of one is still prompt, as the parent's watch names a child whose time was set. What changes: a retention expiry of a segment in a closed run reaches the index at the next full scan and not within 100 ms: a minute, or ten times a slow scan's length (`pauses`); expired packed output stays prompt, as `expire_packed` sets the run's time (`recheck_one`). Not covered, and next: terminals (a third of the watches) have no marker on disk; whether one is ended is in the host log (`released`), which a daemon restart undoes for a terminal still open, so dropping theirs needs the watch put back when one is bound again. Owned recordings keep theirs: no ledger tells of their deletion. The directories of expired runs still stay (the walks grow) | leaning | 0 | 2026-12-19 | fdinfo count and code read in the row; `a_run_found_indexed_is_not_listed_again_until_its_directory_or_an_event_says_so`, `the_daemons_two_askings_reach_a_waiting_indexer` |
| P93 | The indexer watches no terminal the host log has released: `Watch::cover` takes those ids (`Host::released`) and gives up the watch of each, and a pass that reads a binding of one again watches it before reading it (`Watch::bound`, after every host read, on the terminals the read spoke of that are not released). Why: after P92 the indexer still held 28,239 watches on 2026-12-20, nearly all of them terminals (27,380 counted the day before, about 1,300 more a day), and none was ever dropped. A released terminal is safe to leave unwatched because no terminal is ever settled: every full scan lists each one, so a missing watch can only delay, never lose. Live output stays prompt because bytes reach a terminal only through a writer the daemon opens after appending a `Terminal` frame to the host log (`store.rs` `ensure_terminal`, resumed or new), and a release, a lost-events gap and a storage outage each close its writers (`record_meta`, `forget_all`, `enter_outage`); the daemon's flush writes a terminal's bytes before the host's frames, so the bytes written with a new binding are on disk when the pass that reads the binding reads the terminal, and a terminal's last bytes are synced before its release is appended. A sweep that finds a terminal no longer released watches it again whoever missed the binding. What changes: in a released terminal a segment's expiry or sealing, and a loss boundary the daemon writes into one (`record_boundary`), reach the index at the next full scan (a minute, or ten times a slow scan's length) and not within 100 ms; `ttx index recheck` and deletion stay prompt (the parent's watch, the ledger). A start still watches every terminal, as which are released is only known once the host log is read, and reading it first would leave new output unseen for the length of the replay; the watches are then given up 4,096 a scan (`GIVEN_UP_A_SWEEP`, closed runs counted with them), since the kernel queues a word for each and loses events past 16,384 (`fs.inotify.max_queued_events`). A host whose limit is under its terminal count therefore looks every second for its first scans after each start, and reads the queue as it does so that those words do not fill it. A watch given up is kept as `Kind::Leaving` until the kernel says it went, so that word is not taken for a lost watch nor for the watch the same terminal holds again. Not covered: a terminal the host log never releases keeps its watch (one bound when its boot ended, one whose tty the daemon bound to another id with no release between, one whose release predates its binding); owned recordings (728 here) keep theirs, as no ledger tells of their deletion; a daemon that dies between flushing a rebound terminal's bytes and the host's frame leaves those bytes for the next scan; a queue that does overflow, a rebinding read mid-sweep, and the looking-every-second mode are covered by reading and by calling the handler in a test, not by a run | leaning | 0 | 2026-12-20 | fdinfo count and code read in the row; `an_ended_terminal_has_no_watch_until_it_is_bound_again`, `a_terminal_bound_again_before_the_kernel_says_its_watch_went_keeps_the_new_one`, `a_sweep_gives_up_no_more_watches_than_the_kernel_queues_word_of` |
| P94 | A run that has expired whole leaves the store, and a line in a ledger says so (the user, 2026-12-20, choosing this over no trace and over a slimmed directory). Whole means closed, every raw segment expired, every text segment expired, and no output left unexpired in its pack or waiting to be packed. Retention then names it in `runs/<uid>/expired` (`ttx_log::expired`: 64-byte records of time, name and checksum, appended by the daemon, a batch in one write, flushed before anything goes) and removes its rows from its hour's pack in one transaction for each pack, the pack itself with its last row, its text directory and its directory; at most 256 runs a pass and 50 ms of removing them, under the lock deletions take. The indexer follows the ledger and drops the run's rows, its stamp and its place with them (`Index::retire`), as a replacement by nothing and not as a deletion, so no scrub is owed; `ttx store delete` of such a run says it expired and when, to those who could have deleted it. Why: on 2026-12-20, 8,154 of 53,727 runs had expired whole and each still held two directories, about seven files (58,065 in all), two index rows and its expired pack rows, and every retention, packing, sealing and indexer pass listed them; about 2,400 runs are made a day. A run with anything unexpired is untouched: its expired pack rows still tell "expired" from "never kept" (P74). What makes it safe: the line is on the disk first, so a run half removed is always named; a pass finishes what the ledgers name before it names more, names nothing new for a user while one of theirs waits, and at a start reads each ledger's newest 256 lines, so what a crash left is among them. A run is chosen only if the pass counted its pack, and its pack is asked again before the line is written, so an unreadable pack keeps its runs. The indexer keeps a named run aside, unread, until its directory has gone (then taking any text a visit under way wrote late), since reading what is left of it would index it again after its line was passed; it reads each ledger from its start at a start (one lookup for a run it has nothing of), and takes the going of a directory named in a ledger's newest 4,096 lines as no reason for a full scan. A run deleted after it was named is forgotten as a deletion, with its scrub. Only a run's name in its one spelling is ever joined to a path from a ledger. The newest place keeps its row until another is newer, so no place's number is given twice. Costs and limits: the ledger grows by 64 bytes a run (about 150 KB a day here) and is never trimmed; nothing holds it in memory, and a lookup by name reads it through. An export of such a run says so too, since 2026-12-24, to those who may read that user's runs. A fully expired terminal or owned recording still keeps its directory (P13). Old binaries ignore the file. Revises P13 for runs. | leaning | 0 | 2026-12-20 | skeptic read 2026-12-20: seven findings, all taken |
| P95 | One recording that cannot be listed, or one segment, text segment or kept output that cannot be expired, does not end a retention pass: it is noted, and the pass goes on to the next oldest (`Pass::fail`, `Pass::tried`, `Pass::went`; the text cap and the output cap the same way). The raw pass, the text pass and the output pass each say their first failure in a `retention-failed` notice. Why: the raw pass returned at the first error (`?` at the listing and at each expiry), so one unreadable directory or one marker that could not be made stopped all raw expiry at every pass, and with it the sweep of deleted recordings and the naming of spent runs (P94), which only ran after a pass that returned. Because the pass now goes on, a failed expiry may leave nothing a later one multiplies: one that fails before the unlink removes the marker it made (every reader takes a marker for the segment's end), and one that fails after it is counted as gone (`gone`), so the cap does not take the next oldest for bytes already freed. An unlistable recording is not counted, so the store's caps take less on its account and the raw figure in the status is low by it; a segment that stays is still counted, so a cap is met in bytes by the next oldest. A `ttx shell` recording that does not list whole vouches for no observed copy (`saved_twice`). Not covered: a user's upload charge (`private_usage`) still counts what it can read of a recording that lists in part; a stuck text segment or output still costs the status its text or output figure, as the stuck record's text did; kept output's marker is still not flushed before its file goes, and one left by a failed write stays beside its file. | leaning | 0 | 2026-12-21 | code read 2026-12-21; reviewer 2026-12-21 (fix first: a failed expiry's leftovers, taken); five tests, the freed-after-failure one seen to fail without `gone` |
| P96 | On a full disk an expiry marker's reason is best effort (the user, 2026-12-21, choosing this over a rename-and-truncate fallback and over a reserve file): when writing the reason fails for want of room or quota, the marker stays, empty, and the segment, text segment or kept output it stands for goes (`reason`, used by all three). Why: the marker was made, then its reason written, and the write's failure ended the expiry, so on a full disk retention freed nothing at the moment it mattered. An empty marker already read as expired everywhere (`rotating`, `piped::find`, the daemon's own checks); only `ttx`'s "raw expired (why)" printed the reason, and now prints none for one. What is lost is the when and why of what expired while the disk was full. Any other failure to write is still a failure (P95: the marker is removed and the segment kept). Not covered: a filesystem so full that not even an empty file can be made, where nothing goes and `retention-failed` says so each pass; retention acted on its own caps alone, so a disk another program fills stopped capture while expirable recordings stayed (P102 is the floor on free space since); a deletion's tombstone needs room too. | leaning | 0 | 2026-12-21 | `/dev/full` unit test; on a full 64 KiB tmpfs 2026-12-21 the segment went and the marker held 0 bytes (`a_segment_expires_on_a_filesystem_with_no_room`, by hand with `TTX_FULL_DIR`); not run on ext4, xfs or btrfs |
| P97 | A recording the indexer cannot read is set aside once it has failed twice as it stood (the user, 2026-12-21, choosing set-aside over a notice alone and over remembering it in the index): the sweeps after pass over it while its directory's and its text's last change stand as they stood after the failure (`Aside`, in the indexer's memory), so it fails no later sweep and status stops saying `retrying`. Twice, not once (review, 2026-12-21): what fails a visit is often what changed under it (a withdrawal's line landing, retention taking a segment between the listing and the read), and the stamp taken after already holds that change. A visit asked for by a watch, a ledger or a named pass is never passed over; the host's new facts about a terminal forget it; a visit that succeeds forgets it; it is read again when either stamp differs, after 50 minutes, and by the next indexer. Where the store cannot be watched nothing is carried from one pass to the next, so nothing is set aside and nothing said. Never set aside: a recording that is deleted or owed a withdrawal (retried every pass, as before), and a failure of the index or for want of room, which fail every recording alike. The daemon is told by one byte (`D`, which an older daemon ignores, leaving the journal alone to say it) when one is set aside and each 50 minutes it stays so, and says `index-damaged`, a fixed text, since the pipe carries no path: the journal names the recording and the error, as it did. Why: a failing recording was replayed from its first segment every sweep for as long as it stood, with `retrying` set for ever and no notice; a terminal read in slices rewrote index rows and text each time. Measured first: seven days of this host's journal held one such failure, so this bounds a cost and names it, and saves nothing here today. Its raw is still kept from expiry as before (the watermark is revoked). Not covered: a live terminal with a bad segment is still read on every event of its watch; a file rewritten in place under no watch, a change within the filesystem's clock tick of the failure, and a repaired pack (a run's `unreadable destination` depends on one, outside both stamps) change no stamp and wait out the 50 minutes; bit rot after a good index is not looked for; a damaged pack was still re-read by retention every minute (`retention-pack`), which P103 ends. | leaning | 1 | 2026-12-21 | `a_recording_that_fails_twice_as_it_stands_is_passed_over_until_asked_for_or_changed`; `a_deleted_recording_that_fails_is_never_set_aside` (fails without its guard, by hand 2026-12-21); `what_fails_is_set_aside_only_the_second_time_it_stands_the_same`; `a_failure_of_the_index_or_a_full_disk_sets_no_recording_aside`; the daemon's `D` to notice mapping has no test |
| P98 | A damaged index is found and said, and nothing is removed for the operator (the user, 2026-12-21, choosing this over a rebuild command and over an automatic rebuild): the indexer runs SQLite's quick check after its first whole sweep and daily (`Index::check`; at once when the daemon asks, `TTX_INDEX_CHECK`), and a check that fails, or SQLite saying the file is corrupt or not a database at the open or in a pass (`Error::is_damage`), ends it with status 87. The daemon then says `index-corrupt`, a fixed text pointing at the operator guide's `Rebuild a damaged index`, starts the next indexer every five minutes with the check first, and deletes nothing. Why: there was no check at all; a damaged index made the indexer exit 1 and restart for ever under a notice that only said it had exited, or fail every recording each pass with no notice naming the index (and since P97 those failures set nothing aside). A rebuild cannot derive again the on-screen text of expired raw that never scrolled off, nor the command journal's position, so removing the file is the operator's act: an automatic rebuild would take that text on a misread fault with nobody asked. The guide gives the three commands and what is lost. Measured: the quick check of the live 9.94 GB index took 22.6 s at idle priority, cache state unknown; indexing waits for it, searches do not. Not covered: the check reads b-trees, not whether the full-text index agrees with its content (`integrity-check` of FTS5 is not run); the daemon's search child still answers `the history query failed` on damage (until P132); a zero-length index file is still made anew, empty, without a word; a cold-cache check was not timed. Revised by P100: a rebuild command now exists; removing the index is still only ever the operator's act. Revised by P108: that on-screen text is now kept. | leaning | 2 | 2026-12-21 | `a_damaged_index_is_told_from_one_that_is_sound_or_only_busy`; `only_the_indexers_own_status_says_the_index_is_damaged`; by hand 2026-12-21, the built `ttx __indexd` on a scratch store: a garbage index file exits 87, a sound one with the check asked keeps running; the daily check and the damage-in-a-pass path have no test |
| P99 | The store's dependence on read leases and `RENAME_EXCHANGE` stays, and is said where it fails (the user, 2026-12-21, choosing this over documentation alone and over a lock protocol between the indexer and retention): a lease refused for any reason but a writer is now a failure of that expiry (`no_writer`), told by `retention-failed` under P95, where it was read as `protected` and the log's last text segment kept for ever without a word. The operator guide says what the store needs of its filesystem. Why not remove it: probed as root on this host (kernel 7.3.8), btrfs, tmpfs, overlayfs and a FUSE overlay all grant the lease and the exchange; the filesystems that have no leases are network ones, where the index's and the packs' SQLite locking is unsupported already; and nothing replaces the exchange (no other call swaps a sealed file in without putting back one removed meanwhile), so a lock protocol would remove half the dependence for about 200 lines and a rule for mixed versions. A refused exchange was already said, once a start (`a segment could not be sealed`). Not covered: ext4 and xfs were not probed here (an image needs `mkfs`), nor NFS, CIFS, 9p or ZFS, of which the guide speaks from what the kernel is known to do; `unwritten`, the sealer's look before the lock, still passes a refused lease, the commit after it being where it fails; on a filesystem with no leases the notice repeats each pass a last segment is past its cap. | leaning | 0 | 2026-12-21 | probe by hand 2026-12-21 (`F_SETLEASE` and `renameat2` on a scratch directory of each); `a_lease_refused_for_want_of_one_is_a_failure_and_a_writer_is_not` |
| P100 | `ttx store rebuild-index` removes the search index at the daemon's next start and lets the indexer build it again (the user, 2026-12-21, choosing a root CLI verb done at a restart over that plus a dashboard button, and over a live rebuild with no restart). The command says what is kept and lost and asks for the words `rebuild the index` on its input, terminal or pipe; its connection is root's (`needs_root`, so sudo is asked). The daemon's `RebuildIndex` is root alone, refuses on a daemon that runs no indexer, checks that the daemon would start by its configuration as `ApplyConfig` does, leaves the marker `<data>/rebuild-index` durably and stops and starts itself again by the reset's path (P77, P79). At the start, after any reset and before the indexer is started, `rebuild::clear` removes `index.sqlite`, then `-wal`, `-shm`, `index.scrub-owed` and (P101) `index.log-owed`, stopping at the first that will not go (a database that stays keeps its log), then the marker, which goes either way: tried once (only a marker that cannot be removed stops the start, since going on would remove the index at every start after), said on the journal, and the daemon starts regardless. `index/assertions/` and `commands-head` stay; a reset takes a pending rebuild with it; a staged deploy is refused while one is pending. Why: P98 could say an index was damaged, and the only remedy was three commands by hand that had never been run. Why at a restart: nothing holds the index then, where the supervisor has no way to stop an indexer or a search child. Why the marker is not in `index/`: the sandboxed children may write there. Revises P98 (no rebuild command). Costs and limits: one recorder restart (1.4 s offline on the smoke host); what P98 lists is lost (on-screen text of expired raw, the journal's position); the typed words are checked by the command, not the daemon, as the reset's are by the dashboard; every tombstone and removal ledger owed a scrub against the new index, which held none of that text, until P101. First run on the live index 2026-12-24: the recorder offline 2.0 s, the index whole again after 68 minutes (5.1 GiB, 41,000 terminals and 61,000 runs); it hid 33 terminals wrongly (P135). Revised by P108: that text is now kept outside the index. | leaning | 1 | 2026-12-21 | skeptic read 2026-12-21: check before stopping, marker outside `index/`, scrub-owed removed, taken; the scrub after a rebuild was taken as P101; reviewer read 2026-12-21: a failed sync of the index directory no longer stops the start, a daemon with no indexer refuses, taken; `rebuild::tests` (4); `only_root_can_ask_for_the_index_to_be_rebuilt`; that asking also restarts, and that a refused configuration leaves no marker, have no unit test; `just root-smoke` 2026-12-21, 33 PASS: refused without the words, restarted in the same process, a new index file, the text found again |
| P101 | A deletion of what the index's file never held owes no scrub, only an emptied log (the user, 2026-12-21, choosing this over scrubbing a new file while it is empty and over leaving it). Never held means all three: the index has no stamp for the recording (a deletion's counts), it has no place for it, and, for a run, the ledger of expiry beside it has no line for it and could be read (`may_hold` in `indexd.rs`, `Index::holds`). Then the indexer writes `index.log-owed`, marks the recording deleted with `Index::forget_unheld` (one write transaction: it looks again, marks, and puts back the scrub count the row's trigger raised, so no other writer indexes the recording between the look and the mark or sees a scrub owed), and the end of a pass empties the write-ahead log before any scrub it owes (`Index::empty_log`, `wal_checkpoint(TRUNCATE)`); a reader in the way is an error to the pass, as it is to a scrub, and the note stays. The note is synced, file and directory, before the mark, since nothing in the database says the log is owed. The same holds for a run first read with a `removals` ledger: it is read without what was removed. Anything else is deleted as before, with the whole scrub. Why: after a rebuild (P100) every tombstone and removal ledger owed two VACUUMs of a file that never had the text, needing twice the file free; and a recording deleted before it was ever indexed owed the same. Why the ledger is asked: a run that expired whole is retired from the index with its stamp and place (P94) while the file may still have something of it (full-text postings not yet merged away, directory and stdio rows, the journal's events; `secure_delete` has always been on, so not a freed page), and it can be deleted afterwards. Why the log is still emptied: a write cut short, or spilled and rolled back, can leave text in the log that no committed page has. Costs and limits: a ledger lookup reads the ledger through, once for each such deletion; the deletion guarantee now rests on stamp, place and ledger line being every way a file can have held a recording; a ledger line that is damaged is passed over by the reader, so a retired run so named and later deleted would get the light scrub; an index made by a carry from an older schema owes its own scrub already. Old binaries ignore `index.log-owed`. | leaning | 0 | 2026-12-21 | `only_a_deletion_of_what_the_file_never_held_is_taken_without_a_scrub`; `a_deleted_recording_the_index_held_or_an_expiry_ledger_names_owes_the_whole_scrub` (held, named, unnamed, unreadable ledger; by hand it fails with the ledger check or the holds check taken out); `a_deletion_of_what_was_never_indexed_owes_only_the_log_and_a_bad_text_path_is_reported`; a reader in the way of the log is an error and the log's file is then empty (both tests); reviewer 2026-12-21: fix-then-merge, no blockers, its three should-fix items taken (one transaction, log first and Busy, the log's length asserted); the removal-ledger branch has no test |
| P102 | The store keeps a floor of free space on its filesystem, `retention.min_free` (`--min-free`, default 1G, zero is none; the user, 2026-12-21). Two choices, both the user's: what gives way is raw only, over raw then text and kept output and over a notice alone; and the default is 1G, over off and over a share of the filesystem. Each retention pass reads `statvfs` (`f_bavail`) and hands the pass the shortfall (`Policy::short`, `short_of`); a filesystem that will not answer, answers no size (a ramfs, a FUSE mount without statfs) or is no larger than the floor has none, said at start (`floor_applies`), since there it would take every logged recording for nothing; the pass then lets raw whose text is logged go in the raw cap's order until raw holds that many bytes fewer than it did at the pass's start (`take_for_floor`), what the caps took in the same pass counting towards it, each marker saying why. It keeps the caps' protections (a newest segment that may grow, a run being written) and never takes unlogged text, however short: the raw cap's hard limit has no like here, so search never loses to the floor. Text, kept output, packs and the index are not touched. A pass spends at most a second on it (`FLOOR_WITHIN`: it holds the lock a mirror pass waits on, and each expiry syncs). `retention-free-floor` says each pass how short and how many went, that the other limits made up for it, or that none was left (only when raw still held more than the floor allowed). Why: retention acted on its own caps alone, so a disk another program filled stopped capture while expirable recordings stayed (P96's not-covered). Why re-measured and not summed: a filesystem that compresses or snapshots frees less than a segment's length, so the next pass asks again; this is how it holds on any filesystem. Costs and limits: an existing install gains the floor on upgrade, and under 1G free loses old replay earlier than `raw_cap` says; a foreign program that keeps filling the disk takes all of ttx's logged raw but the newest segments, a pass at a time; bytes a reader still holds open, or that a filesystem frees late, are asked for again at the next pass, so more can go than was short, by at most the floor and one segment a pass; under a snapshot that holds the segments nothing is freed and all logged raw goes (the guide says to turn the floor off there); an observed copy the floor takes gets the floor's marker text, not the copy's; start-only, not among the settings the Configuration page may set; the floor does not make room for a deletion's tombstone or the index. | leaning | 0 | 2026-12-21 | `short_of_its_free_floor_the_store_gives_up_logged_raw_and_nothing_else`; `the_floor_leaves_a_runs_kept_output_and_counts_what_a_cap_took_in_the_same_pass` (by hand it fails with the output guard taken out); `the_floor_asks_only_for_what_a_filesystem_that_answers_is_short`; reviewer 2026-12-21: fix-then-merge, its three blockers taken (the notice's "none left" was false when a cap met the floor, a lost line continuation in its text, a filesystem of no size or smaller than the floor was always short); the loop's reading of free space, the start's warning and the one-second bound have no test; never seen to act on a real low disk |
| P103 | A pack of kept output that cannot be counted is set aside as it stood (the user, 2026-12-21: "go with the damaged pack"; the rule is mine, after P97's). Retention remembers the failure by the pack's stamp, by the rule it already believes a good count by: while the stamp is the one it failed under, was still two seconds before the failed read, and 50 minutes have not passed, the pack is not opened, its error is returned from memory with the pack's path in it (SQLite's own text names no file), and `retention-pack` is said each pass as before. Before a pack is set aside a writer opens it once and it is counted again: what a writer cut short left reads to no one until a writer's open rolls it back, and the packer, which used to be that writer, now passes the pack over (review, 2026-12-21). Nothing is moved into a pack that is set aside: output that ended in its hour stays loose, where it is counted and expires, and would be neither inside it. Read again: at once when the stamp changes (a repair, a replacement, any write), after 50 minutes, and by the next daemon, which remembers nothing. So a pack written in the same moment it failed is read twice before it is set aside, as a good one is counted twice. Why: each pass read a damaged pack up to its damage under the lock capture's mirror waits on, twice in a pass where packed output expired, tried again to move each ended run of its hour into it, and rebuilt every run's count because one pack had been read. Measured first (2026-12-21): 14 days of this host's journal hold no `retention-pack` line, and of 428 packs the median is 2.5 MB and the largest 361 MB, so this bounds a cost and saves nothing here today. Left each pass for a pack set aside, counted: one `lstat` for its stamp; one writer's open for each removal the ledgers owe it (never set aside: a removal is the user's deletion) and for each batch of retired runs owed to it; and each run of its hour with loose output is never quiet, so its directory is listed twice. Left for as long as it stays aside: each loose output of its hour that expires leaves its `<cid>-<slot>.expired` marker, which only the packer takes away, so one file for each output, of one hour's runs for one user. Not covered: what a damaged pack holds is still neither counted nor expired, so it outlived the output age and caps until the pack was repaired or removed by hand (P104 ends that for the age; the caps still cannot count it); a daemon's first pass moves ended output into a damaged pack it has not yet counted, where the pack can still be written; a pack that fails for a passing reason (a read error, no memory) waits out the 50 minutes; expiry and removal still open a pack that can be counted and not written at every pass. | leaning | 0 | 2026-12-21 | `a_pack_that_cannot_be_counted_is_left_unread_until_it_changes_or_its_time_is_up`; `output_stays_loose_beside_a_pack_set_aside_and_a_cut_short_writer_sets_none_aside` (by hand, 2026-12-21, one or the other fails with each of five guards taken out: the stillness, the 50 minutes, the stamp, the packer's skip, the writer's open); reviewer 2026-12-21: fix-then-merge, both blockers taken (the skip took away the one writer that repaired a cut-short pack; the journal's line did not name the pack); that failed writes leave the stamp alone is the reviewer's probe with the system's SQLite, not the bundled one; never seen on a real damaged pack |
| P104 | A pack set aside (P103) is removed whole once its last write is older than the output age (the user, 2026-12-21, choosing removal over a rename to `.damaged`, which keeps the bytes past the age, and over leaving it). The test is the pack's own stamp as it was counted: output is packed only after it has ended, so nothing in the pack ended later than its last write, and every row would have expired by `retention.output_max_age` had the pack been counted. Only a pack that has failed as it stands for 50 minutes goes, so at two counts that far apart (review, 2026-12-21: a daemon's first pass counts every pack, and a failure that passes, no descriptors or a rolled-back binary that knows no such version, would have unlinked every pack past the age a minute after start); a restart begins the 50 minutes again. The pack is unlinked, then the journal a cut-short writer left beside it (alone it would refuse the hour's next pack), the directory synced, and the directory of each run of the pack's hour stamped, which is how the indexer is told to list a settled run again (review: search would otherwise have kept the text of what was removed until the indexer restarted or the run retired). It is said once in the journal and as `retention-pack`, with the pack's path and what its count had said, once the pack's own unlink has succeeded; a failure of what follows is said beside it. Not removed: with no output age (`0`); a pack whose stamp differs from the one it failed under (it is counted again first, and a writer's rollback at that count gives it a new last write and the whole age again); a pack reached through a symbolic link, or that is not a regular file with one link (those are never set aside). Why: the age is a promise about how long output is kept, and a pack retention could not read kept its output for ever. What goes besides bytes past their age: rows that could still be read one at a time though the pack could not be counted, and the rows that said an output had expired, so those runs show no output where they showed expired; an unlink, not a scrub, as when the last run of a pack retires. A pack that fails its count for the same reason for 50 minutes (a disk that will not read it) and is past the age goes too: its output was due to go, and its rows that said so go with it, which the age did not ask for. A copy of another hour's pack left under a pack's name is a pack that cannot be counted, and goes by the same rule. Left behind when a step after the unlink fails or the daemon dies there, counted: at most one journal with no pack, which start-up recovery reports and which refuses that hour's packer until removed by hand; and the hour's runs unstamped, so their text stays searchable until the indexer next starts or the run retires. Not covered: the caps still count nothing of a pack set aside, so with no age it stays for ever; the bytes are not overwritten; a pack put back by a tool that sets its last write to long ago (`tar --mtime`; `cp -p` and `rsync -a` keep it) is past the age by that date whatever it holds; an output stamped around a backward step of the clock can end later than its pack's last write by the size of the step. | leaning | 0 | 2026-12-21 | `a_pack_set_aside_goes_whole_once_its_last_write_is_past_the_output_age` (by hand, 2026-12-21, it or P103's test fails with each of eight guards taken out: the age, no age, the stamp, the journal's removal, the 50 minutes, their carrying across a second count, the runs' stamping, its keeping to the pack's hour); reviewer 2026-12-21: fix-then-merge, both blockers taken (the indexer was never told; a pack went in the pass of its first failed count); that the indexer then drops the text is read from `recheck_one`'s use by expiry, not run; the symbolic-link guard, the failure paths after the unlink, two packs in one pass, and the loop's call and its notice have no test; never seen on a real damaged pack |
| P105 | A closed run's `ends` file is sealed as its segments are (P86): rewritten once under its own name as one zstd frame at level 19, behind a head of one line's length, by the same background pass, with the same read-back before it takes the place, only with `retention.compress` on (the user, 2026-12-22: "go, start with compressing the ends files"). Measured read-only on the test host: 45,561 files hold 1.248 GB, 1.380 GB in 4K blocks; 31,509 of them are over one block and hold nearly all of it. A 400-file sample of those goes from 16.65 MB to 4.18 MB in 4K blocks. btrfs already held them in about 0.55 GB, so there the saving is about 0.2 GB, and about 1 GB on a filesystem that does not compress. Turning the columns and taking differences first gained another 0.07 GB of the whole store and was left out. The head has, where a line has its kind, a value no line has, so neither form reads as the other. A line that comes after the seal is appended behind the frame as to any ends file; appending and putting a sealed file in place exclude each other, both being the daemon's. `ttx_log::logical_len` answers for it with the length of its lines, which is what the indexer's word for a run holds, so sealing re-derives nothing. A run lists, and is filtered by size, at the length of the lines too (review, 2026-12-22: `prune --smaller-than` would otherwise have begun to take runs for having been sealed). Damage reads as unreadable, not as "not followed", but for a file cut within its first eight bytes and a damaged late line, which has no checksum, as no line has. Left as they lie: an open run's, a torn one, one over 64M, and one that would take no fewer 4K blocks. At most 256 a pass, since each is synced on its own and renamed under the lock: a backlog of 31,500 takes about two hours. One-way for the binaries as P86 is, `ttx debug unseal` being the way back; the release that reads the form goes out before the one that writes it, so a failed deploy has a reader to fall back to. | exploring | 0 | 2026-12-22 | tests in `ttx-log` `sealed::ends`, `ttxd` `retention::compress` and `server`, `ttx` `indexd` (the stamp) and `cli` (unseal). Not tested: the exclusion between an append and a placing, only that a line added before the placing refuses it |
| P106 | A finished pack is compacted by the daemon itself, by P83's rewrite unchanged, where `retention.compress` is on; this ends P83's "on explicit request only" (the user, 2026-12-22, approving automatic packing with the `ends` files). Measured that day by a preview on the test host: 87 of 447 packs were eligible, 2.0 GiB of files to 812 MiB, and the preview of all of them took 69 s, so preparing a pack costs well under a second for most and up to about three at the size limit; publishing holds the lock deletes and retention wait on, 1.4 s for a 168 MB pack in the review's trial, and capture itself does not wait on it. At most one a pass: prepared and read back outside the lock, published under it, where a pack that has changed since is left. The newest idle one first, since the oldest is the first to expire. Only a pack still in version 1: output that comes late to a compacted pack stays raw there until compaction is asked for, so a start does not rewrite every compacted pack to learn that there is nothing to gain. A pack still raw that would not gain is learnt again at each start, and the pass goes on to the next for up to five seconds. A pack busy or failed is asked again after an hour, so it holds up no other; one with nothing worth changing, or over a limit, not until it changes. None is begun while a requested compaction runs. Needs free twice the pack, 256 MiB and the floor of P102. No reader goes out first, as every release since P83 reads the form. The rewrite is a write, so the pack's age for P104 starts again from it: a pack that is later found damaged can stay as much longer as it had stood before it was compacted, about an hour but for the first backlog. | exploring | 0 | 2026-12-22 | tests in `ttxd` `retention::repack` |
| P107 | The rows left of expired output are kept compressed, a run in one blob, once nothing in their pack is live (pack version 3; the user's go of 2026-12-22 on compressing finished files). They say what was kept, how long it was and when it ended, for as long as the run's record, and only grow in number: 280 packs that day held nothing but them, 12.0 million rows, 700 MB of files and 656 MB on btrfs with zstd, 55 B a row. A trial over 20 of those packs gave 8.9 B a row, 84% less, with the columns apart, differences on the command and the time, and the bytes of each integer transposed before zstd; a table without rowids took 12.7 B. Every value is kept, and unknown apart from zero, but `crc`: it is the checksum of bytes that are gone, nothing reads it of an expired row, and it is a fingerprint of deleted content. So the way back to version 1 (`ttx store compact --restore`) gives those rows with `crc` 0, not the same bytes. A run is in `output` or in `spent`, never both: a write that touches a run in `spent` first moves it back in its own transaction, so no writer has a second form to know. Rejected: looking in both with one winning, where every mistake is a row that comes back. A run is deleted or retired by key, undecoded, so a damaged blob goes with its run. Until then that run is unreadable and no other is, taking one command out of that run fails and is owed at each pass, and a restore of the pack stops and names the run: deleting it is the way on. A pack of a version the build does not know is unreadable, not empty. Two releases: the first reads, writes to and restores version 3 and makes none, so the one before the writer can be gone back to; the second makes it where `retention.compress` is on, from P106's pass and under its rules, after the packs with something live, and the plain VACUUM of expired packs is then left off. What that gives up: a run costs its blob and two copies of its name, so a pack whose runs have one or two commands each ends larger than a VACUUM would leave it (5.5 MB against 2.7 at one, 1.7 against 3.8 at eight, 60,000 and 80,000 rows made for the review); the test host's runs average 650. A pack with a damaged blob and expired rows that came after it is asked again each hour, with a notice that names the run, until the run is deleted. Also rejected: leaving the rows as they are (near 2.5 GB at the age they level at), a slimmer row (about 40%), a file in each run's directory (18,000 files, and settled runs read again) and one beside the pack (two files to keep in step). | exploring | 0 | 2026-12-22 | tests in `ttx-log` `packs::tests_spent` |
| P108 | What an open terminal shows at the end of each segment is kept durably before that segment's raw may expire (the user's go of 2026-12-22 on making the index disposable), in `text/<recording>/<segment>.screen`, and a rendering that starts where raw has expired goes on from it. Why: a line drawn in an expired segment and still on the screen was in no log, only in the index and the running indexer: an indexer restart, ten idle minutes, or a rebuild dropped it from search. It needs a chunk cut later while the line still shows, so a screen taller than a chunk's 32 lines, or rows that do not scroll; a terminal with no chunk cut since still holds its raw back, as before. The file holds the emulator's own snapshot, the primary screen's plain text for when a later Ghostty cannot read that snapshot, and the lines not yet in a chunk, so chunks are cut as they would have been. Invariant: `rendered` never names a segment whose screen is not on disk. An open terminal rendered before this is rendered once more while all its raw is there, never once some has expired. Inside a span kept out of search the file holds the grid's size alone. The indexer removes the files a later rendering cannot need, and all of them once the terminal has ended and its last screen is logged (one closed with a torn tail stays pending, and keeps the last until its raw is gone). With it, the text log matches the chunks cut in its last logged frame, so replays no longer log one of them again each time. What it gives up: text drawn and then erased, alternate screens included, can outlive its raw until the next segment's raw expires; it is in a root-only file search does not read, and goes with the recording. Where the text log's own cap removed lines the screen still shows, they are found again, as with raw. Rejected: holding raw back while its lines show (a quiet line would hold it for ever); logging each boundary's screen as text (every line twice); the screen as terminal escapes (inexact); a frame in the text log (its cap could take it early, and erased text would stay for the log's life); a mark in the source stamp (copies would be looked for again). Not covered: the command journal's position; a command that began in expired raw and ends after the indexer dropped the terminal has no end; a damaged screen file costs its lines, said on the journal; what a version before this one let expire. Revises P98 and P100 on what a rebuild loses. Measured on 256 MiB of synthetic output in four segments, twice each way: first ingestion 14.2 to 14.8 s against 14.5 to 14.7 before, a restart and one line 3.6 to 3.7 s against 3.6, about 6 KB a file. | exploring | 0 | 2026-12-22 | skeptic read 2026-12-22: keyed by the segment that ended, a file and not a frame, chunker state kept, no stamp, taken; reviewer read 2026-12-22: a terminal already closed takes screens too, files left by a torn close and by a copy, bytes held back lost in the text fallback, an empty file taken for a screen, all fixed; `a_line_still_on_the_screen_outlives_its_raw_through_a_restart_and_a_rebuild` and the five tests after it; `a_restored_checkpoint_goes_on_as_the_emulator_it_was_taken_from` |
| P109 | (Since P152 32,000 pages.) The index's write-ahead log takes 8,000 pages (32 MB) before they are copied into the database, not SQLite's 1,000; recordings keep a commit each (the user's go of 2026-12-22 was for grouping commits; the measurement below chose this instead). Why: every changed page is written to the log and then once more at each copy, and an open recording's pages change at nearly every pass, so most copies were of pages about to change again. Rejected: sharing one commit between recordings. Within today's 100 ms cadence it saves 2%, since a pass seldom has more than one or two; held for a second it saves 19%, but new text reaches search up to a second later, and one recording's failure and every `rendered` marker would hang on its neighbours' commit. 16,000 pages: 4 points more, for a log at the size it is cut back to. What does not change: a commit is visible to readers at once, copied or not; a scrub or an emptied log still copies and truncates at once. What grows: a power cut can lose the commits since the last copy (they are not synced one by one, before or now), so eight times as many: under two minutes of them at the traced rate, longer on a quiet host (since P152 four times that). What they came from is synced first, so a recording whose stamp went back is read again from raw or the text log. Four places did not hold to that, at 1,000 pages too, and now do: a closed terminal left at a slice (a stop between slices was enough) was taken for one with a torn end and never finished, so a torn end now has a stamp of its own; the marker of a `ttx shell`'s copy was believed over an index still holding its preview; the note that a scrub is owed for removed output was not synced; and a journal taken back could reuse the sequence of a cursor it gave out, so the first opening under another boot starts a new epoch, and a client resuming then starts over | firm | 0 | 2026-12-22 | ten-minute trace of the test host's log, page numbers only: 1,507 commits, 47,711 pages to the log, 45 copies; simulated writes 45.8 GB a day at 1,000 pages, 36.2 at 8,000, 34.3 at 16,000; reviewer read 2026-12-22 (the four places); `the_log_is_copied_once_it_holds_its_pages`, `a_closed_terminal_left_at_a_slice_is_read_to_its_end`, `command_journal_expires_cursors_of_another_boot` |
| P110 | A process fact that reaches the indexer after frames of a later time is put in its place, so an open terminal's commands are those a replay gives (the user's go of 2026-12-22). Why: the facts come through the host log, a little behind the terminal's own, and are sorted by time; the indexer kept only how many it had told, so one put in before that place was never told, and another was told twice. On the test host 236 terminals lacked 2,401 commands their raw and the host log prove. How: the indexer keeps the derivation as it stood 10 seconds before the newest frame, or before the time the host log was read if that is earlier, and the steps since (at most 4,096, and 1 MiB of text), and derives those again when a late fact comes. 10 seconds is room, not a condition: facts were on the disk at most 0.11 s after they happened, and stood at most 3.6 s out of order. One that comes later still, or a loss of evidence that comes late, asks for the terminal to be rendered again from its raw: at its end, or ten minutes into its rendering if it is open. Until then its stamp stays pending and its raw is held back, as that rendering needs it. A terminal some of whose raw has expired is not rendered again for this, since what is left could tell less than is known. Terminals indexed before this are read once more, by a word in the stamp of those with facts and all their raw; the word alone does not reopen whether one is a copy of an owned recording, where a reused PID could hide it for good. Rejected: raising the rule version (every run would be read again too); rendering again at each late fact (a busy terminal has them all the time); holding frames back until the facts are in (text would reach search later). Not covered: a command shown for a moment and withdrawn when its fact came stays in the text log, and comes back once its raw expires, as after any replay before this, and this one pass withdraws some; an open terminal's memory holds its commands twice. Measured: a merge costs what one pass's snapshot does (0.3 ms at 10,000 commands, 2 ms at 50,000); 320 MiB of synthetic output, three times each way, 17.1 to 17.5 s before and 17.1 to 17.7 after, a restart 4.6 to 4.9 and 4.5 to 4.6 | firm | 0 | 2026-12-22 | reviewer read 2026-12-22: the copy check reopened by the stamp, partly expired terminals, facts read before a long pass, bytes held, raw let go while a rendering is owed, all fixed; its own 51,987 comparisons with replays agreed wherever no miss was said; `facts_that_come_late_leave_what_a_replay_gives_at_every_point`, `facts_behind_the_frames_give_a_live_terminal_the_commands_of_a_replay`, `a_release_alone_does_not_turn_an_indexed_pty_into_a_proxy_copy` |
| P111 | The index's commands are kept as blocks, not rows (schema 12; the user chose blocks over re-keyed rows on 2026-12-22): up to 1,024 of one recording's commands in start order within an hour, as compressed columns, with a table of which blocks hold each line, exit, directory and destination. Live on the test host since 2026-12-23 (f965266, the user's go that day): searches were out for 77 s and the index went from 11.25 to 3.31 GB on btrfs. The prototype, measured on 31,255,613 commands outside the live store, on btrfs zstd:1: 6,266 MB as rows today, 2,993 as rows under a shorter key, 580 as blocks; a pass over a live run writes 424, 347 and 169 KB. Answers were the same in every shape compared, and after 8,317 replayed passes. Pages in memory and a new connection each: newest 50 0.06 ms today, 0.12 as blocks; a top-20 line 0.10 and 5.7; text matching 600 lines 229 and 10. An exit seen three times took 8.7 s and 0.05 ms (the connection kept). What blocks lose: finding the command of 65,536 search hits spread over the whole index took 0.3 s today, 3.7 s through a SQLite virtual table and 1.6 s in one pass in Rust; unpacking only the columns that join reads should bring it near 0.5 s (its parts timed, not the whole), and from a cold disk today's takes 9.4 s against 5.0. The newest 65,536 took 125 ms today and 11 in that pass. So blocks are read by plain Rust, with no virtual table and no `unsafe`. The writer compares old and new commands once, and output bounds, containers, text reclaim and the change journal follow from that, not from triggers. An id held by another recording is still refused. A block has a checksum and a decode that cannot panic; a damaged one is an error to whoever reads it, is found by the daily check, and can still be deleted or written over. A command that comes late changes only its own block. As built, against the release before on synthetic data: the same answers to 6,001 questions over 284,424 commands, and to 24 searches and 425 other questions over 33.4 million. The carry of those 33.4 million took 145 to 155 s, 105 s of it until readers had the new index, needed 5.5 GB beside the 8.9 GB file and 57 MB of memory, and left 3.5 GB. A terminal of 50,000 commands writes 70 KB where it wrote 92 for ten new ones, but 416 where it wrote 45 for one at the front. Slower than rows: an exit code searched with a common line where nothing or little matches, 40 to 110 ms and 27 to 57. Details in `storage-design.md`. What it costs: a reader of this release refuses an older index, so listings, searches and the export of one command answer that it is being carried over until the carry commits. The way back is the example `index-12-to-11`, by hand and with the daemon stopped, which refuses a damaged block and needs about 15 GB free at that size. A block's list of what it holds is a second record of it, so the check compares the two. Left out: source stamps as packed numbers, which lose nothing and go from 540 to 120 MB, but only from 191 to 154 on btrfs | leaning | 2 | 2026-12-23 | prototype and `skeptic`'s read, 2026-12-22; `reviewer` read 2026-12-23: what a damaged block left behind on deletion, wrong types not told as damage, the export of a command during a carry, all fixed; tests in `ttx-index` `blocks`, `block_store`, `command_read` and `carry` |
| P112 | `ttx status` and `ttx store status` say what the whole store takes on disk, by part: recordings, text, output packs, index, host log, other (the user's go of 2026-12-23). Why: they said only what the caps count, 9.5 GiB on the test host where the store took 17.9, and the index and the host log, 7 GiB of it that no cap covers, were in neither. Counted in the blocks files are given, directories included, because 188,000 small files take three times their length or more; not in what a compressing filesystem spends, which only root on btrfs can ask. What has no part of its own is `other`, so a new kind of file is not missed. A full walk takes about 3.5 s there with everything cached (700,000 files, nearly all of them recordings and text), so a part rests a thousand times as long as measuring it took, an hour at most: the index and host log each minute, the rest about hourly, with the age of the oldest figure beside the total, on a thread of its own that takes no lock and that no expiry waits for. The dashboard has the same parts as a bar of their own under the volume's, where all of ttx is one part: on a large volume they were a sliver (the user's go of 2026-12-23); the kinds of recording the volume's bar had are in the table under both. Not done: a cap for the index (the host log has one since P113) | leaning | 0 | 2026-12-23 | tests in `ttxd` `retention::disk`, `ttx` `client` and `status` |
| P113 | The host log has a cap, `retention.host_log_cap` (`--host-log-cap`, default 4G, zero is none; the user, 2026-12-23: "go with a cap for the host log", and 4G over off and 2G), which revises P84's "the host log stays whole". Past it the oldest segments are written again without the starts and ends of processes that had no terminal, until the log is a tenth under the cap. Everything else in it is kept for good. Measured read-only on the test host that day: 165.0 million frames in 276 segments, 164.1 million of them those starts and ends; the log takes 2.91 GB of blocks and would take 16 MB with all of them gone, and grows by 95 to 170 MB a day. So the rest needs no cap of its own. Rejected: removing whole segments, which would lose who owns each recording (P84 rejected an age for the same reason) and which terminal an address was. What it costs is what P84 kept the log for: past the cap, nothing says that such a process ran once its run is gone, nor how one ended that outlived its terminal. Nothing else reads those frames: the indexer passes over them, except in a boot where an early daemon bound a terminal to no address, and there all are kept. A rewrite changes offsets, which nothing holds into a host segment across processes but its own sidecars (`.idx` and `.bind` are removed with it, `.owners` is bound to the bytes and made again) and the running indexer, which reads the host log over when a segment becomes another file, as after each sealing; the tenth is so that this comes seldom. A segment is read and written outside the lock, at most 1 GiB of it a pass as it counts unsealed, read back, synced, and renamed into place under the lock only if it is still the file that was read. It keeps its form, sealed or not, its name, times and stream, and ends in a `processes-thinned` marker, which every earlier reader passes over, with the time of its last frame. Left as they are: the segment being written, and one that does not read whole, a torn end included, since a damaged length looks like one with sound frames behind it; each is named once in the journal. So a crash can leave up to 64 MB that no cap takes. | leaning | 0 | 2026-12-23 | crates/ttxd/src/retention/thin.rs, crates/ttx-log/src/sealed.rs, [operator](operator.md#the-host-logs-cap) |
| P114 | A command can be read as its inputs, each with who gave it and what was written until the next, so a relay (`ssh`, `kubectl exec`) whose far side marks nothing is not one stretch of output (the user, 2026-12-23: "it is a core need"). Read from the recording when asked for; nothing new is captured, stored or indexed, so it answers for old recordings too. Rejected: dividing it in the deriver, which reads every store again and changes the index for good. An input is a line ended by a return, or a send; a lone key starts none, since terminals answer programs that way too, and inside a full-screen program a return is a key. Its output runs from the line feed that leaves its line to the next input, without the unfinished line that is the next one's prompt. Typed keys stay counted only. Sent text is given only where the terminal's line, less its prompt, equals it: anything else may be a far side's password, and finding the text somewhere on the line would give one away (a review showed it, 2026-12-23). Neither is its length. A token is refused the whole, since a read grant never showed input. Keys attached or typed count towards the line they end up in. An input given before the last was answered marks both, and no line is claimed for either: matching them in order guesses wrong when output comes between. Bounds: the last 200 inputs, 16 KiB of output and 4 KiB of text each, from the last 32 MiB of the command's recording, since drawing it again runs at 20 to 50 MB/s; a start that expired leaves the rest readable. A full-screen program entered in a segment before the one cut is not known to be one, so its returns look like inputs. Not covered: a far side that marks its commands has them as rows of their own, grouped under their relay since P116; an observed terminal has no senders. | leaning | 0 | 2026-12-23 | `crates/ttx/src/inputs.rs` |
| P115 | A command submitted by a line says who gave it, not only where that was a sender: `keyboard` where the terminal's own proxy read it from one, the sender's name for a send, `via PROGRAM` for an observed terminal (the user, 2026-12-23: "we should capture as metadata who sent the command (keyboard, etc)"). The recordings already said so in each input; nothing new is captured. Kept in the `principal` column there was, so the index's schema does not change, `--principal keyboard` works at once, and an older release still reads it. No sender's name can be taken for the other two, as each begins with a uid or `root pid`. An observed terminal is not said to be a keyboard: what wrote to it is an emulator, tmux or sshd, and those pass on what a program sent too. Nor does `keyboard` prove a person: `tmux send-keys` or `xdotool` arrive there as well. The far side of a relay that marks its commands has them each with this; one that marks nothing has it by input (P114). Rows in a list show only a sender, since `keyboard` on most of them would say nothing; the command's metadata and the count over its inputs show all. Rejected: a column of its own, a migration for no more than this gives. A command whose lines several gave names one only where they agree, since any of the returns may have run it, and a return at an empty prompt is no longer taken for the next command's: it would have given it the wrong sender (a review showed it, 2026-12-23), and had left it without its text. Not covered: a single line that two gave parts of names the one who gave the return; the second of two lines in one input (a paste), and one typed while another command ran, have no return of their own and name nobody; closed recordings indexed before this are not read again for it, so their commands name only senders until the index is rebuilt | leaning | 0 | 2026-12-23 | tests in `ttx-model`, `ttx` `ingest::session` and `inputs`, and `terminal.test.js` |
| P116 | A command given to a program that held the terminal is kept with that program, so commands list singly or grouped by the process they were given to, each with the path it took (the user, 2026-12-23: "view that as individual commands or group them by the owned process and have a clear understanding of how things were sent to that process"; one list with a switch, over a flat list with a chip and over a tab of inputs). This closes what P114 left. The deriver has one level per process group that holds the terminal. Before, a far shell's first mark ended the `ssh`, and the far `exit` gave it its status; now marks count for the level they come in. Rejected: a base and one nested slot, which breaks where a recording begins inside an `ssh` or has a gap; nesting by time, which a job in the background gets wrong. The parent is the group's number in the `pid` and `ppid` columns that runs already use, so the index stays at schema 12. The rule's version is not raised either, since that would read every open recording again: closed recordings stay flat, and so does a `ttx shell` begun before the upgrade; an observed terminal still open is read again as far as it is kept. A `ttx shell` had not recorded who held its terminal, so it now writes that into its own recording: group, time and program name, and no more (the user approved exactly these), and nothing while paused. Its place among the bytes is settled by looking before and after each read and by the shell's own marks: back to the shell before its first prompt mark in the chunk, away after its last start mark. Putting it by the look alone was wrong in about half of the runs of a test with a nested shell. A name read as the terminal changes hands can still be the shell's, before the exec, so it is read again at the next output. When one program follows another and the first has ended (`ssh a; ssh b`), the shell is said to have had the terminal between them, since the second does not run in the first (a review showed it, 2026-12-23); both are one line, so what was given to either goes by the first one's number. A far side that marks nothing has no guessed commands under a shell that marks, one that marked still does after `fg` or a gap, and a `ttx shell` has commands from marks alone, as before. What ran on the far side is said to be inferred. Not covered: an `ssh` within the far side is not seen, so its commands join the first's level; a program that neither writes nor is typed to is not named; far marks read in one chunk with the `ssh`'s end can fall to the shell; input that skips the terminal (`ssh host < script`) is not captured, and would be a wider capture to decide on its own; counts and groups are of the commands loaded | leaning | 0 | 2026-12-23 | `crates/ttx/src/front.rs`, tests in `ttx-model`, `tests/it/index.rs`, `terminal.test.js`, [operator](operator.md#what-was-given-to-a-program) |
| P117 | While `ttx` itself holds a terminal (`ttx shell`, `attach`, `exec`, `replay`), the marks that pass through are no commands of that terminal: it lists the one `ttx shell`, whose output still holds the whole. The session's own recording has the commands, with who gave each. This carries decision 27, which left the daemon's copy of the inner terminal out of the index, to the terminal the session was opened in. There each command was listed a second time, with no sender, a sent one with no text, and a far side's with the local directory (seen in a VM, 2026-12-23). Told by the program that leads the group holding the terminal, or for `exec ttx shell` the session, by its name alone: which subcommand it is, is not known. In an observed terminal it can be another member of the group too (`sudo ttx shell` where sudo gives it no terminal of its own), but not beside a relay or once the group marked commands, since a script may leave some other `ttx` running there. After a gap in the process evidence `ttx` is taken to have ended: a session listed twice from there on is better than the shell's own commands listed nowhere (a review showed that loss, 2026-12-23). No evidence is dropped: the bytes stay recorded and searchable. The dashboard says on such a command where its commands are, and links the session when exactly one of those it has listed began in its first five seconds, which is a match by time and not recorded. Not covered: a `ttx shell` on the far side of `ssh`, whose recording is on that host, so its commands stay listed here; a session deleted or expired takes its command rows with it, and the outer terminal keeps only its text; a `ttx shell`'s own recording names only the leader of a group, so `sudo ttx shell` or `exec ttx shell` within one is still listed in both; capture taken from terminals and given back while a session ends leaves no gap, and the outer shell's commands are missed until its terminal next changes hands; another program named `ttx` would lose its rows; closed recordings keep the rows they have, since the rule's version is not raised | leaning | 0 | 2026-12-23 | tests in `ttx-model` and `front.rs`, `terminal.test.js`, [operator](operator.md#what-was-given-to-a-program) |
| P118 | The process that `ttx shell` leaves running to hold a session of the user's shell (`ttx __session NAME --`) is not recorded as a run. It leads a session of its own and has no terminal, so at level `pipes` each such session was also listed as a **ttx exec** run of one command, `ttx __session`. The daemon tells it by its arguments and by the file it runs, which must be the daemon's own `ttx`; where that cannot be told (its event read late, another `ttx`), it is recorded as before. This is no guard against a user hiding a command, who may mute their own launchers anyway. A mute is applied first, so what is started in a muted launcher's session stays unrecorded. **No longer recorded for such a session**: the directory and process it was started from, and its host's wait status. A session given a command (`ttx shell make -j8`) kept its run until P119, since its own recording named only the program. Not taken: hiding such runs in the dashboard, since the command line, the feed and search list them too; leaving the terminal only after the exec, since the daemon learns a process's terminal at its exec and would go on tying a detached session to the terminal it was started in, for pause and private too. Runs recorded before stay until they expire | leaning | 0 | 2026-12-23 | `a_process_that_holds_a_session_is_no_run` and `a_muted_launchers_session_is_still_marked` in `runs.rs` |
| P119 | A `ttx shell` given a command records that command's arguments and starting directory in its own recording, once, and its host is no longer a run (the user, 2026-12-23: "go with storing the command's arguments in the session recording"). Nothing else is added. It is the frame an agent's terminal already writes, so no format or schema changes, and an older reader lists it too. Arguments are kept as a run's are, with what looks like a secret hidden, up to 256 of them, 4,096 characters of each and 64 KiB in all. The command is no level of its own in the deriver: it runs until the session's exit is recorded. The commands given in the session are held by it only where it is a relay such as `ssh`; any other program there is the session's own shell, whose commands have no holder, as before (a review showed the dashboard losing the link to a nested session and misnaming the path otherwise, 2026-12-23). Rejected: making it the shell's open command, as in an agent's terminal, where the first prompt mark of `ttx shell bash` ended it with no exit. A gap does not end it, but its output then has no exact bounds. An older `ttx` is another file than the daemon's, so its sessions keep their run, and so does one recorded to a directory of its own (`TTX_SPOOL`). **Wider than before**: it is recorded at every capture level, and also for a muted launcher, whose session was recorded already but whose run was not; and whoever may read the session may read them. A private session records nothing. Not covered: sessions recorded before have no such command; where a session's first segment expires while it runs, its command keeps no exit, which the run used to have; a daemon newer than the `ttx` beside it would skip the run while that `ttx` records no arguments, which an install of both prevents | leaning | 0 | 2026-12-23 | `what_a_session_was_started_with_ends_with_the_session` in `ttx-model`, `commands_given_to_a_shell_in_a_ttx_shell_are_held_by_its_process`, `a_process_that_holds_a_session_is_no_run` |
| P120 | A script file given to `ssh` on its standard input (`ssh staging < deploy.sh`) is kept with the command where `ssh_scripts` is set, and where the far side is a shell: no far command, or one such as `bash -s` (the user, 2026-12-23, choosing files alone over files and pipes, over a flag on each command, and over nothing; then with `ttx shell`). It closes part of what P114 and P116 left: input that never passes the terminal. A pipe is left out, and nothing says so but the manual: git, rsync and scp run `ssh` with their own protocol on it, and seeing it needs a hook on every read on the host. A file needs none. The daemon has an event at each exec, and `ssh` first read its input about 110 ms after it started (one guest, loopback). **The output is not divided by line, and is said not to be**: `ssh` took a five-line script in one read, and what two of its commands wrote came back in one piece. How: off unless set, and not settable from the dashboard; `ssh` alone; the daemon alone reads the file, for observed terminals, runs and a `ttx shell`. In a `ttx shell` it hands the finished frame to the session's proxy, which writes the recording and keeps nothing while paused; an older proxy answers no. Neither the proxy looking for itself (it looks as it reads output or input, and misses a silent script) nor the daemon's own copy of that terminal (left out of the index) would do. At the exec it takes the process's own open file (`pidfd_getfd`) and does not open the path or the `/proc` link again: a process may hold with `O_PATH` a file it cannot read, and root opening that link reads it (tried in a guest). It must be open for reading, regular, still linked (a heredoc can be a file with no name), on a local filesystem as `mountinfo` says before the file is asked anything, and of the user who ran the command. An overlay is not taken for local: anyone can lay one over a filesystem of their own making in a user namespace, and `fstat` on a file there then waits for as long as they like (found by review and tried). A thread of its own does the reading, and capture waits 50 ms for it at most; until a read that takes longer has ended, no script is kept. At most 64 KiB of text, with the offset it stood at. Nothing where the relay has an option that is not known. The gates are the daemon's to apply, as an exec event is withheld for private terminals alone: paused, untracked and dark ones by the kernel's set just before the write, muted launchers, and rules that keep output out. A run's `ssh` is most often a child of the recorded command, found by a bounded walk of its parents that stops at a muted one. An observed terminal's owner is settled only at its release, so under `sudo` nothing is kept. What looks like a secret is hidden to the end of its line; `arguments` will not do, since it cuts at 4,096 characters and hides one word of `PASS="two words"`. A file with a private key is not kept at all. One frame of a new kind; not searched, never shown to a token. Not covered: other relays; a terminal opened before the daemon started, or a run's command that a restart of it found running; a secret under a plain name; removing one script without its whole recording | leaning | 1 | 2026-12-23 | `a_read_that_does_not_end_is_not_waited_for_and_starts_no_other`, `only_a_far_shell_reading_its_input_is_sent_a_script`, `only_a_listed_local_mount_is_read`, `a_script_given_to_ssh_is_in_the_recording_of_the_one_who_sent_it`, `a_terminals_script_is_not_kept_where_capture_is_off_or_others_have_led`, `a_runs_script_is_not_kept_where_a_rule_or_a_mute_holds_its_command`, `a_secret_is_hidden_to_the_end_of_its_value`; every case above in a guest with the kernel programs loaded |
| P121 | A terminal write that the kernel skips a program at is recorded all the same, or counted as lost (the user, 2026-12-24: "go with fixing the silent terminal loss"). The kernel does not run a program on a CPU where it is already running, as when a task was preempted inside it, and moves only that program's `recursion_misses`. On two CPUs with a terminal printing at full speed that took 21 of 1,200 answers from another terminal, with no gap and no notice. Now two programs run at a write's exit and either does for the other. An exit whose entry was skipped reads the terminal itself, so untracked, private and the level still decide. **Keys read that late are withheld**: the modes may have changed since they woke the reader, so a password prompt cannot be told. If both exits are skipped, the thread's next write or its end counts it. A write is told from the one before by terminal, buffer, length and the number of write calls the task has finished, since a terminal hands every write over in the same buffer (a review showed two losses and a password read under the modes of the write before it, with three skips over two writes). Cost: 416 to 528 ns for a 40-byte write. Rejected: turning preemption off inside the program, which is not possible for all of it; reading `recursion_misses` alone, which says that something was lost and not where. The second link is pinned as `link-on_do_writev`, a name earlier releases remove, so one put back does not leave it attached. Not covered: a write whose three programs are all skipped; equal pieces of one long write, or writes by splice, io_uring or a kernel worker, with three skips over two of them; a write that PPP or SLIP on a pty interrupts with one of its own, which can be recorded twice; what is written without a terminal, whose one program at the exit of `write` is skipped the same way and says nothing | leaning | 0 | 2026-12-24 | `scripts/kvm/skips.sh`: the release before misses answers and counts none, this one has all 1,200; a model of every skip pattern over four writes |
| P122 | What capture costs is measured on a small host and held to limits: 2 CPUs, 2 GiB and a disk of its own, fast or held to 20 MB/s and 200 writes a second, with capture off and on. `bench-budget` on that host fails when one is broken; it is run on request and before a release (7 minutes fast, 30 slow), not on every change. **Loss, in every run and not at the median:** no answer of a `ttx shell` lost, and none of an observed terminal's lost without a loss counted, on either disk; none of an observed terminal's lost at all, except on the slow disk beside a terminal printing 16 MiB every 2 s, where it is counted and has no limit (since P151 none at the median in any load). "Counted" is read for the whole load, so a silent loss beside a counted one is not told apart. **Times, the median of three:** an echo's p99 0.5 ms in an observed terminal with nothing else running and 2 ms under load (0.25 and 0.95 measured; the quiet one 0.43 in a second run, the nearest to its limit); 2 and 4 ms in a `ttx shell` (0.91 and 1.75); a search's p95 beside the burst 300 ms, 500 on the slow disk (116 and 174; 104 and 379 in the second); new text searchable in 500 ms (133), and in 30 s after a burst (10 s); a daemon restart 1 s, 2 on the slow disk (0.19 and 0.62; since P151 the time in which nobody reads the kernel's buffers). New text after a burst was not met at first: 74 to 96 s on the slow disk and 34 s on the fast one, until P152. A shorter rest for an indexer that mostly waits for the disk was tried and not kept: resting as long as the pass ran gave 25 s after a burst, but a search's p95 beside `find` went to 998 ms (205 for the same build without it); three times as long gave 67 s, no better than the runs without it. On a stalled disk the answers of a `ttx shell` can reach the store over half a minute late, so one missing is looked for again for up to 90 s before it counts as lost. Holding loss alone was refused: a terminal that slows down would pass (the user, 2026-12-24) | firm | 2 | 2026-12-27 | `scripts/kvm/bench-budget.sh`, `scripts/kvm/bench-budget-summary.py` |
| P123 | Where the kernel skips a program once, nothing that was to be withheld gets out, and a thread's splices go on being recorded (found while following P121 up; under the user's goal of 2026-12-24 to keep working on issues found). **Private and dark trees, and a rule on a program and what it starts:** a child is marked at its making, and one whose marking was skipped was recorded: 51 of 6,000 commands under `ttx private`, on two CPUs while others made processes as fast as they could. Now two programs mark it, and a process takes the marks it lacks from its parent at its exec and before it makes a child, since both were skipped for 3 of 6,000; where the parent has run no program of its own, from up to seven above it. So a process made before its parent came under a mark takes it when it starts a program, which withholds more and never less. A command already running takes the private mark alone, since a mute is for what is started after it (a review found it cut off otherwise). **A rule on a program, at its exec:** a tracepoint's program is skipped whenever a preempted task on that CPU is changing a BPF map, and what the program wrote was then recorded as the command that started it (335 to 432 of 3,000 beside such a load). The marks are now also made at the exit of `begin_new_exec`, before the program runs. **Splices:** a skipped end left the depth of a splice one too high, and everything the thread spliced afterwards was dropped with no count (19,964 of 20,000 lines). No depth is kept now, a leftover destination no longer stops a plain splice, and buffers are read only while they are in the pipe and hold what this splice moved. Cost: 1.6 to 1.7 us in the two added programs for a process made and started, of some 360 (4 to 5 us more by the wall clock over 30 rounds, within the 5 by which the rounds without hooks differ). Rejected: withholding whatever carries no proof of having been marked, an allocation for each process made. The three links are pinned under names earlier releases remove, as in P121; no such name is left for a further hook. Not covered: the exec or exit event itself where the kernel skips its program, so a command is missing or shown as part of the one that started it, with no count; one splice where a hook at it is skipped, not counted either; a mark where both programs at the making are skipped and the parent is gone before the child's exec, or where both at an exec are skipped; a `sendfile` to another file taken for output, where the hooks at the end of the one before and at its own start are both skipped | leaning | 0 | 2026-12-24 | `scripts/kvm/kin.sh`, `held.sh` and `spliced.sh`: the release before fails each; `muted.sh` for a mute beside a running command |
| P124 | `ttx status` says what the hooks leave out where no recording can (following P121 and P123; under the user's goal of 2026-12-24). It gives how often the kernel skipped the programs at a command's start and end, at a write without a terminal and at a splice, read from their `recursion_misses` when asked, and whether splices are kept at all. It is an upper bound for the host and not a notice: most skipped writes were by commands nothing follows, and a notice every few minutes would say nothing one can act on. Terminal writes, process making and the marks at an exec are left out, having a second program or a counter. Found with it: the installed service keeps no splices, since it may not see the kernel's addresses under the default `perf_event_paranoid` of 2, and said so only in its log. Rejected for now: a second program at the exit of every write on the host, about 50 ns each. Not covered: which command or write was lost | leaning | 0 | 2026-12-24 | `scripts/kvm/spliced.sh`: the count against the kernel's own, over a takeover, and a daemon without `CAP_SYSLOG` |
| P125 | `ttxd.service` lets the daemon see the kernel's addresses, so that what commands splice is kept by the installed service as well (the user, 2026-12-24, choosing the unit over a root helper that hands the daemon the two addresses, and over leaving it; then, shown what it opens, over dropping the capability again). `CAP_SYSLOG` is granted, and `ProtectKernelLogs` goes, since it takes that capability away. What it gives is the addresses, and the kernel log to code that took the daemon over. Such code, with `CAP_SYS_ADMIN`, `CAP_BPF` and `CAP_DAC_READ_SEARCH`, could read the kernel's memory and the journal's copy of the log before. The log is out of the unit's own view: `/proc/kmsg` is hidden, `PrivateDevices` has no `/dev/kmsg`, and `@system-service` leaves out `syslog(2)`. That does not hold against `CAP_SYS_PTRACE`, which reaches `/proc/kmsg` through the root of a process outside the unit (tried in a guest). Dropping `CAP_SYSLOG` once the hooks are loaded would close it, and is not built. Hooks already loaded are not replaced for it, as that would interrupt recordings on every host that takes the new unit: they are loaded anew at the next boot, or when the hooks' program changes, except by a live upgrade, which adds no hook. Not covered: with `live_upgrades`, a host that has these hooks and then hides the addresses again, where the next changed program cannot be staged and the daemon does not start (read, not run); a host that sets `kptr_restrict` to 2, where nobody sees the addresses; `ttx status` says so there | leaning | 0 | 2026-12-24 | `scripts/kvm/services.sh`: the unit before attaches no splice hook; `scripts/kvm/paths.c`, run in the unit's sandbox, reads the log where any of the three is let through; `scripts/kvm/spliced.sh` for what the hooks keep |
| P126 | A recording of an observed terminal states the relay commands it was made under, where they are not the built-in ones, and the command index goes by them (the user, 2026-12-24, choosing observed terminals alone over `ttx shell` as well and over documenting the gap). Until then `relay_commands` reached live detection only: what was typed to an `autossh` added there was no command in the history. A `Relays` frame is the first of each segment; one without it is read by the built-in list, so a default host writes nothing more. By segment, since a restart starts one: a list set back holds, and an index built again agrees with the live one when the early segments have expired. The index's schema and rule version stay, and nothing recorded before is read again. Rejected: a mark at each exec in the host log, for a value that changes only at a restart; the index following the setting in force, where a rebuild would rewrite the past. Not covered: `ttx shell`, whose sessions cannot read root's setting; the older indexer, which passes over the frame and is not corrected later, so `ttx` is installed before or with `ttxd`; a program added that opens a terminal on this host (a local `docker exec`), whose lines are listed for both terminals, as each is recorded; a pipeline or wrapper around a relay (P127 has since taken the wrapper) | leaning | 0 | 2026-12-24 | `scripts/kvm/relays.sh`: fails before; the list set back and set again over restarts, a rebuild that agrees, and the double listing |
| P127 | What is typed to an `ssh` that a script or a subshell runs is listed as commands, on observed terminals (the user, 2026-12-24, choosing one new fact over taking any `ssh` of the foreground group, and over leaving it). When a relay starts in a job that another program leads, the daemon looks at whether its standard input is that terminal, and says so in its exec's frame in the host log. Never what goes through it, and not on a terminal that is paused or private, in a `ttx shell`, or for a command under a rule that keeps its output out. The index takes a group for relayed when its leader is a relay, as before, or a member was seen to read the terminal. A shell runs `$(ssh host ls)`, a completion's too, in its own group with the terminal as input, so a relay in the group of the session's leader, or of one that had the terminal back from a job, marked its commands or said where it is before, does not count; when that member ends, the far side's last command ends and what it said of its directory and marks is forgotten, so the next `ssh` of a loop starts afresh. The rule version stays: nothing recorded before says this, so nothing changes in it. Reading the link holds the file for a moment, and a process that closes it just then leaves the last close to the reader (a socket with `SO_LINGER` waits for its peer; shown, about 2 s each), so the look is taken on a thread of its own and capture waits at most 20 ms in any second for slow ones (P128). Rejected: any `ssh` in the group, which lists lines typed while `git push` or `rsync` runs one that reads a pipe, and would read all history again; reading the descriptor in the exec hook, which has no such wait but replaces the hooks. Not covered: `cat \| ssh h`; `$(ssh …)` in a nested shell that marks nothing and has run no job yet, where a line typed ahead is listed as the far side's; what is typed to a script's `ssh` after facts were lost; a script that is the session's leader itself (`xterm -e ./wrap`); a relay gone, or its input changed, before the look, and after a far side that said where it is, the script's later ones too; the looks of every user while one user's holds the thread, which leaves the fact out and capture alone; a program that starts an `ssh -N` with the terminal as its input and then asks something itself; an `ssh` in a container's own terminal and a wrapper such as `proxychains`, neither run | leaning | 0 | 2026-12-24 | `scripts/kvm/relays.sh`: a script, a subshell, a pipe, a script that asks after its `ssh`, and a substitution, whose line stays the shell's; fails before |
| P128 | A command's output files are opened, looked at, read and let go of off the capture thread (by the repository's rule for files a user chose). Before, a process that held a write lease on its own output file stopped all capture until the kernel broke the lease (`fs.lease-break-time`, 45 s), as often as it liked, and one that removed a large file made capture free it (1.7 s for 16 GB in memory). At the command's start one look finds the paths of its standard output and error and holds the files to read back; at its end another reads them; a third thread closes them. The two looks have a thread each, so a stuck read does not cost the paths, and an allowance of waiting each: 50 ms and 100 ms at once, and as much again in each second. Only the time a look itself takes counts, from 100 µs up; waiting for a CPU has an allowance of its own, 400 ms for looks of every kind together, or a busy host would lose its paths (with one for both, 40% at 200 looks a second and two busy threads for each CPU; now none, and about half at 1000). The looks of P120 and P127 go by the same allowances (50 ms and 10 ms). A file is opened to read without blocking, so a lease is refused at once and the gap stays. An overlay is no longer read back, because it can be laid over a user's own FUSE mount: the output that the kernel missed of a container's command into the container's own files now stays a gap. That is judged by the mount the held file was found through, in the command's own list of mounts or the host's (a sandboxed command's output file is often on a mount outside its box), since a process can put another file with the same number in place of the one the kernel named. Rejected: `pidfd_getfd`, which leaves the last close to the daemon just the same; looking in the exec hook, which replaces the hooks; counting every look; a thread for each user; reading the mounts at each start, 55 µs, rather than at the end. Not covered: a user who keeps every CPU busy makes capture wait for turns as well, up to that allowance; while one user's look is stuck, every user's commands go without paths, or without reading back; the working directory, still asked for on the capture thread | leaning | 0 | 2026-12-24 | `scripts/kvm/slowfile.sh`: what the kernel missed is read back, and a command starting while another's output is under a lease is recorded at once; the second fails before |
| P129 | No look at a user's process keeps capture waiting, whether its program is on a filesystem that does not answer or its memory is locked. Both did. A program run from a FUSE filesystem that had stopped answering stopped all capture as soon as a program was muted, the daemon started with one muted, or the file of a program that a rule names was replaced, because each process's program was asked for its attributes; every comparison of programs now asks for what the kernel already knows (`STATX_DONT_SYNC`), which is enough for the device and inode it goes by. And the environment a terminal's shell was started with was read on the capture thread, which waits for that process's memory lock: about 150 ms at a time for a process of 8 GB that keeps forking, and for ever for one that maps a file again while its own FUSE server does not say that it has what was written to it. That read, and the one that asks whether what holds a `ttx shell` session records it here, are now taken aside as in P128, waited for 10 ms at once and as much again in each second. An environment not read in time is asked for again for some ten seconds, as one of a shell not yet started is; a session's holder not read in time is recorded as an ordinary command. Rejected: an answer kept from the last time, which would tell of another program at that number. Not covered: while one user's look is stuck, every user's recordings go without the environment, and the holders of new `ttx shell` sessions may be listed as commands; a holder that is stuck is not tried in the scenario; copying recordings out of users' own directories, which P130 takes up; a program on a dead NFS server was not tried; the path of a muted program itself is still looked up on the capture thread, and is root's to choose | leaning | 0 | 2026-12-24 | `scripts/kvm/stuck.sh`: another command and another terminal are recorded while a program and a shell of each kind run, with a program muted and a ruled one replaced; each part fails before |
| P130 | A user's recording directory (`TTX_SPOOL`, or a proxy's other one) that does not answer keeps nothing else waiting. One thread copied every user's, and held the lock that deletions, expiry, compaction and marks take while it asked the user's files for anything, so one FUSE directory gone silent, or one proxy with its memory locked, stopped all of those for everyone until it answered. Now the user's files are read first and the lock is held only to write to the store. Everything the copy depends on is asked again under it: that the recording is not deleted, not expired and not a proxy's own to commit, that the store's copy is as long as it was, and that its last 4 KiB are the user's file's too. What a `ttx shell` hands over itself is read the same way before its commit. Each user's share of a pass has a thread of its own, waited for 2 s, and 2 s more from when the store is free, since a retention pass can hold that as long; one that takes longer goes on alone, is said once, and has no second begun beside it. No more than 16 are left waiting. While one is left waiting, a reset, a rebuild of the index and a restart from the dashboard are refused, naming the user: they replace the running process, which cannot be done while a thread hangs in a filesystem, and capture would have stopped by then. The order, the budget of 8 MiB a pass and the caps are as before, except that turns now go by user first, then by a user's directories, that what a late one copies is not charged to a pass, and that the room under the cap is measured again after 2 s. Rejected: `Aside` as in P128, one thread for all users, which one would again hold up; refusing directories on filesystems that are not local, which would drop recordings kept in an NFS home. Not covered: 16 users who are stuck together (one person may have many uids in containers) stop the copying of everyone's, though not deletions, and eight can fill the queue of closed directories, whose rest then stays in the user's own; four stuck commits hold up everyone's commits; a copy and a commit of one user at the same time can pass that user's cap by what each had room for; while a copy hangs, a stopped daemon cannot end completely, so systemd waits out its stop timeout at a restart, and a client that connects meanwhile hangs; a directory that goes silent within seconds of a restart asked from the dashboard is not known yet, and that restart hangs. A FUSE filesystem can do this only if it is mounted for others to use (`allow_other`); locked memory needs no such thing | leaning | 0 | 2026-12-24 | `scripts/kvm/spools.sh`: with one user's directory silent, a deletion and the copying of another user's recording go on, and each fails before; a rebuild of the index is refused and capture goes on |
| P131 | A deletion that finds no room for its note leaves the recording as it was, and asked again takes all it would have taken. A managed recording's `TOMBSTONE` was created and then written: on a full disk it stayed, empty. The recording then read as deleted, the indexer withdrew its text, and a second `ttx store delete` found a tombstone, removed the files and said `deleted`, while the copy its terminal showed, which is found by the proxy that the note names, stayed in the store with the same text. The note is now written beside it and renamed into place, so a write that fails leaves nothing. Where the note is written and the ledger's line cannot be, the tombstone made for it is taken back, since the recording would read as deleted with its files there. An empty tombstone, from before or from a crash, counts as not written (`is_noted`): a deletion asked again is done from the start by what is left of the spool, and a start of the daemon, which empties every tombstoned directory, first notes the proxy that the spool names. The ledger of removals syncs its directory until that has worked once since it was opened, not only when it makes the file, which a full disk could leave made, empty and never synced. Rejected: going on with an empty tombstone and writing the note once the files have made room, since a crash between would lose the proxy for good; bytes held in reserve for deletions, as the user rejected for P96. Not covered: with no byte free a deletion still fails, so it cannot be what makes the first room (expiry can, its markers may be empty); copies left behind by such a deletion in the past are not looked for, and a start notes the proxy but removes no copy until the deletion is asked again; in the moment before a tombstone is taken back the indexer can withdraw the recording's text from the search, and it was not checked whether that comes back before the deletion is asked again | leaning | 0 | 2026-12-24 | `scripts/kvm/fulldelete.sh`: a full 24 MB store, both kinds, then room (before, the failed deletion left a tombstone, and by hand the second try kept the terminal's copy); `an_empty_tombstone_is_a_deletion_whose_note_is_still_to_write`; `a_note_that_cannot_be_written_leaves_no_tombstone`; `an_owned_recording_takes_its_ptys_recording_by_the_daemons_records` with no tombstone, an empty one, and an empty one after a start; `a_deletion_the_ledger_cannot_note_leaves_the_recording_undeleted`; reviewer 2026-12-24: the start and the ledger's line, both taken |
| P132 | A question that a damaged index cannot answer is told so, and that `ttx store rebuild-index` mends it. A search, a list of commands, a page of command changes and an export of one command said only `the history query failed` (P98 left this open), though the worker that reads the index knew. The worker now ends with the indexer's own status for it, 87, and the daemon answers with a fixed text, as it does for an index still being carried over (88); nothing the worker prints crosses. The answer comes from the reading itself, so it can be there before the daily check finds the damage; the notice `index-corrupt` is still only the indexer's to give. Not covered: damage in a page that the question does not read is not seen by it; a zero-length index file is still made anew without a word | leaning | 0 | 2026-12-24 | `a_worker_that_reads_a_damaged_index_says_so_by_its_status`, the real workers on a sound index, one with every page after the first torn, and a file that is no database; `a_question_a_damaged_index_cannot_answer_is_told_what_mends_it` |
| P133 | A command that outlives the raw segment it began in is given its end, where the indexer reads on without a restart. What is known of a command whose first segment expired is what the text log says (P13), and that was written while it ran: `ssh`, an editor or an agent open for days stayed without an end and an exit until the terminal closed, and then took the closing time for its end. Two things were in the way: a segment that expired after the indexer had read it counted as a gap in the evidence and closed the command (now only the kept screen is given up), and what was derived later was dropped for the logged record. The record is now filled and logged again. Only an end that was read is taken: for a terminal's command one that has output bounds, which only its own end marker or exit sets, and for a run's the exit of its own process. A gap also ends what ran, and can leave it the exit of its first process, so an exit alone is no sign. Not covered: a command that was running when the indexer was started again (every deploy). Handing it back to the deriver was built and rejected: a later command's end, an earlier one's, or a far side's could be taken for its own where a marker between them had expired unread, and a `ttx shell` does not name its shell again for the deriver to tell by; a wrong end is worse than none. Also not covered: a command with no markers of its own, one ended by a prompt or by a marker with no exit, how much a run's command wrote where its start had expired, and records closed already with the terminal. | leaning | 0 | 2026-12-24 | `a_command_whose_start_expired_while_it_ran_is_given_its_end` (and an index made anew); `a_command_ended_by_a_gap_is_not_given_that_end` |
| P134 | A run that its user's cap (P81) took before the indexer read it is counted in the `retention-unindexed` notice, which names the limit. The cap has never waited for the indexer, since a storm of commands must not hold the store, and the raw cap's notice left out what the run cap took: with the indexer stopped or behind, commands went without ever being searchable and only their expiry markers said so. What an ordinary expiry by the cap takes, its text logged, stays without a notice: at the cap that is every pass. Not taken: making the cap wait for the indexer up to a hard limit, which would change what it promises. | leaning | 0 | 2026-12-24 | `a_run_its_users_cap_took_before_it_was_indexed_is_told` |
| P135 | An observed terminal is a `ttx shell`'s copy only if that shell's recording had begun when the terminal was first written to, and if it is the process the daemon recorded at the terminal's release where both starts are known; its PID alone does not say so. Why: the rebuild of 2026-12-24 (P100) matched every terminal again, against every PID there had been, and hid 33 of them for good, whose writer's PID a `ttx shell` was given 35.6 hours later; before it, a stamp kept that question closed (P110). How: the match compares the first write with the recording's first frame, both on the monotonic clock of one boot. A copy already marked is taken back, marker first, and read as any other, so no second rebuild is needed: only once it has ended, where the daemon has a record of its owner that names no shell, every shell known by that PID began after the write, and no deleted shell's tombstone names the PID (its text must not come back). Where a time or start is not known the PID decides, as before. Not covered: a terminal first written by a process that got the PID of a shell already gone is still hidden, unless the daemon names another start; a wrong mark stays where the daemon has no record of the owner (1 of the 33), or where the raw or the later shell's recording has expired; `ttx index build` takes nothing back; a terminal nobody typed in has no writer, and is listed beside its `ttx shell` (207 on the test host; P136). Measured there before the change: of 764 marked, 727 are named by the daemon as their shell's, by PID and start, and all 731 others than the 33 were written to at least 1.1 ms after a recording by that PID began; the 33 at least 128,298 s before. | leaning | 0 | 2026-12-25 | reviewer read 2026-12-25: a deleted shell's text could have come back, and the rule was said wider than it is, both taken; `a_reused_pid_is_not_the_proxy_that_had_it`; `a_terminal_hidden_as_a_copy_by_a_reused_pid_is_read_again`; `who_held_a_terminal_is_kept_from_its_owner_frame` |
| P136 | An ended terminal that the daemon's own record names as a `ttx shell`'s, by boot, PID and start, is left out of the index as that recording's copy, though nobody typed in it (the user, 2026-12-25). Why: the match looked only at who first wrote to the terminal, so one with no input was listed and searched beside its own recording; 206 on the test host. How: the record is written as the terminal is released, so an open one is listed until then. It settles terminals indexed long before too, which the PID match may not (P110), since a start names one process. Text already in search is taken out by it, so the recording must hold everything the copy shows: their output is compared byte for byte, less carriage returns, once for each length they have. No input in the copy, none of its raw expired, no raw or text of the recording expired, all of the recording in the index as it is now, and filed under the one user every record of the terminal names. Not asked: that the recording was closed. Only a private one is marked so, and 201 of the 206 end without the shell's exit: a recording kept in a directory (`TTX_SPOOL`) is copied every 10 s, and theirs was gone before the last copy. One that comes to hold it all after its terminal ended is told at the next sweep. Unlike retention's rule for letting a copy's raw go, the process is the one the recording itself claims, so a user can hide their own terminal from search, as by the PID match; not another's. Costs and limits: a copy that shows more than its recording, or has a hole in it, is listed beside it; an index built from nothing reads terminals first, so it holds these copies until the sweep after; a start that was not known, a terminal the daemon did not follow to its end, and `ttx index build` are not covered. The match by who first wrote does not compare, so what such a recording lacks at its end is not in search. Indexing those ends was considered and left (2026-12-25): of 941 hidden copies on the test host 712 show more than their recording, every one of them its exact continuation, and all 712 were kept in a directory; by the process log ttx's own tests started 710 and a script 2. None of the 10 recordings handed straight to the daemon, as is the default, lacked anything. | leaning | 1 | 2026-12-25 | the first rule asked for a close mark that only private recordings have, and matched 3 on the test host; the comparison, run read-only over the live store, matched all 206 (0.3 s); reviewer read 2026-12-25: nothing blocking, the comparison could read past what the index had, taken; `a_copy_nobody_typed_in_is_left_out_at_its_end_by_the_daemons_record`; `who_held_a_terminal_is_kept_from_its_owner_frame` |
| P137 | On a machine that runs ttxd, this repository's tests run in a disposable KVM guest, so that the daemon does not record their terminals (the user, 2026-12-25, after 710 of 712 cut-off recordings in the live store proved to be the tests' own). A cargo runner turned on per checkout, so plain `cargo test`, `just check` and `repo-guard` are all covered; the daemon and what it captures are unchanged. One run of both packages' tests added 94 terminals on the host and none in the guest, in much the same time. Rejected: `ttx private` around the tests, which needs a terminal a person typed at; giving it one with `script` would let any program run under the tests go dark by itself, which it refuses on purpose. A mute, which does not reach terminals. A rule in `ttxd.toml` that records nothing of a named program and what it starts, a new way out of capture for one machine's tests. Not covered: a checkout without the runner, a machine without KVM (the tests run on the host and say so), and `just root-smoke`, whose own daemon needs this host. | firm | 0 | 2026-12-25 | `scripts/kvm/test-runner.sh`; terminals counted in the live store before and after |
| P138 | Deleting one recording goes by the owner records the daemon already keeps in memory, brought up to date first, as a prune does (2026-12-25). Why: each deletion read the whole host log again, 3.2 GB on the test host, and took 17 s. Every look still reads what was added or replaced since the last. When the host log cannot be read whole, a user's deletion of an observed terminal is refused, with that as the reason, as it was before with a wrong one; root's needs no owner and does not look. A managed recording still goes, its owner being known by where it is kept: its terminal's recording stays, as one not recorded yet does, and asking again looks for it. The journal says why; the reply names only what went, and `ttx store delete` says the terminal's was not found only to a user whose own spool of it was still there. Rejected there: refusing, since one damaged host segment would then keep a user from deleting their own recordings for as long as it is kept. | firm | 0 | 2026-12-25 | tests in `crates/ttxd/src/delete.rs`; one deletion timed on the test host before the change |
| P139 | What ttx may lose is eight rules, on one page (`docs/guide/guarantees.md`) that says of each whether it is met; work on speed and size is held to them (the user, 2026-12-26). Capture: (1) no silent loss; (2) terminals lose no bytes (P121, P122); (3) up to `output_max` of a destination is kept whole at any speed, and of more its first and last halves, its last bytes always; (4) every command's start and end is recorded, by a second hook where the kernel skips the first (the user, over counting alone, as P124 has it; writes without a terminal and splices stay counted); (5) a restart loses nothing and a power cut 2 s at most. Retention: (6) every kind has a promised age, 30 days on the test host, and a cap is a safety limit whose acting sooner is a breach, which revises P80's two equal checks; (7) nothing expires before it can be searched, or it is counted (P134); (8) ownership, gaps and deletions never expire (P113). Why: measured read-only on the test host that day. The 4G cap took output at 6.0 days of the 7 set, with 1.5 TiB free. Of 9.93 million destinations 122 were not whole (256 more were alike, in one hour, and look like a test's), 1.17 GiB missing; 108 of them were within what `output_max` promised, and 41 lacked their last bytes, since the kernel's budget is 1 MiB and then 1 MiB a second. No terminal byte was lost. Rejected: output by size alone (as it was, 6 days and less in a busy week) and a true 7 days; the user chose 30 for that host, about 15 GiB there. The shipped age stays 7 days, with a cap to hold it. Not met on that date: 3, 6, parts of 1 and 4, and of 5 the power cut: kept output is not synced until its hour is packed | leaning | 0 | 2026-12-26 | counts of the packs' rows and record headers, and the kernel's counters |
| P140 | What was lost has one total for each cause, in `ttx status` and in the level reply that anyone may read, with bytes for root only (rule 1 of P139). `Tally` in `crates/ttxd/src/losses.rs` counts and does no I/O; a thread of its own saves it every ten seconds as `losses.json`, so capture waits for no disk to say what it lost, and a crash forgets at most those seconds of what the daemon itself counts. The kernel's counters start anew with each load of the hooks: a reading is kept with the boot and the byte map it is of, the difference is added, and an old set's are read once more before it is unloaded. Where no totals were kept before, the first reading only says where counting starts. A destination is short only by bytes of its first and last half of `output_max` that neither the kernel sent nor the file gave back, worked out from the ranges held, kept in memory and handed on over a restart, so that nothing is read back for it; one whose end never came is another cause, and one deleted meanwhile is none. Each loss is under one cause: a crash gives only the bytes its receipts tell of and not the kernel's, and output of uncertain ownership that a full disk took is the disk's. What a gap tells of is counted once that gap is on disk. Hooks skipped stay a line of their own: they are an upper bound, not a count of losses. Rejected: a health notice for each (they expire, and an hour's list hides a slow loss); the totals in the storage reply (root's only, and `ttx status` does not ask for it); a sync of the totals in the capture loop | leaning | 0 | 2026-12-26 | tests in `crates/ttxd/src/losses.rs`, `piped.rs` and `crates/ttx/src/status.rs`; guest scenarios `loss`, `outage` and `short` hold the totals against the recordings |
| P141 | Every hook whose loss nothing else tells of has a second one that the kernel skips for another reason (rules 1, 3 and 4 of P139). It leaves a program out on a CPU where a preempted task is inside the same one (tracing programs), or where one is changing a BPF map (probes and classic tracepoints). On two busy CPUs the write hook alone left out 50,645 of 400,000 lines that small commands wrote, and said so only as a count for the host. Writes: a return probe on `vfs_write` and on `do_writev` beside the `fexit` programs. Starts and ends: `tp_btf` programs beside the classic tracepoints. The first of the two to run records, and a note kept with the task (`TAKEN`) stops the other: by the count of calls the task has finished for a write, by `self_exec_id` for a start, by a flag for an end. An event counts as skipped by the smaller of the two hooks' counts. Losing both takes both reasons at once: none of 4.8 million lines in twelve runs. The return probes are done without, and that is said, where the kernel refuses them; the partners of start and end are required. Links and programs are pinned under names that every release since 2026-12-16 removes, so a rollback leaves none behind. Cost: a small write anywhere on the host takes about 540 ns at level `pipes` in a guest, where one hook was 380 and no recorder 330. P124 had turned down 50 ns for this, before it was known how much a busy host loses. Rejected: two `fexit` programs (up to 2.2% still lost) or more of them; a spin lock or no preemption, which the verifier refuses around the copy; the syscall tracepoints (every call on the host pays); `ksys_write` for the probe (100 ns dearer); `kretprobe.multi`, which the loader library cannot attach; reading a missed end when the task is reaped. Not covered: splices, whose start and end hooks are still single; `live_upgrades`, which goes without all four; what a 32-bit program writes, which the return probes leave to the first hook and the count does not show; arm64, where none of it has been run; a level change forgets how often a probe taken off was skipped, so the count can be low | leaning | 0 | 2026-12-26 | `scripts/kvm/beside.sh` (writes, over a level change and a takeover; nothing twice), `held.sh` (each start and end once while the first hook is skipped) |
| P142 | The first 5 MiB of a destination are sent whatever their rate and however they are written (`OUT_WHOLE`, the head of rule 3 of P139). The budget (1 MiB at once, then about 1 MiB a second, for one writer at a time) is for what comes after, and the cap on each write is gone. Why: of a fast output of 4 MB, 2.95 MB were missing, and 108 of the 122 outputs that were not whole on the test host were within what `output_max` promised. The size is fixed in the programs, not the setting: the map of settings is pinned, and growing it would break taking the programs over; a smaller `output_max` only sends more than it needs, and a larger one is under the budget past 5 MiB. A write is sent in pieces of 64 KiB by `bpf_loop`, 4 KiB where one cannot be, over all of a writev's buffers and of a splice's; one that fails is a gap, and the rest goes on. The ring stays 32 MiB, being pinned too, and wakes the daemon once a quarter of it waits, by an edge-triggered `epoll` (`Nudge`), since the ring itself would end every wait while it holds anything. The ends held in memory join chunks written within 0.1 ms, up to 4 KiB: apart, 2.5 MiB written a byte at a time took more than the 64 MiB there are for the host. Two shared limits stay, on the page: 32 MiB unread, and 64 MiB of ends. Cost: 5 MiB written to a file in memory take 1.7 ms where they took 1.4 without a recorder, by one write or eighty. The verifier follows a loop's body for each range a number carried through it can have, so those are read back as unknown first (`unknown`), and count down. Rejected: a limit passed at run time (above); a bigger ring alone (the budget was what lost); a longer or priority drain (nothing was lost to it). Not covered: the last 2.5 MiB of a longer fast output; `sendmsg` and `io_uring`, which no hook sees; a 32-bit program's `writev`, whose buffers are described in another layout, is counted and not kept | leaning | 0 | 2026-12-26 | `scripts/kvm/whole.sh`: each line of 5 MiB once and in place, in writes of 16 bytes to 5 MiB, writevs of up to 1,024 buffers and one `sendfile`, and six commands at once; written a byte at a time, by the loss totals alone; sixteen at once lose some, counted to the byte; on 2, 4 and 8 CPUs |
| P143 | The last 2.5 MiB of a destination are kept whatever their rate (the tail of rule 3 of P139). Past 5 MiB, an output that is refused by its budget, or that finds the ring more than half full, takes one of 16 places in a map that the daemon has mapped too (`ENDS`, `BPF_F_MMAPABLE`). Its writers copy each byte to its offset modulo 2.5 MiB, so a place always holds the latest ones, and the daemon reads it once: when the output ends, when it stops, or when less than 64 KiB came between two looks. Neither side waits in the kernel: a writer counts itself in and then looks at the owner, the daemon changes the owner and then waits up to 20 ms until none is counted. A writer held up while the others go once around leaves later bytes alone, and says from where on the place is whole; a write that went elsewhere shows as fewer bytes than the offsets tell, and nothing of that place is read. The middle that is written over is what `output_max` leaves out anyway, and is no longer counted as lost. Which place an output has is in the word that hands out its offsets, so one atomic step settles both. An exhaustive model of two and three writers, a second output and the daemon found one case of stale bytes that no guest run had shown, and none after the fix. Cost: 42 MiB of kernel memory while the programs are loaded. A place taken by an output nobody follows any more is freed at the next look. Rejected: a faster budget (the ring is shared, and a `cat` of a large file fills any); a ring that overwrites (one fast output would take the others' bytes); a place for each output (2.5 MiB each); a spin lock, which the verifier refuses around the copy; the daemon handing places out (too late for a fast output); a BPF arena (newer kernels only). Not covered: a 17th fast output at once, and more than about six starting in the same instant, whose first 5 MiB still share the 32 MiB ring, both counted; `live_upgrades`, which goes without places; two writers of one output, where one is held up at the moment it goes once around or the place is read, can leave the end short, and that is counted; an `output_max` above 5 MiB, whose longer end is read once a second; a power cut, which takes what is only in memory (rule 5) | leaning | 0 | 2026-12-26 | `scripts/kvm/ends.sh`: each line of both ends of 64 MiB once and in place, in writes of 16 bytes to 64 MiB, writevs and one `sendfile`, sizes just past the limit, four writers of one output, three restarts of the daemon meanwhile, six at once; 24 at once lose some, counted to the byte but for lines cut in two; on 2, 4 and 8 CPUs |
| P144 | Everything has one promised age, `retention.promised_age` (`--promised-age`, default 7d, zero promises nothing), and a cap is a safety limit that is told of only where it took something younger (rule 6 of P139). It removes nothing. Why: the test host's output cap acted nearly every minute, with a `retention-output` notice each time, and none said how far back output still reached. A kind is promised no more than its own maximum age, output no more than `output_max_age` too. How: each pass notes, for each kind, the youngest that a limit on size took and which limit (`Capped` in `crates/ttxd/src/reach.rs`, a core that reads no clock or file); the youngest ever is kept with the loss totals in `losses.json`, so all that is younger is held, and the promise holds again by itself once that is older than the age. `ttx status` says how far back each short kind reaches; a `retention-reach` notice, in the journal too, says it at most once a day for each. It takes the place of the per-pass `retention-output` and `retention-text` notices, and what a cap takes past the promise is said nowhere. What ages take, what went unindexed (P134), the host log's cut and the free floor are told of as before. The shipped `output_cap` is 10G, over twice a busy week measured here, so that its own 7 days hold. A terminal's copy whose `ttx shell` recording is held is no breach. Rejected: working the reach out from what is in the store (an idle week reads as a breach, and each look walks it all); a file of its own beside `losses.json`; a notice for each pass; a cap that waits for the age (then the disk is the limit); setting it from the dashboard, which nobody asked for. A run's text goes with its record (P91), so a limit on records is noted for both. When counting began is kept too, and status claims no more than that. Not covered: what was taken before this version; limits for each user show as the worst of them; segments marked by their last write, so one that was long open counts as young as its end; an older daemon forgets the reach at its next save, and counting begins again; a clock that ran ahead and was set right leaves its breach dated then | leaning | 0 | 2026-12-26 | `scripts/kvm/promise.sh`: a small output cap is said to have broken 7 days, with its name, over a restart and not again in a notice, and a store within its caps says it holds; unit tests of each limit in `retention.rs` and `thin.rs` |
| P145 | What a command writes is on disk within about a second, whether or not it has ended (rule 5 of P139). One thread, `ttxd-outputs` (`crates/ttxd/src/piped/writer.rs`), alone writes every `.out` and the lines of `ends`; capture (`piped.rs`) keeps the offsets, hands over bytes and does not wait. Why: the last half of an output, and all of a small one's file, was in the recorder's memory or in the page cache until the command ended, so a power cut took minutes of a long command. All that comes is appended, so a file grows to three times what is kept, is then rid of its middle by a new file put in its place, and once more at its end. A round of syncs comes at most a second after the first byte that waits; what became of an output is said only after it. The places of P143 are looked at each second and what they hold is taken, a writer being in them or not, and synced at once. More than 32 files in a round are put on disk by one `syncfs`: with a sync for each, a disk of 200 writes a second took 6 seconds for a thousand files, and three times as many commands went unrecorded; it also writes what others have waiting on that filesystem. At a start, what a crash left without an end gets one where it stops (`Cut`) and is counted; a damaged file is said and left. A checkpoint has the length of the file and no bytes, so an older release goes on by appending. Rejected: a second thread beside capture's own writes (two owners of one file race); a journal for the store or a file for each tail (a new kind of file to read, pack and expire); punching out the middle (not on every filesystem); reading back in the writer (a user's file can make it wait, P128). Not covered: disks that say a write is durable and lose it; an output for which none of the 16 places was free; a disk whose round takes longer than a second. An output that never stops costs about 3 MB of writes a second. On that slow disk at 4,000 short commands a second, capture's own syncs of run records wait for the round, and about a third more commands go unrecorded than before (8,000 to 11,000 of 54,000, from about 7,000): P146 takes those syncs off the capture thread. In the budget's bench on that disk, two runs each, the search index caught up within two minutes after a restart under load in 2 of 6 tries, where it was 4 of 6; the limit of 30 seconds was not met there before either | leaning | 0 | 2026-12-26 | `scripts/kvm/powercut.sh`: a guest cut off four times on ext4 and on btrfs loses under 1.2 s of any output, and what it kept is found by a search; `whole`, `ends`, `short`, `restart`, `loss`, `outage`, `slowfile`; unit tests in `writer.rs` |
| P146 | Capture does not wait for the disk (rules 2 and 5 of P139). Each second it flushes what it wrote to the kernel and hands copies of the open files, as one round, to a thread, `ttxd-sync` (`crates/ttxd/src/disk.rs`), which puts them on disk: notes of what a search must not find, then the files, then the `closed` markers of runs that ended. One round runs at a time, and what comes meanwhile waits for the next (`crates/ttxd/src/store/durable.rs`). What a round holds counts as kept, and `synced_ms` moves on, only once it ended well; one that failed begins an outage, whose gap goes into every recording it held, closed ones too, and no run is sealed before its files are on disk. Why: the recorder reads the kernel's buffers on the same thread, and a second of syncs on a busy disk filled them. On a disk of 200 writes a second, in a phase of about 43,000 short commands, the commands that went unrecorded were 7,200 to 9,700 before and none in five runs after; with another program writing 5 MB/s beside it, 10,000 to 17,000 and none; with one that writes faster than the disk can, 19,400 to 23,000 and 1,600. A start after a crash puts the whole filesystem on disk first, since what a killed recorder wrote may still be with the kernel alone, in files the new one never opens: a recorder killed 4 s before a power cut lost 60 lines of a terminal in three of four runs before, and at most 4 after, which it had read and not written. Past 4,096 waiting files capture waits after all, or a flood would use every descriptor. An outage and a clean stop wait too. Rejected: one batch of syncs on the capture thread (enough on a quiet disk, lost as much again beside another program); handing these files to `ttxd-outputs` (its rounds would wait for these, and an output's end for both); `syncfs` alone each second (writes what others have waiting even when two files changed); no syncs at all (rule 5). Not covered: a disk whose round takes longer than a second makes what a power cut takes longer by as much; a recorder killed after a round failed and before it wrote the gap forgets that loss; a note refused once by the disk is tried again, and the kernel may then say it is there; a command whose end is being written as the recorder is killed can be left without the line that ends its empty standard error; a clean stop during a deletion leaves markers to the next start, dated then; what 1,600 commands are lost to beside a program faster than the disk is not known | leaning | 0 | 2026-12-26 | the budget's bench on a disk of 200 writes a second and 20 MB/s, alone and beside a program that writes; `scripts/kvm/powercut.sh`, now with a killed recorder; `outage`, `loss`, `restart`, `fulldelete`; unit tests in `disk.rs` and `store/tests/durable.rs` |
| P147 | A run's text is synced once, about 45 seconds after the run closed, and only then is its raw free to expire. Until then the index and the text are with the kernel alone, and nothing vouches for them: the text's seek index is empty, its lengths are in `confirming`, which nothing reads, and there is no `rendered` marker. After a power cut or a restart the run is read again from its raw, which rule 5 has on disk; what survived of its text is taken up to the first frame that is missing, cut or zeros, but only in a segment that nobody synced, and never within what `confirmed` holds. Any other damage is told as before. A segment whose sync fails is cut back to what is confirmed, and logged again from the raw: the kernel tells of a failed write once, and a second sync of the same file would end well. Why: a run was synced each time the indexer looked at it, 8 to 10 syncs for a command that wrote 60 bytes, and the file system's journal wrote more than all the text and the index together. The kernel writes what is 30 seconds old by itself, many files at once, and a sync after that has little left to do. The text of a run whose only segment is still open is not synced at all, since nothing of it can expire. Retention syncs a marker before it lets raw go on its word, and raw stays where the marker was withdrawn meanwhile. At most 4,096 runs wait, and one round of settling stops after 200 ms (`crates/ttx/src/indexd/unsettled.rs`). Rejected: one `syncfs` for all that wait (writes what others have waiting on that disk); a directory of drafts, renamed when done (another state to read, seal and delete); keeping the text in memory; throwing away a damaged text whole (it may hold what the raw no longer does); asking the kernel to begin writing a second after capture (11% fewer bytes on ext4, 5% more on btrfs); one transaction of the index for several runs (at 20 runs a second a pass has two of them). Terminals are synced as before. Not covered: if the kernel fails to write a file by itself within the 45 seconds and lets go of it, the sync may not say so, and the marker then vouches for text that is not there; a run that expires by a cap within its first 45 seconds goes with its text not marked, and is counted as unindexed | leaning | 0 | 2026-12-27 | bytes that reached the disk for 600 small commands in 60 s and the 90 s after, in a guest, together with P148: ext4 261 MB before and 142 MB after, btrfs 708 MB and 101 MB; `scripts/kvm/powercut.sh`; unit tests of eight kinds of damage to a waiting text, for open and closed runs |
| P148 | Runs are packed together: all that one pass finds for one hour's pack go in shared transactions, up to 1,000 outputs or 8 MiB each, with the markers of what was packed in the same one. A file goes only once the transaction with its row is on disk, as before; a transaction that fails is tried again run by run, so that one bad run holds up no other. Why: each run had a transaction of its own, and SQLite syncs four times for each: 2,446 syncs for 600 commands, now 16. Rejected: packing less often (small files stay longer, and each costs an inode and a block); SQLite's WAL for packs (two more files beside each, and packs are read where they lie). Not covered: a pass that packs a backlog holds a pack's write lock for a whole transaction, up to 8 MiB | leaning | 0 | 2026-12-27 | the measurement of P147; unit tests in `crates/ttx-log/src/packs.rs` |
| P149 | The output of a command that a new recorder cannot go on with is counted as `output-end-unknown` (rule 1 of P139). It was marked in its recording (`Cut`) and in the restart notice, and in no total: a deployment that replaced the kernel programs cut 16 running commands here, and `ttx status` said nothing was lost. Every destination that ends without the kernel's end is counted now, but for four that are no loss: its run was deleted, its command was followed for the day that is promised, the capture level was lowered, or something else already counts it. So a stop that cannot hand its commands on counts them too, and so does a privacy stop, which nobody asks for. Bytes of such an output known to be missing go with it, and not under `output-cut-short`. An `ssh` that started more than a second before the recorder was back is counted under `scripts` too, and takes none of the 16 places for those still to be looked at (P120): the first restart with these totals filled them with commands that were already too old, and said nothing of those. Rejected: a cause of its own (what is lost is the same, and the restart notice says why); following on over a replacement, which needs the old programs' offsets in the new ones' map. Not covered: replacements before this version; a command that had written nothing and whose handoff could not be read, of which no file tells | leaning | 0 | 2026-12-27 | `scripts/kvm/restart.sh`: a command running over a change of `output_max` has the mark and is counted once; the same by hand over a real replacement of the programs; unit tests in `runs.rs` for each reason a handoff is refused |
| P150 | Capture does not wait for a write either (rules 2 and 5 of P139; P146 did this for syncs). The recorder's thread puts what it writes to terminals, to the host's log and to the records of commands in one queue, in order, and a thread, `ttxd-write`, writes it, neighbours in one file joined up to 1 MiB (`crates/ttx-log/src/queue.rs`, `Scribe` in `crates/ttxd/src/disk.rs`). A round of syncs waits until the queue has written what the round is to vouch for, and so do a clean stop, an ended recording before anything else may treat it as finished, and an answer that says a prompt was typed. Past 64 MiB capture waits after all. The first write the disk refuses fails all behind it until the outage has dealt with them, so no recording goes on past a hole. Why: on ext4 a `write` waits while the journal commits a block that the file changes, seconds on a disk of 200 writes a second. The recorder read the kernel's buffer on the same thread, and beside a terminal printing 16 MiB every 2 s it lost 11 to 35 MB of terminal output in each run of 80 s, all counted. The receipts, which tell a new recorder what a killed one had read and not put on disk, moved to `/run` for the same reason, as a file with a window for each second still in hand; an older file in the store is read once more at the first start. A deletion's checkpoint goes through the queue too, and is written in place: a full disk leaves the counts of before. Rejected, each measured: only the receipts in `/run`; larger buffers; both (no gain, since one write waits for each commit whatever its size). Rejected without a build: a larger kernel buffer (moves the limit, and memory is held for good); a spool in `/run` replayed after a kill (a second format, and `/run` is small); writes and syncs on one thread (a sync would hold up the writes). Not covered: a recorder killed while the disk does not answer loses up to 64 MiB more than before, of which terminals' bytes are counted from the receipts; a refused write is seen up to a second late, and all of its round counts as lost, though some may be there; an older version started after a kill finds no receipts it can read and says the loss is unknown, as does a store mounted again within one boot; capture still makes directories and lists one itself when a recording begins; a full `/run` is taken for an outage; a clean stop, whose syncs were still on the recorder's thread: beside that flood on that disk 8 of 19 restarts lost 0.2 to 31 MB, counted, against 6 to 54 MB in each of 5 before (P151) | leaning | 0 | 2026-12-27 | the budget's load on a disk of 200 writes a second and 20 MB/s, two CPUs: beside the flood, output lost in 1 of 18 runs (2.4 MB) and with searches in none of 19, where 8 of 10 lost 1 to 28 MB before; on the fast disk nothing is lost before or after, and the recorder used 757 ms of CPU for 637 in 14 s of the flood; `outage`, `powercut`, `restart`, `soak`, with recorders killed and older versions started between; unit tests in `queue.rs`, `disk.rs`, `receipts.rs` and `store/tests/durable.rs` |
| P151 | Told to stop, the recorder goes on recording until the disk has caught up (rules 2 and 5 of P139). It hands over rounds of syncs one after another until one is done, less than 300 ms of what was recorded since is not on disk and no more than 1 MiB of commands' output waits, for 10 s at most, and only then stops reading and does its last sync. Why: that sync first had to write all that waited, up to 64 MiB, and then put it on disk, seconds in which nobody read the kernel's buffer, and beside a terminal printing 16 MiB every 2 s it ran over. Nothing changes for what a stop leaves behind, and on a disk that keeps up it takes one more round. What is done each second is still done each second: only the rounds come sooner. A reset, which removes what would be waited for, does not wait. An error while it waits does not keep the stop from being made. The daemon's last line says how long it did not read. The limit on a restart in P122 is held for that time and the start after it; the whole stop is measured beside it, without a limit. Rejected: leaving the last sync to the next recorder (a write waits for the file system's journal as a sync does, and a stop without a next one would leave 30 seconds to a power cut); reading on into memory during the last sync (what is read must be written too). Not covered: a disk that does not catch up within 10 s, where the last sync takes as long as it takes, and what the kernel's buffer cannot hold meanwhile is counted; a burst that fills the kernel's buffer within the few hundred milliseconds of a restart, which is counted too; a second recorder starts only once the first is gone | leaning | 0 | 2026-12-27 | the load of P150 on the slow disk: one of 35 restarts lost output (1.1 MB, counted), with stops of 0.3 to 9.5 s, whose last 0 to 176 ms nobody read; before it 8 of 19 did, up to 31 MB; with a bound of 5 s one of 12 lost 10 MB once it was over, and another 3 MB at some other time; unit tests in `store/tests/durable.rs` |
| P152 | New text is searchable within 30 s after a burst on both disks of P122, where it took up to 96 s. Two changes. **(1) A long rest is cut short for what has gone quiet** (`Rest` in `crates/ttx/src/indexd.rs`). The indexer rests ten times the length of a pass, 60 s at most, so that a growing recording gathers more for one visit. One that has ended gains nothing by waiting. During a rest the indexer now takes down each second which recordings the kernel names, and visits one not named for 3 s once the rest has been as long as the pass before it, or 3 s if that is less. For another such visit in the same rest it must be quiet for twice as long, so there are at most a few. Everything else waits for the end of the rest, which early visits do not put off. Early visits leave out other terminals that the host's log speaks of (they are busy, and get their own turn) and any scrub of the index. After a pass that replayed the host's log the whole rest is kept. **(2) The index's write-ahead log is copied at 32,000 pages (128 MB), not 8,000** (P109). The backlog of a 121 MB burst writes 100 to 230 MB of log, so it was copied four to six times while the backlog was read, and on 200 writes a second those copies took most of the time. Costs: the log is cut back to 64 MiB and grown again each cycle; a power cut can take four times as many of the index's last commits as P109 says, which are read again from raw or the text log; up to 128 MB of log to read when the index is opened after a kill; one copy took up to 6.8 s on the slow disk. Rejected, each measured on the slow disk: resting only as long as the pass (a search's p95 998 ms); three times as long (67 s); a rest of 15 s at most (31 to 44 s, p95 up to 1,125 ms); 16,000 pages (17 to 30 s); 100,000 (9 to 18 s, for a log of 400 MB); a larger log only between the slices of a backlog (24 to 30 s: the copy at the end held up the next recording); waiting out the whole length of a long pass before the first early visit (up to 40 s). Rejected without a build: copying on a thread of its own, which needs a bound of its own. Not covered: a terminal written to at least every 3 s after a burst (a spinner, `top`) waits for the end of the rest, up to 60 s; a pass longer than about 25 s, or an early visit spent on a pause just before the end | leaning | 0 | 2026-12-27 | three runs of `bench-budget` on each disk, on a busy host: after a burst 6 to 18 s on the slow disk and 7 to 11 s on the fast one, after `find` 16 to 19 s and 2 to 6 s, after a restart 6 s and 1 to 4 s; no answer lost; a search's p95 beside `find` on the slow disk is at its limit of 500 ms and not safely under it (medians of 408 and 527 in two runs), but better than before: nine runs of each build side by side, six guests at once, 713 ms against 953; unit tests of `Rest` in `indexd.rs` |
| P153 | A command's id is its own (rule 1 of P139). It was the kernel's time of the command's first exec, and two commands started on two CPUs at one reading of the clock got the same one. The kernel then followed the output of one and refused the other's, which `ttx status` counts as `output-unfollowed`; but a reader finds output by the id, so both commands showed what the one had written, and nothing said so. On the test host's CPU the clock moves in steps of 10 ns, which makes an equal reading about ten times as likely as steps of 1 ns would: in 900,000 commands (nine hours) 13 pairs shared an id, one for each output counted as lost in that time. Now the id is the time or, where that is taken or passed, one more than the last id given (`command_id` in `crates/ttx-bpf/ebpf/src/main.rs`, one compare-and-exchange at a command's start). It is never below the time, so comparisons with times hold, and no stored format changes. The last id is not kept over an upgrade: ids start from the time. Rejected: a counter or the CPU's number in the low bits (an id could fall below its time, or two could still meet when a program is preempted), and trying again only when the kernel refuses (a command whose output has no place to follow could still share an id). If eight other commands pass one while it takes its id it keeps the bare time, and a tie is refused and counted as before. In guests of 8 CPUs starting commands as fast as they can: 7 ties in 343,000 before, none in 703,000 after. Pairs already recorded stay as they are: which of the two wrote the output is not in the recording. | firm | 0 | 2026-12-27 | `reads.rs` tests; guest runs above |
| P154 | A worker (the indexer, a search, an export) starts without a copy of the daemon. Each was forked from the daemon so that its sandbox could be entered between fork and exec, and a fork copies the page tables of all that is mapped: 270 MB of its own and 220 MB of kernel rings, 13 ms for the daemon and as much again for the child to throw them away. One open dashboard asks for new commands after each indexer pass that changed one, about three times a second on the test host, and that alone was some 9 % of a core. Now `sandboxed` (`crates/ttxd/src/indexer.rs`) starts this program again with nothing between fork and exec, which copies nothing, and that process enters the same sandbox in the same steps and becomes the worker (`enter`, first in `main`). It is still so that the worker's program never runs outside the sandbox; what differs is that a sandbox that cannot be entered, or a program that cannot be run, is told by exit status 89 or 90 and not by a failed start. A worker whose daemon died before it asked to die with it now ends as well. `just check-sandbox` runs the tests that need a namespace. Cost: each start is two program starts, so the host log keeps one frame more for each. Not covered, as before: a daemon that restarts in place between a worker's start and its asking to die with the daemon leaves that worker running, since the process id is the same. Rejected: `MADV_DONTFORK` on the rings, which leaves more than half of the copy; one long-lived worker for each watch, which helps only the watch and needs a protocol; asking less often, which makes new commands appear later. | firm | 0 | 2026-12-27 | profile, tests, live before and after |

## P77 clearing the store

The user asked (2026-12-05) to clear a day from the dashboard and for "a button for wiping
the whole data set and starting fresh"; offered deletion of every recording or a reset of the
store, chose both, and for the reset chose to keep access state over removing everything (as
the wipe by hand of 2026-11-28 did).

- **A day, and everything, are a prune.** `started_since_ms` and `started_before_ms` on the
  prune request choose recordings by the time in their ids, in place of an age; everything is
  every recording that started before now. Nothing new deletes: tombstones, packs, the index
  and labels follow as for any deletion, and what is still written is left and counted.
- **A reset is done at the start, not in the running daemon.** Nothing in the store is open
  then, so nothing holds what is removed: a marker (`reset`) is written and synced, the
  daemon stops as on a signal, and the start removes every entry not on the kept list, whole
  and by name, then the marker. Cut short, the next start does it over.
- **The daemon starts itself again** (exec of its own image with its own arguments), since
  the unit it runs in here does not restart what exits (`Restart=no`, a transient unit):
  exiting would leave nothing capturing.
- **A kept list, not a removed list.** A name the list does not know goes: fresh means
  nothing recorded is left, and a new kind of recorded data is not kept by oversight. The
  cost is the other oversight, a new file of access state removed until it is added.
- **What says where capture left off goes too** (`clean-stop`, `pinned-object-id`,
  `drop-checkpoint`, the receipts): they are about recordings that are gone, and without them
  the start replaces the pinned set after draining it, as after an unclean stop.
- **It never keeps the daemon from capturing** (reviewer, 2026-12-05): a stop that fails is
  told and the daemon starts again all the same; an entry that will not go is told and left,
  and the marker goes either way, so a reset is done once and never over what is recorded
  after it; a marker that could not be made durable is taken back.
- **Known, and left.** A running `ttx shell` is mirrored again whole from its spool, and
  with a spool kept on disk every session still in it, deleted or expired before or not (the
  tombstones are gone); keys name sessions that are gone; the record of who asked is the
  journal's alone; the configuration is read again at the start, so one broken since stops
  the daemon.
- **Not verified here.** The stop, exec and start against real capture needs root: unit
  tests cover what is removed and kept, and who may ask.

## P76 what held a terminal

Chosen by the user (2026-12-05) over two guesses from input, both built and both wrong on
the live store: "input was written to it" (of 3,807 observed terminals 2,611 had input, all
but one from a test thread, the `ttx` proxy or a test's tmux) and "eight writes of a key's
worth" (right on that store, 1 of 3,807, but a rule about typing, not about what the
terminal is; the user: "trace the TTY's ownership to interactive applications such as
terminal multiplexers, ssh with interactive shells requested, terminals like kitty,
alacritty").

```
pts16 < script (on pts11) < kitty        whole, kitty          interactive
pts9  < sshd-session                     whole, sshd-session   interactive
pts22 < harness (on pts30) < ?           not whole             not judged
pts50 < node                             whole, node           not interactive
```

- **Where it is kept.** A frame on the terminal's own segment, not a field of `Owner` in
  the host log: `Owner` is written only at release and only where every leader was seen
  taking the terminal, so a terminal that outlives a restart of the daemon, one still open,
  and one released in an outage would have none (skeptic, 2026-12-05). Like the state, it
  heads each later segment, so it outlasts the expiry of the first.
- **Names, and the verdict where the list is.** The frame holds the programs' names, so a
  list that was wrong reclassifies what is already recorded; the list is the daemon's,
  `interactive_programs` in `ttxd.toml` (the user, 2026-12-05; default `live::INTERACTIVE`),
  read at start like `relay_commands`, and the listing serves the names with the verdict.
- **When.** Asked as input reaches the terminal: only a write to the master shows who holds
  it. A terminal never written to has no frame and is not judged. A walk that reached the
  end is not replaced by a later one that did not (the holder may exit first).
- **A holder no event named.** sshd's child for a login and a multiplexer's server fork and
  never exec, so the model has not seen them: the writer of a master the model does not know
  is read once from `/proc`, as the processes found running at start were (reviewer,
  2026-12-05). The reader takes the first walk recorded whole, else the last that was not.
- **Not built: the multiplexer's client.** A multiplexer server is on no terminal, so the
  walk ends at it and its panes are interactive whether or not anyone is attached; a test
  that drives tmux reads as interactive (78 such panes on the live store). Following the
  server's socket to an attached client's terminal needs the socket scan (`Sockets`, a walk
  of every process) off the byte path, and `tmux send-keys` typed at a real terminal would
  still read as attached. Revisit if those panes are found to matter.
- **Not separable by name.** A terminal in an editor or a browser is held by `node` or
  `code`, as a test harness's is.

## P59 stories

As the user would meet them:

```sh
# another program, holding nothing
ttx access request testing --bits rx "run the test commands"   # waits

# the owner, in any terminal
ttx access approve 4F7K     # prints the request; touch the key
# or Approve on the dashboard's Access page
# or typed at any ttx shell, with no key

ttx access                  # who holds what, and what is waiting
ttx access revoke claude    # every key and token of that holder
```

Today, read from the code on 2026-11-29 and not run: a token is revoked by
its id, one at a time; only a key made with `--may-request` may ask; the owner
finds a request by running `ttx key requests`; the dashboard lists keys,
tokens and their recent uses and changes nothing but a key's expiry.

## P71 prompt

Chosen by the user (2026-11-29), shown the skeptic's read of P60: "I would
like to make ttx tokens and issuers seamless and make a ton of sense. If I
don't have a registered key it should naturally ask for the password to
interact with the daemon as root". Asked whether the prompt is a fallback
behind typed at a `ttx shell` or replaces it, they chose "Password replaces
ttx shell"; asked for which commands, shown that the owner's `ttx send` then
takes a touch for each line on this host, they chose "Everything".

```sh
$ export TTX_TOKEN=$(ttx token issue --session testing --bits rx claude)
[sudo] password for you:        # a touch, where sudo asks for one
$ ttx send testing "cargo test" # with TTX_TOKEN: no prompt
```

Read in the code, nothing run: root may already issue for any session
(`issue_target` in `crates/ttxd/src/server.rs`, recorded as root), and `ttx`
already reaches the daemon through `sudo ttx __root-relay` for what root
alone may do (`crates/ttx/src/cli.rs`). Twelve checks in the daemon ask
`typed_by_hand`; `crates/ttxd/src/keyboard.rs` is 1,712 lines behind them.

What it reverses: P61 set sudo aside as "a touch on this host only, and the
record says root". What it closes: the alias, startup file and `PATH` ways
from `x` to a typed command (P70 skeptic), since nothing typed is a proof.

Open, not asked of the user yet:

- Through sudo the record says root, not which user asked. Saying `admin`
  and "password" takes the relay telling the daemon whose command it was.
- A user who may not use sudo can do none of these until the touch (P63) is
  built, so the touch comes next in P65.
- Where sudo keeps a ticket or asks nothing, no person is shown. True of
  `sudo ttx token issue` today.
- Root through the relay reaches every user's sessions; the user's `ttx`
  must still name only their own.
- What `ttx shell` is still for once it proves nothing: a managed recording
  and a session to send to.
- Gone past the skeptic: see below.

## P71 skeptic

Read by the skeptic (2026-11-29, in the code, nothing run). The position
stands; the first step as first planned (send these commands through the
relay, and have the daemon take root alone) does not:

- The relay is a pump of bytes (`crates/ttx/src/relay.rs`): the daemon sees
  uid 0 and no asker. Root's branch at most of these checks means every
  user, not the owner: a prune by age prunes everyone's, history is
  `HistoryScope::All`, delete and export skip the owner, issuing drops the
  uid and `ttx` checks on its target, an issuer needs `--uid`, and every
  record says uid 0. So the one function of P70 gives back who is acting
  and on what proof: for a pinned root caller that is the configured `ttx`
  run as `__root-relay`, the asking user is the one sudo names, and the
  user's own branch runs. The record then says `admin` and sudo, which
  settles the first open item above.
- The checks are ten in the text and about twenty calls: history with no
  token (search, commands, their watches) asks too, so under P71 a search
  of your own history prompts. Not yet put to the user.
- The proof is as strong as the host's sudo: where it keeps a ticket or
  asks nothing, a program on the same terminal passes with no person, which
  typed by hand refused. `ttx status` says so when `sudo -n true` passes.
- A send with no token issues and revokes, each its own sudo: two prompts.
  The relay is chosen for each call, and revoking your own token needs no
  proof.
- The relay is off under `TTX_SOCKET`, which every test sets, and
  `root-smoke` types its tokens in tmux: both change with this.
- A new `ttx` against an older daemon would get root's reach: it relays
  only once the daemon says it knows the asker.
- Stays: `keyboard::exe_id` (the caller's program), `ctty_of` and the
  proxy's attestation for `ttx private`, pause and untrack. Not traced:
  whether those read the sticky taint.

Order within the step: the daemon takes typed by hand or the relay with its
asker, and runs the user's branch for both; the client relays; `root-smoke`
passes on the new way; typed by hand becomes a refusal; `keyboard.rs` goes
after.

Built (2026-11-29), unit tests only, nothing run through a real sudo: the
daemon takes root's `ttx __root-relay ttxd-as-user` for the user in its
`SUDO_UID` and runs that user's branch, or refuses every call where it
cannot tell whose it is; a refusal for not being typed by hand says sudo
would do; `ttx` then runs the command again with that one connection through
sudo; the proof is recorded as `sudo`. After the reviewer: an end the daemon
cannot attribute is no one's and never root's; the refusal's mark survives
the client's rewording; a command that starts a terminal is not run again.
Not built: the warning in `ttx status`; `root-smoke` on the new way; the
retry inside the call instead of the whole command. Not checked: that sudo
sets `SUDO_UID` over one the user passes.

Typed by hand is gone (2026-11-29, the user: "let's assume it does and push
and continue", the touch not yet tried by them): every check that asked it
refuses a caller sudo did not let through, wherever typed. With it went
`keyboard.rs` but for the program a process runs (`program.rs`), the
proxy's `KEYBOARD` and `INPUT_FROM` questions on the daemon's side, the
socket-connection probe, and the use of `[attestation] terminals`, which is
still read so an older `ttxd.toml` loads. A refused command now runs again
once, through sudo from the refused connection on, so `ttx issuer create`
asks its question once. `root-smoke` checks the refusal and root's issue;
it cannot reach a user's own `ttx` through sudo, which is off under
`TTX_SOCKET`. Changed without being asked: `ttx token issue` no longer
defaults to the terminal it is run in (`--session` names it), and a user's
`ttx token revoke` of an issuer's token no longer bars that issuer from the
session, nor ends its other tokens there, since nothing refuses it for sudo
to be asked: it says so, and that `sudo ttx token revoke` does. Whether the
owner's revoke should ask for a person, which takes telling the owner from
the holder, is open. An owner's `ttx send` is one prompt: its token is
asked for through sudo, the send and the revoke are not. Kept: the proxy's
attestation for `ttx private`, pause and untrack, and the sticky taint.

## P60 skeptic

Revised once, by the skeptic (2026-11-29, read in the code, nothing run).
The first draft let anyone use the issuers' request path. That path knows
the asker by its secret, keeps the request in `keys.pb`, and has the issuer
collect later by exchange (`crates/ttxd/src/keys.rs`): an asker with no
secret has nothing to collect with, so a kept approval could be taken by any
process of the user's. Hence memory, the open connection, and nothing minted
when the asker has gone. The first draft's `approve` decided before printing
(`decide` in `crates/ttx/src/key.rs`); the person then knows the request only
from the asker's own words. `w` by request waits for the touch. Bounded for
each user, minutes not a day, and the session is looked up again at approval.
How the owner hears of a request is still P66's.

Built (2026-11-29, the user's choice of what came next), unit tests only:
`RequestAccess`, a stream the request lives on; `ListAccessRequests`;
`DecideAccessRequest`, which mints as `IssueGrant` does (one function for
both) and hands the token to the asker; `ttx access request|requests|
approve|deny`. The record is printed and the yes or no asked on the run
sudo is asked on, so once. After the reviewer: the request keeps its
session's proxy by pid and start, and an approval mints for that one or not
at all (a pid alone could come to name another process, another user's
under root); a token whose asker left as it was handed over is revoked.
Not tested: an approval end to end, which takes a session's proxy and sudo.

## P61 proof

Stated by the user (2026-11-29): "I would like to not have to type in the
specific ttx shell I would like it to be by name or id", and then asked for a
YubiKey-style attestation that works from an SSH session with several keys
enrolled.

What each of the three stops is a process running as the user approving
its own request. Set aside: a setting that turns the
check off (any process of the user's then grants itself); `sudo` (a touch on this host only,
and the record says root); a desktop prompt (nothing over SSH); codes from a
phone (a second enrolment, weaker than a key).

A touch shows a person was there, not what they agreed to: a process can start
an approval and wait for a touch meant for something else. Hence the request
printed first and the signature bound to it in P63. Logging in over SSH with
the same key shows presence at login and is not an approval.

## P68 issuers

Chosen by the user (2026-11-29) over `service`, `delegate`, `mint` and
`permit`: "I like issuer more i think. I think we should just have a default
issuer and user be admin which is a special key that has the ability to mint
any token at whatever level", and, asked whether `admin` holds no secret and
works only on a proof, "yes I think that makes good sense".

```
admin (you: any session of yours, any bits)
 |- token  claude  testing  rx  1h     ttx token issue ...
 `- issuer ci      @prod    rx  90d    ttx issuer create ci ...
     `- token ci#3 web1     rx  1h     minted by ci, never wider than ci
```

Why no secret: one that any process of the user's could read would let it
mint itself `w` on every session, which is what decision 57 is there to stop.
P3 leaned the same way for the user's own key.

What it changes: handing over and issuing stop being two features. Making an
issuer, widening one, enrolling a passkey and approving a request are all
`admin` acting on a proof, so the proof is built once, first, and each of
P61's three is added behind it. P64's view is the tree above, which `ttx
issuer list` may be enough to show; `ttx access` is then only the takeback.

## P70 skeptic

Revised once, by the skeptic (2026-11-29, read in the code, nothing run).
The first draft made one call of issue and exchange. They are disjoint:
issue names a proxy and takes up to a day, 64 to a user; exchange finds a
session, lasts an hour, gives back the token it gave before, uses up an
approval, and ties the token to its key (8 to a key, ended with it). And the
proof is not the mint: export, delete, preempt, mute and changes to a key ask
"typed by hand" too. So the proof is one function and a recorded field, and
the calls stay.

Also from that read, each to be settled in step 1:

- `Grant.issuer` is already a field: free text that mixes who and how ("uid
  N on ptsM", "root", "key NAME"), in `ttx.token.list/1` and on the
  dashboard. It becomes the structured issuer and the proof, and the
  contract's version goes up.
- Recordings and the index hold the principal `uid/key:NAME`: a new spelling
  splits history unless the old one is still read.
- A client that no longer reads `TTX_KEY_FILE` would send as the owner
  without saying so. The old names are refused aloud, not ignored, and `ttx
  shell` takes all four names out of what it starts.
- "admin" already means root with a capability in `crates/ttx/src/detach.rs`.
- Not run, and older than this design: a holder of `x` on a session can
  define an alias there, and the person's next typed line then attests what
  the alias runs. With `admin` able to mint `w`, that is a way from `x` to
  `w`. Closed for that session (2026-11-29): once input is sent to a
  session its proxy names no keyboard again. Not closed: the same line can
  write the alias into the shell's startup file or put a program earlier in
  the `PATH`, and the next new `ttx shell` attests it. Typing cannot close
  that; a proof that shows the request before it is given (P63) does.

## P67 no agents

Stated by the user (2026-11-29): "I don't want ttx to have any concept of
agents so none of the commands should have that as a thing that it knows
about." Today the word is in `ttx shell --agent` and its `--token`, in the
help of `exec --session`, `shell list`, `token issue` and `key create`, in
comments in `proto/api.proto`, and 34 times in `docs/operator.md`. The new
name for the session with no shell is not chosen.

## P63 touch

Agent forwarding lets any process of the user's on the host, and root there,
ask the forwarded agent to sign; each signature still needs a touch. Not
checked: that `ssh-keygen -Y sign` through a forwarded agent behaves so on
this host.

## Found on the way

Read from the code, not run; each to be checked and fixed with this work:

- `ttx shell` took `TTX_KEY` out of the shell it starts and left
  `TTX_KEY_FILE`, so a send typed by hand could go through a key it
  inherited. Fixed with the rename: all four names are taken out.
- The dashboard's change to a key's expiry names no sign-in.
- `ttx key requests` has no JSON.
- `--follow` on a group does not take in a plain session added to it later.
- After an upgrade a running session no longer counts as typed by hand.

## P72 to P75 output packs

The user, 2026-12-03 and 04: commands took minutes to reach the dashboard;
"shouldn't this data live inside the database instead of individual files
at a certain point in time? ... We should reap the files at some point";
open to a second database file, to one file an hour rather than a day, and
to "temp files being written too until they are done being written ... and
on a regular basis getting them into sql tables/rows"; asked for the whole
setup designed and the alternatives considered.

Measured 2026-12-04 on the live store, five days after its wipe (`find`,
names and sizes only), under `runs/`:

| kind | files | apparent | allocated |
|---|---|---|---|
| `<cid>-<slot>.out` | 3,475,104 | 973 MiB | 14.5 GiB |
| `ends` | 7,091 | 225 MiB | 243 MiB |
| run segments | 5,660 | 2.05 GiB | 2.07 GiB |
| `launcher`, `closed`, `.idx`, segment markers | 22,275 | 1 MiB | 61 MiB |

7,427 runs, all but five of uid 1000, every one closed but the open few; at
most 1,043 files in a run. 92% of the output files are 256 bytes or less
(1,192,150 of 64 or less, which is 16 bytes of output or fewer after the two
headers); 370 are over 64 KiB. About 29,000 are made an hour, 57,721 in the
busiest. No output has expired yet: the apparent size is just under the
default 1 GiB cap, and from there each expiry leaves a marker file in the
file's place (`expire_output`), so the count would never fall. btrfs has no
inode limit; ext4 and xfs do. The cost here is fifteen times the bytes in
allocation, and every walk: the indexer listed all of them each pass (nine
seconds; 7981811 stops that for settled recordings), retention lists each
user's each minute and reads whole files to find an end record.

Spiked 2026-12-04 (Python's sqlite3, 30,000 rows drawn to the measured
sizes, 8.1 MB of records): written whole in 0.17 s to a 12.6 MB file with no
journal, where the same as loose files took 0.80 s and 120 MB allocated;
5,000 reads by key in 26 ms and a scan of every row in 11 ms through
`mode=ro&immutable=1` on a file of mode 0444, with no side file made; one
row deleted with `secure_delete` in 14 ms, its bytes gone from the file.

### What stays as it is

The loose file and its writer (`crates/ttxd/src/piped.rs`): head as it
arrives, tail held, the read-back that truncates and rewrites at the end, a
rule's `forget`. None of it can be done into a shared file as bytes arrive
(P22's read of P11), and none of it needs to be: it all happens before the
end record. The removals ledger is still read first. The text log still
outlives the bytes.

### The two packs

A, an hour's pack in SQLite:

```text
runs/1000/packs/2026-12-04T03.sqlite      written whole, synced, renamed in
runs/1000/packs/2026-12-01T17.expired     what retention left of one

create table output(
  run blob, cid integer, slot integer,    -- the key readers ask by
  seen integer, ended_ns integer, kind integer,
  records blob,                           -- the loose file's bytes, as they were
  primary key (run, cid, slot)) without rowid;
```

A reader holds the run's id, which is a time: it opens the packs from that
hour to two days on (a run is sealed within a day and waits a day for its
outputs) and asks each by key; the first index column is the run, so a pack
that has none of it answers in one probe. Removing a command's output, or a
run, writes the pack again without those rows and renames it in, so a pack
on disk never changes under a reader.

B, a run's own pack:

```text
runs/1000/<run>/outputs                   appended as each output ends
runs/1000/<run>/outputs.at                (cid, slot) -> offset, rebuilt by a scan

record: ts_unix_ns u64 | offset u64 | len u32 | kind u8 | slot u8 | 0 0 | cid u64 | len bytes
```

A reader asks the run's directory, as now. Removing a command's output
writes the run's file again without it; removing the run removes the
directory, as now.

| | A, hourly SQLite | B, per-run file |
|---|---|---|
| files for these five days | 120 | 7,427 more, one a run |
| files a year at this rate | 8,760 | 540,000 |
| new code | a schema, the packer, the probe by hour | a record format, its index, the packer |
| a run deleted (71,352 of 95,000 directories were tombstones on 2026-11-27) | each pack it reached written again: up to 48, 0.2 s each by the spike | the directory goes |
| one command's output removed | one pack written again | one run's file written again |
| expiry | the oldest pack goes, whole | the oldest run's file goes, whole |
| the indexer hears of it | a file made in `packs/` | a write in the run's directory, as now |
| an archive of chosen runs (P55) | rows copied out into a pack of the archive's own | the directories, as P55 has it |
| SQLite in the root daemon | yes, over files only it writes | no |
| what else it could hold later | `ends` (225 MiB of 32-byte lines), a run's `launcher` and close, so a run's directory holds its segments alone | nothing more |
| damage to one file | an hour of one user's outputs | one run's |

### Others looked at

- One live database the daemon writes as bytes arrive: the capture path
  takes a transaction every 50 ms, the sandboxed readers need its side files
  writable, damage reaches everything, and space comes back only by a
  vacuum. The user's "temp files until they are done" is what sets it aside.
- A day's pack: at 29,000 rows and 8 MB an hour a day is 200 MB and
  700,000 rows; a removal writes all of it again, and expiry under a 1 GiB
  cap would take a fifth of what is kept at once. An hour costs 24 files a
  day and nothing else.
- Output inline in the run's segment: rejected in decision 33, and command
  ids and assertions are offsets into it.
- The cold format of storage step 1 with decision 46's catalogue: the end
  state, and far more to build. Either pack can hold its rows compressed
  later; A's index does part of what the catalogue is for.
- Leaving the files and reaping harder: the count is the cost, and expiry
  as built replaces each file with another.

### Not settled

- Which of A and B (P73).
- Under A, whether a removal writes the pack again (always safe, 0.2 s a
  pack) or deletes in place (14 ms, and then readers may not open it
  `immutable`; whether a read-only reader on a read-only mount can then
  open it at all is not spiked).
- What says "expired" from "never kept" once the per-output markers go: the
  pack's marker covers an hour, not a destination.
- Whether `ends` moves into the pack. It is one file a run, so not a count,
  but it is a quarter of the outputs' bytes.
- Who packs: the daemon's retention thread is assumed (it already walks
  these each minute, off the capture path, under the deleter's lock).
- The 3.47 million files there now: packed by the same pass, at a rate that
  does not starve it; how long that takes is not measured.
- A run's directory still holds five files and stays after its raw
  expires: 2.7 million files a year at this rate, which neither pack
  touches.

### The skeptic's read, 2026-12-04

Nothing run; from the code. Wrong in the draft above, for either pack:

- "It all happens before the end record" is false for a rule's `forget`
  (`runs.rs:317`): a held program's later exec drops the output of the
  chain's first id, which ended at its own exec, perhaps hours before, on
  the capture thread and outside the deleter's lock. A packed output must be
  droppable the same way, by a note read first as the ledger is.
- A second expiry path was missed: every output file is a candidate under
  the pipes kind's cap and maximum age (`retention.rs:666`), and counts
  toward that kind. Packed out of the run's directory, output would stop
  counting and stop ageing out.
- A marker for a whole pack cannot say expired from never kept, and
  `remove_output` refuses on exactly that (`delete.rs:159`): expiry must
  keep each output's key and size and drop its bytes.
- Two listers do not go through the one function: `indexed_as_is` and
  `held` (`server.rs:4119`, `:4145`), which feed pruning's size and age
  filters. A run whose outputs were packed would read as small and old, and
  be pruned.
- The packer must leave out what the ledger names, or it carries a removal
  cut short by a crash into the pack.
- Read order is loose, then pack; neither format has the checksum the
  storage design asks for; who packs decides the locking and is not a
  detail.

Against A as drafted: the hour of packing bounds nothing (ages are counted
awake, an output without an end waits a further day, the files there now
would be packed days late), so the pack is named for the hour in the run's
id, and is then written again as outputs trail in; a run's deletion writes
packs again under the lock every deletion takes, and a crash between the
ledger's line and that leaves bytes no sweep finds; `runs/<uid>/packs` would
be taken for a run; a 1 GiB cap counted in pack bytes keeps a third less.

The 14.5 GiB "allocated" is likely `stat` rounding each inline file up to a
block on btrfs; the true cost is metadata and the walks. Not measured.

A third shape, which the skeptic prefers, C: no packer. At a command's end
the capture thread appends a small output to the run's own file, as it
already appends "wrote nothing" to `ends`, and removes by writing zeroes in
place; the few large ones (370 over 64 KiB of 3.47 million) stay loose.
Deletion, recovery, archives and the indexer's watch stay as they are, and
the files there now go by expiry within days. What would turn it to A: real
metadata use near the 14 GiB, a filesystem with an inode limit as the
target, or a decision to empty run directories into a database soon, which
only A can do.

### A, as it is to be built

The user, 2026-12-04, shown A, B and C with the skeptic's read: chose C, then
"Actually no - I want A".

Spiked the same day (Python's sqlite3; the reader in a mount namespace with
the pack's directory bound read-only): with `journal_mode=delete` a
read-only reader reads while the writer holds the file open, while it is
mid-transaction (it sees the last commit) and after; it makes no side file.
After a writer killed mid-transaction the reader is refused ("attempt to
write a readonly database") until a writer opens the file once, which rolls
the journal back. So the daemon opens every pack that has a journal at
start, and a reader that is refused says so and does not read as "none".

What the skeptic's read changes:

- The pack is named for the hour in the run's id (P73): one probe to read,
  one pack to write for a run's deletion, no window to search.
- It lies in `packs/<uid>/`, beside `runs/`, never inside it.
- Removal is a delete in place with `secure_delete`, one transaction a
  pack, under the deleter's lock, after the ledger's line as now. At start,
  and after each ledger line it reads, the daemon deletes from the packs
  what the ledger names: that is the recovery for a crash between the two,
  and it costs nothing when there is nothing to do.
- A rule's `forget` of an output that may be packed writes the ledger's
  line (readers obey it at once) and leaves the row to that same pass.
- The packer leaves out what the ledger names and takes the loose file
  away only after its row is synced (no second look at the ledger: see
  "Built so" below).
  Loose is read before pack, so both being there is harmless. If the file
  is gone before the packer's own unlink (a rule's `forget` on the capture
  thread, which takes no lock), the packer takes its row back.
- A pack that cannot be written stops no deletion: the directory, the text
  and the ledger's line go, the error is said, and the ledger's pass asks
  for the rows again each minute until they are taken. At start the daemon
  opens existing hourly packs with rollback journals before readers
  start. It reports incomplete recovery and continues with the other
  hours. A journal without its database is left for repair. Even a
  later packer must not create a replacement under that journal.
  Retention ignores files outside the hourly naming scheme and refuses
  to charge a run from a pack whose hour disagrees with the run ID.
- `indexed_as_is`, `held`, retention's two paths and the indexer's source
  ask one function for a run's outputs (command, slot, bytes, when ended,
  expired or not), which reads the loose files and the pack. The source's
  spelling of each stays `<cid>-<slot>.out:<bytes>`, so packing re-derives
  nothing (P75).
- The packer runs on the retention thread, under the deleter's lock, a
  bounded piece each minute; the files there now go by the same pass.
- Built so (2026-12-04): each minute, for at most three seconds, after
  the ledger's pass and before the caps, oldest run first within a user.
  A file is packed only once it holds its end; one left without (a daemon
  killed) stays a file and is retention's as before. No look at the ledger
  after the insert: the deleter cannot come between, for the lock, and a
  rule's `forget` is caught by the file being gone at the unlink. Not
  closed: a daemon that dies between a row's commit and that unlink, after
  a rule took the file and looked for the row before it was there, leaves
  the row with no line in the ledger. A transaction is at most 1000
  destinations or 8M. Measured on scratch (btrfs, files just written, one
  run): 30,000 files of 200 bytes in 1.6 s. The store's 3.47 million are
  in 7,427 runs, each with a synced commit of its own, and cold; an hour of
  passes is the floor, and how much longer is not measured.
- The marker of an output that expired as a file (`<cid>-<slot>.expired`,
  112,004 of them on 2026-12-04) goes into the pack too, as a row with no
  records, and the file is taken away (the user's choice over deleting
  them outright, which would have read as never kept, and over leaving
  them). The row's length is the marker's, so the run lists as it did and
  nothing is derived again (but for a destination that had a row already,
  which lists by that row's length and is derived once more, to the same);
  the marker's reason, which nothing read, is not kept. What changes with
  it, each to what an output expired in its pack already does: a run with
  such markers exports whole where `*.expired` refused it; `held` no
  longer counts the markers' lengths; a rule's drop of such a command
  writes its line, and the destination reads removed, not expired.
- Retention counts and expires a run's visible packed output together.
  Both the user's output cap and the pipes policy charge the unexpired
  rows, aged by the last of them to end. No reason is kept with an
  expired row. An interruption after commit can leave a file or expiry
  marker alongside its row. The loose name wins in listings, replay and
  both retention checks. Each check recalculates the count and age only
  for mixed runs, reusing one read-only connection while the pack is
  unchanged. The full pack count stays cached by its stamp. Removing a
  loose name alone can change which rows are visible. The next packing
  pass still reclaims the duplicate physical copy.
- A pack is made with `auto_vacuum = full`: what expires or is removed
  goes back to the disk, where a free list would wait for rows an hour
  that is over never gets.
- A pack that cannot be read is not counted and nothing of it expires; one
  that cannot be written keeps what it has. Either is said in a notice of
  its own (`retention-pack`) and the rest of the pass goes on.
  One that cannot be counted is not read again until it changes or 50
  minutes pass, and nothing more is moved into it (P103); it is removed
  whole once its last write is past the output age (P104).

Order, each shippable alone: (1) the pack's format, the one function, and
every reader through it, with no packer, so nothing changes on disk; (2)
removal, `forget` and the pass that brings packs level with the ledger; (3)
retention counting and expiring packed output; (4) the packer, and with it
the 3.47 million files. Nothing is packed before (2) and (3) are in.

Not settled: the page size (the first spike's pack was 1.55 times its
records; the cap counts records, so this is disk, not policy); whether
`ends`, `launcher` and `closed` follow into the pack, which is what would
empty the run directories; an archive of chosen runs (P55) copies rows out;
how long the first pass over the files there takes.
