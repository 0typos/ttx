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
| P9 | Whether a key and a token stay two things. | exploring | 0 | 2026-11-25 | #p9-open |
| P10 | How agents are started is not ttx's or ttxd's job, and no launcher is built into either. ttx documents recipes for keeping a key from an agent and giving it its own config or token (podman, docker, bubblewrap, systemd), as a convention for systems that use ttx and ttxd as a resource. | firm | 0 | 2026-11-25 | #p10-recipes |
| P11 | A destination a command wrote nothing to gets no file of its own: that it was followed to its end and wrote nothing is one record in a file of ends the run holds, so a reader still shows 0 bytes and tells it from "not followed". Small outputs keep their files until the cold format packs them (P15). | leaning | 2 | 2026-11-27 | #p11-eye-test |
| P12 | One append-only ledger under the data root, written in batches off the capture path, is the record of removals: each with who, when, why, at what level, and the last summary of what was removed (who, when, kind, size, how it ended). Every guard that asks whether a directory is tombstoned asks it, and the indexer forgets by comparing its keys against it. It can be rewritten, since `all` and a private recording must leave it. A live recording's summary is read from its files, not kept twice. | leaning | 2 | 2026-11-27 | #p22-second-pass |
| P13 | Once P12 holds, a deleted recording under `terminals/` or `runs/` loses its directory. `owned/` keeps its tombstone directories, and a recording whose raw has expired keeps its directory. Amends the wording of decision 13. | leaning | 0 | 2026-11-27 | #p12-p16-storage-layout |
| P14 | A recording's metadata outlives its bytes when they are deleted, cleaned up or expired: the removal's record in the ledger of P12 carries it, to the level removed (P21), and decision 46's catalogue is where it is looked up. What was never recorded (a muted launcher, a private session) leaves none, as decided. A summary names the machine and the user, not only numbers. | leaning | 4 | 2026-11-27 | #p22-second-pass |
| P15 | A finished run's outputs become one file only as the cold format of storage step 1, addressed by command and destination, never as a format of its own, and not before its outputs can no longer be written. | leaning | 0 | 2026-11-27 | #p12-p16-storage-layout |
| P16 | Recordings are not laid out by day. Reopened when small sealed recordings are packed, where a day is the unit. | leaning | 1 | 2026-11-27 | #p12-p16-storage-layout |
| P17 | Files are the record and a database is how things are found: every command and output can be found through a database (decision 46's catalogue), and any database can be thrown away and rebuilt from the files. Whether small outputs' bytes live in the database instead is open. | exploring | 0 | 2026-11-27 | #p17-open |
| P18 | A recording or a command can be marked keep or remove, at a level, by a person or an agent in the same way, and unmarked without loss; an agent's mark, and anyone's who could not delete the thing, is a suggestion. Deleting stays immediate and exact. Clean-up of what is marked is lazy unless the store is against a limit, planned, then carried out in bounded pieces that capture never waits on, and never at start. Either way a note of what was removed, by whom, when and why stands where the data was. Whether a mark is a tag (decision 47) or an assertion in the assertion log, and whether a mark hides at once what is cleaned up later, are open. | leaning | 2 | 2026-11-27 | #p22-second-pass |
| P19 | A command can be removed from inside a recording: its frames are replaced by one of the same length saying so, so nothing after it moves, and a list of removed ranges keeps derivation and the text log from bringing it back. Sealed segments only. Amends the non-goal "no edits inside a committed segment" and decision 35. Arbitrary spans of time are not built. | leaning | 2 | 2026-11-27 | #p22-second-pass |
| P20 | A store can be read where it was not written. Now: a generated machine id, and the host's and the user's names, in the frame that opens a run or a terminal and in each removal's record. Later: what is imported lies under its origin with a ledger of its own, apart from what is being captured, so unpacking into a running store adds files and rewrites none; an archive is the store's own files and its ledger's slice. | leaning | 1 | 2026-11-27 | #p22-second-pass |
| P21 | Removal has levels, each taking what the one before took, named on the mark: `output` (the default: what was printed, its text and its search entries; the command line stays), `input` (what was typed for it), `context` (environment, working directory, launcher; a level of its own), `command` (command line, arguments, program path), `all` (everything but the note). Below them all, what retention already does: replay gone, text kept. A ladder, not separate choices. | leaning | 0 | 2026-11-27 | #p21-levels |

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
