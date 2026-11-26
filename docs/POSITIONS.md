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
