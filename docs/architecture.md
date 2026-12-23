# How ttx works

This page explains the moving parts of ttx and how data flows between them.
For how to run it, see the [operator manual](operator.md). For the program
interfaces, see [the API](api.md). For why each choice was made, see
[the decisions](../DISCOVERY.md).

## The parts

ttx is two binaries on one Linux host:

- `ttxd` is the root daemon. It loads the eBPF programs, owns the store, and
  answers every request on a Unix socket.
- `ttx` is everything else: the command line, the proxy that runs a managed
  shell, the sandboxed indexer the daemon starts, and the dashboard server.

```mermaid
flowchart LR
    subgraph kernel[Kernel]
        hooks[eBPF hooks on PTY writes,<br>exec, exit, sessions, job control]
    end
    subgraph host[Root]
        ttxd[ttxd daemon]
        store[(Store<br>/var/lib/ttx)]
        indexer[Indexer<br>sandboxed ttx]
        dash[Dashboard server<br>loopback only]
    end
    subgraph user[Each user]
        term[Ordinary terminals]
        proxy[ttx shell proxy<br>and its spool]
        cli[ttx CLI]
        agent[Agents and services]
    end
    browser[Browser]

    term --> hooks
    hooks -- ring buffer --> ttxd
    proxy -- sealed segments --> ttxd
    ttxd --> store
    store --> indexer
    indexer -- text and commands --> store
    cli -- gRPC on /run/ttx/ttxd.sock --> ttxd
    agent -- token --> proxy
    dash -- same socket --> ttxd
    browser -- HTTP --> dash
```

The important boundary is between the proxy and the daemon, not between the
CLI and the daemon. A proxy holds one terminal and must keep working by
itself: it spools locally while the daemon is down. The daemon holds
everything that is host-wide.

## Three ways a recording is made

| Kind | What starts it | How bytes are captured | Fidelity |
|---|---|---|---|
| Observed terminal (`ptys`) | Nothing. Every PTY is seen once the daemon runs. | eBPF hooks copy what programs write to the terminal into a ring buffer, which the daemon drains. | Best effort. A burst that overruns the ring leaves a marked gap. |
| Managed shell (`shells`) | `ttx shell` or `ttx exec` at a terminal. | The proxy sits between your terminal and the shell's PTY and records both directions itself. | Lossless. |
| Run (`pipes`) | A command started without a terminal, as coding agents start them, at level `pipes`. | eBPF follows the launcher's commands and what each writes to the file, pipe or socket it was started with. | Bounded per destination and per user. |

`ttx capture level` chooses which of these the daemon records. A managed
shell is also seen by the kernel hooks, so it is stored twice until the
observed copy expires first.

## From bytes to history

The store keeps evidence, and everything searchable is derived from it. The
derived part can be rebuilt from the evidence at any time.

```mermaid
flowchart TD
    bytes[Terminal bytes and kernel events] --> segments[Evidence segments<br>append-only, a checksum per frame]
    segments --> render[Renderer<br>a terminal emulator replays the bytes]
    render --> text[Derived text log<br>what the screen showed]
    segments --> bounds[Boundaries<br>shell marks, kernel job control, Enter after quiet]
    text --> index[(SQLite index<br>full-text search)]
    bounds --> commands[Commands<br>text, exit, directory, duration, output]
    commands --> index
    asserts[Corrections a person asserts] --> commands
    index --> search[ttx search, ttx index, dashboard]
    segments --> replay[ttx replay, asciicast export]
```

- **Evidence** is what was observed: the bytes, which process wrote them,
  process starts and exits, terminal resizes. Segments are append-only, and
  a reader tolerates a truncated final frame.
- **Boundaries** say where a command starts and ends. A shell with
  integration (OSC 133) marks them. Without it they are inferred from the
  kernel's foreground handoffs and from Enter after a quiet terminal.
- **Commands** are derived between boundaries. Every derived field records
  whether it was observed, inferred or asserted, so a guess is never shown
  as a fact.
- **Replay** reads the raw segments. When retention expires them, the
  derived text stays searchable and replay of that part ends. An open
  terminal's screen at the end of each segment is kept until it cannot be
  needed, so rendering can go on without the raw before it. A run's
  derived text is the exception: once all of a sealed run's raw has
  expired, its text goes too, and its commands leave search and listings.

The indexer is a separate `ttx` process the daemon starts in a sandbox. It
parses untrusted terminal bytes, which is why it is sandboxed. Search
results lag capture by the indexer's backlog.

## Retention

Each kind (shells, ptys, pipes) has its own cap and maximum age, inside one
cap for raw bytes. Over the raw cap, pipes expire first, then ptys, then
shells, oldest first within a kind. Deleting a recording is exact and
synchronous: the command returns when the bytes are gone.

## Who may do what

There are no API keys and no network listener. The daemon reads the
caller's uid and pid from the Unix socket and answers for that uid. A user
sees their own terminals, and root sees everyone's.

Some requests need a *person shown to be there*: a non-root caller is
refused, and `ttx` asks again through sudo, whose prompt (a password, a
touch) is the proof. The daemon takes that connection for the user sudo ran
it for, under that user's own rules. Issuing a token, deleting a recording
and creating an issuer work this way. An agent a person started cannot
answer sudo's prompt, so it cannot grant itself access where sudo asks each
time (docs/operator.md, Commands that ask for a person).

### An agent types into a managed shell

```mermaid
sequenceDiagram
    actor Owner
    participant Agent
    participant Proxy as ttx shell proxy
    participant Daemon as ttxd

    Owner->>Daemon: ttx token issue (sudo's prompt)
    Daemon-->>Owner: token with bits (r, x, l, w)
    Owner->>Agent: hands over TTX_TOKEN
    Agent->>Proxy: ttx send SESSION LINE
    Proxy->>Daemon: is this token valid for x?
    Daemon-->>Proxy: yes, until it expires or is revoked
    Note over Proxy: waits for the keyboard to fall quiet,<br>refuses while a password is being read
    Proxy->>Proxy: types the line, records who sent it
    Proxy-->>Agent: sent, or why it was refused
```

The proxy, not the daemon, types the line. The human at the keyboard always
wins: the proxy only types between their keystrokes. A long-lived service
holds a service key instead, and exchanges it for a token of at most an
hour on one session in the key's scope.

### A browser signs in to the dashboard

```mermaid
sequenceDiagram
    actor Operator
    participant Browser
    participant Dash as Dashboard server
    participant Daemon as ttxd

    Operator->>Dash: sudo ttx dashboard serve
    Operator->>Dash: ttx dashboard code (asks sudo)
    Dash-->>Operator: one-time code, with its scope
    Operator->>Browser: opens the dashboard with the code
    Browser->>Dash: code
    Dash-->>Browser: session limited to that scope
    Browser->>Dash: sessions, search, replay
    Dash->>Daemon: gRPC on the Unix socket
```

The dashboard listens on loopback only. Each code names what the browser
may do: read, manage retention, delete, or type into one terminal for
fifteen minutes. Under a TLS reverse proxy with `--origin`, a passkey can
replace the code for later sign-ins.

## Where the code lives

| Crate | Role |
|---|---|
| `ttx-bpf`, `ttx-bpf-event`, `ttx-bpf-object` | The eBPF programs, their event types, and the loader |
| `ttx-log`, `ttx-frame`, `ttx-id` | Segment files, frame encoding, and ids |
| `ttx-proxy` | The managed shell's recording core: spool, queue, control socket |
| `ttx-render` | Terminal emulation (libghostty-vt) that turns bytes into text |
| `ttx-model`, `ttx-index` | Boundaries, command derivation, and the SQLite index |
| `ttx-api` | The gRPC service and client |
| `ttxd` | The daemon |
| `ttx` | The CLI, proxy, indexer entry point, and dashboard |
