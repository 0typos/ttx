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
  <a href="#try-it">Try it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#go-deeper">Guide</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

<p align="center">
  <img src="docs/images/dashboard-replay.png" width="900" alt="The ttx dashboard: commands typed and sent to an ssh grouped under it, one opened to its path and output, beside the session's replay">
</p>

<p align="center"><sub>What was typed and sent into <code>ssh staging</code>, who gave each command, and what it printed. Example data.</sub></p>

| 🛰️ Capture | 🔎 Find | ▶️ Replay | 🤖 Share |
|---|---|---|---|
| Every terminal on the host, from the kernel. No shell setup. | Search commands and output, by exit, directory, duration or sender. | Any session, or one command, in the terminal or browser. | Let an agent type in your shell. Every line names its sender. |

## Install

Linux with BTF, and [the build tools](docs/operator.md#build).

```sh
cargo build --release -p ttxd -p ttx
sudo install -m 0755 target/release/ttx target/release/ttxd /usr/local/bin/
sudo install -m 0644 crates/ttxd/systemd/ttxd.service /etc/systemd/system/
sudo mkdir -m 0700 /var/lib/ttx
sudo systemctl daemon-reload
sudo systemctl enable --now ttxd.service
ttx status
```

Every terminal is now being recorded, into a store only root can read.
[Settings, upgrades and running it by hand](docs/operator.md#install-and-run).

## Try it

| To | Run |
|---|---|
| Record a session byte for byte | `ttx shell --name release-night` |
| Search everything | `ttx search --store --pretty 'connection refused'` |
| See what was given to each program | `ttx index commands --store --by-process` |
| Browse in the terminal | `ttx browse` |
| Open the dashboard | `sudo ttx dashboard serve`, then `ttx dashboard code` |
| Keep a shell off the record | `ttx private` |

## How it works

```mermaid
flowchart LR
    A[Ordinary terminals] -- eBPF --> D[ttxd]
    B[ttx shell] -- lossless --> D
    C[Commands without<br>a terminal] -- eBPF, opt-in --> D
    D --> S[(Evidence)]
    S --> I[Search index]
    I --> U[CLI and dashboard]
    S --> U
```

The bytes are kept as evidence, and everything searchable is derived from them. What
ttx had to infer is marked so. [The parts in detail](docs/architecture.md).

## Go deeper

| Guide | What it answers |
|---|---|
| [Managed sessions](docs/guide/sessions.md) | How do I name, detach, attach and stop a shell? |
| [Find and replay](docs/guide/finding.md) | How do I get back to a command and its output? |
| [Input and processes](docs/guide/input.md) | Who sent this, and to which program? |
| [What is recorded](docs/guide/capture.md) | How do I record less, pause, or delete? |
| [Dashboard](docs/guide/dashboard.md) | How do I sign in, and what may a browser do? |
| [Agents](docs/guide/agents.md) | How do I let an agent use my terminal safely? |
| [Guarantees](docs/guide/guarantees.md) | What does it promise never to lose, and is that met? |
| [Limits](docs/guide/limits.md) | What can it miss or get wrong? |

Reference: [operator manual](docs/operator.md) · [API and `--json`](docs/api.md) ·
[design decisions](DISCOVERY.md) · [implementation status](IMPLEMENTATION.md) ·
[eBPF integration](crates/ttx-bpf/README.md)

## Roadmap

**Beta, 0.1.0, for one Linux host.** Capture, search, live viewing and replay work today.
There is no tagged release and there are no packages yet.

```mermaid
flowchart LR
    B["✅ Beta<br>0.1.0"] --> M1["🚧 1. Capture<br>budgets"]
    M1 --> M2["🚧 2. Storage and<br>history bounds"]
    M2 --> M3["📋 3. Install, upgrade<br>and removal"]
    M3 --> M4["📋 4. Dashboard with<br>large histories"]
    M4 --> R(["1.0"])
```

| | What |
|---|---|
| ✅ **Works today** | Kernel capture · managed shells · search and replay · who gave each command, by process · agent tokens and keys · retention caps and compression · recovery from damaged files · dashboard |
| 🚧 **Now** | 1: measured limits for latency and loss under bursts, slow disks and restarts. 2: disk caps and repair are built; limits for long sessions and many queries at once are not |
| 📋 **Before 1.0** | 3: tools to install, roll back and remove it. 4: the dashboard stays quick and says what is missing when the history is large |
| 💭 **Later** | Packages · one client config file · archives · many hosts in one view · encryption at rest |

[Every feature and its state](docs/guide/roadmap.md) ·
[what each milestone must prove](IMPLEMENTATION.md#roadmap-to-a-dependable-single-host-release)

## Before you record

Kernel capture can lose bytes in a burst, and says where it did.
Command output is kept as written, secrets included. Record only terminals you are
entitled to record, and tell the people whose sessions a shared host keeps.

<sub>Development: `just check` runs the gate, `just root-smoke` a scratch daemon under sudo. [MIT License](LICENSE).</sub>
