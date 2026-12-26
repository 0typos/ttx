[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# What is recorded, and for how long

`sudo ttx capture level <level>` changes what the daemon records while it runs, with
no restart. (Such root-only commands ask `sudo` themselves when you leave it out,
for their connection to the daemon alone; `TTX_NO_SUDO=1` has them refused instead.
See [the list](../operator.md#commands-only-root-may-run).)

| level | records |
|---|---|
| `pipes` | every terminal, and commands started without one (as coding agents start them) with their arguments and what they write |
| `ptys` | every terminal (the default) |
| `shells` | only `ttx shell` sessions; the kernel's recording hooks are detached |

With `ssh_scripts = true` in `ttxd.toml`, `pipes` and `ptys` also keep the text of
[a script file given to `ssh`](../operator.md#a-script-file-given-to-ssh).

`ttx private` runs a shell nothing records, `ttx capture pause` stops capture on a
terminal for a while, and `ttx capture mute <pid>` stops recording what a noisy
launcher starts. `ttx store delete <id>` removes a recording for good, by its owner
at the keyboard or by root. `ttx store prune --older-than 1h [--kind pipes]` lists
whole recordings last written longer ago than that, and deletes them with `--yes`;
`--smaller-than 4K`, `--command 'ls *'` (every command must match), `--no-commands`
and the rest of search's filters narrow it.

`ttx store compact` previews [lossless compaction of saved pipe output](../operator.md#compact-saved-command-output).
Add `--yes` to share repeated bytes and compress each hourly pack where it saves space.

Recordings expire by size and age, each kind with its own limits:
[choose a storage budget](../operator.md#choose-a-storage-budget).
