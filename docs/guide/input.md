[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# Input and processes

Who gave a command, what held the terminal when it arrived, and what came back.

![Commands given to an ssh, grouped under it, with who gave each and the path one took](../images/dashboard-replay.png)

## One command at a time, or by process

| View | Dashboard | CLI |
|---|---|---|
| Each command alone, in time order | **Newest first** | `ttx index commands --store` |
| Each under the program it was given to | **By process** | `ttx index commands --store --by-process` |

A group counts its commands by who gave them: `4 commands: 2 keyboard, 2 from uid1000/deploy-bot`.

## How it got there

```mermaid
flowchart LR
    K[Keyboard] --> T[Your terminal]
    B[deploy-bot<br>ttx send] --> T
    T --> S[ssh staging]
    S -. inferred .-> F[The far shell]
    F --> O[Output of that command]
```

An open command shows this path. Solid steps were recorded. The far shell is inferred
from the marks it writes, since nothing on that machine is seen from here.

## Programs that mark nothing

`psql`, `python3` or an `ssh` to a plain shell is one command to ttx. Open it and
**Input by input** divides it: each line it was given, who gave it, and its output.
Typed keys are counted and never kept; the line shown is the one the terminal showed.

## A script given to ssh

`ssh staging < deploy.sh` types nothing. With `ssh_scripts = true` in `ttxd.toml`, the
script's text is kept with the command and shown under **Input by input**. It is off by
default. [What is kept and what is not](../operator.md#a-script-file-given-to-ssh).

## Who gave it

| Shown as | Means |
|---|---|
| `keyboard` | Read from the keyboard of a `ttx shell`. Not proof of a person: `xdotool` arrives there too |
| `from uid1000/deploy-bot` | Sent, under that name |
| `via kitty` | An ordinary terminal, which cannot tell typed from sent |

What this misses is listed in [the operator manual](../operator.md#what-was-given-to-a-program).
