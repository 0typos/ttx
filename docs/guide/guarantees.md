[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# What ttx promises to keep

Eight rules say what may be lost, how much, and how you hear of it. A rule that is not met yet
says so here. Work on speed or size may not break one that is.

They hold for what the [capture level](capture.md) records. What you mute, pause, make private
or delete is left out on purpose and is not a loss.

## Capture

| | Rule | Checked by | Met? |
|---|---|---|---|
| 1 | **No silent loss.** A loss is marked in the recording it belongs to or, where that cannot be known, counted for the host. | `loss`, `short`, `skips`, `beside`, `mix`, `outage` | Yes. `ttx status` gives [a total for each cause](../operator.md#see-what-was-lost), kept over restarts. Hooks the kernel skipped are counted for the host |
| 2 | **Terminals lose no bytes.** The one exception is a disk too slow for what is printed, and there every loss is counted. | `bench-budget`, in every run | Yes |
| 3 | **Up to 5 MiB of what a command writes to one destination is kept whole, at any speed.** Of more, the first and last 2.5 MiB are kept, its last bytes always. The size is `retention.output_max`. A command is followed for a day at most. | `whole`, `ends`, `short`, `beside` | [Host limits](#limits-of-the-host) apply. Both direct hooks can miss the same write. The stress test allows one lost line per 100,000. With `live_upgrades` on, a single skipped hook can lose a write even below 5 MiB |
| 4 | **Every command's start and end is recorded.** | `held` | Yes. The kernel can skip a hook, so each start and end has two that it skips for different reasons. `ttx status` counts what both could have missed. With `live_upgrades` on there is one, and about 1 in 50,000 commands on a busy host can lack a start or end |
| 5 | **A restart of the recorder loses nothing. A power cut loses at most the last 2 seconds.** | `restart`, `upgrade`, `powercut` | A restart preserves buffered events while the kernel's buffers last. On a slow disk the recorder goes on recording for up to 10 seconds until little is left to write. A disk that does not catch up by then can cost terminal output, which is counted. One that [replaces the kernel programs](../restart-reliability.md) or changes `output_max` ends the output of commands still running: each recording says so, and `output-end-unknown` counts it. A deployment does not do that unasked. A [live upgrade](../restart-reliability.md#compatible-program-changes) can still miss writes under load. The power-cut bound depends on a disk that keeps up |

The names under *Checked by* are scenarios in [`scripts/kvm`](../../scripts/kvm), which run in
a disposable virtual machine.

### Limits of the host

Three buffers are shared by all commands without a terminal, and terminals have one of their own.
What does not fit is lost and counted.

- **32 MiB not read yet.** Six commands can each write 5 MiB in the same instant, in writes of
  4 KiB or more. More can if the recorder reads in between, which it starts to once 8 MiB wait.
  Smaller writes take more room: one of 16 bytes takes about 80.
- **16 outputs past 5 MiB and still written fast.** Each has a place in memory for its latest
  2.5 MiB, and gives it back when it ends or writes less than about 64 KiB a second. The end of
  a 17th is taken at about 1 MiB a second, and can have holes.
- **64 MiB read and not written yet.** What commands write goes to the disk as it comes, from a
  thread that capture does not wait for. Where the disk stays behind by more than this, bytes are
  left out and counted. What is read back of a file for writes that were missed counts as well.
- **64 MiB of terminals not written yet.** What terminals print, and the start and end of every
  command, go to the disk from a second thread that capture does not wait for either.

What waits for the disk is in the recorder's memory. A clean stop or a restart writes it first. A
recorder that is killed while the disk does not answer loses it: `crash` counts it, with the
bytes of terminals. Where the disk refuses a write, as a full one does, all written since the
second before counts as lost, though part of it may be there.

A power cut also depends on the disk. Everything is put on it each second, so what is lost is that
second and the time the disk takes for it: under half a second for 4,000 short commands a second
on a disk of 200 writes a second. While another program keeps the disk busy it can take seconds,
and what is recorded meanwhile waits for the next turn. Recording does not wait for it. The disk
must keep what it said is on it. Of a 17th fast output the last bytes before the cut can be missing.

Some ways to write are not seen at all, and so not counted: a socket's own calls (`send`,
`sendmsg`) and `io_uring`. What a 32-bit program writes with `writev` is counted and not kept.

Output that went to a regular file on a local disk is read back from it when the command ends,
where the kernel counted bytes it did not send. It is not read back after the first buffer
overflowed.

## Retention

| | Rule | Met? |
|---|---|---|
| 6 | **Each kind of data has a promised age. A size cap is only a safety limit,** set well above what that age needs. A cap that acts sooner is a breach, and you are told how far back the data now reaches. | Yes. `ttx status` says how far back each kind reaches where a cap took what was promised, and a `retention-reach` notice says it once a day |
| 7 | **Nothing expires before it can be searched.** Where a hard limit forces it, it is counted. | Yes. `retention-unindexed` counts it |
| 8 | **Who owns a recording, where something was lost and what was deleted is never expired.** | Yes |

## Set the age you need

`promised_age` is one age for everything, 7 days unless you change it. It removes nothing: it
is what the caps are held against. A kind with a maximum age of its own is promised no more than
that. An age holds only while its cap has room, so measure a normal week, then give the cap about
twice what the age needs:

```toml
[retention]
promised_age = "30d"     # what everything is held against
output_max_age = "30d"   # when output goes, however much room is left: 7 days by default
output_cap = "40G"       # the safety limit
```

`ttx status` then says whether it holds:

```text
kept      no size limit took anything of the last 30d, as promised
kept      command output reaches back 6d 0h of 30d: retention.output_cap took what is older
```

Until it has counted for as long as the promise, it says when counting began instead.

[Choose a storage budget](../operator.md#choose-a-storage-budget) lists every limit.
