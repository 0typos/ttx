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
| 3 | **Up to 5 MiB of what a command writes to one destination is kept whole, at any speed.** Of more, the first and last 2.5 MiB are kept, its last bytes always. The size is `retention.output_max`. A command is followed for a day at most. | – | No. Past the first 1 MiB, only about 1 MiB a second is kept |
| 4 | **Every command's start and end is recorded.** | `held` | Yes. The kernel can skip a hook, so each start and end has two that it skips for different reasons. `ttx status` counts what both could have missed. With `live_upgrades` on there is one, and about 1 in 50,000 commands on a busy host can lack a start or end |
| 5 | **A restart of the recorder loses nothing. A power cut loses at most the last 2 seconds.** | `restart`, `upgrade` | Restarts, yes, while the kernel's buffers last. Power cuts, not tested; what commands without a terminal write is not yet forced to disk each second |

The names under *Checked by* are scenarios in [`scripts/kvm`](../../scripts/kvm), which run in
a disposable virtual machine.

## Retention

| | Rule | Met? |
|---|---|---|
| 6 | **Each kind of data has a promised age. A size cap is only a safety limit,** set well above what that age needs. A cap that acts sooner is a breach, and you are told how far back the data now reaches. | No. Caps act without saying which age they broke |
| 7 | **Nothing expires before it can be searched.** Where a hard limit forces it, it is counted. | Yes. `retention-unindexed` counts it |
| 8 | **Who owns a recording, where something was lost and what was deleted is never expired.** | Yes |

## Set the age you need

An age holds only while its cap has room. Measure a normal week, then give the cap about twice
what the age needs:

```toml
[retention]
output_max_age = "30d"   # the promise
output_cap = "40G"       # the safety limit
```

[Choose a storage budget](../operator.md#choose-a-storage-budget) lists every limit.
