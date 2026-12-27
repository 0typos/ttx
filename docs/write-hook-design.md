# The write hooks' cost to every write: design

The options below describe the original design. See [As built](#as-built) for the current
combination of the budget check, pinned programs and detachable links.

## The problem

ttx follows what commands without a terminal write (`--level pipes`) through exit programs on
`ksys_write` and `do_writev`. They run on every `write(2)` and `writev(2)` on the host, whoever
makes it. Measured in a KVM guest (`scripts/kvm/bench-writetax.sh`, bpf_stats off, 9 reps,
reproduced by a second run):

| State | One-byte write to `/dev/null` | Added |
|---|---|---|
| No ttx | 357 ns | |
| `ptys` or `pipes`, hooks attached | 416 ns | 55–65 ns |
| Hooks attached, level check only | 397 ns | ~45 ns: the exit trampoline |
| `shells` (hooks detached) | 354 ns | ~0 |

So ~45 ns is the cost of an exit hook being attached at all. The other 10–16 ns is
`bpf_get_current_pid_tgid` and the missed `CMD_OF` lookup.

At `ptys`, the default and what this host runs, no command is ever followed: `follow()` runs
only at `pipes` (`arguments()` in `crates/ttx-bpf/ebpf/src/main.rs`). The hooks do nothing there, yet every
write pays for them.

## What constrains a fix

- **Followed state.** A command is followed while it has an `OUT_BUDGET` entry. `CMD_OF` is the
  wrong signal: `on_new_task` copies an entry to every child, at any level, and those copies
  outlive their command.
- **Pins.**
  - `pins_complete()` needs a link pin for every exit hook, including both write hooks
    (`loader.rs:846`). Detaching them by removing their pins makes the next same-build start
    replace the set without draining it, which loses unread rings and forgets terminal
    bindings.
  - No program is pinned. So a daemon that took a set over cannot attach a hook, only set the
    level.
- **Upgrades and rollbacks.** Only a daemon of the same build takes a pinned set over. Any other
  build drains it and replaces it, which is the normal upgrade path.

## Options

### A. Attach the write hooks only while needed, through pinned programs (no kernel change)

The write and splice programs are pinned as programs. A daemon attaches or detaches them by
link pin, and `pins_complete` stops requiring their link pins.

**Rejected** by both judges as fatal:
- Without a kernel change the object id is unchanged. So an older build takes the new layout for
  its own.
- A rollback at `ptys` then finds the set incomplete and replaces it without draining, which is a
  new capture gap.
- Program pins the old build never removes are later taken for live ones.

### B. Attach the write hooks only at `pipes`, or while any budget is live (kernel change)

**Rule.** The write and splice hooks are attached while the level is `pipes` or `OUT_BUDGET`
has entries.

**How it changes.**
- Raising to `pipes` attaches them before the level is written.
- Lowering writes the level at once. Each sync then detaches the hooks after `OUT_BUDGET` is
  seen empty, and a check in `follow()` closes the race with an exec that read the old level.
- The programs are pinned as programs, so any daemon can switch them with no reload and no dip
  to `shells`.
- `pins_complete` stops needing their link pins.
- The kernel change gives a new object id, so the first start is the usual drain and replace.

**Gain.** All 55–65 ns at a fresh `ptys` start and on a same-build takeover of it. Nothing at
`pipes`. After any time at `pipes`, nothing until the last followed command ends, and a user
service started then can keep that from happening for its whole life.

**Size.** About 170 lines in four files, most in the loader.

**What the judges found** (scores 7 and 6.5, nothing fatal):
- Partial states need per-hook handling, or a raise can leave one hook off and lose output with
  nothing counted. Those states come from a crash between two unpins, or a failed unpin.
- A crash between the two halves of a splice pair fails `current_pins`, and the next start then
  replaces instead of taking over.
- Re-attaching a pinned program soon after unpinning its link can fail with `EBUSY`.
  In a Linux 7.3.8 guest, queuing both level changes before waking the capture loop
  reproduced the failure in 21 of 22 transitions from `pipes` to `ptys` and back.
  Running the two requests sequentially missed it in 200 trials.
- For a taking-over daemon to read `OUT_BUDGET` it must look the map up by id, which needs
  `CAP_SYS_ADMIN`. A daemon without it is documented as supported, and its hooks would then
  never detach.

### C. A kernel-side count of live budgets, checked first (kernel change only)

**Rule.** An unpinned one-word map counts `OUT_BUDGET` entries. Every insert and removal goes
through two helpers. `followed()` and the splice hooks return at once when the count is 0,
before the pid helper and the `CMD_OF` lookup.

**What stays the same.** The loader, pins, takeover, `set_level` and the daemon.

**Gain.** 10–16 ns of the 55–65 at every level while nothing is followed. That is always at a
fresh `ptys` start, and at `pipes` between followed commands. The ~45 ns trampoline stays.

**Size.** About 35 lines in `crates/ttx-bpf/ebpf/src/main.rs`.

**What the judges found** (7.5 and 7.5, nothing fatal):
- `OUT_BUDGET` inserts replace an existing key. A count of +1 per insert can therefore stick
  above 0, which wastes the gain but never loses output. Counting only inserts that add a key
  fixes it.
- A count stuck high is invisible, so it needs a stat.
- At `pipes`, followed user services probably keep the count above 0. This is unverified.

## Rejected outright

- **An entry hook instead of an exit hook:** it has no return value, so partial and failed
  writes would place bytes wrongly.
- **Narrower hooks** (`pipe_write`, `sock_write_iter`, each filesystem's `write_iter`): the
  trampoline moves onto most of the host's write traffic, and `cmd > file` on a filesystem not
  hooked is silently lost.

## Recommendation

C now. It is small, touches only the kernel programs, and has no failure that loses output.

B only if the host's write rate makes ~45 ns per write matter. At 100,000 writes a second, 45 ns
is 0.45% of one CPU. B's gain is also only at `ptys`, and lost after any time at `pipes`. Its
partial states, re-attach timing and `CAP_SYS_ADMIN` dependency are where the risk is.

## As built

The loader now also removes idle write links below `pipes`. Both return hooks must be
attached before the kernel admits new pipe captures. The loader retries a busy attachment
within one 150 ms budget for the pair. Other errors return immediately. With this change,
all 90 queued pairs completed in the guest, with a median of 19.5 ms from releasing the
capture loop to receiving both replies. The guest also keeps a second link busy past the
deadline to check that the lower level remains in force and a later retry records output.

- **Count exact.** A budget is inserted with `BPF_NOEXIST`, so a second command of the same id
  is refused, counted as unfollowed, rather than taking the first one's budget. Two commands
  started at one clock reading had the same id until P153.
- **Exits stay ungated.** The splice exits (`splice_read_exit`, `splice_done`) are left without
  the check, so a thread's splice depth is always cleared.
- **Visible in the bench.** `scripts/kvm/bpfstat.c` prints the count, and
  `scripts/kvm/bench-writetax.sh` fails unless it reads 1 with one command followed and 0
  after. On a host, `bpftool map dump name OUT_LIVE` shows it.
- **Results** (KVM, bpf_stats off, 9 reps, each against its own no-daemon base):

  | | Before | After |
  |---|---|---|
  | Fresh `ptys` | +61.5 ns | +45.7 ns |
  | `pipes`, nothing followed | +54.7 ns | +42.9 ns |
  | `pipes`, one command followed | +53.1 ns | +54.4 ns |
  | Same-build takeover at `pipes` | +56.8 ns | +48.5 ns |

### Reusing verified programs

The loader keeps the program descriptors when it detaches links. It can then restore the
links without loading and verifying the programs again. On a pinned takeover, only the
two write programs need to be reopened. Check their tracing targets, the program ID of
any existing link and the link type before relying on them. This works with the service's
reduced capabilities. A partial attachment leaves new pipe capture disabled. Cleanup
errors trigger one warning per incident and a retry each sync while storage keeps running.

The KVM guest measured 18 immediate `shells → pipes` requests per case, from RPC request
to reply. A fresh daemon had already loaded the full set at startup.

| Mode | Previous median | Reuse median |
|---|---:|---:|
| Direct pins | 591 ms | 116 ms |
| Unpinned | 736 ms | 59 ms |
| Live upgrade dispatchers | 129 ms | 121 ms |
| Direct pins after takeover | 18 ms | 19 ms |

Waiting 250 ms between the two requests reduced the direct-pins median to 63 ms in 20
trials. At `shells`, retention costs ten extra program descriptors with direct pins
(56 KiB of reported program memory) or dispatchers (40 KiB), and twelve without pins
(72 KiB). Those totals exclude shared maps. A guest checked the program run counters
across 512 terminal writes and saw no detached terminal program run.

