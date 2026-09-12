# E8: foreground handoffs at the job-control ioctl

Question: does an `fexit` on `tty_jobctrl_ioctl` see every foreground
process group change (TIOCSPGRP) and controlling-tty acquisition (TIOCSCTTY)
with the caller's task context, so the daemon can attribute a terminal's
foreground interval to a process group without shell cooperation? And what
does the shell-side double look like: bash and fish both call tcsetpgrp in
the parent and in the child before exec, so one command should show two
handoffs to the same group.

`tiocspgrp` itself is inlined out of this kernel's BTF, and the
`sys_enter_ioctl` tracepoint is off the table after E2 found the BPF program
on `sys_enter_*` tracepoints running for a fraction of calls. The job-control
dispatcher is present and takes `(tty, real_tty, file, cmd, arg)`.

Build:

```sh
cargo build --release
```

Run. Terminal A, leave running:

```sh
sudo target/release/e8-fgproc run /tmp/e8.tsv
```

Terminal B is a fish shell. Run these one at a time, waiting for each to
finish:

```sh
sleep 2
ls | wc -l
sleep 5          # press Ctrl-Z after a second, then:
fg               # let it finish
bash             # then inside bash:
sleep 2
ls | wc -l
exit
```

Then Ctrl-C in terminal A. Every line is one ioctl: relative time, SPGRP or
SCTTY, pts, caller comm and pid with the caller's own pgrp and sid, the
target group and its leader's comm, the return value, and a note saying whether the target group is the
caller's own pid (a child claiming the terminal before exec, or a shell
reclaiming it), the caller's current group, or another group.

Pass criteria:

1. Each command shows a handoff to a new group and a handoff back to the
   shell's group, with the caller being the shell process.
2. The child-side call appears (note `self (child side)`) for shells that
   make it, in a task whose comm is still the shell's.
3. Ctrl-Z and fg show the group leaving and returning to the foreground.
4. The pipeline shows one group for both processes.
5. Return values are 0; the pts is the fish terminal's inner pts throughout.

Run 2026-09-11 (user, root, fish 4.6 and bash 5.3 on kernel 7.1.9): the hook
saw every handoff in caller context with return 0 and a stable pts. What
the shells actually do, from `/tmp/e8.tsv`:

- fish hands the terminal to a job from the shell process only (no child
  side), and reclaims it with two calls a few microseconds apart. Ctrl-Z
  and `fg` show the group leaving and returning; the `sleep 5` interval is
  5.002 s wall clock across the stop.
- fish made no forward handoff at all for `ls | wc -l`, only the reclaim.
  The pipeline completed before fish reached its handoff, which fish skips
  for a job that is already done. Criterion 1 therefore fails for short jobs
  under fish, and the daemon cannot infer foreground intervals from
  TIOCSPGRP alone.
- bash's forward handoff comes from the child before exec (comm still
  `bash`, pid equal to the new group); the parent checks the current owner
  and skips when the child won. The second pipeline member also calls in
  from the child with the leader's group. Reclaims come from the shell.
- bash's command substitutions and prompt commands (starship) call from a
  child into the shell's own group before every prompt, a free
  prompt-drawn marker under bash.
