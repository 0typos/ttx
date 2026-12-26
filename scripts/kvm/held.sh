# The kernel runs no tracepoint program on a CPU where a preempted task is changing a BPF map. A
# program root's rules hold must be held even when its exec is one of those: what it writes is
# never kept as the output of the command that started it. A second hook, which the kernel does
# not skip then, records its start and its end.
set -euo pipefail
for cpu in /sys/devices/system/cpu/cpu[2-9]; do [[ ! -e $cpu/online ]] || echo 0 >"$cpu/online"; done
commands=3000 rounds=0
mkdir -p /etc/ttx
cat /bin/kin >/bin/held
chmod 755 /bin/held
printf '[[rules]]\non = "run"\nprogram = ["/bin/held"]\nno_output = true\n' >/etc/ttx/ttxd.toml
chmod 755 /etc/ttx
chmod 644 /etc/ttx/ttxd.toml
start --config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
bpfstat snap /tmp/held.before "$daemon"

# A command of its own in a login user's session, whose output is followed.
run() { ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" | wc -c >/dev/null ); }
run kin start 5 /bin/kin HELD-PUBLIC

tried() {
    bpfstat diff /tmp/held.before "$daemon" held 0 >/tmp/held.diff
    grep -qE ' on_exec .*misses=[1-9]' /tmp/held.diff
}
until ((rounds > 0)) && tried; do
    ((rounds < 5)) || fail "the kernel skipped no exec: nothing was tried"
    rounds=$((rounds + 1))
    run kin start $commands /bin/held HELD-SECRET &
    held=$!
    # The command itself is recorded: its own exec is before the load.
    settle 0.5
    kin maps 6 20 || fail "the load ended with $?"
    wait "$held" || fail "the commands ended with $?"
done
grep -E 'on_exec' /tmp/held.diff || true
settle 1
stop
grep -raqF HELD-PUBLIC-000004 "$data/runs" --include='*.out' || fail "the same command's output is not kept unheld: nothing was tried"
grep -raqF HELD-SECRET "$data/runs" --include='*.out' || fail "the command that starts the held ones is not recorded: nothing was tried"
leaked=$({ grep -raohE 'HELD-SECRET-[0-9]{6}' "$data/runs" --include='*.out' || true; } | sort -u | wc -l)
echo "TTX-BENCH held held=$((commands * rounds)) recorded=$leaked"
((leaked == 0)) || fail "$leaked outputs of a held program recorded"
host
for what in exec exit; do
    { grep -oE " $what +held\[[0-9]+\]" /tmp/host.txt || true; } | sort >/tmp/held.$what
    frames=$(wc -l </tmp/held.$what) each=$(sort -u /tmp/held.$what | wc -l)
    echo "TTX-BENCH held $what=$frames"
    ((frames == each)) || fail "an $what recorded twice: $frames of $each commands"
    ((each == commands * rounds)) || fail "$what recorded of $each of $((commands * rounds)) commands"
done
echo TTX-CONTROL-OK
