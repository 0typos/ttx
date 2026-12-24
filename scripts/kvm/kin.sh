# The kernel skips a hook that a preempted task on the same CPU is still inside. A process made
# meanwhile must still be private if its maker is: what an agent under `ttx private` runs, off
# the terminal, beside more new processes than two CPUs can run.
set -euo pipefail
for cpu in /sys/devices/system/cpu/cpu[2-9]; do [[ ! -e $cpu/online ]] || echo 0 >"$cpu/online"; done
commands=3000 rounds=0
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
bpfstat snap /tmp/kin.before "$daemon"

# In a login user's session, where commands without a terminal are recorded.
run() { ( echo "$BASHPID" >"$session/cgroup.procs"; exec "$@" ) >/dev/null; }
run setsid -w kin leave 5 KIN-PUBLIC
settle 1

tried() {
    bpfstat diff /tmp/kin.before "$daemon" kin 0 >/tmp/kin.diff
    grep -qE ' on_new_task .*misses=[1-9]' /tmp/kin.diff
}
# It skips by chance, so the load is repeated until it has.
until ((rounds > 0)) && tried; do
    ((rounds < 5)) || fail "the kernel skipped no hook: nothing was tried"
    rounds=$((rounds + 1))
    run setsid kin load 8 40 &
    load=$!
    settle 0.5
    agents=()
    for ((i=0; i<2; i++)); do
        # Refused, and started again, when the terminals change while it is being authorized.
        run script -qec "for n in 1 2 3 4 5; do ttx private kin leave $commands KIN-SECRET$i && exit; done; exit 1" /tmp/agent$i.out &
        agents+=("$!")
    done
    for pid in "${agents[@]}"; do wait "$pid" || fail "an agent ended with $?: $(cat /tmp/agent*.out)"; done
    wait "$load"
done
grep -E 'on_new_task|on_task|on_exec|on_exit|private' /tmp/kin.diff || true
settle 1
stop
grep -raqF KIN-PUBLIC "$data" || fail "the same commands outside a private terminal are not recorded: nothing was tried"
leaked=$({ grep -raohE 'KIN-SECRET[0-9]-[0-9]{6}' "$data" || true; } | sort -u | wc -l)
echo "TTX-BENCH kin private=$((commands * rounds * 2)) recorded=$leaked"
((leaked == 0)) || fail "$leaked commands of a private terminal recorded"
echo TTX-CONTROL-OK
