# What a command writes a little at a time is kept whole, and once, beside others that write as
# fast as they can: the kernel skips a hook that a preempted task on the same CPU is still
# inside, so each write has two that it skips for different reasons.
set -euo pipefail
[[ $$ == 1 ]]
: "${data:?guest store}" "${session:?guest cgroup}"
for cpu in /sys/devices/system/cpu/cpu[2-9]; do [[ ! -e $cpu/online ]] || echo 0 >"$cpu/online"; done
lines=20000 rounds=5 writers=4
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes)
start "${options[@]}"
unsaid 'no second hook'

# Only the pinned programs span the restart.
bpfstat snap /tmp/beside.before 0
run() { ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" 2>/dev/null | wc -l ); }
for ((i=0; i<3; i++)); do
    run bench blocks 400000000000 65536 >/dev/null &
done
settle 0.5
for ((round=0; round<rounds; round++)); do
    # The hooks taken off and put back, then those of a daemon that takes them over.
    case $round in
        2) ttx capture level shells; ttx capture level pipes ;;
        3)
            stop
            start "${options[@]}"
            said 'taking over pinned programs'
            unsaid 'no second hook'
            ;;
    esac
    small=()
    for ((w=0; w<writers; w++)); do
        if ((w % 2)); then
            run bench vectors "$lines" "BESIDE-$round-$w" >"/tmp/got.$round.$w" &
        else
            run bash -c "for ((i=0; i<$lines; i++)); do echo \"BESIDE-$round-$w-\$i;\"; done" >"/tmp/got.$round.$w" &
        fi
        small+=("$!")
    done
    for pid in "${small[@]}"; do wait "$pid"; done
done
settle 1
bpfstat diff /tmp/beside.before 0 beside 0 >/tmp/beside.diff
grep -E ' on_(write|writev|do_writev|ksys_write)' /tmp/beside.diff || true
grep -qE ' on_ksys_write_r .*misses=[1-9]' /tmp/beside.diff || fail "the kernel skipped no write: nothing was tried"
wanted=0
for got in /tmp/got.*; do wanted=$((wanted + $(cat "$got"))); done
((wanted == lines * rounds * writers)) || fail "the commands wrote $wanted lines"
{ grep -rahoE 'BESIDE-[0-9]-[0-9]-[0-9]+;' "$data"/runs --include='*.out' || true; } | sort >/tmp/lines
kept=$(sort -u /tmp/lines | wc -l)
lost=$((wanted - kept))
echo "TTX-BENCH beside kept=$kept of=$wanted lost=$lost"
[[ $(wc -l </tmp/lines) == "$kept" ]] || fail "a line was recorded twice"

# The two are skipped apart, not never together: one line in 100,000 is let go.
((lost * 100000 <= wanted)) || fail "$lost lines lost"
echo TTX-CONTROL-OK
