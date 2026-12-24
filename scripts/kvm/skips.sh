# The kernel skips a hook that a preempted task on the same CPU is still inside. On two CPUs with
# a terminal printing at full speed that happens to a few in a hundred of another terminal's
# writes: every one of those is recorded, or a counter says that it was not. The counter is the
# host's, so a full ring that loses some of the burst can excuse an answer missed for another
# reason; the burst is small enough that this is seldom so (`counted=0`).
set -euo pipefail
for cpu in /sys/devices/system/cpu/cpu[2-9]; do [[ ! -e $cpu/online ]] || echo 0 >"$cpu/online"; done
samples=1200 rounds=0
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
bpfstat snap /tmp/skips.before "$daemon"

# Whether the kernel skipped both the entry and the first exit since the start.
tried() {
    bpfstat diff /tmp/skips.before "$daemon" skips 0 >/tmp/skips.diff
    grep -qE ' on_pty_write .*misses=[1-9]' /tmp/skips.diff &&
        grep -qE ' on_pty_output .*misses=[1-9]' /tmp/skips.diff
}

# It skips by chance, so the load is repeated until it has.
until ((rounds > 0)) && tried; do
    ((rounds < 5)) || fail "the kernel skipped no hook: nothing was tried"
    rounds=$((rounds + 1))
    load=()
    for ((i=0; i<4; i++)); do
        ( echo "$BASHPID" >"$session/cgroup.procs"; exec setsid bash -c 'budget pipe 8 | cat >/dev/null' ) &
        load+=("$!")
    done
    script -qec 'budget burst 16777216 2000 8 2>/dev/null' /dev/null >/dev/null &
    load+=("$!")
    settle 0.5
    budget echo "skips$rounds" "$samples" 5000 -- budget peer "skips$rounds" /tmp/write
    for pid in "${load[@]}"; do wait "$pid" || true; done
done
grep -E 'on_pty_|stat:byte_drop' /tmp/skips.diff
stop
for dir in "$data"/terminals/*; do ttx debug cat "$dir"/*.seg; done |
    { grep -aoE 'TTX-BUD-skips[0-9]-[0-9]{6};' || true; } | sort >/tmp/answers
wanted=$((samples * rounds))
answers=$(sort -u /tmp/answers | wc -l)
counted=$(sed -n 's/.* stat:byte_drop +//p' /tmp/skips.diff)
missed=$((wanted - answers))
echo "TTX-BENCH skips recorded=$answers of=$wanted counted=${counted:-0}"
[[ $(wc -l </tmp/answers) == "$answers" ]] || fail "an answer was recorded twice"
((missed <= ${counted:-0})) || fail "$missed answers missed, ${counted:-0} writes counted"
((missed == 0)) || said 'capture missed part or all'
echo TTX-CONTROL-OK
