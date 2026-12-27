# Mixed load: twenty flooding pipes beside an observed and a managed terminal, with one
# archive write stalled and both kinds of poll interrupted. Terminals lose nothing; pipes report their gaps.
set -euo pipefail
LD_PRELOAD=/lib64/libttx-stall.so ttxd --data-dir /var/lib/ttx --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes 2>/tmp/daemon.err &
daemon=$!
for ((attempt=0; attempt<100; attempt++)); do
    kill -0 "$daemon" || { cat /tmp/daemon.err; fail "daemon stopped during mixed load startup"; }
    if ttx list >/dev/null 2>&1; then break; fi
    sleep 0.05
done
ttx list >/dev/null
flood=()
for ((writer=0; writer<20; writer++)); do
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid /bin/mix pipe | cat >/dev/null
    ) &
    flood+=("$!")
done
sleep 0.1
script -qec '/bin/mix OBSERVED /tmp/observed-latency' /dev/null >/dev/null &
observed=$!
ttx shell /bin/mix MANAGED /tmp/managed-latency </dev/null >/dev/null &
managed=$!
recording=
for ((attempt=0; attempt<60; attempt++)); do
    for segment in /var/lib/ttx/terminals/*/*.seg; do
        [[ -f "$segment" ]] || continue
        if grep -aq 'TTX-MIX-OBSERVED-0000' "$segment"; then
            dir=${segment%/*}
            recording=${dir##*/}
            break 2
        fi
    done
    sleep 0.02
done
[[ -n $recording ]] || fail "first observed marker was not stored"
ttx attach --observed "$recording" >/tmp/viewer.out 2>/tmp/viewer.err &
viewer=$!
sleep 0.10
: > /run/ttx/stall-now
wait "$observed"
wait "$managed"
for pid in "${flood[@]}"; do wait "$pid"; done
sleep 1
[[ ! -e /run/ttx/stall-now ]] || fail "archive write never reached the requested stall"
kill -TERM "$daemon"
wait "$daemon"
wait "$viewer" || true
grep -Eq 'TTX-MIX-OBSERVED-01[0-5][0-9]' /tmp/viewer.out || fail 'viewer missed late output'
echo 'TTX-MIX-VIEWER: observed stream delivered late output'
cat /tmp/observed-latency /tmp/managed-latency
count_markers() {
    local tier=$1 dest=$2
    (
        cd "$dest"
        grep -raho "TTX-MIX-$tier-[0-9][0-9][0-9][0-9]" --include='*.seg' . || true
    ) | {
        local count=0 line counter
        local -A seen=()
        while IFS= read -r line; do
            counter=${line##*-}
            [[ -z ${seen[$counter]:-} ]]
            seen[$counter]=1
            count=$((count+1))
        done
        test "$count" -eq 160
        [[ -n ${seen[0000]:-} && -n ${seen[0159]:-} ]]
        printf 'TTX-MIX-COUNT tier=%s count=%s expected=160\n' "$tier" "$count"
    }
}
count_markers OBSERVED /var/lib/ttx/terminals
count_markers MANAGED /var/lib/ttx/owned
echo TTX-MIX-STOP-COUNTERS
counters=$(cat /var/lib/ttx/clean-stop) || fail "missing clean-stop counters"
[[ "$counters" =~ ^[0-9]+\ [0-9]+\ [0-9]+$ ]] || fail "bad clean-stop counters: $counters"
read -r byte_drops meta_drops lost_bytes <<<"$counters"
printf "tty_reports=%s meta_reports=%s tty_lost_bytes=%s\n" "$byte_drops" "$meta_drops" "$lost_bytes"
grep -ral 'TTX-MIX-PIPE' /var/lib/ttx/runs --include='*.out' > /tmp/pipes
packet_paths=0
while IFS= read -r path; do packet_paths=$((packet_paths+1)); done </tmp/pipes
printf 'TTX-MIX-PIPE-RECORDINGS=%s\n' "$packet_paths"
# What the kernel could not hand over, as the daemon logged it: a pipe recording short of 20
# with neither count above zero is unexplained.
logged() {
    local n=0 count
    sed -nE "s/.*ttxd: ([0-9]+) $1.*/\\1/p" /tmp/daemon.err >/tmp/counts || return 1
    while read -r count; do n=$((n + count)); done </tmp/counts || return 1
    echo "$n"
}
unrecorded=$(logged 'commands without a terminal went unrecorded') || fail "cannot count unrecorded commands"
unkept=$(logged "commands' output went unkept") || fail "cannot count unkept output"
printf 'TTX-MIX-KERNEL-LOSS args=%s unfollowed=%s\n' "$unrecorded" "$unkept"
mapfile -t paths </tmp/pipes
gaps=$(gapcheck "${paths[@]}") || fail "pipe gap check failed: $gaps"
echo "$gaps"
[[ "$byte_drops $meta_drops $lost_bytes" == "0 0 0" ]] || fail "terminal capture lost data: $byte_drops $meta_drops $lost_bytes"
[[ "$packet_paths" == 20 ]] || {
    cat /tmp/daemon.err
    ls /var/lib/ttx/runs/*/ | wc -l
    cause="unexplained: no kernel loss logged"
    [[ $unrecorded == 0 && $unkept == 0 ]] || cause="kernel loss: $unrecorded argument lists, $unkept unfollowed"
    fail "$packet_paths of 20 pipe recordings ($cause)"
}
[[ "$gaps" =~ bytes=[1-9][0-9]*\ destinations=20\ clean_ends=[1-9] ]] || fail "pipe gaps: $gaps"
grep -qF TTX-GUEST-WAIT-EINTR /tmp/daemon.err || fail "the interrupted main wait was not exercised"
grep -qF TTX-GUEST-POLL-EINTR /tmp/daemon.err || fail "the interrupted ring poll was not exercised"
grep -qF TTX-MIX-WRITER-STALL /tmp/daemon.err || fail "the stalled archive write was not exercised"
echo TTX-CONTROL-OK
