# Compare equal bursts on a followed destination, then exhaust its rate budget.
# Run with `just kvm-acceptance bench-output`. Check actual gaps after draining.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
: "${daemon:?guest daemon}"
missing=0
destinations=0
burst() {
    local label=$1 bytes=$2 size=$3 stats lost
    bpfstat snap /tmp/before "$daemon"
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        exec setsid bench blocks "$bytes" "$size" >/tmp/output 2>/tmp/wall
    )
    printf 'TTX-BENCH %s %s\n' "$label" "$(cat /tmp/wall)"
    stats=$(bpfstat diff /tmp/before "$daemon" "$label" "$bytes")
    printf '%s\n' "$stats"
    lost=$(sed -n 's/.*stat:out_lost_bytes +//p' <<<"$stats")
    missing=$((missing + ${lost:-0}))
    destinations=$((destinations + 2)) # stdout and the timing line on stderr
}
for rep in {1..5}; do
    for size in 4096 16384 32768 65536 131072 262144 524288; do
        burst "r$rep.write$size" 1048576 "$size"
    done

    # Let the recorder drain between rounds so ring pressure doesn't mask the cap.
    sleep 0.25
done
burst over 262145 262145
burst sustained 33554432 4096

# Older objects provide a baseline without the split. Each pair of 512 KiB
# writes loses half a MiB. The single write just over 256 KiB loses one byte.
bpfstat snap /tmp/after "$daemon"
declare -A counters
while read -r key value _; do
    if [[ $key == stat:out_* ]]; then counters[${key#stat:out_}]=$value; fi
done </tmp/after
if [[ -v counters[write_bytes] ]]; then
    (( counters[write_bytes] == 5 * 524288 + 1 )) || fail "per-write accounting"
    (( counters[rate_bytes] > 0 )) || fail "rate budget not exercised"
    (( counters[rate_bytes] + counters[write_bytes] == counters[limit_bytes] )) ||
        fail "unexpected limits on independent writers"
    (( missing == counters[limit_bytes] )) || fail "bytes lost outside the capture budget"
fi
stop
gaps=$(gapcheck "$data"/runs/*/*/*.out) || fail "reading recorded gaps: $gaps"
echo "TTX-BENCH $gaps"
[[ "$gaps" == "TTX-MIX-PIPE-GAPS bytes=$missing destinations=$destinations clean_ends=$destinations" ]] ||
    fail "expected $destinations streams with $missing bytes missing"
echo TTX-CONTROL-OK
