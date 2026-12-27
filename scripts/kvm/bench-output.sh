# Compare equal bursts on a followed destination, all kept whole, then one written faster than the
# ring may be filled, whose middle is passed over.
# Run with `just kvm-acceptance bench-output`. Check actual gaps after draining.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
# Room for all that is written: what is missing is then what the kernel did not send.
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes --output-max 64M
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

    # Let the recorder drain between rounds: what the ring cannot hold would be lost too.
    sleep 0.25
done
bursts=$missing
burst sustained 33554432 4096

# Older objects provide a baseline without the split.
bpfstat snap /tmp/after "$daemon"
declare -A counters
while read -r key value _; do
    if [[ $key == stat:out_* ]]; then counters[${key#stat:out_}]=$value; fi
done </tmp/after
if [[ -v counters[write_bytes] ]]; then
    (( bursts == 0 )) || fail "$bursts bytes of the bursts lost"
    (( counters[write_bytes] == 0 )) || fail "a write is limited by its size"
    (( missing == 0 && counters[limit_bytes] == 0 )) || fail "lost, not passed over"
fi

# The output writer reports after sync. Capture collects its result on
# a separate one-second tick, so a single sample can still read zero.
for ((sample=0; sample<12; ++sample)); do
    settle 0.25
    missing=$(ttx status --json |
        jq '[.capture.losses[] | select(.cause | startswith("output")) | .bytes // 0] | add // 0')
    if (( missing > 0 )); then break; fi
done
(( missing > 0 && missing <= 33554432 - 5242880 - 2621440 )) || fail "$missing bytes passed over"
stop
gaps=$(gapcheck "$data"/runs/*/*/*.out) || fail "reading recorded gaps: $gaps"
echo "TTX-BENCH $gaps"
[[ "$gaps" == "TTX-MIX-PIPE-GAPS bytes=$missing destinations=$destinations clean_ends=$destinations" ]] ||
    fail "expected $destinations streams with $missing bytes missing"
echo TTX-CONTROL-OK
