
# A terminal flood with a live viewer attached (`ttx attach --observed`) beside the same flood
# unwatched, three reps each: `TTX_KVM_TIMEOUT=400 scripts/kvm/run.sh bench-watch`. A viewer
# shrinks the daemon's drain passes; this shows whether the kernel then loses bytes (stat
# lines) and what the daemon spends. Not a pass/fail gate.
set -e
tty_bytes=$((32 << 20))
echo 1 >/proc/sys/kernel/bpf_stats_enabled
# One load: `run LABEL BYTES COMMAND...`, its own wall line kept from /tmp/wall.
run() {
    local label=$1 bytes=$2; shift 2
    bpfstat snap /tmp/snap "$daemon"
    "$@"
    sleep 1.5
    printf 'TTX-BENCH %s load %s\n' "$label" "$(cat /tmp/wall)"
    bpfstat diff /tmp/snap "$daemon" "$label" "$bytes"
}
tty_lines() { script -qec "bench lines $tty_bytes 80 2>/tmp/wall" /dev/null >/dev/null; }
# The same flood, its recording found by a marker it prints first and watched to the end.
watched() {
    script -qec "printf TTX-WATCH-$rep; sleep 1; bench lines $tty_bytes 80 2>/tmp/wall" \
        /dev/null >/dev/null &
    local writer=$! recording=
    for ((attempt=0; attempt<100; attempt++)); do
        for segment in "$data"/terminals/*/*.seg; do
            if grep -aq "TTX-WATCH-$rep" "$segment" 2>/dev/null; then
                dir=${segment%/*}
                recording=${dir##*/}
                break 2
            fi
        done
        sleep 0.02
    done
    [[ -n $recording ]] || echo "TTX-BENCH no recording found"
    ttx attach --observed "$recording" >/dev/null 2>/tmp/viewer.err &
    local viewer=$!
    wait "$writer"
    sleep 0.5
    # A viewer the daemon cut says why.
    kill "$viewer" 2>/dev/null || sed 's/^/TTX-BENCH viewer-ended /' /tmp/viewer.err
    wait "$viewer" 2>/dev/null || true
}
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
sleep 0.5
for rep in 1 2 3; do
    run "r$rep.tty_lines_plain" $tty_bytes tty_lines
    run "r$rep.tty_lines_watched" $tty_bytes watched
done
stop
echo TTX-CONTROL-OK
