# Seven pairs of fixed loads per boot. Compare daemon CPU as well as wall
# time, and reject faster runs that lost input or double-counted execs.
set -euo pipefail
[[ $$ == 1 ]]

# Include the PTY's newline translation in the reference. Keep generating
# the reference and decoding the archive outside the timed intervals.
script -qec 'bench lines 8388608 80 2>/dev/null' /dev/null </dev/null >/tmp/reference
echo 1 >/proc/sys/kernel/bpf_stats_enabled
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
settle
for rep in {0..6}; do
    bpfstat snap /tmp/snap "$daemon"
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid bench spawn 1200 /bin/bench 2>/tmp/wall
    )
    settle 0.15
    printf 'TTX-BENCH spawn%s load %s\n' "$rep" "$(cat /tmp/wall)"
    bpfstat diff /tmp/snap "$daemon" "spawn$rep" 0

    bpfstat snap /tmp/snap "$daemon"
    script -qec 'bench lines 8388608 80 2>/tmp/wall' /dev/null </dev/null >/dev/null
    settle 0.2
    printf 'TTX-BENCH tty%s load %s\n' "$rep" "$(cat /tmp/wall)"
    bpfstat diff /tmp/snap "$daemon" "tty$rep" 8388608
done
bpfstat snap /tmp/final "$daemon"
for counter in byte_drop byte_read_err lost_output_bytes args_drop meta_drop; do
    grep -q "^stat:$counter 0 " /tmp/final || fail "missing or nonzero $counter"
done
stop
terminals=("$data"/terminals/*)
((${#terminals[@]} == 7)) || fail "expected seven terminals, got ${#terminals[@]}"
for dir in "${terminals[@]}"; do
    ttx debug cat "$dir"/*.seg | cmp - /tmp/reference || fail "output differs for $dir"
done
echo "TTX-BENCH verified 7 streams of $(wc -c </tmp/reference) bytes"
host

# Each pair includes two bench drivers in addition to the 1200 children.
commands=$(grep -c -E ' exec +bench\[' /tmp/host.txt || true)
echo "TTX-BENCH counted $commands"
((commands == 7 * (1200 + 2))) || fail "expected 8414 execs, got $commands"
echo TTX-CONTROL-OK
