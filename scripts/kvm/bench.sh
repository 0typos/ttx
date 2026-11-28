
# Capture cost under fixed loads, not a pass/fail gate: `TTX_KVM_TIMEOUT=900 scripts/kvm/run.sh bench`
# prints TTX-BENCH lines (TTX_KVM_PERF=1 adds a profile of the daemon), and
# scripts/kvm/bench-summary.py takes their medians. Each rep runs every load without the daemon
# (bN: the system's own cost), then under it (rN), each measured with bpfstat: per-program runs
# and ns (bpf_stats), the kernel's loss counters, IRQ-work interrupts (ring wakeups) and the
# daemon's CPU and wakeups, per MiB where the load has a size.
set -e
reps=5
tty_bytes=$((32 << 20))
block_bytes=$((128 << 20))
pipe_bytes=$((256 << 20))
writes=2000000
spawns=2000
echo 1 >/proc/sys/kernel/bpf_stats_enabled
# One load: `run LABEL BYTES COMMAND...`, its own wall line kept from /tmp/wall.
run() {
    local label=$1 bytes=$2; shift 2
    local pid=${daemon:-0} disk
    bpfstat snap /tmp/snap "$pid"
    disk=$(recorded)
    "$@"
    sleep 1.5
    printf 'TTX-BENCH %s load %s\n' "$label" "$(cat /tmp/wall)"
    bpfstat diff /tmp/snap "$pid" "$label" "$bytes"
    printf 'TTX-BENCH %s disk +%s\n' "$label" "$(( $(recorded) - disk ))"
}
# Bytes of terminal recordings on disk.
recorded() { { cat "$data"/terminals/*/*.seg 2>/dev/null || true; } | wc -c; }
tty_lines() { script -qec "bench lines $tty_bytes 80 2>/tmp/wall" /dev/null >/dev/null; }
tty_blocks() { script -qec "bench blocks $block_bytes 2>/tmp/wall" /dev/null >/dev/null; }
devnull() { bench devnull $writes 2>/tmp/wall; }
# A command something other than a person started: no terminal, its own session, in a
# user's session cgroup, writing to a pipe. Its output is followed and rate-limited.
pipe() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid bench blocks $pipe_bytes 2>/tmp/wall | cat >/dev/null
    )
}
spawn() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid bench spawn $spawns /bin/bench 2>/tmp/wall
    )
}
loads() {
    local tag=$1
    run "$tag.tty_lines" $tty_bytes tty_lines
    run "$tag.tty_blocks" $block_bytes tty_blocks
    run "$tag.devnull" 0 devnull
    run "$tag.pipe" 0 pipe
    run "$tag.spawn" 0 spawn
}
for ((rep=1; rep<=reps; rep++)); do
    daemon=
    loads "b$rep"
    # Pinned, as deployed: output events carry receipts there.
    start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
    sleep 1
    if ((rep == 1)); then
        echo 'wall_ns=0 bytes=0 calls=0' >/tmp/wall
        run idle 0 sleep 2
    fi
    loads "r$rep"
    # Unpinned, the hooks detach for the next rep's loads without them.
    ((rep == reps)) || { stop; rm -rf /sys/fs/bpf/ttx "$data"; }
done
# With perf in the guest (TTX_KVM_PERF=1): where the daemon's time goes under each terminal load.
if command -v perf >/dev/null; then
    for load in tty_lines tty_blocks; do
        perf record -q -F 4999 -p "$daemon" -o /tmp/perf.data 2>/tmp/perf.err &
        recorder=$!
        sleep 0.3
        "$load"
        sleep 1.5
        kill -INT "$recorder" 2>/dev/null || sed "s/^/TTX-BENCH perf-error /" /tmp/perf.err; wait "$recorder" || true
        # The guest's memory is its disk.
        rm -rf "$data"/terminals
        perf report -i /tmp/perf.data --stdio --no-children --sort dso,sym --percent-limit 0.7 2>/dev/null |
            grep '%' | sed "s/^/TTX-BENCH perf.$load /"
        # The daemon's syscalls under the load: a poll and a run of bpf(2) reads each pass.
        perf stat -x, -p "$daemon" -o /tmp/perf.stat -e 'syscalls:sys_enter_bpf,syscalls:sys_enter_poll,syscalls:sys_enter_ppoll,syscalls:sys_enter_write,syscalls:sys_enter_pwrite64,syscalls:sys_enter_clock_gettime' 2>/tmp/perf.err &
        recorder=$!
        sleep 0.3
        "$load"
        sleep 1.5
        kill -INT "$recorder" 2>/dev/null || sed "s/^/TTX-BENCH perf-error /" /tmp/perf.err; wait "$recorder" || true
        grep -v '^#\|^$' /tmp/perf.stat | sed "s/^/TTX-BENCH syscalls.$load /"
    done
fi
grep -a 'ttxd:' /tmp/daemon.err | grep -v 'capturing into\|recording level\|terminals to resume' | head -20 || true
stop
echo TTX-CONTROL-OK
