
# What the daemon costs when nothing happens: its threads' CPU and wakeups, and IRQ-work
# interrupts (ring wakeups), over quiet windows. `TTX_KVM_TIMEOUT=2400 scripts/kvm/run.sh
# bench-idle`. Cases, alternated each rep: base (no daemon), a (daemon, --no-indexer), ai (daemon
# with its indexer, as deployed), b (a shell silent at a prompt in a tracked pty), c (b with a
# viewer attached), d (b right after a burst of 50 spawns: a timeline of the wakeups after).
# Snapshots read /proc with bash builtins only: a process started in a window is a process event,
# which itself wakes the daemon. With perf in the guest (TTX_KVM_PERF=1) it attributes instead:
# syscalls per thread (perf trace -s), the wakers' kernel stacks (sched:sched_wakeup), and with
# bpf_stats on, which programs run at idle.
set -e
win=60
reps=5
echo 0 >/proc/sys/kernel/bpf_stats_enabled
mkfifo /tmp/quiet /tmp/keys
exec 9<>/tmp/quiet
# Wait SECONDS without starting a process.
quiet() { read -r -t "$1" -u 9 _ || true; }
# snap ARRAY PID...: each thread's cpu ns, voluntary and involuntary switches, and the guest's
# IWI interrupts, context switches and the time, into the associative array named.
snap() {
    local -n out=$1; shift
    out=()
    local pid t cpu comm k v rest iwi=0 f
    for pid in "$@"; do
        for t in /proc/"$pid"/task/*; do
            [[ -r $t/schedstat ]] || continue
            read -r cpu _ <"$t/schedstat" || continue
            read -r comm <"$t/comm" || continue
            local vol=0 inv=0
            { while read -r k v; do
                case $k in
                    voluntary_ctxt_switches:) vol=$v ;;
                    nonvoluntary_ctxt_switches:) inv=$v ;;
                esac
            done <"$t/status"; } 2>/dev/null || continue
            out["$pid/${t##*/}:$comm"]="$cpu $vol $inv"
        done
    done
    while read -r f rest; do
        [[ $f == IWI: ]] || continue
        for v in $rest; do [[ $v =~ ^[0-9]+$ ]] && iwi=$((iwi + v)); done
    done </proc/interrupts
    out[irq]="$iwi 0 0"
    while read -r f v _; do [[ $f == ctxt ]] && out[ctxt]="$v 0 0"; done </proc/stat
    out[time]="${EPOCHREALTIME/./} 0 0"
}
# report LABEL BEFORE AFTER: what changed, as TTX-BENCH lines (time in microseconds).
report() {
    local label=$1
    local -n was=$2 now=$3
    local key a b c x y z
    for key in "${!now[@]}"; do
        read -r a b c <<<"${now[$key]}"
        read -r x y z <<<"${was[$key]:-0 0 0}"
        case $key in
            time) printf 'TTX-BENCH %s window_us=%s\n' "$label" $((a - x)) ;;
            irq) printf 'TTX-BENCH %s irq_work=%s\n' "$label" $((a - x)) ;;
            ctxt) printf 'TTX-BENCH %s guest_ctxt=%s\n' "$label" $((a - x)) ;;
            *) printf 'TTX-BENCH %s thr %s cpu_ns=%s vol=%s invol=%s\n' "$label" "$key" \
                $((a - x)) $((b - y)) $((c - z)) ;;
        esac
    done
}
# The processes whose parent is PID.
children() {
    local p pp
    for p in /proc/[0-9]*; do
        read -r _ _ _ pp _ <"$p/stat" 2>/dev/null || continue
        [[ $pp == "$1" ]] && printf '%s ' "${p#/proc/}"
    done
    return 0
}
# window LABEL PID...: the quiet window itself.
window() {
    local label=$1; shift
    local -A before after
    snap before "$@"
    quiet "$win"
    snap after "$@"
    report "$label" before after
}
fresh() { stop; rm -rf /sys/fs/bpf/ttx "$data"; }
# The default level: at pipes the loop also looks for command output every 200 ms.
pinned() { start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level ptys "$@"; }
# A shell at a prompt in a pty, its keyboard a fifo kept open; the recording found by a marker.
shell=
recording=
open_shell() {
    exec 8<>/tmp/keys
    script -qec 'bash --norc -i' /dev/null <&8 >/dev/null 2>&1 &
    shell=$!
    quiet 0.5
    echo "echo TTX-IDLE-$1" >&8
    recording=
    for ((attempt = 0; attempt < 100; attempt++)); do
        for segment in "$data"/terminals/*/*.seg; do
            if grep -aq "TTX-IDLE-$1" "$segment" 2>/dev/null; then
                dir=${segment%/*}
                recording=${dir##*/}
                break 2
            fi
        done
        quiet 0.05
    done
    [[ -n $recording ]] || echo "TTX-BENCH no recording found"
}
close_shell() {
    kill -9 "$shell" 2>/dev/null || true
    wait "$shell" 2>/dev/null || true
    exec 8>&-
}
burst() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid bench spawn 50 /bin/bench 2>/tmp/wall
    )
}
# d: snapshots at these offsets (ms) after a burst ends.
timeline() {
    local label=$1 at started left frac i=0
    local -A t0 t1 t2 t3 t4 t5 t6 t7 t8 t9
    local offsets=(0 20 50 100 200 500 1000 2000 5000 10000)
    burst
    started=${EPOCHREALTIME/./}
    snap t0 "$daemon"
    # Reported only at the end: a line on the console is itself a write the daemon may see.
    for at in "${offsets[@]:1}"; do
        left=$(( at * 1000 - (${EPOCHREALTIME/./} - started) ))
        printf -v frac '%06d' $((left % 1000000))
        ((left <= 0)) || quiet "$((left / 1000000)).$frac"
        i=$((i + 1))
        snap "t$i" "$daemon"
    done
    for ((i = 1; i < ${#offsets[@]}; i++)); do
        report "$label.${offsets[i - 1]}-${offsets[i]}" "t$((i - 1))" "t$i"
    done
}

if ! command -v perf >/dev/null; then
    for ((rep = 1; rep <= reps; rep++)); do
        window "r$rep.base" 1
        pinned --no-indexer
        quiet 5
        window "r$rep.a" "$daemon"
        fresh
        pinned
        quiet 5
        kids=$(children "$daemon")
        [[ -n $kids ]] || echo "TTX-BENCH r$rep.ai no-indexer"
        quiet 1
        window "r$rep.ai" "$daemon" $kids
        for k in $kids; do
            kill -0 "$k" 2>/dev/null || echo "TTX-BENCH r$rep.ai indexer-gone $k"
        done
        # The next start empties the daemon's log: keep this one's notices.
        grep -a 'ttxd:' /tmp/daemon.err | sed "s/^/TTX-BENCH r$rep.ai log /" || true
        fresh
        pinned --no-indexer
        open_shell "$rep"
        kids=$(children "$shell")
        quiet 3
        window "r$rep.b" "$daemon" "$shell" $kids
        ttx attach --observed "$recording" >/dev/null 2>/tmp/viewer.err &
        viewer=$!
        quiet 3
        kill -0 "$viewer" 2>/dev/null || sed 's/^/TTX-BENCH viewer-ended /' /tmp/viewer.err
        window "r$rep.c" "$daemon" "$viewer"
        kill "$viewer" 2>/dev/null || true
        wait "$viewer" 2>/dev/null || true
        quiet 3
        timeline "r$rep.d"
        close_shell
        fresh
    done
else
    # Attribution: the same states, once each, 30 s.
    win=30
    echo 1 >/proc/sys/net/core/bpf_jit_kallsyms 2>/dev/null || true
    attribute() {
        local label=$1
        perf trace -s -p "$daemon" -o /tmp/trace.txt 2>/tmp/perf.err &
        local tracer=$!
        quiet 1
        quiet "$win"
        kill -INT "$tracer" 2>/dev/null || sed "s/^/TTX-BENCH perf-error /" /tmp/perf.err
        wait "$tracer" || true
        grep -v '^$' /tmp/trace.txt | sed "s/^/TTX-BENCH trace.$label /" || true
        perf record -q -e sched:sched_wakeup -a -g -o /tmp/wake.data 2>/tmp/perf.err &
        tracer=$!
        quiet 1
        quiet "$win"
        kill -INT "$tracer" 2>/dev/null || sed "s/^/TTX-BENCH perf-error /" /tmp/perf.err
        wait "$tracer" || true
        # Each wakeup of a daemon thread (ttxd*, tokio*) with the waker's stack.
        perf script -i /tmp/wake.data -F comm,tid,time,trace,ip,sym 2>/dev/null |
            sed -n '/comm=\(ttxd\|tokio\)/,/^$/p' | head -6000 |
            sed "s/^/TTX-BENCH wakes.$label /" || true
        # Settle after the pipeline above. One exec, exit and fork run in stats.* are
        # bpfstat's own: snap exits and diff starts inside the window.
        quiet 1
        echo 1 >/proc/sys/kernel/bpf_stats_enabled
        bpfstat snap /tmp/snap "$daemon"
        quiet "$win"
        bpfstat diff /tmp/snap "$daemon" "stats.$label" 0
        echo 0 >/proc/sys/kernel/bpf_stats_enabled
    }
    pinned
    quiet 5
    printf 'TTX-BENCH children %s\n' "$(children "$daemon")"
    attribute ai
    fresh
    pinned --no-indexer
    open_shell 1
    quiet 3
    attribute b
    ttx attach --observed "$recording" >/dev/null 2>/tmp/viewer.err &
    viewer=$!
    quiet 3
    kill -0 "$viewer" 2>/dev/null || sed 's/^/TTX-BENCH viewer-ended /' /tmp/viewer.err
    attribute c
    kill "$viewer" 2>/dev/null || true
    wait "$viewer" 2>/dev/null || true
    close_shell
fi
grep -a 'ttxd:' /tmp/daemon.err | head -20 | sed 's/^/TTX-BENCH log /' || true
! kill -0 "$daemon" 2>/dev/null || stop
echo TTX-CONTROL-OK
