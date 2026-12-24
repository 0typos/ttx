
# What a process start costs under the capture: N fork+exec+wait of /bin/bench in a session
# cgroup, as bench.sh's spawn load, in three states alternated each rep: no hooks (base), the
# daemon running at --level pipes (live; not the ptys default: at pipes each exec also sends its
# arguments, so this is the upper bound), and its hooks attached with the daemon stopped (stopped: the kernel's
# share alone): 30 reps of short loads with bpf_stats off, then 5 with it on. With perf
# (TTX_KVM_PERF=1) instead: the whole guest profiled under the load, base and live: kernel
# self time and the time inside each process program.
# `TTX_KVM_TIMEOUT=900 scripts/kvm/run.sh bench-spawn`.
set -e
spawns=3000
spawn() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid bench spawn $spawns /bin/bench 2>/tmp/wall
    )
}
# `measure LABEL`: one spawn load, its wall time and what bpfstat saw.
measure() {
    bpfstat snap /tmp/snap "${daemon:-0}"
    spawn
    sleep 0.3
    printf 'TTX-BENCH %s load %s\n' "$1" "$(cat /tmp/wall)"
    bpfstat diff /tmp/snap "${daemon:-0}" "$1" 0
}
up() {
    start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
    sleep 2
}
down() { stop; rm -rf /sys/fs/bpf/ttx "$data"; daemon=; }
# `daemon_states LABEL REP`: live and stopped, which first flipped each rep against drift.
daemon_states() {
    up
    if (( $2 % 2 )); then
        measure "$1.live"
        kill -STOP "$daemon"; sleep 0.2
        measure "$1.stopped"
        kill -CONT "$daemon"; sleep 0.5
    else
        kill -STOP "$daemon"; sleep 0.2
        measure "$1.stopped"
        kill -CONT "$daemon"; sleep 0.5
        measure "$1.live"
    fi
    down
}
# One rep: base and the daemon's states, the order flipped each rep against drift.
rep() {
    daemon=
    if (( $2 % 2 )); then
        measure "$1$2.base"; daemon_states "$1$2" "$2"
    else
        daemon_states "$1$2" "$2"; measure "$1$2.base"
    fi
}
if ! command -v perf >/dev/null; then
    # A warm-up nobody reads: page cache, first daemon start.
    measure warm.base; up; measure warm.live; down
    echo 0 >/proc/sys/kernel/bpf_stats_enabled
    # Short loads, each rep's hooked ones bracketed by two bare ones: the host drifts by more
    # than the cost looked for over a load of seconds. Live, stopped, stopped, live: both
    # hooked states then sit at the same mean slot as base.
    spawns=1000
    for ((r=1; r<=30; r++)); do
        daemon=
        measure "f$r.baseA"
        up
        measure "f$r.live1"
        kill -STOP "$daemon"; sleep 0.2
        measure "f$r.stopped1"
        measure "f$r.stopped2"
        kill -CONT "$daemon"; sleep 0.3
        measure "f$r.live2"
        down
        measure "f$r.baseB"
    done
    # bpf_stats on, for each program's own time.
    spawns=3000
    echo 1 >/proc/sys/kernel/bpf_stats_enabled
    for ((r=1; r<=5; r++)); do rep on "$r"; done
    echo 0 >/proc/sys/kernel/bpf_stats_enabled
else
    echo 0 >/proc/sys/kernel/bpf_stats_enabled
    echo 1 >/proc/sys/net/core/bpf_jit_kallsyms 2>/dev/null || true
    spawns=6000
    profile() {
        perf record -q -a -g -F 4999 -o /tmp/perf.data 2>/tmp/perf.err &
        local recorder=$!
        sleep 0.3
        spawn
        kill -INT "$recorder" 2>/dev/null || sed "s/^/TTX-BENCH perf-error /" /tmp/perf.err
        wait "$recorder" || true
        printf 'TTX-BENCH %s load %s\n' "$1" "$(cat /tmp/wall)"
        # Sample counts, not shares: idle CPUs dilute shares and differ between runs.
        perf report -i /tmp/perf.data --stdio -n --no-children --sort comm,dso -g none \
            --percent-limit 0.5 2>/dev/null | grep '%' | sed "s/^/TTX-BENCH $1.comm /" || true
        # Every symbol the load's own processes ran, for a diff of counts on the host.
        perf report -i /tmp/perf.data --stdio -n --no-children --sort sym -g none \
            --comm bench --percent-limit 0 2>/dev/null | grep '%' | sed "s/^/TTX-BENCH $1.self /" || true
        # Time under each hook's glue and program: a tracepoint's perf handler, a trampoline.
        perf report -i /tmp/perf.data --stdio -n --children --sort sym -g none \
            --comm bench --percent-limit 0 2>/dev/null |
            grep -E 'bpf|tramp|perf_trace|trace_call|ringbuf|htab|irq_work|task_storage|release_task|wake_up_new_task|sched_exec|do_exit|exec_binprm|kernel_clone|copy_process|do_wait' |
            sed "s/^/TTX-BENCH $1.children /" || true
        perf report -i /tmp/perf.data --stdio -n --no-children --sort sym -g none \
            --comm ttxd --percent-limit 1 2>/dev/null | grep '%' | sed "s/^/TTX-BENCH $1.ttxd /" || true
        if [[ $1 == *live* ]]; then
            for prog in on_exec on_exit on_new_task on_new_task_again on_task_reaped; do
                perf report -i /tmp/perf.data --stdio -n --no-children --sort sym -g none -x \
                    -p "bpf_prog_[0-9a-f]*_${prog}\$" --percent-limit 0.01 2>/dev/null |
                    grep '%' | sed "s/^/TTX-BENCH $1.inside.$prog /" || true
            done
        fi
        rm -f /tmp/perf.data
    }
    for r in 1 2 3; do
        daemon=
        profile "p$r.base"
        up
        profile "p$r.live"
        down
    done
fi
echo TTX-CONTROL-OK
