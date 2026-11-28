# What every write(2) pays for the fexit programs on ksys_write and do_writev, by how they are
# attached: 2M one-byte writes to /dev/null (a process ttx does not follow), bpf_stats off.
#   base   no daemon
#   pipes  fresh pinned daemon at --level pipes
#   pipesf the same with one command followed (a session leader in the user's cgroup, its
#          output a file): the write hooks then look every writer up
#   fptys  a fresh pinned daemon at --level ptys, the default
#   ptys   the same daemon switched to ptys (same programs attached; only the map's level)
#   shells the same daemon switched to shells (a fresh daemon detaches the recording hooks)
#   tpipes a second daemon taking over the pinned set at pipes
#   lvl0   that daemon switched to shells: a taken-over set stays attached, level() returns 0
# Then bpf_stats on, per-program ns for pipes and lvl0; with perf (TTX_KVM_PERF=1), whole-guest
# self time under base, pipes and lvl0.
# `TTX_KVM_TIMEOUT=900 [TTX_KVM_PERF=1] scripts/kvm/run.sh bench-writetax`. Not a gate.
set -e
reps=9
writes=2000000
pins=/sys/fs/bpf/ttx
echo 0 >/proc/sys/kernel/bpf_stats_enabled
dn() { bench devnull $writes 2>/tmp/wall; printf 'TTX-BENCH %s %s\n' "$1" "$(cat /tmp/wall)"; }
lvl() { ttx capture level "$1" >/dev/null 2>&1 || fail "level $1"; sleep 0.3; }
# The kernel's count of followed outputs, as it stands.
# `live LABEL N` fails unless it is N (a build without the count prints nothing and passes).
live() {
    bpfstat snap /tmp/live "$daemon"
    local line
    line=$(bpfstat diff /tmp/live "$daemon" "$1" 0 | grep -a out_live || true)
    [[ -n $line ]] || return 0
    echo "$line"
    [[ $line == *" out_live $2" ]] || fail "$1: the kernel counts ${line##* } followed outputs, not $2"
}
# One command followed until killed: `follow` starts it, `unfollow` ends it.
follower=
follow() {
    ( printf '%s\n' "$BASHPID" >"$session/cgroup.procs"; exec setsid sleep 600 >/tmp/followed 2>&1 ) &
    follower=$!
    sleep 0.3
}
unfollow() { kill "$follower" 2>/dev/null || true; wait "$follower" 2>/dev/null || true; sleep 0.3; }
clean() { rm -rf "$pins" "$data"; }
for ((rep=1; rep<=reps; rep++)); do
    dn "r$rep.base"
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level pipes
    sleep 1
    dn "r$rep.pipes"
    follow
    ((rep > 1)) || live "r$rep.followed" 1
    dn "r$rep.pipesf"
    unfollow
    ((rep > 1)) || live "r$rep.unfollowed" 0
    lvl ptys
    dn "r$rep.ptys"
    lvl shells
    dn "r$rep.shells"
    lvl pipes
    stop
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level pipes
    sleep 1
    grep -q 'taking over' /tmp/daemon.err || echo "TTX-BENCH r$rep no-takeover"
    dn "r$rep.tpipes"
    lvl shells
    dn "r$rep.lvl0"
    stop
    clean
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level ptys
    sleep 1
    dn "r$rep.fptys"
    stop
    clean
done
# Attribution: bpf_stats on (it adds its own clock reads to each run).
echo 1 >/proc/sys/kernel/bpf_stats_enabled
attr() {
    bpfstat snap /tmp/snap "$daemon"
    bench devnull $writes 2>/tmp/wall
    printf 'TTX-BENCH %s %s\n' "$1" "$(cat /tmp/wall)"
    bpfstat diff /tmp/snap "$daemon" "$1" 0 | grep -a 'write\|writev' || true
}
for rep in 1 2 3 4 5; do
    bench devnull $writes 2>/tmp/wall
    printf 'TTX-BENCH s%s.base %s\n' "$rep" "$(cat /tmp/wall)"
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level pipes
    sleep 1
    attr "s$rep.pipes"
    lvl ptys
    attr "s$rep.ptys"
    lvl shells
    attr "s$rep.shells"
    lvl pipes
    stop
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level pipes
    sleep 1
    lvl shells
    attr "s$rep.lvl0"
    stop
    clean
done
echo 0 >/proc/sys/kernel/bpf_stats_enabled
if command -v perf >/dev/null; then
    echo 1 >/proc/sys/net/core/bpf_jit_kallsyms
    prof() {
        perf record -q -a -g -F 4999 -o /tmp/perf.data 2>/tmp/perf.err &
        local recorder=$!
        sleep 0.3
        bench devnull $((writes * 3)) 2>/tmp/wall
        kill -INT "$recorder"; wait "$recorder" || true
        printf 'TTX-BENCH perf.%s load %s\n' "$1" "$(cat /tmp/wall)"
        perf report -i /tmp/perf.data --stdio --no-children --comm bench --sort sym -g none \
            --percent-limit 0.2 2>/dev/null | grep '%' | sed "s/^/TTX-BENCH self.$1 /" || true
        perf report -i /tmp/perf.data --stdio --no-children --comm bench --sort sym -g caller \
            --percent-limit 1 2>/dev/null | grep -v '^$\|^#' | head -150 |
            sed "s/^/TTX-BENCH chain.$1 /" || true
    }
    prof base
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level pipes
    sleep 1
    prof pipes
    stop
    start --data-dir "$data" --pin-dir "$pins" --no-indexer --level pipes
    sleep 1
    lvl shells
    prof lvl0
    stop
    clean
fi
echo TTX-CONTROL-OK
