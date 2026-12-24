# A hook the kernel skips at the end of one splice costs that splice's bytes at most: the same
# thread's later ones are still recorded.
set -euo pipefail
for cpu in /sys/devices/system/cpu/cpu[2-9]; do [[ ! -e $cpu/online ]] || echo 0 >"$cpu/online"; done
lines=20000 rounds=0
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
bpfstat snap /tmp/spliced.before "$daemon"
run() { ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" | wc -c >/dev/null ); }

# One splice of several buffers, under the 16 KiB kept of one, with nothing to skip it. Lines
# of 16 bytes: each page is a frame, and none is cut across two.
for ((i=0; i<1000; i++)); do printf 'WHOLE-%09d\n' "$i"; done >/tmp/whole
run kin pass /tmp/whole || fail "a whole file was not spliced"
settle 0.5

misses() {
    bpfstat diff /tmp/spliced.before "$daemon" spliced 0 >/tmp/spliced.diff
    local n total=0
    for n in $(grep -E ' on_(vfs_)?splice' /tmp/spliced.diff | sed 's/.*misses=//'); do
        total=$((total + n))
    done
    echo "$total"
}
until ((rounds > 0)) && (($(misses) > 0)); do
    ((rounds < 5)) || fail "the kernel skipped no hook of a splice: nothing was tried"
    rounds=$((rounds + 1))
    run kin send $lines "SPLICED-$rounds" &
    sent=$!
    settle 0.5
    # Followed as well, so that more is done, and interrupted, at each of its splices.
    run kin splices 4 15 || fail "the load ended with $?"
    wait "$sent" || fail "the splices ended with $?"
done
skipped=$(misses)
grep splice /tmp/spliced.diff || true
settle 1
# `ttx status` counts them, and so does a daemon that takes the attached hooks over.
says() { ttx status --json >/tmp/status; jq -e "$1" /tmp/status >/dev/null || { cat /tmp/status; fail "status: not $1"; }; }
says ".capture | .splices and .skipped_hooks >= $skipped"
counted=$(jq .capture.skipped_hooks /tmp/status)
echo "TTX-BENCH spliced status=$counted"
stop
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
says ".capture | .splices and .skipped_hooks >= $counted"
stop
whole=$({ grep -raohE 'WHOLE-[0-9]{9}' "$data/runs" --include='*.out' || true; } | sort -u | wc -l)
((whole == 1000)) || fail "$whole of 1000 lines of one splice kept"
kept=$({ grep -raohE 'SPLICED-[0-9]-[0-9]{6}' "$data/runs" --include='*.out' || true; } | sort -u | wc -l)
missing=$((lines * rounds - kept))
echo "TTX-BENCH spliced lines=$((lines * rounds)) missing=$missing skipped=$skipped"
((missing <= skipped && missing < lines * rounds / 2)) || fail "$missing lines not recorded, with $skipped hooks skipped"

# A daemon that may not see the kernel's addresses keeps none of it, and says so.
echo 2 >/proc/sys/kernel/perf_event_paranoid
printf '#!/bin/bash\nexec setpriv --bounding-set -syslog --inh-caps -all ttxd "$@"\n' >/tmp/blind
chmod +x /tmp/blind
guest_ttxd=/tmp/blind start --data-dir "$data" --pin-dir /sys/fs/bpf/blind --no-indexer --level pipes
says '.capture | .splices == false and .skipped_hooks != null'
ttx status | grep -q 'splice or sendfile is not kept' || fail "status does not say that splices are not kept"
stop
echo TTX-CONTROL-OK
