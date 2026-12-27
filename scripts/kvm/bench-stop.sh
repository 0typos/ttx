# Stop with more than three passes of output queued. The writer has
# exited, so a pinned handoff cannot save any bytes left undrained.
set -euo pipefail
: "${session:?}" "${data:?}"
LD_PRELOAD=/lib64/libttx-stall.so start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --no-indexer
: "${daemon:?}"

kill -STOP "$daemon"
for ((attempt=0; attempt<100; ++attempt)); do
    grep -q '^State:.*T' "/proc/$daemon/status" && break
    sleep 0.01
done
grep -q '^State:.*T' "/proc/$daemon/status" || fail 'daemon still running'
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bench blocks 230000 1 2>/dev/null
) | cat >/dev/null
bpfstat snap /tmp/full "$daemon"
for counter in out_drop out_lost_bytes out_limit_bytes; do
    grep -q "^stat:$counter 0 " /tmp/full || fail "unexpected $counter"
done

: >/run/ttx/stall-second
: >/run/ttx/stall-third
start_time=${EPOCHREALTIME/./}
kill -TERM "$daemon"
kill -CONT "$daemon"
wait "$daemon" || { cat /tmp/daemon.err; fail 'shutdown failed'; }
end_time=${EPOCHREALTIME/./}

files=("$data"/runs/*/*/*.out)
[[ ${#files[@]} == 1 && -f ${files[0]} ]] || { cat /tmp/daemon.err; fail "expected one destination, got ${#files[@]}"; }
gaps=$(gapcheck --ends 230000 "${files[@]}") && fail "$gaps"
count=$(grep -cF 'TTX-STOP-STALL' /tmp/daemon.err || true)
size=$(wc -c <"${files[0]}")
echo "TTX-BENCH stop us=$((end_time - start_time)) stalls=$count size=$size $gaps"
[[ $count == 2 ]] || { cat /tmp/daemon.err; fail 'must exercise both stalls'; }
# The archive can combine consecutive one-byte writes. Require exactly
# 230000 payload bytes, complete coverage and one final clean end.
[[ $gaps =~ ^TTX-MIX-PIPE-GAPS\ bytes=0\ destinations=1\ clean_ends=1\ written=230000\ records=([0-9]+)$ ]] ||
    fail 'incomplete output at shutdown'
records=${BASH_REMATCH[1]}
((size == 230000 + 24 * (records + 1))) || fail 'unexpected payload size at shutdown'
echo TTX-CONTROL-OK
