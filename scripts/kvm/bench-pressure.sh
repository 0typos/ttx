# Fill the output ring with a stopped consumer. Every stream gets its
# first byte through before the flood, so gapcheck can inspect every end.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --no-indexer
: "${daemon:?guest daemon}"
mkfifo /tmp/go
exec 7<>/tmp/go
writers=()
for ((i=0; i<40; ++i)); do
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid bash -c 'printf x; read -r -N1 <&7; printf "%01048576d" 0; for j in {1..64}; do printf x; done' 2>/dev/null | cat >/dev/null
    ) &
    writers+=("$!")
done
for ((i=0; i<100; ++i)); do
    paths=("$data"/runs/*/*/*.out)
    if ((${#paths[@]} == 40)); then break; fi
    sleep 0.05
done
((${#paths[@]} == 40)) || fail "found ${#paths[@]} of 40 streams"
kill -STOP "$daemon"
for ((i=0; i<100; ++i)); do
    grep -q '^State:.*T' "/proc/$daemon/status" && break
    sleep 0.01
done
grep -q '^State:.*T' "/proc/$daemon/status" || fail 'recorder still running'
printf '%040d' 0 >&7
for pid in "${writers[@]}"; do wait "$pid"; done
bpfstat snap /tmp/full "$daemon"
grep -E '^stat:out_(drop|lost_bytes|limit_bytes) ' /tmp/full || true
read -r _ lost _ <<<"$(grep '^stat:out_lost_bytes ' /tmp/full)"
[[ ${lost:-0} -gt 0 ]] || fail 'ring did not fill'
kill -CONT "$daemon"
settle 1
stop
gaps=$(gapcheck "${paths[@]}") || fail "gap accounting: $gaps"
echo "TTX-BENCH $gaps kernel_lost=$lost"
[[ "$gaps" == "TTX-MIX-PIPE-GAPS bytes=$lost destinations=40 clean_ends=40" ]] || fail 'final offsets do not account for all missing bytes'
echo TTX-CONTROL-OK
