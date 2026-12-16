# Clean takeovers with 64 running commands and 4 MiB of queued tails.
# Use the same guest with TTX_KVM_BIN pointing at an older build for a baseline.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --no-indexer --output-max 262144)
start "${options[@]}"
cat >/tmp/restart-writer <<'WRITER'
set -euo pipefail
printf "%0196608d" "$1"
read -r -N1 <&7
printf "end-%03d\n" "$1"
WRITER
mkfifo /tmp/go
exec 7<>/tmp/go
writers=()
for ((i=1; i<=64; ++i)); do
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        exec setsid bash /tmp/restart-writer "$i" >"/tmp/out-$i" 2>/dev/null
    ) &
    writers+=("$!")
    if ((i % 8 == 0)); then sleep 0.03; fi
done
for ((i=0; i<100; ++i)); do
    paths=("$data"/runs/*/*/*.out)
    if ((${#paths[@]} == 64)); then break; fi
    sleep 0.05
done
((${#paths[@]} == 64)) || fail "found ${#paths[@]} of 64 streams"
settle
for rep in {1..5}; do
    before=${EPOCHREALTIME/./}
    stop
    stopped_at=${EPOCHREALTIME/./}
    bytes=0
    if [[ -f "$data/command-handoff-v1" ]]; then bytes=$(wc -c <"$data/command-handoff-v1"); fi
    starting=${EPOCHREALTIME/./}
    ready_interval=0.005 start "${options[@]}"
    ready=${EPOCHREALTIME/./}
    said 'taking over pinned programs'
    files=(/proc/"${daemon:?guest daemon}"/fd/*)
    printf 'TTX-BENCH restart rep=%s stop_us=%d ready_us=%d checkpoint=%d fds=%d ' "$rep" \
        "$((stopped_at - before))" "$((ready - starting))" "$bytes" "${#files[@]}"
    grep -E '^Vm(RSS|HWM):' /proc/"$daemon"/status | tr '\n' ' '
    echo
    settle 0.1
done
printf '%064d' 0 >&7
for pid in "${writers[@]}"; do wait "$pid"; done
settle
stop
gaps=$(gapcheck "${paths[@]}") && fail "$gaps"
echo "TTX-BENCH $gaps"
finals=$(grep -ahoE 'end-[0-9]{3}' "${paths[@]}" | wc -l) || true
echo "TTX-BENCH final_writes=$finals"
[[ "$gaps" == *"bytes=0 destinations=64 clean_ends=64" && "$finals" == 64 ]] || fail 'missing confirmed ends or final writes'
echo TTX-CONTROL-OK
