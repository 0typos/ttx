# A command's output kept with less than is promised is counted, with the bytes that are missing,
# and one kept as promised is not.
set -euo pipefail
# All of 16 MB is promised, more than is kept at any speed.
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes --output-max 16M
run() { ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" 2>/dev/null | wc -c >/dev/null ); }
short() {
    ttx status --json >/tmp/status || fail "status exited $?"
    jq -r '[.capture.losses[] | select(.cause == "output-cut-short")][0] // {count: 0, bytes: 0} | "\(.count) \(.bytes)"' /tmp/status
}

run bench blocks 4000000
settle 1.5
[[ "$(short)" == '0 0' ]] || { cat /tmp/status; fail "a whole output was counted short: $(short)"; }

# Far past the rate the kernel copies at after its first 5 MiB: `gapcheck` reads what is missing from the file itself.
run bench blocks 16000000
settle 1.5
gaps=$(gapcheck "$data"/runs/*/*/*.out) || fail "nothing was missed: $gaps"
missing=$(sed -n 's/.*bytes=\([0-9]*\) .*/\1/p' <<<"$gaps")
echo "TTX-BENCH short missing=$missing counted=$(short)"
[[ "$missing" -gt 0 && "$(short)" == "1 $missing" ]] || { cat /tmp/status; fail "short: $(short), and $gaps"; }

# The totals outlast the daemon.
stop
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes --output-max 16M
[[ "$(short)" == "1 $missing" ]] || fail "after a restart: $(short)"
stop
echo TTX-CONTROL-OK
