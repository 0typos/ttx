# Only in the guest. Fill several output passes before switching to
# shells, then force a privacy stop in the middle of that transition.
set -euo pipefail
: "${session:?guest cgroup}" "${data:?guest store}"
pins=/sys/fs/bpf/ttx
options=(--data-dir "$data" --no-indexer --level pipes --pin-dir "$pins" --live-upgrades)
start "${options[@]}"
stop
TTX_GATE_CONTROL=1 LD_PRELOAD=/lib64/libttx-stall.so start "${options[@]}"

await_marker() {
    for _ in {1..200}; do
        grep -qF "$1" /tmp/daemon.err && return 0
        settle 0.01
    done
    fail "did not see $1"
}

: >/run/ttx/gate
await_marker TTX-GUEST-HOLDING
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bench blocks 230000 1 2>/dev/null
) | cat >/dev/null
[[ -f $pins/link-on_ksys_write_ret ]] || fail 'missing write link before lowering'
ttx capture level shells --input on >/tmp/level.out 2>&1 &
setter=$!
await_marker TTX-GUEST-QUEUED
: >/run/ttx/gate-drain
rm /run/ttx/gate

# Archive writes happen on a worker. Hold the capture thread at its
# ring poll after detachment, while the setting is still unsaved.
await_marker TTX-GUEST-DRAINING
[[ ! -e $pins/link-on_ksys_write_ret ]] || fail 'write link still attached'
rm "$pins/targets-on_exec"
cat /dev/null
rm /run/ttx/gate-drain
if wait "$setter"; then fail 'reported success despite privacy stop'; fi
grep -qF 'privacy mark failed' /tmp/level.out || { cat /tmp/level.out; fail 'no privacy warning'; }
ttx capture level >/tmp/state
grep -qF 'terminals that are not a ttx shell: off' /tmp/state || fail 'input still on'
if [[ -f $data/settings ]] && grep -qF 'input on' "$data/settings"; then fail 'saved input on'; fi
stop
gaps=$(gapcheck "$data"/runs/*/*/*.out) && fail "$gaps"
echo "TTX-BENCH $gaps"
[[ $gaps == *'bytes=0 destinations=1 clean_ends=1' ]] || fail "$gaps"
echo TTX-CONTROL-OK
