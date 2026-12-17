#!/bin/bash
# A level change can overtake a whole command on the rings. Only commands
# admitted before the change should be visible after a restart at ptys.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer)
mkfifo /tmp/go /tmp/ready
exec 7<>/tmp/go 8<>/tmp/ready
cat >/tmp/writer <<'SCRIPT'
set -euo pipefail
for part in FIRST DURING LAST; do
    echo TTX"$part$1"
    echo "$part" >&8
    [[ $part == LAST ]] || read -r _ <&7
done
SCRIPT

command_in_session() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        exec setsid bash "$@" 2>/dev/null
    ) >/tmp/result
}

await_marker() {
    for _ in {1..200}; do
        if [[ $(grep -cF "$1" /tmp/daemon.err || true) -gt ${2:-0} ]]; then return 0; fi
        settle 0.01
    done
    fail "did not see $1"
}

lower_with_backlog() {
    local setter earlier
    : >/run/ttx/gate
    await_marker TTX-GUEST-HOLDING
    command_in_session -c "echo TTXQUEUED$1"
    earlier=$(grep -cF TTX-GUEST-QUEUED /tmp/daemon.err || true)
    ttx capture level "$1" >/tmp/level 2>&1 &
    setter=$!
    await_marker TTX-GUEST-QUEUED "$earlier"
    rm /run/ttx/gate
    wait "$setter" || { cat /tmp/level; fail "could not switch to $1"; }
    command_in_session -c "echo TTXLATE$1"
}

ready() {
    local line
    IFS= read -r -t 5 line <&8 && [[ $line == "$1" ]] || fail "writer missed $1"
}

clean_output() {
    local path gaps
    path=$(grep -ralF --include='*.out' "$1" "$data/runs") || fail "missing $1"
    for token in "$@"; do grep -aqF "$token" "$path" || fail "missing $token"; done
    gaps=$(gapcheck "$path") && fail "$gaps"
    [[ $gaps == *'bytes=0 destinations=1 clean_ends=1' ]] || fail "$gaps"
}

TTX_GATE_CONTROL=1 LD_PRELOAD=/lib64/libttx-stall.so start "${options[@]}" --level pipes
for change in flags control; do
    command_in_session /tmp/writer "$change" &
    writer=$!
    ready FIRST

    # First change the default at restart, then persist a level before
    # stopping. The same writer should span both kinds of restart.
    if [[ $change == control ]]; then lower_with_backlog ptys; fi
    stop
    echo go >&7
    ready DURING
    command_in_session -c "echo TTXOFFLINE$change"
    TTX_GATE_CONTROL=1 LD_PRELOAD=/lib64/libttx-stall.so start "${options[@]}" --level ptys
    said 'Resumed output for 1 of 1 active commands.'
    echo go >&7
    ready LAST
    wait "$writer"
    ttx capture level pipes
done
lower_with_backlog shells
stop
for change in flags control; do
    clean_output "TTXFIRST$change" "TTXDURING$change" "TTXLAST$change"
done
clean_output TTXOFFLINEflags
clean_output TTXQUEUEDptys
clean_output TTXQUEUEDshells
if grep -raqE --include='*.out' --include='*.seg' 'TTXLATE|TTXOFFLINEcontrol' "$data/runs"; then
    fail 'new command recorded below pipes'
fi
echo TTX-CONTROL-OK
