# The prelude starts this Bash script as PID 1 in an isolated guest.
set -euo pipefail
: "${data:?requires the KVM guest prelude}"
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
mkfifo /tmp/a.in
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo BEFORE-PRIVATE'
kept BEFORE-PRIVATE

open_private() {
    a "ttx private bash -c 'mkdir /tmp/$1 && exec bash --norc --noprofile -i'" 0.5
    [[ -d /tmp/$1 ]] || { cat /tmp/a.out; fail "private shell did not start"; }
    ttx list --json | jq -e '[.items[] | select(.untracked and .processes == [])] | length == 2' >/dev/null ||
        fail "both the private shell and its display must be dark"
}
private_output() {
    a "echo $1"
    grep -qF "$1" /tmp/a.out || fail "private output missing from screen"
    dark "$1"
}

# A timer can expire while the private shell still shows output.
ask 0 'pts0 paused' ttx capture pause --for 2s pts0
open_private timed
settle 2
private_output DARK-AFTER-TIMER
ask 1 'private' ttx capture track pts0 || fail "outer track unexpectedly succeeded"
ask 1 'private' ttx capture resume pts1 || fail "inner resume unexpectedly succeeded"
private_output DARK-AFTER-TRACK
a 'exit' 1.5
a 'echo AFTER-TIMER'
kept AFTER-TIMER

# A manual pause outlives the private shell in either order.
ask 0 'pts0 paused' ttx capture pause pts0
open_private earlier
a 'exit' 0.5
private_output DARK-EARLIER
ask 0 'pts0 resumed' ttx capture resume pts0
open_private later
ask 0 'pts0 untracked' ttx capture untrack pts0
a 'exit' 0.5
private_output DARK-LATER
ask 0 'pts0 tracked again' ttx capture track pts0
a 'echo AFTER-PRIVATE'
kept AFTER-PRIVATE

# The kernel still owns the privacy marks after a restart. Do not let
# an explicit track lift an outer mark while the private shell survives.
a '(while [[ ! -d /tmp/resumed ]]; do sleep 0.1; done; exec sleep 40) &'
open_private takeover
stop
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
mkdir /tmp/resumed
settle 0.4
ask 1 'private' ttx capture track pts0 || fail "lost private hold on restart"
private_output DARK-RESTART
a 'exit' 0.6
ask 0 'pts0 tracked again' ttx capture track pts0
a 'echo AFTER-RESTART'
kept AFTER-RESTART

# An attached client keeps displaying a paused session through hook
# changes and daemon restarts. The original acknowledgement still holds.
export XDG_RUNTIME_DIR=/tmp/runtime
mkdir -m 700 "$XDG_RUNTIME_DIR"
a 'export XDG_RUNTIME_DIR=/tmp/runtime'
for cycle in levels restart killed; do
    a "(while [[ ! -d /tmp/$cycle ]]; do sleep 0.1; done; exec sleep 40) &"
done
a 'ttx shell --name held bash --norc --noprofile -i' 0.7
a 'echo HELD-READY'
kept HELD-READY
ask 0 'pts1 paused' ttx capture pause pts1
settle 0.5
private_output HELD-FIRST
for cycle in initial levels restart killed; do
    if [[ $cycle == levels ]]; then
        ttx capture level shells
        ttx capture level ptys
    elif [[ $cycle == restart ]]; then
        stop
        start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
    elif [[ $cycle == killed ]]; then
        stop KILL || true
        [[ ${stopped:-} == 137 ]] || fail "the previous daemon was not killed"
        start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
    fi
    mkdir "/tmp/$cycle"
    settle 0.4
    ask 1 'held dark' ttx capture track pts0 || fail "lost client hold after $cycle"
    private_output "HELD-$cycle"
done
printf '\035d' >&7
settle 0.6
ask 0 'pts0 tracked again' ttx capture track pts0
a 'echo AFTER-DETACH'
kept AFTER-DETACH
stop

# Losing only the pause pin is not a legacy install. Refuse takeover
# before replacing any of the still-attached programs.
pins=/sys/fs/bpf/ttx
mv "$pins/UNTRACKED" "$pins/hidden"
ask 1 'UNTRACKED' ttxd --data-dir "$data" --pin-dir "$pins" --no-indexer ||
    fail "a missing privacy pin did not stop takeover"
mv "$pins/hidden" "$pins/UNTRACKED"
start --data-dir "$data" --pin-dir "$pins" --no-indexer
said 'taking over pinned programs'
stop
echo TTX-CONTROL-OK
exit 0
