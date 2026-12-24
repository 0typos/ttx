# Muting a launcher stops what it starts from then on. A command already running is recorded to
# its end, whatever processes it makes meanwhile.
set -euo pipefail
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
mkfifo /tmp/go /tmp/ready
exec 4<>/tmp/go 5<>/tmp/ready
(
    echo "$BASHPID" >"$session/cgroup.procs"
    setsid -w bash -c 'echo MUTED-BEFORE; echo >&5; read -r <&4; wc -c /dev/null; (:); echo MUTED-AFTER' | wc -c &
    read -r <&5
    read -r <&4
    setsid -w bash -c 'echo MUTED-LATER' | wc -c
    wait
) >/dev/null &
launcher=$!
settle 1
ttx capture mute "$launcher"
settle 0.5
echo >&4
echo >&4
wait "$launcher" || fail "the launcher ended with $?"
settle 1
stop
grep -raqF MUTED-BEFORE "$data/runs" --include='*.out' || fail "the command is not recorded: nothing was tried"
grep -raqF MUTED-AFTER "$data/runs" --include='*.out' || fail "a mute cut off a command that was running"
if grep -raqF MUTED-LATER "$data/runs"; then fail "a command started after the mute is recorded"; fi
echo TTX-CONTROL-OK
