# The prelude starts this Bash script as PID 1 in an isolated guest.
set -euo pipefail
: "${data:?requires the KVM guest prelude}"

# The login shell predates capture. A nested script shows output on it
# without ever writing its own PTY master until we let it exit.
cat >/tmp/private-output <<'CHILD'
set -euo pipefail
printf PRESTART-PRIVATE-%s OUTPUT
while [[ ! -d /tmp/exit-private ]]; do sleep 0.02; done
printf PRESTART-FINAL-%s OUTPUT
CHILD
cat >/tmp/existing-shell <<'SHELL'
set -euo pipefail
echo READY
read -r _
if ttx capture untrack; then exit 1; fi
script -qefc 'ttx private bash /tmp/private-output && read -r _' /dev/null </tmp/relay.in
echo RELAY-ENDED
read -r _
echo PRESTART-VISIBLE
SHELL
mkfifo /tmp/existing.in /tmp/relay.in
exec 9<>/tmp/relay.in
HOME=/tmp/home setpriv --reuid 1000 --regid 1000 --clear-groups \
    script -qefc 'exec bash /tmp/existing-shell' /dev/null </tmp/existing.in >/tmp/existing.out 2>&1 &
existing=$!
exec 6>/tmp/existing.in
for _ in {1..50}; do
    if grep -qF READY /tmp/existing.out; then break; fi
    settle 0.02
done
grep -qF READY /tmp/existing.out || fail 'session did not start before the daemon'

start_privacy() {
    LD_PRELOAD=/lib64/libttx-stall.so start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
}
start_privacy
await_display() {
    for _ in {1..60}; do
        if grep -qF "$1" /tmp/existing.out && ttx list --json | jq -e "$2" >/dev/null; then
            return
        fi
        kill -0 "$existing" 2>/dev/null || break
        settle 0.02
    done
    cat /tmp/existing.out
    fail "wrong display state at $1"
}
printf '\n' >&6
await_display PRESTART-PRIVATE-OUTPUT '[.items[] | select(.untracked and .processes == [])] | length == 3'
dark PRESTART-PRIVATE-OUTPUT
mkdir /tmp/exit-private
await_display PRESTART-FINAL-OUTPUT 'any(.items[]; .tty == "pts0" and .untracked) and any(.items[]; .tty == "pts1" and (.untracked | not))'
dark PRESTART-FINAL-OUTPUT
printf '\n' >&9
await_display RELAY-ENDED 'any(.items[]; .tty == "pts0" and (.untracked | not))'
printf '\n' >&6
wait "$existing" || { cat /tmp/existing.out; fail 'pre-start private command'; }
exec 6>&- 9>&-
grep -qF 'not your session' /tmp/existing.out || { cat /tmp/existing.out; fail 'manual untrack did not require a known leader'; }
settle 0.3
dark PRESTART-PRIVATE-OUTPUT
dark PRESTART-FINAL-OUTPUT
kept PRESTART-VISIBLE

# Keep stdin open. EOF would make script write a byte to the master and
# give the terminal a recording ID before it produced any output.
mkfifo /tmp/silent.in
exec 9<>/tmp/silent.in
script -qefc 'ttx capture pause --for 1m SENTINEL-PAUSE-NOTE >/dev/null &&
    ttx status --json >/tmp/silent-status &&
    ttx capture resume >/dev/null' /dev/null <&9 || fail "silent terminal controls"
exec 9>&-
jq -e '.terminal | .recording == null and .untracked and .pause_reason == "timed"
    and .pause_remaining_secs > 0' /tmp/silent-status >/dev/null || fail "missing pause before the first byte"
! grep -qF SENTINEL-PAUSE-NOTE /tmp/silent-status || fail "published the pause note"

mkfifo /tmp/a.in
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo BEFORE-PRIVATE'
kept BEFORE-PRIVATE

pause_reason() {
    local reason=$1
    for _ in {1..30}; do
        if ttx list --json | jq -e --arg reason "$reason" '
            any(.items[]; .tty == "pts0" and .untracked and .pause_reason == $reason
                and .processes == [] and .session_leader == null and .foreground == null
                and (if $reason == "timed" then (.pause_remaining_secs > 0 and .pause_remaining_secs <= 2)
                     else .pause_remaining_secs == null end))' >/dev/null; then return; fi
        settle 0.05
    done
    fail "expected a masked pts0 with pause reason $reason"
}

open_private() {
    a "ttx private bash -c 'mkdir /tmp/$1 && exec bash --norc --noprofile -i'" 0.5
    [[ -d /tmp/$1 ]] || { cat /tmp/a.out; fail "private shell did not start"; }
    local expected=${2:-2}
    for _ in {1..20}; do
        if ttx list --json | jq -e --argjson n "$expected" \
            '[.items[] | select(.untracked and .processes == [])] | length == $n' >/dev/null; then
            return
        fi
        settle 0.05
    done
    fail "expected $expected dark terminals, including the private shell and each display"
}
private_output() {
    a "echo $1"
    grep -qF "$1" /tmp/a.out || fail "private output missing from screen"
    dark "$1"
}

# A PTY master may first write during the descriptor scan. Resolve
# that writer with fresh socket evidence before committing any pause.
mkfifo /tmp/late.in /tmp/outer.in

# Keep the outer script idle. EOF would inject another master write
# independently of the one we release during the first scan.
exec 9<>/tmp/outer.in
cat >/tmp/late-writer <<'WRITER'
set -euo pipefail
LD_PRELOAD=/lib64/libttx-stall.so exec script -qec \
    'unset LD_PRELOAD; exec ttx private sh -c "printf LATE-WRITER-%s OUTPUT"' \
    /dev/null </tmp/late.in
WRITER
: >/run/ttx/count-dumps
scans=1
for outcome in direct nested nested-fail; do
    : >/run/ttx/wait-for-writer
    if [[ $outcome == direct ]]; then
        bash /tmp/late-writer >/tmp/late.out 2>&1 &
    else
        # The first write also reveals the outer terminal that displays
        # this session. The second scan must cover that display too.
        script -qec 'exec bash /tmp/late-writer' /dev/null <&9 >/tmp/late.out 2>&1 &
    fi
    late=$!
    exec 8>/tmp/late.in
    for _ in {1..100}; do
        if [[ $(grep -cF TTX-GUEST-SOCK-SCAN /tmp/daemon.err || true) -ge $scans ]]; then break; fi
        settle 0.005
    done
    [[ $(grep -cF TTX-GUEST-SOCK-SCAN /tmp/daemon.err) == "$scans" ]] || fail "missing first scan"
    if [[ $outcome == nested-fail ]]; then : >/run/ttx/fail-peer-dump; fi
    printf '\n' >&8
    if [[ $outcome != nested-fail ]]; then
        wait "$late" || { cat /tmp/late.out; fail "late PTY writer blocked the $outcome private command"; }
        [[ $(grep -cF TTX-GUEST-SOCK-SCAN /tmp/daemon.err) == $((scans + 1)) ]] || fail "did not refresh the socket scan once"
        grep -qF LATE-WRITER-OUTPUT /tmp/late.out || fail "private output missing"
        dark LATE-WRITER-OUTPUT
        scans=$((scans + 2))
    else
        if wait "$late"; then fail "accepted a failed rescan"; fi
        grep -qF 'cannot verify socket relays' /tmp/late.out || { cat /tmp/late.out; fail "missing rescan diagnostic"; }
        ! grep -qF LATE-WRITER-OUTPUT /tmp/late.out || fail "ran despite a failed rescan"
    fi
    exec 8>&-
    [[ ! -e /run/ttx/wait-for-writer ]] || fail "missing late write"
done
exec 9>&-
rm /run/ttx/count-dumps

# A failed socket census cannot establish that a display is private.
: >/run/ttx/fail-peer-dump
a 'ttx private mkdir /tmp/should-not-start' 0.6
said TTX-GUEST-SOCK-DIAG-FAILED
[[ ! -d /tmp/should-not-start ]] || fail "started a private command without relay evidence"
grep -qF 'cannot verify socket relays' /tmp/a.out || { cat /tmp/a.out; fail "missing relay diagnostic"; }
ask 0 'pts0 paused' ttx capture pause pts0
pause_reason manual
ask 0 'ttx capture resume' ttx list
ask 0 'pts0 resumed' ttx capture resume pts0
a 'echo AFTER-PEER-ERROR'
kept AFTER-PEER-ERROR
dark LATE-WRITER-OUTPUT
rm /run/ttx/fail-peer-dump

# A timer can expire while the private shell still shows output.
ask 0 'pts0 paused' ttx capture pause --for 2s pts0
pause_reason timed
open_private timed
settle 2
pause_reason private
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
pause_reason private
a 'exit' 0.5
pause_reason manual
private_output DARK-EARLIER
ask 0 'pts0 resumed' ttx capture resume pts0
open_private later
ask 0 'pts0 untracked' ttx capture untrack pts0
a 'exit' 0.5
pause_reason untracked
private_output DARK-LATER
ask 0 'pts0 tracked again' ttx capture track pts0
a 'echo AFTER-PRIVATE'
kept AFTER-PRIVATE

# The kernel still owns the privacy marks after a restart. Do not let
# an explicit track lift an outer mark while the private shell survives.
a '(while [[ ! -d /tmp/resumed ]]; do sleep 0.1; done; exec sleep 40) &'
open_private takeover
stop
start_privacy
mkdir /tmp/resumed
settle 0.4
ask 1 'private' ttx capture track pts0 || fail "lost private hold on restart"
pause_reason private
private_output DARK-RESTART
a 'exit' 0.6
pause_reason resume
ask 0 'pts0 tracked again' ttx capture track pts0
a 'echo AFTER-RESTART'
kept AFTER-RESTART

# Private output can still be in script's buffers after the private
# command exits and the inner terminal resumes. Keep that relay alive
# through a clean takeover and a crash. A fresh exec identifies the
# outer terminal to each new daemon without typing into the relay.
exec 9<>/tmp/relay.in
for cycle in clean crash; do
    a "(while [[ ! -d /tmp/refresh-$cycle ]]; do sleep 0.05; done; exec sleep 40) &"
done
a "script -qefc 'ttx private bash /tmp/private-output && mkdir /tmp/relay-ready && read -r _' /dev/null </tmp/relay.in && mkdir /tmp/relay-closed"
for _ in {1..60}; do
    if [[ -d /tmp/relay-ready ]] && grep -qF PRESTART-FINAL-OUTPUT /tmp/a.out && ttx list --json | jq -e \
        'any(.items[]; .tty == "pts1" and (.untracked | not))' >/dev/null; then break; fi
    settle 0.05
done
[[ -d /tmp/relay-ready ]] || fail "nested private command did not finish"
grep -qF PRESTART-FINAL-OUTPUT /tmp/a.out || fail "nested private output missing"
ttx list --json | jq -e 'any(.items[]; .tty == "pts1" and (.untracked | not))' >/dev/null || fail "inner terminal still paused"
pause_reason relay
ask 0 'nested terminal' ttx list --tree
ask 1 'nested terminal' ttx capture track pts0 || fail "lost private relay before restart"
for cycle in clean crash; do
    if [[ $cycle == clean ]]; then
        stop
    else
        stop KILL || true
        [[ ${stopped:-} == 137 ]] || fail "the previous daemon was not killed"
    fi
    start_privacy
    mkdir "/tmp/refresh-$cycle"
    for _ in {1..60}; do
        if ttx list --json | jq -e 'any(.items[]; .tty == "pts0" and .untracked)' >/dev/null; then break; fi
        settle 0.05
    done
    pause_reason relay
    ask 1 'nested terminal' ttx capture track pts0 || fail "lost private relay after $cycle"
    ask 1 'private' ttx capture resume pts0 || fail "resumed a private relay after $cycle"
done
printf '\n' >&9
for _ in {1..60}; do
    [[ ! -d /tmp/relay-closed ]] || break
    settle 0.05
done
exec 9>&-
[[ -d /tmp/relay-closed ]] || fail "relay did not close"
pause_reason resume
ask 0 'Ready to resume' ttx list
ask 0 'pts0 tracked again' ttx capture track pts0
ttx list --json | jq -e 'any(.items[]; .tty == "pts0" and (.untracked | not) and .pause_reason == null and .pause_remaining_secs == null)' >/dev/null || fail "stale pause after resume"
a 'echo AFTER-RELAY-RESTART'
kept AFTER-RELAY-RESTART
dark PRESTART-PRIVATE-OUTPUT
dark PRESTART-FINAL-OUTPUT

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
open_private attached 3
private_output HELD-PRIVATE
a 'exit' 0.7
a 'echo HELD-AFTER-PRIVATE'
kept HELD-AFTER-PRIVATE

# A drain error after a successful PAUSE must undo the proxy pause.
: >/run/ttx/fail-post-pause
ask 1 'sample capture ring readiness' ttx capture pause pts1 || fail "expected a ring error"
said TTX-ROLLBACK-FAULT
said TTX-ROLLBACK-RESUME
a 'echo HELD-ROLLBACK'
kept HELD-ROLLBACK
# The proxy names a program that writes or is typed to in its own recording, never one
# that ran while it was paused.
for name in OPENPROG DARKPROG; do
    cat /bin/bash >"/tmp/HELD$name"
    chmod +x "/tmp/HELD$name"
done
a 'held=/tmp/HELD; ${held}OPENPROG -c "echo up; sleep 0.3; echo down"' 0.7
for _ in {1..60}; do
    if grep -raqF HELDOPENPROG "$data/owned"; then break; fi
    settle 0.05
done
grep -raqF HELDOPENPROG "$data/owned" || fail 'the proxy did not name its program'
ask 0 'pts1 paused' ttx capture pause pts1
settle 0.5
private_output HELD-FIRST
a '${held}DARKPROG -c "echo up; sleep 0.3; echo down"' 0.7
dark DARKPROG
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
    pause_reason attached
    private_output "HELD-$cycle"
done
! grep -raqF DARKPROG "$data/owned" || fail "the proxy named a program while paused"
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
