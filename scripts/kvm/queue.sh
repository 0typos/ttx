# Run only as the second half of the isolated guest init.
set -euo pipefail
: "${data:?requires the KVM guest prelude}"
TTX_GATE_CONTROL=1 LD_PRELOAD=/lib64/libttx-stall.so start --data-dir "$data" --level pipes --no-indexer --allow-input
mkfifo /tmp/a.in
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo QUEUE-READY'
kept QUEUE-READY
observed() {
    for _ in {1..100}; do
        if [[ $(grep -cF "$1" /tmp/daemon.err || true) -ge $2 ]]; then return 0; fi
        settle 0.01
    done
    cat /tmp/daemon.err
    fail "timed out waiting for $2 of $1"
}

# A disable behind another level request must take effect before
# queued keys are typed, even when the capture loop was stalled.
: >/run/ttx/gate
observed TTX-GUEST-HOLDING 1
ttx capture level --input on >/tmp/on 2>&1 &
on=$!
observed TTX-GUEST-QUEUED 1
ttx capture level --input off >/tmp/off 2>&1 &
off=$!
observed TTX-GUEST-QUEUED 2
ttx send --keys pts0 'echo NOPE-LATE\r' >/tmp/keys 2>&1 &
keys=$!
observed TTX-GUEST-QUEUED 3

# A disconnected client must not change state once the loop unblocks.
ttx capture pause pts0 >/tmp/cancel 2>&1 &
cancel=$!
observed TTX-GUEST-QUEUED 4
kill "$cancel"
wait "$cancel" || true
settle 0.1

# While the capture thread is stopped, the server should refuse the
# excess requests and keep the accepted ones until the next pass.
workers=()
for n in {1..16}; do
    ttx capture pause pts9999 >"/tmp/pause-$n" 2>&1 &
    workers+=($!)
done
observed TTX-GUEST-QUEUED 20
for _ in {1..50}; do
    if grep -qF 'too busy' /tmp/pause-*; then break; fi
    settle 0.01
done
grep -qF 'too busy' /tmp/pause-* || fail "no backpressure while capture is blocked"
rm /run/ttx/gate

wait "$on" || fail "could not set typing on"
wait "$off" || fail "could not turn typing off"
if wait "$keys"; then cat /tmp/keys; fail "queued input was accepted after typing was disabled"; fi
grep -qF 'typing into terminals that are not a ttx shell is off' /tmp/keys || { cat /tmp/keys; fail "unexpected typing refusal"; }
settle
dark NOPE-LATE
count input-refused 1

for worker in "${workers[@]}"; do
    if wait "$worker"; then fail "a missing terminal was paused"; fi
done
accepted=0
refused=0
for file in /tmp/pause-*; do
    if grep -qF 'no single terminal pts9999' "$file"; then
        accepted=$((accepted+1))
    elif grep -qF 'too busy' "$file"; then
        refused=$((refused+1))
    else
        cat "$file"
        fail "unexpected tracking response"
    fi
done
(( accepted == 7 && refused == 9 )) || fail "unexpected queue counts, $accepted accepted and $refused refused"
a 'echo STILL-VISIBLE'
kept STILL-VISIBLE
ask 0 'pts0 paused' ttx capture pause pts0
ask 0 'pts0 resumed' ttx capture resume pts0

ask 0 'typing into terminals that are not a ttx shell: on' ttx capture level --input on

# Start a second terminal and time its pause. Make a slow scan the
# last request in a full tracking batch. A manual pause can then take
# the next available slot while the scan holds this batch open.
script -qec 'echo QUEUE-SECOND; sleep 30' /dev/null </dev/null >/tmp/b.out 2>&1 &
settle 0.5
kept QUEUE-SECOND
ask 0 'pts1 paused' ttx capture pause --for 1s pts1
: >/run/ttx/gate
observed TTX-GUEST-HOLDING 2
workers=()
for n in {1..7}; do
    ttx capture pause pts9999 >/tmp/skip-"$n" 2>&1 &
    workers+=($!)
done
observed TTX-GUEST-QUEUED 27
: >/run/ttx/gate-scan
: >/run/ttx/fail-peer-dump
script -qec 'ttx private true' /dev/null </dev/null >/tmp/scan.out 2>&1 &
scan=$!
observed TTX-GUEST-QUEUED 28
rm /run/ttx/gate
observed TTX-GUEST-HOLDING 3
ttx capture pause pts1 >/tmp/manual 2>&1 &
manual=$!
observed TTX-GUEST-QUEUED 29

# This pass has already serviced level changes. Keys admitted now
# must wait behind the newly queued disable.
ttx capture level --input off >/tmp/off 2>&1 &
off=$!
observed TTX-GUEST-QUEUED 30
ttx send --keys pts0 'echo NOPE-MIDPASS\r' >/tmp/keys 2>&1 &
keys=$!
observed TTX-GUEST-QUEUED 31
settle 1.05
rm /run/ttx/gate-scan
if wait "$scan"; then fail "unexpected successful private command"; fi
grep -qF 'cannot verify socket relays' /tmp/scan.out || { cat /tmp/scan.out; fail "missing forced refusal"; }
rm /run/ttx/fail-peer-dump
for worker in "${workers[@]}"; do
    if wait "$worker"; then fail "a missing terminal was paused"; fi
done
wait "$manual" || { cat /tmp/manual; fail "manual pause failed"; }
host
if grep -qF 'the timed pause ended' /tmp/host.txt; then fail "superseded timer resumed a paused terminal"; fi
ask 0 'pts1 resumed' ttx capture resume pts1
wait "$off" || fail "could not disable input during the scan"
if wait "$keys"; then fail "keys overtook a disable during the scan"; fi
grep -qF 'typing into terminals that are not a ttx shell is off' /tmp/keys || { cat /tmp/keys; fail "unexpected mid-pass refusal"; }
settle
dark NOPE-MIDPASS
count input-refused 2

ask 0 'typing into terminals that are not a ttx shell: on' ttx capture level --input on
ask 0 'handed' ttx send --keys pts0 'echo AFTER-ENABLE\r'
settle
kept AFTER-ENABLE
stop
echo TTX-CONTROL-OK
