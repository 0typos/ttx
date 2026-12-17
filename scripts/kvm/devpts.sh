# shellcheck shell=bash
# Two independent pts0s owned by one user. Only one may resume on its timer.
set -euo pipefail
: "${data:?guest store}"
config=(--data-dir "$data" --level ptys --no-indexer --pin-dir /sys/fs/bpf/ttx)
start "${config[@]}"
mkfifo /tmp/events /tmp/first /tmp/second /tmp/{manual,timed}.restart
chmod 622 /tmp/events
chmod 644 /tmp/{manual,timed}.restart
exec 5<>/tmp/manual.restart 6<>/tmp/timed.restart 7<>/tmp/events 8<>/tmp/first 9<>/tmp/second
cat >/tmp/participant <<'SHELL'
set -euo pipefail
role=$1
shift
echo "$role-before"
ttx capture pause "$@" >/dev/null
echo "$role-during"
ttx status --json >"/tmp/$role.initial"
echo "$role" >/tmp/events
read -r _
ttx status --json >"/tmp/$role.after"
echo "$role-after"
echo checked >/tmp/events
read -r _ <"/tmp/$role.restart"
ttx status --json >"/tmp/$role.recovered"
echo "$role-recovered"
echo verified >/tmp/events
read -r _
SHELL

expect_event() {
    local event
    read -r -t 10 event <&7 && [[ $event == "$1" ]] || fail "expected $1 from the PTY"
}
in_devpts() {
    unshare --mount --propagation private bash -c '
        set -euo pipefail
        mount -t devpts -o newinstance,ptmxmode=0666,mode=0620 devpts /dev/pts
        exec "$@"
    ' _ "$@"
}
owner=(setpriv --reuid 1000 --regid 1000 --clear-groups script -qefc)
"${owner[@]}" 'exec bash /tmp/participant manual' /dev/null <&8 &
first=$!
expect_event manual

# A participant on root's pts0 must not get the unrelated one they own.
# In the new PID namespace the same procfs mount still uses the outer PIDs.
in_devpts script -qefc '
    set -euo pipefail
    echo root-before
    unshare --pid --fork ttx status --json >/tmp/root.initial
    setpriv --reuid 1000 --regid 1000 --clear-groups ttx status --json >/tmp/participant-status
    echo root-after
' /dev/null </dev/null
jq -e '.terminal | .tty == "pts0" and .seen and .recording != null and .untracked == false' /tmp/root.initial >/dev/null ||
    fail "status lost the caller in a PID namespace"
jq -e '.terminal | .tty == "pts0" and .seen == false and .recording == null and .error == null' /tmp/participant-status >/dev/null ||
    fail "participant saw another recording"

in_devpts "${owner[@]}" 'exec bash /tmp/participant timed --for 1s' /dev/null <&9 &
second=$!
expect_event timed
ask 1 'no single terminal pts0' ttx capture resume pts0 || fail "root resumed an ambiguous target"
setsid --wait ttx status --json | jq -e '.terminal | .tty == null and .recording == null' >/dev/null ||
    fail "a caller without a controlling PTY inherited a recording"

# Give the one-second timer a second of slack. Both displays stay open
# until both callers report their state and write their final markers.
if read -r -t 2 event <&7; then fail "unexpected PTY event $event"; fi
echo check >&8
echo check >&9
expect_event checked
expect_event checked

# Wake the shells through pipes. A PTY keystroke or output byte would
# reopen the recording and hide a lost identity on a quiet terminal.
stop
start "${config[@]}"
echo verify >&5
echo verify >&6
expect_event verified
expect_event verified
echo close >&8
echo close >&9
wait "$first"
wait "$second"
stop

# The IDs must stay distinct and stable through expiry and takeover.
jq -se 'map(.terminal) |
    all(.[]; .tty == "pts0" and .seen and .recording != null and .error == null) and
    (map(.recording) | .[0] != .[1] and .[0:2] == .[2:4] and .[0:2] == .[4:6]) and
    map(.pause_reason) == ["manual", "timed", "manual", null, "resume", null] and
    map(.untracked) == [true, true, true, false, true, false]' \
    /tmp/{manual,timed}.initial /tmp/{manual,timed}.after /tmp/{manual,timed}.recovered >/dev/null ||
    fail "status lost or confused the two pts0s"

# Verify IDs against the bytes in each recording, including the one whose
# leader and CLI saw different PID namespaces.
recordings=("$data"/terminals/*)
[[ ${#recordings[@]} == 3 ]] || fail "expected one recording per PTY"
for role in manual timed root; do
    id=$(jq -er '.terminal.recording' "/tmp/$role.initial")
    ttx debug cat "$data/terminals/$id"/*.seg | tr -d '\r' >"/tmp/$role.decoded"
    grep -qxF "$role-before" "/tmp/$role.decoded" || fail "wrong recording for $role"
done
grep -qxF timed-after /tmp/timed.decoded || fail "missing timed-after"
grep -qxF timed-recovered /tmp/timed.decoded || fail "missing timed-recovered"
for marker in manual-during timed-during manual-after manual-recovered; do
    ! grep -qF "$marker" /tmp/*.decoded || fail "recorded $marker"
done
echo TTX-CONTROL-OK
exit 0
