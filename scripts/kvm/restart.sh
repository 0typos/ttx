# shellcheck shell=bash
# A process that outlives its recorder. Use a real pipe and make stderr a separate,
# initially empty destination. Synchronize each write with the guest's init.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --indexer /bin/ttx)
start "${options[@]}"
# shellcheck source=scripts/deploy-capture.sh
source /bin/deploy-capture.sh
running=$(ttx store status --json)
limited=(ttxd "${options[@]}" --output-max 1M)
idle=$(capture_plan "$running" "${limited[@]}")
jq -e '.active_destinations == 0 and .risk == "output limit changed" and .defer == false' <<<"$idle" >/dev/null
mkfifo /tmp/step /tmp/finish
exec 7<>/tmp/step 8<>/tmp/finish
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bash -c 'printf "early\n"; read -r step <&8; printf "done-while-down\n"' >/tmp/finished
) &
finisher=$!
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    setsid bash -c '
        printf "held)\377p" >/proc/self/comm || exit 1
        printf "before\n"
        read -r step <&7
        printf "during TTX%s%s\n" RESTART OUTPUT
        read -r step <&7
        printf "after\n"
        printf "late-error\n" >&2
    ' 2>/tmp/errors | cat >/tmp/stdout
) &
writer=$!
for ((i=0; i<100; ++i)); do
    grep -raqF --include='*.out' early "$data/runs" 2>/dev/null &&
        grep -raqF --include='*.out' before "$data/runs" 2>/dev/null && break
    settle 0.05
done
first=$(grep -ralF --include='*.out' before "$data/runs") || fail 'no output before stop'
third=$(grep -ralF --include='*.out' early "$data/runs") || fail 'finisher did not start'
deferred() {
    local rc=0
    guard_capture "$1" "" || rc=$?
    [[ $rc == 75 ]] || fail "expected a deferred deployment, got $rc"
}
unavailable=$(capture_plan "$(jq '.pin_dir=null' <<<"$running")" ttxd "${options[@]}" --no-pin)
jq -e '.active_destinations == null' <<<"$unavailable" >/dev/null
deferred "$unavailable"
plan=$(capture_plan "$running" ttxd "${options[@]}")
jq -e '.active_destinations == 3 and .risk == null' <<<"$plan" >/dev/null
guard_capture "$plan" --check
deferred "$(capture_plan "$running" "${limited[@]}")"
marker=$data/pinned-object-id
original=$(cat "$marker")
echo 1 >"$marker"
changed=$(capture_plan "$running" ttxd "${options[@]}")
deferred "$changed"
guard_capture "$changed" --allow-interruption
[[ $(cat "$marker") == 1 ]] || fail 'preflight modified pin identity'
printf %s "$original" >"$marker"
stop
echo finish >&8
wait "$finisher"
echo next >&7
for ((i=0; i<100; ++i)); do
    grep -qF during /tmp/stdout && break
    settle 0.05
done
grep -qF during /tmp/stdout || fail 'writer did not run while stopped'
final=$(capture_plan "$running" ttxd "${options[@]}")
jq -e '.queued_commands and .handoff_pending and .defer == false' <<<"$final" >/dev/null
deferred "$(capture_plan "$running" "${limited[@]}")"

# Refusing a malformed or unavailable map must leave the same clean
# handoff for a repair. Check both preflight and the actual recorder.
pins=/sys/fs/bpf/ttx
swap_pins() {
    mv "$pins/$1" "$pins/parked"
    mv "$pins/$2" "$pins/$1"
    mv "$pins/parked" "$pins/$2"
}
refuse_bad_pin() {
    local flag
    for flag in --check-deploy ''; do
        if ttxd "${options[@]}" ${flag:+"$flag"} >/tmp/error 2>&1; then fail "accepted $1"; fi
        grep -qF "$1" /tmp/error || { cat /tmp/error; fail "wrong error for $1"; }
    done
}
for name in BYTES OUT; do
    mv "$pins/$name" "$pins/parked"
    refuse_bad_pin "$name"
    mv "$pins/parked" "$pins/$name"
done
swap_pins OUT ARGS
refuse_bad_pin ARGS
swap_pins OUT ARGS
swap_pins PRIVATE_TASKS DARK_TASKS
refuse_bad_pin PRIVATE_TASKS
swap_pins PRIVATE_TASKS DARK_TASKS

# Valid maps, but too little virtual address space for the double mapping.
if (ulimit -v 98304; exec ttxd "${options[@]}") >/tmp/error 2>&1; then fail 'mapped with 96 MiB'; fi
grep -qF 'mmap' /tmp/error || { cat /tmp/error; fail 'wrong mapping failure'; }
[[ -f $data/clean-stop && -f $data/command-handoff-v1 ]] || fail 'lost pending restart'
start "${options[@]}"
said 'taking over pinned programs'
said 'Resumed output for 2 of 2 active commands.'
echo next >&7
wait "$writer"
# The marker was assembled by printf. It does not appear in the recorded argv.
for ((i=0; i<80; ++i)); do
    if ttx search --store --kind pipes --exit 0 TTXRESTARTOUTPUT >/tmp/hits && grep -qF TTXRESTARTOUTPUT /tmp/hits; then
        break
    fi
    settle 0.1
done
grep -qF TTXRESTARTOUTPUT /tmp/hits || fail 'resumed output missing from search'
await_sample() {
    for ((i=0; i<160; ++i)); do
        after=$(ttx store status --json)
        jq -e '.capture != null' <<<"$after" >/dev/null && return
        settle 0.1
    done
    fail 'missing capture sample'
}
await_sample
verify_capture "$final" "$after" "${daemon:?guest daemon}"
jq -e '.restart.resumed == 2 and .restart.offered == 2' <<<"$after" >/dev/null
if verify_capture "$final" "$(jq '.restart |= (.offered = 0 | .resumed = 0)' <<<"$after")" "$daemon"; then
    fail 'unread pending handoff reported as complete'
fi
for word in before during after; do
    grep -aqF "$word" "$first" || fail "missing $word in the original stream"
done
second=$(grep -ralF --include='*.out' late-error "$data/runs") || fail 'no late stderr'
grep -aqF 'done-while-down' "$third" || fail 'missing write from a command that exited while stopped'
gaps=$(gapcheck "$first" "$second" "$third") && fail "$gaps"
[[ "$gaps" == *'bytes=0 destinations=3 clean_ends=3' ]] || fail "$gaps"

# The preflight was idle, then a writer arrived. Even if it finishes
# during the stop, changing the limit would discard its pending handoff.
running=$after
guard_capture "$(capture_plan "$running" "${limited[@]}")" --check
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bash -c 'printf "late-writer\n"; read -r step <&8; printf "final\n"' >/tmp/late
) &
late=$!
for ((i=0; i<100; ++i)); do
    grep -raqF --include='*.out' late-writer "$data/runs" && break
    settle 0.05
done
grep -raqF --include='*.out' late-writer "$data/runs" || fail 'late writer did not start'
stop
echo finish >&8
wait "$late"
final=$(capture_plan "$running" "${limited[@]}")
jq -e '.active_destinations == 0 and .handoff_pending and .queued_commands' <<<"$final" >/dev/null
deferred "$final"
guard_capture "$final" --allow-interruption
start "${limited[@]:1}"
await_sample
jq -e '.restart.resumed == 0 and .restart.offered == 1' <<<"$after" >/dev/null
if verify_capture "$final" "$after" "$daemon"; then
    fail 'partial command handoff reported as complete'
fi
# Its output ends there: the recording says so, and the host's totals count it.
cut=$(grep -ralF --include='*.out' late-writer "$data/runs")
gaps=$(gapcheck "$cut") || true
[[ "$gaps" == *'destinations=1 clean_ends=0' ]] || fail "an output nobody goes on with has no mark: $gaps"
ttx status --json | jq -e '[.capture.losses[] | select(.cause == "output-end-unknown")][0].count == 1' >/dev/null ||
    { ttx status --json | jq -c .capture.losses; fail 'an output nobody goes on with is not counted'; }
stop
echo TTX-CONTROL-OK
exit 0
