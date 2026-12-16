# A process that outlives its recorder. Use a real pipe and make stderr a separate,
# initially empty destination. Synchronize each write with the guest's init.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --indexer /bin/ttx)
start "${options[@]}"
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
stop
echo finish >&8
wait "$finisher"
echo next >&7
for ((i=0; i<100; ++i)); do
    grep -qF during /tmp/stdout && break
    settle 0.05
done
grep -qF during /tmp/stdout || fail 'writer did not run while stopped'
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
stop
for word in before during after; do
    grep -aqF "$word" "$first" || fail "missing $word in the original stream"
done
second=$(grep -ralF --include='*.out' late-error "$data/runs") || fail 'no late stderr'
grep -aqF 'done-while-down' "$third" || fail 'missing write from a command that exited while stopped'
gaps=$(gapcheck "$first" "$second" "$third") && fail "$gaps"
[[ "$gaps" == *'bytes=0 destinations=3 clean_ends=3' ]] || fail "$gaps"
echo TTX-CONTROL-OK
exit 0
