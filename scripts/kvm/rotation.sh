#!/usr/bin/env bash
# Three programs per process cross two 2,000-frame boundaries at different
# points in the exec chain. Only the last program writes to the pipe.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
start --data-dir "$data" --no-pin --level pipes --no-indexer
echo TTXROTATE >/tmp/line
cat >/tmp/launch <<'LAUNCH'
set -euo pipefail
for ((i=0; i<1400; i++)); do
    setsid bash -c 'exec bash -c "exec cat /tmp/line"'
done
echo TTXFINISHED
LAUNCH
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bash /tmp/launch
) | cat >/dev/null

# The final marker is on the launcher's pipe. Its earlier children have
# already exec'd and written by the time the capture loop reaches it.
for ((attempt=0; attempt<100; attempt++)); do
    if grep -raqF TTXFINISHED --include='*.out' "$data/runs"; then break; fi
    sleep 0.05
done
((attempt < 100)) || fail "launcher output did not drain"
stop
[[ ${stopped:?} == 0 ]] || fail "shutdown exited $stopped"
for segment in "$data"/runs/*/*/*.seg; do
    ttx debug dump "$segment"
done >/tmp/frames
commands=$(grep -cF 'leader ["cat", "/tmp/line"]' /tmp/frames)
outputs=$(grep -ralF TTXROTATE --include='*.out' "$data/runs" | wc -l)
echo "TTX-BENCH rotation commands=$commands outputs=$outputs expected=1400"
[[ $commands == 1400 && $outputs == 1400 ]] || fail "exec chains lost across rotation"
unsaid 'execution events omitted'
echo TTX-CONTROL-OK
