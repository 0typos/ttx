#!/usr/bin/env bash
# Serial exec chains and a burst of concurrent wrappers cross two run
# boundaries. Only the last program in each chain writes to the pipe.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
start --data-dir "$data" --no-pin --level pipes --no-indexer
echo TTXROTATE >/tmp/line
mkfifo /tmp/ready /tmp/release
cat >/tmp/launch <<'LAUNCH'
set -euo pipefail
for ((i=0; i<1400; i++)); do
    # The launcher and 633 triples take 1,900 frames. Hold 100 wrappers
    # until all have started, then let them replace themselves together.
    if ((i == 633)); then
        exec 7<>/tmp/ready 8<>/tmp/release
        for ((j=0; j<100; j++)); do
            setsid bash -ec 'printf x >&7; read -r -N1 -t 10 <&8; exec cat /tmp/line' &
        done
        read -r -N100 -t 10 <&7
        printf '%0100d' 0 >&8
        wait
        exec 7>&- 8>&-
    fi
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
echo "TTX-BENCH rotation commands=$commands outputs=$outputs expected=1500"
[[ $commands == 1500 && $outputs == 1500 ]] || fail "exec chains lost across rotation"
unsaid 'execution events omitted'
echo TTX-CONTROL-OK
