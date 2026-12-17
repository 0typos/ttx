# shellcheck shell=bash
# The entire command fits between stop and start. Neither a live writer
# count nor the previous recorder's handoff can tell us it ever ran.
set -euo pipefail
: "${session:?guest cgroup}" "${data:?guest store}"
# shellcheck source=scripts/deploy-capture.sh
source /bin/deploy-capture.sh
base=(--data-dir "$data" --no-indexer --pin-dir /sys/fs/bpf/ttx)
direct=(--level pipes)
stable=(--level pipes --live-upgrades)
plan() { capture_plan "$running" ttxd "${base[@]}" "$@"; }

for mode in direct stable; do
    if [[ $mode == direct ]]; then
        old=("${direct[@]}")
        new=("${stable[@]}")
    else
        old=("${stable[@]}")
        new=(--level ptys)
    fi
    start "${base[@]}" "${old[@]}"
    running=$(ttx store status --json)
    stop
    jq -e '.replacement != null and (.defer | not)' <<<"$(plan "${new[@]}")" >/dev/null

    if [[ $mode == direct ]]; then
        echo TTXQUEUEDWORK >/tmp/queued
        (
            printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
            exec setsid cat /tmp/queued 2>/dev/null
        ) | cat >/dev/null
    else
        (
            printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
            exec setsid bash -c 'exit 0' TTXARGSONLY >/dev/null 2>&1
        )
    fi

    # Repeated previews never claim a reader. The compatible path
    # can take over its queues, including when admission is lowered.
    for _ in 1 2; do
        changed=$(plan "${new[@]}")
        jq -e '.active_destinations == 0 and (.handoff_pending | not) and
            .queued_commands and .mode_deferred and .defer' <<<"$changed" >/dev/null
    done
    jq -e '.queued_commands and (.defer | not)' <<<"$(plan "${old[@]}")" >/dev/null
    jq -e '.defer and .replacement != null' <<<"$(plan --level shells)" >/dev/null
    jq -e '.defer' <<<"$(plan "${old[@]}" --output-max 1M)" >/dev/null

    # A rollback may start the previous binary with the new configuration.
    start "${base[@]}" "${new[@]}"
    said 'keeping the current hooks'
    said 'taking over pinned programs'
    stop
    if [[ $mode == direct ]]; then
        grep -raqF --include='*.out' TTXQUEUEDWORK "$data/runs" || fail 'missing queued output'
        gaps=$(gapcheck "$data"/runs/*/*/*.out) && fail "$gaps"
        [[ $gaps == *'bytes=0 destinations=1 clean_ends=1' ]] || fail "$gaps"
    else
        grep -raqF --include='*.seg' TTXARGSONLY "$data/runs" || fail 'missing command arguments'
    fi
    after=$(plan "${new[@]}")
    jq -e '(.defer | not) and .queued_commands == false and .replacement != null' <<<"$after" >/dev/null
    start "${base[@]}" "${new[@]}"
    said 'draining and replacing'
    stop
done
echo TTX-CONTROL-OK
