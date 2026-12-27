#!/usr/bin/env bash
# Opt in with `TTX_KVM_TIMEOUT=180 just kvm-acceptance soak`. Keep the same terminal open across a
# retention sweep, a killed daemon and takeover. Only the guest writes these files.
# Set TTX_KVM_PREVIOUS to a compatible ttxd binary to test a cross-build handoff.
set -euo pipefail
: "${data:?guest store}"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --indexer /bin/ttx --level pipes)
first=ttxd
if [[ -x /bin/ttxd-previous ]]; then
    first=ttxd-previous
    echo 'TTX-BENCH soak starting previous daemon'
fi
guest_ttxd=$first start "${options[@]}"

# Input contains just the batch number. Only captured output can match the search.
cat >/tmp/write <<'WRITER'
set -euo pipefail
while read -r batch; do
    for ((line=0; line<1000; line++)); do
        printf 'processing batch %04d line %04d\n' "$batch" "$line"
    done
    printf 'TTXSOAK%04d\n' "$batch"
    echo "$batch" >/tmp/written
done
WRITER
mkfifo /tmp/input
script -qec 'bash /tmp/write' /dev/null </tmp/input >/dev/null &
exec 7>/tmp/input

search_for() {
    local marker
    printf -v marker 'TTXSOAK%04d' "$1"
    for ((attempt=0; attempt<100; attempt++)); do
        if ttx search --store --kind ptys "$marker" >/tmp/hits && grep -qF "$marker" /tmp/hits; then
            return
        fi
        sleep 0.1
    done
    cat /tmp/daemon.err
    fail "$marker missing from search"
}

sample() {
    local files=(/proc/"${daemon:?}"/fd/*)
    printf 'TTX-BENCH soak batch=%d pid=%d fds=%d ' "$1" "$daemon" "${#files[@]}"
    grep -E '^Vm(RSS|HWM):' /proc/"$daemon"/status | tr '\n' ' '
    echo
}

for ((batch=1; batch<=80; batch++)); do
    if ((batch == 66)); then
        stop KILL || true
        [[ ${stopped:?} == 137 ]] || fail "expected a killed daemon"
    fi
    echo "$batch" >&7
    if ((batch == 66)); then
        # Prove this batch was written entirely while userspace was down.
        for ((attempt=0; attempt<100; attempt++)); do
            [[ $(cat /tmp/written) == "$batch" ]] && break
            sleep 0.05
        done
        [[ $(cat /tmp/written) == "$batch" ]] || fail "writer stalled during takeover"
        start "${options[@]}"
        said 'taking over pinned programs'
        search_for 1
        search_for 66
    fi
    if ((batch % 10 == 0 || batch == 1)); then
        search_for "$batch"
        sample "$batch"
        if ((batch == 10 || batch == 70)); then
            # Both the initial child and its replacement must report a completed full scan.
            status=$(ttx store status --json)
            grep -Eq '"completed_ms":[0-9]+' <<<"$status" || fail "no completed index scan at batch $batch"
        fi
    fi
    sleep 1
done
stop
[[ $stopped == 0 ]] || fail "shutdown exited $stopped"
# Read through the segment decoder, including writes split across frames.
ttx debug cat "$data"/terminals/*/*.seg | tr -d '\r' >/tmp/output
lines=0
while IFS= read -r line; do
    [[ $line == 'processing batch '* ]] || continue
    printf -v expected 'processing batch %04d line %04d' "$((lines / 1000 + 1))" "$((lines % 1000))"
    [[ $line == "$expected" ]] || fail "expected $expected, got $line"
    ((lines+=1))
done </tmp/output
[[ $lines == 80000 ]] || fail "got $lines of 80000 lines"
echo "TTX-BENCH soak decoded=$lines"
echo TTX-CONTROL-OK
