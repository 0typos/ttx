# shellcheck shell=bash
# Real, different objects. Write continuously through verification, clean
# shutdown, live switch and rollback. Compare each original stream to its file.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
# shellcheck source=scripts/deploy-capture.sh
source /bin/deploy-capture.sh
pins=/sys/fs/bpf/ttx
options=(--data-dir "$data" --pin-dir "$pins" --level pipes --no-indexer --output-max 262144)
guest_ttxd=ttxd
# Change the task ceiling across a sizing threshold with the original
# privacy maps still in place. Their capacity is fixed at creation.
echo 65536 >/proc/sys/kernel/pid_max
echo 65536 >/proc/sys/kernel/threads-max
# During conversion from direct hooks, exec must keep marking descendants
# even after its old pin disappears and before the new one is published.
mkdir -p /etc/ttx
cat /bin/bash >/bin/heldsh
chmod 755 /bin/heldsh
cat >/etc/ttx/ttxd.toml <<'CONFIG'
[[rules]]
on = "run"
program = ["/bin/heldsh"]
no_output = true
CONFIG
echo TTX-HELD-ACROSS-INSTALL >/tmp/private

# A mute for an already-running launcher has to survive the old drain
# and the switch. Losing its map here would stop all host recording.
cat /bin/bash >/bin/quiet
chmod 755 /bin/quiet
mkfifo /tmp/quiet /tmp/began
exec 9<>/tmp/quiet 6<>/tmp/began
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid /bin/quiet -c 'echo ready >&6; read -r _ <&9; setsid cat /tmp/muted; echo done' >/tmp/quiet.out
) &
quiet=$!
IFS= read -r -t 5 ready <&6 && [[ $ready == ready ]] || fail 'launcher not ready'
echo TTX-MUTED-ACROSS-INSTALL >/tmp/muted
start "${options[@]}"
ttx capture mute --program /bin/quiet
stop
mkfifo /tmp/continue
exec 8<>/tmp/continue
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    while [[ -e $pins/link-on_exec ]]; do sleep 0.005; done
    exec /bin/heldsh -c '
        [[ ! -e /sys/fs/bpf/ttx/link-on_exec ]] || exit 1
        read -r _ <&8
        setsid cat /tmp/private >/tmp/actual-private
    '
) &
held=$!
start "${options[@]}" --live-upgrades
echo go >&8
wait "$held" || fail 'missed cold replacement interval'
cmp /tmp/private /tmp/actual-private
echo go >&9
wait "$quiet"
grep -qF TTX-MUTED-ACROSS-INSTALL /tmp/quiet.out || fail 'muted child did not run'
unsaid 'mark muted process'
unsaid 'privacy-stop'
echo 131072 >/proc/sys/kernel/pid_max
echo 131072 >/proc/sys/kernel/threads-max
mkfifo /tmp/end /tmp/filled /tmp/begin
exec 7<>/tmp/end 5<>/tmp/filled 4<>/tmp/begin
cat >/tmp/writer <<'WRITER'
set -euo pipefail
printf '%0196608d' "$1"
printf . >&5
read -r -t 15 -N1 <&4
i=0
while ! read -r -t 0.025 -N1 <&7; do
    printf 'line-%02d-%06d\n' "$1" "$((++i))"
done
printf 'done-%02d\n' "$1"
WRITER
# Stable entry points have the same ELF name at different functions.
# Read the specific link pins, including while the daemon is down.
dispatcher_ids=
dispatchers() {
    local samples sample id ids=
    local -A seen=()
    samples=$(link-stats "$pins"/link-{on_exec,on_exit,on_ksys_write_ret,on_do_writev_ret})
    while IFS= read -r sample; do
        printf 'TTX-BENCH dispatcher phase=%s %s\n' "$1" "$sample"
        [[ $sample =~ ^id=([1-9][0-9]*)[[:space:]] ]] || fail "missing dispatcher at $1"
        id=${BASH_REMATCH[1]}
        seen[$id]=1
        ids+=" $id"
    done <<<"$samples"
    ((${#seen[@]} == 4)) || fail "expected four distinct dispatcher IDs at $1"
    [[ -z $dispatcher_ids || $dispatcher_ids == "$ids" ]] || fail "dispatcher changed at $1"
    dispatcher_ids=$ids
}
skips() {
    dispatchers "$1"
    ttx status --json | jq -r --arg phase "$1" \
        '"TTX-BENCH upgrade phase=\($phase) skipped_hooks=\(.capture.skipped_hooks // "unknown")"'
}

sample_writers() {
    local bytes path
    sizes=()
    wc -c /tmp/out-{1..64} >/tmp/sizes
    while read -r bytes path; do
        [[ $path == /tmp/out-* ]] || continue
        sizes+=("$bytes")
    done </tmp/sizes
    (("${#sizes[@]}" == 64)) || fail 'incomplete writer sample'
}

# Sample outside the timed interval. A writer stuck after its preload
# could otherwise consume the final token and compare equal.
require_progress() {
    local attempt n
    for ((attempt=0; attempt<100; ++attempt)); do
        sample_writers
        for ((n=0; n<64; ++n)); do
            ((sizes[n] > prior[n])) || break
        done
        if ((n == 64)); then return; fi
        sleep 0.01
    done
    fail "writer $((n + 1)) made no progress across switch $1"
}

skips initial
writers=()

# Preload one at a time. Concurrent large writes can preempt the
# single live write hook and lose output before the first switch.
for n in {1..64}; do
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        exec setsid bash /tmp/writer "$n" >"/tmp/out-$n" 2>/dev/null
    ) &
    writers+=("$!")
    read -r -t 5 -N1 <&5 || fail "writer $n did not fill its stream"
done

# All 64 write through the switches. Spread their first deadlines.
for ((i=0; i<64; ++i)); do
    printf . >&4
    sleep 0.002
done
for ((i=0; i<150; ++i)); do
    paths=("$data"/runs/*/*/*.out)
    if (("${#paths[@]}" == 64)); then break; fi
    settle 0.04
done
skips filled
(("${#paths[@]}" == 64)) || fail "found ${#paths[@]} of 64 streams"
running=$(ttx store status --json)
plan() { capture_plan "$running" "$1" "${options[@]}" --live-upgrades; }
original=$(plan "$guest_ttxd")
byte_map=$(jq -er .byte_map <<<"$original")
jq -e '.active_destinations == 64 and .live_upgrade == false' <<<"$original" >/dev/null

# A cold transition or missing command map must still defer.
cold=$(capture_plan "$running" ttxd "${options[@]}")
jq -e '.defer and .mode_deferred and .replacement == null' <<<"$cold" >/dev/null
# A late deferral restarts the old daemon with the new file settings.
stop
for name in ACTIVE targets-on_exec; do
    mv "$pins/$name" "$pins/saved"
    if plan ttxd >/tmp/bad-selector 2>&1; then fail "preflight accepted missing $name"; fi
    if ttxd "${options[@]}" >/tmp/bad-selector 2>&1; then fail "started without $name"; fi
    grep -qF 'verify installed capture selector' /tmp/bad-selector || fail "wrong error for $name"
    [[ -f $data/clean-stop && -f $data/command-handoff-v1 ]] || fail "lost handoff without $name"
    mv "$pins/saved" "$pins/$name"
done
start "${options[@]}"
said 'keeping the current hooks'
said 'Resumed output for 64 of 64'
running=$(ttx store status --json)
mv "$pins/CMD_OF" "$pins/saved"
if plan ttxd >/tmp/bad-map 2>&1; then fail 'accepted the missing command map'; fi
grep -qF CMD_OF /tmp/bad-map || { cat /tmp/bad-map; fail 'wrong command map error'; }
incomplete=$(plan ttxd-other)
mv "$pins/saved" "$pins/CMD_OF"
jq -e '.defer and .replacement != null' <<<"$incomplete" >/dev/null
# A managed service takes this setting from its configuration file.
sed -i '1i live_upgrades = true' /etc/ttx/ttxd.toml
for rep in {1..5}; do
    if ((rep % 2)); then next=ttxd-other; else next=ttxd; fi
    candidate=$(plan "$next")
    jq -e --argjson map "$byte_map" '.live_upgrade and .risk == null and .byte_map == $map' <<<"$candidate" >/dev/null
    staged_at=${EPOCHREALTIME/./}
    "$next" "${options[@]}" --stage-upgrade
    stage_us=$(("${EPOCHREALTIME/./}" - staged_at))
    jq -e '.live_upgrade == false and .replacement == null' <<<"$(plan "$guest_ttxd")" >/dev/null

    # Damage a previously valid rollback slot after a successful switch.
    # A failed start must leave the same handoff consumable by the old binary.
    if ((rep == 2)); then
        stop
        dispatchers stopped
        if ttxd-rejected "${options[@]}" 2>/tmp/daemon.err; then
            fail 'verifier accepted invalid candidate'
        fi
        dispatchers rejected
        said 'program on_ksys_write_ret'
        [[ -s $data/clean-stop && -s $data/command-handoff-v1 ]] || fail 'lost handoff on rejection'
        start "${options[@]}"
        said 'Resumed output for 64 of 64'
        unsaid 'switched capture programs'
        dispatchers resumed
        "$next" "${options[@]}" --stage-upgrade
    fi
    skips "before$rep"
    sample_writers
    prior=("${sizes[@]}")
    before=${EPOCHREALTIME/./}
    stop
    [[ ${stopped:?guest exit status} == 0 ]] || fail "recorder exited $stopped"
    stopped_at=${EPOCHREALTIME/./}
    guest_ttxd=$next
    ready_interval=0.005 start "${options[@]}"
    ready=${EPOCHREALTIME/./}
    skips "after$rep"
    require_progress "$rep"
    said 'switched capture programs'
    said 'Resumed output for 64 of 64'
    running=$(ttx store status --json)
    jq -e --argjson map "$byte_map" '.restart | .took_over and .byte_map == $map and .resumed == 64' <<<"$running" >/dev/null
    printf 'TTX-BENCH upgrade rep=%d stage_us=%d stop_us=%d ready_us=%d\n' "$rep" "$stage_us" "$((stopped_at-before))" "$((ready-stopped_at))"
done
printf '%064d' 0 >&7
for pid in "${writers[@]}"; do wait "$pid"; done
settle
skips finished

# Deliberately remove one program table from this disposable guest after
# takeover. A missed exec must stop recording, including on other hooks.
rm "$pins/targets-on_exec"
for ((i=0; i<100; ++i)); do
    if ttx store status --json | jq -e '.level == "shells"' >/dev/null; then break; fi
    settle 0.05
done
((i < 100)) || fail 'lost exec target did not latch the privacy stop'
stop
if grep -raqF TTX-HELD-ACROSS-INSTALL "$data/runs"; then fail 'captured a held descendant'; fi
if grep -raqF TTX-MUTED-ACROSS-INSTALL "$data/runs"; then fail 'captured a muted descendant'; fi
after=("$data"/runs/*/*/*.out)
(("${#after[@]}" == 64)) || fail "found ${#after[@]} streams after handoff"
gaps=$(gapcheck "${paths[@]}") && fail "$gaps"
[[ $gaps == *'bytes=0 destinations=64 clean_ends=64' ]] || fail "$gaps"
for n in {1..64}; do
    final=$(printf 'done-%02d' "$n")
    file=$(grep -alF "$final" "${paths[@]}") || fail "missing $final"
    gapcheck --stream "$file" | cmp - "/tmp/out-$n" ||
        fail "writer $n changed order or lost or duplicated output"
done
echo "TTX-BENCH $gaps"
echo TTX-CONTROL-OK
