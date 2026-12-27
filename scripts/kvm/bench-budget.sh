# What capture costs a person at a terminal on a small host, with capture off and on:
#   TTX_KVM_SMP=2 TTX_KVM_MEM=2048 TTX_KVM_TIMEOUT=1800 scripts/kvm/run.sh bench-budget
# The store is on a disk of its own; TTX_KVM_DISK=slow holds it to 20 MB/s and 200 writes a second.
# Each load runs without the daemon (off), then under it (on), `reps` times:
#   quiet   nothing else
#   pipes   4 commands without a terminal, writing 8 KiB at a time as fast as they can
#   burst   pipes, and a terminal that prints 16 MiB at full speed every 2 s
#   find    burst, and searches one after another (on only)
#   restart burst, and the daemon stopped and started again (on only)
# An `off` terminal is a plain one. Under capture there are two: one ttxd observes, and one that
# `ttx shell` runs. scripts/kvm/bench-budget-summary.py makes the table, and holds a run on 2 CPUs
# and 2048 MiB to the limits it lists.
set -euo pipefail
[[ $$ == 1 ]]
: "${data:?guest store}" "${session:?guest cgroup}"
reps=${ttx_reps:-3} samples=1200 gap=5000
mkdir -p "$data"
mount -t ext4 /dev/vda "$data"
chmod 700 "$data"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --indexer /bin/ttx --level pipes)
say() { echo "TTX-BENCH budget $*"; }

capture_on() { start "${options[@]}"; settle 1; }

# Without its pins the hooks detach, so the next load runs on a kernel that captures nothing.
capture_off() { stop; rm -rf /sys/fs/bpf/ttx; daemon=; }

load_pids=()
load_start() {
    local secs=$1 kind=$2 i
    load_pids=()
    [[ $kind != quiet ]] || return 0
    for ((i=0; i<4; i++)); do
        (
            printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
            exec setsid bash -c "budget pipe $secs | cat >/dev/null"
        ) &
        load_pids+=("$!")
    done
    if [[ $kind != pipes ]]; then
        script -qec "budget burst 16777216 2000 $secs 2>/tmp/burst.bytes" /dev/null >/dev/null &
        load_pids+=("$!")
    fi
    settle 0.5
}
load_end() { local pid; for pid in "${load_pids[@]}"; do wait "$pid" || true; done; }

# Print WORD on a terminal and wait until a search finds it: how far behind the index is.
lag() {
    local word=$1 begin
    script -qec "echo $word" /dev/null >/dev/null
    begin=${EPOCHREALTIME/./}
    until ttx search --store "$word" 2>/dev/null | grep -qF "$word"; do
        if ((${EPOCHREALTIME/./} - begin > 120000000)); then echo timeout; return; fi
        sleep 0.02
    done
    echo $(( ${EPOCHREALTIME/./} - begin ))
}

# How many of a terminal's answers its recording holds. One missing where no counter below says
# so is a loss nobody was told of: the kernel skips a hook (`misses`) that a preempted task on the
# same CPU is still inside.
recorded() {
    local under=$1 tag=$2 dir
    for dir in $data/$under; do
        grep -aqF "TTX-BUD-$tag-" "$dir"/*.seg 2>/dev/null || continue
        ttx debug cat "$dir"/*.seg 2>/dev/null
    done | grep -aoE "TTX-BUD-$tag-[0-9]{6};" | sort -u | wc -l
}

cell() {
    local rep=$1 kind=$2 mode=$3 key pids=() pid compare=diff
    key="rep=$rep load=$kind capture=$mode"
    local a="$rep$kind$mode-A" b="$rep$kind$mode-B"
    local shell=()
    [[ $mode == off ]] || { shell=(ttx shell); bpfstat snap /tmp/snap "$daemon"; }
    load_start 14 "$kind"
    budget echo "$a" "$samples" "$gap" -- budget peer "$a" /tmp/write-a >/tmp/echo-a &
    pids+=("$!")
    budget echo "$b" "$samples" "$gap" -- "${shell[@]}" budget peer "$b" /tmp/write-b >/tmp/echo-b &
    pids+=("$!")
    if [[ $kind == find ]]; then
        settle 1
        budget each 40 50000 -- ttx search --store w00042 >/tmp/query || fail "a search failed under load"
        say "$key what=query $(cat /tmp/query)"
    elif [[ $kind == restart ]]; then
        settle 2
        local before=${EPOCHREALTIME/./} ended unread i
        kill "$daemon"
        for ((i = 0; i < 6000; i++)); do
            grep -qF 'ttxd: stopped' /tmp/daemon.err && break
            sleep 0.005
        done
        ended=${EPOCHREALTIME/./}
        wait "$daemon"
        # Told to stop, the daemon goes on recording while the disk catches up. What counts is how
        # long nobody reads: its last sync, and until the next one is ready. An older one says
        # nothing of it, and reads nothing from the start of its stop.
        unread=$(grep -aoE 'last sync [0-9]+' /tmp/daemon.err) || unread=$(( (ended - before) / 1000 ))
        unread=${unread##* }
        ready_interval=0.01 start "${options[@]}"
        compare=diff-restart
        say "$key what=takeover us=$(( ${EPOCHREALTIME/./} - ended + unread * 1000 ))"
        say "$key what=stop us=$(( ended - before )) unread_ms=$unread"
    fi
    for pid in "${pids[@]}"; do wait "$pid" || fail "$key: a terminal stopped answering"; done
    load_end
    local second=managed
    [[ $mode == on ]] || second=plain2
    say "$key what=observed $(cat /tmp/echo-a)"
    say "$key what=observed $(cat /tmp/write-a)"
    say "$key what=$second $(cat /tmp/echo-b)"
    say "$key what=$second $(cat /tmp/write-b)"
    [[ $mode == on ]] || return 0
    settle 1
    # The takeover starts a new daemon, so its CPU time counts from there.
    bpfstat "$compare" /tmp/snap "$daemon" "budget $key" 0 |
        grep -E 'stat:(byte|meta|args|out|lost)|daemon cpu|on_pty_.* misses=[1-9]'
    say "$key what=memory $(grep -E '^Rss(Anon|File|Shmem):' "/proc/$daemon/status" | tr -s '\t ' ' ' | tr '\n' ' ')"
    local observed managed soon waited=0
    observed=$(recorded "terminals/*" "$a") managed=$(recorded "owned/*/*" "$b")
    soon="soon_observed=$observed soon_managed=$managed"
    # The next load starts with the index caught up; this is how long that took.
    say "$key what=catchup us=$(lag "catchup$rep$kind")"
    # A stalled disk holds answers back for half a minute and more. Those are late, not lost.
    while ((waited < 90 && (observed < samples || managed < samples))); do
        sleep 5
        waited=$((waited + 5))
        observed=$(recorded "terminals/*" "$a") managed=$(recorded "owned/*/*" "$b")
    done
    say "$key what=recorded observed=$observed managed=$managed of=$samples $soon waited_s=$waited"
}

# A history to search and to replay: 32 MiB on one terminal, whose first line is known.
capture_on
script -qec 'echo TTX-BUD-SEED-START; budget burst 16777216 0 1 2>/tmp/seed' /dev/null >/dev/null
say "what=seed $(cat /tmp/seed) indexed_us=$(lag seedindexed)"
seed=
for dir in "$data"/terminals/*; do
    if grep -aqF TTX-BUD-SEED-START "$dir"/*.seg; then seed=${dir##*/}; fi
done
[[ -n $seed ]] || fail "no seed recording"
capture_off

for ((rep=1; rep<=reps; rep++)); do
    for kind in quiet pipes burst; do cell "$rep" "$kind" off; done
    capture_on
    bpfstat snap /tmp/snap "$daemon"
    sleep 10
    bpfstat diff /tmp/snap "$daemon" "budget rep=$rep load=idle10s capture=on" 0 | grep 'daemon cpu'
    budget each 40 50000 -- ttx search --store w00042 >/tmp/query || fail "a search failed"
    say "rep=$rep load=quiet capture=on what=query $(cat /tmp/query)"
    say "rep=$rep load=quiet capture=on what=lag us=$(lag "quietlag$rep")"
    say "rep=$rep load=quiet capture=on what=replay $(budget first TTX-BUD-SEED-START -- ttx replay "$seed" || echo failed)"
    for kind in quiet pipes burst find restart; do cell "$rep" "$kind" on; done
    unsaid 'panicked'
    capture_off
done
say "what=store bytes=$(( $(cat "$data"/terminals/*/*.seg "$data"/owned/*/*/*.seg | wc -c) ))"
echo TTX-CONTROL-OK
