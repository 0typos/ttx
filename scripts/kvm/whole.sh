# What a command writes up to 5 MiB to one destination is kept whole, however fast it comes and
# however it is written, and by many commands at once.
set -euo pipefail
whole=$((5 << 20))
lines=$((whole / 16))
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
run() {
    ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" 2>/dev/null | cat >/dev/null )
}
# Each line once, and in its place. A line cut in two by a record's header would count as missing,
# so the sizes written are all multiples of a line.
kept() {
    local tag=$1 want=$2 n
    grep -rahoE "$tag-[0-9]{8}" "$data/runs" --include='*.out' >/tmp/kept || true
    n=$(wc -l </tmp/kept)
    echo "TTX-BENCH whole $tag kept=$n of=$want"
    ((n == want)) || { ttx status; fail "$tag: $n of $want lines kept"; }
    sort -c /tmp/kept || fail "$tag: not in order"
}
one=0
for how in '16 0' '128 0' '4096 0' '65536 0' '1048576 0' "$whole 0" '16 1024' '4096 2' '65536 1' '5120 1024'; do
    one=$((one + 1))
    tag=$(printf 'WRIT%02d' $one)
    read -r size buffers <<<"$how"
    run bench numbered "$tag" $whole "$size" "$buffers"
    settle 1.5
    kept "$tag" $lines
done
bench numbered PASSED $whole $whole 0 2>/dev/null >/tmp/passed
run bench pass /tmp/passed
settle 1.5
kept PASSED $lines

# The buffers of a 32-bit writev are described otherwise. None of its bytes are kept, all are said
# to be lost, and no other memory of the writer's is taken for them.
lost() { jq '[.capture.losses[] | select(.cause | startswith("output")) | .bytes // 0] | add // 0' /tmp/status; }
narrow=0
if [[ $HOSTTYPE == x86_64 ]]; then
    run bench narrow NARROW 65536
    settle 1.5
    kept NARROW 0
    kept WRONG! 0
    # Said once the end is on disk.
    for ((i=0; i<50; i++)); do
        ttx status --json >/tmp/status
        narrow=$(lost)
        ((narrow == 0)) || break
        sleep 0.1
    done
    ((narrow == 65536)) || { cat /tmp/status; fail "32-bit writev: $narrow bytes said to be lost"; }
fi

# A byte at a time, which is all in the framing: that none is missing is told by the losses below.
run bench blocks $whole 1
settle 2

# As many at once as the 32 MiB between the kernel and the daemon hold, if it reads nothing yet.
together() {
    local tag=$1 many=$2 i at=()
    for ((i=0; i<many; i++)); do
        run bench numbered "$(printf '%s%02d' "$tag" $i)" $whole 65536 0 &
        at[i]=$!
    done
    wait "${at[@]}"
    settle 3
}
together SOME 6
for ((i=0; i<6; i++)); do kept "$(printf 'SOME%02d' $i)" $lines; done
ttx status --json >/tmp/status
(($(lost) == narrow)) ||
    { cat /tmp/status; fail "something is said to be lost"; }

# More than that may not fit. What does not is said to the byte.
together MANY 16
n=$({ grep -rahoE "MANY[0-9]{2}-[0-9]{8}" "$data/runs" --include='*.out' || true; } | wc -l)
ttx status --json >/tmp/status
echo "TTX-BENCH whole MANY kept=$n of=$((16 * lines)) lost_bytes=$(lost)"
((n * 16 + $(lost) - narrow == 16 * whole)) || { cat /tmp/status; fail "what is missing is not what is said"; }
stop
echo TTX-CONTROL-OK
