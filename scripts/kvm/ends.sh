# Of an output longer than 5 MiB the first and the last 2.5 MiB are kept whole, however fast it is
# written: past its rate it goes by a place in memory that holds its latest bytes, not by the ring.
set -euo pipefail
half=$((5 << 19))
lines=$((half / 16))
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes)
start "${options[@]}"
run() {
    ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" 2>/dev/null | cat >/dev/null )
}
lost() { ttx status --json | jq '[.capture.losses[] | select(.cause | startswith("output")) | .bytes // 0] | add // 0'; }
lines_of() { grep -rahoE "$1-[0-9]{8}" "$data/runs" --include='*.out' >/tmp/kept || true; }
# Each line of both ends once, in its place, and none but those.
whole() {
    local tag=$1 total=$(($2 / 16)) have
    lines_of "$tag"
    mapfile -t have </tmp/kept
    echo "TTX-BENCH ends $tag kept=${#have[@]} of=$((2 * lines)) lost_bytes=$(lost)"
    ((${#have[@]} == 2 * lines)) || { ttx status; fail "$tag: ${#have[@]} lines kept"; }
    sort -cu /tmp/kept || fail "$tag: not in order"
    [[ ${have[lines - 1]} == "$(printf '%s-%08d' "$tag" $((lines - 1)))" &&
        ${have[lines]} == "$(printf '%s-%08d' "$tag" $((total - lines)))" &&
        ${have[-1]} == "$(printf '%s-%08d' "$tag" $((total - 1)))" ]] ||
        fail "$tag: not the first and the last"
}
one=0
long=$((64 << 20))
for how in '128 0' '4096 0' '65536 0' '1048576 0' "$long 0" '16 1024' '4096 2' '65536 1' '5120 1024' '2640 0' '99984 0'; do
    one=$((one + 1))
    tag=$(printf 'LONG%02d' $one)
    read -r size buffers <<<"$how"
    run bench numbered "$tag" $long "$size" "$buffers"
    settle 1.5
    whole "$tag" $long
done
bench numbered PASSED $((40 << 20)) $((1 << 20)) 0 2>/dev/null >/tmp/passed
run bench pass /tmp/passed
rm /tmp/passed
settle 1.5
whole PASSED $((40 << 20))
# Just past the limit: what falls between the two ends is little, or nothing.
for over in 16 4096 65552 $((half - 16)) $half $((half + 16)); do
    one=$((one + 1))
    run bench numbered "$(printf 'LONG%02d' $one)" $((2 * half + over)) 65536 0
    settle 1.2
    whole "$(printf 'LONG%02d' $one)" $((2 * half + over))
done

# Some written slowly after: it goes by the ring again, and joins what went the other way.
run bash -c "bench numbered SLOW00 $long 65536 0; sleep 4; printf 'then this'; sleep 1; printf 'and this'"
settle 1.5
lines_of SLOW00
n=$(wc -l </tmp/kept)
((n == 2 * lines - 1 || n == 2 * lines - 2)) || fail "SLOW00: $n lines kept"
grep -raqF 'then this' "$data/runs" || fail 'not kept: what was written slowly'
grep -raqF 'and this' "$data/runs" || fail 'not kept: what was written last'

# Four writers of one output: their lines are in no order, but each is there once.
run bash -c "for i in 0 1 2 3; do bench numbered MIXED\$i $long 4096 0 & done; wait"
settle 2
lines_of 'MIXED[0-3]'
n=$(wc -l </tmp/kept)
echo "TTX-BENCH ends MIXED kept=$n of=$((2 * lines)) lost_bytes=$(lost)"
sort /tmp/kept >/tmp/sorted
sort -cu /tmp/sorted || fail 'MIXED: a line twice'
((n == 2 * lines)) || { ttx status; fail "MIXED: $n lines kept"; }

# The daemon stops and starts while it is written, and once more while it rests.
run bash -c "for i in 0 1 2 3 4 5 6 7; do bench numbered AGAIN\$i $long 512 0; done; : >/tmp/written; sleep 5; bench numbered AGAIN8 $((4 << 10)) 512 0" &
writer=$!
settle 1.5
for pause in 0.5 0.5 3; do
    [[ $pause == 3 || ! -e /tmp/written ]] || fail 'AGAIN: written before the daemon stopped'
    stop
    settle 0.3
    start "${options[@]}"
    settle "$pause"
done
wait $writer
settle 2
lines_of 'AGAIN8'
(($(wc -l </tmp/kept) == 256)) || fail 'AGAIN8: not whole'
lines_of 'AGAIN7'
n=$(wc -l </tmp/kept)
echo "TTX-BENCH ends AGAIN7 kept=$n of=$((lines - 256)) lost_bytes=$(lost)"
((n == lines - 256)) || { ttx status; fail "AGAIN7: $n lines kept"; }
(($(lost) == 0)) || { ttx status; fail 'something is said to be lost'; }

# As many at once as whose starts the ring holds, if the daemon reads nothing yet. Then more, and
# more than there are places: some may be short, and that is said.
together() {
    local tag=$1 many=$2 i at=()
    for ((i=0; i<many; i++)); do
        run bench numbered "$(printf '%s%02d' "$tag" $i)" $((24 << 20)) 65536 0 &
        at[i]=$!
    done
    wait "${at[@]}"
    settle 3
}
together MANY 6
for ((i=0; i<6; i++)); do whole "$(printf 'MANY%02d' $i)" $((24 << 20)); done
(($(lost) == 0)) || { ttx status; fail 'something is said to be lost'; }
# What the recordings themselves say was written, and is missing of the two ends of each output.
recorded() {
    local gaps
    gaps=$(gapcheck --ends $half "$data"/runs/*/*/*.out) || true
    [[ $gaps =~ bytes=([0-9]+)\ destinations=([0-9]+)\ .*written=([0-9]+) ]] || fail "recorded: $gaps"
    gone=${BASH_REMATCH[1]} files=${BASH_REMATCH[2]} written=${BASH_REMATCH[3]}
}
recorded
before=("$files" "$written")
((gone == 0)) || fail "$gone bytes missing, and nothing is said to be"
together MORE 24
recorded
files=$((files - before[0])) written=$((written - before[1])) said=$(lost)
# One of which nothing is kept has no file, only its end.
none=$((24 - files))
((said == gone + none * 2 * half)) || { ttx status; fail "MORE: $gone missing in $files files, $said said"; }
# A write that both hooks are skipped at is in no output's count, but in the hooks'.
unseen=$((files * (24 << 20) - written))
skipped=$(ttx status --json | jq '.capture.skipped_hooks')
((unseen == 0 || (unseen > 0 && skipped > 0))) || fail "MORE: $unseen bytes not seen, $skipped hooks skipped"
# Of 1,572,864 lines the first 163,840 and the last: what is kept from between the two ends, where
# an end is missing, makes up for nothing.
first='00(0[0-9]{5}|1[0-5][0-9]{4}|16[0-2][0-9]{3}|163[0-7][0-9]{2}|1638[0-3][0-9])'
last='01(4090(2[4-9]|[3-9][0-9])|409[1-9][0-9]{2}|4[1-9][0-9]{4}|5[0-9]{5})'
((lines == 163840)) || fail 'not the lines looked for'
{ grep -rahoE "MORE[0-9]{2}-($first|$last)" "$data/runs" --include='*.out' || true; } >/tmp/kept
n=$(wc -l </tmp/kept)
missing=$(((24 * 2 * lines - n) * 16))
echo "TTX-BENCH ends MORE kept=$n of=$((24 * 2 * lines)) missing=$missing lost_bytes=$said files=$files unseen=$unseen skipped=$skipped"
# A line is cut in two wherever its output ran out of rate, and then not found: a few in each.
# What was not seen may be of the ends or from between them.
more=$((missing - said))
((more > -1024 && more < unseen + 24 * 1024)) || { ttx status; fail 'what is missing is not what is said'; }
stop
echo TTX-CONTROL-OK
