# The power is cut while all kinds of recording are written, again and again on one disk. After each
# cut, all that was written up to two seconds before it is on the disk, and the next start ends and
# finds it. The guest forgets what it had not written to its disk. That the disk itself keeps what
# it was told to is taken as given.
set -euo pipefail
shopt -s globstar nullglob
[[ $(</proc/cmdline) =~ ttx_boot=([0-9]+)\ ttx_boots=([0-9]+)\ ttx_fs=([a-z0-9]+) ]]
boot=${BASH_REMATCH[1]} boots=${BASH_REMATCH[2]} fs=${BASH_REMATCH[3]}
# Nothing may reach the disk only because time went by.
echo 0 >/proc/sys/vm/dirty_writeback_centisecs
if [[ $fs == btrfs ]]; then options=commit=300; else options=commit=300,data=ordered; fi
mkdir -p /disk
mount -t "$fs" -o "$options" /dev/vda /disk
data=/disk/ttx
mkdir -p -m 0700 "$data"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --indexer /bin/ttx)
allowed=2000
# Before this cut more is written at once than the kernel's buffers hold, so lines are missing here
# and there, and the ends of the fast ones are in memory alone. The rest still reaches the disk.
crowded=2
# Before this one a single slow command writes, and nothing else wakes the recorder.
quiet=4
now_ms() { echo $((${EPOCHREALTIME/./} / 1000)); }

# What the disk holds of one kind, straight after the cut: nothing written before the allowed time
# is missing, and nothing between. `$2` are the lines it is let off, for what is kept of its middle.
kept() {
    local tag=$1 holes=$2 got; shift 2
    got=$(stamp --read "$tag" "$cut" "$@")
    echo "TTX-BENCH powercut boot=$boot fs=$fs $tag $got"
    [[ $got =~ kept=([0-9]+)\ first=([0-9]+)\ last=([0-9]+)\ holes=([0-9]+)\ lost_ms=(-?[0-9]+) ]]
    ((BASH_REMATCH[1] > 0 && BASH_REMATCH[2] == 0)) || bad+=("$tag: not its start")
    ((BASH_REMATCH[5] <= allowed)) || bad+=("$tag: the last ${BASH_REMATCH[5]} ms are lost")
    [[ $holes == any ]] || ((BASH_REMATCH[4] <= holes)) || bad+=("$tag: ${BASH_REMATCH[4]} lines missing")
    last=${BASH_REMATCH[3]}
}
if ((boot > 1)); then
    cut=$(<"/disk/cut-$((boot - 1))")
    n=$((boot - 1))
    bad=()
    outs=("$data"/runs/**/*.out)
    segs=("$data"/runs/**/*.seg)
    holes=0
    ((n != crowded)) || holes=any
    kept "SLOW$n" "$holes" "${outs[@]}"
    if ((n != quiet)); then
        kept "TTY$n" 0 "$data"/terminals/**/*.seg
        kept "PAST$n" "$holes" "${outs[@]}"
        # What each command was started with, and what it wrote.
        kept "EACH$n" "$holes" "${segs[@]}"
        kept "EACH$n" "$holes" "${outs[@]}"
    fi
    if ((n != crowded && n != quiet)); then
        kept "LONG$n" any "${outs[@]}"
        kept "FAST$n" any "${outs[@]}"
        # Written long before the cut, and then nothing.
        got=$(stamp --read "REST$n" "$cut" "${outs[@]}")
        echo "TTX-BENCH powercut boot=$boot fs=$fs REST$n $got"
        [[ $got == "kept=1024 first=0 last=1023 holes=0 "* ]] || bad+=("REST$n: not whole")
    fi
    got=$(stamp --quiet "$cut" "${outs[@]}")
    echo "TTX-BENCH powercut boot=$boot fs=$fs QUIET $got"
    [[ $got == *" missing=0" && $got != "looked=0 "* ]] || bad+=("ends of empty outputs: $got")
    ((${#bad[@]} == 0)) || { printf 'TTX-BENCH lost: %s\n' "${bad[@]}"; fail "${bad[0]}"; }
fi
start "${options[@]}"
if ((boot > 1)); then
    # Each output has an end by now, and what it holds can be searched for.
    for out in "${outs[@]}"; do
        [[ ! -e $out ]] || gapcheck "$out" >/dev/null || (($? == 1)) || fail "$out is not whole"
    done
    tags=("SLOW$n")
    ((n == quiet)) || tags+=("PAST$n" "REST$n" "TTY$n")
    for tag in "${tags[@]}"; do
        for ((i=0; i<100; i++)); do
            ! ttx search --store "$tag 00000001" 2>/dev/null | grep -q "$tag" || break
            settle 0.2
        done
        ((i < 100)) || { ttx search --store "$tag 00000001"; ttx status; fail "$tag is not found"; }
    done
fi
((boot < boots)) || { stop; echo TTX-CONTROL-OK; exit; }

# The cut is set before anything is written, so that saying when it is puts nothing else on disk.
cut=$(($(now_ms) + 9000 + 370 * boot))
echo "$cut" >"/disk/cut-$boot"
sync "/disk/cut-$boot"
mkfifo /tmp/errors
exec 9<>/tmp/errors
run() {
    ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w "$@" 2>/tmp/errors | cat >/dev/null ) &
}
run stamp "SLOW$boot" 64 10000
if ((boot != quiet)); then
    ( echo "$BASHPID" >"$session/cgroup.procs"; exec setsid script -qc "stamp TTY$boot 60 10000" /dev/null >/dev/null ) &
    run stamp "REST$boot" 4096 -1 $((4 << 20))
    # Past the half that is kept from the start, and past all that is kept whole.
    run stamp "PAST$boot" 4096 50000 $((3 << 20))
    run stamp "LONG$boot" 4096 20000 $((8 << 20))
    for ((i=0; i < (boot == crowded ? 20 : 1); i++)); do run stamp "FAST$boot" 4096 0; done
    (
        echo "$BASHPID" >"$session/cgroup.procs"
        for ((i=0; ; i++)); do
            printf -v line 'EACH%s %08d %013d' "$boot" "$i" "$(now_ms)"
            setsid -w stamp --one "$line" 2>/tmp/errors | cat >/dev/null
            sleep 0.05
        done
    ) &
fi
left=$((cut - 60 - $(now_ms)))
sleep "$((left / 1000)).$(printf %03d $((left % 1000)))"
echo TTX-REBOOT
while (($(now_ms) < cut)); do :; done
echo b >/proc/sysrq-trigger
sleep 5
