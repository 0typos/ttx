
# How soon the daemon knows of a process just started on a terminal: `ttx list --tree` asked
# until it shows it, 20 times, each after a quiet second (no wakeup due) and the first of a
# burst. Prints each wait in microseconds; a process event may wait up to PROCESS_EVERY (10 ms) for a
# pass, plus the time a listing takes, which the quiet case shows.
set -e
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
script -qec 'sleep 60' /dev/null >/dev/null &
sleep 1
# Microseconds, from bash's own clock.
now() { echo "${EPOCHREALTIME/./}"; }
for ((i=0; i<20; i++)); do
    sleep 1
    # Named by their file (the kernel's name for a process). Two in a row: the second's exec
    # is within 10 ms of the first, so it wakes no one.
    for name in "lateA$i" "lateB$i"; do
        cat /bin/sleep >"/tmp/$name"
        chmod +x "/tmp/$name"
    done
    script -qec "/tmp/lateA$i 3" /dev/null >/dev/null &
    script -qec "/tmp/lateB$i 3" /dev/null >/dev/null &
    begin=$(now)
    until ttx list --tree 2>/dev/null | grep -q "lateB$i"; do
        if (( $(now) - begin >= 5000000 )); then
            ttx list --tree | head -20 || true
            fail "latency run=$i never seen"
        fi
    done
    echo "TTX-BENCH latency run=$i us=$(( $(now) - begin ))"
done
stop
echo TTX-CONTROL-OK
