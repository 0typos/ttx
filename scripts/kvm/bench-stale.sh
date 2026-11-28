
# A window resized while a program writes without pause: the recording must show the new size
# before the program ends, not only once it stops (the kernel's snapshot of a terminal is
# reused for a writer's next pieces, and read whole again every millisecond).
set -e
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
sleep 0.5
script -qec "ls -l /proc/self/fd/0 >/tmp/pts; exec bench lines $((96 << 20)) 80 2>/dev/null" \
    /dev/null >/dev/null &
writer=$!
sleep 0.5
pts=$(sed 's/.*-> //' /tmp/pts)
[[ $pts == /dev/pts/* ]] || fail "no writer's terminal: $(cat /tmp/pts)"
resized_us=${EPOCHREALTIME/./}
bench winsize "$pts" 50 132
kill -0 "$writer" 2>/dev/null || fail "the writer ended before the resize: make it longer"
wait "$writer"
sleep 1
stop
for seg in "$data"/terminals/*/*.seg; do ttx debug dump "$seg"; done >/tmp/dump.txt 2>&1
grep -a 'lflag' /tmp/dump.txt | sed 's/^/TTX-BENCH state /' | head
# The new size, and output after it in the same recording.
grep -aq 'lflag .* 132x50' /tmp/dump.txt || fail "the resize was never recorded"
# Dated within a few milliseconds of the resize: the snapshot is read whole every 1 ms while
# the writer writes (frames carry Unix nanoseconds; the slack is the guest's scheduling).
first_ns=$(grep -a -m1 'lflag .* 132x50' /tmp/dump.txt | sed 's/^\([0-9]*\) .*/\1/')
late_us=$(( first_ns / 1000 - resized_us ))
echo "TTX-BENCH resize recorded after ${late_us} us"
(( late_us < 5000 )) || fail "the resize was recorded ${late_us} us late"
after=$(sed -n '/132x50/,$p' /tmp/dump.txt | grep -ac 'output')
echo "TTX-BENCH output frames after the resize: $after"
(( after > 1 )) || fail "no output recorded after the resize"
echo TTX-CONTROL-OK
