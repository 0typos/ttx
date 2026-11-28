
# The descriptor each terminal write is recorded under, for a comparison between builds:
# stdout and stderr writers, a line and its line end in one call, a writev, a dup.
set -e
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
sleep 0.5
script -qec 'echo TTX-FD-OUT; ls /TTX-FD-ERR; exec 5>&2; ls /TTX-FD-FIVE 2>&5; printf "TTX-FD-A\tB\nTTX-FD-C\n"; sleep 0.3' /dev/null >/dev/null
sleep 1
stop
for seg in "$data"/terminals/*/*.seg; do ttx debug dump "$seg"; done 2>&1 |
    grep -a 'output' | grep -a -A1 'TTX-FD' | sed 's/^[0-9]* //; s/^/TTX-BENCH dump /'
echo TTX-CONTROL-OK
