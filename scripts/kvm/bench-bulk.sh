# One terminal command that writes about 80 MB of `find /`-shaped lines: the indexer's memory
# while it catches up and after the terminal ends, the index's write-ahead log, and how long
# until the last line is searchable.
# `TTX_KVM_TIMEOUT=400 scripts/kvm/run.sh bench-bulk` (after `just kvm-acceptance` built it).
set -euo pipefail
: "${data:?guest store}"
bulk_bytes=80000000
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --indexer /bin/ttx --level pipes
: "${daemon:?guest daemon}"

# The daemon's indexer: its child named ttx.
indexer() {
    local p comm ppid
    for p in /proc/[0-9]*; do
        read -r comm <"$p/comm" 2>/dev/null || continue
        [[ $comm == ttx ]] || continue
        read -r _ _ _ ppid _ <"$p/stat" 2>/dev/null || continue
        if [[ $ppid == "$daemon" ]]; then echo "${p#/proc/}"; return; fi
    done
    fail "no indexer"
}
kib() { sed -n "s/^$2:[[:space:]]*\([0-9]*\) kB/\1/p" "/proc/$1/status"; }
bytes() {
    local total=0 f n
    for f in "$@"; do [[ -f $f ]] || continue; n=$(wc -c <"$f"); total=$((total + n)); done
    echo "$total"
}
ms() { local t=${1/./}; echo $((10#$t / 1000)); }
found() { ttx search --store --kind ptys "$1" 2>/dev/null | grep -qF "$1"; }

script -qec 'echo TTXBULKSTART' /dev/null >/dev/null
for ((attempt=0; attempt<100; attempt++)); do found TTXBULKSTART && break; sleep 0.2; done
found TTXBULKSTART || fail "first terminal never searchable"
idx=$(indexer)
before=$(kib "$idx" VmRSS)

started=$EPOCHREALTIME
script -qec "bulk $bulk_bytes" /dev/null >/dev/null &
writer=$!
peak=0
for ((attempt=0; attempt<1200; attempt++)); do
    rss=$(kib "$idx" VmRSS || echo 0)
    ((rss > peak)) && peak=$rss
    if ! kill -0 "$writer" 2>/dev/null && found TTXBULKEND; then break; fi
    sleep 0.25
done
searchable=$EPOCHREALTIME
[[ -r /proc/$idx/status ]] || fail "indexer $idx exited during the bulk"
wait "$writer"
found TTXBULKEND || fail "bulk end never searchable"

# The terminal has ended: its session leaves the indexer.
sleep 3
after=$(kib "$idx" VmRSS)
hwm=$(kib "$idx" VmHWM)
wal=$(bytes "$data"/index/index.sqlite-wal)
index=$(bytes "$data"/index/index.sqlite)
text=$(bytes "$data"/text/terminals/*/*.seg)
raw=$(bytes "$data"/terminals/*/*.seg)
t=$EPOCHREALTIME
ttx search --store lib >/dev/null || fail "search after the bulk failed"
search_ms=$(( $(ms "$EPOCHREALTIME") - $(ms "$t") ))

echo "TTX-BENCH bulk bytes=$bulk_bytes searchable_ms=$(( $(ms "$searchable") - $(ms "$started") ))" \
    "indexer_kib before=$before peak=$peak hwm=$hwm after=$after" \
    "wal=$wal index=$index text=$text raw=$raw search_ms=$search_ms"
stop
echo TTX-CONTROL-OK
