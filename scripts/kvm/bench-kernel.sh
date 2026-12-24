
# Where the kernel's share of a terminal flood goes: the whole guest profiled under 32 MiB of
# 80-byte lines (TTX_KVM_PERF=1 required), kernel symbols only, with the callers of what the
# pty programs call. `TTX_KVM_PERF=1 TTX_KVM_TIMEOUT=400 scripts/kvm/run.sh bench-kernel`.
# bpf_stats stays off: its clock reads would be most of what is seen.
set -e
command -v perf >/dev/null || fail "needs TTX_KVM_PERF=1"
tty_bytes=$((32 << 20))
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
sleep 0.5
echo 1 >/proc/sys/net/core/bpf_jit_kallsyms 2>/dev/null || true
perf record -q -a -g -F 4999 -o /tmp/perf.data 2>/tmp/perf.err &
recorder=$!
sleep 0.3
script -qec "bench lines $tty_bytes 80 2>/tmp/wall" /dev/null >/dev/null
kill -INT "$recorder"
wait "$recorder" || true
printf 'TTX-BENCH load %s\n' "$(cat /tmp/wall)"
# Self time by symbol, kernel side: the programs' own code and the helpers they call.
perf report -i /tmp/perf.data --stdio --no-children --sort sym -g none --percent-limit 0.3 \
    2>/dev/null | grep '%' | sed 's/^/TTX-BENCH self /' || true
# Inside each program: self time of everything whose call chain passes through it.
for prog in on_pty_write on_pty_output on_pty_output_a on_ksys_write_r; do
    perf report -i /tmp/perf.data --stdio --no-children --sort sym -g none -x \
        -p "bpf_prog_[0-9a-f]*_${prog}\$" --percent-limit 0.05 2>/dev/null |
        grep '%' | sed "s/^/TTX-BENCH inside.$prog /" || true
done
stop
echo TTX-CONTROL-OK
