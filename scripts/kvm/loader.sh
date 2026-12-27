# Privileged loader tests. Only the guest has to create and pin maps.
set -euo pipefail
export TTX_TEST_BPF_OBJECT=/bin/ttx-bpf-ebpf
export TTX_TEST_BPF_DISPATCHER=/bin/ttx-dispatch
loader-tests --ignored --test-threads=1 loader:: || fail "privileged loader tests"

# Repeat fresh attachment with a missing optional field. Inspect the latch
# immediately, before the daemon has any opportunity to reapply the policy.
LC_ALL=C sed 's/i_generation/x_generation/g' /sys/kernel/btf/vmlinux >/tmp/layout
mount --bind /tmp/layout /sys/kernel/btf/vmlinux
TTX_TEST_NO_FILE_LAYOUT=1 loader-tests --ignored --test-threads=1 an_unenforceable_policy_stops_capture \
    || fail "initial privacy stop"
echo TTX-CONTROL-OK
