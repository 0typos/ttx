# Only fixed words from this process's synthetic getpid workload.
set -euo pipefail
pulse /bin/pulse.o || fail "independent eBPF observer"
echo TTX-CONTROL-OK
