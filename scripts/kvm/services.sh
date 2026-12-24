#!/bin/bash
# Two cold boots of the shipped units, with a private disk for the guest's state.
set -euo pipefail
[[ $0 == /init ]] || { echo "only for the KVM guest" >&2; exit 2; }
export PATH=/usr/local/bin:/bin
if [[ $$ == 1 ]]; then
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev
    mount -t bpf bpf /sys/fs/bpf
    ip link set lo up
    # What distributions ship: only CAP_SYSLOG then shows the kernel's addresses.
    echo 2 >/proc/sys/kernel/perf_event_paranoid
    if [[ ${ttx_boot:?} == 2 ]]; then tar -xf /dev/vda -C /; fi
    # Exercise the optional soft limit in the guest, leaving host policy alone.
    printf '[Service]\nMemoryHigh=768M\n' >/etc/systemd/system/ttxd.service.d/memory.conf
    cat > /etc/systemd/system/check.service <<UNIT
[Unit]
Description=Verify startup without pulling in either service
After=ttxd.service ttx-dashboard@18792.service
[Service]
Type=oneshot
ExecStart=/bin/bash /init check $ttx_boot
StandardOutput=tty
TTYPath=/dev/console
UNIT
    exec /usr/lib/systemd/systemd --system --unit=multi-user.target --log-target=console
fi
[[ $1 == check && -b /dev/vda ]] || exit 2
trap 'cat /run/services.log || true; echo "TTX-CONTROL-FAIL: guest line $LINENO"; sleep .2; echo b >/proc/sysrq-trigger' ERR
dash=ttx-dashboard@18792.service
log=/var/lib/ttx-dashboard/ttx.example.com/health.json
ready() {
    ttx list >/dev/null 2>&1 && [[ -S /run/ttx-dashboard-18792/code.sock ]] &&
        curl --silent --fail --max-time 1 -H 'Host: ttx.example.com' http://127.0.0.1:18792/ > /tmp/page &&
        grep -qF 'id="search-order"' /tmp/page
}
event() {
    jq -e --arg kind "$1" --arg fragment "$2" \
        '[.[] | select(.kind == $kind and (.message | contains($fragment)))] | length == 1' "$log" >/dev/null 2>&1
}
await_guest() {
    for ((i=0; i<200; i++)); do
        if "$@"; then return 0; fi
        sleep .05
    done
    echo "TTX-CONTROL-FAIL: $*"
    return 1
}
reporting() {
    ttx store status --json | jq -e '.index_progress.completed_ms > 0 and .service.memory_bytes > 0 and .service.memory_high_bytes == 805306368' >/dev/null
}
splices() { ttx status --json | jq -e '.capture.splices' >/dev/null; }
await_guest ready
await_guest reporting
# The unit lets the daemon see what it needs to keep what commands splice.
await_guest splices
if [[ $2 == 1 ]]; then
    await_guest test -f /var/lib/ttx/recorder-alive
    # Kill both services. The dashboard must collect the crash notice even
    # if the recorder is already back when it subscribes.
    systemctl kill --signal=KILL --kill-whom=main ttxd.service "$dash"
    await_guest ready
    await_guest reporting
    await_guest event unclean-start 'at most'
    for service in ttxd.service "$dash"; do
        [[ $(systemctl show -p NRestarts --value "$service") == 1 ]]
    done
    script -qfc 'echo TTXAFTERCRASH' /dev/null </dev/null >/dev/null
    await_guest grep -raqF TTXAFTERCRASH /var/lib/ttx/terminals
    systemctl stop "$dash" ttxd.service
    [[ -s /var/lib/ttx/clean-stop ]]
    tar -cf /dev/vda -C / var/lib
    sync
    echo TTX-REBOOT
else
    await_guest event recorder-restarted 'Stopped at'
    event unclean-start 'at most'
    script -qfc 'echo TTXAFTERBOOT' /dev/null </dev/null >/dev/null
    await_guest grep -raqF TTXAFTERBOOT /var/lib/ttx/terminals
    echo TTX-CONTROL-OK
    echo TTX-GUEST-EXIT=0
fi
sleep .1
echo b >/proc/sysrq-trigger
