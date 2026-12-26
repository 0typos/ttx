#!/bin/bash
# Shared start of every guest scenario: this file, then one scenario, is the guest's /init.
# A scenario ends by printing TTX-CONTROL-OK; any `fail` ends the guest unsuccessfully.
set -uo pipefail
# It mounts over /proc and ends with a reboot: only ever as a guest's first process.
[[ $$ == 1 ]] || { echo "this is a KVM guest's init: run scripts/kvm/run.sh instead" >&2; exit 2; }
export PATH=/bin TERM=dumb LD_LIBRARY_PATH=/lib64
finish() {
    local exit_code=$?
    trap - EXIT
    printf 'TTX-GUEST-EXIT=%s\n' "$exit_code"
    sleep 0.2
    echo b >/proc/sysrq-trigger
}
trap finish EXIT
fail() { echo "TTX-CONTROL-FAIL: $*"; exit 1; }
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /run/ttx /var/lib /tmp/home
chmod 1777 /tmp; chmod 777 /tmp/home
mount -t devpts devpts /dev/pts
mount -t tracefs tracefs /sys/kernel/tracing
mount -t bpf bpf /sys/fs/bpf
mount -t cgroup2 cgroup2 /sys/fs/cgroup
session=/sys/fs/cgroup/user.slice/user-1000.slice/session-1.scope
mkdir -p "$session"
export TTX_SOCKET=/run/ttx/guest.sock HOME=/tmp
data=/var/lib/ttx
daemon=
start() {
    : >/tmp/daemon.err
    "${guest_ttxd:-ttxd}" "$@" 2>/tmp/daemon.err &
    daemon=$!
    for ((attempt=0; attempt<200; attempt++)); do
        kill -0 "$daemon" 2>/dev/null || { cat /tmp/daemon.err; fail "daemon died at start: $*"; }
        if ttx list >/dev/null 2>&1; then return; fi
        sleep "${ready_interval:-0.05}"
    done
    cat /tmp/daemon.err; fail "daemon did not answer"
}
stop() { kill "-${1:-TERM}" "$daemon"; wait "$daemon"; stopped=$?; }
said() { grep -qF -- "$1" /tmp/daemon.err || { cat /tmp/daemon.err; fail "daemon did not say: $1"; }; }
unsaid() { ! grep -qF -- "$1" /tmp/daemon.err || { cat /tmp/daemon.err; fail "daemon said: $1"; }; }
kept() { grep -raqF -- "$1" $data/terminals || fail "not recorded: $1"; }
dark() { ! grep -raqF -- "$1" $data/terminals || fail "recorded: $1"; }
host() { for seg in "$data"/host/*/*.seg; do ttx debug dump "$seg"; done >/tmp/host.txt 2>&1; }
count() { host; local n; n=$(grep -cF -- "$1" /tmp/host.txt); [[ "$n" == "$2" ]] || { grep -F marker /tmp/host.txt; fail "host log has $n of '$1', wanted $2"; }; }
# Run a ttx command and require its exit status and a phrase of its output.
ask() {
    local want=$1 phrase=$2; shift 2
    local out rc
    out=$("$@" 2>&1); rc=$?
    [[ "$rc" == "$want" ]] || fail "$* exited $rc: $out"
    [[ "$out" == *"$phrase"* ]] || fail "$* said: $out"
}
# Type a line at terminal A's keyboard and let the daemon flush it.
a() { echo "$1" >&7; sleep "${2:-0.3}"; }
b() { echo "$1" >&8; sleep "${2:-0.3}"; }
settle() { sleep "${1:-0.3}"; }

