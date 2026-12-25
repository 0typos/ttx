#!/usr/bin/env bash
# Cargo's runner for this repository's tests on a machine that also runs ttxd: a test binary
# that opens terminals runs in a disposable KVM guest on this host's kernel, whose terminals
# the host's daemon cannot see. Anything else cargo runs, and every test where what a guest
# needs is missing, runs here as cargo would run it; a guest that fails is a failed test.
# Turned on per machine, in the untracked .cargo/config.toml (docs/operator.md, "Tests on a
# machine that runs ttxd"):
#
#   [target.x86_64-unknown-linux-gnu]
#   runner = "scripts/kvm/test-runner.sh"
#
# The guest sees the host's files as the caller may read them, and writes to memory: what a
# test leaves in the target directory goes with the guest. TTX_TEST_HOST=1 runs tests here.
set -euo pipefail
program=$(readlink -f "$1")
arguments=("${@:2}")

on_host() {
    [[ -z ${1:-} ]] || echo "test-runner: no $1: on this host, where a running ttxd records the tests' terminals" >&2
    exec "$program" "${arguments[@]}"
}
# Only these two packages open terminals, and only a test's binary has cargo's hash in its name.
hash='-[0-9a-f]{16}$'
[[ -z ${TTX_TEST_HOST:-} && ${CARGO_PKG_NAME:-} == @(ttx|ttxd) && $program =~ $hash ]] || on_host

release=$(uname -r)
kernel=${TTX_KVM_KERNEL:-/boot/vmlinuz-$release}
[[ -r $kernel ]] || on_host "$kernel"
[[ -w /dev/kvm ]] || on_host /dev/kvm
for tool in qemu-system-x86_64 cpio insmod modprobe ip; do
    PATH=$PATH:/usr/sbin command -v "$tool" >/dev/null || on_host "$tool"
done
modules=$(PATH=$PATH:/usr/sbin modprobe --show-depends --all 9p 9pnet_virtio overlay |
    awk '$1 == "insmod" && !seen[$2]++ { print $2 }') || on_host "9p or overlay module"

work=$(mktemp -d "${TMPDIR:-/tmp}/ttx-test.XXXXXX")
guest=
trap '[[ -z $guest ]] || kill "$guest" 2>/dev/null || true; rm -rf "$work"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
root=$work/root
mkdir -p "$root"/{bin,lib64,dev,proc,host,rw,modules}
for tool in bash mount insmod mkdir chroot; do
    path=$(PATH=/usr/sbin:/usr/bin command -v "$tool")
    cp -L "$path" "$root/bin/$tool"
    ldd "$path" | awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// { print $1 }' |
        while read -r library; do cp -Ln "$library" "$root/lib64/"; done
done
number=10
for module in $modules; do
    cp "$module" "$root/modules/$((number++))-${module##*/}"
done

# The test, run in the guest as the caller, in the directory cargo gave it.
{
    printf 'cd %q\n' "$PWD"
    while read -r name; do
        case $name in
            CARGO* | RUST* | LD_LIBRARY_PATH | PATH | HOME | USER | LOGNAME | LANG | LC_* | SHELL | TTX_TEST_*)
                printf 'export %s=%q\n' "$name" "${!name}" ;;
        esac
    done < <(compgen -e)
    # On a tmpfs, as the overlay's own files are on no local filesystem; the target directory
    # may be under the host's, so that is not mounted over.
    printf 'export TMPDIR=/run/tmp\nexec'
    printf ' %q' "$program" "${arguments[@]}"
    echo
} >"$root/test"
cat >"$root/init" <<GUEST
#!/bin/bash
export PATH=/bin LD_LIBRARY_PATH=/lib64
mount -t proc proc /proc
mount -t devtmpfs devtmpfs /dev
for module in /modules/*; do insmod "\$module"; done
mount -t 9p -o ro,trans=virtio,version=9p2000.L,msize=512000,cache=loose host /host
mount -t tmpfs tmpfs /rw
mkdir /rw/{upper,work,root}
mount -t overlay -o lowerdir=/host,upperdir=/rw/upper,workdir=/rw/work overlay /rw/root
cd /rw/root
mount -t proc proc proc
mount -t sysfs sysfs sys
mount -t cgroup2 cgroup2 sys/fs/cgroup
mount -t devtmpfs devtmpfs dev
mkdir -p dev/pts dev/shm
mount -t devpts -o mode=0620,ptmxmode=0666 devpts dev/pts
mount -t tmpfs -o mode=1777 tmpfs dev/shm
mount -t tmpfs -o mode=0755 tmpfs run
mkdir -m 1777 run/tmp
: >run/ttx-test
mount --bind /test run/ttx-test
# As on a host: PIDs far past the small ones, loopback up, and a session of the test's own.
echo 4194304 >/proc/sys/kernel/pid_max
echo 100000 >/proc/sys/kernel/ns_last_pid
unset LD_LIBRARY_PATH
chroot . /usr/sbin/ip link set lo up
chroot . /usr/bin/mkfifo run/output
chroot . /usr/bin/cat run/output >/dev/vport*p1 &
output=\$!
chroot . /usr/bin/env -i /usr/bin/setsid --fork --wait /usr/bin/setpriv --reuid $(id -u) --regid $(id -g) --clear-groups /usr/bin/bash /run/ttx-test </dev/null >run/output 2>&1
code=\$?
# A process the test left behind may hold its output open: not waited for longer than this.
for ((i = 0; i < 50; i++)); do
    kill -0 "\$output" 2>/dev/null || break
    chroot . /usr/bin/sleep 0.1
done
echo "TTX-TEST-EXIT=\$code"
echo o >/proc/sysrq-trigger
while :; do :; done
GUEST
chmod 0755 "$root/init" "$root/test"
(cd "$root" && find . -print0 | cpio --quiet --owner=0:0 --null -o -H newc) >"$work/initramfs"
# By way of a FIFO: a stdio device whose input has ended takes nothing from the guest.
mkfifo "$work/output"
cat "$work/output" &
shown=$!
qemu-system-x86_64 -enable-kvm -cpu host -m "${TTX_KVM_MEM:-8192}" -smp "${TTX_KVM_SMP:-16}" \
    -nodefaults -display none -nic none -no-reboot \
    -serial "file:$work/console" -chardev "file,id=output,path=$work/output,append=on" \
    -device virtio-serial-pci -device virtserialport,chardev=output \
    -fsdev local,id=host,path=/,security_model=none,readonly=on,multidevs=remap \
    -device virtio-9p-pci,fsdev=host,mount_tag=host \
    -kernel "$kernel" -initrd "$work/initramfs" -append "console=ttyS0 quiet panic=-1" </dev/null &
guest=$!
wait "$guest" || true
guest=
# Where the guest never opened it, nothing else ends the read.
: 1<>"$work/output"
wait "$shown" || true
code=$(sed -n 's/^TTX-TEST-EXIT=\([0-9]*\).*/\1/p' "$work/console")
if [[ -z $code ]]; then
    echo "test-runner: the guest ended without a result; its console:" >&2
    tail -n 40 "$work/console" >&2
    exit 1
fi
exit "$code"
