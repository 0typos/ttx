#!/usr/bin/env bash
# Boot the built ttxd and ttx in a disposable KVM guest on this host's kernel and run the
# named scenarios (default: all) as its init. Needs qemu-system-x86_64, cpio, cc and /dev/kvm;
# no root. `just kvm-acceptance` builds the binaries first.
set -euo pipefail
here=$(dirname "$(readlink -f "$0")")
repo=$(cd "$here/../.." && pwd)
bin=${TTX_KVM_BIN:-$repo/target/release}
kernel=${TTX_KVM_KERNEL:-/boot/vmlinuz-$(uname -r)}
scenarios=("$@")
[[ ${#scenarios[@]} -gt 0 ]] || scenarios=(control loss mix rules levels)
for needed in "$bin/ttxd" "$bin/ttx" "$kernel"; do
    [[ -r "$needed" ]] || { echo "missing $needed" >&2; exit 2; }
done
work=$(mktemp -d "${TMPDIR:-/tmp}/ttx-kvm.XXXXXX")
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{bin,lib64,dev,proc,sys,run,tmp,var}
# A program and the libraries it loads, the loader at the path the program names.
install_program() {
    cp "$1" "$root/bin/"
    ldd "$1" | while read -r name arrow path _; do
        if [[ "$arrow" == "=>" && -f "$path" ]]; then
            cp -n "$path" "$root/lib64/"
        elif [[ "$name" == /* ]]; then
            mkdir -p "$root$(dirname "$name")"
            cp -n "$name" "$root$name"
        fi
    done
}
for tool in bash cat grep mkdir mount script setsid sleep ls head wc tr sed mkfifo setpriv rm rmdir chmod mv; do
    install_program "$(command -v "$tool")"
done
ln -s bash "$root/bin/sh"
install_program "$bin/ttxd"
install_program "$bin/ttx"
# The bench scenario profiles the daemon when perf is there.
[[ -z ${TTX_KVM_PERF:-} ]] || install_program "$(command -v perf)"
helpers=(mix gapcheck handoffs)
# The bench scenarios' own (bench, bench-*), which need the kernel's headers.
[[ " ${scenarios[*]} " != *" bench"* ]] || helpers+=(bench bpfstat)
for helper in "${helpers[@]}"; do
    cc -O1 -o "$root/bin/$helper" "$here/$helper.c"
done
cc -O1 -shared -fPIC -o "$root/lib64/libttx-stall.so" "$here/stall.c"
failed=0
for scenario in "${scenarios[@]}"; do
    [[ -r "$here/$scenario.sh" ]] || { echo "no scenario $scenario" >&2; exit 2; }
    cat "$here/prelude.sh" "$here/$scenario.sh" >"$root/init"
    chmod +x "$root/init"
    (cd "$root" && find . -print0 | cpio --quiet --null -o -H newc | gzip -1) >"$work/initramfs.gz"
    # TTX_KVM_CPUS pins the guest to host CPUs (a bench's numbers are steadier).
    timeout "${TTX_KVM_TIMEOUT:-120}" ${TTX_KVM_CPUS:+taskset -c "$TTX_KVM_CPUS"} qemu-system-x86_64 -enable-kvm -cpu host -m 1536 -smp 4 -nodefaults \
        -serial stdio -display none -nic none -no-reboot -kernel "$kernel" \
        -initrd "$work/initramfs.gz" -append 'console=ttyS0 quiet panic=-1' \
        </dev/null >"$work/$scenario.log" 2>&1 || true
    grep -a '^TTX-BENCH' "$work/$scenario.log" || true
    [[ -z ${TTX_KVM_KEEP:-} ]] || cp "$work/$scenario.log" "$TTX_KVM_KEEP/"
    if grep -aq 'TTX-CONTROL-OK' "$work/$scenario.log" && grep -aq 'TTX-GUEST-EXIT=0' "$work/$scenario.log"; then
        echo "PASS $scenario"
    else
        echo "FAIL $scenario"
        grep -a 'TTX-CONTROL-FAIL\|TTX-GUEST-EXIT\|panicked' "$work/$scenario.log" | tail -5 || true
        failed=1
    fi
done
exit "$failed"
