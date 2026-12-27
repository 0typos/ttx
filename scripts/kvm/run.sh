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
[[ ${#scenarios[@]} -gt 0 ]] || scenarios=(control privacy devpts queue restart modes containers loss outage short whole ends promise powercut exclusions mix muted skips beside kin held spliced rules levels hooks lowering relays slowfile stuck spools fulldelete)
programs=("$bin/ttxd" "$bin/ttx")
if [[ ${scenarios[*]} == loader ]]; then
    programs=("$bin/loader-tests")
elif [[ " ${scenarios[*]} " == *" loader "* ]]; then
    echo "run the isolated loader tests separately with just kvm-loader" >&2
    exit 2
elif [[ ${scenarios[*]} == toolkit ]]; then
    programs=("$bin/examples/pulse")
elif [[ " ${scenarios[*]} " == *" toolkit "* ]]; then
    programs+=("$bin/examples/pulse")
fi
for needed in "${programs[@]}" "$kernel"; do
    [[ -r "$needed" ]] || { echo "missing $needed" >&2; exit 2; }
done
work=$(mktemp -d "${TMPDIR:-/tmp}/ttx-kvm.XXXXXX")
trap 'rm -rf "$work"' EXIT
root=$work/root
mkdir -p "$root"/{bin,lib64,dev,proc,sys,run,tmp,var}
# A tool as the system installs it: a wrapper or stand-in earlier on PATH is no program to copy.
system_tool() { PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin command -v "$1"; }
# A program and the libraries it loads, the loader at the path the program names.
install_program() {
    local root=${2:-$root}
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
    install_program "$(system_tool "$tool")"
done
ln -s bash "$root/bin/sh"
for program in "${programs[@]}"; do install_program "$program"; done
if [[ -n ${TTX_KVM_PREVIOUS:-} && " ${scenarios[*]} " == *" soak "* ]]; then
    [[ -f $TTX_KVM_PREVIOUS && -x $TTX_KVM_PREVIOUS ]] ||
        { echo "expected an executable TTX_KVM_PREVIOUS" >&2; exit 2; }
    cp -- "$TTX_KVM_PREVIOUS" "$work/ttxd-previous"
    install_program "$work/ttxd-previous"
fi
if [[ ${scenarios[*]} == loader ]]; then
    cp "$bin/ttx-bpf-ebpf" "$bin/ttx-dispatch" "$root/bin/"
fi
if [[ " ${scenarios[*]} " == *" toolkit "* ]]; then
    clang -target bpfel -O2 -g -Wall -Werror -c "$repo/crates/rsl-ebpf/examples/pulse.bpf.c" -o "$root/bin/pulse.o"
fi
if [[ " ${scenarios[*]} " =~ " "(restart|modes|upgrade|control|devpts|privacy|containers|rules|spliced|loss|outage|short|whole|ends|promise|powercut|bench-output)" " ]]; then
    install_program "$(system_tool jq)"
fi
if [[ " ${scenarios[*]} " == *" relays "* ]]; then
    install_program "$(system_tool diff)"
fi
if [[ " ${scenarios[*]} " =~ " "(devpts|slowfile)" " ]]; then
    install_program "$(system_tool unshare)"
fi
if [[ " ${scenarios[*]} " =~ " "(restart|modes|upgrade)" " ]]; then
    cp "$repo/scripts/deploy-capture.sh" "$root/bin/"
fi
if [[ " ${scenarios[*]} " == *" upgrade "* ]]; then
    : "${TTX_KVM_VARIANTS:?use just kvm-upgrade to build the guest fixtures}"
    install_program "$TTX_KVM_VARIANTS/ttxd-other"
    install_program "$TTX_KVM_VARIANTS/ttxd-rejected"
    install_program "$TTX_KVM_VARIANTS/link-stats"
fi
if [[ " ${scenarios[*]} " =~ " "(upgrade|bench-ebpf)" " ]]; then
    install_program "$(system_tool cmp)"
fi
# The bench scenario profiles the daemon when perf is there.
[[ -z ${TTX_KVM_PERF:-} ]] || install_program "$(system_tool perf)"
helpers=(mix gapcheck handoffs)
[[ " ${scenarios[*]} " != *" powercut "* ]] || { helpers+=(stamp); install_program "$(system_tool sync)"; }
# The bench scenarios' own (bench, bench-*), which need the kernel's headers.
[[ " ${scenarios[*]} " != *" bench"* ]] || helpers+=(bench bpfstat)
[[ ! " ${scenarios[*]} " =~ " "(short|beside|whole|ends)" " || " ${scenarios[*]} " == *" bench"* ]] || helpers+=(bench)
[[ " ${scenarios[*]} " != *" bench-bulk "* ]] || helpers+=(bulk)
[[ ! " ${scenarios[*]} " =~ " "(whole|ends)" " ]] || install_program "$(system_tool sort)"
[[ ! " ${scenarios[*]} " =~ " "(bench-budget|skips|beside)" " ]] || { helpers+=(budget bpfstat); install_program "$(system_tool sort)"; }
[[ ! " ${scenarios[*]} " =~ " "(kin|held|spliced|slowfile|stuck)" " ]] || { helpers+=(kin bpfstat); install_program "$(system_tool sort)"; }
[[ " ${scenarios[*]} " != *" slowfile "* ]] || helpers+=(lease)
if [[ " ${scenarios[*]} " =~ " "(stuck|spools)" " ]]; then
    helpers+=(stuck)
    # Fedora's kernels have FUSE as a module; one that has it built in needs no file.
    module=$(modinfo -k "$(basename "$kernel" | sed 's/^vmlinuz-//')" -F filename fuse)
    case $module in
        *.xz) xz -dc "$module" >"$root/fuse.ko" ;;
        *.zst) zstd -qdc "$module" >"$root/fuse.ko" ;;
        *.ko) cp "$module" "$root/fuse.ko" ;;
    esac
fi
for helper in "${helpers[@]}"; do
    cc -O1 -o "$root/bin/$helper" "$here/$helper.c"
done
cc -O1 -shared -fPIC -o "$root/lib64/libttx-stall.so" "$here/stall.c"
failed=0
for scenario in "${scenarios[@]}"; do
    [[ -r "$here/$scenario.sh" ]] || { echo "no scenario $scenario" >&2; exit 2; }
    boots=1
    disk=()
    guest=$root
    if [[ $scenario == services ]]; then
        boots=2
        guest=$(mktemp -d "$work/services.XXXXXX")
        cp -a "$root/." "$guest/"
        truncate -s 128M "$work/state"
        disk=(-drive "file=$work/state,format=raw,if=virtio")
        for tool in systemctl ip tar sync jq curl; do install_program "$(system_tool "$tool")" "$guest"; done
        units=$guest/etc/systemd/system
        mkdir -p "$units" "$guest"/{etc/ttx,usr/lib/systemd,usr/local/bin,var/tmp,var/lib}
        for tool in systemd systemd-executor; do
            install_program "/usr/lib/systemd/$tool" "$guest"
            mv "$guest/bin/$tool" "$guest/usr/lib/systemd/"
        done
        mv "$guest"/bin/ttx{,d} "$guest/usr/local/bin/"
        cp /usr/lib/systemd/system/{basic,sysinit,multi-user,local-fs,sockets,paths,timers,slices,swap}.target "$units/"
        cp /usr/lib/systemd/system/sys-kernel-tracing.mount "$units/"
        cp "$repo"/crates/ttxd/systemd/*.service "$units/"
        echo 'NAME=TTX' >"$guest/etc/os-release"
        echo 'root:x:0:0:root:/:/bin/bash' >"$guest/etc/passwd"
        echo 'root:x:0:' >"$guest/etc/group"
        echo 'TTX_DASHBOARD_ORIGIN=https://ttx.example.com' >"$guest/etc/ttx/dashboard-18792.conf"
        systemctl --root="$guest" --no-reload --quiet enable ttxd.service ttx-dashboard@18792.service
        ln -s ../bin "$guest/usr/bin"
        ln -s ../check.service "$units/multi-user.target.wants/check.service"
        cp -L /usr/lib64/libseccomp.so.2 "$guest/lib64/"
        mkdir -p "$units/ttxd.service.d" "$units/ttx-dashboard@.service.d"
        mkdir -m 0700 "$guest/var/lib/ttx"
        printf '[Service]\nStandardOutput=append:/run/services.log\n' >"$units/ttxd.service.d/output.conf"
        cp "$units/ttxd.service.d/output.conf" "$units/ttx-dashboard@.service.d/"
        cc -O1 -Wall -Wextra -Werror -o "$guest/bin/paths" "$here/paths.c"
        printf '[Service]\nExecStartPre=/bin/paths\n' >"$units/ttxd.service.d/paths.conf"
        cp "$here/services.sh" "$guest/init"
    else
        cat "$here/prelude.sh" "$here/$scenario.sh" >"$root/init"
        if [[ $scenario == powercut ]]; then
            # Each boot but the last is cut off: what the guest had not written to the disk is gone.
            boots=$((${TTX_KVM_CUTS:-4} + 1))
            truncate -s 2G "$work/store"
            if [[ ${TTX_KVM_FS:-ext4} == btrfs ]]; then
                mkfs.btrfs -q "$work/store"
            else
                mke2fs -q -t ext4 "$work/store"
            fi
            disk=(-drive "file=$work/store,format=raw,if=virtio,cache=unsafe")
        elif [[ $scenario == bench-budget ]]; then
            truncate -s 16G "$work/store"
            mke2fs -q -t ext4 "$work/store"
            limits=
            # A worn SD card or a busy shared disk, as a stand-in.
            [[ ${TTX_KVM_DISK:-} != slow ]] || limits=,throttling.bps-write=20000000,throttling.iops-write=200
            disk=(-drive "file=$work/store,format=raw,if=virtio,cache=unsafe$limits")
        fi
    fi
    chmod +x "$guest/init"
    (cd "$guest" && find . -print0 | cpio --quiet --owner=0:0 --null -o -H newc | gzip -1) >"$work/initramfs.gz"
    # TTX_KVM_CPUS pins the guest to host CPUs (a bench's numbers are steadier).
    : >"$work/$scenario.log"
    # The promise scenario waits for four one-minute retention passes,
    # each with its own 90-second deadline, across four daemon starts.
    seconds=120
    [[ $scenario != promise ]] || seconds=420
    for ((boot=1; boot<=boots; boot++)); do
        timeout "${TTX_KVM_TIMEOUT:-$seconds}" ${TTX_KVM_CPUS:+taskset -c "$TTX_KVM_CPUS"} qemu-system-x86_64 -enable-kvm -cpu host -m "${TTX_KVM_MEM:-1536}" -smp "${TTX_KVM_SMP:-4}" -nodefaults \
            -serial stdio -display none -nic none -no-reboot -kernel "$kernel" "${disk[@]}" \
            -initrd "$work/initramfs.gz" -append "console=ttyS0 quiet panic=-1 ttx_boot=$boot ttx_boots=$boots ttx_fs=${TTX_KVM_FS:-ext4}${TTX_KVM_REPS:+ ttx_reps=$TTX_KVM_REPS}" \
            </dev/null >>"$work/$scenario.log" 2>&1 || true
        # Each boot but the last has to say that it got as far as this.
        if ((boot < boots && $(grep -ac 'TTX-REBOOT' "$work/$scenario.log") < boot)); then break; fi
    done
    grep -a '^TTX-BENCH' "$work/$scenario.log" || true
    [[ -z ${TTX_KVM_KEEP:-} ]] || cp "$work/$scenario.log" "$TTX_KVM_KEEP/"
    if grep -aq 'TTX-CONTROL-OK' "$work/$scenario.log" && grep -aq 'TTX-GUEST-EXIT=0' "$work/$scenario.log"; then
        limits_hold=1
        if [[ $scenario == bench-budget ]]; then
            if [[ ${TTX_KVM_SMP:-4} == 2 && ${TTX_KVM_MEM:-1536} == 2048 ]]; then
                python3 "$here/bench-budget-summary.py" "$work/$scenario.log" "${TTX_KVM_DISK:-fast}" || limits_hold=0
            else
                echo "limits not checked: they are for TTX_KVM_SMP=2 TTX_KVM_MEM=2048"
            fi
        fi
        if ((limits_hold)); then echo "PASS $scenario"; else echo "FAIL $scenario"; failed=1; fi
    else
        echo "FAIL $scenario"
        grep -a 'TTX-CONTROL-FAIL\|TTX-GUEST-EXIT\|panicked' "$work/$scenario.log" | tail -5 || true
        failed=1
    fi
done
exit "$failed"
