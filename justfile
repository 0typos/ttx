default: check

fmt:
    cargo fmt --all

check:
    cargo fmt --all --check
    cargo clippy --all-targets -- -D warnings
    cargo test --all-targets
    just check-ebpf

# The eBPF crate is a detached workspace built for the BPF target by
# ttx-capture's build.rs, so the root checks do not format it. The nightly BPF
# toolchain carries no clippy or rustfmt, so we format with the stable one
# (rustfmt only parses) and rely on the ttx-capture build to surface warnings.
check-ebpf:
    cd crates/ttx-bpf/ebpf && cargo fmt --check

# Spikes are separate workspaces; the root checks do not see them.
check-spikes:
    #!/usr/bin/env bash
    set -euo pipefail
    for d in spikes/*/; do
        [ -f "$d/Cargo.toml" ] || continue
        echo "== $d"
        (cd "$d" && cargo fmt --all --check && cargo clippy --release --all-targets -- -D warnings)
    done

# The root run, scripted where no keyboard is needed: a scratch ttxd (its
# own socket, store, and pin directory; a running ttxd is left alone) under
# sudo, then capture, ownership, the indexer's sandbox, and search checked.
# Prints PASS/FAIL lines and exits unsuccessfully if any check fails.
root-smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release -p ttxd -p ttx
    bin="$PWD/target/release"
    run="$(mktemp -d /tmp/ttx-smoke.XXXXXX)"
    export TTX_SOCKET="$run/ttxd.sock"
    sudo env TTX_SOCKET="$TTX_SOCKET" "$bin/ttxd" --data-dir "$run/store" \
        --pin-dir /sys/fs/bpf/ttx-smoke --raw-cap 64M >"$run/ttxd.log" 2>&1 &
    daemon=$!
    trap 'sudo kill -TERM "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; echo "log: $run/ttxd.log"' EXIT
    for _ in $(seq 100); do [ -S "$TTX_SOCKET" ] && break; sleep 0.2; done
    failed=0
    check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
    check "daemon up" "[ -S '$TTX_SOCKET' ]"
    check "ttx list" "'$bin/ttx' list"
    check "ttx tree shows recording ids" "'$bin/ttx' tree | grep recording"
    "$bin/ttx" exec -- sh -c 'echo SMOKE-OWNED-$((6*7)); sleep 1' || true
    script -qc 'echo SMOKE-OBSERVED-$((6*7)); sleep 1' /dev/null || true
    sleep 3
    check "observed bytes in the store" "sudo grep -rqa SMOKE-OBSERVED-42 '$run/store/terminals'"
    check "owner record names you" "sudo '$bin/ttx' dump '$run'/store/host/*/*.seg | grep 'uids \[$(id -u)\]'"
    pid="$(pgrep -f 'ttx __indexd' | head -1 || true)"
    check "indexer running" "[ -n '$pid' ]"
    check "indexer has no capabilities" "grep -q '^CapEff:\s*0*$' /proc/$pid/status"
    check "indexer's / is read-only" "sudo awk '\$5==\"/\"' /proc/$pid/mountinfo | grep '\bro\b'"
    check "indexer's network is empty" "[ \"\$(sudo readlink /proc/$pid/ns/net)\" != \"\$(readlink /proc/self/ns/net)\" ]"
    check "ttx private refuses without a keyboard" "! '$bin/ttx' private true </dev/null"
    echo "waiting 70 s for an index pass"
    sleep 70
    check "root index finds the observed text" "sudo '$bin/ttx' search --db '$run/store/index/index.sqlite' SMOKE-OBSERVED-42 | grep SMOKE"
    check "store search (root, sandboxed child) finds it" "sudo env TTX_SOCKET='$TTX_SOCKET' '$bin/ttx' search --store SMOKE-OBSERVED-42 | grep SMOKE"
    check "no daemon errors" "! grep -qi 'error\|panicked' '$run/ttxd.log'"
    grep -i 'notice' "$run/ttxd.log" | head -5 || true
    exit "$failed"
