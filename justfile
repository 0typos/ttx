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
# own socket and store, with no pinned hooks; a running ttxd is left alone) under
# sudo, then capture, ownership, the indexer's sandbox, and search checked.
# Prints PASS/FAIL lines and exits unsuccessfully if any check fails.
root-smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release -p ttxd -p ttx
    bin="$PWD/target/release"
    run="$(mktemp -d /tmp/ttx-smoke.XXXXXX)"
    # The capability-free, uid-0 indexer must be able to traverse this parent.
    sudo chgrp root "$run"
    chmod 0710 "$run"
    export TTX_SOCKET="$run/ttxd.sock"
    export TTX_SPOOL="$run/spool"
    sudo sh -c 'echo "$$" > "$1"; shift; exec "$@"' sh "$run/ttxd.pid" \
        env TTX_SOCKET="$TTX_SOCKET" "$bin/ttxd" --data-dir "$run/store" \
        --no-pin --raw-cap 64M >"$run/ttxd.log" 2>&1 &
    daemon=$!
    trap 'sudo kill -TERM "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; echo "log: $run/ttxd.log"' EXIT
    for _ in $(seq 100); do [ -S "$TTX_SOCKET" ] && break; sleep 0.2; done
    failed=0
    check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
    check "daemon up" "[ -S '$TTX_SOCKET' ]"
    check "ttx list" "'$bin/ttx' list"
    check "owned command runs" "'$bin/ttx' exec -- sh -c 'echo SMOKE-OWNED-42; sleep 1'"
    SHELL=/bin/sh script -qec 'echo SMOKE-OBSERVED-42; sleep 4' /dev/null </dev/null >"$run/observed.txt" &
    observed=$!
    sleep 1
    check "ttx tree shows recording ids" "'$bin/ttx' tree | grep recording"
    wait "$observed"
    sleep 3
    check "observed bytes in the store" "sudo grep -rqa SMOKE-OBSERVED-42 '$run/store/terminals'"
    check "owner record names you" "sudo sh -c '\"\$1\" dump \"\$2\"/host/*/*.seg' sh '$bin/ttx' '$run/store' | grep 'uids \[$(id -u)\]'"
    owned_dir="$(find "$TTX_SPOOL" -mindepth 1 -maxdepth 1 -type d -print -quit || true)"
    observed_seg="$(sudo grep -raFl --include='*.seg' SMOKE-OBSERVED-42 "$run/store/terminals" || true)"
    check "owned playback" "'$bin/ttx' export '$owned_dir' > '$run/owned.cast' && asciinema cat '$run/owned.cast' | grep SMOKE-OWNED-42"
    check "observed playback" "sudo test -f '$observed_seg' && sudo '$bin/ttx' export '${observed_seg%/*}' > '$run/observed.cast' && asciinema cat '$run/observed.cast' | grep SMOKE-OBSERVED-42"
    check "agg renders both recordings" "agg '$run/owned.cast' '$run/owned.gif' && agg '$run/observed.cast' '$run/observed.gif'"
    pid="$(pgrep -x -P "$(cat "$run/ttxd.pid")" ttx || true)"
    check "indexer running" "[ -n '$pid' ]"
    check "indexer has no capabilities" "grep -q '^CapEff:\s*0*$' /proc/$pid/status"
    check "indexer's / is read-only" "sudo awk '\$5==\"/\" {print \$6}' /proc/$pid/mountinfo | grep -E '(^|,)ro(,|$)'"
    check "indexer has a separate network namespace" "net=\$(sudo readlink /proc/$pid/ns/net) && [ -n \"\$net\" ] && [ \"\$net\" != \"\$(readlink /proc/self/ns/net)\" ]"
    check "ttx private refuses without a controlling tty" "! setsid --wait '$bin/ttx' private true </dev/null"
    echo "waiting 70 s for an index pass"
    sleep 70
    check "root index finds the observed text" "sudo '$bin/ttx' search --db '$run/store/index/index.sqlite' SMOKE-OBSERVED-42 | grep SMOKE"
    check "store search (root, sandboxed child) finds it" "sudo env TTX_SOCKET='$TTX_SOCKET' '$bin/ttx' search --store SMOKE-OBSERVED-42 | grep SMOKE"
    check "no daemon errors" "! grep -qi 'error\|panicked' '$run/ttxd.log'"
    grep -i 'notice' "$run/ttxd.log" | head -5 || true
    exit "$failed"
