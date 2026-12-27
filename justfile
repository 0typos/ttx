default: check

# Where cargo puts release binaries: not always ./target (a target-dir in cargo's config moves it).
bin := `cargo metadata --format-version 1 --no-deps | jq -r .target_directory` / "release"

# libghostty-vt for rendered text: the revision in crates/ttx-render/ghostty.rev, fetched from
# GitHub and built once into the user's cache, where every checkout and worktree finds it.
# Needs zig 0.16; zig fetches Ghostty's own dependencies.
ghostty:
    #!/usr/bin/env bash
    set -euo pipefail
    rev=$(cat crates/ttx-render/ghostty.rev)
    dir="${XDG_CACHE_HOME:-$HOME/.cache}/ttx/ghostty-$rev"
    test ! -e "$dir/zig-out/lib/libghostty-vt.a" || { echo "$dir: already built"; exit 0; }
    git init -q "$dir"
    git -C "$dir" fetch -q --depth 1 https://github.com/ghostty-org/ghostty "$rev"
    git -C "$dir" checkout -q FETCH_HEAD
    cd "$dir" && zig build -Demit-lib-vt=true -Doptimize=ReleaseFast

fmt:
    cargo fmt --all

check:
    cargo fmt --all --check
    cargo clippy --all-targets -- -D warnings
    cargo test --all-targets
    just check-ebpf

# The tests that enter the workers' sandbox, in a user namespace of their own.
check-sandbox:
    #!/usr/bin/env bash
    set -euo pipefail
    export TTX_TEST_HOST=1
    unshare --user --map-root-user --mount \
        cargo test -p ttxd --bin ttxd -- --ignored sandboxed_

# Dashboard filter rules and history handlers, without a running server.
check-dashboard:
    node --test crates/ttx/src/dashboard/*.test.js
    node --check crates/ttx/src/dashboard/dashboard.js

# The eBPF crate is a detached workspace built for the BPF target by
# ttx-bpf-object's build.rs, so the root checks do not format it. The nightly BPF
# toolchain carries no clippy or rustfmt, so we format with the stable one
# (rustfmt only parses) and rely on the ttx-bpf-object build to surface warnings.
check-ebpf:
    cd crates/ttx-bpf/ebpf && cargo fmt --check

# Build through aya in independent trees. A shared Cargo cache can hide path leaks.
check-ebpf-repro:
    #!/usr/bin/env bash
    set -euo pipefail
    work=$(mktemp -d "${TMPDIR:-/tmp}/ttx-ebpf.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    for tree in a longer-checkout; do
        root="$work/$tree"
        mkdir -p "$root"
        cp -a --parents Cargo.toml Cargo.lock rust-toolchain.toml \
            crates/ttx-bpf{,-object,-event}/{Cargo.toml,src} crates/ttx-bpf-object/build.rs \
            crates/ttx-bpf/ebpf/{.cargo,Cargo.lock,Cargo.toml,src,ttx-bpf-event} "$root/"
        (
            cd "$root"
            unset CARGO_BUILD_BUILD_DIR
            export CARGO_TARGET_DIR="$root/target" CARGO_NET_OFFLINE=true
            # Cargo prunes the host lockfile to this subset of workspace members.
            out=$(cargo check -p ttx-bpf-object --message-format=json |
                jq -er 'select(.reason == "build-script-executed" and (.package_id | contains("ttx-bpf-object"))) | .out_dir')
            cp "$out/ttx-bpf-ebpf" "$work/$tree.elf"
            cp "$out/ttx-dispatch" "$work/$tree.dispatch"
        )
    done
    cmp "$work/a.elf" "$work/longer-checkout.elf"
    cmp "$work/a.dispatch" "$work/longer-checkout.dispatch"

# Spikes are separate workspaces; the root checks do not see them.
check-spikes:
    #!/usr/bin/env bash
    set -euo pipefail
    for d in spikes/*/; do
        [ -f "$d/Cargo.toml" ] || continue
        echo "== $d"
        (cd "$d" && cargo fmt --all --check && cargo clippy --release --all-targets -- -D warnings)
    done

# Tests kept out of `check` for their cost, not for privilege: run when what they pin changes.
check-slow:
    TTX_TEST_HOST=1 cargo test -p ttxd --bin ttxd -- --ignored a_users_file_count
    TTX_TEST_HOST=1 cargo test --release -p ttxd --bin ttxd -- --ignored --nocapture quiet_retention_cost
    cargo test --release -p ttx-index -- --ignored --nocapture six_months concurrent_history_streams

# Offline only. Pass the absolute directory of one owner's copied hourly packs.
preview-six-hour $TTX_PACK_DIR:
    cargo test --release --locked -p ttx-log --lib -- --ignored --nocapture --exact packs::rewrite::window::six_hour_preview

# The privileged paths unit tests cannot reach, in a disposable KVM guest on this host's
# kernel (no root needed): the control plane end to end, kernel ring loss across restarts,
# and mixed pipe and terminal load. Prints PASS/FAIL per scenario; name some to run fewer.
# Opt in to sustained capture, search and restart with TTX_KVM_TIMEOUT=180 just kvm-acceptance soak.
kvm-acceptance *scenarios:
    cargo build --release --locked -p ttx
    cargo build --release --locked -p ttxd
    TTX_KVM_BIN="{{bin}}" scripts/kvm/run.sh {{scenarios}}

# Independent synthetic observer. No installed daemon or host BPF privileges.
kvm-toolkit:
    cargo build --release --locked -p ttx-bpf --example pulse
    TTX_KVM_BIN="{{bin}}" scripts/kvm/run.sh toolkit

# Build the privileged loader tests here and run them only in a fresh guest.
kvm-loader:
    #!/usr/bin/env bash
    set -euo pipefail
    work=$(mktemp -d "${TMPDIR:-/tmp}/ttx-loader.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    tests=$(cargo test --locked -p ttx-bpf --lib --no-run --message-format=json |
        jq -er 'select(.reason == "compiler-artifact" and .target.name == "ttx_bpf" and .profile.test) | .executable')
    out=$(cargo build --locked -p ttx-bpf-object --message-format=json |
        jq -er 'select(.reason == "build-script-executed" and (.package_id | contains("ttx-bpf-object"))) | .out_dir')
    cp "$tests" "$work/loader-tests"
    cp "$out/ttx-bpf-ebpf" "$out/ttx-dispatch" "$work/"
    TTX_KVM_BIN="$work" scripts/kvm/run.sh loader

# Switch between this build and a previous release or a guest-only variant.
# Also test a program the verifier rejects partway through staging.
kvm-upgrade:
    #!/usr/bin/env bash
    set -euo pipefail
    work=$(mktemp -d "${TMPDIR:-/tmp}/ttx-variants.XXXXXXXX")
    trap 'rm -rf "$work"' EXIT
    cargo build --release --locked -p ttx-bpf --example link-stats
    cp "{{bin}}/examples/link-stats" "$work/"
    if [[ -n ${TTX_KVM_PREVIOUS:-} ]]; then
        [[ -f $TTX_KVM_PREVIOUS && -x $TTX_KVM_PREVIOUS ]] ||
            { echo "expected an executable TTX_KVM_PREVIOUS" >&2; exit 2; }
        cp -- "$TTX_KVM_PREVIOUS" "$work/ttxd-other"
    fi
    cp -a crates proto Cargo.lock Cargo.toml rust-toolchain.toml "$work/"
    (
        cd "$work"
        unset CARGO_BUILD_BUILD_DIR
        export CARGO_TARGET_DIR="$work/target"
        src=crates/ttx-bpf/ebpf/src/main.rs
        sed -i 's/const PROCESS_WAKE_NS: u64 = 10_000_000;/const PROCESS_WAKE_NS: u64 = 8_000_000;/' "$src"
        if [[ ! -e ttxd-other ]]; then
            cargo build --release --locked -p ttxd
            cp target/release/ttxd ttxd-other
        fi
        sed -i '/^pub fn on_ksys_write_ret(/,+1 s/ctx.arg(3)/ctx.arg(17)/' "$src"
        cargo build --release --locked -p ttxd
        cp target/release/ttxd ttxd-rejected
    )
    TTX_KVM_VARIANTS="$work" just kvm-acceptance upgrade

# Build and install (sudo). Use --check for a preview, --allow-interruption to accept partial
# recordings, or --migrate-index to let the new indexer carry the index one schema forward.
deploy $mode="":
    #!/usr/bin/env bash
    set -euo pipefail
    case "$mode" in
        --check) ;;
        ""|--allow-interruption|--migrate-index)
            test -z "$(git status --porcelain --untracked-files=no)" || { echo "commit first: a deploy is labelled by its commit" >&2; exit 1; } ;;
        *) echo "usage: just deploy [--check|--allow-interruption|--migrate-index]" >&2; exit 2 ;;
    esac
    # One package at a time, as each is checked: built together, their features unify.
    cargo build --release --locked -p ttx
    cargo build --release --locked -p ttxd
    sudo env TTXD_EXTRA="${TTXD_EXTRA:-}" DASHBOARD_EXTRA="${DASHBOARD_EXTRA:-}" bash scripts/deploy.sh "{{bin}}" "$(git rev-parse --short=12 HEAD)" "$mode"

# Check capture, ownership, indexer sandbox and search with a separate unpinned recorder.
root-smoke:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release -p ttxd -p ttx
    bin="{{bin}}"
    run="$(mktemp -d /tmp/ttx-smoke.XXXXXX)"
    # The capability-free, uid-0 indexer must be able to traverse this parent.
    sudo chgrp root "$run"
    chmod 0710 "$run"
    export TTX_SOCKET="$run/ttxd.sock"
    unset TTX_SPOOL TTX_TOKEN
    # An older file's `[attestation]` still loads, and is not used.
    sudo install -d -m 0755 -o root -g root "$run/etc"
    printf '[attestation]\nterminals = ["tmux"]\n' | sudo tee "$run/etc/ttxd.toml" >/dev/null
    sudo sh -c 'echo "$$" > "$1"; shift; exec "$@"' sh "$run/ttxd.pid" \
        env TTX_SOCKET="$TTX_SOCKET" "$bin/ttxd" --config "$run/etc/ttxd.toml" --data-dir "$run/store" \
        --no-pin --level pipes --raw-cap 64M >"$run/ttxd.log" 2>&1 &
    daemon=$!
    trap 'sudo kill -TERM "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; echo "log: $run/ttxd.log"' EXIT
    for _ in $(seq 100); do [ -S "$TTX_SOCKET" ] && break; sleep 0.2; done
    failed=0
    check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }
    check "daemon up" "[ -S '$TTX_SOCKET' ]"
    check "ttx list" "'$bin/ttx' list"
    check "managed owned command runs" \
        "timeout --kill-after=2s 15s '$bin/ttx' shell -- sh -c 'echo SMOKE-OWNED-42' </dev/null >'$run/owned.txt'"
    check "owned output reaches the terminal" "grep -qF SMOKE-OWNED-42 '$run/owned.txt'"
    SHELL=/bin/sh script -qec 'echo SMOKE-OBSERVED-42; sleep 4' /dev/null </dev/null >"$run/observed.txt" &
    observed=$!
    sleep 1
    check "ttx list --tree shows recording ids" "'$bin/ttx' list --tree | grep recording"
    wait "$observed"
    sleep 3
    check "observed bytes in the store" "sudo grep -rqa SMOKE-OBSERVED-42 '$run/store/terminals'"
    setsid sh -c 'true SMOKE-RUN-42; sleep 1' </dev/null >/dev/null 2>&1
    sleep 3
    check "a command without a terminal is in your runs" "sudo grep -rqa SMOKE-RUN-42 '$run/store/runs/$(id -u)'"
    # Keep input open. EOF makes script write to the PTY while the daemon
    # is checking its writers. The session leader makes setsid fork, so also
    # wait for the detached child before letting the PTY close.
    mkfifo "$run/private.in"
    exec 9<>"$run/private.in"
    private_rc=0
    SHELL=/bin/sh script -qec \
        "'$bin/ttx' private setsid --wait sh -c 'true SMOKE-PRIVATE-42; touch $run/private.ran; sleep 1'" \
        /dev/null <&9 >/dev/null 2>&1 || private_rc=$?
    exec 9>&-
    sleep 3
    check "the private command ran" "[ $private_rc -eq 0 ] && [ -e '$run/private.ran' ]"
    private_absent() {
        # Require grep's no-match status. A read error or a sudo failure
        # provides no evidence that the private marker was absent.
        sudo bash -c 'set -euo pipefail; rc=0; grep -rqa SMOKE-PRIVATE-42 "$1" || rc=$?; (( rc == 1 ))' bash "$run/store"
    }
    check "what a private terminal starts is in no run" private_absent
    setsid sh -c 'echo SMOKE-PIPED-42; true SMOKE-PIPE-CMD' </dev/null 2>/dev/null | cat >/dev/null
    sleep 5
    check "what a command wrote to a pipe is kept" "sudo grep -rqa --include='*.out' SMOKE-PIPED-42 '$run/store/runs/$(id -u)'"
    { echo SMOKE-SPLICED-42; seq 1 3000; } >"$run/spliced.src"
    setsid cat "$run/spliced.src" </dev/null 2>/dev/null | cat >/dev/null
    sleep 5
    check "what a command spliced into a pipe is kept" "sudo grep -rqa --include='*.out' SMOKE-SPLICED-42 '$run/store/runs/$(id -u)'"
    check "owner record names you" "sudo sh -c '\"\$1\" debug dump \"\$2\"/host/*/*.seg' sh '$bin/ttx' '$run/store' | grep 'uids \[$(id -u)\]'"
    uid="$(id -u)"
    owned_id="$(sudo find "$run/store/owned/$uid" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' -quit || true)"
    observed_seg="$(sudo grep -raFl --include='*.seg' SMOKE-OBSERVED-42 "$run/store/terminals" || true)"
    observed_dir="${observed_seg%/*}"
    playback() {
        local kind="$1" key="$2"
        sudo env TTX_SOCKET="$TTX_SOCKET" "$bin/ttx" store export --store "$key" >"$run/$kind.cast" &&
            asciinema play -s 100 "$run/$kind.cast" >"$run/$kind.replayed" &&
            cmp "$run/$kind.txt" "$run/$kind.replayed"
    }
    check "managed owned store playback" "[ -n '$owned_id' ] && playback owned 'owned/$uid/$owned_id'"
    check "observed store playback" "[ -n '$observed_dir' ] && playback observed '${observed_dir##*/}'"
    check "agg renders both recordings" "agg '$run/owned.cast' '$run/owned.gif' && agg '$run/observed.cast' '$run/observed.gif'"
    pid="$(pgrep -x -P "$(cat "$run/ttxd.pid")" ttx || true)"
    check "indexer running" "[ -n '$pid' ]"
    check "indexer has no capabilities" "grep -q '^CapEff:\s*0*$' /proc/$pid/status"
    check "indexer's / is read-only" "sudo awk '\$5==\"/\" {print \$6}' /proc/$pid/mountinfo | grep -E '(^|,)ro(,|$)'"
    check "indexer has a separate network namespace" "net=\$(sudo readlink /proc/$pid/ns/net) && [ -n \"\$net\" ] && [ \"\$net\" != \"\$(readlink /proc/self/ns/net)\" ]"
    check "ttx private refuses without a controlling tty" "! setsid --wait '$bin/ttx' private true </dev/null"
    # A person is shown by sudo's prompt, never by where a command was typed (POSITIONS P71):
    # in a ttx shell, with no sudo to ask, a token and an owner's send are refused, saying so.
    # To a file: a secret is never printed to a terminal, a refusal that comes before the check.
    # A detached shell to send to. Its prompt carries the OSC 133 marks the proxy needs to
    # see a clear line.
    PS1='\[\e]133;A\a\]$ \[\e]133;B\a\]' PS0='\e]133;C\a' \
        "$bin/ttx" shell -d --name smoke-send -- bash --norc --noprofile -i </dev/null >"$run/smoke-send.txt" 2>&1 || true
    { sleep 2; echo "TTX_NO_SUDO=1 '$bin/ttx' token issue --session smoke-send smoke-typed >'$run/typed-token.txt' 2>&1"; sleep 1
      echo "TTX_NO_SUDO=1 '$bin/ttx' send smoke-send 'touch $run/typed-sent' >'$run/typed-send.txt' 2>&1"; sleep 3; echo exit; } |
        SHELL=/bin/sh timeout --kill-after=2s 20s script -qfc "'$bin/ttx' shell --fixed" /dev/null \
        >"$run/typed.txt" 2>&1 || true
    check "a token typed at a ttx shell is refused, naming sudo's prompt" \
        "grep -qF \"tokens are issued on sudo's prompt\" '$run/typed-token.txt'"
    check "a send typed at a ttx shell is refused, naming sudo's prompt" \
        "grep -qF \"tokens are issued on sudo's prompt\" '$run/typed-send.txt' && [ ! -e '$run/typed-sent' ]"
    # Root issues for the session, and its holder's line is typed there.
    # Not covered: a user's own ttx through sudo (ttx __root-relay ttxd-as-user), which is
    # off under TTX_SOCKET.
    # By its proxy: root's ttx does not read your list of sessions.
    send_proxy="$("$bin/ttx" shell list --json | jq -r '.items[] | select(.name == "smoke-send") | .proxy_pid' || true)"
    check "root issues a token for the session" \
        "sudo env TTX_SOCKET='$TTX_SOCKET' '$bin/ttx' token issue --proxy '$send_proxy' --bits x smoke-root >'$run/root-token.txt'"
    check "a line sent with that token is typed in the session: $(TTX_TOKEN="$(cat "$run/root-token.txt" 2>/dev/null)" "$bin/ttx" send smoke-send "touch $run/token-sent" 2>&1 || true)" \
        "sleep 3; [ -e '$run/token-sent' ]"
    "$bin/ttx" shell stop smoke-send >/dev/null 2>&1 || true

    # A watched index can be ready already. Allow a full sweep on hosts
    # without watches. A failed search must never count as an empty page.
    observed_hit() {
        jq -e --arg id "${observed_dir##*/}" 'any(.items[]; .metadata.store == $id and (.match.text | contains("SMOKE-OBSERVED-42")))'
    }
    observed_indexed() {
        local deadline=$((SECONDS + 70)) db="$run/store/index/index.sqlite" reply
        while (( SECONDS < deadline )); do
            if sudo test -f "$db"; then
                reply=$(sudo "$bin/ttx" search --db "$db" SMOKE-OBSERVED-42) || return 1
                if observed_hit <<<"$reply"; then return 0; elif (( $? != 1 )); then return 1; fi
            fi
            sleep 2
        done
        return 1
    }
    no_daemon_errors() {
        local rc=0
        grep -qi 'error\|panicked' "$run/ttxd.log" || rc=$?
        (( rc == 1 ))
    }
    check "root index finds the observed text" observed_indexed
    check "store search (root, sandboxed child) finds it" "sudo env TTX_SOCKET='$TTX_SOCKET' '$bin/ttx' search --store SMOKE-OBSERVED-42 | observed_hit"
    check "no daemon errors" no_daemon_errors
    # A rebuild of the index (P100): refused without its words; with them the recorder
    # starts again in the same process, the index is a new file, and it finds the text again.
    index_file() { sudo stat -c '%i %W' "$run/store/index/index.sqlite"; }
    index_was="$(index_file || true)"
    rebuild() { sudo env TTX_SOCKET="$TTX_SOCKET" "$bin/ttx" store rebuild-index 2>"$run/rebuild.txt"; }
    check "a rebuild without its words is refused, and the recorder is not asked" \
        "! rebuild <<<'yes' && [ \"\$(index_file)\" = '$index_was' ] && ! grep -qF 'a rebuild of the search index was asked' '$run/ttxd.log'"
    check "a rebuild is asked" "rebuild <<<'rebuild the index'"
    rebuilt() {
        local deadline=$((SECONDS + 30)) now
        while (( SECONDS < deadline )); do
            now="$(index_file 2>/dev/null || true)"
            if [ -n "$now" ] && [ "$now" != "$index_was" ]; then return 0; fi
            sleep 1
        done
        return 1
    }
    check "the recorder started again with a new index" \
        "rebuilt && sudo kill -0 \"\$(cat '$run/ttxd.pid')\" && grep -qF 'the search index was removed as asked' '$run/ttxd.log' && ! sudo test -e '$run/store/rebuild-index'"
    check "the rebuilt index finds the observed text" observed_indexed
    check "store search finds it after the rebuild" "sudo env TTX_SOCKET='$TTX_SOCKET' '$bin/ttx' search --store SMOKE-OBSERVED-42 | observed_hit"
    check "no daemon errors after the rebuild" no_daemon_errors
    grep -i 'notice' "$run/ttxd.log" | head -5 || true
    exit "$failed"

# The storage rework (POSITIONS P11 to P21) against a scratch ttxd; about four minutes.
storage-smoke:
    cargo build --release -p ttxd -p ttx
    bash scripts/storage-smoke.sh "{{bin}}"

# Rewrite the shipped ttxd.toml.example from the daemon's table of settings.
config-example:
    TTX_TEST_HOST=1 TTX_WRITE_EXAMPLE=1 cargo test -p ttxd --bin ttxd -- config::tests::the_example_file_is_written_from_the_settings

# Run the real page against intercepted fixture responses with local Chrome and playwright-core.
check-dashboard-browser:
    node --test scripts/dashboard.test.cjs
