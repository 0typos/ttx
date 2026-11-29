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

# The dashboard's filter rules, which have no page to run in. Needs Node; not part of `check`.
check-dashboard:
    node --test crates/ttx/src/dashboard/filters.test.js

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

# Tests kept out of `check` for their cost, not for privilege: run when what they pin changes.
check-slow:
    cargo test -p ttxd --bin ttxd -- --ignored a_users_file_count

# The privileged paths unit tests cannot reach, in a disposable KVM guest on this host's
# kernel (no root needed): the control plane end to end, kernel ring loss across restarts,
# and mixed pipe and terminal load. Prints PASS/FAIL per scenario; name some to run fewer.
kvm-acceptance *scenarios:
    cargo build --release --locked -p ttx
    cargo build --release --locked -p ttxd
    TTX_KVM_BIN="{{bin}}" scripts/kvm/run.sh {{scenarios}}

# The root run, scripted where no keyboard is needed: a scratch ttxd (its
# own socket and store, with no pinned hooks; a running ttxd is left alone) under
# sudo, then capture, ownership, the indexer's sandbox, and search checked.
# Prints PASS/FAIL lines and exits unsuccessfully if any check fails.
# The daemon keeps its flags (TTXD_EXTRA adds more, e.g. --level pipes), the
# dashboard its port; either is put back if it does not come up.
# Build ttx and ttxd from this commit and install them over the running ones (sudo).
deploy:
    #!/usr/bin/env bash
    set -euo pipefail
    test -z "$(git status --porcelain --untracked-files=no)" || { echo "commit first: a deploy is labelled by its commit" >&2; exit 1; }
    # One package at a time, as each is checked: built together, their features unify.
    cargo build --release --locked -p ttx
    cargo build --release --locked -p ttxd
    sudo env TTXD_EXTRA="${TTXD_EXTRA:-}" DASHBOARD_EXTRA="${DASHBOARD_EXTRA:-}" bash scripts/deploy.sh "{{bin}}" "$(git rev-parse --short=12 HEAD)"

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
    # tmux is listed by choice (no multiplexer is by default), for the listed-terminal case.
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
    SHELL=/bin/sh script -qec "'$bin/ttx' private setsid sh -c 'true SMOKE-PRIVATE-42; touch $run/private.ran; sleep 1'" /dev/null </dev/null >/dev/null 2>&1 || true
    sleep 3
    check "the private command ran" "[ -e '$run/private.ran' ]"
    check "what a private terminal starts is in no run" "! sudo grep -rqa SMOKE-PRIVATE-42 '$run/store'"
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
    # A ttx shell in a pty that script holds: what is typed there is not typed by hand.
    # To a file: a secret is never printed to a terminal, a refusal that comes before the check.
    # A detached shell for the owner's sends below: typed by hand, a line is typed there.
    # Its prompt carries the OSC 133 marks the proxy needs to see a clear line.
    PS1='\[\e]133;A\a\]$ \[\e]133;B\a\]' PS0='\e]133;C\a' \
        "$bin/ttx" shell -d --name smoke-send -- bash --norc --noprofile -i </dev/null >"$run/smoke-send.txt" 2>&1 || true
    { sleep 2; echo "'$bin/ttx' token issue smoke-script >'$run/script-token.txt' 2>&1"; sleep 1
      echo "'$bin/ttx' send smoke-send 'touch $run/script-sent' >'$run/script-send.txt' 2>&1"; sleep 3; echo exit; } |
        SHELL=/bin/sh timeout --kill-after=2s 20s script -qfc "'$bin/ttx' shell --fixed" /dev/null \
        >"$run/script-typed.txt" 2>&1 || true
    check "a token typed into script's terminal is refused, naming script" \
        "grep -qF 'held by script' '$run/script-token.txt'"
    check "a send typed into script's terminal is refused, naming script" \
        "grep -qF 'held by script' '$run/script-send.txt' && [ ! -e '$run/script-sent' ]"
    # The same in a listed terminal (tmux, listed above; its send-keys is the documented residual),
    # directly and through a nested ttx shell: issued.
    if command -v tmux >/dev/null; then
        tm() { tmux -L "ttx-smoke-$$" "$@"; }
        tm new-session -d -x 120 -y 30 "env SHELL=/bin/sh '$bin/ttx' shell --fixed" || true
        typed() { tm send-keys -l "$1" || true; tm send-keys Enter || true; sleep 3; }
        sleep 2
        typed "'$bin/ttx' token issue smoke-tmux >'$run/tmux-token.txt' 2>&1; echo \$? >'$run/tmux-token.rc'"
        typed "'$bin/ttx' send smoke-send 'touch $run/tmux-sent' >'$run/tmux-send.txt' 2>&1"
        typed "'$bin/ttx' shell --fixed"
        typed "'$bin/ttx' token issue smoke-nested >'$run/nested-token.txt' 2>&1; echo \$? >'$run/nested-token.rc'"
        tm kill-server 2>/dev/null || true
        check "a token typed in tmux is issued" "grep -qx 0 '$run/tmux-token.rc'"
        check "a token typed in a nested ttx shell in tmux is issued" "grep -qx 0 '$run/nested-token.rc'"
        check "a send typed in tmux is typed in the owner's session: $(cat "$run/tmux-send.txt" 2>/dev/null)" \
            "[ -e '$run/tmux-sent' ]"
    else
        echo "SKIP tmux is not installed: no listed-terminal case"
    fi
    "$bin/ttx" shell stop smoke-send >/dev/null 2>&1 || true
    echo "waiting 70 s for an index pass"
    sleep 70
    check "root index finds the observed text" "sudo '$bin/ttx' search --db '$run/store/index/index.sqlite' SMOKE-OBSERVED-42 | grep SMOKE"
    check "store search (root, sandboxed child) finds it" "sudo env TTX_SOCKET='$TTX_SOCKET' '$bin/ttx' search --store SMOKE-OBSERVED-42 | grep SMOKE"
    check "no daemon errors" "! grep -qi 'error\|panicked' '$run/ttxd.log'"
    grep -i 'notice' "$run/ttxd.log" | head -5 || true
    exit "$failed"

# The storage rework (POSITIONS P11 to P21) against a scratch ttxd; about four minutes.
storage-smoke:
    cargo build --release -p ttxd -p ttx
    bash scripts/storage-smoke.sh "{{bin}}"

# Rewrite the shipped ttxd.toml.example from the daemon's table of settings.
config-example:
    TTX_WRITE_EXAMPLE=1 cargo test -p ttxd --bin ttxd -- config::tests::the_example_file_is_written_from_the_settings
