default: check

fmt:
    cargo fmt --all

check:
    cargo fmt --all --check
    cargo clippy --all-targets -- -D warnings
    cargo test --all-targets

# Spikes are separate workspaces; the root checks do not see them.
check-spikes:
    #!/usr/bin/env bash
    set -euo pipefail
    for d in spikes/*/; do
        [ -f "$d/Cargo.toml" ] || continue
        echo "== $d"
        (cd "$d" && cargo fmt --all --check && cargo clippy --release --all-targets -- -D warnings)
    done
