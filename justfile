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
