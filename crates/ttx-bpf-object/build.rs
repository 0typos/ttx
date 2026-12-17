//! Builds the shared eBPF object with the nightly toolchain and copies it into
//! `OUT_DIR/ttx-bpf-ebpf` for `include_bytes_aligned!`.
//!
//! The program lives beside the loader library at `../ttx-bpf/ebpf` as its own
//! detached workspace, so its `panic = "abort"` / build-std profile never
//! reaches the main workspace. aya-build resolves the crate by `--package`
//! from the current directory, so we change into that workspace first; the
//! object still lands in this package's `OUT_DIR` (an absolute path).

use std::path::Path;

fn main() -> aya_build::Result<()> {
    let ebpf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ttx-bpf/ebpf");
    println!("cargo:rerun-if-changed=../ttx-bpf/ebpf/.cargo/config.toml");
    println!("cargo:rerun-if-changed=../ttx-bpf/ebpf/Cargo.lock");
    println!("cargo:rerun-if-changed=../ttx-bpf/ebpf/src");
    println!("cargo:rerun-if-changed=../ttx-bpf/ebpf/Cargo.toml");
    println!("cargo:rerun-if-changed=../ttx-bpf/ebpf/ttx-bpf-event");
    println!("cargo:rerun-if-changed=../ttx-bpf-event/Cargo.toml");
    println!("cargo:rerun-if-changed=../ttx-bpf-event/src");
    std::env::set_current_dir(&ebpf).expect("change into the eBPF crate directory");

    aya_build::build_ebpf(
        [aya_build::Package {
            name: "ttx-bpf-ebpf",
            root_dir: ".",
            ..Default::default()
        }],
        aya_build::Toolchain::Custom("nightly-2026-06-17"),
    )
}
