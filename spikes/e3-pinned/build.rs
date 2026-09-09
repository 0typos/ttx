fn main() -> aya_build::Result<()> {
    // Builds the no_std eBPF crate with the nightly toolchain and copies the
    // resulting object into OUT_DIR/e3-pinned-ebpf for include_bytes_aligned!.
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "e3-pinned-ebpf",
            root_dir: "ebpf",
            ..Default::default()
        }],
        aya_build::Toolchain::Custom("nightly-2026-06-17"),
    )
}
