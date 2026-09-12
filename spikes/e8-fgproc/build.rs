fn main() -> aya_build::Result<()> {
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "e8-fgproc-ebpf",
            root_dir: "ebpf",
            ..Default::default()
        }],
        aya_build::Toolchain::Custom("nightly-2026-06-17"),
    )
}
