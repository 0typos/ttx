//! The compiled eBPF object for ttx observed capture, built from
//! `crates/ttx-bpf/ebpf` by this crate's build script (which needs the
//! nightly BPF toolchain) and embedded here so every binary that loads it
//! shares one build. `ttx-bpf` itself stays free of the toolchain.

/// The eBPF ELF, aligned for `ttx_bpf::Capture::attach`.
pub fn object() -> &'static [u8] {
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/ttx-bpf-ebpf"))
}

/// Stable entry points for opt-in upgrades of pinned programs.
pub fn dispatcher() -> &'static [u8] {
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/ttx-dispatch"))
}

#[cfg(test)]
mod tests;
