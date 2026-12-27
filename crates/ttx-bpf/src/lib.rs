//! Kernel-facing pieces of ttx: BTF offset resolution and the eBPF loader.
//!
//! [`loader`] resolves offsets, variable read widths and PTY codes from
//! the running kernel's BTF, patches the compiled object's globals, attaches
//! the validated hook set, and hands back the ring buffers and counters to
//! drain. [`btf`] provides the standalone owned offset index.
//!
//! The compiled object is not built here; a binary includes it and passes the
//! bytes to [`Capture::attach`], so this library builds and tests without the
//! BPF toolchain.

pub mod btf;
pub mod loader;

// Exercise the object's decisions on the host without loading a kernel program.
#[cfg(test)]
#[path = "../ebpf/src/reads.rs"]
mod reads;

pub use btf::{Btf, BtfError};
pub use loader::{Capture, Level, LoadError, Probe, Untracked};
pub use ttx_bpf_event as event;
