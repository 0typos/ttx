//! Kernel-facing pieces of ttx: BTF offset resolution and the eBPF loader.
//!
//! [`btf`] resolves kernel struct field offsets from the running kernel's
//! BTF, the runtime substitute for the CO-RE relocations Rust BPF objects do
//! not carry. [`loader`] loads the compiled eBPF object, patches those
//! offsets into its globals, attaches the validated hook set, and hands back
//! the ring buffers and counters to drain.
//!
//! The compiled object is not built here; a binary includes it and passes the
//! bytes to [`Capture::load`], so this library builds and tests without the
//! BPF toolchain.

pub mod btf;
pub mod loader;

pub use btf::{Btf, BtfError};
pub use loader::{Capture, LoadError, Probe, Untracked, record_arguments};
pub use ttx_bpf_event as event;
