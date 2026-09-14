//! Kernel-facing pieces of ttx.
//!
//! For now this is the BTF offset resolver: Rust-built BPF objects carry no
//! CO-RE field relocations, so every kernel-struct field the eBPF programs
//! read is located at load time from the running kernel's BTF and patched
//! into the object's read-only globals. The E2 spike proved this is the
//! portability mechanism for all kernel-struct reads; it lives here as the
//! keeper form. The eBPF loader and programs join this crate next.

pub mod btf;

pub use btf::{Btf, BtfError};
