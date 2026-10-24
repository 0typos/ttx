//! The recording core of an owned terminal, as a library that does not
//! own its process (DISCOVERY decision 26): the spool that records a
//! terminal without ever blocking it, the submission queue that types for
//! others only when the line is clear, and the control socket through
//! which the daemon asks for keyboard-side attestation. PTY ownership is
//! the layer above: the `ttx shell` process today, an in-process task a
//! multiplexer drives later. Nothing here panics on bad input or exits the
//! process; errors are returned.

pub mod control;
pub mod queue;
pub mod spool;

pub use spool::Spool;
