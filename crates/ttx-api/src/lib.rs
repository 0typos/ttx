//! ttxd's control API: the tonic service and messages generated from
//! `proto/api.proto`, plus the socket path both sides agree on.

pub mod v1 {
    tonic::include_proto!("ttx.api.v1");
}

/// Where ttxd listens. Root-owned, world-connectable for now; the daemon
/// logs the peer uid and scoping arrives with grants.
pub const SOCKET_PATH: &str = "/run/ttx/ttxd.sock";
