//! ttxd's control API: the tonic service and messages generated from
//! `proto/api.proto`, plus the socket path both sides agree on.

pub mod v1 {
    tonic::include_proto!("ttx.api.v1");
}

/// Where ttxd listens by default. Root-owned, world-connectable for now;
/// scoping arrives with grants.
pub const DEFAULT_SOCKET_PATH: &str = "/run/ttx/ttxd.sock";

/// The socket path both sides use: `$TTX_SOCKET` if set, else the default.
pub fn socket_path() -> std::path::PathBuf {
    std::env::var_os("TTX_SOCKET")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_SOCKET_PATH))
}
