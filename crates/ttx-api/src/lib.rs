//! ttxd's control API: the tonic service and messages generated from
//! `proto/api.proto`, plus the socket path both sides agree on.

pub mod v1 {
    tonic::include_proto!("ttx.api.v1");
}

impl v1::CommandFilters {
    /// Reject filters that exceed the worker's string or SQLite integer bounds.
    pub fn validate(&self) -> Result<(), &'static str> {
        if [&self.directory, &self.principal]
            .into_iter()
            .flatten()
            .any(|s| s.is_empty() || s.len() > 4096 || s.contains('\0'))
        {
            return Err("directory and principal must contain 1 to 4096 bytes without NUL");
        }
        if [
            self.since_unix_ns,
            self.before_unix_ns,
            self.min_duration_ns,
        ]
        .into_iter()
        .flatten()
        .any(|n| i64::try_from(n).is_err())
        {
            return Err("time and duration bounds exceed the index range");
        }
        if let (Some(since), Some(before)) = (self.since_unix_ns, self.before_unix_ns)
            && since >= before
        {
            return Err("since must be earlier than before");
        }
        Ok(())
    }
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

/// The `ttx` proxy's control socket for the daemon: an abstract unix socket
/// named [`proxy::name`], served to root only, one request per connection:
/// an operation byte and a little-endian u32 argument. Unless specified
/// below, the answer is one byte (1 yes, 0 no).
pub mod proxy {
    /// Is the process `arg` in the owned terminal's foreground, with the
    /// terminal's last submitted line typed at its keyboard?
    pub const ATTEST: u8 = b'a';
    /// Strictly: is the process `arg` a command of the terminal's shell,
    /// typed at its keyboard, leading its own foreground group and started
    /// after the last return typed there? (An agent the human started, and
    /// its children, are not.)
    pub const ATTEST_STRICT: u8 = b's';
    /// Stop recording (answer 1 once stopped). The argument is 0 for
    /// untrack, 1 for pause, or [`PRIVATE_INTERVAL`] for a private subshell.
    pub const PAUSE: u8 = b'p';
    /// Argument to [`PAUSE`] when recording stops for a private subshell.
    pub const PRIVATE_INTERVAL: u32 = 2;
    /// The terminal was tracked again: resume recording.
    pub const RESUME: u8 = b'r';
    /// A recorded terminal's 16-byte id. An unrecorded terminal closes
    /// the connection without returning an id.
    pub const RECORDING_ID: u8 = b'i';
    /// The 16-byte recording id for first spool commit, including at shutdown.
    pub const COMMIT_RECORDING_ID: u8 = b'c';
    /// The 16-byte recording id, followed by an open socket until the terminal ends.
    pub const LEASE_HISTORY: u8 = b'h';
    /// Subscribe to output. After byte 1, each frame is a little-endian
    /// length and its data. A zero length marks orderly completion.
    pub const WATCH_OUTPUT: u8 = b'o';
    /// Maximum payload of one live output frame.
    pub const LIVE_BLOCK: usize = 64 * 1024;

    pub fn name(proxy_pid: u32) -> String {
        format!("ttx-proxy-{proxy_pid}")
    }
}
