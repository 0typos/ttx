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

/// A recording's label as it is kept: trimmed, at most 64 characters, and
/// nothing a reader cannot see. Empty means no label.
pub fn clean_label(label: &str) -> Result<String, &'static str> {
    let label = label.trim();
    if label.chars().count() > 64 {
        return Err("a label is at most 64 characters");
    }
    // Controls, and the invisible, blank and direction-changing characters
    // that would let one label pass for another or for none.
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{3164}' | '\u{feff}')
    };
    if label.chars().any(hidden) {
        return Err("a label is plain text on one line");
    }
    Ok(label.to_owned())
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
    /// Input the daemon vouches for. After the request header comes one
    /// queue submission (a little-endian length and a `ttx.queue.v1.Submit`
    /// whose `principal` the daemon wrote), answered by one length and
    /// `Reply` once the proxy has typed or refused it by its own rules.
    pub const INJECT: u8 = b'k';
    /// Maximum payload of one live output frame.
    pub const LIVE_BLOCK: usize = 64 * 1024;

    pub fn name(proxy_pid: u32) -> String {
        format!("ttx-proxy-{proxy_pid}")
    }
}

#[cfg(test)]
mod label_tests {
    use super::clean_label;

    #[test]
    fn labels_are_short_plain_text() {
        assert_eq!(clean_label("  deploy prod  ").as_deref(), Ok("deploy prod"));
        assert_eq!(clean_label("").as_deref(), Ok(""));
        assert_eq!(clean_label(&"x".repeat(64)).map(|l| l.len()), Ok(64));
        let long = "x".repeat(65);
        for bad in [
            long.as_str(),
            "a\tb",
            "a\nb",
            "a\u{202e}b",
            "a\u{200b}b",
            "\u{1b}[31m",
            "\u{3164}",
        ] {
            assert!(clean_label(bad).is_err(), "{bad:?}");
        }
    }
}
