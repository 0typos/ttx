//! ttxd's control API: the tonic service and messages generated from
//! `proto/api.proto`, plus the socket path both sides agree on.

/// RFC 3339 UTC to the nanosecond: `2026-11-25T22:33:11.123456789Z`.
pub fn rfc3339(unix_ns: u64) -> String {
    let secs = unix_ns / 1_000_000_000;
    let nanos = unix_ns % 1_000_000_000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01 (never negative here).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub mod caps;
pub mod procfs;
pub mod script;

pub mod v1 {
    tonic::include_proto!("ttx.api.v1");
}

/// Optional one-byte notices on the supervised indexer's stdout. A search or
/// a manually started indexer never writes them.
pub mod index_notice {
    pub const ENV: &str = "TTX_INDEX_NOTICES";
    pub const BEGIN: u8 = b'B';
    pub const COMPLETE: u8 = b'C';
    pub const FAILED: u8 = b'F';

    /// A pass set aside a recording it could not read (P97).
    pub const DAMAGED: u8 = b'D';

    /// Set for an indexer that is to check its index before anything else (P98).
    pub const CHECK_ENV: &str = "TTX_INDEX_CHECK";

    /// The supervised indexer's exit status when its index is damaged (P98), and a history
    /// worker's (P132). A fixed reason, as its stderr may name private files.
    pub const EXIT_INDEX_DAMAGED: i32 = 87;

    /// A history worker's exit status when the index is still of an earlier release's
    /// format, which the indexer is carrying over (P111).
    pub const EXIT_INDEX_OLDER: i32 = 88;

    /// The exit status in place of a worker's whose sandbox could not be entered (P154).
    pub const EXIT_NOT_SANDBOXED: i32 = 89;

    /// The exit status in place of a worker's whose program could not be run (P154).
    pub const EXIT_NOT_RUN: i32 = 90;
}

/// The private exit protocol between the sandboxed exporter and ttxd.
/// Only these fixed reasons may cross the boundary. Worker stderr may
/// contain private file names or recording contents.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[repr(i32)]
pub enum ExportFailure {
    #[error("The recording segments needed for replay are missing.")]
    Missing = 81,
    #[error(
        "Retention expired part or all of the raw recording. Replay needs every selected segment."
    )]
    Expired = 82,
    #[error("Exact command output boundaries are unavailable.")]
    NoBounds = 83,
    #[error("A recording gap or capture interruption crosses this command.")]
    Interrupted = 84,
    #[error("No retained stdout or stderr was found for this command.")]
    NoStreams = 85,
    #[error("The recorded output could not be read.")]
    Unreadable = 86,
}

impl ExportFailure {
    /// Recognize reserved codes only, never a panic or ordinary program error.
    pub fn from_exit(code: i32) -> Option<Self> {
        use ExportFailure::*;
        [
            Missing,
            Expired,
            NoBounds,
            Interrupted,
            NoStreams,
            Unreadable,
        ]
        .into_iter()
        .find(|reason| *reason as i32 == code)
    }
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
        if self.commands.len() > 64
            || self
                .commands
                .iter()
                .any(|p| p.is_empty() || p.len() > 1024 || p.contains('\0'))
        {
            return Err("at most 64 command patterns, none empty or over 1 KiB");
        }
        if self
            .kinds
            .iter()
            .any(|k| !["pipes", "ptys", "shells"].contains(&k.as_str()))
        {
            return Err("a kind is pipes, ptys or shells");
        }
        if self.older_than_secs == Some(0) || self.smaller_than_bytes == Some(0) {
            return Err("an age or a size of more than none");
        }
        Ok(())
    }

    /// Whether any filter applies to a command's own fields, not only to its recording's.
    pub fn on_commands(&self) -> bool {
        self.exit.is_some()
            || self.directory.is_some()
            || self.principal.is_some()
            || self.since_unix_ns.is_some()
            || self.before_unix_ns.is_some()
            || self.min_duration_ns.is_some()
            || !self.commands.is_empty()
    }

    /// Whether any filter applies to a recording's kind, age or size.
    pub fn on_recordings(&self) -> bool {
        !self.kinds.is_empty()
            || self.older_than_secs.is_some()
            || self.smaller_than_bytes.is_some()
    }
}

/// The kind of the marker frame that holds a session's starting environment.
pub const ENVIRONMENT: &str = "environment";

/// What is kept of a shell's starting environment, from the `NAME=value`
/// entries the kernel keeps for a process (`/proc/<pid>/environ`): a line a
/// variable, sorted by name. A variable whose name says it holds a secret,
/// or whose value carries a password in a URL, is kept by name with its
/// value hidden: an environment is where tokens live, and a recording is
/// read by more people than the shell was. Names are a guess at what is
/// secret, so the rest is still not for publishing.
pub fn environment(raw: &[u8]) -> String {
    // A name given twice means what a program asking for it gets: the first.
    let mut names = std::collections::HashSet::new();
    let mut kept: Vec<String> = raw
        .split(|byte| *byte == 0)
        .filter_map(|entry| {
            let entry = String::from_utf8_lossy(entry);
            let (name, value) = entry.split_once('=')?;
            let plain = !name.is_empty()
                && name.len() <= 128
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !plain || !names.insert(name.to_owned()) {
                return None;
            }
            let secret = secret_name(name) || in_url(value) || random(value);
            let value: String = if secret {
                "(hidden)".into()
            } else {
                // One line a variable, and nothing a reader cannot see.
                let mut kept: String = value.chars().filter(|c| !hidden(*c)).take(2048).collect();
                if value.chars().count() > 2048 {
                    kept.push('…');
                }
                kept
            };
            Some(format!("{name}={value}"))
        })
        .take(512)
        .collect();
    kept.sort();
    kept.join("\n")
}

/// Whether a variable's or an option's name says its value is a secret.
fn secret_name(name: &str) -> bool {
    const SECRET: [&[u8]; 15] = [
        // `TTX_ISSUER`, whose value is an issuer's secret.
        b"ISSUER",
        b"TOKEN",
        b"SECRET",
        b"PASS",
        b"KEY",
        b"CREDENTIAL",
        b"PRIVATE",
        b"COOKIE",
        b"AUTH",
        b"SIGNATURE",
        b"GRANT",
        b"DSN",
        b"JWT",
        b"WEBHOOK",
        b"SESSION_ID",
    ];
    let check = |upper: &[u8]| {
        SECRET
            .iter()
            .any(|word| upper.windows(word.len()).any(|w| w == *word))
            || upper.ends_with(b"_PAT")
            || upper.ends_with(b"_PWD")
    };
    let mut stack = [0u8; 128];
    if name.len() <= stack.len() {
        for (dst, &b) in stack.iter_mut().zip(name.as_bytes()) {
            *dst = if b == b'-' {
                b'_'
            } else {
                b.to_ascii_uppercase()
            };
        }
        check(&stack[..name.len()])
    } else {
        let upper: Vec<u8> = name
            .bytes()
            .map(|b| {
                if b == b'-' {
                    b'_'
                } else {
                    b.to_ascii_uppercase()
                }
            })
            .collect();
        check(&upper)
    }
}

/// `user:password@` after any `://` in the value.
fn in_url(value: &str) -> bool {
    value.split("://").skip(1).any(|rest| {
        let end = rest.find(['/', ' ', ',', ';']).unwrap_or(rest.len());
        rest[..end]
            .split_once('@')
            .is_some_and(|(user, _)| user.contains(':'))
    })
}

/// One long run of letters and digits reads as a key, whatever it is called, unless it is
/// made of words (`x86_64-unknown-linux-gnu`).
fn random(value: &str) -> bool {
    let wordy = value
        .split(['-', '_', '.', '+', '='])
        .filter(|part| part.len() >= 3 && part.bytes().all(|b| b.is_ascii_lowercase()))
        .count()
        >= 2;
    value.len() >= 24
        && !wordy
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=-".contains(&b))
        && value.bytes().any(|b| b.is_ascii_digit())
        && value.bytes().any(|b| b.is_ascii_alphabetic())
}

/// A token by its shape, whatever it is named and however short: the prefixes the common
/// issuers put on theirs, and a signed web token's three dotted parts.
fn token(word: &str) -> bool {
    const PREFIXES: [&str; 11] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "sk-",
        "AKIA",
    ];
    let jwt = word.starts_with("eyJ")
        && word.split('.').count() == 3
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    jwt || PREFIXES.iter().any(|prefix| {
        word.strip_prefix(prefix)
            .is_some_and(|rest| rest.len() >= 12)
    })
}

/// What is kept of the arguments a program was started with, from the kernel's argument area
/// (each argument ended by a NUL). A command line is where a token gets pasted, so what reads
/// as one is kept as `(hidden)`:
///
/// - the value of an assignment or option whose name says secret, anywhere in a word
///   (`--token=…`, `API_KEY=…`, `user=bob&password=…`), and the word after such an option
///   (`--password …`);
/// - a header's value after `-H` or `--header` where its name says secret (`Authorization: …`);
/// - what stands before the `@` in a URL (a password, or a token used as the user), a
///   token by its issuer's prefix or a signed web token's shape, the value of a JSON member
///   whose name says secret, and any long random word.
///
/// Kept as typed, and so to be kept off a command line: `-u user:password`, a secret under a
/// plain name, and anything handed to the program on its standard input.
///
/// A script handed to `sh -c` is one argument: its words are looked at one by one and its
/// spacing is kept. Where the area was `cut`, the last word may be half of a secret and is
/// hidden. All of it is a guess: a secret under a plain name in plain words is kept as typed.
pub fn arguments(raw: &[u8], cut: bool) -> Vec<String> {
    use std::borrow::Cow;
    const HIDDEN: &str = "(hidden)";
    let quote = |c: char| c == '"' || c == '\'';
    let ends_with_author = |name: &str| {
        let trimmed = name.trim_end_matches(['s', 'S']);
        trimmed.len() >= 6
            && trimmed.as_bytes()[trimmed.len() - 6..].eq_ignore_ascii_case(b"AUTHOR")
    };
    // A name that says secret, less the ordinary options that only contain such a word.
    let secret = |name: &str, value: &str| {
        !value.is_empty()
            && !value.bytes().all(|b| b.is_ascii_digit())
            && secret_name(name)
            && !ends_with_author(name)
    };
    // The name a value is given under, read back from where the value starts.
    fn named(before: &str) -> &str {
        before
            .trim_end_matches(['\\', '"', '\''])
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || "_-.".contains(c)))
            .next()
            .unwrap_or("")
            .trim_start_matches('-')
    }
    // Whatever stands before the `@` of a URL's host is a credential or may be one: it goes,
    // from every URL in the word, and where each points is kept. A host ends at its first
    // `/` and at nothing else, so a password holding `?` or `#` goes whole.
    fn userinfo(word: &str) -> Cow<'_, str> {
        let Some(first) = word.find("://") else {
            return Cow::Borrowed(word);
        };
        let mut clean = String::with_capacity(word.len());
        let mut rest = word;
        let mut next = Some(first);
        while let Some(at) = next {
            let (head, tail) = rest.split_at(at + 3);
            clean.push_str(head);
            let end = tail.find('/').unwrap_or(tail.len());
            rest = match tail[..end].rfind('@') {
                Some(sign) => {
                    clean.push_str(HIDDEN);
                    &tail[sign..]
                }
                None => tail,
            };
            next = rest.find("://");
        }
        clean.push_str(rest);
        Cow::Owned(clean)
    }
    // One word standing alone: an assignment to a secret name is cut at its `=`, and a JSON
    // member's at its colon (`"password":"…"`, quoted either way, escaped or not).
    let push_alone = |word: &str, kept: &mut String| {
        let word = userinfo(word);
        let word = word.as_ref();
        for (at, sign) in word.match_indices(['=', ':']) {
            let json = sign == ":" && word[..at].ends_with(['"', '\'']);
            if (sign == "=" || json) && secret(named(&word[..at]), &word[at + 1..]) {
                kept.push_str(&word[..at]);
                kept.push_str(sign);
                kept.push_str(HIDDEN);
                return;
            }
        }
        let bare = word.trim_matches(|c| quote(c) || ",;".contains(c));
        if random(bare) || bare.split(['=', ':', ',']).any(token) {
            kept.push_str(HIDDEN);
            return;
        }
        kept.push_str(word);
    };
    let mut out: Vec<String> = Vec::new();
    // Carried from one word to the next, and from an argument that was one word to the next
    // argument: the next is a secret option's value, or a header.
    let (mut value_next, mut header_next) = (false, false);
    for argument in raw.split(|byte| *byte == 0).take(256) {
        let clean_ascii = argument.len() <= 4096
            && argument.iter().all(|&b| {
                (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\x0c' | b'\r')
            });
        let argument_owned: String;
        let argument: &str = if clean_ascii {
            // SAFETY: every byte is < 0x7f (valid ASCII / UTF-8).
            std::str::from_utf8(argument).expect("ascii is valid utf-8")
        } else {
            argument_owned = String::from_utf8_lossy(argument)
                .chars()
                .filter(|c| !hidden(*c) || c.is_whitespace())
                .take(4096)
                .collect();
            &argument_owned
        };
        let mut kept = String::with_capacity(argument.len());
        // Within a header whose name says secret: nothing more of it is kept, up to the
        // word that closes its quotes, or the argument's end.
        let mut in_header = false;
        let mut words = 0;
        for piece in argument.split_inclusive(char::is_whitespace) {
            let text = piece.trim_end_matches(char::is_whitespace);
            let space = &piece[text.len()..];
            if text.is_empty() {
                kept.push_str(space);
                continue;
            }
            words += 1;
            let (value, header) = (
                std::mem::take(&mut value_next),
                std::mem::take(&mut header_next),
            );
            if in_header {
                if text.ends_with(quote) {
                    in_header = false;
                    kept.push_str(&text[text.len() - 1..]);
                    kept.push_str(space);
                }
                continue;
            }
            // `--header=Name: value` is `--header` and then the header.
            let (text, header) = match text
                .strip_prefix("--header=")
                .or_else(|| text.strip_prefix("-H="))
            {
                Some(rest) => {
                    kept.push_str(&text[..text.len() - rest.len()]);
                    (rest, true)
                }
                None => (text, header),
            };
            let name = text.trim_start_matches(quote);
            if header
                && let Some((name, rest)) = name.split_once(':')
                && secret(name, "x")
                && !rest.starts_with("//")
            {
                kept.push_str(&text[..text.len() - rest.len()]);
                kept.push_str(if rest.is_empty() { " " } else { "" });
                kept.push_str(HIDDEN);
                in_header = !text.ends_with(quote) || rest.is_empty();
                if !in_header {
                    kept.push_str(&text[text.len() - 1..]);
                }
                kept.push_str(if in_header { "" } else { space });
                continue;
            }
            if value && !text.starts_with('-') {
                kept.push_str(HIDDEN);
            } else {
                push_alone(text, &mut kept);
                // An option whose name says secret, or a JSON member's name with its value
                // after a space.
                value_next = (text.starts_with('-') && !text.contains('=') && secret(text, "x"))
                    || text
                        .strip_suffix(':')
                        .is_some_and(|name| name.ends_with(quote) && secret(named(name), "x"));
                header_next = text == "-H" || text == "--header";
            }
            kept.push_str(space);
        }
        // Only an argument that was the option itself hands its state to the next one.
        if words != 1 {
            (value_next, header_next) = (false, false);
        }
        let trimmed = kept.trim_end_matches(' ').len();
        kept.truncate(trimmed);
        out.push(kept);
    }
    // The area ends in a NUL: no argument follows the last.
    if out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    // What `ttx private` is asked to run is private from its first word: the launcher's own
    // line, started on an ordinary terminal, is not to carry it.
    if let [program, verb, rest @ ..] = out.as_mut_slice()
        && (program == "ttx" || program.ends_with("/ttx"))
        && matches!(verb.as_str(), "private" | "__private")
        && !rest.is_empty()
    {
        out.truncate(2);
        out.push(HIDDEN.into());
        return out;
    }
    if cut && let Some(last) = out.last_mut() {
        let prefix = last.trim_end_matches(|c: char| !c.is_whitespace());
        last.truncate(prefix.len());
        last.push_str(HIDDEN);
    }
    out
}

/// Controls, and the invisible, blank and direction-changing characters
/// that would let one piece of text pass for another or for none.
pub fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{3164}' | '\u{feff}')
}

/// A recording's label as it is kept: trimmed, at most 64 characters, and
/// nothing a reader cannot see. Empty means no label.
pub fn clean_label(label: &str) -> Result<String, &'static str> {
    let label = label.trim();
    if label.chars().count() > 64 {
        return Err("a label is at most 64 characters");
    }
    if label.chars().any(hidden) {
        return Err("a label is plain text on one line");
    }
    Ok(label.to_owned())
}

/// A session group's name (`ttx shell --group`): 1 to 32 of a-z 0-9 . _ -,
/// so a list of them joins on commas and reads the same to everyone.
pub fn group_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_".contains(&b))
}

/// The most groups one session is started in.
pub const MAX_GROUPS: usize = 8;

/// Where ttxd listens by default. Root-owned, world-connectable for now;
/// scoping arrives with grants.
pub const DEFAULT_SOCKET_PATH: &str = "/run/ttx/ttxd.sock";

/// The metadata a refusal carries where it would not have been one through sudo: the
/// user's `ttx` then asks again that way (POSITIONS P71).
pub const PERSON: &str = "ttx-person";

/// Initial response metadata set to `1` when WatchHealth will close after the backlog.
pub const HEALTH_SNAPSHOT: &str = "ttx-health-snapshot";

/// The relay target by which a user's `ttx` asks, through sudo, as that user: the daemon
/// reads it in the relay's command line.
pub const AS_USER: &str = "ttxd-as-user";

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
    /// [`ATTEST_STRICT`], answered with the keyboard the attested command
    /// was typed at instead of a yes: the process whose terminal its
    /// return came from (the proxy itself when it reads its own stdin, or
    /// a detachable session's attached writer), for the daemon to check
    /// who holds that terminal's outer side (decision 57). A little-endian
    /// u32 pid and u64 start (clock ticks since boot, as `/proc/<pid>/stat`
    /// has it). A proxy that does not attest `arg` strictly, or that
    /// predates this request, closes the connection without that answer.
    pub const KEYBOARD: u8 = b'w';
    /// Where the proxy's input comes from now, asked of a `ttx` proxy that
    /// holds the terminal another proxy reads (decision 57): when the
    /// process `arg` leads the owned terminal's foreground group and the
    /// last submitted line came from the keyboard, the process the most
    /// recent keyboard input came from, as [`KEYBOARD`] answers it.
    /// Otherwise, or from a proxy that predates it, no answer.
    pub const INPUT_FROM: u8 = b'f';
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
    /// What the session says of itself, for service keys: its 16-byte
    /// recording id, one byte (1 for a `ttx shell --agent`), a little-endian
    /// u16 length, and the groups it was started in (`ttx shell --group`),
    /// comma-separated. An unrecorded or ended terminal closes the
    /// connection without an answer.
    pub const SESSION_INFO: u8 = b'g';
    /// The groups a session is started in, from `ttx shell --group` to its
    /// proxy (and through `ttx __session` to a detachable one's); the
    /// shell's own environment never carries it on.
    pub const GROUPS_ENV: &str = "TTX_GROUPS";
    /// `ttx shell stop`: hang the command up as closing its terminal would,
    /// from the proxy's owner or a root that could kill it anyway. The
    /// argument holds [`HANG_UP_FORCE`] and [`HANG_UP_NOW`]. Answered by one
    /// length and queue `Reply` once the recording is closed (`typed`, with
    /// the exit code) or the command outlived the wait (`refused`).
    pub const HANG_UP: u8 = b'q';

    /// The text of a script file given to an `ssh` on this terminal (POSITIONS P120), for the
    /// recording only the proxy writes. The argument is the length, at most [`MAX_SCRIPT`], of
    /// the frame that follows, whose body is a `Script`. Answered 1 when it is taken, 0 while
    /// recording is paused.
    pub const KEEP_SCRIPT: u8 = b't';

    /// The longest frame [`KEEP_SCRIPT`] takes: 64 KiB of script, longer where secrets shorter
    /// than `(hidden)` are hidden in it.
    pub const MAX_SCRIPT: usize = 256 * 1024;
    /// Kill the command's group if it is still running after the wait.
    pub const HANG_UP_FORCE: u32 = 1;
    /// With [`HANG_UP_FORCE`]: kill it at once, without the wait.
    pub const HANG_UP_NOW: u32 = 2;
    /// Maximum payload of one live output frame.
    pub const LIVE_BLOCK: usize = 64 * 1024;

    pub fn name(proxy_pid: u32) -> String {
        format!("ttx-proxy-{proxy_pid}")
    }
}

#[cfg(test)]
mod count_tests {
    use super::v1::{
        ListStoreCommandsReply, RecordingCountsReply, RecordingFacts, StoreRecordings,
    };
    use prost::Message;

    #[test]
    fn count_workers_and_daemons_can_upgrade_in_either_order() {
        for all_applied in [false, true] {
            let mut legacy = ListStoreCommandsReply {
                all_applied,
                ..Default::default()
            };
            for recordings in [
                None,
                Some(StoreRecordings::default()),
                Some(StoreRecordings {
                    facts: [None, Some(0), Some(1), Some(100_000), Some(u64::MAX)]
                        .into_iter()
                        .enumerate()
                        .map(|(i, commands)| {
                            (
                                i.to_string(),
                                RecordingFacts {
                                    commands,
                                    ..Default::default()
                                },
                            )
                        })
                        .collect(),
                    ..Default::default()
                }),
            ] {
                legacy.recordings = recordings;
                let counts = RecordingCountsReply::decode(&*legacy.encode_to_vec()).unwrap();
                assert_eq!(counts.all_applied, all_applied);
                assert_eq!(
                    ListStoreCommandsReply::decode(&*counts.encode_to_vec()).unwrap(),
                    legacy
                );
            }
        }
    }

    #[test]
    fn a_count_probe_skips_unrelated_recording_metadata() {
        let legacy = ListStoreCommandsReply {
            recordings: Some(StoreRecordings {
                facts: [(
                    "run".to_owned(),
                    RecordingFacts {
                        commands: Some(42),
                        shell: "shell".to_owned(),
                        bytes: 1000,
                        ..Default::default()
                    },
                )]
                .into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let counts = RecordingCountsReply::decode(&*legacy.encode_to_vec()).unwrap();
        let projected = ListStoreCommandsReply::decode(&*counts.encode_to_vec()).unwrap();
        assert_eq!(
            projected.recordings.unwrap().facts["run"],
            RecordingFacts {
                commands: Some(42),
                ..Default::default()
            }
        );
    }
}

#[cfg(test)]
mod label_tests {
    use super::clean_label;

    #[test]
    fn arguments_keep_the_command_and_hide_what_reads_as_a_secret() {
        let kept = |args: &[&str]| {
            let mut raw = args.join("\0").into_bytes();
            raw.push(0);
            super::arguments(&raw, false)
        };
        let same = |args: &[&str]| assert_eq!(kept(args), args, "kept as typed");
        same(&[
            "cargo",
            "test",
            "-p",
            "ttxd",
            "--target",
            "x86_64-unknown-linux-gnu",
        ]);
        same(&["git", "commit", "-m", "fix auth: token handling"]);
        same(&["git", "log", "--author=bob"]);
        same(&["sort", "--key=2", "-H", "plain: text"]);
        assert_eq!(
            kept(&[
                "tool",
                "--token=abc",
                "--password",
                "hunter2",
                "API_KEY=x",
                "TTX_ISSUER=ttxk_dead",
                "--level=3"
            ]),
            [
                "tool",
                "--token=(hidden)",
                "--password",
                "(hidden)",
                "API_KEY=(hidden)",
                "TTX_ISSUER=(hidden)",
                "--level=3"
            ]
        );
        // A secret name anywhere in a word hides from there to the word's end.
        assert_eq!(
            kept(&[
                "curl",
                "-d",
                "user=bob&password=hunter2",
                "--env=API_TOKEN=abc",
                "https://h/x?a=1&token=abc"
            ]),
            [
                "curl",
                "-d",
                "user=bob&password=(hidden)",
                "--env=API_TOKEN=(hidden)",
                "https://h/x?a=1&token=(hidden)"
            ]
        );
        // A header's whole value, however it is spaced or encoded.
        for header in [
            "Authorization: Bearer abc.def",
            "Authorization: Basic dXNlcjpwYXNz",
        ] {
            assert_eq!(
                kept(&["curl", "-H", header, "next"]),
                ["curl", "-H", "Authorization: (hidden)", "next"]
            );
        }
        assert_eq!(
            kept(&["curl", "-H", "Authorization:Bearer a.b.c"]),
            ["curl", "-H", "Authorization:(hidden)"]
        );
        assert_eq!(
            kept(&["curl", "https://me:pw@host/x", "https://tok@host/y?a=1"]),
            [
                "curl",
                "https://(hidden)@host/x",
                "https://(hidden)@host/y?a=1"
            ]
        );
        // A token by its shape, built here in parts so this file holds none.
        let issued = ["gh", "p_", "0123456789abcdefABCDEF"].concat();
        let signed = ["ey", "J0eXAi.", "eyJzdWIi.", "c2lnbmF0dXJl"].concat();
        assert_eq!(
            kept(&["x", &issued, &signed, "eyJ.not.a-token!", "sk-short"]),
            ["x", "(hidden)", "(hidden)", "eyJ.not.a-token!", "sk-short"]
        );
        assert_eq!(
            kept(&[
                "curl",
                "--header=Authorization: Bearer abc",
                "-d",
                r#"{"user":"bob","password":"hunter2"}"#
            ]),
            [
                "curl",
                "--header=Authorization: (hidden)",
                "-d",
                r#"{"user":"bob","password":(hidden)"#
            ]
        );
        assert_eq!(
            kept(&[
                "x",
                r#"{"password": "hunter2"}"#,
                r#"{\"api_key\":\"v\"}"#,
                "{'token':'v'}"
            ]),
            [
                "x",
                r#"{"password": (hidden)"#,
                r#"{\"api_key\":(hidden)"#,
                "{'token':(hidden)"
            ]
        );
        // Whatever else a word holds, what stood before a host's `@` is not in what is kept.
        for word in [
            "https://me:SEKRET@host/x",
            "--proxy=http://proxy:8080,https://me:SEKRET@host/x",
            "http://a/redirect?u=https://me:SEKRET@host/x",
            "postgres://app:SEK#RET@db/prod",
            "postgres://app:SEK?RET@db/prod",
            r#"{"url":"https://u:SEKRET@h/x","token":"abc"}"#,
            "https://me:SEKRET@host/x?token=abc",
            "'https://SEKRET@host'",
        ] {
            let kept = kept(&["x", word]).join(" ");
            assert!(
                !kept.contains("SEK") && !kept.contains("RET"),
                "{word}: {kept}"
            );
            assert!(kept.contains("(hidden)@"), "{word}: {kept}");
        }
        let issued = ["Bearer:gh", "p_", "0123456789abcdefABCDEF"].concat();
        assert_eq!(kept(&["x", &issued]), ["x", "(hidden)"]);
        // A script is one argument: its words are looked at, its spacing kept.
        assert_eq!(
            kept(&[
                "bash",
                "-c",
                "export TOKEN=abc;\n  curl -H 'Cookie: a=b; c=d'  https://h/ && git push https://u:p@h/r  main"
            ]),
            [
                "bash",
                "-c",
                "export TOKEN=(hidden)\n  curl -H 'Cookie: (hidden)'  https://h/ && git push https://(hidden)@h/r  main"
            ]
        );
        assert_eq!(
            kept(&["x", "ghx1A2b3C4d5E6f7G8h9I0jK1l2M3n"]),
            ["x", "(hidden)"]
        );
        // An option that only looks like it takes a secret hides one word, not the rest.
        assert_eq!(
            kept(&["x", "--key-file", "k.pem", "next"]),
            ["x", "--key-file", "(hidden)", "next"]
        );
        // Cut short, the last word may be half of anything.
        assert_eq!(
            super::arguments(b"git\0push https://u:pa", true),
            ["git", "push (hidden)"]
        );
        assert_eq!(
            kept(&["/usr/local/bin/ttx", "private", "sh", "-c", "pass show x"]),
            ["/usr/local/bin/ttx", "private", "(hidden)"]
        );
        same(&["ttx", "private"]);
        assert!(super::arguments(b"", false).is_empty());
        assert!(super::arguments(&[0xff, 0, b'=', 0, b':', b' ', 0], true).len() == 3);
    }

    #[test]
    fn a_cut_argument_ends_after_a_whole_whitespace_character() {
        for separator in [' ', '\t', '\u{a0}', '\u{2002}', '\u{3000}'] {
            let raw = format!("sh\0abc{separator}def");
            assert_eq!(
                super::arguments(raw.as_bytes(), true),
                ["sh".to_owned(), format!("abc{separator}(hidden)")]
            );
        }
    }

    #[test]
    fn an_environment_is_kept_by_name_with_what_looks_secret_hidden() {
        let kept = |raw: &[u8]| super::environment(raw);
        // Shown as they are, sorted, the first of a repeated name, and never over a line.
        assert_eq!(
            kept(b"PATH=/usr/bin:/bin\0EDITOR=nvim\0PATH=/second\0MULTI=one\ntwo\0not a variable\0=nameless\0BAD NAME=x\0"),
            "EDITOR=nvim\nMULTI=onetwo\nPATH=/usr/bin:/bin"
        );
        // Hidden by what the name says.
        for name in [
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "PGPASSWORD",
            "SMTP_PASS",
            "MYSQL_PWD",
            "GH_PAT",
            "SSH_KEY",
            "TTX_TOKEN",
            "TTX_GRANT",
            "SENTRY_DSN",
            "SLACK_WEBHOOK_URL",
            "DOCKER_AUTH_CONFIG",
            "MY_JWT",
        ] {
            assert_eq!(
                kept(format!("{name}=x").as_bytes()),
                format!("{name}=(hidden)")
            );
        }
        // Hidden by what the value is: a password in a URL, anywhere in it, and one long random run.
        for value in [
            "postgres://app:hunter2@db/app",
            "https://pypi.org/simple https://u:p@mirror.example/simple",
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4",
        ] {
            assert_eq!(kept(format!("THING={value}").as_bytes()), "THING=(hidden)");
        }
        // Not everything with an at sign or a long value is a secret.
        for value in [
            "https://example.net/a@b",
            "/home/me/.local/share/a-long-path-with-1-digit",
            "git@example.net:me/repo.git",
        ] {
            assert_eq!(
                kept(format!("THING={value}").as_bytes()),
                format!("THING={value}")
            );
        }
        assert_eq!(kept(b""), "");
        let long = format!("LONG={}", "x ".repeat(3000));
        assert_eq!(kept(long.as_bytes()).chars().count(), 5 + 2048 + 1);
    }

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
