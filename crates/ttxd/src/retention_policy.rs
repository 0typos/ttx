//! The administrator's saved override of the startup retention targets.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use ttx_api::v1::{SetRetentionRequest, StorageStatus};
use ttx_log::{piped, tombstone};

const FILE: &str = "retention-policy";

/// Bytes available to unprivileged writers and total bytes on the store volume.
pub(crate) fn filesystem_bytes(data: &Path) -> Option<(u64, u64)> {
    let file = fs::File::open(data).ok()?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the descriptor stays open, and fstatvfs writes the struct on success.
    let stats = unsafe {
        if libc::fstatvfs(file.as_raw_fd(), stats.as_mut_ptr()) != 0 {
            return None;
        }
        stats.assume_init()
    };
    Some((
        stats.f_bavail.saturating_mul(stats.f_frsize),
        stats.f_blocks.saturating_mul(stats.f_frsize),
    ))
}

/// Stop following a command after this long even if its exit went unseen.
pub(crate) const FOLLOW_LIMIT: Duration = Duration::from_secs(24 * 3600);

/// Retention and explicit removal can take an ended destination immediately.
/// After a crash, require a closed run too. A clock change or suspend can
/// age a file without advancing the live writer’s monotonic deadline.
pub(crate) fn output_done(path: &Path) -> bool {
    piped::finished(path)
        || (path.parent().is_some_and(|run| {
            run.join(tombstone::RUN_CLOSED)
                .symlink_metadata()
                .is_ok_and(|meta| meta.is_file())
        }) && path.symlink_metadata().is_ok_and(|meta| {
            meta.is_file()
                && meta
                    .modified()
                    .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > FOLLOW_LIMIT))
        }))
}

/// Let late writes settle before considering an expired pack or retrying a busy one.
pub(crate) const PACK_IDLE: Duration = Duration::from_secs(3600);

/// What a recording is, for its own limits; in the order kinds give way over the raw cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Runs: commands started without a terminal, with their kept output.
    Pipes,
    /// Observed terminals but a `ttx shell`'s.
    Ptys,
    /// `ttx shell` recordings, and the observed copy of one whose terminal has closed (the
    /// daemon's owner record names its proxy only then; until then it counts as a pty).
    Shells,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Pipes, Kind::Ptys, Kind::Shells];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Pipes => "pipes",
            Kind::Ptys => "ptys",
            Kind::Shells => "shells",
        }
    }
}

/// The kind of the recording directory `dir`, by where it is filed and, for an observed
/// terminal, whether an owner record names a `ttx` proxy for it: the record is written as the
/// terminal closes, so a `ttx shell`'s observed copy counts as a pty until then.
pub fn kind_of(dir: &Path, terminals: &Path, owners: Option<&crate::delete::Owners>) -> Kind {
    if run_owner(dir).is_some() {
        return Kind::Pipes;
    }
    if dir.parent() != Some(terminals) {
        return Kind::Shells;
    }
    let proxied = dir
        .file_name()
        .and_then(|id| owners?.get(id.to_str()?))
        .is_some_and(|records| records.iter().any(|o| o.proxy_pid != 0));
    if proxied { Kind::Shells } else { Kind::Ptys }
}

/// The login user a run directory (`<data>/runs/<uid>/<id>`) belongs to, or none for any
/// other recording.
pub fn run_owner(dir: &Path) -> Option<u32> {
    let user = dir.parent()?;
    (user.parent()?.file_name()? == "runs")
        .then(|| user.file_name()?.to_str()?.parse().ok())
        .flatten()
}

/// Every retention limit, in one place whichever way it was set (flags, the saved policy,
/// `SetRetention`), so a loader of another source has one thing to fill. A per-kind value is
/// indexed by [`Kind`]; zero there is no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub raw_cap: u64,
    pub text_cap: u64,
    /// Each kind's share of the raw cap.
    pub kind_caps: [u64; 3],
    /// Seconds since a segment's last write past which its kind lets it go.
    pub kind_max_ages: [u64; 3],
    /// What one login user's runs may hold, whatever else the store does: sealed runs past
    /// it expire oldest first, before their text is logged if need be. Set at the start
    /// alone, so no status reports it and no request changes it.
    pub runs_cap: u64,

    /// Bytes the store's filesystem is short of its floor of free space (P102): logged raw
    /// gives up as many, oldest first, whatever room the caps have left. Measured before
    /// each pass and never a setting, so no status reports it and no request changes it.
    pub short: u64,
}

impl Policy {
    /// The limits a status reports.
    pub fn of(status: &StorageStatus) -> Policy {
        Policy {
            raw_cap: status.raw_cap_bytes,
            text_cap: status.text_cap_bytes,
            kind_caps: [
                status.pipes_cap_bytes,
                status.ptys_cap_bytes,
                status.shells_cap_bytes,
            ],
            kind_max_ages: [
                status.pipes_max_age_secs,
                status.ptys_max_age_secs,
                status.shells_max_age_secs,
            ],
            runs_cap: 0,
            short: 0,
        }
    }

    /// Report these limits in `status`.
    pub fn apply(&self, status: &mut StorageStatus) {
        status.raw_cap_bytes = self.raw_cap;
        status.text_cap_bytes = self.text_cap;
        [
            status.pipes_cap_bytes,
            status.ptys_cap_bytes,
            status.shells_cap_bytes,
        ] = self.kind_caps;
        [
            status.pipes_max_age_secs,
            status.ptys_max_age_secs,
            status.shells_max_age_secs,
        ] = self.kind_max_ages;
    }

    /// What a request proposes, and what it says the caller saw.
    fn requested(req: &SetRetentionRequest) -> (Policy, Policy) {
        let proposed = Policy {
            raw_cap: req.raw_cap_bytes,
            text_cap: req.text_cap_bytes,
            kind_caps: [
                req.pipes_cap_bytes,
                req.ptys_cap_bytes,
                req.shells_cap_bytes,
            ],
            kind_max_ages: [
                req.pipes_max_age_secs,
                req.ptys_max_age_secs,
                req.shells_max_age_secs,
            ],
            runs_cap: 0,
            short: 0,
        };
        let expected = Policy {
            raw_cap: req.expected_raw_cap_bytes,
            text_cap: req.expected_text_cap_bytes,
            kind_caps: [
                req.expected_pipes_cap_bytes,
                req.expected_ptys_cap_bytes,
                req.expected_shells_cap_bytes,
            ],
            kind_max_ages: [
                req.expected_pipes_max_age_secs,
                req.expected_ptys_max_age_secs,
                req.expected_shells_max_age_secs,
            ],
            runs_cap: 0,
            short: 0,
        };
        (proposed, expected)
    }

    /// Refuse limits retention cannot keep: no raw or text target, or a kind given more than
    /// the whole (its share would never be what evicts it, and a reader would think it was).
    pub fn check(&self) -> Result<(), String> {
        if self.raw_cap == 0 || self.text_cap == 0 {
            return Err("both storage targets must be positive".into());
        }
        for kind in Kind::ALL {
            let cap = self.kind_caps[kind as usize];
            if cap > self.raw_cap {
                return Err(format!(
                    "the {} cap of {cap} bytes is over the raw cap of {} bytes: \
                     a kind's cap is a share of the raw cap",
                    kind.name(),
                    self.raw_cap
                ));
            }
        }
        Ok(())
    }

    /// Whether any limit is tighter in `self` than in `before`, where a per-kind zero is none.
    fn lowers(&self, before: &Policy) -> bool {
        let limit = |n: u64| if n == 0 { u64::MAX } else { n };
        self.raw_cap < before.raw_cap
            || self.text_cap < before.text_cap
            || (0..3).any(|k| {
                limit(self.kind_caps[k]) < limit(before.kind_caps[k])
                    || limit(self.kind_max_ages[k]) < limit(before.kind_max_ages[k])
            })
    }
}

/// The configuration file's key for the raw cap.
pub const RAW_CAP_KEY: &str = "retention.raw_cap";
/// The configuration file's key for the text cap.
pub const TEXT_CAP_KEY: &str = "retention.text_cap";
/// The configuration file's keys for each kind's cap, indexed by [`Kind`].
pub const KIND_CAP_KEYS: [&str; 3] = [
    "retention.pipes.cap",
    "retention.ptys.cap",
    "retention.shells.cap",
];
/// The configuration file's keys for each kind's maximum age, indexed by [`Kind`].
pub const KIND_AGE_KEYS: [&str; 3] = [
    "retention.pipes.max_age",
    "retention.ptys.max_age",
    "retention.shells.max_age",
];

/// Which limits a saved policy held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Saved {
    /// No policy was saved.
    Nothing,
    /// `v1`: the raw and text caps.
    Totals,
    /// `v2`: every limit.
    All,
}

impl Saved {
    /// Whether the limit under configuration key `key` was saved.
    pub fn holds(self, key: &str) -> bool {
        let total = [RAW_CAP_KEY, TEXT_CAP_KEY].contains(&key);
        match self {
            Saved::Nothing => false,
            Saved::Totals => total,
            Saved::All => total || KIND_CAP_KEYS.contains(&key) || KIND_AGE_KEYS.contains(&key),
        }
    }
}

/// Saved limits take precedence over flags used as startup defaults. A file saved before
/// per-kind limits (`v1`) leaves those as the flags set them.
pub fn load(data: &Path, policy: &mut Policy) -> io::Result<Saved> {
    let path = data.join(FILE);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Saved::Nothing),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut input = String::new();
    file.take(256).read_to_string(&mut input)?;
    if input.len() == 256 {
        return Err(invalid());
    }
    let mut lines = input.lines();
    let version = lines.next();
    let numbers: Vec<u64> = lines
        .map(|line| line.parse().map_err(|_| invalid()))
        .collect::<io::Result<_>>()?;
    let mut saved = *policy;
    let version = match (version, numbers.as_slice()) {
        (Some("v1"), &[raw, text]) => {
            (saved.raw_cap, saved.text_cap) = (raw, text);
            Saved::Totals
        }
        (Some("v2"), &[raw, text, ref kinds @ ..]) if kinds.len() == 6 => {
            (saved.raw_cap, saved.text_cap) = (raw, text);
            saved.kind_caps.copy_from_slice(&kinds[..3]);
            saved.kind_max_ages.copy_from_slice(&kinds[3..]);
            Saved::All
        }
        _ => return Err(invalid()),
    };
    if saved.raw_cap == 0 || saved.text_cap == 0 {
        return Err(invalid());
    }
    *policy = saved;
    Ok(version)
}

/// Update under the mirror lock used by retention, after checking the limits the user saw.
pub fn update(
    data: &Path,
    status: &mut StorageStatus,
    req: SetRetentionRequest,
) -> Result<(), tonic::Status> {
    let current = Policy::of(status);
    let (proposed, expected) = Policy::requested(&req);
    if expected != current {
        return Err(tonic::Status::aborted(
            "storage settings changed, refresh and try again",
        ));
    }
    proposed.check().map_err(tonic::Status::invalid_argument)?;
    if !req.confirm_lower_caps && proposed.lowers(&current) {
        return Err(tonic::Status::failed_precondition(
            "lowering storage targets can permanently expire history, confirm the change",
        ));
    }
    let directory = File::open(data).map_err(save_error)?;
    let temp = data.join(format!(
        "retention-policy.{}-{}.tmp",
        std::process::id(),
        crate::health::unix_ns()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(save_error)?;
    let renamed = (|| {
        writeln!(file, "v2\n{}\n{}", proposed.raw_cap, proposed.text_cap)?;
        for n in proposed.kind_caps.iter().chain(&proposed.kind_max_ages) {
            writeln!(file, "{n}")?;
        }
        file.sync_all()?;
        fs::rename(&temp, data.join(FILE))
    })();
    if let Err(error) = renamed {
        let _ = fs::remove_file(temp);
        return Err(save_error(error));
    }
    // After the rename a restart can read these values even if syncing the directory fails.
    proposed.apply(status);
    directory.sync_all().map_err(|error| {
        tonic::Status::internal(format!(
            "storage targets applied, but restart durability could not be confirmed: {error}"
        ))
    })
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid retention policy")
}

fn save_error(error: io::Error) -> tonic::Status {
    tonic::Status::internal(format!("could not save storage targets: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decrease_requires_confirmation_and_the_expected_pair() {
        let dir = tempfile::tempdir().unwrap();
        let mut status = StorageStatus {
            raw_cap_bytes: 20,
            text_cap_bytes: 80,
            ..Default::default()
        };
        let mut req = SetRetentionRequest {
            expected_raw_cap_bytes: 20,
            expected_text_cap_bytes: 80,
            raw_cap_bytes: 10,
            text_cap_bytes: 90,
            confirm_lower_caps: false,
            ..Default::default()
        };
        assert_eq!(
            update(dir.path(), &mut status, req).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
        assert!(!dir.path().join(FILE).exists());
        req.confirm_lower_caps = true;
        update(dir.path(), &mut status, req).unwrap();
        assert_eq!(
            update(dir.path(), &mut status, req).unwrap_err().code(),
            tonic::Code::Aborted
        );
        let mut restarted = Policy::default();
        load(dir.path(), &mut restarted).unwrap();
        assert_eq!((restarted.raw_cap, restarted.text_cap), (10, 90));
        fs::write(dir.path().join(FILE), "v1\n1").unwrap();
        assert!(load(dir.path(), &mut restarted).is_err());
    }

    #[test]
    fn per_kind_limits_round_trip_and_a_v1_file_leaves_them_to_the_flags() {
        let dir = tempfile::tempdir().unwrap();
        let mut status = StorageStatus {
            raw_cap_bytes: 100,
            text_cap_bytes: 400,
            ..Default::default()
        };
        let req = SetRetentionRequest {
            expected_raw_cap_bytes: 100,
            expected_text_cap_bytes: 400,
            raw_cap_bytes: 100,
            text_cap_bytes: 400,
            shells_cap_bytes: 60,
            ptys_cap_bytes: 30,
            pipes_cap_bytes: 10,
            shells_max_age_secs: 30 * 86400,
            pipes_max_age_secs: 3600,
            confirm_lower_caps: true,
            ..Default::default()
        };
        update(dir.path(), &mut status, req).unwrap();
        let want = Policy {
            raw_cap: 100,
            text_cap: 400,
            kind_caps: [10, 30, 60],
            kind_max_ages: [3600, 0, 30 * 86400],
            runs_cap: 0,
            short: 0,
        };
        assert_eq!(Policy::of(&status), want);
        let mut restarted = Policy::default();
        load(dir.path(), &mut restarted).unwrap();
        assert_eq!(restarted, want);

        let mut flags = Policy {
            kind_caps: [1, 2, 3],
            kind_max_ages: [4, 5, 6],
            ..Policy::default()
        };
        fs::write(dir.path().join(FILE), "v1\n7\n8\n").unwrap();
        load(dir.path(), &mut flags).unwrap();
        assert_eq!(
            flags,
            Policy {
                raw_cap: 7,
                text_cap: 8,
                kind_caps: [1, 2, 3],
                kind_max_ages: [4, 5, 6],
                runs_cap: 0,
                short: 0,
            }
        );
        fs::write(dir.path().join(FILE), "v2\n7\n8\n1\n2\n3\n").unwrap();
        assert!(load(dir.path(), &mut flags).is_err());
    }

    #[test]
    fn a_kind_cap_over_the_raw_cap_is_refused_and_a_new_kind_limit_is_a_decrease() {
        let dir = tempfile::tempdir().unwrap();
        let mut status = StorageStatus {
            raw_cap_bytes: 100,
            text_cap_bytes: 400,
            ..Default::default()
        };
        let mut req = SetRetentionRequest {
            expected_raw_cap_bytes: 100,
            expected_text_cap_bytes: 400,
            raw_cap_bytes: 100,
            text_cap_bytes: 400,
            ptys_cap_bytes: 101,
            confirm_lower_caps: true,
            ..Default::default()
        };
        let refused = update(dir.path(), &mut status, req).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert!(refused.message().contains("ptys cap"), "{refused:?}");
        // From none to some is tighter, and needs confirming; from some to none is not.
        req.ptys_cap_bytes = 0;
        req.ptys_max_age_secs = 60;
        req.confirm_lower_caps = false;
        assert_eq!(
            update(dir.path(), &mut status, req).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );
        req.confirm_lower_caps = true;
        update(dir.path(), &mut status, req).unwrap();
        req.expected_ptys_max_age_secs = 60;
        req.ptys_max_age_secs = 0;
        req.confirm_lower_caps = false;
        update(dir.path(), &mut status, req).unwrap();
        assert_eq!(status.ptys_max_age_secs, 0);
    }
}
