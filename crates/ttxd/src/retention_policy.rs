//! The administrator's saved override of the startup retention targets.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ttx_api::v1::{SetRetentionRequest, StorageStatus};

const FILE: &str = "retention-policy";

/// Saved caps take precedence over flags used as startup defaults.
pub fn load(data: &Path, status: &mut StorageStatus) -> io::Result<()> {
    let path = data.join(FILE);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut input = String::new();
    file.take(128).read_to_string(&mut input)?;
    let mut lines = input.lines();
    let (Some("v1"), Some(raw), Some(text), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err(invalid());
    };
    if input.len() == 128 {
        return Err(invalid());
    }
    let raw = raw.parse().map_err(|_| invalid())?;
    let text = text.parse().map_err(|_| invalid())?;
    if raw == 0 || text == 0 {
        return Err(invalid());
    }
    status.raw_cap_bytes = raw;
    status.text_cap_bytes = text;
    Ok(())
}

/// Update under the mirror lock used by retention, after checking the pair the user saw.
pub fn update(
    data: &Path,
    status: &mut StorageStatus,
    req: SetRetentionRequest,
) -> Result<(), tonic::Status> {
    if (req.expected_raw_cap_bytes, req.expected_text_cap_bytes)
        != (status.raw_cap_bytes, status.text_cap_bytes)
    {
        return Err(tonic::Status::aborted(
            "storage settings changed, refresh and try again",
        ));
    }
    if req.raw_cap_bytes == 0 || req.text_cap_bytes == 0 {
        return Err(tonic::Status::invalid_argument(
            "both storage targets must be positive",
        ));
    }
    if !req.confirm_lower_caps
        && (req.raw_cap_bytes < status.raw_cap_bytes || req.text_cap_bytes < status.text_cap_bytes)
    {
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
        writeln!(file, "v1\n{}\n{}", req.raw_cap_bytes, req.text_cap_bytes)?;
        file.sync_all()?;
        fs::rename(&temp, data.join(FILE))
    })();
    if let Err(error) = renamed {
        let _ = fs::remove_file(temp);
        return Err(save_error(error));
    }
    // After the rename a restart can read these values even if syncing the directory fails.
    status.raw_cap_bytes = req.raw_cap_bytes;
    status.text_cap_bytes = req.text_cap_bytes;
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
        let mut restarted = StorageStatus::default();
        load(dir.path(), &mut restarted).unwrap();
        assert_eq!(
            (restarted.raw_cap_bytes, restarted.text_cap_bytes),
            (10, 90)
        );
        fs::write(dir.path().join(FILE), "v1\n1").unwrap();
        assert!(load(dir.path(), &mut restarted).is_err());
    }
}
