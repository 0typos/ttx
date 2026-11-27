//! Where a recording was made (POSITIONS P20): a machine id the store generated for itself,
//! and the host's and the user's names as they were then. Written into the frame that
//! opens a run or names a terminal, so a recording taken to another machine, or read
//! beside another period's, still says whose it was: a uid number alone does not.

use std::ffi::CStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use ttx_id::Id;

/// The file of a store, and of the directory the daemon's socket is in, that holds the
/// machine id as text.
pub const MACHINE: &str = "machine-id";

/// The machine id of the store at `data`, generated at the first call that finds none. One
/// that is there and cannot be read is an error, never replaced: a second id would make
/// one machine's recordings read as two machines'.
pub fn machine(data: &Path) -> io::Result<Id> {
    let path = data.join(MACHINE);
    match fs::read_to_string(&path) {
        Ok(text) => Id::parse_canonical(text.trim())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not a machine id")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let id = Id::try_now()?;
            // Whole or absent: a torn file would be an id that cannot be read.
            let tmp = data.join(format!(".{MACHINE}.tmp"));
            let mut file = fs::File::create(&tmp)?;
            writeln!(file, "{id}")?;
            file.sync_all()?;
            fs::rename(&tmp, &path)?;
            Ok(id)
        }
        Err(e) => Err(e),
    }
}

/// Make the machine id readable by every user beside the daemon's `socket`: a `ttx shell`
/// writes its own terminal frame, and cannot read the store.
pub fn publish(socket: &Path, id: Id) -> io::Result<()> {
    let path = socket.with_file_name(MACHINE);
    fs::write(&path, format!("{id}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))
}

/// The machine id the daemon behind `socket` published, if one did.
pub fn published(socket: &Path) -> Option<Id> {
    Id::parse_canonical(
        fs::read_to_string(socket.with_file_name(MACHINE))
            .ok()?
            .trim(),
    )
}

/// The host's name now; empty when it cannot be read.
pub fn host() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|name| name.trim().to_owned())
        .unwrap_or_default()
}

/// The login name of `uid` now; empty when it has none. This asks the name service, which
/// may wait on a server: not for a path that must not block.
pub fn user(uid: u32) -> String {
    let mut buf = vec![0 as libc::c_char; 16 << 10];
    // SAFETY: getpwuid_r writes only into `pwd` and `buf`, whose length it is given; on
    // success `found` is null or `&pwd`, whose name points into `buf`, alive here.
    unsafe {
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut found = std::ptr::null_mut();
        let failed = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found);
        if failed != 0 || found.is_null() || pwd.pw_name.is_null() {
            return String::new();
        }
        CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_store_keeps_the_machine_id_it_first_generated_and_never_replaces_a_damaged_one() {
        let data = tempfile::tempdir().expect("tempdir");
        let first = machine(data.path()).expect("generate");
        assert_eq!(machine(data.path()).expect("read"), first);
        // The socket's directory is another than the store, as `/run/ttx` is.
        let run = tempfile::tempdir().expect("tempdir");
        let socket = run.path().join("ttxd.sock");
        assert_eq!(published(&socket), None);
        publish(&socket, first).expect("publish");
        assert_eq!(published(&socket), Some(first));
        fs::write(data.path().join(MACHINE), "torn").expect("damage");
        assert!(machine(data.path()).is_err());
    }

    #[test]
    fn root_has_a_name_and_an_unused_uid_has_none() {
        assert_eq!(user(0), "root");
        assert_eq!(user(u32::MAX - 7), "");
    }
}
