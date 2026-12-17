//! Restart summaries of the host log. A private .owners file holds a digest
//! followed by the ordered, length-delimited Owner messages. Its integrity
//! depends on the same root-only store as the segment. The digest detects
//! damage and binds the summary to every physical byte, including non-owners.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

use ttx_frame::{Message, v1::Owner};
use ttx_id::Id;
use ttx_log::ReadError;

use crate::delete::{OwnerRecord, owners_from};

/// Limit extra work per reader. Larger owner sets use the original scan.
const MAX_SUMMARY: usize = 1 << 20;

/// Share cold reads across at most half the CPUs. The caller drains any
/// remaining work if a thread fails to start. A single tail stays local.
pub(super) fn parallel<T: Send>(mut work: Vec<T>, limit: usize, handle: impl Fn(T) + Sync) {
    if work.len() <= 1 {
        if let Some(task) = work.pop() {
            handle(task);
        }
        return;
    }
    let readers = std::thread::available_parallelism()
        .map_or(1, |n| n.get().div_ceil(2))
        .min(limit)
        .min(work.len());
    let queue = Mutex::new(work.into_iter());
    let read = || loop {
        let next = queue.lock().expect("owner scan queue").next();
        let Some(task) = next else {
            break;
        };
        handle(task);
    };
    std::thread::scope(|scope| {
        for _ in 1..readers {
            if std::thread::Builder::new()
                .name("ttxd-owners".into())
                .spawn_scoped(scope, read)
                .is_err()
            {
                break;
            }
        }
        read();
    });
}

/// An append permits resuming the in-memory scan. Across a restart even
/// identical metadata requires verification against the underlying bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    file: (u64, u64),
    len: u64,
    changed: (i64, i64),
}

impl Stamp {
    /// Identify the exact host file and detect same-length changes.
    pub(super) fn read(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular host segment"));
        }
        Ok(Self {
            file: (meta.dev(), meta.ino()),
            len: meta.len(),
            changed: (meta.ctime(), meta.ctime_nsec()),
        })
    }

    /// Only growth of the same append-only file permits a tail read.
    pub(super) fn extends(self, old: Self) -> bool {
        self.file == old.file && self.len > old.len
    }

    /// A torn frame stays eligible for retry. Never summarize a partial
    /// read or mix a previously scanned prefix with a newly hashed file.
    pub(super) fn scan(
        self,
        path: &Path,
        offset: u64,
        logical: u64,
        save: bool,
    ) -> Result<(Vec<OwnerRecord>, u64), ReadError> {
        let (records, at) = owners_from(path, offset)?;
        if save && offset == 0 && at == logical {
            let _ = self.save(path, logical, &records);
        }
        Ok((records, at))
    }

    /// Bump the domain version if frame decoding or owner selection changes.
    /// A rename by the compressor or a concurrent append voids this attempt.
    fn digest(self, path: &Path, logical: u64, owners: &[u8]) -> io::Result<blake3::Hash> {
        let mut hash = blake3::Hasher::new_derive_key("ttx host owners v1");
        hash.update(&logical.to_le_bytes());
        hash.update(&self.len.to_le_bytes());
        let mut source = regular(path)?.take(self.len);
        hash.update_reader(&mut source)?;
        if source.limit() != 0 || Self::read(path)? != self {
            return Err(io::Error::other("host segment changed during verification"));
        }
        Ok(hash.update(owners).finalize())
    }

    /// Any unusable summary, including a corrupt or missing source, sends
    /// the caller through the normal frame checks before granting access.
    pub(super) fn load(self, path: &Path, logical: u64) -> Option<Vec<OwnerRecord>> {
        let file = regular(&path.with_extension("owners")).ok()?;
        let meta = file.metadata().ok()?;
        if meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || meta.len() > MAX_SUMMARY as u64
        {
            return None;
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(meta.len()).read_to_end(&mut bytes).ok()?;
        let (expected, mut data) = bytes.split_first_chunk::<32>()?;
        if self.digest(path, logical, data).ok()?.as_bytes() != expected {
            return None;
        }
        let mut records = Vec::new();
        while !data.is_empty() {
            let owner = Owner::decode_length_delimited(&mut data).ok()?;
            let id = Id::from_bytes(owner.id.as_slice().try_into().ok()?);
            records.push((id.to_string(), owner));
        }
        Some(records)
    }

    /// Publish atomically. Losing a summary costs only a rescan.
    fn save(self, path: &Path, logical: u64, records: &[OwnerRecord]) -> io::Result<()> {
        let mut data = Vec::new();
        for (_, owner) in records {
            // A protobuf length prefix takes at most ten bytes.
            if 32 + data.len() + 10 + owner.encoded_len() > MAX_SUMMARY {
                return Ok(());
            }
            owner.encode_length_delimited(&mut data)?;
        }
        let digest = self.digest(path, logical, &data)?;
        let tmp = path.with_extension(format!("{}.owners.tmp", Id::try_now()?));
        let mut out = File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        let result = out
            .write_all(digest.as_bytes())
            .and_then(|()| out.write_all(&data))
            .and_then(|()| fs::rename(&tmp, path.with_extension("owners")));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}

/// Neither a substituted symlink nor a FIFO may redirect or stall a scan.
fn regular(path: &Path) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{OwnersCache, read_owners, sole_owner};
    use ttx_frame::v1::{Frame, frame::Body};

    fn segment(path: &Path, uids: &[u32]) {
        let mut writer = ttx_log::Writer::create(path, Id::from_u128(1)).unwrap();
        for &uid in uids {
            let owner = Owner {
                id: Id::from_u128(2).to_bytes().to_vec(),
                uids: vec![uid],
                boot_id: "boot".repeat(100),
                ..Default::default()
            };
            writer
                .append(&ttx_frame::encode(&Frame {
                    time: None,
                    body: Some(Body::Owner(owner)),
                }))
                .unwrap();
        }
        writer.flush().unwrap();
    }

    #[test]
    fn a_cold_scan_preserves_all_owners_across_sealing_and_summary_damage() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let host = data.join("host");
        fs::create_dir(&host).unwrap();
        let path = host.join("one.seg");
        let cache = path.with_extension("owners");
        segment(&path, &[1000, 1001]);
        let key = Id::from_u128(2).to_string();
        let cold = |save| read_owners(&mut OwnersCache::default(), data, save).unwrap();
        let mut first = OwnersCache::default();
        let expected = read_owners(&mut first, data, false).unwrap();
        assert!(!cache.exists(), "a query must leave the store untouched");
        assert!(!sole_owner(&expected[&key], 1000));
        assert_eq!(read_owners(&mut first, data, true).unwrap(), expected);
        let logical = ttx_log::logical_len(&path).unwrap();
        let restore = || Stamp::read(&path).unwrap().load(&path, logical);
        assert!(
            restore().is_some(),
            "maintenance must fill a query's cache miss"
        );
        let tmp = tempfile::tempdir_in(data).unwrap();
        let sealing = ttx_log::Sealing::prepare(&path, tmp.path())
            .unwrap()
            .unwrap();
        assert!(sealing.commit().unwrap());
        assert!(restore().is_none(), "sealing changes the physical bytes");
        assert_eq!(cold(true), expected);
        assert!(restore().is_some());

        let mut bytes = fs::read(&cache).unwrap();
        bytes.truncate(bytes.len() - 1);
        fs::write(&cache, &bytes).unwrap();
        assert!(restore().is_none());
        assert_eq!(cold(false), expected);
        assert_eq!(fs::read(&cache).unwrap(), bytes);
        assert_eq!(cold(true), expected);
        assert!(restore().is_some());
    }

    #[test]
    fn stale_proof_cannot_hide_a_replacement_or_a_bad_segment() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let host = data.join("host");
        fs::create_dir(&host).unwrap();
        let path = host.join("one.seg");
        let other = host.join("two.seg");
        let key = Id::from_u128(2).to_string();
        let cold = |save| read_owners(&mut OwnersCache::default(), data, save);
        segment(&path, &[1000]);
        segment(&other, &[1000]);
        assert!(sole_owner(&cold(true).unwrap()[&key], 1000));

        // Same stream ID and length, different UID. Both summaries still
        // say 1000. The new source must supersede the stale one.
        let replacement = data.join("replacement");
        segment(&replacement, &[1001]);
        assert_eq!(
            fs::metadata(&replacement).unwrap().len(),
            fs::metadata(&other).unwrap().len()
        );
        fs::rename(replacement, &other).unwrap();
        assert!(!sole_owner(&cold(true).unwrap()[&key], 1000));
        let mut bytes = fs::read(&other).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&other, bytes).unwrap();
        assert!(
            cold(false).is_err(),
            "damaged evidence must withhold access"
        );
        fs::write(&other, []).unwrap();
        assert!(
            cold(false).is_err(),
            "a missing header cannot prove there were no conflicting owners"
        );
    }

    #[test]
    fn a_summary_must_be_private_and_cannot_be_a_link() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host.seg");
        let summary = path.with_extension("owners");
        segment(&path, &[1000]);
        let stamp = Stamp::read(&path).unwrap();
        let len = ttx_log::logical_len(&path).unwrap();
        stamp.scan(&path, 0, len, true).unwrap();
        assert!(stamp.load(&path, len).is_some());
        fs::set_permissions(&summary, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(stamp.load(&path, len).is_none());
        fs::set_permissions(&summary, fs::Permissions::from_mode(0o600)).unwrap();
        let target = dir.path().join("other");
        fs::rename(&summary, &target).unwrap();
        symlink(&target, &summary).unwrap();
        assert!(stamp.load(&path, len).is_none());
    }

    #[test]
    fn a_torn_tail_never_becomes_a_complete_summary() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path();
        let host = data.join("host");
        fs::create_dir(&host).unwrap();
        let path = host.join("one.seg");
        segment(&path, &[1000, 1001]);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        let mut cache = OwnersCache::default();
        let key = Id::from_u128(2).to_string();
        assert_eq!(read_owners(&mut cache, data, true).unwrap()[&key].len(), 1);
        assert!(!path.with_extension("owners").exists());
        File::options()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(bytes.last_chunk::<1>().unwrap())
            .unwrap();
        let after = read_owners(&mut cache, data, true).unwrap();
        assert_eq!(after[&key].len(), 2);
        assert!(!sole_owner(&after[&key], 1000));
        assert!(!path.with_extension("owners").exists());
    }
}
