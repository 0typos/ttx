//! Deleting a whole owned recording, by its owner (DISCOVERY, Deletion).
//!
//! The daemon's copy of an owned recording is the proxy's spool mirrored
//! under `owned/<uid>/<id>/`; it is tombstoned and emptied under the
//! mirror's lock, so no pass copies the spool back. The proxy's own spool
//! and the user's index are the client's to clear. Observed recordings of
//! the same screen (the proxy's pty, and the terminal the proxy ran on)
//! stay: which uid owns an observed recording is not recorded yet, and a
//! spool's own say-so cannot decide whose recording to delete.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ttx_frame::v1::frame::Body;
use ttx_log::Reader;
use ttx_log::tombstone;

pub struct Deleter {
    data: PathBuf,
    /// Held by each mirror pass.
    pub mirror: Arc<Mutex<()>>,
}

impl Deleter {
    pub fn new(data: PathBuf) -> Deleter {
        Deleter {
            data,
            mirror: Arc::new(Mutex::new(())),
        }
    }

    /// Delete owned recording `id` of `owner` (whoever's it is, for root),
    /// as `by`: the ids removed, none when it already was. `id` is canonical
    /// (parsed), so it names one directory and no path.
    pub fn delete(
        &self,
        id: &str,
        owner: Option<u32>,
        by: u32,
        now_ns: u64,
    ) -> Result<Vec<String>, String> {
        let missing = || {
            format!(
                "no owned recording {id} of yours in the store (only owned recordings can be deleted yet)"
            )
        };
        let (dir, uid) = match owner {
            Some(uid) => (crate::owned::store_dir(&self.data, uid).join(id), uid),
            None => {
                let mut found: Vec<(PathBuf, u32)> = fs::read_dir(self.data.join("owned"))
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter_map(|e| {
                        let uid = e.file_name().to_str()?.parse().ok()?;
                        Some((e.path().join(id), uid))
                    })
                    .filter(|(d, _)| d.is_dir())
                    .collect();
                // An id is the user's own claim: two uids holding one is a
                // decoy, and root is not to guess which.
                if found.len() > 1 {
                    return Err(format!(
                        "{id} is held by more than one uid; delete it as its owner"
                    ));
                }
                found.pop().ok_or_else(missing)?
            }
        };
        if !dir.is_dir() {
            return Err(missing());
        }
        let _pass = self
            .mirror
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tombstone::is_tombstoned(&dir) {
            // A deletion an error interrupted completes now.
            tombstone::finish(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            return Ok(Vec::new());
        }
        // A proxy still writing its spool would outlive the client's
        // deletion of it. Any process of the owner's at that pid this boot
        // counts (a reused pid only delays the deletion); the boot is the
        // spool's claim, which only its owner could get wrong.
        if let Some((boot, pid)) = proxy_of(&dir)
            && fs::read_to_string("/proc/sys/kernel/random/boot_id").is_ok_and(|b| b.trim() == boot)
            && crate::live::uid_of(pid) == Some(uid)
        {
            return Err(format!(
                "its `ttx shell` (pid {pid}) is still running: exit it first"
            ));
        }
        tombstone::bury(&dir, &format!("deleted by uid {by} at {now_ns}\n"))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        // Its derived text goes too, not at the indexer's leisure (there may
        // be none running); the indexer forgets it from the root index.
        let text = self
            .data
            .join("text")
            .join("owned")
            .join(uid.to_string())
            .join(id);
        // The indexer writes under `text/`: a link there must not lead the
        // removal elsewhere (a race with it is the indexer's own harm).
        if !tombstone::no_links(&self.data, &text) {
            return Err(format!(
                "{}: a link in the path; not removed",
                text.display()
            ));
        }
        match fs::remove_dir_all(&text) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{}: {e}", text.display()));
            }
            _ => {}
        }
        Ok(vec![id.to_owned()])
    }
}

/// Finish deletions a crash interrupted.
pub fn finish_all(data: &Path) {
    let dirs = fs::read_dir(data.join("owned"))
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|u| fs::read_dir(u.path()).into_iter().flatten().flatten())
        .map(|e| e.path());
    for d in dirs {
        if tombstone::is_tombstoned(&d)
            && let Err(e) = tombstone::finish(&d)
        {
            eprintln!("ttxd: finish deleting {}: {e}", d.display());
        }
    }
}

/// The boot and proxy pid an owned recording's terminal frame names.
fn proxy_of(dir: &Path) -> Option<(String, u32)> {
    let mut segs: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segs.sort();
    let payload = Reader::open(segs.first()?).ok()?.next()?.ok()?;
    match ttx_frame::decode(&payload).ok()?.body? {
        Body::Terminal(t) => (t.proxy_pid != 0).then_some((t.boot_id, t.proxy_pid)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_frame::v1;
    use ttx_id::Id;

    /// An owned recording of `uid` whose terminal frame names `proxy_pid`.
    fn recording(data: &Path, uid: u32, proxy_pid: u32) -> String {
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .expect("boot id")
            .trim()
            .to_owned();
        let id = Id::now().to_string();
        let d = crate::owned::store_dir(data, uid).join(&id);
        fs::create_dir_all(&d).expect("mkdir");
        let mut w = ttx_log::Writer::create(&d.join("a.seg"), Id::now()).expect("segment");
        w.append(&ttx_frame::encode(&v1::Frame {
            time: None,
            body: Some(Body::Terminal(v1::Terminal {
                boot_id,
                proxy_pid,
                ..Default::default()
            })),
        }))
        .expect("append");
        w.sync().expect("sync");
        id
    }

    fn me() -> u32 {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() }
    }

    #[test]
    fn an_owner_deletes_their_own_recording_once() {
        let data = tempfile::tempdir().expect("tempdir");
        // A proxy pid nothing runs at.
        let id = recording(data.path(), 1000, u32::MAX - 1);
        let d = Deleter::new(data.path().to_owned());
        assert!(d.delete(&id, Some(1001), 1001, 7).is_err(), "another uid's");
        assert_eq!(d.delete(&id, Some(1000), 1000, 7), Ok(vec![id.clone()]));
        let dir = crate::owned::store_dir(data.path(), 1000).join(&id);
        assert!(tombstone::is_tombstoned(&dir));
        assert!(!dir.join("a.seg").exists());
        // Again: nothing left, and an interrupted one is finished.
        fs::write(dir.join("b.seg"), b"left over").expect("write");
        assert_eq!(d.delete(&id, None, 0, 8), Ok(Vec::new()));
        assert!(!dir.join("b.seg").exists());
    }

    #[test]
    fn a_running_proxy_or_a_decoy_stops_the_deletion() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = Deleter::new(data.path().to_owned());
        // This test process stands in for a live proxy of its own uid.
        let live = recording(data.path(), me(), std::process::id());
        let err = d.delete(&live, Some(me()), me(), 7).expect_err("running");
        assert!(err.contains("still running"), "{err}");
        // Root, given an id two uids hold, takes neither.
        let id = recording(data.path(), 1000, u32::MAX - 1);
        let decoy = crate::owned::store_dir(data.path(), 1001).join(&id);
        fs::create_dir_all(&decoy).expect("mkdir");
        let err = d.delete(&id, None, 0, 7).expect_err("decoy");
        assert!(err.contains("more than one uid"), "{err}");
        assert!(
            crate::owned::store_dir(data.path(), 1000)
                .join(&id)
                .join("a.seg")
                .exists()
        );
    }
}
