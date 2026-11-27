//! Deleting a whole owned recording, by its owner (DISCOVERY, Deletion).
//!
//! The daemon's copy of an owned recording is the proxy's spool mirrored
//! under `owned/<uid>/<id>/`; it is tombstoned and emptied under the
//! mirror's lock, so no pass copies the spool back. The proxy's own spool
//! and the user's index are the client's to clear. Observed recordings of
//! the same screen: the proxy's own pty goes with it, found by the owner
//! records the daemon writes at release (never by the spool's claims
//! alone); the terminal the proxy ran on is deleted by its own id.
//! Observed recordings are deleted by the uid every owner record names.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ttx_frame::v1::frame::Body;
use ttx_log::Reader;
use ttx_log::removals::{self, Removal};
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

    /// Root of the store protected by the owned mirror lock.
    pub(crate) fn data_dir(&self) -> &Path {
        &self.data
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
        is_live: &dyn Fn(&str) -> bool,
    ) -> Result<Vec<String>, String> {
        let observed = self.data.join("terminals").join(id);
        if observed.is_dir() {
            // Refused before the host is read, which a live one would waste.
            if is_live(id) {
                return Err(format!("{id} is still open: delete it once it ends"));
            }
            let records = owners(&self.data);
            return self.delete_observed(id, &observed, owner, by, now_ns, is_live, &records, None);
        }
        // A run: its login user's, by where the daemon filed it, or root's to delete. Open or
        // sealed: the writer finds the tombstone at its next frame and starts another.
        let users: Vec<u32> = match owner {
            Some(uid) => vec![uid],
            None => fs::read_dir(self.data.join("runs"))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect(),
        };
        let run = users
            .iter()
            .map(|uid| self.data.join("runs").join(uid.to_string()).join(id))
            .find(|dir| dir.is_dir());
        if let Some(dir) = run {
            return self.delete_run(&dir, id, by, now_ns, None);
        }
        let missing = || format!("no recording {id} of yours in the store");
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
        // Read before the lock: the host segments only grow.
        let records = owners(&self.data);
        self.delete_owned(&dir, uid, id, by, now_ns, is_live, &records, None)
    }

    /// Delete the recording `kind` and `id` name, and no other: of `owner` (anyone's, for
    /// root), as `by`, with `records` the owner records read at most this long ago.
    /// With `deferred`, each directory tombstoned is added to it and left for [`settle`],
    /// unflushed and with its files: nothing is gone until that has run.
    ///
    /// [`settle`]: Deleter::settle
    #[expect(clippy::too_many_arguments, reason = "a deletion's who, what and when")]
    pub fn delete_kind(
        &self,
        kind: Kind,
        id: &str,
        owner: Option<u32>,
        by: u32,
        now_ns: u64,
        is_live: &dyn Fn(&str) -> bool,
        records: &Owners,
        deferred: Option<&mut Vec<PathBuf>>,
    ) -> Result<Vec<String>, String> {
        let missing = || format!("no recording {id} of yours in the store");
        let dir = match kind {
            Kind::Observed => self.data.join("terminals").join(id),
            Kind::Run(uid) | Kind::Owned(uid) if owner.is_some_and(|o| o != uid) => {
                return Err(missing());
            }
            Kind::Run(uid) => self.data.join("runs").join(uid.to_string()).join(id),
            Kind::Owned(uid) => crate::owned::store_dir(&self.data, uid).join(id),
        };
        if !dir.is_dir() {
            return Err(missing());
        }
        match kind {
            Kind::Observed => {
                self.delete_observed(id, &dir, owner, by, now_ns, is_live, records, deferred)
            }
            Kind::Run(_) => self.delete_run(&dir, id, by, now_ns, deferred),
            Kind::Owned(uid) => {
                self.delete_owned(&dir, uid, id, by, now_ns, is_live, records, deferred)
            }
        }
    }

    /// The store, opened before a batch of deferred deletions so that [`settle`] hears of
    /// any failure to write their tombstones back (`syncfs` reports only errors after the
    /// open).
    ///
    /// [`settle`]: Deleter::settle
    pub fn batch(&self) -> Result<fs::File, String> {
        fs::File::open(&self.data).map_err(|e| format!("{}: {e}", self.data.display()))
    }

    /// Make the deferred deletions of `dirs` durable and complete: their tombstones are
    /// flushed with the whole filesystem at once, then their files removed (under the mirror
    /// lock, as retention works) and flushed the same way. The store is one filesystem.
    /// A crash before the end leaves tombstones that [`finish_all`] completes at the next
    /// start. Every directory is tried; the failures are said together.
    pub fn settle(&self, store: &fs::File, dirs: &[PathBuf]) -> Result<(), String> {
        if dirs.is_empty() {
            return Ok(());
        }
        let flush =
            || rustix::fs::syncfs(store).map_err(|e| format!("flush {}: {e}", self.data.display()));
        flush()?;
        let mut failed = Vec::new();
        {
            let _pass = self
                .mirror
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for dir in dirs {
                if let Err(e) = tombstone::clear(dir) {
                    failed.push(format!("{}: {e}", dir.display()));
                }
            }
        }
        flush()?;
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("; "))
        }
    }

    /// A run, open or sealed: the writer finds the tombstone at its next frame and starts
    /// another.
    fn delete_run(
        &self,
        dir: &Path,
        id: &str,
        by: u32,
        now_ns: u64,
        deferred: Option<&mut Vec<PathBuf>>,
    ) -> Result<Vec<String>, String> {
        if !tombstone::no_links(&self.data, dir) {
            return Err(format!("{}: a link in the path", dir.display()));
        }
        // Not while retention is expiring its segments.
        let _pass = self
            .mirror
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tombstone::is_tombstoned(dir) {
            finish_or_defer(dir, deferred)?;
            return Ok(Vec::new());
        }
        self.bury(dir, (by, now_ns), "", deferred)?;
        Ok(vec![id.to_owned()])
    }

    /// A managed recording of `uid`, once its `ttx shell` has ended, and its pty's observed
    /// recording.
    #[expect(clippy::too_many_arguments, reason = "a deletion's who, what and when")]
    fn delete_owned(
        &self,
        dir: &Path,
        uid: u32,
        id: &str,
        by: u32,
        now_ns: u64,
        is_live: &dyn Fn(&str) -> bool,
        records: &Owners,
        mut deferred: Option<&mut Vec<PathBuf>>,
    ) -> Result<Vec<String>, String> {
        let _pass = self
            .mirror
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = Vec::new();
        // By the tombstone itself, which holds the proxy's line: a ledger line whose
        // tombstone a crash lost (a batch flushes them together, in no order) is deleted
        // again from the start, proxy and all.
        let proxy = if dir.join(tombstone::TOMBSTONE).exists() {
            // Deleted before: finish it, and look again for its pty's
            // recording (it may have ended, or been recorded, since).
            finish_or_defer(dir, deferred.as_deref_mut())?;
            removed.push(id.to_owned());
            proxy_noted(dir)
        } else {
            // A proxy still writing its spool would outlive the client's
            // deletion of it.
            let (proxy, managed) = spool_proxy(dir)?;
            if let Some(pid) = shell_pid(proxy.as_ref(), managed, uid) {
                return Err(format!(
                    "its `ttx shell` (pid {pid}) is still running: exit it first"
                ));
            }
            // The proxy goes in the tombstone, for a later look for its pty.
            let noted = match &proxy {
                Some((boot, pid, start)) => format!("proxy {pid} boot {boot} start {start}\n"),
                None => String::new(),
            };
            self.bury(dir, (by, now_ns), &noted, deferred.as_deref_mut())?;
            removed.push(id.to_owned());
            proxy
        };
        // Its pty's observed recording, found by what the daemon wrote:
        // owner records naming this proxy on this boot, every one owned by
        // this uid alone. The spool's claim of its proxy can only point at
        // this uid's own recordings.
        let mut failed = Vec::new();
        if let Some((boot, pid, start)) = proxy {
            for (oid, recs) in records {
                let twin = self.data.join("terminals").join(oid);
                if recs.iter().all(|o| {
                    o.proxy_pid == pid
                            && o.boot_id == boot
                            // The same process, where both know its start
                            // (a pid is reused); records from before it
                            // was kept match by pid and boot alone.
                            && (o.proxy_start == 0 || start == 0 || o.proxy_start == start)
                            && sole(o, uid)
                }) && !is_live(oid)
                    && twin.is_dir()
                    && !tombstone::is_tombstoned(&twin)
                {
                    match self.bury(&twin, (by, now_ns), "", deferred.as_deref_mut()) {
                        Ok(()) => removed.push(oid.clone()),
                        Err(e) => failed.push(e),
                    }
                }
            }
        }
        if !failed.is_empty() {
            return Err(format!(
                "deleted {}; but not: {} (run `ttx store delete {id}` again)",
                removed.join(", "),
                failed.join("; ")
            ));
        }
        Ok(removed)
    }

    /// An observed recording: its owner (every uid it was recorded as
    /// belonging to is the caller's), or root; once it has ended.
    #[expect(clippy::too_many_arguments, reason = "a deletion's who, what and when")]
    fn delete_observed(
        &self,
        id: &str,
        dir: &Path,
        owner: Option<u32>,
        by: u32,
        now_ns: u64,
        is_live: &dyn Fn(&str) -> bool,
        records: &Owners,
        deferred: Option<&mut Vec<PathBuf>>,
    ) -> Result<Vec<String>, String> {
        if is_live(id) {
            return Err(format!("{id} is still open: delete it once it ends"));
        }
        let _pass = self
            .mirror
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tombstone::is_tombstoned(dir) {
            finish_or_defer(dir, deferred)?;
            return Ok(Vec::new());
        }
        if let Some(uid) = owner {
            // Every owner record of it, and at least one.
            let mine = records
                .get(id)
                .is_some_and(|recs| recs.iter().all(|o| sole(o, uid)));
            if !mine {
                return Err(format!(
                    "{id} is not yours alone, or whose it was is not known (it was root's at some \
                     point, or process events were lost): root may delete it"
                ));
            }
        }
        self.bury(dir, (by, now_ns), "", deferred)?;
        Ok(vec![id.to_owned()])
    }

    /// Tombstone a recording directory, deleted by `by` at `now_ns`, note its removal in
    /// the ledger beside it, and remove its derived text (not left to the indexer, which
    /// may not run; it forgets it from the root index). `proxy` is the tombstone's line
    /// for a managed recording's proxy, which the ledger does not carry.
    ///
    /// The removal is on the disk before a file goes: at once here, or deferred, with the
    /// batch's flush of the whole filesystem, so a batch's removals cost one flush.
    fn bury(
        &self,
        dir: &Path,
        (by, now_ns): (u32, u64),
        proxy: &str,
        deferred: Option<&mut Vec<PathBuf>>,
    ) -> Result<(), String> {
        let failed = |e: std::io::Error| format!("{}: {e}", dir.display());
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|n| n.to_str()))
        else {
            return Err(format!("{}: not a recording", dir.display()));
        };
        tombstone::mark(dir, &format!("deleted by uid {by} at {now_ns}\n{proxy}"))
            .map_err(failed)?;
        if deferred.is_none() {
            // The note and its name first: a ledger line on the disk without them would
            // have the next start empty the directory with the proxy's line unread.
            fs::File::open(dir.join(tombstone::TOMBSTONE))
                .and_then(|note| note.sync_all())
                .and_then(|()| fs::File::open(dir)?.sync_all())
                .map_err(failed)?;
        }
        let removal = Removal::recording(name, by, now_ns);
        removals::append(parent, &[removal], deferred.is_none()).map_err(failed)?;
        match deferred {
            None => tombstone::finish(dir).map_err(failed)?,
            Some(later) => later.push(dir.to_owned()),
        }
        let Ok(rel) = dir.strip_prefix(&self.data) else {
            return Ok(());
        };
        let text = self.data.join("text").join(rel);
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
                Err(format!("{}: {e}", text.display()))
            }
            _ => Ok(()),
        }
    }
}

/// Whether an owner record names `uid` and no one else.
pub(crate) fn sole(o: &ttx_frame::v1::Owner, uid: u32) -> bool {
    !o.uids.is_empty() && o.uids.iter().all(|&u| u == uid)
}

/// The proxy a deletion's tombstone noted.
fn proxy_noted(dir: &Path) -> Option<(String, u32, u64)> {
    let note = fs::read_to_string(dir.join(tombstone::TOMBSTONE)).ok()?;
    let line = note.lines().find_map(|l| l.strip_prefix("proxy "))?;
    let (pid, rest) = line.split_once(" boot ")?;
    let (boot, start) = rest.split_once(" start ").unwrap_or((rest, "0"));
    Some((
        boot.trim().to_owned(),
        pid.parse().ok()?,
        start.trim().parse().unwrap_or(0),
    ))
}

/// Every owner record in the host segments, by recording id.
/// Owner records by recording id.
pub(crate) type Owners = std::collections::HashMap<String, Vec<ttx_frame::v1::Owner>>;

pub(crate) fn owners(data: &Path) -> Owners {
    let mut out = Owners::default();
    for seg in host_segments(data) {
        for (id, owner) in owners_in(&seg) {
            out.entry(id).or_default().push(owner);
        }
    }
    out
}

/// The host segments, oldest first.
fn host_segments(data: &Path) -> Vec<PathBuf> {
    let host = data.join("host");
    let mut segs: Vec<PathBuf> = Vec::new();
    for e in fs::read_dir(&host).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            segs.extend(
                fs::read_dir(&p)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path()),
            );
        } else {
            segs.push(p);
        }
    }
    segs.retain(|p| p.extension().is_some_and(|e| e == "seg"));
    segs.sort();
    segs
}

/// One host segment's owner records, each with its recording's id.
fn owners_in(seg: &Path) -> Vec<(String, ttx_frame::v1::Owner)> {
    owners_from(seg, 0).0
}

/// A host segment's owner records from `offset` on, and where the reading stopped: the next
/// frame's offset, for a later call to go on from as the segment grows.
pub(crate) fn owners_from(seg: &Path, offset: u64) -> (Vec<(String, ttx_frame::v1::Owner)>, u64) {
    let mut out = Vec::new();
    let Ok(mut reader) = Reader::open_at(seg, offset) else {
        return (out, offset);
    };
    while let Some(Ok(payload)) = reader.next() {
        if let Ok(ttx_frame::v1::Frame {
            body: Some(Body::Owner(o)),
            ..
        }) = ttx_frame::decode(&payload)
            && let Ok(id) = <[u8; 16]>::try_from(o.id.as_slice())
        {
            out.push((ttx_id::Id::from_bytes(id).to_string(), o));
        }
    }
    (out, reader.offset())
}

/// The directories of `data` that hold recordings, each with a ledger of removals of its
/// own: the daemon reads them all as it starts, as their one writer. A kind's directory
/// not made yet holds none; one that cannot be listed is an error, not an empty answer.
pub fn ledger_parents(data: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut parents = vec![data.join("terminals")];
    for kind in ["runs", "owned"] {
        let users = match fs::read_dir(data.join(kind)) {
            Ok(users) => users,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for user in users {
            let path = user?.path();
            if path.is_dir() {
                parents.push(path);
            }
        }
    }
    Ok(parents)
}

/// Finish deletions a crash interrupted: a run or an observed recording by its tombstone
/// or its ledger line, a managed one by its tombstone alone, whose proxy line a deletion
/// begun again still has to read.
pub fn finish_all(data: &Path) {
    let within = |kind: &str| {
        fs::read_dir(data.join(kind))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
    };
    let recordings = |users: Vec<PathBuf>| {
        users
            .into_iter()
            .flat_map(|u| fs::read_dir(u).into_iter().flatten().flatten())
            .map(|e| e.path())
    };
    let owned =
        recordings(within("owned").collect()).filter(|d| d.join(tombstone::TOMBSTONE).exists());
    let others = recordings(within("runs").collect())
        .chain(within("terminals"))
        .filter(|d| d.is_dir() && tombstone::is_tombstoned(d));
    for d in owned.chain(others) {
        if let Err(e) = tombstone::finish(&d) {
            eprintln!("ttxd: finish deleting {}: {e}", d.display());
        }
    }
}

/// Finish a recording tombstoned before, or, deferred, leave it for the batch's settle: its
/// tombstone may not be on disk yet, and its files must not go before it is.
fn finish_or_defer(dir: &Path, deferred: Option<&mut Vec<PathBuf>>) -> Result<(), String> {
    match deferred {
        Some(later) => {
            later.push(dir.to_owned());
            Ok(())
        }
        None => tombstone::finish(dir).map_err(|e| format!("{}: {e}", dir.display())),
    }
}

/// Which kind of recording a key names, as the store files it, with its user's uid.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// A kernel-observed terminal, under `terminals/`.
    Observed,
    /// A user's run of commands without a terminal, under `runs/<uid>/`.
    Run(u32),
    /// A user's `ttx shell` recording, under `owned/<uid>/`.
    Owned(u32),
}

/// A proxy as a spool claims it: the boot, its pid, and its start.
type Claimed = (String, u32, u64);

/// The proxy the spool at `dir` claims, and whether it is a managed recording's: from its
/// owner file, or else its first frames.
fn spool_proxy(dir: &Path) -> Result<(Option<Claimed>, bool), String> {
    let private =
        crate::owned::private_owner(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let managed = private.is_some();
    let proxy = private
        .map(|owner| (owner.boot, owner.proxy.pid, owner.proxy.start))
        .or_else(|| proxy_of(dir));
    Ok((proxy, managed))
}

/// The pid of `uid`'s `ttx shell` still writing a spool, if that proxy runs. Any process of
/// the owner's at that pid this boot counts (a reused pid only delays a deletion); the boot
/// is the spool's claim, which only its owner could get wrong.
fn shell_pid(proxy: Option<&Claimed>, managed: bool, uid: u32) -> Option<u32> {
    let (boot, pid, start) = proxy?;
    (fs::read_to_string("/proc/sys/kernel/random/boot_id").is_ok_and(|b| b.trim() == boot)
        && crate::live::uid_of(*pid) == Some(uid)
        && (!managed || crate::live::start_ticks(*pid) == Some(*start)))
    .then_some(*pid)
}

/// Whether `uid`'s managed recording at `dir` is still written by its `ttx shell`.
pub(crate) fn shell_running(dir: &Path, uid: u32) -> bool {
    spool_proxy(dir).is_ok_and(|(proxy, managed)| shell_pid(proxy.as_ref(), managed, uid).is_some())
}

/// The boot and proxy pid an owned recording's terminal frame names.
fn proxy_of(dir: &Path) -> Option<(String, u32, u64)> {
    let mut segs: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segs.sort();
    let payload = Reader::open(segs.first()?).ok()?.next()?.ok()?;
    match ttx_frame::decode(&payload).ok()?.body? {
        Body::Terminal(t) => (t.proxy_pid != 0).then_some((t.boot_id, t.proxy_pid, t.proxy_start)),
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
        assert!(
            d.delete(&id, Some(1001), 1001, 7, &|_| false).is_err(),
            "another uid's"
        );
        assert_eq!(
            d.delete(&id, Some(1000), 1000, 7, &|_| false),
            Ok(vec![id.clone()])
        );
        let dir = crate::owned::store_dir(data.path(), 1000).join(&id);
        assert!(tombstone::is_tombstoned(&dir));
        assert!(!dir.join("a.seg").exists());
        // Again: an interrupted one is finished (and its pty looked for again).
        fs::write(dir.join("b.seg"), b"left over").expect("write");
        assert_eq!(d.delete(&id, None, 0, 8, &|_| false), Ok(vec![id.clone()]));
        assert!(!dir.join("b.seg").exists());
        // A ledger line whose tombstone a crash lost: the start leaves the spool, which
        // names its proxy, and the deletion begun again notes that proxy.
        let lost = recording(data.path(), 1000, u32::MAX - 1);
        let dir = crate::owned::store_dir(data.path(), 1000).join(&lost);
        let line = Removal::recording(&lost, 1000, 9);
        removals::append(dir.parent().expect("parent"), &[line], true).expect("ledger");
        finish_all(data.path());
        assert!(dir.join("a.seg").exists());
        assert_eq!(
            d.delete(&lost, Some(1000), 1000, 9, &|_| false),
            Ok(vec![lost.clone()])
        );
        assert!(proxy_noted(&dir).is_some() && !dir.join("a.seg").exists());
    }

    #[test]
    fn a_running_proxy_or_a_decoy_stops_the_deletion() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = Deleter::new(data.path().to_owned());
        // This test process stands in for a live proxy of its own uid.
        let live = recording(data.path(), me(), std::process::id());
        let err = d
            .delete(&live, Some(me()), me(), 7, &|_| false)
            .expect_err("running");
        assert!(err.contains("still running"), "{err}");
        // Root, given an id two uids hold, takes neither.
        let id = recording(data.path(), 1000, u32::MAX - 1);
        let decoy = crate::owned::store_dir(data.path(), 1001).join(&id);
        fs::create_dir_all(&decoy).expect("mkdir");
        let err = d.delete(&id, None, 0, 7, &|_| false).expect_err("decoy");
        assert!(err.contains("more than one uid"), "{err}");
        assert!(
            crate::owned::store_dir(data.path(), 1000)
                .join(&id)
                .join("a.seg")
                .exists()
        );
    }

    /// Owner records in a host segment, as the store writes them at release.
    fn owned_by(data: &Path, records: &[(&str, &[u32], u32, &str)]) {
        let dir = data.join("host").join("b1");
        fs::create_dir_all(&dir).expect("mkdir");
        let mut w = ttx_log::Writer::create(&dir.join(format!("{}.seg", Id::now())), Id::now())
            .expect("host segment");
        for (id, uids, proxy_pid, boot) in records {
            w.append(&ttx_frame::encode(&v1::Frame {
                time: None,
                body: Some(Body::Owner(v1::Owner {
                    id: id.parse::<Id>().expect("id").to_bytes().to_vec(),
                    uids: uids.to_vec(),
                    how: "exec".into(),
                    proxy_pid: *proxy_pid,
                    proxy_start: 0,
                    boot_id: (*boot).into(),
                })),
            }))
            .expect("append");
        }
        w.sync().expect("sync");
    }

    fn observed(data: &Path) -> String {
        let id = Id::now().to_string();
        let d = data.join("terminals").join(&id);
        fs::create_dir_all(&d).expect("mkdir");
        fs::write(d.join("a.seg"), b"screen").expect("write");
        id
    }

    #[test]
    fn an_observed_recording_is_its_sole_owners_to_delete() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = Deleter::new(data.path().to_owned());
        let (mine, was_root, unknown) = (
            observed(data.path()),
            observed(data.path()),
            observed(data.path()),
        );
        owned_by(
            data.path(),
            &[
                (mine.as_str(), &[1000], 0, "b1"),
                (was_root.as_str(), &[0, 1000], 0, "b1"),
            ],
        );
        let none = &|_: &str| false;
        assert_eq!(
            d.delete(&mine, Some(1000), 1000, 7, none),
            Ok(vec![mine.clone()])
        );
        assert!(
            d.delete(&was_root, Some(1000), 1000, 7, none).is_err(),
            "root's once"
        );
        assert!(
            d.delete(&unknown, Some(1000), 1000, 7, none).is_err(),
            "no owner record"
        );
        assert!(d.delete(&unknown, Some(1001), 1001, 7, none).is_err());
        let live = &|t: &str| t == unknown;
        assert!(
            d.delete(&unknown, None, 0, 7, live).is_err(),
            "still open, even for root"
        );
        assert_eq!(
            d.delete(&unknown, None, 0, 7, none),
            Ok(vec![unknown.clone()])
        );
        assert!(
            !data
                .path()
                .join("terminals")
                .join(&mine)
                .join("a.seg")
                .exists()
        );
    }

    #[test]
    fn an_owned_recording_takes_its_ptys_recording_by_the_daemons_records() {
        let data = tempfile::tempdir().expect("tempdir");
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .expect("boot")
            .trim()
            .to_owned();
        let id = recording(data.path(), 1000, u32::MAX - 1);
        let (twin, others, live) = (
            observed(data.path()),
            observed(data.path()),
            observed(data.path()),
        );
        owned_by(
            data.path(),
            &[
                (twin.as_str(), &[1000], u32::MAX - 1, boot.as_str()),
                // Another uid's terminal under that proxy pid: not taken.
                (others.as_str(), &[1001], u32::MAX - 1, boot.as_str()),
                (live.as_str(), &[1000], u32::MAX - 1, boot.as_str()),
            ],
        );
        let d = Deleter::new(data.path().to_owned());
        let is_live = |t: &str| t == live;
        let mut got = d
            .delete(&id, Some(1000), 1000, 7, &is_live)
            .expect("delete");
        got.sort();
        let mut want = vec![id.clone(), twin.clone()];
        want.sort();
        assert_eq!(got, want);
        assert!(
            data.path()
                .join("terminals")
                .join(&others)
                .join("a.seg")
                .exists()
        );
        assert!(
            data.path()
                .join("terminals")
                .join(&live)
                .join("a.seg")
                .exists()
        );
    }

    #[test]
    fn a_run_is_deleted_by_its_user_or_root_and_by_no_one_else() {
        let data = tempfile::tempdir().expect("tempdir");
        let deleter = Deleter::new(data.path().to_path_buf());
        let run = |uid: u32| {
            let id = Id::now().to_string();
            let dir = data.path().join("runs").join(uid.to_string()).join(&id);
            fs::create_dir_all(&dir).expect("run");
            fs::write(dir.join("a.seg"), b"cargo test").expect("segment");
            let text = data
                .path()
                .join("text/runs")
                .join(uid.to_string())
                .join(&id);
            fs::create_dir_all(&text).expect("text");
            fs::write(text.join("a.seg"), b"derived").expect("text");
            (id, dir, text)
        };
        let (mine, dir, text) = run(1000);
        let (theirs, their_dir, _) = run(1001);
        // Another user's run is not there for this one to delete.
        assert!(
            deleter
                .delete(&theirs, Some(1000), 1000, 1, &|_| false)
                .is_err()
        );
        assert!(their_dir.join("a.seg").is_file());
        assert_eq!(
            deleter.delete(&mine, Some(1000), 1000, 1, &|_| false),
            Ok(vec![mine.clone()])
        );
        assert!(tombstone::is_tombstoned(&dir) && !dir.join("a.seg").exists() && !text.exists());
        // Again, it is already gone; root deletes anyone's.
        assert_eq!(
            deleter.delete(&mine, Some(1000), 1000, 2, &|_| false),
            Ok(vec![])
        );
        assert_eq!(
            deleter.delete(&theirs, None, 0, 3, &|_| false),
            Ok(vec![theirs.clone()])
        );
        assert!(tombstone::is_tombstoned(&their_dir));
        // The ledger beside it says so with the tombstone and the directory gone.
        fs::remove_dir_all(&their_dir).expect("remove");
        assert!(tombstone::is_tombstoned(&their_dir));
        let ledger = fs::read(their_dir.with_file_name(removals::LEDGER)).expect("ledger");
        assert_eq!(
            removals::decode(&ledger).0,
            [Removal::recording(&theirs, 0, 3)]
        );
        // A crash between the tombstone and the removal is finished at the next start; and
        // one that kept the ledger's line and lost the tombstone.
        let (_, crashed, _) = run(1000);
        fs::write(crashed.join(tombstone::TOMBSTONE), b"deleted\n").expect("tombstone");
        let (lost, noted, _) = run(1000);
        let line = Removal::recording(&lost, 1000, 4);
        removals::append(noted.parent().expect("parent"), &[line], true).expect("ledger");
        finish_all(data.path());
        assert!(!crashed.join("a.seg").exists() && !noted.join("a.seg").exists());
    }

    #[test]
    fn a_pty_twin_of_another_process_at_the_same_pid_is_not_taken() {
        let data = tempfile::tempdir().expect("tempdir");
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .expect("boot")
            .trim()
            .to_owned();
        // The spool's proxy started at tick 600.
        let id = Id::now().to_string();
        let d = crate::owned::store_dir(data.path(), 1000).join(&id);
        fs::create_dir_all(&d).expect("mkdir");
        let mut w = ttx_log::Writer::create(&d.join("a.seg"), Id::now()).expect("segment");
        w.append(&ttx_frame::encode(&v1::Frame {
            time: None,
            body: Some(Body::Terminal(v1::Terminal {
                boot_id: boot.clone(),
                proxy_pid: u32::MAX - 1,
                proxy_start: 600,
                ..Default::default()
            })),
        }))
        .expect("append");
        w.sync().expect("sync");
        // An observed pty whose proxy had that pid but started at 500.
        let twin = observed(data.path());
        let host = data.path().join("host").join("b1");
        fs::create_dir_all(&host).expect("mkdir");
        let mut h = ttx_log::Writer::create(&host.join(format!("{}.seg", Id::now())), Id::now())
            .expect("host");
        h.append(&ttx_frame::encode(&v1::Frame {
            time: None,
            body: Some(Body::Owner(v1::Owner {
                id: twin.parse::<Id>().expect("id").to_bytes().to_vec(),
                uids: vec![1000],
                how: "exec".into(),
                proxy_pid: u32::MAX - 1,
                boot_id: boot,
                proxy_start: 500,
            })),
        }))
        .expect("append");
        h.sync().expect("sync");
        let d = Deleter::new(data.path().to_owned());
        assert_eq!(
            d.delete(&id, Some(1000), 1000, 7, &|_| false),
            Ok(vec![id.clone()])
        );
        assert!(
            data.path()
                .join("terminals")
                .join(&twin)
                .join("a.seg")
                .exists()
        );
    }
    #[test]
    fn deleting_by_kind_takes_only_the_recording_the_key_names() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = Deleter::new(data.path().to_owned());
        let records = Owners::default();
        // An owned id planted to match another user's run and an observed recording.
        let id = recording(data.path(), 1000, u32::MAX - 1);
        let run = data.path().join("runs/2000").join(&id);
        let observed = data.path().join("terminals").join(&id);
        for dir in [&run, &observed] {
            fs::create_dir_all(dir).expect("mkdir");
            fs::write(dir.join("a.seg"), b"x").expect("segment");
        }
        // Another user's run, asked for as 1000's: refused.
        let err = d
            .delete_kind(
                Kind::Run(2000),
                &id,
                Some(1000),
                1000,
                7,
                &|_| false,
                &records,
                None,
            )
            .expect_err("not theirs");
        assert!(err.contains("no recording"), "{err}");
        // Root deleting the owned key takes that one alone.
        assert_eq!(
            d.delete_kind(
                Kind::Owned(1000),
                &id,
                None,
                0,
                7,
                &|_| false,
                &records,
                None
            ),
            Ok(vec![id.clone()])
        );
        assert!(tombstone::is_tombstoned(
            &crate::owned::store_dir(data.path(), 1000).join(&id)
        ));
        assert!(run.join("a.seg").exists() && !tombstone::is_tombstoned(&run));
        assert!(observed.join("a.seg").exists() && !tombstone::is_tombstoned(&observed));
        // And the run key takes the run alone; deferred, its files stay until it is settled.
        let mut deferred = Vec::new();
        assert_eq!(
            d.delete_kind(
                Kind::Run(2000),
                &id,
                None,
                0,
                7,
                &|_| false,
                &records,
                Some(&mut deferred),
            ),
            Ok(vec![id.clone()])
        );
        assert!(tombstone::is_tombstoned(&run) && !tombstone::is_tombstoned(&observed));
        assert_eq!(deferred, std::slice::from_ref(&run));
        assert!(run.join("a.seg").exists(), "left for settle");
        d.settle(&d.batch().expect("store"), &deferred)
            .expect("settle");
        assert!(!run.join("a.seg").exists() && tombstone::is_tombstoned(&run));
        assert!(observed.join("a.seg").exists());
    }
}
