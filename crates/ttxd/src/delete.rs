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
//!
//! A managed recording's directory stays, with its tombstone: its id is the user's own
//! naming, and a spool could bring it back. A run's and an observed recording's directory
//! does not (POSITIONS P13): the line in the ledger of removals beside it is what says it
//! was deleted, and [`sweep`] removes, a piece at a time, the tombstoned directories an
//! older daemon kept and whatever a crash or a late writer leaves of a deleted one.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ttx_frame::v1::frame::Body;
use ttx_log::Reader;
use ttx_log::piped;
use ttx_log::removals::{self, Removal};
use ttx_log::tombstone;

use crate::server::try_owners_cached;

pub struct Deleter {
    data: PathBuf,
    /// Held by each mirror pass.
    pub mirror: Arc<Mutex<()>>,
}

/// What is said of run `id` of `uid` where its ledger says retention took it whole; none
/// where it has no line there. For whoever may read that user's runs.
pub(crate) fn expired_run(data: &Path, uid: u32, id: &str) -> Option<String> {
    let parent = data.join("runs").join(uid.to_string());
    let at = ttx_log::expired::find(&parent, id).ok().flatten()?;
    Some(format!(
        "recording {id} expired on {}: nothing of it is kept",
        &ttx_api::rfc3339(at)[..10]
    ))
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
        // A deleted one has no directory, and is still found: deleting it again is no error.
        let there = |dir: &Path| dir.is_dir() || tombstone::is_tombstoned(dir);
        let observed = self.data.join("terminals").join(id);
        if there(&observed) {
            // Refused before the host is read, which a live one would waste.
            if is_live(id) {
                return Err(format!("{id} is still open: delete it once it ends"));
            }
            // Whose it was matters only to a user, and only while it is not deleted yet.
            let records = if owner.is_none() || tombstone::is_tombstoned(&observed) {
                Arc::default()
            } else {
                try_owners_cached(&self.data).map_err(|e| {
                    eprintln!("ttxd: delete {id}: read the owner records: {e}");
                    format!("cannot verify whose {id} is: root may delete it")
                })?
            };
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
            .find(|dir| there(dir));
        if let Some(dir) = run {
            return self.delete_run(&dir, id, by, now_ns, None);
        }
        let missing = || self.missing(&users, id);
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
        // Read before the lock, which capture's mirror waits on too. Its owner may delete it
        // whatever the host log is like: with no records only its pty's recording stays, as
        // one not recorded yet does, and asking again looks for it again.
        let records = try_owners_cached(&self.data).unwrap_or_else(|e| {
            eprintln!("ttxd: delete {id}: its pty's recording is not looked for: {e}");
            Arc::default()
        });
        self.delete_owned(&dir, uid, id, by, now_ns, is_live, &records, None)
    }

    /// Remove what command `cid` of the run `id` of `uid` wrote (POSITIONS P21's `output`),
    /// and nothing else of it, as `by`. Its kept output goes, its expiry markers with it,
    /// and the run's derived text, which the indexer makes again from the run without it.
    /// The ledger says what was removed, and where the command starts, before any of it
    /// goes: from then no reader gives that output, whatever a crash leaves of it, and
    /// asking again finishes the removal.
    ///
    /// Only for a run nothing of which has expired. Where a segment has, or another
    /// command's output, the derived text is the only copy of it, and one command's
    /// output cannot be cut out of that yet: the run is deleted whole instead.
    pub fn remove_output(
        &self,
        id: &str,
        cid: u64,
        uid: u32,
        by: u32,
        now_ns: u64,
    ) -> Result<(), String> {
        let dir = self.data.join("runs").join(uid.to_string()).join(id);
        let text = self.data.join("text/runs").join(uid.to_string()).join(id);
        if !tombstone::no_links(&self.data, &dir) || !tombstone::no_links(&self.data, &text) {
            return Err(format!("{id}: a link in the path"));
        }
        // Not while retention is expiring its segments or its output.
        let _pass = self
            .mirror
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !dir.is_dir() || tombstone::is_tombstoned(&dir) {
            return Err(format!("no run {id} of yours in the store"));
        }
        let failed = |e: io::Error| format!("{id}: {e}");
        let outputs = [0, 1].map(|slot| piped::path(&dir, cid, slot));
        let own: Vec<PathBuf> = outputs
            .iter()
            .map(|out| tombstone::expired_marker(out))
            .collect();
        let expired = |within: &Path| {
            fs::read_dir(within)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .any(|path| {
                    path.extension().is_some_and(|x| x == "expired") && !own.contains(&path)
                })
        };
        // What its pack holds of it, which no listing of the directory shows.
        let packed = ttx_log::packs::packed(&dir).map_err(|e| format!("{id}: {e}"))?;
        if expired(&dir) || expired(&text) || packed.iter().any(|o| o.expired && o.cid != cid) {
            return Err(format!(
                "part of {id} has expired, and is kept only as text that one command's output \
                 cannot be cut out of yet: delete the run instead"
            ));
        }
        let Some(from) = command_start(&dir, cid) else {
            return Err(format!("{id} holds no command {cid}"));
        };
        // Begun before, and cut short: finished now, whatever is left of it. The capture
        // side keeps nothing more of the command once the ledger has its line.
        let begun = removals::removed_from(&dir, cid);
        // One still written to would be made again by the next of its bytes.
        if !begun
            && outputs.iter().any(|out| {
                out.try_exists().unwrap_or(true) && !crate::retention_policy::output_done(out)
            })
        {
            return Err(format!(
                "command {cid} of {id} is still writing: remove what it wrote once it ends"
            ));
        }
        if !begun
            && !outputs.iter().chain(&own).any(|path| path.exists())
            && !packed.iter().any(|o| o.cid == cid)
        {
            return Err(format!("nothing command {cid} of {id} wrote is kept"));
        }
        let Some((parent, name)) = place(&dir) else {
            return Err(format!("{id}: not a run"));
        };
        if !begun {
            let removal = Removal::output(name, cid, from, by, now_ns);
            removals::append(parent, &[removal], true).map_err(failed)?;
        }
        // The text before the files: an indexer that finds the files gone finds this gone.
        match fs::remove_dir_all(&text) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
            _ => {}
        }
        // Both, looked for or not: the capture side may have made one since.
        for file in outputs.iter().chain(&own) {
            match fs::remove_file(file) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
                _ => {}
            }
        }
        ttx_log::packs::remove(&dir, Some(cid)).map_err(failed)?;
        fs::File::open(&dir)
            .and_then(|dir| dir.sync_all())
            .map_err(failed)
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
        let missing = || match kind {
            Kind::Run(uid) if owner.is_none_or(|o| o == uid) => self.missing(&[uid], id),
            _ => self.missing(&[], id),
        };
        let dir = match kind {
            Kind::Observed => self.data.join("terminals").join(id),
            Kind::Run(uid) | Kind::Owned(uid) if owner.is_some_and(|o| o != uid) => {
                return Err(missing());
            }
            Kind::Run(uid) => self.data.join("runs").join(uid.to_string()).join(id),
            Kind::Owned(uid) => crate::owned::store_dir(&self.data, uid).join(id),
        };
        if !dir.is_dir() && !tombstone::is_tombstoned(&dir) {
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
    /// A crash before the end leaves what [`finish_all`] completes at the next start (a
    /// managed recording's tombstone) or [`sweep`] within minutes of it (a run's or an
    /// observed recording's directory, which its ledger line already says is deleted).
    /// Every directory is tried; the failures are said together.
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
                if let Err(e) = self.empty(dir) {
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
            self.finish_or_defer(dir, deferred)?;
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
        // again from the start, proxy and all. So is one whose tombstone is empty, by what is
        // left of the spool.
        let proxy = if tombstone::is_noted(dir) {
            // Deleted before: finish it, and look again for its pty's
            // recording (it may have ended, or been recorded, since).
            self.finish_or_defer(dir, deferred.as_deref_mut())?;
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
            let noted = proxy.as_ref().map(proxy_line).unwrap_or_default();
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
            self.finish_or_defer(dir, deferred)?;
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

    /// What is said of `id` when nothing by that name is found: that it expired, where the
    /// ledger of one of `users`, those whose runs the caller may delete, says retention
    /// took it whole (P94); else that there is none.
    fn missing(&self, users: &[u32], id: &str) -> String {
        users
            .iter()
            .find_map(|uid| expired_run(&self.data, *uid, id))
            .unwrap_or_else(|| format!("no recording {id} of yours in the store"))
    }

    /// Whether a deleted recording's directory stays, holding its tombstone: a managed
    /// one's, whose id the user named.
    fn keeps_directory(&self, dir: &Path) -> bool {
        dir.starts_with(self.data.join("owned"))
    }

    /// Take what a deleted recording still holds, without waiting for the disk: a managed
    /// one's files, its tombstone staying; a run's or an observed one's whole directory.
    /// One already gone is done.
    fn empty(&self, dir: &Path) -> io::Result<()> {
        // A run's ended outputs are in its pack, not its directory. A pack that cannot be
        // written stops nothing else going, and is said after: asking again, and retention's
        // pass by the ledger, take the rows.
        // shortcut: a transaction for each run; a batch of many runs of one hour pays a
        // sync each. Group a batch's runs by pack if large prunes are slow.
        let packed = ttx_log::packs::remove(dir, None);
        let emptied = if self.keeps_directory(dir) {
            tombstone::clear(dir).map(drop)
        } else {
            fs::remove_dir_all(dir)
        };
        match emptied {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => packed,
        }
    }

    /// [`empty`](Deleter::empty) a deleted recording, and wait for the disk.
    fn finish(&self, dir: &Path) -> io::Result<()> {
        if self.keeps_directory(dir) {
            return tombstone::finish(dir);
        }
        self.empty(dir)?;
        match dir.parent() {
            Some(parent) => fs::File::open(parent)?.sync_all(),
            None => Ok(()),
        }
    }

    /// Finish a recording deleted before, or, deferred, leave it for the batch's settle:
    /// its removal may not be on disk yet, and its files must not go before it is. One
    /// deleted by an older daemon's tombstone alone gets its ledger line first: with its
    /// directory gone, nothing else would say it was deleted.
    fn finish_or_defer(
        &self,
        dir: &Path,
        deferred: Option<&mut Vec<PathBuf>>,
    ) -> Result<(), String> {
        let failed = |e: io::Error| format!("{}: {e}", dir.display());
        if !self.keeps_directory(dir)
            && !removals::removed(dir)
            && let Some((parent, name)) = place(dir)
        {
            removals::append(parent, &[noted(dir, name)], deferred.is_none()).map_err(failed)?;
        }
        match deferred {
            Some(later) => {
                later.push(dir.to_owned());
                Ok(())
            }
            None => self.finish(dir).map_err(failed),
        }
    }

    /// Delete a recording directory, by `by` at `now_ns`: note its removal in the ledger
    /// beside it, take its files, and remove its derived text (not left to the indexer,
    /// which may not run; it forgets it from the root index). A managed recording is
    /// tombstoned first, `proxy` its tombstone's line for its proxy, which the ledger does
    /// not carry; a run or an observed recording gets no tombstone and keeps no directory.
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
        let failed = |e: io::Error| format!("{}: {e}", dir.display());
        let Some((parent, name)) = place(dir) else {
            return Err(format!("{}: not a recording", dir.display()));
        };
        let removal = Removal::recording(name, by, now_ns);
        let sync = deferred.is_none();
        if self.keeps_directory(dir) {
            let begun = dir.join(tombstone::TOMBSTONE).exists();
            let note = format!("deleted by uid {by} at {now_ns}\n{proxy}");
            tombstone::mark(dir, &note).map_err(failed)?;
            // The note and its name first: a ledger line on the disk without them would
            // have the next start empty the directory with the proxy's line unread.
            let noted = if sync { flush_note(dir) } else { Ok(()) };
            if let Err(e) = noted.and_then(|()| removals::append(parent, &[removal], sync)) {
                // Not deleted, so not to be read as deleted: asked again, it is done from
                // the start.
                if !begun {
                    let _ = fs::remove_file(dir.join(tombstone::TOMBSTONE));
                }
                return Err(failed(e));
            }
        } else {
            removals::append(parent, &[removal], sync).map_err(failed)?;
        }
        match deferred {
            None => self.finish(dir).map_err(failed)?,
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

/// Wait until the tombstone in `dir`, and its name, are on the disk.
fn flush_note(dir: &Path) -> io::Result<()> {
    fs::File::open(dir.join(tombstone::TOMBSTONE))?.sync_all()?;
    fs::File::open(dir)?.sync_all()
}

/// Whether an owner record names `uid` and no one else.
pub(crate) fn sole(o: &ttx_frame::v1::Owner, uid: u32) -> bool {
    !o.uids.is_empty() && o.uids.iter().all(|&u| u == uid)
}

/// The proxy a deletion's tombstone noted.
fn proxy_noted(dir: &Path) -> Option<(String, u32, u64)> {
    let note = fs::read_to_string(dir.join(tombstone::TOMBSTONE)).ok()?;
    let mut proxies = note.lines().filter_map(|l| l.strip_prefix("proxy "));
    let line = proxies.next()?;
    if proxies.next().is_some() {
        return None;
    }
    let mut fields = line.split_ascii_whitespace();
    let pid = fields.next()?.parse().ok()?;
    if pid == 0 || fields.next()? != "boot" {
        return None;
    }
    let boot = fields.next()?;

    // Only the old format omits the start. Corrupt evidence must never
    // turn into permission to match by boot and PID alone.
    let start = match fields.next() {
        None => 0,
        Some("start") => fields.next()?.parse().ok()?,
        _ => return None,
    };
    fields
        .next()
        .is_none()
        .then(|| (boot.to_owned(), pid, start))
}

/// Owner records by recording id.
pub(crate) type Owners = std::collections::HashMap<String, Vec<ttx_frame::v1::Owner>>;

/// One owner record with the canonical id of its recording.
pub(crate) type OwnerRecord = (String, ttx_frame::v1::Owner);

/// Enumerate host segments in order. A missing host log is an empty store,
/// but a partial listing could omit a conflicting owner.
pub(crate) fn host_segments(data: &Path) -> io::Result<Vec<PathBuf>> {
    let host = data.join("host");
    let mut stack = vec![host.clone()];
    let mut segs = Vec::new();
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Err(e) if dir == host && e.kind() == io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "seg") {
                segs.push(path);
            }
        }
    }
    segs.sort();
    Ok(segs)
}

/// Read owners from a frame boundary. A writer's unfinished tail will be
/// retried from that boundary. Other read failures invalidate the scan.
pub(crate) fn owners_from(
    seg: &Path,
    offset: u64,
) -> Result<(Vec<OwnerRecord>, u64), ttx_log::ReadError> {
    let mut out = Vec::new();
    let mut reader = Reader::open_at(seg, offset)?;
    let mut payload = Vec::new();
    while let Some(frame) = reader.next_into(&mut payload) {
        match frame {
            Err(ttx_log::ReadError::Truncated { .. }) => break,
            frame => frame?,
        }

        // The length-delimited Frame.owner field (17) starts with 0x8a,
        // even in a non-minimal varint. Only rule out impossible frames:
        // the full decoder still resolves nested fields and oneof order.
        if !payload.contains(&0x8a) {
            continue;
        }
        if let Ok(ttx_frame::v1::Frame {
            body: Some(Body::Owner(o)),
            ..
        }) = ttx_frame::decode(&payload)
            && let Ok(id) = <[u8; 16]>::try_from(o.id.as_slice())
        {
            out.push((ttx_id::Id::from_bytes(id).to_string(), o));
        }
    }
    Ok((out, reader.offset()))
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

/// Fill in an empty tombstone (a crash, or an older daemon on a full disk, left it) with the
/// proxy that the spool still names, before its files go: a deletion asked again finds the
/// pty's recording by it. One that names none, or cannot be read, is left empty.
fn note_proxy(dir: &Path) -> io::Result<()> {
    if tombstone::is_noted(dir) {
        return Ok(());
    }
    let Ok((Some(proxy), _)) = spool_proxy(dir) else {
        return Ok(());
    };
    tombstone::mark(dir, &format!("deleted\n{}", proxy_line(&proxy)))?;
    flush_note(dir)
}

/// A tombstone's line for the proxy that wrote the recording, which [`proxy_noted`] reads.
fn proxy_line((boot, pid, start): &Claimed) -> String {
    format!("proxy {pid} boot {boot} start {start}\n")
}

/// Finish the deletions of managed recordings a crash interrupted, by their tombstones
/// (whose proxy line a deletion begun again still has to read). Runs and observed
/// recordings are not walked at a start: [`sweep`] finishes theirs.
pub fn finish_all(data: &Path) {
    let users = fs::read_dir(data.join("owned"))
        .into_iter()
        .flatten()
        .flatten();
    let tombstoned = users
        .flat_map(|u| fs::read_dir(u.path()).into_iter().flatten().flatten())
        .map(|e| e.path())
        .filter(|d| d.join(tombstone::TOMBSTONE).exists());
    for d in tombstoned {
        if let Err(e) = note_proxy(&d).and_then(|()| tombstone::finish(&d)) {
            eprintln!("ttxd: finish deleting {}: {e}", d.display());
        }
    }
}

/// The most directories one piece of [`sweep`] removes, and how long it may take over
/// them (the user's choice, 2026-11-27): the count bounds its work where the disk is
/// fast, the time where it is slow.
pub const SWEEP_MOST: usize = 2000;
pub const SWEEP_WITHIN: Duration = Duration::from_millis(50);

/// One piece of clean-up: remove up to `most` of `deleted`, the directories of runs and
/// observed recordings that are deleted and still there, stopping once `within` has
/// passed. They are what an older daemon kept for its tombstones, what a crash left of a
/// deletion, and what a late writer made again. Those the ledger already names go first
/// (a deletion cut short, which still holds bytes), told from memory: nothing is asked
/// of the disk to choose the piece. Each ledger of the piece is on the disk before a
/// directory it names goes, with a line added for one deleted by its tombstone alone.
///
/// For the caller that holds the deleter's lock, off the capture path. How many went;
/// every directory of the piece is tried until the time is up, and the first failure is
/// the answer.
pub fn sweep(deleted: &[PathBuf], most: usize, within: Duration) -> io::Result<usize> {
    let began = Instant::now();
    let (named, tombstoned): (Vec<&PathBuf>, Vec<&PathBuf>) =
        deleted.iter().partition(|dir| removals::removed(dir));
    let chosen: Vec<&PathBuf> = named
        .iter()
        .chain(&tombstoned)
        .take(most)
        .copied()
        .collect();
    let (named, tombstoned) = chosen.split_at(named.len().min(chosen.len()));
    let (mut gone, mut failure) = (0, None);
    // Always one, however long the ledger took: a slow disk still makes progress.
    let over = |gone: usize| gone != 0 && began.elapsed() >= within;
    // The named of every parent before any other's tombstoned.
    'pieces: for half in [named, tombstoned] {
        let mut pieces: BTreeMap<&Path, (Vec<Removal>, Vec<&Path>)> = BTreeMap::new();
        for dir in half {
            // One whose name the ledger could not carry is left: never removed unnoted.
            let Some((parent, name)) = place(dir) else {
                continue;
            };
            let (lines, dirs) = pieces.entry(parent).or_default();
            if !removals::removed(dir) {
                lines.push(noted(dir, name));
            }
            dirs.push(dir);
        }
        for (parent, (lines, dirs)) in &pieces {
            // Time up: no other parent's ledger or directory is flushed for nothing.
            if over(gone) {
                break 'pieces;
            }
            // Flushed even with nothing to add: a batch's line may be in the ledger unflushed.
            if let Err(e) = removals::append(parent, lines, true) {
                failure.get_or_insert(e);
                continue;
            }
            for dir in dirs {
                if over(gone) {
                    break;
                }
                match fs::remove_dir_all(dir) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        failure.get_or_insert(e);
                    }
                    _ => gone += 1,
                }
            }
            if let Err(e) = fs::File::open(parent).and_then(|parent| parent.sync_all()) {
                failure.get_or_insert(e);
            }
        }
    }
    failure.map_or(Ok(gone), Err)
}

/// Where command `cid` starts in the run at `dir`: the segment and offset of its first
/// argument frame, which its output's text is known by.
fn command_start(dir: &Path, cid: u64) -> Option<([u8; 16], u64)> {
    let mut segments: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "seg"))
        .collect();
    segments.sort();
    let mut payload = Vec::new();
    for segment in segments {
        let (Some(id), Ok(mut reader)) = (ttx_log::segment_id(&segment), Reader::open(&segment))
        else {
            continue;
        };
        loop {
            let at = reader.offset();
            let Some(Ok(())) = reader.next_into(&mut payload) else {
                break;
            };
            if let Ok(ttx_frame::v1::Frame {
                body: Some(Body::Args(args)),
                ..
            }) = ttx_frame::decode(&payload)
                && args.cid == cid
            {
                return Some((id.to_bytes(), at));
            }
        }
    }
    None
}

/// The directory a recording is in, and its name there.
fn place(dir: &Path) -> Option<(&Path, &str)> {
    Some((dir.parent()?, dir.file_name()?.to_str()?))
}

/// The ledger's line for a directory deleted by its tombstone alone: who and when as the
/// tombstone's note says, or, where it does not, no one and when the tombstone was made.
fn noted(dir: &Path, name: &str) -> Removal {
    let tombstone = dir.join(tombstone::TOMBSTONE);
    let said = fs::read_to_string(&tombstone).ok().and_then(|note| {
        let (by, at) = note
            .lines()
            .next()?
            .strip_prefix("deleted by uid ")?
            .split_once(" at ")?;
        Some((by.parse().ok()?, at.parse().ok()?))
    });
    let (by, at) = said.unwrap_or_else(|| {
        let made = fs::metadata(&tombstone)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| at.duration_since(SystemTime::UNIX_EPOCH).ok());
        (u32::MAX, made.map_or(0, |d| d.as_nanos() as u64))
    });
    Removal::recording(name, by, at)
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
    fn a_run_that_expired_whole_is_said_to_have_expired_to_those_who_could_delete_it() {
        let data = tempfile::tempdir().unwrap();
        let runs = data.path().join("runs/1000");
        fs::create_dir_all(&runs).unwrap();
        let id = Id::now().to_string();
        // 2026-12-20 00:00:00 UTC.
        ttx_log::expired::append(&runs, &[&id], 1_797_724_800 * 1_000_000_000).unwrap();
        let d = Deleter::new(data.path().to_owned());
        let said = |owner, by| d.delete(&id, owner, by, 7, &|_| false).unwrap_err();
        let expired = format!("recording {id} expired on 2026-12-20: nothing of it is kept");
        assert_eq!(said(Some(1000), 1000), expired);
        assert_eq!(said(None, 0), expired);
        assert_eq!(
            said(Some(1001), 1001),
            format!("no recording {id} of yours in the store")
        );
    }

    #[test]
    fn only_valid_proxy_notes_can_link_an_observed_recording() {
        let data = tempfile::tempdir().unwrap();
        let read = |line| {
            fs::write(data.path().join(tombstone::TOMBSTONE), line).unwrap();
            proxy_noted(data.path())
        };
        assert_eq!(
            read("proxy 77 boot boot-a"),
            Some(("boot-a".to_owned(), 77, 0))
        );
        assert_eq!(
            read("proxy 77 boot boot-a start 0"),
            Some(("boot-a".to_owned(), 77, 0))
        );
        assert_eq!(
            read("proxy 77 boot boot-a start 1234\n"),
            Some(("boot-a".to_owned(), 77, 1234))
        );
        for line in [
            "proxy 0 boot boot-a",
            "proxy 77 boot ",
            "proxy 77 boot boot-a start bad",
            "proxy 77 boot boot-a start ",
            "proxy 77 boot boot-a start 1234 extra",
            "proxy 77 boot boot-a start 1234\nproxy 88 boot boot-a start 5678",
        ] {
            assert_eq!(read(line), None, "{line}");
        }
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
    fn replacing_a_segment_at_the_same_size_invalidates_cached_owners() {
        let data = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let id = Id::now().to_string();
        owned_by(data.path(), &[(&id, &[1000], 7, "boot")]);
        owned_by(other.path(), &[(&id, &[1001], 7, "boot")]);
        let path = host_segments(data.path()).unwrap().pop().unwrap();
        let replacement = host_segments(other.path()).unwrap().pop().unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            fs::metadata(&replacement).unwrap().len()
        );
        let first = try_owners_cached(data.path()).unwrap();
        assert_eq!(first[&id][0].uids, [1000]);
        fs::rename(replacement, path).unwrap();
        let second = try_owners_cached(data.path()).unwrap();
        assert_eq!(second[&id].len(), 1);
        assert_eq!(second[&id][0].uids, [1001]);
        assert_eq!(first[&id][0].uids, [1000]);
    }

    #[test]
    fn scanning_owners_preserves_protobuf_field_order_and_nonminimal_keys() {
        let store = tempfile::tempdir().unwrap();
        let path = store.path().join("host.seg");
        let id = Id::from_u128(1);
        let owner = v1::Owner {
            id: id.to_bytes().to_vec(),
            uids: vec![1000],
            ..Default::default()
        };
        let encoded = ttx_frame::encode(&v1::Frame {
            time: None,
            body: Some(Body::Owner(owner.clone())),
        });
        assert_eq!(&encoded[..2], &[0x8a, 0x01], "Frame.owner wire key");
        let mut writer = ttx_log::Writer::create(&path, id).unwrap();

        // An empty marker replaces a preceding owner in the oneof. An owner
        // inside an unknown length-delimited field isn't a top-level owner.
        let marker = [0x6a, 0];
        writer
            .append(&[encoded.as_slice(), &marker].concat())
            .unwrap();
        let nested = [0xaa, 0x01, u8::try_from(encoded.len()).unwrap()];
        writer
            .append(&[nested.as_slice(), &encoded].concat())
            .unwrap();

        // Same field, longer key, following another body.
        let key = [0x8a, 0x81, 0x00];
        writer
            .append(&[marker.as_slice(), &key, &encoded[2..]].concat())
            .unwrap();
        writer.flush().unwrap();
        let (records, at) = owners_from(&path, 0).unwrap();
        assert_eq!(records, [(id.to_string(), owner.clone())]);

        // A torn owner is retried from the previous boundary exactly once.
        writer.append(&encoded).unwrap();
        writer.flush().unwrap();
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(owners_from(&path, at).unwrap(), (Vec::new(), at));
        fs::write(&path, &bytes).unwrap();
        let (records, end) = owners_from(&path, at).unwrap();
        assert_eq!(records, [(id.to_string(), owner)]);
        assert_eq!(owners_from(&path, end).unwrap(), (Vec::new(), end));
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
    fn a_deletion_goes_by_owner_records_written_since_the_last_look() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = Deleter::new(data.path().to_owned());
        let (id, late) = (observed(data.path()), observed(data.path()));
        owned_by(data.path(), &[(&id, &[1000], 0, "b1")]);
        let seen = try_owners_cached(data.path()).expect("records");
        assert!(seen.contains_key(&id) && !seen.contains_key(&late));
        // One that takes the right away, and one that gives it.
        owned_by(
            data.path(),
            &[(&id, &[1001], 0, "b1"), (&late, &[1000], 0, "b1")],
        );
        d.delete(&id, Some(1000), 1000, 7, &|_| false)
            .expect_err("no longer theirs alone");
        assert_eq!(
            d.delete(&late, Some(1000), 1000, 7, &|_| false),
            Ok(vec![late.clone()])
        );
    }

    #[test]
    fn an_unreadable_host_log_stops_a_users_deletion_of_a_terminal_and_no_other() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = Deleter::new(data.path().to_owned());
        let (id, other) = (observed(data.path()), observed(data.path()));
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot");
        let managed = recording(data.path(), 1000, u32::MAX - 1);
        let twin = observed(data.path());
        owned_by(
            data.path(),
            &[
                (&id, &[1000], 0, "b1"),
                (&other, &[1000], 0, "b1"),
                (&twin, &[1000], u32::MAX - 1, boot.trim()),
            ],
        );
        try_owners_cached(data.path()).expect("records");
        let damaged = data.path().join("host/b1/damaged.seg");
        fs::write(&damaged, b"not a segment, though as long as a header is").expect("write");
        let mine = |id: &str| d.delete(id, Some(1000), 1000, 7, &|_| false);

        // Not even by the records read before, which the damaged segment may contradict.
        let said = mine(&id).expect_err("cannot tell whose");
        assert!(said.contains("cannot verify"), "{said}");
        assert!(data.path().join("terminals").join(&id).is_dir());
        assert_eq!(mine(&managed), Ok(vec![managed.clone()]));
        assert!(data.path().join("terminals").join(&twin).is_dir());
        assert_eq!(
            d.delete(&other, None, 0, 7, &|_| false),
            Ok(vec![other.clone()])
        );
        assert_eq!(mine(&other), Ok(vec![]), "deleted already");

        fs::remove_file(&damaged).expect("remove");
        assert_eq!(mine(&id), Ok(vec![id.clone()]));
        assert_eq!(mine(&managed), Ok(vec![managed.clone(), twin.clone()]));
        assert!(!data.path().join("terminals").join(&twin).exists());
    }

    #[test]
    fn an_owned_recording_takes_its_ptys_recording_by_the_daemons_records() {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .expect("boot")
            .trim()
            .to_owned();
        // Never deleted; an older daemon's try on a full disk, whose tombstone names no
        // proxy; and that with a start of the daemon since, which takes the spool's files.
        for (empty_tombstone, started) in [(false, false), (true, false), (true, true)] {
            let case = format!("empty tombstone {empty_tombstone}, started {started}");
            let data = tempfile::tempdir().expect("tempdir");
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
            let spool = data.path().join("owned/1000").join(&id);
            if empty_tombstone {
                fs::write(spool.join(tombstone::TOMBSTONE), b"").expect("empty");
            }
            if started {
                finish_all(data.path());
                assert_eq!(fs::read_dir(&spool).expect("list").count(), 1, "{case}");
            }
            let d = Deleter::new(data.path().to_owned());
            let is_live = |t: &str| t == live;
            let mut got = d
                .delete(&id, Some(1000), 1000, 7, &is_live)
                .expect("delete");
            got.sort();
            let mut want = vec![id.clone(), twin.clone()];
            want.sort();
            assert_eq!(got, want, "{case}");
            for kept in [&others, &live] {
                let kept = data.path().join("terminals").join(kept).join("a.seg");
                assert!(kept.exists(), "{case}");
            }
        }
    }

    #[test]
    fn a_deletion_the_ledger_cannot_note_leaves_the_recording_undeleted() {
        let data = tempfile::tempdir().expect("tempdir");
        let id = recording(data.path(), 1000, u32::MAX - 1);
        let spool = data.path().join("owned/1000").join(&id);
        let before = fs::read_dir(&spool).expect("list").count();
        let ledger = spool.with_file_name(removals::LEDGER);
        fs::create_dir(&ledger).expect("no file to append to");
        let d = Deleter::new(data.path().to_owned());
        d.delete(&id, Some(1000), 1000, 7, &|_| false)
            .expect_err("no line");
        assert!(!tombstone::is_tombstoned(&spool));
        assert_eq!(fs::read_dir(&spool).expect("list").count(), before);
        fs::remove_dir(&ledger).expect("room");
        d.delete(&id, Some(1000), 1000, 7, &|_| false)
            .expect("asked again");
        assert!(removals::removed(&spool) && tombstone::is_noted(&spool));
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
        // Deleted, by the ledger beside it: no directory is kept for it.
        assert!(tombstone::is_tombstoned(&dir) && !dir.exists() && !text.exists());
        // Again, it is already gone; root deletes anyone's.
        assert_eq!(
            deleter.delete(&mine, Some(1000), 1000, 2, &|_| false),
            Ok(vec![])
        );
        assert_eq!(
            deleter.delete(&theirs, None, 0, 3, &|_| false),
            Ok(vec![theirs.clone()])
        );
        assert!(tombstone::is_tombstoned(&their_dir) && !their_dir.exists());
        let ledger = fs::read(their_dir.with_file_name(removals::LEDGER)).expect("ledger");
        assert_eq!(
            removals::decode(&ledger).0,
            [Removal::recording(&theirs, 0, 3)]
        );
        // One an older daemon tombstoned, deleted again: its directory goes, and it still
        // reads as deleted, by the line it is given first.
        let (legacy, old, _) = run(1000);
        fs::write(old.join(tombstone::TOMBSTONE), "deleted by uid 1000 at 4\n").expect("note");
        assert_eq!(
            deleter.delete(&legacy, Some(1000), 1000, 6, &|_| false),
            Ok(vec![])
        );
        assert!(!old.exists() && tombstone::is_tombstoned(&old));
        // A batch's deletions go at its settle, and a second settle of them is no failure.
        let (batched, later, _) = run(1000);
        let store = deleter.batch().expect("batch");
        let mut deferred = Vec::new();
        assert_eq!(
            deleter.delete_kind(
                Kind::Run(1000),
                &batched,
                Some(1000),
                1000,
                5,
                &|_| false,
                &Owners::default(),
                Some(&mut deferred),
            ),
            Ok(vec![batched])
        );
        assert!(tombstone::is_tombstoned(&later) && later.join("a.seg").exists());
        deleter.settle(&store, &deferred).expect("settle");
        assert!(!later.exists());
        deleter.settle(&store, &deferred).expect("already gone");
    }

    /// A run of uid 1000 with commands 5, 6 and 7, each having written `secret` to its
    /// output, 7 not yet ended, and derived text: its id, directory and text directory.
    fn run_with_output(data: &Path) -> (String, PathBuf, PathBuf) {
        use ttx_log::piped::{Kind as Part, Record};
        let id = Id::now().to_string();
        let dir = data.join("runs/1000").join(&id);
        let text = data.join("text/runs/1000").join(&id);
        fs::create_dir_all(&dir).expect("run");
        fs::create_dir_all(&text).expect("text");
        let segment = Id::now();
        let mut w =
            ttx_log::Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("segment");
        for cid in [5, 6, 7] {
            let args = v1::Args {
                cid,
                ..Default::default()
            };
            w.append(&ttx_frame::encode(&v1::Frame {
                time: None,
                body: Some(Body::Args(args)),
            }))
            .expect("append");
            let record = |kind, data: &[u8]| Record {
                ts_unix_ns: 1,
                offset: 0,
                kind,
                data: data.to_vec(),
            };
            let mut bytes = record(Part::Data, b"secret").encode();
            if cid != 7 {
                bytes.extend(record(Part::End, b"").encode());
            }
            fs::write(piped::path(&dir, cid, 0), bytes).expect("output");
        }
        w.sync().expect("sync");
        fs::write(text.join("a.seg"), b"derived").expect("text");
        (id, dir, text)
    }

    /// Move the ended outputs of commands 5 and 6 of the run at `dir` into its pack, as
    /// the packer does: the row, then the file away.
    fn pack(dir: &Path) -> std::path::PathBuf {
        let (pack, id) = ttx_log::packs::place(dir).expect("place");
        let db = ttx_log::packs::writer(&pack).expect("writer");
        for cid in [5, 6] {
            let file = piped::path(dir, cid, 0);
            let records = fs::read(&file).expect("loose");
            ttx_log::packs::insert(&db, &id, cid, 0, 1, &records).expect("insert");
            fs::remove_file(file).expect("unlink");
        }
        pack
    }

    fn holds(pack: &Path, word: &[u8]) -> bool {
        let bytes = fs::read(pack).expect("pack");
        bytes.windows(word.len()).any(|w| w == word)
    }

    #[test]
    fn what_one_command_wrote_is_removed_from_its_runs_pack_too() {
        use ttx_log::piped::Found;
        let data = tempfile::tempdir().expect("tempdir");
        let deleter = Deleter::new(data.path().to_path_buf());
        let (id, dir, _) = run_with_output(data.path());
        let pack = pack(&dir);
        assert!(matches!(piped::find(&dir, 5, 0), Found::Piped(_)));
        deleter
            .remove_output(&id, 5, 1000, 1000, 9)
            .expect("remove what is only in the pack");
        assert_eq!(piped::find(&dir, 5, 0), Found::Removed);
        let left = ttx_log::packs::packed(&dir).expect("packed");
        assert_eq!(left.iter().map(|o| o.cid).collect::<Vec<_>>(), [6]);
        assert!(matches!(piped::find(&dir, 6, 0), Found::Piped(_)));
        // One expired in the pack stops the next, as a marker in the directory does: the
        // text is then its only copy.
        let db = ttx_log::packs::writer(&pack).expect("writer");
        db.execute("update output set records = null where cid = 6", [])
            .expect("expire");
        let refused = deleter.remove_output(&id, 7, 1000, 1000, 9).unwrap_err();
        assert!(refused.contains("has expired"), "{refused}");
    }

    #[test]
    fn a_deleted_runs_rows_leave_its_pack_with_their_bytes() {
        let data = tempfile::tempdir().expect("tempdir");
        let deleter = Deleter::new(data.path().to_path_buf());
        let (_, dir, _) = run_with_output(data.path());
        let pack = pack(&dir);
        assert!(holds(&pack, b"secret"));
        // A pack that cannot be written does not keep the directory.
        fs::rename(&pack, pack.with_extension("aside")).expect("aside");
        fs::write(&pack, b"not a database, and long enough to be read as one").expect("junk");
        let other = run_with_output(data.path()).1;
        if ttx_log::packs::place(&other).expect("place").0 == pack {
            assert!(deleter.empty(&other).is_err());
            assert!(!other.exists());
        }
        fs::rename(pack.with_extension("aside"), &pack).expect("back");
        deleter.empty(&dir).expect("empty");
        assert!(!dir.exists());
        assert!(!holds(&pack, b"secret"));
    }

    #[test]
    fn what_one_command_wrote_is_removed_from_its_run_and_noted() {
        use ttx_log::piped::Found;
        let data = tempfile::tempdir().expect("tempdir");
        let deleter = Deleter::new(data.path().to_path_buf());
        let (id, dir, text) = run_with_output(data.path());
        // Its error expired before: that marker is its own, and goes with the rest.
        fs::write(tombstone::expired_marker(&piped::path(&dir, 5, 1)), b"cap").expect("marker");
        deleter
            .remove_output(&id, 5, 1000, 1000, 9)
            .expect("remove");
        assert!(!piped::path(&dir, 5, 0).exists());
        assert!(!tombstone::expired_marker(&piped::path(&dir, 5, 1)).exists());
        assert!(!text.exists(), "the indexer makes the run's text again");
        // Said removed, not expired or never kept; the rest of the run is as it was.
        assert_eq!(piped::find(&dir, 5, 0), Found::Removed);
        assert!(matches!(piped::find(&dir, 6, 0), Found::Piped(_)));
        assert!(!tombstone::is_tombstoned(&dir));
        let ledger =
            removals::decode(&fs::read(dir.with_file_name(removals::LEDGER)).expect("read")).0;
        let [line] = ledger.as_slice() else {
            panic!("one line: {ledger:?}");
        };
        assert_eq!(
            (line.name.as_str(), line.cid, line.by_uid),
            (id.as_str(), 5, 1000)
        );
        assert_eq!(
            Some(line.from),
            command_start(&dir, 5),
            "where the command starts"
        );
        // Cut short after its line: asked again, what is left of it goes, with no second line.
        fs::create_dir_all(&text).expect("text, as a crash left it");
        fs::write(piped::path(&dir, 5, 0), b"left").expect("left over");
        deleter
            .remove_output(&id, 5, 1000, 1000, 10)
            .expect("again");
        assert!(!text.exists() && !piped::path(&dir, 5, 0).exists());
        let ledger = fs::read(dir.with_file_name(removals::LEDGER)).expect("read");
        assert_eq!(removals::decode(&ledger).0.len(), 1);
    }

    #[test]
    fn backdating_an_open_destination_does_not_authorize_removal() {
        let data = tempfile::tempdir().unwrap();
        let deleter = Deleter::new(data.path().to_path_buf());
        let (id, dir, _) = run_with_output(data.path());
        let path = piped::path(&dir, 7, 0);
        fs::File::open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        let remove = || deleter.remove_output(&id, 7, 1000, 1000, 9);
        assert!(remove().unwrap_err().contains("still writing"));
        assert!(path.is_file());
        fs::write(dir.join(tombstone::RUN_CLOSED), b"").unwrap();
        remove().unwrap();
        assert_eq!(piped::find(&dir, 7, 0), piped::Found::Removed);
    }

    #[test]
    fn what_a_command_wrote_is_not_removed_where_that_would_take_more_or_less() {
        let data = tempfile::tempdir().expect("tempdir");
        let deleter = Deleter::new(data.path().to_path_buf());
        let (id, dir, text) = run_with_output(data.path());
        let remove = |cid, uid| deleter.remove_output(&id, cid, uid, uid, 9);
        // Not another user's run, a command still writing, one the run does not hold, or
        // one that kept nothing.
        assert!(remove(5, 1001).is_err());
        assert!(
            remove(7, 1000)
                .expect_err("writing")
                .contains("still writing")
        );
        assert!(remove(8, 1000).expect_err("unknown").contains("no command"));
        fs::remove_file(piped::path(&dir, 6, 0)).expect("nothing kept");
        assert!(remove(6, 1000).expect_err("nothing").contains("nothing"));
        // Where anything else of the run has expired, its text is the only copy of that:
        // another command's output, a segment of the run, or a segment of the text.
        let other = tombstone::expired_marker(&piped::path(&dir, 6, 0));
        let segment = dir.join(format!("{}.expired", Id::now()));
        let logged = text.join("a.expired");
        for marker in [&other, &segment, &logged] {
            fs::write(marker, b"retention").expect("expire");
            assert!(
                remove(5, 1000).expect_err("expired").contains("expired"),
                "{marker:?}"
            );
            fs::remove_file(marker).expect("unexpire");
        }
        assert!(text.join("a.seg").exists() && piped::path(&dir, 5, 0).exists());
        assert!(
            !dir.with_file_name(removals::LEDGER).exists(),
            "a refusal notes nothing"
        );
    }

    #[test]
    fn a_piece_of_clean_up_removes_deleted_directories_and_notes_those_only_tombstoned() {
        let data = tempfile::tempdir().expect("tempdir");
        let terminals = data.path().join("terminals");
        let made = |name: &str| {
            let dir = terminals.join(name);
            fs::create_dir_all(&dir).expect("recording");
            fs::write(dir.join("a.seg"), b"bytes").expect("segment");
            dir
        };
        // What an older daemon kept: a tombstone that says who and when, and one that does not.
        let (said, unsaid) = (made("said"), made("unsaid"));
        fs::write(said.join(tombstone::TOMBSTONE), "deleted by uid 7 at 9\n").expect("note");
        fs::write(unsaid.join(tombstone::TOMBSTONE), "deleted\n").expect("note");
        // What a crash left of a deletion, or a late writer made again: a ledger line only.
        let left = made("left");
        removals::append(&terminals, &[Removal::recording("left", 1, 2)], true).expect("ledger");
        let live = made("live");
        let deleted = [said.clone(), unsaid.clone(), left.clone()];
        // A piece is bounded by its count, and what the ledger names goes first: it is
        // what still holds bytes.
        assert_eq!(
            sweep(&deleted, 1, Duration::from_secs(60)).expect("sweep"),
            1
        );
        assert!(!left.exists() && said.exists() && unsaid.exists());
        // And by its time, which always lets one go.
        let two = [said.clone(), unsaid.clone()];
        assert_eq!(sweep(&two, 9, Duration::ZERO).expect("sweep"), 1);
        let last: Vec<PathBuf> = two.iter().filter(|d| d.exists()).cloned().collect();
        assert_eq!(last.len(), 1);
        assert_eq!(sweep(&last, 9, Duration::from_secs(60)).expect("sweep"), 1);
        assert!(
            deleted
                .iter()
                .all(|d| !d.exists() && tombstone::is_tombstoned(d))
        );
        assert!(live.join("a.seg").exists() && !tombstone::is_tombstoned(&live));
        let ledger = removals::decode(&fs::read(terminals.join(removals::LEDGER)).expect("read")).0;
        assert!(ledger.contains(&Removal::recording("said", 7, 9)));
        let unsaid = ledger.iter().find(|r| r.name == "unsaid").expect("noted");
        assert_eq!(unsaid.by_uid, u32::MAX, "who is not known");
        assert_eq!(ledger.iter().filter(|r| r.name == "left").count(), 1);
    }

    #[test]
    fn what_the_ledger_names_goes_before_another_parents_tombstones_and_time_up_notes_no_more() {
        let data = tempfile::tempdir().expect("tempdir");
        let made = |parent: &str, name: &str| {
            let dir = data.path().join(parent).join(name);
            fs::create_dir_all(&dir).expect("recording");
            dir
        };
        // `runs/7` sorts before `terminals`, and holds only an older daemon's tombstone.
        let old = made("runs/7", "old");
        fs::write(old.join(tombstone::TOMBSTONE), "deleted\n").expect("note");
        let left = made("terminals", "left");
        let terminals = data.path().join("terminals");
        removals::append(&terminals, &[Removal::recording("left", 1, 2)], true).expect("ledger");
        let deleted = [old.clone(), left.clone()];
        assert_eq!(sweep(&deleted, 9, Duration::ZERO).expect("sweep"), 1);
        assert!(!left.exists() && old.exists());
        // Its turn not come, the tombstoned one has no ledger line yet either.
        assert!(!data.path().join("runs/7").join(removals::LEDGER).exists());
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
