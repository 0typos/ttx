//! Puts what was recorded on disk. Capture queues what it writes to its files for one thread, and
//! hands them over, a round of them at a time, to another that syncs them: both wait for the disk
//! in its place.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvError, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use ttx_log::queue::Mark;
use ttx_log::{Handle, Queue, piped, tombstone, unsearchable};

use crate::runs::CLOSED;

/// Files put on disk at once: a filesystem writes its journal once for those that wait together.
const SYNCS: usize = 16;
/// With more files than this to put on disk, all of the filesystem is. It is one write of the
/// journal and few of the disk, where each file's own sync is at least one: a disk of 200 writes a
/// second takes 6 seconds for a thousand files, and a fifth of one for the filesystem.
pub(crate) const MANY: usize = 32;

/// What is put on disk.
pub(crate) enum Target<'a> {
    /// What was written to a file.
    File(&'a File),

    /// What was written to a segment.
    Segment(&'a Handle),

    /// All of a file or directory made or changed, its times and names too.
    Made(&'a File),

    /// The lines of ends of the run at this path, wherever they are by now.
    Ends(&'a Path),
}

impl Target<'_> {
    fn sync(&self) -> io::Result<()> {
        let dir = match self {
            Target::File(file) => return file.sync_data(),
            Target::Segment(file) => return file.sync_data(),
            Target::Made(file) => return file.sync_all(),
            Target::Ends(dir) => dir,
        };
        let lines = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(piped::ENDS));
        match lines {
            // Deleted with its run.
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            lines => lines?.sync_data(),
        }
    }
}

/// The filesystem a directory is on. The kernel tells each open directory once of a write that
/// failed, so whoever syncs one keeps its own open.
pub(crate) struct Filesystem {
    dir: File,
    device: u64,
}

impl Filesystem {
    pub(crate) fn of(dir: &Path) -> io::Result<Filesystem> {
        let dir = File::open(dir)?;
        let device = dir.metadata()?.dev();
        Ok(Filesystem { dir, device })
    }

    /// Put all that was written to it on disk, whoever wrote it.
    pub(crate) fn sync(&self) -> io::Result<()> {
        Ok(rustix::fs::syncfs(&self.dir)?)
    }

    fn holds(&self, target: &Target<'_>) -> bool {
        let meta = match target {
            Target::File(file) | Target::Made(file) => file.metadata(),
            Target::Segment(file) => file.metadata(),
            Target::Ends(dir) => fs::symlink_metadata(dir),
        };
        meta.is_ok_and(|meta| meta.dev() == self.device)
    }
}

/// Put each target on disk, and say how each went: through their filesystem, where they are
/// [`MANY`] and all on it.
pub(crate) fn put(targets: &[Target<'_>], filesystem: Option<&Filesystem>) -> Vec<io::Result<()>> {
    let whole = filesystem.filter(|filesystem| {
        targets.len() > MANY && targets.iter().all(|target| filesystem.holds(target))
    });
    // Where that failed, each says whether it was its own.
    if whole.is_some_and(|filesystem| filesystem.sync().is_ok()) {
        targets.iter().map(|_| Ok(())).collect()
    } else {
        sync_each(targets)
    }
}

/// Sync each target, [`SYNCS`] at once.
fn sync_each(targets: &[Target<'_>]) -> Vec<io::Result<()>> {
    if let [one] = targets {
        return vec![one.sync()];
    }
    let next = AtomicUsize::new(0);
    let some = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(target) = targets.get(i) else {
                return done;
            };
            done.push((i, target.sync()));
        }
    };
    let mut results: Vec<_> = thread::scope(|scope| {
        let helpers: Vec<_> = (1..targets.len().min(SYNCS))
            // One less where the host has no thread to give.
            .filter_map(|_| thread::Builder::new().spawn_scoped(scope, some).ok())
            .collect();
        let mut results = some();
        for helper in helpers {
            results.extend(helper.join().expect("a sync does not panic"));
        }
        results
    });
    results.sort_unstable_by_key(|(i, _)| *i);
    results.into_iter().map(|(_, result)| result).collect()
}

/// A run that nothing more is written to, owed the marker that says so.
#[derive(Debug, PartialEq)]
pub(crate) struct Seal {
    pub(crate) dir: PathBuf,

    /// When it closed: the time of its marker, which the index reads as such.
    at: SystemTime,
}

impl Seal {
    pub(crate) fn now(dir: PathBuf) -> Seal {
        Seal {
            dir,
            at: SystemTime::now(),
        }
    }

    /// Make the marker, unless the run was deleted: it and its directory, to be put on disk.
    fn mark(&self) -> io::Result<Option<[File; 2]>> {
        if tombstone::is_tombstoned(&self.dir) || !self.dir.is_dir() {
            return Ok(None);
        }
        let mut options = File::options();
        options.append(true).custom_flags(libc::O_NOFOLLOW);
        let path = self.dir.join(CLOSED);
        let marker = match options.clone().create_new(true).open(&path) {
            Ok(marker) => {
                marker.set_modified(self.at)?;
                marker
            }
            // One made before keeps its time.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => options.open(&path)?,
            Err(e) => return Err(e),
        };
        Ok(Some([marker, File::open(&self.dir)?]))
    }

    /// Seal the run now, all it holds being on disk.
    pub(crate) fn put(&self) -> io::Result<()> {
        self.mark()?.iter().flatten().try_for_each(File::sync_all)
    }
}

/// What was written and is to be put on disk together, in this order: notes of what is not to be
/// found by a search, the files, and then the markers of the runs that ended.
#[derive(Default)]
pub(crate) struct Round {
    /// The queue its files are written through, and how far that is to have come first.
    pub(crate) queued: Option<(Arc<Queue>, Mark)>,

    /// Recordings whose note of unsearchable commands has new lines.
    pub(crate) notes: HashSet<PathBuf>,

    pub(crate) files: Vec<Handle>,
    pub(crate) seals: Vec<Seal>,
}

impl Round {
    pub(crate) fn is_empty(&self) -> bool {
        self.notes.is_empty() && self.files.is_empty() && self.seals.is_empty()
    }

    pub(crate) fn absorb(&mut self, other: Round) {
        self.notes.extend(other.notes);
        self.files.extend(other.files);
        self.seals.extend(other.seals);
    }

    /// Put it on disk, once all of it is written. What stays in it is owed at the next: notes the
    /// disk refused, with the files behind them, and seals. Files the disk refused do not stay:
    /// the kernel says once that it lost what was written to one, and a later sync of it would
    /// seem to succeed. After an error no run is sealed until the next round, which seals those
    /// whose files it refused too: nothing more is written to them, and what they lost is told of
    /// as an outage.
    ///
    /// `deletions` is the lock that a deletion holds, for a thread that runs beside them. While
    /// one does, the seals wait: a marker made in a directory being removed would stop that.
    pub(crate) fn run(
        &mut self,
        filesystem: Option<&Filesystem>,
        deletions: Option<&Mutex<()>>,
    ) -> io::Result<()> {
        // Writeback may still make a frame durable before its note: the frame says it is
        // unsearchable itself, except an exec in place's first, whose command only the note
        // hides until the frame that marks it is read.
        let written = match self.queued.take() {
            Some((queue, mark)) => queue.settle(mark),
            None => Ok(()),
        };
        if written.is_err() {
            self.files.clear();
            return written;
        }

        let mut refused = None;
        for dir in std::mem::take(&mut self.notes) {
            if let Err(e) = unsearchable::sync(&dir) {
                self.notes.insert(dir);
                refused.get_or_insert(e);
            }
        }
        if let Some(e) = refused {
            return Err(e);
        }

        let files = std::mem::take(&mut self.files);
        let targets: Vec<_> = files.iter().map(Target::Segment).collect();
        put(&targets, filesystem)
            .into_iter()
            .collect::<io::Result<()>>()?;
        self.seal(filesystem, deletions);
        Ok(())
    }

    /// Seal the runs that ended. One that cannot be is tried again at the next round.
    fn seal(&mut self, filesystem: Option<&Filesystem>, deletions: Option<&Mutex<()>>) {
        if self.seals.is_empty() {
            return;
        }
        let guard = match deletions.map(Mutex::try_lock) {
            Some(Err(TryLockError::WouldBlock)) => return,
            Some(Err(TryLockError::Poisoned(e))) => Some(e.into_inner()),
            Some(Ok(guard)) => Some(guard),
            None => None,
        };
        let mut made = Vec::new();
        for seal in std::mem::take(&mut self.seals) {
            match seal.mark() {
                Ok(Some(files)) => made.push((seal, files)),
                Ok(None) => {}
                Err(_) => self.seals.push(seal),
            }
        }
        drop(guard);

        let targets: Vec<_> = made
            .iter()
            .flat_map(|(_, files)| files.iter().map(Target::Made))
            .collect();
        let results = put(&targets, filesystem);
        for ((seal, _), results) in made.into_iter().zip(results.chunks(2)) {
            if results.iter().any(Result::is_err) {
                self.seals.push(seal);
            }
        }
    }
}

/// The thread that writes what capture queues. Dropped, it first writes what waits.
pub(crate) struct Scribe {
    queue: Arc<Queue>,
    thread: Option<JoinHandle<()>>,

    #[cfg(test)]
    pub(crate) hooks: Arc<Hooks>,
}

/// Bytes that may wait to be written: past them capture waits for the disk itself.
const QUEUED: usize = 64 << 20;

impl Scribe {
    pub(crate) fn start() -> io::Result<Scribe> {
        let queue = Arc::new(Queue::new(QUEUED));
        let jobs = Gone(Arc::clone(&queue));
        #[cfg(test)]
        let hooks = Arc::new(Hooks::default());
        #[cfg(test)]
        let seen = Arc::clone(&hooks);
        let thread = thread::Builder::new()
            .name("ttxd-write".into())
            .spawn(move || {
                while let Some(job) = jobs.0.next() {
                    #[cfg(test)]
                    if seen.fails() {
                        jobs.0
                            .done(job, Err(io::Error::from_raw_os_error(libc::ENOSPC)));
                        continue;
                    }
                    let result = job.run();
                    jobs.0.done(job, result);
                }
            })?;
        Ok(Scribe {
            queue,
            thread: Some(thread),
            #[cfg(test)]
            hooks,
        })
    }

    pub(crate) fn queue(&self) -> &Arc<Queue> {
        &self.queue
    }
}

impl Drop for Scribe {
    fn drop(&mut self) {
        self.queue.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Tells a queue that nobody does its jobs any more, however that came: whoever waits for one is
/// told, not left waiting.
struct Gone(Arc<Queue>);

impl Drop for Gone {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

/// What a round left owed, and how it went.
type Ended = (Round, io::Result<()>);

/// The thread that rounds are handed to, one at a time.
pub(crate) struct Syncer {
    rounds: SyncSender<Round>,
    ended: Receiver<Ended>,

    #[cfg(test)]
    pub(crate) hooks: Arc<Hooks>,
}

/// What tests make of the thread's disk.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Hooks {
    pub(crate) fails: std::sync::atomic::AtomicBool,

    /// Held, it is a disk that does not answer.
    pub(crate) slow: Mutex<()>,
}

impl Syncer {
    /// Start it for the store at `root`, whose deletions hold the lock `deletions`.
    pub(crate) fn start(root: &Path, deletions: Arc<Mutex<()>>) -> io::Result<Syncer> {
        let filesystem = Filesystem::of(root)?;
        let (rounds, to_run) = sync_channel::<Round>(1);
        let (told, ended) = sync_channel(1);
        #[cfg(test)]
        let hooks = Arc::new(Hooks::default());
        #[cfg(test)]
        let seen = Arc::clone(&hooks);
        thread::Builder::new()
            .name("ttxd-sync".into())
            .spawn(move || {
                for mut round in to_run {
                    #[cfg(test)]
                    if seen.fails() {
                        round.files.clear();
                        let _ = told.send((round, Err(io::Error::from_raw_os_error(libc::EIO))));
                        continue;
                    }
                    let result = round.run(Some(&filesystem), Some(&deletions));
                    if told.send((round, result)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Syncer {
            rounds,
            ended,
            #[cfg(test)]
            hooks,
        })
    }

    /// Hand over a round. The last one's end was taken.
    pub(crate) fn hand(&self, round: Round) {
        // Where the thread is gone, asking for the end of the round says so.
        let _ = self.rounds.send(round);
    }

    /// How the round handed over last went, once it ended: waits for that, or only looks.
    pub(crate) fn ended(&self, wait: bool) -> Option<Ended> {
        let ended = if wait {
            self.ended
                .recv()
                .map_err(|RecvError| TryRecvError::Disconnected)
        } else {
            self.ended.try_recv()
        };
        match ended {
            Ok(ended) => Some(ended),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                let gone = io::Error::other("the thread that syncs the store is gone");
                Some((Round::default(), Err(gone)))
            }
        }
    }
}

#[cfg(test)]
impl Hooks {
    fn fails(&self) -> bool {
        drop(self.slow.lock().expect("held by a test"));
        self.fails.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_seal_keeps_the_time_the_run_closed_at_and_waits_for_a_deletion() {
        let root = tempfile::tempdir().expect("store");
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let seal = |name: &str, at| Seal {
            dir: root.path().join(name),
            at,
        };
        fs::create_dir(root.path().join("run")).expect("run");
        let mut round = Round {
            seals: vec![seal("run", at), seal("removed", at)],
            ..Round::default()
        };
        let marker = root.path().join("run").join(CLOSED);

        let deletions = Mutex::new(());
        let deleting = deletions.lock().expect("lock");
        round.run(None, Some(&deletions)).expect("put on disk");
        assert_eq!(round.seals.len(), 2, "both wait");
        assert!(!marker.exists());
        drop(deleting);

        round.run(None, Some(&deletions)).expect("put on disk");
        assert!(round.is_empty());
        assert!(!root.path().join("removed").exists());
        let closed = || fs::metadata(&marker).and_then(|meta| meta.modified());
        assert_eq!(closed().expect("sealed"), at);

        // Tried again, it closed when it first did.
        round.seals.push(seal("run", at + Duration::from_secs(5)));
        round.run(None, None).expect("put on disk");
        assert!(round.is_empty());
        assert_eq!(closed().expect("sealed"), at);
    }

    #[test]
    fn a_note_the_disk_refuses_holds_back_the_files_and_the_seals() {
        let root = tempfile::tempdir().expect("store");
        let run = root.path().join("run");
        fs::create_dir_all(&run).expect("run");
        let note = run.join(unsearchable::FILE);
        std::os::unix::fs::symlink(&note, &note).expect("a note that does not open");
        let mut round = Round {
            notes: HashSet::from([run.clone()]),
            files: vec![tempfile::tempfile().expect("file").into()],
            seals: vec![Seal::now(run.clone())],
            ..Round::default()
        };
        round.run(None, None).expect_err("refused");
        assert!(!run.join(CLOSED).exists());
        assert_eq!(round.files.len(), 1, "no sync of it was tried");

        fs::remove_file(&note).expect("the note is gone");
        round.run(None, None).expect("put on disk");
        assert!(round.is_empty());
        assert!(run.join(CLOSED).is_file());
    }

    #[test]
    fn more_seals_than_are_put_on_disk_one_by_one_are_all_made() {
        let root = tempfile::tempdir().expect("store");
        let dirs: Vec<_> = (0..=MANY)
            .map(|i| root.path().join(i.to_string()))
            .collect();
        for dir in &dirs {
            fs::create_dir(dir).expect("run");
        }
        let mut round = Round {
            seals: dirs.iter().cloned().map(Seal::now).collect(),
            ..Round::default()
        };
        let filesystem = Filesystem::of(root.path()).expect("filesystem");
        round.run(Some(&filesystem), None).expect("put on disk");
        assert!(round.is_empty());
        assert!(dirs.iter().all(|dir| dir.join(CLOSED).is_file()));
    }
}
