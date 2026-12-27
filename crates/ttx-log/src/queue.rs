//! Writes left to another thread. A disk that commits its journal holds up whoever writes to a
//! file in it, for seconds on a slow one: capture hands its writes over and goes on.
//!
//! One queue keeps them in the order they came in, for all files, and makes the files in that
//! order too: a segment is there once the one before it is whole, and a frame once those it
//! speaks of are. After a write that failed nothing that was queued behind it is done, until
//! whoever queued it has taken note ([`Queue::reset`]).

use std::collections::VecDeque;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use crate::tombstone::is_tombstoned;

/// What a job counts for beside the bytes it holds, so that small ones are bounded too.
const JOB: usize = 128;

/// Pieces of one file wait as one job up to this size.
const MERGED: usize = 1 << 20;

/// A file that a writer and whoever syncs it share. One made through a [`Queue`] is there only
/// once the queue got to it.
#[derive(Clone, Debug, Default)]
pub struct Handle(Arc<OnceLock<Option<File>>>);

impl From<File> for Handle {
    fn from(file: File) -> Handle {
        Handle(Arc::new(OnceLock::from(Some(file))))
    }
}

impl Handle {
    /// The file: none where its recording was deleted before it was made.
    fn file(&self) -> io::Result<Option<&File>> {
        self.0
            .get()
            .map(Option::as_ref)
            .ok_or_else(|| io::Error::other("the file is not made yet"))
    }

    /// Put what was written to it on disk.
    pub fn sync_data(&self) -> io::Result<()> {
        self.file()?.map_or(Ok(()), File::sync_data)
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        let file = self.file()?;
        file.ok_or(io::ErrorKind::NotFound)?.metadata()
    }

    fn write_all(&self, bytes: &[u8]) -> io::Result<()> {
        match self.file()? {
            Some(mut file) => file.write_all(bytes),
            None => Ok(()),
        }
    }
}

/// One thing for the disk to do.
#[derive(Debug)]
pub struct Job {
    /// The queue's positions that it is: more than one where writes were joined.
    from: u64,
    upto: u64,

    task: Task,
}

#[derive(Debug)]
enum Task {
    /// Make a segment's file, with its directory if that is gone.
    Make {
        path: PathBuf,
        file: Handle,
    },

    Write {
        file: Handle,
        bytes: Vec<u8>,
    },

    /// Put this in place of what a small file held.
    Replace {
        path: PathBuf,
        bytes: Vec<u8>,
    },
}

impl Job {
    fn size(&self) -> usize {
        JOB + match &self.task {
            Task::Make { .. } => 0,
            Task::Write { bytes, .. } | Task::Replace { bytes, .. } => bytes.len(),
        }
    }

    /// Do it.
    pub fn run(&self) -> io::Result<()> {
        match &self.task {
            Task::Make { path, file } => {
                let made = make(path)?;
                file.0.set(made).expect("a file is made once");
                Ok(())
            }
            Task::Write { file, bytes } => file.write_all(bytes),
            Task::Replace { path, bytes } => replace(path, bytes),
        }
    }
}

/// Have the small file at `path` hold `bytes`. Written over what it held, not after a cut: a
/// full disk leaves that as it was, and whoever watches the directory sees nothing.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.set_len(bytes.len() as u64)
}

/// Make the segment file at `path`, unless its recording was deleted since it was asked for.
fn make(path: &Path) -> io::Result<Option<File>> {
    let dir = path.parent().unwrap_or(Path::new("."));
    if is_tombstoned(dir) {
        return Ok(None);
    }
    let create = || OpenOptions::new().write(true).create_new(true).open(path);
    match create() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A deletion since the look above took the directory, after it had said so.
            if is_tombstoned(dir) {
                return Ok(None);
            }
            fs::create_dir_all(dir)?;
            create()
        }
        made => made,
    }
    .map(Some)
}

/// A place in a queue: all that was queued before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    /// How many failures were taken note of before it.
    epoch: u64,
    upto: u64,
}

/// Jobs for a thread that does them one after another: it takes each with
/// [`next`](Self::next), runs it, and gives it back to [`done`](Self::done).
pub struct Queue {
    state: Mutex<State>,

    /// Bytes that may wait. Past them whoever queues more waits for the disk, as if it wrote
    /// itself.
    limit: usize,

    /// There is a job, or no more will come.
    queued: Condvar,

    /// Jobs were done, or one failed.
    moved: Condvar,
}

#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,

    /// The size of the jobs queued and of the one that runs.
    held: usize,

    /// The position of the last job queued, and of the last one that is over with.
    queued: u64,
    done: u64,

    /// Why nothing is written, and the position of the job that failed.
    failed: Option<(u64, Failure)>,

    /// How often a failure was taken note of.
    epoch: u64,

    /// Files asked for and not made yet.
    unmade: Vec<PathBuf>,

    /// A small file could not be [replaced](Queue::replace).
    unreplaced: bool,

    /// No more jobs come.
    closed: bool,

    /// Whoever did them is gone.
    gone: bool,
}

/// An error to be told more than once.
#[derive(Clone, Copy)]
enum Failure {
    Os(i32),
    Other(io::ErrorKind),
}

impl From<&io::Error> for Failure {
    fn from(error: &io::Error) -> Failure {
        error
            .raw_os_error()
            .map_or(Failure::Other(error.kind()), Failure::Os)
    }
}

impl From<Failure> for io::Error {
    fn from(failure: Failure) -> io::Error {
        match failure {
            Failure::Os(code) => io::Error::from_raw_os_error(code),
            Failure::Other(kind) => kind.into(),
        }
    }
}

impl State {
    fn mark(&self) -> Mark {
        Mark {
            epoch: self.epoch,
            upto: self.queued,
        }
    }

    /// Why nothing more can be queued by a writer that began in `epoch`.
    fn refusal(&self, epoch: u64) -> Option<io::Error> {
        if self.gone || self.closed {
            Some(io::Error::other("the thread that writes ended"))
        } else if let Some((_, failure)) = self.failed {
            Some(failure.into())
        } else if self.epoch != epoch {
            Some(io::Error::other("what was written here before is lost"))
        } else {
            None
        }
    }

    /// Whether all up to `mark` was done, if that is known by now.
    fn passed(&self, mark: Mark) -> Option<io::Result<()>> {
        match self.failed {
            _ if mark.epoch != self.epoch => {
                Some(Err(io::Error::other("what was written before is lost")))
            }
            Some((at, failure)) if at <= mark.upto => Some(Err(failure.into())),
            _ if self.done >= mark.upto => Some(Ok(())),
            _ if self.gone => Some(Err(io::Error::other("the thread that writes ended"))),
            _ => None,
        }
    }

    fn drop_jobs(&mut self) {
        self.jobs.clear();
        self.unmade.clear();
        self.held = 0;
        self.done = self.queued;
    }
}

impl Queue {
    /// One where up to `limit` bytes wait.
    pub fn new(limit: usize) -> Queue {
        Queue {
            state: Mutex::default(),
            limit,
            queued: Condvar::new(),
            moved: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue `task`, once there is room for it.
    fn push(&self, epoch: u64, task: Task) -> io::Result<()> {
        let mut job = Job {
            from: 0,
            upto: 0,
            task,
        };
        let size = job.size();
        let mut state = self.lock();
        loop {
            if let Some(refusal) = state.refusal(epoch) {
                return Err(refusal);
            }
            if state.held == 0 || state.held + size <= self.limit {
                break;
            }
            state = self
                .moved
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.queued += 1;
        (job.from, job.upto) = (state.queued, state.queued);
        if let Task::Make { path, .. } = &job.task {
            state.unmade.push(path.clone());
        }
        let idle = state.jobs.is_empty();
        state.held += size;
        state.jobs.push_back(job);
        drop(state);
        if idle {
            self.queued.notify_one();
        }
        Ok(())
    }

    /// Queue `bytes` for the end of `file`.
    fn write(&self, epoch: u64, file: &Handle, bytes: &[u8]) -> io::Result<()> {
        if self.join(epoch, file, bytes) {
            return Ok(());
        }
        let task = Task::Write {
            file: file.clone(),
            bytes: bytes.to_vec(),
        };
        self.push(epoch, task)
    }

    /// Add `bytes` to the last job, if it waits and is of the same file.
    fn join(&self, epoch: u64, file: &Handle, bytes: &[u8]) -> bool {
        let state = &mut *self.lock();
        if state.refusal(epoch).is_some() || state.held + bytes.len() > self.limit {
            return false;
        }
        let Some(Job {
            upto,
            from: _,
            task:
                Task::Write {
                    file: last,
                    bytes: waiting,
                },
        }) = state.jobs.back_mut()
        else {
            return false;
        };
        if !Arc::ptr_eq(&last.0, &file.0) || waiting.len() + bytes.len() > MERGED {
            return false;
        }
        waiting.extend_from_slice(bytes);
        state.held += bytes.len();
        state.queued += 1;
        *upto = state.queued;
        true
    }

    /// Queue `bytes` as what the small file at `path` is to hold from then on. A failure to
    /// write them takes nothing along: see [`take_unreplaced`](Self::take_unreplaced).
    pub fn replace(&self, path: &Path, bytes: Vec<u8>) -> io::Result<()> {
        let epoch = self.lock().epoch;
        let path = path.to_path_buf();
        self.push(epoch, Task::Replace { path, bytes })
    }

    /// Whether a small file still holds what it held, since this was last asked: whoever wanted
    /// it replaced queues that again.
    pub fn take_unreplaced(&self) -> bool {
        std::mem::take(&mut self.lock().unreplaced)
    }

    /// The next job, for the thread that does them: none once the queue is
    /// [closed](Self::close) and empty.
    pub fn next(&self) -> Option<Job> {
        let mut state = self.lock();
        loop {
            if let Some(job) = state.jobs.pop_front() {
                return Some(job);
            }
            if state.closed {
                return None;
            }
            state = self
                .queued
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// `job` was run, and that is how it went. One that failed takes those behind it along.
    pub fn done(&self, job: Job, result: io::Result<()>) {
        let mut state = self.lock();
        state.held -= job.size();
        state.done = job.upto;
        if let Task::Make { path, .. } = &job.task {
            state.unmade.retain(|unmade| unmade != path);
        }
        match (&job.task, result) {
            (_, Ok(())) => {}
            (Task::Replace { path, .. }, Err(error)) => {
                eprintln!("ttx: write {}: {error}", path.display());
                state.unreplaced = true;
            }
            (_, Err(error)) => {
                state.failed = Some((job.from, Failure::from(&error)));
                state.drop_jobs();
            }
        }
        drop(state);
        self.moved.notify_all();
    }

    /// No more is queued: whoever does the jobs ends after those that wait.
    pub fn close(&self) {
        self.lock().closed = true;
        self.queued.notify_all();
    }

    /// Whoever did the jobs is gone. Nobody is to wait for one.
    pub fn abandon(&self) {
        let mut state = self.lock();
        state.gone = true;
        state.jobs.clear();
        drop(state);
        self.moved.notify_all();
    }

    /// All that was queued up to here.
    pub fn mark(&self) -> Mark {
        self.lock().mark()
    }

    /// Whether all up to `mark` is over with, done or lost.
    pub fn is_past(&self, mark: Mark) -> bool {
        self.lock().passed(mark).is_some()
    }

    /// Wait until all up to `mark` is with the kernel. An error says that not all of it got
    /// there.
    pub fn settle(&self, mark: Mark) -> io::Result<()> {
        let mut state = self.lock();
        loop {
            if let Some(result) = state.passed(mark) {
                return result;
            }
            state = self
                .moved
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait for what is queued, and take note of a write that failed: writers that began before
    /// may lack what it took along, and are not written through again. Later ones are.
    pub fn reset(&self) {
        let mark = self.mark();
        if self.settle(mark).is_err() {
            let mut state = self.lock();
            state.failed = None;
            state.epoch += 1;
        }
    }

    /// How many failures were taken note of.
    pub(crate) fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// Files in `dir` that were asked for and may not be there yet.
    pub(crate) fn unmade(&self, dir: &Path) -> Vec<PathBuf> {
        let mut unmade = self.lock().unmade.clone();
        unmade.retain(|path| path.parent() == Some(dir));
        unmade
    }
}

/// Run before any of a segment's bytes go to the kernel or a [`Queue`]: a buffer spilled, a
/// flush, a sync, a writer dropped. An error fails that write. The daemon writes the receipts of
/// the output buffered here first.
pub type Gate = Arc<dyn Fn() -> io::Result<()> + Send + Sync + UnwindSafe + RefUnwindSafe>;

/// Where a writer's bytes go: to its file, or through a queue to it.
pub(crate) struct Sink {
    file: Handle,
    gate: Option<Gate>,

    /// The queue, and the epoch it was in when this began to use it.
    queue: Option<(Arc<Queue>, u64)>,

    /// Written to since the last successful sync.
    unsynced: bool,
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sink")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(gate) = &self.gate {
            gate()?;
        }
        self.unsynced = true;
        match &self.queue {
            Some((queue, epoch)) => queue.write(*epoch, &self.file, bytes)?,
            None => self.file.write_all(bytes)?,
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink {
    pub(crate) fn new(file: File) -> Sink {
        Sink {
            file: file.into(),
            gate: None,
            queue: None,
            unsynced: true,
        }
    }

    /// A new file at `path`, made by `queue` where there is one.
    pub(crate) fn create(path: &Path, queue: Option<&Arc<Queue>>) -> io::Result<Sink> {
        let Some(queue) = queue else {
            let file = OpenOptions::new().write(true).create_new(true).open(path)?;
            return Ok(Sink::new(file));
        };
        let epoch = queue.epoch();
        let file = Handle::default();
        queue.push(
            epoch,
            Task::Make {
                path: path.to_path_buf(),
                file: file.clone(),
            },
        )?;
        Ok(Sink {
            file,
            gate: None,
            queue: Some((Arc::clone(queue), epoch)),
            unsynced: true,
        })
    }

    pub(crate) fn set_gate(&mut self, gate: Gate) {
        self.gate = Some(gate);
    }

    /// Write through `queue` from here on.
    pub(crate) fn set_queue(&mut self, queue: &Arc<Queue>) {
        self.queue = Some((Arc::clone(queue), queue.epoch()));
    }

    /// Put all that was written on disk, if anything was since the last time.
    pub(crate) fn sync(&mut self) -> io::Result<()> {
        if self.unsynced {
            self.settle()?;
            self.file.sync_data()?;
            self.unsynced = false;
        }
        Ok(())
    }

    /// Wait until all that was written is with the kernel.
    fn settle(&self) -> io::Result<()> {
        let Some((queue, epoch)) = &self.queue else {
            return Ok(());
        };
        let upto = queue.mark().upto;
        queue.settle(Mark {
            epoch: *epoch,
            upto,
        })
    }

    /// The file, for a sync elsewhere, if it has anything to put on disk.
    pub(crate) fn hand_over(&mut self) -> Option<Handle> {
        std::mem::take(&mut self.unsynced).then(|| self.file.clone())
    }

    pub(crate) fn metadata(&self) -> io::Result<Metadata> {
        self.file.metadata()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Reader, Rotating, tombstone};
    use std::thread;

    /// Do what waits, on this thread.
    fn work(queue: &Queue) {
        while queue.is_waiting() {
            step(queue, None);
        }
    }

    /// Do the next job, or fail it with `error`.
    fn step(queue: &Queue, error: Option<i32>) {
        let job = queue.next().expect("a job");
        let result =
            error.map_or_else(|| job.run(), |code| Err(io::Error::from_raw_os_error(code)));
        queue.done(job, result);
    }

    impl Queue {
        fn is_waiting(&self) -> bool {
            !self.lock().jobs.is_empty()
        }
    }

    fn segments(dir: &Path) -> Vec<PathBuf> {
        let mut found: Vec<_> = fs::read_dir(dir)
            .expect("list")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
            .collect();
        found.sort();
        found
    }

    fn frames(path: &Path) -> Vec<Vec<u8>> {
        Reader::open(path)
            .expect("segment")
            .collect::<Result<_, _>>()
            .expect("whole frames")
    }

    #[test]
    fn a_log_written_through_a_queue_is_the_same_log() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(1 << 20));
        let mut log = Rotating::open_through(Some(&queue), dir.path()).expect("open");
        log.leave_syncs();
        for n in 0..3_u8 {
            log.append(Some(u64::from(n)), &vec![n; 5000])
                .expect("append");
        }
        let mut files = Vec::new();
        log.hand_over(&mut files).expect("hand over");
        assert!(segments(dir.path()).is_empty(), "nothing was done here");
        assert!(files[0].sync_data().is_err(), "a sync of a file not made");

        work(&queue);
        files.iter().try_for_each(Handle::sync_data).expect("sync");
        let made = segments(dir.path());
        assert_eq!(frames(&made[0]), [[0; 5000], [1; 5000], [2; 5000]]);
        let index = crate::Index::open(&made[0].with_extension("idx")).expect("index");
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn a_spill_queues_both_frames_only_after_the_gate_accepts_them() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(1 << 20));
        let mut log = Rotating::open_with_frame_room(Some(&queue), dir.path(), 256).expect("open");
        work(&queue);
        let path = segments(dir.path()).pop().unwrap();
        let spills = AtomicUsize::new(0);
        log.set_gate(Arc::new(move || {
            if spills.fetch_add(1, Ordering::Relaxed) == 1 {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(())
            }
        }));

        let made = queue.mark();
        log.append(None, &[1; 4096]).expect("buffered");
        assert_eq!(queue.mark(), made);
        log.append(None, &[2; 4096]).expect("queued");
        let both = queue.mark();
        assert_eq!(both.upto, made.upto + 1);
        assert!(!queue.is_past(both));
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        // A retry on drop would be joined to the job still waiting.
        log.append(None, &[3; 4096]).expect("buffered");
        let error = log.append(None, &[4; 4096]).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(queue.mark(), both);
        work(&queue);
        queue.settle(both).expect("both written");
        assert_eq!(frames(&path), [[1; 4096], [2; 4096]]);
    }

    #[test]
    fn a_successor_is_there_only_once_its_predecessor_is_whole() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(256 << 20));
        let mut log = Rotating::open_through(Some(&queue), dir.path()).expect("open");
        log.leave_syncs();
        let frame = vec![7; 40 << 20];
        for _ in 0..3 {
            log.append(Some(1), &frame).expect("append");
        }
        log.flush().expect("flush");
        while segments(dir.path()).len() < 2 {
            step(&queue, None);
        }
        assert_eq!(frames(&segments(dir.path())[0]).len(), 2, "both its frames");
    }

    #[test]
    fn a_later_log_of_the_same_directory_sorts_after_segments_not_made_yet() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(1 << 20));
        for n in 0..20_u8 {
            let mut log = Rotating::open_through(Some(&queue), dir.path()).expect("open");
            log.append(None, &[n]).expect("append");
            log.flush().expect("flush");
        }
        work(&queue);
        let order: Vec<_> = segments(dir.path())
            .iter()
            .flat_map(|path| frames(path))
            .collect();
        assert_eq!(order, (0..20).map(|n| vec![n]).collect::<Vec<_>>());
    }

    #[test]
    fn a_failed_write_takes_what_waited_behind_it_along_and_no_file_is_written_on() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(1 << 20));
        let open = |name: &str| {
            let dir = dir.path().join(name);
            fs::create_dir(&dir).expect("dir");
            let log = Rotating::open_through(Some(&queue), &dir).expect("open");
            (dir, log)
        };
        let (one, mut a) = open("a");
        let (two, mut b) = open("b");
        for log in [&mut a, &mut b] {
            log.append(None, b"kept").expect("append");
            log.flush().expect("flush");
        }
        work(&queue);

        let kept = queue.mark();
        a.append(None, b"refused").expect("append");
        a.flush().expect("queued");
        b.append(None, b"behind it").expect("append");
        b.flush().expect("queued");
        step(&queue, Some(libc::ENOSPC));
        assert!(!queue.is_waiting(), "nothing is written behind it");
        assert!(queue.settle(kept).is_ok(), "all before it is there");
        let told = b
            .append(None, &[0; 9000])
            .expect_err("told at the next write");
        assert_eq!(told.raw_os_error(), Some(libc::ENOSPC));
        assert!(
            queue.settle(queue.mark()).is_err(),
            "told until taken note of"
        );

        let lost = queue.mark();
        queue.reset();
        assert!(queue.settle(lost).is_err(), "it is lost all the same");
        for log in [&mut a, &mut b] {
            log.append(None, b"after").expect("append");
            log.flush().expect("flush");
        }
        work(&queue);
        for dir in [one, two] {
            let made = segments(&dir);
            assert_eq!(made.len(), 2, "each goes on in another segment");
            assert_eq!(frames(&made[0]), [b"kept"]);
            assert_eq!(frames(&made[1]), [b"after"]);
        }
    }

    #[test]
    fn a_failure_in_joined_writes_is_told_to_whoever_waits_for_the_first_of_them() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(1 << 20));
        let mut log = Rotating::open_through(Some(&queue), dir.path()).expect("open");
        work(&queue);
        log.append(None, b"first").expect("append");
        log.flush().expect("flush");
        let first = queue.mark();
        log.append(None, b"second").expect("append");
        log.flush().expect("flush");
        assert_eq!(queue.lock().jobs.len(), 1, "one write of both");
        step(&queue, Some(libc::EIO));
        assert!(queue.settle(first).is_err());
    }

    #[test]
    fn nothing_is_made_of_a_recording_deleted_before_the_queue_got_to_it() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(1 << 20));
        let mut log = Rotating::open_through(Some(&queue), dir.path()).expect("open");
        log.append(None, b"deleted").expect("append");
        let mut files = Vec::new();
        log.hand_over(&mut files).expect("hand over");
        tombstone::bury(dir.path(), "").expect("delete");
        work(&queue);
        assert!(segments(dir.path()).is_empty());
        files
            .iter()
            .try_for_each(Handle::sync_data)
            .expect("nothing to keep");
    }

    #[test]
    fn a_small_file_not_replaced_ends_no_recording_and_is_told_of_once() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Queue::new(1 << 20);
        let path = dir.path().join("made later").join("counts");
        queue.replace(&path, b"10 2".to_vec()).expect("queued");
        work(&queue);
        assert!(queue.settle(queue.mark()).is_ok(), "no end of recording");
        assert!(queue.take_unreplaced() && !queue.take_unreplaced());

        fs::create_dir(path.parent().expect("a parent")).expect("dir");
        for counts in [b"10 2".as_slice(), b"3 4"] {
            queue.replace(&path, counts.to_vec()).expect("queued");
            work(&queue);
            assert_eq!(fs::read(&path).expect("counts"), counts);
        }
        assert!(!queue.take_unreplaced());
    }

    #[test]
    fn a_full_queue_waits_and_one_nobody_works_on_does_not() {
        let dir = tempfile::tempdir().expect("dir");
        let queue = Arc::new(Queue::new(64 << 10));
        let mut log = Rotating::open_through(Some(&queue), dir.path()).expect("open");
        let worker = Arc::clone(&queue);
        let worker = thread::spawn(move || {
            let mut most = 0;
            while let Some(job) = worker.next() {
                most = most.max(worker.lock().held);
                let result = job.run();
                worker.done(job, result);
            }
            worker.abandon();
            most
        });
        for _ in 0..200 {
            log.append(None, &[1; 4000]).expect("append");
        }
        log.sync().expect("sync");
        assert_eq!(frames(&segments(dir.path())[0]).len(), 200);
        queue.close();
        assert!(worker.join().expect("worker") <= 64 << 10);
        assert!(
            log.append(None, &[1; 9000]).is_err(),
            "refused, not waited for"
        );
    }
}
