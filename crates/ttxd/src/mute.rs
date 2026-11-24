//! Launchers muted (`ttx capture mute`): what they start without a terminal, and what that starts,
//! is not recorded, as a command or as output.
//!
//! A process is muted for its life, by its number and its start; a program by its path,
//! for every process running it, matched on the file the kernel says the process runs
//! (`/proc/<pid>/exe`), which a process cannot set the way it sets its name. The daemon
//! decides at each command's arguments, and marks a muted command dark in the kernel so what
//! it goes on to start is never read. Kept in `<data>/muted`; a process's mute ends with
//! its boot.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use ttx_bpf_event::ArgsHeader;

/// What is kept of the mutes in the data directory.
const FILE: &str = "muted";
/// Launchers decided, remembered: past it the memory starts again.
const DECIDED: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Process {
    pid: u32,
    /// Its start, in clock ticks since boot (`/proc/<pid>/stat`).
    start: u64,
    name: String,
}

#[derive(Clone, Debug)]
struct Program {
    path: PathBuf,
    /// The files it has been, by device and inode: an update puts another file at the path,
    /// and a process started before it still runs the old one.
    files: Vec<(u64, u64)>,
}

pub(crate) struct Mutes {
    file: PathBuf,
    boot: String,
    processes: Vec<Process>,
    programs: Vec<Program>,
    /// Each launcher decided, by pid and start in nanoseconds since boot.
    decided: HashMap<(u32, u64), bool>,
    /// Commands not recorded for their launcher, by tgid: what they start is not either.
    muted: HashSet<u32>,
    /// Processes for the kernel to mark dark.
    pub(crate) darken: Vec<u32>,
}

/// The clock ticks a start in nanoseconds since boot shows as in `/proc/<pid>/stat`.
fn ticks(start_ns: u64) -> u64 {
    // SAFETY: sysconf reads a constant.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    start_ns / (1_000_000_000 / hz)
}

/// The file a process runs, by device and inode.
fn exe(pid: u32) -> Option<(u64, u64)> {
    fs::metadata(format!("/proc/{pid}/exe"))
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// Every process now running one of `files`.
fn running(files: &[(u64, u64)]) -> Vec<u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| exe(*pid).is_some_and(|file| files.contains(&file)))
        .collect()
}

impl Mutes {
    /// The mutes kept under `data`, this boot's processes among them. What they name and is
    /// running is marked dark again: a daemon that loaded the programs afresh has no marks.
    pub(crate) fn load(data: &Path, boot: &str) -> Mutes {
        let mut mutes = Mutes {
            file: data.join(FILE),
            boot: boot.to_owned(),
            processes: Vec::new(),
            programs: Vec::new(),
            decided: HashMap::new(),
            muted: HashSet::new(),
            darken: Vec::new(),
        };
        let text = fs::read_to_string(&mutes.file).unwrap_or_default();
        for line in text.lines() {
            let words: Vec<&str> = line.splitn(5, ' ').collect();
            match words.as_slice() {
                ["process", at, pid, start, name] if *at == boot => {
                    if let (Ok(pid), Ok(start)) = (pid.parse(), start.parse()) {
                        mutes.processes.push(Process {
                            pid,
                            start,
                            name: (*name).to_owned(),
                        });
                    }
                }
                ["program", ..] => {
                    let path = PathBuf::from(&line["program ".len()..]);
                    let files = fs::metadata(&path)
                        .map(|meta| vec![(meta.dev(), meta.ino())])
                        .unwrap_or_default();
                    mutes.programs.push(Program { path, files });
                }
                _ => {}
            }
        }
        let alive: Vec<u32> = mutes
            .processes
            .iter()
            .filter(|p| crate::live::start_ticks(p.pid) == Some(p.start))
            .map(|p| p.pid)
            .collect();
        mutes.darken.extend(alive);
        let files: Vec<(u64, u64)> = mutes
            .programs
            .iter()
            .flat_map(|p| p.files.clone())
            .collect();
        mutes.darken.extend(running(&files));
        mutes
    }

    fn save(&self) -> io::Result<()> {
        let mut text = String::new();
        for p in &self.processes {
            text.push_str(&format!(
                "process {} {} {} {}\n",
                self.boot, p.pid, p.start, p.name
            ));
        }
        for p in &self.programs {
            text.push_str(&format!("program {}\n", p.path.display()));
        }
        let new = self.file.with_extension("new");
        fs::write(&new, text)?;
        fs::rename(new, &self.file)
    }

    /// Whether the command `h` describes is not to be recorded: its launcher is muted, or it
    /// was started by a command that was not recorded for that.
    pub(crate) fn muted(&mut self, h: &ArgsHeader) -> bool {
        let launcher = (h.ppid, h.parent_start_ns);
        let muted = self.muted.contains(&h.ppid)
            || match self.decided.get(&launcher) {
                Some(muted) => *muted,
                None => {
                    // A program updated in place is another file at its path from here.
                    for p in &mut self.programs {
                        if let Ok(meta) = fs::metadata(&p.path)
                            && !p.files.contains(&(meta.dev(), meta.ino()))
                        {
                            p.files.push((meta.dev(), meta.ino()));
                        }
                    }
                    let muted = self
                        .processes
                        .iter()
                        .any(|p| p.pid == h.ppid && p.start == ticks(h.parent_start_ns))
                        || (!self.programs.is_empty()
                            && exe(h.ppid).is_some_and(|file| {
                                self.programs.iter().any(|p| p.files.contains(&file))
                            }));
                    if self.decided.len() >= DECIDED {
                        self.decided.clear();
                    }
                    self.decided.insert(launcher, muted);
                    muted
                }
            };
        if muted {
            self.muted.insert(h.tgid);
            self.darken.push(h.tgid);
        }
        muted
    }

    /// A process has exited: its number is another's from here.
    pub(crate) fn exited(&mut self, tgid: u32) {
        self.muted.remove(&tgid);
    }

    /// Mute the running process `pid`, for its life: its name, and its start in ticks.
    /// `judged` is the start it had when the caller was found to be its owner, where that
    /// was asked: another process at that number by now is left alone.
    pub(crate) fn mute_process(
        &mut self,
        pid: u32,
        judged: Option<Option<u64>>,
    ) -> Result<(String, u64), String> {
        let start = crate::live::start_ticks(pid).ok_or_else(|| format!("no process {pid}"))?;
        if judged.is_some_and(|then| then != Some(start)) {
            return Err(format!("process {pid} ended while this was decided"));
        }
        let name: String = fs::read_to_string(format!("/proc/{pid}/comm"))
            .unwrap_or_default()
            .trim()
            .chars()
            .filter(|c| !ttx_api::hidden(*c) && *c != '\n')
            .collect();
        if !self
            .processes
            .iter()
            .any(|p| p.pid == pid && p.start == start)
        {
            self.processes.push(Process {
                pid,
                start,
                name: name.clone(),
            });
            self.save()
                .map_err(|e| format!("{}: {e}", self.file.display()))?;
        }
        self.decided.clear();
        self.darken.push(pid);
        Ok((name, start))
    }

    /// Mute the program at `path`: every process running it, now and later.
    pub(crate) fn mute_program(&mut self, path: &Path) -> Result<PathBuf, String> {
        let path = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
        // Kept a line a mute.
        if path.as_os_str().as_encoded_bytes().contains(&b'\n') {
            return Err("a program's path with a line break in it is not muted".into());
        }
        let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a program", path.display()));
        }
        let file = (meta.dev(), meta.ino());
        match self.programs.iter_mut().find(|p| p.path == path) {
            Some(p) if !p.files.contains(&file) => p.files.push(file),
            Some(_) => {}
            None => {
                self.programs.push(Program {
                    path: path.clone(),
                    files: vec![file],
                });
                self.save()
                    .map_err(|e| format!("{}: {e}", self.file.display()))?;
            }
        }
        self.decided.clear();
        self.darken.extend(running(&[file]));
        Ok(path)
    }

    /// Take a mute off: a process by its number, a program by its path. What was marked dark
    /// stays so until it exits.
    pub(crate) fn unmute(
        &mut self,
        pid: Option<u32>,
        program: Option<&Path>,
        judged: Option<Option<u64>>,
    ) -> Result<bool, String> {
        let program = program.map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.to_owned()));
        let before = self.processes.len() + self.programs.len();
        // Judged its owner's by one start (or as ended): a mute of another process that has
        // the number by now is not this caller's to lift.
        let stale = |p: &Process| crate::live::start_ticks(p.pid) != Some(p.start);
        // A mute left by a process that has ended is anyone's to clear from the list.
        let meant = |p: &Process| match judged {
            None => true,
            Some(Some(start)) => p.start == start || stale(p),
            Some(None) => stale(p),
        };
        self.processes.retain(|p| Some(p.pid) != pid || !meant(p));
        self.programs.retain(|p| Some(&p.path) != program.as_ref());
        let changed = before != self.processes.len() + self.programs.len();
        if changed {
            self.decided.clear();
            self.save()
                .map_err(|e| format!("{}: {e}", self.file.display()))?;
        }
        Ok(changed)
    }

    /// Each mute in force, as a line; a process's with its owner, for a listing by user.
    pub(crate) fn list(&self) -> Vec<(Option<u32>, String)> {
        self.processes
            .iter()
            .map(|p| {
                (
                    crate::live::uid_of(p.pid),
                    format!("process {} ({}), for its life", p.pid, p.name),
                )
            })
            .chain(
                self.programs
                    .iter()
                    .map(|p| (None, format!("program {}", p.path.display()))),
            )
            .collect()
    }
}

/// A launcher whose runs are asked for.
pub(crate) enum Launched {
    /// A process, by its number and its start in clock ticks, this boot.
    Process(u32, u64),
    /// A program, by its path.
    Program(PathBuf),
}

/// The runs of user `uid` (every user's, for none) the launcher `by` opened, by id: by the
/// note beside each run (its launcher's name and number, the program it ran, its boot and
/// start), or by a run's first frame where an older note lacks them. A user's catch-all is
/// no launcher's.
pub(crate) fn runs_of(data: &Path, uid: Option<u32>, by: &Launched) -> Vec<String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let users: Vec<PathBuf> = match uid {
        Some(uid) => vec![data.join("runs").join(uid.to_string())],
        None => fs::read_dir(data.join("runs"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect(),
    };
    let mut found = Vec::new();
    for user in users {
        for run in fs::read_dir(&user).into_iter().flatten().flatten() {
            let note = fs::read_to_string(run.path().join(ttx_log::tombstone::RUN_LAUNCHER))
                .unwrap_or_default();
            let lines: Vec<&str> = note.lines().collect();
            let pid: Option<u32> = lines
                .first()
                .and_then(|l| l.rsplit(' ').next())
                .and_then(|p| p.parse().ok());
            let (noted_boot, start_ns) = lines
                .get(3)
                .and_then(|l| l.split_once(' '))
                .map_or((None, None), |(b, s)| {
                    (Some(b.to_owned()), s.parse::<u64>().ok())
                });
            let first = || first_run_frame(&run.path());
            let matched = match by {
                Launched::Process(want, ticks_wanted) => {
                    let (boot_id, start) = match (noted_boot, start_ns) {
                        (Some(b), Some(s)) => (b, s),
                        _ => match first() {
                            Some(r) if r.launcher_pid == *want => (r.boot_id, r.launcher_start_ns),
                            _ => continue,
                        },
                    };
                    pid == Some(*want) && boot_id == boot.trim() && ticks(start) == *ticks_wanted
                }
                Launched::Program(path) => match lines.get(2) {
                    Some(exe) if !exe.is_empty() => Path::new(exe) == path,
                    // A note that could not say its program: not this one's to delete.
                    Some(_) if lines.len() >= 4 => false,
                    // An older note: by its name, as its process had it (at most 15 bytes).
                    _ => {
                        let comm = lines
                            .first()
                            .and_then(|l| l.rsplit_once(' '))
                            .map(|(c, _)| c);
                        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        comm.is_some_and(|c| {
                            !c.is_empty() && name.starts_with(c) && c.len() == name.len().min(15)
                        })
                    }
                },
            };
            if matched && let Some(id) = run.file_name().to_str() {
                found.push(id.to_owned());
            }
        }
    }
    found
}

/// A run's first frame, while retention has left it.
fn first_run_frame(dir: &Path) -> Option<ttx_frame::v1::Run> {
    let mut segments: Vec<PathBuf> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segments.sort();
    let mut reader = ttx_log::Reader::open(segments.first()?).ok()?;
    let frame = ttx_frame::decode(&reader.next()?.ok()?).ok()?;
    match frame.body? {
        ttx_frame::v1::frame::Body::Run(run) => Some(run),
        _ => None,
    }
}

/// An open run whose launcher still runs.
pub(crate) struct Running {
    /// `runs/<uid>/<id>`.
    pub key: String,
    pub uid: u32,
    pub pid: u32,
    pub comm: String,
    /// When the run's files last changed.
    pub written_unix_ns: u64,
}

/// The open runs of user `uid` (every user's, for none) whose launcher is still the
/// process the note beside the run names, this boot. A run left open by a lost exit or a
/// failed seal, and a user's catch-all, run nothing and are left out.
pub(crate) fn open_runs(data: &Path, uid: Option<u32>) -> Vec<Running> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let users: Vec<PathBuf> = match uid {
        Some(uid) => vec![data.join("runs").join(uid.to_string())],
        None => fs::read_dir(data.join("runs"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect(),
    };
    let mut found = Vec::new();
    for user in users {
        let Some(uid) = user.file_name().and_then(|n| n.to_str()?.parse().ok()) else {
            continue;
        };
        for run in fs::read_dir(&user).into_iter().flatten().flatten() {
            let dir = run.path();
            if dir.join(ttx_log::tombstone::RUN_CLOSED).exists() {
                continue;
            }
            let Ok(note) = fs::read_to_string(dir.join(ttx_log::tombstone::RUN_LAUNCHER)) else {
                continue;
            };
            let lines: Vec<&str> = note.lines().collect();
            let (comm, pid) = match lines.first().map(|l| l.rsplit_once(' ')) {
                Some(Some((comm, pid))) => (comm, pid),
                _ => ("", lines.first().copied().unwrap_or_default()),
            };
            let Ok(pid) = pid.parse::<u32>() else {
                continue;
            };
            let alive = lines
                .get(3)
                .and_then(|l| l.split_once(' '))
                .and_then(|(b, start)| Some((b, start.parse::<u64>().ok()?)))
                .is_some_and(|(b, start)| {
                    b == boot.trim() && crate::live::start_ticks(pid) == Some(ticks(start))
                });
            let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if pid == 0 || !alive {
                continue;
            }
            let written_unix_ns = fs::read_dir(&dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| e.metadata().ok()?.modified().ok())
                .max()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
            found.push(Running {
                key: format!("runs/{uid}/{name}"),
                uid,
                pid,
                comm: comm.to_owned(),
                written_unix_ns,
            });
        }
    }
    found.sort_by(|a, b| a.key.cmp(&b.key));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(tgid: u32, ppid: u32, parent_start_ns: u64) -> ArgsHeader {
        ArgsHeader {
            version: ttx_bpf_event::ARGS_VERSION,
            len: 0,
            ts_ns: 0,
            pid: tgid,
            tgid,
            total: 0,
            uid: 1000,
            ppid,
            pgid: tgid,
            sid: tgid,
            reserved: 0,
            parent_start_ns,
            parent_tty: 0,
            session_slice: 0,
            cid: 0,
            stdio: Default::default(),
        }
    }

    #[test]
    fn a_muted_launcher_its_commands_and_theirs_go_unrecorded_and_the_mute_is_kept() {
        let data = tempfile::tempdir().expect("tempdir");
        let me = std::process::id();
        let start = crate::live::start_ticks(me).expect("own start");
        let mut mutes = Mutes::load(data.path(), "boot");
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let my_start_ns = start * (1_000_000_000 / hz);
        assert!(!mutes.muted(&header(10, me, my_start_ns)));
        // Judged its owner's while it was another process: left alone, and not marked dark.
        for other in [Some(start + 1), None] {
            assert!(mutes.mute_process(me, Some(other)).is_err());
        }
        assert!(mutes.darken.is_empty() && !mutes.muted(&header(10, me, my_start_ns)));
        mutes.mute_process(me, Some(Some(start))).expect("mute");
        assert!(mutes.darken.contains(&me));
        // Decided again after the mute: muted now, and so is what that command starts.
        assert!(mutes.muted(&header(11, me, my_start_ns)));
        assert!(mutes.muted(&header(12, 11, 5)));
        // Another process at the number is not.
        assert!(!mutes.muted(&header(13, me, my_start_ns + 1_000_000_000)));
        mutes.exited(11);
        assert!(!mutes.muted(&header(14, 11, 6)));
        // Kept for this boot, and not past it.
        assert_eq!(Mutes::load(data.path(), "boot").processes.len(), 1);
        assert!(Mutes::load(data.path(), "other").processes.is_empty());
        // Lifted only for the process the caller was found to own: not another at the
        // number, and not as an ended one while it lives.
        for other in [Some(start + 1), None] {
            assert!(!mutes.unmute(Some(me), None, Some(other)).expect("left"));
        }
        assert!(
            mutes
                .unmute(Some(me), None, Some(Some(start)))
                .expect("unmute")
        );
        // Root names a process by its number alone.
        mutes.mute_process(me, None).expect("mute again");
        assert!(mutes.unmute(Some(me), None, None).expect("root's unmute"));
        assert!(!mutes.muted(&header(15, me, my_start_ns)));
    }

    #[test]
    fn a_program_is_muted_by_the_file_its_processes_run() {
        let data = tempfile::tempdir().expect("tempdir");
        let mut mutes = Mutes::load(data.path(), "boot");
        let me = std::process::id();
        let own = fs::read_link(format!("/proc/{me}/exe")).expect("exe");
        mutes.mute_program(&own).expect("mute");
        // This test process runs that file: whatever it starts is muted, and it is marked.
        assert!(mutes.darken.contains(&me));
        assert!(mutes.muted(&header(20, me, 1)));
        let kept = Mutes::load(data.path(), "boot");
        assert_eq!(kept.programs.len(), 1);
        assert!(kept.darken.contains(&me));
    }

    #[test]
    fn a_deleting_mute_takes_its_launchers_runs_and_no_others() {
        let data = tempfile::tempdir().expect("tempdir");
        let me = std::process::id();
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let start_ns = crate::live::start_ticks(me).expect("own start") * (1_000_000_000 / hz);
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
        let boot = boot.trim();
        let run = |uid: u32, name: &str, note: String| {
            let dir = data.path().join("runs").join(uid.to_string()).join(name);
            fs::create_dir_all(&dir).expect("run dir");
            fs::write(dir.join(ttx_log::tombstone::RUN_LAUNCHER), note).expect("note");
        };
        run(
            7,
            "mine",
            format!("agent {me}\n\n/usr/bin/agent\n{boot} {start_ns}\n"),
        );
        // The same number, another process: started later, or in another boot.
        run(
            7,
            "later",
            format!(
                "agent {me}\n\n/usr/bin/agent\n{boot} {}\n",
                start_ns + 5_000_000_000
            ),
        );
        run(
            7,
            "reboot",
            format!("agent {me}\n\n/usr/bin/agent\nother {start_ns}\n"),
        );
        run(
            8,
            "theirs",
            format!("agent {me}\n\n/usr/bin/agent\n{boot} {start_ns}\n"),
        );
        run(
            7,
            "other-program",
            format!("tool 1\n\n/usr/bin/tool\n{boot} 0\n"),
        );
        let ticks = crate::live::start_ticks(me).expect("own start");
        let mut by_process = runs_of(data.path(), Some(7), &Launched::Process(me, ticks));
        by_process.sort();
        assert_eq!(by_process.len(), 1, "{by_process:?}");
        assert!(by_process[0].ends_with("mine"), "{by_process:?}");
        // Root's: every user's runs of that program.
        let mut by_program = runs_of(
            data.path(),
            None,
            &Launched::Program("/usr/bin/agent".into()),
        );
        by_program.sort();
        assert_eq!(by_program.len(), 4, "{by_program:?}");
    }

    #[test]
    fn only_an_open_run_whose_launcher_still_runs_is_running() {
        let data = tempfile::tempdir().expect("data");
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
        let me = std::process::id();
        // SAFETY: sysconf reads a constant.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let start_ns = crate::live::start_ticks(me).expect("own start") * (1_000_000_000 / hz);
        let run = |name: &str, note: String, closed: bool| {
            let dir = data.path().join("runs/1000").join(name);
            fs::create_dir_all(&dir).expect("run dir");
            fs::write(dir.join(ttx_log::tombstone::RUN_LAUNCHER), note).expect("note");
            if closed {
                fs::write(dir.join(ttx_log::tombstone::RUN_CLOSED), b"").expect("closed");
            }
        };
        let note = |pid: u32, start: u64| format!("agent x {pid}\n\n\n{} {start}\n", boot.trim());
        run("a-live", note(me, start_ns), false);
        run("b-sealed", note(me, start_ns), true);
        run("c-reused-pid", note(me, start_ns + 10_000_000_000), false);
        run("d-catch-all", format!("\n\n\n{} 0\n", boot.trim()), false);
        run(
            "e-other-boot",
            format!("agent x {me}\n\n\nnot-this-boot {start_ns}\n"),
            false,
        );
        let found = open_runs(data.path(), None);
        let keys: Vec<_> = found.iter().map(|r| r.key.as_str()).collect();
        assert_eq!(keys, ["runs/1000/a-live"]);
        assert_eq!(
            (found[0].uid, found[0].pid, found[0].comm.as_str()),
            (1000, me, "agent x")
        );
        assert!(found[0].written_unix_ns > 0);
        let mine: Vec<_> = open_runs(data.path(), Some(1000))
            .into_iter()
            .map(|r| r.key)
            .collect();
        assert_eq!(mine, ["runs/1000/a-live"]);
        assert!(open_runs(data.path(), Some(1001)).is_empty());
    }
}
