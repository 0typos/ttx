//! Launchers muted (`ttx capture mute`): what they start without a terminal, and what that starts,
//! is not recorded, as a command or as output.
//!
//! A process is muted for its life, by its number and its start; a program by its path,
//! for every process running it, matched on the file the kernel says the process runs
//! (`/proc/<pid>/exe`), which a process cannot set the way it sets its name. The daemon
//! decides at each command's arguments, and marks a muted command dark in the kernel so what
//! it goes on to start is never read. Kept in `<data>/muted`; a process's mute ends with
//! its boot.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ttx_bpf_event::ArgsHeader;

use crate::server::run_activity::RunKey;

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

impl Program {
    fn matches(&mut self, file: (u64, u64)) -> bool {
        if self.files.contains(&file) {
            return true;
        }

        // Remember the replacement too. Processes can still run the old file.
        let Ok(meta) = fs::metadata(&self.path) else {
            return false;
        };
        let current = (meta.dev(), meta.ino());
        if !self.files.contains(&current) {
            self.files.push(current);
        }
        current == file
    }
}

pub(crate) struct Mutes {
    file: PathBuf,
    boot: String,
    processes: Vec<Process>,
    programs: Vec<Program>,
    /// A failed startup read cannot be treated as an empty policy.
    unavailable: bool,
    /// Only decisions stable across exec, by PID and start time since boot.
    decided: HashMap<(u32, u64), bool>,
    /// Latest muted exec by tgid, on the same monotonic clock as exits.
    muted: HashMap<u32, u64>,
    /// Processes for the kernel to mark dark.
    pub(crate) darken: Vec<u32>,
}

/// The clock ticks a start in nanoseconds since boot shows as in `/proc/<pid>/stat`.
pub(crate) fn ticks(start_ns: u64) -> u64 {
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
    if files.is_empty() {
        return Vec::new();
    }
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
            unavailable: false,
            decided: HashMap::new(),
            muted: HashMap::new(),
            darken: Vec::new(),
        };
        if let Err(error) = mutes.restore() {
            eprintln!("ttxd: cannot load saved mutes: {}", error.kind());
            mutes.processes.clear();
            mutes.programs.clear();
            mutes.unavailable = true;
            return mutes;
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
            .flat_map(|p| p.files.iter().copied())
            .collect();
        mutes.darken.extend(running(&files));
        mutes
    }

    pub(crate) fn check_loaded(&self) -> Result<(), &'static str> {
        if self.unavailable {
            Err(
                "Saved mutes could not be read. New commands outside terminals are not being recorded. Repair the muted file in the data directory and restart ttxd.",
            )
        } else {
            Ok(())
        }
    }

    fn restore(&mut self) -> io::Result<()> {
        let mut file = match fs::File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&self.file)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        if !file.metadata()?.is_file() {
            return Err(invalid());
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;

        // Each saved record ends with LF. A torn final path could otherwise
        // turn a program mute into a mute of a different executable.
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(invalid());
        }
        for line in text.lines() {
            if let Some(path) = line.strip_prefix("program ") {
                let path = PathBuf::from(path);
                if !path.is_absolute() || line.contains('\0') {
                    return Err(invalid());
                }
                let files = fs::metadata(&path)
                    .map(|meta| vec![(meta.dev(), meta.ino())])
                    .unwrap_or_default();
                self.programs.push(Program { path, files });
            } else if let Some(process) = line.strip_prefix("process ") {
                let mut fields = process.splitn(4, ' ');
                let boot = fields
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(invalid)?;
                let pid = fields
                    .next()
                    .and_then(|p| p.parse().ok())
                    .filter(|pid| *pid != 0)
                    .ok_or_else(invalid)?;
                let start = fields
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(invalid)?;
                let name = fields.next().ok_or_else(invalid)?;
                if boot == self.boot {
                    self.processes.push(Process {
                        pid,
                        start,
                        name: name.to_owned(),
                    });
                }
            } else {
                return Err(invalid());
            }
        }
        Ok(())
    }

    /// The rename commits the change. A failed write must leave both the
    /// active policy and its cached decisions as the caller last saw them.
    fn replace(&mut self, processes: Vec<Process>, programs: Vec<Program>) -> Result<(), String> {
        let mut text = String::new();
        for p in &processes {
            text.push_str(&format!(
                "process {} {} {} {}\n",
                self.boot, p.pid, p.start, p.name
            ));
        }
        for p in &programs {
            text.push_str(&format!("program {}\n", p.path.display()));
        }
        let new = self.file.with_extension("new");
        fs::File::options()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&new)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .and_then(|()| fs::rename(new, &self.file))
            .map_err(|e| format!("{}: {e}", self.file.display()))?;
        self.processes = processes;
        self.programs = programs;
        self.decided.clear();
        Ok(())
    }

    #[cfg(test)]
    fn muted(&mut self, h: &ArgsHeader) -> bool {
        self.muted_with_exits(h, |_, _| false)
    }

    /// An exec can follow reparenting before the kernel receives a dark
    /// mark. Keep the process muted across images, even if its CID changed.
    pub(crate) fn muted_with_exits(
        &mut self,
        h: &ArgsHeader,
        exited_between: impl Fn(u64, u64) -> bool,
    ) -> bool {
        if self.unavailable {
            // Do not admit new commands or leave spurious marks on pinned
            // hooks. Terminal capture and already-open outputs can continue.
            return true;
        }
        let muted = self.muted.contains_key(&h.ppid)
            || self.launcher_muted(h)
            || self
                .muted
                .get(&h.tgid)
                .is_some_and(|&last| !exited_between(last, h.ts_ns));
        if muted {
            let latest = self.muted.entry(h.tgid).or_default();
            *latest = (*latest).max(h.ts_ns);

            // A mark for a dead command could reach a reused PID.
            if !exited_between(h.ts_ns, u64::MAX) {
                self.darken.push(h.tgid);
            }
        }
        muted
    }

    /// Whether process `pid` is muted itself: named by a mute, by its number or its program, or
    /// started by one that is.
    pub(crate) fn holds(&mut self, pid: u32) -> bool {
        self.unavailable
            || self.muted.contains_key(&pid)
            || self
                .processes
                .iter()
                .any(|p| p.pid == pid && crate::live::start_ticks(pid) == Some(p.start))
            || (!self.programs.is_empty()
                && exe(pid).is_none_or(|file| self.programs.iter_mut().any(|p| p.matches(file))))
    }

    fn launcher_muted(&mut self, h: &ArgsHeader) -> bool {
        if self.processes.is_empty() && self.programs.is_empty() {
            return false;
        }
        let launcher = (h.ppid, h.parent_start_ns);
        if let Some(&muted) = self.decided.get(&launcher) {
            return muted;
        }

        let muted = self
            .processes
            .iter()
            .any(|p| p.pid == h.ppid && p.start == ticks(h.parent_start_ns))
            || (!self.programs.is_empty()
                && exe(h.ppid)
                    .is_some_and(|file| self.programs.iter_mut().any(|p| p.matches(file))));

        // An exec preserves PID and start time. A negative program decision
        // can become wrong before the exec event reaches the other ring.
        if muted || self.programs.is_empty() {
            if self.decided.len() >= DECIDED {
                self.decided.clear();
            }
            self.decided.insert(launcher, muted);
        }
        muted
    }

    /// Arguments drain ahead of queued exits. A suppressed command has
    /// no recorded start, so guard its descendants here, including ties.
    pub(crate) fn exited(&mut self, tgid: u32, mono_ns: u64) {
        if !self.muted.is_empty()
            && let std::collections::hash_map::Entry::Occupied(entry) = self.muted.entry(tgid)
            && *entry.get() < mono_ns
        {
            entry.remove();
        }
    }

    /// Mute the running process `pid`, for its life: its name, and its start in ticks.
    /// `judged` is the start it had when the caller was found to be its owner, where that
    /// was asked: another process at that number by now is left alone.
    pub(crate) fn mute_process(
        &mut self,
        pid: u32,
        judged: Option<Option<u64>>,
    ) -> Result<(String, u64), String> {
        self.check_loaded()?;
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
            let mut processes = self.processes.clone();
            processes.push(Process {
                pid,
                start,
                name: name.clone(),
            });
            self.replace(processes, self.programs.clone())?;
        }
        self.darken.push(pid);
        Ok((name, start))
    }

    /// Mute the program at `path`: every process running it, now and later.
    pub(crate) fn mute_program(&mut self, path: &Path) -> Result<PathBuf, String> {
        self.check_loaded()?;
        let path = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;

        // One line per mute, with the exact name restored on restart.
        if path.to_str().is_none_or(|path| path.contains(['\n', '\r'])) {
            return Err("a program mute requires a single-line UTF-8 path".into());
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
                let mut programs = self.programs.clone();
                programs.push(Program {
                    path: path.clone(),
                    files: vec![file],
                });
                self.replace(self.processes.clone(), programs)?;
            }
        }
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
        self.check_loaded()?;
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
        let mut processes = self.processes.clone();
        let mut programs = self.programs.clone();
        processes.retain(|p| Some(p.pid) != pid || !meant(p));
        programs.retain(|p| Some(&p.path) != program.as_ref());
        let changed = before != processes.len() + programs.len();
        if changed {
            self.replace(processes, programs)?;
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

/// A launcher recorded on this boot. Check the lifetime after joining
/// current run members so a reused PID cannot contribute its activity.
pub(crate) struct Launcher {
    pub key: String,
    pub run: RunKey,
    pub pid: u32,
    pub comm: String,
    pub start_ticks: u64,
}

fn launcher(run: RunKey, key: String, note: &str, boot: &str) -> Option<Launcher> {
    let mut lines = note.lines();
    let first = lines.next()?;
    let (comm, pid) = first.rsplit_once(' ').unwrap_or(("", first));
    let pid: u32 = pid.parse().ok()?;
    let (recorded_boot, start) = lines.nth(2)?.split_once(' ')?;
    if pid == 0 || boot.is_empty() || recorded_boot != boot {
        return None;
    }
    Some(Launcher {
        key,
        run,
        pid,
        comm: comm.to_owned(),
        start_ticks: ticks(start.parse().ok()?),
    })
}

/// Look only at the daemon's open runs. A failed seal and a user's
/// catch-all have no live launcher.
pub(crate) fn launchers(
    data: &Path,
    boot: &str,
    uid: Option<u32>,
    open: impl IntoIterator<Item = RunKey>,
) -> Vec<Launcher> {
    let mut found: Vec<_> = open
        .into_iter()
        .filter(|run| uid.is_none_or(|uid| uid == run.uid))
        .filter_map(|run| {
            let key = format!("runs/{}/{}", run.uid, run.id);
            let dir = data.join(&key);
            if dir.join(ttx_log::tombstone::RUN_CLOSED).try_exists().ok()?
                || ttx_log::tombstone::is_tombstoned(&dir)
            {
                return None;
            }
            let note = fs::read_to_string(dir.join(ttx_log::tombstone::RUN_LAUNCHER)).ok()?;
            launcher(run, key, &note, boot)
        })
        .collect();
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
            rules: 0,
            parent_start_ns,
            parent_tty: 0,
            session_slice: 0,
            cid: 0,
            stdio: Default::default(),
        }
    }

    #[test]
    fn an_exit_must_follow_the_latest_muted_exec_even_if_arguments_arrive_out_of_order() {
        let data = tempfile::tempdir().unwrap();
        let mut mutes = Mutes::load(data.path(), "boot");
        mutes.muted.insert(3, 5);
        for ts_ns in [22, 9] {
            assert!(mutes.muted(&ArgsHeader {
                ts_ns,
                ..header(7, 3, 50)
            }));
        }
        mutes.exited(7, 19);
        mutes.exited(7, 22);
        assert!(mutes.muted(&header(8, 7, 60)));
        mutes.exited(7, 23);
        assert!(!mutes.muted(&header(9, 7, 70)));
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
        mutes.exited(11, 1);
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
    fn an_unmuted_launcher_can_exec_a_muted_program_without_changing_pid() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let data = tempfile::tempdir().unwrap();
        let mut mutes = Mutes::load(data.path(), "boot");
        mutes.mute_program(Path::new("/bin/cat")).unwrap();
        let mut child = Command::new("/bin/sh")
            .args(["-c", "echo ready; read -r go; exec /bin/cat"])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(output.next().unwrap().unwrap(), "ready");
        let pid = child.id();
        // SAFETY: sysconf reads a constant.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let start = crate::live::start_ticks(pid).unwrap() * (1_000_000_000 / hz);
        let was_muted = mutes.muted(&header(1, pid, start));
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"go\nreplaced\n")
            .unwrap();
        assert_eq!(output.next().unwrap().unwrap(), "replaced");
        let now_muted = mutes.muted(&header(2, pid, start));
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        assert!(!was_muted && now_muted);
    }

    #[test]
    fn a_failed_mute_does_not_turn_a_retry_into_an_unsaved_success() {
        let data = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut mutes = Mutes::load(data.path(), "boot");
        let blocked = mutes.file.with_extension("new");
        fs::create_dir(&blocked).unwrap();
        assert!(mutes.mute_process(me, None).is_err());
        assert!(mutes.mute_program(Path::new("/bin/cat")).is_err());
        assert!(mutes.list().is_empty());
        assert!(mutes.darken.is_empty());
        fs::remove_dir(&blocked).unwrap();
        mutes.mute_process(me, None).unwrap();
        mutes.mute_program(Path::new("/bin/cat")).unwrap();
        assert_eq!(Mutes::load(data.path(), "boot").list().len(), 2);
    }

    #[test]
    fn a_failed_unmute_leaves_the_active_policy_intact() {
        let data = tempfile::tempdir().unwrap();
        let me = std::process::id();
        let mut mutes = Mutes::load(data.path(), "boot");
        mutes.mute_process(me, None).unwrap();
        let prior = mutes.list();
        let blocked = mutes.file.with_extension("new");
        fs::create_dir(&blocked).unwrap();
        assert!(mutes.unmute(Some(me), None, None).is_err());
        assert_eq!(mutes.list(), prior);
        assert_eq!(Mutes::load(data.path(), "boot").list(), prior);
        fs::remove_dir(&blocked).unwrap();
        assert!(mutes.unmute(Some(me), None, None).unwrap());
        assert!(Mutes::load(data.path(), "boot").list().is_empty());
    }

    #[test]
    fn a_damaged_mute_file_suppresses_commands_without_changing_the_persisted_policy() {
        let data = tempfile::tempdir().unwrap();
        let path = data.path().join(FILE);
        for raw in [
            &b"program\n"[..],
            b"program /missing/saved\nprocess boot 43",
            b"program /missing/unterminated",
            b"process boot 42 not-a-number name\n",
            b"process  42 3 name\n",
            b"process boot 0 3 name\n",
            b"program /tmp/bad\xffname\n",
        ] {
            fs::write(&path, raw).unwrap();
            let mut mutes = Mutes::load(data.path(), "boot");
            assert!(mutes.muted(&header(4, 5, 6)));
            assert!(mutes.darken.is_empty());
            assert!(mutes.mute_process(std::process::id(), None).is_err());
            assert!(
                mutes
                    .unmute(None, Some(Path::new("/missing/saved")), None)
                    .is_err()
            );
            assert_eq!(fs::read(&path).unwrap(), raw);
        }
        fs::write(
            &path,
            b"process boot 12 3 \nprocess stale 13 4 old\nprogram /missing/has spaces\r\n",
        )
        .unwrap();
        let mutes = Mutes::load(data.path(), "boot");
        assert_eq!(mutes.processes.len(), 1);
        assert_eq!(mutes.programs[0].path, Path::new("/missing/has spaces"));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(Mutes::load(data.path(), "boot").muted(&header(4, 5, 6)));
    }

    #[test]
    fn a_program_mute_must_round_trip_the_exact_canonical_path() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let data = tempfile::tempdir().unwrap();
        let mut mutes = Mutes::load(data.path(), "boot");
        for (i, bytes) in [b"bad\xff", b"bad\n", b"bad\r"].into_iter().enumerate() {
            let target = data.path().join(std::ffi::OsStr::from_bytes(bytes));
            let alias = data.path().join(i.to_string());
            fs::write(&target, b"").unwrap();
            symlink(target, &alias).unwrap();
            assert!(mutes.mute_program(&alias).is_err());
        }
        assert!(!mutes.file.exists());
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
    fn launcher_candidates_require_an_open_run_on_this_boot() {
        let data = tempfile::tempdir().expect("data");
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
        let me = std::process::id();
        // SAFETY: sysconf reads a constant.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let start_ns = crate::live::start_ticks(me).expect("own start") * (1_000_000_000 / hz);
        let key = |n| RunKey {
            uid: 1000,
            id: ttx_id::Id::from_u128(n),
        };
        let run = |n, note: String, closed: bool| {
            let dir = data.path().join("runs/1000").join(key(n).id.to_string());
            fs::create_dir_all(&dir).expect("run dir");
            fs::write(dir.join(ttx_log::tombstone::RUN_LAUNCHER), note).expect("note");
            if closed {
                fs::write(dir.join(ttx_log::tombstone::RUN_CLOSED), b"").expect("closed");
            }
        };
        let note = |pid: u32, start: u64| format!("agent x {pid}\n\n\n{} {start}\n", boot.trim());
        run(1, note(me, start_ns), false);
        run(2, note(me, start_ns), true);
        run(3, note(me, start_ns + 10_000_000_000), false);
        run(4, format!("\n\n\n{} 0\n", boot.trim()), false);
        run(
            5,
            format!("agent x {me}\n\n\nnot-this-boot {start_ns}\n"),
            false,
        );
        let open = || (1..=5).map(key);
        let found = launchers(data.path(), boot.trim(), None, open());
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].key, format!("runs/1000/{}", key(1).id));
        assert_eq!(found[0].pid, me);
        assert_eq!(found[0].comm, "agent x");
        assert_eq!(found[0].start_ticks, ticks(start_ns));
        assert_eq!(found[1].run, key(3));
        assert_ne!(found[1].start_ticks, ticks(start_ns));
        assert_eq!(
            launchers(data.path(), boot.trim(), Some(1000), open()).len(),
            2
        );
        assert!(launchers(data.path(), boot.trim(), Some(1001), open()).is_empty());
        assert!(launcher(key(1), String::new(), "abc 10\n\n\n 0\n", "").is_none());

        // The ledger can precede physical cleanup of the launcher's note.
        let parent = data.path().join("runs/1000");
        ttx_log::removals::append(
            &parent,
            &[ttx_log::removals::Removal::recording(
                &key(1).id.to_string(),
                0,
                1,
            )],
            true,
        )
        .unwrap();
        fs::write(
            parent
                .join(key(3).id.to_string())
                .join(ttx_log::tombstone::TOMBSTONE),
            b"deleted",
        )
        .unwrap();
        assert!(launchers(data.path(), boot.trim(), None, open()).is_empty());
    }
}
