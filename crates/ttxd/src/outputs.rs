//! The files a command's standard output and error go to (POSITIONS P128): the path of each,
//! and the file itself to read back at the command's end. They are a recorded user's, who
//! chooses what they are and when the command closes them, so they are opened by
//! [`Shortly`](crate::aside::Shortly) and never where terminals are drained.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::OnceLock;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, StatxFlags, open, statx};
use ttx_bpf_event::StdioFact;

use crate::script;

/// How long capture waits for these looks at once, and again in each second.
pub(crate) const WAIT: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 50 });

/// Filesystems whose files are read back: local ones, which answer without waiting on a
/// server or a user's process (ext4, btrfs, xfs, tmpfs, f2fs, zfs). Not an overlay, whose
/// layers can be any other, a user's own FUSE mount among them.
const LOCAL: [u32; 6] = [
    0xEF53,
    0x9123_683E,
    0x5846_5342,
    0x0102_1994,
    0xF2F5_2010,
    0x2FC1_2FC1,
];

/// The files to look at of a command that just started, as the kernel named them.
pub(crate) struct Started {
    tgid: u32,
    files: [Option<Known>; 2],
}

/// What the kernel said of one of them.
#[derive(Clone, Copy)]
struct Known {
    ino: u64,

    /// Wanted at the command's end.
    hold: bool,
}

/// A file as it was found.
pub(crate) struct Named {
    pub(crate) path: String,

    /// Where it is wanted at the command's end.
    pub(crate) held: Option<Held>,
}

/// A file that a command writes to, held by name only. Once its user has removed it, letting it
/// go frees it, which took 1.7 s for 16 GB in memory: that is done on a thread for it, whoever
/// drops this.
pub(crate) struct Held {
    file: Option<File>,

    /// The mounts of the process it was asked of, to be read when it is wanted.
    mounts: Option<File>,
}

impl Held {
    pub(crate) fn new(file: File, mounts: Option<File>) -> Held {
        Held {
            file: Some(file),
            mounts,
        }
    }

    /// The file opened to be read, if it is on a local filesystem by the mount it was found
    /// through: the process can have put another in its place that has the same number.
    /// Refused at once where a process holds a write lease on it, which would keep an open
    /// waiting for `fs.lease-break-time`.
    pub(crate) fn open(&self) -> Option<File> {
        let held = self.file.as_ref()?.as_raw_fd();
        let local = |mounts: &File| script::is_local(held, mounts) == Some(true);

        // A command in a sandbox can be given a file from outside, on a mount that is not among
        // its own but the host's.
        let host = || File::open("/proc/1/mountinfo").is_ok_and(|mounts| local(&mounts));
        if !self.mounts.as_ref().is_some_and(local) && !host() {
            return None;
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{held}"))
            .ok()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        static LET_GO: OnceLock<Option<Sender<[Option<File>; 2]>>> = OnceLock::new();
        let to = LET_GO.get_or_init(|| {
            let (to, files) = channel();
            std::thread::Builder::new()
                .name("ttxd-let-go".into())
                .spawn(move || files.into_iter().for_each(drop))
                .inspect_err(|e| {
                    eprintln!("ttxd: files commands wrote to are closed where that can wait: {e}");
                })
                .ok()
                .map(|_| to)
        });
        if let Some(to) = to {
            // Dropped here only if that thread is gone.
            let _ = to.send([self.file.take(), self.mounts.take()]);
        }
    }
}

impl Started {
    /// The regular files among a command's standard output and error, if any; those on a local
    /// filesystem to be held where its output is `followed`.
    pub(crate) fn of(tgid: u32, stdio: &[StdioFact; 2], followed: bool) -> Option<Started> {
        let files = stdio.map(|fact| {
            let regular = fact.file != 0 && u32::from(fact.mode) & libc::S_IFMT == libc::S_IFREG;
            regular.then_some(Known {
                ino: fact.ino,
                hold: followed && LOCAL.contains(&fact.magic),
            })
        });
        let any = files.iter().any(Option::is_some);
        any.then_some(Started { tgid, files })
    }
}

/// Ask the process for each file, and keep what is still the one the kernel named.
pub(crate) fn look(started: &Started) -> [Option<Named>; 2] {
    let one = |i: usize| {
        let known = started.files[i]?;
        let link = format!("/proc/{}/fd/{}", started.tgid, i + 1);
        let (path, held) = named(&link, known.ino)?;
        let held = known.hold.then(|| {
            let mounts = File::open(format!("/proc/{}/mountinfo", started.tgid));
            Held::new(held, mounts.ok())
        });
        Some(Named { path, held })
    };
    [one(0), one(1)]
}

/// The regular file with inode number `ino` that `link` (a descriptor's entry under `/proc`)
/// leads to, and its path. It is held by name only, and asked nothing that its filesystem must
/// answer; but where the process closes it in that moment, the last close is made here, and
/// waits for whatever that waits for.
fn named(link: &str, ino: u64) -> Option<(String, File)> {
    let held = open(link, OFlags::PATH.union(OFlags::CLOEXEC), Mode::empty()).ok()?;
    let fields = StatxFlags::TYPE.union(StatxFlags::INO);
    let flags = AtFlags::EMPTY_PATH.union(AtFlags::STATX_DONT_SYNC);
    let stat = statx(&held, c"", flags, fields).ok()?;
    if !StatxFlags::from_bits_retain(stat.stx_mask).contains(fields) {
        return None;
    }
    if FileType::from_raw_mode(stat.stx_mode.into()) != FileType::RegularFile || stat.stx_ino != ino
    {
        return None;
    }
    let path = fs::read_link(format!("/proc/self/fd/{}", held.as_raw_fd())).ok()?;
    let path = path
        .to_string_lossy()
        .chars()
        .filter(|c| !ttx_api::hidden(*c))
        .collect();
    Some((path, held.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    use std::process::Stdio;

    #[test]
    fn a_file_is_named_by_the_descriptor_that_is_it_and_no_other() {
        let out = tempfile::NamedTempFile::new().expect("file");
        let ino = out.as_file().metadata().expect("stat").ino();
        let link = format!("/proc/self/fd/{}", out.as_file().as_raw_fd());
        let path = |link: &str, ino| named(link, ino).map(|(path, _)| path);
        assert_eq!(path(&link, ino).as_deref(), out.path().to_str());

        // By another number, as when the descriptor was since pointed elsewhere.
        assert_eq!(path(&link, ino + 1), None);
        let directory = tempfile::tempdir().expect("directory");
        let ino = directory.path().metadata().expect("stat").ino();
        assert_eq!(path(directory.path().to_str().expect("path"), ino), None);
    }

    #[test]
    fn a_commands_file_is_held_only_where_followed_and_on_a_local_filesystem() {
        let out = tempfile::NamedTempFile::new().expect("file");
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "(echo ready >&2); read -r end"])
            .stdin(Stdio::piped())
            .stdout(out.as_file().try_clone().expect("descriptor"))
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the command");

        // A process cannot be asked for its files until its exec has ended. A subshell says so,
        // or the shell's own output would be elsewhere for that moment.
        let mut ready = [0; 6];
        let stderr = child.stderr.as_mut().expect("pipe");
        stderr.read_exact(&mut ready).expect("it runs");
        let (ext4, overlay, fuse) = (0xEF53, 0x794C_7630, 0x6573_5546);
        for (magic, followed, held) in [
            (ext4, true, true),
            (ext4, false, false),
            (overlay, true, false),
            (fuse, true, false),
        ] {
            let output = StdioFact {
                file: 0xf00,
                ino: out.as_file().metadata().expect("stat").ino(),
                magic,
                mode: libc::S_IFREG as u16,
                ..StdioFact::default()
            };
            let stdio = [output, StdioFact::default()];
            let started = Started::of(child.id(), &stdio, followed).expect("a file to look at");
            let [Some(found), None] = look(&started) else {
                panic!("standard output is the file, and error is not");
            };
            assert_eq!(found.path, out.path().to_string_lossy());
            assert_eq!(
                found.held.is_some(),
                held,
                "{magic:x}, followed: {followed}"
            );
        }
        drop(child.stdin.take());
        child.wait().expect("reap the command");
    }

    #[test]
    fn a_held_file_is_opened_only_where_its_mount_is_known_to_be_local() {
        let opened = |path: &str| {
            let file = File::open(path).expect("open");
            let mounts = File::open("/proc/self/mountinfo").expect("mounts");
            Held::new(file, Some(mounts)).open().is_some()
        };
        let out = tempfile::NamedTempFile::new().expect("file");
        assert!(opened(out.path().to_str().expect("path")));
        assert!(!opened("/proc/self/stat"));
    }
}
