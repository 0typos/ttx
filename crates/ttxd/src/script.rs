//! A script file given to `ssh` on its standard input, kept with the command that sent it
//! (POSITIONS P120, off unless `ssh_scripts` says so).
//!
//! `ssh host < deploy.sh` types nothing, so no terminal carries what the far side is told to
//! do. The daemon looks as the kernel reports the exec: it reads the command's arguments, and
//! where they give a shell its script on standard input, the file that input is. Every doubt
//! keeps nothing: an option it does not know, a far command that is not plainly a shell, a file
//! on a filesystem that could make the daemon wait, one of another user.
//!
//! Direct I/O, not a core: one look at one process, nothing to resume.

use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, sync_channel};
use std::time::Duration;

use ttx_frame::v1::{self, frame::Body};

use crate::grants::Proxy;
use crate::{live, proxyctl};

/// Bytes kept of one script, from its start.
const MAX_TEXT: usize = 64 * 1024;

/// Bytes read of a process's arguments: one with more is left alone.
const MAX_ARGV: u64 = 64 * 1024;

/// Bytes read of a process's mounts: a file whose mount is not among them is left alone.
const MAX_MOUNTS: u64 = 1024 * 1024;

/// How long after its start a command is still looked at: its input could be another by then.
const MAX_AGE_NS: u64 = 1_000_000_000;

/// Commands waiting for a look in one pass, and scripts waiting for one proxy to take them.
const MAX_WAITING: usize = 16;

/// How long capture waits for one script to be read.
const MAX_READ: Duration = Duration::from_millis(50);

/// Filesystems on this host's own disks and memory. A read from any other can wait on another
/// machine, or on a process of the user's: an overlay too, which anyone can lay over a
/// filesystem of their own making.
const LOCAL: [&str; 8] = [
    "ext2", "ext3", "ext4", "btrfs", "xfs", "tmpfs", "f2fs", "zfs",
];

/// An `ssh` the kernel saw start.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Started {
    pub(crate) tgid: u32,
    pub(crate) uid: u32,

    /// When, on the kernel's monotonic clock.
    pub(crate) ts_ns: u64,

    /// Its terminal's kernel object, or zero.
    pub(crate) tty_ptr: u64,
}

/// Which recording a script goes to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Place {
    /// The daemon's own of the terminal the command is on.
    Terminal(u64),

    /// A `ttx shell`'s, which only its proxy writes.
    Proxy(Proxy),

    /// The run of the command it was started under.
    Run,
}

/// The commands to look at in this pass, and the way to the proxies.
pub(crate) struct Scripts {
    started: Vec<Started>,
    to_proxies: SyncSender<(Proxy, Vec<u8>)>,
    to_reader: SyncSender<(Started, Answer)>,

    /// The read that capture did not wait for the end of.
    late: Option<Receiver<Option<v1::Script>>>,
    said_full: bool,
}

/// Where the reader puts what it found.
type Answer = SyncSender<Option<v1::Script>>;

impl Scripts {
    /// Start the threads that read scripts and hand them to proxies. A file or a proxy may take
    /// a while to answer, or never do, and capture does not wait for it.
    pub(crate) fn start() -> std::io::Result<Scripts> {
        let (to_proxies, waiting) = sync_channel(MAX_WAITING);
        std::thread::Builder::new()
            .name("ttxd-scripts".into())
            .spawn(move || hand_over(&waiting))?;
        let (to_reader, asked) = sync_channel::<(Started, Answer)>(1);
        std::thread::Builder::new()
            .name("ttxd-script-read".into())
            .spawn(move || {
                for (started, answer) in asked {
                    // Too late, where nobody waits for it any more.
                    let _ = answer.send(read(&started));
                }
            })?;
        Ok(Scripts {
            started: Vec::new(),
            to_proxies,
            to_reader,
            late: None,
            said_full: false,
        })
    }

    /// Note a command to look at when the pass has applied everything before it.
    pub(crate) fn note(&mut self, started: Started) {
        if self.started.len() < MAX_WAITING {
            self.started.push(started);
        } else {
            self.full();
        }
    }

    /// The commands noted since the last call.
    pub(crate) fn take(&mut self) -> Vec<Started> {
        std::mem::take(&mut self.started)
    }

    /// The script `started` was given, unless reading it takes too long. Until that read ends,
    /// no other is begun.
    pub(crate) fn read(&mut self, started: &Started) -> Option<v1::Script> {
        if let Some(late) = &self.late
            && matches!(late.try_recv(), Err(TryRecvError::Empty))
        {
            self.full();
            return None;
        }
        self.late = None;
        let (answer, found) = sync_channel(1);
        self.to_reader.try_send((*started, answer)).ok()?;
        match found.recv_timeout(MAX_READ) {
            Ok(script) => script,
            Err(_) => {
                self.late = Some(found);
                None
            }
        }
    }

    /// Hand `script` to the proxy that writes its terminal's recording.
    pub(crate) fn send(&mut self, proxy: Proxy, script: v1::Script) {
        let frame = ttx_frame::encode(&v1::Frame {
            time: None,
            body: Some(Body::Script(script)),
        });
        if self.to_proxies.try_send((proxy, frame)).is_err() {
            self.full();
        }
    }

    /// Say once that some are not kept.
    fn full(&mut self) {
        if !std::mem::replace(&mut self.said_full, true) {
            eprintln!(
                "ttxd: too many scripts given to ssh at once, or one is slow to read: some are not kept"
            );
        }
    }
}

/// Give each script to its proxy while that is the process it was. A proxy of an older `ttx`
/// answers no, and nothing is kept.
fn hand_over(waiting: &Receiver<(Proxy, Vec<u8>)>) {
    for (proxy, frame) in waiting {
        if live::start_ticks(proxy.pid) == Some(proxy.start) {
            proxyctl::keep_script(proxy.pid, &frame);
        }
    }
}

/// The script given to the `ssh` that `started` names, as it is kept, or `None` where it was
/// given none or there is any doubt. The caller has found that its recording may have it.
fn read(started: &Started) -> Option<v1::Script> {
    // SAFETY: pidfd_open takes only a process id and flags.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, started.tgid, 0u32) };
    let pidfd = owned(pidfd)?;
    let start = live::start_ticks(started.tgid)?;
    if !is_the_one(started, start) {
        return None;
    }

    let proc = format!("/proc/{}", started.tgid);
    let arguments = bounded(&format!("{proc}/cmdline"), MAX_ARGV)?;
    let argv: Vec<&str> = std::str::from_utf8(&arguments)
        .ok()?
        .strip_suffix('\0')?
        .split('\0')
        .collect();
    if !sends_script(&argv) {
        return None;
    }

    // Before the file is touched: closing one can wait on its filesystem as reading it can.
    let mounts = bounded(&format!("{proc}/mountinfo"), MAX_MOUNTS)?;
    let mounts = String::from_utf8_lossy(&mounts);
    let input = Descriptor::parse(&fs::read_to_string(format!("{proc}/fdinfo/0")).ok()?)?;
    if !on_local_disk(&mounts, input.mount) {
        return None;
    }
    let name = fs::read_link(format!("{proc}/fd/0")).ok()?;
    let name = name.file_name()?.to_string_lossy();

    // The very file the command holds, not one now at its path.
    // SAFETY: pidfd_getfd takes a pidfd, a descriptor number and flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), 0, 0u32) };
    let file = File::from(owned(fd)?);
    let held = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .ok()
        .and_then(|text| Descriptor::parse(&text));
    let Some(held) = held.filter(|held| on_local_disk(&mounts, held.mount)) else {
        // It was changed in between, for one that may wait when closed.
        let _ = std::thread::Builder::new().spawn(move || drop(file));
        return None;
    };
    if !held.readable {
        return None;
    }
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.nlink() == 0 || meta.uid() != started.uid {
        return None;
    }

    let mut bytes = vec![0; MAX_TEXT];
    let len = file.read_at(&mut bytes, 0).ok()?;
    bytes.truncate(len);
    let mut cut = meta.size() > len as u64;
    let mut text = ttx_api::script::masked(whole_lines(&bytes, cut)?)?;
    // What stands in for a secret can be longer than it was.
    if text.len() > MAX_TEXT {
        cut = true;
        text = whole_lines(&text.as_bytes()[..MAX_TEXT], cut)?.to_owned();
    }
    Some(v1::Script {
        pid: started.tgid,
        cid: 0,
        name: name.chars().filter(|&c| !ttx_api::hidden(c)).collect(),
        size: meta.size(),
        offset: held.position,
        cut,
        text,
    })
}

/// A descriptor a system call returned, or `None` for its error.
fn owned(fd: libc::c_long) -> Option<OwnedFd> {
    let fd = i32::try_from(fd).ok().filter(|&fd| fd >= 0)?;
    // SAFETY: a fresh descriptor nothing else owns: both callers pass a call's own answer.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A file read whole, or `None` where it holds `max` bytes or more.
fn bounded(path: &str, max: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(max)
        .read_to_end(&mut bytes)
        .ok()?;
    ((bytes.len() as u64) < max).then_some(bytes)
}

/// Whether the process that started at `start` ticks can be the one of the event, and the event
/// is recent.
fn is_the_one(started: &Started, start: u64) -> bool {
    let monotonic = live::clock_ns(libc::CLOCK_MONOTONIC);
    let asleep = live::clock_ns(libc::CLOCK_BOOTTIME).saturating_sub(monotonic);

    // Starts are told in ticks, rounded down.
    start <= crate::mute::ticks(started.ts_ns + asleep)
        && monotonic.saturating_sub(started.ts_ns) < MAX_AGE_NS
}

/// What `/proc/<pid>/fdinfo/<fd>` says of a descriptor.
#[derive(Debug, PartialEq, Eq)]
struct Descriptor {
    position: u64,

    /// Opened for reading, and not as a path alone.
    readable: bool,
    mount: u64,
}

impl Descriptor {
    fn parse(text: &str) -> Option<Descriptor> {
        let field = |name: &str| {
            text.lines()
                .find_map(|line| Some(line.strip_prefix(name)?.trim()))
        };
        let flags = i32::from_str_radix(field("flags:")?, 8).ok()?;
        Some(Descriptor {
            position: field("pos:")?.parse().ok()?,
            readable: flags & libc::O_PATH == 0 && flags & libc::O_ACCMODE != libc::O_WRONLY,
            mount: field("mnt_id:")?.parse().ok()?,
        })
    }
}

/// Whether mount `id` is listed in `mounts` (a `mountinfo`) with a filesystem of [`LOCAL`]. A
/// pipe, a socket and a file made in memory are on none that is listed.
fn on_local_disk(mounts: &str, id: u64) -> bool {
    mounts
        .lines()
        .filter(|line| {
            line.split(' ')
                .next()
                .and_then(|first| first.parse().ok())
                .is_some_and(|mount: u64| mount == id)
        })
        .filter_map(|line| line.split_once(" - ")?.1.split(' ').next())
        .any(|kind| LOCAL.contains(&kind))
}

/// The text to keep of a script's first bytes: all of them, or the whole lines where it is
/// `cut`. `None` where it is empty or not text.
fn whole_lines(bytes: &[u8], cut: bool) -> Option<&str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        // Cut within a character.
        Err(e) if cut && e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let end = match text.rfind('\n') {
        Some(last) if cut => last + 1,
        _ => text.len(),
    };
    Some(&text[..end]).filter(|text| !text.is_empty() && !text.contains('\0'))
}

/// Options of `ssh` that take no value and leave its input as it is.
const FLAGS: &str = "46AaCgKkMqTtvXxYy";

/// Options of `ssh` that take a value.
const VALUED: &str = "BbcDEeFIiJLlmoPpRSw";

/// Settings under which `ssh` runs another command, or takes no input. In small letters.
const OTHER_INPUT: [&str; 4] = [
    "remotecommand",
    "stdinnull",
    "forkafterauthentication",
    "sessiontype",
];

/// Whether `ssh`, given `argv`, hands its standard input to a shell on the far side as its
/// script.
fn sends_script(argv: &[&str]) -> bool {
    let Some(rest) = argv.get(1..).and_then(after_options) else {
        return false;
    };
    let Some((host, rest)) = rest.split_first() else {
        return false;
    };

    // ssh takes options again after the host. Without any argument there, there are none.
    !host.is_empty() && after_options(rest).is_some_and(|command| is_far_shell(&command.join(" ")))
}

/// What follows `ssh`'s options in `args`, or `None` where one is not known here or says that
/// the input goes elsewhere.
fn after_options<'a>(mut args: &'a [&'a str]) -> Option<&'a [&'a str]> {
    while let Some((&first, rest)) = args.split_first() {
        let Some(letters) = first.strip_prefix('-').filter(|l| !l.is_empty()) else {
            break;
        };
        args = rest;
        if letters == "-" {
            break;
        }
        for (at, letter) in letters.char_indices() {
            if FLAGS.contains(letter) {
                continue;
            }
            if !VALUED.contains(letter) {
                return None;
            }

            // The rest of the word, or else the next one.
            let mut value = &letters[at + letter.len_utf8()..];
            if value.is_empty() {
                let (&next, rest) = args.split_first()?;
                value = next;
                args = rest;
            }
            if letter == 'o' && !keeps_input(value) {
                return None;
            }
            break;
        }
    }
    Some(args)
}

/// Whether the setting `-o` gives leaves `ssh`'s input and far command as they are.
fn keeps_input(setting: &str) -> bool {
    let name = setting
        .trim_start()
        .split(|c: char| c == '=' || c.is_whitespace())
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    !OTHER_INPUT.contains(&name.as_str())
}

/// Whether the far side, told to run `command`, reads its script from its input: no command,
/// which is the login shell, or a shell given no script of its own. Only plain words are
/// understood: the far shell would do something with any other character.
fn is_far_shell(command: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || " _-+./=,:@%".contains(c);
    if !command.chars().all(plain) {
        return false;
    }
    let mut words = command.split_ascii_whitespace();
    let Some(program) = words.next() else {
        return true;
    };
    let shell = program.rsplit('/').next().unwrap_or_default();
    if !["sh", "bash", "dash", "zsh", "ksh", "ash", "fish"].contains(&shell) {
        return false;
    }

    let mut from_input = false;
    while let Some(word) = words.next() {
        if matches!(word, "-" | "--") {
            return from_input || words.next().is_none();
        }
        if let Some(long) = word.strip_prefix("--") {
            if !["login", "norc", "noprofile", "posix"].contains(&long) {
                return false;
            }
        } else if let Some(letters) = word.strip_prefix(['-', '+']) {
            // `c` gives the script itself. `o` and `O` name a setting in the next word.
            if letters.is_empty()
                || !letters
                    .chars()
                    .all(|c| "abefhiklmnprstuvxBCEHPToO".contains(c))
            {
                return false;
            }
            from_input |= word.starts_with('-') && letters.contains('s');
            if letters.contains(['o', 'O']) && words.next().is_none() {
                return false;
            }
        } else {
            // A script on the far side, or, where it reads its input, that script's arguments.
            return from_input;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sends(line: &str) -> bool {
        // A comma stands for a space within one argument.
        let words: Vec<String> = line.split(' ').map(|w| w.replace(',', " ")).collect();
        sends_script(&words.iter().map(String::as_str).collect::<Vec<_>>())
    }

    #[test]
    fn only_a_far_shell_reading_its_input_is_sent_a_script() {
        for line in [
            "ssh h",
            "/usr/bin/ssh h",
            "ssh h -p 22",
            "ssh -p22 -l root h",
            "ssh -tt -4 h bash",
            "ssh -i key -o BatchMode=yes h bash -s",
            "ssh -oBatchMode=yes -- h bash",
            "ssh h bash -s -- one two",
            "ssh h bash -s one two",
            "ssh h /bin/sh -eux",
            "ssh h bash -o pipefail -e",
            "ssh h bash,-s,--,one",
            "ssh h bash --login",
            "ssh h bash -",
        ] {
            assert!(sends(line), "{line}");
        }
        for line in [
            "ssh",
            "ssh -V",
            "ssh -p",
            "ssh -n h bash",
            "ssh h -n bash",
            "ssh -fN h",
            "ssh -vN h",
            "ssh -W a:1 h",
            "ssh -s h sftp",
            "ssh -Z h",
            "ssh -o RemoteCommand=cat h",
            "ssh -oremotecommand=cat h",
            "ssh -o StdinNull,yes h",
            "ssh -o SessionType=none h",
            "ssh h cat",
            "ssh h tee /etc/shadow",
            "ssh h bash -c cat",
            "ssh h bash -ec cat",
            "ssh h bash deploy.sh",
            "ssh h bash -- deploy.sh",
            "ssh h bash --rcfile x",
            "ssh h bash -o",
            "ssh h sudo bash",
            "ssh h bash;cat",
            "ssh h bash>log",
            "ssh h $SHELL",
            "ssh h mysql -p",
        ] {
            assert!(!sends(line), "{line}");
        }
    }

    #[test]
    fn a_read_that_does_not_end_is_not_waited_for_and_starts_no_other() {
        let (to_proxies, _proxies) = sync_channel(1);
        let (to_reader, asked) = sync_channel(1);
        let mut scripts = Scripts {
            started: Vec::new(),
            to_proxies,
            to_reader,
            late: None,
            said_full: false,
        };
        let started = Started {
            tgid: 1,
            uid: 1,
            ts_ns: 1,
            tty_ptr: 0,
        };
        assert_eq!(scripts.read(&started), None, "not waited for");
        let (_, answer) = asked.try_recv().unwrap();
        assert_eq!(scripts.read(&started), None);
        assert!(asked.try_recv().is_err(), "none begun behind it");

        // It ends after all: what it found is too late, and the next is read.
        answer.send(Some(v1::Script::default())).unwrap();
        let reader = std::thread::spawn(move || {
            let (_, answer) = asked.recv().unwrap();
            let name = "next.sh".into();
            answer
                .send(Some(v1::Script {
                    name,
                    ..v1::Script::default()
                }))
                .unwrap();
        });
        let found = scripts.read(&started).map(|script| script.name);
        reader.join().unwrap();
        assert_eq!(found.as_deref(), Some("next.sh"));
    }

    #[test]
    fn a_descriptor_is_readable_only_when_opened_to_read() {
        let of = |flags: &str| {
            Descriptor::parse(&format!(
                "pos:\t45\nflags:\t{flags}\nmnt_id:\t31\nino:\t7\n"
            ))
        };
        let read = Descriptor {
            position: 45,
            readable: true,
            mount: 31,
        };
        assert_eq!(of("0100000"), Some(read));
        assert!(of("0100002").is_some_and(|d| d.readable), "read and write");
        assert!(of("0100001").is_some_and(|d| !d.readable), "write only");
        assert!(of("012100000").is_some_and(|d| !d.readable), "path only");
        assert_eq!(Descriptor::parse("pos:\t0\nflags:\t0\n"), None);
    }

    #[test]
    fn only_a_listed_local_mount_is_read() {
        let mounts = "\
31 1 0:27 /home /home rw,relatime shared:1 - btrfs /dev/sda3 rw
32 1 0:28 / /mnt/a rw - fuse.sshfs h:/ rw
34 1 0:31 / /mnt/b rw - overlay overlay rw,lowerdir=/mnt/a
33 1 0:29 / /net rw shared:2 master:1 - nfs4 h:/x rw
310 1 0:30 / /tmp rw - tmpfs tmpfs rw
";
        assert!(on_local_disk(mounts, 31));
        assert!(on_local_disk(mounts, 310));
        for (id, what) in [
            (32, "FUSE"),
            (34, "overlay"),
            (33, "network"),
            (15, "a pipe's"),
            (3, "none"),
        ] {
            assert!(!on_local_disk(mounts, id), "{what}");
        }
    }

    #[test]
    fn a_cut_script_ends_at_a_line_and_binary_is_not_kept() {
        assert_eq!(whole_lines(b"a\nb", false), Some("a\nb"));
        assert_eq!(whole_lines(b"a\nb", true), Some("a\n"));
        assert_eq!(whole_lines("a\né".as_bytes(), true), Some("a\n"));
        assert_eq!(whole_lines(&"é".as_bytes()[..1], true), None);
        assert_eq!(whole_lines(&"aé".as_bytes()[..2], false), None);
        assert_eq!(whole_lines(b"a\0b", false), None);
        assert_eq!(whole_lines(b"\xff\n", true), None);
        assert_eq!(whole_lines(b"", false), None);
    }
}
