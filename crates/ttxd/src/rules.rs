//! Root's rules (`[[rules]]` in ttxd.toml): what is recorded of a program, restricted.
//!
//! A rule names program files, matched by the file the kernel runs (`mm->exe_file`, as
//! `/proc/<pid>/exe` shows it), never by a process's name, which a process sets itself
//! (DISCOVERY decision 33). Each path is resolved to its inode number when the daemon starts
//! and again each minute, so a program an upgrade replaced (another file at the path) is
//! matched from then on; the kernel holds each process that execs a matched file to the rule
//! from its exec, and, with `descendants`, each process it makes from then on.
//!
//! A script is not a file the kernel runs: it runs the script's interpreter. A rule naming
//! one would never match, so such a path is warned of and skipped; a script tool is held by
//! naming its interpreter, which holds everything that interpreter runs.
//!
//! Rules only ever restrict. Root's alone, from the configuration file, for v1: a rule a user
//! sets for their own commands would need keyboard attestation, as a mute does.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use ttx_bpf_event::{RULE_DESCENDANTS, RULE_NO_OUTPUT, RULE_NOT_SEARCHABLE, RULE_TERMINAL};

/// Where a rule applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum On {
    /// Commands run without a terminal: a run's.
    Run,
    /// Observed terminals.
    Terminal,
}

impl On {
    pub fn name(self) -> &'static str {
        match self {
            On::Run => "run",
            On::Terminal => "terminal",
        }
    }
}

/// One `[[rules]]` table, as the file has it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleFile {
    on: String,
    program: Vec<PathBuf>,
    descendants: Option<bool>,
    no_output: Option<bool>,
    not_searchable: Option<bool>,
    allow_interpreter: Option<bool>,
}

/// Programs that run what they are given, as interpreters or as launchers that exec it in place:
/// a rule naming one holds every script, command line and program it runs, for every user, so
/// any user could opt their own work out of capture by running it through it. Named only with
/// `allow_interpreter = true`.
const INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "ksh", "mksh", "tcsh", "csh", "busybox", "env", "python",
    "python2", "python3", "perl", "node", "nodejs", "ruby", "lua", "php", "deno", "bun", "Rscript",
    "tclsh", "awk", "gawk", "mawk", "expect", "make", "xargs", "nice", "nohup", "stdbuf",
    "timeout", "setsid", "sudo", "su", "runuser", "doas", "chroot", "unshare", "nsenter", "flock",
    "script", "tmux", "screen", "strace", "ltrace", "gdb",
];

/// Whether the file name is an interpreter's, versioned or not (`python3.13`, `perl5.38`).
fn interpreter(name: &str) -> bool {
    INTERPRETERS.iter().any(|i| {
        name.strip_prefix(i)
            .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

/// A rule, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub on: On,
    pub program: Vec<PathBuf>,
    pub descendants: bool,
    pub no_output: bool,
    pub not_searchable: bool,
}

impl RuleFile {
    /// The rule, or why the file's table is refused.
    pub(crate) fn check(self) -> Result<Rule, String> {
        let on = match self.on.as_str() {
            "run" => On::Run,
            "terminal" => On::Terminal,
            other => return Err(format!("on = {other:?}: expected \"run\" or \"terminal\"")),
        };
        if self.program.is_empty() {
            return Err("program: name at least one program file".into());
        }
        if !self.allow_interpreter.unwrap_or(false) {
            // By the name given and the file it leads to (`python3` is a link to `python3.13`).
            for path in &self.program {
                let target = fs::canonicalize(path).ok();
                let names = [Some(path.as_path()), target.as_deref()];
                if names
                    .iter()
                    .flatten()
                    .filter_map(|p| p.file_name()?.to_str())
                    .any(interpreter)
                {
                    return Err(format!(
                        "program {}: an interpreter, which would hold everything it runs for \
                         every user (anyone could keep their own work out of capture by running \
                         it through it); set allow_interpreter = true to mean that",
                        path.display()
                    ));
                }
            }
        }
        if let Some(path) = self.program.iter().find(|p| !p.is_absolute()) {
            return Err(format!(
                "program {}: a rule names a file by its absolute path, never a name a \
                 process could take",
                path.display()
            ));
        }
        let no_output = self.no_output.unwrap_or(false);
        let not_searchable = self.not_searchable.unwrap_or(false);
        if on == On::Terminal {
            if self.no_output.is_some() {
                return Err(
                    "no_output: a terminal's bytes are recorded as shown; on = \"terminal\" \
                     takes not_searchable"
                        .into(),
                );
            }
            if self.descendants.is_some() {
                return Err(
                    "descendants: on = \"terminal\" covers all the terminal shows while the \
                     program runs, whatever showed it"
                        .into(),
                );
            }
        }
        if !no_output && !not_searchable {
            return Err("a rule restricts something: set no_output or not_searchable".into());
        }
        Ok(Rule {
            on,
            program: self.program,
            descendants: on == On::Run && self.descendants.unwrap_or(true),
            no_output,
            not_searchable,
        })
    }
}

impl Rule {
    /// The kernel's bits for it.
    pub fn bits(&self) -> u32 {
        match self.on {
            On::Terminal => RULE_TERMINAL,
            On::Run => [
                (self.no_output, RULE_NO_OUTPUT),
                (self.not_searchable, RULE_NOT_SEARCHABLE),
                (self.descendants, RULE_DESCENDANTS),
            ]
            .into_iter()
            .filter(|(set, _)| *set)
            .fold(0, |bits, (_, bit)| bits | bit),
        }
    }

    /// The rule as `ttx rule list` shows it.
    pub fn describe(&self) -> String {
        let mut what = Vec::new();
        if self.no_output {
            what.push("output not kept");
        }
        if self.not_searchable {
            what.push("not searchable");
        }
        if self.descendants {
            what.push("with what it starts");
        }
        let programs: Vec<String> = self
            .program
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        format!(
            "on {}: {} ({})",
            self.on.name(),
            programs.join(", "),
            what.join(", ")
        )
    }
}

/// A program file as the kernel matches it: its superblock's device as the kernel numbers it
/// (major << 20 | minor, from the file's mount in the daemon's or the host's mountinfo, not
/// `st_dev`, which btrfs gives per subvolume), its inode number, and its generation where the
/// filesystem says (ext4, btrfs, xfs do). A file elsewhere with the same number, or another file at a number
/// reused, is not this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub dev: u64,
    pub ino: u64,
    pub generation: Option<u32>,
}

impl FileKey {
    /// The kernel table's entry for it, held to `bits`.
    fn entry(self, bits: u32) -> ttx_bpf::loader::RuleFile {
        (
            [self.dev, self.ino],
            [
                bits,
                self.generation.unwrap_or(0),
                u32::from(self.generation.is_some()),
            ],
        )
    }
}

/// The rules, and the files their paths have been.
pub struct Rules {
    pub rules: Vec<Rule>,
    /// The files each path has resolved to: an old one is kept while a process runs it (one
    /// started before an upgrade). And why it resolves to none now, if it does not.
    files: Vec<(PathBuf, Vec<FileKey>, Option<String>)>,
}

/// What resolving the rules' paths found wrong: one line each.
pub type Warnings = Vec<String>;

impl Rules {
    pub fn new(rules: Vec<Rule>) -> Rules {
        let mut files: Vec<(PathBuf, Vec<FileKey>, Option<String>)> = Vec::new();
        for path in rules.iter().flat_map(|r| &r.program) {
            if !files.iter().any(|(p, _, _)| p == path) {
                files.push((path.clone(), Vec::new(), Some("not resolved yet".into())));
            }
        }
        Rules { rules, files }
    }

    /// The paths of every rule's files, for watching their directories.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.iter().map(|(p, _, _)| p.as_path())
    }

    /// Resolve each path again. Returns whether a path names another file than before, and a
    /// line for each path that names none or names a script.
    pub fn resolve(&mut self) -> (bool, Warnings) {
        if self.files.is_empty() {
            return (false, Vec::new());
        }
        let (mut changed, mut warnings) = (false, Vec::new());
        let mounts = mount_devices();
        let mut current: Vec<Option<FileKey>> = Vec::with_capacity(self.files.len());
        for (path, keys, not) in &mut self.files {
            *not = None;
            match file(path, &mounts) {
                Ok(key) => {
                    if !keys.contains(&key) {
                        keys.push(key);
                        changed = true;
                    }
                    current.push(Some(key));
                }
                Err(why) => {
                    warnings.push(format!("rule program {}: {why}", path.display()));
                    *not = Some(why);
                    current.push(None);
                }
            }
        }
        // A file an upgrade replaced is held while a process still runs it; after, its number
        // may be another file's.
        if self.files.iter().any(|(_, keys, _)| keys.len() > 1) {
            let running = running_files(&mounts);
            for ((_, keys, _), now) in self.files.iter_mut().zip(current) {
                let before = keys.len();
                keys.retain(|k| Some(*k) == now || running.contains(&(k.dev, k.ino)));
                changed |= keys.len() != before;
            }
        }
        (changed, warnings)
    }

    /// The kernel's table: each file with the bits of every rule that names it.
    pub fn kernel(&self) -> Vec<ttx_bpf::loader::RuleFile> {
        let mut out: Vec<(FileKey, u32)> = Vec::new();
        for rule in &self.rules {
            for path in &rule.program {
                let keys = self
                    .files
                    .iter()
                    .find(|(p, _, _)| p == path)
                    .map(|(_, k, _)| k.as_slice())
                    .unwrap_or_default();
                for key in keys {
                    match out.iter_mut().find(|(k, _)| k == key) {
                        Some((_, bits)) => *bits |= rule.bits(),
                        None => out.push((*key, rule.bits())),
                    }
                }
            }
        }
        out.into_iter().map(|(key, bits)| key.entry(bits)).collect()
    }

    /// Each rule, and for each of its paths whether it is matched.
    pub fn listing(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for rule in &self.rules {
            lines.push(rule.describe());
            for path in &rule.program {
                if let Some((_, _, Some(why))) = self.files.iter().find(|(p, _, _)| p == path) {
                    lines.push(format!("  {}: not matched now: {why}", path.display()));
                }
            }
        }
        lines
    }
}

/// Each mount's superblock device as the kernel numbers it, by mount id (mountinfo: the id
/// first, `major:minor` third): the daemon's own mounts, and the host's, which a sandboxed
/// daemon (its own mount namespace, every mount another id) does not see as its own.
fn mount_devices() -> HashMap<u64, u64> {
    let mut devices = HashMap::new();
    for path in ["/proc/self/mountinfo", "/proc/1/mountinfo"] {
        for line in fs::read_to_string(path).unwrap_or_default().lines() {
            let mut words = line.split(' ');
            let parsed = (|| {
                let id: u64 = words.next()?.parse().ok()?;
                let (major, minor) = words.nth(1)?.split_once(':')?;
                let (major, minor): (u64, u64) = (major.parse().ok()?, minor.parse().ok()?);
                Some((id, (major << 20) | minor))
            })();
            if let Some((id, dev)) = parsed {
                devices.entry(id).or_insert(dev);
            }
        }
    }
    devices
}

/// The kernel's device and the inode number of the file at `path`, following links, or of the
/// open file `fd` itself where one is given; and whether it is a regular file.
fn device_and_inode(
    path: &Path,
    fd: Option<std::os::fd::BorrowedFd<'_>>,
    mounts: &HashMap<u64, u64>,
) -> Result<(u64, u64, bool), String> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let wanted = StatxFlags::INO | StatxFlags::MNT_ID | StatxFlags::TYPE;
    let st = match fd {
        Some(fd) => statx(fd, "", AtFlags::EMPTY_PATH, wanted),
        // What the kernel knows already: the program of a process can be on a filesystem that
        // does not answer.
        None => statx(CWD, path, AtFlags::STATX_DONT_SYNC, wanted),
    }
    .map_err(|e| e.to_string())?;
    if st.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err("the kernel did not say which mount it is on".into());
    }
    let dev = mounts
        .get(&st.stx_mnt_id)
        .copied()
        .ok_or("its mount is in neither the daemon's mountinfo nor the host's")?;
    let regular = u32::from(st.stx_mode) & libc::S_IFMT == libc::S_IFREG;
    Ok((dev, st.stx_ino, regular))
}

/// The files every process runs now, by device and inode number.
fn running_files(mounts: &HashMap<u64, u64>) -> HashSet<(u64, u64)> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|e| device_and_inode(&e.path().join("exe"), None, mounts).ok())
        .map(|(dev, ino, _)| (dev, ino))
        .collect()
}

/// The program file at `path` as the kernel matches it: a regular file the kernel can run
/// itself, not a script it would hand to an interpreter.
fn file(path: &Path, mounts: &HashMap<u64, u64>) -> Result<FileKey, String> {
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::fs::OpenOptionsExt;
    // Without waiting: a FIFO put at the path would hold the opening, and the drain with it.
    let mut opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|e| e.to_string())?;
    // All of it from the one file opened: a file put at the path meanwhile is not mixed in.
    let (dev, ino, regular) = device_and_inode(path, Some(opened.as_fd()), mounts)?;
    if !regular {
        return Err("not a regular file".into());
    }
    let mut head = [0u8; 2];
    if opened.read_exact(&mut head).is_ok() && head == *b"#!" {
        return Err(
            "a script: the kernel runs its interpreter, which a rule must name instead (and \
             which holds everything that interpreter runs)"
                .into(),
        );
    }
    // The filesystem writes an int, or on some a long: room for either, read as the int.
    let mut generation: libc::c_long = 0;
    // SAFETY: the descriptor is open and the buffer outlives the call.
    let told =
        unsafe { libc::ioctl(opened.as_raw_fd(), libc::FS_IOC_GETVERSION, &mut generation) } == 0;
    Ok(FileKey {
        dev,
        ino,
        generation: told.then_some(generation as u32),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    /// The kernel's table as (inode number, bits).
    fn inodes(rules: &Rules) -> Vec<(u64, u32)> {
        rules
            .kernel()
            .iter()
            .map(|(key, rule)| (key[1], rule[0]))
            .collect()
    }

    fn rule(toml: &str) -> Result<Rule, String> {
        toml::from_str::<RuleFile>(toml)
            .map_err(|e| e.to_string())
            .and_then(RuleFile::check)
    }

    #[test]
    fn a_run_rule_covers_what_its_program_starts_unless_it_says_otherwise() {
        let r = rule("on = \"run\"\nprogram = [\"/usr/bin/aws\"]\nno_output = true\n").unwrap();
        assert_eq!(
            (r.on, r.descendants, r.no_output, r.not_searchable),
            (On::Run, true, true, false)
        );
        assert_eq!(r.bits(), RULE_NO_OUTPUT | RULE_DESCENDANTS);
        let r =
            rule("on = \"run\"\nprogram = [\"/a\"]\ndescendants = false\nnot_searchable = true\n")
                .unwrap();
        assert_eq!(r.bits(), RULE_NOT_SEARCHABLE);
        let t = rule("on = \"terminal\"\nprogram = [\"/usr/bin/psql\"]\nnot_searchable = true\n")
            .unwrap();
        assert_eq!((t.bits(), t.descendants), (RULE_TERMINAL, false));
    }

    #[test]
    fn a_rule_that_names_no_file_or_restricts_nothing_is_refused() {
        for (toml, said) in [
            (
                "on = \"pipes\"\nprogram = [\"/a\"]\nno_output = true\n",
                "expected \"run\"",
            ),
            (
                "on = \"run\"\nprogram = []\nno_output = true\n",
                "at least one",
            ),
            (
                "on = \"run\"\nprogram = [\"aws\"]\nno_output = true\n",
                "absolute path",
            ),
            ("on = \"run\"\nprogram = [\"/a\"]\n", "restricts something"),
            (
                "on = \"run\"\nprogram = [\"/a\"]\nno_output = false\n",
                "restricts something",
            ),
            (
                "on = \"terminal\"\nprogram = [\"/a\"]\nno_output = true\n",
                "takes not_searchable",
            ),
            (
                "on = \"terminal\"\nprogram = [\"/a\"]\nnot_searchable = true\ndescendants = true\n",
                "descendants",
            ),
            (
                "on = \"run\"\nprogram = [\"/a\"]\nname = \"aws\"\n",
                "unknown field `name`",
            ),
        ] {
            let error = rule(toml).expect_err(toml);
            assert!(error.contains(said), "{toml}: {error}");
        }
    }

    #[test]
    fn an_interpreter_is_refused_unless_the_rule_means_it() {
        for name in [
            "/bin/bash",
            "/usr/bin/python3.13",
            "/usr/bin/env",
            "/usr/bin/perl5.38",
        ] {
            let toml = format!("on = \"run\"\nprogram = [{name:?}]\nno_output = true\n");
            let error = rule(&toml).expect_err(name);
            assert!(error.contains("allow_interpreter"), "{name}: {error}");
            rule(&format!("{toml}allow_interpreter = true\n")).expect(name);
        }
        // A link is judged by the file it leads to as well.
        let dir = tempfile::tempdir().unwrap();
        let python = dir.path().join("python3.12");
        fs::write(&python, b"\x7fELF").unwrap();
        let link = dir.path().join("tool");
        std::os::unix::fs::symlink(&python, &link).unwrap();
        let toml = format!("on = \"run\"\nprogram = [{link:?}]\nno_output = true\n");
        assert!(rule(&toml).is_err());
        for name in [
            "/usr/bin/aws",
            "/usr/bin/bashful",
            "/usr/bin/vault",
            "/usr/bin/shellcheck",
        ] {
            rule(&format!(
                "on = \"run\"\nprogram = [{name:?}]\nno_output = true\n"
            ))
            .expect(name);
        }
    }

    #[test]
    fn a_path_is_matched_by_its_file_and_a_replaced_file_is_matched_too() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("tool");
        fs::write(&program, b"\x7fELF").unwrap();
        let mut rules = Rules::new(vec![
            rule(&format!(
                "on = \"run\"\nprogram = [{:?}]\nno_output = true\n",
                program
            ))
            .unwrap(),
            rule(&format!(
                "on = \"terminal\"\nprogram = [{:?}]\nnot_searchable = true\n",
                program
            ))
            .unwrap(),
        ]);
        assert_eq!(rules.resolve(), (true, vec![]));
        let first = fs::metadata(&program).unwrap().ino();
        assert_eq!(
            inodes(&rules),
            [(first, RULE_NO_OUTPUT | RULE_DESCENDANTS | RULE_TERMINAL)]
        );
        assert_eq!(rules.resolve(), (false, vec![]));
        // An upgrade puts another file at the path; a process may still run the old one.
        let next = dir.path().join("tool.new");
        fs::write(&next, b"\x7fELF2").unwrap();
        fs::rename(&next, &program).unwrap();
        let second = fs::metadata(&program).unwrap().ino();
        assert_ne!(first, second);
        assert!(rules.resolve().0);
        // The old file runs nowhere: its number may be another file's from here.
        let held: Vec<u64> = inodes(&rules).iter().map(|(i, _)| *i).collect();
        assert_eq!(held, [second]);
    }

    #[test]
    fn a_file_is_its_mounts_kernel_device_and_its_inode_and_generation_not_the_number_alone() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("tool");
        fs::write(&program, b"\x7fELF").unwrap();
        let mounts = mount_devices();
        let key = file(&program, &mounts).expect("a program file");
        let meta = fs::metadata(&program).unwrap();
        assert_eq!(key.ino, meta.ino());
        // The kernel numbers a device major << 20 | minor; the mount it is on says which.
        assert!(mounts.values().any(|dev| *dev == key.dev), "{key:?}");
        let (dev, ino, _) =
            device_and_inode(Path::new("/proc/self/exe"), None, &mounts).expect("self");
        assert_ne!((dev, ino), (key.dev, key.ino));
        // Same number elsewhere, or another generation: another file, never held.
        let rule = Rule {
            on: On::Run,
            program: vec![program.clone()],
            descendants: true,
            no_output: true,
            not_searchable: false,
        };
        let mut rules = Rules::new(vec![rule]);
        rules.resolve();
        let [(entry, value)] = rules.kernel()[..] else {
            panic!("one file");
        };
        assert_eq!(entry, [key.dev, key.ino]);
        assert_eq!(
            value,
            [
                RULE_NO_OUTPUT | RULE_DESCENDANTS,
                key.generation.unwrap_or(0),
                u32::from(key.generation.is_some())
            ]
        );
    }

    #[test]
    fn a_missing_program_or_a_script_is_warned_of_and_matches_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("pass");
        fs::write(&script, b"#!/bin/bash\necho hi\n").unwrap();
        let missing = dir.path().join("vault");
        let mut rules = Rules::new(vec![
            rule(&format!(
                "on = \"run\"\nprogram = [{script:?}, {missing:?}]\nnot_searchable = true\n"
            ))
            .unwrap(),
        ]);
        let (changed, warnings) = rules.resolve();
        assert!(!changed);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("a script"), "{warnings:?}");
        assert!(warnings[1].contains("No such file"), "{warnings:?}");
        assert!(rules.kernel().is_empty());
        let listing = rules.listing().join("\n");
        assert!(
            listing.contains("pass: not matched now: a script"),
            "{listing}"
        );
    }
}
