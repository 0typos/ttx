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

use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt;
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

/// The rules, and the files their paths have been.
pub struct Rules {
    pub rules: Vec<Rule>,
    /// Inode numbers each path has resolved to: an old one is kept while a process runs it
    /// (one started before an upgrade). And why it resolves to none now, if it does not.
    files: Vec<(PathBuf, Vec<u64>, Option<String>)>,
}

/// What resolving the rules' paths found wrong: one line each.
pub type Warnings = Vec<String>;

impl Rules {
    pub fn new(rules: Vec<Rule>) -> Rules {
        let mut files: Vec<(PathBuf, Vec<u64>, Option<String>)> = Vec::new();
        for path in rules.iter().flat_map(|r| &r.program) {
            if !files.iter().any(|(p, _, _)| p == path) {
                files.push((path.clone(), Vec::new(), Some("not resolved yet".into())));
            }
        }
        Rules { rules, files }
    }

    /// Resolve each path again. Returns whether a path names another file than before, and a
    /// line for each path that names none or names a script.
    pub fn resolve(&mut self) -> (bool, Warnings) {
        let (mut changed, mut warnings) = (false, Vec::new());
        for (path, inodes, not) in &mut self.files {
            *not = None;
            match file(path) {
                Ok(ino) if !inodes.contains(&ino) => {
                    inodes.push(ino);
                    changed = true;
                }
                Ok(_) => {}
                Err(why) => {
                    warnings.push(format!("rule program {}: {why}", path.display()));
                    *not = Some(why);
                }
            }
        }
        // A file an upgrade replaced is held while a process still runs it; after, its number
        // may be another file's.
        if self.files.iter().any(|(_, inodes, _)| inodes.len() > 1) {
            let running = running_inodes();
            for (path, inodes, _) in &mut self.files {
                let now = file(path).ok();
                let before = inodes.len();
                inodes.retain(|ino| Some(*ino) == now || running.contains(ino));
                changed |= inodes.len() != before;
            }
        }
        (changed, warnings)
    }

    /// The kernel's table: each inode number with the bits of every rule that names it.
    pub fn kernel(&self) -> Vec<(u64, u32)> {
        let mut out: Vec<(u64, u32)> = Vec::new();
        for rule in &self.rules {
            for path in &rule.program {
                let inodes = self
                    .files
                    .iter()
                    .find(|(p, _, _)| p == path)
                    .map(|(_, i, _)| i.as_slice())
                    .unwrap_or_default();
                for ino in inodes {
                    match out.iter_mut().find(|(i, _)| i == ino) {
                        Some((_, bits)) => *bits |= rule.bits(),
                        None => out.push((*ino, rule.bits())),
                    }
                }
            }
        }
        out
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

/// The inode numbers of the files every process runs now.
fn running_inodes() -> std::collections::HashSet<u64> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|e| fs::metadata(e.path().join("exe")).ok())
        .map(|meta| meta.ino())
        .collect()
}

/// The inode number of the program file at `path`: a regular file the kernel can run itself,
/// not a script it would hand to an interpreter.
fn file(path: &Path) -> Result<u64, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let mut head = [0u8; 2];
    let script = fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok_and(|()| head == *b"#!");
    if script {
        return Err(
            "a script: the kernel runs its interpreter, which a rule must name instead (and \
             which holds everything that interpreter runs)"
                .into(),
        );
    }
    Ok(meta.ino())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            rules.kernel(),
            vec![(first, RULE_NO_OUTPUT | RULE_DESCENDANTS | RULE_TERMINAL)]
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
        let inodes: Vec<u64> = rules.kernel().iter().map(|(i, _)| *i).collect();
        assert_eq!(inodes, [second]);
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
