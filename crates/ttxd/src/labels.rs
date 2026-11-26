//! The names people give recordings. They are the daemon's own notes, kept
//! in one small file beside the store, and say nothing about what a
//! recording holds: a label outlives neither a deleted recording nor a
//! request to clear it.
//!
//! A `ttx shell` is kept twice, as its own recording and as the daemon's
//! copy of its terminal. Once the two are seen together the copy's key is
//! an alias, so the session has one label whichever key names it.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const FILE: &str = "labels";
/// How many labels and how many aliases are kept: the tables are a root daemon's memory.
const MOST: usize = 50_000;
/// How many recordings of one uid its shells may name at launch.
const MOST_AT_LAUNCH: usize = 4096;
/// What begins an alias line in the file, which no key does.
const ALIAS: char = '@';

/// Whose recording a key names: `owned/<uid>` of a shell's, nothing of a copy's.
fn owner(key: &str) -> Option<&str> {
    key.rsplit_once('/').map(|(uid, _)| uid)
}

#[derive(Clone, Default)]
pub struct Labels {
    /// `None` for a daemon that keeps no store: labels then last until it stops.
    path: Option<PathBuf>,
    /// The file is there but could not be read, so nothing may replace it.
    unread: bool,
    names: HashMap<String, String>,
    /// The daemon's copy of a shell's terminal, to that shell's own recording.
    aliases: HashMap<String, String>,
}

impl Labels {
    /// Read the labels kept in `data`. A line that makes no sense is dropped.
    pub fn load(data: &Path) -> Self {
        let path = data.join(FILE);
        let (text, unread) = match fs::read_to_string(&path) {
            Ok(text) => (text, false),
            Err(error) => (String::new(), error.kind() != io::ErrorKind::NotFound),
        };
        let mut labels = Self {
            path: Some(path),
            unread,
            ..Self::default()
        };
        for (key, value) in text.lines().filter_map(|line| line.split_once('\t')) {
            if let Some(copy) = key.strip_prefix(ALIAS) {
                labels.aliases.insert(copy.to_owned(), value.to_owned());
            } else if ttx_api::clean_label(value)
                .is_ok_and(|kept| kept == value && !kept.is_empty())
            {
                labels.names.insert(key.to_owned(), value.to_owned());
            }
        }
        labels
    }

    /// The key a session's label is kept under.
    fn session<'a>(&'a self, key: &'a str) -> &'a str {
        self.aliases.get(key).map_or(key, String::as_str)
    }

    pub fn get(&self, key: &str) -> Option<&String> {
        self.names.get(self.session(key))
    }

    /// Whether `copy` is already known as the daemon's copy of `own`.
    pub fn pairs(&self, copy: &str, own: &str) -> bool {
        self.aliases.get(copy).is_some_and(|known| known == own)
    }

    /// Whether `key` is a recording seen running under a shell, on either side.
    pub fn paired(&self, key: &str) -> bool {
        self.aliases.contains_key(key) || self.aliases.values().any(|own| own == key)
    }

    /// Label a session, or with an empty label clear it. `at_launch` is a
    /// shell naming its own new recording: it never replaces a label and is
    /// counted against its uid. Says whether anything changed; memory
    /// changes only once the file has.
    pub fn set(&mut self, key: &str, label: &str, at_launch: bool) -> io::Result<bool> {
        let key = self.session(key).to_owned();
        let unchanged = match self.names.get(&key) {
            Some(old) => at_launch || old == label,
            None => label.is_empty(),
        };
        if unchanged {
            return Ok(false);
        }
        let mut next = self.clone();
        if label.is_empty() {
            next.names.remove(&key);
        } else {
            let grows = !next.names.contains_key(&key);
            let full = grows
                && (next.names.len() >= MOST
                    || (at_launch
                        && next
                            .names
                            .keys()
                            .filter(|k| owner(k) == owner(&key))
                            .count()
                            >= MOST_AT_LAUNCH));
            if full {
                return Err(io::Error::other("too many labelled recordings"));
            }
            next.names.insert(key, label.to_owned());
        }
        self.keep(next)?;
        Ok(true)
    }

    /// Note that `copy` is the daemon's copy of the shell recording `own`,
    /// so the two share a label from now on: the shell's, or failing that
    /// the copy's.
    pub fn pair(&mut self, copy: &str, own: &str) -> io::Result<()> {
        if self.pairs(copy, own) || copy == own {
            return Ok(());
        }
        if self.aliases.len() >= MOST {
            return Err(io::Error::other("too many shell recordings to pair"));
        }
        let mut next = self.clone();
        next.aliases.insert(copy.to_owned(), own.to_owned());
        if let Some(label) = next.names.remove(copy) {
            next.names.entry(own.to_owned()).or_insert(label);
        }
        self.keep(next)
    }

    /// Drop what is known of deleted recordings, named by bare id.
    pub fn forget(&mut self, ids: &[String]) -> io::Result<()> {
        let gone = |key: &String| ids.iter().any(|id| key.rsplit('/').next() == Some(id));
        if !self.names.keys().chain(self.aliases.keys()).any(gone) {
            return Ok(());
        }
        let mut next = self.clone();
        next.names.retain(|key, _| !gone(key));
        // The copy goes with its shell's recording, and its alias with it.
        next.aliases.retain(|copy, own| !gone(copy) && !gone(own));
        self.keep(next)
    }

    /// Write `next` out whole and only then make it current.
    fn keep(&mut self, next: Self) -> io::Result<()> {
        if self.unread {
            return Err(io::Error::other(
                "the labels file could not be read, and is left as it is",
            ));
        }
        if let Some(path) = &self.path {
            let temp = path.with_extension("tmp");
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temp)?;
            let mut lines: Vec<String> = next
                .names
                .iter()
                .map(|(key, label)| format!("{key}\t{label}"))
                .chain(
                    next.aliases
                        .iter()
                        .map(|(copy, own)| format!("{ALIAS}{copy}\t{own}")),
                )
                .collect();
            lines.sort();
            for line in lines {
                writeln!(file, "{line}")?;
            }
            file.sync_all()?;
            fs::rename(&temp, path)?;
            // The rename is what a restart reads; a directory that will not sync is not undone.
            if let Some(dir) = path.parent() {
                let _ = File::open(dir).and_then(|dir| dir.sync_all());
            }
        }
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "owned/1000/019ab3c4-d5e6-7a00-8000-000000000001";
    const COPY: &str = "019ab3c4-d5e6-7a00-8000-000000000002";

    fn label<'a>(labels: &'a Labels, key: &str) -> Option<&'a str> {
        labels.get(key).map(String::as_str)
    }

    #[test]
    fn a_label_is_kept_across_a_restart_until_cleared_or_its_recording_is_deleted() {
        let data = tempfile::tempdir().expect("tempdir");
        let other = "019ab3c4-d5e6-7a00-8000-000000000003";
        let mut labels = Labels::load(data.path());
        assert!(labels.set(OWN, "deploy", false).expect("set"));
        assert!(!labels.set(OWN, "deploy", false).expect("same"));
        // A shell names its recording once, never over a name already given, and cannot clear one.
        assert!(!labels.set(OWN, "launch", true).expect("launch"));
        assert!(!labels.set(OWN, "", true).expect("launch"));
        assert!(labels.set(other, "build", true).expect("launch"));
        assert!(!labels.set("unknown", "", false).expect("clear nothing"));

        let mut labels = Labels::load(data.path());
        assert_eq!(label(&labels, OWN), Some("deploy"));
        assert_eq!(label(&labels, other), Some("build"));
        assert!(labels.set(OWN, "", false).expect("clear"));
        labels
            .forget(&["019ab3c4-d5e6-7a00-8000-000000000003".into()])
            .expect("forget");
        let labels = Labels::load(data.path());
        assert!(labels.get(OWN).is_none() && labels.get(other).is_none());
    }

    #[test]
    fn a_shell_and_the_daemons_copy_of_it_have_one_label() {
        let data = tempfile::tempdir().expect("tempdir");
        let mut labels = Labels::load(data.path());
        // Named under the copy before the two were seen together: the name moves to the shell's.
        labels.set(COPY, "from the copy", false).expect("set");
        labels.pair(COPY, OWN).expect("pair");
        assert!(labels.paired(COPY) && labels.paired(OWN) && !labels.paired("unknown"));
        assert_eq!(label(&labels, OWN), Some("from the copy"));
        assert_eq!(label(&labels, COPY), Some("from the copy"));

        // A rename or a clear under either key is what both then say, also after a restart.
        labels.set(COPY, "renamed", false).expect("rename");
        let mut labels = Labels::load(data.path());
        assert_eq!(label(&labels, OWN), Some("renamed"));
        assert_eq!(label(&labels, COPY), Some("renamed"));
        labels.set(OWN, "", false).expect("clear");
        assert!(labels.get(COPY).is_none() && labels.get(OWN).is_none());

        // The shell's own name wins over one the copy was given meanwhile.
        let (copy, own) = (
            "019ab3c4-d5e6-7a00-8000-000000000004",
            "owned/1000/019ab3c4-d5e6-7a00-8000-000000000005",
        );
        labels.set(copy, "copy", false).expect("set");
        labels.set(own, "shell", false).expect("set");
        labels.pair(copy, own).expect("pair");
        assert_eq!(label(&labels, copy), Some("shell"));

        // Deleting the shell's recording takes the copy's alias and the name with it.
        labels
            .forget(&["019ab3c4-d5e6-7a00-8000-000000000005".into()])
            .expect("forget");
        let labels = Labels::load(data.path());
        assert!(labels.get(copy).is_none() && !labels.paired(copy));
    }

    #[test]
    fn a_label_that_cannot_be_written_is_not_shown_as_set() {
        let data = tempfile::tempdir().expect("tempdir");
        let mut labels = Labels::load(&data.path().join("missing"));
        assert!(labels.set(COPY, "x", false).is_err());
        assert!(labels.get(COPY).is_none());
    }

    #[test]
    fn a_labels_file_that_cannot_be_read_is_never_replaced() {
        let data = tempfile::tempdir().expect("tempdir");
        // A directory where the file belongs: reading fails, and not because it is missing.
        fs::create_dir(data.path().join(FILE)).expect("in the way");
        let mut labels = Labels::load(data.path());
        assert!(labels.set(COPY, "x", false).is_err());
        assert!(data.path().join(FILE).is_dir());
    }
}
