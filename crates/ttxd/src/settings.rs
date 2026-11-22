//! What root last set with `ttx level`: the recording level and whether terminals may be
//! typed into. Kept across restarts, ahead of the flags the daemon was started with, which set
//! only the first.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ttx_bpf::Level;

const FILE: &str = "settings";

pub struct Settings {
    file: PathBuf,
    pub level: Level,
    pub input: bool,
    /// The kernel's recording hooks are detached (at [`Level::Shells`], where the programs
    /// are this daemon's own).
    pub detached: bool,
}

impl Settings {
    /// What was saved in `data`, else `level` and `input`, as the flags give them.
    pub fn load(data: &Path, level: Level, input: bool) -> Settings {
        let mut settings = Settings {
            file: data.join(FILE),
            level,
            input,
            detached: false,
        };
        for line in fs::read_to_string(&settings.file)
            .unwrap_or_default()
            .lines()
        {
            match line.split_once(' ') {
                Some(("level", name)) => {
                    if let Some(level) = Level::parse(name) {
                        settings.level = level;
                    }
                }
                Some(("input", on)) => settings.input = on == "on",
                _ => {}
            }
        }
        settings
    }

    pub fn save(&self) -> io::Result<()> {
        let fresh = self.file.with_extension("new");
        let mut file = fs::File::create(&fresh)?;
        writeln!(file, "level {}", self.level.name())?;
        writeln!(file, "input {}", if self.input { "on" } else { "off" })?;
        file.sync_all()?;
        fs::rename(&fresh, &self.file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_saved_outlasts_the_flags() {
        let data = tempfile::tempdir().expect("tempdir");
        let first = Settings::load(data.path(), Level::Ptys, false);
        assert_eq!((first.level, first.input), (Level::Ptys, false));
        let mut set = first;
        set.level = Level::Shells;
        set.input = true;
        set.save().expect("save");
        let again = Settings::load(data.path(), Level::Pipes, false);
        assert_eq!((again.level, again.input), (Level::Shells, true));
    }
}
