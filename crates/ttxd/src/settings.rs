//! What root last set with `ttx capture level`: the recording level and whether terminals may be
//! typed into. Kept across restarts, ahead of the flags the daemon was started with, which set
//! only the first.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ttx_bpf::Level;

const FILE: &str = "settings";

#[derive(Clone)]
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
    pub fn load(data: &Path, level: Level, input: bool) -> io::Result<Settings> {
        let (level, input) = Self::saved(data)?.unwrap_or((level, input));
        Ok(Settings::new(data.join(FILE), level, input))
    }

    /// The level and input permission saved in `data`, if any were.
    pub fn saved(data: &Path) -> io::Result<Option<(Level, bool)>> {
        match fs::read_to_string(data.join(FILE)) {
            Ok(saved) => Self::parse(&saved).map(Some).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid capture settings")
            }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Disable host capture and input until the operator saves a valid setting.
    pub fn disabled(data: &Path) -> Settings {
        Settings::new(data.join(FILE), Level::Shells, false)
    }

    /// Bind the effective level and input permission to their settings file.
    fn new(file: PathBuf, level: Level, input: bool) -> Settings {
        Settings {
            file,
            level,
            input,
            detached: false,
        }
    }

    /// Read the two fields written by `save`, rejecting a partial update.
    fn parse(saved: &str) -> Option<(Level, bool)> {
        let mut lines = saved.lines();
        let level = Level::parse(lines.next()?.strip_prefix("level ")?)?;
        let input = match lines.next()? {
            "input on" => true,
            "input off" => false,
            _ => return None,
        };
        lines.next().is_none().then_some((level, input))
    }

    pub fn save(&self) -> io::Result<()> {
        let fresh = self.file.with_extension("new");
        let mut file = fs::File::create(&fresh)?;
        writeln!(file, "level {}", self.level.name())?;
        writeln!(file, "input {}", if self.input { "on" } else { "off" })?;
        file.sync_all()?;
        fs::rename(&fresh, &self.file)?;
        fs::File::open(self.file.parent().expect("settings has a store directory"))?.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_saved_outlasts_the_flags() {
        let data = tempfile::tempdir().expect("tempdir");
        let first = Settings::load(data.path(), Level::Ptys, false).expect("first settings");
        assert_eq!((first.level, first.input), (Level::Ptys, false));
        let mut set = first;
        set.level = Level::Shells;
        set.input = true;
        set.save().expect("save");
        let again = Settings::load(data.path(), Level::Pipes, false).expect("saved settings");
        assert_eq!((again.level, again.input), (Level::Shells, true));
    }

    #[test]
    fn invalid_saved_settings_never_use_startup_capture_flags() {
        let data = tempfile::tempdir().expect("tempdir");
        let path = data.path().join(FILE);
        for saved in [
            "",
            "level shells\n",
            "level wrong\ninput on\n",
            "level shells\ninput unknown\n",
        ] {
            fs::write(&path, saved).expect("write invalid settings");
            assert!(matches!(
                Settings::load(data.path(), Level::Pipes, true),
                Err(error) if error.kind() == io::ErrorKind::InvalidData
            ));
        }
        let disabled = Settings::disabled(data.path());
        assert_eq!((disabled.level, disabled.input), (Level::Shells, false));
    }

    #[test]
    fn an_existing_unreadable_settings_file_does_not_use_startup_flags() {
        let data = tempfile::tempdir().expect("tempdir");
        fs::create_dir(data.path().join(FILE)).expect("replace file with a directory");
        assert!(matches!(
            Settings::load(data.path(), Level::Pipes, true),
            Err(error) if error.kind() == io::ErrorKind::IsADirectory
        ));
    }

    #[test]
    fn a_saved_disabled_input_overrides_an_enabled_startup_flag() {
        let data = tempfile::tempdir().expect("tempdir");
        Settings::disabled(data.path())
            .save()
            .expect("save disabled settings");
        let saved = Settings::load(data.path(), Level::Pipes, true).expect("read settings");
        assert_eq!((saved.level, saved.input), (Level::Shells, false));
    }
}
