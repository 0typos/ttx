//! Same-boot evidence for a terminal exclusion. The kernel can forget a
//! reaped task before the daemon reads its final output. A terminal need
//! not even have a recording when the held exec leaves the metadata ring.
//!
//! Each empty file in the pin lock's private runtime directory names the
//! rule task map, process, monotonic start and pts number. Creation is atomic.
//! No data needs to survive a reboot, which also destroys the pinned maps.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;

pub(super) struct Holds {
    dir: PathBuf,
    map: u32,
    starts: BTreeMap<(u32, u64), i32>,
    retired: Vec<PathBuf>,
}

impl Holds {
    pub(super) fn open(dir: PathBuf, map: u32) -> io::Result<Self> {
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&dir)?;
                if !meta.is_dir() || meta.mode() & 0o077 != 0 {
                    return Err(io::Error::other("invalid terminal exclusion directory"));
                }
            }
            Err(e) => return Err(e),
        }
        let mut starts = BTreeMap::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some((generation, pid, start, index)) = name.to_str().and_then(parse) else {
                return Err(io::Error::other("invalid terminal exclusion receipt"));
            };
            if generation == map {
                starts.insert((pid, start), index);
            } else {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self {
            dir,
            map,
            starts,
            retired: Vec::new(),
        })
    }

    pub(super) fn pending(&self) -> impl Iterator<Item = (u64, u32, i32)> + '_ {
        self.starts
            .iter()
            .map(|(&(pid, at), &index)| (at, pid, index))
    }

    fn path(&self, pid: u32, start: u64, index: i32) -> PathBuf {
        self.dir.join(format!("{}.{pid}.{start}.{index}", self.map))
    }

    /// Earlier recorders and tasks known only from a snapshot have no
    /// exec timestamp. Any later exit can end that provisional evidence.
    pub(super) fn ensure(&mut self, pid: u32, index: i32) -> io::Result<()> {
        if self
            .starts
            .range((pid, 0)..=(pid, u64::MAX))
            .next()
            .is_none()
        {
            self.remember(pid, 0, index)?;
        }
        Ok(())
    }

    /// The metadata consumer may advance only after creating this entry.
    pub(super) fn remember(&mut self, pid: u32, start: u64, index: i32) -> io::Result<()> {
        if !self.starts.contains_key(&(pid, start)) {
            File::create_new(self.path(pid, start, index))?;
            self.starts.insert((pid, start), index);
        }
        Ok(())
    }

    /// An earlier exit must leave a later held exec of the same PID intact.
    pub(super) fn retire(&mut self, pid: u32, through: u64) {
        while let Some((&key, &index)) = self.starts.range((pid, 0)..=(pid, through)).next() {
            self.retired.push(self.path(pid, key.1, index));
            self.starts.remove(&key);
        }
    }

    /// Only after publication of all preceding byte receipts. An earlier
    /// crash can replay those bytes, which must still be covered.
    pub(super) fn publish(&mut self) -> io::Result<()> {
        while let Some(path) = self.retired.last() {
            fs::remove_file(path)?;
            self.retired.pop();
        }
        Ok(())
    }
}

fn parse(name: &str) -> Option<(u32, u32, u64, i32)> {
    let mut fields = name.split('.');
    let map = fields.next()?.parse().ok()?;
    let pid = fields.next()?.parse().ok()?;
    let start = fields.next()?.parse().ok()?;
    let index = fields.next()?.parse().ok()?;
    fields.next().is_none().then_some((map, pid, start, index))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_survive_until_publication_and_follow_only_the_same_map() {
        let root = tempfile::tempdir().unwrap();
        let open = |map| Holds::open(root.path().join("test"), map).unwrap();
        let mut holds = open(5);
        holds.remember(7, 10, 3).unwrap();
        holds.remember(7, 30, -1).unwrap();
        holds.retire(7, 20);
        assert_eq!(
            open(5).pending().collect::<Vec<_>>(),
            [(10, 7, 3), (30, 7, -1)]
        );
        holds.publish().unwrap();
        assert_eq!(open(5).pending().collect::<Vec<_>>(), [(30, 7, -1)]);
        let mut restarted = open(5);
        restarted.remember(7, 30, -1).unwrap();
        restarted.retire(7, 40);
        restarted.publish().unwrap();
        assert_eq!(open(5).pending().count(), 0);
        restarted.remember(9, 60, 1).unwrap();
        assert_eq!(open(6).pending().count(), 0);
        assert_eq!(open(5).pending().count(), 0);
    }
}
