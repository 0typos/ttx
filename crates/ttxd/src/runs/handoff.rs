//! Single-use routing information for a clean restart on the same pinned
//! programs. A closed run is never reopened. New commands get new runs.
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use serde::{Deserialize, Serialize};

use super::{
    CLOSED, HashMap, Id, Instant, Key, Path, Run, Runs, Seal, directories, fs, io, tombstone,
};
use crate::live::{Image, Live};
use crate::piped::Pending;
use crate::server::SharedLive;
use crate::server::run_activity::RunKey;

const HANDOFF: &str = "command-handoff-v1";
// At most 4096 commands with two recent-offset windows of 256 entries and
// two lists of 64 ranges held apiece, plus one offset for each range in the
// shared 64 MiB tail budget.
const MAX_BYTES: u64 = 64 << 20;

#[derive(Serialize, Deserialize)]
struct Handoff {
    boot: String,
    map: u32,
    args_dropped: u64,
    limit: u64,
    runs: Vec<SavedRun>,
}

#[derive(Serialize, Deserialize)]
struct SavedRun {
    id: u128,
    key: Key,
    opened_ns: u64,
    bytes: u64,
    commands: usize,
    members: Vec<Member>,
}

#[derive(Serialize, Deserialize)]
struct Member {
    tgid: u32,
    start_ticks: Option<u64>,
    // A handoff without this evidence still routes output and exits.
    #[serde(default)]
    display: Option<[u8; 32]>,
    // The first exec in the chain, for stricter rules on a later exec.
    first: (u64, u128, u64),
    output: Pending,
}

// Exec can change the image without changing the PID or start time. Only
// show census fields that were already visible before a clean restart.
fn display_digest(live: &Live, pid: u32, image: Image) -> Option<[u8; 32]> {
    if !live.matches_image(pid, image) {
        return None;
    }
    let p = live.process(pid)?;
    // Distinct raw names can share the same lossy display string.
    if p.comm.contains(char::REPLACEMENT_CHARACTER) {
        return None;
    }
    let mut hash = blake3::Hasher::new();
    for field in [p.pid, p.ppid, p.pgid, p.sid] {
        hash.update(&field.to_le_bytes());
    }
    Some(*hash.update(p.comm.as_bytes()).finalize().as_bytes())
}

impl Handoff {
    // The clean-stop marker is published last. A torn or stale checkpoint
    // alone cannot authorize restoration.
    fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() as u64 + 32 > MAX_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let mut file = fs::File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        let result = file
            .write_all(blake3::hash(&bytes).as_bytes())
            .and_then(|()| file.write_all(&bytes))
            .and_then(|()| file.sync_all());

        // A failed sync can leave a complete, valid checksum. Only remove a
        // file we created, never one that made create_new fail.
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }

    fn take(path: &Path) -> io::Result<Option<Self>> {
        let file = match fs::File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        fs::remove_file(path)?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES
            || bytes.len() < 32
            || blake3::hash(&bytes[32..]).as_bytes() != &bytes[..32]
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(serde_json::from_slice(&bytes[32..])?))
    }
}

impl Runs {
    /// After a stop, a command that already exited may still need its final writes drained.
    pub(crate) fn handoff_pending(data: &Path) -> io::Result<bool> {
        data.join(HANDOFF).try_exists()
    }

    /// A clean-stop marker must never authorize a checkpoint from an older
    /// stop, even when this generation has no live commands to hand over.
    pub(crate) fn pause(
        &mut self,
        generation: Option<(u32, u64)>,
        live: &SharedLive,
    ) -> io::Result<()> {
        let path = self.root.with_file_name(HANDOFF);
        if let Some((map, dropped)) = generation
            && self.save_handoff(&path, map, dropped, live)
        {
            return Ok(());
        }
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        }
    }

    /// Save only the current command of each live process. Anything else
    /// (including exited commands awaiting a missing end) is cut as usual.
    fn save_handoff(
        &mut self,
        path: &Path,
        map: u32,
        args_dropped: u64,
        live: &SharedLive,
    ) -> bool {
        let Some(piped) = &mut self.piped else {
            return false;
        };
        piped.before_pauses();
        let now = crate::monotonic_ns();
        let mut runs = HashMap::new();
        for (&tgid, &(key, id)) in &self.commands.of {
            let Some(&(first, (segment, offset), ref dir)) = self.commands.starts.get(&tgid) else {
                continue;
            };
            let Some(run) = self
                .draining
                .get(&id)
                .map(|(_, run)| run)
                .or_else(|| self.open.get(&key).filter(|r| r.id == id))
            else {
                continue;
            };
            let output = match piped.pause(tgid, dir, now) {
                Ok(Some(output)) => output,
                Ok(None) => continue,
                Err(e) => {
                    eprintln!("ttxd: cannot pause command output: {e}");
                    continue;
                }
            };
            let saved = runs.entry(id).or_insert_with(|| SavedRun {
                id: id.as_u128(),
                key,
                opened_ns: now.saturating_sub(run.opened.elapsed().as_nanos() as u64),
                bytes: run.bytes,
                commands: run.commands,
                members: Vec::new(),
            });
            let display = live.lock().ok().and_then(|live| {
                let image = self.commands.shared().members.get(&tgid)?.image;
                display_digest(&live, tgid, image)
            });
            saved.members.push(Member {
                tgid,
                start_ticks: crate::live::start_ticks(tgid),
                display,
                first: (first, segment.as_u128(), offset),
                output,
            });
        }
        if runs.is_empty() {
            return false;
        }
        let saved = Handoff {
            boot: self.boot_id.clone(),
            map,
            args_dropped,
            limit: piped.limit(),
            runs: runs.into_values().collect(),
        };
        if let Err(e) = saved.save(path) {
            eprintln!("ttxd: cannot save command handoff: {e}");
            for run in saved.runs {
                let dir = self.dir(run.key.0, Id::from_u128(run.id));
                self.restore_run(run, &dir, None);
            }
            return false;
        }
        true
    }

    /// Decide which unclosed runs can drain before publishing any closure
    /// to retention, search or the server. Only visit real child directories.
    /// Returns command counts (resumed, offered), without any private names.
    pub(crate) fn recover(
        &mut self,
        generation: Option<(u32, u64)>,
        live: &Live,
    ) -> io::Result<(usize, usize)> {
        let mut offered = 0;
        let mut pending = HashMap::new();
        let mut resume = false;
        match Handoff::take(&self.root.with_file_name(HANDOFF)) {
            Ok(Some(saved)) => {
                resume = generation == Some((saved.map, saved.args_dropped))
                    && self.boot_id == saved.boot
                    && !saved.boot.is_empty()
                    && self
                        .piped
                        .as_ref()
                        .is_some_and(|p| p.limit() == saved.limit);
                for run in saved.runs {
                    offered += run.members.len();
                    pending.insert(self.dir(run.key.0, Id::from_u128(run.id)), run);
                }
            }
            Err(e) => eprintln!("ttxd: ignoring unreadable command handoff: {e}"),
            Ok(None) => {}
        }
        let mut resumed = 0;
        for uid in directories(&self.root) {
            for dir in directories(&uid) {
                if let Err(e) = fs::remove_file(dir.join(crate::piped::READBACK))
                    && e.kind() != io::ErrorKind::NotFound
                {
                    return Err(e);
                }
                if tombstone::is_tombstoned(&dir) || dir.join(CLOSED).try_exists()? {
                    continue;
                }
                let mut open = false;
                if let Some(saved) = pending.remove(&dir) {
                    let count = self.restore_run(saved, &dir, resume.then_some(live));
                    resumed += count;
                    open = count > 0;
                }
                if let Some(piped) = &mut self.piped {
                    piped.end_left(&dir)?;
                }
                if !open {
                    Seal::now(dir).put()?;
                }
            }
        }
        Ok((resumed, offered))
    }

    fn restore_run(&mut self, saved: SavedRun, dir: &Path, live: Option<&Live>) -> usize {
        let Some(piped) = &mut self.piped else {
            return 0;
        };
        let key = saved.key;
        let id = Id::from_u128(saved.id);
        let pack = match ttx_log::packs::Pack::open(dir) {
            Ok(pack) => pack,
            Err(e) => {
                eprintln!("ttxd: cannot check packed output of {id}: {e}");
                return 0;
            }
        };
        let mut count = 0;
        for member in saved.members {
            let tgid = member.tgid;
            // An exit may itself be waiting in the pinned rings. A different
            // process already occupying this pid cannot inherit the command.
            let mut image = Image::Unknown;
            let same = live.is_some()
                && match fs::read(format!("/proc/{tgid}/stat")) {
                    Ok(stat) => ttx_api::procfs::start_ticks(&stat).is_some_and(|start| {
                        image = Image::Census(start);
                        Some(start) == member.start_ticks
                    }),
                    Err(error) => error.kind() == io::ErrorKind::NotFound,
                };
            if piped.restore(
                member.output,
                dir,
                RunKey { uid: key.0, id },
                tgid,
                pack.as_ref(),
                same,
            ) {
                let (first, segment, offset) = member.first;
                if member.display.is_none()
                    || member.display != live.and_then(|live| display_digest(live, tgid, image))
                {
                    image = Image::Unknown;
                }
                self.commands.insert(
                    tgid,
                    key,
                    id,
                    image,
                    (first, (Id::from_u128(segment), offset), dir.to_owned()),
                    &[],
                );
                // Which rules held it is not handed over.
                self.commands.no_output.insert(tgid);
                count += 1;
            }
        }
        if count > 0 {
            let age = std::time::Duration::from_nanos(
                crate::monotonic_ns().saturating_sub(saved.opened_ns),
            );
            let run = Run {
                id,
                dir: dir.to_owned(),
                segment: None,
                opened: Instant::now() - age.min(super::RUN_AGE),
                bytes: saved.bytes,
                commands: saved.commands,
                last_direct_ns: 0,
            };
            self.draining.insert(id, (key, run));
            self.commands
                .shared()
                .open
                .insert(RunKey { uid: key.0, id }, 0);
        }
        count
    }
}
