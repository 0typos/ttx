//! Owned recordings into the daemon's store (DELIVERABLES section 9: "proxy
//! spools locally; daemon ingests spool on return"; DISCOVERY decision 22:
//! the store is root-only and laid out per uid). Every few seconds the
//! daemon finds each live `ttx` proxy's spool directory and mirrors what
//! has grown there into `<data>/owned/<uid>/<terminal id>/`.
//!
//! Segments and their seek indexes are append-only, so mirroring is copying
//! the bytes past what the store already holds. The spool belongs to the
//! user, so nothing in it is trusted: only directories named by a terminal
//! id, only regular files (never a symlink) that the proxy's uid owns, and
//! a file that shrank or changed under its name is left alone and reported.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use ttx_id::Id;

/// Where the proxy `pid` spools, seen from the daemon: `TTX_SPOOL`, else
/// `$XDG_STATE_HOME/ttx/owned`, else `$HOME/.local/state/ttx/owned`, from
/// its environment, inside its own root (it may be in a container).
pub fn spool_of(pid: u32) -> Option<PathBuf> {
    let environ = fs::read(format!("/proc/{pid}/environ")).ok()?;
    let var = |name: &str| {
        environ.split(|&b| b == 0).find_map(|kv| {
            let kv = std::str::from_utf8(kv).ok()?;
            kv.strip_prefix(name)?.strip_prefix('=').map(PathBuf::from)
        })
    };
    let dir = var("TTX_SPOOL")
        .or_else(|| var("XDG_STATE_HOME").map(|d| d.join("ttx/owned")))
        .or_else(|| var("HOME").map(|d| d.join(".local/state/ttx/owned")))?;
    if !dir.is_absolute() {
        return None;
    }
    let inside = dir.strip_prefix("/").ok()?;
    Some(PathBuf::from(format!("/proc/{pid}/root")).join(inside))
}

/// Most refusals named per pass; the rest are counted.
const MAX_REFUSALS: usize = 8;
/// Most files one uid's owned recordings may hold in the store.
const MAX_FILES: u64 = 100_000;
/// What a file costs against the cap besides its blocks: an inode and a
/// directory entry are not free.
const PER_FILE: u64 = 4096;
/// Directory entries visited per spool per pass, at each level.
const MAX_ENTRIES: usize = 20_000;

/// What one pass copied, and what it refused.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mirrored {
    pub bytes: u64,
    pub refused: Vec<String>,
    /// Refusals beyond those named.
    pub more_refused: usize,
}

impl Mirrored {
    fn refuse(&mut self, why: String) {
        if self.refused.len() < MAX_REFUSALS {
            self.refused.push(why);
        } else {
            self.more_refused += 1;
        }
    }
}

/// Bring `dst` up to date with the terminal directories in `src` that
/// belong to `uid`, copying at most `budget` bytes this pass (the rest
/// follows on later passes) and nothing once `dst` holds `cap` bytes.
pub fn mirror(src: &Path, dst: &Path, uid: u32, budget: u64, cap: u64) -> io::Result<Mirrored> {
    let mut done = Mirrored::default();
    if uid == 0 {
        done.refuse("root's spools are not taken in".into());
        return Ok(done);
    }
    let (held, files) = du(dst);
    if held >= cap || files >= MAX_FILES {
        done.refuse(format!(
            "the store holds {held} bytes in {files} files for uid {uid}, at its cap"
        ));
        return Ok(done);
    }
    let mut budget = budget.min(cap - held);
    // What the store may still take this pass, charged as it is taken: a
    // new file costs its charge and a block at least, not only its bytes.
    let mut room = cap - held;
    let mut files_left = MAX_FILES - files;
    let Ok(entries) = fs::read_dir(src) else {
        return Ok(done);
    };
    // A spool full of junk costs no budget but still costs a walk.
    for entry in entries.flatten().take(MAX_ENTRIES) {
        // The canonical spelling: id parsing folds case and look-alikes.
        let Some(terminal) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<Id>().ok())
            .map(|id| id.to_string())
        else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.is_dir() || meta.uid() != uid {
            done.refuse(format!("{terminal}: not a directory of uid {uid}"));
            continue;
        }
        let Ok(files) = fs::read_dir(entry.path()) else {
            continue;
        };
        for file in files.flatten().take(MAX_ENTRIES) {
            let fname = file.file_name();
            let Some(fname) = fname
                .to_str()
                .filter(|f| f.ends_with(".seg") || f.ends_with(".idx"))
            else {
                continue;
            };
            if budget == 0 || room == 0 {
                return Ok(done);
            }
            let to = dst.join(&terminal).join(fname);
            let new = !to.exists();
            if new && files_left == 0 {
                done.refuse(format!("uid {uid} is at its file cap"));
                return Ok(done);
            }
            match append_growth(&file.path(), &to, uid, budget.min(room)) {
                Ok(n) => {
                    done.bytes += n;
                    budget -= n.min(budget);
                    let cost = if new && n > 0 {
                        files_left -= 1;
                        PER_FILE + n.div_ceil(4096) * 4096
                    } else {
                        n
                    };
                    room = room.saturating_sub(cost);
                }
                Err(e) => done.refuse(format!("{terminal}/{fname}: {e}")),
            }
        }
    }
    Ok(done)
}

/// Copy up to `budget` of what `from` has past `to`'s length onto `to`,
/// checking the bytes `to` already holds still match `from` (an
/// append-only file that was replaced is not followed).
fn append_growth(from: &Path, to: &Path, uid: u32, budget: u64) -> io::Result<u64> {
    // O_NOFOLLOW: a symlink planted in place of a segment is refused.
    let mut src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(from)?;
    let meta = src.metadata()?;
    if !meta.is_file() || meta.uid() != uid {
        return Err(io::Error::other("not a regular file of the proxy's uid"));
    }
    let have = fs::metadata(to).map_or(0, |m| m.len());
    let len = meta.len();
    if len < have {
        return Err(io::Error::other("shrank in the spool"));
    }
    if len == have {
        return Ok(0);
    }
    if have > 0 && !same_tail(&mut src, to, have)? {
        return Err(io::Error::other("changed in the spool"));
    }
    if let Some(dir) = to.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut dst = OpenOptions::new().create(true).append(true).open(to)?;
    src.seek(SeekFrom::Start(have))?;
    let copied = io::copy(&mut (&mut src).take((len - have).min(budget)), &mut dst)?;
    dst.sync_data()?;
    Ok(copied)
}

/// Whether the last bytes the store holds are still those bytes in the
/// spool: a segment rewritten under its name repeats its header, so the
/// check is just before the copy resumes.
fn same_tail(src: &mut File, to: &Path, have: u64) -> io::Result<bool> {
    let n = have.min(4096);
    let mut a = vec![0u8; usize::try_from(n).unwrap_or(4096)];
    let mut b = a.clone();
    src.seek(SeekFrom::Start(have - n))?;
    src.read_exact(&mut a)?;
    let mut dst = File::open(to)?;
    dst.seek(SeekFrom::Start(have - n))?;
    dst.read_exact(&mut b)?;
    Ok(a == b)
}

/// What `dir` costs on disk (blocks plus a charge per file) and how many
/// files it holds.
fn du(dir: &Path) -> (u64, u64) {
    let Ok(terminals) = fs::read_dir(dir) else {
        return (0, 0);
    };
    terminals
        .flatten()
        .filter_map(|t| fs::read_dir(t.path()).ok())
        .flatten()
        .flatten()
        .filter_map(|f| f.metadata().ok())
        .fold((0, 0), |(bytes, files), m| {
            (bytes + m.blocks() * 512 + PER_FILE, files + 1)
        })
}

/// How often owned spools are mirrored, how much one pass copies (the rest
/// follows), and how much one uid's owned recordings may take.
const EVERY: std::time::Duration = std::time::Duration::from_secs(10);
const BUDGET: u64 = 8 << 20;
const CAP: u64 = 8 << 30;
/// Refusals logged per uid over the daemon's life.
const LOGGED_PER_UID: usize = 32;

/// Mirror on a thread of its own, so a slow or hostile spool can never hold
/// up the rings. `proxies` names the live proxies; it is called with no
/// lock held by this thread.
pub fn spawn(
    data: PathBuf,
    proxies: impl Fn() -> Vec<u32> + Send + 'static,
    stop: &'static std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("ttxd-owned".into())
        .spawn(move || {
            let mut logged: std::collections::HashMap<u32, std::collections::HashSet<String>> =
                Default::default();
            let mut pass = 0usize;
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(EVERY);
                pass = pass.wrapping_add(1);
                once(&data, &proxies(), pass, &mut logged);
            }
        })?;
    Ok(())
}

/// One pass over every live proxy's spool.
fn once(
    data: &Path,
    proxies: &[u32],
    pass: usize,
    logged: &mut std::collections::HashMap<u32, std::collections::HashSet<String>>,
) {
    // One walk per spool directory however many proxies share it.
    let mut spools: Vec<((u64, u64), u32, PathBuf)> = proxies
        .iter()
        .filter_map(|&pid| {
            let uid = crate::live::uid_of(pid)?;
            let dir = spool_of(pid)?;
            let m = fs::metadata(&dir).ok()?;
            Some(((m.dev(), m.ino()), uid, dir))
        })
        .collect();
    spools.sort_by_key(|(key, uid, _)| (*key, *uid));
    spools.dedup_by_key(|(key, uid, _)| (*key, *uid));
    // A different spool goes first each pass, so one busy user cannot take
    // every pass's budget.
    if !spools.is_empty() {
        let n = spools.len();
        spools.rotate_left(pass % n);
    }
    let mut budget = BUDGET;
    for (_, uid, spool) in spools {
        match mirror(&spool, &store_dir(data, uid), uid, budget, CAP) {
            Ok(m) => {
                budget = budget.saturating_sub(m.bytes);
                let seen = logged.entry(uid).or_default();
                for r in m.refused.iter().chain(
                    (m.more_refused > 0)
                        .then(|| format!("and {} more refused", m.more_refused))
                        .iter(),
                ) {
                    // Each distinct refusal once, and a bounded number per uid.
                    if seen.len() < LOGGED_PER_UID && seen.insert(r.clone()) {
                        eprintln!("ttxd: owned spool of uid {uid}: {r}");
                    }
                }
            }
            Err(e) => eprintln!("ttxd: mirror the spool of uid {uid}: {e}"),
        }
        if budget == 0 {
            break;
        }
    }
}

/// Where uid `uid`'s owned recordings live in the store.
pub fn store_dir(data: &Path, uid: u32) -> PathBuf {
    data.join("owned").join(uid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn me() -> u32 {
        // SAFETY: getuid cannot fail.
        unsafe { libc::getuid() }
    }

    #[test]
    fn growth_is_appended_and_replacements_and_links_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), b"one").expect("write");
        fs::write(src.join(&t).join("notes.txt"), b"ignored").expect("write");
        fs::create_dir_all(src.join("not-an-id")).expect("mkdir");

        let first = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(first.bytes, 3);
        assert!(!dst.join(&t).join("notes.txt").exists());
        assert!(!dst.join("not-an-id").exists());

        let mut f = OpenOptions::new()
            .append(true)
            .open(src.join(&t).join("a.seg"))
            .expect("open");
        f.write_all(b" two").expect("append");
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, u64::MAX)
                .expect("again")
                .bytes,
            4
        );
        assert_eq!(
            fs::read(dst.join(&t).join("a.seg")).expect("read"),
            b"one two"
        );
        assert_eq!(
            mirror(&src, &dst, me(), u64::MAX, u64::MAX)
                .expect("idle")
                .bytes,
            0
        );

        // Replaced under its name: left alone.
        fs::write(src.join(&t).join("a.seg"), b"XXX two and more").expect("rewrite");
        let refused = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("replaced");
        assert_eq!(refused.bytes, 0);
        assert!(refused.refused[0].contains("changed"), "{refused:?}");

        // A link to something else is never followed.
        std::os::unix::fs::symlink("/etc/hostname", src.join(&t).join("b.seg")).expect("link");
        let linked = mirror(&src, &dst, me(), u64::MAX, u64::MAX).expect("linked");
        assert!(!dst.join(&t).join("b.seg").exists());
        assert!(
            linked.refused.iter().any(|r| r.contains("b.seg")),
            "{linked:?}"
        );
    }

    #[test]
    fn another_uids_files_are_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), b"x").expect("write");
        let out = mirror(
            &src,
            &tmp.path().join("store"),
            me() + 1,
            u64::MAX,
            u64::MAX,
        )
        .expect("mirror");
        assert_eq!(out.bytes, 0);
        assert_eq!(out.refused.len(), 1);
    }

    #[test]
    fn a_proxys_spool_is_found_inside_its_root() {
        let dir = spool_of(std::process::id()).expect("our own environment");
        assert!(dir.starts_with(format!("/proc/{}/root", std::process::id())));
    }

    #[test]
    fn a_pass_copies_within_its_budget_and_nothing_past_the_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        fs::write(src.join(&t).join("a.seg"), vec![7u8; 1000]).expect("write");
        assert_eq!(
            mirror(&src, &dst, me(), 300, u64::MAX).expect("1").bytes,
            300
        );
        assert_eq!(
            mirror(&src, &dst, me(), 300, u64::MAX).expect("2").bytes,
            300
        );
        // The cap counts what the store already takes on disk: blocks and
        // a charge per file, so one small file costs at least a block.
        let (held, files) = du(&dst);
        assert_eq!(files, 1);
        assert!(held >= 4096 + PER_FILE, "{held}");
        assert_eq!(
            mirror(&src, &dst, me(), 300, held + 50).expect("3").bytes,
            50
        );
        let full = mirror(&src, &dst, me(), 300, held).expect("4");
        assert_eq!(full.bytes, 0);
        assert!(full.refused[0].contains("cap"));
    }

    #[test]
    fn refusals_are_bounded() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("spool");
        fs::create_dir_all(&src).expect("mkdir");
        for _ in 0..20 {
            fs::write(src.join(Id::now().to_string()), b"").expect("write");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let out =
            mirror(&src, &tmp.path().join("store"), me(), u64::MAX, u64::MAX).expect("mirror");
        assert_eq!(out.refused.len(), MAX_REFUSALS);
        assert!(out.more_refused > 0);
    }

    #[test]
    fn many_small_files_stop_at_the_cap_within_one_pass() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (src, dst) = (tmp.path().join("spool"), tmp.path().join("store"));
        let t = Id::now().to_string();
        fs::create_dir_all(src.join(&t)).expect("mkdir");
        for i in 0..50 {
            fs::write(src.join(&t).join(format!("{i}.seg")), b"x").expect("write");
        }
        // Room for two small files, by their disk cost, not their bytes.
        let cap = 2 * (PER_FILE + 4096);
        let out = mirror(&src, &dst, me(), u64::MAX, cap).expect("mirror");
        assert_eq!(out.bytes, 2, "{out:?}");
    }
}
