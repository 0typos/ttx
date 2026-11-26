//! Running managed shells: `ttx shell list` and `ttx shell stop`, and how
//! every command names one ([`resolve`]).
//!
//! Each proxy keeps one file in its user's registry,
//! `$XDG_RUNTIME_DIR/ttx/sessions/<id>.json` (beside the queue sockets, in a
//! directory only the user can enter), written before its command starts
//! and removed once its recording is closed. Its modification time is the
//! terminal's last output, to the second. A proxy killed outright leaves its
//! file behind: an entry counts only while its proxy, by pid and start time,
//! still runs as the file's owner, and its owner's next look removes it.
//!
//! The registry needs no daemon, and it is where a later `ttx attach NAME`
//! finds a session to join. Root reads every user's registry: the owner is
//! the file's, never what the file says, and a session is shown or stopped
//! only while its proxy runs as that owner, so a user can list nothing as
//! someone else's. A stop goes to the proxy's control socket, after checking
//! the socket is held by that proxy.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use ttx_api::proxy::{HANG_UP, HANG_UP_FORCE, HANG_UP_NOW};
use ttx_id::Id;

/// The longest session name, as for a label.
const MAX_NAME: usize = 64;
/// Larger files are not a proxy's.
const MAX_ENTRY: u64 = 4096;

/// A session name: short, plain, and never mistaken for an option or a recording id.
pub(crate) fn name(text: &str) -> Result<String, String> {
    if text.is_empty() || text.len() > MAX_NAME {
        return Err(format!("a name is 1 to {MAX_NAME} characters"));
    }
    if let Some(c) = text
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return Err(format!(
            "{c:?}: a name is letters, digits, '.', '_' and '-'"
        ));
    }
    if text.starts_with('-') {
        return Err("a name does not start with '-'".into());
    }
    // An old id only as ttx wrote it: a lowercase word of that shape is a name.
    if text.parse::<Id>().is_ok() || Id::from_legacy(text).is_some() {
        return Err("that is a recording id, not a name".into());
    }
    Ok(text.to_owned())
}

/// What a proxy says of itself. Nothing in it says whose it is: that is the file's owner.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq)]
pub(crate) struct Entry {
    #[serde(default)]
    pub name: String,
    /// The recording id.
    pub id: String,
    pub proxy_pid: u32,
    /// The proxy's start in clock ticks since boot: which process the pid was.
    pub proxy_start: u64,
    /// The command's pid, the leader of its session; 0 for an agent's terminal.
    #[serde(default)]
    pub shell_pid: u32,
    /// The terminal the proxy runs on, empty without one.
    #[serde(default)]
    pub terminal: String,
    pub started_unix: u64,
    /// A `ttx shell --agent`.
    #[serde(default)]
    pub agent: bool,
    /// A session one attaches to (`ttx attach`) through its socket; then `terminal` is
    /// its writer's, empty while none is attached.
    #[serde(default)]
    pub detachable: bool,
    /// Clients attached that only watch.
    #[serde(default)]
    pub viewers: u32,
    /// The groups it was started in (`ttx shell --group`), as its proxy tells the daemon.
    #[serde(default)]
    pub groups: Vec<String>,
}

/// A running proxy's entry, removed when dropped.
pub(crate) struct Registration {
    path: PathBuf,
    c_path: CString,
    entry: Entry,
    touched: Instant,
}

impl Registration {
    /// Register a proxy before its command starts. A named one is refused
    /// if the name is running already or cannot be checked; an unnamed one
    /// runs unlisted when the registry cannot be written, unless it is
    /// `detachable`: it could not be found again.
    pub(crate) fn claim(
        name: Option<&str>,
        id: Id,
        agent: bool,
        detachable: bool,
    ) -> anyhow::Result<Option<Registration>> {
        match claim_in(&dir(), name, id, agent) {
            Ok(mut r) => {
                if detachable {
                    r.entry.detachable = true;
                    r.entry.terminal.clear();
                    write_entry(&r.path, &r.entry)?;
                }
                Ok(Some(r))
            }
            Err(e) if name.is_some() || detachable => Err(e),
            Err(e) => {
                eprintln!("ttx: not in `ttx shell list`: {e:#}");
                Ok(None)
            }
        }
    }

    /// The command started: its pid.
    pub(crate) fn started(&mut self, shell_pid: u32) {
        self.entry.shell_pid = shell_pid;
        if let Err(e) = write_entry(&self.path, &self.entry) {
            eprintln!("ttx: update {}: {e}", self.path.display());
        }
    }

    /// A detachable session's clients changed: its writer's terminal (empty for none)
    /// and how many watch.
    pub(crate) fn clients(&mut self, writer: String, viewers: u32) {
        self.entry.terminal = writer;
        self.entry.viewers = viewers;
        if let Err(e) = write_entry(&self.path, &self.entry) {
            eprintln!("ttx: update {}: {e}", self.path.display());
        }
    }

    /// The terminal wrote output; noted at most once a second.
    pub(crate) fn output(&mut self) {
        if self.touched.elapsed() >= Duration::from_secs(1) {
            self.touched = Instant::now();
            // SAFETY: a valid path; a null times pointer means now.
            unsafe { libc::utimensat(libc::AT_FDCWD, self.c_path.as_ptr(), std::ptr::null(), 0) };
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// This user's registry: beside the queue sockets.
pub(crate) fn dir() -> PathBuf {
    ttx_proxy::queue::socket_path("x").with_file_name("sessions")
}

fn claim_in(dir: &Path, name: Option<&str>, id: Id, agent: bool) -> anyhow::Result<Registration> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))?;
    // SAFETY: getuid cannot fail.
    let me = unsafe { libc::getuid() };
    // On the /tmp fallback another user could have made either first.
    anyhow::ensure!(
        registry_owner(dir) == Some(me),
        "{} is not a directory of ours",
        dir.display()
    );
    for d in [dir.parent().unwrap_or(dir), dir] {
        fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
    }
    // Held while the name is checked and taken, so two starts cannot both take it.
    let lock = File::open(dir)?;
    // SAFETY: flock on a descriptor we own.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).context("lock the registry");
    }
    if let Some(name) = name
        && scan(dir, true).iter().any(|l| l.entry.name == name)
    {
        anyhow::bail!("a running session is named {name} already: see `ttx shell list`");
    }
    let terminal = fs::read_link("/proc/self/fd/0")
        .ok()
        // SAFETY: isatty only queries the descriptor.
        .filter(|_| unsafe { libc::isatty(0) } == 1)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let entry = Entry {
        name: name.unwrap_or_default().to_owned(),
        id: id.to_string(),
        proxy_pid: std::process::id(),
        proxy_start: crate::shell::own_start_ticks(),
        shell_pid: 0,
        terminal,
        started_unix: unix_now(),
        agent,
        detachable: false,
        viewers: 0,
        groups: ttx_proxy::control::start_groups()
            .split(',')
            .filter(|g| !g.is_empty())
            .map(str::to_owned)
            .collect(),
    };
    let path = dir.join(format!("{}.json", entry.id));
    write_entry(&path, &entry).with_context(|| format!("write {}", path.display()))?;
    Ok(Registration {
        c_path: CString::new(path.as_os_str().as_bytes())?,
        path,
        entry,
        touched: Instant::now(),
    })
}

/// Replace an entry whole, so a reader never sees half of one.
fn write_entry(path: &Path, entry: &Entry) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(&serde_json::to_vec(entry)?)?;
    fs::rename(tmp, path)
}

/// A running session as a reader sees it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Live {
    pub entry: Entry,
    /// The entry file's owner, whom the proxy was checked to run as.
    pub owner: u32,
    pub last_output_unix: u64,
    /// The registry it was found in.
    pub dir: PathBuf,
}

impl Live {
    /// A detachable session's socket, beside its entry.
    pub(crate) fn socket(&self) -> PathBuf {
        let path = self.dir.join(format!("{}.sock", self.entry.id));
        // A proxy started before the UUID ids bound its socket under the old spelling.
        let legacy = self
            .entry
            .id
            .parse::<Id>()
            .map(|id| self.dir.join(format!("{}.sock", id.to_legacy())));
        match legacy {
            Ok(legacy) if !path.exists() && legacy.exists() => legacy,
            _ => path,
        }
    }

    /// Whether a terminal is attached: `fixed` for a proxy that stays with the one it
    /// started on.
    fn attachment(&self) -> &'static str {
        match (self.entry.detachable, self.entry.terminal.is_empty()) {
            (false, _) => "fixed",
            (true, true) => "detached",
            (true, false) => "attached",
        }
    }

    /// [`Self::state`] as one word: `running` (an agent's), `fixed`, `attached` or `detached`.
    fn state_word(&self) -> &'static str {
        match (self.entry.agent, self.entry.detachable) {
            (true, _) => "running",
            (false, false) => "fixed",
            (false, true) => self.attachment(),
        }
    }

    /// The STATE column: a detachable session's attachment, else that it runs.
    fn state(&self) -> &'static str {
        match (self.entry.agent, self.entry.detachable) {
            (true, _) => "running",
            (false, false) => "attached (fixed)",
            (false, true) => self.attachment(),
        }
    }
}

/// Whose registry `dir` is: a real directory (not a link, nor reached
/// through one at its parent) that the same user owns as its parent.
/// Entries of anyone else in it are not read, and only its owner prunes it.
fn registry_owner(dir: &Path) -> Option<u32> {
    let meta = fs::symlink_metadata(dir).ok()?;
    let parent = fs::symlink_metadata(dir.parent()?).ok()?;
    (meta.is_dir() && parent.is_dir() && meta.uid() == parent.uid()).then_some(meta.uid())
}

/// The running sessions in one registry; `prune` removes the entries of
/// proxies that are gone, when the caller owns it.
fn scan(dir: &Path, prune: bool) -> Vec<Live> {
    let Some(owner) = registry_owner(dir) else {
        return Vec::new();
    };
    // SAFETY: geteuid cannot fail.
    let prune = prune && owner == unsafe { libc::geteuid() };
    let Ok(files) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut live = Vec::new();
    for path in files.flatten().map(|f| f.path()) {
        match path.extension().and_then(|e| e.to_str()) {
            Some("json") => {}
            // Left by a proxy killed mid-write; a live one renames it within the minute.
            Some("tmp") if prune => {
                if fs::symlink_metadata(&path)
                    .and_then(|m| m.modified())
                    .is_ok_and(|t| t.elapsed().unwrap_or_default() > Duration::from_secs(60))
                {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            _ => continue,
        }
        match read_entry(&path) {
            Some(l) if l.owner == owner && alive(&l.entry, l.owner) => live.push(l),
            _ if prune => {
                let _ = fs::remove_file(&path);
                // A proxy killed outright leaves its session's socket too.
                let _ = fs::remove_file(path.with_extension("sock"));
            }
            _ => {}
        }
    }
    live.sort_by_key(|l| (l.owner, l.entry.started_unix));
    live
}

/// An entry, read as root would read a file its user controls: no links,
/// no special files, nothing large.
fn read_entry(path: &Path) -> Option<Live> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_ENTRY {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_ENTRY).read_to_end(&mut buf).ok()?;
    let mut entry: Entry = serde_json::from_slice(&buf).ok()?;
    // As a proxy writes it: under its own id, and any name and group a valid one.
    let file_id = path.file_stem()?.to_str()?;
    // A proxy started before the UUID ids files itself under the old spelling: still
    // live, so listed and pruned as any other, and shown by its UUID text.
    let id = Id::parse_canonical(&entry.id).or_else(|| Id::from_legacy(&entry.id));
    if id.is_none()
        || entry.id != file_id
        || !(entry.name.is_empty() || name(&entry.name).is_ok())
        || entry.groups.len() > ttx_api::MAX_GROUPS
        || !entry.groups.iter().all(|g| ttx_api::group_name(g))
    {
        return None;
    }
    entry.id = id?.to_string();
    Some(Live {
        entry,
        owner: meta.uid(),
        last_output_unix: u64::try_from(meta.mtime()).unwrap_or(0),
        dir: path.parent()?.to_path_buf(),
    })
}

/// Whether the entry's proxy still runs, as `owner`.
fn alive(entry: &Entry, owner: u32) -> bool {
    let pid = entry.proxy_pid.to_string();
    crate::shell::start_ticks(&pid) == Some(entry.proxy_start)
        && fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                let uid = s.lines().find_map(|l| l.strip_prefix("Uid:"))?;
                uid.split_whitespace().next()?.parse::<u32>().ok()
            })
            == Some(owner)
}

/// This user's running proxies, as their own registry says, unpruned.
pub(crate) fn own_entries() -> Vec<Entry> {
    // SAFETY: geteuid cannot fail.
    let me = unsafe { libc::geteuid() };
    scan(&dir(), false)
        .into_iter()
        .filter(|l| l.owner == me)
        .map(|l| l.entry)
        .collect()
}

/// Whether the spool directory `dir`, named by an id in the old spelling, belongs to a
/// session of this user still running: a proxy started before the UUID ids, which would
/// recreate the directory under that name if it were renamed now.
/// Looked for in this process's registry and in the `/tmp` one a proxy without
/// `XDG_RUNTIME_DIR` uses.
pub(crate) fn writes_spool(dir: &Path) -> bool {
    // SAFETY: geteuid cannot fail.
    let me = unsafe { libc::geteuid() };
    let Some(name) = dir.file_name() else {
        return false;
    };
    [
        self::dir(),
        PathBuf::from(format!("/tmp/ttx-{me}/sessions")),
    ]
    .iter()
    .filter_map(|registry| read_entry(&registry.join(name).with_extension("json")))
    .any(|l| l.owner == me && alive(&l.entry, l.owner))
}

/// The sessions the caller may see: their own, or everyone's for root.
fn visible() -> Vec<Live> {
    // SAFETY: geteuid cannot fail.
    let me = unsafe { libc::geteuid() };
    let mut live: Vec<Live> = scan(&dir(), true)
        .into_iter()
        .filter(|l| l.owner == me)
        .collect();
    if me == 0 {
        // shortcut: a proxy started with an unusual XDG_RUNTIME_DIR is not
        // found here; ask the daemon for managed proxies if that happens.
        let mut dirs = Vec::new();
        for (parent, prefix, sub) in [
            ("/run/user", "", "ttx/sessions"),
            ("/tmp", "ttx-", "sessions"),
        ] {
            for e in fs::read_dir(parent).into_iter().flatten().flatten() {
                if e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(prefix))
                {
                    dirs.push(e.path().join(sub));
                }
            }
        }
        for d in dirs {
            for l in scan(&d, false) {
                // Root's own registry can be found twice.
                if !live
                    .iter()
                    .any(|k| (k.owner, &k.entry.id) == (l.owner, &l.entry.id))
                {
                    live.push(l);
                }
            }
        }
    }
    live
}

/// `ttx shell list`, with `group` only that group's members.
pub(crate) fn list(json: bool, group: Option<&str>) -> anyhow::Result<()> {
    let live = match group {
        Some(g) => members(visible(), g, &joins()),
        None => visible(),
    };
    // SAFETY: geteuid cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    if json {
        crate::json::print_items("ttx.shell.list/1", json_rows(&live))?;
    } else {
        print!("{}", table(&live, unix_now(), root));
    }
    Ok(())
}

fn json_rows(live: &[Live]) -> Vec<serde_json::Value> {
    let time = |secs: u64| crate::json::time(secs.saturating_mul(1_000_000_000));
    live.iter()
        .map(|l| {
            let e = &l.entry;
            serde_json::json!({
                "id": e.id,
                "name": crate::json::text(&e.name),
                "kind": kind(e),
                "state": l.state_word(),
                "attachment": l.attachment(),
                "detachable": e.detachable,
                "terminal": crate::json::text(&e.terminal),
                // As `ttx list` and `ttx status` name it.
                "tty": e.terminal.strip_prefix("/dev/pts/").map(|n| format!("pts{n}")),
                "pid": (e.shell_pid != 0).then_some(e.shell_pid),
                "proxy_pid": e.proxy_pid,
                "owner_uid": l.owner,
                "started": time(e.started_unix),
                "last_output": time(l.last_output_unix),
                "viewers": e.viewers,
                "groups": e.groups,
            })
        })
        .collect()
}

fn kind(e: &Entry) -> &'static str {
    if e.agent { "agent" } else { "shell" }
}

/// The table, ages counted back from `now`; root's has an OWNER column.
fn table(live: &[Live], now: u64, owners: bool) -> String {
    let shown = |s: &str| {
        if s.is_empty() {
            "-".to_owned()
        } else {
            crate::client::clean(s)
        }
    };
    let width = live
        .iter()
        .map(|l| l.entry.name.chars().count())
        .max()
        .unwrap_or(0)
        .max(4);
    let mut out = format!(
        "{:<width$} {:<36} {:<5} {:<9} {:<7} {:<7} {:<8} {:<16} VIEWERS{}\n",
        "NAME",
        "ID",
        "KIND",
        "TERMINAL",
        "PID",
        "STARTED",
        "LAST OUT",
        "STATE",
        if owners { " OWNER" } else { "" }
    );
    for l in live {
        let e = &l.entry;
        let pid = if e.shell_pid == 0 {
            "-".to_owned()
        } else {
            e.shell_pid.to_string()
        };
        let row = format!(
            "{:<width$} {:<36} {:<5} {:<9} {:<7} {:<7} {:<8} {:<16} {:<7}{}",
            shown(&e.name),
            shown(&e.id),
            kind(e),
            shown(e.terminal.strip_prefix("/dev/").unwrap_or(&e.terminal)),
            pid,
            crate::client::age(now.saturating_sub(e.started_unix)),
            crate::client::age(now.saturating_sub(l.last_output_unix)),
            l.state(),
            if e.detachable {
                e.viewers.to_string()
            } else {
                "-".to_owned()
            },
            if owners {
                format!(" uid{}", l.owner)
            } else {
                String::new()
            }
        );
        out += row.trim_end();
        out += "\n";
    }
    out
}

/// The running session `target` names among those the caller may see, as every command
/// that takes one reads it: its name, its recording id, or the start or end of its id (six
/// hex digits at least, dashes optional) that no other session's shares. A name or a whole
/// id is matched before part of an id, so a session's name never stops working because
/// another's id begins that way. `None` when nothing matches; refused, listing them, when several do
/// (root sees every user's sessions, and a user can copy another's name).
pub(crate) fn resolve(target: &str) -> anyhow::Result<Option<Live>> {
    pick(visible(), target)
}

/// [`resolve`], with nothing matching an error.
pub(crate) fn require(target: &str) -> anyhow::Result<Live> {
    require_in(visible(), target)
}

/// [`require`] over `live`, apart from where the sessions are read.
fn require_in(live: Vec<Live>, target: &str) -> anyhow::Result<Live> {
    if let Some(l) = pick(live, target)? {
        return Ok(l);
    }
    // Only once nothing matched: an old spelling is named with its UUID text.
    if let Err(e @ ttx_id::ParseIdError::Legacy(..)) = target.parse::<Id>() {
        anyhow::bail!("{target}: {e}");
    }
    Err(crate::json::refused(
        "not_found",
        format!("no running session {target}: see `ttx shell list`"),
    ))
}

/// The session id `target` names: a whole id as it is, though no session the caller may see
/// has it (a key's holder of another uid names its owner's sessions so), else [`require`]'s.
pub(crate) fn id_of(target: &str) -> anyhow::Result<Id> {
    if let Ok(id) = target.parse::<Id>() {
        return Ok(id);
    }
    let l = require(target)?;
    l.entry
        .id
        .parse()
        .map_err(|e| anyhow::anyhow!("{}: {e}", l.entry.id))
}

/// The sessions a command that takes several means: `@GROUP`'s members (none is an error,
/// as stopping nothing is not what was asked), else the one [`require`] finds.
pub(crate) fn select(target: &str) -> anyhow::Result<Vec<Live>> {
    let Some(group) = target.strip_prefix('@') else {
        return Ok(vec![require(target)?]);
    };
    anyhow::ensure!(
        ttx_api::group_name(group),
        "@{group}: a group is 1 to 32 of a-z 0-9 . _ -"
    );
    let found = members(visible(), group, &joins());
    anyhow::ensure!(
        !found.is_empty(),
        "no running session is in group {group}: see `ttx shell list --group {group}`"
    );
    Ok(found)
}

/// [`resolve`] over `live`, apart from where the sessions are read.
fn pick(live: Vec<Live>, target: &str) -> anyhow::Result<Option<Live>> {
    let exact =
        |l: &Live| l.entry.id == target || (!l.entry.name.is_empty() && l.entry.name == target);
    let mut found: Vec<Live> = if live.iter().any(exact) {
        live.into_iter().filter(exact).collect()
    } else {
        // Ids are validated in `visible`; part of one is hex in either case.
        live.into_iter()
            .filter(|l| {
                l.entry
                    .id
                    .parse::<Id>()
                    .is_ok_and(|id| id.is_abbreviated_by(target))
            })
            .collect()
    };
    anyhow::ensure!(
        found.len() < 2,
        "{target} names more than one session; give the whole id:\n{}",
        found.iter().map(described).collect::<Vec<_>>().join("\n")
    );
    Ok(found.pop())
}

/// A session for a list of matches: its id, name, and owner.
fn described(l: &Live) -> String {
    format!(
        "  {} {} (uid {})",
        l.entry.id,
        if l.entry.name.is_empty() {
            "-".to_owned()
        } else {
            crate::client::clean(&l.entry.name)
        },
        l.owner
    )
}

/// The sessions of `live` in `group`: started in it, or joined to it by hand (`joined`,
/// by owner and id).
fn members(live: Vec<Live>, group: &str, joined: &[(u32, String, Vec<String>)]) -> Vec<Live> {
    live.into_iter()
        .filter(|l| {
            l.entry.groups.iter().any(|g| g == group)
                || joined.iter().any(|(owner, id, groups)| {
                    (*owner, id) == (l.owner, &l.entry.id) && groups.iter().any(|g| g == group)
                })
        })
        .collect()
}

/// The groups sessions joined by hand (`ttx shell group add`), which only the daemon
/// knows: without it, said once, a session is matched by the groups it started in.
fn joins() -> Vec<(u32, String, Vec<String>)> {
    let asked = crate::client::with_daemon(async |mut c| {
        let r = c
            .list_session_groups(ttx_api::v1::ListSessionGroupsRequest {})
            .await
            .map_err(|s| anyhow::anyhow!("{}", s.message()))?;
        Ok(r.into_inner().sessions)
    });
    match asked {
        Ok(sessions) => sessions
            .into_iter()
            .filter_map(|s| {
                let id = Id::from_bytes(<[u8; 16]>::try_from(s.session.as_slice()).ok()?);
                Some((s.owner_uid, id.to_string(), s.groups))
            })
            .collect(),
        Err(e) => {
            eprintln!(
                "ttx: groups joined by hand are not known ({e:#}): matching the groups sessions \
                 started in"
            );
            Vec::new()
        }
    }
}

/// `ttx shell stop`: hang sessions up from anywhere and say how each ended. A group's
/// members are listed and confirmed first, unless `yes`.
pub(crate) fn stop(target: &str, force: bool, now: bool, yes: bool) -> anyhow::Result<()> {
    let sessions = select(target)?;
    if target.starts_with('@') && !yes {
        let listed: Vec<String> = sessions.iter().map(described).collect();
        // SAFETY: isatty only queries the descriptor.
        anyhow::ensure!(
            unsafe { libc::isatty(0) } == 1,
            "{target} is {} sessions:\n{}\nstopping a group asks first: add --yes",
            sessions.len(),
            listed.join("\n")
        );
        eprint!(
            "ttx: stop these {} sessions?\n{}\n[y/N] ",
            sessions.len(),
            listed.join("\n")
        );
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        anyhow::ensure!(
            matches!(answer.trim(), "y" | "Y" | "yes"),
            "nothing stopped"
        );
    }
    let mut failed = 0;
    for l in &sessions {
        if let Err(e) = stop_one(l, force, now) {
            eprintln!("ttx: {e:#}");
            failed += 1;
        }
    }
    anyhow::ensure!(
        failed == 0,
        "{failed} of {} sessions did not stop",
        sessions.len()
    );
    Ok(())
}

/// Hang one session up and say how it ended.
fn stop_one(l: &Live, force: bool, now: bool) -> anyhow::Result<()> {
    let target = if l.entry.name.is_empty() {
        l.entry.id.clone()
    } else {
        crate::client::clean(&l.entry.name)
    };
    let pid = l.entry.proxy_pid;
    let addr = SocketAddr::from_abstract_name(ttx_api::proxy::name(pid))?;
    let mut s = UnixStream::connect_addr(&addr)
        .with_context(|| format!("reach the proxy of {target} (pid {pid})"))?;
    // Anyone can bind an abstract name: it must be the entry's proxy, run by its owner.
    // Checked again now that it is connected: the pid could have been reused since.
    anyhow::ensure!(
        ttx_proxy::control::peer(&s)
            .is_some_and(|c| u32::try_from(c.pid).ok() == Some(pid) && c.uid == l.owner)
            && crate::shell::start_ticks(&pid.to_string()) == Some(l.entry.proxy_start),
        "the socket of {target}'s proxy is held by another process"
    );
    // The wait, then time to close the recording; the daemon may be slow to take it.
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    let flags = if force { HANG_UP_FORCE } else { 0 } | if now { HANG_UP_NOW } else { 0 };
    let mut request = vec![HANG_UP];
    request.extend_from_slice(&flags.to_le_bytes());
    s.write_all(&request)?;
    let reply = crate::submit::read_reply(&mut s)
        .with_context(|| format!("the proxy of {target} did not answer"))?;
    // The proxy is the target user's: what it says reaches root's terminal only cleaned.
    anyhow::ensure!(
        reply.typed,
        "{target}: {}",
        crate::client::clean(&reply.refused)
    );
    println!("{target}: ended, exit {}", reply.exit_code);
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_short_plain_and_not_an_option_or_an_id() {
        for ok in ["build", "release-night", "a.b_c-1", &"x".repeat(64)] {
            assert_eq!(name(ok).as_deref(), Ok(ok), "{ok}");
        }
        let id = Id::try_now().expect("id").to_string();
        for bad in [
            "",
            &"x".repeat(65),
            "two words",
            "tab\there",
            "slash/y",
            "é",
            "-v",
            "--force",
            &id,
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
        ] {
            assert!(name(bad).is_err(), "{bad:?}");
        }
    }

    fn registry() -> (tempfile::TempDir, PathBuf) {
        let base = tempfile::tempdir().expect("tempdir");
        let base_dir = base.path().join("ttx");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&base_dir)
            .expect("base");
        (base, base_dir.join("sessions"))
    }

    #[test]
    fn an_entry_lasts_as_long_as_its_registration() {
        let (_base, dir) = registry();
        let id = Id::try_now().expect("id");
        let mut r = claim_in(&dir, Some("build"), id, false).expect("claim");
        r.started(4242);
        let live = scan(&dir, true);
        assert_eq!(live.len(), 1);
        let l = &live[0];
        assert_eq!(
            (l.entry.name.as_str(), l.entry.shell_pid, l.entry.proxy_pid),
            ("build", 4242, std::process::id())
        );
        // SAFETY: getuid cannot fail.
        assert_eq!(l.owner, unsafe { libc::getuid() });
        let mode = fs::metadata(dir.join(format!("{id}.json")))
            .expect("entry")
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(r);
        assert!(scan(&dir, true).is_empty());
        assert_eq!(fs::read_dir(&dir).expect("dir").count(), 0);
    }

    #[test]
    fn a_running_name_is_refused_and_a_dead_ones_is_reclaimed() {
        let (_base, dir) = registry();
        let first = claim_in(&dir, Some("build"), Id::try_now().expect("id"), false).expect("one");
        let again = claim_in(&dir, Some("build"), Id::try_now().expect("id"), false);
        assert!(again.is_err(), "a duplicate name");
        let other = claim_in(&dir, Some("other"), Id::try_now().expect("id"), true);
        assert!(other.is_ok());
        // The proxy dies without removing its entry.
        std::mem::forget(first);
        let stale = scan(&dir, false)
            .into_iter()
            .find(|l| l.entry.name == "build")
            .expect("still live: this process runs");
        let mut dead = stale.entry.clone();
        dead.proxy_start += 1;
        write_entry(&dir.join(format!("{}.json", dead.id)), &dead).expect("rewrite");
        assert!(claim_in(&dir, Some("build"), Id::try_now().expect("id"), false).is_ok());
        assert!(
            !dir.join(format!("{}.json", dead.id)).exists(),
            "the stale entry was removed"
        );
    }

    #[test]
    fn an_entry_is_live_only_for_its_running_proxy_and_owner() {
        let me = Entry {
            proxy_pid: std::process::id(),
            proxy_start: crate::shell::own_start_ticks(),
            ..Entry::default()
        };
        // SAFETY: getuid cannot fail.
        let uid = unsafe { libc::getuid() };
        assert!(alive(&me, uid));
        assert!(!alive(&me, uid + 1), "another owner");
        assert!(
            !alive(
                &Entry {
                    proxy_start: me.proxy_start + 1,
                    ..me.clone()
                },
                uid
            ),
            "a reused pid"
        );
        assert!(
            !alive(
                &Entry {
                    proxy_pid: u32::MAX,
                    ..me.clone()
                },
                uid
            ),
            "no such process"
        );
    }

    #[test]
    fn a_link_or_an_oversized_file_is_not_an_entry() {
        let (_base, dir) = registry();
        let r = claim_in(&dir, None, Id::try_now().expect("id"), false).expect("claim");
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&r.path, &link).expect("symlink");
        assert!(read_entry(&link).is_none());
        let big = dir.join("big.json");
        fs::write(&big, vec![b' '; 5000]).expect("big");
        assert!(read_entry(&big).is_none());
        assert_eq!(scan(&dir, false).len(), 1);
    }

    /// An entry for this very process, so it reads as live.
    fn this_process(id: &str, name: &str) -> Entry {
        Entry {
            name: name.into(),
            id: id.into(),
            proxy_pid: std::process::id(),
            proxy_start: crate::shell::own_start_ticks(),
            ..Entry::default()
        }
    }

    #[test]
    fn a_registry_reached_through_a_link_is_neither_read_nor_pruned() {
        let (_base, dir) = registry();
        let _r = claim_in(&dir, None, Id::try_now().expect("id"), false).expect("claim");
        let dead = Entry {
            proxy_pid: u32::MAX,
            ..this_process(&Id::try_now().expect("id").to_string(), "")
        };
        let dead_path = dir.join(format!("{}.json", dead.id));
        write_entry(&dead_path, &dead).expect("stale entry");
        let link = dir.with_file_name("linked");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        assert!(scan(&link, true).is_empty());
        assert!(dead_path.exists(), "nothing pruned through the link");
        assert!(claim_in(&link, None, Id::try_now().expect("id"), false).is_err());
        assert_eq!(scan(&dir, true).len(), 1);
        assert!(!dead_path.exists(), "pruned by its owner's look");
    }

    #[test]
    fn an_entry_not_filed_under_its_own_id_or_with_a_bad_name_is_ignored() {
        let (_base, dir) = registry();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("registry");
        let (a, b) = (Id::try_now().expect("id"), Id::try_now().expect("id"));
        let copied = this_process(&a.to_string(), "build");
        write_entry(&dir.join(format!("{b}.json")), &copied).expect("misfiled");
        assert!(scan(&dir, false).is_empty());
        write_entry(
            &dir.join(format!("{a}.json")),
            &this_process(&a.to_string(), "two words"),
        )
        .expect("bad name");
        assert!(scan(&dir, false).is_empty());
        write_entry(&dir.join(format!("{a}.json")), &copied).expect("good");
        assert_eq!(scan(&dir, false).len(), 1);
    }

    #[test]
    fn a_proxy_filed_under_the_old_spelling_is_live_and_shown_as_a_uuid() {
        let (_base, dir) = registry();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("registry");
        let id = Id::try_now().expect("id");
        let old = id.to_legacy();
        write_entry(
            &dir.join(format!("{old}.json")),
            &this_process(&old, "build"),
        )
        .expect("old");
        let live = scan(&dir, true);
        assert_eq!(live.len(), 1, "not pruned");
        assert_eq!(live[0].entry.id, id.to_string());
        assert_eq!(live[0].socket(), dir.join(format!("{id}.sock")));
        fs::write(dir.join(format!("{old}.sock")), b"").expect("its socket");
        assert_eq!(live[0].socket(), dir.join(format!("{old}.sock")));
    }

    fn sample() -> Vec<Live> {
        vec![
            Live {
                entry: Entry {
                    name: "release-night".into(),
                    id: "019ab3c4-d5e6-7a00-8000-00000000aa01".into(),
                    proxy_pid: 900,
                    proxy_start: 1,
                    shell_pid: 901,
                    terminal: "/dev/pts/3".into(),
                    started_unix: 10_000 - 7200,
                    agent: false,
                    detachable: true,
                    viewers: 1,
                    groups: vec!["ci".into()],
                },
                owner: 1000,
                last_output_unix: 10_000 - 5,
                dir: PathBuf::new(),
            },
            Live {
                entry: Entry {
                    name: "build".into(),
                    id: "019ab3c4-d5e6-7a00-8000-00000000bb02".into(),
                    proxy_pid: 920,
                    proxy_start: 1,
                    shell_pid: 921,
                    terminal: String::new(),
                    started_unix: 10_000 - 600,
                    agent: false,
                    detachable: true,
                    viewers: 0,
                    groups: Vec::new(),
                },
                owner: 1000,
                last_output_unix: 10_000 - 60,
                dir: PathBuf::new(),
            },
            Live {
                entry: Entry {
                    name: String::new(),
                    id: "019ab3c7-1111-7000-8000-0000000cc003".into(),
                    proxy_pid: 950,
                    proxy_start: 1,
                    shell_pid: 0,
                    terminal: String::new(),
                    started_unix: 10_000 - 90,
                    agent: true,
                    detachable: false,
                    viewers: 0,
                    groups: vec!["ci".into()],
                },
                owner: 1001,
                last_output_unix: 10_000 - 90,
                dir: PathBuf::new(),
            },
            Live {
                entry: Entry {
                    name: "fixed".into(),
                    id: "019ab3c7-1111-7000-8000-0000000dd004".into(),
                    proxy_pid: 960,
                    proxy_start: 1,
                    shell_pid: 961,
                    terminal: "/dev/pts/7".into(),
                    started_unix: 10_000 - 30,
                    agent: false,
                    detachable: false,
                    viewers: 0,
                    groups: Vec::new(),
                },
                owner: 1000,
                last_output_unix: 10_000 - 30,
                dir: PathBuf::new(),
            },
        ]
    }

    #[test]
    fn the_list_is_one_aligned_row_a_session() {
        assert_eq!(
            table(&sample(), 10_000, false),
            "\
NAME          ID                                   KIND  TERMINAL  PID     STARTED LAST OUT STATE            VIEWERS
release-night 019ab3c4-d5e6-7a00-8000-00000000aa01 shell pts/3     901     2h      5s       attached         1
build         019ab3c4-d5e6-7a00-8000-00000000bb02 shell -         921     10m     1m       detached         0
-             019ab3c7-1111-7000-8000-0000000cc003 agent -         -       1m      1m       running          -
fixed         019ab3c7-1111-7000-8000-0000000dd004 shell pts/7     961     30s     30s      attached (fixed) -
"
        );
        let root = table(&sample(), 10_000, true);
        assert!(
            root.lines()
                .next()
                .expect("header")
                .ends_with("VIEWERS OWNER")
        );
        assert!(
            root.lines()
                .nth(3)
                .expect("row")
                .ends_with("-       uid1001")
        );
    }

    #[test]
    fn a_session_is_named_by_its_name_its_id_or_a_start_or_end_of_its_id_no_other_shares() {
        fn pid(live: &[Live], target: &str) -> anyhow::Result<Option<u32>> {
            pick(live.to_vec(), target).map(|l| l.map(|l| l.entry.proxy_pid))
        }
        let live = sample();
        assert_eq!(pid(&live, "build").ok(), Some(Some(920)));
        assert_eq!(
            pid(&live, "019ab3c4-d5e6-7a00-8000-00000000aa01").ok(),
            Some(Some(900))
        );
        assert_eq!(
            pid(&live, "019AB3C7-1111-7000-8000-0000000CC003").ok(),
            Some(Some(950)),
            "typed in upper case"
        );
        assert_eq!(
            pid(&live, "019ab3c4d5e67a00800000000000aa").ok(),
            Some(Some(900)),
            "a start, without dashes"
        );
        assert_eq!(pid(&live, "00aa01").ok(), Some(Some(900)), "an end");
        // 26 hex digits also spell an old id: a start of one all the same (the samples
        // share 26, so one alone).
        let start = "019ab3c4d5e67a008000000000";
        assert!(matches!(
            start.parse::<Id>(),
            Err(ttx_id::ParseIdError::TooShort(26))
        ));
        assert_eq!(
            require_in(live[..1].to_vec(), start)
                .map(|l| l.entry.proxy_pid)
                .ok(),
            Some(900)
        );
        let old = require_in(live.clone(), "01ARZ3NDEKTSV4RRFFQ69G5FAV")
            .expect_err("an old id no session has")
            .to_string();
        assert!(
            old.contains("01563e3a-b5d3-d676-4c61-efb99302bd5b"),
            "{old}"
        );
        let two = pid(&live, "019ab3c7-1111")
            .expect_err("a start two share")
            .to_string();
        assert!(
            two.contains("019ab3c7-1111-7000-8000-0000000cc003 - (uid 1001)")
                && two.contains("019ab3c7-1111-7000-8000-0000000dd004 fixed (uid 1000)")
                && two.contains("give the whole id"),
            "{two}"
        );
        assert!(pid(&live, "019ab3").is_err(), "six characters all share");
        assert_eq!(pid(&live, "019ab").ok(), Some(None), "five are no start");
        assert_eq!(pid(&live, "nothing").ok(), Some(None));
        let mut live = live;
        // A name is matched before a start of an id that spells it.
        live[1].entry.name = "019ab3".into();
        assert_eq!(pid(&live, "019ab3").ok(), Some(Some(920)));
        // Two users' sessions of one name, as root sees them: listed with their owners.
        live[1].entry.name = "build".into();
        live[3].entry.name = "build".into();
        live[3].owner = 1002;
        let said = pid(&live, "build")
            .expect_err("two named build")
            .to_string();
        assert!(
            said.contains("(uid 1000)") && said.contains("(uid 1002)"),
            "{said}"
        );
    }

    #[test]
    fn a_groups_members_are_those_started_in_it_and_those_joined_to_it_by_hand() {
        let ids = |live: Vec<Live>| {
            live.into_iter()
                .map(|l| l.entry.proxy_pid)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(members(sample(), "ci", &[])), [900, 950]);
        assert!(members(sample(), "cd", &[]).is_empty());
        let joined = vec![
            (
                1000,
                "019ab3c4-d5e6-7a00-8000-00000000bb02".to_owned(),
                vec!["cd".to_owned()],
            ),
            // Another owner's join of a copied id joins nothing of this one's.
            (
                1001,
                "019ab3c7-1111-7000-8000-0000000dd004".to_owned(),
                vec!["cd".to_owned()],
            ),
        ];
        assert_eq!(ids(members(sample(), "cd", &joined)), [920]);
    }

    #[test]
    fn an_entry_with_a_bad_group_is_ignored() {
        let (_base, dir) = registry();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("registry");
        let id = Id::try_now().expect("id").to_string();
        let path = dir.join(format!("{id}.json"));
        for (groups, kept) in [
            (vec!["ci"], true),
            (vec!["Bad"], false),
            (vec!["a,b"], false),
        ] {
            let entry = Entry {
                groups: groups.into_iter().map(str::to_owned).collect(),
                ..this_process(&id, "")
            };
            write_entry(&path, &entry).expect("entry");
            assert_eq!(
                scan(&dir, false).len(),
                usize::from(kept),
                "{:?}",
                entry.groups
            );
        }
    }

    #[test]
    fn the_json_list_leaves_unknowns_null() {
        let rows = json_rows(&sample());
        crate::contract::assert_documented(&crate::json::object(
            "ttx.shell.list/1",
            serde_json::json!({ "items": rows }),
        ));
        assert_eq!(rows[0]["name"], "release-night");
        assert_eq!(rows[0]["terminal"], "/dev/pts/3");
        assert_eq!(rows[0]["pid"], 901);
        assert_eq!(rows[0]["kind"], "shell");
        assert_eq!(rows[0]["state"], "attached");
        assert_eq!(rows[0]["attachment"], "attached");
        assert_eq!(rows[0]["viewers"], 1);
        assert_eq!(rows[0]["started"], "1970-01-01T00:46:40.000000000Z");
        assert_eq!(rows[0]["last_output"], "1970-01-01T02:46:35.000000000Z");
        assert_eq!(rows[1]["attachment"], "detached");
        assert_eq!(rows[1]["state"], "detached");
        assert_eq!(rows[1]["terminal"], serde_json::Value::Null);
        assert_eq!(rows[2]["name"], serde_json::Value::Null);
        assert_eq!(rows[2]["pid"], serde_json::Value::Null);
        assert_eq!(rows[2]["kind"], "agent");
        assert_eq!(rows[2]["owner_uid"], 1001);
        assert_eq!(rows[2]["state"], "running");
        assert_eq!(rows[2]["detachable"], false);
        assert_eq!(rows[3]["state"], "fixed");
        assert_eq!(rows[3]["attachment"], "fixed");
        assert_eq!(rows[3]["detachable"], false);
    }
}
