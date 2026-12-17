//! Display-only attribution of an already visible process. A runtime's
//! cgroup name never authorizes access or changes what we capture.
use rustix::fs::{Mode, OFlags, openat};
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs::File;
use std::io::Read;
use std::time::{Duration, Instant};

use ttx_api::v1::Process;
use ttx_bpf_event::ArgsHeader;

use crate::live::{self, Image, Live};

const MAX_RECORD: u64 = 8192;

fn proc_file(dir: &File, name: &CStr) -> Option<File> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    Some(File::from(openat(dir, name, flags, Mode::empty()).ok()?))
}

/// Reuse one bounded buffer for a listing. Resolve each leaf relative to
/// the same open process directory even if the numeric PID has been reused.
fn record<'a>(dir: &File, name: &CStr, buf: &'a mut Vec<u8>) -> Option<&'a [u8]> {
    buf.clear();
    proc_file(dir, name)?
        .take(MAX_RECORD + 1)
        .read_to_end(buf)
        .ok()?;
    (buf.len() as u64 <= MAX_RECORD).then_some(buf)
}

fn real_uid(dir: &File) -> Option<u32> {
    // Uid precedes the unbounded supplementary group list. Only consider
    // complete lines so a shortened read cannot turn 1001 into 100.
    let mut prefix = [0u8; 512];
    let n = proc_file(dir, c"status")?.read(&mut prefix).ok()?;
    let end = prefix[..n].iter().rposition(|&b| b == b'\n')?;
    ttx_api::procfs::real_uid(&prefix[..end])
}

/// The unified hierarchy names a scope or a runtime directory and ID.
/// Bare hex names, monitor processes and conflicting nested scopes are ambiguous.
fn membership(data: &[u8]) -> Option<String> {
    let mut lines = data.split(|&b| b == b'\n').filter(|line| !line.is_empty());
    let line = lines.next()?.strip_prefix(b"0::/")?;
    if lines.next().is_some() || !data.ends_with(b"\n") || line.ends_with(b" (deleted)") {
        return None;
    }
    let mut found = None;
    let mut parent = "";
    for entry in std::str::from_utf8(line).ok()?.split('/') {
        let candidate = if let Some(scope) = entry.strip_suffix(".scope") {
            [
                ("libpod-", "podman"),
                ("docker-", "docker"),
                ("cri-containerd-", "containerd"),
                ("crio-", "cri-o"),
            ]
            .into_iter()
            .find_map(|(prefix, runtime)| scope.strip_prefix(prefix).map(|id| (runtime, id)))
        } else {
            match parent {
                "docker" => Some(("docker", entry)),
                "libpod" => Some(("podman", entry)),
                _ => None,
            }
        };
        parent = entry;
        if let Some((runtime, id)) = candidate {
            let label = format!("{runtime}:{id}");
            if !ttx_frame::valid_container(&label) || found.as_ref().is_some_and(|v| *v != label) {
                return None;
            }
            found = Some(label);
        }
    }
    found
}

/// The caller has already selected a specific open process directory.
/// Read at most one membership file, even for a deeply nested hierarchy.
pub(super) fn from_directory(dir: &File) -> Option<String> {
    membership(record(dir, c"cgroup", &mut Vec::with_capacity(256))?)
}

/// A census reports the exact start tick. Exec stamps are monotonic, so
/// remove elapsed time from the boot clock before comparing start ticks.
pub(super) fn same_lifetime(image: Image, ticks: u64) -> bool {
    match image {
        Image::Census(start) => ticks == start,
        Image::Exec(at) => {
            let boot = live::clock_ns(libc::CLOCK_BOOTTIME);
            let Some(age) = live::clock_ns(libc::CLOCK_MONOTONIC).checked_sub(at) else {
                return false;
            };
            ticks <= crate::mute::ticks(boot.saturating_sub(age))
        }
        Image::Unknown => false,
    }
}

fn identify(
    dir: &File,
    pid: u32,
    image: Image,
    uid: u32,
    buf: &mut Vec<u8>,
    matches: impl FnOnce(&live::Process) -> bool,
) -> Option<String> {
    // Most tasks have no label. Only a candidate needs further procfs reads.
    let container = membership(record(dir, c"cgroup", buf)?)?;
    let current = live::parse_stat(pid, record(dir, c"stat", buf)?)?;
    if !same_lifetime(image, current.census_ticks()?)
        || !matches(&current)
        || real_uid(dir) != Some(uid)
    {
        return None;
    }
    Some(container)
}

pub(super) fn command(h: &ArgsHeader) -> Option<String> {
    let dir = File::open(format!("/proc/{}", h.tgid)).ok()?;
    identify(
        &dir,
        h.tgid,
        Image::Exec(h.ts_ns),
        h.uid,
        &mut Vec::with_capacity(256),
        |p| p.ppid == h.ppid && p.pgid == h.pgid && p.sid == h.sid && p.tty_index < 0,
    )
}

#[derive(Clone, Copy)]
pub(super) enum Scope {
    Run,
    Terminal,
}

/// Snapshot only the visible processes we will return. Do not read procfs
/// while holding either the live model or run activity lock.
pub(super) struct Lookup(HashMap<u32, (Image, u32, i32)>);

impl Lookup {
    pub fn snapshot<'a>(
        live: &Live,
        scope: Scope,
        processes: impl Iterator<Item = &'a Process>,
    ) -> Self {
        Self(
            processes
                .filter_map(|p| Some((p.pid, live.container_identity(p.pid, scope)?)))
                .collect(),
        )
    }

    pub fn label<'a>(self, processes: impl Iterator<Item = &'a mut Process>) {
        // A large process tree must not turn a list request into an
        // unbounded scan. Missing evidence is always an unlabeled row.
        let deadline = Instant::now() + Duration::from_millis(10);
        let mut buf = Vec::with_capacity(512);
        for p in processes {
            if Instant::now() >= deadline {
                break;
            }
            let Some(&(image, uid, tty_index)) = self.0.get(&p.pid) else {
                continue;
            };
            let Ok(dir) = File::open(format!("/proc/{}", p.pid)) else {
                continue;
            };
            p.container = identify(&dir, p.pid, image, uid, &mut buf, |current| {
                current.tty_index == tty_index
                    && p.pgid == current.pgid
                    && p.sid == current.sid
                    && p.ppid == current.ppid
                    && !p.comm.contains(char::REPLACEMENT_CHARACTER)
                    && p.comm == current.comm
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn cgroup_scopes_and_directories_have_one_canonical_container() {
        let id = "0123456789abcdef".repeat(4);
        for (runtime, path) in [
            (
                "podman",
                format!("user.slice/user-1000.slice/libpod-{id}.scope/container"),
            ),
            ("podman", format!("libpod/{id}")),
            ("docker", format!("system.slice/docker-{id}.scope")),
            ("docker", format!("docker/{id}/nested.service")),
            (
                "containerd",
                format!("kubepods.slice/cri-containerd-{id}.scope"),
            ),
            ("cri-o", format!("kubepods.slice/crio-{id}.scope")),
        ] {
            let raw = format!("0::/{path}\n");
            assert_eq!(membership(raw.as_bytes()), Some(format!("{runtime}:{id}")));
        }
    }

    #[test]
    fn never_guess_from_an_ambiguous_or_partial_container_name() {
        let id = "a".repeat(64);
        for line in [
            format!("0::/user.slice/{id}\n"),
            format!("0::/docker-{id}.scope/libpod-{id}.scope\n"),
            format!("0::/libpod-conmon-{id}.scope\n"),
            format!("0::/docker-{id}.scope (deleted)\n"),
            format!("0::/docker-{id}.scope/container (deleted)\n"),
            format!("0::/libpod/{id}/child (deleted)\n"),
            format!("1:name=systemd:/docker/{id}\n"),
            format!("0::/foo\n0::/docker/{id}\n"),
            format!("0::/docker/{id}"),
            "0::/docker/123456abcdef\n".to_owned(),
        ] {
            assert!(membership(line.as_bytes()).is_none(), "{line}");
        }
    }

    #[test]
    fn container_identity_needs_the_same_process_lifetime_and_credentials() {
        let proc = tempfile::tempdir().unwrap();
        let root = proc.path();
        let id = "d".repeat(64);
        fs::write(root.join("cgroup"), format!("0::/docker/{id}\n")).unwrap();
        fs::write(root.join("status"), b"Uid:\t1000 1000 1000 1000\n").unwrap();
        fs::write(
            root.join("stat"),
            b"57 (sh) S 12 57 57 0 -1 0 0 0 0 0 0 0 0 0 0 0 0 0 770\n",
        )
        .unwrap();
        let dir = File::open(root).unwrap();
        let lookup = |image, uid| identify(&dir, 57, image, uid, &mut Vec::new(), |p| p.sid == 57);
        assert_eq!(
            lookup(Image::Census(770), 1000),
            Some(format!("docker:{id}"))
        );
        assert_eq!(lookup(Image::Census(771), 1000), None);
        assert_eq!(lookup(Image::Census(770), 1001), None);
        assert_eq!(lookup(Image::Unknown, 1000), None);
        fs::write(root.join("status"), b"Name:\ttest\nUid:\t1000").unwrap();
        assert_eq!(lookup(Image::Census(770), 1000), None);
        fs::write(
            root.join("status"),
            format!(
                "Uid:\t1000 1000 1000 1000\nGroups:\t{}\n",
                "42 ".repeat(4096)
            ),
        )
        .unwrap();
        assert_eq!(
            lookup(Image::Census(770), 1000),
            Some(format!("docker:{id}"))
        );
        assert!(!same_lifetime(Image::Exec(1), u64::MAX));
        assert!(!same_lifetime(Image::Exec(u64::MAX), 770));
        fs::write(
            root.join("cgroup"),
            format!("0::/docker/{id}/{}\n", "x".repeat(8192)),
        )
        .unwrap();
        assert_eq!(from_directory(&dir), None);
    }
}
