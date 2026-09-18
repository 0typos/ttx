//! The live picture: which terminals exist right now, which processes sit
//! on them, who is in the foreground, and who relays whom. Fed by the same
//! kernel events the store records, seeded from /proc at start for the
//! processes that predate the daemon.
//!
//! Terminals are keyed by kernel tty object; processes by pid. A process
//! learned from /proc knows its terminal only by pts index (the object
//! address is not visible there), so it is matched to a terminal by index
//! until an event names the object. Relay rule 1 (DISCOVERY, Relay): a
//! terminal is relayed by the terminal of the process writing its master.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use ttx_api::v1 as api;
use ttx_bpf_event::{ByteHeader, MetaEvent, PTY_TYPE_MASTER, PTY_TYPE_SLAVE};
use ttx_id::Id;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub comm: String,
    /// Controlling tty as a kernel object when an event told us, else 0.
    pub tty_ptr: u64,
    /// Controlling pts index, or -1.
    pub tty_index: i32,
}

#[derive(Debug, Default, Clone)]
pub struct Terminal {
    pub id: Option<Id>,
    pub index: i32,
    pub foreground_pgrp: u32,
    pub last_output_unix_ns: u64,
    /// Pids seen writing the master side.
    pub master_writers: Vec<u32>,
}

#[derive(Debug, Default)]
pub struct Live {
    processes: HashMap<u32, Process>,
    terminals: HashMap<u64, Terminal>,
}

impl Live {
    /// Seed from `/proc` (or a directory shaped like it): every process's
    /// parent, group, session, comm, and controlling pts index.
    pub fn census(&mut self, proc_dir: &Path) {
        let Ok(entries) = fs::read_dir(proc_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            if let Some(p) = parse_stat(pid, &stat) {
                self.processes.insert(pid, p);
            }
        }
    }

    pub fn meta(&mut self, ev: &MetaEvent) {
        match ev.kind {
            // A ctty event describes its caller the way an exec does, with
            // the tty it has just taken.
            ttx_bpf_event::KIND_EXEC | ttx_bpf_event::KIND_CTTY => {
                // Exec leaves the leader as the only thread; a ctty ioctl
                // can come from any, and only leaders report an exit.
                let pid = if ev.kind == ttx_bpf_event::KIND_CTTY {
                    ev.tgid
                } else {
                    ev.pid
                };
                self.processes.insert(
                    pid,
                    Process {
                        pid,
                        ppid: ev.ppid,
                        pgid: ev.pgid,
                        sid: ev.sid,
                        comm: comm(&ev.comm),
                        tty_ptr: ev.tty_ptr,
                        tty_index: ev.tty_index,
                    },
                );
                if ev.tty_ptr != 0 {
                    self.terminal(ev.tty_ptr, ev.tty_index);
                }
            }
            ttx_bpf_event::KIND_EXIT => {
                self.processes.remove(&ev.pid);
            }
            ttx_bpf_event::KIND_HANDOFF => {
                if ev.tty_ptr != 0 && ev.ret == 0 {
                    let t = self.terminal(ev.tty_ptr, ev.tty_index);
                    t.foreground_pgrp = u32::try_from(ev.target_pgrp).unwrap_or(0);
                }
            }
            ttx_bpf_event::KIND_RELEASE => {
                self.terminals.remove(&ev.tty_ptr);
            }
            _ => {}
        }
    }

    pub fn bytes(&mut self, h: &ByteHeader, unix_ns: u64, id: Option<Id>) {
        let t = self.terminal(h.tty_ptr, h.tty_index);
        if t.id.is_none() {
            t.id = id;
        }
        match h.subtype {
            PTY_TYPE_SLAVE => t.last_output_unix_ns = t.last_output_unix_ns.max(unix_ns),
            PTY_TYPE_MASTER if !t.master_writers.contains(&h.tgid) => {
                t.master_writers.push(h.tgid);
            }
            _ => {}
        }
    }

    fn terminal(&mut self, tty_ptr: u64, index: i32) -> &mut Terminal {
        let t = self.terminals.entry(tty_ptr).or_default();
        t.index = index;
        t
    }

    /// The listing, one entry per terminal, sorted by pts index.
    pub fn list(&self) -> Vec<api::Terminal> {
        let mut out: BTreeMap<(i32, u64), api::Terminal> = BTreeMap::new();
        for (&ptr, t) in &self.terminals {
            let procs: Vec<&Process> = self
                .processes
                .values()
                .filter(|p| {
                    if p.tty_ptr != 0 {
                        p.tty_ptr == ptr
                    } else {
                        p.tty_index == t.index && !self.index_is_ambiguous(t.index)
                    }
                })
                .collect();
            let leader = procs.iter().find(|p| p.pid == p.sid).copied();
            let (relayed_by_index, relay_rule) = self.relay(t);
            let mut processes: Vec<api::Process> = procs.iter().map(|p| to_api(p)).collect();
            processes.sort_by_key(|p| p.pid);
            out.insert(
                (t.index, ptr),
                api::Terminal {
                    id: t.id.map(|i| i.to_bytes().to_vec()).unwrap_or_default(),
                    index: t.index,
                    tty_ptr: ptr,
                    session_leader: leader.map(to_api),
                    foreground_pgrp: t.foreground_pgrp,
                    last_output_unix_ns: t.last_output_unix_ns,
                    processes,
                    relayed_by_index,
                    relay_rule,
                    master_writers: t.master_writers.clone(),
                },
            );
        }
        out.into_values().collect()
    }

    /// Rule 1: the terminal of a process writing this terminal's master.
    fn relay(&self, t: &Terminal) -> (i32, String) {
        for pid in &t.master_writers {
            if let Some(p) = self.processes.get(pid)
                && p.tty_index >= 0
                && p.tty_index != t.index
            {
                return (p.tty_index, "ctty".into());
            }
        }
        (-1, String::new())
    }

    fn index_is_ambiguous(&self, index: i32) -> bool {
        self.terminals.values().filter(|t| t.index == index).count() > 1
    }
}

fn to_api(p: &Process) -> api::Process {
    api::Process {
        pid: p.pid,
        ppid: p.ppid,
        pgid: p.pgid,
        sid: p.sid,
        comm: p.comm.clone(),
    }
}

/// `/proc/<pid>/stat`: `pid (comm) state ppid pgrp session tty_nr ...`.
/// The comm may contain spaces and parentheses, so split after the last
/// `)`. `tty_nr` encodes major and minor; devpts is major 136..143 and the
/// index is the minor spread across those majors.
fn parse_stat(pid: u32, stat: &str) -> Option<Process> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_owned();
    let rest: Vec<&str> = stat.get(close + 2..)?.split_whitespace().collect();
    // rest[0] = state, [1] = ppid, [2] = pgrp, [3] = session, [4] = tty_nr
    let ppid = rest.get(1)?.parse().ok()?;
    let pgid = rest.get(2)?.parse().ok()?;
    let sid = rest.get(3)?.parse().ok()?;
    let tty_nr: u32 = rest.get(4)?.parse().ok()?;
    let major = (tty_nr >> 8) & 0xfff;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    let tty_index = if (136..=143).contains(&major) {
        i32::try_from((major - 136) * 256 + minor).unwrap_or(-1)
    } else {
        -1
    };
    Some(Process {
        pid,
        ppid,
        pgid,
        sid,
        comm,
        tty_ptr: 0,
        tty_index,
    })
}

fn comm(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_bpf_event::{EVENT_VERSION, KIND_EXEC, KIND_EXIT, KIND_HANDOFF, KIND_RELEASE};

    fn meta(kind: u32, pid: u32, ppid: u32, pgid: u32, sid: u32, tty: u64, idx: i32) -> MetaEvent {
        MetaEvent {
            version: EVENT_VERSION,
            kind,
            ts_ns: 1,
            pid,
            tgid: pid,
            ppid,
            pgid,
            sid,
            tty_index: idx,
            target_pgrp: -1,
            exit_code: 0,
            ret: 0,
            tty_ptr: tty,
            comm: *b"proc\0\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    fn bytes(tty: u64, idx: i32, subtype: u16, tgid: u32) -> ByteHeader {
        ByteHeader {
            version: EVENT_VERSION,
            pid: tgid,
            tgid,
            fd: 1,
            ts_ns: 1,
            tty_ptr: tty,
            tty_index: idx,
            subtype,
            seq: 0,
            len: 1,
            total: 1,
            lflag: 0,
            rows: 0,
            cols: 0,
            comm: *b"w\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
        }
    }

    #[test]
    fn stat_line_parses_a_comm_with_spaces_and_a_pts() {
        // tty_nr 34817 = major 136, minor 1 -> pts1
        let p = parse_stat(7, "7 (my prog (x)) S 1 7 7 34817 0 0").expect("parse");
        assert_eq!(p.comm, "my prog (x)");
        assert_eq!((p.ppid, p.pgid, p.sid, p.tty_index), (1, 7, 7, 1));
        // tty_nr 0: no controlling terminal
        let q = parse_stat(8, "8 (d) S 1 8 8 0 0").expect("parse");
        assert_eq!(q.tty_index, -1);
    }

    #[test]
    fn census_reads_a_proc_shaped_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir(dir.path().join("42")).expect("mkdir");
        fs::write(dir.path().join("42/stat"), "42 (fish) S 1 42 42 34827 0").expect("write");
        fs::create_dir(dir.path().join("self")).expect("mkdir");
        let mut live = Live::default();
        live.census(dir.path());
        assert_eq!(live.processes.len(), 1);
        assert_eq!(live.processes[&42].tty_index, 11);
    }

    #[test]
    fn exec_exit_handoff_and_release_shape_the_listing() {
        let mut live = Live::default();
        live.meta(&meta(KIND_EXEC, 100, 1, 100, 100, 0xa, 3));
        live.meta(&meta(KIND_EXEC, 101, 100, 101, 100, 0xa, 3));
        let mut h = meta(KIND_HANDOFF, 100, 1, 100, 100, 0xa, 3);
        h.target_pgrp = 101;
        live.meta(&h);
        live.bytes(
            &bytes(0xa, 3, PTY_TYPE_SLAVE, 101),
            500,
            Some(Id::from_u128(9)),
        );

        let list = live.list();
        assert_eq!(list.len(), 1);
        let t = &list[0];
        assert_eq!(t.index, 3);
        assert_eq!(t.session_leader.as_ref().map(|p| p.pid), Some(100));
        assert_eq!(t.foreground_pgrp, 101);
        assert_eq!(t.last_output_unix_ns, 500);
        assert_eq!(t.processes.len(), 2);
        assert_eq!(t.id, Id::from_u128(9).to_bytes().to_vec());

        live.meta(&meta(KIND_EXIT, 101, 100, 101, 100, 0xa, 3));
        assert_eq!(live.list()[0].processes.len(), 1);
        live.meta(&meta(KIND_RELEASE, 100, 1, 100, 100, 0xa, 3));
        assert!(live.list().is_empty());
    }

    #[test]
    fn a_census_process_matches_its_terminal_by_index_unless_ambiguous() {
        let mut live = Live::default();
        live.processes.insert(
            5,
            Process {
                pid: 5,
                ppid: 1,
                pgid: 5,
                sid: 5,
                comm: "fish".into(),
                tty_ptr: 0,
                tty_index: 3,
            },
        );
        live.bytes(&bytes(0xa, 3, PTY_TYPE_SLAVE, 5), 1, None);
        assert_eq!(live.list()[0].processes.len(), 1);
        // A second terminal with the same index (another devpts) makes the
        // index ambiguous, so the /proc process is attributed to neither.
        live.bytes(&bytes(0xb, 3, PTY_TYPE_SLAVE, 6), 1, None);
        assert!(live.list().iter().all(|t| t.processes.is_empty()));
    }

    #[test]
    fn the_master_writers_terminal_relays_this_one() {
        let mut live = Live::default();
        // kitty on no tty writes the master of pts11; script on pts11 writes
        // the master of pts16.
        live.meta(&meta(KIND_EXEC, 200, 1, 200, 200, 0, -1));
        live.meta(&meta(KIND_EXEC, 300, 100, 300, 100, 0xa, 11));
        live.bytes(&bytes(0xa, 11, PTY_TYPE_MASTER, 200), 1, None);
        live.bytes(&bytes(0xb, 16, PTY_TYPE_MASTER, 300), 1, None);
        let list = live.list();
        let outer = list.iter().find(|t| t.index == 11).expect("pts11");
        let inner = list.iter().find(|t| t.index == 16).expect("pts16");
        assert_eq!(outer.relayed_by_index, -1);
        assert_eq!(inner.relayed_by_index, 11);
        assert_eq!(inner.relay_rule, "ctty");
        assert_eq!(inner.master_writers, vec![300]);
    }
}
