//! Spike E9: which terminals exist, who holds their masters, and which
//! terminal relays which. Pure /proc, no BPF. Run as root to see every
//! process; unprivileged it sees only your own.
//!
//!   e9-census            one census, printed
//!
//! Relay relation (DISCOVERY.md): terminal A relays terminal B when the
//! process holding B's master has A as its controlling terminal.

use std::{collections::BTreeMap, fs};

#[derive(Debug, Default)]
struct Proc {
    pid: u32,
    comm: String,
    sid: u32,
    /// Controlling pts index, if the controlling tty is a pts.
    ctty: Option<u32>,
    /// Foreground pgrp of the controlling tty as the kernel reports it.
    tpgid: i32,
    /// pts indexes whose master this process holds, with the mount id of
    /// the ptmx the fd was opened through: a container's devpts is a
    /// different instance with its own index space.
    masters: Vec<(u32, u32)>,
}

fn pts_index(tty_nr: u64) -> Option<u32> {
    let major = ((tty_nr >> 8) & 0xfff) as u32;
    let minor = ((tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00)) as u32;
    // UNIX98_PTY_SLAVE_MAJOR is 136 with UNIX98_PTY_MAJOR_COUNT majors.
    (136..144)
        .contains(&major)
        .then(|| (major - 136) * 256 + minor)
}

fn read_proc(pid: u32) -> Option<Proc> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat[open + 1..close].to_owned();
    let f: Vec<&str> = stat[close + 2..].split_whitespace().collect();
    let num = |i: usize| f.get(i).and_then(|s| s.parse::<i64>().ok());
    let mut p = Proc {
        pid,
        comm,
        sid: num(3)? as u32,
        ctty: pts_index(num(4)? as u64),
        tpgid: num(5)? as i32,
        masters: Vec::new(),
    };
    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if target.to_string_lossy().ends_with("ptmx") {
                let info = fs::read_to_string(format!(
                    "/proc/{pid}/fdinfo/{}",
                    fd.file_name().to_string_lossy()
                ))
                .unwrap_or_default();
                let field = |k: &str| -> Option<u32> {
                    info.lines()
                        .find_map(|l| l.strip_prefix(k))
                        .and_then(|v| v.trim().parse().ok())
                };
                if let (Some(idx), Some(mnt)) = (field("tty-index:"), field("mnt_id:"))
                    && !p.masters.contains(&(idx, mnt))
                {
                    p.masters.push((idx, mnt));
                }
            }
        }
    }
    Some(p)
}

fn main() -> anyhow::Result<()> {
    let mut procs: BTreeMap<u32, Proc> = BTreeMap::new();
    for entry in fs::read_dir("/proc")? {
        let name = entry?.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        if let Some(p) = read_proc(pid) {
            procs.insert(pid, p);
        }
    }
    let name = |pid: u32| -> String {
        procs
            .get(&pid)
            .map_or_else(|| format!("?[{pid}]"), |p| format!("{}[{pid}]", p.comm))
    };
    let pts_name = |i: Option<u32>| i.map_or("none".to_owned(), |i| format!("pts/{i}"));

    // Terminals: every pts that is someone's controlling tty or held master.
    let mut terminals: BTreeMap<u32, (Vec<u32>, Vec<u32>)> = BTreeMap::new(); // idx -> (holders, members)
    for p in procs.values() {
        for &(m, _) in &p.masters {
            terminals.entry(m).or_default().0.push(p.pid);
        }
        if let Some(c) = p.ctty {
            terminals.entry(c).or_default().1.push(p.pid);
        }
    }

    println!(
        "{:<8} {:<26} {:<26} {:<34} relayed-by",
        "pts", "session leader", "foreground", "master holders (holder's ctty)"
    );
    let mut relays: Vec<(u32, u32, u32)> = Vec::new(); // (outer, inner, via pid)
    for (&idx, (holders, members)) in &terminals {
        let leader = members
            .iter()
            .find(|&&pid| procs[&pid].sid == pid)
            .map(|&pid| name(pid))
            .unwrap_or_else(|| "-".into());
        let fg = members
            .first()
            .map(|&pid| procs[&pid].tpgid)
            .filter(|&t| t > 0)
            .map(|t| name(t as u32))
            .unwrap_or_else(|| "-".into());
        let holder_text: Vec<String> = holders
            .iter()
            .map(|&h| {
                let mnt = procs[&h]
                    .masters
                    .iter()
                    .find(|(i, _)| *i == idx)
                    .map_or(0, |(_, m)| *m);
                format!("{} (ctty {}, mnt {mnt})", name(h), pts_name(procs[&h].ctty))
            })
            .collect();
        let mut outer = Vec::new();
        for &h in holders {
            if let Some(o) = procs[&h].ctty
                && o != idx
            {
                relays.push((o, idx, h));
                outer.push(format!("pts/{o}"));
            }
        }
        println!(
            "{:<8} {:<26} {:<26} {:<34} {}",
            format!("pts/{idx}"),
            leader,
            fg,
            holder_text.join(", "),
            outer.join(",")
        );
    }

    println!("\nrelay relations (outer relays inner via holder):");
    for (o, i, h) in &relays {
        println!("  pts/{o} -> pts/{i} via {}", name(*h));
    }
    let outers: Vec<u32> = relays.iter().map(|r| r.0).collect();
    let innermost: Vec<String> = terminals
        .keys()
        .filter(|i| !outers.contains(i))
        .map(|i| format!("pts/{i}"))
        .collect();
    println!(
        "\ninnermost terminals (not relaying anything): {}",
        innermost.join(" ")
    );
    Ok(())
}
