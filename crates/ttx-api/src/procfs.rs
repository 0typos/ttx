//! Borrow the meaningful fields from Linux procfs snapshots. The kernel
//! permits arbitrary bytes, parentheses and newlines in a process name.
//! Identity checks must use the original bytes or the numeric fields.

use std::fs;
use std::path::Path;
use std::str::SplitAsciiWhitespace;

/// The unmodified name and fields starting at field 3 (state) of a
/// process's `stat`. A short row can still answer an early field.
pub fn stat_parts(stat: &[u8]) -> Option<(&[u8], SplitAsciiWhitespace<'_>)> {
    let open = stat.iter().position(|&b| b == b'(')?;
    let close = stat.iter().rposition(|&b| b == b')')?;
    let comm = stat.get(open + 1..close)?;
    let rest = stat[close + 1..].strip_prefix(b" ")?;
    Some((
        comm,
        std::str::from_utf8(rest).ok()?.split_ascii_whitespace(),
    ))
}

/// Field 22 in clock ticks since boot.
pub fn start_ticks(stat: &[u8]) -> Option<u64> {
    stat_parts(stat)?.1.nth(19)?.parse().ok()
}

/// A devpts device number encodes the minor across two fields.
pub fn pts_index(tty_nr: u32) -> Option<i32> {
    let major = (tty_nr >> 8) & 0xfff;
    if !(136..=143).contains(&major) {
        return None;
    }
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    i32::try_from((major - 136) * 256 + minor).ok()
}

/// The process using the person's terminal and its pts number. With sudo's
/// use_pty, the outermost sudo still has the original controlling terminal.
/// The number alone cannot identify a PTY across devpts instances.
pub fn controlling_terminal(proc: &Path, mut pid: u32) -> Option<(u32, i32)> {
    let read = |pid: u32| {
        let dir = proc.join(pid.to_string());
        let stat = fs::read(dir.join("stat")).ok()?;
        let (name, mut fields) = stat_parts(&stat)?;
        let parent = fields.nth(1)?.parse().ok()?;
        let tty = fields.nth(2)?.parse().ok()?;

        // A process name alone must not redirect its child to another PTY.
        let sudo = name == b"sudo"
            && status_field(&fs::read(dir.join("status")).ok()?, b"Uid:")?
                .split_ascii_whitespace()
                .nth(1)
                == Some("0");
        Some((sudo, parent, tty))
    };
    let (_, mut parent, mut tty) = read(pid)?;

    // Bound the walk even if many adjacent processes are called sudo.
    for _ in 0..8 {
        let Some((true, next, outer)) = read(parent) else {
            return Some((pid, pts_index(tty)?));
        };
        (pid, parent, tty) = (parent, next, outer);
    }
    None
}

/// A field in a `status` file. Only that line needs to be text.
fn status_field<'a>(status: &'a [u8], key: &[u8]) -> Option<&'a str> {
    let value = status
        .split(|&b| b == b'\n')
        .find_map(|line| line.strip_prefix(key))?;
    Some(std::str::from_utf8(value).ok()?.trim_ascii())
}

/// First of the four IDs on the Uid line.
pub fn real_uid(status: &[u8]) -> Option<u32> {
    status_field(status, b"Uid:")?
        .split_ascii_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Only the effective set, regardless of permitted or bounding capabilities.
pub fn effective_caps(status: &[u8]) -> Option<u64> {
    let value = status_field(status, b"CapEff:")?;
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(value, 16).ok()
}

/// Require positive evidence that a process has no tracer.
pub fn untraced(status: &[u8]) -> bool {
    status_field(status, b"TracerPid:") == Some("0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_close_delimits_a_name_of_arbitrary_bytes() {
        let row = b"701 (a ) (\xff\n) R 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21\n";
        let (comm, mut fields) = stat_parts(row).unwrap();
        assert_eq!(comm, b"a ) (\xff\n");
        assert_eq!(fields.next(), Some("R"));
        assert_eq!(fields.next(), Some("2"));
        assert_eq!(start_ticks(row), Some(20));
        assert!(stat_parts(b"1 (sh) S 1 2 3").is_some());
        assert_eq!(start_ticks(b"1 (sh) S 1 2 3"), None);
        for malformed in [
            b"broken".as_slice(),
            b"1 ) (",
            b"1 (name)",
            b"1 (x)S",
            b"1 (x) S \xff",
        ] {
            assert!(stat_parts(malformed).is_none());
        }
    }

    #[test]
    fn a_binary_name_does_not_change_credentials() {
        let row = b"Name:\tx\xff\nUid:\t301 0 0 0\nCapPrm:\t1ffffffffff\nCapEff:\t00200000\nTracerPid:\t0\n";
        assert_eq!(real_uid(row), Some(301));
        assert_eq!(effective_caps(row), Some(1 << 21));
        assert!(untraced(row));
        assert!(!untraced(b"TracerPid: 4\n"));
        assert!(!untraced(b"TracerPid: 00\n"));
        assert!(!untraced(b""));
        for bad in [
            b"CapPrm: 20".as_slice(),
            b"CapEff: +20",
            b"CapEff: 20 0",
            b"CapEff: \xff",
        ] {
            assert_eq!(effective_caps(bad), None);
        }
        assert_eq!(real_uid(b"xUid: 0\nUid:\t\xff\n"), None);
    }
}
