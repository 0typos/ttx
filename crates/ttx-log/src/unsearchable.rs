//! What root's rules keep out of search in one recording (`[[rules]]` with
//! `not_searchable`), written by the daemon beside the recording's segments as it records.
//! The indexer keeps these out by the frames themselves; this file is the second word, read
//! by the daemon as it answers a search or a listing, and by the indexer for what it logged
//! before a mark came. Recorded is not searchable: the raw bytes stay, and replay and
//! export still show them.
//!
//! One line each: `command <cid> <segment> <offset>` for a run's command (its argument frame
//! is where it and its kept output start), `open <tgid> <segment> <offset> <unix_ns>` and
//! `close <tgid> <segment> <offset> <unix_ns>` for a span of an observed terminal while a
//! matched program ran there. A span never closed runs to the recording's end.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use ttx_id::Id;

/// The file's name in a recording's directory.
pub const FILE: &str = "unsearchable";
/// The kinds of the marker frames the daemon writes into an observed terminal's own recording
/// where a span opens and closes, each with the process's tgid as its reason.
pub const MARK_OPEN: &str = "unsearchable";
pub const MARK_CLOSE: &str = "searchable";

/// A place in a recording: a segment and a frame's offset in it.
pub type At = (Id, u64);
/// A span: where and when it opened, and where and when it closed (`None`: still open).
pub type Span = (At, u64, Option<(At, u64)>);

/// The processes whose exclusions a replacement recorder must continue.
/// Unlike a search, a takeover cannot simply ignore an unreadable recording.
pub fn open_processes(dir: &Path) -> io::Result<Vec<u32>> {
    let file = match fs::File::open(dir.join(FILE)) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut reader = BufReader::new(file);
    let mut line = Vec::new();
    let mut open = HashSet::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if let Ok(line) = std::str::from_utf8(&line)
            && let Some((begin, pid, _, _)) = span_line(line.lines().next().unwrap_or_default())
        {
            if begin {
                open.insert(pid);
            } else {
                open.remove(&pid);
            }
        }
    }
    Ok(open.into_iter().collect())
}

// A segment named before UUIDs still counts. Dropping its line would
// make what it hides searchable.
fn position(segment: &str, offset: &str) -> Option<At> {
    let segment = segment
        .parse::<Id>()
        .ok()
        .or_else(|| Id::from_legacy(segment))?;
    Some((segment, offset.parse().ok()?))
}

fn span_line(line: &str) -> Option<(bool, u32, At, u64)> {
    let mut words = line.split(' ');
    let open = match words.next()? {
        "open" => true,
        "close" => false,
        _ => return None,
    };
    let pid = words.next()?.parse().ok()?;
    let at = position(words.next()?, words.next()?)?;
    let ns = words.next()?.parse().ok()?;
    words.next().is_none().then_some((open, pid, at, ns))
}

/// What one recording keeps out of search.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unsearchable {
    /// A run's commands: their kernel id and argument frame.
    pub commands: Vec<(u64, At)>,
    /// An observed terminal's spans, from and to (`None`: still open), with their times.
    pub spans: Vec<Span>,
    /// The process each span is for, beside it.
    span_tgids: Vec<u32>,
    /// The spans open, by the process each is for.
    open: Vec<(u32, usize)>,
    /// The note could not be read: everything is kept out.
    unread: bool,
}

impl Unsearchable {
    /// What the file in `dir` says; nothing where there is none, and a line it cannot read is
    /// passed over. A file there that cannot be read keeps everything out (fail closed).
    pub fn read(dir: &Path) -> Unsearchable {
        match fs::read(dir.join(FILE)) {
            Ok(bytes) => Unsearchable::parse(&String::from_utf8_lossy(&bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Unsearchable::default(),
            Err(_) => Unsearchable {
                unread: true,
                ..Unsearchable::default()
            },
        }
    }

    fn parse(text: &str) -> Unsearchable {
        let mut u = Unsearchable::default();
        for line in text.lines().filter(|line| !line.is_empty()) {
            if let Some(command) = line.strip_prefix("command ") {
                if let Some((cid, rest)) = command.split_once(' ')
                    && let Some((segment, offset)) = rest.split_once(' ')
                    && let (Ok(cid), Some(at)) = (cid.parse(), position(segment, offset))
                {
                    u.commands.push((cid, at));
                }
            } else if let Some((open, pid, at, ns)) = span_line(line) {
                if open {
                    u.open(pid, at, ns);
                } else {
                    u.close(pid, at, ns);
                }
            }
        }
        u
    }

    /// Take in another reading's commands, and whether it could be read.
    pub fn merge_commands(&mut self, other: Unsearchable) {
        self.unread |= other.unread;
        for command in other.commands {
            if !self.commands.contains(&command) {
                self.commands.push(command);
            }
        }
    }

    /// A span opens for process `tgid` at `at`, `unix_ns`, unless one is open for it already
    /// (a daemon started since opens it again).
    pub fn open(&mut self, tgid: u32, at: At, unix_ns: u64) {
        if self.open.iter().any(|(t, _)| *t == tgid) {
            return;
        }
        self.open.push((tgid, self.spans.len()));
        self.spans.push((at, unix_ns, None));
        self.span_tgids.push(tgid);
    }

    /// Take in the note's spans that began before `first`, where reading starts (the frames
    /// before it gone, their markers with them): one not ended by then is open from the start.
    pub fn seed_spans(&mut self, note: &Unsearchable, first: At) {
        for (span, tgid) in note.spans.iter().zip(&note.span_tgids) {
            if span.0 >= first || self.spans.iter().any(|s| s.0 == span.0) {
                continue;
            }
            if span.2.is_none_or(|(to, _)| to >= first) {
                self.open(*tgid, span.0, span.1);
            } else {
                self.spans.push(*span);
                self.span_tgids.push(*tgid);
            }
        }
        self.unread |= note.unread;
    }

    /// The span open for process `tgid`, if one is, closes at `at`, `unix_ns`.
    pub fn close(&mut self, tgid: u32, at: At, unix_ns: u64) {
        if let Some(i) = self.open.iter().rposition(|(t, _)| *t == tgid) {
            let (_, span) = self.open.remove(i);
            self.spans[span].2 = Some((at, unix_ns));
        }
    }

    /// Whether a span is open: what is shown now is kept out.
    pub fn is_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Whether what starts at `at` is kept out: a run's command or its output, or anything
    /// shown inside a span.
    pub fn hides(&self, at: At) -> bool {
        self.unread
            || self.commands.iter().any(|(_, c)| *c == at)
            || self
                .spans
                .iter()
                .any(|(from, _, to)| *from <= at && to.is_none_or(|(to, _)| at <= to))
    }

    /// Whether a run's command, by its kernel id, is kept out.
    pub fn hides_command(&self, cid: u64) -> bool {
        self.unread || self.commands.iter().any(|(c, _)| *c == cid)
    }

    /// Whether a terminal's command begun at `unix_ns` began inside a span.
    pub fn hides_time(&self, unix_ns: u64) -> bool {
        self.unread
            || self
                .spans
                .iter()
                .any(|(_, from, to)| *from <= unix_ns && to.is_none_or(|(_, to)| unix_ns <= to))
    }

    pub fn is_empty(&self) -> bool {
        !self.unread && self.commands.is_empty() && self.spans.is_empty()
    }
}

/// Add a line to the file in `dir`. Not synced here: the writer syncs it with the segment
/// whose frames it names ([`sync`]), not once a held exec.
fn note(dir: &Path, line: std::fmt::Arguments<'_>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(FILE))?;
    // An interrupted append may have left the previous line unfinished.
    // A separator on both sides also keeps older readers and writers usable.
    file.write_all(format!("\n{line}\n").as_bytes())
}

/// Make the file in `dir` durable.
pub fn sync(dir: &Path) -> io::Result<()> {
    match fs::File::open(dir.join(FILE)) {
        Ok(file) => file.sync_data(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// A run's command `cid`, whose argument frame is at `at`, is not searchable.
pub fn command(dir: &Path, cid: u64, (segment, offset): At) -> io::Result<()> {
    note(dir, format_args!("command {cid} {segment} {offset}"))
}

/// A span opens (`open`) or closes for process `tgid` at `at`, `unix_ns`.
pub fn span(
    dir: &Path,
    open: bool,
    tgid: u32,
    (segment, offset): At,
    unix_ns: u64,
) -> io::Result<()> {
    let word = if open { "open" } else { "close" };
    note(
        dir,
        format_args!("{word} {tgid} {segment} {offset} {unix_ns}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takeover_and_search_agree_about_open_processes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(open_processes(dir.path()).unwrap().is_empty());
        let segment = Id::from_u128(1);
        let old = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let mut lines = format!(
            "open 12 {segment} 1 10\nclose 12 {segment} 2 20\n\nopen 12 {segment} 3 30\r\n\
             open 12 {segment} 3 30\nclose 12 {segment} 4 40 extra\nopen 22 {old} 5 50\n"
        )
        .into_bytes();
        lines.extend_from_slice(b"close 12 \xff 6 60\nopen 33 invalid 7 70\n");
        fs::write(dir.path().join(FILE), lines).unwrap();
        let mut pending = open_processes(dir.path()).unwrap();
        pending.sort_unstable();
        assert_eq!(pending, [12, 22]);
        assert_eq!(
            pending,
            Unsearchable::read(dir.path())
                .open
                .into_iter()
                .map(|(pid, _)| pid)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_interrupted_append_cannot_swallow_the_next_exclusion() {
        let dir = tempfile::tempdir().unwrap();
        let segment = Id::from_u128(1);
        let interrupted = format!("command 7 {segment} 40\n");
        for end in 1..interrupted.len() {
            fs::write(dir.path().join(FILE), &interrupted.as_bytes()[..end]).unwrap();
            span(dir.path(), true, 9, (segment, 100), 1_000).unwrap();
            let note = Unsearchable::read(dir.path());
            assert!(note.hides_time(1_000), "interrupted at {end}");
        }
    }

    #[test]
    fn commands_and_spans_read_back_and_an_unclosed_span_runs_to_the_end() {
        let dir = tempfile::tempdir().expect("dir");
        let (a, b) = (Id::from_u128(1), Id::from_u128(2));
        command(dir.path(), 7, (a, 40)).expect("command");
        span(dir.path(), true, 9, (a, 100), 1_000).expect("open");
        span(dir.path(), true, 11, (b, 5), 3_000).expect("open");
        span(dir.path(), false, 9, (b, 0), 2_000).expect("close");
        fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join(FILE))
            .and_then(|mut f| f.write_all(b"garbage line\nclose 1 x 2 3\n"))
            .expect("noise");
        let u = Unsearchable::read(dir.path());
        assert!(u.hides((a, 40)) && u.hides_command(7) && !u.hides_command(8));
        assert!(!u.hides((a, 41)) && !u.hides((a, 99)));
        assert!(u.hides((a, 100)) && u.hides((a, 9_999)) && u.hides((b, 0)));
        // The second span opened at (b, 5) and never closed.
        assert!(!u.hides((b, 1)) && u.hides((b, 5)) && u.hides((b, u64::MAX)));
        assert!(u.hides_time(1_500) && !u.hides_time(2_500) && u.hides_time(u64::MAX));
        assert!(Unsearchable::read(&dir.path().join("none")).is_empty());
        // Read from (b, 6), what was before gone: the first span had ended, the second was
        // still open, and is from the start; one beginning later is left to its marker.
        let mut seeded = Unsearchable::default();
        seeded.seed_spans(&u, (b, 6));
        assert!(seeded.is_open() && seeded.spans.len() == 2);
        assert!(seeded.hides((a, 200)) && seeded.hides((b, 7)) && !seeded.hides((b, 1)));
        seeded.close(11, (b, 50), 4_000);
        assert!(!seeded.is_open());
        let mut late = Unsearchable::default();
        late.seed_spans(&u, (a, 0));
        assert!(!late.is_open() && late.spans.is_empty());
        // A note there that cannot be read keeps everything out.
        let unreadable = dir.path().join("unreadable");
        fs::create_dir_all(unreadable.join(FILE)).expect("a directory where the note is");
        let u = Unsearchable::read(&unreadable);
        assert!(!u.is_empty() && u.hides((a, 0)) && u.hides_command(1) && u.hides_time(0));
    }
}
