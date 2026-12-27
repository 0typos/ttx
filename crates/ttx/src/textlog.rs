//! The derived-text log (decision 30): one terminal's rendered chunks,
//! submissions, and commands as indexing derived them, kept past the raw
//! bytes they came from. Chunks are logged once, when final; a submission
//! or command is logged again whenever it changes, and the last record
//! starting at a coordinate is the one that holds. Once a segment's raw has expired, what was
//! derived from it is what this log says (frozen under the rules of the
//! time); what was derived from raw still kept is derived again.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use anyhow::Context;
use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_index::{COMMAND_SCREEN, LEGACY_PIPED, PIPED, Seen};

pub const PRE_HOLD: &str = "pre-hold-screen";
use ttx_log::{ReadError, Reader, Rotating};
use ttx_model::{Command, Coord, Method, OutputBounds, Submission};

pub const ALTERNATE_SCREEN: &str = "alternate-screen";

const CONFIRMED: &str = "confirmed";

/// The sidecar of a log that is not synced yet. Nothing reads it under this name.
const CONFIRMING: &str = "confirming";

type SyncedWriter = (Rotating, mpsc::Receiver<(Id, u64)>);

pub(crate) enum ChunkMode {
    /// Both raw and archived text still start at the beginning.
    Intact,
    /// Expiry may have shifted the cuts between chunks.
    AfterExpiry,
    /// The final watermark already covers the ordinary screen text.
    Backfill,
}

pub struct TextLog {
    dir: PathBuf,
    /// The terminal its chunks were seen in, as `text` reads them back.
    terminal: String,
    w: Option<SyncedWriter>,
    /// Complete logical frames, independent of compression and the rebuildable index.
    confirmed: BTreeMap<String, u64>,
    /// Segments with frames nobody synced: left by an interrupted pass or by
    /// [`flush`](Self::flush), or from before there was a sidecar. They are synced before the
    /// sidecar counts them.
    unsynced: Vec<PathBuf>,
    changed: bool,
    /// The order key of the last chunk logged: chunks are final once
    /// flushed, so a replay re-renders them and only later ones are new.
    last_chunk: Option<ChunkKey>,
    /// The frame the last chunk found on opening was cut in, and the digests of the chunks
    /// cut there which a replay has not met yet: it cuts them again, or others.
    seam: Option<Seam>,
    command_screens: HashSet<CommandScreenKey>,
    /// Where a command's output is logged, by its destination: its place among the logged
    /// chunks, and in `piped`.
    destinations: HashMap<CommandScreenKey, (usize, usize)>,
    /// Logged alternate and pre-hold screens a replay has not matched yet, by the frame they
    /// end in: their kind and their text's digest.
    unmatched_alternate_screens: HashMap<([u8; 16], u64), Vec<ScreenDigest>>,
    /// How many of this session's final chunks were handled already: the
    /// log opens with a session, and is fed its whole list each time.
    fed: usize,
    fed_key: Option<ChunkKey>,
    /// Each logged chunk's digest in log order, while a replay may still match them all.
    /// Dropped at the first chunk that differs, since matching never resumes: the texts
    /// stay on disk, where `text` reads them.
    prefix: Option<Vec<u64>>,
    /// How many chunks are logged, a command's output once for each destination.
    logged: usize,
    /// What commands wrote, as logged: the last record for a destination stands.
    piped: Vec<(Seen, String)>,
    /// Keys the digests to this log, so no output can be made to match another's.
    keys: RandomState,
    /// By where they start, not by id: a record logged before the UUID ids
    /// (decision 52) is replaced by its re-derivation under its new id.
    commands: HashMap<Coord, (Command, u32)>,
    submissions: HashMap<Coord, Submission>,
}

/// Where a chunk ends in the raw, never when (clocks step): the output
/// frame rendering when it was cut, and which of the chunks cut while it
/// rendered. A replay that starts later cuts chunks at other lines; one
/// that ends past the last logged is logged (its seam lines twice, rather
/// than none).
type ChunkKey = ([u8; 16], u64, u32);

/// A frame, and the digests of the chunks logged as cut in it.
type Seam = (([u8; 16], u64), Vec<u64>);

/// A command's opening and closing frame, independent of the text watermark.
type CommandScreenKey = (([u8; 16], u64), ([u8; 16], u64));

/// A logged screen as a replay is matched against it: its kind and its text's digest.
type ScreenDigest = (String, u64);

/// Count this chunk within its rendering frame, continuing from the previous chunk.
fn chunk_key(seen: &Seen, previous: Option<ChunkKey>) -> ChunkKey {
    let (segment, offset) = seen.to.unwrap_or(([0; 16], 0));
    let ordinal = match previous {
        Some((prior_segment, prior_offset, prior_ordinal))
            if (prior_segment, prior_offset) == (segment, offset) =>
        {
            prior_ordinal + 1
        }
        _ => 0,
    };
    (segment, offset, ordinal)
}

/// Persist a file by its name: a segment this process did not write, or closed unsynced. It
/// is opened to read only: sealing holds a read lease on a text segment, which an open for
/// writing would break.
// Direct I/O: one open and one sync, nothing to resume.
fn sync_named(path: &Path) -> io::Result<()> {
    fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .sync_data()
}

/// Persist what a segment gained since the sidecar last confirmed it, or take the gain back.
fn sync_gain(path: &Path) -> io::Result<()> {
    sync_named(path).inspect_err(|_| take_back(path))
}

/// Give up what a segment gained and the disk did not take, for a later pass to log again from
/// the raw. The kernel tells of a failed write once: a second sync of the same file would end
/// well, and vouch for bytes the disk never got.
fn take_back(path: &Path) {
    if let Err(e) = cut_back(path)
        && path.exists()
    {
        eprintln!(
            "ttx: cannot take back unsynced text {}: {e:#}",
            path.display()
        );
    }
}

/// [`take_back`] for the segment a writer had open, by its [`position`](Rotating::position).
fn take_back_open(dir: &Path, open: Option<(Id, u64)>) {
    if let Some((id, _)) = open {
        take_back(&dir.join(format!("{id}.seg")));
    }
}

/// Cut a segment to what the sidecar confirms of it, or remove one that nobody synced. One
/// from before there was a sidecar may be all there is of its text, and stays.
fn cut_back(path: &Path) -> anyhow::Result<()> {
    let confirmed = confirmed_lengths(path.parent().context("a text segment's directory")?)?;
    let id = path.file_stem().and_then(|id| id.to_str());
    if let Some(end) = id.and_then(|id| confirmed.get(id)) {
        let segment = fs::File::options()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        if segment.metadata()?.len() > *end {
            segment.set_len(*end)?;
        }
    } else if never_synced(path)? {
        // Without its seek index it is still one that nobody synced.
        match fs::remove_file(path.with_extension("idx")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => fs::remove_file(path)?,
        }
    }
    Ok(())
}

/// How much of each segment the sidecar in `dir` confirms.
fn confirmed_lengths(dir: &Path) -> anyhow::Result<BTreeMap<String, u64>> {
    match fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(CONFIRMED))
    {
        Ok(file) => Ok(serde_json::from_reader(io::BufReader::new(file))?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

/// Whether `seg`'s seek index says that nobody synced the segment: it is empty, or a power
/// cut between the pair's creations left none.
fn never_synced(seg: &Path) -> io::Result<bool> {
    match fs::metadata(seg.with_extension("idx")) {
        Ok(index) => Ok(index.len() == 0),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

/// Whether a segment fails to read with `error` because bytes of it are missing or others
/// than were written, and not for a failure to read them.
fn not_there(error: &ReadError) -> bool {
    match error {
        ReadError::BadMagic
        | ReadError::Truncated { .. }
        | ReadError::Corrupt { .. }
        | ReadError::Oversized { .. } => true,
        ReadError::Io(_) | ReadError::UnsupportedVersion(_) => false,
    }
}

/// A closed log the kernel has and the disk may not (P147). Until [`settle`](Self::settle)
/// nothing in its directory vouches for it: a power cut may leave any part of it, and the
/// raw it came from is still there to read again.
#[derive(Default)]
pub struct Unsynced {
    dir: PathBuf,
    segments: Vec<PathBuf>,

    /// [`CONFIRMING`] holds what is to become the sidecar.
    confirms: bool,
}

impl Unsynced {
    /// Whether there is nothing here for the disk.
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty() && !self.confirms
    }

    /// Have the disk hold the log, then let the sidecar confirm it. The sidecar was written
    /// beside the text, so that all of it reached the disk together; only its new name may
    /// be lost to a power cut, which leaves a log that reads whole and is confirmed again.
    // Direct I/O: a few syncs in a row, nothing to resume.
    pub fn settle(&self) -> io::Result<()> {
        for segment in &self.segments {
            sync_gain(segment)?;
        }
        let confirming = self.dir.join(CONFIRMING);
        if self.confirms {
            sync_named(&confirming)?;
        }
        fs::File::open(&self.dir)?.sync_all()?;
        if self.confirms {
            fs::rename(&confirming, self.dir.join(CONFIRMED))?;
        }
        Ok(())
    }
}

impl TextLog {
    /// Open the log in `dir` (created on the first record), reading what is
    /// there.
    pub fn open(dir: &Path, terminal: &str) -> anyhow::Result<TextLog> {
        Self::scan(dir, Some(terminal), None)
    }

    /// Verification validates every frame but need not retain its decoded history. `texts`
    /// takes every chunk's text, in log order with each destination's last record.
    fn scan(
        dir: &Path,
        terminal: Option<&str>,
        mut texts: Option<&mut Vec<(Seen, String)>>,
    ) -> anyhow::Result<TextLog> {
        let mut log = TextLog {
            dir: dir.to_owned(),
            terminal: terminal.unwrap_or_default().to_owned(),
            w: None,
            confirmed: BTreeMap::new(),
            unsynced: Vec::new(),
            changed: false,
            last_chunk: None,
            seam: None,
            command_screens: HashSet::new(),
            destinations: HashMap::new(),
            unmatched_alternate_screens: HashMap::new(),
            fed: 0,
            fed_key: None,
            prefix: texts.is_none().then(Vec::new),
            logged: 0,
            piped: Vec::new(),
            keys: RandomState::new(),
            commands: HashMap::new(),
            submissions: HashMap::new(),
        };
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(log),
            Err(e) => return Err(e.into()),
        };
        let previous = confirmed_lengths(dir)?;
        let mut dir_entries = Vec::new();
        let mut names = HashSet::new();
        for entry in entries {
            let entry = entry?;
            names.insert(entry.file_name());
            dir_entries.push(entry);
        }
        let has_sibling = |path: &Path, ext: &str| {
            path.with_extension(ext)
                .file_name()
                .is_some_and(|n| names.contains(n))
        };
        let mut segs = Vec::new();
        for entry in dir_entries {
            let path = entry.path();
            // Before length records, a synced index header is the remaining
            // evidence of a missing segment. Retention leaves an explicit marker.
            if previous.is_empty()
                && path.extension().is_some_and(|e| e == "idx")
                && entry.metadata()?.len() > 0
                && !has_sibling(&path, "seg")
                && !has_sibling(&path, "expired")
            {
                anyhow::bail!("missing derived segment for {}", path.display());
            }
            if path.extension().is_some_and(|e| e == "seg") && !has_sibling(&path, "expired") {
                anyhow::ensure!(
                    entry.file_type()?.is_file(),
                    "invalid text segment {}",
                    path.display()
                );
                segs.push(path);
            }
        }
        segs.sort();
        let mut payload = Vec::new();
        for seg in segs {
            let at = || format!("read derived text {}", seg.display());
            let confirmed_to = seg
                .file_stem()
                .and_then(|id| previous.get(id.to_str()?))
                .copied();
            let unsynced = never_synced(&seg)?;
            let mut reader = match Reader::open(&seg) {
                // Rotation creates the pair before flushing either header, and a power cut
                // can leave a file its length without its bytes.
                Err(ref error) if unsynced && confirmed_to.is_none() && not_there(error) => {
                    continue;
                }
                // Retention marks a segment expired before removing it, both maybe since the
                // listing: its text is gone, as the marker says.
                Err(ReadError::Io(e))
                    if e.kind() == io::ErrorKind::NotFound
                        && let expired = seg.with_extension("expired")
                        && expired.exists() =>
                {
                    names.extend(expired.file_name().map(ToOwned::to_owned));
                    continue;
                }
                result => result.with_context(at)?,
            };
            let id = reader.stream().to_string();
            let mut end = reader.offset();
            while let Some(read) = reader.next_into(&mut payload) {
                // Past what the sidecar confirms, a segment nobody synced ends where a power
                // cut left no more of it. Zeros read as empty frames, which nobody writes.
                let may_end = unsynced && confirmed_to.is_none_or(|confirmed| end >= confirmed);
                match read {
                    Ok(()) if may_end && payload.is_empty() => break,
                    Ok(()) => {}
                    Err(ref error) if may_end && not_there(error) => break,
                    // An unfinished append is safe only beyond the synced boundary checked
                    // below.
                    Err(ReadError::Truncated { .. }) if confirmed_to.is_some() => break,
                    Err(other) => return Err(other).with_context(at),
                }
                end = reader.offset();
                let frame = ttx_frame::decode(&payload).with_context(at)?;
                let Some(terminal) = terminal else { continue };
                match frame.body {
                    Some(Body::Chunk(c)) => {
                        let seen = seen_of(terminal, &c);
                        let (seg, off) = seen.to.unwrap_or(([0; 16], 0));
                        if seen.kind == COMMAND_SCREEN {
                            log.command_screens.extend(seen.from.zip(seen.to));
                        } else if matches!(seen.kind.as_str(), ALTERNATE_SCREEN | PRE_HOLD)
                            && let Some(at) = seen.to
                        {
                            let digest = log.keys.hash_one(&c.text);
                            log.unmatched_alternate_screens
                                .entry(at)
                                .or_default()
                                .push((seen.kind.clone(), digest));
                        } else if !matches!(seen.kind.as_str(), PIPED | LEGACY_PIPED) {
                            log.last_chunk = Some((seg, off, c.ordinal));
                            let digest = log.keys.hash_one((&seen, &c.text));
                            match &mut log.seam {
                                Some((at, texts)) if *at == (seg, off) => texts.push(digest),
                                seam => *seam = Some(((seg, off), vec![digest])),
                            }
                        }
                        let place = log.note(&seen, &c.text);
                        if let Some(texts) = texts.as_deref_mut() {
                            if let Some(held) = texts.get_mut(place) {
                                *held = (seen, c.text);
                            } else {
                                texts.push((seen, c.text));
                            }
                        }
                    }
                    Some(Body::Command(c)) => {
                        if let Some(cmd) = command_of(&c) {
                            log.commands.insert(cmd.start, (cmd, c.rule_version));
                        }
                    }
                    Some(Body::Submission(s)) => {
                        if let Some(sub) = submission_of(&s) {
                            log.submissions.insert(sub.at, sub);
                        }
                    }
                    _ => {}
                }
            }
            let unconfirmed = previous.get(&id) != Some(&end);
            log.confirmed.insert(id, end);
            if unconfirmed {
                log.unsynced.push(seg);
            }
        }
        for (id, end) in &previous {
            let id = Id::parse_canonical(id).context("invalid confirmed segment id")?;
            let expired_name = std::ffi::OsString::from(format!("{id}.expired"));
            if !names.contains(&expired_name) {
                anyhow::ensure!(
                    log.confirmed.get(&id.to_string()).is_some_and(|n| n >= end),
                    "missing or shortened derived segment {id}, expected {end} bytes"
                );
            }
        }
        log.changed = previous != log.confirmed;
        // Only a confirmed archive is matched against a replay.
        if log.changed || log.logged == 0 {
            log.prefix = None;
        }
        Ok(log)
    }

    /// Re-read before relying on archived frames, keeping this writer's feed position.
    pub fn verify(&self) -> anyhow::Result<()> {
        let disk = Self::scan(&self.dir, None, None)?;
        anyhow::ensure!(
            disk.confirmed == self.confirmed,
            "derived archive changed during capture"
        );
        Ok(())
    }

    /// Note a chunk as logged and return its place among the logged chunks. A command's
    /// output takes its destination's place: the last record for it stands, including a
    /// retraction.
    fn note(&mut self, seen: &Seen, text: &str) -> usize {
        let digest = self
            .prefix
            .is_some()
            .then(|| self.keys.hash_one((seen, text)));
        let piped = matches!(seen.kind.as_str(), PIPED | LEGACY_PIPED);
        let destination = seen.from.zip(seen.to).filter(|_| piped);
        let place = match destination.and_then(|key| self.destinations.get(&key)) {
            Some(&(place, slot)) => {
                self.piped[slot] = (seen.clone(), text.to_owned());
                place
            }
            None => {
                let place = self.logged;
                self.logged += 1;
                if piped {
                    if let Some(key) = destination {
                        self.destinations.insert(key, (place, self.piped.len()));
                    }
                    self.piped.push((seen.clone(), text.to_owned()));
                }
                place
            }
        };
        if let Some((prefix, digest)) = self.prefix.as_mut().zip(digest) {
            if let Some(held) = prefix.get_mut(place) {
                *held = digest;
            } else {
                prefix.push(digest);
            }
        }
        place
    }

    /// Log the session's final chunks not handled yet. A session replaying
    /// retained raw (after a restart, or an idle drop) produces logged text
    /// again, cut elsewhere: a chunk cut in a frame before the last logged
    /// one's cut frame holds only logged lines and is skipped, and so is one
    /// logged just so in that frame; any other cut there or
    /// later is logged unless the entire prefix matches a confirmed archive,
    /// so shifted cuts can overlap without losing lines.
    /// Screen snapshots can also be added to older
    /// recordings that already logged their ordinary chunks. `chunks` starts at the
    /// session's final chunk number `first`: those before it were handled already.
    pub fn chunks(
        &mut self,
        first: usize,
        chunks: &[(Seen, String)],
        mode: ChunkMode,
    ) -> io::Result<()> {
        let handled = self.fed.checked_sub(first).ok_or_else(|| {
            io::Error::other(format!(
                "final chunks from {} were let go of before they were logged",
                self.fed
            ))
        })?;
        for chunk in chunks.iter().skip(handled) {
            // One frame can hold many identical chunks. Compare in order
            // before appending, and never resume matching after a mismatch.
            let matching = matches!(mode, ChunkMode::Intact)
                && self
                    .prefix
                    .as_ref()
                    .is_some_and(|prefix| prefix.get(self.fed) == Some(&self.keys.hash_one(chunk)));
            if !matching {
                self.prefix = None;
            }
            let (seen, text) = chunk;
            let key = chunk_key(seen, self.fed_key);
            let command_screen = seen
                .from
                .zip(seen.to)
                .filter(|_| seen.kind == COMMAND_SCREEN);
            let alternate_screen = seen
                .to
                .filter(|_| matches!(seen.kind.as_str(), ALTERNATE_SCREEN | PRE_HOLD));
            let skip = if seen.kind == PIPED {
                seen.from
                    .zip(seen.to)
                    .and_then(|k| self.destinations.get(&k))
                    .map_or(text.is_empty(), |&(_, slot)| {
                        self.piped[slot].0 == *seen && self.piped[slot].1 == *text
                    })
            } else if let Some(screen) = command_screen {
                self.command_screens.contains(&screen)
            } else if let Some(at) = alternate_screen {
                // One raw frame can close the same screen more than once.
                let keys = &self.keys;
                self.unmatched_alternate_screens
                    .get_mut(&at)
                    .is_some_and(|screens| {
                        let digest = keys.hash_one(text);
                        if let Some(matched) = screens
                            .iter()
                            .position(|(kind, held)| *kind == seen.kind && *held == digest)
                        {
                            screens.swap_remove(matched);
                            true
                        } else {
                            false
                        }
                    })
            } else {
                let met = self.met_at_seam((key.0, key.1), chunk);
                met || matches!(mode, ChunkMode::Backfill)
                    || matching
                    || self.last_chunk.is_some_and(|k| (key.0, key.1) < (k.0, k.1))
            };
            if skip {
                self.fed += 1;
                self.fed_key = Some(key);
                continue;
            }
            let (mut from_segment, from_offset) =
                seen.from.map_or((Vec::new(), 0), |(s, o)| (s.to_vec(), o));
            let range_start = if seen.replay_range().is_some() {
                std::mem::take(&mut from_segment)
            } else {
                Vec::new()
            };
            let (to_segment, to_offset) = seen.to.map_or((Vec::new(), 0), |(s, o)| (s.to_vec(), o));
            self.append(Body::Chunk(v1::Chunk {
                kind: seen.kind.clone(),
                text: text.clone(),
                first_unix_ns: seen.first_unix_ns,
                last_unix_ns: seen.last_unix_ns,
                from_segment,
                from_offset,
                range_start,
                to_segment,
                to_offset,
                ordinal: key.2,
                observed_only: seen.kind == PIPED,
            }))?;
            self.note(seen, text);
            if let Some(screen) = command_screen {
                self.command_screens.insert(screen);
            } else if alternate_screen.is_none() && seen.kind != PIPED {
                self.last_chunk = Some(key);
            }
            self.fed += 1;
            self.fed_key = Some(key);
        }
        Ok(())
    }

    /// Whether this chunk was logged as cut in the last frame logged before this session,
    /// each of them met once.
    fn met_at_seam(&mut self, at: ([u8; 16], u64), chunk: &(Seen, String)) -> bool {
        let Some((_, texts)) = self.seam.as_mut().filter(|(seam, _)| *seam == at) else {
            return false;
        };
        let digest = self.keys.hash_one(chunk);
        let met = texts.iter().position(|held| *held == digest);
        met.map(|i| texts.swap_remove(i)).is_some()
    }

    /// How many of the session's final chunks were logged or found logged already.
    pub fn fed(&self) -> usize {
        self.fed
    }

    /// Log the commands and submissions that are new or changed.
    pub fn records(&mut self, submissions: &[Submission], commands: &[Command]) -> io::Result<()> {
        for s in submissions {
            if self.submissions.get(&s.at) != Some(s) {
                self.append(Body::Submission(v1::DerivedSubmission {
                    id: s.id.to_bytes().to_vec(),
                    at: Some(coord(s.at)),
                    unix_ns: s.unix_ns,
                    text: s.text.clone(),
                    principal: s.principal.clone(),
                }))?;
                self.submissions.insert(s.at, s.clone());
            }
        }
        for c in commands {
            if self.commands.get(&c.start).map(|(c, _)| c) != Some(c) {
                self.append(Body::Command(v1::DerivedCommand {
                    id: c.id.to_bytes().to_vec(),
                    start: Some(coord(c.start)),
                    start_ns: c.start_ns,
                    end_ns: c.end_ns,
                    text: c.text.clone(),
                    exit: c.exit,
                    cwd: c.cwd.clone(),
                    method: c.method.name().into(),
                    submission: c.submission.map(|s| s.to_bytes().to_vec()),
                    principal: c.principal.clone(),
                    rule_version: ttx_model::RULE_VERSION,
                    output_from: c.output.map(|range| coord(range.from)),
                    output_to: c.output.map(|range| coord(range.to)),
                    output_first_witness: c
                        .output
                        .map_or_else(Vec::new, |range| range.first_witness.to_bytes().to_vec()),
                    output_last_witness: c
                        .output
                        .map_or_else(Vec::new, |range| range.last_witness.to_bytes().to_vec()),
                    pid: c.pid,
                    ppid: c.ppid,
                    stdio: c.stdio.clone(),
                    cid: c.cid,
                    output_bytes: c.output_bytes,
                    container: c.container.clone(),
                }))?;
                self.commands
                    .insert(c.start, (c.clone(), ttx_model::RULE_VERSION));
            }
        }
        Ok(())
    }

    pub fn sync(&mut self) -> io::Result<()> {
        if let Some((writer, synced)) = &mut self.w {
            let open = writer.position();
            writer
                .sync()
                .inspect_err(|_| take_back_open(&self.dir, open))?;

            // A rotation may have synced more than one segment since the previous batch.
            for (id, end) in synced.try_iter() {
                self.changed |= self.confirmed.insert(id.to_string(), end) != Some(end);
            }
        }
        if self.changed {
            // The sidecar vouches for these bytes, and so does the watermark written after
            // it, which lets the raw they came from expire.
            for seg in &self.unsynced {
                sync_gain(seg)?;
            }
            self.unsynced.clear();
            crate::indexd::write_atomic(
                &self.dir.join(CONFIRMED),
                &serde_json::to_vec(&self.confirmed)?,
            )?;
            self.changed = false;
        }
        Ok(())
    }

    /// Make the log readable and leave its sync for later: for a pass that vouches for none
    /// of it.
    pub fn flush(&mut self) -> io::Result<()> {
        let Some((writer, synced)) = &mut self.w else {
            return Ok(());
        };
        writer.flush()?;

        // A rotation syncs the segment it fills.
        for (id, end) in synced.try_iter() {
            self.changed |= self.confirmed.insert(id.to_string(), end) != Some(end);
        }
        if let Some((id, end)) = writer.position()
            && self.confirmed.insert(id.to_string(), end) != Some(end)
        {
            self.changed = true;
            let segment = self.dir.join(format!("{id}.seg"));
            if !self.unsynced.contains(&segment) {
                self.unsynced.push(segment);
            }
        }
        Ok(())
    }

    /// Close the log for the kernel to write in its own time, and say what is to be synced
    /// before anything may vouch for it.
    pub fn leave(&mut self) -> io::Result<Unsynced> {
        self.flush()?;
        self.w = None;
        if self.changed {
            crate::indexd::write_visible(
                &self.dir.join(CONFIRMING),
                &serde_json::to_vec(&self.confirmed)?,
            )?;
        }
        Ok(Unsynced {
            dir: self.dir.clone(),
            segments: std::mem::take(&mut self.unsynced),
            confirms: std::mem::take(&mut self.changed),
        })
    }

    /// The text once any raw is gone: a chunk's lines may have been printed
    /// in segments before the one it names, so the logged chunks all stand,
    /// with the session's chunks past its `finals` (the screen now, and the
    /// chunk being filled: provisional). Its final chunks were just logged,
    /// or skipped as already there, and synced: they are read back from disk.
    pub fn text(
        &self,
        derived: Vec<(Seen, String)>,
        finals: usize,
    ) -> anyhow::Result<Vec<(Seen, String)>> {
        let mut out = Vec::new();
        Self::scan(&self.dir, Some(&self.terminal), Some(&mut out))?;
        out.retain(|(_, text)| !text.is_empty());
        out.extend(derived.into_iter().skip(finals));
        Ok(out)
    }

    /// What commands wrote, as logged: kept here past their files (decision 33).
    pub fn piped(&self) -> impl Iterator<Item = &(Seen, String)> {
        self.piped.iter().filter(|(_, text)| !text.is_empty())
    }

    /// How many bytes the command logged as starting at `start` wrote, as logged: kept past
    /// its files.
    pub fn output_bytes(&self, start: Coord) -> Option<u64> {
        self.commands.get(&start)?.0.output_bytes
    }

    /// Preserve commands with expired starts or gaps in their output evidence.
    /// The expired segment IDs must be in ascending order.
    pub fn frozen(&self, expired: &[Id]) -> (Vec<Submission>, Vec<Command>) {
        if expired.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let interrupted: HashSet<_> = self
            .command_screens
            .iter()
            .filter_map(|&((first, offset), (last, _))| {
                let first = Id::from_bytes(first);
                let span = first..=Id::from_bytes(last);
                let at = expired.partition_point(|id| *id < first);
                expired
                    .get(at)
                    .is_some_and(|id| span.contains(id))
                    .then_some((first, offset))
            })
            .collect();
        let mut subs: Vec<Submission> = self
            .submissions
            .values()
            .filter(|s| expired.binary_search(&s.at.segment).is_ok())
            .cloned()
            .collect();
        subs.sort_by_key(|s| s.at);
        let mut cmds: Vec<Command> = self
            .commands
            .values()
            .map(|(c, _)| c)
            .filter(|c| {
                expired.binary_search(&c.start.segment).is_ok()
                    || interrupted.contains(&(c.start.segment, c.start.offset))
                    || c.output.is_some_and(|range| {
                        let at = expired.partition_point(|id| *id < range.first_witness);
                        expired.get(at).is_some_and(|id| *id <= range.last_witness)
                    })
            })
            .cloned()
            .collect();
        cmds.sort_by_key(|c| c.start);
        (subs, cmds)
    }

    /// Append a derived frame, opening the archive writer on its first write.
    fn append(&mut self, body: Body) -> io::Result<()> {
        let (writer, _) = match self.w {
            Some(ref mut writer) => writer,
            None => {
                // A replay goes on from the last chunk it finds: a power cut may not keep a
                // segment and lose one before it.
                for segment in &self.unsynced {
                    sync_gain(segment)?;
                }
                let mut writer = Rotating::open(&self.dir)?;
                let (send, synced) = mpsc::channel();
                writer.on_sync(move |id, end, _| {
                    let _ = send.send((id, end));
                });
                self.w.insert((writer, synced))
            }
        };
        let frame = v1::Frame {
            time: None,
            body: Some(body),
        };

        // It syncs a segment it fills.
        let open = writer.position();
        writer
            .append(None, &ttx_frame::encode(&frame))
            .inspect_err(|_| take_back_open(&self.dir, open))
    }
}

fn coord(c: Coord) -> v1::Coord {
    v1::Coord {
        segment: c.segment.to_bytes().to_vec(),
        offset: c.offset,
        byte: c.byte,
    }
}

fn id_of(b: &[u8]) -> Option<Id> {
    <[u8; 16]>::try_from(b).ok().map(Id::from_bytes)
}

fn coord_of(c: Option<&v1::Coord>) -> Option<Coord> {
    let c = c?;
    Some(Coord {
        segment: id_of(&c.segment)?,
        offset: c.offset,
        byte: c.byte,
    })
}

fn seen_of(terminal: &str, c: &v1::Chunk) -> Seen {
    Seen {
        terminal: terminal.to_owned(),
        kind: if c.kind == PIPED && !c.observed_only {
            LEGACY_PIPED.into()
        } else {
            c.kind.clone()
        },
        first_unix_ns: c.first_unix_ns,
        last_unix_ns: c.last_unix_ns,
        from: <[u8; 16]>::try_from(if c.from_segment.is_empty() {
            c.range_start.as_slice()
        } else {
            c.from_segment.as_slice()
        })
        .ok()
        .map(|s| (s, c.from_offset)),
        to: <[u8; 16]>::try_from(c.to_segment.as_slice())
            .ok()
            .map(|s| (s, c.to_offset)),
    }
}

/// A command or submission id as indexing derives it now: one logged before the UUID ids
/// (decision 52) is the same hash without the v7 version and variant bits, so setting them
/// is its re-derivation, and a v7 id is unchanged.
fn derived(id: Id) -> Id {
    Id::from_parts(id.unix_millis(), id.as_u128())
}

fn command_of(c: &v1::DerivedCommand) -> Option<Command> {
    Some(Command {
        container: c
            .container
            .as_ref()
            .filter(|s| ttx_frame::valid_container(s))
            .cloned(),
        output_bytes: c.output_bytes,
        id: derived(id_of(&c.id)?),
        start: coord_of(c.start.as_ref())?,
        start_ns: c.start_ns,
        end_ns: c.end_ns,
        output: coord_of(c.output_from.as_ref())
            .zip(coord_of(c.output_to.as_ref()))
            .and_then(|(from, to)| {
                OutputBounds::new(
                    from,
                    to,
                    id_of(&c.output_first_witness)?,
                    id_of(&c.output_last_witness)?,
                )
            }),
        text: c.text.clone(),
        exit: c.exit,
        cwd: c.cwd.clone(),
        method: Method::from_name(&c.method)?,
        submission: c.submission.as_deref().and_then(id_of).map(derived),
        principal: c.principal.clone(),
        pid: c.pid,
        ppid: c.ppid,
        stdio: c.stdio.clone(),
        cid: c.cid,
    })
}

fn submission_of(s: &v1::DerivedSubmission) -> Option<Submission> {
    Some(Submission {
        id: derived(id_of(&s.id)?),
        at: coord_of(s.at.as_ref())?,
        unix_ns: s.unix_ns,
        text: s.text.clone(),
        principal: s.principal.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(t: u64, seg: [u8; 16]) -> Seen {
        Seen {
            terminal: "t".into(),
            kind: "committed".into(),
            first_unix_ns: t,
            last_unix_ns: t + 1,
            from: Some((seg, t)),
            to: Some((seg, t)),
        }
    }

    /// Every logged chunk as read back from disk, with each destination's last record.
    fn logged(dir: &Path) -> Vec<(Seen, String)> {
        let mut texts = Vec::new();
        TextLog::scan(dir, Some("t"), Some(&mut texts)).expect("text log");
        texts
    }

    fn command(seg: Id, n: u64, text: &str) -> Command {
        Command {
            output_bytes: None,
            container: None,
            id: Id::from_parts(0, u128::from(n)),
            start: Coord {
                segment: seg,
                offset: n,
                byte: 0,
            },
            start_ns: n,
            end_ns: Some(n + 1),
            output: None,
            text: Some(text.into()),
            exit: Some(0),
            cwd: None,
            method: Method::Osc133,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
        }
    }

    #[test]
    fn a_partial_append_beyond_the_confirmed_text_is_ignored() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let chunk = (seen(1, [1; 16]), "intact".to_owned());
        let mut log = TextLog::open(dir.path(), "t").unwrap();
        log.chunks(0, std::slice::from_ref(&chunk), ChunkMode::Intact)
            .unwrap();
        log.sync().unwrap();
        drop(log);
        let path = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "seg"))
            .unwrap();
        fs::File::options()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(&[1, 0])
            .unwrap();
        assert_eq!(
            TextLog::open(dir.path(), "t")
                .unwrap()
                .text(vec![], 0)
                .unwrap(),
            [chunk]
        );
    }

    #[test]
    fn only_a_segment_with_both_headers_still_buffered_can_be_empty() {
        let dir = tempfile::tempdir().expect("archive");
        let mut log = TextLog::open(dir.path(), "t").expect("new log");
        let chunk = (seen(1, [1; 16]), "retained".to_owned());
        log.chunks(0, std::slice::from_ref(&chunk), ChunkMode::Intact)
            .expect("chunk");
        log.sync().expect("sync");
        drop(log);

        let path = dir.path().join(format!("{}.seg", Id::now()));
        fs::File::create_new(&path).expect("buffered segment");
        fs::File::create_new(path.with_extension("idx")).expect("buffered index");
        let log = TextLog::open(dir.path(), "t").expect("abandoned writer");
        assert_eq!(log.text(vec![], 0).unwrap(), [chunk]);

        fs::write(path.with_extension("idx"), b"written").expect("sidecar");
        assert!(TextLog::open(dir.path(), "t").is_err());
    }

    #[test]
    fn a_command_rederived_under_a_new_id_replaces_its_old_record() {
        let dir = tempfile::tempdir().expect("archive");
        let seg = Id::from_u128(1);
        let old = Command {
            id: Id::from_u128(5),
            ..command(seg, 5, "make")
        };
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        log.records(&[], std::slice::from_ref(&old))
            .expect("old id");
        let new = Command {
            id: Id::from_parts(0, 5),
            ..old
        };
        log.records(&[], std::slice::from_ref(&new))
            .expect("new id");
        log.sync().expect("sync");
        assert_eq!(
            log.frozen(&[seg]).1,
            std::slice::from_ref(&new),
            "without a reload"
        );
        assert_eq!(
            TextLog::open(dir.path(), "t")
                .expect("text log")
                .frozen(&[seg])
                .1,
            [new]
        );
    }

    #[test]
    fn a_record_logged_before_uuid_ids_reads_back_under_its_rederived_id() {
        let dir = tempfile::tempdir().expect("archive");
        let seg = Id::from_u128(1);
        let v7 = Id::from_parts(1_700_000_000_123, 0xabc_def);
        let old_id = Id::from_u128(v7.as_u128() & !((0xf << 76) | (0b11 << 62)));
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        let old = Command {
            id: old_id,
            submission: Some(old_id),
            ..command(seg, 5, "make")
        };
        log.records(&[], std::slice::from_ref(&old))
            .expect("old id");
        log.sync().expect("sync");
        let (_, frozen) = TextLog::open(dir.path(), "t")
            .expect("text log")
            .frozen(&[seg]);
        assert_eq!(
            frozen,
            [Command {
                id: v7,
                submission: Some(v7),
                ..old
            }]
        );
    }

    #[test]
    fn corrected_destinations_supersede_archived_snapshots_even_after_raw_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let seg = Id::from_u128(1).to_bytes();
        let mut old = TextLog::open(dir.path(), "t").unwrap();
        old.append(Body::Chunk(v1::Chunk {
            kind: PIPED.into(),
            text: "unverified snapshot".into(),
            from_segment: seg.to_vec(),
            to_segment: seg.to_vec(),
            from_offset: 1,
            to_offset: 1,
            ..Default::default()
        }))
        .unwrap();
        old.sync().unwrap();
        drop(old);
        let seen = Seen {
            kind: PIPED.into(),
            ..seen(1, seg)
        };
        for (was, text) in [(LEGACY_PIPED, "observed bytes"), (PIPED, "")] {
            let mut log = TextLog::open(dir.path(), "t").unwrap();
            assert_eq!(log.piped().next().unwrap().0.kind, was);
            log.chunks(0, &[(seen.clone(), text.into())], ChunkMode::Backfill)
                .unwrap();
            log.sync().unwrap();
            drop(log);
            let reopened = TextLog::open(dir.path(), "t").unwrap();
            let expected = if text.is_empty() {
                vec![]
            } else {
                vec![(seen.clone(), text.to_string())]
            };
            assert_eq!(reopened.text(Vec::new(), 0).unwrap(), expected);
            assert_eq!(reopened.piped().cloned().collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn an_existing_archive_backfills_screen_snapshots_once_before_eviction() {
        let dir = tempfile::tempdir().expect("archive");
        let segment = Id::from_u128(1).to_bytes();
        let old = (seen(90, segment), "existing screen text".into());
        let mut initial = TextLog::open(dir.path(), "t").expect("text log");
        initial
            .chunks(0, std::slice::from_ref(&old), ChunkMode::Intact)
            .expect("old archive");
        initial.sync().expect("sync old archive");
        drop(initial);

        let screen = (
            Seen {
                kind: COMMAND_SCREEN.into(),
                to: Some((segment, 25)),
                ..seen(12, segment)
            },
            "build failure".into(),
        );
        let alternate = (
            Seen {
                kind: ALTERNATE_SCREEN.into(),
                ..seen(45, segment)
            },
            "editor contents".into(),
        );
        let visible = (
            Seen {
                kind: PRE_HOLD.into(),
                ..seen(46, segment)
            },
            "before hold".to_string(),
        );
        let replay = [
            visible.clone(),
            screen.clone(),
            alternate.clone(),
            alternate.clone(),
            old.clone(),
        ];
        for _ in 0..2 {
            let mut log = TextLog::open(dir.path(), "t").expect("text log");
            log.chunks(0, &replay, ChunkMode::Backfill)
                .expect("backfill");
            log.chunks(0, &replay, ChunkMode::Backfill)
                .expect("resume the same backfill");
            log.sync().expect("sync");
        }
        let expired = TextLog::open(dir.path(), "t").expect("text log");
        assert_eq!(
            expired.text(Vec::new(), 0).unwrap(),
            [old, visible, screen, alternate.clone(), alternate]
        );
        assert_eq!(expired.last_chunk.map(|(_, offset, _)| offset), Some(90));
    }

    #[test]
    fn an_intact_replay_counts_identical_chunks_instead_of_repeating_the_cut_frame() {
        let dir = tempfile::tempdir().unwrap();
        let all = vec![(seen(1, Id::from_u128(1).to_bytes()), "same".to_owned()); 3];
        let reopen = || TextLog::open(dir.path(), "t").unwrap();
        let mut log = reopen();
        log.chunks(0, &all[..2], ChunkMode::Intact).unwrap();
        log.sync().unwrap();
        for _ in 0..2 {
            let mut resumed = reopen();
            resumed.chunks(0, &all[..1], ChunkMode::Intact).unwrap();
            resumed.chunks(0, &all, ChunkMode::Intact).unwrap();
            resumed.sync().unwrap();
            assert_eq!(logged(dir.path()), all);
        }

        // The same words after a different cut may be distinct lines; the other two are not.
        let mut shifted = all.clone();
        shifted[0].0.first_unix_ns = 0;
        let mut resumed = reopen();
        resumed.chunks(0, &shifted, ChunkMode::Intact).unwrap();
        resumed.sync().unwrap();
        assert_eq!(logged(dir.path()), [&all[..], &shifted[..1]].concat());
    }

    #[test]
    fn an_alternate_screen_in_the_matching_prefix_consumes_only_one_occurrence() {
        let dir = tempfile::tempdir().unwrap();
        let frame = Id::from_u128(1).to_bytes();
        let mut screen = seen(1, frame);
        screen.kind = ALTERNATE_SCREEN.into();
        let a = (screen, "A".to_owned());
        let chunks = [a.clone(), (seen(1, frame), "B".to_owned()), a];
        let reopen = || TextLog::open(dir.path(), "t").unwrap();
        let mut log = reopen();
        log.chunks(0, &chunks[..2], ChunkMode::Intact).unwrap();
        log.sync().unwrap();
        let mut resumed = reopen();
        resumed.chunks(0, &chunks, ChunkMode::Intact).unwrap();
        resumed.sync().unwrap();
        assert_eq!(logged(dir.path()), chunks);
    }

    #[test]
    fn a_frame_whose_confirmation_was_lost_is_confirmed_and_not_logged_twice() {
        let dir = tempfile::tempdir().unwrap();
        let reopen = || TextLog::open(dir.path(), "t").unwrap();

        // The last complete frame survived, but its confirmation did not.
        let (all, before, _) = interrupted_before_sync(dir.path());
        let mut resumed = reopen();
        resumed.chunks(0, &all, ChunkMode::Intact).unwrap();
        resumed.sync().unwrap();
        assert_eq!(logged(dir.path()), all);
        let sidecar = fs::read(dir.path().join(CONFIRMED)).unwrap();
        assert_ne!(
            sidecar, before,
            "synced and vouched for before raw may expire"
        );
    }

    /// A log whose second frame is whole on disk while the sidecar confirms only the first:
    /// what a pass interrupted between its write and its sync leaves behind.
    fn interrupted_before_sync(dir: &Path) -> ([(Seen, String); 2], Vec<u8>, PathBuf) {
        let frame = Id::from_u128(1).to_bytes();
        let all = [
            (seen(1, frame), "first".to_owned()),
            (seen(2, frame), "second".to_owned()),
        ];
        let mut log = TextLog::open(dir, "t").unwrap();
        log.chunks(0, &all[..1], ChunkMode::Intact).unwrap();
        log.sync().unwrap();
        let before = fs::read(dir.join(CONFIRMED)).unwrap();
        log.chunks(0, &all, ChunkMode::Intact).unwrap();
        log.sync().unwrap();
        fs::write(dir.join(CONFIRMED), &before).unwrap();
        let seg = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "seg"))
            .unwrap();
        (all, before, seg)
    }

    #[test]
    fn recovered_text_that_cannot_be_synced_is_not_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let (all, before, seg) = interrupted_before_sync(dir.path());
        let mut resumed = TextLog::open(dir.path(), "t").unwrap();
        assert_eq!(
            resumed.text(vec![], 0).unwrap(),
            all,
            "complete frames are kept"
        );

        // The watermark written after the sidecar lets the raw this text came from expire,
        // so the sidecar may count only bytes this pass could put on disk.
        fs::remove_file(&seg).unwrap();
        assert!(resumed.sync().is_err(), "nothing was synced");
        let sidecar = dir.path().join(CONFIRMED);
        assert_eq!(
            fs::read(&sidecar).unwrap(),
            before,
            "the sidecar must not vouch for text that was never synced"
        );

        // Retention took the segment: its marker says so, and the next pass goes on.
        fs::write(seg.with_extension("expired"), []).unwrap();
        TextLog::open(dir.path(), "t").unwrap().sync().unwrap();
    }

    #[test]
    fn text_the_disk_did_not_take_is_given_up_and_logged_again() {
        let dir = tempfile::tempdir().unwrap();
        let (all, before, seg) = interrupted_before_sync(dir.path());
        let confirmed: BTreeMap<String, u64> = serde_json::from_slice(&before).unwrap();
        let id = seg.file_stem().unwrap().to_str().unwrap();
        take_back(&seg);
        assert_eq!(fs::metadata(&seg).unwrap().len(), confirmed[id]);
        let kept = TextLog::open(dir.path(), "t").unwrap().text(vec![], 0);
        let kept = kept.unwrap();
        assert!(!kept.is_empty() && all.starts_with(&kept) && kept.len() < all.len());

        // Of a segment nobody synced nothing is kept, and the log goes on without it.
        let dir = tempfile::tempdir().unwrap();
        let log = |log: &mut TextLog| log.chunks(0, &all, ChunkMode::Intact);
        let mut left = TextLog::open(dir.path(), "t").unwrap();
        log(&mut left).unwrap();
        let unsynced = left.leave().unwrap();
        let [seg] = &unsynced.segments[..] else {
            panic!("one segment")
        };
        take_back(seg);
        assert!(!seg.exists() && !seg.with_extension("idx").exists());
        let mut again = TextLog::open(dir.path(), "t").unwrap();
        assert!(again.text(vec![], 0).unwrap().is_empty());
        log(&mut again).unwrap();
        again.sync().unwrap();
        assert_eq!(again.text(vec![], 0).unwrap(), all);
    }

    #[test]
    fn recovered_text_is_confirmed_once_and_a_synced_log_is_left_alone() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let (_, before, _) = interrupted_before_sync(dir.path());
        let sidecar = dir.path().join(CONFIRMED);
        TextLog::open(dir.path(), "t").unwrap().sync().unwrap();
        assert_ne!(fs::read(&sidecar).unwrap(), before);

        // An idle recording costs no flush: nothing is synced, and the sidecar is not rewritten.
        let written = fs::metadata(&sidecar).unwrap().ino();
        TextLog::open(dir.path(), "t").unwrap().sync().unwrap();
        assert_eq!(fs::metadata(&sidecar).unwrap().ino(), written);
    }

    #[test]
    fn a_session_logs_each_chunk_once_and_so_does_a_replay() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (f1, f2) = (Id::from_u128(1).to_bytes(), Id::from_u128(2).to_bytes());
        // Three chunks cut while frame 1 rendered (one frame can commit many
        // chunks' lines), then two in frame 2.
        let mut chunks: Vec<(Seen, String)> =
            (0..3).map(|i| (seen(1, f1), format!("one {i}"))).collect();
        chunks.extend((0..2).map(|i| (seen(2, f2), format!("two {i}"))));
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        log.chunks(0, &chunks[..2], ChunkMode::Intact)
            .expect("as far as the session got");
        log.chunks(0, &chunks, ChunkMode::Intact)
            .expect("its whole list, later");
        log.sync().expect("sync");
        assert_eq!(logged(dir.path()), chunks, "each once");
        let archive = fs::read_dir(dir.path())
            .expect("archive directory")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|extension| extension == "seg"))
            .expect("archive segment");
        let ordinals: Vec<_> = Reader::open(&archive)
            .expect("read archive")
            .map(|payload| {
                let frame = ttx_frame::decode(&payload.expect("chunk frame")).expect("chunk");
                let Some(Body::Chunk(chunk)) = frame.body else {
                    panic!("archive frame must be a chunk");
                };
                chunk.ordinal
            })
            .collect();
        assert_eq!(ordinals, [0, 1, 2, 0, 1]);

        // A replay after expiry: frame 1 is before the last logged cut
        // frame and is skipped; what frame 2, the seam, holds already is not logged again.
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        log.chunks(0, &chunks, ChunkMode::AfterExpiry)
            .expect("replayed");
        log.sync().expect("sync");
        assert_eq!(logged(dir.path()), chunks);
    }

    #[test]
    fn expired_boundary_witnesses_retain_archived_command_bounds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (first, start, end) = (Id::from_u128(1), Id::from_u128(2), Id::from_u128(3));
        let mut entry = command(start, 1, "make");
        entry.output = OutputBounds::new(entry.start, entry.start, first, end);
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        log.records(&[], std::slice::from_ref(&entry))
            .expect("records");
        log.sync().expect("archive");
        drop(log);
        let log = TextLog::open(dir.path(), "t").expect("text log");
        for expired in [first, end] {
            assert_eq!(
                log.frozen(&[expired]).1.as_slice(),
                std::slice::from_ref(&entry)
            );
        }
    }

    #[test]
    fn only_a_command_screen_preserves_a_command_across_expired_output() {
        let dir = tempfile::tempdir().expect("archive");
        let [before, start, middle, end, after] = [1, 2, 3, 4, 5].map(Id::from_u128);
        let screen = command(start, 10, "build");
        let ordinary = command(start, 11, "list");
        let chunk = |at, kind: &str| {
            (
                Seen {
                    kind: kind.into(),
                    to: Some((end.to_bytes(), 48)),
                    ..seen(at, start.to_bytes())
                },
                "archived text".into(),
            )
        };
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        log.records(&[], &[screen.clone(), ordinary])
            .expect("commands");
        log.chunks(
            0,
            &[chunk(10, COMMAND_SCREEN), chunk(11, "committed")],
            ChunkMode::Intact,
        )
        .expect("archived output");
        log.sync().expect("sync");
        let log = TextLog::open(dir.path(), "t").expect("text log");

        assert_eq!(log.frozen(&[before, middle]).1, [screen]);
        assert!(log.frozen(&[before, after]).1.is_empty());
    }

    #[test]
    fn container_evidence_survives_raw_expiry_and_legacy_records_are_unlabeled() {
        let dir = tempfile::tempdir().unwrap();
        let segment = Id::from_u128(123);
        let mut tagged = command(segment, 1, "make");
        tagged.container = Some(format!("podman:{}", "e".repeat(64)));
        let legacy = command(segment, 2, "make");
        let mut log = TextLog::open(dir.path(), "t").unwrap();
        log.records(&[], &[tagged.clone(), legacy.clone()]).unwrap();
        log.sync().unwrap();
        drop(log);
        let log = TextLog::open(dir.path(), "t").unwrap();
        let mut commands = log.frozen(&[segment]).1;
        commands.sort_by_key(|row| row.start_ns);
        assert_eq!(commands, [tagged, legacy]);
    }

    #[test]
    fn frozen_records_are_the_last_logged_of_expired_segments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (old, kept) = (Id::from_u128(1), Id::from_u128(2));
        let submission = |segment, offset, text: &str| Submission {
            id: Id::from_parts(0, u128::from(offset)),
            at: Coord {
                segment,
                offset,
                byte: 3,
            },
            unix_ns: offset + 1,
            text: Some(text.into()),
            principal: Some("builder".into()),
        };
        let submitted = submission(old, 21, "make");
        let updated = submission(old, 21, "make all");
        let mut log = TextLog::open(dir.path(), "t").expect("text log");
        log.records(
            &[submitted, submission(kept, 42, "ls")],
            &[command(old, 1, "make"), command(kept, 5, "ls")],
        )
        .expect("records");
        // Changed: logged again, and the last one holds.
        log.records(
            std::slice::from_ref(&updated),
            &[command(old, 1, "make all")],
        )
        .expect("again");
        log.sync().expect("sync");
        let log = TextLog::open(dir.path(), "t").expect("text log");
        let (submissions, cmds) = log.frozen(&[old]);
        assert_eq!(submissions, [updated]);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text.as_deref(), Some("make all"));
    }
}
