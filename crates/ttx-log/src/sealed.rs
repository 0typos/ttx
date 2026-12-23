//! A sealed segment: the bytes of a finished segment, in zstd blocks.
//!
//! A segment nothing writes to any more is rewritten once under its own name. The file
//! starts as a segment does, with version 2, and then holds the length of the bytes it
//! stands for, a table of blocks and the blocks, each an independent zstd frame of
//! [`BLOCK`] of those bytes. The bytes are the whole version 1 file, its header
//! included, so an offset into a segment means the same before and after: the search
//! index, receipts, ledgers and checkpoints hold such offsets and none is rewritten.
//!
//! Nothing here depends on what the filesystem does with the file.
//!
//! A run's ends are sealed by the same steps in a form of their own ([`ends`]).

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::piped::ENDS;
use crate::{MAGIC, Reader, Writer, crc32c};

pub(crate) mod ends;

/// The version a sealed segment's header carries.
pub(crate) const VERSION: u16 = 2;

/// Bytes of the segment one block stands for: a read from a cold offset decodes one.
const BLOCK: u32 = 256 << 10;

/// The zstd level: a segment is sealed once, in the background, and read at one speed
/// whatever it was written at.
const LEVEL: i32 = 19;

/// Magic, version and stream; then the length, the block size and the block count.
const FIXED: u64 = 6 + 2 + 16 + 8 + 4 + 4;

/// One table entry: a block's compressed length and the CRC-32C of those bytes.
const ENTRY: u64 = 8;

/// The largest segment sealed, and the most a sealed file may say it stands for: one
/// rotates at 64M, and is held in memory to be sealed. It bounds the table as well.
const MAX_SEALED: u64 = 256 << 20;

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Where one block lies in the file.
struct Block {
    at: u64,
    len: u32,
    crc: u32,
}

/// A sealed segment's bytes, read and sought as the segment it was.
pub(crate) struct Blocks {
    file: File,
    file_pos: u64,
    len: u64,
    block: u64,
    table: Vec<Block>,
    position: u64,
    decoder: zstd::bulk::Decompressor<'static>,
    packed: Vec<u8>,
    decoded: Vec<u8>,
    /// The block last decoded, by its number.
    held: Option<usize>,
}

impl Blocks {
    /// Read the header and table of `file`, which starts with a sealed segment's magic
    /// and version. No field is trusted: the length and block size are bounded before
    /// anything is sized by them, and the table must fill the file exactly.
    pub(crate) fn open(mut file: File) -> io::Result<Blocks> {
        let size = file.metadata()?.len();
        let mut fixed = [0u8; FIXED as usize];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut fixed)
            .map_err(|_| bad("sealed segment header cut short"))?;
        let len = u64::from_le_bytes(fixed[24..32].try_into().expect("eight bytes"));
        let block = u32::from_le_bytes(fixed[32..36].try_into().expect("four bytes"));
        let count = u32::from_le_bytes(fixed[36..40].try_into().expect("four bytes"));
        if block != BLOCK || len > MAX_SEALED {
            return Err(bad("sealed segment block size or length out of range"));
        }
        if u64::from(count) != len.div_ceil(u64::from(block)) {
            return Err(bad("sealed segment block count does not fit its length"));
        }
        let table_end = FIXED + u64::from(count) * ENTRY;
        let mut at = table_end;
        if at > size {
            return Err(bad("sealed segment table cut short"));
        }
        let mut raw = vec![0u8; (u64::from(count) * ENTRY) as usize];
        file.read_exact(&mut raw)?;
        let mut table = Vec::with_capacity(count as usize);
        for entry in raw.as_chunks::<{ ENTRY as usize }>().0 {
            let len = u32::from_le_bytes(entry[..4].try_into().expect("four bytes"));
            let crc = u32::from_le_bytes(entry[4..].try_into().expect("four bytes"));
            table.push(Block { at, len, crc });
            at += u64::from(len);
        }
        if at != size {
            return Err(bad("sealed segment blocks do not fill the file"));
        }
        Ok(Blocks {
            file,
            file_pos: table_end,
            len,
            block: u64::from(block),
            table,
            position: 0,
            decoder: zstd::bulk::Decompressor::new()?,
            packed: Vec::new(),
            decoded: Vec::new(),
            held: None,
        })
    }

    /// Decode block `n`, which must come out at exactly the length its place gives it.
    fn decode(&mut self, n: usize) -> io::Result<()> {
        let entry = &self.table[n];
        let want = (self.len - n as u64 * self.block).min(self.block) as usize;
        let packed_len = entry.len as usize;
        self.packed.resize(packed_len, 0);
        let need_seek = self.file_pos != entry.at;
        // Invalidate before I/O so a partial read or error never leaves file_pos stale.
        self.file_pos = u64::MAX;
        if need_seek {
            self.file.seek(SeekFrom::Start(entry.at))?;
        }
        self.file.read_exact(&mut self.packed)?;
        self.file_pos = entry.at + u64::from(entry.len);
        if crc32c(&self.packed) != entry.crc {
            self.held = None;
            return Err(bad("sealed segment block failed its checksum"));
        }
        self.decoded.clear();
        self.decoded.reserve(want);
        let got = self
            .decoder
            .decompress_to_buffer(&self.packed, &mut self.decoded)
            .map_err(|_| {
                self.held = None;
                bad("sealed segment block does not decode")
            })?;
        if got != want {
            self.held = None;
            return Err(bad("sealed segment block decodes to the wrong length"));
        }
        self.held = Some(n);
        Ok(())
    }
}

impl Read for Blocks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.position >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.position / self.block) as usize;
        if self.held != Some(n) {
            self.decode(n)?;
        }
        let from = (self.position % self.block) as usize;
        let take = buf.len().min(self.decoded.len() - from);
        buf[..take].copy_from_slice(&self.decoded[from..from + take]);
        self.position += take as u64;
        Ok(take)
    }
}

impl Seek for Blocks {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let position = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => self.len.checked_add_signed(by),
            SeekFrom::Current(by) => self.position.checked_add_signed(by),
        };
        self.position = position.ok_or_else(|| bad("seek before the start of a segment"))?;
        Ok(self.position)
    }
}

/// Whether the file at `path` is a run's ends, by its name: no segment has it.
fn is_ends(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == ENDS)
}

/// Whether `head`, the first bytes of a file, begin a sealed segment.
pub(crate) fn is_sealed(head: &[u8]) -> bool {
    head.len() >= 8 && &head[..6] == MAGIC && head[6..8] == VERSION.to_le_bytes()
}

/// The length of the segment at `path` as offsets into it count: the file's own length,
/// or what a sealed segment stands for. Use it wherever an offset is held against a
/// segment's size; what the file takes on disk is its metadata. For a run's ends, in
/// the same way, the bytes of its lines.
///
/// A final symlink is not followed and nothing but a regular file is read: the store's
/// names are not all the daemon's own.
pub fn logical_len(path: &Path) -> io::Result<u64> {
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(bad("not a regular segment"));
    }
    let mut head = [0u8; 32];
    let mut filled = 0;
    while filled < head.len() {
        match file.read(&mut head[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    if is_ends(path) {
        return Ok(ends::logical_len(&head[..filled], meta.len()));
    }
    let claimed = u64::from_le_bytes(head[24..].try_into().expect("eight bytes"));

    // A header that says more than a segment is ever sealed at is not believed: the
    // file is then no more than its own bytes.
    if filled == head.len() && is_sealed(&head) && claimed <= MAX_SEALED {
        return Ok(claimed);
    }
    Ok(meta.len())
}

/// A segment compressed beside the store and proven to read back the same, waiting to
/// take the segment's place. Dropped without [`commit`](Self::commit), it removes its file.
/// A run's ends are taken as a segment is.
#[derive(Debug)]
pub struct Sealing {
    temp: PathBuf,
    target: PathBuf,
    device: u64,
    inode: u64,
    len: u64,
    modified: SystemTime,
    /// The size of the sealed file.
    pub sealed_len: u64,
}

impl Sealing {
    /// Compress the segment at `path` into a file in `temp_dir`, which must be on the
    /// same filesystem. Nothing is put in place: that is [`commit`](Self::commit), under
    /// whatever lock keeps the segment from being expired or deleted meanwhile.
    ///
    /// `None`: the segment is left as it is, because it is sealed already, does not
    /// read clean to its end, is larger than one is ever written, or would not be smaller
    /// (for a run's ends, by a block of the disk).
    pub fn prepare(path: &Path, temp_dir: &Path) -> io::Result<Option<Sealing>> {
        // Not every directory sealed is the daemon's own: no final link is followed,
        // nothing waits on a pipe, and no more is read than a segment ever holds.
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > MAX_SEALED {
            return Ok(None);
        }
        let mut file = file.take(MAX_SEALED);
        // By its first bytes, before the rest is read: after a start every sealed
        // segment is asked once.
        let ends = is_ends(path);
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        (&mut file).take(32).read_to_end(&mut bytes)?;
        if is_sealed(&bytes) || (ends && ends::is_sealed(&bytes)) {
            return Ok(None);
        }
        file.read_to_end(&mut bytes)?;
        drop(file);

        // Validate the exact bytes read, as any reader would: a torn or damaged
        // segment keeps its evidence as it lies.
        let sealed = if ends {
            ends::pack(&bytes)?
        } else if valid_segment(&bytes) {
            Some(pack(&bytes)?).filter(|sealed| sealed.len() < bytes.len())
        } else {
            None
        };
        let Some(sealed) = sealed else {
            return Ok(None);
        };

        // A file of this name already there is another sealing's, or the segment
        // itself: it is not removed, and this one fails.
        let mut name = path
            .file_name()
            .ok_or_else(|| bad("segment has no name"))?
            .to_owned();
        // Every run's ends have one name: the run's own goes before it.
        if ends && let Some(run) = path.parent().and_then(Path::file_name) {
            name = [run, OsStr::new("-"), &name].into_iter().collect();
        }
        let temp = temp_dir.join(name);
        let mut out = scratch(&temp, &meta)?;
        let sealing = Sealing {
            temp,
            target: path.to_owned(),
            device: meta.dev(),
            inode: meta.ino(),
            len: meta.len(),
            modified: meta.modified()?,
            sealed_len: sealed.len() as u64,
        };
        out.write_all(&sealed)?;

        // Read back from the file itself before it may replace anything.
        let same = if ends {
            let mut back = Vec::with_capacity(sealed.len());
            out.seek(SeekFrom::Start(0))?;
            out.read_to_end(&mut back)?;
            ends::lines(back)? == bytes
        } else {
            reads_as(Blocks::open(out.try_clone()?)?, &bytes)?
        };
        if !same {
            return Err(bad("sealed segment does not read back as it was written"));
        }
        keep_identity(&out, &meta)?;
        out.sync_all()?;
        Ok(Some(sealing))
    }

    /// Write the segment at `path` anew with `payloads` for its frames, which are some of
    /// its own in their order and what the caller adds, sealed if it was. `reader` is what
    /// the caller read those frames with, and `read` what the file was before: one changed
    /// since is not replaced. Nothing is read of the segment here, so an error is one of
    /// writing.
    ///
    /// Unlike a sealing this moves offsets: only for a segment nothing holds one into.
    pub fn rewrite(
        path: &Path,
        read: &fs::Metadata,
        temp_dir: &Path,
        reader: &Reader,
        payloads: &[Vec<u8>],
    ) -> io::Result<Sealing> {
        let stream = reader.stream();
        let name = path.file_name().ok_or_else(|| bad("segment has no name"))?;
        let temp = temp_dir.join(name);
        let mut out = scratch(&temp, read)?;
        // From here a failure removes the file with this.
        let mut sealing = Sealing {
            temp,
            target: path.to_owned(),
            device: read.dev(),
            inode: read.ino(),
            len: read.len(),
            modified: read.modified()?,
            sealed_len: 0,
        };
        let mut writer = Writer::from_file(out.try_clone()?, stream)?;
        for payload in payloads {
            writer.append(payload)?;
        }
        writer.flush()?;
        drop(writer);

        if reader.sealed {
            let mut bytes = Vec::new();
            out.rewind()?;
            out.read_to_end(&mut bytes)?;
            let sealed = pack(&bytes)?;
            out.set_len(0)?;
            out.rewind()?;
            out.write_all(&sealed)?;
        }
        sealing.sealed_len = out.metadata()?.len();

        // Read back as any reader would before it may replace anything.
        let mut back = Reader::open(&sealing.temp).map_err(io::Error::other)?;
        let mut same = back.stream() == stream;
        for payload in payloads {
            same &= back
                .next()
                .is_some_and(|back| back.is_ok_and(|back| back == *payload));
        }
        if !same || back.next().is_some() {
            return Err(bad(
                "rewritten segment does not read back as it was written",
            ));
        }
        keep_identity(&out, read)?;
        out.sync_all()?;
        Ok(sealing)
    }

    /// The segment this would replace.
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// The segment's length as it was read.
    #[expect(
        clippy::len_without_is_empty,
        reason = "a segment read for sealing is never empty"
    )]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Put the sealed file in the segment's place, if the segment is still the file
    /// that was read: the same inode, length and time. `false`: it changed or went, and
    /// nothing was put anywhere.
    ///
    /// The caller answers for the segment having no writer: one that holds it open and
    /// idle is not seen here, and what it wrote afterwards would go to a file no name
    /// leads to.
    ///
    /// The daemon does append to a run's ends late, under the lock this takes for them.
    pub fn commit(self) -> io::Result<bool> {
        let _placing = is_ends(&self.target).then(ends::placing);
        let same = fs::symlink_metadata(&self.target).is_ok_and(|now| {
            now.is_file()
                && (now.dev(), now.ino()) == (self.device, self.inode)
                && now.len() == self.len
                && now.modified().is_ok_and(|at| at == self.modified)
        });
        if !same {
            return Ok(false);
        }
        // The directory is not synced, which callers do under a lock: after a crash
        // the name leads to one file or the other, whole, and both read the same.
        fs::rename(&self.temp, &self.target)?;
        Ok(true)
    }

    /// [`commit`](Self::commit) for a segment another process writes, in a directory it
    /// can change (the text log, which is the indexer's): no link is followed on the
    /// way there, the segment is the file that was read and nothing holds it open for
    /// writing, and the two files change places, so a segment removed meanwhile is not
    /// put back. `false`: it changed, went or is being written, and nothing was placed.
    ///
    /// It rests on a log opened again starting a new segment: what no writer holds now
    /// is not written again.
    pub fn commit_unwritten(self) -> io::Result<bool> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        let (Some(dir), Some(name)) = (self.target.parent(), self.target.file_name()) else {
            return Ok(false);
        };
        let c = |bytes: &[u8]| std::ffi::CString::new(bytes).map_err(io::Error::other);
        let (name, temp) = (c(name.as_bytes())?, c(self.temp.as_os_str().as_bytes())?);
        let dir = match crate::tombstone::open_unfollowed(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            dir => dir?,
        };
        // SAFETY: openat on our directory descriptor with a plain name.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::NotFound {
                Ok(false)
            } else {
                Err(e)
            };
        }
        // SAFETY: openat returned a fresh descriptor.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let now = file.metadata()?;
        let same = now.is_file()
            && (now.dev(), now.ino()) == (self.device, self.inode)
            && now.len() == self.len
            && now.modified().is_ok_and(|at| at == self.modified);

        // The lease lasts until `file` closes, past the exchange. It tells of a writer
        // there is; that none comes later rests on a segment only ever being created.
        if !same || !lease(&file)? {
            return Ok(false);
        }
        // SAFETY: renameat2 with NUL-terminated names and an open directory.
        let exchanged = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                temp.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        };
        match exchanged {
            0 => Ok(true),
            _ if io::Error::last_os_error().kind() == io::ErrorKind::NotFound => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Take a read lease on `file`, which the kernel grants only while nothing holds it
/// open for writing. `false`: something does. Held until `file` closes.
pub fn lease(file: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    // A lease broken while held is signalled, and the signal unhandled ends the
    // process: it is ignored, the lease being given up within the call that took it.
    static IGNORED: std::sync::Once = std::sync::Once::new();
    // SAFETY: a signal disposition, set once.
    IGNORED.call_once(|| unsafe {
        libc::signal(libc::SIGIO, libc::SIG_IGN);
    });
    // SAFETY: fcntl on an open descriptor.
    let taken = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) };
    match taken {
        0 => Ok(true),
        _ if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Whether nothing holds the segment at `path` open for writing, as far as can be told
/// from outside the lock: [`Sealing::commit_unwritten`] asks again, and it is there
/// that a filesystem with no leases is an error, so here it passes.
pub fn unwritten(path: &Path) -> bool {
    File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .is_ok_and(|file| lease(&file).unwrap_or(true))
}

impl Drop for Sealing {
    fn drop(&mut self) {
        // Gone already once committed.
        let _ = fs::remove_file(&self.temp);
    }
}

/// Write a sealed segment back as it was before it was sealed: the way back to a
/// binary that reads only version 1. Only with nothing else using the store. `false`:
/// the segment was not sealed.
pub fn unseal(path: &Path, temp_dir: &Path) -> io::Result<bool> {
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let mut bytes = Vec::new();
    if is_ends(path) {
        (&mut file).take(32).read_to_end(&mut bytes)?;
        if !ends::is_sealed(&bytes) {
            return Ok(false);
        }
        file.read_to_end(&mut bytes)?;
        bytes = ends::lines(bytes)?;
    } else {
        let mut head = [0u8; crate::HEADER_LEN as usize];
        file.read_exact(&mut head)?;
        if !is_sealed(&head) {
            crate::read_header(&mut &head[..]).map_err(io::Error::other)?;
            return Ok(false);
        }
        Blocks::open(file)?.read_to_end(&mut bytes)?;
        crate::read_header(&mut &bytes[..]).map_err(io::Error::other)?;
    }
    let name = path.file_name().ok_or_else(|| bad("segment has no name"))?;
    let temp = temp_dir.join(name);
    let mut out = scratch(&temp, &meta)?;
    let placed = out
        .write_all(&bytes)
        .and_then(|()| keep_identity(&out, &meta))
        .and_then(|()| out.sync_all())
        .and_then(|()| fs::rename(&temp, path));
    if placed.is_err() {
        let _ = fs::remove_file(&temp);
    }
    placed?;
    sync_parent(path)?;
    Ok(true)
}

/// Whether `sealed` reads as exactly `bytes`, a block at a time.
fn reads_as(mut sealed: Blocks, bytes: &[u8]) -> io::Result<bool> {
    let mut chunk = vec![0u8; (BLOCK as usize).min(bytes.len().max(1))];
    let mut left = bytes;
    loop {
        let n = sealed.read(&mut chunk)?;
        if n == 0 {
            return Ok(left.is_empty());
        }
        let Some(rest) = left.strip_prefix(&chunk[..n]) else {
            return Ok(false);
        };
        left = rest;
    }
}

/// Validate a whole v1 segment in memory, checking its header and every frame's length
/// and CRC-32C with no per-frame allocations.
fn valid_segment(bytes: &[u8]) -> bool {
    let mut cursor = bytes;
    if crate::read_header(&mut cursor).is_err() {
        return false;
    }
    while !cursor.is_empty() {
        let Some((prefix, rest)) = cursor.split_at_checked(crate::FRAME_PREFIX_LEN) else {
            return false;
        };
        let len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        if len > crate::MAX_FRAME_LEN {
            return false;
        }
        let expected = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
        let Some((payload, tail)) = rest.split_at_checked(len as usize) else {
            return false;
        };
        if crc32c(payload) != expected {
            return false;
        }
        cursor = tail;
    }
    true
}

/// `bytes`, a whole segment, as a sealed segment's file.
fn pack(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let block_size = BLOCK as usize;
    let count = bytes.len().div_ceil(block_size);
    let table_offset = FIXED as usize;
    let data_offset = table_offset + count * ENTRY as usize;
    let mut sealed = Vec::with_capacity(data_offset + bytes.len() / 2);
    sealed.extend_from_slice(MAGIC);
    sealed.extend_from_slice(&VERSION.to_le_bytes());
    sealed.extend_from_slice(
        bytes
            .get(8..24)
            .ok_or_else(|| bad("segment has no header"))?,
    );
    sealed.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    sealed.extend_from_slice(&BLOCK.to_le_bytes());
    sealed.extend_from_slice(&(count as u32).to_le_bytes());
    sealed.resize(data_offset, 0);

    let mut encoder = zstd::bulk::Compressor::new(LEVEL)?;
    let mut scratch = Vec::with_capacity(zstd::zstd_safe::compress_bound(block_size));
    for (idx, block) in bytes.chunks(block_size).enumerate() {
        scratch.clear();
        encoder.compress_to_buffer(block, &mut scratch)?;
        let entry_at = table_offset + idx * ENTRY as usize;
        sealed[entry_at..entry_at + 4].copy_from_slice(&(scratch.len() as u32).to_le_bytes());
        sealed[entry_at + 4..entry_at + 8].copy_from_slice(&crc32c(&scratch).to_le_bytes());
        sealed.extend_from_slice(&scratch);
    }
    Ok(sealed)
}

/// A new file at `temp` with the mode of the segment it will replace, from its first
/// byte. It fails where a file of that name is: nothing here removes one it did not make.
fn scratch(temp: &Path, meta: &fs::Metadata) -> io::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(meta.mode() & 0o7777)
        .open(temp)
}

/// Give `file` the owner and modification time of the segment it replaces: retention
/// orders by that time, and a client opens a replay's segment itself.
fn keep_identity(file: &File, meta: &fs::Metadata) -> io::Result<()> {
    let now = file.metadata()?;
    if (now.uid(), now.gid()) != (meta.uid(), meta.gid()) {
        fchown(file, Some(meta.uid()), Some(meta.gid()))?;
    }
    file.set_modified(meta.modified()?)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(dir) => File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReadError;
    use std::os::unix::fs::PermissionsExt;
    use ttx_id::Id;

    /// A segment of frames that do not compress to nothing, over several blocks, and
    /// the offset each frame starts at.
    fn segment(path: &Path, frames: usize) -> Vec<(u64, Vec<u8>)> {
        let mut writer = Writer::create(path, Id::now()).expect("create");
        let mut written = Vec::new();
        let mut seed = 0x9E37_79B9_u32;
        for n in 0..frames {
            let mut payload = format!("frame {n} ").into_bytes();
            for _ in 0..(n % 7) * 900 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                payload.push(b'a' + (seed >> 24) as u8 % 6);
            }
            written.push((writer.position(), payload.clone()));
            writer.append(&payload).expect("append");
        }
        writer.sync().expect("sync");
        written
    }

    fn frames(path: &Path, from: u64) -> Vec<Vec<u8>> {
        Reader::open_at(path, from)
            .expect("open")
            .collect::<Result<_, _>>()
            .expect("frames")
    }

    #[test]
    fn a_sealed_segment_reads_as_it_did_from_any_offset_and_unseals_to_the_same_bytes() {
        let dir = tempfile::tempdir().expect("dir");
        let temp = tempfile::tempdir_in(dir.path()).expect("temp");
        let path = dir.path().join("a.seg");
        let written = segment(&path, 400);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("mode");
        let before = fs::read(&path).expect("read");
        assert!(before.len() > 3 * BLOCK as usize, "several blocks");
        let modified = fs::metadata(&path).expect("meta").modified().expect("time");

        let sealing = Sealing::prepare(&path, temp.path())
            .expect("prepare")
            .expect("sealable");
        assert!(sealing.sealed_len < before.len() as u64);
        assert!(sealing.commit().expect("commit"));

        let meta = fs::metadata(&path).expect("meta");
        assert!(meta.len() < before.len() as u64);
        assert_eq!(meta.modified().expect("time"), modified);
        assert_eq!(meta.mode() & 0o7777, 0o640);
        assert_eq!(logical_len(&path).expect("length"), before.len() as u64);
        for at in [0, 1, 57, 200, 399] {
            let want: Vec<_> = written[at..].iter().map(|(_, p)| p.clone()).collect();
            assert_eq!(frames(&path, written[at].0), want, "from frame {at}");
        }
        let bounded: Vec<_> = Reader::open_bounded(&path, written[10].0)
            .expect("open")
            .collect::<Result<_, _>>()
            .expect("frames");
        assert_eq!(bounded.len(), 10);
        assert!(
            Sealing::prepare(&path, temp.path())
                .expect("prepare")
                .is_none(),
            "sealed once"
        );

        assert!(unseal(&path, temp.path()).expect("unseal"));
        assert_eq!(fs::read(&path).expect("read"), before);
        assert!(!unseal(&path, temp.path()).expect("unseal"));
        assert_eq!(fs::read_dir(temp.path()).expect("list").count(), 0);
    }

    #[test]
    fn a_segment_another_writes_is_sealed_only_once_no_writer_holds_it() {
        let dir = tempfile::tempdir().expect("dir");
        let temp = tempfile::tempdir_in(dir.path()).expect("temp");
        let log = dir.path().join("log");
        fs::create_dir(&log).expect("log");
        let path = log.join("a.seg");
        segment(&path, 200);
        let plain = fs::read(&path).expect("read");
        let prepare = || {
            Sealing::prepare(&path, temp.path())
                .expect("prepare")
                .expect("worth it")
        };

        let writer = File::options().append(true).open(&path).expect("writer");
        assert!(!unwritten(&path));
        assert!(!prepare().commit_unwritten().expect("commit"));
        assert_eq!(fs::read(&path).expect("read"), plain, "left to its writer");
        drop(writer);

        // The directory swapped for a link to another holding the same file.
        let (aside, other) = (dir.path().join("aside"), dir.path().join("other"));
        fs::create_dir(&other).expect("other");
        fs::hard_link(&path, other.join("a.seg")).expect("link");
        let sealing = prepare();
        fs::rename(&log, &aside).expect("aside");
        std::os::unix::fs::symlink(&other, &log).expect("swap");
        assert!(sealing.commit_unwritten().is_err(), "no link is followed");
        assert_eq!(fs::read(other.join("a.seg")).expect("read"), plain);
        fs::remove_file(&log).expect("unswap");
        fs::rename(&aside, &log).expect("back");

        // A link or a pipe under a segment's name is not read, nor waited on.
        let (link, pipe) = (log.join("link.seg"), log.join("pipe.seg"));
        std::os::unix::fs::symlink(&path, &link).expect("link");
        let name = std::ffi::CString::new(pipe.to_str().expect("utf-8")).expect("name");
        // SAFETY: mkfifo with a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(Sealing::prepare(&link, temp.path()).is_err());
        assert!(
            Sealing::prepare(&pipe, temp.path())
                .expect("prepare")
                .is_none()
        );

        // Removed after it was read: not put back.
        let sealing = prepare();
        fs::rename(&path, log.join("gone")).expect("remove");
        assert!(!sealing.commit_unwritten().expect("commit"));
        assert!(!path.exists());
        fs::rename(log.join("gone"), &path).expect("back");

        assert!(unwritten(&path));
        assert!(prepare().commit_unwritten().expect("commit"));
        assert!(fs::metadata(&path).expect("meta").len() < plain.len() as u64);
        assert_eq!(frames(&path, 0).len(), 200);
        assert_eq!(fs::read_dir(temp.path()).expect("list").count(), 0);
    }

    #[test]
    fn a_segment_that_is_torn_tiny_or_changed_is_left_as_it_lies() {
        let dir = tempfile::tempdir().expect("dir");
        let temp = tempfile::tempdir_in(dir.path()).expect("temp");

        let torn = dir.path().join("torn.seg");
        segment(&torn, 200);
        let mut bytes = fs::read(&torn).expect("read");
        bytes.truncate(bytes.len() - 3);
        fs::write(&torn, &bytes).expect("write");
        assert!(
            Sealing::prepare(&torn, temp.path())
                .expect("prepare")
                .is_none()
        );

        let tiny = dir.path().join("tiny.seg");
        segment(&tiny, 1);
        assert!(
            Sealing::prepare(&tiny, temp.path())
                .expect("prepare")
                .is_none()
        );

        // Replaced between the reading and the putting in place: not the file read.
        let changed = dir.path().join("changed.seg");
        segment(&changed, 200);
        let sealing = Sealing::prepare(&changed, temp.path())
            .expect("prepare")
            .expect("sealable");
        let kept = fs::read(&changed).expect("read");
        fs::remove_file(&changed).expect("remove");
        fs::write(&changed, &kept).expect("write");
        assert!(!sealing.commit().expect("commit"));
        assert_eq!(fs::read(&changed).expect("read"), kept);

        // Gone, as an expiry leaves it: nothing comes back.
        let gone = dir.path().join("gone.seg");
        segment(&gone, 200);
        let sealing = Sealing::prepare(&gone, temp.path())
            .expect("prepare")
            .expect("sealable");
        fs::remove_file(&gone).expect("remove");
        assert!(!sealing.commit().expect("commit"));
        assert!(!gone.exists());
        assert_eq!(fs::read_dir(temp.path()).expect("list").count(), 0);
    }

    #[test]
    fn damage_in_a_sealed_segment_is_corruption_and_never_a_writer_at_work() {
        let dir = tempfile::tempdir().expect("dir");
        let temp = tempfile::tempdir_in(dir.path()).expect("temp");
        let path = dir.path().join("a.seg");
        let written = segment(&path, 400);
        let sealing = Sealing::prepare(&path, temp.path())
            .expect("prepare")
            .expect("sealable");
        assert!(sealing.commit().expect("commit"));
        let sealed = fs::read(&path).expect("read");

        // One byte of the last block: every frame before it still reads.
        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        fs::write(&path, &flipped).expect("write");
        let mut reader = Reader::open(&path).expect("open");
        let read: Vec<_> = reader.by_ref().collect();
        assert!(read.len() > written.len() / 2);
        assert!(matches!(read.last(), Some(Err(ReadError::Corrupt { .. }))));

        // Cut short, or with a header that lies: refused at open.
        fs::write(&path, &sealed[..sealed.len() - 9]).expect("write");
        assert!(matches!(
            Reader::open(&path),
            Err(ReadError::Corrupt { offset: 0 })
        ));
        for (field, value) in [(32..36, 1u64), (24..32, MAX_SEALED + 1)] {
            let mut lying = sealed.clone();
            let width = field.len();
            lying[field].copy_from_slice(&value.to_le_bytes()[..width]);
            fs::write(&path, &lying).expect("write");
            assert!(matches!(
                Reader::open(&path),
                Err(ReadError::Corrupt { offset: 0 })
            ));
        }

        // Sealed bytes that end inside a frame, which sealing never writes: still not
        // `Truncated`, which a caller would wait on.
        let plain = dir.path().join("plain.seg");
        segment(&plain, 40);
        let mut torn = fs::read(&plain).expect("read");
        torn.truncate(torn.len() - 3);
        fs::write(&path, pack(&torn).expect("pack")).expect("write");
        let read: Vec<_> = Reader::open(&path).expect("open").collect();
        assert_eq!(read.len(), 40);
        assert!(matches!(read.last(), Some(Err(ReadError::Corrupt { .. }))));
    }

    #[test]
    fn a_sealing_never_removes_a_file_it_did_not_make() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("a.seg");
        segment(&path, 200);
        let before = fs::read(&path).expect("read");

        // Its own directory as the scratch one: the name there is the segment.
        assert!(Sealing::prepare(&path, dir.path()).is_err());
        assert_eq!(fs::read(&path).expect("read"), before);

        // Another sealing's file of the same name is left to it.
        let temp = tempfile::tempdir_in(dir.path()).expect("temp");
        let first = Sealing::prepare(&path, temp.path())
            .expect("prepare")
            .expect("sealable");
        assert!(Sealing::prepare(&path, temp.path()).is_err());
        assert!(first.commit().expect("commit"));
        assert_eq!(logical_len(&path).expect("length"), before.len() as u64);
    }
}
