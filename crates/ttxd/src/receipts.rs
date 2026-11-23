//! Output locations written before the BPF ring acknowledges the output.
//! After SIGKILL, segment CRCs distinguish retained frames from buffered loss.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

use ttx_frame::v1::frame::Body;
use ttx_id::Id;
use ttx_log::tombstone::{expired_marker, is_tombstoned};

const MAGIC: &[u8; 8] = b"TTXRCPT1";
const HEADER: u64 = 36;
const RECORD: usize = 60;

/// Read-only view of the byte ring's consumer position.
#[derive(Debug)]
pub struct Cursor(NonNull<AtomicUsize>);

impl Cursor {
    pub fn map(fd: RawFd) -> io::Result<Self> {
        Self::map_at(fd, 0)
    }

    fn map_at(fd: RawFd, offset: libc::off_t) -> io::Result<Self> {
        // SAFETY: the first two ring pages hold aligned native cursors.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size_of::<AtomicUsize>(),
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(NonNull::new(ptr.cast()).expect("non-null mmap")))
    }

    pub fn read(&self) -> u64 {
        // SAFETY: the mapped cursor is live and Aya publishes it atomically.
        unsafe { self.0.as_ref() }.load(Ordering::Acquire) as u64
    }
}

#[derive(Debug)]
pub struct RingPositions {
    pub consumer: Cursor,
    pub producer: Cursor,
}

impl RingPositions {
    pub fn map(fd: RawFd) -> io::Result<Self> {
        // SAFETY: sysconf with the Linux page size selector.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            consumer: Cursor::map(fd)?,
            producer: Cursor::map_at(fd, page)?,
        })
    }
}

impl Drop for Cursor {
    fn drop(&mut self) {
        // SAFETY: munmap the range owned by this Cursor.
        unsafe { libc::munmap(self.0.as_ptr().cast(), size_of::<AtomicUsize>()) };
    }
}

#[derive(Clone, Copy)]
struct Receipt {
    cursor: u64,
    terminal: Id,
    segment: Id,
    offset: u64,
    len: u64,
}

impl Receipt {
    fn encode(self) -> [u8; RECORD] {
        let mut buf = [0; RECORD];
        buf[..8].copy_from_slice(&self.cursor.to_le_bytes());
        buf[8..24].copy_from_slice(&self.terminal.to_bytes());
        buf[24..40].copy_from_slice(&self.segment.to_bytes());
        buf[40..48].copy_from_slice(&self.offset.to_le_bytes());
        buf[48..56].copy_from_slice(&self.len.to_le_bytes());
        let crc = ttx_log::crc32c(&buf[..56]);
        buf[56..].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    fn decode(buf: &[u8; RECORD]) -> io::Result<Self> {
        let word = |at| u64::from_le_bytes(buf[at..at + 8].try_into().expect("receipt word"));
        let id = |at| Id::from_bytes(buf[at..at + 16].try_into().expect("receipt id"));
        if buf[56..] != ttx_log::crc32c(&buf[..56]).to_le_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "damaged output receipt",
            ));
        }
        Ok(Self {
            cursor: word(0),
            terminal: id(8),
            segment: id(24),
            offset: word(40),
            len: word(48),
        })
    }

    fn retained(self, root: &Path) -> io::Result<bool> {
        // An output discarded at a metadata gap has no segment locator.
        if self.segment == Id::from_u128(0) {
            return Ok(false);
        }
        let dir = root.join("terminals").join(self.terminal.to_string());
        let path = dir.join(format!("{}.seg", self.segment));
        // Don't count intentional removal or resurrect that output from the ring.
        if is_tombstoned(&dir) || expired_marker(&path).exists() {
            return Ok(true);
        }
        let mut reader = match ttx_log::Reader::open_at(&path, self.offset) {
            Ok(reader) => reader,
            Err(ttx_log::ReadError::Io(error)) if error.kind() != io::ErrorKind::NotFound => {
                return Err(error);
            }
            Err(_) => return Ok(false),
        };
        if reader.stream() != self.segment || reader.offset() != self.offset {
            return Ok(false);
        }
        let output = match reader.next() {
            Some(Ok(payload)) => ttx_frame::decode(&payload).ok(),
            Some(Err(ttx_log::ReadError::Io(error))) => return Err(error),
            _ => None,
        };
        Ok(matches!(output.and_then(|f| f.body),
            Some(Body::Output(output)) if output.data.len() as u64 == self.len))
    }
}

#[derive(Debug, Default)]
pub struct Loss {
    pub window: Option<Id>,
    pub bytes: u64,
    pub terminals: HashSet<Id>,
    pub duplicate: Option<u64>,
    pub kernel: Option<(u32, u64)>,
    pub kernel_base: u64,
}

pub struct Receipts {
    file: File,
    cursor: Cursor,
    last_cursor: Option<u64>,
    window: Id,
}

impl Receipts {
    pub fn start(path: &Path, map_id: u32, cursor: Cursor, kernel_base: u64) -> io::Result<Self> {
        let window = Id::try_now()?;
        let mut file = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        let mut header = [0; HEADER as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&map_id.to_le_bytes());
        header[12..28].copy_from_slice(&window.to_bytes());
        header[28..].copy_from_slice(&kernel_base.to_le_bytes());
        file.write_all(&header)?;
        Ok(Self {
            file,
            cursor,
            last_cursor: None,
            window,
        })
    }

    pub fn record(&mut self, terminal: Id, segment: Id, offset: u64, len: usize) -> io::Result<()> {
        let cursor = self.cursor.read();
        if self.last_cursor == Some(cursor) {
            return Err(io::Error::other(
                "retried output that already has a receipt",
            ));
        }
        let record = Receipt {
            cursor,
            terminal,
            segment,
            offset,
            len: len as u64,
        };
        self.file.write_all(&record.encode())?;
        self.last_cursor = Some(cursor);
        Ok(())
    }

    pub fn current_is_recorded(&self) -> bool {
        self.last_cursor == Some(self.cursor.read())
    }

    pub fn window(&self) -> Id {
        self.window
    }

    pub fn checkpoint(&mut self) -> io::Result<()> {
        let window = Id::try_now()?;
        self.file.set_len(HEADER)?;
        self.file.write_all_at(&window.to_bytes(), 12)?;
        self.file.seek(SeekFrom::Start(HEADER))?;
        self.last_cursor = None;
        self.window = window;
        Ok(())
    }

    pub fn pending_loss(&self, root: &Path) -> io::Result<Loss> {
        read_loss(BufReader::new(&self.file), root, self.cursor.read(), None)
    }
}

pub fn recover(path: &Path, root: &Path, map_id: u32, consumer: u64) -> io::Result<Loss> {
    match File::open(path) {
        Ok(file) => read_loss(BufReader::new(file), root, consumer, Some(map_id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Loss::default()),
        Err(error) => Err(error),
    }
}

fn read_loss(
    mut fd: impl Read + Seek,
    root: &Path,
    consumer: u64,
    map_id: Option<u32>,
) -> io::Result<Loss> {
    fd.seek(SeekFrom::Start(0))?;
    let mut header = [0; HEADER as usize];
    match fd.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(Loss::default()),
        Err(error) => return Err(error),
    }
    if &header[..8] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown output receipt format",
        ));
    }
    if map_id.is_some_and(|map| header[8..12] != map.to_le_bytes()) {
        return Ok(Loss::default());
    }
    let mut loss = Loss {
        window: Some(Id::from_bytes(
            header[12..28].try_into().expect("receipt window id"),
        )),
        kernel_base: u64::from_le_bytes(header[28..].try_into().expect("kernel baseline")),
        ..Loss::default()
    };
    let mut buf = [0; RECORD];
    loop {
        match fd.read_exact(&mut buf) {
            Ok(()) => {}
            // A trailing partial receipt supplies no count.
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(loss),
            Err(error) => return Err(error),
        }
        let receipt = Receipt::decode(&buf)?;
        if receipt.cursor <= consumer && receipt.retained(root)? {
            if receipt.cursor == consumer {
                loss.duplicate = Some(receipt.cursor);
            }
        } else if receipt.cursor < consumer {
            loss.bytes = loss.bytes.saturating_add(receipt.len);
            if receipt.terminal != Id::from_u128(0) {
                loss.terminals.insert(receipt.terminal);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ttx_frame::v1;

    #[test]
    fn a_discard_receipt_counts_only_after_the_ring_acknowledges_it() {
        let root = tempfile::tempdir().expect("store");
        let saved = Id::from_u128(1);
        let terminal = Id::from_u128(2);
        let mut journal = MAGIC.to_vec();
        journal.extend(9_u32.to_le_bytes());
        journal.extend(saved.to_bytes());
        journal.extend(0_u64.to_le_bytes());
        journal.extend(
            Receipt {
                cursor: 128,
                terminal,
                segment: Id::from_u128(0),
                offset: 0,
                len: 21,
            }
            .encode(),
        );
        let read = |pos| {
            read_loss(io::Cursor::new(&journal), root.path(), pos, Some(9)).expect("receipts")
        };
        assert_eq!(read(128).bytes, 0);
        assert_eq!(read(208).bytes, 21);
        assert_eq!(read(208).terminals, HashSet::from([terminal]));
    }

    #[test]
    fn only_missing_acknowledged_output_counts_and_retained_unread_output_is_skipped() {
        let root = tempfile::tempdir().expect("store");
        let terminal = Id::from_u128(1);
        let segment = Id::from_u128(2);
        let window = Id::from_u128(3);
        let dir = root.path().join("terminals").join(terminal.to_string());
        std::fs::create_dir_all(&dir).expect("recording");
        let path = dir.join(format!("{segment}.seg"));
        let mut writer = ttx_log::Writer::create(&path, segment).expect("segment");
        let output = ttx_frame::encode(&v1::Frame {
            body: Some(Body::Output(v1::Output {
                data: b"text".to_vec(),
                ..Default::default()
            })),
            ..Default::default()
        });
        let first = writer.position();
        writer.append(&output).expect("first frame");
        let second = writer.position();
        writer.append(&output).expect("second frame");
        let missing = writer.position();
        writer.sync().expect("flush");

        let mut journal = MAGIC.to_vec();
        journal.extend(11_u32.to_le_bytes());
        journal.extend(window.to_bytes());
        journal.extend(50_u64.to_le_bytes());
        for (cursor, offset) in [(0, first), (80, missing), (160, second)] {
            journal.extend(
                Receipt {
                    cursor,
                    terminal,
                    segment,
                    offset,
                    len: 4,
                }
                .encode(),
            );
        }
        journal.extend([13, 14]); // Interrupted before the final receipt completed.
        let read = |map, consumer| {
            read_loss(io::Cursor::new(&journal), root.path(), consumer, Some(map)).expect("recover")
        };
        let loss = read(11, 160);
        assert_eq!(loss.window, Some(window));
        assert_eq!(loss.kernel_base, 50);
        assert_eq!(loss.bytes, 4);
        assert_eq!(loss.terminals, HashSet::from([terminal]));
        assert_eq!(loss.duplicate, Some(160));
        assert_eq!(
            read(11, 80).bytes,
            0,
            "the ring still has the missing frame"
        );
        assert_eq!(
            read(12, 160).window,
            None,
            "another ring has unrelated offsets"
        );

        std::fs::write(expired_marker(&path), b"retention").expect("mark expired");
        std::fs::remove_file(&path).expect("evict");
        let loss = read(11, 160);
        assert_eq!(loss.bytes, 0);
        assert_eq!(
            loss.duplicate,
            Some(160),
            "intentional removal must stay removed"
        );
    }
}
