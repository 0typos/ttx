//! Append-only evidence segments.
//!
//! A segment is one file belonging to one stream (a terminal, or the host's
//! process stream). It starts with a fixed header and is followed by frames,
//! each a little-endian length, a CRC-32C of the payload, and the payload.
//! Frames are opaque bytes here; the event encoding lives above this crate.
//!
//! The reader is truncation-tolerant: a file cut mid-frame by a crash yields
//! every complete frame before the cut and then a single
//! [`ReadError::Truncated`], so the writer can resume by truncating to that
//! offset. A CRC mismatch is reported as [`ReadError::Corrupt`] and reading
//! stops, because nothing after a corrupt frame can be trusted.

mod crc32c;

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;

use ttx_id::Id;

pub use crc32c::crc32c;

const MAGIC: &[u8; 6] = b"TTXSEG";
const VERSION: u16 = 1;
const HEADER_LEN: u64 = 6 + 2 + 16;
const FRAME_PREFIX_LEN: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("io error reading segment")]
    Io(#[from] io::Error),
    #[error("not a ttx segment (bad magic)")]
    BadMagic,
    #[error("unsupported segment version {0}")]
    UnsupportedVersion(u16),
    #[error("segment truncated at byte {offset}")]
    Truncated { offset: u64 },
    #[error("frame at byte {offset} failed its checksum")]
    Corrupt { offset: u64 },
}

#[derive(Debug)]
pub struct Writer {
    file: BufWriter<File>,
}

impl Writer {
    /// Creates a new segment for `stream`. Fails if the file already exists,
    /// because segments are never rewritten.
    pub fn create(path: &Path, stream: Id) -> io::Result<Writer> {
        let file = OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut file = BufWriter::new(file);
        file.write_all(MAGIC)?;
        file.write_all(&VERSION.to_le_bytes())?;
        file.write_all(&stream.to_bytes())?;
        Ok(Writer { file })
    }

    pub fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        let len = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame exceeds u32 length"))?;
        self.file.write_all(&len.to_le_bytes())?;
        self.file.write_all(&crc32c(payload).to_le_bytes())?;
        self.file.write_all(payload)
    }

    /// Flushes buffered frames and asks the OS to persist them.
    pub fn sync(&mut self) -> io::Result<()> {
        self.file.flush()?;
        self.file.get_ref().sync_data()
    }
}

pub struct Reader {
    stream: Id,
    file: BufReader<File>,
    offset: u64,
    done: bool,
}

impl Reader {
    pub fn open(path: &Path) -> Result<Reader, ReadError> {
        let mut file = BufReader::new(File::open(path)?);
        let mut magic = [0u8; 6];
        read_fully(&mut file, &mut magic).map_err(|_| ReadError::BadMagic)?;
        if &magic != MAGIC {
            return Err(ReadError::BadMagic);
        }
        let mut version = [0u8; 2];
        read_fully(&mut file, &mut version).map_err(|_| ReadError::Truncated { offset: 6 })?;
        let version = u16::from_le_bytes(version);
        if version != VERSION {
            return Err(ReadError::UnsupportedVersion(version));
        }
        let mut stream = [0u8; 16];
        read_fully(&mut file, &mut stream).map_err(|_| ReadError::Truncated { offset: 8 })?;
        Ok(Reader {
            stream: Id::from_bytes(stream),
            file,
            offset: HEADER_LEN,
            done: false,
        })
    }

    pub fn stream(&self) -> Id {
        self.stream
    }

    /// Byte offset of the next frame, or of the cut when truncated. This is
    /// where a resuming writer should truncate to.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    fn next_frame(&mut self) -> Option<Result<Vec<u8>, ReadError>> {
        if self.done {
            return None;
        }
        let frame_start = self.offset;
        let mut prefix = [0u8; FRAME_PREFIX_LEN];
        match read_fully(&mut self.file, &mut prefix) {
            Ok(0) => {
                self.done = true;
                return None;
            }
            Ok(_) => {}
            Err(Partial) => {
                return self.stop(ReadError::Truncated {
                    offset: frame_start,
                });
            }
        }
        let len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
        let expected = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
        let mut payload = vec![0u8; len];
        if read_fully(&mut self.file, &mut payload).is_err() {
            return self.stop(ReadError::Truncated {
                offset: frame_start,
            });
        }
        if crc32c(&payload) != expected {
            return self.stop(ReadError::Corrupt {
                offset: frame_start,
            });
        }
        self.offset = frame_start + FRAME_PREFIX_LEN as u64 + len as u64;
        Some(Ok(payload))
    }

    fn stop(&mut self, err: ReadError) -> Option<Result<Vec<u8>, ReadError>> {
        self.done = true;
        Some(Err(err))
    }
}

impl Iterator for Reader {
    type Item = Result<Vec<u8>, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_frame()
    }
}

struct Partial;

/// Reads exactly `buf.len()` bytes. Returns `Ok(0)` at a clean end of file
/// before any byte, `Ok(n)` when the buffer is full, and `Err(Partial)` when
/// the file ended part way through, which is how truncation shows up.
fn read_fully<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, Partial> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) if filled == 0 => return Ok(0),
            Ok(0) => return Err(Partial),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Partial),
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ttx-log-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn write_segment(path: &Path, frames: &[&[u8]]) -> Id {
        let stream = Id::from_parts(1_700_000_000_000, 42);
        let mut w = Writer::create(path, stream).unwrap();
        for f in frames {
            w.append(f).unwrap();
        }
        w.sync().unwrap();
        stream
    }

    fn collect(path: &Path) -> (Id, Vec<Result<Vec<u8>, ReadError>>) {
        let reader = Reader::open(path).unwrap();
        let stream = reader.stream();
        (stream, reader.collect())
    }

    #[test]
    fn frames_read_back_in_order_with_stream_id() {
        let path = temp_path("roundtrip.seg");
        let _ = fs::remove_file(&path);
        let frames: &[&[u8]] = &[b"first", b"", b"third frame with more bytes"];
        let stream = write_segment(&path, frames);
        let (read_stream, items) = collect(&path);
        assert_eq!(read_stream, stream);
        let payloads: Vec<Vec<u8>> = items.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(
            payloads,
            frames.iter().map(|f| f.to_vec()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn cut_mid_frame_yields_complete_frames_then_truncated_at_the_cut() {
        let path = temp_path("truncated.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"complete", b"this one is cut"]);
        let full_len = fs::metadata(&path).unwrap().len();
        let cut_at = full_len - 4;
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(cut_at)
            .unwrap();

        let mut reader = Reader::open(&path).unwrap();
        assert_eq!(reader.next().unwrap().unwrap(), b"complete");
        let second_frame_start = HEADER_LEN + FRAME_PREFIX_LEN as u64 + "complete".len() as u64;
        match reader.next() {
            Some(Err(ReadError::Truncated { offset })) => {
                assert_eq!(
                    offset, second_frame_start,
                    "truncation reported at the frame start"
                );
            }
            other => panic!("expected Truncated, got {other:?}"),
        }
        assert_eq!(
            reader.offset(),
            second_frame_start,
            "resume offset is the cut frame's start"
        );
        assert!(
            reader.next().is_none(),
            "reader stops after reporting truncation"
        );
    }

    #[test]
    fn cut_inside_frame_prefix_is_also_truncation() {
        let path = temp_path("prefix-cut.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"ok", b"gone"]);
        let full_len = fs::metadata(&path).unwrap().len();
        // Leave 3 bytes of the second frame's 8-byte prefix.
        let cut_at = full_len - ("gone".len() as u64 + 5);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(cut_at)
            .unwrap();
        let (_, items) = collect(&path);
        assert!(matches!(
            items.as_slice(),
            [Ok(_), Err(ReadError::Truncated { .. })]
        ));
    }

    #[test]
    fn flipped_payload_byte_is_reported_as_corrupt_and_stops_reading() {
        let path = temp_path("corrupt.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"good", b"bad", b"never seen"]);
        let mut bytes = fs::read(&path).unwrap();
        let second_payload = (HEADER_LEN as usize) + FRAME_PREFIX_LEN + 4 + FRAME_PREFIX_LEN;
        bytes[second_payload] ^= 0xff;
        fs::write(&path, &bytes).unwrap();
        let (_, items) = collect(&path);
        assert!(
            matches!(items.as_slice(), [Ok(_), Err(ReadError::Corrupt { .. })]),
            "corruption must stop the reader: {items:?}"
        );
    }

    #[test]
    fn foreign_file_is_rejected_by_magic() {
        let path = temp_path("foreign.seg");
        fs::write(&path, b"not a segment at all").unwrap();
        assert!(matches!(Reader::open(&path), Err(ReadError::BadMagic)));
    }

    #[test]
    fn segments_are_never_reopened_for_writing_by_create() {
        let path = temp_path("exists.seg");
        let _ = fs::remove_file(&path);
        write_segment(&path, &[b"x"]);
        let err = Writer::create(&path, Id::from_parts(0, 0)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }
}
