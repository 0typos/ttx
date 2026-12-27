use super::*;
use crate::ring::{BUSY, DISCARD};
use std::fs::File;
use std::os::unix::fs::FileExt;

struct Fixture {
    file: File,
    page: usize,
}

impl Fixture {
    fn new(from: usize, to: usize) -> Self {
        let file = tempfile::tempfile().unwrap();
        let page = page_size().unwrap();
        file.set_len((4 * page) as u64).unwrap();
        file.write_all_at(&from.to_ne_bytes(), 0).unwrap();
        file.write_all_at(&to.to_ne_bytes(), page as u64).unwrap();
        Self { file, page }
    }

    fn put(&self, pos: usize, word: u32, bytes: &[u8]) {
        let offset = (self.page * 2 + pos % self.page) as u64;
        self.file.write_all_at(&word.to_ne_bytes(), offset).unwrap();
        self.file.write_all_at(bytes, offset + 8).unwrap();
    }

    fn read(&self) -> Reader {
        // SAFETY: This test owns the four pages, populates before mapping
        // and runs one consumer at a time.
        unsafe { Reader::map(&self.file, self.page as u32) }.unwrap()
    }

    fn consumer(&self) -> usize {
        let mut bytes = [0; size_of::<usize>()];
        self.file.read_exact_at(&mut bytes, 0).unwrap();
        usize::from_ne_bytes(bytes)
    }
}

#[test]
fn lookahead_is_borrowed_and_only_explicit_publish_acknowledges() {
    let f = Fixture::new(0, 48);
    f.put(0, 5, b"first");
    f.put(16, 6, b"second");
    f.put(32, BUSY | 4, b"");
    let mut reader = f.read();
    let first = reader.read().unwrap().unwrap();
    let second = first.adjacent().unwrap().unwrap();
    assert_eq!(first.data(), b"first");
    assert_eq!(second.data(), b"second");
    assert!(second.adjacent().unwrap().is_none());
    assert_eq!(reader.position(), 0);
    second.consume();
    first.consume();
    assert_eq!(reader.position(), 32);
    assert_eq!(f.consumer(), 0);
    reader.rewind();
    assert_eq!(reader.read().unwrap().unwrap().position(), 0);
    reader.read().unwrap().unwrap().consume();
    drop(reader);
    assert_eq!(f.consumer(), 0);

    let mut reader = f.read();
    reader
        .read()
        .unwrap()
        .unwrap()
        .adjacent()
        .unwrap()
        .unwrap()
        .consume();
    reader.publish();
    assert_eq!(f.consumer(), 32);
    assert_eq!(reader.published(), 32);
    assert!(reader.read().unwrap().is_none());
    reader.publish();
    assert_eq!(f.consumer(), 32);
}

#[test]
fn refresh_at_the_boundary_and_recheck_each_busy_commit() {
    let f = Fixture::new(0, 16);
    f.put(0, 1, b"x");
    let mut reader = f.read();
    let first = reader.read().unwrap().unwrap();
    assert!(first.adjacent().unwrap().is_none());
    f.put(16, BUSY | 1, b"");
    f.file
        .write_all_at(&32usize.to_ne_bytes(), f.page as u64)
        .unwrap();
    assert!(first.adjacent().unwrap().is_none());
    f.put(16, 1, b"y");
    assert_eq!(first.adjacent().unwrap().unwrap().data(), b"y");
    first.consume();
    reader.publish();
    assert_eq!(reader.read().unwrap().unwrap().data(), b"y");
    reader.read().unwrap().unwrap().consume();
    reader.rewind();
    assert_eq!(reader.read().unwrap().unwrap().data(), b"y");
}

#[test]
fn discards_break_adjacency_and_empty_records_are_real() {
    let f = Fixture::new(0, 32);
    f.put(0, 0, b"");
    f.put(8, DISCARD | 3, b"bad");
    f.put(24, 0, b"");
    let mut r = f.read();
    let first = r.read().unwrap().unwrap();
    assert!(first.data().is_empty());
    assert!(first.adjacent().unwrap().is_none());
    first.consume();
    assert_eq!(r.read().unwrap().unwrap().position(), 24);
    r.publish();
    assert_eq!(f.consumer(), 24);
}

#[test]
fn crossing_the_mapping_and_native_word_boundary() {
    let start = usize::MAX - 7;
    let f = Fixture::new(start, 8);
    f.put(start, 7, b"wrapped");
    let mut reader = f.read();
    let record = reader.read().unwrap().unwrap();
    assert_eq!(record.position(), start as u64);
    assert_eq!(record.data(), b"wrapped");
    record.consume();
    assert!(reader.read().unwrap().is_none());
    reader.publish();
    assert_eq!(f.consumer(), 8);
}

#[test]
fn errors_do_not_acknowledge_unknown_records() {
    let f = Fixture::new(0, 24);
    f.put(0, 1, b"a");
    f.put(16, 1, b"b");
    let mut r = f.read();
    r.read().unwrap().unwrap().consume();
    assert_eq!(r.read().unwrap_err(), Fault::Truncated);
    r.publish();
    assert_eq!(f.consumer(), 16);
    drop(r);

    let f = Fixture::new(0, page_size().unwrap() + 8);
    let r = f.read();
    assert_eq!(r.read().unwrap_err(), Fault::Overrun);
    assert_eq!(r.position(), 0);
    assert_eq!(f.consumer(), 0);
}

#[test]
fn invalid_mapping_geometry_is_rejected_before_use() {
    let f = Fixture::new(3, 8);
    for n in [0, 8, f.page / 2, f.page + 1, f.page] {
        // SAFETY: No reader is active. Invalid geometry or a misaligned
        // cursor must fail before any payload access.
        let err = unsafe { Reader::map(&f.file, n as u32) }.unwrap_err();
        assert_eq!(
            err.kind(),
            if n == f.page {
                io::ErrorKind::InvalidData
            } else {
                io::ErrorKind::InvalidInput
            }
        );
    }
}

#[test]
fn cursor_views_are_independent_of_descriptor_lifetime() {
    let f = Fixture::new(0, 8);
    f.put(0, DISCARD, b"");
    // SAFETY: Read-only view of stable cursor pages.
    let positions = unsafe { Positions::map(&f.file) }.unwrap();
    let mut r = f.read();
    drop(f);
    assert_eq!(positions.producer.read(), 8);
    assert!(r.read().unwrap().is_none());
    assert_eq!(positions.consumer.read(), 0);
    r.publish();
    assert_eq!(positions.consumer.read(), 8);
}
