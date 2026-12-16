//! A second check for packs that get shorter but compress worse. This
//! estimates stored records, not filesystem allocation or reclaimable space.

use std::io;

use rusqlite::{Connection, Row, types::ValueRef};

use super::{BATCH_ROWS, shared, sql_error};

const BLOCK: usize = 128 * 1024;

/// Feed the stored records in primary-key order, before expanding links.
/// Omit unchanged metadata. Measure the chunk table separately so a
/// shared chunk is charged once, even for an already compacted source.
pub(super) struct Cost {
    encoder: zstd::bulk::Compressor<'static>,
    block: Vec<u8>,
    scratch: Vec<u8>,
    bytes: u64,
}

impl Cost {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            encoder: zstd::bulk::Compressor::new(1)?,
            block: Vec::with_capacity(BLOCK),
            scratch: Vec::with_capacity(zstd::zstd_safe::compress_bound(BLOCK)),
            bytes: 0,
        })
    }

    /// Release the SQLite cursor between batches, including on a v2 source.
    pub(super) fn content(&mut self, db: &Connection) -> io::Result<()> {
        let mut read = db
            .prepare(
                "SELECT id, CASE WHEN length(data) BETWEEN 1 AND ?2 THEN data END
                 FROM content WHERE id>?1 ORDER BY id LIMIT ?3",
            )
            .map_err(sql_error)?;
        let mut last = 0_u32;
        loop {
            let mut rows = read
                .query([last, shared::MAX_CHUNK as u32, BATCH_ROWS as u32])
                .map_err(sql_error)?;
            let previous = last;
            while let Some(row) = rows.next().map_err(sql_error)? {
                last = row.get(0).map_err(sql_error)?;
                let ValueRef::Blob(data) = row.get_ref(1).map_err(sql_error)? else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid stored chunk",
                    ));
                };
                self.push(data)?;
            }
            if last == previous {
                return self.flush();
            }
        }
    }

    /// Include raw and indirect records exactly as stored. Expired rows
    /// have no payload, and verification separately checks every field.
    pub(super) fn record(&mut self, row: &Row<'_>) -> io::Result<()> {
        if let ValueRef::Blob(bytes) = row.get_ref(8).map_err(sql_error)? {
            self.push(bytes)?;
        }
        Ok(())
    }

    /// Keep memory independent of the pack size, including a single long row.
    pub(super) fn push(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let (part, rest) = bytes.split_at(bytes.len().min(BLOCK - self.block.len()));
            self.block.extend_from_slice(part);
            if self.block.len() == BLOCK {
                self.flush()?;
            }
            bytes = rest;
        }
        Ok(())
    }

    /// A single incomplete block still counts.
    pub(super) fn finish(mut self) -> io::Result<u64> {
        self.flush()?;
        Ok(self.bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.block.is_empty() {
            return Ok(());
        }
        self.scratch.clear();
        let compressed = self
            .encoder
            .compress_to_buffer(&self.block, &mut self.scratch)?;
        self.bytes += self.block.len().min(compressed) as u64;
        self.block.clear();
        Ok(())
    }
}
