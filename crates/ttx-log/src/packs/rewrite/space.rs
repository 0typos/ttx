//! Estimate SQLite storage for a restored WITHOUT ROWID entry. A few bytes
//! of key or timing metadata can force a whole extra overflow page.

use super::Output;

/// SQLite record format 4 stores zero and one in the serial type alone.
fn integer_bytes(value: i64) -> u64 {
    match value {
        0 | 1 => 0,
        -128..=127 => 1,
        -32768..=32767 => 2,
        -8_388_608..=8_388_607 => 3,
        -2_147_483_648..=2_147_483_647 => 4,
        -140_737_488_355_328..=140_737_488_355_327 => 6,
        _ => 8,
    }
}

/// The positive payload lengths and blob serial types here fit in 28 bits.
fn varint_bytes(value: u64) -> u64 {
    u64::from(value.ilog2() / 7 + 1)
}

impl Output {
    /// One header-length byte, eight one-byte serial types, the records
    /// blob's serial type and the values. NULL and integer zero both cost
    /// zero body bytes. Only verified, live links reach this calculation.
    fn restored_payload(&self) -> u64 {
        let bytes = self.bytes as u64;
        1 + 8
            + varint_bytes(12 + 2 * bytes)
            + self.run.len() as u64
            + integer_bytes(self.cid)
            + integer_bytes(self.slot.into())
            + integer_bytes(self.bytes)
            + integer_bytes(self.ended_ns)
            + integer_bytes(self.crc)
            + integer_bytes(self.seen.unwrap_or_default())
            + integer_bytes(self.kind.unwrap_or_default())
            + bytes
    }

    /// SQLite index b-tree payload limits for pack pages (no reserved
    /// bytes). Each overflow page reserves four bytes for the next page.
    /// Estimate leaf occupancy with like-sized cells. Actual page splits,
    /// free space and the dropped content table can change the final size.
    pub(super) fn restored_space(&self, page: u64) -> u64 {
        let payload = self.restored_payload();
        let max_local = (page - 12) * 64 / 255 - 23;
        let min_local = (page - 12) * 32 / 255 - 23;
        let overflow = payload.saturating_sub(max_local).div_ceil(page - 4);
        let local = if overflow == 0 {
            payload
        } else {
            min_local.max(payload.saturating_sub(overflow * (page - 4))) + 4
        };

        // Eight-byte leaf header and a two-byte cell pointer per entry.
        let cells = (page - 8) / (2 + varint_bytes(payload) + local);
        let cell = page.div_ceil(cells);

        // Inline rows already have their keys and metadata in the source.
        // For overflow allow the full cost of the new cell and page chain.
        if overflow == 0 {
            cell - (payload - self.bytes as u64)
        } else {
            overflow * page + cell
        }
    }
}
