//! Long run stamps list every output name and length. Keep SQLite's TEXT
//! representation so an older indexer sees an unfamiliar, stale stamp.
//! Older prune readers require a plain "rules " prefix and skip it.

use std::cell::RefCell;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zstd::bulk::{Compressor, Decompressor};

const TAG: &str = "run-zstd1:";
const MAX: usize = 64 * 1024;

thread_local! {
    static ENCODER: RefCell<Option<Compressor<'static>>> = const { RefCell::new(None) };
    static DECODER: RefCell<Option<Decompressor<'static>>> = const { RefCell::new(None) };
}

/// Compress only complete runs whose inputs are still available to an older
/// indexer. A failed or unprofitable compression leaves the plain stamp intact.
pub(crate) fn pack(source: &str) -> Option<String> {
    if !(1024..=MAX).contains(&source.len())
        || !source.starts_with("rules ")
        || source.contains(".expired:")
    {
        return None;
    }
    let compressed = ENCODER.with(|cell| {
        let mut slot = cell.borrow_mut();
        let encoder = match slot.as_mut() {
            Some(encoder) => encoder,
            None => {
                let mut encoder = Compressor::new(1).ok()?;
                encoder.include_checksum(true).ok()?;
                slot.insert(encoder)
            }
        };
        encoder.compress(source.as_bytes()).ok()
    })?;
    let packed = format!("{TAG}{}", STANDARD.encode(compressed));
    (packed.len() < source.len()).then_some(packed)
}

/// Leave damaged stamps stale so they cannot authorize pruning or prevent
/// deletion. In particular a frame must never decode to a tombstone.
pub(crate) fn expand(source: String) -> String {
    unpack(&source).unwrap_or(source)
}

/// Decode one bounded stamp before comparison or sending it for prune checks.
fn unpack(source: &str) -> Option<String> {
    let encoded = source.strip_prefix(TAG)?;
    if source.len() >= MAX {
        return None;
    }
    let bytes = STANDARD.decode(encoded).ok()?;
    let raw = DECODER.with(|cell| {
        let mut slot = cell.borrow_mut();
        let decoder = match slot.as_mut() {
            Some(decoder) => decoder,
            None => {
                let mut decoder = Decompressor::new().ok()?;
                decoder.window_log_max(16).ok()?;
                slot.insert(decoder)
            }
        };
        decoder.decompress(&bytes, MAX).ok()
    })?;
    let mut stamp = String::from_utf8(raw).ok()?;
    if !stamp.starts_with("rules ") {
        return None;
    }
    stamp.shrink_to_fit();
    Some(stamp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_run_stamp_keeps_every_destination_and_corruption_stays_stale() {
        let names: Vec<_> = (0..1000).map(|i| format!("{i}-0.out:{}", i * 12)).collect();
        let source =
            format!("rules 1, output {names:?}, a.seg:10, private recording closed, output v2");
        let packed = pack(&source).unwrap();
        assert!(packed.len() < source.len());
        assert_eq!(expand(packed.clone()), source);
        assert_eq!(expand(source.clone()), source);
        assert!(pack("rules 1, output []").is_none());
        assert!(pack(&format!("{source}, 1-0.expired:24")).is_none());

        let mut damaged = STANDARD.decode(packed.strip_prefix(TAG).unwrap()).unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        let excessive = format!("rules {}", "x".repeat(MAX));
        assert!(pack(&excessive).is_none());
        for bad in [
            damaged,
            zstd::bulk::compress(b"deleted", 1).unwrap(),
            zstd::bulk::compress(excessive.as_bytes(), 1).unwrap(),
        ] {
            let stale = format!("{TAG}{}", STANDARD.encode(bad));
            assert_eq!(expand(stale.clone()), stale);
        }
    }
}
