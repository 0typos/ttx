//! Maps keyed by kernel object addresses (a terminal's tty object), looked up several times for
//! every byte the kernel sends: hashed with one multiply and a shift, not SipHash. The keys
//! are the kernel's, not anyone's to choose, so there is no flooding to defend against.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// A map keyed by kernel address.
pub type AddrMap<V> = HashMap<u64, V, BuildHasherDefault<AddrHasher>>;

/// The hasher behind [`AddrMap`].
#[derive(Default, Clone, Copy)]
pub struct AddrHasher(u64);

/// An odd constant with its bits spread (the FxHash multiplier).
const SPREAD: u64 = 0xf135_7aea_2e62_a9c5;

impl Hasher for AddrHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n).wrapping_mul(SPREAD);
    }

    /// The high bits folded down: an aligned address has its low bits clear, and the map
    /// indexes by the low bits.
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 29)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::hash::BuildHasher;

    use super::*;

    #[test]
    fn aligned_addresses_spread_over_the_low_bits() {
        let build = BuildHasherDefault::<AddrHasher>::default();
        // Objects 8 bytes to a page apart, as the slab places them; random keys would fill
        // about 162 of 256 buckets.
        for stride in [8, 64, 1024, 4096] {
            let buckets: HashSet<u64> = (0..256u64)
                .map(|i| build.hash_one(0xffff_8881_0000_0000 + i * stride) & 255)
                .collect();
            assert!(
                buckets.len() > 128,
                "stride {stride}: {} buckets",
                buckets.len()
            );
        }
    }
}
