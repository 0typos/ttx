//! 128-bit, time-sortable identifiers.
//!
//! An [`Id`] is a ULID: 48 bits of Unix milliseconds followed by 80 random
//! bits, printed as 26 Crockford base32 characters. Ids created later sort
//! later, both as integers and as strings, which is what time-range queries
//! and segment ordering rely on. The host prefix in the printed form arrives
//! with the host entity; nothing needs it yet.

use std::fmt;
use std::io;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const TEXT_LEN: usize = 26;
const RANDOM_BITS: u32 = 80;
const RANDOM_MASK: u128 = (1 << RANDOM_BITS) - 1;
const MAX_MILLIS: u64 = (1 << 48) - 1;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(u128);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseIdError {
    #[error("id must be {TEXT_LEN} characters, got {0}")]
    Length(usize),
    #[error("invalid character {0:?} in id")]
    Character(char),
    #[error("id exceeds 128 bits")]
    Overflow,
}

impl Id {
    /// Builds an id from its two components. `random` is truncated to 80 bits.
    pub fn from_parts(unix_millis: u64, random: u128) -> Id {
        let millis = u128::from(unix_millis.min(MAX_MILLIS));
        Id((millis << RANDOM_BITS) | (random & RANDOM_MASK))
    }

    /// A fresh id for the current wall-clock time.
    pub fn now() -> Id {
        Self::try_now().expect("operating-system randomness for an id")
    }

    /// Generate an ID or return the entropy failure to the caller.
    pub fn try_now() -> io::Result<Id> {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(io::Error::other)?;
        Ok(Id::from_parts(millis, u128::from_be_bytes(bytes)))
    }

    pub fn unix_millis(self) -> u64 {
        (self.0 >> RANDOM_BITS) as u64
    }

    pub fn as_u128(self) -> u128 {
        self.0
    }

    pub fn from_u128(value: u128) -> Id {
        Id(value)
    }

    pub fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Id {
        Id(u128::from_be_bytes(bytes))
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = [0u8; TEXT_LEN];
        let mut value = self.0;
        for slot in out.iter_mut().rev() {
            *slot = ALPHABET[(value & 0x1f) as usize];
            value >>= 5;
        }
        // Every byte is a printable ASCII letter or digit from ALPHABET.
        f.write_str(std::str::from_utf8(&out).expect("invariant: ALPHABET is ASCII"))
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({self})")
    }
}

impl FromStr for Id {
    type Err = ParseIdError;

    fn from_str(s: &str) -> Result<Id, ParseIdError> {
        let length = s.chars().count();
        if length != TEXT_LEN {
            return Err(ParseIdError::Length(length));
        }
        let mut value: u128 = 0;
        for (index, c) in s.chars().enumerate() {
            let digit = decode_char(c).ok_or(ParseIdError::Character(c))?;
            // 26 characters carry 130 bits; the first may only use two of its five.
            if index == 0 && digit > 7 {
                return Err(ParseIdError::Overflow);
            }
            value = (value << 5) | u128::from(digit);
        }
        Ok(Id(value))
    }
}

fn decode_char(c: char) -> Option<u8> {
    // Crockford base32 folds case and treats I, L as 1 and O as 0.
    let folded = match c.to_ascii_uppercase() {
        'I' | 'L' => '1',
        'O' => '0',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|&a| a as char == folded)
        .map(|p| p as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A well-formed ULID used for round-trip relations. Its numeric value is
    // not asserted anywhere: the spec facts below are derived by hand from
    // the base32 place values instead of copied from an implementation.
    const SAMPLE_ULID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const SAMPLE_MILLIS: u64 = 1_469_922_850_259;
    const ZERO_RANDOM: &str = "0000000000000000";

    #[test]
    fn time_field_encodes_base32_place_values() {
        assert_eq!(
            Id::from_parts(1, 0).to_string(),
            format!("0000000001{ZERO_RANDOM}"),
            "1 ms is the lowest digit of the ten-character time field"
        );
        assert_eq!(
            Id::from_parts(32, 0).to_string(),
            format!("0000000010{ZERO_RANDOM}"),
            "32 ms shifts one base32 place"
        );
        assert_eq!(
            Id::from_parts(MAX_MILLIS, 0).to_string(),
            format!("7ZZZZZZZZZ{ZERO_RANDOM}"),
            "48 bits fill the time field up to 7Z...Z"
        );
    }

    #[test]
    fn text_round_trips_exactly() {
        let id: Id = SAMPLE_ULID.parse().expect("sample must parse");
        assert_eq!(
            id.to_string(),
            SAMPLE_ULID,
            "encode(decode(s)) must equal s"
        );
    }

    #[test]
    fn bytes_round_trip() {
        let id = Id::from_parts(SAMPLE_MILLIS, 0x1234_5678_9abc_def0_1234);
        assert_eq!(Id::from_bytes(id.to_bytes()), id);
    }

    #[test]
    fn an_id_preserves_its_raw_integer() {
        let raw = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
        assert_eq!(Id::from_u128(raw).as_u128(), raw);
    }

    #[test]
    fn debug_shows_the_canonical_id() {
        let id: Id = SAMPLE_ULID.parse().expect("sample id");
        assert_eq!(format!("{id:?}"), format!("Id({SAMPLE_ULID})"));
    }

    #[test]
    fn later_millisecond_sorts_after_any_random_in_earlier_millisecond() {
        let earlier = Id::from_parts(1000, RANDOM_MASK);
        let later = Id::from_parts(1001, 0);
        assert!(
            earlier < later,
            "ordering must follow time before randomness"
        );
        assert!(
            earlier.to_string() < later.to_string(),
            "string ordering must agree with integer ordering"
        );
    }

    #[test]
    fn extremes_encode_to_documented_strings() {
        assert_eq!(Id(0).to_string(), "00000000000000000000000000");
        assert_eq!(Id(u128::MAX).to_string(), "7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
    }

    #[test]
    fn the_largest_ulid_is_accepted() {
        let id: Id = "7ZZZZZZZZZZZZZZZZZZZZZZZZZ".parse().expect("largest ULID");
        assert_eq!(id.as_u128(), u128::MAX);
    }

    #[test]
    fn random_is_truncated_to_80_bits() {
        let id = Id::from_parts(0, u128::MAX);
        assert_eq!(
            id.unix_millis(),
            0,
            "random bits must not leak into the timestamp"
        );
    }

    #[test]
    fn rejects_wrong_length_bad_characters_and_overflow() {
        assert_eq!("01ARZ3NDEK".parse::<Id>(), Err(ParseIdError::Length(10)));
        assert_eq!(
            "01ARZ3NDEKTSV4RRFFQ69G5FAU".parse::<Id>(),
            Err(ParseIdError::Character('U'))
        );
        assert_eq!(
            "8ZZZZZZZZZZZZZZZZZZZZZZZZZ".parse::<Id>(),
            Err(ParseIdError::Overflow)
        );
    }

    #[test]
    fn parsing_folds_case_and_confusable_letters() {
        let canonical: Id = "01ARZ3NDEKTSV4RRFFQ69G5FAV".parse().unwrap();
        let confusable: Id = "0larz3ndektsv4rrffq69g5fav".parse().unwrap();
        assert_eq!(
            confusable, canonical,
            "Crockford decoding folds case and I/L/O"
        );
    }

    #[test]
    fn now_carries_the_current_time() {
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let id = Id::now();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!((before..=after).contains(&id.unix_millis()));
    }
}
