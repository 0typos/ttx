//! 128-bit, time-sortable identifiers.
//!
//! An [`Id`] is a UUIDv7 (RFC 9562 §5.7): 48 bits of Unix milliseconds, the
//! version nibble 7, 12 random bits, the variant `10` and 62 random bits,
//! printed as the lowercase 36-character UUID text (DISCOVERY decision 52).
//! Ids created later sort later, both as integers and as strings, which is
//! what time-range queries and segment ordering rely on. Ids made before
//! decision 52 keep their 128 bits and print with a version digit other
//! than 7; their old 26-character Crockford spelling is only read by the
//! one-time migration ([`Id::from_legacy`]) and named back in a parse error.

use std::fmt;
use std::io;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// The fewest hex digits that address an id by its start or end.
pub const MIN_PREFIX: usize = 6;

/// Number of bytes in a canonical recording ID, including the four dashes.
pub const TEXT_LEN: usize = 36;
const HEX_LEN: usize = 32;
const DASHES: [usize; 4] = [8, 13, 18, 23];
const HEX: &[u8; 16] = b"0123456789abcdef";
const NIBBLE: [u8; 256] = {
    let mut table = [u8::MAX; 256];
    let mut i = 0;
    while i < HEX.len() {
        table[HEX[i] as usize] = i as u8;
        i += 1;
    }
    table
};
const TIME_SHIFT: u32 = 80;
const VERSION: u128 = 0x7 << 76;
const VARIANT: u128 = 0b10 << 62;
/// The 74 bits a v7 id leaves random: `rand_a` (75..64) and `rand_b` (61..0).
const RANDOM_MASK: u128 = (0xfff << 64) | ((1 << 62) - 1);
const MAX_MILLIS: u64 = (1 << 48) - 1;

const LEGACY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LEGACY_LEN: usize = 26;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(u128);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseIdError {
    #[error("an id is 36 characters, 8-4-4-4-12 hex digits; got {0}")]
    Length(usize),
    #[error("invalid character {0:?} in id")]
    Character(char),
    #[error("{0} hex digits are too few for a whole id (32, or 36 characters as 8-4-4-4-12)")]
    TooShort(usize),
    #[error(
        "ttx's old 26-character id spelling; ids are now UUID text, and a session or recording \
         it named is {1} (a command's id was re-derived and has changed)"
    )]
    Legacy(String, Id),
}

impl Id {
    /// Builds a v7 id: `unix_millis` (capped at 48 bits) and 74 bits of
    /// `random`, with the version and variant bits set.
    pub fn from_parts(unix_millis: u64, random: u128) -> Id {
        let millis = u128::from(unix_millis.min(MAX_MILLIS));
        Id((millis << TIME_SHIFT) | VERSION | VARIANT | (random & RANDOM_MASK))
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
        (self.0 >> TIME_SHIFT) as u64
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

    /// Parse only the exact text [`Display`](fmt::Display) writes: what
    /// stored names and keys must be, so one id has one name.
    pub fn parse_canonical(s: &str) -> Option<Id> {
        if s.len() != TEXT_LEN {
            return None;
        }

        // Directory scans validate every name. Decode in place, without
        // constructing the flexible parser's digits or formatting a copy.
        let mut value = 0_u128;
        for (i, byte) in s.bytes().enumerate() {
            if DASHES.contains(&i) {
                if byte != b'-' {
                    return None;
                }
            } else {
                let digit = NIBBLE[byte as usize];
                if digit == u8::MAX {
                    return None;
                }
                value = (value << 4) | u128::from(digit);
            }
        }
        Some(Id(value))
    }

    /// Whether `text` abbreviates this id: at least [`MIN_PREFIX`] hex digits,
    /// dashes and case ignored, matching the start or the end of its digits.
    /// The start is the time, so the end (the random tail, which the
    /// dashboard shows) is what tells ids made in the same hours apart.
    pub fn is_abbreviated_by(self, text: &str) -> bool {
        let digits: String = text
            .chars()
            .filter(|&c| c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if digits.len() < MIN_PREFIX || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let hex = format!("{:032x}", self.0);
        hex.starts_with(&digits) || hex.ends_with(&digits)
    }

    /// Read the old 26-character spelling exactly as ttx wrote it (capitals,
    /// no folding), so a name the old daemon chose maps to one id and back.
    /// For the one-time rename of stored names; not a user input path.
    pub fn from_legacy(s: &str) -> Option<Id> {
        if s.len() != LEGACY_LEN || !s.bytes().next().is_some_and(|b| b <= b'7') {
            return None;
        }
        s.bytes()
            .try_fold(0u128, |value, b| {
                let digit = LEGACY_ALPHABET.iter().position(|&a| a == b)?;
                Some((value << 5) | digit as u128)
            })
            .map(Id)
    }

    /// The old 26-character spelling, to find files an old writer named.
    pub fn to_legacy(self) -> String {
        let mut out = [0u8; LEGACY_LEN];
        let mut value = self.0;
        for slot in out.iter_mut().rev() {
            *slot = LEGACY_ALPHABET[(value & 0x1f) as usize];
            value >>= 5;
        }
        out.iter().map(|&b| b as char).collect()
    }

    /// The UUID text for a name in the old spelling, if `s` is one.
    pub fn legacy_token(s: &str) -> Option<String> {
        Id::from_legacy(s).map(|id| id.to_string())
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut value = self.0;
        let mut text = [b'-'; TEXT_LEN];
        for (i, byte) in text.iter_mut().enumerate().rev() {
            if !DASHES.contains(&i) {
                *byte = HEX[(value & 0xf) as usize];
                value >>= 4;
            }
        }
        f.write_str(std::str::from_utf8(&text).expect("ASCII hex digits and dashes"))
    }
}

impl fmt::Debug for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({self})")
    }
}

impl FromStr for Id {
    type Err = ParseIdError;

    /// UUID text in any case, dashed (8-4-4-4-12) or as 32 bare hex digits.
    /// The old 26-character spelling is refused with the id it now reads as, unless it is
    /// all hex digits: that is far likelier the start of an id than an old one.
    fn from_str(s: &str) -> Result<Id, ParseIdError> {
        let length = s.chars().count();
        if length < HEX_LEN && !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseIdError::TooShort(length));
        }
        let digits = match length {
            TEXT_LEN => {
                for (i, c) in s.chars().enumerate() {
                    if DASHES.contains(&i) != (c == '-') {
                        return Err(ParseIdError::Character(c));
                    }
                }
                s.chars().filter(|&c| c != '-').collect::<String>()
            }
            HEX_LEN => s.to_owned(),
            LEGACY_LEN => {
                let folded: String = s
                    .chars()
                    .map(|c| match c.to_ascii_uppercase() {
                        'I' | 'L' => '1',
                        'O' => '0',
                        other => other,
                    })
                    .collect();
                if let Some(id) = Id::from_legacy(&folded) {
                    return Err(ParseIdError::Legacy(s.to_owned(), id));
                }
                return Err(ParseIdError::Length(length));
            }
            _ => return Err(ParseIdError::Length(length)),
        };
        if let Some(c) = digits.chars().find(|c| !c.is_ascii_hexdigit()) {
            return Err(ParseIdError::Character(c));
        }
        u128::from_str_radix(&digits, 16)
            .map(Id)
            .map_err(|_| ParseIdError::Length(length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9562 Appendix A.6.
    const RFC_MILLIS: u64 = 0x017F_22E2_79B0;
    const RFC_RANDOM: u128 = 0x7CC3_98C4_DC0C_0C07_398F;
    const RFC_TEXT: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";
    // An id in the old spelling and the UUID text of its 128 bits.
    const LEGACY: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const LEGACY_UUID: &str = "01563e3a-b5d3-d676-4c61-efb99302bd5b";
    const LEGACY_MILLIS: u64 = 1_469_922_850_259;

    #[test]
    fn the_rfc_example_encodes_as_published() {
        assert_eq!(Id::from_parts(RFC_MILLIS, RFC_RANDOM).to_string(), RFC_TEXT);
        assert_eq!(RFC_TEXT.parse::<Id>().unwrap().unix_millis(), RFC_MILLIS);
    }

    #[test]
    fn canonical_text_preserves_every_bit_including_legacy_ids() {
        for bit in 0..128 {
            for value in [1u128 << bit, !(1u128 << bit)] {
                let id = Id::from_u128(value);
                let mut expected = format!("{value:032x}");
                for pos in [8, 13, 18, 23] {
                    expected.insert(pos, '-');
                }
                assert_eq!(id.to_string(), expected);
                assert_eq!(Id::parse_canonical(&expected), Some(id));
            }
        }
    }

    #[test]
    fn canonical_parser_accepts_only_the_display_spelling() {
        for i in 0..RFC_TEXT.len() {
            for byte in 0..=127 {
                let mut spelling = RFC_TEXT.as_bytes().to_vec();
                spelling[i] = byte;
                let text = std::str::from_utf8(&spelling).unwrap();
                let expected = text.parse::<Id>().ok().filter(|id| id.to_string() == text);
                assert_eq!(Id::parse_canonical(text), expected, "{text:?}");
            }
        }
        for invalid in [
            "",
            &RFC_TEXT[..35],
            &format!("é{}", &RFC_TEXT[2..]),
            &format!("{RFC_TEXT}0"),
        ] {
            assert_eq!(Id::parse_canonical(invalid), None);
        }
    }

    #[test]
    fn version_and_variant_are_set_whatever_the_random() {
        for random in [0, u128::MAX, 0x5555_5555_5555_5555_5555_5555_5555_5555] {
            let id = Id::from_parts(RFC_MILLIS, random);
            assert_eq!((id.as_u128() >> 76) & 0xf, 7, "version nibble");
            assert_eq!((id.as_u128() >> 62) & 0b11, 0b10, "variant");
            assert_eq!(
                id.unix_millis(),
                RFC_MILLIS,
                "random must not reach the time"
            );
        }
        let all = Id::from_parts(0, u128::MAX).as_u128() & !(VERSION | VARIANT);
        assert_eq!(all.count_ones(), 74, "exactly 74 random bits survive");
    }

    #[test]
    fn extremes_print_as_uuid_text() {
        assert_eq!(Id(0).to_string(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(
            Id(u128::MAX).to_string(),
            "ffffffff-ffff-ffff-ffff-ffffffffffff"
        );
    }

    #[test]
    fn uppercase_and_bare_hex_parse_but_are_not_canonical() {
        let id: Id = RFC_TEXT.parse().unwrap();
        let upper = RFC_TEXT.to_uppercase();
        let bare = RFC_TEXT.replace('-', "");
        assert_eq!(upper.parse::<Id>().unwrap(), id);
        assert_eq!(bare.parse::<Id>().unwrap(), id);
        assert_eq!(Id::parse_canonical(RFC_TEXT), Some(id));
        assert_eq!(Id::parse_canonical(&upper), None);
        assert_eq!(Id::parse_canonical(&bare), None);
    }

    #[test]
    fn rejects_wrong_length_misplaced_dashes_and_bad_characters() {
        assert_eq!("017f22e2".parse::<Id>(), Err(ParseIdError::TooShort(8)));
        assert_eq!(
            "019ab3c4d5e67a008000000000".parse::<Id>(),
            Err(ParseIdError::TooShort(26)),
            "a truncated id, though it spells an old one too"
        );
        assert_eq!(
            "017f22e279-b0-7cc3-98c4-dc0c0c07398f".parse::<Id>(),
            Err(ParseIdError::Character('7'))
        );
        assert_eq!(
            "017f22e2-79b0-7cc3-98c4-dc0c0c07398g".parse::<Id>(),
            Err(ParseIdError::Character('g'))
        );
        assert_eq!(
            "+17f22e279b07cc398c4dc0c0c07398f".parse::<Id>(),
            Err(ParseIdError::Character('+'))
        );
    }

    #[test]
    fn the_old_spelling_is_refused_with_its_uuid_text() {
        let Err(ParseIdError::Legacy(text, id)) = LEGACY.parse::<Id>() else {
            panic!("a legacy id must be named as one");
        };
        assert_eq!(text, LEGACY);
        assert_eq!(id.to_string(), LEGACY_UUID);
        assert_eq!(id.unix_millis(), LEGACY_MILLIS);
        assert_eq!(Id::from_legacy(LEGACY), Some(id));
        assert_eq!(Id::legacy_token(LEGACY).as_deref(), Some(LEGACY_UUID));
        assert_eq!(id.to_legacy(), LEGACY);
        assert!(
            matches!("0larz3ndektsv4rrffq69g5fav".parse::<Id>(), Err(ParseIdError::Legacy(_, i)) if i == id),
            "typed old ids fold as Crockford reads them"
        );
    }

    #[test]
    fn from_legacy_takes_only_what_ttx_wrote() {
        assert_eq!(Id::from_legacy(&LEGACY.to_lowercase()), None);
        assert_eq!(Id::from_legacy("0LARZ3NDEKTSV4RRFFQ69G5FAV"), None);
        assert_eq!(Id::from_legacy("8ZZZZZZZZZZZZZZZZZZZZZZZZZ"), None);
        assert_eq!(
            Id::from_legacy("7ZZZZZZZZZZZZZZZZZZZZZZZZZ"),
            Some(Id(u128::MAX))
        );
        assert_eq!(Id::from_legacy(&LEGACY[1..]), None);
    }

    #[test]
    fn a_legacy_valued_id_prints_and_parses_back() {
        let id = Id::from_legacy(LEGACY).unwrap();
        assert_eq!(Id::parse_canonical(&id.to_string()), Some(id));
    }

    #[test]
    fn bytes_round_trip() {
        let id = Id::from_parts(LEGACY_MILLIS, 0x1234_5678_9abc_def0_1234);
        assert_eq!(Id::from_bytes(id.to_bytes()), id);
    }

    #[test]
    fn an_id_preserves_its_raw_integer() {
        let raw = 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef;
        assert_eq!(Id::from_u128(raw).as_u128(), raw);
    }

    #[test]
    fn debug_shows_the_canonical_id() {
        let id: Id = RFC_TEXT.parse().unwrap();
        assert_eq!(format!("{id:?}"), format!("Id({RFC_TEXT})"));
    }

    #[test]
    fn string_order_follows_integer_order() {
        let ids = [
            Id(0),
            Id::from_parts(1000, RANDOM_MASK),
            Id::from_parts(1001, 0),
            Id::from_legacy(LEGACY).unwrap(),
            Id::from_parts(RFC_MILLIS, RFC_RANDOM),
            Id(u128::MAX),
        ];
        for pair in ids.windows(2) {
            assert!(pair[0] < pair[1]);
            assert!(pair[0].to_string() < pair[1].to_string());
        }
    }

    #[test]
    fn short_forms_match_either_end_with_six_hex_digits() {
        let id: Id = RFC_TEXT.parse().unwrap();
        assert!(id.is_abbreviated_by("017f22"));
        assert!(!id.is_abbreviated_by("017f2"), "five digits are too few");
        assert!(
            id.is_abbreviated_by("017F22E2-79"),
            "case and dashes are ignored"
        );
        assert!(id.is_abbreviated_by("07398f"), "the random tail");
        assert!(id.is_abbreviated_by("0c07-398f"));
        assert!(!id.is_abbreviated_by("017f2x"));
        assert!(!id.is_abbreviated_by("7f22e2"), "neither end");
    }

    #[test]
    fn ids_a_second_apart_share_a_prefix_but_not_a_tail() {
        let a = Id::from_parts(RFC_MILLIS, 0x1111);
        let b = Id::from_parts(RFC_MILLIS + 1000, 0x2222);
        let head = &a.to_string()[..6];
        assert!(a.is_abbreviated_by(head) && b.is_abbreviated_by(head));
        let tail = &a.to_string()[30..];
        assert!(a.is_abbreviated_by(tail) && !b.is_abbreviated_by(tail));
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
        assert_eq!((id.as_u128() >> 76) & 0xf, 7);
    }
}
