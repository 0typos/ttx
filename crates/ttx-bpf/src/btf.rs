//! Minimal BTF reader: the byte offset of a named member in a named struct,
//! read from `/sys/kernel/btf/vmlinux`. This is the runtime substitute for
//! compile-time CO-RE field relocations, which Rust-built BPF objects do not
//! carry, and which aya's BTF API does not expose as member offsets.
//!
//! Only what ttx needs is parsed: struct member offsets and the PTY type.
//! Every other type
//! kind is skipped by its encoded length so the type section can be walked.
//! A missing struct or member is an error the loader turns into a startup
//! self-test failure, not a silent wrong read.

use std::collections::HashMap;
use std::io;

const MAGIC: u16 = 0xeb9f;
const HEADER_LEN: usize = 24;
const TYPE_LEN: usize = 12;

const KIND_INT: u32 = 1;
const KIND_PTR: u32 = 2;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FWD: u32 = 7;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_FUNC: u32 = 12;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_FLOAT: u32 = 16;
const KIND_DECL_TAG: u32 = 17;
const KIND_TYPE_TAG: u32 = 18;
const KIND_ENUM64: u32 = 19;

/// Path to the kernel's own BTF, present when the kernel is built with
/// `CONFIG_DEBUG_INFO_BTF`.
pub const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

#[derive(Debug, thiserror::Error)]
pub enum BtfError {
    #[error("reading kernel BTF")]
    Io(#[from] io::Error),
    #[error("not BTF data (magic {0:#06x})")]
    BadMagic(u16),
    #[error("BTF truncated at byte {0}")]
    Truncated(usize),
    #[error("BTF header has invalid length {0}")]
    HeaderLength(usize),
    #[error("unsupported BTF kind {kind} at type-section byte {offset}")]
    UnsupportedKind { kind: u32, offset: usize },
    #[error("struct {0} not in BTF")]
    NoStruct(String),
    #[error("{0}.{1} not in BTF")]
    NoMember(String, String),
}

/// A parsed BTF blob, indexed for struct member lookups only.
pub struct Btf {
    /// (struct name) -> its type id.
    structs: HashMap<String, u32>,
    /// (struct or union type id) -> [(member name, byte offset, member type id)].
    members: HashMap<u32, Vec<(String, u32, u32)>>,
    /// (struct type id) -> its size in bytes.
    sizes: HashMap<u32, u32>,
    tty_driver_pty_type: u16,
}

/// Read one little-endian word at a checked byte offset.
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, BtfError> {
    let word = bytes
        .get(offset..)
        .and_then(|rest| rest.first_chunk())
        .ok_or(BtfError::Truncated(offset))?;
    Ok(u32::from_le_bytes(*word))
}

/// Slice a section using the offset and length relative to the header's end.
fn section(raw: &[u8], header_end: usize, field: usize) -> Result<&[u8], BtfError> {
    let offset = u32_at(raw, field)? as usize;
    let len = u32_at(raw, field + 4)? as usize;
    let start = header_end
        .checked_add(offset)
        .ok_or(BtfError::Truncated(header_end))?;
    raw.get(start..)
        .and_then(|rest| rest.get(..len))
        .ok_or(BtfError::Truncated(start))
}

impl Btf {
    /// Reads and parses the running kernel's BTF.
    pub fn from_sys_fs() -> Result<Btf, BtfError> {
        Btf::parse(&std::fs::read(VMLINUX_BTF)?)
    }

    /// Parses a raw BTF blob (header, type section, string section).
    pub fn parse(raw: &[u8]) -> Result<Btf, BtfError> {
        let lead = raw.get(0..2).ok_or(BtfError::Truncated(0))?;
        let magic = u16::from_le_bytes([lead[0], lead[1]]);
        if magic != MAGIC {
            return Err(BtfError::BadMagic(magic));
        }
        let hdr_len = u32_at(raw, 4)? as usize;
        if hdr_len < HEADER_LEN {
            return Err(BtfError::HeaderLength(hdr_len));
        }
        let types = section(raw, hdr_len, 8)?;
        let strings = section(raw, hdr_len, 16)?;
        index_types(types, strings)
    }

    /// Driver type for PTYs, including kernels that expose it as an enum.
    pub(crate) fn tty_driver_pty_type(&self) -> u16 {
        self.tty_driver_pty_type
    }

    /// Byte offset of `member` within `struct_name`.
    pub fn member_offset(&self, struct_name: &str, member: &str) -> Result<u32, BtfError> {
        let id = self
            .structs
            .get(struct_name)
            .ok_or_else(|| BtfError::NoStruct(struct_name.to_owned()))?;
        self.member_in(*id, member, 0)
            .ok_or_else(|| BtfError::NoMember(struct_name.to_owned(), member.to_owned()))
    }

    /// Bytes of `struct_name`.
    pub fn struct_size(&self, struct_name: &str) -> Result<u32, BtfError> {
        self.structs
            .get(struct_name)
            .and_then(|id| self.sizes.get(id))
            .copied()
            .ok_or_else(|| BtfError::NoStruct(struct_name.to_owned()))
    }

    /// A member by name, looked for through the unnamed structs and unions the kernel wraps
    /// fields in (`mm_struct` keeps nearly all of its own in one).
    fn member_in(&self, id: u32, member: &str, depth: u8) -> Option<u32> {
        let members = self.members.get(&id)?;
        if let Some((_, off, _)) = members.iter().find(|(n, _, _)| n == member) {
            return Some(*off);
        }
        if depth == 4 {
            return None;
        }
        members
            .iter()
            .filter(|(n, _, _)| n.is_empty())
            .find_map(|(_, off, ty)| Some(off + self.member_in(*ty, member, depth + 1)?))
    }
}

/// The name at `off` in the string section, empty on any malformed offset.
fn string_at(strings: &[u8], off: u32) -> &str {
    let start = off as usize;
    let Some(rest) = strings.get(start..) else {
        return "";
    };
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).unwrap_or("")
}

/// Walk the type section, collecting struct members and the PTY driver enum.
fn index_types(types: &[u8], strings: &[u8]) -> Result<Btf, BtfError> {
    let mut at = 0usize;
    let mut btf = Btf {
        structs: HashMap::new(),
        members: HashMap::new(),
        sizes: HashMap::new(),
        // Before tty_driver_type became an enum, PTY was the macro 0x0004.
        tty_driver_pty_type: 4,
    };
    // Type ids count from 1, in the order the types are laid out.
    let mut id = 0u32;
    while at < types.len() {
        let header = at;
        id += 1;
        let name_off = u32_at(types, at)?;
        let info = u32_at(types, at + 4)?;
        let size = u32_at(types, at + 8)?;
        let kind = (info >> 24) & 0x7f;
        let vlen = (info & 0x00ff_ffff) as usize;
        let kind_flag = info >> 31 == 1;
        at += TYPE_LEN;
        let extra = match kind {
            KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
            KIND_ARRAY => 12,
            KIND_STRUCT | KIND_UNION => 12 * vlen,
            KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
            KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
            KIND_PTR | KIND_FWD | KIND_TYPEDEF | KIND_VOLATILE | KIND_CONST | KIND_RESTRICT
            | KIND_FUNC | KIND_FLOAT | KIND_TYPE_TAG => 0,
            _ => {
                return Err(BtfError::UnsupportedKind {
                    kind,
                    offset: header,
                });
            }
        };
        if extra > types.len() - at {
            return Err(BtfError::Truncated(at));
        }
        if kind == KIND_STRUCT || kind == KIND_UNION {
            let mut members = Vec::with_capacity(vlen);
            for i in 0..vlen {
                let m = at + 12 * i;
                let m_name = string_at(strings, u32_at(types, m)?).to_owned();
                let raw_off = u32_at(types, m + 8)?;
                // With kind_flag set, the low 24 bits are the member's bit
                // offset and the high 8 the bitfield size; without it the
                // whole word is the bit offset.
                let bit_off = if kind_flag {
                    raw_off & 0x00ff_ffff
                } else {
                    raw_off
                };
                members.push((m_name, bit_off / 8, u32_at(types, m + 4)?));
            }
            if kind == KIND_STRUCT && name_off != 0 {
                btf.structs
                    .insert(string_at(strings, name_off).to_owned(), id);
                btf.sizes.insert(id, size);
            }
            btf.members.insert(id, members);
        } else if kind == KIND_ENUM && string_at(strings, name_off) == "tty_driver_type" {
            for i in 0..vlen {
                let entry = at + 8 * i;
                let name = string_at(strings, u32_at(types, entry)?);
                if name == "TTY_DRIVER_TYPE_PTY" {
                    btf.tty_driver_pty_type = u32_at(types, entry + 4)? as u16;
                    break;
                }
            }
        }
        at += extra;
    }
    Ok(btf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_types_must_be_complete_and_have_a_known_kind() {
        let mut header = [0; TYPE_LEN];
        assert!(matches!(
            index_types(&header[..TYPE_LEN - 1], &[]),
            Err(BtfError::Truncated(_))
        ));
        header[4..8].copy_from_slice(&(KIND_INT << 24).to_le_bytes());
        assert!(matches!(
            index_types(&header, &[]),
            Err(BtfError::Truncated(TYPE_LEN))
        ));
        header[4..8].copy_from_slice(&(0x21u32 << 24).to_le_bytes());
        assert!(matches!(
            index_types(&header, &[]),
            Err(BtfError::UnsupportedKind {
                kind: 0x21,
                offset: 0
            })
        ));
        header[4..8].copy_from_slice(&((KIND_STRUCT << 24) | 0x10000).to_le_bytes());
        assert!(matches!(
            index_types(&header, &[]),
            Err(BtfError::Truncated(TYPE_LEN))
        ));
    }

    /// Assemble a one-struct BTF blob by hand so the parser is tested without
    /// a live kernel. `myst` has two u32 members: `index` at byte 4 and
    /// `driver` at byte 16, exactly the shape ttx resolves on `tty_struct`.
    fn synthetic_btf() -> Vec<u8> {
        // String section: offsets are byte positions of each name.
        //   0 "" | 1 "int" | 5 "myst" | 10 "index" | 16 "driver"
        let mut strings = Vec::new();
        strings.push(0); // empty name at offset 0
        let str_off = |s: &str, strings: &mut Vec<u8>| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let int_name = str_off("int", &mut strings);
        let myst_name = str_off("myst", &mut strings);
        let index_name = str_off("index", &mut strings);
        let driver_name = str_off("driver", &mut strings);

        let mut types = Vec::new();
        let put = |types: &mut Vec<u8>, v: u32| types.extend_from_slice(&v.to_le_bytes());
        // Type 1: INT "int", 4 bytes. header + one extra word.
        put(&mut types, int_name);
        put(&mut types, KIND_INT << 24);
        put(&mut types, 4); // size
        put(&mut types, 0); // int encoding word
        // Type 2: STRUCT "myst", vlen 2, size 24. header + two member records.
        put(&mut types, myst_name);
        put(&mut types, (KIND_STRUCT << 24) | 2);
        put(&mut types, 24); // struct size
        put(&mut types, index_name);
        put(&mut types, 1); // member type = INT
        put(&mut types, 32); // bit offset 32 -> byte 4
        put(&mut types, driver_name);
        put(&mut types, 1);
        put(&mut types, 128); // bit offset 128 -> byte 16

        let hdr_len = 24u32;
        let mut blob = Vec::new();
        blob.extend_from_slice(&MAGIC.to_le_bytes());
        blob.push(1); // version
        blob.push(0); // flags
        blob.extend_from_slice(&hdr_len.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes()); // type_off
        blob.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
        blob.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off (after types)
        blob.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // str_len
        blob.extend_from_slice(&types);
        blob.extend_from_slice(&strings);
        blob
    }

    #[test]
    fn member_offsets_come_out_in_bytes() {
        let btf = Btf::parse(&synthetic_btf()).unwrap();
        assert_eq!(btf.member_offset("myst", "index").unwrap(), 4);
        assert_eq!(btf.member_offset("myst", "driver").unwrap(), 16);
        assert_eq!(btf.struct_size("myst").unwrap(), 24);
        assert_eq!(btf.tty_driver_pty_type(), 4);
    }

    #[test]
    fn a_member_is_found_through_the_unnamed_struct_that_wraps_it() {
        // 1 "outer" | 7 "a" | 9 "b". Type 1: an unnamed struct of `a` at byte 0 and `b` at
        // byte 4. Type 2: `outer`, holding type 1, unnamed, at byte 8, and its own `a` at 0.
        let strings = b"\0outer\0a\0b\0";
        let words: [u32; 18] = [
            0,
            (KIND_STRUCT << 24) | 2,
            8,
            7,
            0,
            0,
            9,
            0,
            32, // type 1
            1,
            (KIND_STRUCT << 24) | 2,
            16,
            0,
            1,
            64,
            7,
            0,
            0, // type 2
        ];
        let types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let btf = index_types(&types, strings).expect("types");
        assert_eq!(btf.member_offset("outer", "b").unwrap(), 12);
        // Its own member of a name comes before one wrapped inside.
        assert_eq!(btf.member_offset("outer", "a").unwrap(), 0);
        assert!(matches!(
            btf.member_offset("outer", "c"),
            Err(BtfError::NoMember(_, _))
        ));
        assert!(matches!(btf.struct_size(""), Err(BtfError::NoStruct(_))));
    }

    #[test]
    fn member_search_stops_at_the_anonymous_nesting_limit() {
        let strings = b"\0outer\0field\0";
        let mut types = Vec::new();
        for id in 1u32..=6 {
            let last = id == 6;
            let words = [
                u32::from(id == 1),
                (KIND_STRUCT << 24) | 1,
                16,
                if last { 7 } else { 0 },
                if last { 0 } else { id + 1 },
                0,
            ];
            types.extend(words.into_iter().flat_map(u32::to_le_bytes));
        }
        let btf = index_types(&types, strings).expect("nested types");
        assert!(matches!(
            btf.member_offset("outer", "field"),
            Err(BtfError::NoMember(_, _))
        ));
    }

    #[test]
    fn only_a_flagged_member_offset_contains_a_bitfield_width() {
        let strings = b"\0bits\0large\0field\0";
        let words: [u32; 12] = [
            1,
            (1 << 31) | (KIND_STRUCT << 24) | 1,
            16,
            12,
            0,
            (5 << 24) | 48,
            6,
            (KIND_STRUCT << 24) | 1,
            (1 << 21) + 4,
            12,
            0,
            1 << 24,
        ];
        let types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let btf = index_types(&types, strings).expect("member offsets");
        assert_eq!(btf.member_offset("bits", "field").expect("bit offset"), 6);
        assert_eq!(
            btf.member_offset("large", "field").expect("large offset"),
            1 << 21
        );
    }

    #[test]
    fn the_kernel_enum_supplies_the_pty_driver_type() {
        let strings = b"\0tty_driver_type\0TTY_DRIVER_TYPE_PTY\0other\0first\0";
        let mut words: [u32; 9] = [1, (KIND_ENUM << 24) | 3, 4, 43, 2, 37, 7, 17, 3];
        let types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        assert_eq!(
            index_types(&types, strings)
                .expect("enum")
                .tty_driver_pty_type(),
            3
        );
        words[0] = 37;
        let types: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        assert_eq!(
            index_types(&types, strings)
                .expect("unrelated enum")
                .tty_driver_pty_type(),
            4
        );
    }

    #[test]
    fn missing_struct_and_member_are_distinct_errors() {
        let btf = Btf::parse(&synthetic_btf()).unwrap();
        assert!(matches!(
            btf.member_offset("nope", "index"),
            Err(BtfError::NoStruct(_))
        ));
        assert!(matches!(
            btf.member_offset("myst", "nope"),
            Err(BtfError::NoMember(_, _))
        ));
    }

    #[test]
    fn wrong_magic_is_rejected() {
        let mut blob = synthetic_btf();
        blob[0] = 0;
        blob[1] = 0;
        assert!(matches!(Btf::parse(&blob), Err(BtfError::BadMagic(_))));
    }

    #[test]
    fn truncated_header_does_not_panic() {
        assert!(matches!(
            Btf::parse(&[0x9f, 0xeb]),
            Err(BtfError::Truncated(_))
        ));
    }

    /// On a kernel with BTF, the real `tty_struct` must expose the fields the
    /// pty hook reads. Skipped where the file is absent so the suite still
    /// runs off Linux or on a kernel without BTF.
    #[test]
    fn live_kernel_has_every_member_the_hooks_read() {
        if !std::path::Path::new(VMLINUX_BTF).exists() {
            eprintln!("skipping: {VMLINUX_BTF} absent");
            return;
        }
        let btf = Btf::from_sys_fs().expect("parse live BTF");
        for (_, st, member) in crate::loader::OFFSETS {
            btf.member_offset(st, member)
                .unwrap_or_else(|e| panic!("{st}.{member}: {e}"));
        }
    }
}
