//! Minimal BTF reader: enough to find the byte offset of a named member in a
//! named struct from /sys/kernel/btf/vmlinux. This is the runtime substitute
//! for compile-time CO-RE field relocations, which Rust-built BPF objects do
//! not carry.

use std::collections::HashMap;

use anyhow::{Context, bail};

const MAGIC: u16 = 0xeB9F;

const KIND_INT: u32 = 1;
const KIND_ARRAY: u32 = 3;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_ENUM: u32 = 6;
const KIND_FUNC_PROTO: u32 = 13;
const KIND_VAR: u32 = 14;
const KIND_DATASEC: u32 = 15;
const KIND_DECL_TAG: u32 = 17;
const KIND_ENUM64: u32 = 19;

pub struct Btf {
    types: Vec<u8>,
    strings: Vec<u8>,
    /// (struct name, member name) -> byte offset, for structs only.
    structs: HashMap<String, Vec<(String, u32)>>,
}

fn u32_at(b: &[u8], at: usize) -> anyhow::Result<u32> {
    let s = b.get(at..at + 4).context("truncated BTF")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

impl Btf {
    pub fn from_sys_fs() -> anyhow::Result<Btf> {
        Btf::parse(&std::fs::read("/sys/kernel/btf/vmlinux").context("read vmlinux BTF")?)
    }

    pub fn parse(raw: &[u8]) -> anyhow::Result<Btf> {
        let magic = u16::from_le_bytes([raw[0], raw[1]]);
        if magic != MAGIC {
            bail!("bad BTF magic {magic:#x}");
        }
        let hdr_len = u32_at(raw, 4)? as usize;
        let type_off = u32_at(raw, 8)? as usize;
        let type_len = u32_at(raw, 12)? as usize;
        let str_off = u32_at(raw, 16)? as usize;
        let str_len = u32_at(raw, 20)? as usize;
        let types = raw
            .get(hdr_len + type_off..hdr_len + type_off + type_len)
            .context("type section")?
            .to_vec();
        let strings = raw
            .get(hdr_len + str_off..hdr_len + str_off + str_len)
            .context("string section")?
            .to_vec();
        let mut btf = Btf {
            types,
            strings,
            structs: HashMap::new(),
        };
        btf.index_structs()?;
        Ok(btf)
    }

    fn name(&self, off: u32) -> &str {
        let start = off as usize;
        let end = self.strings[start..]
            .iter()
            .position(|&b| b == 0)
            .map_or(self.strings.len(), |p| start + p);
        std::str::from_utf8(&self.strings[start..end]).unwrap_or("")
    }

    fn index_structs(&mut self) -> anyhow::Result<()> {
        let mut at = 0usize;
        let mut found = HashMap::new();
        while at + 12 <= self.types.len() {
            let name_off = u32_at(&self.types, at)?;
            let info = u32_at(&self.types, at + 4)?;
            let kind = (info >> 24) & 0x1f;
            let vlen = (info & 0xffff) as usize;
            let kind_flag = info >> 31 == 1;
            at += 12;
            let extra = match kind {
                KIND_INT | KIND_VAR | KIND_DECL_TAG => 4,
                KIND_ARRAY => 12,
                KIND_STRUCT | KIND_UNION => 12 * vlen,
                KIND_ENUM | KIND_FUNC_PROTO => 8 * vlen,
                KIND_DATASEC | KIND_ENUM64 => 12 * vlen,
                _ => 0,
            };
            if kind == KIND_STRUCT && name_off != 0 {
                let mut members = Vec::with_capacity(vlen);
                for i in 0..vlen {
                    let m = at + 12 * i;
                    let m_name = self.name(u32_at(&self.types, m)?).to_owned();
                    let raw_off = u32_at(&self.types, m + 8)?;
                    // With kind_flag set, the low 24 bits are the bit offset
                    // and the high 8 the bitfield size.
                    let bit_off = if kind_flag {
                        raw_off & 0x00ff_ffff
                    } else {
                        raw_off
                    };
                    members.push((m_name, bit_off / 8));
                }
                found.insert(self.name(name_off).to_owned(), members);
            }
            at += extra;
        }
        self.structs = found;
        Ok(())
    }

    /// Byte offset of `member` within `struct_name`.
    pub fn member_offset(&self, struct_name: &str, member: &str) -> anyhow::Result<u32> {
        let members = self
            .structs
            .get(struct_name)
            .with_context(|| format!("struct {struct_name} not in BTF"))?;
        members
            .iter()
            .find(|(n, _)| n == member)
            .map(|(_, off)| *off)
            .with_context(|| format!("{struct_name}.{member} not in BTF"))
    }
}
