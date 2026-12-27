use super::KernelBtf;
use crate::loader::{OFFSETS, VMLINUX_BTF, kernel_btf};
use std::error::Error;

// Local BTF IDs. Each fixture also has an unrelated enum with the same
// name as the real driver type, after the real definition.
const SHORT: u32 = 1;
const U32: u32 = 2;
const U64: u32 = 3;
const TYPE: u32 = 4;
const SUBTYPE: u32 = 5;
const SIGNED: u32 = 6;
const ALIAS: u32 = 7;

fn fixture(kind: u32, side: u32, exec: u32, master: u32, slave: u32) -> Vec<u8> {
    let mut strings = vec![0];
    let mut name = |s: &str| {
        let at = strings.len() as u32;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        at
    };
    let int = 1 << 24;
    let signed = 1 << 24;
    let structure = 4 << 24;
    let enumeration = 6 << 24;
    let mut words = Vec::new();
    words.extend([name("short"), int, 2, signed | 16]);
    words.extend([name("unsigned"), int, 4, 32]);
    words.extend([name("u64"), int, 8, 64]);
    words.extend([name("tty_driver_type"), enumeration | 1, 4]);
    words.extend([name("TTY_DRIVER_TYPE_PTY"), 0x1_0003]);
    words.extend([name("tty_driver_subtype"), enumeration | 3, 4]);
    words.extend([name("OTHER_TYPE"), 1]);
    words.extend([name("PTY_TYPE_MASTER"), master]);
    words.extend([name("PTY_TYPE_SLAVE"), slave]);
    words.extend([name("signed"), int, 4, signed | 32]);
    words.extend([name("exec_t"), 8 << 24, U64]);
    words.extend([name("tty_driver_type"), enumeration | 1, 4]);
    words.extend([name("TTY_DRIVER_TYPE_PTY"), 7]);
    words.extend([name("tty_driver"), structure | 2, 16]);
    words.extend([name("type"), kind, 32]);
    words.extend([name("subtype"), side, if kind == SHORT { 48 } else { 64 }]);
    words.extend([name("task_struct"), structure | 1, 16]);
    words.extend([name("self_exec_id"), exec, 64]);
    let len = words.len() as u32 * 4;
    let header = [0x1_eb9f, 24, 0, len, len, strings.len() as u32];
    header
        .into_iter()
        .chain(words)
        .flat_map(u32::to_le_bytes)
        .chain(strings)
        .collect()
}

#[test]
fn widths_and_codes_follow_each_declaration_independently() {
    for (kind, side, exec, values) in [
        (SHORT, SHORT, U32, [4, 2, 2, 4, 1, 2]),
        (SHORT, SHORT, U64, [8, 2, 2, 4, 1, 2]),
        (TYPE, SHORT, U32, [4, 4, 2, 0x1_0003, 1, 2]),
        (SHORT, SUBTYPE, ALIAS, [8, 2, 4, 4, 0x1_0002, 0x2_0002]),
        (TYPE, SUBTYPE, U64, [8, 4, 4, 0x1_0003, 0x1_0002, 0x2_0002]),
    ] {
        let raw = fixture(kind, side, exec, 0x1_0002, 0x2_0002);
        let btf = KernelBtf::parse(&raw).unwrap();
        assert_eq!(btf.member_offset("tty_driver", "type").unwrap(), 4);
        assert_eq!(
            btf.member_offset("tty_driver", "subtype").unwrap(),
            4 + values[1]
        );
        assert_eq!(btf.member_offset("task_struct", "self_exec_id").unwrap(), 8);
        let [id, ty, subtype, pty, master, slave] = values;
        assert_eq!(
            btf.read_globals().unwrap(),
            [
                ("TASK_EXEC_ID_SIZE", id),
                ("DRV_TYPE_SIZE", ty),
                ("DRV_SUBTYPE_SIZE", subtype),
                ("TTY_DRIVER_TYPE_PTY", pty),
                ("PTY_MASTER_CODE", master),
                ("PTY_SLAVE_CODE", slave),
            ]
        );
    }
}

#[test]
fn reject_unsupported_representations_and_missing_or_conflicting_codes() {
    for (raw, field) in [
        (
            fixture(SHORT, SHORT, SIGNED, 1, 2),
            "task_struct.self_exec_id",
        ),
        (fixture(U32, SHORT, U64, 1, 2), "tty_driver.type"),
        (fixture(TYPE, TYPE, U64, 1, 2), "tty_driver.subtype"),
        (fixture(TYPE, SUBTYPE, U64, 1, 1), "tty_driver.subtype"),
    ] {
        let error = KernelBtf::parse(&raw).unwrap().read_globals().unwrap_err();
        assert!(error.to_string().contains(field), "{error}");
    }

    let mut raw = fixture(TYPE, SUBTYPE, U64, 1, 2);
    let name = b"TTY_DRIVER_TYPE_PTY";
    let first = raw.windows(name.len()).position(|s| s == name).unwrap();
    raw[first] = b'X';
    let error = KernelBtf::parse(&raw).unwrap().read_globals().unwrap_err();
    assert!(error.to_string().contains("TTY_DRIVER_TYPE_PTY"), "{error}");
    assert_eq!(cause(&error), rsl_ebpf::btf::Error::Missing);
}

fn cause(error: &crate::BtfError) -> rsl_ebpf::btf::Error {
    *error.source().unwrap().downcast_ref().unwrap()
}

#[test]
fn malformed_metadata_and_bitfields_keep_the_reader_error() {
    let err = KernelBtf::parse(&[]).unwrap_err();
    assert_eq!(cause(&err), rsl_ebpf::btf::Error::InvalidHeader);

    // The final record is task_struct with one member. Give self_exec_id
    // an aligned 32-bit bitfield inside its 64-bit storage.
    let mut raw = fixture(SHORT, SHORT, U64, 1, 2);
    let types_end = 24 + u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    let task = raw[..types_end].last_chunk_mut::<24>().unwrap();
    task[7] |= 0x80; // kind_flag in btf_type.info
    task[23] = 32; // width in the top byte of btf_member.offset
    let err = KernelBtf::parse(&raw).unwrap().read_globals().unwrap_err();
    assert_eq!(cause(&err), rsl_ebpf::btf::Error::Bitfield);
}

#[test]
fn live_kernel_supplies_all_required_globals() {
    if !std::path::Path::new(VMLINUX_BTF).exists() {
        return;
    }
    let raw = kernel_btf().unwrap();
    let btf = KernelBtf::parse(&raw).unwrap();
    let resolved = btf.capture_layout().unwrap();
    for ((global, ty, field), (name, offset)) in OFFSETS.into_iter().zip(resolved.required) {
        assert_eq!(global, name);
        assert_eq!(btf.member_offset(ty, field).unwrap(), offset);
    }
}
