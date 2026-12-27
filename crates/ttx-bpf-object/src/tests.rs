//! Cross-check the compiled objects without creating any kernel resources.

use super::{dispatcher, object};
use rsl_ebpf::globals::Globals;
use rsl_ebpf::image::{Error, Image};
use ttx_bpf::loader::{CaptureLayout, OFFSETS};

#[test]
fn compiled_bpf_and_userspace_agree_on_shared_structs() {
    use rsl_ebpf::btf::{Integer, Member, PointerSize};
    use std::mem::offset_of;
    use ttx_bpf::event::{OutBudget, OutCmd, StdioFact};

    fn integer<T: Integer>(member: Member<'_>, _: T, offset: usize) {
        let field = member.integer::<T>().unwrap();
        assert_eq!(field.byte_offset() as usize, offset);
    }

    let btf = Image::parse(object()).unwrap().btf().unwrap().unwrap();
    assert_eq!(btf.pointer_size(), Some(PointerSize::Bits64));

    // Infer each scalar's signedness and width from the userspace field.
    macro_rules! check {
        ($name:ident, $($field:ident),+) => {{
            let ty = btf.unique_struct(stringify!($name)).unwrap();
            assert_eq!(ty.size_bytes() as usize, size_of::<$name>());
            $(integer(
                ty.member(stringify!($field)).unwrap(),
                $name::default().$field,
                offset_of!($name, $field),
            );)+
            ty
        }};
    }
    check!(StdioFact, file, ino, start, magic, mode, flags);
    check!(OutBudget, busy, tokens, last_ns, seen, sent);
    let command = check!(OutCmd, cid, owner, reserved);
    let empty = OutCmd::default();
    for (name, offset, words) in [
        ("files", offset_of!(OutCmd, files), empty.files),
        ("inodes", offset_of!(OutCmd, inodes), empty.inodes),
    ] {
        let words: [u64; 2] = words;
        let member = command.member(name).unwrap();
        assert_eq!(member.byte_offset().unwrap() as usize, offset);
        let (element, len) = member.ty().array().unwrap();
        assert!(element.is_integer::<u64>());
        assert_eq!(len as usize, words.len());
    }
}

#[test]
fn both_program_sets_and_their_shared_map() {
    let image = Image::parse(object()).unwrap();
    let capture = image.inventory().unwrap();
    let front = Image::parse(dispatcher()).unwrap().inventory().unwrap();
    assert_eq!(capture.programs.len(), 27);
    assert!(capture.programs.contains_key("on_exec"));
    assert!(!capture.programs.contains_key("raise_end"));
    assert_eq!(capture.maps.len(), 25);
    assert_eq!(capture.maps["BYTES"].layout.kind, 27);
    assert_eq!(capture.maps["BYTES"].layout.max_entries, 64 << 20);
    for name in ["TAKEN", "OUTPUT_WRITE"] {
        assert_eq!(capture.maps[name].layout.kind, 29);
    }
    assert_eq!(
        front
            .programs
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["dispatch_entry", "dispatch_exit", "dispatch_tp"]
    );
    assert_eq!(front.maps.len(), 3);
    assert_eq!(front.maps["ACTIVE"].layout.max_entries, 5);
    assert_eq!(front.maps["TARGETS"].layout.max_entries, 2);
    assert_eq!(front.maps["PRIVACY_STOP"], capture.maps["PRIVACY_STOP"]);
}

#[test]
fn offsets_and_widths_are_required_read_only_words() {
    let image = Image::parse(object()).unwrap();
    let mut globals = Globals::default();
    for (name, _, _) in OFFSETS {
        globals.set(name, 0u32).unwrap();
    }
    globals.set("TASK_EXEC_ID_SIZE", 4u32).unwrap();
    globals.set("USER_SLICE", 0u64).unwrap();
    image.validate(&globals).unwrap();
    for (name, global) in image.globals() {
        match global.size {
            4 => assert_eq!(global.offset % 4, 0, "{name}"),
            8 => assert_eq!(global.offset % 8, 0, "{name}"),
            n => panic!("unexpected width {n} for {name}"),
        }
    }
    assert_eq!(image.globals().count(), 79);
    assert_eq!(image.globals().filter(|(_, g)| g.size == 8).count(), 5);
}

#[test]
fn reject_mistyped_or_unknown_bindings_offline() {
    let image = Image::parse(object()).unwrap();
    let check = |name| {
        let mut plan = Globals::default();
        plan.set(name, 0u32).unwrap();
        image.validate(&plan)
    };
    assert!(matches!(check("STATS"), Err(Error::NotReadOnly(_))));
    assert!(matches!(check("ABSENT"), Err(Error::Missing(_))));
    assert!(matches!(
        check("USER_SLICE"),
        Err(Error::Width {
            declared: 8,
            supplied: 4,
            ..
        })
    ));
}

#[test]
fn host_layout_matches_embedded_object_when_btf_is_available() {
    let raw = match std::fs::read("/sys/kernel/btf/vmlinux") {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("reading kernel BTF: {e}"),
    };
    let layout = CaptureLayout::resolve(&raw).unwrap();
    let mut globals = Globals::default();
    globals.extend(layout.required).unwrap();
    globals.extend(layout.reads).unwrap();
    for group in [
        layout.stdio.as_ref().map(|g| g.as_slice()),
        layout.rules.as_ref().map(|g| g.as_slice()),
        layout.owner.as_ref().map(|g| g.as_slice()),
        layout.splice.as_ref().map(|g| g.as_slice()),
    ]
    .into_iter()
    .flatten()
    {
        globals.extend(group.iter().copied()).unwrap();
    }
    Image::parse(object()).unwrap().validate(&globals).unwrap();
}
