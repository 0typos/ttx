//! Independent declarations, encoded by Clang. No installed kernel BTF is needed.

use e10_btf::{Issue, Problem, TtxLayout};
use rsl_ebpf::btf::{Btf, Error, PointerSize};
use rsl_ebpf::layout::Resolver;
use std::{fs, process::Command};
use ttx_bpf::loader::CaptureLayout;

const SOURCE: &str = include_str!("layout.c");

fn fixture(target: &str, edits: &[(&str, &str)]) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let mut source = SOURCE.to_owned();
    for &(before, after) in edits {
        assert_eq!(source.matches(before).count(), 1, "{before:?}");
        source = source.replace(before, after);
    }
    fs::write(dir.path().join("input.c"), source).unwrap();
    for (tool, args) in [
        (
            "clang",
            &[
                "-target", target, "-O2", "-g", "-Wall", "-Werror", "-c", "input.c",
            ][..],
        ),
        (
            "llvm-objcopy",
            &["--dump-section", ".BTF=input.btf", "input.o", "/dev/null"][..],
        ),
    ] {
        let status = Command::new(tool)
            .current_dir(dir.path())
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "{tool} failed for {target}");
    }
    fs::read(dir.path().join("input.btf")).unwrap()
}

fn reader(raw: &[u8]) -> Btf<'_> {
    Btf::parse(raw)
        .unwrap()
        .with_pointer_size(PointerSize::Bits64)
}

fn resolve(edits: &[(&str, &str)]) -> Result<TtxLayout, Issue> {
    TtxLayout::resolve(&reader(&fixture("bpfel", edits)))
}

fn rejection(issue: Issue, global: &str) -> Problem {
    let Issue::Field(row, reason) = issue else {
        panic!("{issue}")
    };
    assert_eq!(row.global, global);
    reason
}

#[test]
fn neither_resolving_nor_reusing_the_layout_allocates() {
    use std::hint::black_box;

    for edits in [&[][..], &[("struct file **fd;", "struct file *fd;")]] {
        let raw = fixture("bpfel", edits);
        let btf = reader(&raw);
        let measured = allocation_counter::measure(|| {
            let layout = TtxLayout::resolve(black_box(&btf)).unwrap();
            black_box(&layout).for_each_offset(|row, offset| {
                black_box((row.global, offset));
            });
            black_box(layout.read_widths());
            black_box(layout.narrower_reads().count());
        });
        assert_eq!(measured.count_total, 0);
    }
}

#[test]
fn toolkit_resolves_all_56_without_allocating_even_after_a_full_cache_of_misses() {
    let raw = fixture("bpfel", &[]);
    let btf = reader(&raw);
    let fixture = TtxLayout::resolve(&btf).unwrap();
    let mut requests = [("", "", ""); 56];
    let mut expected = [("", 0); 56];
    let mut n = 0;
    fixture.for_each_offset(|row, offset| {
        requests[n] = (row.global, row.owner, row.member);
        expected[n] = (row.global, offset);
        n += 1;
    });
    assert_eq!(n, 56);
    let misses: Vec<_> = (0..40).map(|i| format!("absent_{i}")).collect();
    for fill in [false, true] {
        let measured = allocation_counter::measure(|| {
            let mut resolver = Resolver::new(&btf);
            if fill {
                for owner in &misses {
                    assert!(resolver.unique_struct(owner).is_err());
                }
            }
            for _ in 0..2 {
                let bad = ("BAD", "tty_struct", "no_such_member");
                let rejected = resolver.offsets([requests[0], bad]).unwrap_err();
                assert_eq!(rejected.binding, bad);
                let found = resolver.offsets(std::hint::black_box(requests)).unwrap();
                assert_eq!(found, expected);
            }
        });
        assert_eq!(measured.count_total, 0);
    }
}

#[test]
fn optional_groups_fail_as_units_and_rules_also_require_stdio() {
    for (edit, global, remaining, availability) in [
        (
            ("struct file **fd;", "struct file *fd;"),
            "OFF_FDT_FD",
            42,
            [false, true, false, true],
        ),
        (
            ("void *private_data;", "struct file *private_data;"),
            "OFF_FILE_PRIVATE",
            47,
            [true, false, true, true],
        ),
        (
            ("u32 i_generation;", "int i_generation;"),
            "OFF_INODE_GEN",
            54,
            [true, true, false, true],
        ),
        (
            ("kuid_t i_uid;", "u32 i_uid;"),
            "OFF_INODE_UID",
            54,
            [true, true, true, false],
        ),
    ] {
        let mut failures = Vec::new();
        let raw = fixture("bpfel", &[edit]);
        let shipped = CaptureLayout::resolve(&raw).unwrap();
        assert_eq!(
            [
                shipped.stdio.is_ok(),
                shipped.splice.is_ok(),
                shipped.rules.is_ok(),
                shipped.owner.is_ok()
            ],
            availability,
            "{global}"
        );
        let layout = TtxLayout::inspect(&reader(&raw), |row, check| {
            if check.is_err() {
                failures.push(row.global);
            }
        })
        .unwrap();
        assert_eq!(failures, [global]);
        assert_eq!(
            [
                layout.stdio.is_ok(),
                layout.splice.is_ok(),
                layout.rules.is_ok(),
                layout.owner.is_ok()
            ],
            availability
        );
        let mut count = 0;
        layout.for_each_offset(|row, _| {
            assert_ne!(row.global, global);
            count += 1;
        });
        assert_eq!(count, remaining);
        if !availability[0] {
            rejection(layout.rules.unwrap_err(), global);
        }
    }
}

#[test]
fn only_the_two_loader_sentinels_disallow_zero() {
    let edits = [
        ("struct files_struct *files;", ""),
        (
            "struct task_struct {",
            "struct task_struct { struct files_struct *files;",
        ),
        ("u64 s_magic; u32 s_dev;", "u32 s_dev; u64 s_magic;"),
    ];
    let shipped = CaptureLayout::resolve(&fixture("bpfel", &edits)).unwrap();
    assert!(
        shipped
            .stdio
            .unwrap_err()
            .to_string()
            .contains("OFF_TASK_FILES")
    );
    assert!(shipped.rules.is_err());
    assert_eq!(shipped.owner.unwrap()[0].1, 0);
    assert_eq!(shipped.splice.unwrap()[6].1, 0);
    let shipped = CaptureLayout::resolve(&fixture("bpfel", &edits[2..])).unwrap();
    assert!(shipped.stdio.is_ok());
    assert!(
        shipped
            .rules
            .unwrap_err()
            .to_string()
            .contains("OFF_SB_DEV")
    );
    let layout = resolve(&edits).unwrap();
    assert_eq!(
        rejection(*layout.stdio.as_ref().unwrap_err(), "OFF_TASK_FILES"),
        Problem::ZeroSentinel
    );
    assert_eq!(layout.splice.as_ref().unwrap().page.byte_offset(), 0);
    assert_eq!(layout.owner.as_ref().unwrap().inode.byte_offset(), 0);
    let mut count = 0;
    layout.for_each_offset(|_, _| count += 1);
    assert_eq!(count, 42);

    let other = resolve(&[("u64 s_magic; u32 s_dev;", "u32 s_dev; u64 s_magic;")]).unwrap();
    assert!(other.stdio.is_ok());
    assert_eq!(
        rejection(other.rules.unwrap_err(), "OFF_SB_DEV"),
        Problem::ZeroSentinel
    );
}

#[test]
fn refuse_a_guessed_abi_and_keep_diagnostics_after_a_required_failure() {
    let mut bytes = fixture("bpfel", &[]);
    let btf = Btf::parse(&bytes).unwrap();
    assert_eq!(
        TtxLayout::resolve(&btf).unwrap_err(),
        Issue::Require64BitTarget
    );
    assert_eq!(
        TtxLayout::resolve(&btf.with_pointer_size(PointerSize::Bits32)).unwrap_err(),
        Issue::Require64BitTarget
    );

    // Two distinct definitions with the same name. Their members differ.
    let old = b"tty_driver\0";
    let at = bytes.windows(old.len()).position(|s| s == old).unwrap();
    bytes[at..at + old.len()].copy_from_slice(b"tty_struct\0");
    let mut count = 0;
    let mut last = None;
    let issue = TtxLayout::inspect(&reader(&bytes), |row, check| {
        count += 1;
        last = Some((row.global, check));
    })
    .unwrap_err();
    assert_eq!(
        std::error::Error::source(&issue)
            .unwrap()
            .downcast_ref::<Error>(),
        Some(&Error::Ambiguous)
    );
    assert_eq!(
        rejection(issue, "OFF_TTY_INDEX"),
        Problem::Btf(Error::Ambiguous)
    );
    assert_eq!(count, 56);
    assert!(matches!(last, Some(("OFF_INODE_UID", Ok(_)))));
}

#[test]
fn every_loader_table_in_order_and_every_offset_agrees_with_ttx() {
    let raw = fixture("bpfel", &[]);
    let old = ttx_bpf::Btf::parse(&raw).unwrap();
    let mut rows = Vec::new();
    let layout = TtxLayout::inspect(&reader(&raw), |row, result| {
        let old_offset = old.member_offset(row.owner, row.member).unwrap();
        assert_eq!(result, Ok(old_offset), "{}", row.global);
        rows.push(row);
    })
    .unwrap();
    assert!(
        layout.stdio.is_ok()
            && layout.splice.is_ok()
            && layout.rules.is_ok()
            && layout.owner.is_ok()
    );

    let shipped = CaptureLayout::resolve(&raw).unwrap();
    let actual = shipped
        .required
        .into_iter()
        .chain(shipped.stdio.unwrap())
        .chain(shipped.splice.unwrap())
        .chain(shipped.rules.unwrap())
        .chain(shipped.owner.unwrap());
    let mut expected = Vec::new();
    layout.for_each_offset(|row, offset| expected.push((row.global, offset)));
    assert_eq!(expected.len(), 56);
    assert!(actual.eq(expected));
    for (name, width) in layout.read_widths() {
        assert!(shipped.reads.contains(&(name, width as u32)));
    }

    // Four tables are private. Check the declarations in place without adding
    // test-only accessors to the production loader.
    let loader = include_str!("../../../crates/ttx-bpf/src/loader.rs");
    let mut rest = rows.iter();
    layout.for_each_offset(|row, offset| {
        assert_eq!(Some(&row), rest.next());
        assert_eq!(
            offset,
            old.member_offset(row.owner, row.member).unwrap(),
            "{}",
            row.global
        );
    });
    assert!(rest.next().is_none());
    let mut rest = rows.as_slice();
    for (table, count) in [
        ("OFFSETS", 31),
        ("STDIO_OFFSETS", 12),
        ("SPLICE_OFFSETS", 9),
        ("RULE_OFFSETS", 2),
        ("OWNER_OFFSETS", 2),
    ] {
        let decl = loader.split_once(&format!("const {table}:")).unwrap().1;
        let init = decl
            .split_once("= [")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let expected: Vec<_> = init.split('"').skip(1).step_by(2).collect();
        let (actual, remaining) = rest.split_at(count);
        assert!(actual.iter().all(|r| r.table == table));
        let actual: Vec<_> = actual
            .iter()
            .flat_map(|r| [r.global, r.owner, r.member])
            .collect();
        assert_eq!(actual, expected, "{table}");
        rest = remaining;
    }
    assert!(rest.is_empty());
}

#[test]
fn layouts_outlive_the_bytes_and_use_the_target_order_and_full_width() {
    for big in [false, true] {
        let layout =
            TtxLayout::resolve(&reader(&fixture(if big { "bpfeb" } else { "bpfel" }, &[])))
                .unwrap();
        let tty = &layout.tty;
        assert_eq!(tty.index.byte_offset(), 0);
        assert_eq!(
            tty.termios.flags.byte_offset(),
            tty.termios.byte_offset() + tty.local_flags.byte_offset()
        );
        assert_eq!(
            tty.window.columns.byte_offset(),
            tty.window.byte_offset() + 2
        );
        assert_eq!(layout.process.numbers.count, 0);
        assert_eq!(layout.process.pid_slots.count, 4);
        assert_eq!(layout.process.command.count, 16);

        let value = 0xfedc_ba98_u32;
        let bytes = if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        assert_eq!(tty.kind.read(&bytes), Ok(i64::from(value)));
        assert_eq!(tty.kind.read(&bytes[..2]), Err(Error::ShortSample(0)));
        let id = 0x0102_0304_0506_0708_u64;
        let exec = layout.process.exec_id;
        let mut task = vec![0; exec.byte_offset() as usize];
        task.extend(if big {
            id.to_be_bytes()
        } else {
            id.to_le_bytes()
        });
        assert_eq!(exec.read(&task), Ok(id));
        assert_eq!(
            layout.read_widths(),
            [
                ("TASK_EXEC_ID_SIZE", 8),
                ("DRV_TYPE_SIZE", 4),
                ("DRV_SUBTYPE_SIZE", 4),
            ]
        );
        let legacy: Vec<_> = layout
            .narrower_reads()
            .map(|v| (v.global, v.read_bytes, v.field_bytes))
            .collect();
        assert_eq!(
            legacy,
            [
                ("OFF_DRV_SUBTYPE", 2, 4),
                ("OFF_DRV_TYPE", 2, 4),
                ("OFF_TASK_EXEC_ID", 4, 8),
            ]
        );
    }
}

const LEGACY: &[(&str, &str)] = &[
    ("enum tty_driver_type type;", "short type;"),
    ("enum tty_driver_subtype subtype;", "short subtype;"),
    ("u64 self_exec_id;", "u32 self_exec_id;"),
    ("struct upid numbers[];", "struct upid numbers[1];"),
];

#[test]
fn cli_reports_widths_and_requires_complete_tables_in_strict_mode() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("fixture.btf");
    let run = |strict: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_e10-btf"));
        if strict {
            cmd.arg("--strict");
        }
        let result = cmd.arg(&file).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&result.stdout).lines().count(), 56);
        result
    };
    fs::write(&file, fixture("bpfel", &[])).unwrap();
    let audit = run(false);
    let strict = run(true);
    assert!(audit.status.success());
    assert!(strict.status.success());
    assert_eq!(audit.stdout, strict.stdout);
    let diagnostics = String::from_utf8_lossy(&strict.stderr);
    for width in [
        "TASK_EXEC_ID_SIZE=8",
        "DRV_TYPE_SIZE=4",
        "DRV_SUBTYPE_SIZE=4",
    ] {
        assert!(
            diagnostics.lines().any(|line| line == width),
            "{diagnostics}"
        );
    }

    fs::write(&file, fixture("bpfeb", LEGACY)).unwrap();
    assert!(run(true).status.success());
    let mut partial = LEGACY.to_vec();
    partial.push(("u32 i_generation;", "int i_generation;"));
    fs::write(&file, fixture("bpfel", &partial)).unwrap();
    assert!(run(false).status.success());
    assert!(!run(true).status.success());

    fs::write(
        &file,
        fixture("bpfel", &[("int index;", "unsigned int index;")]),
    )
    .unwrap();
    let rejected = run(false);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("OFF_TTY_INDEX"));
}

#[test]
fn short_driver_fields_and_an_old_exec_counter_can_match_the_object() {
    let layout = resolve(LEGACY).unwrap();
    let shipped = CaptureLayout::resolve(&fixture("bpfel", LEGACY)).unwrap();
    for (name, width) in layout.read_widths() {
        assert!(shipped.reads.contains(&(name, width as u32)));
    }
    assert_eq!(layout.process.numbers.count, 1);
    assert_eq!(layout.tty.kind.read(&(-3_i16).to_le_bytes()), Ok(-3));
    assert_eq!(layout.read_widths().map(|(_, size)| size), [4, 2, 2]);
    assert_eq!(layout.narrower_reads().count(), 0);
}

#[test]
fn a_wrong_read_shape_never_degrades_to_an_offset() {
    for (before, after, global) in [
        ("int index;", "unsigned int index;", "OFF_TTY_INDEX"),
        ("int index;", "int index:16;", "OFF_TTY_INDEX"),
        (
            "struct tty_driver *driver;",
            "struct tty_struct *driver;",
            "OFF_TTY_DRIVER",
        ),
        (
            "enum tty_driver_type type;",
            "unsigned int type;",
            "OFF_DRV_TYPE",
        ),
        (
            "enum tty_driver_type type;",
            "enum tty_driver_subtype type;",
            "OFF_DRV_TYPE",
        ),
        ("ws_row, ws_col", "ws_col, ws_row", "OFF_TTY_WINSIZE"),
        ("char comm[16]", "char comm[15]", "OFF_TASK_COMM"),
        ("char comm[16]", "int comm[16]", "OFF_TASK_COMM"),
        (
            "u64 self_exec_id;",
            "long long self_exec_id;",
            "OFF_TASK_EXEC_ID",
        ),
        ("struct pid *pids[4]", "struct pid *pids[3]", "OFF_SIG_PIDS"),
        (
            "struct pid *pids[4]",
            "struct page *pids[4]",
            "OFF_SIG_PIDS",
        ),
        (
            "struct upid numbers[]",
            "struct page *numbers[]",
            "OFF_PID_NUMBERS",
        ),
        ("u32 val; } kuid_t", "int val; } kuid_t", "OFF_CRED_UID"),
    ] {
        let raw = fixture("bpfel", &[(before, after)]);
        rejection(TtxLayout::resolve(&reader(&raw)).unwrap_err(), global);
        assert!(CaptureLayout::resolve(&raw).is_err(), "{global}");
    }
}
