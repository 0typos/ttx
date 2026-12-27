//! Time metadata only on a trusted, complete little-endian BTF snapshot.
#![forbid(unsafe_code)]

use e10_btf::TtxLayout;
use rsl_ebpf::btf::{Btf, PointerSize};
use std::{env, fs, hint::black_box, time::Instant};
use ttx_bpf::Btf as Current;

type Rows = [(&'static str, &'static str, &'static str); 56];

fn current(btf: &Current, rows: &Rows) -> [u32; 56] {
    std::array::from_fn(|i| {
        let (_, owner, member) = rows[i];
        btf.member_offset(owner, member).unwrap()
    })
}

fn typed(btf: &Btf<'_>) -> TtxLayout {
    TtxLayout::resolve(btf).unwrap()
}

fn parse(raw: &[u8]) -> Btf<'_> {
    Btf::parse(raw)
        .unwrap()
        .with_pointer_size(PointerSize::Bits64)
}

fn measure<T>(name: &str, mut run: impl FnMut() -> T) {
    let mut batch = |n| {
        let start = Instant::now();
        for _ in 0..n {
            black_box(run());
        }
        start.elapsed().as_nanos()
    };
    let mut n = 1_u32;
    while batch(n) < 2_000_000 {
        n *= 2;
    }
    for _ in 0..11 {
        println!("{name} {:.2}", batch(n) as f64 / f64::from(n));
    }
}

fn main() {
    let raw = fs::read(env::args_os().nth(1).expect("pass raw BTF")).unwrap();
    let old = Current::parse(&raw).unwrap();
    let new = parse(&raw);
    let layout = typed(&new);
    let mut fields = Vec::new();
    layout.for_each_offset(|row, offset| fields.push((row, offset)));
    assert_eq!(fields.len(), 56, "expected all five tables");
    let rows: Rows = std::array::from_fn(|i| {
        let row = fields[i].0;
        (row.global, row.owner, row.member)
    });
    let offsets = current(&old, &rows);
    for ((row, actual), expected) in fields.into_iter().zip(offsets) {
        assert_eq!(actual, expected, "{}", row.global);
    }
    println!("index_bytes {}", new.index_bytes());
    println!("offset_bytes {}", size_of_val(&offsets));
    println!("layout_bytes {}", size_of_val(&layout));

    // Include destruction in setup. Keep the original bytes and all I/O out.
    let setup_old = || {
        measure("current_setup", || {
            current(&Current::parse(black_box(&raw)).unwrap(), black_box(&rows))
        })
    };
    let setup_new = || measure("typed_setup", || typed(&parse(black_box(&raw))));
    let resolve_old = || {
        measure("current_resolve", || {
            current(black_box(&old), black_box(&rows))
        })
    };
    let resolve_new = || measure("typed_resolve", || typed(black_box(&new)));

    // Consume the same 56 offsets on each side. No row lookup or object patching.
    let reuse_old = || {
        measure("current_reuse", || {
            for &off in black_box(&offsets) {
                black_box(off);
            }
        })
    };
    let reuse_new = || {
        measure("typed_reuse", || {
            black_box(&layout).for_each_offset(|_, off| {
                black_box(off);
            });
        })
    };
    let mut stages: [&dyn Fn(); 6] = [
        &setup_old,
        &setup_new,
        &resolve_old,
        &resolve_new,
        &reuse_old,
        &reuse_new,
    ];
    for _ in 0..6 {
        for stage in stages {
            stage();
        }
        stages.rotate_left(1);
    }
}
