//! Measure heap requests separately so the counting allocator cannot affect the timings.
#![forbid(unsafe_code)]

use allocation_counter::measure;
use btf::{Btf, PointerSize};
use e10_btf::TtxLayout;
use std::{env, fs, hint::black_box};

fn main() {
    let raw = fs::read(env::args_os().nth(1).expect("pass raw BTF")).unwrap();
    let current = measure(|| {
        black_box(ttx_bpf::Btf::parse(&raw).unwrap());
    });
    let typed = measure(|| {
        black_box(
            Btf::parse(&raw)
                .unwrap()
                .with_pointer_size(PointerSize::Bits64),
        );
    });
    let btf = Btf::parse(&raw)
        .unwrap()
        .with_pointer_size(PointerSize::Bits64);
    let fields = measure(|| {
        let layout = TtxLayout::resolve(black_box(&btf)).unwrap();
        let mut count = 0;
        layout.for_each_offset(|row, offset| {
            black_box((row.global, offset));
            count += 1;
        });
        assert_eq!(count, 56);
        black_box(layout.narrower_reads().count());
    });
    for (stage, stats) in [
        ("current_parse", current),
        ("typed_parse", typed),
        ("typed_resolve_and_emit", fields),
    ] {
        println!(
            "{stage} {} allocations, {} peak bytes",
            stats.count_total, stats.bytes_max
        );
    }
    assert_eq!(fields.count_total, 0);
}
