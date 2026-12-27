//! Inspect a standalone BTF file. TSV rows go to stdout and diagnostics to stderr.
#![forbid(unsafe_code)]

use btf::{Btf, PointerSize};
use e10_btf::{Issue, TtxLayout};
use std::error::Error;
use std::io::{self, Read, Write};
use std::{env, fs::File, process::ExitCode};

fn report(group: &str, issue: &Issue) {
    match issue.source() {
        Some(cause) => eprintln!("{group} unavailable, {issue} ({cause})"),
        None => eprintln!("{group} unavailable, {issue}"),
    }
}

fn main() -> Result<ExitCode, Box<dyn Error>> {
    let mut args = env::args_os().skip(1).peekable();
    let strict = args.next_if(|a| a == "--strict").is_some();
    let (Some(path), None) = (args.next(), args.next()) else {
        return Err("usage: e10-btf [--strict] RAW_BTF".into());
    };
    let mut bytes = Vec::new();
    File::open(path)?
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    let btf = Btf::parse(&bytes)?.with_pointer_size(PointerSize::Bits64);
    let mut output = String::new();
    let mut resolved = 0;
    let layout = TtxLayout::inspect(&btf, |row, check| {
        use std::fmt::Write;
        write!(
            output,
            "{}\t{}\t{}.{}\t",
            row.table, row.global, row.owner, row.member
        )
        .unwrap();
        match check {
            Ok(offset) => {
                resolved += 1;
                writeln!(output, "{offset}").unwrap();
            }
            Err(why) => writeln!(output, "{why:?}").unwrap(),
        }
    });
    io::stdout().lock().write_all(output.as_bytes())?;
    eprintln!("{resolved}/56 fields resolved assuming 64-bit pointers");
    let layout = match layout {
        Ok(layout) => layout,
        Err(issue) => {
            report("required table", &issue);
            return Ok(ExitCode::FAILURE);
        }
    };
    for (group, issue) in [
        ("stdio", layout.stdio.as_ref().err()),
        ("splice", layout.splice.as_ref().err()),
        ("rules", layout.rules.as_ref().err()),
        ("owner", layout.owner.as_ref().err()),
    ] {
        if let Some(issue) = issue {
            report(group, issue);
        }
    }
    let mut narrow = 0;
    for read in layout.narrower_reads() {
        narrow += 1;
        eprintln!(
            "{} reads {} of {} bytes",
            read.global, read.read_bytes, read.field_bytes
        );
    }
    Ok(if strict && (resolved != 56 || narrow != 0) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}
