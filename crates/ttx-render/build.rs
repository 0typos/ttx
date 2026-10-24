//! Binds libghostty-vt from a Ghostty checkout built with
//! `zig build -Demit-lib-vt=true -Doptimize=ReleaseFast` (E6). Point
//! GHOSTTY_OUT at its zig-out directory (default:
//! ~/work/sandbox/ghostty/zig-out).

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=GHOSTTY_OUT");
    let out = env::var("GHOSTTY_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env::var("HOME").unwrap_or_default()).join("work/sandbox/ghostty/zig-out")
        });
    let include = out.join("include");
    let header = include.join("ghostty/vt.h");
    let lib = out.join("lib");
    assert!(
        header.exists() && lib.join("libghostty-vt.a").exists(),
        "libghostty-vt not found under {}: build Ghostty with \
         `zig build -Demit-lib-vt=true -Doptimize=ReleaseFast` and set GHOSTTY_OUT \
         to its zig-out directory",
        out.display()
    );
    println!("cargo:rerun-if-changed={}", header.display());
    println!(
        "cargo:rerun-if-changed={}",
        lib.join("libghostty-vt.a").display()
    );
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=ghostty-vt");

    let bindings = bindgen::Builder::default()
        .header(header.to_string_lossy())
        .clang_arg(format!("-I{}", include.display()))
        .allowlist_function("ghostty_.*")
        .allowlist_type("Ghostty.*")
        .allowlist_var("GHOSTTY_.*")
        .prepend_enum_name(false)
        .generate()
        .expect("bindgen");
    let dst = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("bindings.rs");
    bindings.write_to_file(dst).expect("write bindings");
}
