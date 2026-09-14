//! Binds libghostty-vt from a Ghostty checkout built with
//! `zig build -Demit-lib-vt=true -Doptimize=ReleaseFast`. Point GHOSTTY_OUT at
//! its zig-out directory (default: ~/work/sandbox/ghostty/zig-out).

use std::{env, path::PathBuf};

fn main() {
    let out = env::var("GHOSTTY_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env::var("HOME").expect("HOME")).join("work/sandbox/ghostty/zig-out")
        });
    let include = out.join("include");
    let lib = out.join("lib");
    println!("cargo:rerun-if-env-changed=GHOSTTY_OUT");
    println!(
        "cargo:rerun-if-changed={}",
        include.join("ghostty/vt.h").display()
    );
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=static=ghostty-vt");

    let bindings = bindgen::Builder::default()
        .header(include.join("ghostty/vt.h").to_string_lossy())
        .clang_arg(format!("-I{}", include.display()))
        .allowlist_function("ghostty_.*")
        .allowlist_type("Ghostty.*")
        .allowlist_var("GHOSTTY_.*")
        .prepend_enum_name(false)
        .generate()
        .expect("bindgen");
    let dst = PathBuf::from(env::var("OUT_DIR").unwrap()).join("bindings.rs");
    bindings.write_to_file(dst).expect("write bindings");
}
