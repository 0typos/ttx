//! Binds libghostty-vt from the Ghostty that `just ghostty` builds for
//! ttx-render (the revision in its `ghostty.rev`). GHOSTTY_OUT names another
//! zig-out directory.

use std::{env, path::PathBuf};

fn main() {
    let rev = include_str!("../../crates/ttx-render/ghostty.rev").trim();
    let out = env::var("GHOSTTY_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            env::var("XDG_CACHE_HOME")
                .ok()
                .filter(|dir| !dir.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(env::var("HOME").expect("HOME")).join(".cache"))
                .join(format!("ttx/ghostty-{rev}/zig-out"))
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
