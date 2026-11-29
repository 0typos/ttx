//! Binds libghostty-vt (E6) from the Ghostty revision in `ghostty.rev`, which
//! `just ghostty` fetches and builds into the user's cache, shared by every
//! checkout. GHOSTTY_OUT names another zig-out directory.

use std::{env, path::PathBuf};

const REV: &str = include_str!("ghostty.rev");

/// The user's cache directory, as `just ghostty` spells it.
fn cache() -> PathBuf {
    env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env::var("HOME").unwrap_or_default()).join(".cache"))
}

fn main() {
    println!("cargo:rerun-if-env-changed=GHOSTTY_OUT");
    println!("cargo:rerun-if-env-changed=XDG_CACHE_HOME");
    println!("cargo:rerun-if-changed=ghostty.rev");
    let out = env::var("GHOSTTY_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| cache().join(format!("ttx/ghostty-{}/zig-out", REV.trim())));
    let include = out.join("include");
    let header = include.join("ghostty/vt.h");
    let lib = out.join("lib");
    assert!(
        header.exists() && lib.join("libghostty-vt.a").exists(),
        "libghostty-vt not found under {}: run `just ghostty`, or set GHOSTTY_OUT \
         to the zig-out directory of a Ghostty built with \
         `zig build -Demit-lib-vt=true -Doptimize=ReleaseFast`",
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
