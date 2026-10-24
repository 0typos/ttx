//! E7, the proxy half: a recording exported as an asciicast plays back
//! through asciinema to exactly the bytes `ttx cat` gives. Skipped where
//! asciinema is not installed.

use std::process::{Command, Stdio};

fn ttx(args: &[&str], env: &[(&str, &std::path::Path)]) -> Vec<u8> {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ttx"));
    c.args(args).stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().expect("run ttx");
    out.stdout
}

#[test]
fn an_exported_recording_plays_back_byte_for_byte() {
    if Command::new("asciinema").arg("--version").output().is_err() {
        eprintln!("asciinema not installed; skipped");
        return;
    }
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    ttx(
        &[
            "shell",
            "sh",
            "-c",
            "seq 1 2000; printf 'caf\\303\\251 \\342\\234\\223 \\033[31mred\\033[0m\\n'",
        ],
        &[("TTX_SPOOL", &spool)],
    );
    let dir = std::fs::read_dir(&spool)
        .expect("spool")
        .next()
        .expect("one terminal")
        .expect("entry")
        .path();
    let seg: Vec<String> = std::fs::read_dir(&dir)
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let mut cat_args = vec!["cat"];
    cat_args.extend(seg.iter().map(String::as_str));
    let oracle = ttx(&cat_args, &[]);
    let cast = tmp.path().join("x.cast");
    std::fs::write(&cast, ttx(&["export", dir.to_str().expect("utf-8")], &[])).expect("write");
    let played = Command::new("asciinema")
        .arg("cat")
        .arg(&cast)
        .output()
        .expect("asciinema cat");
    assert!(played.status.success());
    assert!(oracle.len() > 8000);
    assert_eq!(played.stdout, oracle);
}
