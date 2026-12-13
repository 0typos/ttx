//! E7: asciicast exports played by asciinema and rendered by agg.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Writer;

use crate::common;

fn ttx(args: &[&str], env: &[(&str, &Path)]) -> Vec<u8> {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ttx"));
    c.env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL");
    c.args(args).stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().expect("run ttx");
    assert!(
        out.status.success(),
        "ttx {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn render(cast: &Path) -> Option<Vec<u8>> {
    if Command::new("agg").arg("--version").output().is_err() {
        eprintln!("agg not installed; render skipped");
        return None;
    }
    let gif = cast.with_extension("gif");
    let out = Command::new("agg")
        .arg(cast)
        .arg(&gif)
        .output()
        .expect("agg");
    assert!(
        out.status.success(),
        "agg: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(fs::read(gif).expect("rendered GIF"))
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
    let mut cat_args = vec!["debug", "cat"];
    cat_args.extend(seg.iter().map(String::as_str));
    let oracle = ttx(&cat_args, &[]);
    let cast = tmp.path().join("x.cast");
    std::fs::write(
        &cast,
        ttx(&["store", "export", dir.to_str().expect("utf-8")], &[]),
    )
    .expect("write");
    let played = Command::new("asciinema")
        .arg("cat")
        .arg(&cast)
        .output()
        .expect("asciinema cat");
    assert!(played.status.success());
    assert!(oracle.len() > 8000);
    assert_eq!(played.stdout, oracle);
    if let Some(gif) = render(&cast) {
        assert!(gif.starts_with(b"GIF89a"));
    }
}

#[test]
fn observed_export_matches_reference_playback_and_marks_loss() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let recording = tmp.path().join("observed");
    fs::create_dir(&recording).expect("recording directory");
    let segment = recording.join("1.seg");
    let id = Id::from_u128(1);
    let mut writer = Writer::create(&segment, id).expect("segment");
    let append = |w: &mut Writer, seconds, body| {
        let nanos = seconds * 1_000_000_000u64;
        let bytes = ttx_frame::encode(&v1::Frame {
            time: Some(v1::Time {
                mono_ns: nanos,
                unix_ns: if seconds == 3 { 1_000_000_000 } else { nanos },
            }),
            body: Some(body),
        });
        w.append(&bytes).expect("frame");
    };
    let state = |cols, rows| {
        Body::State(v1::State {
            cols,
            rows,
            ..Default::default()
        })
    };
    let output = |data: &[u8]| {
        Body::Output(v1::Output {
            data: data.to_vec(),
            ..Default::default()
        })
    };
    append(&mut writer, 1, state(20, 6));
    append(&mut writer, 1, output(b"hello \xc3"));
    append(&mut writer, 2, state(24, 7));
    append(&mut writer, 3, output(b"\xa9\r\n"));
    append(
        &mut writer,
        4,
        Body::Gap(v1::Gap {
            dropped: 3,
            lost_output_bytes: Some(42),
            ..Default::default()
        }),
    );
    writer.sync().expect("first segment");
    OpenOptions::new()
        .append(true)
        .open(segment)
        .expect("tail")
        .write_all(&[0])
        .expect("short prefix");
    let mut writer = Writer::create(&recording.join("2.seg"), id).expect("next segment");
    append(&mut writer, 5, output(b"after\r\n"));
    writer.sync().expect("next segment");
    fs::File::create(recording.join("3.seg")).expect("newest segment with buffered header");

    let cast = tmp.path().join("observed.cast");
    let reference = tmp.path().join("reference.cast");
    let expected = concat!(
        "{\"version\": 2, \"width\": 20, \"height\": 6, \"timestamp\": 1, \"ttx_start_ms\": 1000}\n",
        "[0.000000, \"o\", \"hello \"]\n",
        "[1.000000, \"r\", \"24x7\"]\n",
        "[2.000000, \"o\", \"é\\r\\n\"]\n",
        "[3.000000, \"m\", \"gap: 3 events lost — at least 42 output bytes lost host-wide\"]\n",
        "[3.000000, \"m\", \"gap: unreadable segment tail\"]\n",
        "[4.000000, \"o\", \"after\\r\\n\"]\n",
    );
    let exported = ttx(
        &["store", "export", recording.to_str().expect("utf-8")],
        &[],
    );
    assert_eq!(exported, expected.as_bytes());
    fs::write(&cast, exported).expect("cast");
    fs::write(&reference, expected).expect("reference");
    if let Ok(played) = Command::new("asciinema").arg("cat").arg(&cast).output() {
        assert!(played.status.success());
        assert_eq!(played.stdout, "hello é\r\nafter\r\n".as_bytes());
    }
    if let Some(gif) = render(&cast) {
        assert_eq!(gif, render(&reference).expect("reference GIF"));
    }
}

#[test]
fn byte_inspection_preserves_invalid_output_and_never_returns_inputs_or_environment() {
    use base64::Engine;
    let dir = tempfile::tempdir().expect("recording");
    let id = Id::from_u128(3);
    let mut writer = Writer::create(&dir.path().join(format!("{id}.seg")), id).expect("segment");
    let output = |data: &[u8]| {
        Body::Output(v1::Output {
            data: data.into(),
            ..Default::default()
        })
    };
    for body in [
        Body::Marker(v1::Marker {
            kind: ttx_api::ENVIRONMENT.into(),
            reason: "HOME=/fixture".into(),
            ..Default::default()
        }),
        Body::Input(v1::Input {
            admitted: b"fixture input".to_vec(),
            ..Default::default()
        }),
        output(&[0, 0xff, 0x1b, b'\n']),
        Body::Gap(v1::Gap {
            dropped: 1,
            ..Default::default()
        }),
        output("東京".as_bytes()),
    ] {
        writer
            .append(&ttx_frame::encode(&v1::Frame {
                time: None,
                body: Some(body),
            }))
            .expect("frame");
    }
    writer.sync().unwrap();
    let out = ttx(
        &["__export", dir.path().to_str().unwrap()],
        &[
            ("TTX_EXPORT_BYTES", Path::new("1")),
            ("TTX_EXPORT_ENVIRONMENT", Path::new("1")),
        ],
    );
    let result: serde_json::Value = serde_json::from_slice(&out).expect("one preview document");
    assert_eq!(result["schema"], "ttx.bytes/1");
    assert!(result.get("env").is_none());
    assert_eq!(result["marks"], serde_json::json!([[4, "Recording gap"]]));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(result["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        bytes,
        [b"\x00\xff\x1b\n".as_slice(), "東京".as_bytes()].concat()
    );
}

#[test]
fn sandboxed_export_distinguishes_absence_expiry_and_missing_command_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let id = Id::from_u128(42).to_string();
    let db = dir.path().join("index.sqlite");
    drop(ttx_index::Index::open(&db).unwrap());
    let exit = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(args)
            .output()
            .unwrap();
        assert!(out.stdout.is_empty());
        out.status.code().unwrap()
    };
    assert_eq!(exit(&["__export", path]), 81);
    for (name, expected) in [
        ("9-0.expired", 81),
        ("9-1.expired", 81),
        ("01ARZ3NDEKTSV4RRFFQ69G5FAV.expired", 82),
        ("unrecognized.expired", 86),
    ] {
        let recording = tempfile::tempdir().unwrap();
        fs::write(recording.path().join(name), "retention").unwrap();
        assert_eq!(
            exit(&["__export", recording.path().to_str().unwrap()]),
            expected,
            "{name}"
        );
    }
    fs::write(dir.path().join(format!("{id}.expired")), "retention").unwrap();
    assert_eq!(exit(&["__export", path]), 82);
    assert_eq!(
        exit(&["__export-command", db.to_str().unwrap(), &id, path, &id]),
        83
    );
}
