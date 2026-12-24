//! E7: asciicast exports played by asciinema and rendered by agg.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Writer;
use ttx_model::{Coord, Method, OutputBounds};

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

/// An `ssh` whose far side marks nothing, across a segment boundary: read with exact bounds,
/// with only an end time, and while it runs.
#[test]
fn a_relay_is_read_as_its_inputs_wherever_its_end_is_known_from() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (Id::from_u128(3), Id::from_u128(4));
    let output = |data: &str| {
        Body::Output(v1::Output {
            data: data.as_bytes().into(),
            ..Default::default()
        })
    };
    let typed = |len| {
        Body::Input(v1::Input {
            len,
            enters: 1,
            source: v1::Source::Keyboard.into(),
            ..Default::default()
        })
    };
    let sent = Body::Input(v1::Input {
        len: 7,
        enters: 1,
        source: v1::Source::Queue.into(),
        principal: "uid1000/bot".into(),
        admitted: b"uptime\r".to_vec(),
        raw: true,
        ..Default::default()
    });
    let script = |cid, text: &str| {
        Body::Script(v1::Script {
            pid: 7,
            cid,
            name: "deploy.sh".into(),
            size: text.len() as u64,
            text: text.into(),
            ..Default::default()
        })
    };
    // A frame a second; gives where each one starts.
    let write = |segment: Id, from: u64, bodies: Vec<Body>| {
        let path = dir.path().join(format!("{segment}.seg"));
        let mut writer = Writer::create(&path, segment).unwrap();
        let mut offsets = Vec::new();
        for (at, body) in (from..).zip(bodies) {
            offsets.push(writer.position());
            let time = v1::Time {
                unix_ns: at * 1_000_000_000,
                ..Default::default()
            };
            writer
                .append(&ttx_frame::encode(&v1::Frame {
                    time: Some(time),
                    body: Some(body),
                }))
                .unwrap();
        }
        writer.sync().unwrap();
        offsets
    };
    let start = "\x1b]133;C\x07";
    let a = write(
        first,
        1,
        vec![
            output("near$ ssh far\r\n"),
            output(&format!("{start}Welcome\r\nfar$ ")),
            script(0, "echo far\n"),
            typed(3),
            output("ls\r\na b\r\nfar$ "),
        ],
    );
    let end = "\r\n up 3 days\r\nfar$ ";
    let b = write(
        second,
        5,
        vec![
            sent,
            output(&format!("uptime{end}\x1b]133;D;0\x07near$ ")),
            typed(5),
            output("next\r\nnot the relay's\r\n"),
            script(9, "echo run\n"),
        ],
    );
    let coord = |segment, offset, byte| Coord {
        segment,
        offset,
        byte,
    };
    let command = |id, end_ns, bounds| ttx_model::Command {
        id: Id::from_u128(id),
        start: coord(first, a[1], start.len() as u32 - 1),
        start_ns: 2_000_000_000,
        end_ns,
        output: bounds,
        text: Some("ssh far".into()),
        exit: None,
        cwd: None,
        method: Method::Osc133,
        submission: None,
        principal: None,
        pid: None,
        ppid: None,
        stdio: None,
        cid: None,
        container: None,
        output_bytes: None,
    };
    let bounds = OutputBounds {
        from: coord(first, a[1], start.len() as u32),
        to: coord(second, b[1], ("uptime".len() + end.len()) as u32),
        first_witness: first,
        last_witness: second,
    };
    let run = ttx_model::Command {
        cid: Some(9),
        method: Method::KernelArgv,
        ..command(13, Some(6_000_000_000), None)
    };
    let silent = ttx_model::Command {
        cid: Some(8),
        method: Method::KernelArgv,
        ..command(14, Some(6_000_000_000), None)
    };
    let recording = Id::from_u128(42).to_string();
    let store = tempfile::tempdir().unwrap();
    let db = store.path().join("index.sqlite");
    let mut index = ttx_index::Index::open(&db).unwrap();
    let derived = ttx_index::Derived {
        chunks: Vec::new(),
        submissions: Vec::new(),
        commands: vec![
            command(10, Some(6_000_000_000), Some(bounds)),
            command(11, Some(6_000_000_000), None),
            command(12, None, None),
            run,
            silent,
        ],
    };
    index.replace(&recording, "fixture", &derived).unwrap();
    drop(index);
    let read = |id: u128| {
        Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .env("TTX_EXPORT_INPUTS", "1")
            .args(["__export-command", db.to_str().unwrap(), &recording])
            .args([dir.path().to_str().unwrap(), &Id::from_u128(id).to_string()])
            .output()
            .unwrap()
    };
    for (id, name) in [
        (10, "exact bounds"),
        (11, "an end time"),
        (12, "still open"),
    ] {
        let out = read(id);
        let document: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{name}: {e}: {}", String::from_utf8_lossy(&out.stderr)));
        let inputs = document["inputs"].as_array().unwrap();
        let said = |i: usize, key: &str| inputs[i][key].as_str().unwrap_or("-").to_owned();
        assert_eq!(document["open"], id == 12, "{name}");
        assert_eq!(document["late"], false, "{name}");
        assert_eq!(document["total"], if id == 12 { 3 } else { 2 }, "{name}");
        assert_eq!(said(0, "output"), "Welcome\r\n", "{name}");
        assert_eq!(
            ["source", "line", "output"].map(|key| said(1, key)),
            ["keyboard", "ls", "a b\r\n"],
            "{name}"
        );
        assert_eq!(
            ["source", "principal", "sent"].map(|key| said(2, key)),
            ["queue", "uid1000/bot", "uptime\r"],
            "{name}"
        );
        let scripts = document["scripts"].as_array().unwrap();
        assert_eq!(scripts[0]["text"], "echo far\n", "{name}");
        assert_eq!(scripts.len(), if id == 12 { 2 } else { 1 }, "{name}");
        assert!(said(2, "output").starts_with(" up 3 days\r\n"), "{name}");
        let whole = inputs.iter().map(|i| i["output"].as_str().unwrap());
        let next = whole.collect::<String>().contains("not the relay's");
        assert_eq!(next, id == 12, "{name}: stops where the command did");
    }
    // A run's command has no terminal: the scripts it gave to ssh are all of its input.
    let document: serde_json::Value = serde_json::from_slice(&read(13).stdout).unwrap();
    assert_eq!(document["inputs"], serde_json::json!([]));
    assert_eq!(document["scripts_total"], 1, "only those that name it");
    assert_eq!(document["scripts"][0]["text"], "echo run\n");
    assert_eq!(read(14).status.code(), Some(85), "it gave none");
    // The segment it started in has expired: what is left is read, and said to be the end.
    fs::write(dir.path().join(format!("{first}.expired")), "retention").unwrap();
    for id in [10, 11, 12] {
        let document: serde_json::Value = serde_json::from_slice(&read(id).stdout).unwrap();
        assert_eq!(document["late"], true, "{id}");
        assert_eq!(document["inputs"][0]["principal"], "uid1000/bot", "{id}");
    }
}

/// More than is read at once: the end of it is, and that is said. A cut within a full-screen
/// program does not make inputs of its keys.
#[test]
fn a_long_relay_gives_its_latest_inputs() {
    long_relay("", 1, false);
    long_relay("\x1b[?1049h", 0, false);
    // It started in a segment of its own, none of which is read for inputs.
    long_relay("", 1, true);
}

fn long_relay(screen: &str, total: u64, split: bool) {
    let dir = tempfile::tempdir().unwrap();
    let segment = Id::from_u128(3);
    let create = |id: Id| Writer::create(&dir.path().join(format!("{id}.seg")), id).unwrap();
    let mut writer = create(segment);
    let mut offsets = Vec::new();
    let mut append = |body| {
        if split && offsets.len() == 3 {
            writer.sync().unwrap();
            writer = create(Id::from_u128(4));
        }
        offsets.push(writer.position());
        // The clock was set back after the first frame, which is before the command.
        let at = match offsets.len() {
            1 => 1_000_000,
            n => n as u64,
        };
        let time = v1::Time {
            unix_ns: 1_000_000_000 * at,
            ..Default::default()
        };
        writer
            .append(&ttx_frame::encode(&v1::Frame {
                time: Some(time),
                body: Some(body),
            }))
            .unwrap();
    };
    let output = |data: Vec<u8>| {
        Body::Output(v1::Output {
            data,
            ..Default::default()
        })
    };
    append(output(b"near$ ".to_vec()));
    append(output(format!("\x1b]133;C\x07{screen}").into_bytes()));
    append(Body::Script(v1::Script {
        name: "deploy.sh".into(),
        text: "echo far\n".into(),
        ..Default::default()
    }));
    let lines = [b"y".repeat(1022).as_slice(), b"\r\n"]
        .concat()
        .repeat(1024);
    for name in ["first", "second"] {
        append(Body::Input(v1::Input {
            len: name.len() as u32 + 1,
            enters: 1,
            source: v1::Source::Keyboard.into(),
            ..Default::default()
        }));
        append(output(format!("{name}\r\n").into_bytes()));
        for _ in 0..if name == "first" { 40 } else { 1 } {
            append(output(lines.clone()));
        }
    }
    writer.sync().unwrap();
    let store = tempfile::tempdir().unwrap();
    let db = store.path().join("index.sqlite");
    let recording = Id::from_u128(42).to_string();
    let command = |id, end_ns| ttx_model::Command {
        id: Id::from_u128(id),
        start: Coord {
            segment,
            offset: offsets[1],
            byte: 7,
        },
        start_ns: 2_000_000_000,
        end_ns,
        output: None,
        text: Some("ssh far".into()),
        exit: None,
        cwd: None,
        method: Method::Osc133,
        submission: None,
        principal: None,
        pid: None,
        ppid: None,
        stdio: None,
        cid: None,
        container: None,
        output_bytes: None,
    };
    let derived = ttx_index::Derived {
        chunks: Vec::new(),
        submissions: Vec::new(),
        commands: vec![command(10, None), command(11, Some(500_000_000_000))],
    };
    let mut index = ttx_index::Index::open(&db).unwrap();
    index.replace(&recording, "fixture", &derived).unwrap();
    drop(index);
    for id in [10, 11] {
        let out = ttx(
            &[
                "__export-command",
                db.to_str().unwrap(),
                &recording,
                dir.path().to_str().unwrap(),
                &Id::from_u128(id).to_string(),
            ],
            &[("TTX_EXPORT_INPUTS", Path::new("1"))],
        );
        let document: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            (&document["late"], &document["total"]),
            (&true.into(), &total.into()),
            "{id} {screen:?}"
        );
        assert_eq!(document["scripts"][0]["text"], "echo far\n", "{id} {split}");
        assert_eq!(document["scripts_total"], 1, "{id} {split}");
        if total > 0 {
            assert_eq!(document["inputs"][1]["line"], "second", "{id}");
        }
    }
}
