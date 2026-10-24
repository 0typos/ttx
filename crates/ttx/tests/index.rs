//! `ttx index`, `ttx commands`, and `ttx search` over a terminal segment
//! shaped like a proxy's spool: keys and their return in one read, then the
//! echo, OSC 133 markers, and output.

use std::process::Command;

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Writer;

fn frame(n: u64, body: Body) -> Vec<u8> {
    ttx_frame::encode(&v1::Frame {
        time: Some(v1::Time {
            mono_ns: n,
            unix_ns: 1_700_000_000_000_000_000 + n * 1_000_000,
        }),
        body: Some(body),
    })
}

fn output(n: u64, data: &[u8]) -> Vec<u8> {
    frame(
        n,
        Body::Output(v1::Output {
            data: data.to_vec(),
            ..v1::Output::default()
        }),
    )
}

fn ttx(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .args(args)
        .output()
        .expect("run ttx");
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf-8")
}

#[test]
fn a_marked_command_is_derived_and_its_output_names_it() {
    let root = tempfile::tempdir().expect("tempdir");
    let terminal = Id::now().to_string();
    let dir = root.path().join("owned").join(&terminal);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let segment = Id::now();
    let mut w = Writer::create(&dir.join(format!("{segment}.seg")), segment).expect("create");
    let mut frames = vec![
        output(
            1,
            b"\x1b]7;file://h/srv/app\x07\x1b]133;A\x07$ \x1b]133;B\x07",
        ),
        frame(
            2,
            Body::Input(v1::Input {
                len: 11,
                enters: 1,
                ..v1::Input::default()
            }),
        ),
        output(3, b"make check\r\n\x1b]133;C\x07"),
    ];
    // Enough output to scroll the error off a 24-row screen.
    frames.push(output(4, b"error: widget-frobnicator failed\r\n"));
    for i in 0..30 {
        frames.push(output(5 + i, format!("noise {i}\r\n").as_bytes()));
    }
    frames.push(output(40, b"\x1b]133;D;2\x07\x1b]133;A\x07$ "));
    for f in &frames {
        w.append(f).expect("append");
    }
    w.sync().expect("sync");

    let db = root.path().join("i.sqlite");
    let db = db.to_str().expect("utf-8");
    let owned = root.path().join("owned");
    ttx(&["index", "--db", db, owned.to_str().expect("utf-8")]);

    let commands = ttx(&["commands", "--db", db]);
    let line = commands.lines().next().expect("one command");
    assert!(line.contains("/srv/app"), "{line}");
    assert!(
        line.ends_with("$ make check"),
        "text from the submitted line: {line}"
    );
    assert!(line.contains("     2  "), "exit code: {line}");

    let hits = ttx(&["search", "--db", db, "widget-frobnicator"]);
    assert!(hits.contains("[widget-frobnicator]"), "{hits}");
    assert!(hits.contains("under: $ make check"), "{hits}");
}
