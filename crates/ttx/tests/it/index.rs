//! `ttx index build`, `ttx index commands`, and `ttx search` over a terminal segment
//! shaped like a proxy's spool: keys and their return in one read, then the
//! echo, OSC 133 markers, and output.

use std::process::Command;

use serde_json::Value;

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Writer;

use crate::common;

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
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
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
fn index_reports_unchanged_and_failed_recordings_separately() {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    let fixture = tempfile::tempdir().expect("fixture");
    let source = fixture.path().join("recordings");
    let db = fixture.path().join("index.sqlite");
    fs::create_dir_all(source.join(Id::from_u128(1).to_string())).expect("valid recording");
    fs::create_dir(source.join(OsStr::from_bytes(b"invalid-\xff")))
        .expect("invalid recording name");

    for expected in [
        "indexed 1 terminals, 0 unchanged",
        "indexed 0 terminals, 1 unchanged",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(["index", "build", "--db"])
            .arg(&db)
            .arg(&source)
            .output()
            .expect("run index");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("{expected}, 1 failed")),
            "{stderr}"
        );
        assert!(stderr.contains("terminal directory name"), "{stderr}");
    }
}

/// The status a worker of ttxd's ends with, asked over all of `db`.
fn worker_status(operation: &str, db: &std::path::Path) -> Option<i32> {
    use std::io::Write;
    use std::process::Stdio;
    use ttx_frame::Message;

    let request = ttx_api::v1::SearchChildRequest {
        all: true,
        query: "needle".into(),
        cursor_scope: "test".into(),
        limit: 10,
        ..Default::default()
    };
    let mut worker = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .arg(operation)
        .arg(db)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("worker");
    worker
        .stdin
        .take()
        .expect("input")
        .write_all(&request.encode_to_vec())
        .expect("request");
    worker.wait().expect("wait").code()
}

#[test]
fn a_worker_that_reads_a_damaged_index_says_so_by_its_status() {
    use std::fs;
    use ttx_api::index_notice::EXIT_INDEX_DAMAGED;

    let fixture = tempfile::tempdir().expect("fixture");
    let source = fixture.path().join("recordings");
    fs::create_dir_all(source.join(Id::from_u128(1).to_string())).expect("recording");
    let db = fixture.path().join("index.sqlite");
    ttx(&[
        "index",
        "build",
        "--db",
        db.to_str().expect("utf-8"),
        source.to_str().expect("utf-8"),
    ]);
    let sound = fs::read(&db).expect("index");
    let mut torn = sound.clone();
    // The header stays, so that it opens as an index of this release would.
    torn[4096..].fill(0xff);
    let cases = [
        ("sound", sound, Some(0)),
        ("pages torn", torn, Some(EXIT_INDEX_DAMAGED)),
        ("no database", vec![b'x'; 8192], Some(EXIT_INDEX_DAMAGED)),
    ];
    for (case, bytes, expected) in cases {
        fs::write(&db, bytes).expect("index");
        for operation in ["__search", "__commands", "__watch-commands"] {
            assert_eq!(
                worker_status(operation, &db),
                expected,
                "{case}: {operation}"
            );
        }
    }
}

#[test]
fn standalone_index_scrubs_on_an_empty_scan_or_after_a_later_root_error() {
    use std::fs;

    const TEXT: &str = "syntheticdeletionwitness";
    for missing_root in [false, true] {
        let fixture = tempfile::tempdir().expect("fixture");
        let db = fixture.path().join("index.sqlite");
        let source = fixture.path().join("recordings");
        let empty = fixture.path().join("empty");
        let absent = fixture.path().join("absent");
        let id = Id::from_u128(1).to_string();
        let recording = source.join(&id);
        fs::create_dir_all(&recording).expect("recording");
        fs::create_dir(&empty).expect("empty source");
        let segment = Id::from_u128(2);
        let mut writer =
            Writer::create(&recording.join(format!("{segment}.seg")), segment).expect("segment");
        writer
            .append(&output(1, format!("{TEXT}\r\n").as_bytes()))
            .expect("recorded output");
        writer.sync().expect("save recording");
        drop(writer);
        let db_arg = db.to_str().expect("database path");
        ttx(&["index", "build", "--db", db_arg, source.to_str().unwrap()]);
        let mut idx = ttx_index::Index::open(&db).expect("keep the database open");

        let has_text = || {
            [db.clone(), fixture.path().join("index.sqlite-wal")]
                .into_iter()
                .filter(|path| path.exists())
                .map(|path| fs::read(path).expect("read index file"))
                .any(|bytes| {
                    bytes
                        .windows(TEXT.len())
                        .any(|window| window == TEXT.as_bytes())
                })
        };
        assert!(has_text(), "the index on disk contains the synthetic text");
        if missing_root {
            ttx_log::tombstone::bury(&recording, "test deletion").expect("tombstone");
            let error = Command::new(env!("CARGO_BIN_EXE_ttx"))
                .env("XDG_STATE_HOME", common::state_home())
                .env_remove("TTX_SPOOL")
                .args(["index", "build", "--db", db_arg])
                .arg(&source)
                .arg(&absent)
                .output()
                .expect("run index");
            assert!(!error.status.success());
            assert!(
                String::from_utf8_lossy(&error.stderr)
                    .contains(&format!("read {}", absent.display()))
            );
        } else {
            assert!(idx.forget(&id).expect("queue deletion"));
            assert!(
                has_text(),
                "the queued deletion still needs a physical scrub"
            );
            ttx(&["index", "build", "--db", db_arg, empty.to_str().unwrap()]);
        }
        assert_eq!(
            idx.ingested(&id).unwrap().as_deref(),
            Some(ttx_index::DELETED)
        );
        assert!(!has_text(), "deleted text remains in an index file");
    }
}

#[test]
fn the_running_indexer_indexes_a_recording_created_after_startup() {
    use std::fs;
    use std::process::Child;
    use std::time::{Duration, Instant};

    struct Indexer(Child);
    impl Drop for Indexer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let root = tempfile::tempdir().expect("tempdir");
    for directory in ["terminals", "owned", "runs", "host"] {
        fs::create_dir(root.path().join(directory)).expect("store directory");
    }
    let indexer = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .arg("__indexd")
        .arg(root.path())
        .spawn()
        .expect("start indexer");
    let mut indexer = Indexer(indexer);
    let index = root.path().join("index");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !index.join("commands-head").exists() {
        assert!(indexer.0.try_wait().expect("check indexer").is_none());
        assert!(Instant::now() < deadline, "indexer never completed startup");
        std::thread::sleep(Duration::from_millis(20));
    }

    let id = Id::now().to_string();
    let recording = root.path().join("terminals").join(&id);
    fs::create_dir(&recording).expect("recording");
    let segment = Id::now();
    let mut writer =
        Writer::create(&recording.join(format!("{segment}.seg")), segment).expect("create segment");
    for n in 1..=30 {
        writer
            .append(&output(n, b"newrecordingword\r\n"))
            .expect("append");
    }
    writer.sync().expect("sync");

    let db = index.join("index.sqlite");
    let db = db.to_str().expect("UTF-8 test path");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let found = ttx(&["search", "--db", db, "newrecordingword"]);
        if found.contains(&id) {
            break;
        }
        assert!(indexer.0.try_wait().expect("check indexer").is_none());
        assert!(Instant::now() < deadline, "new recording was not indexed");
        std::thread::sleep(Duration::from_millis(20));
    }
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
    ttx(&["index", "build", "--db", db, owned.to_str().expect("utf-8")]);

    let commands = ttx(&["index", "commands", "--db", db]);
    let line = commands.lines().next().expect("one command");
    assert!(line.contains("/srv/app"), "{line}");
    assert!(
        line.ends_with("/srv/app  make check"),
        "text from the submitted line, prompt cut: {line}"
    );
    assert!(line.contains("     2  osc133"), "exit code: {line}");

    let printed = ttx(&["search", "--db", db, "widget-frobnicator"]);
    assert_eq!(
        ttx(&["search", "--db", db, "-j", "widget-frobnicator"]),
        printed
    );
    let hits = common::contract::assert_printed(printed.as_bytes(), "ttx.search/1");
    let hit = hits["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|hit| hit["metadata"]["command"] == "make check")
        .expect("command-attributed hit");
    assert_eq!(hit["metadata"]["recording"], terminal);
    assert_eq!(hit["metadata"]["directory"], "/srv/app");
    assert_eq!(hit["metadata"]["attribution"], "osc133");
    let command_id = hit["metadata"]["command_id"]
        .as_str()
        .expect("the command's id");
    assert!(command_id.parse::<Id>().is_ok(), "{command_id}");
    assert!(line.starts_with(command_id), "the listed command's: {line}");
    assert!(
        hit["match"]["text"]
            .as_str()
            .unwrap()
            .contains("[widget-frobnicator]")
    );
    assert_eq!(hit["replay"]["status"], "available");
    assert_eq!(hit["replay"]["segment"], segment.to_string());
    let offset = hit["replay"]["offset"]
        .as_u64()
        .expect("offset")
        .to_string();
    assert_eq!(
        ttx(&["search", "--db", db, "no-such-match"]),
        "{\"schema\":\"ttx.search/1\",\"items\":[]}\n"
    );
    let invalid = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .current_dir(root.path())
        .args(["search", "--db", "--pretty", "widget-frobnicator"])
        .output()
        .expect("run ttx");
    assert!(!invalid.status.success());
    assert!(!root.path().join("--pretty").exists());

    let pretty = ttx(&["search", "--db", db, "--pretty", "widget-frobnicator"]);
    assert!(pretty.contains("Matched output ("));
    assert!(pretty.contains("\nMetadata\n"));
    assert!(pretty.contains("\nReplay\n"));
    assert!(pretty.contains("Command      make check"));
    assert!(!pretty.contains('\x1b'));
    // The hit says where to replay from, and that replay shows it.
    let seg = dir.join(format!("{segment}.seg"));
    let shown = ttx(&[
        "debug",
        "cat",
        "--from",
        &offset,
        seg.to_str().expect("utf-8"),
    ]);
    assert!(shown.contains("widget-frobnicator"), "{shown}");

    // A rejected boundary stays rejected through a re-derivation.
    let id = line.split_whitespace().next().expect("id");
    ttx(&["index", "assert", "--db", db, "reject", id, "not a command"]);
    ttx(&["index", "build", "--db", db, owned.to_str().expect("utf-8")]);
    assert_eq!(ttx(&["index", "commands", "--db", db]), "");
    // Splitting at its return brings it back as an asserted command.
    let subs = ttx(&["index", "submissions", "--db", db]);
    let sub = subs.split_whitespace().next().expect("a submission");
    ttx(&["index", "assert", "--db", db, "split", sub]);
    ttx(&["index", "build", "--db", db, owned.to_str().expect("utf-8")]);
    let again = ttx(&["index", "commands", "--db", db]);
    assert!(again.contains("asserted"), "{again}");

    // Retracting the reject brings the marked command back beside the split.
    let made = ttx(&["index", "assertions", "--db", db]);
    let reject = made
        .lines()
        .find(|l| l.contains("reject"))
        .and_then(|l| l.split_whitespace().next())
        .expect("the reject");
    ttx(&[
        "index",
        "assert",
        "--db",
        db,
        "retract",
        reject,
        "wrong call",
    ]);
    ttx(&["index", "build", "--db", db, owned.to_str().expect("utf-8")]);
    let back = ttx(&["index", "commands", "--db", db]);
    assert!(back.contains("osc133"), "{back}");
    let made = ttx(&["index", "assertions", "--db", db]);
    assert!(
        made.lines()
            .any(|l| l.contains("reject") && l.contains("superseded")),
        "{made}"
    );
}

#[test]
fn an_unmarked_bash_command_is_derived_from_the_hosts_process_facts() {
    let root = tempfile::tempdir().expect("tempdir");
    let terminal = Id::now();
    let tty = v1::TtyRef {
        tty_ptr: 0xabc,
        index: 3,
    };
    let process = |pid: u32, ppid: u32, comm: &str| v1::Process {
        pid,
        tgid: pid,
        ppid,
        pgid: pid,
        sid: 100,
        comm: comm.into(),
    };
    // In the order the store writes them: the shell's exec before the
    // terminal frame, which comes with the first byte.
    let host = [
        frame(
            1,
            Body::Exec(v1::Exec {
                process: Some(process(100, 1, "bash")),
                ctty: Some(tty),
                ..v1::Exec::default()
            }),
        ),
        frame(
            2,
            Body::Terminal(v1::Terminal {
                id: terminal.to_bytes().to_vec(),
                boot_id: "b".into(),
                tty: Some(tty),
                subtype: 0,
                proxy_pid: 0,
                proxy_start: 0,
                origin: None,
            }),
        ),
        frame(
            6,
            Body::Handoff(v1::Handoff {
                caller: Some(process(200, 100, "bash")),
                tty: Some(tty),
                target_pgrp: 200,
                ret: 0,
            }),
        ),
        frame(
            7,
            Body::Exec(v1::Exec {
                process: Some(process(200, 100, "false")),
                ctty: Some(tty),
                ..v1::Exec::default()
            }),
        ),
        frame(
            8,
            Body::Exit(v1::Exit {
                process: Some(process(200, 100, "false")),
                ctty: Some(tty),
                exit_code: 0x100,
            }),
        ),
        frame(
            9,
            Body::Handoff(v1::Handoff {
                caller: Some(process(100, 1, "bash")),
                tty: Some(tty),
                target_pgrp: 100,
                ret: 0,
            }),
        ),
    ];
    let write = |dir: &std::path::Path, frames: &[Vec<u8>]| {
        std::fs::create_dir_all(dir).expect("mkdir");
        let seg = Id::now();
        let mut w = Writer::create(&dir.join(format!("{seg}.seg")), seg).expect("create");
        for f in frames {
            w.append(f).expect("append");
        }
        w.sync().expect("sync");
    };
    write(&root.path().join("host").join("boot-1"), &host);
    write(
        &root.path().join("terminals").join(terminal.to_string()),
        &[
            output(2, b"bash-5.3$ "),
            frame(
                4,
                Body::Input(v1::Input {
                    len: 6,
                    enters: 1,
                    ..v1::Input::default()
                }),
            ),
            output(5, b"false\r\n"),
            output(10, b"bash-5.3$ "),
        ],
    );
    let db = root.path().join("i.sqlite");
    let db = db.to_str().expect("utf-8");
    let terminals = root.path().join("terminals");
    ttx(&[
        "index",
        "build",
        "--db",
        db,
        terminals.to_str().expect("utf-8"),
    ]);
    let commands = ttx(&["index", "commands", "--db", db]);
    let line = commands.lines().next().expect("one command");
    assert!(line.ends_with("bash-5.3$ false"), "{line}");
    assert!(
        line.contains("     1  "),
        "exit from the exit frame: {line}"
    );
}

#[test]
fn the_daemons_copy_of_an_owned_terminal_is_left_to_the_spool() {
    let root = tempfile::tempdir().expect("tempdir");
    let write = |dir: &std::path::Path, frames: &[Vec<u8>]| {
        std::fs::create_dir_all(dir).expect("mkdir");
        let seg = Id::now();
        let mut w = Writer::create(&dir.join(format!("{seg}.seg")), seg).expect("create");
        for f in frames {
            w.append(f).expect("append");
        }
        w.sync().expect("sync");
    };
    let observed = Id::now();
    let tty = v1::TtyRef {
        tty_ptr: 0xabc,
        index: 9,
    };
    let terminal_frame = |id: Id, proxy_pid: u32| {
        frame(
            1,
            Body::Terminal(v1::Terminal {
                id: id.to_bytes().to_vec(),
                boot_id: "boot-1".into(),
                tty: Some(tty),
                subtype: 0,
                proxy_pid,
                proxy_start: 0,
                origin: None,
            }),
        )
    };
    write(
        &root.path().join("host").join("boot-1"),
        &[terminal_frame(observed, 0)],
    );
    write(
        &root.path().join("terminals").join(observed.to_string()),
        &[
            frame(
                2,
                Body::Input(v1::Input {
                    writer: Some(v1::Writer {
                        pid: 777,
                        tgid: 777,
                        fd: 3,
                        comm: "ttx".into(),
                    }),
                    len: 1,
                    ..v1::Input::default()
                }),
            ),
            output(3, b"seen-twice\r\n"),
        ],
    );
    let owned = Id::now();
    write(
        &root.path().join("owned").join(owned.to_string()),
        &[terminal_frame(owned, 777), output(3, b"seen-twice\r\n")],
    );
    let db = root.path().join("i.sqlite");
    let db = db.to_str().expect("utf-8");
    let dirs = [root.path().join("terminals"), root.path().join("owned")];
    ttx(&[
        "index",
        "build",
        "--db",
        db,
        dirs[0].to_str().expect("utf-8"),
        dirs[1].to_str().expect("utf-8"),
    ]);
    let hits = serde_json::from_str::<Value>(&ttx(&["search", "--db", db, "seen-twice"]))
        .expect("JSON")["items"]
        .as_array()
        .expect("items")
        .clone();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(hits[0]["metadata"]["recording"], owned.to_string());
}

/// Wait until the shell has drawn `n` prompts.
fn prompts(shown: &std::sync::Mutex<Vec<u8>>, n: usize) {
    let start = std::time::Instant::now();
    loop {
        let seen = shown.lock().expect("output");
        let drawn = seen.windows(7).filter(|w| *w == b"\x1b]133;B").count();
        if drawn >= n {
            return;
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "{drawn} of {n} prompts: {}",
            String::from_utf8_lossy(&seen)
        );
        drop(seen);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// `ttx shell` says which program holds its terminal, so what is typed to a shell inside the
/// shell belongs to that shell's own process, which ends with its own exit code. What
/// the session was started with is listed as well, and holds none of them.
#[test]
fn commands_given_to_a_shell_in_a_ttx_shell_are_held_by_its_process() {
    use std::io::{Read, Write};
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let mut shell = Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("TTX_SPOOL", &spool)
        .env("TTX_SOCKET", tmp.path().join("no-daemon"))
        .env(
            "PS1",
            "\\[\\e]133;D;$?\\a\\e]133;A\\a\\]$ \\[\\e]133;B\\a\\]",
        )
        .env("PS0", "\\e]133;C\\a")
        .args(["shell", "bash", "--norc", "--noprofile", "-i"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let shown = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut out = shell.stdout.take().expect("stdout");
    let sink = shown.clone();
    let reader = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = out.read(&mut buf) {
            sink.lock().expect("output").extend_from_slice(&buf[..n]);
        }
    });
    let mut keys = shell.stdin.take().expect("stdin");
    for (i, line) in [
        "echo before",
        "bash --norc --noprofile -i",
        "echo inside",
        "exit 3",
        "echo after",
        // The shell has the terminal between these two for no time that is seen.
        "bash --norc --noprofile -i; bash --norc --noprofile -i",
        "echo first",
        "exit 4",
        "echo second",
        "exit 5",
    ]
    .iter()
    .enumerate()
    {
        prompts(&shown, i + 1);
        write!(keys, "{line}\r").expect("type");
    }
    prompts(&shown, 11);
    drop(keys);
    shell.wait().expect("wait");
    reader.join().expect("reader");

    let db = tmp.path().join("index.sqlite");
    let (db, spool) = (db.to_str().expect("utf-8"), spool.to_str().expect("utf-8"));
    ttx(&["index", "build", "--db", db, spool]);
    let index = ttx_index::Index::open(std::path::Path::new(db)).expect("open");
    let rows = index.commands(20).expect("commands");
    let row = |text: &str| {
        rows.iter()
            .find(|r| r.text.as_deref() == Some(text))
            .unwrap_or_else(|| panic!("no {text}: {rows:?}"))
    };
    let given = rows
        .iter()
        .find(|r| r.method == "exec-argv")
        .unwrap_or_else(|| panic!("not what it was started with: {rows:?}"));
    assert_eq!(given.text.as_deref(), Some("bash --norc --noprofile -i"));
    assert!(given.pid.is_some() && given.ppid.is_none(), "{rows:?}");
    assert!(given.end_ns.is_some() && given.exit.is_some(), "{rows:?}");
    let here = std::env::current_dir().expect("directory");
    assert_eq!(given.cwd.as_deref(), here.to_str());
    let nested = rows
        .iter()
        .find(|r| r.text == given.text && r.id != given.id)
        .unwrap_or_else(|| panic!("no nested shell: {rows:?}"));
    assert_eq!((nested.exit, nested.ppid), (Some(3), None), "{rows:?}");
    assert!(nested.pid.is_some(), "{rows:?}");
    for text in ["echo inside", "exit 3"] {
        assert_eq!(row(text).ppid, nested.pid, "{rows:?}");
        assert!(row(text).end_ns <= nested.end_ns, "{rows:?}");
    }
    assert_eq!(row("echo inside").exit, Some(0), "{rows:?}");
    for text in ["echo before", "echo after"] {
        assert_eq!(
            (row(text).exit, row(text).ppid),
            (Some(0), None),
            "{rows:?}"
        );
    }
    let both = row("bash --norc --noprofile -i; bash --norc --noprofile -i");
    assert_eq!((both.exit, both.ppid), (Some(5), None), "{rows:?}");
    for text in ["echo first", "exit 4", "echo second", "exit 5"] {
        assert_eq!(row(text).ppid, both.pid, "{rows:?}");
    }
    assert_eq!(rows.len(), 11, "{rows:?}");
}
