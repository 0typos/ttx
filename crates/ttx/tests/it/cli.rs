//! The inspection commands over a segment written the way ttxd writes it.

use std::path::Path;
use std::process::Command;

use ttx_frame::v1::{self, frame::Body};
use ttx_id::Id;
use ttx_log::Writer;

use crate::common;

fn frame(mono_ns: u64, body: Body) -> v1::Frame {
    v1::Frame {
        time: Some(v1::Time {
            mono_ns,
            unix_ns: 1_700_000_000_000_000_000 + mono_ns,
        }),
        body: Some(body),
    }
}

fn write_segment(path: &Path) {
    let mut writer = Writer::create(path, Id::now()).expect("create");
    let writer_ref = Some(v1::Writer {
        pid: 4,
        tgid: 4,
        fd: 1,
        comm: "cat".into(),
    });
    let frames = [
        frame(
            1,
            Body::Output(v1::Output {
                writer: writer_ref.clone(),
                data: b"hello\r\n".to_vec(),
                seq: 0,
                total: 7,
            }),
        ),
        frame(
            2,
            Body::Input(v1::Input {
                writer: writer_ref.clone(),
                seq: 0,
                total: 3,
                len: 3,
                enters: 0,
                withheld: false,
                ..v1::Input::default()
            }),
        ),
        frame(
            3,
            Body::Gap(v1::Gap {
                dropped: 9,
                last: None,
                reason: "ring overrun".into(),
                ..Default::default()
            }),
        ),
        frame(
            4,
            Body::Output(v1::Output {
                writer: writer_ref,
                data: b"bye\r\n".to_vec(),
                seq: 0,
                total: 5,
            }),
        ),
    ];
    for f in &frames {
        writer.append(&ttx_frame::encode(f)).expect("append");
    }
    writer.sync().expect("sync");
}

fn ttx(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(args)
        .output()
        .expect("run ttx")
}

#[test]
fn unseal_reports_an_incomplete_walk_and_still_converts_readable_segments() {
    use std::fs;
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().expect("store");
    let text = dir.path().join("text");
    fs::create_dir(&text).expect("text directory");
    let path = text.join("good.seg");
    let mut writer = Writer::create(&path, Id::now()).expect("segment");
    writer.append(&[42; 4096]).expect("frame");
    writer.sync().expect("sync");
    drop(writer);
    let good = fs::read(&path).expect("plain segment");
    let scratch = tempfile::tempdir_in(dir.path()).expect("scratch");
    assert!(
        ttx_log::Sealing::prepare(&path, scratch.path())
            .expect("prepare")
            .expect("sealable")
            .commit()
            .expect("seal")
    );

    // A run's ends go back as well (P105).
    let run = dir.path().join("runs/1000/run");
    fs::create_dir_all(&run).expect("run");
    let ends = run.join(ttx_log::piped::ENDS);
    let lines = [7u64.to_le_bytes().as_slice(), &[0; 24]]
        .concat()
        .repeat(300);
    fs::write(&ends, &lines).expect("ends");
    assert!(
        ttx_log::Sealing::prepare(&ends, scratch.path())
            .expect("prepare")
            .expect("sealable")
            .commit()
            .expect("seal")
    );
    let bad = text.join("bad.seg");
    fs::write(&bad, b"TTXSEG").expect("short header");
    let host = dir.path().join("host");
    fs::write(&host, b"not a directory").expect("invalid tree");
    symlink(&bad, text.join("link.seg")).expect("link");
    let unseal = || {
        Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("TTX_SOCKET", dir.path().join("absent.sock"))
            .args(["debug", "unseal"])
            .arg(dir.path())
            .output()
            .expect("unseal")
    };
    let out = unseal();
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "an incomplete scan must fail");
    assert!(
        error.contains("bad.seg") && error.contains("host"),
        "{error}"
    );
    assert!(!error.contains("link.seg"));
    assert_eq!(fs::read(path).expect("unsealed"), good);
    assert_eq!(fs::read(ends).expect("unsealed"), lines);

    fs::remove_file(bad).expect("remove damaged fixture");
    fs::remove_file(host).expect("remove invalid tree");
    let out = unseal();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"0 files unsealed\n");
}

#[test]
fn cat_emits_only_the_output_bytes_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seg = dir.path().join("a.seg");
    write_segment(&seg);
    let out = ttx(&["debug", "cat", seg.to_str().expect("utf8 path")]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"hello\r\nbye\r\n");
}

#[test]
fn dump_lists_one_line_per_frame_with_its_kind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seg = dir.path().join("a.seg");
    write_segment(&seg);
    let out = ttx(&["debug", "dump", seg.to_str().expect("utf8 path")]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[0].contains("output") && lines[0].contains("hello\\r\\n"));
    assert!(lines[1].contains("input") && lines[1].contains("3 bytes, 0 enter"));
    assert!(lines[2].contains("gap") && lines[2].contains("dropped 9"));
}

#[test]
fn several_segments_are_read_in_the_order_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    let a = dir.path().join("a.seg");
    let b = dir.path().join("b.seg");
    write_segment(&a);
    write_segment(&b);
    let out = ttx(&[
        "debug",
        "cat",
        a.to_str().expect("utf8 path"),
        b.to_str().expect("utf8 path"),
    ]);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"hello\r\nbye\r\nhello\r\nbye\r\n");
}

#[test]
fn a_missing_file_fails_with_a_message() {
    let out = ttx(&["debug", "dump", "/nonexistent/x.seg"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("open"));
}

#[test]
fn an_expired_segment_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seg = dir.path().join("01a174cb-d9a3-7e92-8952-afbfc943d3fa.seg");
    std::fs::write(seg.with_extension("expired"), "retention at 7\n").expect("expire");
    for args in [
        vec![
            "debug".to_owned(),
            "cat".to_owned(),
            seg.display().to_string(),
        ],
        vec![
            "store".to_owned(),
            "export".to_owned(),
            dir.path().display().to_string(),
        ],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .args(&args)
            .output()
            .expect("run ttx");
        assert!(!out.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("raw expired"),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn search_worker(
    db: &std::path::Path,
    req: &ttx_api::v1::SearchChildRequest,
) -> ttx_api::v1::SearchStoreReply {
    history_worker(db, "__search", req)
}

fn history_worker<R: ttx_frame::Message + Default>(
    db: &std::path::Path,
    operation: &str,
    req: &ttx_api::v1::SearchChildRequest,
) -> R {
    use std::io::Write;
    use ttx_frame::Message;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args([operation, &db.display().to_string()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&req.encode_to_vec())
        .expect("request");
    let out = child.wait_with_output().expect("reply");
    assert!(out.status.success());
    R::decode(out.stdout.as_slice()).expect("decode")
}

#[test]
fn owner_command_pages_restrict_text_ids_and_ties_before_the_limit() {
    use ttx_api::v1::{
        CommandFilters, CommandPageBefore, ListStoreCommandsReply, SearchChildRequest,
    };
    use ttx_id::Id;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("index.sqlite");
    let mut idx = ttx_index::Index::open(&db).unwrap();
    let id = Id::from_u128(1).to_string();
    let run = format!("runs/10/{id}");
    let shell = format!("owned/10/{id}");
    let keys = [
        format!("runs/100/{id}"),
        run.clone(),
        Id::from_u128(2).to_string(),
        id.clone(),
        shell.clone(),
        format!("owned/1/{id}"),
    ];
    for (i, key) in keys.iter().enumerate() {
        let cmd = ttx_model::Command {
            id: Id::from_u128(i as u128 + 1),
            start: ttx_model::Coord {
                segment: Id::from_u128(1),
                offset: 24,
                byte: 0,
            },
            start_ns: 42,
            end_ns: Some(43),
            text: Some("echo needle".into()),
            exit: Some(0),
            method: ttx_model::Method::Osc133,
            output: None,
            cwd: None,
            submission: None,
            principal: None,
            pid: None,
            ppid: None,
            stdio: None,
            cid: None,
            output_bytes: None,
            container: None,
        };
        idx.replace(
            key,
            "s",
            &ttx_index::Derived {
                commands: vec![cmd],
                ..Default::default()
            },
        )
        .unwrap();
    }
    drop(idx);
    let list = |req: &SearchChildRequest| -> ListStoreCommandsReply {
        history_worker(&db, "__commands", req)
    };
    let request = SearchChildRequest {
        owner_uid: Some(10),
        keys: vec![id.clone()],
        limit: 1,
        ..Default::default()
    };
    for oldest_first in [true, false] {
        let mut req = SearchChildRequest {
            oldest_first,
            ..request.clone()
        };
        let mut expected = [&run, &id, &shell];
        if !oldest_first {
            expected.reverse();
        }
        for key in expected {
            let reply = list(&req);
            assert!(reply.owner_applied && !reply.all_applied);
            assert_eq!(reply.commands.len(), 1);
            let row = &reply.commands[0];
            assert_eq!(&row.recording, key);
            req.page_before = Some(CommandPageBefore {
                start_ns: row.start_ns,
                id: row.id.clone(),
            });
        }
        assert!(list(&req).commands.is_empty());
    }
    let mut req = SearchChildRequest {
        limit: 50,
        query: "NEEDLE".into(),
        ..request
    };
    let names = |req: &SearchChildRequest| {
        list(req)
            .commands
            .into_iter()
            .map(|c| c.recording)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&req), [shell.clone(), id.clone(), run.clone()]);
    req.terminals_only = true;
    req.query.clear();
    assert_eq!(names(&req), [shell, id]);
    req.terminals_only = false;
    req.keys.clear();
    req.filters = Some(CommandFilters {
        kinds: vec!["pipes".into()],
        ..Default::default()
    });
    assert_eq!(names(&req), [run]);
    for (id, count) in [(1, 0), (2, 1), (3, 0), (5, 0)] {
        req.command_id = Some(Id::from_u128(id).to_bytes().to_vec());
        assert_eq!(names(&req).len(), count);
    }
}

#[test]
fn owner_search_scopes_both_directions_before_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("index.sqlite");
    let mut idx = ttx_index::Index::open(&db).unwrap();
    let id = ttx_id::Id::from_u128(1).to_string();
    let run = format!("runs/10/{id}");
    let shell = format!("owned/10/{id}");
    let other = format!("runs/100/{id}");
    let foreign_shell = format!("owned/1/{id}");
    let shared = ttx_id::Id::from_u128(2).to_string();
    for (n, key) in [&other, &run, &shared, &id, &shell, &foreign_shell]
        .into_iter()
        .enumerate()
    {
        let hit = ttx_index::Seen {
            terminal: key.clone(),
            kind: "committed".into(),
            first_unix_ns: n as u64,
            last_unix_ns: n as u64,
            from: None,
            to: None,
        };
        idx.replace(
            key,
            "s",
            &ttx_index::Derived {
                chunks: vec![(hit, "needle".into())],
                ..Default::default()
            },
        )
        .unwrap();
    }
    drop(idx);
    for oldest_first in [false, true] {
        let mut req = ttx_api::v1::SearchChildRequest {
            owner_uid: Some(10),
            keys: vec![id.clone()],
            oldest_first,
            query: "needle".into(),
            limit: 1,
            ..Default::default()
        };
        let mut expected = [&shell, &id, &run];
        if oldest_first {
            expected.reverse();
        }
        for key in expected {
            let reply = search_worker(&db, &req);
            assert!(reply.owner_applied, "worker ignored the owner's UID");
            assert_eq!(reply.hits.len(), 1);
            assert_eq!(&reply.hits[0].recording, key);
            assert!(!reply.next_cursor.is_empty());
            req.search_cursor = reply.next_cursor;
        }
        assert!(search_worker(&db, &req).hits.is_empty());
    }

    // No explicit terminal IDs are needed to search the UID's directories.
    for (kind, key) in [("pipes", run), ("shells", shell)] {
        let req = ttx_api::v1::SearchChildRequest {
            owner_uid: Some(10),
            query: "nee*".into(),
            limit: 10,
            filters: Some(ttx_api::v1::CommandFilters {
                kinds: vec![kind.into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        let reply = search_worker(&db, &req);
        assert_eq!(reply.hits.len(), 1);
        assert_eq!(reply.hits[0].recording, key);
    }
}

#[test]
fn the_search_child_answers_only_for_the_keys_it_is_given() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("index.sqlite");
    let mut idx = ttx_index::Index::open(&db).expect("index");
    let start = ttx_id::Id::from_u128(1);
    let end = ttx_id::Id::from_u128(2);
    let seen = |t: &str, last| ttx_index::Seen {
        terminal: t.into(),
        kind: "committed".into(),
        first_unix_ns: 1,
        last_unix_ns: 2,
        from: Some((start.to_bytes(), 42)),
        to: Some((last, 84)),
    };
    for key in ["mine", "theirs"] {
        let mut chunks = vec![(seen(key, end.to_bytes()), format!("needle in {key}"))];
        let mut commands = Vec::new();
        if key == "mine" {
            chunks.push((seen(key, start.to_bytes()), "needle on one segment".into()));
            commands.push(ttx_model::Command {
                output_bytes: None,
                container: None,
                id: ttx_id::Id::from_u128(3),
                start: ttx_model::Coord {
                    segment: start,
                    offset: 42,
                    byte: 0,
                },
                start_ns: 1,
                end_ns: Some(3),
                output: None,
                text: Some("make check".into()),
                exit: Some(0),
                cwd: Some("/srv/project".into()),
                method: ttx_model::Method::Osc133,
                submission: None,
                principal: None,
                pid: None,
                ppid: None,
                stdio: None,
                cid: None,
            });
        }
        let d = ttx_index::Derived {
            chunks,
            commands,
            ..Default::default()
        };
        idx.replace(key, "s", &d).expect("replace");
    }
    drop(idx);
    let req = ttx_api::v1::SearchChildRequest {
        query: "needle".into(),
        keys: vec!["mine".into()],
        limit: 10,
        all: false,
        filters: Some(ttx_api::v1::CommandFilters::default()),
        ..Default::default()
    };
    let reply = search_worker(&db, &req);
    assert!(reply.filters_applied);
    assert_eq!(reply.hits.len(), 2);
    for hit in &reply.hits {
        assert_eq!(hit.recording, "mine");
        assert_eq!(hit.kind, "committed");
        assert_eq!(hit.last_unix_ns, 2);
        assert_eq!(hit.offset, Some(42));
        assert_eq!(hit.command, "make check");
        assert_eq!(hit.cwd, "/srv/project");
        assert_eq!(hit.attribution, "osc133");
    }
    let ranged = reply
        .hits
        .iter()
        .find(|hit| hit.snippet == "[needle] in mine")
        .unwrap();
    assert_eq!(
        ranged.segment_range.as_deref(),
        Some(format!("{start}..{end}").as_str())
    );
    assert!(ranged.segment.is_empty());
    let single = reply
        .hits
        .iter()
        .find(|hit| hit.snippet == "[needle] on one segment")
        .unwrap();
    assert_eq!(single.segment, start.to_bytes());
    assert_eq!(single.segment_range, None);
}

#[test]
fn attach_shows_from_now_on_and_leaves_when_the_proxy_has_ended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let id = ttx_id::Id::now();
    let t = dir.path().join(id.to_string());
    std::fs::create_dir_all(&t).expect("mkdir");
    let seg_id = ttx_id::Id::now();
    let mut w = ttx_log::Writer::create(&t.join(format!("{seg_id}.seg")), seg_id).expect("seg");
    let frame = |body| {
        ttx_frame::encode(&ttx_frame::v1::Frame {
            time: None,
            body: Some(body),
        })
    };
    // A proxy long gone, and output from before attaching.
    w.append(&frame(ttx_frame::v1::frame::Body::Terminal(
        ttx_frame::v1::Terminal {
            proxy_pid: u32::MAX - 1,
            ..Default::default()
        },
    )))
    .expect("terminal");
    w.append(&frame(ttx_frame::v1::frame::Body::Output(
        ttx_frame::v1::Output {
            data: b"OLD-OUTPUT".to_vec(),
            ..Default::default()
        },
    )))
    .expect("output");
    w.sync().expect("sync");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ttx"))
        .env("XDG_STATE_HOME", common::state_home())
        .env_remove("TTX_SPOOL")
        .args(["attach", &id.to_string()])
        .env("TTX_SPOOL", dir.path())
        .output()
        .expect("run ttx attach");
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("OLD-OUTPUT"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("has ended"));
}

#[test]
fn attach_dispatches_observed_and_granted_requests_to_the_daemon() {
    let dir = tempfile::tempdir().expect("no daemon here");
    let id = ttx_id::Id::from_u128(1).to_string();
    let invoke = |flag: Option<&str>, grant: Option<&str>| {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_ttx"));
        command
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL");
        command
            .arg("attach")
            .args(flag)
            .arg(&id)
            .env("TTX_SOCKET", dir.path().join("absent.sock"))
            .env("TTX_SPOOL", dir.path())
            // `--observed` would otherwise ask sudo for its connection.
            .env("TTX_NO_SUDO", "1")
            .env_remove("TTX_TOKEN");
        if let Some(grant) = grant {
            command.env("TTX_TOKEN", grant);
        }
        let out = command.output().expect("run attach");
        assert!(!out.status.success());
        String::from_utf8(out.stderr).expect("UTF-8 error")
    };
    assert!(invoke(Some("--bogus"), None).contains("Usage: ttx attach"));
    assert!(invoke(Some("--observed"), Some("grant")).contains("only applies"));
    assert!(invoke(Some("--observed"), None).contains("absent.sock"));
    assert!(invoke(None, Some("grant")).contains("absent.sock"));
}

#[test]
fn browse_requires_both_streams_to_be_terminals() {
    use std::io::IsTerminal;
    use std::process::Stdio;

    let pty = std::fs::File::open("/dev/ptmx").expect("open test PTY");
    assert!(pty.is_terminal());
    let dir = tempfile::tempdir().expect("tempdir");
    for (stdin, stdout) in [
        (Stdio::null(), Stdio::piped()),
        (Stdio::from(pty.try_clone().unwrap()), Stdio::piped()),
        (Stdio::null(), Stdio::from(pty)),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_ttx"))
            .env("XDG_STATE_HOME", common::state_home())
            .env_remove("TTX_SPOOL")
            .arg("browse")
            .env("TTX_SOCKET", dir.path().join("absent.sock"))
            .env_remove("TTX_TOKEN")
            .stdin(stdin)
            .stdout(stdout)
            .output()
            .expect("run browse without an interactive terminal");
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains("ttx browse needs an interactive terminal")
        );
    }
}
