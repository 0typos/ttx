use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use ttx_bpf_event::RULE_NO_OUTPUT;

use super::*;
use crate::mute::Mutes;
use crate::script::{Place, Started};

/// A process that reads as `ssh 60`, a login on the host "60", with a script as its input.
struct Ssh {
    process: Child,
    _dir: tempfile::TempDir,
}

impl Ssh {
    fn given(script: &str) -> Ssh {
        use std::os::unix::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deploy.sh");
        fs::write(&path, script).unwrap();
        let process = Command::new("sleep")
            .arg0("ssh")
            .arg("60")
            .stdin(fs::File::open(&path).unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        // The kernel says that it runs a program just before its arguments can be read. The
        // event of an exec comes after both.
        let arguments = format!("/proc/{}/cmdline", process.id());
        while !fs::read(&arguments).unwrap().starts_with(b"ssh\0") {
            std::thread::yield_now();
        }
        Ssh { process, _dir: dir }
    }

    /// As the kernel would report it just now, on the terminal `tty_ptr`.
    fn started(&self, tty_ptr: u64) -> Started {
        Started {
            tgid: self.process.id(),
            uid: me(),
            ts_ns: crate::live::clock_ns(libc::CLOCK_MONOTONIC),
            tty_ptr,
        }
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn me() -> u32 {
    // SAFETY: getuid cannot fail.
    unsafe { libc::getuid() }
}

fn scripts(dir: &Path) -> Vec<v1::Script> {
    frames(dir)
        .into_iter()
        .filter_map(|frame| match frame.body {
            Some(Body::Script(script)) => Some(script),
            _ => None,
        })
        .collect()
}

/// A store with a terminal 10 that `uid` leads, and its recording.
fn terminal_of(root: &Path, uid: u32) -> (Store, PathBuf) {
    let mut store = Store::open(root, "boot".into(), Clock::now()).unwrap();
    store.scripts = Some(crate::script::Scripts::start().unwrap());
    let mut w = Written::default();
    let id = store
        .bytes(&header(10, 1, PTY_TYPE_SLAVE, 1, 1), b"$ ", &mut w)
        .unwrap()
        .unwrap();
    let taken = MetaEvent {
        kind: ttx_bpf_event::KIND_CTTY,
        uid,
        ..release(10, 1)
    };
    store.meta(&taken, &mut w).unwrap();
    let shell = MetaEvent {
        uid,
        ..exec(1, 10, 1)
    };
    store.meta(&shell, &mut w).unwrap();
    (store, root.join("terminals").join(id.to_string()))
}

fn keep(store: &mut Store, started: &Started, place: Place) {
    store
        .keep_script(started, place, None, &mut Written::default())
        .unwrap();
}

#[test]
fn a_script_given_to_ssh_is_in_the_recording_of_the_one_who_sent_it() {
    let root = tempfile::tempdir().unwrap();
    let (mut store, dir) = terminal_of(root.path(), me());
    let ssh = Ssh::given("echo far\nmysql -u root --password hunter2\n");
    keep(&mut store, &ssh.started(10), Place::Terminal(10));
    store.sync().unwrap();
    let kept = scripts(&dir);
    let [script] = kept.as_slice() else {
        panic!("one script, not {kept:?}");
    };
    assert_eq!((script.name.as_str(), script.cid), ("deploy.sh", 0));
    assert!(script.text.starts_with("echo far\nmysql"));
    assert!(!script.text.contains("hunter2"), "{}", script.text);
}

#[test]
fn a_terminals_script_is_not_kept_where_capture_is_off_or_others_have_led() {
    let ssh = Ssh::given("echo far\n");
    let refused = |owner: u32, name: &str, change: &dyn Fn(&mut Store)| {
        let root = tempfile::tempdir().unwrap();
        let (mut store, dir) = terminal_of(root.path(), owner);
        change(&mut store);
        keep(&mut store, &ssh.started(10), Place::Terminal(10));
        let _ = store.sync();
        assert!(scripts(&dir).is_empty(), "{name}");
    };
    refused(me() + 1, "another user's terminal", &|_| {});
    refused(me(), "private", &|store| store.set_private(10, true));
    refused(me(), "outage", &|store| store.enter_outage());
    refused(me(), "a second user's session led on it", &|store| {
        let other = MetaEvent {
            uid: me() + 1,
            sid: 2,
            ..exec(2, 10, 1)
        };
        store.meta(&other, &mut Written::default()).unwrap();
    });
    refused(me(), "process events were lost", &|store| {
        store.meta_gap(5, 2, &mut Written::default()).unwrap();
    });
}

/// A run with one command, the process `tgid`.
fn run_of(root: &Path, tgid: u32, rules: u32) -> Store {
    let mut store = Store::open(root, "boot".into(), Clock::now()).unwrap();
    store.scripts = Some(crate::script::Scripts::start().unwrap());
    store.record_commands = true;
    let mutes = Mutes::load(root, "boot");
    store.runs.mutes = Some(std::sync::Arc::new(std::sync::Mutex::new(mutes)));
    let launch = ttx_bpf_event::ArgsHeader {
        uid: me(),
        cid: 89,
        rules,
        ..command(tgid, 0)
    };
    store
        .args(&launch, b"make", false, &mut Written::default())
        .unwrap();
    store
}

fn runs_scripts(root: &Path) -> Vec<v1::Script> {
    fs::read_dir(root.join("runs").join(me().to_string()))
        .unwrap()
        .flat_map(|run| scripts(&run.unwrap().path()))
        .collect()
}

#[test]
fn a_script_in_a_run_names_the_command_it_was_sent_under() {
    // The recorded command is this process, and `ssh` its child.
    let ssh = Ssh::given("echo far\n");
    let root = tempfile::tempdir().unwrap();
    let mut store = run_of(root.path(), std::process::id(), 0);
    keep(&mut store, &ssh.started(0), Place::Run);
    store.sync().unwrap();
    let kept = runs_scripts(root.path());
    assert_eq!(kept.len(), 1);
    assert_eq!((kept[0].cid, kept[0].text.as_str()), (89, "echo far\n"));
}

#[test]
fn a_runs_script_is_not_kept_where_a_rule_or_a_mute_holds_its_command() {
    let ssh = Ssh::given("echo far\n");
    let root = tempfile::tempdir().unwrap();
    let mut store = run_of(root.path(), std::process::id(), RULE_NO_OUTPUT);
    keep(&mut store, &ssh.started(0), Place::Run);
    store.sync().unwrap();
    assert!(runs_scripts(root.path()).is_empty(), "no_output");

    // Muted by number: the command itself, then only the process under it that sends.
    for muted in [std::process::id(), ssh.process.id()] {
        let root = tempfile::tempdir().unwrap();
        let mut store = run_of(root.path(), std::process::id(), 0);
        let start = crate::live::start_ticks(muted).unwrap();
        let line = format!("process boot {muted} {start} fixture\n");
        fs::write(root.path().join("muted"), line).unwrap();
        let mutes = Mutes::load(root.path(), "boot");
        mutes.check_loaded().unwrap();
        store.runs.mutes = Some(std::sync::Arc::new(std::sync::Mutex::new(mutes)));
        keep(&mut store, &ssh.started(0), Place::Run);
        store.sync().unwrap();
        assert!(runs_scripts(root.path()).is_empty(), "muted {muted}");
    }
}
