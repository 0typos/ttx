//! The file-size limit is process-wide, so this test runs in its own binary.

use std::thread;
use std::time::{Duration, Instant};

use ttx_frame::v1::{self, frame::Body};
use ttx_log::{Reader, Rotating};
use ttx_proxy::Spool;

#[test]
fn a_failed_sync_leaves_a_counted_gap_after_the_spool_recovers() {
    let dir = tempfile::tempdir().expect("spool directory");
    let spool = Spool::start(Rotating::open(dir.path()).expect("segment")).expect("spool");
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid limit pointer, and only this test's process is affected.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit), 0);
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        let full = libc::rlimit {
            rlim_cur: 0,
            ..limit
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &full), 0);
    }
    let output = |data: &[u8]| v1::Frame {
        time: None,
        body: Some(Body::Output(v1::Output {
            data: data.to_vec(),
            ..Default::default()
        })),
    };
    // The append fits in the buffer. Only its later sync finds the limit.
    spool.record(output(b"cannot persist"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !spool.failing() {
        assert!(
            Instant::now() < deadline,
            "spool never detected the failure"
        );
        thread::sleep(Duration::from_millis(10));
    }
    // SAFETY: restore the process's saved limit from before the test.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
    spool.record(output(b"recording again"));
    spool.finish();

    let mut paths: Vec<_> = dir
        .path()
        .read_dir()
        .expect("read spool")
        .map(|e| e.expect("spool entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    paths.sort();
    let frames: Vec<_> = paths
        .iter()
        .filter_map(|p| Reader::open(p).ok())
        .flatten()
        .filter_map(Result::ok)
        .map(|b| ttx_frame::decode(&b).expect("frame").body)
        .collect();
    assert!(matches!(&frames[0], Some(Body::Gap(g)) if g.dropped == 1));
    assert!(matches!(&frames[1], Some(Body::Output(o)) if o.data == b"recording again"));
}
