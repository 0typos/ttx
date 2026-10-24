//! A write that fails partway (here a file-size limit, standing in for a
//! full disk) abandons its segment: later frames go to a fresh segment
//! that reads back whole. Its own test binary because the limit is
//! process-wide.

use ttx_log::{ReadError, Reader, Rotating};

#[test]
fn a_failed_write_moves_on_to_a_fresh_segment() {
    // SAFETY: plain libc calls; SIGXFSZ would otherwise kill the test
    // instead of failing the write with EFBIG.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        let limit = libc::rlimit {
            rlim_cur: 64 * 1024,
            rlim_max: libc::RLIM_INFINITY,
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let mut seg = Rotating::open(dir.path()).expect("open");
    let frame = vec![b'x'; 10_000];
    let mut failed = false;
    for _ in 0..20 {
        if seg.append(Some(1), &frame).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "the limit should have been hit");
    seg.append(Some(2), b"after")
        .expect("a fresh segment takes the next frame");
    seg.sync().expect("sync");

    let mut segs: Vec<_> = std::fs::read_dir(dir.path())
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "seg"))
        .collect();
    segs.sort();
    assert_eq!(segs.len(), 2);
    let first: Vec<_> = Reader::open(&segs[0]).expect("first").collect();
    assert!(
        matches!(first.last(), Some(Err(ReadError::Truncated { .. }))),
        "the abandoned segment sorts first and ends torn"
    );
    let second: Vec<Vec<u8>> = Reader::open(&segs[1])
        .expect("second")
        .map(|f| f.expect("whole frame"))
        .collect();
    assert_eq!(second, vec![b"after".to_vec()]);
}
