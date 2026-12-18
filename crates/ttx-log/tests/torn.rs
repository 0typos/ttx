//! A write that fails partway (here a file-size limit, standing in for a
//! full disk) abandons its segment: later frames go to a fresh segment
//! that reads back whole. Its own test binary because the limit is
//! process-wide.

use ttx_log::{ReadError, Reader, Rotating};

fn limit_file_size(bytes: u64) {
    let limit = libc::rlimit {
        rlim_cur: bytes,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: the test binary owns its process-wide limit.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) }, 0);
}

/// Lifts the limit when the test ends, passed or not. The harness prints the result after
/// it, and where its output is a file already past the limit, that write would fail too.
struct Lifted;

impl Drop for Lifted {
    fn drop(&mut self) {
        limit_file_size(libc::RLIM_INFINITY);
    }
}

#[test]
fn a_failed_write_moves_on_to_a_fresh_segment() {
    let _lifted = Lifted;
    // SAFETY: plain libc calls; SIGXFSZ would otherwise kill the test
    // instead of failing the write with EFBIG.
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
    }
    let rollover = tempfile::tempdir().expect("rollover tempdir");
    let mut seg = Rotating::open(rollover.path()).expect("open");
    let limit = (64 << 20) - 1024;
    limit_file_size(limit);
    seg.append(None, &vec![1; limit as usize - 32])
        .expect("fill to limit");
    seg.sync().expect("persist up to limit");
    assert!(
        seg.append(None, &[1; 1016]).is_err(),
        "the flush at rollover failed"
    );
    seg.append(None, b"after rollover failure")
        .expect("fresh segment");
    seg.sync().expect("persist fresh segment");

    limit_file_size(64 * 1024);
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
