//! Decisions shared by the BPF programs and their host-side tests.

use ttx_bpf_event::{PTY_TYPE_MASTER, PTY_TYPE_SLAVE};

/// Compare the whole driver subtype before converting to the stable event codes.
pub(super) fn pty_side(subtype: Option<u32>, master: u32, slave: u32) -> u16 {
    match subtype {
        Some(value) if value == master => PTY_TYPE_MASTER,
        Some(value) if value == slave => PTY_TYPE_SLAVE,
        _ => 0,
    }
}

/// Zeroed task-local storage shared by the two callbacks for each event.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct Taken {
    /// Finished syscall count at the last write taken.
    pub(super) write: u64,

    /// Last successfully read self_exec_id. Zero is a valid ID.
    exec: u64,
    has_exec: u32,

    /// 1 once the exit has been taken.
    pub(super) exit: u32,
}

/// Only a repeat of a successfully read exec ID is a known duplicate.
pub(super) fn take_exec(storage: Option<&mut Taken>, exec: Option<u64>) -> bool {
    let (Some(taken), Some(exec)) = (storage, exec) else {
        return true;
    };
    if taken.has_exec != 0 && taken.exec == exec {
        return false;
    }
    taken.exec = exec;
    taken.has_exec = 1;
    true
}

/// The id of a command that began at `now`, where `last` was the id given before it: the time
/// itself, unless that is taken or passed.
pub(super) fn next_id(last: u64, now: u64) -> u64 {
    now.max(last.wrapping_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_driver_codes_identify_a_side() {
        let side = |value| pty_side(value, 0x1_0002, 0x2_0002);
        assert_eq!(side(Some(0x1_0002)), PTY_TYPE_MASTER);
        assert_eq!(side(Some(0x2_0002)), PTY_TYPE_SLAVE);
        assert_eq!(side(Some(2)), 0);
        assert_eq!(pty_side(Some(0), 0, 1), PTY_TYPE_MASTER);
        assert_eq!(pty_side(None, 0, 1), 0);
    }

    #[test]
    fn a_first_zero_and_ids_with_equal_low_words_are_distinct_execs() {
        for (first, next) in [
            (0, 1 << 32),
            (7, (1 << 32) + 7),
            (1 << 32, 0),
            (0xffff_ffff, 1 << 32),
            (u64::MAX, 0),
        ] {
            let mut task = Taken::default();
            for id in [first, next] {
                assert!(take_exec(Some(&mut task), Some(id)), "{first} then {id}");
                assert!(!take_exec(Some(&mut task), Some(id)), "duplicate {id}");
            }
        }
    }

    #[test]
    fn commands_of_one_clock_reading_get_ids_of_their_own() {
        // Three CPUs at one reading, one that read the clock before them and came after, and the
        // clock's next step.
        let mut last = 0;
        let ids = [500, 500, 500, 490, 510].map(|now| {
            last = next_id(last, now);
            last
        });
        assert_eq!(ids, [500, 501, 502, 503, 510]);
    }

    #[test]
    fn an_unknown_exec_always_passes_and_leaves_the_last_good_id_intact() {
        let mut task = Taken::default();
        assert!(take_exec(Some(&mut task), None));
        assert!(take_exec(Some(&mut task), Some(0)));
        assert!(take_exec(Some(&mut task), Some(42)));
        assert!(take_exec(Some(&mut task), None));
        assert!(!take_exec(Some(&mut task), Some(42)));
        assert!(take_exec(None, Some(42)));
    }
}
