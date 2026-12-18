//! Its own test binary: the allocator setting is for the whole process, and is read
//! back from the allocator's count of the blocks it has mapped.
#![cfg(target_env = "gnu")]

/// The blocks the allocator has mapped on their own and not yet unmapped.
fn mapped_blocks() -> usize {
    // SAFETY: reads the allocator's counters.
    unsafe { libc::mallinfo2() }.hblks
}

/// Freeing a large block makes glibc take smaller large blocks from a heap that keeps
/// them. With the size set, each is still mapped on its own and unmapped when freed.
#[test]
fn a_large_block_is_returned_when_freed_after_a_larger_one_was() {
    ttx_log::return_freed_blocks();
    drop(std::hint::black_box(vec![1_u8; 8 << 20]));
    let before = mapped_blocks();
    let block = std::hint::black_box(vec![1_u8; 4 << 20]);
    assert_eq!(mapped_blocks(), before + 1, "mapped on its own");
    drop(block);
    assert_eq!(mapped_blocks(), before, "unmapped when freed");
}
