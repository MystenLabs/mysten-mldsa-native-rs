// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The expanded signing key is wiped when it is dropped.
//!
//! The key's buffer is freed right after the wipe, so the allocator is the last place that can
//! see it. This test binary installs one that checks every freed block of the expanded key's
//! size and counts whether it was all zeros. It holds a single test so nothing else allocates
//! blocks of that size while it runs.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use mysten_mldsa_native_rs::{SigningKeySeed, RND_LENGTH, SEED_LENGTH};

/// The ML-DSA-65 expanded signing key length (FIPS 204, Table 2).
const EXPANDED_KEY_LENGTH: usize = 4032;

static FREED_ZEROED: AtomicUsize = AtomicUsize::new(0);
static FREED_NOT_ZEROED: AtomicUsize = AtomicUsize::new(0);

struct CheckingAllocator;

unsafe impl GlobalAlloc for CheckingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == EXPANDED_KEY_LENGTH {
            // Still allocated here, so reading it is sound.
            let block = std::slice::from_raw_parts(ptr, layout.size());
            if block.iter().all(|&b| b == 0) {
                FREED_ZEROED.fetch_add(1, SeqCst);
            } else {
                FREED_NOT_ZEROED.fetch_add(1, SeqCst);
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: CheckingAllocator = CheckingAllocator;

#[test]
fn expanded_key_is_zeroized_on_drop() {
    // The check must notice a block of this size that was not wiped. black_box keeps the
    // optimizer from removing the allocation.
    drop(black_box(vec![1u8; EXPANDED_KEY_LENGTH]));
    assert_eq!(
        FREED_NOT_ZEROED.swap(0, SeqCst),
        1,
        "the allocator check is not working"
    );
    FREED_ZEROED.store(0, SeqCst);

    let (sk, vk) = SigningKeySeed::from([7u8; SEED_LENGTH]).expand();
    let sig = sk.sign(b"msg", b"", &[0u8; RND_LENGTH]).unwrap();
    assert!(vk.verify(b"msg", b"", &sig).is_ok());
    drop(sk);

    assert_eq!(
        FREED_NOT_ZEROED.load(SeqCst),
        0,
        "the expanded key was freed without being wiped"
    );
    assert_eq!(
        FREED_ZEROED.load(SeqCst),
        1,
        "expected exactly one wiped expanded-key buffer"
    );
}
