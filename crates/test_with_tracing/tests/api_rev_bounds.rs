// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Checks that `#[test(api_rev_at_least(..))]` and `api_rev_at_most(..)` run
//! or skip the test body. No run selects API revision 99.0, so these bounds
//! give the same outcome at every revision.

use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use test_with_tracing::test;

static IN_RANGE_RUNS: AtomicUsize = AtomicUsize::new(0);
static OUT_OF_RANGE_RAN: AtomicBool = AtomicBool::new(false);
static OUT_OF_RANGE_SHOULD_PANIC_RAN: AtomicBool = AtomicBool::new(false);

#[test(api_rev_at_most(99, 0))]
fn in_range() {
    IN_RANGE_RUNS.fetch_add(1, Ordering::SeqCst);
}

#[test(api_rev_at_least(99, 0))]
fn out_of_range() {
    OUT_OF_RANGE_RAN.store(true, Ordering::SeqCst);
}

#[test(api_rev_at_least(99, 0))]
#[should_panic]
fn out_of_range_should_panic() {
    OUT_OF_RANGE_SHOULD_PANIC_RAN.store(true, Ordering::SeqCst);
    panic!("the body of a skipped test ran");
}

#[test]
fn in_range_test_runs_its_body() {
    let before = IN_RANGE_RUNS.load(Ordering::SeqCst);
    in_range();
    assert!(IN_RANGE_RUNS.load(Ordering::SeqCst) > before);
}

#[test]
fn out_of_range_test_skips_its_body() {
    out_of_range();
    assert!(!OUT_OF_RANGE_RAN.load(Ordering::SeqCst));
}

#[test]
fn out_of_range_should_panic_test_skips_its_body_by_panicking() {
    let result = std::panic::catch_unwind(out_of_range_should_panic);
    assert!(result.is_err(), "a skipped should_panic test must panic");
    assert!(!OUT_OF_RANGE_SHOULD_PANIC_RAN.load(Ordering::SeqCst));
}
