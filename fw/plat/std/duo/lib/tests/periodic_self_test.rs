// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end tests for `StdHsm`'s pre-operational and periodic
//! self-tests.
//!
//! Each test builds a real `StdHsm` in its own process (only one `StdHsm`
//! may be built per process), so run them with cargo-nextest.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use tsra_fw_hsm_io::duo::DuoCmdDword;
use tsra_fw_hsm_io::duo::DuoOp;
use tsra_fw_hsm_io::duo::DuoRawSqe;
use tsra_fw_hsm_io::duo::DuoSqeBuilder;
use tsra_fw_hsm_pal_std_duo::StdHsmPal;
use tsra_fw_hsm_std_duo::StdHsm;

const IO_PID: u8 = 1;

/// Interval used by the tests that walk the schedule.
const SHORT_INTERVAL: Duration = Duration::from_millis(5);

/// Upper bound for any wait in these tests.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Build a minimal plain-TBOR Duo SQE with `cmd_id` and no DMA. The
/// firmware completes it with an invalid-source-length CQE status.
fn sqe(cmd_id: u16) -> DuoRawSqe {
    DuoSqeBuilder::new()
        .cmd(
            DuoCmdDword::new()
                .with_op(DuoOp::Tbor as u8)
                .with_id(cmd_id),
        )
        .build()
}

fn test_count() -> u64 {
    StdHsmPal::SELF_TEST_SCHEDULE.test_count() as u64
}

fn build(interval: Option<Duration>) -> StdHsm {
    StdHsm::builder().self_test_interval(interval).build()
}

async fn enable_partition(hsm: &StdHsm) {
    let _ = hsm.part_alloc(IO_PID, 1u128 << IO_PID).await;
    let _ = hsm.part_enable(IO_PID).await;
}

/// Waits until at least `runs` periodic self-tests have completed.
async fn wait_for_runs(hsm: &StdHsm, runs: u64) {
    let start = Instant::now();
    while hsm.periodic_self_test_progress().0 < runs {
        assert!(
            !hsm.self_test_failed(),
            "periodic self-test failed after {:?}",
            hsm.periodic_self_test_progress()
        );
        assert!(
            start.elapsed() < TIMEOUT,
            "only {:?} periodic self-tests ran",
            hsm.periodic_self_test_progress()
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

async fn shutdown_within(hsm: StdHsm, limit: Duration) {
    tokio::time::timeout(limit, hsm.shutdown_async())
        .await
        .expect("shutdown_async did not complete");
}

/// The pre-operational self-tests pass before host IO starts, and they do
/// not count towards the periodic progress.
#[tokio::test]
async fn pre_op_self_tests_pass_before_host_io() {
    let hsm = build(Some(Duration::from_secs(60)));
    enable_partition(&hsm).await;

    hsm.io(sqe(0), IO_PID, 0, 0).await.expect("io");
    assert!(!hsm.self_test_failed());
    assert_eq!(hsm.periodic_self_test_progress(), (0, 0));

    shutdown_within(hsm, Duration::from_secs(10)).await;
}

/// Every scheduled test passes, and the schedule wraps back to position 0
/// after the last test. Shutdown completes while the task is running.
#[tokio::test]
async fn periodic_self_tests_walk_and_wrap() {
    let hsm = build(Some(SHORT_INTERVAL));
    let count = test_count();

    wait_for_runs(&hsm, count + 1).await;

    let (runs, next) = hsm.periodic_self_test_progress();
    assert!(!hsm.self_test_failed());
    assert_eq!(next as u64, runs % count);

    shutdown_within(hsm, TIMEOUT).await;
}

/// Host IO keeps completing while periodic self-tests run.
#[tokio::test]
async fn host_io_works_during_periodic_self_tests() {
    let hsm = Arc::new(build(Some(SHORT_INTERVAL)));
    enable_partition(&hsm).await;

    let start = Instant::now();
    let mut cmd_id = 0u16;
    while hsm.periodic_self_test_progress().0 < test_count() {
        assert!(start.elapsed() < TIMEOUT, "periodic self-tests stalled");
        hsm.io(sqe(cmd_id), IO_PID, 0, 0).await.expect("io");
        cmd_id = cmd_id.wrapping_add(1);
    }
    assert!(!hsm.self_test_failed());
    hsm.io(sqe(cmd_id), IO_PID, 0, 0).await.expect("io");

    let hsm = Arc::try_unwrap(hsm).unwrap_or_else(|_| panic!("StdHsm still shared"));
    shutdown_within(hsm, TIMEOUT).await;
}

/// Shutdown does not wait for the periodic task's interval sleep to end.
#[tokio::test]
async fn shutdown_interrupts_periodic_interval() {
    let hsm = build(Some(Duration::from_secs(60)));
    assert_eq!(hsm.periodic_self_test_progress(), (0, 0));

    shutdown_within(hsm, Duration::from_secs(10)).await;
}

/// With no interval, no periodic self-test runs; IO and shutdown still work.
#[tokio::test]
async fn no_interval_runs_no_periodic_self_tests() {
    let hsm = build(None);
    enable_partition(&hsm).await;

    hsm.io(sqe(0), IO_PID, 0, 0).await.expect("io");
    tokio::time::sleep(SHORT_INTERVAL * 20).await;
    assert_eq!(hsm.periodic_self_test_progress(), (0, 0));
    assert!(!hsm.self_test_failed());

    shutdown_within(hsm, Duration::from_secs(10)).await;
}

/// On a runtime without the time driver the periodic timer cannot run, so
/// the periodic task fails closed and host IO is stopped.
#[test]
fn periodic_timer_failure_stops_host_io() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .build()
        .expect("failed to create tokio runtime");
    let hsm = StdHsm::builder()
        .tokio_handle(rt.handle().clone())
        .self_test_interval(Some(SHORT_INTERVAL))
        .build();

    let start = Instant::now();
    while !hsm.self_test_failed() {
        assert!(start.elapsed() < TIMEOUT, "timer failure was not reported");
        std::thread::sleep(Duration::from_millis(1));
    }
    rt.block_on(async {
        enable_partition(&hsm).await;
        assert!(hsm.io(sqe(0), IO_PID, 0, 0).await.is_err());
        hsm.shutdown_async().await;
    });
}
