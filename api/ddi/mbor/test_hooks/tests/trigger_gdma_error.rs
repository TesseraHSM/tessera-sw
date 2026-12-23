// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GDMA error-injection / recovery integration tests, driven through the
//! opaque `TestAction` payload path.
//!
//! Each test sends [`DdiTestAction::TriggerGdmaError`] on the setup session
//! from `common_setup`.
//! The firmware arms the error and replies, so the reply's own GDMA transfer
//! hits it and the command fails. The test then waits for recovery and
//! confirms the device is healthy (close the session, re-provision, re-open,
//! and read the API revision).
//!
//! - Data-structure error: Admin logs it and continues; only the transfer
//!   fails.
//! - Data-access, Delivery Queue and Completion Queue errors: Admin resets
//!   the GDMA and reports a crash, and the SP recovers the device.
//!
//! Behaviour on this firmware:
//! - Requires firmware built with `tsra_test_hooks`;
//!   [`common::has_test_capabilities`] checks it first, on the setup
//!   session, and skips the case otherwise (production images and the
//!   socket simulator have no test hooks).

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestActionGDMAErrorType;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;

/// CQE status for a failed host transfer: the firmware maps
/// `FailedToStartDmaTransaction` to `HostStatus::DMA_TXN_ERROR`
/// (`fw/plat/crates/io/src/status.rs`), and the driver returns it as
/// `DdiError::DdiError`.
const DMA_TXN_ERROR: u32 = 0x0C6;

/// Data-structure error (length mismatch); non-fatal.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_gdma_data_structure_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_gdma_error(
                dev,
                session_id,
                DdiTestActionGDMAErrorType::GdmaDataStructureErrorBit,
            );
        },
    );
}

/// Data-access error (AXI write slave error); the device is recovered.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_gdma_data_access_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_gdma_error(
                dev,
                session_id,
                DdiTestActionGDMAErrorType::GdmaDataAccessErrorBit,
            );
        },
    );
}

/// Delivery Queue error (AXI read slave error); the device is recovered.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_gdma_delivery_queue_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_gdma_error(
                dev,
                session_id,
                DdiTestActionGDMAErrorType::GdmaDeliveryQueueErrorBit,
            );
        },
    );
}

/// Completion Queue error (write parity error); the device is recovered.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_gdma_completion_queue_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_gdma_error(
                dev,
                session_id,
                DdiTestActionGDMAErrorType::GdmaCompletionQueueErrorBit,
            );
        },
    );
}

/// Inject `gdma_error_type`, then confirm the device recovers.
///
/// Runs on the setup session `session_id` that `common_setup` opened on
/// `dev`; callers have already checked for `tsra_test_hooks` on it.
fn trigger_gdma_error(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    gdma_error_type: DdiTestActionGDMAErrorType,
) {
    assert!(
        credential_established(dev),
        "before injection: credential must be established"
    );

    let resp = helper_test_action_cmd(
        dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::TriggerGdmaError(gdma_error_type),
    );

    // The reply's own GDMA transfer carries the injected error. Accept only
    // the outcome a real injection produces; any other error means nothing
    // was injected. The failed data-structure transfer surfaces as
    // `DMA_TXN_ERROR`; a data-access error does too, unless the reset
    // aborts the IO first.
    println!("TriggerGdmaError {gdma_error_type:?} returned {resp:?}");
    let dma_error = matches!(resp, Err(DdiError::DdiError(DMA_TXN_ERROR)));
    let aborted = matches!(resp, Err(DdiError::DriverError(DriverError::IoAborted)));
    let expected = match gdma_error_type {
        DdiTestActionGDMAErrorType::GdmaDataStructureErrorBit => dma_error,
        DdiTestActionGDMAErrorType::GdmaDataAccessErrorBit => dma_error || aborted,
        _ => aborted,
    };
    assert!(
        expected,
        "TriggerGdmaError {gdma_error_type:?} returned an unexpected result: {resp:?}"
    );

    // A fatal error resets the device, which erases the credential; the
    // non-fatal data-structure error leaves it in place.
    let reset_expected = gdma_error_type != DdiTestActionGDMAErrorType::GdmaDataStructureErrorBit;
    wait_and_verify_recovery(dev, session_id, Some(reset_expected));
}
