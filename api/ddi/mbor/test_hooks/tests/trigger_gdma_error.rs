// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! GDMA error-injection / recovery integration tests, driven through the
//! opaque `TestAction` payload path.
//!
//! Each test opens a session and sends [`DdiTestAction::TriggerGdmaError`].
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
use tsra_ddi_mbor_types::*;

const REV: DdiApiRev = DdiApiRev { major: 1, minor: 0 };

fn close_setup_session(dev: &<DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_close_session(dev, Some(session_id), Some(REV));
    assert!(resp.is_ok(), "Failed to close setup session: {resp:?}");
}

/// Data-structure error (length mismatch); non-fatal.
#[test]
fn test_trigger_gdma_data_structure_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_gdma_error(
                path.to_string(),
                DdiTestActionGDMAErrorType::GdmaDataStructureErrorBit,
            );
        },
    );
}

/// Data-access error (AXI write slave error); the device is recovered.
#[test]
fn test_trigger_gdma_data_access_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_gdma_error(
                path.to_string(),
                DdiTestActionGDMAErrorType::GdmaDataAccessErrorBit,
            );
        },
    );
}

/// Delivery Queue error (AXI read slave error); the device is recovered.
#[test]
fn test_trigger_gdma_delivery_queue_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_gdma_error(
                path.to_string(),
                DdiTestActionGDMAErrorType::GdmaDeliveryQueueErrorBit,
            );
        },
    );
}

/// Completion Queue error (write parity error); the device is recovered.
#[test]
fn test_trigger_gdma_completion_queue_error() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_gdma_error(
                path.to_string(),
                DdiTestActionGDMAErrorType::GdmaCompletionQueueErrorBit,
            );
        },
    );
}

/// Inject `gdma_error_type`, then confirm the device recovers.
///
/// Callers have already checked for a device with `tsra_test_hooks`.
fn trigger_gdma_error(device_path: String, gdma_error_type: DdiTestActionGDMAErrorType) {
    let ddi = TsraDdi::default();
    let mut dev = ddi.open_dev(device_path.as_str()).unwrap();

    // Open a session using the credential established by `common_setup`.
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(&dev, None, Some(REV), encrypted_credential, pub_key);
    assert!(resp.is_ok(), "resp {:?}", resp);
    let session_id = resp.unwrap().hdr.sess_id.unwrap();

    assert!(
        credential_established(&dev),
        "before injection: credential must be established"
    );

    let resp = helper_test_action_cmd(
        &dev,
        session_id,
        TestActionRequest::TriggerGdmaError(gdma_error_type),
    );

    // The reply's own GDMA transfer carries the injected error. Accept only
    // the outcome a real injection produces; any other error means nothing
    // was injected. The failed data-structure transfer surfaces as the DMA
    // transaction error; a data-access error does too, unless the reset
    // aborts the IO first.
    println!("TriggerGdmaError {gdma_error_type:?} returned {resp:?}");
    let dma_error = matches!(resp, Err(DdiError::DdiError(198)));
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
    wait_and_verify_recovery(&mut dev, session_id, Some(reset_expected));
}
