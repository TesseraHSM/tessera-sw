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
//! - Requires a **physical** device; the socket simulator and virtual
//!   devices are skipped.
//! - Reads the firmware's test capabilities first. With Tessera test hooks
//!   the error is injected; without them `TriggerGdmaError` must return exactly
//!   [`DdiStatus::UnsupportedCmd`] (a production image), and the case ends
//!   there. Firmware that predates the capability query is skipped.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::helper_test_capabilities;
use tsra_ddi_mbor_test_hooks::DdiTestActionGDMAErrorType;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

const REV: DdiApiRev = DdiApiRev { major: 1, minor: 0 };

fn close_setup_session(dev: &<DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_close_session(dev, Some(session_id), Some(REV));
    assert!(resp.is_ok(), "Failed to close setup session: {resp:?}");
}

/// Run one injection case on a physical device.
macro_rules! gdma_error_test {
    ($error_type:ident) => {{
        if tsra_ddi::sock_selected() {
            println!("skipping: GDMA error injection needs hardware");
            return;
        }
        ddi_dev_test(
            common_setup,
            common_cleanup,
            |dev, _ddi, path, session_id| {
                close_setup_session(dev, session_id);
                trigger_gdma_error(path.to_string(), DdiTestActionGDMAErrorType::$error_type);
            },
        );
    }};
}

/// Data-structure error (length mismatch); non-fatal.
#[test]
fn test_trigger_gdma_data_structure_error() {
    gdma_error_test!(GdmaDataStructureErrorBit);
}

/// Data-access error (AXI write slave error); the device is recovered.
#[test]
fn test_trigger_gdma_data_access_error() {
    gdma_error_test!(GdmaDataAccessErrorBit);
}

/// Delivery Queue error (AXI read slave error); the device is recovered.
#[test]
fn test_trigger_gdma_delivery_queue_error() {
    gdma_error_test!(GdmaDeliveryQueueErrorBit);
}

/// Completion Queue error (write parity error); the device is recovered.
#[test]
fn test_trigger_gdma_completion_queue_error() {
    gdma_error_test!(GdmaCompletionQueueErrorBit);
}

/// Inject `gdma_error_type`, then confirm the device recovers.
fn trigger_gdma_error(device_path: String, gdma_error_type: DdiTestActionGDMAErrorType) {
    let ddi = TsraDdi::default();
    let mut dev = ddi.open_dev(device_path.as_str()).unwrap();

    // Open a session using the credential established by `common_setup`.
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(&dev, None, Some(REV), encrypted_credential, pub_key);
    assert!(resp.is_ok(), "resp {:?}", resp);
    let session_id = resp.unwrap().hdr.sess_id.unwrap();

    let Some(has_test_hooks) = test_hooks_enabled(&dev, session_id) else {
        let _ = helper_close_session(&dev, Some(session_id), Some(REV));
        return;
    };

    assert!(
        credential_established(&dev),
        "before injection: credential must be established"
    );

    let resp = helper_test_action_cmd(
        &dev,
        session_id,
        TestActionRequest::TriggerGdmaError(gdma_error_type),
    );

    if !has_test_hooks {
        // A production image must refuse the test action, and nothing else.
        println!("Firmware has no test hooks; TriggerGdmaError returned {resp:?}");
        assert!(
            matches!(resp, Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd))),
            "without test hooks TriggerGdmaError must return UnsupportedCmd: {resp:?}"
        );
        let _ = helper_close_session(&dev, Some(session_id), Some(REV));
        return;
    }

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

    // Wait for the firmware and driver to recover.
    wait_for_recovery(&dev);

    // A fatal error resets the device, which erases the credential; the
    // non-fatal data-structure error leaves it in place.
    let reset_expected = gdma_error_type != DdiTestActionGDMAErrorType::GdmaDataStructureErrorBit;
    assert_eq!(
        credential_established(&dev),
        !reset_expected,
        "after {gdma_error_type:?}: device reset expected = {reset_expected}"
    );

    // Closing the session should still succeed (same as crash recovery).
    let resp = helper_close_session(&dev, Some(session_id), Some(REV));
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Re-provision and re-open a session to prove the device is back.
    if reset_expected {
        let resp =
            helper_common_establish_credential_no_unwrap(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);
        assert!(
            resp.is_ok(),
            "after recovery: establish credential failed: {resp:?}"
        );
    }
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(&dev, None, Some(REV), encrypted_credential, pub_key);
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Read the API revision to confirm the firmware is healthy again.
    let resp = helper_get_api_rev(&dev, None, None).unwrap();
    assert_eq!(resp.hdr.op, DdiOp::GetApiRev);
    assert_eq!(resp.hdr.status, DdiStatus::Success);
}

/// Whether the firmware has Tessera test hooks, read with `TestCapabilities`
/// on the open session. `None` (skip) for firmware without the query.
fn test_hooks_enabled(dev: &<DdiTest as Ddi>::Dev, session_id: u16) -> Option<bool> {
    let caps = helper_test_capabilities(dev, session_id);
    if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &caps {
        println!("skipping: firmware has no TestCapabilities opcode");
        return None;
    }
    assert!(caps.is_ok(), "TestCapabilities failed: {caps:?}");
    Some(caps.unwrap() & TEST_CAP_TSRA_TEST_HOOKS != 0)
}
