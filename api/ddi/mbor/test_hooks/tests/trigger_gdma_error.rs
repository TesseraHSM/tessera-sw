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
//! This mirrors `~/Martichoras/api/ddi/test_hooks/tests/trigger_gdma_error.rs`,
//! adapted to this crate's request format and harness.
//!
//! Behaviour on this firmware:
//! - Requires a **physical** device; the socket simulator and virtual
//!   devices are skipped.
//! - Requires firmware built with `tsra_test_hooks`; otherwise
//!   `TriggerGdmaError` returns [`DdiStatus::UnsupportedCmd`] and the case is
//!   skipped.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestActionGDMAErrorType;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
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
            println!("Skipped GDMA error test on the socket simulator.");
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

    if get_device_kind(&mut dev) == DdiDeviceKind::Virtual {
        println!("Skipped GDMA error test for virtual device.");
        return;
    }

    // Open a session using the credential established by `common_setup`.
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(&dev, None, Some(REV), encrypted_credential, pub_key);
    assert!(resp.is_ok(), "resp {:?}", resp);
    let session_id = resp.unwrap().hdr.sess_id.unwrap();

    let resp = helper_test_action_cmd(
        &mut dev,
        session_id,
        TestActionRequest::TriggerGdmaError(gdma_error_type),
    );

    // A clean `UnsupportedCmd` means no error was injected: the firmware
    // lacks `tsra_test_hooks`.
    if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &resp {
        println!("TriggerGdmaError {gdma_error_type:?} not supported by this firmware; skipping.");
        let _ = helper_close_session(&dev, Some(session_id), Some(REV));
        return;
    }

    // The reply's own GDMA transfer carries the injected error. Accept only
    // the outcome a real injection produces; any other error means nothing
    // was injected. The failed data-structure transfer surfaces as the DMA
    // transaction error, as on the reference firmware; a data-access error
    // does too, unless the reset aborts the IO first.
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

    // Closing the session should still succeed (same as crash recovery).
    let resp = helper_close_session(&dev, Some(session_id), Some(REV));
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Re-provision and re-open a session to prove the device is back.
    let _ = helper_common_establish_credential_no_unwrap(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(&dev, None, Some(REV), encrypted_credential, pub_key);
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Read the API revision to confirm the firmware is healthy again.
    let resp = helper_get_api_rev(&dev, None, None).unwrap();
    assert_eq!(resp.hdr.op, DdiOp::GetApiRev);
    assert_eq!(resp.hdr.status, DdiStatus::Success);
}
