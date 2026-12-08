// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TCM ECC error-injection / recovery integration tests, driven through the
//! opaque `TestAction` payload path.
//!
//! Each test opens a session, injects a TCM double-bit ECC error with
//! [`DdiTestAction::TriggerEccError`] — whose parameters travel as the opaque
//! [`DdiTestActionEccErrorInfo`] body inside the `TestAction` payload — then
//! waits for the SP to recover the CP and confirms the device is healthy
//! again (close the faulted session, re-provision, re-open, and read the API
//! revision).
//!
//! Behaviour on this firmware:
//! - Requires a **physical** device — virtual/mock devices are skipped.
//! - Reads the firmware's test capabilities first. With Tessera test hooks
//!   the error is injected; without them `TriggerEccError` must return exactly
//!   [`DdiStatus::UnsupportedCmd`] (a production image), and the case ends
//!   there. Firmware that predates the capability query is skipped.
//! - A successful injection never completes: the target core faults and the
//!   SP resets the CP, so the command aborts or times out.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::helper_test_capabilities;
use tsra_ddi_mbor_test_hooks::DdiTestActionEccErrorInfo;
use tsra_ddi_mbor_test_hooks::DdiTestActionEccErrorType;
use tsra_ddi_mbor_test_hooks::DdiTestActionSocCpuId;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

const REV: DdiApiRev = DdiApiRev { major: 1, minor: 0 };

fn close_setup_session(dev: &<DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_close_session(dev, Some(session_id), Some(REV));
    assert!(resp.is_ok(), "Failed to close setup session: {resp:?}");
}

/// Inject a double-bit ECC error into the Admin (CP0) DTCM; CP1 handles it.
#[test]
fn test_trigger_dtcm_ecc_error_admin() {
    if skip_on_sock() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            close_setup_session(dev, session_id);
            trigger_ecc_error(
                path.to_string(),
                DdiTestActionEccErrorType::DtcmDoubleBit,
                DdiTestActionSocCpuId::Admin,
            );
        },
    );
}

/// Inject a double-bit ECC error into the HSM (CP1) DTCM; Admin handles it.
#[test]
fn test_trigger_dtcm_ecc_error_hsm() {
    if skip_on_sock() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            close_setup_session(dev, session_id);
            trigger_ecc_error(
                path.to_string(),
                DdiTestActionEccErrorType::DtcmDoubleBit,
                DdiTestActionSocCpuId::Hsm,
            );
        },
    );
}

/// Inject a double-bit ECC error into the shared ITCM; CP1 handles it.
///
/// The target core is ignored: only CP0 has an ITCM injection control.
#[test]
fn test_trigger_itcm_ecc_error() {
    if skip_on_sock() {
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            close_setup_session(dev, session_id);
            trigger_ecc_error(
                path.to_string(),
                DdiTestActionEccErrorType::ItcmDoubleBit,
                DdiTestActionSocCpuId::Hsm,
            );
        },
    );
}

/// ECC injection needs real TCM hardware.
fn skip_on_sock() -> bool {
    let sock = tsra_ddi::sock_selected();
    if sock {
        println!("skipping: ECC error injection needs hardware");
    }
    sock
}

/// Inject an ECC error of `ecc_error_type` into `cpu_id`, then confirm the
/// device recovers.
///
/// Physical-device only. Without test hooks, only checks the action is
/// refused.
fn trigger_ecc_error(
    device_path: String,
    ecc_error_type: DdiTestActionEccErrorType,
    cpu_id: DdiTestActionSocCpuId,
) {
    let ddi = TsraDdi::default();
    let mut dev = ddi.open_dev(device_path.as_str()).unwrap();

    // Open a session using the credential established by `common_setup`.
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(&dev, None, Some(REV), encrypted_credential, pub_key);
    assert!(resp.is_ok(), "resp {:?}", resp);
    let session_id = resp.unwrap().hdr.sess_id.unwrap();

    let Some(has_test_hooks) = test_hooks_enabled(&dev, session_id) else {
        return;
    };

    assert!(
        credential_established(&dev),
        "before injection: credential must be established"
    );

    // Inject the error. Parameters ride in the opaque `TestAction` payload.
    let resp = helper_test_action_cmd(
        &dev,
        session_id,
        TestActionRequest::TriggerEccError(DdiTestActionEccErrorInfo {
            ecc_error_type,
            cpu_id,
        }),
    );

    if !has_test_hooks {
        // A production image must refuse the test action, and nothing else.
        println!("Firmware has no test hooks; TriggerEccError returned {resp:?}");
        assert!(
            matches!(resp, Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd))),
            "without test hooks TriggerEccError must return UnsupportedCmd: {resp:?}"
        );
        return;
    }

    // A real injection resets the device, so the driver aborts the op. Any
    // other result means nothing was injected.
    println!("TriggerEccError {ecc_error_type:?} returned {resp:?}");
    assert!(
        matches!(resp, Err(DdiError::DriverError(DriverError::IoAborted))),
        "TriggerEccError must abort the IO: {resp:?}"
    );

    // Wait for the firmware and driver to recover.
    wait_for_recovery(&dev);

    // The reset erased the credential, which proves it really happened.
    assert!(
        !credential_established(&dev),
        "after recovery: credential still established, so the device was not reset"
    );

    // Closing the faulted session should still succeed (same as crash recovery).
    let resp = helper_close_session(&dev, Some(session_id), Some(REV));
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Re-provision and re-open a session to prove the device is back.
    let resp = helper_common_establish_credential_no_unwrap(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);
    assert!(
        resp.is_ok(),
        "after recovery: establish credential failed: {resp:?}"
    );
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
