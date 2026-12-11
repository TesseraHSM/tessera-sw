// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TCM ECC error-injection / recovery integration tests, driven through the
//! opaque `TestAction` payload path.
//!
//! Each test uses the setup session from `common_setup`, injects a TCM
//! double-bit ECC error with
//! [`DdiTestAction::TriggerEccError`] — whose parameters travel as the opaque
//! [`DdiTestActionEccErrorInfo`] body inside the `TestAction` payload — then
//! waits for the SP to recover the CP and confirms the device is healthy
//! again (close that faulted session, re-provision, re-open, and read the
//! API revision).
//!
//! Behaviour on this firmware:
//! - Requires firmware built with `tsra_test_hooks`;
//!   [`common::has_test_capabilities`] checks it first, on the setup
//!   session, and skips the case otherwise (production images and the
//!   socket simulator have no test hooks).
//! - A successful injection never completes: the target core faults and the
//!   SP resets the CP, so the command aborts or times out.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestActionEccErrorInfo;
use tsra_ddi_mbor_test_hooks::DdiTestActionEccErrorType;
use tsra_ddi_mbor_test_hooks::DdiTestActionSocCpuId;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;

/// Inject a double-bit ECC error into the Admin (CP0) DTCM; CP1 handles it.
#[test]
fn test_trigger_dtcm_ecc_error_admin() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_ecc_error(
                dev,
                session_id,
                DdiTestActionEccErrorType::DtcmDoubleBit,
                DdiTestActionSocCpuId::Admin,
            );
        },
    );
}

/// Inject a double-bit ECC error into the HSM (CP1) DTCM; Admin handles it.
#[test]
fn test_trigger_dtcm_ecc_error_hsm() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_ecc_error(
                dev,
                session_id,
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
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            trigger_ecc_error(
                dev,
                session_id,
                DdiTestActionEccErrorType::ItcmDoubleBit,
                DdiTestActionSocCpuId::Hsm,
            );
        },
    );
}

/// Inject an ECC error of `ecc_error_type` into `cpu_id`, then confirm the
/// device recovers.
///
/// Runs on the setup session `session_id` that `common_setup` opened on
/// `dev`; callers have already checked for `tsra_test_hooks` on it.
fn trigger_ecc_error(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    ecc_error_type: DdiTestActionEccErrorType,
    cpu_id: DdiTestActionSocCpuId,
) {
    assert!(
        credential_established(dev),
        "before injection: credential must be established"
    );

    // Inject the error. Parameters ride in the opaque `TestAction` payload.
    let resp = helper_test_action_cmd(
        dev,
        session_id,
        TestActionRequest::TriggerEccError(DdiTestActionEccErrorInfo {
            ecc_error_type,
            cpu_id,
        }),
    );

    // A real injection resets the device, so the driver aborts the op. Any
    // other result means nothing was injected.
    println!("TriggerEccError {ecc_error_type:?} returned {resp:?}");
    assert!(
        matches!(resp, Err(DdiError::DriverError(DriverError::IoAborted))),
        "TriggerEccError must abort the IO: {resp:?}"
    );

    // Wait for recovery; the reset erases the credential.
    wait_and_verify_recovery(dev, session_id, Some(true));
}
