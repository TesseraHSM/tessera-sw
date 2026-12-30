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
use tsra_ddi_mbor_types::*;

/// An ECC error type the firmware does not define.
const UNKNOWN_ECC_ERROR_TYPE: u32 = 0x0102_0304;

/// Types that are defined but not implemented return `UnsupportedCmd`; an
/// unknown type, or a DTCM error on a core without one, returns `InvalidArg`.
/// Nothing is injected, so the device is not reset and the credential stays
/// in place.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_ecc_error_rejected_types() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            for (ecc_error_type, cpu_id, expected) in [
                (
                    DdiTestActionEccErrorType::GsramDoubleBit,
                    DdiTestActionSocCpuId::Hsm,
                    DdiStatus::UnsupportedCmd,
                ),
                (
                    DdiTestActionEccErrorType::CdmaSingleBit,
                    DdiTestActionSocCpuId::Hsm,
                    DdiStatus::UnsupportedCmd,
                ),
                (
                    DdiTestActionEccErrorType::CdmaEccErrIntrCount,
                    DdiTestActionSocCpuId::Hsm,
                    DdiStatus::UnsupportedCmd,
                ),
                (
                    DdiTestActionEccErrorType(UNKNOWN_ECC_ERROR_TYPE),
                    DdiTestActionSocCpuId::Hsm,
                    DdiStatus::InvalidArg,
                ),
                // Only Admin and HSM have a DTCM to inject into.
                (
                    DdiTestActionEccErrorType::DtcmDoubleBit,
                    DdiTestActionSocCpuId::Fp0,
                    DdiStatus::InvalidArg,
                ),
            ] {
                let resp = helper_test_action_cmd(
                    dev,
                    session_id,
                    Some(selected_api_rev()),
                    TestActionRequest::TriggerEccError(DdiTestActionEccErrorInfo {
                        ecc_error_type,
                        cpu_id,
                    }),
                );
                assert!(
                    matches!(resp, Err(DdiError::DdiStatus(status)) if status == expected),
                    "TriggerEccError {ecc_error_type:?} on {cpu_id:?}: expected {expected:?}, got {resp:?}"
                );
            }

            assert!(
                credential_established(dev),
                "a rejected TriggerEccError must not reset the device"
            );
        },
    );
}

/// Inject a double-bit ECC error into the Admin (CP0) DTCM; CP1 handles it.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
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
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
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
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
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
        Some(selected_api_rev()),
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
