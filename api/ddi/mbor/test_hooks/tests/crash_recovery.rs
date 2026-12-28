// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Crash-injection / recovery integration tests, driven through the opaque
//! `TestAction` payload path.
//!
//! Each test opens a session, injects a crash into a named SoC core with
//! [`DdiTestAction::TriggerCrash`] — whose parameters travel as the opaque
//! [`DdiTestActionCrashReqInfo`] body inside the `TestAction` payload — then
//! waits for the firmware and driver to recover and confirms the device is
//! healthy again (close the crashed session, re-provision, re-open, and read
//! the API revision).
//!
//! It uses this crate's harness (`resp.hdr.sess_id`,
//! `helper_common_establish_credential_no_unwrap`).
//!
//! Behaviour on this firmware:
//! - Requires firmware built with `tsra_test_hooks`;
//!   [`common::has_test_capabilities`] checks it first, on the setup
//!   session, and skips the case otherwise (production images and the
//!   socket simulator have no test hooks).
//! - HSM crash requests execute locally; Admin requests use HSM-to-Admin
//!   GSRAM IPC, and FP0/FP1/FP2 requests use HSM-to-FP PSRAM IPC. Only
//!   `bulk_crypto` firmware serves FP crashes; other builds answer
//!   [`DdiStatus::UnsupportedCmd`] and the FP cases are skipped.

#![allow(clippy::unwrap_used)]

mod common;

use std::thread;
use std::time::Duration;

use common::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestActionCrashReqInfo;
use tsra_ddi_mbor_test_hooks::DdiTestActionCrashType;
use tsra_ddi_mbor_test_hooks::DdiTestActionSocCpuId;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

/// Seconds to wait for the firmware and driver to recover after a crash.
const RECOVERY_WAIT_SECS: u64 = 10;

fn close_setup_session(dev: &<DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_close_session(dev, Some(session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "Failed to close setup session: {resp:?}");
}

/// Trigger a hard fault in the Admin core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hard_fault_crash_admin() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Admin,
                DdiTestActionCrashType::HardFault,
            );
        },
    );
}

/// Trigger a panic in the Admin core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_panic_in_admin() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Admin,
                DdiTestActionCrashType::Panic,
            );
        },
    );
}

/// Trigger a hang in the Admin core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hang_crash_admin() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Admin,
                DdiTestActionCrashType::Hang,
            );
        },
    );
}

/// Trigger an explicit crash in the Admin core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_explicit_fault_crash_admin() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Admin,
                DdiTestActionCrashType::ExplicitCrash,
            );
        },
    );
}

/// Trigger a hard fault in the HSM core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hard_fault_crash_hsm() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Hsm,
                DdiTestActionCrashType::HardFault,
            );
        },
    );
}

/// Trigger a panic in the HSM core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_panic_in_hsm() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Hsm,
                DdiTestActionCrashType::Panic,
            );
        },
    );
}

/// Trigger an explicit crash in the HSM core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_explicit_fault_crash_hsm() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Hsm,
                DdiTestActionCrashType::ExplicitCrash,
            );
        },
    );
}

/// Trigger a hard fault in the FP0 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hard_fault_crash_fp0() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp0,
                DdiTestActionCrashType::HardFault,
            );
        },
    );
}

/// Trigger a hard fault in the FP1 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hard_fault_crash_fp1() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp1,
                DdiTestActionCrashType::HardFault,
            );
        },
    );
}

/// Trigger a hard fault in the FP2 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hard_fault_crash_fp2() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp2,
                DdiTestActionCrashType::HardFault,
            );
        },
    );
}

/// Trigger an explicit crash in the FP2 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_explicit_fault_crash_fp2() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp2,
                DdiTestActionCrashType::ExplicitCrash,
            );
        },
    );
}

/// Trigger a hang in the FP2 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hang_in_fp2() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp2,
                DdiTestActionCrashType::Hang,
            );
        },
    );
}

/// Trigger a hang in the FP1 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hang_in_fp1() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp1,
                DdiTestActionCrashType::Hang,
            );
        },
    );
}

/// Trigger a hang in the FP0 core.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_hang_in_fp0() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_TSRA_TEST_HOOKS) {
                return;
            }

            close_setup_session(dev, session_id);
            trigger_crash(
                path.to_string(),
                DdiTestActionSocCpuId::Fp0,
                DdiTestActionCrashType::Hang,
            );
        },
    );
}

/// Inject a crash into `cpu_id` of the requested `crash_type`, then confirm
/// the device recovers.
///
/// Callers have already checked for a device with `tsra_test_hooks`. FP
/// cores are skipped on firmware built without `bulk_crypto`, which refuses
/// to crash them.
fn trigger_crash(
    device_path: String,
    cpu_id: DdiTestActionSocCpuId,
    crash_type: DdiTestActionCrashType,
) {
    let ddi = TsraDdi::default();
    let mut dev = ddi.open_dev(device_path.as_str()).unwrap();

    // Open a session using the credential established by `common_setup`.
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(
        &dev,
        None,
        Some(selected_api_rev()),
        encrypted_credential,
        pub_key,
    );
    assert!(resp.is_ok(), "resp {:?}", resp);
    let session_id = resp.unwrap().hdr.sess_id.unwrap();

    // Inject the crash. Parameters ride in the opaque `TestAction` payload.
    let resp = helper_test_action_cmd(
        &dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::TriggerCrash(DdiTestActionCrashReqInfo { crash_type, cpu_id }),
    );

    // Test hooks are present (checked up front), so the only expected
    // refusal is an FP crash on firmware without `bulk_crypto`: no crash
    // happened, so there is nothing to recover from.
    if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &resp {
        assert!(
            matches!(
                cpu_id,
                DdiTestActionSocCpuId::Fp0
                    | DdiTestActionSocCpuId::Fp1
                    | DdiTestActionSocCpuId::Fp2
            ),
            "TriggerCrash for {cpu_id:?} must be supported: {resp:?}"
        );
        println!("TriggerCrash for {cpu_id:?} needs bulk_crypto firmware; skipping.");
        return;
    }

    // A real crash never returns a success CQE — the op aborts or times out.
    assert!(
        resp.is_err(),
        "TriggerCrash unexpectedly succeeded: {resp:?}"
    );

    // Wait for the firmware and driver to recover.
    thread::sleep(Duration::from_secs(RECOVERY_WAIT_SECS));

    // Closing the crashed session should still succeed (same as LM).
    let resp = helper_close_session(&dev, Some(session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Re-provision and re-open a session to prove the device is back.
    let _ = helper_common_establish_credential_no_unwrap(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(
        &dev,
        None,
        Some(selected_api_rev()),
        encrypted_credential,
        pub_key,
    );
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Read the API revision to confirm the firmware is healthy again.
    let resp = helper_get_api_rev(&dev, None, None).unwrap();
    assert_eq!(resp.hdr.op, DdiOp::GetApiRev);
    assert!(resp.hdr.rev.is_none());
    assert!(resp.hdr.sess_id.is_none());
    assert_eq!(resp.hdr.status, DdiStatus::Success);
    assert!(resp.data.min.major <= resp.data.max.major);
    if resp.data.min.major == resp.data.max.major {
        assert!(resp.data.min.minor <= resp.data.max.minor);
    }
    assert_eq!(resp.data.min.major, 1);
    assert_eq!(resp.data.min.minor, 0);
    assert_eq!(resp.data.max.major, 1);
    assert_eq!(resp.data.max.minor, 1);
}
