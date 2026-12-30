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
//!
//! The CDMA cases inject a correctable key-vault ECC error instead, run bulk
//! AES-GCM or AES-XTS IO through the bulk-crypto fast path, and check that the
//! HSM reloaded the key vault exactly once per injected key. They need
//! firmware built with `--bulk_crypto --enable_cp_cdma_access`;
//! [`common::has_test_capabilities`] checks for the CDMA test hooks first and
//! skips the case otherwise.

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
use tsra_ddi_mbor_test_hooks::TEST_CAP_CDMA_ECC_TEST_HOOKS;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

/// An ECC error type the firmware does not define.
const UNKNOWN_ECC_ERROR_TYPE: u32 = 0x0102_0304;

/// Types that are defined but not implemented in this image return
/// `UnsupportedCmd` (the CDMA types only without the CDMA hooks); an unknown
/// type, or a DTCM error on a core without one, returns `InvalidArg`.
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

            let mut rejected = vec![
                (
                    DdiTestActionEccErrorType::GsramDoubleBit,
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
            ];
            // Images with the CDMA hooks implement the CDMA types.
            let caps = helper_test_capabilities(dev, session_id, Some(selected_api_rev()));
            assert!(caps.is_ok(), "TestCapabilities failed: {caps:?}");
            if caps.unwrap() & TEST_CAP_CDMA_ECC_TEST_HOOKS == 0 {
                rejected.push((
                    DdiTestActionEccErrorType::CdmaSingleBit,
                    DdiTestActionSocCpuId::Hsm,
                    DdiStatus::UnsupportedCmd,
                ));
                rejected.push((
                    DdiTestActionEccErrorType::CdmaEccErrIntrCount,
                    DdiTestActionSocCpuId::Hsm,
                    DdiStatus::UnsupportedCmd,
                ));
            }

            for (ecc_error_type, cpu_id, expected) in rejected {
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

/// GCM round trips per injected key.
const CDMA_IO_CYCLES: u32 = 5;

/// Capabilities the CDMA cases need.
const CDMA_TEST_CAPS: u32 = TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_CDMA_ECC_TEST_HOOKS;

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

/// Inject a correctable CDMA key-vault ECC error before generating one AES-GCM
/// bulk key, then run several GCM round trips on it. The fast path reports the
/// error and the HSM reloads the key vault once, which fixes it, so the
/// reload count rises by exactly one however many IOs run.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_cdma_ecc_corr_error_aes_gcm_single_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, CDMA_TEST_CAPS) {
                return;
            }

            let (app_sess_id, short_app_id) = reopen_setup_session(dev, session_id);
            let before = cdma_reload_count(dev, app_sess_id);
            inject_cdma_corr_ecc_error(dev, app_sess_id);
            aes_gcm_round_trips(dev, app_sess_id, short_app_id, CDMA_IO_CYCLES);
            assert_cdma_reloads(dev, app_sess_id, before, 1);

            close_session(dev, app_sess_id);
        },
    );
}

/// As [`test_trigger_cdma_ecc_corr_error_aes_gcm_single_key`], once per key
/// for several keys: each injected key costs exactly one reload.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_cdma_ecc_corr_error_aes_gcm_multiple_keys() {
    const KEYS: u32 = 5;

    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, CDMA_TEST_CAPS) {
                return;
            }

            let (app_sess_id, short_app_id) = reopen_setup_session(dev, session_id);
            let before = cdma_reload_count(dev, app_sess_id);
            for key in 1..=KEYS {
                inject_cdma_corr_ecc_error(dev, app_sess_id);
                aes_gcm_round_trips(dev, app_sess_id, short_app_id, CDMA_IO_CYCLES);
                assert_cdma_reloads(dev, app_sess_id, before, key);
            }

            close_session(dev, app_sess_id);
        },
    );
}

/// Inject a correctable CDMA key-vault ECC error before each of the two
/// AES-XTS bulk keys, then run one XTS round trip: one reload fixes both.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_trigger_cdma_ecc_corr_error_aes_xts() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, CDMA_TEST_CAPS) {
                return;
            }

            let (app_sess_id, short_app_id) = reopen_setup_session(dev, session_id);
            let before = cdma_reload_count(dev, app_sess_id);
            let mut key_ids = [0u32; 2];
            for key_id in &mut key_ids {
                inject_cdma_corr_ecc_error(dev, app_sess_id);
                *key_id = generate_bulk_key(dev, app_sess_id, DdiAesKeySize::AesXtsBulk256);
            }

            let data: Vec<u8> = (0..1024).map(|i| i as u8).collect();
            let params = DdiAesXtsParams {
                key_id1: key_ids[0],
                key_id2: key_ids[1],
                data_unit_len: data.len(),
                session_id: app_sess_id,
                short_app_id,
                tweak: core::array::from_fn(|i| 0x40 + i as u8),
            };
            let enc = dev.exec_op_fp_xts(DdiAesOp::Encrypt, params.clone(), data.clone());
            assert!(enc.is_ok(), "XTS encrypt failed: {enc:?}");
            let enc = enc.unwrap();
            assert_eq!(enc.data.len(), data.len());
            assert_ne!(enc.data, data);
            let dec = dev.exec_op_fp_xts(DdiAesOp::Decrypt, params, enc.data);
            assert!(dec.is_ok(), "XTS decrypt failed: {dec:?}");
            assert_eq!(dec.unwrap().data, data);

            assert_cdma_reloads(dev, app_sess_id, before, 1);

            close_session(dev, app_sess_id);
        },
    );
}

/// Close the setup session and open a new one on the same handle; returns
/// its ID and short app ID.
///
/// Bulk IO needs the session's short app ID, which only `OpenSession`
/// returns, and the handle holds one session at a time.
fn reopen_setup_session(dev: &<DdiTest as Ddi>::Dev, setup_session_id: u16) -> (u16, u8) {
    close_session(dev, setup_session_id);
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(
        dev,
        None,
        Some(selected_api_rev()),
        encrypted_credential,
        pub_key,
    );
    assert!(resp.is_ok(), "open session failed: {resp:?}");
    let resp = resp.unwrap();
    (resp.data.sess_id, resp.data.short_app_id)
}

fn close_session(dev: &<DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_close_session(dev, Some(session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "close session failed: {resp:?}");
}

/// Arm a correctable CDMA key-vault ECC error.
fn inject_cdma_corr_ecc_error(dev: &mut <DdiTest as Ddi>::Dev, session_id: u16) {
    let resp = helper_test_action_cmd(
        dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::TriggerEccError(DdiTestActionEccErrorInfo {
            ecc_error_type: DdiTestActionEccErrorType::CdmaSingleBit,
            cpu_id: DdiTestActionSocCpuId::Hsm,
        }),
    );
    assert!(resp.is_ok(), "CDMA ECC injection failed: {resp:?}");
}

/// Key-vault reloads since boot.
fn cdma_reload_count(dev: &mut <DdiTest as Ddi>::Dev, session_id: u16) -> u32 {
    let resp = helper_test_action_cmd(
        dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::TriggerEccError(DdiTestActionEccErrorInfo {
            ecc_error_type: DdiTestActionEccErrorType::CdmaEccErrIntrCount,
            cpu_id: DdiTestActionSocCpuId::Hsm,
        }),
    );
    assert!(resp.is_ok(), "CDMA ECC count query failed: {resp:?}");
    let count = resp.unwrap().data.result;
    assert!(count.is_some(), "CDMA ECC count query returned no result");
    count.unwrap()
}

/// Assert the key-vault reloads rose by exactly `increase` since `before`.
fn assert_cdma_reloads(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    before: u32,
    increase: u32,
) {
    let now = cdma_reload_count(dev, session_id);
    assert_eq!(
        now,
        before + increase,
        "expected {increase} key-vault reload(s) since the first count"
    );
}

/// Generate an AES bulk key of `key_size`; returns its bulk key ID.
fn generate_bulk_key(dev: &<DdiTest as Ddi>::Dev, session_id: u16, key_size: DdiAesKeySize) -> u32 {
    let key_props = helper_key_properties(DdiKeyUsage::EncryptDecrypt, DdiKeyAvailability::App);
    let resp = helper_aes_generate(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        key_size,
        key_props,
    );
    assert!(resp.is_ok(), "bulk key generation failed: {resp:?}");
    let key_id = resp.unwrap().data.bulk_key_id;
    assert!(key_id.is_some(), "no bulk key ID returned");
    u32::from(key_id.unwrap())
}

/// Generate an AES-GCM bulk key and run `cycles` encrypt/decrypt round trips
/// on it.
fn aes_gcm_round_trips(
    dev: &<DdiTest as Ddi>::Dev,
    session_id: u16,
    short_app_id: u8,
    cycles: u32,
) {
    let key_id = generate_bulk_key(dev, session_id, DdiAesKeySize::AesGcmBulk256Unapproved);
    let aad: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    // A bulk IO carries at most 16 KiB, including the 32-byte-aligned AAD.
    let data: Vec<u8> = (0..16384 - aad.len()).map(|i| (i % 251) as u8).collect();

    for _ in 0..cycles {
        let mut params = DdiAesGcmParams {
            key_id,
            iv: core::array::from_fn(|i| 0x10 + i as u8),
            aad: Some(aad.to_vec()),
            tag: None,
            session_id,
            short_app_id,
        };
        let enc = dev.exec_op_fp_gcm(DdiAesOp::Encrypt, params.clone(), data.clone());
        assert!(enc.is_ok(), "GCM encrypt failed: {enc:?}");
        let enc = enc.unwrap();
        assert_eq!(enc.data.len(), data.len());
        assert_ne!(enc.data, data);

        params.tag = enc.tag;
        let dec = dev.exec_op_fp_gcm(DdiAesOp::Decrypt, params, enc.data);
        assert!(dec.is_ok(), "GCM decrypt failed: {dec:?}");
        assert_eq!(dec.unwrap().data, data);
    }
}
