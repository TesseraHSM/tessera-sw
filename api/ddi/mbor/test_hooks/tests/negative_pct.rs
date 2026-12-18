// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Negative pairwise consistency test (PCT) integration tests, driven through
//! `TestAction::TriggerNegativePctFailure`.
//!
//! Each test arms the partition for one PCT kind, with a skip count of 0
//! unless the table says otherwise, then runs the operation whose PCT that
//! kind names. The firmware corrupts that
//! PCT, the PCT reports the key pair as inconsistent, and the module enters
//! the FIPS error state: CP1 halts with the operation in flight and the device
//! resets. The test then waits for the device to recover and checks that it
//! serves requests again.
//!
//! | Test | Kind | Operation after arming | PCT failure code |
//! |---|---|---|---|
//! | `test_ecc_keygen_p*_sign_pct_failure` | `EccKeyGen` | `EccGenerateKeyPair`, sign/verify | `PctValidationEccGenKeyFailed` |
//! | `test_ecc_keygen_p*_ecdh_pct_failure` | `EccKeyGen` | `EccGenerateKeyPair`, derive | `PctValidationEccGenKeyFailed` |
//! | `test_unwrapping_key_pct_failure_on_get_unwrapping_key` | `UnwrappingKey` | `GetUnwrappingKey` | `PctValidationUnwrappingKeyFailed` |
//! | `test_unwrapping_key_pct_failure_after_skipped_retests` | `UnwrappingKey`, skip 2 | `GetUnwrappingKey` ×3 | `PctValidationUnwrappingKeyFailed` |
//! | `test_partition_id_key_pct_failure_on_nssr` | `PartitionIdKey` | `erase()` (NSSR) | `PartitionIdKeyGenerationPctFailed` |
//! | `test_establish_cred_key_pct_failure_on_nssr` | `EstablishCredKey` | `erase()` (NSSR) | `PctValidationEstablishCredEncKeyFailed` |
//! | `test_session_enc_key_pct_failure_on_nssr` | `SessionEncKey` | `erase()` (NSSR) | `PctValidationSessionEncKeyFailed` |
//!
//! The host sees every failure the same way: the operation is aborted or
//! fails, and the device then resets once (a soft reset in `debuglogread`).
//! The PCT failure code is not reported to the host; confirming it needs a
//! CP1 image with trace or debug-log instrumentation.
//!
//! An NSSR regenerates the partition identity, establish-credential and
//! session-encryption keys, each with its PCT, so `erase()` is the operation
//! for those three kinds. Partition initialization creates the identity key
//! through the same code, so the NSSR test covers it too.
//!
//! The three NSSR tests are **manual** (`#[ignore]`). The module halts while
//! the NSSR itself is in flight, so the driver's NSSR request fails (for
//! example with `ETIMEDOUT`) and the driver does not re-attach to the device
//! after it resets. Run one with `--ignored`, confirm the soft reset in
//! `debuglogread`, then reload the driver before running anything else.
//!
//! Behaviour on this firmware:
//! - Requires firmware built with both `tsra_test_hooks` and
//!   `fips_validation_hooks`. [`common::has_test_capabilities`] checks this
//!   first, on the setup session and before arming, and skips the case
//!   otherwise (including on the socket simulator, which has no test hooks).
//! - Each test resets the device. Run one test per invocation, with
//!   `--test-threads 1`, and let the device recover in between.
//! - The arm is kept in CP1 RAM, so NSSR and partition free don't clear it;
//!   only a CP1 reboot does. If a test fails after arming but before the
//!   armed PCT runs, the arm stays and a later operation of that kind halts
//!   the module. Reset the device before running anything else.

#![allow(clippy::unwrap_used)]

mod common;
#[path = "helper/get_unwrapping_key.rs"]
mod helper;

use std::thread;
use std::time::Duration;
use std::time::Instant;

use common::*;
use helper::*;
use test_with_tracing::test;
use tsra_ddi::*;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestActionNegativePctFailureReqInfo;
use tsra_ddi_mbor_test_hooks::DdiTestActionNegativePctKind;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::*;

/// Pause after the halt before polling, so no command is sent while the
/// device resets and the driver aborts the in-flight IO.
const RECOVERY_SETTLE: Duration = Duration::from_secs(10);

/// Upper bound on waiting for the device to serve requests again after the
/// halt, settle time included.
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(120);

/// Interval between polls while waiting for recovery.
const RECOVERY_POLL: Duration = Duration::from_secs(1);

/// Skip count for the skipped-retest unwrapping-key test: this many retests
/// pass before the one that fails.
const SKIPPED_RETESTS: u8 = 2;

/// ECC key generation with a sign/verify key, P-256.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_keygen_p256_sign_pct_failure() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            ecc_keygen_pct_failure(dev, session_id, DdiEccCurve::P256, DdiKeyUsage::SignVerify);
        },
    );
}

/// ECC key generation with a sign/verify key, P-384.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_keygen_p384_sign_pct_failure() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            ecc_keygen_pct_failure(dev, session_id, DdiEccCurve::P384, DdiKeyUsage::SignVerify);
        },
    );
}

/// ECC key generation with a sign/verify key, P-521.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_keygen_p521_sign_pct_failure() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            ecc_keygen_pct_failure(dev, session_id, DdiEccCurve::P521, DdiKeyUsage::SignVerify);
        },
    );
}

/// ECC key generation with a key-agreement (ECDH) key, P-256.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_keygen_p256_ecdh_pct_failure() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            ecc_keygen_pct_failure(dev, session_id, DdiEccCurve::P256, DdiKeyUsage::Derive);
        },
    );
}

/// ECC key generation with a key-agreement (ECDH) key, P-384.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_keygen_p384_ecdh_pct_failure() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            ecc_keygen_pct_failure(dev, session_id, DdiEccCurve::P384, DdiKeyUsage::Derive);
        },
    );
}

/// ECC key generation with a key-agreement (ECDH) key, P-521.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_keygen_p521_ecdh_pct_failure() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            ecc_keygen_pct_failure(dev, session_id, DdiEccCurve::P521, DdiKeyUsage::Derive);
        },
    );
}

/// The partition's RSA unwrapping key, tested again when the host next asks
/// for it.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_unwrapping_key_pct_failure_on_get_unwrapping_key() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            arm_negative_pct_failure(
                dev,
                session_id,
                DdiTestActionNegativePctKind::UnwrappingKey,
                0,
            );

            // Until the SP has published the key, the firmware reports it pending.
            // The first request after that runs the key's PCT and fails.
            let resp = poll_unwrapping_key(dev, session_id);
            expect_pct_halt(resp, "GetUnwrappingKey");

            verify_recovery(dev, session_id);
        },
    );
}

/// The partition's imported RSA unwrapping key, armed with a skip count of
/// [`SKIPPED_RETESTS`]: that many retests pass and keep the key pending, and
/// the next one fails.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_unwrapping_key_pct_failure_after_skipped_retests() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(
                dev,
                session_id,
                TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
            ) {
                return;
            }

            // Arm only once the key is imported, so each retest tests the vault
            // copy.
            let _ = get_unwrapping_key(dev, session_id);

            arm_negative_pct_failure(
                dev,
                session_id,
                DdiTestActionNegativePctKind::UnwrappingKey,
                SKIPPED_RETESTS,
            );

            // Each skipped retest passes and stays requested, so the key reads
            // as pending until the retest that fails.
            for retest in 1..=SKIPPED_RETESTS {
                let resp =
                    helper_get_unwrapping_key(dev, Some(session_id), Some(selected_api_rev()));
                assert!(
                    matches!(
                        resp,
                        Err(DdiError::DdiStatus(DdiStatus::PendingKeyGeneration))
                    ),
                    "retest {retest} must pass and leave the key pending: {resp:?}"
                );
            }
            let resp = helper_get_unwrapping_key(dev, Some(session_id), Some(selected_api_rev()));
            expect_pct_halt(resp, "GetUnwrappingKey (retest after the skipped ones)");

            verify_recovery(dev, session_id);
        },
    );
}

/// The partition identity key, regenerated by an NSSR.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
#[ignore = "needs manual intervention: the NSSR halt leaves the driver detached; reload the driver after the test"]
fn test_partition_id_key_pct_failure_on_nssr() {
    ddi_dev_test(common_setup, nssr_cleanup, |dev, ddi, path, session_id| {
        if !has_test_capabilities(
            dev,
            session_id,
            TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
        ) {
            common_cleanup(dev, ddi, path, Some(session_id));
            return;
        }

        nssr_pct_failure(
            dev,
            ddi,
            path,
            session_id,
            DdiTestActionNegativePctKind::PartitionIdKey,
        );
    });
}

/// The establish-credential encryption key, regenerated by an NSSR.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
#[ignore = "needs manual intervention: the NSSR halt leaves the driver detached; reload the driver after the test"]
fn test_establish_cred_key_pct_failure_on_nssr() {
    ddi_dev_test(common_setup, nssr_cleanup, |dev, ddi, path, session_id| {
        if !has_test_capabilities(
            dev,
            session_id,
            TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
        ) {
            common_cleanup(dev, ddi, path, Some(session_id));
            return;
        }

        nssr_pct_failure(
            dev,
            ddi,
            path,
            session_id,
            DdiTestActionNegativePctKind::EstablishCredKey,
        );
    });
}

/// The session encryption key, regenerated by an NSSR.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
#[ignore = "needs manual intervention: the NSSR halt leaves the driver detached; reload the driver after the test"]
fn test_session_enc_key_pct_failure_on_nssr() {
    ddi_dev_test(common_setup, nssr_cleanup, |dev, ddi, path, session_id| {
        if !has_test_capabilities(
            dev,
            session_id,
            TEST_CAP_TSRA_TEST_HOOKS | TEST_CAP_FIPS_VALIDATION_HOOKS,
        ) {
            common_cleanup(dev, ddi, path, Some(session_id));
            return;
        }

        nssr_pct_failure(
            dev,
            ddi,
            path,
            session_id,
            DdiTestActionNegativePctKind::SessionEncKey,
        );
    });
}

/// Arms `kind`, generates an ECC key pair of `curve` with `usage`, and checks
/// that its PCT failure halts the module.
fn ecc_keygen_pct_failure(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    curve: DdiEccCurve,
    usage: DdiKeyUsage,
) {
    arm_negative_pct_failure(dev, session_id, DdiTestActionNegativePctKind::EccKeyGen, 0);

    let resp = helper_ecc_generate_key_pair(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        curve,
        helper_key_properties(usage, DdiKeyAvailability::App),
    );
    expect_pct_halt(resp, "EccGenerateKeyPair");

    verify_recovery(dev, session_id);
}

/// Arms `kind`, issues an NSSR, and checks that the NSSR fails because the
/// PCT of the partition key that `kind` names halted the module.
///
/// The halt interrupts the NSSR itself, so how the failure surfaces depends
/// on the driver (typically `ETIMEDOUT`), and the driver stays detached once
/// the device has reset. Recovery therefore isn't checked here; the soft
/// reset in `debuglogread` confirms the halt.
///
/// The setup session is closed before the NSSR. An NSSR keeps established
/// sessions for renegotiation and the halted device then warm-resets, which
/// preserves them, so an open session would keep its slot until power-on.
fn nssr_pct_failure(
    dev: &mut <DdiTest as Ddi>::Dev,
    ddi: &DdiTest,
    path: &str,
    session_id: u16,
    kind: DdiTestActionNegativePctKind,
) {
    arm_negative_pct_failure(dev, session_id, kind, 0);

    // The arm is per partition, so it survives closing the session.
    let resp = helper_close_session(dev, Some(session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "resp {:?}", resp);

    let nssr_dev = ddi.open_dev(path);
    assert!(nssr_dev.is_ok(), "opening {path} for the NSSR failed");
    let resp = nssr_dev.unwrap().erase();
    println!("erase (NSSR) returned {resp:?}");
    assert!(resp.is_err(), "erase (NSSR) unexpectedly succeeded");
    println!("Check debuglogread for a single soft reset, then reload the driver.");
}

/// Cleanup for the NSSR tests. A test skipped by `has_test_capabilities`
/// runs `common_cleanup` itself; otherwise the test already closed its
/// session and the driver is detached after the halt, so there is no device
/// to erase.
fn nssr_cleanup(
    _dev: &mut <DdiTest as Ddi>::Dev,
    _ddi: &DdiTest,
    _path: &str,
    _session_to_close: Option<u16>,
) {
}

/// Arms `TriggerNegativePctFailure` for `kind` with skip count `skip`, and
/// checks that the firmware accepted it.
fn arm_negative_pct_failure(
    dev: &mut <DdiTest as Ddi>::Dev,
    session_id: u16,
    kind: DdiTestActionNegativePctKind,
    skip: u8,
) {
    let resp = helper_test_action_cmd(
        dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::TriggerNegativePctFailure(DdiTestActionNegativePctFailureReqInfo {
            neg_pct_skip_cnt: skip,
            pct_kind: kind,
        }),
    );
    assert!(resp.is_ok(), "arming the negative PCT failed: {resp:?}");
}

/// Checks that `resp`, the result of `op`, shows that the module halted while
/// `op` was in flight.
fn expect_pct_halt<T: std::fmt::Debug>(resp: DdiResult<T>, op: &str) {
    println!("{op} returned {resp:?}");
    assert!(
        matches!(resp, Err(DdiError::DriverError(DriverError::IoAborted))),
        "{op} must fail with IoAborted: {resp:?}"
    );
}

/// Waits for the device to recover from the FIPS error state, then checks that
/// it serves requests again.
///
/// After [`RECOVERY_SETTLE`], polls every [`RECOVERY_POLL`], for up to
/// [`RECOVERY_TIMEOUT`] after the halt, until `GetSessionEncryptionKey` or
/// `GetEstablishCredEncryptionKey` succeeds. Both read the partition identity
/// key from the vault, which the reset erased until the driver's Disable and
/// Enable restore it, so they mark the end of recovery.
fn verify_recovery(dev: &mut <DdiTest as Ddi>::Dev, session_id: u16) {
    let start = Instant::now();
    thread::sleep(RECOVERY_SETTLE);
    loop {
        let session_key = helper_get_session_encryption_key(dev, None, Some(selected_api_rev()));
        if session_key.is_ok()
            || helper_get_establish_cred_encryption_key(dev, None, Some(selected_api_rev())).is_ok()
        {
            break;
        }
        assert!(
            start.elapsed() < RECOVERY_TIMEOUT,
            "device not recovered after {RECOVERY_TIMEOUT:?}; last error: {:?}",
            session_key.err()
        );
        thread::sleep(RECOVERY_POLL);
    }

    // Closing the session that was open when the module halted still succeeds.
    let resp = helper_close_session(dev, Some(session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "resp {:?}", resp);

    // Re-provision and open a new session.
    let _ = helper_common_establish_credential_no_unwrap(dev, TEST_CRED_ID, TEST_CRED_PIN);
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(dev, TEST_CRED_ID, TEST_CRED_PIN, TEST_SESSION_SEED);
    let resp = helper_open_session(
        dev,
        None,
        Some(selected_api_rev()),
        encrypted_credential,
        pub_key,
    );
    assert!(resp.is_ok(), "resp {:?}", resp);
    let new_session_id = resp.unwrap().hdr.sess_id;
    assert!(
        new_session_id.is_some(),
        "OpenSession returned no session id"
    );
    let new_session_id = new_session_id.unwrap();

    let resp = helper_get_api_rev(dev, None, None);
    assert!(resp.is_ok(), "resp {:?}", resp);

    let resp = helper_close_session(dev, Some(new_session_id), Some(selected_api_rev()));
    assert!(resp.is_ok(), "resp {:?}", resp);
}
