// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the `TestAction::ForcePkaInstance` FIPS-validation
//! hook.
//!
//! The hook pins every later any-engine PKA request to one UPKA engine until
//! released. ECC key generation (an engine held across steps) and ECC sign (a
//! staged command) cover both any-engine paths the pin restricts.
//!
//! These require firmware built with `fips_validation_hooks`;
//! [`common::has_test_capabilities`] checks it first, on the setup session,
//! and skips the case otherwise. The pin is device-global and outlives the
//! session, so every test that sets it releases it on exit, including on
//! panic.

#![allow(clippy::unwrap_used)]

mod common;

use std::panic::AssertUnwindSafe;

use common::*;
use test_with_tracing::test;
use tsra_ddi::Ddi;
use tsra_ddi::DdiDev;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::DdiTestAction;
use tsra_ddi_mbor_test_hooks::DdiTestActionCmdReq;
use tsra_ddi_mbor_test_hooks::DdiTestActionReq;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::DDI_OP_TEST_ACTION;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_types::DdiEccCurve;
use tsra_ddi_mbor_types::DdiHashAlgorithm;
use tsra_ddi_mbor_types::DdiKeyAvailability;
use tsra_ddi_mbor_types::DdiKeyUsage;
use tsra_ddi_mbor_types::DdiReqHdr;
use tsra_ddi_mbor_types::DdiStatus;

/// SHA-256-sized digest to sign, a different byte in every position; the
/// tests check that signing succeeds, not the digest value.
const TEST_DIGEST: [u8; 32] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE,
    0x02, 0x13, 0x24, 0x35, 0x46, 0x57, 0x68, 0x79, 0x8A, 0x9B, 0xAC, 0xBD, 0xCE, 0xDF, 0xE0, 0xF1,
];

type Dev = <DdiTest as Ddi>::Dev;

fn force_pka_instance(dev: &mut Dev, session_id: u16, engine: Option<u8>) -> Result<(), DdiError> {
    helper_test_action_cmd(
        dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::ForcePkaInstance(engine),
    )
    .map(|_| ())
}

/// Number of UPKA engines, as reported by the firmware in the
/// `ForcePkaInstance` response. Sends a release, which leaves the device
/// unpinned.
fn pka_engine_count(dev: &mut Dev, session_id: u16) -> u8 {
    let resp = helper_test_action_cmd(
        dev,
        session_id,
        Some(selected_api_rev()),
        TestActionRequest::ForcePkaInstance(None),
    );
    assert!(resp.is_ok(), "ForcePkaInstance release failed: {resp:?}");
    let count = resp.unwrap().data.result;
    assert!(
        matches!(count, Some(1..=255)),
        "ForcePkaInstance must report the UPKA engine count: {count:?}"
    );
    count.unwrap() as u8
}

/// Run `body` with any-engine PKA work forced onto `instance`, then release
/// it even if `body` panics.
fn with_forced_pka_instance(
    dev: &mut Dev,
    session_id: u16,
    instance: u8,
    body: impl FnOnce(&mut Dev),
) {
    let resp = force_pka_instance(dev, session_id, Some(instance));
    assert!(
        resp.is_ok(),
        "force PKA instance {instance} failed: {resp:?}"
    );
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| body(dev)));
    let release = force_pka_instance(dev, session_id, None);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
    assert!(
        release.is_ok(),
        "release forced PKA instance failed: {release:?}"
    );
}

/// Generate an ECC key pair (held-engine path), sign with it (staged path),
/// and delete it.
fn ecc_keygen_sign(dev: &Dev, session_id: u16, curve: DdiEccCurve) {
    let key_props = helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App);
    let key = helper_ecc_generate_key_pair(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        curve,
        key_props,
    );
    assert!(key.is_ok(), "{curve:?} key generation failed: {key:?}");
    let key_id = key.unwrap().data.private_key_id;

    let digest = MborByteArray::from_slice(&TEST_DIGEST).unwrap();
    let sign = helper_ecc_sign(
        dev,
        Some(session_id),
        Some(selected_api_rev()),
        key_id,
        digest,
        DdiHashAlgorithm::Sha256,
    );
    let delete = helper_delete_key(dev, Some(session_id), Some(selected_api_rev()), key_id);
    assert!(sign.is_ok(), "{curve:?} sign failed: {sign:?}");
    assert!(delete.is_ok(), "delete key failed: {delete:?}");
}

/// Pin engine 0, generate P-256/P-384/P-521 key pairs, then release the pin.
#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_ecc_generate_with_fixed_engine_instance() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            with_forced_pka_instance(dev, session_id, 0, |dev| {
                for curve in [DdiEccCurve::P256, DdiEccCurve::P384, DdiEccCurve::P521] {
                    let key_props =
                        helper_key_properties(DdiKeyUsage::SignVerify, DdiKeyAvailability::App);
                    let resp = helper_ecc_generate_key_pair(
                        dev,
                        Some(session_id),
                        Some(selected_api_rev()),
                        curve,
                        key_props,
                    );
                    assert!(resp.is_ok(), "resp {:?}", resp);
                }
            });
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_each_engine() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            for engine in 0..pka_engine_count(dev, session_id) {
                with_forced_pka_instance(dev, session_id, engine, |dev| {
                    ecc_keygen_sign(dev, session_id, DdiEccCurve::P256);
                });
            }
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_ecc_curves() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            with_forced_pka_instance(dev, session_id, 0, |dev| {
                for curve in [DdiEccCurve::P256, DdiEccCurve::P384, DdiEccCurve::P521] {
                    ecc_keygen_sign(dev, session_id, curve);
                }
            });
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_sequential_ops() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            with_forced_pka_instance(dev, session_id, 3, |dev| {
                for _ in 0..20 {
                    ecc_keygen_sign(dev, session_id, DdiEccCurve::P256);
                }
            });
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_repin_and_release() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            // Moving the pin directly to another engine, without a release in
            // between, must leave PKA work runnable.
            with_forced_pka_instance(dev, session_id, 2, |dev| {
                ecc_keygen_sign(dev, session_id, DdiEccCurve::P256);
                let resp = force_pka_instance(dev, session_id, Some(7));
                assert!(resp.is_ok(), "re-pin to engine 7 failed: {resp:?}");
                ecc_keygen_sign(dev, session_id, DdiEccCurve::P256);
            });

            // Releasing an already-released pin succeeds.
            let resp = force_pka_instance(dev, session_id, None);
            assert!(resp.is_ok(), "second release failed: {resp:?}");
            ecc_keygen_sign(dev, session_id, DdiEccCurve::P256);
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_out_of_range() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let engines = pka_engine_count(dev, session_id);
            with_forced_pka_instance(dev, session_id, 1, |dev| {
                for engine in [engines, u8::MAX] {
                    let resp = force_pka_instance(dev, session_id, Some(engine));
                    assert!(
                        matches!(resp, Err(DdiError::DdiStatus(DdiStatus::InvalidArg))),
                        "engine {engine}: {resp:?}"
                    );
                }
                // The rejected requests leave the existing pin usable.
                ecc_keygen_sign(dev, session_id, DdiEccCurve::P256);
            });
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_malformed_payload() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            // Not an MBOR map: the payload must be `{1: u8}` or empty.
            let req = DdiTestActionCmdReq {
                hdr: DdiReqHdr {
                    op: DDI_OP_TEST_ACTION,
                    sess_id: Some(session_id),
                    rev: Some(selected_api_rev()),
                },
                data: DdiTestActionReq {
                    action: DdiTestAction::ForcePkaInstance,
                    payload: MborByteArray::from_slice(&[0xFF]).unwrap(),
                },
                ext: None,
            };
            let resp = dev.exec_op_mbor(&req, &mut None);
            assert!(
                matches!(resp, Err(DdiError::DdiStatus(DdiStatus::DdiDecodeFailed))),
                "resp {resp:?}"
            );
        },
    );
}

#[test(api_rev_at_least(1, 1), api_rev_at_most(1, 1))]
fn test_force_pka_instance_invalid_session() {
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, _ddi, _path, session_id| {
            if !has_test_capabilities(dev, session_id, TEST_CAP_FIPS_VALIDATION_HOOKS) {
                return;
            }

            let resp = force_pka_instance(dev, session_id ^ 1, Some(0));
            assert!(
                matches!(
                    resp,
                    Err(DdiError::DdiStatus(
                        DdiStatus::FileHandleSessionIdDoesNotMatch
                    ))
                ),
                "resp {resp:?}"
            );
        },
    );
}
