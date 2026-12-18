// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Hardware round-trip for TBOR `EccSign`: generate on device, sign on
//! device, verify on the host.
//!
//! The existing `ecc_sign` round-trip lives behind
//! `#![cfg(feature = "emu")]`, and that build does not currently compile,
//! so `EccSign` has had **no** coverage on silicon. That gap is why the
//! P-521 masking failure went unnoticed, and it means a green 341/341
//! says nothing about this command.
//!
//! This is deliberately backend-agnostic and ungated, so it runs wherever
//! the rest of the suite runs. It verifies the signature against the
//! device's own public key with a host reference implementation, which is
//! the only check that actually proves the private key reached the engine
//! intact -- a handler that signs with the wrong operand still returns a
//! well-formed, completely invalid signature.

use test_with_tracing::test;
use tsra_crypto::EccAlgo;
use tsra_crypto::EccPublicKey;
use tsra_crypto::Verifier;
use tsra_ddi_tbor_test_harness::dev_coord_to_host_be;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::device_is_little_endian;
use tsra_ddi_tbor_test_harness::wire_coord_len;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::ECC_CURVE_P384;
use tsra_ddi_tbor_types::ECC_CURVE_P521;
use tsra_ddi_tbor_types::KEY_USAGE_DERIVE;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;

use crate::commands::common::sign_req;
use crate::commands::common::verify_wire_ecdsa as verify_hw_ecdsa;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// `KeyScope::Local` discriminant.
const SCOPE_LOCAL: u8 = 0b011;

/// Per-curve wire sizes keyed by public-key length:
/// `(wire_coord_len, raw_coord_len)`.
fn coord_sizes(pub_len: usize) -> (usize, usize) {
    match pub_len {
        64 => (32, 32),
        96 => (48, 48),
        136 => (68, 66),
        144 => (72, 66),
        other => panic!("unexpected public key length {other}"),
    }
}

const HW_ECC_CURVES: [u8; 3] = [ECC_CURVE_P256, ECC_CURVE_P384, ECC_CURVE_P521];

/// Generate a local signing key on the device.
fn hw_generate_signing_key(ctx: &TestCtx, session_id: u16, curve: u8) -> (Vec<u8>, Vec<u8>) {
    let key = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            curve,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");

    assert!(!key.masked_key.is_empty());
    assert!(!key.pub_key.is_empty());

    (key.masked_key, key.pub_key)
}

/// Sign on the device and verify on the host.
fn hw_sign_verified(
    ctx: &TestCtx,
    session_id: u16,
    masked_key: &[u8],
    pub_key: &[u8],
    digest: &[u8],
) -> Vec<u8> {
    let resp = ctx
        .tbor(&sign_req(
            session_id,
            masked_key.to_vec(),
            pub_key.len() / 2,
            digest,
        ))
        .expect("EccSign");

    assert!(
        verify_hw_ecdsa(pub_key, &resp.signature, digest),
        "host verification failed: public key length {}, digest length {}",
        pub_key.len(),
        digest.len(),
    );

    resp.signature
}

/// Convert the low `len` bytes of `src` from device byte order into a
/// fresh big-endian vec.
fn rev(src: &[u8], len: usize) -> Vec<u8> {
    dev_rev(&src[..len])
}

/// Verify a wire-LE ECDSA signature on the host.
fn verify_wire_ecdsa(pub_le: &[u8], sig_le: &[u8], digest_le: &[u8]) -> bool {
    let (wire_coord, raw_coord) = coord_sizes(pub_le.len());
    assert_eq!(sig_le.len(), wire_coord * 2, "signature length mismatch");

    let (x_le, y_le) = pub_le.split_at(wire_coord);
    let mut pub_be = dev_coord_to_host_be(x_le);
    pub_be.extend(dev_coord_to_host_be(y_le));
    let pubkey = EccPublicKey::from_hsm_bytes(&pub_be).expect("import public key");

    let (r_le, s_le) = sig_le.split_at(wire_coord);
    let mut sig_be = rev(r_le, raw_coord);
    sig_be.extend(rev(s_le, raw_coord));

    let digest_be = rev(digest_le, digest_le.len());

    Verifier::verify(&mut EccAlgo::default(), &pubkey, &digest_be, &sig_be)
        .expect("host ECDSA verify")
}

/// Sign on the device and verify against the device's own public key.
///
/// Covers both operand paths: P-256 and P-384 hand the request digest
/// straight to the engine because it already fills the operand width,
/// while a short digest is staged into a zeroed operand-width buffer. A
/// mistake in either yields a signature that will not verify. P-521 also
/// covers masking a scalar that is not a whole number of AES blocks.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_roundtrip_verifies_on_host() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve, digest_len) in [
        (ECC_CURVE_P256, 32usize),
        (ECC_CURVE_P384, 48usize),
        (ECC_CURVE_P521, 64usize),
    ] {
        let key = ctx
            .tbor(&TborEccGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                curve,
                key_usage: KEY_USAGE_SIGN,
                key_label: Vec::new(),
            })
            .expect("EccGenerateKey");

        // Exercise the full-width operand path and, for P-384, a short
        // digest that must be zero-extended.
        for len in [digest_len, 32usize] {
            let digest: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(0x11))
                .collect();

            let resp = ctx
                .tbor(&sign_req(
                    session.session_id,
                    key.masked_key.clone(),
                    key.pub_key.len() / 2,
                    &digest,
                ))
                .expect("EccSign");

            assert!(
                verify_wire_ecdsa(&key.pub_key, &resp.signature, &digest),
                "curve {curve} digest {len} B: device signature failed host verification"
            );
        }
    }
}

/// Exercise all nine supported curve/hash combinations
/// within the same hardware session.
#[test]
fn ecc_sign_hw_all_curve_digest_combinations() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        for len in [32usize, 48, 64] {
            let digest: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(13).wrapping_add(0x29))
                .collect();

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Exercise extreme digest values that can expose
/// byte-order, masking, and zero-extension defects.
#[test]
fn ecc_sign_hw_extreme_digest_patterns() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve, len) in [
        (ECC_CURVE_P256, 32usize),
        (ECC_CURVE_P384, 48usize),
        (ECC_CURVE_P521, 64usize),
    ] {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        for pattern in [0x00u8, 0xFF, 0xAA, 0x55] {
            let digest = vec![pattern; len];

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Alternate long and short digests to detect stale
/// bytes remaining in the engine operand buffer.
#[test]
fn ecc_sign_hw_alternating_digest_lengths() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        for (len, pattern) in [
            (64usize, 0xFFu8),
            (32, 0x01),
            (48, 0xA5),
            (32, 0x00),
            (64, 0x5A),
            (48, 0xFF),
            (32, 0x11),
        ] {
            let digest = vec![pattern; len];

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Regression test for P-521 private-key masking.
/// Generate multiple independent keys because a single
/// randomly generated scalar may not expose every defect.
#[test]
fn ecc_sign_hw_p521_repeated_key_generation() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for iteration in 0..8u8 {
        let (masked_key, pub_key) =
            hw_generate_signing_key(&ctx, session.session_id, ECC_CURVE_P521);

        for len in [64usize, 32, 48] {
            let digest = vec![0x80 | iteration; len];

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Check that P-521 public coordinates and signature
/// scalars contain no non-zero bits above bit 521.
///
/// Also verify that alignment padding is zero.
#[test]
fn ecc_sign_hw_p521_scalar_padding_and_high_bits() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, ECC_CURVE_P521);

    for pattern in [0x00u8, 0xFF, 0xA5, 0x5A] {
        let signature = hw_sign_verified(
            &ctx,
            session.session_id,
            &masked_key,
            &pub_key,
            &[pattern; 64],
        );

        for (name, data) in [
            ("public key", pub_key.as_slice()),
            ("signature", signature.as_slice()),
        ] {
            let lane = data.len() / 2;

            assert!(
                matches!(lane, 68 | 72),
                "unexpected P-521 {name} lane size: {lane}",
            );

            assert_eq!(data.len(), lane * 2);

            for component in data.chunks_exact(lane) {
                assert!(
                    component[66..].iter().all(|&b| b == 0),
                    "P-521 {name} padding must be zero",
                );

                let raw_be = rev(component, 66);

                assert_eq!(
                    raw_be[0] & 0xFE,
                    0,
                    "P-521 {name} contains bits above bit 521",
                );
            }
        }
    }
}

/// Repeatedly sign the same digest using the same masked
/// key. Every signature must independently verify.
///
/// Do not require identical or different signatures,
/// since verification is the contract being tested.
#[test]
fn ecc_sign_hw_repeated_same_digest() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest = [0xA7u8; 32];

        for _ in 0..8 {
            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Verify that signatures are bound to their originating
/// private keys, even when the keys have the same curve.
#[test]
fn ecc_sign_hw_cross_key_verification() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let (masked_a, pub_a) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let (masked_b, pub_b) = hw_generate_signing_key(&ctx, session.session_id, curve);

        assert_ne!(pub_a, pub_b);

        let digest = [0x42u8; 32];

        let sig_a = hw_sign_verified(&ctx, session.session_id, &masked_a, &pub_a, &digest);

        let sig_b = hw_sign_verified(&ctx, session.session_id, &masked_b, &pub_b, &digest);

        assert!(
            !verify_hw_ecdsa(&pub_b, &sig_a, &digest),
            "key A signature must not verify with key B",
        );

        assert!(
            !verify_hw_ecdsa(&pub_a, &sig_b, &digest),
            "key B signature must not verify with key A",
        );

        // Return to key A after using key B.
        hw_sign_verified(&ctx, session.session_id, &masked_a, &pub_a, &digest);
    }
}

/// Interleave signing operations across all three curves
/// to detect stale engine configuration or key material.
#[test]
fn ecc_sign_hw_interleaved_curve_operations() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let keys = HW_ECC_CURVES.map(|curve| hw_generate_signing_key(&ctx, session.session_id, curve));

    for (index, len) in [
        (2usize, 64usize),
        (0, 32),
        (1, 48),
        (2, 32),
        (1, 64),
        (0, 48),
        (2, 64),
    ] {
        let (masked_key, pub_key) = &keys[index];

        let digest: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(0x39)).collect();

        hw_sign_verified(&ctx, session.session_id, masked_key, pub_key, &digest);
    }
}

/// Check the exact boundary between retained and
/// discarded digest bits during ECDSA truncation.
#[test]
fn ecc_sign_hw_digest_truncation_boundary() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve, len, retained) in [
        (ECC_CURVE_P256, 48usize, 32usize),
        (ECC_CURVE_P256, 64, 32),
        (ECC_CURVE_P384, 64, 48),
    ] {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(0x15)).collect();

        let signature = hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);

        let wire_index = |be_index: usize| {
            if device_is_little_endian() {
                len - 1 - be_index
            } else {
                be_index
            }
        };

        // Modify the first discarded bit.
        let mut discarded_changed = digest.clone();
        discarded_changed[wire_index(retained)] ^= 0x80;

        assert!(
            verify_hw_ecdsa(&pub_key, &signature, &discarded_changed,),
            "discarded digest bit must not affect verification",
        );

        // Modify the last retained bit.
        let mut retained_changed = digest;
        retained_changed[wire_index(retained - 1)] ^= 0x01;

        assert!(
            !verify_hw_ecdsa(&pub_key, &signature, &retained_changed,),
            "retained digest bit must affect verification",
        );
    }
}

/// A corrupted masked key must be rejected without
/// preventing subsequent valid signing operations.
#[test]
fn ecc_sign_hw_recovery_after_tampered_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest = [0x73u8; 32];

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);

        let mut corrupted_key = masked_key.clone();

        *corrupted_key.last_mut().expect("non-empty masked key") ^= 0x01;

        ctx.expect_fw_reject(
            &sign_req(
                session.session_id,
                corrupted_key,
                pub_key.len() / 2,
                &digest,
            ),
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );

        // Original key must still work.
        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
    }
}

/// Verify recovery after unsupported hash algorithms
/// and malformed signing operands.
#[test]
fn ecc_sign_hw_recovery_after_invalid_requests() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest = [0x92u8; 32];

        // Unsupported hash algorithm.
        let mut bad_hash = sign_req(
            session.session_id,
            masked_key.clone(),
            pub_key.len() / 2,
            &digest,
        );

        bad_hash.hash_algo = 0xFF;

        ctx.expect_fw_reject(&bad_hash, TborStatus::InvalidArg);

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);

        // Invalid packed input length.
        let mut bad_input = sign_req(
            session.session_id,
            masked_key.clone(),
            pub_key.len() / 2,
            &digest,
        );

        let shortened_len = bad_input.input.len() - wire_coord_len(1);

        bad_input.input.truncate(shortened_len);

        ctx.expect_fw_reject(&bad_input, TborStatus::InvalidArg);

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
    }
}

/// A derive-only ECC key must not be usable for signing.
/// A subsequent authorized key must continue to work.
#[test]
fn ecc_sign_hw_derive_only_key_rejected_and_recovery() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in HW_ECC_CURVES {
        let derive_key = ctx
            .tbor(&TborEccGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                curve,
                key_usage: KEY_USAGE_DERIVE,
                key_label: Vec::new(),
            })
            .expect("EccGenerateKey (derive-only)");

        let digest = [0x67u8; 32];

        ctx.expect_fw_reject(
            &sign_req(
                session.session_id,
                derive_key.masked_key,
                derive_key.pub_key.len() / 2,
                &digest,
            ),
            TborStatus::InvalidPermissions,
        );

        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
    }
}
