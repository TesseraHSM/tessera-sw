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
use crate::commands::common::verify_wire_ecdsa;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::ecc_sign::ECC_CURVES;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

const SHA256_DIGEST_BYTES: usize = 32;
const SHA384_DIGEST_BYTES: usize = 48;
const SHA512_DIGEST_BYTES: usize = 64;
const SUPPORTED_DIGEST_LENGTHS: [usize; 3] = [
    SHA256_DIGEST_BYTES,
    SHA384_DIGEST_BYTES,
    SHA512_DIGEST_BYTES,
];

const CURVE_DIGEST_CASES: [(u8, usize); 3] = [
    (ECC_CURVE_P256, SHA256_DIGEST_BYTES),
    (ECC_CURVE_P384, SHA384_DIGEST_BYTES),
    (ECC_CURVE_P521, SHA512_DIGEST_BYTES),
];

// Both wire formats contain a pair of components: (x, y) or (r, s).
const WIRE_COMPONENTS: usize = 2;
const P521_COORD_BYTES: usize = 66;
const P521_COORD_BYTES_ALIGN4: usize = 68;
const P521_COORD_BYTES_ALIGN8: usize = 72;

const HIGH_BIT: u8 = 0x80;
const LOW_BIT: u8 = 0x01;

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
            pub_key.len() / WIRE_COMPONENTS,
            digest,
        ))
        .expect("EccSign");

    assert!(
        verify_wire_ecdsa(pub_key, &resp.signature, digest),
        "host verification failed: public key length {}, digest length {}",
        pub_key.len(),
        digest.len(),
    );

    resp.signature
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
    const DIGEST_START: u8 = 0x11;
    const DIGEST_STEP: u8 = 7;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve, digest_len) in CURVE_DIGEST_CASES {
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
        for len in [digest_len, SHA256_DIGEST_BYTES] {
            let digest: Vec<u8> = (0..len)
                .map(|i| {
                    (i as u8)
                        .wrapping_mul(DIGEST_STEP)
                        .wrapping_add(DIGEST_START)
                })
                .collect();

            let resp = ctx
                .tbor(&sign_req(
                    session.session_id,
                    key.masked_key.clone(),
                    key.pub_key.len() / WIRE_COMPONENTS,
                    &digest,
                ))
                .expect("EccSign");

            assert_eq!(
                resp.signature.len(),
                key.pub_key.len(),
                "signature length mismatch"
            );
            assert!(
                verify_wire_ecdsa(&key.pub_key, &resp.signature, &digest),
                "curve {curve} digest {len} B: device signature failed host verification"
            );
        }
    }
}

/// Exercise all nine supported curve/hash combinations
/// within the same hardware session.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_all_curve_digest_combinations() {
    const DIGEST_START: u8 = 0x29;
    const DIGEST_STEP: u8 = 13;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        for len in SUPPORTED_DIGEST_LENGTHS {
            let digest: Vec<u8> = (0..len)
                .map(|i| {
                    (i as u8)
                        .wrapping_mul(DIGEST_STEP)
                        .wrapping_add(DIGEST_START)
                })
                .collect();

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Exercise extreme digest values that can expose
/// byte-order, masking, and zero-extension defects.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_extreme_digest_patterns() {
    const EXTREME_DIGEST_BYTES: [u8; 4] = [0x00, 0xFF, 0xAA, 0x55];

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve, len) in CURVE_DIGEST_CASES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        for pattern in EXTREME_DIGEST_BYTES {
            let digest = vec![pattern; len];

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Alternate long and short digests to detect stale
/// bytes remaining in the engine operand buffer.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_alternating_digest_lengths() {
    const ALTERNATING_DIGEST_CASES: [(usize, u8); 7] = [
        (SHA512_DIGEST_BYTES, 0xFF),
        (SHA256_DIGEST_BYTES, 0x01),
        (SHA384_DIGEST_BYTES, 0xA5),
        (SHA256_DIGEST_BYTES, 0x00),
        (SHA512_DIGEST_BYTES, 0x5A),
        (SHA384_DIGEST_BYTES, 0xFF),
        (SHA256_DIGEST_BYTES, 0x11),
    ];

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        for (len, pattern) in ALTERNATING_DIGEST_CASES {
            let digest = vec![pattern; len];

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Regression test for P-521 private-key masking.
/// Generate multiple independent keys because a single
/// randomly generated scalar may not expose every defect.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_p521_repeated_key_generation() {
    const KEY_GENERATIONS: u8 = 8;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for iteration in 0..KEY_GENERATIONS {
        let (masked_key, pub_key) =
            hw_generate_signing_key(&ctx, session.session_id, ECC_CURVE_P521);

        for len in [
            SHA512_DIGEST_BYTES,
            SHA256_DIGEST_BYTES,
            SHA384_DIGEST_BYTES,
        ] {
            let digest = vec![HIGH_BIT | iteration; len];

            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Check that P-521 public coordinates and signature
/// scalars contain no non-zero bits above bit 521.
///
/// Also verify that alignment padding is zero.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_p521_scalar_padding_and_high_bits() {
    const DIGEST_FILL_BYTES: [u8; 4] = [0x00, 0xFF, 0xA5, 0x5A];
    // Only the low bit of the most significant byte belongs to a P-521 component.
    const UNUSED_HIGH_BITS: u8 = !LOW_BIT;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, ECC_CURVE_P521);

    for pattern in DIGEST_FILL_BYTES {
        let signature = hw_sign_verified(
            &ctx,
            session.session_id,
            &masked_key,
            &pub_key,
            &[pattern; SHA512_DIGEST_BYTES],
        );

        for (name, data) in [
            ("public key", pub_key.as_slice()),
            ("signature", signature.as_slice()),
        ] {
            let lane = data.len() / WIRE_COMPONENTS;

            assert!(
                matches!(lane, P521_COORD_BYTES_ALIGN4 | P521_COORD_BYTES_ALIGN8),
                "unexpected P-521 {name} lane size: {lane}",
            );

            assert_eq!(data.len(), lane * WIRE_COMPONENTS);

            for component in data.chunks_exact(lane) {
                assert!(
                    component[P521_COORD_BYTES..].iter().all(|&b| b == 0),
                    "P-521 {name} padding must be zero",
                );

                let raw_be = dev_rev(&component[..P521_COORD_BYTES]);

                assert_eq!(
                    raw_be[0] & UNUSED_HIGH_BITS,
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
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_repeated_same_digest() {
    const DIGEST_FILL: u8 = 0xA7;
    const SIGNATURES_PER_KEY: usize = 8;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest = [DIGEST_FILL; SHA256_DIGEST_BYTES];

        for _ in 0..SIGNATURES_PER_KEY {
            hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
        }
    }
}

/// Verify that signatures are bound to their originating
/// private keys, even when the keys have the same curve.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_cross_key_verification() {
    const DIGEST_FILL: u8 = 0x42;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_a, pub_a) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let (masked_b, pub_b) = hw_generate_signing_key(&ctx, session.session_id, curve);

        assert_ne!(pub_a, pub_b);

        let digest = [DIGEST_FILL; SHA256_DIGEST_BYTES];

        let sig_a = hw_sign_verified(&ctx, session.session_id, &masked_a, &pub_a, &digest);

        let sig_b = hw_sign_verified(&ctx, session.session_id, &masked_b, &pub_b, &digest);

        assert!(
            !verify_wire_ecdsa(&pub_b, &sig_a, &digest),
            "key A signature must not verify with key B",
        );

        assert!(
            !verify_wire_ecdsa(&pub_a, &sig_b, &digest),
            "key B signature must not verify with key A",
        );

        // Return to key A after using key B.
        hw_sign_verified(&ctx, session.session_id, &masked_a, &pub_a, &digest);
    }
}

/// Interleave signing operations across all three curves
/// to detect stale engine configuration or key material.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_interleaved_curve_operations() {
    const DIGEST_START: u8 = 0x39;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let generate_key = |curve| hw_generate_signing_key(&ctx, session.session_id, curve);
    let p256 = generate_key(ECC_CURVE_P256);
    let p384 = generate_key(ECC_CURVE_P384);
    let p521 = generate_key(ECC_CURVE_P521);

    for ((masked_key, pub_key), len) in [
        (&p521, SHA512_DIGEST_BYTES),
        (&p256, SHA256_DIGEST_BYTES),
        (&p384, SHA384_DIGEST_BYTES),
        (&p521, SHA256_DIGEST_BYTES),
        (&p384, SHA512_DIGEST_BYTES),
        (&p256, SHA384_DIGEST_BYTES),
        (&p521, SHA512_DIGEST_BYTES),
    ] {
        let digest: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_add(DIGEST_START))
            .collect();

        hw_sign_verified(&ctx, session.session_id, masked_key, pub_key, &digest);
    }
}

/// Check the exact boundary between retained and
/// discarded digest bits during ECDSA truncation.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_digest_truncation_boundary() {
    const DIGEST_START: u8 = 0x15;
    const P256_RETAINED_BYTES: usize = 32;
    const P384_RETAINED_BYTES: usize = 48;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve, len, retained) in [
        (ECC_CURVE_P256, SHA384_DIGEST_BYTES, P256_RETAINED_BYTES),
        (ECC_CURVE_P256, SHA512_DIGEST_BYTES, P256_RETAINED_BYTES),
        (ECC_CURVE_P384, SHA512_DIGEST_BYTES, P384_RETAINED_BYTES),
    ] {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_add(DIGEST_START))
            .collect();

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
        discarded_changed[wire_index(retained)] ^= HIGH_BIT;

        assert!(
            verify_wire_ecdsa(&pub_key, &signature, &discarded_changed),
            "discarded digest bit must not affect verification",
        );

        // Modify the last retained bit.
        let mut retained_changed = digest;
        retained_changed[wire_index(retained - 1)] ^= LOW_BIT;

        assert!(
            !verify_wire_ecdsa(&pub_key, &signature, &retained_changed),
            "retained digest bit must affect verification",
        );
    }
}

/// A corrupted masked key must be rejected without
/// preventing subsequent valid signing operations.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_recovery_after_tampered_key() {
    const DIGEST_FILL: u8 = 0x73;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest = [DIGEST_FILL; SHA256_DIGEST_BYTES];

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);

        let mut corrupted_key = masked_key.clone();

        *corrupted_key.last_mut().expect("non-empty masked key") ^= LOW_BIT;

        ctx.expect_fw_reject(
            &sign_req(
                session.session_id,
                corrupted_key,
                pub_key.len() / WIRE_COMPONENTS,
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
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_recovery_after_invalid_requests() {
    const DIGEST_FILL: u8 = 0x92;
    const UNSUPPORTED_HASH_ALGO: u8 = 0xFF;
    const OMITTED_RAW_BYTES: usize = 1;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        let digest = [DIGEST_FILL; SHA256_DIGEST_BYTES];

        // Unsupported hash algorithm.
        let mut bad_hash = sign_req(
            session.session_id,
            masked_key.clone(),
            pub_key.len() / WIRE_COMPONENTS,
            &digest,
        );

        bad_hash.hash_algo = UNSUPPORTED_HASH_ALGO;

        ctx.expect_fw_reject(&bad_hash, TborStatus::InvalidArg);

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);

        // Invalid packed input length.
        let mut bad_input = sign_req(
            session.session_id,
            masked_key.clone(),
            pub_key.len() / WIRE_COMPONENTS,
            &digest,
        );

        let shortened_len = bad_input.input.len() - wire_coord_len(OMITTED_RAW_BYTES);

        bad_input.input.truncate(shortened_len);

        ctx.expect_fw_reject(&bad_input, TborStatus::InvalidArg);

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
    }
}

/// A derive-only ECC key must not be usable for signing.
/// A subsequent authorized key must continue to work.
#[test(api_rev_at_least(1, 1))]
fn ecc_sign_hw_derive_only_key_rejected_and_recovery() {
    const DIGEST_FILL: u8 = 0x67;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let derive_key = ctx
            .tbor(&TborEccGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                curve,
                key_usage: KEY_USAGE_DERIVE,
                key_label: Vec::new(),
            })
            .expect("EccGenerateKey (derive-only)");

        let digest = [DIGEST_FILL; SHA256_DIGEST_BYTES];

        ctx.expect_fw_reject(
            &sign_req(
                session.session_id,
                derive_key.masked_key,
                derive_key.pub_key.len() / WIRE_COMPONENTS,
                &digest,
            ),
            TborStatus::InvalidPermissions,
        );

        let (masked_key, pub_key) = hw_generate_signing_key(&ctx, session.session_id, curve);

        hw_sign_verified(&ctx, session.session_id, &masked_key, &pub_key, &digest);
    }
}
