// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `EccVerify` command.

use test_with_tracing::test;
use tsra_crypto::aead_envelope::AeadAlg;
use tsra_crypto::aead_envelope::HEADER_LEN;
use tsra_crypto::testvectors::ecc::ECC_P256_TEST_VECTORS;
use tsra_crypto::testvectors::ecc::ECC_P384_TEST_VECTORS;
use tsra_crypto::testvectors::ecc::ECC_P521_TEST_VECTORS;
use tsra_crypto::DerEccSignature;
use tsra_crypto::EccAlgo;
use tsra_crypto::EccCurve;
use tsra_crypto::EccPrivateKey;
use tsra_crypto::ExportableKey;
use tsra_crypto::Signer;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::EncodeError;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::device_is_little_endian;
use tsra_ddi_tbor_test_harness::wire_coord_len;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::ecc_sign_input;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborAesGenerateKeyReq;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborEccSignReq;
use tsra_ddi_tbor_types::TborEccVerifyReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::ECC_CURVE_P384;
use tsra_ddi_tbor_types::ECC_CURVE_P521;
use tsra_ddi_tbor_types::HASH_ALGO_SHA1;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::HASH_ALGO_SHA384;
use tsra_ddi_tbor_types::HASH_ALGO_SHA512;
use tsra_ddi_tbor_types::HASH_ALGO_SHAKE256;
use tsra_ddi_tbor_types::KEY_CLASS_ECC;
use tsra_ddi_tbor_types::KEY_USAGE_DECRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_DERIVE;
use tsra_ddi_tbor_types::KEY_USAGE_ENCRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;

use crate::commands::common::assert_masked_key_layout_rejected;
use crate::commands::common::CO;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap;

fn verify_req(
    session_id: u16,
    hash_algo: u8,
    masked_key: Vec<u8>,
    input: Vec<u8>,
) -> TborEccVerifyReq {
    TborEccVerifyReq {
        session_id,
        hash_algo,
        masked_key,
        input,
    }
}

fn raw_coord_len(curve: u8) -> usize {
    match curve {
        ECC_CURVE_P256 => 32,
        ECC_CURVE_P384 => 48,
        ECC_CURVE_P521 => 66,
        _ => unreachable!("test uses supported curves"),
    }
}

fn verify_coord_len(curve: u8) -> usize {
    if curve == ECC_CURVE_P521 && !device_is_little_endian() {
        72
    } else {
        wire_coord_len(raw_coord_len(curve))
    }
}

fn packed_input(curve: u8, digest: &[u8], signature: &[u8]) -> Vec<u8> {
    let sign_coord_len = wire_coord_len(raw_coord_len(curve));
    let verify_coord_len = verify_coord_len(curve);
    assert_eq!(signature.len(), sign_coord_len * 2);

    let mut input = vec![0; verify_coord_len * 2];
    for (index, component) in signature.chunks_exact(sign_coord_len).enumerate() {
        let start = index * verify_coord_len;
        input[start..start + sign_coord_len].copy_from_slice(component);
    }

    let digest_lane_len = digest
        .len()
        .next_multiple_of(if device_is_little_endian() { 4 } else { 8 })
        .max(verify_coord_len);
    let mut digest_lane = digest.to_vec();
    digest_lane.resize(digest_lane_len, 0);
    input.extend_from_slice(&digest_lane);
    input
}

fn sha2_algo_for_digest_len(digest_len: usize) -> u8 {
    const SHA256_DIGEST_BYTES: usize = 32;
    const SHA384_DIGEST_BYTES: usize = 48;
    const SHA512_DIGEST_BYTES: usize = 64;

    match digest_len {
        SHA256_DIGEST_BYTES => HASH_ALGO_SHA256,
        SHA384_DIGEST_BYTES => HASH_ALGO_SHA384,
        SHA512_DIGEST_BYTES => HASH_ALGO_SHA512,
        _ => panic!("unsupported SHA-2 digest length: {digest_len} bytes"),
    }
}

fn sign_digest(
    ctx: &TestCtx,
    session_id: u16,
    masked_key: Vec<u8>,
    digest: &[u8],
    curve: u8,
) -> Vec<u8> {
    ctx.tbor(&TborEccSignReq {
        session_id,
        masked_key,
        hash_algo: sha2_algo_for_digest_len(digest.len()),
        input: ecc_sign_input(
            wire_coord_len(raw_coord_len(curve)),
            if device_is_little_endian() { 4 } else { 8 },
            digest,
        )
        .expect("valid ECC sign input"),
    })
    .expect("EccSign")
    .signature
}

/// Generate a sign-only key and a valid verification request for a host digest.
fn generated_verify_req(
    ctx: &TestCtx,
    session_id: u16,
    scope: u8,
    curve: u8,
    hash_algo: u8,
    digest: &[u8],
) -> TborEccVerifyReq {
    // Padding can give different digest lengths the same wire size.
    assert_eq!(
        hash_algo,
        sha2_algo_for_digest_len(digest.len()),
        "EccVerify hash algorithm does not match the {}-byte digest",
        digest.len(),
    );

    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope,
            curve,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    let digest_wire = dev_rev(digest);
    let signature = sign_digest(
        ctx,
        session_id,
        generated.masked_key.clone(),
        &digest_wire,
        curve,
    );
    verify_req(
        session_id,
        hash_algo,
        generated.masked_key,
        packed_input(curve, &digest_wire, &signature),
    )
}

/// Verify fixed NIST signatures, independently of device signing.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_known_answer_vectors() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    for (curve, wire_curve, vectors) in [
        (EccCurve::P256, ECC_CURVE_P256, ECC_P256_TEST_VECTORS),
        (EccCurve::P384, ECC_CURVE_P384, ECC_P384_TEST_VECTORS),
        (EccCurve::P521, ECC_CURVE_P521, ECC_P521_TEST_VECTORS),
    ] {
        let vector = vectors.first().expect("NIST vector for each curve");
        let imported = unwrap(
            &ctx,
            session.session_id,
            KEY_CLASS_ECC,
            vector.private_key_der,
        );
        let signature =
            DerEccSignature::from_der(curve, vector.sig_der).expect("parse NIST signature");
        let mut signature_wire = Vec::new();
        for component in [signature.r(), signature.s()] {
            let mut lane = dev_rev(component);
            lane.resize(wire_coord_len(component.len()), 0);
            signature_wire.extend(lane);
        }
        let hash_algo = sha2_algo_for_digest_len(vector.digest.len());
        let mut digest_wire = dev_rev(vector.digest);
        ctx.tbor(&verify_req(
            session.session_id,
            hash_algo,
            imported.masked_key.clone(),
            packed_input(wire_curve, &digest_wire, &signature_wire),
        ))
        .expect("verify NIST known-answer signature");

        let retained_byte = if device_is_little_endian() {
            digest_wire.len() - 1
        } else {
            0
        };
        digest_wire[retained_byte] ^= 1;
        ctx.expect_fw_reject(
            &verify_req(
                session.session_id,
                hash_algo,
                imported.masked_key,
                packed_input(wire_curve, &digest_wire, &signature_wire),
            ),
            TborStatus::EccVerifyFailed,
        );
    }
}

/// Exercises all curve and SHA-2 combinations with generated sign-only keys.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_all_curve_hash_pairs() {
    for curve in [ECC_CURVE_P256, ECC_CURVE_P384, ECC_CURVE_P521] {
        for (hash_algo, digest_len) in [
            (HASH_ALGO_SHA256, 32),
            (HASH_ALGO_SHA384, 48),
            (HASH_ALGO_SHA512, 64),
        ] {
            let ctx = TestCtx::new();
            let session = finalized_co_session(&ctx);
            let generated = ctx
                .tbor(&TborEccGenerateKeyReq {
                    session_id: session.session_id,
                    scope: SCOPE_SESSION,
                    curve,
                    key_usage: KEY_USAGE_SIGN,
                    key_label: Vec::new(),
                })
                .expect("EccGenerateKey");
            let digest: Vec<u8> = (0..digest_len)
                .map(|index| (index as u8).wrapping_mul(17).wrapping_add(0x35))
                .collect();
            let digest_wire = dev_rev(&digest);
            let signature = sign_digest(
                &ctx,
                session.session_id,
                generated.masked_key.clone(),
                &digest_wire,
                curve,
            );
            let input = packed_input(curve, &digest_wire, &signature);

            ctx.tbor(&verify_req(
                session.session_id,
                hash_algo,
                generated.masked_key.clone(),
                input,
            ))
            .unwrap_or_else(|error| {
                panic!("EccVerify failed for curve {curve}, hash {hash_algo}: {error:?}")
            });

            // The request only unmasks its DMA-backed copy; the caller's
            // original masked envelope remains reusable.
            sign_digest(
                &ctx,
                session.session_id,
                generated.masked_key,
                &digest_wire,
                curve,
            );
        }
    }
}

/// Stored IV suffix changes are ignored, but nonce and ciphertext/tag changes fail.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_masked_key_iv_suffix() {
    const GCM_NONCE_LEN: usize = 12;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P384,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    let digest = [0x57; 32];
    let signature = sign_digest(
        &ctx,
        session.session_id,
        generated.masked_key.clone(),
        &digest,
        ECC_CURVE_P384,
    );
    let req = verify_req(
        session.session_id,
        HASH_ALGO_SHA256,
        generated.masked_key,
        packed_input(ECC_CURVE_P384, &digest, &signature),
    );
    let alg = AeadAlg::AesGcm256;
    for offset in HEADER_LEN + GCM_NONCE_LEN..HEADER_LEN + alg.iv_len() {
        let mut changed = req.clone();
        changed.masked_key[offset] ^= 1;
        ctx.tbor(&changed)
            .expect("stored IV suffix does not affect verification");
    }
    for offset in [
        HEADER_LEN,
        HEADER_LEN + GCM_NONCE_LEN - 1,
        req.masked_key.len() - alg.tag_len() - 1,
        req.masked_key.len() - 1,
    ] {
        let mut changed = req.clone();
        changed.masked_key[offset] ^= 1;
        ctx.expect_fw_reject(&changed, TborStatus::AesGcmDecryptTagDoesNotMatch);
    }
}

/// Aligned masked-key fields reject misalignment and noncanonical layouts.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_bad_masked_key_layout() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    let digest = [0x23; 32];
    let signature = sign_digest(
        &ctx,
        session.session_id,
        generated.masked_key.clone(),
        &digest,
        ECC_CURVE_P256,
    );
    let req = verify_req(
        session.session_id,
        HASH_ALGO_SHA256,
        generated.masked_key,
        packed_input(ECC_CURVE_P256, &digest, &signature),
    );
    assert_masked_key_layout_rejected(&ctx, &req);
}

/// Invalid signatures produce `EccVerifyFailed`, and a later valid request
/// succeeds in the same session.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_invalid_signature_then_recovers() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    let digest = [0x51; 32];
    let signature = sign_digest(
        &ctx,
        session.session_id,
        generated.masked_key.clone(),
        &digest,
        ECC_CURVE_P256,
    );
    let mut input = packed_input(ECC_CURVE_P256, &digest, &signature);
    input[0] ^= 0x80;
    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA256,
            generated.masked_key.clone(),
            input,
        ),
        TborStatus::EccVerifyFailed,
    );

    let input = packed_input(ECC_CURVE_P256, &digest, &signature);
    ctx.tbor(&verify_req(
        session.session_id,
        HASH_ALGO_SHA256,
        generated.masked_key,
        input,
    ))
    .expect("valid verification after invalid signature");
}

/// Verifies an independently generated host signature using an imported
/// private key, then rejects nonzero P-521 component padding.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_host_signature_and_p521_padding() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let key = EccPrivateKey::from_curve(EccCurve::P256).expect("generate host ECC key");
    let der = key.to_vec().expect("export private key");
    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);
    let digest_be: Vec<u8> = (0..48)
        .map(|index| (index as u8).wrapping_mul(11).wrapping_add(0x27))
        .collect();
    let signature_be =
        Signer::sign_vec(&mut EccAlgo::default(), &key, &digest_be).expect("host ECDSA signature");
    let coord_len = 32;
    let mut signature = Vec::with_capacity(64);
    signature.extend_from_slice(&dev_rev(&signature_be[..coord_len]));
    signature.extend_from_slice(&dev_rev(&signature_be[coord_len..]));
    let digest_wire = dev_rev(&digest_be);
    ctx.tbor(&verify_req(
        session.session_id,
        HASH_ALGO_SHA384,
        imported.masked_key.clone(),
        packed_input(ECC_CURVE_P256, &digest_wire, &signature),
    ))
    .expect("verify host-generated signature with imported key");
    let mut discarded_bit_change = digest_be.clone();
    discarded_bit_change[47] ^= 1;
    let discarded_wire = dev_rev(&discarded_bit_change);
    ctx.tbor(&verify_req(
        session.session_id,
        HASH_ALGO_SHA384,
        imported.masked_key.clone(),
        packed_input(ECC_CURVE_P256, &discarded_wire, &signature),
    ))
    .expect("discarded SHA-384 bits do not affect P-256 ECDSA");
    let mut retained_bit_change = digest_be;
    retained_bit_change[0] ^= 1;
    let retained_wire = dev_rev(&retained_bit_change);
    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA384,
            imported.masked_key,
            packed_input(ECC_CURVE_P256, &retained_wire, &signature),
        ),
        TborStatus::EccVerifyFailed,
    );

    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P521,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("generate P-521 key");
    let digest = [0x6B; 64];
    let signature = sign_digest(
        &ctx,
        session.session_id,
        generated.masked_key.clone(),
        &digest,
        ECC_CURVE_P521,
    );
    let mut input = packed_input(ECC_CURVE_P521, &digest, &signature);
    input[66] = 1;
    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA512,
            generated.masked_key.clone(),
            input,
        ),
        TborStatus::InvalidArg,
    );
    let mut input = packed_input(ECC_CURVE_P521, &digest, &signature);
    let verify_coord = if device_is_little_endian() { 68 } else { 72 };
    input[verify_coord * 2 + digest.len()] = 1;
    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA512,
            generated.masked_key,
            input,
        ),
        TborStatus::InvalidArg,
    );
}

/// Unsupported hashes and malformed packed lengths are rejected before
/// entering the backend.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_unsupported_hash_and_input_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    let digest = [0x19; 32];
    let signature = sign_digest(
        &ctx,
        session.session_id,
        generated.masked_key.clone(),
        &digest,
        ECC_CURVE_P256,
    );
    let mut input = packed_input(ECC_CURVE_P256, &digest, &signature);

    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA1,
            generated.masked_key.clone(),
            input.clone(),
        ),
        TborStatus::InvalidArg,
    );

    input.push(0);
    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA256,
            generated.masked_key,
            input,
        ),
        TborStatus::InvalidArg,
    );
}

/// Derive-only private keys cannot be used for verification.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_derive_only_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let generated = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("generate derive-only key");

    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA256,
            generated.masked_key,
            vec![0; 96],
        ),
        TborStatus::InvalidPermissions,
    );
}

/// Non-ECC key kinds are rejected before usage permission checks.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_non_ecc_key_kind() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let generated = ctx
        .tbor(&TborAesGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            key_size: tsra_ddi_tbor_types::AES_KEY_SIZE_256,
            key_usage: KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
            key_label: Vec::new(),
        })
        .expect("generate AES key");

    ctx.expect_fw_reject(
        &verify_req(
            session.session_id,
            HASH_ALGO_SHA256,
            generated.masked_key,
            vec![0; 96],
        ),
        TborStatus::InvalidKeyType,
    );
}

/// The request is available to CO and CU sessions.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_crypto_user_session() {
    let ctx = TestCtx::new();
    let cu = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);
    let generated_cu = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: cu.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey in CU session");
    let cu_digest = [0xA7; 32];
    let cu_signature = sign_digest(
        &ctx,
        cu.session_id,
        generated_cu.masked_key.clone(),
        &cu_digest,
        ECC_CURVE_P256,
    );
    ctx.tbor(&verify_req(
        cu.session_id,
        HASH_ALGO_SHA256,
        generated_cu.masked_key,
        packed_input(ECC_CURVE_P256, &cu_digest, &cu_signature),
    ))
    .expect("EccVerify in CU session");
}

/// Independently sign on the host for every supported curve/hash pair.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_host_signatures_all_curve_hash_pairs() {
    for (host_curve, curve) in [
        (EccCurve::P256, ECC_CURVE_P256),
        (EccCurve::P384, ECC_CURVE_P384),
        (EccCurve::P521, ECC_CURVE_P521),
    ] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let key = EccPrivateKey::from_curve(host_curve).expect("generate host ECC key");
        let der = key.to_vec().expect("export private key");
        let imported = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);
        let coord_len = raw_coord_len(curve);
        let sign_coord_len = wire_coord_len(coord_len);

        for (hash_algo, digest_len) in [
            (HASH_ALGO_SHA256, 32usize),
            (HASH_ALGO_SHA384, 48),
            (HASH_ALGO_SHA512, 64),
        ] {
            let digest: Vec<u8> = (0..digest_len)
                .map(|index| (index as u8).wrapping_mul(19).wrapping_add(0x31))
                .collect();
            let signature_be = Signer::sign_vec(&mut EccAlgo::default(), &key, &digest)
                .expect("host ECDSA signature");
            assert_eq!(signature_be.len(), coord_len * 2);
            let mut signature_wire = Vec::with_capacity(sign_coord_len * 2);
            for component in signature_be.chunks_exact(coord_len) {
                let mut lane = dev_rev(component);
                lane.resize(sign_coord_len, 0);
                signature_wire.extend(lane);
            }
            let digest_wire = dev_rev(&digest);
            let req = verify_req(
                session.session_id,
                hash_algo,
                imported.masked_key.clone(),
                packed_input(curve, &digest_wire, &signature_wire),
            );
            ctx.tbor(&req).unwrap_or_else(|error| {
                panic!("host signature failed for curve {curve}, hash {hash_algo}: {error:?}")
            });
        }
    }
}

/// A valid signature must not verify with a different key on the same curve.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_different_key() {
    for curve in [ECC_CURVE_P256, ECC_CURVE_P384, ECC_CURVE_P521] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let digest = [0x39; 32];
        let req_a = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            HASH_ALGO_SHA256,
            &digest,
        );
        let req_b = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            HASH_ALGO_SHA256,
            &digest,
        );
        ctx.tbor(&req_a).expect("verify with key A");
        ctx.tbor(&req_b).expect("verify with key B");

        let mut wrong_a = req_a.clone();
        wrong_a.masked_key.clone_from(&req_b.masked_key);
        ctx.expect_fw_reject(&wrong_a, TborStatus::EccVerifyFailed);
        let mut wrong_b = req_b.clone();
        wrong_b.masked_key.clone_from(&req_a.masked_key);
        ctx.expect_fw_reject(&wrong_b, TborStatus::EccVerifyFailed);

        ctx.tbor(&req_a).expect("key A remains usable");
        ctx.tbor(&req_b).expect("key B remains usable");
    }
}

/// Independently replace r and s with valid components from another signature.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_modified_signature_components() {
    for curve in [ECC_CURVE_P256, ECC_CURVE_P384, ECC_CURVE_P521] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let req = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            HASH_ALGO_SHA256,
            &[0x34; 32],
        );
        let other = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            HASH_ALGO_SHA256,
            &[0x63; 32],
        );
        ctx.tbor(&req).expect("verify original signature");
        ctx.tbor(&other).expect("verify donor signature");
        let coord_len = verify_coord_len(curve);
        for start in [0, coord_len] {
            let range = start..start + coord_len;
            assert_ne!(req.input[range.clone()], other.input[range.clone()]);
            let mut changed = req.clone();
            changed.input[range.clone()].copy_from_slice(&other.input[range]);
            ctx.expect_fw_reject(&changed, TborStatus::EccVerifyFailed);
        }
        ctx.tbor(&req)
            .expect("valid signature after component failures");
    }
}

/// A single-bit change to a retained digest bit must invalidate the signature.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_modified_digest_all_curves() {
    for (curve, hash_algo, digest_len) in [
        (ECC_CURVE_P256, HASH_ALGO_SHA256, 32usize),
        (ECC_CURVE_P384, HASH_ALGO_SHA384, 48),
        (ECC_CURVE_P521, HASH_ALGO_SHA512, 64),
    ] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let digest = vec![0x46; digest_len];
        let req = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            hash_algo,
            &digest,
        );
        ctx.tbor(&req).expect("verify original digest");
        let digest_start = verify_coord_len(curve) * 2;
        for offset in [digest_start, digest_start + digest_len - 1] {
            let mut changed = req.clone();
            changed.input[offset] ^= 1;
            ctx.expect_fw_reject(&changed, TborStatus::EccVerifyFailed);
        }
        ctx.tbor(&req)
            .expect("valid verification after changed digest");
    }
}

/// Boundary digest contents are valid precomputed digests, not empty messages.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_boundary_digests() {
    for (curve, hash_algo, digest_len) in [
        (ECC_CURVE_P256, HASH_ALGO_SHA256, 32usize),
        (ECC_CURVE_P384, HASH_ALGO_SHA384, 48),
        (ECC_CURVE_P521, HASH_ALGO_SHA512, 64),
    ] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        for byte in [0x00, 0xFF] {
            let digest = vec![byte; digest_len];
            let req = generated_verify_req(
                &ctx,
                session.session_id,
                SCOPE_SESSION,
                curve,
                hash_algo,
                &digest,
            );
            ctx.tbor(&req).expect("verify boundary digest");
            ctx.tbor(&req)
                .expect("repeat verification with same masked key");
        }
    }
}

/// ECDSA uses only the most significant curve-width bits of a long digest.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_digest_truncation_boundaries() {
    for (curve, hash_algo, digest_len) in [
        (ECC_CURVE_P256, HASH_ALGO_SHA384, 48usize),
        (ECC_CURVE_P256, HASH_ALGO_SHA512, 64),
        (ECC_CURVE_P384, HASH_ALGO_SHA512, 64),
    ] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let digest: Vec<u8> = (0..digest_len)
            .map(|index| (index as u8).wrapping_mul(13).wrapping_add(0x21))
            .collect();
        let req = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            hash_algo,
            &digest,
        );
        ctx.tbor(&req).expect("verify full digest");
        let retained_len = raw_coord_len(curve);
        let digest_start = verify_coord_len(curve) * 2;
        let digest_offset = |index: usize| {
            digest_start
                + if device_is_little_endian() {
                    digest_len - 1 - index
                } else {
                    index
                }
        };

        let mut discarded = req.clone();
        discarded.input[digest_offset(retained_len)] ^= 0x80;
        ctx.tbor(&discarded)
            .expect("first discarded bit is ignored");

        let mut retained = req.clone();
        retained.input[digest_offset(retained_len - 1)] ^= 1;
        ctx.expect_fw_reject(&retained, TborStatus::EccVerifyFailed);
        ctx.tbor(&req)
            .expect("verify original digest after rejection");
    }
}

/// Reject empty, truncated and oversized packed inputs on supported curves.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_packed_input_length_boundaries() {
    for curve in [ECC_CURVE_P256, ECC_CURVE_P384, ECC_CURVE_P521] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let req = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            HASH_ALGO_SHA256,
            &[0x28; 32],
        );
        ctx.tbor(&req).expect("verify correctly sized input");
        let good_len = req.input.len();
        // The minimum packed input consists of three P-256 lanes (r, s, digest).
        let min_input_len = verify_coord_len(ECC_CURVE_P256) * 3;
        for len in [
            0,
            verify_coord_len(curve) * 2,
            good_len - 1,
            good_len - wire_coord_len(1),
        ] {
            let mut changed = req.clone();
            changed.input.truncate(len);
            let expected = if len < min_input_len {
                TborStatus::TborInvalidFixedLength
            } else {
                TborStatus::InvalidArg
            };
            ctx.expect_fw_reject(&changed, expected);
        }

        // P-521 can already occupy the maximum packed input length.
        if curve != ECC_CURVE_P521 {
            for extra in [1, wire_coord_len(1)] {
                let mut changed = req.clone();
                changed.input.resize(good_len + extra, 0);
                ctx.expect_fw_reject(&changed, TborStatus::InvalidArg);
            }
        }
        ctx.tbor(&req).expect("valid input after length rejections");
    }
}

/// Reject unsupported and inconsistent hash selectors without changing the key.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_invalid_hash_selectors() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = generated_verify_req(
        &ctx,
        session.session_id,
        SCOPE_SESSION,
        ECC_CURVE_P256,
        HASH_ALGO_SHA256,
        &[0x69; 32],
    );
    ctx.tbor(&req).expect("verify with SHA-256");
    // SHA-384/SHA-512 are supported, but require longer packed input on P-256.
    for hash_algo in [
        HASH_ALGO_SHA1,
        HASH_ALGO_SHAKE256,
        0xFF,
        HASH_ALGO_SHA384,
        HASH_ALGO_SHA512,
    ] {
        let mut changed = req.clone();
        changed.hash_algo = hash_algo;
        ctx.expect_fw_reject(&changed, TborStatus::InvalidArg);
    }
    ctx.tbor(&req).expect("verify with restored hash selector");
}

/// Exercise every P-521 r/s padding byte and both ends of digest padding.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_nonzero_padding_all_lanes() {
    for (curve, hash_algo, digest_len) in [
        (ECC_CURVE_P384, HASH_ALGO_SHA256, 32usize),
        (ECC_CURVE_P521, HASH_ALGO_SHA256, 32),
        (ECC_CURVE_P521, HASH_ALGO_SHA384, 48),
        (ECC_CURVE_P521, HASH_ALGO_SHA512, 64),
    ] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let digest = vec![0xA5; digest_len];
        let req = generated_verify_req(
            &ctx,
            session.session_id,
            SCOPE_SESSION,
            curve,
            hash_algo,
            &digest,
        );
        ctx.tbor(&req).expect("verify with zero padding");
        let raw_len = raw_coord_len(curve);
        let coord_len = verify_coord_len(curve);
        for start in [0, coord_len] {
            for offset in start + raw_len..start + coord_len {
                let mut changed = req.clone();
                changed.input[offset] = 1;
                ctx.expect_fw_reject(&changed, TborStatus::InvalidArg);
            }
        }
        let digest_padding_start = coord_len * 2 + digest_len;
        assert!(digest_padding_start < req.input.len());
        for offset in [digest_padding_start, req.input.len() - 1] {
            let mut changed = req.clone();
            changed.input[offset] = 1;
            ctx.expect_fw_reject(&changed, TborStatus::InvalidArg);
        }
        ctx.tbor(&req).expect("verify after padding rejections");
    }
}

/// Reject a SHA-512 request relabeled SHA-256 even if the packed length matches.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_hash_mismatch_with_same_packed_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = generated_verify_req(
        &ctx,
        session.session_id,
        SCOPE_SESSION,
        ECC_CURVE_P521,
        HASH_ALGO_SHA512,
        &[0x7B; 64],
    );
    ctx.tbor(&req).expect("verify with SHA-512");
    let mut changed = req.clone();
    changed.hash_algo = HASH_ALGO_SHA256;
    // Bytes belonging to the SHA-512 digest become nonzero SHA-256 padding.
    ctx.expect_fw_reject(&changed, TborStatus::InvalidArg);
    ctx.tbor(&req).expect("verify with original selector");
}

/// An unknown session is rejected and the original session remains usable.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_unknown_session_id_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = generated_verify_req(
        &ctx,
        session.session_id,
        SCOPE_SESSION,
        ECC_CURVE_P256,
        HASH_ALGO_SHA256,
        &[0x8D; 32],
    );
    ctx.tbor(&req).expect("verify in originating session");

    // This exercises unknown-session handling before the dispatcher checks the body ID.
    let unknown = TborEccVerifyReq {
        session_id: u16::MAX,
        ..req.clone()
    };
    assert_ne!(unknown.session_id, session.session_id);
    let err = ctx
        .tbor(&unknown)
        .expect_err("EccVerify must reject an unknown session");
    ctx.assert_unknown_session_rejects(&err, DdiStatus::FileHandleSessionIdDoesNotMatch);

    ctx.tbor(&req).expect("originating session remains usable");
}

/// Reject an authenticated EccVerify request whose body names the wrong session.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_rejects_authenticated_session_id_mismatch() {
    const INVALID_SESSION_ID: u16 = u16::MAX;

    // Keep the fixture's session for transport. Only the encoded body uses the invalid ID.
    struct InvalidBodySession<'a>(&'a TborEccVerifyReq);

    impl TborOpReq for InvalidBodySession<'_> {
        const OPCODE: u8 = TborEccVerifyReq::OPCODE;
        type OpResp = <TborEccVerifyReq as TborOpReq>::OpResp;

        fn get_session_id(&self) -> Option<u16> {
            self.0.get_session_id()
        }

        fn session_ctrl(&self) -> SessionControlKind {
            self.0.session_ctrl()
        }

        fn encode_request<'b>(
            &self,
            buf: &'b mut [u8],
            api_rev: (u16, u16),
        ) -> Result<&'b [u8], EncodeError> {
            TborEccVerifyReq {
                session_id: INVALID_SESSION_ID,
                ..self.0.clone()
            }
            .encode_request(buf, api_rev)
        }
    }

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    assert_ne!(session.session_id, INVALID_SESSION_ID);
    let req = generated_verify_req(
        &ctx,
        session.session_id,
        SCOPE_SESSION,
        ECC_CURVE_P256,
        HASH_ALGO_SHA256,
        &[0x8E; 32],
    );
    ctx.tbor(&req).expect("verify before session ID mismatch");

    let mismatch = InvalidBodySession(&req);
    assert_eq!(
        ctx.device_status(&mismatch, TborStatus::InvalidArg),
        TborStatus::InvalidArg,
        "the originating session must have transport keys"
    );
    // Check the actual TBOR response so an unknown-session transport error cannot pass.
    let err = ctx
        .tbor(&mismatch)
        .expect_err("EccVerify must reject a session ID mismatch");
    assert!(
        matches!(err, DdiError::TborStatus(TborStatus::InvalidArg)),
        "expected InvalidArg for session ID mismatch, got {err:?}"
    );

    ctx.tbor(&req).expect("verify after session ID mismatch");
}

/// Session-scoped keys cannot survive session replacement, while local keys can.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_scope_isolation_across_sessions() {
    let ctx = TestCtx::new();
    // Local-scoped masking keys require a finalized partition.
    let session_a = finalized_co_session(&ctx);
    let mut session_req = generated_verify_req(
        &ctx,
        session_a.session_id,
        SCOPE_SESSION,
        ECC_CURVE_P256,
        HASH_ALGO_SHA256,
        &[0x91; 32],
    );
    let mut local_req = generated_verify_req(
        &ctx,
        session_a.session_id,
        SCOPE_LOCAL,
        ECC_CURVE_P256,
        HASH_ALGO_SHA256,
        &[0x92; 32],
    );
    ctx.tbor(&session_req).expect("verify session-scoped key");
    ctx.tbor(&local_req).expect("verify local-scoped key");
    ctx.session_close(session_a.session_id)
        .expect("close originating CO session");
    let opts = SessionOpenInitOptions::new(CO, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);
    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open replacement CO session");
    let session_b = ctx
        .session_open_finish(pending)
        .expect("finish replacement CO session");

    session_req.session_id = session_b.session_id;
    local_req.session_id = session_b.session_id;
    ctx.expect_fw_reject(&session_req, TborStatus::AesGcmDecryptTagDoesNotMatch);
    ctx.tbor(&local_req)
        .expect("local-scoped key remains usable in replacement CO session");
}

/// Crypto-User sessions can verify signatures on the two larger curves as well.
#[test(api_rev_at_least(1, 1))]
fn ecc_verify_crypto_user_larger_curves() {
    let ctx = TestCtx::new();
    let cu = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);
    for (curve, hash_algo, digest_len) in [
        (ECC_CURVE_P384, HASH_ALGO_SHA384, 48usize),
        (ECC_CURVE_P521, HASH_ALGO_SHA512, 64),
    ] {
        let digest = vec![0xA7; digest_len];
        let req = generated_verify_req(
            &ctx,
            cu.session_id,
            SCOPE_SESSION,
            curve,
            hash_algo,
            &digest,
        );
        ctx.tbor(&req).expect("EccVerify in CU session");
        let mut changed = req.clone();
        changed.input[verify_coord_len(curve) * 2] ^= 1;
        ctx.expect_fw_reject(&changed, TborStatus::EccVerifyFailed);
        ctx.tbor(&req).expect("CU session remains usable");
    }
}
