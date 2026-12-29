// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `ConcatKdfDerive` command.
//!
//! `ConcatKdfDerive` derives key material (AES / HMAC) from a caller-held
//! **masked** ECDH shared secret (from
//! [`EcdhDerive`](super::ecdh_derive)) via a single-step concatenation KDF
//! — ANSI X9.63 or NIST SP 800-56A one-step — returning the derived key
//! **masked** under the requested scope.
//!
//! Because the derived key is returned only in masked form (there is no
//! TBOR command to observe its plaintext), these tests validate the
//! command's plumbing: a well-formed masked key of the correct length for
//! each output type under each KDF variant, derivation under each
//! provisioned scope, optional info, and rejection of malformed requests
//! (unknown hash / KDF variant / key type, variable-length HMAC without /
//! out-of-range length, and invalid ECDH-secret input). The concatenation
//! KDFs' byte-level correctness is covered by the `tsra_crypto`
//! known-answer tests, which share the same primitive.

use test_with_tracing::test;
use tsra_crypto as crypto;
use tsra_crypto::DeriveOp;
use tsra_crypto::ExportableKey;
use tsra_crypto::ImportableKey;
use tsra_crypto::PrivateKey;
use tsra_ddi_tbor_test_harness::dev_coord_to_host_be;
use tsra_ddi_tbor_test_harness::device_is_little_endian;
use tsra_ddi_tbor_test_harness::wire_coord_len;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::TborAesEncryptDecryptReq;
use tsra_ddi_tbor_types::TborConcatKdfDeriveReq;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborEcdhDeriveReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::AES_MODE_ECB;
use tsra_ddi_tbor_types::AES_OP_ENCRYPT;
use tsra_ddi_tbor_types::CONCAT_INFO_MAX_LEN;
use tsra_ddi_tbor_types::CONCAT_KDF_ALG_SP800_56A;
use tsra_ddi_tbor_types::CONCAT_KDF_ALG_X963;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::ECC_CURVE_P384;
use tsra_ddi_tbor_types::ECC_CURVE_P521;
use tsra_ddi_tbor_types::HASH_ALGO_SHAKE128;
use tsra_ddi_tbor_types::HASH_ALGO_SHAKE256;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_AES128;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_AES192;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_AES256;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_HMAC_SHA256;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_HMAC_SHA384;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_HMAC_SHA512;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_VAR_HMAC256;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_VAR_HMAC384;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_VAR_HMAC512;
use tsra_ddi_tbor_types::KEY_USAGE_DERIVE;

use crate::commands::common::assert_masked_key_layout_rejected;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// `KeyScope::Session` discriminant.
const SCOPE_SESSION: u8 = 0b001;
/// `KeyScope::Ephemeral` discriminant.
const SCOPE_EPHEMERAL: u8 = 0b010;
/// `KeyScope::Local` discriminant.
const SCOPE_LOCAL: u8 = 0b011;

/// `HashAlgo::Sha256` discriminant.
const HASH_SHA256: u8 = 1;
/// `HashAlgo::Sha384` discriminant.
const HASH_SHA384: u8 = 2;
/// `HashAlgo::Sha512` discriminant.
const HASH_SHA512: u8 = 3;

/// AEAD-GCM-256 masked-key envelope overhead:
/// `header(8) ‖ iv(16) ‖ aad(192) ‖ tag(16)` = 232 B around padded plaintext.
const MASK_OVERHEAD: usize = 8 + 16 + 192 + 16;

/// Derive a fresh masked ECDH shared secret (the KDF IKM) on-device.
fn fresh_masked_secret_for_curve(ctx: &TestCtx, session_id: u16, curve: u8) -> Vec<u8> {
    let key_a = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            curve,
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey a");

    let key_b = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            curve,
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey b");

    ctx.tbor(&TborEcdhDeriveReq {
        session_id,
        scope: SCOPE_LOCAL,
        masked_key: key_a.masked_key,
        peer_pub_key: key_b.pub_key,
        key_label: Vec::new(),
    })
    .expect("EcdhDerive")
    .masked_secret
}

/// Derive a fresh P-256 masked ECDH shared secret for tests that do not vary IKM size.
fn fresh_masked_secret(ctx: &TestCtx, session_id: u16) -> Vec<u8> {
    fresh_masked_secret_for_curve(ctx, session_id, ECC_CURVE_P256)
}

/// Run `ConcatKdfDerive` with the given parameters, returning the masked key.
#[allow(clippy::too_many_arguments)]
fn concat_kdf(
    ctx: &TestCtx,
    session_id: u16,
    scope: u8,
    hash_algo: u8,
    kdf_alg: u8,
    key_type: u8,
    key_length: u8,
    masked_secret: Vec<u8>,
    info: Vec<u8>,
) -> Vec<u8> {
    ctx.tbor(&TborConcatKdfDeriveReq {
        session_id,
        scope,
        hash_algo,
        kdf_alg,
        key_type,
        key_length,
        masked_secret,
        info,
    })
    .expect("ConcatKdfDerive")
    .masked_key
}

fn host_public_key_wire(der: &[u8], coord_len: usize) -> Vec<u8> {
    let point_len = 1 + 2 * coord_len;
    let point_start = der
        .len()
        .checked_sub(point_len)
        .expect("host public key DER must contain the uncompressed point");
    let point = &der[point_start..];
    assert_eq!(point[0], 0x04, "host public key must use uncompressed form");

    let lane_len = wire_coord_len(coord_len);
    let mut wire = Vec::with_capacity(2 * lane_len);
    for coord in point[1..].chunks_exact(coord_len) {
        if device_is_little_endian() {
            wire.extend(coord.iter().rev());
        } else {
            wire.extend_from_slice(coord);
        }
        wire.resize(wire.len() + lane_len - coord_len, 0);
    }
    wire
}

fn host_public_key_from_device_wire(
    curve: crypto::EccCurve,
    pub_key: &[u8],
) -> crypto::EccPublicKey {
    let coord_len = curve.point_size();
    let lane_len = pub_key.len() / 2;
    let x = dev_coord_to_host_be(&pub_key[..lane_len]);
    let y = dev_coord_to_host_be(&pub_key[lane_len..]);
    crypto::EccPublicKey::from_coordinates(
        curve,
        &x[x.len() - coord_len..],
        &y[y.len() - coord_len..],
    )
    .expect("import device public key")
}

fn concat_kdf_matches_host(
    ctx: &TestCtx,
    session_id: u16,
    curve_id: u8,
    curve: crypto::EccCurve,
    kdf_alg: u8,
    mode: crypto::ConcatKdfMode,
) {
    let coord_len = curve.point_size();
    let device_key = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            curve: curve_id,
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("generate device ECDH key");
    let host_private = crypto::EccPrivateKey::from_curve(curve).expect("generate host ECDH key");
    let host_public = host_private.public_key().expect("get host public key");
    let der_len = host_public
        .to_bytes(None)
        .expect("query host public key DER size");
    let mut host_public_der = vec![0; der_len];
    host_public
        .to_bytes(Some(&mut host_public_der))
        .expect("export host public key");
    let masked_secret = ctx
        .tbor(&TborEcdhDeriveReq {
            session_id,
            scope: SCOPE_LOCAL,
            masked_key: device_key.masked_key,
            peer_pub_key: host_public_key_wire(&host_public_der, coord_len),
            key_label: Vec::new(),
        })
        .expect("derive device ECDH secret")
        .masked_secret;

    let device_public = host_public_key_from_device_wire(curve, &device_key.pub_key);
    let host_secret = crypto::EcdhAlgo::new(&device_public)
        .derive(&host_private, coord_len)
        .expect("derive host ECDH secret");
    let mut host_secret_bytes = vec![0; coord_len];
    host_secret
        .to_bytes(Some(&mut host_secret_bytes))
        .expect("export host ECDH secret");
    let host_ikm =
        crypto::GenericSecretKey::from_bytes(&host_secret_bytes).expect("import host ECDH secret");

    let info = b"ConcatKdf API 1.2 interoperability";
    let host_key =
        crypto::ConcatKdfAlgo::new(crypto::HashAlgo::sha256(), mode, Some(info.to_vec()))
            .derive(&host_ikm, 16)
            .expect("derive host one-step KDF key");
    let mut host_key_bytes = vec![0; 16];
    host_key
        .to_bytes(Some(&mut host_key_bytes))
        .expect("export host KDF key");
    let host_key = crypto::AesKey::from_bytes(&host_key_bytes).expect("import host AES key");
    let plaintext = [0xA5; 16];
    let mut host_aes = crypto::AesEcbAlgo::default();
    let expected_ciphertext = crypto::Encrypter::encrypt_vec(&mut host_aes, &host_key, &plaintext)
        .expect("encrypt with host KDF key");

    let derived_key = concat_kdf(
        ctx,
        session_id,
        SCOPE_LOCAL,
        HASH_SHA256,
        kdf_alg,
        KDF_KEY_TYPE_AES128,
        0,
        masked_secret,
        info.to_vec(),
    );
    let actual_ciphertext = ctx
        .tbor(&TborAesEncryptDecryptReq {
            session_id,
            masked_key: derived_key,
            op: AES_OP_ENCRYPT,
            mode: AES_MODE_ECB,
            iv: Vec::new(),
            msg: plaintext.to_vec(),
        })
        .expect("encrypt with device KDF key")
        .msg;
    assert_eq!(actual_ciphertext, expected_ciphertext);
}

/// Derives every supported output key type with both concatenation-KDF algorithms.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_all_key_types_both_algs() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    // (key_type, key_length, expected OKM length).
    let cases: &[(u8, u8, usize)] = &[
        (KDF_KEY_TYPE_AES128, 0, 16),
        (KDF_KEY_TYPE_AES192, 0, 24),
        (KDF_KEY_TYPE_AES256, 0, 32),
        (KDF_KEY_TYPE_HMAC_SHA256, 0, 32),
        (KDF_KEY_TYPE_HMAC_SHA384, 0, 48),
        (KDF_KEY_TYPE_HMAC_SHA512, 0, 64),
        (KDF_KEY_TYPE_VAR_HMAC256, 40, 40),
        (KDF_KEY_TYPE_VAR_HMAC512, 128, 128),
    ];

    for kdf_alg in [CONCAT_KDF_ALG_X963, CONCAT_KDF_ALG_SP800_56A] {
        for &(key_type, key_length, okm_len) in cases {
            let ikm = fresh_masked_secret(&ctx, session.session_id);

            let masked = concat_kdf(
                &ctx,
                session.session_id,
                SCOPE_LOCAL,
                HASH_SHA384,
                kdf_alg,
                key_type,
                key_length,
                ikm,
                b"info".to_vec(),
            );

            assert_eq!(
                masked.len(),
                MASK_OVERHEAD + okm_len.next_multiple_of(16),
                "masked derived-key length must match the output type (alg {kdf_alg}, type {key_type})",
            );

            assert!(
                masked.iter().any(|&b| b != 0),
                "masked derived key must not be all-zero (alg {kdf_alg}, type {key_type})",
            );
        }
    }
}

/// API 1.2 and later use SEC 1 ECDH input for both one-step KDF variants.
#[test]
fn concat_kdf_api_1_2_matches_host() {
    let ctx = TestCtx::new();
    if ctx.api_revision() < (1, 2) {
        return;
    }
    let session = finalized_co_session(&ctx);

    for (curve_id, curve) in [
        (ECC_CURVE_P256, crypto::EccCurve::P256),
        (ECC_CURVE_P384, crypto::EccCurve::P384),
        (ECC_CURVE_P521, crypto::EccCurve::P521),
    ] {
        for (kdf_alg, mode) in [
            (CONCAT_KDF_ALG_X963, crypto::ConcatKdfMode::X963),
            (CONCAT_KDF_ALG_SP800_56A, crypto::ConcatKdfMode::Sp800_56a),
        ] {
            concat_kdf_matches_host(&ctx, session.session_id, curve_id, curve, kdf_alg, mode);
        }
    }
}

/// Derives successfully with every supported hash algorithm and key scope.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_all_hashes_and_scopes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for hash in [HASH_SHA256, HASH_SHA384, HASH_SHA512] {
        for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL, SCOPE_LOCAL] {
            let ikm = fresh_masked_secret(&ctx, session.session_id);

            let masked = concat_kdf(
                &ctx,
                session.session_id,
                scope,
                hash,
                CONCAT_KDF_ALG_X963,
                KDF_KEY_TYPE_AES256,
                0,
                ikm,
                Vec::new(),
            );

            assert_eq!(masked.len(), MASK_OVERHEAD + 32);
            assert!(masked.iter().any(|&b| b != 0));
        }
    }
}

/// Accepts ECDH shared secrets from every supported curve size.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_all_secret_sizes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in [ECC_CURVE_P256, ECC_CURVE_P384, ECC_CURVE_P521] {
        let ikm = fresh_masked_secret_for_curve(&ctx, session.session_id, curve);

        let masked = concat_kdf(
            &ctx,
            session.session_id,
            SCOPE_LOCAL,
            HASH_SHA384,
            CONCAT_KDF_ALG_X963,
            KDF_KEY_TYPE_AES256,
            0,
            ikm,
            Vec::new(),
        );

        assert_eq!(masked.len(), MASK_OVERHEAD + 32);
        assert!(
            masked.iter().any(|&b| b != 0),
            "masked derived key must not be all-zero for curve {curve}",
        );
    }
}

/// Accepts the maximum supported concatenation-KDF info length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_max_info_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA256,
        CONCAT_KDF_ALG_SP800_56A,
        KDF_KEY_TYPE_HMAC_SHA256,
        0,
        ikm,
        vec![0x5a; CONCAT_INFO_MAX_LEN],
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 32);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Exercises the fixed-size HMAC-SHA384 output type directly.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_hmac_sha384() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret_for_curve(&ctx, session.session_id, ECC_CURVE_P384);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA384,
        CONCAT_KDF_ALG_X963,
        KDF_KEY_TYPE_HMAC_SHA384,
        0,
        ikm,
        b"hmac384".to_vec(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 48);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Derives a fixed-size HMAC-SHA512 key successfully.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_hmac_sha512() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA512,
        CONCAT_KDF_ALG_X963,
        KDF_KEY_TYPE_HMAC_SHA512,
        0,
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 64);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Accepts both empty and non-empty optional KDF info.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_optional_info() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for info in [Vec::new(), b"shared-info".to_vec()] {
        let ikm = fresh_masked_secret(&ctx, session.session_id);

        let masked = concat_kdf(
            &ctx,
            session.session_id,
            SCOPE_LOCAL,
            HASH_SHA256,
            CONCAT_KDF_ALG_SP800_56A,
            KDF_KEY_TYPE_HMAC_SHA256,
            0,
            ikm,
            info,
        );

        assert_eq!(masked.len(), MASK_OVERHEAD + 32);
        assert!(masked.iter().any(|&b| b != 0));
    }
}

/// Accepts the minimum supported `VarHmac256` output length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac256_min_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA256,
        CONCAT_KDF_ALG_X963,
        KDF_KEY_TYPE_VAR_HMAC256,
        32,
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 32);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Accepts the maximum supported `VarHmac256` output length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac256_max_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA512,
        CONCAT_KDF_ALG_SP800_56A,
        KDF_KEY_TYPE_VAR_HMAC256,
        64,
        ikm,
        b"boundary".to_vec(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 64);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Rejects a `VarHmac256` output length immediately below the supported minimum.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac256_below_min_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_VAR_HMAC256,
            key_length: 31,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects a `VarHmac256` output length immediately above the supported maximum.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac256_above_max_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_SP800_56A,
            key_type: KDF_KEY_TYPE_VAR_HMAC256,
            key_length: 65,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects unsupported hash algorithms: SHA-1 and the SHAKE XOFs.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_unknown_hash_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    for hash_algo in [0, HASH_ALGO_SHAKE128, HASH_ALGO_SHAKE256] {
        ctx.expect_fw_reject(
            &TborConcatKdfDeriveReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                hash_algo,
                kdf_alg: CONCAT_KDF_ALG_X963,
                key_type: KDF_KEY_TYPE_AES256,
                key_length: 0,
                masked_secret: ikm.clone(),
                info: Vec::new(),
            },
            TborStatus::InvalidArg,
        );
    }
}

/// Rejects an unsupported concatenation-KDF algorithm.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_unknown_alg_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: 7,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidArg,
    );
}

/// Rejects an unsupported derived-key type.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_unknown_key_type_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: 99,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyType,
    );
}

/// Rejects an unknown derived-key scope.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_unknown_scope_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: 0xff,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::UnsupportedKeyScope,
    );
}

/// Rejects `VarHmac256` when its required output length is omitted.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac_missing_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_SP800_56A,
            key_type: KDF_KEY_TYPE_VAR_HMAC256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyType,
    );
}

/// Rejects a `VarHmac256` output length far above the supported range.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac_out_of_range_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_VAR_HMAC256,
            key_length: 200,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects a masked ECC private key when an ECDH shared secret is required.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_non_secret_ikm_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let ecc = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ecc.masked_key,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyType,
    );
}

/// Rejects a truncated masked ECDH shared-secret envelope.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_truncated_masked_secret_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let mut ikm = fresh_masked_secret(&ctx, session.session_id);

    ikm.pop();

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::TborInvalidFixedLength,
    );
}

/// Rejects a masked ECDH shared secret whose authenticated envelope is corrupted.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_tampered_masked_secret_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let mut ikm = fresh_masked_secret(&ctx, session.session_id);

    let last = ikm
        .last_mut()
        .expect("masked ECDH secret must not be empty");
    *last ^= 0x01;

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
}

/// Accepts the minimum supported `VarHmac512` output length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac512_min_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA512,
        CONCAT_KDF_ALG_X963,
        KDF_KEY_TYPE_VAR_HMAC512,
        64,
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 64);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Accepts the maximum supported `VarHmac512` output length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac512_max_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA512,
        CONCAT_KDF_ALG_SP800_56A,
        KDF_KEY_TYPE_VAR_HMAC512,
        128,
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 128);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Rejects a `VarHmac512` length immediately below the supported minimum.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac512_below_min_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA512,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_VAR_HMAC512,
            key_length: 63,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects a `VarHmac512` length immediately above the supported maximum.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac512_above_max_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA512,
            kdf_alg: CONCAT_KDF_ALG_SP800_56A,
            key_type: KDF_KEY_TYPE_VAR_HMAC512,
            key_length: 129,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects an empty masked ECDH shared secret.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_empty_masked_secret_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: Vec::new(),
            info: Vec::new(),
        },
        TborStatus::TborInvalidFixedLength,
    );
}

/// Rejects arbitrary bytes that are not a valid masked-secret envelope.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_garbage_masked_secret_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let mut garbage = fresh_masked_secret(&ctx, session.session_id);
    // The masked-key metadata starts after the 8-byte envelope header and
    // 12-byte IV. Corrupt its magic while preserving valid TBOR/envelope
    // framing so firmware reaches masked-key metadata decoding.
    let metadata_magic = garbage
        .get_mut(8 + 16)
        .expect("masked ECDH secret must contain metadata");
    *metadata_magic ^= 0xff;

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: garbage,
            info: Vec::new(),
        },
        TborStatus::MaskedKeyDecodeFailed,
    );
}

/// Rejects derivation when the request session ID differs from the active session.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_session_id_mismatch_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_session_reject(
        &TborConcatKdfDeriveReq {
            session_id: u16::MAX,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA256,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::FileHandleSessionIdDoesNotMatch,
    );
}

/// Ignores an explicit length for a fixed-size AES output type.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_fixed_key_type_ignores_explicit_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA256,
        CONCAT_KDF_ALG_X963,
        KDF_KEY_TYPE_AES256,
        17, // deliberately incorrect; fixed-size AES ignores key_length
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 32);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Accepts the minimum supported `VarHmac384` output length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac384_min_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA384,
        CONCAT_KDF_ALG_X963,
        KDF_KEY_TYPE_VAR_HMAC384,
        48,
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 48);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Accepts the maximum supported `VarHmac384` output length.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac384_max_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    let masked = concat_kdf(
        &ctx,
        session.session_id,
        SCOPE_LOCAL,
        HASH_SHA384,
        CONCAT_KDF_ALG_SP800_56A,
        KDF_KEY_TYPE_VAR_HMAC384,
        128,
        ikm,
        Vec::new(),
    );

    assert_eq!(masked.len(), MASK_OVERHEAD + 128);
    assert!(masked.iter().any(|&b| b != 0));
}

/// Rejects a `VarHmac384` length immediately below the supported minimum.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac384_below_min_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_VAR_HMAC384,
            key_length: 47,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects a `VarHmac384` length immediately above the supported maximum.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_var_hmac384_above_max_length_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);

    ctx.expect_fw_reject(
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_SP800_56A,
            key_type: KDF_KEY_TYPE_VAR_HMAC384,
            key_length: 129,
            masked_secret: ikm,
            info: Vec::new(),
        },
        TborStatus::InvalidKeyLength,
    );
}

/// Rejects a misaligned masked secret and one without its padding entry.
#[test(api_rev_at_least(1, 1))]
fn concat_kdf_rejects_bad_masked_key_layout() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ikm = fresh_masked_secret(&ctx, session.session_id);
    assert_masked_key_layout_rejected(
        &ctx,
        &TborConcatKdfDeriveReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_SHA384,
            kdf_alg: CONCAT_KDF_ALG_X963,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret: ikm,
            info: Vec::new(),
        },
    );
}
