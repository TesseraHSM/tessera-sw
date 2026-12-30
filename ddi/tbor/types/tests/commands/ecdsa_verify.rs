// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for message-level TBOR `EcdsaVerify`.

use test_with_tracing::test;
use tsra_crypto::EccAlgo;
use tsra_crypto::EccCurve;
use tsra_crypto::EccPrivateKey;
use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::Hasher;
use tsra_crypto::Signer;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::device_is_little_endian;
use tsra_ddi_tbor_test_harness::wire_coord_len;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborEcdsaSignReq;
use tsra_ddi_tbor_types::TborEcdsaVerifyReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::ECC_CURVE_P384;
use tsra_ddi_tbor_types::ECC_CURVE_P521;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::KEY_CLASS_AES;
use tsra_ddi_tbor_types::KEY_CLASS_ECC;
use tsra_ddi_tbor_types::KEY_USAGE_DERIVE;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;

use crate::commands::common::with_generated_ecc_key;
use crate::commands::common::CO;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::ecc_sign::ECC_CURVES;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap;

fn host_signature_to_wire(signature: &[u8], raw_len: usize, lane_len: usize) -> Vec<u8> {
    assert_eq!(signature.len(), raw_len * 2);
    let r = dev_rev(&signature[..raw_len]);
    let s = dev_rev(&signature[raw_len..]);
    let mut wire = vec![0; lane_len * 2];
    wire[..raw_len].copy_from_slice(&r);
    wire[lane_len..lane_len + raw_len].copy_from_slice(&s);
    wire
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_accepts_device_signature_over_raw_oob_message() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"verify exactly the raw OOB bytes";
            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");
            let verify = TborEcdsaVerifyReq {
                session_id,
                masked_key: masked_key.clone(),
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
                signature: sign.signature.clone(),
            };
            ctx.tbor_oob(&verify, &[message]).unwrap_or_else(|error| {
                panic!("EcdsaVerify accepts valid signature for curve {curve}: {error}")
            });

            let mut changed_signature = verify.signature.clone();
            changed_signature[0] ^= 1;
            ctx.expect_fw_reject_oob(
                &TborEcdsaVerifyReq {
                    signature: changed_signature,
                    ..verify.clone()
                },
                &[message],
                TborStatus::EccVerifyFailed,
            );
            ctx.expect_fw_reject_oob(
                &TborEcdsaVerifyReq {
                    signature: verify.signature[..verify.signature.len() - 1].to_vec(),
                    ..verify.clone()
                },
                &[message],
                TborStatus::InvalidArg,
            );

            let changed = b"verify exactly the raw OOB byteS";
            ctx.expect_fw_reject_oob(
                &TborEcdsaVerifyReq {
                    message_len: changed.len() as u16,
                    ..verify
                },
                &[changed],
                TborStatus::EccVerifyFailed,
            );
        });
    }
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_nonzero_p521_component_padding() {
    with_generated_ecc_key(ECC_CURVES[2], |ctx, session_id, masked_key, _| {
        let message = b"check P-521 padded signature lanes";
        let signed = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("EcdsaSign");
        let lane_len = signed.signature.len() / 2;
        assert!(lane_len > 66);
        let mut malformed = signed.signature;
        malformed[66] = 1;
        ctx.expect_fw_reject_oob(
            &TborEcdsaVerifyReq {
                session_id,
                masked_key,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
                signature: malformed,
            },
            &[message],
            TborStatus::InvalidArg,
        );
    });
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_accepts_independent_host_signatures_for_all_curves_and_hashes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let curves = [
        (ECC_CURVE_P256, EccCurve::P256, 32),
        (ECC_CURVE_P384, EccCurve::P384, 48),
        (ECC_CURVE_P521, EccCurve::P521, 66),
    ];
    let hashes = [
        (tsra_ddi_tbor_types::HASH_ALGO_SHA256, HashAlgo::sha256()),
        (tsra_ddi_tbor_types::HASH_ALGO_SHA384, HashAlgo::sha384()),
        (tsra_ddi_tbor_types::HASH_ALGO_SHA512, HashAlgo::sha512()),
    ];
    let message = b"host-generated ECDSA signature over asymmetric bytes \0 and tail";

    for (curve_id, curve, raw_len) in curves {
        let private = EccPrivateKey::from_curve(curve).expect("host ECC key");
        let der = private.to_vec().expect("export host ECC key");
        let imported = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);
        let lane_len = if raw_len == 66 && !device_is_little_endian() {
            72
        } else {
            wire_coord_len(raw_len)
        };
        for (hash_id, mut hash_algo) in hashes.iter().cloned() {
            let digest = Hasher::hash_vec(&mut hash_algo, message).expect("host message hash");
            let signature = Signer::sign_vec(&mut EccAlgo::default(), &private, &digest)
                .expect("independent host ECDSA signature");
            let wire_signature = host_signature_to_wire(&signature, raw_len, lane_len);
            ctx.tbor_oob(
                &TborEcdsaVerifyReq {
                    session_id: session.session_id,
                    masked_key: imported.masked_key.clone(),
                    hash_algo: hash_id,
                    message_index: 0,
                    message_len: message.len() as u16,
                    signature: wire_signature,
                },
                &[message],
            )
            .unwrap_or_else(|error| {
                panic!(
                    "EcdsaVerify rejected host signature for curve {curve_id}, hash {hash_id}: {error}"
                )
            });
        }
    }

    ctx.session_close(session.session_id)
        .expect("session close should succeed");
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_derive_only_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let derive_only = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: crate::commands::common::SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("derive-only ECC key generation");
    ctx.expect_fw_reject_oob(
        &TborEcdsaVerifyReq {
            session_id: session.session_id,
            masked_key: derive_only.masked_key,
            hash_algo: tsra_ddi_tbor_types::HASH_ALGO_SHA256,
            message_index: 0,
            message_len: 0,
            signature: vec![0; 64],
        },
        &[],
        TborStatus::InvalidPermissions,
    );
    ctx.session_close(session.session_id)
        .expect("session close should succeed");
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_accepts_empty_message_without_oob_item() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: 0,
                },
                &[],
            )
            .expect("empty-message EcdsaSign");
        ctx.tbor_oob(
            &TborEcdsaVerifyReq {
                session_id,
                masked_key,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: 0,
                signature: sign.signature,
            },
            &[],
        )
        .expect("empty-message EcdsaVerify");
    });
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_invalid_oob_references_and_lengths() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"descriptor check";
        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("EcdsaSign");
        let request = |message_index, message_len| TborEcdsaVerifyReq {
            session_id,
            masked_key: masked_key.clone(),
            hash_algo: HASH_ALGO_SHA256,
            message_index,
            message_len,
            signature: sign.signature.clone(),
        };
        ctx.expect_fw_reject_oob(&request(0, 1), &[], TborStatus::InvalidArg);
        ctx.expect_fw_reject_oob(
            &request(1, message.len() as u16),
            &[message],
            TborStatus::InvalidArg,
        );
        ctx.expect_fw_reject_oob(
            &request(0, message.len() as u16 + 1),
            &[message],
            TborStatus::InvalidArg,
        );
        ctx.expect_fw_reject_oob(
            &request(0, message.len() as u16 - 1),
            &[message],
            TborStatus::InvalidArg,
        );
        ctx.expect_fw_reject_oob(&request(1, 0), &[], TborStatus::InvalidArg);
    });
}

#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_oversized_message_before_oob_read() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        ctx.expect_fw_reject_oob(
            &TborEcdsaVerifyReq {
                session_id,
                masked_key,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: 8193,
                signature: vec![0; 64],
            },
            &[],
            TborStatus::InvalidArg,
        );
    });
}

/// Verifies that signatures are rejected when the verification hash algorithm differs.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_mismatched_hash_algorithm() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"ECDSA hash algorithm mismatch";

            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            for hash_algo in [
                tsra_ddi_tbor_types::HASH_ALGO_SHA384,
                tsra_ddi_tbor_types::HASH_ALGO_SHA512,
            ] {
                ctx.expect_fw_reject_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature: sign.signature.clone(),
                    },
                    &[message],
                    TborStatus::EccVerifyFailed,
                );
            }
        });
    }
}

/// Verifies that malformed signature lengths are rejected for every curve.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_invalid_signature_lengths() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"ECDSA signature length validation";

            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            let len = sign.signature.len();

            for invalid_len in [0, 1, len / 2, len - 2, len + 1, len + 8] {
                let mut signature = sign.signature.clone();
                signature.resize(invalid_len, 0);

                ctx.expect_fw_reject_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature,
                    },
                    &[message],
                    if invalid_len > 144 {
                        TborStatus::TborInvalidFixedLength
                    } else {
                        TborStatus::InvalidArg
                    },
                );
            }
        });
    }
}

/// Verifies that signatures containing zero-valued components are rejected.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_zero_signature_components() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"ECDSA zero component validation";

            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            let lane_len = sign.signature.len() / 2;

            let mut zero_r = sign.signature.clone();
            zero_r[..lane_len].fill(0);

            let mut zero_s = sign.signature.clone();
            zero_s[lane_len..].fill(0);

            let zero_both = vec![0; sign.signature.len()];

            for signature in [zero_r, zero_s, zero_both] {
                ctx.expect_fw_reject_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature,
                    },
                    &[message],
                    TborStatus::EccVerifyFailed,
                );
            }
        });
    }
}

/// Verifies that signatures cannot be verified using an unrelated ECC key.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_signature_with_wrong_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (curve_id, curve) in [
        (ECC_CURVE_P256, EccCurve::P256),
        (ECC_CURVE_P384, EccCurve::P384),
        (ECC_CURVE_P521, EccCurve::P521),
    ] {
        let private_a = EccPrivateKey::from_curve(curve).expect("first host ECC key");

        let private_b = EccPrivateKey::from_curve(curve).expect("second host ECC key");

        let key_a = unwrap(
            &ctx,
            session.session_id,
            KEY_CLASS_ECC,
            &private_a.to_vec().expect("export first key"),
        );

        let key_b = unwrap(
            &ctx,
            session.session_id,
            KEY_CLASS_ECC,
            &private_b.to_vec().expect("export second key"),
        );

        let message = b"ECDSA wrong key verification";

        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id: session.session_id,
                    masked_key: key_a.masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("EcdsaSign");

        let verify = TborEcdsaVerifyReq {
            session_id: session.session_id,
            masked_key: key_a.masked_key,
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: message.len() as u16,
            signature: sign.signature,
        };

        ctx.tbor_oob(&verify, &[message]).unwrap_or_else(|error| {
            panic!("verification failed for original key, curve={curve_id}: {error}")
        });

        ctx.expect_fw_reject_oob(
            &TborEcdsaVerifyReq {
                masked_key: key_b.masked_key,
                ..verify
            },
            &[message],
            TborStatus::EccVerifyFailed,
        );
    }

    ctx.session_close(session.session_id)
        .expect("session close should succeed");
}

/// Verifies that corrupted masked ECC keys are rejected.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_tampered_masked_key() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"ECDSA masked key integrity";

            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            assert!(!masked_key.is_empty());

            let len = masked_key.len();

            for offset in [0, len / 2, len - 1] {
                let mut corrupted = masked_key.clone();
                corrupted[offset] ^= 0x01;

                ctx.expect_fw_reject_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: corrupted,
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature: sign.signature.clone(),
                    },
                    &[message],
                    if offset == 0 {
                        TborStatus::InvalidArg
                    } else {
                        TborStatus::AesGcmDecryptTagDoesNotMatch
                    },
                );
            }
        });
    }
}

/// Verifies that truncated masked ECC keys are rejected.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_truncated_masked_key() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"ECDSA truncated masked key";

            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            for removed in [1, 2, 4, 8, masked_key.len()] {
                if removed > masked_key.len() {
                    continue;
                }

                let truncated = masked_key[..masked_key.len() - removed].to_vec();

                ctx.expect_fw_reject_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: truncated,
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature: sign.signature.clone(),
                    },
                    &[message],
                    if masked_key.len() - removed < 264 {
                        TborStatus::TborInvalidFixedLength
                    } else {
                        TborStatus::MaskedKeyDecodeFailed
                    },
                );
            }
        });
    }
}

/// Verifies that unsupported hash algorithm identifiers are rejected.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_invalid_hash_algorithm() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"ECDSA invalid hash algorithm";

        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("EcdsaSign");

        ctx.expect_fw_reject_oob(
            &TborEcdsaVerifyReq {
                session_id,
                masked_key,
                hash_algo: 0xFF,
                message_index: 0,
                message_len: message.len() as u16,
                signature: sign.signature,
            },
            &[message],
            TborStatus::InvalidArg,
        );
    });
}

/// Verifies that ECDSA verification rejects an invalid session identifier.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_invalid_session_id() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"";

        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[],
            )
            .expect("EcdsaSign");

        ctx.expect_session_reject(
            &TborEcdsaVerifyReq {
                session_id: u16::MAX,
                masked_key,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
                signature: sign.signature,
            },
            &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
        );
    });
}

/// Verifies valid signatures across message size and alignment boundaries.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_accepts_message_length_boundaries() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            for len in [
                1, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 4095, 4096, 4097, 8191,
                8192,
            ] {
                let message: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();

                let sign = ctx
                    .tbor_oob(
                        &TborEcdsaSignReq {
                            session_id,
                            masked_key: masked_key.clone(),
                            hash_algo: HASH_ALGO_SHA256,
                            message_index: 0,
                            message_len: message.len() as u16,
                        },
                        &[message.as_slice()],
                    )
                    .unwrap_or_else(|error| {
                        panic!("sign failed: curve={curve}, len={len}: {error}")
                    });

                ctx.tbor_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature: sign.signature,
                    },
                    &[message.as_slice()],
                )
                .unwrap_or_else(|error| panic!("verify failed: curve={curve}, len={len}: {error}"));
            }
        });
    }
}

/// Verifies that the requested nonzero OOB message index is honored.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_accepts_nonzero_message_index() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"actual message";
        let decoy = b"decoy message!";

        assert_eq!(message.len(), decoy.len());

        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("EcdsaSign");

        let verify = TborEcdsaVerifyReq {
            session_id,
            masked_key,
            hash_algo: HASH_ALGO_SHA256,
            message_index: 1,
            message_len: message.len() as u16,
            signature: sign.signature,
        };

        ctx.tbor_oob(&verify, &[decoy, message])
            .expect("verification using OOB index 1");

        ctx.expect_fw_reject_oob(
            &TborEcdsaVerifyReq {
                message_index: 0,
                ..verify
            },
            &[decoy, message],
            TborStatus::EccVerifyFailed,
        );
    });
}

/// Verifies that nonzero padding in the P-521 s component is rejected.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_nonzero_p521_s_component_padding() {
    with_generated_ecc_key(ECC_CURVES[2], |ctx, session_id, masked_key, _| {
        let message = b"P-521 s component padding";

        let sign = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("EcdsaSign");

        let lane_len = sign.signature.len() / 2;
        assert!(lane_len > 66);

        for offset in lane_len + 66..lane_len * 2 {
            let mut signature = sign.signature.clone();
            signature[offset] = 1;

            ctx.expect_fw_reject_oob(
                &TborEcdsaVerifyReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                    signature,
                },
                &[message],
                TborStatus::InvalidArg,
            );
        }
    });
}

/// Verifies that failed verification does not invalidate subsequent requests.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_recovers_after_failed_verification() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"ECDSA recovery test";

            let sign = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            let verify = TborEcdsaVerifyReq {
                session_id,
                masked_key,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
                signature: sign.signature,
            };

            for iteration in 0..3 {
                ctx.tbor_oob(&verify, &[message])
                    .expect("valid signature verification");

                let mut corrupted = verify.signature.clone();
                corrupted[0] ^= 1;

                ctx.expect_fw_reject_oob(
                    &TborEcdsaVerifyReq {
                        signature: corrupted,
                        ..verify.clone()
                    },
                    &[message],
                    TborStatus::EccVerifyFailed,
                );

                ctx.tbor_oob(&verify, &[message]).unwrap_or_else(|error| {
                    panic!("recovery failed: curve={curve}, iteration={iteration}: {error}")
                });
            }
        });
    }
}

/// Verifies empty messages without OOB items across all supported curves and hashes.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_accepts_empty_messages_for_all_curves_and_hashes() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            for hash_algo in [
                HASH_ALGO_SHA256,
                tsra_ddi_tbor_types::HASH_ALGO_SHA384,
                tsra_ddi_tbor_types::HASH_ALGO_SHA512,
            ] {
                let sign = ctx
                    .tbor_oob(
                        &TborEcdsaSignReq {
                            session_id,
                            masked_key: masked_key.clone(),
                            hash_algo,
                            message_index: 0,
                            message_len: 0,
                        },
                        &[],
                    )
                    .expect("empty-message EcdsaSign");

                ctx.tbor_oob(
                    &TborEcdsaVerifyReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo,
                        message_index: 0,
                        message_len: 0,
                        signature: sign.signature,
                    },
                    &[],
                )
                .unwrap_or_else(|error| {
                    panic!(
                        "empty message verification failed: curve={curve}, hash={hash_algo}: {error}"
                    )
                });
            }
        });
    }
}

/// Rejects an authenticated key whose class is AES rather than ECC.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_wrong_key_class() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let aes = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x54; 32]);

    ctx.expect_fw_reject_oob(
        &TborEcdsaVerifyReq {
            session_id: session.session_id,
            masked_key: aes.masked_key,
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: 0,
            signature: vec![0; 64],
        },
        &[],
        TborStatus::InvalidKeyType,
    );
    ctx.session_close(session.session_id)
        .expect("close session");
}

/// A session-scoped ECC key cannot be used by a replacement session.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_verify_rejects_key_from_other_session() {
    let ctx = TestCtx::new();
    let session_a = finalized_co_session(&ctx);
    let key = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session_a.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("generate session-scoped ECC key");
    let message = b"ECDSA verification across sessions";
    let sign = ctx
        .tbor_oob(
            &TborEcdsaSignReq {
                session_id: session_a.session_id,
                masked_key: key.masked_key.clone(),
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
            },
            &[message],
        )
        .expect("sign in originating session");
    let req = TborEcdsaVerifyReq {
        session_id: session_a.session_id,
        masked_key: key.masked_key,
        hash_algo: HASH_ALGO_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: sign.signature,
    };
    ctx.tbor_oob(&req, &[message])
        .expect("verify in originating session");
    ctx.session_close(session_a.session_id)
        .expect("close originating session");

    let opts = SessionOpenInitOptions::new(CO, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);
    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open replacement session");
    let session_b = ctx
        .session_open_finish(pending)
        .expect("finish replacement session");

    ctx.expect_fw_reject_oob(
        &TborEcdsaVerifyReq {
            session_id: session_b.session_id,
            ..req
        },
        &[message],
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
    ctx.session_close(session_b.session_id)
        .expect("close replacement session");
}
