// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for message-level TBOR `EcdsaSign`.

use test_with_tracing::test;
use tsra_crypto::HashAlgo;
use tsra_crypto::Hasher;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::TborEcdsaSignReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::HASH_ALGO_SHA1;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::HASH_ALGO_SHA384;
use tsra_ddi_tbor_types::HASH_ALGO_SHA512;
use tsra_ddi_tbor_types::KEY_CLASS_AES;
use tsra_ddi_tbor_types::KEY_USAGE_DERIVE;

use crate::commands::common::verify_wire_ecdsa;
use crate::commands::common::with_generated_ecc_key;
use crate::commands::common::CO;
use crate::commands::ecc_sign::ECC_CURVES;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap;

/// Verifies OOB message signing across all supported curves and hash algorithms.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_hashes_oob_message_for_all_curves_and_hashes() {
    let hashes = [
        (HASH_ALGO_SHA256, HashAlgo::sha256()),
        (HASH_ALGO_SHA384, HashAlgo::sha384()),
        (HASH_ALGO_SHA512, HashAlgo::sha512()),
    ];
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, pub_key| {
            for (hash_id, mut hash_algo) in hashes.iter().cloned() {
                let message = b"asymmetric ECDSA message bytes \0 with a final tail";
                let req = TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: hash_id,
                    message_index: 0,
                    message_len: message.len() as u16,
                };
                let response = ctx
                    .tbor_oob(&req, &[message])
                    .expect("EcdsaSign over OOB message");
                assert!(
                    response.signature.len() == pub_key.len()
                        || (pub_key.len() == 132 && response.signature.len() == 144),
                    "signature length must match the curve's padded component lanes"
                );

                let digest = Hasher::hash_vec(&mut hash_algo, message).expect("host hash");
                assert!(
                    verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                    "signature must verify over the original raw message"
                );
            }
        });
    }
}

/// Verifies that an empty message can be signed without an OOB item.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_accepts_empty_message_without_oob_item() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let response = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key,
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: 0,
                },
                &[],
            )
            .expect("empty-message EcdsaSign");
        assert_eq!(response.signature.len(), 64);
    });
}

/// Rejects messages exceeding the maximum supported length before OOB access.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_oversized_message_before_oob_read() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        for message_len in [8193, 16384, 32768, u16::MAX] {
            let req = TborEcdsaSignReq {
                session_id,
                masked_key: masked_key.clone(),
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len,
            };

            ctx.expect_fw_reject_oob(&req, &[], TborStatus::InvalidArg);
        }
    });
}

/// Verifies SHA256 signing at padding, block, and message length boundaries.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_hashes_message_boundaries() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, pub_key| {
        for len in [
            0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1023, 1024, 1025, 4095, 4096, 4097,
            8191, 8192,
        ] {
            let message: Vec<u8> = (0..len)
                .map(|index| (index as u8).wrapping_mul(37).wrapping_add(0x5B))
                .collect();
            let oob = if message.is_empty() {
                Vec::new()
            } else {
                vec![message.as_slice()]
            };
            let response = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key: masked_key.clone(),
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: len as u16,
                    },
                    &oob,
                )
                .unwrap_or_else(|error| {
                    panic!("EcdsaSign failed at message length {len}: {error}")
                });
            let digest = Hasher::hash_vec(&mut HashAlgo::sha256(), &message).expect("host hash");
            assert!(
                verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                "signature must verify over the original {len}-byte message"
            );
        }
    });
}

/// Rejects invalid OOB references, mismatched message lengths, and unsupported hashes.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_invalid_oob_references_and_lengths() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let request = |message_index, message_len| TborEcdsaSignReq {
            session_id,
            masked_key: masked_key.clone(),
            hash_algo: HASH_ALGO_SHA256,
            message_index,
            message_len,
        };
        ctx.expect_fw_reject_oob(&request(0, 1), &[], TborStatus::InvalidArg);
        ctx.expect_fw_reject_oob(&request(1, 1), &[b"x"], TborStatus::InvalidArg);
        ctx.expect_fw_reject_oob(&request(0, 2), &[b"x"], TborStatus::InvalidArg);
        ctx.expect_fw_reject_oob(&request(0, 1), &[b"xy"], TborStatus::InvalidArg);
        ctx.expect_fw_reject_oob(&request(1, 0), &[], TborStatus::InvalidArg);
        ctx.expect_fw_reject_oob(
            &TborEcdsaSignReq {
                hash_algo: HASH_ALGO_SHA1,
                ..request(0, 1)
            },
            &[b"x"],
            TborStatus::InvalidArg,
        );
        ctx.expect_fw_reject_oob(
            &TborEcdsaSignReq {
                hash_algo: 0xFF,
                ..request(0, 1)
            },
            &[b"x"],
            TborStatus::InvalidArg,
        );
    });
}

/// Rejects signing with a derive-only ECC key.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_requires_sign_permission() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let response = ctx
        .tbor(&tsra_ddi_tbor_types::TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: crate::commands::common::SCOPE_SESSION,
            curve: ECC_CURVES[0],
            key_usage: KEY_USAGE_DERIVE,
            key_label: Vec::new(),
        })
        .expect("derive-only ECC key generation");
    ctx.expect_fw_reject_oob(
        &TborEcdsaSignReq {
            session_id: session.session_id,
            masked_key: response.masked_key,
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: 0,
        },
        &[],
        TborStatus::InvalidPermissions,
    );
    ctx.session_close(session.session_id)
        .expect("session close should succeed");
}

/// Verifies empty-message signatures across all supported curves and hashes.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_verifies_empty_message_for_all_curves_and_hashes() {
    let hashes = [
        (HASH_ALGO_SHA256, HashAlgo::sha256()),
        (HASH_ALGO_SHA384, HashAlgo::sha384()),
        (HASH_ALGO_SHA512, HashAlgo::sha512()),
    ];

    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, pub_key| {
            for (hash_id, mut hash_algo) in hashes.iter().cloned() {
                let response = ctx
                    .tbor_oob(
                        &TborEcdsaSignReq {
                            session_id,
                            masked_key: masked_key.clone(),
                            hash_algo: hash_id,
                            message_index: 0,
                            message_len: 0,
                        },
                        &[],
                    )
                    .expect("empty-message EcdsaSign");

                let digest = Hasher::hash_vec(&mut hash_algo, b"").expect("host hash");

                assert!(
                    verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                    "empty-message signature must verify: \
                         curve={curve}, hash={hash_id}"
                );
            }
        });
    }
}

/// Verifies SHA384 and SHA512 signing at padding and message length boundaries.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_hashes_sha384_and_sha512_boundaries() {
    let hashes = [
        (HASH_ALGO_SHA384, HashAlgo::sha384()),
        (HASH_ALGO_SHA512, HashAlgo::sha512()),
    ];

    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, pub_key| {
        for (hash_id, hash_algo) in hashes.iter().cloned() {
            for len in [
                1, 110, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 257, 4095, 4096, 4097,
                8191, 8192,
            ] {
                let message: Vec<u8> = (0..len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(0x5B))
                    .collect();

                let req = TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: hash_id,
                    message_index: 0,
                    message_len: len as u16,
                };

                let response = ctx
                    .tbor_oob(&req, &[message.as_slice()])
                    .unwrap_or_else(|error| {
                        panic!(
                            "sign failed: hash={hash_id}, \
                                 len={len}: {error}"
                        )
                    });

                let digest = Hasher::hash_vec(&mut hash_algo.clone(), &message).expect("host hash");

                assert!(
                    verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                    "verification failed: hash={hash_id}, len={len}"
                );
            }
        }
    });
}

/// Rejects masked keys with modified bytes across all supported curves.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_tampered_masked_key() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, _| {
            let message = b"masked key integrity test";

            assert!(!masked_key.is_empty());

            for offset in [0, masked_key.len() / 2, masked_key.len() - 1] {
                let mut tampered = masked_key.clone();
                tampered[offset] ^= 0x01;

                let req = TborEcdsaSignReq {
                    session_id,
                    masked_key: tampered,
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                };

                // The header is parsed before the authenticated envelope is opened.
                let expected = if offset == 0 {
                    TborStatus::InvalidArg
                } else {
                    TborStatus::AesGcmDecryptTagDoesNotMatch
                };
                ctx.expect_fw_reject_oob(&req, &[message], expected);
            }
        });
    }
}

/// Rejects masked keys truncated by varying numbers of bytes.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_truncated_masked_key() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"truncated masked key test";

        for removed in [1, 2, 4, 8, 16] {
            if masked_key.len() <= removed {
                continue;
            }

            let truncated = masked_key[..masked_key.len() - removed].to_vec();

            let req = TborEcdsaSignReq {
                session_id,
                masked_key: truncated,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
            };

            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::TborInvalidFixedLength);
        }
    });
}

/// Rejects signing with an empty masked key.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_empty_masked_key() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, _, _| {
        let message = b"empty masked key test";

        let req = TborEcdsaSignReq {
            session_id,
            masked_key: Vec::new(),
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: message.len() as u16,
        };

        ctx.expect_fw_reject_oob(&req, &[message], TborStatus::TborInvalidFixedLength);
    });
}

/// Rejects masked keys containing unexpected trailing bytes.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_extended_masked_key() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"extended masked key test";

        for extra in [1, 2, 4, 8, 16] {
            let mut extended = masked_key.clone();

            extended.extend(std::iter::repeat_n(0xA5u8, extra));

            let req = TborEcdsaSignReq {
                session_id,
                masked_key: extended,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
            };

            // A non-block-aligned envelope fails framing; a full added block
            // passes framing but invalidates the authentication tag.
            let expected = if extra == 16 {
                TborStatus::AesGcmDecryptTagDoesNotMatch
            } else {
                TborStatus::MaskedKeyDecodeFailed
            };
            ctx.expect_fw_reject_oob(&req, &[message], expected);
        }
    });
}

/// Rejects signing requests with an invalid session ID.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_invalid_session_id() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        assert_ne!(session_id, u16::MAX);

        let req = TborEcdsaSignReq {
            session_id: u16::MAX,
            masked_key,
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: 0,
        };

        ctx.expect_session_reject(
            &req,
            &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
        );
    });
}

/// Rejects signing with a session-scoped key after its session is closed.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_closed_session() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let session_id = session.session_id;

    let key = ctx
        .tbor(&tsra_ddi_tbor_types::TborEccGenerateKeyReq {
            session_id,
            scope: crate::commands::common::SCOPE_SESSION,
            curve: ECC_CURVES[0],
            key_usage: tsra_ddi_tbor_types::KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("ECC key generation");

    ctx.session_close(session_id)
        .expect("session close should succeed");

    let req = TborEcdsaSignReq {
        session_id,
        masked_key: key.masked_key,
        hash_algo: HASH_ALGO_SHA256,
        message_index: 0,
        message_len: 0,
    };

    ctx.expect_session_reject(
        &req,
        &DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession),
    );
}

/// Verifies that signatures authenticate the original message and reject modified messages.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_signature_is_bound_to_original_message() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, pub_key| {
            let message = b"original message";
            let wrong_message = b"modified message";

            let req = TborEcdsaSignReq {
                session_id,
                masked_key,
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
            };

            let response = ctx.tbor_oob(&req, &[message]).expect("EcdsaSign");

            let digest = Hasher::hash_vec(&mut HashAlgo::sha256(), message).expect("host hash");

            assert!(
                verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                "signature must verify against original message"
            );

            let wrong_digest =
                Hasher::hash_vec(&mut HashAlgo::sha256(), wrong_message).expect("host hash");

            assert!(
                !verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&wrong_digest)),
                "signature must not verify against modified message"
            );
        });
    }
}

/// Verifies that SHA256 signatures fail verification with SHA384 or SHA512 digests.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_signature_is_bound_to_hash_algorithm() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, pub_key| {
        let message = b"hash algorithm binding test";

        let response = ctx
            .tbor_oob(
                &TborEcdsaSignReq {
                    session_id,
                    masked_key,
                    hash_algo: HASH_ALGO_SHA256,
                    message_index: 0,
                    message_len: message.len() as u16,
                },
                &[message],
            )
            .expect("SHA256 EcdsaSign");

        let correct_digest =
            Hasher::hash_vec(&mut HashAlgo::sha256(), message).expect("SHA256 host hash");

        assert!(verify_wire_ecdsa(
            &pub_key,
            &response.signature,
            &dev_rev(&correct_digest)
        ));

        for mut wrong_hash in [HashAlgo::sha384(), HashAlgo::sha512()] {
            let wrong_digest = Hasher::hash_vec(&mut wrong_hash, message).expect("host hash");

            assert!(
                !verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&wrong_digest)),
                "signature must not verify using a different hash"
            );
        }
    });
}

/// Verifies that tampered signatures fail independent host verification.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_tampered_signature_fails_verification() {
    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, pub_key| {
            let message = b"signature integrity test";

            let response = ctx
                .tbor_oob(
                    &TborEcdsaSignReq {
                        session_id,
                        masked_key,
                        hash_algo: HASH_ALGO_SHA256,
                        message_index: 0,
                        message_len: message.len() as u16,
                    },
                    &[message],
                )
                .expect("EcdsaSign");

            let digest = Hasher::hash_vec(&mut HashAlgo::sha256(), message).expect("host hash");

            let wire_digest = dev_rev(&digest);

            assert!(verify_wire_ecdsa(
                &pub_key,
                &response.signature,
                &wire_digest
            ));

            for offset in [0, response.signature.len() / 2] {
                let mut bad_signature = response.signature.clone();

                bad_signature[offset] ^= 0x01;

                assert!(
                    !verify_wire_ecdsa(&pub_key, &bad_signature, &wire_digest),
                    "tampered signature must fail verification: \
                         curve={curve}, offset={offset}"
                );
            }
        });
    }
}

/// Verifies repeated signing of different messages using the same key.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_repeated_signing_with_same_key() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, pub_key| {
        for iteration in 0..16u8 {
            let message = vec![iteration; 128];

            let req = TborEcdsaSignReq {
                session_id,
                masked_key: masked_key.clone(),
                hash_algo: HASH_ALGO_SHA256,
                message_index: 0,
                message_len: message.len() as u16,
            };

            let response = ctx
                .tbor_oob(&req, &[message.as_slice()])
                .expect("repeated EcdsaSign");

            let digest = Hasher::hash_vec(&mut HashAlgo::sha256(), &message).expect("host hash");

            assert!(
                verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                "signature must verify: iteration={iteration}"
            );
        }
    });
}

/// Verifies signing of 8192-byte messages across all supported curves and hashes.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_accepts_max_message_for_all_curves_and_hashes() {
    let hashes = [
        (HASH_ALGO_SHA256, HashAlgo::sha256()),
        (HASH_ALGO_SHA384, HashAlgo::sha384()),
        (HASH_ALGO_SHA512, HashAlgo::sha512()),
    ];

    let message: Vec<u8> = (0..8192).map(|i| (i as u8).wrapping_mul(37)).collect();

    for curve in ECC_CURVES {
        with_generated_ecc_key(curve, |ctx, session_id, masked_key, pub_key| {
            for (hash_id, mut hash_algo) in hashes.iter().cloned() {
                let req = TborEcdsaSignReq {
                    session_id,
                    masked_key: masked_key.clone(),
                    hash_algo: hash_id,
                    message_index: 0,
                    message_len: message.len() as u16,
                };

                let response = ctx
                    .tbor_oob(&req, &[message.as_slice()])
                    .expect("maximum-length EcdsaSign");

                let digest = Hasher::hash_vec(&mut hash_algo, &message).expect("host hash");

                assert!(
                    verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
                    "8192-byte signature must verify: \
                         curve={curve}, hash={hash_id}"
                );
            }
        });
    }
}

/// Verifies that valid signing succeeds after rejected requests.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_recovers_after_invalid_requests() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, pub_key| {
        let message = b"signing recovery test";

        let request = |hash_algo, message_len| TborEcdsaSignReq {
            session_id,
            masked_key: masked_key.clone(),
            hash_algo,
            message_index: 0,
            message_len,
        };

        ctx.expect_fw_reject_oob(
            &request(HASH_ALGO_SHA1, message.len() as u16),
            &[message],
            TborStatus::InvalidArg,
        );

        ctx.expect_fw_reject_oob(
            &request(HASH_ALGO_SHA256, 8193),
            &[],
            TborStatus::InvalidArg,
        );

        ctx.expect_fw_reject_oob(
            &request(HASH_ALGO_SHA256, message.len() as u16 + 1),
            &[message],
            TborStatus::InvalidArg,
        );

        let response = ctx
            .tbor_oob(&request(HASH_ALGO_SHA256, message.len() as u16), &[message])
            .expect("valid signing after rejected requests");

        let digest = Hasher::hash_vec(&mut HashAlgo::sha256(), message).expect("host hash");

        assert!(
            verify_wire_ecdsa(&pub_key, &response.signature, &dev_rev(&digest)),
            "valid signing must succeed after rejected requests"
        );
    });
}

/// Rejects every unsupported one-byte hash algorithm identifier.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_all_unsupported_hash_algorithms() {
    with_generated_ecc_key(ECC_CURVES[0], |ctx, session_id, masked_key, _| {
        let message = b"x";

        for hash_algo in 0..=u8::MAX {
            if [HASH_ALGO_SHA256, HASH_ALGO_SHA384, HASH_ALGO_SHA512].contains(&hash_algo) {
                continue;
            }

            let req = TborEcdsaSignReq {
                session_id,
                masked_key: masked_key.clone(),
                hash_algo,
                message_index: 0,
                message_len: message.len() as u16,
            };

            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
        }
    });
}

/// Rejects an authenticated AES key when supplied to EcdsaSign.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_wrong_key_class() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let aes = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x54; 32]);

    ctx.expect_fw_reject(
        &TborEcdsaSignReq {
            session_id: session.session_id,
            masked_key: aes.masked_key,
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: 0,
        },
        TborStatus::InvalidKeyType,
    );
    ctx.session_close(session.session_id)
        .expect("close CO session");
}

/// Rejects a session-scoped ECC signing key from a replacement CO session.
#[test(api_rev_at_least(1, 1))]
fn ecdsa_sign_rejects_key_from_other_session() {
    let ctx = TestCtx::new();
    let session_a = finalized_co_session(&ctx);
    let key = ctx
        .tbor(&tsra_ddi_tbor_types::TborEccGenerateKeyReq {
            session_id: session_a.session_id,
            scope: crate::commands::common::SCOPE_SESSION,
            curve: ECC_CURVES[0],
            key_usage: tsra_ddi_tbor_types::KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("generate session-scoped ECC key");
    let message = b"ECDSA signing across sessions";
    let req = TborEcdsaSignReq {
        session_id: session_a.session_id,
        masked_key: key.masked_key,
        hash_algo: HASH_ALGO_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
    };
    ctx.tbor_oob(&req, &[message])
        .expect("sign in originating session");
    ctx.session_close(session_a.session_id)
        .expect("close originating CO session");

    let opts = SessionOpenInitOptions::new(CO, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);
    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open replacement CO session");
    let session_b = ctx
        .session_open_finish(pending)
        .expect("finish replacement CO session");

    ctx.expect_fw_reject_oob(
        &TborEcdsaSignReq {
            session_id: session_b.session_id,
            ..req
        },
        &[message],
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
    ctx.session_close(session_b.session_id)
        .expect("close replacement CO session");
}
