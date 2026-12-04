// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Rejection and exact-parameter tests for TBOR `RsaVerify`.

use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::KeyGenerationOp;
use tsra_crypto::RsaHashSignAlgo;
use tsra_crypto::RsaPrivateKey;
use tsra_crypto::Signer;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::TborRsaVerifyReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::KEY_CLASS_RSA;
use tsra_ddi_tbor_types::KEY_USAGE_DECRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_ENCRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::KEY_USAGE_VERIFY;
use tsra_ddi_tbor_types::RSA_HASH_SHA256;
use tsra_ddi_tbor_types::RSA_PADDING_PKCS1_V15;
use tsra_ddi_tbor_types::RSA_PADDING_PSS;

use crate::commands::common::rev;
use crate::commands::rsa_sign::import_rsa;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap_with_usage;

#[test]
fn rsa_verify_rejects_cipher_only_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let private = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = private.to_vec().expect("export RSA private key");
    let masked_key = unwrap_with_usage(
        &ctx,
        session.session_id,
        KEY_CLASS_RSA,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
        &der,
    )
    .masked_key;
    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());
    let signature = Signer::sign_vec(&mut signer, &private, &[]).expect("host PKCS#1 sign");
    ctx.expect_fw_reject(
        &TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key,
            padding: RSA_PADDING_PKCS1_V15,
            hash_algo: RSA_HASH_SHA256,
            signature: rev(&signature),
            ..Default::default()
        },
        TborStatus::InvalidPermissions,
    );
}

/// A wrong explicit PSS salt length is a verification failure, not success.
#[test]
fn rsa_verify_rejects_different_explicit_pss_salt_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let private = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = private.to_vec().expect("export RSA private key");
    let masked_key = unwrap_with_usage(
        &ctx,
        session.session_id,
        KEY_CLASS_RSA,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        &der,
    )
    .masked_key;
    let message = b"salt length is exact";
    let mut signer = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 222);
    let signature = Signer::sign_vec(&mut signer, &private, message).expect("host PSS sign");
    let req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(222),
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
    };
    ctx.tbor_oob(&req, &[message])
        .expect("maximum explicit salt length is accepted");
    let mut changed_message = message.to_vec();
    changed_message[0] ^= 1;
    ctx.expect_fw_reject_oob(&req, &[&changed_message], TborStatus::RsaVerifyFailed);
    let mut mismatched_salt = req;
    mismatched_salt.salt_len = Some(221);
    ctx.expect_fw_reject_oob(&mismatched_salt, &[message], TborStatus::RsaVerifyFailed);
}

#[test]
fn rsa_verify_accepts_all_key_sizes_forms_hashes_and_paddings() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = b"host reference signature\0message";
    let hashes = [
        (RSA_HASH_SHA256, HashAlgo::sha256(), 32usize),
        (
            tsra_ddi_tbor_types::RSA_HASH_SHA384,
            HashAlgo::sha384(),
            48usize,
        ),
        (
            tsra_ddi_tbor_types::RSA_HASH_SHA512,
            HashAlgo::sha512(),
            64usize,
        ),
    ];

    for modulus_len in [256, 384, 512] {
        for crt in [false, true] {
            let (masked_key, private_key, _) =
                import_rsa(&ctx, session.session_id, modulus_len, crt);
            for (hash_selector, hash, digest_len) in &hashes {
                for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
                    let salt_len = (padding == RSA_PADDING_PSS).then_some(*digest_len as u16);
                    let mut signer = if padding == RSA_PADDING_PSS {
                        RsaHashSignAlgo::with_pss_padding(hash.clone(), *digest_len)
                    } else {
                        RsaHashSignAlgo::with_pkcs1_padding(hash.clone())
                    };
                    let signature =
                        Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");
                    let req = TborRsaVerifyReq {
                        session_id: session.session_id,
                        masked_key: masked_key.clone(),
                        padding,
                        hash_algo: *hash_selector,
                        salt_len,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature: rev(&signature),
                    };
                    ctx.tbor_oob(&req, &[message])
                        .unwrap_or_else(|error| {
                            panic!(
                                "host signature verifies for {modulus_len}-byte key, CRT={crt}, hash={hash_selector}, padding={padding}: {error}"
                            )
                        });
                }
            }
        }
    }
}

/// The request schema preserves optional salt presence, and the handler
/// rejects selector/conditional errors before consulting the OOB descriptor.
#[test]
fn rsa_verify_rejects_invalid_selectors_and_salt_presence() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let private = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = private.to_vec().expect("export RSA private key");
    let masked_key = unwrap_with_usage(
        &ctx,
        session.session_id,
        KEY_CLASS_RSA,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        &der,
    )
    .masked_key;

    let request = |padding, hash_algo, salt_len| TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key: masked_key.clone(),
        padding,
        hash_algo,
        salt_len,
        message_index: 0,
        message_len: 0,
        signature: vec![0; 256],
    };
    for req in [
        request(RSA_PADDING_PSS, RSA_HASH_SHA256, None),
        request(RSA_PADDING_PKCS1_V15, RSA_HASH_SHA256, Some(0)),
        request(RSA_PADDING_PSS, RSA_HASH_SHA256, Some(223)),
        request(RSA_PADDING_PSS, 0xFF, Some(32)),
        request(0xFF, RSA_HASH_SHA256, Some(32)),
    ] {
        ctx.expect_fw_reject(&req, TborStatus::InvalidArg);
    }

    let mut wrong_len = request(RSA_PADDING_PSS, RSA_HASH_SHA256, Some(32));
    wrong_len.signature.pop();
    ctx.expect_fw_reject(&wrong_len, TborStatus::InvalidArg);

    let mut bad_empty_index = request(RSA_PADDING_PSS, RSA_HASH_SHA256, Some(32));
    bad_empty_index.message_index = 1;
    ctx.expect_fw_reject(&bad_empty_index, TborStatus::InvalidArg);

    let zero_signature = request(RSA_PADDING_PSS, RSA_HASH_SHA256, Some(32));
    ctx.expect_fw_reject(&zero_signature, TborStatus::RsaVerifyFailed);
    let mut all_ff_signature = zero_signature;
    all_ff_signature.signature.fill(0xFF);
    ctx.expect_fw_reject(&all_ff_signature, TborStatus::RsaVerifyFailed);
}

/// Rejects signatures with modified bytes at different positions.
#[test]
fn rsa_verify_rejects_tampered_signature_bytes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA signature integrity";

    for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
        let salt_len = (padding == RSA_PADDING_PSS).then_some(32);

        let mut signer = if padding == RSA_PADDING_PSS {
            RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32)
        } else {
            RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256())
        };

        let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

        let mut req = TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding,
            hash_algo: RSA_HASH_SHA256,
            salt_len,
            message_index: 0,
            message_len: message.len() as u16,
            signature: rev(&signature),
        };

        ctx.tbor_oob(&req, &[message])
            .expect("original signature verifies");

        let original = req.signature.clone();

        for index in [0, original.len() / 2, original.len() - 1] {
            req.signature = original.clone();
            req.signature[index] ^= 0x01;

            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);
        }
    }
}

/// Rejects a valid signature generated using a different RSA private key.
#[test]
fn rsa_verify_rejects_signature_from_different_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let (other_masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA key binding";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("correct key verifies");

    req.masked_key = other_masked_key;

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);
}

/// Rejects signatures verified using a different supported hash algorithm.
#[test]
fn rsa_verify_rejects_mismatched_hash_algorithm() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA hash algorithm binding";

    for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
        let mut signer = if padding == RSA_PADDING_PSS {
            RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32)
        } else {
            RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256())
        };

        let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

        let mut req = TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding,
            hash_algo: RSA_HASH_SHA256,
            salt_len: (padding == RSA_PADDING_PSS).then_some(32),
            message_index: 0,
            message_len: message.len() as u16,
            signature: rev(&signature),
        };

        ctx.tbor_oob(&req, &[message])
            .expect("correct hash verifies");

        for hash_algo in [
            tsra_ddi_tbor_types::RSA_HASH_SHA384,
            tsra_ddi_tbor_types::RSA_HASH_SHA512,
        ] {
            req.hash_algo = hash_algo;

            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);
        }
    }
}

/// Rejects PKCS#1 v1.5 and PSS signatures under the opposite padding mode.
#[test]
fn rsa_verify_rejects_mismatched_padding() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA padding binding";

    let mut pkcs1_signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let mut pss_signer = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);

    let pkcs1_signature =
        Signer::sign_vec(&mut pkcs1_signer, &private_key, message).expect("host PKCS#1 sign");

    let pss_signature =
        Signer::sign_vec(&mut pss_signer, &private_key, message).expect("host PSS sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&pkcs1_signature),
    };

    ctx.tbor_oob(&req, &[message])
        .expect("PKCS#1 signature verifies");

    req.padding = RSA_PADDING_PSS;
    req.salt_len = Some(32);

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);

    req.signature = rev(&pss_signature);

    ctx.tbor_oob(&req, &[message])
        .expect("PSS signature verifies");

    req.padding = RSA_PADDING_PKCS1_V15;
    req.salt_len = None;

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);
}

/// Verifies valid signatures over empty messages for both padding modes.
#[test]
fn rsa_verify_accepts_empty_messages() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
        let mut signer = if padding == RSA_PADDING_PSS {
            RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32)
        } else {
            RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256())
        };

        let signature =
            Signer::sign_vec(&mut signer, &private_key, &[]).expect("host sign empty message");

        let req = TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding,
            hash_algo: RSA_HASH_SHA256,
            salt_len: (padding == RSA_PADDING_PSS).then_some(32),
            message_index: 0,
            message_len: 0,
            signature: rev(&signature),
        };

        ctx.tbor_oob(&req, &[])
            .expect("empty message signature verifies");
    }
}

/// Verifies PSS signatures across zero, intermediate, and maximum salt lengths.
#[test]
fn rsa_verify_accepts_pss_salt_length_boundaries() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"PSS salt length boundaries";

    let hashes = [
        (RSA_HASH_SHA256, HashAlgo::sha256(), 32usize),
        (
            tsra_ddi_tbor_types::RSA_HASH_SHA384,
            HashAlgo::sha384(),
            48usize,
        ),
        (
            tsra_ddi_tbor_types::RSA_HASH_SHA512,
            HashAlgo::sha512(),
            64usize,
        ),
    ];

    for (hash_selector, hash, digest_len) in &hashes {
        let max_salt_len = 256 - *digest_len - 2;

        for salt_len in [
            0,
            1,
            *digest_len - 1,
            *digest_len,
            *digest_len + 1,
            max_salt_len - 1,
            max_salt_len,
        ] {
            let mut signer = RsaHashSignAlgo::with_pss_padding(hash.clone(), salt_len);

            let signature =
                Signer::sign_vec(&mut signer, &private_key, message).expect("host PSS sign");

            let req = TborRsaVerifyReq {
                session_id: session.session_id,
                masked_key: masked_key.clone(),
                padding: RSA_PADDING_PSS,
                hash_algo: *hash_selector,
                salt_len: Some(salt_len as u16),
                message_index: 0,
                message_len: message.len() as u16,
                signature: rev(&signature),
            };

            ctx.tbor_oob(&req, &[message]).unwrap_or_else(|error| {
                panic!(
                    "PSS verification failed: hash={hash_selector}, \
                         salt_len={salt_len}: {error}"
                )
            });
        }
    }
}

/// Rejects PSS salt lengths exceeding the maximum for each supported hash.
#[test]
fn rsa_verify_rejects_pss_salt_length_overflow() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, true);

    for (hash_algo, digest_len) in [
        (RSA_HASH_SHA256, 32u16),
        (tsra_ddi_tbor_types::RSA_HASH_SHA384, 48),
        (tsra_ddi_tbor_types::RSA_HASH_SHA512, 64),
    ] {
        let max_salt_len = 256 - digest_len - 2;

        for salt_len in [max_salt_len + 1, u16::MAX] {
            let req = TborRsaVerifyReq {
                session_id: session.session_id,
                masked_key: masked_key.clone(),
                padding: RSA_PADDING_PSS,
                hash_algo,
                salt_len: Some(salt_len),
                signature: vec![0; 256],
                ..Default::default()
            };

            ctx.expect_fw_reject(&req, TborStatus::InvalidArg);
        }
    }
}

/// Rejects signature lengths that do not match the RSA modulus size.
#[test]
fn rsa_verify_rejects_invalid_signature_lengths() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for modulus_len in [256, 384, 512] {
        let (masked_key, _, _) = import_rsa(&ctx, session.session_id, modulus_len, true);

        let mut invalid_lengths = vec![0, 1, modulus_len / 2, modulus_len - 1];

        if modulus_len < 512 {
            invalid_lengths.push(modulus_len + 1);
        }

        for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
            for &signature_len in &invalid_lengths {
                let req = TborRsaVerifyReq {
                    session_id: session.session_id,
                    masked_key: masked_key.clone(),
                    padding,
                    hash_algo: RSA_HASH_SHA256,
                    salt_len: (padding == RSA_PADDING_PSS).then_some(32),
                    signature: vec![0; signature_len],
                    ..Default::default()
                };

                ctx.expect_fw_reject(&req, TborStatus::InvalidArg);
            }
        }
    }
}

/// Rejects RSA signatures exceeding the maximum supported length of 512 bytes.
#[test]
fn rsa_verify_rejects_signature_exceeding_max_length() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 512, true);

    for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
        let req = TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding,
            hash_algo: RSA_HASH_SHA256,
            salt_len: (padding == RSA_PADDING_PSS).then_some(32),
            signature: vec![0; 513],
            ..Default::default()
        };

        ctx.expect_fw_reject(&req, TborStatus::TborInvalidFixedLength);
    }
}

/// Rejects signatures supplied in the reverse of the expected device byte order.
#[test]
fn rsa_verify_rejects_incorrect_signature_byte_order() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA signature byte order";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("correct byte order verifies");

    let correct_signature = req.signature.clone();
    req.signature.reverse();

    assert_ne!(req.signature, correct_signature);

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);
}

/// Rejects declared message lengths exceeding the supplied OOB buffer.
#[test]
fn rsa_verify_rejects_oversized_message_before_oob_read() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"short OOB message";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("correct message length verifies");

    for message_len in [message.len() as u16 + 1, 4096, u16::MAX] {
        req.message_len = message_len;

        assert!(
            ctx.tbor_oob(&req, &[message]).is_err(),
            "oversized message must be rejected: len={message_len}"
        );
    }
}

/// Rejects references to nonexistent OOB message descriptors.
#[test]
fn rsa_verify_rejects_out_of_range_message_index() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"OOB descriptor index";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("valid OOB index verifies");

    for message_index in [1, 2, 0xFF] {
        req.message_index = message_index;

        assert!(
            ctx.tbor_oob(&req, &[message]).is_err(),
            "invalid message index must be rejected: index={message_index}"
        );
    }
}

/// Rejects masked RSA keys with corrupted bytes.
#[test]
fn rsa_verify_rejects_tampered_masked_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA masked key integrity";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key: masked_key.clone(),
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("original masked key verifies");

    for index in [0, masked_key.len() / 2, masked_key.len() - 1] {
        req.masked_key = masked_key.clone();
        req.masked_key[index] ^= 0x01;

        assert!(
            ctx.tbor_oob(&req, &[message]).is_err(),
            "tampered masked key must be rejected: index={index}"
        );
    }
}

/// Rejects masked RSA keys truncated by different numbers of bytes.
#[test]
fn rsa_verify_rejects_truncated_masked_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA masked key length";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key: masked_key.clone(),
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("complete masked key verifies");

    for removed in [1, 2, 4, 8, 16] {
        req.masked_key = masked_key[..masked_key.len() - removed].to_vec();

        assert!(
            ctx.tbor_oob(&req, &[message]).is_err(),
            "truncated masked key must be rejected: removed={removed}"
        );
    }
}

/// Verifies signatures over binary messages and hash block boundary lengths.
#[test]
fn rsa_verify_accepts_binary_message_length_boundaries() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    for message_len in [
        1, 31, 32, 33, 55, 56, 57, 63, 64, 65, 111, 112, 113, 127, 128, 129, 255, 256, 257, 1024,
        4096,
    ] {
        let message: Vec<u8> = (0..message_len).map(|index| (index % 256) as u8).collect();

        for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
            let mut signer = if padding == RSA_PADDING_PSS {
                RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32)
            } else {
                RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256())
            };

            let signature =
                Signer::sign_vec(&mut signer, &private_key, &message).expect("host sign");

            let req = TborRsaVerifyReq {
                session_id: session.session_id,
                masked_key: masked_key.clone(),
                padding,
                hash_algo: RSA_HASH_SHA256,
                salt_len: (padding == RSA_PADDING_PSS).then_some(32),
                message_index: 0,
                message_len: message.len() as u16,
                signature: rev(&signature),
            };

            ctx.tbor_oob(&req, &[&message]).unwrap_or_else(|error| {
                panic!(
                    "verification failed: message_len={message_len}, \
                         padding={padding}: {error}"
                )
            });
        }
    }
}

/// Rejects verification requests using an invalid session ID.
#[test]
fn rsa_verify_rejects_invalid_session_id() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA session validation";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor_oob(&req, &[message])
        .expect("valid session verifies");

    req.session_id = u16::MAX;

    assert!(
        ctx.tbor_oob(&req, &[message]).is_err(),
        "invalid session ID must be rejected"
    );
}

/// Confirms successful verification remains possible after repeated failures.
#[test]
fn rsa_verify_recovers_after_failed_verification() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    let message = b"RSA verification recovery";

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };

    let original_signature = req.signature.clone();

    for _ in 0..5 {
        req.signature[0] ^= 0x01;

        ctx.expect_fw_reject_oob(&req, &[message], TborStatus::RsaVerifyFailed);

        req.signature = original_signature.clone();

        ctx.tbor_oob(&req, &[message])
            .expect("verification recovers after failure");
    }
}
