// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Rejection and exact-parameter tests for TBOR `RsaVerify`.

use test_with_tracing::test;
use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::KeyGenerationOp;
use tsra_crypto::RsaHashSignAlgo;
use tsra_crypto::RsaPrivateKey;
use tsra_crypto::Signer;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::TborRsaVerifyReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::KEY_CLASS_AES;
use tsra_ddi_tbor_types::KEY_CLASS_RSA;
use tsra_ddi_tbor_types::KEY_CLASS_RSA_CRT;
use tsra_ddi_tbor_types::KEY_USAGE_DECRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_ENCRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::KEY_USAGE_VERIFY;
use tsra_ddi_tbor_types::RSA_HASH_SHA256;
use tsra_ddi_tbor_types::RSA_HASH_SHA384;
use tsra_ddi_tbor_types::RSA_HASH_SHA512;
use tsra_ddi_tbor_types::RSA_PADDING_PKCS1_V15;
use tsra_ddi_tbor_types::RSA_PADDING_PSS;

use crate::commands::common::rev;
use crate::commands::common::CO;
use crate::commands::rsa_sign::import_rsa;
use crate::commands::rsa_sign::import_session_rsa;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap;
use crate::commands::unwrap_key::unwrap_with_usage;

#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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

#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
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

        ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
    }
}

/// Rejects references to nonexistent OOB message descriptors.
#[test(api_rev_at_least(1, 1))]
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

        ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
    }
}

/// Rejects masked RSA keys with corrupted bytes.
#[test(api_rev_at_least(1, 1))]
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

        let expected = if index == 0 {
            TborStatus::InvalidArg
        } else {
            TborStatus::AesGcmDecryptTagDoesNotMatch
        };
        ctx.expect_fw_reject_oob(&req, &[message], expected);
    }
}

/// Rejects masked RSA keys truncated by different numbers of bytes.
#[test(api_rev_at_least(1, 1))]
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

        let expected = if removed == 16 {
            TborStatus::AesGcmDecryptTagDoesNotMatch
        } else {
            TborStatus::MaskedKeyDecodeFailed
        };
        ctx.expect_fw_reject_oob(&req, &[message], expected);
    }
}

/// Verifies signatures over binary messages and hash block boundary lengths.
#[test(api_rev_at_least(1, 1))]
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
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_rejects_invalid_session_id() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, true);

    assert_ne!(session.session_id, u16::MAX);

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let signature = Signer::sign_vec(&mut signer, &private_key, &[]).expect("host sign");

    let mut req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: 0,
        signature: rev(&signature),
        ..Default::default()
    };

    ctx.tbor(&req).expect("valid session verifies");

    req.session_id = u16::MAX;

    ctx.expect_session_reject(
        &req,
        &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
    );
}

/// Confirms successful verification remains possible after repeated failures.
#[test(api_rev_at_least(1, 1))]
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

/// Rejects an authenticated AES key when supplied to RsaVerify.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_rejects_wrong_key_class() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, private, _) = import_rsa(&ctx, session.session_id, 256, true);
    let aes = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x54; 32]);
    let message = b"RSA verify wrong key class";
    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());
    let signature = Signer::sign_vec(&mut signer, &private, message).expect("host sign");
    let req = TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };
    ctx.tbor_oob(&req, &[message]).expect("verify with RSA key");
    ctx.expect_fw_reject_oob(
        &TborRsaVerifyReq {
            masked_key: aes.masked_key,
            ..req
        },
        &[message],
        TborStatus::InvalidKeyType,
    );
    ctx.session_close(session.session_id)
        .expect("close CO session");
}

/// Rejects a session-scoped RSA verification key from a replacement CO session.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_rejects_key_from_other_session() {
    let ctx = TestCtx::new();
    let session_a = finalized_co_session(&ctx);
    let (masked_key, private) = import_session_rsa(&ctx, session_a.session_id);
    let message = b"RSA verification across sessions";
    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());
    let signature = Signer::sign_vec(&mut signer, &private, message).expect("host sign");
    let req = TborRsaVerifyReq {
        session_id: session_a.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
        ..Default::default()
    };
    ctx.tbor_oob(&req, &[message])
        .expect("verify in originating session");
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
        &TborRsaVerifyReq {
            session_id: session_b.session_id,
            ..req
        },
        &[message],
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
    ctx.session_close(session_b.session_id)
        .expect("close replacement CO session");
}

/// Runs the message-size boundary with an independently generated host signature.
fn check_rsa_verify_message_limit(message_len: usize, reject: bool) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, private, _) = import_rsa(&ctx, session.session_id, 256, true);
    let message: Vec<u8> = (0..message_len).map(|index| (index % 251) as u8).collect();

    for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
        let mut signer = if padding == RSA_PADDING_PSS {
            RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32)
        } else {
            RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256())
        };
        let signature = Signer::sign_vec(&mut signer, &private, &message)
            .expect("host signs complete boundary message");
        let req = TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding,
            hash_algo: RSA_HASH_SHA256,
            salt_len: (padding == RSA_PADDING_PSS).then_some(32),
            message_index: 0,
            message_len: message_len as u16,
            signature: rev(&signature),
        };
        if reject {
            // Supply the complete OOB item so the message cap, not a length
            // mismatch or a bad signature, is the reason for rejection.
            ctx.expect_fw_reject_oob(&req, &[message.as_slice()], TborStatus::InvalidArg);
        } else {
            ctx.tbor_oob(&req, &[message.as_slice()])
                .expect("8192-byte message verifies");
        }
    }
    ctx.session_close(session.session_id)
        .expect("close CO session");
}

/// Accepts the inclusive maximum raw message length for both RSA paddings.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_accepts_message_8192() {
    check_rsa_verify_message_limit(8192, false);
}

/// Rejects a complete raw message one byte above the maximum for both paddings.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_rejects_message_8193() {
    check_rsa_verify_message_limit(8193, true);
}

/// Checks one modulus/hash-specific PSS limit for both RSA private-key forms.
fn check_rsa_verify_pss_salt_limit(
    modulus_len: usize,
    hash_selector: u8,
    hash: HashAlgo,
    max_salt: usize,
    reject_overflow: bool,
) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let private = RsaPrivateKey::generate(modulus_len).expect("generate RSA key");
    let der = private.to_vec().expect("export RSA private key");
    let message = b"RSA verify hash-dependent PSS salt limit";
    let mut signer = RsaHashSignAlgo::with_pss_padding(hash, max_salt);
    let signature = Signer::sign_vec(&mut signer, &private, message)
        .expect("host PSS sign at exact maximum salt length");
    let wire_signature = rev(&signature);

    for class in [KEY_CLASS_RSA, KEY_CLASS_RSA_CRT] {
        let masked_key = unwrap_with_usage(
            &ctx,
            session.session_id,
            class,
            KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
            &der,
        )
        .masked_key;
        let mut req = TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key,
            padding: RSA_PADDING_PSS,
            hash_algo: hash_selector,
            salt_len: Some(max_salt as u16),
            message_index: 0,
            message_len: message.len() as u16,
            signature: wire_signature.clone(),
        };
        ctx.tbor_oob(&req, &[message]).unwrap_or_else(|error| {
            panic!(
                "maximum salt verification failed: modulus={modulus_len}, \
                 class={class}, hash={hash_selector}, salt={max_salt}: {error}"
            )
        });
        if reject_overflow {
            // Only the salt selector changes. A valid signature at the
            // boundary must not be accepted with an out-of-range salt.
            req.salt_len = Some((max_salt + 1) as u16);
            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
        }
    }
    ctx.session_close(session.session_id)
        .expect("close CO session");
}

/// Accepts the 222-byte maximum salt for RSA-2048/SHA-256.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_2048_sha256_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(256, RSA_HASH_SHA256, HashAlgo::sha256(), 222, false);
}

/// Rejects 223 bytes of salt (maximum 222) for RSA-2048/SHA-256.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_2048_sha256_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(256, RSA_HASH_SHA256, HashAlgo::sha256(), 222, true);
}

/// Accepts the 206-byte maximum salt for RSA-2048/SHA-384.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_2048_sha384_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(256, RSA_HASH_SHA384, HashAlgo::sha384(), 206, false);
}

/// Rejects 207 bytes of salt (maximum 206) for RSA-2048/SHA-384.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_2048_sha384_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(256, RSA_HASH_SHA384, HashAlgo::sha384(), 206, true);
}

/// Accepts the 190-byte maximum salt for RSA-2048/SHA-512.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_2048_sha512_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(256, RSA_HASH_SHA512, HashAlgo::sha512(), 190, false);
}

/// Rejects 191 bytes of salt (maximum 190) for RSA-2048/SHA-512.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_2048_sha512_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(256, RSA_HASH_SHA512, HashAlgo::sha512(), 190, true);
}

/// Accepts the 350-byte maximum salt for RSA-3072/SHA-256.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_3072_sha256_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(384, RSA_HASH_SHA256, HashAlgo::sha256(), 350, false);
}

/// Rejects 351 bytes of salt (maximum 350) for RSA-3072/SHA-256.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_3072_sha256_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(384, RSA_HASH_SHA256, HashAlgo::sha256(), 350, true);
}

/// Accepts the 334-byte maximum salt for RSA-3072/SHA-384.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_3072_sha384_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(384, RSA_HASH_SHA384, HashAlgo::sha384(), 334, false);
}

/// Rejects 335 bytes of salt (maximum 334) for RSA-3072/SHA-384.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_3072_sha384_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(384, RSA_HASH_SHA384, HashAlgo::sha384(), 334, true);
}

/// Accepts the 318-byte maximum salt for RSA-3072/SHA-512.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_3072_sha512_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(384, RSA_HASH_SHA512, HashAlgo::sha512(), 318, false);
}

/// Rejects 319 bytes of salt (maximum 318) for RSA-3072/SHA-512.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_3072_sha512_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(384, RSA_HASH_SHA512, HashAlgo::sha512(), 318, true);
}

/// Accepts the 478-byte maximum salt for RSA-4096/SHA-256.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_4096_sha256_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(512, RSA_HASH_SHA256, HashAlgo::sha256(), 478, false);
}

/// Rejects 479 bytes of salt (maximum 478) for RSA-4096/SHA-256.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_4096_sha256_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(512, RSA_HASH_SHA256, HashAlgo::sha256(), 478, true);
}

/// Accepts the 462-byte maximum salt for RSA-4096/SHA-384.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_4096_sha384_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(512, RSA_HASH_SHA384, HashAlgo::sha384(), 462, false);
}

/// Rejects 463 bytes of salt (maximum 462) for RSA-4096/SHA-384.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_4096_sha384_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(512, RSA_HASH_SHA384, HashAlgo::sha384(), 462, true);
}

/// Accepts the 446-byte maximum salt for RSA-4096/SHA-512.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_4096_sha512_accepts_max_salt() {
    check_rsa_verify_pss_salt_limit(512, RSA_HASH_SHA512, HashAlgo::sha512(), 446, false);
}

/// Rejects 447 bytes of salt (maximum 446) for RSA-4096/SHA-512.
#[test(api_rev_at_least(1, 1))]
fn rsa_verify_4096_sha512_rejects_max_salt_plus_one() {
    check_rsa_verify_pss_salt_limit(512, RSA_HASH_SHA512, HashAlgo::sha512(), 446, true);
}
