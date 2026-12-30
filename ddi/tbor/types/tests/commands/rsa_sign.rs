// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Interoperability tests for TBOR `RsaSign`.

use test_with_tracing::test;
use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::KeyGenerationOp;
use tsra_crypto::PrivateKey;
use tsra_crypto::RsaHashSignAlgo;
use tsra_crypto::RsaPrivateKey;
use tsra_crypto::RsaPublicKey;
use tsra_crypto::Signer;
use tsra_crypto::Verifier;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::TborRsaSignReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::KEY_CLASS_AES;
use tsra_ddi_tbor_types::KEY_CLASS_RSA;
use tsra_ddi_tbor_types::KEY_CLASS_RSA_CRT;
use tsra_ddi_tbor_types::KEY_USAGE_DECRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_ENCRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::KEY_USAGE_VERIFY;
use tsra_ddi_tbor_types::RSA_HASH_SHA256;
use tsra_ddi_tbor_types::RSA_PADDING_PKCS1_V15;
use tsra_ddi_tbor_types::RSA_PADDING_PSS;
use tsra_ddi_tbor_types::RSA_SIGN_MESSAGE_MAX_LEN;

use crate::commands::common::rev;
use crate::commands::common::unwrap_req;
use crate::commands::common::CO;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::get_unwrapping_key;
use crate::commands::unwrap_key::unwrap;
use crate::commands::unwrap_key::unwrap_with_usage;

pub(super) fn import_rsa(
    ctx: &TestCtx,
    session_id: u16,
    modulus_len: usize,
    crt: bool,
) -> (Vec<u8>, RsaPrivateKey, RsaPublicKey) {
    let private = RsaPrivateKey::generate(modulus_len).expect("generate RSA key");
    let public = private.public_key().expect("derive RSA public key");
    let der = private.to_vec().expect("export RSA private key");
    let class = if crt {
        KEY_CLASS_RSA_CRT
    } else {
        KEY_CLASS_RSA
    };
    let masked = unwrap_with_usage(
        ctx,
        session_id,
        class,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        &der,
    )
    .masked_key;
    (masked, private, public)
}

/// Imports an RSA key under Session scope (import_rsa uses Local scope).
/// Session scope is required for testing masked-key isolation across sessions.
pub(super) fn import_session_rsa(ctx: &TestCtx, session_id: u16) -> (Vec<u8>, RsaPrivateKey) {
    let private = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = private.to_vec().expect("export RSA private key");
    let hsm_pub = get_unwrapping_key(ctx, session_id);
    let mut req = unwrap_req(
        session_id,
        &hsm_pub,
        KEY_CLASS_RSA,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        &der,
    );
    req.scope = SCOPE_SESSION;
    let masked_key = ctx
        .tbor(&req)
        .expect("import session-scoped RSA key")
        .masked_key;
    (masked_key, private)
}

#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_cipher_only_keys() {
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
    ctx.expect_fw_reject(
        &TborRsaSignReq {
            session_id: session.session_id,
            masked_key,
            padding: RSA_PADDING_PKCS1_V15,
            hash_algo: RSA_HASH_SHA256,
            ..Default::default()
        },
        TborStatus::InvalidPermissions,
    );
}

/// Device PSS signing hashes the raw OOB bytes once and emits a signature
/// that an independent host implementation verifies over those same bytes.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_pss_sha256_hashes_raw_oob_message() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, true);
    let message = b"raw message\0with embedded zero";
    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(32),
        message_index: 0,
        message_len: message.len() as u16,
    };
    let signature = ctx.tbor_oob(&req, &[message]).expect("RsaSign").signature;
    let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);
    assert!(
        Verifier::verify(&mut algo, &public_key, message, &rev(&signature))
            .expect("reference PSS verify"),
    );
}

/// The device verifies a host-generated signature over raw bytes, using the
/// exact explicit PSS salt length from the request.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_device_accepts_host_pss_signature() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"host signed raw message";
    let mut signer = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);
    let signature = Signer::sign_vec(&mut signer, &private_key, message).expect("host PSS sign");
    let req = tsra_ddi_tbor_types::TborRsaVerifyReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(32),
        message_index: 0,
        message_len: message.len() as u16,
        signature: rev(&signature),
    };
    ctx.tbor_oob(&req, &[message])
        .expect("RsaVerify accepts host PSS signature");
}

/// Empty messages are hashed without an OOB descriptor.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_empty_message_needs_no_oob_descriptor() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(0),
        message_index: 0,
        message_len: 0,
    };
    let signature = ctx
        .tbor_oob(&req, &[])
        .expect("empty-message RsaSign")
        .signature;
    let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 0);
    assert!(
        Verifier::verify(&mut algo, &public_key, &[], &rev(&signature))
            .expect("reference empty-message verify"),
    );
}

#[test(api_rev_at_least(1, 1))]
fn rsa_sign_accepts_rfc_maximum_pss_salt() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"maximum PSS salt";
    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(222),
        message_index: 0,
        message_len: message.len() as u16,
    };
    let signature = ctx
        .tbor_oob(&req, &[message])
        .expect("maximum-salt RsaSign")
        .signature;
    let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 222);
    assert!(
        Verifier::verify(&mut algo, &public_key, message, &rev(&signature))
            .expect("reference maximum-salt verify"),
    );
}

/// Chunking preserves the exact raw byte stream through SHA padding and the
/// final short DMA chunk, including the inclusive 8192-byte maximum.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_hash_chunk_and_padding_boundaries() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    for len in [
        55, 56, 63, 64, 65, 1023, 1024, 1025, 4095, 4096, 4097, 8191, 8192,
    ] {
        let message: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let req = TborRsaSignReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding: RSA_PADDING_PSS,
            hash_algo: RSA_HASH_SHA256,
            salt_len: Some(32),
            message_index: 0,
            message_len: len as u16,
        };
        let oob = if message.is_empty() {
            Vec::new()
        } else {
            vec![message.as_slice()]
        };
        let signature = ctx
            .tbor_oob(&req, &oob)
            .expect("boundary RsaSign")
            .signature;
        let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);
        assert!(
            Verifier::verify(&mut algo, &public_key, &message, &rev(&signature))
                .expect("reference boundary verify"),
            "device hashed exactly {len} bytes",
        );
        let verify = tsra_ddi_tbor_types::TborRsaVerifyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding: RSA_PADDING_PSS,
            hash_algo: RSA_HASH_SHA256,
            salt_len: Some(32),
            message_index: 0,
            message_len: len as u16,
            signature,
        };
        ctx.tbor_oob(&verify, &oob)
            .expect("boundary RsaVerify hashes the same raw OOB bytes");
    }
}

#[test(api_rev_at_least(1, 1))]
fn rsa_sign_supports_all_key_sizes_forms_hashes_and_paddings() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = &[0xA7u8; RSA_SIGN_MESSAGE_MAX_LEN][..];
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
            let (masked_key, _, public_key) =
                import_rsa(&ctx, session.session_id, modulus_len, crt);
            for (hash_selector, hash, digest_len) in &hashes {
                for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
                    let salt_len = (padding == RSA_PADDING_PSS).then_some(*digest_len as u16);
                    let req = TborRsaSignReq {
                        session_id: session.session_id,
                        masked_key: masked_key.clone(),
                        padding,
                        hash_algo: *hash_selector,
                        salt_len,
                        message_index: 0,
                        message_len: message.len() as u16,
                    };
                    let signature = ctx
                        .tbor_oob(&req, &[message])
                        .expect("matrix RsaSign")
                        .signature;
                    let mut algo = if padding == RSA_PADDING_PSS {
                        RsaHashSignAlgo::with_pss_padding(hash.clone(), *digest_len)
                    } else {
                        RsaHashSignAlgo::with_pkcs1_padding(hash.clone())
                    };
                    assert!(
                        Verifier::verify(&mut algo, &public_key, message, &rev(&signature))
                            .expect("reference matrix verify"),
                        "signature verifies for {modulus_len}-byte key, CRT={crt}, hash={hash_selector}, padding={padding}",
                    );
                    let verify = tsra_ddi_tbor_types::TborRsaVerifyReq {
                        session_id: session.session_id,
                        masked_key: masked_key.clone(),
                        padding,
                        hash_algo: *hash_selector,
                        salt_len,
                        message_index: 0,
                        message_len: message.len() as u16,
                        signature,
                    };
                    ctx.tbor_oob(&verify, &[message])
                        .expect("maximum-message RsaVerify fits the existing IO heap");
                }
            }
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_missing_mismatched_and_oversized_oob_messages() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"oob";
    let request = |message_len, message_index| TborRsaSignReq {
        session_id: session.session_id,
        masked_key: masked_key.clone(),
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(32),
        message_index,
        message_len,
    };

    ctx.expect_fw_reject_oob(&request(1, 0), &[], TborStatus::InvalidArg);
    ctx.expect_fw_reject_oob(&request(2, 0), &[message], TborStatus::InvalidArg);
    ctx.expect_fw_reject_oob(&request(4, 0), &[message], TborStatus::InvalidArg);
    ctx.expect_fw_reject_oob(&request(3, 1), &[message], TborStatus::InvalidArg);

    let oversized = vec![0xA5; RSA_SIGN_MESSAGE_MAX_LEN + 1];
    ctx.expect_fw_reject_oob(
        &request(oversized.len() as u16, 0),
        &[&oversized],
        TborStatus::InvalidArg,
    );
}

/// Rejects unsupported RSA padding selectors.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_invalid_padding() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"invalid padding";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: 0xFF,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: message.len() as u16,
    };

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
}

/// Rejects unsupported RSA hash algorithm selectors.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_invalid_hash_algorithm() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"invalid hash";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: 0xFF,
        salt_len: None,
        message_index: 0,
        message_len: message.len() as u16,
    };

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
}

/// Rejects PSS salt lengths exceeding the RSA encoding limit.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_oversized_pss_salt() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"oversized salt";

    for salt_len in [223, 224, 255, 256, u16::MAX] {
        let req = TborRsaSignReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding: RSA_PADDING_PSS,
            hash_algo: RSA_HASH_SHA256,
            salt_len: Some(salt_len),
            message_index: 0,
            message_len: message.len() as u16,
        };

        ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
    }
}

/// Rejects an empty masked RSA key.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_empty_masked_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = b"empty key";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key: Vec::new(),
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: message.len() as u16,
    };

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
}

/// Rejects truncated masked keys in both RSA key forms.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_truncated_masked_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = b"truncated masked key";

    for crt in [false, true] {
        let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, crt);

        for removed in [1, 2, 4, 8, 16] {
            if masked_key.len() <= removed {
                continue;
            }

            let truncated = masked_key[..masked_key.len() - removed].to_vec();

            let req = TborRsaSignReq {
                session_id: session.session_id,
                masked_key: truncated,
                padding: RSA_PADDING_PKCS1_V15,
                hash_algo: RSA_HASH_SHA256,
                salt_len: None,
                message_index: 0,
                message_len: message.len() as u16,
            };

            // A partial block fails framing; removal of a whole block
            // preserves framing but invalidates the GCM tag.
            let expected = if removed == 16 {
                TborStatus::AesGcmDecryptTagDoesNotMatch
            } else {
                TborStatus::MaskedKeyDecodeFailed
            };
            ctx.expect_fw_reject_oob(&req, &[message], expected);
        }
    }
}

/// Rejects masked RSA keys with corrupted bytes.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_tampered_masked_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = b"tampered masked key";

    for crt in [false, true] {
        let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, crt);

        for offset in [
            0,
            masked_key.len() / 4,
            masked_key.len() / 2,
            masked_key.len() - 1,
        ] {
            let mut tampered = masked_key.clone();
            tampered[offset] ^= 0x01;

            let req = TborRsaSignReq {
                session_id: session.session_id,
                masked_key: tampered,
                padding: RSA_PADDING_PKCS1_V15,
                hash_algo: RSA_HASH_SHA256,
                salt_len: None,
                message_index: 0,
                message_len: message.len() as u16,
            };

            let expected = if offset == 0 {
                TborStatus::InvalidArg
            } else {
                TborStatus::AesGcmDecryptTagDoesNotMatch
            };
            ctx.expect_fw_reject_oob(&req, &[message], expected);
        }
    }
}

/// Rejects signing requests with an invalid session ID.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_invalid_session_id() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, _) = import_rsa(&ctx, session.session_id, 256, false);
    assert_ne!(session.session_id, u16::MAX);

    let req = TborRsaSignReq {
        session_id: u16::MAX,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: 0,
    };

    ctx.expect_session_reject(
        &req,
        &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
    );
}

/// Signs the message selected by a non-zero OOB descriptor index.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_accepts_nonzero_message_index() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);

    let decoy = b"wrong message";
    let message = b"right message";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 1,
        message_len: message.len() as u16,
    };

    let signature = ctx
        .tbor_oob(&req, &[decoy, message])
        .expect("non-zero OOB index RsaSign")
        .signature;

    let mut algo = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    assert!(
        Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
            .expect("selected message verify"),
    );
}

/// Signs empty messages using PKCS1 v1.5 without an OOB descriptor.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_pkcs1_accepts_empty_message() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: 0,
    };

    let signature = ctx
        .tbor_oob(&req, &[])
        .expect("empty PKCS1 RsaSign")
        .signature;

    let mut algo = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    assert!(
        Verifier::verify(&mut algo, &public_key, &[], &rev(&signature),)
            .expect("empty message verify"),
    );
}

/// Produces identical PKCS1 signatures for repeated signing requests.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_pkcs1_is_deterministic() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"deterministic PKCS1 signature";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: message.len() as u16,
    };

    let first = ctx
        .tbor_oob(&req, &[message])
        .expect("first RsaSign")
        .signature;

    let second = ctx
        .tbor_oob(&req, &[message])
        .expect("second RsaSign")
        .signature;

    assert_eq!(first, second);

    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    let expected =
        Signer::sign_vec(&mut signer, &private_key, message).expect("reference PKCS1 sign");

    assert_eq!(rev(&first), expected);
}

/// Produces identical PSS signatures when the salt length is zero.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_pss_zero_salt_is_deterministic() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, private_key, _) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"deterministic zero-salt PSS";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(0),
        message_index: 0,
        message_len: message.len() as u16,
    };

    let first = ctx
        .tbor_oob(&req, &[message])
        .expect("first zero-salt RsaSign")
        .signature;

    let second = ctx
        .tbor_oob(&req, &[message])
        .expect("second zero-salt RsaSign")
        .signature;

    assert_eq!(first, second);

    let mut signer = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 0);

    let expected =
        Signer::sign_vec(&mut signer, &private_key, message).expect("reference zero-salt PSS sign");

    assert_eq!(rev(&first), expected);
}

/// Produces distinct valid PSS signatures when random salts are used.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_pss_nonzero_salt_is_randomized() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"randomized PSS signature";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(32),
        message_index: 0,
        message_len: message.len() as u16,
    };

    let mut signatures = Vec::new();

    for _ in 0..4 {
        let signature = ctx
            .tbor_oob(&req, &[message])
            .expect("randomized PSS RsaSign")
            .signature;

        let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);

        assert!(
            Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
                .expect("randomized PSS verify"),
        );

        assert!(
            !signatures.contains(&signature),
            "PSS signature reused a random salt",
        );

        signatures.push(signature);
    }
}

/// Accepts valid PSS salt lengths across both encoding boundaries.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_pss_salt_length_boundaries() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"PSS salt boundaries";

    for salt_len in [0u16, 1, 2, 31, 32, 33, 64, 128, 221, 222] {
        let req = TborRsaSignReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding: RSA_PADDING_PSS,
            hash_algo: RSA_HASH_SHA256,
            salt_len: Some(salt_len),
            message_index: 0,
            message_len: message.len() as u16,
        };

        let signature = ctx
            .tbor_oob(&req, &[message])
            .expect("PSS salt boundary RsaSign")
            .signature;

        let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), salt_len as usize);

        assert!(
            Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
                .expect("PSS salt boundary verify"),
            "verification failed: salt_len={salt_len}",
        );
    }
}

/// Verifies that RSA signatures have the same length as the modulus.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_signature_length_matches_modulus() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = b"RSA signature length";

    for modulus_len in [256, 384, 512] {
        for crt in [false, true] {
            let (masked_key, _, _) = import_rsa(&ctx, session.session_id, modulus_len, crt);

            for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
                let req = TborRsaSignReq {
                    session_id: session.session_id,
                    masked_key: masked_key.clone(),
                    padding,
                    hash_algo: RSA_HASH_SHA256,
                    salt_len: (padding == RSA_PADDING_PSS).then_some(32),
                    message_index: 0,
                    message_len: message.len() as u16,
                };

                let signature = ctx
                    .tbor_oob(&req, &[message])
                    .expect("signature length RsaSign")
                    .signature;

                assert_eq!(signature.len(), modulus_len, "CRT={crt}, padding={padding}",);
            }
        }
    }
}

/// Rejects verification of a device signature against a modified message.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_signature_is_bound_to_original_message() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"original message";

    for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
        let req = TborRsaSignReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
            padding,
            hash_algo: RSA_HASH_SHA256,
            salt_len: (padding == RSA_PADDING_PSS).then_some(32),
            message_index: 0,
            message_len: message.len() as u16,
        };

        let signature = ctx
            .tbor_oob(&req, &[message])
            .expect("message binding RsaSign")
            .signature;

        let mut modified = message.to_vec();
        modified[0] ^= 0x01;

        let mut algo = if padding == RSA_PADDING_PSS {
            RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32)
        } else {
            RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256())
        };

        assert!(
            Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
                .expect("original message verify"),
        );

        assert!(
            !matches!(
                Verifier::verify(&mut algo, &public_key, &modified, &rev(&signature),),
                Ok(true)
            ),
            "modified message accepted: padding={padding}",
        );
    }
}

/// Rejects verification of an RSA signature using an unrelated public key.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_signature_is_bound_to_original_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);

    let other_private = RsaPrivateKey::generate(256).expect("generate unrelated key");
    let other_public = other_private
        .public_key()
        .expect("derive unrelated public key");

    let message = b"RSA key binding";

    let req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        salt_len: None,
        message_index: 0,
        message_len: message.len() as u16,
    };

    let signature = ctx
        .tbor_oob(&req, &[message])
        .expect("key binding RsaSign")
        .signature;

    let mut algo = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());

    assert!(
        Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
            .expect("original public key verify"),
    );

    assert!(
        !matches!(
            Verifier::verify(&mut algo, &other_public, message, &rev(&signature),),
            Ok(true)
        ),
        "signature verified with an unrelated public key",
    );
}

/// Preserves valid signing operations after a rejected request.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_recovers_after_invalid_request() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, 256, false);
    let message = b"recovery after invalid request";

    let mut req = TborRsaSignReq {
        session_id: session.session_id,
        masked_key,
        padding: RSA_PADDING_PSS,
        hash_algo: RSA_HASH_SHA256,
        salt_len: Some(223),
        message_index: 0,
        message_len: message.len() as u16,
    };

    ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);

    req.salt_len = Some(32);

    let signature = ctx
        .tbor_oob(&req, &[message])
        .expect("RsaSign after rejected request")
        .signature;

    let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);

    assert!(
        Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
            .expect("recovery signature verify"),
    );
}

/// Rejects signing with cipher-only RSA keys across both key forms and paddings.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_cipher_only_keys_all_forms_and_paddings() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let private = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = private.to_vec().expect("export RSA private key");
    let message = b"cipher-only RSA key";

    for class in [KEY_CLASS_RSA, KEY_CLASS_RSA_CRT] {
        let masked_key = unwrap_with_usage(
            &ctx,
            session.session_id,
            class,
            KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
            &der,
        )
        .masked_key;

        for padding in [RSA_PADDING_PKCS1_V15, RSA_PADDING_PSS] {
            let req = TborRsaSignReq {
                session_id: session.session_id,
                masked_key: masked_key.clone(),
                padding,
                hash_algo: RSA_HASH_SHA256,
                salt_len: (padding == RSA_PADDING_PSS).then_some(32),
                message_index: 0,
                message_len: message.len() as u16,
            };

            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidPermissions);
        }
    }
}

/// Enforces the hash-dependent maximum PSS salt length across RSA key sizes.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_enforces_hash_dependent_pss_salt_limits() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = b"hash-dependent PSS salt limit";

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
        let (masked_key, _, public_key) = import_rsa(&ctx, session.session_id, modulus_len, false);

        for (hash_selector, hash, digest_len) in &hashes {
            let max_salt = modulus_len - *digest_len - 2;

            let mut req = TborRsaSignReq {
                session_id: session.session_id,
                masked_key: masked_key.clone(),
                padding: RSA_PADDING_PSS,
                hash_algo: *hash_selector,
                salt_len: Some(max_salt as u16),
                message_index: 0,
                message_len: message.len() as u16,
            };

            let signature = ctx
                .tbor_oob(&req, &[message])
                .expect("maximum PSS salt RsaSign")
                .signature;

            let mut algo = RsaHashSignAlgo::with_pss_padding(hash.clone(), max_salt);

            assert!(
                Verifier::verify(&mut algo, &public_key, message, &rev(&signature),)
                    .expect("maximum PSS salt verify"),
                "modulus={modulus_len}, hash={hash_selector}, salt={max_salt}",
            );

            req.salt_len = Some((max_salt + 1) as u16);

            ctx.expect_fw_reject_oob(&req, &[message], TborStatus::InvalidArg);
        }
    }
}

/// Rejects an authenticated AES key when supplied to RsaSign.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_wrong_key_class() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let aes = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x54; 32]);

    ctx.expect_fw_reject(
        &TborRsaSignReq {
            session_id: session.session_id,
            masked_key: aes.masked_key,
            padding: RSA_PADDING_PKCS1_V15,
            hash_algo: RSA_HASH_SHA256,
            ..Default::default()
        },
        TborStatus::InvalidKeyType,
    );
    ctx.session_close(session.session_id)
        .expect("close CO session");
}

/// Rejects a session-scoped RSA key from a replacement CO session.
#[test(api_rev_at_least(1, 1))]
fn rsa_sign_rejects_key_from_other_session() {
    let ctx = TestCtx::new();
    let session_a = finalized_co_session(&ctx);
    let (masked_key, _) = import_session_rsa(&ctx, session_a.session_id);
    let message = b"RSA signing across sessions";
    let req = TborRsaSignReq {
        session_id: session_a.session_id,
        masked_key,
        padding: RSA_PADDING_PKCS1_V15,
        hash_algo: RSA_HASH_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
        salt_len: None,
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
        &TborRsaSignReq {
            session_id: session_b.session_id,
            ..req
        },
        &[message],
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
    ctx.session_close(session_b.session_id)
        .expect("close replacement CO session");
}
