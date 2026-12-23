// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end tests for padded RSA with caller-held masked private keys.

use test_with_tracing::test;
use tsra_crypto::DecryptOp;
use tsra_crypto::EccCurve;
use tsra_crypto::EccPrivateKey;
use tsra_crypto::EncryptOp;
use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::Key;
use tsra_crypto::KeyGenerationOp;
use tsra_crypto::PrivateKey;
use tsra_crypto::RsaEncryptAlgo;
use tsra_crypto::RsaPrivateKey;
use tsra_crypto::RsaPublicKey;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::CO_PSK_ID;
use tsra_ddi_tbor_types::TborRsaEncryptDecryptReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::HASH_ALGO_SHA384;
use tsra_ddi_tbor_types::HASH_ALGO_SHA512;
use tsra_ddi_tbor_types::KEY_CLASS_ECC;
use tsra_ddi_tbor_types::KEY_CLASS_RSA;
use tsra_ddi_tbor_types::KEY_CLASS_RSA_CRT;
use tsra_ddi_tbor_types::KEY_USAGE_DECRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_ENCRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::KEY_USAGE_VERIFY;
use tsra_ddi_tbor_types::RSA_ENCRYPT_DECRYPT_OP_DECRYPT;
use tsra_ddi_tbor_types::RSA_ENCRYPT_DECRYPT_OP_ENCRYPT;
use tsra_ddi_tbor_types::RSA_ENCRYPT_PADDING_OAEP;
use tsra_ddi_tbor_types::RSA_ENCRYPT_PADDING_PKCS1V15;

use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap_with_usage;

fn import_rsa(
    ctx: &TestCtx,
    session_id: u16,
    modulus_len: usize,
    crt: bool,
    usage: u64,
) -> (Vec<u8>, RsaPrivateKey, RsaPublicKey) {
    let private = RsaPrivateKey::generate(modulus_len).expect("generate RSA key");
    let der = private.to_vec().expect("export private key");
    let class = if crt {
        KEY_CLASS_RSA_CRT
    } else {
        KEY_CLASS_RSA
    };
    let masked = unwrap_with_usage(ctx, session_id, class, usage, &der).masked_key;
    let public = private.public_key().expect("derive public key");
    (masked, private, public)
}

fn request(
    session_id: u16,
    masked_key: &[u8],
    op: u8,
    padding: u8,
    hash_algo: Option<u8>,
    label: &[u8],
    input: &[u8],
) -> TborRsaEncryptDecryptReq {
    TborRsaEncryptDecryptReq {
        session_id,
        op,
        padding,
        hash_algo,
        label: label.to_vec(),
        input: input.to_vec(),
        masked_key: masked_key.to_vec(),
    }
}

fn host_encrypt(
    public: &RsaPublicKey,
    padding: u8,
    hash: Option<HashAlgo>,
    label: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let mut ciphertext = vec![0u8; public.size()];
    let written = match padding {
        RSA_ENCRYPT_PADDING_PKCS1V15 => {
            let mut algorithm = RsaEncryptAlgo::with_pkcs1_padding();
            algorithm
                .encrypt(public, message, Some(&mut ciphertext))
                .expect("host PKCS#1 v1.5 encrypt")
        }
        RSA_ENCRYPT_PADDING_OAEP => {
            let mut algorithm =
                RsaEncryptAlgo::with_oaep_padding(hash.expect("OAEP hash"), Some(label));
            algorithm
                .encrypt(public, message, Some(&mut ciphertext))
                .expect("host OAEP encrypt")
        }
        _ => panic!("test requested unsupported padding"),
    };
    ciphertext.truncate(written);
    ciphertext
}

fn host_decrypt(
    private: &RsaPrivateKey,
    padding: u8,
    hash: Option<HashAlgo>,
    label: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut message = vec![0u8; private.size()];
    let written = match padding {
        RSA_ENCRYPT_PADDING_PKCS1V15 => {
            let mut algorithm = RsaEncryptAlgo::with_pkcs1_padding();
            algorithm
                .decrypt(private, ciphertext, Some(&mut message))
                .expect("host PKCS#1 v1.5 decrypt")
        }
        RSA_ENCRYPT_PADDING_OAEP => {
            let mut algorithm =
                RsaEncryptAlgo::with_oaep_padding(hash.expect("OAEP hash"), Some(label));
            algorithm
                .decrypt(private, ciphertext, Some(&mut message))
                .expect("host OAEP decrypt")
        }
        _ => panic!("test requested unsupported padding"),
    };
    message.truncate(written);
    message
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_pkcs1_independent_interop_all_sizes_and_layouts() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message = [0x00, 0x11, 0x00, 0x83, 0xA7, 0x00, 0xFE];

    for modulus_len in [256, 384, 512] {
        for crt in [false, true] {
            let (masked, private, public) = import_rsa(
                &ctx,
                session.session_id,
                modulus_len,
                crt,
                KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
            );

            let encrypted = ctx
                .tbor(&request(
                    session.session_id,
                    &masked,
                    RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                    RSA_ENCRYPT_PADDING_PKCS1V15,
                    None,
                    &[],
                    &message,
                ))
                .expect("device PKCS#1 v1.5 encrypt");
            let host_ciphertext = dev_rev(&encrypted.output);
            assert_eq!(
                host_decrypt(
                    &private,
                    RSA_ENCRYPT_PADDING_PKCS1V15,
                    None,
                    &[],
                    &host_ciphertext,
                ),
                message,
            );

            let host_ciphertext =
                host_encrypt(&public, RSA_ENCRYPT_PADDING_PKCS1V15, None, &[], &message);
            let device_ciphertext = dev_rev(&host_ciphertext);
            let decrypted = ctx
                .tbor(&request(
                    session.session_id,
                    &masked,
                    RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                    RSA_ENCRYPT_PADDING_PKCS1V15,
                    None,
                    &[],
                    &device_ciphertext,
                ))
                .expect("device PKCS#1 v1.5 decrypt");
            assert_eq!(decrypted.output, message);
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_oaep_independent_interop_all_sizes_and_layouts() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    for modulus_len in [256, 384, 512] {
        for crt in [false, true] {
            let (masked, private, public) = import_rsa(
                &ctx,
                session.session_id,
                modulus_len,
                crt,
                KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
            );
            let max_len = modulus_len - 2 * 32 - 2;
            let message = (0..max_len)
                .map(|index| (index as u8).wrapping_mul(53))
                .collect::<Vec<_>>();
            let label = [0x00, 0xD4, 0x00, 0x27];
            let encrypted = ctx
                .tbor(&request(
                    session.session_id,
                    &masked,
                    RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HASH_ALGO_SHA256),
                    &label,
                    &message,
                ))
                .expect("device OAEP encrypt at maximum");
            assert_eq!(encrypted.output.len(), modulus_len);
            assert_eq!(
                host_decrypt(
                    &private,
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HashAlgo::sha256()),
                    &label,
                    &dev_rev(&encrypted.output),
                ),
                message,
            );

            let host_ciphertext = host_encrypt(
                &public,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(HashAlgo::sha256()),
                &label,
                &message,
            );
            let decrypted = ctx
                .tbor(&request(
                    session.session_id,
                    &masked,
                    RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HASH_ALGO_SHA256),
                    &label,
                    &dev_rev(&host_ciphertext),
                ))
                .expect("device decrypts host OAEP ciphertext");
            assert_eq!(decrypted.output, message);
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_oaep_hashes_labels_and_boundaries() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let hashes = [
        (HASH_ALGO_SHA256, HashAlgo::sha256(), 32),
        (HASH_ALGO_SHA384, HashAlgo::sha384(), 48),
        (HASH_ALGO_SHA512, HashAlgo::sha512(), 64),
    ];

    for (wire_hash, host_hash, digest_len) in hashes {
        let max_len = 256 - 2 * digest_len - 2;
        let message = (0..max_len)
            .map(|index| (index as u8).wrapping_mul(37))
            .collect::<Vec<_>>();
        let label = if wire_hash == HASH_ALGO_SHA512 {
            vec![0xA5; 256]
        } else {
            vec![0x00, 0x31, 0x00, wire_hash]
        };
        let encrypted = ctx
            .tbor(&request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(wire_hash),
                &label,
                &message,
            ))
            .expect("device OAEP encrypt at maximum");
        assert_eq!(
            host_decrypt(
                &private,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(host_hash.clone()),
                &label,
                &dev_rev(&encrypted.output),
            ),
            message,
        );

        let host_ciphertext = host_encrypt(
            &public,
            RSA_ENCRYPT_PADDING_OAEP,
            Some(host_hash.clone()),
            &label,
            &message,
        );
        let decrypted = ctx
            .tbor(&request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(wire_hash),
                &label,
                &dev_rev(&host_ciphertext),
            ))
            .expect("device OAEP decrypt");
        assert_eq!(decrypted.output, message);

        let too_long = vec![0x5C; max_len + 1];
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(wire_hash),
                &label,
                &too_long,
            ),
            TborStatus::InvalidArg,
        );
    }

    for (wire_hash, host_hash, label) in [
        (HASH_ALGO_SHA256, HashAlgo::sha256(), &[][..]),
        (HASH_ALGO_SHA512, HashAlgo::sha512(), &b"label"[..]),
    ] {
        let message = [];
        let ciphertext = host_encrypt(
            &public,
            RSA_ENCRYPT_PADDING_OAEP,
            Some(host_hash),
            label,
            &message,
        );
        let decrypted = ctx
            .tbor(&request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(wire_hash),
                label,
                &dev_rev(&ciphertext),
            ))
            .expect("device accepts valid empty plaintext");
        assert!(decrypted.output.is_empty());
    }
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_rejects_invalid_parameters_and_padding_then_recovers() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let input = [0x62, 0x00, 0x83];

    for (padding, hash, label) in [
        (RSA_ENCRYPT_PADDING_OAEP, None, &[][..]),
        (
            RSA_ENCRYPT_PADDING_PKCS1V15,
            Some(HASH_ALGO_SHA256),
            &[][..],
        ),
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, &b"not-empty"[..]),
    ] {
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                padding,
                hash,
                label,
                &input,
            ),
            TborStatus::InvalidArg,
        );
    }
    for (op, padding) in [
        (0, RSA_ENCRYPT_PADDING_PKCS1V15),
        (RSA_ENCRYPT_DECRYPT_OP_ENCRYPT, 0),
        (RSA_ENCRYPT_DECRYPT_OP_DECRYPT, 3),
    ] {
        ctx.expect_fw_reject(
            &request(session.session_id, &masked, op, padding, None, &[], &input),
            TborStatus::InvalidArg,
        );
    }

    let oaep_ciphertext = host_encrypt(
        &public,
        RSA_ENCRYPT_PADDING_OAEP,
        Some(HashAlgo::sha256()),
        b"right label",
        &input,
    );
    for (wire_hash, label) in [
        (HASH_ALGO_SHA256, &b"wrong label"[..]),
        (HASH_ALGO_SHA384, &b"right label"[..]),
    ] {
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(wire_hash),
                label,
                &dev_rev(&oaep_ciphertext),
            ),
            TborStatus::RsaDecryptFailed,
        );
    }

    let invalid_padding = vec![0x41; private.size()];
    let invalid_ciphertext = {
        let mut algorithm = RsaEncryptAlgo::with_no_padding();
        let mut ciphertext = vec![0; private.size()];
        algorithm
            .encrypt(&public, &invalid_padding, Some(&mut ciphertext))
            .expect("construct invalid encoded message");
        dev_rev(&ciphertext)
    };
    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &invalid_ciphertext,
        ),
        TborStatus::RsaDecryptFailed,
    );

    let wrong_lengths = [
        Vec::new(),
        vec![0x7D; private.size() - 1],
        vec![0x7D; private.size() + 1],
    ];
    for ciphertext in wrong_lengths {
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_PKCS1V15,
                None,
                &[],
                &ciphertext,
            ),
            TborStatus::InvalidArg,
        );
    }

    let valid_ciphertext = host_encrypt(&public, RSA_ENCRYPT_PADDING_PKCS1V15, None, &[], &input);
    let recovered = ctx
        .tbor(&request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &dev_rev(&valid_ciphertext),
        ))
        .expect("masked key remains reusable after rejection");
    assert_eq!(recovered.output, input);

    let mut tampered = masked.clone();
    let tag_offset = tampered.len() - 1;
    tampered[tag_offset] ^= 0x80;
    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &tampered,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &input,
        ),
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
    assert_eq!(
        ctx.tbor(&request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &input,
        ))
        .expect("valid key remains usable after envelope tampering")
        .output
        .len(),
        private.size(),
    );
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_signing_keys_are_not_encryption_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, _) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
    );
    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            b"message",
        ),
        TborStatus::InvalidPermissions,
    );
    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &[],
        ),
        TborStatus::InvalidPermissions,
    );
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_rejects_non_rsa_private_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let ecc = EccPrivateKey::from_curve(EccCurve::P256).expect("generate ECC key");
    let der = ecc.to_vec().expect("export ECC key");
    let masked = unwrap_with_usage(
        &ctx,
        session.session_id,
        KEY_CLASS_ECC,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        &der,
    )
    .masked_key;

    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            b"message",
        ),
        TborStatus::InvalidKeyType,
    );
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_default_psk_is_gated() {
    let ctx = TestCtx::new();
    let session = ctx
        .open_session(CO_PSK_ID, SessionSuite::EcdhP384)
        .expect("open default-PSK CO session");
    let placeholder_key = vec![0; 264];
    ctx.expect_fw_reject(
        &request(
            session.session_id(),
            &placeholder_key,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &[],
        ),
        TborStatus::DefaultPskMustRotate,
    );
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_closed_session_is_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, _) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    ctx.session_close(session.session_id)
        .expect("close CO session");
    ctx.expect_session_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            b"message",
        ),
        &DdiError::DdiStatus(DdiStatus::FileHandleNoExistingSession),
    );
}

#[test(api_rev_at_least(1, 1))]
fn rsa_encrypt_decrypt_pkcs1_plaintext_boundaries() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    for message in [Vec::new(), vec![0x00], vec![0x00; 245]] {
        let encrypted = ctx
            .tbor(&request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                RSA_ENCRYPT_PADDING_PKCS1V15,
                None,
                &[],
                &message,
            ))
            .expect("PKCS#1 v1.5 accepts plaintext through exact maximum");
        assert_eq!(
            host_decrypt(
                &private,
                RSA_ENCRYPT_PADDING_PKCS1V15,
                None,
                &[],
                &dev_rev(&encrypted.output),
            ),
            message,
        );
    }
    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &[0xA6; 246],
        ),
        TborStatus::InvalidArg,
    );

    let host_ciphertext = host_encrypt(&public, RSA_ENCRYPT_PADDING_PKCS1V15, None, &[], &[]);
    let decrypted = ctx
        .tbor(&request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &[],
            &dev_rev(&host_ciphertext),
        ))
        .expect("empty plaintext decrypts successfully");
    assert!(decrypted.output.is_empty());
}

// Check both directions against independent host operations, rather than
// relying only on a device-to-device round trip.
fn assert_padded_rsa_interop(
    ctx: &TestCtx,
    req: &TborRsaEncryptDecryptReq,
    private: &RsaPrivateKey,
    public: &RsaPublicKey,
    host_hash: Option<HashAlgo>,
) {
    let encrypted = ctx.tbor(req).expect("device encrypt");
    assert_eq!(encrypted.output.len(), public.size());
    assert_eq!(
        host_decrypt(
            private,
            req.padding,
            host_hash.clone(),
            &req.label,
            &dev_rev(&encrypted.output),
        ),
        req.input,
    );

    let ciphertext = host_encrypt(public, req.padding, host_hash, &req.label, &req.input);
    assert_eq!(ciphertext.len(), public.size());
    let decrypted = ctx
        .tbor(&request(
            req.session_id,
            &req.masked_key,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            req.padding,
            req.hash_algo,
            &req.label,
            &dev_rev(&ciphertext),
        ))
        .expect("device decrypts independent host ciphertext");
    assert_eq!(decrypted.output, req.input);
}

#[test]
fn rsa_encrypt_decrypt_extended_boundaries_all_sizes_and_layouts() {
    const PKCS1_PADDING_OVERHEAD: usize = 11;
    const OAEP_FIXED_OVERHEAD: usize = 2;
    const SHA256_DIGEST_LEN: usize = 32;
    const SHA384_DIGEST_LEN: usize = 48;
    const SHA512_DIGEST_LEN: usize = 64;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let label = [0x00, 0xFF, 0x37, 0x00];

    for modulus_len in [256, 384, 512] {
        for crt in [false, true] {
            let (masked, private, public) = import_rsa(
                &ctx,
                session.session_id,
                modulus_len,
                crt,
                KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
            );

            for (padding, wire_hash, host_hash, case_label, max_len) in [
                (
                    RSA_ENCRYPT_PADDING_PKCS1V15,
                    None,
                    None,
                    &[][..],
                    modulus_len - PKCS1_PADDING_OVERHEAD,
                ),
                (
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HASH_ALGO_SHA256),
                    Some(HashAlgo::sha256()),
                    &[][..],
                    modulus_len - 2 * SHA256_DIGEST_LEN - OAEP_FIXED_OVERHEAD,
                ),
                (
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HASH_ALGO_SHA384),
                    Some(HashAlgo::sha384()),
                    &label[..],
                    modulus_len - 2 * SHA384_DIGEST_LEN - OAEP_FIXED_OVERHEAD,
                ),
                (
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HASH_ALGO_SHA512),
                    Some(HashAlgo::sha512()),
                    &[][..],
                    modulus_len - 2 * SHA512_DIGEST_LEN - OAEP_FIXED_OVERHEAD,
                ),
            ] {
                for len in [max_len - 1, max_len] {
                    let message = (0..len)
                        .map(|index| (index as u8).wrapping_mul(37))
                        .collect::<Vec<_>>();
                    assert_padded_rsa_interop(
                        &ctx,
                        &request(
                            session.session_id,
                            &masked,
                            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                            padding,
                            wire_hash,
                            case_label,
                            &message,
                        ),
                        &private,
                        &public,
                        host_hash.clone(),
                    );
                }

                let too_long = vec![0xA5; max_len + 1];
                ctx.expect_fw_reject(
                    &request(
                        session.session_id,
                        &masked,
                        RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                        padding,
                        wire_hash,
                        case_label,
                        &too_long,
                    ),
                    TborStatus::InvalidArg,
                );
            }
        }
    }
}

#[test]
fn rsa_encrypt_decrypt_oaep_empty_and_single_byte_plaintexts() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );

    for (wire_hash, host_hash) in [
        (HASH_ALGO_SHA256, HashAlgo::sha256()),
        (HASH_ALGO_SHA384, HashAlgo::sha384()),
        (HASH_ALGO_SHA512, HashAlgo::sha512()),
    ] {
        for label in [&[][..], &b"\0binary\0label"[..]] {
            for message in [&[][..], &[0x00][..], &[0xFF][..]] {
                assert_padded_rsa_interop(
                    &ctx,
                    &request(
                        session.session_id,
                        &masked,
                        RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                        RSA_ENCRYPT_PADDING_OAEP,
                        Some(wire_hash),
                        label,
                        message,
                    ),
                    &private,
                    &public,
                    Some(host_hash.clone()),
                );
            }
        }
    }
}

#[test]
fn rsa_encrypt_decrypt_enforces_supported_key_usage_pairs() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let message: &[u8] = b"\0operation-specific usage\0";

    // Use the paired usage flags accepted by the existing RSA import tests.
    // At least one standalone usage configuration was rejected by UnwrapKey.
    let (encrypt_decrypt_key, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let (sign_verify_key, _, signing_public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
    );

    for (padding, wire_hash, host_hash, label) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, None, &[][..]),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            Some(HashAlgo::sha256()),
            &b"usage"[..],
        ),
    ] {
        // Use a correctly padded ciphertext for the signing key itself,
        // so the rejection must not depend on malformed input or a wrong key.
        let ciphertext = host_encrypt(&signing_public, padding, host_hash.clone(), label, message);
        assert_eq!(ciphertext.len(), signing_public.size());

        let device_ciphertext = dev_rev(&ciphertext);
        for (op, input) in [
            (RSA_ENCRYPT_DECRYPT_OP_ENCRYPT, message),
            (RSA_ENCRYPT_DECRYPT_OP_DECRYPT, device_ciphertext.as_slice()),
        ] {
            ctx.expect_fw_reject(
                &request(
                    session.session_id,
                    &sign_verify_key,
                    op,
                    padding,
                    wire_hash,
                    label,
                    input,
                ),
                TborStatus::InvalidPermissions,
            );
        }

        // The correctly authorized key must remain usable after rejection.
        assert_padded_rsa_interop(
            &ctx,
            &request(
                session.session_id,
                &encrypt_decrypt_key,
                RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                padding,
                wire_hash,
                label,
                message,
            ),
            &private,
            &public,
            host_hash,
        );
    }
}

#[test]
fn rsa_encrypt_decrypt_rejects_invalid_decrypt_parameters() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let message: &[u8] = b"valid ciphertext, invalid parameters";
    let pkcs_ciphertext = dev_rev(&host_encrypt(
        &public,
        RSA_ENCRYPT_PADDING_PKCS1V15,
        None,
        &[],
        message,
    ));
    let oaep_ciphertext = dev_rev(&host_encrypt(
        &public,
        RSA_ENCRYPT_PADDING_OAEP,
        Some(HashAlgo::sha256()),
        &[],
        message,
    ));

    for (padding, hash, label, ciphertext) in [
        (
            RSA_ENCRYPT_PADDING_OAEP,
            None,
            &[][..],
            oaep_ciphertext.as_slice(),
        ),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(u8::MAX),
            &[][..],
            oaep_ciphertext.as_slice(),
        ),
        (
            RSA_ENCRYPT_PADDING_PKCS1V15,
            Some(HASH_ALGO_SHA256),
            &[][..],
            pkcs_ciphertext.as_slice(),
        ),
        (
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            &b"unexpected label"[..],
            pkcs_ciphertext.as_slice(),
        ),
        (u8::MAX, None, &[][..], pkcs_ciphertext.as_slice()),
    ] {
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                hash,
                label,
                ciphertext,
            ),
            TborStatus::InvalidArg,
        );
    }

    ctx.expect_fw_reject(
        &request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
            RSA_ENCRYPT_PADDING_OAEP,
            Some(u8::MAX),
            &[],
            message,
        ),
        TborStatus::InvalidArg,
    );

    for (padding, hash, ciphertext) in [
        (
            RSA_ENCRYPT_PADDING_PKCS1V15,
            None,
            pkcs_ciphertext.as_slice(),
        ),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            oaep_ciphertext.as_slice(),
        ),
    ] {
        let recovered = ctx
            .tbor(&request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                hash,
                &[],
                ciphertext,
            ))
            .expect("valid parameters still work after rejection");
        assert_eq!(recovered.output.as_slice(), message);
    }
}

#[test]
fn rsa_encrypt_decrypt_oaep_rejects_wrong_ciphertext_lengths() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, public) = import_rsa(
        &ctx,
        session.session_id,
        384,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let message: &[u8] = b"OAEP ciphertext length validation";
    let label = b"length";
    let ciphertext = dev_rev(&host_encrypt(
        &public,
        RSA_ENCRYPT_PADDING_OAEP,
        Some(HashAlgo::sha384()),
        label,
        message,
    ));
    let modulus_len = public.size();
    assert_eq!(ciphertext.len(), modulus_len);
    let mut extended = ciphertext.clone();
    extended.push(0);

    for invalid in [
        &[][..],
        &ciphertext[..1],
        &ciphertext[..modulus_len - 1],
        extended.as_slice(),
    ] {
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(HASH_ALGO_SHA384),
                label,
                invalid,
            ),
            TborStatus::InvalidArg,
        );
    }

    let recovered = ctx
        .tbor(&request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA384),
            label,
            &ciphertext,
        ))
        .expect("correct ciphertext length remains accepted");
    assert_eq!(recovered.output.as_slice(), message);
}

#[test]
fn rsa_encrypt_decrypt_rejects_malformed_encoded_blocks() {
    const PKCS1_BLOCK_TYPE_ENCRYPTION: u8 = 0x02;
    const PKCS1_BLOCK_TYPE_SIGNING: u8 = 0x01;
    const PKCS1_MIN_PADDING_LEN: usize = 8;
    const PKCS1_HEADER_LEN: usize = 2;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let modulus_len = public.size();

    // Construct the encoded messages directly so the negative cases do not
    // depend on random corruption happening to produce invalid padding.
    let mut wrong_type = vec![0xFF; modulus_len];
    wrong_type[0] = 0;
    wrong_type[1] = PKCS1_BLOCK_TYPE_SIGNING;
    wrong_type[modulus_len - 2] = 0;
    wrong_type[modulus_len - 1] = 0xA5;

    let mut missing_separator = vec![0xA5; modulus_len];
    missing_separator[0] = 0;
    missing_separator[1] = PKCS1_BLOCK_TYPE_ENCRYPTION;

    let mut short_padding = missing_separator.clone();
    short_padding[PKCS1_HEADER_LEN + PKCS1_MIN_PADDING_LEN - 1] = 0;

    // OAEP requires the first encoded byte to be zero. Starting with 1 also
    // keeps the representative below any modulus of this exact bit length.
    let mut invalid_oaep = vec![0; modulus_len];
    invalid_oaep[0] = 1;

    for (padding, hash, encoded) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, wrong_type),
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, missing_separator),
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, short_padding),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            invalid_oaep,
        ),
    ] {
        let mut ciphertext = vec![0; modulus_len];
        let mut algorithm = RsaEncryptAlgo::with_no_padding();
        let written = algorithm
            .encrypt(&public, &encoded, Some(&mut ciphertext))
            .expect("construct ciphertext for malformed encoded message");
        assert_eq!(written, modulus_len);
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                hash,
                &[],
                &dev_rev(&ciphertext),
            ),
            TborStatus::RsaDecryptFailed,
        );
    }

    for (padding, wire_hash, host_hash) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, None),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            Some(HashAlgo::sha256()),
        ),
    ] {
        assert_padded_rsa_interop(
            &ctx,
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                padding,
                wire_hash,
                &[],
                b"recovery after invalid padding",
            ),
            &private,
            &public,
            host_hash,
        );
    }
}

#[test]
fn rsa_encrypt_decrypt_oaep_binds_all_label_bytes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let message: &[u8] = b"binary label binding";
    let label = b"a\0b";
    let ciphertext = dev_rev(&host_encrypt(
        &public,
        RSA_ENCRYPT_PADDING_OAEP,
        Some(HashAlgo::sha256()),
        label,
        message,
    ));

    for wrong_label in [
        &[][..],
        &b"a"[..],
        &b"a\0c"[..],
        &b"a\0b\0"[..],
        &b"a\0b\xFF"[..],
    ] {
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(HASH_ALGO_SHA256),
                wrong_label,
                &ciphertext,
            ),
            TborStatus::RsaDecryptFailed,
        );
    }
    let recovered = ctx
        .tbor(&request(
            session.session_id,
            &masked,
            RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            label,
            &ciphertext,
        ))
        .expect("exact binary label decrypts successfully");
    assert_eq!(recovered.output.as_slice(), message);
}

#[test]
fn rsa_encrypt_decrypt_oaep_rejects_ciphertext_from_another_key() {
    const MAX_ENCRYPT_ATTEMPTS: usize = 128;
    const MIN_FULL_LENGTH_MODULUS_MSB: u8 = 0x80;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_a, _, public_a) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let (masked_b, _, public_b) = import_rsa(
        &ctx,
        session.session_id,
        256,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let message: &[u8] = b"key isolation";
    let label = b"same label";

    for (correct_key, public, wrong_key) in [
        (&masked_a, &public_a, &masked_b),
        (&masked_b, &public_b, &masked_a),
    ] {
        // Choose a ciphertext below both full-length RSA moduli, so the
        // wrong key reaches OAEP validation rather than failing a range check.
        let ciphertext = (0..MAX_ENCRYPT_ATTEMPTS)
            .map(|_| {
                host_encrypt(
                    public,
                    RSA_ENCRYPT_PADDING_OAEP,
                    Some(HashAlgo::sha256()),
                    label,
                    message,
                )
            })
            .find(|ciphertext| ciphertext[0] < MIN_FULL_LENGTH_MODULUS_MSB)
            .expect("find OAEP ciphertext below both moduli");
        let ciphertext = dev_rev(&ciphertext);
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                wrong_key,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(HASH_ALGO_SHA256),
                label,
                &ciphertext,
            ),
            TborStatus::RsaDecryptFailed,
        );
        let recovered = ctx
            .tbor(&request(
                session.session_id,
                correct_key,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(HASH_ALGO_SHA256),
                label,
                &ciphertext,
            ))
            .expect("ciphertext decrypts only with matching key");
        assert_eq!(recovered.output.as_slice(), message);
    }
}

#[test]
fn rsa_encrypt_decrypt_repeated_encryption_uses_randomized_padding() {
    const ENCRYPTION_COUNT: usize = 3;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, private, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let message: &[u8] = b"\0same plaintext\0";

    for (padding, wire_hash, host_hash, label) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, None, &[][..]),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA512),
            Some(HashAlgo::sha512()),
            &b"same label"[..],
        ),
    ] {
        let mut seen = Vec::new();
        for _ in 0..ENCRYPTION_COUNT {
            let encrypted = ctx
                .tbor(&request(
                    session.session_id,
                    &masked,
                    RSA_ENCRYPT_DECRYPT_OP_ENCRYPT,
                    padding,
                    wire_hash,
                    label,
                    message,
                ))
                .expect("repeat encryption with same key and input");
            assert_eq!(encrypted.output.len(), public.size());
            assert!(
                !seen.contains(&encrypted.output),
                "repeated encryption reused a ciphertext"
            );
            assert_eq!(
                host_decrypt(
                    &private,
                    padding,
                    host_hash.clone(),
                    label,
                    &dev_rev(&encrypted.output),
                )
                .as_slice(),
                message,
            );
            let decrypted = ctx
                .tbor(&request(
                    session.session_id,
                    &masked,
                    RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                    padding,
                    wire_hash,
                    label,
                    &encrypted.output,
                ))
                .expect("device decrypts repeated randomized encryption");
            assert_eq!(decrypted.output.as_slice(), message);
            seen.push(encrypted.output);
        }
    }
}

#[test]
fn rsa_encrypt_decrypt_tampered_key_is_rejected_for_decryption() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        true,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let mut tampered = masked.clone();
    let tag_offset = tampered.len() - 1;
    tampered[tag_offset] ^= 0x80;
    let message: &[u8] = b"valid ciphertext with tampered key";

    for (padding, wire_hash, host_hash, label) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, None, &[][..]),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            Some(HashAlgo::sha256()),
            &b"tag validation"[..],
        ),
    ] {
        let ciphertext = dev_rev(&host_encrypt(&public, padding, host_hash, label, message));
        ctx.expect_fw_reject(
            &request(
                session.session_id,
                &tampered,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                wire_hash,
                label,
                &ciphertext,
            ),
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );
        let recovered = ctx
            .tbor(&request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                wire_hash,
                label,
                &ciphertext,
            ))
            .expect("original masked key remains valid after tag rejection");
        assert_eq!(recovered.output.as_slice(), message);
    }
}

#[test]
fn rsa_encrypt_decrypt_default_psk_decryption_is_gated() {
    const PLACEHOLDER_MASKED_KEY_LEN: usize = 264;
    const RSA_2048_MODULUS_LEN: usize = 256;

    let ctx = TestCtx::new();
    let session = ctx
        .open_session(CO_PSK_ID, SessionSuite::EcdhP384)
        .expect("open default-PSK CO session");
    let placeholder_key = vec![0; PLACEHOLDER_MASKED_KEY_LEN];
    let ciphertext = vec![0; RSA_2048_MODULUS_LEN];

    for (padding, hash) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None),
        (RSA_ENCRYPT_PADDING_OAEP, Some(HASH_ALGO_SHA256)),
    ] {
        ctx.expect_fw_reject(
            &request(
                session.session_id(),
                &placeholder_key,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                hash,
                &[],
                &ciphertext,
            ),
            TborStatus::DefaultPskMustRotate,
        );
    }
}

#[test]
fn rsa_encrypt_decrypt_closed_session_rejects_decryption() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked, _, public) = import_rsa(
        &ctx,
        session.session_id,
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let message: &[u8] = b"closed session";
    ctx.session_close(session.session_id)
        .expect("close CO session");

    for (padding, wire_hash, host_hash) in [
        (RSA_ENCRYPT_PADDING_PKCS1V15, None, None),
        (
            RSA_ENCRYPT_PADDING_OAEP,
            Some(HASH_ALGO_SHA256),
            Some(HashAlgo::sha256()),
        ),
    ] {
        let ciphertext = dev_rev(&host_encrypt(&public, padding, host_hash, &[], message));
        ctx.expect_session_reject(
            &request(
                session.session_id,
                &masked,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                padding,
                wire_hash,
                &[],
                &ciphertext,
            ),
            &DdiError::TborStatus(TborStatus::SessionNotFound),
        );
    }
}
