// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NSSR rows for in-session key and crypto opcodes.
//!
//! Keys are created before the reset under the `Local` scope, so the
//! recovered checkpoint shows that replaying `local_mk_backup` restores
//! them. Deterministic outputs (digests, MACs, derived keys, raw RSA,
//! plaintexts) must match their pre-reset values, signatures must verify
//! under the pre-reset public key, and masked keys and secrets are
//! compared through the ciphertext of a fixed block.

use std::thread;
use std::time::Duration;
use std::time::Instant;

use tsra_crypto::HashAlgo;
use tsra_crypto::Hasher;
use tsra_crypto::RsaHashSignAlgo;
use tsra_crypto::RsaSignAlgo;
use tsra_crypto::Signer;
use tsra_crypto::Verifier;
use tsra_ddi_interface::DdiError;
use tsra_ddi_interface::DdiResult;
use tsra_ddi_interface::TborOobItem;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::pqc::ML_DSA_44;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_512;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::TborAesEncryptDecryptReq;
use tsra_ddi_tbor_types::TborAesGenerateKeyReq;
use tsra_ddi_tbor_types::TborConcatKdfDeriveReq;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborEccGenerateKeyResp;
use tsra_ddi_tbor_types::TborEccVerifyReq;
use tsra_ddi_tbor_types::TborEcdhDeriveReq;
use tsra_ddi_tbor_types::TborEcdsaSignReq;
use tsra_ddi_tbor_types::TborEcdsaVerifyReq;
use tsra_ddi_tbor_types::TborGetPublicKeyReq;
use tsra_ddi_tbor_types::TborGetUnwrappingKeyReq;
use tsra_ddi_tbor_types::TborHashReq;
use tsra_ddi_tbor_types::TborHkdfDeriveReq;
use tsra_ddi_tbor_types::TborHmacGenerateKeyReq;
use tsra_ddi_tbor_types::TborHmacReq;
use tsra_ddi_tbor_types::TborKeyReportReq;
use tsra_ddi_tbor_types::TborMlDsaGenerateKeyReq;
use tsra_ddi_tbor_types::TborMlDsaGenerateKeyResp;
use tsra_ddi_tbor_types::TborMlDsaSignReq;
use tsra_ddi_tbor_types::TborMlDsaVerifyReq;
use tsra_ddi_tbor_types::TborMlKemDecapsulateReq;
use tsra_ddi_tbor_types::TborMlKemEncapsulateReq;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyReq;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyResp;
use tsra_ddi_tbor_types::TborRsaModExpReq;
use tsra_ddi_tbor_types::TborRsaSignReq;
use tsra_ddi_tbor_types::TborRsaVerifyReq;
use tsra_ddi_tbor_types::TborSdSealingKeyGenReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::TborUnwrapKeyReq;
use tsra_ddi_tbor_types::TborVerifyKeyReq;
use tsra_ddi_tbor_types::AES_KEY_SIZE_256;
use tsra_ddi_tbor_types::AES_MODE_CBC;
use tsra_ddi_tbor_types::AES_OP_DECRYPT;
use tsra_ddi_tbor_types::AES_OP_ENCRYPT;
use tsra_ddi_tbor_types::CONCAT_KDF_ALG_X963;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::GCM_IV_LEN;
use tsra_ddi_tbor_types::GCM_TAG_LEN;
use tsra_ddi_tbor_types::HASH_ALGO_SHA256;
use tsra_ddi_tbor_types::HMAC_HASH_SHA256;
use tsra_ddi_tbor_types::KDF_KEY_TYPE_AES256;
use tsra_ddi_tbor_types::KEY_CLASS_AES;
use tsra_ddi_tbor_types::KEY_REPORT_DATA_LEN;
use tsra_ddi_tbor_types::KEY_USAGE_DECRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_DERIVE;
use tsra_ddi_tbor_types::KEY_USAGE_ENCRYPT;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::MLDSA_HEDGE_PREFERRED;
use tsra_ddi_tbor_types::MLDSA_MU_LEN;
use tsra_ddi_tbor_types::RSA_ENCRYPT_DECRYPT_OP_DECRYPT;
use tsra_ddi_tbor_types::RSA_ENCRYPT_PADDING_OAEP;
use tsra_ddi_tbor_types::RSA_HASH_SHA256;
use tsra_ddi_tbor_types::RSA_OP_SIGN;
use tsra_ddi_tbor_types::RSA_PADDING_PKCS1_V15;
use tsra_ddi_tbor_types::RSA_PADDING_PSS;

use super::assert_in_session_contract;
use super::expect_status;
use super::World;
use crate::commands::aes_gcm_encrypt_decrypt::req as gcm_req;
use crate::commands::aes_generate_key::generate_key;
use crate::commands::aes_xts_encrypt_decrypt::req as xts_req;
use crate::commands::aes_xts_generate_key::generate_xts_key;
use crate::commands::aes_xts_generate_key::generate_xts_key_req;
use crate::commands::common::assert_derive_only_secret;
use crate::commands::common::curve_coord_len;
use crate::commands::common::derive;
use crate::commands::common::rev;
use crate::commands::common::rsa_aes_wrap;
use crate::commands::common::sign;
use crate::commands::common::sign_req;
use crate::commands::common::test_integer;
use crate::commands::common::verify_wire_ecdsa;
use crate::commands::common::SCOPE_EPHEMERAL;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::ecc_verify::packed_input;
use crate::commands::key_report::verify_key_report;
use crate::commands::rsa_encrypt_decrypt;
use crate::commands::rsa_sign;
use crate::commands::unwrap_key::get_unwrapping_key;

const BLOCK: [u8; 32] = [0x3C; 32];
const IV: [u8; 16] = [0x11; 16];
const GCM_IV: [u8; GCM_IV_LEN] = [0x22; GCM_IV_LEN];
const XTS_TWEAK: u64 = 7;
const MSG: &[u8] = b"nssr message";
/// A non-palindrome SHA-256-sized digest, so a byte-order slip shows.
const DIGEST: [u8; 32] = {
    let mut digest = [0u8; 32];
    let mut i = 0;
    while i < digest.len() {
        digest[i] = 0x5A ^ i as u8;
        i += 1;
    }
    digest
};

/// Records the first value and asserts every later one matches it.
#[track_caller]
fn same_as_before(first: &mut Option<Vec<u8>>, value: Vec<u8>, what: &str) {
    match first {
        None => *first = Some(value),
        Some(expected) => assert_eq!(&value, expected, "{what} must match its pre-NSSR value"),
    }
}

fn aes_cbc(
    ctx: &TestCtx,
    session_id: u16,
    masked_key: &[u8],
    op: u8,
    msg: &[u8],
) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborAesEncryptDecryptReq {
            session_id,
            op,
            mode: AES_MODE_CBC,
            iv: IV.to_vec(),
            msg: msg.to_vec(),
            masked_key: masked_key.to_vec(),
        })?
        .msg)
}

/// Identifies the key behind a masked AES key: AES-CBC of a fixed block.
pub(super) fn aes_fingerprint(
    ctx: &TestCtx,
    session_id: u16,
    masked_key: &[u8],
) -> DdiResult<Vec<u8>> {
    aes_cbc(ctx, session_id, masked_key, AES_OP_ENCRYPT, &BLOCK)
}

fn hkdf_aes(ctx: &TestCtx, session_id: u16, masked_secret: Vec<u8>) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborHkdfDeriveReq {
            session_id,
            scope: SCOPE_LOCAL,
            hash_algo: HASH_ALGO_SHA256,
            key_type: KDF_KEY_TYPE_AES256,
            key_length: 0,
            masked_secret,
            salt: Vec::new(),
            info: b"nssr".to_vec(),
            key_label: Vec::new(),
        })?
        .masked_key)
}

/// Identifies the secret behind a masked shared secret through an
/// HKDF-derived AES key.
fn secret_fingerprint(
    ctx: &TestCtx,
    session_id: u16,
    masked_secret: Vec<u8>,
) -> DdiResult<Vec<u8>> {
    let key = hkdf_aes(ctx, session_id, masked_secret)?;
    aes_fingerprint(ctx, session_id, &key)
}

fn ecc_key(w: &World, usage: u64) -> TborEccGenerateKeyResp {
    w.ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: w.sid(),
            scope: SCOPE_LOCAL,
            curve: ECC_CURVE_P256,
            key_usage: usage,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey")
}

fn ecdh_secret(
    ctx: &TestCtx,
    session_id: u16,
    local: &TborEccGenerateKeyResp,
    peer_pub: &[u8],
) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborEcdhDeriveReq {
            session_id,
            scope: SCOPE_LOCAL,
            masked_key: local.masked_key.clone(),
            peer_pub_key: peer_pub.to_vec(),
            key_label: Vec::new(),
        })?
        .masked_secret)
}

/// An ECDH shared secret between two `Local` keys.
fn shared_secret(w: &World) -> Vec<u8> {
    let a = ecc_key(w, KEY_USAGE_DERIVE);
    let b = ecc_key(w, KEY_USAGE_DERIVE);
    derive(&w.ctx, w.sid(), SCOPE_LOCAL, a.masked_key, b.pub_key)
}

fn ecdsa_sign(
    ctx: &TestCtx,
    session_id: u16,
    masked_key: &[u8],
    message: &[u8],
) -> DdiResult<Vec<u8>> {
    let req = TborEcdsaSignReq {
        session_id,
        masked_key: masked_key.to_vec(),
        hash_algo: HASH_ALGO_SHA256,
        message_index: 0,
        message_len: message.len() as u16,
    };
    Ok(ctx.tbor_oob(&req, &[message])?.signature)
}

/// The device-order SHA-256 digest of `message`, as `EcdsaSign` signs it.
fn sha256_wire(message: &[u8]) -> Vec<u8> {
    dev_rev(&Hasher::hash_vec(&mut HashAlgo::sha256(), message).expect("host hash"))
}

fn mldsa_key(w: &World) -> TborMlDsaGenerateKeyResp {
    w.ctx
        .tbor(&TborMlDsaGenerateKeyReq {
            session_id: w.sid(),
            scope: SCOPE_LOCAL,
            key_kind: ML_DSA_44.key_kind,
        })
        .expect("MlDsaGenerateKey")
}

fn mldsa_sign(ctx: &TestCtx, session_id: u16, masked_key: &[u8], mu: &[u8]) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborMlDsaSignReq {
            session_id,
            masked_key: masked_key.to_vec(),
            mu: mu.to_vec(),
            hedge: MLDSA_HEDGE_PREFERRED,
        })?
        .signature)
}

fn mldsa_verify(
    ctx: &TestCtx,
    session_id: u16,
    pub_key: &[u8],
    mu: &[u8],
    signature: Vec<u8>,
) -> DdiResult<()> {
    ctx.tbor(&TborMlDsaVerifyReq {
        session_id,
        pub_key: pub_key.to_vec(),
        mu: mu.to_vec(),
        signature,
    })
    .map(|_| ())
}

fn mlkem_key(w: &World) -> TborMlKemGenerateKeyResp {
    w.ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: w.sid(),
            scope: SCOPE_LOCAL,
            key_kind: ML_KEM_512.key_kind,
        })
        .expect("MlKemGenerateKey")
}

/// Retries while the device is still generating its unwrapping key.
fn retry_pending<T>(mut op: impl FnMut() -> DdiResult<T>) -> DdiResult<T> {
    let start = Instant::now();
    loop {
        match op() {
            Err(DdiError::TborStatus(TborStatus::PendingKeyGeneration))
                if start.elapsed() < Duration::from_secs(30) =>
            {
                thread::sleep(Duration::from_millis(100));
            }
            other => return other,
        }
    }
}

/// AES-GCM over `input` with a fixed host IV and no AAD; returns the out
/// block and the tag.
fn gcm(
    ctx: &TestCtx,
    session_id: u16,
    op: u8,
    masked_key: &[u8],
    tag: &[u8],
    input: &[u8],
) -> DdiResult<(Vec<u8>, Vec<u8>)> {
    let req = gcm_req(session_id, op, masked_key, &GCM_IV, tag, 0, input.len());
    let mut out = vec![0u8; input.len()];
    let resp = ctx.tbor_oob_io(
        &req,
        &mut [TborOobItem::In(input), TborOobItem::Out(&mut out)],
    )?;
    Ok((out, resp.tag))
}

/// AES-XTS over `data` as one data unit with a fixed tweak.
fn xts(
    ctx: &TestCtx,
    session_id: u16,
    op: u8,
    masked_key: &[u8],
    data: &[u8],
) -> DdiResult<Vec<u8>> {
    let req = xts_req(
        session_id,
        op,
        masked_key,
        XTS_TWEAK,
        data.len(),
        data.len(),
    );
    let mut out = vec![0u8; data.len()];
    ctx.tbor_oob_io(
        &req,
        &mut [TborOobItem::In(data), TborOobItem::Out(&mut out)],
    )?;
    Ok(out)
}

#[test]
pub(super) fn nssr_aes_generate_key() {
    let mut w = World::new();
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx
            .tbor(&TborAesGenerateKeyReq {
                session_id,
                scope: SCOPE_LOCAL,
                key_size: AES_KEY_SIZE_256,
                key_usage: KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                key_label: Vec::new(),
            })?
            .masked_key;
        let ciphertext = aes_fingerprint(ctx, session_id, &key).expect("encrypt");
        let plain = aes_cbc(ctx, session_id, &key, AES_OP_DECRYPT, &ciphertext).expect("decrypt");
        assert_eq!(plain, BLOCK, "the new key must round-trip");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_aes_encrypt_decrypt() {
    let mut w = World::new();
    let key = generate_key(&w.ctx, w.sid(), SCOPE_LOCAL, AES_KEY_SIZE_256);
    let ciphertext = aes_fingerprint(&w.ctx, w.sid(), &key).expect("encrypt");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let plain = aes_cbc(ctx, session_id, &key, AES_OP_DECRYPT, &ciphertext)?;
        assert_eq!(plain, BLOCK);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_aes_gcm_encrypt_decrypt() {
    let mut w = World::new();
    let key = generate_key(&w.ctx, w.sid(), SCOPE_LOCAL, AES_KEY_SIZE_256);
    let (ciphertext, tag) = gcm(
        &w.ctx,
        w.sid(),
        AES_OP_ENCRYPT,
        &key,
        &[0; GCM_TAG_LEN],
        &BLOCK,
    )
    .expect("encrypt");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let (plain, _) = gcm(ctx, session_id, AES_OP_DECRYPT, &key, &tag, &ciphertext)?;
        assert_eq!(plain, BLOCK);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_aes_xts_generate_key() {
    let mut w = World::new();
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx
            .tbor(&generate_xts_key_req(session_id, SCOPE_LOCAL))?
            .masked_key;
        let ciphertext = xts(ctx, session_id, AES_OP_ENCRYPT, &key, &BLOCK).expect("encrypt");
        let plain = xts(ctx, session_id, AES_OP_DECRYPT, &key, &ciphertext).expect("decrypt");
        assert_eq!(plain, BLOCK, "the new key must round-trip");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_aes_xts_encrypt_decrypt() {
    let mut w = World::new();
    let key = generate_xts_key(&w.ctx, w.sid(), SCOPE_LOCAL);
    let ciphertext = xts(&w.ctx, w.sid(), AES_OP_ENCRYPT, &key, &BLOCK).expect("encrypt");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let plain = xts(ctx, session_id, AES_OP_DECRYPT, &key, &ciphertext)?;
        assert_eq!(plain, BLOCK);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_ecc_generate_key() {
    let mut w = World::new();
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx.tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })?;
        let signature = sign(ctx, session_id, ECC_CURVE_P256, key.masked_key, &DIGEST);
        assert!(
            verify_wire_ecdsa(&key.pub_key, &signature, &DIGEST),
            "the new key must sign under its public key"
        );
        Ok(())
    });
}

#[test]
pub(super) fn nssr_ecc_sign() {
    let mut w = World::new();
    let key = ecc_key(&w, KEY_USAGE_SIGN);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let signature = ctx
            .tbor(&sign_req(
                session_id,
                key.masked_key.clone(),
                curve_coord_len(ECC_CURVE_P256),
                &DIGEST,
            ))?
            .signature;
        assert!(verify_wire_ecdsa(&key.pub_key, &signature, &DIGEST));
        Ok(())
    });
}

#[test]
pub(super) fn nssr_ecc_verify() {
    let mut w = World::new();
    let key = ecc_key(&w, KEY_USAGE_SIGN);
    let signature = sign(
        &w.ctx,
        w.sid(),
        ECC_CURVE_P256,
        key.masked_key.clone(),
        &DIGEST,
    );
    let input = packed_input(ECC_CURVE_P256, &DIGEST, &signature);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        ctx.tbor(&TborEccVerifyReq {
            session_id,
            hash_algo: HASH_ALGO_SHA256,
            masked_key: key.masked_key.clone(),
            input: input.clone(),
        })
        .map(|_| ())
    });
}

#[test]
pub(super) fn nssr_ecdsa_sign() {
    let mut w = World::new();
    let key = ecc_key(&w, KEY_USAGE_SIGN);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let signature = ecdsa_sign(ctx, session_id, &key.masked_key, MSG)?;
        assert!(verify_wire_ecdsa(
            &key.pub_key,
            &signature,
            &sha256_wire(MSG)
        ));
        Ok(())
    });
}

#[test]
pub(super) fn nssr_ecdsa_verify() {
    let mut w = World::new();
    let key = ecc_key(&w, KEY_USAGE_SIGN);
    let signature = ecdsa_sign(&w.ctx, w.sid(), &key.masked_key, MSG).expect("EcdsaSign");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let req = TborEcdsaVerifyReq {
            session_id,
            masked_key: key.masked_key.clone(),
            hash_algo: HASH_ALGO_SHA256,
            message_index: 0,
            message_len: MSG.len() as u16,
            signature: signature.clone(),
        };
        ctx.tbor_oob(&req, &[MSG]).map(|_| ())
    });
}

#[test]
pub(super) fn nssr_ecdh_derive() {
    let mut w = World::new();
    let local = ecc_key(&w, KEY_USAGE_DERIVE);
    let peer = ecc_key(&w, KEY_USAGE_DERIVE);
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let secret = ecdh_secret(ctx, session_id, &local, &peer.pub_key)?;
        let fingerprint = secret_fingerprint(ctx, session_id, secret).expect("fingerprint");
        same_as_before(&mut first, fingerprint, "ECDH shared secret");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_hkdf_derive() {
    let mut w = World::new();
    let secret = shared_secret(&w);
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = hkdf_aes(ctx, session_id, secret.clone())?;
        let fingerprint = aes_fingerprint(ctx, session_id, &key).expect("fingerprint");
        same_as_before(&mut first, fingerprint, "HKDF-derived key");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_concat_kdf_derive() {
    let mut w = World::new();
    let secret = shared_secret(&w);
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx
            .tbor(&TborConcatKdfDeriveReq {
                session_id,
                scope: SCOPE_LOCAL,
                hash_algo: HASH_ALGO_SHA256,
                kdf_alg: CONCAT_KDF_ALG_X963,
                key_type: KDF_KEY_TYPE_AES256,
                key_length: 0,
                masked_secret: secret.clone(),
                info: b"nssr".to_vec(),
            })?
            .masked_key;
        let fingerprint = aes_fingerprint(ctx, session_id, &key).expect("fingerprint");
        same_as_before(&mut first, fingerprint, "Concat-KDF-derived key");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_hash() {
    let mut w = World::new();
    let expected = Hasher::hash_vec(&mut HashAlgo::sha256(), MSG).expect("host hash");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let digest = ctx
            .tbor(&TborHashReq {
                session_id,
                algo: HASH_ALGO_SHA256,
                out_len: None,
                msg: MSG.to_vec(),
            })?
            .digest;
        assert_eq!(digest, expected);
        Ok(())
    });
}

fn hmac_key_req(session_id: u16) -> TborHmacGenerateKeyReq {
    TborHmacGenerateKeyReq {
        session_id,
        scope: SCOPE_LOCAL,
        hash_algo: HMAC_HASH_SHA256,
        key_length: 32,
        key_label: Vec::new(),
    }
}

fn hmac(ctx: &TestCtx, session_id: u16, masked_key: &[u8]) -> DdiResult<Vec<u8>> {
    Ok(ctx
        .tbor(&TborHmacReq {
            session_id,
            masked_key: masked_key.to_vec(),
            msg: MSG.to_vec(),
        })?
        .tag)
}

#[test]
pub(super) fn nssr_hmac_generate_key() {
    let mut w = World::new();
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx.tbor(&hmac_key_req(session_id))?.masked_key;
        let tag = hmac(ctx, session_id, &key).expect("Hmac with the new key");
        assert_eq!(tag.len(), 32, "HMAC-SHA256 tag");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_hmac() {
    let mut w = World::new();
    let key = w
        .ctx
        .tbor(&hmac_key_req(w.sid()))
        .expect("HmacGenerateKey")
        .masked_key;
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let tag = hmac(ctx, session_id, &key)?;
        same_as_before(&mut first, tag, "HMAC tag");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_get_public_key() {
    let mut w = World::new();
    let key = ecc_key(&w, KEY_USAGE_SIGN);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let pub_key = ctx
            .tbor(&TborGetPublicKeyReq {
                session_id,
                masked_key: key.masked_key.clone(),
            })?
            .pub_key;
        assert_eq!(pub_key, key.pub_key);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_get_unwrapping_key() {
    let mut w = World::new();
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let pub_key = retry_pending(|| ctx.tbor(&TborGetUnwrappingKeyReq { session_id }))?.pub_key;
        same_as_before(&mut first, pub_key.to_vec(), "unwrapping public key");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_unwrap_key() {
    let mut w = World::new();
    let hsm_pub = get_unwrapping_key(&w.ctx, w.sid());
    let wrapped = rsa_aes_wrap(&hsm_pub, &[0x42; 32], HashAlgo::sha256());
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = retry_pending(|| {
            ctx.tbor(&TborUnwrapKeyReq {
                session_id,
                scope: SCOPE_LOCAL,
                key_class: KEY_CLASS_AES,
                key_usage: KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                oaep_hash_algo: HASH_ALGO_SHA256,
                wrapped_blob: wrapped.clone(),
                key_label: b"nssr".to_vec(),
            })
        })?
        .masked_key;
        let fingerprint = aes_fingerprint(ctx, session_id, &key).expect("fingerprint");
        same_as_before(&mut first, fingerprint, "unwrapped key");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_rsa_mod_exp() {
    let mut w = World::new();
    let (masked, _, pubkey) = rsa_sign::import_rsa(&w.ctx, w.sid(), 256, false);
    let m = test_integer(256);
    let mut first = None;
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let x = ctx
            .tbor(&TborRsaModExpReq {
                session_id,
                y: rev(&m),
                masked_key: masked.clone(),
                op_type: RSA_OP_SIGN,
            })?
            .x;
        let verified = Verifier::verify(&mut RsaSignAlgo::with_no_padding(), &pubkey, &m, &rev(&x))
            .expect("raw RSA verify");
        assert!(verified, "RsaModExp signature must verify");
        same_as_before(&mut first, x, "raw RSA signature");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_rsa_sign() {
    let mut w = World::new();
    let (masked_key, _, public_key) = rsa_sign::import_rsa(&w.ctx, w.sid(), 256, false);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let req = TborRsaSignReq {
            session_id,
            masked_key: masked_key.clone(),
            padding: RSA_PADDING_PSS,
            hash_algo: RSA_HASH_SHA256,
            salt_len: Some(32),
            message_index: 0,
            message_len: MSG.len() as u16,
        };
        let signature = ctx.tbor_oob(&req, &[MSG])?.signature;
        let mut algo = RsaHashSignAlgo::with_pss_padding(HashAlgo::sha256(), 32);
        assert!(
            Verifier::verify(&mut algo, &public_key, MSG, &rev(&signature)).expect("PSS verify"),
            "RsaSign signature must verify under the pre-NSSR public key"
        );
        Ok(())
    });
}

#[test]
pub(super) fn nssr_rsa_verify() {
    let mut w = World::new();
    let (masked_key, private_key, _) = rsa_sign::import_rsa(&w.ctx, w.sid(), 256, false);
    let mut signer = RsaHashSignAlgo::with_pkcs1_padding(HashAlgo::sha256());
    let signature = Signer::sign_vec(&mut signer, &private_key, MSG).expect("host sign");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let req = TborRsaVerifyReq {
            session_id,
            masked_key: masked_key.clone(),
            padding: RSA_PADDING_PKCS1_V15,
            hash_algo: RSA_HASH_SHA256,
            salt_len: None,
            message_index: 0,
            message_len: MSG.len() as u16,
            signature: rev(&signature),
        };
        ctx.tbor_oob(&req, &[MSG]).map(|_| ())
    });
}

#[test]
pub(super) fn nssr_rsa_encrypt_decrypt() {
    let mut w = World::new();
    let (masked_key, _, public_key) = rsa_encrypt_decrypt::import_rsa(
        &w.ctx,
        w.sid(),
        256,
        false,
        KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
    );
    let label = b"nssr label";
    let ciphertext = rsa_encrypt_decrypt::host_encrypt(
        &public_key,
        RSA_ENCRYPT_PADDING_OAEP,
        Some(HashAlgo::sha256()),
        label,
        MSG,
    );
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let plain = ctx
            .tbor(&rsa_encrypt_decrypt::request(
                session_id,
                &masked_key,
                RSA_ENCRYPT_DECRYPT_OP_DECRYPT,
                RSA_ENCRYPT_PADDING_OAEP,
                Some(HASH_ALGO_SHA256),
                label,
                &dev_rev(&ciphertext),
            ))?
            .output;
        assert_eq!(plain, MSG);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_verify_key() {
    let mut w = World::new();
    let key = ecc_key(&w, KEY_USAGE_SIGN);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        ctx.tbor(&TborVerifyKeyReq {
            session_id,
            masked_key: key.masked_key.clone(),
        })
        .map(|_| ())
    });
}

#[test]
pub(super) fn nssr_key_report() {
    let mut w = World::new();
    let seal = w
        .ctx
        .tbor(&TborSdSealingKeyGenReq {
            session_id: w.sid(),
            scope: SCOPE_LOCAL,
        })
        .expect("SdSealingKeyGen");
    let report_data = [0xA5; KEY_REPORT_DATA_LEN];
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let report = ctx
            .tbor(&TborKeyReportReq {
                session_id,
                masked_key: seal.masked_key.to_vec(),
                report_data,
                auth_envelope: Vec::new(),
            })?
            .report;
        verify_key_report(ctx, &report, &seal.pub_key, &report_data);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_mldsa_generate_key() {
    let mut w = World::new();
    let mu = vec![0x5A; MLDSA_MU_LEN];
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx.tbor(&TborMlDsaGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            key_kind: ML_DSA_44.key_kind,
        })?;
        let signature = mldsa_sign(ctx, session_id, &key.masked_key, &mu).expect("MlDsaSign");
        mldsa_verify(ctx, session_id, &key.pub_key, &mu, signature)
            .expect("the new key must sign under its public key");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_mldsa_sign() {
    let mut w = World::new();
    let key = mldsa_key(&w);
    let mu = vec![0x5A; MLDSA_MU_LEN];
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let signature = mldsa_sign(ctx, session_id, &key.masked_key, &mu)?;
        mldsa_verify(ctx, session_id, &key.pub_key, &mu, signature)
            .expect("signature must verify under the pre-NSSR public key");
        Ok(())
    });
}

#[test]
pub(super) fn nssr_mldsa_verify() {
    let mut w = World::new();
    let key = mldsa_key(&w);
    let mu = vec![0x5A; MLDSA_MU_LEN];
    let signature = mldsa_sign(&w.ctx, w.sid(), &key.masked_key, &mu).expect("MlDsaSign");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        mldsa_verify(ctx, session_id, &key.pub_key, &mu, signature.clone())
    });
}

#[test]
pub(super) fn nssr_mlkem_generate_key() {
    let mut w = World::new();
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let key = ctx.tbor(&TborMlKemGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            key_kind: ML_KEM_512.key_kind,
        })?;
        assert_eq!(key.pub_key.len(), ML_KEM_512.pub_key_len);
        assert_eq!(key.masked_key.len(), ML_KEM_512.masked_key_len);
        Ok(())
    });
}

// No command consumes an ML-KEM shared secret yet, so the ML-KEM rows
// check the masked secret's envelope rather than the secret itself.

#[test]
pub(super) fn nssr_mlkem_encapsulate() {
    let mut w = World::new();
    let key = mlkem_key(&w);
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let encap = ctx.tbor(&TborMlKemEncapsulateReq {
            session_id,
            scope: SCOPE_LOCAL,
            pub_key: key.pub_key.clone(),
        })?;
        assert_eq!(encap.ciphertext.len(), ML_KEM_512.ciphertext_len);
        assert_derive_only_secret(&encap.masked_shared_secret, SCOPE_LOCAL);
        Ok(())
    });
}

#[test]
pub(super) fn nssr_mlkem_decapsulate() {
    let mut w = World::new();
    let key = mlkem_key(&w);
    let encap = w
        .ctx
        .tbor(&TborMlKemEncapsulateReq {
            session_id: w.sid(),
            scope: SCOPE_LOCAL,
            pub_key: key.pub_key.clone(),
        })
        .expect("MlKemEncapsulate");
    assert_in_session_contract(&mut w, |ctx, session_id| {
        let secret = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: encap.ciphertext.clone(),
            })?
            .masked_shared_secret;
        assert_eq!(secret.len(), encap.masked_shared_secret.len());
        assert_derive_only_secret(&secret, SCOPE_LOCAL);
        Ok(())
    });
}

/// What a pre-reset key of one scope does at a recovery stage.
enum KeyAfter {
    Works,
    Rejected(TborStatus),
}

struct ScopeRow {
    name: &'static str,
    scope: u8,
    /// After the reopen and `PskChange`.
    reopened: KeyAfter,
    /// After re-provisioning.
    reprovisioned: KeyAfter,
}

#[track_caller]
fn assert_key_after(
    w: &World,
    stage: &str,
    row: &ScopeRow,
    (key, before): &(Vec<u8>, Vec<u8>),
    expected: &KeyAfter,
) {
    let name = row.name;
    let after = aes_fingerprint(&w.ctx, w.sid(), key);
    match expected {
        KeyAfter::Works => assert_eq!(
            after.as_ref().ok(),
            Some(before),
            "{name}-scope key {stage}: {after:?}"
        ),
        KeyAfter::Rejected(status) => {
            expect_status(after, *status, &format!("{name}-scope key {stage}"))
        }
    }
}

/// `Session` keys come back with the session's restored masking key as
/// soon as the session is reopened and its PSK rotated. `Local` and
/// `Ephemeral` keys wait for re-provisioning, which restores `Local` keys
/// from the replayed `local_mk_backup`; `Ephemeral` keys stay lost,
/// because `PartFinal` provisions a fresh ephemeral masking key.
#[test]
fn nssr_key_scopes_after_recovery() {
    let rows = [
        ScopeRow {
            name: "Session",
            scope: SCOPE_SESSION,
            reopened: KeyAfter::Works,
            reprovisioned: KeyAfter::Works,
        },
        ScopeRow {
            name: "Ephemeral",
            scope: SCOPE_EPHEMERAL,
            reopened: KeyAfter::Rejected(TborStatus::UnsupportedKeyScope),
            reprovisioned: KeyAfter::Rejected(TborStatus::AesGcmDecryptTagDoesNotMatch),
        },
        ScopeRow {
            name: "Local",
            scope: SCOPE_LOCAL,
            reopened: KeyAfter::Rejected(TborStatus::UnsupportedKeyScope),
            reprovisioned: KeyAfter::Works,
        },
    ];
    let mut w = World::new();
    let keys: Vec<_> = rows
        .iter()
        .map(|row| {
            let key = generate_key(&w.ctx, w.sid(), row.scope, AES_KEY_SIZE_256);
            let before = aes_fingerprint(&w.ctx, w.sid(), &key).expect("fingerprint");
            (key, before)
        })
        .collect();

    w.nssr();
    w.reopen();
    w.ctx
        .psk_change(&w.co, &ROTATED_CO_PSK)
        .expect("re-rotate the CO PSK");
    for (row, key) in rows.iter().zip(&keys) {
        assert_key_after(&w, "before re-provisioning", row, key, &row.reopened);
    }
    w.reprovision();
    for (row, key) in rows.iter().zip(&keys) {
        assert_key_after(&w, "after re-provisioning", row, key, &row.reprovisioned);
    }
}
