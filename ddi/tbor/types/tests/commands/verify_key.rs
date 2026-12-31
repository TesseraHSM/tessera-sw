// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `VerifyKey` command.
//!
//! `VerifyKey` authenticates a caller-held masked key of any kind without
//! using it: an intact blob is acknowledged, while a tampered or
//! wrong-session blob fails AEAD authentication.

use test_with_tracing::test;
use tsra_crypto::*;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::SessionOpenInitOptions;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::*;

use crate::commands::common::assert_masked_key_layout_rejected;
use crate::commands::common::CO;
use crate::commands::common::ENVELOPE_AAD_LEN;
use crate::commands::common::ENVELOPE_HEADER_LEN;
use crate::commands::common::ENVELOPE_IV_LEN;
use crate::commands::common::ENVELOPE_TAG_LEN;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::get_public_key::generate_ecc;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap;

// The AAD follows the entire stored IV field, including the bytes after the nonce.
const VERIFY_KEY_AAD_OFFSET: usize = ENVELOPE_HEADER_LEN + ENVELOPE_IV_LEN;
const VERIFY_KEY_PAYLOAD_OFFSET: usize = VERIFY_KEY_AAD_OFFSET + ENVELOPE_AAD_LEN;

fn expect_verify_key_auth_rejected(ctx: &TestCtx, session_id: u16, masked_key: Vec<u8>) {
    ctx.expect_fw_reject(
        &TborVerifyKeyReq {
            session_id,
            masked_key,
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
}

fn expect_verify_key_tampering_rejected(
    ctx: &TestCtx,
    session_id: u16,
    masked_key: &[u8],
    offset: usize,
) {
    let mut tampered = masked_key.to_vec();
    tampered[offset] ^= 0x01;
    expect_verify_key_auth_rejected(ctx, session_id, tampered);
}

fn verify_key(ctx: &TestCtx, session_id: u16, masked_key: Vec<u8>) {
    ctx.tbor(&TborVerifyKeyReq {
        session_id,
        masked_key,
    })
    .expect("VerifyKey");
}

/// Accepts intact masked keys of every class: symmetric and asymmetric.
#[test(api_rev_at_least(1, 1))]
fn verify_key_accepts_intact_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let rsa = RsaPrivateKey::generate(256).expect("generate RSA key");
    let rsa_der = rsa.to_vec().expect("RSA private DER export");
    for (class, material) in [
        (KEY_CLASS_AES, vec![0x42u8; 32]),
        (KEY_CLASS_RSA, rsa_der.clone()),
        (KEY_CLASS_RSA_CRT, rsa_der),
    ] {
        let imported = unwrap(&ctx, session.session_id, class, &material);
        verify_key(&ctx, session.session_id, imported.masked_key);
    }
    let (masked_key, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);
    verify_key(&ctx, session.session_id, masked_key);
}

/// Expanded PQC envelopes larger than the RSA unwrap limit remain verifiable.
#[test(api_rev_at_least(1, 1))]
fn verify_key_accepts_large_generated_pqc_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    for key_kind in [MLDSA_KEY_KIND_65_SEED, MLDSA_KEY_KIND_87_SEED] {
        let key = ctx
            .tbor(&TborMlDsaGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind,
            })
            .expect("generate ML-DSA key");
        assert!(key.masked_key.len() > UNWRAP_MASKED_KEY_MAX_LEN);
        verify_key(&ctx, session.session_id, key.masked_key);
    }
    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: MLKEM_KEY_KIND_1024_SEED,
        })
        .expect("generate ML-KEM-1024 key");
    assert!(key.masked_key.len() > UNWRAP_MASKED_KEY_MAX_LEN);
    verify_key(&ctx, session.session_id, key.masked_key);
}

/// Crypto-User sessions may verify keys.
#[test(api_rev_at_least(1, 1))]
fn verify_key_allowed_on_crypto_user_session() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);
    let (masked_key, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P384);
    verify_key(&ctx, session.session_id, masked_key);
}

/// Flipping a byte in the tag, the cleartext metadata (AAD), or the
/// encrypted key material fails authentication.
#[test(api_rev_at_least(1, 1))]
fn verify_key_tampered_masked_key_rejected() {
    const AAD_SAMPLE_OFFSET: usize = 40;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);
    let len = imported.masked_key.len();
    for at in [
        len - 1,
        len - ENVELOPE_TAG_LEN - 1,
        VERIFY_KEY_AAD_OFFSET + AAD_SAMPLE_OFFSET,
    ] {
        let mut masked_key = imported.masked_key.clone();
        masked_key[at] ^= 0x01;
        ctx.expect_fw_reject(
            &TborVerifyKeyReq {
                session_id: session.session_id,
                masked_key,
            },
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );
    }
}

/// A session-scoped key fails authentication in a different session.
#[test(api_rev_at_least(1, 1))]
fn verify_key_session_scoped_key_rejected_in_different_session() {
    let ctx = TestCtx::new();
    let session_a = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let (masked_key, _) = generate_ecc(&ctx, session_a.session_id, ECC_CURVE_P256);
    ctx.session_close(session_a.session_id)
        .expect("close originating CO session");
    let opts = SessionOpenInitOptions::new(CO, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);
    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open replacement CO session");
    let session_b = ctx
        .session_open_finish(pending)
        .expect("finish replacement CO session");
    ctx.expect_fw_reject(
        &TborVerifyKeyReq {
            session_id: session_b.session_id,
            masked_key,
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
}

/// Rejected while the CO PSK is still the default.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_default_co_psk() {
    let ctx = TestCtx::new();
    let session = ctx
        .open_session(CO, SessionSuite::EcdhP384)
        .expect("open CO session under default PSK");
    ctx.expect_fw_reject(
        &TborVerifyKeyReq {
            session_id: session.session_id(),
            masked_key: vec![0u8; 64],
        },
        TborStatus::DefaultPskMustRotate,
    );
}

/// Rejects a misaligned masked key and one without its padding entry.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_bad_masked_key_layout() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);
    assert_masked_key_layout_rejected(
        &ctx,
        &TborVerifyKeyReq {
            session_id: session.session_id,
            masked_key: imported.masked_key,
        },
    );
}

/// Verifying a key repeatedly must not consume or invalidate it.
#[test(api_rev_at_least(1, 1))]
fn verify_key_accepts_repeated_verification() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let aes = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);
    let (ecc, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);

    for _ in 0..3 {
        verify_key(&ctx, session.session_id, aes.masked_key.clone());
        verify_key(&ctx, session.session_id, ecc.clone());
    }
}

/// Multiple independent keys remain verifiable in any order.
#[test(api_rev_at_least(1, 1))]
fn verify_key_accepts_multiple_keys_in_same_session() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let aes_a = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x11u8; 32]);
    let aes_b = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x22u8; 32]);

    let (ecc_a, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);
    let (ecc_b, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P384);

    verify_key(&ctx, session.session_id, aes_a.masked_key.clone());
    verify_key(&ctx, session.session_id, ecc_b.clone());
    verify_key(&ctx, session.session_id, aes_b.masked_key);
    verify_key(&ctx, session.session_id, ecc_a);
    verify_key(&ctx, session.session_id, ecc_b);
    verify_key(&ctx, session.session_id, aes_a.masked_key);
}

/// Modifying the first, middle, or last byte of the GCM nonce must fail authentication.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_iv_tampering() {
    // The stored IV includes a suffix beyond the GCM nonce.
    const GCM_NONCE_LEN: usize = 12;

    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);

    let nonce_start = ENVELOPE_HEADER_LEN;
    let nonce_end = nonce_start + GCM_NONCE_LEN;

    for offset in [nonce_start, nonce_start + GCM_NONCE_LEN / 2, nonce_end - 1] {
        expect_verify_key_tampering_rejected(
            &ctx,
            session.session_id,
            &imported.masked_key,
            offset,
        );
    }

    verify_key(&ctx, session.session_id, imported.masked_key);
}

/// Rejects corruption at the first, middle, and last bytes
/// of the encrypted payload and authentication tag.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_payload_and_tag_boundary_tampering() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);

    let len = imported.masked_key.len();

    assert!(len > VERIFY_KEY_PAYLOAD_OFFSET + ENVELOPE_TAG_LEN);

    let tag_start = len - ENVELOPE_TAG_LEN;
    let payload_len = tag_start - VERIFY_KEY_PAYLOAD_OFFSET;

    for offset in [
        VERIFY_KEY_PAYLOAD_OFFSET,
        VERIFY_KEY_PAYLOAD_OFFSET + payload_len / 2,
        tag_start - 1,
        tag_start,
        tag_start + ENVELOPE_TAG_LEN / 2,
        len - 1,
    ] {
        expect_verify_key_tampering_rejected(
            &ctx,
            session.session_id,
            &imported.masked_key,
            offset,
        );
    }

    verify_key(&ctx, session.session_id, imported.masked_key);
}

/// An authentication tag from another valid key cannot be reused.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_swapped_authentication_tag() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key_a = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x11u8; 32]).masked_key;

    let key_b = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x22u8; 32]).masked_key;

    assert_eq!(key_a.len(), key_b.len());
    assert!(key_a.len() > ENVELOPE_TAG_LEN);

    let tag_start = key_a.len() - ENVELOPE_TAG_LEN;

    // Avoid printing authentication tag contents on failure.
    assert!(
        key_a[tag_start..] != key_b[tag_start..],
        "Independent masked keys must have different tags"
    );

    let mut tampered_a = key_a.clone();
    tampered_a[tag_start..].copy_from_slice(&key_b[tag_start..]);

    expect_verify_key_auth_rejected(&ctx, session.session_id, tampered_a);

    let mut tampered_b = key_b.clone();
    tampered_b[tag_start..].copy_from_slice(&key_a[tag_start..]);

    expect_verify_key_auth_rejected(&ctx, session.session_id, tampered_b);

    // Both original keys must remain valid.
    verify_key(&ctx, session.session_id, key_a);
    verify_key(&ctx, session.session_id, key_b);
}

/// Authentication failures must not invalidate the session
/// or affect subsequent requests using valid keys.
#[test(api_rev_at_least(1, 1))]
fn verify_key_recovers_after_authentication_failure() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);

    let masked_key = imported.masked_key;
    let last_byte = masked_key.len() - 1;

    for _ in 0..3 {
        expect_verify_key_tampering_rejected(&ctx, session.session_id, &masked_key, last_byte);

        verify_key(&ctx, session.session_id, masked_key.clone());
    }

    // The session must also support newly generated keys.
    let (ecc, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);

    verify_key(&ctx, session.session_id, ecc);
    verify_key(&ctx, session.session_id, masked_key);
}

/// Large ML-DSA and ML-KEM envelopes must enforce authentication
/// just like smaller symmetric and asymmetric keys.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_tampered_large_pqc_keys() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mldsa = ctx
        .tbor(&TborMlDsaGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: MLDSA_KEY_KIND_87_SEED,
        })
        .expect("generate ML-DSA-87 key");

    let mlkem = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: MLKEM_KEY_KIND_1024_SEED,
        })
        .expect("generate ML-KEM-1024 key");

    for masked_key in [mldsa.masked_key, mlkem.masked_key] {
        let len = masked_key.len();

        assert!(len > UNWRAP_MASKED_KEY_MAX_LEN);
        assert!(len > VERIFY_KEY_PAYLOAD_OFFSET + ENVELOPE_TAG_LEN);

        let tag_start = len - ENVELOPE_TAG_LEN;
        let payload_len = tag_start - VERIFY_KEY_PAYLOAD_OFFSET;

        verify_key(&ctx, session.session_id, masked_key.clone());

        for offset in [
            VERIFY_KEY_PAYLOAD_OFFSET,
            VERIFY_KEY_PAYLOAD_OFFSET + payload_len / 2,
            tag_start - 1,
            tag_start,
            len - 1,
        ] {
            expect_verify_key_tampering_rejected(&ctx, session.session_id, &masked_key, offset);
        }

        verify_key(&ctx, session.session_id, masked_key);
    }
}

/// Session-scoped AES and PQC keys must fail authentication
/// in another session, while Local-scoped keys remain valid.
#[test(api_rev_at_least(1, 1))]
fn verify_key_rejects_cross_session_aes_and_pqc_keys() {
    let ctx = TestCtx::new();
    let session_a = finalized_co_session(&ctx);

    // Local-scoped AES key as a positive control.
    let local_aes = unwrap(&ctx, session_a.session_id, KEY_CLASS_AES, &[0x42u8; 32]);

    // Explicitly generate a Session-scoped AES key.
    let aes = ctx
        .tbor(&TborAesGenerateKeyReq {
            session_id: session_a.session_id,
            scope: SCOPE_SESSION,
            key_size: AES_KEY_SIZE_256,
            key_usage: KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
            key_label: Vec::new(),
        })
        .expect("generate Session-scoped AES key");

    let mldsa = ctx
        .tbor(&TborMlDsaGenerateKeyReq {
            session_id: session_a.session_id,
            scope: SCOPE_SESSION,
            key_kind: MLDSA_KEY_KIND_65_SEED,
        })
        .expect("generate Session-scoped ML-DSA key");

    let mlkem = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session_a.session_id,
            scope: SCOPE_SESSION,
            key_kind: MLKEM_KEY_KIND_1024_SEED,
        })
        .expect("generate Session-scoped ML-KEM key");

    let masked_keys = [aes.masked_key, mldsa.masked_key, mlkem.masked_key];

    // All keys must be valid in their originating session.
    for masked_key in &masked_keys {
        verify_key(&ctx, session_a.session_id, masked_key.clone());
    }

    verify_key(&ctx, session_a.session_id, local_aes.masked_key.clone());

    ctx.session_close(session_a.session_id)
        .expect("close originating CO session");

    let opts = SessionOpenInitOptions::new(CO, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);

    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open replacement CO session");

    let session_b = ctx
        .session_open_finish(pending)
        .expect("finish replacement CO session");

    // Session-scoped keys must fail in the replacement session.
    for masked_key in masked_keys {
        expect_verify_key_auth_rejected(&ctx, session_b.session_id, masked_key);
    }

    // Local-scoped keys must remain valid across sessions.
    verify_key(&ctx, session_b.session_id, local_aes.masked_key);

    // Confirm that the replacement session remains functional.
    let (ecc, _) = generate_ecc(&ctx, session_b.session_id, ECC_CURVE_P256);

    verify_key(&ctx, session_b.session_id, ecc);
}
