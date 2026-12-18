// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `UnwrapKey` command.
//!
//! `UnwrapKey` RSA-AES-unwraps a host-supplied wrapped key with the
//! partition's unwrapping key (from `GetUnwrappingKey`) and returns it
//! masked under the requested scope.  These tests wrap a known key on the
//! host (RSA-OAEP a KEK against the unwrapping public key, AES-KWP the
//! key), unwrap it on-device, and check the result.
//!
//! Coverage:
//! * AES keys of every size and supported scope preserve exact imported attributes
//!   and labels, including boundary lengths and arbitrary bytes.
//! * AES rejects missing, forbidden, mixed, and unknown usages, unsupported scopes,
//!   and oversized labels, with valid unwrap controls.
//! * AES-XTS key — a 64-byte `K1 ‖ K2` imports as `AesXts512`; wrong
//!   lengths, equal halves, and non-cipher usage are rejected.
//! * HMAC key — the recovered key's kind is `VarLenHmacSha256` and it
//!   carries no public key; each HMAC class enforces its key-length range.
//!   (Using the recovered key via `Hmac` to
//!   compute a MAC is exercised by the HMAC command's own emu tests,
//!   which build on this command.)
//! * ECC P-256 — PKCS#8 decode and public-key re-derivation.
//! * RSA-4096 (CRT and non-CRT) — the largest supported key and the
//!   tightest on the per-IO DMA budget; exercises the transient-vault
//!   unwrap path that keeps it within 8 KB.

use std::thread;
use std::time::Duration;
use std::time::Instant;

use test_with_tracing::test;
use tsra_crypto::*;
use tsra_ddi_interface::DdiError;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::*;

use crate::commands::aes_generate_key::assert_aes_key_attrs;
use crate::commands::aes_generate_key::key_len_for_size;
use crate::commands::common::import_ok;
use crate::commands::common::rsa_aes_wrap;
use crate::commands::common::SCOPE_EPHEMERAL;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SECURITY_DOMAIN;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// `HsmVaultKeyKind::VarLenHmacSha256` discriminant.
const KIND_HMAC_SHA256: u8 = 32;

/// Canonical valid `KeyUsage` for a wrapped-key `class`, used by the test
/// `unwrap` helper so callers need not spell out permissions.
fn usage_for_class(class: u8) -> u64 {
    match class {
        KEY_CLASS_AES | KEY_CLASS_AES_XTS512 => KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
        KEY_CLASS_RSA | KEY_CLASS_RSA_CRT => KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        KEY_CLASS_ECC => KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        KEY_CLASS_HMAC_SHA256 | KEY_CLASS_HMAC_SHA384 | KEY_CLASS_HMAC_SHA512 => {
            KEY_USAGE_SIGN | KEY_USAGE_VERIFY
        }
        _ => 0,
    }
}

/// Fetch the unwrapping public key, wrap `key` for `class`, and unwrap it
/// on-device under the `Local` scope with the class's canonical usage.
pub(crate) fn unwrap(ctx: &TestCtx, session_id: u16, class: u8, key: &[u8]) -> TborUnwrapKeyResp {
    unwrap_with_usage(ctx, session_id, class, usage_for_class(class), key)
}

/// Like [`unwrap`], but with an explicit `usage` — for exercising the
/// per-class permission validation.
pub(crate) fn unwrap_with_usage(
    ctx: &TestCtx,
    session_id: u16,
    class: u8,
    usage: u64,
    key: &[u8],
) -> TborUnwrapKeyResp {
    let hsm_pub = get_unwrapping_key(ctx, session_id);
    import_ok(ctx, session_id, &hsm_pub, class, usage, key)
}

/// Wrap `key` for `class` against the partition's unwrapping key and build
/// the `UnwrapKey` request without sending it — for rejection tests.
fn unwrap_req(
    ctx: &TestCtx,
    session_id: u16,
    class: u8,
    usage: u64,
    key: &[u8],
) -> TborUnwrapKeyReq {
    let hsm_pub = get_unwrapping_key(ctx, session_id);

    TborUnwrapKeyReq {
        session_id,
        scope: SCOPE_LOCAL,
        key_class: class,
        key_usage: usage,
        oaep_hash_algo: HASH_ALGO_SHA256,
        wrapped_blob: rsa_aes_wrap(&hsm_pub, key, HashAlgo::sha256()),
        key_label: Vec::new(),
    }
}

/// Import a host-generated RSA-4096 key via `UnwrapKey` and check its
/// masked blob and public-key size. RSA-4096 is the largest supported key
/// and the tightest on the per-IO DMA budget, exercising the transient-vault
/// unwrap path for both CRT and non-CRT vault forms.
fn rsa_4k_unwrap_roundtrip(crt: bool) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    // `generate` takes the modulus size in bytes: 512 = RSA-4096.
    let key = RsaPrivateKey::generate(512).expect("generate RSA-4096 key");
    let der = key.to_vec().expect("RSA private DER export");
    let class = if crt {
        KEY_CLASS_RSA_CRT
    } else {
        KEY_CLASS_RSA
    };
    let resp = unwrap(&ctx, session.session_id, class, &der);

    assert!(
        resp.masked_key.iter().any(|&b| b != 0),
        "masked RSA key must not be all-zero",
    );
    // RSA-4096 wire public key is `n_le(512) ‖ e_le(4)`.
    assert_eq!(
        resp.pub_key.len(),
        516,
        "RSA-4096 recovered public key is n_le(512) ‖ e_le(4)",
    );
}

#[test(api_rev_at_least(1, 1))]
fn unwrap_key_rsa_4k() {
    rsa_4k_unwrap_roundtrip(false);
}

#[test(api_rev_at_least(1, 1))]
fn unwrap_key_rsa_4k_crt() {
    rsa_4k_unwrap_roundtrip(true);
}

#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes() {
    for (key_size, key_kind, masked_len) in [
        (AES_KEY_SIZE_128, KEY_KIND_AES128, MASKED_AES_KEY_MIN_LEN),
        (AES_KEY_SIZE_192, KEY_KIND_AES192, MASKED_AES_KEY_MAX_LEN),
        (AES_KEY_SIZE_256, KEY_KIND_AES256, MASKED_AES_KEY_MAX_LEN),
    ] {
        for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL, SCOPE_LOCAL] {
            for label in [
                Vec::new(),
                vec![b'L'],
                vec![b'L'; TBOR_KEY_LABEL_MAX_LEN - 1],
                vec![b'L'; TBOR_KEY_LABEL_MAX_LEN],
                vec![0x00, 0x80, 0xff, b'A', 0x00],
            ] {
                let ctx = TestCtx::new();
                let session = finalized_co_session(&ctx);
                let key = vec![0x42; key_len_for_size(key_size)];
                let mut req = unwrap_req(
                    &ctx,
                    session.session_id,
                    KEY_CLASS_AES,
                    KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                    &key,
                );
                req.scope = scope;
                req.key_label = label;
                let resp = ctx.tbor(&req).expect("valid AES unwrap attributes");

                assert_eq!(resp.key_kind, key_kind);
                assert_eq!(resp.masked_key.len(), masked_len);
                assert!(resp.pub_key.is_empty(), "a symmetric key has no public key");
                assert_aes_key_attrs(&resp.masked_key, scope, key_kind, &req.key_label, false);
            }
        }
    }
}

/// Expanded ML-KEM private keys are not supported by UnwrapKey. Sweep the
/// class byte so a newly added ML-KEM class cannot silently bypass this
/// regression; enabling import requires revisiting this expectation.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_mlkem_rejected() {
    for variant in [
        MlKemVariant::MlKem512,
        MlKemVariant::MlKem768,
        MlKemVariant::MlKem1024,
    ] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let ecc = EccPrivateKey::from_curve(EccCurve::P256).expect("generate ECC control");
        let ecc_der = ecc.to_vec().expect("export ECC control");
        let control = unwrap_with_usage(
            &ctx,
            session.session_id,
            KEY_CLASS_ECC,
            KEY_USAGE_DERIVE,
            &ecc_der,
        );
        assert_eq!(control.key_kind, KEY_KIND_ECC256_PRIVATE);

        let key = MlKemPrivateKey::from_seed(variant, &[0xA5; MLKEM_SEED_LEN])
            .expect("generate ML-KEM private key");
        let expanded = key.to_vec().expect("export expanded ML-KEM private key");
        let mut req = unwrap_req(
            &ctx,
            session.session_id,
            KEY_CLASS_ECC,
            KEY_USAGE_DERIVE,
            &expanded,
        );
        for key_class in u8::MIN..=u8::MAX {
            req.key_class = key_class;
            let result = ctx.tbor(&req);
            assert!(
                matches!(result, Err(DdiError::TborStatus(_))),
                "expanded {variant:?} unwrap must be rejected (class {key_class}); got {result:?}",
            );
        }
    }
}

/// Retrieves the unwrapping public key, retrying while generation is pending.
pub(crate) fn get_unwrapping_key(ctx: &TestCtx, session_id: u16) -> Vec<u8> {
    let timeout = Duration::from_secs(30);
    let retry_delay = Duration::from_millis(100);
    let start = Instant::now();

    loop {
        match ctx.tbor(&TborGetUnwrappingKeyReq { session_id }) {
            Ok(resp) => return resp.pub_key.to_vec(),
            Err(DdiError::TborStatus(status))
                if status == TborStatus::PendingKeyGeneration && start.elapsed() < timeout =>
            {
                thread::sleep(retry_delay);
            }
            Err(err) => {
                panic!("GetUnwrappingKey failed: {err:?}");
            }
        }
    }
}

/// Verifies all OAEP hashes unwrap symmetric keys and preserve an ECC public key.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_all_oaep_hashes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let hsm_pub = get_unwrapping_key(&ctx, session.session_id);
    let ecc_key = EccPrivateKey::from_curve(EccCurve::P256).expect("generate ECC key");
    let ecc_der = ecc_key.to_vec().expect("export ECC key");
    let (x_be, y_be) = ecc_key.coord_vec().expect("export ECC public coordinates");
    let expected_pub = [dev_rev(&x_be), dev_rev(&y_be)].concat();
    let aes_key = [0x42u8; 32];

    for (hash_id, hash) in [
        (HASH_ALGO_SHA1, HashAlgo::sha1()),
        (HASH_ALGO_SHA256, HashAlgo::sha256()),
        (HASH_ALGO_SHA384, HashAlgo::sha384()),
        (HASH_ALGO_SHA512, HashAlgo::sha512()),
    ] {
        for (class, key) in [
            (KEY_CLASS_AES, aes_key.as_slice()),
            (KEY_CLASS_ECC, ecc_der.as_slice()),
        ] {
            let wrapped_blob = rsa_aes_wrap(&hsm_pub, key, hash.clone());
            let resp = ctx
                .tbor(&TborUnwrapKeyReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    key_class: class,
                    key_usage: usage_for_class(class),
                    oaep_hash_algo: hash_id,
                    wrapped_blob,
                    key_label: b"oaep-hash-test".to_vec(),
                })
                .expect("UnwrapKey must accept the selected OAEP hash");

            assert!(
                resp.masked_key.iter().any(|&byte| byte != 0),
                "unwrapped key must be nonzero (hash {hash_id}, class {class})"
            );
            if class == KEY_CLASS_ECC {
                assert_eq!(
                    resp.pub_key, expected_pub,
                    "ECC public key must match the wrapped key (hash {hash_id})"
                );
            } else {
                assert!(resp.pub_key.is_empty(), "AES keys have no public key");
            }
        }
    }
}

/// Verifies unknown OAEP selectors, including the SHAKE XOFs, are rejected
/// even for a valid wrapped key.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_unknown_oaep_hash_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let hsm_pub = get_unwrapping_key(&ctx, session.session_id);
    let wrapped_blob = rsa_aes_wrap(&hsm_pub, &[0x42u8; 32], HashAlgo::sha256());
    for oaep_hash_algo in [HASH_ALGO_SHAKE128, HASH_ALGO_SHAKE256, u8::MAX] {
        ctx.expect_fw_reject(
            &TborUnwrapKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_class: KEY_CLASS_AES,
                key_usage: usage_for_class(KEY_CLASS_AES),
                oaep_hash_algo,
                wrapped_blob: wrapped_blob.clone(),
                key_label: Vec::new(),
            },
            TborStatus::InvalidArg,
        );
    }
}

#[test(api_rev_at_least(1, 1))]
fn unwrap_key_ecc_p256() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    // Import a host-generated P-256 key (PKCS#8 DER) and check the decode +
    // public-key re-derivation path.
    let key = EccPrivateKey::from_curve(EccCurve::P256).expect("generate P-256 key");
    let der = key.to_vec().expect("ECC PKCS#8 DER export");
    let resp = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);

    assert!(
        resp.masked_key.iter().any(|&b| b != 0),
        "masked ECC key must not be all-zero",
    );
    // P-256 wire public key is `x(32) ‖ y(32)` = 64 bytes.
    assert_eq!(
        resp.pub_key.len(),
        64,
        "P-256 recovered public key is x(32) ‖ y(32)",
    );
}

#[test(api_rev_at_least(1, 1))]
fn unwrap_key_hmac() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let hmac_key = [0x37u8; 32];
    let resp = unwrap(&ctx, session.session_id, KEY_CLASS_HMAC_SHA256, &hmac_key);

    // A 32-byte HMAC key decodes to variable-length HMAC-SHA-256; symmetric
    // keys carry no public key.  Exercising the recovered key via `Hmac` to
    // compute a MAC is covered by the HMAC command's own emu tests, which
    // build on this command.
    assert_eq!(
        resp.key_kind, KIND_HMAC_SHA256,
        "recovered kind = VarLenHmacSha256"
    );
    assert!(resp.pub_key.is_empty());
    assert!(
        resp.masked_key.iter().any(|&b| b != 0),
        "masked HMAC key must not be all-zero",
    );
}

/// Every HMAC class accepts its exact `[min, max]` key-length bounds and
/// rejects lengths just outside them, on every platform.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_hmac_key_length_bounds() {
    let ctx = TestCtx::new();
    let sid = finalized_co_session(&ctx).session_id;
    let usage = KEY_USAGE_SIGN | KEY_USAGE_VERIFY;
    let key: Vec<u8> = (1..=129u8).collect();

    for (class, min, max) in [
        (KEY_CLASS_HMAC_SHA256, 32, 64),
        (KEY_CLASS_HMAC_SHA384, 48, 128),
        (KEY_CLASS_HMAC_SHA512, 64, 128),
    ] {
        for len in [min, max] {
            unwrap(&ctx, sid, class, &key[..len]);
        }
        for len in [1, min - 1, max + 1] {
            let req = unwrap_req(&ctx, sid, class, usage, &key[..len]);
            ctx.expect_fw_reject(&req, TborStatus::InvalidKeyLength);
        }
    }
}

/// The requests reported in issue #272: a 1-byte HMAC-SHA-384 key (session
/// scope, OAEP SHA-1) and a 31-byte HMAC-SHA-512 key (invalid scope `0`,
/// OAEP SHA-384) are both rejected for their length, before the scope is
/// checked.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_hmac_length_checked_before_scope() {
    let ctx = TestCtx::new();
    let sid = finalized_co_session(&ctx).session_id;
    let hsm_pub = get_unwrapping_key(&ctx, sid);
    let key: Vec<u8> = (1..=31u8).collect();

    for (class, len, scope, hash_algo, oaep) in [
        (
            KEY_CLASS_HMAC_SHA384,
            1,
            SCOPE_SESSION,
            HASH_ALGO_SHA1,
            HashAlgo::sha1(),
        ),
        (
            KEY_CLASS_HMAC_SHA512,
            31,
            0,
            HASH_ALGO_SHA384,
            HashAlgo::sha384(),
        ),
    ] {
        let req = TborUnwrapKeyReq {
            session_id: sid,
            scope,
            key_class: class,
            key_usage: KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
            oaep_hash_algo: hash_algo,
            wrapped_blob: rsa_aes_wrap(&hsm_pub, &key[..len], oaep),
            key_label: Vec::new(),
        };
        ctx.expect_fw_reject(&req, TborStatus::InvalidKeyLength);
    }
}

#[test(api_rev_at_least(1, 1))]
fn unwrap_key_rejects_invalid_usage_for_class() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    // Request `sign`+`verify` for an AES key — AES only permits
    // `encrypt`+`decrypt`, so the device must reject the import.
    let aes_key = [0x42u8; 32];
    let hsm_pub = get_unwrapping_key(&ctx, session.session_id);
    let wrapped = rsa_aes_wrap(&hsm_pub, &aes_key, HashAlgo::sha256());
    let req = TborUnwrapKeyReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        key_class: KEY_CLASS_AES,
        key_usage: KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        oaep_hash_algo: HASH_ALGO_SHA256,
        wrapped_blob: wrapped,
        key_label: Vec::new(),
    };
    ctx.expect_fw_reject(&req, TborStatus::InvalidPermissions);
}

/// Unknown usage bits must be rejected even when ENCRYPT+DECRYPT is otherwise valid.
/// Each size, scope, and reserved-bit case uses a fresh fixture and a successful control.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_rejects_unknown_usage() {
    for key_size in [AES_KEY_SIZE_128, AES_KEY_SIZE_192, AES_KEY_SIZE_256] {
        for unknown_bit in [1u64 << 7, 1u64 << 63] {
            for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL, SCOPE_LOCAL] {
                let ctx = TestCtx::new();
                let session = finalized_co_session(&ctx);
                let key = vec![0x42; key_len_for_size(key_size)];
                let mut req = unwrap_req(
                    &ctx,
                    session.session_id,
                    KEY_CLASS_AES,
                    KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                    &key,
                );
                req.scope = scope;
                ctx.tbor(&req).expect("valid AES unwrap usage must succeed");

                req.key_usage |= unknown_bit;
                ctx.expect_fw_reject(&req, TborStatus::InvalidPermissions);
            }
        }
    }
}

/// All recognized AES usages other than exactly ENCRYPT+DECRYPT are rejected.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_rejects_invalid_usage() {
    let valid_usage = KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT;
    for usage in [
        0,
        KEY_USAGE_ENCRYPT,
        KEY_USAGE_DECRYPT,
        KEY_USAGE_SIGN,
        KEY_USAGE_VERIFY,
        KEY_USAGE_DERIVE,
        KEY_USAGE_WRAP,
        KEY_USAGE_UNWRAP,
        valid_usage | KEY_USAGE_SIGN,
        valid_usage | KEY_USAGE_VERIFY,
        valid_usage | KEY_USAGE_DERIVE,
        valid_usage | KEY_USAGE_WRAP,
        valid_usage | KEY_USAGE_UNWRAP,
        valid_usage | KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        valid_usage | KEY_USAGE_WRAP | KEY_USAGE_UNWRAP,
        u64::MAX,
    ] {
        for key_size in [AES_KEY_SIZE_128, AES_KEY_SIZE_192, AES_KEY_SIZE_256] {
            for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL, SCOPE_LOCAL] {
                let ctx = TestCtx::new();
                let session = finalized_co_session(&ctx);
                let key = vec![0x42; key_len_for_size(key_size)];
                let mut req =
                    unwrap_req(&ctx, session.session_id, KEY_CLASS_AES, valid_usage, &key);
                req.scope = scope;
                ctx.tbor(&req).expect("valid AES unwrap usage must succeed");

                req.key_usage = usage;
                ctx.expect_fw_reject(&req, TborStatus::InvalidPermissions);
            }
        }
    }
}

/// Invalid and unprovisioned scopes reject a valid wrapped AES key.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_rejects_unsupported_scope() {
    for key_size in [AES_KEY_SIZE_128, AES_KEY_SIZE_192, AES_KEY_SIZE_256] {
        for scope in [0, SCOPE_SECURITY_DOMAIN, SCOPE_SECURITY_DOMAIN + 1, u8::MAX] {
            let ctx = TestCtx::new();
            let session = finalized_co_session(&ctx);
            let key = vec![0x42; key_len_for_size(key_size)];
            let mut req = unwrap_req(
                &ctx,
                session.session_id,
                KEY_CLASS_AES,
                KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                &key,
            );
            ctx.tbor(&req)
                .expect("Local AES unwrap control must succeed");

            req.scope = scope;
            ctx.expect_fw_reject(&req, TborStatus::UnsupportedKeyScope);
        }
    }
}

/// A 128-byte label succeeds before the corresponding 129-byte label is rejected.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_rejects_oversized_label() {
    for key_size in [AES_KEY_SIZE_128, AES_KEY_SIZE_192, AES_KEY_SIZE_256] {
        for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL, SCOPE_LOCAL] {
            let ctx = TestCtx::new();
            let session = finalized_co_session(&ctx);
            let key = vec![0x42; key_len_for_size(key_size)];
            let mut req = unwrap_req(
                &ctx,
                session.session_id,
                KEY_CLASS_AES,
                KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT,
                &key,
            );
            req.scope = scope;
            req.key_label = vec![b'L'; TBOR_KEY_LABEL_MAX_LEN];
            ctx.tbor(&req)
                .expect("maximum-length AES unwrap label must succeed");

            req.key_label.push(b'L');
            ctx.expect_fw_reject(&req, TborStatus::TborInvalidFixedLength);
        }
    }
}

/// A 64-byte `K1 ‖ K2` imports as a single `AesXts512` key with no public
/// key.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_xts() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mut xts_key = [0x11u8; 64];
    xts_key[32..].fill(0x22);
    let resp = unwrap(&ctx, session.session_id, KEY_CLASS_AES_XTS512, &xts_key);

    assert_eq!(resp.key_kind, KEY_KIND_AES_XTS512);
    assert!(
        resp.masked_key.iter().any(|&b| b != 0),
        "masked AES-XTS key must not be all-zero",
    );
    assert!(resp.pub_key.is_empty(), "a symmetric key has no public key");
}

/// The AES-XTS class accepts exactly 64 bytes with distinct halves, and the
/// plain AES class does not accept a 64-byte key.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_xts_rejects_invalid_material() {
    let ctx = TestCtx::new();
    let sid = finalized_co_session(&ctx).session_id;
    let usage = KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT;

    let mut distinct = [0x11u8; 64];
    distinct[32..].fill(0x22);
    let cases: [(u8, &[u8]); 5] = [
        (KEY_CLASS_AES_XTS512, &distinct[..32]),
        (KEY_CLASS_AES_XTS512, &distinct[..48]),
        (KEY_CLASS_AES_XTS512, &[0x11u8; 72]),
        // IEEE 1619: K1 must differ from K2.
        (KEY_CLASS_AES_XTS512, &[0x33u8; 64]),
        (KEY_CLASS_AES, &distinct),
    ];
    for (class, key) in cases {
        let req = unwrap_req(&ctx, sid, class, usage, key);
        ctx.expect_fw_reject(&req, TborStatus::InvalidArg);
    }
}

/// A maximum-size blob (6 KiB AES-KWP plaintext) passes the size checks
/// and reaches AES-KWP: tampered, it fails the integrity check; intact, the
/// oversized material is rejected by key decode.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_max_size_blob_reaches_kwp() {
    let ctx = TestCtx::new();
    let sid = finalized_co_session(&ctx).session_id;
    let usage = KEY_USAGE_ENCRYPT | KEY_USAGE_DECRYPT;

    let mut req = unwrap_req(&ctx, sid, KEY_CLASS_AES, usage, &[0x5Au8; 6144]);
    assert_eq!(req.wrapped_blob.len(), UNWRAP_WRAPPED_BLOB_MAX_LEN);
    ctx.expect_fw_reject(&req, TborStatus::InvalidArg);

    req.wrapped_blob[UNWRAP_WRAPPED_BLOB_MAX_LEN - 1] ^= 1;
    ctx.expect_fw_reject(&req, TborStatus::RsaUnwrapAesUnwrapFailed);
}

/// An AES-XTS key is a cipher key: any usage other than encrypt+decrypt is
/// rejected.
#[test(api_rev_at_least(1, 1))]
fn unwrap_key_aes_xts_rejects_non_cipher_usage() {
    let ctx = TestCtx::new();
    let sid = finalized_co_session(&ctx).session_id;

    let mut xts_key = [0x11u8; 64];
    xts_key[32..].fill(0x22);
    for usage in [
        KEY_USAGE_SIGN | KEY_USAGE_VERIFY,
        KEY_USAGE_DERIVE,
        KEY_USAGE_ENCRYPT,
    ] {
        let req = unwrap_req(&ctx, sid, KEY_CLASS_AES_XTS512, usage, &xts_key);
        ctx.expect_fw_reject(&req, TborStatus::InvalidPermissions);
    }
}
