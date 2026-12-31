// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `GetPublicKey` command.
//!
//! `GetPublicKey` unmasks a caller-held masked RSA / ECC private key and
//! returns its wire public key. These tests check the result against the
//! public key returned when the key was created (`EccGenerateKey` /
//! `UnwrapKey`), so both commands are pinned to the same wire format.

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
use crate::commands::common::SCOPE_SESSION;
use crate::commands::ecc_sign::ECC_CURVES;
use crate::commands::sd_sealing_key_gen::finalized_co_session;
use crate::commands::unwrap_key::unwrap;

/// Generate a session-scoped ECC signing key; returns `(masked, pub)`.
pub fn generate_ecc(ctx: &TestCtx, session_id: u16, curve: u8) -> (Vec<u8>, Vec<u8>) {
    let resp = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id,
            scope: SCOPE_SESSION,
            curve,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey");
    (resp.masked_key, resp.pub_key)
}

fn get_public_key(ctx: &TestCtx, session_id: u16, masked_key: Vec<u8>) -> Vec<u8> {
    ctx.tbor(&TborGetPublicKeyReq {
        session_id,
        masked_key,
    })
    .expect("GetPublicKey")
    .pub_key
}

/// Returns the same public key as `EccGenerateKey` on every curve.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_matches_ecc_generate_key_all_curves() {
    for curve in ECC_CURVES {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, curve);
        assert_eq!(
            get_public_key(&ctx, session.session_id, masked_key),
            pub_key,
            "curve {curve}",
        );
    }
}

/// Returns the same public key as `UnwrapKey` for imported ECC keys.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_matches_unwrapped_ecc_key() {
    for curve in [EccCurve::P256, EccCurve::P384, EccCurve::P521] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let host_key = EccPrivateKey::from_curve(curve).expect("generate host ECC key");
        let der = host_key.to_vec().expect("PKCS#8 DER export");
        let imported = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);
        assert_eq!(
            get_public_key(&ctx, session.session_id, imported.masked_key),
            imported.pub_key,
        );
    }
}

/// Returns the same public key as `UnwrapKey` for RSA keys, CRT and non-CRT,
/// across every supported modulus size.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_matches_unwrapped_rsa_key() {
    for modulus_bytes in [256, 384, 512] {
        let key = RsaPrivateKey::generate(modulus_bytes).expect("generate RSA key");
        let der = key.to_vec().expect("RSA private DER export");
        for class in [KEY_CLASS_RSA, KEY_CLASS_RSA_CRT] {
            let ctx = TestCtx::new();
            let session = finalized_co_session(&ctx);
            let imported = unwrap(&ctx, session.session_id, class, &der);
            let pub_key = get_public_key(&ctx, session.session_id, imported.masked_key);
            assert_eq!(pub_key.len(), modulus_bytes + 4);
            assert_eq!(pub_key, imported.pub_key, "class {class}");
        }
    }
}

/// Crypto-User sessions may query public keys.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_allowed_on_crypto_user_session() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);
    let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);
    assert_eq!(
        get_public_key(&ctx, session.session_id, masked_key),
        pub_key
    );
}

/// Symmetric keys have no public component.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_symmetric_key_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let imported = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);
    ctx.expect_fw_reject(
        &TborGetPublicKeyReq {
            session_id: session.session_id,
            masked_key: imported.masked_key,
        },
        TborStatus::InvalidKeyType,
    );
}

/// A tampered masked key fails AEAD authentication.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_tampered_masked_key_rejected() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let (mut masked_key, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P384);
    let last = masked_key.len() - 1;
    masked_key[last] ^= 0x01;
    ctx.expect_fw_reject(
        &TborGetPublicKeyReq {
            session_id: session.session_id,
            masked_key,
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
}

/// A session-scoped key cannot be unmasked from a different session.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_session_scoped_key_rejected_in_different_session() {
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
        &TborGetPublicKeyReq {
            session_id: session_b.session_id,
            masked_key,
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );
}

/// Rejected while the CO PSK is still the default.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_rejects_default_co_psk() {
    let ctx = TestCtx::new();
    let session = ctx
        .open_session(CO, SessionSuite::EcdhP384)
        .expect("open CO session under default PSK");
    ctx.expect_fw_reject(
        &TborGetPublicKeyReq {
            session_id: session.session_id(),
            masked_key: vec![0u8; 64],
        },
        TborStatus::DefaultPskMustRotate,
    );
}

/// Rejects a misaligned masked key and one without its padding entry.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_rejects_bad_masked_key_layout() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let (masked_key, _) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P384);
    assert_masked_key_layout_rejected(
        &ctx,
        &TborGetPublicKeyReq {
            session_id: session.session_id,
            masked_key,
        },
    );
}

/// Repeated retrieval of the same generated ECC key is stable.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_ecc_repeated_retrieval_all_curves() {
    for curve in ECC_CURVES {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, curve);

        for iteration in 0..5 {
            assert_eq!(
                get_public_key(&ctx, session.session_id, masked_key.clone(),),
                pub_key,
                "curve {curve}, iteration {iteration}",
            );
        }
    }
}

/// Independently generated keys on the same curve have distinct
/// public keys and are retrieved correctly.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_distinct_ecc_keys_same_curve() {
    for curve in ECC_CURVES {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

        let (masked_a, pub_a) = generate_ecc(&ctx, session.session_id, curve);
        let (masked_b, pub_b) = generate_ecc(&ctx, session.session_id, curve);

        assert_ne!(pub_a, pub_b, "curve {curve}");

        assert_eq!(get_public_key(&ctx, session.session_id, masked_a), pub_a,);
        assert_eq!(get_public_key(&ctx, session.session_id, masked_b), pub_b,);
    }
}

/// Interleaving requests across different ECC curves does not
/// cause stale public-key data or curve state to be reused.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_interleaved_ecc_curves() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut keys = Vec::new();

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, curve);
        keys.push((curve, masked_key, pub_key));
    }

    for (curve, masked_key, pub_key) in &keys {
        assert_eq!(
            get_public_key(&ctx, session.session_id, masked_key.clone(),),
            *pub_key,
            "forward retrieval, curve {curve}",
        );
    }

    for (curve, masked_key, pub_key) in keys.into_iter().rev() {
        assert_eq!(
            get_public_key(&ctx, session.session_id, masked_key),
            pub_key,
            "reverse retrieval, curve {curve}",
        );
    }
}

/// Crypto-User sessions support public-key retrieval on every
/// supported ECC curve.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_crypto_user_all_ecc_curves() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, curve);

        assert_eq!(
            get_public_key(&ctx, session.session_id, masked_key),
            pub_key,
            "curve {curve}",
        );
    }
}

/// Repeated retrieval of imported ECC keys remains stable.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_imported_ecc_repeated_retrieval() {
    for curve in [EccCurve::P256, EccCurve::P384, EccCurve::P521] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let host_key = EccPrivateKey::from_curve(curve).expect("generate host ECC key");
        let der = host_key.to_vec().expect("PKCS#8 DER export");

        let imported = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);

        for iteration in 0..5 {
            assert_eq!(
                get_public_key(&ctx, session.session_id, imported.masked_key.clone(),),
                imported.pub_key,
                "iteration {iteration}",
            );
        }
    }
}

/// Importing the same ECC private key twice produces the same
/// public key, regardless of its masked representation.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_same_ecc_key_imported_twice() {
    for curve in [EccCurve::P256, EccCurve::P384, EccCurve::P521] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let host_key = EccPrivateKey::from_curve(curve).expect("generate host ECC key");
        let der = host_key.to_vec().expect("PKCS#8 DER export");

        let imported_a = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);
        let imported_b = unwrap(&ctx, session.session_id, KEY_CLASS_ECC, &der);

        assert_eq!(imported_a.pub_key, imported_b.pub_key);

        let pub_a = get_public_key(&ctx, session.session_id, imported_a.masked_key);
        let pub_b = get_public_key(&ctx, session.session_id, imported_b.masked_key);

        assert_eq!(pub_a, imported_a.pub_key);
        assert_eq!(pub_b, imported_b.pub_key);
        assert_eq!(pub_a, pub_b);
    }
}

/// The same RSA private key has an identical wire public key
/// when imported in CRT and non-CRT representations.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_rsa_crt_and_non_crt_equivalent() {
    for modulus_bytes in [256, 384, 512] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let host_key = RsaPrivateKey::generate(modulus_bytes).expect("generate RSA key");
        let der = host_key.to_vec().expect("RSA private DER export");

        let non_crt = unwrap(&ctx, session.session_id, KEY_CLASS_RSA, &der);
        let crt = unwrap(&ctx, session.session_id, KEY_CLASS_RSA_CRT, &der);

        let pub_non_crt = get_public_key(&ctx, session.session_id, non_crt.masked_key);
        let pub_crt = get_public_key(&ctx, session.session_id, crt.masked_key);

        assert_eq!(pub_non_crt.len(), modulus_bytes + 4);
        assert_eq!(pub_crt.len(), modulus_bytes + 4);

        assert_eq!(pub_non_crt, non_crt.pub_key);
        assert_eq!(pub_crt, crt.pub_key);

        assert_eq!(pub_non_crt, pub_crt, "modulus size {modulus_bytes}",);
    }
}

/// Distinct RSA private keys of the same modulus size must not
/// produce the same public key.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_distinct_rsa_keys_same_size() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key_a = RsaPrivateKey::generate(256).expect("generate RSA key A");
    let key_b = RsaPrivateKey::generate(256).expect("generate RSA key B");

    let der_a = key_a.to_vec().expect("export RSA key A");
    let der_b = key_b.to_vec().expect("export RSA key B");

    for class in [KEY_CLASS_RSA, KEY_CLASS_RSA_CRT] {
        let imported_a = unwrap(&ctx, session.session_id, class, &der_a);
        let imported_b = unwrap(&ctx, session.session_id, class, &der_b);

        let pub_a = get_public_key(&ctx, session.session_id, imported_a.masked_key);
        let pub_b = get_public_key(&ctx, session.session_id, imported_b.masked_key);

        assert_eq!(pub_a, imported_a.pub_key);
        assert_eq!(pub_b, imported_b.pub_key);
        assert_ne!(pub_a, pub_b, "class {class}");
    }
}

/// Interleaved ECC, RSA and RSA-CRT requests must not reuse
/// stale algorithm-specific state or response data.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_interleaved_ecc_and_rsa() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (ecc_masked, ecc_pub) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P384);

    let host_key = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = host_key.to_vec().expect("RSA private DER export");

    let rsa = unwrap(&ctx, session.session_id, KEY_CLASS_RSA, &der);
    let rsa_crt = unwrap(&ctx, session.session_id, KEY_CLASS_RSA_CRT, &der);

    for _ in 0..3 {
        assert_eq!(
            get_public_key(&ctx, session.session_id, ecc_masked.clone(),),
            ecc_pub,
        );

        assert_eq!(
            get_public_key(&ctx, session.session_id, rsa.masked_key.clone(),),
            rsa.pub_key,
        );

        assert_eq!(
            get_public_key(&ctx, session.session_id, rsa_crt.masked_key.clone(),),
            rsa_crt.pub_key,
        );
    }
}

/// Masked-key authentication is enforced on every ECC curve.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_tampered_ecc_all_curves_rejected() {
    for curve in ECC_CURVES {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

        let (mut masked_key, _) = generate_ecc(&ctx, session.session_id, curve);

        *masked_key.last_mut().expect("non-empty masked key") ^= 0x01;

        ctx.expect_fw_reject(
            &TborGetPublicKeyReq {
                session_id: session.session_id,
                masked_key,
            },
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );
    }
}

/// Masked-key authentication is enforced for RSA and RSA-CRT.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_tampered_rsa_rejected() {
    let host_key = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = host_key.to_vec().expect("RSA private DER export");

    for class in [KEY_CLASS_RSA, KEY_CLASS_RSA_CRT] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let imported = unwrap(&ctx, session.session_id, class, &der);

        let mut masked_key = imported.masked_key;

        *masked_key.last_mut().expect("non-empty masked key") ^= 0x01;

        ctx.expect_fw_reject(
            &TborGetPublicKeyReq {
                session_id: session.session_id,
                masked_key,
            },
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );
    }
}

/// An authentication failure does not corrupt the session
/// or prevent subsequent valid public-key retrieval.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_recovers_after_tampered_key_rejection() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);

    assert_eq!(
        get_public_key(&ctx, session.session_id, masked_key.clone(),),
        pub_key,
    );

    let mut tampered = masked_key.clone();
    *tampered.last_mut().expect("non-empty masked key") ^= 0x01;

    ctx.expect_fw_reject(
        &TborGetPublicKeyReq {
            session_id: session.session_id,
            masked_key: tampered,
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );

    assert_eq!(
        get_public_key(&ctx, session.session_id, masked_key),
        pub_key,
    );

    let (new_masked, new_pub) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);

    assert_eq!(
        get_public_key(&ctx, session.session_id, new_masked),
        new_pub,
    );
}

/// Rejecting a symmetric key must not affect subsequent
/// retrieval of a valid asymmetric public key.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_recovers_after_invalid_key_type() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, ECC_CURVE_P256);

    let symmetric = unwrap(&ctx, session.session_id, KEY_CLASS_AES, &[0x42u8; 32]);

    assert_eq!(
        get_public_key(&ctx, session.session_id, masked_key.clone(),),
        pub_key,
    );

    ctx.expect_fw_reject(
        &TborGetPublicKeyReq {
            session_id: session.session_id,
            masked_key: symmetric.masked_key,
        },
        TborStatus::InvalidKeyType,
    );

    assert_eq!(
        get_public_key(&ctx, session.session_id, masked_key),
        pub_key,
    );
}

/// Malformed masked-key layouts are rejected on every ECC curve.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_bad_masked_key_layout_all_ecc_curves() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = generate_ecc(&ctx, session.session_id, curve);

        assert_masked_key_layout_rejected(
            &ctx,
            &TborGetPublicKeyReq {
                session_id: session.session_id,
                masked_key: masked_key.clone(),
            },
        );

        // Verify the original key remains usable.
        assert_eq!(
            get_public_key(&ctx, session.session_id, masked_key),
            pub_key,
            "curve {curve}",
        );
    }
}

/// Malformed masked-key layouts are rejected for both RSA
/// private-key representations.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_bad_masked_key_layout_rsa() {
    let host_key = RsaPrivateKey::generate(256).expect("generate RSA key");
    let der = host_key.to_vec().expect("RSA private DER export");

    for class in [KEY_CLASS_RSA, KEY_CLASS_RSA_CRT] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);

        let imported = unwrap(&ctx, session.session_id, class, &der);

        assert_masked_key_layout_rejected(
            &ctx,
            &TborGetPublicKeyReq {
                session_id: session.session_id,
                masked_key: imported.masked_key.clone(),
            },
        );

        // Verify malformed requests did not damage session state.
        assert_eq!(
            get_public_key(&ctx, session.session_id, imported.masked_key,),
            imported.pub_key,
            "class {class}",
        );
    }
}

/// Session-scoped keys from every supported ECC curve must
/// fail authentication after the originating session is closed.
#[test(api_rev_at_least(1, 1))]
fn get_public_key_session_isolation_all_ecc_curves() {
    let ctx = TestCtx::new();
    let session_a = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);

    let mut masked_keys = Vec::new();

    for curve in ECC_CURVES {
        let (masked_key, pub_key) = generate_ecc(&ctx, session_a.session_id, curve);

        assert_eq!(
            get_public_key(&ctx, session_a.session_id, masked_key.clone(),),
            pub_key,
        );

        masked_keys.push(masked_key);
    }

    ctx.session_close(session_a.session_id)
        .expect("close originating CO session");

    let opts = SessionOpenInitOptions::new(CO, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);

    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open replacement CO session");

    let session_b = ctx
        .session_open_finish(pending)
        .expect("finish replacement CO session");

    for masked_key in masked_keys {
        ctx.expect_fw_reject(
            &TborGetPublicKeyReq {
                session_id: session_b.session_id,
                masked_key,
            },
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );
    }

    // The replacement session must remain usable.
    for curve in ECC_CURVES {
        let (masked_key, pub_key) = generate_ecc(&ctx, session_b.session_id, curve);

        assert_eq!(
            get_public_key(&ctx, session_b.session_id, masked_key),
            pub_key,
        );
    }
}
