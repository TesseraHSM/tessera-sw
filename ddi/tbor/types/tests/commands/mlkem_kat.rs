// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Known-answer and device-interop tests for ML-KEM.
//!
//! The shape is the one the ML-DSA KATs use: the **device** holds the
//! private key and performs the private-key operation, the **host**
//! performs the public-key operation with a reference implementation.
//! Nothing is unmasked — the device's private key and the shared secret
//! stay sealed under a vault-scope masking key the host cannot derive,
//! which is the property worth preserving.
//!
//! ## What can and cannot be asserted
//!
//! ML-DSA verification is *publicly* verifiable, so `mldsa_kat` can
//! check a device signature end to end against the public key.
//!
//! ML-KEM's output is a **secret**, not a publicly verifiable artifact.
//! The device returns it masked, and there is deliberately no way for
//! the host to recover it, so a shared-secret equality check is not
//! available and should not be faked. The old `pqc_kat` tool compared
//! secrets only because masking was bypassed and it held a hardcoded
//! key; that comparison stopped being meaningful the moment masking
//! became real.
//!
//! What is left is still worth having: the device must accept a
//! ciphertext produced by an independent implementation against the
//! public key it published, and answer with a well-formed secret. That
//! catches a wrong or mis-encoded encapsulation key, a length or
//! framing error, and a decapsulation path that rejects foreign input.

use test_with_tracing::test;
use tsra_crypto::aead_envelope;
use tsra_crypto::EncapsulateOp;
use tsra_crypto::ImportableKey;
use tsra_crypto::MlKemAlgo;
use tsra_crypto::MlKemPublicKey;
use tsra_ddi_interface::DdiError;
use tsra_ddi_tbor_test_harness::pqc::MlKemParams;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_1024;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_512;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_768;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::TborEccGenerateKeyReq;
use tsra_ddi_tbor_types::TborMlKemDecapsulateReq;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::KEY_USAGE_SIGN;
use tsra_ddi_tbor_types::MASKED_MLKEM_KEY_MAX_LEN;
use tsra_ddi_tbor_types::MASKED_MLKEM_SHARED_SECRET_MAX_LEN;
use tsra_ddi_tbor_types::MLKEM_CIPHERTEXT_MAX_LEN;

use crate::commands::common::assert_derive_only_secret;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// Length of the unmasked ML-KEM shared secret for every parameter set.
const SHARED_SECRET_LEN: usize = 32;

/// Uno PQC driver INVALID_BUFFER_SIZE (PAL facility 0x08F,
/// PQC component 13, error 5).
const UNO_PQC_INVALID_BUFFER_SIZE: TborStatus = TborStatus(0x08F0_D005);

/// Oversized fields may be rejected by the host encoder or firmware decoder.
/// Reject unrelated transport and response-decode errors.
fn assert_oversized_request_rejected(ctx: &TestCtx, req: &TborMlKemDecapsulateReq) {
    assert!(
        req.masked_key.len() > MASKED_MLKEM_KEY_MAX_LEN
            || req.ciphertext.len() > MLKEM_CIPHERTEXT_MAX_LEN,
        "test requires an oversized request field"
    );
    match ctx.tbor(req) {
        Err(DdiError::TborEncodeError)
        | Err(DdiError::TborStatus(TborStatus::TborInvalidFixedLength)) => {}
        Err(err) => panic!("unexpected oversized-request rejection: {err:?}"),
        Ok(_) => panic!("oversized request unexpectedly accepted"),
    }
}

/// Checks the specific ciphertext-length rejection on the std and Uno PALs.
fn assert_invalid_ciphertext_length(ctx: &TestCtx, req: &TborMlKemDecapsulateReq) {
    if req.ciphertext.len() > MLKEM_CIPHERTEXT_MAX_LEN {
        assert_oversized_request_rejected(ctx, req);
        return;
    }

    match ctx.tbor(req) {
        Err(DdiError::TborStatus(TborStatus::InvalidArg | UNO_PQC_INVALID_BUFFER_SIZE)) => {}
        Err(err) => panic!("unexpected ciphertext-length rejection: {err:?}"),
        Ok(_) => panic!("invalid ciphertext length unexpectedly accepted"),
    }
}

/// Device generates the key and decapsulates; the host encapsulates
/// against the published encapsulation key using an independent
/// implementation (`tsra_crypto`).
fn kem_host_encaps_device_decaps(p: &MlKemParams, rounds: usize) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for round in 0..rounds {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            })
            .unwrap_or_else(|e| panic!("MlKemGenerateKey({}): {e:?}", p.name));

        assert_eq!(
            key.pub_key.len(),
            p.pub_key_len,
            "{}: encapsulation key length",
            p.name,
        );

        // Public-key operation, on the host, with an independent
        // implementation — against the key the device just published. The
        // shared secret is discarded: it is a secret the device returns
        // masked, so there is deliberately nothing to compare it against.
        let crypto_ek = MlKemPublicKey::from_bytes(&key.pub_key).expect("import device ek");
        let mut ct = vec![0u8; p.ciphertext_len];
        let mut ss_host = [0u8; SHARED_SECRET_LEN];
        MlKemAlgo::new()
            .encapsulate(&crypto_ek, Some(&mut ct), Some(&mut ss_host))
            .unwrap_or_else(|e| panic!("encaps against device key ({}): {e:?}", p.name));

        // Private-key operation, on the device, over that ciphertext.
        let decap = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: ct.clone(),
            })
            .unwrap_or_else(|e| panic!("MlKemDecapsulate({}) on a host ciphertext: {e:?}", p.name));

        assert_eq!(
            decap.masked_shared_secret.len(),
            MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
            "{} round {round}: masked shared-secret length",
            p.name,
        );
        assert!(
            decap.masked_shared_secret.iter().any(|&b| b != 0),
            "{} round {round}: masked shared secret is all zeroes",
            p.name,
        );
        assert_derive_only_secret(&decap.masked_shared_secret, SCOPE_LOCAL);

        // FIPS 203 implicit rejection: a tampered ciphertext must still
        // return a secret rather than an error, so a caller cannot use
        // the error channel as a validity oracle.
        let mut bad = ct;
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        let rejected = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: bad,
            })
            .unwrap_or_else(|e| {
                panic!(
                    "MlKemDecapsulate({}) must implicitly reject, not error: {e:?}",
                    p.name
                )
            });
        assert_eq!(
            rejected.masked_shared_secret.len(),
            MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
            "{} round {round}: implicit-rejection secret length",
            p.name,
        );
        assert_derive_only_secret(&rejected.masked_shared_secret, SCOPE_LOCAL);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_host_encaps_device_decaps_512() {
    kem_host_encaps_device_decaps(&ML_KEM_512, 2);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_host_encaps_device_decaps_768() {
    kem_host_encaps_device_decaps(&ML_KEM_768, 2);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_host_encaps_device_decaps_1024() {
    kem_host_encaps_device_decaps(&ML_KEM_1024, 2);
}

/// `Session` scope works for TBOR commands, and ML-KEM agrees with ECC.
///
/// TBOR sessions use the v2 `SessionEx` schedule, whose masking key is
/// the 32-byte AES-256-GCM key — not the legacy 80-byte MBOR CBC key.
/// The uno PAL used to read the legacy length for every schedule, which
/// returned `masking_key ‖ mac_tx` on a CO session and failed the length
/// check in `resolve_masking_key` as `UnsupportedKeyScope`.
///
/// ECC is asserted alongside so the two cannot drift apart again.
#[test(api_rev_at_least(1, 1))]
fn mlkem_session_scope_matches_ecc() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let kem = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            key_kind: ML_KEM_512.key_kind,
        })
        .expect("MlKemGenerateKey at Session scope");
    let ecc = ctx
        .tbor(&TborEccGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            curve: ECC_CURVE_P256,
            key_usage: KEY_USAGE_SIGN,
            key_label: Vec::new(),
        })
        .expect("EccGenerateKey at Session scope");

    // Both must come back as AEAD envelopes, not raw key material.
    for (what, blob) in [("ML-KEM", &kem.masked_key), ("ECC", &ecc.masked_key)] {
        assert!(
            blob.starts_with(aead_envelope::FORMAT_TAG.as_ref()),
            "{what}: masked key is not an AEAD envelope"
        );
    }
}
// -----------------------------------------------------------------------------
// Extended ML-KEM device interoperability and negative coverage.
// -----------------------------------------------------------------------------

/// Validates the masked response structure, requested output scope and
/// DERIVE-only permissions without recovering the underlying shared secret.
fn assert_kem_masked_secret(blob: &[u8], scope: u8, context: &str) {
    assert_eq!(
        blob.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
        "{context}: incorrect masked shared-secret length"
    );

    assert!(
        blob.starts_with(aead_envelope::FORMAT_TAG.as_ref()),
        "{context}: missing AEAD envelope"
    );

    assert!(
        blob[aead_envelope::FORMAT_TAG.len()..]
            .iter()
            .any(|&b| b != 0),
        "{context}: empty AEAD envelope body"
    );
    assert_derive_only_secret(blob, scope);
}

/// Encapsulates on the host against a device-generated public key.
///
/// The host shared secret is deliberately not compared against the
/// device response because the device returns only a masked secret.
fn kem_interop_host_encaps(p: &MlKemParams, public_key: &[u8]) -> Vec<u8> {
    assert_eq!(
        public_key.len(),
        p.pub_key_len,
        "{}: public-key length",
        p.name,
    );

    let ek = MlKemPublicKey::from_bytes(public_key).expect("import device encapsulation key");

    let mut ct = vec![0u8; p.ciphertext_len];
    let mut ss = [0u8; SHARED_SECRET_LEN];

    MlKemAlgo::new()
        .encapsulate(&ek, Some(&mut ct), Some(&mut ss))
        .unwrap_or_else(|e| panic!("{}: host encapsulation failed: {e:?}", p.name));

    ct
}

// -----------------------------------------------------------------------------
// Repeated decapsulation.
// -----------------------------------------------------------------------------

/// The same masked private key and valid ciphertext can be reused.
///
/// Do not compare masked outputs: AEAD masking may introduce fresh
/// randomness even when the underlying shared secret is identical.
fn kem_repeated_decaps(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate ML-KEM key");

    let ct = kem_interop_host_encaps(p, &key.pub_key);

    for round in 0..5 {
        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: ct.clone(),
            })
            .unwrap_or_else(|e| panic!("{}: repeated decapsulation round {round}: {e:?}", p.name));

        assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_repeated_decaps_512() {
    kem_repeated_decaps(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_repeated_decaps_768() {
    kem_repeated_decaps(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_repeated_decaps_1024() {
    kem_repeated_decaps(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Multiple independent encapsulations against the same device key.
// -----------------------------------------------------------------------------

/// One device key must support multiple independently generated
/// host ciphertexts without being consumed or modified.
fn kem_multiple_encaps_same_key(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate ML-KEM key");

    let mut previous_ciphertexts: Vec<Vec<u8>> = Vec::new();

    for round in 0..5 {
        let ct = kem_interop_host_encaps(p, &key.pub_key);

        assert!(
            !previous_ciphertexts.contains(&ct),
            "{} round {round}: repeated host ciphertext",
            p.name,
        );

        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: ct.clone(),
            })
            .expect("decapsulate independent host ciphertext");

        assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);

        previous_ciphertexts.push(ct);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_multiple_encaps_same_key_512() {
    kem_multiple_encaps_same_key(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_multiple_encaps_same_key_768() {
    kem_multiple_encaps_same_key(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_multiple_encaps_same_key_1024() {
    kem_multiple_encaps_same_key(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Implicit rejection at different ciphertext positions.
// -----------------------------------------------------------------------------

/// Mutating any tested ciphertext position must not expose a
/// ciphertext-validity oracle through the command status.
fn kem_implicit_rejection_positions(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate ML-KEM key");

    let ct = kem_interop_host_encaps(p, &key.pub_key);

    let positions = [
        0,
        1,
        p.ciphertext_len / 4,
        p.ciphertext_len / 2,
        p.ciphertext_len * 3 / 4,
        p.ciphertext_len - 2,
        p.ciphertext_len - 1,
    ];

    for position in positions {
        for mask in [0x01u8, 0x80u8, 0xFFu8] {
            let mut bad = ct.clone();
            bad[position] ^= mask;

            let rsp = ctx
                .tbor(&TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    masked_key: key.masked_key.clone(),
                    ciphertext: bad,
                })
                .unwrap_or_else(|e| {
                    panic!(
                        "{}: implicit rejection failed: \
                         position={position}, mask={mask:#04x}: {e:?}",
                        p.name,
                    )
                });

            assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_implicit_rejection_positions_512() {
    kem_implicit_rejection_positions(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_implicit_rejection_positions_768() {
    kem_implicit_rejection_positions(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_implicit_rejection_positions_1024() {
    kem_implicit_rejection_positions(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Correct-length synthetic ciphertexts.
// -----------------------------------------------------------------------------

/// Correct-length ciphertexts containing uniform byte patterns
/// must return a masked secret rather than a validity error.
fn kem_implicit_rejection_uniform_ct(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate ML-KEM key");

    for pattern in [0x00u8, 0xFFu8, 0xAAu8, 0x55u8] {
        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: vec![pattern; p.ciphertext_len],
            })
            .unwrap_or_else(|e| panic!("{}: uniform ciphertext {pattern:#04x}: {e:?}", p.name,));

        assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_implicit_rejection_uniform_ct_512() {
    kem_implicit_rejection_uniform_ct(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_implicit_rejection_uniform_ct_768() {
    kem_implicit_rejection_uniform_ct(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_implicit_rejection_uniform_ct_1024() {
    kem_implicit_rejection_uniform_ct(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Cross-key implicit rejection.
// -----------------------------------------------------------------------------

/// A correctly sized ciphertext generated for another key of the
/// same parameter set must not produce a ciphertext-validity error.
fn kem_cross_key_decaps(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key_a = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate key A");

    let key_b = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate key B");

    assert_ne!(
        key_a.pub_key, key_b.pub_key,
        "{}: duplicate generated public keys",
        p.name,
    );

    let ct_a = kem_interop_host_encaps(p, &key_a.pub_key);
    let ct_b = kem_interop_host_encaps(p, &key_b.pub_key);

    // Test both correct-key and wrong-key combinations.
    for (masked_key, ciphertext) in [
        (&key_a.masked_key, &ct_a),
        (&key_b.masked_key, &ct_b),
        (&key_a.masked_key, &ct_b),
        (&key_b.masked_key, &ct_a),
    ] {
        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: masked_key.clone(),
                ciphertext: ciphertext.clone(),
            })
            .expect("same-parameter ciphertext must return a secret");

        assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_cross_key_decaps_512() {
    kem_cross_key_decaps(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_cross_key_decaps_768() {
    kem_cross_key_decaps(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_cross_key_decaps_1024() {
    kem_cross_key_decaps(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Invalid ciphertext lengths.
// -----------------------------------------------------------------------------

/// Implicit rejection applies to correctly sized ciphertexts.
/// Structurally invalid ciphertext lengths must be rejected.
fn kem_rejects_invalid_ct_lengths(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate ML-KEM key");

    let ct = kem_interop_host_encaps(p, &key.pub_key);

    let invalid_lengths = [
        0,
        1,
        p.ciphertext_len / 2,
        p.ciphertext_len - 2,
        p.ciphertext_len - 1,
        p.ciphertext_len + 1,
        p.ciphertext_len + 2,
        p.ciphertext_len + 32,
    ];

    for len in invalid_lengths {
        let mut bad = ct.clone();
        bad.resize(len, 0);

        assert_invalid_ciphertext_length(
            &ctx,
            &TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key.clone(),
                ciphertext: bad,
            },
        );
    }

    // Verify that rejected requests did not invalidate the key
    // or leave the session in an unusable state.
    let rsp = ctx
        .tbor(&TborMlKemDecapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            masked_key: key.masked_key,
            ciphertext: ct,
        })
        .expect("valid decapsulation after invalid lengths");

    assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_invalid_ct_lengths_512() {
    kem_rejects_invalid_ct_lengths(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_invalid_ct_lengths_768() {
    kem_rejects_invalid_ct_lengths(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_invalid_ct_lengths_1024() {
    kem_rejects_invalid_ct_lengths(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Session-scope interoperability.
// -----------------------------------------------------------------------------

/// Extends Session-scope coverage beyond key generation to include
/// host encapsulation and device decapsulation for every parameter set.
fn kem_session_scope_interop(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            key_kind: p.key_kind,
        })
        .expect("generate Session-scope ML-KEM key");

    assert!(
        key.masked_key
            .starts_with(aead_envelope::FORMAT_TAG.as_ref()),
        "{}: missing masked-key AEAD envelope",
        p.name,
    );

    let ct = kem_interop_host_encaps(p, &key.pub_key);

    let mut tampered = ct.clone();
    tampered[0] ^= 0x01;

    for ciphertext in [ct, tampered] {
        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_SESSION,
                masked_key: key.masked_key.clone(),
                ciphertext,
            })
            .expect("Session-scope decapsulation");

        assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_SESSION, p.name);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_session_scope_interop_512() {
    kem_session_scope_interop(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_session_scope_interop_768() {
    kem_session_scope_interop(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_session_scope_interop_1024() {
    kem_session_scope_interop(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Masked private-key integrity.
// -----------------------------------------------------------------------------

/// Unlike ciphertext tampering, masked private-key corruption
/// must fail envelope validation or authentication.
fn kem_rejects_corrupted_masked_key(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("generate ML-KEM key");

    let ct = kem_interop_host_encaps(p, &key.pub_key);

    let len = key.masked_key.len();

    assert!(len > 4, "masked key is unexpectedly short");

    for (position, expected) in [
        (0, TborStatus::InvalidArg),
        (3, TborStatus::InvalidArg),
        (len / 4, TborStatus::AesGcmDecryptTagDoesNotMatch),
        (len / 2, TborStatus::AesGcmDecryptTagDoesNotMatch),
        (len - 1, TborStatus::AesGcmDecryptTagDoesNotMatch),
    ] {
        let mut corrupted = key.masked_key.clone();
        corrupted[position] ^= 0x01;

        ctx.expect_fw_reject(
            &TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: corrupted,
                ciphertext: ct.clone(),
            },
            expected,
        );
    }

    for (bad_len, expected) in [
        (0, TborStatus::InvalidArg),
        (1, TborStatus::InvalidArg),
        (len / 2, TborStatus::MaskedKeyDecodeFailed),
        (len - 1, TborStatus::MaskedKeyDecodeFailed),
    ] {
        ctx.expect_fw_reject(
            &TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key[..bad_len].to_vec(),
                ciphertext: ct.clone(),
            },
            expected,
        );
    }

    // Original authenticated key must remain usable.
    let rsp = ctx
        .tbor(&TborMlKemDecapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            masked_key: key.masked_key,
            ciphertext: ct,
        })
        .expect("decapsulate using original masked key");

    assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_corrupted_masked_key_512() {
    kem_rejects_corrupted_masked_key(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_corrupted_masked_key_768() {
    kem_rejects_corrupted_masked_key(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_corrupted_masked_key_1024() {
    kem_rejects_corrupted_masked_key(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Generated key uniqueness.
// -----------------------------------------------------------------------------

/// Repeated device key generation must produce distinct public keys.
///
/// Public keys are compared directly. Masked private-key blobs are
/// not used as evidence of underlying key uniqueness.
#[test(api_rev_at_least(1, 1))]
fn mlkem_generated_keys_are_distinct() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let mut public_keys: Vec<Vec<u8>> = Vec::new();

        for round in 0..5 {
            let key = ctx
                .tbor(&TborMlKemGenerateKeyReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    key_kind: p.key_kind,
                })
                .expect("generate independent ML-KEM key");

            assert_eq!(
                key.pub_key.len(),
                p.pub_key_len,
                "{}: public-key length",
                p.name,
            );

            assert!(
                key.masked_key
                    .starts_with(aead_envelope::FORMAT_TAG.as_ref()),
                "{}: missing masked-key AEAD envelope",
                p.name,
            );

            assert!(
                !public_keys.contains(&key.pub_key),
                "{} round {round}: duplicate public key",
                p.name,
            );

            // Confirm that each generated public key is importable.
            MlKemPublicKey::from_bytes(&key.pub_key).expect("import generated public key");

            public_keys.push(key.pub_key);
        }
    }
}

// -----------------------------------------------------------------------------
// Session recovery following rejected requests.
// -----------------------------------------------------------------------------

/// Malformed requests must not poison a finalized CO session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decaps_recovers_after_invalid_request() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: p.key_kind,
            })
            .expect("generate ML-KEM key");

        let ct = kem_interop_host_encaps(p, &key.pub_key);

        for _ in 0..3 {
            assert_invalid_ciphertext_length(
                &ctx,
                &TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    masked_key: key.masked_key.clone(),
                    ciphertext: Vec::new(),
                },
            );

            let rsp = ctx
                .tbor(&TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    masked_key: key.masked_key.clone(),
                    ciphertext: ct.clone(),
                })
                .expect("valid request after malformed request");

            assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, p.name);
        }
    }
}

// -----------------------------------------------------------------------------
// Cross-parameter-set ciphertext rejection.
// -----------------------------------------------------------------------------

/// Ciphertext lengths must be validated against the parameter set
/// encoded in the authenticated private key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_cross_parameter_ciphertexts() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let params = [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024];

    for key_params in params {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: key_params.key_kind,
            })
            .expect("generate decapsulation key");

        for ct_params in params {
            if key_params.key_kind == ct_params.key_kind {
                continue;
            }

            let other_key = ctx
                .tbor(&TborMlKemGenerateKeyReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    key_kind: ct_params.key_kind,
                })
                .expect("generate alternate parameter-set key");

            let ct = kem_interop_host_encaps(ct_params, &other_key.pub_key);

            assert_invalid_ciphertext_length(
                &ctx,
                &TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope: SCOPE_LOCAL,
                    masked_key: key.masked_key.clone(),
                    ciphertext: ct,
                },
            );
        }

        // Verify the original key still works.
        let ct = kem_interop_host_encaps(key_params, &key.pub_key);

        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                masked_key: key.masked_key,
                ciphertext: ct,
            })
            .expect("valid parameter-set decapsulation");

        assert_kem_masked_secret(&rsp.masked_shared_secret, SCOPE_LOCAL, key_params.name);
    }
}

// -----------------------------------------------------------------------------
// Session-scope isolation.
// -----------------------------------------------------------------------------

/// A Session-scope ML-KEM key must not remain usable after its
/// owning session is closed, even when a new CO session is opened
/// on the same finalized partition.
///
/// Session IDs may be reused. Isolation must depend on the
/// session-specific masking key, not the numeric session ID.
fn kem_session_key_rejects_other_session(p: &MlKemParams) {
    use tsra_ddi_tbor_test_harness::fixture::CO_PSK_ID;
    use tsra_ddi_tbor_test_harness::fixture::ROTATED_CO_PSK;
    use tsra_ddi_tbor_test_harness::session::SessionOpenInitOptions;
    use tsra_session_ex_crypto::SessionSuite;

    let ctx = TestCtx::new();

    // Initialize and finalize the partition exactly once.
    let session_a = finalized_co_session(&ctx);

    // Generate a Session-scope key in session A.
    let key_a = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session_a.session_id,
            scope: SCOPE_SESSION,
            key_kind: p.key_kind,
        })
        .expect("generate Session-scope key in session A");

    let ct_a = kem_interop_host_encaps(p, &key_a.pub_key);

    // Positive control: key A works in its owning session.
    let rsp_a = ctx
        .tbor(&TborMlKemDecapsulateReq {
            session_id: session_a.session_id,
            scope: SCOPE_SESSION,
            masked_key: key_a.masked_key.clone(),
            ciphertext: ct_a.clone(),
        })
        .expect("decapsulate in session A");

    assert_kem_masked_secret(&rsp_a.masked_shared_secret, SCOPE_SESSION, "session A");

    // Close session A before opening another CO session.
    ctx.session_close(session_a.session_id)
        .expect("close session A");

    // Open a new session using the already-rotated CO PSK.
    //
    // Do not call finalized_co_session() again:
    // the partition is already finalized and the PSK is rotated.
    let opts =
        SessionOpenInitOptions::new(CO_PSK_ID, SessionSuite::EcdhP384).with_psk(&ROTATED_CO_PSK);

    let pending = ctx
        .session_open_init_with_options(opts)
        .expect("open session B under rotated CO PSK");

    let session_b = ctx.session_open_finish(pending).expect("finish session B");

    // Generate a new Session-scope key in session B.
    let key_b = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session_b.session_id,
            scope: SCOPE_SESSION,
            key_kind: p.key_kind,
        })
        .expect("generate Session-scope key in session B");

    let ct_b = kem_interop_host_encaps(p, &key_b.pub_key);

    // Positive control: session B is operational.
    let rsp_b = ctx
        .tbor(&TborMlKemDecapsulateReq {
            session_id: session_b.session_id,
            scope: SCOPE_SESSION,
            masked_key: key_b.masked_key.clone(),
            ciphertext: ct_b.clone(),
        })
        .expect("decapsulate using session B's own key");

    assert_kem_masked_secret(&rsp_b.masked_shared_secret, SCOPE_SESSION, "session B");

    // Negative test: session A's masked private key must not
    // be usable in session B.
    ctx.expect_fw_reject(
        &TborMlKemDecapsulateReq {
            session_id: session_b.session_id,
            scope: SCOPE_SESSION,
            masked_key: key_a.masked_key,
            ciphertext: ct_a,
        },
        TborStatus::AesGcmDecryptTagDoesNotMatch,
    );

    // Recovery check: the rejected request must not invalidate
    // session B or its own masked private key.
    let rsp = ctx
        .tbor(&TborMlKemDecapsulateReq {
            session_id: session_b.session_id,
            scope: SCOPE_SESSION,
            masked_key: key_b.masked_key,
            ciphertext: ct_b,
        })
        .expect("session B remains usable after rejection");

    assert_kem_masked_secret(
        &rsp.masked_shared_secret,
        SCOPE_SESSION,
        "session B after rejection",
    );

    ctx.session_close(session_b.session_id)
        .expect("close session B");
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_session_key_rejects_other_session() {
    kem_session_key_rejects_other_session(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_session_key_rejects_other_session_768() {
    kem_session_key_rejects_other_session(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_session_key_rejects_other_session_1024() {
    kem_session_key_rejects_other_session(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Cross-scope interoperability.
// -----------------------------------------------------------------------------

/// The input key's authenticated scope determines how it is unmasked.
/// The request scope independently determines how the shared secret is masked.
/// Both Local and Session masking keys are available in a finalized CO session.
fn kem_cross_scope_interop(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for (input_scope, other_scope) in [(SCOPE_LOCAL, SCOPE_SESSION), (SCOPE_SESSION, SCOPE_LOCAL)] {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: input_scope,
                key_kind: p.key_kind,
            })
            .expect("generate ML-KEM key");
        let ct = kem_interop_host_encaps(p, &key.pub_key);

        // Check the original output scope, switch to the other scope,
        // then switch back to verify that the input key remains usable.
        for output_scope in [input_scope, other_scope, input_scope] {
            let rsp = ctx
                .tbor(&TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope: output_scope,
                    masked_key: key.masked_key.clone(),
                    ciphertext: ct.clone(),
                })
                .unwrap_or_else(|e| {
                    panic!(
                        "{}: decapsulation failed with input scope {input_scope:#04x} \
                         and output scope {output_scope:#04x}: {e:?}",
                        p.name,
                    )
                });
            assert_kem_masked_secret(&rsp.masked_shared_secret, output_scope, p.name);
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_cross_scope_interop_512() {
    kem_cross_scope_interop(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_cross_scope_interop_768() {
    kem_cross_scope_interop(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_cross_scope_interop_1024() {
    kem_cross_scope_interop(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Masked object type confusion.
// -----------------------------------------------------------------------------

/// A genuine masked ECC private key or masked ML-KEM shared secret
/// must not be accepted as an ML-KEM decapsulation key, even when
/// generated in the same session and scope.
fn kem_rejects_wrong_masked_object(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for scope in [SCOPE_LOCAL, SCOPE_SESSION] {
        let kem = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope,
                key_kind: p.key_kind,
            })
            .expect("generate ML-KEM key");
        let ecc = ctx
            .tbor(&TborEccGenerateKeyReq {
                session_id: session.session_id,
                scope,
                curve: ECC_CURVE_P256,
                key_usage: KEY_USAGE_SIGN,
                key_label: Vec::new(),
            })
            .expect("generate ECC key");
        assert!(ecc
            .masked_key
            .starts_with(aead_envelope::FORMAT_TAG.as_ref()));

        let ct = kem_interop_host_encaps(p, &kem.pub_key);
        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope,
                masked_key: kem.masked_key.clone(),
                ciphertext: ct.clone(),
            })
            .expect("valid ML-KEM decapsulation");
        assert_kem_masked_secret(&rsp.masked_shared_secret, scope, p.name);

        // ECC has the wrong key kind. ML-KEM shared secrets currently
        // carry the producing key's kind but fail the private-key length check.
        for (blob, expected) in [
            (ecc.masked_key, TborStatus::InvalidKeyType),
            (rsp.masked_shared_secret, TborStatus::InvalidArg),
        ] {
            ctx.expect_fw_reject(
                &TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope,
                    masked_key: blob,
                    ciphertext: ct.clone(),
                },
                expected,
            );

            let rsp = ctx
                .tbor(&TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope,
                    masked_key: kem.masked_key.clone(),
                    ciphertext: ct.clone(),
                })
                .expect("valid ML-KEM key remains usable after rejection");
            assert_kem_masked_secret(&rsp.masked_shared_secret, scope, p.name);
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_wrong_masked_object_512() {
    kem_rejects_wrong_masked_object(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_wrong_masked_object_768() {
    kem_rejects_wrong_masked_object(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_wrong_masked_object_1024() {
    kem_rejects_wrong_masked_object(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Oversized masked private-key envelopes.
// -----------------------------------------------------------------------------

/// The complete masked-key envelope must be validated. A valid envelope
/// with trailing bytes must not be accepted as a canonical key blob.
fn kem_rejects_extended_masked_key(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    for scope in [SCOPE_LOCAL, SCOPE_SESSION] {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope,
                key_kind: p.key_kind,
            })
            .expect("generate ML-KEM key");
        let ct = kem_interop_host_encaps(p, &key.pub_key);

        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope,
                masked_key: key.masked_key.clone(),
                ciphertext: ct.clone(),
            })
            .expect("valid decapsulation before extension tests");
        assert_kem_masked_secret(&rsp.masked_shared_secret, scope, p.name);

        for (extra, expected) in [
            (1usize, TborStatus::MaskedKeyDecodeFailed),
            (2, TborStatus::MaskedKeyDecodeFailed),
            (32, TborStatus::AesGcmDecryptTagDoesNotMatch),
        ] {
            for byte in [0x00u8, 0xFF] {
                let mut extended = key.masked_key.clone();
                extended.resize(extended.len() + extra, byte);

                let bad = TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope,
                    masked_key: extended,
                    ciphertext: ct.clone(),
                };
                if bad.masked_key.len() > MASKED_MLKEM_KEY_MAX_LEN {
                    assert_oversized_request_rejected(&ctx, &bad);
                } else {
                    ctx.expect_fw_reject(&bad, expected);
                }
            }
        }

        let rsp = ctx
            .tbor(&TborMlKemDecapsulateReq {
                session_id: session.session_id,
                scope,
                masked_key: key.masked_key,
                ciphertext: ct,
            })
            .expect("original envelope remains usable after rejection");
        assert_kem_masked_secret(&rsp.masked_shared_secret, scope, p.name);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_extended_masked_key_512() {
    kem_rejects_extended_masked_key(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_extended_masked_key_768() {
    kem_rejects_extended_masked_key(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_rejects_extended_masked_key_1024() {
    kem_rejects_extended_masked_key(&ML_KEM_1024);
}

// -----------------------------------------------------------------------------
// Mixed parameter-set interleaving.
// -----------------------------------------------------------------------------

/// Keep keys for all three parameter sets alive in a single session.
/// Switch parameter sets repeatedly and interleave valid ciphertexts,
/// correct-length tampered ciphertexts and malformed lengths.
fn kem_mixed_parameter_interleaving(scope: u8) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let mut keys = Vec::new();

    for p in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope,
                key_kind: p.key_kind,
            })
            .expect("generate interleaved ML-KEM key");
        let ct = kem_interop_host_encaps(p, &key.pub_key);
        assert!(key
            .masked_key
            .starts_with(aead_envelope::FORMAT_TAG.as_ref()));
        keys.push((p, key.masked_key, ct));
    }

    // Exercise each key in two orders while retaining the same blobs.
    for order in [[0usize, 1, 2], [2, 0, 1]] {
        for index in order {
            let (p, masked_key, ct) = &keys[index];
            let mut malformed = ct.clone();
            malformed.truncate(p.ciphertext_len - 1);

            assert_invalid_ciphertext_length(
                &ctx,
                &TborMlKemDecapsulateReq {
                    session_id: session.session_id,
                    scope,
                    masked_key: masked_key.clone(),
                    ciphertext: malformed,
                },
            );

            let mut tampered = ct.clone();
            tampered[p.ciphertext_len / 2] ^= 0x80;

            // A correct-length tampered ciphertext must still succeed
            // at the command level through implicit rejection.
            for ciphertext in [ct.clone(), tampered, ct.clone()] {
                let rsp = ctx
                    .tbor(&TborMlKemDecapsulateReq {
                        session_id: session.session_id,
                        scope,
                        masked_key: masked_key.clone(),
                        ciphertext,
                    })
                    .unwrap_or_else(|e| {
                        panic!("{}: interleaved decapsulation failed: {e:?}", p.name)
                    });
                assert_kem_masked_secret(&rsp.masked_shared_secret, scope, p.name);
            }
        }
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_mixed_parameter_interleaving_local() {
    kem_mixed_parameter_interleaving(SCOPE_LOCAL);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_mixed_parameter_interleaving_session() {
    kem_mixed_parameter_interleaving(SCOPE_SESSION);
}
