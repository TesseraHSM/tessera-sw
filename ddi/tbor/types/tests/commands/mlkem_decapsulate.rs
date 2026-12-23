// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `MlKemDecapsulate` command.
//!
//! Host-only tests check request encoding. Device tests cover key and
//! output scopes, implicit rejection, and recovery after invalid requests.
//! Most use a finalized CO session. The unprovisioned case runs before
//! finalization with a Session-scoped key.
//!
//! The command returns a masked secret. These tests check its envelope,
//! requested scope, and DERIVE-only usage without comparing plaintext secrets.

use test_with_tracing::test;
use tsra_crypto::aead_envelope;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::RequestView;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::pqc::assert_not_truncated_at_page;
use tsra_ddi_tbor_test_harness::pqc::MlKemParams;
use tsra_ddi_tbor_test_harness::pqc::ML_DSA_44;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_1024;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_512;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_768;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborMlDsaGenerateKeyReq;
use tsra_ddi_tbor_types::TborMlKemDecapsulateReq;
use tsra_ddi_tbor_types::TborMlKemEncapsulateReq;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::MASKED_MLKEM_KEY_MAX_LEN;
use tsra_ddi_tbor_types::MASKED_MLKEM_SHARED_SECRET_MAX_LEN;
use tsra_ddi_tbor_types::MLKEM_CIPHERTEXT_MAX_LEN;
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_DECAPSULATE;

use crate::commands::common::assert_derive_only_secret;
use crate::commands::common::assert_masked_key_layout_rejected;
use crate::commands::common::SCOPE_EPHEMERAL;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SECURITY_DOMAIN;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// Uno's PQC driver reports INVALID_BUFFER_SIZE for a ciphertext length
/// mismatch (PAL facility 0x08F, PQC component 13, error 5).
const UNO_PQC_INVALID_BUFFER_SIZE: TborStatus = TborStatus(0x08F0_D005);

/// Host-only: opcode, in-session control and TOC arity.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_request_wire_shape() {
    let req = TborMlKemDecapsulateReq {
        session_id: 0,
        scope: SCOPE_LOCAL,
        masked_key: vec![0x11; 196],
        ciphertext: vec![0x22; 1088],
    };

    assert_eq!(TborMlKemDecapsulateReq::OPCODE, TBOR_OP_MLKEM_DECAPSULATE);
    assert_eq!(req.get_session_id(), Some(0));
    assert_eq!(req.session_ctrl(), SessionControlKind::InSession);

    let mut buf = [0u8; 4096];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode request");
    let view = RequestView::parse(bytes).expect("parse request");
    assert_eq!(view.opcode(), TBOR_OP_MLKEM_DECAPSULATE);
    // Four fields plus the masked key's alignment padding entry.
    assert_eq!(view.toc_count(), 5);
}

/// Host-only: the largest supported request fits in the wire format.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_request_wire_maximum_lengths() {
    let req = TborMlKemDecapsulateReq {
        session_id: 7,
        scope: SCOPE_LOCAL,
        masked_key: vec![0x11; MASKED_MLKEM_KEY_MAX_LEN],
        ciphertext: vec![0x22; MLKEM_CIPHERTEXT_MAX_LEN],
    };

    assert_eq!(req.get_session_id(), Some(7));
    let mut buf = [0u8; 8192];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode maximum request");
    let view = RequestView::parse(bytes).expect("parse maximum request");
    assert_eq!(view.opcode(), TBOR_OP_MLKEM_DECAPSULATE);
    assert_eq!(view.toc_count(), 5);
    assert!(bytes
        .windows(req.masked_key.len())
        .any(|w| w == req.masked_key.as_slice()));
    assert!(bytes
        .windows(req.ciphertext.len())
        .any(|w| w == req.ciphertext.as_slice()));
}

/// Builds a valid request using a freshly generated local ML-KEM key.
fn decapsulate_request(ctx: &TestCtx, session_id: u16, p: &MlKemParams) -> TborMlKemDecapsulateReq {
    decapsulate_request_with_scopes(ctx, session_id, p, SCOPE_LOCAL, SCOPE_LOCAL)
}

/// Generates a key under `key_scope` and encapsulates under `encap_scope`.
/// The returned request defaults to `encap_scope` for its output secret;
/// callers can independently select the decapsulation output scope.
fn decapsulate_request_with_scopes(
    ctx: &TestCtx,
    session_id: u16,
    p: &MlKemParams,
    key_scope: u8,
    encap_scope: u8,
) -> TborMlKemDecapsulateReq {
    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id,
            scope: key_scope,
            key_kind: p.key_kind,
        })
        .unwrap_or_else(|e| panic!("MlKemGenerateKey({}): {e:?}", p.name));

    assert!(
        key.masked_key
            .starts_with(aead_envelope::FORMAT_TAG.as_ref()),
        "{}: invalid masked key envelope",
        p.name
    );
    let encap = ctx
        .tbor(&TborMlKemEncapsulateReq {
            session_id,
            scope: encap_scope,
            pub_key: key.pub_key,
        })
        .unwrap_or_else(|e| panic!("MlKemEncapsulate({}): {e:?}", p.name));

    assert_eq!(
        encap.ciphertext.len(),
        p.ciphertext_len,
        "{} ciphertext length",
        p.name
    );
    TborMlKemDecapsulateReq {
        session_id,
        scope: encap_scope,
        masked_key: key.masked_key,
        ciphertext: encap.ciphertext,
    }
}

/// Checks the masked response, not the underlying plaintext shared secret.
fn assert_decapsulated(ctx: &TestCtx, req: &TborMlKemDecapsulateReq, label: &str) {
    let resp = ctx
        .tbor(req)
        .unwrap_or_else(|e| panic!("{label}: MlKemDecapsulate: {e:?}"));
    assert_eq!(
        resp.masked_shared_secret.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
        "{label}: incorrect masked shared secret length"
    );
    assert!(
        resp.masked_shared_secret.iter().any(|&b| b != 0),
        "{label}: masked shared secret is all zeroes"
    );
    assert_not_truncated_at_page(&resp.masked_shared_secret, label);
    assert_derive_only_secret(&resp.masked_shared_secret, req.scope);
}

/// An oversized field may be rejected by the host encoder or the firmware
/// wire decoder. No unrelated transport or response-decode error may pass.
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

/// Check the specific parameter-set length rejection on either PAL.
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

/// Happy path for each supported parameter set and input/output scope pair.
fn decapsulate_case(p: &MlKemParams, key_scope: u8, scope: u8) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let mut req =
        decapsulate_request_with_scopes(&ctx, session.session_id, p, key_scope, SCOPE_LOCAL);
    req.scope = scope;
    assert_decapsulated(&ctx, &req, p.name);
}

/// Checks that a Local ML-KEM-512 key yields a Local, DERIVE-only masked secret.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_smoke_512() {
    decapsulate_case(&ML_KEM_512, SCOPE_LOCAL, SCOPE_LOCAL);
}

/// Checks that a Local ML-KEM-768 key yields a Local, DERIVE-only masked secret.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_smoke_768() {
    decapsulate_case(&ML_KEM_768, SCOPE_LOCAL, SCOPE_LOCAL);
}

/// Checks that a Local ML-KEM-1024 key yields a Local, DERIVE-only masked secret.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_smoke_1024() {
    decapsulate_case(&ML_KEM_1024, SCOPE_LOCAL, SCOPE_LOCAL);
}

/// Output scope is independent of the Local-scoped decapsulation key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_output_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL] {
            decapsulate_case(params, SCOPE_LOCAL, scope);
        }
    }
}

/// The input key's Session/Ephemeral scope does not override Local output scope.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_key_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        for key_scope in [SCOPE_SESSION, SCOPE_EPHEMERAL] {
            decapsulate_case(params, key_scope, SCOPE_LOCAL);
        }
    }
}

/// Unknown scopes and an unprovisioned SecurityDomain scope are rejected.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_unsupported_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let req = decapsulate_request(&ctx, session.session_id, params);
        assert_decapsulated(&ctx, &req, "valid output scope control");

        for scope in [0, 5, u8::MAX, SCOPE_SECURITY_DOMAIN] {
            ctx.expect_fw_reject(
                &TborMlKemDecapsulateReq {
                    scope,
                    ..req.clone()
                },
                TborStatus::UnsupportedKeyScope,
            );
        }
    }
}

/// Only Session output is available before partition finalization.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_unprovisioned_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let req = decapsulate_request_with_scopes(
            &ctx,
            session.session_id,
            params,
            SCOPE_SESSION,
            SCOPE_SESSION,
        );
        assert_decapsulated(&ctx, &req, "Session output before finalization");

        for scope in [SCOPE_EPHEMERAL, SCOPE_LOCAL, SCOPE_SECURITY_DOMAIN] {
            ctx.expect_fw_reject(
                &TborMlKemDecapsulateReq {
                    scope,
                    ..req.clone()
                },
                TborStatus::UnsupportedKeyScope,
            );
        }
    }
}

/// A corrupted ciphertext of the correct length returns a masked secret.
/// A corrupted authentication tag on the masked key must cause an error.
fn masking_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);

    let mut bad_ct = req.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert_decapsulated(&ctx, &bad_ct, "implicit rejection of corrupted ciphertext");

    let mut tampered = req.clone();
    let last = tampered.masked_key.len() - 1;
    tampered.masked_key[last] ^= 0x01;
    ctx.expect_fw_reject(&tampered, TborStatus::AesGcmDecryptTagDoesNotMatch);

    assert_decapsulated(&ctx, &req, p.name);
}

/// ML-KEM-512 returns a masked secret for altered ciphertext and rejects a bad key tag.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_a_tampered_masked_key_512() {
    masking_case(&ML_KEM_512);
}

/// ML-KEM-768 returns a masked secret for altered ciphertext and rejects a bad key tag.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_a_tampered_masked_key_768() {
    masking_case(&ML_KEM_768);
}

/// ML-KEM-1024 returns a masked secret for altered ciphertext and rejects a bad key tag.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_a_tampered_masked_key_1024() {
    masking_case(&ML_KEM_1024);
}

/// Checks that an ML-DSA key triggers `InvalidKeyType` before any permission error.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_wrong_key_class_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let key = ctx
        .tbor(&TborMlDsaGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: ML_DSA_44.key_kind,
        })
        .expect("MlDsaGenerateKey");

    ctx.expect_fw_reject(
        &TborMlKemDecapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            masked_key: key.masked_key,
            ciphertext: vec![0u8; ML_KEM_512.ciphertext_len],
        },
        TborStatus::InvalidKeyType,
    );
}

/// Rejects a misaligned masked key and one without its padding entry.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_bad_masked_key_layout() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, &ML_KEM_512);
    assert_masked_key_layout_rejected(&ctx, &req);
}

/// Rejects ciphertext lengths that do not match the key's parameter set.
/// For ML-KEM-1024, len + 1 exceeds the wire maximum; a host-side
/// rejection is acceptable for that particular input.
fn decapsulate_invalid_ciphertext_length_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);

    for len in [
        0,
        1,
        p.ciphertext_len / 2,
        p.ciphertext_len - 1,
        p.ciphertext_len + 1,
    ] {
        let bad = TborMlKemDecapsulateReq {
            ciphertext: vec![0x42; len],
            ..req.clone()
        };
        assert_invalid_ciphertext_length(&ctx, &bad);
    }
    assert_decapsulated(&ctx, &req, p.name);
}

/// Rejects ML-KEM-512 ciphertexts shorter or longer than the required length.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_rejects_invalid_ciphertext_lengths() {
    decapsulate_invalid_ciphertext_length_case(&ML_KEM_512);
}

/// Rejects ML-KEM-768 ciphertexts shorter or longer than the required length.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_rejects_invalid_ciphertext_lengths() {
    decapsulate_invalid_ciphertext_length_case(&ML_KEM_768);
}

/// Rejects ML-KEM-1024 ciphertexts shorter or longer than the required length.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_rejects_invalid_ciphertext_lengths() {
    decapsulate_invalid_ciphertext_length_case(&ML_KEM_1024);
}

/// Rejects all six ordered cross-parameter-set ciphertext combinations.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_cross_parameter_set_ciphertexts() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let params = [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024];
    let requests = params.map(|p| decapsulate_request(&ctx, session.session_id, p));

    for (i, key_req) in requests.iter().enumerate() {
        for (j, ct_req) in requests.iter().enumerate() {
            if i == j {
                continue;
            }
            let bad = TborMlKemDecapsulateReq {
                ciphertext: ct_req.ciphertext.clone(),
                ..(*key_req).clone()
            };
            assert_invalid_ciphertext_length(&ctx, &bad);
        }
        assert_decapsulated(&ctx, key_req, params[i].name);
    }
}

/// Rejects empty and truncated masked keys for every parameter set.
fn invalid_masked_key_lengths_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    let key_len = req.masked_key.len();

    for (len, expected) in [
        (0, TborStatus::InvalidArg),
        (1, TborStatus::InvalidArg),
        (4, TborStatus::InvalidArg),
        (key_len / 2, TborStatus::MaskedKeyDecodeFailed),
        (key_len - 1, TborStatus::MaskedKeyDecodeFailed),
    ] {
        let bad = TborMlKemDecapsulateReq {
            masked_key: req.masked_key[..len].to_vec(),
            ..req.clone()
        };
        ctx.expect_fw_reject(&bad, expected);
    }
    assert_decapsulated(&ctx, &req, p.name);
}

/// Rejects empty and truncated ML-KEM-512 masked keys.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_invalid_masked_key_lengths() {
    invalid_masked_key_lengths_case(&ML_KEM_512);
}

/// Rejects empty and truncated ML-KEM-768 masked keys.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_rejects_invalid_masked_key_lengths() {
    invalid_masked_key_lengths_case(&ML_KEM_768);
}

/// Rejects empty and truncated ML-KEM-1024 masked keys.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_rejects_invalid_masked_key_lengths() {
    invalid_masked_key_lengths_case(&ML_KEM_1024);
}

/// Rejects corruption of the masked key header and interior bytes.
fn corrupted_masked_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    let len = req.masked_key.len();

    for (offset, expected) in [
        (0, TborStatus::InvalidArg),
        (3, TborStatus::InvalidArg),
        (len / 4, TborStatus::AesGcmDecryptTagDoesNotMatch),
        (len / 2, TborStatus::AesGcmDecryptTagDoesNotMatch),
        (len * 3 / 4, TborStatus::AesGcmDecryptTagDoesNotMatch),
    ] {
        let mut bad = req.clone();
        bad.masked_key[offset] ^= 0x01;
        ctx.expect_fw_reject(&bad, expected);
    }
    assert_decapsulated(&ctx, &req, p.name);
}

/// Rejects changes to the header or body of an ML-KEM-512 masked key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_corrupted_masked_key_bytes() {
    corrupted_masked_key_case(&ML_KEM_512);
}

/// Rejects changes to the header or body of an ML-KEM-768 masked key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_rejects_corrupted_masked_key_bytes() {
    corrupted_masked_key_case(&ML_KEM_768);
}

/// Rejects changes to the header or body of an ML-KEM-1024 masked key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_rejects_corrupted_masked_key_bytes() {
    corrupted_masked_key_case(&ML_KEM_1024);
}

/// Rejects appended bytes. Depending on the final size, the rejection can
/// occur at the wire-length check or during masked-envelope validation.
fn extended_masked_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);

    for (extra, expected) in [
        (1, TborStatus::MaskedKeyDecodeFailed),
        (4, TborStatus::MaskedKeyDecodeFailed),
        (16, TborStatus::AesGcmDecryptTagDoesNotMatch),
    ] {
        let mut bad = req.clone();
        bad.masked_key.resize(req.masked_key.len() + extra, 0xA5);
        if bad.masked_key.len() > MASKED_MLKEM_KEY_MAX_LEN {
            assert_oversized_request_rejected(&ctx, &bad);
        } else {
            ctx.expect_fw_reject(&bad, expected);
        }
    }
    assert_decapsulated(&ctx, &req, p.name);
}

/// Rejects ML-KEM-512 masked keys with extra bytes at the end.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_rejects_extended_masked_key() {
    extended_masked_key_case(&ML_KEM_512);
}

/// Rejects ML-KEM-768 masked keys with extra bytes at the end.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_rejects_extended_masked_key() {
    extended_masked_key_case(&ML_KEM_768);
}

/// Rejects ML-KEM-1024 masked keys with extra bytes at the end.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_rejects_extended_masked_key() {
    extended_masked_key_case(&ML_KEM_1024);
}

/// Rejects fabricated masked keys, even when their length matches a valid
/// envelope and the four-byte AEAD magic is present.
fn fabricated_masked_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    let len = req.masked_key.len();
    let mut fake_aead = vec![0xA5; len];
    fake_aead[..aead_envelope::FORMAT_TAG.len()]
        .copy_from_slice(aead_envelope::FORMAT_TAG.as_ref());

    for masked_key in [vec![0; len], fake_aead] {
        let bad = TborMlKemDecapsulateReq {
            masked_key,
            ..req.clone()
        };
        ctx.expect_fw_reject(&bad, TborStatus::InvalidArg);
    }
    assert_decapsulated(&ctx, &req, p.name);
}

/// Rejects fabricated ML-KEM-512 masked keys with or without the AEAD format tag.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_rejects_fabricated_masked_keys() {
    fabricated_masked_key_case(&ML_KEM_512);
}

/// Rejects fabricated ML-KEM-768 masked keys with or without the AEAD format tag.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_rejects_fabricated_masked_keys() {
    fabricated_masked_key_case(&ML_KEM_768);
}

/// Rejects fabricated ML-KEM-1024 masked keys with or without the AEAD format tag.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_rejects_fabricated_masked_keys() {
    fabricated_masked_key_case(&ML_KEM_1024);
}

/// Tests session ID rejection with `u16::MAX` since zero can be valid on some transports.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_invalid_session_id() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, &ML_KEM_512);
    let bad = TborMlKemDecapsulateReq {
        session_id: u16::MAX,
        ..req.clone()
    };
    ctx.expect_session_reject(
        &bad,
        &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
    );
    assert_decapsulated(&ctx, &req, "valid session after invalid session ID");
}

/// Rejects an invalid scope discriminant without disturbing valid requests.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_rejects_invalid_scope() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, &ML_KEM_512);
    let bad = TborMlKemDecapsulateReq {
        scope: u8::MAX,
        ..req.clone()
    };
    ctx.expect_fw_reject(&bad, TborStatus::UnsupportedKeyScope);
    assert_decapsulated(&ctx, &req, "valid scope after invalid scope");
}

/// Checks externally observable implicit-rejection behavior. Correct-length
/// ciphertexts must return a masked secret, including corrupted ciphertexts.
/// Without unmasking, this does not validate the fallback secret itself.
fn decapsulate_implicit_rejection_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    let mut ciphertexts = vec![
        ("all zero", vec![0; p.ciphertext_len]),
        ("all FF", vec![0xFF; p.ciphertext_len]),
    ];
    for (name, offset) in [
        ("first byte", 0),
        ("middle byte", p.ciphertext_len / 2),
        ("last byte", p.ciphertext_len - 1),
    ] {
        let mut corrupted = req.ciphertext.clone();
        corrupted[offset] ^= 0x01;
        ciphertexts.push((name, corrupted));
    }
    for (name, ciphertext) in ciphertexts {
        let bad = TborMlKemDecapsulateReq {
            ciphertext,
            ..req.clone()
        };
        assert_decapsulated(
            &ctx,
            &bad,
            &format!("{}: {name} implicit rejection", p.name),
        );
    }
    assert_decapsulated(&ctx, &req, p.name);
}

/// Checks that altered ML-KEM-512 ciphertexts of the expected length yield masked secrets.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_implicit_rejection() {
    decapsulate_implicit_rejection_case(&ML_KEM_512);
}

/// Checks that altered ML-KEM-768 ciphertexts of the expected length yield masked secrets.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_implicit_rejection() {
    decapsulate_implicit_rejection_case(&ML_KEM_768);
}

/// Checks that altered ML-KEM-1024 ciphertexts of the expected length yield masked secrets.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_implicit_rejection() {
    decapsulate_implicit_rejection_case(&ML_KEM_1024);
}

/// Generates two independent keys of the same parameter set and their
/// matching ciphertexts. Public keys must differ.
fn two_decapsulation_requests(
    ctx: &TestCtx,
    session_id: u16,
    p: &MlKemParams,
) -> [TborMlKemDecapsulateReq; 2] {
    let generate = || {
        ctx.tbor(&TborMlKemGenerateKeyReq {
            session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .expect("MlKemGenerateKey")
    };
    let key_a = generate();
    let key_b = generate();
    assert_ne!(
        key_a.pub_key, key_b.pub_key,
        "{}: repeated public key",
        p.name
    );

    [key_a, key_b].map(|key| {
        let encap = ctx
            .tbor(&TborMlKemEncapsulateReq {
                session_id,
                scope: SCOPE_LOCAL,
                pub_key: key.pub_key,
            })
            .expect("MlKemEncapsulate");
        assert_eq!(encap.ciphertext.len(), p.ciphertext_len);
        TborMlKemDecapsulateReq {
            session_id,
            scope: SCOPE_LOCAL,
            masked_key: key.masked_key,
            ciphertext: encap.ciphertext,
        }
    })
}

/// Both same-parameter-set cross-key combinations must return a well-formed
/// masked secret rather than report a ciphertext authentication failure.
fn decapsulate_wrong_private_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let [a, b] = two_decapsulation_requests(&ctx, session.session_id, p);

    let wrong_a = TborMlKemDecapsulateReq {
        ciphertext: b.ciphertext.clone(),
        ..a.clone()
    };
    let wrong_b = TborMlKemDecapsulateReq {
        ciphertext: a.ciphertext.clone(),
        ..b.clone()
    };
    assert_decapsulated(&ctx, &wrong_a, "key A with ciphertext B");
    assert_decapsulated(&ctx, &wrong_b, "key B with ciphertext A");
    assert_decapsulated(&ctx, &a, "matching key A and ciphertext A");
    assert_decapsulated(&ctx, &b, "matching key B and ciphertext B");
}

/// Checks that each ML-KEM-512 key yields a masked secret for the other key's ciphertext.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_wrong_private_key() {
    decapsulate_wrong_private_key_case(&ML_KEM_512);
}

/// Checks that each ML-KEM-768 key yields a masked secret for the other key's ciphertext.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_wrong_private_key() {
    decapsulate_wrong_private_key_case(&ML_KEM_768);
}

/// Checks that each ML-KEM-1024 key yields a masked secret for the other key's ciphertext.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_wrong_private_key() {
    decapsulate_wrong_private_key_case(&ML_KEM_1024);
}

/// Repeated requests must remain usable with the same key and ciphertext.
fn repeated_decapsulation_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    for iteration in 0..3 {
        assert_decapsulated(
            &ctx,
            &req,
            &format!("{}: repeated request {iteration}", p.name),
        );
    }
}

/// Decapsulates the same ML-KEM-512 ciphertext three times with the same key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_accepts_repeated_requests() {
    repeated_decapsulation_case(&ML_KEM_512);
}

/// Decapsulates the same ML-KEM-768 ciphertext three times with the same key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_accepts_repeated_requests() {
    repeated_decapsulation_case(&ML_KEM_768);
}

/// Decapsulates the same ML-KEM-1024 ciphertext three times with the same key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_accepts_repeated_requests() {
    repeated_decapsulation_case(&ML_KEM_1024);
}

/// Alternates between independent keys, including a rejected key envelope
/// between successful requests. Checks continued command usability, not
/// plaintext shared-secret isolation.
fn interleaved_keys_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let [a, b] = two_decapsulation_requests(&ctx, session.session_id, p);
    let mut bad_a = a.clone();
    let last = bad_a.masked_key.len() - 1;
    bad_a.masked_key[last] ^= 0x01;

    assert_decapsulated(&ctx, &a, "interleaved key A");
    assert_decapsulated(&ctx, &b, "interleaved key B");
    ctx.expect_fw_reject(&bad_a, TborStatus::AesGcmDecryptTagDoesNotMatch);
    assert_decapsulated(&ctx, &b, "key B after rejection of key A");
    assert_decapsulated(&ctx, &a, "key A after rejection");
    assert_decapsulated(&ctx, &b, "interleaved key B again");
}

/// Checks that both ML-KEM-512 keys still work after a tampered copy is rejected.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_interleaved_keys() {
    interleaved_keys_case(&ML_KEM_512);
}

/// Checks that both ML-KEM-768 keys still work after a tampered copy is rejected.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_interleaved_keys() {
    interleaved_keys_case(&ML_KEM_768);
}

/// Checks that both ML-KEM-1024 keys still work after a tampered copy is rejected.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_interleaved_keys() {
    interleaved_keys_case(&ML_KEM_1024);
}

/// Alternates between all parameter sets within one finalized session.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_interleaved_parameter_sets() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let params = [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024];
    let requests = params.map(|p| decapsulate_request(&ctx, session.session_id, p));

    for i in [0, 2, 1, 0, 1, 2] {
        assert_decapsulated(&ctx, &requests[i], params[i].name);
    }
}

/// A rejected masked key must not poison subsequent valid requests.
fn recovery_after_masked_key_rejection_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    assert_decapsulated(&ctx, &req, "valid request before rejection");

    let mut bad = req.clone();
    let last = bad.masked_key.len() - 1;
    bad.masked_key[last] ^= 0x01;
    ctx.expect_fw_reject(&bad, TborStatus::AesGcmDecryptTagDoesNotMatch);
    assert_decapsulated(&ctx, &req, "valid request after masked-key rejection");
}

/// Verifies that a valid ML-KEM-512 request succeeds after a masked key tag mismatch.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_accepts_valid_request_after_rejection() {
    recovery_after_masked_key_rejection_case(&ML_KEM_512);
}

/// Verifies that a valid ML-KEM-768 request succeeds after a masked key tag mismatch.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_accepts_valid_request_after_rejection() {
    recovery_after_masked_key_rejection_case(&ML_KEM_768);
}

/// Verifies that a valid ML-KEM-1024 request succeeds after a masked key tag mismatch.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_accepts_valid_request_after_rejection() {
    recovery_after_masked_key_rejection_case(&ML_KEM_1024);
}

/// A ciphertext-length failure within the wire maximum must not poison
/// subsequent valid requests.
fn recovery_after_invalid_ciphertext_length_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = decapsulate_request(&ctx, session.session_id, p);
    assert_decapsulated(&ctx, &req, "valid request before length rejection");
    let mut bad = req.clone();
    bad.ciphertext.truncate(p.ciphertext_len - 1);
    assert_invalid_ciphertext_length(&ctx, &bad);
    assert_decapsulated(&ctx, &req, "valid request after length rejection");
}

/// Verifies that ML-KEM-512 still succeeds after rejecting a truncated ciphertext.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_512_recovery_after_invalid_ciphertext_length() {
    recovery_after_invalid_ciphertext_length_case(&ML_KEM_512);
}

/// Verifies that ML-KEM-768 still succeeds after rejecting a truncated ciphertext.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_768_recovery_after_invalid_ciphertext_length() {
    recovery_after_invalid_ciphertext_length_case(&ML_KEM_768);
}

/// Verifies that ML-KEM-1024 still succeeds after rejecting a truncated ciphertext.
#[test(api_rev_at_least(1, 1))]
fn mlkem_decapsulate_1024_recovery_after_invalid_ciphertext_length() {
    recovery_after_invalid_ciphertext_length_case(&ML_KEM_1024);
}
