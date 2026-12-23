// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Integration tests for the TBOR `MlKemEncapsulate` command.
//!
//! Wire shape, response sizes, output scope and DERIVE-only permissions,
//! and malformed request-layout rejection across ML-KEM parameter sets.
//!
//! The command is in-session: each test brings up a finalized CO
//! session and binds the request to it, as the ECC/AES tests do.
//! Session-scope checks are the exception: they do not need partition finalization.

use test_with_tracing::test;
use tsra_crypto::testvectors::mlkem::MLKEM_ENCAP_KEYCHECK_TEST_VECTORS;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_codec::RequestView;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::pqc::assert_not_truncated_at_page;
use tsra_ddi_tbor_test_harness::pqc::MlKemParams;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_1024;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_512;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_768;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborMlKemEncapsulateReq;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::MASKED_MLKEM_SHARED_SECRET_MAX_LEN;
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_ENCAPSULATE;

use crate::commands::common::assert_derive_only_secret;
use crate::commands::common::PayloadGapReq;
use crate::commands::common::SCOPE_EPHEMERAL;
use crate::commands::common::SCOPE_LOCAL;
use crate::commands::common::SCOPE_SECURITY_DOMAIN;
use crate::commands::common::SCOPE_SESSION;
use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// Host-only: opcode, in-session control and TOC arity.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_request_wire_shape() {
    let req = TborMlKemEncapsulateReq {
        session_id: 0,
        scope: SCOPE_LOCAL,
        pub_key: vec![0x11; ML_KEM_768.pub_key_len],
    };

    assert_eq!(TborMlKemEncapsulateReq::OPCODE, TBOR_OP_MLKEM_ENCAPSULATE);
    assert_eq!(req.get_session_id(), Some(0));
    assert_eq!(req.session_ctrl(), SessionControlKind::InSession);

    let mut buf = [0u8; 4096];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode request");
    let view = RequestView::parse(bytes).expect("parse request");
    assert_eq!(view.opcode(), TBOR_OP_MLKEM_ENCAPSULATE);
    assert_eq!(view.toc_count(), 3);
}

/// Happy path: generate a keypair, then encapsulate to its public key.
fn encapsulate_case(p: &MlKemParams, scope: u8) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
        })
        .unwrap_or_else(|e| panic!("MlKemGenerateKey({}): {e:?}", p.name));

    let resp = ctx
        .tbor(&TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope,
            pub_key: key.pub_key,
        })
        .unwrap_or_else(|e| panic!("MlKemEncapsulate({}): {e:?}", p.name));

    assert_eq!(
        resp.ciphertext.len(),
        p.ciphertext_len,
        "{} ciphertext length",
        p.name
    );
    assert_eq!(
        resp.masked_shared_secret.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
        "{} masked shared secret length",
        p.name
    );
    assert!(
        resp.ciphertext.iter().any(|&b| b != 0),
        "{} ciphertext is all zeroes",
        p.name
    );
    assert!(
        resp.masked_shared_secret.iter().any(|&b| b != 0),
        "{} masked shared secret is all zeroes",
        p.name
    );
    assert_not_truncated_at_page(&resp.ciphertext, p.name);
    assert_not_truncated_at_page(&resp.masked_shared_secret, p.name);
    assert_derive_only_secret(&resp.masked_shared_secret, scope);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_smoke_512() {
    encapsulate_case(&ML_KEM_512, SCOPE_LOCAL);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_smoke_768() {
    encapsulate_case(&ML_KEM_768, SCOPE_LOCAL);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_smoke_1024() {
    encapsulate_case(&ML_KEM_1024, SCOPE_LOCAL);
}

/// Replay the ACVP encapsulation-key checks on the wire, without a host key import.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_nist_key_checks() {
    let ctx = TestCtx::new();
    let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
    let mut mismatches = Vec::new();

    for (param_set, params) in [(512, &ML_KEM_512), (768, &ML_KEM_768), (1024, &ML_KEM_1024)] {
        let mut counts = [0; 2];
        for case in MLKEM_ENCAP_KEYCHECK_TEST_VECTORS
            .iter()
            .filter(|v| v.param_set == param_set)
        {
            // A wrong-length fixture could pass a rejection test without reaching the modulus check.
            assert_eq!(
                case.key.len(),
                params.pub_key_len,
                "{}: {}",
                params.name,
                case.reason
            );
            let accepted = match ctx.tbor(&TborMlKemEncapsulateReq {
                session_id: session.session_id,
                scope: SCOPE_SESSION,
                pub_key: case.key.to_vec(),
            }) {
                Ok(_) => true,
                Err(DdiError::TborStatus(TborStatus::InvalidArg)) => false,
                Err(err) => panic!(
                    "{}: {}: unexpected error: {err:?}",
                    params.name, case.reason
                ),
            };
            counts[usize::from(case.expected_valid)] += 1;
            if accepted != case.expected_valid {
                mismatches.push((params.name, case.reason, accepted));
            }
        }
        assert_eq!(
            counts,
            [5, 5],
            "{}: incomplete ACVP key-check group",
            params.name
        );
    }
    assert!(
        mismatches.is_empty(),
        "wrong verdicts (parameter set, case, accepted): {mismatches:?}"
    );
}

/// Each parameter set preserves the requested output scope with DERIVE-only usage.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_output_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        for scope in [SCOPE_SESSION, SCOPE_EPHEMERAL] {
            encapsulate_case(params, scope);
        }
    }
}

/// Unknown scopes and an unprovisioned SecurityDomain scope are rejected.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_unsupported_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let ctx = TestCtx::new();
        let session = finalized_co_session(&ctx);
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: params.key_kind,
            })
            .expect("MlKemGenerateKey");
        let req = TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            pub_key: key.pub_key,
        };
        let control = ctx.tbor(&req).expect("valid output scope control");
        assert_derive_only_secret(&control.masked_shared_secret, SCOPE_LOCAL);

        for scope in [0, 5, u8::MAX, SCOPE_SECURITY_DOMAIN] {
            ctx.expect_fw_reject(
                &TborMlKemEncapsulateReq {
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
fn mlkem_encapsulate_unprovisioned_scopes() {
    for params in [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024] {
        let ctx = TestCtx::new();
        let session = bootstrap_rotated_co(&ctx, &ROTATED_CO_PSK);
        let key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_SESSION,
                key_kind: params.key_kind,
            })
            .expect("MlKemGenerateKey at Session scope");
        let req = TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_SESSION,
            pub_key: key.pub_key,
        };
        let control = ctx.tbor(&req).expect("Session output before finalization");
        assert_derive_only_secret(&control.masked_shared_secret, SCOPE_SESSION);

        for scope in [SCOPE_EPHEMERAL, SCOPE_LOCAL, SCOPE_SECURITY_DOMAIN] {
            ctx.expect_fw_reject(
                &TborMlKemEncapsulateReq {
                    scope,
                    ..req.clone()
                },
                TborStatus::UnsupportedKeyScope,
            );
        }
    }
}

/// Rejects an otherwise valid request whose payload data starts after a
/// non-canonical 4-byte gap.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_payload_gap() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let key = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: ML_KEM_512.key_kind,
        })
        .expect("MlKemGenerateKey");
    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key: key.pub_key,
    };

    ctx.expect_fw_reject(&PayloadGapReq(req), TborStatus::TborNonCanonicalLayout);
}

/// Generates a valid local ML-KEM public key for the supplied session.
fn generate_encapsulation_public_key(ctx: &TestCtx, session_id: u16, p: &MlKemParams) -> Vec<u8> {
    ctx.tbor(&TborMlKemGenerateKeyReq {
        session_id,
        scope: SCOPE_LOCAL,
        key_kind: p.key_kind,
    })
    .unwrap_or_else(|e| panic!("MlKemGenerateKey({}): {e:?}", p.name))
    .pub_key
}

/// Rejects an empty ML-KEM public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_empty_public_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            pub_key: Vec::new(),
        },
        TborStatus::InvalidArg,
    );
}

/// Rejects a one-byte ML-KEM public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_one_byte_public_key() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            pub_key: vec![0x11],
        },
        TborStatus::InvalidArg,
    );
}

/// Rejects a generated public key with its final byte removed.
fn reject_truncated_public_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mut pub_key = generate_encapsulation_public_key(&ctx, session.session_id, p);

    assert!(
        pub_key.pop().is_some(),
        "{} generated public key is empty",
        p.name
    );

    ctx.expect_fw_reject(
        &TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            pub_key,
        },
        TborStatus::InvalidArg,
    );
}

/// Rejects a truncated ML-KEM-512 public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_truncated_public_key_512() {
    reject_truncated_public_key_case(&ML_KEM_512);
}

/// Rejects a truncated ML-KEM-768 public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_truncated_public_key_768() {
    reject_truncated_public_key_case(&ML_KEM_768);
}

/// Rejects a truncated ML-KEM-1024 public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_truncated_public_key_1024() {
    reject_truncated_public_key_case(&ML_KEM_1024);
}

/// Rejects a generated public key with one extra byte appended.
fn reject_oversized_public_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let mut pub_key = generate_encapsulation_public_key(&ctx, session.session_id, p);

    pub_key.push(0x00);
    // An overlong ML-KEM-1024 key exceeds the wire schema's maximum;
    // smaller invalid lengths reach the handler's parameter-set check.
    let expected = if pub_key.len() > ML_KEM_1024.pub_key_len {
        TborStatus::TborInvalidFixedLength
    } else {
        TborStatus::InvalidArg
    };

    ctx.expect_fw_reject(
        &TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            pub_key,
        },
        expected,
    );
}

/// Rejects an oversized ML-KEM-512 public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_oversized_public_key_512() {
    reject_oversized_public_key_case(&ML_KEM_512);
}

/// Rejects an oversized ML-KEM-768 public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_oversized_public_key_768() {
    reject_oversized_public_key_case(&ML_KEM_768);
}

/// Rejects an oversized ML-KEM-1024 public key.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_oversized_public_key_1024() {
    reject_oversized_public_key_case(&ML_KEM_1024);
}

/// Rejects a correctly sized public key containing noncanonical coefficients.
fn reject_noncanonical_public_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    ctx.expect_fw_reject(
        &TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            pub_key: vec![0xFF; p.pub_key_len],
        },
        TborStatus::InvalidArg,
    );
}

/// Rejects an ML-KEM-512 public key with noncanonical coefficients.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_noncanonical_public_key_512() {
    reject_noncanonical_public_key_case(&ML_KEM_512);
}

/// Rejects an ML-KEM-768 public key with noncanonical coefficients.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_noncanonical_public_key_768() {
    reject_noncanonical_public_key_case(&ML_KEM_768);
}

/// Rejects an ML-KEM-1024 public key with noncanonical coefficients.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_noncanonical_public_key_1024() {
    reject_noncanonical_public_key_case(&ML_KEM_1024);
}

/// Rejects encapsulation using an invalid session ID.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_invalid_session_id() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let pub_key = generate_encapsulation_public_key(&ctx, session.session_id, &ML_KEM_512);

    ctx.expect_session_reject(
        &TborMlKemEncapsulateReq {
            session_id: u16::MAX,
            scope: SCOPE_LOCAL,
            pub_key,
        },
        &DdiError::DdiStatus(DdiStatus::FileHandleSessionIdDoesNotMatch),
    );
}

/// Rejects encapsulation using an invalid key scope.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_invalid_scope() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let pub_key = generate_encapsulation_public_key(&ctx, session.session_id, &ML_KEM_512);

    ctx.expect_fw_reject(
        &TborMlKemEncapsulateReq {
            session_id: session.session_id,
            scope: 0xFF,
            pub_key,
        },
        TborStatus::UnsupportedKeyScope,
    );
}

/// Verifies that repeated encapsulation produces fresh ciphertexts.
fn repeated_encapsulation_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let pub_key = generate_encapsulation_public_key(&ctx, session.session_id, p);

    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key,
    };

    let first = ctx
        .tbor(&req)
        .unwrap_or_else(|e| panic!("first MlKemEncapsulate({}): {e:?}", p.name));

    let second = ctx
        .tbor(&req)
        .unwrap_or_else(|e| panic!("second MlKemEncapsulate({}): {e:?}", p.name));

    for resp in [&first, &second] {
        assert_eq!(
            resp.ciphertext.len(),
            p.ciphertext_len,
            "{} ciphertext length",
            p.name
        );

        assert_eq!(
            resp.masked_shared_secret.len(),
            MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
            "{} masked shared secret length",
            p.name
        );

        assert!(
            resp.ciphertext.iter().any(|&b| b != 0),
            "{} ciphertext is all zeroes",
            p.name
        );

        assert!(
            resp.masked_shared_secret.iter().any(|&b| b != 0),
            "{} masked shared secret is all zeroes",
            p.name
        );

        assert_not_truncated_at_page(&resp.ciphertext, p.name);

        assert_not_truncated_at_page(&resp.masked_shared_secret, p.name);
    }

    assert_ne!(
        first.ciphertext, second.ciphertext,
        "{} repeated encapsulation must produce fresh ciphertexts",
        p.name
    );

    assert_ne!(
        first.masked_shared_secret, second.masked_shared_secret,
        "{} repeated encapsulation returned identical masked secrets",
        p.name
    );
}

/// Verifies fresh ciphertext generation for repeated ML-KEM-512 encapsulation.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_repeated_encapsulation_512() {
    repeated_encapsulation_case(&ML_KEM_512);
}

/// Verifies fresh ciphertext generation for repeated ML-KEM-768 encapsulation.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_repeated_encapsulation_768() {
    repeated_encapsulation_case(&ML_KEM_768);
}

/// Verifies fresh ciphertext generation for repeated ML-KEM-1024 encapsulation.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_repeated_encapsulation_1024() {
    repeated_encapsulation_case(&ML_KEM_1024);
}

// Additional public-key validation and command sequencing coverage.

/// Validates the complete encapsulation response and returns its ciphertext.
fn checked_encapsulation(ctx: &TestCtx, req: &TborMlKemEncapsulateReq, p: &MlKemParams) -> Vec<u8> {
    let resp = ctx
        .tbor(req)
        .unwrap_or_else(|e| panic!("MlKemEncapsulate({}, scope={}): {e:?}", p.name, req.scope));

    assert_eq!(resp.ciphertext.len(), p.ciphertext_len, "{}", p.name);
    assert_eq!(
        resp.masked_shared_secret.len(),
        MASKED_MLKEM_SHARED_SECRET_MAX_LEN,
        "{} masked shared secret length",
        p.name
    );
    assert!(resp.ciphertext.iter().any(|&b| b != 0), "{}", p.name);
    assert!(
        resp.masked_shared_secret.iter().any(|&b| b != 0),
        "{} masked shared secret is all zeroes",
        p.name
    );
    assert_not_truncated_at_page(&resp.ciphertext, p.name);
    assert_not_truncated_at_page(&resp.masked_shared_secret, p.name);
    assert_derive_only_secret(&resp.masked_shared_secret, req.scope);
    resp.ciphertext.clone()
}

/// The final 32 bytes are the public seed rho, not polynomial coefficients.
fn encapsulation_coefficient_count(pub_key: &[u8]) -> usize {
    let packed_len = pub_key.len().checked_sub(32).expect("public key seed");
    assert!(packed_len > 0 && packed_len.is_multiple_of(3));
    packed_len / 3 * 2
}

/// Replaces one 12-bit coefficient without changing its packed neighbor or rho.
fn set_encapsulation_coefficient(pub_key: &mut [u8], index: usize, value: u16) {
    assert!(value <= 0x0FFF);
    assert!(index < encapsulation_coefficient_count(pub_key));
    let offset = index / 2 * 3;

    if index.is_multiple_of(2) {
        pub_key[offset] = value as u8;
        pub_key[offset + 1] = (pub_key[offset + 1] & 0xF0) | ((value >> 8) as u8);
    } else {
        pub_key[offset + 1] = (pub_key[offset + 1] & 0x0F) | (((value & 0x0F) as u8) << 4);
        pub_key[offset + 2] = (value >> 4) as u8;
    }
}

/// Exercises both halves of a packed coefficient pair at the start, middle,
/// and end of the polynomial portion of the public key.
fn encapsulation_boundary_indices(pub_key: &[u8]) -> [usize; 6] {
    let count = encapsulation_coefficient_count(pub_key);
    [0, 1, count / 2 - 1, count / 2, count - 2, count - 1]
}

/// FIPS 203: 0 and q - 1 (3328) are valid coefficient encodings.
/// These are encoding tests, not key-pair consistency or decapsulation tests.
fn accept_coefficient_boundaries_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key: generate_encapsulation_public_key(&ctx, session.session_id, p),
    };
    let indices = encapsulation_boundary_indices(&req.pub_key);
    let _ = checked_encapsulation(&ctx, &req, p);

    for value in [0, 3328] {
        let mut mutated = req.clone();
        for index in indices {
            set_encapsulation_coefficient(&mut mutated.pub_key, index, value);
        }
        let _ = checked_encapsulation(&ctx, &mutated, p);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_accepts_coefficient_boundaries_512() {
    accept_coefficient_boundaries_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_accepts_coefficient_boundaries_768() {
    accept_coefficient_boundaries_case(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_accepts_coefficient_boundaries_1024() {
    accept_coefficient_boundaries_case(&ML_KEM_1024);
}

/// A single coefficient equal to q or the maximum 12-bit value is invalid,
/// even when every other coefficient and the public-key length are valid.
fn reject_coefficient_boundaries_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key: generate_encapsulation_public_key(&ctx, session.session_id, p),
    };
    let indices = encapsulation_boundary_indices(&req.pub_key);
    let _ = checked_encapsulation(&ctx, &req, p);

    for value in [3329, 4095] {
        for index in indices {
            let mut mutated = req.clone();
            set_encapsulation_coefficient(&mut mutated.pub_key, index, value);
            ctx.expect_fw_reject(&mutated, TborStatus::InvalidArg);
        }
    }

    // Rejected requests must not prevent a subsequent valid encapsulation.
    let _ = checked_encapsulation(&ctx, &req, p);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_coefficient_boundaries_512() {
    reject_coefficient_boundaries_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_coefficient_boundaries_768() {
    reject_coefficient_boundaries_case(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_coefficient_boundaries_1024() {
    reject_coefficient_boundaries_case(&ML_KEM_1024);
}

/// The modulus check must not mistakenly interpret rho as coefficients.
fn accept_public_seed_boundaries_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key: generate_encapsulation_public_key(&ctx, session.session_id, p),
    };
    let seed_offset = req.pub_key.len() - 32;
    let _ = checked_encapsulation(&ctx, &req, p);

    for seed_byte in [0x00, 0xFF] {
        let mut mutated = req.clone();
        mutated.pub_key[seed_offset..].fill(seed_byte);
        let _ = checked_encapsulation(&ctx, &mutated, p);
    }
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_accepts_public_seed_boundaries_512() {
    accept_public_seed_boundaries_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_accepts_public_seed_boundaries_768() {
    accept_public_seed_boundaries_case(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_accepts_public_seed_boundaries_1024() {
    accept_public_seed_boundaries_case(&ML_KEM_1024);
}

/// Adds +/-2 and +/-32 byte cases to the existing +/-1 byte tests.
/// None of these mutated lengths may match another valid parameter set.
fn reject_additional_public_key_lengths_case(p: &MlKemParams) {
    let expected_len = p.pub_key_len;
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key: generate_encapsulation_public_key(&ctx, session.session_id, p),
    };
    assert_eq!(req.pub_key.len(), expected_len, "{}", p.name);
    let _ = checked_encapsulation(&ctx, &req, p);

    for len in [
        expected_len - 32,
        expected_len - 2,
        expected_len + 2,
        expected_len + 32,
    ] {
        assert!(![
            ML_KEM_512.pub_key_len,
            ML_KEM_768.pub_key_len,
            ML_KEM_1024.pub_key_len,
        ]
        .contains(&len));
        let mut mutated = req.clone();
        mutated.pub_key.resize(len, 0);
        let expected = if len > ML_KEM_1024.pub_key_len {
            TborStatus::TborInvalidFixedLength
        } else {
            TborStatus::InvalidArg
        };
        ctx.expect_fw_reject(&mutated, expected);
    }

    let _ = checked_encapsulation(&ctx, &req, p);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_additional_public_key_lengths_512() {
    reject_additional_public_key_lengths_case(&ML_KEM_512);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_additional_public_key_lengths_768() {
    reject_additional_public_key_lengths_case(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_additional_public_key_lengths_1024() {
    reject_additional_public_key_lengths_case(&ML_KEM_1024);
}

/// Extends the existing ML-KEM-512 payload-gap test to larger requests.
fn reject_additional_encapsulation_payload_gap_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let req = TborMlKemEncapsulateReq {
        session_id: session.session_id,
        scope: SCOPE_LOCAL,
        pub_key: generate_encapsulation_public_key(&ctx, session.session_id, p),
    };
    let _ = checked_encapsulation(&ctx, &req, p);
    ctx.expect_fw_reject(
        &PayloadGapReq(req.clone()),
        TborStatus::TborNonCanonicalLayout,
    );
    let _ = checked_encapsulation(&ctx, &req, p);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_payload_gap_768() {
    reject_additional_encapsulation_payload_gap_case(&ML_KEM_768);
}

#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_rejects_payload_gap_1024() {
    reject_additional_encapsulation_payload_gap_case(&ML_KEM_1024);
}

/// Interleaving parameter sets and switching output scopes in one session
/// must preserve response sizes, output metadata and ciphertext freshness.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_interleaved_parameter_sets_and_scopes() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    let params = [&ML_KEM_512, &ML_KEM_768, &ML_KEM_1024];
    let keys: Vec<_> = params
        .iter()
        .map(|p| generate_encapsulation_public_key(&ctx, session.session_id, p))
        .collect();
    let mut previous_ciphertexts: [Vec<Vec<u8>>; 3] = [Vec::new(), Vec::new(), Vec::new()];

    for scope in [SCOPE_LOCAL, SCOPE_SESSION, SCOPE_EPHEMERAL, SCOPE_LOCAL] {
        for index in [0, 2, 1] {
            let p = params[index];
            let req = TborMlKemEncapsulateReq {
                session_id: session.session_id,
                scope,
                pub_key: keys[index].clone(),
            };
            let ciphertext = checked_encapsulation(&ctx, &req, p);
            assert!(
                !previous_ciphertexts[index].contains(&ciphertext),
                "{} repeated ciphertext at scope {}",
                p.name,
                scope
            );
            previous_ciphertexts[index].push(ciphertext);
        }
    }
}

/// Host-only: verifies request encoding at all supported public-key lengths
/// and with a nonzero session ID.
#[test(api_rev_at_least(1, 1))]
fn mlkem_encapsulate_request_wire_shape_all_parameter_sets() {
    for public_key_len in [
        ML_KEM_512.pub_key_len,
        ML_KEM_768.pub_key_len,
        ML_KEM_1024.pub_key_len,
    ] {
        let req = TborMlKemEncapsulateReq {
            session_id: 0x1234,
            scope: SCOPE_SESSION,
            pub_key: vec![0; public_key_len],
        };
        assert_eq!(TborMlKemEncapsulateReq::OPCODE, TBOR_OP_MLKEM_ENCAPSULATE);
        assert_eq!(req.get_session_id(), Some(0x1234));
        assert_eq!(req.session_ctrl(), SessionControlKind::InSession);

        let mut buf = [0u8; 4096];
        let bytes = req
            .encode_request(&mut buf, (1, 1))
            .expect("encode request");
        assert!(bytes.len() > public_key_len);
        let view = RequestView::parse(bytes).expect("parse request");
        assert_eq!(view.opcode(), TBOR_OP_MLKEM_ENCAPSULATE);
        assert_eq!(view.toc_count(), 3);
    }
}
