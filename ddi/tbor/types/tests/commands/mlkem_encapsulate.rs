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
        pub_key: vec![0x11; 1184],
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
