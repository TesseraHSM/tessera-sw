// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bring-up smoke test for the TBOR `MlDsaGenerateKey` command.
//!
//! Deliberately minimal: one host-only wire-shape check plus one
//! happy-path round-trip, enough to prove the opcode reaches firmware
//! and returns a well-formed response.  Negative cases, parameter-set
//! sweeps and cross-command chains land once the firmware handlers do.
//!
//! The command is in-session: each test brings up a finalized CO
//! session and binds the request to it, as the ECC/AES tests do.

use tsra_ddi_tbor_codec::RequestView;
use tsra_ddi_tbor_test_harness::pqc::assert_not_truncated_at_page;
use tsra_ddi_tbor_test_harness::pqc::MlDsaParams;
use tsra_ddi_tbor_test_harness::pqc::ML_DSA_44;
use tsra_ddi_tbor_test_harness::pqc::ML_DSA_65;
use tsra_ddi_tbor_test_harness::pqc::ML_DSA_87;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborMlDsaGenerateKeyReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::TborVerifyKeyReq;
use tsra_ddi_tbor_types::TBOR_KEY_LABEL_MAX_LEN;
use tsra_ddi_tbor_types::TBOR_OP_MLDSA_GENERATE_KEY;

use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// `KeyScope::Local` discriminant.
const SCOPE_LOCAL: u8 = 0b011;

/// Host-only: opcode, in-session control and TOC arity.
#[test]
fn mldsa_generate_key_request_wire_shape() {
    let req = TborMlDsaGenerateKeyReq {
        session_id: 0,
        scope: SCOPE_LOCAL,
        key_kind: ML_DSA_44.key_kind,
        key_label: Vec::new(),
    };

    assert_eq!(TborMlDsaGenerateKeyReq::OPCODE, TBOR_OP_MLDSA_GENERATE_KEY);
    assert_eq!(req.get_session_id(), Some(0));
    assert_eq!(req.session_ctrl(), SessionControlKind::InSession);

    let mut buf = [0u8; 256];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode request");
    let view = RequestView::parse(bytes).expect("parse request");
    assert_eq!(view.opcode(), TBOR_OP_MLDSA_GENERATE_KEY);
    assert_eq!(view.toc_count(), 4);
}

/// Happy path: generate a keypair and check the response is well
/// formed. The masked private key is opaque here -- only its length and
/// non-triviality can be checked without the masking key.
fn generate_key_case(p: &MlDsaParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let resp = ctx
        .tbor(&TborMlDsaGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
            key_label: Vec::new(),
        })
        .unwrap_or_else(|e| panic!("MlDsaGenerateKey({}): {e:?}", p.name));

    assert_eq!(
        resp.pub_key.len(),
        p.pub_key_len,
        "{} public key length",
        p.name
    );
    assert_eq!(
        resp.masked_key.len(),
        p.masked_key_len,
        "{} masked key length: the blob carries the seed *and* the expanded \
         private key, so it is parameter-set dependent",
        p.name
    );
    assert!(
        resp.pub_key.iter().any(|&b| b != 0),
        "{} public key is all zeroes",
        p.name
    );
    assert!(
        resp.masked_key.iter().any(|&b| b != 0),
        "{} masked key is all zeroes",
        p.name
    );
    assert_not_truncated_at_page(&resp.pub_key, p.name);
    assert_not_truncated_at_page(&resp.masked_key, p.name);
}

#[test]
fn mldsa_generate_key_smoke_44() {
    generate_key_case(&ML_DSA_44);
}

#[test]
fn mldsa_generate_key_smoke_65() {
    generate_key_case(&ML_DSA_65);
}

#[test]
fn mldsa_generate_key_smoke_87() {
    generate_key_case(&ML_DSA_87);
}

#[test]
fn mldsa_generate_key_labels_are_authenticated() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    for label in [
        vec![],
        vec![0],
        vec![0, 0x80, 0xff],
        vec![0xa5; TBOR_KEY_LABEL_MAX_LEN],
    ] {
        let expected = if label.is_empty() {
            b"MlDsaKey".as_slice()
        } else {
            &label
        };
        let mut masked_key = ctx
            .tbor(&TborMlDsaGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: ML_DSA_44.key_kind,
                key_label: label.clone(),
            })
            .expect("generate ML-DSA key")
            .masked_key;

        // AEAD envelope header (8), IV (16), then metadata label length
        // at offset 7 and label bytes at offset 26.
        const AAD: usize = 8 + 16;
        const LABEL: usize = AAD + 26;
        assert_eq!(usize::from(masked_key[AAD + 7]), expected.len());
        assert_eq!(&masked_key[LABEL..LABEL + expected.len()], expected);
        ctx.tbor(&TborVerifyKeyReq {
            session_id: session.session_id,
            masked_key: masked_key.clone(),
        })
        .expect("verify intact ML-DSA key");
        masked_key[LABEL] ^= 1;
        ctx.expect_fw_reject(
            &TborVerifyKeyReq {
                session_id: session.session_id,
                masked_key,
            },
            TborStatus::AesGcmDecryptTagDoesNotMatch,
        );
    }
}

#[test]
fn mldsa_generate_key_label_too_long_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    ctx.expect_fw_reject(
        &TborMlDsaGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: ML_DSA_44.key_kind,
            key_label: vec![0xa5; TBOR_KEY_LABEL_MAX_LEN + 1],
        },
        TborStatus::TborInvalidFixedLength,
    );
}
