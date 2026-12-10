// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bring-up smoke test for the TBOR `MlKemGenerateKey` command.
//!
//! One host-only wire-shape check plus a happy-path round-trip for
//! every FIPS 203 parameter set.  Negative cases are still to come.
//!
//! The command is in-session: each test brings up a finalized CO
//! session and binds the request to it, as the ECC/AES tests do.

use tsra_ddi_tbor_codec::RequestView;
use tsra_ddi_tbor_test_harness::pqc::assert_not_truncated_at_page;
use tsra_ddi_tbor_test_harness::pqc::MlKemParams;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_1024;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_512;
use tsra_ddi_tbor_test_harness::pqc::ML_KEM_768;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_types::SessionControlKind;
use tsra_ddi_tbor_types::TborMlKemGenerateKeyReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::TborVerifyKeyReq;
use tsra_ddi_tbor_types::TBOR_KEY_LABEL_MAX_LEN;
use tsra_ddi_tbor_types::TBOR_OP_MLKEM_GENERATE_KEY;

use crate::commands::sd_sealing_key_gen::finalized_co_session;

/// `KeyScope::Local` discriminant.
const SCOPE_LOCAL: u8 = 0b011;

/// Host-only: opcode, in-session control and TOC arity.
#[test]
fn mlkem_generate_key_request_wire_shape() {
    let req = TborMlKemGenerateKeyReq {
        session_id: 0,
        scope: SCOPE_LOCAL,
        key_kind: ML_KEM_768.key_kind,
        key_label: Vec::new(),
    };

    assert_eq!(TborMlKemGenerateKeyReq::OPCODE, TBOR_OP_MLKEM_GENERATE_KEY);
    assert_eq!(req.get_session_id(), Some(0));
    assert_eq!(req.session_ctrl(), SessionControlKind::InSession);

    let mut buf = [0u8; 256];
    let bytes = req
        .encode_request(&mut buf, (1, 1))
        .expect("encode request");
    let view = RequestView::parse(bytes).expect("parse request");
    assert_eq!(view.opcode(), TBOR_OP_MLKEM_GENERATE_KEY);
    assert_eq!(view.toc_count(), 4);
}

/// Happy path: generate a keypair and check the response is well
/// formed.
fn generate_key_case(p: &MlKemParams) {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);

    let resp = ctx
        .tbor(&TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: p.key_kind,
            key_label: Vec::new(),
        })
        .unwrap_or_else(|e| panic!("MlKemGenerateKey({}): {e:?}", p.name));

    assert_eq!(
        resp.pub_key.len(),
        p.pub_key_len,
        "{} encapsulation key length",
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
        "{} encapsulation key is all zeroes",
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
fn mlkem_generate_key_smoke_512() {
    generate_key_case(&ML_KEM_512);
}

#[test]
fn mlkem_generate_key_smoke_768() {
    generate_key_case(&ML_KEM_768);
}

#[test]
fn mlkem_generate_key_smoke_1024() {
    generate_key_case(&ML_KEM_1024);
}

#[test]
fn mlkem_generate_key_labels_are_authenticated() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    for label in [
        vec![],
        vec![0],
        vec![0, 0x80, 0xff],
        vec![0xa5; TBOR_KEY_LABEL_MAX_LEN],
    ] {
        let expected = if label.is_empty() {
            b"MlKemKey".as_slice()
        } else {
            &label
        };
        let mut masked_key = ctx
            .tbor(&TborMlKemGenerateKeyReq {
                session_id: session.session_id,
                scope: SCOPE_LOCAL,
                key_kind: ML_KEM_512.key_kind,
                key_label: label.clone(),
            })
            .expect("generate ML-KEM key")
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
        .expect("verify intact ML-KEM key");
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
fn mlkem_generate_key_label_too_long_rejected() {
    let ctx = TestCtx::new();
    let session = finalized_co_session(&ctx);
    ctx.expect_fw_reject(
        &TborMlKemGenerateKeyReq {
            session_id: session.session_id,
            scope: SCOPE_LOCAL,
            key_kind: ML_KEM_512.key_kind,
            key_label: vec![0xa5; TBOR_KEY_LABEL_MAX_LEN + 1],
        },
        TborStatus::TborInvalidFixedLength,
    );
}
